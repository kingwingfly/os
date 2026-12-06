//! Streaming edge of Boundary::Volume. SQLite sees grants, receipts and verified index entries.
//! An upload holds a quota reservation until the DO accepts the trailer under a live lease.
use crate::{
    resources::{self, IoRequest},
    storage_do::{
        self, Action, BeginReply, Command, Grant, VResult, VolErr, VolResult, pack_key,
        validate_pack_for_encryption,
    },
};
use abi::{Errno, remote_volume as w};
use cowtree::{
    CasDigest, PackId, PackIndexEntry, VolumeEncryptionMeta, VolumeId, digest_from_hex,
    pack::{PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer_bytes},
};
use futures_util::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha384};
use std::{cell::RefCell, collections::HashSet, rc::Rc};
use worker::*;

fn io(_: worker::Error) -> Errno {
    Errno::EIO
}
fn header(req: &Request, key: &str) -> VResult<Option<String>> {
    req.headers().get(key).map_err(io)
}
fn internal(
    req: &Request,
    url: &str,
    body: Option<String>,
    volume_override: Option<&str>,
) -> VResult<Request> {
    let headers = Headers::new();
    for name in [
        "Cookie",
        "X-Process-Token",
        "X-OS-Instance",
        "X-OS-Tenant",
        "X-OS-Volume",
    ] {
        if let Some(v) = header(req, name)? {
            headers.set(name, &v).map_err(io)?;
        }
    }
    if let Some(vol) = volume_override {
        headers.set("X-OS-Volume", vol).map_err(io)?;
    }
    headers
        .set("Content-Type", "application/json")
        .map_err(io)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(body.map(Into::into));
    Request::new_with_init(url, &init).map_err(io)
}
pub(crate) async fn verify(req: &Request, env: &Env) -> VResult<Grant> {
    verify_with_volume(req, env, None).await
}
pub(crate) async fn verify_with_volume(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
) -> VResult<Grant> {
    let sub = internal(
        req,
        "https://authority/internal/service-auth/verify-volume",
        None,
        volume_override,
    )?;
    let mut resp = env
        .durable_object("AUTHORITY")
        .map_err(io)?
        .get_by_name("filesystem")
        .map_err(io)?
        .fetch_with_request(sub)
        .await
        .map_err(io)?;
    if resp.status_code() == 403 {
        return Err(Errno::EACCES);
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO);
    }
    let grant: Grant = resp.json().await.map_err(io)?;
    resources::checked_io(
        env,
        IoRequest {
            batch_id: None,
            ns: grant.ns.clone(),
            token: header(req, "X-Process-Token")?.ok_or(Errno::EACCES)?,
            token_is_hash: false,
            pid: None,
            write: false,
            bytes: 0,
            settle_admitted: false,
            instance_id: None,
        },
    )
    .await
    .map_err(|e| {
        if e.errno == Errno::EPERM {
            Errno::EACCES
        } else {
            e.errno
        }
    })?;
    Ok(grant)
}
async fn storage(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    action: Action,
) -> VolResult<Response> {
    let cmd = Command {
        grant: g.clone(),
        volume: v.clone(),
        action,
    };
    let sub = internal(
        req,
        "https://storage/internal/volume",
        Some(serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?),
        Some(&v.0),
    )?;
    let mut r = env
        .durable_object("STORAGE")
        .map_err(io)?
        .get_by_name(&format!("tenant:{}", g.tenant))
        .map_err(io)?
        .fetch_with_request(sub)
        .await
        .map_err(io)?;
    if r.status_code() >= 400 {
        let err = r
            .json::<w::VolumeError>()
            .await
            .unwrap_or_else(|_| w::VolumeError::new(Errno::EIO));
        return Err(VolErr(err));
    }
    Ok(r)
}
async fn meta<T: DeserializeOwned>(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    action: Action,
) -> VolResult<T> {
    storage(req, env, g, v, action)
        .await?
        .json()
        .await
        .map_err(|e| VolErr::new(io(e)))
}

/// Active authorized member public key entry returned by `GET /api/volumes/members-keys`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeMemberKey {
    pub uid: u32,
    pub user_id: String,
    pub principal_kind: String,
    pub key_version: u32,
    pub ml_kem_1024_pk_b64: String,
    pub kem_kid_hex: String,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_kid: Option<String>,
}

/// Signing-only (`ML-DSA-87`) granter entry for verifying active or pre-revocation `DekWrapV2`
/// signatures before rotating a volume's key epoch. Never carries an `ML-KEM-1024` encapsulation
/// key so writers cannot accidentally wrap a new DEK to a revoked principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeGranterKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub user_id: String,
    pub principal_kind: String,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeMembersKeysResponse {
    pub volume: String,
    pub tenant: String,
    pub members: Vec<VolumeMemberKey>,
    #[serde(default)]
    pub granters: Vec<VolumeGranterKey>,
}

pub(crate) fn filter_revoked_member_keys(
    mut payload: VolumeMembersKeysResponse,
    revoked_kids: &[String],
) -> VolumeMembersKeysResponse {
    if revoked_kids.is_empty() {
        return payload;
    }
    let revoked: HashSet<&str> = revoked_kids.iter().map(String::as_str).collect();
    let mut active_members = Vec::with_capacity(payload.members.len());
    let mut newly_revoked_granters = Vec::new();
    for m in payload.members {
        if revoked.contains(m.kem_kid_hex.as_str()) {
            newly_revoked_granters.push(VolumeGranterKey {
                uid: Some(m.uid),
                user_id: m.user_id,
                principal_kind: m.principal_kind,
                ml_dsa_87_pk_b64: m.ml_dsa_87_pk_b64,
                dsa_kid_hex: m.dsa_kid_hex,
                active: false,
            });
        } else {
            active_members.push(m);
        }
    }
    let active_dsa_kids: HashSet<String> = active_members
        .iter()
        .map(|m| m.dsa_kid_hex.clone())
        .collect();
    let mut seen_granters: HashSet<String> = HashSet::new();
    let mut granters = Vec::with_capacity(payload.granters.len() + newly_revoked_granters.len());
    for mut g in payload.granters {
        if !active_dsa_kids.contains(&g.dsa_kid_hex) {
            g.active = false;
        }
        if seen_granters.insert(g.dsa_kid_hex.clone()) {
            granters.push(g);
        }
    }
    for g in newly_revoked_granters {
        if seen_granters.insert(g.dsa_kid_hex.clone()) {
            granters.push(g);
        }
    }
    payload.members = active_members;
    payload.granters = granters;
    payload
}

async fn members_keys(req: &Request, env: &Env) -> VolResult<Response> {
    let url = req.url().map_err(io)?;
    let volume = url
        .query_pairs()
        .find_map(|(k, v)| (k == "volume" && !v.is_empty()).then(|| v.into_owned()))
        .ok_or(Errno::EINVAL)?;
    if !abi::auth_v2::valid_id(&volume) {
        return Err(Errno::EINVAL.into());
    }
    if let Some(hdr_vol) = header(req, "X-OS-Volume")?.filter(|s| !s.is_empty())
        && hdr_vol != volume
    {
        return Err(Errno::EINVAL.into());
    }
    let grant = verify_with_volume(req, env, Some(&volume)).await?;
    if (!grant.can_read && !grant.can_write) || !grant.scope.allows_volume(&volume, false) {
        return Err(Errno::EACCES.into());
    }
    let sub = internal(
        req,
        "https://authority/internal/service-auth/volume-members-keys",
        None,
        Some(&volume),
    )?;
    let mut resp = env
        .durable_object("AUTHORITY")
        .map_err(io)?
        .get_by_name("filesystem")
        .map_err(io)?
        .fetch_with_request(sub)
        .await
        .map_err(io)?;
    if resp.status_code() == 403 {
        return Err(Errno::EACCES.into());
    }
    if resp.status_code() == 400 {
        return Err(Errno::EINVAL.into());
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO.into());
    }
    let directory: VolumeMembersKeysResponse = resp.json().await.map_err(io)?;
    let revoked_kids: Vec<String> = meta(
        req,
        env,
        &grant,
        &VolumeId(volume),
        Action::RevokedKids,
    )
    .await?;
    let filtered = filter_revoked_member_keys(directory, &revoked_kids);
    Response::from_json(&filtered).map_err(|e| VolErr::new(io(e)))
}
const IO_SLICE: u64 = 64 * 1024;

pub(crate) async fn charge_slices(env: &Env, io: &IoRequest, mut bytes: u64) -> VResult<()> {
    let mut limit = IO_SLICE;
    while bytes != 0 {
        let n = bytes.min(limit);
        let request = IoRequest {
            bytes: n,
            ..io.clone()
        };
        match resources::checked_io(env, request).await {
            Ok(()) => bytes -= n,
            Err(e) if e.errno == Errno::EAGAIN && n > 1 => limit = n / 2,
            Err(e) => return Err(e.errno),
        }
    }
    Ok(())
}

pub(crate) async fn paced_stream_io(
    env: &Env,
    io: IoRequest,
    stream: ByteStream,
    len: u64,
) -> VResult<impl futures_util::Stream<Item = Result<Vec<u8>>> + use<>> {
    let credit = len.min(IO_SLICE);
    charge_slices(env, &io, credit).await?;
    let env = env.clone();
    Ok(futures_util::stream::try_unfold(
        (stream, credit),
        move |(mut stream, credit)| {
            let env = env.clone();
            let io = io.clone();
            async move {
                let Some(bytes) = stream.next().await.transpose()? else {
                    return Ok(None);
                };
                let n = bytes.len() as u64;
                let prepaid = credit.min(n);
                charge_slices(&env, &io, n - prepaid)
                    .await
                    .map_err(|e| Error::RustError(format!("{e:?}")))?;
                Ok(Some((bytes, (stream, credit - prepaid))))
            }
        },
    ))
}

async fn paced_stream(
    req: &Request,
    env: &Env,
    g: &Grant,
    write: bool,
    stream: ByteStream,
    len: u64,
) -> VResult<impl futures_util::Stream<Item = Result<Vec<u8>>> + use<>> {
    let io = IoRequest {
        batch_id: None,
        ns: g.ns.clone(),
        token: header(req, "X-Process-Token")?.ok_or(Errno::EACCES)?,
        token_is_hash: false,
        pid: None,
        write,
        bytes: 0,
        settle_admitted: false,
        instance_id: None,
    };
    paced_stream_io(env, io, stream, len).await
}

pub async fn gateway(mut req: Request, env: &Env) -> Result<Response> {
    match route(&mut req, env).await {
        Ok(r) => Ok(r),
        Err(e) => storage_do::volume_error(e.0),
    }
}
async fn route(req: &mut Request, env: &Env) -> VolResult<Response> {
    let path = req.path();
    if path == "/api/volumes/members-keys" {
        if req.method() != Method::Get {
            return Err(Errno::EINVAL.into());
        }
        return members_keys(req, env).await;
    }
    if path == "/api/volumes/rpc" && req.method() == Method::Post {
        if header(req, "Content-Length")?
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|n| n > w::CONTROL_BODY_MAX)
        {
            return Err(Errno::EFBIG.into());
        }
        let mut stream = req.stream().map_err(|_| Errno::EINVAL)?;
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(io)?;
            if buf.len() + chunk.len() > w::CONTROL_BODY_MAX {
                return Err(Errno::EFBIG.into());
            }
            buf.extend(chunk);
        }
        let rpc = w::Request::decode(&buf)?;
        let mut grant = verify_with_volume(req, env, Some(&rpc.volume.0)).await?;
        let destination = match &rpc.call {
            w::Operation::Fork { .. } if !grant.can_read || !grant.can_write => {
                return Err(Errno::EACCES.into());
            }
            w::Operation::Fork { request } => Some(request.new_volume.0.clone()),
            w::Operation::AttachRw {
                mode: cowtree::WriterMode::ForkOnBusy,
            } if grant.can_read && grant.can_write => Some(crate::auth::random_token()),
            _ => None,
        };
        if let Some(dest) = destination {
            match verify_with_volume(req, env, Some(&dest)).await {
                Ok(other)
                    if other.tenant == grant.tenant
                        && other.owner == grant.owner
                        && other.can_write
                        && other.scope.allows_volume(&dest, true) =>
                {
                    grant.fork_generation = other.volume_generation;
                    grant.fork_destination = Some(dest)
                }
                Err(Errno::EACCES) | Ok(_) if matches!(rpc.call, w::Operation::AttachRw { .. }) => {
                }
                Err(e) => return Err(e.into()),
                Ok(_) => return Err(Errno::EACCES.into()),
            }
        }
        let action = Action::Rpc(rpc.call);
        if !grant.permits(&rpc.volume, &action) {
            return Err(Errno::EACCES.into());
        }
        return storage(req, env, &grant, &rpc.volume, action).await;
    }
    let grant = verify(req, env).await?;
    let id = PackId(
        path.strip_prefix("/api/volumes/packs/")
            .ok_or(Errno::ENOENT)?
            .into(),
    );
    digest_from_hex(&id.0)?;
    let v = VolumeId(header(req, "X-OS-Volume")?.ok_or(Errno::EINVAL)?);
    if (req.method() == Method::Put && !grant.can_write)
        || (matches!(req.method(), Method::Get | Method::Head) && !grant.can_read)
        || !grant.scope.allows_volume(&v.0, req.method() == Method::Put)
    {
        return Err(Errno::EACCES.into());
    }
    match req.method() {
        Method::Put => upload(req, env, &grant, &v, &id).await,
        Method::Get | Method::Head => download(req, env, &grant, &v, &id).await,
        _ => Err(Errno::EINVAL.into()),
    }
}
async fn upload(
    req: &mut Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    p: &PackId,
) -> VolResult<Response> {
    let size = header(req, "Content-Length")?
        .ok_or(Errno::EINVAL)?
        .parse::<u64>()
        .map_err(|_| Errno::EINVAL)?;
    if size > w::PACK_MAX_BYTES as u64 {
        return Err(Errno::EFBIG.into());
    }
    let fence = |name| {
        header(req, name)?
            .ok_or(Errno::EINVAL)?
            .parse::<u64>()
            .map_err(|_| Errno::EINVAL)
    };
    let lease = w::Fence {
        incarnation: fence("X-OS-Incarnation")?,
        fence: fence("X-OS-Fence")?,
    };
    let begin: BeginReply = meta(
        req,
        env,
        g,
        v,
        Action::Begin {
            pack_id: p.clone(),
            size: size as u32,
            lease,
        },
    )
    .await?;
    let id = begin.id;
    let encryption = begin.encryption;
    let result: VolResult<Response> = async {
        let bucket = env.bucket("FILES").map_err(io)?;
        let key = pack_key(&g.tenant, p);
        let expected = digest_from_hex(&p.0)?;
        let hash = Rc::new(RefCell::new(Sha384::new()));
        let update = hash.clone();
        let input = req.stream().map_err(io)?;
        let stream = paced_stream(req, env, g, true, input, size)
            .await?
            .inspect_ok(move |chunk| update.borrow_mut().update(chunk));
        let object = bucket
            .put(&key, FixedLengthStream::wrap(stream, size))
            .sha384(expected.0.to_vec())
            .execute()
            .await
            .map_err(io)?;
        let actual: [u8; 48] = hash.take().finalize().into();
        if CasDigest(actual) != expected {
            return Err(Errno::EIO.into());
        }
        let (key_epoch, entries) =
            verified_entries(&bucket, &key, size as u32, &encryption).await?;
        storage(
            req,
            env,
            g,
            v,
            Action::Seal {
                pack_id: p.clone(),
                id: id.clone(),
                lease,
                key_epoch,
                entries,
                etag: object.ok_or(Errno::EIO)?.etag(),
            },
        )
        .await
    }
    .await;
    if result.is_err() {
        // SAFETY: Never call `bucket.delete(&key)` directly on the canonical `t/{t}/cas/{pack_id}`
        // key on upload error — another live writer or committed head may reference the same
        // immutable pack. Only release our reservation via `Action::Abandon` so DO-owned
        // reference-counted GC removes truly unreferenced objects safely.
        let _ = storage(
            req,
            env,
            g,
            v,
            Action::Abandon {
                pack_id: p.clone(),
                id,
            },
        )
        .await;
    }
    result
}
async fn range(bucket: &Bucket, key: &str, offset: u32, len: u32) -> VResult<worker::Object> {
    bucket
        .get(key)
        .range(worker::Range::OffsetWithLength {
            offset: offset.into(),
            length: len.into(),
        })
        .execute()
        .await
        .map_err(io)?
        .ok_or(Errno::EIO)
}
async fn range_bytes(bucket: &Bucket, key: &str, offset: u32, len: u32) -> VResult<Vec<u8>> {
    let obj = range(bucket, key, offset, len).await?;
    let bytes = obj.body().ok_or(Errno::EIO)?.bytes().await.map_err(io)?;
    if bytes.len() != len as usize {
        return Err(Errno::EIO);
    }
    Ok(bytes)
}
async fn verified_trailer(
    bucket: &Bucket,
    key: &str,
    size: u32,
) -> VResult<(u32, cowtree::KeyEpoch, Vec<PackIndexEntry>)> {
    let footer = size
        .checked_sub(PACK_FOOTER_BYTES as u32)
        .ok_or(Errno::EIO)?;
    let (len, sha) =
        decode_pack_footer(&range_bytes(bucket, key, footer, PACK_FOOTER_BYTES as u32).await?)?;
    let payload = footer.checked_sub(len).ok_or(Errno::EIO)?;
    let trailer =
        decode_pack_trailer_bytes(&range_bytes(bucket, key, payload, len).await?, sha, payload)?;
    Ok((payload, trailer.key_epoch, trailer.entries))
}
async fn verified_entries(
    bucket: &Bucket,
    key: &str,
    size: u32,
    encryption: &VolumeEncryptionMeta,
) -> VolResult<(cowtree::KeyEpoch, Vec<PackIndexEntry>)> {
    let (payload, key_epoch, entries) = verified_trailer(bucket, key, size).await?;
    // Enforce Wave E IND-CPA `COWP` v2 entry flags, `raw_len == 0`, payload bounds, and writer
    // `key_epoch` BEFORE streaming the payload back from R2 (`Action::Seal` also re-checks under
    // the authoritative DO SQLite lock).
    validate_pack_for_encryption(encryption, key_epoch, &entries)?;
    // The index authenticates locations. Independently authenticate the actual block content
    // before admitting those locations. Read the payload in a single streaming R2 request.
    let mut offset = 0;
    for e in &entries {
        if e.offset != offset || e.len == 0 {
            return Err(Errno::EIO.into());
        }
        offset = offset.checked_add(e.len).ok_or(Errno::EIO)?;
    }
    if offset != payload {
        return Err(Errno::EIO.into());
    }
    if payload > 0 {
        let obj = range(bucket, key, 0, payload).await?;
        let mut stream = obj.body().ok_or(Errno::EIO)?.stream().map_err(io)?;
        let (mut index, mut seen, mut block) = (0, 0usize, Sha384::new());
        while let Some(bytes) = stream.next().await {
            let bytes = bytes.map_err(io)?;
            let mut input = bytes.as_slice();
            while !input.is_empty() {
                let e = entries.get(index).ok_or(Errno::EIO)?;
                let n = input.len().min(e.len as usize - seen);
                block.update(&input[..n]);
                seen += n;
                input = &input[n..];
                if seen == e.len as usize {
                    let actual: [u8; 48] = std::mem::take(&mut block).finalize().into();
                    if CasDigest(actual) != e.digest {
                        return Err(Errno::EIO.into());
                    }
                    index += 1;
                    seen = 0;
                }
            }
        }
        if index != entries.len() || seen != 0 {
            return Err(Errno::EIO.into());
        }
    }
    Ok((key_epoch, entries))
}
async fn download(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    p: &PackId,
) -> VolResult<Response> {
    let requested_range = header(req, "Range")?;
    let size: u64 = meta(
        req,
        env,
        g,
        v,
        Action::Stat {
            pack_id: p.clone(),
            read: req.method() == Method::Get,
            range: requested_range.clone(),
        },
    )
    .await?;
    let headers = Headers::new();
    headers.set("Accept-Ranges", "bytes").map_err(io)?;
    headers
        .set("Content-Type", "application/octet-stream")
        .map_err(io)?;
    headers.set("ETag", &format!("\"{}\"", p.0)).map_err(io)?;
    let (start, len, status) = if let Some(r) = requested_range {
        let Some((a, b)) = os_core::byte_range(&r, size) else {
            headers
                .set("Content-Range", &format!("bytes */{size}"))
                .map_err(io)?;
            return Ok(Response::empty()
                .map_err(io)?
                .with_headers(headers)
                .with_status(416));
        };
        headers
            .set("Content-Range", &format!("bytes {a}-{b}/{size}"))
            .map_err(io)?;
        (a, b - a + 1, 206)
    } else {
        (0, size, 200)
    };
    headers
        .set("Content-Length", &len.to_string())
        .map_err(io)?;
    let body = if req.method() == Method::Head {
        if header(req, "X-OS-Verify-Trailer")?.as_deref() == Some("1") {
            verified_trailer(
                &env.bucket("FILES").map_err(io)?,
                &pack_key(&g.tenant, p),
                size as u32,
            )
            .await?;
        }
        Response::empty().map_err(io)?
    } else {
        let object = range(
            &env.bucket("FILES").map_err(io)?,
            &pack_key(&g.tenant, p),
            start as u32,
            len as u32,
        )
        .await?;
        let input = object.body().ok_or(Errno::EIO)?.stream().map_err(io)?;
        Response::from_stream(paced_stream(req, env, g, false, input, len).await?).map_err(io)?
    };
    Ok(body.with_status(status).with_headers(headers))
}
