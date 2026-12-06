//! /dev/snd's driver: a live sound. Its maker writes it, sending its microphone through
//! Realtime (`SND_PUBLISH`, on a descriptor that writes it), for as long as that descriptor is
//! kept (`lease`) and open: closed, the sound ends. Whoever may read it hears it (`SND_LISTEN`,
//! then `SND_ANSWER`).
//!
//! All live audio frames are end-to-end encrypted via RFC 9605 SFrame cipher suite `0x0005`
//! (`AES_256_GCM_SHA512_128`) using `RTCRtpScriptTransform`. The server persists only public
//! SFrame metadata (`stream_id`, publisher `ml_dsa_87_pk_b64`, `key_epoch`, `sframe_suite`) and
//! relays authenticated ML-KEM-1024 / ML-DSA-87 key-distribution envelopes over `/api/events`
//! while enforcing `/dev/snd` POSIX mode & ACL read permissions. The server never sees SFrame
//! sender keys or plaintext audio.
use super::{Request, SOUND_IDLE, realtime, version};
use crate::auth;
use crate::db::{Db, Device, Told};
use abi::{Errno, Error};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use os_core::permissions::{Identity, Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha384};

type Result<T> = std::result::Result<T, Error>;

/// Mandatory RFC 9605 SFrame cipher suite (`AES_256_GCM_SHA512_128`).
pub const SFRAME_SUITE_AES_256_GCM_SHA512_128: &str = "0x0005";
/// Maximum serialized byte size of an `/api/events` SFrame signaling message (32 KiB).
pub const SFRAME_EVENT_MAX_BYTES: usize = 32 * 1024;
/// Exact byte lengths for CNSA 2.0 ML-DSA-87 + ML-KEM-1024 SFrame key-distribution fields.
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ML_DSA_87_SIG_LEN: usize = 4627;
pub const ML_KEM_1024_PK_LEN: usize = 1568;
pub const ML_KEM_1024_CT_LEN: usize = 1568;
pub const GRANT_WRAP_IV_LEN: usize = 12;
pub const GRANT_WRAPPED_KEY_LEN: usize = 48; // 32B base_key + 16B AES-256-GCM tag
pub const GRANT_NONCE_MIN_LEN: usize = 16;
pub const GRANT_NONCE_MAX_LEN: usize = 64;
pub const ROUTE_ID_HEX_LEN: usize = 32;

/// Public RFC 9605 SFrame metadata pinned on a live `/dev/snd/*` device row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SFrameMeta {
    pub stream_id: String,
    pub ml_dsa_87_pk_b64: String,
    pub key_epoch: u64,
    pub sframe_suite: String,
}

/// Validated `sframe_key_req` event sent by a listener over `/api/events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SFrameKeyReq {
    pub stream_id: String,
    pub listener_id: String,
    pub ml_kem_1024_pk_b64: String,
    pub req_nonce_b64: String,
}

/// Server-authorized metadata attached when forwarding `sframe_key_req` to the publisher.
#[derive(Clone, Debug)]
pub struct AuthorizedKeyReq {
    pub device: Device,
    pub sframe: SFrameMeta,
    pub requester_uid: u32,
    pub requester_user: String,
    pub is_guest: bool,
    pub key_binding: &'static str,
    pub enrolled_ml_kem_1024_pk_sha384: Option<String>,
}

/// Validated `sframe_key_grant` event sent by a publisher over `/api/events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SFrameKeyGrant {
    pub stream_id: String,
    pub listener_id: String,
    pub route_id: String,
    pub key_epoch: u64,
    pub kid: String,
    pub req_nonce_b64: String,
    pub kem_ct_b64: String,
    pub wrap_iv_b64: String,
    pub wrapped_key_b64: String,
    pub sig_b64: String,
}

/// Validated `sframe_rekey` event sent by a publisher over `/api/events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SFrameRekey {
    pub stream_id: String,
    pub key_epoch: u64,
    pub reason: Option<String>,
}

fn valid_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn valid_stream_id_for_device(stream_id: &str, device_name: &str) -> bool {
    valid_id(stream_id, 256)
        && (stream_id == device_name
            || stream_id
                .strip_prefix(device_name)
                .and_then(|rest| rest.strip_prefix('#'))
                .is_some_and(|suffix| {
                    !suffix.is_empty()
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                }))
}

fn decode_b64url_range(value: &str, min_len: usize, max_len: usize, label: &str) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > max_len.saturating_mul(2) {
        return Err(Error::because(
            Errno::EINVAL,
            format!("invalid {label} base64url length"),
        ));
    }
    let raw = URL_SAFE_NO_PAD.decode(value).map_err(|_| {
        Error::because(
            Errno::EINVAL,
            format!("invalid canonical unpadded base64url for {label}"),
        )
    })?;
    if raw.len() < min_len || raw.len() > max_len {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "invalid {label} length: expected {min_len}..={max_len} bytes, got {}",
                raw.len()
            ),
        ));
    }
    Ok(raw)
}

fn decode_b64url_exact_len(value: &str, expected: usize, label: &str) -> Result<Vec<u8>> {
    decode_b64url_range(value, expected, expected, label)
}

fn valid_canonical_decimal_u64(value: &str) -> bool {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if value.len() > 1 && value.starts_with('0') {
        return false;
    }
    value.parse::<u64>().is_ok()
}

fn valid_route_id(value: &str) -> bool {
    value.len() == ROUTE_ID_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha384_hex(bytes: &[u8]) -> String {
    let digest = Sha384::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Validate mandatory RFC 9605 SFrame `0x0005` metadata from `SND_PUBLISH` `arg["sframe"]`.
///
/// Fails closed if `sframe` is absent, specifies a cipher suite other than `"0x0005"`,
/// supplies a malformed ML-DSA-87 public key (must be canonical unpadded base64url, 2592B),
/// or attempts to bind a `stream_id` outside `device_name` (`<device>` or `<device>#<id>`).
pub fn parse_sframe_meta(arg: &Value, device_name: &str) -> Result<SFrameMeta> {
    let obj = arg.get("sframe").and_then(Value::as_object).ok_or_else(|| {
        Error::because(
            Errno::EINVAL,
            "live sound publish requires RFC 9605 SFrame 0x0005 metadata",
        )
    })?;
    parse_sframe_object(obj, device_name)
}

fn parse_sframe_object(
    obj: &serde_json::Map<String, Value>,
    device_name: &str,
) -> Result<SFrameMeta> {
    let suite = obj
        .get("sframe_suite")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "sframe.sframe_suite is required"))?;
    if suite != SFRAME_SUITE_AES_256_GCM_SHA512_128 {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "unsupported SFrame cipher suite {suite}; only {SFRAME_SUITE_AES_256_GCM_SHA512_128} is supported"
            ),
        ));
    }
    let stream_id = match obj.get("stream_id") {
        None => device_name.to_string(),
        Some(v) => v
            .as_str()
            .filter(|s| valid_stream_id_for_device(s, device_name))
            .map(str::to_string)
            .ok_or_else(|| {
                Error::because(
                    Errno::EINVAL,
                    "sframe.stream_id must match device path or <device>#<session_id>",
                )
            })?,
    };
    let ml_dsa_87_pk_b64 = obj
        .get("ml_dsa_87_pk_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "sframe.ml_dsa_87_pk_b64 is required"))?;
    decode_b64url_exact_len(ml_dsa_87_pk_b64, ML_DSA_87_PK_LEN, "ml_dsa_87_pk_b64")?;
    let key_epoch = obj
        .get("key_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            Error::because(
                Errno::EINVAL,
                "sframe.key_epoch must be a non-negative integer",
            )
        })?;
    Ok(SFrameMeta {
        stream_id,
        ml_dsa_87_pk_b64: ml_dsa_87_pk_b64.to_string(),
        key_epoch,
        sframe_suite: SFRAME_SUITE_AES_256_GCM_SHA512_128.to_string(),
    })
}

/// Extract and validate pinned SFrame metadata from a live `/dev/snd/*` `Device`.
pub fn sframe_meta(device: &Device) -> Option<SFrameMeta> {
    let media: Value = serde_json::from_str(device.media.as_deref()?).ok()?;
    let obj = media.get("sframe")?.as_object()?;
    parse_sframe_object(obj, &device.name).ok()
}

/// Extract the publishing descriptor's `(sid, ns)` from a live `/dev/snd/*` `Device`.
pub fn media_publisher(device: &Device) -> Option<(String, Option<String>)> {
    let media: Value = serde_json::from_str(device.media.as_deref()?).ok()?;
    let sid = media.get("sid")?.as_str()?.to_string();
    let ns = media
        .get("ns")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some((sid, ns))
}

/// Whether an `/api/events` WebSocket attachment belongs to the active publisher of `device`.
pub fn is_publisher_socket(
    device: &Device,
    uid: Option<u32>,
    sid: Option<&str>,
    ns: Option<&str>,
) -> bool {
    if uid != Some(device.owner) {
        return false;
    }
    let Some((media_sid, media_ns)) = media_publisher(device) else {
        return false;
    };
    if sid == Some(media_sid.as_str()) {
        return true;
    }
    media_sid.starts_with("proc ")
        && media_ns.is_some()
        && media_ns.as_deref() == ns
}

/// Look up a live `/dev/snd/*` device by exact `device.name` or exact `sframe.stream_id`.
pub fn find_live_by_stream(db: &Db, stream_id: &str) -> Option<Device> {
    if !valid_id(stream_id, 256) || !stream_id.starts_with("/dev/snd/") {
        return None;
    }
    let dev_path = stream_id.split_once('#').map_or(stream_id, |(d, _)| d);
    let device = db.device(dev_path)?;
    if device.media.is_none() {
        return None;
    }
    let meta = sframe_meta(&device)?;
    if meta.stream_id == stream_id || device.name == stream_id {
        Some(device)
    } else {
        None
    }
}

/// Advance `sframe.key_epoch` strictly monotonically for post-revocation secrecy.
pub fn update_key_epoch(db: &mut Db, device_name: &str, new_epoch: u64) -> Result<SFrameMeta> {
    let mut device = db.device(device_name).ok_or(Errno::ENXIO)?;
    let mut media: Value = device
        .media
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .ok_or_else(|| Error::because(Errno::ENODATA, format!("{device_name}: not live")))?;
    let mut current = sframe_meta(&device)
        .ok_or_else(|| Error::because(Errno::EINVAL, "live sound is missing SFrame metadata"))?;
    if new_epoch <= current.key_epoch {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "sframe key_epoch must strictly increase ({new_epoch} <= {})",
                current.key_epoch
            ),
        ));
    }
    current.key_epoch = new_epoch;
    media["sframe"] = json!(&current);
    device.media = Some(media.to_string());
    db.set_device(&device, auth::now());
    Ok(current)
}

/// Notify the publisher's `/api/events` namespace that permissions or ACLs changed on `path`
/// so the publisher immediately rotates to `key_epoch + 1` (post-revocation secrecy).
/// Returns the staged `(namespace, payload)` when a live sound publisher was notified.
pub fn notify_acl_changed(db: &mut Db, path: &str) -> Option<(String, Value)> {
    if !path.starts_with("/dev/snd/") {
        return None;
    }
    let device = db.device(path)?;
    let meta = sframe_meta(&device)?;
    let (_, Some(ns)) = media_publisher(&device)? else {
        return None;
    };
    let payload = json!({
        "type": "sframe_acl_changed",
        "device": device.name,
        "stream_id": meta.stream_id,
        "key_epoch": meta.key_epoch,
    });
    db.tell(Told::Namespace(ns.clone()), payload.clone());
    Some((ns, payload))
}

/// Validate an inbound `sframe_key_req` JSON frame from `/api/events`.
pub fn validate_sframe_key_req(msg: &Value) -> Result<SFrameKeyReq> {
    if msg.get("type").and_then(Value::as_str) != Some("sframe_key_req") {
        return Err(Error::because(Errno::EINVAL, "expected type sframe_key_req"));
    }
    let stream_id = msg
        .get("stream_id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s, 256) && s.starts_with("/dev/snd/"))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_key_req stream_id"))?;
    let listener_id = msg
        .get("listener_id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s, 128))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_key_req listener_id"))?;
    let ml_kem_1024_pk_b64 = msg
        .get("ml_kem_1024_pk_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing ml_kem_1024_pk_b64"))?;
    decode_b64url_exact_len(ml_kem_1024_pk_b64, ML_KEM_1024_PK_LEN, "ml_kem_1024_pk_b64")?;
    let req_nonce_b64 = msg
        .get("req_nonce_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing req_nonce_b64"))?;
    decode_b64url_range(
        req_nonce_b64,
        GRANT_NONCE_MIN_LEN,
        GRANT_NONCE_MAX_LEN,
        "req_nonce_b64",
    )?;
    Ok(SFrameKeyReq {
        stream_id: stream_id.to_string(),
        listener_id: listener_id.to_string(),
        ml_kem_1024_pk_b64: ml_kem_1024_pk_b64.to_string(),
        req_nonce_b64: req_nonce_b64.to_string(),
    })
}

/// Authorize a listener's `sframe_key_req` against `/dev/snd` POSIX mode/ACL read permissions
/// and classify whether the presented ML-KEM-1024 key matches the user's enrolled key.
pub fn authorize_key_req(
    db: &Db,
    who: &Identity,
    req: &SFrameKeyReq,
) -> std::result::Result<AuthorizedKeyReq, String> {
    let device = find_live_by_stream(db, &req.stream_id)
        .ok_or_else(|| format!("{}: No such live sound stream", req.stream_id))?;
    // Enforce identical directory traversal + POSIX mode + POSIX ACL READ check as `follow`.
    super::followed(db, who, &device.name)?;
    let sframe = sframe_meta(&device)
        .ok_or_else(|| format!("{}: live sound is missing SFrame metadata", device.name))?;
    let is_guest = is_guest_id(who.id);
    let enrolled_pk = if is_guest {
        None
    } else {
        db.user_pqc_keys(who.id)
            .and_then(|row| row.ml_kem_1024_pk_b64)
            .filter(|pk| !pk.is_empty())
    };
    let (key_binding, enrolled_sha) = if is_guest {
        ("guest_ephemeral", None)
    } else if let Some(ref enrolled) = enrolled_pk {
        let sha = URL_SAFE_NO_PAD
            .decode(enrolled)
            .ok()
            .map(|raw| sha384_hex(&raw));
        let binding = if auth::ct_eq_secret(req.ml_kem_1024_pk_b64.as_bytes(), enrolled.as_bytes()) {
            "enrolled"
        } else {
            "session_ephemeral"
        };
        (binding, sha)
    } else {
        ("session_ephemeral", None)
    };
    Ok(AuthorizedKeyReq {
        device,
        sframe,
        requester_uid: who.id,
        requester_user: db.username(who.id),
        is_guest,
        key_binding,
        enrolled_ml_kem_1024_pk_sha384: enrolled_sha,
    })
}

/// Validate an inbound `sframe_key_grant` JSON frame from `/api/events`.
pub fn validate_sframe_key_grant(msg: &Value) -> Result<SFrameKeyGrant> {
    if msg.get("type").and_then(Value::as_str) != Some("sframe_key_grant") {
        return Err(Error::because(
            Errno::EINVAL,
            "expected type sframe_key_grant",
        ));
    }
    if msg.get("sframe_suite").and_then(Value::as_str) != Some(SFRAME_SUITE_AES_256_GCM_SHA512_128)
    {
        return Err(Error::because(
            Errno::EINVAL,
            "sframe_key_grant requires sframe_suite 0x0005",
        ));
    }
    let stream_id = msg
        .get("stream_id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s, 256) && s.starts_with("/dev/snd/"))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_key_grant stream_id"))?;
    let listener_id = msg
        .get("listener_id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s, 128))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_key_grant listener_id"))?;
    let route_id = msg
        .get("route_id")
        .and_then(Value::as_str)
        .filter(|s| valid_route_id(s))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_key_grant route_id"))?;
    let key_epoch = msg
        .get("key_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_key_grant key_epoch"))?;
    let kid = msg
        .get("kid")
        .and_then(Value::as_str)
        .filter(|s| valid_canonical_decimal_u64(s))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid canonical decimal kid"))?;
    let req_nonce_b64 = msg
        .get("req_nonce_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing req_nonce_b64"))?;
    decode_b64url_range(
        req_nonce_b64,
        GRANT_NONCE_MIN_LEN,
        GRANT_NONCE_MAX_LEN,
        "req_nonce_b64",
    )?;
    let kem_ct_b64 = msg
        .get("kem_ct_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing kem_ct_b64"))?;
    decode_b64url_exact_len(kem_ct_b64, ML_KEM_1024_CT_LEN, "kem_ct_b64")?;
    let wrap_iv_b64 = msg
        .get("wrap_iv_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing wrap_iv_b64"))?;
    decode_b64url_exact_len(wrap_iv_b64, GRANT_WRAP_IV_LEN, "wrap_iv_b64")?;
    let wrapped_key_b64 = msg
        .get("wrapped_key_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing wrapped_key_b64"))?;
    decode_b64url_exact_len(wrapped_key_b64, GRANT_WRAPPED_KEY_LEN, "wrapped_key_b64")?;
    let sig_b64 = msg
        .get("sig_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::because(Errno::EINVAL, "missing sig_b64"))?;
    decode_b64url_exact_len(sig_b64, ML_DSA_87_SIG_LEN, "sig_b64")?;
    Ok(SFrameKeyGrant {
        stream_id: stream_id.to_string(),
        listener_id: listener_id.to_string(),
        route_id: route_id.to_string(),
        key_epoch,
        kid: kid.to_string(),
        req_nonce_b64: req_nonce_b64.to_string(),
        kem_ct_b64: kem_ct_b64.to_string(),
        wrap_iv_b64: wrap_iv_b64.to_string(),
        wrapped_key_b64: wrapped_key_b64.to_string(),
        sig_b64: sig_b64.to_string(),
    })
}

/// Validate an inbound `sframe_rekey` JSON frame from `/api/events`.
pub fn validate_sframe_rekey(msg: &Value) -> Result<SFrameRekey> {
    if msg.get("type").and_then(Value::as_str) != Some("sframe_rekey") {
        return Err(Error::because(Errno::EINVAL, "expected type sframe_rekey"));
    }
    let stream_id = msg
        .get("stream_id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s, 256) && s.starts_with("/dev/snd/"))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_rekey stream_id"))?;
    let key_epoch = msg
        .get("key_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_rekey key_epoch"))?;
    let reason = match msg.get("reason") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|r| valid_id(r, 64))
                .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_rekey reason"))?;
            Some(s.to_string())
        }
    };
    Ok(SFrameRekey {
        stream_id: stream_id.to_string(),
        key_epoch,
        reason,
    })
}

/// What reading a sound tells: whose it is, whether it is live, its pinned RFC 9605 SFrame
/// public metadata, and, if a voice, whose and in which presentation.
pub fn read(db: &Db, device: &Device) -> Value {
    let media: Value = device
        .media
        .as_deref()
        .and_then(|media| serde_json::from_str(media).ok())
        .unwrap_or_default();
    json!({
        "device": device.name,
        "owner": db.username(device.owner),
        "live": device.media.is_some(),
        "presentation": media["for"],
        "speaker": media["speaker"],
        "version": version(device),
        "sframe": sframe_meta(device),
    })
}

/// The descriptor `fd` of `sid` closed: if it sends the sound `device`, or would have, being
/// one that writes it before any sends it, the sound ends.
pub fn closed(db: &mut Db, sid: &str, fd: u32, device: &str) {
    let unsent = db
        .device(device)
        .is_some_and(|device| device.media.is_none())
        && db.fd(sid, fd).is_some_and(|found| found.writes());
    if unsent || super::writer(db, device) == Some((sid.to_string(), fd)) {
        super::hangup(db, device, true);
    }
}

/// A sound hung up keeps nothing beyond its row.
pub fn hangup(_db: &mut Db, _name: &str) {}

/// Whether `request` may send the sound: a descriptor that writes it, which no other sends.
pub fn may_publish(request: &Request) -> Result<()> {
    if !request.writes() {
        return Err(Errno::EBADF.into());
    }
    if request.device.media.is_some() {
        return Err(Error::because(Errno::EBUSY, "the sound is sent already"));
    }
    Ok(())
}

/// The sound sent, as Realtime's `session` carries it, through `request`'s descriptor: it lasts
/// while that one is kept. Persists mandatory pinned RFC 9605 SFrame `0x0005` metadata.
pub fn published(
    db: &mut Db,
    request: &Request,
    session: &str,
    sframe: SFrameMeta,
) -> Result<Value> {
    let mut device = db.device(&request.device.name).ok_or(Errno::ENXIO)?;
    if device.media.is_some() {
        return Err(Error::because(Errno::EBUSY, "the sound is sent already"));
    }
    let mut media = json!({
        "session": session,
        "track": realtime::TRACK,
        "sid": request.sid,
        "fd": request.fd,
        "sframe": &sframe,
    });
    if !request.ns.is_empty() {
        media["ns"] = json!(request.ns);
    }
    device.media = Some(media.to_string());
    db.set_device(&device, auth::now());
    db.set_expiry("device", &device.name, auth::now() + SOUND_IDLE);
    db.started_sound(&device.name);
    Ok(json!({
        "device": device.name,
        "version": version(&device),
        "sframe": sframe,
    }))
}

/// What a listener pulls of the sound `device`: Realtime's session, track, and mandatory pinned
/// RFC 9605 SFrame `0x0005` metadata (fails closed if a live device lacks valid SFrame metadata).
pub fn heard(device: &Device) -> Result<(String, String, SFrameMeta)> {
    let media: Value = device
        .media
        .as_deref()
        .and_then(|media| serde_json::from_str(media).ok())
        .ok_or_else(|| Error::because(Errno::ENODATA, format!("{}: not live yet", device.name)))?;
    let session = media["session"].as_str().unwrap_or_default().to_string();
    let track = media["track"]
        .as_str()
        .unwrap_or(realtime::TRACK)
        .to_string();
    let sframe = sframe_meta(device).ok_or_else(|| {
        Error::because(
            Errno::EINVAL,
            format!("{}: missing or invalid RFC 9605 SFrame 0x0005 metadata", device.name),
        )
    })?;
    Ok((session, track, sframe))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::db::UserPqcKeys;
    use os_core::acl::Acl;
    use os_core::permissions::{GUEST, Node, READ};
    use std::collections::{BTreeMap, BTreeSet};

    fn fake_b64(len: usize, fill: u8) -> String {
        URL_SAFE_NO_PAD.encode(vec![fill; len])
    }

    fn setup_sound(mode: u16) -> (Db, Device, SFrameMeta) {
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o755));
        db.set_node("/dev", &Node::directory(0, 0, 0o755));
        db.set_node("/dev/snd", &Node::directory(0, 0, 0o755));
        crate::test_sql::user(&mut db, 1001, "alice");
        crate::test_sql::user(&mut db, 1002, "bob");
        crate::test_sql::user(&mut db, GUEST, "guest");

        let mut node = Node::file(1001, 1001, mode, String::new(), 0);
        node.file = None;
        node.rdev = Some("snd".into());
        db.set_node("/dev/snd/alice", &node);
        let dev = Device {
            name: "/dev/snd/alice".into(),
            owner: 1001,
            path: String::new(),
            media: None,
        };
        db.set_device(&dev, 100);
        let meta = SFrameMeta {
            stream_id: "/dev/snd/alice#sess01".into(),
            ml_dsa_87_pk_b64: fake_b64(ML_DSA_87_PK_LEN, 0x42),
            key_epoch: 0,
            sframe_suite: SFRAME_SUITE_AES_256_GCM_SHA512_128.into(),
        };
        let req = Request {
            device: dev.clone(),
            node,
            sid: "pub-sid-1".into(),
            fd: 3,
            flags: abi::O_WRONLY,
            ns: "user:1001".into(),
            credential: None,
            fs_auth: None,
        };
        let out = published(&mut db, &req, "cf-sess-1", meta.clone()).unwrap();
        assert_eq!(out["device"], "/dev/snd/alice");
        assert_eq!(out["sframe"]["stream_id"], "/dev/snd/alice#sess01");
        assert_eq!(out["sframe"]["sframe_suite"], "0x0005");
        let saved = db.device("/dev/snd/alice").unwrap();
        (db, saved, meta)
    }

    fn ident(uid: u32) -> Identity {
        Identity {
            id: uid,
            group: uid,
            groups: BTreeSet::from([uid]),
        }
    }

    #[test]
    fn parse_sframe_meta_enforces_suite_key_len_and_stream_scope() {
        let valid_pk = fake_b64(ML_DSA_87_PK_LEN, 0x11);
        let ok = parse_sframe_meta(
            &json!({
                "sframe": {
                    "stream_id": "/dev/snd/alice#abc_123-Z",
                    "ml_dsa_87_pk_b64": valid_pk,
                    "key_epoch": 0,
                    "sframe_suite": "0x0005"
                }
            }),
            "/dev/snd/alice",
        )
        .unwrap();
        assert_eq!(ok.stream_id, "/dev/snd/alice#abc_123-Z");
        assert_eq!(ok.key_epoch, 0);

        // Omitted stream_id defaults to device name.
        let defaulted = parse_sframe_meta(
            &json!({
                "sframe": {
                    "ml_dsa_87_pk_b64": valid_pk,
                    "key_epoch": 3,
                    "sframe_suite": "0x0005"
                }
            }),
            "/dev/snd/alice",
        )
        .unwrap();
        assert_eq!(defaulted.stream_id, "/dev/snd/alice");
        assert_eq!(defaulted.key_epoch, 3);

        // Missing sframe metadata fails closed.
        assert_eq!(parse_sframe_meta(&json!({}), "/dev/snd/alice").unwrap_err().errno, Errno::EINVAL);
        // Wrong cipher suite fails closed.
        assert_eq!(
            parse_sframe_meta(
                &json!({ "sframe": { "ml_dsa_87_pk_b64": valid_pk, "key_epoch": 0, "sframe_suite": "0x0004" } }),
                "/dev/snd/alice",
            )
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        // Wrong key length fails closed.
        assert_eq!(
            parse_sframe_meta(
                &json!({ "sframe": { "ml_dsa_87_pk_b64": fake_b64(32, 1), "key_epoch": 0, "sframe_suite": "0x0005" } }),
                "/dev/snd/alice",
            )
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        // Padded base64 fails closed.
        let padded = format!("{valid_pk}=");
        assert_eq!(
            parse_sframe_meta(
                &json!({ "sframe": { "ml_dsa_87_pk_b64": padded, "key_epoch": 0, "sframe_suite": "0x0005" } }),
                "/dev/snd/alice",
            )
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        // Cross-device stream_id hijacking fails closed.
        for bad_id in ["/dev/snd/bob", "/dev/snd/alice2", "/dev/snd/alice#", "/dev/snd/alice#bad/id"] {
            assert_eq!(
                parse_sframe_meta(
                    &json!({ "sframe": { "stream_id": bad_id, "ml_dsa_87_pk_b64": valid_pk, "key_epoch": 0, "sframe_suite": "0x0005" } }),
                    "/dev/snd/alice",
                )
                .unwrap_err()
                .errno,
                Errno::EINVAL,
                "expected hijack rejection for {bad_id}"
            );
        }
    }

    #[test]
    fn published_read_heard_and_monotonic_epoch_rekey() {
        let (mut db, saved, meta) = setup_sound(0o666);
        let view = read(&db, &saved);
        assert_eq!(view["live"], true);
        assert_eq!(view["sframe"]["ml_dsa_87_pk_b64"], meta.ml_dsa_87_pk_b64);
        assert_eq!(view["sframe"]["stream_id"], "/dev/snd/alice#sess01");
        let (sess, track, got_meta) = heard(&saved).unwrap();
        assert_eq!(sess, "cf-sess-1");
        assert_eq!(track, realtime::TRACK);
        assert_eq!(got_meta, meta);

        // Lookup works by both device path and unique stream_id.
        assert!(find_live_by_stream(&db, "/dev/snd/alice").is_some());
        assert!(find_live_by_stream(&db, "/dev/snd/alice#sess01").is_some());
        assert!(find_live_by_stream(&db, "/dev/snd/alice#other").is_none());

        // Epoch advances strictly monotonically.
        assert_eq!(update_key_epoch(&mut db, "/dev/snd/alice", 0).unwrap_err().errno, Errno::EINVAL);
        let e1 = update_key_epoch(&mut db, "/dev/snd/alice", 1).unwrap();
        assert_eq!(e1.key_epoch, 1);
        assert_eq!(update_key_epoch(&mut db, "/dev/snd/alice", 1).unwrap_err().errno, Errno::EINVAL);
        let e2 = update_key_epoch(&mut db, "/dev/snd/alice", 2).unwrap();
        assert_eq!(e2.key_epoch, 2);

        // Legacy device without sframe metadata fails closed on heard().
        let legacy = Device {
            name: "/dev/snd/legacy".into(),
            owner: 1001,
            path: String::new(),
            media: Some(json!({ "session": "s", "track": "voice", "sid": "x", "fd": 3 }).to_string()),
        };
        assert_eq!(heard(&legacy).unwrap_err().errno, Errno::EINVAL);
    }

    #[test]
    fn authorize_key_req_enforces_posix_mode_acl_and_enrolled_key_binding() {
        let (mut db, saved, _) = setup_sound(0o666);
        let bob_enrolled = fake_b64(ML_KEM_1024_PK_LEN, 0x77);
        let bob_ephem = fake_b64(ML_KEM_1024_PK_LEN, 0x88);
        let nonce = fake_b64(32, 0xaa);
        db.set_user_pqc_keys(&UserPqcKeys {
            uid: 1002,
            user_id: "u-00000000000000000000000000001002".into(),
            key_version: 1,
            kdf_json: None,
            recovery_salt_b64: None,
            auth_pk_b64: None,
            recovery_pk_b64: None,
            ml_kem_1024_pk_b64: Some(bob_enrolled.clone()),
            ml_dsa_87_pk_b64: None,
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: false,
            updated_at: 100,
        });

        // Authenticated listener using enrolled ML-KEM-1024 key.
        let req_enrolled = validate_sframe_key_req(&json!({
            "type": "sframe_key_req",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "bob-tab-1",
            "ml_kem_1024_pk_b64": bob_enrolled,
            "req_nonce_b64": nonce,
        }))
        .unwrap();
        let auth_ok = authorize_key_req(&db, &ident(1002), &req_enrolled).unwrap();
        assert_eq!(auth_ok.key_binding, "enrolled");
        assert!(!auth_ok.is_guest);
        assert!(auth_ok.enrolled_ml_kem_1024_pk_sha384.is_some());

        // Authenticated listener using per-session ephemeral ML-KEM-1024 key.
        let req_ephem = validate_sframe_key_req(&json!({
            "type": "sframe_key_req",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "bob-tab-2",
            "ml_kem_1024_pk_b64": bob_ephem,
            "req_nonce_b64": nonce,
        }))
        .unwrap();
        let auth_ephem = authorize_key_req(&db, &ident(1002), &req_ephem).unwrap();
        assert_eq!(auth_ephem.key_binding, "session_ephemeral");
        assert!(!auth_ephem.is_guest);

        // Anonymous guest permitted on 0666 stream with guest_ephemeral binding.
        let guest_auth = authorize_key_req(&db, &ident(GUEST), &req_ephem).unwrap();
        assert_eq!(guest_auth.key_binding, "guest_ephemeral");
        assert!(guest_auth.is_guest);

        // Restrict device to 0600 -> both bob and guest are denied!
        let mut node = db.node("/dev/snd/alice").unwrap();
        node.mode = 0o600;
        db.set_node("/dev/snd/alice", &node);
        assert!(authorize_key_req(&db, &ident(GUEST), &req_ephem).is_err());
        assert!(authorize_key_req(&db, &ident(1002), &req_enrolled).is_err());
        // Owner alice still allowed.
        assert!(authorize_key_req(&db, &ident(1001), &req_ephem).is_ok());

        // Grant POSIX ACL read to bob (group mode bits carry the ACL mask) -> bob allowed, guest denied!
        node.mode = 0o640;
        node.acl = Some(Acl {
            group: 0,
            users: BTreeMap::from([(1002, READ)]),
            groups: BTreeMap::new(),
        });
        db.set_node("/dev/snd/alice", &node);
        assert!(authorize_key_req(&db, &ident(1002), &req_enrolled).is_ok());
        assert!(authorize_key_req(&db, &ident(GUEST), &req_ephem).is_err());

        // Revoke bob's POSIX ACL entry -> bob denied again!
        node.acl = None;
        node.mode = 0o600;
        db.set_node("/dev/snd/alice", &node);
        assert!(authorize_key_req(&db, &ident(1002), &req_enrolled).is_err());

        // Publisher socket check rejects unrelated users/sessions.
        assert!(is_publisher_socket(&saved, Some(1001), Some("pub-sid-1"), Some("user:1001")));
        assert!(!is_publisher_socket(&saved, Some(1002), Some("pub-sid-1"), Some("user:1002")));
        assert!(!is_publisher_socket(&saved, Some(1001), Some("other-sid"), Some("user:1001")));

        // notify_acl_changed stages sframe_acl_changed to publisher's namespace (and ignores non-snd paths).
        assert!(notify_acl_changed(&mut db, "/tmp/other").is_none());
        let (ns, payload) = notify_acl_changed(&mut db, "/dev/snd/alice").expect("acl notice");
        assert_eq!(ns, "user:1001");
        assert_eq!(payload["type"], "sframe_acl_changed");
        assert_eq!(payload["device"], "/dev/snd/alice");
        assert_eq!(payload["stream_id"], "/dev/snd/alice#sess01");
    }

    #[test]
    fn validate_sframe_key_grant_checks_canonical_fields_and_lengths() {
        let base = json!({
            "type": "sframe_key_grant",
            "sframe_suite": "0x0005",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "bob-1",
            "route_id": "0123456789abcdef0123456789abcdef",
            "key_epoch": 1,
            "kid": "291",
            "req_nonce_b64": fake_b64(32, 1),
            "kem_ct_b64": fake_b64(ML_KEM_1024_CT_LEN, 2),
            "wrap_iv_b64": fake_b64(GRANT_WRAP_IV_LEN, 3),
            "wrapped_key_b64": fake_b64(GRANT_WRAPPED_KEY_LEN, 4),
            "sig_b64": fake_b64(ML_DSA_87_SIG_LEN, 5),
        });
        assert!(validate_sframe_key_grant(&base).is_ok());

        for (field, bad) in [
            ("sframe_suite", json!("0x0004")),
            ("kid", json!("01")),
            ("kid", json!("18446744073709551616")),
            ("route_id", json!("UPPERCASE0123456789abcdef0123456")),
            ("kem_ct_b64", json!(fake_b64(ML_KEM_1024_CT_LEN - 1, 2))),
            ("wrap_iv_b64", json!(fake_b64(16, 3))),
            ("wrapped_key_b64", json!(fake_b64(32, 4))),
            ("sig_b64", json!(fake_b64(100, 5))),
            ("req_nonce_b64", json!(fake_b64(8, 1))),
        ] {
            let mut mutated = base.clone();
            mutated[field] = bad;
            assert_eq!(
                validate_sframe_key_grant(&mutated).unwrap_err().errno,
                Errno::EINVAL,
                "expected rejection when mutating {field}"
            );
        }
    }
}
