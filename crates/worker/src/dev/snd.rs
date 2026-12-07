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
use os_core::permissions::{GUEST, Identity, Store, is_guest_id};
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
/// Length (in lowercase hex chars) of the server-minted per-publish `stream_instance_id` (128-bit CSPRNG).
pub const STREAM_INSTANCE_ID_HEX_LEN: usize = 32;
/// Opaque domain-separated SHA-384 tag length (in lowercase hex chars) for `subject_session` (192 bits).
pub const SUBJECT_SESSION_HEX_LEN: usize = 48;
/// Maximum persisted revoked listener subject entries per live sound stream.
pub const SFRAME_MAX_REVOKED_SUBJECTS: usize = 512;

/// Public RFC 9605 SFrame metadata pinned on a live `/dev/snd/*` device row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SFrameMeta {
    pub stream_id: String,
    pub ml_dsa_87_pk_b64: String,
    pub key_epoch: u64,
    #[serde(default)]
    pub required_key_epoch: u64,
    pub sframe_suite: String,
}

/// Server-authenticated listener subject stamped onto relayed `sframe_key_req` envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SFrameSubject {
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub route: String,
}

/// Persisted subject-bound revocation rule stored on an active live sound stream.
///
/// Only authoritative server-verified fields (`subject_uid != GUEST`, `subject_session`,
/// `subject_route`) are enforced or persisted; `listener_id` is retained only as an optional
/// non-authoritative display tag for inbound deserialization and client notices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedSubject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_id: Option<String>,
}

impl RevokedSubject {
    /// Whether this rule carries at least one authoritative server-verified subject identifier
    /// (`subject_uid != GUEST`, `subject_session`, or `subject_route`).
    pub fn has_authoritative_subject(&self) -> bool {
        self.subject_uid.is_some_and(|uid| uid != GUEST)
            || self.subject_session.is_some()
            || self.subject_route.is_some()
    }
}

/// Validated `sframe_revoke` event sent by a publisher over `/api/events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SFrameRevoke {
    pub stream_id: String,
    pub stream_instance_id: Option<String>,
    pub subject: RevokedSubject,
    pub reason: Option<String>,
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
    pub stream_instance_id: Option<String>,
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
    pub stream_instance_id: Option<String>,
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

/// Validate a 32-hex (128-bit) lowercase `stream_instance_id`.
pub fn valid_stream_instance_id(value: &str) -> bool {
    value.len() == STREAM_INSTANCE_ID_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn generate_stream_instance_id() -> String {
    auth::random_token()[..STREAM_INSTANCE_ID_HEX_LEN].to_string()
}

fn parse_optional_stream_instance_id(msg: &Value, label: &str) -> Result<Option<String>> {
    match msg.get("stream_instance_id") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .filter(|s| valid_stream_instance_id(s))
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| Error::because(Errno::EINVAL, format!("invalid {label} stream_instance_id"))),
    }
}

fn valid_subject_session(value: &str) -> bool {
    value.len() == SUBJECT_SESSION_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Derive an opaque 48-hex (192-bit) domain-separated tag from a stored session or guest cookie key
/// so publisher browsers can bind revocations without ever seeing session hashes.
pub fn subject_session_tag(session_or_sid: &str) -> String {
    let mut hasher = Sha384::new();
    hasher.update(b"os.sframe-subject-session.v1\0");
    hasher.update(session_or_sid.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(SUBJECT_SESSION_HEX_LEN);
    for b in &digest[..SUBJECT_SESSION_HEX_LEN / 2] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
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

/// Return `[ "/", ..., parent, device_name ]` in root-to-leaf order for a canonical absolute path.
pub fn canonical_ancestors_and_self(device_name: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut cur = device_name.to_string();
    loop {
        chain.push(cur.clone());
        if cur == "/" || cur.is_empty() {
            break;
        }
        let next = os_core::parent(&cur).to_string();
        if next == cur {
            break;
        }
        cur = next;
    }
    chain.reverse();
    chain
}

/// Deterministic SHA-384 fingerprint of `(path, ino, owner, group, mode, acl)` along `device_name`
/// and all of its ancestor directories (`/`, `/dev`, `/dev/snd`, ...).
pub fn acl_fingerprint(db: &Db, device_name: &str) -> String {
    let mut hasher = Sha384::new();
    hasher.update(b"os.sframe-acl-fp.v1\0");
    for path in canonical_ancestors_and_self(device_name) {
        hasher.update((path.len() as u32).to_be_bytes());
        hasher.update(path.as_bytes());
        if let Some(node) = db.node(&path) {
            hasher.update([1u8]);
            hasher.update(node.ino.to_be_bytes());
            hasher.update(node.owner.to_be_bytes());
            hasher.update(node.group.to_be_bytes());
            hasher.update(node.mode.to_be_bytes());
            let acl_bytes = serde_json::to_vec(&node.acl).unwrap_or_default();
            hasher.update((acl_bytes.len() as u32).to_be_bytes());
            hasher.update(&acl_bytes);
        } else {
            hasher.update([0u8]);
        }
    }
    let digest = hasher.finalize();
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
    parse_sframe_object(obj, device_name, false)
}

fn parse_sframe_object(
    obj: &serde_json::Map<String, Value>,
    device_name: &str,
    trust_required_epoch: bool,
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
    let required_key_epoch = if trust_required_epoch {
        obj.get("required_key_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(key_epoch)
    } else {
        key_epoch
    };
    Ok(SFrameMeta {
        stream_id,
        ml_dsa_87_pk_b64: ml_dsa_87_pk_b64.to_string(),
        key_epoch,
        required_key_epoch,
        sframe_suite: SFRAME_SUITE_AES_256_GCM_SHA512_128.to_string(),
    })
}

/// Extract and validate pinned SFrame metadata from a live `/dev/snd/*` `Device`.
pub fn sframe_meta(device: &Device) -> Option<SFrameMeta> {
    let media: Value = serde_json::from_str(device.media.as_deref()?).ok()?;
    let obj = media.get("sframe")?.as_object()?;
    parse_sframe_object(obj, &device.name, true).ok()
}

/// Extract the unique 32-hex `stream_instance_id` persisted by `SND_PUBLISH` on a live `/dev/snd/*` `Device`.
pub fn media_stream_instance_id(device: &Device) -> Option<String> {
    let media: Value = serde_json::from_str(device.media.as_deref()?).ok()?;
    media
        .get("stream_instance_id")
        .and_then(Value::as_str)
        .filter(|s| valid_stream_instance_id(s))
        .map(str::to_string)
}

/// Extract the publishing identity UID persisted by `SND_PUBLISH` on a live `/dev/snd/*` `Device`.
pub fn media_publisher_uid(device: &Device) -> Option<u32> {
    let media: Value = serde_json::from_str(device.media.as_deref()?).ok()?;
    media
        .get("publisher_uid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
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
/// Checks the persisted `publisher_uid` (who actually executed `SND_PUBLISH` on a writable
/// descriptor) rather than `device.owner`, falling back to `device.owner` only for legacy rows
/// that predate `publisher_uid`.
pub fn is_publisher_socket(
    device: &Device,
    uid: Option<u32>,
    sid: Option<&str>,
    ns: Option<&str>,
) -> bool {
    let expected_uid = media_publisher_uid(device).unwrap_or(device.owner);
    if uid != Some(expected_uid) {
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

fn is_relevant_publisher_socket(
    device: &Device,
    uid: Option<u32>,
    sid: Option<&str>,
    ns: Option<&str>,
) -> bool {
    let expected_uid = media_publisher_uid(device).unwrap_or(device.owner);
    is_publisher_socket(device, uid, sid, ns)
        || uid.is_some_and(|u| !is_guest_id(u) && u == expected_uid)
}

/// Collect authoritative `sframe_sync` records for all live `/dev/snd/*` streams published
/// by the given `/api/events` socket attachment (including `stream_instance_id` so a replacement
/// stream on the same device path can never unpause a superseded publisher).
pub fn sync_streams_for_socket(
    db: &Db,
    uid: Option<u32>,
    sid: Option<&str>,
    ns: Option<&str>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for device in db.devices_in(super::SOUND) {
        if device.media.is_none() {
            continue;
        }
        if !is_relevant_publisher_socket(&device, uid, sid, ns) {
            continue;
        }
        let Some(meta) = sframe_meta(&device) else {
            continue;
        };
        out.push(json!({
            "device": device.name,
            "stream_id": meta.stream_id,
            "stream_instance_id": media_stream_instance_id(&device),
            "key_epoch": meta.key_epoch,
            "required_key_epoch": meta.required_key_epoch,
            "sframe_suite": meta.sframe_suite,
        }));
    }
    out
}

/// Reconcile stored `acl_fingerprint`s across live `/dev/snd/*` streams and collect authoritative
/// `sframe_epochs` entries for the `/api/events` socket's periodic heartbeat `pong` reply.
/// Returns `(epochs, dirty)` where `dirty` is `true` if any device's `required_key_epoch` was bumped.
pub fn reconcile_heartbeat_epochs(
    db: &mut Db,
    uid: Option<u32>,
    sid: Option<&str>,
    ns: Option<&str>,
) -> (Vec<Value>, bool) {
    let (_, dirty) = reconcile_acl_fingerprints_with_dirty(db);
    let mut epochs = Vec::new();
    for device in db.devices_in(super::SOUND) {
        if device.media.is_none() || !is_relevant_publisher_socket(&device, uid, sid, ns) {
            continue;
        }
        let Some(meta) = sframe_meta(&device) else {
            continue;
        };
        epochs.push(json!({
            "device": device.name,
            "stream_id": meta.stream_id,
            "stream_instance_id": media_stream_instance_id(&device),
            "key_epoch": meta.key_epoch,
            "required_key_epoch": meta.required_key_epoch,
        }));
    }
    (epochs, dirty)
}

/// Build the authoritative `/api/events` WebSocket heartbeat `pong` JSON payload carrying
/// `sframe_epochs` for deterministic detection of missed push notifications.
pub fn build_heartbeat_pong(sframe_epochs: Vec<Value>, seq: Option<u64>) -> Value {
    let mut payload = json!({
        "type": "pong",
        "sframe_epochs": sframe_epochs,
    });
    if let Some(seq) = seq {
        payload["seq"] = json!(seq);
    }
    payload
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

/// Verify that a publisher's `sframe_key_grant` carries an epoch at least as fresh as
/// both the durable `required_key_epoch` and the currently confirmed `key_epoch`.
pub fn validate_grant_epoch(meta: &SFrameMeta, grant_epoch: u64) -> Result<()> {
    let floor = meta.required_key_epoch.max(meta.key_epoch);
    if grant_epoch < floor {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "sframe_key_grant key_epoch {grant_epoch} is below required_key_epoch {} (current {})",
                meta.required_key_epoch, meta.key_epoch
            ),
        ));
    }
    Ok(())
}

/// Advance `sframe.key_epoch` strictly monotonically and require `new_epoch >= required_key_epoch`
/// for durable post-revocation secrecy.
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
    if new_epoch < current.required_key_epoch {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "sframe key_epoch {new_epoch} is below required_key_epoch {}",
                current.required_key_epoch
            ),
        ));
    }
    current.key_epoch = new_epoch;
    media["sframe"] = json!(&current);
    device.media = Some(media.to_string());
    db.set_device(&device, auth::now());
    Ok(current)
}

fn bump_device_required_epoch(db: &mut Db, mut device: Device) -> Option<(SFrameMeta, Option<(String, Value)>)> {
    let mut media: Value = serde_json::from_str(device.media.as_deref()?).ok()?;
    let mut current = sframe_meta(&device)?;
    let next_required = current
        .required_key_epoch
        .max(current.key_epoch)
        .saturating_add(1);
    current.required_key_epoch = next_required;
    media["sframe"] = json!(&current);
    media["acl_fingerprint"] = json!(acl_fingerprint(db, &device.name));
    device.media = Some(media.to_string());
    db.set_device(&device, auth::now());

    let notice = if let Some((_, Some(ns))) = media_publisher(&device) {
        let payload = json!({
            "type": "sframe_acl_changed",
            "device": device.name,
            "stream_id": current.stream_id,
            "stream_instance_id": media_stream_instance_id(&device),
            "key_epoch": current.key_epoch,
            "required_key_epoch": current.required_key_epoch,
        });
        db.tell(Told::Namespace(ns.clone()), payload.clone());
        Some((ns, payload))
    } else {
        None
    };
    Some((current, notice))
}

/// Durably advance `required_key_epoch` and emit `sframe_acl_changed` on every live `/dev/snd/*`
/// stream affected by a permission, ownership, or ACL mutation targeting `target_ino` and/or
/// canonical `target_path` (matching the device inode itself OR any ancestor directory along its
/// canonical path: `/`, `/dev`, `/dev/snd`, ...).
pub fn notify_acl_changed_for_target(
    db: &mut Db,
    target_ino: Option<u64>,
    target_path: Option<&str>,
) -> Vec<(String, Value)> {
    let target_ino = target_ino.filter(|&ino| ino != 0);
    let mut notices = Vec::new();
    for device in db.devices_in(super::SOUND) {
        if device.media.is_none() || sframe_meta(&device).is_none() {
            continue;
        }
        let chain = canonical_ancestors_and_self(&device.name);
        let path_match = target_path.is_some_and(|tp| chain.iter().any(|p| p == tp));
        let ino_match = target_ino.is_some_and(|ti| {
            chain
                .iter()
                .filter_map(|p| db.node(p).map(|n| n.ino))
                .any(|ino| ino != 0 && ino == ti)
        });
        if !path_match && !ino_match {
            continue;
        }
        if let Some((_, Some(notice))) = bump_device_required_epoch(db, device) {
            notices.push(notice);
        }
    }
    notices
}

/// Reconcile stored `acl_fingerprint`s on all live `/dev/snd/*` streams against the current
/// inode mode/owner/group/ACL along each device's canonical path (including ancestor dirs).
/// Returns `(staged_notices, dirty)` where `dirty` is `true` whenever any live stream's
/// `required_key_epoch` was bumped (even when no publisher namespace `ns` was attached).
pub fn reconcile_acl_fingerprints_with_dirty(db: &mut Db) -> (Vec<(String, Value)>, bool) {
    let mut notices = Vec::new();
    let mut dirty = false;
    for device in db.devices_in(super::SOUND) {
        let Some(raw) = device.media.as_deref() else {
            continue;
        };
        let Ok(media) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        let Some(stored_fp) = media.get("acl_fingerprint").and_then(Value::as_str) else {
            continue;
        };
        let current_fp = acl_fingerprint(db, &device.name);
        if stored_fp != current_fp
            && let Some((_, maybe_notice)) = bump_device_required_epoch(db, device)
        {
            dirty = true;
            if let Some(notice) = maybe_notice {
                notices.push(notice);
            }
        }
    }
    (notices, dirty)
}

/// Reconcile stored `acl_fingerprint`s on all live `/dev/snd/*` streams against the current
/// inode mode/owner/group/ACL along each device's canonical path (including ancestor dirs).
/// Catches mutations made outside `sys.rs` (such as `/api/fs` v2 `Setattr`/`Setxattr`/`Removexattr`).
pub fn reconcile_acl_fingerprints(db: &mut Db) -> Vec<(String, Value)> {
    reconcile_acl_fingerprints_with_dirty(db).0
}

/// Notify affected live sound publishers that permissions or ACLs changed on `path`
/// (resolving symlink aliases and matching ancestor directories `/`, `/dev`, `/dev/snd`).
/// Always persists `required_key_epoch += 1` even when no publisher namespace is connected.
#[cfg(test)]
pub fn notify_acl_changed_all(db: &mut Db, path: &str) -> Vec<(String, Value)> {
    let resolved = kernel::namei(db, &Identity::root(), path, true).ok();
    let ino = resolved
        .as_ref()
        .and_then(|name| name.node.as_ref().map(|n| n.ino))
        .or_else(|| db.node(path).map(|n| n.ino));
    let canonical = resolved
        .map(|name| name.path)
        .unwrap_or_else(|| path.to_string());
    notify_acl_changed_for_target(db, ino, Some(&canonical))
}

/// Convenience wrapper returning the first staged `(namespace, payload)` notification when a
/// live sound publisher was notified of an ACL/permission change affecting `path`.
#[cfg(test)]
pub fn notify_acl_changed(db: &mut Db, path: &str) -> Option<(String, Value)> {
    notify_acl_changed_all(db, path).into_iter().next()
}

/// Read persisted subject-bound revocation rules from a live `/dev/snd/*` device record.
pub fn revoked_subjects(device: &Device) -> Vec<RevokedSubject> {
    let Some(media) = device
        .media
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
    else {
        return Vec::new();
    };
    media
        .get("revoked_subjects")
        .cloned()
        .and_then(|v| serde_json::from_value::<Vec<RevokedSubject>>(v).ok())
        .unwrap_or_default()
}

/// Whether `rule` matches the server-authenticated `subject`.
/// Matches STRICTLY on authoritative server-verified identity fields (`subject_uid != GUEST`,
/// `subject_session`, `subject_route`). Client-chosen `listener_id` is NEVER used for matching,
/// so colliding display IDs can never cross-block unrelated listeners and legacy ID-only rules
/// are never treated as authoritative.
pub fn revocation_matches(
    rule: &RevokedSubject,
    subject: &SFrameSubject,
    _listener_id: Option<&str>,
) -> bool {
    if let Some(ruid) = rule.subject_uid
        && ruid != GUEST
        && ruid == subject.uid
    {
        return true;
    }
    if let (Some(rsess), Some(ssess)) = (rule.subject_session.as_deref(), subject.session.as_deref())
        && auth::ct_eq_secret(rsess.as_bytes(), ssess.as_bytes())
    {
        return true;
    }
    if let Some(rroute) = rule.subject_route.as_deref()
        && !subject.route.is_empty()
        && rroute == subject.route
    {
        return true;
    }
    false
}

/// Whether the server-authenticated `subject` (or `listener_id`) has been revoked on `device`.
pub fn is_subject_revoked(
    device: &Device,
    subject: &SFrameSubject,
    listener_id: Option<&str>,
) -> bool {
    revoked_subjects(device)
        .iter()
        .any(|rule| revocation_matches(rule, subject, listener_id))
}

/// Validate an inbound `sframe_revoke` JSON frame from a publisher over `/api/events`.
pub fn validate_sframe_revoke(msg: &Value) -> Result<SFrameRevoke> {
    if msg.get("type").and_then(Value::as_str) != Some("sframe_revoke") {
        return Err(Error::because(Errno::EINVAL, "expected type sframe_revoke"));
    }
    let stream_id = msg
        .get("stream_id")
        .and_then(Value::as_str)
        .filter(|s| valid_id(s, 256) && s.starts_with("/dev/snd/"))
        .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_revoke stream_id"))?;
    let stream_instance_id = parse_optional_stream_instance_id(msg, "sframe_revoke")?;
    let subject_uid = match msg.get("subject_uid") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                Error::because(Errno::EINVAL, "invalid sframe_revoke subject_uid")
            })?;
            let uid = u32::try_from(raw).map_err(|_| {
                Error::because(Errno::EINVAL, "invalid sframe_revoke subject_uid range")
            })?;
            // Ignore bare generic fallback GUEST UID alone (require subject_session or subject_route).
            (uid != GUEST).then_some(uid)
        }
    };
    let subject_session = match msg.get("subject_session") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| valid_subject_session(s))
                .ok_or_else(|| {
                    Error::because(Errno::EINVAL, "invalid sframe_revoke subject_session")
                })?;
            Some(s.to_string())
        }
    };
    let subject_route = match msg.get("subject_route") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| valid_route_id(s))
                .ok_or_else(|| {
                    Error::because(Errno::EINVAL, "invalid sframe_revoke subject_route")
                })?;
            Some(s.to_string())
        }
    };
    let listener_id = match msg.get("listener_id") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| valid_id(s, 128))
                .ok_or_else(|| {
                    Error::because(Errno::EINVAL, "invalid sframe_revoke listener_id")
                })?;
            Some(s.to_string())
        }
    };
    let subject = RevokedSubject {
        subject_uid,
        subject_session,
        subject_route,
        listener_id,
    };
    // Reject ID-only revocation rules: client-chosen `listener_id` is NOT an authoritative subject.
    if !subject.has_authoritative_subject() {
        return Err(Error::because(
            Errno::EINVAL,
            "sframe_revoke requires at least one authoritative subject identifier (subject_uid, subject_session, or subject_route)",
        ));
    }
    let reason = match msg.get("reason") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|r| valid_id(r, 64))
                .ok_or_else(|| Error::because(Errno::EINVAL, "invalid sframe_revoke reason"))?;
            Some(s.to_string())
        }
    };
    Ok(SFrameRevoke {
        stream_id: stream_id.to_string(),
        stream_instance_id,
        subject,
        reason,
    })
}

/// Durably record a subject-bound revocation rule on a live `/dev/snd/*` device and advance
/// `required_key_epoch` so the stream MUST rotate before issuing any further grants.
/// Rejects rules lacking an authoritative server-verified subject identifier (`subject_uid != GUEST`,
/// `subject_session`, or `subject_route`) and strips non-authoritative client `listener_id` tags
/// before persisting.
pub fn revoke_subject(
    db: &mut Db,
    device_name: &str,
    mut rule: RevokedSubject,
) -> Result<SFrameMeta> {
    if rule.subject_uid == Some(GUEST) {
        rule.subject_uid = None;
    }
    if let Some(sess) = rule.subject_session.as_deref()
        && !valid_subject_session(sess)
    {
        return Err(Error::because(
            Errno::EINVAL,
            "invalid revocation subject_session",
        ));
    }
    if let Some(route) = rule.subject_route.as_deref()
        && !valid_route_id(route)
    {
        return Err(Error::because(
            Errno::EINVAL,
            "invalid revocation subject_route",
        ));
    }
    // Strip non-authoritative client display tag before deduplication/persistence.
    rule.listener_id = None;
    if !rule.has_authoritative_subject() {
        return Err(Error::because(
            Errno::EINVAL,
            "revocation requires at least one authoritative subject identifier (subject_uid, subject_session, or subject_route)",
        ));
    }
    let mut device = db.device(device_name).ok_or(Errno::ENXIO)?;
    let mut media: Value = device
        .media
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .ok_or_else(|| Error::because(Errno::ENODATA, format!("{device_name}: not live")))?;
    let mut current = sframe_meta(&device)
        .ok_or_else(|| Error::because(Errno::EINVAL, "live sound is missing SFrame metadata"))?;
    let mut list = revoked_subjects(&device);
    if !list.contains(&rule) {
        if list.len() >= SFRAME_MAX_REVOKED_SUBJECTS {
            return Err(Error::because(
                Errno::ENOSPC,
                "maximum revoked listener subjects reached for live stream",
            ));
        }
        list.push(rule);
    }
    current.required_key_epoch = current
        .required_key_epoch
        .max(current.key_epoch)
        .saturating_add(1);
    media["revoked_subjects"] = json!(&list);
    media["sframe"] = json!(&current);
    device.media = Some(media.to_string());
    db.set_device(&device, auth::now());
    Ok(current)
}

/// Build the sanitized `sframe_key_req` envelope relayed to the publisher socket, stripping any
/// untrusted client claims and stamping authoritative server-verified `subject_uid`,
/// `subject_session`, and `subject_route`.
pub fn build_relayed_key_req(
    req: &SFrameKeyReq,
    authz: &AuthorizedKeyReq,
    subject: &SFrameSubject,
) -> Value {
    json!({
        "type": "sframe_key_req",
        "device": authz.device.name,
        "stream_id": authz.sframe.stream_id,
        "stream_instance_id": media_stream_instance_id(&authz.device),
        "listener_id": req.listener_id,
        "route_id": subject.route,
        "ml_kem_1024_pk_b64": req.ml_kem_1024_pk_b64,
        "req_nonce_b64": req.req_nonce_b64,
        "subject_uid": subject.uid,
        "subject_session": subject.session,
        "subject_route": subject.route,
        "requester_uid": authz.requester_uid,
        "requester_user": authz.requester_user,
        "is_guest": authz.is_guest,
        "key_binding": authz.key_binding,
        "enrolled_ml_kem_1024_pk_sha384": authz.enrolled_ml_kem_1024_pk_sha384,
    })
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

/// Authorize a listener's `sframe_key_req` against `/dev/snd` POSIX mode/ACL read permissions,
/// enforce server-side subject revocation rules (when `subject` is provided, and always checking
/// `who.id` + `req.listener_id`), and classify whether the presented ML-KEM-1024 key matches the
/// user's enrolled key.
pub fn authorize_key_req_for_subject(
    db: &Db,
    who: &Identity,
    req: &SFrameKeyReq,
    subject: Option<&SFrameSubject>,
) -> std::result::Result<AuthorizedKeyReq, String> {
    let device = find_live_by_stream(db, &req.stream_id)
        .ok_or_else(|| format!("{}: No such live sound stream", req.stream_id))?;
    // Enforce identical directory traversal + POSIX mode + POSIX ACL READ check as `follow`.
    super::followed(db, who, &device.name)?;
    let fallback_subject = SFrameSubject {
        uid: who.id,
        session: None,
        route: String::new(),
    };
    let effective_subject = subject.unwrap_or(&fallback_subject);
    if is_subject_revoked(&device, effective_subject, Some(&req.listener_id)) {
        return Err(format!("{}: Listener subject has been revoked", device.name));
    }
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

/// Authorize a listener's `sframe_key_req` against `/dev/snd` POSIX mode/ACL read permissions
/// and UID/listener_id revocations.
#[cfg(test)]
pub fn authorize_key_req(
    db: &Db,
    who: &Identity,
    req: &SFrameKeyReq,
) -> std::result::Result<AuthorizedKeyReq, String> {
    authorize_key_req_for_subject(db, who, req, None)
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
    let stream_instance_id = parse_optional_stream_instance_id(msg, "sframe_key_grant")?;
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
        stream_instance_id,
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
    let stream_instance_id = parse_optional_stream_instance_id(msg, "sframe_rekey")?;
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
        stream_instance_id,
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
    let sframe = sframe_meta(device);
    json!({
        "device": device.name,
        "owner": db.username(device.owner),
        "publisher_uid": media_publisher_uid(device),
        "stream_instance_id": media_stream_instance_id(device),
        "live": device.media.is_some(),
        "presentation": media["for"],
        "speaker": media["speaker"],
        "version": version(device),
        "required_key_epoch": sframe.as_ref().map(|m| m.required_key_epoch),
        "sframe": sframe,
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
/// while that one is kept. Persists `publisher_uid` (the identity that executed `SND_PUBLISH`),
/// the initial canonical path/ancestor ACL fingerprint, and mandatory pinned RFC 9605 SFrame
/// `0x0005` metadata (including monotonic `required_key_epoch`).
pub fn published(
    db: &mut Db,
    request: &Request,
    publisher_uid: u32,
    session: &str,
    mut sframe: SFrameMeta,
) -> Result<Value> {
    let mut device = db.device(&request.device.name).ok_or(Errno::ENXIO)?;
    if device.media.is_some() {
        return Err(Error::because(Errno::EBUSY, "the sound is sent already"));
    }
    sframe.required_key_epoch = sframe.required_key_epoch.max(sframe.key_epoch);
    let fp = acl_fingerprint(db, &device.name);
    let stream_instance_id = generate_stream_instance_id();
    let mut media = json!({
        "session": session,
        "track": realtime::TRACK,
        "sid": request.sid,
        "fd": request.fd,
        "publisher_uid": publisher_uid,
        "stream_instance_id": stream_instance_id,
        "acl_fingerprint": fp,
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
        "publisher_uid": publisher_uid,
        "stream_instance_id": stream_instance_id,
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
            required_key_epoch: 0,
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
        let out = published(&mut db, &req, 1001, "cf-sess-1", meta.clone()).unwrap();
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

        // notify_acl_changed stages sframe_acl_changed with incremented required_key_epoch
        // (and ignores unrelated paths).
        assert!(notify_acl_changed(&mut db, "/tmp/other").is_none());
        let (ns, payload) = notify_acl_changed(&mut db, "/dev/snd/alice").expect("acl notice");
        assert_eq!(ns, "user:1001");
        assert_eq!(payload["type"], "sframe_acl_changed");
        assert_eq!(payload["device"], "/dev/snd/alice");
        assert_eq!(payload["stream_id"], "/dev/snd/alice#sess01");
        assert_eq!(payload["required_key_epoch"], 1);
        let refreshed = db.device("/dev/snd/alice").unwrap();
        assert_eq!(sframe_meta(&refreshed).unwrap().required_key_epoch, 1);
    }

    #[test]
    fn b2_required_key_epoch_persists_across_symlink_parent_dir_and_rejects_stale_epochs() {
        let (mut db, _, _) = setup_sound(0o666);
        db.set_node("/tmp", &Node::directory(0, 0, 0o1777));
        // Create symlink aliases to the sound device and to `/dev/snd`.
        db.set_node("/tmp/alice-link", &Node::symlink(1001, 1001, "/dev/snd/alice"));
        db.set_node("/tmp/snd-dir-link", &Node::symlink(0, 0, "/dev/snd"));

        // Initially epoch=0, required_key_epoch=0.
        let m0 = sframe_meta(&db.device("/dev/snd/alice").unwrap()).unwrap();
        assert_eq!(m0.key_epoch, 0);
        assert_eq!(m0.required_key_epoch, 0);
        assert!(validate_grant_epoch(&m0, 0).is_ok());

        // 1. Mutation through symlink alias to the device bumps required_key_epoch -> 1.
        let (_, p1) = notify_acl_changed(&mut db, "/tmp/alice-link").expect("symlink notice");
        assert_eq!(p1["required_key_epoch"], 1);
        let m1 = sframe_meta(&db.device("/dev/snd/alice").unwrap()).unwrap();
        assert_eq!(m1.required_key_epoch, 1);
        // Stale grant at epoch 0 is rejected!
        assert_eq!(validate_grant_epoch(&m1, 0).unwrap_err().errno, Errno::EINVAL);

        // 2. Mutation through ancestor dir `/dev/snd` (via symlink) bumps required_key_epoch -> 2.
        let (_, p2) = notify_acl_changed(&mut db, "/tmp/snd-dir-link").expect("parent dir notice");
        assert_eq!(p2["required_key_epoch"], 2);
        // 3. Mutation on `/dev` and `/` bumps required_key_epoch -> 3 -> 4.
        let (_, p3) = notify_acl_changed(&mut db, "/dev").expect("/dev notice");
        assert_eq!(p3["required_key_epoch"], 3);
        let (_, p4) = notify_acl_changed(&mut db, "/").expect("/ notice");
        assert_eq!(p4["required_key_epoch"], 4);

        // 4. Rekey below required_key_epoch (1, 2, 3) is rejected; rekey to 4 succeeds!
        for stale in [1, 2, 3] {
            assert_eq!(
                update_key_epoch(&mut db, "/dev/snd/alice", stale)
                    .unwrap_err()
                    .errno,
                Errno::EINVAL,
                "stale rekey epoch {stale} must be rejected when required_key_epoch == 4"
            );
        }
        let m4 = update_key_epoch(&mut db, "/dev/snd/alice", 4).unwrap();
        assert_eq!(m4.key_epoch, 4);
        assert_eq!(m4.required_key_epoch, 4);
        assert!(validate_grant_epoch(&m4, 4).is_ok());

        // 5. After a manual rekey to epoch 6, a subsequent ACL change requires epoch 7 (not 5!).
        let m6 = update_key_epoch(&mut db, "/dev/snd/alice", 6).unwrap();
        assert_eq!(m6.key_epoch, 6);
        let (_, p7) = notify_acl_changed(&mut db, "/dev/snd").expect("post-manual notice");
        assert_eq!(p7["required_key_epoch"], 7);
        assert_eq!(
            update_key_epoch(&mut db, "/dev/snd/alice", 6).unwrap_err().errno,
            Errno::EINVAL
        );

        // 6. Direct inode mode change on `/dev/snd` caught by reconcile_acl_fingerprints (-> 8).
        let mut snd_dir = db.node("/dev/snd").unwrap();
        snd_dir.mode = 0o711;
        db.set_node("/dev/snd", &snd_dir);
        let reconciled = reconcile_acl_fingerprints(&mut db);
        assert_eq!(reconciled.len(), 1);
        assert_eq!(reconciled[0].1["required_key_epoch"], 8);
        // Second call without further mutation does NOT double-bump!
        assert!(reconcile_acl_fingerprints(&mut db).is_empty());

        // 7. `sync_streams_for_socket` and `read()` expose authoritative `required_key_epoch`.
        let sync = sync_streams_for_socket(&db, Some(1001), Some("pub-sid-1"), Some("user:1001"));
        assert_eq!(sync.len(), 1);
        assert_eq!(sync[0]["stream_id"], "/dev/snd/alice#sess01");
        assert_eq!(sync[0]["key_epoch"], 6);
        assert_eq!(sync[0]["required_key_epoch"], 8);
        assert!(sync_streams_for_socket(&db, Some(1002), Some("bob-sid"), Some("user:1002")).is_empty());
        let view = read(&db, &db.device("/dev/snd/alice").unwrap());
        assert_eq!(view["required_key_epoch"], 8);
        assert_eq!(view["sframe"]["required_key_epoch"], 8);

        // 8. Inode-only match (e.g. fchmod on directory/device fd with no path) bumps -> 9.
        let dev_ino = db.node("/dev/snd/alice").unwrap().ino;
        assert_ne!(dev_ino, 0);
        let by_ino = notify_acl_changed_for_target(&mut db, Some(dev_ino), None);
        assert_eq!(by_ino.len(), 1);
        assert_eq!(by_ino[0].1["required_key_epoch"], 9);

        // 9. Even when publisher has no `ns` attached, required_key_epoch still persists!
        let mut dev_no_ns = db.device("/dev/snd/alice").unwrap();
        let mut media: Value = serde_json::from_str(dev_no_ns.media.as_deref().unwrap()).unwrap();
        media.as_object_mut().unwrap().remove("ns");
        dev_no_ns.media = Some(media.to_string());
        db.set_device(&dev_no_ns, 200);
        assert!(notify_acl_changed(&mut db, "/dev/snd/alice").is_none());
        assert_eq!(
            sframe_meta(&db.device("/dev/snd/alice").unwrap())
                .unwrap()
                .required_key_epoch,
            10
        );
    }

    #[test]
    fn h8_subject_bound_revocation_blocks_new_listener_id_and_strips_spoofed_claims() {
        let (mut db, _, _) = setup_sound(0o666);
        let ek = fake_b64(ML_KEM_1024_PK_LEN, 0x55);
        let nonce = fake_b64(32, 0xbb);

        // Client attempts to inject spoofed subject claims in `sframe_key_req`.
        let req1 = validate_sframe_key_req(&json!({
            "type": "sframe_key_req",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "bob-id-1",
            "ml_kem_1024_pk_b64": ek,
            "req_nonce_b64": nonce,
            "subject_uid": 1001,
            "subject_session": "ffffffffffffffffffffffffffffffffffffffffffffffff",
            "subject_route": "ffffffffffffffffffffffffffffffff",
            "requester_uid": 1001,
            "requester_user": "alice",
            "is_guest": false,
            "route_id": "ffffffffffffffffffffffffffffffff",
        }))
        .unwrap();

        let bob_sess = subject_session_tag("bob-secret-session-hash");
        assert_eq!(bob_sess.len(), SUBJECT_SESSION_HEX_LEN);
        assert!(!bob_sess.contains("bob-secret"));
        let bob_route = "0123456789abcdef0123456789abcdef".to_string();
        let bob_subject = SFrameSubject {
            uid: 1002,
            session: Some(bob_sess.clone()),
            route: bob_route.clone(),
        };
        let authz = authorize_key_req_for_subject(&db, &ident(1002), &req1, Some(&bob_subject))
            .expect("bob initially authorized");
        let relayed = build_relayed_key_req(&req1, &authz, &bob_subject);
        assert_eq!(relayed["subject_uid"], 1002);
        assert_eq!(relayed["subject_session"], bob_sess);
        assert_eq!(relayed["subject_route"], bob_route);
        assert_eq!(relayed["route_id"], bob_route);
        assert_eq!(relayed["requester_uid"], 1002);
        assert_eq!(relayed["requester_user"], "bob");

        // Publisher revokes bob's authoritative subject; required_key_epoch advances to 1.
        let rev_cmd = validate_sframe_revoke(&json!({
            "type": "sframe_revoke",
            "stream_id": "/dev/snd/alice#sess01",
            "subject_uid": 1002,
            "subject_session": bob_sess,
            "subject_route": bob_route,
            "listener_id": "bob-id-1",
            "reason": "kicked",
        }))
        .unwrap();
        let after_rev = revoke_subject(&mut db, "/dev/snd/alice", rev_cmd.subject).unwrap();
        assert_eq!(after_rev.required_key_epoch, 1);

        // Bob tries a BRAND NEW `listener_id`, new route, AND new session -> STILL DENIED!
        let req2 = validate_sframe_key_req(&json!({
            "type": "sframe_key_req",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "bob-brand-new-alias",
            "ml_kem_1024_pk_b64": ek,
            "req_nonce_b64": nonce,
        }))
        .unwrap();
        let bob_new_sock = SFrameSubject {
            uid: 1002,
            session: Some(subject_session_tag("bob-second-login-session")),
            route: "fedcba9876543210fedcba9876543210".into(),
        };
        assert!(
            authorize_key_req_for_subject(&db, &ident(1002), &req2, Some(&bob_new_sock)).is_err(),
            "revoked authenticated UID must not bypass revocation with a new listener_id"
        );

        // Cookieless fallback GUEST revoked by route does NOT block another cookieless guest!
        let guest_a_route = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let guest_b_route = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let guest_a = SFrameSubject {
            uid: GUEST,
            session: None,
            route: guest_a_route.clone(),
        };
        let guest_b = SFrameSubject {
            uid: GUEST,
            session: None,
            route: guest_b_route,
        };
        revoke_subject(
            &mut db,
            "/dev/snd/alice",
            RevokedSubject {
                subject_uid: Some(GUEST),
                subject_session: None,
                subject_route: Some(guest_a_route),
                listener_id: Some("guest-a-1".into()),
            },
        )
        .unwrap();
        let guest_a_alias = validate_sframe_key_req(&json!({
            "type": "sframe_key_req",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "guest-a-2-renamed",
            "ml_kem_1024_pk_b64": ek,
            "req_nonce_b64": nonce,
        }))
        .unwrap();
        assert!(
            authorize_key_req_for_subject(&db, &ident(GUEST), &guest_a_alias, Some(&guest_a))
                .is_err(),
            "revoked guest socket must not bypass revocation by changing listener_id"
        );
        assert!(
            authorize_key_req_for_subject(&db, &ident(GUEST), &guest_a_alias, Some(&guest_b))
                .is_ok(),
            "unrelated cookieless guest on a different route must remain allowed"
        );

        // Bare shared GUEST UID without route/session is rejected by validator.
        assert_eq!(
            validate_sframe_revoke(&json!({
                "type": "sframe_revoke",
                "stream_id": "/dev/snd/alice#sess01",
                "subject_uid": GUEST,
            }))
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );

        // H8: ID-only revocation rules (and GUEST + listener_id without session/route) MUST be rejected!
        for bad_revoke in [
            json!({
                "type": "sframe_revoke",
                "stream_id": "/dev/snd/alice#sess01",
                "listener_id": "bob-id-only",
            }),
            json!({
                "type": "sframe_revoke",
                "stream_id": "/dev/snd/alice#sess01",
                "subject_uid": GUEST,
                "listener_id": "guest-id-only",
            }),
            json!({
                "type": "sframe_revoke",
                "stream_id": "/dev/snd/alice#sess01",
            }),
        ] {
            assert_eq!(
                validate_sframe_revoke(&bad_revoke).unwrap_err().errno,
                Errno::EINVAL,
                "expected rejection for non-authoritative revoke rule: {bad_revoke}"
            );
        }

        // Direct revoke_subject rejects ID-only rule without mutating persisted rules or required_key_epoch!
        let dev_before = db.device("/dev/snd/alice").unwrap();
        let rules_before = revoked_subjects(&dev_before);
        let epoch_before = sframe_meta(&dev_before).unwrap().required_key_epoch;
        assert_eq!(
            revoke_subject(
                &mut db,
                "/dev/snd/alice",
                RevokedSubject {
                    subject_uid: None,
                    subject_session: None,
                    subject_route: None,
                    listener_id: Some("id-only".into()),
                },
            )
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        let dev_after = db.device("/dev/snd/alice").unwrap();
        assert_eq!(revoked_subjects(&dev_after), rules_before);
        assert_eq!(sframe_meta(&dev_after).unwrap().required_key_epoch, epoch_before);
        // Persisted rules must strip non-authoritative listener_id display tags.
        assert!(rules_before.iter().all(|r| r.listener_id.is_none()));

        // Colliding listener_id: innocent guest_b presenting revoked guest_a's old listener_id
        // ("guest-a-1") MUST NOT be blocked by listener_id matching!
        let colliding_req = validate_sframe_key_req(&json!({
            "type": "sframe_key_req",
            "stream_id": "/dev/snd/alice#sess01",
            "listener_id": "guest-a-1",
            "ml_kem_1024_pk_b64": ek,
            "req_nonce_b64": nonce,
        }))
        .unwrap();
        assert!(
            authorize_key_req_for_subject(&db, &ident(GUEST), &colliding_req, Some(&guest_b))
                .is_ok(),
            "colliding client-chosen listener_id must never block an unrelated subject"
        );
        // Legacy ID-only rule cannot match any subject in revocation_matches.
        let legacy_id_only = RevokedSubject {
            subject_uid: None,
            subject_session: None,
            subject_route: None,
            listener_id: Some("guest-a-1".into()),
        };
        assert!(!revocation_matches(&legacy_id_only, &guest_b, Some("guest-a-1")));
    }

    #[test]
    fn b2_unique_stream_instance_id_and_heartbeat_pong_epoch_reconciliation() {
        let (mut db, saved1, meta) = setup_sound(0o666);
        let inst1 = media_stream_instance_id(&saved1).expect("SND_PUBLISH must mint stream_instance_id");
        assert!(valid_stream_instance_id(&inst1));
        assert_eq!(read(&db, &saved1)["stream_instance_id"], inst1);

        // sync_streams_for_socket and sframe_acl_changed carry stream_instance_id.
        let sync1 = sync_streams_for_socket(&db, Some(1001), Some("pub-sid-1"), Some("user:1001"));
        assert_eq!(sync1.len(), 1);
        assert_eq!(sync1[0]["stream_instance_id"], inst1);
        let (_, acl_ev) = notify_acl_changed(&mut db, "/dev/snd/alice").expect("acl notice");
        assert_eq!(acl_ev["stream_instance_id"], inst1);
        assert_eq!(acl_ev["required_key_epoch"], 1);

        // Direct ancestor ACL mutation (missed push notification) is caught & reconciled inside
        // reconcile_heartbeat_epochs before emitting heartbeat `pong`!
        let mut snd_dir = db.node("/dev/snd").unwrap();
        snd_dir.mode = 0o711;
        db.set_node("/dev/snd", &snd_dir);
        let (epochs, dirty) =
            reconcile_heartbeat_epochs(&mut db, Some(1001), Some("pub-sid-1"), Some("user:1001"));
        assert!(dirty, "fingerprint drift must flag transaction dirty");
        assert_eq!(epochs.len(), 1);
        assert_eq!(epochs[0]["stream_id"], "/dev/snd/alice#sess01");
        assert_eq!(epochs[0]["stream_instance_id"], inst1);
        assert_eq!(epochs[0]["key_epoch"], 0);
        assert_eq!(epochs[0]["required_key_epoch"], 2);
        let pong = build_heartbeat_pong(epochs, Some(42));
        assert_eq!(pong["type"], "pong");
        assert_eq!(pong["seq"], 42);
        assert_eq!(pong["sframe_epochs"][0]["stream_instance_id"], inst1);
        assert_eq!(pong["sframe_epochs"][0]["required_key_epoch"], 2);

        // Even with NO publisher `ns` in media, fingerprint drift still marks dirty = true!
        let mut dev_no_ns = db.device("/dev/snd/alice").unwrap();
        let mut media: Value = serde_json::from_str(dev_no_ns.media.as_deref().unwrap()).unwrap();
        media.as_object_mut().unwrap().remove("ns");
        dev_no_ns.media = Some(media.to_string());
        db.set_device(&dev_no_ns, 150);
        let mut leaf = db.node("/dev/snd/alice").unwrap();
        leaf.mode = 0o600;
        db.set_node("/dev/snd/alice", &leaf);
        let (epochs_no_ns, dirty_no_ns) =
            reconcile_heartbeat_epochs(&mut db, Some(1001), Some("pub-sid-1"), None);
        assert!(dirty_no_ns, "drift without ns must still commit required_key_epoch bump");
        assert_eq!(epochs_no_ns[0]["required_key_epoch"], 3);

        // Subsequent heartbeat without further drift is clean (no double-bump).
        let (epochs_clean, dirty_clean) =
            reconcile_heartbeat_epochs(&mut db, Some(1001), Some("pub-sid-1"), None);
        assert!(!dirty_clean);
        assert_eq!(epochs_clean[0]["required_key_epoch"], 3);

        // Hangup and republish a replacement stream on the exact same device AND exact same stream_id:
        // MUST mint a distinct 32-hex CSPRNG stream_instance_id!
        let mut cleared = db.device("/dev/snd/alice").unwrap();
        cleared.media = None;
        db.set_device(&cleared, 200);
        let req2 = Request {
            device: cleared,
            node: db.node("/dev/snd/alice").unwrap(),
            sid: "pub-sid-2".into(),
            fd: 4,
            flags: abi::O_WRONLY,
            ns: "user:1001".into(),
            credential: None,
            fs_auth: None,
        };
        let out2 = published(&mut db, &req2, 1001, "cf-sess-2", meta).unwrap();
        let inst2 = out2["stream_instance_id"]
            .as_str()
            .expect("republish must return stream_instance_id")
            .to_string();
        assert!(valid_stream_instance_id(&inst2));
        assert_ne!(inst1, inst2, "replacement stream MUST receive a fresh unique stream_instance_id");

        // Optional stream_instance_id validation rejects malformed values on rekey/revoke/grant.
        assert_eq!(
            validate_sframe_rekey(&json!({
                "type": "sframe_rekey",
                "stream_id": "/dev/snd/alice#sess01",
                "stream_instance_id": "NOT-HEX",
                "key_epoch": 1,
            }))
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
        assert!(
            validate_sframe_rekey(&json!({
                "type": "sframe_rekey",
                "stream_id": "/dev/snd/alice#sess01",
                "stream_instance_id": inst2,
                "key_epoch": 1,
            }))
            .is_ok()
        );
        assert_eq!(
            validate_sframe_revoke(&json!({
                "type": "sframe_revoke",
                "stream_id": "/dev/snd/alice#sess01",
                "stream_instance_id": "short",
                "subject_uid": 1002,
            }))
            .unwrap_err()
            .errno,
            Errno::EINVAL
        );
    }

    #[test]
    fn m7_posix_authorized_non_owner_writer_can_publish_and_route_keys() {
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o755));
        db.set_node("/dev", &Node::directory(0, 0, 0o755));
        db.set_node("/dev/snd", &Node::directory(0, 0, 0o755));
        crate::test_sql::user(&mut db, 1001, "alice");
        crate::test_sql::user(&mut db, 1002, "bob");

        // Device is owned by alice (1001), writable by bob (1002) via mode 0666.
        let mut node = Node::file(1001, 1001, 0o666, String::new(), 0);
        node.file = None;
        node.rdev = Some("snd".into());
        db.set_node("/dev/snd/shared", &node);
        let dev = Device {
            name: "/dev/snd/shared".into(),
            owner: 1001,
            path: String::new(),
            media: None,
        };
        db.set_device(&dev, 100);
        let meta = SFrameMeta {
            stream_id: "/dev/snd/shared#bobstream".into(),
            ml_dsa_87_pk_b64: fake_b64(ML_DSA_87_PK_LEN, 0x33),
            key_epoch: 0,
            required_key_epoch: 0,
            sframe_suite: SFRAME_SUITE_AES_256_GCM_SHA512_128.into(),
        };
        let req = Request {
            device: dev.clone(),
            node,
            sid: "bob-sid-1".into(),
            fd: 4,
            flags: abi::O_WRONLY,
            ns: "user:1002".into(),
            credential: None,
            fs_auth: None,
        };
        assert!(may_publish(&req).is_ok());
        let out = published(&mut db, &req, 1002, "cf-bob-sess", meta).unwrap();
        assert_eq!(out["publisher_uid"], 1002);

        let saved = db.device("/dev/snd/shared").unwrap();
        assert_eq!(saved.owner, 1001);
        assert_eq!(media_publisher_uid(&saved), Some(1002));
        // Non-owner publisher bob (1002) is recognized as the publisher socket!
        assert!(is_publisher_socket(
            &saved,
            Some(1002),
            Some("bob-sid-1"),
            Some("user:1002")
        ));
        // Device owner alice (1001) did NOT publish this stream and cannot hijack key routing!
        assert!(!is_publisher_socket(
            &saved,
            Some(1001),
            Some("bob-sid-1"),
            Some("user:1002")
        ));
        assert!(!is_publisher_socket(
            &saved,
            Some(1001),
            Some("alice-sid-1"),
            Some("user:1001")
        ));
        // Process-token publish by non-owner writer bob routes to bob's namespace socket.
        let mut proc_dev = saved.clone();
        let mut media: Value = serde_json::from_str(proc_dev.media.as_deref().unwrap()).unwrap();
        media["sid"] = json!("proc user:1002 7");
        proc_dev.media = Some(media.to_string());
        assert!(is_publisher_socket(
            &proc_dev,
            Some(1002),
            Some("bob-browser-sid"),
            Some("user:1002")
        ));
        assert!(!is_publisher_socket(
            &proc_dev,
            Some(1001),
            Some("alice-browser-sid"),
            Some("user:1002")
        ));

        // ACL change notifies bob's namespace and shows up in bob's sframe_sync!
        let (ns, notice) = notify_acl_changed(&mut db, "/dev/snd/shared").expect("bob acl notice");
        assert_eq!(ns, "user:1002");
        assert_eq!(notice["required_key_epoch"], 1);
        let bob_sync = sync_streams_for_socket(&db, Some(1002), Some("bob-sid-1"), Some("user:1002"));
        assert_eq!(bob_sync.len(), 1);
        assert_eq!(bob_sync[0]["required_key_epoch"], 1);
        assert_eq!(bob_sync[0]["stream_instance_id"], out["stream_instance_id"]);
        // Device owner alice (1001) did NOT publish bob's stream, so alice's sync/heartbeat omits it.
        assert!(sync_streams_for_socket(&db, Some(1001), Some("alice-sid-1"), Some("user:1001")).is_empty());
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
