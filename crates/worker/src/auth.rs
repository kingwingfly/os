use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use os_core::permissions::{Identity, Session, Store, is_guest_id};
#[cfg(test)]
use os_core::permissions::User;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
use worker::*;
pub const COOKIE: &str = "os_session";
/// A browser signed out, each its own session, all acting as guest: what keeps its descriptors.
pub const GUEST_COOKIE: &str = "os_guest";
/// Optional request header binding a cloud API/auth call atomically to an expected canonical UID.
pub const HDR_EXPECTED_UID: &str = "X-OS-Expected-Uid";
pub const TTL: u64 = 8 * 60 * 60;
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = "
export function randomToken() { const bytes=crypto.getRandomValues(new Uint8Array(32)); return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join(''); }
")]
extern "C" {
    #[wasm_bindgen(js_name=randomToken)]
    fn random_token_js() -> String;
}

/// Fixed immutable `user_id` reserved for the `root` account (`uid = 0`).
pub const ROOT_USER_ID: &str = "u-root-0000000000000000000000000000";
/// Single-use ML-DSA-87 challenge lifetime in seconds.
pub const AUTH_CHALLENGE_TTL_SECS: u64 = 120;
/// Sudo reauthentication cache lifetime in seconds.
pub const SUDO_TTL_SECS: u64 = 5 * 60;

pub fn random_bytes_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("CSPRNG unavailable");
    bytes
}

pub fn random_b64url_32() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes_32())
}

pub fn new_user_id() -> String {
    format!("u-{}", &random_token()[..32])
}

pub fn new_challenge_id() -> String {
    format!("ch-{}", &random_token()[..32])
}

pub fn valid_standard_user_id(id: &str) -> bool {
    id.len() == 34
        && id.starts_with("u-")
        && id[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
pub fn valid_user_id(id: &str) -> bool {
    id == ROOT_USER_ID || valid_standard_user_id(id)
}

/// Constant-time secret equality using HMAC-SHA-384 (`subtle::ConstantTimeEq` inside `verify_slice`)
/// to avoid both byte-position and length timing oracles.
pub fn ct_eq_secret(provided: &[u8], expected: &[u8]) -> bool {
    let mut mac_exp = Hmac::<Sha384>::new_from_slice(b"os.secret-compare.v3")
        .expect("HMAC-SHA384 accepts any key size");
    mac_exp.update(expected);
    let expected_tag = mac_exp.finalize().into_bytes();

    let mut mac_got = Hmac::<Sha384>::new_from_slice(b"os.secret-compare.v3")
        .expect("HMAC-SHA384 accepts any key size");
    mac_got.update(provided);
    mac_got.verify_slice(&expected_tag).is_ok() && provided == expected
}

/// Derive the 32-byte key used to synthesize anti-enumeration challenges for unknown / keyless users.
pub fn derive_fake_salt_secret(fake_salt_env: Option<&str>, session_secret: &str) -> [u8; 32] {
    let ikm = fake_salt_env
        .filter(|s| !s.is_empty())
        .unwrap_or(session_secret);
    pqc_common::hkdf_sha384_derive::<32>(
        ikm.as_bytes(),
        b"os.secret.v3",
        &[b"os.fake-salt-secret.v3"],
    )
}

pub fn fake_salt_secret_from_env(env: &Env) -> Result<[u8; 32]> {
    let fake_env = env
        .secret("FAKE_SALT_SECRET")
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let session_secret = env.secret("SESSION_SECRET")?.to_string();
    Ok(derive_fake_salt_secret(
        fake_env.as_deref(),
        &session_secret,
    ))
}

/// Synthesize deterministic anti-enumeration `(user_id, KdfParams)` for an unknown or keyless username.
///
/// Uses distinct domain-separated HKDF labels for `"recovery"` (`b"os.fake-recovery-salt.v3"`) vs
/// `"login"` (`b"os.fake-kdf-salt.v3"`) so synthetic challenges mirror real accounts whose password
/// and recovery salts diverge after password changes (M8).
pub fn synthetic_challenge_params(
    secret: &[u8; 32],
    username: &str,
    purpose: &str,
) -> (String, pqc_auth::KdfParams) {
    let uid_bytes: [u8; 16] =
        pqc_common::hkdf_sha384_derive(secret, b"os.fake-user-id.v3", &[username.as_bytes()]);
    let salt_domain: &[u8] = if purpose == "recovery" {
        b"os.fake-recovery-salt.v3"
    } else {
        b"os.fake-kdf-salt.v3"
    };
    let salt_bytes: [u8; pqc_auth::KDF_SALT_LEN] =
        pqc_common::hkdf_sha384_derive(secret, salt_domain, &[username.as_bytes()]);
    let mut uid_hex = String::with_capacity(34);
    uid_hex.push_str("u-");
    for b in uid_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut uid_hex, "{b:02x}");
    }
    (uid_hex, pqc_auth::default_kdf_params(salt_bytes))
}

pub fn decode_b64url_exact<const N: usize>(
    b64: &str,
    label: &str,
) -> std::result::Result<[u8; N], String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))?;
    if raw.len() != N {
        return Err(format!(
            "invalid {label} length: expected {N} bytes, got {}",
            raw.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn decode_ml_dsa_sig_b64(b64: &str) -> std::result::Result<Vec<u8>, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "invalid canonical unpadded base64url signature".to_string())?;
    if raw.len() != pqc_auth::ML_DSA_87_SIGNATURE_LEN {
        return Err(format!(
            "invalid ML-DSA-87 signature length: expected {}, got {}",
            pqc_auth::ML_DSA_87_SIGNATURE_LEN,
            raw.len()
        ));
    }
    Ok(raw)
}

pub fn password_change_payload_sha384(
    new_auth_pk: &[u8],
    new_kdf: &pqc_auth::KdfParams,
    new_pw_wrapped: &pqc_auth::WrappedKeySlot,
) -> std::result::Result<[u8; pqc_auth::SHA384_LEN], String> {
    pqc_auth::password_change_payload_sha384(new_auth_pk, new_kdf, new_pw_wrapped)
}

pub fn rotate_identity_payload_sha384(
    new_key_version: u32,
    ml_kem_1024_pk: &[u8],
    ml_dsa_87_pk: &[u8],
    pw_wrapped: &pqc_auth::WrappedKeySlot,
    recovery_wrapped: &pqc_auth::WrappedKeySlot,
) -> std::result::Result<[u8; pqc_auth::SHA384_LEN], String> {
    pqc_auth::rotate_identity_payload_sha384(
        new_key_version,
        ml_kem_1024_pk,
        ml_dsa_87_pk,
        pw_wrapped,
        recovery_wrapped,
    )
}

/// Canonical domain prefix for a single pre-staged rotation handoff item digest (30 bytes).
pub const ROTATE_HANDOFF_ITEM_DIGEST_PREFIX: &[u8] = b"os.pqc.rotate-handoff-item.v1\0";
/// Canonical domain prefix for `POST /api/cloud-auth/rotate-identity` inline `volume_handoffs`
/// digest (26 bytes, v1 wire format preserved unchanged).
pub const ROTATE_HANDOFFS_DIGEST_PREFIX: &[u8] = b"os.pqc.rotate-handoffs.v1\0";
/// Canonical domain prefix for `POST /api/cloud-auth/rotate-identity` `staged_handoff_digests`
/// aggregate digest (32 bytes).
pub const ROTATE_STAGED_DIGESTS_PREFIX: &[u8] = b"os.pqc.rotate-staged-digests.v1\0";
/// Canonical domain prefix binding `base_payload_sha384`, `handoffs_sha384`, and
/// `staged_digests_sha384` into the final `rotate-identity` PoP payload digest (31 bytes).
pub const ROTATE_PAYLOAD_BOUND_V3_PREFIX: &[u8] = b"os.pqc.rotate-payload-bound.v3\0";

/// Digest entry binding one pre-staged `POST /api/cloud-auth/rotation-handoffs` volume handoff
/// into the signed `POST /api/cloud-auth/rotate-identity` proof-of-possession payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedHandoffDigest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub volume_id: String,
    pub handoff_sha384_hex: String,
}

/// Return `true` iff `s` is an exact lowercase 96-character hex-encoded SHA-384 digest.
pub fn is_valid_sha384_hex(s: &str) -> bool {
    s.len() == pqc_auth::SHA384_LEN * 2
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Format a 48-byte SHA-384 digest as lowercase 96-character hex.
pub fn sha384_to_hex(bytes: &[u8; pqc_auth::SHA384_LEN]) -> String {
    let mut out = String::with_capacity(pqc_auth::SHA384_LEN * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Borrowed input for one `volume_handoffs` entry in exact JSON array order.
pub struct RotateHandoffDigestItem<'a> {
    pub tenant: Option<&'a str>,
    pub volume_id: &'a str,
    pub update: &'a abi::remote_volume::KeyEpochUpdate,
}

fn update_sha384_lp(hasher: &mut Sha384, bytes: &[u8]) -> std::result::Result<(), String> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| "rotate-identity handoff field exceeds u32 length".to_string())?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn update_sha384_handoff_item(
    hasher: &mut Sha384,
    h: &RotateHandoffDigestItem<'_>,
) -> std::result::Result<(), String> {
    update_sha384_lp(hasher, h.tenant.unwrap_or("").as_bytes())?;
    update_sha384_lp(hasher, h.volume_id.as_bytes())?;
    let lineage_hex = cowtree::lineage_id_to_hex(&h.update.origin_lineage_id);
    update_sha384_lp(hasher, lineage_hex.as_bytes())?;
    hasher.update(h.update.new_key_epoch.to_be_bytes());
    update_sha384_lp(hasher, &h.update.sealed_keyring)?;
    let wraps_len = u32::try_from(h.update.wraps.len())
        .map_err(|_| "volume_handoffs wraps length exceeds u32".to_string())?;
    hasher.update(wraps_len.to_be_bytes());
    for w in &h.update.wraps {
        update_sha384_lp(hasher, w.recipient_kid_hex.as_bytes())?;
        update_sha384_lp(hasher, w.granter_kid_hex.as_bytes())?;
        let wrap_lineage_hex = cowtree::lineage_id_to_hex(&w.origin_lineage_id);
        update_sha384_lp(hasher, wrap_lineage_hex.as_bytes())?;
        hasher.update(w.key_epoch.to_be_bytes());
        update_sha384_lp(hasher, w.wrap_json.as_bytes())?;
    }
    Ok(())
}

/// Compute canonical lowercase 96-hex SHA-384 digest over a single rotation handoff item:
/// `SHA-384("os.pqc.rotate-handoff-item.v1\0" || lp(tenant_or_empty) || lp(volume_id) ||
///  lp(origin_lineage_id) || u32_be(new_key_epoch) || lp(sealed_keyring) || u32_be(wraps.len()) ||
///  wraps...)`.
pub fn rotate_identity_handoff_item_sha384_hex(
    h: &RotateHandoffDigestItem<'_>,
) -> std::result::Result<String, String> {
    let mut hasher = Sha384::new();
    hasher.update(ROTATE_HANDOFF_ITEM_DIGEST_PREFIX);
    update_sha384_handoff_item(&mut hasher, h)?;
    let digest: [u8; pqc_auth::SHA384_LEN] = hasher.finalize().into();
    Ok(sha384_to_hex(&digest))
}

/// Compute canonical `handoffs_sha384` over `volume_handoffs` in exact JSON array order:
/// `SHA-384("os.pqc.rotate-handoffs.v1\0" || u32_be(len) || entries...)`.
pub fn rotate_identity_handoffs_sha384(
    handoffs: &[RotateHandoffDigestItem<'_>],
) -> std::result::Result<[u8; pqc_auth::SHA384_LEN], String> {
    let mut hasher = Sha384::new();
    hasher.update(ROTATE_HANDOFFS_DIGEST_PREFIX);
    let count = u32::try_from(handoffs.len())
        .map_err(|_| "volume_handoffs length exceeds u32".to_string())?;
    hasher.update(count.to_be_bytes());
    for h in handoffs {
        update_sha384_handoff_item(&mut hasher, h)?;
    }
    Ok(hasher.finalize().into())
}

/// Compute canonical `staged_digests_sha384` over `staged_handoff_digests` in exact JSON array
/// order:
/// `SHA-384("os.pqc.rotate-staged-digests.v1\0" || u32_be(len) ||
///  (lp(tenant_or_empty) || lp(volume_id) || lp(handoff_sha384_hex))...)`.
pub fn rotate_identity_staged_digests_sha384(
    digests: &[StagedHandoffDigest],
) -> std::result::Result<[u8; pqc_auth::SHA384_LEN], String> {
    let mut hasher = Sha384::new();
    hasher.update(ROTATE_STAGED_DIGESTS_PREFIX);
    let count = u32::try_from(digests.len())
        .map_err(|_| "staged_handoff_digests length exceeds u32".to_string())?;
    hasher.update(count.to_be_bytes());
    for d in digests {
        if !is_valid_sha384_hex(&d.handoff_sha384_hex) {
            return Err("Invalid staged_handoff_digests handoff_sha384_hex".to_string());
        }
        update_sha384_lp(&mut hasher, d.tenant.as_deref().unwrap_or("").as_bytes())?;
        update_sha384_lp(&mut hasher, d.volume_id.as_bytes())?;
        update_sha384_lp(&mut hasher, d.handoff_sha384_hex.as_bytes())?;
    }
    Ok(hasher.finalize().into())
}

/// Bind `base_payload_sha384` (from [`rotate_identity_payload_sha384`]), `handoffs_sha384`
/// (from [`rotate_identity_handoffs_sha384`]), and `staged_digests_sha384`
/// (from [`rotate_identity_staged_digests_sha384`]) into the final `rotate-identity` PoP digest:
/// `SHA-384("os.pqc.rotate-payload-bound.v3\0" || base_payload_sha384[48] || handoffs_sha384[48] ||
///  staged_digests_sha384[48])`.
pub fn bind_rotate_identity_payload_sha384(
    base_payload_sha384: &[u8; pqc_auth::SHA384_LEN],
    handoffs_sha384: &[u8; pqc_auth::SHA384_LEN],
    staged_digests_sha384: &[u8; pqc_auth::SHA384_LEN],
) -> [u8; pqc_auth::SHA384_LEN] {
    let mut hasher = Sha384::new();
    hasher.update(ROTATE_PAYLOAD_BOUND_V3_PREFIX);
    hasher.update(base_payload_sha384);
    hasher.update(handoffs_sha384);
    hasher.update(staged_digests_sha384);
    hasher.finalize().into()
}
pub fn random_token() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        random_token_js()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Read;
        let mut bytes = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut rng| rng.read_exact(&mut bytes))
            .expect("system random source unavailable");
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
pub fn now() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        Date::now().as_millis() / 1000
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000)
    }
}
/// Seconds since 1970 and nanoseconds past them, to the millisecond the clock gives.
pub fn clock() -> (u64, u32) {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = Date::now().as_millis();
        (ms / 1000, (ms % 1000) as u32 * 1_000_000)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dur = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        (dur.as_secs(), dur.subsec_nanos())
    }
}
/// The token of the cookie `name` the request carries, if it is one (64 hexadecimal digits).
fn raw_cookie(req: &Request, name: &str) -> Option<String> {
    let cookies = req.headers().get("Cookie").ok()??;
    let token = cookies
        .split(';')
        .map(str::trim)
        .find_map(|s| s.strip_prefix(&format!("{name}=")))?;
    Some(token.to_string())
}
fn valid_token(token: String) -> Option<String> {
    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())).then_some(token)
}
pub fn cookie_token(req: &Request, name: &str) -> Option<String> {
    raw_cookie(req, name).and_then(valid_token)
}
/// The stored key of the request's session token: its hash, so stored keys cannot sign in.
pub fn token_key(req: &Request) -> Option<String> {
    cookie_token(req, COOKIE).map(|token| token_hash(&token))
}
/// A token as stored: its SHA-384 (64-char unpadded base64url, 48 bytes), so a store's
/// contents cannot be replayed as a capability.
pub fn token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha384::digest(token.as_bytes()))
}
/// The key of the request's signed-out browser (`GUEST_COOKIE`), which no session's key can be.
pub fn guest_key(req: &Request) -> Option<String> {
    cookie_token(req, GUEST_COOKIE).map(|token| format!("guest.{}", token_hash(&token)))
}
/// Parse a canonical base-10 `u32` UID (ASCII digits only, no sign/whitespace, no leading zeros
/// except `"0"` itself).
pub(crate) fn parse_canonical_uid(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse::<u32>().ok()
}
/// Parse the optional `X-OS-Expected-Uid` request header. Present malformed/empty values fail
/// closed with HTTP `400`.
pub(crate) fn parse_expected_uid(req: &Request) -> std::result::Result<Option<u32>, crate::api::Reply> {
    let raw = req
        .headers()
        .get(HDR_EXPECTED_UID)
        .map_err(|_| crate::api::Reply::error("Invalid X-OS-Expected-Uid header", 400))?;
    match raw {
        None => Ok(None),
        Some(value) => parse_canonical_uid(&value)
            .map(Some)
            .ok_or_else(|| crate::api::Reply::error("Invalid X-OS-Expected-Uid header", 400)),
    }
}
/// Reject with HTTP `409 {"error":"cloud_session_changed"}` when `expected` is set and does not
/// match `caller_uid`.
pub(crate) fn check_expected_uid_value(
    expected: Option<u32>,
    caller_uid: u32,
) -> std::result::Result<(), crate::api::Reply> {
    if let Some(want) = expected
        && caller_uid != want
    {
        return Err(crate::api::Reply::error("cloud_session_changed", 409));
    }
    Ok(())
}
/// Atomically verify the optional `X-OS-Expected-Uid` header on `req` against `caller_uid`.
#[allow(dead_code)]
pub(crate) fn check_expected_uid(
    req: &Request,
    caller_uid: u32,
) -> std::result::Result<(), crate::api::Reply> {
    let expected = parse_expected_uid(req)?;
    check_expected_uid_value(expected, caller_uid)
}
/// Check optional `expected` UID against the live browser session in `c`.
/// When signed in as a different user (or guest), returns `409 {"error":"cloud_session_changed"}`.
/// When signed out, returns `409` if `require_signed_in_if_expected` is `true`, otherwise `Ok(())`
/// so callers enforcing authentication continue returning `401`.
pub(crate) fn check_expected_uid_session(
    c: &impl Store,
    key: Option<&str>,
    expected: Option<u32>,
    require_signed_in_if_expected: bool,
) -> std::result::Result<(), crate::api::Reply> {
    let Some(want) = expected else {
        return Ok(());
    };
    if signed_in(c, key) {
        let who = identity(c, key);
        if is_guest_id(who.id) || who.id != want {
            return Err(crate::api::Reply::error("cloud_session_changed", 409));
        }
        return Ok(());
    }
    if require_signed_in_if_expected {
        return Err(crate::api::Reply::error("cloud_session_changed", 409));
    }
    Ok(())
}
/// The session a request is of, as its descriptors are kept: the signed-in one, `key`, or,
/// signed out, the browser's own, `guest`.
pub fn sid(c: &impl Store, key: Option<&str>, guest: Option<&str>) -> Option<String> {
    match live_session(c, key) {
        Some(_) => key.map(str::to_string),
        None => guest.map(str::to_string),
    }
}
/// The cookie that makes a signed-out browser a session of its own.
pub fn guest_cookie(https: bool, token: &str) -> String {
    format!(
        "{GUEST_COOKIE}={token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age={}{}",
        400 * 24 * 60 * 60,
        if https { "; Secure" } else { "" }
    )
}
fn live_session(c: &impl Store, key: Option<&str>) -> Option<Session> {
    key.and_then(|k| c.session(k)).filter(|s| s.expires > now())
}
pub fn identity(c: &impl Store, key: Option<&str>) -> Identity {
    live_session(c, key)
        .and_then(|s| c.user_by_id(s.user))
        .filter(|(_, u)| !u.locked)
        .map(|(_, u)| {
            let mut id = Identity::of(&u);
            if !is_guest_id(id.id) {
                id.groups.insert(crate::store::USERS_GID);
            }
            id
        })
        .unwrap_or_else(Identity::guest)
}
/// Who the request is: its signed-in account, or, signed out, the browser's own guest account
/// (`guest-<uuid>`), made if this browser has not been here. A locked account is nobody's.
pub fn identity_of(c: &mut crate::db::Db, key: Option<&str>, guest: Option<&str>) -> Identity {
    let who = identity(c, key);
    if !is_guest_id(who.id) {
        return who;
    }
    guest
        .map(|guest| c.guest_identity(guest, now()))
        .unwrap_or_else(Identity::guest)
}
/// The same, under sudo when `requested` and the account may (a signed-in wheel member's
/// timestamp). A guest is no wheel member: its sudo is refused, never run as another identity.
pub fn elevated_of(
    c: &mut crate::db::Db,
    key: Option<&str>,
    guest: Option<&str>,
    requested: bool,
) -> std::result::Result<Identity, String> {
    if !requested {
        return Ok(identity_of(c, key, guest));
    }
    elevated(c, key, true)
}
/// Whether the request's session is signed in (not a signed-out browser's guest).
pub fn signed_in(c: &impl Store, key: Option<&str>) -> bool {
    live_session(c, key).is_some()
}
/// Whether the request's session has an active step-up reauthentication (`pqcSudo`) window.
/// Never short-circuits on `uid == 0`.
pub fn sudo_active(c: &impl Store, key: Option<&str>) -> bool {
    live_session(c, key).is_some_and(|s| s.sudo_until > now())
}
/// Verify step-up reauthentication (`pqcSudo`) when `requested`.
/// Never short-circuits on `uid == 0` and never escalates `wheel` to `Identity::root()` across tenants.
pub fn elevated(
    c: &impl Store,
    key: Option<&str>,
    requested: bool,
) -> std::result::Result<Identity, String> {
    let who = identity(c, key);
    if !requested {
        return Ok(who);
    }
    if is_guest_id(who.id) || !signed_in(c, key) {
        return Err("Sign in to Cloud first".into());
    }
    if !sudo_active(c, key) {
        return Err("sudo requires reauthentication with your own password".into());
    }
    Ok(who)
}
pub fn cookie(https: bool, token: &str, age: u64) -> String {
    format!(
        "{COOKIE}={token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age={age}{}",
        if https { "; Secure" } else { "" }
    )
}

/// Return `true` when TLS-terminating proxy/tunnel headers (`CF-Visitor` or `X-Forwarded-Proto`)
/// report that the external client connected over HTTPS.
pub fn forwarded_https(cf_visitor: Option<&str>, x_forwarded_proto: Option<&str>) -> bool {
    if let Some(raw) = cf_visitor
        && let Ok(val) = serde_json::from_str::<Value>(raw)
        && val
            .get("scheme")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        return true;
    }
    if let Some(raw) = x_forwarded_proto
        && let Some(first) = raw.split(',').next()
        && first.trim().eq_ignore_ascii_case("https")
    {
        return true;
    }
    false
}

/// Resolve the canonical client-facing `(origin, is_https)` for `url` and forwarded-proto headers.
/// Never downgrades an `https://` URL to `http://` and never alters hostname/authority; strictly
/// upgrades `http://<host>` -> `https://<host>` when behind a TLS-terminating tunnel/proxy (e.g.
/// `cloudflared` -> local `wrangler dev`, `#157`).
pub fn effective_origin_parts(
    url: &Url,
    cf_visitor: Option<&str>,
    x_forwarded_proto: Option<&str>,
) -> (String, bool) {
    if url.scheme() == "https" {
        return (url.origin().ascii_serialization(), true);
    }
    if url.scheme() == "http" && forwarded_https(cf_visitor, x_forwarded_proto) {
        let mut upgraded = url.clone();
        if upgraded.port() == Some(80) {
            let _ = upgraded.set_port(None);
        }
        if upgraded.set_scheme("https").is_ok() {
            return (upgraded.origin().ascii_serialization(), true);
        }
    }
    (url.origin().ascii_serialization(), false)
}

/// Verify that a present `Origin` header matches the target request origin.
/// On production `https://` and direct `http://`, requires exact byte equality with `url.origin()`.
/// When `url.scheme() == "http"` is upgraded to `https://` via forwarded-HTTPS headers, accepts
/// either the canonical `https://<host>` origin OR Wrangler `ProxyWorker`'s same-host `http://<host>`
/// rewrite (`#157`), while still rejecting missing origins or any different host/port.
pub fn origin_header_matches(
    origin_hdr: Option<&str>,
    url: &Url,
    cf_visitor: Option<&str>,
    x_forwarded_proto: Option<&str>,
) -> bool {
    let Some(hdr) = origin_hdr else {
        return false;
    };
    let (effective, is_https) = effective_origin_parts(url, cf_visitor, x_forwarded_proto);
    if hdr == effective {
        return true;
    }
    url.scheme() == "http" && is_https && hdr == url.origin().ascii_serialization()
}

pub fn effective_request_origin(req: &Request, url: &Url) -> Result<(String, bool)> {
    let cf_visitor = req.headers().get("CF-Visitor")?;
    let x_forwarded_proto = req.headers().get("X-Forwarded-Proto")?;
    Ok(effective_origin_parts(
        url,
        cf_visitor.as_deref(),
        x_forwarded_proto.as_deref(),
    ))
}

pub fn is_https_request(req: &Request, url: &Url) -> Result<bool> {
    Ok(effective_request_origin(req, url)?.1)
}

pub fn origin_matches_request(req: &Request, url: &Url) -> Result<bool> {
    let origin_hdr = req.headers().get("Origin")?;
    let cf_visitor = req.headers().get("CF-Visitor")?;
    let x_forwarded_proto = req.headers().get("X-Forwarded-Proto")?;
    Ok(origin_header_matches(
        origin_hdr.as_deref(),
        url,
        cf_visitor.as_deref(),
        x_forwarded_proto.as_deref(),
    ))
}

pub fn optional_origin_matches_request(req: &Request, url: &Url) -> Result<bool> {
    let Some(origin_hdr) = req.headers().get("Origin")? else {
        return Ok(true);
    };
    let cf_visitor = req.headers().get("CF-Visitor")?;
    let x_forwarded_proto = req.headers().get("X-Forwarded-Proto")?;
    Ok(origin_header_matches(
        Some(origin_hdr.as_str()),
        url,
        cf_visitor.as_deref(),
        x_forwarded_proto.as_deref(),
    ))
}
pub fn session_view(c: &impl Store, key: Option<&str>) -> Value {
    let who = identity(c, key);
    let home = c
        .user_by_id(who.id)
        .map(|(_, u)| u.home)
        .unwrap_or_else(|| "/".into());
    json!({"writable":signed_in(c,key),"authenticated":signed_in(c,key),"username":c.username(who.id),"uid":who.id,"group":c.groupname(who.group),"groups":who.groups.iter().map(|g|c.groupname(*g)).collect::<Vec<_>>(),"home":home,"can_sudo":c.can_sudo(&who),"sudo_active":sudo_active(c,key)})
}
fn session_reply_body(c: &impl Store, uid: u32) -> Value {
    let (who, home) = match c.user_by_id(uid) {
        Some((_, u)) => (Identity::of(&u), u.home),
        None => (
            Identity {
                id: uid,
                group: uid,
                groups: [uid].into(),
            },
            String::new(),
        ),
    };
    let groups: Vec<u32> = who.groups.iter().copied().collect();
    json!({
        "writable": true,
        "username": c.username(uid),
        "uid": uid,
        "gid": who.group,
        "groups": groups,
        "home": home,
    })
}
/// Replace the request's session with a new one for `uid`, returning the reply and the new
/// token for the cookie.
pub fn issue(c: &mut impl Store, key: Option<&str>, uid: u32) -> (Value, String) {
    if let Some(key) = key {
        c.delete_session(key);
    }
    c.delete_expired_sessions(now());
    let token = random_token();
    let key = token_hash(&token);
    c.set_session(
        &key,
        &Session {
            user: uid,
            expires: now() + TTL,
            sudo_until: 0,
        },
    );
    (session_reply_body(c, uid), token)
}
/// Renew an already-live session for the exact same `uid` (preserving the shared browser cookie
/// and its `Machine`/`vfs_sessions` namespace when a second tab signs into Cloud as the same
/// account after re-verifying credentials), or issue a brand-new session when signed out,
/// expired, or switching accounts.
pub fn renew_or_issue(
    c: &mut impl Store,
    existing_token: Option<&str>,
    key: Option<&str>,
    uid: u32,
) -> (Value, String) {
    if let (Some(token), Some(key)) = (existing_token, key)
        && token_hash(token) == key
        && live_session(c, Some(key)).is_some_and(|s| s.user == uid)
    {
        c.delete_expired_sessions(now());
        c.set_session(
            key,
            &Session {
                user: uid,
                expires: now() + TTL,
                sudo_until: 0,
            },
        );
        return (session_reply_body(c, uid), token.to_string());
    }
    issue(c, key, uid)
}
pub async fn limited(req: &Request, env: &Env, action: &str) -> Result<bool> {
    limited_by(req, env, "LOGIN_LIMIT", action).await
}
/// Whether the client of `req` did `action` too often, as the rate limiter `binding` counts.
pub async fn limited_by(req: &Request, env: &Env, binding: &str, action: &str) -> Result<bool> {
    let ip = req
        .headers()
        .get("CF-Connecting-IP")?
        .unwrap_or_else(|| "local".into());
    Ok(!env
        .rate_limiter(binding)?
        .limit(format!("{action}:{ip}"))
        .await?
        .success)
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_core::permissions::{Id, Node};
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct MockStore {
        users: BTreeMap<String, User>,
        groups: BTreeMap<String, u32>,
        sessions: BTreeMap<String, Session>,
        next_uid: u32,
        next_gid: u32,
    }

    impl Store for MockStore {
        fn node(&self, _path: &str) -> Option<Node> {
            None
        }
        fn children(&self, _path: &str) -> Vec<(String, Node)> {
            Vec::new()
        }
        fn subtree(&self, _path: &str) -> Vec<(String, Node)> {
            Vec::new()
        }
        fn set_node(&mut self, _path: &str, _node: &Node) {}
        fn delete_node(&mut self, _path: &str) {}
        fn xattrs(&self, _ino: u64) -> BTreeMap<String, Vec<u8>> {
            BTreeMap::new()
        }
        fn set_xattrs(&mut self, _ino: u64, _attrs: &BTreeMap<String, Vec<u8>>) {}
        fn user(&self, name: &str) -> Option<User> {
            self.users.get(name).cloned()
        }
        fn user_by_id(&self, id: u32) -> Option<(String, User)> {
            self.users
                .iter()
                .find(|(_, u)| u.id == id)
                .map(|(n, u)| (n.clone(), u.clone()))
        }
        fn users(&self) -> Vec<(String, User)> {
            self.users
                .iter()
                .map(|(n, u)| (n.clone(), u.clone()))
                .collect()
        }
        fn set_user(&mut self, name: &str, user: &User) {
            self.users.insert(name.to_owned(), user.clone());
        }
        fn delete_user(&mut self, name: &str) {
            self.users.remove(name);
        }
        fn group(&self, name: &str) -> Option<u32> {
            self.groups.get(name).copied()
        }
        fn group_name(&self, id: u32) -> Option<String> {
            self.groups
                .iter()
                .find(|(_, g)| **g == id)
                .map(|(n, _)| n.clone())
        }
        fn groups(&self) -> Vec<(String, u32)> {
            self.groups.iter().map(|(n, g)| (n.clone(), *g)).collect()
        }
        fn set_group(&mut self, name: &str, id: u32) {
            self.groups.insert(name.to_owned(), id);
        }
        fn delete_group(&mut self, name: &str) {
            self.groups.remove(name);
        }
        fn session(&self, key: &str) -> Option<Session> {
            self.sessions.get(key).cloned()
        }
        fn set_session(&mut self, key: &str, session: &Session) {
            self.sessions.insert(key.to_owned(), session.clone());
        }
        fn delete_session(&mut self, key: &str) {
            self.sessions.remove(key);
        }
        fn delete_sessions(&mut self, user: u32) {
            self.sessions.retain(|_, s| s.user != user);
        }
        fn delete_expired_sessions(&mut self, ts: u64) {
            self.sessions.retain(|_, s| s.expires > ts);
        }
        fn next_id(&mut self, kind: Id) -> u32 {
            match kind {
                Id::User => {
                    self.next_uid += 1;
                    self.next_uid
                }
                Id::Group => {
                    self.next_gid += 1;
                    self.next_gid
                }
            }
        }
    }

    #[test]
    fn issue_includes_numeric_uid_gid_and_groups_and_replaces_session() {
        let mut store = MockStore::default();
        store.set_group("alice", 1005);
        store.set_group("wheel", 10);
        store.set_group("devs", 2000);
        store.set_user(
            "alice",
            &User {
                id: 1005,
                group: 1005,
                groups: BTreeSet::from([10, 2000]),
                home: "/home/alice".into(),
                locked: false,
                salt: "salt".into(),
                hash: "hash".into(),
            },
        );
        store.set_session(
            "old-key",
            &Session {
                user: 999,
                expires: now() + 3600,
                sudo_until: 0,
            },
        );

        let (body, token) = issue(&mut store, Some("old-key"), 1005);
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(body["writable"], json!(true));
        assert_eq!(body["username"], json!("alice"));
        assert_eq!(body["uid"], json!(1005));
        assert_eq!(body["gid"], json!(1005));
        assert_eq!(body["groups"], json!([10, 1005, 2000]));
        assert_eq!(body["home"], json!("/home/alice"));

        assert!(store.session("old-key").is_none());
        let hashed = token_hash(&token);
        assert_eq!(hashed.len(), 64);
        assert!(
            hashed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        let stored = store.session(&hashed).expect("new session");
        assert_eq!(stored.user, 1005);
        assert_eq!(stored.sudo_until, 0);
        assert!(stored.expires > now());
    }

    #[test]
    fn token_hash_fake_salt_anti_enumeration_and_ct_eq() {
        // FIPS 180-4 SHA-384("abc") encoded with unpadded base64url (48 bytes -> 64 chars).
        assert_eq!(
            token_hash("abc"),
            "ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP_W-2AhgcroefMI1i67KE0yCWn"
        );
        assert_eq!(token_hash("abc").len(), 64);

        // Constant-time secret check handles matching, mismatched, and different-length inputs.
        assert!(ct_eq_secret(b"bootstrap-secret-123", b"bootstrap-secret-123"));
        assert!(!ct_eq_secret(b"bootstrap-secret-124", b"bootstrap-secret-123"));
        assert!(!ct_eq_secret(b"short", b"bootstrap-secret-123"));
        assert!(!ct_eq_secret(b"", b"nonempty"));

        // Anti-enumeration synthetic challenge params are deterministic per (secret, username),
        // distinct across usernames and secrets, and satisfy production Argon2id defaults.
        let s1 = derive_fake_salt_secret(Some("dedicated-fake-secret"), "session-secret");
        let s2 = derive_fake_salt_secret(None, "session-secret");
        assert_ne!(s1, s2);
        let (u1, k1) = synthetic_challenge_params(&s1, "ghost", "login");
        let (u1_again, k1_again) = synthetic_challenge_params(&s1, "ghost", "login");
        let (u1_rec, k1_rec) = synthetic_challenge_params(&s1, "ghost", "recovery");
        let (u2, k2) = synthetic_challenge_params(&s1, "other", "login");
        assert_eq!(u1, u1_again);
        assert_eq!(k1, k1_again);
        assert_eq!(u1, u1_rec, "synthetic login and recovery must share user_id");
        assert_ne!(
            k1.salt_b64, k1_rec.salt_b64,
            "synthetic login and recovery must use distinct salts (M8)"
        );
        assert_ne!(u1, u2);
        assert_ne!(k1.salt_b64, k2.salt_b64);
        assert!(valid_standard_user_id(&u1));
        assert_eq!(k1.m_kib, pqc_auth::DEFAULT_M_KIB);
        assert_eq!(k1.t, pqc_auth::DEFAULT_T);
        assert_eq!(k1.p, pqc_auth::DEFAULT_P);
        assert!(pqc_auth::validate_kdf_params(&k1).is_ok());
        assert!(valid_user_id(ROOT_USER_ID));
        assert!(!valid_standard_user_id(ROOT_USER_ID));
    }

    #[test]
    fn renew_or_issue_preserves_live_same_user_and_rotates_on_expired_cross_user_or_mismatch() {
        let mut store = MockStore::default();
        for (name, uid) in [("alice", 1005u32), ("bob", 1006u32)] {
            store.set_group(name, uid);
            store.set_user(
                name,
                &User {
                    id: uid,
                    group: uid,
                    groups: BTreeSet::new(),
                    home: format!("/home/{name}"),
                    locked: false,
                    salt: "salt".into(),
                    hash: "hash".into(),
                },
            );
        }

        // 1. Live same-user session preserves token, extends expires, and resets sudo_until to 0.
        let tok_a = "a".repeat(64);
        let key_a = token_hash(&tok_a);
        let initial_exp = now() + 60;
        store.set_session(
            &key_a,
            &Session {
                user: 1005,
                expires: initial_exp,
                sudo_until: now() + 300,
            },
        );
        let (body, returned) = renew_or_issue(&mut store, Some(&tok_a), Some(&key_a), 1005);
        assert_eq!(returned, tok_a);
        assert_eq!(body["uid"], json!(1005));
        let renewed = store.session(&key_a).expect("renewed session");
        assert_eq!(renewed.user, 1005);
        assert_eq!(renewed.sudo_until, 0);
        assert!(renewed.expires > initial_exp);

        // 2. Mismatched token/key falls back to issuing a fresh session.
        let (_, mismatch_tok) =
            renew_or_issue(&mut store, Some(&"b".repeat(64)), Some(&key_a), 1005);
        assert_ne!(mismatch_tok, tok_a);
        assert!(store.session(&key_a).is_none());

        // 3. Cross-user login deletes the old session and issues a new token.
        let key_m = token_hash(&mismatch_tok);
        let (_, bob_tok) = renew_or_issue(&mut store, Some(&mismatch_tok), Some(&key_m), 1006);
        assert_ne!(bob_tok, mismatch_tok);
        assert!(store.session(&key_m).is_none());
        assert_eq!(store.session(&token_hash(&bob_tok)).unwrap().user, 1006);

        // 4. Expired same-user session rotates to a fresh token.
        let tok_exp = "c".repeat(64);
        let key_exp = token_hash(&tok_exp);
        store.set_session(
            &key_exp,
            &Session {
                user: 1006,
                expires: now().saturating_sub(10),
                sudo_until: 0,
            },
        );
        let (_, rotated_tok) = renew_or_issue(&mut store, Some(&tok_exp), Some(&key_exp), 1006);
        assert_ne!(rotated_tok, tok_exp);
        assert!(store.session(&key_exp).is_none());
        assert_eq!(store.session(&token_hash(&rotated_tok)).unwrap().user, 1006);
    }

    #[test]
    fn rotate_identity_handoffs_sha384_golden_and_sensitivity() {
        let to_hex = |b: &[u8; pqc_auth::SHA384_LEN]| -> String {
            b.iter().map(|x| format!("{x:02x}")).collect()
        };
        let empty_digest = rotate_identity_handoffs_sha384(&[]).unwrap();
        let empty_hex = to_hex(&empty_digest);
        eprintln!("EMPTY_HANDOFFS_SHA384_HEX={empty_hex}");
        assert_eq!(
            empty_hex,
            "51a333404158bec0d9a9dd03b78443bdf43e9602db8225378203c46b09614195a2ecf18c35aa28b628448eb61610c050"
        );
        assert_eq!(ROTATE_HANDOFF_ITEM_DIGEST_PREFIX.len(), 30);
        assert_eq!(ROTATE_HANDOFFS_DIGEST_PREFIX.len(), 26);
        assert_eq!(ROTATE_STAGED_DIGESTS_PREFIX.len(), 32);
        assert_eq!(ROTATE_PAYLOAD_BOUND_V3_PREFIX.len(), 31);

        let empty_staged = rotate_identity_staged_digests_sha384(&[]).unwrap();
        let empty_staged_hex = to_hex(&empty_staged);
        eprintln!("EMPTY_STAGED_DIGESTS_SHA384_HEX={empty_staged_hex}");
        assert_eq!(
            empty_staged_hex,
            "9a3cb57e61f03f4eab5b553688ee286ec08e6940307b8ebb4b6fe5d26609ee5f94fe94c110efdb2964f81bd514d3f7c0"
        );

        let base = [0x42u8; pqc_auth::SHA384_LEN];
        let bound_empty = bind_rotate_identity_payload_sha384(&base, &empty_digest, &empty_staged);
        assert_ne!(bound_empty, base);

        let lin1 = cowtree::lineage_id_from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
        let lin2 = cowtree::lineage_id_from_hex("1112131415161718191a1b1c1d1e1f20").unwrap();
        let w1 = abi::remote_volume::StoredDekWrap {
            recipient_kid_hex: "a".repeat(96),
            granter_kid_hex: "b".repeat(96),
            origin_lineage_id: lin1,
            key_epoch: 2,
            wrap_json: r#"{"v":2,"k":"1"}"#.into(),
        };
        let w2 = abi::remote_volume::StoredDekWrap {
            recipient_kid_hex: "c".repeat(96),
            granter_kid_hex: "b".repeat(96),
            origin_lineage_id: lin1,
            key_epoch: 2,
            wrap_json: r#"{"v":2,"k":"2"}"#.into(),
        };
        let upd = abi::remote_volume::KeyEpochUpdate {
            origin_lineage_id: lin1,
            new_key_epoch: 2,
            wraps: vec![w1.clone(), w2.clone()],
            sealed_keyring: vec![1, 2, 3, 4],
        };
        let h_none = rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
            tenant: None,
            volume_id: "home",
            update: &upd,
        }])
        .unwrap();
        let h_empty_str = rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
            tenant: Some(""),
            volume_id: "home",
            update: &upd,
        }])
        .unwrap();
        assert_eq!(h_none, h_empty_str, "None and Some(\"\") must hash identically");
        assert_ne!(h_none, empty_digest);

        let h_u10 = rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
            tenant: Some("u10"),
            volume_id: "home",
            update: &upd,
        }])
        .unwrap();
        assert_ne!(h_u10, h_none);
        assert_ne!(
            bind_rotate_identity_payload_sha384(&base, &h_u10, &empty_staged),
            bound_empty
        );

        // Mutating volume_id, lineage, epoch, keyring, wrap order, or wrap_json changes digest.
        assert_ne!(
            rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "work",
                update: &upd,
            }])
            .unwrap(),
            h_u10
        );
        let mut upd_lin = upd.clone();
        upd_lin.origin_lineage_id = lin2;
        assert_ne!(
            rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &upd_lin,
            }])
            .unwrap(),
            h_u10
        );
        let mut upd_ep = upd.clone();
        upd_ep.new_key_epoch = 3;
        assert_ne!(
            rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &upd_ep,
            }])
            .unwrap(),
            h_u10
        );
        let mut upd_kr = upd.clone();
        upd_kr.sealed_keyring.push(5);
        assert_ne!(
            rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &upd_kr,
            }])
            .unwrap(),
            h_u10
        );
        let mut upd_swap = upd.clone();
        upd_swap.wraps.swap(0, 1);
        assert_ne!(
            rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &upd_swap,
            }])
            .unwrap(),
            h_u10
        );
        let mut upd_json = upd.clone();
        upd_json.wraps[0].wrap_json.push(' ');
        assert_ne!(
            rotate_identity_handoffs_sha384(&[RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &upd_json,
            }])
            .unwrap(),
            h_u10
        );

        // Single-item staged handoff digest & staged_digests_sha384 sensitivity + validation.
        let item_none = rotate_identity_handoff_item_sha384_hex(&RotateHandoffDigestItem {
            tenant: None,
            volume_id: "home",
            update: &upd,
        })
        .unwrap();
        let item_empty = rotate_identity_handoff_item_sha384_hex(&RotateHandoffDigestItem {
            tenant: Some(""),
            volume_id: "home",
            update: &upd,
        })
        .unwrap();
        assert!(is_valid_sha384_hex(&item_none));
        assert_eq!(item_none, item_empty);
        let item_u10 = rotate_identity_handoff_item_sha384_hex(&RotateHandoffDigestItem {
            tenant: Some("u10"),
            volume_id: "home",
            update: &upd,
        })
        .unwrap();
        assert_ne!(item_u10, item_none);
        assert_ne!(item_u10, to_hex(&h_u10), "distinct domain prefix from v1 array digest");
        let item_kr = rotate_identity_handoff_item_sha384_hex(&RotateHandoffDigestItem {
            tenant: Some("u10"),
            volume_id: "home",
            update: &upd_kr,
        })
        .unwrap();
        assert_ne!(item_kr, item_u10);

        let d_none = StagedHandoffDigest {
            tenant: None,
            volume_id: "home".into(),
            handoff_sha384_hex: item_none.clone(),
        };
        let d_empty = StagedHandoffDigest {
            tenant: Some(String::new()),
            volume_id: "home".into(),
            handoff_sha384_hex: item_none.clone(),
        };
        assert_eq!(
            rotate_identity_staged_digests_sha384(std::slice::from_ref(&d_none)).unwrap(),
            rotate_identity_staged_digests_sha384(&[d_empty]).unwrap(),
        );
        let d_u10 = StagedHandoffDigest {
            tenant: Some("u10".into()),
            volume_id: "home".into(),
            handoff_sha384_hex: item_u10.clone(),
        };
        let d_work = StagedHandoffDigest {
            tenant: Some("u10".into()),
            volume_id: "work".into(),
            handoff_sha384_hex: item_kr,
        };
        let s_ab = rotate_identity_staged_digests_sha384(&[d_u10.clone(), d_work.clone()]).unwrap();
        let s_ba = rotate_identity_staged_digests_sha384(&[d_work, d_u10]).unwrap();
        assert_ne!(s_ab, empty_staged);
        assert_ne!(s_ab, s_ba, "array order must affect staged_digests_sha384");
        assert_ne!(
            bind_rotate_identity_payload_sha384(&base, &empty_digest, &s_ab),
            bound_empty,
            "adding staged digests must alter v3 bound payload digest"
        );
        assert!(rotate_identity_staged_digests_sha384(&[StagedHandoffDigest {
            tenant: None,
            volume_id: "home".into(),
            handoff_sha384_hex: item_none.to_uppercase(),
        }])
        .is_err());
        assert!(serde_json::from_value::<StagedHandoffDigest>(json!({
            "volume_id": "home",
            "handoff_sha384_hex": item_none,
            "extra": true,
        }))
        .is_err());
    }

    #[test]
    fn elevated_and_session_view_have_no_root_shortcut_or_wheel_escalation() {
        let mut store = MockStore::default();
        store.set_group("root", 0);
        store.set_group("wheel", 10);
        store.set_group("alice", 1001);
        store.set_user(
            "root",
            &User {
                id: 0,
                group: 0,
                groups: BTreeSet::from([0]),
                home: "/root".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        store.set_user(
            "alice",
            &User {
                id: 1001,
                group: 1001,
                groups: BTreeSet::from([10, 1001]),
                home: "/home/alice".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        store.set_session(
            "root-sess",
            &Session {
                user: 0,
                expires: now() + 3600,
                sudo_until: 0,
            },
        );
        store.set_session(
            "alice-sess",
            &Session {
                user: 1001,
                expires: now() + 3600,
                sudo_until: 0,
            },
        );
        // Root without active sudo_until must NOT bypass step-up reauth.
        assert_eq!(
            session_view(&store, Some("root-sess"))["sudo_active"],
            json!(false)
        );
        assert!(elevated(&store, Some("root-sess"), true).is_err());
        // With fresh sudo_until, root receives its own identity.
        store.set_session(
            "root-sess",
            &Session {
                user: 0,
                expires: now() + 3600,
                sudo_until: now() + 300,
            },
        );
        assert_eq!(
            session_view(&store, Some("root-sess"))["sudo_active"],
            json!(true)
        );
        assert_eq!(elevated(&store, Some("root-sess"), true).unwrap().id, 0);

        // Wheel member Alice with fresh sudo_until MUST stay uid 1001 (never Identity::root()!).
        assert!(elevated(&store, Some("alice-sess"), true).is_err());
        store.set_session(
            "alice-sess",
            &Session {
                user: 1001,
                expires: now() + 3600,
                sudo_until: now() + 300,
            },
        );
        let id = elevated(&store, Some("alice-sess"), true).unwrap();
        assert_eq!(id.id, 1001, "pqcSudo must NEVER escalate wheel to uid 0");
        assert!(store.can_sudo(&id));
        assert!(!store.can_sudo(&Identity::guest()));
    }

    #[test]
    fn expected_uid_parsing_and_session_binding() {
        assert_eq!(parse_canonical_uid("0"), Some(0));
        assert_eq!(parse_canonical_uid("1001"), Some(1001));
        assert_eq!(parse_canonical_uid("4294967295"), Some(u32::MAX));
        for bad in ["", " ", " 1001", "1001 ", "+1", "-1", "00", "01", "abc", "4294967296", "1001\n"] {
            assert_eq!(parse_canonical_uid(bad), None, "expected {bad:?} rejected");
        }

        assert!(check_expected_uid_value(None, 1001).is_ok());
        assert!(check_expected_uid_value(Some(1001), 1001).is_ok());
        let err = check_expected_uid_value(Some(1001), 1002).unwrap_err();
        assert_eq!(err.status, 409);
        assert_eq!(err.body, json!({ "error": "cloud_session_changed" }));
        assert!(!err.commit);

        let mut store = MockStore::default();
        store.set_group("alice", 1001);
        store.set_user(
            "alice",
            &User {
                id: 1001,
                group: 1001,
                groups: BTreeSet::from([1001]),
                home: "/home/alice".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        store.set_session(
            "alice-sess",
            &Session {
                user: 1001,
                expires: now() + 3600,
                sudo_until: 0,
            },
        );
        assert!(check_expected_uid_session(&store, Some("alice-sess"), Some(1001), true).is_ok());
        let mismatch = check_expected_uid_session(&store, Some("alice-sess"), Some(1002), false)
            .unwrap_err();
        assert_eq!(mismatch.status, 409);
        assert_eq!(mismatch.body, json!({ "error": "cloud_session_changed" }));
        assert!(check_expected_uid_session(&store, None, Some(1001), false).is_ok());
        let signed_out = check_expected_uid_session(&store, None, Some(1001), true).unwrap_err();
        assert_eq!(signed_out.status, 409);
        assert_eq!(signed_out.body, json!({ "error": "cloud_session_changed" }));
    }

    #[test]
    fn issue_157_effective_origin_and_csrf_handle_https_tunnels_safely() {
        // 1. Direct local HTTP without proxy headers stays plain HTTP.
        let local = Url::parse("http://127.0.0.1:8787/api/cloud-auth/login").unwrap();
        assert_eq!(
            effective_origin_parts(&local, None, None),
            ("http://127.0.0.1:8787".to_string(), false)
        );
        assert!(origin_header_matches(
            Some("http://127.0.0.1:8787"),
            &local,
            None,
            None
        ));
        assert!(!origin_header_matches(
            Some("https://127.0.0.1:8787"),
            &local,
            None,
            None
        ));

        // 2. HTTPS tunnel -> local wrangler dev (`http://pubdev.louisfly.icu/...` + CF-Visitor / X-Forwarded-Proto).
        let tunneled = Url::parse("http://pubdev.louisfly.icu/api/cloud-auth/login").unwrap();
        let cf_https = Some(r#"{"scheme":"https"}"#);
        assert_eq!(
            effective_origin_parts(&tunneled, cf_https, None),
            ("https://pubdev.louisfly.icu".to_string(), true)
        );
        assert_eq!(
            effective_origin_parts(&tunneled, None, Some("https, http")),
            ("https://pubdev.louisfly.icu".to_string(), true)
        );
        // Accepts canonical external https:// Origin AND Wrangler ProxyWorker's same-host http:// rewrite.
        assert!(origin_header_matches(
            Some("https://pubdev.louisfly.icu"),
            &tunneled,
            cf_https,
            Some("https"),
        ));
        assert!(origin_header_matches(
            Some("http://pubdev.louisfly.icu"),
            &tunneled,
            cf_https,
            Some("https"),
        ));
        // Still rejects missing Origin, cross-site hosts, and mismatched ports.
        assert!(!origin_header_matches(None, &tunneled, cf_https, Some("https")));
        assert!(!origin_header_matches(
            Some("https://evil.example"),
            &tunneled,
            cf_https,
            Some("https"),
        ));
        assert!(!origin_header_matches(
            Some("http://pubdev.louisfly.icu:8787"),
            &tunneled,
            cf_https,
            Some("https"),
        ));

        // 3. Explicit :80 on tunneled HTTP URL is stripped when upgrading to HTTPS.
        let tunneled_port80 = Url::parse("http://pubdev.louisfly.icu:80/api/cloud-auth/challenge").unwrap();
        assert_eq!(
            effective_origin_parts(&tunneled_port80, None, Some("https")),
            ("https://pubdev.louisfly.icu".to_string(), true)
        );

        // 4. Production HTTPS NEVER downgrades and strictly requires exact https:// Origin.
        let prod = Url::parse("https://pubdev.louisfly.icu/api/cloud-auth/login").unwrap();
        assert_eq!(
            effective_origin_parts(&prod, Some(r#"{"scheme":"http"}"#), Some("http")),
            ("https://pubdev.louisfly.icu".to_string(), true)
        );
        assert!(origin_header_matches(
            Some("https://pubdev.louisfly.icu"),
            &prod,
            None,
            Some("http"),
        ));
        assert!(!origin_header_matches(
            Some("http://pubdev.louisfly.icu"),
            &prod,
            None,
            Some("http"),
        ));

        // 5. Malformed or non-https forwarded headers never upgrade.
        assert!(!forwarded_https(Some("not-json"), Some("http")));
        assert!(!forwarded_https(Some(r#"{"scheme":"http"}"#), None));
    }
}

#[cfg(all(test, unix))]
#[test]
fn native_tokens_are_full_length_random_hex() {
    let tokens: std::collections::BTreeSet<_> = (0..32).map(|_| random_token()).collect();
    assert_eq!(tokens.len(), 32);
    assert!(
        tokens
            .iter()
            .all(|token| token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
    );
}
