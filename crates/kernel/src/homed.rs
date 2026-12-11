//! Verify-only `systemd-homed` trusted signer store, `ML-DSA-87` user-record verification,
//! anti-rollback/anti-transplant token checks, and active user registry (Phase 4 #135).
//!
//! Security invariants:
//! - Strictly verify-only: uses `pqc_verify::verify_ml_dsa_87` with explicit FIPS 204 context
//!   `"os.homed.user-record.v1"` (`abi::homed::SIGNING_DOMAIN_HOMED_RECORD_V1`). Zero signing or
//!   key-generation dependencies are compiled into `os-kernel`.
//! - Trusted `ML-DSA-87` signer public keys come exclusively from pinned `os_image::Trust`
//!   (`trust.homed_keys`, respecting `trust.revoked`), baked RO `/etc/os/homed-keys/*.json`, or
//!   Stage 0 ESP `/boot/homed-keys/*.json` pinned by SHA-384 in `LockedBootPolicy` — never from
//!   writable `/var`.
//! - JSON parsing rejects duplicate keys (`image::parse`) and unknown fields
//!   (`#[serde(deny_unknown_fields)]`) within strict byte bounds.
//! - Password verifier strings in [`ActiveHomedUser`] are validated against strict Argon2id v19
//!   PHC bounds before allocation, stored inside `Zeroizing<String>`, redacted in `Debug`, and
//!   never emitted into `/run/systemd/userdb/{passwd,group}` or public record listings.
//! - [`HomedRegistry::authenticate_password`] evaluates every verifier hash for an active user
//!   without short-circuiting, combining results via `subtle::Choice` and wiping password buffers.

#![forbid(unsafe_code)]

use crate::accounts::{
    self, GroupEntry, MAX_PASSWORD_BYTES, PasswdEntry, constant_time_eq, validate_argon2id_phc,
    verify_argon2id_phc,
};
use abi::boot::is_lower_hex_sha384;
use abi::homed::{
    HOMED_ML_DSA_87_PK_LEN, HOMED_ML_DSA_87_SIG_LEN, HOMED_SIG_ALG_ML_DSA_87, HomedPrivileged,
    HomedRecord, HomedSignature, HomedSignerKey, HomedStorage, HomedUserState, HomedUserSummary,
    SIGNING_DOMAIN_HOMED_RECORD_V1, SignedHomedRecord, encode_homed_privileged,
    encode_homed_record_transcript,
};
use abi::{Errno, Error};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use subtle::Choice;
use zeroize::Zeroizing;

/// Maximum serialized JSON payload accepted for a [`SignedHomedRecord`] (`256 KiB`).
pub const MAX_HOMED_RECORD_JSON_BYTES: usize = 256 * 1024;
/// Maximum serialized JSON payload accepted for a [`HomedSignerKey`] file (`64 KiB`).
pub const MAX_SIGNER_JSON_BYTES: usize = 64 * 1024;

/// Typed verification and registry errors for portable `systemd-homed` user records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomedError {
    /// Structural, schema, range, reserved-name, revision, mount path, or encoding violation.
    InvalidRecord(String),
    /// Invalid or duplicate-key signer JSON payload or mismatched `key_id`.
    InvalidSigner(String),
    /// Signer key ID is not present in the trusted store.
    UntrustedSigner(String),
    /// Signer key ID is explicitly revoked.
    RevokedSigner(String),
    /// Detached `ML-DSA-87` signature structure or cryptographic verification failed.
    InvalidSignature(String),
    /// Missing or mismatched `privileged` section or `privileged_hash_sha384` digest.
    PrivilegedMismatch(String),
    /// Password verifier hash failed strict Argon2id v19 PHC bounds.
    WeakPasswordHash(String),
    /// Unencrypted LUKS2 header token illegally included `privileged` secret material.
    TokenContainsPrivileged,
    /// Decrypted `~/.identity` does not match the LUKS2 token identity or storage descriptor.
    IdentityMismatch(String),
    /// Anti-rollback rejection (`identity.revision < token.revision` or `new <= old`).
    RollbackRejected { expected_min: u64, actual: u64 },
    /// Username, group name, UID, or GID collides with static `/etc/*` or an active `homed` user.
    Collision(String),
    /// Requested `homed` user is not currently active in the registry.
    NotFound(String),
}

impl HomedError {
    /// Map this error to its canonical POSIX [`Errno`].
    pub const fn errno(&self) -> Errno {
        match self {
            Self::InvalidRecord(_)
            | Self::InvalidSigner(_)
            | Self::WeakPasswordHash(_)
            | Self::TokenContainsPrivileged => Errno::EINVAL,
            Self::UntrustedSigner(_)
            | Self::RevokedSigner(_)
            | Self::InvalidSignature(_)
            | Self::PrivilegedMismatch(_)
            | Self::IdentityMismatch(_)
            | Self::RollbackRejected { .. } => Errno::EACCES,
            Self::Collision(_) => Errno::EEXIST,
            Self::NotFound(_) => Errno::ENOENT,
        }
    }
}

impl fmt::Display for HomedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRecord(msg) => write!(f, "invalid homed record: {msg}"),
            Self::InvalidSigner(msg) => write!(f, "invalid homed signer: {msg}"),
            Self::UntrustedSigner(kid) => write!(f, "untrusted homed signer key_id '{kid}'"),
            Self::RevokedSigner(kid) => write!(f, "revoked homed signer key_id '{kid}'"),
            Self::InvalidSignature(msg) => write!(f, "invalid homed signature: {msg}"),
            Self::PrivilegedMismatch(msg) => write!(f, "homed privileged section mismatch: {msg}"),
            Self::WeakPasswordHash(msg) => write!(f, "weak or invalid homed password hash: {msg}"),
            Self::TokenContainsPrivileged => {
                f.write_str("homed LUKS2 header token must not contain privileged section")
            }
            Self::IdentityMismatch(msg) => {
                write!(f, "homed identity does not match token: {msg}")
            }
            Self::RollbackRejected {
                expected_min,
                actual,
            } => write!(
                f,
                "homed record rollback rejected: revision {actual} < required minimum {expected_min}"
            ),
            Self::Collision(msg) => write!(f, "homed identity collision: {msg}"),
            Self::NotFound(name) => write!(f, "no active homed user '{name}'"),
        }
    }
}

impl std::error::Error for HomedError {}

impl From<HomedError> for Error {
    fn from(err: HomedError) -> Self {
        Error::because(err.errno(), err.to_string())
    }
}

impl From<HomedError> for String {
    fn from(err: HomedError) -> Self {
        err.to_string()
    }
}

fn validate_record_core(record: &HomedRecord) -> Result<(), HomedError> {
    record.validate().map_err(HomedError::InvalidRecord)?;
    if record.revision < 1 {
        return Err(HomedError::InvalidRecord(
            "homed record revision must be >= 1".into(),
        ));
    }
    Ok(())
}

fn validate_mount_path(path: &str) -> Result<(), HomedError> {
    if !accounts::valid_etc_field(path)
        || !path.starts_with('/')
        || path == "/"
        || path.ends_with('/')
        || path.len() > abi::PATH_MAX
        || path.chars().any(char::is_control)
    {
        return Err(HomedError::InvalidRecord(format!(
            "invalid homed mount_path '{path}'"
        )));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > abi::NAME_MAX {
            return Err(HomedError::InvalidRecord(format!(
                "invalid homed mount_path component in '{path}'"
            )));
        }
    }
    Ok(())
}

fn verify_privileged_section(
    record: &HomedRecord,
    privileged: &HomedPrivileged,
) -> Result<(), HomedError> {
    privileged
        .validate()
        .map_err(HomedError::PrivilegedMismatch)?;
    let encoded =
        Zeroizing::new(encode_homed_privileged(privileged).map_err(HomedError::PrivilegedMismatch)?);
    let actual_digest = Sha384::digest(encoded.as_slice());
    let expected_digest = image::unhex::<48>(&record.privileged_hash_sha384).map_err(|_| {
        HomedError::InvalidRecord(
            "homed privileged_hash_sha384 must be a 96-character lowercase hex SHA-384 digest"
                .into(),
        )
    })?;
    if !constant_time_eq(actual_digest.as_slice(), &expected_digest) {
        return Err(HomedError::PrivilegedMismatch(
            "privileged_hash_sha384 does not match canonical privileged payload".into(),
        ));
    }
    for (idx, hash) in privileged.hashed_password.iter().enumerate() {
        if !validate_argon2id_phc(hash) {
            return Err(HomedError::WeakPasswordHash(format!(
                "hashed_password[{idx}] failed strict Argon2id v19 PHC bounds"
            )));
        }
    }
    Ok(())
}

fn storage_matches(token_storage: &HomedStorage, identity_storage: &HomedStorage) -> bool {
    match (token_storage, identity_storage) {
        (
            HomedStorage::Luks2 {
                image_path: t_img,
                luks_uuid: t_uuid,
                luks_cipher: t_cipher,
                luks_volume_key_size: t_key_size,
            },
            HomedStorage::Luks2 {
                image_path: i_img,
                luks_uuid: i_uuid,
                luks_cipher: i_cipher,
                luks_volume_key_size: i_key_size,
            },
        ) => {
            t_img == i_img
                && t_uuid == i_uuid
                && t_cipher == i_cipher
                && t_key_size == i_key_size
        }
        (
            HomedStorage::CowfsCloud {
                volume_id: t_vol,
                tenant: t_tenant,
            },
            HomedStorage::CowfsCloud {
                volume_id: i_vol,
                tenant: i_tenant,
            },
        ) => t_vol == i_vol && t_tenant == i_tenant,
        _ => false,
    }
}

/// Strictly parse a [`SignedHomedRecord`] from UTF-8 JSON bytes, enforcing
/// [`MAX_HOMED_RECORD_JSON_BYTES`] and rejecting duplicate JSON keys and unknown fields.
pub fn parse_signed_homed_record_strict(json_bytes: &[u8]) -> Result<SignedHomedRecord, HomedError> {
    if json_bytes.len() > MAX_HOMED_RECORD_JSON_BYTES {
        return Err(HomedError::InvalidRecord(format!(
            "homed record JSON exceeds maximum of {MAX_HOMED_RECORD_JSON_BYTES} bytes"
        )));
    }
    image::parse::<SignedHomedRecord>(json_bytes)
        .map_err(|err| HomedError::InvalidRecord(err.to_string()))
}

/// Compute the canonical lowercase 96-hex SHA-384 digest bound in
/// [`HomedRecord::privileged_hash_sha384`].
pub fn compute_privileged_hash_sha384(privileged: &HomedPrivileged) -> Result<String, HomedError> {
    let encoded =
        Zeroizing::new(encode_homed_privileged(privileged).map_err(HomedError::PrivilegedMismatch)?);
    Ok(image::hex(Sha384::digest(encoded.as_slice()).as_slice()))
}

/// Verify-only store of trusted `ML-DSA-87` public keys (`2592` bytes) and revoked key IDs
/// (`96`-char lowercase hex SHA-384) authorized to sign portable `systemd-homed` user records.
#[derive(Clone, Debug, Default)]
pub struct TrustedHomedSignerStore {
    keys: BTreeMap<String, Vec<u8>>,
    revoked: BTreeSet<String>,
}

impl TrustedHomedSignerStore {
    /// Construct an empty signer store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a signer store initialized from a pinned `os-image` [`image::Trust`] bundle.
    pub fn from_trust(trust: &image::Trust) -> Result<Self, HomedError> {
        let mut store = Self::new();
        store.load_from_trust(trust)?;
        Ok(store)
    }

    /// Merge `trust.homed_keys` and `trust.revoked` into this store atomically.
    ///
    /// - Every entry in `trust.revoked` is added to the revocation set (and purged from previously
    ///   loaded trusted keys).
    /// - Every entry in `trust.homed_keys` is validated for `alg == "ml-dsa-87"`, exact 2592-byte
    ///   canonical base64url encoding, and `pqc_verify::key_id_hex("ml-dsa-87", &pk) == key_id`.
    /// - Keys listed in `trust.revoked` (or already revoked in `self`) are excluded from the
    ///   trusted map without failing the load.
    /// - Returns the number of non-revoked trusted keys added/retained from `trust.homed_keys`.
    pub fn load_from_trust(&mut self, trust: &image::Trust) -> Result<usize, HomedError> {
        let mut staged_revoked = Vec::with_capacity(trust.revoked.len());
        for revoked_id in &trust.revoked {
            if !is_lower_hex_sha384(revoked_id) {
                return Err(HomedError::InvalidSigner(format!(
                    "invalid revoked key_id '{revoked_id}' in trust bundle"
                )));
            }
            staged_revoked.push(revoked_id.clone());
        }

        let mut staged_keys = Vec::with_capacity(trust.homed_keys.len());
        for (key_id, entry) in &trust.homed_keys {
            if !is_lower_hex_sha384(key_id) {
                return Err(HomedError::InvalidSigner(format!(
                    "invalid homed_keys key_id '{key_id}' in trust bundle"
                )));
            }
            if entry.alg != HOMED_SIG_ALG_ML_DSA_87 {
                return Err(HomedError::InvalidSigner(format!(
                    "unsupported homed_keys alg '{}' for '{key_id}' (expected '{HOMED_SIG_ALG_ML_DSA_87}')",
                    entry.alg
                )));
            }
            let pk = image::b64url_decode_exact(&entry.public_key, HOMED_ML_DSA_87_PK_LEN)
                .map_err(|err| {
                    HomedError::InvalidSigner(format!(
                        "invalid ML-DSA-87 public key for '{key_id}': {err}"
                    ))
                })?;
            let computed = pqc_verify::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
            if computed != *key_id {
                return Err(HomedError::InvalidSigner(format!(
                    "homed_keys key_id mismatch: declared '{key_id}', computed '{computed}'"
                )));
            }
            staged_keys.push((key_id.clone(), pk));
        }

        // Apply revocations first so newly revoked keys are purged even if previously trusted.
        for revoked_id in staged_revoked {
            self.keys.remove(&revoked_id);
            self.revoked.insert(revoked_id);
        }

        let mut loaded = 0usize;
        for (key_id, pk) in staged_keys {
            if self.revoked.contains(&key_id) {
                continue;
            }
            self.keys.insert(key_id, pk);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Strictly parse a [`HomedSignerKey`] JSON payload (bounded to [`MAX_SIGNER_JSON_BYTES`],
    /// rejecting duplicate JSON keys and unknown fields) and insert it if non-revoked.
    pub fn add_signer_json(&mut self, json_bytes: &[u8]) -> Result<String, HomedError> {
        if json_bytes.len() > MAX_SIGNER_JSON_BYTES {
            return Err(HomedError::InvalidSigner(format!(
                "homed signer JSON exceeds maximum of {MAX_SIGNER_JSON_BYTES} bytes"
            )));
        }
        let signer: HomedSignerKey = image::parse(json_bytes)
            .map_err(|err| HomedError::InvalidSigner(err.to_string()))?;
        self.add_signer_key(&signer)
    }

    /// Validate and insert a [`HomedSignerKey`], returning its canonical 96-hex `key_id`.
    ///
    /// If `signer.revoked` is `true`, the canonical key ID is recorded in the revocation set,
    /// removed from the trusted map if present, and `Err(HomedError::RevokedSigner)` is returned.
    /// If the key ID is already revoked in this store, `Err(HomedError::RevokedSigner)` is
    /// returned without re-trusting it.
    pub fn add_signer_key(&mut self, signer: &HomedSignerKey) -> Result<String, HomedError> {
        signer.validate().map_err(HomedError::InvalidSigner)?;
        let pk = image::b64url_decode_exact(&signer.public_key_b64, HOMED_ML_DSA_87_PK_LEN)
            .map_err(|err| HomedError::InvalidSigner(err.to_string()))?;
        let canonical_id = pqc_verify::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
        if canonical_id != signer.key_id {
            return Err(HomedError::InvalidSigner(format!(
                "signer key_id mismatch: declared '{}', computed '{canonical_id}'",
                signer.key_id
            )));
        }
        if signer.revoked {
            self.keys.remove(&canonical_id);
            self.revoked.insert(canonical_id.clone());
            return Err(HomedError::RevokedSigner(canonical_id));
        }
        if self.revoked.contains(&canonical_id) {
            return Err(HomedError::RevokedSigner(canonical_id));
        }
        self.keys.insert(canonical_id.clone(), pk);
        Ok(canonical_id)
    }

    /// Explicitly revoke a 96-hex SHA-384 signer key ID, purging it from the trusted map.
    pub fn revoke_key_id(&mut self, key_id: &str) -> Result<(), HomedError> {
        if !is_lower_hex_sha384(key_id) {
            return Err(HomedError::InvalidSigner(format!(
                "invalid key_id '{key_id}' (expected 96-char lowercase hex SHA-384)"
            )));
        }
        self.keys.remove(key_id);
        self.revoked.insert(key_id.to_owned());
        Ok(())
    }

    /// Returns `true` if `key_id` is explicitly revoked.
    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked.contains(key_id)
    }

    /// Returns `true` if `key_id` is present in the trusted map and NOT revoked.
    pub fn is_trusted(&self, key_id: &str) -> bool {
        !self.revoked.contains(key_id) && self.keys.contains_key(key_id)
    }

    /// Return the raw 2592-byte `ML-DSA-87` public key for `key_id`, or `None` if unknown or
    /// revoked.
    pub fn get_pubkey(&self, key_id: &str) -> Option<&[u8]> {
        if self.revoked.contains(key_id) {
            return None;
        }
        self.keys.get(key_id).map(Vec::as_slice)
    }

    /// Return all non-revoked trusted signer key IDs in deterministic sorted order.
    pub fn trusted_key_ids(&self) -> Vec<String> {
        self.keys
            .keys()
            .filter(|kid| !self.revoked.contains(*kid))
            .cloned()
            .collect()
    }

    /// Return all revoked signer key IDs in deterministic sorted order.
    pub fn revoked_key_ids(&self) -> Vec<String> {
        self.revoked.iter().cloned().collect()
    }

    /// Number of currently trusted (non-revoked) signer keys.
    pub fn len(&self) -> usize {
        self.keys
            .keys()
            .filter(|kid| !self.revoked.contains(*kid))
            .count()
    }

    /// Returns `true` if there are no currently trusted (non-revoked) signer keys.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Cryptographically and structurally verify a [`SignedHomedRecord`] against `signers`.
///
/// Enforces:
/// 1. `signed.record.validate()` (`60001..=60513`, non-reserved username, canonical `/home/<user>`,
///    allowlisted shell, safe env entries, canonical storage fields) and `revision >= 1`.
/// 2. `signed.signature.validate()` (`alg == "ml-dsa-87"`, 96-hex `signer_key_id`, canonical
///    4627-byte `ML-DSA-87` signature).
/// 3. `signer_key_id` is not revoked (`RevokedSigner`) and is trusted (`UntrustedSigner`).
/// 4. `pqc_verify::verify_ml_dsa_87("os.homed.user-record.v1", &transcript, pk, &sig_bytes)` over
///    `encode_homed_record_transcript(&signed.record)`.
/// 5. If `require_privileged` or `signed.privileged.is_some()`: requires `privileged.is_some()`,
///    verifies constant-time `SHA-384(encode_homed_privileged(priv)) == record.privileged_hash_sha384`,
///    and checks every entry in `privileged.hashed_password` satisfies strict Argon2id v19 PHC
///    bounds (`v=19`, `m ∈ [47104..=262144]`, `t ∈ [1..=10]`, `p ∈ [1..=4]`, `salt ∈ [16..=64]`,
///    `dk == 32`) before allocating.
pub fn verify_signed_homed_record(
    signed: &SignedHomedRecord,
    signers: &TrustedHomedSignerStore,
    require_privileged: bool,
) -> Result<(), HomedError> {
    validate_record_core(&signed.record)?;
    signed
        .signature
        .validate()
        .map_err(HomedError::InvalidSignature)?;

    let kid = &signed.signature.signer_key_id;
    if signers.is_revoked(kid) {
        return Err(HomedError::RevokedSigner(kid.clone()));
    }
    let Some(pk) = signers.get_pubkey(kid) else {
        return Err(HomedError::UntrustedSigner(kid.clone()));
    };

    let sig_bytes = image::b64url_decode_exact(&signed.signature.sig_b64, HOMED_ML_DSA_87_SIG_LEN)
        .map_err(|err| HomedError::InvalidSignature(err.to_string()))?;
    let transcript =
        encode_homed_record_transcript(&signed.record).map_err(HomedError::InvalidRecord)?;

    if !pqc_verify::verify_ml_dsa_87(SIGNING_DOMAIN_HOMED_RECORD_V1, &transcript, pk, &sig_bytes) {
        return Err(HomedError::InvalidSignature(
            "ML-DSA-87 signature verification failed".into(),
        ));
    }

    if require_privileged || signed.privileged.is_some() {
        let Some(ref priv_rec) = signed.privileged else {
            return Err(HomedError::PrivilegedMismatch(
                "missing required privileged section".into(),
            ));
        };
        verify_privileged_section(&signed.record, priv_rec)?;
    }

    Ok(())
}

/// Cross-check a decrypted `~/.identity` record against the unencrypted LUKS2 header `token`
/// record to block transplant and rollback attacks.
///
/// Enforces:
/// - `token.privileged` MUST be `None` (unencrypted header tokens never carry password hashes).
/// - Both records pass structural validation with `revision >= 1`.
/// - Identical `user_name`, `uid`, `gid`, `home_directory`, and `storage` backend/identifiers
///   (`luks_uuid`/`image_path`/`luks_cipher`/`luks_volume_key_size` or `volume_id`/`tenant`).
/// - Anti-rollback: `identity.record.revision >= token.record.revision`.
pub fn verify_identity_matches_token(
    token: &SignedHomedRecord,
    identity: &SignedHomedRecord,
) -> Result<(), HomedError> {
    if token.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    validate_record_core(&token.record)?;
    validate_record_core(&identity.record)?;

    let t = &token.record;
    let i = &identity.record;

    if t.user_name != i.user_name {
        return Err(HomedError::IdentityMismatch(format!(
            "user_name mismatch: token '{}', identity '{}'",
            t.user_name, i.user_name
        )));
    }
    if t.uid != i.uid {
        return Err(HomedError::IdentityMismatch(format!(
            "uid mismatch: token {}, identity {}",
            t.uid, i.uid
        )));
    }
    if t.gid != i.gid {
        return Err(HomedError::IdentityMismatch(format!(
            "gid mismatch: token {}, identity {}",
            t.gid, i.gid
        )));
    }
    if t.home_directory != i.home_directory {
        return Err(HomedError::IdentityMismatch(format!(
            "home_directory mismatch: token '{}', identity '{}'",
            t.home_directory, i.home_directory
        )));
    }
    if !storage_matches(&t.storage, &i.storage) {
        return Err(HomedError::IdentityMismatch(
            "storage backend or identifier mismatch between token and identity".into(),
        ));
    }
    if i.revision < t.revision {
        return Err(HomedError::RollbackRejected {
            expected_min: t.revision,
            actual: i.revision,
        });
    }
    Ok(())
}

/// Active verified `systemd-homed` user entry held inside [`HomedRegistry`].
///
/// Password verifier strings are kept private inside `Zeroizing<String>` and redacted in `Debug`.
#[derive(Clone)]
pub struct ActiveHomedUser {
    record: HomedRecord,
    signature: HomedSignature,
    mount_path: String,
    hashed_passwords: Vec<Zeroizing<String>>,
}

impl ActiveHomedUser {
    /// Public core identity record.
    pub fn record(&self) -> &HomedRecord {
        &self.record
    }

    /// Detached `ML-DSA-87` signature over `record`.
    pub fn signature(&self) -> &HomedSignature {
        &self.signature
    }

    /// Active mount path (typically `/home/<user>`).
    pub fn mount_path(&self) -> &str {
        &self.mount_path
    }

    /// Clone of the signed envelope with `privileged` unconditionally stripped to `None`.
    pub fn public_record(&self) -> SignedHomedRecord {
        SignedHomedRecord {
            record: self.record.clone(),
            signature: self.signature.clone(),
            privileged: None,
        }
    }

    /// Public active user summary suitable for `HOMED_IOC_LIST` (zero secrets/hashes).
    pub fn summary(&self) -> HomedUserSummary {
        HomedUserSummary {
            user_name: self.record.user_name.clone(),
            uid: self.record.uid,
            gid: self.record.gid,
            real_name: self.record.real_name.clone(),
            home_directory: self.record.home_directory.clone(),
            shell: self.record.shell.clone(),
            member_of: self.record.member_of.clone(),
            storage_kind: self.record.storage.kind_str().to_owned(),
            state: HomedUserState::Active,
            revision: self.record.revision,
            signer_key_id: self.signature.signer_key_id.clone(),
        }
    }

    /// Returns `true` when at least one Argon2id password verifier is registered.
    pub fn has_password_hashes(&self) -> bool {
        !self.hashed_passwords.is_empty()
    }

    /// Number of registered Argon2id password verifiers.
    pub fn password_hash_count(&self) -> usize {
        self.hashed_passwords.len()
    }
}

impl fmt::Debug for ActiveHomedUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveHomedUser")
            .field("record", &self.record)
            .field("signature", &self.signature)
            .field("mount_path", &self.mount_path)
            .field(
                "hashed_passwords",
                &format_args!("<redacted:{}>", self.hashed_passwords.len()),
            )
            .finish()
    }
}

/// In-memory kernel registry of currently active, signature-verified `systemd-homed` users
/// (`60001..=60513`).
///
/// Callers MUST verify records with [`verify_signed_homed_record`] before inserting or updating
/// them in this registry. All public exports and `userdb` renderings omit password hashes.
#[derive(Clone, Debug, Default)]
pub struct HomedRegistry {
    users: BTreeMap<String, ActiveHomedUser>,
    uid_index: BTreeMap<u32, String>,
    gid_index: BTreeMap<u32, String>,
    /// Non-reserved static `/etc/group` `(group_name -> gid)` mappings captured on activation so
    /// [`Self::render_userdb_group`] preserves static supplementary group memberships (`wheel`,
    /// etc.) for named `id <user>` / `groups <user>` / `newgrp` queries (`R2-M30`).
    static_groups: BTreeMap<String, u32>,
}

impl HomedRegistry {
    /// Construct an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify that `record` is structurally valid (`revision >= 1`, `60001..=60513`, non-reserved)
    /// and does not collide in username, private group name, UID, or primary GID against either
    /// static `/etc/{passwd,group}` or any currently active `homed` record.
    pub fn check_no_collisions(
        &self,
        record: &HomedRecord,
        static_passwd: &[PasswdEntry],
        static_group: &[GroupEntry],
    ) -> Result<(), HomedError> {
        validate_record_core(record)?;

        for entry in static_passwd {
            if entry.name == record.user_name {
                return Err(HomedError::Collision(format!(
                    "username '{}' collides with static /etc/passwd",
                    record.user_name
                )));
            }
            if entry.uid == record.uid {
                return Err(HomedError::Collision(format!(
                    "uid {} collides with static /etc/passwd user '{}'",
                    record.uid, entry.name
                )));
            }
            if entry.gid == record.gid {
                return Err(HomedError::Collision(format!(
                    "gid {} collides with static /etc/passwd user '{}'",
                    record.gid, entry.name
                )));
            }
        }

        for group in static_group {
            if group.name == record.user_name {
                return Err(HomedError::Collision(format!(
                    "primary group '{}' collides with static /etc/group",
                    record.user_name
                )));
            }
            if group.gid == record.gid {
                return Err(HomedError::Collision(format!(
                    "gid {} collides with static /etc/group '{}'",
                    record.gid, group.name
                )));
            }
        }

        if self.users.contains_key(&record.user_name) {
            return Err(HomedError::Collision(format!(
                "homed user '{}' is already active",
                record.user_name
            )));
        }
        if let Some(existing_name) = self.uid_index.get(&record.uid) {
            return Err(HomedError::Collision(format!(
                "uid {} collides with active homed user '{existing_name}'",
                record.uid
            )));
        }
        if let Some(existing_name) = self.gid_index.get(&record.gid) {
            return Err(HomedError::Collision(format!(
                "gid {} collides with active homed user '{existing_name}'",
                record.gid
            )));
        }

        Ok(())
    }

    /// Register a newly activated `homed` user after signature verification.
    ///
    /// Re-checks record/signature structure, `revision >= 1`, canonical `mount_path`, privileged
    /// SHA-384 + Argon2id PHC bounds (when `signed.privileged` is `Some`), and full collision
    /// isolation against `static_passwd`, `static_group`, and existing active users.
    /// Updating an already-active user MUST go through [`Self::update_active`].
    pub fn register_active(
        &mut self,
        signed: SignedHomedRecord,
        static_passwd: &[PasswdEntry],
        static_group: &[GroupEntry],
        mount_path: impl Into<String>,
    ) -> Result<(), HomedError> {
        let mount_path = mount_path.into();
        validate_record_core(&signed.record)?;
        signed
            .signature
            .validate()
            .map_err(HomedError::InvalidSignature)?;
        validate_mount_path(&mount_path)?;
        if let Some(ref priv_rec) = signed.privileged {
            verify_privileged_section(&signed.record, priv_rec)?;
        }
        self.check_no_collisions(&signed.record, static_passwd, static_group)?;

        let hashed_passwords = signed
            .privileged
            .map(|mut p| {
                std::mem::take(&mut p.hashed_password)
                    .into_iter()
                    .map(Zeroizing::new)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let name = signed.record.user_name.clone();
        let uid = signed.record.uid;
        let gid = signed.record.gid;
        let entry = ActiveHomedUser {
            record: signed.record,
            signature: signed.signature,
            mount_path,
            hashed_passwords,
        };
        self.uid_index.insert(uid, name.clone());
        self.gid_index.insert(gid, name.clone());
        self.users.insert(name, entry);
        for g in static_group {
            if abi::homed::valid_homed_group_name(&g.name) {
                self.static_groups.insert(g.name.clone(), g.gid);
            }
        }
        Ok(())
    }

    /// Atomically update an already-active `homed` user record in place.
    ///
    /// Enforces:
    /// - Target user is currently active (`NotFound` otherwise).
    /// - Immutable `user_name`, `uid`, `gid`, `home_directory`, and `storage` descriptor.
    /// - Strictly higher `revision` (`signed.record.revision > existing.record.revision`).
    /// - If `signed.privileged` is `Some`, verifies its SHA-384 digest and strict Argon2id v19
    ///   PHC bounds before replacing stored hashes.
    /// - If `signed.privileged` is `None`, preserves existing hashes **only** when
    ///   `privileged_hash_sha384` is unchanged; otherwise rejects with `PrivilegedMismatch`.
    pub fn update_active(&mut self, signed: SignedHomedRecord) -> Result<(), HomedError> {
        validate_record_core(&signed.record)?;
        signed
            .signature
            .validate()
            .map_err(HomedError::InvalidSignature)?;
        if let Some(ref priv_rec) = signed.privileged {
            verify_privileged_section(&signed.record, priv_rec)?;
        }

        let Some(existing) = self.users.get(&signed.record.user_name) else {
            return Err(HomedError::NotFound(signed.record.user_name.clone()));
        };

        if signed.record.uid != existing.record.uid {
            return Err(HomedError::IdentityMismatch(format!(
                "cannot change uid of active homed user '{}' ({} -> {})",
                existing.record.user_name, existing.record.uid, signed.record.uid
            )));
        }
        if signed.record.gid != existing.record.gid {
            return Err(HomedError::IdentityMismatch(format!(
                "cannot change gid of active homed user '{}' ({} -> {})",
                existing.record.user_name, existing.record.gid, signed.record.gid
            )));
        }
        if signed.record.home_directory != existing.record.home_directory {
            return Err(HomedError::IdentityMismatch(format!(
                "cannot change home_directory of active homed user '{}'",
                existing.record.user_name
            )));
        }
        if !storage_matches(&existing.record.storage, &signed.record.storage) {
            return Err(HomedError::IdentityMismatch(format!(
                "cannot change storage descriptor of active homed user '{}'",
                existing.record.user_name
            )));
        }
        if signed.record.revision <= existing.record.revision {
            return Err(HomedError::RollbackRejected {
                expected_min: existing.record.revision.saturating_add(1),
                actual: signed.record.revision,
            });
        }

        let new_hashes = match signed.privileged {
            Some(mut priv_rec) => Some(
                std::mem::take(&mut priv_rec.hashed_password)
                    .into_iter()
                    .map(Zeroizing::new)
                    .collect::<Vec<_>>(),
            ),
            None => {
                if !constant_time_eq(
                    signed.record.privileged_hash_sha384.as_bytes(),
                    existing.record.privileged_hash_sha384.as_bytes(),
                ) {
                    return Err(HomedError::PrivilegedMismatch(
                        "privileged_hash_sha384 changed without accompanying privileged section"
                            .into(),
                    ));
                }
                None
            }
        };

        // All validation passed; commit atomically in place.
        let slot = self
            .users
            .get_mut(&signed.record.user_name)
            .expect("verified active user exists");
        slot.record = signed.record;
        slot.signature = signed.signature;
        if let Some(hashes) = new_hashes {
            slot.hashed_passwords = hashes;
        }
        Ok(())
    }

    /// Unregister an active `homed` user, removing all username/UID/GID index entries.
    pub fn unregister(&mut self, user_name: &str) -> Option<ActiveHomedUser> {
        let removed = self.users.remove(user_name)?;
        self.uid_index.remove(&removed.record.uid);
        self.gid_index.remove(&removed.record.gid);
        Some(removed)
    }

    /// Look up an active `homed` user by username.
    pub fn get_by_name(&self, user_name: &str) -> Option<&ActiveHomedUser> {
        self.users.get(user_name)
    }

    /// Look up an active `homed` user by numeric UID.
    pub fn get_by_uid(&self, uid: u32) -> Option<&ActiveHomedUser> {
        let name = self.uid_index.get(&uid)?;
        self.users.get(name)
    }

    /// List all active `homed` users sorted deterministically by `(uid, user_name)`.
    pub fn list(&self) -> Vec<&ActiveHomedUser> {
        let mut out: Vec<&ActiveHomedUser> = self.users.values().collect();
        out.sort_by(|a, b| {
            a.record
                .uid
                .cmp(&b.record.uid)
                .then_with(|| a.record.user_name.cmp(&b.record.user_name))
        });
        out
    }

    /// List secret-free signed records (`privileged: None`) sorted deterministically by UID.
    pub fn list_public_records(&self) -> Vec<SignedHomedRecord> {
        self.list()
            .into_iter()
            .map(ActiveHomedUser::public_record)
            .collect()
    }

    /// List public user summaries (`HomedUserState::Active`, zero secrets) sorted by UID.
    pub fn list_summaries(&self) -> Vec<HomedUserSummary> {
        self.list().into_iter().map(ActiveHomedUser::summary).collect()
    }

    /// Number of active `homed` users.
    pub fn len(&self) -> usize {
        self.users.len()
    }

    /// Returns `true` when no `homed` users are active.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Authenticate `password` bytes against an active `homed` user's Argon2id v19 verifiers.
    ///
    /// Evaluates **every** verifier hash in `hashed_passwords` without short-circuiting so slot
    /// index is not leaked by timing, combines results with `subtle::Choice`, and zeroizes the
    /// temporary password copy on drop. Returns `Err(HomedError::NotFound)` if `user_name` is not
    /// currently active, and `Ok(false)` for empty/oversized passwords, missing verifiers, or
    /// mismatched passwords.
    pub fn authenticate_password(
        &self,
        user_name: &str,
        password: &[u8],
    ) -> Result<bool, HomedError> {
        let Some(active) = self.users.get(user_name) else {
            return Err(HomedError::NotFound(user_name.to_owned()));
        };
        if password.is_empty()
            || password.len() > MAX_PASSWORD_BYTES
            || active.hashed_passwords.is_empty()
        {
            return Ok(false);
        }
        let pw = Zeroizing::new(password.to_vec());
        let mut matched = Choice::from(0u8);
        for hash in &active.hashed_passwords {
            let ok = verify_argon2id_phc(pw.as_slice(), hash.as_str());
            matched |= Choice::from(u8::from(ok));
        }
        Ok(bool::from(matched))
    }

    /// Render the dynamic public `passwd(5)` table for `/run/systemd/userdb/passwd`.
    ///
    /// Sorted deterministically by `(uid, user_name)`. The password field is unconditionally `"x"`
    /// (zero password hashes or secrets ever appear). Directly compatible with
    /// `os_core::userdb::merge_passwd`.
    pub fn render_userdb_passwd(&self) -> String {
        let mut out = String::new();
        for user in self.list() {
            let r = &user.record;
            out.push_str(&format!(
                "{}:x:{}:{}:{}:{}:{}\n",
                r.user_name, r.uid, r.gid, r.real_name, r.home_directory, r.shell
            ));
        }
        out
    }

    /// Render the dynamic public `group(5)` table for `/run/systemd/userdb/group`.
    ///
    /// Emits:
    /// 1. Each active user's private primary group (`60001..=60513`), listing any other active
    ///    users referencing it in `member_of`, AND
    /// 2. Any non-reserved static `/etc/group` entry (e.g. `wheel`, gid `10`) referenced in an
    ///    active user's `member_of` (`R2-M30`), so named `id <user>` / `groups <user>` / `newgrp`
    ///    preserve static supplementary group memberships on strictly read-only `/etc`.
    ///
    /// Sorted deterministically by `(gid, group_name)`. The password field is unconditionally
    /// `"x"` (zero secrets).
    pub fn render_userdb_group(&self) -> String {
        let users: Vec<&ActiveHomedUser> = self.users.values().collect();
        let mut rows: Vec<(u32, &str, Vec<&str>)> = Vec::new();
        for user in &users {
            let group_name = user.record.user_name.as_str();
            let mut members = BTreeSet::new();
            for other in &users {
                if other.record.user_name != group_name
                    && other.record.member_of.iter().any(|g| g == group_name)
                {
                    members.insert(other.record.user_name.as_str());
                }
            }
            rows.push((user.record.gid, group_name, members.into_iter().collect()));
        }
        for (gname, &gid) in &self.static_groups {
            if self.users.contains_key(gname) || !abi::homed::valid_homed_group_name(gname) {
                continue;
            }
            let mut members = BTreeSet::new();
            for user in &users {
                if user.record.member_of.iter().any(|g| g == gname) {
                    members.insert(user.record.user_name.as_str());
                }
            }
            if !members.is_empty() {
                rows.push((gid, gname.as_str(), members.into_iter().collect()));
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        let mut out = String::new();
        for (gid, group_name, members) in rows {
            out.push_str(&format!("{}:x:{}:{}\n", group_name, gid, members.join(",")));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{
        ARGON2_MIN_M_COST, DEFAULT_GROUP, DEFAULT_PASSWD, hash_password_with_params, parse_group,
        parse_passwd,
    };
    use abi::homed::{
        HOMED_LUKS_CIPHER, HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_RECORD_FORMAT, HOMED_RECORD_VERSION,
        HOMED_UID_MAX, HOMED_UID_MIN,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

    const ALICE_UUID: &str = "11111111-2222-4333-8444-555555555555";
    const OTHER_UUID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    fn test_hash(password: &str, salt_byte: u8) -> String {
        hash_password_with_params(password, &[salt_byte; 16], ARGON2_MIN_M_COST, 1, 1)
            .expect("valid lower-bound Argon2id hash")
    }

    fn keypair_from_seed(seed_byte: u8) -> ([u8; 32], Vec<u8>, String) {
        let seed = [seed_byte; 32];
        let pk = pqc_auth::ml_dsa_87_public_from_seed(&seed);
        let kid = pqc_verify::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
        (seed, pk, kid)
    }

    fn signer_key_json(pk: &[u8], kid: &str, revoked: bool) -> Vec<u8> {
        let key = HomedSignerKey {
            key_id: kid.to_owned(),
            alg: HOMED_SIG_ALG_ML_DSA_87.to_owned(),
            public_key_b64: URL_SAFE_NO_PAD.encode(pk),
            label: Some("local-homed-signer".to_owned()),
            revoked,
        };
        serde_json::to_vec(&key).expect("serialize HomedSignerKey")
    }

    fn make_record(name: &str, uid: u32, revision: u64, priv_hash: &str) -> HomedRecord {
        HomedRecord {
            format: HOMED_RECORD_FORMAT.to_owned(),
            version: HOMED_RECORD_VERSION,
            user_name: name.to_owned(),
            uid,
            gid: uid,
            real_name: format!("User {name}"),
            home_directory: format!("/home/{name}"),
            shell: "/bin/sh".to_owned(),
            member_of: vec!["wheel".to_owned()],
            environment: vec!["LANG=C.UTF-8".to_owned()],
            quota_bytes: Some(512 * 1024 * 1024),
            storage: HomedStorage::Luks2 {
                image_path: format!("/home/{name}.home"),
                luks_uuid: ALICE_UUID.to_owned(),
                luks_cipher: HOMED_LUKS_CIPHER.to_owned(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            revision,
            last_change_usec: 1_700_000_000_000_000,
            privileged_hash_sha384: priv_hash.to_owned(),
        }
    }

    fn sign_record(
        seed: &[u8; 32],
        kid: &str,
        record: HomedRecord,
        privileged: Option<HomedPrivileged>,
    ) -> SignedHomedRecord {
        let transcript = encode_homed_record_transcript(&record).expect("valid transcript");
        let sig = pqc_auth::sign_ml_dsa_87(
            seed,
            &transcript,
            SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
        )
        .expect("ML-DSA-87 sign");
        SignedHomedRecord {
            record,
            signature: HomedSignature {
                alg: HOMED_SIG_ALG_ML_DSA_87.to_owned(),
                signer_key_id: kid.to_owned(),
                sig_b64: URL_SAFE_NO_PAD.encode(sig),
            },
            privileged,
        }
    }

    fn make_signed_user(
        seed: &[u8; 32],
        kid: &str,
        name: &str,
        uid: u32,
        revision: u64,
        passwords: &[(&str, u8)],
    ) -> SignedHomedRecord {
        let hashes = passwords
            .iter()
            .map(|(pw, salt)| test_hash(pw, *salt))
            .collect();
        let privileged = HomedPrivileged {
            hashed_password: hashes,
        };
        let priv_hash = compute_privileged_hash_sha384(&privileged).expect("priv hash");
        let record = make_record(name, uid, revision, &priv_hash);
        sign_record(seed, kid, record, Some(privileged))
    }

    #[test]
    fn signer_store_loads_from_trust_excludes_revoked_and_rejects_duplicate_json_keys() {
        let (_s1, pk1, kid1) = keypair_from_seed(0x11);
        let (_s2, pk2, kid2) = keypair_from_seed(0x22);
        let (_s3, pk3, kid3) = keypair_from_seed(0x33);

        let mut trust = image::Trust::default();
        assert_eq!(trust.add_homed_key(&pk1).unwrap(), kid1);
        assert_eq!(trust.add_homed_key(&pk2).unwrap(), kid2);
        trust.revoked.insert(kid2.clone());

        let mut store = TrustedHomedSignerStore::from_trust(&trust).unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.is_trusted(&kid1));
        assert_eq!(store.get_pubkey(&kid1), Some(pk1.as_slice()));
        assert!(store.is_revoked(&kid2));
        assert!(!store.is_trusted(&kid2));
        assert_eq!(store.get_pubkey(&kid2), None);

        // Attempting to re-add revoked key via JSON fails closed.
        let revoked_json = signer_key_json(&pk2, &kid2, false);
        assert_eq!(
            store.add_signer_json(&revoked_json),
            Err(HomedError::RevokedSigner(kid2.clone()))
        );
        assert!(!store.is_trusted(&kid2));

        // Adding valid signer via JSON succeeds.
        let valid_json = signer_key_json(&pk3, &kid3, false);
        assert_eq!(store.add_signer_json(&valid_json).unwrap(), kid3);
        assert!(store.is_trusted(&kid3));
        assert_eq!(store.len(), 2);

        // Revoking via signer JSON (`revoked: true`) purges previously trusted key and errors.
        let revoke_json = signer_key_json(&pk3, &kid3, true);
        assert_eq!(
            store.add_signer_json(&revoke_json),
            Err(HomedError::RevokedSigner(kid3.clone()))
        );
        assert!(!store.is_trusted(&kid3));
        assert_eq!(store.get_pubkey(&kid3), None);

        // Mismatched key_id rejected.
        let bad_kid_json = signer_key_json(&pk1, &"00".repeat(48), false);
        assert!(matches!(
            store.add_signer_json(&bad_kid_json),
            Err(HomedError::InvalidSigner(_))
        ));

        // Duplicate JSON keys rejected.
        let pk_b64 = URL_SAFE_NO_PAD.encode(&pk1);
        let dup_json = format!(
            r#"{{"key_id":"{kid1}","key_id":"{kid1}","alg":"ml-dsa-87","public_key_b64":"{pk_b64}"}}"#
        );
        assert!(matches!(
            store.add_signer_json(dup_json.as_bytes()),
            Err(HomedError::InvalidSigner(_))
        ));

        // Corrupted trust bundle key_id fails atomically without mutating store.
        let mut bad_trust = image::Trust::default();
        bad_trust.add_homed_key(&pk1).unwrap();
        let entry = bad_trust.homed_keys.remove(&kid1).unwrap();
        bad_trust.homed_keys.insert("ff".repeat(48), entry);
        bad_trust.revoked.insert(kid1.clone());
        assert!(matches!(
            store.load_from_trust(&bad_trust),
            Err(HomedError::InvalidSigner(_))
        ));
        assert!(store.is_trusted(&kid1));
    }

    #[test]
    fn verify_signed_record_accepts_valid_and_rejects_untrusted_revoked_and_tampered() {
        let (seed, pk, kid) = keypair_from_seed(0x41);
        let (other_seed, _other_pk, other_kid) = keypair_from_seed(0x42);

        let mut store = TrustedHomedSignerStore::new();
        store
            .add_signer_json(&signer_key_json(&pk, &kid, false))
            .unwrap();

        let signed = make_signed_user(
            &seed,
            &kid,
            "alice",
            HOMED_UID_MIN,
            1,
            &[("correct horse battery staple", 0x01)],
        );
        verify_signed_homed_record(&signed, &store, true).expect("valid full record verifies");

        // Token without privileged verifies when `require_privileged == false`, fails when `true`.
        let token = signed.without_privileged();
        verify_signed_homed_record(&token, &store, false).expect("valid token verifies");
        assert!(matches!(
            verify_signed_homed_record(&token, &store, true),
            Err(HomedError::PrivilegedMismatch(_))
        ));

        // Wrong FIPS 204 signing context rejected even with valid key and transcript.
        let transcript = encode_homed_record_transcript(&signed.record).unwrap();
        let wrong_ctx_sig =
            pqc_auth::sign_ml_dsa_87(&seed, &transcript, b"os.release.v4").unwrap();
        let mut wrong_ctx = signed.clone();
        wrong_ctx.signature.sig_b64 = URL_SAFE_NO_PAD.encode(wrong_ctx_sig);
        assert!(matches!(
            verify_signed_homed_record(&wrong_ctx, &store, true),
            Err(HomedError::InvalidSignature(_))
        ));

        // Tampered `member_of`, `uid`, `privileged_hash_sha384`, and `privileged` payload rejected.
        let mut tampered_groups = signed.clone();
        tampered_groups.record.member_of.push("devs".into());
        assert!(matches!(
            verify_signed_homed_record(&tampered_groups, &store, true),
            Err(HomedError::InvalidSignature(_))
        ));

        let mut tampered_uid = signed.clone();
        tampered_uid.record.uid = HOMED_UID_MIN + 1;
        assert!(matches!(
            verify_signed_homed_record(&tampered_uid, &store, true),
            Err(HomedError::InvalidSignature(_))
        ));

        let mut tampered_hash_field = signed.clone();
        tampered_hash_field.record.privileged_hash_sha384 = "aa".repeat(48);
        assert!(matches!(
            verify_signed_homed_record(&tampered_hash_field, &store, true),
            Err(HomedError::InvalidSignature(_))
        ));

        let mut tampered_priv = signed.clone();
        tampered_priv.privileged.as_mut().unwrap().hashed_password =
            vec![test_hash("attacker-password", 0x09)];
        assert!(matches!(
            verify_signed_homed_record(&tampered_priv, &store, true),
            Err(HomedError::PrivilegedMismatch(_))
        ));

        // Untrusted signer rejected.
        let untrusted = make_signed_user(
            &other_seed,
            &other_kid,
            "alice",
            HOMED_UID_MIN,
            1,
            &[("correct horse battery staple", 0x02)],
        );
        assert_eq!(
            verify_signed_homed_record(&untrusted, &store, true),
            Err(HomedError::UntrustedSigner(other_kid))
        );

        // Revoked signer rejected.
        store.revoke_key_id(&kid).unwrap();
        assert_eq!(
            verify_signed_homed_record(&signed, &store, true),
            Err(HomedError::RevokedSigner(kid))
        );
    }

    #[test]
    fn verify_signed_record_rejects_revision_zero_reserved_names_and_weak_argon2id() {
        let (seed, pk, kid) = keypair_from_seed(0x51);
        let mut store = TrustedHomedSignerStore::new();
        store
            .add_signer_json(&signer_key_json(&pk, &kid, false))
            .unwrap();

        // Revision 0 must be rejected even if structurally signed.
        let rev0 = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN, 0, &[]);
        assert!(matches!(
            verify_signed_homed_record(&rev0, &store, true),
            Err(HomedError::InvalidRecord(_))
        ));

        // Reserved username rejected (root, admin, systemd-foo, guest-1).
        for reserved in ["root", "admin", "systemd-foo", "guest-1", "wheel", "nobody"] {
            let mut rec = make_record("alice", HOMED_UID_MIN, 1, &"00".repeat(48));
            rec.user_name = reserved.to_owned();
            rec.home_directory = format!("/home/{reserved}");
            let dummy = SignedHomedRecord {
                record: rec,
                signature: HomedSignature {
                    alg: HOMED_SIG_ALG_ML_DSA_87.to_owned(),
                    signer_key_id: kid.clone(),
                    sig_b64: URL_SAFE_NO_PAD.encode(vec![0u8; HOMED_ML_DSA_87_SIG_LEN]),
                },
                privileged: None,
            };
            assert!(
                matches!(
                    verify_signed_homed_record(&dummy, &store, false),
                    Err(HomedError::InvalidRecord(_))
                ),
                "expected InvalidRecord for reserved username {reserved}"
            );
        }

        // Weak/non-v19/OOM Argon2id hashes rejected even when signed by a trusted signer!
        let b64_salt = STANDARD_NO_PAD.encode([0x11u8; 16]);
        let b64_dk = STANDARD_NO_PAD.encode([0x22u8; 32]);
        let b64_short_salt = STANDARD_NO_PAD.encode([0x11u8; 8]);
        let b64_short_dk = STANDARD_NO_PAD.encode([0x22u8; 16]);
        for bad_hash in [
            format!("$argon2id$v=19$m=47103,t=3,p=1${b64_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=262145,t=1,p=1${b64_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=65536,t=0,p=1${b64_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=65536,t=11,p=1${b64_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=65536,t=1,p=0${b64_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=65536,t=1,p=5${b64_salt}${b64_dk}"),
            format!("$argon2id$v=16$m=65536,t=3,p=1${b64_salt}${b64_dk}"),
            format!("$argon2i$v=19$m=65536,t=3,p=1${b64_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=65536,t=1,p=1${b64_short_salt}${b64_dk}"),
            format!("$argon2id$v=19$m=65536,t=1,p=1${b64_salt}${b64_short_dk}"),
            format!("$pbkdf2-sha256$i=100000${b64_salt}${b64_dk}"),
        ] {
            let privileged = HomedPrivileged {
                hashed_password: vec![bad_hash.clone()],
            };
            let priv_hash = compute_privileged_hash_sha384(&privileged).unwrap();
            let rec = make_record("alice", HOMED_UID_MIN, 1, &priv_hash);
            let signed = sign_record(&seed, &kid, rec, Some(privileged));
            assert!(
                matches!(
                    verify_signed_homed_record(&signed, &store, true),
                    Err(HomedError::WeakPasswordHash(_))
                ),
                "expected WeakPasswordHash for {bad_hash}"
            );
        }
    }

    #[test]
    fn verify_identity_matches_token_blocks_privileged_token_rollback_and_transplant() {
        let (seed, _pk, kid) = keypair_from_seed(0x61);
        let id_rev2 = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN, 2, &[]);
        let tok_rev2 = id_rev2.without_privileged();
        let id_rev3 = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN, 3, &[]);
        let id_rev1 = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN, 1, &[]);

        // Equal revision and forward revision both accepted.
        verify_identity_matches_token(&tok_rev2, &id_rev2).unwrap();
        verify_identity_matches_token(&tok_rev2, &id_rev3).unwrap();

        // LUKS2 token containing `privileged` is strictly rejected.
        assert_eq!(
            verify_identity_matches_token(&id_rev2, &id_rev2),
            Err(HomedError::TokenContainsPrivileged)
        );

        // Rollback (`identity.revision < token.revision`) rejected.
        assert_eq!(
            verify_identity_matches_token(&tok_rev2, &id_rev1),
            Err(HomedError::RollbackRejected {
                expected_min: 2,
                actual: 1,
            })
        );

        // Transplant with different `luks_uuid` rejected.
        let mut transplanted = id_rev2.clone();
        transplanted.record.storage = HomedStorage::Luks2 {
            image_path: "/home/alice.home".into(),
            luks_uuid: OTHER_UUID.into(),
            luks_cipher: HOMED_LUKS_CIPHER.into(),
            luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
        };
        assert!(matches!(
            verify_identity_matches_token(&tok_rev2, &transplanted),
            Err(HomedError::IdentityMismatch(_))
        ));

        // Transplant from `luks2` token to `cowfs_cloud` identity rejected.
        let mut cloud_id = id_rev2.clone();
        cloud_id.record.storage = HomedStorage::CowfsCloud {
            volume_id: "home:alice".into(),
            tenant: Some("acme".into()),
        };
        assert!(matches!(
            verify_identity_matches_token(&tok_rev2, &cloud_id),
            Err(HomedError::IdentityMismatch(_))
        ));

        // Different `tenant` on `cowfs_cloud` rejected.
        let cloud_tok = cloud_id.without_privileged();
        let mut cloud_other_tenant = cloud_id.clone();
        cloud_other_tenant.record.storage = HomedStorage::CowfsCloud {
            volume_id: "home:alice".into(),
            tenant: Some("evil".into()),
        };
        assert!(matches!(
            verify_identity_matches_token(&cloud_tok, &cloud_other_tenant),
            Err(HomedError::IdentityMismatch(_))
        ));

        // Different UID / GID / user_name rejected.
        let mut diff_uid = id_rev2.clone();
        diff_uid.record.uid = HOMED_UID_MIN + 1;
        assert!(matches!(
            verify_identity_matches_token(&tok_rev2, &diff_uid),
            Err(HomedError::IdentityMismatch(_))
        ));

        let bob = make_signed_user(&seed, &kid, "bob", HOMED_UID_MIN, 2, &[]);
        assert!(matches!(
            verify_identity_matches_token(&tok_rev2, &bob),
            Err(HomedError::IdentityMismatch(_))
        ));
    }

    #[test]
    fn registry_collisions_updates_timing_safe_auth_redaction_and_userdb_rendering() {
        let (seed, _pk, kid) = keypair_from_seed(0x71);
        let static_passwd = parse_passwd(DEFAULT_PASSWD).unwrap();
        let static_group = parse_group(DEFAULT_GROUP).unwrap();

        let mut static_pw_with_pin = static_passwd.clone();
        static_pw_with_pin.push(PasswdEntry {
            name: "pinned".into(),
            uid: 60010,
            gid: 60010,
            gecos: "Pinned".into(),
            home: "/home/pinned".into(),
            shell: "/bin/sh".into(),
        });
        let mut static_grp_with_pin = static_group.clone();
        static_grp_with_pin.push(GroupEntry {
            name: "teamgroup".into(),
            gid: 60011,
            members: vec![],
        });

        let mut reg = HomedRegistry::new();

        // Register bob (60513) before alice (60001) to prove deterministic UID sorting!
        let mut bob_priv_rec = make_signed_user(
            &seed,
            &kid,
            "bob",
            HOMED_UID_MAX,
            1,
            &[("bob-passphrase-1", 0x10)],
        );
        bob_priv_rec.record.member_of = vec!["alice".into()];
        let bob = sign_record(
            &seed,
            &kid,
            bob_priv_rec.record,
            bob_priv_rec.privileged,
        );
        let alice = make_signed_user(
            &seed,
            &kid,
            "alice",
            HOMED_UID_MIN,
            1,
            &[("alice-primary-pw", 0x20), ("alice-backup-pw", 0x21)],
        );

        reg.register_active(bob, &static_pw_with_pin, &static_grp_with_pin, "/home/bob")
            .unwrap();
        reg.register_active(
            alice.clone(),
            &static_pw_with_pin,
            &static_grp_with_pin,
            "/home/alice",
        )
        .unwrap();

        // Collisions against static /etc/passwd and /etc/group rejected.
        let collide_static_name = make_signed_user(&seed, &kid, "pinned", 60020, 1, &[]);
        assert!(matches!(
            reg.register_active(
                collide_static_name,
                &static_pw_with_pin,
                &static_grp_with_pin,
                "/home/pinned"
            ),
            Err(HomedError::Collision(_))
        ));

        let collide_static_uid = make_signed_user(&seed, &kid, "carol", 60010, 1, &[]);
        assert!(matches!(
            reg.register_active(
                collide_static_uid,
                &static_pw_with_pin,
                &static_grp_with_pin,
                "/home/carol"
            ),
            Err(HomedError::Collision(_))
        ));

        let collide_static_grp_name = make_signed_user(&seed, &kid, "teamgroup", 60021, 1, &[]);
        assert!(matches!(
            reg.register_active(
                collide_static_grp_name,
                &static_pw_with_pin,
                &static_grp_with_pin,
                "/home/teamgroup"
            ),
            Err(HomedError::Collision(_))
        ));

        let mut collide_static_gid = make_signed_user(&seed, &kid, "dave", 60022, 1, &[]);
        collide_static_gid.record.gid = 60011;
        assert!(matches!(
            reg.register_active(
                collide_static_gid,
                &static_pw_with_pin,
                &static_grp_with_pin,
                "/home/dave"
            ),
            Err(HomedError::Collision(_))
        ));

        // Collisions against active homed user rejected (even same user with higher rev via register_active).
        let alice_dup = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN, 2, &[]);
        assert!(matches!(
            reg.register_active(
                alice_dup,
                &static_pw_with_pin,
                &static_grp_with_pin,
                "/home/alice"
            ),
            Err(HomedError::Collision(_))
        ));
        let uid_dup = make_signed_user(&seed, &kid, "eve", HOMED_UID_MIN, 1, &[]);
        assert!(matches!(
            reg.register_active(
                uid_dup,
                &static_pw_with_pin,
                &static_grp_with_pin,
                "/home/eve"
            ),
            Err(HomedError::Collision(_))
        ));

        // `Debug` output strictly redacts password hashes.
        let dbg_str = format!("{:?}", reg.get_by_name("alice").unwrap());
        assert!(!dbg_str.contains("$argon2id$"));
        assert!(dbg_str.contains("<redacted:2>"));

        // `list_public_records` strips `privileged` unconditionally.
        let pub_records = reg.list_public_records();
        assert_eq!(pub_records.len(), 2);
        assert_eq!(pub_records[0].record.user_name, "alice");
        assert_eq!(pub_records[1].record.user_name, "bob");
        assert!(pub_records.iter().all(|r| r.privileged.is_none()));

        // Timing-safe Argon2id auth across multiple password slots.
        assert_eq!(
            reg.authenticate_password("alice", b"alice-primary-pw"),
            Ok(true)
        );
        assert_eq!(
            reg.authenticate_password("alice", b"alice-backup-pw"),
            Ok(true)
        );
        assert_eq!(
            reg.authenticate_password("alice", b"wrong-password"),
            Ok(false)
        );
        assert_eq!(reg.authenticate_password("alice", b""), Ok(false));
        assert_eq!(
            reg.authenticate_password("nobody-active", b"anything"),
            Err(HomedError::NotFound("nobody-active".into()))
        );

        // `update_active`: rollback (same rev) rejected, UID change rejected, missing privileged on hash change rejected.
        assert_eq!(
            reg.update_active(alice.clone()),
            Err(HomedError::RollbackRejected {
                expected_min: 2,
                actual: 1,
            })
        );
        let mut alice_bad_uid = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN + 5, 2, &[]);
        alice_bad_uid.record.gid = HOMED_UID_MIN;
        assert!(matches!(
            reg.update_active(alice_bad_uid),
            Err(HomedError::IdentityMismatch(_))
        ));

        // Metadata-only update (`privileged: None`) with unchanged `privileged_hash_sha384` keeps hashes!
        let mut meta_rec = alice.record.clone();
        meta_rec.revision = 2;
        meta_rec.real_name = "Alice Updated".into();
        let meta_update = sign_record(&seed, &kid, meta_rec, None);
        reg.update_active(meta_update).unwrap();
        assert_eq!(
            reg.get_by_uid(HOMED_UID_MIN).unwrap().record().real_name,
            "Alice Updated"
        );
        assert_eq!(
            reg.authenticate_password("alice", b"alice-backup-pw"),
            Ok(true)
        );

        // Metadata update claiming a different `privileged_hash_sha384` without `privileged` fails closed.
        let mut bad_meta = alice.record.clone();
        bad_meta.revision = 3;
        bad_meta.privileged_hash_sha384 = "bb".repeat(48);
        assert!(matches!(
            reg.update_active(sign_record(&seed, &kid, bad_meta, None)),
            Err(HomedError::PrivilegedMismatch(_))
        ));

        // Full password rotation update at revision 3 replaces hashes atomically.
        let alice_rev3 = make_signed_user(
            &seed,
            &kid,
            "alice",
            HOMED_UID_MIN,
            3,
            &[("alice-rotated-pw", 0x30)],
        );
        reg.update_active(alice_rev3).unwrap();
        assert_eq!(
            reg.authenticate_password("alice", b"alice-primary-pw"),
            Ok(false)
        );
        assert_eq!(
            reg.authenticate_password("alice", b"alice-rotated-pw"),
            Ok(true)
        );

        // `render_userdb_{passwd,group}`: deterministic UID/GID order, password="x", zero hashes,
        // compatible with `os_core::userdb::merge_{passwd,group}`.
        let dyn_passwd = reg.render_userdb_passwd();
        let dyn_group = reg.render_userdb_group();
        assert!(!dyn_passwd.contains("$argon2id$"));
        assert!(!dyn_group.contains("$argon2id$"));
        assert_eq!(
            dyn_passwd,
            "alice:x:60001:60001:User alice:/home/alice:/bin/sh\nbob:x:60513:60513:User bob:/home/bob:/bin/sh\n"
        );
        assert_eq!(
            dyn_group,
            "wheel:x:10:alice\nalice:x:60001:bob\nbob:x:60513:\n"
        );

        let merged_pw = os_core::userdb::merge_passwd(DEFAULT_PASSWD, &dyn_passwd);
        assert!(merged_pw.contains("root:x:0:0:root:/root:/bin/sh\n"));
        assert!(merged_pw.contains("alice:x:60001:60001:User alice:/home/alice:/bin/sh\n"));
        assert!(merged_pw.contains("bob:x:60513:60513:User bob:/home/bob:/bin/sh\n"));
        assert!(!merged_pw.contains("user:x:1000:"));

        let merged_grp = os_core::userdb::merge_group(DEFAULT_GROUP, &dyn_group);
        assert!(merged_grp.contains("wheel:x:10:\n"));
        assert!(merged_grp.contains("alice:x:60001:bob\n"));
        assert!(merged_grp.contains("bob:x:60513:\n"));

        // Unregister removes user and frees username/UID/GID indexes.
        assert!(reg.unregister("alice").is_some());
        assert!(reg.get_by_name("alice").is_none());
        assert!(reg.get_by_uid(HOMED_UID_MIN).is_none());
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn parse_signed_homed_record_strict_rejects_duplicate_keys_and_oversized_payloads() {
        let (seed, _pk, kid) = keypair_from_seed(0x81);
        let signed = make_signed_user(&seed, &kid, "alice", HOMED_UID_MIN, 1, &[]);
        let bytes = serde_json::to_vec(&signed).unwrap();
        let parsed = parse_signed_homed_record_strict(&bytes).unwrap();
        assert_eq!(parsed.record.user_name, "alice");

        let dup = br#"{"record":null,"record":null,"signature":null}"#;
        assert!(matches!(
            parse_signed_homed_record_strict(dup),
            Err(HomedError::InvalidRecord(_))
        ));

        let oversized = vec![b' '; MAX_HOMED_RECORD_JSON_BYTES + 1];
        assert!(matches!(
            parse_signed_homed_record_strict(&oversized),
            Err(HomedError::InvalidRecord(_))
        ));
    }

    #[test]
    fn render_userdb_group_preserves_static_supplementary_groups_r2_m30() {
        let (seed, _pk, kid) = keypair_from_seed(0x91);
        let static_passwd = parse_passwd(DEFAULT_PASSWD).unwrap();
        let static_group = parse_group(DEFAULT_GROUP).unwrap();

        let mut reg = HomedRegistry::new();
        let mut alice = make_signed_user(
            &seed,
            &kid,
            "alice",
            HOMED_UID_MIN,
            1,
            &[("alice-pw", 0x41)],
        );
        alice.record.member_of = vec!["wheel".into()];
        let alice = sign_record(&seed, &kid, alice.record, alice.privileged);

        let mut bob = make_signed_user(
            &seed,
            &kid,
            "bob",
            HOMED_UID_MIN + 1,
            1,
            &[("bob-pw", 0x42)],
        );
        bob.record.member_of = vec!["wheel".into(), "alice".into()];
        let bob = sign_record(&seed, &kid, bob.record, bob.privileged);

        reg.register_active(alice.clone(), &static_passwd, &static_group, "/home/alice")
            .unwrap();
        reg.register_active(bob, &static_passwd, &static_group, "/home/bob")
            .unwrap();

        // Static supplementary `wheel` (gid 10) is emitted sorted ahead of 60001..=60513 private
        // groups, listing both `alice` and `bob` in sorted order!
        let dyn_group = reg.render_userdb_group();
        assert_eq!(
            dyn_group,
            "wheel:x:10:alice,bob\nalice:x:60001:bob\nbob:x:60002:\n"
        );

        // Removing `wheel` via `update_active` and unregistering `bob` drops the `wheel` row.
        reg.unregister("bob").unwrap();
        let mut alice_no_wheel = alice.record.clone();
        alice_no_wheel.revision = 2;
        alice_no_wheel.member_of.clear();
        reg.update_active(sign_record(&seed, &kid, alice_no_wheel, None))
            .unwrap();
        assert_eq!(reg.render_userdb_group(), "alice:x:60001:\n");
    }
}
