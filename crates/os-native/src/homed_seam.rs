//! INTEGRATION SEAM (P4-B): Exact API mirror of `os_kernel::homed` and
//! `os_kernel::accounts::authenticate_local_bootstrap_at` finalized in `#1309` / `#1312`
//! (`619e0b3c77dfb60d113543c7062199b03443c01f`) so `os-native` compiles and passes full
//! cryptographic tests independently on Stage A `72faeaf`.
//!
//! **1-line swap after `p4-b-kernel` merges:**
//! Replace the body of this module with:
//! ```ignore
//! pub use os_kernel::accounts::{
//!     authenticate_local_bootstrap_at, validate_argon2id_phc, verify_argon2id_phc,
//! };
//! pub use os_kernel::homed::*;
//! ```

use abi::Errno;
use abi::homed::{
    HOMED_ML_DSA_87_PK_LEN, HOMED_ML_DSA_87_SIG_LEN, HOMED_SIG_ALG_ML_DSA_87, HomedPrivileged,
    HomedRecord, HomedSignature, HomedSignerKey, HomedUserState, HomedUserSummary,
    SIGNING_DOMAIN_HOMED_RECORD_V1, SignedHomedRecord, encode_homed_privileged,
    encode_homed_record_transcript,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use os_core::permissions::Identity;
use os_core::userdb::{GroupEntry, PasswdEntry};
use os_kernel::accounts::{
    AccountFs, GROUP_PATH, PASSWD_PATH, SHADOW_PATH, parse_group, parse_passwd, parse_shadow,
    verify_password,
};
use sha2::{Digest as _, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::Zeroizing;

/// Maximum serialized JSON bytes accepted for a signed `homed` record (256 KiB).
pub const MAX_HOMED_RECORD_JSON_BYTES: usize = 256 * 1024;
/// Maximum serialized JSON bytes accepted for a trusted `homed` signer key file (64 KiB).
pub const MAX_SIGNER_JSON_BYTES: usize = 64 * 1024;

const ARGON2_MIN_MEM_KIB: u32 = 47_104;
const ARGON2_MAX_MEM_KIB: u32 = 262_144;
const ARGON2_MIN_TIME: u32 = 1;
const ARGON2_MAX_TIME: u32 = 10;
const ARGON2_MIN_PARALLEL: u32 = 1;
const ARGON2_MAX_PARALLEL: u32 = 4;
const ARGON2_MIN_SALT_BYTES: usize = 16;
const ARGON2_MAX_SALT_BYTES: usize = 64;
const ARGON2_EXPECTED_DK_BYTES: usize = 32;

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute `key_id_hex("ml-dsa-87", pk)` matching `pqc_verify::key_id_hex`.
pub fn ml_dsa_87_key_id_hex(pubkey: &[u8]) -> String {
    let framed = pqc_common::encode_fields(&[HOMED_SIG_ALG_ML_DSA_87.as_bytes(), pubkey]);
    encode_lower_hex(&Sha384::digest(&framed))
}

fn verify_ml_dsa_87_ctx(domain: &str, msg: &[u8], pubkey: &[u8], sig: &[u8]) -> bool {
    if domain.len() > 255
        || pubkey.len() != HOMED_ML_DSA_87_PK_LEN
        || sig.len() != HOMED_ML_DSA_87_SIG_LEN
    {
        return false;
    }
    let Ok(encoded_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pubkey) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(msg, domain.as_bytes(), &signature)
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::accounts::validate_argon2id_phc` (`#1309`).
pub fn validate_argon2id_phc(encoded_hash: &str) -> bool {
    if encoded_hash.is_empty()
        || encoded_hash.len() > abi::homed::MAX_HOMED_PASSWORD_HASH_BYTES
        || encoded_hash.contains('\0')
        || encoded_hash.chars().any(char::is_control)
    {
        return false;
    }
    let parts: Vec<&str> = encoded_hash.split('$').collect();
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" || parts[2] != "v=19" {
        return false;
    }
    let mut m_val = None;
    let mut t_val = None;
    let mut p_val = None;
    for param in parts[3].split(',') {
        let Some((k, v)) = param.split_once('=') else {
            return false;
        };
        let Ok(n) = v.parse::<u32>() else {
            return false;
        };
        match k {
            "m" if m_val.is_none() => m_val = Some(n),
            "t" if t_val.is_none() => t_val = Some(n),
            "p" if p_val.is_none() => p_val = Some(n),
            _ => return false,
        }
    }
    let (Some(m), Some(t), Some(p)) = (m_val, t_val, p_val) else {
        return false;
    };
    if !(ARGON2_MIN_MEM_KIB..=ARGON2_MAX_MEM_KIB).contains(&m)
        || !(ARGON2_MIN_TIME..=ARGON2_MAX_TIME).contains(&t)
        || !(ARGON2_MIN_PARALLEL..=ARGON2_MAX_PARALLEL).contains(&p)
    {
        return false;
    }
    let Ok(salt) = STANDARD_NO_PAD.decode(parts[4].as_bytes()) else {
        return false;
    };
    let Ok(dk) = STANDARD_NO_PAD.decode(parts[5].as_bytes()) else {
        return false;
    };
    (ARGON2_MIN_SALT_BYTES..=ARGON2_MAX_SALT_BYTES).contains(&salt.len())
        && dk.len() == ARGON2_EXPECTED_DK_BYTES
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::accounts::verify_argon2id_phc` (`#1309`).
pub fn verify_argon2id_phc(password: &[u8], encoded_hash: &str) -> bool {
    if !validate_argon2id_phc(encoded_hash) {
        return false;
    }
    let Ok(pw_str) = std::str::from_utf8(password) else {
        return false;
    };
    verify_password(pw_str, encoded_hash)
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::accounts::authenticate_local_bootstrap_at` (`#1309`).
///
/// Permits `password.is_empty()` **strictly** for trusted local bootstrap when `uid == 0` and
/// `shadow.password_hash.is_empty()` and the account/password is unexpired at `now_secs`.
pub fn authenticate_local_bootstrap_at(
    fs: &dyn AccountFs,
    username: &str,
    password: &str,
    now_secs: u64,
) -> Result<Identity, abi::Error> {
    let pw_bytes = fs.read_file(PASSWD_PATH)?;
    let pw_text =
        std::str::from_utf8(&pw_bytes).map_err(|_| abi::Error::new(Errno::EIO))?;
    let passwd = parse_passwd(pw_text)?;
    let user = passwd
        .into_iter()
        .find(|u| u.name == username)
        .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;

    let sh_bytes = fs.read_file(SHADOW_PATH)?;
    let sh_text =
        std::str::from_utf8(&sh_bytes).map_err(|_| abi::Error::new(Errno::EIO))?;
    let shadows = parse_shadow(sh_text)?;
    let shadow = shadows
        .into_iter()
        .find(|s| s.name == username)
        .ok_or_else(|| abi::Error::new(Errno::EACCES))?;

    let aging = shadow.aging();
    if now_secs == 0 && aging.has_day_based_expiry() {
        return Err(abi::Error::because(
            Errno::EACCES,
            "cannot verify shadow account/password expiry without a valid wall clock",
        ));
    }
    let today = now_secs / 86_400;
    if aging.is_account_expired(today) {
        return Err(abi::Error::because(Errno::EACCES, "account expired"));
    }
    if aging.is_password_expired(today) {
        return Err(abi::Error::because(Errno::EACCES, "password expired"));
    }

    if shadow.password_hash.is_empty() {
        if user.uid != 0 || !password.is_empty() {
            return Err(abi::Error::because(
                Errno::EACCES,
                "invalid credentials",
            ));
        }
    } else if shadow.locked {
        return Err(abi::Error::because(Errno::EACCES, "account locked"));
    } else if !verify_password(password, &shadow.password_hash) {
        return Err(abi::Error::because(Errno::EACCES, "invalid credentials"));
    }

    let mut groups = BTreeSet::new();
    groups.insert(user.gid);
    if let Ok(gr_bytes) = fs.read_file(GROUP_PATH)
        && let Ok(gr_text) = std::str::from_utf8(&gr_bytes)
        && let Ok(recs) = parse_group(gr_text)
    {
        for g in recs {
            if g.members.iter().any(|m| m == &user.name) {
                groups.insert(g.gid);
            }
        }
    }
    Ok(Identity {
        id: user.uid,
        group: user.gid,
        groups,
    })
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::HomedError` (`#1309`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomedError {
    InvalidRecord(String),
    InvalidSigner(String),
    UntrustedSigner(String),
    RevokedSigner(String),
    InvalidSignature(String),
    PrivilegedMismatch(String),
    WeakPasswordHash(String),
    TokenContainsPrivileged,
    IdentityMismatch(String),
    RollbackRejected { expected_min: u64, actual: u64 },
    Collision(String),
    NotFound(String),
}

impl HomedError {
    pub fn errno(&self) -> Errno {
        match self {
            Self::InvalidRecord(_) | Self::InvalidSigner(_) | Self::WeakPasswordHash(_) => {
                Errno::EINVAL
            }
            Self::UntrustedSigner(_)
            | Self::RevokedSigner(_)
            | Self::InvalidSignature(_)
            | Self::PrivilegedMismatch(_)
            | Self::TokenContainsPrivileged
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
            Self::InvalidRecord(m) => write!(f, "invalid homed record: {m}"),
            Self::InvalidSigner(m) => write!(f, "invalid homed signer: {m}"),
            Self::UntrustedSigner(m) => write!(f, "untrusted homed signer: {m}"),
            Self::RevokedSigner(m) => write!(f, "revoked homed signer: {m}"),
            Self::InvalidSignature(m) => write!(f, "invalid homed signature: {m}"),
            Self::PrivilegedMismatch(m) => write!(f, "homed privileged hash mismatch: {m}"),
            Self::WeakPasswordHash(m) => write!(f, "weak homed password hash: {m}"),
            Self::TokenContainsPrivileged => {
                f.write_str("LUKS2 homed header token must not contain privileged section")
            }
            Self::IdentityMismatch(m) => write!(f, "homed identity mismatch: {m}"),
            Self::RollbackRejected {
                expected_min,
                actual,
            } => write!(
                f,
                "homed record rollback rejected (revision {actual} < {expected_min})"
            ),
            Self::Collision(m) => write!(f, "homed identity collision: {m}"),
            Self::NotFound(m) => write!(f, "homed user not found: {m}"),
        }
    }
}

impl std::error::Error for HomedError {}

impl From<HomedError> for abi::Error {
    fn from(err: HomedError) -> Self {
        abi::Error::because(err.errno(), err.to_string())
    }
}

impl From<HomedError> for String {
    fn from(err: HomedError) -> Self {
        err.to_string()
    }
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::TrustedHomedSignerStore` (`#1309`).
#[derive(Clone, Debug, Default)]
pub struct TrustedHomedSignerStore {
    keys: BTreeMap<String, Vec<u8>>,
    revoked: BTreeSet<String>,
}

impl TrustedHomedSignerStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_trust(trust: &os_image::Trust) -> Result<Self, HomedError> {
        let mut store = Self::new();
        store.load_from_trust(trust)?;
        Ok(store)
    }

    pub fn load_from_trust(&mut self, trust: &os_image::Trust) -> Result<usize, HomedError> {
        trust
            .validate()
            .map_err(|e| HomedError::InvalidSigner(e.to_string()))?;
        let mut staged_revoked = self.revoked.clone();
        for rev in &trust.revoked {
            staged_revoked.insert(rev.clone());
        }
        let mut staged_keys = self.keys.clone();
        staged_keys.retain(|k, _| !staged_revoked.contains(k));
        let mut added = 0usize;
        for (kid, entry) in &trust.homed_keys {
            if staged_revoked.contains(kid) {
                continue;
            }
            if entry.alg != HOMED_SIG_ALG_ML_DSA_87 {
                return Err(HomedError::InvalidSigner(format!(
                    "unsupported trust homed key alg '{}'",
                    entry.alg
                )));
            }
            let pk = URL_SAFE_NO_PAD
                .decode(entry.public_key.as_bytes())
                .map_err(|_| HomedError::InvalidSigner("invalid base64url in trust homed key".into()))?;
            if pk.len() != HOMED_ML_DSA_87_PK_LEN {
                return Err(HomedError::InvalidSigner(
                    "invalid ML-DSA-87 public key length in trust".into(),
                ));
            }
            let computed = ml_dsa_87_key_id_hex(&pk);
            if &computed != kid {
                return Err(HomedError::InvalidSigner(format!(
                    "trust homed key_id '{kid}' does not match computed '{computed}'"
                )));
            }
            if staged_keys.insert(kid.clone(), pk).is_none() {
                added += 1;
            }
        }
        self.revoked = staged_revoked;
        self.keys = staged_keys;
        Ok(added)
    }

    pub fn add_signer_json(&mut self, json_bytes: &[u8]) -> Result<String, HomedError> {
        if json_bytes.len() > MAX_SIGNER_JSON_BYTES {
            return Err(HomedError::InvalidSigner(format!(
                "signer JSON exceeds {MAX_SIGNER_JSON_BYTES} bytes"
            )));
        }
        let signer: HomedSignerKey = os_image::parse(json_bytes)
            .map_err(|e| HomedError::InvalidSigner(e.to_string()))?;
        self.add_signer_key(&signer)
    }

    pub fn add_signer_key(&mut self, signer: &HomedSignerKey) -> Result<String, HomedError> {
        signer.validate().map_err(HomedError::InvalidSigner)?;
        let pk = URL_SAFE_NO_PAD
            .decode(signer.public_key_b64.as_bytes())
            .map_err(|_| HomedError::InvalidSigner("invalid public_key_b64".into()))?;
        let computed = ml_dsa_87_key_id_hex(&pk);
        if computed != signer.key_id {
            return Err(HomedError::InvalidSigner(format!(
                "signer key_id '{}' does not match computed '{computed}'",
                signer.key_id
            )));
        }
        if signer.revoked || self.revoked.contains(&signer.key_id) {
            self.revoked.insert(signer.key_id.clone());
            self.keys.remove(&signer.key_id);
            return Err(HomedError::RevokedSigner(signer.key_id.clone()));
        }
        self.keys.insert(signer.key_id.clone(), pk);
        Ok(signer.key_id.clone())
    }

    pub fn revoke_key_id(&mut self, key_id: &str) -> Result<(), HomedError> {
        if !abi::boot::is_lower_hex_sha384(key_id) {
            return Err(HomedError::InvalidSigner(
                "key_id must be 96-hex lowercase SHA-384".into(),
            ));
        }
        self.revoked.insert(key_id.to_string());
        self.keys.remove(key_id);
        Ok(())
    }

    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked.contains(key_id)
    }

    pub fn is_trusted(&self, key_id: &str) -> bool {
        !self.revoked.contains(key_id) && self.keys.contains_key(key_id)
    }

    pub fn get_pubkey(&self, key_id: &str) -> Option<&[u8]> {
        if self.revoked.contains(key_id) {
            return None;
        }
        self.keys.get(key_id).map(Vec::as_slice)
    }

    pub fn trusted_key_ids(&self) -> Vec<String> {
        self.keys.keys().cloned().collect()
    }

    pub fn revoked_key_ids(&self) -> Vec<String> {
        self.revoked.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::parse_signed_homed_record_strict`.
pub fn parse_signed_homed_record_strict(json_bytes: &[u8]) -> Result<SignedHomedRecord, HomedError> {
    if json_bytes.len() > MAX_HOMED_RECORD_JSON_BYTES {
        return Err(HomedError::InvalidRecord(format!(
            "signed record exceeds {MAX_HOMED_RECORD_JSON_BYTES} bytes"
        )));
    }
    let parsed: SignedHomedRecord = os_image::parse(json_bytes)
        .map_err(|e| HomedError::InvalidRecord(e.to_string()))?;
    parsed.validate().map_err(HomedError::InvalidRecord)?;
    Ok(parsed)
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::compute_privileged_hash_sha384`.
pub fn compute_privileged_hash_sha384(privileged: &HomedPrivileged) -> Result<String, HomedError> {
    let encoded = encode_homed_privileged(privileged).map_err(HomedError::InvalidRecord)?;
    Ok(encode_lower_hex(&Sha384::digest(&encoded)))
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::verify_signed_homed_record`.
pub fn verify_signed_homed_record(
    signed: &SignedHomedRecord,
    signers: &TrustedHomedSignerStore,
    require_privileged: bool,
) -> Result<(), HomedError> {
    signed.validate().map_err(HomedError::InvalidRecord)?;
    if signed.record.revision < 1 {
        return Err(HomedError::InvalidRecord(
            "homed record revision must be >= 1".into(),
        ));
    }
    let kid = &signed.signature.signer_key_id;
    if signers.is_revoked(kid) {
        return Err(HomedError::RevokedSigner(kid.clone()));
    }
    let pk = signers
        .get_pubkey(kid)
        .ok_or_else(|| HomedError::UntrustedSigner(kid.clone()))?;
    let transcript =
        encode_homed_record_transcript(&signed.record).map_err(HomedError::InvalidRecord)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signed.signature.sig_b64.as_bytes())
        .map_err(|_| HomedError::InvalidSignature("invalid base64url signature".into()))?;
    if !verify_ml_dsa_87_ctx(SIGNING_DOMAIN_HOMED_RECORD_V1, &transcript, pk, &sig_bytes) {
        return Err(HomedError::InvalidSignature(
            "ML-DSA-87 signature verification failed".into(),
        ));
    }
    if require_privileged || signed.privileged.is_some() {
        let priv_sec = signed.privileged.as_ref().ok_or_else(|| {
            HomedError::PrivilegedMismatch("missing required privileged section".into())
        })?;
        for hash in &priv_sec.hashed_password {
            if !validate_argon2id_phc(hash) {
                return Err(HomedError::WeakPasswordHash(
                    "password verifier fails strict Argon2id v19 bounds".into(),
                ));
            }
        }
        let computed = compute_privileged_hash_sha384(priv_sec)?;
        if !ct_eq_bytes(
            computed.as_bytes(),
            signed.record.privileged_hash_sha384.as_bytes(),
        ) {
            return Err(HomedError::PrivilegedMismatch(
                "privileged section SHA-384 does not match signed record".into(),
            ));
        }
    }
    Ok(())
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::verify_identity_matches_token`.
pub fn verify_identity_matches_token(
    token: &SignedHomedRecord,
    identity: &SignedHomedRecord,
) -> Result<(), HomedError> {
    if token.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    token.validate().map_err(HomedError::InvalidRecord)?;
    identity.validate().map_err(HomedError::InvalidRecord)?;
    if token.record.revision < 1 || identity.record.revision < 1 {
        return Err(HomedError::InvalidRecord(
            "homed record revision must be >= 1".into(),
        ));
    }
    let tr = &token.record;
    let ir = &identity.record;
    if tr.user_name != ir.user_name
        || tr.uid != ir.uid
        || tr.gid != ir.gid
        || tr.home_directory != ir.home_directory
        || tr.storage != ir.storage
    {
        return Err(HomedError::IdentityMismatch(
            "encrypted ~/.identity does not match LUKS2 header token identity/storage".into(),
        ));
    }
    if ir.revision < tr.revision {
        return Err(HomedError::RollbackRejected {
            expected_min: tr.revision,
            actual: ir.revision,
        });
    }
    Ok(())
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::ActiveHomedUser`.
#[derive(Clone)]
pub struct ActiveHomedUser {
    record: HomedRecord,
    signature: HomedSignature,
    mount_path: String,
    password_hashes: Vec<Zeroizing<String>>,
}

impl fmt::Debug for ActiveHomedUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveHomedUser")
            .field("user_name", &self.record.user_name)
            .field("uid", &self.record.uid)
            .field("gid", &self.record.gid)
            .field("mount_path", &self.mount_path)
            .field("revision", &self.record.revision)
            .field(
                "password_hashes",
                &format_args!("<redacted:{}>", self.password_hashes.len()),
            )
            .finish()
    }
}

impl ActiveHomedUser {
    pub fn record(&self) -> &HomedRecord {
        &self.record
    }

    pub fn signature(&self) -> &HomedSignature {
        &self.signature
    }

    pub fn mount_path(&self) -> &str {
        &self.mount_path
    }

    pub fn public_record(&self) -> SignedHomedRecord {
        SignedHomedRecord {
            record: self.record.clone(),
            signature: self.signature.clone(),
            privileged: None,
        }
    }

    pub fn summary(&self) -> HomedUserSummary {
        HomedUserSummary {
            user_name: self.record.user_name.clone(),
            uid: self.record.uid,
            gid: self.record.gid,
            real_name: self.record.real_name.clone(),
            home_directory: self.record.home_directory.clone(),
            shell: self.record.shell.clone(),
            member_of: self.record.member_of.clone(),
            storage_kind: self.record.storage.kind_str().to_string(),
            state: HomedUserState::Active,
            revision: self.record.revision,
            signer_key_id: self.signature.signer_key_id.clone(),
        }
    }

    pub fn has_password_hashes(&self) -> bool {
        !self.password_hashes.is_empty()
    }

    pub fn password_hash_count(&self) -> usize {
        self.password_hashes.len()
    }
}

/// INTEGRATION SEAM (P4-B): mirrors `os_kernel::homed::HomedRegistry`.
#[derive(Clone, Debug, Default)]
pub struct HomedRegistry {
    by_name: BTreeMap<String, ActiveHomedUser>,
}

impl HomedRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_no_collisions(
        &self,
        record: &HomedRecord,
        static_passwd: &[PasswdEntry],
        static_group: &[GroupEntry],
    ) -> Result<(), HomedError> {
        record.validate().map_err(HomedError::InvalidRecord)?;
        for pw in static_passwd {
            if pw.name == record.user_name {
                return Err(HomedError::Collision(format!(
                    "username '{}' collides with static /etc/passwd",
                    record.user_name
                )));
            }
            if pw.uid == record.uid {
                return Err(HomedError::Collision(format!(
                    "uid {} collides with static /etc/passwd",
                    record.uid
                )));
            }
        }
        for gr in static_group {
            if gr.name == record.user_name {
                return Err(HomedError::Collision(format!(
                    "group '{}' collides with static /etc/group",
                    record.user_name
                )));
            }
            if gr.gid == record.gid {
                return Err(HomedError::Collision(format!(
                    "gid {} collides with static /etc/group",
                    record.gid
                )));
            }
        }
        for active in self.by_name.values() {
            if active.record.user_name == record.user_name {
                return Err(HomedError::Collision(format!(
                    "username '{}' is already active",
                    record.user_name
                )));
            }
            if active.record.uid == record.uid {
                return Err(HomedError::Collision(format!(
                    "uid {} is already active",
                    record.uid
                )));
            }
            if active.record.gid == record.gid {
                return Err(HomedError::Collision(format!(
                    "gid {} is already active",
                    record.gid
                )));
            }
        }
        Ok(())
    }

    pub fn register_active(
        &mut self,
        signed: SignedHomedRecord,
        static_passwd: &[PasswdEntry],
        static_group: &[GroupEntry],
        mount_path: impl Into<String>,
    ) -> Result<(), HomedError> {
        signed.validate().map_err(HomedError::InvalidRecord)?;
        if signed.record.revision < 1 {
            return Err(HomedError::InvalidRecord(
                "homed record revision must be >= 1".into(),
            ));
        }
        self.check_no_collisions(&signed.record, static_passwd, static_group)?;
        let password_hashes = signed
            .privileged
            .map(|p| {
                p.hashed_password
                    .into_iter()
                    .map(Zeroizing::new)
                    .collect()
            })
            .unwrap_or_default();
        let entry = ActiveHomedUser {
            record: signed.record,
            signature: signed.signature,
            mount_path: mount_path.into(),
            password_hashes,
        };
        self.by_name.insert(entry.record.user_name.clone(), entry);
        Ok(())
    }

    pub fn update_active(&mut self, signed: SignedHomedRecord) -> Result<(), HomedError> {
        signed.validate().map_err(HomedError::InvalidRecord)?;
        let existing = self
            .by_name
            .get(&signed.record.user_name)
            .ok_or_else(|| HomedError::NotFound(signed.record.user_name.clone()))?;
        if signed.record.revision <= existing.record.revision {
            return Err(HomedError::RollbackRejected {
                expected_min: existing.record.revision.saturating_add(1),
                actual: signed.record.revision,
            });
        }
        if signed.record.uid != existing.record.uid
            || signed.record.gid != existing.record.gid
            || signed.record.home_directory != existing.record.home_directory
            || signed.record.storage != existing.record.storage
        {
            return Err(HomedError::IdentityMismatch(
                "immutable homed fields (uid/gid/home/storage) cannot change on update".into(),
            ));
        }
        let password_hashes = match signed.privileged {
            Some(p) => p
                .hashed_password
                .into_iter()
                .map(Zeroizing::new)
                .collect(),
            None => {
                if !ct_eq_bytes(
                    existing.record.privileged_hash_sha384.as_bytes(),
                    signed.record.privileged_hash_sha384.as_bytes(),
                ) {
                    return Err(HomedError::PrivilegedMismatch(
                        "privileged_hash_sha384 changed without supplying privileged section"
                            .into(),
                    ));
                }
                existing.password_hashes.clone()
            }
        };
        let mount_path = existing.mount_path.clone();
        self.by_name.insert(
            signed.record.user_name.clone(),
            ActiveHomedUser {
                record: signed.record,
                signature: signed.signature,
                mount_path,
                password_hashes,
            },
        );
        Ok(())
    }

    pub fn unregister(&mut self, user_name: &str) -> Option<ActiveHomedUser> {
        self.by_name.remove(user_name)
    }

    pub fn get_by_name(&self, user_name: &str) -> Option<&ActiveHomedUser> {
        self.by_name.get(user_name)
    }

    pub fn get_by_uid(&self, uid: u32) -> Option<&ActiveHomedUser> {
        self.by_name.values().find(|u| u.record.uid == uid)
    }

    pub fn list(&self) -> Vec<&ActiveHomedUser> {
        let mut users: Vec<&ActiveHomedUser> = self.by_name.values().collect();
        users.sort_by_key(|u| (u.record.uid, u.record.user_name.as_str()));
        users
    }

    pub fn list_public_records(&self) -> Vec<SignedHomedRecord> {
        self.list().into_iter().map(ActiveHomedUser::public_record).collect()
    }

    pub fn list_summaries(&self) -> Vec<HomedUserSummary> {
        self.list().into_iter().map(ActiveHomedUser::summary).collect()
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    pub fn authenticate_password(
        &self,
        user_name: &str,
        password: &[u8],
    ) -> Result<bool, HomedError> {
        let user = self
            .by_name
            .get(user_name)
            .ok_or_else(|| HomedError::NotFound(user_name.to_string()))?;
        if user.password_hashes.is_empty() {
            return Ok(false);
        }
        let pw = Zeroizing::new(password.to_vec());
        let mut matched = 0u8;
        for hash in &user.password_hashes {
            if verify_argon2id_phc(&pw, hash) {
                matched |= 1u8;
            }
        }
        Ok(matched == 1u8)
    }

    pub fn render_userdb_passwd(&self) -> String {
        let mut entries = self.list();
        entries.sort_by_key(|u| (u.record.uid, u.record.user_name.as_str()));
        let mut out = String::new();
        for u in entries {
            let r = &u.record;
            out.push_str(&format!(
                "{}:x:{}:{}:{}:{}:{}\n",
                r.user_name, r.uid, r.gid, r.real_name, r.home_directory, r.shell
            ));
        }
        out
    }

    pub fn render_userdb_group(&self) -> String {
        let mut entries = self.list();
        entries.sort_by_key(|u| (u.record.gid, u.record.user_name.as_str()));
        let mut out = String::new();
        for u in entries {
            let r = &u.record;
            out.push_str(&format!("{}:x:{}:{}\n", r.user_name, r.gid, r.user_name));
        }
        out
    }
}
