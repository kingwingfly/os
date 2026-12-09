//! Instance-local `systemd-homed` runtime bridge and `/dev/homed-ctl` ioctl handler (Phase 4 #135).
//!
//! Manages portable encrypted user homes backed by:
//! - Local 512-bit AES-256-XTS LUKS2 images (`/home/<user>.home`, `65_536` B metadata header,
//!   secret-free `os.homed.record` token, RW `OSCOWB1\0` `os-cowfs` `BlockStore` over
//!   `/dev/mapper/home-<user>` mounted `nosuid,nodev` at `/home/<user>` with `~/.identity`
//!   `0600 root:root`), AND
//! - Zero-knowledge encrypted cloud `os-cowfs` volumes (`home:<user>`).
//!
//! Strictly verify-only (`ML-DSA-87` via `image::verify_mldsa87_raw`, zero signing code in
//! `os-client-kernel`). All trusted `ML-DSA-87` signer public keys come exclusively from:
//! 1. Kernel-pinned `Trust.homed_keys` (excluding `Trust.revoked`),
//! 2. Baked read-only `/etc/os/homed-keys/*.json`, and
//! 3. Root-only Stage 0 ESP `/boot/homed-keys/*.json` pinned by SHA-384 in `LockedBootPolicy`
//!    (enrolled on trusted local bootstrap by `uid == 0` via `HOMED_IOC_ENROLL_SIGNER`).
//!
//! **NEVER** reads or trusts signer public keys from writable `/var` or `/home`.

use crate::{INIT, Kernel};
use abi::homed::{
    HOMED_CTL_DEVICE, HOMED_IOC_ACTIVATE, HOMED_IOC_CREATE, HOMED_IOC_DEACTIVATE,
    HOMED_IOC_ENROLL_SIGNER, HOMED_IOC_EXPORT, HOMED_IOC_IMPORT, HOMED_IOC_INSPECT,
    HOMED_IOC_LIST, HOMED_IOC_PASSWD, HOMED_IOC_REMOVE, HOMED_IOC_UPDATE, HOMED_LUKS_CIPHER,
    HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_ML_DSA_87_PK_LEN, HOMED_ML_DSA_87_SIG_LEN,
    HOMED_RECORD_FORMAT, HOMED_SIG_ALG_ML_DSA_87, HOMED_USERDB_DIR, HOMED_USERDB_GROUP,
    HOMED_USERDB_PASSWD, HomedActivateReq, HomedActivateResp, HomedCreateReq, HomedCreateResp,
    HomedDeactivateReq, HomedDeactivateResp, HomedEnrollSignerReq, HomedEnrollSignerResp,
    HomedExportReq, HomedExportResp, HomedImportReq, HomedImportResp, HomedInspectReq,
    HomedInspectResp, HomedListReq, HomedListResp, HomedPasswdReq, HomedPasswdResp,
    HomedPrivileged, HomedRecord, HomedRemoveReq, HomedRemoveResp, HomedSignature,
    HomedSignerKey, HomedStorage, HomedUpdateReq, HomedUpdateResp, HomedUserState,
    HomedUserSummary, SIGNING_DOMAIN_HOMED_RECORD_V1, encode_homed_privileged,
    encode_homed_record_transcript, valid_homed_uid, valid_homed_username,
};
use abi::{Errno, Error, S_IFCHR, S_IFDIR, S_IFMT, S_IFREG};
use cowfs::block_store::{BlockStore, DmCryptBlockBacking, format_block_store, open_block_store};
use cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice};
use cowtree::{ArenaConfig, VolumeId, WriterMode};
use futures_util::lock::Mutex;
use kernel::accounts::{GroupEntry, PasswdEntry, parse_group, parse_passwd};
use os_luks2::FormatOptions;
use os_luks2::header::LUKS2_BIN_HDR_LEN;
use os_luks2::kdf::{KdfLimits, KdfParams};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::rc::Rc;
use std::sync::Arc;
use vfs::dmcrypt::{DmCryptRegistry, DmMountGuard};
use vfs::{
    Cred, FileRef, Filesystem, FsType, MountBacking, MountFlags, MountId, OpenOptions, RenameFlags,
    SetAttr, StartAnchor, Vfs, WriteAt,
};
use zeroize::Zeroizing;

/// Canonical LUKS2 metadata area size (64 KiB) for portable `<user>.home` containers so the
/// signed `os.homed.record` token fits comfortably alongside keyslot metadata.
pub const HOMED_LUKS2_HDR_SIZE: u64 = 65_536;
/// Default portable `<user>.home` image size (16 MiB).
pub const DEFAULT_HOMED_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum portable `<user>.home` image size (2 MiB: 1 MiB LUKS2 metadata + 1 MiB CowFS arena).
pub const MIN_HOMED_IMAGE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum portable `<user>.home` image size accepted in-browser (1 GiB).
pub const MAX_HOMED_IMAGE_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum bounded JSON payload size for `/dev/homed-ctl` ioctls (256 KiB).
pub const MAX_HOMED_IOCTL_BYTES: usize = 256 * 1024;
/// Maximum LUKS2 metadata prefix size loaded into memory when reading/updating tokens or keyslots.
const MAX_LUKS2_META_PREFIX_BYTES: usize = 16 * 1024 * 1024;
/// Streaming chunk size for portable `<user>.home` export/import (64 KiB).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Canonical ESP directory holding root-enrolled `homed` signer public keys.
pub const ESP_HOMED_KEYS_DIR: &str = "/boot/homed-keys";
/// Canonical baked read-only directory holding base `homed` signer public keys.
pub const ETC_HOMED_KEYS_DIR: &str = "/etc/os/homed-keys";
/// LUKS2 token ID used for storing the secret-free `os.homed.record` token.
const HOMED_LUKS_TOKEN_ID: &str = "0";

// ============================================================================
// INTEGRATION SEAM (P4-B):
// Matches `p4-b-kernel` (`crates/kernel/src/homed.rs`, board #1309) verbatim.
// Once `p4-b-kernel` merges into the integration branch, delete `mod homed_seam`
// below and replace `pub(crate) use homed_seam::*;` with:
//     pub(crate) use kernel::homed::*;
//     pub(crate) use kernel::accounts::{validate_argon2id_phc, verify_argon2id_phc};
// ============================================================================
pub(crate) mod homed_seam {
    use super::*;
    use std::fmt;

    pub const MAX_HOMED_RECORD_JSON_BYTES: usize = 256 * 1024;
    pub const MAX_SIGNER_JSON_BYTES: usize = 64 * 1024;

    const ARGON2_M_MIN_KIB: u32 = 47_104;
    const ARGON2_M_MAX_KIB: u32 = 262_144;
    const ARGON2_T_MIN: u32 = 1;
    const ARGON2_T_MAX: u32 = 10;
    const ARGON2_P_MIN: u32 = 1;
    const ARGON2_P_MAX: u32 = 4;
    const ARGON2_SALT_MIN_BYTES: usize = 16;
    const ARGON2_SALT_MAX_BYTES: usize = 64;
    const ARGON2_DK_BYTES: usize = 32;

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

    fn decoded_std_b64_nopad_len(s: &str) -> Option<usize> {
        let len = s.len();
        if len == 0 || len % 4 == 1 {
            return None;
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        {
            return None;
        }
        let full_quads = len / 4;
        let rem = len % 4;
        let extra = match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => return None,
        };
        full_quads.checked_mul(3)?.checked_add(extra)
    }

    /// Strict pre-allocation PHC parameter bounds check (`v=19`, `m ∈ [47104..=262144]`,
    /// `t ∈ [1..=10]`, `p ∈ [1..=4]`, `salt ∈ [16..=64]`, `dk == 32`).
    pub fn validate_argon2id_phc(encoded_hash: &str) -> bool {
        if encoded_hash.is_empty()
            || encoded_hash.len() > abi::homed::MAX_HOMED_PASSWORD_HASH_BYTES
            || encoded_hash.contains('\0')
            || encoded_hash.chars().any(char::is_control)
        {
            return false;
        }
        let mut parts = encoded_hash.split('$');
        if parts.next() != Some("") {
            return false;
        }
        if parts.next() != Some("argon2id") {
            return false;
        }
        if parts.next() != Some("v=19") {
            return false;
        }
        let Some(params) = parts.next() else {
            return false;
        };
        let Some(salt) = parts.next() else {
            return false;
        };
        let Some(dk) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let mut m: Option<u32> = None;
        let mut t: Option<u32> = None;
        let mut p: Option<u32> = None;
        for kv in params.split(',') {
            let Some((k, v)) = kv.split_once('=') else {
                return false;
            };
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(num) = v.parse::<u32>() else {
                return false;
            };
            match k {
                "m" if m.is_none() => m = Some(num),
                "t" if t.is_none() => t = Some(num),
                "p" if p.is_none() => p = Some(num),
                _ => return false,
            }
        }
        let (Some(m), Some(t), Some(p)) = (m, t, p) else {
            return false;
        };
        if !(ARGON2_M_MIN_KIB..=ARGON2_M_MAX_KIB).contains(&m)
            || !(ARGON2_T_MIN..=ARGON2_T_MAX).contains(&t)
            || !(ARGON2_P_MIN..=ARGON2_P_MAX).contains(&p)
        {
            return false;
        }
        let Some(salt_len) = decoded_std_b64_nopad_len(salt) else {
            return false;
        };
        if !(ARGON2_SALT_MIN_BYTES..=ARGON2_SALT_MAX_BYTES).contains(&salt_len) {
            return false;
        }
        decoded_std_b64_nopad_len(dk) == Some(ARGON2_DK_BYTES)
    }

    /// Verify a password byte slice against an Argon2id PHC string after strict pre-alloc bounds
    /// checking (delegates to hardened `kernel::accounts::verify_password`).
    pub fn verify_argon2id_phc(password: &[u8], encoded_hash: &str) -> bool {
        if !validate_argon2id_phc(encoded_hash) {
            return false;
        }
        let Ok(pw_str) = std::str::from_utf8(password) else {
            return false;
        };
        kernel::accounts::verify_password(pw_str, encoded_hash)
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    #[allow(dead_code)]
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
                Self::InvalidRecord(m) => write!(f, "invalid homed record: {m}"),
                Self::InvalidSigner(m) => write!(f, "invalid homed signer: {m}"),
                Self::UntrustedSigner(id) => write!(f, "untrusted homed signer key_id '{id}'"),
                Self::RevokedSigner(id) => write!(f, "revoked homed signer key_id '{id}'"),
                Self::InvalidSignature(m) => write!(f, "invalid homed signature: {m}"),
                Self::PrivilegedMismatch(m) => write!(f, "homed privileged hash mismatch: {m}"),
                Self::WeakPasswordHash(m) => write!(f, "weak or invalid argon2id hash: {m}"),
                Self::TokenContainsPrivileged => {
                    write!(f, "LUKS2 homed token must not contain privileged section")
                }
                Self::IdentityMismatch(m) => write!(f, "homed ~/.identity disagrees with token: {m}"),
                Self::RollbackRejected {
                    expected_min,
                    actual,
                } => write!(
                    f,
                    "homed revision rollback rejected (expected >= {expected_min}, got {actual})"
                ),
                Self::Collision(m) => write!(f, "homed identity collision: {m}"),
                Self::NotFound(m) => write!(f, "homed user not found: {m}"),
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

    #[derive(Clone, Debug, Default)]
    pub struct TrustedHomedSignerStore {
        keys: BTreeMap<String, Vec<u8>>,
        revoked: BTreeSet<String>,
    }

    #[allow(dead_code)]
    impl TrustedHomedSignerStore {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn from_trust(trust: &image::Trust) -> Result<Self, HomedError> {
            let mut store = Self::new();
            store.load_from_trust(trust)?;
            Ok(store)
        }

        pub fn load_from_trust(&mut self, trust: &image::Trust) -> Result<usize, HomedError> {
            trust
                .validate()
                .map_err(|e| HomedError::InvalidSigner(e.to_string()))?;
            for rev in &trust.revoked {
                self.revoked.insert(rev.clone());
                self.keys.remove(rev);
            }
            let mut added = 0usize;
            for (kid, entry) in &trust.homed_keys {
                if self.revoked.contains(kid) {
                    continue;
                }
                if entry.alg != HOMED_SIG_ALG_ML_DSA_87 {
                    return Err(HomedError::InvalidSigner(format!(
                        "unsupported homed trust key alg '{}'",
                        entry.alg
                    )));
                }
                let pk = image::b64url_decode_exact(&entry.public_key, HOMED_ML_DSA_87_PK_LEN)
                    .map_err(|e| HomedError::InvalidSigner(e.to_string()))?;
                let computed = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
                if &computed != kid {
                    return Err(HomedError::InvalidSigner(format!(
                        "trust homed key_id '{kid}' does not match computed '{computed}'"
                    )));
                }
                if self.keys.insert(computed, pk).is_none() {
                    added += 1;
                }
            }
            Ok(added)
        }

        pub fn add_signer_json(&mut self, json_bytes: &[u8]) -> Result<String, HomedError> {
            if json_bytes.len() > MAX_SIGNER_JSON_BYTES {
                return Err(HomedError::InvalidSigner(format!(
                    "signer json exceeds {MAX_SIGNER_JSON_BYTES} bytes"
                )));
            }
            let signer: HomedSignerKey = image::parse(json_bytes)
                .map_err(|e| HomedError::InvalidSigner(e.to_string()))?;
            self.add_signer_key(&signer)
        }

        pub fn add_signer_key(&mut self, signer: &HomedSignerKey) -> Result<String, HomedError> {
            signer
                .validate()
                .map_err(HomedError::InvalidSigner)?;
            let pk = image::b64url_decode_exact(&signer.public_key_b64, HOMED_ML_DSA_87_PK_LEN)
                .map_err(|e| HomedError::InvalidSigner(e.to_string()))?;
            let computed = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
            if computed != signer.key_id {
                return Err(HomedError::InvalidSigner(format!(
                    "signer key_id '{}' does not match public key digest '{computed}'",
                    signer.key_id
                )));
            }
            if signer.revoked || self.revoked.contains(&computed) {
                self.revoked.insert(computed.clone());
                self.keys.remove(&computed);
                return Err(HomedError::RevokedSigner(computed));
            }
            self.keys.insert(computed.clone(), pk);
            Ok(computed)
        }

        pub fn revoke_key_id(&mut self, key_id: &str) -> Result<(), HomedError> {
            if !abi::boot::is_lower_hex_sha384(key_id) {
                return Err(HomedError::InvalidSigner(format!(
                    "invalid revoked key_id '{key_id}'"
                )));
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

    pub fn parse_signed_homed_record_strict(
        json_bytes: &[u8],
    ) -> Result<SignedHomedRecord, HomedError> {
        if json_bytes.len() > MAX_HOMED_RECORD_JSON_BYTES {
            return Err(HomedError::InvalidRecord(format!(
                "homed record json exceeds {MAX_HOMED_RECORD_JSON_BYTES} bytes"
            )));
        }
        let parsed: SignedHomedRecord =
            image::parse(json_bytes).map_err(|e| HomedError::InvalidRecord(e.to_string()))?;
        parsed.validate().map_err(HomedError::InvalidRecord)?;
        Ok(parsed)
    }

    pub fn compute_privileged_hash_sha384(
        privileged: &HomedPrivileged,
    ) -> Result<String, HomedError> {
        let encoded = encode_homed_privileged(privileged).map_err(HomedError::InvalidRecord)?;
        Ok(image::digest(&encoded))
    }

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
        if signed.signature.alg != HOMED_SIG_ALG_ML_DSA_87 {
            return Err(HomedError::InvalidSignature(format!(
                "unsupported alg '{}'",
                signed.signature.alg
            )));
        }
        let kid = &signed.signature.signer_key_id;
        if signers.is_revoked(kid) {
            return Err(HomedError::RevokedSigner(kid.clone()));
        }
        let Some(pk) = signers.get_pubkey(kid) else {
            return Err(HomedError::UntrustedSigner(kid.clone()));
        };
        let sig = image::b64url_decode_exact(&signed.signature.sig_b64, HOMED_ML_DSA_87_SIG_LEN)
            .map_err(|e| HomedError::InvalidSignature(e.to_string()))?;
        let transcript =
            encode_homed_record_transcript(&signed.record).map_err(HomedError::InvalidRecord)?;
        if !image::verify_mldsa87_raw(SIGNING_DOMAIN_HOMED_RECORD_V1, &transcript, pk, &sig) {
            return Err(HomedError::InvalidSignature(
                "ML-DSA-87 verification failed".into(),
            ));
        }
        if require_privileged || signed.privileged.is_some() {
            let Some(ref priv_rec) = signed.privileged else {
                return Err(HomedError::PrivilegedMismatch(
                    "missing required privileged section".into(),
                ));
            };
            let actual = compute_privileged_hash_sha384(priv_rec)?;
            if !ct_eq_bytes(
                actual.as_bytes(),
                signed.record.privileged_hash_sha384.as_bytes(),
            ) {
                return Err(HomedError::PrivilegedMismatch(
                    "privileged section SHA-384 does not match record".into(),
                ));
            }
            for hash in &priv_rec.hashed_password {
                if !validate_argon2id_phc(hash) {
                    return Err(HomedError::WeakPasswordHash(
                        "password verifier violates Argon2id v19 parameter bounds".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn verify_identity_matches_token(
        token: &SignedHomedRecord,
        identity: &SignedHomedRecord,
    ) -> Result<(), HomedError> {
        if token.privileged.is_some() {
            return Err(HomedError::TokenContainsPrivileged);
        }
        if token.record.revision < 1 || identity.record.revision < 1 {
            return Err(HomedError::InvalidRecord(
                "homed record revision must be >= 1".into(),
            ));
        }
        if identity.record.user_name != token.record.user_name
            || identity.record.uid != token.record.uid
            || identity.record.gid != token.record.gid
            || identity.record.home_directory != token.record.home_directory
            || identity.record.storage != token.record.storage
        {
            return Err(HomedError::IdentityMismatch(
                "user_name, uid, gid, home_directory, or storage mismatch".into(),
            ));
        }
        if identity.record.revision < token.record.revision {
            return Err(HomedError::RollbackRejected {
                expected_min: token.record.revision,
                actual: identity.record.revision,
            });
        }
        Ok(())
    }

    #[derive(Clone)]
    pub struct ActiveHomedUser {
        record: HomedRecord,
        signature: HomedSignature,
        hashed_passwords: Vec<Zeroizing<String>>,
        mount_path: String,
    }

    impl fmt::Debug for ActiveHomedUser {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ActiveHomedUser")
                .field("record", &self.record)
                .field("signature", &self.signature)
                .field(
                    "hashed_passwords",
                    &format_args!("<redacted:{}>", self.hashed_passwords.len()),
                )
                .field("mount_path", &self.mount_path)
                .finish()
        }
    }

    #[allow(dead_code)]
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
            summary_from_signed(&self.record, &self.signature, HomedUserState::Active)
        }
        pub fn has_password_hashes(&self) -> bool {
            !self.hashed_passwords.is_empty()
        }
        pub fn password_hash_count(&self) -> usize {
            self.hashed_passwords.len()
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct HomedRegistry {
        by_name: BTreeMap<String, ActiveHomedUser>,
    }

    #[allow(dead_code)]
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
            if !valid_homed_username(&record.user_name)
                || !valid_homed_uid(record.uid)
                || !valid_homed_uid(record.gid)
            {
                return Err(HomedError::InvalidRecord(
                    "username or uid/gid outside permitted homed policy".into(),
                ));
            }
            for pw in static_passwd {
                if pw.name == record.user_name {
                    return Err(HomedError::Collision(format!(
                        "username '{}' collides with /etc/passwd",
                        record.user_name
                    )));
                }
                if pw.uid == record.uid {
                    return Err(HomedError::Collision(format!(
                        "uid {} collides with /etc/passwd user '{}'",
                        record.uid, pw.name
                    )));
                }
            }
            for gr in static_group {
                if gr.name == record.user_name {
                    return Err(HomedError::Collision(format!(
                        "group '{}' collides with /etc/group",
                        record.user_name
                    )));
                }
                if gr.gid == record.gid {
                    return Err(HomedError::Collision(format!(
                        "gid {} collides with /etc/group '{}'",
                        record.gid, gr.name
                    )));
                }
            }
            for active in self.by_name.values() {
                if active.record.user_name == record.user_name {
                    return Err(HomedError::Collision(format!(
                        "homed user '{}' is already active",
                        record.user_name
                    )));
                }
                if active.record.uid == record.uid {
                    return Err(HomedError::Collision(format!(
                        "uid {} collides with active homed user '{}'",
                        record.uid, active.record.user_name
                    )));
                }
                if active.record.gid == record.gid {
                    return Err(HomedError::Collision(format!(
                        "gid {} collides with active homed user '{}'",
                        record.gid, active.record.user_name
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
            let hashed_passwords: Vec<Zeroizing<String>> = signed
                .privileged
                .map(|p| {
                    p.hashed_password
                        .into_iter()
                        .map(Zeroizing::new)
                        .collect()
                })
                .unwrap_or_default();
            for h in &hashed_passwords {
                if !validate_argon2id_phc(h) {
                    return Err(HomedError::WeakPasswordHash(
                        "password verifier violates Argon2id v19 parameter bounds".into(),
                    ));
                }
            }
            let name = signed.record.user_name.clone();
            self.by_name.insert(
                name,
                ActiveHomedUser {
                    record: signed.record,
                    signature: signed.signature,
                    hashed_passwords,
                    mount_path: mount_path.into(),
                },
            );
            Ok(())
        }

        pub fn update_active(&mut self, signed: SignedHomedRecord) -> Result<(), HomedError> {
            signed.validate().map_err(HomedError::InvalidRecord)?;
            let Some(existing) = self.by_name.get(&signed.record.user_name) else {
                return Err(HomedError::NotFound(signed.record.user_name.clone()));
            };
            if signed.record.uid != existing.record.uid
                || signed.record.gid != existing.record.gid
                || signed.record.home_directory != existing.record.home_directory
                || signed.record.storage != existing.record.storage
            {
                return Err(HomedError::IdentityMismatch(
                    "cannot mutate immutable uid, gid, home_directory, or storage".into(),
                ));
            }
            let expected_min = existing.record.revision.saturating_add(1);
            if signed.record.revision <= existing.record.revision {
                return Err(HomedError::RollbackRejected {
                    expected_min,
                    actual: signed.record.revision,
                });
            }
            let next_hashes = match signed.privileged {
                Some(p) => {
                    let actual = compute_privileged_hash_sha384(&p)?;
                    if !ct_eq_bytes(
                        actual.as_bytes(),
                        signed.record.privileged_hash_sha384.as_bytes(),
                    ) {
                        return Err(HomedError::PrivilegedMismatch(
                            "updated privileged hash mismatch".into(),
                        ));
                    }
                    let mut out = Vec::with_capacity(p.hashed_password.len());
                    for h in p.hashed_password {
                        if !validate_argon2id_phc(&h) {
                            return Err(HomedError::WeakPasswordHash(
                                "updated verifier violates Argon2id v19 parameter bounds".into(),
                            ));
                        }
                        out.push(Zeroizing::new(h));
                    }
                    out
                }
                None => {
                    if !ct_eq_bytes(
                        existing.record.privileged_hash_sha384.as_bytes(),
                        signed.record.privileged_hash_sha384.as_bytes(),
                    ) {
                        return Err(HomedError::PrivilegedMismatch(
                            "privileged_hash_sha384 changed without privileged payload".into(),
                        ));
                    }
                    existing.hashed_passwords.clone()
                }
            };
            let mount_path = existing.mount_path.clone();
            let name = signed.record.user_name.clone();
            self.by_name.insert(
                name,
                ActiveHomedUser {
                    record: signed.record,
                    signature: signed.signature,
                    hashed_passwords: next_hashes,
                    mount_path,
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
            let mut out: Vec<&ActiveHomedUser> = self.by_name.values().collect();
            out.sort_by_key(|u| (u.record.uid, u.record.user_name.as_str()));
            out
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
            let Some(user) = self.by_name.get(user_name) else {
                return Err(HomedError::NotFound(user_name.to_string()));
            };
            if user.hashed_passwords.is_empty() || password.is_empty() {
                return Ok(false);
            }
            let pw = Zeroizing::new(password.to_vec());
            let mut matched = 0u8;
            for hash in &user.hashed_passwords {
                if verify_argon2id_phc(&pw, hash) {
                    matched |= 1;
                }
            }
            Ok(matched == 1)
        }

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

        pub fn render_userdb_group(&self) -> String {
            let mut users = self.list();
            users.sort_by_key(|u| (u.record.gid, u.record.user_name.as_str()));
            let mut out = String::new();
            for user in users {
                let r = &user.record;
                out.push_str(&format!("{}:x:{}:{}\n", r.user_name, r.gid, r.user_name));
            }
            out
        }
    }
}

pub(crate) use homed_seam::*;

use abi::homed::SignedHomedRecord;

pub(crate) fn summary_from_signed(
    record: &HomedRecord,
    signature: &HomedSignature,
    state: HomedUserState,
) -> HomedUserSummary {
    HomedUserSummary {
        user_name: record.user_name.clone(),
        uid: record.uid,
        gid: record.gid,
        real_name: record.real_name.clone(),
        home_directory: record.home_directory.clone(),
        shell: record.shell.clone(),
        member_of: record.member_of.clone(),
        storage_kind: record.storage.kind_str().to_string(),
        state,
        revision: record.revision,
        signer_key_id: signature.signer_key_id.clone(),
    }
}

type DmCowFs = CowFs<BlockStore<DmCryptBlockBacking>, BlockStore<DmCryptBlockBacking>>;

pub(crate) enum ActiveHomedFs {
    Luks2 {
        fs: Rc<DmCowFs>,
        backing: Rc<DmCryptBlockBacking>,
        _dm_guard: DmMountGuard,
    },
    Cloud {
        fs: Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    },
    #[allow(dead_code)]
    Mem {
        fs: Rc<vfs::memfs::MemFs>,
    },
}

impl ActiveHomedFs {
    pub(crate) async fn commit(&self) -> vfs::Result<()> {
        match self {
            Self::Luks2 { fs, backing, .. } => {
                let _ = fs.commit_tx_group().await?;
                backing.0.sync_all().await
            }
            Self::Cloud { fs } => {
                let _ = fs.commit_tx_group().await?;
                Ok(())
            }
            Self::Mem { .. } => Ok(()),
        }
    }

    pub(crate) async fn close_clean(&self) -> vfs::Result<()> {
        match self {
            Self::Luks2 { fs, backing, .. } => {
                fs.close_clean().await?;
                backing.0.sync_all().await
            }
            Self::Cloud { fs } => fs.close_clean().await,
            Self::Mem { .. } => Ok(()),
        }
    }
}

/// Commit every currently active `homed` mount without borrowing `HomedManagerState` across `.await`.
pub(crate) async fn commit_all_active_homed(
    state: &Rc<RefCell<HomedManagerState>>,
) -> vfs::Result<()> {
    enum CommitTarget {
        Luks2(Rc<DmCowFs>, Rc<DmCryptBlockBacking>),
        Cloud(Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>),
    }
    let targets: Vec<CommitTarget> = state
        .borrow()
        .active_mounts
        .values()
        .filter_map(|m| match &m.fs {
            ActiveHomedFs::Luks2 { fs, backing, .. } => {
                Some(CommitTarget::Luks2(Rc::clone(fs), Rc::clone(backing)))
            }
            ActiveHomedFs::Cloud { fs } => Some(CommitTarget::Cloud(Rc::clone(fs))),
            ActiveHomedFs::Mem { .. } => None,
        })
        .collect();
    for t in targets {
        match t {
            CommitTarget::Luks2(fs, backing) => {
                let _ = fs.commit_tx_group().await?;
                backing.0.sync_all().await?;
            }
            CommitTarget::Cloud(fs) => {
                let _ = fs.commit_tx_group().await?;
            }
        }
    }
    Ok(())
}

pub(crate) struct ActiveHomedMount {
    pub(crate) mount_point: String,
    pub(crate) mount_id: MountId,
    pub(crate) mapper_name: Option<String>,
    pub(crate) fs: ActiveHomedFs,
}

/// Kernel runtime state for `systemd-homed` active users, mounted homes, and trusted signers.
pub struct HomedManagerState {
    pub(crate) signers: TrustedHomedSignerStore,
    pub(crate) registry: HomedRegistry,
    pub(crate) active_mounts: BTreeMap<String, ActiveHomedMount>,
    /// Secret-free public signed records for known `cowfs_cloud` `home:<user>` accounts.
    pub(crate) cloud_public_records: BTreeMap<String, SignedHomedRecord>,
    /// Serializes mutating `/dev/homed-ctl` operations.
    pub(crate) op_lock: Rc<Mutex<()>>,
}

impl Default for HomedManagerState {
    fn default() -> Self {
        Self::new()
    }
}

impl HomedManagerState {
    pub fn new() -> Self {
        Self {
            signers: TrustedHomedSignerStore::new(),
            registry: HomedRegistry::new(),
            active_mounts: BTreeMap::new(),
            cloud_public_records: BTreeMap::new(),
            op_lock: Rc::new(Mutex::new(())),
        }
    }

    pub fn registry(&self) -> &HomedRegistry {
        &self.registry
    }

    pub fn signers(&self) -> &TrustedHomedSignerStore {
        &self.signers
    }

    pub fn signers_mut(&mut self) -> &mut TrustedHomedSignerStore {
        &mut self.signers
    }

    /// Reload trusted signers strictly from kernel-pinned `Trust`, baked RO `/etc/os/homed-keys`,
    /// and Stage 1 ESP-pinned `/boot/homed-keys/*.json` (verified against `LockedBootPolicy`
    /// SHA-384 digests). **NEVER** reads from writable `/var` or `/home`.
    pub fn load_pinned_signers(
        &mut self,
        trust: Option<&image::Trust>,
        etc_signer_jsons: &[Vec<u8>],
        esp_pinned_jsons: &[(abi::boot::ExtraSidecarEntry, Vec<u8>)],
    ) -> Result<usize, HomedError> {
        let mut fresh = TrustedHomedSignerStore::new();
        let mut count = 0usize;
        if let Some(t) = trust {
            count += fresh.load_from_trust(t)?;
        }
        for raw in etc_signer_jsons {
            match fresh.add_signer_json(raw) {
                Ok(_) => count += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(e),
            }
        }
        for (pin, raw) in esp_pinned_jsons {
            let actual = image::digest(raw);
            if actual != pin.sha384 {
                return Err(HomedError::InvalidSigner(format!(
                    "ESP homed signer '{}' SHA-384 mismatch (expected {}, got {actual})",
                    pin.path, pin.sha384
                )));
            }
            match fresh.add_signer_json(raw) {
                Ok(_) => count += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(e),
            }
        }
        self.signers = fresh;
        Ok(count)
    }
}

/// Read baked read-only `/etc/os/homed-keys/*.json` directly from an underlying immutable `Filesystem`
/// handle (e.g. before mounting any overlay, never following symlinks, bounded `<= 64 KiB` each).
pub async fn read_base_etc_homed_signers<F: Filesystem + ?Sized>(
    etc_fs: &F,
    etc_handle: &vfs::Handle,
) -> vfs::Result<Vec<Vec<u8>>> {
    let cred = Cred::root();
    let os_dir = match etc_fs.lookup(&cred, etc_handle, "os").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let keys_dir = match etc_fs.lookup(&cred, &os_dir, "homed-keys").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for de in etc_fs.read_dir(&cred, &keys_dir).await? {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if de.name.starts_with('.') || !de.name.ends_with(".json") {
            continue;
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
        return Err(Errno::EFBIG);
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let entry = etc_fs.lookup(&cred, &keys_dir, &name).await?;
        if entry.metadata.file_type == abi::fs::FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if entry.metadata.file_type != abi::fs::FileType::File {
            return Err(Errno::EINVAL);
        }
        if entry.metadata.size > MAX_SIGNER_JSON_BYTES as u64 {
            return Err(Errno::EFBIG);
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        let open = etc_fs.open(&cred, &entry.handle, &opts).await?;
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 8192];
        let mut off = 0u64;
        loop {
            let n = match etc_fs.read_at(&open, &mut chunk, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = etc_fs.release(&open).await;
                    return Err(e);
                }
            };
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_SIGNER_JSON_BYTES {
                let _ = etc_fs.release(&open).await;
                return Err(Errno::EFBIG);
            }
            buf.extend_from_slice(&chunk[..n]);
            off += n as u64;
        }
        let _ = etc_fs.release(&open).await;
        out.push(buf);
    }
    Ok(out)
}

/// Canonical secret-free LUKS2 JSON token carrying an `os.homed.record`.
pub(crate) fn encode_homed_luks_token(signed: &SignedHomedRecord) -> Result<Value, Error> {
    let public = signed.without_privileged();
    public
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    Ok(json!({
        "type": HOMED_RECORD_FORMAT,
        "keyslots": ["0"],
        "record": public.record,
        "signature": public.signature,
    }))
}

/// Strictly decode the single secret-free `os.homed.record` token from a LUKS2 token map.
pub(crate) fn decode_homed_luks_token(
    tokens: &BTreeMap<String, Value>,
) -> Result<SignedHomedRecord, HomedError> {
    let mut found: Option<&Value> = None;
    for val in tokens.values() {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) == Some(HOMED_RECORD_FORMAT) {
            if found.is_some() {
                return Err(HomedError::InvalidRecord(
                    "ambiguous duplicate os.homed.record LUKS2 tokens".into(),
                ));
            }
            found = Some(val);
        }
    }
    let Some(tok_val) = found else {
        return Err(HomedError::NotFound(
            "LUKS2 container missing os.homed.record token".into(),
        ));
    };
    let obj = tok_val
        .as_object()
        .ok_or_else(|| HomedError::InvalidRecord("LUKS2 token is not an object".into()))?;
    if obj.contains_key("privileged") {
        return Err(HomedError::TokenContainsPrivileged);
    }
    let signed: SignedHomedRecord = if let Some(inner) = obj.get("signed_record") {
        if inner
            .as_object()
            .is_some_and(|m| m.contains_key("privileged"))
        {
            return Err(HomedError::TokenContainsPrivileged);
        }
        serde_json::from_value(inner.clone())
            .map_err(|e| HomedError::InvalidRecord(e.to_string()))?
    } else {
        let record: HomedRecord = serde_json::from_value(
            obj.get("record")
                .cloned()
                .ok_or_else(|| HomedError::InvalidRecord("LUKS2 token missing 'record'".into()))?,
        )
        .map_err(|e| HomedError::InvalidRecord(e.to_string()))?;
        let signature: HomedSignature = serde_json::from_value(
            obj.get("signature").cloned().ok_or_else(|| {
                HomedError::InvalidRecord("LUKS2 token missing 'signature'".into())
            })?,
        )
        .map_err(|e| HomedError::InvalidRecord(e.to_string()))?;
        SignedHomedRecord {
            record,
            signature,
            privileged: None,
        }
    };
    if signed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    signed.validate().map_err(HomedError::InvalidRecord)?;
    Ok(signed)
}

fn map_luks_err(err: os_luks2::Luks2Error) -> Error {
    let errno = match &err {
        os_luks2::Luks2Error::WrongPassphrase => Errno::EACCES,
        os_luks2::Luks2Error::NoSpace(_) => Errno::ENOSPC,
        os_luks2::Luks2Error::TokenNotFound(_) => Errno::ENOENT,
        os_luks2::Luks2Error::Unsupported(_) => Errno::EOPNOTSUPP,
        os_luks2::Luks2Error::KdfLimitExceeded(_) => Errno::EFBIG,
        os_luks2::Luks2Error::Io(_) => Errno::EIO,
        _ => Errno::EINVAL,
    };
    Error::because(errno, err.to_string())
}

fn mapper_name_for_user(user_name: &str) -> String {
    format!("home-{user_name}")
}

fn canonical_home_image_path(user_name: &str) -> String {
    format!("/home/{user_name}.home")
}

fn validate_clean_abs_path(raw: &str) -> Result<String, Error> {
    if raw.is_empty()
        || raw.len() > abi::PATH_MAX
        || !raw.starts_with('/')
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
    {
        return Err(Error::because(Errno::EINVAL, "invalid absolute path"));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.len() > abi::NAME_MAX {
            return Err(Error::because(Errno::EINVAL, "path traversal forbidden"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(Error::because(Errno::EINVAL, "path must not be '/'"));
    }
    Ok(format!("/{}", parts.join("/")))
}

async fn reject_symlink_chain(vfs: &Vfs, abs_path: &str, check_leaf: bool) -> vfs::Result<()> {
    let parts: Vec<&str> = abs_path.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = String::new();
    for (idx, seg) in parts.iter().enumerate() {
        let is_leaf = idx + 1 == parts.len();
        if is_leaf && !check_leaf {
            break;
        }
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == abi::S_IFLNK => return Err(Errno::ELOOP),
            Ok(_) => {}
            Err(Errno::ENOENT) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn ensure_dir_no_symlink(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    reject_symlink_chain(vfs, path, true).await?;
    let mut cur = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == S_IFDIR => {}
            Ok(st) if st.kind() == abi::S_IFLNK => return Err(Errno::ELOOP),
            Ok(_) => return Err(Errno::ENOTDIR),
            Err(Errno::ENOENT) => {
                match vfs.mkdirat(INIT, StartAnchor::Root, &cur, mode).await {
                    Ok(_) => {}
                    Err(Errno::EEXIST) => {
                        let st = vfs.statat(INIT, StartAnchor::Root, &cur, false).await?;
                        if st.kind() != S_IFDIR {
                            return Err(Errno::ENOTDIR);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn write_file_atomic_root(
    vfs: &Vfs,
    path: &str,
    data: &[u8],
    mode: u16,
    noreplace: bool,
) -> vfs::Result<()> {
    let clean = validate_clean_abs_path(path).map_err(|e| e.errno)?;
    reject_symlink_chain(vfs, &clean, true).await?;
    let (parent, name) = match clean.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some((p, n)) => (p, n),
        None => return Err(Errno::EINVAL),
    };
    let tmp_name = format!(".{name}.{}.tmp", crate::random_hex(8)?);
    let tmp_path = if parent == "/" {
        format!("/{tmp_name}")
    } else {
        format!("{parent}/{tmp_name}")
    };
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            mode,
        )
        .await?;
    let write_res = async {
        let mut off = 0u64;
        while (off as usize) < data.len() {
            let end = ((off as usize) + STREAM_CHUNK_BYTES).min(data.len());
            let n = vfs.pwrite(INIT, fd, &data[off as usize..end], off).await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            off += n as u64;
        }
        let _ = vfs
            .fsetattr(
                INIT,
                fd,
                &SetAttr {
                    mode: Some(mode),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await;
        Ok(())
    }
    .await;
    let close_res = vfs.close(INIT, fd).await;
    if let Err(e) = write_res.and(close_res) {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }
    let flags = if noreplace {
        RenameFlags::NOREPLACE
    } else {
        RenameFlags::empty()
    };
    if let Err(e) = vfs
        .renameat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            &clean,
            flags,
        )
        .await
    {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }
    Ok(())
}

async fn read_file_capped_nofollow(
    vfs: &Vfs,
    path: &str,
    max_bytes: usize,
) -> vfs::Result<(Vec<u8>, abi::Stat)> {
    reject_symlink_chain(vfs, path, true).await?;
    let fd = vfs
        .openat(INIT, StartAnchor::Root, path, abi::O_RDONLY | abi::O_NOFOLLOW, 0)
        .await?;
    let res = async {
        let st = vfs.fstat(INIT, fd).await?;
        if st.kind() != S_IFREG {
            return Err(Errno::EINVAL);
        }
        if st.size > max_bytes as u64 {
            return Err(Errno::EFBIG);
        }
        let mut out = Vec::with_capacity((st.size as usize).min(65_536));
        let mut buf = vec![0u8; 16_384];
        let mut off = 0u64;
        loop {
            let n = vfs.pread(INIT, fd, &mut buf, off).await?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(Errno::EFBIG);
            }
            out.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        Ok((out, st))
    }
    .await;
    let _ = vfs.close(INIT, fd).await;
    res
}

async fn read_file_ref_exact(file: &FileRef, offset: u64, len: usize) -> vfs::Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = file
            .read_at(&mut out[done..], offset + done as u64)
            .await?;
        if n == 0 {
            return Err(Errno::EIO);
        }
        done += n;
    }
    Ok(out)
}

async fn write_file_ref_exact(file: &FileRef, offset: u64, data: &[u8]) -> vfs::Result<()> {
    let mut done = 0usize;
    while done < data.len() {
        let end = (done + STREAM_CHUNK_BYTES).min(data.len());
        let w = file
            .write_at(&data[done..end], offset + done as u64)
            .await?;
        if w == 0 {
            return Err(Errno::EIO);
        }
        done += w;
    }
    Ok(())
}

async fn read_luks2_metadata_prefix(file: &FileRef) -> Result<(Vec<u8>, u64), Error> {
    let meta = file.metadata().await.map_err(Error::from)?;
    if meta.file_type != abi::fs::FileType::File {
        return Err(Error::because(Errno::EINVAL, "not a regular file"));
    }
    if meta.size < LUKS2_BIN_HDR_LEN as u64 {
        return Err(Error::because(Errno::EINVAL, "file too small for LUKS2 header"));
    }
    let hdr0 = read_file_ref_exact(file, 0, LUKS2_BIN_HDR_LEN)
        .await
        .map_err(Error::from)?;
    let hdr_size = if hdr0[..6] == os_luks2::header::LUKS2_MAGIC_PRIMARY {
        let sz = u64::from_be_bytes(hdr0[8..16].try_into().map_err(|_| Errno::EINVAL)?);
        if !os_luks2::header::VALID_HDR_SIZES.contains(&sz) {
            return Err(Error::because(Errno::EINVAL, "invalid LUKS2 hdr_size"));
        }
        sz
    } else {
        HOMED_LUKS2_HDR_SIZE
    };
    let dual_len = hdr_size
        .checked_mul(2)
        .ok_or_else(|| Error::from(Errno::EINVAL))?;
    if dual_len > meta.size || dual_len as usize > MAX_LUKS2_META_PREFIX_BYTES {
        return Err(Error::because(Errno::EFBIG, "LUKS2 header area exceeds bounds"));
    }
    let dual_bytes = read_file_ref_exact(file, 0, dual_len as usize)
        .await
        .map_err(Error::from)?;
    Ok((dual_bytes, meta.size))
}

async fn read_luks2_tokens_from_file(
    file: &FileRef,
) -> Result<BTreeMap<String, Value>, Error> {
    let (dual_bytes, _) = read_luks2_metadata_prefix(file).await?;
    let mut cursor = Cursor::new(dual_bytes);
    os_luks2::read_tokens(&mut cursor).map_err(map_luks_err)
}

async fn read_luks2_data_offset(file: &FileRef) -> Result<u64, Error> {
    let (dual_bytes, _) = read_luks2_metadata_prefix(file).await?;
    let mut cursor = Cursor::new(dual_bytes);
    let info = os_luks2::inspect_from_reader(&mut cursor).map_err(map_luks_err)?;
    Ok(info.data_offset)
}

async fn write_luks2_token_to_file(
    file: &FileRef,
    token_id: &str,
    token_value: Value,
) -> Result<(), Error> {
    let (dual_bytes, _) = read_luks2_metadata_prefix(file).await?;
    let mut cursor = Cursor::new(dual_bytes);
    os_luks2::write_token(&mut cursor, token_id, token_value).map_err(map_luks_err)?;
    let updated = cursor.into_inner();
    write_file_ref_exact(file, 0, &updated)
        .await
        .map_err(Error::from)?;
    Ok(())
}

async fn change_luks2_passphrase_on_file(
    file: &FileRef,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf: &KdfParams,
) -> Result<(), Error> {
    let data_offset = read_luks2_data_offset(file).await?;
    if data_offset as usize > MAX_LUKS2_META_PREFIX_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            "LUKS2 keyslot area exceeds metadata prefix cap",
        ));
    }
    let prefix = Zeroizing::new(
        read_file_ref_exact(file, 0, data_offset as usize)
            .await
            .map_err(Error::from)?,
    );
    let mut cursor = Cursor::new(prefix.to_vec());
    let res = os_luks2::change_passphrase_with_limits(
        &mut cursor,
        old_passphrase,
        new_passphrase,
        kdf,
        &KdfLimits::default(),
    );
    let updated = Zeroizing::new(cursor.into_inner());
    res.map_err(map_luks_err)?;
    write_file_ref_exact(file, 0, &updated)
        .await
        .map_err(Error::from)?;
    Ok(())
}

async fn read_static_etc_tables(vfs: &Vfs) -> Result<(Vec<PasswdEntry>, Vec<GroupEntry>), Error> {
    let (pw_bytes, _) =
        read_file_capped_nofollow(vfs, "/etc/passwd", crate::local_accounts::MAX_ACCOUNT_FILE_BYTES)
            .await
            .map_err(Error::from)?;
    let (gr_bytes, _) =
        read_file_capped_nofollow(vfs, "/etc/group", crate::local_accounts::MAX_ACCOUNT_FILE_BYTES)
            .await
            .map_err(Error::from)?;
    let pw_text = std::str::from_utf8(&pw_bytes).map_err(|_| Error::from(Errno::EINVAL))?;
    let gr_text = std::str::from_utf8(&gr_bytes).map_err(|_| Error::from(Errno::EINVAL))?;
    let passwd = parse_passwd(pw_text)?;
    let group = parse_group(gr_text)?;
    Ok((passwd, group))
}

/// Atomically project active verified `HomedRegistry` public entries (zero password hashes!) onto
/// `/run/systemd/userdb/{passwd,group}` (`0755` dir, `0644` files, `root:root`).
pub async fn sync_userdb_projection(vfs: &Vfs, registry: &HomedRegistry) -> Result<(), Error> {
    ensure_dir_no_symlink(vfs, HOMED_USERDB_DIR, 0o755)
        .await
        .map_err(Error::from)?;
    let pw_text = registry.render_userdb_passwd();
    let gr_text = registry.render_userdb_group();
    write_file_atomic_root(vfs, HOMED_USERDB_PASSWD, pw_text.as_bytes(), 0o644, false)
        .await
        .map_err(Error::from)?;
    write_file_atomic_root(vfs, HOMED_USERDB_GROUP, gr_text.as_bytes(), 0o644, false)
        .await
        .map_err(Error::from)?;
    Ok(())
}

/// Verify `/home` is a real directory (not symlink) and prepare `/home/<user>` as an unmounted
/// real directory (`lstat` / `O_NOFOLLOW`, same `st_dev` as `/home`).
async fn prepare_home_mountpoint(vfs: &Vfs, user_name: &str) -> Result<String, Error> {
    reject_symlink_chain(vfs, "/home", true)
        .await
        .map_err(Error::from)?;
    let home_st = vfs
        .statat(INIT, StartAnchor::Root, "/home", false)
        .await
        .map_err(Error::from)?;
    if home_st.kind() != S_IFDIR {
        return Err(Error::because(Errno::ENOTDIR, "/home is not a directory"));
    }
    let mount_point = format!("/home/{user_name}");
    match vfs.statat(INIT, StartAnchor::Root, &mount_point, false).await {
        Ok(st) => {
            if st.kind() == abi::S_IFLNK {
                return Err(Error::because(
                    Errno::ELOOP,
                    format!("{mount_point} must not be a symlink"),
                ));
            }
            if st.kind() != S_IFDIR {
                return Err(Error::because(
                    Errno::ENOTDIR,
                    format!("{mount_point} is not a directory"),
                ));
            }
            if st.dev != home_st.dev {
                return Err(Error::because(
                    Errno::EBUSY,
                    format!("{mount_point} is already mounted"),
                ));
            }
        }
        Err(Errno::ENOENT) => {
            vfs.mkdirat(INIT, StartAnchor::Root, &mount_point, 0o700)
                .await
                .map_err(Error::from)?;
            let st = vfs
                .statat(INIT, StartAnchor::Root, &mount_point, false)
                .await
                .map_err(Error::from)?;
            if st.kind() != S_IFDIR || st.dev != home_st.dev {
                return Err(Error::because(Errno::ELOOP, "mountpoint race detected"));
            }
        }
        Err(e) => return Err(Error::from(e)),
    }
    Ok(mount_point)
}

async fn write_identity_in_fs<F: Filesystem + ?Sized>(
    fs: &F,
    signed: &SignedHomedRecord,
) -> Result<(), Error> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let root = fs.root();
    let bytes = serde_json::to_vec_pretty(signed)
        .map_err(|e| Error::because(Errno::EIO, e.to_string()))?;
    let tmp = format!(".identity.{}.tmp", crate::random_hex(8).map_err(Error::from)?);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).create_new(true);
    let (entry, open) = fs
        .create(&cred, &root, &tmp, 0o600, &opts)
        .await
        .map_err(Error::from)?;
    let write_res = async {
        let mut off = 0u64;
        while (off as usize) < bytes.len() {
            let w = fs
                .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
                .await?;
            if w.len == 0 {
                return Err(Errno::EIO);
            }
            off += w.len as u64;
        }
        let _ = fs
            .setattr(
                &cred,
                &entry.handle,
                &SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await;
        Ok(())
    }
    .await;
    let rel = fs.release(&open).await;
    if let Err(e) = write_res.and(rel) {
        let _ = fs.unlink(&cred, &root, &tmp).await;
        return Err(Error::from(e));
    }
    if let Err(e) = fs
        .rename(&cred, &root, &tmp, &root, ".identity", RenameFlags::empty())
        .await
    {
        let _ = fs.unlink(&cred, &root, &tmp).await;
        return Err(Error::from(e));
    }
    Ok(())
}

async fn open_file_ref_root(vfs: &Vfs, path: &str, flags: u32) -> vfs::Result<FileRef> {
    let fd = vfs
        .openat(INIT, StartAnchor::Root, path, flags | abi::O_NOFOLLOW, 0)
        .await?;
    let file = vfs.process_fds(INIT)?.borrow().get(fd);
    let _ = vfs.close(INIT, fd).await;
    file
}

fn format_options_for_homed(
    luks_uuid: &str,
    image_size_bytes: u64,
    token_value: Value,
) -> FormatOptions {
    let mut tokens = BTreeMap::new();
    tokens.insert(HOMED_LUKS_TOKEN_ID.to_string(), token_value);
    FormatOptions {
        label: "os-homed".to_string(),
        subsystem: "systemd-homed".to_string(),
        uuid: Some(luks_uuid.to_string()),
        cipher: HOMED_LUKS_CIPHER.to_string(),
        key_bits: HOMED_LUKS_VOLUME_KEY_SIZE * 8,
        sector_size: 4096,
        hdr_size: Some(HOMED_LUKS2_HDR_SIZE),
        device_size: Some(image_size_bytes),
        initial_tokens: tokens,
        ..FormatOptions::default()
    }
}

async fn create_luks2_home_image(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    signed: &SignedHomedRecord,
    passphrase: &[u8],
    luks_uuid: &str,
    image_size_bytes: u64,
) -> Result<(), Error> {
    if !(MIN_HOMED_IMAGE_BYTES..=MAX_HOMED_IMAGE_BYTES).contains(&image_size_bytes)
        || !image_size_bytes.is_multiple_of(4096)
    {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "image_size_bytes must be a 4096-aligned value in {MIN_HOMED_IMAGE_BYTES}..={MAX_HOMED_IMAGE_BYTES}"
            ),
        ));
    }
    reject_symlink_chain(vfs, "/home", true)
        .await
        .map_err(Error::from)?;
    let dest_path = canonical_home_image_path(&signed.record.user_name);
    if vfs.statat(INIT, StartAnchor::Root, &dest_path, false).await.is_ok() {
        return Err(Error::because(
            Errno::EEXIST,
            format!("{dest_path} already exists"),
        ));
    }

    let token_val = encode_homed_luks_token(signed)?;
    let fmt_opts = format_options_for_homed(luks_uuid, image_size_bytes, token_val);
    let (_, data_offset) = fmt_opts.validate().map_err(map_luks_err)?;
    if data_offset >= image_size_bytes
        || image_size_bytes - data_offset < cowfs::block_store::BLOCK_STORE_MIN_BYTES
    {
        return Err(Error::because(
            Errno::EINVAL,
            "image_size_bytes too small for LUKS2 metadata + cowfs block store",
        ));
    }

    let mut hdr_buf = Zeroizing::new(vec![0u8; data_offset as usize]);
    let unlocked = {
        let mut cursor = Cursor::new(hdr_buf.as_mut_slice());
        os_luks2::format_to_writer(&mut cursor, passphrase, &fmt_opts).map_err(map_luks_err)?
    };

    let tmp_path = format!(
        "/home/.{}.{}.home.tmp",
        signed.record.user_name,
        crate::random_hex(8).map_err(Error::from)?
    );
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            abi::O_RDWR | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            0o600,
        )
        .await
        .map_err(Error::from)?;
    let backing_file = match vfs.process_fds(INIT).and_then(|t| t.borrow().get(fd)) {
        Ok(f) => f,
        Err(e) => {
            let _ = vfs.close(INIT, fd).await;
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
            return Err(Error::from(e));
        }
    };
    let _ = vfs.close(INIT, fd).await;

    let tmp_mapper = format!(
        "homed-fmt-{}",
        crate::random_hex(6).map_err(Error::from)?
    );
    let init_res: Result<(), Error> = async {
        let _ = backing_file
            .setattr(&SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                size: Some(image_size_bytes),
                ..SetAttr::default()
            })
            .await
            .map_err(Error::from)?;
        write_file_ref_exact(&backing_file, 0, &hdr_buf)
            .await
            .map_err(Error::from)?;
        drop(hdr_buf);

        dm_reg
            .create_mapping_from_unlocked(
                &Cred::root(),
                backing_file.clone(),
                tmp_mapper.clone(),
                tmp_path.clone(),
                unlocked,
                false,
            )
            .await
            .map_err(Error::from)?;

        let format_inner: Result<(), Error> = async {
            let (dm_dev, _dm_guard) = dm_reg
                .acquire_mount(&tmp_mapper, true)
                .map_err(Error::from)?;
            let block_backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let vol_id = VolumeId(format!("home:{}", signed.record.user_name));
            let store = Rc::new(
                format_block_store(Rc::clone(&block_backing), vol_id.clone())
                    .await
                    .map_err(Error::from)?,
            );
            let now = crate::cowfs_bridge::now_timespec();
            CowFs::format_volume_with_role(
                &*store,
                &*store,
                vol_id.clone(),
                signed.record.uid,
                signed.record.gid,
                0o700,
                now,
                None,
                Some(abi::volume::VolumeRole::Home.as_str()),
            )
            .await
            .map_err(Error::from)?;
            let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
                .with_arena(ArenaConfig::fixed_32mib());
            let fs = CowFs::open(
                Rc::clone(&store),
                store,
                vol_id,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg,
            )
            .await
            .map_err(Error::from)?;
            write_identity_in_fs(&fs, signed).await?;
            fs.close_clean().await.map_err(Error::from)?;
            block_backing.0.sync_all().await.map_err(Error::from)?;
            Ok(())
        }
        .await;

        let _ = dm_reg.remove_mapping(&Cred::root(), &tmp_mapper).await;
        format_inner
    }
    .await;

    let _ = backing_file.close().await;
    if let Err(e) = init_res {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }

    if let Err(e) = vfs
        .renameat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            &dest_path,
            RenameFlags::NOREPLACE,
        )
        .await
    {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(Error::from(e));
    }
    Ok(())
}

/// Public wrapper for local LUKS2 `homed` user creation (used by integration tests and
/// mirroring `HOMED_IOC_CREATE` verbatim).
pub async fn create_homed_user_local(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    signed_record: &SignedHomedRecord,
    passphrase: &[u8],
    image_size_bytes: Option<u64>,
    activate: bool,
) -> Result<HomedUserSummary, Error> {
    let signers = state.borrow().signers.clone();
    verify_signed_homed_record(signed_record, &signers, true)?;
    let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
    state.borrow().registry.check_no_collisions(
        &signed_record.record,
        &static_passwd,
        &static_group,
    )?;
    let HomedStorage::Luks2 { luks_uuid, .. } = &signed_record.record.storage else {
        return Err(Error::because(
            Errno::EINVAL,
            "create_homed_user_local requires Luks2 storage",
        ));
    };
    if passphrase.is_empty() {
        return Err(Error::because(Errno::EINVAL, "passphrase must not be empty"));
    }
    let hashes = signed_record
        .privileged
        .as_ref()
        .map(|p| p.hashed_password.as_slice())
        .unwrap_or(&[]);
    if !hashes.iter().any(|h| verify_argon2id_phc(passphrase, h)) {
        return Err(Error::because(
            Errno::EINVAL,
            "passphrase does not match signed record privileged Argon2id verifier",
        ));
    }
    let size = image_size_bytes.unwrap_or(DEFAULT_HOMED_IMAGE_BYTES);
    create_luks2_home_image(vfs, dm_reg, signed_record, passphrase, luks_uuid, size).await?;
    if activate {
        let resp = activate_homed_user_core(
            vfs,
            dm_reg,
            state,
            None,
            &signed_record.record.user_name,
            Some(passphrase),
        )
        .await?;
        Ok(resp.user)
    } else {
        Ok(summary_from_signed(
            &signed_record.record,
            &signed_record.signature,
            HomedUserState::Inactive,
        ))
    }
}

/// Public wrapper for local LUKS2 `homed` user activation (used by integration tests).
pub async fn activate_homed_user_local(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    user_name: &str,
    passphrase_opt: Option<&[u8]>,
) -> Result<HomedActivateResp, Error> {
    activate_homed_user_core(vfs, dm_reg, state, None, user_name, passphrase_opt).await
}

/// Core atomic activation helper shared by `HOMED_IOC_ACTIVATE`, `CREATE { activate: true }`, and
/// `IMPORT { activate: true }`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn activate_homed_user_core(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    cloud_store: Option<Rc<crate::cowfs_bridge::JsCowfsStore>>,
    user_name: &str,
    passphrase_opt: Option<&[u8]>,
) -> Result<HomedActivateResp, Error> {
    if !valid_homed_username(user_name) {
        return Err(Error::because(Errno::EINVAL, "invalid or reserved username"));
    }
    if state.borrow().registry.get_by_name(user_name).is_some() {
        return Err(Error::because(
            Errno::EEXIST,
            format!("homed user '{user_name}' is already active"),
        ));
    }

    let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
    let signers = state.borrow().signers.clone();

    // Check if this is a local LUKS2 `<user>.home` image or a known `cowfs_cloud` `home:<user>`.
    let image_path = canonical_home_image_path(user_name);
    reject_symlink_chain(vfs, &image_path, true)
        .await
        .map_err(Error::from)?;
    let has_local_image = vfs
        .statat(INIT, StartAnchor::Root, &image_path, false)
        .await
        .is_ok_and(|st| st.kind() == S_IFREG);

    let cloud_token = if !has_local_image {
        state
            .borrow()
            .cloud_public_records
            .get(user_name)
            .cloned()
    } else {
        None
    };

    if has_local_image {
        let Some(raw_pw) = passphrase_opt else {
            return Err(Error::because(
                Errno::EACCES,
                "passphrase required to activate LUKS2 homed user",
            ));
        };
        let passphrase = Zeroizing::new(raw_pw.to_vec());
        let backing_file = open_file_ref_root(vfs, &image_path, abi::O_RDWR)
            .await
            .map_err(Error::from)?;
        let file_meta = match backing_file.metadata().await {
            Ok(m) => m,
            Err(e) => {
                let _ = backing_file.close().await;
                return Err(Error::from(e));
            }
        };
        if file_meta.file_type != abi::fs::FileType::File {
            let _ = backing_file.close().await;
            return Err(Error::because(Errno::EINVAL, "home image must be regular file"));
        }

        // Step 1 & 2: Read LUKS2 token and verify ML-DSA-87 signature BEFORE unlocking!
        let tokens = match read_luks2_tokens_from_file(&backing_file).await {
            Ok(t) => t,
            Err(e) => {
                let _ = backing_file.close().await;
                return Err(e);
            }
        };
        let token = match decode_homed_luks_token(&tokens) {
            Ok(t) => t,
            Err(e) => {
                let _ = backing_file.close().await;
                return Err(e.into());
            }
        };
        if token.record.user_name != user_name {
            let _ = backing_file.close().await;
            return Err(HomedError::IdentityMismatch(format!(
                "token user_name '{}' does not match '{user_name}'",
                token.record.user_name
            ))
            .into());
        }
        if let Err(e) = verify_signed_homed_record(&token, &signers, false) {
            let _ = backing_file.close().await;
            return Err(e.into());
        }

        // Step 3: Check range, reserved names, and collisions against static + active registry.
        let collision_res = state
            .borrow()
            .registry
            .check_no_collisions(&token.record, &static_passwd, &static_group);
        if let Err(e) = collision_res {
            let _ = backing_file.close().await;
            return Err(e.into());
        }

        let expected_uuid = match &token.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
            HomedStorage::CowfsCloud { .. } => {
                let _ = backing_file.close().await;
                return Err(HomedError::IdentityMismatch(
                    "LUKS2 home image token declares cowfs_cloud storage".into(),
                )
                .into());
            }
        };

        // Step 4: Authenticate and unlock LUKS2 container into `/dev/mapper/home-<user>`.
        let unlocked =
            match crate::linux_boot::stream_open_luks2(&backing_file, file_meta.size, &passphrase)
                .await
            {
                Ok(u) => u,
                Err(e) => {
                    let _ = backing_file.close().await;
                    return Err(Error::because(e, "LUKS2 unlock failed"));
                }
            };
        if unlocked.info.uuid != expected_uuid {
            let _ = backing_file.close().await;
            return Err(HomedError::IdentityMismatch(format!(
                "LUKS2 UUID '{}' does not match signed token '{}'",
                unlocked.info.uuid, expected_uuid
            ))
            .into());
        }

        let mapper_name = mapper_name_for_user(user_name);
        if let Err(e) = dm_reg
            .create_mapping_from_unlocked(
                &Cred::root(),
                backing_file.clone(),
                mapper_name.clone(),
                image_path.clone(),
                unlocked,
                false,
            )
            .await
        {
            let _ = backing_file.close().await;
            return Err(Error::from(e));
        }

        let mut mounted_id: Option<MountId> = None;
        let mut mounted_point: Option<String> = None;
        let mut opened_fs: Option<Rc<DmCowFs>> = None;
        let mut dm_guard_opt: Option<DmMountGuard> = None;
        let mut registered = false;

        let activate_inner: Result<(HomedActivateResp, ActiveHomedMount), Error> = async {
            let (dm_dev, dm_guard) = dm_reg
                .acquire_mount(&mapper_name, true)
                .map_err(Error::from)?;
            dm_guard_opt = Some(dm_guard);
            let block_backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let store = Rc::new(
                open_block_store(Rc::clone(&block_backing))
                    .await
                    .map_err(Error::from)?,
            );
            let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
                .with_arena(ArenaConfig::fixed_32mib());
            let vol_id = store.volume_id();
            let cowfs = Rc::new(
                CowFs::open(
                    Rc::clone(&store),
                    store,
                    vol_id,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(Error::from)?,
            );
            opened_fs = Some(Rc::clone(&cowfs));

            // Step 5: Verify `/home` and `/home/<user>` via lstat / O_NOFOLLOW (no symlinks!).
            let mp = prepare_home_mountpoint(vfs, user_name).await?;

            // Step 6: Mount RW `cowfs` with `nosuid,nodev` at `/home/<user>`.
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&cowfs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                        &cowfs,
                    )))),
            );
            let mnt_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    &format!("/dev/mapper/{mapper_name}"),
                    &mp,
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV,
                    None,
                )
                .await
                .map_err(Error::from)?;
            mounted_id = Some(mnt_id);
            mounted_point = Some(mp.clone());

            // Step 7 & 8: Verify `~/.identity` (`0600 root:root`, no symlink), signature, anti-rollback!
            let id_path = format!("{mp}/.identity");
            let (id_bytes, id_st) =
                read_file_capped_nofollow(vfs, &id_path, MAX_HOMED_RECORD_JSON_BYTES)
                    .await
                    .map_err(|e| Error::because(e, "failed to read ~/.identity"))?;
            if id_st.uid != 0 || id_st.gid != 0 || (id_st.mode & 0o7777) != 0o600 {
                return Err(Error::because(
                    Errno::EACCES,
                    "~/.identity must be owned by root:root with mode 0600",
                ));
            }
            let identity = parse_signed_homed_record_strict(&id_bytes)?;
            verify_signed_homed_record(&identity, &signers, true)?;
            verify_identity_matches_token(&token, &identity)?;

            // Step 9: Verify passphrase matches `~/.identity` Argon2id verifier.
            let priv_hashes = identity
                .privileged
                .as_ref()
                .map(|p| p.hashed_password.as_slice())
                .unwrap_or(&[]);
            let mut matched = 0u8;
            for h in priv_hashes {
                if verify_argon2id_phc(&passphrase, h) {
                    matched |= 1;
                }
            }
            if matched != 1 {
                return Err(Error::because(
                    Errno::EACCES,
                    "passphrase failed ~/.identity verifier check",
                ));
            }

            let summary =
                summary_from_signed(&identity.record, &identity.signature, HomedUserState::Active);

            // Step 10: Register in `HomedRegistry`.
            {
                let mut st = state.borrow_mut();
                st.registry
                    .register_active(identity, &static_passwd, &static_group, &mp)?;
                registered = true;
            }

            // Step 11: Atomically project `/run/systemd/userdb/{passwd,group}` (`0755`/`0644`).
            let reg_clone = state.borrow().registry.clone();
            sync_userdb_projection(vfs, &reg_clone).await?;

            let active_mnt = ActiveHomedMount {
                mount_point: mp.clone(),
                mount_id: mnt_id,
                mapper_name: Some(mapper_name.clone()),
                fs: ActiveHomedFs::Luks2 {
                    fs: opened_fs.take().expect("opened"),
                    backing: block_backing,
                    _dm_guard: dm_guard_opt.take().expect("guard"),
                },
            };
            Ok((
                HomedActivateResp {
                    user: summary,
                    mount_point: mp,
                    mapper_name: Some(mapper_name.clone()),
                },
                active_mnt,
            ))
        }
        .await;

        let _ = backing_file.close().await;
        match activate_inner {
            Ok((resp, active_mnt)) => {
                state
                    .borrow_mut()
                    .active_mounts
                    .insert(user_name.to_string(), active_mnt);
                Ok(resp)
            }
            Err(err) => {
                // Full atomic rollback on ANY failure!
                if registered {
                    state.borrow_mut().registry.unregister(user_name);
                    let reg_clone = state.borrow().registry.clone();
                    let _ = sync_userdb_projection(vfs, &reg_clone).await;
                }
                if let (Some(mp), Some(mid)) = (mounted_point, mounted_id) {
                    let _ = vfs
                        .umount2_expected(INIT, &mp, abi::umount_flags::MNT_DETACH, Some(mid))
                        .await;
                }
                if let Some(fs) = opened_fs {
                    let _ = fs.close_clean().await;
                }
                drop(dm_guard_opt);
                let _ = dm_reg.remove_mapping(&Cred::root(), &mapper_name).await;
                Err(err)
            }
        }
    } else if let Some(token) = cloud_token {
        // Cloud ZK `os-cowfs` (`home:<user>`) backend activation.
        let Some(store) = cloud_store else {
            return Err(Error::because(
                Errno::ENODEV,
                "cloud os-cowfs store unavailable for home:<user>",
            ));
        };
        verify_signed_homed_record(&token, &signers, false)?;
        state
            .borrow()
            .registry
            .check_no_collisions(&token.record, &static_passwd, &static_group)?;
        let vol_name = match &token.record.storage {
            HomedStorage::CowfsCloud { volume_id, .. } => volume_id.clone(),
            HomedStorage::Luks2 { .. } => {
                return Err(Error::because(
                    Errno::ENOENT,
                    format!("{image_path} not found"),
                ));
            }
        };
        let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
            .with_arena(ArenaConfig::fixed_32mib());
        let fs = Rc::new(
            CowFs::open(
                Rc::clone(&store),
                store,
                VolumeId(vol_name.clone()),
                CowFsOpenMode::ReadWrite(WriterMode::ForkOnBusy),
                cfg,
            )
            .await
            .map_err(Error::from)?,
        );
        let mut mounted_id: Option<MountId> = None;
        let mut mounted_point: Option<String> = None;
        let mut registered = false;

        let res: Result<HomedActivateResp, Error> = async {
            let mp = prepare_home_mountpoint(vfs, user_name).await?;
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)))),
            );
            let mnt_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    &format!("cowfs:{vol_name}"),
                    &mp,
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV,
                    None,
                )
                .await
                .map_err(Error::from)?;
            mounted_id = Some(mnt_id);
            mounted_point = Some(mp.clone());

            let id_path = format!("{mp}/.identity");
            let (id_bytes, id_st) =
                read_file_capped_nofollow(vfs, &id_path, MAX_HOMED_RECORD_JSON_BYTES)
                    .await
                    .map_err(|e| Error::because(e, "failed to read cloud ~/.identity"))?;
            if id_st.uid != 0 || id_st.gid != 0 || (id_st.mode & 0o7777) != 0o600 {
                return Err(Error::because(
                    Errno::EACCES,
                    "~/.identity must be owned by root:root with mode 0600",
                ));
            }
            let identity = parse_signed_homed_record_strict(&id_bytes)?;
            verify_signed_homed_record(&identity, &signers, true)?;
            verify_identity_matches_token(&token, &identity)?;
            if let Some(raw_pw) = passphrase_opt {
                let pw = Zeroizing::new(raw_pw.to_vec());
                let hashes = identity
                    .privileged
                    .as_ref()
                    .map(|p| p.hashed_password.as_slice())
                    .unwrap_or(&[]);
                let mut matched = 0u8;
                for h in hashes {
                    if verify_argon2id_phc(&pw, h) {
                        matched |= 1;
                    }
                }
                if matched != 1 {
                    return Err(Error::because(
                        Errno::EACCES,
                        "passphrase failed ~/.identity verifier check",
                    ));
                }
            }
            let summary =
                summary_from_signed(&identity.record, &identity.signature, HomedUserState::Active);
            state.borrow_mut().registry.register_active(
                identity,
                &static_passwd,
                &static_group,
                &mp,
            )?;
            registered = true;
            let reg_clone = state.borrow().registry.clone();
            sync_userdb_projection(vfs, &reg_clone).await?;
            state.borrow_mut().active_mounts.insert(
                user_name.to_string(),
                ActiveHomedMount {
                    mount_point: mp.clone(),
                    mount_id: mnt_id,
                    mapper_name: None,
                    fs: ActiveHomedFs::Cloud { fs: Rc::clone(&fs) },
                },
            );
            Ok(HomedActivateResp {
                user: summary,
                mount_point: mp,
                mapper_name: None,
            })
        }
        .await;
        if let Err(err) = res {
            if registered {
                state.borrow_mut().registry.unregister(user_name);
                let reg_clone = state.borrow().registry.clone();
                let _ = sync_userdb_projection(vfs, &reg_clone).await;
            }
            if let (Some(mp), Some(mid)) = (mounted_point, mounted_id) {
                let _ = vfs
                    .umount2_expected(INIT, &mp, abi::umount_flags::MNT_DETACH, Some(mid))
                    .await;
            }
            let _ = fs.close_clean().await;
            return Err(err);
        }
        res
    } else {
        Err(Error::because(
            Errno::ENOENT,
            format!("no homed home found for '{user_name}'"),
        ))
    }
}

/// Core deactivation helper verifying no live processes or open file descriptors remain (`EBUSY`),
/// committing the `CowFs` transaction group before unmount, and removing the dm-crypt mapper.
pub async fn deactivate_homed_user_core(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    user_name: &str,
    has_live_procs_for_uid: bool,
) -> Result<(u32, HomedDeactivateResp), Error> {
    if !valid_homed_username(user_name) {
        return Err(Error::because(Errno::EINVAL, "invalid username"));
    }
    let uid = state
        .borrow()
        .registry
        .get_by_name(user_name)
        .map(|u| u.record().uid)
        .ok_or_else(|| Error::because(Errno::ENOENT, format!("homed user '{user_name}' is not active")))?;
    if has_live_procs_for_uid {
        return Err(Error::because(
            Errno::EBUSY,
            format!("processes owned by uid {uid} are still running"),
        ));
    }

    let active_mnt = state
        .borrow_mut()
        .active_mounts
        .remove(user_name)
        .ok_or_else(|| Error::because(Errno::ENOENT, "missing active homed mount"))?;

    // Commit transaction group before attempting unmount so storage is crash-consistent.
    if let Err(e) = active_mnt.fs.commit().await {
        state
            .borrow_mut()
            .active_mounts
            .insert(user_name.to_string(), active_mnt);
        return Err(Error::from(e));
    }

    // Non-detached unmount returns `EBUSY` if any open file descriptor / cwd remains!
    if let Err(e) = vfs
        .umount2_expected(INIT, &active_mnt.mount_point, 0, Some(active_mnt.mount_id))
        .await
    {
        state
            .borrow_mut()
            .active_mounts
            .insert(user_name.to_string(), active_mnt);
        return Err(Error::because(
            e,
            format!("cannot deactivate '{user_name}': home mount is busy"),
        ));
    }

    let mapper_name = active_mnt.mapper_name.clone();
    let _ = active_mnt.fs.close_clean().await;
    drop(active_mnt);
    if let Some(mname) = mapper_name {
        let _ = dm_reg.remove_mapping(&Cred::root(), &mname).await;
    }

    state.borrow_mut().registry.unregister(user_name);
    let reg_clone = state.borrow().registry.clone();
    sync_userdb_projection(vfs, &reg_clone).await?;

    Ok((
        uid,
        HomedDeactivateResp {
            user_name: user_name.to_string(),
            deactivated: true,
        },
    ))
}

/// Core signer enrollment helper: validates `HomedSignerKey`, writes `0600 root:root` to ESP
/// `/boot/homed-keys/<key_id>.json`, and adds to the live in-memory `TrustedHomedSignerStore`.
pub async fn enroll_homed_signer_core(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    signer: &HomedSignerKey,
) -> Result<HomedEnrollSignerResp, Error> {
    signer
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    if signer.revoked {
        return Err(Error::because(
            Errno::EINVAL,
            "cannot enroll a revoked homed signer key",
        ));
    }
    let pk = image::b64url_decode_exact(&signer.public_key_b64, HOMED_ML_DSA_87_PK_LEN)
        .map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?;
    let key_id = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
    if key_id != signer.key_id {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "signer key_id '{}' does not match public key digest '{key_id}'",
                signer.key_id
            ),
        ));
    }
    if state.borrow().signers.is_revoked(&key_id) {
        return Err(HomedError::RevokedSigner(key_id).into());
    }

    let bytes = serde_json::to_vec_pretty(signer)
        .map_err(|e| Error::because(Errno::EIO, e.to_string()))?;
    let sha384 = image::digest(&bytes);

    ensure_dir_no_symlink(vfs, ESP_HOMED_KEYS_DIR, 0o755)
        .await
        .map_err(Error::from)?;
    let path = format!("{ESP_HOMED_KEYS_DIR}/{key_id}.json");
    write_file_atomic_root(vfs, &path, &bytes, 0o600, false)
        .await
        .map_err(Error::from)?;

    state.borrow_mut().signers.add_signer_key(signer)?;

    Ok(HomedEnrollSignerResp {
        key_id,
        path,
        sha384,
    })
}

async fn scan_inactive_local_homes(
    vfs: &Vfs,
    signers: &TrustedHomedSignerStore,
    active_registry: &HomedRegistry,
) -> Vec<(String, SignedHomedRecord)> {
    let mut out = Vec::new();
    if reject_symlink_chain(vfs, "/home", true).await.is_err() {
        return out;
    }
    let Ok(fd) = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            "/home",
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await
    else {
        return out;
    };
    let entries = vfs
        .readdir(INIT, StartAnchor::DirFd(fd), ".")
        .await
        .unwrap_or_default();
    let _ = vfs.close(INIT, fd).await;
    let mut names: Vec<String> = entries
        .into_iter()
        .filter_map(|e| {
            let user = e.name.strip_suffix(".home")?;
            if valid_homed_username(user) && active_registry.get_by_name(user).is_none() {
                Some(user.to_string())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    for user in names {
        let img = canonical_home_image_path(&user);
        let Ok(file) = open_file_ref_root(vfs, &img, abi::O_RDONLY).await else {
            continue;
        };
        let token_res = async {
            let tokens = read_luks2_tokens_from_file(&file).await?;
            let token = decode_homed_luks_token(&tokens)?;
            if token.record.user_name != user {
                return Err(Error::from(Errno::EINVAL));
            }
            verify_signed_homed_record(&token, signers, false)?;
            Ok(token)
        }
        .await;
        let _ = file.close().await;
        if let Ok(token) = token_res {
            out.push((user, token));
        }
    }
    out
}

fn parse_strict_ioctl_req<T: serde::de::DeserializeOwned>(arg: &Value) -> Result<T, Error> {
    let bytes = Zeroizing::new(if arg.is_null() {
        b"{}".to_vec()
    } else if let Some(s) = arg.as_str() {
        s.as_bytes().to_vec()
    } else {
        serde_json::to_vec(arg).map_err(|_| Error::from(Errno::EINVAL))?
    });
    if bytes.len() > MAX_HOMED_IOCTL_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            format!("{HOMED_CTL_DEVICE} payload exceeds {MAX_HOMED_IOCTL_BYTES} bytes"),
        ));
    }
    image::parse(&bytes).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))
}

pub(crate) fn is_homed_ioctl(request: u32) -> bool {
    matches!(
        request,
        HOMED_IOC_LIST
            | HOMED_IOC_INSPECT
            | HOMED_IOC_CREATE
            | HOMED_IOC_ACTIVATE
            | HOMED_IOC_DEACTIVATE
            | HOMED_IOC_PASSWD
            | HOMED_IOC_UPDATE
            | HOMED_IOC_REMOVE
            | HOMED_IOC_EXPORT
            | HOMED_IOC_IMPORT
            | HOMED_IOC_ENROLL_SIGNER
    )
}

async fn verify_homed_ctl_fd(
    vfs: &Vfs,
    pid: u32,
    raw_fd: u32,
    require_write: bool,
) -> Result<u32, Error> {
    let file = vfs
        .process_fds(pid)
        .map_err(Error::from)?
        .borrow()
        .get(raw_fd)
        .map_err(Error::from)?;
    if file.access() == vfs::Access::Path {
        return Err(Error::from(Errno::EBADF));
    }
    let meta = file.metadata().await.map_err(Error::from)?;
    let is_chr = (u32::from(meta.mode) & S_IFMT) == S_IFCHR
        || meta.file_type == abi::fs::FileType::CharDevice;
    if !is_chr || meta.rdev.as_deref() != Some("homed-ctl") {
        return Err(Error::from(Errno::ENOTTY));
    }
    if require_write && !file.access().writes() {
        return Err(Error::from(Errno::EBADF));
    }
    let cred = vfs.process_cred(pid).map_err(Error::from)?;
    Ok(cred.identity.id)
}

impl Kernel {
    pub(crate) async fn homed_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, Error> {
        let is_mutating = !matches!(request, HOMED_IOC_LIST | HOMED_IOC_INSPECT);
        let caller_uid = verify_homed_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;

        let (homed_state, dm_reg, cloud_store, esp_cowfs) = {
            let rt = self.vfs_rt.borrow();
            (
                Rc::clone(&rt.homed_state),
                Arc::clone(&rt.dm_reg),
                rt.cowfs_ctx.borrow().store.clone(),
                rt.esp_cowfs.clone(),
            )
        };

        // Serialize mutating operations across concurrent callers.
        let op_lock = Rc::clone(&homed_state.borrow().op_lock);
        let _guard = if is_mutating {
            Some(op_lock.lock().await)
        } else {
            None
        };

        match request {
            HOMED_IOC_LIST => {
                let _req: HomedListReq = parse_strict_ioctl_req(&arg)?;
                let (mut users, signers, reg_clone, cloud_recs) = {
                    let st = homed_state.borrow();
                    (
                        st.registry.list_summaries(),
                        st.signers.clone(),
                        st.registry.clone(),
                        st.cloud_public_records.clone(),
                    )
                };
                for (_user, tok) in scan_inactive_local_homes(vfs, &signers, &reg_clone).await {
                    users.push(summary_from_signed(
                        &tok.record,
                        &tok.signature,
                        HomedUserState::Inactive,
                    ));
                }
                for (user, tok) in cloud_recs {
                    if reg_clone.get_by_name(&user).is_none()
                        && !users.iter().any(|u| u.user_name == user)
                    {
                        users.push(summary_from_signed(
                            &tok.record,
                            &tok.signature,
                            HomedUserState::Inactive,
                        ));
                    }
                }
                users.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.user_name.cmp(&b.user_name)));
                Ok(serde_json::to_value(HomedListResp { users })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_INSPECT => {
                let req: HomedInspectReq = parse_strict_ioctl_req(&arg)?;
                if !valid_homed_username(&req.user_name) {
                    return Err(Error::because(Errno::EINVAL, "invalid username"));
                }
                let active_opt = {
                    let st = homed_state.borrow();
                    st.registry.get_by_name(&req.user_name).map(|u| {
                        let mnt = st.active_mounts.get(&req.user_name);
                        (
                            u.record().clone(),
                            u.signature().clone(),
                            u.mount_path().to_string(),
                            mnt.and_then(|m| m.mapper_name.clone()),
                        )
                    })
                };
                if let Some((record, signature, mp, mapper_name)) = active_opt {
                    if caller_uid != 0 && caller_uid != record.uid {
                        return Err(Error::from(Errno::EPERM));
                    }
                    return serde_json::to_value(HomedInspectResp {
                        record,
                        signature,
                        state: HomedUserState::Active,
                        active_mount: Some(mp),
                        mapper_name,
                    })
                    .map_err(|_| Error::from(Errno::EIO));
                }
                // Inactive records are strictly root-only to inspect.
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let img = canonical_home_image_path(&req.user_name);
                if let Ok(file) = open_file_ref_root(vfs, &img, abi::O_RDONLY).await {
                    let signers = homed_state.borrow().signers.clone();
                    let tok_res = async {
                        let tokens = read_luks2_tokens_from_file(&file).await?;
                        let tok = decode_homed_luks_token(&tokens)?;
                        verify_signed_homed_record(&tok, &signers, false)?;
                        Ok::<_, Error>(tok)
                    }
                    .await;
                    let _ = file.close().await;
                    let tok = tok_res?;
                    return serde_json::to_value(HomedInspectResp {
                        record: tok.record,
                        signature: tok.signature,
                        state: HomedUserState::Inactive,
                        active_mount: None,
                        mapper_name: None,
                    })
                    .map_err(|_| Error::from(Errno::EIO));
                }
                if let Some(tok) = homed_state
                    .borrow()
                    .cloud_public_records
                    .get(&req.user_name)
                    .cloned()
                {
                    return serde_json::to_value(HomedInspectResp {
                        record: tok.record,
                        signature: tok.signature,
                        state: HomedUserState::Inactive,
                        active_mount: None,
                        mapper_name: None,
                    })
                    .map_err(|_| Error::from(Errno::EIO));
                }
                Err(Error::because(
                    Errno::ENOENT,
                    format!("homed user '{}' not found", req.user_name),
                ))
            }
            HOMED_IOC_CREATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let mut req: HomedCreateReq = parse_strict_ioctl_req(&arg)?;
                let passphrase_opt = req
                    .passphrase
                    .take()
                    .map(|p| Zeroizing::new(p.into_bytes()));
                let signers = homed_state.borrow().signers.clone();
                verify_signed_homed_record(&req.signed_record, &signers, true)?;
                let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
                homed_state.borrow().registry.check_no_collisions(
                    &req.signed_record.record,
                    &static_passwd,
                    &static_group,
                )?;

                match &req.signed_record.record.storage {
                    HomedStorage::Luks2 { luks_uuid, .. } => {
                        let Some(ref pw) = passphrase_opt else {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "passphrase is required for luks2 homed creation",
                            ));
                        };
                        if pw.is_empty() {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "passphrase must not be empty",
                            ));
                        }
                        let hashes = req
                            .signed_record
                            .privileged
                            .as_ref()
                            .map(|p| p.hashed_password.as_slice())
                            .unwrap_or(&[]);
                        if !hashes.iter().any(|h| verify_argon2id_phc(pw, h)) {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "passphrase does not match signed record privileged Argon2id verifier",
                            ));
                        }
                        let size = req.image_size_bytes.unwrap_or(DEFAULT_HOMED_IMAGE_BYTES);
                        create_luks2_home_image(
                            vfs,
                            &dm_reg,
                            &req.signed_record,
                            pw,
                            luks_uuid,
                            size,
                        )
                        .await?;
                    }
                    HomedStorage::CowfsCloud { volume_id, .. } => {
                        let Some(ref store) = cloud_store else {
                            return Err(Error::because(
                                Errno::ENODEV,
                                "cloud os-cowfs store unavailable for home:<user>",
                            ));
                        };
                        let vol_id = VolumeId(volume_id.clone());
                        let now = crate::cowfs_bridge::now_timespec();
                        CowFs::format_volume_with_role(
                            &**store,
                            &**store,
                            vol_id.clone(),
                            req.signed_record.record.uid,
                            req.signed_record.record.gid,
                            0o700,
                            now,
                            None,
                            Some(abi::volume::VolumeRole::Home.as_str()),
                        )
                        .await
                        .map_err(Error::from)?;
                        let cfg = CowFsConfig::local_browser(Rc::new(
                            crate::cowfs_bridge::now_timespec,
                        ))
                        .with_arena(ArenaConfig::fixed_32mib());
                        let fs = CowFs::open(
                            Rc::clone(store),
                            Rc::clone(store),
                            vol_id,
                            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                            cfg,
                        )
                        .await
                        .map_err(Error::from)?;
                        write_identity_in_fs(&fs, &req.signed_record).await?;
                        fs.close_clean().await.map_err(Error::from)?;
                        homed_state.borrow_mut().cloud_public_records.insert(
                            req.signed_record.record.user_name.clone(),
                            req.signed_record.without_privileged(),
                        );
                    }
                }

                let summary = if req.activate {
                    let resp = activate_homed_user_core(
                        vfs,
                        &dm_reg,
                        &homed_state,
                        cloud_store,
                        &req.signed_record.record.user_name,
                        passphrase_opt.as_deref().map(Vec::as_slice),
                    )
                    .await?;
                    self.refresh_local_account_caches(vfs).await;
                    resp.user
                } else {
                    summary_from_signed(
                        &req.signed_record.record,
                        &req.signed_record.signature,
                        HomedUserState::Inactive,
                    )
                };
                Ok(serde_json::to_value(HomedCreateResp { user: summary })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_ACTIVATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let mut req: HomedActivateReq = parse_strict_ioctl_req(&arg)?;
                let pw = req
                    .passphrase
                    .take()
                    .map(|p| Zeroizing::new(p.into_bytes()));
                let resp = activate_homed_user_core(
                    vfs,
                    &dm_reg,
                    &homed_state,
                    cloud_store,
                    &req.user_name,
                    pw.as_deref().map(Vec::as_slice),
                )
                .await?;
                self.refresh_local_account_caches(vfs).await;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_DEACTIVATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedDeactivateReq = parse_strict_ioctl_req(&arg)?;
                let target_uid = homed_state
                    .borrow()
                    .registry
                    .get_by_name(&req.user_name)
                    .map(|u| u.record().uid);
                let has_live = target_uid.is_some_and(|u| {
                    let st = self.state.borrow();
                    st.table.all_pids().into_iter().any(|p| {
                        st.table
                            .proc(p)
                            .is_some_and(|pr| pr.cred.identity.id == u && pr.state != abi::ProcState::Zombie)
                    })
                });
                let (uid, resp) = deactivate_homed_user_core(
                    vfs,
                    &dm_reg,
                    &homed_state,
                    &req.user_name,
                    has_live,
                )
                .await?;
                self.state
                    .borrow_mut()
                    .sudo_timestamps
                    .retain(|&(u, _), _| u != uid);
                self.refresh_local_account_caches(vfs).await;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_PASSWD => {
                let req: HomedPasswdReq = parse_strict_ioctl_req(&arg)?;
                let old_pw = Zeroizing::new(req.old_passphrase.into_bytes());
                let new_pw = Zeroizing::new(req.new_passphrase.into_bytes());
                if !valid_homed_username(&req.user_name) || new_pw.is_empty() {
                    return Err(Error::because(Errno::EINVAL, "invalid username or empty passphrase"));
                }
                if req.signed_record.record.user_name != req.user_name {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "signed_record user_name disagrees with request user_name",
                    ));
                }
                let (active_uid, existing_rev, storage, signers, old_ok) = {
                    let st = homed_state.borrow();
                    let Some(u) = st.registry.get_by_name(&req.user_name) else {
                        return Err(Error::because(
                            Errno::ENOENT,
                            format!("homed user '{}' must be active to rotate passphrase", req.user_name),
                        ));
                    };
                    let ok = st
                        .registry
                        .authenticate_password(&req.user_name, &old_pw)
                        .unwrap_or(false);
                    (
                        u.record().uid,
                        u.record().revision,
                        u.record().storage.clone(),
                        st.signers.clone(),
                        ok,
                    )
                };
                if caller_uid != 0 && caller_uid != active_uid {
                    return Err(Error::from(Errno::EPERM));
                }
                if !old_ok {
                    return Err(Error::because(Errno::EACCES, "incorrect old passphrase"));
                }
                verify_signed_homed_record(&req.signed_record, &signers, true)?;
                if req.signed_record.record.revision <= existing_rev {
                    return Err(HomedError::RollbackRejected {
                        expected_min: existing_rev.saturating_add(1),
                        actual: req.signed_record.record.revision,
                    }
                    .into());
                }
                let new_hashes = req
                    .signed_record
                    .privileged
                    .as_ref()
                    .map(|p| p.hashed_password.as_slice())
                    .unwrap_or(&[]);
                if !new_hashes.iter().any(|h| verify_argon2id_phc(&new_pw, h)) {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "new passphrase does not match signed_record privileged verifier",
                    ));
                }
                match storage {
                    HomedStorage::Luks2 { .. } => {
                        let img = canonical_home_image_path(&req.user_name);
                        let file = open_file_ref_root(vfs, &img, abi::O_RDWR)
                            .await
                            .map_err(Error::from)?;
                        let res = async {
                            change_luks2_passphrase_on_file(
                                &file,
                                &old_pw,
                                &new_pw,
                                &KdfParams::default(),
                            )
                            .await?;
                            let tok_val = encode_homed_luks_token(&req.signed_record)?;
                            write_luks2_token_to_file(&file, HOMED_LUKS_TOKEN_ID, tok_val).await
                        }
                        .await;
                        let _ = file.close().await;
                        res?;
                    }
                    HomedStorage::CowfsCloud { .. } => {
                        homed_state.borrow_mut().cloud_public_records.insert(
                            req.user_name.clone(),
                            req.signed_record.without_privileged(),
                        );
                    }
                }
                let id_path = format!("/home/{}/.identity", req.user_name);
                let id_bytes = serde_json::to_vec_pretty(&req.signed_record)
                    .map_err(|_| Error::from(Errno::EIO))?;
                write_file_atomic_root(vfs, &id_path, &id_bytes, 0o600, false)
                    .await
                    .map_err(Error::from)?;
                let rev = req.signed_record.record.revision;
                homed_state.borrow_mut().registry.update_active(req.signed_record)?;
                let _ = commit_all_active_homed(&homed_state).await;
                self.state
                    .borrow_mut()
                    .sudo_timestamps
                    .retain(|&(u, _), _| u != active_uid);
                let reg_clone = homed_state.borrow().registry.clone();
                sync_userdb_projection(vfs, &reg_clone).await?;
                Ok(serde_json::to_value(HomedPasswdResp {
                    user_name: req.user_name,
                    revision: rev,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_UPDATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedUpdateReq = parse_strict_ioctl_req(&arg)?;
                let signers = homed_state.borrow().signers.clone();
                verify_signed_homed_record(&req.signed_record, &signers, false)?;
                let user_name = req.signed_record.record.user_name.clone();
                let storage = homed_state
                    .borrow()
                    .registry
                    .get_by_name(&user_name)
                    .map(|u| u.record().storage.clone())
                    .ok_or_else(|| {
                        Error::because(
                            Errno::ENOENT,
                            format!("homed user '{user_name}' must be active to update"),
                        )
                    })?;
                // Preserve existing `~/.identity` privileged section when `req.signed_record.privileged` is None.
                let id_path = format!("/home/{user_name}/.identity");
                let mut full_identity = req.signed_record.clone();
                if full_identity.privileged.is_none() {
                    let (old_bytes, _) =
                        read_file_capped_nofollow(vfs, &id_path, MAX_HOMED_RECORD_JSON_BYTES)
                            .await
                            .map_err(Error::from)?;
                    let old_id = parse_signed_homed_record_strict(&old_bytes)?;
                    full_identity.privileged = old_id.privileged;
                }
                verify_signed_homed_record(&full_identity, &signers, true)?;

                // Validate monotonic revision & immutability BEFORE writing to disk.
                let mut preview = homed_state.borrow().registry.clone();
                preview.update_active(full_identity.clone())?;

                let id_bytes = serde_json::to_vec_pretty(&full_identity)
                    .map_err(|_| Error::from(Errno::EIO))?;
                write_file_atomic_root(vfs, &id_path, &id_bytes, 0o600, false)
                    .await
                    .map_err(Error::from)?;
                if matches!(storage, HomedStorage::Luks2 { .. }) {
                    let img = canonical_home_image_path(&user_name);
                    let file = open_file_ref_root(vfs, &img, abi::O_RDWR)
                        .await
                        .map_err(Error::from)?;
                    let tok_val = encode_homed_luks_token(&full_identity)?;
                    let res = write_luks2_token_to_file(&file, HOMED_LUKS_TOKEN_ID, tok_val).await;
                    let _ = file.close().await;
                    res?;
                } else {
                    homed_state
                        .borrow_mut()
                        .cloud_public_records
                        .insert(user_name.clone(), full_identity.without_privileged());
                }
                let summary = summary_from_signed(
                    &full_identity.record,
                    &full_identity.signature,
                    HomedUserState::Active,
                );
                homed_state.borrow_mut().registry = preview;
                let reg_clone = homed_state.borrow().registry.clone();
                sync_userdb_projection(vfs, &reg_clone).await?;
                self.refresh_local_account_caches(vfs).await;
                Ok(serde_json::to_value(HomedUpdateResp { user: summary })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_REMOVE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedRemoveReq = parse_strict_ioctl_req(&arg)?;
                if !valid_homed_username(&req.user_name) {
                    return Err(Error::because(Errno::EINVAL, "invalid username"));
                }
                if homed_state.borrow().registry.get_by_name(&req.user_name).is_some() {
                    return Err(Error::because(
                        Errno::EBUSY,
                        format!("deactivate homed user '{}' before removing", req.user_name),
                    ));
                }
                let had_cloud = homed_state
                    .borrow_mut()
                    .cloud_public_records
                    .remove(&req.user_name)
                    .is_some();
                let img = canonical_home_image_path(&req.user_name);
                reject_symlink_chain(vfs, &img, true)
                    .await
                    .map_err(Error::from)?;
                let has_local = vfs
                    .statat(INIT, StartAnchor::Root, &img, false)
                    .await
                    .is_ok();
                if !had_cloud && !has_local {
                    return Err(Error::because(
                        Errno::ENOENT,
                        format!("homed user '{}' not found", req.user_name),
                    ));
                }
                let mut removed_storage = false;
                if req.purge_storage && has_local {
                    vfs.unlinkat(INIT, StartAnchor::Root, &img, false)
                        .await
                        .map_err(Error::from)?;
                    let mp = format!("/home/{}", req.user_name);
                    let _ = vfs.unlinkat(INIT, StartAnchor::Root, &mp, true).await;
                    removed_storage = true;
                }
                Ok(serde_json::to_value(HomedRemoveResp {
                    user_name: req.user_name,
                    removed_storage,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_EXPORT => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedExportReq = parse_strict_ioctl_req(&arg)?;
                if !valid_homed_username(&req.user_name) {
                    return Err(Error::because(Errno::EINVAL, "invalid username"));
                }
                let dest = validate_clean_abs_path(&req.dest_path)?;
                reject_symlink_chain(vfs, &dest, true)
                    .await
                    .map_err(Error::from)?;
                // If user is currently active, flush & commit CowFS so export is crash-consistent.
                if homed_state.borrow().active_mounts.contains_key(&req.user_name) {
                    commit_all_active_homed(&homed_state)
                        .await
                        .map_err(Error::from)?;
                }
                let src = canonical_home_image_path(&req.user_name);
                reject_symlink_chain(vfs, &src, true)
                    .await
                    .map_err(Error::from)?;
                let src_fd = vfs
                    .openat(INIT, StartAnchor::Root, &src, abi::O_RDONLY | abi::O_NOFOLLOW, 0)
                    .await
                    .map_err(Error::from)?;
                let (parent, name) = match dest.rsplit_once('/') {
                    Some(("", n)) => ("/", n),
                    Some((p, n)) => (p, n),
                    None => {
                        let _ = vfs.close(INIT, src_fd).await;
                        return Err(Error::from(Errno::EINVAL));
                    }
                };
                let tmp = if parent == "/" {
                    format!("/.{name}.{}.tmp", crate::random_hex(8).map_err(Error::from)?)
                } else {
                    format!(
                        "{parent}/.{name}.{}.tmp",
                        crate::random_hex(8).map_err(Error::from)?
                    )
                };
                let dst_fd = match vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        &tmp,
                        abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
                        0o600,
                    )
                    .await
                {
                    Ok(fd) => fd,
                    Err(e) => {
                        let _ = vfs.close(INIT, src_fd).await;
                        return Err(Error::from(e));
                    }
                };
                let copy_res: Result<(u64, String), Error> = async {
                    let st = vfs.fstat(INIT, src_fd).await.map_err(Error::from)?;
                    if st.kind() != S_IFREG {
                        return Err(Error::because(Errno::EINVAL, "source is not a regular file"));
                    }
                    let mut hasher = Sha384::new();
                    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                    let mut off = 0u64;
                    loop {
                        let n = vfs.pread(INIT, src_fd, &mut buf, off).await.map_err(Error::from)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        let mut written = 0usize;
                        while written < n {
                            let w = vfs
                                .pwrite(INIT, dst_fd, &buf[written..n], off + written as u64)
                                .await
                                .map_err(Error::from)?;
                            if w == 0 {
                                return Err(Error::from(Errno::EIO));
                            }
                            written += w;
                        }
                        off += n as u64;
                    }
                    let _ = vfs
                        .fsetattr(
                            INIT,
                            dst_fd,
                            &SetAttr {
                                mode: Some(0o600),
                                uid: Some(0),
                                gid: Some(0),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                    Ok((off, encode_lower_hex(&hasher.finalize())))
                }
                .await;
                let _ = vfs.close(INIT, src_fd).await;
                let _ = vfs.close(INIT, dst_fd).await;
                let (bytes_written, sha384) = match copy_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
                        return Err(e);
                    }
                };
                if let Err(e) = vfs
                    .renameat(
                        INIT,
                        StartAnchor::Root,
                        &tmp,
                        StartAnchor::Root,
                        &dest,
                        RenameFlags::empty(),
                    )
                    .await
                {
                    let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
                    return Err(Error::from(e));
                }
                Ok(serde_json::to_value(HomedExportResp {
                    user_name: req.user_name,
                    dest_path: dest,
                    bytes_written,
                    sha384,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_IMPORT => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let mut req: HomedImportReq = parse_strict_ioctl_req(&arg)?;
                let pw = req
                    .passphrase
                    .take()
                    .map(|p| Zeroizing::new(p.into_bytes()));
                let src = validate_clean_abs_path(&req.src_path)?;
                reject_symlink_chain(vfs, &src, true)
                    .await
                    .map_err(Error::from)?;
                let src_file = open_file_ref_root(vfs, &src, abi::O_RDONLY)
                    .await
                    .map_err(Error::from)?;
                let signers = homed_state.borrow().signers.clone();
                let (token, src_size) = {
                    let check: Result<(SignedHomedRecord, u64), Error> = async {
                        let meta = src_file.metadata().await.map_err(Error::from)?;
                        if meta.file_type != abi::fs::FileType::File {
                            return Err(Error::because(Errno::EINVAL, "import source must be a regular file"));
                        }
                        if !(MIN_HOMED_IMAGE_BYTES..=MAX_HOMED_IMAGE_BYTES).contains(&meta.size) {
                            return Err(Error::because(Errno::EFBIG, "import image size out of bounds"));
                        }
                        let tokens = read_luks2_tokens_from_file(&src_file).await?;
                        let tok = decode_homed_luks_token(&tokens)?;
                        verify_signed_homed_record(&tok, &signers, false)?;
                        Ok((tok, meta.size))
                    }
                    .await;
                    match check {
                        Ok(pair) => pair,
                        Err(e) => {
                            let _ = src_file.close().await;
                            return Err(e);
                        }
                    }
                };
                let (static_passwd, static_group) = match read_static_etc_tables(vfs).await {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = src_file.close().await;
                        return Err(e);
                    }
                };
                let collision_res = homed_state.borrow().registry.check_no_collisions(
                    &token.record,
                    &static_passwd,
                    &static_group,
                );
                if let Err(e) = collision_res {
                    let _ = src_file.close().await;
                    return Err(e.into());
                }
                let user_name = token.record.user_name.clone();
                let dest = canonical_home_image_path(&user_name);
                if let Err(e) = reject_symlink_chain(vfs, &dest, true).await {
                    let _ = src_file.close().await;
                    return Err(Error::from(e));
                }
                if !req.overwrite
                    && vfs.statat(INIT, StartAnchor::Root, &dest, false).await.is_ok()
                {
                    let _ = src_file.close().await;
                    return Err(Error::because(
                        Errno::EEXIST,
                        format!("{dest} already exists (pass overwrite=true to replace)"),
                    ));
                }
                let tmp = format!(
                    "/home/.{user_name}.{}.import.tmp",
                    crate::random_hex(8).map_err(Error::from)?
                );
                let dst_fd = match vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        &tmp,
                        abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
                        0o600,
                    )
                    .await
                {
                    Ok(fd) => fd,
                    Err(e) => {
                        let _ = src_file.close().await;
                        return Err(Error::from(e));
                    }
                };
                let copy_res: Result<(), Error> = async {
                    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                    let mut off = 0u64;
                    while off < src_size {
                        let n = src_file.read_at(&mut buf, off).await.map_err(Error::from)?;
                        if n == 0 {
                            break;
                        }
                        let mut written = 0usize;
                        while written < n {
                            let w = vfs
                                .pwrite(INIT, dst_fd, &buf[written..n], off + written as u64)
                                .await
                                .map_err(Error::from)?;
                            if w == 0 {
                                return Err(Error::from(Errno::EIO));
                            }
                            written += w;
                        }
                        off += n as u64;
                    }
                    let _ = vfs
                        .fsetattr(
                            INIT,
                            dst_fd,
                            &SetAttr {
                                mode: Some(0o600),
                                uid: Some(0),
                                gid: Some(0),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                    Ok(())
                }
                .await;
                let _ = src_file.close().await;
                let _ = vfs.close(INIT, dst_fd).await;
                if let Err(e) = copy_res {
                    let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
                    return Err(e);
                }
                let flags = if req.overwrite {
                    RenameFlags::empty()
                } else {
                    RenameFlags::NOREPLACE
                };
                if let Err(e) = vfs
                    .renameat(
                        INIT,
                        StartAnchor::Root,
                        &tmp,
                        StartAnchor::Root,
                        &dest,
                        flags,
                    )
                    .await
                {
                    let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
                    return Err(Error::from(e));
                }
                let summary = if req.activate {
                    let resp = activate_homed_user_core(
                        vfs,
                        &dm_reg,
                        &homed_state,
                        cloud_store,
                        &user_name,
                        pw.as_deref().map(Vec::as_slice),
                    )
                    .await?;
                    self.refresh_local_account_caches(vfs).await;
                    resp.user
                } else {
                    summary_from_signed(&token.record, &token.signature, HomedUserState::Inactive)
                };
                Ok(serde_json::to_value(HomedImportResp { user: summary })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_ENROLL_SIGNER => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedEnrollSignerReq = parse_strict_ioctl_req(&arg)?;
                let resp = enroll_homed_signer_core(vfs, &homed_state, &req.signer).await?;
                if let Some(esp) = esp_cowfs {
                    let _ = esp.commit_tx_group().await;
                }
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            _ => Err(Error::from(Errno::ENOTTY)),
        }
    }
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
