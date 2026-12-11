//! `homectl` — portable `systemd-homed` identity & encrypted home manager (Phase 4 #135).
//!
//! - Uses `pqc-auth` (`ML-DSA-87` with FIPS 204 context `b"os.homed.user-record.v1"`) to generate
//!   signer keys (`keygen`) and sign canonical [`abi::homed::HomedRecord`] transcripts
//!   (`encode_homed_record_transcript`).
//! - Hashes user passphrases into strict Argon2id v19 PHC strings (`m in [47104..=262144]`,
//!   `t in [1..=10]`, `p in [1..=4]`, random 16 B salt, 32 B dk, `STANDARD_NO_PAD`) inside
//!   [`abi::homed::HomedPrivileged`], bound by `privileged_hash_sha384` — NEVER stored in the
//!   unencrypted LUKS2 header token JSON or `/run/systemd/userdb`.
//! - Dispatches typed `abi::homed::HOMED_IOC_*` JSON ioctls to `/dev/homed-ctl` (`O_RDONLY` for
//!   `list`/`inspect`, `O_RDWR` for mutating operations).
//! - Zeroizes all passphrases, seeds, and derived key buffers (`Zeroizing`), and strictly rejects
//!   plaintext `--password` CLI arguments.

use abi::Errno;
use abi::homed::{
    HOMED_CTL_DEVICE, HOMED_IOC_ACTIVATE, HOMED_IOC_CREATE, HOMED_IOC_DEACTIVATE,
    HOMED_IOC_ENROLL_SIGNER, HOMED_IOC_EXPORT, HOMED_IOC_IMPORT, HOMED_IOC_INSPECT,
    HOMED_IOC_LIST, HOMED_IOC_PASSWD, HOMED_IOC_REMOVE, HOMED_IOC_UPDATE, HOMED_LUKS_CIPHER,
    HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_ML_DSA_87_PK_LEN, HOMED_RECORD_FORMAT,
    HOMED_RECORD_VERSION, HOMED_SIG_ALG_ML_DSA_87, HOMED_UID_MAX, HOMED_UID_MIN, HomedActivateReq,
    HomedActivateResp, HomedCreateReq, HomedCreateResp, HomedDeactivateReq, HomedDeactivateResp,
    HomedEnrollSignerReq, HomedEnrollSignerResp, HomedExportReq, HomedExportResp, HomedImportReq,
    HomedImportResp, HomedInspectReq, HomedInspectResp, HomedListReq, HomedListResp,
    HomedPasswdReq, HomedPasswdResp, HomedPrivileged, HomedRecord, HomedRemoveReq, HomedRemoveResp,
    HomedSignature, HomedSignerKey, HomedStorage, HomedUpdateReq, HomedUpdateResp, HomedUserState,
    HomedUserSummary, MAX_HOMED_ENV_ENTRIES, MAX_HOMED_GROUPS, SIGNING_DOMAIN_HOMED_RECORD_V1,
    SignedHomedRecord, encode_homed_privileged, encode_homed_record_transcript,
    valid_homed_env_entry, valid_homed_group_name, valid_homed_real_name, valid_homed_shell,
    valid_homed_uid, valid_homed_username, valid_luks_uuid,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use os_luks2::kdf::{KdfLimits, KdfParams, derive_key};
use pqc_auth::{
    ML_DSA_87_SEED_LEN, key_id_hex, ml_dsa_87_public_from_seed, sha384, sign_ml_dsa_87,
    verify_ml_dsa_87,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, Read as _};
#[cfg(not(target_os = "wasi"))]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Default location of the local host `ML-DSA-87` `homed` record signing key (`0600 root:root`).
pub const DEFAULT_SIGNER_KEY_PATH: &str = "/var/lib/systemd/home/local.private";
/// Maximum passphrase byte length accepted by `homectl` (matching `cryptsetup` / `kernel`).
pub const MAX_PASSPHRASE_BYTES: usize = 512;
/// Maximum byte length of a signer key or public key JSON file (`64 KiB`).
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
/// Private signer JSON format discriminator.
pub const HOMED_SIGNER_PRIVATE_FORMAT: &str = "os.homed.signer.private";
/// Private signer JSON schema version.
pub const HOMED_SIGNER_PRIVATE_VERSION: u32 = 1;

/// Minimum Argon2id PHC memory cost in KiB (`46 MiB` = `47_104 KiB`, anti-downgrade floor).
pub const ARGON2_MIN_M_KIB: u32 = 47_104;
/// Maximum Argon2id PHC memory cost in KiB (`256 MiB` = `262_144 KiB`, wasm32 OOM guard).
pub const ARGON2_MAX_M_KIB: u32 = 262_144;
/// Default Argon2id PHC memory cost in KiB (`46 MiB`, OWASP floor & wasm-friendly).
pub const ARGON2_DEFAULT_M_KIB: u32 = 47_104;
/// Minimum Argon2id PHC time cost (iterations).
pub const ARGON2_MIN_T: u32 = 1;
/// Maximum Argon2id PHC time cost (iterations).
pub const ARGON2_MAX_T: u32 = 10;
/// Default Argon2id PHC time cost (iterations).
pub const ARGON2_DEFAULT_T: u32 = 1;
/// Minimum Argon2id PHC parallelism (lanes).
pub const ARGON2_MIN_P: u32 = 1;
/// Maximum Argon2id PHC parallelism (lanes).
pub const ARGON2_MAX_P: u32 = 4;
/// Default Argon2id PHC parallelism (lanes).
pub const ARGON2_DEFAULT_P: u32 = 1;
/// Argon2id salt length in bytes.
pub const ARGON2_SALT_LEN: usize = 16;
/// Argon2id derived key length in bytes.
pub const ARGON2_DK_LEN: usize = 32;
/// Maximum LUKS2 home image size via `--image-size-mib` (`1 TiB` = `1_048_576 MiB`).
const MAX_IMAGE_SIZE_MIB: u64 = 1_048_576;

pub const USAGE: &str = "\
Usage: homectl <COMMAND> [OPTIONS]

Manage portable ML-DSA-87-signed systemd-homed user identities and encrypted homes.

Commands:
  list [--json]
  inspect <USER> [--json]
  keygen --out <FILE> [--pub-out <FILE>] [--label <LABEL>] [--force] [--json]
  enroll-signer <PUB_JSON> [--json]
  create <USER> [--storage=luks2|cowfs-cloud] [--uid <60001..=60513>] [--gid <60001..=60513>]
      [--shell <PATH>] [--real-name <TEXT>] [--member-of <GROUP>]... [--env KEY=VAL]...
      [--quota-bytes <N>] [--pqc-pubkey <B64URL>] [--image-size-mib <N>] [--uuid <UUID>]
      [--tenant <TENANT>] [--signer-key <FILE>] [--password-file <FILE> | --password-stdin]
      [--pbkdf-memory <47104..=262144>] [--pbkdf-force-iterations <1..=10>]
      [--pbkdf-parallel <1..=4>] [--activate] [--json]
  activate <USER> [--password-file <FILE> | --password-stdin] [--json]
  deactivate <USER> [--json]
  passwd [USER] [--signer-key <FILE>]
      [--old-password-file <FILE>] [--new-password-file <FILE> | --password-file <FILE> | --password-stdin]
      [--pbkdf-memory <47104..=262144>] [--pbkdf-force-iterations <1..=10>]
      [--pbkdf-parallel <1..=4>] [--json]  (requires root; run via 'sudo homectl passwd <USER>')
  update <USER> [--signer-key <FILE>] [--shell <PATH>] [--real-name <TEXT>]
      [--member-of <GROUP>]... [--clear-groups] [--env KEY=VAL]... [--clear-env]
      [--quota-bytes <N>] [--pqc-pubkey <B64URL>] [--json]
  remove <USER> [--purge | --purge-storage] [--json]
  export <USER> <OUT_PATH> [--json]
  import <IN_PATH> [--overwrite] [--activate] [--password-file <FILE> | --password-stdin] [--json]

Security:
  - Passwords are never accepted on the command line; use --password-file, --password-stdin,
    or interactive prompt (TTY echo disabled via RAII).
  - Password hashes (Argon2id v19) live exclusively in encrypted ~/.identity (0600 root:root)
    and are never stored in unencrypted LUKS2 header tokens or /run/systemd/userdb.\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2PhcParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for Argon2PhcParams {
    fn default() -> Self {
        Self {
            m_kib: ARGON2_DEFAULT_M_KIB,
            t: ARGON2_DEFAULT_T,
            p: ARGON2_DEFAULT_P,
        }
    }
}

impl Argon2PhcParams {
    pub fn validate(&self) -> Result<(), String> {
        if !(ARGON2_MIN_M_KIB..=ARGON2_MAX_M_KIB).contains(&self.m_kib) {
            return Err(format!(
                "Argon2id memory {} KiB out of strict PHC bounds ({ARGON2_MIN_M_KIB}..={ARGON2_MAX_M_KIB})",
                self.m_kib
            ));
        }
        if !(ARGON2_MIN_T..=ARGON2_MAX_T).contains(&self.t) {
            return Err(format!(
                "Argon2id iterations {} out of strict PHC bounds ({ARGON2_MIN_T}..={ARGON2_MAX_T})",
                self.t
            ));
        }
        if !(ARGON2_MIN_P..=ARGON2_MAX_P).contains(&self.p) {
            return Err(format!(
                "Argon2id parallelism {} out of strict PHC bounds ({ARGON2_MIN_P}..={ARGON2_MAX_P})",
                self.p
            ));
        }
        if self.m_kib < self.p.saturating_mul(8) {
            return Err(format!(
                "Argon2id memory {} KiB must be >= 8 * p ({})",
                self.m_kib,
                self.p.saturating_mul(8)
            ));
        }
        Ok(())
    }
}

/// Hash `password` into a strict Argon2id v19 PHC string matching `os_kernel::accounts`
/// verification rules (`$argon2id$v=19$m=...,t=...,p=...$<b64-salt>$<b64-dk>`, `STANDARD_NO_PAD`).
pub fn hash_password_argon2id_phc(
    password: &[u8],
    salt: &[u8; ARGON2_SALT_LEN],
    params: Argon2PhcParams,
) -> Result<Zeroizing<String>, String> {
    if password.is_empty() {
        return Err("passphrase must not be empty".to_string());
    }
    if password.len() > MAX_PASSPHRASE_BYTES {
        return Err(format!(
            "passphrase exceeds maximum size ({MAX_PASSPHRASE_BYTES} bytes)"
        ));
    }
    params.validate()?;
    let limits = KdfLimits {
        max_memory_kib: ARGON2_MAX_M_KIB,
        max_time: ARGON2_MAX_T,
        max_cpus: ARGON2_MAX_P,
        ..KdfLimits::default()
    };
    let kdf = KdfParams::Argon2id {
        time: params.t,
        memory_kib: params.m_kib,
        cpus: params.p,
    };
    let dk = derive_key(password, salt, &kdf, ARGON2_DK_LEN, &limits)
        .map_err(|e| format!("Argon2id password hashing failed: {e}"))?;
    let encoded = Zeroizing::new(format!(
        "$argon2id$v=19$m={},t={},p={}${}${}",
        params.m_kib,
        params.t,
        params.p,
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(dk.as_slice()),
    ));
    Ok(encoded)
}

/// Generate a fresh random 16-byte salt and hash `password` with strict Argon2id v19 PHC bounds.
pub fn hash_password_argon2id_random(
    password: &[u8],
    params: Argon2PhcParams,
) -> Result<Zeroizing<String>, String> {
    let mut salt = Zeroizing::new([0u8; ARGON2_SALT_LEN]);
    getrandom::fill(&mut *salt).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    hash_password_argon2id_phc(password, &salt, params)
}

/// Generate a lowercase RFC 4122 version-4 UUID (`8-4-4-4-12`).
pub fn generate_luks_uuid() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let uuid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    );
    debug_assert!(valid_luks_uuid(&uuid));
    Ok(uuid)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase 96-hex SHA-384 of canonical [`encode_homed_privileged`].
pub fn compute_privileged_hash_sha384(privileged: &HomedPrivileged) -> Result<String, String> {
    let encoded = Zeroizing::new(encode_homed_privileged(privileged)?);
    let digest = sha384(&encoded);
    Ok(encode_hex_lower(&digest))
}

fn current_unix_usec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1)
}

/// Loaded `ML-DSA-87` `homed` record signing keypair (seed zeroized on drop).
pub struct LoadedHomedSigner {
    seed: Zeroizing<[u8; ML_DSA_87_SEED_LEN]>,
    pub public_key: Vec<u8>,
    pub key_id: String,
}

impl LoadedHomedSigner {
    pub fn from_seed(seed: [u8; ML_DSA_87_SEED_LEN]) -> Self {
        let seed = Zeroizing::new(seed);
        let public_key = ml_dsa_87_public_from_seed(&seed);
        let key_id = key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &public_key);
        Self {
            seed,
            public_key,
            key_id,
        }
    }

    pub fn generate() -> Result<Self, String> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
        getrandom::fill(&mut *seed).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
        let signer = Self::from_seed(*seed);
        Ok(signer)
    }

    pub fn signer_public_record(&self, label: Option<String>) -> Result<HomedSignerKey, String> {
        let key = HomedSignerKey {
            key_id: self.key_id.clone(),
            alg: HOMED_SIG_ALG_ML_DSA_87.to_string(),
            public_key_b64: URL_SAFE_NO_PAD.encode(&self.public_key),
            label,
            revoked: false,
        };
        key.validate()?;
        Ok(key)
    }

    /// Sign `record` deterministically under FIPS 204 `ML-DSA-87` with context
    /// [`SIGNING_DOMAIN_HOMED_RECORD_V1`], binding optional `privileged` via
    /// `privileged_hash_sha384`.
    pub fn sign_record(
        &self,
        record: HomedRecord,
        privileged: Option<HomedPrivileged>,
    ) -> Result<SignedHomedRecord, String> {
        if record.revision == 0 {
            return Err("homed record revision must be >= 1".to_string());
        }
        if let Some(ref priv_rec) = privileged {
            let expected = compute_privileged_hash_sha384(priv_rec)?;
            if expected != record.privileged_hash_sha384 {
                return Err(
                    "record.privileged_hash_sha384 does not match privileged payload".to_string(),
                );
            }
        }
        let transcript = encode_homed_record_transcript(&record)?;
        let sig_bytes = sign_ml_dsa_87(
            &self.seed,
            &transcript,
            SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
        )?;
        if !verify_ml_dsa_87(
            &self.public_key,
            &transcript,
            SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            &sig_bytes,
        ) {
            return Err("ML-DSA-87 self-verification failed".to_string());
        }
        let signed = SignedHomedRecord {
            record,
            signature: HomedSignature {
                alg: HOMED_SIG_ALG_ML_DSA_87.to_string(),
                signer_key_id: self.key_id.clone(),
                sig_b64: URL_SAFE_NO_PAD.encode(&sig_bytes),
            },
            privileged,
        };
        signed.validate()?;
        Ok(signed)
    }
}

fn decode_b64url_exact(raw: &str, expected_len: usize, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid canonical unpadded base64url for {label}"));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|_| format!("invalid base64url encoding for {label}"))?;
    if decoded.len() != expected_len || URL_SAFE_NO_PAD.encode(&decoded) != trimmed {
        return Err(format!(
            "invalid {label} length or non-canonical base64url (expected {expected_len} bytes, got {})",
            decoded.len()
        ));
    }
    Ok(decoded)
}

fn read_file_capped(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to follow symlink '{}'", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let f = fs::File::open(path).map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let mut out = Zeroizing::new(Vec::new());
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if out.len() as u64 > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(out)
}

fn ensure_parent_dir(parent: &Path, private_file: bool) -> Result<(), String> {
    match fs::symlink_metadata(parent) {
        Ok(pmeta) => {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(format!(
                    "refusing to write into non-directory or symlink '{}'",
                    parent.display()
                ));
            }
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat '{}': {e}", parent.display())),
    }
    if let Some(grandparent) = parent.parent()
        && !grandparent.as_os_str().is_empty()
    {
        fs::create_dir_all(grandparent)
            .map_err(|e| format!("cannot create directory '{}': {e}", grandparent.display()))?;
    }
    let dir_mode = if private_file { 0o700 } else { 0o755 };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(dir_mode);
        match builder.create(parent) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(format!(
                    "cannot create directory '{}': {e}",
                    parent.display()
                ));
            }
        }
    }
    #[cfg(target_os = "wasi")]
    {
        match os_posix::mkdir(parent, dir_mode) {
            Ok(()) => {}
            Err(e) if os_posix::errno_of(&e) == Some(Errno::EEXIST) => {}
            Err(e) => {
                return Err(format!(
                    "cannot create directory '{}': {e}",
                    parent.display()
                ));
            }
        }
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = dir_mode;
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create directory '{}': {e}", parent.display()))?;
    }
    let pmeta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat '{}': {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(format!(
            "refusing to write into non-directory or symlink '{}'",
            parent.display()
        ));
    }
    Ok(())
}

/// Atomically create a new temporary file with exact `mode` (`O_WRONLY | O_CREAT | O_EXCL |
/// O_NOFOLLOW`) via `abi::Call::{Open, Pwrite, Close}` so there is zero post-create `chmod`
/// TOCTOU window on WASI (Phase 4 R2 H10).
#[cfg(any(target_os = "wasi", test))]
fn write_temp_file_via_batch(
    abs_tmp_path: &Path,
    bytes: &[u8],
    mode: u32,
    batch: &BatchFn<'_>,
) -> Result<(), String> {
    let tmp_str = abs_tmp_path
        .to_str()
        .ok_or_else(|| "temporary path must be valid UTF-8".to_string())?;
    let mut open_reply = batch(&[abi::Call::Open {
        path: tmp_str.to_owned(),
        flags: abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
        mode: (mode & 0o7777) as u16,
        size: None,
        sha256: None,
        version: None,
    }])
    .map_err(|e| format!("cannot create temporary file '{tmp_str}': {e}"))?;
    let open_val = open_reply
        .results
        .remove(0)
        .into_result()
        .map_err(|e| format!("cannot create temporary file '{tmp_str}': {}", abi_err_io(e)))?;
    let fd = open_val["fd"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("invalid file descriptor creating '{tmp_str}'"))?;

    let write_res: Result<(), String> = (|| {
        for (idx, chunk) in bytes.chunks(abi::INLINE_MAX as usize).enumerate() {
            let mut calls = [abi::Call::Pwrite {
                fd: fd.into(),
                index: idx as u64,
                data: chunk.to_vec().into(),
            }];
            let res = batch(&calls);
            if let abi::Call::Pwrite { ref mut data, .. } = calls[0] {
                data.0.zeroize();
            }
            let mut reply = res.map_err(|e| format!("cannot write '{tmp_str}': {e}"))?;
            let val = reply
                .results
                .remove(0)
                .into_result()
                .map_err(|e| format!("cannot write '{tmp_str}': {}", abi_err_io(e)))?;
            if val["written"].as_u64() != Some(chunk.len() as u64) {
                return Err(format!("short write to '{tmp_str}'"));
            }
        }
        Ok(())
    })();

    let close_res = batch(&[abi::Call::Close { fd: fd.into() }])
        .map_err(|e| format!("cannot close '{tmp_str}': {e}"))
        .and_then(|mut reply| {
            reply
                .results
                .remove(0)
                .into_result()
                .map(|_| ())
                .map_err(|e| format!("cannot close '{tmp_str}': {}", abi_err_io(e)))
        });

    if let Err(err) = write_res.and(close_res) {
        let _ = fs::remove_file(abs_tmp_path);
        return Err(err);
    }
    Ok(())
}

fn check_output_target(path: &Path, force: bool) -> Result<(), String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "path must be valid UTF-8".to_string())?;
    if path_str.is_empty() || path_str.contains('\0') || path_str.ends_with('/') {
        return Err(format!("invalid output file path '{path_str}'"));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to overwrite symlink '{path_str}'"));
            }
            if !meta.is_file() {
                return Err(format!("'{path_str}' exists and is not a regular file"));
            }
            if !force {
                return Err(format!(
                    "'{path_str}' already exists (pass --force to overwrite)"
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat '{path_str}': {e}")),
    }
    Ok(())
}

fn stage_temp_file(path: &Path, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "path must be valid UTF-8".to_string())?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_parent_dir(parent, (mode & 0o077) == 0)?;
    }

    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
    let suffix = encode_hex_lower(&rand_suffix);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid filename in '{path_str}'"))?;
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{suffix}"));

    #[cfg(target_os = "wasi")]
    {
        let abs_tmp = if tmp_path.is_absolute() {
            tmp_path.clone()
        } else {
            os_posix::getcwd()
                .map_err(|e| format!("cannot resolve working directory: {e}"))?
                .join(&tmp_path)
        };
        write_temp_file_via_batch(&abs_tmp, bytes, mode, &os_posix::batch)?;
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = opts.open(&tmp_path).map_err(|e| {
            format!("cannot create temporary file '{}': {e}", tmp_path.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "fchmod {:04o} '{}' failed: {e}",
                    mode,
                    tmp_path.display()
                ));
            }
        }
        if let Err(e) = file.write_all(bytes).and_then(|()| file.flush()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("cannot write '{}': {e}", tmp_path.display()));
        }
        drop(file);
    }

    Ok(tmp_path)
}

fn install_staged_file(tmp_path: &Path, path: &Path, force: bool) -> Result<(), String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "path must be valid UTF-8".to_string())?;
    if force {
        if let Err(e) = fs::rename(tmp_path, path) {
            let _ = fs::remove_file(tmp_path);
            return Err(format!("cannot atomically install '{path_str}': {e}"));
        }
        return Ok(());
    }
    // Phase 4 R3 (R2-M29): Use atomic `hard_link` (NOREPLACE) when `!force` so a concurrent
    // writer cannot be silently overwritten between `check_output_target` and install.
    match fs::hard_link(tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(tmp_path);
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(tmp_path);
            if e.kind() == io::ErrorKind::AlreadyExists {
                Err(format!(
                    "'{path_str}' already exists (pass --force to overwrite)"
                ))
            } else {
                Err(format!("cannot atomically install '{path_str}': {e}"))
            }
        }
    }
}

fn publish_staged_keypair_with<FBackup, FInstall>(
    out_path: &Path,
    pub_path: &Path,
    tmp_priv: &Path,
    tmp_pub: &Path,
    force: bool,
    mut backup_link: FBackup,
    mut install_file: FInstall,
) -> Result<(), String>
where
    FBackup: FnMut(&Path, &Path) -> io::Result<()>,
    FInstall: FnMut(&Path, &Path, bool) -> Result<(), String>,
{
    let existed_before = match fs::symlink_metadata(out_path) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = fs::remove_file(tmp_priv);
            let _ = fs::remove_file(tmp_pub);
            return Err(format!(
                "cannot inspect existing private key '{}': {e}",
                out_path.display()
            ));
        }
    };

    // Phase 4 R4 (R3-M10): If `--force` is replacing an existing private key, require the backup
    // hard link to succeed BEFORE overwriting `out_path` so a subsequent `pub_path` install error
    // can never leave both old and new private keys destroyed.
    let backup_priv = if force && existed_before {
        let mut rand_suffix = [0u8; 8];
        getrandom::fill(&mut rand_suffix).map_err(|e| {
            let _ = fs::remove_file(tmp_priv);
            let _ = fs::remove_file(tmp_pub);
            format!("CSPRNG unavailable: {e}")
        })?;
        let fname = out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("key");
        let bak = out_path.with_file_name(format!(".{fname}.bak.{}", encode_hex_lower(&rand_suffix)));
        if let Err(e) = backup_link(out_path, &bak) {
            let _ = fs::remove_file(tmp_priv);
            let _ = fs::remove_file(tmp_pub);
            return Err(format!(
                "cannot back up existing private key '{}' before --force replacement: {e}",
                out_path.display()
            ));
        }
        Some(bak)
    } else {
        None
    };

    // When `!existed_before`, install `out_path` with NOREPLACE (`false`) so a concurrently
    // created file cannot be overwritten without a backup.
    if let Err(e) = install_file(tmp_priv, out_path, force && existed_before) {
        let _ = fs::remove_file(tmp_pub);
        if let Some(ref bak) = backup_priv {
            let _ = fs::remove_file(bak);
        }
        return Err(e);
    }
    if let Err(e) = install_file(tmp_pub, pub_path, force) {
        // Phase 4 R3 (R2-M29) + R4 (R3-M10): Restore the backed-up prior private key when
        // replacing, or unlink only the newly created private key when `!existed_before`.
        if let Some(ref bak) = backup_priv {
            let _ = fs::rename(bak, out_path);
        } else {
            let _ = fs::remove_file(out_path);
        }
        return Err(e);
    }
    if let Some(ref bak) = backup_priv {
        let _ = fs::remove_file(bak);
    }
    Ok(())
}

/// Generate a fresh `ML-DSA-87` `homed` signer keypair, writing the `0600` private seed file at
/// `out_path` and the `0644` public [`HomedSignerKey`] JSON at `pub_path`.
pub fn generate_signer_key_files(
    out_path: &Path,
    pub_path: &Path,
    label: Option<String>,
    force: bool,
) -> Result<HomedSignerKey, String> {
    if out_path == pub_path {
        return Err("--out and --pub-out must refer to distinct files".to_string());
    }
    // Validate both target paths upfront before creating the private seed so a `!force` collision
    // on `pub_path` never leaves an orphaned private key file on disk.
    check_output_target(out_path, force)?;
    check_output_target(pub_path, force)?;
    let signer = LoadedHomedSigner::generate()?;
    let pub_record = signer.signer_public_record(label)?;
    let seed_b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(signer.seed.as_slice()));
    let mut private_doc = Zeroizing::new(format!(
        "{{\n  \"format\": \"{HOMED_SIGNER_PRIVATE_FORMAT}\",\n  \"version\": {HOMED_SIGNER_PRIVATE_VERSION},\n  \"alg\": \"{HOMED_SIG_ALG_ML_DSA_87}\",\n  \"key_id\": \"{}\",\n  \"seed_b64\": \"{}\"\n}}\n",
        signer.key_id,
        seed_b64.as_str(),
    ));
    let pub_json = serde_json::to_string_pretty(&pub_record)
        .map_err(|e| format!("cannot encode public signer key: {e}"))?
        + "\n";

    // Stage BOTH temporary files before publishing either target so directory/write errors never
    // leave a half-installed keypair.
    let tmp_priv = stage_temp_file(out_path, private_doc.as_bytes(), 0o600)?;
    private_doc.zeroize();
    let tmp_pub = match stage_temp_file(pub_path, pub_json.as_bytes(), 0o644) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&tmp_priv);
            return Err(e);
        }
    };

    publish_staged_keypair_with(
        out_path,
        pub_path,
        &tmp_priv,
        &tmp_pub,
        force,
        |src, dst| fs::hard_link(src, dst),
        install_staged_file,
    )?;
    Ok(pub_record)
}

/// Load a `homed` `ML-DSA-87` private signing key from JSON (`os.homed.signer.private`) or raw
/// 43-char canonical unpadded base64url seed file.
pub fn load_signer_key(path: &Path) -> Result<LoadedHomedSigner, String> {
    let raw = read_file_capped(path, MAX_KEY_FILE_BYTES)?;
    let text = Zeroizing::new(
        String::from_utf8(raw.to_vec())
            .map_err(|_| format!("signer key '{}' must be UTF-8", path.display()))?,
    );
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let mut parsed: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid signer key JSON '{}': {e}", path.display()))?;
        let format = parsed
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if format != HOMED_SIGNER_PRIVATE_FORMAT {
            scrub_json_secrets(&mut parsed);
            return Err(format!(
                "unsupported signer key format '{format}' (expected '{HOMED_SIGNER_PRIVATE_FORMAT}')"
            ));
        }
        if parsed.get("version").and_then(Value::as_u64)
            != Some(u64::from(HOMED_SIGNER_PRIVATE_VERSION))
        {
            scrub_json_secrets(&mut parsed);
            return Err(format!(
                "unsupported signer key version (expected {HOMED_SIGNER_PRIVATE_VERSION})"
            ));
        }
        if parsed.get("alg").and_then(Value::as_str) != Some(HOMED_SIG_ALG_ML_DSA_87) {
            scrub_json_secrets(&mut parsed);
            return Err(format!(
                "unsupported signer key alg (expected '{HOMED_SIG_ALG_ML_DSA_87}')"
            ));
        }
        let seed_b64 = Zeroizing::new(
            parsed
                .get("seed_b64")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!(
                        "signer key '{}' missing string field 'seed_b64'",
                        path.display()
                    )
                })?
                .to_owned(),
        );
        let declared_kid = parsed
            .get("key_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        scrub_json_secrets(&mut parsed);
        let seed_vec = Zeroizing::new(decode_b64url_exact(
            &seed_b64,
            ML_DSA_87_SEED_LEN,
            "seed_b64",
        )?);
        let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
        seed.copy_from_slice(&seed_vec);
        let loaded = LoadedHomedSigner::from_seed(*seed);
        if let Some(kid) = declared_kid
            && kid != loaded.key_id
        {
            return Err(format!(
                "signer key '{}' key_id mismatch (declared '{kid}', derived '{}')",
                path.display(),
                loaded.key_id
            ));
        }
        Ok(loaded)
    } else {
        let seed_vec = Zeroizing::new(decode_b64url_exact(
            trimmed,
            ML_DSA_87_SEED_LEN,
            "ML-DSA-87 seed",
        )?);
        let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
        seed.copy_from_slice(&seed_vec);
        Ok(LoadedHomedSigner::from_seed(*seed))
    }
}

/// Parse and cryptographically validate a public [`HomedSignerKey`] JSON file.
pub fn load_signer_public_key(path: &Path) -> Result<HomedSignerKey, String> {
    let raw = read_file_capped(path, MAX_KEY_FILE_BYTES)?;
    let key: HomedSignerKey = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid HomedSignerKey JSON '{}': {e}", path.display()))?;
    key.validate()?;
    if key.revoked {
        return Err(format!(
            "refusing to enroll revoked signer key '{}'",
            key.key_id
        ));
    }
    let pk = decode_b64url_exact(
        &key.public_key_b64,
        HOMED_ML_DSA_87_PK_LEN,
        "public_key_b64",
    )?;
    let derived = key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
    if derived != key.key_id {
        return Err(format!(
            "signer key_id '{}' does not match SHA-384 key id '{derived}' of public_key_b64",
            key.key_id
        ));
    }
    Ok(key)
}

fn scrub_json_secrets(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr {
                scrub_json_secrets(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_secrets(v);
            }
        }
        _ => {}
    }
}

// ============================================================================
// Password Input Helpers (Zeroizing, Never Command-Line Argv)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordSource {
    Interactive,
    File(String),
    Stdin,
}

fn read_password_from_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = read_file_capped(path, (MAX_PASSPHRASE_BYTES as u64) + 2)?;
    let mut bytes = Zeroizing::new(raw.to_vec());
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(format!("password file '{}' is empty", path.display()));
    }
    if bytes.len() > MAX_PASSPHRASE_BYTES {
        return Err(format!(
            "passphrase in '{}' exceeds maximum size ({MAX_PASSPHRASE_BYTES} bytes)",
            path.display()
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *bytes))
        .map_err(|_| format!("password file '{}' must be valid UTF-8", path.display()))?;
    Ok(Zeroizing::new(text))
}

fn read_bounded_line(reader: &mut impl BufRead) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(Vec::new());
    let limit = (MAX_PASSPHRASE_BYTES as u64).saturating_add(3);
    let n = io::Read::take(reader, limit)
        .read_until(b'\n', &mut raw)
        .map_err(|e| format!("failed to read passphrase from stdin: {e}"))?;
    if n == 0 {
        return Err("aborted (EOF reading passphrase)".to_string());
    }
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err("passphrase must not be empty".to_string());
    }
    if raw.len() > MAX_PASSPHRASE_BYTES {
        return Err(format!(
            "passphrase exceeds maximum size ({MAX_PASSPHRASE_BYTES} bytes)"
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| "passphrase must be valid UTF-8".to_string())?;
    Ok(Zeroizing::new(text))
}

// ============================================================================
// `/dev/homed-ctl` Backend Trait & OS Implementation
// ============================================================================

pub trait HomedBackend {
    fn current_username(&mut self) -> io::Result<String>;
    fn current_uid(&mut self) -> io::Result<u32> {
        Ok(0)
    }
    fn prompt_password(&mut self, prompt: &str) -> Result<Zeroizing<String>, String> {
        crate::prompt_password_bounded(prompt, MAX_PASSPHRASE_BYTES)
    }
    fn read_stdin_password(&mut self) -> Result<Zeroizing<String>, String> {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        read_bounded_line(&mut lock)
    }
    fn read_stdin_password_pair(
        &mut self,
    ) -> Result<(Zeroizing<String>, Zeroizing<String>), String> {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let old_pw = read_bounded_line(&mut lock)?;
        let new_pw = read_bounded_line(&mut lock)?;
        Ok((old_pw, new_pw))
    }
    fn list(&mut self, req: &HomedListReq) -> io::Result<HomedListResp>;
    fn inspect(&mut self, req: &HomedInspectReq) -> io::Result<HomedInspectResp>;
    fn create(&mut self, req: &HomedCreateReq) -> io::Result<HomedCreateResp>;
    fn activate(&mut self, req: &HomedActivateReq) -> io::Result<HomedActivateResp>;
    fn deactivate(&mut self, req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp>;
    fn passwd(&mut self, req: &HomedPasswdReq) -> io::Result<HomedPasswdResp>;
    fn update(&mut self, req: &HomedUpdateReq) -> io::Result<HomedUpdateResp>;
    fn remove(&mut self, req: &HomedRemoveReq) -> io::Result<HomedRemoveResp>;
    fn export(&mut self, req: &HomedExportReq) -> io::Result<HomedExportResp>;
    fn import(&mut self, req: &HomedImportReq) -> io::Result<HomedImportResp>;
    fn enroll_signer(&mut self, req: &HomedEnrollSignerReq) -> io::Result<HomedEnrollSignerResp>;
}

type BatchFn<'a> = dyn Fn(&[abi::Call]) -> io::Result<abi::Results> + 'a;

fn errno_io(errno: Errno, detail: &str) -> io::Error {
    let kind = match errno {
        Errno::EPERM | Errno::EACCES => io::ErrorKind::PermissionDenied,
        Errno::ENOENT => io::ErrorKind::NotFound,
        Errno::EINVAL => io::ErrorKind::InvalidInput,
        Errno::EEXIST => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::Other,
    };
    let msg = if detail.is_empty() {
        errno.text()
    } else {
        detail
    };
    io::Error::new(
        kind,
        os_posix::OsCallError(abi::Error::because(errno, msg)),
    )
}

fn abi_err_io(err: abi::Error) -> io::Error {
    let detail = err
        .detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| err.errno.text());
    errno_io(err.errno, detail)
}

pub struct OsHomedBackend<'a> {
    batch: &'a BatchFn<'a>,
}

impl Default for OsHomedBackend<'static> {
    fn default() -> Self {
        Self::new()
    }
}

impl OsHomedBackend<'static> {
    pub fn new() -> Self {
        Self {
            batch: &os_posix::batch,
        }
    }
}

impl<'a> OsHomedBackend<'a> {
    pub fn with_batch(batch: &'a BatchFn<'a>) -> Self {
        Self { batch }
    }

    fn close_fd(&self, fd: u32) {
        let _ = (self.batch)(&[abi::Call::Close { fd: fd.into() }]);
    }

    fn open_ctl(&self, writable: bool) -> io::Result<u32> {
        let flags = if writable {
            abi::O_RDWR | abi::O_NOFOLLOW
        } else {
            abi::O_RDONLY | abi::O_NOFOLLOW
        };
        let mut reply = (self.batch)(&[abi::Call::Open {
            path: HOMED_CTL_DEVICE.to_string(),
            flags,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        let fd = val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| errno_io(Errno::EIO, "invalid /dev/homed-ctl descriptor"))?;
        let stat = serde_json::from_value::<abi::Stat>(val["stat"].clone());
        let is_homed_ctl = stat.is_ok_and(|st| {
            (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("homed-ctl")
        });
        if !is_homed_ctl {
            self.close_fd(fd);
            return Err(errno_io(
                Errno::ENOTTY,
                "/dev/homed-ctl is not the homed-ctl character device",
            ));
        }
        Ok(fd)
    }

    fn call_ioctl<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        writable: bool,
        request: u32,
        req: &Req,
    ) -> io::Result<Resp> {
        let mut arg: Value =
            serde_json::to_value(req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let fd = match self.open_ctl(writable) {
            Ok(fd) => fd,
            Err(err) => {
                scrub_json_secrets(&mut arg);
                return Err(err);
            }
        };
        let mut calls = [abi::Call::Ioctl {
            fd: fd.into(),
            request,
            arg,
        }];
        let res = (self.batch)(&calls);
        if let abi::Call::Ioctl { ref mut arg, .. } = calls[0] {
            scrub_json_secrets(arg);
        }
        self.close_fd(fd);
        let mut reply = res?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }
}

impl OsHomedBackend<'_> {
    fn current_creds(&self) -> io::Result<abi::Creds> {
        let mut reply = (self.batch)(&[abi::Call::Getcreds])?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }
}

impl HomedBackend for OsHomedBackend<'_> {
    fn current_username(&mut self) -> io::Result<String> {
        Ok(self.current_creds()?.user)
    }

    fn current_uid(&mut self) -> io::Result<u32> {
        Ok(self.current_creds()?.uid)
    }

    fn list(&mut self, req: &HomedListReq) -> io::Result<HomedListResp> {
        self.call_ioctl(false, HOMED_IOC_LIST, req)
    }

    fn inspect(&mut self, req: &HomedInspectReq) -> io::Result<HomedInspectResp> {
        self.call_ioctl(false, HOMED_IOC_INSPECT, req)
    }

    fn create(&mut self, req: &HomedCreateReq) -> io::Result<HomedCreateResp> {
        self.call_ioctl(true, HOMED_IOC_CREATE, req)
    }

    fn activate(&mut self, req: &HomedActivateReq) -> io::Result<HomedActivateResp> {
        self.call_ioctl(true, HOMED_IOC_ACTIVATE, req)
    }

    fn deactivate(&mut self, req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp> {
        self.call_ioctl(true, HOMED_IOC_DEACTIVATE, req)
    }

    fn passwd(&mut self, req: &HomedPasswdReq) -> io::Result<HomedPasswdResp> {
        self.call_ioctl(true, HOMED_IOC_PASSWD, req)
    }

    fn update(&mut self, req: &HomedUpdateReq) -> io::Result<HomedUpdateResp> {
        self.call_ioctl(true, HOMED_IOC_UPDATE, req)
    }

    fn remove(&mut self, req: &HomedRemoveReq) -> io::Result<HomedRemoveResp> {
        self.call_ioctl(true, HOMED_IOC_REMOVE, req)
    }

    fn export(&mut self, req: &HomedExportReq) -> io::Result<HomedExportResp> {
        self.call_ioctl(true, HOMED_IOC_EXPORT, req)
    }

    fn import(&mut self, req: &HomedImportReq) -> io::Result<HomedImportResp> {
        self.call_ioctl(true, HOMED_IOC_IMPORT, req)
    }

    fn enroll_signer(&mut self, req: &HomedEnrollSignerReq) -> io::Result<HomedEnrollSignerResp> {
        self.call_ioctl(true, HOMED_IOC_ENROLL_SIGNER, req)
    }
}

// ============================================================================
// Argument Parsing Helpers (supports both `--flag VAL` and `--flag=VAL`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageChoice {
    Luks2,
    CowfsCloud,
}

fn split_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<Option<&'a str>, String> {
    let cur = args[*idx].as_str();
    if cur == flag {
        *idx += 1;
        let val = args
            .get(*idx)
            .map(String::as_str)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        return Ok(Some(val));
    }
    if let Some(rest) = cur.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Ok(Some(rest));
    }
    Ok(None)
}

fn reject_cli_password_flag(arg: &str) -> Result<(), String> {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    if matches!(
        key,
        "--password" | "--passphrase" | "-p" | "--old-password" | "--new-password"
    ) {
        return Err(format!(
            "refusing '{key}': plaintext passwords on the command line are disallowed; use --password-file, --password-stdin, or interactive prompt"
        ));
    }
    Ok(())
}

fn parse_u32_flag(flag: &str, raw: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|_| format!("invalid integer for {flag}: '{raw}'"))
}

fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: '{raw}'"))
}

fn validate_path_arg(flag: &str, path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > abi::PATH_MAX
        || path.contains('\0')
        || path.chars().any(char::is_control)
    {
        return Err(format!("invalid path for {flag}"));
    }
    Ok(())
}

fn resolve_signer_key_path(explicit: Option<&str>) -> Result<String, String> {
    if let Some(path) = explicit {
        return Ok(path.to_owned());
    }
    if Path::new(DEFAULT_SIGNER_KEY_PATH).exists() {
        return Ok(DEFAULT_SIGNER_KEY_PATH.to_owned());
    }
    Err(format!(
        "missing --signer-key <FILE> (default '{DEFAULT_SIGNER_KEY_PATH}' not found; run 'homectl keygen --out {DEFAULT_SIGNER_KEY_PATH}' and 'homectl enroll-signer')"
    ))
}

fn pick_available_uid(backend: &mut impl HomedBackend) -> Result<u32, String> {
    let mut used = BTreeSet::new();
    if let Ok(list) = backend.list(&HomedListReq {}) {
        for u in list.users {
            used.insert(u.uid);
            used.insert(u.gid);
        }
    }
    if let Ok(passwd_text) = crate::read_merged_passwd() {
        for entry in os_core::userdb::parse_passwd(&passwd_text) {
            used.insert(entry.uid);
            used.insert(entry.gid);
        }
    }
    if let Ok(group_text) = crate::read_merged_group() {
        for entry in os_core::userdb::parse_group(&group_text) {
            used.insert(entry.gid);
        }
    }
    (HOMED_UID_MIN..=HOMED_UID_MAX)
        .find(|uid| !used.contains(uid))
        .ok_or_else(|| {
            format!("no free homed UID available in range {HOMED_UID_MIN}..={HOMED_UID_MAX}")
        })
}

fn acquire_single_password(
    src: &PasswordSource,
    prompt: &str,
    confirm: bool,
    backend: &mut impl HomedBackend,
) -> Result<Zeroizing<String>, String> {
    match src {
        PasswordSource::File(p) => read_password_from_file(Path::new(p)),
        PasswordSource::Stdin => backend.read_stdin_password(),
        PasswordSource::Interactive => {
            let pw = backend.prompt_password(prompt)?;
            if pw.is_empty() {
                return Err("passphrase must not be empty".to_string());
            }
            if confirm {
                let pw2 = backend.prompt_password("Retype password: ")?;
                if pw.as_str() != pw2.as_str() {
                    return Err("passwords do not match".to_string());
                }
            }
            Ok(pw)
        }
    }
}

fn format_io_err(op: &str, err: &io::Error) -> String {
    if let Some(errno) = os_posix::errno_of(err) {
        format!("{op}: {errno:?}: {err}")
    } else {
        format!("{op}: {err}")
    }
}

fn format_user_state(state: HomedUserState) -> &'static str {
    match state {
        HomedUserState::Active => "active",
        HomedUserState::Inactive => "inactive",
    }
}

fn format_summary_line(u: &HomedUserSummary) -> String {
    let groups = if u.member_of.is_empty() {
        "-".to_string()
    } else {
        u.member_of.join(",")
    };
    format!(
        "{}\tuid={}\tgid={}\tstate={}\tstorage={}\trev={}\tshell={}\tgroups={}\thome={}",
        u.user_name,
        u.uid,
        u.gid,
        format_user_state(u.state),
        u.storage_kind,
        u.revision,
        u.shell,
        groups,
        u.home_directory,
    )
}

fn json_pretty<T: Serialize>(val: &T) -> String {
    serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

// ============================================================================
// Subcommand Implementations
// ============================================================================

fn cmd_list(args: &[String], as_json: bool, backend: &mut impl HomedBackend) -> Result<String, (String, i32)> {
    if let Some(extra) = args.first() {
        return Err((format!("list: unexpected argument '{extra}'"), 2));
    }
    let resp = backend
        .list(&HomedListReq {})
        .map_err(|e| (format_io_err("list", &e), 1))?;
    if as_json {
        return Ok(json_pretty(&resp));
    }
    if resp.users.is_empty() {
        return Ok("(no homed users)\n".to_string());
    }
    let mut out = String::new();
    for u in &resp.users {
        let _ = writeln!(out, "{}", format_summary_line(u));
    }
    Ok(out)
}

fn cmd_inspect(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let Some(user) = args.first() else {
        return Err(("usage: homectl inspect <USER> [--json]".into(), 2));
    };
    if args.len() > 1 {
        return Err((format!("inspect: unexpected argument '{}'", args[1]), 2));
    }
    if !valid_homed_username(user) {
        return Err((format!("invalid or reserved homed username '{user}'"), 2));
    }
    let resp = backend
        .inspect(&HomedInspectReq {
            user_name: user.clone(),
        })
        .map_err(|e| (format_io_err("inspect", &e), 1))?;
    if as_json {
        return Ok(json_pretty(&resp));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "User: {}  UID: {}  GID: {}  State: {}  Revision: {}",
        resp.record.user_name,
        resp.record.uid,
        resp.record.gid,
        format_user_state(resp.state),
        resp.record.revision,
    );
    let _ = writeln!(
        out,
        "Home: {}  Shell: {}  Storage: {}  Signer: {}",
        resp.record.home_directory,
        resp.record.shell,
        resp.record.storage.kind_str(),
        resp.signature.signer_key_id,
    );
    if !resp.record.real_name.is_empty() {
        let _ = writeln!(out, "Real Name: {}", resp.record.real_name);
    }
    if !resp.record.member_of.is_empty() {
        let _ = writeln!(out, "Groups: {}", resp.record.member_of.join(", "));
    }
    if let Some(q) = resp.record.quota_bytes {
        let _ = writeln!(out, "Quota: {q} bytes");
    }
    if let Some(ref m) = resp.active_mount {
        let _ = writeln!(out, "Active Mount: {m}");
    }
    if let Some(ref mapper) = resp.mapper_name {
        let _ = writeln!(out, "Mapper: /dev/mapper/{mapper}");
    }
    Ok(out)
}

fn cmd_keygen(args: &[String], as_json: bool) -> Result<String, (String, i32)> {
    let mut out_path: Option<String> = None;
    let mut pub_out: Option<String> = None;
    let mut label: Option<String> = None;
    let mut force = false;
    let mut i = 0;

    while i < args.len() {
        if let Some(v) = split_flag_value(args, &mut i, "--out").map_err(|e| (e, 2))? {
            out_path = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--pub-out").map_err(|e| (e, 2))? {
            pub_out = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--label").map_err(|e| (e, 2))? {
            label = Some(v.to_owned());
        } else if args[i] == "--force" {
            force = true;
        } else {
            return Err((format!("keygen: unsupported argument '{}'", args[i]), 2));
        }
        i += 1;
    }

    let out_file = out_path.ok_or_else(|| {
        (
            "keygen requires --out <FILE> [--pub-out <FILE>] [--label <LABEL>] [--force]".into(),
            2,
        )
    })?;
    validate_path_arg("--out", &out_file).map_err(|e| (e, 2))?;
    let pub_file = pub_out.unwrap_or_else(|| format!("{out_file}.pub.json"));
    validate_path_arg("--pub-out", &pub_file).map_err(|e| (e, 2))?;

    let pub_key = generate_signer_key_files(
        Path::new(&out_file),
        Path::new(&pub_file),
        label,
        force,
    )
    .map_err(|e| (format!("keygen: {e}"), 1))?;

    if as_json {
        let payload = json!({
            "private_key_path": out_file,
            "public_key_path": pub_file,
            "signer": pub_key,
        });
        Ok(json_pretty(&payload))
    } else {
        Ok(format!(
            "generated ML-DSA-87 homed signer key_id={}\n  private (0600): {out_file}\n  public  (0644): {pub_file}\n",
            pub_key.key_id
        ))
    }
}

fn cmd_enroll_signer(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let Some(pub_path) = args.first() else {
        return Err(("usage: homectl enroll-signer <PUB_JSON> [--json]".into(), 2));
    };
    if args.len() > 1 {
        return Err((format!("enroll-signer: unexpected argument '{}'", args[1]), 2));
    }
    validate_path_arg("PUB_JSON", pub_path).map_err(|e| (e, 2))?;
    let signer = load_signer_public_key(Path::new(pub_path))
        .map_err(|e| (format!("enroll-signer: {e}"), 1))?;
    let resp = backend
        .enroll_signer(&HomedEnrollSignerReq { signer })
        .map_err(|e| (format_io_err("enroll-signer", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!(
            "enrolled homed signer key_id={} at {} (sha384={})\n",
            resp.key_id, resp.path, resp.sha384
        ))
    }
}

fn cmd_create(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let mut user_name: Option<String> = None;
    let mut storage = StorageChoice::Luks2;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut shell = "/bin/sh".to_string();
    let mut real_name = String::new();
    let mut member_of: Vec<String> = Vec::new();
    let mut seen_groups: BTreeSet<String> = BTreeSet::new();
    let mut environment: Vec<String> = Vec::new();
    let mut seen_env: BTreeSet<String> = BTreeSet::new();
    let mut quota_bytes: Option<u64> = None;
    let mut pqc_pubkey_b64: Option<String> = None;
    let mut image_size_bytes: Option<u64> = None;
    let mut luks_uuid: Option<String> = None;
    let mut tenant: Option<String> = None;
    let mut signer_key_path: Option<String> = None;
    let mut pw_source = PasswordSource::Interactive;
    let mut kdf = Argon2PhcParams::default();
    let mut activate = false;

    let mut i = 0;
    while i < args.len() {
        reject_cli_password_flag(&args[i]).map_err(|e| (e, 2))?;
        if let Some(v) = split_flag_value(args, &mut i, "--storage").map_err(|e| (e, 2))? {
            storage = match v {
                "luks2" => StorageChoice::Luks2,
                "cowfs-cloud" | "cowfs_cloud" => StorageChoice::CowfsCloud,
                other => {
                    return Err((
                        format!("unsupported --storage '{other}' (expected luks2|cowfs-cloud)"),
                        2,
                    ));
                }
            };
        } else if let Some(v) = split_flag_value(args, &mut i, "--uid").map_err(|e| (e, 2))? {
            let n = parse_u32_flag("--uid", v).map_err(|e| (e, 2))?;
            if !valid_homed_uid(n) {
                return Err((
                    format!("--uid {n} outside permitted range {HOMED_UID_MIN}..={HOMED_UID_MAX}"),
                    2,
                ));
            }
            uid = Some(n);
        } else if let Some(v) = split_flag_value(args, &mut i, "--gid").map_err(|e| (e, 2))? {
            let n = parse_u32_flag("--gid", v).map_err(|e| (e, 2))?;
            if !valid_homed_uid(n) {
                return Err((
                    format!("--gid {n} outside permitted range {HOMED_UID_MIN}..={HOMED_UID_MAX}"),
                    2,
                ));
            }
            gid = Some(n);
        } else if let Some(v) = split_flag_value(args, &mut i, "--shell").map_err(|e| (e, 2))? {
            if !valid_homed_shell(v) {
                return Err((format!("disallowed --shell '{v}'"), 2));
            }
            shell = v.to_owned();
        } else if let Some(v) = split_flag_value(args, &mut i, "--real-name").map_err(|e| (e, 2))? {
            if !valid_homed_real_name(v) {
                return Err(("invalid --real-name".into(), 2));
            }
            real_name = v.to_owned();
        } else if let Some(v) = split_flag_value(args, &mut i, "--member-of").map_err(|e| (e, 2))? {
            for grp in v.split(',') {
                if !valid_homed_group_name(grp) {
                    return Err((format!("invalid --member-of group '{grp}'"), 2));
                }
                if seen_groups.insert(grp.to_owned()) {
                    if member_of.len() >= MAX_HOMED_GROUPS {
                        return Err((
                            format!("too many --member-of groups (max {MAX_HOMED_GROUPS})"),
                            2,
                        ));
                    }
                    member_of.push(grp.to_owned());
                }
            }
        } else if let Some(v) = split_flag_value(args, &mut i, "--env").map_err(|e| (e, 2))? {
            if !valid_homed_env_entry(v) {
                return Err((format!("invalid or forbidden --env entry '{v}'"), 2));
            }
            let key = v.split_once('=').map_or("", |(k, _)| k).to_owned();
            if !seen_env.insert(key.clone()) {
                return Err((format!("duplicate --env key '{key}'"), 2));
            }
            if environment.len() >= MAX_HOMED_ENV_ENTRIES {
                return Err((
                    format!("too many --env entries (max {MAX_HOMED_ENV_ENTRIES})"),
                    2,
                ));
            }
            environment.push(v.to_owned());
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--quota-bytes").map_err(|e| (e, 2))?
        {
            let q = parse_u64_flag("--quota-bytes", v).map_err(|e| (e, 2))?;
            if q == 0 {
                return Err(("--quota-bytes must be >= 1".into(), 2));
            }
            quota_bytes = Some(q);
        } else if let Some(v) = split_flag_value(args, &mut i, "--pqc-pubkey").map_err(|e| (e, 2))?
        {
            decode_b64url_exact(v, HOMED_ML_DSA_87_PK_LEN, "--pqc-pubkey").map_err(|e| (e, 2))?;
            pqc_pubkey_b64 = Some(v.to_owned());
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--image-size-mib").map_err(|e| (e, 2))?
        {
            let mib = parse_u64_flag("--image-size-mib", v).map_err(|e| (e, 2))?;
            if mib == 0 || mib > MAX_IMAGE_SIZE_MIB {
                return Err((
                    format!("--image-size-mib must be between 1 and {MAX_IMAGE_SIZE_MIB}"),
                    2,
                ));
            }
            image_size_bytes = Some(mib * 1024 * 1024);
        } else if let Some(v) = split_flag_value(args, &mut i, "--uuid").map_err(|e| (e, 2))? {
            if !valid_luks_uuid(v) {
                return Err((format!("invalid lowercase RFC 4122 --uuid '{v}'"), 2));
            }
            luks_uuid = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--tenant").map_err(|e| (e, 2))? {
            tenant = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--signer-key").map_err(|e| (e, 2))?
        {
            validate_path_arg("--signer-key", v).map_err(|e| (e, 2))?;
            signer_key_path = Some(v.to_owned());
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--password-file").map_err(|e| (e, 2))?
        {
            if !matches!(pw_source, PasswordSource::Interactive) {
                return Err((
                    "--password-file and --password-stdin are mutually exclusive".into(),
                    2,
                ));
            }
            validate_path_arg("--password-file", v).map_err(|e| (e, 2))?;
            pw_source = PasswordSource::File(v.to_owned());
        } else if args[i] == "--password-stdin" {
            if !matches!(pw_source, PasswordSource::Interactive) {
                return Err((
                    "--password-file and --password-stdin are mutually exclusive".into(),
                    2,
                ));
            }
            pw_source = PasswordSource::Stdin;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--pbkdf-memory").map_err(|e| (e, 2))?
        {
            kdf.m_kib = parse_u32_flag("--pbkdf-memory", v).map_err(|e| (e, 2))?;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--pbkdf-force-iterations").map_err(|e| (e, 2))?
        {
            kdf.t = parse_u32_flag("--pbkdf-force-iterations", v).map_err(|e| (e, 2))?;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--pbkdf-parallel").map_err(|e| (e, 2))?
        {
            kdf.p = parse_u32_flag("--pbkdf-parallel", v).map_err(|e| (e, 2))?;
        } else if args[i] == "--activate" {
            activate = true;
        } else if args[i].starts_with('-') {
            return Err((format!("create: unsupported option '{}'", args[i]), 2));
        } else if user_name.is_none() {
            user_name = Some(args[i].clone());
        } else {
            return Err((format!("create: unexpected argument '{}'", args[i]), 2));
        }
        i += 1;
    }

    let user_name = user_name.ok_or_else(|| ("usage: homectl create <USER> [OPTIONS]".into(), 2))?;
    if !valid_homed_username(&user_name) {
        return Err((format!("invalid or reserved homed username '{user_name}'"), 2));
    }
    kdf.validate().map_err(|e| (e, 2))?;

    if storage == StorageChoice::Luks2 && tenant.is_some() {
        return Err(("--tenant is only valid with --storage=cowfs-cloud".into(), 2));
    }
    if storage == StorageChoice::CowfsCloud && (image_size_bytes.is_some() || luks_uuid.is_some()) {
        return Err((
            "--image-size-mib and --uuid are only valid with --storage=luks2".into(),
            2,
        ));
    }

    let signer_path =
        resolve_signer_key_path(signer_key_path.as_deref()).map_err(|e| (e, 1))?;
    let signer = load_signer_key(Path::new(&signer_path)).map_err(|e| (e, 1))?;

    let uid = match uid {
        Some(u) => u,
        None => pick_available_uid(backend).map_err(|e| (e, 1))?,
    };
    let gid = gid.unwrap_or(uid);

    let storage_spec = match storage {
        StorageChoice::Luks2 => {
            let uuid = match luks_uuid {
                Some(u) => u,
                None => generate_luks_uuid().map_err(|e| (e, 1))?,
            };
            HomedStorage::Luks2 {
                image_path: format!("/home/{user_name}.home"),
                luks_uuid: uuid,
                luks_cipher: HOMED_LUKS_CIPHER.to_string(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            }
        }
        StorageChoice::CowfsCloud => HomedStorage::CowfsCloud {
            volume_id: format!("home:{user_name}"),
            tenant,
        },
    };
    storage_spec
        .validate_for_user(&user_name)
        .map_err(|e| (e, 2))?;

    let passphrase = acquire_single_password(
        &pw_source,
        &format!("Password for {user_name}: "),
        true,
        backend,
    )
    .map_err(|e| (e, 1))?;

    let phc_hash = hash_password_argon2id_random(passphrase.as_bytes(), kdf)
        .map_err(|e| (e, 1))?;
    let privileged = HomedPrivileged {
        hashed_password: vec![phc_hash.to_string()],
    };
    let privileged_hash_sha384 = compute_privileged_hash_sha384(&privileged).map_err(|e| (e, 1))?;

    let record = HomedRecord {
        format: HOMED_RECORD_FORMAT.to_string(),
        version: HOMED_RECORD_VERSION,
        user_name: user_name.clone(),
        uid,
        gid,
        real_name,
        home_directory: format!("/home/{user_name}"),
        shell,
        member_of,
        environment,
        quota_bytes,
        storage: storage_spec,
        pqc_pubkey_b64,
        revision: 1,
        last_change_usec: current_unix_usec(),
        privileged_hash_sha384,
    };
    let signed_record = signer
        .sign_record(record, Some(privileged))
        .map_err(|e| (e, 1))?;
    // Invariant check: token view strips privileged password hashes completely.
    debug_assert!(signed_record.without_privileged().privileged.is_none());

    let mut req = HomedCreateReq {
        signed_record,
        passphrase: Some(passphrase.to_string()),
        image_size_bytes,
        activate,
    };
    let res = backend.create(&req);
    if let Some(ref mut pw) = req.passphrase {
        pw.zeroize();
    }
    if let Some(ref mut p) = req.signed_record.privileged {
        for h in &mut p.hashed_password {
            h.zeroize();
        }
    }
    let resp = res.map_err(|e| (format_io_err("create", &e), 1))?;

    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!("created {}\n", format_summary_line(&resp.user)))
    }
}

fn cmd_activate(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let mut user_name: Option<String> = None;
    let mut pw_source = PasswordSource::Interactive;
    let mut i = 0;
    while i < args.len() {
        reject_cli_password_flag(&args[i]).map_err(|e| (e, 2))?;
        if let Some(v) = split_flag_value(args, &mut i, "--password-file").map_err(|e| (e, 2))? {
            if !matches!(pw_source, PasswordSource::Interactive) {
                return Err((
                    "--password-file and --password-stdin are mutually exclusive".into(),
                    2,
                ));
            }
            validate_path_arg("--password-file", v).map_err(|e| (e, 2))?;
            pw_source = PasswordSource::File(v.to_owned());
        } else if args[i] == "--password-stdin" {
            if !matches!(pw_source, PasswordSource::Interactive) {
                return Err((
                    "--password-file and --password-stdin are mutually exclusive".into(),
                    2,
                ));
            }
            pw_source = PasswordSource::Stdin;
        } else if args[i].starts_with('-') {
            return Err((format!("activate: unsupported option '{}'", args[i]), 2));
        } else if user_name.is_none() {
            user_name = Some(args[i].clone());
        } else {
            return Err((format!("activate: unexpected argument '{}'", args[i]), 2));
        }
        i += 1;
    }

    let user_name =
        user_name.ok_or_else(|| ("usage: homectl activate <USER> [OPTIONS]".into(), 2))?;
    if !valid_homed_username(&user_name) {
        return Err((format!("invalid or reserved homed username '{user_name}'"), 2));
    }
    let passphrase = acquire_single_password(
        &pw_source,
        &format!("Password for {user_name}: "),
        false,
        backend,
    )
    .map_err(|e| (e, 1))?;

    let mut req = HomedActivateReq {
        user_name,
        passphrase: Some(passphrase.to_string()),
    };
    let res = backend.activate(&req);
    if let Some(ref mut pw) = req.passphrase {
        pw.zeroize();
    }
    let resp = res.map_err(|e| (format_io_err("activate", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!(
            "activated {} mounted at {}\n",
            resp.user.user_name, resp.mount_point
        ))
    }
}

fn cmd_deactivate(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let Some(user) = args.first() else {
        return Err(("usage: homectl deactivate <USER> [--json]".into(), 2));
    };
    if args.len() > 1 {
        return Err((format!("deactivate: unexpected argument '{}'", args[1]), 2));
    }
    if !valid_homed_username(user) {
        return Err((format!("invalid or reserved homed username '{user}'"), 2));
    }
    let resp = backend
        .deactivate(&HomedDeactivateReq {
            user_name: user.clone(),
        })
        .map_err(|e| (format_io_err("deactivate", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!(
            "deactivated {} (deactivated={})\n",
            resp.user_name, resp.deactivated
        ))
    }
}

fn cmd_passwd(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let mut user_name: Option<String> = None;
    let mut signer_key_path: Option<String> = None;
    let mut old_pw_file: Option<String> = None;
    let mut new_pw_file: Option<String> = None;
    let mut pw_stdin = false;
    let mut kdf = Argon2PhcParams::default();

    let mut i = 0;
    while i < args.len() {
        reject_cli_password_flag(&args[i]).map_err(|e| (e, 2))?;
        if let Some(v) = split_flag_value(args, &mut i, "--signer-key").map_err(|e| (e, 2))? {
            validate_path_arg("--signer-key", v).map_err(|e| (e, 2))?;
            signer_key_path = Some(v.to_owned());
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--old-password-file").map_err(|e| (e, 2))?
        {
            validate_path_arg("--old-password-file", v).map_err(|e| (e, 2))?;
            old_pw_file = Some(v.to_owned());
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--new-password-file").map_err(|e| (e, 2))?
        {
            validate_path_arg("--new-password-file", v).map_err(|e| (e, 2))?;
            new_pw_file = Some(v.to_owned());
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--password-file").map_err(|e| (e, 2))?
        {
            validate_path_arg("--password-file", v).map_err(|e| (e, 2))?;
            new_pw_file = Some(v.to_owned());
        } else if args[i] == "--password-stdin" {
            pw_stdin = true;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--pbkdf-memory").map_err(|e| (e, 2))?
        {
            kdf.m_kib = parse_u32_flag("--pbkdf-memory", v).map_err(|e| (e, 2))?;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--pbkdf-force-iterations").map_err(|e| (e, 2))?
        {
            kdf.t = parse_u32_flag("--pbkdf-force-iterations", v).map_err(|e| (e, 2))?;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--pbkdf-parallel").map_err(|e| (e, 2))?
        {
            kdf.p = parse_u32_flag("--pbkdf-parallel", v).map_err(|e| (e, 2))?;
        } else if args[i].starts_with('-') {
            return Err((format!("passwd: unsupported option '{}'", args[i]), 2));
        } else if user_name.is_none() {
            user_name = Some(args[i].clone());
        } else {
            return Err((format!("passwd: unexpected argument '{}'", args[i]), 2));
        }
        i += 1;
    }

    if pw_stdin && (old_pw_file.is_some() || new_pw_file.is_some()) {
        return Err((
            "--password-stdin cannot be combined with --old-password-file or --new-password-file/--password-file".into(),
            2,
        ));
    }
    kdf.validate().map_err(|e| (e, 2))?;

    let caller_uid = backend
        .current_uid()
        .map_err(|e| (format_io_err("passwd", &e), 1))?;
    let user_name = match user_name {
        Some(u) => u,
        None => backend
            .current_username()
            .map_err(|e| (format_io_err("passwd", &e), 1))?,
    };
    if !valid_homed_username(&user_name) {
        return Err((format!("invalid or reserved homed username '{user_name}'"), 2));
    }

    // Phase 4 R3 (R2-H2): `HOMED_IOC_PASSWD` requires root (`uid == 0`), matching
    // `create`/`update`/`remove`/`activate`/`deactivate` and `/dev/homed-ctl` `0o644`, so
    // unprivileged users never need access to a host-trusted ML-DSA-87 signing key.
    if caller_uid != 0 {
        return Err((
            format!(
                "passwd: root privileges required (homed records must be signed by a host-trusted ML-DSA-87 key; run 'sudo homectl passwd {user_name}')"
            ),
            1,
        ));
    }
    let signer_path = resolve_signer_key_path(signer_key_path.as_deref()).map_err(|e| (e, 1))?;
    let signer = load_signer_key(Path::new(&signer_path)).map_err(|e| (e, 1))?;

    let current = backend
        .inspect(&HomedInspectReq {
            user_name: user_name.clone(),
        })
        .map_err(|e| (format_io_err("passwd (inspect)", &e), 1))?;

    let (old_pw, new_pw) = if pw_stdin {
        backend.read_stdin_password_pair().map_err(|e| (e, 1))?
    } else {
        let old_pw = match old_pw_file.as_deref() {
            Some(p) => read_password_from_file(Path::new(p)).map_err(|e| (e, 1))?,
            None => backend
                .prompt_password(&format!("Current password for {user_name}: "))
                .map_err(|e| (e, 1))?,
        };
        let new_pw = match new_pw_file.as_deref() {
            Some(p) => read_password_from_file(Path::new(p)).map_err(|e| (e, 1))?,
            None => {
                let p1 = backend
                    .prompt_password(&format!("New password for {user_name}: "))
                    .map_err(|e| (e, 1))?;
                let p2 = backend
                    .prompt_password("Retype new password: ")
                    .map_err(|e| (e, 1))?;
                if p1.as_str() != p2.as_str() {
                    return Err(("new passwords do not match".into(), 1));
                }
                p1
            }
        };
        (old_pw, new_pw)
    };

    let phc_hash = hash_password_argon2id_random(new_pw.as_bytes(), kdf).map_err(|e| (e, 1))?;
    let privileged = HomedPrivileged {
        hashed_password: vec![phc_hash.to_string()],
    };
    let privileged_hash_sha384 = compute_privileged_hash_sha384(&privileged).map_err(|e| (e, 1))?;

    let mut next_record = current.record;
    next_record.revision = next_record
        .revision
        .checked_add(1)
        .ok_or_else(|| ("record revision overflow".into(), 1))?;
    next_record.last_change_usec = current_unix_usec();
    next_record.privileged_hash_sha384 = privileged_hash_sha384;

    let signed_record = signer
        .sign_record(next_record, Some(privileged))
        .map_err(|e| (e, 1))?;

    let mut req = HomedPasswdReq {
        user_name,
        old_passphrase: old_pw.to_string(),
        new_passphrase: new_pw.to_string(),
        signed_record,
    };
    let res = backend.passwd(&req);
    req.old_passphrase.zeroize();
    req.new_passphrase.zeroize();
    if let Some(ref mut p) = req.signed_record.privileged {
        for h in &mut p.hashed_password {
            h.zeroize();
        }
    }
    let resp = res.map_err(|e| (format_io_err("passwd", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!(
            "updated passphrase for {} (revision {})\n",
            resp.user_name, resp.revision
        ))
    }
}

fn cmd_update(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let mut user_name: Option<String> = None;
    let mut signer_key_path: Option<String> = None;
    let mut new_shell: Option<String> = None;
    let mut new_real_name: Option<String> = None;
    let mut new_groups: Option<Vec<String>> = None;
    let mut seen_groups: BTreeSet<String> = BTreeSet::new();
    let mut clear_groups = false;
    let mut new_env: Option<Vec<String>> = None;
    let mut seen_env: BTreeSet<String> = BTreeSet::new();
    let mut clear_env = false;
    let mut new_quota: Option<u64> = None;
    let mut new_pqc_pubkey: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        reject_cli_password_flag(&args[i]).map_err(|e| (e, 2))?;
        if let Some(v) = split_flag_value(args, &mut i, "--signer-key").map_err(|e| (e, 2))? {
            validate_path_arg("--signer-key", v).map_err(|e| (e, 2))?;
            signer_key_path = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--shell").map_err(|e| (e, 2))? {
            if !valid_homed_shell(v) {
                return Err((format!("disallowed --shell '{v}'"), 2));
            }
            new_shell = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--real-name").map_err(|e| (e, 2))? {
            if !valid_homed_real_name(v) {
                return Err(("invalid --real-name".into(), 2));
            }
            new_real_name = Some(v.to_owned());
        } else if let Some(v) = split_flag_value(args, &mut i, "--member-of").map_err(|e| (e, 2))? {
            let list = new_groups.get_or_insert_with(Vec::new);
            for grp in v.split(',') {
                if !valid_homed_group_name(grp) {
                    return Err((format!("invalid --member-of group '{grp}'"), 2));
                }
                if seen_groups.insert(grp.to_owned()) {
                    if list.len() >= MAX_HOMED_GROUPS {
                        return Err((
                            format!("too many --member-of groups (max {MAX_HOMED_GROUPS})"),
                            2,
                        ));
                    }
                    list.push(grp.to_owned());
                }
            }
        } else if args[i] == "--clear-groups" {
            clear_groups = true;
        } else if let Some(v) = split_flag_value(args, &mut i, "--env").map_err(|e| (e, 2))? {
            if !valid_homed_env_entry(v) {
                return Err((format!("invalid or forbidden --env entry '{v}'"), 2));
            }
            let key = v.split_once('=').map_or("", |(k, _)| k).to_owned();
            if !seen_env.insert(key.clone()) {
                return Err((format!("duplicate --env key '{key}'"), 2));
            }
            let list = new_env.get_or_insert_with(Vec::new);
            if list.len() >= MAX_HOMED_ENV_ENTRIES {
                return Err((
                    format!("too many --env entries (max {MAX_HOMED_ENV_ENTRIES})"),
                    2,
                ));
            }
            list.push(v.to_owned());
        } else if args[i] == "--clear-env" {
            clear_env = true;
        } else if let Some(v) =
            split_flag_value(args, &mut i, "--quota-bytes").map_err(|e| (e, 2))?
        {
            let q = parse_u64_flag("--quota-bytes", v).map_err(|e| (e, 2))?;
            if q == 0 {
                return Err(("--quota-bytes must be >= 1".into(), 2));
            }
            new_quota = Some(q);
        } else if let Some(v) = split_flag_value(args, &mut i, "--pqc-pubkey").map_err(|e| (e, 2))?
        {
            decode_b64url_exact(v, HOMED_ML_DSA_87_PK_LEN, "--pqc-pubkey").map_err(|e| (e, 2))?;
            new_pqc_pubkey = Some(v.to_owned());
        } else if args[i].starts_with('-') {
            return Err((format!("update: unsupported option '{}'", args[i]), 2));
        } else if user_name.is_none() {
            user_name = Some(args[i].clone());
        } else {
            return Err((format!("update: unexpected argument '{}'", args[i]), 2));
        }
        i += 1;
    }

    let user_name =
        user_name.ok_or_else(|| ("usage: homectl update <USER> [OPTIONS]".into(), 2))?;
    if !valid_homed_username(&user_name) {
        return Err((format!("invalid or reserved homed username '{user_name}'"), 2));
    }
    if clear_groups && new_groups.is_some() {
        return Err(("--clear-groups cannot be combined with --member-of".into(), 2));
    }
    if clear_env && new_env.is_some() {
        return Err(("--clear-env cannot be combined with --env".into(), 2));
    }
    if new_shell.is_none()
        && new_real_name.is_none()
        && new_groups.is_none()
        && !clear_groups
        && new_env.is_none()
        && !clear_env
        && new_quota.is_none()
        && new_pqc_pubkey.is_none()
    {
        return Err((
            "update requires at least one metadata flag (--shell, --real-name, --member-of, --env, --quota-bytes, --pqc-pubkey)".into(),
            2,
        ));
    }

    let signer_path =
        resolve_signer_key_path(signer_key_path.as_deref()).map_err(|e| (e, 1))?;
    let signer = load_signer_key(Path::new(&signer_path)).map_err(|e| (e, 1))?;

    let current = backend
        .inspect(&HomedInspectReq {
            user_name: user_name.clone(),
        })
        .map_err(|e| (format_io_err("update (inspect)", &e), 1))?;

    let mut next_record = current.record;
    if let Some(sh) = new_shell {
        next_record.shell = sh;
    }
    if let Some(rn) = new_real_name {
        next_record.real_name = rn;
    }
    if clear_groups {
        next_record.member_of.clear();
    } else if let Some(grps) = new_groups {
        next_record.member_of = grps;
    }
    if clear_env {
        next_record.environment.clear();
    } else if let Some(envs) = new_env {
        next_record.environment = envs;
    }
    if let Some(q) = new_quota {
        next_record.quota_bytes = Some(q);
    }
    if let Some(pk) = new_pqc_pubkey {
        next_record.pqc_pubkey_b64 = Some(pk);
    }
    next_record.revision = next_record
        .revision
        .checked_add(1)
        .ok_or_else(|| ("record revision overflow".into(), 1))?;
    next_record.last_change_usec = current_unix_usec();

    let signed_record = signer.sign_record(next_record, None).map_err(|e| (e, 1))?;
    let resp = backend
        .update(&HomedUpdateReq { signed_record })
        .map_err(|e| (format_io_err("update", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!("updated {}\n", format_summary_line(&resp.user)))
    }
}

fn cmd_remove(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let mut user_name: Option<String> = None;
    let mut purge_storage = false;
    for arg in args {
        match arg.as_str() {
            "--purge" | "--purge-storage" => purge_storage = true,
            other if other.starts_with('-') => {
                return Err((format!("remove: unsupported option '{other}'"), 2));
            }
            operand => {
                if user_name.is_some() {
                    return Err((format!("remove: unexpected argument '{operand}'"), 2));
                }
                user_name = Some(operand.to_owned());
            }
        }
    }
    let user_name = user_name
        .ok_or_else(|| ("usage: homectl remove <USER> [--purge] [--json]".into(), 2))?;
    if !valid_homed_username(&user_name) {
        return Err((format!("invalid or reserved homed username '{user_name}'"), 2));
    }
    let resp = backend
        .remove(&HomedRemoveReq {
            user_name,
            purge_storage,
        })
        .map_err(|e| (format_io_err("remove", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!(
            "removed {} (removed_storage={})\n",
            resp.user_name, resp.removed_storage
        ))
    }
}

fn cmd_export(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    if args.len() != 2 || args[0].starts_with('-') || args[1].starts_with('-') {
        return Err(("usage: homectl export <USER> <OUT_PATH> [--json]".into(), 2));
    }
    let user_name = &args[0];
    let dest_path = &args[1];
    if !valid_homed_username(user_name) {
        return Err((format!("invalid or reserved homed username '{user_name}'"), 2));
    }
    validate_path_arg("OUT_PATH", dest_path).map_err(|e| (e, 2))?;

    let resp = backend
        .export(&HomedExportReq {
            user_name: user_name.clone(),
            dest_path: dest_path.clone(),
        })
        .map_err(|e| (format_io_err("export", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!(
            "exported {} to {} ({} bytes, sha384={})\n",
            resp.user_name, resp.dest_path, resp.bytes_written, resp.sha384
        ))
    }
}

fn cmd_import(
    args: &[String],
    as_json: bool,
    backend: &mut impl HomedBackend,
) -> Result<String, (String, i32)> {
    let mut src_path: Option<String> = None;
    let mut overwrite = false;
    let mut activate = false;
    let mut pw_source = PasswordSource::Interactive;
    let mut explicit_pw = false;

    let mut i = 0;
    while i < args.len() {
        reject_cli_password_flag(&args[i]).map_err(|e| (e, 2))?;
        if let Some(v) = split_flag_value(args, &mut i, "--password-file").map_err(|e| (e, 2))? {
            if explicit_pw {
                return Err((
                    "--password-file and --password-stdin are mutually exclusive".into(),
                    2,
                ));
            }
            validate_path_arg("--password-file", v).map_err(|e| (e, 2))?;
            pw_source = PasswordSource::File(v.to_owned());
            explicit_pw = true;
        } else if args[i] == "--password-stdin" {
            if explicit_pw {
                return Err((
                    "--password-file and --password-stdin are mutually exclusive".into(),
                    2,
                ));
            }
            pw_source = PasswordSource::Stdin;
            explicit_pw = true;
        } else if args[i] == "--overwrite" {
            overwrite = true;
        } else if args[i] == "--activate" {
            activate = true;
        } else if args[i].starts_with('-') {
            return Err((format!("import: unsupported option '{}'", args[i]), 2));
        } else if src_path.is_none() {
            src_path = Some(args[i].clone());
        } else {
            return Err((format!("import: unexpected argument '{}'", args[i]), 2));
        }
        i += 1;
    }

    let src_path = src_path
        .ok_or_else(|| ("usage: homectl import <IN_PATH> [--overwrite] [--activate] [OPTIONS]".into(), 2))?;
    validate_path_arg("IN_PATH", &src_path).map_err(|e| (e, 2))?;

    let passphrase = if activate || explicit_pw {
        let pw = acquire_single_password(
            &pw_source,
            &format!("Password for {src_path}: "),
            false,
            backend,
        )
        .map_err(|e| (e, 1))?;
        Some(pw)
    } else {
        None
    };

    let mut req = HomedImportReq {
        src_path,
        overwrite,
        activate,
        passphrase: passphrase.as_ref().map(|p| p.to_string()),
    };
    let res = backend.import(&req);
    if let Some(ref mut pw) = req.passphrase {
        pw.zeroize();
    }
    let resp = res.map_err(|e| (format_io_err("import", &e), 1))?;
    if as_json {
        Ok(json_pretty(&resp))
    } else {
        Ok(format!("imported {}\n", format_summary_line(&resp.user)))
    }
}

pub fn run_with(args: &[String], backend: &mut impl HomedBackend) -> (String, Vec<String>, i32) {
    let mut as_json = false;
    let mut rest = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--json" {
            as_json = true;
        } else {
            rest.push(arg.clone());
        }
    }
    if rest.is_empty() || matches!(rest[0].as_str(), "-h" | "--help" | "help") {
        return (USAGE.to_string(), Vec::new(), 0);
    }
    if rest[1..].iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return (USAGE.to_string(), Vec::new(), 0);
    }

    let res = match rest[0].as_str() {
        "list" => cmd_list(&rest[1..], as_json, backend),
        "inspect" => cmd_inspect(&rest[1..], as_json, backend),
        "keygen" => cmd_keygen(&rest[1..], as_json),
        "enroll-signer" => cmd_enroll_signer(&rest[1..], as_json, backend),
        "create" => cmd_create(&rest[1..], as_json, backend),
        "activate" => cmd_activate(&rest[1..], as_json, backend),
        "deactivate" => cmd_deactivate(&rest[1..], as_json, backend),
        "passwd" => cmd_passwd(&rest[1..], as_json, backend),
        "update" => cmd_update(&rest[1..], as_json, backend),
        "remove" => cmd_remove(&rest[1..], as_json, backend),
        "export" => cmd_export(&rest[1..], as_json, backend),
        "import" => cmd_import(&rest[1..], as_json, backend),
        other => Err((format!("unknown subcommand '{other}'\n{USAGE}"), 2)),
    };

    match res {
        Ok(out) => (out, Vec::new(), 0),
        Err((msg, code)) => (String::new(), vec![format!("homectl: {msg}")], code),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsHomedBackend::new();
    let (out, errs, code) = run_with(args, &mut backend);
    if !out.is_empty() {
        print!("{out}");
    }
    for err in errs {
        eprintln!("{err}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", encode_hex_lower(&nonce)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockHomed {
        caller: String,
        caller_uid: u32,
        stored: Option<SignedHomedRecord>,
        last_create: Option<HomedCreateReq>,
        last_activate: Option<HomedActivateReq>,
        last_passwd: Option<HomedPasswdReq>,
        last_update: Option<HomedUpdateReq>,
        last_remove: Option<HomedRemoveReq>,
        last_export: Option<HomedExportReq>,
        last_import: Option<HomedImportReq>,
        last_enroll: Option<HomedEnrollSignerReq>,
        stdin_pw: Option<String>,
        stdin_pair: Option<(String, String)>,
    }

    impl MockHomed {
        fn new() -> Self {
            Self {
                caller: "root".into(),
                caller_uid: 0,
                stored: None,
                last_create: None,
                last_activate: None,
                last_passwd: None,
                last_update: None,
                last_remove: None,
                last_export: None,
                last_import: None,
                last_enroll: None,
                stdin_pw: None,
                stdin_pair: None,
            }
        }

        fn summary(rec: &SignedHomedRecord, state: HomedUserState) -> HomedUserSummary {
            HomedUserSummary {
                user_name: rec.record.user_name.clone(),
                uid: rec.record.uid,
                gid: rec.record.gid,
                real_name: rec.record.real_name.clone(),
                home_directory: rec.record.home_directory.clone(),
                shell: rec.record.shell.clone(),
                member_of: rec.record.member_of.clone(),
                storage_kind: rec.record.storage.kind_str().to_string(),
                state,
                revision: rec.record.revision,
                signer_key_id: rec.signature.signer_key_id.clone(),
            }
        }
    }

    impl HomedBackend for MockHomed {
        fn current_username(&mut self) -> io::Result<String> {
            Ok(self.caller.clone())
        }
        fn current_uid(&mut self) -> io::Result<u32> {
            Ok(self.caller_uid)
        }
        fn prompt_password(&mut self, _prompt: &str) -> Result<Zeroizing<String>, String> {
            Err("unexpected interactive prompt in unit test".into())
        }
        fn read_stdin_password(&mut self) -> Result<Zeroizing<String>, String> {
            self.stdin_pw
                .clone()
                .map(Zeroizing::new)
                .ok_or_else(|| "no stdin password configured".into())
        }
        fn read_stdin_password_pair(
            &mut self,
        ) -> Result<(Zeroizing<String>, Zeroizing<String>), String> {
            self.stdin_pair
                .clone()
                .map(|(a, b)| (Zeroizing::new(a), Zeroizing::new(b)))
                .ok_or_else(|| "no stdin pair configured".into())
        }
        fn list(&mut self, _req: &HomedListReq) -> io::Result<HomedListResp> {
            let users = self
                .stored
                .as_ref()
                .map(|r| vec![Self::summary(r, HomedUserState::Active)])
                .unwrap_or_default();
            Ok(HomedListResp { users })
        }
        fn inspect(&mut self, req: &HomedInspectReq) -> io::Result<HomedInspectResp> {
            let Some(ref r) = self.stored else {
                return Err(errno_io(Errno::ENOENT, "no such user"));
            };
            if r.record.user_name != req.user_name {
                return Err(errno_io(Errno::ENOENT, "no such user"));
            }
            Ok(HomedInspectResp {
                record: r.record.clone(),
                signature: r.signature.clone(),
                state: HomedUserState::Active,
                active_mount: Some(r.record.home_directory.clone()),
                mapper_name: Some(format!("home-{}", r.record.user_name)),
            })
        }
        fn create(&mut self, req: &HomedCreateReq) -> io::Result<HomedCreateResp> {
            self.last_create = Some(req.clone());
            self.stored = Some(req.signed_record.clone());
            Ok(HomedCreateResp {
                user: Self::summary(&req.signed_record, HomedUserState::Inactive),
            })
        }
        fn activate(&mut self, req: &HomedActivateReq) -> io::Result<HomedActivateResp> {
            self.last_activate = Some(req.clone());
            let r = self
                .stored
                .as_ref()
                .ok_or_else(|| errno_io(Errno::ENOENT, "no such user"))?;
            Ok(HomedActivateResp {
                user: Self::summary(r, HomedUserState::Active),
                mount_point: r.record.home_directory.clone(),
                mapper_name: Some(format!("home-{}", r.record.user_name)),
            })
        }
        fn deactivate(&mut self, req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp> {
            Ok(HomedDeactivateResp {
                user_name: req.user_name.clone(),
                deactivated: true,
            })
        }
        fn passwd(&mut self, req: &HomedPasswdReq) -> io::Result<HomedPasswdResp> {
            self.last_passwd = Some(req.clone());
            self.stored = Some(req.signed_record.clone());
            Ok(HomedPasswdResp {
                user_name: req.user_name.clone(),
                revision: req.signed_record.record.revision,
            })
        }
        fn update(&mut self, req: &HomedUpdateReq) -> io::Result<HomedUpdateResp> {
            self.last_update = Some(req.clone());
            self.stored = Some(req.signed_record.clone());
            Ok(HomedUpdateResp {
                user: Self::summary(&req.signed_record, HomedUserState::Active),
            })
        }
        fn remove(&mut self, req: &HomedRemoveReq) -> io::Result<HomedRemoveResp> {
            self.last_remove = Some(req.clone());
            self.stored = None;
            Ok(HomedRemoveResp {
                user_name: req.user_name.clone(),
                removed_storage: req.purge_storage,
            })
        }
        fn export(&mut self, req: &HomedExportReq) -> io::Result<HomedExportResp> {
            self.last_export = Some(req.clone());
            Ok(HomedExportResp {
                user_name: req.user_name.clone(),
                dest_path: req.dest_path.clone(),
                bytes_written: 1024 * 1024,
                sha384: "c".repeat(96),
            })
        }
        fn import(&mut self, req: &HomedImportReq) -> io::Result<HomedImportResp> {
            self.last_import = Some(req.clone());
            let r = self
                .stored
                .as_ref()
                .ok_or_else(|| errno_io(Errno::ENOENT, "no fixture"))?;
            Ok(HomedImportResp {
                user: Self::summary(r, HomedUserState::Inactive),
            })
        }
        fn enroll_signer(
            &mut self,
            req: &HomedEnrollSignerReq,
        ) -> io::Result<HomedEnrollSignerResp> {
            self.last_enroll = Some(req.clone());
            Ok(HomedEnrollSignerResp {
                key_id: req.signer.key_id.clone(),
                path: format!("/boot/homed-keys/{}.json", req.signer.key_id),
                sha384: "d".repeat(96),
            })
        }
    }

    #[test]
    fn keygen_writes_0600_seed_and_valid_pub_json_and_enroll_signer_verifies() {
        let dir = temp_dir("os-homectl-keygen");
        let priv_path = dir.join("local.private");
        let pub_path = dir.join("local.private.pub.json");
        let mut mock = MockHomed::new();

        let (out, errs, code) = run_with(
            &s(&[
                "keygen",
                "--out",
                priv_path.to_str().unwrap(),
                "--label",
                "host-primary",
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        let parsed: Value = serde_json::from_str(&out).unwrap();
        let kid = parsed["signer"]["key_id"].as_str().unwrap();
        assert_eq!(kid.len(), 96);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let priv_mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            let pub_mode = fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(priv_mode, 0o600);
            assert_eq!(pub_mode, 0o644);
        }

        // Refuses overwrite without --force.
        let (_, _, dup_code) = run_with(
            &s(&["keygen", "--out", priv_path.to_str().unwrap()]),
            &mut mock,
        );
        assert_eq!(dup_code, 1);

        // Enroll signer validates public key and sends HOMED_IOC_ENROLL_SIGNER.
        let (eout, eerrs, ecode) = run_with(
            &s(&["enroll-signer", pub_path.to_str().unwrap(), "--json"]),
            &mut mock,
        );
        assert_eq!(ecode, 0, "errs={eerrs:?}");
        let eresp: HomedEnrollSignerResp = serde_json::from_str(&eout).unwrap();
        assert_eq!(eresp.key_id, kid);
        assert_eq!(mock.last_enroll.as_ref().unwrap().signer.key_id, kid);

        let loaded = load_signer_key(&priv_path).unwrap();
        assert_eq!(loaded.key_id, kid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_update_passwd_export_import_remove_round_trip_and_verifies_sig_and_phc() {
        let dir = temp_dir("os-homectl-flow");
        let priv_path = dir.join("signer.private");
        let pw1_path = dir.join("pw1");
        let pw2_path = dir.join("pw2");
        fs::write(&pw1_path, "correct-horse-battery-staple\n").unwrap();
        fs::write(&pw2_path, "second-strong-passphrase-99\n").unwrap();

        let pub_key =
            generate_signer_key_files(&priv_path, &dir.join("signer.pub.json"), None, false)
                .unwrap();
        let signer_pk = decode_b64url_exact(
            &pub_key.public_key_b64,
            HOMED_ML_DSA_87_PK_LEN,
            "pk",
        )
        .unwrap();

        let mut mock = MockHomed::new();

        // Create LUKS2 user with explicit UID, wheel group, env, quota, image-size-mib.
        let (out, errs, code) = run_with(
            &s(&[
                "create",
                "alice",
                "--storage=luks2",
                "--uid",
                "60001",
                "--shell",
                "/bin/sh",
                "--real-name",
                "Alice Example",
                "--member-of",
                "wheel",
                "--env",
                "EDITOR=vim",
                "--quota-bytes",
                "536870912",
                "--image-size-mib",
                "32",
                "--signer-key",
                priv_path.to_str().unwrap(),
                "--password-file",
                pw1_path.to_str().unwrap(),
                "--activate",
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(!out.contains("correct-horse-battery-staple"));
        assert!(!out.contains("$argon2id$"));

        let created = mock.last_create.clone().unwrap();
        assert_eq!(created.image_size_bytes, Some(32 * 1024 * 1024));
        assert!(created.activate);
        assert_eq!(created.signed_record.record.uid, 60001);
        assert_eq!(created.signed_record.record.gid, 60001);
        assert_eq!(created.signed_record.record.member_of, vec!["wheel"]);
        assert_eq!(created.signed_record.record.revision, 1);

        // Verify ML-DSA-87 signature with exact FIPS 204 context "os.homed.user-record.v1".
        let transcript = encode_homed_record_transcript(&created.signed_record.record).unwrap();
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&created.signed_record.signature.sig_b64)
            .unwrap();
        assert!(verify_ml_dsa_87(
            &signer_pk,
            &transcript,
            SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            &sig_bytes
        ));

        // Verify Argon2id v19 PHC format & privileged_hash_sha384 binding, and that token view strips it.
        let priv_sec = created.signed_record.privileged.as_ref().unwrap();
        assert_eq!(priv_sec.hashed_password.len(), 1);
        let phc = &priv_sec.hashed_password[0];
        assert!(phc.starts_with("$argon2id$v=19$m=47104,t=1,p=1$"));
        assert_eq!(
            compute_privileged_hash_sha384(priv_sec).unwrap(),
            created.signed_record.record.privileged_hash_sha384
        );
        let token_json = serde_json::to_string(&created.signed_record.without_privileged()).unwrap();
        assert!(!token_json.contains("$argon2id$"));
        assert!(!token_json.contains("hashed_password"));

        // Update metadata increments revision to 2 and keeps privileged: None.
        let (_, uerrs, ucode) = run_with(
            &s(&[
                "update",
                "alice",
                "--real-name",
                "Alice Updated",
                "--shell",
                "/usr/bin/sh",
                "--signer-key",
                priv_path.to_str().unwrap(),
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(ucode, 0, "errs={uerrs:?}");
        let upd = mock.last_update.clone().unwrap();
        assert_eq!(upd.signed_record.record.revision, 2);
        assert_eq!(upd.signed_record.record.real_name, "Alice Updated");
        assert!(upd.signed_record.privileged.is_none());

        // Passwd rotates passphrase, bumps revision to 3, and binds new privileged_hash_sha384.
        let (_, perrs, pcode) = run_with(
            &s(&[
                "passwd",
                "alice",
                "--signer-key",
                priv_path.to_str().unwrap(),
                "--old-password-file",
                pw1_path.to_str().unwrap(),
                "--new-password-file",
                pw2_path.to_str().unwrap(),
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(pcode, 0, "errs={perrs:?}");
        let pw_req = mock.last_passwd.clone().unwrap();
        assert_eq!(pw_req.signed_record.record.revision, 3);
        assert_ne!(
            pw_req.signed_record.record.privileged_hash_sha384,
            created.signed_record.record.privileged_hash_sha384
        );

        // Export, import, activate, deactivate, inspect, list, remove.
        let (_, ex_errs, ex_code) = run_with(
            &s(&["export", "alice", "/var/tmp/alice.home", "--json"]),
            &mut mock,
        );
        assert_eq!(ex_code, 0, "errs={ex_errs:?}");
        assert_eq!(
            mock.last_export.as_ref().unwrap().dest_path,
            "/var/tmp/alice.home"
        );

        let (_, im_errs, im_code) = run_with(
            &s(&[
                "import",
                "/var/tmp/alice.home",
                "--overwrite",
                "--activate",
                "--password-file",
                pw2_path.to_str().unwrap(),
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(im_code, 0, "errs={im_errs:?}");
        assert!(mock.last_import.as_ref().unwrap().overwrite);
        assert!(mock.last_import.as_ref().unwrap().activate);

        let (iout, _, icode) = run_with(&s(&["inspect", "alice"]), &mut mock);
        assert_eq!(icode, 0);
        assert!(iout.contains("Alice Updated"));
        assert!(!iout.contains("$argon2id$"));

        let (lout, _, lcode) = run_with(&s(&["list"]), &mut mock);
        assert_eq!(lcode, 0);
        assert!(lout.contains("alice"));

        let (_, dcode) = {
            let (_, errs, code) = run_with(&s(&["deactivate", "alice"]), &mut mock);
            (errs, code)
        };
        assert_eq!(dcode, 0);

        let (_, rerrs, rcode) = run_with(&s(&["remove", "alice", "--purge"]), &mut mock);
        assert_eq!(rcode, 0, "errs={rerrs:?}");
        assert!(mock.last_remove.as_ref().unwrap().purge_storage);

        // Cowfs-cloud creation works cleanly.
        mock.stdin_pw = Some("cloud-home-secret-123".into());
        let (_, cerrs, ccode) = run_with(
            &s(&[
                "create",
                "bob",
                "--storage=cowfs-cloud",
                "--tenant",
                "u42",
                "--signer-key",
                priv_path.to_str().unwrap(),
                "--password-stdin",
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(ccode, 0, "errs={cerrs:?}");
        assert_eq!(
            mock.last_create.as_ref().unwrap().signed_record.record.storage,
            HomedStorage::CowfsCloud {
                volume_id: "home:bob".into(),
                tenant: Some("u42".into()),
            }
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_plaintext_password_flag_reserved_names_bad_uids_and_weak_argon2() {
        let mut mock = MockHomed::new();

        // Plaintext --password disallowed.
        let (_, errs, code) =
            run_with(&s(&["create", "alice", "--password", "secret"]), &mut mock);
        assert_eq!(code, 2);
        assert!(errs[0].contains("disallowed"));

        // Reserved usernames rejected.
        for bad_user in ["root", "admin", "systemd-homed", "guest-1", "nobody", "wheel"] {
            let (_, _, c) = run_with(&s(&["create", bad_user]), &mut mock);
            assert_eq!(c, 2, "expected rejection for {bad_user}");
        }

        // Out-of-range UIDs rejected.
        for bad_uid in ["0", "1000", "60000", "60514"] {
            let (_, _, c) = run_with(&s(&["create", "alice", "--uid", bad_uid]), &mut mock);
            assert_eq!(c, 2, "expected rejection for uid={bad_uid}");
        }

        // Dangerous env vars rejected.
        for bad_env in ["LD_PRELOAD=/evil.so", "IFS=:", "BASH_ENV=/tmp/x"] {
            let (_, _, c) = run_with(&s(&["create", "alice", "--env", bad_env]), &mut mock);
            assert_eq!(c, 2, "expected rejection for env={bad_env}");
        }

        // Weak / out-of-bounds Argon2id parameters rejected before allocation.
        assert!(
            Argon2PhcParams {
                m_kib: 16_384,
                t: 1,
                p: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2PhcParams {
                m_kib: 47_104,
                t: 0,
                p: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2PhcParams {
                m_kib: 47_104,
                t: 11,
                p: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Argon2PhcParams {
                m_kib: 47_104,
                t: 1,
                p: 5
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn os_backend_uses_readonly_for_list_inspect_and_rdwr_for_mutating_ops() {
        let log = RefCell::new(Vec::<(u32, u32)>::new());
        let batch = |calls: &[abi::Call]| {
            let value = match calls {
                [abi::Call::Open { path, flags, .. }] => {
                    assert_eq!(path, HOMED_CTL_DEVICE);
                    assert_ne!(flags & abi::O_NOFOLLOW, 0);
                    log.borrow_mut().push((*flags, 0));
                    let stat = abi::Stat {
                        mode: abi::S_IFCHR | 0o666,
                        rdev: Some("homed-ctl".into()),
                        ..Default::default()
                    };
                    serde_json::json!({ "fd": 17, "stat": stat })
                }
                [
                    abi::Call::Ioctl {
                        fd: abi::FdRef::Fd(17),
                        request,
                        ..
                    },
                ] => {
                    log.borrow_mut().last_mut().unwrap().1 = *request;
                    match *request {
                        HOMED_IOC_LIST => serde_json::to_value(HomedListResp::default()).unwrap(),
                        HOMED_IOC_PASSWD => serde_json::to_value(HomedPasswdResp {
                            user_name: "alice".into(),
                            revision: 2,
                        })
                        .unwrap(),
                        HOMED_IOC_DEACTIVATE => serde_json::to_value(HomedDeactivateResp {
                            user_name: "alice".into(),
                            deactivated: true,
                        })
                        .unwrap(),
                        HOMED_IOC_REMOVE => serde_json::to_value(HomedRemoveResp {
                            user_name: "alice".into(),
                            removed_storage: false,
                        })
                        .unwrap(),
                        other => panic!("unexpected ioctl 0x{other:x}"),
                    }
                }
                [abi::Call::Close { fd: abi::FdRef::Fd(17) }] => Value::Null,
                other => panic!("unexpected call {other:?}"),
            };
            Ok(abi::Results {
                results: vec![abi::Return::Ok(value)],
            })
        };

        let mut backend = OsHomedBackend::with_batch(&batch);
        backend.list(&HomedListReq {}).unwrap();
        let signer = LoadedHomedSigner::generate().unwrap();
        let rec = HomedRecord {
            format: HOMED_RECORD_FORMAT.to_string(),
            version: HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid: 60001,
            gid: 60001,
            real_name: "Alice".into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: vec![],
            environment: vec![],
            quota_bytes: None,
            storage: HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "00000000-0000-4000-8000-000000000001".into(),
                luks_cipher: HOMED_LUKS_CIPHER.to_string(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            revision: 1,
            last_change_usec: 1,
            privileged_hash_sha384: "0".repeat(96),
        };
        let signed = signer.sign_record(rec, None).unwrap();
        backend
            .passwd(&HomedPasswdReq {
                user_name: "alice".into(),
                old_passphrase: "old".into(),
                new_passphrase: "new".into(),
                signed_record: signed,
            })
            .unwrap();
        backend
            .deactivate(&HomedDeactivateReq {
                user_name: "alice".into(),
            })
            .unwrap();
        backend
            .remove(&HomedRemoveReq {
                user_name: "alice".into(),
                purge_storage: false,
            })
            .unwrap();

        assert_eq!(
            *log.borrow(),
            vec![
                (abi::O_RDONLY | abi::O_NOFOLLOW, HOMED_IOC_LIST),
                (abi::O_RDWR | abi::O_NOFOLLOW, HOMED_IOC_PASSWD),
                (abi::O_RDWR | abi::O_NOFOLLOW, HOMED_IOC_DEACTIVATE),
                (abi::O_RDWR | abi::O_NOFOLLOW, HOMED_IOC_REMOVE),
            ]
        );
    }

    #[test]
    fn r2_h2_passwd_requires_root_even_with_signer_key() {
        let dir = temp_dir("os-homectl-r2-h2");
        let priv_path = dir.join("user-signer.private");
        let pub_path = dir.join("user-signer.pub.json");
        generate_signer_key_files(&priv_path, &pub_path, Some("r2-h2".into()), false).unwrap();

        let signer = load_signer_key(&priv_path).unwrap();
        let phc = hash_password_argon2id_random(
            b"old-secret-123",
            Argon2PhcParams {
                m_kib: 47_104,
                t: 1,
                p: 1,
            },
        )
        .unwrap();
        let priv_block = HomedPrivileged {
            hashed_password: vec![phc.to_string()],
        };
        let priv_hash = compute_privileged_hash_sha384(&priv_block).unwrap();
        let rec = HomedRecord {
            format: HOMED_RECORD_FORMAT.to_string(),
            version: HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid: 60001,
            gid: 60001,
            real_name: "Alice".into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: vec![],
            environment: vec![],
            quota_bytes: None,
            storage: HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "00000000-0000-4000-8000-000000000002".into(),
                luks_cipher: HOMED_LUKS_CIPHER.to_string(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            revision: 1,
            last_change_usec: 1,
            privileged_hash_sha384: priv_hash,
        };
        let signed = signer.sign_record(rec, Some(priv_block)).unwrap();

        let mut mock = MockHomed::new();
        mock.caller = "alice".into();
        mock.caller_uid = 60001;
        mock.stored = Some(signed);
        mock.stdin_pair = Some(("old-secret-123".into(), "new-secret-456".into()));

        // Non-root `homectl passwd` MUST fail both with and without `--signer-key`.
        for extra in [&[][..], &["--signer-key", priv_path.to_str().unwrap()][..]] {
            let mut argv = vec!["passwd"];
            argv.extend_from_slice(extra);
            argv.push("--password-stdin");
            let (_, errs, code) = run_with(&s(&argv), &mut mock);
            assert_eq!(code, 1);
            assert!(
                errs[0].contains("root privileges required")
                    && errs[0].contains("sudo homectl passwd alice"),
                "unexpected error: {errs:?}"
            );
            assert!(mock.last_passwd.is_none());
        }

        // Root (`uid == 0`) succeeds cleanly with the host signer key.
        mock.caller = "root".into();
        mock.caller_uid = 0;
        let (_, ok_errs, ok_code) = run_with(
            &s(&[
                "passwd",
                "alice",
                "--signer-key",
                priv_path.to_str().unwrap(),
                "--password-stdin",
                "--pbkdf-memory",
                "47104",
                "--pbkdf-force-iterations",
                "1",
                "--pbkdf-parallel",
                "1",
                "--json",
            ]),
            &mut mock,
        );
        assert_eq!(ok_code, 0, "errs={ok_errs:?}");
        let pw_req = mock.last_passwd.as_ref().expect("passwd ioctl issued");
        assert_eq!(pw_req.user_name, "alice");
        assert_eq!(pw_req.signed_record.record.revision, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_m29_install_staged_file_is_atomic_noreplace_and_keygen_rolls_back_on_pub_failure() {
        let dir = temp_dir("os-homectl-r2-m29");
        let existing = dir.join("existing.key");
        fs::write(&existing, b"keep-me").unwrap();
        let staged = stage_temp_file(&existing, b"overwrite-attempt", 0o600).unwrap();
        let err = install_staged_file(&staged, &existing, false).unwrap_err();
        assert!(err.contains("already exists"), "err={err}");
        assert!(!staged.exists(), "staged temp must be cleaned up on collision");
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");

        // When `pub_path` parent is a regular file (staging fails), `out_path` must not be left behind.
        let blocking_file = dir.join("not-a-dir");
        fs::write(&blocking_file, b"blocker").unwrap();
        let out_priv = dir.join("new.private");
        let bad_pub = blocking_file.join("new.pub.json");
        assert!(generate_signer_key_files(&out_priv, &bad_pub, None, false).is_err());
        assert!(!out_priv.exists(), "private key must not exist when pub staging fails");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h10_wasi_atomic_temp_create_uses_0600_creat_excl_nofollow_and_no_chmod() {
        let calls_seen = RefCell::new(Vec::<String>::new());
        let written = RefCell::new(Vec::<u8>::new());
        let batch = |calls: &[abi::Call]| {
            let mut out = Vec::new();
            for call in calls {
                match call {
                    abi::Call::Open {
                        path, flags, mode, ..
                    } => {
                        assert_eq!(path, "/var/lib/systemd/home/.local.private.tmp.deadbeef");
                        assert_eq!(
                            *flags,
                            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW
                        );
                        assert_eq!(*mode, 0o600);
                        calls_seen.borrow_mut().push("open".into());
                        out.push(abi::Return::Ok(serde_json::json!({ "fd": 42 })));
                    }
                    abi::Call::Pwrite {
                        fd: abi::FdRef::Fd(42),
                        index,
                        data,
                    } => {
                        assert_eq!(*index, 0);
                        written.borrow_mut().extend_from_slice(&data.0);
                        calls_seen.borrow_mut().push("pwrite".into());
                        out.push(abi::Return::Ok(
                            serde_json::json!({ "written": data.0.len() }),
                        ));
                    }
                    abi::Call::Close {
                        fd: abi::FdRef::Fd(42),
                    } => {
                        calls_seen.borrow_mut().push("close".into());
                        out.push(abi::Return::Ok(Value::Null));
                    }
                    other => panic!("unexpected call (must not chmod post-create!): {other:?}"),
                }
            }
            Ok(abi::Results { results: out })
        };

        let payload = b"secret-ml-dsa-87-seed";
        write_temp_file_via_batch(
            Path::new("/var/lib/systemd/home/.local.private.tmp.deadbeef"),
            payload,
            0o600,
            &batch,
        )
        .unwrap();
        assert_eq!(*calls_seen.borrow(), vec!["open", "pwrite", "close"]);
        assert_eq!(*written.borrow(), payload);
    }

    #[test]
    fn keygen_creates_private_parent_0700_and_avoids_orphan_on_pub_collision() {
        let dir = temp_dir("os-homectl-h10");
        let nested = dir.join("private-dir");
        let priv_path = nested.join("local.private");
        let pub_path = dir.join("existing.pub.json");
        fs::write(&pub_path, b"already-here").unwrap();

        // `!force` collision on pub_path must fail BEFORE writing priv_path.
        let err = generate_signer_key_files(&priv_path, &pub_path, None, false).unwrap_err();
        assert!(err.contains("already exists"), "err={err}");
        assert!(!priv_path.exists(), "must not leave orphaned private seed");

        // Fresh generation into nested parent creates 0700 dir and 0600 private key.
        let pub_path_fresh = nested.join("local.pub.json");
        generate_signer_key_files(&priv_path, &pub_path_fresh, None, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            let key_mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(key_mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_m10_force_keygen_fails_before_overwrite_when_backup_link_fails() {
        let dir = temp_dir("os-homectl-r4-m10");
        let priv_path = dir.join("signer.private");
        let pub_path = dir.join("signer.pub.json");
        fs::write(&priv_path, b"original-private-key").unwrap();
        fs::write(&pub_path, b"original-public-key").unwrap();

        // 1. Backup hard_link fails -> fail BEFORE overwriting `priv_path`, preserving prior key.
        let tmp_priv = stage_temp_file(&priv_path, b"new-private-key", 0o600).unwrap();
        let tmp_pub = stage_temp_file(&pub_path, b"new-public-key", 0o644).unwrap();
        let mut install_called = false;
        let err = publish_staged_keypair_with(
            &priv_path,
            &pub_path,
            &tmp_priv,
            &tmp_pub,
            true,
            |_src, _dst| Err(io::Error::new(io::ErrorKind::Unsupported, "hardlink unsupported")),
            |_src, _dst, _force| {
                install_called = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.contains("cannot back up existing private key"), "err={err}");
        assert!(!install_called, "must not overwrite priv_path if backup failed");
        assert_eq!(fs::read(&priv_path).unwrap(), b"original-private-key");
        assert_eq!(fs::read(&pub_path).unwrap(), b"original-public-key");
        assert!(!tmp_priv.exists() && !tmp_pub.exists());

        // 2. Backup succeeds, `pub_path` install fails -> original `priv_path` restored!
        let tmp_priv2 = stage_temp_file(&priv_path, b"new-private-key-2", 0o600).unwrap();
        let tmp_pub2 = stage_temp_file(&pub_path, b"new-public-key-2", 0o644).unwrap();
        let mut step = 0usize;
        let err2 = publish_staged_keypair_with(
            &priv_path,
            &pub_path,
            &tmp_priv2,
            &tmp_pub2,
            true,
            |src, dst| fs::hard_link(src, dst),
            |src, dst, f| {
                step += 1;
                if step == 1 {
                    install_staged_file(src, dst, f)
                } else {
                    let _ = fs::remove_file(src);
                    Err("simulated pub rename failure".into())
                }
            },
        )
        .unwrap_err();
        assert!(err2.contains("simulated pub rename failure"), "err2={err2}");
        assert_eq!(
            fs::read(&priv_path).unwrap(),
            b"original-private-key",
            "prior private key must be restored on pub_path install failure"
        );
        assert_eq!(fs::read(&pub_path).unwrap(), b"original-public-key");

        // 3. Fresh keygen (`!existed_before`) where `pub_path` fails -> newly created `priv_path` unlinked!
        let fresh_priv = dir.join("fresh.private");
        let fresh_pub = dir.join("fresh.pub.json");
        let tmp_fp = stage_temp_file(&fresh_priv, b"fresh-priv", 0o600).unwrap();
        let tmp_fpub = stage_temp_file(&fresh_pub, b"fresh-pub", 0o644).unwrap();
        let mut fstep = 0usize;
        let err3 = publish_staged_keypair_with(
            &fresh_priv,
            &fresh_pub,
            &tmp_fp,
            &tmp_fpub,
            true,
            |src, dst| fs::hard_link(src, dst),
            |src, dst, f| {
                fstep += 1;
                if fstep == 1 {
                    assert!(!f, "fresh install must use NOREPLACE even under --force");
                    install_staged_file(src, dst, f)
                } else {
                    let _ = fs::remove_file(src);
                    Err("simulated fresh pub failure".into())
                }
            },
        )
        .unwrap_err();
        assert!(err3.contains("simulated fresh pub failure"), "err3={err3}");
        assert!(!fresh_priv.exists(), "newly created private key must be unlinked on rollback");

        let _ = fs::remove_dir_all(&dir);
    }
}
