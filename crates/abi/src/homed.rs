//! Portable `systemd-homed` user record schema, deterministic transcript encoding, strict
//! identity validators, and `/dev/homed-ctl` JSON ioctl DTOs (Phase 4 #135).
//!
//! Uses instance-local `/dev/homed-ctl` (`0x5457_0501..=0x5457_050b`) so the frozen 74-variant
//! `abi::Call` syscall table remains unchanged. All verification runs with `ML-DSA-87` under
//! explicit FIPS 204 context [`SIGNING_DOMAIN_HOMED_RECORD_V1`].

use crate::boot::is_lower_hex_sha384;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Minimum dynamic UID/GID allocated to portable `systemd-homed` human accounts.
pub const HOMED_UID_MIN: u32 = 60001;
/// Maximum dynamic UID/GID allocated to portable `systemd-homed` human accounts (inclusive).
pub const HOMED_UID_MAX: u32 = 60513;

/// Canonical format discriminator embedded in [`HomedRecord::format`].
pub const HOMED_RECORD_FORMAT: &str = "os.homed.record";
/// Current schema version embedded in [`HomedRecord::version`].
pub const HOMED_RECORD_VERSION: u32 = 1;
/// Domain-separation context (`ctx = domain.as_bytes()`) and transcript prefix for `ML-DSA-87`.
pub const SIGNING_DOMAIN_HOMED_RECORD_V1: &str = "os.homed.user-record.v1";
/// Canonical domain prefix for [`encode_homed_privileged`] (hashed into `privileged_hash_sha384`).
pub const HOMED_PRIVILEGED_DOMAIN_V1: &str = "os.homed.privileged.v1";

/// Required signature algorithm identifier for `homed` user records and signer keys.
pub const HOMED_SIG_ALG_ML_DSA_87: &str = "ml-dsa-87";
/// FIPS 204 ML-DSA-87 encoded public key length in bytes.
pub const HOMED_ML_DSA_87_PK_LEN: usize = 2592;
/// FIPS 204 ML-DSA-87 encoded signature length in bytes.
pub const HOMED_ML_DSA_87_SIG_LEN: usize = 4627;

/// Required LUKS2 cipher for local `<user>.home` images.
pub const HOMED_LUKS_CIPHER: &str = "aes-xts-plain64";
/// Required LUKS2 volume key size in bytes (64 bytes = 512-bit AES-256-XTS).
pub const HOMED_LUKS_VOLUME_KEY_SIZE: u32 = 64;

/// Instance-local character device node for `homectl` control ioctls.
pub const HOMED_CTL_DEVICE: &str = "/dev/homed-ctl";
/// Dynamic read-only tmpfs projection directory for public userdb tables (zero secrets/hashes).
pub const HOMED_USERDB_DIR: &str = "/run/systemd/userdb";
/// Public dynamic `passwd` projection file (`0644 root:root`, password field always `x`).
pub const HOMED_USERDB_PASSWD: &str = "/run/systemd/userdb/passwd";
/// Public dynamic `group` projection file (`0644 root:root`, password field always `x`).
pub const HOMED_USERDB_GROUP: &str = "/run/systemd/userdb/group";

/// List known/active `homed` users (RO, any user; public fields only).
pub const HOMED_IOC_LIST: u32 = 0x5457_0501;
/// Inspect one `homed` user's public signed record (RO; `uid == 0` or matching active user).
pub const HOMED_IOC_INSPECT: u32 = 0x5457_0502;
/// Create a new `homed` user volume & signed identity (RW, live `uid == 0` only).
pub const HOMED_IOC_CREATE: u32 = 0x5457_0503;
/// Verify, unlock, and activate a `homed` user home (RW, live `uid == 0` only).
pub const HOMED_IOC_ACTIVATE: u32 = 0x5457_0504;
/// Commit, unmount, and deactivate an active `homed` user home (RW, live `uid == 0` only).
pub const HOMED_IOC_DEACTIVATE: u32 = 0x5457_0505;
/// Rotate passphrase and update signed `homed` record (RW, live `uid == 0` only).
pub const HOMED_IOC_PASSWD: u32 = 0x5457_0506;
/// Update a `homed` user's signed metadata with monotonic revision (RW, live `uid == 0` only).
pub const HOMED_IOC_UPDATE: u32 = 0x5457_0507;
/// Remove a `homed` user registration and optionally purge storage (RW, live `uid == 0` only).
pub const HOMED_IOC_REMOVE: u32 = 0x5457_0508;
/// Export a portable `<user>.home` image to a target path (RW, live `uid == 0` only).
pub const HOMED_IOC_EXPORT: u32 = 0x5457_0509;
/// Import a portable `<user>.home` image and verify its signer (RW, live `uid == 0` only).
pub const HOMED_IOC_IMPORT: u32 = 0x5457_050a;
/// Enroll a trusted `ML-DSA-87` `homed` signer public key in Stage 0 ESP (RW, live `uid == 0`).
pub const HOMED_IOC_ENROLL_SIGNER: u32 = 0x5457_050b;

/// Allowlisted canonical login shells permitted in [`HomedRecord::shell`].
pub const HOMED_ALLOWED_SHELLS: &[&str] = &[
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/osh",
    "/usr/bin/osh",
    "/bin/bash",
    "/usr/bin/bash",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/usr/bin/nologin",
    "/bin/false",
    "/usr/bin/false",
];

/// Reserved exact account/group names rejected for `homed` users (union of `kernel::accounts`,
/// Phase 1 `worker` reserved usernames, and POSIX system accounts per `#1291`).
pub const HOMED_RESERVED_NAMES: &[&str] = &[
    "root",
    "nobody",
    "exportd",
    "wheel",
    "nogroup",
    "guest",
    "admin",
    "administrator",
    "system",
    "sysadmin",
    "operator",
    "official",
    "support",
    "security",
    "daemon",
    "bin",
    "sys",
    "sync",
    "mail",
    "www-data",
    "sshd",
];

/// Reserved username prefixes rejected for `homed` users (`#1291`).
pub const HOMED_RESERVED_PREFIXES: &[&str] = &["root-", "guest-", "systemd-"];

/// Reserved system group names rejected in [`HomedRecord::member_of`] (`R2-M10`), while
/// permitting `"wheel"` and ordinary user groups.
pub const HOMED_RESERVED_GROUPS: &[&str] = &[
    "root",
    "shadow",
    "gshadow",
    "nobody",
    "nogroup",
    "exportd",
    "daemon",
    "bin",
    "sys",
    "sync",
    "mail",
    "www-data",
    "sshd",
    "adm",
    "disk",
    "kmem",
    "tty",
    "utmp",
    "operator",
    "system",
    "sysadmin",
    "security",
];

/// Maximum number of supplementary groups in [`HomedRecord::member_of`].
pub const MAX_HOMED_GROUPS: usize = 32;
/// Maximum number of environment entries in [`HomedRecord::environment`].
pub const MAX_HOMED_ENV_ENTRIES: usize = 128;
/// Maximum byte length of a single `KEY=VALUE` environment entry.
pub const MAX_HOMED_ENV_ENTRY_BYTES: usize = 4096;
/// Maximum number of password verifiers in [`HomedPrivileged::hashed_password`].
pub const MAX_HOMED_PASSWORD_HASHES: usize = 16;
/// Maximum byte length of a single PHC password verifier string.
pub const MAX_HOMED_PASSWORD_HASH_BYTES: usize = 512;

// ============================================================================
// Strict Validators
// ============================================================================

/// Returns `true` if `name` matches a reserved exact name or reserved prefix.
pub fn is_reserved_homed_name(name: &str) -> bool {
    HOMED_RESERVED_NAMES.contains(&name)
        || HOMED_RESERVED_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn valid_posix_account_syntax(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Strictly validate a `homed` username: POSIX `[a-z][a-z0-9_-]{0,31}` and not in the full
/// reserved-name/prefix set.
pub fn valid_homed_username(name: &str) -> bool {
    valid_posix_account_syntax(name) && !is_reserved_homed_name(name)
}

/// Returns `true` when `id` lies within the portable `homed` dynamic range `60001..=60513`.
pub const fn valid_homed_uid(id: u32) -> bool {
    id >= HOMED_UID_MIN && id <= HOMED_UID_MAX
}

/// Returns `true` when `shell` is one of the canonical allowlisted absolute shells.
pub fn valid_homed_shell(shell: &str) -> bool {
    !shell.contains('\0')
        && !shell.contains("..")
        && !shell.chars().any(char::is_control)
        && HOMED_ALLOWED_SHELLS.contains(&shell)
}

/// Validate a GECOS / display real name (bounded, no `:`, NUL, newlines, or control characters).
pub fn valid_homed_real_name(real_name: &str) -> bool {
    real_name.len() <= 128
        && !real_name.contains([':', '\0', '\r', '\n'])
        && !real_name.chars().any(char::is_control)
}

/// Validate a supplementary group name (`member_of` may include e.g. `wheel`, but rejects
/// reserved system groups such as `root`, `shadow`, `gshadow`, and `systemd-*` prefixes).
pub fn valid_homed_group_name(group: &str) -> bool {
    valid_posix_account_syntax(group)
        && !HOMED_RESERVED_GROUPS.contains(&group)
        && !HOMED_RESERVED_PREFIXES
            .iter()
            .any(|prefix| group.starts_with(prefix))
}

/// Volatile-zero every initialized byte of a secret `String` and clear it (zero-dependency
/// equivalent of `zeroize::Zeroize`).
fn wipe_secret_string(s: &mut String) {
    // SAFETY: Writing `0u8` over every initialized byte keeps the `String` valid UTF-8 before
    // `clear()`; `write_volatile` + `SeqCst` compiler fence prevent dead-store elimination.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
    s.clear();
}

/// Validate a lowercase RFC 4122 UUID (`8-4-4-4-12` lowercase hex), matching `os-luks2`.
pub fn valid_luks_uuid(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

/// Validate a single `KEY=VALUE` environment entry, rejecting NUL/newlines/control chars and
/// loader/shell injection variables (`LD_*`, `DYLD_*`, `IFS`, `ENV`, `BASH_ENV`, `BASH_FUNC_*`).
pub fn valid_homed_env_entry(entry: &str) -> bool {
    if entry.is_empty()
        || entry.len() > MAX_HOMED_ENV_ENTRY_BYTES
        || entry.contains(['\0', '\r', '\n'])
        || entry.chars().any(char::is_control)
    {
        return false;
    }
    let Some((key, _val)) = entry.split_once('=') else {
        return false;
    };
    let kb = key.as_bytes();
    if kb.is_empty()
        || kb.len() > 128
        || !(kb[0].is_ascii_alphabetic() || kb[0] == b'_')
        || !kb
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    !(upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("BASH_FUNC_")
        || matches!(upper.as_str(), "IFS" | "ENV" | "BASH_ENV"))
}

fn valid_tenant_id(tenant: &str) -> bool {
    !tenant.is_empty()
        && tenant.len() <= 128
        && tenant != "."
        && tenant != ".."
        && !tenant.contains("..")
        && tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_b64url_exact(s: &str, expected_len: usize, label: &str) -> Result<(), String> {
    let expected_b64_len = expected_len
        .checked_mul(4)
        .ok_or_else(|| format!("{label}: length overflow"))?
        .div_ceil(3);
    if s.len() != expected_b64_len {
        return Err(format!("{label}: invalid canonical base64url length"));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("{label}: invalid base64url characters"));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| format!("{label}: invalid base64url encoding"))?;
    if decoded.len() != expected_len || URL_SAFE_NO_PAD.encode(&decoded) != s {
        return Err(format!("{label}: non-canonical base64url encoding"));
    }
    Ok(())
}

// ============================================================================
// Portable `homed` Record Schema
// ============================================================================

/// Backing storage specification embedded inside a signed [`HomedRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HomedStorage {
    /// Local 512-bit AES-256-XTS LUKS2 encrypted image (`/home/<user>.home`).
    Luks2 {
        image_path: String,
        luks_uuid: String,
        luks_cipher: String,
        luks_volume_key_size: u32,
    },
    /// Zero-knowledge encrypted cloud `os-cowfs` volume (`home:<user>`).
    CowfsCloud {
        volume_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<String>,
    },
}

impl HomedStorage {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Luks2 { .. } => "luks2",
            Self::CowfsCloud { .. } => "cowfs_cloud",
        }
    }

    /// Validate storage parameters against canonical `user_name`.
    pub fn validate_for_user(&self, user_name: &str) -> Result<(), String> {
        match self {
            Self::Luks2 {
                image_path,
                luks_uuid,
                luks_cipher,
                luks_volume_key_size,
            } => {
                let expected_path = format!("/home/{user_name}.home");
                if image_path != &expected_path {
                    return Err(format!(
                        "luks2 image_path '{image_path}' must equal '{expected_path}'"
                    ));
                }
                if !valid_luks_uuid(luks_uuid) {
                    return Err(format!("invalid luks_uuid '{luks_uuid}'"));
                }
                if luks_cipher != HOMED_LUKS_CIPHER {
                    return Err(format!(
                        "unsupported luks_cipher '{luks_cipher}' (expected '{HOMED_LUKS_CIPHER}')"
                    ));
                }
                if *luks_volume_key_size != HOMED_LUKS_VOLUME_KEY_SIZE {
                    return Err(format!(
                        "unsupported luks_volume_key_size {luks_volume_key_size} (expected {HOMED_LUKS_VOLUME_KEY_SIZE})"
                    ));
                }
                Ok(())
            }
            Self::CowfsCloud { volume_id, tenant } => {
                let expected_vol = format!("home:{user_name}");
                if volume_id != &expected_vol {
                    return Err(format!(
                        "cowfs_cloud volume_id '{volume_id}' must equal '{expected_vol}'"
                    ));
                }
                if let Some(t) = tenant
                    && !valid_tenant_id(t)
                {
                    return Err(format!("invalid cowfs_cloud tenant '{t}'"));
                }
                Ok(())
            }
        }
    }
}

/// Public signed core of a portable `systemd-homed` user identity record.
///
/// Stored both in the unencrypted LUKS2 header token (without [`HomedPrivileged`]) and inside
/// the encrypted `~/.identity` file (`0600 root:root`, paired with [`HomedPrivileged`] whose
/// canonical SHA-384 digest is bound by `privileged_hash_sha384`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedRecord {
    pub format: String,
    pub version: u32,
    pub user_name: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub real_name: String,
    pub home_directory: String,
    pub shell: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_of: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    pub storage: HomedStorage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_pubkey_b64: Option<String>,
    pub revision: u64,
    pub last_change_usec: u64,
    pub privileged_hash_sha384: String,
}

impl HomedRecord {
    /// Strictly validate every field of this portable `homed` user record.
    pub fn validate(&self) -> Result<(), String> {
        if self.format != HOMED_RECORD_FORMAT {
            return Err(format!(
                "unsupported homed record format '{}' (expected '{HOMED_RECORD_FORMAT}')",
                self.format
            ));
        }
        if self.version != HOMED_RECORD_VERSION {
            return Err(format!(
                "unsupported homed record version {} (expected {HOMED_RECORD_VERSION})",
                self.version
            ));
        }
        if !valid_homed_username(&self.user_name) {
            return Err(format!("invalid or reserved homed user_name '{}'", self.user_name));
        }
        if !valid_homed_uid(self.uid) {
            return Err(format!(
                "homed uid {} outside permitted range {HOMED_UID_MIN}..={HOMED_UID_MAX}",
                self.uid
            ));
        }
        if !valid_homed_uid(self.gid) {
            return Err(format!(
                "homed gid {} outside permitted range {HOMED_UID_MIN}..={HOMED_UID_MAX}",
                self.gid
            ));
        }
        if !valid_homed_real_name(&self.real_name) {
            return Err("invalid homed real_name".into());
        }
        let expected_home = format!("/home/{}", self.user_name);
        if self.home_directory != expected_home {
            return Err(format!(
                "homed home_directory '{}' must equal '{expected_home}'",
                self.home_directory
            ));
        }
        if !valid_homed_shell(&self.shell) {
            return Err(format!("disallowed homed shell '{}'", self.shell));
        }
        if self.member_of.len() > MAX_HOMED_GROUPS {
            return Err(format!(
                "homed member_of exceeds maximum of {MAX_HOMED_GROUPS} groups"
            ));
        }
        let mut seen_groups = BTreeSet::new();
        for group in &self.member_of {
            if !valid_homed_group_name(group) {
                return Err(format!("invalid homed group name '{group}'"));
            }
            if !seen_groups.insert(group.as_str()) {
                return Err(format!("duplicate homed group '{group}' in member_of"));
            }
        }
        if self.environment.len() > MAX_HOMED_ENV_ENTRIES {
            return Err(format!(
                "homed environment exceeds maximum of {MAX_HOMED_ENV_ENTRIES} entries"
            ));
        }
        let mut seen_env_keys = BTreeSet::new();
        for entry in &self.environment {
            if !valid_homed_env_entry(entry) {
                return Err("invalid or forbidden homed environment entry".into());
            }
            let key = entry.split_once('=').map_or("", |(k, _)| k);
            if !seen_env_keys.insert(key) {
                return Err(format!("duplicate homed environment key '{key}'"));
            }
        }
        if let Some(q) = self.quota_bytes
            && q == 0
        {
            return Err("homed quota_bytes must be > 0 when specified".into());
        }
        self.storage.validate_for_user(&self.user_name)?;
        if let Some(ref pk) = self.pqc_pubkey_b64 {
            validate_b64url_exact(pk, HOMED_ML_DSA_87_PK_LEN, "pqc_pubkey_b64")?;
        }
        if !is_lower_hex_sha384(&self.privileged_hash_sha384) {
            return Err(
                "homed privileged_hash_sha384 must be a 96-character lowercase hex SHA-384 digest"
                    .into(),
            );
        }
        Ok(())
    }

    /// Encode the canonical signing transcript via [`encode_homed_record_transcript`].
    pub fn transcript(&self) -> Result<Vec<u8>, String> {
        encode_homed_record_transcript(self)
    }
}

/// Sensitive password-verifier section stored **exclusively** inside encrypted `~/.identity`
/// (`0600 root:root`), NEVER in unencrypted LUKS2 header tokens or `/run/systemd/userdb`.
///
/// Custom [`fmt::Debug`] strictly redacts every verifier string.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedPrivileged {
    pub hashed_password: Vec<String>,
}

impl HomedPrivileged {
    /// Validate basic structural bounds (Argon2id v19 parameter bounds are verified in `os-kernel`).
    pub fn validate(&self) -> Result<(), String> {
        if self.hashed_password.len() > MAX_HOMED_PASSWORD_HASHES {
            return Err(format!(
                "homed privileged hashed_password exceeds maximum of {MAX_HOMED_PASSWORD_HASHES}"
            ));
        }
        for hash in &self.hashed_password {
            if hash.is_empty()
                || hash.len() > MAX_HOMED_PASSWORD_HASH_BYTES
                || hash.contains('\0')
                || hash.chars().any(char::is_control)
            {
                return Err("invalid homed hashed_password entry".into());
            }
        }
        Ok(())
    }
}

impl fmt::Debug for HomedPrivileged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomedPrivileged")
            .field(
                "hashed_password",
                &format_args!("<redacted:{}>", self.hashed_password.len()),
            )
            .finish()
    }
}

impl Drop for HomedPrivileged {
    fn drop(&mut self) {
        for h in &mut self.hashed_password {
            wipe_secret_string(h);
        }
        self.hashed_password.clear();
    }
}

/// Detached `ML-DSA-87` signature over [`encode_homed_record_transcript`] under context
/// [`SIGNING_DOMAIN_HOMED_RECORD_V1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedSignature {
    pub alg: String,
    pub signer_key_id: String,
    pub sig_b64: String,
}

impl HomedSignature {
    /// Validate algorithm identifier, 96-hex lowercase `signer_key_id`, and canonical base64url
    /// `ML-DSA-87` signature length (4627 bytes).
    pub fn validate(&self) -> Result<(), String> {
        if self.alg != HOMED_SIG_ALG_ML_DSA_87 {
            return Err(format!(
                "unsupported homed signature alg '{}' (expected '{HOMED_SIG_ALG_ML_DSA_87}')",
                self.alg
            ));
        }
        if !is_lower_hex_sha384(&self.signer_key_id) {
            return Err(
                "homed signer_key_id must be a 96-character lowercase hex SHA-384 key id".into(),
            );
        }
        validate_b64url_exact(&self.sig_b64, HOMED_ML_DSA_87_SIG_LEN, "sig_b64")
    }
}

/// Signed `systemd-homed` identity envelope.
///
/// `privileged` is `None` in unencrypted LUKS2 header tokens and public inspections, and `Some`
/// inside encrypted `~/.identity` (`0600 root:root`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHomedRecord {
    pub record: HomedRecord,
    pub signature: HomedSignature,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged: Option<HomedPrivileged>,
}

impl SignedHomedRecord {
    /// Strictly validate structure of `record`, `signature`, and optional `privileged`.
    pub fn validate(&self) -> Result<(), String> {
        self.record.validate()?;
        self.signature.validate()?;
        if let Some(ref priv_rec) = self.privileged {
            priv_rec.validate()?;
        }
        Ok(())
    }

    /// Return a secret-free clone (`privileged: None`) safe for LUKS2 header tokens.
    pub fn without_privileged(&self) -> Self {
        Self {
            record: self.record.clone(),
            signature: self.signature.clone(),
            privileged: None,
        }
    }
}

// ============================================================================
// Deterministic Length-Prefixed Transcript Encoding (`u32_be`, matches `pqc_common::encode_fields`)
// ============================================================================

fn encode_fields_u32_be(fields: &[&[u8]]) -> Result<Vec<u8>, String> {
    let count =
        u32::try_from(fields.len()).map_err(|_| "transcript field count overflow".to_string())?;
    let mut total: usize = 4;
    for field in fields {
        let _ =
            u32::try_from(field.len()).map_err(|_| "transcript field length overflow".to_string())?;
        total = total
            .checked_add(4)
            .and_then(|n| n.checked_add(field.len()))
            .ok_or_else(|| "transcript total length overflow".to_string())?;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

fn encode_str_list(items: &[String]) -> Result<Vec<u8>, String> {
    let refs: Vec<&[u8]> = items.iter().map(String::as_bytes).collect();
    encode_fields_u32_be(&refs)
}

fn encode_opt_str(val: Option<&str>) -> Result<Vec<u8>, String> {
    match val {
        None => encode_fields_u32_be(&[b"0"]),
        Some(s) => encode_fields_u32_be(&[b"1", s.as_bytes()]),
    }
}

fn encode_opt_u64(val: Option<u64>) -> Vec<u8> {
    match val {
        None => vec![0u8],
        Some(n) => {
            let mut buf = Vec::with_capacity(9);
            buf.push(1u8);
            buf.extend_from_slice(&n.to_be_bytes());
            buf
        }
    }
}

/// Canonically encode [`HomedPrivileged`] with `u32_be` length-prefixed framing so its SHA-384
/// digest can be bound in [`HomedRecord::privileged_hash_sha384`] independently of JSON spacing.
pub fn encode_homed_privileged(privileged: &HomedPrivileged) -> Result<Vec<u8>, String> {
    privileged.validate()?;
    let hashes = encode_str_list(&privileged.hashed_password)?;
    encode_fields_u32_be(&[HOMED_PRIVILEGED_DOMAIN_V1.as_bytes(), b"1", &hashes])
}

/// Encode the canonical, deterministic signing transcript for a [`HomedRecord`] using `u32_be`
/// length-prefixed framing (`u32_be(count) || (u32_be(len) || field)*`, byte-compatible with
/// `pqc_common::encode_fields`) with **zero** reliance on `serde_json` map ordering.
///
/// Validates `record` first so malformed records cannot be signed or verified.
pub fn encode_homed_record_transcript(record: &HomedRecord) -> Result<Vec<u8>, String> {
    record.validate()?;
    let uid_be = record.uid.to_be_bytes();
    let gid_be = record.gid.to_be_bytes();
    let member_of_enc = encode_str_list(&record.member_of)?;
    let env_enc = encode_str_list(&record.environment)?;
    let quota_enc = encode_opt_u64(record.quota_bytes);
    let storage_enc = match &record.storage {
        HomedStorage::Luks2 {
            image_path,
            luks_uuid,
            luks_cipher,
            luks_volume_key_size,
        } => {
            let key_size_be = luks_volume_key_size.to_be_bytes();
            encode_fields_u32_be(&[
                b"luks2",
                image_path.as_bytes(),
                luks_uuid.as_bytes(),
                luks_cipher.as_bytes(),
                &key_size_be,
            ])?
        }
        HomedStorage::CowfsCloud { volume_id, tenant } => {
            let tenant_enc = encode_opt_str(tenant.as_deref())?;
            encode_fields_u32_be(&[b"cowfs_cloud", volume_id.as_bytes(), &tenant_enc])?
        }
    };
    let pubkey_enc = encode_opt_str(record.pqc_pubkey_b64.as_deref())?;
    let rev_be = record.revision.to_be_bytes();
    let last_change_be = record.last_change_usec.to_be_bytes();

    encode_fields_u32_be(&[
        SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
        b"1",
        record.format.as_bytes(),
        record.user_name.as_bytes(),
        &uid_be,
        &gid_be,
        record.real_name.as_bytes(),
        record.home_directory.as_bytes(),
        record.shell.as_bytes(),
        &member_of_enc,
        &env_enc,
        &quota_enc,
        &storage_enc,
        &pubkey_enc,
        &rev_be,
        &last_change_be,
        record.privileged_hash_sha384.as_bytes(),
    ])
}

// ============================================================================
// Trusted `homed` Signer Key Record & `/dev/homed-ctl` Ioctl DTOs
// ============================================================================

/// Trusted `ML-DSA-87` `homed` record signer public key stored under RO `/etc/os/homed-keys/*.json`
/// or Stage 0 ESP `/boot/homed-keys/*.json` (pinned by SHA-384 in `LockedBootPolicy`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedSignerKey {
    pub key_id: String,
    pub alg: String,
    pub public_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

impl HomedSignerKey {
    pub fn validate(&self) -> Result<(), String> {
        if !is_lower_hex_sha384(&self.key_id) {
            return Err("homed signer key_id must be a 96-character lowercase hex SHA-384".into());
        }
        if self.alg != HOMED_SIG_ALG_ML_DSA_87 {
            return Err(format!(
                "unsupported homed signer alg '{}' (expected '{HOMED_SIG_ALG_ML_DSA_87}')",
                self.alg
            ));
        }
        validate_b64url_exact(
            &self.public_key_b64,
            HOMED_ML_DSA_87_PK_LEN,
            "public_key_b64",
        )?;
        if let Some(ref lbl) = self.label
            && (lbl.is_empty()
                || lbl.len() > 128
                || lbl.contains('\0')
                || lbl.chars().any(char::is_control))
        {
            return Err("invalid homed signer label".into());
        }
        Ok(())
    }
}

/// Activation state of a `homed` user account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HomedUserState {
    Inactive,
    Active,
}

/// Public summary of a known `homed` user account (never contains secrets/hashes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedUserSummary {
    pub user_name: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub real_name: String,
    pub home_directory: String,
    pub shell: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_of: Vec<String>,
    pub storage_kind: String,
    pub state: HomedUserState,
    pub revision: u64,
    pub signer_key_id: String,
}

/// Request payload for [`HOMED_IOC_LIST`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedListReq {}

/// Response payload for [`HOMED_IOC_LIST`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedListResp {
    #[serde(default)]
    pub users: Vec<HomedUserSummary>,
}

/// Request payload for [`HOMED_IOC_INSPECT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedInspectReq {
    pub user_name: String,
}

/// Response payload for [`HOMED_IOC_INSPECT`] (public record + signature only; never hashes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedInspectResp {
    pub record: HomedRecord,
    pub signature: HomedSignature,
    pub state: HomedUserState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_mount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapper_name: Option<String>,
}

/// Request payload for [`HOMED_IOC_CREATE`]. Redacts `passphrase` and password hashes in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedCreateReq {
    pub signed_record: SignedHomedRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_size_bytes: Option<u64>,
    #[serde(default)]
    pub activate: bool,
}

impl fmt::Debug for HomedCreateReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomedCreateReq")
            .field("signed_record", &self.signed_record)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("image_size_bytes", &self.image_size_bytes)
            .field("activate", &self.activate)
            .finish()
    }
}

impl Drop for HomedCreateReq {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.passphrase {
            wipe_secret_string(pw);
        }
    }
}

/// Response payload for [`HOMED_IOC_CREATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedCreateResp {
    pub user: HomedUserSummary,
}

/// Request payload for [`HOMED_IOC_ACTIVATE`]. Redacts `passphrase` in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedActivateReq {
    pub user_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

impl fmt::Debug for HomedActivateReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomedActivateReq")
            .field("user_name", &self.user_name)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for HomedActivateReq {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.passphrase {
            wipe_secret_string(pw);
        }
    }
}

/// Response payload for [`HOMED_IOC_ACTIVATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedActivateResp {
    pub user: HomedUserSummary,
    pub mount_point: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapper_name: Option<String>,
}

/// Request payload for [`HOMED_IOC_DEACTIVATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedDeactivateReq {
    pub user_name: String,
}

/// Response payload for [`HOMED_IOC_DEACTIVATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedDeactivateResp {
    pub user_name: String,
    pub deactivated: bool,
}

/// Request payload for [`HOMED_IOC_PASSWD`]. Redacts passphrases and password hashes in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedPasswdReq {
    pub user_name: String,
    pub old_passphrase: String,
    pub new_passphrase: String,
    pub signed_record: SignedHomedRecord,
}

impl fmt::Debug for HomedPasswdReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomedPasswdReq")
            .field("user_name", &self.user_name)
            .field("old_passphrase", &"<redacted>")
            .field("new_passphrase", &"<redacted>")
            .field("signed_record", &self.signed_record)
            .finish()
    }
}

impl Drop for HomedPasswdReq {
    fn drop(&mut self) {
        wipe_secret_string(&mut self.old_passphrase);
        wipe_secret_string(&mut self.new_passphrase);
    }
}

/// Response payload for [`HOMED_IOC_PASSWD`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedPasswdResp {
    pub user_name: String,
    pub revision: u64,
}

/// Request payload for [`HOMED_IOC_UPDATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedUpdateReq {
    pub signed_record: SignedHomedRecord,
}

/// Response payload for [`HOMED_IOC_UPDATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedUpdateResp {
    pub user: HomedUserSummary,
}

/// Request payload for [`HOMED_IOC_REMOVE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedRemoveReq {
    pub user_name: String,
    #[serde(default)]
    pub purge_storage: bool,
}

/// Response payload for [`HOMED_IOC_REMOVE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedRemoveResp {
    pub user_name: String,
    pub removed_storage: bool,
}

/// Request payload for [`HOMED_IOC_EXPORT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedExportReq {
    pub user_name: String,
    pub dest_path: String,
}

/// Response payload for [`HOMED_IOC_EXPORT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedExportResp {
    pub user_name: String,
    pub dest_path: String,
    pub bytes_written: u64,
    pub sha384: String,
}

/// Request payload for [`HOMED_IOC_IMPORT`]. Redacts `passphrase` in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedImportReq {
    pub src_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub activate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

impl fmt::Debug for HomedImportReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomedImportReq")
            .field("src_path", &self.src_path)
            .field("overwrite", &self.overwrite)
            .field("activate", &self.activate)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for HomedImportReq {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.passphrase {
            wipe_secret_string(pw);
        }
    }
}

/// Response payload for [`HOMED_IOC_IMPORT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedImportResp {
    pub user: HomedUserSummary,
}

/// Request payload for [`HOMED_IOC_ENROLL_SIGNER`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedEnrollSignerReq {
    pub signer: HomedSignerKey,
}

/// Response payload for [`HOMED_IOC_ENROLL_SIGNER`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomedEnrollSignerResp {
    pub key_id: String,
    pub path: String,
    pub sha384: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> HomedRecord {
        HomedRecord {
            format: HOMED_RECORD_FORMAT.into(),
            version: HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid: HOMED_UID_MIN,
            gid: HOMED_UID_MIN,
            real_name: "Alice Example".into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: vec!["wheel".into()],
            environment: vec!["LANG=C.UTF-8".into(), "EDITOR=nano".into()],
            quota_bytes: Some(1024 * 1024 * 512),
            storage: HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
                luks_cipher: HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: Some(URL_SAFE_NO_PAD.encode(vec![0x42u8; HOMED_ML_DSA_87_PK_LEN])),
            revision: 1,
            last_change_usec: 1_700_000_000_000_000,
            privileged_hash_sha384: "a".repeat(96),
        }
    }

    fn sample_sig() -> HomedSignature {
        HomedSignature {
            alg: HOMED_SIG_ALG_ML_DSA_87.into(),
            signer_key_id: "b".repeat(96),
            sig_b64: URL_SAFE_NO_PAD.encode(vec![0x11u8; HOMED_ML_DSA_87_SIG_LEN]),
        }
    }

    #[test]
    fn constants_and_ioctl_numbers_match_contract() {
        assert_eq!(HOMED_UID_MIN, 60001);
        assert_eq!(HOMED_UID_MAX, 60513);
        assert_eq!(HOMED_RECORD_FORMAT, "os.homed.record");
        assert_eq!(HOMED_RECORD_VERSION, 1);
        assert_eq!(SIGNING_DOMAIN_HOMED_RECORD_V1, "os.homed.user-record.v1");
        assert_eq!(HOMED_CTL_DEVICE, "/dev/homed-ctl");
        assert_eq!(HOMED_USERDB_DIR, "/run/systemd/userdb");
        assert_eq!(HOMED_USERDB_PASSWD, "/run/systemd/userdb/passwd");
        assert_eq!(HOMED_USERDB_GROUP, "/run/systemd/userdb/group");
        assert_eq!(HOMED_IOC_LIST, 0x5457_0501);
        assert_eq!(HOMED_IOC_INSPECT, 0x5457_0502);
        assert_eq!(HOMED_IOC_CREATE, 0x5457_0503);
        assert_eq!(HOMED_IOC_ACTIVATE, 0x5457_0504);
        assert_eq!(HOMED_IOC_DEACTIVATE, 0x5457_0505);
        assert_eq!(HOMED_IOC_PASSWD, 0x5457_0506);
        assert_eq!(HOMED_IOC_UPDATE, 0x5457_0507);
        assert_eq!(HOMED_IOC_REMOVE, 0x5457_0508);
        assert_eq!(HOMED_IOC_EXPORT, 0x5457_0509);
        assert_eq!(HOMED_IOC_IMPORT, 0x5457_050a);
        assert_eq!(HOMED_IOC_ENROLL_SIGNER, 0x5457_050b);
    }

    #[test]
    fn username_validator_enforces_posix_and_all_reserved_names() {
        for good in ["alice", "bob_1", "carol-dev", "a", "user", &"u".repeat(32)] {
            assert!(valid_homed_username(good), "expected valid: {good:?}");
        }
        for bad in [
            "",
            "Alice",
            "1alice",
            "_alice",
            "-alice",
            "a:b",
            "a.b",
            "a b",
            "a/b",
            &"u".repeat(33),
            // kernel::accounts
            "root",
            "root-admin",
            "root-1",
            "nobody",
            "exportd",
            "wheel",
            "nogroup",
            "guest",
            "guest-0",
            // Phase 1 worker reserved
            "admin",
            "administrator",
            "system",
            "sysadmin",
            "operator",
            "official",
            "support",
            "security",
            // POSIX system accounts
            "systemd-network",
            "systemd-homed",
            "daemon",
            "bin",
            "sys",
            "sync",
            "mail",
            "www-data",
            "sshd",
        ] {
            assert!(!valid_homed_username(bad), "expected rejected: {bad:?}");
        }
    }

    #[test]
    fn record_validation_rejects_every_policy_violation() {
        let base = sample_record();
        base.validate().unwrap();

        let mut cloud = base.clone();
        cloud.storage = HomedStorage::CowfsCloud {
            volume_id: "home:alice".into(),
            tenant: Some("u12345".into()),
        };
        cloud.validate().unwrap();

        let mut bad = base.clone();
        bad.format = "other".into();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.version = 2;
        assert!(bad.validate().is_err());

        for bad_uid in [0, 998, 1000, 60000, 60514, 65534] {
            let mut r = base.clone();
            r.uid = bad_uid;
            assert!(r.validate().is_err(), "uid {bad_uid}");
            let mut r2 = base.clone();
            r2.gid = bad_uid;
            assert!(r2.validate().is_err(), "gid {bad_uid}");
        }
        let mut max_uid = base.clone();
        max_uid.uid = HOMED_UID_MAX;
        max_uid.gid = HOMED_UID_MAX;
        max_uid.validate().unwrap();

        let mut bad = base.clone();
        bad.home_directory = "/home/bob".into();
        assert!(bad.validate().is_err());

        for bad_shell in [
            "/tmp/evil",
            "sh",
            "/bin/../bin/sh",
            "/bin/sh\n",
            "/bin/sh\0",
            "/usr/local/bin/zsh",
        ] {
            let mut r = base.clone();
            r.shell = bad_shell.into();
            assert!(r.validate().is_err(), "shell {bad_shell:?}");
        }

        let mut bad = base.clone();
        bad.real_name = "Alice:Evil".into();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.member_of = vec!["wheel".into(), "wheel".into()];
        assert!(bad.validate().is_err());

        for bad_env in [
            "NOEQUALS",
            "=val",
            "1KEY=val",
            "LD_PRELOAD=/tmp/x.so",
            "ld_library_path=/tmp",
            "DYLD_INSERT_LIBRARIES=/tmp/x",
            "IFS=:",
            "ENV=/tmp/rc",
            "BASH_ENV=/tmp/rc",
            "BASH_FUNC_foo%%=() { :; }",
            "FOO=bar\nbaz",
            "FOO=bar\0baz",
            "FOO=bar\rbaz",
        ] {
            let mut r = base.clone();
            r.environment = vec![bad_env.into()];
            assert!(r.validate().is_err(), "env {bad_env:?}");
        }

        let mut dup_env = base.clone();
        dup_env.environment = vec!["FOO=1".into(), "FOO=2".into()];
        assert!(dup_env.validate().is_err());

        let mut bad = base.clone();
        bad.storage = HomedStorage::Luks2 {
            image_path: "/home/bob.home".into(),
            luks_uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            luks_cipher: HOMED_LUKS_CIPHER.into(),
            luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
        };
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.storage = HomedStorage::Luks2 {
            image_path: "/home/alice.home".into(),
            luks_uuid: "550E8400-E29B-41D4-A716-446655440000".into(), // uppercase rejected
            luks_cipher: HOMED_LUKS_CIPHER.into(),
            luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
        };
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.storage = HomedStorage::Luks2 {
            image_path: "/home/alice.home".into(),
            luks_uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            luks_cipher: "aes-cbc-essiv:sha256".into(),
            luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
        };
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.storage = HomedStorage::Luks2 {
            image_path: "/home/alice.home".into(),
            luks_uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            luks_cipher: HOMED_LUKS_CIPHER.into(),
            luks_volume_key_size: 32,
        };
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.storage = HomedStorage::CowfsCloud {
            volume_id: "home:bob".into(),
            tenant: None,
        };
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.privileged_hash_sha384 = "A".repeat(96);
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.quota_bytes = Some(0);
        assert!(bad.validate().is_err());

        let mut bad = base;
        bad.pqc_pubkey_b64 = Some(URL_SAFE_NO_PAD.encode([0u8; 32]));
        assert!(bad.validate().is_err());
    }

    #[test]
    fn transcript_is_deterministic_framed_and_sensitive_to_every_field() {
        let base = sample_record();
        let t0 = encode_homed_record_transcript(&base).unwrap();
        assert_eq!(t0, base.transcript().unwrap());

        // Exact u32_be field-count header (17 fields) and leading domain frame.
        assert_eq!(u32::from_be_bytes(t0[0..4].try_into().unwrap()), 17);
        let dom_len = u32::from_be_bytes(t0[4..8].try_into().unwrap()) as usize;
        assert_eq!(&t0[8..8 + dom_len], SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes());

        // Mutating every single field produces a distinct transcript.
        let mut variants: Vec<HomedRecord> = Vec::new();
        {
            let mut r = base.clone();
            r.user_name = "bob".into();
            r.home_directory = "/home/bob".into();
            r.storage = HomedStorage::Luks2 {
                image_path: "/home/bob.home".into(),
                luks_uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
                luks_cipher: HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            };
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.uid += 1;
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.gid += 1;
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.real_name = "Alice B".into();
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.shell = "/usr/bin/sh".into();
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.member_of.clear();
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.environment.reverse();
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.quota_bytes = None;
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.storage = HomedStorage::CowfsCloud {
                volume_id: "home:alice".into(),
                tenant: None,
            };
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.pqc_pubkey_b64 = None;
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.revision = 2;
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.last_change_usec += 1;
            variants.push(r);
        }
        {
            let mut r = base.clone();
            r.privileged_hash_sha384 = "c".repeat(96);
            variants.push(r);
        }
        for (idx, v) in variants.iter().enumerate() {
            assert_ne!(
                encode_homed_record_transcript(v).unwrap(),
                t0,
                "variant {idx} collided with base transcript"
            );
        }

        // Privileged encoding distinguishes hash slices cleanly without delimiter ambiguity.
        let p1 = HomedPrivileged {
            hashed_password: vec!["$argon2id$a".into(), "b".into()],
        };
        let p2 = HomedPrivileged {
            hashed_password: vec!["$argon2id$ab".into()],
        };
        assert_ne!(
            encode_homed_privileged(&p1).unwrap(),
            encode_homed_privileged(&p2).unwrap()
        );
    }

    #[test]
    fn debug_redacts_secrets_and_dtos_deny_unknown_fields() {
        let secret_hash = "$argon2id$v=19$m=47104,t=1,p=1$SUPER_SECRET_HASH";
        let secret_pw = "ULTRA_SECRET_PASSPHRASE_1";
        let secret_pw2 = "ULTRA_SECRET_PASSPHRASE_2";

        let signed = SignedHomedRecord {
            record: sample_record(),
            signature: sample_sig(),
            privileged: Some(HomedPrivileged {
                hashed_password: vec![secret_hash.into()],
            }),
        };
        signed.validate().unwrap();
        let stripped = signed.without_privileged();
        assert!(stripped.privileged.is_none());
        let stripped_json = serde_json::to_string(&stripped).unwrap();
        assert!(!stripped_json.contains("privileged\":"));
        assert!(!stripped_json.contains(secret_hash));

        let create_req = HomedCreateReq {
            signed_record: signed.clone(),
            passphrase: Some(secret_pw.into()),
            image_size_bytes: Some(64 * 1024 * 1024),
            activate: true,
        };
        let act_req = HomedActivateReq {
            user_name: "alice".into(),
            passphrase: Some(secret_pw.into()),
        };
        let pw_req = HomedPasswdReq {
            user_name: "alice".into(),
            old_passphrase: secret_pw.into(),
            new_passphrase: secret_pw2.into(),
            signed_record: signed.clone(),
        };
        let imp_req = HomedImportReq {
            src_path: "/tmp/alice.home".into(),
            overwrite: false,
            activate: true,
            passphrase: Some(secret_pw.into()),
        };

        for dbg in [
            format!("{signed:?}"),
            format!("{create_req:?}"),
            format!("{act_req:?}"),
            format!("{pw_req:?}"),
            format!("{imp_req:?}"),
        ] {
            assert!(dbg.contains("<redacted"), "missing redaction marker in {dbg}");
            assert!(!dbg.contains(secret_hash), "leaked hash in {dbg}");
            assert!(!dbg.contains(secret_pw), "leaked pw in {dbg}");
            assert!(!dbg.contains(secret_pw2), "leaked pw2 in {dbg}");
        }

        // Round-trip signer key and deny_unknown_fields across ioctl DTOs.
        let signer = HomedSignerKey {
            key_id: "d".repeat(96),
            alg: HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: URL_SAFE_NO_PAD.encode(vec![0x77u8; HOMED_ML_DSA_87_PK_LEN]),
            label: Some("host-local".into()),
            revoked: false,
        };
        signer.validate().unwrap();
        let enroll = HomedEnrollSignerReq { signer };
        assert_eq!(
            serde_json::from_str::<HomedEnrollSignerReq>(&serde_json::to_string(&enroll).unwrap())
                .unwrap(),
            enroll
        );

        assert!(serde_json::from_str::<HomedListReq>(r#"{"extra":1}"#).is_err());
        assert!(
            serde_json::from_str::<HomedInspectReq>(r#"{"user_name":"alice","extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<HomedDeactivateReq>(r#"{"user_name":"alice","extra":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<HomedRemoveReq>(r#"{"user_name":"alice","extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<HomedExportReq>(
                r#"{"user_name":"alice","dest_path":"/tmp/a","extra":1}"#
            )
            .is_err()
        );
        let mut sv = serde_json::to_value(&signed).unwrap();
        sv["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SignedHomedRecord>(sv).is_err());
    }

    #[test]
    fn reserved_system_groups_rejected_and_secret_drop_wipes() {
        // R2-M10: reserved system groups & prefixes forbidden in `member_of`, `wheel`/user ok.
        assert!(valid_homed_group_name("wheel"));
        assert!(valid_homed_group_name("devs"));
        assert!(valid_homed_group_name("alice"));
        for forbidden in [
            "root",
            "shadow",
            "gshadow",
            "daemon",
            "exportd",
            "nobody",
            "nogroup",
            "systemd-journal",
            "systemd-network",
            "root-admin",
            "guest-0",
        ] {
            assert!(
                !valid_homed_group_name(forbidden),
                "expected forbidden group '{forbidden}'"
            );
            let mut rec = sample_record();
            rec.member_of = vec![forbidden.into()];
            assert!(
                rec.validate().is_err(),
                "HomedRecord::validate must reject member_of=['{forbidden}']"
            );
        }

        // R2-L6: `wipe_secret_string` zeroes backing bytes and clears length; Drop compiles on all DTOs.
        let mut s = String::from("top-secret-password");
        wipe_secret_string(&mut s);
        assert!(s.is_empty());
        assert!(std::mem::needs_drop::<HomedPrivileged>());
        assert!(std::mem::needs_drop::<HomedCreateReq>());
        assert!(std::mem::needs_drop::<HomedActivateReq>());
        assert!(std::mem::needs_drop::<HomedPasswdReq>());
        assert!(std::mem::needs_drop::<HomedImportReq>());
    }
}
