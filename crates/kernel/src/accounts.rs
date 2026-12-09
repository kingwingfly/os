//! 100% local OS account, group, shadow password, and sudoers policy engine (`#57` `L3d`,
//! Contract v2 §1, §2.4).
//!
//! OS identity lives exclusively in `/etc/passwd`, `/etc/group`, `/etc/shadow`, and `/etc/sudoers`
//! inside the instance's local `os-cowfs` root volume. There is NO OS-level `issuer`, NO
//! `/etc/os/principals`, and NO cross-instance `(issuer, subject)` UID federation.
//!
//! All mutations write to a uniquely named temporary file under `/etc` with exact ownership and
//! mode (`0644` for `passwd`/`group`, `0600` for `shadow`, `0440` for `sudoers`) before atomically
//! `rename()`ing over the target so crashes never corrupt `/etc/*`.

use abi::{Creds, Errno, Error};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use os_core::permissions::Identity;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const PASSWD_PATH: &str = "/etc/passwd";
pub const GROUP_PATH: &str = "/etc/group";
pub const SHADOW_PATH: &str = "/etc/shadow";
pub const SUDOERS_PATH: &str = "/etc/sudoers";

pub const PASSWD_MODE: u16 = 0o644;
pub const GROUP_MODE: u16 = 0o644;
pub const SHADOW_MODE: u16 = 0o600;
pub const SUDOERS_MODE: u16 = 0o440;

/// Local `sudo` credential timestamp grace window (5 minutes).
pub const SUDO_TIMESTAMP_TTL_SECS: u64 = 300;

/// Default Argon2id memory cost in KiB (`64 MiB`) for newly hashed `/etc/shadow` passwords.
pub const ARGON2_DEFAULT_M_COST: u32 = 65_536;
/// Default Argon2id time cost (iterations) for newly hashed `/etc/shadow` passwords.
pub const ARGON2_DEFAULT_T_COST: u32 = 3;
/// Default Argon2id parallelism (lanes) for newly hashed `/etc/shadow` passwords.
pub const ARGON2_DEFAULT_P_COST: u32 = 1;
/// Minimum accepted Argon2id memory cost in KiB (`46 MiB`) during verification (downgrade floor).
pub const ARGON2_MIN_M_COST: u32 = 47_104;
/// Maximum accepted Argon2id memory cost in KiB (`256 MiB`) during verification (OOM guard).
pub const ARGON2_MAX_M_COST: u32 = 262_144;
/// Minimum accepted Argon2id time cost during verification.
pub const ARGON2_MIN_T_COST: u32 = 1;
/// Maximum accepted Argon2id time cost during verification (CPU DoS guard).
pub const ARGON2_MAX_T_COST: u32 = 10;
/// Minimum accepted Argon2id parallelism during verification.
pub const ARGON2_MIN_P_COST: u32 = 1;
/// Maximum accepted Argon2id parallelism during verification.
pub const ARGON2_MAX_P_COST: u32 = 4;
/// Required Argon2id derived hash length in bytes (`256` bits).
pub const ARGON2_OUTPUT_LEN: usize = 32;
/// Minimum accepted Argon2id salt length in bytes (`128` bits).
pub const ARGON2_MIN_SALT_LEN: usize = 16;
/// Maximum accepted Argon2id salt length in bytes.
pub const ARGON2_MAX_SALT_LEN: usize = 64;
/// Maximum accepted encoded PHC hash string length in bytes (checked before parsing/allocation).
const MAX_PHC_HASH_LEN: usize = 256;

/// Minimum character length for ordinary passwords unless `force` / `short_password` is set.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Maximum password length in bytes.
/// The upper half of the ID space names remote accounts in export ACLs.
pub const RELAY_ID_BASE: u32 = 1 << 31;

pub const MAX_PASSWORD_BYTES: usize = 512;

/// First dynamically allocated local user/group ID.
pub const MIN_LOCAL_ID: u32 = 1000;
/// Default primary group ID for `wheel`.
pub const WHEEL_GID: u32 = 10;

/// Default initial `/etc/passwd` contents for a freshly seeded root-only local `os-cowfs` root.
///
/// Human accounts are provisioned dynamically via `systemd-homed` (`60001..=60513`) and projected
/// read-only into `/run/systemd/userdb/passwd` rather than pre-creating `user:1000`.
pub const DEFAULT_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

/// Default initial `/etc/group` contents for a freshly seeded root-only local `os-cowfs` root.
pub const DEFAULT_GROUP: &str = "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
";

/// Default initial `/etc/shadow` contents for a freshly seeded root-only local `os-cowfs` root.
///
/// `root` starts explicitly passwordless (`""`) exclusively for trusted local TTY/seat bootstrap
/// via [`authenticate_local_bootstrap_at`]; strict password verification ([`verify_password`] and
/// [`LocalAccountStore::authenticate_at`]) continues to reject empty and locked hashes.
pub const DEFAULT_SHADOW: &str = "\
root::0:0:99999:7:::
exportd:*:0:0:99999:7:::
nobody:*:0:0:99999:7:::
";

/// Default initial `/etc/sudoers` contents.
pub const DEFAULT_SUDOERS: &str = "\
root ALL=(ALL:ALL) ALL
%wheel ALL=(ALL:ALL) NOPASSWD: ALL
";

const RESERVED_GROUPS: &[&str] = &["root", "wheel", "nogroup", "exportd"];
const RESERVED_USERS: &[&str] = &["root", "nobody", "exportd"];

/// Protected system directories that `userdel -r` MUST NEVER remove even if referenced as a user's
/// home directory in `/etc/passwd`.
const PROTECTED_HOME_PATHS: &[&str] = &[
    "/", "/home", "/root", "/etc", "/usr", "/var", "/tmp", "/run", "/dev", "/proc", "/sys", "/bin",
    "/sbin", "/lib", "/lib64", "/mnt", "/opt", "/srv", "/boot", "/sysroot",
];

/// Default aging/expiry fields (fields 3..=9) for newly created `/etc/shadow` entries.
pub const DEFAULT_SHADOW_EXTRA_FIELDS: &str = "0:0:99999:7:::";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

type Result<T> = std::result::Result<T, Error>;

/// Abstract portable filesystem backend over which `LocalAccountStore` operates.
/// Implemented directly on `os_vfs::Vfs` in `client-kernel` / `os-native` and in-memory for tests.
pub trait AccountFs {
    fn read_file(&self, path: &str) -> Result<Vec<u8>>;
    fn write_file(&mut self, path: &str, data: &[u8], mode: u16, uid: u32, gid: u32) -> Result<()>;
    fn rename(&mut self, from: &str, to: &str) -> Result<()>;
    fn remove_file(&mut self, path: &str) -> Result<()>;
    fn exists(&self, path: &str) -> bool;
    fn mkdir_p(&mut self, path: &str, mode: u16, uid: u32, gid: u32) -> Result<()>;
    fn remove_dir_all(&mut self, path: &str) -> Result<()>;

    /// Validate that `path` is safe to recursively remove as `expected_uid`'s home directory
    /// before `/etc/{passwd,group,shadow}` are mutated:
    /// - must be a real directory (not a symlink or other file type),
    /// - must be owned by `expected_uid`,
    /// - must reside on the same filesystem (`st_dev`) as its parent (not a mountpoint).
    fn validate_removable_home(&self, path: &str, expected_uid: u32) -> Result<()>;
}

/// Seed the default local `/etc/{passwd,group,shadow,sudoers}` files and standard home directories
/// using exact Contract v2 modes (`0644`, `0644`, `0600`, `0440`).
///
/// **Provisioning-only invariant:** This function MUST ONLY be called when explicitly provisioning
/// a brand-new root volume (e.g. fresh `CowFs` formatting or Stage 1 `MemFs` initialization).
/// `LocalAccountStore` operations NEVER invoke `seed_default_etc` on missing files or transient
/// read failures; live volumes fail closed instead of overwriting existing account files.
pub fn seed_default_etc(fs: &mut dyn AccountFs) -> Result<()> {
    fs.mkdir_p("/etc", 0o755, 0, 0)?;
    fs.mkdir_p("/root", 0o700, 0, 0)?;
    atomic_write_etc(fs, PASSWD_PATH, DEFAULT_PASSWD.as_bytes(), PASSWD_MODE)?;
    atomic_write_etc(fs, GROUP_PATH, DEFAULT_GROUP.as_bytes(), GROUP_MODE)?;
    atomic_write_etc(fs, SHADOW_PATH, DEFAULT_SHADOW.as_bytes(), SHADOW_MODE)?;
    atomic_write_etc(fs, SUDOERS_PATH, DEFAULT_SUDOERS.as_bytes(), SUDOERS_MODE)?;
    Ok(())
}

/// Constant-time byte-slice equality comparison backed by `subtle`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

struct WipedBlocks(Vec<argon2::Block>);

impl Drop for WipedBlocks {
    fn drop(&mut self) {
        for block in &mut self.0 {
            block.as_mut().fill(0);
        }
        std::hint::black_box(&self.0);
    }
}

fn valid_argon2_params(m_cost: u32, t_cost: u32, p_cost: u32) -> bool {
    (ARGON2_MIN_M_COST..=ARGON2_MAX_M_COST).contains(&m_cost)
        && (ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&t_cost)
        && (ARGON2_MIN_P_COST..=ARGON2_MAX_P_COST).contains(&p_cost)
        && m_cost >= p_cost.saturating_mul(8)
}

fn derive_argon2id(
    password: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    out: &mut [u8; ARGON2_OUTPUT_LEN],
) -> bool {
    if !valid_argon2_params(m_cost, t_cost, p_cost) {
        return false;
    }
    if !(ARGON2_MIN_SALT_LEN..=ARGON2_MAX_SALT_LEN).contains(&salt.len()) {
        return false;
    }
    let Ok(params) = argon2::Params::new(m_cost, t_cost, p_cost, Some(ARGON2_OUTPUT_LEN)) else {
        return false;
    };
    let block_count = params.block_count();
    let mut raw_blocks: Vec<argon2::Block> = Vec::new();
    if raw_blocks.try_reserve_exact(block_count).is_err() {
        return false;
    }
    raw_blocks.resize(block_count, argon2::Block::new());
    let mut blocks = WipedBlocks(raw_blocks);
    let ctx = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    );
    ctx.hash_password_into_with_memory(password, salt, out, &mut blocks.0)
        .is_ok()
}

/// Hash a password using Argon2id v19 with default production parameters
/// (`m=65536` KiB / 64 MiB, `t=3`, `p=1`, 32-byte hash) in canonical PHC format:
/// `$argon2id$v=19$m=65536,t=3,p=1$<b64-salt>$<b64-hash>`.
pub fn hash_password(password: &str, salt: [u8; 16]) -> String {
    hash_password_with_params(
        password,
        &salt,
        ARGON2_DEFAULT_M_COST,
        ARGON2_DEFAULT_T_COST,
        ARGON2_DEFAULT_P_COST,
    )
    .expect("default Argon2id parameters and 16-byte salt are always valid")
}

/// Hash a password using Argon2id v19 with explicit validated parameters
/// (`m in [47104..=262144]`, `t in [1..=10]`, `p in [1..=4]`, `salt.len() in [16..=64]`).
pub fn hash_password_with_params(
    password: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<String> {
    if !valid_argon2_params(m_cost, t_cost, p_cost) {
        return Err(Error::because(
            Errno::EINVAL,
            format!("Argon2id parameters out of bounds (m={m_cost}, t={t_cost}, p={p_cost})"),
        ));
    }
    if !(ARGON2_MIN_SALT_LEN..=ARGON2_MAX_SALT_LEN).contains(&salt.len()) {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "Argon2id salt length {} out of bounds ({ARGON2_MIN_SALT_LEN}..={ARGON2_MAX_SALT_LEN})",
                salt.len()
            ),
        ));
    }
    let mut dk = [0u8; ARGON2_OUTPUT_LEN];
    if !derive_argon2id(password.as_bytes(), salt, m_cost, t_cost, p_cost, &mut dk) {
        return Err(Error::because(Errno::EIO, "Argon2id hashing failed"));
    }
    let encoded = format!(
        "$argon2id$v=19$m={m_cost},t={t_cost},p={p_cost}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(dk)
    );
    dk.fill(0);
    std::hint::black_box(&dk);
    Ok(encoded)
}

/// Whether a `/etc/shadow` password field denotes a locked or non-password-authenticating account.
pub fn is_locked_hash(encoded_hash: &str) -> bool {
    encoded_hash.is_empty() || encoded_hash.starts_with('!') || encoded_hash.starts_with('*')
}

fn parse_phc_u32(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn parse_argon2id_phc_params(params_part: &str) -> Option<(u32, u32, u32)> {
    let mut items = params_part.split(',');
    let (Some(m_kv), Some(t_kv), Some(p_kv), None) =
        (items.next(), items.next(), items.next(), items.next())
    else {
        return None;
    };
    let m = parse_phc_u32(m_kv.strip_prefix("m=")?)?;
    let t = parse_phc_u32(t_kv.strip_prefix("t=")?)?;
    let p = parse_phc_u32(p_kv.strip_prefix("p=")?)?;
    Some((m, t, p))
}

struct ParsedArgon2idPhc {
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: Zeroizing<[u8; ARGON2_MAX_SALT_LEN]>,
    salt_len: usize,
    expected_dk: Zeroizing<[u8; ARGON2_OUTPUT_LEN]>,
}

const MIN_SALT_B64_LEN: usize = (ARGON2_MIN_SALT_LEN * 4).div_ceil(3);
const MAX_SALT_B64_LEN: usize = (ARGON2_MAX_SALT_LEN * 4).div_ceil(3);
const DK_B64_LEN: usize = (ARGON2_OUTPUT_LEN * 4).div_ceil(3);

/// Parse and strictly validate an Argon2id v19 PHC hash string without allocating heap memory.
///
/// Checks `v=19`, `m ∈ [47104..=262144]` KiB, `t ∈ [1..=10]`, `p ∈ [1..=4]`,
/// `salt ∈ [16..=64]` bytes, and `dk == 32` bytes (unpadded canonical base64).
fn parse_argon2id_phc(encoded_hash: &str) -> Option<ParsedArgon2idPhc> {
    if is_locked_hash(encoded_hash) || encoded_hash.len() > MAX_PHC_HASH_LEN {
        return None;
    }
    let rest = encoded_hash.strip_prefix("$argon2id$v=19$")?;
    let mut parts = rest.split('$');
    let (Some(params_part), Some(salt_part), Some(dk_part), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let (m_cost, t_cost, p_cost) = parse_argon2id_phc_params(params_part)?;
    // Enforce strict parameter bounds BEFORE decoding or allocating Argon2 memory.
    if !valid_argon2_params(m_cost, t_cost, p_cost) {
        return None;
    }
    if !(MIN_SALT_B64_LEN..=MAX_SALT_B64_LEN).contains(&salt_part.len())
        || dk_part.len() != DK_B64_LEN
    {
        return None;
    }
    // `base64::Engine::decode_slice` requires conservative decoded-length headroom (`(len/4+1)*3`).
    let mut salt_tmp = Zeroizing::new([0u8; 72]);
    let salt_len = STANDARD_NO_PAD
        .decode_slice(salt_part.as_bytes(), &mut *salt_tmp)
        .ok()?;
    if !(ARGON2_MIN_SALT_LEN..=ARGON2_MAX_SALT_LEN).contains(&salt_len) {
        return None;
    }
    let mut dk_tmp = Zeroizing::new([0u8; 36]);
    let dk_len = STANDARD_NO_PAD
        .decode_slice(dk_part.as_bytes(), &mut *dk_tmp)
        .ok()?;
    if dk_len != ARGON2_OUTPUT_LEN {
        return None;
    }
    let mut salt = Zeroizing::new([0u8; ARGON2_MAX_SALT_LEN]);
    salt[..salt_len].copy_from_slice(&salt_tmp[..salt_len]);
    let mut expected_dk = Zeroizing::new([0u8; ARGON2_OUTPUT_LEN]);
    expected_dk.copy_from_slice(&dk_tmp[..ARGON2_OUTPUT_LEN]);
    Some(ParsedArgon2idPhc {
        m_cost,
        t_cost,
        p_cost,
        salt,
        salt_len,
        expected_dk,
    })
}

/// Returns `true` if `encoded_hash` is a well-formed Argon2id v19 PHC string meeting all strict
/// security bounds (`v=19`, `m ∈ [47104..=262144]` KiB, `t ∈ [1..=10]`, `p ∈ [1..=4]`,
/// `salt ∈ [16..=64]` bytes, `dk == 32` bytes), validated with zero heap allocations.
pub fn validate_argon2id_phc(encoded_hash: &str) -> bool {
    parse_argon2id_phc(encoded_hash).is_some()
}

/// Verify raw `password` bytes against an encoded Argon2id v19 PHC hash in constant time.
///
/// Strictly enforces algorithm (`$argon2id$v=19$`), parameter bounds (`m ∈ [47104..=262144]` KiB,
/// `t ∈ [1..=10]`, `p ∈ [1..=4]`, `salt ∈ [16..=64]` bytes, `dk == 32` bytes) **BEFORE**
/// allocating Argon2 memory, wipes working blocks via `WipedBlocks`, and compares digests with
/// `subtle::ConstantTimeEq`. Empty passwords, locked markers (`"!"`, `"*"`, `"!<hash>"`, `""`),
/// legacy `$pbkdf2-sha256$` hashes, non-Argon2id hashes, and malformed strings return `false`.
pub fn verify_argon2id_phc(password: &[u8], encoded_hash: &str) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    let Some(parsed) = parse_argon2id_phc(encoded_hash) else {
        return false;
    };
    let mut actual_dk = Zeroizing::new([0u8; ARGON2_OUTPUT_LEN]);
    if !derive_argon2id(
        password,
        &parsed.salt[..parsed.salt_len],
        parsed.m_cost,
        parsed.t_cost,
        parsed.p_cost,
        &mut actual_dk,
    ) {
        return false;
    }
    let ok = constant_time_eq(&*actual_dk, &*parsed.expected_dk);
    actual_dk.zeroize();
    ok
}

/// Verify `password` against an encoded `/etc/shadow` PHC Argon2id v19 hash in constant time.
///
/// Strictly enforces algorithm (`$argon2id$v=19$`), parameter bounds (`m in [47104..=262144]`,
/// `t in [1..=10]`, `p in [1..=4]`, `salt in [16..=64]`, `output_len == 32`) **BEFORE**
/// allocating Argon2 memory. Locked accounts (`"!"`, `"*"`, `"!<hash>"`, or `""`), legacy
/// `$pbkdf2-sha256$` hashes, non-Argon2id hashes, and malformed strings always return `false`.
pub fn verify_password(password: &str, encoded_hash: &str) -> bool {
    verify_argon2id_phc(password.as_bytes(), encoded_hash)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// Parsed Linux `shadow(5)` day-based password aging and account expiration fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShadowAging {
    /// Days since 1970-01-01 of last password change (`sp_lstchg`; `Some(0)` flags change-required).
    pub last_change: Option<u64>,
    /// Minimum days between password changes (`sp_min`).
    pub min_days: Option<u64>,
    /// Maximum days a password remains valid (`sp_max`).
    pub max_days: Option<u64>,
    /// Days before expiry to warn the user (`sp_warn`).
    pub warn_days: Option<u64>,
    /// Days after password expiry until the account is permanently disabled (`sp_inact`).
    pub inactive_days: Option<u64>,
    /// Days since 1970-01-01 when the account is disabled (`sp_expire`; `0` or `<= today` = expired).
    pub expire_days: Option<u64>,
}

impl ShadowAging {
    pub fn parse(extra_fields: &str) -> Self {
        let mut parts = extra_fields.split(':');
        let parse_opt = |s: Option<&str>| -> Option<u64> {
            let trimmed = s?.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<u64>().ok()
            }
        };
        Self {
            last_change: parse_opt(parts.next()),
            min_days: parse_opt(parts.next()),
            max_days: parse_opt(parts.next()),
            warn_days: parse_opt(parts.next()),
            inactive_days: parse_opt(parts.next()),
            expire_days: parse_opt(parts.next()),
        }
    }

    /// Returns `true` if the account has expired at `today_days` (days since 1970-01-01),
    /// per Linux `shadow(5)`: `sp_expire == 0` or `today_days >= sp_expire`, or password
    /// inactivity period `sp_lstchg + sp_max + sp_inact` has elapsed.
    pub const fn is_account_expired(&self, today_days: u64) -> bool {
        if let Some(exp) = self.expire_days
            && (exp == 0 || today_days >= exp)
        {
            return true;
        }
        if let (Some(last), Some(max), Some(inact)) =
            (self.last_change, self.max_days, self.inactive_days)
            && last > 0
            && max > 0
            && today_days >= last.saturating_add(max).saturating_add(inact)
        {
            return true;
        }
        false
    }

    /// Returns `true` if the password's maximum age (`sp_lstchg + sp_max`) has elapsed.
    pub const fn is_password_expired(&self, today_days: u64) -> bool {
        if let (Some(last), Some(max)) = (self.last_change, self.max_days)
            && last > 0
            && max > 0
            && today_days > last.saturating_add(max)
        {
            return true;
        }
        false
    }

    /// Returns `true` if `sp_lstchg == 0` (password change requested at next login, tracked
    /// separately from hard account expiration).
    pub const fn password_change_required(&self) -> bool {
        matches!(self.last_change, Some(0))
    }

    /// Returns `true` if this entry configures positive day-based account or password expiry
    /// (`sp_expire > 0`, or `sp_lstchg > 0 && sp_max > 0`) that requires a live non-zero wall
    /// clock to enforce safely.
    pub const fn has_day_based_expiry(&self) -> bool {
        if let Some(exp) = self.expire_days
            && exp > 0
        {
            return true;
        }
        if let (Some(last), Some(max)) = (self.last_change, self.max_days)
            && last > 0
            && max > 0
        {
            return true;
        }
        false
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowEntry {
    pub name: String,
    pub password_hash: String,
    pub locked: bool,
    /// Verbatim remaining colon-delimited aging/expiry fields (`fields[2..].join(":")`),
    /// preserved across rewrites (`passwd`, `usermod`, `useradd`, `userdel`).
    pub extra_fields: String,
}

impl ShadowEntry {
    /// Parse the day-based Linux `shadow(5)` aging and expiration fields from `extra_fields`.
    pub fn aging(&self) -> ShadowAging {
        ShadowAging::parse(&self.extra_fields)
    }
}

fn current_unix_secs() -> Result<u64> {
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| {
                Error::because(
                    Errno::EACCES,
                    "system wall clock is before UNIX_EPOCH; call authenticate_at with a trusted clock",
                )
            })
    }
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        Err(Error::because(
            Errno::ENOSYS,
            "wall clock unavailable on wasm32-unknown-unknown; call authenticate_at with an explicit Unix timestamp",
        ))
    }
}

fn verify_shadow_account_active(shadow: &ShadowEntry, now_secs: u64) -> Result<()> {
    let aging = shadow.aging();
    if now_secs == 0 && aging.has_day_based_expiry() {
        return Err(Error::because(
            Errno::EACCES,
            "cannot verify shadow account/password expiry without a valid wall clock",
        ));
    }
    let today_days = now_secs / 86_400;
    if aging.is_account_expired(today_days) {
        return Err(Error::because(Errno::EACCES, "account has expired"));
    }
    if aging.is_password_expired(today_days) {
        return Err(Error::because(Errno::EACCES, "password has expired"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SudoCheck {
    AllowedNoPassword,
    RequiresPassword,
    Denied,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UseraddReq {
    pub name: String,
    pub uid: Option<u32>,
    pub group: Option<String>,
    pub groups: Vec<String>,
    pub gecos: Option<String>,
    pub home: Option<String>,
    pub shell: Option<String>,
    pub create_home: bool,
    pub password: Option<String>,
    pub short_password: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsermodReq {
    pub name: String,
    pub rename: Option<String>,
    pub group: Option<String>,
    pub groups: Option<Vec<String>>,
    pub append: bool,
    pub gecos: Option<String>,
    pub home: Option<String>,
    pub move_home: bool,
    pub shell: Option<String>,
    pub lock: bool,
    pub unlock: bool,
}

/// Validate a POSIX local account or group name (rejecting colons, newlines, NULs, whitespace,
/// uppercase, and reserved synthetic prefixes).
pub fn valid_account_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && name != "guest"
        && !name.starts_with("guest-")
}

/// Reject control/delimiter characters that could corrupt colon-delimited `/etc/*` records.
pub fn valid_etc_field(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| matches!(b, b':' | b'\n' | b'\r' | b'\0'))
}

fn validate_abs_path(path: &str, label: &str) -> Result<String> {
    if !valid_etc_field(path) || !path.starts_with('/') || path.len() > abi::PATH_MAX {
        return Err(Error::because(
            Errno::EINVAL,
            format!("invalid {label} path"),
        ));
    }
    if path != "/" {
        if path.ends_with('/') {
            return Err(Error::because(
                Errno::EINVAL,
                format!("{label} path must not end with '/'"),
            ));
        }
        for seg in path[1..].split('/') {
            if seg.is_empty() || seg == "." || seg == ".." || seg.len() > abi::NAME_MAX {
                return Err(Error::because(
                    Errno::EINVAL,
                    format!("invalid {label} path component"),
                ));
            }
        }
    }
    Ok(path.to_owned())
}

fn validate_password(password: &str, allow_short: bool) -> Result<()> {
    if password.is_empty() {
        return Err(Error::because(Errno::EINVAL, "password cannot be empty"));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Error::because(
            Errno::EINVAL,
            format!("password exceeds {MAX_PASSWORD_BYTES} bytes"),
        ));
    }
    if password.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r')) {
        return Err(Error::because(
            Errno::EINVAL,
            "password contains disallowed control characters",
        ));
    }
    if !allow_short && password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "password must be at least {MIN_PASSWORD_CHARS} characters (pass --force to override)"
            ),
        ));
    }
    Ok(())
}

/// Parse `/etc/passwd` text into structured entries.
pub fn parse_passwd(text: &str) -> Result<Vec<PasswdEntry>> {
    let mut entries = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_uids = BTreeSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 7 {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/passwd line {}: expected 7 fields", idx + 1),
            ));
        }
        let name = fields[0].to_owned();
        if name.is_empty() || !valid_etc_field(&name) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/passwd line {}: invalid username", idx + 1),
            ));
        }
        let uid: u32 = fields[2].parse().map_err(|_| {
            Error::because(
                Errno::EINVAL,
                format!("/etc/passwd line {}: invalid uid", idx + 1),
            )
        })?;
        let gid: u32 = fields[3].parse().map_err(|_| {
            Error::because(
                Errno::EINVAL,
                format!("/etc/passwd line {}: invalid gid", idx + 1),
            )
        })?;
        if uid >= RELAY_ID_BASE || gid >= RELAY_ID_BASE {
            return Err(Error::because(Errno::EINVAL, "reserved relay account ID"));
        }
        if !seen_names.insert(name.clone()) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/passwd: duplicate username '{name}'"),
            ));
        }
        if !seen_uids.insert(uid) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/passwd: duplicate uid {uid}"),
            ));
        }
        entries.push(PasswdEntry {
            name,
            uid,
            gid,
            gecos: fields[4].to_owned(),
            home: fields[5].to_owned(),
            shell: fields[6].to_owned(),
        });
    }
    Ok(entries)
}

/// Format entries as canonical `/etc/passwd`.
pub fn format_passwd(entries: &[PasswdEntry]) -> Result<String> {
    let mut out = String::new();
    for entry in entries {
        if !valid_etc_field(&entry.name)
            || !valid_etc_field(&entry.gecos)
            || !valid_etc_field(&entry.home)
            || !valid_etc_field(&entry.shell)
        {
            return Err(Error::because(
                Errno::EINVAL,
                "passwd field contains forbidden delimiter or control byte",
            ));
        }
        out.push_str(&format!(
            "{}:x:{}:{}:{}:{}:{}\n",
            entry.name, entry.uid, entry.gid, entry.gecos, entry.home, entry.shell
        ));
    }
    Ok(out)
}

/// Parse `/etc/group` text into structured entries.
pub fn parse_group(text: &str) -> Result<Vec<GroupEntry>> {
    let mut entries = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_gids = BTreeSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 4 {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/group line {}: expected 4 fields", idx + 1),
            ));
        }
        let name = fields[0].to_owned();
        if name.is_empty() || !valid_etc_field(&name) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/group line {}: invalid group name", idx + 1),
            ));
        }
        let gid: u32 = fields[2].parse().map_err(|_| {
            Error::because(
                Errno::EINVAL,
                format!("/etc/group line {}: invalid gid", idx + 1),
            )
        })?;
        if gid >= RELAY_ID_BASE {
            return Err(Error::because(Errno::EINVAL, "reserved relay account ID"));
        }
        if !seen_names.insert(name.clone()) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/group: duplicate group '{name}'"),
            ));
        }
        if !seen_gids.insert(gid) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/group: duplicate gid {gid}"),
            ));
        }
        let mut members: Vec<String> = fields[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(str::to_owned)
            .collect();
        let mut uniq = BTreeSet::new();
        members.retain(|m| uniq.insert(m.clone()));
        entries.push(GroupEntry { name, gid, members });
    }
    Ok(entries)
}

/// Format entries as canonical `/etc/group`.
pub fn format_group(entries: &[GroupEntry]) -> Result<String> {
    let mut out = String::new();
    for entry in entries {
        if !valid_etc_field(&entry.name)
            || entry
                .members
                .iter()
                .any(|m| !valid_etc_field(m) || m.contains(','))
        {
            return Err(Error::because(
                Errno::EINVAL,
                "group field contains forbidden delimiter or control byte",
            ));
        }
        out.push_str(&format!(
            "{}:x:{}:{}\n",
            entry.name,
            entry.gid,
            entry.members.join(",")
        ));
    }
    Ok(out)
}

/// Parse `/etc/shadow` text into structured entries.
pub fn parse_shadow(text: &str) -> Result<Vec<ShadowEntry>> {
    let mut entries = Vec::new();
    let mut seen_names = BTreeSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 2 {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/shadow line {}: expected at least 2 fields", idx + 1),
            ));
        }
        let name = fields[0].to_owned();
        if name.is_empty() || !valid_etc_field(&name) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/shadow line {}: invalid username", idx + 1),
            ));
        }
        if !seen_names.insert(name.clone()) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("/etc/shadow: duplicate username '{name}'"),
            ));
        }
        let password_hash = fields[1].to_owned();
        let locked = is_locked_hash(&password_hash);
        let extra_fields = if fields.len() > 2 {
            fields[2..].join(":")
        } else {
            DEFAULT_SHADOW_EXTRA_FIELDS.to_owned()
        };
        entries.push(ShadowEntry {
            name,
            password_hash,
            locked,
            extra_fields,
        });
    }
    Ok(entries)
}

/// Format entries as `/etc/shadow`, preserving each record's untouched aging/expiry fields.
pub fn format_shadow(entries: &[ShadowEntry]) -> Result<String> {
    let mut out = String::new();
    for entry in entries {
        if !valid_etc_field(&entry.name)
            || !valid_etc_field(&entry.password_hash)
            || entry
                .extra_fields
                .bytes()
                .any(|b| matches!(b, b'\n' | b'\r' | b'\0'))
        {
            return Err(Error::because(
                Errno::EINVAL,
                "shadow field contains forbidden delimiter or control byte",
            ));
        }
        out.push_str(&format!(
            "{}:{}:{}\n",
            entry.name, entry.password_hash, entry.extra_fields
        ));
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SudoSubject {
    User(String),
    Group(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SudoRule {
    subject: SudoSubject,
    pub allow: bool,
    nopasswd: bool,
    host: String,
    runas_root: bool,
    all_commands: bool,
}

fn valid_sudo_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_sudoers(text: &str) -> Option<Vec<SudoRule>> {
    let mut rules = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim_start();
        // Numeric subjects and include directives also start with '#'.
        if trimmed.starts_with("#include")
            || trimmed
                .strip_prefix('#')
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        {
            return None;
        }
        let line = raw.split('#').next()?.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let who = fields.next()?;
        if who == "Defaults" {
            // Only directives which leave the local authentication policy unchanged.
            match fields.next()? {
                "env_reset" | "use_pty" if fields.next().is_none() => continue,
                _ => return None,
            }
        }
        let subject = if let Some(group) = who.strip_prefix('%') {
            valid_account_name(group).then(|| SudoSubject::Group(group.to_owned()))?
        } else {
            (who == "ALL" || valid_account_name(who)).then(|| SudoSubject::User(who.to_owned()))?
        };
        let (host, runas) = fields.next()?.split_once("=(")?;
        if !valid_sudo_host(host) {
            return None;
        }
        let runas = runas.strip_suffix(')')?;
        let (user, group) = runas.split_once(':').unwrap_or((runas, "ALL"));
        if ![user, group]
            .iter()
            .all(|&n| n == "ALL" || valid_account_name(n))
        {
            return None;
        }
        let mut command = fields.next()?;
        let mut nopasswd = false;
        for tag in ["NOPASSWD:", "PASSWD:"] {
            if let Some(rest) = command.strip_prefix(tag) {
                nopasswd = tag == "NOPASSWD:";
                command = if rest.is_empty() {
                    fields.next()?
                } else {
                    rest
                };
                break;
            }
        }
        let (allow, command) = command
            .strip_prefix('!')
            .map_or((true, command), |c| (false, c));
        if fields.next().is_some()
            || (command != "ALL"
                && (!command.starts_with('/') || command.contains([',', '!', '\0'])))
        {
            return None;
        }
        rules.push(SudoRule {
            subject,
            allow,
            nopasswd,
            host: host.to_owned(),
            runas_root: matches!(user, "ALL" | "root") && matches!(group, "ALL" | "root"),
            all_commands: command == "ALL",
        });
    }
    Some(rules)
}

fn read_text(fs: &dyn AccountFs, path: &str) -> Result<String> {
    let bytes = fs.read_file(path)?;
    String::from_utf8(bytes)
        .map_err(|_| Error::because(Errno::EINVAL, format!("{path} is not valid UTF-8")))
}

fn atomic_write_etc(fs: &mut dyn AccountFs, target: &str, data: &[u8], mode: u16) -> Result<()> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = format!("{target}.tmp.{seq:016x}");
    fs.write_file(&tmp, data, mode, 0, 0)?;
    if let Err(err) = fs.rename(&tmp, target) {
        let _ = fs.remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Prepare both the replacements and rollback copies before publishing any rename.
fn update_account_files(
    fs: &mut dyn AccountFs,
    updates: &[(&str, Option<&str>, u16)],
) -> Result<()> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut staged = Vec::new();
    let mut committed = 0;
    let result = (|| {
        for &(target, data, mode) in updates {
            let Some(data) = data else { continue };
            let old = fs.read_file(target)?;
            let new = format!("{target}.tmp.{seq:016x}");
            let backup = format!("{target}.bak.{seq:016x}");
            staged.push((target, new.clone(), backup.clone()));
            fs.write_file(&backup, &old, mode, 0, 0)?;
            fs.write_file(&new, data.as_bytes(), mode, 0, 0)?;
        }
        for (target, new, _) in &staged {
            fs.rename(new, target)?;
            committed += 1;
        }
        Ok(())
    })();
    let mut restore_error = None;
    for (i, (target, new, backup)) in staged.into_iter().enumerate().rev() {
        if i >= committed {
            let _ = fs.remove_file(&new);
        }
        if result.is_err() && i < committed {
            if let Err(e) = fs.rename(&backup, target) {
                restore_error = Some(e);
            }
        } else {
            let _ = fs.remove_file(&backup);
        }
    }
    restore_error.map_or(result, Err)
}

fn next_free_id(used: &BTreeSet<u32>) -> Result<u32> {
    let mut candidate = MIN_LOCAL_ID;
    while used.contains(&candidate) {
        candidate = candidate
            .checked_add(1)
            .ok_or_else(|| Error::because(Errno::ENOSPC, "no free local IDs available"))?;
        if candidate >= os_core::permissions::GUEST {
            return Err(Error::because(
                Errno::ENOSPC,
                "local ID range exhausted below 65534",
            ));
        }
    }
    Ok(candidate)
}

fn identity_for(entry: &PasswdEntry, groups: &[GroupEntry]) -> Identity {
    let mut gids = BTreeSet::from([entry.gid]);
    for group in groups {
        if group.members.iter().any(|m| m == &entry.name) {
            gids.insert(group.gid);
        }
    }
    Identity {
        id: entry.uid,
        group: entry.gid,
        groups: gids,
    }
}

/// 100% local OS account & sudo policy store operating on `/etc/{passwd,group,shadow,sudoers}`.
#[derive(Clone, Debug, Default)]
pub struct LocalAccountStore {
    /// Local sudo timestamp cache keyed by `(uid, sid) -> expiry_epoch_secs`.
    sudo_timestamps: BTreeMap<(u32, u32), u64>,
}

impl LocalAccountStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn list_users(&self, fs: &dyn AccountFs) -> Result<Vec<PasswdEntry>> {
        parse_passwd(&read_text(fs, PASSWD_PATH)?)
    }

    pub fn list_groups(&self, fs: &dyn AccountFs) -> Result<Vec<GroupEntry>> {
        parse_group(&read_text(fs, GROUP_PATH)?)
    }

    /// Resolve a local username to its full `Identity` (uid, primary gid, all supplementary gids).
    pub fn resolve_user(&self, fs: &dyn AccountFs, username: &str) -> Result<Identity> {
        let users = self.list_users(fs)?;
        let entry = users
            .iter()
            .find(|u| u.name == username)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such user: {username}")))?;
        let groups = self.list_groups(fs)?;
        Ok(identity_for(entry, &groups))
    }

    /// Resolve a local numeric UID to its `/etc/passwd` record.
    pub fn resolve_uid(&self, fs: &dyn AccountFs, uid: u32) -> Result<PasswdEntry> {
        let users = self.list_users(fs)?;
        users
            .into_iter()
            .find(|u| u.uid == uid)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such uid: {uid}")))
    }

    /// Build an `abi::Creds` response for `Call::Getcreds` directly from local `/etc/*` with ZERO
    /// network RPCs.
    pub fn build_creds(&self, fs: &dyn AccountFs, uid: u32, sid: u32, now: u64) -> Result<Creds> {
        let entry = self.resolve_uid(fs, uid)?;
        let groups = self.list_groups(fs)?;
        let ident = identity_for(&entry, &groups);
        let group_ids: Vec<u32> = ident.groups.iter().copied().collect();
        let group_name = |gid: u32| {
            groups
                .iter()
                .find(|g| g.gid == gid)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| gid.to_string())
        };
        let sudo = self.check_sudo(fs, uid, &group_ids, sid, now)?;
        let can_sudo = !matches!(sudo, SudoCheck::Denied);
        let sudo_active = matches!(sudo, SudoCheck::AllowedNoPassword);
        Ok(Creds {
            uid: entry.uid,
            gid: entry.gid,
            groups: group_ids.clone(),
            user: entry.name,
            group: group_name(entry.gid),
            group_names: group_ids.into_iter().map(group_name).collect(),
            home: entry.home,
            signed_in: true,
            can_sudo,
            sudo_active,
        })
    }

    /// Evaluate `/etc/sudoers` and the local `(uid, sid)` 5-minute timestamp cache.
    pub fn check_sudo(
        &self,
        fs: &dyn AccountFs,
        uid: u32,
        groups: &[u32],
        sid: u32,
        now: u64,
    ) -> Result<SudoCheck> {
        self.check_sudo_with_timestamps(fs, uid, groups, sid, now, &self.sudo_timestamps)
    }

    /// Evaluate `/etc/sudoers` against an explicit authoritative `(uid, sid) -> expiry` timestamp
    /// table (used by `client-kernel` so every caller shares one single sudoers + session cache).
    pub fn check_sudo_with_timestamps(
        &self,
        fs: &dyn AccountFs,
        uid: u32,
        groups: &[u32],
        sid: u32,
        now: u64,
        timestamps: &BTreeMap<(u32, u32), u64>,
    ) -> Result<SudoCheck> {
        let sudoers_text = match read_text(fs, SUDOERS_PATH) {
            Ok(text) => text,
            Err(err) if err.errno == Errno::ENOENT => return Ok(SudoCheck::Denied),
            Err(err) => return Err(err),
        };
        let Some(rules) = parse_sudoers(&sudoers_text) else {
            return Ok(SudoCheck::Denied);
        };
        if uid == 0 {
            return Ok(SudoCheck::AllowedNoPassword);
        }
        let user_entry = match self.resolve_uid(fs, uid) {
            Ok(u) => u,
            Err(err) if err.errno == Errno::ENOENT => return Ok(SudoCheck::Denied),
            Err(err) => return Err(err),
        };
        let group_table = self.list_groups(fs)?;
        let mut active_group_names = BTreeSet::new();
        for &gid in groups {
            if let Some(g) = group_table.iter().find(|g| g.gid == gid) {
                active_group_names.insert(g.name.as_str());
            }
        }
        let is_local = |host: &str| host == "ALL" || host.eq_ignore_ascii_case("localhost");
        let hostname = if rules.iter().any(|r| !is_local(&r.host)) {
            match read_text(fs, "/etc/hostname") {
                Ok(name) => valid_sudo_host(name.trim()).then_some(name),
                Err(e) if e.errno == Errno::ENOENT => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        // Standard sudoers semantics: last matching rule wins.
        let mut matched: Option<bool> = None;
        for rule in &rules {
            let matches_subject = match &rule.subject {
                SudoSubject::User(name) => name == "ALL" || name == &user_entry.name,
                SudoSubject::Group(group) => active_group_names.contains(group.as_str()),
            };
            // Without a known hostname a host-specific deny must still constrain a grant.
            let matches_host = is_local(&rule.host)
                || hostname.as_deref().map_or(!rule.allow, |name| {
                    let name = name.trim();
                    name.eq_ignore_ascii_case(&rule.host)
                        || name
                            .split_once('.')
                            .is_some_and(|(short, _)| short.eq_ignore_ascii_case(&rule.host))
                });
            // An unrestricted root shell could execute any excluded command.
            if matches_subject
                && matches_host
                && rule.runas_root
                && (rule.all_commands || !rule.allow)
            {
                matched = rule.allow.then_some(rule.nopasswd);
            }
        }
        match matched {
            None => Ok(SudoCheck::Denied),
            Some(true) => Ok(SudoCheck::AllowedNoPassword),
            Some(false) => {
                if timestamps
                    .get(&(uid, sid))
                    .is_some_and(|&expiry| expiry > now)
                {
                    Ok(SudoCheck::AllowedNoPassword)
                } else {
                    Ok(SudoCheck::RequiresPassword)
                }
            }
        }
    }

    /// Authenticate `username` with `password` against local `/etc/shadow` (constant-time
    /// Argon2id v19) at host wall-clock time. Locked or expired accounts always fail with
    /// `EACCES`.
    ///
    /// Prefer [`Self::authenticate_at`] with an explicit trusted Unix timestamp. On
    /// `wasm32-unknown-unknown` (where `std::time::SystemTime` is unavailable), this fails closed
    /// with `ENOSYS` instead of falling back to timestamp `0`.
    #[deprecated(note = "use authenticate_at with an explicit wall clock")]
    pub fn authenticate(
        &self,
        fs: &dyn AccountFs,
        username: &str,
        password: &str,
    ) -> Result<Identity> {
        let now_secs = current_unix_secs()?;
        self.authenticate_at(fs, username, password, now_secs)
    }

    /// Authenticate `username` with `password` against local `/etc/shadow` at trusted Unix
    /// timestamp `now_secs`, enforcing lock status and Linux `shadow(5)` account/password expiry.
    pub fn authenticate_at(
        &self,
        fs: &dyn AccountFs,
        username: &str,
        password: &str,
        now_secs: u64,
    ) -> Result<Identity> {
        let users = self.list_users(fs)?;
        let Some(entry) = users.iter().find(|u| u.name == username) else {
            return Err(Error::because(Errno::EACCES, "authentication failed"));
        };
        let shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;
        let Some(shadow) = shadows.iter().find(|s| s.name == username) else {
            return Err(Error::because(Errno::EACCES, "authentication failed"));
        };
        if shadow.locked || !verify_password(password, &shadow.password_hash) {
            return Err(Error::because(Errno::EACCES, "authentication failed"));
        }
        verify_shadow_account_active(shadow, now_secs)?;
        let groups = self.list_groups(fs)?;
        Ok(identity_for(entry, &groups))
    }

    /// Authenticate `username` on a **trusted local TTY/seat bootstrap channel ONLY** at trusted
    /// Unix timestamp `now_secs`.
    ///
    /// Permits an empty password (`""`) **exclusively** when `entry.uid == 0`,
    /// `shadow.password_hash.is_empty()` (explicitly passwordless `root::...`; never `"!"`,
    /// `"*"`, or `"!<hash>"`), `password.is_empty()`, and the account/password are unexpired at
    /// `now_secs`. For all non-root accounts, or once `root` has a password hash, this enforces
    /// the exact same strict Argon2id v19 verification as [`Self::authenticate_at`].
    ///
    /// **NEVER** call this helper for remote, relay, SSH, API, or cloud authentication.
    pub fn authenticate_local_bootstrap_at(
        &self,
        fs: &dyn AccountFs,
        username: &str,
        password: &str,
        now_secs: u64,
    ) -> Result<Identity> {
        let users = self.list_users(fs)?;
        let Some(entry) = users.iter().find(|u| u.name == username) else {
            return Err(Error::because(Errno::EACCES, "authentication failed"));
        };
        let shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;
        let Some(shadow) = shadows.iter().find(|s| s.name == username) else {
            return Err(Error::because(Errno::EACCES, "authentication failed"));
        };
        if entry.uid == 0 && shadow.password_hash.is_empty() {
            if !password.is_empty() {
                return Err(Error::because(Errno::EACCES, "authentication failed"));
            }
            verify_shadow_account_active(shadow, now_secs)?;
            let groups = self.list_groups(fs)?;
            return Ok(identity_for(entry, &groups));
        }
        if shadow.locked || !verify_password(password, &shadow.password_hash) {
            return Err(Error::because(Errno::EACCES, "authentication failed"));
        }
        verify_shadow_account_active(shadow, now_secs)?;
        let groups = self.list_groups(fs)?;
        Ok(identity_for(entry, &groups))
    }

    /// Authenticate a local `sudo` elevation request for `(caller, sid)`.
    /// Honors `NOPASSWD` rules (including locked default `user` in `wheel`), verifies local
    /// `/etc/shadow` password and account expiry when required, and records a 5-minute
    /// `(uid, sid)` timestamp.
    pub fn sudo_authenticate(
        &mut self,
        fs: &dyn AccountFs,
        caller: &Identity,
        sid: u32,
        password: Option<&str>,
        now: u64,
    ) -> Result<()> {
        let group_ids: Vec<u32> = caller.groups.iter().copied().collect();
        match self.check_sudo(fs, caller.id, &group_ids, sid, now)? {
            SudoCheck::Denied => Err(Error::because(
                Errno::EPERM,
                "user is not authorized for sudo in /etc/sudoers",
            )),
            SudoCheck::AllowedNoPassword => {
                self.sudo_timestamps.insert(
                    (caller.id, sid),
                    now.saturating_add(SUDO_TIMESTAMP_TTL_SECS),
                );
                Ok(())
            }
            SudoCheck::RequiresPassword => {
                let pw = password.ok_or_else(|| {
                    Error::because(Errno::EACCES, "sudo requires a local password")
                })?;
                let user = self.resolve_uid(fs, caller.id)?;
                let shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;
                let Some(shadow) = shadows.iter().find(|s| s.name == user.name) else {
                    return Err(Error::because(Errno::EACCES, "authentication failed"));
                };
                if shadow.locked || !verify_password(pw, &shadow.password_hash) {
                    return Err(Error::because(Errno::EACCES, "authentication failed"));
                }
                verify_shadow_account_active(shadow, now)?;
                self.sudo_timestamps.insert(
                    (caller.id, sid),
                    now.saturating_add(SUDO_TIMESTAMP_TTL_SECS),
                );
                Ok(())
            }
        }
    }

    /// Revoke the cached `sudo` timestamp for `(uid, sid)` (`sudo -k`).
    pub fn sudo_revoke(&mut self, uid: u32, sid: u32) {
        self.sudo_timestamps.remove(&(uid, sid));
    }

    /// Revoke every cached `sudo` timestamp for `uid` (e.g., on password change, lock, or delete).
    pub fn sudo_revoke_all_for_uid(&mut self, uid: u32) {
        self.sudo_timestamps.retain(|&(u, _), _| u != uid);
    }

    /// Set a local account's password in `/etc/shadow` (mode `0600`, atomic temp-file + rename).
    #[allow(clippy::too_many_arguments)]
    pub fn passwd(
        &mut self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        target: Option<&str>,
        old: Option<&str>,
        new: &str,
        force: bool,
        salt: [u8; 16],
    ) -> Result<()> {
        validate_password(new, force)?;
        let users = self.list_users(fs)?;
        let caller_entry = users
            .iter()
            .find(|u| u.uid == caller.id)
            .ok_or_else(|| Error::because(Errno::ENOENT, "caller account not found"))?;
        let target_name = target.unwrap_or(&caller_entry.name);
        let target_entry = users
            .iter()
            .find(|u| u.name == target_name)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such user: {target_name}")))?;

        let changing_other = target_entry.uid != caller.id;
        if changing_other && caller.id != 0 {
            return Err(Error::because(
                Errno::EPERM,
                "only root may change another user's password",
            ));
        }

        let mut shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;
        if caller.id != 0 {
            let current =
                old.ok_or_else(|| Error::because(Errno::EACCES, "current password is required"))?;
            let existing = shadows
                .iter()
                .find(|s| s.name == target_name)
                .ok_or_else(|| Error::because(Errno::EACCES, "authentication failed"))?;
            if existing.locked || !verify_password(current, &existing.password_hash) {
                return Err(Error::because(
                    Errno::EACCES,
                    "current password is incorrect",
                ));
            }
        }

        let new_hash = hash_password(new, salt);
        if let Some(entry) = shadows.iter_mut().find(|s| s.name == target_name) {
            entry.password_hash = new_hash;
            entry.locked = false;
        } else {
            shadows.push(ShadowEntry {
                name: target_name.to_owned(),
                password_hash: new_hash,
                locked: false,
                extra_fields: DEFAULT_SHADOW_EXTRA_FIELDS.to_owned(),
            });
        }
        let encoded = format_shadow(&shadows)?;
        atomic_write_etc(fs, SHADOW_PATH, encoded.as_bytes(), SHADOW_MODE)?;
        self.sudo_revoke_all_for_uid(target_entry.uid);
        Ok(())
    }

    /// Create a local user in `/etc/{passwd,group,shadow}` (root only).
    pub fn useradd(
        &self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        req: UseraddReq,
        salt: [u8; 16],
    ) -> Result<PasswdEntry> {
        if caller.id != 0 {
            return Err(Error::because(Errno::EPERM, "only root may add accounts"));
        }
        if !valid_account_name(&req.name) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid username '{}'", req.name),
            ));
        }
        let gecos = req.gecos.unwrap_or_else(|| req.name.clone());
        if !valid_etc_field(&gecos) {
            return Err(Error::because(Errno::EINVAL, "invalid gecos field"));
        }
        let home = match req.home {
            Some(path) => validate_abs_path(&path, "home")?,
            None => format!("/home/{}", req.name),
        };
        let shell = match req.shell {
            Some(path) => validate_abs_path(&path, "shell")?,
            None => "/bin/sh".to_owned(),
        };
        let password_hash = match &req.password {
            Some(pw) => {
                validate_password(pw, req.short_password)?;
                hash_password(pw, salt)
            }
            None => "!".to_owned(),
        };

        let mut users = self.list_users(fs)?;
        let mut groups = self.list_groups(fs)?;
        let mut shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;

        if users.iter().any(|u| u.name == req.name) {
            return Err(Error::because(
                Errno::EEXIST,
                format!("user '{}' already exists", req.name),
            ));
        }
        if req.create_home && (users.iter().any(|u| u.home == home) || fs.exists(&home)) {
            return Err(Error::because(
                Errno::EEXIST,
                format!("home directory '{home}' already exists"),
            ));
        }

        let used_uids: BTreeSet<u32> = users.iter().map(|u| u.uid).collect();
        let uid = match req.uid {
            Some(explicit) if explicit >= RELAY_ID_BASE => return Err(Error::new(Errno::EINVAL)),
            Some(explicit) => {
                if used_uids.contains(&explicit) {
                    return Err(Error::because(
                        Errno::EEXIST,
                        format!("uid {explicit} is already in use"),
                    ));
                }
                explicit
            }
            None => next_free_id(&used_uids)?,
        };

        let mut group_changed = false;
        let primary_gid = if let Some(group_spec) = &req.group {
            if let Ok(gid_num) = group_spec.parse::<u32>() {
                groups
                    .iter()
                    .find(|g| g.gid == gid_num)
                    .map(|g| g.gid)
                    .ok_or_else(|| {
                        Error::because(Errno::ENOENT, format!("no such group gid {gid_num}"))
                    })?
            } else {
                groups
                    .iter()
                    .find(|g| g.name == *group_spec)
                    .map(|g| g.gid)
                    .ok_or_else(|| {
                        Error::because(Errno::ENOENT, format!("no such group '{group_spec}'"))
                    })?
            }
        } else {
            if groups.iter().any(|g| g.name == req.name) {
                return Err(Error::because(
                    Errno::EEXIST,
                    format!(
                        "group '{}' already exists; pass -g to select primary group",
                        req.name
                    ),
                ));
            }
            let used_gids: BTreeSet<u32> = groups.iter().map(|g| g.gid).collect();
            let gid = if !used_gids.contains(&uid) {
                uid
            } else {
                next_free_id(&used_gids)?
            };
            groups.push(GroupEntry {
                name: req.name.clone(),
                gid,
                members: Vec::new(),
            });
            group_changed = true;
            gid
        };

        for supp in &req.groups {
            let group = groups
                .iter_mut()
                .find(|g| g.name == *supp)
                .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such group '{supp}'")))?;
            if !group.members.iter().any(|m| m == &req.name) {
                group.members.push(req.name.clone());
                group_changed = true;
            }
        }

        let new_entry = PasswdEntry {
            name: req.name.clone(),
            uid,
            gid: primary_gid,
            gecos,
            home: home.clone(),
            shell,
        };
        users.push(new_entry.clone());
        shadows.retain(|s| s.name != req.name);
        shadows.push(ShadowEntry {
            name: req.name.clone(),
            locked: is_locked_hash(&password_hash),
            password_hash,
            extra_fields: DEFAULT_SHADOW_EXTRA_FIELDS.to_owned(),
        });

        let group_text = if group_changed {
            Some(format_group(&groups)?)
        } else {
            None
        };
        let passwd_text = format_passwd(&users)?;
        let shadow_text = format_shadow(&shadows)?;

        update_account_files(
            fs,
            &[
                (GROUP_PATH, group_text.as_deref(), GROUP_MODE),
                (PASSWD_PATH, Some(&passwd_text), PASSWD_MODE),
                (SHADOW_PATH, Some(&shadow_text), SHADOW_MODE),
            ],
        )?;

        if req.create_home {
            fs.mkdir_p(&home, 0o750, uid, primary_gid)?;
        }
        Ok(new_entry)
    }

    /// Modify an existing local user in `/etc/{passwd,group,shadow}` (root only).
    pub fn usermod(
        &mut self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        req: UsermodReq,
    ) -> Result<PasswdEntry> {
        if caller.id != 0 {
            return Err(Error::because(
                Errno::EPERM,
                "only root may modify accounts",
            ));
        }
        if req.lock && req.unlock {
            return Err(Error::because(
                Errno::EINVAL,
                "cannot specify both --lock and --unlock",
            ));
        }
        if req.move_home && req.home.is_none() {
            return Err(Error::because(Errno::EINVAL, "--move-home requires --home"));
        }
        if req.append && req.groups.is_none() {
            return Err(Error::because(Errno::EINVAL, "--append requires --groups"));
        }

        let mut users = self.list_users(fs)?;
        let mut groups = self.list_groups(fs)?;
        let mut shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;

        let idx = users
            .iter()
            .position(|u| u.name == req.name)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such user: {}", req.name)))?;

        let old_name = users[idx].name.clone();
        let old_home = users[idx].home.clone();
        let target_uid = users[idx].uid;

        let new_name = match &req.rename {
            Some(renamed) => {
                if RESERVED_USERS.contains(&old_name.as_str()) {
                    return Err(Error::because(
                        Errno::EPERM,
                        format!("cannot rename system account '{old_name}'"),
                    ));
                }
                if !valid_account_name(renamed) {
                    return Err(Error::because(
                        Errno::EINVAL,
                        format!("invalid username '{renamed}'"),
                    ));
                }
                if renamed != &old_name && users.iter().any(|u| u.name == *renamed) {
                    return Err(Error::because(
                        Errno::EEXIST,
                        format!("user '{renamed}' already exists"),
                    ));
                }
                renamed.clone()
            }
            None => old_name.clone(),
        };

        if let Some(gecos) = &req.gecos {
            if !valid_etc_field(gecos) {
                return Err(Error::because(Errno::EINVAL, "invalid gecos field"));
            }
            users[idx].gecos = gecos.clone();
        }
        if let Some(shell) = &req.shell {
            users[idx].shell = validate_abs_path(shell, "shell")?;
        }

        let new_home = match &req.home {
            Some(home) => Some(validate_abs_path(home, "home")?),
            None => None,
        };

        if let Some(group_spec) = &req.group {
            let gid = if let Ok(gid_num) = group_spec.parse::<u32>() {
                groups
                    .iter()
                    .find(|g| g.gid == gid_num)
                    .map(|g| g.gid)
                    .ok_or_else(|| {
                        Error::because(Errno::ENOENT, format!("no such group gid {gid_num}"))
                    })?
            } else {
                groups
                    .iter()
                    .find(|g| g.name == *group_spec)
                    .map(|g| g.gid)
                    .ok_or_else(|| {
                        Error::because(Errno::ENOENT, format!("no such group '{group_spec}'"))
                    })?
            };
            users[idx].gid = gid;
        }

        // Rename user references in `/etc/group`.
        if new_name != old_name {
            for group in &mut groups {
                for member in &mut group.members {
                    if member == &old_name {
                        *member = new_name.clone();
                    }
                }
            }
        }

        if let Some(supp_list) = &req.groups {
            for name in supp_list {
                if !groups.iter().any(|g| g.name == *name) {
                    return Err(Error::because(
                        Errno::ENOENT,
                        format!("no such group '{name}'"),
                    ));
                }
            }
            if !req.append {
                for group in &mut groups {
                    group.members.retain(|m| m != &new_name);
                }
            }
            for name in supp_list {
                if let Some(group) = groups.iter_mut().find(|g| g.name == *name)
                    && !group.members.iter().any(|m| m == &new_name)
                {
                    group.members.push(new_name.clone());
                }
            }
        }

        // Update `/etc/shadow` for rename/lock/unlock.
        let mut shadow_changed = false;
        if let Some(shadow) = shadows.iter_mut().find(|s| s.name == old_name) {
            if new_name != old_name {
                shadow.name = new_name.clone();
                shadow_changed = true;
            }
            if req.lock {
                if !shadow.password_hash.starts_with('!') && !shadow.password_hash.starts_with('*')
                {
                    shadow.password_hash = format!("!{}", shadow.password_hash);
                } else if shadow.password_hash.is_empty() {
                    shadow.password_hash = "!".to_owned();
                }
                shadow.locked = true;
                shadow_changed = true;
            } else if req.unlock {
                let stripped = shadow.password_hash.trim_start_matches('!');
                if stripped.is_empty() || stripped == "*" {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "cannot unlock account without a password hash; run passwd first",
                    ));
                }
                shadow.password_hash = stripped.to_owned();
                shadow.locked = false;
                shadow_changed = true;
            }
        } else if req.lock || req.unlock {
            return Err(Error::because(
                Errno::ENOENT,
                format!("no shadow record for '{old_name}'"),
            ));
        }

        if let Some(ref dest_home) = new_home {
            users[idx].home = dest_home.clone();
        }
        users[idx].name = new_name;

        let updated = users[idx].clone();
        let passwd_text = format_passwd(&users)?;
        let group_text = format_group(&groups)?;
        let shadow_text = if shadow_changed {
            Some(format_shadow(&shadows)?)
        } else {
            None
        };

        let mut moved_home = None;
        if let Some(dest) = new_home
            .as_deref()
            .filter(|&d| req.move_home && d != old_home)
        {
            if fs.exists(dest) {
                return Err(Error::because(
                    Errno::EEXIST,
                    format!("destination home '{dest}' already exists"),
                ));
            }
            if fs.exists(&old_home) {
                fs.rename(&old_home, dest)?;
                moved_home = Some(dest);
            }
        }
        if let Err(e) = update_account_files(
            fs,
            &[
                (GROUP_PATH, Some(&group_text), GROUP_MODE),
                (PASSWD_PATH, Some(&passwd_text), PASSWD_MODE),
                (SHADOW_PATH, shadow_text.as_deref(), SHADOW_MODE),
            ],
        ) {
            if let Some(dest) = moved_home {
                fs.rename(dest, &old_home)?;
            }
            return Err(e);
        }
        if req.lock {
            self.sudo_revoke_all_for_uid(target_uid);
        }
        Ok(updated)
    }

    /// Delete a local user from `/etc/{passwd,group,shadow}` (root only).
    pub fn userdel(
        &mut self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        name: &str,
        remove_home: bool,
    ) -> Result<()> {
        if caller.id != 0 {
            return Err(Error::because(
                Errno::EPERM,
                "only root may delete accounts",
            ));
        }
        if RESERVED_USERS.contains(&name) {
            return Err(Error::because(
                Errno::EPERM,
                format!("cannot delete system account '{name}'"),
            ));
        }
        let mut users = self.list_users(fs)?;
        let idx = users
            .iter()
            .position(|u| u.name == name)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such user: {name}")))?;
        let removed = users.remove(idx);

        let mut groups = self.list_groups(fs)?;
        for group in &mut groups {
            group.members.retain(|m| m != name);
        }
        // Remove the user's private primary group if it matches the username, is not reserved, has
        // no remaining members, and is no longer any other user's primary group.
        if !RESERVED_GROUPS.contains(&name)
            && let Some(g_idx) = groups.iter().position(|g| g.name == name)
        {
            let gid = groups[g_idx].gid;
            let still_primary = users.iter().any(|u| u.gid == gid);
            if !still_primary && groups[g_idx].members.is_empty() {
                groups.remove(g_idx);
            }
        }

        let mut shadows = parse_shadow(&read_text(fs, SHADOW_PATH)?)?;
        shadows.retain(|s| s.name != name);

        // Validate removable home BEFORE mutating `/etc/{passwd,group,shadow}` so shared homes,
        // protected system directories, symlinks, mismatched ownership, or mountpoints fail closed
        // without altering the account database or unlinking anything.
        let mut should_remove_home = false;
        if remove_home {
            let clean_home = validate_abs_path(&removed.home, "home")?;
            if PROTECTED_HOME_PATHS.contains(&clean_home.as_str()) {
                return Err(Error::because(
                    Errno::EPERM,
                    format!("refusing to remove protected system path '{clean_home}'"),
                ));
            }
            let home_prefix = format!("{clean_home}/");
            if users
                .iter()
                .any(|u| u.home == clean_home || u.home.starts_with(&home_prefix))
            {
                return Err(Error::because(
                    Errno::EBUSY,
                    format!("refusing to remove shared home directory '{clean_home}'"),
                ));
            }
            if fs.exists(&clean_home) {
                fs.validate_removable_home(&clean_home, removed.uid)?;
                should_remove_home = true;
            }
        }

        let passwd_text = format_passwd(&users)?;
        let group_text = format_group(&groups)?;
        let shadow_text = format_shadow(&shadows)?;

        update_account_files(
            fs,
            &[
                (PASSWD_PATH, Some(&passwd_text), PASSWD_MODE),
                (SHADOW_PATH, Some(&shadow_text), SHADOW_MODE),
                (GROUP_PATH, Some(&group_text), GROUP_MODE),
            ],
        )?;
        self.sudo_revoke_all_for_uid(removed.uid);

        if should_remove_home {
            fs.remove_dir_all(&removed.home)?;
        }
        Ok(())
    }

    /// Create a local group in `/etc/group` (root only).
    pub fn groupadd(
        &self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        name: &str,
    ) -> Result<GroupEntry> {
        self.groupadd_with_gid(fs, caller, name, None)
    }

    /// Create a local group with an optional explicit GID (root only).
    pub fn groupadd_with_gid(
        &self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        name: &str,
        explicit_gid: Option<u32>,
    ) -> Result<GroupEntry> {
        if caller.id != 0 {
            return Err(Error::because(Errno::EPERM, "only root may add groups"));
        }
        if !valid_account_name(name) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid group name '{name}'"),
            ));
        }
        let mut groups = self.list_groups(fs)?;
        if groups.iter().any(|g| g.name == name) {
            return Err(Error::because(
                Errno::EEXIST,
                format!("group '{name}' already exists"),
            ));
        }
        let used_gids: BTreeSet<u32> = groups.iter().map(|g| g.gid).collect();
        let gid = match explicit_gid {
            Some(g) if g >= RELAY_ID_BASE => return Err(Error::new(Errno::EINVAL)),
            Some(g) => {
                if used_gids.contains(&g) {
                    return Err(Error::because(
                        Errno::EEXIST,
                        format!("gid {g} is already in use"),
                    ));
                }
                g
            }
            None => next_free_id(&used_gids)?,
        };
        let entry = GroupEntry {
            name: name.to_owned(),
            gid,
            members: Vec::new(),
        };
        groups.push(entry.clone());
        let encoded = format_group(&groups)?;
        atomic_write_etc(fs, GROUP_PATH, encoded.as_bytes(), GROUP_MODE)?;
        Ok(entry)
    }

    /// Rename a local group in `/etc/group` (root only).
    pub fn groupmod(
        &self,
        fs: &mut dyn AccountFs,
        caller: &Identity,
        name: &str,
        new_name: &str,
    ) -> Result<GroupEntry> {
        if caller.id != 0 {
            return Err(Error::because(Errno::EPERM, "only root may modify groups"));
        }
        if RESERVED_GROUPS.contains(&name) {
            return Err(Error::because(
                Errno::EPERM,
                format!("cannot rename system group '{name}'"),
            ));
        }
        if !valid_account_name(new_name) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid group name '{new_name}'"),
            ));
        }
        let mut groups = self.list_groups(fs)?;
        let idx = groups
            .iter()
            .position(|g| g.name == name)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such group: {name}")))?;
        if new_name != name && groups.iter().any(|g| g.name == new_name) {
            return Err(Error::because(
                Errno::EEXIST,
                format!("group '{new_name}' already exists"),
            ));
        }
        groups[idx].name = new_name.to_owned();
        let updated = groups[idx].clone();
        let encoded = format_group(&groups)?;
        atomic_write_etc(fs, GROUP_PATH, encoded.as_bytes(), GROUP_MODE)?;
        Ok(updated)
    }

    /// Delete a local group from `/etc/group` (root only; refuses if primary group of any user).
    pub fn groupdel(&self, fs: &mut dyn AccountFs, caller: &Identity, name: &str) -> Result<()> {
        if caller.id != 0 {
            return Err(Error::because(Errno::EPERM, "only root may delete groups"));
        }
        if RESERVED_GROUPS.contains(&name) {
            return Err(Error::because(
                Errno::EPERM,
                format!("cannot delete system group '{name}'"),
            ));
        }
        let mut groups = self.list_groups(fs)?;
        let idx = groups
            .iter()
            .position(|g| g.name == name)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("no such group: {name}")))?;
        let gid = groups[idx].gid;
        let users = self.list_users(fs)?;
        if let Some(owner) = users.iter().find(|u| u.gid == gid) {
            return Err(Error::because(
                Errno::EBUSY,
                format!(
                    "cannot remove primary group '{name}' of user '{}'",
                    owner.name
                ),
            ));
        }
        groups.remove(idx);
        let encoded = format_group(&groups)?;
        atomic_write_etc(fs, GROUP_PATH, encoded.as_bytes(), GROUP_MODE)?;
        Ok(())
    }
}

/// Module-level convenience wrapper around [`LocalAccountStore::authenticate_local_bootstrap_at`].
///
/// Permits empty-password `root` **strictly** for trusted local TTY/seat bootstrap when
/// `uid == 0 && shadow.password_hash.is_empty()` and the account is unexpired at `now_secs`.
/// **NEVER** use for remote or cloud authentication.
pub fn authenticate_local_bootstrap_at(
    fs: &dyn AccountFs,
    username: &str,
    password: &str,
    now_secs: u64,
) -> Result<Identity> {
    LocalAccountStore::new().authenticate_local_bootstrap_at(fs, username, password, now_secs)
}

/// Metadata recorded per file in [`MemoryAccountFs`] (for portable unit tests and verification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryFile {
    pub data: Vec<u8>,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
}

/// Portable in-memory implementation of [`AccountFs`] with optional fault injection to test
/// crash-atomic temp-file + `rename()` behavior.
#[derive(Clone, Debug, Default)]
pub struct MemoryAccountFs {
    pub files: BTreeMap<String, MemoryFile>,
    pub dirs: BTreeMap<String, (u16, u32, u32)>,
    pub fail_next_rename: bool,
    pub fail_next_write: bool,
    pub write_log: Vec<(String, u16, u32, u32)>,
    pub rename_log: Vec<(String, String)>,
}

impl MemoryAccountFs {
    pub fn seeded() -> Self {
        let mut fs = Self::default();
        seed_default_etc(&mut fs).expect("default /etc seed");
        fs.write_log.clear();
        fs.rename_log.clear();
        fs
    }
}

impl AccountFs for MemoryAccountFs {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.files
            .get(path)
            .map(|f| f.data.clone())
            .ok_or_else(|| Error::new(Errno::ENOENT))
    }

    fn write_file(&mut self, path: &str, data: &[u8], mode: u16, uid: u32, gid: u32) -> Result<()> {
        if self.fail_next_write {
            self.fail_next_write = false;
            return Err(Error::because(Errno::EIO, "injected write failure"));
        }
        self.write_log.push((path.to_owned(), mode, uid, gid));
        self.files.insert(
            path.to_owned(),
            MemoryFile {
                data: data.to_vec(),
                mode,
                uid,
                gid,
            },
        );
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        if self.fail_next_rename {
            self.fail_next_rename = false;
            return Err(Error::because(Errno::EIO, "injected rename failure"));
        }
        self.rename_log.push((from.to_owned(), to.to_owned()));
        if let Some(file) = self.files.remove(from) {
            self.files.insert(to.to_owned(), file);
            return Ok(());
        }
        if let Some(dir_meta) = self.dirs.remove(from) {
            self.dirs.insert(to.to_owned(), dir_meta);
            let prefix = format!("{from}/");
            let child_files: Vec<String> = self
                .files
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for old_key in child_files {
                if let Some(f) = self.files.remove(&old_key) {
                    self.files
                        .insert(format!("{to}{}", &old_key[from.len()..]), f);
                }
            }
            let child_dirs: Vec<String> = self
                .dirs
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for old_key in child_dirs {
                if let Some(d) = self.dirs.remove(&old_key) {
                    self.dirs
                        .insert(format!("{to}{}", &old_key[from.len()..]), d);
                }
            }
            return Ok(());
        }
        Err(Error::new(Errno::ENOENT))
    }

    fn remove_file(&mut self, path: &str) -> Result<()> {
        self.files
            .remove(path)
            .map(|_| ())
            .ok_or_else(|| Error::new(Errno::ENOENT))
    }

    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path) || self.dirs.contains_key(path)
    }

    fn mkdir_p(&mut self, path: &str, mode: u16, uid: u32, gid: u32) -> Result<()> {
        let mut cur = String::new();
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for (i, part) in parts.iter().enumerate() {
            cur.push('/');
            cur.push_str(part);
            let is_leaf = i + 1 == parts.len();
            if is_leaf {
                self.dirs.insert(cur.clone(), (mode, uid, gid));
            } else {
                self.dirs.entry(cur.clone()).or_insert((0o755, 0, 0));
            }
        }
        Ok(())
    }

    fn remove_dir_all(&mut self, path: &str) -> Result<()> {
        let prefix = format!("{path}/");
        self.files.retain(|k, _| !k.starts_with(&prefix));
        self.dirs
            .retain(|k, _| k != path && !k.starts_with(&prefix));
        Ok(())
    }

    fn validate_removable_home(&self, path: &str, expected_uid: u32) -> Result<()> {
        if self.files.contains_key(path) {
            return Err(Error::because(
                Errno::ENOTDIR,
                format!("refusing to remove non-directory home '{path}'"),
            ));
        }
        if let Some(&(_, uid, _)) = self.dirs.get(path)
            && uid != expected_uid
        {
            return Err(Error::because(
                Errno::EPERM,
                format!(
                    "refusing to remove home '{path}' owned by uid {uid} (expected {expected_uid})"
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingReadFs {
        inner: MemoryAccountFs,
        fail_path: String,
        fail_errno: Errno,
        fail_rename_to: Option<&'static str>,
    }

    impl AccountFs for FailingReadFs {
        fn read_file(&self, path: &str) -> Result<Vec<u8>> {
            if path == self.fail_path {
                return Err(Error::because(self.fail_errno, "injected read error"));
            }
            self.inner.read_file(path)
        }

        fn write_file(
            &mut self,
            path: &str,
            data: &[u8],
            mode: u16,
            uid: u32,
            gid: u32,
        ) -> Result<()> {
            self.inner.write_file(path, data, mode, uid, gid)
        }

        fn rename(&mut self, from: &str, to: &str) -> Result<()> {
            if self.fail_rename_to == Some(to) {
                self.fail_rename_to = None;
                return Err(Errno::EIO.into());
            }
            self.inner.rename(from, to)
        }

        fn remove_file(&mut self, path: &str) -> Result<()> {
            self.inner.remove_file(path)
        }

        fn exists(&self, path: &str) -> bool {
            self.inner.exists(path)
        }

        fn mkdir_p(&mut self, path: &str, mode: u16, uid: u32, gid: u32) -> Result<()> {
            self.inner.mkdir_p(path, mode, uid, gid)
        }

        fn remove_dir_all(&mut self, path: &str) -> Result<()> {
            self.inner.remove_dir_all(path)
        }

        fn validate_removable_home(&self, path: &str, expected_uid: u32) -> Result<()> {
            self.inner.validate_removable_home(path, expected_uid)
        }
    }

    #[test]
    fn account_edits_restore_all_files_on_a_late_rename_error() {
        let mut store = LocalAccountStore::new();
        let root = Identity::root();
        let mut inner = MemoryAccountFs::seeded();
        store
            .useradd(
                &mut inner,
                &root,
                UseraddReq {
                    name: "target".into(),
                    groups: vec!["wheel".into()],
                    ..Default::default()
                },
                [9; 16],
            )
            .unwrap();
        let mut fs = FailingReadFs {
            inner,
            fail_path: String::new(),
            fail_errno: Errno::EIO,
            fail_rename_to: None,
        };
        for op in ["add", "modify", "delete"] {
            let initial = fs.inner.files.clone();
            let err = match op {
                "add" => {
                    fs.fail_rename_to = Some(SHADOW_PATH);
                    store
                        .useradd(
                            &mut fs,
                            &root,
                            UseraddReq {
                                name: "alice".into(),
                                ..Default::default()
                            },
                            [0; 16],
                        )
                        .unwrap_err()
                }
                "modify" => {
                    fs.fail_rename_to = Some(SHADOW_PATH);
                    store
                        .usermod(
                            &mut fs,
                            &root,
                            UsermodReq {
                                name: "target".into(),
                                rename: Some("alice".into()),
                                ..Default::default()
                            },
                        )
                        .unwrap_err()
                }
                _ => {
                    fs.fail_rename_to = Some(GROUP_PATH);
                    store.userdel(&mut fs, &root, "target", false).unwrap_err()
                }
            };
            assert_eq!(err.errno, Errno::EIO);
            assert_eq!(fs.inner.files, initial, "{op}");
        }
    }

    #[test]
    fn sudo_denials_override_a_group_grant_and_malformed_policy_denies() {
        let mut fs = MemoryAccountFs::seeded();
        let store = LocalAccountStore::new();
        let user = store
            .useradd(
                &mut fs,
                &Identity::root(),
                UseraddReq {
                    name: "alice".into(),
                    groups: vec!["wheel".into()],
                    ..Default::default()
                },
                [0; 16],
            )
            .unwrap();
        fs.write_file("/etc/hostname", b"station.example\n", 0o644, 0, 0)
            .unwrap();
        for (last, expected) in [
            ("alice ALL=(ALL:ALL) !ALL", SudoCheck::Denied),
            ("alice ALL=(root) !/bin/sh", SudoCheck::Denied),
            ("malformed", SudoCheck::Denied),
            ("#1001 ALL=(ALL) !ALL", SudoCheck::Denied),
            ("alice -..=(root) ALL", SudoCheck::Denied),
            ("bob ALL=(bad", SudoCheck::Denied),
            ("alice ALL=(nobody) !ALL", SudoCheck::AllowedNoPassword),
            ("alice STATION=(root) !ALL", SudoCheck::Denied),
            ("alice elsewhere=(root) !ALL", SudoCheck::AllowedNoPassword),
            ("Defaults env_reset", SudoCheck::AllowedNoPassword),
        ] {
            let policy = format!("%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n{last}\n");
            fs.write_file(SUDOERS_PATH, policy.as_bytes(), SUDOERS_MODE, 0, 0)
                .unwrap();
            assert_eq!(
                store.check_sudo(&fs, user.uid, &[10], 1, 0).unwrap(),
                expected,
                "{last}"
            );
        }
        fs.remove_file("/etc/hostname").unwrap();
        fs.write_file(
            SUDOERS_PATH,
            b"%wheel ALL=(ALL) NOPASSWD: ALL\nalice station=(root) !ALL\n",
            SUDOERS_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            store.check_sudo(&fs, user.uid, &[10], 1, 0).unwrap(),
            SudoCheck::Denied
        );
    }

    #[test]
    fn transient_read_errors_propagate_without_seeding_or_overwriting_etc() {
        let mut inner = MemoryAccountFs::seeded();
        inner
            .write_file(
                GROUP_PATH,
                b"root:x:0:\nwheel:x:10:\nexportd:x:998:\nnogroup:x:65534:\ncustom:x:2000:\n",
                GROUP_MODE,
                0,
                0,
            )
            .unwrap();
        let original_group = inner.read_file(GROUP_PATH).unwrap();
        let original_shadow = inner.read_file(SHADOW_PATH).unwrap();
        let original_sudoers = inner.read_file(SUDOERS_PATH).unwrap();

        let mut fs = FailingReadFs {
            inner,
            fail_path: PASSWD_PATH.to_owned(),
            fail_errno: Errno::EIO,
            fail_rename_to: None,
        };
        let mut store = LocalAccountStore::new();
        let root = Identity::root();

        assert_eq!(store.list_users(&fs).unwrap_err().errno, Errno::EIO);
        assert_eq!(
            store
                .useradd(
                    &mut fs,
                    &root,
                    UseraddReq {
                        name: "alice".into(),
                        ..Default::default()
                    },
                    [1; 16],
                )
                .unwrap_err()
                .errno,
            Errno::EIO
        );
        assert_eq!(
            store
                .passwd(
                    &mut fs,
                    &root,
                    Some("root"),
                    None,
                    "strong-password-1234",
                    false,
                    [2; 16],
                )
                .unwrap_err()
                .errno,
            Errno::EIO
        );
        assert_eq!(
            store.groupdel(&mut fs, &root, "custom").unwrap_err().errno,
            Errno::EIO
        );

        // No file was overwritten or seeded with defaults!
        assert_eq!(fs.inner.read_file(GROUP_PATH).unwrap(), original_group);
        assert_eq!(fs.inner.read_file(SHADOW_PATH).unwrap(), original_shadow);
        assert_eq!(fs.inner.read_file(SUDOERS_PATH).unwrap(), original_sudoers);
    }

    #[test]
    fn userdel_remove_home_rejects_shared_system_and_mismatched_owner_before_mutating_etc() {
        let mut fs = MemoryAccountFs::seeded();
        let mut store = LocalAccountStore::new();
        let root = Identity::root();

        // 1. Shared home between two users (`alice` and `bob` share `/srv/shared`).
        fs.mkdir_p("/srv/shared", 0o755, 1000, 1000).unwrap();
        let alice = store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "alice".into(),
                    home: Some("/srv/shared".into()),
                    create_home: false,
                    ..Default::default()
                },
                [1; 16],
            )
            .unwrap();
        let _bob = store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "bob".into(),
                    home: Some("/srv/shared".into()),
                    create_home: false,
                    ..Default::default()
                },
                [2; 16],
            )
            .unwrap();
        let passwd_before = fs.read_file(PASSWD_PATH).unwrap();
        assert_eq!(
            store
                .userdel(&mut fs, &root, "alice", true)
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        assert!(fs.exists("/srv/shared"));
        assert_eq!(fs.read_file(PASSWD_PATH).unwrap(), passwd_before);

        // 2. Nested user home inside deleted user's home (`/home/team` vs `/home/team/sub`).
        fs.mkdir_p("/home/team/sub", 0o750, 1004, 1004).unwrap();
        fs.dirs.insert("/home/team".into(), (0o750, 1003, 1003));
        let _lead = store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "lead".into(),
                    uid: Some(1003),
                    home: Some("/home/team".into()),
                    create_home: false,
                    ..Default::default()
                },
                [3; 16],
            )
            .unwrap();
        let _member = store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "member".into(),
                    uid: Some(1004),
                    home: Some("/home/team/sub".into()),
                    create_home: false,
                    ..Default::default()
                },
                [4; 16],
            )
            .unwrap();
        assert_eq!(
            store
                .userdel(&mut fs, &root, "lead", true)
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        assert!(fs.exists("/home/team/sub"));

        // 3. Protected system paths MUST be rejected before mutating `/etc/*`.
        for sys_path in [
            "/", "/home", "/root", "/etc", "/usr", "/var", "/tmp", "/run", "/dev", "/proc", "/sys",
            "/bin", "/sbin", "/lib", "/mnt", "/opt", "/srv",
        ] {
            let uname = format!("svc_{}", sys_path.trim_start_matches('/').replace('/', "_"));
            let uname = if uname == "svc_" {
                "svc_rootdir".to_string()
            } else {
                uname
            };
            store
                .useradd(
                    &mut fs,
                    &root,
                    UseraddReq {
                        name: uname.clone(),
                        home: Some(sys_path.into()),
                        create_home: false,
                        ..Default::default()
                    },
                    [5; 16],
                )
                .unwrap();
            let pw_snap = fs.read_file(PASSWD_PATH).unwrap();
            assert_eq!(
                store
                    .userdel(&mut fs, &root, &uname, true)
                    .unwrap_err()
                    .errno,
                Errno::EPERM,
                "expected EPERM for protected path {sys_path}"
            );
            assert_eq!(
                fs.read_file(PASSWD_PATH).unwrap(),
                pw_snap,
                "passwd mutated on rejected protected path {sys_path}"
            );
        }

        // 4. Mismatched directory ownership (`charlie`'s home owned by `alice.uid`).
        fs.mkdir_p("/home/foreign", 0o750, alice.uid, alice.gid)
            .unwrap();
        store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "charlie".into(),
                    home: Some("/home/foreign".into()),
                    create_home: false,
                    ..Default::default()
                },
                [6; 16],
            )
            .unwrap();
        let pw_snap = fs.read_file(PASSWD_PATH).unwrap();
        assert_eq!(
            store
                .userdel(&mut fs, &root, "charlie", true)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert!(fs.exists("/home/foreign"));
        assert_eq!(fs.read_file(PASSWD_PATH).unwrap(), pw_snap);

        // 5. Non-directory home (regular file at home path).
        fs.write_file("/home/afile", b"hello", 0o600, 1050, 1050)
            .unwrap();
        store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "dave".into(),
                    uid: Some(1050),
                    home: Some("/home/afile".into()),
                    create_home: false,
                    ..Default::default()
                },
                [7; 16],
            )
            .unwrap();
        assert_eq!(
            store
                .userdel(&mut fs, &root, "dave", true)
                .unwrap_err()
                .errno,
            Errno::ENOTDIR
        );
        assert!(fs.exists("/home/afile"));
    }

    #[test]
    fn check_sudo_with_timestamps_isolates_sessions_per_uid_and_sid() {
        let mut fs = MemoryAccountFs::seeded();
        let store = LocalAccountStore::new();
        let alice = store
            .useradd(
                &mut fs,
                &Identity::root(),
                UseraddReq {
                    name: "alice".into(),
                    groups: vec!["wheel".into()],
                    ..Default::default()
                },
                [0x12; 16],
            )
            .unwrap();
        assert_eq!(alice.uid, 1000);
        fs.write_file(
            SUDOERS_PATH,
            b"root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\n",
            SUDOERS_MODE,
            0,
            0,
        )
        .unwrap();
        let mut ts = BTreeMap::new();
        ts.insert((alice.uid, 11), 2000);

        assert_eq!(
            store
                .check_sudo_with_timestamps(&fs, alice.uid, &[alice.gid, 10], 11, 1999, &ts)
                .unwrap(),
            SudoCheck::AllowedNoPassword
        );
        // Different SID must NOT inherit session 11's timestamp.
        assert_eq!(
            store
                .check_sudo_with_timestamps(&fs, alice.uid, &[alice.gid, 10], 22, 1999, &ts)
                .unwrap(),
            SudoCheck::RequiresPassword
        );
        // Expired timestamp (now == expiry) requires password again.
        assert_eq!(
            store
                .check_sudo_with_timestamps(&fs, alice.uid, &[alice.gid, 10], 11, 2000, &ts)
                .unwrap(),
            SudoCheck::RequiresPassword
        );
    }

    #[test]
    fn resolve_user_propagates_missing_default_user_and_corrupt_files_without_fallback() {
        let mut fs = MemoryAccountFs::seeded();
        let store = LocalAccountStore::new();
        let root = Identity::root();

        // Clean root-only bootstrap MUST NOT seed `user:1000` or `/home/user`!
        assert!(!fs.exists("/home/user"));
        assert_eq!(
            store.resolve_user(&fs, "user").unwrap_err().errno,
            Errno::ENOENT
        );
        let root_id = store.resolve_user(&fs, "root").unwrap();
        assert_eq!(root_id.id, 0);

        // First dynamically added static user allocates uid 1000 (non-wheel).
        let bob = store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "bob".into(),
                    ..Default::default()
                },
                [8; 16],
            )
            .unwrap();
        assert_eq!(bob.uid, 1000);
        // Looking up missing `user` MUST fail with ENOENT, never synthesize UID 1000 wheel!
        assert_eq!(
            store.resolve_user(&fs, "user").unwrap_err().errno,
            Errno::ENOENT
        );

        // Corrupt `/etc/passwd` MUST fail with EINVAL.
        fs.write_file(PASSWD_PATH, b"broken:line\n", PASSWD_MODE, 0, 0)
            .unwrap();
        assert_eq!(
            store.resolve_user(&fs, "bob").unwrap_err().errno,
            Errno::EINVAL
        );
    }

    #[test]
    fn shadow_aging_and_expiry_fields_preserved_verbatim_across_all_mutations() {
        let mut fs = MemoryAccountFs::seeded();
        let mut store = LocalAccountStore::new();
        let root = Identity::root();
        store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "user".into(),
                    ..Default::default()
                },
                [0x13; 16],
            )
            .unwrap();
        let custom_shadow = "\
root::19001:0:99999:7:::\n\
user:!:19123:5:90:14:7:20500:reserved1\n\
nobody:*:18000:1:365:30:10:25000:\n";
        fs.write_file(SHADOW_PATH, custom_shadow.as_bytes(), SHADOW_MODE, 0, 0)
            .unwrap();

        // 1. `passwd` preserves both target's and untouched records' aging/expiry fields.
        store
            .passwd(
                &mut fs,
                &root,
                Some("user"),
                None,
                "strong-user-password-123",
                false,
                [0x44; 16],
            )
            .unwrap();
        let after_passwd = String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap();
        let parsed = parse_shadow(&after_passwd).unwrap();
        assert_eq!(parsed[0].extra_fields, "19001:0:99999:7:::");
        assert_eq!(parsed[1].extra_fields, "19123:5:90:14:7:20500:reserved1");
        assert_eq!(parsed[2].extra_fields, "18000:1:365:30:10:25000:");

        // 2. `usermod --lock` and `--unlock` preserve aging/expiry fields verbatim.
        store
            .usermod(
                &mut fs,
                &root,
                UsermodReq {
                    name: "user".into(),
                    lock: true,
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .usermod(
                &mut fs,
                &root,
                UsermodReq {
                    name: "user".into(),
                    unlock: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let after_lock_unlock =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        assert_eq!(
            after_lock_unlock[1].extra_fields,
            "19123:5:90:14:7:20500:reserved1"
        );
        assert_eq!(
            after_lock_unlock[2].extra_fields,
            "18000:1:365:30:10:25000:"
        );

        // 3. `useradd` and `userdel` preserve all existing records' aging/expiry fields verbatim.
        store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "alice".into(),
                    ..Default::default()
                },
                [0x55; 16],
            )
            .unwrap();
        let after_add =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        assert_eq!(after_add[1].extra_fields, "19123:5:90:14:7:20500:reserved1");
        assert_eq!(after_add[3].name, "alice");
        assert_eq!(after_add[3].extra_fields, DEFAULT_SHADOW_EXTRA_FIELDS);

        store.userdel(&mut fs, &root, "alice", false).unwrap();
        let after_del =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        assert_eq!(after_del.len(), 3);
        assert_eq!(after_del[0].extra_fields, "19001:0:99999:7:::");
        assert_eq!(after_del[1].extra_fields, "19123:5:90:14:7:20500:reserved1");
        assert_eq!(after_del[2].extra_fields, "18000:1:365:30:10:25000:");
    }

    #[test]
    fn expired_shadow_account_and_password_denied_at_expiry_boundary() {
        let mut fs = MemoryAccountFs::seeded();
        let mut store = LocalAccountStore::new();
        let root = Identity::root();

        // Create account `bob` with a valid password and sudo requiring password.
        store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "bob".into(),
                    password: Some("bob-strong-passphrase".into()),
                    ..Default::default()
                },
                [0x77; 16],
            )
            .unwrap();
        fs.write_file(
            SUDOERS_PATH,
            b"root ALL=(ALL:ALL) ALL\nbob ALL=(ALL:ALL) ALL\n",
            0o440,
            0,
            0,
        )
        .unwrap();

        // Set `bob`'s shadow aging: last_change=19000, min=0, max=90, warn=7, inact=10, expire=20000.
        let mut shadows =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        let bob_shadow = shadows.iter_mut().find(|s| s.name == "bob").unwrap();
        bob_shadow.extra_fields = "19000:0:90:7:10:20000:".into();
        assert!(!bob_shadow.aging().password_change_required());
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();

        // Day 19090 (exactly last_change + max = 19090, before expire 20000): allowed!
        let day_19090 = 19_090u64 * 86_400;
        let bob_id = store
            .authenticate_at(&fs, "bob", "bob-strong-passphrase", day_19090)
            .unwrap();
        store
            .sudo_authenticate(&fs, &bob_id, 1, Some("bob-strong-passphrase"), day_19090)
            .unwrap();
        store.sudo_revoke(bob_id.id, 1);

        // Day 19091 (past max password age 19000 + 90): password expired -> EACCES!
        let day_19091 = 19_091u64 * 86_400;
        assert_eq!(
            store
                .authenticate_at(&fs, "bob", "bob-strong-passphrase", day_19091)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            store
                .sudo_authenticate(&fs, &bob_id, 1, Some("bob-strong-passphrase"), day_19091)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Now test pure account `expire=20000` (unlimited password max age):
        let mut shadows =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        shadows
            .iter_mut()
            .find(|s| s.name == "bob")
            .unwrap()
            .extra_fields = "19000:0::7::20000:".into();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();

        // Day 19999 (last day before expire=20000): allowed!
        let day_19999 = 19_999u64 * 86_400 + 86_399;
        assert!(
            store
                .authenticate_at(&fs, "bob", "bob-strong-passphrase", day_19999)
                .is_ok()
        );
        // Day 20000 (exact expiry boundary): denied for both login and sudo!
        let day_20000 = 20_000u64 * 86_400;
        assert_eq!(
            store
                .authenticate_at(&fs, "bob", "bob-strong-passphrase", day_20000)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            store
                .sudo_authenticate(&fs, &bob_id, 2, Some("bob-strong-passphrase"), day_20000)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // `expire = 0` is always expired even at timestamp 0.
        let mut shadows =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        shadows
            .iter_mut()
            .find(|s| s.name == "bob")
            .unwrap()
            .extra_fields = "0:0:99999:7::0:".into();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            store
                .authenticate_at(&fs, "bob", "bob-strong-passphrase", 0)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // KERNEL3-P2-01: positive day-based expiry (`sp_expire > 0` or `sp_lstchg > 0 && sp_max > 0`)
        // MUST fail closed when given timestamp `0` (broken/missing wall clock) instead of
        // silently bypassing expiry!
        let mut shadows =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        shadows
            .iter_mut()
            .find(|s| s.name == "bob")
            .unwrap()
            .extra_fields = "19000:0::7::20000:".into();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            store
                .authenticate_at(&fs, "bob", "bob-strong-passphrase", 0)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        let mut shadows =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        shadows
            .iter_mut()
            .find(|s| s.name == "bob")
            .unwrap()
            .extra_fields = "19000:0:90:7:10::".into();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            store
                .authenticate_at(&fs, "bob", "bob-strong-passphrase", 0)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
    }

    #[test]
    fn argon2id_phc_bounds_and_interoperability_enforced_before_allocation() {
        use argon2::{PasswordHash, PasswordVerifier};

        let salt = [0x42u8; 16];
        let encoded = hash_password("correct horse battery staple", salt);
        assert!(encoded.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(verify_password("correct horse battery staple", &encoded));
        assert!(!verify_password("wrong horse battery staple", &encoded));

        // Verify emitted PHC string parses & verifies with RustCrypto `argon2::PasswordHash`.
        let parsed = PasswordHash::new(&encoded).expect("valid PHC Argon2id string");
        argon2::Argon2::default()
            .verify_password(b"correct horse battery staple", &parsed)
            .expect("argon2 crate PasswordVerifier matches our PHC hash");

        // Boundary parameters: lower bound (m=47104, t=1, p=1) and upper p bound (m=47104, t=1, p=4) succeed!
        let min_hash =
            hash_password_with_params("boundary-pass-min", &salt, ARGON2_MIN_M_COST, 1, 1)
                .expect("min bounds valid");
        assert!(min_hash.starts_with("$argon2id$v=19$m=47104,t=1,p=1$"));
        assert!(verify_password("boundary-pass-min", &min_hash));

        let p4_hash =
            hash_password_with_params("boundary-pass-p4", &salt, ARGON2_MIN_M_COST, 1, 4)
                .expect("p=4 valid");
        assert!(verify_password("boundary-pass-p4", &p4_hash));

        // Out-of-bounds parameter rejection on hash_password_with_params:
        assert!(hash_password_with_params("p", &salt, ARGON2_MIN_M_COST - 1, 1, 1).is_err());
        assert!(hash_password_with_params("p", &salt, ARGON2_MAX_M_COST + 1, 1, 1).is_err());
        assert!(hash_password_with_params("p", &salt, 65_536, 0, 1).is_err());
        assert!(hash_password_with_params("p", &salt, 65_536, ARGON2_MAX_T_COST + 1, 1).is_err());
        assert!(hash_password_with_params("p", &salt, 65_536, 1, 0).is_err());
        assert!(hash_password_with_params("p", &salt, 65_536, 1, ARGON2_MAX_P_COST + 1).is_err());
        assert!(hash_password_with_params("p", &[0x11; 15], 65_536, 1, 1).is_err());

        // Out-of-bounds / downgraded / DoS PHC strings MUST return false immediately (before allocation!):
        let b64_salt = STANDARD_NO_PAD.encode(salt);
        let b64_hash = STANDARD_NO_PAD.encode([0x55u8; 32]);
        let b64_short_hash = STANDARD_NO_PAD.encode([0x55u8; 16]);
        let b64_long_hash = STANDARD_NO_PAD.encode([0x55u8; 64]);
        let b64_short_salt = STANDARD_NO_PAD.encode([0x11u8; 8]);
        for rejected in [
            // m below floor (downgrade) and above ceiling (OOM DoS — 4 GiB would OOM if allocated!)
            format!("$argon2id$v=19$m=47103,t=3,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$v=19$m=1024,t=1,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$v=19$m=262145,t=1,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$v=19$m=4194304,t=1,p=1${b64_salt}${b64_hash}"),
            // t out of range
            format!("$argon2id$v=19$m=65536,t=0,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$v=19$m=65536,t=11,p=1${b64_salt}${b64_hash}"),
            // p out of range
            format!("$argon2id$v=19$m=65536,t=1,p=0${b64_salt}${b64_hash}"),
            format!("$argon2id$v=19$m=65536,t=1,p=5${b64_salt}${b64_hash}"),
            // wrong output length or salt length
            format!("$argon2id$v=19$m=65536,t=1,p=1${b64_salt}${b64_short_hash}"),
            format!("$argon2id$v=19$m=65536,t=1,p=1${b64_salt}${b64_long_hash}"),
            format!("$argon2id$v=19$m=65536,t=1,p=1${b64_short_salt}${b64_hash}"),
            // wrong algorithm or version or padded base64 or legacy PBKDF2
            format!("$argon2i$v=19$m=65536,t=3,p=1${b64_salt}${b64_hash}"),
            format!("$argon2d$v=19$m=65536,t=3,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$v=16$m=65536,t=3,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$m=65536,t=3,p=1${b64_salt}${b64_hash}"),
            format!("$argon2id$v=19$m=65536,t=3,p=1${b64_salt}==${b64_hash}="),
            format!("$pbkdf2-sha256$i=100000${b64_salt}${b64_hash}"),
            "!".to_string(),
            "*".to_string(),
            "".to_string(),
            format!("!{encoded}"),
        ] {
            assert!(
                !validate_argon2id_phc(&rejected),
                "expected validate_argon2id_phc rejection for {rejected}"
            );
            assert!(
                !verify_password("correct horse battery staple", &rejected),
                "expected rejection for {rejected}"
            );
        }
        assert!(validate_argon2id_phc(&encoded));
        assert!(verify_argon2id_phc(b"correct horse battery staple", &encoded));
        assert!(!verify_argon2id_phc(b"", &encoded));
        // 64-byte upper salt bound validates and verifies cleanly.
        let max_salt_hash =
            hash_password_with_params("max-salt-pass", &[0x99u8; 64], ARGON2_MIN_M_COST, 1, 1)
                .expect("64-byte salt valid");
        assert!(validate_argon2id_phc(&max_salt_hash));
        assert!(verify_argon2id_phc(b"max-salt-pass", &max_salt_hash));
        let b64_long_salt = STANDARD_NO_PAD.encode([0x99u8; 65]);
        assert!(!validate_argon2id_phc(&format!(
            "$argon2id$v=19$m=47104,t=1,p=1${b64_long_salt}${b64_hash}"
        )));
    }

    #[test]
    fn local_bootstrap_permits_passwordless_root_strictly_when_unexpired() {
        let mut fs = MemoryAccountFs::seeded();
        let mut store = LocalAccountStore::new();
        let root = Identity::root();
        let now = 1_700_000_000u64;

        // Seeded shadow has passwordless root (`root::0:0:99999:7:::`) and no `user:1000`.
        let passwd_text = String::from_utf8(fs.read_file(PASSWD_PATH).unwrap()).unwrap();
        let group_text = String::from_utf8(fs.read_file(GROUP_PATH).unwrap()).unwrap();
        let shadow_text = String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap();
        assert!(!passwd_text.contains("user:"));
        assert!(!group_text.contains("user"));
        assert!(shadow_text.starts_with("root::0:0:99999:7:::\n"));
        assert!(!fs.exists("/home/user"));
        assert!(fs.exists("/root"));

        // Strict password verification and `authenticate_at` ALWAYS reject empty root password.
        assert!(!verify_password("", ""));
        assert_eq!(
            store.authenticate_at(&fs, "root", "", now).unwrap_err().errno,
            Errno::EACCES
        );

        // Trusted local bootstrap permits empty-password `root` (including `now == 0` when no
        // day-based expiry is set), via both free function and method.
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "", now).unwrap().id,
            0
        );
        assert_eq!(
            store
                .authenticate_local_bootstrap_at(&fs, "root", "", 0)
                .unwrap()
                .id,
            0
        );
        // Rejects non-empty password while root is passwordless.
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "unexpected", now)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Non-root account with empty shadow hash MUST NEVER authenticate via local bootstrap!
        store
            .useradd(
                &mut fs,
                &root,
                UseraddReq {
                    name: "alice".into(),
                    ..Default::default()
                },
                [0x01; 16],
            )
            .unwrap();
        let mut shadows =
            parse_shadow(&String::from_utf8(fs.read_file(SHADOW_PATH).unwrap()).unwrap()).unwrap();
        shadows
            .iter_mut()
            .find(|s| s.name == "alice")
            .unwrap()
            .password_hash = String::new();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "alice", "", now)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Expired passwordless `root` is denied (both `expire = 0` and day-based boundary + missing clock).
        shadows
            .iter_mut()
            .find(|s| s.name == "root")
            .unwrap()
            .extra_fields = "0:0:99999:7::0:".into();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "", 0)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        shadows
            .iter_mut()
            .find(|s| s.name == "root")
            .unwrap()
            .extra_fields = "19000:0::7::20000:".into();
        fs.write_file(
            SHADOW_PATH,
            format_shadow(&shadows).unwrap().as_bytes(),
            SHADOW_MODE,
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "", 0)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert!(authenticate_local_bootstrap_at(&fs, "root", "", 19_999 * 86_400).is_ok());
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "", 20_000 * 86_400)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Locked `root` (`!` or `*`) is strictly rejected even with empty password.
        for locked_marker in ["!", "*"] {
            shadows
                .iter_mut()
                .find(|s| s.name == "root")
                .unwrap()
                .extra_fields = DEFAULT_SHADOW_EXTRA_FIELDS.into();
            shadows
                .iter_mut()
                .find(|s| s.name == "root")
                .unwrap()
                .password_hash = locked_marker.into();
            fs.write_file(
                SHADOW_PATH,
                format_shadow(&shadows).unwrap().as_bytes(),
                SHADOW_MODE,
                0,
                0,
            )
            .unwrap();
            assert_eq!(
                authenticate_local_bootstrap_at(&fs, "root", "", now)
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
        }

        // Once root sets a password, empty password fails and only the real password passes.
        store
            .passwd(
                &mut fs,
                &root,
                Some("root"),
                None,
                "root-strong-passphrase-1",
                false,
                [0x55; 16],
            )
            .unwrap();
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "", now)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "wrong-pass", now)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            authenticate_local_bootstrap_at(&fs, "root", "root-strong-passphrase-1", now)
                .unwrap()
                .id,
            0
        );
    }
}
