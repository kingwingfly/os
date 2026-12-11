#![forbid(unsafe_code)]
//! PQC-sealed service credential discovery, validation, unsealing, isolated read-only `tmpfs`
//! mounting (`/run/credentials/<unit>/`), and teardown for PID 1 (`Phase 5 #136`).
//!
//! Security invariants:
//! - Never follows symlinks along any ancestor directory or file for credential blobs, host
//!   private keys, or `/run/credentials/<unit>/` mountpoints.
//! - Private key files (`/var/lib/os/credstore/host.mlkem1024.key`,
//!   `/var/lib/os/credstore/keys/<key_id>.key`, `/boot/os/credstore/host.mlkem1024.key`) must be
//!   regular files owned by `uid == 0` with `(mode & 0o077) == 0`, beneath root-owned,
//!   non-group/world-writable directories (`uid == 0 && (mode & 0o022) == 0`).
//! - Decrypts ALL declared `.cred` blobs via `pqc_auth::creds::unseal_cred_v1_with_policy`
//!   BEFORE mounting any `tmpfs` (fail closed on `WrongUnit`, `WrongName`, `Expired`,
//!   `KeyMismatch`, `AuthFailed`, or format errors).
//! - Mounts an isolated per-unit `tmpfs` at `/run/credentials/<unit>/`, writes each decrypted
//!   secret exclusively with mode `0o400` owned by `(target_uid, target_gid)`, closes the
//!   writable descriptor, sets the directory to `0o500`, and remounts strictly read-only
//!   (`MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`).
//! - Never eagerly creates `/var/lib/os/credstore` or `/var/lib/credstore.encrypted` at boot
//!   (preserves `B-04` / `R5-H11` clean `@var` forks).

use crate::unit::{valid_credential_name, valid_unit_name};
use abi::Errno;
use abi::mount_flags::{MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_RDONLY, MS_REMOUNT};
use abi::tpm_ctl::{PcrBank, TpmUnsealReq, TpmUnsealResp, validate_pre_unlock_pcrs};
use abi::umount_flags::{MNT_DETACH, UMOUNT_NOFOLLOW};
use pqc_auth::creds::{
    CRED_MAX_BLOB_LEN, CredUnsealPolicy, HostCredKeypair, MAX_CRED_PLAINTEXT_BYTES,
    inspect_cred_v1, unseal_cred_v1_with_policy,
};
use serde::Deserialize;
use std::io;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{SystemTime, UNIX_EPOCH};

/// Parent directory for per-unit isolated read-only `tmpfs` credential mounts (`0o711`, `0:0`).
pub const RUN_CREDENTIALS_DIR: &str = "/run/credentials";

/// Stage 0 SHA-384-pinned extra credentials directory (`/.extra/credentials/`).
pub const EXTRA_CREDENTIALS_DIR: &str = "/.extra/credentials";

/// Writable host encrypted credential store directory (`/var/lib/credstore.encrypted/`).
pub const VAR_CREDSTORE_ENCRYPTED_DIR: &str = "/var/lib/credstore.encrypted";

/// Primary host `ML-KEM-1024` credential decryption keypair path (`0o600`, `0:0`).
pub const HOST_CRED_KEY_PATH: &str = "/var/lib/os/credstore/host.mlkem1024.key";

/// Primary TPM2-sealed host `ML-KEM-1024` credential keypair path (`0o600`, `0:0`).
pub const HOST_TPM2_CRED_KEY_PATH: &str = "/var/lib/os/credstore/tpm2.credkey.json";

/// Multi-key / org-key lookup directory (`/var/lib/os/credstore/keys/<96-hex-key_id>.key`).
pub const HOST_CRED_KEYS_DIR: &str = "/var/lib/os/credstore/keys";

/// Optional early-boot host `ML-KEM-1024` keypair path (`/boot/os/credstore/host.mlkem1024.key`).
pub const BOOT_CRED_KEY_PATH: &str = "/boot/os/credstore/host.mlkem1024.key";

/// Optional early-boot TPM2-sealed host `ML-KEM-1024` keypair path (`/boot/os/credstore/tpm2.credkey.json`).
pub const BOOT_TPM2_CRED_KEY_PATH: &str = "/boot/os/credstore/tpm2.credkey.json";

/// Magic header prefix for `OSTC1` TPM2-sealed service credentials (`b"OSTC1\0"`).
pub const TPM2_CRED_MAGIC: &[u8; 6] = b"OSTC1\0";
/// Short 5-byte magic prefix used to detect `OSTC1` blobs before strict framing validation.
pub const TPM2_CRED_MAGIC_PREFIX: &[u8; 5] = b"OSTC1";
/// Canonical TPM2 seal purpose for `OSTC1` credentials (matches `systemd-creds`).
pub const TPM2_CRED_PURPOSE: &str = "systemd-creds";
/// Canonical TPM2 seal purpose for TPM2-sealed host `ML-KEM-1024` private keys.
pub const TPM2_HOST_KEY_PURPOSE: &str = "systemd-creds:host-key";
/// Canonical JSON format identifier for `tpm2.credkey.json`.
pub const TPM2_HOST_KEY_FORMAT: &str = "os-cred-tpm2-host-key-v1";

/// Mount source identifier for per-unit credential `tmpfs` mounts.
pub const CRED_TMPFS_SOURCE: &str = "tmpfs:creds";

/// Mount options for per-unit credential `tmpfs` mounts before read-only remount.
pub const CRED_TMPFS_OPTIONS: &str = "mode=0700,size=4m";

/// Mount flags for initial writable population of a per-unit credential `tmpfs`.
pub const CRED_TMPFS_MOUNT_FLAGS: u64 = MS_NODEV | MS_NOSUID | MS_NOEXEC;

/// Mount flags for locking a populated per-unit credential `tmpfs` strictly read-only.
pub const CRED_TMPFS_REMOUNT_RO_FLAGS: u64 =
    MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;

/// Maximum accepted byte length of a JSON `HostCredKeypair` file (`64 KiB`).
pub const MAX_CRED_KEY_FILE_BYTES: usize = 64 * 1024;

/// Minimal `lstat` metadata required for credential and host-key security validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredStat {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
}

impl CredStat {
    pub const fn is_dir(self) -> bool {
        (self.mode & abi::S_IFMT) == abi::S_IFDIR
    }

    pub const fn is_reg(self) -> bool {
        (self.mode & abi::S_IFMT) == abi::S_IFREG
    }

    pub const fn is_symlink(self) -> bool {
        (self.mode & abi::S_IFMT) == abi::S_IFLNK
    }

    pub const fn perm_bits(self) -> u32 {
        self.mode & 0o7777
    }
}

/// Filesystem and mount operations needed by PID 1 credential preparation and teardown.
///
/// Abstracted so the complete discovery, key-security, unsealing, `tmpfs` mount/RO-remount,
/// and teardown flows are exhaustively testable on host targets without requiring WASI.
pub trait CredFsOps {
    /// `lstat(path)` returning `Ok(None)` on `ENOENT`. Must NOT follow a trailing symlink.
    fn lstat(&self, path: &str) -> io::Result<Option<CredStat>>;

    /// Read at most `max_bytes` from `path` (failing if file exceeds `max_bytes`).
    fn read_file_bounded(&self, path: &str, max_bytes: usize) -> io::Result<Vec<u8>>;

    /// List entry names inside `path`, returning `Ok(None)` on `ENOENT`.
    fn read_dir_names(&self, path: &str) -> io::Result<Option<Vec<String>>>;

    /// Create a single directory at `path` with `mode`.
    fn mkdir(&mut self, path: &str, mode: u16) -> io::Result<()>;

    /// Remove an empty directory at `path`.
    fn remove_dir(&mut self, path: &str) -> io::Result<()>;

    /// Create a new regular file at `path` (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`), write
    /// all of `data`, set `mode`, and close the writable descriptor before returning.
    fn write_new_file(&mut self, path: &str, mode: u16, data: &[u8]) -> io::Result<()>;

    /// Change ownership of `path` without following symlinks (`lchown`).
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> io::Result<()>;

    /// Change permission mode bits of `path`.
    fn chmod(&mut self, path: &str, mode: u16) -> io::Result<()>;

    /// Perform `mount(source, target, fstype, flags, data)`.
    fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> io::Result<()>;

    /// Perform `umount2(target, flags)`.
    fn umount2(&mut self, target: &str, flags: u32) -> io::Result<()>;

    /// Unseal a TPM2-protected secret via `/dev/tpm-ctl` `TPM_IOC_UNSEAL`.
    ///
    /// Defaults to failing closed (`Unsupported`) so environments without `/dev/tpm-ctl` / TPM2
    /// hardware reject `OSTC1` credentials and TPM2-sealed host keys fail-closed.
    fn tpm_unseal(&self, _req: &TpmUnsealReq) -> io::Result<TpmUnsealResp> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no active TPM2 hardware device (/dev/tpm-ctl unavailable)",
        ))
    }
}

/// Small safe zeroizing byte buffer for raw host private key JSON and decrypted secrets.
struct ZeroizingBytes(Vec<u8>);

impl std::ops::Deref for ZeroizingBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

fn wipe_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    bytes.fill(0);
    compiler_fence(Ordering::SeqCst);
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let val_of = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = val_of(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = val_of(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err("invalid base64 padding".to_owned());
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_owned());
            }
            let c = val_of(chunk[2]).ok_or_else(|| "invalid base64 character".to_owned())?;
            if (c & 0x03) != 0 {
                return Err("invalid base64 trailing bits".to_owned());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val_of(chunk[2]).ok_or_else(|| "invalid base64 character".to_owned())?;
            let d = val_of(chunk[3]).ok_or_else(|| "invalid base64 character".to_owned())?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tpm2CredEnvelope {
    format: String,
    #[allow(dead_code)]
    scope: String,
    #[serde(default)]
    unit_name: Option<String>,
    #[serde(default)]
    cred_name: Option<String>,
    created_unix_s: u64,
    #[serde(default)]
    not_after_unix_s: Option<u64>,
    plaintext_len: usize,
    bank: PcrBank,
    pcrs: Vec<u8>,
    policy_hash_hex: String,
    pcrlock: bool,
    blob_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tpm2CredInner {
    #[serde(default)]
    unit_name: Option<String>,
    #[serde(default)]
    cred_name: Option<String>,
    created_unix_s: u64,
    #[serde(default)]
    not_after_unix_s: Option<u64>,
    plaintext_b64: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tpm2SealedHostKeyFile {
    format: String,
    host_key_id_hex: String,
    #[allow(dead_code)]
    scope: String,
    #[allow(dead_code)]
    created_unix_s: u64,
    bank: PcrBank,
    pcrs: Vec<u8>,
    policy_hash_hex: String,
    pcrlock: bool,
    blob_b64: String,
}

fn unseal_ostc1_cred_with(
    ops: &impl CredFsOps,
    blob: &[u8],
    unit_name: &str,
    cred_name: &str,
    discovered_via_unit_prefix: bool,
    now_unix_s: u64,
) -> Result<ZeroizingBytes, String> {
    let payload = blob
        .strip_prefix(TPM2_CRED_MAGIC)
        .ok_or_else(|| "corrupt OSTC1 TPM2 credential magic header".to_owned())?;
    let env: Tpm2CredEnvelope = serde_json::from_slice(payload)
        .map_err(|e| format!("corrupt OSTC1 TPM2 credential envelope: {e}"))?;
    if env.format != "os-cred-tpm2-v1" {
        return Err(format!("unsupported TPM2 credential format '{}'", env.format));
    }
    validate_pre_unlock_pcrs(&env.pcrs).map_err(|e| {
        format!(
            "TPM2 credential violates pre-unlock PCR policy: {}",
            e.text()
        )
    })?;
    if env.plaintext_len > MAX_CRED_PLAINTEXT_BYTES {
        return Err(format!(
            "TPM2 credential plaintext exceeds maximum permitted size ({MAX_CRED_PLAINTEXT_BYTES} bytes)"
        ));
    }

    let req = TpmUnsealReq {
        blob_b64: env.blob_b64.clone(),
        pcrs: env.pcrs.clone(),
        bank: Some(env.bank),
        policy_hash_hex: Some(env.policy_hash_hex.clone()),
        pcrlock: env.pcrlock,
        purpose: Some(TPM2_CRED_PURPOSE.to_owned()),
    };
    req.validate()
        .map_err(|e| format!("invalid TPM2 credential unseal request: {}", e.text()))?;

    let mut unseal_resp = ops
        .tpm_unseal(&req)
        .map_err(|e| format!("TPM2 unseal failed: {e}"))?;
    let raw_inner_res = decode_base64_std(&unseal_resp.plaintext_b64);
    wipe_string(&mut unseal_resp.plaintext_b64);
    let raw_inner = ZeroizingBytes(
        raw_inner_res.map_err(|e| format!("invalid base64 from TPM2 unseal: {e}"))?,
    );

    let mut inner: Tpm2CredInner = serde_json::from_slice(&raw_inner)
        .map_err(|e| format!("corrupt unsealed TPM2 credential payload: {e}"))?;
    if inner.unit_name != env.unit_name
        || inner.cred_name != env.cred_name
        || inner.created_unix_s != env.created_unix_s
        || inner.not_after_unix_s != env.not_after_unix_s
    {
        wipe_string(&mut inner.plaintext_b64);
        return Err("TPM2 credential envelope metadata mismatch (tampered envelope)".to_owned());
    }

    if discovered_via_unit_prefix && inner.unit_name.is_none() {
        wipe_string(&mut inner.plaintext_b64);
        return Err(format!(
            "unit binding mismatch: unit-prefixed credential for '{unit_name}' is missing authenticated unit binding"
        ));
    }
    if let Some(actual) = inner.unit_name.as_deref()
        && actual != unit_name
    {
        wipe_string(&mut inner.plaintext_b64);
        return Err(format!(
            "unit binding mismatch: credential is bound to '{actual}', expected '{unit_name}'"
        ));
    }
    if let Some(actual) = inner.cred_name.as_deref()
        && actual != cred_name
    {
        wipe_string(&mut inner.plaintext_b64);
        return Err(format!(
            "credential name binding mismatch: bound to '{actual}', expected '{cred_name}'"
        ));
    }
    if let Some(not_after) = inner.not_after_unix_s
        && (now_unix_s == 0 || now_unix_s > not_after)
    {
        wipe_string(&mut inner.plaintext_b64);
        return Err(if now_unix_s == 0 {
            format!(
                "credential expires at {not_after} and cannot be decrypted with zero/unknown host clock (now=0)"
            )
        } else {
            format!("credential expired at {not_after} (now={now_unix_s})")
        });
    }

    let pt_res = decode_base64_std(&inner.plaintext_b64);
    wipe_string(&mut inner.plaintext_b64);
    let plaintext = ZeroizingBytes(
        pt_res.map_err(|e| format!("invalid base64 plaintext in TPM2 credential: {e}"))?,
    );
    if plaintext.len() != env.plaintext_len {
        return Err("TPM2 credential plaintext length mismatch".to_owned());
    }
    if plaintext.len() > MAX_CRED_PLAINTEXT_BYTES {
        return Err(format!(
            "TPM2 credential plaintext exceeds maximum permitted size ({MAX_CRED_PLAINTEXT_BYTES} bytes)"
        ));
    }
    Ok(plaintext)
}

fn is_not_found(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || os_posix::errno_of(err) == Some(Errno::ENOENT)
}

fn is_not_mounted(err: &io::Error) -> bool {
    is_not_found(err)
        || err.kind() == io::ErrorKind::InvalidInput
        || matches!(
            os_posix::errno_of(err),
            Some(Errno::ENOENT | Errno::EINVAL)
        )
}

fn is_clean_abs_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= abi::PATH_MAX
        && !path.contains('\0')
        && (path == "/"
            || (!path.ends_with('/')
                && path[1..].split('/').all(|seg| {
                    !seg.is_empty() && seg != "." && seg != ".." && seg.len() <= abi::NAME_MAX
                })))
}

fn parent_prefixes(path: &str) -> Vec<String> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(segs.len() - 1);
    let mut cur = String::new();
    for seg in &segs[..segs.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        out.push(cur.clone());
    }
    out
}

/// Validate every ancestor directory of `path`.
///
/// - Returns `Ok(false)` if any ancestor is missing (`ENOENT`) and `missing_ok` is `true`.
/// - Fails closed if any existing ancestor is a symlink or non-directory.
/// - When `require_root_unwritable` is `true`, also enforces `uid == 0 && (mode & 0o022) == 0`
///   on every ancestor directory.
fn verify_ancestors(
    ops: &impl CredFsOps,
    path: &str,
    missing_ok: bool,
    require_root_unwritable: bool,
) -> Result<bool, String> {
    for prefix in parent_prefixes(path) {
        let Some(st) = ops
            .lstat(&prefix)
            .map_err(|e| format!("lstat ancestor '{prefix}': {e}"))?
        else {
            if missing_ok {
                return Ok(false);
            }
            return Err(format!("ancestor directory '{prefix}' does not exist"));
        };
        if !st.is_dir() {
            return Err(format!(
                "refusing path '{path}': ancestor '{prefix}' is not a real directory (symlink/non-dir)"
            ));
        }
        if require_root_unwritable && (st.uid != 0 || (st.mode & 0o022) != 0) {
            return Err(format!(
                "refusing path '{path}': ancestor '{prefix}' must be uid 0 and not group/world-writable (uid={} mode=0o{:o})",
                st.uid,
                st.perm_bits()
            ));
        }
    }
    Ok(true)
}

/// Discover and read an encrypted `.cred` blob for `(unit_name, cred_name, explicit_path)`.
///
/// Search order when `explicit_path` is `None`:
/// 1. `/.extra/credentials/<unit>.<name>.cred`
/// 2. `/.extra/credentials/<name>.cred`
/// 3. `/var/lib/credstore.encrypted/<unit>.<name>.cred`
/// 4. `/var/lib/credstore.encrypted/<name>.cred`
///
/// Returns `(resolved_path, blob_bytes, discovered_via_unit_prefix)`.
pub fn discover_encrypted_cred_with(
    ops: &impl CredFsOps,
    unit_name: &str,
    cred_name: &str,
    explicit_path: Option<&str>,
) -> Result<(String, Vec<u8>, bool), String> {
    if !valid_unit_name(unit_name) {
        return Err(format!("invalid unit name '{unit_name}'"));
    }
    if !valid_credential_name(cred_name) {
        return Err(format!("invalid credential name '{cred_name}'"));
    }

    if let Some(path) = explicit_path {
        if !is_clean_abs_path(path) || path == "/" {
            return Err(format!(
                "explicit credential path '{path}' must be a clean absolute file path"
            ));
        }
        verify_ancestors(ops, path, false, false)?;
        let Some(st) = ops
            .lstat(path)
            .map_err(|e| format!("lstat credential '{path}': {e}"))?
        else {
            return Err(format!("encrypted credential '{path}' not found"));
        };
        if !st.is_reg() {
            return Err(format!(
                "refusing credential '{path}': must be a regular file (not symlink/non-regular)"
            ));
        }
        let blob = ops
            .read_file_bounded(path, CRED_MAX_BLOB_LEN)
            .map_err(|e| format!("read credential '{path}': {e}"))?;
        return Ok((path.to_owned(), blob, false));
    }

    let candidates = [
        (
            format!("{EXTRA_CREDENTIALS_DIR}/{unit_name}.{cred_name}.cred"),
            true,
        ),
        (format!("{EXTRA_CREDENTIALS_DIR}/{cred_name}.cred"), false),
        (
            format!("{VAR_CREDSTORE_ENCRYPTED_DIR}/{unit_name}.{cred_name}.cred"),
            true,
        ),
        (
            format!("{VAR_CREDSTORE_ENCRYPTED_DIR}/{cred_name}.cred"),
            false,
        ),
    ];

    for (candidate, is_unit_prefixed) in candidates {
        if !verify_ancestors(ops, &candidate, true, false)? {
            continue;
        }
        let Some(st) = ops
            .lstat(&candidate)
            .map_err(|e| format!("lstat credential '{candidate}': {e}"))?
        else {
            continue;
        };
        if !st.is_reg() {
            return Err(format!(
                "refusing credential '{candidate}': must be a regular file (not symlink/non-regular)"
            ));
        }
        let blob = ops
            .read_file_bounded(&candidate, CRED_MAX_BLOB_LEN)
            .map_err(|e| format!("read credential '{candidate}': {e}"))?;
        return Ok((candidate, blob, is_unit_prefixed));
    }

    Err(format!(
        "encrypted credential '{cred_name}' for unit '{unit_name}' not found in {EXTRA_CREDENTIALS_DIR} or {VAR_CREDSTORE_ENCRYPTED_DIR}"
    ))
}

/// Strictly validate and load a host/org `ML-KEM-1024` [`HostCredKeypair`] from `key_path`.
///
/// Returns `Ok(None)` ONLY when `key_path` (or an ancestor) does not exist (`ENOENT`).
/// Fails closed if any ancestor or the file is a symlink, if any ancestor is non-root or
/// group/world-writable, if the key file is not a regular file, if `uid != 0`, or if
/// `(mode & 0o077) != 0`.
pub fn load_validated_keypair_with(
    ops: &impl CredFsOps,
    key_path: &str,
) -> Result<Option<HostCredKeypair>, String> {
    if !is_clean_abs_path(key_path) || key_path == "/" {
        return Err(format!("invalid credential key path '{key_path}'"));
    }
    if !verify_ancestors(ops, key_path, true, true)? {
        return Ok(None);
    }
    let Some(st) = ops
        .lstat(key_path)
        .map_err(|e| format!("lstat credential key '{key_path}': {e}"))?
    else {
        return Ok(None);
    };
    if !st.is_reg() {
        return Err(format!(
            "refusing credential key '{key_path}': must be a regular file (not symlink/non-regular)"
        ));
    }
    if st.uid != 0 {
        return Err(format!(
            "refusing credential key '{key_path}': owner uid {} must be 0",
            st.uid
        ));
    }
    if (st.mode & 0o077) != 0 {
        return Err(format!(
            "refusing credential key '{key_path}': mode 0o{:o} exposes group/other permissions (must have mode & 0o077 == 0)",
            st.perm_bits()
        ));
    }
    let raw = ZeroizingBytes(
        ops.read_file_bounded(key_path, MAX_CRED_KEY_FILE_BYTES)
            .map_err(|e| format!("read credential key '{key_path}': {e}"))?,
    );
    let json = std::str::from_utf8(&raw.0)
        .map_err(|_| format!("credential key '{key_path}' is not valid UTF-8"))?;
    let kp = HostCredKeypair::from_json_file(json)
        .map_err(|e| format!("parse credential key '{key_path}': {e}"))?;
    Ok(Some(kp))
}

fn load_validated_tpm2_keypair_with(
    ops: &impl CredFsOps,
    key_path: &str,
) -> Result<Option<HostCredKeypair>, String> {
    if !is_clean_abs_path(key_path) || key_path == "/" {
        return Err(format!("invalid credential key path '{key_path}'"));
    }
    if !verify_ancestors(ops, key_path, true, true)? {
        return Ok(None);
    }
    let Some(st) = ops
        .lstat(key_path)
        .map_err(|e| format!("lstat credential key '{key_path}': {e}"))?
    else {
        return Ok(None);
    };
    if !st.is_reg() {
        return Err(format!(
            "refusing credential key '{key_path}': must be a regular file (not symlink/non-regular)"
        ));
    }
    if st.uid != 0 {
        return Err(format!(
            "refusing credential key '{key_path}': owner uid {} must be 0",
            st.uid
        ));
    }
    if (st.mode & 0o077) != 0 {
        return Err(format!(
            "refusing credential key '{key_path}': mode 0o{:o} exposes group/other permissions (must have mode & 0o077 == 0)",
            st.perm_bits()
        ));
    }
    let raw = ZeroizingBytes(
        ops.read_file_bounded(key_path, MAX_CRED_KEY_FILE_BYTES)
            .map_err(|e| format!("read credential key '{key_path}': {e}"))?,
    );
    let doc: Tpm2SealedHostKeyFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse TPM2 credential key '{key_path}': {e}"))?;
    if doc.format != TPM2_HOST_KEY_FORMAT {
        return Err(format!(
            "unsupported TPM2 credential key format '{}' in '{key_path}'",
            doc.format
        ));
    }
    validate_pre_unlock_pcrs(&doc.pcrs).map_err(|e| {
        format!(
            "TPM2 credential key '{key_path}' violates pre-unlock PCR policy: {}",
            e.text()
        )
    })?;
    let req = TpmUnsealReq {
        blob_b64: doc.blob_b64,
        pcrs: doc.pcrs,
        bank: Some(doc.bank),
        policy_hash_hex: Some(doc.policy_hash_hex),
        pcrlock: doc.pcrlock,
        purpose: Some(TPM2_HOST_KEY_PURPOSE.to_owned()),
    };
    req.validate()
        .map_err(|e| format!("invalid TPM2 host key unseal request: {}", e.text()))?;
    let mut unseal_resp = ops
        .tpm_unseal(&req)
        .map_err(|e| format!("unseal TPM2 credential key '{key_path}': {e}"))?;
    let key_bytes_res = decode_base64_std(&unseal_resp.plaintext_b64);
    wipe_string(&mut unseal_resp.plaintext_b64);
    let key_bytes = ZeroizingBytes(
        key_bytes_res.map_err(|e| format!("invalid base64 from TPM2 unseal: {e}"))?,
    );
    let json = std::str::from_utf8(&key_bytes)
        .map_err(|_| format!("unsealed TPM2 credential key '{key_path}' is not valid UTF-8"))?;
    let kp = HostCredKeypair::from_json_file(json)
        .map_err(|e| format!("parse unsealed TPM2 credential key '{key_path}': {e}"))?;
    if kp.key_id_hex() != doc.host_key_id_hex {
        return Err(format!(
            "TPM2 credential key '{key_path}' metadata mismatch (host_key_id_hex)"
        ));
    }
    Ok(Some(kp))
}

fn load_matching_keypair_with(
    ops: &impl CredFsOps,
    key_id: &[u8; pqc_auth::SHA384_LEN],
    key_id_hex: &str,
) -> Result<HostCredKeypair, String> {
    let mut candidates = vec![
        (HOST_CRED_KEY_PATH.to_owned(), false),
        (HOST_TPM2_CRED_KEY_PATH.to_owned(), true),
    ];
    if key_id_hex.len() == 96
        && key_id_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        candidates.push((format!("{HOST_CRED_KEYS_DIR}/{key_id_hex}.key"), false));
    }
    candidates.push((BOOT_CRED_KEY_PATH.to_owned(), false));
    candidates.push((BOOT_TPM2_CRED_KEY_PATH.to_owned(), true));

    let mut fallback: Option<HostCredKeypair> = None;
    for (path, is_tpm2) in candidates {
        let loaded = if is_tpm2 {
            load_validated_tpm2_keypair_with(ops, &path)?
        } else {
            load_validated_keypair_with(ops, &path)?
        };
        if let Some(kp) = loaded {
            if kp.key_id() == key_id {
                return Ok(kp);
            }
            if fallback.is_none() {
                fallback = Some(kp);
            }
        }
    }

    fallback.ok_or_else(|| {
        format!(
            "host credential decryption key not found (checked {HOST_CRED_KEY_PATH}, {HOST_TPM2_CRED_KEY_PATH}, {HOST_CRED_KEYS_DIR}/<key_id>.key, {BOOT_CRED_KEY_PATH}, {BOOT_TPM2_CRED_KEY_PATH})"
        )
    })
}

/// Prepare and mount an isolated read-only `tmpfs` at `/run/credentials/<unit_name>/` containing
/// every decrypted `LoadCredentialEncrypted=` entry for `unit_name`.
///
/// - Returns `Ok(None)` without touching the filesystem if `entries` is empty.
/// - Decrypts ALL credentials before creating or mounting `/run/credentials/<unit_name>/`.
/// - Returns `Ok(Some("/run/credentials/<unit_name>"))` on success for injection as
///   `CREDENTIALS_DIRECTORY`.
pub fn prepare_unit_credentials_with(
    ops: &mut impl CredFsOps,
    unit_name: &str,
    entries: &[(String, Option<String>)],
    target_uid: u32,
    target_gid: u32,
    now_unix_s: u64,
) -> Result<Option<String>, String> {
    if entries.is_empty() {
        return Ok(None);
    }
    if !valid_unit_name(unit_name) {
        return Err(format!("invalid unit name '{unit_name}'"));
    }

    // 1. Discover and decrypt ALL credentials first (fail closed before mounting anything!).
    let mut decrypted = Vec::with_capacity(entries.len());
    for (cred_name, opt_path) in entries {
        if !valid_credential_name(cred_name) {
            return Err(format!(
                "{unit_name}: invalid credential name '{cred_name}'"
            ));
        }
        let (resolved_path, blob, discovered_via_unit_prefix) =
            discover_encrypted_cred_with(ops, unit_name, cred_name, opt_path.as_deref())?;
        let plaintext = if blob.starts_with(TPM2_CRED_MAGIC_PREFIX) {
            unseal_ostc1_cred_with(
                ops,
                &blob,
                unit_name,
                cred_name,
                discovered_via_unit_prefix,
                now_unix_s,
            )
            .map_err(|e| {
                format!(
                    "{unit_name}: failed to unseal TPM2 credential '{cred_name}' ({resolved_path}): {e}"
                )
            })?
        } else {
            let meta = inspect_cred_v1(&blob).map_err(|e| {
                format!(
                    "{unit_name}: invalid encrypted credential '{cred_name}' ({resolved_path}): {e}"
                )
            })?;
            let kp = load_matching_keypair_with(ops, &meta.key_id, &meta.key_id_hex)?;
            let policy = CredUnsealPolicy {
                expected_unit: Some(unit_name),
                require_unit_binding: discovered_via_unit_prefix || meta.unit_name.is_some(),
                expected_name: Some(cred_name.as_str()),
                require_cred_name: false,
                now_unix_s,
            };
            let pt = unseal_cred_v1_with_policy(&kp, &blob, &policy).map_err(|e| {
                format!(
                    "{unit_name}: failed to unseal credential '{cred_name}' ({resolved_path}): {e}"
                )
            })?;
            ZeroizingBytes(pt.to_vec())
        };
        decrypted.push((cred_name.clone(), plaintext));
    }

    // 2. Ensure `/run` and `/run/credentials` (`0o711`, `0:0`) are real directories (no symlinks).
    let run_stat = ops
        .lstat("/run")
        .map_err(|e| format!("lstat /run: {e}"))?
        .ok_or_else(|| "/run directory does not exist".to_string())?;
    if !run_stat.is_dir() {
        return Err("/run is not a real directory".into());
    }
    match ops
        .lstat(RUN_CREDENTIALS_DIR)
        .map_err(|e| format!("lstat {RUN_CREDENTIALS_DIR}: {e}"))?
    {
        None => {
            ops.mkdir(RUN_CREDENTIALS_DIR, 0o711)
                .map_err(|e| format!("mkdir {RUN_CREDENTIALS_DIR}: {e}"))?;
            ops.chown(RUN_CREDENTIALS_DIR, 0, 0)
                .map_err(|e| format!("chown {RUN_CREDENTIALS_DIR}: {e}"))?;
            ops.chmod(RUN_CREDENTIALS_DIR, 0o711)
                .map_err(|e| format!("chmod {RUN_CREDENTIALS_DIR}: {e}"))?;
        }
        Some(st) => {
            if !st.is_dir() {
                return Err(format!(
                    "refusing {RUN_CREDENTIALS_DIR}: not a real directory (symlink/non-dir)"
                ));
            }
            if st.uid != 0 || st.gid != 0 {
                ops.chown(RUN_CREDENTIALS_DIR, 0, 0)
                    .map_err(|e| format!("chown {RUN_CREDENTIALS_DIR}: {e}"))?;
            }
            if st.perm_bits() != 0o711 {
                ops.chmod(RUN_CREDENTIALS_DIR, 0o711)
                    .map_err(|e| format!("chmod {RUN_CREDENTIALS_DIR}: {e}"))?;
            }
        }
    }

    // 3. Create clean `/run/credentials/<unit_name>` mountpoint (cleaning any stale prior mount).
    let cred_dir = format!("{RUN_CREDENTIALS_DIR}/{unit_name}");
    if let Some(st) = ops
        .lstat(&cred_dir)
        .map_err(|e| format!("lstat {cred_dir}: {e}"))?
    {
        if !st.is_dir() {
            return Err(format!(
                "refusing {cred_dir}: not a real directory (symlink/non-dir)"
            ));
        }
        let _ = teardown_unit_credentials_with(ops, unit_name);
    }
    ops.mkdir(&cred_dir, 0o700)
        .map_err(|e| format!("mkdir {cred_dir}: {e}"))?;
    ops.chown(&cred_dir, 0, 0)
        .map_err(|e| format!("chown {cred_dir}: {e}"))?;
    ops.chmod(&cred_dir, 0o700)
        .map_err(|e| format!("chmod {cred_dir}: {e}"))?;

    // 4. Mount isolated `tmpfs`, populate `0o400` files, `chown` to unit `(uid, gid)`, set dir
    //    `0o500`, and remount strictly read-only. Clean up completely on any failure.
    if let Err(err) = ops.mount(
        Some(CRED_TMPFS_SOURCE),
        &cred_dir,
        Some("tmpfs"),
        CRED_TMPFS_MOUNT_FLAGS,
        Some(CRED_TMPFS_OPTIONS),
    ) {
        let _ = ops.remove_dir(&cred_dir);
        return Err(format!("mount tmpfs at {cred_dir}: {err}"));
    }

    let populate_res = (|| -> Result<(), String> {
        for (cred_name, plaintext) in decrypted {
            let file_path = format!("{cred_dir}/{cred_name}");
            ops.write_new_file(&file_path, 0o400, &plaintext)
                .map_err(|e| format!("write credential {file_path}: {e}"))?;
            ops.chown(&file_path, target_uid, target_gid)
                .map_err(|e| format!("chown credential {file_path}: {e}"))?;
            ops.chmod(&file_path, 0o400)
                .map_err(|e| format!("chmod credential {file_path}: {e}"))?;
            drop(plaintext);
        }
        ops.chown(&cred_dir, target_uid, target_gid)
            .map_err(|e| format!("chown {cred_dir}: {e}"))?;
        ops.chmod(&cred_dir, 0o500)
            .map_err(|e| format!("chmod {cred_dir} 0500: {e}"))?;
        ops.mount(None, &cred_dir, None, CRED_TMPFS_REMOUNT_RO_FLAGS, None)
            .map_err(|e| format!("remount {cred_dir} read-only: {e}"))?;
        Ok(())
    })();

    if let Err(err) = populate_res {
        let _ = teardown_unit_credentials_with(ops, unit_name);
        return Err(err);
    }

    Ok(Some(cred_dir))
}

/// Unmount and remove `/run/credentials/<unit_name>/` when a service exits or fails spawn.
pub fn teardown_unit_credentials_with(
    ops: &mut impl CredFsOps,
    unit_name: &str,
) -> Result<(), String> {
    if !valid_unit_name(unit_name) {
        return Err(format!("invalid unit name '{unit_name}'"));
    }
    let cred_dir = format!("{RUN_CREDENTIALS_DIR}/{unit_name}");
    if let Some(st) = ops
        .lstat(&cred_dir)
        .map_err(|e| format!("lstat {cred_dir}: {e}"))?
        && st.is_symlink()
    {
        return Err(format!("refusing to teardown symlink '{cred_dir}'"));
    }
    if let Err(err) = ops.umount2(&cred_dir, MNT_DETACH | UMOUNT_NOFOLLOW)
        && !is_not_mounted(&err)
    {
        return Err(format!("umount {cred_dir}: {err}"));
    }
    if let Err(err) = ops.remove_dir(&cred_dir)
        && !is_not_found(&err)
    {
        return Err(format!("rmdir {cred_dir}: {err}"));
    }
    Ok(())
}

/// Unmount and remove every mounted `/run/credentials/*` directory (called on shutdown and
/// Stage 2 `SoftReboot` cutover).
///
/// Returns the number of unit credential directories torn down.
pub fn teardown_all_credentials_with(ops: &mut impl CredFsOps) -> Result<usize, String> {
    let Some(root_stat) = ops
        .lstat(RUN_CREDENTIALS_DIR)
        .map_err(|e| format!("lstat {RUN_CREDENTIALS_DIR}: {e}"))?
    else {
        return Ok(0);
    };
    if !root_stat.is_dir() {
        return Err(format!(
            "refusing {RUN_CREDENTIALS_DIR}: not a real directory (symlink/non-dir)"
        ));
    }
    let Some(mut entries) = ops
        .read_dir_names(RUN_CREDENTIALS_DIR)
        .map_err(|e| format!("readdir {RUN_CREDENTIALS_DIR}: {e}"))?
    else {
        return Ok(0);
    };
    entries.sort();

    let mut torn_down = 0usize;
    let mut errors = Vec::new();
    for entry in entries {
        if entry == "." || entry == ".." {
            continue;
        }
        if !valid_unit_name(&entry) {
            errors.push(format!(
                "refusing invalid credential entry '{RUN_CREDENTIALS_DIR}/{entry}'"
            ));
            continue;
        }
        match teardown_unit_credentials_with(ops, &entry) {
            Ok(()) => torn_down += 1,
            Err(err) => errors.push(err),
        }
    }
    if errors.is_empty() {
        Ok(torn_down)
    } else {
        Err(errors.join("; "))
    }
}

/// Current wall-clock UNIX timestamp in seconds (returns `0` if system clock precedes UNIX epoch,
/// causing `pqc_auth` to fail closed on any credential carrying `not_after_unix_s`).
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(target_os = "wasi")]
mod os_ops {
    use super::*;
    use abi::Call;
    use std::fs;
    use std::io::{Read, Write};
    use std::path::Path;

    pub struct OsCredFsOps;

    impl CredFsOps for OsCredFsOps {
        fn lstat(&self, path: &str) -> io::Result<Option<CredStat>> {
            let reply = os_posix::batch(&[Call::Lstat {
                path: path.to_owned(),
            }])?;
            let ret = reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing lstat result"))?;
            match ret.into_result() {
                Ok(val) => {
                    let st: abi::Stat = serde_json::from_value(val)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    Ok(Some(CredStat {
                        mode: st.mode,
                        uid: st.uid,
                        gid: st.gid,
                        size: st.size,
                    }))
                }
                Err(err) if err.errno == Errno::ENOENT => Ok(None),
                Err(err) => Err(io::Error::other(os_posix::OsCallError(err))),
            }
        }

        fn read_file_bounded(&self, path: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
            let file = fs::File::open(path)?;
            let limit = (max_bytes as u64).saturating_add(1);
            let mut buf = Vec::new();
            file.take(limit).read_to_end(&mut buf)?;
            if buf.len() > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{path} exceeds {max_bytes} byte limit"),
                ));
            }
            Ok(buf)
        }

        fn read_dir_names(&self, path: &str) -> io::Result<Option<Vec<String>>> {
            let entries = match fs::read_dir(path) {
                Ok(it) => it,
                Err(err) if is_not_found(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            let mut names = Vec::new();
            for entry in entries {
                let entry = entry?;
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
            names.sort();
            Ok(Some(names))
        }

        fn mkdir(&mut self, path: &str, mode: u16) -> io::Result<()> {
            let reply = os_posix::batch(&[Call::Mkdir {
                path: path.to_owned(),
                mode,
            }])?;
            reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing mkdir result"))?
                .into_result()
                .map(|_| ())
                .map_err(|err| io::Error::other(os_posix::OsCallError(err)))
        }

        fn remove_dir(&mut self, path: &str) -> io::Result<()> {
            let reply = os_posix::batch(&[Call::Rmdir {
                path: path.to_owned(),
            }])?;
            reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing rmdir result"))?
                .into_result()
                .map(|_| ())
                .map_err(|err| io::Error::other(os_posix::OsCallError(err)))
        }

        fn write_new_file(&mut self, path: &str, mode: u16, data: &[u8]) -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            file.write_all(data)?;
            drop(file);
            self.chmod(path, mode)
        }

        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> io::Result<()> {
            let reply = os_posix::batch(&[Call::Chown {
                path: path.to_owned(),
                uid: Some(uid),
                gid: Some(gid),
                nofollow: true,
            }])?;
            reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing chown result"))?
                .into_result()
                .map(|_| ())
                .map_err(|err| io::Error::other(os_posix::OsCallError(err)))
        }

        fn chmod(&mut self, path: &str, mode: u16) -> io::Result<()> {
            let reply = os_posix::batch(&[Call::Chmod {
                path: path.to_owned(),
                mode,
            }])?;
            reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing chmod result"))?
                .into_result()
                .map(|_| ())
                .map_err(|err| io::Error::other(os_posix::OsCallError(err)))
        }

        fn mount(
            &mut self,
            source: Option<&str>,
            target: &str,
            fstype: Option<&str>,
            flags: u64,
            data: Option<&str>,
        ) -> io::Result<()> {
            os_posix::mount(source.map(Path::new), Path::new(target), fstype, flags, data)
        }

        fn umount2(&mut self, target: &str, flags: u32) -> io::Result<()> {
            os_posix::umount2(Path::new(target), flags)
        }

        fn tpm_unseal(&self, req: &TpmUnsealReq) -> io::Result<TpmUnsealResp> {
            use abi::tpm_ctl::{TPM_CTL_DEVICE, TPM_IOC_UNSEAL};

            req.validate()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.text()))?;
            let arg = serde_json::to_value(req)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

            let open_reply = os_posix::batch(&[Call::Open {
                path: TPM_CTL_DEVICE.to_owned(),
                flags: abi::O_RDWR | abi::O_NOFOLLOW,
                mode: 0,
                size: None,
                sha256: None,
                version: None,
            }])?;
            let open_val = open_reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing /dev/tpm-ctl open result"))?
                .into_result()
                .map_err(|e| io::Error::other(os_posix::OsCallError(e)))?;
            let fd = open_val["fd"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| io::Error::other("invalid /dev/tpm-ctl fd"))?;
            let stat = serde_json::from_value::<abi::Stat>(open_val["stat"].clone());
            let is_tpm_ctl = stat.is_ok_and(|st| {
                (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("tpm-ctl")
            });
            if !is_tpm_ctl {
                let _ = os_posix::batch(&[Call::Close { fd: fd.into() }]);
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "/dev/tpm-ctl is not the tpm-ctl character device",
                ));
            }

            let ioctl_res = os_posix::batch(&[Call::Ioctl {
                fd: fd.into(),
                request: TPM_IOC_UNSEAL,
                arg,
            }]);
            let _ = os_posix::batch(&[Call::Close { fd: fd.into() }]);
            let mut val = ioctl_res?
                .results
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("missing TPM_IOC_UNSEAL result"))?
                .into_result()
                .map_err(|e| io::Error::other(os_posix::OsCallError(e)))?;
            let parsed = serde_json::from_value::<TpmUnsealResp>(val.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
            if let Some(obj) = val.as_object_mut()
                && let Some(serde_json::Value::String(s)) = obj.get_mut("plaintext_b64")
            {
                wipe_string(s);
            }
            parsed
        }
    }
}

/// Prepare `/run/credentials/<unit_name>/` (isolated read-only `tmpfs` with `0400` decrypted
/// credential files owned by `(target_uid, target_gid)`) on the live WASI OS runtime.
#[cfg(target_os = "wasi")]
pub fn prepare_unit_credentials(
    unit_name: &str,
    entries: &[(String, Option<String>)],
    target_uid: u32,
    target_gid: u32,
) -> Result<Option<String>, String> {
    let mut ops = os_ops::OsCredFsOps;
    prepare_unit_credentials_with(
        &mut ops,
        unit_name,
        entries,
        target_uid,
        target_gid,
        current_unix_secs(),
    )
}

/// Non-WASI stub for [`prepare_unit_credentials`]; use [`prepare_unit_credentials_with`] in host
/// unit and integration tests.
#[cfg(not(target_os = "wasi"))]
pub fn prepare_unit_credentials(
    _unit_name: &str,
    entries: &[(String, Option<String>)],
    _target_uid: u32,
    _target_gid: u32,
) -> Result<Option<String>, String> {
    if entries.is_empty() {
        return Ok(None);
    }
    Err("prepare_unit_credentials requires the OS WASI runtime".into())
}

/// Unmount and remove `/run/credentials/<unit_name>/` on the live WASI OS runtime.
#[cfg(target_os = "wasi")]
pub fn teardown_unit_credentials(unit_name: &str) -> Result<(), String> {
    let mut ops = os_ops::OsCredFsOps;
    teardown_unit_credentials_with(&mut ops, unit_name)
}

/// Non-WASI stub for [`teardown_unit_credentials`]; use [`teardown_unit_credentials_with`] in host
/// unit and integration tests.
#[cfg(not(target_os = "wasi"))]
pub fn teardown_unit_credentials(_unit_name: &str) -> Result<(), String> {
    Err("teardown_unit_credentials requires the OS WASI runtime".into())
}

/// Unmount and remove all `/run/credentials/*` directories on shutdown and `SoftReboot` on the
/// live WASI OS runtime.
#[cfg(target_os = "wasi")]
pub fn teardown_all_credentials() -> Result<usize, String> {
    let mut ops = os_ops::OsCredFsOps;
    teardown_all_credentials_with(&mut ops)
}

/// Non-WASI stub for [`teardown_all_credentials`]; use [`teardown_all_credentials_with`] in host
/// unit and integration tests.
#[cfg(not(target_os = "wasi"))]
pub fn teardown_all_credentials() -> Result<usize, String> {
    Err("teardown_all_credentials requires the OS WASI runtime".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_auth::creds::{CredKeyScope, CredSealOptions, seal_cred_v1};
    use std::collections::BTreeMap;

    #[derive(Clone, Debug)]
    enum MockNode {
        Dir {
            uid: u32,
            gid: u32,
            mode: u16,
        },
        File {
            uid: u32,
            gid: u32,
            mode: u16,
            data: Vec<u8>,
        },
        Symlink,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct MountRecord {
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        flags: u64,
        data: Option<String>,
    }

    struct MockCredFs {
        nodes: BTreeMap<String, MockNode>,
        mounts: Vec<MountRecord>,
        active_ro_mounts: BTreeMap<String, bool>,
        umounts: Vec<(String, u32)>,
        fail_remount_ro: bool,
        touched_paths: Vec<String>,
        tpm_available: bool,
        tpm_sealed_blobs: BTreeMap<(String, String), Vec<u8>>,
    }

    impl MockCredFs {
        fn new() -> Self {
            let mut fs = Self {
                nodes: BTreeMap::new(),
                mounts: Vec::new(),
                active_ro_mounts: BTreeMap::new(),
                umounts: Vec::new(),
                fail_remount_ro: false,
                touched_paths: Vec::new(),
                tpm_available: false,
                tpm_sealed_blobs: BTreeMap::new(),
            };
            for dir in [
                "/run",
                "/.extra",
                "/.extra/credentials",
                "/var",
                "/var/lib",
                "/var/lib/os",
                "/var/lib/os/credstore",
                "/var/lib/os/credstore/keys",
                "/var/lib/credstore.encrypted",
                "/boot",
                "/boot/os",
                "/boot/os/credstore",
            ] {
                fs.add_dir(dir, 0, 0, 0o755);
            }
            fs.add_dir("/var/lib/os/credstore", 0, 0, 0o700);
            fs
        }

        fn add_dir(&mut self, path: &str, uid: u32, gid: u32, mode: u16) {
            self.nodes
                .insert(path.to_owned(), MockNode::Dir { uid, gid, mode });
        }

        fn add_file(&mut self, path: &str, uid: u32, gid: u32, mode: u16, data: Vec<u8>) {
            self.nodes.insert(
                path.to_owned(),
                MockNode::File {
                    uid,
                    gid,
                    mode,
                    data,
                },
            );
        }

        fn add_symlink(&mut self, path: &str) {
            self.nodes.insert(path.to_owned(), MockNode::Symlink);
        }

        fn install_host_key(&mut self, path: &str, kp: &HostCredKeypair, uid: u32, mode: u16) {
            let json = kp.to_json_file().unwrap();
            self.add_file(path, uid, 0, mode, json.as_bytes().to_vec());
        }

        fn is_under_ro_mount(&self, path: &str) -> bool {
            self.active_ro_mounts.iter().any(|(tgt, &ro)| {
                ro && (path == tgt || path.starts_with(&format!("{tgt}/")))
            })
        }
    }

    impl CredFsOps for MockCredFs {
        fn lstat(&self, path: &str) -> io::Result<Option<CredStat>> {
            let Some(node) = self.nodes.get(path) else {
                return Ok(None);
            };
            Ok(Some(match node {
                MockNode::Dir { uid, gid, mode } => CredStat {
                    mode: abi::S_IFDIR | u32::from(*mode),
                    uid: *uid,
                    gid: *gid,
                    size: 0,
                },
                MockNode::File {
                    uid,
                    gid,
                    mode,
                    data,
                } => CredStat {
                    mode: abi::S_IFREG | u32::from(*mode),
                    uid: *uid,
                    gid: *gid,
                    size: data.len() as u64,
                },
                MockNode::Symlink => CredStat {
                    mode: abi::S_IFLNK | 0o777,
                    uid: 0,
                    gid: 0,
                    size: 0,
                },
            }))
        }

        fn read_file_bounded(&self, path: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
            match self.nodes.get(path) {
                Some(MockNode::File { data, .. }) => {
                    if data.len() > max_bytes {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{path} exceeds {max_bytes} byte limit"),
                        ));
                    }
                    Ok(data.clone())
                }
                None => Err(io::Error::new(io::ErrorKind::NotFound, "ENOENT")),
                _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "not a file")),
            }
        }

        fn read_dir_names(&self, path: &str) -> io::Result<Option<Vec<String>>> {
            if !matches!(self.nodes.get(path), Some(MockNode::Dir { .. })) {
                return Ok(None);
            }
            let prefix = format!("{path}/");
            let mut names = Vec::new();
            for key in self.nodes.keys() {
                if let Some(rest) = key.strip_prefix(&prefix)
                    && !rest.contains('/')
                {
                    names.push(rest.to_owned());
                }
            }
            names.sort();
            Ok(Some(names))
        }

        fn mkdir(&mut self, path: &str, mode: u16) -> io::Result<()> {
            self.touched_paths.push(path.to_owned());
            if self.is_under_ro_mount(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            if self.nodes.contains_key(path) {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "EEXIST"));
            }
            self.nodes.insert(
                path.to_owned(),
                MockNode::Dir {
                    uid: 0,
                    gid: 0,
                    mode,
                },
            );
            Ok(())
        }

        fn remove_dir(&mut self, path: &str) -> io::Result<()> {
            self.touched_paths.push(path.to_owned());
            if !self.nodes.contains_key(path) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "ENOENT"));
            }
            let prefix = format!("{path}/");
            if self.nodes.keys().any(|k| k.starts_with(&prefix)) {
                return Err(io::Error::new(io::ErrorKind::DirectoryNotEmpty, "ENOTEMPTY"));
            }
            self.nodes.remove(path);
            Ok(())
        }

        fn write_new_file(&mut self, path: &str, mode: u16, data: &[u8]) -> io::Result<()> {
            self.touched_paths.push(path.to_owned());
            if self.is_under_ro_mount(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            if self.nodes.contains_key(path) {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "EEXIST"));
            }
            self.nodes.insert(
                path.to_owned(),
                MockNode::File {
                    uid: 0,
                    gid: 0,
                    mode,
                    data: data.to_vec(),
                },
            );
            Ok(())
        }

        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> io::Result<()> {
            if self.is_under_ro_mount(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            match self.nodes.get_mut(path) {
                Some(MockNode::Dir {
                    uid: u, gid: g, ..
                })
                | Some(MockNode::File {
                    uid: u, gid: g, ..
                }) => {
                    *u = uid;
                    *g = gid;
                    Ok(())
                }
                _ => Err(io::Error::new(io::ErrorKind::NotFound, "ENOENT")),
            }
        }

        fn chmod(&mut self, path: &str, mode: u16) -> io::Result<()> {
            if self.is_under_ro_mount(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            match self.nodes.get_mut(path) {
                Some(MockNode::Dir { mode: m, .. }) | Some(MockNode::File { mode: m, .. }) => {
                    *m = mode;
                    Ok(())
                }
                _ => Err(io::Error::new(io::ErrorKind::NotFound, "ENOENT")),
            }
        }

        fn mount(
            &mut self,
            source: Option<&str>,
            target: &str,
            fstype: Option<&str>,
            flags: u64,
            data: Option<&str>,
        ) -> io::Result<()> {
            self.mounts.push(MountRecord {
                source: source.map(str::to_owned),
                target: target.to_owned(),
                fstype: fstype.map(str::to_owned),
                flags,
                data: data.map(str::to_owned),
            });
            if (flags & MS_REMOUNT) != 0 && (flags & MS_RDONLY) != 0 {
                if self.fail_remount_ro {
                    return Err(io::Error::new(io::ErrorKind::ResourceBusy, "EBUSY"));
                }
                self.active_ro_mounts.insert(target.to_owned(), true);
            } else {
                self.active_ro_mounts.insert(target.to_owned(), false);
            }
            Ok(())
        }

        fn umount2(&mut self, target: &str, flags: u32) -> io::Result<()> {
            self.umounts.push((target.to_owned(), flags));
            if self.active_ro_mounts.remove(target).is_none() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "EINVAL"));
            }
            let prefix = format!("{target}/");
            self.nodes.retain(|k, _| !k.starts_with(&prefix));
            Ok(())
        }

        fn tpm_unseal(&self, req: &TpmUnsealReq) -> io::Result<TpmUnsealResp> {
            if !self.tpm_available {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no active TPM2 hardware device (ENODEV)",
                ));
            }
            let purpose = req.purpose.clone().unwrap_or_default();
            let Some(plaintext) = self.tpm_sealed_blobs.get(&(req.blob_b64.clone(), purpose))
            else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TPM2 PCR policy / blob verification failed (EACCES)",
                ));
            };
            Ok(TpmUnsealResp {
                plaintext_b64: encode_base64_std(plaintext),
                bank: req.bank.unwrap_or(PcrBank::Sha384),
                pcrs: req.pcrs.clone(),
                pcrlock_used: req.pcrlock,
            })
        }
    }

    fn encode_base64_std(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn make_mock_ostc1_cred(
        fs: &mut MockCredFs,
        blob_id: &str,
        plaintext: &[u8],
        unit_name: Option<&str>,
        cred_name: Option<&str>,
        not_after_unix_s: Option<u64>,
    ) -> Vec<u8> {
        let inner = serde_json::json!({
            "unit_name": unit_name,
            "cred_name": cred_name,
            "created_unix_s": 1_000u64,
            "not_after_unix_s": not_after_unix_s,
            "plaintext_b64": encode_base64_std(plaintext),
        });
        let inner_bytes = serde_json::to_vec(&inner).unwrap();
        let blob_b64 = encode_base64_std(blob_id.as_bytes());
        fs.tpm_sealed_blobs.insert(
            (blob_b64.clone(), TPM2_CRED_PURPOSE.to_owned()),
            inner_bytes,
        );
        let env = serde_json::json!({
            "format": "os-cred-tpm2-v1",
            "scope": "host",
            "unit_name": unit_name,
            "cred_name": cred_name,
            "created_unix_s": 1_000u64,
            "not_after_unix_s": not_after_unix_s,
            "plaintext_len": plaintext.len(),
            "bank": "sha384",
            "pcrs": [11, 12, 13],
            "policy_hash_hex": "aa".repeat(48),
            "pcrlock": true,
            "blob_b64": blob_b64,
        });
        let mut out = Vec::from(TPM2_CRED_MAGIC.as_slice());
        out.extend_from_slice(&serde_json::to_vec(&env).unwrap());
        out
    }

    fn seal_for(
        kp: &HostCredKeypair,
        plaintext: &[u8],
        unit: Option<&str>,
        name: Option<&str>,
        not_after: Option<u64>,
    ) -> Vec<u8> {
        seal_cred_v1(
            kp.encapsulation_key(),
            plaintext,
            &CredSealOptions {
                scope: CredKeyScope::Host,
                unit_name: unit,
                cred_name: name,
                created_unix_s: 1_000,
                not_after_unix_s: not_after,
            },
        )
        .unwrap()
    }

    #[test]
    fn prepare_mounts_ro_0400_tmpfs_honors_discovery_order_and_tears_down_cleanly() {
        let mut fs = MockCredFs::new();
        let host_kp = HostCredKeypair::from_seed(&[0x11; 64], CredKeyScope::Host, 1_000);
        let org_kp = HostCredKeypair::from_seed(&[0x22; 64], CredKeyScope::Org, 1_000);
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        fs.install_host_key(
            &format!("{HOST_CRED_KEYS_DIR}/{}.key", org_kp.key_id_hex()),
            &org_kp,
            0,
            0o600,
        );

        // Precedence test: `/.extra/credentials/<unit>.<name>.cred` wins over generic and `/var`.
        fs.add_file(
            "/.extra/credentials/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            seal_for(
                &host_kp,
                b"from-extra-unit",
                Some("demo.service"),
                Some("db-pass"),
                Some(2_000),
            ),
        );
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            seal_for(
                &host_kp,
                b"from-var-unit",
                Some("demo.service"),
                Some("db-pass"),
                Some(2_000),
            ),
        );
        // Second credential resolved from `/var/lib/credstore.encrypted/<unit>.<name>.cred` using org key.
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.api-key.cred",
            0,
            0,
            0o400,
            seal_for(
                &org_kp,
                b"org-api-secret",
                Some("demo.service"),
                Some("api-key"),
                None,
            ),
        );
        // Third credential from explicit path.
        fs.add_file(
            "/var/lib/credstore.encrypted/custom-tls.cred",
            0,
            0,
            0o400,
            seal_for(
                &host_kp,
                b"tls-priv-key",
                Some("demo.service"),
                Some("tls"),
                Some(2_500),
            ),
        );

        let entries = vec![
            ("db-pass".to_owned(), None),
            ("api-key".to_owned(), None),
            (
                "tls".to_owned(),
                Some("/var/lib/credstore.encrypted/custom-tls.cred".to_owned()),
            ),
        ];

        let dir = prepare_unit_credentials_with(&mut fs, "demo.service", &entries, 1000, 1001, 1_500)
            .unwrap()
            .expect("cred dir returned");
        assert_eq!(dir, "/run/credentials/demo.service");

        // Verify `/run/credentials` is `0:0 0o711` and unit dir is `1000:1001 0o500`.
        let root_st = fs.lstat(RUN_CREDENTIALS_DIR).unwrap().unwrap();
        assert_eq!((root_st.uid, root_st.gid, root_st.perm_bits()), (0, 0, 0o711));
        let unit_st = fs.lstat(&dir).unwrap().unwrap();
        assert_eq!(
            (unit_st.uid, unit_st.gid, unit_st.perm_bits()),
            (1000, 1001, 0o500)
        );

        // Verify exact decrypted plaintexts and strict `0o400` ownership.
        for (name, expected) in [
            ("db-pass", b"from-extra-unit".as_slice()),
            ("api-key", b"org-api-secret".as_slice()),
            ("tls", b"tls-priv-key".as_slice()),
        ] {
            let p = format!("{dir}/{name}");
            let st = fs.lstat(&p).unwrap().unwrap();
            assert!(st.is_reg());
            assert_eq!((st.uid, st.gid, st.perm_bits()), (1000, 1001, 0o400));
            assert_eq!(fs.read_file_bounded(&p, 1024).unwrap(), expected);
        }

        // Verify exact RW tmpfs mount followed by strict RO remount flags.
        assert_eq!(fs.mounts.len(), 2);
        assert_eq!(
            fs.mounts[0],
            MountRecord {
                source: Some(CRED_TMPFS_SOURCE.to_owned()),
                target: dir.clone(),
                fstype: Some("tmpfs".to_owned()),
                flags: CRED_TMPFS_MOUNT_FLAGS,
                data: Some(CRED_TMPFS_OPTIONS.to_owned()),
            }
        );
        assert_eq!(
            fs.mounts[1],
            MountRecord {
                source: None,
                target: dir.clone(),
                fstype: None,
                flags: CRED_TMPFS_REMOUNT_RO_FLAGS,
                data: None,
            }
        );
        // Any subsequent write into the mounted credential dir fails EROFS.
        assert_eq!(
            fs.write_new_file("/run/credentials/demo.service/evil", 0o600, b"x")
                .unwrap_err()
                .kind(),
            io::ErrorKind::ReadOnlyFilesystem
        );

        // Per-unit teardown unmounts with `MNT_DETACH | UMOUNT_NOFOLLOW` and removes the dir.
        teardown_unit_credentials_with(&mut fs, "demo.service").unwrap();
        assert_eq!(
            fs.umounts,
            vec![(dir.clone(), MNT_DETACH | UMOUNT_NOFOLLOW)]
        );
        assert!(fs.lstat(&dir).unwrap().is_none());
        assert!(fs.lstat("/run/credentials/demo.service/db-pass").unwrap().is_none());
        // Idempotent second teardown succeeds cleanly.
        teardown_unit_credentials_with(&mut fs, "demo.service").unwrap();
    }

    #[test]
    fn rejects_wrong_unit_expired_tampered_wrong_key_and_insecure_host_key_without_mounting() {
        let host_kp = HostCredKeypair::from_seed(&[0x33; 64], CredKeyScope::Host, 1_000);
        let other_kp = HostCredKeypair::from_seed(&[0x44; 64], CredKeyScope::Host, 1_000);

        // 1. Wrong unit binding -> rejected with zero mounts!
        let mut fs = MockCredFs::new();
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        fs.add_file(
            "/var/lib/credstore.encrypted/db-pass.cred",
            0,
            0,
            0o400,
            seal_for(&host_kp, b"secret", Some("other.service"), Some("db-pass"), None),
        );
        let err = prepare_unit_credentials_with(
            &mut fs,
            "demo.service",
            &[("db-pass".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap_err();
        assert!(err.contains("unit binding mismatch"), "err={err}");
        assert!(fs.mounts.is_empty());
        assert!(fs.lstat(RUN_CREDENTIALS_DIR).unwrap().is_none());

        // 2. Unbound credential placed under unit-prefixed filename `<unit>.<name>.cred` -> rejected!
        let mut fs = MockCredFs::new();
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            seal_for(&host_kp, b"secret", None, Some("db-pass"), None),
        );
        let err = prepare_unit_credentials_with(
            &mut fs,
            "demo.service",
            &[("db-pass".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap_err();
        assert!(err.contains("unit binding mismatch"), "err={err}");
        assert!(fs.mounts.is_empty());

        // 3. Expired credential -> rejected!
        let mut fs = MockCredFs::new();
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            seal_for(
                &host_kp,
                b"secret",
                Some("demo.service"),
                Some("db-pass"),
                Some(1_499),
            ),
        );
        let err = prepare_unit_credentials_with(
            &mut fs,
            "demo.service",
            &[("db-pass".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap_err();
        assert!(err.contains("expired"), "err={err}");
        assert!(fs.mounts.is_empty());

        // 4. Tampered AEAD ciphertext/tag -> rejected!
        let mut fs = MockCredFs::new();
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        let mut tampered = seal_for(
            &host_kp,
            b"secret",
            Some("demo.service"),
            Some("db-pass"),
            None,
        );
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            tampered,
        );
        let err = prepare_unit_credentials_with(
            &mut fs,
            "demo.service",
            &[("db-pass".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap_err();
        assert!(err.contains("authentication failed"), "err={err}");
        assert!(fs.mounts.is_empty());

        // 5. Key mismatch -> rejected!
        let mut fs = MockCredFs::new();
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            seal_for(
                &other_kp,
                b"secret",
                Some("demo.service"),
                Some("db-pass"),
                None,
            ),
        );
        let err = prepare_unit_credentials_with(
            &mut fs,
            "demo.service",
            &[("db-pass".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap_err();
        assert!(err.contains("key_id mismatch"), "err={err}");
        assert!(fs.mounts.is_empty());

        // 6. Host key permissions / ownership / symlink checks (fail closed!).
        for (label, setup) in [
            (
                "world-readable key 0644",
                Box::new(|fs: &mut MockCredFs, kp: &HostCredKeypair| {
                    fs.install_host_key(HOST_CRED_KEY_PATH, kp, 0, 0o644);
                }) as Box<dyn Fn(&mut MockCredFs, &HostCredKeypair)>,
            ),
            (
                "group-readable key 0640",
                Box::new(|fs: &mut MockCredFs, kp: &HostCredKeypair| {
                    fs.install_host_key(HOST_CRED_KEY_PATH, kp, 0, 0o640);
                }),
            ),
            (
                "non-root key uid 1000",
                Box::new(|fs: &mut MockCredFs, kp: &HostCredKeypair| {
                    fs.install_host_key(HOST_CRED_KEY_PATH, kp, 1000, 0o600);
                }),
            ),
            (
                "symlink key file",
                Box::new(|fs: &mut MockCredFs, _kp: &HostCredKeypair| {
                    fs.add_symlink(HOST_CRED_KEY_PATH);
                }),
            ),
            (
                "group-writable ancestor dir 0775",
                Box::new(|fs: &mut MockCredFs, kp: &HostCredKeypair| {
                    fs.add_dir("/var/lib/os/credstore", 0, 0, 0o775);
                    fs.install_host_key(HOST_CRED_KEY_PATH, kp, 0, 0o600);
                }),
            ),
        ] {
            let mut fs = MockCredFs::new();
            setup(&mut fs, &host_kp);
            fs.add_file(
                "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
                0,
                0,
                0o400,
                seal_for(
                    &host_kp,
                    b"secret",
                    Some("demo.service"),
                    Some("db-pass"),
                    None,
                ),
            );
            let res = prepare_unit_credentials_with(
                &mut fs,
                "demo.service",
                &[("db-pass".into(), None)],
                0,
                0,
                1_500,
            );
            assert!(res.is_err(), "{label} must fail closed");
            assert!(fs.mounts.is_empty(), "{label} must not mount tmpfs");
        }

        // 7. Remount failure triggers automatic teardown rollback so no writable mount leaks.
        let mut fs = MockCredFs::new();
        fs.fail_remount_ro = true;
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);
        fs.add_file(
            "/var/lib/credstore.encrypted/demo.service.db-pass.cred",
            0,
            0,
            0o400,
            seal_for(
                &host_kp,
                b"secret",
                Some("demo.service"),
                Some("db-pass"),
                None,
            ),
        );
        let err = prepare_unit_credentials_with(
            &mut fs,
            "demo.service",
            &[("db-pass".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap_err();
        assert!(err.contains("remount"), "err={err}");
        assert!(fs.active_ro_mounts.is_empty());
        assert!(fs.lstat("/run/credentials/demo.service").unwrap().is_none());
    }

    #[test]
    fn teardown_all_credentials_cleans_all_mounted_units_and_empty_entries_touch_nothing() {
        let mut fs = MockCredFs::new();
        // Empty credential list performs zero FS mutations (`B-04` clean `@var`).
        assert_eq!(
            prepare_unit_credentials_with(&mut fs, "plain.service", &[], 0, 0, 1_500).unwrap(),
            None
        );
        assert!(fs.touched_paths.is_empty());
        assert_eq!(teardown_all_credentials_with(&mut fs).unwrap(), 0);

        let host_kp = HostCredKeypair::from_seed(&[0x55; 64], CredKeyScope::Host, 1_000);
        // Also verify `0o755` parent dir with `0o600` key file is permitted.
        fs.add_dir("/var/lib/os/credstore", 0, 0, 0o755);
        fs.install_host_key(HOST_CRED_KEY_PATH, &host_kp, 0, 0o600);

        for unit in ["alpha.service", "beta.service"] {
            fs.add_file(
                &format!("/var/lib/credstore.encrypted/{unit}.tok.cred"),
                0,
                0,
                0o400,
                seal_for(&host_kp, unit.as_bytes(), Some(unit), Some("tok"), None),
            );
            prepare_unit_credentials_with(&mut fs, unit, &[("tok".into(), None)], 0, 0, 1_500)
                .unwrap();
        }
        assert_eq!(fs.active_ro_mounts.len(), 2);

        let count = teardown_all_credentials_with(&mut fs).unwrap();
        assert_eq!(count, 2);
        assert!(fs.active_ro_mounts.is_empty());
        assert!(fs.lstat("/run/credentials/alpha.service").unwrap().is_none());
        assert!(fs.lstat("/run/credentials/beta.service").unwrap().is_none());
    }

    #[test]
    fn ostc1_tpm2_credential_parse_unseal_and_wrong_unit_expired_no_tpm2_rejection() {
        let mut fs = MockCredFs::new();
        fs.tpm_available = true;

        let valid_blob = make_mock_ostc1_cred(
            &mut fs,
            "sealed-ostc1-valid",
            b"tpm2-secret-value-42",
            Some("api.service"),
            Some("db-pass"),
            Some(2_000),
        );
        fs.add_file(
            "/var/lib/credstore.encrypted/api.service.db-pass.cred",
            0,
            0,
            0o400,
            valid_blob.clone(),
        );

        // 1. Valid OSTC1 credential unseals via TPM_IOC_UNSEAL into isolated RO tmpfs!
        let dir = prepare_unit_credentials_with(
            &mut fs,
            "api.service",
            &[("db-pass".into(), None)],
            1000,
            1000,
            1_500,
        )
        .unwrap();
        assert_eq!(dir.as_deref(), Some("/run/credentials/api.service"));
        assert_eq!(
            fs.read_file_bounded("/run/credentials/api.service/db-pass", 64)
                .unwrap(),
            b"tpm2-secret-value-42"
        );
        assert_eq!(
            fs.active_ro_mounts.get("/run/credentials/api.service"),
            Some(&true)
        );
        teardown_unit_credentials_with(&mut fs, "api.service").unwrap();

        // 2. Wrong unit MUST fail closed without mounting tmpfs!
        fs.add_file(
            "/var/lib/credstore.encrypted/other.service.db-pass.cred",
            0,
            0,
            0o400,
            valid_blob,
        );
        let err_unit = prepare_unit_credentials_with(
            &mut fs,
            "other.service",
            &[("db-pass".into(), None)],
            1000,
            1000,
            1_500,
        )
        .unwrap_err();
        assert!(
            err_unit.contains("unit binding mismatch"),
            "expected unit mismatch, got: {err_unit}"
        );
        assert!(fs.active_ro_mounts.is_empty());

        // 3. Expired OSTC1 credential (and zero host clock) MUST fail closed!
        let err_exp = prepare_unit_credentials_with(
            &mut fs,
            "api.service",
            &[("db-pass".into(), None)],
            1000,
            1000,
            2_001,
        )
        .unwrap_err();
        assert!(err_exp.contains("expired"), "expected expired, got: {err_exp}");

        let err_zero = prepare_unit_credentials_with(
            &mut fs,
            "api.service",
            &[("db-pass".into(), None)],
            1000,
            1000,
            0,
        )
        .unwrap_err();
        assert!(err_zero.contains("now=0"), "expected now=0 rejection, got: {err_zero}");
        assert!(fs.active_ro_mounts.is_empty());

        // 4. Missing /dev/tpm-ctl or no TPM2 hardware MUST fail closed!
        fs.tpm_available = false;
        let err_no_tpm = prepare_unit_credentials_with(
            &mut fs,
            "api.service",
            &[("db-pass".into(), None)],
            1000,
            1000,
            1_500,
        )
        .unwrap_err();
        assert!(
            err_no_tpm.contains("TPM2 unseal failed"),
            "expected no-TPM2 failure, got: {err_no_tpm}"
        );
        assert!(fs.active_ro_mounts.is_empty());

        // 5. OSCR v1 credential unseals cleanly via TPM2-sealed `tpm2.credkey.json` when no
        //    plaintext `host.mlkem1024.key` exists on disk, and fails closed without TPM2!
        let host_kp = HostCredKeypair::from_seed(&[0x77; 64], CredKeyScope::Host, 1_000);
        let key_json = host_kp.to_json_file().unwrap();
        let hk_blob_b64 = encode_base64_std(b"sealed-host-mlkem-key");
        fs.tpm_sealed_blobs.insert(
            (hk_blob_b64.clone(), TPM2_HOST_KEY_PURPOSE.to_owned()),
            key_json.as_bytes().to_vec(),
        );
        let tpm2_key_doc = serde_json::json!({
            "format": TPM2_HOST_KEY_FORMAT,
            "host_key_id_hex": host_kp.key_id_hex(),
            "scope": "host",
            "created_unix_s": 1_000u64,
            "bank": "sha384",
            "pcrs": [11, 12, 13],
            "policy_hash_hex": "bb".repeat(48),
            "pcrlock": true,
            "blob_b64": hk_blob_b64,
        });
        fs.add_file(
            HOST_TPM2_CRED_KEY_PATH,
            0,
            0,
            0o600,
            serde_json::to_vec(&tpm2_key_doc).unwrap(),
        );
        fs.add_file(
            "/var/lib/credstore.encrypted/oscr.service.tok.cred",
            0,
            0,
            0o400,
            seal_for(&host_kp, b"oscr-via-tpm2-host-key", Some("oscr.service"), Some("tok"), None),
        );

        // Fails closed while TPM2 is unavailable:
        assert!(
            prepare_unit_credentials_with(
                &mut fs,
                "oscr.service",
                &[("tok".into(), None)],
                0,
                0,
                1_500,
            )
            .is_err()
        );

        // Succeeds once TPM2 unseals `tpm2.credkey.json`:
        fs.tpm_available = true;
        prepare_unit_credentials_with(
            &mut fs,
            "oscr.service",
            &[("tok".into(), None)],
            0,
            0,
            1_500,
        )
        .unwrap();
        assert_eq!(
            fs.read_file_bounded("/run/credentials/oscr.service/tok", 64)
                .unwrap(),
            b"oscr-via-tpm2-host-key"
        );
    }
}
