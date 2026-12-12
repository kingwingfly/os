#![forbid(unsafe_code)]
//! `systemd-creds` CLI applet — PQC-sealed (`ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM`)
//! and TPM2-sealed (`/dev/tpm-ctl` `PRE_UNLOCK_PCRS` + `pcrlock`) service credential management
//! (`OSCR` v1 & `OSTC1`, Phase 5 #136 / Phase 6 #137).
//!
//! Subcommands:
//! - `setup`: generates `0o600` `/var/lib/os/credstore/host.mlkem1024.key` and `0o644`
//!   `/var/lib/os/credstore/host.mlkem1024.pub.json` (idempotent without `--force`), and
//!   optionally seals a TPM2 anchor when `--with-key=tpm2` is passed on a TPM2 host.
//! - `encrypt`: seals `OSCR` v1 (host ML-KEM-1024) or `OSTC1` (`--with-key=tpm2`) `.cred` blob
//!   bound to optional `--unit`, `--name`, `--not-after`.
//! - `decrypt`: verifies unit/name/expiry/AEAD (or TPM2 PCR policy) and unseals a `.cred` blob.
//! - `cat`: reads a decrypted runtime credential from `$CREDENTIALS_DIRECTORY` /
//!   `/run/credentials/<unit>/` OR locates, verifies, and unseals an encrypted `.cred` blob.
//! - `list`: inspects active runtime credentials + `/.extra/credentials` +
//!   `/var/lib/credstore.encrypted` metadata (never printing plaintext).
//! - `has-tpm2`: queries `/dev/tpm-ctl` `TPM_IOC_STATUS`; prints `yes` (exit 0) when TPM2 is
//!   active or `no` (exit 1) honestly on browser `SoftwareVault`.

use crate::tpm_ctl_client::{
    OsTpmCtlBackend, TpmCtlBackend, format_tpm_ctl_err, query_status_or_software_vault,
    seal_secret_bytes, unseal_secret_bytes,
};
use abi::tpm_ctl::{
    MAX_TPM_SEAL_PLAINTEXT_BYTES, PRE_UNLOCK_PCRS, PcrBank, TpmUnsealReq,
    validate_pre_unlock_pcrs,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use pqc_auth::creds::{
    CRED_MAX_BLOB_LEN, CredKeyScope, CredMetadata, CredSealOptions, CredUnsealPolicy,
    HostCredKeypair, HostCredPublicKey, MAX_CRED_PLAINTEXT_BYTES, inspect_cred_v1, seal_cred_v1,
    unseal_cred_v1_with_policy,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize as _, Zeroizing};

pub const DEFAULT_VAR_CREDSTORE_DIR: &str = "/var/lib/os/credstore";
pub const DEFAULT_BOOT_CREDSTORE_DIR: &str = "/boot/os/credstore";
pub const DEFAULT_EXTRA_CREDS_DIR: &str = "/.extra/credentials";
pub const DEFAULT_ENCRYPTED_CREDS_DIR: &str = "/var/lib/credstore.encrypted";
pub const DEFAULT_RUNTIME_CREDS_DIR: &str = "/run/credentials";

pub const HOST_KEY_FILENAME: &str = "host.mlkem1024.key";
pub const HOST_PUB_JSON_FILENAME: &str = "host.mlkem1024.pub.json";
pub const HOST_PUB_COMPAT_FILENAME: &str = "host.mlkem1024.pub";
pub const TPM2_CREDKEY_FILENAME: &str = "tpm2.credkey.json";
pub const TPM2_HOST_KEY_FORMAT: &str = "os-cred-tpm2-host-key-v1";
pub const TPM2_HOST_KEY_PURPOSE: &str = "systemd-creds:host-key";
pub const TPM2_CRED_MAGIC: &[u8; 6] = b"OSTC1\0";
pub const TPM2_CRED_PURPOSE: &str = "systemd-creds";

pub const TPM2_CREDS_DIAGNOSTIC: &str =
    "no active TPM2 hardware device (/dev/tpm-ctl has_tpm2=false; backend=software-vault); using ML-KEM-1024 software host-key vault";

pub const USAGE: &str = "\
Usage: systemd-creds COMMAND [OPTIONS]

Manage PQC-sealed (ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM) and TPM2-sealed credentials.
Commands:
  setup [--location=var|boot] [--key-dir DIR] [--with-key=host|tpm2|auto] [--force] [--json]
      Generate host ML-KEM-1024 keypair (0600 host.mlkem1024.key + 0644 host.mlkem1024.pub.json)
      and optionally seal a TPM2 credential anchor when --with-key=tpm2.
  encrypt [--unit=UNIT] [--name=NAME] [--not-after=UNIX_S] [--scope=host|org|custom]
          [--with-key=host|tpm2|auto] [--key=FILE] [--key-dir=DIR] [--now=UNIX_S] [IN|-] [OUT|-]
      Seal plaintext into an OSCR v1 (host) or OSTC1 (tpm2) .cred blob.
  decrypt [--unit=UNIT] [--name=NAME] [--require-unit-binding] [--with-key=host|tpm2|auto]
          [--key=FILE] [--key-dir=DIR] [--timestamp=UNIX_S|--now=UNIX_S] [IN|-] [OUT|-]
      Verify bindings/expiry/AEAD (or TPM2 PCR policy) and unseal a .cred blob.
  cat [--unit=UNIT] [--name=NAME] [--require-unit-binding] [--with-key=host|tpm2|auto]
      [--key=FILE] [--key-dir=DIR] [--timestamp=UNIX_S|--now=UNIX_S] <NAME|PATH>
      Print a decrypted runtime credential or verify and unseal an encrypted .cred file.
  list [--unit=UNIT] [--extra-dir=DIR] [--encrypted-dir=DIR] [--runtime-dir=DIR]
       [--now=UNIX_S] [--json]
      List runtime and encrypted .cred metadata (never prints plaintext).
  has-tpm2 [--json]
      Query /dev/tpm-ctl TPM_IOC_STATUS; prints yes (exit 0) or no (exit 1).";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_uid() -> u32 {
    if let Ok(reply) = os_posix::batch(&[abi::Call::Getcreds])
        && let Some(Ok(val)) = reply.results.into_iter().next().map(|r| r.into_result())
        && let Ok(creds) = serde_json::from_value::<abi::Creds>(val)
    {
        return creds.uid;
    }
    #[cfg(not(target_os = "wasi"))]
    {
        0
    }
    #[cfg(target_os = "wasi")]
    {
        u32::MAX
    }
}

fn set_path_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(target_os = "wasi")]
    {
        let p = path.to_string_lossy();
        let reply = os_posix::batch(&[abi::Call::Chmod {
            path: p.into_owned(),
            mode: mode as u16,
        }])?;
        if let Some(res) = reply.results.into_iter().next() {
            res.into_result()
                .map_err(|e| io::Error::other(os_posix::OsCallError(e)))?;
        }
        Ok(())
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Ensure no component at `path` is a symlink and verify strict private-key permissions (`0600`
/// / no group or world bits) when enforcing system key hygiene.
pub(crate) fn check_private_key_security(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink private key '{}'",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "private key '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "private key '{}' has insecure mode {:04o} (must not be group/world accessible)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(target_os = "wasi")]
    {
        if let Ok(reply) = os_posix::batch(&[abi::Call::Lstat {
            path: path.to_string_lossy().into_owned(),
        }]) && let Some(Ok(val)) = reply.results.into_iter().next().map(|r| r.into_result())
            && let Ok(st) = serde_json::from_value::<abi::Stat>(val)
        {
            let mode = st.mode & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "private key '{}' has insecure mode {:04o} (must not be group/world accessible)",
                    path.display(),
                    mode
                ));
            }
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with explicit file `mode` (`0o600` or `0o644`) via
/// `O_CREAT | O_EXCL` sibling temp file + `sync_all` + `rename`.
pub(crate) fn write_file_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cred");
    let tmp_path = parent.join(format!(".{base}.tmp.{seq}"));

    let res = (|| -> io::Result<()> {
        let mut f = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .open(&tmp_path)?
            }
            #[cfg(target_os = "wasi")]
            {
                let umask = if (mode & 0o077) == 0 { 0o177 } else { 0o022 };
                let prev = os_posix::umask(umask);
                let opened = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path);
                os_posix::umask(prev);
                opened?
            }
            #[cfg(not(any(unix, target_os = "wasi")))]
            {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)?
            }
        };
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let _ = set_path_mode(&tmp_path, mode);
        fs::rename(&tmp_path, path)?;
        let _ = set_path_mode(path, mode);
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn read_bytes_capped(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink input '{}'", path.display()));
    }
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    read_reader_capped(file, max_bytes, &path.display().to_string())
}

fn read_reader_capped<R: io::Read>(
    reader: R,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum permitted size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tpm2SealedHostKeyFile {
    format: String,
    host_key_id_hex: String,
    scope: String,
    created_unix_s: u64,
    bank: PcrBank,
    pcrs: Vec<u8>,
    policy_hash_hex: String,
    pcrlock: bool,
    blob_b64: String,
}

fn parse_tpm2_host_key_file(text: &str) -> Result<Option<Tpm2SealedHostKeyFile>, String> {
    let val: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let is_tpm2_host_key = val
        .get("format")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|f| f == TPM2_HOST_KEY_FORMAT);
    if !is_tpm2_host_key {
        return Ok(None);
    }
    let doc: Tpm2SealedHostKeyFile = serde_json::from_value(val)
        .map_err(|e| format!("corrupt TPM2-sealed host key file: {e}"))?;
    validate_pre_unlock_pcrs(&doc.pcrs).map_err(|e| {
        format!(
            "TPM2-sealed host key violates pre-unlock PCR policy: {}",
            e.text()
        )
    })?;
    Ok(Some(doc))
}

fn seal_tpm2_host_key_file(
    kp: &HostCredKeypair,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<Vec<u8>, String> {
    let key_json = kp.to_json_file().map_err(|e| e.to_string())?;
    if key_json.len() > MAX_TPM_SEAL_PLAINTEXT_BYTES {
        return Err(format!(
            "host ML-KEM private key exceeds maximum TPM2 sealed payload size ({MAX_TPM_SEAL_PLAINTEXT_BYTES} bytes)"
        ));
    }
    let seal_resp = seal_secret_bytes(
        tpm,
        &PRE_UNLOCK_PCRS,
        true,
        TPM2_HOST_KEY_PURPOSE,
        key_json.as_bytes(),
        true,
    )
    .map_err(|e| format_tpm_ctl_err("systemd-creds", &e))?;
    let doc = Tpm2SealedHostKeyFile {
        format: TPM2_HOST_KEY_FORMAT.to_owned(),
        host_key_id_hex: kp.key_id_hex(),
        scope: kp.scope().as_str().to_owned(),
        created_unix_s: kp.created_unix_s(),
        bank: seal_resp.bank,
        pcrs: seal_resp.pcrs,
        policy_hash_hex: seal_resp.policy_hash_hex,
        pcrlock: seal_resp.pcrlock,
        blob_b64: seal_resp.blob_b64,
    };
    serde_json::to_vec_pretty(&doc)
        .map_err(|e| format!("serialize TPM2-sealed host key file: {e}"))
}

fn unseal_tpm2_host_key_file(
    doc: &Tpm2SealedHostKeyFile,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<HostCredKeypair, String> {
    if doc.format != TPM2_HOST_KEY_FORMAT {
        return Err(format!(
            "unsupported TPM2-sealed host key format '{}'",
            doc.format
        ));
    }
    validate_pre_unlock_pcrs(&doc.pcrs).map_err(|e| {
        format!(
            "TPM2-sealed host key violates pre-unlock PCR policy: {}",
            e.text()
        )
    })?;
    let req = TpmUnsealReq {
        blob_b64: doc.blob_b64.clone(),
        pcrs: doc.pcrs.clone(),
        bank: Some(doc.bank),
        policy_hash_hex: Some(doc.policy_hash_hex.clone()),
        pcrlock: doc.pcrlock,
        purpose: Some(TPM2_HOST_KEY_PURPOSE.to_owned()),
    };
    let raw =
        unseal_secret_bytes(tpm, &req).map_err(|e| format_tpm_ctl_err("systemd-creds", &e))?;
    let raw_str = std::str::from_utf8(&raw)
        .map_err(|_| "unsealed TPM2 host key payload is not valid UTF-8".to_owned())?;
    let kp = HostCredKeypair::from_json_file(raw_str)
        .map_err(|e| format!("parse unsealed TPM2 host key: {e}"))?;
    if kp.key_id_hex() != doc.host_key_id_hex {
        return Err(
            "TPM2-sealed host key metadata mismatch (host_key_id_hex disagrees with unsealed key)"
                .to_owned(),
        );
    }
    Ok(kp)
}

/// Load a host credential public key from an explicit `--key` file or search key directories.
pub(crate) fn load_recipient_public_key(
    explicit_key: Option<&Path>,
    key_dir: Option<&Path>,
) -> Result<HostCredPublicKey, String> {
    let mut tpm = OsTpmCtlBackend::new();
    load_recipient_public_key_with_tpm(explicit_key, key_dir, &mut tpm)
}

fn load_recipient_public_key_with_tpm(
    explicit_key: Option<&Path>,
    key_dir: Option<&Path>,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<HostCredPublicKey, String> {
    if let Some(path) = explicit_key {
        let text = Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("read key '{}': {e}", path.display()))?,
        );
        if let Some(sealed) = parse_tpm2_host_key_file(&text)? {
            check_private_key_security(path)?;
            return unseal_tpm2_host_key_file(&sealed, tpm).map(|kp| kp.public_key());
        }
        return HostCredPublicKey::from_pub_or_key_json(&text)
            .map_err(|e| format!("parse key '{}': {e}", path.display()));
    }
    let dirs: Vec<PathBuf> = match key_dir {
        Some(d) => vec![d.to_path_buf()],
        None => vec![
            PathBuf::from(DEFAULT_VAR_CREDSTORE_DIR),
            PathBuf::from(DEFAULT_BOOT_CREDSTORE_DIR),
        ],
    };
    let mut tried = Vec::new();
    for dir in &dirs {
        for name in [
            HOST_PUB_JSON_FILENAME,
            HOST_PUB_COMPAT_FILENAME,
            HOST_KEY_FILENAME,
            TPM2_CREDKEY_FILENAME,
        ] {
            let candidate = dir.join(name);
            tried.push(candidate.display().to_string());
            match fs::read_to_string(&candidate) {
                Ok(text) => {
                    let text = Zeroizing::new(text);
                    if name == TPM2_CREDKEY_FILENAME {
                        check_private_key_security(&candidate)?;
                        let sealed = parse_tpm2_host_key_file(&text)?.ok_or_else(|| {
                            format!(
                                "invalid TPM2-sealed host key '{}'",
                                candidate.display()
                            )
                        })?;
                        return unseal_tpm2_host_key_file(&sealed, tpm).map(|kp| kp.public_key());
                    }
                    return HostCredPublicKey::from_pub_or_key_json(&text)
                        .map_err(|e| format!("parse key '{}': {e}", candidate.display()));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("read key '{}': {e}", candidate.display())),
            }
        }
    }
    Err(format!(
        "host credential public key not found (checked: {}; run 'systemd-creds setup' first)",
        tried.join(", ")
    ))
}

/// Load a host ML-KEM-1024 private keypair matching `wanted_key_id_hex` (if supplied), supporting
/// both plaintext `host.mlkem1024.key` and TPM2-sealed `tpm2.credkey.json` host keys.
pub fn load_host_keypair_for_id(
    explicit_key: Option<&Path>,
    key_dir: Option<&Path>,
    wanted_key_id_hex: Option<&str>,
) -> Result<HostCredKeypair, String> {
    let mut tpm = OsTpmCtlBackend::new();
    load_host_keypair_for_id_with_tpm(
        explicit_key,
        key_dir,
        wanted_key_id_hex,
        WithKeyMode::Auto,
        &mut tpm,
    )
}

fn load_host_keypair_for_id_with_tpm(
    explicit_key: Option<&Path>,
    key_dir: Option<&Path>,
    wanted_key_id_hex: Option<&str>,
    with_key: WithKeyMode,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<HostCredKeypair, String> {
    if let Some(path) = explicit_key {
        check_private_key_security(path)?;
        let text = Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("read key '{}': {e}", path.display()))?,
        );
        if let Some(sealed) = parse_tpm2_host_key_file(&text)? {
            if with_key == WithKeyMode::Host {
                return Err(
                    "TPM2-sealed host key requires --with-key=tpm2 or auto".to_owned(),
                );
            }
            return unseal_tpm2_host_key_file(&sealed, tpm);
        }
        if with_key == WithKeyMode::Tpm2 {
            return Err(format!(
                "unsealed plaintext host key '{}' cannot be used with --with-key=tpm2",
                path.display()
            ));
        }
        return HostCredKeypair::from_json_file(&text)
            .map_err(|e| format!("parse key '{}': {e}", path.display()));
    }
    let dirs: Vec<PathBuf> = match key_dir {
        Some(d) => vec![d.to_path_buf()],
        None => vec![
            PathBuf::from(DEFAULT_VAR_CREDSTORE_DIR),
            PathBuf::from(DEFAULT_BOOT_CREDSTORE_DIR),
        ],
    };

    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();
    for dir in &dirs {
        if with_key != WithKeyMode::Host {
            candidates.push((dir.join(TPM2_CREDKEY_FILENAME), true));
        }
        if with_key != WithKeyMode::Tpm2 {
            candidates.push((dir.join(HOST_KEY_FILENAME), false));
            if let Some(kid) = wanted_key_id_hex
                && kid.len() == 96
                && kid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                candidates.push((dir.join("keys").join(format!("{kid}.key")), false));
            }
        }
    }

    let mut first_loaded: Option<HostCredKeypair> = None;
    let mut deferred_tpm2: Option<Tpm2SealedHostKeyFile> = None;
    for (path, is_tpm2_file) in &candidates {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("stat '{}': {e}", path.display())),
            Ok(_) => {}
        }
        check_private_key_security(path)?;
        let text = Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("read key '{}': {e}", path.display()))?,
        );
        if *is_tpm2_file {
            let sealed = parse_tpm2_host_key_file(&text)?.ok_or_else(|| {
                format!(
                    "parse TPM2-sealed host key '{}': expected format '{TPM2_HOST_KEY_FORMAT}'",
                    path.display()
                )
            })?;
            if wanted_key_id_hex.is_none_or(|want| sealed.host_key_id_hex == want) {
                return unseal_tpm2_host_key_file(&sealed, tpm);
            }
            if deferred_tpm2.is_none() {
                deferred_tpm2 = Some(sealed);
            }
        } else {
            let kp = HostCredKeypair::from_json_file(&text)
                .map_err(|e| format!("parse key '{}': {e}", path.display()))?;
            if wanted_key_id_hex.is_none_or(|want| kp.key_id_hex() == want) {
                return Ok(kp);
            }
            if first_loaded.is_none() {
                first_loaded = Some(kp);
            }
        }
    }
    if let Some(kp) = first_loaded {
        return Ok(kp);
    }
    if let Some(sealed) = deferred_tpm2 {
        return unseal_tpm2_host_key_file(&sealed, tpm);
    }
    if with_key == WithKeyMode::Host && dirs.iter().any(|d| d.join(TPM2_CREDKEY_FILENAME).exists())
    {
        return Err("TPM2-sealed host key requires --with-key=tpm2 or auto".to_owned());
    }
    if with_key == WithKeyMode::Tpm2 && dirs.iter().any(|d| d.join(HOST_KEY_FILENAME).exists()) {
        return Err(
            "host-key OSCR credential requires a TPM2-sealed host key under --with-key=tpm2 (run 'systemd-creds setup --with-key=tpm2')"
                .to_owned(),
        );
    }
    Err(format!(
        "host credential private key not found (checked: {}; run 'systemd-creds setup' first)",
        candidates
            .iter()
            .map(|(p, _)| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WithKeyMode {
    Host,
    Tpm2,
    Auto,
}

impl WithKeyMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" | "pqc" => Ok(Self::Host),
            "tpm2" | "host+tpm2" => Ok(Self::Tpm2),
            "auto" | "auto-initrd" => Ok(Self::Auto),
            other => Err(format!(
                "invalid --with-key '{other}' (expected host|tpm2|auto)"
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tpm2CredEnvelope {
    format: String,
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cred_name: Option<String>,
    created_unix_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_after_unix_s: Option<u64>,
    plaintext_len: usize,
    bank: PcrBank,
    pcrs: Vec<u8>,
    policy_hash_hex: String,
    pcrlock: bool,
    blob_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tpm2CredInner {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cred_name: Option<String>,
    created_unix_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_after_unix_s: Option<u64>,
    plaintext_b64: String,
}

fn is_tpm2_cred_blob(blob: &[u8]) -> bool {
    blob.starts_with(TPM2_CRED_MAGIC)
}

fn parse_tpm2_cred_envelope(blob: &[u8]) -> Result<Tpm2CredEnvelope, String> {
    let payload = blob
        .strip_prefix(TPM2_CRED_MAGIC)
        .ok_or_else(|| "not an OSTC1 TPM2 credential blob".to_owned())?;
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
    Ok(env)
}

fn seal_tpm2_cred_blob(
    tpm: &mut dyn TpmCtlBackend,
    plaintext: &[u8],
    scope: CredKeyScope,
    unit_name: Option<&str>,
    cred_name: Option<&str>,
    created_unix_s: u64,
    not_after_unix_s: Option<u64>,
) -> Result<Vec<u8>, String> {
    let status = query_status_or_software_vault(tpm)
        .map_err(|e| format_tpm_ctl_err("systemd-creds", &e))?;
    if !status.has_tpm2 {
        return Err(format!("{TPM2_CREDS_DIAGNOSTIC} (ENODEV/EOPNOTSUPP)"));
    }
    let mut inner = Tpm2CredInner {
        unit_name: unit_name.map(str::to_owned),
        cred_name: cred_name.map(str::to_owned),
        created_unix_s,
        not_after_unix_s,
        plaintext_b64: BASE64.encode(plaintext),
    };
    let inner_bytes = Zeroizing::new(
        serde_json::to_vec(&inner).map_err(|e| format!("serialize TPM2 credential payload: {e}"))?,
    );
    inner.plaintext_b64.zeroize();
    if inner_bytes.len() > MAX_TPM_SEAL_PLAINTEXT_BYTES {
        return Err(format!(
            "encoded TPM2 credential exceeds maximum sealed payload size ({MAX_TPM_SEAL_PLAINTEXT_BYTES} bytes)"
        ));
    }
    let seal_resp = seal_secret_bytes(
        tpm,
        &PRE_UNLOCK_PCRS,
        true,
        TPM2_CRED_PURPOSE,
        &inner_bytes,
        true,
    )
    .map_err(|e| format_tpm_ctl_err("systemd-creds", &e))?;

    let env = Tpm2CredEnvelope {
        format: "os-cred-tpm2-v1".to_owned(),
        scope: scope.as_str().to_owned(),
        unit_name: unit_name.map(str::to_owned),
        cred_name: cred_name.map(str::to_owned),
        created_unix_s,
        not_after_unix_s,
        plaintext_len: plaintext.len(),
        bank: seal_resp.bank,
        pcrs: seal_resp.pcrs,
        policy_hash_hex: seal_resp.policy_hash_hex,
        pcrlock: seal_resp.pcrlock,
        blob_b64: seal_resp.blob_b64,
    };
    let mut out = Vec::from(TPM2_CRED_MAGIC.as_slice());
    let env_bytes =
        serde_json::to_vec(&env).map_err(|e| format!("serialize TPM2 credential envelope: {e}"))?;
    out.extend_from_slice(&env_bytes);
    Ok(out)
}

fn check_tpm2_unit_binding(
    actual_unit: Option<&str>,
    expected_unit: Option<&str>,
    require_unit_binding: bool,
) -> Result<(), String> {
    match (actual_unit, expected_unit) {
        (Some(actual), Some(want)) if actual == want => Ok(()),
        (Some(actual), Some(want)) => Err(format!(
            "unit binding mismatch: credential is bound to '{actual}', expected '{want}'"
        )),
        (Some(actual), None) => Err(format!(
            "unit binding mismatch: credential is bound to '{actual}', but no --unit was specified"
        )),
        (None, Some(want)) if require_unit_binding => Err(format!(
            "unit binding mismatch: credential is unbound (host-wide), expected '{want}'"
        )),
        (None, None) if require_unit_binding => Err(
            "unit binding mismatch: credential is unbound (host-wide), but --require-unit-binding was specified"
                .to_owned(),
        ),
        (None, _) => Ok(()),
    }
}

fn unseal_tpm2_cred_blob(
    tpm: &mut dyn TpmCtlBackend,
    blob: &[u8],
    expected_unit: Option<&str>,
    expected_name: Option<&str>,
    require_unit_binding: bool,
    now_unix_s: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let env = parse_tpm2_cred_envelope(blob)?;
    // Pre-check envelope unit binding before invoking TPM2 unseal (fail-fast; inner payload
    // is re-verified after unseal to catch any tampered envelope metadata).
    check_tpm2_unit_binding(
        env.unit_name.as_deref(),
        expected_unit,
        require_unit_binding,
    )?;
    let req = TpmUnsealReq {
        blob_b64: env.blob_b64.clone(),
        pcrs: env.pcrs.clone(),
        bank: Some(env.bank),
        policy_hash_hex: Some(env.policy_hash_hex.clone()),
        pcrlock: env.pcrlock,
        purpose: Some(TPM2_CRED_PURPOSE.to_owned()),
    };
    let raw_inner =
        unseal_secret_bytes(tpm, &req).map_err(|e| format_tpm_ctl_err("systemd-creds", &e))?;
    let mut inner: Tpm2CredInner = serde_json::from_slice(&raw_inner)
        .map_err(|e| format!("corrupt unsealed TPM2 credential payload: {e}"))?;
    if inner.unit_name != env.unit_name
        || inner.cred_name != env.cred_name
        || inner.created_unix_s != env.created_unix_s
        || inner.not_after_unix_s != env.not_after_unix_s
    {
        inner.plaintext_b64.zeroize();
        return Err("TPM2 credential envelope metadata mismatch (tampered envelope)".to_owned());
    }
    if let Err(err) = check_tpm2_unit_binding(
        inner.unit_name.as_deref(),
        expected_unit,
        require_unit_binding,
    ) {
        inner.plaintext_b64.zeroize();
        return Err(err);
    }
    if let (Some(want), Some(actual)) = (expected_name, inner.cred_name.as_deref())
        && want != actual
    {
        inner.plaintext_b64.zeroize();
        return Err(format!(
            "credential name binding mismatch: bound to '{actual}', expected '{want}'"
        ));
    }
    if let Some(not_after) = inner.not_after_unix_s
        && (now_unix_s == 0 || now_unix_s > not_after)
    {
        inner.plaintext_b64.zeroize();
        return Err(if now_unix_s == 0 {
            format!(
                "credential expires at {not_after} and cannot be decrypted with zero/unknown timestamp (now=0)"
            )
        } else {
            format!("credential expired at {not_after} (now={now_unix_s})")
        });
    }
    let decoded = BASE64
        .decode(inner.plaintext_b64.as_bytes())
        .map_err(|e| format!("invalid base64 plaintext in TPM2 credential: {e}"));
    inner.plaintext_b64.zeroize();
    decoded.map(Zeroizing::new)
}

#[derive(Serialize)]
struct SetupReport {
    created: bool,
    key_path: String,
    pub_path: String,
    key_id_hex: String,
    scope: String,
    created_unix_s: u64,
    tpm2_sealed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tpm2_anchor_path: Option<String>,
}

#[derive(Serialize)]
struct ListedCredential {
    source: String,
    path: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cred_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_unix_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_after_unix_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expired: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn parse_scope(raw: &str) -> Result<CredKeyScope, String> {
    match raw.to_ascii_lowercase().as_str() {
        "host" => Ok(CredKeyScope::Host),
        "org" => Ok(CredKeyScope::Org),
        "custom" => Ok(CredKeyScope::Custom),
        other => Err(format!(
            "invalid --scope '{other}' (expected host|org|custom)"
        )),
    }
}

fn take_opt_val(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_owned());
    }
    let Some(next) = args.get(*idx + 1) else {
        return Err(format!("option '{flag}' requires a value"));
    };
    *idx += 1;
    Ok(next.clone())
}

fn run_setup(
    args: &[String],
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<String>, Option<String>, i32) {
    let mut key_dir: Option<PathBuf> = None;
    let mut location = "var".to_owned();
    let mut with_key = WithKeyMode::Host;
    let mut force = false;
    let mut json = false;
    let mut now_override: Option<u64> = None;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => return (Some(USAGE.to_owned()), None, 0),
            "--force" => force = true,
            "--json" => json = true,
            "--with-key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match WithKeyMode::parse(&v) {
                    Ok(m) => with_key = m,
                    Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 2),
                },
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 2),
            },
            "--location" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) if v == "var" || v == "boot" => location = v,
                Ok(v) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds: invalid --location '{v}' (expected var|boot)"
                        )),
                        2,
                    );
                }
                Err(e) => return (None, Some(format!("systemd-creds: {e}")), 2),
            },
            "--key-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_dir = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds: {e}")), 2),
            },
            "--now" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ts) => now_override = Some(ts),
                    Err(_) => {
                        return (
                            None,
                            Some(format!("systemd-creds: invalid --now '{v}'")),
                            2,
                        );
                    }
                },
                Err(e) => return (None, Some(format!("systemd-creds: {e}")), 2),
            },
            other => {
                return (
                    None,
                    Some(format!("systemd-creds setup: unsupported option '{other}'")),
                    2,
                );
            }
        }
        i += 1;
    }

    let using_default_dir = key_dir.is_none();
    if using_default_dir && current_uid() != 0 {
        return (
            None,
            Some("systemd-creds setup: root privileges required (run with sudo)".to_owned()),
            1,
        );
    }

    let should_seal_tpm2 = match with_key {
        WithKeyMode::Host => false,
        WithKeyMode::Tpm2 => {
            let status = match query_status_or_software_vault(tpm) {
                Ok(s) => s,
                Err(e) => return (None, Some(format_tpm_ctl_err("systemd-creds setup", &e)), 1),
            };
            if !status.has_tpm2 {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: {TPM2_CREDS_DIAGNOSTIC} (ENODEV/EOPNOTSUPP)"
                    )),
                    1,
                );
            }
            true
        }
        WithKeyMode::Auto => query_status_or_software_vault(tpm).is_ok_and(|s| s.has_tpm2),
    };

    let dir = key_dir.unwrap_or_else(|| {
        if location == "boot" {
            PathBuf::from(DEFAULT_BOOT_CREDSTORE_DIR)
        } else {
            PathBuf::from(DEFAULT_VAR_CREDSTORE_DIR)
        }
    });
    let key_path = dir.join(HOST_KEY_FILENAME);
    let pub_path = dir.join(HOST_PUB_JSON_FILENAME);
    let tpm2_key_path = dir.join(TPM2_CREDKEY_FILENAME);

    if let Err(e) = fs::create_dir_all(&dir) {
        return (
            None,
            Some(format!("systemd-creds setup: mkdir {}: {e}", dir.display())),
            1,
        );
    }
    let _ = set_path_mode(&dir, 0o700);

    let (kp, created, report_key_path, tpm2_sealed, tpm2_anchor_path) = if should_seal_tpm2 {
        // TPM2-protected mode: seal the ACTUAL host ML-KEM-1024 private key into
        // `tpm2.credkey.json` (`0o600`) via `TPM_IOC_SEAL` and NEVER leave an unsealed
        // plaintext private key (`host.mlkem1024.key`) on disk!
        let (kp, created) = if !force && tpm2_key_path.exists() {
            if let Err(e) = check_private_key_security(&tpm2_key_path) {
                return (None, Some(format!("systemd-creds setup: {e}")), 1);
            }
            let text = match fs::read_to_string(&tpm2_key_path) {
                Ok(t) => Zeroizing::new(t),
                Err(e) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: read {}: {e}",
                            tpm2_key_path.display()
                        )),
                        1,
                    );
                }
            };
            let sealed = match parse_tpm2_host_key_file(&text) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: invalid TPM2 host key file {}",
                            tpm2_key_path.display()
                        )),
                        1,
                    );
                }
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            let existing = match unseal_tpm2_host_key_file(&sealed, tpm) {
                Ok(k) => k,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            if !pub_path.exists() {
                let pub_json = match existing.public_json() {
                    Ok(j) => j,
                    Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
                };
                if let Err(e) = write_file_atomic_mode(&pub_path, pub_json.as_bytes(), 0o644) {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: write {}: {e}",
                            pub_path.display()
                        )),
                        1,
                    );
                }
            }
            if key_path.exists()
                && let Err(e) = fs::remove_file(&key_path)
            {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: remove unsealed plaintext key {}: {e}",
                        key_path.display()
                    )),
                    1,
                );
            }
            (existing, false)
        } else if !force && key_path.exists() {
            // Migrate existing plaintext host key into TPM2-sealed `tpm2.credkey.json` and
            // remove the unsealed plaintext key file from disk.
            if let Err(e) = check_private_key_security(&key_path) {
                return (None, Some(format!("systemd-creds setup: {e}")), 1);
            }
            let text = match fs::read_to_string(&key_path) {
                Ok(t) => Zeroizing::new(t),
                Err(e) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: read {}: {e}",
                            key_path.display()
                        )),
                        1,
                    );
                }
            };
            let existing = match HostCredKeypair::from_json_file(&text) {
                Ok(k) => k,
                Err(e) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: invalid existing key {}: {e}",
                            key_path.display()
                        )),
                        1,
                    );
                }
            };
            let sealed_bytes = match seal_tpm2_host_key_file(&existing, tpm) {
                Ok(b) => b,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            if let Err(e) = write_file_atomic_mode(&tpm2_key_path, &sealed_bytes, 0o600) {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: write {}: {e}",
                        tpm2_key_path.display()
                    )),
                    1,
                );
            }
            if !pub_path.exists() {
                let pub_json = match existing.public_json() {
                    Ok(j) => j,
                    Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
                };
                if let Err(e) = write_file_atomic_mode(&pub_path, pub_json.as_bytes(), 0o644) {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: write {}: {e}",
                            pub_path.display()
                        )),
                        1,
                    );
                }
            }
            if let Err(e) = fs::remove_file(&key_path) {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: remove unsealed plaintext key {}: {e}",
                        key_path.display()
                    )),
                    1,
                );
            }
            (existing, false)
        } else {
            let now = now_override.unwrap_or_else(current_unix_secs);
            let fresh = match HostCredKeypair::generate_with_meta(CredKeyScope::Host, now) {
                Ok(k) => k,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            let sealed_bytes = match seal_tpm2_host_key_file(&fresh, tpm) {
                Ok(b) => b,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            let pub_json = match fresh.public_json() {
                Ok(j) => j,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            if let Err(e) = write_file_atomic_mode(&tpm2_key_path, &sealed_bytes, 0o600) {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: write {}: {e}",
                        tpm2_key_path.display()
                    )),
                    1,
                );
            }
            if let Err(e) = write_file_atomic_mode(&pub_path, pub_json.as_bytes(), 0o644) {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: write {}: {e}",
                        pub_path.display()
                    )),
                    1,
                );
            }
            if key_path.exists()
                && let Err(e) = fs::remove_file(&key_path)
            {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: remove unsealed plaintext key {}: {e}",
                        key_path.display()
                    )),
                    1,
                );
            }
            (fresh, true)
        };
        let sealed_path_str = tpm2_key_path.display().to_string();
        (kp, created, sealed_path_str.clone(), true, Some(sealed_path_str))
    } else {
        let (kp, created) = if !force && key_path.exists() {
            if let Err(e) = check_private_key_security(&key_path) {
                return (None, Some(format!("systemd-creds setup: {e}")), 1);
            }
            let text = match fs::read_to_string(&key_path) {
                Ok(t) => Zeroizing::new(t),
                Err(e) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: read {}: {e}",
                            key_path.display()
                        )),
                        1,
                    );
                }
            };
            let existing = match HostCredKeypair::from_json_file(&text) {
                Ok(k) => k,
                Err(e) => {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: invalid existing key {}: {e}",
                            key_path.display()
                        )),
                        1,
                    );
                }
            };
            if !pub_path.exists() {
                let pub_json = match existing.public_json() {
                    Ok(j) => j,
                    Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
                };
                if let Err(e) = write_file_atomic_mode(&pub_path, pub_json.as_bytes(), 0o644) {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds setup: write {}: {e}",
                            pub_path.display()
                        )),
                        1,
                    );
                }
            }
            (existing, false)
        } else {
            let now = now_override.unwrap_or_else(current_unix_secs);
            let fresh = match HostCredKeypair::generate_with_meta(CredKeyScope::Host, now) {
                Ok(k) => k,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            let key_json = match fresh.to_json_file() {
                Ok(j) => j,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            let pub_json = match fresh.public_json() {
                Ok(j) => j,
                Err(e) => return (None, Some(format!("systemd-creds setup: {e}")), 1),
            };
            if let Err(e) = write_file_atomic_mode(&key_path, key_json.as_bytes(), 0o600) {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: write {}: {e}",
                        key_path.display()
                    )),
                    1,
                );
            }
            if let Err(e) = write_file_atomic_mode(&pub_path, pub_json.as_bytes(), 0o644) {
                return (
                    None,
                    Some(format!(
                        "systemd-creds setup: write {}: {e}",
                        pub_path.display()
                    )),
                    1,
                );
            }
            (fresh, true)
        };
        (kp, created, key_path.display().to_string(), false, None)
    };

    let report = SetupReport {
        created,
        key_path: report_key_path,
        pub_path: pub_path.display().to_string(),
        key_id_hex: kp.key_id_hex(),
        scope: kp.scope().as_str().to_owned(),
        created_unix_s: kp.created_unix_s(),
        tpm2_sealed,
        tpm2_anchor_path,
    };
    let out = if json {
        serde_json::to_string_pretty(&report).unwrap_or_default()
    } else {
        format!(
            "{} host ML-KEM-1024 credential keypair\n  Private key (0600): {}\n  Public key  (0644): {}\n  Key ID:             {}",
            if created { "Generated" } else { "Verified existing" },
            report.key_path,
            report.pub_path,
            report.key_id_hex
        )
    };
    (Some(out), None, 0)
}

fn run_encrypt(
    args: &[String],
    stdin_override: Option<&[u8]>,
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<Vec<u8>>, Option<String>, i32) {
    let mut unit: Option<String> = None;
    let mut name: Option<String> = None;
    let mut not_after: Option<u64> = None;
    let mut scope = CredKeyScope::Host;
    let mut with_key = WithKeyMode::Host;
    let mut key_file: Option<PathBuf> = None;
    let mut key_dir: Option<PathBuf> = None;
    let mut now_override: Option<u64> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => return (Some(USAGE.as_bytes().to_vec()), None, 0),
            "--with-key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match WithKeyMode::parse(&v) {
                    Ok(m) => with_key = m,
                    Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
                },
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--unit" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => unit = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--name" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => name = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--not-after" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ts) if ts > 0 => not_after = Some(ts),
                    _ => {
                        return (
                            None,
                            Some(format!(
                                "systemd-creds encrypt: invalid --not-after '{v}' (expected UNIX seconds > 0)"
                            )),
                            2,
                        );
                    }
                },
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--scope" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match parse_scope(&v) {
                    Ok(s) => scope = s,
                    Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
                },
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_file = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--key-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_dir = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            "--now" | "--timestamp" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ts) => now_override = Some(ts),
                    Err(_) => {
                        return (
                            None,
                            Some(format!("systemd-creds encrypt: invalid {flag} '{v}'")),
                            2,
                        );
                    }
                },
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 2),
            },
            other if other.starts_with('-') && other != "-" => {
                return (
                    None,
                    Some(format!("systemd-creds encrypt: unsupported option '{other}'")),
                    2,
                );
            }
            _ => pos.push(args[i].clone()),
        }
        i += 1;
    }

    if pos.len() > 2 {
        return (
            None,
            Some("systemd-creds encrypt: expected at most [IN|-] [OUT|-]".to_owned()),
            2,
        );
    }

    let use_tpm2 = match with_key {
        WithKeyMode::Host => false,
        WithKeyMode::Tpm2 => true,
        WithKeyMode::Auto => query_status_or_software_vault(tpm).is_ok_and(|s| s.has_tpm2),
    };

    let pub_key = if !use_tpm2 {
        match load_recipient_public_key_with_tpm(key_file.as_deref(), key_dir.as_deref(), tpm) {
            Ok(pk) => Some(pk),
            Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 1),
        }
    } else {
        None
    };

    let input_spec = pos.first().map(String::as_str).unwrap_or("-");
    let plaintext = if input_spec == "-" {
        match stdin_override {
            Some(buf) => {
                if buf.len() > MAX_CRED_PLAINTEXT_BYTES {
                    return (
                        None,
                        Some(format!(
                            "systemd-creds encrypt: input exceeds max plaintext size ({MAX_CRED_PLAINTEXT_BYTES} bytes)"
                        )),
                        1,
                    );
                }
                Zeroizing::new(buf.to_vec())
            }
            None => match read_reader_capped(io::stdin(), MAX_CRED_PLAINTEXT_BYTES, "stdin") {
                Ok(b) => b,
                Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 1),
            },
        }
    } else {
        match read_bytes_capped(Path::new(input_spec), MAX_CRED_PLAINTEXT_BYTES) {
            Ok(b) => b,
            Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 1),
        }
    };

    let created_unix_s = now_override.unwrap_or_else(current_unix_secs);
    let blob = if use_tpm2 {
        match seal_tpm2_cred_blob(
            tpm,
            &plaintext,
            scope,
            unit.as_deref(),
            name.as_deref(),
            created_unix_s,
            not_after,
        ) {
            Ok(b) => b,
            Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 1),
        }
    } else {
        let pk = pub_key.expect("recipient public key loaded for host mode");
        let opts = CredSealOptions {
            scope,
            unit_name: unit.as_deref(),
            cred_name: name.as_deref(),
            created_unix_s,
            not_after_unix_s: not_after,
        };
        match seal_cred_v1(pk.encapsulation_key(), &plaintext, &opts) {
            Ok(b) => b,
            Err(e) => return (None, Some(format!("systemd-creds encrypt: {e}")), 1),
        }
    };

    let out_spec = pos.get(1).map(String::as_str).unwrap_or("-");
    if out_spec == "-" {
        (Some(blob), None, 0)
    } else {
        match write_file_atomic_mode(Path::new(out_spec), &blob, 0o600) {
            Ok(()) => (None, None, 0),
            Err(e) => (
                None,
                Some(format!("systemd-creds encrypt: write {out_spec}: {e}")),
                1,
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn unseal_blob_with_options(
    blob: &[u8],
    unit: Option<&str>,
    name: Option<&str>,
    require_unit_binding: bool,
    key_file: Option<&Path>,
    key_dir: Option<&Path>,
    now_unix_s: u64,
    with_key: WithKeyMode,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if is_tpm2_cred_blob(blob) {
        if with_key == WithKeyMode::Host {
            return Err("TPM2-sealed OSTC1 credential requires --with-key=tpm2 or auto".to_owned());
        }
        return unseal_tpm2_cred_blob(tpm, blob, unit, name, require_unit_binding, now_unix_s);
    }
    let meta = inspect_cred_v1(blob).map_err(|e| e.to_string())?;
    let kp = load_host_keypair_for_id_with_tpm(
        key_file,
        key_dir,
        Some(&meta.key_id_hex),
        with_key,
        tpm,
    )?;
    let policy = CredUnsealPolicy {
        expected_unit: unit,
        require_unit_binding,
        expected_name: name,
        require_cred_name: false,
        now_unix_s,
    };
    unseal_cred_v1_with_policy(&kp, blob, &policy).map_err(|e| e.to_string())
}

fn run_decrypt(
    args: &[String],
    stdin_override: Option<&[u8]>,
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<Vec<u8>>, Option<String>, i32) {
    let mut unit: Option<String> = None;
    let mut name: Option<String> = None;
    let mut require_unit_binding = false;
    let mut with_key = WithKeyMode::Auto;
    let mut key_file: Option<PathBuf> = None;
    let mut key_dir: Option<PathBuf> = None;
    let mut now_override: Option<u64> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => return (Some(USAGE.as_bytes().to_vec()), None, 0),
            "--with-key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match WithKeyMode::parse(&v) {
                    Ok(m) => with_key = m,
                    Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
                },
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
            },
            "--unit" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => unit = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
            },
            "--name" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => name = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
            },
            "--require-unit-binding" => {
                if inline.is_some() {
                    return (
                        None,
                        Some("systemd-creds decrypt: --require-unit-binding takes no value".to_owned()),
                        2,
                    );
                }
                require_unit_binding = true;
            }
            "--key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_file = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
            },
            "--key-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_dir = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
            },
            "--timestamp" | "--now" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ts) => now_override = Some(ts),
                    Err(_) => {
                        return (
                            None,
                            Some(format!("systemd-creds decrypt: invalid {flag} '{v}'")),
                            2,
                        );
                    }
                },
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 2),
            },
            other if other.starts_with('-') && other != "-" => {
                return (
                    None,
                    Some(format!("systemd-creds decrypt: unsupported option '{other}'")),
                    2,
                );
            }
            _ => pos.push(args[i].clone()),
        }
        i += 1;
    }

    if pos.len() > 2 {
        return (
            None,
            Some("systemd-creds decrypt: expected at most [IN|-] [OUT|-]".to_owned()),
            2,
        );
    }

    let input_spec = pos.first().map(String::as_str).unwrap_or("-");
    let blob = if input_spec == "-" {
        match stdin_override {
            Some(buf) => Zeroizing::new(buf.to_vec()),
            None => match read_reader_capped(io::stdin(), CRED_MAX_BLOB_LEN, "stdin") {
                Ok(b) => b,
                Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 1),
            },
        }
    } else {
        match read_bytes_capped(Path::new(input_spec), CRED_MAX_BLOB_LEN) {
            Ok(b) => b,
            Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 1),
        }
    };

    let now_unix_s = now_override.unwrap_or_else(current_unix_secs);
    let plaintext = match unseal_blob_with_options(
        &blob,
        unit.as_deref(),
        name.as_deref(),
        require_unit_binding,
        key_file.as_deref(),
        key_dir.as_deref(),
        now_unix_s,
        with_key,
        tpm,
    ) {
        Ok(pt) => pt,
        Err(e) => return (None, Some(format!("systemd-creds decrypt: {e}")), 1),
    };

    let out_spec = pos.get(1).map(String::as_str).unwrap_or("-");
    if out_spec == "-" {
        (Some(plaintext.to_vec()), None, 0)
    } else {
        match write_file_atomic_mode(Path::new(out_spec), &plaintext, 0o600) {
            Ok(()) => (None, None, 0),
            Err(e) => (
                None,
                Some(format!("systemd-creds decrypt: write {out_spec}: {e}")),
                1,
            ),
        }
    }
}

fn valid_cred_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.contains(['/', '\\', '\0'])
        && !s.chars().any(char::is_control)
}

fn run_cat(
    args: &[String],
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<Vec<u8>>, Option<String>, i32) {
    let mut unit: Option<String> = None;
    let mut name: Option<String> = None;
    let mut require_unit_binding = false;
    let mut with_key = WithKeyMode::Auto;
    let mut key_file: Option<PathBuf> = None;
    let mut key_dir: Option<PathBuf> = None;
    let mut extra_dir = PathBuf::from(DEFAULT_EXTRA_CREDS_DIR);
    let mut encrypted_dir = PathBuf::from(DEFAULT_ENCRYPTED_CREDS_DIR);
    let mut runtime_dir = PathBuf::from(DEFAULT_RUNTIME_CREDS_DIR);
    let mut now_override: Option<u64> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => return (Some(USAGE.as_bytes().to_vec()), None, 0),
            "--with-key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match WithKeyMode::parse(&v) {
                    Ok(m) => with_key = m,
                    Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
                },
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--unit" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => unit = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--name" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => name = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--require-unit-binding" => {
                if inline.is_some() {
                    return (
                        None,
                        Some("systemd-creds cat: --require-unit-binding takes no value".to_owned()),
                        2,
                    );
                }
                require_unit_binding = true;
            }
            "--key" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_file = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--key-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => key_dir = Some(PathBuf::from(v)),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--extra-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => extra_dir = PathBuf::from(v),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--encrypted-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => encrypted_dir = PathBuf::from(v),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--runtime-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => runtime_dir = PathBuf::from(v),
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            "--timestamp" | "--now" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ts) => now_override = Some(ts),
                    Err(_) => {
                        return (
                            None,
                            Some(format!("systemd-creds cat: invalid {flag} '{v}'")),
                            2,
                        );
                    }
                },
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 2),
            },
            other if other.starts_with('-') => {
                return (
                    None,
                    Some(format!("systemd-creds cat: unsupported option '{other}'")),
                    2,
                );
            }
            _ => pos.push(args[i].clone()),
        }
        i += 1;
    }

    if pos.len() != 1 {
        return (
            None,
            Some("systemd-creds cat: expected exactly one <NAME|PATH>".to_owned()),
            2,
        );
    }
    let target = &pos[0];
    let now_unix_s = now_override.unwrap_or_else(current_unix_secs);

    // 1. Explicit file path to an encrypted `.cred` blob -> verify & unseal.
    if target.contains('/') || target.ends_with(".cred") {
        let blob = match read_bytes_capped(Path::new(target), CRED_MAX_BLOB_LEN) {
            Ok(b) => b,
            Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 1),
        };
        return match unseal_blob_with_options(
            &blob,
            unit.as_deref(),
            name.as_deref(),
            require_unit_binding,
            key_file.as_deref(),
            key_dir.as_deref(),
            now_unix_s,
            with_key,
            tpm,
        ) {
            Ok(pt) => (Some(pt.to_vec()), None, 0),
            Err(e) => (None, Some(format!("systemd-creds cat: {e}")), 1),
        };
    }

    if !valid_cred_segment(target) {
        return (
            None,
            Some(format!("systemd-creds cat: invalid credential name '{target}'")),
            2,
        );
    }

    // 2. Active decrypted runtime credential in $CREDENTIALS_DIRECTORY or /run/credentials/<unit>/.
    if let Some(ref u) = unit {
        if !valid_cred_segment(u) {
            return (
                None,
                Some(format!("systemd-creds cat: invalid --unit '{u}'")),
                2,
            );
        }
        let runtime_path = runtime_dir.join(u).join(target);
        if runtime_path.is_file() {
            return match read_bytes_capped(&runtime_path, MAX_CRED_PLAINTEXT_BYTES) {
                Ok(pt) => (Some(pt.to_vec()), None, 0),
                Err(e) => (None, Some(format!("systemd-creds cat: {e}")), 1),
            };
        }
    } else if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY")
        && !cred_dir.is_empty()
    {
        let runtime_path = Path::new(&cred_dir).join(target);
        if runtime_path.is_file() {
            return match read_bytes_capped(&runtime_path, MAX_CRED_PLAINTEXT_BYTES) {
                Ok(pt) => (Some(pt.to_vec()), None, 0),
                Err(e) => (None, Some(format!("systemd-creds cat: {e}")), 1),
            };
        }
    }

    // 3. Fall back to encrypted credential stores (`/.extra/credentials` then `/var/lib/credstore.encrypted`).
    let mut search_paths = Vec::new();
    for dir in [&extra_dir, &encrypted_dir] {
        if let Some(ref u) = unit {
            search_paths.push(dir.join(format!("{u}.{target}.cred")));
        }
        search_paths.push(dir.join(format!("{target}.cred")));
    }
    for cand in search_paths {
        if cand.exists() {
            let blob = match read_bytes_capped(&cand, CRED_MAX_BLOB_LEN) {
                Ok(b) => b,
                Err(e) => return (None, Some(format!("systemd-creds cat: {e}")), 1),
            };
            let eff_name = name.as_deref().or(Some(target.as_str()));
            return match unseal_blob_with_options(
                &blob,
                unit.as_deref(),
                eff_name,
                require_unit_binding,
                key_file.as_deref(),
                key_dir.as_deref(),
                now_unix_s,
                with_key,
                tpm,
            ) {
                Ok(pt) => (Some(pt.to_vec()), None, 0),
                Err(e) => (None, Some(format!("systemd-creds cat: {e}")), 1),
            };
        }
    }

    (
        None,
        Some(format!(
            "systemd-creds cat: credential '{target}' not found in runtime or encrypted stores"
        )),
        1,
    )
}

fn scan_encrypted_dir(
    source: &str,
    dir: &Path,
    unit_filter: Option<&str>,
    now_unix_s: u64,
    out: &mut Vec<ListedCredential>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.ends_with(".cred") && !fname.ends_with(".creds") {
            continue;
        }
        match read_bytes_capped(&path, CRED_MAX_BLOB_LEN) {
            Ok(bytes) if is_tpm2_cred_blob(&bytes) => match parse_tpm2_cred_envelope(&bytes) {
                Ok(env) => {
                    if let Some(uf) = unit_filter
                        && env.unit_name.as_deref() != Some(uf)
                    {
                        continue;
                    }
                    let expired = env
                        .not_after_unix_s
                        .is_some_and(|na| now_unix_s > na);
                    out.push(ListedCredential {
                        source: source.to_owned(),
                        path: path.display().to_string(),
                        name: fname.to_owned(),
                        unit_name: env.unit_name,
                        cred_name: env.cred_name,
                        scope: Some(env.scope),
                        key_id_hex: Some(env.policy_hash_hex),
                        created_unix_s: Some(env.created_unix_s),
                        not_after_unix_s: env.not_after_unix_s,
                        expired: Some(expired),
                        plaintext_len: Some(env.plaintext_len),
                        error: None,
                    });
                }
                Err(e) => {
                    if unit_filter.is_some() {
                        continue;
                    }
                    out.push(ListedCredential {
                        source: source.to_owned(),
                        path: path.display().to_string(),
                        name: fname.to_owned(),
                        unit_name: None,
                        cred_name: None,
                        scope: None,
                        key_id_hex: None,
                        created_unix_s: None,
                        not_after_unix_s: None,
                        expired: None,
                        plaintext_len: None,
                        error: Some(e),
                    });
                }
            },
            Ok(bytes) => match inspect_cred_v1(&bytes).map_err(|e| e.to_string()) {
                Ok(meta) => {
                    if let Some(uf) = unit_filter
                        && meta.unit_name.as_deref() != Some(uf)
                    {
                        continue;
                    }
                    out.push(listed_from_meta(source, &path, fname, &meta, now_unix_s));
                }
                Err(e) => {
                    if unit_filter.is_some() {
                        continue;
                    }
                    out.push(ListedCredential {
                        source: source.to_owned(),
                        path: path.display().to_string(),
                        name: fname.to_owned(),
                        unit_name: None,
                        cred_name: None,
                        scope: None,
                        key_id_hex: None,
                        created_unix_s: None,
                        not_after_unix_s: None,
                        expired: None,
                        plaintext_len: None,
                        error: Some(e),
                    });
                }
            },
            Err(e) => {
                if unit_filter.is_some() {
                    continue;
                }
                out.push(ListedCredential {
                    source: source.to_owned(),
                    path: path.display().to_string(),
                    name: fname.to_owned(),
                    unit_name: None,
                    cred_name: None,
                    scope: None,
                    key_id_hex: None,
                    created_unix_s: None,
                    not_after_unix_s: None,
                    expired: None,
                    plaintext_len: None,
                    error: Some(e),
                });
            }
        }
    }
}

fn listed_from_meta(
    source: &str,
    path: &Path,
    fname: &str,
    meta: &CredMetadata,
    now_unix_s: u64,
) -> ListedCredential {
    ListedCredential {
        source: source.to_owned(),
        path: path.display().to_string(),
        name: fname.to_owned(),
        unit_name: meta.unit_name.clone(),
        cred_name: meta.cred_name.clone(),
        scope: Some(meta.scope.as_str().to_owned()),
        key_id_hex: Some(meta.key_id_hex.clone()),
        created_unix_s: Some(meta.created_unix_s),
        not_after_unix_s: meta.not_after_unix_s,
        expired: Some(meta.is_expired(now_unix_s)),
        plaintext_len: Some(meta.plaintext_len),
        error: None,
    }
}

fn scan_runtime_dir(
    runtime_dir: &Path,
    unit_filter: Option<&str>,
    out: &mut Vec<ListedCredential>,
) {
    let Ok(rd) = fs::read_dir(runtime_dir) else {
        return;
    };
    let mut unit_dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    unit_dirs.sort();
    for udir in unit_dirs {
        let Some(uname) = udir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(uf) = unit_filter
            && uname != uf
        {
            continue;
        }
        let Ok(files) = fs::read_dir(&udir) else {
            continue;
        };
        let mut fpaths: Vec<PathBuf> = files.flatten().map(|e| e.path()).collect();
        fpaths.sort();
        for fpath in fpaths {
            let Some(cname) = fpath.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let len = fs::symlink_metadata(&fpath).ok().map(|m| m.len() as usize);
            out.push(ListedCredential {
                source: "runtime".to_owned(),
                path: fpath.display().to_string(),
                name: cname.to_owned(),
                unit_name: Some(uname.to_owned()),
                cred_name: Some(cname.to_owned()),
                scope: None,
                key_id_hex: None,
                created_unix_s: None,
                not_after_unix_s: None,
                expired: Some(false),
                plaintext_len: len,
                error: None,
            });
        }
    }
}

fn run_list(args: &[String]) -> (Option<String>, Option<String>, i32) {
    let mut unit_filter: Option<String> = None;
    let mut extra_dir = PathBuf::from(DEFAULT_EXTRA_CREDS_DIR);
    let mut encrypted_dir = PathBuf::from(DEFAULT_ENCRYPTED_CREDS_DIR);
    let mut runtime_dir = PathBuf::from(DEFAULT_RUNTIME_CREDS_DIR);
    let mut now_override: Option<u64> = None;
    let mut json = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => return (Some(USAGE.to_owned()), None, 0),
            "--json" => json = true,
            "--unit" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => unit_filter = Some(v),
                Err(e) => return (None, Some(format!("systemd-creds list: {e}")), 2),
            },
            "--extra-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => extra_dir = PathBuf::from(v),
                Err(e) => return (None, Some(format!("systemd-creds list: {e}")), 2),
            },
            "--encrypted-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => encrypted_dir = PathBuf::from(v),
                Err(e) => return (None, Some(format!("systemd-creds list: {e}")), 2),
            },
            "--runtime-dir" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => runtime_dir = PathBuf::from(v),
                Err(e) => return (None, Some(format!("systemd-creds list: {e}")), 2),
            },
            "--now" | "--timestamp" => match take_opt_val(args, &mut i, inline, flag) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(ts) => now_override = Some(ts),
                    Err(_) => {
                        return (
                            None,
                            Some(format!("systemd-creds list: invalid {flag} '{v}'")),
                            2,
                        );
                    }
                },
                Err(e) => return (None, Some(format!("systemd-creds list: {e}")), 2),
            },
            other => {
                return (
                    None,
                    Some(format!("systemd-creds list: unsupported option '{other}'")),
                    2,
                );
            }
        }
        i += 1;
    }

    let now_unix_s = now_override.unwrap_or_else(current_unix_secs);
    let mut items = Vec::new();
    scan_runtime_dir(&runtime_dir, unit_filter.as_deref(), &mut items);
    scan_encrypted_dir("extra", &extra_dir, unit_filter.as_deref(), now_unix_s, &mut items);
    scan_encrypted_dir(
        "encrypted",
        &encrypted_dir,
        unit_filter.as_deref(),
        now_unix_s,
        &mut items,
    );

    if json {
        let payload = serde_json::json!({ "credentials": items });
        return (
            Some(serde_json::to_string_pretty(&payload).unwrap_or_default()),
            None,
            0,
        );
    }

    if items.is_empty() {
        return (Some("No credentials found.".to_owned()), None, 0);
    }
    let mut lines = vec![format!(
        "{:<10} {:<24} {:<20} {:<10} {}",
        "SOURCE", "UNIT", "NAME", "STATUS", "PATH"
    )];
    for item in &items {
        let status = if item.error.is_some() {
            "invalid"
        } else if item.expired == Some(true) {
            "expired"
        } else {
            "ok"
        };
        lines.push(format!(
            "{:<10} {:<24} {:<20} {:<10} {}",
            item.source,
            item.unit_name.as_deref().unwrap_or("-"),
            item.cred_name.as_deref().unwrap_or(&item.name),
            status,
            item.path
        ));
    }
    (Some(lines.join("\n")), None, 0)
}

fn run_has_tpm2(
    args: &[String],
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<String>, Option<String>, i32) {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return (Some(USAGE.to_owned()), None, 0),
            "--json" | "--json=pretty" | "--json=short" => json = true,
            other => {
                return (
                    None,
                    Some(format!(
                        "systemd-creds has-tpm2: unsupported option '{other}'"
                    )),
                    2,
                );
            }
        }
    }
    let status = match query_status_or_software_vault(tpm) {
        Ok(s) => s,
        Err(e) => return (None, Some(format_tpm_ctl_err("systemd-creds has-tpm2", &e)), 1),
    };
    if status.has_tpm2 {
        if json {
            let doc = serde_json::json!({
                "has_tpm2": true,
                "backend": status.backend,
                "mode": "tpm2",
                "active_bank": status.active_bank.map(|b| b.as_str()),
                "fallback_from_sha384": status.fallback_from_sha384,
                "pre_unlock_pcrs": status.pre_unlock_pcrs,
                "stage2_ext_pcr": status.stage2_ext_pcr,
                "pcrlock_policies": status.pcrlock_policies,
                "event_count": status.event_count,
            });
            (
                Some(serde_json::to_string_pretty(&doc).unwrap_or_default()),
                None,
                0,
            )
        } else {
            (Some("yes".to_owned()), None, 0)
        }
    } else if json {
        let doc = serde_json::json!({
            "has_tpm2": false,
            "backend": status.backend,
            "mode": "software-vault",
            "kem": "ML-KEM-1024",
            "active_bank": status.active_bank.map(|b| b.as_str()),
            "pre_unlock_pcrs": status.pre_unlock_pcrs,
            "reason": TPM2_CREDS_DIAGNOSTIC,
        });
        (
            Some(serde_json::to_string_pretty(&doc).unwrap_or_default()),
            None,
            1,
        )
    } else {
        (
            Some(format!("no ({TPM2_CREDS_DIAGNOSTIC})")),
            None,
            1,
        )
    }
}

pub fn run_with_stdin_and_tpm(
    args: &[String],
    stdin_override: Option<&[u8]>,
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<Vec<u8>>, Option<String>, i32) {
    let Some(cmd) = args.first().map(String::as_str) else {
        return (None, Some(format!("systemd-creds: missing subcommand\n{USAGE}")), 2);
    };
    match cmd {
        "-h" | "--help" | "help" => (Some(USAGE.as_bytes().to_vec()), None, 0),
        "setup" => {
            let (out, err, code) = run_setup(&args[1..], tpm);
            (out.map(|s| format!("{s}\n").into_bytes()), err, code)
        }
        "encrypt" => run_encrypt(&args[1..], stdin_override, tpm),
        "decrypt" => run_decrypt(&args[1..], stdin_override, tpm),
        "cat" => run_cat(&args[1..], tpm),
        "list" => {
            let (out, err, code) = run_list(&args[1..]);
            (out.map(|s| format!("{s}\n").into_bytes()), err, code)
        }
        "has-tpm2" => {
            let (out, err, code) = run_has_tpm2(&args[1..], tpm);
            (out.map(|s| format!("{s}\n").into_bytes()), err, code)
        }
        other => (
            None,
            Some(format!(
                "systemd-creds: unknown subcommand '{other}' (expected setup|encrypt|decrypt|cat|list|has-tpm2)"
            )),
            2,
        ),
    }
}

pub fn run_with_stdin(
    args: &[String],
    stdin_override: Option<&[u8]>,
) -> (Option<Vec<u8>>, Option<String>, i32) {
    let mut tpm = OsTpmCtlBackend::new();
    run_with_stdin_and_tpm(args, stdin_override, &mut tpm)
}

pub fn run(args: &[String]) -> i32 {
    let (out, err, code) = run_with_stdin(args, None);
    if let Some(bytes) = out {
        let mut stdout = io::stdout();
        let _ = stdout.write_all(&bytes);
        let _ = stdout.flush();
    }
    if let Some(msg) = err {
        eprintln!("{msg}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("os-systemd-creds-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn setup_encrypt_decrypt_cat_list_and_negative_gates() {
        let root = temp_dir("lifecycle");
        let key_dir = root.join("credstore");
        let extra_dir = root.join("extra");
        let enc_dir = root.join("encrypted");
        let run_dir = root.join("runtime");
        fs::create_dir_all(&extra_dir).unwrap();
        fs::create_dir_all(&enc_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        // 1. setup creates 0600 host.mlkem1024.key + 0644 host.mlkem1024.pub.json and is idempotent.
        let (out1, err1, code1) = run_with_stdin(
            &s(&[
                "setup",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--now=1700000000",
                "--json",
            ]),
            None,
        );
        assert_eq!((err1, code1), (None, 0));
        let doc1: serde_json::Value = serde_json::from_slice(&out1.unwrap()).unwrap();
        assert_eq!(doc1["created"], true);
        let key_path = key_dir.join(HOST_KEY_FILENAME);
        let pub_path = key_dir.join(HOST_PUB_JSON_FILENAME);
        assert!(key_path.is_file());
        assert!(pub_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777, 0o644);
        }

        // Second setup without --force preserves exact same key_id_hex.
        let (out2, err2, code2) = run_with_stdin(
            &s(&["setup", "--key-dir", key_dir.to_str().unwrap(), "--json"]),
            None,
        );
        assert_eq!((err2, code2), (None, 0));
        let doc2: serde_json::Value = serde_json::from_slice(&out2.unwrap()).unwrap();
        assert_eq!(doc2["created"], false);
        assert_eq!(doc2["key_id_hex"], doc1["key_id_hex"]);

        // 2. encrypt binds unit, name, and expiry.
        let cred_file = enc_dir.join("demo.service.db-pass.cred");
        let (_, err, code) = run_with_stdin(
            &s(&[
                "encrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=demo.service",
                "--name=db-pass",
                "--not-after=1700001000",
                "--now=1700000100",
                "-",
                cred_file.to_str().unwrap(),
            ]),
            Some(b"super-secret-db-token"),
        );
        assert_eq!((err, code), (None, 0));

        // 3. decrypt succeeds with matching unit/name/timestamp.
        let (pt, err, code) = run_with_stdin(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=demo.service",
                "--name=db-pass",
                "--timestamp=1700000500",
                cred_file.to_str().unwrap(),
                "-",
            ]),
            None,
        );
        assert_eq!((err, code), (None, 0));
        assert_eq!(pt.unwrap(), b"super-secret-db-token");

        // 4. Negative gates: wrong unit, expired timestamp, tampered blob all fail closed!
        let (_, err_unit, code_unit) = run_with_stdin(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=other.service",
                "--timestamp=1700000500",
                cred_file.to_str().unwrap(),
            ]),
            None,
        );
        assert_eq!(code_unit, 1);
        assert!(err_unit.unwrap().contains("unit binding mismatch"));

        let (_, err_exp, code_exp) = run_with_stdin(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=demo.service",
                "--timestamp=1700002000",
                cred_file.to_str().unwrap(),
            ]),
            None,
        );
        assert_eq!(code_exp, 1);
        assert!(err_exp.unwrap().contains("expired"));

        let mut tampered = fs::read(&cred_file).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let (_, err_tamp, code_tamp) = run_with_stdin(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=demo.service",
                "--timestamp=1700000500",
                "-",
            ]),
            Some(&tampered),
        );
        assert_eq!(code_tamp, 1);
        assert!(err_tamp.unwrap().contains("AEAD"));

        // 5. cat resolves encrypted store AND list inspects without leaking plaintext.
        let (cat_pt, cat_err, cat_code) = run_with_stdin(
            &s(&[
                "cat",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--encrypted-dir",
                enc_dir.to_str().unwrap(),
                "--extra-dir",
                extra_dir.to_str().unwrap(),
                "--runtime-dir",
                run_dir.to_str().unwrap(),
                "--unit=demo.service",
                "--timestamp=1700000500",
                "db-pass",
            ]),
            None,
        );
        assert_eq!((cat_err, cat_code), (None, 0));
        assert_eq!(cat_pt.unwrap(), b"super-secret-db-token");

        let (list_out, list_err, list_code) = run_with_stdin(
            &s(&[
                "list",
                "--encrypted-dir",
                enc_dir.to_str().unwrap(),
                "--extra-dir",
                extra_dir.to_str().unwrap(),
                "--runtime-dir",
                run_dir.to_str().unwrap(),
                "--now=1700000500",
                "--json",
            ]),
            None,
        );
        assert_eq!((list_err, list_code), (None, 0));
        let list_str = String::from_utf8(list_out.unwrap()).unwrap();
        assert!(!list_str.contains("super-secret-db-token"));
        let list_doc: serde_json::Value = serde_json::from_str(&list_str).unwrap();
        assert_eq!(list_doc["credentials"].as_array().unwrap().len(), 1);
        assert_eq!(list_doc["credentials"][0]["unit_name"], "demo.service");

        // 6. has-tpm2 prints no + software vault diagnostic and exits 1.
        let (tpm_out, tpm_err, tpm_code) = run_with_stdin(&s(&["has-tpm2"]), None);
        assert_eq!((tpm_err, tpm_code), (None, 1));
        let tpm_str = String::from_utf8(tpm_out.unwrap()).unwrap();
        assert!(tpm_str.starts_with("no"));
        assert!(tpm_str.contains("ML-KEM-1024"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn has_tpm2_and_with_key_tpm2_roundtrip_and_software_vault_fail_closed() {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
        use abi::tpm_ctl::STAGE2_EXT_PCR;

        let root = temp_dir("tpm2-creds");
        let key_dir = root.join("credstore");
        let enc_dir = root.join("encrypted");
        fs::create_dir_all(&enc_dir).unwrap();

        // 1. SoftwareVault: `has-tpm2` prints `no` & exits 1; `--with-key=tpm2` fails closed!
        let mut sw = MockTpmCtlBackend::software_vault();
        let (out_sw, err_sw, code_sw) =
            run_with_stdin_and_tpm(&s(&["has-tpm2", "--json"]), None, &mut sw);
        assert_eq!((err_sw, code_sw), (None, 1));
        let sw_doc: serde_json::Value = serde_json::from_slice(&out_sw.unwrap()).unwrap();
        assert_eq!(sw_doc["has_tpm2"], false);
        assert_eq!(sw_doc["backend"], "software-vault");

        let (_, err_setup_sw, code_setup_sw) = run_with_stdin_and_tpm(
            &s(&[
                "setup",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--with-key=tpm2",
            ]),
            None,
            &mut sw,
        );
        assert_eq!(code_setup_sw, 1);
        assert!(err_setup_sw.unwrap().contains("software-vault"));

        let (_, err_enc_sw, code_enc_sw) = run_with_stdin_and_tpm(
            &s(&["encrypt", "--with-key=tpm2", "-", "-"]),
            Some(b"secret-val"),
            &mut sw,
        );
        assert_eq!(code_enc_sw, 1);
        assert!(err_enc_sw.unwrap().contains("software-vault"));

        // 2. Active hardware TPM2: `has-tpm2` prints `yes` & exits 0; setup + encrypt + decrypt work!
        let mut hw = MockTpmCtlBackend::hardware_sha384();
        let (out_hw, err_hw, code_hw) = run_with_stdin_and_tpm(&s(&["has-tpm2"]), None, &mut hw);
        assert_eq!((err_hw, code_hw), (None, 0));
        assert_eq!(String::from_utf8(out_hw.unwrap()).unwrap().trim(), "yes");

        let (out_hw_json, err_hw_json, code_hw_json) =
            run_with_stdin_and_tpm(&s(&["has-tpm2", "--json"]), None, &mut hw);
        assert_eq!((err_hw_json, code_hw_json), (None, 0));
        let hw_doc: serde_json::Value = serde_json::from_slice(&out_hw_json.unwrap()).unwrap();
        assert_eq!(hw_doc["has_tpm2"], true);
        assert_eq!(hw_doc["active_bank"], "sha384");

        let (setup_out, setup_err, setup_code) = run_with_stdin_and_tpm(
            &s(&[
                "setup",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--with-key=tpm2",
                "--json",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((setup_err, setup_code), (None, 0));
        let setup_doc: serde_json::Value = serde_json::from_slice(&setup_out.unwrap()).unwrap();
        assert_eq!(setup_doc["created"], true);
        assert_eq!(setup_doc["tpm2_sealed"], true);
        assert!(key_dir.join(TPM2_CREDKEY_FILENAME).is_file());
        assert!(key_dir.join(HOST_PUB_JSON_FILENAME).is_file());
        // MUST NOT leave unsealed plaintext ML-KEM private key on disk under `--with-key=tpm2`!
        assert!(
            !key_dir.join(HOST_KEY_FILENAME).exists(),
            "setup --with-key=tpm2 MUST NOT write unsealed plaintext host.mlkem1024.key!"
        );
        let sealed_disk_text = fs::read_to_string(key_dir.join(TPM2_CREDKEY_FILENAME)).unwrap();
        assert!(!sealed_disk_text.contains("ml_kem_1024_seed_b64"));

        // Second `setup --with-key=tpm2` without `--force` unseals existing key idempotently.
        let (setup2_out, setup2_err, setup2_code) = run_with_stdin_and_tpm(
            &s(&[
                "setup",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--with-key=tpm2",
                "--json",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((setup2_err, setup2_code), (None, 0));
        let setup2_doc: serde_json::Value = serde_json::from_slice(&setup2_out.unwrap()).unwrap();
        assert_eq!(setup2_doc["created"], false);
        assert_eq!(setup2_doc["key_id_hex"], setup_doc["key_id_hex"]);
        assert!(!key_dir.join(HOST_KEY_FILENAME).exists());

        // Encrypt OSCR v1 using host public key and decrypt via TPM2-unsealed host private key!
        let host_oscr_path = enc_dir.join("app.service.host-wrapped.cred");
        let (_, henc_err, henc_code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=app.service",
                "--name=host-wrapped",
                "--now=1700000100",
                "-",
                host_oscr_path.to_str().unwrap(),
            ]),
            Some(b"oscr-sealed-to-tpm2-host-key"),
            &mut hw,
        );
        assert_eq!((henc_err, henc_code), (None, 0));

        // Decrypting under `--with-key=tpm2` (and `--with-key=auto`) unseals `tpm2.credkey.json`!
        let (hpt, hdec_err, hdec_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--with-key=tpm2",
                "--unit=app.service",
                "--name=host-wrapped",
                "--timestamp=1700000500",
                host_oscr_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((hdec_err, hdec_code), (None, 0));
        assert_eq!(hpt.unwrap(), b"oscr-sealed-to-tpm2-host-key");

        // Without TPM2 (SoftwareVault), decrypting using TPM2-sealed host key fails closed!
        let (_, sw_hdec_err, sw_hdec_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--with-key=auto",
                "--unit=app.service",
                "--timestamp=1700000500",
                host_oscr_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut sw,
        );
        assert_eq!(sw_hdec_code, 1);
        assert!(sw_hdec_err.is_some());

        let cred_path = enc_dir.join("app.service.api-token.cred");
        let (_, enc_err, enc_code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--with-key=tpm2",
                "--unit=app.service",
                "--name=api-token",
                "--not-after=1700001000",
                "--now=1700000100",
                "-",
                cred_path.to_str().unwrap(),
            ]),
            Some(b"tpm2-sealed-api-token"),
            &mut hw,
        );
        assert_eq!((enc_err, enc_code), (None, 0));

        // Extending PCR 14 does NOT prevent decrypting pre-unlock-PCR-sealed credentials.
        hw.extend_pcr(STAGE2_EXT_PCR, b"stage2-ext");
        let (pt, dec_err, dec_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=app.service",
                "--name=api-token",
                "--timestamp=1700000500",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((dec_err, dec_code), (None, 0));
        assert_eq!(pt.unwrap(), b"tpm2-sealed-api-token");

        // Wrong unit fails closed; PCR 11 mismatch fails closed!
        let (_, bad_unit_err, bad_unit_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=other.service",
                "--timestamp=1700000500",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(bad_unit_code, 1);
        assert!(bad_unit_err.unwrap().contains("unit binding mismatch"));

        hw.extend_pcr(11, b"tampered-uki");
        let (_, bad_pcr_err, bad_pcr_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=app.service",
                "--timestamp=1700000500",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(bad_pcr_code, 1);
        assert!(bad_pcr_err.unwrap().contains("PCR policy"));

        // PCR 11 tamper MUST ALSO prevent unsealing the TPM2-protected host ML-KEM key!
        let (_, bad_hk_err, bad_hk_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--with-key=tpm2",
                "--unit=app.service",
                "--timestamp=1700000500",
                host_oscr_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(bad_hk_code, 1);
        assert!(bad_hk_err.unwrap().contains("PCR policy"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tpm2_ostc1_cred_fails_closed_on_missing_or_mismatched_unit_and_zero_or_expired_timestamp() {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;

        let root = temp_dir("tpm2-creds-h1");
        let cred_path = root.join("db.service.secret.cred");
        let unbound_path = root.join("unbound.cred");
        let mut hw = MockTpmCtlBackend::hardware_sha384();

        // Encrypt unit-bound + expiring OSTC1 credential.
        let (_, enc_err, enc_code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--with-key=tpm2",
                "--unit=db.service",
                "--name=db-pass",
                "--not-after=1700001000",
                "--now=1700000100",
                "-",
                cred_path.to_str().unwrap(),
            ]),
            Some(b"super-secret-db-pass"),
            &mut hw,
        );
        assert_eq!((enc_err, enc_code), (None, 0));

        // (a1) Omitting `--unit` MUST fail closed (never bypass unit binding!).
        let (out_no_unit, err_no_unit, code_no_unit) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--timestamp=1700000500",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_no_unit, 1);
        assert!(out_no_unit.is_none());
        assert!(
            err_no_unit
                .as_deref()
                .is_some_and(|e| e.contains("unit binding mismatch")),
            "expected unit binding failure when --unit omitted, got: {err_no_unit:?}"
        );

        // (a2) Mismatched `--unit` MUST fail closed.
        let (out_bad_unit, err_bad_unit, code_bad_unit) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=web.service",
                "--timestamp=1700000500",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_bad_unit, 1);
        assert!(out_bad_unit.is_none());
        assert!(
            err_bad_unit
                .as_deref()
                .is_some_and(|e| e.contains("unit binding mismatch")),
            "expected unit binding failure on mismatch, got: {err_bad_unit:?}"
        );

        // (b1) `--timestamp=0` MUST fail closed on an expiring OSTC1 credential!
        let (out_zero_ts, err_zero_ts, code_zero_ts) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=db.service",
                "--timestamp=0",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_zero_ts, 1);
        assert!(out_zero_ts.is_none());
        assert!(
            err_zero_ts
                .as_deref()
                .is_some_and(|e| e.contains("now=0") && e.contains("1700001000")),
            "expected fail-closed zero-timestamp rejection, got: {err_zero_ts:?}"
        );

        // (b2) Timestamp strictly past `not_after_unix_s` MUST fail closed!
        let (out_expired, err_expired, code_expired) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=db.service",
                "--timestamp=1700001001",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_expired, 1);
        assert!(out_expired.is_none());
        assert!(
            err_expired
                .as_deref()
                .is_some_and(|e| e.contains("expired at 1700001000")),
            "expected expiry failure past not_after, got: {err_expired:?}"
        );

        // Valid matching `--unit` and `0 < now <= not_after` succeeds!
        let (out_ok, err_ok, code_ok) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=db.service",
                "--timestamp=1700001000",
                cred_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((err_ok, code_ok), (None, 0));
        assert_eq!(out_ok.unwrap(), b"super-secret-db-pass");

        // Unbound non-expiring OSTC1 credential still succeeds without `--unit` and with `--timestamp=0`.
        let (_, uenc_err, uenc_code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--with-key=tpm2",
                "--now=1700000100",
                "-",
                unbound_path.to_str().unwrap(),
            ]),
            Some(b"unbound-secret"),
            &mut hw,
        );
        assert_eq!((uenc_err, uenc_code), (None, 0));
        let (uout, uerr, ucode) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--timestamp=0",
                unbound_path.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((uerr, ucode), (None, 0));
        assert_eq!(uout.unwrap(), b"unbound-secret");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn require_unit_binding_rejects_unbound_oscr_v1_and_tpm2_ostc1_credentials() {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;

        let root = temp_dir("require-unit-binding-h7");
        let key_dir = root.join("credstore");
        let unbound_oscr = root.join("unbound-host.cred");
        let bound_oscr = root.join("bound-host.cred");
        let unbound_tpm2 = root.join("unbound-tpm2.cred");
        let bound_tpm2 = root.join("bound-tpm2.cred");
        let mut hw = MockTpmCtlBackend::hardware_sha384();

        // 1. Setup host keypair + seal unbound & unit-bound OSCR v1 credentials.
        let (_, setup_err, setup_code) = run_with_stdin_and_tpm(
            &s(&["setup", "--key-dir", key_dir.to_str().unwrap()]),
            None,
            &mut hw,
        );
        assert_eq!((setup_err, setup_code), (None, 0));

        let (_, err, code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--now=1700000100",
                "-",
                unbound_oscr.to_str().unwrap(),
            ]),
            Some(b"unbound-oscr-host-secret"),
            &mut hw,
        );
        assert_eq!((err, code), (None, 0));

        let (_, err, code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=foo.service",
                "--now=1700000100",
                "-",
                bound_oscr.to_str().unwrap(),
            ]),
            Some(b"bound-oscr-foo-secret"),
            &mut hw,
        );
        assert_eq!((err, code), (None, 0));

        // 2. Seal unbound & unit-bound TPM2 OSTC1 credentials.
        let (_, err, code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--with-key=tpm2",
                "--now=1700000100",
                "-",
                unbound_tpm2.to_str().unwrap(),
            ]),
            Some(b"unbound-tpm2-host-secret"),
            &mut hw,
        );
        assert_eq!((err, code), (None, 0));

        let (_, err, code) = run_with_stdin_and_tpm(
            &s(&[
                "encrypt",
                "--with-key=tpm2",
                "--unit=foo.service",
                "--now=1700000100",
                "-",
                bound_tpm2.to_str().unwrap(),
            ]),
            Some(b"bound-tpm2-foo-secret"),
            &mut hw,
        );
        assert_eq!((err, code), (None, 0));

        // 3. Unbound OSCR v1 MUST fail closed with `--require-unit-binding` (both decrypt & cat).
        let (out, err, code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=foo.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                unbound_oscr.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code, 1);
        assert!(out.is_none());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("unit binding mismatch")),
            "unbound OSCR v1 must fail closed under --require-unit-binding, got: {err:?}"
        );

        let (out_cat, err_cat, code_cat) = run_with_stdin_and_tpm(
            &s(&[
                "cat",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=foo.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                unbound_oscr.to_str().unwrap(),
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_cat, 1);
        assert!(out_cat.is_none());
        assert!(
            err_cat
                .as_deref()
                .is_some_and(|e| e.contains("unit binding mismatch")),
            "cat on unbound OSCR v1 must fail closed under --require-unit-binding, got: {err_cat:?}"
        );

        // Standalone `--require-unit-binding` without `--unit` also fails closed on unbound blobs.
        let (out_no_u, err_no_u, code_no_u) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--require-unit-binding",
                "--timestamp=1700000500",
                unbound_oscr.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_no_u, 1);
        assert!(out_no_u.is_none());
        assert!(
            err_no_u
                .as_deref()
                .is_some_and(|e| e.contains("unit binding mismatch"))
        );

        // Inline value on boolean flag is rejected cleanly (exit 2).
        let (_, bad_flag_err, bad_flag_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--require-unit-binding=true",
                unbound_oscr.to_str().unwrap(),
            ]),
            None,
            &mut hw,
        );
        assert_eq!(bad_flag_code, 2);
        assert!(
            bad_flag_err
                .as_deref()
                .is_some_and(|e| e.contains("takes no value"))
        );

        // 4. Unbound TPM2 OSTC1 MUST fail closed with `--require-unit-binding`!
        let (out_t, err_t, code_t) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=foo.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                unbound_tpm2.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(code_t, 1);
        assert!(out_t.is_none());
        assert!(
            err_t
                .as_deref()
                .is_some_and(|e| e.contains("unit binding mismatch")),
            "unbound TPM2 OSTC1 must fail closed under --require-unit-binding, got: {err_t:?}"
        );

        // 5. Tampering an unbound OSTC1 envelope to claim `unit_name = "foo.service"` MUST fail closed!
        let raw_unbound_tpm2 = fs::read(&unbound_tpm2).unwrap();
        let mut tampered_env: serde_json::Value =
            serde_json::from_slice(&raw_unbound_tpm2[TPM2_CRED_MAGIC.len()..]).unwrap();
        tampered_env["unit_name"] = serde_json::Value::String("foo.service".to_owned());
        let mut tampered_blob = Vec::from(TPM2_CRED_MAGIC.as_slice());
        tampered_blob.extend_from_slice(&serde_json::to_vec(&tampered_env).unwrap());
        let (out_tamp, err_tamp, code_tamp) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=foo.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                "-",
                "-",
            ]),
            Some(&tampered_blob),
            &mut hw,
        );
        assert_eq!(code_tamp, 1);
        assert!(out_tamp.is_none());
        assert!(
            err_tamp
                .as_deref()
                .is_some_and(|e| e.contains("tampered envelope") || e.contains("unit binding")),
            "tampered OSTC1 envelope claiming fake unit must fail closed, got: {err_tamp:?}"
        );

        // 6. Unit-bound OSCR v1 and TPM2 OSTC1 succeed with matching `--unit` + `--require-unit-binding`,
        //    and fail closed on mismatched `--unit`.
        let (ok_oscr, err_ok_oscr, code_ok_oscr) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=foo.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                bound_oscr.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((err_ok_oscr, code_ok_oscr), (None, 0));
        assert_eq!(ok_oscr.unwrap(), b"bound-oscr-foo-secret");

        let (ok_tpm2, err_ok_tpm2, code_ok_tpm2) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=foo.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                bound_tpm2.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!((err_ok_tpm2, code_ok_tpm2), (None, 0));
        assert_eq!(ok_tpm2.unwrap(), b"bound-tpm2-foo-secret");

        let (_, bad_u_oscr, bad_u_oscr_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--key-dir",
                key_dir.to_str().unwrap(),
                "--unit=bar.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                bound_oscr.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(bad_u_oscr_code, 1);
        assert!(bad_u_oscr.unwrap().contains("unit binding mismatch"));

        let (_, bad_u_tpm2, bad_u_tpm2_code) = run_with_stdin_and_tpm(
            &s(&[
                "decrypt",
                "--with-key=tpm2",
                "--unit=bar.service",
                "--require-unit-binding",
                "--timestamp=1700000500",
                bound_tpm2.to_str().unwrap(),
                "-",
            ]),
            None,
            &mut hw,
        );
        assert_eq!(bad_u_tpm2_code, 1);
        assert!(bad_u_tpm2.unwrap().contains("unit binding mismatch"));

        let _ = fs::remove_dir_all(&root);
    }
}
