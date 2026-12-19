//! `/usr/bin/cryptsetup` — standard Linux LUKS2 + kernel `dm-crypt` manager.
//!
//! Formats, inspects, opens, closes, and queries standard Linux LUKS2 containers
//! (`aes-xts-plain64`, Argon2id / PBKDF2) using pure-Rust `os-luks2` in userspace and
//! registers live sector-encrypted block devices in the kernel via `/dev/mapper/control`
//! (`dm_ioctl::{DM_DEV_CREATE, DM_DEV_REMOVE, DM_DEV_STATUS, DM_LIST_DEVICES}`).
//!
//! Volume keys are held exclusively in kernel `DmCryptRegistry` memory; ZERO plaintext mirror
//! files and ZERO secret files in `/run` are ever written.

use abi::Errno;
use abi::boot::{
    CRYPTTAB_PATH, CRYPTTAB_STATUS_PATH, CryptMappingStatus, DEV_MAPPER_CONTROL, DEV_MAPPER_DIR,
    LUKS2_MAX_KEYFILE_BYTES, parse_crypttab_strict, valid_mapper_name,
};
use abi::contract::cowfs_ioctl;
use abi::contract::dm_ioctl::{self, DmCreateRequest, DmRemoveRequest, DmStatusRequest};
use abi::tpm_ctl::{LUKS2_TPM2_TOKEN_TYPE, Luks2Tpm2Token, TpmUnsealReq};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use os_luks2::cipher::CIPHER_AES_XTS_PLAIN64;
use os_luks2::kdf::{
    DEFAULT_ARGON2_CPUS, DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_TIME, DEFAULT_PBKDF2_ITERATIONS,
    KdfLimits, KdfParams,
};
use os_luks2::{
    FormatOptions, Luks2Error, Luks2Info, UnlockedVolume, format_to_writer, inspect_from_reader,
    is_luks2, open_from_reader, read_tokens,
};
use pqc_auth::creds::{
    LUKS2_PQC_TOKEN_TYPE, inspect_luks2_pqc_token, unseal_luks2_pqc_token,
};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "wasi")]
use std::os::wasi::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Maximum keyfile size accepted by `cryptsetup` (`--key-file`, stdin `-`, and `unlock-all`),
/// shared with Stage 1 `/etc/crypttab` via `abi::boot::LUKS2_MAX_KEYFILE_BYTES` (`USER3-P2-04`).
pub const MAX_KEYFILE_BYTES: usize = LUKS2_MAX_KEYFILE_BYTES;
/// Maximum interactive passphrase size (matching Linux `cryptsetup` default 512 bytes).
pub const MAX_PASSPHRASE_BYTES: usize = 512;

const USAGE: &str = "\
Usage:
  cryptsetup luksFormat DEVICE [--key-file FILE] [OPTIONS]
  cryptsetup open|luksOpen DEVICE NAME [--key-file FILE] [--readonly]
  cryptsetup close|luksClose NAME
  cryptsetup luksDump DEVICE [--json]
  cryptsetup status NAME [--json]
  cryptsetup isLuks DEVICE
  cryptsetup unlock-all [--crypttab FILE] [--prefix DIR]

Options:
  -d, --key-file FILE              Read passphrase/key material from FILE (or '-' for stdin; max 8 MiB)
      --label LABEL                LUKS2 volume label (max 47 UTF-8 bytes)
      --subsystem NAME             LUKS2 subsystem label (max 47 UTF-8 bytes)
      --uuid UUID                  Explicit lowercase RFC 4122 UUID
      --cipher CIPHER              Cipher specification (default: aes-xts-plain64)
  -s, --key-size BITS              XTS key size in bits: 512 (default & required; AES-256-XTS only)
      --hash HASH                  AF-splitter & PBKDF2/digest hash: sha512 (default & required)
      --sector-size BYTES          Data sector size: 512 (default) or 4096
      --pbkdf ALGO                 Keyslot KDF: argon2id (default), argon2i, or pbkdf2
      --pbkdf-memory KIB           Argon2 memory cost in KiB (default: 32768)
      --pbkdf-force-iterations N   KDF time cost (Argon2) or iterations (PBKDF2)
      --pbkdf-parallel N           Argon2 parallelism lanes (default: 1)
      --luks2-keyslots-size SIZE   Keyslots area size (e.g. 256K, 1M, 16M)
      --size SIZE                  Create/resize backing image file to SIZE (e.g. 2M, 4M, 16M)
  -r, --readonly                   Open mapping read-only
  -q, --batch-mode                 Do not prompt for confirmation
  -J, --json                       Emit structured JSON output (status, luksDump)
      --type TYPE                  LUKS format type (luks2)
      --crypttab FILE              Alternate crypttab path for unlock-all (default: /etc/crypttab)
      --prefix DIR                 Resolve non-/dev backing & keyfile paths relative to DIR (Stage 1 /sysroot)
      --host-key FILE              Host ML-KEM-1024 private key JSON for unsealing os-pqc-mlkem1024 LUKS2 tokens
";

pub(crate) trait CryptBackend {
    fn uid(&self) -> io::Result<u32>;
    fn prompt_passphrase(&mut self, prompt: &str) -> Result<Zeroizing<String>, String> {
        os_utilities::prompt_password_bounded(prompt, MAX_PASSPHRASE_BYTES)
    }
    fn dm_create(
        &mut self,
        backing_file: &fs::File,
        backing_path: &str,
        name: &str,
        unlocked: &UnlockedVolume,
        data_size: u64,
        read_only: bool,
    ) -> io::Result<CryptMappingStatus>;
    fn dm_remove(&mut self, name: &str) -> io::Result<()>;
    fn dm_status(&self, name: &str) -> io::Result<Option<CryptMappingStatus>>;
    fn publish_active_mappings(&mut self) -> io::Result<()>;
    fn tpm_unseal(&mut self, req: &TpmUnsealReq) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut tpm = os_utilities::tpm_ctl_client::OsTpmCtlBackend::new();
        os_utilities::tpm_ctl_client::unseal_secret_bytes(&mut tpm, req)
    }
}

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
    io::Error::new(kind, os_posix::OsCallError(abi::Error::because(errno, msg)))
}

fn abi_err_io(err: abi::Error) -> io::Error {
    let detail = err
        .detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| err.errno.text());
    errno_io(err.errno, detail)
}

fn call_one(call: abi::Call) -> io::Result<serde_json::Value> {
    let mut reply = os_posix::batch(&[call])?;
    reply
        .results
        .remove(0)
        .into_result()
        .map_err(abi_err_io)
}

fn open_fd(path: &str, flags: u32, mode: u16) -> io::Result<u32> {
    let val = call_one(abi::Call::Open {
        path: path.to_string(),
        flags,
        mode,
        size: None,
        sha256: None,
        version: None,
    })?;
    val["fd"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| errno_io(Errno::EIO, "open returned invalid descriptor"))
}

fn close_fd(fd: u32) {
    let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
}

struct AbiFdGuard(u32);

impl Drop for AbiFdGuard {
    fn drop(&mut self) {
        close_fd(self.0);
    }
}

struct OsCryptBackend;

impl CryptBackend for OsCryptBackend {
    fn uid(&self) -> io::Result<u32> {
        let val = call_one(abi::Call::Getcreds)?;
        let creds: abi::Creds =
            serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))?;
        Ok(creds.uid)
    }

    fn dm_create(
        &mut self,
        backing_file: &fs::File,
        backing_path: &str,
        name: &str,
        unlocked: &UnlockedVolume,
        data_size: u64,
        read_only: bool,
    ) -> io::Result<CryptMappingStatus> {
        let key_bits = u16::try_from(unlocked.info.key_bits)
            .map_err(|_| errno_io(Errno::EINVAL, "invalid key_bits"))?;

        #[cfg(any(unix, target_os = "wasi"))]
        let backing_fd = u32::try_from(backing_file.as_raw_fd())
            .map_err(|_| errno_io(Errno::EBADF, "invalid backing file descriptor"))?;
        #[cfg(not(any(unix, target_os = "wasi")))]
        let backing_fd: u32 = {
            let _ = backing_file;
            return Err(errno_io(
                Errno::ENOSYS,
                "raw backing file descriptors are unsupported on this target",
            ));
        };

        let ctl_fd = AbiFdGuard(open_fd(DEV_MAPPER_CONTROL, abi::O_RDWR, 0)?);

        let mut req = DmCreateRequest {
            name: name.to_string(),
            backing_fd,
            backing_path: backing_path.to_string(),
            cipher: unlocked.info.cipher.clone(),
            key_bits,
            kdf: unlocked.info.kdf.clone(),
            volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            sector_size: unlocked.info.sector_size,
            data_offset: unlocked.info.data_offset,
            data_size,
            iv_tweak: unlocked.info.iv_tweak,
            read_only,
            uuid: unlocked.info.uuid.clone(),
            label: unlocked.info.label.clone(),
        };
        let arg_res = serde_json::to_value(&req);
        req.volume_key_b64.zeroize();
        let arg = arg_res.map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;

        let mut call = abi::Call::Ioctl {
            fd: ctl_fd.0.into(),
            request: dm_ioctl::DM_DEV_CREATE,
            arg,
        };
        let res = os_posix::batch(std::slice::from_ref(&call)).and_then(|mut reply| {
            reply
                .results
                .remove(0)
                .into_result()
                .map_err(abi_err_io)
        });
        if let abi::Call::Ioctl { ref mut arg, .. } = call
            && let Some(obj) = arg.as_object_mut()
            && let Some(serde_json::Value::String(s)) = obj.get_mut("volume_key_b64")
        {
            s.zeroize();
        }
        drop(ctl_fd);

        let val = res?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }

    fn dm_remove(&mut self, name: &str) -> io::Result<()> {
        let ctl_fd = AbiFdGuard(open_fd(DEV_MAPPER_CONTROL, abi::O_RDWR, 0)?);
        let req = DmRemoveRequest {
            name: name.to_string(),
        };
        let arg = serde_json::to_value(&req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let res = call_one(abi::Call::Ioctl {
            fd: ctl_fd.0.into(),
            request: dm_ioctl::DM_DEV_REMOVE,
            arg,
        });
        drop(ctl_fd);
        res.map(|_| ())
    }

    fn publish_active_mappings(&mut self) -> io::Result<()> {
        // Query the registry after activation so even rd.luks mappings absent from
        // crypttab are included, and stale entries in an old projection are discarded.
        let fd = AbiFdGuard(open_fd(DEV_MAPPER_CONTROL, abi::O_RDONLY, 0)?);
        let list: dm_ioctl::DmListResponse = serde_json::from_value(call_one(abi::Call::Ioctl {
            fd: fd.0.into(),
            request: dm_ioctl::DM_LIST_DEVICES,
            arg: serde_json::Value::Null,
        })?)?;
        let active: std::collections::BTreeMap<_, _> = list
            .devices
            .into_iter()
            .map(|st| (st.name.clone(), st))
            .collect();
        let path = Path::new(CRYPTTAB_STATUS_PATH);
        fs::create_dir_all(path.parent().unwrap())?;
        let tmp = path.with_extension("json.new");
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let result = (|| {
            serde_json::to_writer_pretty(&mut file, &active)?;
            drop(file);
            os_posix::chmod(&tmp, 0o444)?;
            fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    fn dm_status(&self, name: &str) -> io::Result<Option<CryptMappingStatus>> {
        let ctl_fd = AbiFdGuard(open_fd(DEV_MAPPER_CONTROL, abi::O_RDONLY, 0)?);
        let req = DmStatusRequest {
            name: name.to_string(),
        };
        let arg = serde_json::to_value(&req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let res = call_one(abi::Call::Ioctl {
            fd: ctl_fd.0.into(),
            request: dm_ioctl::DM_DEV_STATUS,
            arg,
        });
        drop(ctl_fd);
        match res {
            Ok(val) => {
                let st =
                    serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))?;
                Ok(Some(st))
            }
            Err(e) if os_posix::errno_of(&e) == Some(Errno::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Atomically create a new backing image file (`O_CREAT | O_EXCL`) with mode `0600` at creation
/// time so the file is never world-readable even briefly.
fn create_new_private_image(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(target_os = "wasi")]
    {
        // Restrict creation umask to `0177` around `O_CREAT | O_EXCL` so WASI `path_open`
        // atomically creates the image with mode `0600` (`0666 & !0177`) and returns a real
        // WASI `fs::File` descriptor in BOTH browser WASI and `os-native` WASI.
        let prev = os_posix::umask(0o177);
        let res = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path);
        os_posix::umask(prev);
        res
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
    }
}

fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("size must not be empty".to_string());
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let (num_part, suffix) = s.split_at(split);
    if num_part.is_empty() {
        return Err(format!("invalid size '{raw}'"));
    }
    let base: u64 = num_part
        .parse()
        .map_err(|_| format!("invalid size '{raw}'"))?;
    let mult: u64 = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "kb" => 1_000,
        "m" | "mib" => 1024 * 1024,
        "mb" => 1_000_000,
        "g" | "gib" => 1024 * 1024 * 1024,
        "gb" => 1_000_000_000,
        _ => return Err(format!("unknown size suffix '{suffix}' in '{raw}'")),
    };
    base.checked_mul(mult)
        .ok_or_else(|| format!("size '{raw}' overflows u64"))
}

fn read_stream_capped<R: Read>(
    reader: R,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cryptsetup: cannot read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "cryptsetup: {label} exceeds maximum keyfile size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

fn read_keyfile_capped(path: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let file = fs::File::open(path)
        .map_err(|e| format!("cryptsetup: cannot read key file {path}: {e}"))?;
    if let Ok(meta) = file.metadata()
        && meta.is_file()
        && meta.len() > max_bytes as u64
    {
        return Err(format!(
            "cryptsetup: key file {path} exceeds maximum keyfile size ({max_bytes} bytes)"
        ));
    }
    read_stream_capped(file, max_bytes, &format!("key file {path}"))
}

fn read_secret(
    backend: &mut dyn CryptBackend,
    device: &str,
    confirm: bool,
    key_file: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(kf) = key_file {
        if kf == "-" {
            return read_stream_capped(io::stdin(), MAX_KEYFILE_BYTES, "passphrase from stdin");
        }
        return read_keyfile_capped(kf, MAX_KEYFILE_BYTES);
    }
    let pw = backend
        .prompt_passphrase(&format!("Enter passphrase for {device}: "))
        .map_err(|e| format!("cryptsetup: {e}"))?;
    if pw.is_empty() {
        return Err("cryptsetup: passphrase must not be empty".into());
    }
    if confirm {
        let verify = backend
            .prompt_passphrase("Verify passphrase: ")
            .map_err(|e| format!("cryptsetup: {e}"))?;
        if *pw != *verify {
            return Err("cryptsetup: passphrases do not match".into());
        }
    }
    Ok(Zeroizing::new(pw.as_bytes().to_vec()))
}

fn require_root(backend: &dyn CryptBackend, action: &str) -> Result<(), String> {
    let uid = backend
        .uid()
        .map_err(|e| format!("cryptsetup: {action}: cannot query credentials: {e}"))?;
    if uid != 0 {
        return Err(format!(
            "cryptsetup: {action}: Permission denied (run with sudo)"
        ));
    }
    Ok(())
}

fn compute_data_size(unlocked: &UnlockedVolume, backing_size: u64) -> Result<u64, String> {
    let offset = unlocked.info.data_offset;
    let sector = u64::from(unlocked.info.sector_size);
    if sector == 0 {
        return Err("cryptsetup: invalid LUKS2 sector_size 0".into());
    }
    let avail = backing_size.checked_sub(offset).ok_or_else(|| {
        format!(
            "cryptsetup: backing device ({backing_size} B) is smaller than LUKS2 data offset ({offset} B)"
        )
    })?;
    let size = match unlocked.info.data_size {
        Some(fixed) => {
            if fixed > avail {
                return Err(format!(
                    "cryptsetup: LUKS2 segment ({fixed} B) exceeds backing device ({avail} B available)"
                ));
            }
            fixed
        }
        None => avail - (avail % sector),
    };
    if size == 0 {
        return Err(
            "cryptsetup: backing device has zero usable sectors after LUKS2 metadata".into(),
        );
    }
    Ok(size)
}

enum PqcTokenOutcome {
    NoToken,
    Unsealed(Zeroizing<Vec<u8>>),
    KeyMissing(String),
    Failed(String),
}

fn try_unseal_pqc_token(device: &str, host_key: Option<&Path>) -> PqcTokenOutcome {
    let mut file = match fs::File::open(device) {
        Ok(f) => f,
        Err(_) => return PqcTokenOutcome::NoToken,
    };
    let tokens = match read_tokens(&mut file) {
        Ok(t) => t,
        Err(_) => return PqcTokenOutcome::NoToken,
    };
    let pqc_tokens: Vec<(&String, &serde_json::Value)> = tokens
        .iter()
        .filter(|(_, val)| {
            val.get("type").and_then(serde_json::Value::as_str) == Some(LUKS2_PQC_TOKEN_TYPE)
        })
        .collect();
    if pqc_tokens.is_empty() {
        return PqcTokenOutcome::NoToken;
    }
    let now_unix_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut last_err = String::new();
    let mut all_key_missing = true;
    for (tok_id, tok_val) in pqc_tokens {
        let info = match inspect_luks2_pqc_token(tok_val) {
            Ok(i) => i,
            Err(e) => {
                all_key_missing = false;
                last_err = format!("invalid {LUKS2_PQC_TOKEN_TYPE} token '{tok_id}': {e}");
                continue;
            }
        };
        let keypair = match os_utilities::systemd_creds::load_host_keypair_for_id(
            host_key,
            None,
            Some(&info.key_id_hex),
        ) {
            Ok(kp) => kp,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        all_key_missing = false;
        match unseal_luks2_pqc_token(&keypair, tok_val, now_unix_s) {
            Ok(pass) => return PqcTokenOutcome::Unsealed(pass),
            Err(e) => {
                last_err = format!("failed to unseal {LUKS2_PQC_TOKEN_TYPE} token '{tok_id}': {e}");
            }
        }
    }
    if all_key_missing {
        PqcTokenOutcome::KeyMissing(last_err)
    } else {
        PqcTokenOutcome::Failed(last_err)
    }
}

enum Tpm2TokenOutcome {
    NoToken,
    Unsealed(Zeroizing<Vec<u8>>),
    Unavailable(String),
    Failed(String),
}

fn try_unseal_tpm2_token(device: &str, backend: &mut dyn CryptBackend) -> Tpm2TokenOutcome {
    let mut file = match fs::File::open(device) {
        Ok(f) => f,
        Err(_) => return Tpm2TokenOutcome::NoToken,
    };
    let tokens = match read_tokens(&mut file) {
        Ok(t) => t,
        Err(_) => return Tpm2TokenOutcome::NoToken,
    };
    let tpm2_tokens: Vec<(&String, &serde_json::Value)> = tokens
        .iter()
        .filter(|(_, val)| {
            val.get("type").and_then(serde_json::Value::as_str) == Some(LUKS2_TPM2_TOKEN_TYPE)
        })
        .collect();
    if tpm2_tokens.is_empty() {
        return Tpm2TokenOutcome::NoToken;
    }
    let mut last_err = String::new();
    let mut all_unavailable = true;
    for (tok_id, tok_val) in tpm2_tokens {
        let tok: Luks2Tpm2Token = match serde_json::from_value((*tok_val).clone()) {
            Ok(t) => t,
            Err(e) => {
                all_unavailable = false;
                last_err = format!("invalid {LUKS2_TPM2_TOKEN_TYPE} token '{tok_id}': {e}");
                continue;
            }
        };
        if let Err(errno) = tok.validate(true) {
            all_unavailable = false;
            last_err = format!(
                "invalid {LUKS2_TPM2_TOKEN_TYPE} token '{tok_id}' (pre-unlock PCR policy violation): {}",
                errno.text()
            );
            continue;
        }
        let unseal_req = tok.to_unseal_req(None);
        match backend.tpm_unseal(&unseal_req) {
            Ok(pass) => return Tpm2TokenOutcome::Unsealed(pass),
            Err(err) => {
                let is_unavail = matches!(
                    os_posix::errno_of(&err),
                    Some(Errno::ENODEV | Errno::ENOENT | Errno::EOPNOTSUPP | Errno::ENOSYS)
                ) || matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::Unsupported
                );
                if !is_unavail {
                    all_unavailable = false;
                }
                last_err = format!(
                    "failed to unseal {LUKS2_TPM2_TOKEN_TYPE} token '{tok_id}': {err}"
                );
            }
        }
    }
    if all_unavailable {
        Tpm2TokenOutcome::Unavailable(last_err)
    } else {
        Tpm2TokenOutcome::Failed(last_err)
    }
}

/// Resolve `UUID=`, `PARTUUID=`, `LABEL=`, or `PARTLABEL=` device specs via `/dev/disk/by-*`
/// symlinks so `cryptsetup open UUID=... cryptroot` works seamlessly on GPT partition slices.
fn resolve_device_spec(raw: &str) -> Result<String, String> {
    let link_dir_and_key = if let Some(v) = raw.strip_prefix("UUID=") {
        Some(("/dev/disk/by-uuid", v))
    } else if let Some(v) = raw.strip_prefix("PARTUUID=") {
        Some(("/dev/disk/by-partuuid", v))
    } else if let Some(v) = raw.strip_prefix("LABEL=") {
        Some(("/dev/disk/by-label", v))
    } else if let Some(v) = raw.strip_prefix("PARTLABEL=") {
        Some(("/dev/disk/by-partlabel", v))
    } else {
        None
    };
    let Some((dir, key)) = link_dir_and_key else {
        return Ok(raw.to_string());
    };
    if key.is_empty() || key.contains(['/', '\0']) || key == "." || key == ".." {
        return Err(format!("cryptsetup: invalid device selector '{raw}'"));
    }
    let link = Path::new(dir).join(key);
    let resolved = fs::canonicalize(&link)
        .map_err(|e| format!("cryptsetup: cannot resolve {raw} ({}): {e}", link.display()))?;
    Ok(resolved.to_string_lossy().into_owned())
}

fn query_block_device_size(path: &str) -> Option<u64> {
    let fd = open_fd(path, abi::O_RDONLY | abi::O_NOFOLLOW, 0).ok()?;
    let guard = AbiFdGuard(fd);
    let val = call_one(abi::Call::Ioctl {
        fd: guard.0.into(),
        request: cowfs_ioctl::BLK_GET_GEOMETRY,
        arg: serde_json::Value::Null,
    })
    .ok()?;
    val["size_bytes"].as_u64()
}

fn refresh_block_probe(path: &str) {
    if !path.starts_with("/dev/") {
        return;
    }
    if let Ok(fd) = open_fd(path, abi::O_RDONLY | abi::O_NOFOLLOW, 0) {
        let _ = os_posix::batch(&[
            abi::Call::Ioctl {
                fd: fd.into(),
                request: cowfs_ioctl::BLK_PROBE,
                arg: serde_json::Value::Null,
            },
            abi::Call::Close { fd: fd.into() },
        ]);
    }
}

fn open_single_device(
    backend: &mut dyn CryptBackend,
    device: &str,
    name: &str,
    secret: &[u8],
    readonly: bool,
) -> Result<CryptMappingStatus, (String, i32)> {
    if !valid_mapper_name(name) {
        return Err((format!("cryptsetup: invalid mapper name '{name}'"), 1));
    }
    // Open backing device ONCE with the final requested access mode (O_RDONLY vs O_RDWR) and
    // verify the LUKS2 header + activate dm-crypt on that exact pinned descriptor (zero TOCTOU).
    let mut file = OpenOptions::new()
        .read(true)
        .write(!readonly)
        .open(device)
        .map_err(|e| (format!("cryptsetup: cannot open {device}: {e}"), 1))?;
    let mut backing_size = file
        .metadata()
        .map_err(|e| (format!("cryptsetup: stat {device}: {e}"), 1))?
        .len();
    if backing_size == 0 && device.starts_with("/dev/") {
        if let Some(sz) = query_block_device_size(device) {
            backing_size = sz;
        }
    }
    let unlocked = open_from_reader(&mut file, secret, &KdfLimits::default())
        .map_err(|e| (format!("cryptsetup: {e}"), 1))?;
    let data_size = compute_data_size(&unlocked, backing_size).map_err(|e| (e, 1))?;

    backend
        .dm_create(&file, device, name, &unlocked, data_size, readonly)
        .map_err(|e| {
            let msg = match os_posix::errno_of(&e) {
                Some(Errno::EEXIST) => format!("cryptsetup: device '{name}' already exists"),
                Some(Errno::EPERM | Errno::EACCES) => {
                    format!("cryptsetup: open {name}: Permission denied (run with sudo)")
                }
                _ => format!("cryptsetup: activate '{name}' failed: {e}"),
            };
            (msg, 1)
        })
}

fn format_luks_dump_text(info: &Luks2Info) -> String {
    let label = if info.label.is_empty() {
        "(no label)"
    } else {
        info.label.as_str()
    };
    let subsystem = if info.subsystem.is_empty() {
        "(no subsystem)"
    } else {
        info.subsystem.as_str()
    };
    let flags_str = match info.metadata.config.flags.as_deref() {
        Some(flags) if !flags.is_empty() => flags.join(" "),
        _ => "(no flags)".to_string(),
    };
    let (seg_id, seg_type) = info
        .metadata
        .segments
        .iter()
        .next()
        .map(|(id, seg)| (id.as_str(), seg.segment_type.as_str()))
        .unwrap_or(("0", "crypt"));
    let seg_len = match info.data_size {
        Some(n) => format!("{n} [bytes]"),
        None => "(whole device)".to_string(),
    };

    let mut out = String::new();
    out.push_str("LUKS header information\n");
    out.push_str("Version:       \t2\n");
    out.push_str(&format!("Epoch:         \t{}\n", info.seqid));
    out.push_str(&format!("Metadata area: \t{} [bytes]\n", info.hdr_size));
    out.push_str(&format!("Keyslots area: \t{} [bytes]\n", info.keyslots_size));
    out.push_str(&format!("UUID:          \t{}\n", info.uuid));
    out.push_str(&format!("Label:         \t{label}\n"));
    out.push_str(&format!("Subsystem:     \t{subsystem}\n"));
    out.push_str(&format!("Flags:         \t{flags_str}\n"));
    out.push('\n');
    out.push_str("Data segments:\n");
    out.push_str(&format!("  {seg_id}: {seg_type}\n"));
    out.push_str(&format!("\toffset: {} [bytes]\n", info.data_offset));
    out.push_str(&format!("\tlength: {seg_len}\n"));
    out.push_str(&format!("\tcipher: {}\n", info.cipher));
    out.push_str(&format!("\tsector: {} [bytes]\n", info.sector_size));
    out.push('\n');
    out.push_str("Keyslots:\n");
    for ks in &info.keyslots {
        out.push_str(&format!("  {}: luks2\n", ks.id));
        out.push_str(&format!("\tKey:        {} bits\n", ks.key_bits));
        out.push_str(&format!("\tCipher:     {}\n", ks.cipher));
        match &ks.kdf {
            KdfParams::Argon2id {
                time,
                memory_kib,
                cpus,
            } => {
                out.push_str("\tPBKDF:      argon2id\n");
                out.push_str(&format!("\tTime cost:  {time}\n"));
                out.push_str(&format!("\tMemory:     {memory_kib}\n"));
                out.push_str(&format!("\tThreads:    {cpus}\n"));
            }
            KdfParams::Argon2i {
                time,
                memory_kib,
                cpus,
            } => {
                out.push_str("\tPBKDF:      argon2i\n");
                out.push_str(&format!("\tTime cost:  {time}\n"));
                out.push_str(&format!("\tMemory:     {memory_kib}\n"));
                out.push_str(&format!("\tThreads:    {cpus}\n"));
            }
            KdfParams::Pbkdf2 { hash, iterations } => {
                out.push_str("\tPBKDF:      pbkdf2\n");
                out.push_str(&format!("\tHash:       {hash}\n"));
                out.push_str(&format!("\tIterations: {iterations}\n"));
            }
        }
        out.push_str(&format!("\tAF stripes: {}\n", ks.af_stripes));
        out.push_str(&format!("\tAF hash:    {}\n", ks.af_hash));
        out.push_str(&format!("\tArea offset:{} [bytes]\n", ks.area_offset));
        out.push_str(&format!("\tArea length:{} [bytes]\n", ks.area_size));
    }
    out
}

fn format_status_text(st: &CryptMappingStatus) -> String {
    let mut out = format!("{} is active.\n", st.device_path);
    out.push_str(&format!("  type:    {}\n", st.type_name));
    out.push_str(&format!("  cipher:  {}\n", st.cipher));
    out.push_str(&format!("  keysize: {} bits\n", st.key_bits));
    out.push_str(&format!("  kdf:     {}\n", st.kdf));
    out.push_str(&format!("  device:  {}\n", st.backing_path));
    out.push_str(&format!("  sector size:  {}\n", st.sector_size));
    out.push_str(&format!("  offset:  {} sectors\n", st.data_offset / 512));
    out.push_str(&format!("  size:    {} sectors\n", st.data_size / 512));
    out.push_str(&format!("  uuid:    {}\n", st.uuid));
    if !st.label.is_empty() {
        out.push_str(&format!("  label:   {}\n", st.label));
    }
    out.push_str(&format!(
        "  mode:    {}\n",
        if st.read_only { "readonly" } else { "read/write" }
    ));
    out
}

#[derive(Default)]
struct ParsedArgs {
    key_file: Option<String>,
    label: Option<String>,
    subsystem: Option<String>,
    uuid: Option<String>,
    cipher: Option<String>,
    key_size: Option<u32>,
    hash: Option<String>,
    sector_size: Option<u32>,
    pbkdf: Option<String>,
    pbkdf_memory: Option<u32>,
    pbkdf_force_iterations: Option<u32>,
    pbkdf_parallel: Option<u32>,
    keyslots_size: Option<u64>,
    size: Option<u64>,
    readonly: bool,
    batch_mode: bool,
    json_mode: bool,
    luks_type: Option<String>,
    crypttab_path: Option<String>,
    prefix: Option<String>,
    host_key: Option<PathBuf>,
    pos: Vec<String>,
}

fn take_val(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    let next = args
        .get(*idx + 1)
        .ok_or_else(|| format!("cryptsetup: option '{flag}' requires a value"))?;
    *idx += 1;
    Ok(next.clone())
}

fn parse_cli(args: &[String]) -> Result<ParsedArgs, String> {
    let mut out = ParsedArgs::default();
    let mut i = 0;
    let mut after_ddash = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_ddash {
            out.pos.push(args[i].clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        let (flag, inline) = if let Some((k, v)) = arg.split_once('=')
            && k.starts_with("--")
        {
            (k, Some(v))
        } else {
            (arg, None)
        };
        match flag {
            "--key-file" | "-d" => {
                out.key_file = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--label" => {
                out.label = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--subsystem" => {
                out.subsystem = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--uuid" => {
                out.uuid = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--cipher" | "-c" => {
                out.cipher = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--key-size" | "-s" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let bits: u32 = v
                    .parse()
                    .map_err(|_| format!("cryptsetup: invalid --key-size '{v}'"))?;
                out.key_size = Some(bits);
            }
            "--hash" => {
                out.hash = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--sector-size" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let sz: u32 = v
                    .parse()
                    .map_err(|_| format!("cryptsetup: invalid --sector-size '{v}'"))?;
                out.sector_size = Some(sz);
            }
            "--pbkdf" => {
                out.pbkdf = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--pbkdf-memory" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let kib: u32 = v
                    .parse()
                    .map_err(|_| format!("cryptsetup: invalid --pbkdf-memory '{v}'"))?;
                out.pbkdf_memory = Some(kib);
            }
            "--pbkdf-force-iterations" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let iters: u32 = v
                    .parse()
                    .map_err(|_| format!("cryptsetup: invalid --pbkdf-force-iterations '{v}'"))?;
                out.pbkdf_force_iterations = Some(iters);
            }
            "--pbkdf-parallel" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let cpus: u32 = v
                    .parse()
                    .map_err(|_| format!("cryptsetup: invalid --pbkdf-parallel '{v}'"))?;
                out.pbkdf_parallel = Some(cpus);
            }
            "--luks2-keyslots-size" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let sz = parse_byte_size(&v)
                    .map_err(|e| format!("cryptsetup: --luks2-keyslots-size: {e}"))?;
                out.keyslots_size = Some(sz);
            }
            "--size" => {
                let v = take_val(args, &mut i, inline, flag)?;
                let sz = parse_byte_size(&v).map_err(|e| format!("cryptsetup: --size: {e}"))?;
                out.size = Some(sz);
            }
            "--type" => {
                out.luks_type = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--crypttab" => {
                out.crypttab_path = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--prefix" => {
                out.prefix = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--host-key" | "--pqc-key" => {
                out.host_key = Some(PathBuf::from(take_val(args, &mut i, inline, flag)?));
            }
            "--readonly" | "-r" => {
                out.readonly = true;
            }
            "--batch-mode" | "-q" => {
                out.batch_mode = true;
            }
            "--json" | "-J" => {
                out.json_mode = true;
            }
            _ if flag.starts_with('-') && flag != "-" => {
                return Err(format!(
                    "cryptsetup: unrecognized option '{flag}'; cryptsetup -h shows usage"
                ));
            }
            _ => {
                out.pos.push(args[i].clone());
            }
        }
        i += 1;
    }
    Ok(out)
}

fn build_kdf_params(parsed: &ParsedArgs) -> Result<KdfParams, String> {
    let hash = parsed
        .hash
        .as_deref()
        .unwrap_or("sha512")
        .to_ascii_lowercase();
    if hash != "sha512" {
        return Err(format!(
            "cryptsetup: unsupported --hash '{hash}' (only 'sha512' is supported)"
        ));
    }
    if let Some(bits) = parsed.key_size
        && bits != 512
    {
        return Err(format!(
            "cryptsetup: unsupported --key-size {bits} (only 512-bit AES-256-XTS is supported)"
        ));
    }
    let algo = parsed
        .pbkdf
        .as_deref()
        .unwrap_or("argon2id")
        .to_ascii_lowercase();
    match algo.as_str() {
        "argon2id" => Ok(KdfParams::Argon2id {
            time: parsed.pbkdf_force_iterations.unwrap_or(DEFAULT_ARGON2_TIME),
            memory_kib: parsed.pbkdf_memory.unwrap_or(DEFAULT_ARGON2_MEMORY_KIB),
            cpus: parsed.pbkdf_parallel.unwrap_or(DEFAULT_ARGON2_CPUS),
        }),
        "argon2i" => Ok(KdfParams::Argon2i {
            time: parsed.pbkdf_force_iterations.unwrap_or(DEFAULT_ARGON2_TIME),
            memory_kib: parsed.pbkdf_memory.unwrap_or(DEFAULT_ARGON2_MEMORY_KIB),
            cpus: parsed.pbkdf_parallel.unwrap_or(DEFAULT_ARGON2_CPUS),
        }),
        "pbkdf2" => Ok(KdfParams::Pbkdf2 {
            hash,
            iterations: parsed
                .pbkdf_force_iterations
                .unwrap_or(DEFAULT_PBKDF2_ITERATIONS),
        }),
        other => Err(format!(
            "cryptsetup: unsupported --pbkdf '{other}' (expected argon2id, argon2i, or pbkdf2)"
        )),
    }
}

pub(crate) fn run_with_backend(
    args: &[String],
    backend: &mut dyn CryptBackend,
) -> (String, Vec<String>, i32) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        return (USAGE.to_string(), Vec::new(), 0);
    }

    let parsed = match parse_cli(args) {
        Ok(p) => p,
        Err(e) => return (String::new(), vec![e], 2),
    };

    if let Some(ref ty) = parsed.luks_type {
        let lower = ty.to_ascii_lowercase();
        if lower != "luks2" && lower != "luks" {
            return (
                String::new(),
                vec![format!(
                    "cryptsetup: unsupported --type '{ty}' (only 'luks2' is supported)"
                )],
                2,
            );
        }
    }

    let Some(cmd) = parsed.pos.first().map(String::as_str) else {
        return (USAGE.to_string(), Vec::new(), 0);
    };

    match cmd {
        "luksFormat" | "format" => {
            if let Err(e) = require_root(backend, "luksFormat") {
                return (String::new(), vec![e], 1);
            }
            let Some(device_raw) = parsed.pos.get(1) else {
                return (
                    String::new(),
                    vec!["cryptsetup: luksFormat requires DEVICE".into()],
                    2,
                );
            };
            let device_resolved = match resolve_device_spec(device_raw) {
                Ok(p) => p,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let device = device_resolved.as_str();
            let secret = match read_secret(
                backend,
                device,
                !parsed.batch_mode,
                parsed.key_file.as_deref(),
            ) {
                Ok(s) => s,
                Err(e) => return (String::new(), vec![e], 2),
            };
            let kdf = match build_kdf_params(&parsed) {
                Ok(k) => k,
                Err(e) => return (String::new(), vec![e], 2),
            };

            // Validate `--size > 0` and ALL `FormatOptions` BEFORE creating, opening, or resizing
            // any file so rejected invocations NEVER truncate or destroy existing data!
            if parsed.size == Some(0) {
                return (
                    String::new(),
                    vec![format!(
                        "cryptsetup: --size for {device} must be greater than 0"
                    )],
                    1,
                );
            }
            let mut opts = FormatOptions {
                label: parsed.label.clone().unwrap_or_default(),
                subsystem: parsed.subsystem.clone().unwrap_or_default(),
                uuid: parsed.uuid.clone(),
                cipher: parsed
                    .cipher
                    .clone()
                    .unwrap_or_else(|| CIPHER_AES_XTS_PLAIN64.to_string()),
                key_bits: parsed.key_size.unwrap_or(512),
                sector_size: parsed.sector_size.unwrap_or(512),
                kdf,
                keyslots_size: parsed.keyslots_size,
                device_size: parsed.size,
                ..Default::default()
            };
            if let Err(e) = opts.validate() {
                return (String::new(), vec![format!("cryptsetup: {e}")], 1);
            }

            let dev_path = Path::new(device);
            if parsed.size.is_some()
                && (device.starts_with("/dev/")
                    || fs::metadata(dev_path).is_ok_and(|m| !m.is_file()))
            {
                return (
                    String::new(),
                    vec![format!(
                        "cryptsetup: --size cannot be used on block/device node {device} (EINVAL)"
                    )],
                    1,
                );
            }
            let (mut file, created_new) = match parsed.size {
                Some(_) => {
                    let create_res = match create_new_private_image(dev_path) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            if let Some(parent) = dev_path.parent()
                                && !parent.as_os_str().is_empty()
                                && let Err(mk_err) = fs::create_dir_all(parent)
                            {
                                return (
                                    String::new(),
                                    vec![format!(
                                        "cryptsetup: mkdir {}: {mk_err}",
                                        parent.display()
                                    )],
                                    1,
                                );
                            }
                            create_new_private_image(dev_path)
                        }
                        other => other,
                    };
                    match create_res {
                        Ok(f) => (f, true),
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                            if !parsed.batch_mode {
                                return (
                                    String::new(),
                                    vec![format!(
                                        "cryptsetup: refusing to overwrite existing file {device} without --batch-mode (-q)"
                                    )],
                                    1,
                                );
                            }
                            match OpenOptions::new().read(true).write(true).open(dev_path) {
                                Ok(f) => (f, false),
                                Err(open_err) => {
                                    return (
                                        String::new(),
                                        vec![format!("cryptsetup: open {device}: {open_err}")],
                                        1,
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            return (
                                String::new(),
                                vec![format!("cryptsetup: create {device}: {e}")],
                                1,
                            );
                        }
                    }
                }
                None => {
                    let opened = match OpenOptions::new().read(true).write(true).open(dev_path) {
                        Ok(f) => f,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return (
                                String::new(),
                                vec![format!(
                                    "cryptsetup: {device} does not exist (pass --size SIZE or pre-allocate a backing image)"
                                )],
                                1,
                            );
                        }
                        Err(e) => {
                            return (
                                String::new(),
                                vec![format!("cryptsetup: open {device}: {e}")],
                                1,
                            );
                        }
                    };
                    if !parsed.batch_mode {
                        return (
                            String::new(),
                            vec![format!(
                                "cryptsetup: refusing to overwrite existing file {device} without --batch-mode (-q)"
                            )],
                            1,
                        );
                    }
                    (opened, false)
                }
            };

            let target_size = match parsed.size {
                Some(sz) => sz,
                None => {
                    let mut len = match file.metadata() {
                        Ok(meta) => meta.len(),
                        Err(e) => {
                            return (
                                String::new(),
                                vec![format!("cryptsetup: stat {device}: {e}")],
                                1,
                            );
                        }
                    };
                    if len == 0 && device.starts_with("/dev/") {
                        if let Some(sz) = query_block_device_size(device) {
                            len = sz;
                        }
                    }
                    len
                }
            };

            if target_size == 0 {
                drop(file);
                if created_new {
                    let _ = fs::remove_file(dev_path);
                }
                return (
                    String::new(),
                    vec![format!(
                        "cryptsetup: {device} is 0 bytes (pass --size SIZE or allocate with truncate/dd first)"
                    )],
                    1,
                );
            }

            opts.device_size = Some(target_size);
            if let Err(e) = opts.validate() {
                drop(file);
                if created_new {
                    let _ = fs::remove_file(dev_path);
                }
                return (String::new(), vec![format!("cryptsetup: {e}")], 1);
            }

            if let Some(sz) = parsed.size
                && let Err(e) = file.set_len(sz)
            {
                drop(file);
                if created_new {
                    let _ = fs::remove_file(dev_path);
                }
                return (
                    String::new(),
                    vec![format!("cryptsetup: resize {device} to {sz} bytes: {e}")],
                    1,
                );
            }

            let unlocked = match format_to_writer(&mut file, &secret, &opts) {
                Ok(u) => u,
                Err(e) => {
                    drop(file);
                    if created_new {
                        let _ = fs::remove_file(dev_path);
                    }
                    return (String::new(), vec![format!("cryptsetup: {e}")], 1);
                }
            };
            if let Err(e) = file.sync_all() {
                drop(file);
                if created_new {
                    let _ = fs::remove_file(dev_path);
                }
                return (
                    String::new(),
                    vec![format!("cryptsetup: sync {device}: {e}")],
                    1,
                );
            }
            drop(file);
            refresh_block_probe(device);
            (
                format!(
                    "Formatted LUKS2 container {device} (UUID={}, cipher={}, key-size={}, sector-size={})\n",
                    unlocked.info.uuid,
                    unlocked.info.cipher,
                    unlocked.info.key_bits,
                    unlocked.info.sector_size
                ),
                Vec::new(),
                0,
            )
        }

        "open" | "luksOpen" => {
            if let Err(e) = require_root(backend, "open") {
                return (String::new(), vec![e], 1);
            }
            let (Some(device_raw), Some(name)) = (parsed.pos.get(1), parsed.pos.get(2)) else {
                return (
                    String::new(),
                    vec!["cryptsetup: open requires DEVICE and NAME".into()],
                    2,
                );
            };
            let device_resolved = match resolve_device_spec(device_raw) {
                Ok(p) => p,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let device = device_resolved.as_str();
            let secret = if parsed.key_file.is_none() {
                let mut unsealed: Option<Zeroizing<Vec<u8>>> = None;
                let mut token_err: Option<String> = None;

                if parsed.host_key.is_none() {
                    match try_unseal_tpm2_token(device, backend) {
                        Tpm2TokenOutcome::Unsealed(sec) => unsealed = Some(sec),
                        Tpm2TokenOutcome::Failed(e) => {
                            return (String::new(), vec![format!("cryptsetup: {e}")], 1);
                        }
                        Tpm2TokenOutcome::Unavailable(e) => {
                            token_err = Some(e);
                        }
                        Tpm2TokenOutcome::NoToken => {}
                    }
                }
                if unsealed.is_none() {
                    match try_unseal_pqc_token(device, parsed.host_key.as_deref()) {
                        PqcTokenOutcome::Unsealed(sec) => unsealed = Some(sec),
                        PqcTokenOutcome::Failed(e) => {
                            return (String::new(), vec![format!("cryptsetup: {e}")], 1);
                        }
                        PqcTokenOutcome::KeyMissing(e)
                            if parsed.host_key.is_some() || parsed.batch_mode =>
                        {
                            return (String::new(), vec![format!("cryptsetup: {e}")], 1);
                        }
                        PqcTokenOutcome::KeyMissing(e) => {
                            token_err.get_or_insert(e);
                        }
                        PqcTokenOutcome::NoToken => {}
                    }
                }
                if let Some(sec) = unsealed {
                    sec
                } else if parsed.batch_mode {
                    if let Some(err) = token_err {
                        return (String::new(), vec![format!("cryptsetup: {err}")], 1);
                    }
                    match read_secret(backend, device, false, None) {
                        Ok(s) => s,
                        Err(e) => return (String::new(), vec![e], 2),
                    }
                } else {
                    match read_secret(backend, device, false, None) {
                        Ok(s) => s,
                        Err(e) => return (String::new(), vec![e], 2),
                    }
                }
            } else {
                match read_secret(backend, device, false, parsed.key_file.as_deref()) {
                    Ok(s) => s,
                    Err(e) => return (String::new(), vec![e], 2),
                }
            };
            match open_single_device(backend, device, name, &secret, parsed.readonly) {
                Ok(st) => (
                    format!(
                        "Unlocked {} -> {} (UUID={})\n",
                        st.backing_path, st.device_path, st.uuid
                    ),
                    Vec::new(),
                    0,
                ),
                Err((e, code)) => (String::new(), vec![e], code),
            }
        }

        "close" | "luksClose" => {
            if let Err(e) = require_root(backend, "close") {
                return (String::new(), vec![e], 1);
            }
            let Some(name) = parsed.pos.get(1) else {
                return (
                    String::new(),
                    vec!["cryptsetup: close requires NAME".into()],
                    2,
                );
            };
            if !valid_mapper_name(name) {
                return (
                    String::new(),
                    vec![format!("cryptsetup: invalid mapper name '{name}'")],
                    1,
                );
            }
            match backend.dm_remove(name) {
                Ok(()) => (format!("Closed {DEV_MAPPER_DIR}/{name}\n"), Vec::new(), 0),
                Err(e) if os_posix::errno_of(&e) == Some(Errno::ENOENT) => (
                    String::new(),
                    vec![format!("cryptsetup: device '{name}' is not active")],
                    4,
                ),
                Err(e) if os_posix::errno_of(&e) == Some(Errno::EBUSY) => (
                    String::new(),
                    vec![format!("cryptsetup: device '{name}' is still in use")],
                    5,
                ),
                Err(e) => (
                    String::new(),
                    vec![format!("cryptsetup: close '{name}': {e}")],
                    1,
                ),
            }
        }

        "luksDump" => {
            let Some(device_raw) = parsed.pos.get(1) else {
                return (
                    String::new(),
                    vec!["cryptsetup: luksDump requires DEVICE".into()],
                    2,
                );
            };
            let device_resolved = match resolve_device_spec(device_raw) {
                Ok(p) => p,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let device = device_resolved.as_str();
            let mut file = match fs::File::open(device) {
                Ok(f) => f,
                Err(e) => {
                    return (
                        String::new(),
                        vec![format!("cryptsetup: cannot open {device}: {e}")],
                        1,
                    );
                }
            };
            let info = match inspect_from_reader(&mut file) {
                Ok(i) => i,
                Err(e) => return (String::new(), vec![format!("cryptsetup: {e}")], 1),
            };
            if parsed.json_mode {
                let doc = json!({
                    "version": 2,
                    "uuid": info.uuid,
                    "label": info.label,
                    "subsystem": info.subsystem,
                    "seqid": info.seqid,
                    "hdr_size": info.hdr_size,
                    "json_size": info.json_size,
                    "keyslots_size": info.keyslots_size,
                    "data_offset": info.data_offset,
                    "data_size": info.data_size,
                    "sector_size": info.sector_size,
                    "iv_tweak": info.iv_tweak,
                    "cipher": info.cipher,
                    "key_bits": info.key_bits,
                    "kdf": info.kdf,
                    "primary_valid": info.primary_valid,
                    "secondary_valid": info.secondary_valid,
                    "recovered_from_secondary": info.recovered_from_secondary,
                    "keyslots": info.keyslots,
                    "metadata": info.metadata,
                });
                return (
                    format!("{}\n", serde_json::to_string_pretty(&doc).unwrap()),
                    Vec::new(),
                    0,
                );
            }
            (format_luks_dump_text(&info), Vec::new(), 0)
        }

        "status" => {
            let Some(name) = parsed.pos.get(1) else {
                return (
                    String::new(),
                    vec!["cryptsetup: status requires NAME".into()],
                    2,
                );
            };
            if !valid_mapper_name(name) {
                return (
                    String::new(),
                    vec![format!("cryptsetup: invalid mapper name '{name}'")],
                    1,
                );
            }
            match backend.dm_status(name) {
                Ok(Some(st)) => {
                    if parsed.json_mode {
                        return (
                            format!(
                                "{}\n",
                                serde_json::to_string_pretty(&json!({
                                    "active": true,
                                    "mapping": st,
                                }))
                                .unwrap()
                            ),
                            Vec::new(),
                            0,
                        );
                    }
                    (format_status_text(&st), Vec::new(), 0)
                }
                Ok(None) => {
                    if parsed.json_mode {
                        return (
                            format!(
                                "{}\n",
                                serde_json::to_string_pretty(&json!({
                                    "active": false,
                                    "name": name,
                                }))
                                .unwrap()
                            ),
                            Vec::new(),
                            4,
                        );
                    }
                    (format!("{DEV_MAPPER_DIR}/{name} is inactive.\n"), Vec::new(), 4)
                }
                Err(e) => (
                    String::new(),
                    vec![format!("cryptsetup: status '{name}': {e}")],
                    1,
                ),
            }
        }

        "isLuks" => {
            let Some(device_raw) = parsed.pos.get(1) else {
                return (
                    String::new(),
                    vec!["cryptsetup: isLuks requires DEVICE".into()],
                    2,
                );
            };
            let device_resolved = match resolve_device_spec(device_raw) {
                Ok(p) => p,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let device = device_resolved.as_str();
            match fs::File::open(device) {
                Ok(mut f) => match is_luks2(&mut f) {
                    Ok(true) => (String::new(), Vec::new(), 0),
                    Ok(false) => (String::new(), Vec::new(), 1),
                    Err(Luks2Error::Unsupported(msg)) => (
                        String::new(),
                        vec![format!("cryptsetup: {device}: unsupported LUKS2 feature: {msg}")],
                        1,
                    ),
                    Err(e) => (
                        String::new(),
                        vec![format!("cryptsetup: {device}: {e}")],
                        1,
                    ),
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => (String::new(), Vec::new(), 1),
                Err(e) => (
                    String::new(),
                    vec![format!("cryptsetup: cannot open {device}: {e}")],
                    1,
                ),
            }
        }

        "unlock-all" => {
            if let Err(e) = require_root(backend, "unlock-all") {
                return (String::new(), vec![e], 1);
            }
            let crypttab_path = parsed
                .crypttab_path
                .as_deref()
                .unwrap_or(CRYPTTAB_PATH);
            let text = match fs::read_to_string(crypttab_path) {
                Ok(t) => t,
                Err(e) => {
                    return (
                        String::new(),
                        vec![format!("cryptsetup: cannot read {crypttab_path}: {e}")],
                        1,
                    );
                }
            };
            let entries = match parse_crypttab_strict(&text) {
                Ok(e) => e,
                Err(e) => {
                    return (
                        String::new(),
                        vec![format!("cryptsetup: {crypttab_path}: {e}")],
                        1,
                    );
                }
            };
            let prefix = parsed
                .prefix
                .as_deref()
                .map(|p| p.trim_end_matches('/'))
                .filter(|p| !p.is_empty() && *p != "/");
            let join_pref = |path: &str| -> String {
                match prefix {
                    Some(p) => format!("{p}{path}"),
                    None => path.to_string(),
                }
            };
            let mut out = String::new();
            let mut errs = Vec::new();
            let mut unlocked_names: Vec<String> = Vec::new();
            let mut failed_mandatory = false;
            for entry in entries {
                let opts = entry.parsed_options();
                if opts.noauto {
                    continue;
                }
                let readonly = opts.readonly || parsed.readonly;
                // Only filesystem paths are relative to the sysroot. Device selectors
                // and /dev nodes refer to the live Stage 1 device namespace.
                let spec = if entry.device.starts_with('/') && !entry.device.starts_with("/dev/") {
                    join_pref(&entry.device)
                } else {
                    entry.device.clone()
                };
                let check = backend
                    .dm_status(&entry.name)
                    .map_err(|e| e.to_string())
                    .and_then(|active| {
                        if let Some(st) = active {
                            let matches = if let Some(uuid) = spec.strip_prefix("UUID=") {
                                st.uuid.eq_ignore_ascii_case(uuid)
                            } else if let Some(label) = spec.strip_prefix("LABEL=") {
                                st.label == label
                            } else {
                                st.backing_path == resolve_device_spec(&spec)?
                            };
                            if !matches || (readonly && !st.read_only) {
                                return Err("active mapping conflicts with crypttab".into());
                            }
                            Ok(None)
                        } else {
                            resolve_device_spec(&spec).map(Some)
                        }
                    });
                let dev_path = match check {
                    Ok(Some(path)) => path,
                    Ok(None) => continue,
                    Err(_) if opts.nofail => continue,
                    Err(e) => {
                        errs.push(format!("cryptsetup: {}: {e}", entry.name));
                        failed_mandatory = true;
                        break;
                    }
                };
                let unlock_res = if let Some(ref kf) = entry.key_file
                    && kf != "pqc"
                    && kf != "tpm2"
                {
                    let key_path = join_pref(kf);
                    read_keyfile_capped(&key_path, MAX_KEYFILE_BYTES)
                        .map_err(|e| (e, 1))
                        .and_then(|sec| {
                            open_single_device(backend, &dev_path, &entry.name, &sec, readonly)
                        })
                } else if entry.key_file.as_deref() == Some("tpm2") {
                    match try_unseal_tpm2_token(&dev_path, backend) {
                        Tpm2TokenOutcome::Unsealed(sec) => {
                            open_single_device(backend, &dev_path, &entry.name, &sec, readonly)
                        }
                        Tpm2TokenOutcome::NoToken => Err((
                            format!("no {LUKS2_TPM2_TOKEN_TYPE} token found in {dev_path}"),
                            1,
                        )),
                        Tpm2TokenOutcome::Unavailable(e) | Tpm2TokenOutcome::Failed(e) => {
                            Err((e, 1))
                        }
                    }
                } else {
                    let mut token_unsealed: Option<Zeroizing<Vec<u8>>> = None;
                    let mut token_fatal: Option<String> = None;
                    let mut token_soft_err: Option<String> = None;

                    if entry.key_file.is_none() && parsed.host_key.is_none() {
                        match try_unseal_tpm2_token(&dev_path, backend) {
                            Tpm2TokenOutcome::Unsealed(sec) => token_unsealed = Some(sec),
                            Tpm2TokenOutcome::Failed(e) => token_fatal = Some(e),
                            Tpm2TokenOutcome::Unavailable(e) => token_soft_err = Some(e),
                            Tpm2TokenOutcome::NoToken => {}
                        }
                    }
                    if token_unsealed.is_none() && token_fatal.is_none() {
                        match try_unseal_pqc_token(&dev_path, parsed.host_key.as_deref()) {
                            PqcTokenOutcome::Unsealed(sec) => token_unsealed = Some(sec),
                            PqcTokenOutcome::Failed(e) => token_fatal = Some(e),
                            PqcTokenOutcome::KeyMissing(e)
                                if entry.key_file.as_deref() == Some("pqc")
                                    || parsed.host_key.is_some()
                                    || parsed.batch_mode =>
                            {
                                token_fatal = Some(e);
                            }
                            PqcTokenOutcome::KeyMissing(e) => {
                                token_soft_err.get_or_insert(e);
                            }
                            PqcTokenOutcome::NoToken
                                if entry.key_file.as_deref() == Some("pqc") =>
                            {
                                token_fatal = Some(format!(
                                    "no {LUKS2_PQC_TOKEN_TYPE} token found in {dev_path}"
                                ));
                            }
                            PqcTokenOutcome::NoToken => {}
                        }
                    }

                    if let Some(sec) = token_unsealed {
                        open_single_device(backend, &dev_path, &entry.name, &sec, readonly)
                    } else if let Some(e) = token_fatal {
                        Err((e, 1))
                    } else if parsed.batch_mode {
                        Err((
                            token_soft_err.unwrap_or_else(|| {
                                "interactive passphrase prompt disabled in batch mode".to_string()
                            }),
                            1,
                        ))
                    } else {
                        let max_tries = opts.tries.max(1);
                        let mut result: Result<CryptMappingStatus, (String, i32)> = Err((
                            "missing keyfile for interactive unlock".to_string(),
                            1,
                        ));
                        for attempt in 1..=max_tries {
                            let prompt = if max_tries > 1 {
                                format!(
                                    "Enter passphrase for {} ({dev_path}) [{attempt}/{max_tries}]: ",
                                    entry.name
                                )
                            } else {
                                format!("Enter passphrase for {} ({dev_path}): ", entry.name)
                            };
                            let pass: Zeroizing<String> = match backend.prompt_passphrase(&prompt) {
                                Ok(p) => p,
                                Err(e) => {
                                    // Non-TTY stdin or cancelled/EOF: fail cleanly without re-prompting.
                                    result = Err((e, 1));
                                    break;
                                }
                            };
                            if pass.is_empty() {
                                result = Err(("empty passphrase rejected".to_string(), 1));
                                continue;
                            }
                            let secret = Zeroizing::new(pass.as_bytes().to_vec());
                            drop(pass);
                            match open_single_device(
                                backend,
                                &dev_path,
                                &entry.name,
                                &secret,
                                readonly,
                            ) {
                                Ok(st) => {
                                    result = Ok(st);
                                    break;
                                }
                                Err(err) => {
                                    result = Err(err);
                                }
                            }
                        }
                        result
                    }
                };
                match unlock_res {
                    Ok(st) => {
                        out.push_str(&format!("Unlocked {}\n", st.device_path));
                        unlocked_names.push(entry.name.clone());
                    }
                    Err((e, _)) => {
                        if !opts.nofail {
                            errs.push(format!("cryptsetup: {}: {e}", entry.name));
                            failed_mandatory = true;
                            break;
                        }
                    }
                }
            }
            if !failed_mandatory && let Err(e) = backend.publish_active_mappings() {
                errs.push(format!("cryptsetup: publish active mappings: {e}"));
                failed_mandatory = true;
            }
            if failed_mandatory {
                // Roll back any mappings unlocked during this attempt in reverse order (`BOOT-R3-P1-03`).
                for name in unlocked_names.iter().rev() {
                    let _ = backend.dm_remove(name);
                }
                return (String::new(), errs, 1);
            }
            (out, errs, 0)
        }

        other => (
            String::new(),
            vec![format!(
                "cryptsetup: unknown action '{other}'; cryptsetup -h shows usage"
            )],
            2,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsCryptBackend;
    let (out, errs, code) = run_with_backend(args, &mut backend);
    if !out.is_empty() {
        print!("{out}");
    }
    for e in errs {
        eprintln!("{e}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    struct MockCryptBackend {
        uid: u32,
        next_minor: u32,
        busy: std::collections::BTreeSet<String>,
        active: BTreeMap<String, CryptMappingStatus>,
        published: BTreeMap<String, CryptMappingStatus>,
        prompts: std::collections::VecDeque<Result<Zeroizing<String>, String>>,
        seen_prompts: Vec<String>,
        tpm2_available: bool,
        tpm2_pcr_mismatch: bool,
        tpm2_secrets: BTreeMap<String, Vec<u8>>,
        tpm2_unseal_calls: usize,
    }

    impl MockCryptBackend {
        fn new(uid: u32) -> Self {
            Self {
                uid,
                next_minor: 0,
                busy: Default::default(),
                active: BTreeMap::new(),
                published: BTreeMap::new(),
                prompts: Default::default(),
                seen_prompts: Vec::new(),
                tpm2_available: false,
                tpm2_pcr_mismatch: false,
                tpm2_secrets: BTreeMap::new(),
                tpm2_unseal_calls: 0,
            }
        }

        fn push_prompt_ok(&mut self, passphrase: &str) {
            self.prompts
                .push_back(Ok(Zeroizing::new(passphrase.to_string())));
        }
    }

    impl CryptBackend for MockCryptBackend {
        fn publish_active_mappings(&mut self) -> io::Result<()> {
            self.published = self.active.clone();
            Ok(())
        }

        fn uid(&self) -> io::Result<u32> {
            Ok(self.uid)
        }

        fn prompt_passphrase(&mut self, prompt: &str) -> Result<Zeroizing<String>, String> {
            self.seen_prompts.push(prompt.to_string());
            self.prompts.pop_front().unwrap_or_else(|| {
                Err("interactive passphrase prompt requires a terminal (use --key-file)".into())
            })
        }

        fn dm_create(
            &mut self,
            backing_file: &fs::File,
            backing_path: &str,
            name: &str,
            unlocked: &UnlockedVolume,
            data_size: u64,
            read_only: bool,
        ) -> io::Result<CryptMappingStatus> {
            // Verify caller passed a live open backing descriptor (no drop/reopen TOCTOU).
            let _ = backing_file.metadata()?;
            if self.uid != 0 {
                return Err(errno_io(Errno::EPERM, "root required"));
            }
            if self.active.contains_key(name) {
                return Err(errno_io(Errno::EEXIST, "mapping already exists"));
            }
            let minor = self.next_minor;
            self.next_minor += 1;
            let status = CryptMappingStatus {
                name: name.to_string(),
                type_name: "LUKS2".to_string(),
                device_path: format!("{DEV_MAPPER_DIR}/{name}"),
                backing_path: backing_path.to_string(),
                cipher: unlocked.info.cipher.clone(),
                key_bits: unlocked.info.key_bits as u16,
                kdf: unlocked.info.kdf.clone(),
                sector_size: unlocked.info.sector_size,
                data_offset: unlocked.info.data_offset,
                data_size,
                read_only,
                uuid: unlocked.info.uuid.clone(),
                label: unlocked.info.label.clone(),
                dm_minor: minor,
            };
            self.active.insert(name.to_string(), status.clone());
            Ok(status)
        }

        fn dm_remove(&mut self, name: &str) -> io::Result<()> {
            if self.uid != 0 {
                return Err(errno_io(Errno::EPERM, "root required"));
            }
            if !self.active.contains_key(name) {
                return Err(errno_io(Errno::ENOENT, "not active"));
            }
            if self.busy.contains(name) {
                return Err(errno_io(Errno::EBUSY, "device is busy"));
            }
            self.active.remove(name);
            Ok(())
        }

        fn dm_status(&self, name: &str) -> io::Result<Option<CryptMappingStatus>> {
            Ok(self.active.get(name).cloned())
        }

        fn tpm_unseal(&mut self, req: &TpmUnsealReq) -> io::Result<Zeroizing<Vec<u8>>> {
            self.tpm2_unseal_calls += 1;
            if !self.tpm2_available {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device (software-vault)"));
            }
            if self.tpm2_pcr_mismatch {
                return Err(errno_io(Errno::EACCES, "TPM2 PCR policy mismatch"));
            }
            let secret = self
                .tpm2_secrets
                .get(&req.blob_b64)
                .ok_or_else(|| errno_io(Errno::EACCES, "unknown TPM2 sealed blob"))?;
            Ok(Zeroizing::new(secret.clone()))
        }
    }

    #[test]
    fn parse_byte_size_supports_human_and_raw_units() {
        assert_eq!(parse_byte_size("4096").unwrap(), 4096);
        assert_eq!(parse_byte_size("256K").unwrap(), 256 * 1024);
        assert_eq!(parse_byte_size("2M").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_byte_size("16MiB").unwrap(), 16 * 1024 * 1024);
        assert_eq!(parse_byte_size("1G").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("12X").is_err());
    }

    #[test]
    fn cryptsetup_luks2_format_dump_isluks_open_status_close_and_unlock_all() {
        let base = std::env::temp_dir().join(format!("os-cryptsetup-luks2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let container = base.join("vault.img");
        let keyfile = base.join("vault.key");
        fs::write(&keyfile, b"super-secret-keyfile-material").unwrap();

        let dev_str = container.to_string_lossy().into_owned();
        let key_str = keyfile.to_string_lossy().into_owned();
        let mut backend = MockCryptBackend::new(0);

        // Format a 2 MiB LUKS2 container with PBKDF2 (fast in debug tests) and label/subsystem.
        let (fmt_out, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size=2M",
                "--key-file",
                &key_str,
                "--label",
                "vault",
                "--subsystem",
                "os-test",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--batch-mode",
            ]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(fmt_out.contains("LUKS2"));
        assert_eq!(fs::metadata(&container).unwrap().len(), 2 * 1024 * 1024);

        // `isLuks` works as non-root.
        backend.uid = 1000;
        let (_, _, code) = run_with_backend(&s(&["isLuks", &dev_str]), &mut backend);
        assert_eq!(code, 0);

        // `luksDump` text and JSON work as non-root and contain zero key material.
        let (dump_txt, errs, code) = run_with_backend(&s(&["luksDump", &dev_str]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(dump_txt.contains("Version:"));
        assert!(dump_txt.contains("aes-xts-plain64"));
        assert!(dump_txt.contains("vault"));
        assert!(dump_txt.contains("os-test"));

        let (dump_json, errs, code) =
            run_with_backend(&s(&["luksDump", &dev_str, "--json"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        let parsed: serde_json::Value = serde_json::from_str(&dump_json).unwrap();
        assert_eq!(parsed["version"], 2);
        assert_eq!(parsed["cipher"], "aes-xts-plain64");
        assert_eq!(parsed["key_bits"], 512);
        assert_eq!(parsed["sector_size"], 512);
        assert_eq!(parsed["label"], "vault");
        assert_eq!(parsed["data_offset"], 1024 * 1024);

        // Wrong passphrase rejected on open (via interactive prompt).
        backend.uid = 0;
        backend.push_prompt_ok("wrong");
        let (_, _, code) = run_with_backend(&s(&["open", &dev_str, "vault"]), &mut backend);
        assert_eq!(code, 1);

        // Open with keyfile creates active dm-crypt mapping with 1 MiB data size.
        let (open_out, errs, code) = run_with_backend(
            &s(&["open", &dev_str, "vault", "--key-file", &key_str]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(open_out.contains("/dev/mapper/vault"));

        // Duplicate open fails with EEXIST message.
        let (_, errs, code) = run_with_backend(
            &s(&["open", &dev_str, "vault", "--key-file", &key_str]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(errs[0].contains("already exists"));

        // `status` works as non-root (text + JSON).
        backend.uid = 1000;
        let (st_txt, _, code) = run_with_backend(&s(&["status", "vault"]), &mut backend);
        assert_eq!(code, 0);
        assert!(st_txt.contains("LUKS2"));
        assert!(st_txt.contains("aes-xts-plain64"));
        assert!(st_txt.contains("512 bits"));

        let (st_json, _, code) = run_with_backend(&s(&["status", "vault", "--json"]), &mut backend);
        assert_eq!(code, 0);
        let st_doc: serde_json::Value = serde_json::from_str(&st_json).unwrap();
        assert_eq!(st_doc["active"], true);
        assert_eq!(st_doc["mapping"]["type_name"], "LUKS2");
        assert_eq!(st_doc["mapping"]["data_size"], 1024 * 1024);

        // Close returns exit 5 while busy, and exit 0 once released.
        backend.uid = 0;
        backend.busy.insert("vault".to_string());
        let (_, errs, code) = run_with_backend(&s(&["close", "vault"]), &mut backend);
        assert_eq!(code, 5);
        assert!(errs[0].contains("still in use"));

        backend.busy.remove("vault");
        let (close_out, errs, code) = run_with_backend(&s(&["close", "vault"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(close_out.contains("Closed /dev/mapper/vault"));

        // Unlock via crypttab (`unlock-all`).
        let crypttab = base.join("crypttab");
        fs::write(&crypttab, format!("vault {dev_str} {key_str} luks\n")).unwrap();
        let ct_str = crypttab.to_string_lossy().into_owned();
        let (ua_out, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &ct_str]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(ua_out.contains("/dev/mapper/vault"));
        assert!(backend.active.contains_key("vault"));

        // An rd.luks-style mapping needs neither a second key nor an interactive prompt.
        let prior_prompts = backend.seen_prompts.len();
        let uuid = &backend.active["vault"].uuid;
        fs::write(
            &crypttab,
            format!("vault UUID={uuid} none luks\nextra {dev_str} {key_str} luks\n"),
        )
        .unwrap();
        let (_, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &ct_str]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(backend.published.len(), 2);
        assert!(backend.published.contains_key("vault"));
        assert!(backend.published.contains_key("extra"));
        assert_eq!(backend.seen_prompts.len(), prior_prompts);

        fs::write(&crypttab, "vault UUID=wrong none luks\n").unwrap();
        let (_, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &ct_str]), &mut backend);
        assert_eq!(code, 1);
        assert!(errs.iter().any(|e| e.contains("conflicts with crypttab")));
        assert_eq!(backend.active.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cryptsetup_eperm_invalid_names_inactive_tamper_and_unlock_all_edge_cases() {
        let base =
            std::env::temp_dir().join(format!("os-cryptsetup-luks2-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let container = base.join("ro.img");
        let keyfile = base.join("ro.key");
        let wrong_keyfile = base.join("wrong.key");
        let plain_file = base.join("plain.txt");
        fs::write(&keyfile, b"ro-key-material").unwrap();
        fs::write(&wrong_keyfile, b"wrong-key-material").unwrap();
        fs::write(&plain_file, b"not a luks container").unwrap();

        let dev_str = container.to_string_lossy().into_owned();
        let key_str = keyfile.to_string_lossy().into_owned();
        let wrong_key_str = wrong_keyfile.to_string_lossy().into_owned();
        let plain_str = plain_file.to_string_lossy().into_owned();
        let mut backend = MockCryptBackend::new(1000);

        // Non-root EPERM on every mutating verb.
        for args in [
            s(&["luksFormat", &dev_str, "--size", "2M", "--key-file", &key_str]),
            s(&["open", &dev_str, "rovol", "--key-file", &key_str]),
            s(&["close", "rovol"]),
            s(&["unlock-all"]),
        ] {
            let (_, errs, code) = run_with_backend(&args, &mut backend);
            assert_eq!(code, 1, "expected EPERM for {args:?}");
            assert!(
                errs[0].contains("Permission denied"),
                "expected Permission denied for {args:?}, got {errs:?}"
            );
        }

        // `isLuks` returns exit 1 on non-LUKS and missing files.
        let (_, _, code) = run_with_backend(&s(&["isLuks", &plain_str]), &mut backend);
        assert_eq!(code, 1);
        let missing_str = base.join("missing.img").to_string_lossy().into_owned();
        let (_, _, code) = run_with_backend(&s(&["isLuks", &missing_str]), &mut backend);
        assert_eq!(code, 1);

        // `status` (text and `--json`) and `close` on inactive mapper return exit 4.
        let (st_txt, _, code) = run_with_backend(&s(&["status", "ghost"]), &mut backend);
        assert_eq!(code, 4);
        assert!(st_txt.contains("is inactive"));
        let (st_json, _, code) = run_with_backend(&s(&["status", "ghost", "--json"]), &mut backend);
        assert_eq!(code, 4);
        let parsed: serde_json::Value = serde_json::from_str(&st_json).unwrap();
        assert_eq!(parsed["active"], false);

        backend.uid = 0;
        let (_, errs, code) = run_with_backend(&s(&["close", "ghost"]), &mut backend);
        assert_eq!(code, 4);
        assert!(errs[0].contains("not active"));

        // AES-128-XTS (--key-size 256) and SHA-256 (--hash sha256) are rejected cleanly before creating disk.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--key-file",
                &key_str,
                "--key-size",
                "256",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 2, "expected --key-size 256 rejection: errs={errs:?}");
        assert!(errs[0].contains("--key-size"), "errs={errs:?}");
        assert!(!container.exists());

        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--key-file",
                &key_str,
                "--hash",
                "sha256",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 2, "expected --hash sha256 rejection: errs={errs:?}");
        assert!(errs[0].contains("--hash"), "errs={errs:?}");
        assert!(!container.exists());

        // Format a 2 MiB LUKS2 container with AES-256-XTS (--key-size 512 --hash sha512) + 4096-byte sectors.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--key-file",
                &key_str,
                "--key-size",
                "512",
                "--hash",
                "sha512",
                "--sector-size",
                "4096",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");

        // Invalid mapper names (including `"control"`) rejected on `open`.
        for bad_name in ["control", "../escape", "sub/vol", ".hidden", ""] {
            let (_, errs, code) = run_with_backend(
                &s(&["open", &dev_str, bad_name, "--key-file", &key_str]),
                &mut backend,
            );
            assert_eq!(code, 1, "bad_name={bad_name}");
            assert!(errs[0].contains("invalid mapper name"), "errs={errs:?}");
        }

        // Open readonly reports readonly + 512-bit key + 4096B sector size.
        let (_, errs, code) = run_with_backend(
            &s(&["open", &dev_str, "rovol", "--key-file", &key_str, "--readonly"]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        let (st_out, _, code) = run_with_backend(&s(&["status", "rovol"]), &mut backend);
        assert_eq!(code, 0);
        assert!(st_out.contains("readonly"));
        assert!(st_out.contains("512 bits"));
        assert!(st_out.contains("4096"));
        let (_, _, code) = run_with_backend(&s(&["close", "rovol"]), &mut backend);
        assert_eq!(code, 0);

        // Tampering with keyslot 0 area causes `open` to fail with exit 1.
        let tampered = base.join("tampered.img");
        let mut tampered_bytes = fs::read(&container).unwrap();
        tampered_bytes[32_768] ^= 0xFF;
        fs::write(&tampered, &tampered_bytes).unwrap();
        let tampered_str = tampered.to_string_lossy().into_owned();
        let (_, errs, code) = run_with_backend(
            &s(&["open", &tampered_str, "tvol", "--key-file", &key_str]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(!errs.is_empty());

        // `unlock-all`: strict fail-fast with rollback vs `nofail` & `noauto` (`BOOT-R3-P1-03`).
        let strict_ct = base.join("crypttab.strict");
        fs::write(
            &strict_ct,
            format!(
                "\
skip_noauto {dev_str} {key_str} luks,noauto
first_ok {dev_str} {key_str} luks
fail_none {dev_str} none luks
fail_wrong {dev_str} {wrong_key_str} luks
fail_missing_key {dev_str} /nonexistent/keyfile luks
"
            ),
        )
        .unwrap();
        let strict_str = strict_ct.to_string_lossy().into_owned();
        let (_, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &strict_str]), &mut backend);
        assert_eq!(code, 1);
        assert_eq!(errs.len(), 1, "errs={errs:?}");
        assert!(errs[0].contains("fail_none"), "errs={errs:?}");
        assert!(!backend.active.contains_key("skip_noauto"));
        assert!(
            !backend.active.contains_key("first_ok"),
            "mandatory failure must roll back earlier unlocked mappers"
        );

        let nofail_ct = base.join("crypttab.nofail");
        fs::write(
            &nofail_ct,
            format!(
                "\
skip_noauto {dev_str} {key_str} luks,noauto
tolerate_none {dev_str} none luks,nofail
tolerate_wrong {dev_str} {wrong_key_str} luks,nofail
tolerate_missing {dev_str} /nonexistent/keyfile luks,nofail
okvol {dev_str} {key_str} luks,readonly
"
            ),
        )
        .unwrap();
        let nofail_str = nofail_ct.to_string_lossy().into_owned();
        let (out, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &nofail_str]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(errs.is_empty());
        assert!(out.contains("okvol"));
        assert!(!backend.active.contains_key("skip_noauto"));
        assert!(backend.active["okvol"].read_only);

        // Phase 3: interactive TTY passphrase unlock for `none`/`-` crypttab entries with `tries`.
        let inter_ct = base.join("crypttab.interactive");
        fs::write(&inter_ct, format!("promptvol {dev_str} none luks,tries=3\n")).unwrap();
        let inter_str = inter_ct.to_string_lossy().into_owned();
        let real_pass = fs::read_to_string(&key_str).unwrap();
        backend.seen_prompts.clear();
        backend.push_prompt_ok("wrong-pass-1");
        backend.push_prompt_ok(&real_pass);
        let (out, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &inter_str]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("/dev/mapper/promptvol"), "out={out}");
        assert_eq!(backend.seen_prompts.len(), 2);
        let _ = backend.dm_remove("promptvol");

        // Exhausting `tries=2` on mandatory entry fails with code 1.
        let fail_tries_ct = base.join("crypttab.failtries");
        fs::write(&fail_tries_ct, format!("promptvol2 {dev_str} - luks,tries=2\n")).unwrap();
        let fail_tries_str = fail_tries_ct.to_string_lossy().into_owned();
        backend.seen_prompts.clear();
        backend.push_prompt_ok("bad-1");
        backend.push_prompt_ok("bad-2");
        let (_, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &fail_tries_str]), &mut backend);
        assert_eq!(code, 1);
        assert_eq!(backend.seen_prompts.len(), 2);
        assert!(errs[0].contains("promptvol2"), "errs={errs:?}");

        // Exhausting `tries=2` with `nofail` succeeds cleanly without unlocking.
        let nofail_tries_ct = base.join("crypttab.nofailtries");
        fs::write(
            &nofail_tries_ct,
            format!("promptvol3 {dev_str} none luks,tries=2,nofail\n"),
        )
        .unwrap();
        let nofail_tries_str = nofail_tries_ct.to_string_lossy().into_owned();
        backend.seen_prompts.clear();
        backend.push_prompt_ok("bad-1");
        backend.push_prompt_ok("bad-2");
        let (_, errs, code) = run_with_backend(
            &s(&["unlock-all", "--crypttab", &nofail_tries_str]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(errs.is_empty());
        assert_eq!(backend.seen_prompts.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn luksformat_validates_before_touching_existing_file_enforces_batch_mode_and_nonempty_errnos() {
        let base = std::env::temp_dir().join(format!(
            "os-cryptsetup-luks2-hardening-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let existing = base.join("precious.img");
        let original = b"DO_NOT_DESTROY_THIS_EXISTING_FILE_DATA".to_vec();
        fs::write(&existing, &original).unwrap();
        let existing_str = existing.to_string_lossy().into_owned();

        let keyfile = base.join("k.key");
        fs::write(&keyfile, b"hardening-key").unwrap();
        let key_str = keyfile.to_string_lossy().into_owned();
        let mut backend = MockCryptBackend::new(0);

        // 1. `--size 0` must fail BEFORE truncating or touching existing file.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &existing_str,
                "--size",
                "0",
                "--key-file",
                &key_str,
                "--batch-mode",
            ]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(errs[0].contains("greater than 0"), "errs={errs:?}");
        assert_eq!(fs::read(&existing).unwrap(), original);

        // 2. Invalid cipher or too-small `--size` must fail BEFORE resizing existing file.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &existing_str,
                "--size",
                "2M",
                "--cipher",
                "aes-cbc-essiv:sha256",
                "--key-file",
                &key_str,
                "--batch-mode",
            ]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(!errs.is_empty());
        assert_eq!(fs::read(&existing).unwrap(), original);

        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &existing_str,
                "--size",
                "64K",
                "--key-file",
                &key_str,
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "--batch-mode",
            ]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(!errs.is_empty());
        assert_eq!(fs::read(&existing).unwrap(), original);

        // 3. Overwriting an existing file without `--batch-mode`/`-q` is refused.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &existing_str,
                "--size",
                "2M",
                "--key-file",
                &key_str,
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(errs[0].contains("--batch-mode"), "errs={errs:?}");
        assert_eq!(fs::read(&existing).unwrap(), original);

        // 4. With `-q` (`--batch-mode`), formatting an existing file succeeds.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &existing_str,
                "--size",
                "2M",
                "--key-file",
                &key_str,
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
                "-q",
            ]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(fs::metadata(&existing).unwrap().len(), 2 * 1024 * 1024);

        // 5. Creating a brand-new image uses mode 0600 on Unix.
        let fresh = base.join("fresh.img");
        let fresh_str = fresh.to_string_lossy().into_owned();
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &fresh_str,
                "--size",
                "2M",
                "--key-file",
                &key_str,
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // 6. `abi_err_io` and `errno_io` NEVER produce empty error strings when detail is None/"".
        let e1 = abi_err_io(abi::Error::new(Errno::EBADF));
        assert_eq!(e1.to_string(), "Bad file descriptor");
        let e2 = errno_io(Errno::EINVAL, "");
        assert_eq!(e2.to_string(), "Invalid argument");

        // 7. `unlock-all` rejects malformed crypttab lines instead of silently skipping them.
        let bad_ct = base.join("crypttab.bad");
        fs::write(&bad_ct, "malformed_single_col\n").unwrap();
        let bad_ct_str = bad_ct.to_string_lossy().into_owned();
        let (_, errs, code) =
            run_with_backend(&s(&["unlock-all", "--crypttab", &bad_ct_str]), &mut backend);
        assert_eq!(code, 1);
        assert!(errs[0].contains("line 1"), "errs={errs:?}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cryptsetup_interactive_prompt_and_keyfile_size_cap_fail_closed() {
        let base = std::env::temp_dir().join(format!(
            "os-cryptsetup-prompt-cap-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let container = base.join("prompted.img");
        let dev_str = container.to_string_lossy().into_owned();
        let mut backend = MockCryptBackend::new(0);

        // 1. Without --key-file or --passphrase and with no TTY, luksFormat fails closed before creating disk.
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 2);
        assert!(errs[0].contains("requires a terminal"), "errs={errs:?}");
        assert!(!container.exists());

        // 2. Empty passphrase rejected.
        backend.push_prompt_ok("");
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 2);
        assert!(errs[0].contains("must not be empty"), "errs={errs:?}");
        assert!(!container.exists());

        // 3. Mismatched interactive verification rejected before touching disk.
        backend.push_prompt_ok("secret-one");
        backend.push_prompt_ok("secret-two");
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 2);
        assert!(errs[0].contains("do not match"), "errs={errs:?}");
        assert!(!container.exists());

        // 4. Matching interactive passphrases format cleanly, and `open` prompts once without verify.
        backend.seen_prompts.clear();
        backend.push_prompt_ok("interactive-vault-pass");
        backend.push_prompt_ok("interactive-vault-pass");
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &dev_str,
                "--size",
                "2M",
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "1000",
            ]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(backend.seen_prompts.len(), 2);

        backend.seen_prompts.clear();
        backend.push_prompt_ok("interactive-vault-pass");
        let (out, errs, code) = run_with_backend(&s(&["open", &dev_str, "prompted"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("/dev/mapper/prompted"));
        assert_eq!(backend.seen_prompts.len(), 1);
        let (_, _, code) = run_with_backend(&s(&["close", "prompted"]), &mut backend);
        assert_eq!(code, 0);

        // 5. Legacy plaintext `--passphrase` / `-p` argv flags are completely rejected (`USER3-P2-03`).
        for bad_flag in ["--passphrase", "-p"] {
            let (_, errs, code) = run_with_backend(
                &s(&[
                    "open",
                    &dev_str,
                    "prompted",
                    bad_flag,
                    "interactive-vault-pass",
                ]),
                &mut backend,
            );
            assert_eq!(code, 2, "expected {bad_flag} to be rejected: errs={errs:?}");
            assert!(
                errs.iter().any(|e| e.contains("unrecognized option")),
                "errs={errs:?}"
            );
        }

        // 6. Keyfile reads are capped at MAX_KEYFILE_BYTES (8 MiB) on stream, luksFormat, open, unlock-all.
        let exact = [b'k'; 64];
        assert_eq!(
            read_stream_capped(&exact[..], 64, "test stream")
                .unwrap()
                .len(),
            64
        );
        let too_big = [b'k'; 65];
        assert!(
            read_stream_capped(&too_big[..], 64, "test stream")
                .unwrap_err()
                .contains("exceeds maximum keyfile size")
        );

        let huge_key = base.join("huge.key");
        let f = fs::File::create(&huge_key).unwrap();
        f.set_len((MAX_KEYFILE_BYTES + 1) as u64).unwrap();
        drop(f);
        let huge_str = huge_key.to_string_lossy().into_owned();

        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                &base.join("never.img").to_string_lossy(),
                "--size",
                "2M",
                "--key-file",
                &huge_str,
            ]),
            &mut backend,
        );
        assert_eq!(code, 2);
        assert!(errs[0].contains("exceeds maximum keyfile size"), "errs={errs:?}");

        let (_, errs, code) = run_with_backend(
            &s(&["open", &dev_str, "prompted", "--key-file", &huge_str]),
            &mut backend,
        );
        assert_eq!(code, 2);
        assert!(errs[0].contains("exceeds maximum keyfile size"), "errs={errs:?}");

        let ct = base.join("crypttab.huge");
        fs::write(&ct, format!("prompted {dev_str} {huge_str} luks\n")).unwrap();
        let (_, errs, code) = run_with_backend(
            &s(&["unlock-all", "--crypttab", &ct.to_string_lossy()]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(errs[0].contains("exceeds maximum keyfile size"), "errs={errs:?}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn open_and_unlock_all_unseal_os_pqc_mlkem1024_luks2_token() {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let base = std::env::temp_dir().join(format!("os-cryptsetup-pqc-{hex}"));
        fs::create_dir_all(&base).unwrap();

        let kp = pqc_auth::creds::HostCredKeypair::generate().unwrap();
        let wrong_kp = pqc_auth::creds::HostCredKeypair::generate().unwrap();
        let key_path = base.join("host.mlkem1024.key");
        let wrong_path = base.join("wrong.key");
        let key_json = kp.to_json_file().unwrap();
        let wrong_json = wrong_kp.to_json_file().unwrap();
        fs::write(&key_path, key_json.as_bytes()).unwrap();
        fs::write(&wrong_path, wrong_json.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&wrong_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let dev = base.join("pqc-var.img");
        let passphrase = b"pqc-sealed-luks2-volume-secret-32b";
        let pqc_tok = pqc_auth::creds::seal_luks2_pqc_token(
            kp.encapsulation_key(),
            "0",
            passphrase,
            Some("var"),
            1_700_000_000,
        )
        .unwrap();
        let mut initial_tokens = BTreeMap::new();
        initial_tokens.insert("0".to_owned(), pqc_tok);
        let opts = FormatOptions {
            label: "pqc-var".into(),
            hdr_size: Some(32_768),
            initial_tokens,
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1_000,
            },
            device_size: Some(4 * 1024 * 1024),
            ..Default::default()
        };
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&dev)
            .unwrap();
        f.set_len(4 * 1024 * 1024).unwrap();
        format_to_writer(&mut f, passphrase, &opts).unwrap();
        drop(f);

        let dev_str = dev.to_string_lossy().into_owned();
        let key_str = key_path.to_string_lossy().into_owned();
        let wrong_str = wrong_path.to_string_lossy().into_owned();
        let mut backend = MockCryptBackend::new(0);

        // 1. Wrong ML-KEM-1024 host key fails closed.
        let (_, errs, code) = run_with_backend(
            &s(&["open", &dev_str, "varpqc", "--host-key", &wrong_str, "-q"]),
            &mut backend,
        );
        assert_eq!(code, 1, "wrong host key must fail");
        assert!(errs[0].contains("key_id mismatch") || errs[0].contains("failed to unseal"));

        // 2. Correct host key unseals token and unlocks mapping without interactive prompt.
        let (out, errs, code) = run_with_backend(
            &s(&["open", &dev_str, "varpqc", "--host-key", &key_str, "-q"]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("/dev/mapper/varpqc"));
        assert!(backend.seen_prompts.is_empty());
        assert_eq!(run_with_backend(&s(&["close", "varpqc"]), &mut backend).2, 0);

        // 3. `unlock-all -q` automatically unseals PQC token when crypttab keyfile is `none`.
        let ct = base.join("crypttab.pqc");
        fs::write(&ct, format!("varpqc {dev_str} none luks\n")).unwrap();
        let (out, errs, code) = run_with_backend(
            &s(&[
                "unlock-all",
                "-q",
                "--crypttab",
                &ct.to_string_lossy(),
                "--host-key",
                &key_str,
            ]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("/dev/mapper/varpqc"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cryptsetup_tpm2_token_auto_unlock_pcr_mismatch_and_software_vault_fail_closed() {
        use abi::tpm_ctl::{PRE_UNLOCK_PCRS, PcrBank, STAGE2_EXT_PCR};

        let base = std::env::temp_dir().join(format!(
            "os-cryptsetup-tpm2-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let dev = base.join("var-tpm2.img");
        let passphrase = b"tpm2-luks2-passphrase-32bytes-ok";
        let fake_blob_b64 = BASE64.encode(b"mock-tpm2-sealed-blob-v1");
        let policy_hex = "a".repeat(96);
        let tok = Luks2Tpm2Token {
            token_type: LUKS2_TPM2_TOKEN_TYPE.to_owned(),
            keyslots: vec!["0".to_owned()],
            tpm2_pcrs: PRE_UNLOCK_PCRS.to_vec(),
            tpm2_pcr_bank: PcrBank::Sha384,
            tpm2_blob: fake_blob_b64.clone(),
            tpm2_policy_hash: policy_hex.clone(),
            tpm2_pcrlock: true,
        };
        let mut initial_tokens = BTreeMap::new();
        initial_tokens.insert("0".to_owned(), serde_json::to_value(&tok).unwrap());
        let opts = FormatOptions {
            label: "tpm2-var".into(),
            hdr_size: Some(32_768),
            initial_tokens,
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1_000,
            },
            device_size: Some(4 * 1024 * 1024),
            ..Default::default()
        };
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&dev)
            .unwrap();
        f.set_len(4 * 1024 * 1024).unwrap();
        format_to_writer(&mut f, passphrase, &opts).unwrap();
        drop(f);

        let dev_str = dev.to_string_lossy().into_owned();
        let mut backend = MockCryptBackend::new(0);

        // 1. SoftwareVault (`tpm2_available == false`) fails closed in batch mode `-q`.
        let (_, errs_sw, code_sw) =
            run_with_backend(&s(&["open", &dev_str, "vartpm", "-q"]), &mut backend);
        assert_eq!(code_sw, 1);
        assert!(errs_sw[0].contains("systemd-tpm2"));

        // 2. Active TPM2 with matching PCRs auto-unseals in `open` without prompting!
        backend.tpm2_available = true;
        backend
            .tpm2_secrets
            .insert(fake_blob_b64.clone(), passphrase.to_vec());
        let (out, errs, code) =
            run_with_backend(&s(&["open", &dev_str, "vartpm", "-q"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("/dev/mapper/vartpm"));
        assert!(backend.seen_prompts.is_empty());
        assert_eq!(run_with_backend(&s(&["close", "vartpm"]), &mut backend).2, 0);

        // 3. `unlock-all -q` auto-unseals with crypttab keyfile `none` AND explicit `tpm2`!
        let ct = base.join("crypttab.tpm2");
        fs::write(&ct, format!("vartpm {dev_str} none luks,tpm2-device=auto\n")).unwrap();
        let (out_ua, errs_ua, code_ua) = run_with_backend(
            &s(&["unlock-all", "-q", "--crypttab", &ct.to_string_lossy()]),
            &mut backend,
        );
        assert_eq!(code_ua, 0, "errs={errs_ua:?}");
        assert!(out_ua.contains("/dev/mapper/vartpm"));
        assert_eq!(run_with_backend(&s(&["close", "vartpm"]), &mut backend).2, 0);

        // 4. PCR mismatch fails closed immediately!
        backend.tpm2_pcr_mismatch = true;
        let (_, errs_mis, code_mis) = run_with_backend(
            &s(&["unlock-all", "-q", "--crypttab", &ct.to_string_lossy()]),
            &mut backend,
        );
        assert_eq!(code_mis, 1);
        assert!(errs_mis[0].contains("PCR policy mismatch"));

        // 5. Token binding illegal PCR 14 MUST fail validation before calling `/dev/tpm-ctl`!
        let bad_dev = base.join("var-pcr14.img");
        let bad_tok = Luks2Tpm2Token {
            tpm2_pcrs: vec![11, STAGE2_EXT_PCR],
            ..tok
        };
        let mut bad_tokens = BTreeMap::new();
        bad_tokens.insert("0".to_owned(), serde_json::to_value(&bad_tok).unwrap());
        let bad_opts = FormatOptions {
            initial_tokens: bad_tokens,
            ..opts
        };
        let mut bf = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&bad_dev)
            .unwrap();
        bf.set_len(4 * 1024 * 1024).unwrap();
        format_to_writer(&mut bf, passphrase, &bad_opts).unwrap();
        drop(bf);

        backend.tpm2_pcr_mismatch = false;
        let calls_before = backend.tpm2_unseal_calls;
        let (_, errs_14, code_14) = run_with_backend(
            &s(&["open", &bad_dev.to_string_lossy(), "bad14", "-q"]),
            &mut backend,
        );
        assert_eq!(code_14, 1);
        assert!(errs_14[0].contains("pre-unlock PCR policy violation"));
        assert_eq!(backend.tpm2_unseal_calls, calls_before);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn luksformat_rejects_size_flag_on_block_device_node() {
        let base = std::env::temp_dir().join(format!(
            "os-cryptsetup-blk-size-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&base);
        let key = base.join("k.key");
        fs::write(&key, b"super-secret-passphrase").unwrap();

        let mut backend = MockCryptBackend::new(0);
        let (_, errs, code) = run_with_backend(
            &s(&[
                "luksFormat",
                "/dev/vd0p2",
                "--size",
                "16M",
                "--key-file",
                &key.to_string_lossy(),
                "-q",
            ]),
            &mut backend,
        );
        assert_eq!(code, 1);
        assert!(
            errs[0].contains("EINVAL") && errs[0].contains("--size"),
            "errs={errs:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
