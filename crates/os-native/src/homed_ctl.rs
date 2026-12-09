//! Native `/dev/homed-ctl` (`0x5457_0501..=0x5457_050b`) controller managing portable
//! `ML-DSA-87`-signed `systemd-homed` accounts (`60001..=60513`), local LUKS2 `<user>.home`
//! encrypted RW `os-cowfs` volumes over `DmCryptBlockBacking`, and atomic `/run/systemd/userdb`
//! projections (Phase 4 #135).

use crate::homed_seam::{
    HomedError, HomedRegistry, TrustedHomedSignerStore, parse_signed_homed_record_strict,
    verify_argon2id_phc, verify_identity_matches_token, verify_signed_homed_record,
};
use abi::Errno;
use abi::contract::mount_flags;
use abi::fs::{Access, FileType, OpenOptions, SetAttr, WriteAt};
use abi::homed::{
    HOMED_IOC_ACTIVATE, HOMED_IOC_CREATE, HOMED_IOC_DEACTIVATE, HOMED_IOC_ENROLL_SIGNER,
    HOMED_IOC_EXPORT, HOMED_IOC_IMPORT, HOMED_IOC_INSPECT, HOMED_IOC_LIST, HOMED_IOC_PASSWD,
    HOMED_IOC_REMOVE, HOMED_IOC_UPDATE, HOMED_LUKS_CIPHER, HOMED_RECORD_FORMAT,
    HOMED_USERDB_DIR, HOMED_USERDB_GROUP, HOMED_USERDB_PASSWD, HomedActivateReq,
    HomedActivateResp, HomedCreateReq, HomedCreateResp, HomedDeactivateReq, HomedDeactivateResp,
    HomedEnrollSignerReq, HomedEnrollSignerResp, HomedExportReq, HomedExportResp, HomedImportReq,
    HomedImportResp, HomedInspectReq, HomedInspectResp, HomedListReq, HomedListResp,
    HomedPasswdReq, HomedPasswdResp, HomedRemoveReq, HomedRemoveResp, HomedStorage,
    HomedUpdateReq, HomedUpdateResp, HomedUserState, HomedUserSummary, SignedHomedRecord,
    valid_homed_username,
};
use os_cowfs::{
    BlockStore, CowFs, CowFsConfig, CowFsOpenMode, DmCryptBlockBacking, VolumeId, WriterMode,
    format_block_store, open_block_store,
};
use os_kernel::accounts::{GroupEntry, PasswdEntry, parse_group, parse_passwd};
use os_luks2::header::{
    BinaryHeader, LUKS2_BIN_HDR_LEN, LoadedHeaders, VALID_HDR_SIZES, load_headers,
};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{
    FormatOptions, change_passphrase, format_to_writer, open_from_reader, write_token,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use vfs::drivers::dmcrypt::DmCryptRegistry;
use vfs::{
    Cred, Filesystem, FsType, MountBacking, MountFlags, MountId, OverlayLayer, RenameFlags,
    StartAnchor, Vfs,
};
use zeroize::{Zeroize, Zeroizing};

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/homed-ctl`.
pub const HOMED_CTL_RDEV: &str = "homed-ctl";
/// Maximum serialized JSON payload accepted on `/dev/homed-ctl` ioctls (256 KiB).
pub const MAX_HOMED_IOCTL_BYTES: usize = 256 * 1024;
/// LUKS2 metadata area size (64 KiB) accommodating the ~7 KiB `ML-DSA-87` signed header token.
pub const HOMED_LUKS_HDR_SIZE: u64 = 65_536;
/// Compact LUKS2 data offset (`1 MiB`) used for local `<user>.home` images `< 32 MiB`.
const HOMED_COMPACT_DATA_OFFSET: u64 = 1024 * 1024;
/// Hard ceiling on LUKS2 dual-header bytes (`2 * 4 MiB` spec max).
const MAX_LUKS_DUAL_HEADER_BYTES: u64 = 8 * 1024 * 1024;
/// Hard ceiling on LUKS2 `data_offset` (`16 MiB` standard LUKS2 data offset) so header+keyslot
/// windows stay strictly bounded and NEVER read/overwrite encrypted payload bytes `>= data_offset`.
const MAX_LUKS_DATA_OFFSET: u64 = 16 * 1024 * 1024;
/// Default local `<user>.home` LUKS2 image size (16 MiB).
pub const HOMED_DEFAULT_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum local `<user>.home` LUKS2 image size (4 MiB).
pub const HOMED_MIN_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum local `<user>.home` LUKS2 image size (4 GiB).
pub const HOMED_MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Encrypted identity filename stored inside the unlocked user home (`0600 root:root`).
pub const HOMED_IDENTITY_FILENAME: &str = ".identity";

static USERDB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns `true` when `request` is one of the eleven `/dev/homed-ctl` ioctl numbers.
pub fn is_homed_ctl_ioctl(request: u32) -> bool {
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

pub type DmCowFs = Rc<CowFs<BlockStore<DmCryptBlockBacking>, BlockStore<DmCryptBlockBacking>>>;

/// Runtime mount bookkeeping for one active `homed` user.
pub struct ActiveHomedMount {
    pub mapper_name: String,
    pub mount_id: MountId,
    pub mount_path: String,
    pub image_path: String,
    pub cowfs: DmCowFs,
}

/// Complete native `systemd-homed` controller state owned by `KernelActor`.
#[derive(Default)]
pub struct NativeHomedController {
    pub signers: TrustedHomedSignerStore,
    pub registry: HomedRegistry,
    pub active_mounts: BTreeMap<String, ActiveHomedMount>,
    pub esp_fs: Option<crate::kernel_actor::NativeCowFs>,
}

/// Guard zeroizing sensitive string fields inside a `serde_json::Value` on `Drop`.
struct HomedArgGuard(Value);

impl Drop for HomedArgGuard {
    fn drop(&mut self) {
        match &mut self.0 {
            Value::String(s) => s.zeroize(),
            Value::Object(obj) => {
                for key in ["passphrase", "old_passphrase", "new_passphrase"] {
                    if let Some(Value::String(s)) = obj.get_mut(key) {
                        s.zeroize();
                    }
                }
                if let Some(sr) = obj.get_mut("signed_record").and_then(Value::as_object_mut)
                    && let Some(priv_obj) = sr.get_mut("privileged").and_then(Value::as_object_mut)
                    && let Some(arr) = priv_obj
                        .get_mut("hashed_password")
                        .and_then(Value::as_array_mut)
                {
                    for item in arr {
                        if let Value::String(s) = item {
                            s.zeroize();
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn zeroize_signed_record_secrets(signed: &mut SignedHomedRecord) {
    if let Some(ref mut priv_sec) = signed.privileged {
        for h in &mut priv_sec.hashed_password {
            h.zeroize();
        }
    }
}

/// Encode a secret-free LUKS2 header token bound to `keyslots` (use active keyslot IDs so token
/// `"keyslots"` never dangles on deleted slots after `change_passphrase`, `H15`).
pub fn encode_luks2_homed_token_for_keyslots(
    signed: &SignedHomedRecord,
    keyslots: &[String],
) -> Result<Value, HomedError> {
    if signed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    signed.validate().map_err(HomedError::InvalidRecord)?;
    Ok(json!({
        "type": HOMED_RECORD_FORMAT,
        "keyslots": keyslots,
        "record": signed.record,
        "signature": signed.signature,
    }))
}

/// Encode a secret-free LUKS2 header token matching browser↔native portability (`#1315`).
pub fn encode_luks2_homed_token(signed: &SignedHomedRecord) -> Result<Value, HomedError> {
    encode_luks2_homed_token_for_keyslots(signed, &[])
}

fn verify_password_matches_privileged(
    signed: &SignedHomedRecord,
    password: &[u8],
) -> Result<(), abi::Error> {
    let priv_sec = signed.privileged.as_ref().ok_or_else(|| {
        abi::Error::because(
            Errno::EINVAL,
            "signed homed record missing privileged.hashed_password",
        )
    })?;
    if priv_sec.hashed_password.is_empty() {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "signed homed record has empty privileged.hashed_password",
        ));
    }
    let mut matched = false;
    for phc in &priv_sec.hashed_password {
        if verify_argon2id_phc(password, phc) {
            matched = true;
        }
    }
    if !matched {
        return Err(abi::Error::because(
            Errno::EACCES,
            "passphrase does not match signed record privileged.hashed_password",
        ));
    }
    Ok(())
}

fn decode_ioctl_arg_bytes(val: &Value) -> Result<Zeroizing<Vec<u8>>, abi::Error> {
    let bytes = match val {
        Value::Null => b"{}".to_vec(),
        Value::String(s) => s.as_bytes().to_vec(),
        other => serde_json::to_vec(other).map_err(|_| abi::Error::new(Errno::EINVAL))?,
    };
    if bytes.len() > MAX_HOMED_IOCTL_BYTES {
        return Err(abi::Error::new(Errno::EFBIG));
    }
    Ok(Zeroizing::new(bytes))
}

/// Decode and strictly validate a secret-free LUKS2 header token (rejecting any `"privileged"`
/// field and accepting either direct `{record, signature}` or `"signed_record"` / `"user_record"`
/// wrapper for cross-host portability).
pub fn decode_luks2_homed_token(
    tokens: &BTreeMap<String, Value>,
) -> Result<SignedHomedRecord, HomedError> {
    let tok = tokens
        .get("0")
        .or_else(|| {
            tokens.values().find(|v| {
                v.get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| {
                        matches!(t, HOMED_RECORD_FORMAT | "systemd-homed" | "os-homed-record-v1")
                    })
            })
        })
        .ok_or_else(|| HomedError::InvalidRecord("missing LUKS2 homed identity token".into()))?;
    let obj = tok
        .as_object()
        .ok_or_else(|| HomedError::InvalidRecord("LUKS2 homed token must be a JSON object".into()))?;
    if obj.contains_key("privileged") {
        return Err(HomedError::TokenContainsPrivileged);
    }
    let candidate = if let Some(inner) = obj.get("signed_record").or_else(|| obj.get("user_record"))
    {
        if inner.as_object().is_some_and(|m| m.contains_key("privileged")) {
            return Err(HomedError::TokenContainsPrivileged);
        }
        inner.clone()
    } else {
        json!({
            "record": obj.get("record").cloned().unwrap_or(Value::Null),
            "signature": obj.get("signature").cloned().unwrap_or(Value::Null),
        })
    };
    let raw = serde_json::to_vec(&candidate)
        .map_err(|e| HomedError::InvalidRecord(format!("encode token record: {e}")))?;
    let parsed = parse_signed_homed_record_strict(&raw)?;
    if parsed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    Ok(parsed)
}

fn map_luks_err(err: os_luks2::Luks2Error) -> abi::Error {
    match err {
        os_luks2::Luks2Error::WrongPassphrase => {
            abi::Error::because(Errno::EACCES, "wrong LUKS2 passphrase")
        }
        os_luks2::Luks2Error::InvalidArgument(m) | os_luks2::Luks2Error::InvalidHeader(m) => {
            abi::Error::because(Errno::EINVAL, m)
        }
        os_luks2::Luks2Error::Unsupported(m) => abi::Error::because(Errno::EOPNOTSUPP, m),
        other => abi::Error::because(Errno::EIO, other.to_string()),
    }
}

fn is_clean_abs_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= abi::PATH_MAX
        && !path.contains('\0')
        && !path.chars().any(char::is_control)
        && path != "/"
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg.len() <= abi::NAME_MAX)
}

async fn read_static_passwd_group(vfs: &Vfs) -> Result<(Vec<PasswdEntry>, Vec<GroupEntry>), abi::Error> {
    let pw_bytes = crate::accounts::read_vfs_file_as_root(vfs, "/etc/passwd")
        .await
        .unwrap_or_default();
    let gr_bytes = crate::accounts::read_vfs_file_as_root(vfs, "/etc/group")
        .await
        .unwrap_or_default();
    let pw_text = std::str::from_utf8(&pw_bytes).map_err(|_| abi::Error::from(Errno::EINVAL))?;
    let gr_text = std::str::from_utf8(&gr_bytes).map_err(|_| abi::Error::from(Errno::EINVAL))?;
    Ok((parse_passwd(pw_text)?, parse_group(gr_text)?))
}

async fn ensure_dir_0755_root_no_symlink(vfs: &Vfs, path: &str) -> Result<(), abi::Error> {
    let mut cur = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(1, StartAnchor::Root, &cur, false).await {
            Ok(st) => {
                if !st.is_dir() {
                    return Err(abi::Error::because(
                        Errno::ENOTDIR,
                        format!("{cur} is not a real directory"),
                    ));
                }
            }
            Err(Errno::ENOENT) => {
                vfs.mkdirat(1, StartAnchor::Root, &cur, 0o755)
                    .await
                    .map_err(abi::Error::from)?;
                let _ = vfs
                    .setattrat(
                        1,
                        StartAnchor::Root,
                        &cur,
                        &SetAttr {
                            mode: Some(0o755),
                            uid: Some(0),
                            gid: Some(0),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await;
            }
            Err(e) => return Err(abi::Error::from(e)),
        }
    }
    Ok(())
}

/// Atomically project public-only `passwd` & `group` tables (`0644 root:root`, ZERO password
/// hashes!) to `/run/systemd/userdb/{passwd,group}`.
pub async fn project_userdb_atomic(vfs: &Vfs, registry: &HomedRegistry) -> Result<(), abi::Error> {
    ensure_dir_0755_root_no_symlink(vfs, HOMED_USERDB_DIR).await?;
    let passwd_text = registry.render_userdb_passwd();
    let group_text = registry.render_userdb_group();
    write_atomic_root_file(vfs, HOMED_USERDB_DIR, "passwd", HOMED_USERDB_PASSWD, passwd_text.as_bytes(), 0o644)
        .await?;
    write_atomic_root_file(vfs, HOMED_USERDB_DIR, "group", HOMED_USERDB_GROUP, group_text.as_bytes(), 0o644)
        .await?;
    Ok(())
}

async fn write_atomic_root_file(
    vfs: &Vfs,
    parent_dir: &str,
    stem: &str,
    final_path: &str,
    data: &[u8],
    mode: u16,
) -> Result<(), abi::Error> {
    let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = format!("{parent_dir}/.{stem}.tmp.{seq}");
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            &tmp_path,
            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
            mode,
        )
        .await
        .map_err(abi::Error::from)?;
    let mut off = 0u64;
    while (off as usize) < data.len() {
        match vfs.pwrite(1, fd, &data[off as usize..], off).await {
            Ok(0) => {
                let _ = vfs.close(1, fd).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
                return Err(abi::Error::new(Errno::EIO));
            }
            Ok(n) => off += n as u64,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = vfs.fsync(1, fd).await;
    let _ = vfs.close(1, fd).await;
    let _ = vfs
        .setattrat(
            1,
            StartAnchor::Root,
            &tmp_path,
            &SetAttr {
                mode: Some(mode),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
            false,
        )
        .await;
    if let Err(e) = vfs
        .renameat(
            1,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            final_path,
            RenameFlags::empty(),
        )
        .await
    {
        let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
        return Err(abi::Error::from(e));
    }
    Ok(())
}

/// Validate `/home` (real root-owned dir, not symlink) and `/home/<user>` (absent or unmounted
/// empty real directory on the same `st_dev` as `/home`) to prevent symlink mount escapes.
async fn prepare_home_mountpoint_no_symlink(vfs: &Vfs, user_name: &str) -> Result<String, abi::Error> {
    let home_st = vfs
        .statat(1, StartAnchor::Root, "/home", false)
        .await
        .map_err(abi::Error::from)?;
    if !home_st.is_dir() || home_st.uid != 0 {
        return Err(abi::Error::because(
            Errno::EPERM,
            "/home must be a root-owned directory (not symlink)",
        ));
    }
    let mount_path = format!("/home/{user_name}");
    match vfs.statat(1, StartAnchor::Root, &mount_path, false).await {
        Ok(st) => {
            if !st.is_dir() {
                return Err(abi::Error::because(
                    Errno::ENOTDIR,
                    format!("{mount_path} is not a real directory"),
                ));
            }
            if st.dev != home_st.dev {
                return Err(abi::Error::because(
                    Errno::EBUSY,
                    format!("{mount_path} is already mounted"),
                ));
            }
            let entries = vfs
                .readdir(1, StartAnchor::Root, &mount_path)
                .await
                .map_err(abi::Error::from)?;
            if entries.iter().any(|e| e.name != "." && e.name != "..") {
                return Err(abi::Error::because(
                    Errno::ENOTEMPTY,
                    format!("{mount_path} must be empty before mounting homed volume"),
                ));
            }
        }
        Err(Errno::ENOENT) => {
            vfs.mkdirat(1, StartAnchor::Root, &mount_path, 0o700)
                .await
                .map_err(abi::Error::from)?;
            let _ = vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    &mount_path,
                    &SetAttr {
                        mode: Some(0o700),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                    false,
                )
                .await;
        }
        Err(e) => return Err(abi::Error::from(e)),
    }
    Ok(mount_path)
}

/// Validated LUKS2 header/keyslots geometry parsed strictly from the dual-header window
/// (`0 .. 2 * hdr_size`), strictly below `data_offset` (`B3`).
#[derive(Clone, Debug)]
struct LuksGeometry {
    #[allow(dead_code)]
    hdr_size: u64,
    dual_hdr_len: u64,
    data_offset: u64,
    uuid: String,
}

async fn verify_home_dir_root_owned_no_symlinks(vfs: &Vfs) -> Result<abi::Stat, abi::Error> {
    let home_st = vfs
        .statat(1, StartAnchor::Root, "/home", false)
        .await
        .map_err(abi::Error::from)?;
    if !home_st.is_dir() || home_st.uid != 0 || (home_st.mode & 0o022) != 0 {
        return Err(abi::Error::because(
            Errno::EPERM,
            "/home must be a root-owned non-group/world-writable directory (not symlink)",
        ));
    }
    Ok(home_st)
}

async fn verify_ancestors_no_symlinks(vfs: &Vfs, abs_path: &str) -> Result<(), abi::Error> {
    let parts: Vec<&str> = abs_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        let st = vfs
            .statat(1, StartAnchor::Root, &cur, false)
            .await
            .map_err(abi::Error::from)?;
        if !st.is_dir() {
            return Err(abi::Error::because(
                Errno::ENOTDIR,
                format!("ancestor {cur} must be a real directory (not symlink)"),
            ));
        }
    }
    Ok(())
}

async fn read_range_from_fd(
    vfs: &Vfs,
    fd: u32,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, abi::Error> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = vfs
            .pread(1, fd, &mut out[done..], offset + done as u64)
            .await
            .map_err(abi::Error::from)?;
        if n == 0 {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "unexpected EOF reading LUKS2 header window",
            ));
        }
        done += n;
    }
    Ok(out)
}

/// Probe and verify LUKS2 dual headers (`0 .. 2 * hdr_size`, strictly `< data_offset`, e.g.
/// `131_072` bytes for homed images) from an already-open verified FD WITHOUT reading any
/// encrypted payload sectors `>= data_offset` (`B3`).
async fn probe_luks_dual_headers_from_fd(
    vfs: &Vfs,
    fd: u32,
    file_size: u64,
) -> Result<(LuksGeometry, Vec<u8>, LoadedHeaders), abi::Error> {
    if file_size < (LUKS2_BIN_HDR_LEN as u64) * 2 {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "file too small to contain LUKS2 headers",
        ));
    }
    let first_4k = read_range_from_fd(vfs, fd, 0, LUKS2_BIN_HDR_LEN).await?;
    let first_4k_arr: [u8; LUKS2_BIN_HDR_LEN] = first_4k
        .try_into()
        .map_err(|_| abi::Error::new(Errno::EINVAL))?;
    let mut hdr_size_opt = BinaryHeader::parse_raw(&first_4k_arr, false, 0)
        .ok()
        .map(|b| b.hdr_size);
    if hdr_size_opt.is_none() {
        // Primary binary header may be torn; probe standard secondary header offsets.
        for &cand in &VALID_HDR_SIZES {
            if cand.saturating_add(LUKS2_BIN_HDR_LEN as u64) > file_size {
                break;
            }
            if let Ok(sec_4k) = read_range_from_fd(vfs, fd, cand, LUKS2_BIN_HDR_LEN).await
                && let Ok(sec_arr) = <[u8; LUKS2_BIN_HDR_LEN]>::try_from(sec_4k)
                && let Ok(sec) = BinaryHeader::parse_raw(&sec_arr, true, cand)
            {
                hdr_size_opt = Some(sec.hdr_size);
                break;
            }
        }
    }
    let hdr_size = hdr_size_opt.ok_or_else(|| {
        abi::Error::because(Errno::EINVAL, "unable to locate valid LUKS2 binary header")
    })?;
    let dual_hdr_len = hdr_size
        .checked_mul(2)
        .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
    if dual_hdr_len > MAX_LUKS_DUAL_HEADER_BYTES || dual_hdr_len > file_size {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "LUKS2 dual-header window exceeds file or safety limit",
        ));
    }
    let dual_hdr_bytes = read_range_from_fd(vfs, fd, 0, dual_hdr_len as usize).await?;
    let mut cur = Cursor::new(dual_hdr_bytes.as_slice());
    let loaded = load_headers(&mut cur).map_err(map_luks_err)?;
    let actual_hdr_size = loaded.active.binary.hdr_size;
    let actual_dual_len = actual_hdr_size
        .checked_mul(2)
        .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
    let data_offset = loaded
        .active
        .metadata
        .segments
        .values()
        .next()
        .map(|s| s.offset)
        .ok_or_else(|| abi::Error::because(Errno::EINVAL, "LUKS2 header missing crypt segment"))?;
    if actual_dual_len != dual_hdr_len
        || actual_dual_len > data_offset
        || data_offset > file_size
        || data_offset > MAX_LUKS_DATA_OFFSET
    {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "LUKS2 data_offset geometry invalid or exceeds bounds",
        ));
    }
    let geom = LuksGeometry {
        hdr_size: actual_hdr_size,
        dual_hdr_len: actual_dual_len,
        data_offset,
        uuid: loaded.active.binary.uuid.clone(),
    };
    Ok((geom, dual_hdr_bytes, loaded))
}

/// Offset-bounded `Read + Write + Seek` buffer for `os-luks2` operations that strictly enforces
/// `offset + len <= limit` (never touching payload sectors `>= data_offset`) and records exact
/// flush-delimited write batches so `os-luks2`'s alternating-header crash protocol is replayed
/// cleanly onto a single verified `O_RDWR | O_NOFOLLOW` descriptor (`B3`).
struct BoundedLuksIo {
    buf: Vec<u8>,
    pos: u64,
    pending: Vec<(u64, Vec<u8>)>,
    flushed_batches: Vec<Vec<(u64, Vec<u8>)>>,
}

impl BoundedLuksIo {
    fn new(buf: Vec<u8>) -> Self {
        Self {
            buf,
            pos: 0,
            pending: Vec::new(),
            flushed_batches: Vec::new(),
        }
    }

    fn limit(&self) -> u64 {
        self.buf.len() as u64
    }

    fn flush_pending(&mut self) {
        if !self.pending.is_empty() {
            let batch = std::mem::take(&mut self.pending);
            self.flushed_batches.push(batch);
        }
    }

    async fn commit_to_fd(mut self, vfs: &Vfs, fd: u32, max_offset: u64) -> Result<(), abi::Error> {
        self.flush_pending();
        for batch in &self.flushed_batches {
            for (off, chunk) in batch {
                let end = off
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
                if end > max_offset {
                    return Err(abi::Error::because(
                        Errno::EINVAL,
                        "LUKS2 write batch exceeds bounded header window",
                    ));
                }
            }
        }
        for batch in self.flushed_batches {
            for (off, chunk) in batch {
                let mut written = 0usize;
                while written < chunk.len() {
                    let n = vfs
                        .pwrite(1, fd, &chunk[written..], off + written as u64)
                        .await
                        .map_err(abi::Error::from)?;
                    if n == 0 {
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    written += n;
                }
            }
            vfs.fsync(1, fd).await.map_err(abi::Error::from)?;
        }
        Ok(())
    }
}

impl Read for BoundedLuksIo {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let limit = self.limit();
        if self.pos >= limit {
            return Ok(0);
        }
        let avail = (limit - self.pos) as usize;
        let n = avail.min(out.len());
        let start = self.pos as usize;
        out[..n].copy_from_slice(&self.buf[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for BoundedLuksIo {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let limit = self.limit();
        let end = self.pos.checked_add(data.len() as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "LUKS2 write offset overflow")
        })?;
        if end > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LUKS2 write exceeds bounded header/keyslots window",
            ));
        }
        let start = self.pos as usize;
        self.buf[start..start + data.len()].copy_from_slice(data);
        self.pending.push((self.pos, data.to_vec()));
        self.pos = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_pending();
        Ok(())
    }
}

impl Seek for BoundedLuksIo {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let limit = self.limit() as i128;
        let next = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
            SeekFrom::End(delta) => limit + (delta as i128),
        };
        if next < 0 || next > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LUKS2 seek outside bounded header/keyslots window",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

async fn write_identity_raw_in_cowfs(cowfs: &DmCowFs, bytes: &[u8]) -> Result<(), abi::Error> {
    let mut rcred = Cred::root();
    rcred.umask = 0;
    let root_h = cowfs.root();
    let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".identity.tmp.{seq}");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let (ent, open) = cowfs
        .create(&rcred, &root_h, &tmp_name, 0o600, &opts)
        .await
        .map_err(abi::Error::from)?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        match cowfs
            .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
            .await
        {
            Ok(w) if w.len > 0 => off += w.len as u64,
            Ok(_) => {
                let _ = cowfs.release(&open).await;
                let _ = cowfs.unlink(&rcred, &root_h, &tmp_name).await;
                return Err(abi::Error::new(Errno::EIO));
            }
            Err(e) => {
                let _ = cowfs.release(&open).await;
                let _ = cowfs.unlink(&rcred, &root_h, &tmp_name).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = cowfs.sync_all(&open).await;
    let _ = cowfs.release(&open).await;
    let _ = cowfs
        .setattr(
            &rcred,
            &ent.handle,
            &SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
        )
        .await;
    if let Err(e) = cowfs
        .rename(
            &rcred,
            &root_h,
            &tmp_name,
            &root_h,
            HOMED_IDENTITY_FILENAME,
            RenameFlags::empty(),
        )
        .await
    {
        let _ = cowfs.unlink(&rcred, &root_h, &tmp_name).await;
        return Err(abi::Error::from(e));
    }
    cowfs.commit_tx_group().await.map_err(abi::Error::from)?;
    Ok(())
}

async fn write_identity_in_cowfs(
    cowfs: &DmCowFs,
    signed: &SignedHomedRecord,
) -> Result<(), abi::Error> {
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(signed)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?,
    );
    write_identity_raw_in_cowfs(cowfs, &bytes).await
}

async fn read_identity_raw_from_cowfs(cowfs: &DmCowFs) -> Result<Zeroizing<Vec<u8>>, abi::Error> {
    let rcred = Cred::root();
    let ent = cowfs
        .lookup(&rcred, &cowfs.root(), HOMED_IDENTITY_FILENAME)
        .await
        .map_err(abi::Error::from)?;
    if ent.metadata.file_type != FileType::File {
        return Err(abi::Error::because(
            Errno::EACCES,
            "~/.identity must be a regular file",
        ));
    }
    if ent.metadata.uid != 0 || (ent.metadata.mode & 0o077) != 0 {
        return Err(abi::Error::because(
            Errno::EACCES,
            "~/.identity must be 0600 root:root",
        ));
    }
    if ent.metadata.size > crate::homed_seam::MAX_HOMED_RECORD_JSON_BYTES as u64 {
        return Err(abi::Error::new(Errno::EFBIG));
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open = cowfs
        .open(&rcred, &ent.handle, &ro)
        .await
        .map_err(abi::Error::from)?;
    let mut raw = Zeroizing::new(Vec::new());
    let mut off = 0u64;
    let mut buf = Zeroizing::new(vec![0u8; 65_536]);
    loop {
        match cowfs.read_at(&open, &mut buf, off).await {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > crate::homed_seam::MAX_HOMED_RECORD_JSON_BYTES {
                    let _ = cowfs.release(&open).await;
                    return Err(abi::Error::new(Errno::EFBIG));
                }
                raw.extend_from_slice(&buf[..n]);
                off += n as u64;
            }
            Err(e) => {
                let _ = cowfs.release(&open).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = cowfs.release(&open).await;
    Ok(raw)
}

async fn read_identity_from_cowfs(cowfs: &DmCowFs) -> Result<SignedHomedRecord, abi::Error> {
    let raw = read_identity_raw_from_cowfs(cowfs).await?;
    parse_signed_homed_record_strict(&raw).map_err(abi::Error::from)
}

impl NativeHomedController {
    /// Load trusted `ML-DSA-87` signers strictly from immutable `base_etc` `/etc/os/homed-keys/*.json`
    /// (NEVER from merged VFS `/etc`), failing closed on non-`ENOENT` I/O, symlink, size-cap,
    /// count-cap, or JSON errors while skipping revoked signers cleanly (`H5`).
    pub async fn load_base_etc_homed_keys(
        &mut self,
        base_etc: &OverlayLayer,
    ) -> Result<usize, String> {
        let cred = Cred::root();
        let os_dir = match base_etc.fs.lookup(&cred, &base_etc.root, "os").await {
            Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
            Ok(e) if e.metadata.file_type == FileType::Symlink => {
                return Err("immutable /etc/os must not be a symlink".into());
            }
            Ok(_) => return Err("immutable /etc/os is not a directory".into()),
            Err(Errno::ENOENT) => return Ok(0),
            Err(e) => return Err(format!("lookup immutable /etc/os: {e:?}")),
        };
        let keys_dir = match base_etc.fs.lookup(&cred, &os_dir, "homed-keys").await {
            Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
            Ok(e) if e.metadata.file_type == FileType::Symlink => {
                return Err("immutable /etc/os/homed-keys must not be a symlink".into());
            }
            Ok(_) => return Err("immutable /etc/os/homed-keys is not a directory".into()),
            Err(Errno::ENOENT) => return Ok(0),
            Err(e) => return Err(format!("lookup immutable /etc/os/homed-keys: {e:?}")),
        };
        let entries = base_etc
            .fs
            .read_dir(&cred, &keys_dir)
            .await
            .map_err(|e| format!("readdir immutable /etc/os/homed-keys: {e:?}"))?;
        let mut names: Vec<String> = entries
            .into_iter()
            .map(|d| d.name)
            .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
            .collect();
        names.sort();
        if names.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
            return Err(format!(
                "immutable /etc/os/homed-keys exceeds {} signer key cap",
                abi::boot::MAX_HOMED_SIGNER_PINS
            ));
        }
        let max_bytes = crate::homed_seam::MAX_SIGNER_JSON_BYTES;
        let mut loaded = 0usize;
        for name in names {
            let child = base_etc
                .fs
                .lookup(&cred, &keys_dir, &name)
                .await
                .map_err(|e| format!("lookup /etc/os/homed-keys/{name}: {e:?}"))?;
            if child.metadata.file_type != FileType::File {
                return Err(format!(
                    "immutable /etc/os/homed-keys/{name} must be a regular file (symlinks rejected)"
                ));
            }
            if child.metadata.size > max_bytes as u64 {
                return Err(format!(
                    "immutable /etc/os/homed-keys/{name} exceeds {max_bytes} byte limit"
                ));
            }
            let mut ro = OpenOptions::new();
            ro.read(true);
            let open = base_etc
                .fs
                .open(&cred, &child.handle, &ro)
                .await
                .map_err(|e| format!("open /etc/os/homed-keys/{name}: {e:?}"))?;
            let mut raw = Vec::new();
            let mut off = 0u64;
            let mut buf = vec![0u8; 8192];
            let read_res: Result<(), Errno> = async {
                loop {
                    let n = base_etc.fs.read_at(&open, &mut buf, off).await?;
                    if n == 0 {
                        break;
                    }
                    if raw.len().saturating_add(n) > max_bytes {
                        return Err(Errno::EFBIG);
                    }
                    raw.extend_from_slice(&buf[..n]);
                    off += n as u64;
                }
                Ok(())
            }
            .await;
            let _ = base_etc.fs.release(&open).await;
            read_res.map_err(|e| format!("read /etc/os/homed-keys/{name}: {e:?}"))?;
            match self.signers.add_signer_json(&raw) {
                Ok(_) => loaded += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(format!("invalid /etc/os/homed-keys/{name}: {e}")),
            }
        }
        Ok(loaded)
    }

    /// Flush all active mounted `homed` RW `CowFs` instances cleanly on host shutdown.
    pub async fn commit_and_close_all(&mut self, dm_reg: &Arc<DmCryptRegistry>) {
        let root_cred = Cred::root();
        let mounts = std::mem::take(&mut self.active_mounts);
        for (_name, m) in mounts.into_iter().rev() {
            let _ = m.cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&root_cred, &m.mapper_name).await;
        }
    }

    /// Dispatch one `/dev/homed-ctl` ioctl request enforcing live caller credentials, `O_PATH`
    /// check, `S_IFCHR` `rdev == "homed-ctl"`, and zeroizing every sensitive secret.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_ioctl<F, R>(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        volatile_mode: bool,
        has_live_procs_for_uid: F,
        revoke_sudo_for_uid: R,
    ) -> Result<Value, abi::Error>
    where
        F: Fn(u32) -> bool,
        R: FnOnce(u32),
    {
        let arg_guard = HomedArgGuard(arg);
        let file = vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let stat = vfs.fstat(pid, kfd).await.map_err(abi::Error::from)?;
        if (stat.mode & abi::S_IFMT) != abi::S_IFCHR || stat.rdev.as_deref() != Some(HOMED_CTL_RDEV)
        {
            return Err(abi::Error::new(Errno::ENOTTY));
        }
        let cred = vfs.process_cred(pid).map_err(abi::Error::from)?;
        let caller_uid = cred.identity.id;

        let is_mutating = !matches!(request, HOMED_IOC_LIST | HOMED_IOC_INSPECT);
        if is_mutating && !file.access().writes() {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let root_only = !matches!(request, HOMED_IOC_LIST | HOMED_IOC_INSPECT | HOMED_IOC_PASSWD);
        if root_only && caller_uid != 0 {
            return Err(abi::Error::new(Errno::EPERM));
        }

        let arg_bytes = decode_ioctl_arg_bytes(&arg_guard.0)?;
        drop(arg_guard);

        match request {
            HOMED_IOC_LIST => {
                let _req: HomedListReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let users = self.list_all_users(vfs).await;
                serde_json::to_value(HomedListResp { users })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_INSPECT => {
                let req: HomedInspectReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                if !valid_homed_username(&req.user_name) {
                    return Err(abi::Error::new(Errno::EINVAL));
                }
                if let Some(active) = self.registry.get_by_name(&req.user_name) {
                    if caller_uid != 0 && caller_uid != active.record().uid {
                        return Err(abi::Error::new(Errno::EPERM));
                    }
                    let m = self.active_mounts.get(&req.user_name);
                    let resp = HomedInspectResp {
                        record: active.record().clone(),
                        signature: active.signature().clone(),
                        state: HomedUserState::Active,
                        active_mount: m.map(|x| x.mount_path.clone()),
                        mapper_name: m.map(|x| x.mapper_name.clone()),
                    };
                    return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
                }
                if caller_uid != 0 {
                    return Err(abi::Error::new(Errno::EPERM));
                }
                verify_home_dir_root_owned_no_symlinks(vfs).await?;
                let img_path = format!("/home/{}.home", req.user_name);
                let token = self.read_verified_token_from_image(vfs, &img_path).await?;
                if token.record.user_name != req.user_name {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        "LUKS2 token username does not match requested user",
                    ));
                }
                let resp = HomedInspectResp {
                    record: token.record,
                    signature: token.signature,
                    state: HomedUserState::Inactive,
                    active_mount: None,
                    mapper_name: None,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_CREATE => {
                let req: HomedCreateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let summary = self.op_create(vfs, dm_reg, req, clock).await?;
                serde_json::to_value(HomedCreateResp { user: summary })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_ACTIVATE => {
                let req: HomedActivateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_activate(vfs, dm_reg, req, clock).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_DEACTIVATE => {
                let req: HomedDeactivateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self
                    .op_deactivate(
                        vfs,
                        dm_reg,
                        &req.user_name,
                        has_live_procs_for_uid,
                        revoke_sudo_for_uid,
                    )
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_PASSWD => {
                let req: HomedPasswdReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self
                    .op_passwd(vfs, caller_uid, req, revoke_sudo_for_uid)
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_UPDATE => {
                let req: HomedUpdateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let user = self.op_update(vfs, req).await?;
                serde_json::to_value(HomedUpdateResp { user })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_REMOVE => {
                let req: HomedRemoveReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_remove(vfs, req).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_EXPORT => {
                let req: HomedExportReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_export(vfs, req).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_IMPORT => {
                let req: HomedImportReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let user = self.op_import(vfs, dm_reg, req, clock).await?;
                serde_json::to_value(HomedImportResp { user })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_ENROLL_SIGNER => {
                let req: HomedEnrollSignerReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_enroll_signer(vfs, volatile_mode, req).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }

    async fn list_all_users(&self, vfs: &Vfs) -> Vec<HomedUserSummary> {
        let mut by_name: BTreeMap<String, HomedUserSummary> = BTreeMap::new();
        for summary in self.registry.list_summaries() {
            by_name.insert(summary.user_name.clone(), summary);
        }
        if let Ok(entries) = vfs.readdir(1, StartAnchor::Root, "/home").await {
            for de in entries {
                if let Some(user_name) = de.name.strip_suffix(".home")
                    && valid_homed_username(user_name)
                    && !by_name.contains_key(user_name)
                {
                    let path = format!("/home/{}", de.name);
                    if let Ok(token) = self.read_verified_token_from_image(vfs, &path).await
                        && token.record.user_name == user_name
                    {
                        by_name.insert(
                            user_name.to_string(),
                            HomedUserSummary {
                                user_name: token.record.user_name,
                                uid: token.record.uid,
                                gid: token.record.gid,
                                real_name: token.record.real_name,
                                home_directory: token.record.home_directory,
                                shell: token.record.shell,
                                member_of: token.record.member_of,
                                storage_kind: token.record.storage.kind_str().to_string(),
                                state: HomedUserState::Inactive,
                                revision: token.record.revision,
                                signer_key_id: token.signature.signer_key_id,
                            },
                        );
                    }
                }
            }
        }
        let mut list: Vec<HomedUserSummary> = by_name.into_values().collect();
        list.sort_by_key(|u| (u.uid, u.user_name.clone()));
        list
    }

    async fn read_verified_token_from_image(
        &self,
        vfs: &Vfs,
        image_path: &str,
    ) -> Result<SignedHomedRecord, abi::Error> {
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                image_path,
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;
        let res = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    format!("{image_path} must be a regular file"),
                ));
            }
            let (_geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            let signed_token =
                decode_luks2_homed_token(&loaded.active.metadata.tokens).map_err(abi::Error::from)?;
            verify_signed_homed_record(&signed_token, &self.signers, false)
                .map_err(abi::Error::from)?;
            Ok(signed_token)
        }
        .await;
        let _ = vfs.close(1, fd).await;
        res
    }

    async fn op_create(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        mut req: HomedCreateReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedUserSummary, abi::Error> {
        let passphrase = Zeroizing::new(
            req.passphrase
                .take()
                .ok_or_else(|| {
                    abi::Error::because(Errno::EINVAL, "passphrase required for homed create")
                })?
                .into_bytes(),
        );
        if passphrase.is_empty() {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EINVAL,
                "passphrase must not be empty",
            ));
        }

        if let Err(e) = verify_signed_homed_record(&req.signed_record, &self.signers, true)
            .map_err(abi::Error::from)
            .and_then(|()| verify_password_matches_privileged(&req.signed_record, &passphrase))
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(e);
        }
        let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
        self.registry
            .check_no_collisions(&req.signed_record.record, &static_pw, &static_gr)
            .map_err(abi::Error::from)?;

        let (image_path, luks_uuid) = match &req.signed_record.record.storage {
            HomedStorage::Luks2 {
                image_path,
                luks_uuid,
                ..
            } => (image_path.clone(), luks_uuid.clone()),
            HomedStorage::CowfsCloud { .. } => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(abi::Error::because(
                    Errno::EOPNOTSUPP,
                    "cowfs_cloud storage is not supported in offline native homed",
                ));
            }
        };

        let img_size = req.image_size_bytes.unwrap_or(HOMED_DEFAULT_IMAGE_BYTES);
        if !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&img_size)
            || !img_size.is_multiple_of(4096)
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EINVAL,
                "image_size_bytes must be 4096-aligned within 4 MiB..=4 GiB",
            ));
        }
        let user_name = req.signed_record.record.user_name.clone();
        let uid = req.signed_record.record.uid;
        let gid = req.signed_record.record.gid;

        verify_home_dir_root_owned_no_symlinks(vfs).await?;

        let public_token = req.signed_record.without_privileged();
        let token_val =
            encode_luks2_homed_token_for_keyslots(&public_token, &["0".to_string()])
                .map_err(abi::Error::from)?;
        let mut initial_tokens = BTreeMap::new();
        initial_tokens.insert("0".to_string(), token_val);

        let data_offset = if img_size < 32 * 1024 * 1024 {
            HOMED_COMPACT_DATA_OFFSET
        } else {
            os_luks2::header::STANDARD_DATA_OFFSET
        };
        let keyslots_size = data_offset - 2 * HOMED_LUKS_HDR_SIZE;
        let fmt_opts = FormatOptions {
            label: format!("home-{user_name}"),
            subsystem: "systemd-homed".to_string(),
            uuid: Some(luks_uuid.clone()),
            cipher: HOMED_LUKS_CIPHER.to_string(),
            key_bits: 512,
            sector_size: 4096,
            kdf: KdfParams::Argon2id {
                time: 1,
                memory_kib: 47_104,
                cpus: 1,
            },
            digest_iterations: 1000,
            keyslots_size: Some(keyslots_size),
            data_offset: Some(data_offset),
            device_size: Some(img_size),
            data_size: Some(img_size - data_offset),
            hdr_size: Some(HOMED_LUKS_HDR_SIZE),
            initial_tokens,
            volume_key: None,
        };

        let mut hdr_buf = vec![0u8; data_offset as usize];
        let mut cur = Cursor::new(hdr_buf.as_mut_slice());
        let unlocked =
            format_to_writer(&mut cur, &passphrase, &fmt_opts).map_err(map_luks_err)?;

        // Create `/home/<user>.home` atomically (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600 root:root`).
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_CREAT | abi::O_EXCL | abi::O_RDWR | abi::O_NOFOLLOW,
                0o600,
            )
            .await
            .map_err(abi::Error::from)?;
        let write_res: Result<(), abi::Error> = async {
            vfs.ftruncate(1, fd, img_size)
                .await
                .map_err(abi::Error::from)?;
            let mut off = 0usize;
            while off < hdr_buf.len() {
                let n = vfs
                    .pwrite(1, fd, &hdr_buf[off..], off as u64)
                    .await
                    .map_err(abi::Error::from)?;
                if n == 0 {
                    return Err(abi::Error::new(Errno::EIO));
                }
                off += n;
            }
            let _ = vfs.fsync(1, fd).await;
            let _ = vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    &image_path,
                    &SetAttr {
                        mode: Some(0o600),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                    false,
                )
                .await;
            Ok(())
        }
        .await;
        if let Err(e) = write_res {
            let _ = vfs.close(1, fd).await;
            let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
            return Err(e);
        }

        // Open temporary dm-crypt mapper to format RW `OSCOWB1\0` `CowFs` and write `~/.identity`.
        let backing_file = vfs.get_file(1, fd).map_err(abi::Error::from)?;
        let _ = vfs.close(1, fd).await;
        let mapper_name = format!("home-{user_name}");
        let rcred = Cred::root();
        if let Err(e) = dm_reg
            .create_mapping_from_unlocked(
                &rcred,
                backing_file,
                mapper_name.clone(),
                image_path.clone(),
                unlocked,
                false,
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
            return Err(abi::Error::from(e));
        }

        let init_res: Result<DmCowFs, abi::Error> = async {
            let dm_dev = dm_reg
                .get_device(&mapper_name)
                .ok_or_else(|| abi::Error::new(Errno::ENODEV))?;
            let backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let vid = VolumeId(format!("home:{user_name}"));
            let store = format_block_store(backing, vid.clone())
                .await
                .map_err(abi::Error::from)?;
            let now = (clock)();
            CowFs::format_volume_with_role(
                &store,
                &store,
                vid.clone(),
                uid,
                gid,
                0o700,
                now,
                Some(&format!("home-{user_name}")),
                Some("home"),
            )
            .await
            .map_err(abi::Error::from)?;
            let cfg = CowFsConfig::local_native(Rc::clone(&clock));
            let cowfs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            if let Err(e) = write_identity_in_cowfs(&cowfs, &req.signed_record).await {
                let _ = cowfs.close_clean().await;
                return Err(e);
            }
            Ok(cowfs)
        }
        .await;

        let cowfs = match init_res {
            Ok(fs) => fs,
            Err(e) => {
                let _ = dm_reg.remove_mapping(&rcred, &mapper_name).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
                return Err(e);
            }
        };

        if req.activate {
            match self
                .mount_and_register_active(
                    vfs,
                    dm_reg,
                    &user_name,
                    &mapper_name,
                    &image_path,
                    cowfs,
                    req.signed_record.clone(),
                    &static_pw,
                    &static_gr,
                )
                .await
            {
                Ok((summary, _mp)) => Ok(summary),
                Err(e) => {
                    let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
                    Err(e)
                }
            }
        } else {
            let _ = cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&rcred, &mapper_name).await;
            let r = &req.signed_record.record;
            Ok(HomedUserSummary {
                user_name: r.user_name.clone(),
                uid: r.uid,
                gid: r.gid,
                real_name: r.real_name.clone(),
                home_directory: r.home_directory.clone(),
                shell: r.shell.clone(),
                member_of: r.member_of.clone(),
                storage_kind: r.storage.kind_str().to_string(),
                state: HomedUserState::Inactive,
                revision: r.revision,
                signer_key_id: req.signed_record.signature.signer_key_id.clone(),
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn mount_and_register_active(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        user_name: &str,
        mapper_name: &str,
        image_path: &str,
        cowfs: DmCowFs,
        signed: SignedHomedRecord,
        static_pw: &[PasswdEntry],
        static_gr: &[GroupEntry],
    ) -> Result<(HomedUserSummary, String), abi::Error> {
        let rcred = Cred::root();
        let mount_path = match prepare_home_mountpoint_no_symlink(vfs, user_name).await {
            Ok(mp) => mp,
            Err(e) => {
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(e);
            }
        };
        let (_dm_dev, dm_guard) = match dm_reg.acquire_mount(mapper_name, true) {
            Ok(v) => v,
            Err(e) => {
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(abi::Error::from(e));
            }
        };
        let backing = Rc::new(
            MountBacking::new(Rc::clone(&cowfs) as Rc<dyn Filesystem>, FsType::Cowfs)
                .with_ceilings(false, false)
                .with_on_release(move || drop(dm_guard)),
        );
        let sys_ns = vfs.system_namespace();
        let mount_id = match vfs
            .mount_on_namespace(
                &sys_ns,
                &rcred,
                backing,
                None,
                &format!("/dev/mapper/{mapper_name}"),
                &mount_path,
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await
        {
            Ok(mid) => mid,
            Err(e) => {
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(abi::Error::from(e));
            }
        };

        if let Err(e) = self
            .registry
            .register_active(signed, static_pw, static_gr, mount_path.clone())
        {
            let _ = vfs.umount2_expected(1, &mount_path, 0, Some(mount_id)).await;
            let _ = cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
            return Err(abi::Error::from(e));
        }

        if let Err(e) = project_userdb_atomic(vfs, &self.registry).await {
            self.registry.unregister(user_name);
            let _ = vfs.umount2_expected(1, &mount_path, 0, Some(mount_id)).await;
            let _ = cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
            return Err(e);
        }

        self.active_mounts.insert(
            user_name.to_string(),
            ActiveHomedMount {
                mapper_name: mapper_name.to_string(),
                mount_id,
                mount_path: mount_path.clone(),
                image_path: image_path.to_string(),
                cowfs,
            },
        );
        let summary = self
            .registry
            .get_by_name(user_name)
            .expect("registered active user")
            .summary();
        Ok((summary, mount_path))
    }

    async fn op_activate(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        mut req: HomedActivateReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedActivateResp, abi::Error> {
        if !valid_homed_username(&req.user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        if self.registry.get_by_name(&req.user_name).is_some() {
            return Err(abi::Error::because(
                Errno::EEXIST,
                format!("homed user '{}' is already active", req.user_name),
            ));
        }
        let passphrase = Zeroizing::new(
            req.passphrase
                .take()
                .ok_or_else(|| {
                    abi::Error::because(Errno::EINVAL, "passphrase required to activate homed user")
                })?
                .into_bytes(),
        );
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{}.home", req.user_name);

        // Open `/home/<user>.home` ONCE (`O_RDWR | O_NOFOLLOW`) and perform ALL header, token,
        // LUKS2 unlock, and `DmCryptRegistry` binding against that single verified descriptor
        // (zero pathname reopen TOCTOU, `H6`).
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_RDWR | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;

        type ActivatePrep = (
            SignedHomedRecord,
            os_luks2::UnlockedVolume,
            vfs::file::FileRef,
            Vec<PasswdEntry>,
            Vec<GroupEntry>,
        );
        let prep_res: Result<ActivatePrep, abi::Error> = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() || st.uid != 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    format!("{image_path} must be a root-owned regular file"),
                ));
            }
            if !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&st.size)
                || !st.size.is_multiple_of(4096)
            {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "homed image size must be 4096-aligned within 4 MiB..=4 GiB",
                ));
            }
            let (geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            let token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&token, &self.signers, false).map_err(abi::Error::from)?;
            if token.record.user_name != req.user_name {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 token username does not match requested user",
                ));
            }
            let expected_uuid = match &token.record.storage {
                HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
                HomedStorage::CowfsCloud { .. } => {
                    return Err(abi::Error::new(Errno::EOPNOTSUPP));
                }
            };
            if geom.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed token luks_uuid",
                ));
            }
            let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
            self.registry
                .check_no_collisions(&token.record, &static_pw, &static_gr)
                .map_err(abi::Error::from)?;

            let keyslot_win =
                read_range_from_fd(vfs, fd, 0, geom.data_offset as usize).await?;
            let mut cur = Cursor::new(keyslot_win.as_slice());
            let unlocked = open_from_reader(&mut cur, &passphrase, &KdfLimits::default())
                .map_err(map_luks_err)?;
            if unlocked.info.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed token luks_uuid",
                ));
            }
            let backing_file = vfs.get_file(1, fd).map_err(abi::Error::from)?;
            Ok((token, unlocked, backing_file, static_pw, static_gr))
        }
        .await;
        let _ = vfs.close(1, fd).await;
        let (token, unlocked, backing_file, static_pw, static_gr) = prep_res?;

        let mapper_name = format!("home-{}", req.user_name);
        let rcred = Cred::root();
        dm_reg
            .create_mapping_from_unlocked(
                &rcred,
                backing_file,
                mapper_name.clone(),
                image_path.clone(),
                unlocked,
                false,
            )
            .await
            .map_err(abi::Error::from)?;

        // Open `CowFs` and fully verify `~/.identity` directly via the `CowFs` handle BEFORE
        // attaching `/home/<user>` into the VFS mount namespace (`H6` / `B2`).
        let opened_res: Result<(DmCowFs, SignedHomedRecord), abi::Error> = async {
            let dm_dev = dm_reg
                .get_device(&mapper_name)
                .ok_or_else(|| abi::Error::new(Errno::ENODEV))?;
            let backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let store = open_block_store(backing).await.map_err(abi::Error::from)?;
            let vid = store.volume_id();
            let cfg = CowFsConfig::local_native(Rc::clone(&clock));
            let cowfs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            let identity = match read_identity_from_cowfs(&cowfs).await {
                Ok(id) => id,
                Err(e) => {
                    let _ = cowfs.close_clean().await;
                    return Err(e);
                }
            };
            if let Err(e) = verify_signed_homed_record(&identity, &self.signers, true)
                .and_then(|()| verify_identity_matches_token(&token, &identity))
                .map_err(abi::Error::from)
                .and_then(|()| verify_password_matches_privileged(&identity, &passphrase))
            {
                let _ = cowfs.close_clean().await;
                return Err(e);
            }
            Ok((cowfs, identity))
        }
        .await;

        let (cowfs, identity) = match opened_res {
            Ok(pair) => pair,
            Err(e) => {
                let _ = dm_reg.remove_mapping(&rcred, &mapper_name).await;
                return Err(e);
            }
        };

        let (user, mount_point) = self
            .mount_and_register_active(
                vfs,
                dm_reg,
                &req.user_name,
                &mapper_name,
                &image_path,
                cowfs,
                identity,
                &static_pw,
                &static_gr,
            )
            .await?;
        Ok(HomedActivateResp {
            user,
            mount_point,
            mapper_name: Some(mapper_name),
        })
    }

    async fn op_deactivate<F, R>(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        user_name: &str,
        has_live_procs_for_uid: F,
        revoke_sudo_for_uid: R,
    ) -> Result<HomedDeactivateResp, abi::Error>
    where
        F: Fn(u32) -> bool,
        R: FnOnce(u32),
    {
        if !valid_homed_username(user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        let uid = self
            .registry
            .get_by_name(user_name)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?
            .record()
            .uid;
        if has_live_procs_for_uid(uid) {
            return Err(abi::Error::because(
                Errno::EBUSY,
                format!("user '{user_name}' (uid {uid}) still has active processes"),
            ));
        }
        let Some(mount_info) = self.active_mounts.get(user_name) else {
            return Err(abi::Error::new(Errno::ENOENT));
        };
        mount_info
            .cowfs
            .commit_tx_group()
            .await
            .map_err(abi::Error::from)?;
        // Non-lazy unmount fails closed with EBUSY if any open file descriptor remains!
        vfs.umount2_expected(1, &mount_info.mount_path, 0, Some(mount_info.mount_id))
            .await
            .map_err(abi::Error::from)?;
        let mount_info = self.active_mounts.remove(user_name).unwrap();
        let _ = mount_info.cowfs.close_clean().await;
        let rcred = Cred::root();
        let _ = dm_reg.remove_mapping(&rcred, &mount_info.mapper_name).await;
        self.registry.unregister(user_name);
        revoke_sudo_for_uid(uid);
        project_userdb_atomic(vfs, &self.registry).await?;
        Ok(HomedDeactivateResp {
            user_name: user_name.to_string(),
            deactivated: true,
        })
    }

    async fn op_passwd<R>(
        &mut self,
        vfs: &Vfs,
        caller_uid: u32,
        mut req: HomedPasswdReq,
        revoke_sudo_for_uid: R,
    ) -> Result<HomedPasswdResp, abi::Error>
    where
        R: FnOnce(u32),
    {
        if !valid_homed_username(&req.user_name) {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EINVAL));
        }
        let old_pw = Zeroizing::new(std::mem::take(&mut req.old_passphrase).into_bytes());
        let new_pw = Zeroizing::new(std::mem::take(&mut req.new_passphrase).into_bytes());
        if old_pw.is_empty() || new_pw.is_empty() {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EINVAL,
                "old and new passphrases must not be empty",
            ));
        }
        if req.signed_record.record.user_name != req.user_name {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EINVAL));
        }

        // Check active user & authorization BEFORE running Argon2id or mutating any disk state (`B2`/`B4`).
        let (active_uid, active_rev, active_rec_clone) = {
            let active_user = self
                .registry
                .get_by_name(&req.user_name)
                .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;
            (
                active_user.record().uid,
                active_user.record().revision,
                active_user.record().clone(),
            )
        };
        if caller_uid != 0 && caller_uid != active_uid {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EPERM));
        }
        let Some(cowfs) = self
            .active_mounts
            .get(&req.user_name)
            .map(|m| Rc::clone(&m.cowfs))
        else {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EBUSY,
                "homed user must be active to change password atomically",
            ));
        };

        // Non-root self-service PASSWD must not alter any non-password metadata (`B2`/`B4`).
        if caller_uid != 0 {
            let new_rec = &req.signed_record.record;
            if new_rec.uid != active_rec_clone.uid
                || new_rec.gid != active_rec_clone.gid
                || new_rec.real_name != active_rec_clone.real_name
                || new_rec.home_directory != active_rec_clone.home_directory
                || new_rec.shell != active_rec_clone.shell
                || new_rec.member_of != active_rec_clone.member_of
                || new_rec.environment != active_rec_clone.environment
                || new_rec.storage != active_rec_clone.storage
                || new_rec.quota_bytes != active_rec_clone.quota_bytes
                || new_rec.pqc_pubkey_b64 != active_rec_clone.pqc_pubkey_b64
            {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(abi::Error::because(
                    Errno::EPERM,
                    "self-service homectl passwd cannot modify non-password account metadata",
                ));
            }
        }

        if req.signed_record.record.revision <= active_rev {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::from(HomedError::RollbackRejected {
                expected_min: active_rev.saturating_add(1),
                actual: req.signed_record.record.revision,
            }));
        }

        // Pre-validate signature, `privileged_hash_sha384`, Argon2id PHC bounds, immutability,
        // old password authentication, AND new password <-> new PHC hash match (`B2`).
        if let Err(e) = verify_signed_homed_record(&req.signed_record, &self.signers, true)
            .map_err(abi::Error::from)
            .and_then(|()| {
                let mut dry_reg = self.registry.clone();
                dry_reg
                    .update_active(req.signed_record.clone())
                    .map_err(abi::Error::from)
            })
            .and_then(|()| {
                let ok = self
                    .registry
                    .authenticate_password(&req.user_name, &old_pw)
                    .map_err(abi::Error::from)?;
                if !ok {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        "current password verification failed",
                    ));
                }
                verify_password_matches_privileged(&req.signed_record, &new_pw)
            })
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(e);
        }

        let expected_uuid = match &req.signed_record.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
            HomedStorage::CowfsCloud { .. } => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(abi::Error::new(Errno::EOPNOTSUPP));
            }
        };

        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{}.home", req.user_name);
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_RDWR | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;

        // Prepare offset-bounded LUKS2 keyslot + dual-header update strictly within `0..data_offset`
        // (NEVER touching encrypted CowFS payload `>= data_offset`, `B3`), verifying `old_pw`
        // against LUKS2 BEFORE modifying `~/.identity`!
        let prepared_luks: Result<(LuksGeometry, BoundedLuksIo), abi::Error> = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() || st.uid != 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    format!("{image_path} must be a root-owned regular file"),
                ));
            }
            let (geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            if geom.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed record luks_uuid",
                ));
            }
            let existing_token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&existing_token, &self.signers, false)
                .map_err(abi::Error::from)?;
            if req.signed_record.record.revision <= existing_token.record.revision {
                return Err(abi::Error::from(HomedError::RollbackRejected {
                    expected_min: existing_token.record.revision.saturating_add(1),
                    actual: req.signed_record.record.revision,
                }));
            }
            verify_identity_matches_token(&existing_token, &req.signed_record)
                .map_err(abi::Error::from)?;

            let header_and_keyslots =
                read_range_from_fd(vfs, fd, 0, geom.data_offset as usize).await?;
            let mut io = BoundedLuksIo::new(header_and_keyslots);
            change_passphrase(
                &mut io,
                &old_pw,
                &new_pw,
                &KdfParams::Argon2id {
                    time: 1,
                    memory_kib: 47_104,
                    cpus: 1,
                },
            )
            .map_err(map_luks_err)?;
            let updated_loaded = load_headers(&mut io).map_err(map_luks_err)?;
            let active_keyslots: Vec<String> = updated_loaded
                .active
                .metadata
                .keyslots
                .keys()
                .cloned()
                .collect();
            let public_token = req.signed_record.without_privileged();
            let token_val =
                encode_luks2_homed_token_for_keyslots(&public_token, &active_keyslots)
                    .map_err(abi::Error::from)?;
            write_token(&mut io, "0", token_val).map_err(map_luks_err)?;
            Ok((geom, io))
        }
        .await;

        let (geom, bounded_io) = match prepared_luks {
            Ok(pair) => pair,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(e);
            }
        };

        // Snapshot prior `~/.identity` bytes for rollback, write & durably commit `~/.identity`
        // FIRST (`identity.revision >= token.revision` is crash-safe!), and write LUKS2 headers
        // SECOND (rolling back `~/.identity` on ANY LUKS2 I/O error, `B2`).
        let prev_identity_raw = match read_identity_raw_from_cowfs(&cowfs).await {
            Ok(raw) => raw,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(e);
            }
        };
        if let Err(e) = write_identity_in_cowfs(&cowfs, &req.signed_record).await {
            let _ = vfs.close(1, fd).await;
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(e);
        }
        if let Err(luks_err) = bounded_io.commit_to_fd(vfs, fd, geom.data_offset).await {
            let _ = write_identity_raw_in_cowfs(&cowfs, &prev_identity_raw).await;
            let _ = vfs.close(1, fd).await;
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(luks_err);
        }
        let _ = vfs.close(1, fd).await;

        let rev = req.signed_record.record.revision;
        self.registry
            .update_active(req.signed_record.clone())
            .map_err(abi::Error::from)?;
        revoke_sudo_for_uid(active_uid);
        project_userdb_atomic(vfs, &self.registry).await?;
        Ok(HomedPasswdResp {
            user_name: std::mem::take(&mut req.user_name),
            revision: rev,
        })
    }

    async fn op_update(
        &mut self,
        vfs: &Vfs,
        mut req: HomedUpdateReq,
    ) -> Result<HomedUserSummary, abi::Error> {
        let user_name = req.signed_record.record.user_name.clone();
        if !valid_homed_username(&user_name) {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EINVAL));
        }

        // Reject `HOMED_IOC_UPDATE` on inactive users (`EBUSY`) so LUKS2 token revision NEVER
        // diverges ahead of encrypted `~/.identity` (`B2` anti-rollback lockout prevention!).
        let Some(active_rev) = self
            .registry
            .get_by_name(&user_name)
            .map(|u| u.record().revision)
        else {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EBUSY,
                "homed user must be active to update record atomically",
            ));
        };
        let Some(cowfs) = self
            .active_mounts
            .get(&user_name)
            .map(|m| Rc::clone(&m.cowfs))
        else {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EBUSY,
                "homed user must be active to update record atomically",
            ));
        };

        let prev_identity_raw = read_identity_raw_from_cowfs(&cowfs).await?;
        let mut updated_id = req.signed_record;
        if updated_id.privileged.is_none() {
            let prev_id =
                parse_signed_homed_record_strict(&prev_identity_raw).map_err(abi::Error::from)?;
            updated_id.privileged = prev_id.privileged;
        }

        // Pre-validate signature, `privileged_hash_sha384` (against assembled `updated_id.privileged`),
        // strictly increasing revision, and immutability on cloned registry BEFORE touching disk (`B2`).
        if let Err(e) = verify_signed_homed_record(&updated_id, &self.signers, true)
            .map_err(abi::Error::from)
            .and_then(|()| {
                if updated_id.record.revision <= active_rev {
                    return Err(abi::Error::from(HomedError::RollbackRejected {
                        expected_min: active_rev.saturating_add(1),
                        actual: updated_id.record.revision,
                    }));
                }
                let mut dry_reg = self.registry.clone();
                dry_reg
                    .update_active(updated_id.clone())
                    .map_err(abi::Error::from)
            })
        {
            zeroize_signed_record_secrets(&mut updated_id);
            return Err(e);
        }

        let expected_uuid = match &updated_id.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
            HomedStorage::CowfsCloud { .. } => {
                zeroize_signed_record_secrets(&mut updated_id);
                return Err(abi::Error::new(Errno::EOPNOTSUPP));
            }
        };

        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{user_name}.home");
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_RDWR | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;

        // Read & update ONLY the exact LUKS2 dual-header window (`2 * hdr_size`, strictly
        // `< data_offset`, e.g. `131_072` B — NEVER touching keyslots or CowFS payload, `B3`).
        let prepared_luks: Result<(LuksGeometry, BoundedLuksIo), abi::Error> = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() || st.uid != 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    format!("{image_path} must be a root-owned regular file"),
                ));
            }
            let (geom, dual_hdr_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            if geom.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed record luks_uuid",
                ));
            }
            let existing_token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&existing_token, &self.signers, false)
                .map_err(abi::Error::from)?;
            if updated_id.record.revision <= existing_token.record.revision {
                return Err(abi::Error::from(HomedError::RollbackRejected {
                    expected_min: existing_token.record.revision.saturating_add(1),
                    actual: updated_id.record.revision,
                }));
            }
            verify_identity_matches_token(&existing_token, &updated_id)
                .map_err(abi::Error::from)?;

            let active_keyslots: Vec<String> =
                loaded.active.metadata.keyslots.keys().cloned().collect();
            let public_token = updated_id.without_privileged();
            let token_val =
                encode_luks2_homed_token_for_keyslots(&public_token, &active_keyslots)
                    .map_err(abi::Error::from)?;
            let mut io = BoundedLuksIo::new(dual_hdr_bytes);
            write_token(&mut io, "0", token_val).map_err(map_luks_err)?;
            Ok((geom, io))
        }
        .await;

        let (geom, bounded_io) = match prepared_luks {
            Ok(pair) => pair,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut updated_id);
                return Err(e);
            }
        };

        // Step 1: Write + durably commit `~/.identity` FIRST (`B2`).
        if let Err(e) = write_identity_in_cowfs(&cowfs, &updated_id).await {
            let _ = vfs.close(1, fd).await;
            zeroize_signed_record_secrets(&mut updated_id);
            return Err(e);
        }
        // Step 2: Commit ONLY the exact dual-header bytes (`<= 2 * hdr_size < data_offset`) SECOND,
        // rolling back `~/.identity` on ANY LUKS2 error (`B2`/`B3`).
        if let Err(luks_err) = bounded_io.commit_to_fd(vfs, fd, geom.dual_hdr_len).await {
            let _ = write_identity_raw_in_cowfs(&cowfs, &prev_identity_raw).await;
            let _ = vfs.close(1, fd).await;
            zeroize_signed_record_secrets(&mut updated_id);
            return Err(luks_err);
        }
        let _ = vfs.close(1, fd).await;

        self.registry
            .update_active(updated_id)
            .map_err(abi::Error::from)?;
        project_userdb_atomic(vfs, &self.registry).await?;
        Ok(self
            .registry
            .get_by_name(&user_name)
            .unwrap()
            .summary())
    }

    async fn op_remove(
        &mut self,
        vfs: &Vfs,
        req: HomedRemoveReq,
    ) -> Result<HomedRemoveResp, abi::Error> {
        if !valid_homed_username(&req.user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        if self.registry.get_by_name(&req.user_name).is_some()
            || self.active_mounts.contains_key(&req.user_name)
        {
            return Err(abi::Error::because(
                Errno::EBUSY,
                "cannot remove active homed user; deactivate first",
            ));
        }
        let image_path = format!("/home/{}.home", req.user_name);
        let mut removed_storage = false;
        if req.purge_storage {
            match vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await {
                Ok(()) => removed_storage = true,
                Err(Errno::ENOENT) => {}
                Err(e) => return Err(abi::Error::from(e)),
            }
            let mount_dir = format!("/home/{}", req.user_name);
            let _ = vfs.unlinkat(1, StartAnchor::Root, &mount_dir, true).await;
        } else if let Err(e) = vfs.statat(1, StartAnchor::Root, &image_path, false).await {
            return Err(abi::Error::from(e));
        }
        Ok(HomedRemoveResp {
            user_name: req.user_name,
            removed_storage,
        })
    }

    async fn op_export(&self, vfs: &Vfs, req: HomedExportReq) -> Result<HomedExportResp, abi::Error> {
        if !valid_homed_username(&req.user_name) || !is_clean_abs_path(&req.dest_path) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        if self.active_mounts.contains_key(&req.user_name) {
            return Err(abi::Error::because(
                Errno::EBUSY,
                "deactivate homed user before exporting image",
            ));
        }
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        verify_ancestors_no_symlinks(vfs, &req.dest_path).await?;
        if let Ok(dst_st) = vfs.statat(1, StartAnchor::Root, &req.dest_path, false).await
            && !dst_st.is_file()
        {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "export destination must not be a symlink or directory",
            ));
        }
        let (parent_dir, file_name) = req
            .dest_path
            .rsplit_once('/')
            .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
        let parent_dir = if parent_dir.is_empty() { "/" } else { parent_dir };
        if file_name.is_empty() || file_name.starts_with('.') {
            return Err(abi::Error::new(Errno::EINVAL));
        }

        let src_path = format!("/home/{}.home", req.user_name);
        let src_fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &src_path,
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;
        let src_st = match vfs.fstat(1, src_fd).await {
            Ok(s) => s,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::from(e));
            }
        };
        if !src_st.is_file() || src_st.uid != 0 {
            let _ = vfs.close(1, src_fd).await;
            return Err(abi::Error::because(
                Errno::EPERM,
                format!("{src_path} must be a root-owned regular file"),
            ));
        }

        // Atomic sibling temp + fsync + rename (`H6`: never non-atomic O_TRUNC on destination).
        let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = if parent_dir == "/" {
            format!("/.{file_name}.export.{seq}.tmp")
        } else {
            format!("{parent_dir}/.{file_name}.export.{seq}.tmp")
        };
        let dst_fd = match vfs
            .openat(
                1,
                StartAnchor::Root,
                &tmp_path,
                abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
                0o600,
            )
            .await
        {
            Ok(fd) => fd,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::from(e));
            }
        };

        use sha2::{Digest as _, Sha384};
        let mut hasher = Sha384::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 65_536];
        let copy_res: Result<(), abi::Error> = async {
            loop {
                let n = vfs
                    .pread(1, src_fd, &mut buf, total)
                    .await
                    .map_err(abi::Error::from)?;
                if n == 0 {
                    break;
                }
                let mut written = 0usize;
                while written < n {
                    let w = vfs
                        .pwrite(1, dst_fd, &buf[written..n], total + written as u64)
                        .await
                        .map_err(abi::Error::from)?;
                    if w == 0 {
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    written += w;
                }
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            vfs.fsync(1, dst_fd).await.map_err(abi::Error::from)?;
            Ok(())
        }
        .await;
        let _ = vfs.close(1, src_fd).await;
        let _ = vfs.close(1, dst_fd).await;
        if let Err(e) = copy_res {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(e);
        }
        let _ = vfs
            .setattrat(
                1,
                StartAnchor::Root,
                &tmp_path,
                &SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
                false,
            )
            .await;
        if let Err(e) = vfs
            .renameat(
                1,
                StartAnchor::Root,
                &tmp_path,
                StartAnchor::Root,
                &req.dest_path,
                RenameFlags::empty(),
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(abi::Error::from(e));
        }
        let sha384 = os_image::hex(&hasher.finalize());
        Ok(HomedExportResp {
            user_name: req.user_name,
            dest_path: req.dest_path,
            bytes_written: total,
            sha384,
        })
    }

    async fn op_import(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        mut req: HomedImportReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedUserSummary, abi::Error> {
        let mut passphrase = req.passphrase.take();
        if !is_clean_abs_path(&req.src_path) {
            if let Some(ref mut pw) = passphrase {
                pw.zeroize();
            }
            return Err(abi::Error::new(Errno::EINVAL));
        }
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        verify_ancestors_no_symlinks(vfs, &req.src_path).await?;

        // Copy into an exclusive `0o600 root:root` temp file FIRST, then run ALL structural,
        // 4096-alignment, LUKS2 UUID, ML-DSA-87 signature, and collision checks strictly on the
        // copied private FD before atomic `NOREPLACE` rename (`H6`: zero TOCTOU!).
        let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = format!("/home/.import.{seq}.tmp");
        let src_fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &req.src_path,
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;
        let src_st = match vfs.fstat(1, src_fd).await {
            Ok(s) => s,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                if let Some(ref mut pw) = passphrase {
                    pw.zeroize();
                }
                return Err(abi::Error::from(e));
            }
        };
        if !src_st.is_file()
            || !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&src_st.size)
            || !src_st.size.is_multiple_of(4096)
        {
            let _ = vfs.close(1, src_fd).await;
            if let Some(ref mut pw) = passphrase {
                pw.zeroize();
            }
            return Err(abi::Error::because(
                Errno::EINVAL,
                "import source must be a 4096-aligned regular file within 4 MiB..=4 GiB",
            ));
        }

        let dst_fd = match vfs
            .openat(
                1,
                StartAnchor::Root,
                &tmp_path,
                abi::O_CREAT | abi::O_EXCL | abi::O_RDWR | abi::O_NOFOLLOW,
                0o600,
            )
            .await
        {
            Ok(fd) => fd,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                if let Some(ref mut pw) = passphrase {
                    pw.zeroize();
                }
                return Err(abi::Error::from(e));
            }
        };

        let mut total = 0u64;
        let mut buf = vec![0u8; 65_536];
        let copy_and_verify: Result<SignedHomedRecord, abi::Error> = async {
            loop {
                let n = vfs
                    .pread(1, src_fd, &mut buf, total)
                    .await
                    .map_err(abi::Error::from)?;
                if n == 0 {
                    break;
                }
                if total.saturating_add(n as u64) > HOMED_MAX_IMAGE_BYTES {
                    return Err(abi::Error::new(Errno::EFBIG));
                }
                let mut written = 0usize;
                while written < n {
                    let w = vfs
                        .pwrite(1, dst_fd, &buf[written..n], total + written as u64)
                        .await
                        .map_err(abi::Error::from)?;
                    if w == 0 {
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    written += w;
                }
                total += n as u64;
            }
            if total != src_st.size
                || !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&total)
                || !total.is_multiple_of(4096)
            {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "copied homed image size changed or is not 4096-aligned",
                ));
            }
            vfs.fsync(1, dst_fd).await.map_err(abi::Error::from)?;

            // Validate LUKS2 dual headers, UUID, ML-DSA-87 signature, storage type, and collisions
            // strictly on the copied private temp FD!
            let (geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, dst_fd, total).await?;
            let token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&token, &self.signers, false).map_err(abi::Error::from)?;
            let expected_user = &token.record.user_name;
            if !valid_homed_username(expected_user) {
                return Err(abi::Error::new(Errno::EINVAL));
            }
            match &token.record.storage {
                HomedStorage::Luks2 {
                    image_path,
                    luks_uuid,
                    ..
                } => {
                    if *luks_uuid != geom.uuid {
                        return Err(abi::Error::because(
                            Errno::EACCES,
                            "imported LUKS2 header UUID does not match signed token luks_uuid",
                        ));
                    }
                    if *image_path != format!("/home/{expected_user}.home") {
                        return Err(abi::Error::because(
                            Errno::EINVAL,
                            "imported record image_path does not match /home/<user>.home",
                        ));
                    }
                }
                HomedStorage::CowfsCloud { .. } => {
                    return Err(abi::Error::new(Errno::EOPNOTSUPP));
                }
            }
            if self.active_mounts.contains_key(expected_user)
                || self.registry.get_by_name(expected_user).is_some()
            {
                return Err(abi::Error::because(
                    Errno::EBUSY,
                    "cannot overwrite an active homed user",
                ));
            }
            let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
            self.registry
                .check_no_collisions(&token.record, &static_pw, &static_gr)
                .map_err(abi::Error::from)?;
            Ok(token)
        }
        .await;
        let _ = vfs.close(1, src_fd).await;
        let _ = vfs.close(1, dst_fd).await;

        let token = match copy_and_verify {
            Ok(tok) => tok,
            Err(e) => {
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
                if let Some(ref mut pw) = passphrase {
                    pw.zeroize();
                }
                return Err(e);
            }
        };

        let _ = vfs
            .setattrat(
                1,
                StartAnchor::Root,
                &tmp_path,
                &SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
                false,
            )
            .await;

        let user_name = token.record.user_name.clone();
        let dest_path = format!("/home/{user_name}.home");
        let rename_flags = if req.overwrite {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        if let Err(e) = vfs
            .renameat(
                1,
                StartAnchor::Root,
                &tmp_path,
                StartAnchor::Root,
                &dest_path,
                rename_flags,
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            if let Some(ref mut pw) = passphrase {
                pw.zeroize();
            }
            return Err(abi::Error::from(e));
        }

        if req.activate {
            let act = self
                .op_activate(
                    vfs,
                    dm_reg,
                    HomedActivateReq {
                        user_name,
                        passphrase,
                    },
                    clock,
                )
                .await?;
            Ok(act.user)
        } else {
            if let Some(ref mut pw) = passphrase {
                pw.zeroize();
            }
            let r = &token.record;
            Ok(HomedUserSummary {
                user_name: r.user_name.clone(),
                uid: r.uid,
                gid: r.gid,
                real_name: r.real_name.clone(),
                home_directory: r.home_directory.clone(),
                shell: r.shell.clone(),
                member_of: r.member_of.clone(),
                storage_kind: r.storage.kind_str().to_string(),
                state: HomedUserState::Inactive,
                revision: r.revision,
                signer_key_id: token.signature.signer_key_id,
            })
        }
    }

    async fn op_enroll_signer(
        &mut self,
        vfs: &Vfs,
        volatile_mode: bool,
        req: HomedEnrollSignerReq,
    ) -> Result<HomedEnrollSignerResp, abi::Error> {
        if volatile_mode {
            return Err(abi::Error::because(
                Errno::EROFS,
                "cannot enroll persistent homed signer in systemd.volatile=yes mode",
            ));
        }

        // Validate against a cloned store BEFORE persisting or mutating `self.signers` (`H4`).
        let mut trial_signers = self.signers.clone();
        let key_id = trial_signers
            .add_signer_key(&req.signer)
            .map_err(abi::Error::from)?;
        if trial_signers.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
            return Err(abi::Error::because(
                Errno::ENOSPC,
                format!(
                    "trusted homed signer count exceeds MAX_HOMED_SIGNER_PINS ({})",
                    abi::boot::MAX_HOMED_SIGNER_PINS
                ),
            ));
        }

        let json_bytes = serde_json::to_vec_pretty(&req.signer)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        if json_bytes.len() > crate::homed_seam::MAX_SIGNER_JSON_BYTES {
            return Err(abi::Error::new(Errno::EFBIG));
        }
        let sha384 = os_image::digest(&json_bytes);
        let rel_path = format!("/boot/homed-keys/{key_id}.json");
        let fname = format!("{key_id}.json");

        if let Some(ref esp) = self.esp_fs {
            if esp.is_read_only() {
                return Err(abi::Error::because(
                    Errno::EROFS,
                    "ESP is read-only; cannot enroll homed signer",
                ));
            }
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let keys_dir = match esp.lookup(&rcred, &esp.root(), "homed-keys").await {
                Ok(e) => e.handle,
                Err(Errno::ENOENT) => esp
                    .mkdir(&rcred, &esp.root(), "homed-keys", 0o755)
                    .await
                    .map_err(abi::Error::from)?
                    .handle,
                Err(e) => return Err(abi::Error::from(e)),
            };
            let existing = esp
                .read_dir(&rcred, &keys_dir)
                .await
                .map_err(abi::Error::from)?;
            let existing_json: Vec<String> = existing
                .into_iter()
                .map(|d| d.name)
                .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
                .collect();
            let already_present = existing_json.iter().any(|n| n == &fname);
            if !already_present && existing_json.len() >= abi::boot::MAX_HOMED_SIGNER_PINS {
                return Err(abi::Error::because(
                    Errno::ENOSPC,
                    format!(
                        "ESP /boot/homed-keys already contains MAX_HOMED_SIGNER_PINS ({}) keys",
                        abi::boot::MAX_HOMED_SIGNER_PINS
                    ),
                ));
            }

            let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".{key_id}.json.tmp.{seq}");
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            let (ent, open) = esp
                .create(&rcred, &keys_dir, &tmp_name, 0o644, &opts)
                .await
                .map_err(abi::Error::from)?;
            let mut off = 0u64;
            while (off as usize) < json_bytes.len() {
                let w = match esp
                    .write_at(&open, &json_bytes[off as usize..], WriteAt::Offset(off))
                    .await
                {
                    Ok(w) if w.len > 0 => w,
                    Ok(_) => {
                        let _ = esp.release(&open).await;
                        let _ = esp.unlink(&rcred, &keys_dir, &tmp_name).await;
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    Err(e) => {
                        let _ = esp.release(&open).await;
                        let _ = esp.unlink(&rcred, &keys_dir, &tmp_name).await;
                        return Err(abi::Error::from(e));
                    }
                };
                off += w.len as u64;
            }
            let _ = esp.release(&open).await;
            let _ = esp
                .setattr(
                    &rcred,
                    &ent.handle,
                    &SetAttr {
                        mode: Some(0o644),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                )
                .await;
            if let Err(e) = esp
                .rename(
                    &rcred,
                    &keys_dir,
                    &tmp_name,
                    &keys_dir,
                    &fname,
                    RenameFlags::empty(),
                )
                .await
            {
                let _ = esp.unlink(&rcred, &keys_dir, &tmp_name).await;
                return Err(abi::Error::from(e));
            }
            esp.commit_tx_group().await.map_err(abi::Error::from)?;
        } else {
            ensure_dir_0755_root_no_symlink(vfs, "/boot/homed-keys").await?;
            let existing = vfs
                .readdir(1, StartAnchor::Root, "/boot/homed-keys")
                .await
                .map_err(abi::Error::from)?;
            let existing_json: Vec<String> = existing
                .into_iter()
                .map(|d| d.name)
                .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
                .collect();
            let already_present = existing_json.iter().any(|n| n == &fname);
            if !already_present && existing_json.len() >= abi::boot::MAX_HOMED_SIGNER_PINS {
                return Err(abi::Error::because(
                    Errno::ENOSPC,
                    format!(
                        "/boot/homed-keys already contains MAX_HOMED_SIGNER_PINS ({}) keys",
                        abi::boot::MAX_HOMED_SIGNER_PINS
                    ),
                ));
            }
            write_atomic_root_file(
                vfs,
                "/boot/homed-keys",
                &fname,
                &rel_path,
                &json_bytes,
                0o644,
            )
            .await?;
        }

        // Mutate in-memory trusted signers ONLY AFTER durable ESP commit succeeded (`H4`).
        self.signers = trial_signers;
        Ok(HomedEnrollSignerResp {
            key_id,
            path: rel_path,
            sha384,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vfs::{FsId, memfs::MemFs};

    fn make_test_signer(seed_byte: u8, revoked: bool) -> abi::homed::HomedSignerKey {
        let seed = ml_dsa::B32::from([seed_byte; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        abi::homed::HomedSignerKey {
            key_id,
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some(format!("signer-{seed_byte}")),
            revoked,
        }
    }

    #[test]
    fn b3_bounded_luks_io_rejects_reads_seeks_and_writes_past_limit() {
        let mut io = BoundedLuksIo::new(vec![0xAAu8; 131_072]);
        assert_eq!(io.limit(), 131_072);

        // Seek past limit MUST fail (cannot reach payload at `data_offset` = 1 MiB!).
        assert!(io.seek(SeekFrom::Start(131_073)).is_err());
        assert!(io.seek(SeekFrom::Start(1_048_576)).is_err());

        // Write crossing limit MUST fail without mutating buffer or pending batches.
        io.seek(SeekFrom::Start(131_068)).unwrap();
        assert!(io.write(&[0x55; 8]).is_err());
        assert!(io.pending.is_empty());

        // Valid write inside dual-header window succeeds and batches cleanly on flush().
        io.seek(SeekFrom::Start(4096)).unwrap();
        assert_eq!(io.write(&[0x11, 0x22, 0x33, 0x44]).unwrap(), 4);
        io.flush().unwrap();
        assert_eq!(io.flushed_batches.len(), 1);
        assert_eq!(io.flushed_batches[0][0].0, 4096);
        assert_eq!(io.flushed_batches[0][0].1, vec![0x11, 0x22, 0x33, 0x44]);

        // Reading at limit returns 0 (EOF), never past limit.
        io.seek(SeekFrom::Start(131_072)).unwrap();
        let mut tmp = [0u8; 16];
        assert_eq!(io.read(&mut tmp).unwrap(), 0);
    }

    #[test]
    fn h5_load_base_etc_homed_keys_reads_immutable_base_skips_revoked_and_fails_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mem = Rc::new(MemFs::new(
                FsId("mem:base-etc-h5".into()),
                912,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cred = Cred::root();
            cred.umask = 0;
            let etc = mem.mkdir(&cred, &mem.root(), "etc", 0o755).await.unwrap().handle;
            let base_etc = OverlayLayer {
                fs: Rc::clone(&mem) as Rc<dyn Filesystem>,
                root: etc.clone(),
                label: "base:/etc".into(),
            };

            // Missing `/etc/os/homed-keys` returns Ok(0).
            let mut ctl = NativeHomedController::default();
            assert_eq!(ctl.load_base_etc_homed_keys(&base_etc).await.unwrap(), 0);

            // Active + revoked keys in base `/etc/os/homed-keys`: active loaded, revoked skipped!
            let os_dir = mem.mkdir(&cred, &etc, "os", 0o755).await.unwrap().handle;
            let keys_dir = mem
                .mkdir(&cred, &os_dir, "homed-keys", 0o755)
                .await
                .unwrap()
                .handle;
            let active_s = make_test_signer(0x11, false);
            let revoked_s = make_test_signer(0x22, true);
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);
            for (fname, val) in [
                ("01-active.json", serde_json::to_vec(&active_s).unwrap()),
                ("02-revoked.json", serde_json::to_vec(&revoked_s).unwrap()),
            ] {
                let (_, oh) = mem.create(&cred, &keys_dir, fname, 0o644, &wo).await.unwrap();
                mem.write_at(&oh, &val, WriteAt::Offset(0)).await.unwrap();
                mem.release(&oh).await.unwrap();
            }
            let loaded = ctl
                .load_base_etc_homed_keys(&base_etc)
                .await
                .expect("revoked key must be skipped cleanly");
            assert_eq!(loaded, 1);
            assert!(ctl.signers.is_trusted(&active_s.key_id));
            assert!(!ctl.signers.is_trusted(&revoked_s.key_id));

            // Corrupt JSON entry MUST fail closed!
            let (_, oh) = mem
                .create(&cred, &keys_dir, "03-corrupt.json", 0o644, &wo)
                .await
                .unwrap();
            mem.write_at(&oh, b"{not-json", WriteAt::Offset(0))
                .await
                .unwrap();
            mem.release(&oh).await.unwrap();
            let err = ctl
                .load_base_etc_homed_keys(&base_etc)
                .await
                .expect_err("corrupt JSON must fail closed");
            assert!(err.contains("03-corrupt.json"), "err={err}");
            mem.unlink(&cred, &keys_dir, "03-corrupt.json")
                .await
                .unwrap();

            // Symlink entry inside `/etc/os/homed-keys` MUST fail closed!
            mem.symlink(&cred, &keys_dir, "04-link.json", "/tmp/evil.json")
                .await
                .unwrap();
            let err = ctl
                .load_base_etc_homed_keys(&base_etc)
                .await
                .expect_err("symlink key file must fail closed");
            assert!(err.contains("symlink") || err.contains("regular file"), "err={err}");
        }));
    }

    #[test]
    fn m19_homed_ioctl_arg_accepts_null_and_string() {
        assert_eq!(decode_ioctl_arg_bytes(&Value::Null).unwrap().as_slice(), b"{}");
        assert_eq!(
            decode_ioctl_arg_bytes(&Value::String("{\"user_name\":\"alice\"}".into()))
                .unwrap()
                .as_slice(),
            b"{\"user_name\":\"alice\"}"
        );
    }
}
