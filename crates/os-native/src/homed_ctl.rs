//! Native `/dev/homed-ctl` (`0x5457_0501..=0x5457_050b`) controller managing portable
//! `ML-DSA-87`-signed `systemd-homed` accounts (`60001..=60513`), local LUKS2 `<user>.home`
//! encrypted RW `os-cowfs` volumes over `DmCryptBlockBacking`, and atomic `/run/systemd/userdb`
//! projections (Phase 4 #135).

use crate::homed_seam::{
    HomedError, HomedRegistry, TrustedHomedSignerStore, parse_signed_homed_record_strict,
    verify_identity_matches_token, verify_signed_homed_record,
};
use abi::Errno;
use abi::contract::mount_flags;
use abi::fs::{OpenOptions, SetAttr, WriteAt};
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
use os_kernel::accounts::{GroupEntry, PasswdEntry, parse_group, parse_passwd};
use os_cowfs::{
    BlockStore, CowFs, CowFsConfig, CowFsOpenMode, DmCryptBlockBacking, VolumeId, WriterMode,
    format_block_store, open_block_store,
};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{
    FormatOptions, change_passphrase, format_to_writer, open_from_reader, read_tokens, write_token,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use vfs::drivers::dmcrypt::DmCryptRegistry;
use abi::fs::Access;
use vfs::{Cred, Filesystem, FsType, MountBacking, MountFlags, MountId, RenameFlags, StartAnchor, Vfs};
use zeroize::{Zeroize, Zeroizing};

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/homed-ctl`.
pub const HOMED_CTL_RDEV: &str = "homed-ctl";
/// Maximum serialized JSON payload accepted on `/dev/homed-ctl` ioctls (256 KiB).
pub const MAX_HOMED_IOCTL_BYTES: usize = 256 * 1024;
/// LUKS2 metadata area size (64 KiB) accommodating the ~7 KiB `ML-DSA-87` signed header token.
pub const HOMED_LUKS_HDR_SIZE: u64 = 65_536;
/// Compact LUKS2 data offset (`1 MiB`) used for local `<user>.home` images `< 32 MiB`.
const HOMED_COMPACT_DATA_OFFSET: u64 = 1024 * 1024;
/// Maximum LUKS2 header + keyslots window buffered for metadata/token/KDF operations (16 MiB).
const MAX_LUKS_HEADER_WINDOW: usize = 16 * 1024 * 1024;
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
        if let Some(obj) = self.0.as_object_mut() {
            for key in ["passphrase", "old_passphrase", "new_passphrase"] {
                if let Some(Value::String(s)) = obj.get_mut(key) {
                    s.zeroize();
                }
            }
            if let Some(sr) = obj.get_mut("signed_record").and_then(Value::as_object_mut)
                && let Some(priv_obj) = sr.get_mut("privileged").and_then(Value::as_object_mut)
                && let Some(arr) = priv_obj.get_mut("hashed_password").and_then(Value::as_array_mut)
            {
                for item in arr {
                    if let Value::String(s) = item {
                        s.zeroize();
                    }
                }
            }
        }
    }
}

/// Encode a secret-free LUKS2 header token matching browser↔native portability (`#1315`).
pub fn encode_luks2_homed_token(signed: &SignedHomedRecord) -> Result<Value, HomedError> {
    if signed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    signed.validate().map_err(HomedError::InvalidRecord)?;
    Ok(json!({
        "type": HOMED_RECORD_FORMAT,
        "keyslots": ["0"],
        "record": signed.record,
        "signature": signed.signature,
    }))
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

async fn read_luks_header_window(vfs: &Vfs, image_path: &str) -> Result<Vec<u8>, abi::Error> {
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
    let st = match vfs.fstat(1, fd).await {
        Ok(s) => s,
        Err(e) => {
            let _ = vfs.close(1, fd).await;
            return Err(abi::Error::from(e));
        }
    };
    if !st.is_file() {
        let _ = vfs.close(1, fd).await;
        return Err(abi::Error::because(
            Errno::EINVAL,
            format!("{image_path} must be a regular file"),
        ));
    }
    let want = usize::try_from(st.size)
        .unwrap_or(MAX_LUKS_HEADER_WINDOW)
        .min(MAX_LUKS_HEADER_WINDOW);
    let mut out = vec![0u8; want];
    let mut off = 0usize;
    while off < want {
        match vfs.pread(1, fd, &mut out[off..], off as u64).await {
            Ok(0) => {
                out.truncate(off);
                break;
            }
            Ok(n) => off += n,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = vfs.close(1, fd).await;
    Ok(out)
}

async fn write_luks_header_window(
    vfs: &Vfs,
    image_path: &str,
    header_bytes: &[u8],
) -> Result<(), abi::Error> {
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            image_path,
            abi::O_RDWR | abi::O_NOFOLLOW,
            0,
        )
        .await
        .map_err(abi::Error::from)?;
    let mut off = 0usize;
    while off < header_bytes.len() {
        match vfs.pwrite(1, fd, &header_bytes[off..], off as u64).await {
            Ok(0) => {
                let _ = vfs.close(1, fd).await;
                return Err(abi::Error::new(Errno::EIO));
            }
            Ok(n) => off += n,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = vfs.fsync(1, fd).await;
    let _ = vfs.close(1, fd).await;
    Ok(())
}

async fn write_identity_in_cowfs(cowfs: &DmCowFs, signed: &SignedHomedRecord) -> Result<(), abi::Error> {
    let bytes = serde_json::to_vec_pretty(signed)
        .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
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

async fn read_identity_from_cowfs(cowfs: &DmCowFs) -> Result<SignedHomedRecord, abi::Error> {
    let rcred = Cred::root();
    let ent = cowfs
        .lookup(&rcred, &cowfs.root(), HOMED_IDENTITY_FILENAME)
        .await
        .map_err(abi::Error::from)?;
    if ent.metadata.file_type != abi::fs::FileType::File {
        return Err(abi::Error::because(
            Errno::EACCES,
            "~/.identity must be a regular file",
        ));
    }
    if ent.metadata.uid != 0 {
        return Err(abi::Error::because(
            Errno::EACCES,
            "~/.identity must be owned by root",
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
    let mut buf = vec![0u8; 65_536];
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
    parse_signed_homed_record_strict(&raw).map_err(abi::Error::from)
}

impl NativeHomedController {
    /// Load trusted `ML-DSA-87` signers from immutable RO `/etc/os/homed-keys/*.json` (ignoring
    /// `ENOENT`, rejecting symlinks/non-regular files).
    pub async fn load_etc_homed_keys(&mut self, vfs: &Vfs) -> Result<usize, String> {
        let dir = "/etc/os/homed-keys";
        let entries = match vfs.readdir(1, StartAnchor::Root, dir).await {
            Ok(e) => e,
            Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(0),
            Err(e) => return Err(format!("readdir {dir}: {e:?}")),
        };
        let mut names: Vec<String> = entries
            .into_iter()
            .map(|d| d.name)
            .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
            .collect();
        names.sort();
        let mut loaded = 0usize;
        for name in names {
            let path = format!("{dir}/{name}");
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    &path,
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .map_err(|e| format!("open {path}: {e:?}"))?;
            let st = vfs.fstat(1, fd).await;
            let mut raw = Vec::new();
            let read_res = async {
                let st = st?;
                if !st.is_file() {
                    return Err(Errno::EINVAL);
                }
                if st.size > crate::homed_seam::MAX_SIGNER_JSON_BYTES as u64 {
                    return Err(Errno::EFBIG);
                }
                let mut off = 0u64;
                let mut buf = vec![0u8; 8192];
                loop {
                    let n = vfs.pread(1, fd, &mut buf, off).await?;
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    off += n as u64;
                }
                Ok(())
            }
            .await;
            let _ = vfs.close(1, fd).await;
            read_res.map_err(|e| format!("read {path}: {e:?}"))?;
            match self.signers.add_signer_json(&raw) {
                Ok(_) => loaded += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(format!("invalid {path}: {e}")),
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

        let arg_bytes = Zeroizing::new(
            serde_json::to_vec(&arg_guard.0).map_err(|_| abi::Error::new(Errno::EINVAL))?,
        );
        if arg_bytes.len() > MAX_HOMED_IOCTL_BYTES {
            return Err(abi::Error::new(Errno::EFBIG));
        }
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
                let img_path = format!("/home/{}.home", req.user_name);
                let token = self.read_verified_token_from_image(vfs, &img_path).await?;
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
                let resp = self.op_passwd(vfs, caller_uid, req).await?;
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
                let resp = self.op_enroll_signer(vfs, req).await?;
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
        let hdr = read_luks_header_window(vfs, image_path).await?;
        let mut cur = Cursor::new(hdr.as_slice());
        let tokens = read_tokens(&mut cur).map_err(map_luks_err)?;
        let signed_token = decode_luks2_homed_token(&tokens).map_err(abi::Error::from)?;
        verify_signed_homed_record(&signed_token, &self.signers, false)
            .map_err(abi::Error::from)?;
        Ok(signed_token)
    }

    async fn op_create(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        req: HomedCreateReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedUserSummary, abi::Error> {
        let passphrase = Zeroizing::new(
            req.passphrase
                .as_deref()
                .ok_or_else(|| {
                    abi::Error::because(Errno::EINVAL, "passphrase required for homed create")
                })?
                .as_bytes()
                .to_vec(),
        );
        if passphrase.is_empty() {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "passphrase must not be empty",
            ));
        }

        verify_signed_homed_record(&req.signed_record, &self.signers, true)
            .map_err(abi::Error::from)?;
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
            return Err(abi::Error::because(
                Errno::EINVAL,
                "image_size_bytes must be 4096-aligned within 4 MiB..=4 GiB",
            ));
        }
        let user_name = req.signed_record.record.user_name.clone();
        let uid = req.signed_record.record.uid;
        let gid = req.signed_record.record.gid;

        // Validate `/home` is a real root-owned directory.
        let home_st = vfs
            .statat(1, StartAnchor::Root, "/home", false)
            .await
            .map_err(abi::Error::from)?;
        if !home_st.is_dir() || home_st.uid != 0 {
            return Err(abi::Error::because(
                Errno::EPERM,
                "/home must be a root-owned directory",
            ));
        }

        let public_token = req.signed_record.without_privileged();
        let token_val = encode_luks2_homed_token(&public_token).map_err(abi::Error::from)?;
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
                    req.signed_record,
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
        req: HomedActivateReq,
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
                .as_deref()
                .ok_or_else(|| {
                    abi::Error::because(Errno::EINVAL, "passphrase required to activate homed user")
                })?
                .as_bytes()
                .to_vec(),
        );
        let image_path = format!("/home/{}.home", req.user_name);
        let token = self.read_verified_token_from_image(vfs, &image_path).await?;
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
        let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
        self.registry
            .check_no_collisions(&token.record, &static_pw, &static_gr)
            .map_err(abi::Error::from)?;

        let hdr = read_luks_header_window(vfs, &image_path).await?;
        let mut cur = Cursor::new(hdr.as_slice());
        let unlocked =
            open_from_reader(&mut cur, &passphrase, &KdfLimits::default()).map_err(map_luks_err)?;
        if unlocked.info.uuid != expected_uuid {
            return Err(abi::Error::because(
                Errno::EACCES,
                "LUKS2 container UUID does not match signed token luks_uuid",
            ));
        }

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
        let backing_file = vfs.get_file(1, fd).map_err(abi::Error::from)?;
        let _ = vfs.close(1, fd).await;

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
            {
                let _ = cowfs.close_clean().await;
                return Err(abi::Error::from(e));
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
        let _ = project_userdb_atomic(vfs, &self.registry).await;
        Ok(HomedDeactivateResp {
            user_name: user_name.to_string(),
            deactivated: true,
        })
    }

    async fn op_passwd(
        &mut self,
        vfs: &Vfs,
        caller_uid: u32,
        req: HomedPasswdReq,
    ) -> Result<HomedPasswdResp, abi::Error> {
        if !valid_homed_username(&req.user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        let old_pw = Zeroizing::new(req.old_passphrase.into_bytes());
        let new_pw = Zeroizing::new(req.new_passphrase.into_bytes());
        if new_pw.is_empty() {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "new passphrase must not be empty",
            ));
        }
        if req.signed_record.record.user_name != req.user_name {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        verify_signed_homed_record(&req.signed_record, &self.signers, true)
            .map_err(abi::Error::from)?;

        let active_user = self
            .registry
            .get_by_name(&req.user_name)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;
        if caller_uid != 0 {
            if caller_uid != active_user.record().uid {
                return Err(abi::Error::new(Errno::EPERM));
            }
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
        }
        if req.signed_record.record.revision <= active_user.record().revision {
            return Err(abi::Error::from(HomedError::RollbackRejected {
                expected_min: active_user.record().revision.saturating_add(1),
                actual: req.signed_record.record.revision,
            }));
        }

        let image_path = format!("/home/{}.home", req.user_name);
        let mut hdr = read_luks_header_window(vfs, &image_path).await?;
        let public_token = req.signed_record.without_privileged();
        let token_val = encode_luks2_homed_token(&public_token).map_err(abi::Error::from)?;
        {
            let mut cur = Cursor::new(hdr.as_mut_slice());
            change_passphrase(
                &mut cur,
                &old_pw,
                &new_pw,
                &KdfParams::Argon2id {
                    time: 1,
                    memory_kib: 47_104,
                    cpus: 1,
                },
            )
            .map_err(map_luks_err)?;
            write_token(&mut cur, "0", token_val).map_err(map_luks_err)?;
        }
        write_luks_header_window(vfs, &image_path, &hdr).await?;

        if let Some(m) = self.active_mounts.get(&req.user_name) {
            write_identity_in_cowfs(&m.cowfs, &req.signed_record).await?;
        }
        let rev = req.signed_record.record.revision;
        self.registry
            .update_active(req.signed_record)
            .map_err(abi::Error::from)?;
        project_userdb_atomic(vfs, &self.registry).await?;
        Ok(HomedPasswdResp {
            user_name: req.user_name,
            revision: rev,
        })
    }

    async fn op_update(
        &mut self,
        vfs: &Vfs,
        req: HomedUpdateReq,
    ) -> Result<HomedUserSummary, abi::Error> {
        verify_signed_homed_record(&req.signed_record, &self.signers, false)
            .map_err(abi::Error::from)?;
        let user_name = req.signed_record.record.user_name.clone();
        let image_path = format!("/home/{user_name}.home");

        let existing_token = self.read_verified_token_from_image(vfs, &image_path).await?;
        if req.signed_record.record.revision <= existing_token.record.revision {
            return Err(abi::Error::from(HomedError::RollbackRejected {
                expected_min: existing_token.record.revision.saturating_add(1),
                actual: req.signed_record.record.revision,
            }));
        }
        verify_identity_matches_token(&existing_token, &req.signed_record)
            .map_err(abi::Error::from)?;

        let mut hdr = read_luks_header_window(vfs, &image_path).await?;
        let public_token = req.signed_record.without_privileged();
        let token_val = encode_luks2_homed_token(&public_token).map_err(abi::Error::from)?;
        {
            let mut cur = Cursor::new(hdr.as_mut_slice());
            write_token(&mut cur, "0", token_val).map_err(map_luks_err)?;
        }
        write_luks_header_window(vfs, &image_path, &hdr).await?;

        if let Some(m) = self.active_mounts.get(&user_name) {
            let mut updated_id = req.signed_record.clone();
            if updated_id.privileged.is_none() {
                let prev_id = read_identity_from_cowfs(&m.cowfs).await?;
                updated_id.privileged = prev_id.privileged;
            }
            write_identity_in_cowfs(&m.cowfs, &updated_id).await?;
            self.registry
                .update_active(updated_id)
                .map_err(abi::Error::from)?;
            project_userdb_atomic(vfs, &self.registry).await?;
            Ok(self
                .registry
                .get_by_name(&user_name)
                .unwrap()
                .summary())
        } else {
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
        let dst_fd = match vfs
            .openat(
                1,
                StartAnchor::Root,
                &req.dest_path,
                abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC | abi::O_NOFOLLOW,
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
            let _ = vfs.fsync(1, dst_fd).await;
            Ok(())
        }
        .await;
        let _ = vfs.close(1, src_fd).await;
        let _ = vfs.close(1, dst_fd).await;
        copy_res?;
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
        req: HomedImportReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedUserSummary, abi::Error> {
        if !is_clean_abs_path(&req.src_path) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        // Verify LUKS2 token signature BEFORE copying untrusted image into `/home`.
        let token = self
            .read_verified_token_from_image(vfs, &req.src_path)
            .await?;
        let user_name = token.record.user_name.clone();
        if self.active_mounts.contains_key(&user_name) {
            return Err(abi::Error::because(
                Errno::EBUSY,
                "cannot overwrite an active homed user",
            ));
        }
        let dest_path = format!("/home/{user_name}.home");
        if !req.overwrite && vfs.statat(1, StartAnchor::Root, &dest_path, false).await.is_ok() {
            return Err(abi::Error::new(Errno::EEXIST));
        }

        let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = format!("/home/.{user_name}.home.import.{seq}");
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
                total += n as u64;
            }
            let _ = vfs.fsync(1, dst_fd).await;
            Ok(())
        }
        .await;
        let _ = vfs.close(1, src_fd).await;
        let _ = vfs.close(1, dst_fd).await;
        if let Err(e) = copy_res {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(e);
        }
        if let Err(e) = vfs
            .renameat(
                1,
                StartAnchor::Root,
                &tmp_path,
                StartAnchor::Root,
                &dest_path,
                RenameFlags::empty(),
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(abi::Error::from(e));
        }

        if req.activate {
            let act = self
                .op_activate(
                    vfs,
                    dm_reg,
                    HomedActivateReq {
                        user_name,
                        passphrase: req.passphrase,
                    },
                    clock,
                )
                .await?;
            Ok(act.user)
        } else {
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
        req: HomedEnrollSignerReq,
    ) -> Result<HomedEnrollSignerResp, abi::Error> {
        let key_id = self
            .signers
            .add_signer_key(&req.signer)
            .map_err(abi::Error::from)?;
        let json_bytes = serde_json::to_vec_pretty(&req.signer)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        let sha384 = os_image::digest(&json_bytes);
        let rel_path = format!("/boot/homed-keys/{key_id}.json");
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
            let fname = format!("{key_id}.json");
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
            write_atomic_root_file(
                vfs,
                "/boot/homed-keys",
                &format!("{key_id}.json"),
                &rel_path,
                &json_bytes,
                0o644,
            )
            .await?;
        }
        Ok(HomedEnrollSignerResp {
            key_id,
            path: rel_path,
            sha384,
        })
    }
}
