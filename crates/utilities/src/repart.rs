#![forbid(unsafe_code)]
//! `systemd-repart` CLI applet — declarative `/usr/lib/repart.d/*.conf` provisioning for both
//! logical `os-cowfs` volumes (`COWFS_IOC_REPART_{LIST,GROW}` + `COWFS_IOC_MKFS` + LUKS2
//! `Encrypt=key-file|pqc`) and raw UEFI GPT block images (`--image FILE`, `cowfs::gpt::GptDisk` +
//! `SliceBlockBacking` + `BlockStore::grow_to`) (Phase 5 #136).
//!
//! `Encrypt=tpm2` (and `tpm2+*`) fails closed with `abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC`
//! (`EOPNOTSUPP`) until Phase 6 native TPM2 integration.

use crate::bless_boot::{JsonMode, abi_err_io, errno_io};
use crate::systemd_creds::{load_recipient_public_key, write_file_atomic_mode};
use abi::Errno;
use abi::boot::DEV_MAPPER_CONTROL;
use abi::contract::{cowfs_ioctl, dm_ioctl};
use abi::fs::Timespec;
use abi::repart::{
    COWFS_IOC_REPART_GROW, COWFS_IOC_REPART_LIST, REPART_SEARCH_DIRS, RepartCopyFiles,
    RepartDefinition, RepartEncryptMode, RepartFormat, RepartPartitionType, align_up_sector,
    is_repart_masked, parse_repart_bytes, parse_repart_conf,
};
use abi::volume::{CowfsInfoResp, CowfsMkfsReq, RepartGrowReq, RepartGrowResp, RepartListResp, RepartVolumeInfo};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cowfs::block_store::{format_block_store, open_block_store};
use cowfs::fs::{CowFs, CowFsConfig, CowFsOpenMode};
use cowfs::gpt::{
    GPT_ALIGN_BYTES, GPT_ATTR_FACTORY_RESET, GptDisk, GptGuid, GptPartitionSpec, GptPlanAction,
    SliceBlockBacking,
};
use cowtree::{VolumeId, WriterMode};
use os_luks2::kdf::KdfParams;
use os_luks2::{FormatOptions, UnlockedVolume, format_to_writer, is_luks2, read_tokens};
use pqc_auth::creds::seal_luks2_pqc_token;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};
use vfs::{Cred, Filesystem as _};
use zeroize::{Zeroize as _, Zeroizing};

pub const REPART_LUKS2_TOKEN_TYPE: &str = "os-repart";
pub const DEFAULT_VOLUME_DIR: &str = "/var/lib/os/volumes";
pub const DEFAULT_BOOT_VOLUME_DIR: &str = "/boot/volumes";
pub const DEFAULT_KEY_STORAGE_DIR: &str = "/var/lib/os/repart";
pub const MIN_ENCRYPTED_VOLUME_BYTES: u64 = 4 * 1024 * 1024;
const MAX_VBLK_SCAN: u32 = 16;

pub const USAGE: &str = "\
Usage: systemd-repart [OPTIONS]

Declaratively create, role-tag, encrypt (key-file|pqc), and grow logical os-cowfs volumes
or raw UEFI GPT disk images from /usr/lib/repart.d/*.conf.

Options:
  --definitions=DIR        override repart.d definition directory
  --root=DIR               prefix directory for CopyFiles= sources (default: /)
  --image=FILE             operate on a raw UEFI GPT disk image instead of logical volumes
  --size=auto|BYTES        target disk size for --image (e.g. auto, 32M, 1G)
  --empty=MODE             raw image policy: refuse|allow|require|force|create (default: allow)
  --dry-run[=yes|no]       compute and print plan without mutating disk or volumes
  --factory-reset=yes|no   only process FactoryReset=yes definitions (default: no)
  --key-file=PATH          explicit keyfile for Encrypt=key-file
  --host-key=PATH          explicit host ML-KEM-1024 public/private key JSON for Encrypt=pqc
  --key-dir=DIR            credstore directory for Encrypt=pqc and generated keyfiles
  --volume-dir=DIR         backing directory for logical encrypted LUKS2 volumes
  --json[=pretty|short]    emit structured JSON plan/results
  -h, --help               display this help and exit";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyMode {
    Refuse,
    Allow,
    Require,
    Force,
    Create,
}

impl EmptyMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "refuse" => Ok(Self::Refuse),
            "allow" => Ok(Self::Allow),
            "require" => Ok(Self::Require),
            "force" => Ok(Self::Force),
            "create" => Ok(Self::Create),
            other => Err(format!(
                "invalid --empty '{other}' (expected refuse|allow|require|force|create)"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RepartCliOptions {
    pub definitions_dir: Option<PathBuf>,
    pub root_dir: PathBuf,
    pub image_path: Option<PathBuf>,
    pub image_size: Option<u64>,
    pub image_size_auto: bool,
    pub empty_mode: EmptyMode,
    pub dry_run: bool,
    pub factory_reset_only: bool,
    pub key_file: Option<PathBuf>,
    pub host_key: Option<PathBuf>,
    pub key_dir: Option<PathBuf>,
    pub volume_dir: Option<PathBuf>,
    pub json: JsonMode,
}

impl Default for RepartCliOptions {
    fn default() -> Self {
        Self {
            definitions_dir: None,
            root_dir: PathBuf::from("/"),
            image_path: None,
            image_size: None,
            image_size_auto: false,
            empty_mode: EmptyMode::Allow,
            dry_run: false,
            factory_reset_only: false,
            key_file: None,
            host_key: None,
            key_dir: None,
            volume_dir: None,
            json: JsonMode::Off,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RepartReportEntry {
    pub filename: String,
    pub partition_type: String,
    pub label: String,
    pub uuid: String,
    pub format: String,
    pub encrypt: String,
    pub factory_reset: bool,
    pub action: String,
    pub old_size_bytes: u64,
    pub new_size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RepartReport {
    pub mode: String,
    pub dry_run: bool,
    pub changed: bool,
    pub entries: Vec<RepartReportEntry>,
}

pub trait RepartVolumeBackend {
    fn uid(&self) -> io::Result<u32>;
    fn list_volumes(&mut self) -> io::Result<RepartListResp>;
    fn mkfs_volume(&mut self, req: &CowfsMkfsReq) -> io::Result<CowfsInfoResp>;
    fn grow_volume(&mut self, req: &RepartGrowReq) -> io::Result<RepartGrowResp>;
    #[allow(clippy::too_many_arguments)]
    fn format_encrypted_cowfs(
        &mut self,
        backing_file: &fs::File,
        backing_path: &str,
        mapper_name: &str,
        unlocked: &UnlockedVolume,
        data_size: u64,
        mkfs_req: &CowfsMkfsReq,
        grow_req: &RepartGrowReq,
    ) -> io::Result<()>;
    fn populate_logical_copy_files(
        &mut self,
        volume_id: &str,
        root_dir: &Path,
        copy_files: &[RepartCopyFiles],
    ) -> io::Result<()>;
}

struct OsRepartVolumeBackend;

impl OsRepartVolumeBackend {
    fn call_one(call: abi::Call) -> io::Result<Value> {
        let mut reply = os_posix::batch(&[call])?;
        reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)
    }

    fn open_fd(path: &str, flags: u32) -> io::Result<u32> {
        let val = Self::call_one(abi::Call::Open {
            path: path.to_owned(),
            flags,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        })?;
        val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| errno_io(Errno::EIO, "invalid descriptor"))
    }

    fn close_fd(fd: u32) {
        let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
    }

    fn open_any_vblk(writable: bool) -> io::Result<u32> {
        let flags = if writable {
            abi::O_RDWR | abi::O_NOFOLLOW
        } else {
            abi::O_RDONLY | abi::O_NOFOLLOW
        };
        for idx in 0..MAX_VBLK_SCAN {
            let path = format!("/dev/vd{idx}");
            let Ok(val) = Self::call_one(abi::Call::Open {
                path,
                flags,
                mode: 0,
                size: None,
                sha256: None,
                version: None,
            }) else {
                continue;
            };
            let Some(fd) = val["fd"].as_u64().and_then(|n| u32::try_from(n).ok()) else {
                continue;
            };
            let stat = serde_json::from_value::<abi::Stat>(val["stat"].clone());
            if stat.is_ok_and(|st| {
                st.is_device()
                    && st
                        .rdev
                        .as_deref()
                        .is_some_and(|r| r.starts_with("vblk:"))
            }) {
                return Ok(fd);
            }
            Self::close_fd(fd);
        }
        Err(errno_io(
            Errno::ENODEV,
            "no /dev/vdN volume device available",
        ))
    }
}

impl RepartVolumeBackend for OsRepartVolumeBackend {
    fn uid(&self) -> io::Result<u32> {
        let val = Self::call_one(abi::Call::Getcreds)?;
        let creds: abi::Creds =
            serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))?;
        Ok(creds.uid)
    }

    fn list_volumes(&mut self) -> io::Result<RepartListResp> {
        let fd = Self::open_any_vblk(false)?;
        let res = Self::call_one(abi::Call::Ioctl {
            fd: fd.into(),
            request: COWFS_IOC_REPART_LIST,
            arg: json!({}),
        });
        Self::close_fd(fd);
        let val = res?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }

    fn mkfs_volume(&mut self, req: &CowfsMkfsReq) -> io::Result<CowfsInfoResp> {
        let fd = Self::open_any_vblk(true)?;
        let arg = serde_json::to_value(req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let res = Self::call_one(abi::Call::Ioctl {
            fd: fd.into(),
            request: cowfs_ioctl::COWFS_IOC_MKFS,
            arg,
        });
        Self::close_fd(fd);
        let val = res?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }

    fn grow_volume(&mut self, req: &RepartGrowReq) -> io::Result<RepartGrowResp> {
        let fd = Self::open_any_vblk(true)?;
        let arg = serde_json::to_value(req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let res = Self::call_one(abi::Call::Ioctl {
            fd: fd.into(),
            request: COWFS_IOC_REPART_GROW,
            arg,
        });
        Self::close_fd(fd);
        let val = res?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn format_encrypted_cowfs(
        &mut self,
        backing_file: &fs::File,
        backing_path: &str,
        mapper_name: &str,
        unlocked: &UnlockedVolume,
        data_size: u64,
        mkfs_req: &CowfsMkfsReq,
        grow_req: &RepartGrowReq,
    ) -> io::Result<()> {
        #[cfg(unix)]
        use std::os::fd::AsRawFd as _;
        #[cfg(target_os = "wasi")]
        use std::os::wasi::io::AsRawFd as _;

        #[cfg(any(unix, target_os = "wasi"))]
        let backing_fd = u32::try_from(backing_file.as_raw_fd())
            .map_err(|_| errno_io(Errno::EBADF, "invalid backing fd"))?;
        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = (backing_file, backing_path, mapper_name, unlocked, data_size, mkfs_req, grow_req);
            return Ok(());
        }

        let ctl_fd = match Self::open_fd(DEV_MAPPER_CONTROL, abi::O_RDWR) {
            Ok(fd) => fd,
            Err(e) if os_posix::errno_of(&e) == Some(Errno::ENOENT) => {
                // Host/test environment without kernel dm-crypt: LUKS2 container is still formatted.
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let key_bits = u16::try_from(unlocked.info.key_bits)
            .map_err(|_| errno_io(Errno::EINVAL, "invalid key_bits"))?;
        let mut req = dm_ioctl::DmCreateRequest {
            name: mapper_name.to_owned(),
            backing_fd,
            backing_path: backing_path.to_owned(),
            cipher: unlocked.info.cipher.clone(),
            key_bits,
            kdf: unlocked.info.kdf.clone(),
            volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            sector_size: unlocked.info.sector_size,
            data_offset: unlocked.info.data_offset,
            data_size,
            iv_tweak: unlocked.info.iv_tweak,
            read_only: false,
            uuid: unlocked.info.uuid.clone(),
            label: unlocked.info.label.clone(),
        };
        let arg_res = serde_json::to_value(&req);
        req.volume_key_b64.zeroize();
        let arg = arg_res.map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let create_res = Self::call_one(abi::Call::Ioctl {
            fd: ctl_fd.into(),
            request: dm_ioctl::DM_DEV_CREATE,
            arg,
        });
        Self::close_fd(ctl_fd);
        create_res?;

        let dm_path = format!("/dev/mapper/{mapper_name}");
        let fmt_res = (|| -> io::Result<()> {
            let dm_fd = Self::open_fd(&dm_path, abi::O_RDWR | abi::O_NOFOLLOW)?;
            let mk_arg = serde_json::to_value(mkfs_req)
                .map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
            let mk_res = Self::call_one(abi::Call::Ioctl {
                fd: dm_fd.into(),
                request: cowfs_ioctl::COWFS_IOC_MKFS,
                arg: mk_arg,
            });
            if mk_res.is_ok() {
                let gr_arg = serde_json::to_value(grow_req)
                    .map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
                let _ = Self::call_one(abi::Call::Ioctl {
                    fd: dm_fd.into(),
                    request: COWFS_IOC_REPART_GROW,
                    arg: gr_arg,
                });
            }
            Self::close_fd(dm_fd);
            mk_res.map(|_| ())
        })();

        if let Ok(rm_fd) = Self::open_fd(DEV_MAPPER_CONTROL, abi::O_RDWR) {
            let rm_arg = serde_json::to_value(dm_ioctl::DmRemoveRequest {
                name: mapper_name.to_owned(),
            })
            .unwrap_or(Value::Null);
            let _ = Self::call_one(abi::Call::Ioctl {
                fd: rm_fd.into(),
                request: dm_ioctl::DM_DEV_REMOVE,
                arg: rm_arg,
            });
            Self::close_fd(rm_fd);
        }
        fmt_res
    }

    fn populate_logical_copy_files(
        &mut self,
        volume_id: &str,
        root_dir: &Path,
        copy_files: &[RepartCopyFiles],
    ) -> io::Result<()> {
        if copy_files.is_empty() {
            return Ok(());
        }
        let mount_dir = format!("/run/repart/{volume_id}");
        fs::create_dir_all(&mount_dir)?;
        let source = format!("cowfs:volume:{volume_id}");
        os_posix::mount(
            Some(Path::new(&source)),
            Path::new(&mount_dir),
            Some("cowfs"),
            0,
            None,
        )?;
        let copy_res = (|| -> io::Result<()> {
            for cf in copy_files {
                let src = join_under_root(root_dir, &cf.source);
                let rel_dst = cf.target.as_deref().unwrap_or(&cf.source);
                let dst = join_under_root(Path::new(&mount_dir), rel_dst);
                copy_tree_recursive(&src, &dst)?;
            }
            Ok(())
        })();
        let _ = os_posix::umount(Path::new(&mount_dir));
        let _ = fs::remove_dir(&mount_dir);
        copy_res
    }
}

fn join_under_root(root: &Path, abs_path: &str) -> PathBuf {
    let trimmed = abs_path.trim_start_matches('/');
    if trimmed.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed)
    }
}

fn copy_tree_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_tree_recursive(&child_src, &child_dst)?;
        }
        Ok(())
    } else if meta.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = fs::read(src)?;
        fs::write(dst, bytes)?;
        Ok(())
    } else {
        Ok(())
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn parse_bool_flag(flag: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean '{other}' for {flag} (expected yes|no)"
        )),
    }
}

fn take_val(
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

pub enum RepartAction {
    Help(String),
    Run(RepartCliOptions),
}

pub fn parse_args(args: &[String]) -> Result<RepartAction, (String, i32)> {
    const PROG: &str = "systemd-repart";
    let mut opts = RepartCliOptions::default();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => return Ok(RepartAction::Help(USAGE.to_owned())),
            "--definitions" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.definitions_dir = Some(PathBuf::from(v));
            }
            "--root" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.root_dir = PathBuf::from(v);
            }
            "--image" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.image_path = Some(PathBuf::from(v));
            }
            "--size" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                if v.eq_ignore_ascii_case("auto") {
                    opts.image_size_auto = true;
                    opts.image_size = None;
                } else {
                    let sz = parse_repart_bytes(&v)
                        .map_err(|e| (format!("{PROG}: --size: {e}"), 2))?;
                    if sz == 0 {
                        return Err((format!("{PROG}: --size must be > 0"), 2));
                    }
                    opts.image_size = Some(sz);
                    opts.image_size_auto = false;
                }
            }
            "--empty" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.empty_mode =
                    EmptyMode::parse(&v).map_err(|e| (format!("{PROG}: {e}"), 2))?;
            }
            "--dry-run" => {
                opts.dry_run = match inline {
                    Some(v) => parse_bool_flag("--dry-run", v)
                        .map_err(|e| (format!("{PROG}: {e}"), 2))?,
                    None => true,
                };
            }
            "--factory-reset" => {
                opts.factory_reset_only = match inline {
                    Some(v) => parse_bool_flag("--factory-reset", v)
                        .map_err(|e| (format!("{PROG}: {e}"), 2))?,
                    None => true,
                };
            }
            "--key-file" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.key_file = Some(PathBuf::from(v));
            }
            "--host-key" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.host_key = Some(PathBuf::from(v));
            }
            "--key-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.key_dir = Some(PathBuf::from(v));
            }
            "--volume-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.volume_dir = Some(PathBuf::from(v));
            }
            "--json" => {
                opts.json = match inline.unwrap_or("pretty") {
                    "pretty" => JsonMode::Pretty,
                    "short" => JsonMode::Short,
                    "off" => JsonMode::Off,
                    other => {
                        return Err((
                            format!("{PROG}: invalid --json mode '{other}' (expected pretty|short|off)"),
                            2,
                        ));
                    }
                };
            }
            other if other.starts_with('-') => {
                return Err((format!("{PROG}: unsupported option '{other}'"), 2));
            }
            pos => {
                if opts.image_path.is_some() {
                    return Err((
                        format!("{PROG}: unexpected extra positional argument '{pos}'"),
                        2,
                    ));
                }
                opts.image_path = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    Ok(RepartAction::Run(opts))
}

/// Discover, override, mask, parse, and validate `*.conf` definitions from `definitions_dir`
/// (or standard precedence-ordered `REPART_SEARCH_DIRS`).
pub fn load_repart_definitions(
    definitions_dir: Option<&Path>,
    factory_reset_only: bool,
) -> Result<Vec<RepartDefinition>, (String, i32)> {
    let dirs: Vec<PathBuf> = match definitions_dir {
        Some(dir) => vec![dir.to_path_buf()],
        None => REPART_SEARCH_DIRS.iter().map(PathBuf::from).collect(),
    };

    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    let mut defs: Vec<RepartDefinition> = Vec::new();

    for dir in &dirs {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err((
                    format!("systemd-repart: read_dir {}: {e}", dir.display()),
                    1,
                ));
            }
        };
        let mut names: Vec<(String, PathBuf)> = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".conf") && !name.starts_with('.') {
                names.push((name, entry.path()));
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));

        for (fname, path) in names {
            if !seen_files.insert(fname.clone()) {
                // Higher-precedence directory already defined or masked this filename.
                continue;
            }
            let text = fs::read_to_string(&path).map_err(|e| {
                (
                    format!("systemd-repart: read {}: {e}", path.display()),
                    1,
                )
            })?;
            if is_repart_masked(&text) {
                continue;
            }
            let def = parse_repart_conf(Some(&fname), &text).map_err(|e| {
                (
                    format!("systemd-repart: {}: {e}", path.display()),
                    1,
                )
            })?;
            // Explicitly fail closed on Encrypt=tpm2 with Phase-5 diagnostic before touching anything!
            if let Err(err) = def.ensure_supported() {
                let detail = err
                    .detail
                    .as_deref()
                    .unwrap_or(abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC);
                return Err((
                    format!("systemd-repart: {}: {detail} (EOPNOTSUPP)", path.display()),
                    1,
                ));
            }
            if factory_reset_only && !def.factory_reset {
                continue;
            }
            defs.push(def);
        }
    }

    defs.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.filename.cmp(&b.filename))
    });
    Ok(defs)
}

fn derive_repart_uuid(def: &RepartDefinition) -> String {
    if let Some(ref u) = def.uuid {
        return u.clone();
    }
    let ns = GptGuid::from_efi_bytes(def.partition_type.dps_type_guid_bytes());
    let tag = format!(
        "os-repart:{}:{}:{}",
        def.partition_type.as_str(),
        def.label.as_deref().unwrap_or(""),
        def.filename.as_deref().unwrap_or("")
    );
    GptGuid::derive_deterministic(&ns, tag.as_bytes()).to_uuid_string()
}

fn effective_label(def: &RepartDefinition) -> String {
    def.label
        .clone()
        .unwrap_or_else(|| format!("os-{}", def.partition_type.as_str()))
}

fn sanitize_filename_token(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.starts_with('.') {
        "repart-vol".to_owned()
    } else {
        out
    }
}

fn read_or_create_keyfile(
    def: &RepartDefinition,
    label: &str,
    opts: &RepartCliOptions,
) -> Result<(Zeroizing<Vec<u8>>, PathBuf), String> {
    if let Some(ref explicit) = opts.key_file {
        let bytes = Zeroizing::new(
            fs::read(explicit)
                .map_err(|e| format!("read --key-file {}: {e}", explicit.display()))?,
        );
        if bytes.is_empty() {
            return Err(format!("keyfile '{}' is empty", explicit.display()));
        }
        return Ok((bytes, explicit.clone()));
    }
    let safe = sanitize_filename_token(label);
    let system_kf = PathBuf::from("/etc/cryptsetup-keys.d").join(format!("{safe}.key"));
    if system_kf.is_file() {
        let bytes = Zeroizing::new(
            fs::read(&system_kf)
                .map_err(|e| format!("read {}: {e}", system_kf.display()))?,
        );
        if !bytes.is_empty() {
            return Ok((bytes, system_kf));
        }
    }
    let key_store_dir = opts
        .key_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_STORAGE_DIR));
    let auto_kf = key_store_dir.join(format!("{safe}-{}.key", def.partition_type.as_str()));
    if auto_kf.is_file() {
        let bytes = Zeroizing::new(
            fs::read(&auto_kf).map_err(|e| format!("read {}: {e}", auto_kf.display()))?,
        );
        if !bytes.is_empty() {
            return Ok((bytes, auto_kf));
        }
    }
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    getrandom::fill(&mut secret).map_err(|e| format!("getrandom keyfile: {e}"))?;
    write_file_atomic_mode(&auto_kf, &secret, 0o600)
        .map_err(|e| format!("write generated keyfile {}: {e}", auto_kf.display()))?;
    Ok((secret, auto_kf))
}

fn build_luks2_format_options(
    def: &RepartDefinition,
    label: &str,
    uuid: &str,
    device_size: u64,
    opts: &RepartCliOptions,
) -> Result<(Zeroizing<Vec<u8>>, FormatOptions), String> {
    let mut initial_tokens: BTreeMap<String, Value> = BTreeMap::new();
    let repart_token = json!({
        "type": REPART_LUKS2_TOKEN_TYPE,
        "keyslots": [],
        "repart_type": def.partition_type.as_str(),
        "repart_uuid": uuid,
        "label": label,
        "factory_reset": def.factory_reset,
        "encrypt": def.encrypt.as_str(),
    });

    let passphrase = match def.encrypt {
        RepartEncryptMode::KeyFile => {
            let (secret, _kf_path) = read_or_create_keyfile(def, label, opts)?;
            initial_tokens.insert("0".to_owned(), repart_token);
            secret
        }
        RepartEncryptMode::Pqc => {
            let pub_key = load_recipient_public_key(opts.host_key.as_deref(), opts.key_dir.as_deref())?;
            let mut pass = Zeroizing::new(vec![0u8; 32]);
            getrandom::fill(&mut pass).map_err(|e| format!("getrandom PQC passphrase: {e}"))?;
            let pqc_token = seal_luks2_pqc_token(
                pub_key.encapsulation_key(),
                "0",
                &pass,
                Some(label),
                current_unix_secs(),
            )
            .map_err(|e| format!("seal LUKS2 PQC token: {e}"))?;
            initial_tokens.insert("0".to_owned(), pqc_token);
            initial_tokens.insert("1".to_owned(), repart_token);
            pass
        }
        RepartEncryptMode::Tpm2 => {
            return Err(abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC.to_owned());
        }
        RepartEncryptMode::Off => {
            return Err("internal error: build_luks2_format_options called with Encrypt=off".into());
        }
    };

    let kdf = KdfParams::Pbkdf2 {
        hash: "sha512".to_owned(),
        iterations: 1_000,
    };
    let fmt_opts = FormatOptions {
        label: label.chars().take(47).collect(),
        subsystem: "systemd-repart".to_owned(),
        uuid: Some(uuid.to_owned()),
        hdr_size: Some(32_768),
        initial_tokens,
        kdf,
        device_size: Some(device_size),
        ..Default::default()
    };
    Ok((passphrase, fmt_opts))
}

fn find_matching_logical_volume<'a>(
    volumes: &'a [RepartVolumeInfo],
    def: &RepartDefinition,
    derived_uuid: &str,
) -> Option<&'a RepartVolumeInfo> {
    if let Some(ref explicit_uuid) = def.uuid
        && let Some(v) = volumes
            .iter()
            .find(|v| v.repart_uuid.as_deref() == Some(explicit_uuid.as_str()) || v.volume == *explicit_uuid)
    {
        return Some(v);
    }
    if let Some(v) = volumes
        .iter()
        .find(|v| v.repart_uuid.as_deref() == Some(derived_uuid) || v.volume == derived_uuid)
    {
        return Some(v);
    }
    volumes.iter().find(|v| {
        let type_matches = v.repart_type == Some(def.partition_type)
            || (v.repart_type.is_none()
                && def.partition_type.volume_role().is_some()
                && v.role == def.partition_type.volume_role());
        if !type_matches {
            return false;
        }
        match def.label.as_deref() {
            Some(want_label) => v.label.as_deref() == Some(want_label),
            None => true,
        }
    })
}

fn encrypted_backing_path(def: &RepartDefinition, label: &str, opts: &RepartCliOptions) -> PathBuf {
    let dir = opts.volume_dir.clone().unwrap_or_else(|| {
        if def.partition_type == RepartPartitionType::Var {
            PathBuf::from(DEFAULT_BOOT_VOLUME_DIR)
        } else {
            PathBuf::from(DEFAULT_VOLUME_DIR)
        }
    });
    dir.join(format!("{}.img", sanitize_filename_token(label)))
}

fn inspect_luks2_repart_token(path: &Path) -> Option<(String, String, u64)> {
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if !is_luks2(&mut f).ok()? {
        return None;
    }
    let tokens = read_tokens(&mut f).ok()?;
    for tok in tokens.values() {
        if tok.get("type").and_then(Value::as_str) == Some(REPART_LUKS2_TOKEN_TYPE) {
            let rtype = tok
                .get("repart_type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let ruuid = tok
                .get("repart_uuid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            return Some((rtype, ruuid, len));
        }
    }
    None
}

fn run_logical_mode(
    defs: &[RepartDefinition],
    opts: &RepartCliOptions,
    backend: &mut impl RepartVolumeBackend,
) -> Result<RepartReport, String> {
    if !opts.dry_run && opts.volume_dir.is_none() {
        let uid = backend
            .uid()
            .map_err(|e| format!("failed to query process uid: {e}"))?;
        if uid != 0 {
            return Err("root privileges required (run with sudo or --dry-run)".to_owned());
        }
    }

    let existing_list = match backend.list_volumes() {
        Ok(list) => list.volumes,
        Err(e) if defs.iter().all(|d| d.encrypt != RepartEncryptMode::Off) => {
            let _ = e;
            Vec::new()
        }
        Err(e) => return Err(format!("COWFS_IOC_REPART_LIST failed: {e}")),
    };

    let mut report_entries = Vec::new();
    let mut changed = false;

    for def in defs {
        let label = effective_label(def);
        let uuid = derive_repart_uuid(def);
        let fname = def
            .filename
            .clone()
            .unwrap_or_else(|| format!("{}.conf", def.partition_type.as_str()));

        match def.encrypt {
            RepartEncryptMode::Off => {
                let min_target = align_up_sector(def.size_min_bytes.unwrap_or(0))
                    .map_err(|e| format!("{fname}: {e}"))?;
                if let Some(existing) = find_matching_logical_volume(&existing_list, def, &uuid) {
                    let old_size = existing.size_bytes;
                    let needs_grow = def.grow_file_system && min_target > old_size;
                    let new_size = if needs_grow { min_target } else { old_size };
                    let action = if needs_grow { "grow" } else { "unchanged" };
                    if needs_grow {
                        changed = true;
                        if !opts.dry_run {
                            let req = RepartGrowReq {
                                volume: Some(existing.volume.clone()),
                                new_size_bytes: new_size,
                                repart_type: Some(def.partition_type),
                                repart_uuid: Some(
                                    existing.repart_uuid.clone().unwrap_or_else(|| uuid.clone()),
                                ),
                                factory_reset: Some(def.factory_reset),
                            };
                            req.validate()?;
                            backend
                                .grow_volume(&req)
                                .map_err(|e| format!("{fname}: COWFS_IOC_REPART_GROW: {e}"))?;
                        }
                    }
                    report_entries.push(RepartReportEntry {
                        filename: fname,
                        partition_type: def.partition_type.as_str().to_owned(),
                        label: existing.label.clone().unwrap_or(label),
                        uuid: existing.repart_uuid.clone().unwrap_or(uuid),
                        format: def.format.as_str().to_owned(),
                        encrypt: def.encrypt.as_str().to_owned(),
                        factory_reset: def.factory_reset,
                        action: action.to_owned(),
                        old_size_bytes: old_size,
                        new_size_bytes: new_size,
                        target: Some(format!("volume:{}", existing.volume)),
                    });
                } else {
                    changed = true;
                    let target_size = min_target.max(4096);
                    if !opts.dry_run {
                        let mk_req = CowfsMkfsReq {
                            force: false,
                            label: Some(label.clone()),
                            volume: Some(uuid.clone()),
                            role: def.partition_type.volume_role(),
                            repart_factory_reset: Some(def.factory_reset),
                        };
                        backend
                            .mkfs_volume(&mk_req)
                            .map_err(|e| format!("{fname}: COWFS_IOC_MKFS: {e}"))?;
                        let grow_req = RepartGrowReq {
                            volume: Some(uuid.clone()),
                            new_size_bytes: target_size,
                            repart_type: Some(def.partition_type),
                            repart_uuid: Some(uuid.clone()),
                            factory_reset: Some(def.factory_reset),
                        };
                        grow_req.validate()?;
                        backend
                            .grow_volume(&grow_req)
                            .map_err(|e| format!("{fname}: COWFS_IOC_REPART_GROW: {e}"))?;
                        backend
                            .populate_logical_copy_files(&uuid, &opts.root_dir, &def.copy_files)
                            .map_err(|e| format!("{fname}: CopyFiles: {e}"))?;
                    }
                    report_entries.push(RepartReportEntry {
                        filename: fname,
                        partition_type: def.partition_type.as_str().to_owned(),
                        label,
                        uuid: uuid.clone(),
                        format: def.format.as_str().to_owned(),
                        encrypt: def.encrypt.as_str().to_owned(),
                        factory_reset: def.factory_reset,
                        action: "create".to_owned(),
                        old_size_bytes: 0,
                        new_size_bytes: target_size,
                        target: Some(format!("volume:{uuid}")),
                    });
                }
            }
            RepartEncryptMode::KeyFile | RepartEncryptMode::Pqc => {
                let img_path = encrypted_backing_path(def, &label, opts);
                let target_bytes = align_up_sector(
                    def.size_min_bytes
                        .unwrap_or(MIN_ENCRYPTED_VOLUME_BYTES)
                        .max(MIN_ENCRYPTED_VOLUME_BYTES),
                )
                .map_err(|e| format!("{fname}: {e}"))?;

                if let Some((_tok_type, tok_uuid, cur_len)) = inspect_luks2_repart_token(&img_path)
                {
                    let needs_grow = def.grow_file_system && target_bytes > cur_len;
                    let new_len = if needs_grow { target_bytes } else { cur_len };
                    if needs_grow {
                        changed = true;
                        if !opts.dry_run {
                            let f = OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&img_path)
                                .map_err(|e| format!("open {}: {e}", img_path.display()))?;
                            f.set_len(new_len)
                                .map_err(|e| format!("grow {}: {e}", img_path.display()))?;
                            f.sync_all()
                                .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
                        }
                    }
                    report_entries.push(RepartReportEntry {
                        filename: fname,
                        partition_type: def.partition_type.as_str().to_owned(),
                        label,
                        uuid: if tok_uuid.is_empty() { uuid } else { tok_uuid },
                        format: def.format.as_str().to_owned(),
                        encrypt: def.encrypt.as_str().to_owned(),
                        factory_reset: def.factory_reset,
                        action: if needs_grow { "grow" } else { "unchanged" }.to_owned(),
                        old_size_bytes: cur_len,
                        new_size_bytes: new_len,
                        target: Some(img_path.display().to_string()),
                    });
                } else {
                    changed = true;
                    if !opts.dry_run {
                        if let Some(parent) = img_path.parent() {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                        }
                        let (passphrase, fmt_opts) =
                            build_luks2_format_options(def, &label, &uuid, target_bytes, opts)?;
                        let mut file = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create_new(true)
                            .open(&img_path)
                            .map_err(|e| format!("create {}: {e}", img_path.display()))?;
                        if let Err(e) = file.set_len(target_bytes) {
                            drop(file);
                            let _ = fs::remove_file(&img_path);
                            return Err(format!("allocate {}: {e}", img_path.display()));
                        }
                        let unlocked = match format_to_writer(&mut file, &passphrase, &fmt_opts) {
                            Ok(u) => u,
                            Err(e) => {
                                drop(file);
                                let _ = fs::remove_file(&img_path);
                                return Err(format!("LUKS2 format {}: {e}", img_path.display()));
                            }
                        };
                        file.sync_all()
                            .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
                        if def.format == RepartFormat::Cowfs {
                            let data_size = target_bytes.saturating_sub(unlocked.info.data_offset);
                            let mapper = format!(
                                "repart-{}",
                                uuid.chars().take(12).collect::<String>()
                            );
                            let mk_req = CowfsMkfsReq {
                                force: true,
                                label: Some(label.clone()),
                                volume: None,
                                role: def.partition_type.volume_role(),
                                repart_factory_reset: Some(def.factory_reset),
                            };
                            let gr_req = RepartGrowReq {
                                volume: None,
                                new_size_bytes: data_size.max(4096),
                                repart_type: Some(def.partition_type),
                                repart_uuid: Some(uuid.clone()),
                                factory_reset: Some(def.factory_reset),
                            };
                            backend
                                .format_encrypted_cowfs(
                                    &file,
                                    &img_path.to_string_lossy(),
                                    &mapper,
                                    &unlocked,
                                    data_size,
                                    &mk_req,
                                    &gr_req,
                                )
                                .map_err(|e| {
                                    format!("format encrypted cowfs {}: {e}", img_path.display())
                                })?;
                        }
                    }
                    report_entries.push(RepartReportEntry {
                        filename: fname,
                        partition_type: def.partition_type.as_str().to_owned(),
                        label,
                        uuid,
                        format: def.format.as_str().to_owned(),
                        encrypt: def.encrypt.as_str().to_owned(),
                        factory_reset: def.factory_reset,
                        action: "create".to_owned(),
                        old_size_bytes: 0,
                        new_size_bytes: target_bytes,
                        target: Some(img_path.display().to_string()),
                    });
                }
            }
            RepartEncryptMode::Tpm2 => {
                return Err(abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC.to_owned());
            }
        }
    }

    Ok(RepartReport {
        mode: "logical".to_owned(),
        dry_run: opts.dry_run,
        changed,
        entries: report_entries,
    })
}

fn align_up_mib(bytes: u64) -> u64 {
    let rem = bytes % GPT_ALIGN_BYTES;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(GPT_ALIGN_BYTES - rem)
    }
}

fn compute_auto_image_size(defs: &[RepartDefinition]) -> u64 {
    let mut sum = 4 * GPT_ALIGN_BYTES; // primary + backup GPT headers & alignment slack
    for def in defs {
        let min_b = def.size_min_bytes.unwrap_or(if def.encrypt != RepartEncryptMode::Off {
            MIN_ENCRYPTED_VOLUME_BYTES
        } else {
            2 * GPT_ALIGN_BYTES
        });
        let pad = def.padding_min_bytes.unwrap_or(0);
        sum = sum.saturating_add(align_up_mib(min_b.max(GPT_ALIGN_BYTES) + pad));
    }
    align_up_mib(sum.max(8 * GPT_ALIGN_BYTES))
}

fn format_cowfs_on_gpt_partition(
    file: &mut fs::File,
    start_byte: u64,
    end_byte: u64,
    def: &RepartDefinition,
    label: &str,
    uuid: &str,
) -> Result<(), String> {
    let slice_len = end_byte.saturating_sub(start_byte);
    let buf = vec![0u8; slice_len as usize];
    let backing = Rc::new(
        SliceBlockBacking::new(io::Cursor::new(buf), 0, slice_len, 4096, false)
            .map_err(|e| format!("slice backing: {e:?}"))?,
    );
    let vol_id = VolumeId(uuid.to_owned());
    let now = Timespec {
        sec: current_unix_secs(),
        nsec: 0,
    };
    futures::executor::block_on(async {
        let store = Rc::new(
            format_block_store(Rc::clone(&backing), vol_id.clone())
                .await
                .map_err(|e| format!("format_block_store: {e:?}"))?,
        );
        let role_str = def.partition_type.volume_role().map(|r| r.as_str());
        CowFs::format_volume_with_role(
            store.as_ref(),
            store.as_ref(),
            vol_id.clone(),
            0,
            0,
            0o755,
            now,
            Some(label),
            role_str,
        )
        .await
        .map_err(|e| format!("CowFs::format_volume_with_role: {e:?}"))?;
        let fs = CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            vol_id,
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(Rc::new(move || now)),
        )
        .await
        .map_err(|e| format!("CowFs::open: {e:?}"))?;
        fs.set_repart_type(def.partition_type.as_str())
            .await
            .map_err(|e| format!("set_repart_type: {e:?}"))?;
        fs.set_repart_uuid(uuid)
            .await
            .map_err(|e| format!("set_repart_uuid: {e:?}"))?;
        fs.set_repart_factory_reset(def.factory_reset)
            .await
            .map_err(|e| format!("set_repart_factory_reset: {e:?}"))?;
        fs.set_repart_size_bytes(slice_len)
            .await
            .map_err(|e| format!("set_repart_size_bytes: {e:?}"))?;
        let _ = fs.sync_fs(&Cred::root()).await;
        Ok::<(), String>(())
    })?;
    let slice = Rc::try_unwrap(backing)
        .map_err(|_| "internal error: backing still referenced".to_owned())?;
    let buf = slice.into_inner().into_inner();
    file.seek(SeekFrom::Start(start_byte))
        .map_err(|e| format!("seek partition start: {e}"))?;
    file.write_all(&buf)
        .map_err(|e| format!("write cowfs partition: {e}"))?;
    Ok(())
}

fn grow_cowfs_on_gpt_partition(
    file: &mut fs::File,
    start_byte: u64,
    end_byte: u64,
) -> Result<(), String> {
    let slice_len = end_byte.saturating_sub(start_byte);
    let mut buf = vec![0u8; slice_len as usize];
    file.seek(SeekFrom::Start(start_byte))
        .map_err(|e| format!("seek partition start: {e}"))?;
    io::Read::read_exact(file, &mut buf).map_err(|e| format!("read partition: {e}"))?;
    let backing = Rc::new(
        SliceBlockBacking::new(io::Cursor::new(buf), 0, slice_len, 4096, false)
            .map_err(|e| format!("slice backing: {e:?}"))?,
    );
    let now = Timespec {
        sec: current_unix_secs(),
        nsec: 0,
    };
    futures::executor::block_on(async {
        let store = Rc::new(
            open_block_store(Rc::clone(&backing))
                .await
                .map_err(|e| format!("open_block_store: {e:?}"))?,
        );
        store
            .grow_to(slice_len)
            .await
            .map_err(|e| format!("BlockStore::grow_to: {e:?}"))?;
        let vol_id = store.volume_id();
        let fs = CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            vol_id,
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(Rc::new(move || now)),
        )
        .await
        .map_err(|e| format!("CowFs::open: {e:?}"))?;
        fs.set_repart_size_bytes(slice_len)
            .await
            .map_err(|e| format!("set_repart_size_bytes: {e:?}"))?;
        let _ = fs.sync_fs(&Cred::root()).await;
        Ok::<(), String>(())
    })?;
    let slice = Rc::try_unwrap(backing)
        .map_err(|_| "internal error: backing still referenced".to_owned())?;
    let buf = slice.into_inner().into_inner();
    file.seek(SeekFrom::Start(start_byte))
        .map_err(|e| format!("seek partition start: {e}"))?;
    file.write_all(&buf)
        .map_err(|e| format!("write grown cowfs partition: {e}"))?;
    Ok(())
}

fn format_luks2_on_gpt_partition(
    file: &mut fs::File,
    start_byte: u64,
    end_byte: u64,
    def: &RepartDefinition,
    label: &str,
    uuid: &str,
    opts: &RepartCliOptions,
) -> Result<(), String> {
    let slice_len = end_byte.saturating_sub(start_byte);
    let (passphrase, fmt_opts) = build_luks2_format_options(def, label, uuid, slice_len, opts)?;
    let mut slice = SliceBlockBacking::new(file, start_byte, end_byte, 4096, false)
        .map_err(|e| format!("partition slice: {e:?}"))?;
    format_to_writer(&mut slice, &passphrase, &fmt_opts)
        .map_err(|e| format!("LUKS2 format GPT partition: {e}"))?;
    Ok(())
}

fn run_gpt_image_mode(
    img_path: &Path,
    defs: &[RepartDefinition],
    opts: &RepartCliOptions,
) -> Result<RepartReport, String> {
    let exists = img_path.exists();
    let existing_len = if exists {
        fs::metadata(img_path)
            .map_err(|e| format!("stat {}: {e}", img_path.display()))?
            .len()
    } else {
        0
    };

    let auto_size = compute_auto_image_size(defs);
    let target_disk_size = if let Some(explicit) = opts.image_size {
        align_up_mib(explicit.max(existing_len))
    } else if existing_len > 0 {
        existing_len
    } else {
        auto_size
    };

    let (mut disk, mut file_opt) = if !exists {
        if !matches!(
            opts.empty_mode,
            EmptyMode::Create | EmptyMode::Allow | EmptyMode::Force | EmptyMode::Require
        ) {
            return Err(format!(
                "image '{}' does not exist and --empty=refuse",
                img_path.display()
            ));
        }
        let disk_guid =
            GptGuid::derive_deterministic(&GptGuid::ZERO, img_path.to_string_lossy().as_bytes());
        let d = GptDisk::create_empty(target_disk_size, disk_guid)
            .map_err(|e| format!("create GPT disk: {e:?}"))?;
        let f = if opts.dry_run {
            None
        } else {
            if let Some(parent) = img_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(img_path)
                .map_err(|e| format!("create {}: {e}", img_path.display()))?;
            f.set_len(target_disk_size)
                .map_err(|e| format!("size {}: {e}", img_path.display()))?;
            Some(f)
        };
        (d, f)
    } else {
        let mut f = OpenOptions::new()
            .read(true)
            .write(!opts.dry_run)
            .open(img_path)
            .map_err(|e| format!("open {}: {e}", img_path.display()))?;
        let mut d = match GptDisk::open(&mut f) {
            Ok(existing) => {
                if opts.empty_mode == EmptyMode::Require {
                    return Err(format!(
                        "image '{}' already contains a GPT partition table (--empty=require)",
                        img_path.display()
                    ));
                }
                if opts.empty_mode == EmptyMode::Force {
                    let disk_guid = GptGuid::derive_deterministic(
                        &GptGuid::ZERO,
                        img_path.to_string_lossy().as_bytes(),
                    );
                    GptDisk::create_empty(target_disk_size, disk_guid)
                        .map_err(|e| format!("recreate GPT disk: {e:?}"))?
                } else {
                    existing
                }
            }
            Err(_) => {
                if opts.empty_mode == EmptyMode::Refuse {
                    return Err(format!(
                        "image '{}' has no valid GPT table and --empty=refuse",
                        img_path.display()
                    ));
                }
                let disk_guid = GptGuid::derive_deterministic(
                    &GptGuid::ZERO,
                    img_path.to_string_lossy().as_bytes(),
                );
                GptDisk::create_empty(target_disk_size, disk_guid)
                    .map_err(|e| format!("init GPT disk: {e:?}"))?
            }
        };
        if target_disk_size > d.disk_size_bytes() {
            d.grow_disk(target_disk_size)
                .map_err(|e| format!("grow GPT disk: {e:?}"))?;
            if !opts.dry_run {
                f.set_len(target_disk_size)
                    .map_err(|e| format!("resize {}: {e}", img_path.display()))?;
            }
        }
        (d, if opts.dry_run { None } else { Some(f) })
    };

    let mut specs = Vec::with_capacity(defs.len());
    for def in defs {
        let type_guid = GptGuid::from_efi_bytes(def.partition_type.dps_type_guid_bytes());
        let unique_uuid = derive_repart_uuid(def);
        let unique_guid =
            GptGuid::parse(&unique_uuid).map_err(|e| format!("parse GUID {unique_uuid}: {e:?}"))?;
        let label = effective_label(def);
        let mut spec = GptPartitionSpec::new(type_guid, label);
        spec.unique_guid = Some(unique_guid);
        spec.size_min_bytes = def.size_min_bytes.or_else(|| {
            (def.encrypt != RepartEncryptMode::Off).then_some(MIN_ENCRYPTED_VOLUME_BYTES)
        });
        spec.size_max_bytes = def.size_max_bytes;
        spec.weight = def.weight;
        spec.padding_min_bytes = def.padding_min_bytes;
        spec.grow_filesystem = def.grow_file_system;
        if def.factory_reset {
            spec.attributes |= GPT_ATTR_FACTORY_RESET;
        }
        specs.push(spec);
    }

    let plan = if opts.dry_run {
        disk.plan_partitions(&specs)
            .map_err(|e| format!("GPT plan failed: {e:?}"))?
    } else {
        disk.plan_and_apply_partitions(&specs)
            .map_err(|e| format!("GPT apply failed: {e:?}"))?
    };

    let mut changed = false;
    if let Some(ref mut f) = file_opt {
        let needs_table_write = disk.needs_backup_relocation()
            || !exists
            || plan.iter().any(|p| p.action != GptPlanAction::Unchanged);
        if needs_table_write {
            disk.write_to(f)
                .map_err(|e| format!("write GPT headers: {e:?}"))?;
        }
    }

    let mut entries = Vec::with_capacity(plan.len());
    for (idx, p) in plan.iter().enumerate() {
        let def = &defs[idx];
        let fname = def
            .filename
            .clone()
            .unwrap_or_else(|| format!("{}.conf", def.partition_type.as_str()));
        let label = effective_label(def);
        let uuid = p.partition.unique_guid.to_uuid_string();
        let action_str = match p.action {
            GptPlanAction::Unchanged => "unchanged",
            GptPlanAction::Grow => "grow",
            GptPlanAction::Create => "create",
        };
        if p.action != GptPlanAction::Unchanged {
            changed = true;
        }

        if let Some(ref mut f) = file_opt {
            match p.action {
                GptPlanAction::Create => match def.encrypt {
                    RepartEncryptMode::Off => {
                        if def.format == RepartFormat::Cowfs {
                            format_cowfs_on_gpt_partition(
                                f,
                                p.partition.start_byte(),
                                p.partition.end_byte(),
                                def,
                                &label,
                                &uuid,
                            )?;
                        }
                    }
                    RepartEncryptMode::KeyFile | RepartEncryptMode::Pqc => {
                        format_luks2_on_gpt_partition(
                            f,
                            p.partition.start_byte(),
                            p.partition.end_byte(),
                            def,
                            &label,
                            &uuid,
                            opts,
                        )?;
                    }
                    RepartEncryptMode::Tpm2 => {
                        return Err(abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC.to_owned());
                    }
                },
                GptPlanAction::Grow => {
                    if def.encrypt == RepartEncryptMode::Off
                        && def.format == RepartFormat::Cowfs
                        && def.grow_file_system
                    {
                        grow_cowfs_on_gpt_partition(
                            f,
                            p.partition.start_byte(),
                            p.partition.end_byte(),
                        )?;
                    }
                }
                GptPlanAction::Unchanged => {}
            }
        }

        entries.push(RepartReportEntry {
            filename: fname,
            partition_type: def.partition_type.as_str().to_owned(),
            label,
            uuid,
            format: def.format.as_str().to_owned(),
            encrypt: def.encrypt.as_str().to_owned(),
            factory_reset: def.factory_reset,
            action: action_str.to_owned(),
            old_size_bytes: p.old_byte_len.unwrap_or(0),
            new_size_bytes: p.partition.byte_len(),
            target: Some(format!(
                "{}:part{}",
                img_path.display(),
                p.partition.index + 1
            )),
        });
    }

    if let Some(ref mut f) = file_opt {
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
    }

    Ok(RepartReport {
        mode: "gpt-image".to_owned(),
        dry_run: opts.dry_run,
        changed,
        entries,
    })
}

fn format_report_text(report: &RepartReport) -> String {
    if report.entries.is_empty() {
        return format!("No repart.d definitions found (mode={}).", report.mode);
    }
    let mut lines = vec![format!(
        "{:<16} {:<14} {:<14} {:<10} {:<10} {:<10} {}",
        "FILE", "TYPE", "LABEL", "FORMAT", "ENCRYPT", "ACTION", "SIZE"
    )];
    for e in &report.entries {
        lines.push(format!(
            "{:<16} {:<14} {:<14} {:<10} {:<10} {:<10} {} -> {}",
            e.filename,
            e.partition_type,
            e.label,
            e.format,
            e.encrypt,
            e.action,
            e.old_size_bytes,
            e.new_size_bytes
        ));
    }
    lines.join("\n")
}

pub fn run_with(
    args: &[String],
    backend: &mut impl RepartVolumeBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(RepartAction::Help(h)) => return (Some(h), None, 0),
        Ok(RepartAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    let defs = match load_repart_definitions(opts.definitions_dir.as_deref(), opts.factory_reset_only)
    {
        Ok(d) => d,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    let report_res = match opts.image_path.as_deref() {
        Some(img) => run_gpt_image_mode(img, &defs, &opts),
        None => run_logical_mode(&defs, &opts, backend),
    };

    match report_res {
        Ok(report) => {
            let text = match opts.json {
                JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
                JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
                JsonMode::Off => format_report_text(&report),
            };
            (Some(text), None, 0)
        }
        Err(msg) => (None, Some(format!("systemd-repart: {msg}")), 1),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsRepartVolumeBackend;
    let (out, err, code) = run_with(args, &mut backend);
    if let Some(msg) = out {
        println!("{msg}");
    }
    if let Some(msg) = err {
        eprintln!("{msg}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::contract::{Durability, WriterModel};
    use abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC;
    use pqc_auth::creds::{HostCredKeypair, LUKS2_PQC_TOKEN_TYPE, unseal_luks2_pqc_token};

    fn temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("os-repart-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[derive(Default)]
    struct MockRepartBackend {
        uid: u32,
        volumes: Vec<RepartVolumeInfo>,
        mkfs_calls: usize,
        grow_calls: usize,
        copy_calls: usize,
    }

    impl RepartVolumeBackend for MockRepartBackend {
        fn uid(&self) -> io::Result<u32> {
            Ok(self.uid)
        }

        fn list_volumes(&mut self) -> io::Result<RepartListResp> {
            Ok(RepartListResp {
                volumes: self.volumes.clone(),
            })
        }

        fn mkfs_volume(&mut self, req: &CowfsMkfsReq) -> io::Result<CowfsInfoResp> {
            self.mkfs_calls += 1;
            let vol = req.volume.clone().unwrap_or_else(|| "vol-new".into());
            self.volumes.push(RepartVolumeInfo {
                volume: vol.clone(),
                label: req.label.clone(),
                role: req.role,
                repart_type: None,
                repart_uuid: Some(vol.clone()),
                factory_reset: req.repart_factory_reset.unwrap_or(false),
                size_bytes: 0,
                mounted: false,
                read_only: false,
            });
            Ok(CowfsInfoResp {
                snapshot: None,
                format_version: 2,
                volume: vol,
                root: "0".repeat(96),
                incarnation: 1,
                fence: 1,
                epoch: 1,
                writer_model: WriterModel::Local,
                durability: Durability::HostFsync,
                read_only: false,
                parent_volume: None,
            })
        }

        fn grow_volume(&mut self, req: &RepartGrowReq) -> io::Result<RepartGrowResp> {
            self.grow_calls += 1;
            let vol_name = req.volume.clone().unwrap_or_default();
            let v = self
                .volumes
                .iter_mut()
                .find(|v| v.volume == vol_name)
                .ok_or_else(|| errno_io(Errno::ENOENT, "missing volume"))?;
            let old = v.size_bytes;
            v.size_bytes = req.new_size_bytes;
            if let Some(rt) = req.repart_type {
                v.repart_type = Some(rt);
            }
            if let Some(ref ru) = req.repart_uuid {
                v.repart_uuid = Some(ru.clone());
            }
            if let Some(fr) = req.factory_reset {
                v.factory_reset = fr;
            }
            Ok(RepartGrowResp {
                volume: vol_name,
                old_size_bytes: old,
                new_size_bytes: req.new_size_bytes,
                grew: req.new_size_bytes > old,
                factory_reset: v.factory_reset,
            })
        }

        #[allow(clippy::too_many_arguments)]
    fn format_encrypted_cowfs(
            &mut self,
            _backing_file: &fs::File,
            _backing_path: &str,
            _mapper_name: &str,
            _unlocked: &UnlockedVolume,
            _data_size: u64,
            _mkfs_req: &CowfsMkfsReq,
            _grow_req: &RepartGrowReq,
        ) -> io::Result<()> {
            Ok(())
        }

        fn populate_logical_copy_files(
            &mut self,
            _volume_id: &str,
            _root_dir: &Path,
            copy_files: &[RepartCopyFiles],
        ) -> io::Result<()> {
            if !copy_files.is_empty() {
                self.copy_calls += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn repart_rejects_encrypt_tpm2_with_phase5_diagnostic() {
        let root = temp_dir("tpm2");
        let defs = root.join("repart.d");
        fs::create_dir_all(&defs).unwrap();
        fs::write(
            defs.join("10-var.conf"),
            "[Partition]\nType=var\nFormat=cowfs\nEncrypt=tpm2\n",
        )
        .unwrap();
        let mut mock = MockRepartBackend::default();
        let (_, err, code) = run_with(
            &s(&["--definitions", defs.to_str().unwrap()]),
            &mut mock,
        );
        assert_eq!(code, 1);
        assert!(err.unwrap().contains(TPM2_UNSUPPORTED_DIAGNOSTIC));
        assert_eq!(mock.mkfs_calls, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repart_logical_idempotent_create_grow_and_pqc_luks2() {
        let root = temp_dir("logical");
        let defs = root.join("repart.d");
        let vols = root.join("volumes");
        let keys = root.join("credstore");
        fs::create_dir_all(&defs).unwrap();
        fs::create_dir_all(&vols).unwrap();
        fs::create_dir_all(&keys).unwrap();

        let kp = HostCredKeypair::generate().unwrap();
        fs::write(keys.join("host.mlkem1024.pub.json"), kp.public_json().unwrap()).unwrap();

        fs::write(
            defs.join("10-home.conf"),
            "[Partition]\nType=home\nLabel=os-home\nFormat=cowfs\nSizeMinBytes=1M\nFactoryReset=no\n",
        )
        .unwrap();
        fs::write(
            defs.join("20-var-pqc.conf"),
            "[Partition]\nType=var\nLabel=os-var-pqc\nFormat=cowfs\nEncrypt=pqc\nSizeMinBytes=4M\nFactoryReset=yes\n",
        )
        .unwrap();

        let mut mock = MockRepartBackend::default();
        let (out1, err1, code1) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err1, code1), (None, 0));
        let rep1: Value = serde_json::from_str(&out1.unwrap()).unwrap();
        assert_eq!(rep1["changed"], true);
        assert_eq!(rep1["entries"][0]["action"], "create");
        assert_eq!(rep1["entries"][1]["action"], "create");
        assert_eq!(mock.mkfs_calls, 1);

        // Verify the PQC LUKS2 volume holds an unsealable os-pqc-mlkem1024 token!
        let pqc_img = vols.join("os-var-pqc.img");
        let mut f = fs::File::open(&pqc_img).unwrap();
        let tokens = read_tokens(&mut f).unwrap();
        let pqc_tok = tokens
            .values()
            .find(|t| t["type"] == LUKS2_PQC_TOKEN_TYPE)
            .expect("os-pqc-mlkem1024 token present");
        let unsealed = unseal_luks2_pqc_token(&kp, pqc_tok, 1_700_000_000).unwrap();
        assert_eq!(unsealed.len(), 32);

        // Second run is strictly idempotent (zero changes!).
        let (out2, err2, code2) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err2, code2), (None, 0));
        let rep2: Value = serde_json::from_str(&out2.unwrap()).unwrap();
        assert_eq!(rep2["changed"], false);
        assert_eq!(rep2["entries"][0]["action"], "unchanged");
        assert_eq!(rep2["entries"][1]["action"], "unchanged");

        // Increase SizeMinBytes -> grows cleanly without re-creating.
        fs::write(
            defs.join("10-home.conf"),
            "[Partition]\nType=home\nLabel=os-home\nFormat=cowfs\nSizeMinBytes=2M\nFactoryReset=no\n",
        )
        .unwrap();
        let (out3, err3, code3) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err3, code3), (None, 0));
        let rep3: Value = serde_json::from_str(&out3.unwrap()).unwrap();
        assert_eq!(rep3["changed"], true);
        assert_eq!(rep3["entries"][0]["action"], "grow");
        assert_eq!(rep3["entries"][1]["action"], "unchanged");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repart_raw_gpt_image_create_idempotent_and_grow() {
        let root = temp_dir("gpt");
        let defs = root.join("repart.d");
        let keys = root.join("credstore");
        let img = root.join("disk.raw");
        fs::create_dir_all(&defs).unwrap();
        fs::create_dir_all(&keys).unwrap();

        let kp = HostCredKeypair::generate().unwrap();
        fs::write(keys.join("host.mlkem1024.pub.json"), kp.public_json().unwrap()).unwrap();

        fs::write(
            defs.join("10-root.conf"),
            "[Partition]\nType=root\nLabel=os-root\nFormat=cowfs\nSizeMinBytes=2M\nSizeMaxBytes=4M\nWeight=1000\n",
        )
        .unwrap();
        fs::write(
            defs.join("20-var.conf"),
            "[Partition]\nType=var\nLabel=os-var\nFormat=cowfs\nEncrypt=pqc\nSizeMinBytes=4M\nWeight=2000\nFactoryReset=yes\n",
        )
        .unwrap();

        let mut mock = MockRepartBackend::default();
        let (out1, err1, code1) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=16M",
                "--empty=create",
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err1, code1), (None, 0));
        let rep1: Value = serde_json::from_str(&out1.unwrap()).unwrap();
        assert_eq!(rep1["mode"], "gpt-image");
        assert_eq!(rep1["changed"], true);
        assert_eq!(rep1["entries"][0]["action"], "create");
        assert_eq!(rep1["entries"][1]["action"], "create");

        // Re-running on same image is 100% idempotent.
        let (out2, err2, code2) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err2, code2), (None, 0));
        let rep2: Value = serde_json::from_str(&out2.unwrap()).unwrap();
        assert_eq!(rep2["changed"], false);
        assert_eq!(rep2["entries"][0]["action"], "unchanged");
        assert_eq!(rep2["entries"][1]["action"], "unchanged");

        // Verify GPT parses cleanly and has both DPS partitions.
        let mut f = fs::File::open(&img).unwrap();
        let disk = GptDisk::open(&mut f).unwrap();
        assert_eq!(disk.partitions().len(), 2);
        assert!(disk.partitions()[1].is_factory_reset());

        let _ = fs::remove_dir_all(&root);
    }
}
