#![forbid(unsafe_code)]
//! `systemd-repart` CLI applet — declarative `/usr/lib/repart.d/*.conf` provisioning for both
//! logical `os-cowfs` volumes (`COWFS_IOC_REPART_{LIST,GROW}` + `COWFS_IOC_MKFS` + LUKS2
//! `Encrypt=key-file|pqc|tpm2`) and raw UEFI GPT block images (`--image FILE`, `cowfs::gpt::GptDisk`
//! + `SliceBlockBacking` + `BlockStore::grow_to`) (Phase 5 #136 / Phase 6 #137).
//!
//! `Encrypt=tpm2` probes `/dev/tpm-ctl` (`TPM_IOC_STATUS`) at runtime: when `has_tpm2 == true`,
//! it seals a 32-byte LUKS2 passphrase to `PRE_UNLOCK_PCRS` (`11+12+13`, never PCR 14) with
//! `pcrlock` enabled and stores a `"systemd-tpm2"` token; when `has_tpm2 == false` (browser
//! `SoftwareVault`), it fails closed with `abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC` (`EOPNOTSUPP`).

use crate::bless_boot::{JsonMode, abi_err_io, errno_io};
use crate::systemd_creds::{
    load_host_keypair_for_id, load_recipient_public_key, write_file_atomic_mode,
};
use crate::tpm_ctl_client::{
    OsTpmCtlBackend, TpmCtlBackend, format_tpm_ctl_err, query_status_or_software_vault,
    seal_secret_bytes, unseal_secret_bytes,
};
use abi::Errno;
use abi::boot::DEV_MAPPER_CONTROL;
use abi::contract::{cowfs_ioctl, dm_ioctl};
use abi::fs::Timespec;
use abi::repart::{
    COWFS_IOC_REPART_GROW, COWFS_IOC_REPART_LIST, REPART_SEARCH_DIRS, RepartCopyFiles,
    RepartDefinition, RepartEncryptMode, RepartFormat, RepartPartitionType, align_up_sector,
    is_repart_masked, parse_repart_bytes, parse_repart_conf,
};
use abi::tpm_ctl::{LUKS2_TPM2_TOKEN_TYPE, Luks2Tpm2Token, PRE_UNLOCK_PCRS};
use abi::volume::{CowfsInfoResp, CowfsMkfsReq, RepartGrowReq, RepartGrowResp, RepartListResp, RepartVolumeInfo};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cowfs::block_store::{
    BLOCK_STORE_DEFAULT_SECTOR_SIZE, BlockBacking, format_block_store, open_block_store,
};
use cowfs::fs::{CowFs, CowFsConfig, CowFsOpenMode};
use cowfs::gpt::{
    GPT_ALIGN_BYTES, GPT_ATTR_FACTORY_RESET, GptDisk, GptGuid, GptPartitionSpec, GptPlanAction,
    SliceBlockBacking,
};
use cowtree::{VolumeId, WriterMode};
use os_luks2::cipher::{XtsCipher, plain64_iv_sector};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{
    FormatOptions, UnlockedVolume, format_to_writer, is_luks2, open_from_reader, read_tokens,
};
use pqc_auth::creds::{
    LUKS2_PQC_TOKEN_TYPE, seal_luks2_pqc_token, unseal_luks2_pqc_token,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};
use vfs::{BoxFuture, Cred, Filesystem as _, Handle, OpenOptions as VfsOpenOptions, WriteAt};
use zeroize::{Zeroize as _, Zeroizing};

pub const REPART_LUKS2_TOKEN_TYPE: &str = "os-repart";
pub const DEFAULT_VOLUME_DIR: &str = "/var/lib/os/volumes";
pub const DEFAULT_BOOT_VOLUME_DIR: &str = "/boot/volumes";
pub const DEFAULT_KEY_STORAGE_DIR: &str = "/var/lib/os/repart";
pub const MIN_ENCRYPTED_VOLUME_BYTES: u64 = 4 * 1024 * 1024;
const MAX_VBLK_SCAN: u32 = 16;

pub const USAGE: &str = "\
Usage: systemd-repart [OPTIONS]

Declaratively create, role-tag, encrypt (key-file|pqc|tpm2), and grow logical os-cowfs volumes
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
        def: &RepartDefinition,
        label: &str,
        uuid: &str,
        mkfs_req: &CowfsMkfsReq,
        grow_req: &RepartGrowReq,
        root_dir: &Path,
        copy_files: &[RepartCopyFiles],
    ) -> io::Result<()>;
    #[allow(clippy::too_many_arguments)]
    fn grow_encrypted_cowfs(
        &mut self,
        backing_file: &fs::File,
        backing_path: &str,
        mapper_name: &str,
        unlocked: &UnlockedVolume,
        new_data_size: u64,
        grow_req: &RepartGrowReq,
    ) -> io::Result<()>;
    fn populate_logical_copy_files(
        &mut self,
        volume_id: &str,
        root_dir: &Path,
        copy_files: &[RepartCopyFiles],
    ) -> io::Result<()>;
}

pub(crate) struct OsRepartVolumeBackend;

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
        def: &RepartDefinition,
        label: &str,
        uuid: &str,
        mkfs_req: &CowfsMkfsReq,
        grow_req: &RepartGrowReq,
        root_dir: &Path,
        copy_files: &[RepartCopyFiles],
    ) -> io::Result<()> {
        #[cfg(unix)]
        use std::os::fd::AsRawFd as _;
        #[cfg(target_os = "wasi")]
        use std::os::wasi::io::AsRawFd as _;

        let fallback_direct = || -> io::Result<()> {
            backing_file.sync_all()?;
            let total_len = backing_file.metadata()?.len();
            let luks_backing =
                open_luks2_block_backing(Path::new(backing_path), 0, total_len, unlocked, false)
                    .map_err(|e| errno_io(Errno::EIO, &e))?;
            format_cowfs_on_backing(
                Rc::clone(&luks_backing),
                def,
                label,
                uuid,
                root_dir,
                copy_files,
            )
            .map_err(|e| errno_io(Errno::EIO, &e))?;
            if let Some(f) = Rc::try_unwrap(luks_backing)
                .ok()
                .and_then(Luks2BlockBacking::into_inner_file)
            {
                f.sync_all()?;
            }
            Ok(())
        };

        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = (mapper_name, data_size, mkfs_req, grow_req);
            return fallback_direct();
        }

        #[cfg(any(unix, target_os = "wasi"))]
        {
            let backing_fd = u32::try_from(backing_file.as_raw_fd())
                .map_err(|_| errno_io(Errno::EBADF, "invalid backing fd"))?;

            let ctl_fd = match Self::open_fd(DEV_MAPPER_CONTROL, abi::O_RDWR) {
                Ok(fd) => fd,
                Err(e) if os_posix::errno_of(&e) == Some(Errno::ENOENT) => {
                    // Host/standalone environment without kernel dm-crypt: format & populate
                    // the inner encrypted os-cowfs BlockStore directly via streaming XTS!
                    return fallback_direct();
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
                let grow_res = if mk_res.is_ok() {
                    let gr_arg = serde_json::to_value(grow_req)
                        .map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
                    Self::call_one(abi::Call::Ioctl {
                        fd: dm_fd.into(),
                        request: COWFS_IOC_REPART_GROW,
                        arg: gr_arg,
                    })
                } else {
                    Ok(Value::Null)
                };
                Self::close_fd(dm_fd);
                mk_res?;
                // H9: Propagate COWFS_IOC_REPART_GROW errors instead of discarding them!
                grow_res?;

                // H8: Populate CopyFiles= on encrypted logical volumes before tearing down dm-crypt!
                if !copy_files.is_empty() {
                    let mount_dir = format!("/run/repart/{mapper_name}");
                    fs::create_dir_all(&mount_dir)?;
                    os_posix::mount(
                        Some(Path::new(&dm_path)),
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
                    copy_res?;
                }
                Ok(())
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
    }

    #[allow(clippy::too_many_arguments)]
    fn grow_encrypted_cowfs(
        &mut self,
        backing_file: &fs::File,
        backing_path: &str,
        mapper_name: &str,
        unlocked: &UnlockedVolume,
        new_data_size: u64,
        grow_req: &RepartGrowReq,
    ) -> io::Result<()> {
        #[cfg(unix)]
        use std::os::fd::AsRawFd as _;
        #[cfg(target_os = "wasi")]
        use std::os::wasi::io::AsRawFd as _;

        let fallback_direct = || -> io::Result<()> {
            backing_file.sync_all()?;
            let total_len = backing_file.metadata()?.len();
            let luks_backing =
                open_luks2_block_backing(Path::new(backing_path), 0, total_len, unlocked, false)
                    .map_err(|e| errno_io(Errno::EIO, &e))?;
            grow_cowfs_on_backing(Rc::clone(&luks_backing))
                .map_err(|e| errno_io(Errno::EIO, &e))?;
            if let Some(f) = Rc::try_unwrap(luks_backing)
                .ok()
                .and_then(Luks2BlockBacking::into_inner_file)
            {
                f.sync_all()?;
            }
            Ok(())
        };

        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = (mapper_name, new_data_size, grow_req);
            return fallback_direct();
        }

        #[cfg(any(unix, target_os = "wasi"))]
        {
            let backing_fd = u32::try_from(backing_file.as_raw_fd())
                .map_err(|_| errno_io(Errno::EBADF, "invalid backing fd"))?;

            let ctl_fd = match Self::open_fd(DEV_MAPPER_CONTROL, abi::O_RDWR) {
                Ok(fd) => fd,
                Err(e) if os_posix::errno_of(&e) == Some(Errno::ENOENT) => {
                    return fallback_direct();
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
                data_size: new_data_size,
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
            let grow_res = (|| -> io::Result<()> {
                let dm_fd = Self::open_fd(&dm_path, abi::O_RDWR | abi::O_NOFOLLOW)?;
                let gr_arg = serde_json::to_value(grow_req)
                    .map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
                let res = Self::call_one(abi::Call::Ioctl {
                    fd: dm_fd.into(),
                    request: COWFS_IOC_REPART_GROW,
                    arg: gr_arg,
                });
                Self::close_fd(dm_fd);
                res.map(|_| ())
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
            grow_res
        }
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
        // H8: Both Stage 2 kernels accept `volume:<uuid>` (rejecting `cowfs:volume:...` with ENOTBLK).
        let source = format!("volume:{volume_id}");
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
/// (or standard precedence-ordered `REPART_SEARCH_DIRS`), enforcing runtime TPM2 availability
/// when any definition requests `Encrypt=tpm2`.
pub fn load_repart_definitions_with_tpm2(
    definitions_dir: Option<&Path>,
    factory_reset_only: bool,
    has_tpm2: bool,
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
            // Enforce runtime TPM2 availability before touching any disk or volume!
            if let Err(err) = def.ensure_supported_with_tpm2(has_tpm2) {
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

/// Discover, override, mask, parse, and validate `*.conf` definitions from `definitions_dir`
/// (or standard precedence-ordered `REPART_SEARCH_DIRS`) assuming no TPM2 hardware.
pub fn load_repart_definitions(
    definitions_dir: Option<&Path>,
    factory_reset_only: bool,
) -> Result<Vec<RepartDefinition>, (String, i32)> {
    load_repart_definitions_with_tpm2(definitions_dir, factory_reset_only, false)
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
    tpm: &mut dyn TpmCtlBackend,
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
            let tpm_status = query_status_or_software_vault(tpm)
                .map_err(|e| format_tpm_ctl_err("systemd-repart", &e))?;
            if !tpm_status.has_tpm2 {
                return Err(format!(
                    "{} (EOPNOTSUPP)",
                    abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC
                ));
            }
            let mut pass = Zeroizing::new(vec![0u8; 32]);
            getrandom::fill(&mut pass).map_err(|e| format!("getrandom TPM2 passphrase: {e}"))?;
            let purpose = format!("luks2:repart:{uuid}");
            let seal_resp =
                seal_secret_bytes(tpm, &PRE_UNLOCK_PCRS, true, &purpose, &pass, true)
                    .map_err(|e| format_tpm_ctl_err("systemd-repart", &e))?;
            let tok = Luks2Tpm2Token::from_seal_resp(0, &seal_resp);
            tok.validate(true)
                .map_err(|e| format!("invalid TPM2 LUKS2 token: {}", e.text()))?;
            let tok_val = serde_json::to_value(&tok)
                .map_err(|e| format!("serialize TPM2 LUKS2 token: {e}"))?;
            initial_tokens.insert("0".to_owned(), tok_val);
            initial_tokens.insert("1".to_owned(), repart_token);
            pass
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
    tpm: &mut dyn TpmCtlBackend,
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
            RepartEncryptMode::KeyFile | RepartEncryptMode::Pqc | RepartEncryptMode::Tpm2 => {
                let img_path = encrypted_backing_path(def, &label, opts);
                let target_bytes = align_up_sector(
                    def.size_min_bytes
                        .unwrap_or(MIN_ENCRYPTED_VOLUME_BYTES)
                        .max(MIN_ENCRYPTED_VOLUME_BYTES),
                )
                .map_err(|e| format!("{fname}: {e}"))?;

                if let Some((_tok_type, tok_uuid, cur_len)) = inspect_luks2_repart_token(&img_path)
                {
                    let eff_uuid = if tok_uuid.is_empty() {
                        uuid.clone()
                    } else {
                        tok_uuid
                    };
                    let needs_grow = def.grow_file_system && target_bytes > cur_len;
                    let new_len = if needs_grow { target_bytes } else { cur_len };
                    if needs_grow {
                        changed = true;
                        if !opts.dry_run {
                            let mut f = OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&img_path)
                                .map_err(|e| format!("open {}: {e}", img_path.display()))?;
                            f.set_len(new_len)
                                .map_err(|e| format!("grow {}: {e}", img_path.display()))?;
                            f.sync_all()
                                .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
                            // H9: Grow the inner encrypted `CowFs` `BlockStore` as well; roll back
                            // backing file length on failure so the inner filesystem is never stranded!
                            if def.format == RepartFormat::Cowfs {
                                let grow_res = (|| -> Result<(), String> {
                                    let unlocked = unlock_luks2_repart_reader(
                                        &mut f, def, &label, opts, tpm,
                                    )?;
                                    let new_data_size = align_down_4k(
                                        new_len.saturating_sub(unlocked.info.data_offset),
                                    );
                                    if new_data_size < cowfs::block_store::BLOCK_STORE_MIN_BYTES {
                                        return Err(format!(
                                            "grown encrypted data segment ({new_data_size} bytes) too small for os-cowfs"
                                        ));
                                    }
                                    let mapper = format!(
                                        "repart-{}",
                                        eff_uuid.chars().take(12).collect::<String>()
                                    );
                                    let gr_req = RepartGrowReq {
                                        volume: None,
                                        new_size_bytes: new_data_size,
                                        repart_type: Some(def.partition_type),
                                        repart_uuid: Some(eff_uuid.clone()),
                                        factory_reset: Some(def.factory_reset),
                                    };
                                    gr_req.validate()?;
                                    backend
                                        .grow_encrypted_cowfs(
                                            &f,
                                            &img_path.to_string_lossy(),
                                            &mapper,
                                            &unlocked,
                                            new_data_size,
                                            &gr_req,
                                        )
                                        .map_err(|e| {
                                            format!(
                                                "grow encrypted cowfs {}: {e}",
                                                img_path.display()
                                            )
                                        })
                                })();
                                if let Err(err) = grow_res {
                                    let _ = f.set_len(cur_len);
                                    let _ = f.sync_all();
                                    return Err(err);
                                }
                                f.sync_all()
                                    .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
                            }
                        }
                    }
                    report_entries.push(RepartReportEntry {
                        filename: fname,
                        partition_type: def.partition_type.as_str().to_owned(),
                        label,
                        uuid: eff_uuid,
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
                        let (passphrase, fmt_opts) = build_luks2_format_options(
                            def,
                            &label,
                            &uuid,
                            target_bytes,
                            opts,
                            tpm,
                        )?;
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
                            let data_size = align_down_4k(
                                target_bytes.saturating_sub(unlocked.info.data_offset),
                            );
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
                            if let Err(e) = backend.format_encrypted_cowfs(
                                &file,
                                &img_path.to_string_lossy(),
                                &mapper,
                                &unlocked,
                                data_size,
                                def,
                                &label,
                                &uuid,
                                &mk_req,
                                &gr_req,
                                &opts.root_dir,
                                &def.copy_files,
                            ) {
                                drop(file);
                                let _ = fs::remove_file(&img_path);
                                return Err(format!(
                                    "format encrypted cowfs {}: {e}",
                                    img_path.display()
                                ));
                            }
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
        }
    }

    Ok(RepartReport {
        mode: "logical".to_owned(),
        dry_run: opts.dry_run,
        changed,
        entries: report_entries,
    })
}

fn align_down_4k(bytes: u64) -> u64 {
    bytes & !4095u64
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

/// Streaming LUKS2 `aes-xts-plain64` [`BlockBacking`] over a [`SliceBlockBacking<fs::File>`],
/// matching kernel `dm-crypt` IV/sector semantics bit-for-bit with zero full-partition RAM buffering
/// (H6, H8, H9).
struct Luks2BlockBacking {
    backing: Rc<SliceBlockBacking<fs::File>>,
    cipher: XtsCipher,
    cipher_sector_size: usize,
    iv_tweak: u64,
}

impl BlockBacking for Luks2BlockBacking {
    fn byte_len(&self) -> u64 {
        self.backing.byte_len()
    }

    fn sector_size(&self) -> u32 {
        BLOCK_STORE_DEFAULT_SECTOR_SIZE
    }

    fn is_read_only(&self) -> bool {
        self.backing.is_read_only()
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let n = self.backing.read_at(offset, dst).await?;
            if n == 0 {
                return Ok(0);
            }
            if !n.is_multiple_of(self.cipher_sector_size) {
                return Err(Errno::EIO);
            }
            let first_iv =
                plain64_iv_sector(offset, self.cipher_sector_size).map_err(|_| Errno::EIO)?;
            self.cipher
                .decrypt_area(first_iv, self.iv_tweak, self.cipher_sector_size, &mut dst[..n])
                .map_err(|_| Errno::EIO)?;
            Ok(n)
        })
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.is_read_only() {
                return Err(Errno::EROFS);
            }
            if src.is_empty() {
                return Ok(0);
            }
            if !src.len().is_multiple_of(self.cipher_sector_size) {
                return Err(Errno::EINVAL);
            }
            let mut encrypted = Zeroizing::new(src.to_vec());
            let first_iv =
                plain64_iv_sector(offset, self.cipher_sector_size).map_err(|_| Errno::EIO)?;
            self.cipher
                .encrypt_area(
                    first_iv,
                    self.iv_tweak,
                    self.cipher_sector_size,
                    &mut encrypted,
                )
                .map_err(|_| Errno::EIO)?;
            self.backing.write_at(offset, &encrypted).await
        })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        self.backing.flush()
    }
}

impl Luks2BlockBacking {
    fn into_inner_file(self) -> Option<fs::File> {
        Rc::try_unwrap(self.backing)
            .ok()
            .map(SliceBlockBacking::into_inner)
    }
}

/// Open an independent `std::fs::File` handle to `path` instead of duplicating an existing fd
/// (fd duplication unconditionally returns `ErrorKind::Unsupported` on `wasm32-wasip1`).
fn open_independent_file(path: &Path, read_only: bool) -> Result<fs::File, String> {
    OpenOptions::new()
        .read(true)
        .write(!read_only)
        .open(path)
        .map_err(|e| format!("open image '{}': {e}", path.display()))
}

fn open_luks2_block_backing(
    path: &Path,
    part_start: u64,
    part_end: u64,
    unlocked: &UnlockedVolume,
    read_only: bool,
) -> Result<Rc<Luks2BlockBacking>, String> {
    let slice_len = part_end.saturating_sub(part_start);
    if unlocked.info.data_offset >= slice_len {
        return Err(format!(
            "LUKS2 data_offset ({}) exceeds partition length ({slice_len})",
            unlocked.info.data_offset
        ));
    }
    let data_len = align_down_4k(slice_len - unlocked.info.data_offset);
    if data_len < cowfs::block_store::BLOCK_STORE_MIN_BYTES {
        return Err(format!(
            "LUKS2 data segment ({data_len} bytes) is smaller than minimum os-cowfs BlockStore size"
        ));
    }
    let data_start = part_start
        .checked_add(unlocked.info.data_offset)
        .ok_or_else(|| "LUKS2 data_start overflow".to_owned())?;
    let data_end = data_start
        .checked_add(data_len)
        .ok_or_else(|| "LUKS2 data_end overflow".to_owned())?;
    let handle = open_independent_file(path, read_only)?;
    let raw_slice = Rc::new(
        SliceBlockBacking::new(
            handle,
            data_start,
            data_end,
            BLOCK_STORE_DEFAULT_SECTOR_SIZE,
            read_only,
        )
        .map_err(|e| format!("LUKS2 data slice backing: {e:?}"))?,
    );
    let cipher = unlocked
        .cipher()
        .map_err(|e| format!("initialize LUKS2 XTS cipher: {e}"))?;
    Ok(Rc::new(Luks2BlockBacking {
        backing: raw_slice,
        cipher,
        cipher_sector_size: unlocked.info.sector_size as usize,
        iv_tweak: unlocked.info.iv_tweak,
    }))
}

fn read_existing_keyfile(
    def: &RepartDefinition,
    label: &str,
    opts: &RepartCliOptions,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(ref explicit) = opts.key_file {
        let bytes = Zeroizing::new(
            fs::read(explicit)
                .map_err(|e| format!("read --key-file {}: {e}", explicit.display()))?,
        );
        if bytes.is_empty() {
            return Err(format!("keyfile '{}' is empty", explicit.display()));
        }
        return Ok(bytes);
    }
    let safe = sanitize_filename_token(label);
    let system_kf = PathBuf::from("/etc/cryptsetup-keys.d").join(format!("{safe}.key"));
    if system_kf.is_file() {
        let bytes = Zeroizing::new(
            fs::read(&system_kf)
                .map_err(|e| format!("read {}: {e}", system_kf.display()))?,
        );
        if !bytes.is_empty() {
            return Ok(bytes);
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
            return Ok(bytes);
        }
    }
    Err(format!(
        "existing keyfile for encrypted partition '{label}' not found (pass --key-file or --key-dir)"
    ))
}

fn unlock_luks2_repart_reader<R: io::Read + io::Seek>(
    reader: &mut R,
    def: &RepartDefinition,
    label: &str,
    opts: &RepartCliOptions,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<UnlockedVolume, String> {
    let passphrase: Zeroizing<Vec<u8>> = match def.encrypt {
        RepartEncryptMode::KeyFile => read_existing_keyfile(def, label, opts)?,
        RepartEncryptMode::Pqc => {
            reader
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek LUKS2 header: {e}"))?;
            let tokens =
                read_tokens(reader).map_err(|e| format!("read LUKS2 tokens for '{label}': {e}"))?;
            let pqc_tok = tokens
                .values()
                .find(|t| t.get("type").and_then(Value::as_str) == Some(LUKS2_PQC_TOKEN_TYPE))
                .ok_or_else(|| {
                    format!(
                        "encrypted partition '{label}' missing {LUKS2_PQC_TOKEN_TYPE} token for PQC unlock"
                    )
                })?;
            let key_id_hex = pqc_tok.get("key_id_hex").and_then(Value::as_str);
            let kp = load_host_keypair_for_id(
                opts.host_key.as_deref(),
                opts.key_dir.as_deref(),
                key_id_hex,
            )?;
            unseal_luks2_pqc_token(&kp, pqc_tok, current_unix_secs())
                .map_err(|e| format!("unseal LUKS2 PQC token for '{label}': {e}"))?
        }
        RepartEncryptMode::Tpm2 => {
            reader
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek LUKS2 header: {e}"))?;
            let tokens =
                read_tokens(reader).map_err(|e| format!("read LUKS2 tokens for '{label}': {e}"))?;
            let tpm2_tok_val = tokens
                .values()
                .find(|t| t.get("type").and_then(Value::as_str) == Some(LUKS2_TPM2_TOKEN_TYPE))
                .ok_or_else(|| {
                    format!(
                        "encrypted partition '{label}' missing {LUKS2_TPM2_TOKEN_TYPE} token for TPM2 unlock"
                    )
                })?;
            let tok: Luks2Tpm2Token = serde_json::from_value(tpm2_tok_val.clone())
                .map_err(|e| format!("parse {LUKS2_TPM2_TOKEN_TYPE} token for '{label}': {e}"))?;
            tok.validate(true).map_err(|e| {
                format!(
                    "invalid {LUKS2_TPM2_TOKEN_TYPE} token for '{label}': {}",
                    e.text()
                )
            })?;
            unseal_secret_bytes(tpm, &tok.to_unseal_req(None))
                .map_err(|e| format_tpm_ctl_err("systemd-repart", &e))?
        }
        RepartEncryptMode::Off => {
            return Err("internal error: unlock_luks2_repart_reader called with Encrypt=off".into());
        }
    };
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek LUKS2 header: {e}"))?;
    open_from_reader(reader, &passphrase, &KdfLimits::default())
        .map_err(|e| format!("unlock LUKS2 partition '{label}': {e}"))
}

async fn ensure_cowfs_dir_path<B: BlockBacking + 'static>(
    fs: &CowFs<cowfs::block_store::BlockStore<B>, cowfs::block_store::BlockStore<B>>,
    cred: &Cred,
    rel_dir: &str,
) -> Result<Handle, String> {
    let mut cur = fs.root();
    for seg in rel_dir
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
    {
        if seg == ".." {
            return Err(format!("invalid CopyFiles target segment '{rel_dir}'"));
        }
        match fs.lookup(cred, &cur, seg).await {
            Ok(entry) => cur = entry.handle,
            Err(Errno::ENOENT) => {
                let entry = fs
                    .mkdir(cred, &cur, seg, 0o755)
                    .await
                    .map_err(|e| format!("mkdir '{seg}' in cowfs: {e:?}"))?;
                cur = entry.handle;
            }
            Err(e) => return Err(format!("lookup '{seg}' in cowfs: {e:?}")),
        }
    }
    Ok(cur)
}

async fn copy_host_tree_into_cowfs<B: BlockBacking + 'static>(
    fs: &CowFs<cowfs::block_store::BlockStore<B>, cowfs::block_store::BlockStore<B>>,
    cred: &Cred,
    src_root: &Path,
    dst_rel: &str,
) -> Result<(), String> {
    let mut stack: Vec<(PathBuf, String)> = vec![(src_root.to_path_buf(), dst_rel.to_owned())];
    while let Some((src, dst)) = stack.pop() {
        let meta = fs::symlink_metadata(&src)
            .map_err(|e| format!("stat CopyFiles source '{}': {e}", src.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let _ = ensure_cowfs_dir_path(fs, cred, &dst).await?;
            let mut children: Vec<(String, PathBuf)> = Vec::new();
            for entry in fs::read_dir(&src)
                .map_err(|e| format!("read_dir '{}': {e}", src.display()))?
            {
                let entry = entry.map_err(|e| format!("read_dir entry '{}': {e}", src.display()))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                children.push((name, entry.path()));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));
            let base = dst.trim_end_matches('/');
            for (name, child_src) in children.into_iter().rev() {
                let child_dst = if base.is_empty() || base == "/" {
                    format!("/{name}")
                } else {
                    format!("{base}/{name}")
                };
                stack.push((child_src, child_dst));
            }
        } else if meta.is_file() {
            let trimmed = dst.trim_start_matches('/');
            let (parent_rel, file_name) = match trimmed.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", trimmed),
            };
            if file_name.is_empty() || file_name == "." || file_name == ".." {
                return Err(format!("invalid CopyFiles file target '{dst}'"));
            }
            let parent_handle = ensure_cowfs_dir_path(fs, cred, parent_rel).await?;
            let mut open_opts = VfsOpenOptions::new();
            open_opts.read(true).write(true).truncate(true);
            let (_entry, open_ref) = fs
                .create(cred, &parent_handle, file_name, 0o644, &open_opts)
                .await
                .map_err(|e| format!("create '{dst}' in cowfs: {e:?}"))?;
            let mut f = fs::File::open(&src)
                .map_err(|e| format!("open CopyFiles source '{}': {e}", src.display()))?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut offset = 0u64;
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|e| format!("read CopyFiles source '{}': {e}", src.display()))?;
                if n == 0 {
                    break;
                }
                let mut written = 0usize;
                while written < n {
                    let w = fs
                        .write_at(&open_ref, &buf[written..n], WriteAt::Offset(offset))
                        .await
                        .map_err(|e| format!("write '{dst}' in cowfs: {e:?}"))?;
                    if w.len == 0 {
                        return Err(format!("short write copying '{dst}' into cowfs"));
                    }
                    written += w.len;
                    offset = offset.saturating_add(w.len as u64);
                }
            }
        }
    }
    Ok(())
}

fn format_cowfs_on_backing<B: BlockBacking + 'static>(
    backing: Rc<B>,
    def: &RepartDefinition,
    label: &str,
    uuid: &str,
    root_dir: &Path,
    copy_files: &[RepartCopyFiles],
) -> Result<(), String> {
    let slice_len = backing.byte_len();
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
        let root_cred = Cred::root();
        for cf in copy_files {
            let src = join_under_root(root_dir, &cf.source);
            let rel_dst = cf.target.as_deref().unwrap_or(&cf.source);
            copy_host_tree_into_cowfs(&fs, &root_cred, &src, rel_dst).await?;
        }
        fs.sync_fs(&root_cred)
            .await
            .map_err(|e| format!("CowFs::sync_fs: {e:?}"))?;
        let _ = fs.close_clean().await;
        backing
            .flush()
            .await
            .map_err(|e| format!("flush cowfs backing: {e:?}"))?;
        Ok::<(), String>(())
    })
}

fn grow_cowfs_on_backing<B: BlockBacking + 'static>(backing: Rc<B>) -> Result<(), String> {
    let slice_len = backing.byte_len();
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
        fs.sync_fs(&Cred::root())
            .await
            .map_err(|e| format!("CowFs::sync_fs: {e:?}"))?;
        let _ = fs.close_clean().await;
        backing
            .flush()
            .await
            .map_err(|e| format!("flush grown cowfs backing: {e:?}"))?;
        Ok::<(), String>(())
    })
}

/// H6 + H8: Stream-format `os-cowfs` directly on `[start_byte, end_byte)` via `SliceBlockBacking`
/// (zero full-partition RAM buffering, zero 32-bit `usize` truncation) and run `CopyFiles=`.
fn format_cowfs_on_gpt_partition(
    img_path: &Path,
    start_byte: u64,
    end_byte: u64,
    def: &RepartDefinition,
    label: &str,
    uuid: &str,
    opts: &RepartCliOptions,
) -> Result<(), String> {
    let handle = open_independent_file(img_path, false)?;
    let backing = Rc::new(
        SliceBlockBacking::new(
            handle,
            start_byte,
            end_byte,
            BLOCK_STORE_DEFAULT_SECTOR_SIZE,
            false,
        )
        .map_err(|e| format!("slice backing: {e:?}"))?,
    );
    format_cowfs_on_backing(
        Rc::clone(&backing),
        def,
        label,
        uuid,
        &opts.root_dir,
        &def.copy_files,
    )?;
    if let Ok(slice) = Rc::try_unwrap(backing) {
        slice
            .into_inner()
            .sync_all()
            .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
    }
    Ok(())
}

/// H6: Stream-grow `os-cowfs` directly on `[start_byte, end_byte)` via `SliceBlockBacking`
/// (zero full-partition RAM buffering, zero 32-bit `usize` truncation).
fn grow_cowfs_on_gpt_partition(
    img_path: &Path,
    start_byte: u64,
    end_byte: u64,
) -> Result<(), String> {
    let handle = open_independent_file(img_path, false)?;
    let backing = Rc::new(
        SliceBlockBacking::new(
            handle,
            start_byte,
            end_byte,
            BLOCK_STORE_DEFAULT_SECTOR_SIZE,
            false,
        )
        .map_err(|e| format!("slice backing: {e:?}"))?,
    );
    grow_cowfs_on_backing(Rc::clone(&backing))?;
    if let Ok(slice) = Rc::try_unwrap(backing) {
        slice
            .into_inner()
            .sync_all()
            .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
    }
    Ok(())
}

/// H8 + H9: Format LUKS2 on a GPT partition slice, and when `Format=cowfs`, format the inner
/// encrypted `os-cowfs` `BlockStore` and populate `CopyFiles=` via streaming `Luks2BlockBacking`.
#[allow(clippy::too_many_arguments)]
fn format_luks2_on_gpt_partition(
    img_path: &Path,
    start_byte: u64,
    end_byte: u64,
    def: &RepartDefinition,
    label: &str,
    uuid: &str,
    opts: &RepartCliOptions,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<(), String> {
    let slice_len = end_byte.saturating_sub(start_byte);
    let (passphrase, fmt_opts) = build_luks2_format_options(def, label, uuid, slice_len, opts, tpm)?;
    let handle = open_independent_file(img_path, false)?;
    let mut slice = SliceBlockBacking::new(
        handle,
        start_byte,
        end_byte,
        BLOCK_STORE_DEFAULT_SECTOR_SIZE,
        false,
    )
    .map_err(|e| format!("partition slice: {e:?}"))?;
    let unlocked = format_to_writer(&mut slice, &passphrase, &fmt_opts)
        .map_err(|e| format!("LUKS2 format GPT partition: {e}"))?;
    slice
        .into_inner()
        .sync_all()
        .map_err(|e| format!("sync LUKS2 GPT partition: {e}"))?;

    if def.format == RepartFormat::Cowfs {
        let luks_backing =
            open_luks2_block_backing(img_path, start_byte, end_byte, &unlocked, false)?;
        format_cowfs_on_backing(
            Rc::clone(&luks_backing),
            def,
            label,
            uuid,
            &opts.root_dir,
            &def.copy_files,
        )?;
        if let Some(f) = Rc::try_unwrap(luks_backing)
            .ok()
            .and_then(Luks2BlockBacking::into_inner_file)
        {
            f.sync_all()
                .map_err(|e| format!("sync encrypted cowfs GPT partition: {e}"))?;
        }
    }
    Ok(())
}

/// H9: Unlock an existing encrypted GPT partition and stream-grow its inner `os-cowfs` `BlockStore`.
fn grow_encrypted_cowfs_on_gpt_partition(
    img_path: &Path,
    start_byte: u64,
    end_byte: u64,
    def: &RepartDefinition,
    label: &str,
    opts: &RepartCliOptions,
    tpm: &mut dyn TpmCtlBackend,
) -> Result<(), String> {
    let unlocked = {
        let handle = open_independent_file(img_path, true)?;
        let mut slice = SliceBlockBacking::new(
            handle,
            start_byte,
            end_byte,
            BLOCK_STORE_DEFAULT_SECTOR_SIZE,
            true,
        )
        .map_err(|e| format!("partition slice: {e:?}"))?;
        unlock_luks2_repart_reader(&mut slice, def, label, opts, tpm)?
    };
    let luks_backing =
        open_luks2_block_backing(img_path, start_byte, end_byte, &unlocked, false)?;
    grow_cowfs_on_backing(Rc::clone(&luks_backing))?;
    if let Some(f) = Rc::try_unwrap(luks_backing)
        .ok()
        .and_then(Luks2BlockBacking::into_inner_file)
    {
        f.sync_all()
            .map_err(|e| format!("sync grown encrypted cowfs GPT partition: {e}"))?;
    }
    Ok(())
}

/// H7: Returns `true` ONLY when `file_len == 0` or the MBR/GPT header region (`0..34*512`) and
/// backup GPT tail sector (`file_len-512..file_len`) are all zeroes.
fn is_image_header_empty(file: &mut fs::File, file_len: u64) -> Result<bool, String> {
    if file_len == 0 {
        return Ok(true);
    }
    let head_len = usize::try_from(file_len.min(34 * 512)).unwrap_or(34 * 512);
    let mut head = vec![0u8; head_len];
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek image start: {e}"))?;
    file.read_exact(&mut head)
        .map_err(|e| format!("read image header region: {e}"))?;
    if head.iter().any(|&b| b != 0) {
        return Ok(false);
    }
    if file_len > 34 * 512 {
        let mut tail = [0u8; 512];
        file.seek(SeekFrom::Start(file_len - 512))
            .map_err(|e| format!("seek image tail sector: {e}"))?;
        file.read_exact(&mut tail)
            .map_err(|e| format!("read image tail sector: {e}"))?;
        if tail.iter().any(|&b| b != 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn run_gpt_image_mode(
    img_path: &Path,
    defs: &[RepartDefinition],
    opts: &RepartCliOptions,
    tpm: &mut dyn TpmCtlBackend,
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

    let mut fresh_gpt_initialized = false;
    let (mut disk, file_opt) = if !exists {
        if !matches!(
            opts.empty_mode,
            EmptyMode::Create | EmptyMode::Allow | EmptyMode::Force | EmptyMode::Require
        ) {
            return Err(format!(
                "image '{}' does not exist and --empty=refuse",
                img_path.display()
            ));
        }
        fresh_gpt_initialized = true;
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
                    fresh_gpt_initialized = true;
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
            Err(open_err) => {
                if opts.empty_mode == EmptyMode::Refuse {
                    return Err(format!(
                        "image '{}' has no valid GPT table and --empty=refuse",
                        img_path.display()
                    ));
                }
                // H7: Treat an existing image as empty ONLY when zero-length or MBR/GPT header
                // region (`0..34*512`) is all-zeroes; fail closed on damaged GPT or non-GPT
                // (e.g. LUKS2/CowFS) images unless `--empty=force` was explicitly requested!
                if opts.empty_mode != EmptyMode::Force
                    && !is_image_header_empty(&mut f, existing_len)?
                {
                    return Err(format!(
                        "image '{}' contains non-zero data without a valid GPT table (damaged GPT or non-GPT image; pass --empty=force to overwrite): {open_err:?}",
                        img_path.display()
                    ));
                }
                fresh_gpt_initialized = true;
                let init_size = target_disk_size.max(auto_size);
                if !opts.dry_run && existing_len < init_size {
                    f.set_len(init_size)
                        .map_err(|e| format!("resize {}: {e}", img_path.display()))?;
                }
                let disk_guid = GptGuid::derive_deterministic(
                    &GptGuid::ZERO,
                    img_path.to_string_lossy().as_bytes(),
                );
                GptDisk::create_empty(init_size, disk_guid)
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
    let writable_image = file_opt.is_some();
    if let Some(mut f) = file_opt {
        let needs_table_write = disk.needs_backup_relocation()
            || fresh_gpt_initialized
            || !exists
            || plan.iter().any(|p| p.action != GptPlanAction::Unchanged);
        if needs_table_write {
            disk.write_to(&mut f)
                .map_err(|e| format!("write GPT headers: {e:?}"))?;
        }
        // Flush/sync any `set_len` or GPT header writes and release the parent writer handle
        // before opening independent per-partition handles (WASI-safe; no fd duplication).
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", img_path.display()))?;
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

        if writable_image {
            match p.action {
                GptPlanAction::Create => match def.encrypt {
                    RepartEncryptMode::Off => {
                        if def.format == RepartFormat::Cowfs {
                            format_cowfs_on_gpt_partition(
                                img_path,
                                p.partition.start_byte(),
                                p.partition.end_byte(),
                                def,
                                &label,
                                &uuid,
                                opts,
                            )?;
                        }
                    }
                    RepartEncryptMode::KeyFile | RepartEncryptMode::Pqc | RepartEncryptMode::Tpm2 => {
                        format_luks2_on_gpt_partition(
                            img_path,
                            p.partition.start_byte(),
                            p.partition.end_byte(),
                            def,
                            &label,
                            &uuid,
                            opts,
                            tpm,
                        )?;
                    }
                },
                GptPlanAction::Grow => {
                    if def.format == RepartFormat::Cowfs && def.grow_file_system {
                        match def.encrypt {
                            RepartEncryptMode::Off => {
                                grow_cowfs_on_gpt_partition(
                                    img_path,
                                    p.partition.start_byte(),
                                    p.partition.end_byte(),
                                )?;
                            }
                            RepartEncryptMode::KeyFile
                            | RepartEncryptMode::Pqc
                            | RepartEncryptMode::Tpm2 => {
                                grow_encrypted_cowfs_on_gpt_partition(
                                    img_path,
                                    p.partition.start_byte(),
                                    p.partition.end_byte(),
                                    def,
                                    &label,
                                    opts,
                                    tpm,
                                )?;
                            }
                        }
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

pub fn run_with_tpm(
    args: &[String],
    backend: &mut impl RepartVolumeBackend,
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(RepartAction::Help(h)) => return (Some(h), None, 0),
        Ok(RepartAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    // Load definitions statically first; probe `/dev/tpm-ctl` ONLY if any definition uses
    // `Encrypt=tpm2`, then fail closed with `TPM2_UNSUPPORTED_DIAGNOSTIC` if `has_tpm2 == false`!
    let defs = match load_repart_definitions_with_tpm2(
        opts.definitions_dir.as_deref(),
        opts.factory_reset_only,
        true,
    ) {
        Ok(d) => d,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    if defs.iter().any(|d| d.encrypt == RepartEncryptMode::Tpm2) {
        let has_tpm2 = match query_status_or_software_vault(tpm) {
            Ok(st) => st.has_tpm2,
            Err(e) => return (None, Some(format_tpm_ctl_err("systemd-repart", &e)), 1),
        };
        for def in &defs {
            if let Err(err) = def.ensure_supported_with_tpm2(has_tpm2) {
                let detail = err
                    .detail
                    .as_deref()
                    .unwrap_or(abi::repart::TPM2_UNSUPPORTED_DIAGNOSTIC);
                let label = def
                    .filename
                    .as_deref()
                    .unwrap_or(def.partition_type.as_str());
                return (
                    None,
                    Some(format!("systemd-repart: {label}: {detail} (EOPNOTSUPP)")),
                    1,
                );
            }
        }
    }

    let report_res = match opts.image_path.as_deref() {
        Some(img) => run_gpt_image_mode(img, &defs, &opts, tpm),
        None => run_logical_mode(&defs, &opts, backend, tpm),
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

pub fn run_with(
    args: &[String],
    backend: &mut impl RepartVolumeBackend,
) -> (Option<String>, Option<String>, i32) {
    let mut tpm = OsTpmCtlBackend::new();
    run_with_tpm(args, backend, &mut tpm)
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
        enc_format_calls: usize,
        enc_grow_calls: usize,
        enc_copy_files_seen: usize,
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
            backing_file: &fs::File,
            backing_path: &str,
            _mapper_name: &str,
            unlocked: &UnlockedVolume,
            _data_size: u64,
            def: &RepartDefinition,
            label: &str,
            uuid: &str,
            _mkfs_req: &CowfsMkfsReq,
            _grow_req: &RepartGrowReq,
            root_dir: &Path,
            copy_files: &[RepartCopyFiles],
        ) -> io::Result<()> {
            self.enc_format_calls += 1;
            self.enc_copy_files_seen += copy_files.len();
            backing_file.sync_all()?;
            let total_len = backing_file.metadata()?.len();
            let luks_backing =
                open_luks2_block_backing(Path::new(backing_path), 0, total_len, unlocked, false)
                    .map_err(|e| errno_io(Errno::EIO, &e))?;
            format_cowfs_on_backing(
                Rc::clone(&luks_backing),
                def,
                label,
                uuid,
                root_dir,
                copy_files,
            )
            .map_err(|e| errno_io(Errno::EIO, &e))?;
            if let Some(f) = Rc::try_unwrap(luks_backing)
                .ok()
                .and_then(Luks2BlockBacking::into_inner_file)
            {
                f.sync_all()?;
            }
            Ok(())
        }

        #[allow(clippy::too_many_arguments)]
        fn grow_encrypted_cowfs(
            &mut self,
            backing_file: &fs::File,
            backing_path: &str,
            _mapper_name: &str,
            unlocked: &UnlockedVolume,
            _new_data_size: u64,
            _grow_req: &RepartGrowReq,
        ) -> io::Result<()> {
            self.enc_grow_calls += 1;
            backing_file.sync_all()?;
            let total_len = backing_file.metadata()?.len();
            let luks_backing =
                open_luks2_block_backing(Path::new(backing_path), 0, total_len, unlocked, false)
                    .map_err(|e| errno_io(Errno::EIO, &e))?;
            grow_cowfs_on_backing(Rc::clone(&luks_backing))
                .map_err(|e| errno_io(Errno::EIO, &e))?;
            if let Some(f) = Rc::try_unwrap(luks_backing)
                .ok()
                .and_then(Luks2BlockBacking::into_inner_file)
            {
                f.sync_all()?;
            }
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

    #[test]
    fn h7_refuses_to_wipe_damaged_gpt_or_non_gpt_images_unless_empty_force() {
        let root = temp_dir("h7-empty");
        let defs = root.join("repart.d");
        fs::create_dir_all(&defs).unwrap();
        fs::write(
            defs.join("10-root.conf"),
            "[Partition]\nType=root\nLabel=os-root\nFormat=cowfs\nSizeMinBytes=2M\n",
        )
        .unwrap();

        // 1. Non-GPT image (e.g. raw LUKS2 or arbitrary non-zero header data) MUST fail closed
        //    under default `--empty=allow` AND `--empty=require`, leaving original bytes intact!
        let non_gpt_img = root.join("luks-or-data.img");
        let mut data = vec![0u8; 8 * 1024 * 1024];
        data[0..6].copy_from_slice(b"LUKS\xba\xbe");
        fs::write(&non_gpt_img, &data).unwrap();

        let mut mock = MockRepartBackend::default();
        for mode in ["allow", "require", "refuse"] {
            let (_, err, code) = run_with(
                &s(&[
                    "--definitions",
                    defs.to_str().unwrap(),
                    "--image",
                    non_gpt_img.to_str().unwrap(),
                    &format!("--empty={mode}"),
                ]),
                &mut mock,
            );
            assert_eq!(code, 1, "non-GPT image must fail closed under --empty={mode}");
            let msg = err.unwrap();
            assert!(
                msg.contains("non-zero") || msg.contains("--empty=refuse"),
                "unexpected error for --empty={mode}: {msg}"
            );
            // Verify first 6 bytes were NOT clobbered!
            let mut f = fs::File::open(&non_gpt_img).unwrap();
            let mut magic = [0u8; 6];
            f.read_exact(&mut magic).unwrap();
            assert_eq!(&magic, b"LUKS\xba\xbe");
        }

        // Explicit `--empty=force` DOES overwrite and create valid GPT!
        let (_, force_err, force_code) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                non_gpt_img.to_str().unwrap(),
                "--empty=force",
            ]),
            &mut mock,
        );
        assert_eq!((force_err, force_code), (None, 0));
        let mut f = fs::File::open(&non_gpt_img).unwrap();
        assert_eq!(GptDisk::open(&mut f).unwrap().partitions().len(), 1);

        // 2. Corrupt BOTH primary GPT header (LBA 1) and backup GPT header (last LBA) ->
        //    `GptDisk::open` fails on non-zero damaged GPT -> `--empty=allow` MUST refuse!
        let damaged_img = non_gpt_img;
        {
            let mut df = OpenOptions::new().read(true).write(true).open(&damaged_img).unwrap();
            let len = df.metadata().unwrap().len();
            df.seek(SeekFrom::Start(512)).unwrap();
            io::Write::write_all(&mut df, &[0xFF; 512]).unwrap();
            df.seek(SeekFrom::Start(len - 512)).unwrap();
            io::Write::write_all(&mut df, &[0xFF; 512]).unwrap();
            df.sync_all().unwrap();
        }
        let (_, dmg_err, dmg_code) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                damaged_img.to_str().unwrap(),
                "--empty=allow",
            ]),
            &mut mock,
        );
        assert_eq!(dmg_code, 1, "damaged GPT must fail closed under --empty=allow");
        assert!(dmg_err.unwrap().contains("damaged GPT"));

        // 3. Truly all-zero existing file initializes cleanly under `--empty=allow` AND `--empty=require`!
        let zero_img = root.join("blank-zeros.img");
        fs::write(&zero_img, vec![0u8; 8 * 1024 * 1024]).unwrap();
        let (_, z_err, z_code) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                zero_img.to_str().unwrap(),
                "--empty=require",
            ]),
            &mut mock,
        );
        assert_eq!((z_err, z_code), (None, 0));
        let mut zf = fs::File::open(&zero_img).unwrap();
        assert_eq!(GptDisk::open(&mut zf).unwrap().partitions().len(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h6_h8_h9_gpt_and_logical_encrypted_cowfs_format_copyfiles_and_grow_inner_block_store() {
        let root = temp_dir("h8-h9");
        let defs = root.join("repart.d");
        let src_root = root.join("sysroot-src");
        let keys = root.join("credstore");
        let vols = root.join("volumes");
        let img = root.join("disk-enc.raw");
        fs::create_dir_all(&defs).unwrap();
        fs::create_dir_all(src_root.join("etc/demo")).unwrap();
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&vols).unwrap();

        fs::write(src_root.join("etc/demo/hello.txt"), b"repart-copy-files-ok\n").unwrap();

        let kp = HostCredKeypair::generate().unwrap();
        fs::write(keys.join("host.mlkem1024.pub.json"), kp.public_json().unwrap()).unwrap();
        write_file_atomic_mode(&keys.join("host.mlkem1024.key"), kp.to_json_file().unwrap().as_bytes(), 0o600).unwrap();

        // 1. GPT `--image` with BOTH unencrypted + encrypted (`Encrypt=pqc`) `Format=cowfs` + `CopyFiles=`:
        fs::write(
            defs.join("10-root.conf"),
            "[Partition]\nType=root\nLabel=os-root\nFormat=cowfs\nSizeMinBytes=2M\nSizeMaxBytes=4M\nCopyFiles=/etc/demo:/seeded\n",
        )
        .unwrap();
        fs::write(
            defs.join("20-var.conf"),
            "[Partition]\nType=var\nLabel=os-var\nFormat=cowfs\nEncrypt=pqc\nSizeMinBytes=4M\nGrowFileSystem=yes\nFactoryReset=yes\nCopyFiles=/etc/demo:/var-seeded\n",
        )
        .unwrap();

        let mut mock = MockRepartBackend::default();
        let (_, err1, code1) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--root",
                src_root.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=14M",
                "--empty=create",
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err1, code1), (None, 0));

        // Verify BOTH partitions (unencrypted root AND encrypted PQC var) have real formatted
        // `os-cowfs` `BlockStore`s containing the `CopyFiles=` payloads!
        let (initial_var_store_cap, initial_var_part_len) = {
            let mut f = fs::File::open(&img).unwrap();
            let disk = GptDisk::open(&mut f).unwrap();
            assert_eq!(disk.partitions().len(), 2);

            // Check unencrypted partition 0 (`os-root`) has `/seeded/hello.txt`:
            let p0 = &disk.partitions()[0];
            let b0 = Rc::new(
                SliceBlockBacking::new(
                    open_independent_file(&img, true).unwrap(),
                    p0.start_byte(),
                    p0.end_byte(),
                    BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                    true,
                )
                .unwrap(),
            );
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(b0).await.unwrap());
                let fs0 = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let dir = fs0.lookup(&cred, &fs0.root(), "seeded").await.unwrap();
                let file = fs0.lookup(&cred, &dir.handle, "hello.txt").await.unwrap();
                let open = fs0
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs0.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"repart-copy-files-ok\n");
            });

            // Check encrypted PQC partition 1 (`os-var`) unlocks, opens REAL inner `os-cowfs`
            // `BlockStore`, and contains `/var-seeded/hello.txt`!
            let p1 = &disk.partitions()[1];
            let mut s1 = SliceBlockBacking::new(
                open_independent_file(&img, true).unwrap(),
                p1.start_byte(),
                p1.end_byte(),
                BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                true,
            )
            .unwrap();
            let tokens = read_tokens(&mut s1).unwrap();
            let pqc_tok = tokens
                .values()
                .find(|t| t["type"] == LUKS2_PQC_TOKEN_TYPE)
                .unwrap();
            let pass = unseal_luks2_pqc_token(&kp, pqc_tok, current_unix_secs()).unwrap();
            s1.seek(SeekFrom::Start(0)).unwrap();
            let unlocked = open_from_reader(&mut s1, &pass, &KdfLimits::default()).unwrap();
            let luks_b1 =
                open_luks2_block_backing(&img, p1.start_byte(), p1.end_byte(), &unlocked, true)
                    .unwrap();
            let cap = futures::executor::block_on(async {
                let st = Rc::new(open_block_store(luks_b1).await.unwrap());
                let cap = st.total_bytes();
                let fs1 = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let dir = fs1.lookup(&cred, &fs1.root(), "var-seeded").await.unwrap();
                let file = fs1.lookup(&cred, &dir.handle, "hello.txt").await.unwrap();
                let open = fs1
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs1.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"repart-copy-files-ok\n");
                assert_eq!(fs1.repart_size_bytes().await.unwrap(), Some(cap));
                cap
            });
            (cap, p1.byte_len())
        };

        // 2. Grow GPT disk image from 14M -> 24M: encrypted PQC partition MUST grow its inner
        //    `CowFs` `BlockStore` capacity cleanly AND retain `/var-seeded/hello.txt`!
        let (out_grow, err_grow, code_grow) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=24M",
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err_grow, code_grow), (None, 0));
        let rep_grow: Value = serde_json::from_str(&out_grow.unwrap()).unwrap();
        assert_eq!(rep_grow["changed"], true);
        assert_eq!(rep_grow["entries"][1]["action"], "grow");

        {
            let mut f = fs::File::open(&img).unwrap();
            let disk = GptDisk::open(&mut f).unwrap();
            let p1 = &disk.partitions()[1];
            assert!(p1.byte_len() > initial_var_part_len);
            let mut s1 = SliceBlockBacking::new(
                open_independent_file(&img, true).unwrap(),
                p1.start_byte(),
                p1.end_byte(),
                BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                true,
            )
            .unwrap();
            let tokens = read_tokens(&mut s1).unwrap();
            let pqc_tok = tokens
                .values()
                .find(|t| t["type"] == LUKS2_PQC_TOKEN_TYPE)
                .unwrap();
            let pass = unseal_luks2_pqc_token(&kp, pqc_tok, current_unix_secs()).unwrap();
            s1.seek(SeekFrom::Start(0)).unwrap();
            let unlocked = open_from_reader(&mut s1, &pass, &KdfLimits::default()).unwrap();
            let luks_b1 =
                open_luks2_block_backing(&img, p1.start_byte(), p1.end_byte(), &unlocked, true)
                    .unwrap();
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(luks_b1).await.unwrap());
                assert!(
                    st.total_bytes() > initial_var_store_cap,
                    "encrypted GPT BlockStore capacity must grow ({} <= {})",
                    st.total_bytes(),
                    initial_var_store_cap
                );
                let fs1 = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                assert_eq!(fs1.repart_size_bytes().await.unwrap(), Some(st.total_bytes()));
                let cred = Cred::root();
                let dir = fs1.lookup(&cred, &fs1.root(), "var-seeded").await.unwrap();
                let file = fs1.lookup(&cred, &dir.handle, "hello.txt").await.unwrap();
                let open = fs1
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs1.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"repart-copy-files-ok\n");
            });
        }

        // 3. Logical encrypted volume create (`CopyFiles=`) + grow (`BlockStore::grow_to`):
        let log_defs = root.join("logical.d");
        fs::create_dir_all(&log_defs).unwrap();
        fs::write(
            log_defs.join("20-var-enc.conf"),
            "[Partition]\nType=var\nLabel=log-var-enc\nFormat=cowfs\nEncrypt=key-file\nSizeMinBytes=4M\nGrowFileSystem=yes\nCopyFiles=/etc/demo:/log-seeded\n",
        )
        .unwrap();
        let (_, lerr1, lcode1) = run_with(
            &s(&[
                "--definitions",
                log_defs.to_str().unwrap(),
                "--root",
                src_root.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((lerr1, lcode1), (None, 0));
        assert_eq!(mock.enc_format_calls, 1);
        assert_eq!(mock.enc_copy_files_seen, 1);

        let log_img = vols.join("log-var-enc.img");
        let log_key = keys.join("log-var-enc-var.key");
        let key_bytes = fs::read(&log_key).unwrap();
        let initial_log_cap = {
            let mut f = fs::File::open(&log_img).unwrap();
            let unlocked = open_from_reader(&mut f, &key_bytes, &KdfLimits::default()).unwrap();
            let total = f.metadata().unwrap().len();
            let lb = open_luks2_block_backing(&log_img, 0, total, &unlocked, true).unwrap();
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(lb).await.unwrap());
                let cap = st.total_bytes();
                let fs_log = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let dir = fs_log.lookup(&cred, &fs_log.root(), "log-seeded").await.unwrap();
                let file = fs_log.lookup(&cred, &dir.handle, "hello.txt").await.unwrap();
                let open = fs_log
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs_log.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"repart-copy-files-ok\n");
                cap
            })
        };

        // Grow logical encrypted volume 4M -> 8M -> inner BlockStore grows cleanly!
        fs::write(
            log_defs.join("20-var-enc.conf"),
            "[Partition]\nType=var\nLabel=log-var-enc\nFormat=cowfs\nEncrypt=key-file\nSizeMinBytes=8M\nGrowFileSystem=yes\nCopyFiles=/etc/demo:/log-seeded\n",
        )
        .unwrap();
        let (lout2, lerr2, lcode2) = run_with(
            &s(&[
                "--definitions",
                log_defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--key-dir",
                keys.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((lerr2, lcode2), (None, 0));
        let lrep2: Value = serde_json::from_str(&lout2.unwrap()).unwrap();
        assert_eq!(lrep2["entries"][0]["action"], "grow");
        assert_eq!(mock.enc_grow_calls, 1);
        {
            let mut f = fs::File::open(&log_img).unwrap();
            let unlocked = open_from_reader(&mut f, &key_bytes, &KdfLimits::default()).unwrap();
            let total = f.metadata().unwrap().len();
            let lb = open_luks2_block_backing(&log_img, 0, total, &unlocked, true).unwrap();
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(lb).await.unwrap());
                assert!(st.total_bytes() > initial_log_cap);
            });
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r2_b2_gpt_image_create_plain_grow_keyfile_luks2_grow_and_copyfiles() {
        let root = temp_dir("r2-b2-gpt");
        let defs = root.join("repart.d");
        let src_root = root.join("src");
        let keys = root.join("keys");
        let img = root.join("plain-and-enc.raw");
        fs::create_dir_all(&defs).unwrap();
        fs::create_dir_all(src_root.join("usr/share/seed")).unwrap();
        fs::create_dir_all(&keys).unwrap();
        fs::write(src_root.join("usr/share/seed/payload.txt"), b"wasi-no-try-clone-ok\n").unwrap();

        // Phase 1: Single unencrypted `Format=cowfs` partition with `GrowFileSystem=yes` + `CopyFiles=`.
        fs::write(
            defs.join("10-root.conf"),
            "[Partition]\nType=root\nLabel=os-root-plain\nFormat=cowfs\nSizeMinBytes=2M\nGrowFileSystem=yes\nCopyFiles=/usr/share/seed:/seed\n",
        )
        .unwrap();

        let mut mock = MockRepartBackend::default();
        let (out1, err1, code1) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--root",
                src_root.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=10M",
                "--empty=create",
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err1, code1), (None, 0));
        let rep1: Value = serde_json::from_str(&out1.unwrap()).unwrap();
        assert_eq!(rep1["entries"][0]["action"], "create");

        let init_plain_cap = {
            let mut f = fs::File::open(&img).unwrap();
            let disk = GptDisk::open(&mut f).unwrap();
            let p0 = &disk.partitions()[0];
            let b0 = Rc::new(
                SliceBlockBacking::new(
                    open_independent_file(&img, true).unwrap(),
                    p0.start_byte(),
                    p0.end_byte(),
                    BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                    true,
                )
                .unwrap(),
            );
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(b0).await.unwrap());
                let cap = st.total_bytes();
                let fs0 = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let dir = fs0.lookup(&cred, &fs0.root(), "seed").await.unwrap();
                let file = fs0.lookup(&cred, &dir.handle, "payload.txt").await.unwrap();
                let open = fs0
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs0.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"wasi-no-try-clone-ok\n");
                cap
            })
        };

        // Phase 2: Grow unencrypted GPT partition (`10M -> 18M`), exercising `grow_cowfs_on_gpt_partition`.
        let (out2, err2, code2) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=18M",
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err2, code2), (None, 0));
        let rep2: Value = serde_json::from_str(&out2.unwrap()).unwrap();
        assert_eq!(rep2["changed"], true);
        assert_eq!(rep2["entries"][0]["action"], "grow");

        {
            let mut f = fs::File::open(&img).unwrap();
            let disk = GptDisk::open(&mut f).unwrap();
            let p0 = &disk.partitions()[0];
            let b0 = Rc::new(
                SliceBlockBacking::new(
                    open_independent_file(&img, true).unwrap(),
                    p0.start_byte(),
                    p0.end_byte(),
                    BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                    true,
                )
                .unwrap(),
            );
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(b0).await.unwrap());
                assert!(
                    st.total_bytes() > init_plain_cap,
                    "unencrypted GPT BlockStore must grow ({} <= {})",
                    st.total_bytes(),
                    init_plain_cap
                );
                let fs0 = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let dir = fs0.lookup(&cred, &fs0.root(), "seed").await.unwrap();
                let file = fs0.lookup(&cred, &dir.handle, "payload.txt").await.unwrap();
                let open = fs0
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs0.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"wasi-no-try-clone-ok\n");
            });
        }

        // Phase 3: Append encrypted `Encrypt=key-file` LUKS2 partition with `CopyFiles=` (`18M -> 28M`),
        // then grow it (`28M -> 36M`) verifying inner encrypted `BlockStore` growth + retained payload.
        let key_file = keys.join("var-kf.key");
        fs::write(&key_file, b"0123456789abcdef0123456789abcdef").unwrap();
        fs::write(
            defs.join("10-root.conf"),
            "[Partition]\nType=root\nLabel=os-root-plain\nFormat=cowfs\nSizeMinBytes=2M\nGrowFileSystem=no\n",
        )
        .unwrap();
        fs::write(
            defs.join("20-var-kf.conf"),
            "[Partition]\nType=var\nLabel=os-var-kf\nFormat=cowfs\nEncrypt=key-file\nSizeMinBytes=4M\nGrowFileSystem=yes\nCopyFiles=/usr/share/seed:/kf-seed\n",
        )
        .unwrap();

        let (out3, err3, code3) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--root",
                src_root.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=28M",
                "--key-file",
                key_file.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err3, code3), (None, 0));
        let rep3: Value = serde_json::from_str(&out3.unwrap()).unwrap();
        assert_eq!(rep3["entries"][1]["action"], "create");

        let init_enc_cap = {
            let mut f = fs::File::open(&img).unwrap();
            let disk = GptDisk::open(&mut f).unwrap();
            let p1 = &disk.partitions()[1];
            let mut s1 = SliceBlockBacking::new(
                open_independent_file(&img, true).unwrap(),
                p1.start_byte(),
                p1.end_byte(),
                BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                true,
            )
            .unwrap();
            let unlocked = open_from_reader(
                &mut s1,
                b"0123456789abcdef0123456789abcdef",
                &KdfLimits::default(),
            )
            .unwrap();
            let lb =
                open_luks2_block_backing(&img, p1.start_byte(), p1.end_byte(), &unlocked, true)
                    .unwrap();
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(lb).await.unwrap());
                let cap = st.total_bytes();
                let fs1 = CowFs::open(
                    Rc::clone(&st),
                    Rc::clone(&st),
                    st.volume_id(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_native(Rc::new(|| Timespec { sec: 0, nsec: 0 })),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let dir = fs1.lookup(&cred, &fs1.root(), "kf-seed").await.unwrap();
                let file = fs1.lookup(&cred, &dir.handle, "payload.txt").await.unwrap();
                let open = fs1
                    .open(&cred, &file.handle, VfsOpenOptions::new().read(true))
                    .await
                    .unwrap();
                let mut got = vec![0u8; 64];
                let n = fs1.read_at(&open, &mut got, 0).await.unwrap();
                assert_eq!(&got[..n], b"wasi-no-try-clone-ok\n");
                cap
            })
        };

        let (out4, err4, code4) = run_with(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=36M",
                "--key-file",
                key_file.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err4, code4), (None, 0));
        let rep4: Value = serde_json::from_str(&out4.unwrap()).unwrap();
        assert_eq!(rep4["entries"][1]["action"], "grow");

        {
            let mut f = fs::File::open(&img).unwrap();
            let disk = GptDisk::open(&mut f).unwrap();
            let p1 = &disk.partitions()[1];
            let mut s1 = SliceBlockBacking::new(
                open_independent_file(&img, true).unwrap(),
                p1.start_byte(),
                p1.end_byte(),
                BLOCK_STORE_DEFAULT_SECTOR_SIZE,
                true,
            )
            .unwrap();
            let unlocked = open_from_reader(
                &mut s1,
                b"0123456789abcdef0123456789abcdef",
                &KdfLimits::default(),
            )
            .unwrap();
            let lb =
                open_luks2_block_backing(&img, p1.start_byte(), p1.end_byte(), &unlocked, true)
                    .unwrap();
            futures::executor::block_on(async {
                let st = Rc::new(open_block_store(lb).await.unwrap());
                assert!(st.total_bytes() > init_enc_cap);
            });
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repart_encrypt_tpm2_seals_pre_unlock_pcrs_grows_after_pcr14_and_fails_closed_on_software_vault()
    {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
        use abi::tpm_ctl::STAGE2_EXT_PCR;

        let root = temp_dir("tpm2-e2e");
        let defs = root.join("repart.d");
        let vols = root.join("volumes");
        let img = root.join("disk-tpm2.raw");
        fs::create_dir_all(&defs).unwrap();
        fs::create_dir_all(&vols).unwrap();

        fs::write(
            defs.join("20-var-tpm2.conf"),
            "[Partition]\nType=var\nLabel=os-var-tpm2\nFormat=cowfs\nEncrypt=tpm2\nSizeMinBytes=4M\nGrowFileSystem=yes\nFactoryReset=yes\n",
        )
        .unwrap();

        // 1. SoftwareVault (`has_tpm2 == false`) MUST fail closed with EOPNOTSUPP diagnostic!
        let mut mock = MockRepartBackend::default();
        let mut sw_tpm = MockTpmCtlBackend::software_vault();
        let (_, sw_err, sw_code) = run_with_tpm(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
            ]),
            &mut mock,
            &mut sw_tpm,
        );
        assert_eq!(sw_code, 1);
        assert!(sw_err.unwrap().contains(TPM2_UNSUPPORTED_DIAGNOSTIC));
        assert!(!vols.join("os-var-tpm2.img").exists());

        // 2. Active hardware TPM2 seals 32B passphrase to PRE_UNLOCK_PCRS (11+12+13), writes
        //    `"systemd-tpm2"` token, and unlocks + grows cleanly even after Stage 2 extends PCR 14!
        let mut hw_tpm = MockTpmCtlBackend::hardware_sha384();
        let (out1, err1, code1) = run_with_tpm(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
            &mut hw_tpm,
        );
        assert_eq!((err1, code1), (None, 0));
        let rep1: Value = serde_json::from_str(&out1.unwrap()).unwrap();
        assert_eq!(rep1["entries"][0]["action"], "create");
        assert_eq!(rep1["entries"][0]["encrypt"], "tpm2");
        assert_eq!(hw_tpm.seal_calls, 1);

        let vol_img = vols.join("os-var-tpm2.img");
        {
            let mut f = fs::File::open(&vol_img).unwrap();
            let tokens = read_tokens(&mut f).unwrap();
            let tpm_tok_val = tokens
                .values()
                .find(|t| t["type"] == LUKS2_TPM2_TOKEN_TYPE)
                .expect("systemd-tpm2 token present");
            let tok: Luks2Tpm2Token = serde_json::from_value(tpm_tok_val.clone()).unwrap();
            assert_eq!(tok.tpm2_pcrs, PRE_UNLOCK_PCRS.to_vec());
            assert!(tok.tpm2_pcrlock);
            assert!(tok.validate(true).is_ok());
        }

        // Extend PCR 14 (Stage 2 sysext/confext) — grow must STILL unseal & grow inner BlockStore!
        hw_tpm.extend_pcr(STAGE2_EXT_PCR, b"sysext-merge-after-unlock");
        fs::write(
            defs.join("20-var-tpm2.conf"),
            "[Partition]\nType=var\nLabel=os-var-tpm2\nFormat=cowfs\nEncrypt=tpm2\nSizeMinBytes=8M\nGrowFileSystem=yes\nFactoryReset=yes\n",
        )
        .unwrap();
        let (out2, err2, code2) = run_with_tpm(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--volume-dir",
                vols.to_str().unwrap(),
                "--json=short",
            ]),
            &mut mock,
            &mut hw_tpm,
        );
        assert_eq!((err2, code2), (None, 0));
        let rep2: Value = serde_json::from_str(&out2.unwrap()).unwrap();
        assert_eq!(rep2["entries"][0]["action"], "grow");
        assert_eq!(hw_tpm.unseal_calls, 1);

        // 3. Raw GPT image mode with `Encrypt=tpm2` also creates and grows cleanly!
        fs::write(
            defs.join("20-var-tpm2.conf"),
            "[Partition]\nType=var\nLabel=os-var-tpm2\nFormat=cowfs\nEncrypt=tpm2\nSizeMinBytes=4M\nGrowFileSystem=yes\n",
        )
        .unwrap();
        let (_, gpt_err, gpt_code) = run_with_tpm(
            &s(&[
                "--definitions",
                defs.to_str().unwrap(),
                "--image",
                img.to_str().unwrap(),
                "--size=12M",
                "--empty=create",
                "--json=short",
            ]),
            &mut mock,
            &mut hw_tpm,
        );
        assert_eq!((gpt_err, gpt_code), (None, 0));
        assert_eq!(hw_tpm.seal_calls, 2);

        let _ = fs::remove_dir_all(&root);
    }
}
