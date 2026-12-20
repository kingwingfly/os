//! Two-Stage Standalone Offline Boot (`#56` L3c, Blueprint §1.2, §2.2, `contract.md` §5):
//!
//! `Stage 0 -> Stage 1 initramfs (tmpfs) -> cowfsck -> os-cowfs root / ForkOnBusy -> switch_root -> Stage 2`
//!
//! Zero network RPCs, zero `RootCloudDriver`, zero `seed_from_authority`:
//! - Stage 0 verifies a local Release v2 bundle (signature, digests, monotonic generation) and
//!   creates a Stage 1 `tmpfs` `/` populated from `Kind::Initramfs`, mounting `/proc` (`ProcFs`
//!   backed 100% locally by `LocalProcessTable`), local `/dev` (`DevTmpFs` + `/dev/vdN` `VblkRegistry`,
//!   ZERO remote devices), `/dev/pts`, `/run` (`tmpfs`), and Stage 1 `/usr` (`ro,nodev`), injecting
//!   `/run/os/boot-profile.json` (`0444`), and starting PID 1 (`uid 0`, `start_time = boot_ns`)
//!   running `/init`.
//! - Stage 1 (`early_init`) verifies `COWFS_FORMAT_VERSION` FIRST (`EPROTONOSUPPORT` -> Stage 1
//!   recovery chooser; NEVER wipes or reformats user data), runs `cowfsck` pre-mount integrity
//!   check (corruption -> recovery/snapshot rollback), provisions and atomically seeds
//!   `RootTemplate` on first boot (epoch 1), or opens an existing volume (`ForkOnBusy` creates an
//!   O(1) persistent fork with `ephemeral_if_unmodified = true`; `Exclusive` fails `EBUSY` into
//!   recovery), mounts `os-cowfs` at `/sysroot`, mounts Stage 2 Release v2 `/usr` (`ro,nodev`) at
//!   `/sysroot/usr`, mounts fresh `tmpfs` (`01777`) at `/sysroot/tmp`, writes `/run/os/root`
//!   (`0444`), and executes Contract §5 `switch_root` verbatim (preserving PID 1 & `start_time`,
//!   reclaiming Stage 1 `tmpfs` strictly within `st_dev`).

use crate::cowfs_bridge::{
    BootOpenError, CloseCleanPruneOutcome, DirtyFlushGuard, JsCowfsStore, bind_dirty_flush_timer,
    close_clean_with_prune_fs, cowfsck_volume_stores, now_timespec,
    open_for_boot_stores_detailed_pinned,
};
use crate::mounts::{js_errno, map_vfs_err};
use crate::release_v2::{
    VerifiedAssetBlobStore, compose_system_image_entries, image_to_vfs_entries,
    read_verified_image_file,
};
use crate::vfs_engine::JsDeviceBackend;
use abi::contract::{InstanceIdentity, fs_magic, mount_flags, umount_flags};
use abi::fs::{FsId, OpenOptions, SetAttr, Timespec, WriteAt};
use abi::{Errno, ProcState, S_IFDIR, S_IFREG, Stat, StatFs};
use cowfs::{CowFs, CowFsConfig, CowFsVolumeDevice};
use cowtree::{
    ArenaConfig, COWFS_FORMAT_VERSION, ForkRequest, HeadStore, PackStore, VolumeId, WriterMode,
};
use image::{Image, Kind, Node};
use kernel::accounts::{AccountFs, LocalAccountStore, MemoryAccountFs, parse_group, parse_passwd};
use kernel::proc_table::{LocalCred, LocalProcessTable, ReexecSpec, SpawnSpec};
use os_core::permissions::Identity;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use vfs::cgroupfs::{
    CgroupBridge, CgroupCpuStat, CgroupDirInfo, CgroupFs, CgroupIoDeviceStat, CgroupMemoryEvents,
    CgroupPidsEvents,
};
use vfs::debugfs::new_debugfs;
use vfs::devfs::{DevPtsFs, DevTmpFs};
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry, DmNodeManager};
use vfs::imagefs::{BlobStore, ImageFs};
use vfs::memfs::MemFs;
use vfs::mqueue::MqueueFs;
use vfs::procfs::{EmptyProcProvider, ProcFs, ProcMetaSnapshot};
use vfs::securityfs::new_securityfs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::vblk::{VblkDeviceBackend, VblkRegistry};
use vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsType, MountBacking, MountFlags, StartAnchor, Vfs,
};
use wasm_bindgen::prelude::*;

/// Current schema version of `/run/os/boot-profile.json` and `os-boot-profile-v1` IDB store.
pub const BOOT_PROFILE_VERSION: u32 = 1;
/// Read-only runtime path where Stage 0 injects the persisted boot profile (`0444`).
pub const BOOT_PROFILE_PATH: &str = "/run/os/boot-profile.json";
/// Read-only runtime path where Stage 1 records the active `os-cowfs` root metadata (`0444`).
pub const MOUNTED_ROOT_INFO_PATH: &str = "/run/os/root";
/// Read-only runtime path where Stage 1 writes the `cowfsck` report when verification runs (`0444`).
pub const COWFSCK_REPORT_PATH: &str = "/run/os/cowfsck.json";
/// Default Stage 2 PID 1 executable path after `switch_root`.
pub const DEFAULT_STAGE2_INIT: &str = "/usr/bin/init";

const HOST_LABEL: &str = "browser";

/// Writer lock acquisition policy stored in [`RootSpec::CowFs`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootWriterMode {
    /// If another tab holds the Web Lock, create an O(1) persistent fork (`ephemeral_if_unmodified = true`).
    #[default]
    ForkOnBusy,
    /// Fail with `EBUSY` into the Stage 1 recovery chooser if another tab holds the Web Lock.
    Exclusive,
}

impl BootWriterMode {
    pub fn to_cowtree_mode(self) -> WriterMode {
        match self {
            Self::ForkOnBusy => WriterMode::ForkOnBusy,
            Self::Exclusive => WriterMode::Exclusive,
        }
    }
}

/// Root filesystem specification persisted in the local `os-boot-profile-v1` IndexedDB store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootSpec {
    CowFs {
        /// `None` on first boot (Stage 1 creates a new volume UUID, persists it, and seeds `RootTemplate`).
        volume_uuid: Option<String>,
        #[serde(default)]
        writer_mode: BootWriterMode,
    },
    /// Read-only immutable snapshot root (`contract.md` §1, §5; Codex Finding #32).
    Snapshot {
        volume_uuid: String,
        snapshot: String,
    },
    /// Ephemeral `tmpfs`-backed root populated from `RootTemplate` (nothing persisted to `os-cowfs`).
    Ephemeral,
    /// Legacy explicit opt-in cloud root (NOT used by standalone offline boot).
    CloudOptIn {
        #[serde(default)]
        subpath: Option<String>,
    },
}

impl Default for RootSpec {
    fn default() -> Self {
        Self::CowFs {
            volume_uuid: None,
            writer_mode: BootWriterMode::ForkOnBusy,
        }
    }
}

/// Persisted local boot profile (`os-boot-profile-v1`), injected by Stage 0 at `/run/os/boot-profile.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootProfile {
    pub version: u32,
    pub root: RootSpec,
    /// `"user"` (default) or `"root"`.
    pub default_user: String,
    /// Optional pinned Release v2 generation SHA-256 (`None` = active installed generation).
    pub generation: Option<String>,
    /// When `true`, Stage 1 pauses in the interactive recovery chooser before mounting `/sysroot`.
    pub recovery: bool,
    /// Stage 0 reserved the local UUID for initial provisioning.
    #[serde(default)]
    pub pending_provision: bool,
}

impl Default for BootProfile {
    fn default() -> Self {
        Self {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::default(),
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        }
    }
}

impl BootProfile {
    pub fn validate(&self) -> vfs::Result<()> {
        if self.version != BOOT_PROFILE_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        if self.default_user != "root" && !abi::homed::valid_homed_username(&self.default_user) {
            return Err(Errno::EINVAL);
        }
        match &self.root {
            RootSpec::CowFs {
                volume_uuid: Some(uuid),
                ..
            } if uuid.is_empty()
                || uuid.len() > 128
                || uuid.contains('/')
                || uuid.contains('\0') =>
            {
                return Err(Errno::EINVAL);
            }
            RootSpec::Snapshot {
                volume_uuid,
                snapshot,
            } if volume_uuid.is_empty()
                || volume_uuid.len() > 128
                || volume_uuid.contains('/')
                || volume_uuid.contains('\0')
                || snapshot.is_empty()
                || snapshot.len() > 128
                || snapshot.contains('/')
                || snapshot.contains('\0') =>
            {
                return Err(Errno::EINVAL);
            }
            _ => {}
        }
        if let Some(generation) = &self.generation
            && !abi::boot::is_lower_hex_sha384(generation)
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Metadata written atomically to `/run/os/root` (`0444`) before `switch_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedRootInfo {
    pub fstype: String,
    pub volume_uuid: String,
    pub forked_from: Option<String>,
    pub base_epoch: u64,
    pub ephemeral_if_unmodified: bool,
    pub first_boot_seeded: bool,
    pub writer_mode: BootWriterMode,
    pub mounted_at: u64,
}

/// Current lifecycle stage of a two-stage standalone boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootStage {
    Stage0,
    Stage0Menu,
    Stage1,
    Stage1Recovery,
    Stage2,
}

/// Structured reason why Stage 1 entered the recovery chooser instead of mounting `/sysroot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveryReason {
    Requested,
    IncompatibleFormat {
        found_version: Option<u32>,
        expected_version: u32,
    },
    CorruptVolume {
        detail: String,
        snapshots: Vec<String>,
    },
    VolumeBusy {
        volume_uuid: String,
    },
    AccountResolutionFailed {
        default_user: String,
        detail: String,
    },
    /// Greenfield cutover: an existing local `os-cowfs` root lacks the Phase 4 `"amutable-v1"`
    /// strict RO layout stamp (or its baked `/etc` digest disagrees) and must be reset before boot.
    AmutableLegacyEtcResetRequired {
        found_layout: Option<String>,
        expected_layout: String,
    },
    IoError {
        errno: String,
        detail: String,
    },
}

/// Recovery state exposed to the Stage 1 interactive recovery shell / UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryState {
    pub reason: RecoveryReason,
    pub volume_uuid: Option<String>,
    pub available_snapshots: Vec<String>,
    pub message: String,
}

/// Snapshot of PID 1 identity and timestamps (`contract.md` §5: preserved across `switch_root`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pid1Snapshot {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub path: String,
    pub argv: Vec<String>,
    pub started: u64,
    pub started_ticks: u64,
    pub cwd: String,
}

/// Snapshot of the separate Stage 2 non-PID-1 console login process (`Codex Finding #2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleProcSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub user: String,
    pub home: String,
    pub shell: String,
    pub cwd: String,
    pub tty: Option<String>,
}

/// Complete observable status snapshot of a [`TwoStageBoot`] instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootStatusSnapshot {
    pub stage: BootStage,
    pub instance_id: String,
    pub pid1: Pid1Snapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_proc: Option<ConsoleProcSnapshot>,
    pub boot_profile: BootProfile,
    pub mounted_root: Option<MountedRootInfo>,
    pub recovery: Option<RecoveryState>,
    pub banners: Vec<String>,
    pub fsck_report: Option<cowfs::FsckReport>,
    pub stage1_reclaimed_entries: usize,
    pub stage1_tmpfs_dropped: bool,
}

/// Parsed Release v3 images required for a standalone offline boot.
#[derive(Clone, Debug)]
pub struct ReleaseImages {
    pub initramfs: Image,
    /// Optional exact raw UTF-8 JSON bytes of `initramfs` (`images/<id>.json`).
    /// Mandatory when `trust` / `release_binding` is present so Stage 1 verifies
    /// `SHA-384(initramfs_raw) == release.initramfs` before mounting.
    pub initramfs_raw: Option<Vec<u8>>,
    pub root_template: Image,
    pub base: Image,
    pub extensions: Vec<Image>,
    /// Trust v3 anchor. ESP kernel & initramfs descriptors MUST verify against adjacent `.sig`
    /// files under `os.kernel.v3` (ML-DSA-87); missing trust fails closed unless
    /// `allow_unsigned_kernel` is explicitly set for tests/dev.
    pub trust: Option<image::Trust>,
    /// Optional signed raw `WasmKernelDescriptor` JSON bytes seeded into an ESP.
    pub kernel_descriptor_raw: Option<Vec<u8>>,
    /// Optional detached `os.kernel.v3` signature bytes seeded alongside `vmlinuz-os-wasm`.
    pub kernel_signature_raw: Option<Vec<u8>>,
    /// Optional signed raw `os.wasm.initramfs` descriptor JSON bytes seeded into an ESP.
    pub initramfs_descriptor_raw: Option<Vec<u8>>,
    /// Optional detached `os.kernel.v3` signature bytes seeded alongside `initramfs-os.img`.
    pub initramfs_signature_raw: Option<Vec<u8>>,
    /// Optional authenticated Release v3 binding digests (F1/H2/C2) enforced against mounted
    /// initramfs bytes and ESP kernel/initramfs descriptors.
    pub release_binding: Option<crate::linux_boot::ReleaseKernelBinding>,
    /// Explicit dev/test escape hatch ONLY honored when `trust.is_none()` and
    /// `release_binding.is_none()`. Production callers must leave this `false`.
    pub allow_unsigned_kernel: bool,
}

impl ReleaseImages {
    fn esp_seed_artifacts(&self) -> crate::linux_boot::EspSeedArtifacts<'_> {
        let authenticated_upgrade = match (
            self.trust.as_ref(),
            self.release_binding.as_ref(),
            self.kernel_descriptor_raw.as_deref(),
            self.kernel_signature_raw.as_deref(),
            self.initramfs_descriptor_raw.as_deref(),
            self.initramfs_signature_raw.as_deref(),
        ) {
            (Some(t), Some(b), Some(kr), Some(ks), Some(ir), Some(is)) => {
                crate::linux_boot::AuthenticatedEspUpgrade::verify(t, b, kr, ks, ir, is).ok()
            }
            _ => None,
        };
        crate::linux_boot::EspSeedArtifacts {
            kernel_raw: self.kernel_descriptor_raw.as_deref(),
            kernel_sig: self.kernel_signature_raw.as_deref(),
            initramfs_desc_raw: self.initramfs_descriptor_raw.as_deref(),
            initramfs_sig: self.initramfs_signature_raw.as_deref(),
            initramfs_sha384: self
                .release_binding
                .as_ref()
                .map(|b| b.initramfs_sha384.as_str()),
            authenticated_upgrade,
        }
    }

    fn resolve_verified_initramfs(&self) -> vfs::Result<Image> {
        if let Some(ref binding) = self.release_binding {
            let Some(raw) = self.initramfs_raw.as_deref() else {
                return Err(Errno::EACCES);
            };
            binding.verify_initramfs_image_bytes(raw)?;
            let parsed = Image::parse(raw).map_err(|_| Errno::EINVAL)?;
            if parsed.kind != image::Kind::Initramfs {
                return Err(Errno::EINVAL);
            }
            Ok(parsed)
        } else if self.trust.is_some() {
            Err(Errno::EACCES)
        } else if let Some(raw) = self.initramfs_raw.as_deref() {
            let parsed = Image::parse(raw).map_err(|_| Errno::EINVAL)?;
            if parsed.kind != image::Kind::Initramfs {
                return Err(Errno::EINVAL);
            }
            Ok(parsed)
        } else {
            Ok(self.initramfs.clone())
        }
    }

    fn verify_mounted_initramfs_bytes(&self) -> vfs::Result<()> {
        self.resolve_verified_initramfs().map(|_| ())
    }

    fn verify_seed_kernel_before_esp(&self) -> vfs::Result<()> {
        if self.trust.is_none() {
            if !self.allow_unsigned_kernel || self.release_binding.is_some() {
                return Err(Errno::EACCES);
            }
            return Ok(());
        }
        let trust = self.trust.as_ref().expect("checked above");
        let Some(ref binding) = self.release_binding else {
            return Err(Errno::EACCES);
        };
        self.verify_mounted_initramfs_bytes()?;
        match (
            self.kernel_descriptor_raw.as_deref(),
            self.kernel_signature_raw.as_deref(),
            self.initramfs_descriptor_raw.as_deref(),
            self.initramfs_signature_raw.as_deref(),
        ) {
            (Some(k_raw), Some(k_sig), Some(i_raw), Some(i_sig)) => {
                crate::linux_boot::AuthenticatedEspUpgrade::verify(
                    trust, binding, k_raw, k_sig, i_raw, i_sig,
                )?;
                Ok(())
            }
            (None, None, None, None) => Ok(()),
            _ => Err(Errno::EACCES),
        }
    }
}

/// Portable two-stage standalone offline boot runtime.
///
/// Works identically over in-memory stores (`MemoryHeadStore`/`MemoryPackStore`/`MemoryBlobStore`)
/// in native Rust integration tests and over OPFS + strict IndexedDB + Web Locks (`JsCowfsStore`
/// + `VerifiedAssetBlobStore`) inside a browser Worker via [`OfflineBootRuntime`].
pub struct TwoStageBoot<
    H: HeadStore + 'static,
    P: PackStore + 'static,
    B: BlobStore + Clone + 'static,
> {
    instance_id: String,
    boot_profile: BootProfile,
    stage: BootStage,
    vfs: Vfs,
    proc_table: Rc<RefCell<LocalProcessTable>>,
    dev_fs: Rc<DevTmpFs<DmCryptDeviceBackend<VblkDeviceBackend<JsDeviceBackend>>>>,
    _dev_pts: Rc<DevPtsFs<JsDeviceBackend>>,
    vblk: Rc<VblkRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
    head_store: Rc<H>,
    pack_store: Rc<P>,
    blobs: B,
    release: ReleaseImages,
    cowfs: Option<Rc<CowFs<H, P>>>,
    dirty_flush_guard: Option<DirtyFlushGuard>,
    esp_cowfs: Option<Rc<CowFs<H, P>>>,
    esp_dirty_guard: Option<DirtyFlushGuard>,
    active_boot_entry: Option<abi::boot::ActiveBootEntry>,
    boot_policy: crate::linux_boot::BootPolicyCell,
    boot_ctl: crate::boot_ctl::BootCtlState,
    /// Headless `TwoStageBoot` harness does not run `init.wasm`'s `boot-complete.target`, so a
    /// clean Stage 2 shutdown (`close_clean_with_prune`) blesses the live `attempt_id` unless a
    /// test disables this flag to simulate an unblessed crash! Real browser `Kernel` NEVER
    /// auto-blesses.
    auto_bless_on_clean_stage2_close: bool,
    selected_init_path: String,
    home_cowfs: Option<Rc<dyn Filesystem>>,
    var_cowfs: Option<Rc<dyn Filesystem>>,
    root_home_cowfs: Option<Rc<dyn Filesystem>>,
    dps_cowfs: Vec<Rc<CowFs<H, P>>>,
    dps_dirty_guards: Vec<DirtyFlushGuard>,
    ext_state: Rc<RefCell<crate::ext_bridge::ExtManagerState>>,
    homed_state: Rc<RefCell<crate::homed_bridge::HomedManagerState>>,
    mounted_root: Option<MountedRootInfo>,
    recovery: Option<RecoveryState>,
    fsck_report: Option<cowfs::FsckReport>,
    banners: Vec<String>,
    clock_fn: Rc<dyn Fn() -> Timespec>,
    stage1_fs_weak: Weak<MemFs>,
    stage1_reclaimed_entries: usize,
    console_pid: u32,
    console_pty: Option<u32>,
    console_user: Option<String>,
    console_home: Option<String>,
    console_shell: Option<String>,
    closed: bool,
}

fn timespec_pair(clock: &Rc<dyn Fn() -> Timespec>) -> Box<dyn Fn() -> (u64, u32)> {
    let clock = Rc::clone(clock);
    Box::new(move || {
        let ts = (clock)();
        (ts.sec, ts.nsec)
    })
}

fn timespec_pair_rc(clock: &Rc<dyn Fn() -> Timespec>) -> Rc<dyn Fn() -> (u64, u32)> {
    let clock = Rc::clone(clock);
    Rc::new(move || {
        let ts = (clock)();
        (ts.sec, ts.nsec)
    })
}

fn errno_name(e: Errno) -> String {
    serde_json::to_value(e)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{e:?}"))
}

pub(crate) fn make_uuid() -> vfs::Result<String> {
    let hex = crate::random_hex(16)?;
    Ok(format!(
        "{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    ))
}

async fn write_file_on_vfs(vfs: &Vfs, path: &str, bytes: &[u8], mode: u16) -> vfs::Result<()> {
    let _ = vfs.unlinkat(1, StartAnchor::Root, path, false).await;
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            path,
            abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let n = match vfs.pwrite(1, fd, &bytes[off as usize..], off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                return Err(e);
            }
        };
        if n == 0 {
            let _ = vfs.close(1, fd).await;
            return Err(Errno::EIO);
        }
        off += n as u64;
    }
    vfs.close(1, fd).await?;
    vfs.setattrat(
        1,
        StartAnchor::Root,
        path,
        &SetAttr {
            mode: Some(mode),
            uid: Some(0),
            gid: Some(0),
            ..SetAttr::default()
        },
        true,
    )
    .await?;
    Ok(())
}

async fn ensure_dir_on_vfs(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    if let Ok(st) = vfs.statat(1, StartAnchor::Root, path, false).await {
        return if st.kind() == S_IFDIR {
            Ok(())
        } else {
            Err(Errno::ENOTDIR)
        };
    }
    match vfs.mkdirat(1, StartAnchor::Root, path, mode).await {
        Ok(_) | Err(Errno::EEXIST) => Ok(()),
        Err(e) => Err(e),
    }
}

async fn read_file_as_pid(vfs: &Vfs, pid: u32, path: &str) -> vfs::Result<Vec<u8>> {
    let fd = vfs
        .openat(pid, StartAnchor::Root, path, abi::O_RDONLY, 0)
        .await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut chunk = vec![0u8; 65_536];
    loop {
        let n = match vfs.pread(pid, fd, &mut chunk, off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(pid, fd).await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        off += n as u64;
    }
    vfs.close(pid, fd).await?;
    Ok(out)
}

async fn write_file_as_pid(
    vfs: &Vfs,
    pid: u32,
    path: &str,
    bytes: &[u8],
    mode: u16,
) -> vfs::Result<usize> {
    let fd = vfs
        .openat(
            pid,
            StartAnchor::Root,
            path,
            abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let n = match vfs.pwrite(pid, fd, &bytes[off as usize..], off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(pid, fd).await;
                return Err(e);
            }
        };
        if n == 0 {
            let _ = vfs.close(pid, fd).await;
            return Err(Errno::EIO);
        }
        off += n as u64;
    }
    vfs.close(pid, fd).await?;
    Ok(bytes.len())
}

#[derive(Clone, Debug)]
struct ResolvedConsoleAccount {
    uid: u32,
    gid: u32,
    groups: BTreeSet<u32>,
    user: String,
    home: String,
    shell: String,
}

async fn resolve_default_account_at_prefix(
    vfs: &Vfs,
    prefix: &str,
    default_user: &str,
) -> Result<ResolvedConsoleAccount, String> {
    let passwd_path = if prefix.is_empty() || prefix == "/" {
        "/etc/passwd".to_string()
    } else {
        format!("{prefix}/etc/passwd")
    };
    let group_path = if prefix.is_empty() || prefix == "/" {
        "/etc/group".to_string()
    } else {
        format!("{prefix}/etc/group")
    };
    let passwd_bytes = read_file_as_pid(vfs, 1, &passwd_path)
        .await
        .map_err(|e| format!("failed to read {passwd_path}: {}", e.text()))?;
    let passwd_text = std::str::from_utf8(&passwd_bytes)
        .map_err(|_| format!("{passwd_path} is not valid UTF-8"))?;
    let passwd_entries =
        parse_passwd(passwd_text).map_err(|e| format!("invalid {passwd_path}: {e}"))?;
    let entry = passwd_entries
        .into_iter()
        .find(|e| e.name == default_user)
        .ok_or_else(|| {
            format!("configured default_user {default_user:?} not found in {passwd_path}")
        })?;

    let group_bytes = read_file_as_pid(vfs, 1, &group_path)
        .await
        .map_err(|e| format!("failed to read {group_path}: {}", e.text()))?;
    let group_text = std::str::from_utf8(&group_bytes)
        .map_err(|_| format!("{group_path} is not valid UTF-8"))?;
    let group_entries =
        parse_group(group_text).map_err(|e| format!("invalid {group_path}: {e}"))?;
    let mut groups = BTreeSet::from([entry.gid]);
    for g in &group_entries {
        if g.members.iter().any(|m| m == &entry.name) {
            groups.insert(g.gid);
        }
    }
    Ok(ResolvedConsoleAccount {
        uid: entry.uid,
        gid: entry.gid,
        groups,
        user: entry.name,
        home: if entry.home.is_empty() {
            "/".to_string()
        } else {
            entry.home
        },
        shell: if entry.shell.is_empty() {
            "/bin/sh".to_string()
        } else {
            entry.shell
        },
    })
}

pub(crate) async fn original_mount_attachment(
    vfs: &Vfs,
    path: &str,
) -> vfs::Result<Option<(vfs::MountId, vfs::MountAttachment)>> {
    let target = match vfs
        .resolve_open(1, StartAnchor::Root, path, abi::O_PATH | abi::O_NOFOLLOW)
        .await
    {
        Ok(vfs::WalkResult::Found { pin, entry, .. }) => (pin, entry),
        Ok(_) | Err(Errno::ENOENT) => return Ok(None),
        Err(e) => return Err(e),
    };
    let ns = vfs.system_namespace();
    let ns = ns.borrow();
    let mount = ns.entry(target.0.id()).ok_or(Errno::ESTALE)?;
    let Some(att) = &mount.parent else {
        return Ok(None);
    };
    if mount.root != target.1.handle {
        return Ok(None);
    }
    Ok(Some((
        target.0.id(),
        vfs::MountAttachment {
            parent_pin: att.parent_pin.clone(),
            mountpoint: att.mountpoint.clone(),
            mountpoint_open: att.mountpoint_open.clone(),
            mp_parent_node: att.mp_parent_node,
            mp_parent_handle: att.mp_parent_handle.clone(),
            mp_name: att.mp_name.clone(),
        },
    )))
}

pub(crate) fn cowfs_volume_device_for_subvol<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: Rc<CowFs<H, P>>,
    subvol: &str,
) -> CowFsVolumeDevice<H, P> {
    CowFsVolumeDevice::from_mounted_subvol(fs, subvol)
}

/// Full set of boot-created mounts and all allocated [`vfs::MountId`]s (including cloned
/// `MS_REC | MS_BIND` descendants) for safe pre-pivot rollback (`#134` R5-H13 / R6-H10 / R6-H11).
#[derive(Clone, Debug, Default)]
pub struct TrackedBootMounts {
    pub entries: Vec<(String, vfs::MountId)>,
    pub owned_ids: std::collections::BTreeSet<vfs::MountId>,
    /// Set to `true` when rollback could not unwind every owned mount or left a moved carrier
    /// preserved under `/sysroot`, instructing `Stage1BootAttempt::cleanup` not to detach it.
    pub blocked_rollback: bool,
}

impl TrackedBootMounts {
    pub fn record(&mut self, target: String, ids: Vec<vfs::MountId>) {
        if let Some(&root_id) = ids.first() {
            self.entries.push((target, root_id));
            self.owned_ids.extend(ids);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.owned_ids.is_empty()
    }
}

async fn umount2_expected_owned_seam(
    vfs: &Vfs,
    pid: u32,
    target: &str,
    flags: u32,
    expected: vfs::MountId,
    owned: &std::collections::BTreeSet<vfs::MountId>,
) -> vfs::Result<()> {
    vfs.umount2_expected_owned(pid, target, flags, expected, owned)
        .await
}

pub(crate) async fn move_mount_expected_source_seam(
    vfs: &Vfs,
    pid: u32,
    source: &str,
    target: &str,
    flags: u64,
    expected_source: vfs::MountId,
) -> vfs::Result<vfs::MountId> {
    vfs.move_mount_expected_source(pid, source, target, flags, expected_source)
        .await
}

/// Unwind ONLY exact boot-created mounts in reverse order using `MNT_DETACH | UMOUNT_NOFOLLOW`
/// with full owned-subtree verification (`#134` R5-H13 / R6-H10).
/// Returns `(cleanup_errors, still_attached_mount_ids)` — returns `EBUSY` without detaching
/// whenever any foreign descendant mount sits beneath an owned bind, and also reports any cloned
/// `MS_REC | MS_BIND` descendant still attached elsewhere.
pub(crate) async fn rollback_boot_mounts(
    vfs: &Vfs,
    ns: &Rc<RefCell<vfs::MountNamespace>>,
    created_mounts: TrackedBootMounts,
) -> (Vec<String>, Vec<vfs::MountId>) {
    let mut errors = Vec::new();
    let mut remaining = Vec::new();
    let owned = created_mounts.owned_ids;
    for (bound_dst, mount_id) in created_mounts.entries.into_iter().rev() {
        let res = umount2_expected_owned_seam(
            vfs,
            1,
            &bound_dst,
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            mount_id,
            &owned,
        )
        .await;
        let still_attached = ns.borrow().contains_mount(mount_id);
        if still_attached && !remaining.contains(&mount_id) {
            remaining.push(mount_id);
        }
        match res {
            Err(ue) => errors.push(format!(
                "unmounting {bound_dst} (mount_id={}): {ue:?}",
                mount_id.0
            )),
            Ok(()) if still_attached => errors.push(format!(
                "unmounting {bound_dst} (mount_id={}): mount remained attached (EBUSY)",
                mount_id.0
            )),
            Ok(()) => {}
        }
    }
    {
        let ns_ref = ns.borrow();
        for &owned_id in &owned {
            if ns_ref.contains_mount(owned_id) && !remaining.contains(&owned_id) {
                remaining.push(owned_id);
                errors.push(format!(
                    "owned cloned mount (mount_id={}) remained attached (EBUSY)",
                    owned_id.0
                ));
            }
        }
    }
    (errors, remaining)
}

/// Restore moved Stage 1 carrier mounts in reverse order, refusing to move back any carrier that
/// still holds an un-unwound boot-created mount in `remaining_boot_mounts` (`#134` R5-H13 /
/// R6-H11). Returns `true` if any carrier remained preserved under `/sysroot`.
pub(crate) async fn restore_moved_carriers_checked(
    ns: &Rc<RefCell<vfs::MountNamespace>>,
    moved: Vec<(&str, vfs::MountId, vfs::MountAttachment)>,
    remaining_boot_mounts: &[vfs::MountId],
    error: &mut abi::Error,
) -> bool {
    let mut preserved_any = false;
    for (path, id, attachment) in moved.into_iter().rev() {
        let contaminated = {
            let ns_ref = ns.borrow();
            remaining_boot_mounts
                .iter()
                .any(|&rem| rem == id || ns_ref.is_mount_ancestor(id, rem))
        };
        if contaminated {
            preserved_any = true;
            let _ = attachment.mountpoint_open.close().await;
            *error = abi::Error::because(
                Errno::EBUSY,
                format!(
                    "{error}; refusing to restore {path}: un-unwound boot mount remains attached"
                ),
            );
            continue;
        }
        if let Err(undo) = ns.borrow_mut().move_mount(id, attachment) {
            preserved_any = true;
            *error = abi::Error::because(undo, format!("{error}, restoring {path}: {undo:?}"));
        }
    }
    preserved_any
}

/// on the candidate root succeeds. Reversal by mount ID also works after remote I/O fails.
pub(crate) async fn pivot_stage1_mounts(
    vfs: &Vfs,
    newroot: &str,
    expected_newroot_id: Option<vfs::MountId>,
    mounts: Vec<(&str, vfs::MountId, vfs::MountAttachment)>,
    created_mounts: Option<&RefCell<TrackedBootMounts>>,
    before_promotion: impl std::future::Future<Output = Result<(), abi::Error>>,
) -> Result<(), abi::Error> {
    let ns = vfs.system_namespace();
    let context = vfs.process_fs_context(1)?;
    let original = context.borrow().clone();
    let mut moved = Vec::new();
    let result: Result<(), abi::Error> = async {
        for (path, id, attachment) in mounts {
            let dst = format!("{newroot}{path}");
            move_mount_expected_source_seam(vfs, 1, path, &dst, mount_flags::MS_MOVE, id)
                .await
                .map_err(|e| abi::Error::because(e, format!("moving {path} to {dst}: {e:?}")))?;
            moved.push((path, id, attachment));
        }
        vfs.chdir(1, newroot).await?;
        vfs.chroot(1, ".").await?;
        vfs.chdir(1, "/").await?;
        if let Some(expected_id) = expected_newroot_id {
            let current_id = context.borrow().root.pin.id();
            if current_id != expected_id {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    format!(
                        "switch_root target mount changed before promotion (expected {}, got {})",
                        expected_id.0, current_id.0
                    ),
                ));
            }
        }
        before_promotion.await?;
        // R7-H11 (#134): Atomically verify the exact captured candidate `/sysroot` `MountId`
        // inside the namespace borrow immediately before `switch_root_move`.
        {
            let mut ns_mut = ns.borrow_mut();
            let promoted_id = context.borrow().root.pin.id();
            if let Some(expected_id) = expected_newroot_id
                && promoted_id != expected_id
            {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    format!(
                        "switch_root target mount changed at promotion (expected {}, got {})",
                        expected_id.0, promoted_id.0
                    ),
                ));
            }
            ns_mut.switch_root_move(promoted_id)?;
        }
        Ok(())
    }
    .await;
    if let Err(mut error) = result {
        // R5-H13 / R6-H10 / R6-H11 (#134): Unwind ONLY exact boot-created `MountId`s recorded
        // during this boot attempt in reverse order (verifying every subtree mount belongs to
        // `owned_ids`), surface every unmount failure, refuse to move back any contaminated
        // carrier, and flag `blocked_rollback` so outer cleanup preserves `/sysroot`.
        let tracked = created_mounts
            .map(|cell| std::mem::take(&mut *cell.borrow_mut()))
            .unwrap_or_default();
        let (cleanup_errors, remaining_ids) = if tracked.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            rollback_boot_mounts(vfs, &ns, tracked).await
        };
        *context.borrow_mut() = original;
        if !cleanup_errors.is_empty() {
            let primary_errno = error.errno;
            error = abi::Error::because(
                primary_errno,
                format!(
                    "{error}; rollback cleanup failed: {}",
                    cleanup_errors.join("; ")
                ),
            );
        }
        let carrier_preserved =
            restore_moved_carriers_checked(&ns, moved, &remaining_ids, &mut error).await;
        if (!cleanup_errors.is_empty() || !remaining_ids.is_empty() || carrier_preserved)
            && let Some(cell) = created_mounts
        {
            cell.borrow_mut().blocked_rollback = true;
        }
        return Err(error);
    }
    Ok(())
}

async fn validate_init_executable_in_root(
    vfs: &Vfs,
    clean_newroot: &str,
    init_path: &str,
) -> vfs::Result<()> {
    let init_candidate = format!("{clean_newroot}{init_path}");
    let init_st = vfs
        .statat(1, StartAnchor::Root, &init_candidate, true)
        .await?;
    if init_st.kind() != S_IFREG || (init_st.mode & 0o111) == 0 {
        return Err(Errno::EACCES);
    }
    let fd = vfs
        .openat(1, StartAnchor::Root, &init_candidate, abi::O_RDONLY, 0)
        .await?;
    let mut hdr = [0u8; 256];
    let n = vfs.pread(1, fd, &mut hdr, 0).await;
    let _ = vfs.close(1, fd).await;
    let n = n?;
    let head = &hdr[..n];
    if head.len() >= 8 && head.starts_with(b"\0asm") {
        return Ok(());
    }
    if let Some(rest) = head.strip_prefix(b"#!") {
        let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line = std::str::from_utf8(&rest[..line_end]).map_err(|_| Errno::ENOEXEC)?;
        let interp = line.split_whitespace().next().ok_or(Errno::ENOEXEC)?;
        if !interp.starts_with('/') || interp.contains('\0') {
            return Err(Errno::ENOEXEC);
        }
        let interp_candidate = format!("{clean_newroot}{interp}");
        let interp_st = vfs
            .statat(1, StartAnchor::Root, &interp_candidate, true)
            .await?;
        if interp_st.kind() != S_IFREG || (interp_st.mode & 0o111) == 0 {
            return Err(Errno::EACCES);
        }
        return Ok(());
    }
    Err(Errno::ENOEXEC)
}

struct Stage1CgroupBridge {
    proc_table: Rc<RefCell<LocalProcessTable>>,
    clock: Rc<dyn Fn() -> Timespec>,
    pending_effects: Rc<RefCell<kernel::cgroup_accounting::CgroupEffectBatch>>,
}

impl Stage1CgroupBridge {
    #[allow(dead_code)]
    fn take_pending_effects(&self) -> kernel::cgroup_accounting::CgroupEffectBatch {
        std::mem::take(&mut *self.pending_effects.borrow_mut())
    }
}

impl CgroupBridge for Stage1CgroupBridge {
    fn stat_cgroup(&self, path: &str) -> vfs::Result<CgroupDirInfo> {
        let tbl = self.proc_table.borrow();
        let snap = tbl.cgroup_snapshot(path).map_err(|e| e.errno)?;
        Ok(CgroupDirInfo {
            path: snap.path,
            owner_uid: snap.owner_uid,
            owner_gid: snap.owner_gid,
            controllers: snap.controllers,
            pids_current: snap.pids_current,
            pids_max: snap.pids_max,
            pids_events: CgroupPidsEvents {
                max: snap.pids_events.max,
            },
            memory_current: snap.memory_current,
            memory_max: snap.memory_max,
            memory_peak: snap.memory_peak,
            memory_events: CgroupMemoryEvents {
                max: snap.memory_events.max,
                oom: snap.memory_events.oom,
                oom_kill: snap.memory_events.oom_kill,
            },
            io_max: snap.io_max,
            io_stat: snap
                .io_stat
                .devices
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        CgroupIoDeviceStat {
                            rbytes: v.rbytes,
                            wbytes: v.wbytes,
                            rios: v.rios,
                            wios: v.wios,
                        },
                    )
                })
                .collect(),
            cpu_max: snap.cpu_max,
            cpu_weight: snap.cpu_weight,
            cpu_stat: CgroupCpuStat {
                usage_usec: snap.cpu_stat.usage_usec,
                user_usec: snap.cpu_stat.user_usec,
                system_usec: snap.cpu_stat.system_usec,
                nr_periods: snap.cpu_stat.nr_periods,
                nr_throttled: snap.cpu_stat.nr_throttled,
                throttled_usec: snap.cpu_stat.throttled_usec,
            },
            requested_freeze: snap.requested_freeze,
            frozen: snap.frozen,
            devices_allow: snap.devices_allow,
            devices_deny: snap.devices_deny,
            direct_pids: snap.direct_pids,
            subtree_populated: snap.subtree_populated,
        })
    }

    fn direct_threads(&self, path: &str) -> vfs::Result<Vec<u32>> {
        self.proc_table
            .borrow()
            .direct_tids_in_cgroup(path)
            .map_err(|e| e.errno)
    }

    fn subtree_control(&self, path: &str) -> vfs::Result<String> {
        Ok(self
            .proc_table
            .borrow()
            .cgroup_snapshot(path)
            .map_err(|e| e.errno)?
            .subtree_control)
    }

    fn list_children(&self, path: &str) -> vfs::Result<Vec<String>> {
        self.proc_table
            .borrow()
            .cgroup_children(path)
            .map_err(|e| e.errno)
    }

    fn create_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_create(&cred.identity, None, path, None, None)
            .map_err(|e| e.errno)
    }

    fn chown_cgroup(
        &self,
        cred: &Cred,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_chown(&cred.identity, path, uid, gid)
            .map_err(|e| e.errno)
    }

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        let batch = self
            .proc_table
            .borrow_mut()
            .cgroup_remove_effects(&cred.identity, path)
            .map_err(|e| e.errno)?;
        if !batch.is_empty() {
            self.pending_effects.borrow_mut().merge(batch);
        }
        Ok(())
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> vfs::Result<()> {
        let now = (self.clock)().sec;
        let batch = self
            .proc_table
            .borrow_mut()
            .cgroup_set_effects(&cred.identity, path, key, value, now)
            .map_err(|e| e.errno)?;
        if !batch.is_empty() {
            self.pending_effects.borrow_mut().merge(batch);
        }
        Ok(())
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> vfs::Result<()> {
        let batch = self
            .proc_table
            .borrow_mut()
            .cgroup_attach_effects(&cred.identity, pid, path)
            .map_err(|e| e.errno)?;
        if !batch.is_empty() {
            self.pending_effects.borrow_mut().merge(batch);
        }
        Ok(())
    }
}

async fn populate_stage1_tmpfs<B: BlobStore>(
    fs: &MemFs,
    initramfs: &Image,
    blobs: &B,
) -> vfs::Result<()> {
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());

    for entry in &initramfs.entries {
        if entry.path == "/" {
            continue;
        }
        // Leave `/usr/*` contents on the read-only Stage 1 `ImageFs` mounted at `/usr` so
        // multi-MiB Wasm binaries are paged chunk-verified on demand rather than duplicated in tmpfs.
        if entry.path.starts_with("/usr/") {
            continue;
        }
        let (parent_path, name) = match entry.path.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None => return Err(Errno::EINVAL),
        };
        let parent_h = handles.get(parent_path).cloned().ok_or(Errno::ENOENT)?;
        match &entry.node {
            Node::Directory => {
                let created = match fs.mkdir(&root_cred, &parent_h, name, entry.mode).await {
                    Ok(e) => e,
                    Err(Errno::EEXIST) => fs.lookup(&root_cred, &parent_h, name).await?,
                    Err(e) => return Err(e),
                };
                fs.setattr(
                    &root_cred,
                    &created.handle,
                    &SetAttr {
                        mode: Some(entry.mode),
                        uid: Some(entry.uid),
                        gid: Some(entry.gid),
                        ..SetAttr::default()
                    },
                )
                .await?;
                handles.insert(entry.path.clone(), created.handle);
            }
            Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } => {
                let data =
                    read_verified_image_file(blobs, sha384, *size, *chunk_size, chunks).await?;
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                let (created, open) = fs
                    .create(&root_cred, &parent_h, name, entry.mode, &opts)
                    .await?;
                let mut off = 0u64;
                while (off as usize) < data.len() {
                    let w = fs
                        .write_at(&open, &data[off as usize..], WriteAt::Offset(off))
                        .await?;
                    if w.len == 0 {
                        let _ = fs.release(&open).await;
                        return Err(Errno::EIO);
                    }
                    off += w.len as u64;
                }
                fs.release(&open).await?;
                fs.setattr(
                    &root_cred,
                    &created.handle,
                    &SetAttr {
                        mode: Some(entry.mode),
                        uid: Some(entry.uid),
                        gid: Some(entry.gid),
                        ..SetAttr::default()
                    },
                )
                .await?;
                handles.insert(entry.path.clone(), created.handle);
            }
            Node::Symlink { target } => {
                let created = fs.symlink(&root_cred, &parent_h, name, target).await?;
                handles.insert(entry.path.clone(), created.handle);
            }
        }
    }

    // Ensure Stage 1 mountpoints exist on tmpfs root.
    let root_h = fs.root();
    for (name, mode) in [
        ("proc", 0o555),
        ("dev", 0o755),
        ("run", 0o755),
        ("sysroot", 0o755),
        ("usr", 0o755),
        ("tmp", 0o1777),
    ] {
        if fs.lookup(&root_cred, &root_h, name).await.is_err() {
            let created = fs.mkdir(&root_cred, &root_h, name, mode).await?;
            if mode & 0o7000 != 0 {
                let _ = fs
                    .setattr(
                        &root_cred,
                        &created.handle,
                        &SetAttr {
                            mode: Some(mode),
                            ..SetAttr::default()
                        },
                    )
                    .await;
            }
        }
    }
    Ok(())
}

/// Recursively unlink every entry reachable from `dir_fd`, strictly bounded by `oldroot_dev`
/// (`contract.md` §5 step 9). Never crosses mount boundaries.
fn unlink_oldroot_recursive<'a>(
    vfs: &'a Vfs,
    dir_fd: u32,
    oldroot_dev: u64,
    reclaimed: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = vfs::Result<()>> + 'a>> {
    Box::pin(async move {
        let mut names = Vec::new();
        let mut cookie = 0u64;
        loop {
            let page = vfs
                .read_dir_page(1, StartAnchor::DirFd(dir_fd), ".", cookie, 256)
                .await?;
            for entry in page.entries {
                if entry.name != "." && entry.name != ".." {
                    names.push(entry.name);
                }
            }
            match page.next_cookie {
                Some(next) if next != cookie => cookie = next,
                _ => break,
            }
        }
        for name in names {
            let st = match vfs
                .statat(1, StartAnchor::DirFd(dir_fd), &name, false)
                .await
            {
                Ok(st) => st,
                Err(Errno::ENOENT) => continue,
                Err(_) => continue,
            };
            // STRICT `st_dev` boundary check: NEVER descend into or unlink across mountpoints!
            if st.dev != oldroot_dev {
                continue;
            }
            if st.kind() == S_IFDIR {
                if let Ok(child_fd) = vfs
                    .openat(
                        1,
                        StartAnchor::DirFd(dir_fd),
                        &name,
                        abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                {
                    let child_same_dev = vfs
                        .fstat(1, child_fd)
                        .await
                        .map(|fst| fst.dev == oldroot_dev)
                        .unwrap_or(false);
                    if child_same_dev {
                        let _ =
                            unlink_oldroot_recursive(vfs, child_fd, oldroot_dev, reclaimed).await;
                    }
                    let _ = vfs.close(1, child_fd).await;
                }
                if vfs
                    .unlinkat(1, StartAnchor::DirFd(dir_fd), &name, true)
                    .await
                    .is_ok()
                {
                    *reclaimed += 1;
                }
            } else if vfs
                .unlinkat(1, StartAnchor::DirFd(dir_fd), &name, false)
                .await
                .is_ok()
            {
                *reclaimed += 1;
            }
        }
        Ok(())
    })
}

struct PreparedEspPlan<H: HeadStore + 'static, P: PackStore + 'static> {
    esp: crate::linux_boot::OpenedEsp<H, P>,
    esp_dirty_guard: Option<DirtyFlushGuard>,
    entry: abi::boot::BlsEntry,
    kernel: abi::boot::WasmKernelDescriptor,
    locked_policy: abi::boot::LockedBootPolicy,
    extra_fs: Rc<MemFs>,
    esp_homed_keys: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
    esp_publisher_pins: Vec<image::PublisherPin>,
    esp_publisher_pins_state: crate::ext_bridge::EspPinBootState,
    effective_cmdline: String,
    oneshot_used: bool,
    fallback_used: bool,
    version: String,
    init_path: String,
    mount_ddi_usr: bool,
    target_subvol: String,
    #[allow(dead_code)]
    target_ro: bool,
}

impl<H: HeadStore + 'static, P: PackStore + 'static, B: BlobStore + Clone + 'static>
    TwoStageBoot<H, P, B>
{
    /// Top-level standalone offline root bootstrap (`new_cowfs_root` per Blueprint §1.2 Track 2):
    /// boots Stage 1 (`initramfs`), executes Stage 1 `early_init` (`cowfsck`, first-boot
    /// `RootTemplate` seeding or existing `os-cowfs` mount / `ForkOnBusy`, Stage 2 `/usr` & `/tmp`),
    /// and pivots into Stage 2 via Contract §5 `switch_root` (or stays in `Stage1Recovery` on
    /// `EPROTONOSUPPORT`, corruption, `EBUSY`, or explicit `profile.recovery`).
    #[allow(clippy::too_many_arguments)]
    pub async fn new_cowfs_root(
        instance_id: impl Into<String>,
        boot_profile: BootProfile,
        release: ReleaseImages,
        head_store: Rc<H>,
        pack_store: Rc<P>,
        blobs: B,
        clock: Rc<dyn Fn() -> Timespec>,
        new_volume_uuid: impl FnOnce() -> String,
    ) -> vfs::Result<Self> {
        let mut boot = Self::boot_stage1(
            instance_id,
            boot_profile,
            release,
            head_store,
            pack_store,
            blobs,
            clock,
        )
        .await?;
        let stage = boot.prepare_cowfs_root(new_volume_uuid).await?;
        if stage == BootStage::Stage1 {
            let init_path = boot.selected_init_path.clone();
            let args = vec![init_path.clone()];
            boot.switch_root(1, "/sysroot", &init_path, &args).await?;
        }
        Ok(boot)
    }

    /// Stage 0 -> Stage 1 handoff (`contract.md` §5):
    /// creates Stage 1 `tmpfs` `/`, populates it from `Kind::Initramfs`, mounts `/proc` (100%
    /// local), local `/dev` (zero remote devices), `/dev/pts`, `/run`, Stage 1 `/usr` (`ro,nodev`),
    /// writes `/run/os/boot-profile.json` (`0444`), and starts PID 1 running `/init`.
    #[allow(clippy::too_many_arguments)]
    pub async fn boot_stage1(
        instance_id: impl Into<String>,
        boot_profile: BootProfile,
        release: ReleaseImages,
        head_store: Rc<H>,
        pack_store: Rc<P>,
        blobs: B,
        clock: Rc<dyn Fn() -> Timespec>,
    ) -> vfs::Result<Self> {
        boot_profile.validate()?;
        if release.initramfs.kind != Kind::Initramfs
            || release.root_template.kind != Kind::RootTemplate
            || release.base.kind != Kind::Base
        {
            return Err(Errno::EINVAL);
        }
        release.verify_mounted_initramfs_bytes()?;

        let instance_id = instance_id.into();
        let boot_ts = (clock)();
        let boot_secs = boot_ts.sec;

        // 1. Local process table with PID 1 (`uid 0`, `gid 0`, `started = boot_secs`, `/init`).
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: instance_id.clone(),
                host: HOST_LABEL.to_string(),
            },
            boot_secs,
        )));
        {
            let mut tbl = proc_table.borrow_mut();
            tbl.boot_init(HOST_LABEL, boot_secs).map_err(|e| e.errno)?;
            let _ = tbl
                .reexec(
                    HOST_LABEL,
                    1,
                    ReexecSpec {
                        path: "/init".to_string(),
                        argv: vec!["/init".to_string()],
                        env: vec![
                            "PATH=/usr/bin:/bin:/sbin".to_string(),
                            "OS_BOOT_STAGE=1".to_string(),
                        ],
                        cwd: Some("/".to_string()),
                        runtime: None,
                        cloud_access: false,
                        new_remote: None,
                    },
                    boot_secs,
                )
                .map_err(|e| e.errno)?;
        }

        // 2. Stage 1 `tmpfs` `/` populated from `Kind::Initramfs`.
        let stage1_fs = Rc::new(MemFs::new(
            FsId("tmpfs:stage1-initramfs".to_string()),
            1,
            0,
            0,
            0o755,
            timespec_pair(&clock),
        ));
        let verified_initramfs = release.resolve_verified_initramfs()?;
        populate_stage1_tmpfs(&stage1_fs, &verified_initramfs, &blobs).await?;
        {
            let mut rc = Cred::root();
            rc.umask = 0;
            let _ = stage1_fs.mkdir(&rc, &stage1_fs.root(), "sys", 0o555).await;
        }
        let stage1_fs_weak = Rc::downgrade(&stage1_fs);

        let factory = Rc::new(DefaultFilesystemFactory::new(timespec_pair_rc(&clock)));
        let root_backing = Rc::new(MountBacking::new(
            stage1_fs as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let vfs = Vfs::boot(&instance_id, root_backing, "initramfs", factory.clone()).await?;

        // Wire 100% local `ProcBridge` hooks (ZERO network RPCs!).
        {
            let pt1 = Rc::clone(&proc_table);
            vfs.set_proc_snapshot_hook(Rc::new(move |pid| {
                let tbl = pt1.try_borrow().ok()?;
                let snap = tbl.proc_snapshot(pid)?;
                Some(ProcMetaSnapshot {
                    ppid: snap.ppid,
                    pgid: snap.pgid,
                    sid: snap.sid,
                    uid: snap.uid,
                    gid: snap.gid,
                    state: snap.state,
                    cgroup: snap.cgroup,
                    comm: snap.comm,
                    argv: snap.argv,
                    start_ticks: snap.started_ticks,
                    tty: snap.tty,
                    tty_fds: snap.tty_fds,
                })
            }));
            let pt2 = Rc::clone(&proc_table);
            vfs.set_proc_list_hook(Rc::new(move || {
                pt2.try_borrow()
                    .map(|tbl| tbl.all_pids())
                    .unwrap_or_default()
            }));
            let pt3 = Rc::clone(&proc_table);
            let clk = Rc::clone(&clock);
            vfs.set_uptime_hook(Rc::new(move || {
                pt3.try_borrow()
                    .map(|tbl| tbl.uptime_secs((clk)().sec))
                    .unwrap_or(0)
            }));
        }

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 3. `/proc` (`ProcFs` with `EmptyProcProvider` — 100% local, zero network!).
        let proc_fs = Rc::new(ProcFs::new(
            FsId("proc".to_string()),
            boot_ts,
            EmptyProcProvider,
        ));
        proc_fs.bind_bridge(vfs.proc_bridge());
        let proc_backing = Rc::new(
            MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)
                .with_ceilings(true, true),
        );
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            proc_backing,
            None,
            "proc",
            "/proc",
            MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        // 4. Local `/dev` (`DevTmpFs` + `DmCryptDeviceBackend` + `VblkDeviceBackend`, ZERO remote devices) and `/dev/pts`.
        let vblk = Rc::new(VblkRegistry::new());
        #[allow(clippy::arc_with_non_send_sync)]
        let dm_reg = Arc::new(DmCryptRegistry::new());
        // Register `FsType::Cowfs` mounter supporting `/dev/mapper/<name>` (both RW/RO `OSCOWB1\0`
        // `DmCryptBlockBacking` and RO `.cowpack` archives) so early `confext` `/etc/crypttab` +
        // `/etc/fstab` entries mount seamlessly during Stage 2 startup.
        {
            struct BootDmArchiveReader(Arc<vfs::dmcrypt::DmCryptDevice>);
            impl cowtree::archive::ArchiveReader for BootDmArchiveReader {
                fn size(&self) -> vfs::BoxFuture<'_, u64> {
                    let sz = self.0.data_size();
                    Box::pin(async move { Ok(sz) })
                }
                fn read_at<'a>(
                    &'a self,
                    offset: u64,
                    len: usize,
                ) -> vfs::BoxFuture<'a, Vec<u8>> {
                    Box::pin(async move {
                        let mut out = vec![0u8; len];
                        let mut done = 0usize;
                        while done < len {
                            let n = self
                                .0
                                .read_at(offset + done as u64, &mut out[done..])
                                .await?;
                            if n == 0 {
                                return Err(Errno::EIO);
                            }
                            done += n;
                        }
                        Ok(out)
                    })
                }
            }
            let dm_reg_mnt = Arc::clone(&dm_reg);
            let clk_mnt = Rc::clone(&clock);
            let head_mnt = Rc::clone(&head_store);
            let pack_mnt = Rc::clone(&pack_store);
            factory.register_async_system_mounter(FsType::Cowfs, move |_cred, source, flags, data| {
                let dm_reg = Arc::clone(&dm_reg_mnt);
                let clk = Rc::clone(&clk_mnt);
                let head_store = Rc::clone(&head_mnt);
                let pack_store = Rc::clone(&pack_mnt);
                let source = source.to_string();
                let ro = flags.rdonly;
                Box::pin(async move {
                    let subvol = data
                        .as_deref()
                        .and_then(|d| {
                            d.split(',')
                                .find_map(|tok| tok.trim().strip_prefix("subvol="))
                                .map(str::to_string)
                        })
                        .unwrap_or_else(|| "@".to_string());
                    if let Some(dm_name) = vfs::dmcrypt::parse_dm_device_path(&source) {
                        let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, !ro)?;
                        let mut magic = [0u8; 8];
                        let is_block_store = dm_dev.data_size()
                            >= cowfs::block_store::BLOCK_STORE_MIN_BYTES
                            && dm_dev.read_at(0, &mut magic).await.is_ok_and(|n| n == 8)
                            && magic == cowfs::block_store::BLOCK_STORE_MAGIC;
                        let cfg = CowFsConfig::local_browser(clk)
                            .with_arena(ArenaConfig::fixed_32mib())
                            .with_subvol(&subvol);
                        if is_block_store {
                            let block_backing =
                                Rc::new(cowfs::block_store::DmCryptBlockBacking(dm_dev));
                            let store =
                                match cowfs::block_store::open_block_store(block_backing).await {
                                    Ok(s) => Rc::new(s),
                                    Err(e) => {
                                        drop(dm_guard);
                                        return Err(e);
                                    }
                                };
                            let mode = if ro {
                                cowfs::CowFsOpenMode::ReadOnly
                            } else {
                                cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                            };
                            let fs = match CowFs::open(
                                Rc::clone(&store),
                                Rc::clone(&store),
                                store.volume_id(),
                                mode,
                                cfg,
                            )
                            .await
                            {
                                Ok(f) => Rc::new(f),
                                Err(e) => {
                                    drop(dm_guard);
                                    return Err(e);
                                }
                            };
                            let root = fs.root();
                            let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                                Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                            let mut mb = MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                .with_volume_device(dev)
                                .with_on_release(move || drop(dm_guard));
                            if ro {
                                mb = mb.with_ceilings(true, false);
                            }
                            return Ok(vfs::MountedFs {
                                backing: Rc::new(mb),
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }
                        if !ro {
                            drop(dm_guard);
                            return Err(Errno::EROFS);
                        }
                        let reader = Rc::new(BootDmArchiveReader(dm_dev));
                        let fs = match cowfs::open_archive_cowfs(
                            reader,
                            format!("dm:{dm_name}"),
                            cfg,
                        )
                        .await
                        {
                            Ok(f) => Rc::new(f),
                            Err(e) => {
                                drop(dm_guard);
                                return Err(e);
                            }
                        };
                        let root = fs.root();
                        let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                        let backing = Rc::new(
                            MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                .with_ceilings(true, false)
                                .with_volume_device(dev)
                                .with_on_release(move || drop(dm_guard)),
                        );
                        return Ok(vfs::MountedFs {
                            backing,
                            root,
                            root_in_fs: "/".to_string(),
                        });
                    }
                    // Local CowFS volume mount via `/etc/fstab` (`UUID=<vol>` -> `volume:<vol>`).
                    if let Some(vol_uuid) = source
                        .strip_prefix("volume:")
                        .or_else(|| source.strip_prefix("cowfs:"))
                        .or_else(|| source.strip_prefix("UUID="))
                    {
                        if vol_uuid.is_empty()
                            || vol_uuid.contains(['/', '\\', '\0'])
                            || vol_uuid == "."
                            || vol_uuid == ".."
                        {
                            return Err(Errno::EINVAL);
                        }
                        let cfg = CowFsConfig::local_browser(clk)
                            .with_arena(ArenaConfig::fixed_32mib())
                            .with_subvol(&subvol);
                        let mode = if ro {
                            cowfs::CowFsOpenMode::ReadOnly
                        } else {
                            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                        };
                        let fs = Rc::new(
                            CowFs::open(
                                head_store,
                                pack_store,
                                VolumeId(vol_uuid.to_string()),
                                mode,
                                cfg,
                            )
                            .await?,
                        );
                        let root = fs.root();
                        let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                        let mut mb = MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_volume_device(dev);
                        if ro {
                            mb = mb.with_ceilings(true, false);
                        }
                        return Ok(vfs::MountedFs {
                            backing: Rc::new(mb),
                            root,
                            root_in_fs: "/".to_string(),
                        });
                    }
                    Err(Errno::ENODEV)
                })
            });
        }
        // 3b. `/sys` (`SysFs` backed by live `vblk` + `dm_reg`) and `/sys/fs/cgroup` (`CgroupFs` backed by
        // `LocalProcessTable`).
        {
            let sys_provider = RegistrySysFsProvider::new()
                .with_vblk(Rc::clone(&vblk))
                .with_dm(Arc::clone(&dm_reg));
            let cg_bridge: Rc<dyn CgroupBridge> = Rc::new(Stage1CgroupBridge {
                proc_table: Rc::clone(&proc_table),
                clock: Rc::clone(&clock),
                pending_effects: Rc::new(RefCell::new(
                    kernel::cgroup_accounting::CgroupEffectBatch::default(),
                )),
            });
            let sys_provider_mounter = sys_provider.clone();
            let clk_sys = Rc::clone(&clock);
            factory.register_system_mounter(FsType::SysFs, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(new_sysfs(
                    FsId("sysfs".to_string()),
                    (clk_sys)(),
                    sys_provider_mounter.clone(),
                ));
                let root = fs.root();
                Ok(vfs::MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::SysFs)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let cg_bridge_mounter = Rc::clone(&cg_bridge);
            let clk_cg = Rc::clone(&clock);
            factory.register_system_mounter(FsType::Cgroup2, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(CgroupFs::new(
                    FsId("cgroup2".to_string()),
                    (clk_cg)(),
                    Rc::clone(&cg_bridge_mounter),
                ));
                let root = fs.root();
                Ok(vfs::MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::Cgroup2)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let km_mounter = vfs.kern_mounts().clone();
            let clk_dbg = Rc::clone(&clock);
            factory.register_system_mounter(FsType::DebugFs, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(new_debugfs(
                    FsId("debugfs".to_string()),
                    (clk_dbg)(),
                    Some(km_mounter.clone()),
                ));
                let root = fs.root();
                Ok(vfs::MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::DebugFs)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let sys_fs = Rc::new(new_sysfs(FsId("sysfs".to_string()), boot_ts, sys_provider));
            let sys_backing = Rc::new(MountBacking::new(
                sys_fs as Rc<dyn Filesystem>,
                FsType::SysFs,
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                sys_backing,
                None,
                "sysfs",
                "/sys",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await?;
            let cg_fs = Rc::new(CgroupFs::new(
                FsId("cgroup2".to_string()),
                boot_ts,
                cg_bridge,
            ));
            let cg_backing = Rc::new(MountBacking::new(
                cg_fs as Rc<dyn Filesystem>,
                FsType::Cgroup2,
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                cg_backing,
                None,
                "cgroup2",
                "/sys/fs/cgroup",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await?;
            let sec_fs = Rc::new(new_securityfs(FsId("securityfs".to_string()), boot_ts));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(
                    sec_fs as Rc<dyn Filesystem>,
                    FsType::SecurityFs,
                )),
                None,
                "securityfs",
                "/sys/kernel/security",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await?;
            let dbg_fs = Rc::new(new_debugfs(
                FsId("debugfs".to_string()),
                boot_ts,
                Some(vfs.kern_mounts().clone()),
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(
                    dbg_fs as Rc<dyn Filesystem>,
                    FsType::DebugFs,
                )),
                None,
                "debugfs",
                "/sys/kernel/debug",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await?;
        }
        let dev_backend = DmCryptDeviceBackend::new(
            Arc::clone(&dm_reg),
            VblkDeviceBackend::with_registry(JsDeviceBackend, Rc::clone(&vblk)),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs".to_string()),
            1,
            timespec_pair(&clock),
            dev_backend,
        ));
        dev_fs.register_dm_devices()?;
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        let dev_backing = Rc::new(MountBacking::new(
            Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
            FsType::DevTmpFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            dev_backing,
            None,
            "devtmpfs",
            "/dev",
            MountFlags {
                nosuid: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        let dev_pts = Rc::new(DevPtsFs::new(
            FsId("devpts".to_string()),
            1,
            timespec_pair(&clock),
            JsDeviceBackend,
        ));
        let pts_backing = Rc::new(MountBacking::new(
            Rc::clone(&dev_pts) as Rc<dyn Filesystem>,
            FsType::DevPts,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            pts_backing,
            None,
            "devpts",
            "/dev/pts",
            MountFlags {
                nosuid: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        let mq_fs = Rc::new(MqueueFs::new(FsId("mqueue".to_string()), boot_ts));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                mq_fs as Rc<dyn Filesystem>,
                FsType::Mqueue,
            )),
            None,
            "mqueue",
            "/dev/mqueue",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await?;

        // 5. `/run` (`tmpfs` carrying `/run/os/boot-profile.json`, `/run/os/root`, `/run/os/cowfsck.json`).
        let run_fs = Rc::new(MemFs::new(
            FsId("tmpfs:run".to_string()),
            2,
            0,
            0,
            0o755,
            timespec_pair(&clock),
        ));
        let run_backing = Rc::new(MountBacking::new(run_fs, FsType::TmpFs));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            run_backing,
            None,
            "tmpfs",
            "/run",
            MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await?;

        // 6. Stage 1 `/usr` (`ro,nodev` `ImageFs` from verified `Kind::Initramfs`).
        let stage1_usr_entries = image_to_vfs_entries(&verified_initramfs);
        let stage1_usr_fs = ImageFs::new(
            FsId("image:stage1-usr".to_string()),
            true,
            boot_ts,
            stage1_usr_entries,
            blobs.clone(),
        )?;
        let stage1_usr_subroot = stage1_usr_fs
            .handle_at("/usr")
            .map(|h| (h, "/usr".to_string()));
        if stage1_usr_subroot.is_some() {
            let usr_backing = Rc::new(
                MountBacking::new(Rc::new(stage1_usr_fs), FsType::Image).with_ceilings(true, false),
            );
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                usr_backing,
                stage1_usr_subroot,
                "initramfs-usr",
                "/usr",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        }

        // 7. Inject `/run/os/boot-profile.json` (`0444`).
        ensure_dir_on_vfs(&vfs, "/run/os", 0o755).await?;
        let profile_bytes = serde_json::to_vec_pretty(&boot_profile).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await?;

        Ok(Self {
            instance_id,
            boot_profile,
            stage: BootStage::Stage1,
            vfs,
            proc_table,
            dev_fs,
            _dev_pts: dev_pts,
            vblk,
            dm_reg,
            head_store,
            pack_store,
            blobs,
            release,
            cowfs: None,
            dirty_flush_guard: None,
            esp_cowfs: None,
            esp_dirty_guard: None,
            active_boot_entry: None,
            boot_policy: crate::linux_boot::BootPolicyCell::new(),
            boot_ctl: crate::boot_ctl::BootCtlState::new(),
            auto_bless_on_clean_stage2_close: true,
            selected_init_path: DEFAULT_STAGE2_INIT.to_string(),
            home_cowfs: None,
            var_cowfs: None,
            root_home_cowfs: None,
            dps_cowfs: Vec::new(),
            dps_dirty_guards: Vec::new(),
            ext_state: Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new())),
            homed_state: Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new())),
            mounted_root: None,
            recovery: None,
            fsck_report: None,
            banners: Vec::new(),
            clock_fn: clock,
            stage1_fs_weak,
            stage1_reclaimed_entries: 0,
            console_pid: 1,
            console_pty: None,
            console_user: None,
            console_home: None,
            console_shell: None,
            closed: false,
        })
    }

    async fn enter_recovery(
        &mut self,
        reason: RecoveryReason,
        volume_uuid: Option<String>,
        available_snapshots: Vec<String>,
        message: impl Into<String>,
    ) -> BootStage {
        // Roll back any Stage 1 locked boot policy written during the aborted boot attempt so
        // explicit recovery actions (`fork_from_recovery`, `rollback_to_snapshot`) can retry cleanly.
        self.boot_policy.reset_for_reboot();
        let _ = self
            .vfs
            .unlinkat(1, StartAnchor::Root, abi::boot::BOOT_POLICY_PATH, false)
            .await;
        let state = RecoveryState {
            reason,
            volume_uuid,
            available_snapshots,
            message: message.into(),
        };
        self.recovery = Some(state);
        self.stage = BootStage::Stage1Recovery;
        BootStage::Stage1Recovery
    }

    /// Stage 1 `early_init` root preparation:
    /// - Checks `profile.recovery` -> Stage 1 recovery.
    /// - Checks `COWFS_FORMAT_VERSION` FIRST -> `EPROTONOSUPPORT` recovery (NEVER wipes!).
    /// - On first boot: provisions volume + atomically seeds `RootTemplate` (epoch 1).
    /// - On existing volume: runs `cowfsck` first (corruption -> recovery with snapshot list),
    ///   then opens `CowFs` with `ForkOnBusy` or `Exclusive` (`EBUSY` -> recovery chooser).
    /// - Mounts `os-cowfs` at `/sysroot`, Stage 2 Release v2 `/usr` (`ro,nodev`) at `/sysroot/usr`,
    ///   fresh `tmpfs` (`01777`) at `/sysroot/tmp`, attaches `/dev/vd0`, and writes `/run/os/root`.
    pub async fn prepare_cowfs_root(
        &mut self,
        new_volume_uuid: impl FnOnce() -> String,
    ) -> vfs::Result<BootStage> {
        if self.stage == BootStage::Stage2 {
            return Err(Errno::EINVAL);
        }
        if self.boot_profile.recovery {
            let vol = match &self.boot_profile.root {
                RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
            };
            let snaps = match &vol {
                Some(v) => self
                    .head_store
                    .list_snapshots(&VolumeId(v.clone()))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect(),
                None => Vec::new(),
            };
            return Ok(self
                .enter_recovery(
                    RecoveryReason::Requested,
                    vol,
                    snaps,
                    "Boot profile requested Stage 1 recovery mode.",
                )
                .await);
        }

        // 1. Format version check FIRST — NEVER silently wipe or reformat user data!
        let profile_vol_hint = match &self.boot_profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
            RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
            RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
        };
        if matches!(self.boot_profile.root, RootSpec::CloudOptIn { .. }) {
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "EOPNOTSUPP".to_string(),
                        detail: "CloudOptIn root requires an explicit remote login session."
                            .to_string(),
                    },
                    None,
                    Vec::new(),
                    "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root.",
                )
                .await);
        }
        match self.head_store.format_version().await {
            Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IncompatibleFormat {
                            found_version: Some(ver),
                            expected_version: COWFS_FORMAT_VERSION,
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!(
                            "Refusing to mount or reformat incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                        ),
                    )
                    .await);
            }
            Ok(_) => {}
            Err(Errno::EPROTONOSUPPORT) => {
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IncompatibleFormat {
                            found_version: None,
                            expected_version: COWFS_FORMAT_VERSION,
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!(
                            "Refusing to mount or reformat incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                        ),
                    )
                    .await);
            }
            Err(e) => {
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e),
                            detail: format!("format version probe failed: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Failed to probe os-cowfs store format version ({e:?})."),
                    )
                    .await);
            }
        }

        // 2. Open the independent local `/boot` ESP (`os-esp-boot-v1`) FIRST before selecting
        //    or mounting `/sysroot`, resolve the single BLS entry + cmdline (`root=`, `os.usr=`,
        //    `init=`), verify its kernel descriptor (`os.kernel.v3` + C2 release binding), and fail
        //    closed on RO oneshot consumption (`BOOT-R3-P1-03`).
        let version = abi::boot::boot_version_for_generation(self.boot_profile.generation.as_deref())
            .map_err(|_| Errno::EINVAL)?;
        if let Err(e) = self.release.verify_seed_kernel_before_esp() {
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e),
                        detail: format!(
                            "kernel signature verification policy rejected boot before ESP open ({e:?})"
                        ),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Cannot verify kernel signature ({e:?})."),
                )
                .await);
        }
        let default_local_uuid_hint = match &self.boot_profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
            _ => None,
        };
        let (esp_cfg, esp_dirty_binder) = bind_dirty_flush_timer::<H, P>(
            CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                .with_arena(ArenaConfig::fixed_32mib()),
        );
        let esp = match crate::linux_boot::open_or_create_esp_with_seed(
            Rc::clone(&self.head_store),
            Rc::clone(&self.pack_store),
            default_local_uuid_hint,
            &version,
            esp_cfg,
            self.release.esp_seed_artifacts(),
        )
        .await
        {
            Ok(esp) => esp,
            Err(e) => {
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e),
                            detail: format!(
                                "failed to open independent ESP {}: {e:?}",
                                abi::boot::ESP_VOLUME_ID
                            ),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Cannot open independent /boot ESP ({e:?})."),
                    )
                    .await);
            }
        };
        let esp_dirty_guard = if !esp.read_only {
            Some(esp_dirty_binder.attach(&esp.fs))
        } else {
            None
        };
        let mut esp_state = match crate::linux_boot::read_esp_boot_state(&esp.fs, None, false).await {
            Ok(state) => state,
            Err(e) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: format!("failed to resolve ESP BLS entry: {e}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Cannot select a BLS boot entry from the ESP: {e}"),
                    )
                    .await);
            }
        };
        if !esp_state.selected.source.is_local() {
            drop(esp_dirty_guard);
            let _ = esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "EINVAL".to_string(),
                        detail: format!(
                            "refusing non-local BLS entry source {:?} against local ESP",
                            esp_state.selected.source
                        ),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    "Cannot boot a non-local BLS entry against the local ESP.".to_string(),
                )
                .await);
        }
        let now_sec = (self.clock_fn)().sec;
        crate::boot_ctl::hydrate_boot_ctl_from_esp(
            &*esp.fs,
            &mut self.boot_ctl,
            self.release.trust.as_ref().map(|t| (t, None)),
            now_sec,
        )
        .await;
        let sel_res = crate::boot_ctl::select_boot_attempt_with_fallback(
            &*esp.fs,
            &mut self.boot_ctl,
            &esp_state.selected,
            &esp_state.entries,
            &crate::linux_boot::KernelVerificationPolicy {
                trust: self.release.trust.as_ref(),
                binding: self.release.release_binding.as_ref(),
                allow_unsigned_kernel: self.release.allow_unsigned_kernel,
                dispatched_kernel_sha384: None,
            },
            esp_state.oneshot_used,
            now_sec,
        )
        .await;
        crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
            &esp.fs,
            esp.read_only,
            &self.boot_ctl.boot_state,
        )
        .await;
        crate::boot_ctl::write_esp_security_state_mirror_best_effort(
            &esp.fs,
            esp.read_only,
            &self.boot_ctl.security_state,
        )
        .await;
        let (chosen_entry, kernel_desc, attempt_selection) = match sel_res {
            Ok(triple) => triple,
            Err(e) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        e.to_string(),
                    )
                    .await);
            }
        };
        if attempt_selection.fallback_used {
            esp_state.oneshot_used = false;
        }
        esp_state.selected = chosen_entry;
        let uki_cowtree_pin = match crate::cloud_session::parse_uki_cowtree_root_pin_digest(
            kernel_desc.expected_root_sha384.as_deref(),
            kernel_desc.expected_root_kind.as_deref(),
            self.release
                .release_binding
                .as_ref()
                .and_then(|b| b.root_template_sha384.as_deref()),
        ) {
            Ok(pin) => pin,
            Err(msg) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: "EACCES".to_string(),
                            detail: msg.clone(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        &msg,
                    )
                    .await);
            }
        };
        let mut effective_cmdline = match crate::linux_boot::resolve_boot_cmdline_strict(
            &esp_state.selected,
            Some(&kernel_desc),
            None,
            false,
        ) {
            Ok(cmd) => cmd,
            Err(e) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refused invalid or conflicting UKI command line: {e}"),
                    )
                    .await);
            }
        };
        let mut parsed_bls_target =
            match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                Ok(t) => t,
                Err(e) => {
                    drop(esp_dirty_guard);
                    let _ = esp.fs.close_clean().await;
                    return Ok(self
                        .enter_recovery(
                            RecoveryReason::IoError {
                                errno: "EINVAL".to_string(),
                                detail: format!("invalid BLS root= cmdline: {e}"),
                            },
                            profile_vol_hint,
                            Vec::new(),
                            format!("Invalid BLS boot entry command line: {e}"),
                        )
                        .await);
                }
            };
        // Honor explicit caller `RootSpec::Ephemeral` / `RootSpec::Snapshot` when the ESP only
        // selected the default local entry (`os-local.conf` with `root=cowfs:UUID=...`), while
        // still honoring any explicit non-default or oneshot BLS entry on the ESP!
        let mut explicit_snapshot: Option<(String, String)> = None;
        if !crate::linux_boot::kernel_locks_uki_cmdline(&kernel_desc)
            && !esp_state.oneshot_used
            && esp_state.selected.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(parsed_bls_target, abi::boot::RootTarget::CowfsLocal { .. })
        {
            match &self.boot_profile.root {
                RootSpec::Ephemeral => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral rw os.usr={} init={}",
                        esp_state.selected.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target = abi::boot::RootTarget::Ephemeral;
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=cowfs:UUID={volume_uuid} ro os.usr={} init={}",
                        esp_state.selected.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        DEFAULT_STAGE2_INIT
                    );
                    explicit_snapshot = Some((volume_uuid.clone(), snapshot.clone()));
                }
                _ => {}
            }
        }
        let mount_ddi_usr = match abi::boot::cmdline_param(&effective_cmdline, "os.usr") {
            Some(spec) => spec.trim() != "none" && !spec.trim().is_empty(),
            None => true,
        };
        if let Some(raw_init) = abi::boot::cmdline_param(&effective_cmdline, "init")
            && (!raw_init.starts_with('/')
                || raw_init.contains('\0')
                || raw_init.split('/').any(|s| s == ".."))
        {
            drop(esp_dirty_guard);
            let _ = esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "EINVAL".to_string(),
                        detail: format!("invalid init= parameter: {raw_init}"),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Invalid init= parameter on boot cmdline: {raw_init}"),
                )
                .await);
        }
        let init_path = abi::boot::parse_init_from_cmdline(&effective_cmdline);
        // Phase 4 (#135): Discover lex-ordered `<entry>.extra.d/` sidecars (buffered zero-TOCTOU!),
        // `/boot/homed-keys/*.json` SHA-384 pins, optional `/boot/publisher-pins.json`, and
        // `os.sysext=`/`os.confext=` selectors strictly from the same ESP and lock immutable
        // `LockedBootPolicy` + `/run/os/boot-policy.json` (`0444`) BEFORE consuming oneshot,
        // mounting `/sysroot`, or prompting for `crypttab`!
        let discovered_sidecars = match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
            &*esp.fs,
            &esp_state.selected.id,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e),
                            detail: format!("invalid ESP .extra.d sidecar: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refusing to boot: invalid ESP sidecar directory ({e:?})."),
                    )
                    .await);
            }
        };
        let extra_sidecars: Vec<abi::boot::ExtraSidecarEntry> = discovered_sidecars
            .iter()
            .map(|s| s.entry.clone())
            .collect();
        let esp_homed_keys =
            match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(&*esp.fs).await {
                Ok(k) => k,
                Err(e) => {
                    drop(esp_dirty_guard);
                    let _ = esp.fs.close_clean().await;
                    return Ok(self
                        .enter_recovery(
                            RecoveryReason::IoError {
                                errno: errno_name(e),
                                detail: format!("invalid ESP /boot/homed-keys: {e:?}"),
                            },
                            profile_vol_hint,
                            Vec::new(),
                            format!("Refusing to boot: invalid ESP /boot/homed-keys ({e:?})."),
                        )
                        .await);
                }
            };
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> =
            esp_homed_keys.iter().map(|(pin, _)| pin.clone()).collect();
        let (esp_publisher_pins, esp_publisher_pins_state) =
            match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(&*esp.fs).await {
                Ok(p) => p,
                Err(e) => {
                    drop(esp_dirty_guard);
                    let _ = esp.fs.close_clean().await;
                    return Ok(self
                        .enter_recovery(
                            RecoveryReason::IoError {
                                errno: errno_name(e),
                                detail: format!("invalid ESP /boot/publisher-pins.json: {e:?}"),
                            },
                            profile_vol_hint,
                            Vec::new(),
                            format!("Refusing to boot: invalid ESP /boot/publisher-pins.json ({e:?})."),
                        )
                        .await);
                }
            };
        let locked_policy = match crate::linux_boot::build_locked_boot_policy_with_pins(
            &esp_state.selected,
            &kernel_desc,
            extra_sidecars,
            homed_signer_pins,
            &effective_cmdline,
        )
        .and_then(|p| {
            p.with_attempt_id(attempt_selection.attempt.attempt_id)
                .map_err(|msg| abi::Error::because(Errno::EINVAL, msg))
        }) {
            Ok(p) => p,
            Err(e) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Invalid Stage 1 boot policy: {e}"),
                    )
                    .await);
            }
        };
        let extra_fs = match crate::linux_boot::verify_and_stage_extra_sidecars(
            &locked_policy,
            &discovered_sidecars,
            timespec_pair(&self.clock_fn),
        )
        .await
        {
            Ok(fs) => fs,
            Err(e) => {
                drop(esp_dirty_guard);
                let _ = esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Failed to verify and stage /.extra sidecars: {e}"),
                    )
                    .await);
            }
        };
        if let Err(e) = ensure_dir_on_vfs(&self.vfs, "/.extra", 0o755).await {
            drop(esp_dirty_guard);
            let _ = esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e),
                        detail: format!("mkdir /.extra: {e:?}"),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to prepare /.extra mountpoint ({e:?})."),
                )
                .await);
        }
        let _ = self
            .vfs
            .umount2(1, "/.extra", umount_flags::MNT_DETACH)
            .await;
        if let Err(e) =
            crate::linux_boot::mount_extra_ro_tmpfs(&self.vfs, Rc::clone(&extra_fs), "/.extra")
                .await
        {
            drop(esp_dirty_guard);
            let _ = esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e),
                        detail: format!("mount /.extra: {e:?}"),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to mount verified RO /.extra ({e:?})."),
                )
                .await);
        }
        if let Err(e) = crate::linux_boot::lock_and_publish_boot_policy(
            &self.vfs,
            &mut self.boot_policy,
            locked_policy.clone(),
        )
        .await
        {
            drop(esp_dirty_guard);
            let _ = esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to lock Stage 1 boot policy: {e}"),
                )
                .await);
        }
        let _ = crate::boot_ctl::publish_boot_ctl_runtime_files(&self.vfs, &self.boot_ctl).await;
        // Fail closed on read-only ESP oneshot consumption (`BOOT-R3-P1-03`).
        if let Err(e) = crate::linux_boot::consume_esp_oneshot(&esp.fs, &esp_state).await {
            drop(esp_dirty_guard);
            let _ = esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e),
                        detail: format!("cannot consume {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!(
                        "Refusing to boot: cannot consume {} on read-only ESP ({e:?}).",
                        abi::boot::BOOT_ONESHOT_PATH
                    ),
                )
                .await);
        }

        let (target_subvol, target_ro, resolved_root) = if let Some((volume_uuid, snapshot)) =
            explicit_snapshot
        {
            (
                "@".to_string(),
                true,
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                },
            )
        } else {
            match parsed_bls_target {
                abi::boot::RootTarget::Ephemeral => ("@".to_string(), false, RootSpec::Ephemeral),
                abi::boot::RootTarget::CowfsLocal {
                    volume_uuid,
                    subvol,
                    read_only,
                } => {
                    let (profile_vol, profile_writer_mode) = match &self.boot_profile.root {
                        RootSpec::CowFs {
                            volume_uuid,
                            writer_mode,
                        } => (volume_uuid.clone(), *writer_mode),
                        _ => (None, BootWriterMode::ForkOnBusy),
                    };
                    let cmdline_excl = abi::boot::cmdline_param(&effective_cmdline, "rootflags")
                        .is_some_and(|rf| rf.split(',').map(str::trim).any(|o| o == "excl"));
                    let writer_mode = if cmdline_excl {
                        BootWriterMode::Exclusive
                    } else {
                        profile_writer_mode
                    };
                    (
                        subvol,
                        read_only,
                        RootSpec::CowFs {
                            volume_uuid: volume_uuid.or(profile_vol),
                            writer_mode,
                        },
                    )
                }
                abi::boot::RootTarget::CloudFs { .. }
                | abi::boot::RootTarget::Oci { .. }
                | abi::boot::RootTarget::RemoteCowfs { .. } => {
                    drop(esp_dirty_guard);
                    let _ = esp.fs.close_clean().await;
                    return Ok(self
                        .enter_recovery(
                            RecoveryReason::IoError {
                                errno: "EOPNOTSUPP".to_string(),
                                detail: "Remote/Cloud root target requires an explicit remote login session."
                                    .to_string(),
                            },
                            None,
                            Vec::new(),
                            "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root.",
                        )
                        .await);
                }
            }
        };

        let esp_plan = PreparedEspPlan {
            esp,
            esp_dirty_guard,
            entry: esp_state.selected,
            kernel: kernel_desc,
            locked_policy,
            extra_fs,
            esp_homed_keys,
            esp_publisher_pins,
            esp_publisher_pins_state,
            effective_cmdline,
            oneshot_used: esp_state.oneshot_used,
            fallback_used: attempt_selection.fallback_used,
            version,
            init_path,
            mount_ddi_usr,
            target_subvol,
            target_ro,
        };

        // R2-B5: Enforce `Vfs` volatile-overlay allowance strictly from `LockedBootPolicy.volatile_mode`.
        self.vfs
            .set_volatile_overlay_allowed(esp_plan.locked_policy.volatile_mode);

        match resolved_root {
            RootSpec::Ephemeral => {
                // R5-H11 (#134): Reject `RootSpec::Ephemeral` when the signed UKI pins
                // `os.cowfs.root.sha384` (matching kernel-backed standalone & desktop boot).
                if let Err(err) =
                    crate::cloud_session::check_ephemeral_root_against_uki_pin(uki_cowtree_pin)
                {
                    drop(esp_plan.esp_dirty_guard);
                    let _ = esp_plan.esp.fs.close_clean().await;
                    let msg = err.to_string();
                    return Ok(self
                        .enter_recovery(
                            RecoveryReason::IoError {
                                errno: "EACCES".to_string(),
                                detail: msg.clone(),
                            },
                            None,
                            Vec::new(),
                            &msg,
                        )
                        .await);
                }
                return self.prepare_ephemeral_root(esp_plan).await;
            }
            RootSpec::Snapshot {
                volume_uuid,
                snapshot,
            } => {
                return self
                    .prepare_snapshot_root(&volume_uuid, &snapshot, uki_cowtree_pin, esp_plan)
                    .await;
            }
            RootSpec::CloudOptIn { .. } => unreachable!(),
            RootSpec::CowFs {
                volume_uuid,
                writer_mode,
            } => {
                // 3. Provision or open `os-cowfs` root volume:
                //    - Codex #13: acquires the writer lease / `ForkOnBusy` fork FIRST and verifies THAT
                //      EXACT live-leased head via `cowfs::fsck::verify_head` (no TOCTOU window!).
                //    - R5-H11 (#134): enforce signed UKI `os.cowfs.root.sha384` pin BEFORE
                //      `verify_head` / `reap_orphans()` so mismatching volumes fail closed untouched.
                //    - Codex #14: binds the 5-second dirty commit deadline timer via `on_dirty` callback.
                // Phase 4 (#135, H4): Always mount `/` strictly RO (`MS_RDONLY | MS_NODEV`).
                // Under `systemd.volatile=yes`, open backing `CowFs` strictly `ReadOnly` (including
                // `UUID=auto` roots, never attaching a dirty-flush binder or mutating storage!).
                let open_backing_ro = esp_plan.locked_policy.volatile_mode;
                let base_cfg = CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                    .with_arena(ArenaConfig::fixed_32mib())
                    .with_subvol(&esp_plan.target_subvol);
                let (config, dirty_binder) = if open_backing_ro {
                    (base_cfg, None)
                } else {
                    let (cfg, binder) = bind_dirty_flush_timer::<H, P>(base_cfg);
                    (cfg, Some(binder))
                };
                let opened = match open_for_boot_stores_detailed_pinned(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    volume_uuid.clone(),
                    writer_mode.to_cowtree_mode(),
                    open_backing_ro,
                    self.boot_profile.pending_provision,
                    Some(&self.release.root_template),
                    Some(&self.blobs),
                    config,
                    uki_cowtree_pin,
                    || Ok(new_volume_uuid()),
                )
                .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        drop(esp_plan.esp_dirty_guard);
                        let _ = esp_plan.esp.fs.close_clean().await;
                        return match err {
                            BootOpenError::Corrupt { volume, report } => {
                                let report_bytes = serde_json::to_vec_pretty(&report)
                                    .unwrap_or_else(|_| b"{}".to_vec());
                                let _ = write_file_on_vfs(
                                    &self.vfs,
                                    COWFSCK_REPORT_PATH,
                                    &report_bytes,
                                    0o444,
                                )
                                .await;
                                let detail = if report.errors.is_empty() {
                                    "cowfsck reported volume corruption".to_string()
                                } else {
                                    report.errors.join("; ")
                                };
                                self.fsck_report = Some(*report);
                                let snap_vol = volume_uuid.clone().unwrap_or_else(|| volume.clone());
                                let snaps: Vec<String> = self
                                    .head_store
                                    .list_snapshots(&VolumeId(snap_vol.clone()))
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                Ok(self
                                    .enter_recovery(
                                        RecoveryReason::CorruptVolume {
                                            detail: detail.clone(),
                                            snapshots: snaps.clone(),
                                        },
                                        Some(snap_vol),
                                        snaps,
                                        format!(
                                            "Stage 1 cowfsck detected corruption on volume {volume}: {detail}"
                                        ),
                                    )
                                    .await)
                            }
                            BootOpenError::HeadPinMismatch {
                                volume,
                                expected,
                                actual,
                            } => {
                                let detail = format!(
                                    "Signed UKI os.cowfs.root.sha384 head pin mismatch on {volume} (expected {}, got {})",
                                    expected.to_hex(),
                                    actual.to_hex(),
                                );
                                Ok(self
                                    .enter_recovery(
                                        RecoveryReason::IoError {
                                            errno: "EACCES".to_string(),
                                            detail: detail.clone(),
                                        },
                                        Some(volume),
                                        Vec::new(),
                                        &detail,
                                    )
                                    .await)
                            }
                            BootOpenError::Errno(Errno::EPROTONOSUPPORT) => Ok(self
                                .enter_recovery(
                                    RecoveryReason::IncompatibleFormat {
                                        found_version: None,
                                        expected_version: COWFS_FORMAT_VERSION,
                                    },
                                    volume_uuid,
                                    Vec::new(),
                                    "Incompatible os-cowfs format version (EPROTONOSUPPORT).",
                                )
                                .await),
                            BootOpenError::Errno(Errno::EBUSY) => {
                                let busy_uuid = volume_uuid.clone().unwrap_or_default();
                                let snaps = self
                                    .head_store
                                    .list_snapshots(&VolumeId(busy_uuid.clone()))
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                Ok(self
                                    .enter_recovery(
                                        RecoveryReason::VolumeBusy {
                                            volume_uuid: busy_uuid.clone(),
                                        },
                                        volume_uuid,
                                        snaps,
                                        format!(
                                            "Volume {busy_uuid} is locked exclusively by another active tab (EBUSY). Choose 'Fork & Boot' to open on an isolated copy-on-write fork."
                                        ),
                                    )
                                    .await)
                            }
                            BootOpenError::Errno(e) => {
                                if let Some(ref existing_uuid) = volume_uuid {
                                    let vol_id = VolumeId(existing_uuid.clone());
                                    let snaps: Vec<String> = self
                                        .head_store
                                        .list_snapshots(&vol_id)
                                        .await
                                        .unwrap_or_default()
                                        .into_iter()
                                        .map(|s| s.name)
                                        .collect();
                                    match cowfsck_volume_stores(
                                        &*self.head_store,
                                        &*self.pack_store,
                                        &vol_id,
                                    )
                                    .await
                                    {
                                        Ok(report) => {
                                            let report_bytes = serde_json::to_vec_pretty(&report)
                                                .unwrap_or_else(|_| b"{}".to_vec());
                                            let _ = write_file_on_vfs(
                                                &self.vfs,
                                                COWFSCK_REPORT_PATH,
                                                &report_bytes,
                                                0o444,
                                            )
                                            .await;
                                            let detail = if report.errors.is_empty() {
                                                format!("os-cowfs open failed: {}", errno_name(e))
                                            } else {
                                                report.errors.join("; ")
                                            };
                                            self.fsck_report = Some(report);
                                            return Ok(self
                                                .enter_recovery(
                                                    RecoveryReason::CorruptVolume {
                                                        detail: detail.clone(),
                                                        snapshots: snaps.clone(),
                                                    },
                                                    Some(existing_uuid.clone()),
                                                    snaps,
                                                    format!(
                                                        "Stage 1 cowfsck detected corruption on volume {existing_uuid}: {detail}"
                                                    ),
                                                )
                                                .await);
                                        }
                                        Err(Errno::EPROTONOSUPPORT) => {
                                            return Ok(self
                                                .enter_recovery(
                                                    RecoveryReason::IncompatibleFormat {
                                                        found_version: None,
                                                        expected_version: COWFS_FORMAT_VERSION,
                                                    },
                                                    Some(existing_uuid.clone()),
                                                    Vec::new(),
                                                    "Incompatible os-cowfs format version (EPROTONOSUPPORT).",
                                                )
                                                .await);
                                        }
                                        Err(_) => {
                                            return Ok(self
                                                .enter_recovery(
                                                    RecoveryReason::CorruptVolume {
                                                        detail: format!(
                                                            "os-cowfs open failed: {}",
                                                            errno_name(e)
                                                        ),
                                                        snapshots: snaps.clone(),
                                                    },
                                                    Some(existing_uuid.clone()),
                                                    snaps,
                                                    format!(
                                                        "Failed to open os-cowfs root volume {existing_uuid} ({e:?}); refusing to mount."
                                                    ),
                                                )
                                                .await);
                                        }
                                    }
                                }
                                Ok(self
                                    .enter_recovery(
                                        RecoveryReason::IoError {
                                            errno: errno_name(e),
                                            detail: format!("os-cowfs open failed: {e:?}"),
                                        },
                                        volume_uuid,
                                        Vec::new(),
                                        format!("Failed to open os-cowfs root volume ({e:?})."),
                                    )
                                    .await)
                            }
                        };
                    }
                };

                // Phase 4 (#135) Greenfield cutover: reject any existing local root lacking the
                // `"amutable-v1"` layout stamp + canonical `/etc` digest without mutating it, while
                // keeping transient I/O errors strictly as `RecoveryReason::IoError` (`R2-B4`).
                if !opened.newly_created
                    && let Err(layout_err) =
                        crate::cowfs_bridge::verify_amutable_root_layout(&opened.fs).await
                {
                    let vol_id = opened.volume_uuid.clone();
                    let _ = opened.fs.close_clean().await;
                    drop(esp_plan.esp_dirty_guard);
                    let _ = esp_plan.esp.fs.close_clean().await;
                    return match layout_err {
                        crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(found_layout) => {
                            let msg = crate::cowfs_bridge::format_legacy_etc_message(
                                &vol_id,
                                found_layout.as_deref(),
                            );
                            Ok(self
                                .enter_recovery(
                                    RecoveryReason::AmutableLegacyEtcResetRequired {
                                        found_layout,
                                        expected_layout: abi::volume::AMUTABLE_LAYOUT_V1
                                            .to_string(),
                                    },
                                    Some(vol_id),
                                    Vec::new(),
                                    msg,
                                )
                                .await)
                        }
                        crate::cowfs_bridge::AmutableRootLayoutError::IoError { errno, detail } => {
                            let msg = format!(
                                "Failed to verify os-cowfs root layout for '{vol_id}': {detail}"
                            );
                            Ok(self
                                .enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: errno_name(errno),
                                        detail,
                                    },
                                    Some(vol_id),
                                    Vec::new(),
                                    msg,
                                )
                                .await)
                        }
                    };
                }
                if let Some(ref report) = opened.fsck_report {
                    let report_bytes =
                        serde_json::to_vec_pretty(report).unwrap_or_else(|_| b"{}".to_vec());
                    let _ = write_file_on_vfs(&self.vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444)
                        .await;
                }
                let dirty_guard = dirty_binder.map(|b| b.attach(&opened.fs));
                self.mount_opened_cowfs_at_sysroot(opened, writer_mode, dirty_guard, esp_plan)
                    .await
            }
        }
    }

    async fn teardown_sysroot_mounts(&self) {
        for target in [
            "/sysroot/tmp",
            "/sysroot/mnt",
            "/sysroot/usr",
            "/sysroot/opt",
            "/sysroot/etc",
            "/sysroot/.extra",
            "/sysroot/boot",
            "/sysroot/var",
            "/sysroot/home",
            "/sysroot/root",
            "/sysroot",
        ] {
            let _ = self.vfs.umount2(1, target, umount_flags::MNT_DETACH).await;
        }
    }

    async fn mount_ephemeral_tmpfs_at(
        &self,
        id: &str,
        target: &str,
        mode: u16,
        seed_var_subdirs: bool,
    ) -> vfs::Result<()> {
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mem = Rc::new(MemFs::new(
            FsId(format!("tmpfs:{id}")),
            1,
            0,
            0,
            mode,
            timespec_pair(&self.clock_fn),
        ));
        let root_h = mem.root();
        let _ = mem
            .setattr(
                &root_cred,
                &root_h,
                &SetAttr {
                    mode: Some(mode),
                    ..SetAttr::default()
                },
            )
            .await;
        if seed_var_subdirs {
            for &(sub, m) in &[
                ("cache", 0o755u16),
                ("lib", 0o755),
                ("log", 0o755),
                ("tmp", 0o1777),
            ] {
                if let Ok(e) = mem.mkdir(&root_cred, &root_h, sub, m).await
                    && (m & 0o7000) != 0
                {
                    let _ = mem
                        .setattr(
                            &root_cred,
                            &e.handle,
                            &SetAttr {
                                mode: Some(m),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                }
            }
            if let Ok(lib) = mem.lookup(&root_cred, &root_h, "lib").await {
                for sub in ["extensions", "confexts", "os"] {
                    let _ = mem.mkdir(&root_cred, &lib.handle, sub, 0o755).await;
                }
                if let Ok(os_dir) = mem.lookup(&root_cred, &lib.handle, "os").await {
                    let _ = mem.mkdir(&root_cred, &os_dir.handle, "services", 0o755).await;
                }
            }
        }
        let backing = Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                "tmpfs",
                target,
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        Ok(())
    }

    /// Stage verified RO `/.extra` into `/sysroot/.extra`, capture immutable base `os-release`,
    /// base publisher pins, base `homed` signers, and base `OverlayLayer`s (`"/etc"`, `"/opt"`),
    /// dual-verify early `confext`s under `ExtensionScope::Initrd`, and mount `/sysroot/etc`
    /// `OverlayFs` (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper strictly when
    /// `volatile_mode == true`) **BEFORE** `unlock_crypttab_at_prefix_with_prompter`!
    async fn mount_amutable_sysroot_etc_and_extra(
        &self,
        root_fs: Rc<dyn Filesystem>,
        plan: &PreparedEspPlan<H, P>,
    ) -> Result<(), abi::Error> {
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 1. Carry verified RO `/.extra` into `/sysroot/.extra` (fail closed if pinned sidecars
        //    exist and `/sysroot/.extra` is absent or not a real directory, `L5`).
        match self
            .vfs
            .statat(1, StartAnchor::Root, "/sysroot/.extra", false)
            .await
        {
            Ok(st) if st.kind() == S_IFDIR => {
                crate::linux_boot::mount_extra_ro_tmpfs(
                    &self.vfs,
                    Rc::clone(&plan.extra_fs),
                    "/sysroot/.extra",
                )
                .await
                .map_err(|e| abi::Error::because(e, "mount /sysroot/.extra"))?;
            }
            Ok(_) => {
                if !plan.locked_policy.extra_sidecars.is_empty() {
                    return Err(abi::Error::because(
                        Errno::ENOTDIR,
                        "/sysroot/.extra is not a directory while pinned ESP sidecars exist",
                    ));
                }
            }
            Err(Errno::ENOENT) => {
                if !plan.locked_policy.extra_sidecars.is_empty() {
                    return Err(abi::Error::because(
                        Errno::ENOENT,
                        "/sysroot/.extra missing while pinned ESP sidecars exist",
                    ));
                }
            }
            Err(e) => return Err(abi::Error::because(e, "stat /sysroot/.extra")),
        }

        // 2. Capture immutable base `os-release`, base publisher pins, and base `/etc/os/homed-keys`
        //    directly from the underlying `root_fs` BEFORE mounting any overlay on `/etc` (`H5`)!
        //    NEVER swallow non-`ENOENT` I/O, symlink, or parse errors (protects key revocations!).
        let host_os_release =
            crate::ext_bridge::read_immutable_os_release_opt_at(&*root_fs, &root_fs.root())
                .await?;
        if host_os_release.is_none()
            && (!plan.locked_policy.confext_selectors.is_empty()
                || !plan.locked_policy.sysext_selectors.is_empty()
                || !plan.locked_policy.extra_sidecars.is_empty())
        {
            return Err(abi::Error::because(
                Errno::ENOENT,
                "immutable host /etc/os-release missing; cannot verify early confexts or mandatory selectors",
            ));
        }
        let base_etc_layer =
            crate::ext_bridge::lookup_base_dir_layer(Rc::clone(&root_fs), "etc")
                .await
                .map_err(|e| abi::Error::because(e, "lookup base /etc layer"))?;
        let base_opt_layer =
            crate::ext_bridge::lookup_base_dir_layer(Rc::clone(&root_fs), "opt")
                .await
                .map_err(|e| abi::Error::because(e, "lookup base /opt layer"))?;
        let base_publisher_pins = match &base_etc_layer {
            Some(etc_layer) => crate::ext_bridge::read_base_publisher_pins(
                &*etc_layer.fs,
                &etc_layer.root,
            )
            .await
            .map_err(|e| abi::Error::because(e, "read /etc/os-trust/publisher-pins.json"))?,
            None => Vec::new(),
        };
        let etc_homed_keys = match &base_etc_layer {
            Some(etc_layer) => crate::homed_bridge::read_base_etc_homed_signers(
                &*etc_layer.fs,
                &etc_layer.root,
            )
            .await
            .map_err(|e| abi::Error::because(e, "read /etc/os/homed-keys"))?,
            None => Vec::new(),
        };
        let boot_trust = self.release.trust.clone().or_else(crate::current_boot_trust);
        if let Err(e) = self.homed_state.borrow_mut().load_pinned_signers(
            boot_trust.as_ref(),
            &etc_homed_keys,
            &plan.esp_homed_keys,
        ) {
            return Err(abi::Error::because(e.errno(), e.to_string()));
        }

        // 3. Dual-verify early `confext`s from `plan.extra_fs` (`/.extra/confext/`) with `Initrd` scope.
        let mut combined_pins = base_publisher_pins.clone();
        combined_pins.extend(plan.esp_publisher_pins.iter().cloned());
        let trust_ref = boot_trust
            .clone()
            .unwrap_or_else(crate::ext_bridge::empty_v4_trust);
        let early_confexts = if let Some(ref os_rel) = host_os_release {
            let (verified, _rejected) = crate::ext_bridge::verify_early_extra_confexts(
                &plan.extra_fs,
                os_rel,
                &trust_ref,
                &combined_pins,
                &plan.locked_policy.confext_selectors,
                (self.clock_fn)().sec,
            )
            .await?;
            verified
        } else {
            Vec::new()
        };

        // 4. Configure `ExtManagerState` and mount `/sysroot/etc` `OverlayFs` (`[early_confexts..., base_etc]`).
        let volatile = plan.locked_policy.volatile_mode;
        self.vfs.set_volatile_overlay_allowed(volatile);
        {
            let mut ext = self.ext_state.borrow_mut();
            ext.configure_boot(
                host_os_release,
                volatile,
                plan.locked_policy.sysext_selectors.clone(),
                plan.locked_policy.confext_selectors.clone(),
                boot_trust,
                base_publisher_pins,
            );
            ext.set_esp_publisher_pins_state(plan.esp_publisher_pins_state);
            if let Some(ref etc_l) = base_etc_layer {
                ext.set_base_layer("/etc", etc_l.clone());
            }
            if let Some(ref opt_l) = base_opt_layer {
                ext.set_base_layer("/opt", opt_l.clone());
            }
        }

        if let Some(base_etc) = base_etc_layer {
            let mut ext_lowers: Vec<vfs::overlayfs::OverlayLayer> = Vec::new();
            for layer in &early_confexts {
                if let Ok(e) = layer.fs.lookup(&root_cred, &layer.fs.root(), "etc").await
                    && e.metadata.file_type == abi::fs::FileType::Dir
                {
                    ext_lowers.push(vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&layer.fs),
                        root: e.handle,
                        label: format!("confext:{}", layer.info.name),
                    });
                }
            }
            if !ext_lowers.is_empty() {
                crate::ext_bridge::audit_composed_extension_symlinks(
                    abi::ext_ctl::ExtensionClass::Confext,
                    &[("/etc", &ext_lowers, Some(&base_etc))],
                )
                .await?;
            }
            let mut lowers = ext_lowers;
            lowers.push(base_etc);
            let volatile_upper = if volatile {
                let u = crate::ext_bridge::make_ephemeral_volatile_upper(
                    "etc",
                    timespec_pair(&self.clock_fn),
                )
                .await
                .map_err(|e| abi::Error::because(e, "volatile /etc upper"))?;
                self.ext_state
                    .borrow_mut()
                    .volatile_uppers
                    .insert("/etc".to_string(), u.clone());
                Some(u)
            } else {
                None
            };
            let (ov_backing, ov_flags, ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay("/etc", lowers, volatile_upper)
                    .map_err(|e| abi::Error::because(e, "build /sysroot/etc overlay"))?;
            let etc_mnt_id = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    ov_flags,
                    ov_locked,
                    None,
                )
                .await
                .map_err(|e| abi::Error::because(e, "mount /sysroot/etc overlay"))?;
            let mut ext = self.ext_state.borrow_mut();
            ext.record_overlay_mount("/etc", etc_mnt_id, ov_backing);
            ext.confext_merged = !early_confexts.is_empty();
            ext.active_confext = early_confexts;
        }

        if volatile && let Some(base_opt) = base_opt_layer {
            let u = crate::ext_bridge::make_ephemeral_volatile_upper(
                "opt",
                timespec_pair(&self.clock_fn),
            )
            .await
            .map_err(|e| abi::Error::because(e, "volatile /opt upper"))?;
            self.ext_state
                .borrow_mut()
                .volatile_uppers
                .insert("/opt".to_string(), u.clone());
            let (opt_backing, opt_flags, opt_locked) =
                crate::ext_bridge::build_hierarchy_overlay("/opt", vec![base_opt], Some(u))
                    .map_err(|e| abi::Error::because(e, "build volatile /sysroot/opt"))?;
            if let Ok(opt_id) = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&opt_backing),
                    None,
                    "overlay",
                    "/sysroot/opt",
                    opt_flags,
                    opt_locked,
                    None,
                )
                .await
            {
                self.ext_state
                    .borrow_mut()
                    .record_overlay_mount("/opt", opt_id, opt_backing);
            }
        }
        Ok(())
    }

    async fn mount_esp_and_publish_boot(
        &self,
        plan: &PreparedEspPlan<H, P>,
        is_snapshot: bool,
    ) -> Result<(abi::boot::ActiveBootEntry, Vec<String>), abi::Error> {
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let st = self
            .vfs
            .statat(1, StartAnchor::Root, "/sysroot/boot", false)
            .await
            .map_err(|e| abi::Error::because(e, "/sysroot/boot"))?;
        if st.kind() != S_IFDIR {
            return Err(abi::Error::because(Errno::ENOTDIR, "/sysroot/boot"));
        }

        let esp_ro = plan.esp.read_only || is_snapshot || plan.locked_policy.volatile_mode;
        let mut esp_backing = MountBacking::new(
            Rc::clone(&plan.esp.fs) as Rc<dyn Filesystem>,
            FsType::Cowfs,
        )
        .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
            &plan.esp.fs,
        ))));
        if esp_ro {
            esp_backing = esp_backing.with_ceilings(true, false);
        }
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(esp_backing),
                None,
                &format!("cowfs:{}", abi::boot::ESP_VOLUME_ID),
                "/sysroot/boot",
                MountFlags {
                    rdonly: esp_ro,
                    ..MountFlags::default()
                },
                if esp_ro { mount_flags::MS_RDONLY } else { 0 },
                None,
            )
            .await
            .map_err(|e| abi::Error::because(e, "mount /sysroot/boot"))?;

        // Phase 4 (#135): NEVER run `seed_local_tables` against sealed RO `/sysroot/etc`!
        // `/sysroot/etc` (including any early `confext` `/etc/crypttab` + `/etc/fstab`) is already
        // mounted BEFORE `publish_active_boot_entry_tracked_with_policy` runs `unlock_crypttab`!
        let (mut active, unlocked) = crate::linux_boot::publish_active_boot_entry_tracked_with_policy(
            &self.vfs,
            &self.dm_reg,
            "/sysroot",
            &plan.entry,
            &plan.effective_cmdline,
            plan.oneshot_used,
            &plan.version,
            plan.kernel.clone(),
            &plan.locked_policy,
        )
        .await?;
        if plan.fallback_used {
            active.fallback_used = true;
            let bytes = serde_json::to_vec_pretty(&active).map_err(|_| Errno::EIO)?;
            crate::boot_ctl::write_vfs_file_ro(
                &self.vfs,
                abi::boot::ACTIVE_BOOT_ENTRY_PATH,
                &bytes,
                0o444,
            )
            .await
            .map_err(abi::Error::from)?;
        }
        Ok((active, unlocked))
    }

    async fn mount_stage2_usr_and_tmp(
        &self,
        now: Timespec,
        allow_mkdir: bool,
        mount_ddi_usr: bool,
        dps_usr: Option<Rc<CowFs<H, P>>>,
        volatile_mode: bool,
    ) -> vfs::Result<()> {
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        for (sub, mode) in [
            ("/sysroot/proc", 0o555),
            ("/sysroot/dev", 0o755),
            ("/sysroot/run", 0o755),
            ("/sysroot/usr", 0o755),
            ("/sysroot/tmp", 0o1777),
        ] {
            if allow_mkdir {
                ensure_dir_on_vfs(&self.vfs, sub, mode).await?;
            } else {
                let st = self.vfs.statat(1, StartAnchor::Root, sub, false).await?;
                if st.kind() != S_IFDIR {
                    return Err(Errno::ENOTDIR);
                }
            }
        }

        if mount_ddi_usr {
            let stage2_usr_entries =
                compose_system_image_entries(&self.release.base, &self.release.extensions)
                    .map_err(|_| Errno::EINVAL)?;
            let stage2_usr_fs = Rc::new(ImageFs::new(
                FsId("image:stage2-usr".to_string()),
                true,
                now,
                stage2_usr_entries,
                self.blobs.clone(),
            )?);
            let usr_handle = stage2_usr_fs.handle_at("/usr").ok_or(Errno::ENOENT)?;
            self.ext_state.borrow_mut().set_base_layer(
                "/usr",
                vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&stage2_usr_fs) as Rc<dyn Filesystem>,
                    root: usr_handle.clone(),
                    label: "base:/usr".to_string(),
                },
            );
            let usr_subroot = (usr_handle, "/usr".to_string());
            let usr_backing = Rc::new(
                MountBacking::new(stage2_usr_fs as Rc<dyn Filesystem>, FsType::Image)
                    .with_ceilings(true, false),
            );
            self.vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    usr_backing,
                    Some(usr_subroot),
                    "usr",
                    "/sysroot/usr",
                    MountFlags {
                        rdonly: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                    None,
                )
                .await?;
        } else if let Some(usr_cowfs) = dps_usr {
            let usr_fs_dyn: Rc<dyn Filesystem> = Rc::clone(&usr_cowfs) as Rc<dyn Filesystem>;
            self.ext_state.borrow_mut().set_base_layer(
                "/usr",
                vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&usr_fs_dyn),
                    root: usr_cowfs.root(),
                    label: "dps:/usr".to_string(),
                },
            );
            let usr_backing = Rc::new(
                MountBacking::new(usr_fs_dyn, FsType::Cowfs)
                    .with_ceilings(true, false)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(usr_cowfs))),
            );
            self.vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    usr_backing,
                    None,
                    "cowfs:dps-usr",
                    "/sysroot/usr",
                    MountFlags {
                        rdonly: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                    None,
                )
                .await?;
        }

        let base_usr_opt = self.ext_state.borrow().base_layers.get("/usr").cloned();
        if volatile_mode
            && let Some(base_usr) = base_usr_opt
        {
            let u = crate::ext_bridge::make_ephemeral_volatile_upper(
                "usr",
                timespec_pair(&self.clock_fn),
            )
            .await?;
            self.ext_state
                .borrow_mut()
                .volatile_uppers
                .insert("/usr".to_string(), u.clone());
            let (ov_backing, ov_flags, ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay("/usr", vec![base_usr], Some(u))?;
            if let Ok(ov_id) = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/sysroot/usr",
                    ov_flags,
                    ov_locked,
                    None,
                )
                .await
            {
                self.ext_state
                    .borrow_mut()
                    .record_overlay_mount("/usr", ov_id, ov_backing);
            }
        }

        let tmp_fs = Rc::new(MemFs::new(
            FsId("tmpfs:stage2-tmp".to_string()),
            3,
            0,
            0,
            0o1777,
            timespec_pair(&self.clock_fn),
        ));
        let tmp_root = tmp_fs.root();
        let _ = tmp_fs
            .setattr(
                &root_cred,
                &tmp_root,
                &SetAttr {
                    mode: Some(0o1777),
                    ..SetAttr::default()
                },
            )
            .await;
        let tmp_backing = Rc::new(MountBacking::new(tmp_fs, FsType::TmpFs));
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                tmp_backing,
                None,
                "tmpfs",
                "/sysroot/tmp",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await?;

        // Mount writable `tmpfs` (`0755 root:root`, `nosuid,nodev`) at `/sysroot/mnt` (pre-seeding
        // `local`, `shared`, `public`, `sysroots` subdirs) so dynamic submounts succeed on RO `/` (`#1338` #2).
        if self
            .vfs
            .statat(1, StartAnchor::Root, "/sysroot/mnt", false)
            .await
            .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            crate::linux_boot::mount_writable_mnt_tmpfs(
                &self.vfs,
                "/sysroot/mnt",
                "stage2-mnt",
                timespec_pair(&self.clock_fn),
            )
            .await?;
        }
        Ok(())
    }

    async fn prepare_ephemeral_root(
        &mut self,
        plan: PreparedEspPlan<H, P>,
    ) -> vfs::Result<BootStage> {
        let now = (self.clock_fn)();
        let eph_fs = Rc::new(MemFs::new(
            FsId("tmpfs:ephemeral-root".to_string()),
            4,
            0,
            0,
            0o755,
            timespec_pair(&self.clock_fn),
        ));
        populate_stage1_tmpfs(&eph_fs, &self.release.root_template, &self.blobs).await?;
        {
            let mut rc = Cred::root();
            rc.umask = 0;
            for &(p, m) in &[
                ("/.extra", 0o755u16),
                ("/.extra/sysext", 0o755),
                ("/.extra/confext", 0o755),
                ("/boot", 0o755),
                ("/etc", 0o755),
                ("/etc/os", 0o755),
                ("/etc/os/homed-keys", 0o755),
                ("/home", 0o755),
                ("/mnt", 0o755),
                ("/opt", 0o755),
                ("/opt/private", 0o755),
                ("/root", 0o700),
                ("/usr", 0o755),
                ("/usr/lib", 0o755),
                ("/var", 0o755),
                ("/var/lib", 0o755),
                ("/var/lib/extensions", 0o755),
                ("/var/lib/confexts", 0o755),
                ("/var/lib/os", 0o755),
                ("/var/lib/os/services", 0o755),
            ] {
                let mut cur = eph_fs.root();
                let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
                for (i, seg) in parts.iter().enumerate() {
                    let is_last = i + 1 == parts.len();
                    match eph_fs.lookup(&rc, &cur, seg).await {
                        Ok(e) => cur = e.handle,
                        Err(Errno::ENOENT) => {
                            let mode = if is_last { m } else { 0o755 };
                            if let Ok(e) = eph_fs.mkdir(&rc, &cur, seg, mode).await {
                                cur = e.handle;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            for (dir_parts, file_name) in [
                (&["etc"][..], "os-release"),
                (&["usr", "lib"][..], "os-release"),
            ] {
                let mut cur = eph_fs.root();
                let mut ok = true;
                for seg in dir_parts {
                    match eph_fs.lookup(&rc, &cur, seg).await {
                        Ok(e) => cur = e.handle,
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && matches!(eph_fs.lookup(&rc, &cur, file_name).await, Err(Errno::ENOENT)) {
                    let mut opts = OpenOptions::new();
                    opts.write(true).create(true).truncate(true);
                    if let Ok((_entry, open)) = eph_fs.create(&rc, &cur, file_name, 0o644, &opts).await {
                        let _ = eph_fs
                            .write_at(
                                &open,
                                crate::local_accounts::UNIFIED_OS_RELEASE.as_bytes(),
                                WriteAt::Offset(0),
                            )
                            .await;
                        let _ = eph_fs.release(&open).await;
                    }
                }
            }
        }
        let eph_dyn: Rc<dyn Filesystem> = Rc::clone(&eph_fs) as Rc<dyn Filesystem>;
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let backing = Rc::new(
            MountBacking::new(Rc::clone(&eph_dyn), FsType::TmpFs).with_ceilings(true, false),
        );
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                "tmpfs:ephemeral",
                "/sysroot",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await?;
        // R2-H12 (#134): Check `/sysroot<init_path>` BEFORE overlaying `/usr` so packaged
        // `os.usr` never masks an imported native ELF (`\x7fELF`) or non-Wasm init (`ENOEXEC`).
        if let Err(init_err) =
            crate::cloud_session::validate_stage2_init_in_sysroot_detailed(&self.vfs, &plan.init_path)
                .await
            && init_err.errno == Errno::ENOEXEC
        {
            self.teardown_sysroot_mounts().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "ENOEXEC".into(),
                        detail: format!(
                            "errno=ENOEXEC, init={}, reason={}",
                            plan.init_path, init_err.message
                        ),
                    },
                    None,
                    Vec::new(),
                    format!("Root filesystem is not bootable (ENOEXEC): {}.", init_err.message),
                )
                .await);
        }
        if let Err(e) = self
            .mount_amutable_sysroot_etc_and_extra(eph_dyn, &plan)
            .await
        {
            self.teardown_sysroot_mounts().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e.errno),
                        detail: e.to_string(),
                    },
                    None,
                    Vec::new(),
                    format!("Failed to prepare /.extra and /etc overlay: {e}"),
                )
                .await);
        }
        self.mount_stage2_usr_and_tmp(
            now,
            false,
            plan.mount_ddi_usr,
            None,
            plan.locked_policy.volatile_mode,
        )
        .await?;
        self.mount_ephemeral_tmpfs_at("eph-var", "/sysroot/var", 0o755, true)
            .await?;
        self.mount_ephemeral_tmpfs_at("eph-home", "/sysroot/home", 0o755, false)
            .await?;
        self.mount_ephemeral_tmpfs_at("eph-root", "/sysroot/root", 0o700, false)
            .await?;
        if let Err(detail) = resolve_default_account_at_prefix(
            &self.vfs,
            "/sysroot",
            &self.boot_profile.default_user,
        )
        .await
        {
            self.teardown_sysroot_mounts().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            let default_user = self.boot_profile.default_user.clone();
            return Ok(self
                .enter_recovery(
                    RecoveryReason::AccountResolutionFailed {
                        default_user: default_user.clone(),
                        detail: detail.clone(),
                    },
                    None,
                    Vec::new(),
                    format!("Refusing to auto-login synthetic user for {default_user:?}: {detail}"),
                )
                .await);
        }
        let info = MountedRootInfo {
            fstype: "tmpfs".to_string(),
            volume_uuid: "ephemeral".to_string(),
            forked_from: None,
            base_epoch: 0,
            ephemeral_if_unmodified: true,
            first_boot_seeded: true,
            writer_mode: BootWriterMode::ForkOnBusy,
            mounted_at: now.sec,
        };
        let info_bytes = serde_json::to_vec_pretty(&info).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&self.vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await?;
        let active_boot_entry = match self.mount_esp_and_publish_boot(&plan, false).await {
            Ok((active, _mappers)) => active,
            Err(e) => {
                self.teardown_sysroot_mounts().await;
                drop(plan.esp_dirty_guard);
                let _ = plan.esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        None,
                        Vec::new(),
                        format!("Failed to prepare /boot and crypttab: {e}"),
                    )
                    .await);
            }
        };
        self.cowfs = None;
        self.esp_cowfs = Some(plan.esp.fs);
        self.esp_dirty_guard = plan.esp_dirty_guard;
        self.active_boot_entry = Some(active_boot_entry);
        self.selected_init_path = plan.init_path;
        self.home_cowfs = None;
        self.mounted_root = Some(info);
        self.recovery = None;
        self.stage = BootStage::Stage1;
        Ok(BootStage::Stage1)
    }

    async fn prepare_snapshot_root(
        &mut self,
        volume_uuid: &str,
        snapshot_name: &str,
        uki_cowtree_pin: Option<cowtree::CasDigest>,
        plan: PreparedEspPlan<H, P>,
    ) -> vfs::Result<BootStage> {
        let now = (self.clock_fn)();
        let vol_id = VolumeId(volume_uuid.to_string());
        let snap_rec = match self.head_store.get_snapshot(&vol_id, snapshot_name).await {
            Ok(s) => s,
            Err(e) => {
                drop(plan.esp_dirty_guard);
                let _ = plan.esp.fs.close_clean().await;
                let snaps = self
                    .head_store
                    .list_snapshots(&vol_id)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect();
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e),
                            detail: format!("snapshot {snapshot_name:?} on {volume_uuid} unavailable: {e:?}"),
                        },
                        Some(volume_uuid.to_string()),
                        snaps,
                        format!("Snapshot {snapshot_name:?} on volume {volume_uuid} could not be opened ({e:?})."),
                    )
                    .await);
            }
        };

        let config = CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
            .with_arena(ArenaConfig::fixed_32mib());
        let snap_fs = match CowFs::open(
            Rc::clone(&self.head_store),
            Rc::clone(&self.pack_store),
            vol_id.clone(),
            cowfs::CowFsOpenMode::Snapshot(snapshot_name.to_string()),
            config,
        )
        .await
        {
            Ok(fs) => Rc::new(fs),
            Err(e) => {
                drop(plan.esp_dirty_guard);
                let _ = plan.esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::CorruptVolume {
                            detail: format!("failed to open snapshot {snapshot_name}: {e:?}"),
                            snapshots: vec![snapshot_name.to_string()],
                        },
                        Some(volume_uuid.to_string()),
                        vec![snapshot_name.to_string()],
                        format!("Snapshot {snapshot_name:?} failed verification/open ({e:?})."),
                    )
                    .await);
            }
        };
        if let Err(err) = crate::cloud_session::verify_opened_cowfs_head_pin(
            &snap_fs.current_head().root,
            uki_cowtree_pin,
        ) {
            let _ = snap_fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            let msg = err.to_string();
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "EACCES".to_string(),
                        detail: msg.clone(),
                    },
                    Some(volume_uuid.to_string()),
                    vec![snapshot_name.to_string()],
                    &msg,
                )
                .await);
        }

        // R2-B4: NEVER authorize `AmutableLegacyEtcResetRequired` when booting a snapshot!
        // Deleting `volume_uuid` would destroy the healthy live parent root volume.
        if let Err(layout_err) =
            crate::cowfs_bridge::verify_amutable_root_layout(&snap_fs).await
        {
            let _ = snap_fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            let (errno_str, detail, msg) = match layout_err {
                crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(found_layout) => {
                    let detail = format!(
                        "snapshot '{snapshot_name}' of volume '{volume_uuid}' is incompatible with '{}' layout (found {:?}); live parent root volume preserved",
                        abi::volume::AMUTABLE_LAYOUT_V1,
                        found_layout
                    );
                    ("EINVAL".to_string(), detail.clone(), detail)
                }
                crate::cowfs_bridge::AmutableRootLayoutError::IoError { errno, detail } => {
                    let msg = format!(
                        "failed to verify snapshot '{snapshot_name}' layout: {detail}"
                    );
                    (errno_name(errno), detail, msg)
                }
            };
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_str,
                        detail,
                    },
                    Some(volume_uuid.to_string()),
                    vec![snapshot_name.to_string()],
                    msg,
                )
                .await);
        }

        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let backing = Rc::new(
            MountBacking::new(Rc::clone(&snap_fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                .with_ceilings(true, false)
                .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                    &snap_fs,
                )))),
        );
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                &format!("snapshot:{volume_uuid}@{snapshot_name}"),
                "/sysroot",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await?;

        if let Err(e) = self
            .mount_amutable_sysroot_etc_and_extra(
                Rc::clone(&snap_fs) as Rc<dyn Filesystem>,
                &plan,
            )
            .await
        {
            self.teardown_sysroot_mounts().await;
            let _ = snap_fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e.errno),
                        detail: e.to_string(),
                    },
                    Some(volume_uuid.to_string()),
                    vec![snapshot_name.to_string()],
                    format!("Failed to prepare /.extra and /etc overlay: {e}"),
                )
                .await);
        }

        // Discover & mount `@home`, `@var`, `@root` subvolumes strictly RO on snapshot roots.
        let mut home_cowfs: Option<Rc<dyn Filesystem>> = None;
        for (subvol_name, target_path, store_home) in [
            ("@home", "/sysroot/home", true),
            ("@var", "/sysroot/var", false),
            ("@root", "/sysroot/root", false),
        ] {
            if snap_fs.has_subvol(subvol_name)
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, target_path, false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                let view = snap_fs.open_subvol_view(subvol_name)?;
                let sub_backing = Rc::new(
                    MountBacking::new(Rc::clone(&view), FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(Rc::new(cowfs_volume_device_for_subvol(
                            Rc::clone(&snap_fs),
                            subvol_name,
                        ))),
                );
                self.vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        sub_backing,
                        None,
                        &format!("snapshot:{volume_uuid}@{snapshot_name}:{subvol_name}"),
                        target_path,
                        MountFlags {
                            rdonly: true,
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await?;
                if store_home {
                    home_cowfs = Some(view);
                }
            }
        }

        // R2-H12 (#134): Check `/sysroot<init_path>` BEFORE overlaying `/usr` so packaged
        // `os.usr` never masks an imported native ELF (`\x7fELF`) or non-Wasm init (`ENOEXEC`).
        if let Err(init_err) =
            crate::cloud_session::validate_stage2_init_in_sysroot_detailed(&self.vfs, &plan.init_path)
                .await
            && init_err.errno == Errno::ENOEXEC
        {
            self.teardown_sysroot_mounts().await;
            let _ = snap_fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "ENOEXEC".into(),
                        detail: format!(
                            "errno=ENOEXEC, init={}, reason={}",
                            plan.init_path, init_err.message
                        ),
                    },
                    Some(volume_uuid.to_string()),
                    Vec::new(),
                    format!("Root filesystem is not bootable (ENOEXEC): {}.", init_err.message),
                )
                .await);
        }
        self.mount_stage2_usr_and_tmp(
            now,
            false,
            plan.mount_ddi_usr,
            None,
            plan.locked_policy.volatile_mode,
        )
        .await?;
        if let Err(detail) = resolve_default_account_at_prefix(
            &self.vfs,
            "/sysroot",
            &self.boot_profile.default_user,
        )
        .await
        {
            self.teardown_sysroot_mounts().await;
            let _ = snap_fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            let default_user = self.boot_profile.default_user.clone();
            return Ok(self
                .enter_recovery(
                    RecoveryReason::AccountResolutionFailed {
                        default_user: default_user.clone(),
                        detail: detail.clone(),
                    },
                    Some(volume_uuid.to_string()),
                    Vec::new(),
                    format!("Refusing to auto-login synthetic user for {default_user:?}: {detail}"),
                )
                .await);
        }

        let info = MountedRootInfo {
            fstype: "cowfs-snapshot".to_string(),
            volume_uuid: format!("{volume_uuid}@{snapshot_name}"),
            forked_from: None,
            base_epoch: snap_rec.epoch,
            ephemeral_if_unmodified: false,
            first_boot_seeded: false,
            writer_mode: BootWriterMode::Exclusive,
            mounted_at: now.sec,
        };
        let info_bytes = serde_json::to_vec_pretty(&info).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&self.vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await?;
        let active_boot_entry = match self.mount_esp_and_publish_boot(&plan, true).await {
            Ok((active, _mappers)) => active,
            Err(e) => {
                self.teardown_sysroot_mounts().await;
                let _ = snap_fs.close_clean().await;
                drop(plan.esp_dirty_guard);
                let _ = plan.esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        Some(volume_uuid.to_string()),
                        Vec::new(),
                        format!("Failed to prepare /boot and crypttab: {e}"),
                    )
                    .await);
            }
        };
        self.cowfs = Some(snap_fs);
        self.esp_cowfs = Some(plan.esp.fs);
        self.esp_dirty_guard = plan.esp_dirty_guard;
        self.active_boot_entry = Some(active_boot_entry);
        self.selected_init_path = plan.init_path;
        self.home_cowfs = home_cowfs;
        self.mounted_root = Some(info);
        self.recovery = None;
        self.stage = BootStage::Stage1;
        Ok(BootStage::Stage1)
    }

    async fn mount_opened_cowfs_at_sysroot(
        &mut self,
        opened: crate::cowfs_bridge::BootOpenResult<H, P>,
        writer_mode: BootWriterMode,
        dirty_guard: Option<DirtyFlushGuard>,
        plan: PreparedEspPlan<H, P>,
    ) -> vfs::Result<BootStage> {
        let now = (self.clock_fn)();
        if let Some(report) = opened.fsck_report {
            self.fsck_report = Some(report);
        }

        // Persist first-boot minted volume UUID in the active BootProfile & `/run/os/boot-profile.json`,
        // including when a locked writable `UUID=auto` UKI converts a non-`CowFs` profile (`R3-H12`/`R4-H19`).
        let may_persist = opened.newly_created || self.boot_profile.pending_provision;
        if may_persist {
            let before_root = self.boot_profile.root.clone();
            let before_pending = self.boot_profile.pending_provision;
            crate::cloud_session::persist_provisioned_cowfs_profile_root(
                &mut self.boot_profile,
                &opened.volume_uuid,
                writer_mode,
                true,
                false,
            );
            self.boot_profile.pending_provision = false;
            if self.boot_profile.root != before_root || before_pending {
                let profile_bytes =
                    serde_json::to_vec_pretty(&self.boot_profile).map_err(|_| Errno::EIO)?;
                write_file_on_vfs(&self.vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await?;
            }
        }

        let info = MountedRootInfo {
            fstype: "cowfs".to_string(),
            volume_uuid: opened.volume_uuid.clone(),
            forked_from: opened.forked_from.clone(),
            base_epoch: opened.base_epoch,
            ephemeral_if_unmodified: opened.ephemeral_if_unmodified,
            first_boot_seeded: opened.first_boot_seeded,
            writer_mode,
            mounted_at: now.sec,
        };
        let info_bytes = serde_json::to_vec_pretty(&info).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&self.vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await?;

        if let Some(ref parent) = info.forked_from {
            self.banners.push(format!(
                "ForkOnBusy: booted on O(1) copy-on-write fork {} (parent {}); unmodified forks are pruned automatically on clean exit.",
                info.volume_uuid, parent
            ));
        }

        // Attach `/dev/vd0` (`CowFsVolumeDevice`) to local `/dev` (`VblkRegistry`).
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let _ = self.vblk.detach("vd0");
        let _ = self
            .dev_fs
            .unlink(&root_cred, &self.dev_fs.root(), "vd0")
            .await;
        self.vblk.attach_named(
            "vd0",
            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&opened.fs))),
        )?;
        let _ = self
            .dev_fs
            .mknod(&root_cred, &self.dev_fs.root(), "vd0", 0o660, "vblk:vd0")
            .await;

        // Phase 4 (#135): Mount `os-cowfs` root (`@`) strictly READ-ONLY (`MS_RDONLY | MS_NODEV`,
        // `ceiling_rdonly = true`) so `/`, `/opt`, and base `/etc` are immutable (`EROFS`).
        let sys_ns = self.vfs.system_namespace();
        let volatile_mode = plan.locked_policy.volatile_mode;
        let cowfs_backing =
            MountBacking::new(Rc::clone(&opened.fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                .with_ceilings(true, false)
                .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                    &opened.fs,
                ))));
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(cowfs_backing),
                None,
                &format!("cowfs:{}", info.volume_uuid),
                "/sysroot",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await?;

        // Mount verified RO `/sysroot/.extra`, capture immutable base `os-release` & pins,
        // verify early `confext`s, and mount `/sysroot/etc` `OverlayFs` BEFORE `crypttab`!
        if let Err(e) = self
            .mount_amutable_sysroot_etc_and_extra(
                Rc::clone(&opened.fs) as Rc<dyn Filesystem>,
                &plan,
            )
            .await
        {
            self.teardown_sysroot_mounts().await;
            drop(dirty_guard);
            let _ = opened.fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: errno_name(e.errno),
                        detail: e.to_string(),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Failed to prepare /.extra and /etc overlay: {e}"),
                )
                .await);
        }

        // Mount `/sysroot/boot` and unlock `/sysroot/etc/crypttab` (seeing early `confext`s!).
        let active_boot_entry = match self.mount_esp_and_publish_boot(&plan, false).await {
            Ok((active, _mappers)) => active,
            Err(e) => {
                self.teardown_sysroot_mounts().await;
                drop(dirty_guard);
                let _ = opened.fs.close_clean().await;
                drop(plan.esp_dirty_guard);
                let _ = plan.esp.fs.close_clean().await;
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: errno_name(e.errno),
                            detail: e.to_string(),
                        },
                        Some(info.volume_uuid),
                        Vec::new(),
                        format!("Failed to prepare /boot and crypttab: {e}"),
                    )
                    .await);
            }
        };

        // DPS volume-role auto-discovery (`trusted.cowfs.role`: `var`, `home`, `usr`).
        // Explicit `/etc/fstab` and `/etc/crypttab` entries ALWAYS win; duplicate roles fail closed!
        let overridden_roles =
            crate::linux_boot::collect_fstab_and_crypttab_overridden_roles(&self.vfs, "/sysroot")
                .await;
        let dps = match crate::cowfs_bridge::discover_dps_role_volumes(
            Rc::clone(&self.head_store),
            Rc::clone(&self.pack_store),
            Some(&info.volume_uuid),
            &overridden_roles,
            Rc::clone(&self.clock_fn),
        )
        .await
        {
            Ok(d) => d,
            Err(err) => {
                self.teardown_sysroot_mounts().await;
                drop(dirty_guard);
                let _ = opened.fs.close_clean().await;
                drop(plan.esp_dirty_guard);
                let _ = plan.esp.fs.close_clean().await;
                let detail = err.to_string();
                return Ok(self
                    .enter_recovery(
                        RecoveryReason::IoError {
                            errno: "EINVAL".to_string(),
                            detail: detail.clone(),
                        },
                        Some(info.volume_uuid),
                        Vec::new(),
                        format!("Refusing to boot: {detail}"),
                    )
                    .await);
            }
        };

        let mut dps_cowfs: Vec<Rc<CowFs<H, P>>> = Vec::new();
        let mut dps_dirty_guards: Vec<DirtyFlushGuard> = Vec::new();
        let mut dps_usr_fs: Option<Rc<CowFs<H, P>>> = None;
        if !plan.mount_ddi_usr
            && let Some(ref usr_vol) = dps.usr
        {
            let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                .with_arena(ArenaConfig::fixed_32mib());
            let fs = Rc::new(
                CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    VolumeId(usr_vol.clone()),
                    cowfs::CowFsOpenMode::ReadOnly,
                    cfg,
                )
                .await?,
            );
            dps_cowfs.push(Rc::clone(&fs));
            dps_usr_fs = Some(fs);
        }

        // Mount `/sysroot/var`, `/sysroot/home`, `/sysroot/root`:
        // - Under `systemd.volatile=yes`: ephemeral `tmpfs` (`nosuid,nodev`) — zero persistent writes!
        // - Otherwise: explicit `/etc/fstab` wins -> DPS role volume RW (`nosuid,nodev`) ->
        //   `@var`/`@home`/`@root` subvol RW (`nosuid,nodev`)!
        let mut home_cowfs: Option<Rc<dyn Filesystem>> = None;
        let mut var_cowfs: Option<Rc<dyn Filesystem>> = None;
        let mut root_home_cowfs: Option<Rc<dyn Filesystem>> = None;

        if volatile_mode {
            if !overridden_roles.contains("var")
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/sysroot/var", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                self.mount_ephemeral_tmpfs_at("volatile-var", "/sysroot/var", 0o755, true)
                    .await?;
            }
            if !overridden_roles.contains("home")
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/sysroot/home", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                self.mount_ephemeral_tmpfs_at("volatile-home", "/sysroot/home", 0o755, false)
                    .await?;
            }
            if self
                .vfs
                .statat(1, StartAnchor::Root, "/sysroot/root", false)
                .await
                .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                self.mount_ephemeral_tmpfs_at("volatile-root", "/sysroot/root", 0o700, false)
                    .await?;
            }
        } else {
            // `/sysroot/var`
            if !overridden_roles.contains("var")
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/sysroot/var", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                if let Some(ref var_vol) = dps.var {
                    let (cfg, binder) = bind_dirty_flush_timer::<H, P>(
                        CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                            .with_arena(ArenaConfig::fixed_32mib()),
                    );
                    let fs = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(var_vol.clone()),
                            cowfs::CowFsOpenMode::ReadWrite(writer_mode.to_cowtree_mode()),
                            cfg,
                        )
                        .await?,
                    );
                    dps_dirty_guards.push(binder.attach(&fs));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(
                                Rc::clone(&fs),
                            ))),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("cowfs:{var_vol}"),
                            "/sysroot/var",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    var_cowfs = Some(Rc::clone(&fs) as Rc<dyn Filesystem>);
                    dps_cowfs.push(fs);
                } else if opened.fs.has_subvol("@var") {
                    let view = opened.fs.open_subvol_view("@var")?;
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&view), FsType::Cowfs).with_volume_device(
                            Rc::new(cowfs_volume_device_for_subvol(
                                Rc::clone(&opened.fs),
                                "@var",
                            )),
                        ),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("cowfs:{}:@var", info.volume_uuid),
                            "/sysroot/var",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    var_cowfs = Some(view);
                }
            }
            // `/sysroot/home`
            if !overridden_roles.contains("home")
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/sysroot/home", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                if let Some(ref home_vol) = dps.home {
                    let (cfg, binder) = bind_dirty_flush_timer::<H, P>(
                        CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                            .with_arena(ArenaConfig::fixed_32mib()),
                    );
                    let fs = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(home_vol.clone()),
                            cowfs::CowFsOpenMode::ReadWrite(writer_mode.to_cowtree_mode()),
                            cfg,
                        )
                        .await?,
                    );
                    dps_dirty_guards.push(binder.attach(&fs));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(
                                Rc::clone(&fs),
                            ))),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("cowfs:{home_vol}"),
                            "/sysroot/home",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    home_cowfs = Some(Rc::clone(&fs) as Rc<dyn Filesystem>);
                    dps_cowfs.push(fs);
                } else if opened.fs.has_subvol("@home") {
                    let view = opened.fs.open_subvol_view("@home")?;
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&view), FsType::Cowfs).with_volume_device(
                            Rc::new(cowfs_volume_device_for_subvol(
                                Rc::clone(&opened.fs),
                                "@home",
                            )),
                        ),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("cowfs:{}:@home", info.volume_uuid),
                            "/sysroot/home",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    home_cowfs = Some(view);
                }
            }
            // `/sysroot/root`
            if opened.fs.has_subvol("@root")
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/sysroot/root", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            {
                let view = opened.fs.open_subvol_view("@root")?;
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(&view), FsType::Cowfs).with_volume_device(
                        Rc::new(cowfs_volume_device_for_subvol(
                            Rc::clone(&opened.fs),
                            "@root",
                        )),
                    ),
                );
                self.vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("cowfs:{}:@root", info.volume_uuid),
                        "/sysroot/root",
                        MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await?;
                root_home_cowfs = Some(view);
            }
        }

        // R2-H12 (#134): Check `/sysroot<init_path>` BEFORE overlaying `/usr` so packaged
        // `os.usr` never masks an imported native ELF (`\x7fELF`) or non-Wasm init (`ENOEXEC`).
        if let Err(init_err) =
            crate::cloud_session::validate_stage2_init_in_sysroot_detailed(&self.vfs, &plan.init_path)
                .await
            && init_err.errno == Errno::ENOEXEC
        {
            self.teardown_sysroot_mounts().await;
            drop(dps_dirty_guards);
            for f in dps_cowfs {
                let _ = f.close_clean().await;
            }
            drop(dirty_guard);
            let _ = opened.fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            return Ok(self
                .enter_recovery(
                    RecoveryReason::IoError {
                        errno: "ENOEXEC".into(),
                        detail: format!(
                            "errno=ENOEXEC, init={}, reason={}",
                            plan.init_path, init_err.message
                        ),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Root filesystem is not bootable (ENOEXEC): {}.", init_err.message),
                )
                .await);
        }
        self.mount_stage2_usr_and_tmp(
            now,
            false,
            plan.mount_ddi_usr,
            dps_usr_fs,
            volatile_mode,
        )
        .await?;

        // Fail closed BEFORE pivoting if `/sysroot/etc/passwd` is missing/corrupt or the
        // configured `default_user` cannot be resolved (Codex Finding #24).
        if let Err(detail) = resolve_default_account_at_prefix(
            &self.vfs,
            "/sysroot",
            &self.boot_profile.default_user,
        )
        .await
        {
            self.teardown_sysroot_mounts().await;
            drop(dps_dirty_guards);
            for f in dps_cowfs {
                let _ = f.close_clean().await;
            }
            drop(dirty_guard);
            let _ = opened.fs.close_clean().await;
            drop(plan.esp_dirty_guard);
            let _ = plan.esp.fs.close_clean().await;
            let default_user = self.boot_profile.default_user.clone();
            return Ok(self
                .enter_recovery(
                    RecoveryReason::AccountResolutionFailed {
                        default_user: default_user.clone(),
                        detail: detail.clone(),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Refusing to auto-login synthetic user for {default_user:?}: {detail}"),
                )
                .await);
        }

        self.cowfs = Some(opened.fs);
        self.dirty_flush_guard = dirty_guard;
        self.esp_cowfs = Some(plan.esp.fs);
        self.esp_dirty_guard = plan.esp_dirty_guard;
        self.active_boot_entry = Some(active_boot_entry);
        self.selected_init_path = plan.init_path;
        self.home_cowfs = home_cowfs;
        self.var_cowfs = var_cowfs;
        self.root_home_cowfs = root_home_cowfs;
        self.dps_cowfs = dps_cowfs;
        self.dps_dirty_guards = dps_dirty_guards;
        self.mounted_root = Some(info);
        self.recovery = None;
        self.stage = BootStage::Stage1;
        Ok(BootStage::Stage1)
    }

    /// Execute `switch_root` implementing `docs/architecture/contract.md` §5 steps 1–10 verbatim.
    pub async fn switch_root(
        &mut self,
        caller_pid: u32,
        newroot: &str,
        init_path: &str,
        init_args: &[String],
    ) -> vfs::Result<()> {
        // Step 1: PID 1 only.
        if caller_pid != 1 {
            return Err(Errno::EPERM);
        }
        // Step 2: Current `/` MUST be `tmpfs` (`TMPFS_MAGIC`).
        let root_fs = self.vfs.statfs(1, StartAnchor::Root, "/").await?;
        if root_fs.f_type != fs_magic::TMPFS_MAGIC {
            return Err(Errno::EINVAL);
        }
        // Validate `newroot` and `init_path` arguments.
        let clean_newroot = newroot.trim_end_matches('/');
        if clean_newroot.is_empty() || !clean_newroot.starts_with('/') {
            return Err(Errno::EINVAL);
        }
        if init_path.is_empty() || !init_path.starts_with('/') || init_path.contains('\0') {
            return Err(Errno::EINVAL);
        }

        // Step 3 (pre-flight BEFORE moving any mounts!):
        // (a) `newroot` must be a mounted directory on a different `st_dev` than `/`.
        let oldroot_st = self.vfs.statat(1, StartAnchor::Root, "/", false).await?;
        let newroot_st = self
            .vfs
            .statat(1, StartAnchor::Root, clean_newroot, false)
            .await?;
        if newroot_st.kind() != S_IFDIR || newroot_st.dev == oldroot_st.dev {
            return Err(Errno::EINVAL);
        }

        // (b) Move targets (`<newroot>/proc`, `<newroot>/dev`, `<newroot>/run`, and `<newroot>/sys`
        //     when present) must be real directories (not symlinks).
        let mut submounts: Vec<&str> = vec!["/proc", "/dev", "/run"];
        for &sub in &submounts {
            let dst = format!("{clean_newroot}{sub}");
            let dst_st = self.vfs.statat(1, StartAnchor::Root, &dst, false).await?;
            if dst_st.kind() != S_IFDIR {
                return Err(Errno::ENOTDIR);
            }
        }
        if let Ok(sys_src) = self.vfs.statat(1, StartAnchor::Root, "/sys", false).await
            && sys_src.kind() == S_IFDIR
            && sys_src.dev != oldroot_st.dev
        {
            let sys_dst = format!("{clean_newroot}/sys");
            match self.vfs.statat(1, StartAnchor::Root, &sys_dst, false).await {
                Ok(st) if st.kind() == S_IFDIR => submounts.push("/sys"),
                Ok(_) => return Err(Errno::ENOTDIR),
                Err(Errno::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }

        // (c) `<newroot><init>` must exist as a valid executable regular file (Wasm or `#!` with
        //     resolvable executable interpreter inside `<newroot>`) BEFORE any mounts move!
        validate_init_executable_in_root(&self.vfs, clean_newroot, init_path).await?;

        let expected_newroot_id = original_mount_attachment(&self.vfs, clean_newroot)
            .await?
            .map(|(id, _)| id);
        let mut moves = Vec::new();
        for sub in submounts {
            let (id, att) = original_mount_attachment(&self.vfs, sub)
                .await?
                .ok_or(Errno::EINVAL)?;
            moves.push((sub, id, att));
        }

        // Step 5: Retain a directory descriptor on the old Stage 1 `tmpfs` `/` and record `st_dev`.
        let oldroot_fd = self
            .vfs
            .openat(
                1,
                StartAnchor::Root,
                "/",
                abi::O_RDONLY | abi::O_DIRECTORY,
                0,
            )
            .await?;
        let oldroot_dev = match self.vfs.fstat(1, oldroot_fd).await {
            Ok(st) => st.dev,
            Err(e) => {
                let _ = self.vfs.close(1, oldroot_fd).await;
                return Err(e);
            }
        };

        let now_sec = (self.clock_fn)().sec;
        let locked_policy = self.boot_policy.get().cloned();
        let active_crypt_set: std::collections::BTreeSet<String> = self
            .dm_reg
            .list_devices()
            .into_iter()
            .map(|d| d.name)
            .collect();
        let allow_mkdir = self
            .mounted_root
            .as_ref()
            .is_some_and(|info| !info.ephemeral_if_unmodified)
            && !matches!(self.boot_profile.root, RootSpec::Snapshot { .. });
        let tracked_mounts = RefCell::new(TrackedBootMounts::default());
        let mut ext_tx = crate::ext_bridge::Stage2AutoMergeTx::begin(&self.ext_state);
        let pre_banners = RefCell::new(Vec::new());
        let trust_opt = self
            .release
            .trust
            .clone()
            .or_else(crate::current_boot_trust);

        // `R4-H1` + `R5-H6`: Mount policy-validated `/etc/fstab` entries (without swallowing
        // mandatory fstab errors!) AND auto-merge mandatory Stage 2 extensions transactionally
        // strictly INSIDE `before_promotion`, deferring Stage 1 layer-pin closure until commit so
        // any failure (including `Sysext` failing after `Confext` merged) aborts BEFORE `/` pivots,
        // re-mounts Stage 1 `pre_overlay_backings` on `/sysroot/etc`, and restores `active_confext`
        // + completion flags cleanly!
        let pivot_res = pivot_stage1_mounts(
            &self.vfs,
            clean_newroot,
            expected_newroot_id,
            moves,
            Some(&tracked_mounts),
            async {
                let fstab_warnings =
                    crate::linux_boot::mount_local_fstab_entries_with_policy_tracked(
                        &self.vfs,
                        allow_mkdir,
                        locked_policy.as_ref(),
                        &active_crypt_set,
                        Some(&tracked_mounts),
                    )
                    .await?;
                pre_banners.borrow_mut().extend(fstab_warnings);
                let ext_res = Box::pin(ext_tx.run_auto_merge(
                    &self.vfs,
                    &self.ext_state,
                    &|| Vec::new(),
                    trust_opt,
                    now_sec,
                ))
                .await;
                {
                    let st = self.ext_state.borrow();
                    let mut tm = tracked_mounts.borrow_mut();
                    for (hier, &id) in &st.overlay_mount_ids {
                        if ext_tx.pre_overlay_mount_ids.get(hier) != Some(&id) {
                            tm.record(hier.clone(), vec![id]);
                        }
                    }
                }
                let ext_warnings = ext_res?;
                pre_banners.borrow_mut().extend(ext_warnings);
                Ok(())
            },
        )
        .await;
        if let Err(e) = pivot_res {
            if let Err(rb_err) = ext_tx
                .rollback_after_pivot_failure(
                    &self.vfs,
                    &self.ext_state,
                    clean_newroot,
                    expected_newroot_id,
                )
                .await
            {
                self.banners.push(format!(
                    "switch_root Stage 2 extension rollback error: {rb_err}"
                ));
            }
            let _ = self.vfs.close(1, oldroot_fd).await;
            return Err(e.errno);
        }
        ext_tx.commit().await;
        self.banners.extend(pre_banners.into_inner());

        // Step 9: Recursively unlink every entry in Stage 1 `tmpfs` strictly bounded by `oldroot_dev`,
        // then close `oldroot_fd` so the Stage 1 `tmpfs` is freed completely.
        let mut reclaimed = 0usize;
        let _ = unlink_oldroot_recursive(&self.vfs, oldroot_fd, oldroot_dev, &mut reclaimed).await;
        let _ = self.vfs.close(1, oldroot_fd).await;
        self.stage1_reclaimed_entries = reclaimed;

        // Step 10: `execve` Stage 2 init, preserving PID 1, `started`, and `started_ticks` verbatim!
        self.vfs.exec_preserve(1).await?;
        let argv = if init_args.is_empty() {
            vec![init_path.to_string()]
        } else {
            init_args.to_vec()
        };
        self.proc_table
            .borrow_mut()
            .reexec(
                HOST_LABEL,
                1,
                ReexecSpec {
                    path: init_path.to_string(),
                    argv,
                    env: vec![
                        "PATH=/usr/bin:/bin:/sbin".to_string(),
                        "OS_BOOT_STAGE=2".to_string(),
                        format!("OS_DEFAULT_USER={}", self.boot_profile.default_user),
                    ],
                    cwd: Some("/".to_string()),
                    runtime: None,
                    cloud_access: false,
                    new_remote: None,
                },
                now_sec,
            )
            .map_err(|e| e.errno)?;

        // Spawn a separate non-PID-1 Stage 2 console login process on a local PTY (`/dev/pts/0`)
        // with the resolved `default_user` identity (Codex Findings #2 & #24).
        let acct =
            resolve_default_account_at_prefix(&self.vfs, "", &self.boot_profile.default_user)
                .await
                .map_err(|_| Errno::ENOENT)?;
        self._dev_pts.register_pty(0, acct.uid, acct.gid, 0o620);
        let identity = Identity {
            id: acct.uid,
            group: acct.gid,
            groups: acct.groups.clone(),
        };
        let mut spec = SpawnSpec::new(
            acct.shell.clone(),
            LocalCred {
                identity: identity.clone(),
                umask: 0o022,
                cloud_access: false,
                allowed_remote_scope: None,
                remote: None,
            },
            HOST_LABEL,
        );
        spec.argv = vec![acct.shell.clone()];
        spec.cwd = acct.home.clone();
        spec.ppid = Some(1);
        spec.initial_state = ProcState::Running;
        spec.env = vec![
            format!("USER={}", acct.user),
            format!("HOME={}", acct.home),
            format!("SHELL={}", acct.shell),
            "PATH=/usr/bin:/bin".to_string(),
            "TERM=xterm-256color".to_string(),
        ];
        let login_pid = {
            let mut tbl = self.proc_table.borrow_mut();
            let pid = tbl.spawn(spec, now_sec).map_err(|e| e.errno)?.pid;
            let _ = tbl.set_tty(HOST_LABEL, pid, 1, vec![0, 1, 2]);
            pid
        };
        let login_cred = Cred {
            identity,
            umask: 0o022,
            token: None,
        };
        self.vfs
            .spawn_process(login_pid, 1, login_cred, None, None, None)?;
        if self.vfs.chdir(login_pid, &acct.home).await.is_err() {
            let _ = self.vfs.chdir(login_pid, "/").await;
        }
        self.console_pid = login_pid;
        self.console_pty = Some(0);
        self.console_user = Some(acct.user);
        self.console_home = Some(acct.home);
        self.console_shell = Some(acct.shell);
        self.stage = BootStage::Stage2;
        Ok(())
    }

    /// Stage 1 recovery action: roll back a corrupt volume by forking a clean new volume from
    /// `snapshot_name`, verifying it via `cowfsck`, mounting it, and pivoting to Stage 2.
    /// The original corrupt volume is left untouched (never silently wiped).
    pub async fn rollback_to_snapshot(
        &mut self,
        snapshot_name: &str,
        new_volume_uuid: impl FnOnce() -> String,
    ) -> vfs::Result<BootStage> {
        if self.stage != BootStage::Stage1Recovery {
            return Err(Errno::EINVAL);
        }
        let source_uuid = self
            .recovery
            .as_ref()
            .and_then(|r| r.volume_uuid.clone())
            .or_else(|| match &self.boot_profile.root {
                RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
            })
            .ok_or(Errno::ENOENT)?;

        let rolled_uuid = new_volume_uuid();
        let now = (self.clock_fn)();
        let source_vol = VolumeId(source_uuid);
        let snap = self
            .head_store
            .get_snapshot(&source_vol, snapshot_name)
            .await?;
        self.head_store
            .fork_volume(&ForkRequest {
                source_volume: source_vol,
                source_snapshot: Some(snapshot_name.to_string()),
                source_root: snap.root,
                new_volume: VolumeId(rolled_uuid.clone()),
                ephemeral_if_unmodified: false,
                created_at: now,
            })
            .await?;

        self.boot_profile.recovery = false;
        self.boot_profile.root = RootSpec::CowFs {
            volume_uuid: Some(rolled_uuid.clone()),
            writer_mode: BootWriterMode::ForkOnBusy,
        };
        let profile_bytes =
            serde_json::to_vec_pretty(&self.boot_profile).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&self.vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await?;

        // Update the default ESP BLS entry if writable so rolling back from a corrupt volume
        // also points `os-local.conf` to the rolled-back volume UUID.
        let version = abi::boot::boot_version_for_generation(self.boot_profile.generation.as_deref())
            .map_err(|_| Errno::EINVAL)?;
        if let Ok(esp) = crate::linux_boot::open_or_create_esp_with_seed(
            Rc::clone(&self.head_store),
            Rc::clone(&self.pack_store),
            Some(rolled_uuid.as_str()),
            &version,
            CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                .with_arena(ArenaConfig::fixed_32mib()),
            self.release.esp_seed_artifacts(),
        )
        .await
        {
            if !esp.read_only {
                let entry = abi::boot::default_local_bls_entry(Some(rolled_uuid.as_str()), &version);
                let _ = crate::linux_boot::save_esp_entry(&esp.fs, &entry, true).await;
            }
            let _ = esp.fs.close_clean().await;
        }

        let uuid = make_uuid()?;
        let stage = self.prepare_cowfs_root(|| uuid).await?;
        if stage == BootStage::Stage1 {
            let init_path = self.selected_init_path.clone();
            let args = vec![init_path.clone()];
            self.switch_root(1, "/sysroot", &init_path, &args).await?;
            return Ok(BootStage::Stage2);
        }
        Ok(stage)
    }

    /// Stage 1 recovery action (for `Exclusive` `EBUSY`): switch writer mode to `ForkOnBusy`,
    /// open an O(1) persistent fork, and complete `switch_root` into Stage 2.
    pub async fn fork_from_recovery(&mut self) -> vfs::Result<BootStage> {
        if self.stage != BootStage::Stage1Recovery {
            return Err(Errno::EINVAL);
        }
        self.boot_profile.recovery = false;
        if let RootSpec::CowFs {
            ref mut writer_mode,
            ..
        } = self.boot_profile.root
        {
            *writer_mode = BootWriterMode::ForkOnBusy;
        }
        let profile_bytes =
            serde_json::to_vec_pretty(&self.boot_profile).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&self.vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await?;

        let uuid = make_uuid()?;
        let stage = self.prepare_cowfs_root(|| uuid).await?;
        if stage == BootStage::Stage1 {
            let init_path = self.selected_init_path.clone();
            let args = vec![init_path.clone()];
            self.switch_root(1, "/sysroot", &init_path, &args).await?;
            return Ok(BootStage::Stage2);
        }
        Ok(stage)
    }

    /// Clean shutdown: flushes dirty transactions if modified and runs `close_clean_with_prune_fs`,
    /// automatically pruning an unmodified `ForkOnBusy` fork while retaining any modified fork.
    ///
    /// Codex Finding #15: retains the `CowFs` handle in a retryable state until durable close
    /// actually succeeds so a transient `ENOSPC`/`EIO` leaves dirty data retryable rather than
    /// marking `closed = true` prematurely.
    /// Greenfield Stage 1 recovery action (`amutable_legacy_etc_reset_required`, `B9` + `H9`):
    /// strictly requires `stage == Stage1Recovery`, `AmutableLegacyEtcResetRequired`, valid non-ESP
    /// ID, and exact `volume_uuid == recovery.volume_uuid`. Deletes the unmounted legacy root,
    /// resets ESP default `os-local.conf` to `UUID=auto` if pointing to it, clears `boot_profile`
    /// (`volume_uuid: None`, `default_user: "root"`), and leaves Stage 1 recovery cleanly.
    pub async fn recovery_reset_legacy_root(&mut self, volume_uuid: &str) -> vfs::Result<()> {
        if self.stage != BootStage::Stage1Recovery {
            return Err(Errno::EPERM);
        }
        let Some(rec) = self.recovery.as_ref() else {
            return Err(Errno::EPERM);
        };
        if !matches!(
            rec.reason,
            RecoveryReason::AmutableLegacyEtcResetRequired { .. }
        ) {
            return Err(Errno::EPERM);
        }
        if !abi::auth_v2::valid_id(volume_uuid) || volume_uuid == abi::boot::ESP_VOLUME_ID {
            return Err(Errno::EINVAL);
        }
        if rec.volume_uuid.as_deref() != Some(volume_uuid) {
            return Err(Errno::EPERM);
        }
        // R2-M12: Repair the ESP BLS default entry BEFORE deleting the legacy root volume,
        // propagating ESP repair errors cleanly and matching exact `root=` option tokens so
        // unrelated boot options are preserved verbatim.
        let esp_exists = match self
            .head_store
            .read_head(&VolumeId(abi::boot::ESP_VOLUME_ID.to_string()))
            .await
        {
            Ok(_) => true,
            Err(Errno::ENOENT) => false,
            Err(e) => return Err(e),
        };
        if esp_exists {
            let version =
                abi::boot::boot_version_for_generation(self.boot_profile.generation.as_deref())
                    .map_err(|_| Errno::EINVAL)?;
            let esp = crate::linux_boot::open_or_create_esp_with_seed(
                Rc::clone(&self.head_store),
                Rc::clone(&self.pack_store),
                None,
                &version,
                CowFsConfig::local_browser(Rc::clone(&self.clock_fn))
                    .with_arena(ArenaConfig::fixed_32mib()),
                self.release.esp_seed_artifacts(),
            )
            .await?;
            let repair_res: vfs::Result<()> = async {
                let esp_state = crate::linux_boot::read_esp_boot_state(&esp.fs, None, false)
                    .await
                    .map_err(|e| e.errno)?;
                if let Some(def) = esp_state
                    .entries
                    .iter()
                    .find(|e| e.id == abi::boot::BOOT_DEFAULT_ENTRY_ID)
                    && let Some(repaired_options) =
                        crate::cowfs_bridge::rewrite_bls_root_options_for_deleted_uuid(
                            &def.options,
                            volume_uuid,
                        )
                {
                    if esp.read_only {
                        return Err(Errno::EROFS);
                    }
                    let mut repaired = def.clone();
                    repaired.options = repaired_options;
                    crate::linux_boot::save_esp_entry(&esp.fs, &repaired, true).await?;
                }
                // Reset any exhausted boot tries on the local default entry after explicit
                // legacy-root recovery reset (preserving `next_attempt_id` and `security_state`!).
                let def_qid = format!("local:{}", abi::boot::BOOT_DEFAULT_ENTRY_ID);
                if self.boot_ctl.boot_state.entries.contains_key(&def_qid) {
                    let _ = self.boot_ctl.boot_state.register_tries(
                        &def_qid,
                        abi::boot_ctl::DEFAULT_BOOT_TRIES,
                        None,
                        (self.clock_fn)().sec,
                    );
                    crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
                        &esp.fs,
                        esp.read_only,
                        &self.boot_ctl.boot_state,
                    )
                    .await;
                }
                Ok(())
            }
            .await;
            let close_res = esp.fs.close_clean().await;
            repair_res?;
            close_res?;
        }
        match self
            .head_store
            .delete_volume(&VolumeId(volume_uuid.to_string()))
            .await
        {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => return Err(e),
        }
        let writer_mode = match self.boot_profile.root {
            RootSpec::CowFs { writer_mode, .. } => writer_mode,
            _ => BootWriterMode::ForkOnBusy,
        };
        self.boot_profile.root = RootSpec::CowFs {
            volume_uuid: None,
            writer_mode,
        };
        self.boot_profile.default_user = "root".to_string();
        self.boot_profile.pending_provision = false;
        self.boot_profile.recovery = false;
        let profile_bytes =
            serde_json::to_vec_pretty(&self.boot_profile).map_err(|_| Errno::EIO)?;
        write_file_on_vfs(&self.vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await?;
        self.recovery = None;
        self.stage = BootStage::Stage1;
        Ok(())
    }

    /// Disable or enable headless clean-Stage-2 auto-blessing on `close_clean_with_prune`
    /// (set `false` to simulate unblessed boots/crashes in `TwoStageBoot` tests).
    pub fn set_auto_bless_on_clean_stage2_close(&mut self, enable: bool) {
        self.auto_bless_on_clean_stage2_close = enable;
    }

    pub fn boot_ctl(&self) -> &crate::boot_ctl::BootCtlState {
        &self.boot_ctl
    }

    pub fn boot_ctl_mut(&mut self) -> &mut crate::boot_ctl::BootCtlState {
        &mut self.boot_ctl
    }

    /// Explicitly bless the active boot attempt on `TwoStageBoot` (mirrors `BOOT_IOC_BLESS`).
    pub async fn bless_boot_attempt(
        &mut self,
        action: abi::boot_ctl::BootBlessAction,
        expected_attempt_id: Option<u64>,
    ) -> Result<abi::boot_ctl::BootBlessResp, abi::Error> {
        let policy_id = self.boot_policy.get().and_then(|p| p.attempt_id());
        let expected_id = match (expected_attempt_id, policy_id) {
            (Some(exp), Some(live)) if exp != live => {
                return Err(abi::Error::because(
                    Errno::ESTALE,
                    format!("attempt_id mismatch: expected {exp}, active {live}"),
                ));
            }
            (Some(exp), _) => exp,
            (None, Some(live)) => live,
            (None, None) => self
                .boot_ctl
                .boot_state
                .active_attempt
                .as_ref()
                .map(|a| a.attempt_id)
                .ok_or_else(|| abi::Error::from(Errno::ENOENT))?,
        };
        let (attempt, entry) = self
            .boot_ctl
            .boot_state
            .bless_attempt(action, expected_id, (self.clock_fn)().sec)
            .map_err(|e| abi::Error::because(e.to_errno(), e.to_string()))?;
        self.boot_ctl.mark_boot_state_dirty();
        let _ = crate::boot_ctl::publish_boot_ctl_runtime_files(&self.vfs, &self.boot_ctl).await;
        if let Some(ref esp) = self.esp_cowfs {
            crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
                esp,
                esp.is_read_only(),
                &self.boot_ctl.boot_state,
            )
            .await;
        }
        Ok(abi::boot_ctl::BootBlessResp { attempt, entry })
    }

    pub async fn close_clean_with_prune(&mut self) -> vfs::Result<Option<CloseCleanPruneOutcome>> {
        if self.closed {
            return Ok(None);
        }
        if self.stage == BootStage::Stage2
            && self.auto_bless_on_clean_stage2_close
            && let Some(active) = self.boot_ctl.boot_state.active_attempt.as_ref()
            && active.status == abi::boot_ctl::BootAttemptStatus::Unblessed
        {
            let active_id = active.attempt_id;
            let _ = self
                .bless_boot_attempt(abi::boot_ctl::BootBlessAction::Good, Some(active_id))
                .await;
        }
        self.dps_dirty_guards.clear();
        for dps_fs in self.dps_cowfs.drain(..) {
            let _ = dps_fs.close_clean().await;
        }
        if let Some(esp) = self.esp_cowfs.clone() {
            esp.close_clean().await?;
            self.esp_dirty_guard = None;
            self.esp_cowfs = None;
        }
        let Some(cowfs) = self.cowfs.clone() else {
            self.closed = true;
            return Ok(None);
        };
        let base_epoch = self.mounted_root.as_ref().map_or(0, |info| info.base_epoch);
        let outcome = close_clean_with_prune_fs(&cowfs, base_epoch).await?;
        self.dirty_flush_guard = None;
        self.closed = true;
        Ok(Some(outcome))
    }

    /// Flush dirty writes for bfcache suspension (`pagehide` with `event.persisted === true`,
    /// Codex Finding #16) WITHOUT closing `CowFs` or releasing its writer lock, and WITHOUT
    /// forcing an unmodified ephemeral fork to become modified.
    pub async fn flush_for_suspend(&self) -> vfs::Result<Option<cowtree::VolumeHead>> {
        if self.closed {
            return Ok(None);
        }
        let Some(cowfs) = self.cowfs.as_ref() else {
            return Ok(None);
        };
        let head = cowfs.flush_for_suspend().await?;
        Ok(Some(head))
    }

    // -------------------------------------------------------------------------
    // Observability & VFS operations
    // -------------------------------------------------------------------------

    pub fn active_console_pid(&self) -> u32 {
        if self.stage == BootStage::Stage2 {
            self.console_pid
        } else {
            1
        }
    }

    pub fn console_proc_snapshot(&self) -> Option<ConsoleProcSnapshot> {
        if self.stage != BootStage::Stage2 || self.console_pid == 1 {
            return None;
        }
        let tbl = self.proc_table.borrow();
        let p = tbl.proc(self.console_pid)?;
        let mut groups: Vec<u32> = p.cred.identity.groups.iter().copied().collect();
        groups.sort_unstable();
        Some(ConsoleProcSnapshot {
            pid: p.pid,
            ppid: p.ppid,
            uid: p.cred.identity.id,
            gid: p.cred.identity.group,
            groups,
            user: self
                .console_user
                .clone()
                .unwrap_or_else(|| self.boot_profile.default_user.clone()),
            home: self.console_home.clone().unwrap_or_else(|| "/".to_string()),
            shell: self
                .console_shell
                .clone()
                .unwrap_or_else(|| "/bin/sh".to_string()),
            cwd: p.cwd.clone(),
            tty: self.console_pty.map(|n| format!("/dev/pts/{n}")),
        })
    }

    async fn check_console_sudo_nopasswd(&self) -> vfs::Result<()> {
        let pid = self.active_console_pid();
        let identity = {
            let tbl = self.proc_table.borrow();
            tbl.proc(pid).ok_or(Errno::ESRCH)?.cred.identity.clone()
        };
        if identity.id == 0 {
            return Ok(());
        }
        let mut mem = MemoryAccountFs::default();
        for (path, mode) in [
            ("/etc/passwd", 0o644u16),
            ("/etc/group", 0o644u16),
            ("/etc/shadow", 0o600u16),
            ("/etc/sudoers", 0o440u16),
        ] {
            if let Ok(bytes) = read_file_as_pid(&self.vfs, 1, path).await {
                let _ = mem.write_file(path, &bytes, mode, 0, 0);
            }
        }
        let mut store = LocalAccountStore::new();
        let now = (self.clock_fn)().sec;
        store
            .sudo_authenticate(&mem, &identity, pid, None, now)
            .map_err(|e| e.errno)?;
        Ok(())
    }

    pub fn stage(&self) -> BootStage {
        self.stage
    }

    pub fn vfs(&self) -> &Vfs {
        &self.vfs
    }

    pub fn cowfs(&self) -> Option<&Rc<CowFs<H, P>>> {
        self.cowfs.as_ref()
    }

    pub fn esp_cowfs(&self) -> Option<&Rc<CowFs<H, P>>> {
        self.esp_cowfs.as_ref()
    }

    pub fn active_boot_entry(&self) -> Option<&abi::boot::ActiveBootEntry> {
        self.active_boot_entry.as_ref()
    }

    pub fn locked_boot_policy(&self) -> Option<&abi::boot::LockedBootPolicy> {
        self.boot_policy.get()
    }

    /// Attempt to lock or replace the Stage 1 boot policy; fails closed with `Errno::EPERM` once locked.
    pub fn try_lock_boot_policy(
        &mut self,
        policy: abi::boot::LockedBootPolicy,
    ) -> Result<&abi::boot::LockedBootPolicy, abi::Error> {
        self.boot_policy.lock(policy)
    }

    /// Guard `/proc/cmdline` updates against mutation after Stage 1 boot policy lock (`Errno::EPERM`).
    pub fn try_set_cmdline(&self, cmdline: impl Into<String>) -> Result<(), abi::Error> {
        self.boot_policy.try_set_cmdline(&self.vfs, cmdline)
    }

    /// Guard active boot entry mutation after Stage 1 boot policy lock (`Errno::EPERM`).
    pub fn try_set_active_boot_entry(
        &mut self,
        entry: abi::boot::ActiveBootEntry,
    ) -> Result<(), abi::Error> {
        if self.boot_policy.is_locked() && self.active_boot_entry.is_some() {
            return Err(abi::Error::because(
                Errno::EPERM,
                "active boot entry is immutable after boot policy lock",
            ));
        }
        self.boot_policy.verify_active_entry_matches(&entry)?;
        self.active_boot_entry = Some(entry);
        Ok(())
    }

    pub fn selected_init_path(&self) -> &str {
        &self.selected_init_path
    }

    pub fn boot_profile(&self) -> &BootProfile {
        &self.boot_profile
    }

    pub fn mounted_root(&self) -> Option<&MountedRootInfo> {
        self.mounted_root.as_ref()
    }

    pub fn recovery(&self) -> Option<&RecoveryState> {
        self.recovery.as_ref()
    }

    pub fn banners(&self) -> &[String] {
        &self.banners
    }

    pub fn stage1_reclaimed_entries(&self) -> usize {
        self.stage1_reclaimed_entries
    }

    pub fn stage1_tmpfs_dropped(&self) -> bool {
        self.stage1_fs_weak.strong_count() == 0
    }

    pub fn pid1_snapshot(&self) -> Pid1Snapshot {
        let tbl = self.proc_table.borrow();
        let p = tbl.proc(1).expect("PID 1 must exist");
        Pid1Snapshot {
            pid: p.pid,
            ppid: p.ppid,
            uid: p.cred.identity.id,
            gid: p.cred.identity.group,
            path: p.path.clone(),
            argv: p.argv.clone(),
            started: p.started,
            started_ticks: p.started_ticks,
            cwd: p.cwd.clone(),
        }
    }

    pub fn status(&self) -> BootStatusSnapshot {
        BootStatusSnapshot {
            stage: self.stage,
            instance_id: self.instance_id.clone(),
            pid1: self.pid1_snapshot(),
            console_proc: self.console_proc_snapshot(),
            boot_profile: self.boot_profile.clone(),
            mounted_root: self.mounted_root.clone(),
            recovery: self.recovery.clone(),
            banners: self.banners.clone(),
            fsck_report: self.fsck_report.clone(),
            stage1_reclaimed_entries: self.stage1_reclaimed_entries,
            stage1_tmpfs_dropped: self.stage1_tmpfs_dropped(),
        }
    }

    pub async fn read_file(&self, path: &str) -> vfs::Result<Vec<u8>> {
        read_file_as_pid(&self.vfs, self.active_console_pid(), path).await
    }

    pub async fn read_file_sudo(&self, path: &str) -> vfs::Result<Vec<u8>> {
        self.check_console_sudo_nopasswd().await?;
        read_file_as_pid(&self.vfs, 1, path).await
    }

    pub async fn write_file(&self, path: &str, bytes: &[u8], mode: u16) -> vfs::Result<usize> {
        write_file_as_pid(&self.vfs, self.active_console_pid(), path, bytes, mode).await
    }

    pub async fn write_file_sudo(&self, path: &str, bytes: &[u8], mode: u16) -> vfs::Result<usize> {
        self.check_console_sudo_nopasswd().await?;
        write_file_as_pid(&self.vfs, 1, path, bytes, mode).await
    }

    pub async fn mkdir(&self, path: &str, mode: u16) -> vfs::Result<()> {
        self.vfs
            .mkdirat(self.active_console_pid(), StartAnchor::Root, path, mode)
            .await
            .map(|_| ())
    }

    pub async fn mkdir_sudo(&self, path: &str, mode: u16) -> vfs::Result<()> {
        self.check_console_sudo_nopasswd().await?;
        self.vfs
            .mkdirat(1, StartAnchor::Root, path, mode)
            .await
            .map(|_| ())
    }

    pub async fn unlink(&self, path: &str) -> vfs::Result<()> {
        self.vfs
            .unlinkat(self.active_console_pid(), StartAnchor::Root, path, false)
            .await
    }

    pub async fn unlink_sudo(&self, path: &str) -> vfs::Result<()> {
        self.check_console_sudo_nopasswd().await?;
        self.vfs.unlinkat(1, StartAnchor::Root, path, false).await
    }

    pub async fn stat(&self, path: &str, follow: bool) -> vfs::Result<Stat> {
        self.vfs
            .statat(self.active_console_pid(), StartAnchor::Root, path, follow)
            .await
    }

    pub async fn stat_sudo(&self, path: &str, follow: bool) -> vfs::Result<Stat> {
        self.check_console_sudo_nopasswd().await?;
        self.vfs.statat(1, StartAnchor::Root, path, follow).await
    }

    pub async fn statfs(&self, path: &str) -> vfs::Result<StatFs> {
        self.vfs
            .statfs(self.active_console_pid(), StartAnchor::Root, path)
            .await
    }

    pub async fn readdir(&self, path: &str) -> vfs::Result<Vec<String>> {
        self.readdir_as_pid(self.active_console_pid(), path).await
    }

    pub async fn readdir_sudo(&self, path: &str) -> vfs::Result<Vec<String>> {
        self.check_console_sudo_nopasswd().await?;
        self.readdir_as_pid(1, path).await
    }

    async fn readdir_as_pid(&self, pid: u32, path: &str) -> vfs::Result<Vec<String>> {
        let mut names = Vec::new();
        let mut cookie = 0u64;
        loop {
            let page = self
                .vfs
                .read_dir_page(pid, StartAnchor::Root, path, cookie, 256)
                .await?;
            for e in page.entries {
                names.push(e.name);
            }
            match page.next_cookie {
                Some(next) if next != cookie => cookie = next,
                _ => break,
            }
        }
        Ok(names)
    }

    pub async fn sync_fs(&self) -> vfs::Result<cowtree::VolumeHead> {
        for dps_fs in &self.dps_cowfs {
            let _ = dps_fs.commit_tx_group().await;
        }
        let cowfs = self.cowfs.as_ref().ok_or(Errno::ENODEV)?;
        cowfs.commit_tx_group().await
    }

    pub fn dm_reg(&self) -> &Arc<DmCryptRegistry> {
        &self.dm_reg
    }

    pub fn ext_state(&self) -> &Rc<RefCell<crate::ext_bridge::ExtManagerState>> {
        &self.ext_state
    }

    pub fn homed_state(&self) -> &Rc<RefCell<crate::homed_bridge::HomedManagerState>> {
        &self.homed_state
    }

    pub async fn create_snapshot(&self, name: &str) -> vfs::Result<cowtree::SnapshotRecord> {
        let cowfs = self.cowfs.as_ref().ok_or(Errno::ENODEV)?;
        cowfs.create_snapshot(name).await
    }

    pub async fn run_cowfsck(&self, volume_uuid: Option<&str>) -> vfs::Result<cowfs::FsckReport> {
        let uuid = volume_uuid
            .map(str::to_string)
            .or_else(|| self.mounted_root.as_ref().map(|r| r.volume_uuid.clone()))
            .ok_or(Errno::ENOENT)?;
        cowfsck_volume_stores(&*self.head_store, &*self.pack_store, &VolumeId(uuid)).await
    }

    /// Execute a minimal built-in interactive console command against the live VFS using the
    /// active non-PID-1 Stage 2 console login process (or PID 1 only in Stage 1 recovery).
    /// Supports `sudo <cmd...>` evaluated against real `/etc/sudoers`.
    pub async fn exec_console_command(&self, line: &str) -> (i32, String) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return (0, String::new());
        }
        let mut parts = trimmed.split_whitespace();
        let mut cmd = parts.next().unwrap_or("");
        let mut use_sudo = false;
        if cmd == "sudo" {
            if let Err(e) = self.check_console_sudo_nopasswd().await {
                return (1, format!("sudo: {}\n", e.text()));
            }
            use_sudo = true;
            cmd = parts.next().unwrap_or("");
            if cmd.is_empty() {
                return (2, "usage: sudo <command> [args...]\n".to_string());
            }
        }
        let args: Vec<&str> = parts.collect();
        let exec_pid = if use_sudo {
            1
        } else {
            self.active_console_pid()
        };
        match cmd {
            "help" => (
                0,
                "Built-in standalone console commands: uname, id, pwd, tty, ls [path], cat <path>, stat <path>, statfs [path], mount, ps, cowfsck, sync, mkdir <path>, rm <path>, write <path> <text>, sudo <cmd>\n"
                    .to_string(),
            ),
            "uname" => (0, "OS 2.0 standalone wasm32-browser os-cowfs\n".to_string()),
            "id" => {
                let (uid, gid, groups) = {
                    let tbl = self.proc_table.borrow();
                    if let Some(p) = tbl.proc(exec_pid) {
                        let mut gs: Vec<u32> = p.cred.identity.groups.iter().copied().collect();
                        gs.sort_unstable();
                        (p.cred.identity.id, p.cred.identity.group, gs)
                    } else {
                        return (1, "id: process not found\n".to_string());
                    }
                };
                let user_map: HashMap<u32, String> = read_file_as_pid(&self.vfs, 1, "/etc/passwd")
                    .await
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| parse_passwd(&t).ok())
                    .map(|es| es.into_iter().map(|e| (e.uid, e.name)).collect())
                    .unwrap_or_default();
                let group_map: HashMap<u32, String> = read_file_as_pid(&self.vfs, 1, "/etc/group")
                    .await
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|t| parse_group(&t).ok())
                    .map(|es| es.into_iter().map(|e| (e.gid, e.name)).collect())
                    .unwrap_or_default();
                let uname = user_map
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| uid.to_string());
                let gname = group_map
                    .get(&gid)
                    .cloned()
                    .unwrap_or_else(|| gid.to_string());
                let g_list: Vec<String> = groups
                    .iter()
                    .map(|g| match group_map.get(g) {
                        Some(n) => format!("{g}({n})"),
                        None => g.to_string(),
                    })
                    .collect();
                (
                    0,
                    format!("uid={uid}({uname}) gid={gid}({gname}) groups={}\n", g_list.join(",")),
                )
            }
            "pwd" => match self.vfs.getcwd(exec_pid).await {
                Ok(cwd) => (0, format!("{cwd}\n")),
                Err(e) => (1, format!("pwd: {}\n", e.text())),
            },
            "tty" => match self.console_pty {
                Some(n) if self.stage == BootStage::Stage2 => (0, format!("/dev/pts/{n}\n")),
                _ => (1, "not a tty\n".to_string()),
            },
            "ls" => {
                let target = args.first().copied().unwrap_or("/");
                match self.readdir_as_pid(exec_pid, target).await {
                    Ok(mut entries) => {
                        entries.sort();
                        (0, format!("{}\n", entries.join("  ")))
                    }
                    Err(e) => (1, format!("ls: {target}: {}\n", e.text())),
                }
            }
            "cat" => {
                let Some(&target) = args.first() else {
                    return (2, "usage: cat <path>\n".to_string());
                };
                match read_file_as_pid(&self.vfs, exec_pid, target).await {
                    Ok(bytes) => (0, String::from_utf8_lossy(&bytes).into_owned()),
                    Err(e) => (1, format!("cat: {target}: {}\n", e.text())),
                }
            }
            "stat" => {
                let Some(&target) = args.first() else {
                    return (2, "usage: stat <path>\n".to_string());
                };
                match self
                    .vfs
                    .statat(exec_pid, StartAnchor::Root, target, false)
                    .await
                {
                    Ok(st) => (
                        0,
                        format!(
                            "file={} mode={:04o} uid={} gid={} size={} dev={} ino={}\n",
                            target,
                            st.mode & 0o7777,
                            st.uid,
                            st.gid,
                            st.size,
                            st.dev,
                            st.ino
                        ),
                    ),
                    Err(e) => (1, format!("stat: {target}: {}\n", e.text())),
                }
            }
            "statfs" => {
                let target = args.first().copied().unwrap_or("/");
                match self.vfs.statfs(exec_pid, StartAnchor::Root, target).await {
                    Ok(sf) => (
                        0,
                        format!(
                            "path={} f_type=0x{:08x} f_bsize={} f_blocks={} f_bfree={}\n",
                            target, sf.f_type, sf.bsize, sf.blocks, sf.bfree
                        ),
                    ),
                    Err(e) => (1, format!("statfs: {target}: {}\n", e.text())),
                }
            }
            "mount" => match read_file_as_pid(&self.vfs, exec_pid, "/proc/mounts").await {
                Ok(bytes) => (0, String::from_utf8_lossy(&bytes).into_owned()),
                Err(e) => (1, format!("mount: {}\n", e.text())),
            },
            "ps" => {
                let tbl = self.proc_table.borrow();
                let mut pids = tbl.all_pids();
                pids.sort_unstable();
                let mut out = String::from("PID  PPID UID  STARTED CMD\n");
                for pid in pids {
                    if let Some(p) = tbl.proc(pid) {
                        out.push_str(&format!(
                            "{:<4} {:<4} {:<4} {:<7} {}\n",
                            p.pid,
                            p.ppid,
                            p.cred.identity.id,
                            p.started,
                            p.argv.join(" ")
                        ));
                    }
                }
                (0, out)
            }
            "cowfsck" => match self.run_cowfsck(args.first().copied()).await {
                Ok(rep) => (
                    if rep.ok { 0 } else { 4 },
                    format!(
                        "cowfsck: ok={} volume={} epoch={} nodes={} packs={} errors={}\n",
                        rep.ok,
                        rep.volume,
                        rep.epoch,
                        rep.nodes_verified,
                        rep.packs_verified,
                        rep.errors.len()
                    ),
                ),
                Err(e) => (8, format!("cowfsck: {}\n", e.text())),
            },
            "sync" => match self.sync_fs().await {
                Ok(head) => (
                    0,
                    format!("synced volume={} epoch={}\n", head.volume.0, head.epoch),
                ),
                Err(e) => (1, format!("sync: {}\n", e.text())),
            },
            "mkdir" => {
                let Some(&target) = args.first() else {
                    return (2, "usage: mkdir <path>\n".to_string());
                };
                match self.vfs.mkdirat(exec_pid, StartAnchor::Root, target, 0o755).await {
                    Ok(_) => (0, String::new()),
                    Err(e) => (1, format!("mkdir: {target}: {}\n", e.text())),
                }
            }
            "rm" => {
                let Some(&target) = args.first() else {
                    return (2, "usage: rm <path>\n".to_string());
                };
                match self.vfs.unlinkat(exec_pid, StartAnchor::Root, target, false).await {
                    Ok(()) => (0, String::new()),
                    Err(e) => (1, format!("rm: {target}: {}\n", e.text())),
                }
            }
            "write" => {
                if args.len() < 2 {
                    return (2, "usage: write <path> <text>\n".to_string());
                }
                let target = args[0];
                let body = format!("{}\n", args[1..].join(" "));
                match write_file_as_pid(&self.vfs, exec_pid, target, body.as_bytes(), 0o644).await {
                    Ok(n) => (0, format!("wrote {n} bytes to {target}\n")),
                    Err(e) => (1, format!("write: {target}: {}\n", e.text())),
                }
            }
            other => (127, format!("sh: {other}: command not found\n")),
        }
    }
}

// -----------------------------------------------------------------------------
// Browser `wasm-bindgen` bindings for Stage 0 -> Stage 1 -> Stage 2 Offline Boot
// -----------------------------------------------------------------------------

fn parse_extensions_array(val: &JsValue) -> Result<Vec<Image>, JsValue> {
    if val.is_undefined() || val.is_null() {
        return Ok(Vec::new());
    }
    let arr = js_sys::Array::from(val);
    let mut out = Vec::with_capacity(arr.length() as usize);
    for i in 0..arr.length() {
        let item = arr.get(i);
        let text = item.as_string().ok_or_else(|| {
            js_errno(Errno::EINVAL, "extensions_json must be an array of strings")
        })?;
        let img = Image::parse(text.as_bytes())
            .map_err(|e| js_errno(Errno::EINVAL, &format!("invalid extension image: {e}")))?;
        out.push(img);
    }
    Ok(out)
}

/// Browser-facing `wasm-bindgen` wrapper over [`TwoStageBoot`] backed by `JsCowfsStore`
/// (OPFS + strict IndexedDB + Web Locks) and `VerifiedAssetBlobStore` (`self.imageBlobRead`).
#[wasm_bindgen]
pub struct OfflineBootRuntime {
    inner: TwoStageBoot<JsCowfsStore, JsCowfsStore, VerifiedAssetBlobStore>,
}

#[wasm_bindgen]
impl OfflineBootRuntime {
    /// Execute a full standalone offline boot (`Stage 0 -> Stage 1 -> cowfsck -> os-cowfs ->
    /// switch_root -> Stage 2`) or pause in `Stage1Recovery` when `EPROTONOSUPPORT`, corruption,
    /// `EBUSY`, or `boot_profile.recovery` occurs.
    #[allow(clippy::too_many_arguments)]
    pub async fn boot(
        store: JsValue,
        boot_profile_json: String,
        initramfs_json: String,
        root_template_json: String,
        base_json: String,
        extensions_json: JsValue,
        trust_json: Option<String>,
        kernel_json: Option<String>,
        kernel_sig: Option<String>,
        release_json: Option<String>,
        allow_unsigned_kernel: Option<bool>,
        release_sig: Option<String>,
        initramfs_desc_json: Option<String>,
        initramfs_sig: Option<String>,
    ) -> Result<OfflineBootRuntime, JsValue> {
        let profile: BootProfile = serde_json::from_str(&boot_profile_json)
            .map_err(|e| js_errno(Errno::EINVAL, &format!("invalid boot profile: {e}")))?;
        let initramfs = Image::parse(initramfs_json.as_bytes())
            .map_err(|e| js_errno(Errno::EINVAL, &format!("invalid initramfs image: {e}")))?;
        let root_template = Image::parse(root_template_json.as_bytes())
            .map_err(|e| js_errno(Errno::EINVAL, &format!("invalid root_template image: {e}")))?;
        let base = Image::parse(base_json.as_bytes())
            .map_err(|e| js_errno(Errno::EINVAL, &format!("invalid base image: {e}")))?;
        let extensions = parse_extensions_array(&extensions_json)?;
        let trust = match trust_json {
            Some(ref s) if !s.trim().is_empty() => Some(
                image::Trust::parse(s.as_bytes())
                    .map_err(|e| js_errno(Errno::EINVAL, &format!("invalid trust bundle: {e}")))?,
            ),
            _ => None,
        };
        let release_raw = release_json.as_deref().filter(|s| !s.trim().is_empty());
        let release_sig_raw = release_sig.as_deref().filter(|s| !s.trim().is_empty());
        let release_binding = if let Some(ref trust) = trust {
            let Some(rel_str) = release_raw else {
                return Err(js_errno(
                    Errno::EACCES,
                    "authenticated offline boot requires release_json",
                ));
            };
            let Some(sig_str) = release_sig_raw else {
                return Err(js_errno(
                    Errno::EACCES,
                    "authenticated offline boot requires release_sig",
                ));
            };
            let binding = crate::linux_boot::ReleaseKernelBinding::verify_authenticated_release(
                rel_str.as_bytes(),
                sig_str.as_bytes(),
                trust,
            )
            .map_err(|e| js_errno(e, "release manifest authentication or floor check failed"))?;
            binding
                .verify_initramfs_image_bytes(initramfs_json.as_bytes())
                .map_err(|e| {
                    js_errno(
                        e,
                        "initramfs image SHA-384 does not match authenticated release.initramfs",
                    )
                })?;
            Some(binding)
        } else {
            if release_raw.is_some() || release_sig_raw.is_some() {
                return Err(js_errno(
                    Errno::EACCES,
                    "release_json/release_sig cannot be used without trust_json",
                ));
            }
            None
        };
        let allow_unsigned = allow_unsigned_kernel.unwrap_or(false);
        if trust.is_none() && (!allow_unsigned || release_binding.is_some()) {
            return Err(js_errno(
                Errno::EACCES,
                "signed kernel verification requires trust_json unless allow_unsigned_kernel is explicitly enabled",
            ));
        }

        let adapter = Rc::new(JsCowfsStore { obj: store });
        let instance_id = format!("os-{}", crate::random_hex(12).map_err(map_vfs_err)?);
        let uuid = make_uuid().map_err(map_vfs_err)?;
        let inner = TwoStageBoot::new_cowfs_root(
            instance_id,
            profile,
            ReleaseImages {
                initramfs,
                initramfs_raw: Some(initramfs_json.into_bytes()),
                root_template,
                base,
                extensions,
                trust,
                kernel_descriptor_raw: kernel_json
                    .filter(|s| !s.trim().is_empty())
                    .map(String::into_bytes),
                kernel_signature_raw: kernel_sig
                    .filter(|s| !s.trim().is_empty())
                    .map(String::into_bytes),
                initramfs_descriptor_raw: initramfs_desc_json
                    .filter(|s| !s.trim().is_empty())
                    .map(String::into_bytes),
                initramfs_signature_raw: initramfs_sig
                    .filter(|s| !s.trim().is_empty())
                    .map(String::into_bytes),
                release_binding,
                allow_unsigned_kernel: allow_unsigned,
            },
            Rc::clone(&adapter),
            adapter,
            VerifiedAssetBlobStore,
            Rc::new(now_timespec),
            || uuid,
        )
        .await
        .map_err(map_vfs_err)?;

        Ok(Self { inner })
    }

    pub fn status(&self) -> Result<JsValue, JsValue> {
        crate::cowfs_bridge::to_js_json(&self.inner.status())
    }

    pub async fn boot_menu_inspect(&self) -> Result<JsValue, JsValue> {
        let snap = crate::linux_boot::inspect_boot_menu(self.inner.vfs(), &self.inner.dm_reg).await;
        crate::cowfs_bridge::to_js_json(&snap)
    }

    pub async fn read_file(&self, path: String, sudo: Option<bool>) -> Result<Vec<u8>, JsValue> {
        let res = if sudo.unwrap_or(false) {
            self.inner.read_file_sudo(&path).await
        } else {
            self.inner.read_file(&path).await
        };
        res.map_err(map_vfs_err)
    }

    pub async fn write_file(
        &self,
        path: String,
        bytes: &[u8],
        mode: Option<u16>,
        sudo: Option<bool>,
    ) -> Result<usize, JsValue> {
        let m = mode.unwrap_or(0o644);
        let res = if sudo.unwrap_or(false) {
            self.inner.write_file_sudo(&path, bytes, m).await
        } else {
            self.inner.write_file(&path, bytes, m).await
        };
        res.map_err(map_vfs_err)
    }

    pub async fn mkdir(
        &self,
        path: String,
        mode: Option<u16>,
        sudo: Option<bool>,
    ) -> Result<(), JsValue> {
        let m = mode.unwrap_or(0o755);
        let res = if sudo.unwrap_or(false) {
            self.inner.mkdir_sudo(&path, m).await
        } else {
            self.inner.mkdir(&path, m).await
        };
        res.map_err(map_vfs_err)
    }

    pub async fn unlink(&self, path: String, sudo: Option<bool>) -> Result<(), JsValue> {
        let res = if sudo.unwrap_or(false) {
            self.inner.unlink_sudo(&path).await
        } else {
            self.inner.unlink(&path).await
        };
        res.map_err(map_vfs_err)
    }

    pub async fn stat(
        &self,
        path: String,
        follow: Option<bool>,
        sudo: Option<bool>,
    ) -> Result<JsValue, JsValue> {
        let f = follow.unwrap_or(true);
        let st = if sudo.unwrap_or(false) {
            self.inner.stat_sudo(&path, f).await
        } else {
            self.inner.stat(&path, f).await
        }
        .map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&st)
    }

    pub async fn statfs(&self, path: String) -> Result<JsValue, JsValue> {
        let sf = self.inner.statfs(&path).await.map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&sf)
    }

    pub async fn readdir(&self, path: String, sudo: Option<bool>) -> Result<JsValue, JsValue> {
        let entries = if sudo.unwrap_or(false) {
            self.inner.readdir_sudo(&path).await
        } else {
            self.inner.readdir(&path).await
        }
        .map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&entries)
    }

    pub async fn flush_for_suspend(&self) -> Result<JsValue, JsValue> {
        let head = self.inner.flush_for_suspend().await.map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&head)
    }

    pub async fn sync_fs(&self) -> Result<JsValue, JsValue> {
        let head = self.inner.sync_fs().await.map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&head)
    }

    pub async fn snapshot(&self, name: String) -> Result<JsValue, JsValue> {
        let snap = self
            .inner
            .create_snapshot(&name)
            .await
            .map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&snap)
    }

    pub async fn run_cowfsck(&self, volume_uuid: Option<String>) -> Result<JsValue, JsValue> {
        let rep = self
            .inner
            .run_cowfsck(volume_uuid.as_deref())
            .await
            .map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&rep)
    }

    pub async fn rollback_snapshot(&mut self, snapshot_name: String) -> Result<JsValue, JsValue> {
        let uuid = make_uuid().map_err(map_vfs_err)?;
        self.inner
            .rollback_to_snapshot(&snapshot_name, || uuid)
            .await
            .map_err(map_vfs_err)?;
        self.status()
    }

    pub async fn fork_from_recovery(&mut self) -> Result<JsValue, JsValue> {
        self.inner.fork_from_recovery().await.map_err(map_vfs_err)?;
        self.status()
    }

    /// Non-COI greenfield legacy-root reset (`B9` + `H9`): strictly verifies
    /// `Stage1Recovery` + `AmutableLegacyEtcResetRequired` + exact `volume_uuid` match,
    /// deletes the legacy volume, resets `boot_profile` (`volume_uuid: None`,
    /// `default_user: "root"`), re-provisions a fresh `amutable-v1` root, completes
    /// `switch_root` to Stage 2, and returns `self.status()`.
    pub async fn reset_legacy_root_volume(
        &mut self,
        volume_uuid: String,
    ) -> Result<JsValue, JsValue> {
        self.inner
            .recovery_reset_legacy_root(&volume_uuid)
            .await
            .map_err(map_vfs_err)?;
        let uuid = make_uuid().map_err(map_vfs_err)?;
        let stage = self
            .inner
            .prepare_cowfs_root(|| uuid)
            .await
            .map_err(map_vfs_err)?;
        if stage == BootStage::Stage1 {
            let init_path = self.inner.selected_init_path.clone();
            let args = vec![init_path.clone()];
            self.inner
                .switch_root(1, "/sysroot", &init_path, &args)
                .await
                .map_err(map_vfs_err)?;
        }
        self.status()
    }

    /// Expose `switch_root` directly so tests (`B-08`) can assert `EPERM` (non-PID-1) and
    /// `EINVAL` (when `/` is already `os-cowfs` instead of `tmpfs`).
    pub async fn switch_root_attempt(
        &mut self,
        caller_pid: u32,
        newroot: String,
        init_path: String,
    ) -> Result<(), JsValue> {
        let args = vec![init_path.clone()];
        self.inner
            .switch_root(caller_pid, &newroot, &init_path, &args)
            .await
            .map_err(map_vfs_err)
    }

    pub async fn exec_command(&self, line: String) -> Result<JsValue, JsValue> {
        let (code, output) = self.inner.exec_console_command(&line).await;
        crate::cowfs_bridge::to_js_json(&json!({ "code": code, "output": output }))
    }

    pub async fn close_clean_with_prune(&mut self) -> Result<JsValue, JsValue> {
        let outcome = self
            .inner
            .close_clean_with_prune()
            .await
            .map_err(map_vfs_err)?;
        crate::cowfs_bridge::to_js_json(&outcome)
    }
}

#[cfg(test)]
mod cgroup_bridge_tests {
    use super::*;

    #[test]
    fn stage1_cgroup_bridge_reports_subtree_control_separately_from_controllers() {
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: "stage1-cg-test".to_string(),
                host: HOST_LABEL.to_string(),
            },
            1_700_000_000,
        )));
        let bridge = Stage1CgroupBridge {
            proc_table,
            clock: Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            }),
            pending_effects: Rc::new(RefCell::new(
                kernel::cgroup_accounting::CgroupEffectBatch::default(),
            )),
        };
        let root_cred = Cred::root();
        bridge.create_cgroup(&root_cred, "/user/test-grp").unwrap();

        let info = bridge.stat_cgroup("/user/test-grp").unwrap();
        assert_eq!(info.controllers, "cpu io memory pids devices");
        assert_eq!(bridge.subtree_control("/user/test-grp").unwrap(), "");

        bridge
            .set_control(&root_cred, "/user/test-grp", "cgroup.subtree_control", "+pids +memory")
            .unwrap();
        assert_eq!(
            bridge.subtree_control("/user/test-grp").unwrap(),
            "memory pids"
        );
        assert_eq!(
            bridge.stat_cgroup("/user/test-grp").unwrap().controllers,
            "cpu io memory pids devices"
        );
    }

    #[test]
    fn r2_h12_pre_overlay_init_check_rejects_elf_before_usr_mount_masks_it() {
        let root_fs = Rc::new(MemFs::new(
            FsId("mem:r2-h12-root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let sysroot_fs = Rc::new(MemFs::new(
            FsId("mem:r2-h12-sysroot".into()),
            2,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let usr_overlay_fs = Rc::new(MemFs::new(
            FsId("mem:r2-h12-usr".into()),
            3,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let cred = Cred::root();
        let rr = root_fs.root();
        vfs::now_or_never(root_fs.mkdir(&cred, &rr, "sysroot", 0o755))
            .unwrap()
            .unwrap();
        // Seed native ELF `\x7fELF` at `/sysroot/usr/bin/init`.
        let sr = sysroot_fs.root();
        let usr = vfs::now_or_never(sysroot_fs.mkdir(&cred, &sr, "usr", 0o755))
            .unwrap()
            .unwrap();
        let bin = vfs::now_or_never(sysroot_fs.mkdir(&cred, &usr.handle, "bin", 0o755))
            .unwrap()
            .unwrap();
        let mut wo = abi::fs::OpenOptions::new();
        wo.write(true);
        let (_, oh) = vfs::now_or_never(sysroot_fs.create(&cred, &bin.handle, "init", 0o755, &wo))
            .unwrap()
            .unwrap();
        vfs::now_or_never(sysroot_fs.write_at(
            &oh,
            b"\x7fELF\x02\x01\x01\0native-elf-init",
            abi::fs::WriteAt::Offset(0),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(sysroot_fs.release(&oh)).unwrap().unwrap();
        // Seed valid Wasm `\0asm` inside the `/usr` overlay (which would mask ELF if mounted first!).
        let ur = usr_overlay_fs.root();
        let ubin = vfs::now_or_never(usr_overlay_fs.mkdir(&cred, &ur, "bin", 0o755))
            .unwrap()
            .unwrap();
        let (_, uoh) =
            vfs::now_or_never(usr_overlay_fs.create(&cred, &ubin.handle, "init", 0o755, &wo))
                .unwrap()
                .unwrap();
        vfs::now_or_never(usr_overlay_fs.write_at(
            &uoh,
            b"\0asm\x01\0\0\0",
            abi::fs::WriteAt::Offset(0),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(usr_overlay_fs.release(&uoh))
            .unwrap()
            .unwrap();

        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
        let vfs = vfs::now_or_never(Vfs::boot(
            "test-r2-h12",
            Rc::new(MountBacking::new(root_fs as Rc<dyn Filesystem>, FsType::TmpFs)),
            "tmpfs",
            factory,
        ))
        .unwrap()
        .unwrap();
        let ns = vfs.system_namespace();
        vfs::now_or_never(vfs.mount_on_namespace(
            &ns,
            &cred,
            Rc::new(MountBacking::new(sysroot_fs as Rc<dyn Filesystem>, FsType::TmpFs)),
            None,
            "sysroot",
            "/sysroot",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap()
        .unwrap();

        // Pre-overlay check (what OfflineBootRuntime now runs before `mount_stage2_usr_and_tmp`)
        // MUST reject `/usr/bin/init` with ENOEXEC!
        let err = vfs::now_or_never(
            crate::cloud_session::validate_stage2_init_in_sysroot_detailed(&vfs, "/usr/bin/init"),
        )
        .unwrap()
        .unwrap_err();
        assert_eq!(err.errno, Errno::ENOEXEC);

        // Demonstrate that mounting `/usr` overlay WOULD have masked it with `\0asm`!
        vfs::now_or_never(vfs.mount_on_namespace(
            &ns,
            &cred,
            Rc::new(MountBacking::new(usr_overlay_fs as Rc<dyn Filesystem>, FsType::TmpFs)),
            None,
            "usr-overlay",
            "/sysroot/usr",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap()
        .unwrap();
        assert!(
            vfs::now_or_never(validate_init_executable_in_root(
                &vfs,
                "/sysroot",
                "/usr/bin/init"
            ))
            .unwrap()
            .is_ok()
        );
    }

    #[test]
    fn r6_h9_verified_snapshot_home_view_ignores_recreated_snapshot_name() {
        let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
        let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
        let now = abi::fs::Timespec {
            sec: 1_735_011_000,
            nsec: 0,
        };
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(move || now);
        let vol = VolumeId("vol-r6-h9".into());
        let cred = Cred::root();
        let mut wo = abi::fs::OpenOptions::new();
        wo.write(true);
        let mut ro = abi::fs::OpenOptions::new();
        ro.read(true);

        vfs::now_or_never(async {
            CowFs::format_volume(&*head, &*pack, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let rw = Rc::new(
                CowFs::open(
                    Rc::clone(&head),
                    Rc::clone(&pack),
                    vol.clone(),
                    cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_browser(Rc::clone(&clock)),
                )
                .await
                .unwrap(),
            );
            rw.create_subvol("@home", 0o755).await.unwrap();
            let home_rw = rw.open_subvol_view("@home").unwrap();
            let hroot = home_rw.root();
            let (_, oh) = home_rw
                .create(&cred, &hroot, "secret.txt", 0o644, &wo)
                .await
                .unwrap();
            home_rw
                .write_at(&oh, b"verified-v1", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&oh).await.unwrap();
            rw.commit_tx_group().await.unwrap();
            rw.create_snapshot("pinned-snap").await.unwrap();

            // Open & verify snapshot root handle (matching offline/desktop/standalone Stage 1).
            let snap_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&head),
                    Rc::clone(&pack),
                    vol.clone(),
                    cowfs::CowFsOpenMode::Snapshot("pinned-snap".into()),
                    CowFsConfig::local_browser(Rc::clone(&clock)),
                )
                .await
                .unwrap(),
            );
            let verified_digest = snap_fs.current_head().root;
            assert!(snap_fs.has_subvol("@home"));

            // Now mutate `@home` to `tampered-v2`, delete `"pinned-snap"`, and recreate the SAME
            // snapshot name pointing to the unverified revision BEFORE opening `@home`.
            let entry = home_rw.lookup(&cred, &hroot, "secret.txt").await.unwrap();
            let mut trunc = abi::fs::OpenOptions::new();
            trunc.write(true);
            trunc.truncate(true);
            let oh2 = home_rw.open(&cred, &entry.handle, &trunc).await.unwrap();
            home_rw
                .write_at(&oh2, b"tampered-v2", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&oh2).await.unwrap();
            rw.commit_tx_group().await.unwrap();
            rw.delete_snapshot("pinned-snap").await.unwrap();
            let new_rec = rw.create_snapshot("pinned-snap").await.unwrap();
            assert_ne!(new_rec.root, verified_digest);

            // Opening `@home` directly from the already-verified `snap_fs` handle serves
            // `verified-v1`, never `tampered-v2` (unlike reopening `CowFsOpenMode::Snapshot`).
            let home_view = snap_fs.open_subvol_view("@home").unwrap();
            let vr = home_view.root();
            let vent = home_view.lookup(&cred, &vr, "secret.txt").await.unwrap();
            let roh = home_view.open(&cred, &vent.handle, &ro).await.unwrap();
            let mut buf = [0u8; 64];
            let n = home_view.read_at(&roh, &mut buf, 0).await.unwrap();
            home_view.release(&roh).await.unwrap();
            assert_eq!(&buf[..n], b"verified-v1");

            drop(home_view);
            let _ = snap_fs.close_clean().await;
            drop(home_rw);
            let _ = rw.close_clean().await;
        })
        .unwrap();
    }

    #[test]
    fn r6_h6_failed_switch_root_sysext_restores_stage1_confext_overlay_and_pins() {
        let kernel = crate::Kernel::new("boot-r6-h6", "inst-r6-h6").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        vfs::now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let sys_ns = vfs.system_namespace();
            let _ = vfs.mkdirat(1, StartAnchor::Root, "/sysroot", 0o755).await;

            // Prepare Stage 2 root mounted at `/sysroot` with `/sysroot/etc` and `/sysroot/var`.
            let sysroot_fs = Rc::new(MemFs::new(
                FsId("mem:r6-h6-sysroot".into()),
                310,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let base_etc_entry = sysroot_fs
                .mkdir(&root_cred, &sysroot_fs.root(), "etc", 0o755)
                .await
                .unwrap();
            sysroot_fs
                .mkdir(&root_cred, &sysroot_fs.root(), "var", 0o755)
                .await
                .unwrap();
            let sysroot_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&sysroot_fs) as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Create a Stage 1 early confext overlay on `/sysroot/etc` containing `early.conf`,
            // PLUS an open raw pin file so we verify Stage 1 pins stay open on rollback!
            let early_cfx_fs = Rc::new(MemFs::new(
                FsId("mem:r6-h6-early-cfx".into()),
                311,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = vfs::OpenOptions::new();
            wo.write(true);
            let (_, fh) = early_cfx_fs
                .create(&root_cred, &early_cfx_fs.root(), "early.conf", 0o644, &wo)
                .await
                .unwrap();
            early_cfx_fs
                .write_at(&fh, b"stage1-early=1\n", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            early_cfx_fs.release(&fh).await.unwrap();

            let base_etc_layer = vfs::overlayfs::OverlayLayer {
                fs: Rc::clone(&sysroot_fs) as Rc<dyn Filesystem>,
                root: base_etc_entry.handle,
                label: "base:/etc".to_string(),
            };
            let (early_ov_backing, early_ov_flags, early_ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay(
                    "/etc",
                    vec![
                        vfs::overlayfs::OverlayLayer {
                            fs: Rc::clone(&early_cfx_fs) as Rc<dyn Filesystem>,
                            root: early_cfx_fs.root(),
                            label: "confext:early".to_string(),
                        },
                        base_etc_layer.clone(),
                    ],
                    None,
                )
                .unwrap();
            let early_etc_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&early_ov_backing),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    early_ov_flags,
                    early_ov_locked,
                    None,
                )
                .await
                .unwrap();

            // Pin a dummy raw file via `vfs::FileRef`? Even simpler: inspect `active_confext` +
            // `overlay_backings` + live `/sysroot/etc/early.conf` visibility!
            let early_info = abi::ext_ctl::ActiveExtInfo {
                name: "early-cfx".to_string(),
                version: "1".to_string(),
                path: "/.extra/confext/early-cfx.raw".to_string(),
                source_dir: "/.extra/confext".to_string(),
                hierarchies: vec!["/etc".to_string()],
                scope: vec![abi::ext_ctl::ExtensionScope::Initrd],
                reload_manager: false,
                root_digest_sha384: "a".repeat(96),
                publisher: "test".to_string(),
            };
            {
                let mut st = ext_state.borrow_mut();
                st.host_os_release =
                    Some(abi::ext_ctl::OsRelease::parse("ID=os\nVERSION_ID=2\n").unwrap());
                st.set_base_layer("/etc", base_etc_layer);
                st.record_overlay_mount("/etc", early_etc_id, Rc::clone(&early_ov_backing));
                st.confext_merged = true;
                st.active_confext = vec![crate::ext_bridge::VerifiedExtLayer::new_for_test(
                    early_info.clone(),
                    Rc::clone(&early_cfx_fs) as Rc<dyn Filesystem>,
                )];
                // Mandatory Sysext selector that CANNOT be satisfied -> Confext merges (replacing
                // Stage 1 `/etc` overlay), then Sysext FAILS inside `before_promotion`!
                st.boot_sysext_selectors = vec!["required-missing-sysext".to_string()];
            }

            // Execute the exact `pivot_stage1_mounts` + `Stage2AutoMergeTx` sequence used by
            // `Stage1BootSession::switch_root`.
            let tracked_mounts = RefCell::new(TrackedBootMounts::default());
            let mut ext_tx = crate::ext_bridge::Stage2AutoMergeTx::begin(&ext_state);
            let pivot_res = pivot_stage1_mounts(
                &vfs,
                "/sysroot",
                Some(sysroot_id),
                Vec::new(),
                Some(&tracked_mounts),
                async {
                    let ext_res = Box::pin(ext_tx.run_auto_merge(
                        &vfs,
                        &ext_state,
                        &|| Vec::new(),
                        None,
                        100,
                    ))
                    .await;
                    {
                        let st = ext_state.borrow();
                        let mut tm = tracked_mounts.borrow_mut();
                        for (hier, &id) in &st.overlay_mount_ids {
                            if ext_tx.pre_overlay_mount_ids.get(hier) != Some(&id) {
                                tm.record(hier.clone(), vec![id]);
                            }
                        }
                    }
                    ext_res.map(|_| ())
                },
            )
            .await;
            let err = pivot_res
                .expect_err("R5-H6: missing mandatory sysext must abort pivot_stage1_mounts");
            assert_eq!(err.errno, Errno::ENOENT);
            ext_tx
                .rollback_after_pivot_failure(&vfs, &ext_state, "/sysroot", Some(sysroot_id))
                .await
                .expect("R5-H6/R6-H4: clean rollback onto verified /sysroot must succeed");

            // Verify Stage 1 `/sysroot/etc` confext overlay was RE-MOUNTED cleanly and `ext_state`
            // restored `active_confext`, `confext_merged`, and `stage2_*_merged`!
            assert!(
                !sys_ns.borrow().is_root_switched(),
                "R5-H6: root must remain un-pivoted on Stage 1"
            );
            let fd = vfs
                .openat(1, StartAnchor::Root, "/sysroot/etc/early.conf", abi::O_RDONLY, 0)
                .await
                .expect("R5-H6: Stage 1 /sysroot/etc confext overlay MUST be restored after failed Sysext");
            let mut buf = [0u8; 64];
            let n = vfs.pread(1, fd, &mut buf, 0).await.unwrap();
            let _ = vfs.close(1, fd).await;
            assert_eq!(&buf[..n], b"stage1-early=1\n");

            let st = ext_state.borrow();
            assert!(st.confext_merged, "R5-H6: Stage 1 confext_merged must be restored");
            assert!(
                !st.stage2_confext_merged && !st.stage2_sysext_merged,
                "R5-H6: Stage 2 completion flags must be unwound"
            );
            assert_eq!(st.active_confext.len(), 1);
            assert_eq!(st.active_confext[0].info.name, "early-cfx");
            assert!(
                st.overlay_backings
                    .get("/etc")
                    .is_some_and(|b| Rc::ptr_eq(b, &early_ov_backing)),
                "R5-H6: ext_state.overlay_backings['/etc'] must hold restored Stage 1 backing"
            );
        })
        .unwrap();
    }

    #[test]
    fn r7_h4_rollback_after_pivot_failure_preserves_blocked_post_pins_and_rejects_swapped_newroot() {
        let kernel = crate::Kernel::new("boot-r7-h4", "inst-r7-h4").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let ext_state = Rc::clone(&kernel.vfs_rt.borrow().ext_state);
        let sys_ns = vfs.system_namespace();

        vfs::now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            for dir in ["/sysroot", "/pins"] {
                let _ = vfs.mkdirat(1, StartAnchor::Root, dir, 0o755).await;
            }
            // Create two real pinned files so we can verify whether `close_layer_pins` closed them!
            for (path, body) in [
                ("/pins/stage1.raw", b"stage1-pin".as_slice()),
                ("/pins/stage2.raw", b"stage2-pin".as_slice()),
            ] {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        path,
                        abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                        0o644,
                    )
                    .await
                    .unwrap();
                vfs.pwrite(1, fd, body, 0).await.unwrap();
                let _ = vfs.close(1, fd).await;
            }

            // Candidate A at `/sysroot`.
            let cand_a = Rc::new(MemFs::new(
                FsId("mem:r7-h4-cand-a".into()),
                91,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let etc_a = cand_a
                .mkdir(&root_cred, &cand_a.root(), "etc", 0o755)
                .await
                .unwrap();
            let cand_a_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&cand_a) as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "cand-a",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            let s1_cfx_fs = Rc::new(MemFs::new(
                FsId("mem:r7-h4-s1-cfx".into()),
                92,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let s2_cfx_fs = Rc::new(MemFs::new(
                FsId("mem:r7-h4-s2-cfx".into()),
                93,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = vfs::OpenOptions::new();
            wo.write(true);
            let (_, fh) = s1_cfx_fs
                .create(&root_cred, &s1_cfx_fs.root(), "from-cand-a.conf", 0o644, &wo)
                .await
                .unwrap();
            s1_cfx_fs
                .write_at(&fh, b"cand-a-only\n", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            s1_cfx_fs.release(&fh).await.unwrap();

            let base_etc_a = vfs::overlayfs::OverlayLayer {
                fs: Rc::clone(&cand_a) as Rc<dyn Filesystem>,
                root: etc_a.handle,
                label: "base:/etc".to_string(),
            };
            let (s1_ov_b, s1_ov_f, s1_ov_l) = crate::ext_bridge::build_hierarchy_overlay(
                "/etc",
                vec![
                    vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&s1_cfx_fs) as Rc<dyn Filesystem>,
                        root: s1_cfx_fs.root(),
                        label: "confext:s1".to_string(),
                    },
                    base_etc_a.clone(),
                ],
                None,
            )
            .unwrap();
            let (s2_ov_b, s2_ov_f, s2_ov_l) = crate::ext_bridge::build_hierarchy_overlay(
                "/etc",
                vec![
                    vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&s2_cfx_fs) as Rc<dyn Filesystem>,
                        root: s2_cfx_fs.root(),
                        label: "confext:s2".to_string(),
                    },
                    base_etc_a,
                ],
                None,
            )
            .unwrap();

            let mk_info = |name: &str| abi::ext_ctl::ActiveExtInfo {
                name: name.to_string(),
                version: "1".to_string(),
                path: format!("/pins/{name}.raw"),
                source_dir: "/pins".to_string(),
                hierarchies: vec!["/etc".to_string()],
                scope: vec![abi::ext_ctl::ExtensionScope::System],
                reload_manager: false,
                root_digest_sha384: "b".repeat(96),
                publisher: "test".to_string(),
            };

            // --- Part A: Blocked rollback leaves Stage 2 `post_id` mounted ---
            // `rollback_after_pivot_failure` MUST NOT close Stage 2's pinned `FileRef` AND MUST
            // retain Stage 2's `active_confext` + surface `EBUSY`!
            let s1_pin_fd = vfs
                .openat(1, StartAnchor::Root, "/pins/stage1.raw", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let s1_pin = vfs.get_file(1, s1_pin_fd).unwrap();
            let _ = vfs.close(1, s1_pin_fd).await;
            let s2_pin_fd = vfs
                .openat(1, StartAnchor::Root, "/pins/stage2.raw", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let s2_pin = vfs.get_file(1, s2_pin_fd).unwrap();
            let _ = vfs.close(1, s2_pin_fd).await;

            let s1_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&s1_ov_b),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    s1_ov_f,
                    s1_ov_l,
                    None,
                )
                .await
                .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.record_overlay_mount("/etc", s1_id, Rc::clone(&s1_ov_b));
                st.confext_merged = true;
                st.stage2_confext_merged = false;
                st.active_confext = vec![crate::ext_bridge::VerifiedExtLayer::new_for_test_with_pin(
                    mk_info("stage1"),
                    Rc::clone(&s1_cfx_fs) as Rc<dyn Filesystem>,
                    s1_pin,
                )];
            }
            let ext_tx_a = crate::ext_bridge::Stage2AutoMergeTx::begin(&ext_state);
            // Simulate Stage 2 confext replacing `s1_id` with `s2_id`, AND `pivot_stage1_mounts`
            // hitting `EBUSY` so `s2_id` remains mounted in `sys_ns`!
            sys_ns.borrow_mut().detach_subtree(s1_id).unwrap();
            let s2_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&s2_ov_b),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    s2_ov_f,
                    s2_ov_l,
                    None,
                )
                .await
                .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.record_overlay_mount("/etc", s2_id, Rc::clone(&s2_ov_b));
                st.confext_merged = true;
                st.stage2_confext_merged = true;
                st.active_confext = vec![crate::ext_bridge::VerifiedExtLayer::new_for_test_with_pin(
                    mk_info("stage2"),
                    Rc::clone(&s2_cfx_fs) as Rc<dyn Filesystem>,
                    s2_pin,
                )];
            }

            let err_a = ext_tx_a
                .rollback_after_pivot_failure(&vfs, &ext_state, "/sysroot", Some(cand_a_id))
                .await
                .expect_err("R6-H4: blocked rollback leaving post_id mounted must surface EBUSY");
            assert_eq!(err_a.errno, Errno::EBUSY);
            {
                let live_pin = {
                    let st = ext_state.borrow();
                    assert_eq!(st.overlay_mount_ids.get("/etc"), Some(&s2_id));
                    assert_eq!(st.active_confext.len(), 1);
                    assert_eq!(
                        st.active_confext[0].info.name, "stage2",
                        "R6-H4: active_confext must reflect retained Stage 2 overlay!"
                    );
                    st.active_confext[0]
                        .raw_pin()
                        .expect("Stage 2 pin preserved")
                        .clone()
                };
                let mut buf = [0u8; 32];
                let n = live_pin
                    .read_at(&mut buf, 0)
                    .await
                    .expect("R6-H4: retained Stage 2 overlay's raw_pin MUST NOT be closed!");
                assert_eq!(&buf[..n], b"stage2-pin");
            }
            // Clean up `s2_id` for Part B.
            sys_ns.borrow_mut().detach_subtree(s2_id).unwrap();

            // --- Part B: `/sysroot` swapped from candidate A to candidate B before rollback ---
            // `rollback_after_pivot_failure` MUST refuse to mount candidate A's Stage 1 `/etc`
            // onto candidate B, return `EACCES`, and NOT restore stale `pre_active_confext`!
            let s1_id_b = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&s1_ov_b),
                    None,
                    "overlay",
                    "/sysroot/etc",
                    s1_ov_f,
                    s1_ov_l,
                    None,
                )
                .await
                .unwrap();
            {
                let mut st = ext_state.borrow_mut();
                st.overlay_mount_ids.clear();
                st.overlay_backings.clear();
                st.record_overlay_mount("/etc", s1_id_b, Rc::clone(&s1_ov_b));
                st.confext_merged = true;
                st.stage2_confext_merged = false;
                st.active_confext = vec![crate::ext_bridge::VerifiedExtLayer::new_for_test(
                    mk_info("stage1"),
                    Rc::clone(&s1_cfx_fs) as Rc<dyn Filesystem>,
                )];
            }
            let ext_tx_b = crate::ext_bridge::Stage2AutoMergeTx::begin(&ext_state);
            // Stage 2 detached `s1_id_b`, AND `/sysroot` was covered/swapped by candidate B!
            sys_ns.borrow_mut().detach_subtree(s1_id_b).unwrap();
            let cand_b = Rc::new(MemFs::new(
                FsId("mem:r7-h4-cand-b".into()),
                94,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            cand_b
                .mkdir(&root_cred, &cand_b.root(), "etc", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(cand_b, FsType::TmpFs)),
                None,
                "cand-b",
                "/sysroot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            let err_b = ext_tx_b
                .rollback_after_pivot_failure(&vfs, &ext_state, "/sysroot", Some(cand_a_id))
                .await
                .expect_err("R6-H4: swapped /sysroot must fail rollback with EACCES");
            assert_eq!(err_b.errno, Errno::EACCES);
            // Candidate B's `/sysroot/etc` MUST NOT contain candidate A's `from-cand-a.conf`!
            assert!(
                matches!(
                    vfs.statat(1, StartAnchor::Root, "/sysroot/etc/from-cand-a.conf", false)
                        .await,
                    Err(Errno::ENOENT)
                ),
                "R6-H4: candidate A's Stage 1 /etc overlay MUST NEVER mount onto swapped candidate B!"
            );
            {
                let st = ext_state.borrow();
                assert!(
                    !st.overlay_mount_ids.contains_key("/etc"),
                    "R6-H4: failed remount must not record /etc overlay_mount_id"
                );
                assert!(
                    st.active_confext.is_empty() && !st.confext_merged,
                    "R6-H4: failed remount MUST NOT restore stale pre_active_confext/pre_confext_merged!"
                );
            }
        })
        .unwrap();
    }
}
