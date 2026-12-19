//! Single-threaded `tokio::LocalSet` Kernel Actor owning all `!Send` OS state (`Vfs`,
//! `CowFs<NativeSqliteHeadStore, NativePackStore>`, `LocalProcessTable`, `LocalAccountStore`,
//! `UnixSockTable`, `DevTmpFs`, `DevPtsFs`, `VblkRegistry`, `LoopRegistry`, `GuiDeviceRegistry`
//! with `HeadlessHostAdapter`, and `MountHostServer`).

use crate::dev_backend::NativeDevBackend;
use crate::export_host::NativeExportBridge;
use crate::kernel_rpc::{RightsFd, WakeBus};
use crate::mount_host::MountHostServer;
use crate::overlay::NativeOverlayRuntime;
use crate::pty::PtyTable;
use crate::release::VerifiedReleaseBundle;
use crate::signals::{NativeCgroupRuntime, SignalControl};
use abi::Errno;
use cowtree::{VolumeId, WriterMode};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice};
use os_kernel::accounts::LocalAccountStore;
use os_kernel::proc_table::LocalProcessTable;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use vfs::devfs::{DefaultDeviceBackend, DevPtsFs, DevTmpFs};
use vfs::gui_headless::HeadlessHostAdapter;
use vfs::guidev::GuiDeviceRegistry;
use vfs::loopdev::LoopRegistry;
use vfs::memfs::MemFs;
use vfs::tundev::TunRegistry;
use vfs::unix_sock::UnixSocketTable;
use vfs::vblk::VblkRegistry;
use vfs::{Filesystem, FsType, MountBacking, MountedFs, Timespec, Vfs};

mod amutable_layout;
mod boot_ctl_ioctls;
mod boot_policy;
mod dev_ioctls;
mod dispatch;
mod esp;
mod fd_rights;
mod loop_run;
mod proc_lifecycle;
mod stage1;
mod stage2_ext;
mod syscall_eval;

#[cfg(test)]
mod tests;

pub use amutable_layout::DetachedDmCowFs;
pub(crate) use amutable_layout::{
    discover_native_dps_roles, normalize_fstab_mount_path, verify_amutable_root_fs_errno,
    verify_amutable_root_layout_errno,
};
pub use boot_policy::NativeIoPaceControl;
pub(crate) use boot_policy::{NativeCgroupBridge, NativeVfsIoHook, apply_native_cgroup_effects};
#[cfg(test)]
pub(crate) use tests::build_test_actor_for_p2;

use self::esp::verify_native_cowfs_root_pin;

pub const HOST_LABEL: &str = "os-native";
pub const BOOT_PROFILE_PATH: &str = "/run/os/boot-profile.json";
pub const MOUNTED_ROOT_PATH: &str = "/run/os/root";
pub const BOOT_HEALTHY_PATH: &str = "/run/os/boot-healthy";
/// Offset applied to kernel fds returned by `abi::Call::Open` / `Call::OpenAt` so they never
/// collide with WASI guest fds (`0..1024`) when later passed to `Call::Ioctl` / `Call::Close`.
pub(crate) const SYS_KFD_OFFSET: u32 = 10_000;

/// Build the `Call::Open` / `Call::OpenAt` JSON response matching `abi::Opened` PLUS `"stat"`
/// (`abi::Stat`) so `systemd-sysext`, `systemd-confext`, and `homectl` `S_IFCHR`+`rdev` checks
/// succeed uniformly on `os-native` (`B5`).
fn opened_with_stat(kfd: u32, st: abi::Stat) -> Value {
    let mut obj = serde_json::to_value(abi::Opened {
        fd: SYS_KFD_OFFSET + kfd,
        size: st.size,
        device: st.rdev.clone(),
        ..abi::Opened::default()
    })
    .unwrap_or_else(|_| json!({ "fd": SYS_KFD_OFFSET + kfd, "size": st.size }));
    if let Value::Object(ref mut map) = obj
        && let Ok(stat_val) = serde_json::to_value(&st)
    {
        map.insert("stat".to_string(), stat_val);
    }
    obj
}

/// Persisted `$STATE/boot-profile.json` matching `early_init.rs` & `boot_stage.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeRootSpec {
    CowFs {
        volume_uuid: Option<String>,
        #[serde(default)]
        writer_mode: NativeWriterMode,
    },
    Snapshot {
        volume_uuid: String,
        snapshot: String,
    },
    Ephemeral,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeWriterMode {
    #[default]
    ForkOnBusy,
    Exclusive,
}

impl NativeWriterMode {
    pub fn to_cowtree(self) -> WriterMode {
        match self {
            Self::ForkOnBusy => WriterMode::ForkOnBusy,
            Self::Exclusive => WriterMode::Exclusive,
        }
    }
}

fn default_native_boot_user() -> String {
    "root".to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeBootProfile {
    pub version: u32,
    pub root: NativeRootSpec,
    #[serde(default = "default_native_boot_user")]
    pub default_user: String,
    pub generation: Option<String>,
    pub recovery: bool,
    #[serde(default)]
    pub volatile: bool,
}

impl Default for NativeBootProfile {
    fn default() -> Self {
        Self {
            version: 1,
            root: NativeRootSpec::CowFs {
                volume_uuid: None,
                writer_mode: NativeWriterMode::ForkOnBusy,
            },
            default_user: default_native_boot_user(),
            generation: None,
            recovery: false,
            volatile: false,
        }
    }
}

pub fn now_timespec() -> Timespec {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| Timespec {
            sec: d.as_secs(),
            nsec: d.subsec_nanos(),
        })
        .unwrap_or(Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        })
}

pub fn now_secs() -> u64 {
    now_timespec().sec
}

pub type NativeCowFs = Rc<CowFs<NativeSqliteHeadStore, NativePackStore>>;
pub type NativeRawBlockCowFs = Rc<
    CowFs<
        os_cowfs::BlockStore<os_cowfs::VolumeDeviceBlockBacking>,
        os_cowfs::BlockStore<os_cowfs::VolumeDeviceBlockBacking>,
    >,
>;
pub type NativeVfatFs = Rc<os_cowfs::VfatFs<os_cowfs::VolumeDeviceBlockBacking>>;
type CowFsMountList = Rc<RefCell<Vec<NativeCowFs>>>;
type RootCowFsCell = Rc<RefCell<Option<NativeCowFs>>>;
type WeakNativeCowFsCell =
    Rc<RefCell<Option<std::rc::Weak<CowFs<NativeSqliteHeadStore, NativePackStore>>>>>;

/// Unified Stage 0/1/2 EFI System Partition handle supporting SQLite `os-cowfs` ESPs, raw GPT
/// `os-cowfs` ESP partitions, and pure-Rust FAT32 (`vfat`) ESP partitions created by `mkfs.fat`.
#[derive(Clone)]
pub enum NativeEspVolume {
    SqliteCowfs(NativeCowFs),
    RawCowfs(NativeRawBlockCowFs),
    Vfat(NativeVfatFs),
}

impl From<NativeCowFs> for NativeEspVolume {
    fn from(fs: NativeCowFs) -> Self {
        Self::SqliteCowfs(fs)
    }
}

impl NativeEspVolume {
    pub fn as_fs(&self) -> Rc<dyn Filesystem> {
        match self {
            Self::SqliteCowfs(fs) => Rc::clone(fs) as Rc<dyn Filesystem>,
            Self::RawCowfs(fs) => Rc::clone(fs) as Rc<dyn Filesystem>,
            Self::Vfat(fs) => Rc::clone(fs) as Rc<dyn Filesystem>,
        }
    }

    pub fn fstype(&self) -> FsType {
        match self {
            Self::SqliteCowfs(_) | Self::RawCowfs(_) => FsType::Cowfs,
            Self::Vfat(_) => FsType::Vfat,
        }
    }

    pub fn is_read_only(&self) -> bool {
        match self {
            Self::SqliteCowfs(fs) => fs.is_read_only(),
            Self::RawCowfs(fs) => fs.is_read_only(),
            Self::Vfat(fs) => fs.is_read_only(),
        }
    }

    pub fn as_sqlite_cowfs(&self) -> Option<&NativeCowFs> {
        match self {
            Self::SqliteCowfs(fs) => Some(fs),
            _ => None,
        }
    }

    pub fn as_vfat(&self) -> Option<&NativeVfatFs> {
        match self {
            Self::Vfat(fs) => Some(fs),
            _ => None,
        }
    }

    pub fn volume_device(&self) -> Option<Rc<dyn vfs::vblk::VolumeDevice>> {
        match self {
            Self::SqliteCowfs(fs) => {
                Some(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(fs))))
            }
            Self::RawCowfs(fs) => Some(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(fs)))),
            Self::Vfat(_) => None,
        }
    }

    pub async fn commit(&self) -> vfs::Result<()> {
        match self {
            Self::SqliteCowfs(fs) => fs.commit_tx_group().await.map(|_| ()),
            Self::RawCowfs(fs) => fs.commit_tx_group().await.map(|_| ()),
            Self::Vfat(fs) => fs.flush_all().await,
        }
    }

    pub async fn close_clean(&self) -> vfs::Result<()> {
        match self {
            Self::SqliteCowfs(fs) => fs.close_clean().await,
            Self::RawCowfs(fs) => fs.close_clean().await,
            Self::Vfat(fs) => fs.close_clean().await,
        }
    }

    pub async fn abort_close(&self) -> vfs::Result<()> {
        match self {
            Self::SqliteCowfs(fs) => fs.abort_close().await,
            Self::RawCowfs(fs) => fs.abort_close().await,
            Self::Vfat(fs) => fs.close_clean().await,
        }
    }
}

/// Identity, mounted subvolume, pre-reap Merkle root digest, and exact attached [`vfs::MountId`]
/// of the verified Stage 1 `/sysroot` CowFS mount (`#134` R4-H17 / R5-H12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeVerifiedRoot {
    pub volume_id: String,
    pub snapshot: Option<String>,
    pub subvol: String,
    pub root_digest: cowtree::Digest,
    pub mount_id: vfs::MountId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingVerifiedRoot {
    volume_id: String,
    snapshot: Option<String>,
    subvol: String,
    root_digest: cowtree::Digest,
}

fn cowfs_volume_device_for_subvol<
    H: cowtree::HeadStore + 'static,
    P: cowtree::PackStore + 'static,
>(
    fs: Rc<CowFs<H, P>>,
    subvol: &str,
) -> CowFsVolumeDevice<H, P> {
    CowFsVolumeDevice::from_mounted_subvol(fs, subvol)
}

/// R7-H12 (#134): Build a read-only `MountedFs` subvolume view directly from an already-verified
/// Stage 1 snapshot `CowFs` handle without reopening by mutable snapshot name.
fn mount_verified_snapshot_subvol(
    verified_snap: &NativeCowFs,
    subvol: &str,
) -> vfs::Result<MountedFs> {
    if !verified_snap.has_subvol(subvol) {
        return Err(Errno::ENOENT);
    }
    let view = verified_snap.open_subvol_view(subvol)?;
    let root = view.root();
    let dev = Rc::new(cowfs_volume_device_for_subvol(
        Rc::clone(verified_snap),
        subvol,
    ));
    let backing = Rc::new(
        MountBacking::new(view, FsType::Cowfs)
            .with_ceilings(true, false)
            .with_volume_device(dev),
    );
    Ok(MountedFs {
        backing,
        root,
        root_in_fs: "/".to_string(),
    })
}

/// R7-H13 (#134): Open an independent read-only `CowFs` anchored to its own `RoPinGuard` for
/// signed read-only Stage 1 `/sysroot` reuse (Cases 3 & 3b) so subsequent uncommitted or
/// committed writes through an existing writable handle cannot mutate `/sysroot` before
/// `switch_root`.
#[allow(clippy::too_many_arguments)]
async fn open_pinned_ro_subvol_isolated(
    hs: &Rc<NativeSqliteHeadStore>,
    ps: &Rc<NativePackStore>,
    clk: &os_cowfs::CowFsClock,
    existing: &NativeCowFs,
    volume_id: &str,
    subvol: &str,
    root_pin_ctx: &NativeSysrootPinContext,
    mounts: &CowFsMountList,
) -> vfs::Result<MountedFs> {
    let expected_root = existing.current_head().root;
    let mut cfg = CowFsConfig::local_native(Rc::clone(clk)).with_subvol(subvol);
    if let Some(ctx) = existing.crypto() {
        cfg = cfg.with_crypto(ctx.clone());
    }
    let ro_fs = Rc::new(
        CowFs::open(
            Rc::clone(hs),
            Rc::clone(ps),
            VolumeId(volume_id.to_string()),
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await?,
    );
    let actual_root = ro_fs.current_head().root;
    if actual_root != expected_root {
        let _ = ro_fs.close_clean().await;
        return Err(Errno::EACCES);
    }
    if let Err(e) = root_pin_ctx.verify_if_acquiring(volume_id, None, subvol, &actual_root) {
        let _ = ro_fs.close_clean().await;
        return Err(e);
    }
    if root_pin_ctx.is_acquiring_sysroot()
        && let Err((errno, msg)) = verify_amutable_root_layout_errno(&ro_fs, volume_id).await
    {
        eprintln!("os-native: {msg}");
        let _ = ro_fs.close_clean().await;
        return Err(errno);
    }
    mounts.borrow_mut().push(Rc::clone(&ro_fs));
    let root = ro_fs.root();
    let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(&ro_fs), subvol));
    let backing = Rc::new(
        MountBacking::new(ro_fs as Rc<dyn Filesystem>, FsType::Cowfs)
            .with_ceilings(true, false)
            .with_volume_device(dev),
    );
    Ok(MountedFs {
        backing,
        root,
        root_in_fs: "/".to_string(),
    })
}

async fn mount_returning_id_seam(
    vfs: &Vfs,
    pid: u32,
    source: &str,
    target: &str,
    fstype: Option<&str>,
    flags: u64,
    data: Option<&str>,
) -> vfs::Result<vfs::MountId> {
    vfs.mount_returning_id(pid, source, target, fstype, flags, data)
        .await
}

fn cowfs_has_dirty_overlay_seam<H: cowtree::HeadStore, P: cowtree::PackStore>(
    fs: &CowFs<H, P>,
) -> bool {
    fs.has_dirty_overlay()
}

async fn move_mount_root_expected_seam(
    vfs: &Vfs,
    pid: u32,
    source: &str,
    target: &str,
    flags: u64,
    expected_root_source: Option<vfs::MountId>,
) -> vfs::Result<vfs::MountId> {
    vfs.move_mount_root_expected(pid, source, target, flags, expected_root_source)
        .await
}

/// Shared single-threaded Stage 1 `/sysroot` `os.cowfs.root.sha384` head-pin verification state
/// bridging `Call::Mount` target inspection and the async `FsType::Cowfs` system mounter
/// (`#134` R4-H17 / R5-H12).
#[derive(Clone, Default)]
pub(crate) struct NativeSysrootPinContext {
    expected_pin: Rc<RefCell<Option<cowtree::Digest>>>,
    verified_root: Rc<RefCell<Option<NativeVerifiedRoot>>>,
    acquiring_sysroot: Rc<Cell<bool>>,
    pending_verified: Rc<RefCell<Option<PendingVerifiedRoot>>>,
    /// R7-H12 (#134): Weak reference to the already-verified Stage 1 snapshot root handle so
    /// subsequent Stage 1 subvolume mounts (notably `early_init` mounting `/sysroot/home` via
    /// `snapshot:<vol>@<snap>`) derive views directly from the verified handle instead of
    /// reopening by mutable snapshot name.
    pending_snapshot_fs: WeakNativeCowFsCell,
    verified_snapshot_fs: WeakNativeCowFsCell,
}

pub(crate) struct SysrootAcquireGuard {
    acquiring_sysroot: Rc<Cell<bool>>,
    pending_verified: Rc<RefCell<Option<PendingVerifiedRoot>>>,
    pending_snapshot_fs: WeakNativeCowFsCell,
}

impl Drop for SysrootAcquireGuard {
    fn drop(&mut self) {
        self.acquiring_sysroot.set(false);
        *self.pending_verified.borrow_mut() = None;
        *self.pending_snapshot_fs.borrow_mut() = None;
    }
}

impl NativeSysrootPinContext {
    pub(crate) fn set_expected_pin(&self, pin: Option<cowtree::Digest>) {
        *self.expected_pin.borrow_mut() = pin;
    }

    pub(crate) fn has_expected_pin(&self) -> bool {
        self.expected_pin.borrow().is_some()
    }

    pub(crate) fn begin_acquire(&self, acquiring: bool) -> SysrootAcquireGuard {
        self.acquiring_sysroot.set(acquiring);
        *self.pending_verified.borrow_mut() = None;
        *self.pending_snapshot_fs.borrow_mut() = None;
        SysrootAcquireGuard {
            acquiring_sysroot: Rc::clone(&self.acquiring_sysroot),
            pending_verified: Rc::clone(&self.pending_verified),
            pending_snapshot_fs: Rc::clone(&self.pending_snapshot_fs),
        }
    }

    pub(crate) fn is_acquiring_sysroot(&self) -> bool {
        self.acquiring_sysroot.get()
    }

    pub(crate) fn verify_if_acquiring(
        &self,
        volume_id: &str,
        snapshot: Option<&str>,
        subvol: &str,
        actual_root: &cowtree::Digest,
    ) -> vfs::Result<()> {
        if !self.acquiring_sysroot.get() {
            return Ok(());
        }
        verify_native_cowfs_root_pin(actual_root, *self.expected_pin.borrow())?;
        *self.pending_snapshot_fs.borrow_mut() = None;
        *self.pending_verified.borrow_mut() = Some(PendingVerifiedRoot {
            volume_id: volume_id.to_string(),
            snapshot: snapshot.map(str::to_string),
            subvol: subvol.to_string(),
            root_digest: *actual_root,
        });
        Ok(())
    }

    pub(crate) fn set_pending_snapshot_fs(&self, fs: &NativeCowFs) {
        if self.acquiring_sysroot.get() {
            *self.pending_snapshot_fs.borrow_mut() = Some(Rc::downgrade(fs));
        }
    }

    pub(crate) fn clear_verified_snapshot_fs(&self) {
        *self.verified_snapshot_fs.borrow_mut() = None;
    }

    /// Return the already-verified Stage 1 snapshot root handle for `(volume_id, snapshot)` so
    /// subvolume mounts such as `/sysroot/home` never reopen a mutable snapshot name (`#134`
    /// R7-H12). Fails closed with `ESTALE` if the Stage 1 snapshot root was dropped before
    /// `switch_root`, and `EACCES` if an active signed pin no longer matches `verified_root`.
    pub(crate) fn verified_snapshot_for(
        &self,
        volume_id: &str,
        snapshot: &str,
    ) -> vfs::Result<Option<NativeCowFs>> {
        let verified = self.verified_root.borrow();
        let Some(vr) = verified.as_ref() else {
            return Ok(None);
        };
        if vr.volume_id != volume_id || vr.snapshot.as_deref() != Some(snapshot) {
            return Ok(None);
        }
        if let Some(expected) = *self.expected_pin.borrow()
            && vr.root_digest != expected
        {
            return Err(Errno::EACCES);
        }
        match self.verified_snapshot_fs.borrow().as_ref() {
            Some(weak) => weak.upgrade().map(Some).ok_or(Errno::ESTALE),
            None => Ok(None),
        }
    }

    /// Commit a verified Stage 1 `/sysroot` acquisition bound to the exact attached [`vfs::MountId`].
    /// Fails closed with `EACCES` when a signed pin is active and `pending_verified` is `None` or
    /// no longer matches the expected pin (`#134` R5-H12).
    pub(crate) fn commit_acquire(&self, mount_id: vfs::MountId) -> vfs::Result<()> {
        let expected = *self.expected_pin.borrow();
        let pending_snap = self.pending_snapshot_fs.borrow_mut().take();
        match self.pending_verified.borrow_mut().take() {
            Some(pending) => {
                verify_native_cowfs_root_pin(&pending.root_digest, expected)?;
                *self.verified_root.borrow_mut() = Some(NativeVerifiedRoot {
                    volume_id: pending.volume_id,
                    snapshot: pending.snapshot,
                    subvol: pending.subvol,
                    root_digest: pending.root_digest,
                    mount_id,
                });
                *self.verified_snapshot_fs.borrow_mut() = pending_snap;
                Ok(())
            }
            None if expected.is_some() => Err(Errno::EACCES),
            None => Ok(()),
        }
    }

    /// Return the exact verified Stage 1 `/sysroot` [`vfs::MountId`] matching the active signed
    /// head pin, or `None` if no matching `/sysroot` mount has been verified yet (`#134` R6-B1).
    pub(crate) fn expected_switch_root_mount_id(&self) -> Option<vfs::MountId> {
        let expected = (*self.expected_pin.borrow())?;
        self.verified_root
            .borrow()
            .as_ref()
            .filter(|vr| vr.root_digest == expected)
            .map(|vr| vr.mount_id)
    }

    /// Verify that the exact [`vfs::MountId`] being promoted to `/` by `switch_root` (`MS_MOVE`)
    /// is the verified Stage 1 `/sysroot` mount whenever a signed head pin is active (`#134` R5-H12).
    pub(crate) fn verify_switch_root_mount_id(&self, promoted_id: vfs::MountId) -> vfs::Result<()> {
        let Some(expected) = *self.expected_pin.borrow() else {
            return Ok(());
        };
        let verified = self.verified_root.borrow();
        match verified.as_ref() {
            Some(vr) if vr.mount_id == promoted_id && vr.root_digest == expected => Ok(()),
            _ => Err(Errno::EACCES),
        }
    }

    pub(crate) fn verified_root(&self) -> Option<NativeVerifiedRoot> {
        self.verified_root.borrow().clone()
    }
}

#[cfg(test)]
fn is_stage1_sysroot_mount_target(cwd: &str, target: &str) -> bool {
    let combined = if target.starts_with('/') {
        target.to_string()
    } else if cwd == "/" {
        format!("/{target}")
    } else {
        format!("{cwd}/{target}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.as_slice() == ["sysroot"]
}

/// Complete `!Send` kernel state owned exclusively by the single-threaded Kernel Actor.
pub struct KernelActor {
    pub instance_id: String,
    pub state_dir: PathBuf,
    pub release: Option<VerifiedReleaseBundle>,
    pub boot_profile: NativeBootProfile,
    pub vfs: Vfs,
    pub proc_table: Rc<RefCell<LocalProcessTable>>,
    pub accounts: LocalAccountStore,
    pub head_store: Rc<NativeSqliteHeadStore>,
    pub pack_store: Rc<NativePackStore>,
    pub cowfs_mounts: CowFsMountList,
    pub raw_cowfs_mounts: Rc<RefCell<Vec<NativeRawBlockCowFs>>>,
    pub dm_cowfs_mounts: Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>>,
    /// Detached dirty `DmCowFs` mounts whose final `MountBacking` dropped while uncommitted
    /// (e.g., `MNT_DETACH` lazy unmount or final FD close after lazy detach); drained via async
    /// `close_clean()` before releasing their `DmMountGuard` (`R4-H7` / `R5-H7`).
    pub detached_dm_cowfs_to_close: Rc<RefCell<Vec<DetachedDmCowFs>>>,
    #[cfg(test)]
    pub(crate) fail_detached_dm_close_clean: Cell<Option<Errno>>,
    pub root_cowfs: RootCowFsCell,
    /// Root filesystem handle when `/` is backed by a `dm-crypt` or raw GPT partition `CowFs`.
    pub root_block_fs: Rc<RefCell<Option<Rc<dyn Filesystem>>>>,
    /// Active Stage 0/1/2 ESP handle (SQLite `os-cowfs`, raw GPT `os-cowfs`, or FAT32 `vfat`).
    pub esp_volume: Rc<RefCell<Option<NativeEspVolume>>>,
    pub root_volume_uuid: Rc<RefCell<Option<String>>>,
    pub(crate) sysroot_pin_ctx: NativeSysrootPinContext,
    pub ext: crate::ext_ctl::NativeExtController,
    pub homed: crate::homed_ctl::NativeHomedController,
    pub boot_ctl: crate::boot_ctl::NativeBootCtlController,
    pub tpm_ctl: crate::tpm_ctl::NativeTpmCtlController,
    pub homed_sudo_timestamps: HashMap<(u32, u32), u64>,
    pub stage2_amutable_applied: bool,
    pub boot_volatile_mode: bool,
    pub stage1_extra_fs: Option<Rc<MemFs>>,
    pub dev_fs: Rc<DevTmpFs<NativeDevBackend>>,
    pub dev_pts: Rc<DevPtsFs<DefaultDeviceBackend>>,
    pub vblk: Rc<VblkRegistry>,
    pub loop_reg: LoopRegistry,
    pub gui_reg: Rc<GuiDeviceRegistry>,
    pub gui_caller: Rc<Cell<Option<u32>>>,
    pub _headless_gui: Rc<HeadlessHostAdapter>,
    pub gui_state: crate::gui_host::NativeGuiState,
    pub tun_reg: Rc<TunRegistry>,
    pub overlay: NativeOverlayRuntime,
    pub socks: UnixSocketTable,
    pub mount_host: MountHostServer,
    pub kubelet_host: crate::kubelet::KubeletHostServer,
    pub netd_host: crate::netd::NetdHostServer,
    pub export_bridge: NativeExportBridge,
    pub exportd_pids: HashSet<u32>,
    pub exportd_sha384: Option<String>,
    pub init_pids: HashSet<u32>,
    pub init_sha384: Option<String>,
    pub kubelet_pids: HashSet<u32>,
    pub kubelet_sha384: Option<String>,
    pub netd_pids: HashSet<u32>,
    pub netd_sha384: Option<String>,
    /// Digest-verified `/usr/bin/<name>` SHA-384 table for GUI services and built-in apps (`USER3-P1-01`).
    pub trusted_gui_digests: HashMap<String, String>,
    /// Digest-verified GUI image identity per live PID (e.g. `"desktop-shell"`, `"greeter"`,
    /// `"terminal"`, `"files"`, `"mounts"`, `"settings"`, `"sysmon"`, `"editor"`, `"preview"`,
    /// `"present-app"`).
    pub verified_gui_images: HashMap<u32, &'static str>,
    /// Supervised GUI unit image (`"desktop-shell"` or `"greeter"`) spawned by verified `init`.
    pub gui_unit_images: HashMap<u32, &'static str>,
    pub sig_ctrls: Rc<RefCell<HashMap<u32, Arc<SignalControl>>>>,
    pub cgroup_rt: Arc<NativeCgroupRuntime>,
    pub io_pace: Rc<NativeIoPaceControl>,
    pub rights_side_table: HashMap<u32, RightsFd>,
    pub next_rights_handle: u32,
    pub wake: Arc<WakeBus>,
    pub ptys: Arc<PtyTable>,
    pub clock: Rc<dyn Fn() -> Timespec>,
    pub concurrency: crate::io_uring_actor::NativeConcurrencyRuntime,
    pub closed: bool,
}

thread_local! {
    static NATIVE_LOCKED_BOOT_POLICIES: RefCell<HashMap<String, abi::boot::LockedBootPolicy>> =
        RefCell::new(HashMap::new());
}

impl Drop for KernelActor {
    fn drop(&mut self) {
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            map.borrow_mut().remove(&self.instance_id);
        });
    }
}
