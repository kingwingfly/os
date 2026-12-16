//! Single-threaded `tokio::LocalSet` Kernel Actor owning all `!Send` OS state (`Vfs`,
//! `CowFs<NativeSqliteHeadStore, NativePackStore>`, `LocalProcessTable`, `LocalAccountStore`,
//! `UnixSockTable`, `DevTmpFs`, `DevPtsFs`, `VblkRegistry`, `LoopRegistry`, `GuiDeviceRegistry`
//! with `HeadlessHostAdapter`, and `MountHostServer`).

use crate::accounts::{VfsAccountFs, random_salt, read_vfs_file_as_root};
use crate::dev_backend::{
    NativeDevBackend, build_native_dev_backend_with_vblk_and_dm, try_new_uuid_v4,
};
use crate::errno::wasi_filetype_from_mode;
use crate::export_host::{NativeExportBridge, NativeExportGrant};
use crate::kernel_rpc::{
    GuestFdEntry, GuestFdKind, HostInspect, KAnchor, KernelCmd, LoadedImage, OpenFileReply,
    PreparedFork, PreparedSpawn, ReaddirEntry, RightsFd, SockPollReply, SockRecvReply,
    SpawnProcessReq, WaitResult, WakeBus, ret_err, ret_ok,
};
use crate::mount_host::MountHostServer;
use crate::overlay::{NativeOverlayConfig, NativeOverlayRuntime};
use crate::pty::{PtyTable, ioctl as pty_ioctl};
use crate::release::{
    LocalFileBlobStore, VerifiedReleaseBundle, compose_system_image_entries, image_to_vfs_entries,
};
use crate::signals::SignalControl;
use abi::contract::{
    Durability, InstanceIdentity, WriterModel, cowfs_ioctl, dm_ioctl, fs_magic, loop_ioctl,
    mount_flags, unshare_flags,
};
use abi::overlay::{TUN_RDEV, tun_ioctl};
use abi::socket::{MSG_DONTWAIT, PeerCred, SOCK_STREAM};
use abi::{Call, Creds, Errno, Error, FdRef, ProcState, Target};
use cowtree::{COWFS_FORMAT_VERSION, HeadStore, VolumeId, WriterMode};
use os_core::permissions::Identity;
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice, open_archive_cowfs};
use os_gui_proto::gui_ioctl;
use os_image::{Image, Node};
use os_kernel::accounts::{LocalAccountStore, UseraddReq, UsermodReq};
use os_kernel::proc_table::{LocalCred, LocalProcessTable, ReexecSpec, SpawnSpec, WaitOutcome};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use vfs::cgroupfs::{CgroupBridge, CgroupDirInfo, CgroupFs};
use vfs::debugfs::new_debugfs;
use vfs::devfs::{DefaultDeviceBackend, DevPtsFs, DevTmpFs};
use vfs::dmcrypt::{DmCryptRegistry, DmNodeManager, is_dm_control_rdev, parse_dm_rdev};
use vfs::gui_headless::HeadlessHostAdapter;
use vfs::guidev::{GuiDevice, GuiDeviceRegistry};
use vfs::imagefs::ImageFs;
use vfs::loopdev::{LoopRegistry, is_loop_control_rdev, parse_loop_device_path, parse_loop_rdev};
use vfs::memfs::MemFs;
use vfs::mqueue::MqueueFs;
use vfs::procfs::{EmptyProcProvider, ProcFs, ProcMetaSnapshot};
use vfs::securityfs::new_securityfs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::tundev::{TunPolicy, TunRegistry};
use vfs::unix_sock::{InFlightFd, SockId, SockType, SocketInodeKey, UnixSocketTable};
use vfs::vblk::{
    CowfsMountOptions, VblkRegistry, is_cowfs_or_blk_ioctl, is_non_block_tree_source,
    parse_vblk_rdev,
};
use vfs::{
    Cred, DefaultFilesystemFactory, FileType, Filesystem, FsId, FsType, MountBacking, MountFlags,
    MountedFs, OpenOptions, RenameFlags, SeekFrom, SetAttr, StartAnchor, Timespec, Vfs, WriteAt,
    XattrFlags,
};

pub const HOST_LABEL: &str = "os-native";
pub const BOOT_PROFILE_PATH: &str = "/run/os/boot-profile.json";
pub const MOUNTED_ROOT_PATH: &str = "/run/os/root";
pub const BOOT_HEALTHY_PATH: &str = "/run/os/boot-healthy";
/// Offset applied to kernel fds returned by `abi::Call::Open` / `Call::OpenAt` so they never
/// collide with WASI guest fds (`0..1024`) when later passed to `Call::Ioctl` / `Call::Close`.
const SYS_KFD_OFFSET: u32 = 10_000;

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
type CowFsMountList = Rc<RefCell<Vec<NativeCowFs>>>;
type RootCowFsCell = Rc<RefCell<Option<NativeCowFs>>>;
type WeakNativeCowFsCell =
    Rc<RefCell<Option<std::rc::Weak<CowFs<NativeSqliteHeadStore, NativePackStore>>>>>;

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
fn mount_verified_snapshot_subvol(verified_snap: &NativeCowFs, subvol: &str) -> vfs::Result<MountedFs> {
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
    pub dm_cowfs_mounts: Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>>,
    /// Detached dirty `DmCowFs` mounts whose final `MountBacking` dropped while uncommitted
    /// (e.g., `MNT_DETACH` lazy unmount or final FD close after lazy detach); drained via async
    /// `close_clean()` before releasing their `DmMountGuard` (`R4-H7` / `R5-H7`).
    pub detached_dm_cowfs_to_close: Rc<RefCell<Vec<DetachedDmCowFs>>>,
    #[cfg(test)]
    pub(crate) fail_detached_dm_close_clean: Cell<Option<Errno>>,
    pub root_cowfs: RootCowFsCell,
    pub root_volume_uuid: Rc<RefCell<Option<String>>>,
    pub(crate) sysroot_pin_ctx: NativeSysrootPinContext,
    pub ext: crate::ext_ctl::NativeExtController,
    pub homed: crate::homed_ctl::NativeHomedController,
    pub boot_ctl: crate::boot_ctl::NativeBootCtlController,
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
    /// `"terminal"`, `"files"`, `"mounts"`, `"settings"`, `"editor"`, `"preview"`, `"present-app"`).
    pub verified_gui_images: HashMap<u32, &'static str>,
    /// Supervised GUI unit image (`"desktop-shell"` or `"greeter"`) spawned by verified `init`.
    pub gui_unit_images: HashMap<u32, &'static str>,
    pub sig_ctrls: HashMap<u32, Arc<SignalControl>>,
    pub rights_side_table: HashMap<u32, RightsFd>,
    pub next_rights_handle: u32,
    pub wake: Arc<WakeBus>,
    pub ptys: Arc<PtyTable>,
    pub clock: Rc<dyn Fn() -> Timespec>,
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

impl KernelActor {
    /// Return a clone of this actor's immutable Stage 1 [`abi::boot::LockedBootPolicy`] once locked.
    pub fn locked_boot_policy(&self) -> Option<abi::boot::LockedBootPolicy> {
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| map.borrow().get(&self.instance_id).cloned())
    }

    /// Write-once lock of this actor's [`abi::boot::LockedBootPolicy`]; rejects any second lock
    /// attempt with `Errno::EPERM`.
    pub fn lock_boot_policy(
        &self,
        policy: abi::boot::LockedBootPolicy,
    ) -> Result<(), abi::Error> {
        policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            let mut m = map.borrow_mut();
            if m.contains_key(&self.instance_id) {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    "boot policy is already locked",
                ));
            }
            m.insert(self.instance_id.clone(), policy);
            Ok(())
        })
    }

    /// Guarded `/proc/cmdline` setter: rejects any post-lock mutation with `Errno::EPERM`.
    pub fn try_set_cmdline(&self, cmdline: impl Into<String>) -> Result<(), abi::Error> {
        if self.locked_boot_policy().is_some() {
            return Err(abi::Error::because(
                Errno::EPERM,
                "cannot mutate /proc/cmdline after boot policy lock",
            ));
        }
        self.vfs.set_cmdline(cmdline);
        Ok(())
    }

    /// Clear the write-once boot policy lock strictly on reboot / rollback.
    pub fn reset_boot_policy_for_reboot(&self) {
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            map.borrow_mut().remove(&self.instance_id);
        });
    }

    /// Replace the active [`abi::boot::LockedBootPolicy`] strictly during a Stage 2 PID 1
    /// `systemd-soft-reboot` cutover, enforcing exact kernel (`uki_sha384`) and initrd
    /// (`initrd_sha384`) digest equality (`Errno::EXDEV` on mismatch).
    pub fn replace_boot_policy_for_soft_reboot(
        &self,
        new_policy: abi::boot::LockedBootPolicy,
    ) -> Result<(), abi::Error> {
        new_policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        NATIVE_LOCKED_BOOT_POLICIES.with(|map| {
            let mut m = map.borrow_mut();
            if let Some(prev) = m.get(&self.instance_id) {
                prev.check_soft_reboot_kernel_compat(
                    new_policy.uki_sha384(),
                    new_policy.initrd_sha384(),
                )
                .map_err(|e| abi::Error::because(Errno::EXDEV, e))?;
            }
            m.insert(self.instance_id.clone(), new_policy);
            Ok(())
        })
    }
}

fn canonical_gui_service_path(path: &str) -> Option<(&'static str, &'static str)> {
    let stripped = path.strip_suffix(".wasm").unwrap_or(path);
    let tail = stripped
        .strip_prefix("/usr/bin/")
        .or_else(|| stripped.strip_prefix("/bin/"))?;
    match tail {
        "compositor" => Some(("/usr/bin/compositor", "compositor")),
        "desktop-shell" => Some(("/usr/bin/desktop-shell", "desktop-shell")),
        "greeter" => Some(("/usr/bin/greeter", "greeter")),
        "gui-sample-doc" => Some(("/usr/bin/gui-sample-doc", "gui-sample-doc")),
        "terminal" => Some(("/usr/bin/terminal", "terminal")),
        "files" => Some(("/usr/bin/files", "files")),
        "mounts" => Some(("/usr/bin/mounts", "mounts")),
        "settings" => Some(("/usr/bin/settings", "settings")),
        "editor" => Some(("/usr/bin/editor", "editor")),
        "preview" => Some(("/usr/bin/preview", "preview")),
        "present-app" => Some(("/usr/bin/present-app", "present-app")),
        _ => None,
    }
}

fn extract_trusted_gui_digests(base: &os_image::Image) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for entry in &base.entries {
        if let Some((canonical, _)) = canonical_gui_service_path(&entry.path)
            && let Node::File { sha384, .. } = &entry.node
        {
            out.insert(canonical.to_string(), sha384.clone());
        }
    }
    out
}

fn verified_gui_service(
    resolved_path: &str,
    raw_sha384: &str,
    trusted: &HashMap<String, String>,
) -> Option<&'static str> {
    let (canonical, name) = canonical_gui_service_path(resolved_path)?;
    (trusted.get(canonical).map(String::as_str) == Some(raw_sha384)).then_some(name)
}

fn builtin_app_id_for_gui_service(service: &str) -> Option<&'static str> {
    match service {
        "terminal" => Some("terminal"),
        "files" => Some("files"),
        "mounts" => Some("mounts"),
        "settings" => Some("settings"),
        "editor" => Some("editor"),
        "preview" => Some("preview"),
        "present-app" => Some("present"),
        _ => None,
    }
}

fn compute_native_peer_grants(
    live: bool,
    unit_image: Option<&str>,
    builtin_app: Option<&str>,
    peer_uid: u32,
) -> os_gui_proto::PeerGrants {
    use os_gui_proto::{PeerGrants, SurfaceRole};
    if !live {
        return PeerGrants::default();
    }
    if unit_image == Some("desktop-shell") {
        return PeerGrants {
            roles: vec![
                SurfaceRole::Panel,
                SurfaceRole::Background,
                SurfaceRole::Launcher,
            ],
            allow_host_kind: true,
            builtin_app: None,
        };
    }
    if unit_image == Some("greeter") && peer_uid == 0 {
        return PeerGrants {
            roles: vec![SurfaceRole::Lock, SurfaceRole::Greeter],
            allow_host_kind: true,
            builtin_app: None,
        };
    }
    if let Some(app_id) = builtin_app {
        return PeerGrants {
            roles: Vec::new(),
            allow_host_kind: false,
            builtin_app: Some(app_id.to_string()),
        };
    }
    PeerGrants::default()
}

fn merge_root_spec(
    requested: NativeRootSpec,
    stored: NativeRootSpec,
    writer_override: Option<NativeWriterMode>,
) -> NativeRootSpec {
    match (requested, stored) {
        (
            NativeRootSpec::CowFs {
                volume_uuid,
                writer_mode,
            },
            NativeRootSpec::CowFs {
                volume_uuid: old_volume,
                writer_mode: old_mode,
            },
        ) => NativeRootSpec::CowFs {
            volume_uuid: volume_uuid.or(old_volume),
            writer_mode: writer_override.unwrap_or(if writer_mode != NativeWriterMode::default() {
                writer_mode
            } else {
                old_mode
            }),
        },
        (
            NativeRootSpec::CowFs {
                volume_uuid: None, ..
            },
            stored,
        ) if writer_override.is_none() => stored,
        (requested, _) => requested,
    }
}

fn load_boot_profile(
    state_dir: &Path,
    mut requested: NativeBootProfile,
    writer_override: Option<NativeWriterMode>,
) -> Result<NativeBootProfile, String> {
    let path = state_dir.join("boot-profile.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            abi::boot::boot_version_for_generation(requested.generation.as_deref())
                .map_err(|e| format!("invalid boot profile generation: {e}"))?;
            return Ok(requested);
        }
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let stored: NativeBootProfile =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    abi::boot::boot_version_for_generation(stored.generation.as_deref())
        .map_err(|e| format!("invalid generation in {}: {e}", path.display()))?;
    requested.root = merge_root_spec(requested.root, stored.root, writer_override);
    requested.recovery |= stored.recovery;
    requested.generation = stored.generation;
    Ok(requested)
}

fn persist_boot_profile(state_dir: &Path, profile: &NativeBootProfile) -> Result<(), Errno> {
    let bytes = serde_json::to_vec_pretty(profile).map_err(|_| Errno::EIO)?;
    crate::dev_backend::atomic_replace(&state_dir.join("boot-profile.json"), &bytes)
}

/// Read-only merged `/etc/{passwd,group,sudoers,hostname}` + dynamic `HomedRegistry` account view
/// used to evaluate `/etc/sudoers` for dynamic `systemd-homed` users (`R2-H9`).
struct MergedHomedAccountFs<'a> {
    inner: &'a VfsAccountFs,
    registry: &'a crate::homed_seam::HomedRegistry,
}

impl os_kernel::accounts::AccountFs for MergedHomedAccountFs<'_> {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, Error> {
        match path {
            os_kernel::accounts::PASSWD_PATH => {
                let static_bytes = match self.inner.read_file(path) {
                    Ok(b) => b,
                    Err(e) if e.errno == Errno::ENOENT => Vec::new(),
                    Err(e) => return Err(e),
                };
                let static_text = std::str::from_utf8(&static_bytes)
                    .map_err(|_| Error::because(Errno::EINVAL, "/etc/passwd is not valid UTF-8"))?;
                let dyn_text = self.registry.render_userdb_passwd();
                Ok(os_core::userdb::merge_passwd(static_text, &dyn_text).into_bytes())
            }
            os_kernel::accounts::GROUP_PATH => {
                let static_bytes = match self.inner.read_file(path) {
                    Ok(b) => b,
                    Err(e) if e.errno == Errno::ENOENT => Vec::new(),
                    Err(e) => return Err(e),
                };
                let static_text = std::str::from_utf8(&static_bytes)
                    .map_err(|_| Error::because(Errno::EINVAL, "/etc/group is not valid UTF-8"))?;
                let dyn_text = self.registry.render_userdb_group();
                Ok(os_core::userdb::merge_group(static_text, &dyn_text).into_bytes())
            }
            _ => self.inner.read_file(path),
        }
    }

    fn write_file(&mut self, _: &str, _: &[u8], _: u16, _: u32, _: u32) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn rename(&mut self, _: &str, _: &str) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn remove_file(&mut self, _: &str) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn exists(&self, path: &str) -> bool {
        matches!(
            path,
            os_kernel::accounts::PASSWD_PATH | os_kernel::accounts::GROUP_PATH
        ) || self.inner.exists(path)
    }

    fn mkdir_p(&mut self, _: &str, _: u16, _: u32, _: u32) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn remove_dir_all(&mut self, _: &str) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }

    fn validate_removable_home(&self, _: &str, _: u32) -> Result<(), Error> {
        Err(Error::new(Errno::EROFS))
    }
}

struct NativeCgroupBridge {
    proc_table: Rc<RefCell<LocalProcessTable>>,
}

impl CgroupBridge for NativeCgroupBridge {
    fn stat_cgroup(&self, path: &str) -> vfs::Result<CgroupDirInfo> {
        let tbl = self.proc_table.borrow();
        let snap = tbl.cgroup_snapshot(path).map_err(|e| e.errno)?;
        Ok(CgroupDirInfo {
            path: snap.path,
            owner_uid: snap.owner_uid,
            controllers: snap.controllers,
            pids_current: snap.pids_current,
            pids_max: snap.pids_max,
            memory_current: snap.memory_current,
            memory_max: snap.memory_max,
            io_max: snap.io_max,
            cpu_max: snap.cpu_max,
            cpu_weight: snap.cpu_weight,
            frozen: snap.frozen,
            devices_allow: snap.devices_allow,
            devices_deny: snap.devices_deny,
            direct_pids: snap.direct_pids,
            subtree_populated: snap.subtree_populated,
        })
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

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_remove(&cred.identity, path)
            .map_err(|e| e.errno)
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_set(&cred.identity, path, key, value, now_secs())
            .map(|_| ())
            .map_err(|e| e.errno)
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> vfs::Result<()> {
        self.proc_table
            .borrow_mut()
            .cgroup_attach(&cred.identity, pid, path)
            .map_err(|e| e.errno)
    }
}

async fn populate_stage1_tmpfs(
    fs: &MemFs,
    initramfs: &Image,
    blobs: &LocalFileBlobStore,
) -> vfs::Result<()> {
    populate_tmpfs_from_image(fs, initramfs, blobs, false).await
}

async fn populate_ephemeral_root_tmpfs(
    fs: &MemFs,
    root_tpl: &Image,
    blobs: &LocalFileBlobStore,
) -> vfs::Result<()> {
    populate_tmpfs_from_image(fs, root_tpl, blobs, true).await?;
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    let ensure_mem_dir = async |parts: &[&str], mode: u16| -> vfs::Result<abi::fs::Handle> {
        let mut cur = fs.root();
        for (idx, seg) in parts.iter().enumerate() {
            let m = if idx + 1 == parts.len() { mode } else { 0o755 };
            cur = match fs.lookup(&root_cred, &cur, seg).await {
                Ok(e) => e.handle,
                Err(Errno::ENOENT) => fs.mkdir(&root_cred, &cur, seg, m).await?.handle,
                Err(e) => return Err(e),
            };
        }
        Ok(cur)
    };
    let write_mem_file = async |dir_parts: &[&str], name: &str, data: &[u8], mode: u16| -> vfs::Result<()> {
        let dir_h = ensure_mem_dir(dir_parts, 0o755).await?;
        let _ = fs.unlink(&root_cred, &dir_h, name).await;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        let (ent, open) = fs.create(&root_cred, &dir_h, name, mode, &opts).await?;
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
            &ent.handle,
            &SetAttr {
                mode: Some(mode),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
        )
        .await?;
        Ok(())
    };

    for (parts, mode) in [
        (&[".extra", "sysext"][..], 0o755u16),
        (&[".extra", "confext"][..], 0o755u16),
        (&["etc", "os", "homed-keys"][..], 0o755u16),
        (&["etc", "os-trust"][..], 0o755u16),
        (&["usr", "lib"][..], 0o755u16),
        (&["opt", "private"][..], 0o755u16),
        (&["var", "lib", "extensions"][..], 0o755u16),
        (&["var", "lib", "confexts"][..], 0o755u16),
        (&["var", "lib", "os", "services"][..], 0o755u16),
        (&["var", "tmp"][..], 0o1777u16),
    ] {
        let _ = ensure_mem_dir(parts, mode).await;
    }

    write_mem_file(&["etc"], "passwd", AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(), 0o644).await?;
    write_mem_file(&["etc"], "group", AMUTABLE_ROOT_ONLY_GROUP.as_bytes(), 0o644).await?;
    write_mem_file(&["etc"], "shadow", AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(), 0o600).await?;
    write_mem_file(&["etc"], "sudoers", AMUTABLE_DEFAULT_SUDOERS.as_bytes(), 0o440).await?;
    let os_rel = crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes();
    write_mem_file(&["etc"], "os-release", os_rel, 0o644).await?;
    write_mem_file(&["usr", "lib"], "os-release", os_rel, 0o644).await?;
    Ok(())
}

async fn populate_tmpfs_from_image(
    fs: &MemFs,
    initramfs: &Image,
    blobs: &LocalFileBlobStore,
    skip_legacy_user_home: bool,
) -> vfs::Result<()> {
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());

    for entry in &initramfs.entries {
        if entry.path == "/"
            || entry.path.starts_with("/usr/")
            || (skip_legacy_user_home
                && (entry.path == "/home/user" || entry.path.starts_with("/home/user/")))
        {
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
                let data = blobs.read_verified_whole(sha384, *size, *chunk_size, chunks)?;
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

    let root_h = fs.root();
    for (name, mode) in [
        ("boot", 0o755),
        (".extra", 0o755),
        ("proc", 0o555),
        ("dev", 0o755),
        ("run", 0o755),
        ("sysroot", 0o755),
        ("usr", 0o755),
        ("opt", 0o755),
        ("var", 0o755),
        ("home", 0o755),
        ("root", 0o700),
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

const AMUTABLE_ROOT_ONLY_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

const AMUTABLE_ROOT_ONLY_GROUP: &str = "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
";

const AMUTABLE_ROOT_ONLY_SHADOW: &str = "\
root::0:0:99999:7:::
exportd:*:0:0:99999:7:::
nobody:*:0:0:99999:7:::
";

const AMUTABLE_DEFAULT_SUDOERS: &str = "\
root ALL=(ALL:ALL) ALL
%wheel ALL=(ALL:ALL) ALL
";

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Compute a deterministic SHA-384 digest over the entire base `/etc` tree stored inside `fs`
/// (paths, entry types, modes, uid/gid, file contents, and symlink targets in sorted order),
/// matching `client-kernel/src/cowfs_bridge.rs::compute_canonical_etc_sha384` byte-for-byte
/// with bounded recursion depth and entry count (`H19` / `L14`).
pub(crate) async fn compute_cowfs_etc_sha384<F: Filesystem + ?Sized>(
    fs: &F,
) -> vfs::Result<String> {
    use sha2::{Digest as _, Sha384};
    let cred = Cred::root();
    let etc_h = match fs.lookup(&cred, &fs.root(), "etc").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => {
            let mut h = Sha384::new();
            h.update(b"os.amutable.etc.v1\0empty\0");
            return Ok(os_image::hex(&h.finalize()));
        }
        Err(e) => return Err(e),
    };
    let mut hasher = Sha384::new();
    hasher.update(b"os.amutable.etc.v1\0");
    let mut stack: Vec<(String, abi::fs::Handle, usize)> = vec![("/etc".to_string(), etc_h, 0)];
    let mut visited = 0usize;
    while let Some((dir_path, dir_h, depth)) = stack.pop() {
        if depth > 64 {
            return Err(Errno::ELOOP);
        }
        let mut entries = fs.read_dir(&cred, &dir_h).await?;
        entries.retain(|d| d.name != "." && d.name != "..");
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut subdirs = Vec::new();
        for de in entries {
            visited += 1;
            if visited > 65_536 {
                return Err(Errno::EFBIG);
            }
            let child_path = format!("{dir_path}/{}", de.name);
            let child = fs.lookup(&cred, &dir_h, &de.name).await?;
            let m = &child.metadata;
            hasher.update((child_path.len() as u32).to_be_bytes());
            hasher.update(child_path.as_bytes());
            hasher.update(m.mode.to_be_bytes());
            hasher.update(m.uid.to_be_bytes());
            hasher.update(m.gid.to_be_bytes());
            match m.file_type {
                FileType::Dir => {
                    hasher.update(b"D");
                    subdirs.push((child_path, child.handle, depth + 1));
                }
                FileType::File => {
                    hasher.update(b"F");
                    hasher.update(m.size.to_be_bytes());
                    let mut ro = OpenOptions::new();
                    ro.read(true);
                    let open = fs.open(&cred, &child.handle, &ro).await?;
                    let mut off = 0u64;
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        let n = match fs.read_at(&open, &mut buf, off).await {
                            Ok(n) => n,
                            Err(e) => {
                                let _ = fs.release(&open).await;
                                return Err(e);
                            }
                        };
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        off += n as u64;
                    }
                    let _ = fs.release(&open).await;
                }
                FileType::Symlink => {
                    hasher.update(b"L");
                    let target = fs.read_link(&cred, &child.handle).await?;
                    hasher.update((target.len() as u32).to_be_bytes());
                    hasher.update(target.as_bytes());
                }
                FileType::CharDevice => {
                    hasher.update(b"C");
                    let rdev = m.rdev.as_deref().unwrap_or("");
                    hasher.update((rdev.len() as u32).to_be_bytes());
                    hasher.update(rdev.as_bytes());
                }
                FileType::Socket => hasher.update(b"S"),
                FileType::Fifo => hasher.update(b"P"),
            }
        }
        // Push subdirs in reverse so lexicographically earliest subdir pops first.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(os_image::hex(&hasher.finalize()))
}

async fn ensure_subvol_dir_tree(
    view: &Rc<dyn Filesystem>,
    rel_parts: &[&str],
    leaf_mode: u16,
) -> vfs::Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut cur = view.root();
    for (idx, seg) in rel_parts.iter().enumerate() {
        let mode = if idx + 1 == rel_parts.len() {
            leaf_mode
        } else {
            0o755
        };
        cur = match view.lookup(&cred, &cur, seg).await {
            Ok(e) => e.handle,
            Err(Errno::ENOENT) => view.mkdir(&cred, &cur, seg, mode).await?.handle,
            Err(e) => return Err(e),
        };
    }
    Ok(())
}

/// Fail-closed check asserting any mounted root [`Filesystem`] view (including subvolume views
/// reused during `/sysroot` acquisition) carries `trusted.cowfs.layout_version = "amutable-v1"`
/// AND a matching `trusted.cowfs.etc_sha384` verified in constant time (`H19`).
pub(crate) async fn verify_amutable_root_fs_errno(
    fs: &dyn Filesystem,
    volume_uuid: &str,
) -> Result<(), (Errno, String)> {
    let cred = Cred::root();
    let root = fs.root();
    let found = match fs
        .getxattr(&cred, &root, os_cowfs::XATTR_COWFS_LAYOUT_VERSION)
        .await
    {
        Ok(raw) => Some(String::from_utf8(raw).map_err(|_| {
            (
                Errno::EPROTONOSUPPORT,
                format!(
                    "amutable_legacy_etc_reset_required: non-UTF-8 layout_version on '{volume_uuid}'"
                ),
            )
        })?),
        Err(Errno::ENODATA | Errno::EOPNOTSUPP) => None,
        Err(e) => {
            return Err((
                Errno::EIO,
                format!("read trusted.cowfs.layout_version on {volume_uuid}: {e:?}"),
            ));
        }
    };
    if found.as_deref() != Some(os_cowfs::AMUTABLE_LAYOUT_VERSION) {
        return Err((
            Errno::EPROTONOSUPPORT,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' lacks \
                 trusted.cowfs.layout_version=\"{}\" (found {:?})",
                os_cowfs::AMUTABLE_LAYOUT_VERSION,
                found
            ),
        ));
    }
    let stamped_etc = match fs.getxattr(&cred, &root, os_cowfs::XATTR_COWFS_ETC_SHA384).await {
        Ok(raw) => Some(String::from_utf8(raw).map_err(|_| {
            (
                Errno::EACCES,
                format!(
                    "amutable_legacy_etc_reset_required: non-UTF-8 trusted.cowfs.etc_sha384 on '{volume_uuid}'"
                ),
            )
        })?),
        Err(Errno::ENODATA | Errno::EOPNOTSUPP) => None,
        Err(e) => {
            return Err((
                Errno::EACCES,
                format!("read trusted.cowfs.etc_sha384 on {volume_uuid}: {e:?}"),
            ));
        }
    };
    let Some(expected_hex) = stamped_etc else {
        return Err((
            Errno::EACCES,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' missing trusted.cowfs.etc_sha384"
            ),
        ));
    };
    if !abi::boot::is_lower_hex_sha384(&expected_hex) {
        return Err((
            Errno::EACCES,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' has invalid trusted.cowfs.etc_sha384"
            ),
        ));
    }
    let actual_hex = compute_cowfs_etc_sha384(fs).await.map_err(|e| {
        (
            Errno::EACCES,
            format!("compute /etc SHA-384 on {volume_uuid}: {e:?}"),
        )
    })?;
    if !ct_eq_bytes(actual_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err((
            Errno::EACCES,
            format!(
                "amutable_legacy_etc_reset_required: root volume '{volume_uuid}' /etc SHA-384 mismatch against trusted.cowfs.etc_sha384"
            ),
        ));
    }
    Ok(())
}

/// Fail-closed check asserting an existing native root `CowFs` carries
/// `trusted.cowfs.layout_version = "amutable-v1"` AND a matching `trusted.cowfs.etc_sha384`
/// verified in constant time against [`compute_cowfs_etc_sha384`] (`H19`).
pub(crate) async fn verify_amutable_root_layout_errno<
    H: os_cowfs::HeadStore + 'static,
    P: os_cowfs::PackStore + 'static,
>(
    fs: &CowFs<H, P>,
    volume_uuid: &str,
) -> Result<(), (Errno, String)> {
    verify_amutable_root_fs_errno(fs, volume_uuid).await
}

/// Fail-closed check asserting an existing native root `CowFs` carries
/// `trusted.cowfs.layout_version = "amutable-v1"` and matching `trusted.cowfs.etc_sha384` (`H19`).
#[cfg(test)]
pub(crate) async fn verify_amutable_root_layout<
    H: os_cowfs::HeadStore + 'static,
    P: os_cowfs::PackStore + 'static,
>(
    fs: &CowFs<H, P>,
    volume_uuid: &str,
) -> Result<(), String> {
    verify_amutable_root_layout_errno(fs, volume_uuid)
        .await
        .map_err(|(_errno, msg)| msg)
}

/// Detached dirty `DmCowFs` + its `DmMountGuard` awaiting async `close_clean()` (`R4-H7`).
pub type DetachedDmCowFs = (crate::homed_ctl::DmCowFs, Box<dyn std::any::Any>);

/// Wrap a mounted `dm-crypt` `CowFs` in a [`MountBacking`] tracked by `dm_mounts` so
/// periodic flushes and shutdown commit it while mounted, AND on release either drop it
/// immediately when clean (`R3-M8`) or queue `(DmCowFs, dm_guard)` into `detached_to_close`
/// when dirty (e.g., `MNT_DETACH` skipped `sync_fs`, or writes occurred on an open FD after lazy
/// detach) so `drain_detached_dm_cowfs_to_close()` ALWAYS commits/closes it before dropping
/// (`R4-H7`).
fn build_dm_cowfs_mount_backing<G: 'static>(
    dm_mounts: &Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>>,
    detached_to_close: &Rc<RefCell<Vec<DetachedDmCowFs>>>,
    fs: crate::homed_ctl::DmCowFs,
    ro: bool,
    dm_guard: G,
) -> Rc<MountBacking> {
    let fs_weak = Rc::downgrade(&fs);
    let dm_mounts_release = Rc::clone(dm_mounts);
    let detached_release = Rc::clone(detached_to_close);
    dm_mounts.borrow_mut().push(Rc::clone(&fs));
    Rc::new(
        MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
            .with_ceilings(ro, false)
            .with_on_release(move || {
                let mut removed: Vec<_> = {
                    let mut list = dm_mounts_release.borrow_mut();
                    let mut dropped = Vec::new();
                    let mut i = 0;
                    while i < list.len() {
                        if Rc::as_ptr(&list[i]) == fs_weak.as_ptr() {
                            dropped.push(list.swap_remove(i));
                        } else {
                            i += 1;
                        }
                    }
                    dropped
                };
                if !ro
                    && let Some(dirty_fs) = removed.pop()
                    && dirty_fs.has_dirty_overlay()
                {
                    drop(removed);
                    detached_release
                        .borrow_mut()
                        .push((dirty_fs, Box::new(dm_guard)));
                } else {
                    drop(removed);
                    drop(dm_guard);
                }
            }),
    )
}

/// Normalize an absolute `/etc/fstab` mountpoint target (`//mnt/`, `/mnt/.` -> `/mnt`), returning
/// `None` for non-absolute or traversal (`..`) paths.
pub(crate) fn normalize_fstab_mount_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

/// Discover DPS volume roles (`trusted.cowfs.role`: `var`, `home`, `usr`) across all formatted
/// non-ESP, non-root `CowFs` volumes in `head_store`, ignoring any role explicitly overridden in
/// `/etc/fstab` or `/etc/crypttab` and failing closed on ambiguous duplicate roles (`#135`).
pub(crate) async fn discover_native_dps_roles(
    head_store: &Rc<NativeSqliteHeadStore>,
    pack_store: &Rc<NativePackStore>,
    clock: &Rc<dyn Fn() -> Timespec>,
    exclude_root_uuid: Option<&str>,
    overridden_roles: &BTreeSet<abi::volume::VolumeRole>,
) -> Result<BTreeMap<abi::volume::VolumeRole, String>, String> {
    let volumes = head_store
        .list_volumes()
        .await
        .map_err(|e| format!("DPS list_volumes: {e:?}"))?;
    let mut found: BTreeMap<abi::volume::VolumeRole, String> = BTreeMap::new();
    let mut sorted_ids: Vec<String> = volumes.into_iter().map(|h| h.volume.0).collect();
    sorted_ids.sort();
    for vol_id in sorted_ids {
        if vol_id == abi::boot::ESP_VOLUME_ID
            || exclude_root_uuid.is_some_and(|r| r == vol_id)
        {
            continue;
        }
        let cfg = CowFsConfig::local_native(Rc::clone(clock));
        let Ok(ro_fs) = CowFs::open(
            Rc::clone(head_store),
            Rc::clone(pack_store),
            VolumeId(vol_id.clone()),
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        else {
            continue;
        };
        let role_res = ro_fs.volume_role().await;
        let _ = ro_fs.close_clean().await;
        let Some(role_str) = role_res.map_err(|e| format!("DPS role xattr on {vol_id}: {e:?}"))?
        else {
            continue;
        };
        let Some(role) = abi::volume::VolumeRole::parse(&role_str) else {
            return Err(format!("invalid DPS volume role '{role_str}' on {vol_id}"));
        };
        if !matches!(
            role,
            abi::volume::VolumeRole::Var
                | abi::volume::VolumeRole::Home
                | abi::volume::VolumeRole::Usr
        ) {
            continue;
        }
        if overridden_roles.contains(&role) {
            continue;
        }
        if let Some(prev) = found.insert(role, vol_id.clone()) {
            return Err(format!(
                "ambiguous duplicate DPS volume role '{role}': volumes '{prev}' and '{vol_id}'"
            ));
        }
    }
    Ok(found)
}

async fn seed_root_template_cowfs(
    fs: &Rc<CowFs<NativeSqliteHeadStore, NativePackStore>>,
    template: &Image,
    blobs: &LocalFileBlobStore,
    volume_uuid: &str,
) -> vfs::Result<()> {
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());

    for entry in &template.entries {
        if entry.path == "/"
            || entry.path == "/home/user"
            || entry.path.starts_with("/home/user/")
        {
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
                let data = blobs.read_verified_whole(sha384, *size, *chunk_size, chunks)?;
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

    // Ensure merged-`/usr` compatibility symlinks exist on the local cowfs root so `/bin/sh` etc.
    // work immediately after `switch_root` once Release v2 `/usr` is mounted.
    let root_h = fs.root();
    for (name, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
    ] {
        if fs.lookup(&root_cred, &root_h, name).await.is_err() {
            let _ = fs.symlink(&root_cred, &root_h, name, target).await;
        }
    }

    // Ensure Amutable Phase 4 (#135) directories exist on fresh native roots.
    for (parts, mode) in [
        (&["boot"][..], 0o755u16),
        (&[".extra"][..], 0o755u16),
        (&[".extra", "sysext"][..], 0o755u16),
        (&[".extra", "confext"][..], 0o755u16),
        (&[".extra", "credentials"][..], 0o700u16),
        (&["etc"][..], 0o755u16),
        (&["etc", "cryptsetup-keys.d"][..], 0o700u16),
        (&["etc", "os"][..], 0o755u16),
        (&["etc", "os", "homed-keys"][..], 0o755u16),
        (&["etc", "os-trust"][..], 0o755u16),
        (&["usr"][..], 0o755u16),
        (&["usr", "lib"][..], 0o755u16),
        (&["usr", "lib", "repart.d"][..], 0o755u16),
        (&["usr", "lib", "sysupdate.d"][..], 0o755u16),
        (&["opt"][..], 0o755u16),
        (&["opt", "private"][..], 0o755u16),
        (&["home"][..], 0o755u16),
        (&["root"][..], 0o700u16),
        (&["var"][..], 0o755u16),
        (&["var", "lib"][..], 0o755u16),
        (&["var", "lib", "extensions"][..], 0o755u16),
        (&["var", "lib", "confexts"][..], 0o755u16),
        (&["var", "lib", "os"][..], 0o755u16),
        (&["var", "lib", "os", "services"][..], 0o755u16),
        (&["mnt"][..], 0o755u16),
        (&["mnt", "public"][..], 0o755u16),
        (&["mnt", "sysroots"][..], 0o755u16),
    ] {
        let _ = native_cowfs_ensure_dir(fs, parts, mode).await;
    }

    // Seed clean root-only local accounts (NO `user:1000`, passwordless `root::0:0:99999:7:::`)
    // and unified `/etc/os-release` + `/usr/lib/os-release` (`ID="os"`, `VERSION_ID="3"`).
    native_cowfs_write_file(
        fs,
        &["etc"],
        "passwd",
        AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(),
        0o644,
    )
    .await?;
    native_cowfs_write_file(
        fs,
        &["etc"],
        "group",
        AMUTABLE_ROOT_ONLY_GROUP.as_bytes(),
        0o644,
    )
    .await?;
    native_cowfs_write_file(
        fs,
        &["etc"],
        "shadow",
        AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(),
        0o600,
    )
    .await?;
    if let Ok(etc_h) = native_cowfs_ensure_dir(fs, &["etc"], 0o755).await {
        if fs.lookup(&root_cred, &etc_h, "sudoers").await.is_err() {
            native_cowfs_write_file(
                fs,
                &["etc"],
                "sudoers",
                AMUTABLE_DEFAULT_SUDOERS.as_bytes(),
                0o440,
            )
            .await?;
        }
        if fs.lookup(&root_cred, &etc_h, "fstab").await.is_err() {
            let fstab = abi::boot::default_fstab(Some(volume_uuid));
            native_cowfs_write_file(fs, &["etc"], "fstab", fstab.as_bytes(), 0o644).await?;
        }
        if fs.lookup(&root_cred, &etc_h, "crypttab").await.is_err() {
            let crypttab = abi::boot::default_crypttab();
            native_cowfs_write_file(fs, &["etc"], "crypttab", crypttab.as_bytes(), 0o600).await?;
        }
    }
    let os_rel = crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes();
    native_cowfs_write_file(fs, &["etc"], "os-release", os_rel, 0o644).await?;
    native_cowfs_write_file(fs, &["usr", "lib"], "os-release", os_rel, 0o644).await?;

    // Stamp `trusted.cowfs.layout_version = "amutable-v1"`, `trusted.cowfs.etc_sha384`, and
    // `trusted.cowfs.role = "root"` on `ROOT_INO` before committing!
    let etc_sha384 = compute_cowfs_etc_sha384(fs.as_ref()).await?;
    fs.set_layout_version(os_cowfs::AMUTABLE_LAYOUT_VERSION)
        .await?;
    fs.set_etc_sha384(&etc_sha384).await?;
    fs.set_volume_role("root").await?;
    fs.commit_tx_group().await?;

    // Provision companion writable subvolumes (`@var`, `@home`, `@root`) so `/var`, `/home`, and
    // `/root` remain persistently writable while `/` (`@`), `/usr`, `/opt`, and `/etc` stay RO.
    for (subvol, mode) in [("@var", 0o755u16), ("@home", 0o755u16), ("@root", 0o700u16)] {
        if !fs.has_subvol(subvol) {
            fs.create_subvol(subvol, mode).await?;
        }
    }
    if let Ok(var_view) = fs.open_subvol_view("@var") {
        for parts in [
            &["lib"][..],
            &["lib", "extensions"][..],
            &["lib", "confexts"][..],
            &["lib", "os"][..],
            &["lib", "os", "services"][..],
            &["tmp"][..],
            &["log"][..],
        ] {
            let leaf_mode = if parts == ["tmp"] { 0o1777 } else { 0o755 };
            let _ = ensure_subvol_dir_tree(&var_view, parts, leaf_mode).await;
        }
    }

    fs.commit_tx_group().await.map(|_| ())
}

async fn native_cowfs_ensure_dir(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    rel_parts: &[&str],
    leaf_mode: u16,
) -> vfs::Result<abi::fs::Handle> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut dir = fs.root();
    for (idx, seg) in rel_parts.iter().enumerate() {
        let mode = if idx + 1 == rel_parts.len() {
            leaf_mode
        } else {
            0o755
        };
        match fs.lookup(&cred, &dir, seg).await {
            Ok(e) => dir = e.handle,
            Err(Errno::ENOENT) => {
                let e = fs.mkdir(&cred, &dir, seg, mode).await?;
                dir = e.handle;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

async fn native_cowfs_read_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    rel_parts: &[&str],
) -> vfs::Result<Vec<u8>> {
    let cred = Cred::root();
    let mut cur = fs.root();
    for seg in rel_parts {
        let e = fs.lookup(&cred, &cur, seg).await?;
        cur = e.handle;
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open = fs.open(&cred, &cur, &ro).await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = match fs.read_at(&open, &mut buf, off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = fs.release(&open).await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        const NATIVE_MAX_BOOT_FILE_BYTES: usize = 4 * 1024 * 1024;
        if out.len().saturating_add(n) > NATIVE_MAX_BOOT_FILE_BYTES {
            let _ = fs.release(&open).await;
            return Err(Errno::EFBIG);
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    let _ = fs.release(&open).await;
    Ok(out)
}

async fn native_cowfs_write_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    parent_parts: &[&str],
    name: &str,
    bytes: &[u8],
    mode: u16,
) -> vfs::Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let dir = native_cowfs_ensure_dir(fs, parent_parts, 0o755).await?;
    let tmp = format!(".boot-{}.tmp", try_new_uuid_v4()?);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).create_new(true);
    let (_, open) = fs.create(&cred, &dir, &tmp, mode, &opts).await?;
    let write_res = async {
        let mut off = 0usize;
        while off < bytes.len() {
            let w = fs
                .write_at(&open, &bytes[off..], WriteAt::Offset(off as u64))
                .await?;
            if w.len == 0 {
                return Err(Errno::EIO);
            }
            off += w.len;
        }
        Ok(())
    }
    .await;
    let release_res = fs.release(&open).await;
    let final_res = match write_res.and(release_res) {
        Ok(()) => {
            fs.rename(&cred, &dir, &tmp, &dir, name, abi::fs::RenameFlags::empty())
                .await
        }
        Err(e) => Err(e),
    };
    if final_res.is_err() {
        let _ = fs.unlink(&cred, &dir, &tmp).await;
    }
    final_res
}

async fn native_cowfs_unlink_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    parent_parts: &[&str],
    name: &str,
) -> vfs::Result<()> {
    let cred = Cred::root();
    let mut dir = fs.root();
    for seg in parent_parts {
        let e = fs.lookup(&cred, &dir, seg).await?;
        dir = e.handle;
    }
    fs.unlink(&cred, &dir, name).await
}

#[derive(Clone, Copy)]
struct NativeEspReleaseBinding<'a> {
    kernel_descriptor_sha384: &'a str,
    client_kernel_sha384: &'a str,
    initramfs_sha384: &'a str,
    initramfs_descriptor_sha384: Option<&'a str>,
    root_template_sha384: Option<&'a str>,
    release_seq: Option<u64>,
}

#[derive(Clone, Copy)]
struct AuthenticatedNativeEspUpgrade<'a> {
    kernel_raw: &'a [u8],
    kernel_sig: &'a [u8],
    initramfs_raw: &'a [u8],
    initramfs_sig: &'a [u8],
}

#[derive(Clone, Copy, Default)]
struct NativeEspSeed<'a> {
    signed_kernel: Option<(&'a [u8], &'a [u8])>,
    signed_initramfs: Option<(&'a [u8], &'a [u8])>,
    /// Verified F3 upgrade proof: ONLY populated after both `(kernel_raw, kernel_sig)` and
    /// `(initramfs_raw, initramfs_sig)` were verified under `os.kernel.v3` against `trust` AND
    /// matched `release_binding`.
    authenticated_upgrade: Option<AuthenticatedNativeEspUpgrade<'a>>,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn open_or_create_native_esp(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    default_local_uuid: Option<&str>,
    version: &str,
    clock: Rc<dyn Fn() -> Timespec>,
    seed: NativeEspSeed<'_>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> vfs::Result<(NativeCowFs, bool)> {
    open_or_create_native_esp_with_mode(
        head_store,
        pack_store,
        default_local_uuid,
        version,
        clock,
        seed,
        release_binding,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn open_or_create_native_esp_with_mode(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    default_local_uuid: Option<&str>,
    version: &str,
    clock: Rc<dyn Fn() -> Timespec>,
    seed: NativeEspSeed<'_>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    prefer_ro: bool,
) -> vfs::Result<(NativeCowFs, bool)> {
    let vol_id = VolumeId(abi::boot::ESP_VOLUME_ID.to_string());
    let cfg = CowFsConfig::local_native(Rc::clone(&clock));
    let open = |mode| {
        CowFs::open(
            Rc::clone(&head_store),
            Rc::clone(&pack_store),
            vol_id.clone(),
            mode,
            cfg.clone(),
        )
    };
    // Under `systemd.volatile=yes` (`prefer_ro`), open an already-seeded ESP strictly `ReadOnly`
    // without acquiring a write lease or triggering upgrades (`H4`).
    if prefer_ro
        && let Ok(ro_fs) = open(CowFsOpenMode::ReadOnly).await
    {
        let head = ro_fs.current_head();
        if head.epoch > 0 || head.modified {
            return Ok((Rc::new(ro_fs), true));
        }
        let _ = ro_fs.abort_close().await;
    }
    let rw = CowFsOpenMode::ReadWrite(WriterMode::Exclusive);
    let result = match open(rw.clone()).await {
        Err(Errno::ENOENT) => {
            match CowFs::format_volume_with_role(
                &*head_store,
                &*pack_store,
                vol_id.clone(),
                0,
                0,
                0o755,
                (clock)(),
                Some("OS_ESP"),
                Some("esp"),
            )
            .await
            {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            open(rw).await
        }
        other => other,
    };
    let fs = Rc::new(match result {
        Err(Errno::EBUSY) => {
            let ro_fs = open(CowFsOpenMode::ReadOnly).await?;
            let head = ro_fs.current_head();
            if head.epoch == 0 && !head.modified {
                let _ = ro_fs.abort_close().await;
                return Err(Errno::EBUSY);
            }
            ro_fs
        }
        other => other?,
    });
    let needs_seed = {
        let head = fs.current_head();
        head.epoch == 0 && !head.modified
    };
    if needs_seed {
        if fs.is_read_only() {
            let _ = fs.abort_close().await;
            return Err(Errno::EBUSY);
        }
        let signed_kernel = seed
            .authenticated_upgrade
            .map(|u| (u.kernel_raw, u.kernel_sig))
            .or(seed.signed_kernel);
        let signed_initramfs = seed
            .authenticated_upgrade
            .map(|u| (u.initramfs_raw, u.initramfs_sig))
            .or(seed.signed_initramfs);
        let seed_op: vfs::Result<()> = async {
            let _defer = fs.defer_auto_commit();
            let seed_initramfs_sha384 = release_binding
                .map(|b| b.initramfs_sha384.to_string())
                .or_else(|| {
                    signed_kernel.and_then(|(kraw, _)| {
                        abi::boot::parse_kernel_descriptor(kraw)
                            .ok()
                            .and_then(|d| d.initramfs_sha384)
                    })
                })
                .unwrap_or_else(|| abi::boot::EMPTY_SHA384.to_string());
            if let Some((kernel_raw, kernel_sig)) = signed_kernel {
                native_cowfs_write_file(&fs, &[], "vmlinuz-os-wasm", kernel_raw, 0o644).await?;
                native_cowfs_write_file(&fs, &[], "vmlinuz-os-wasm.sig", kernel_sig, 0o644).await?;
            } else {
                let kernel_desc = match release_binding {
                    Some(b) => abi::boot::default_kernel_descriptor_with_digests(
                        version,
                        b.client_kernel_sha384,
                        b.initramfs_sha384,
                    ),
                    None => abi::boot::default_kernel_descriptor(version),
                };
                native_cowfs_write_file(
                    &fs,
                    &[],
                    "vmlinuz-os-wasm",
                    &serde_json::to_vec(&kernel_desc).map_err(|_| Errno::EIO)?,
                    0o644,
                )
                .await?;
            }
            if let Some((initrd_raw, initrd_sig)) = signed_initramfs {
                native_cowfs_write_file(&fs, &[], "initramfs-os.img", initrd_raw, 0o644).await?;
                native_cowfs_write_file(&fs, &[], "initramfs-os.img.sig", initrd_sig, 0o644)
                    .await?;
            } else {
                native_cowfs_write_file(
                    &fs,
                    &[],
                    "initramfs-os.img",
                    &serde_json::to_vec(&abi::boot::default_initramfs_descriptor_with_digest(
                        version,
                        &seed_initramfs_sha384,
                    ))
                    .map_err(|_| Errno::EIO)?,
                    0o644,
                )
                .await?;
            }
            let uuid =
                default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
            let default_bls = seeded_native_default_bls_entry(
                uuid,
                version,
                signed_kernel.map(|(raw, _)| raw),
            );
            native_cowfs_write_file(
                &fs,
                &["loader", "entries"],
                abi::boot::BOOT_DEFAULT_ENTRY_ID,
                abi::boot::format_bls_entry(&default_bls).as_bytes(),
                0o644,
            )
            .await?;
            native_cowfs_write_file(
                &fs,
                &["loader"],
                "loader.conf",
                abi::boot::default_loader_conf_text().as_bytes(),
                0o644,
            )
            .await?;
            fs.commit_tx_group().await?;
            Ok(())
        }
        .await;
        if let Err(e) = seed_op {
            let _ = fs.abort_close().await;
            return Err(e);
        }
    } else if let Some(upg) = seed.authenticated_upgrade
        && !fs.is_read_only()
    {
        let defaults: [(&str, &[u8]); 4] = [
            ("vmlinuz-os-wasm", upg.kernel_raw),
            ("vmlinuz-os-wasm.sig", upg.kernel_sig),
            ("initramfs-os.img", upg.initramfs_raw),
            ("initramfs-os.img.sig", upg.initramfs_sig),
        ];
        let mut needs_upgrade = false;
        let mut prev_kernel_raw: Option<Vec<u8>> = None;
        for (name, expected) in defaults {
            match native_cowfs_read_file(&fs, &[name]).await {
                Ok(existing) => {
                    if name == "vmlinuz-os-wasm" {
                        prev_kernel_raw = Some(existing.clone());
                    }
                    if existing.as_slice() != expected {
                        needs_upgrade = true;
                    }
                }
                Err(Errno::ENOENT) => {
                    needs_upgrade = true;
                }
                Err(e) => {
                    let _ = fs.abort_close().await;
                    return Err(e);
                }
            }
        }
        // R4-H15 (#134): Recognize and refresh an unmodified generated stock default BLS entry
        // from the authenticated incoming kernel/UKI descriptor within the same CowFS tx group
        // without overwriting user-customized title/kernel/initrd/options (matching browser ESP).
        let refreshed_bls = match native_cowfs_read_file(
            &fs,
            &["loader", "entries", abi::boot::BOOT_DEFAULT_ENTRY_ID],
        )
        .await
        {
            Ok(existing_raw) => stock_native_default_bls_refresh_for_upgrade(
                &existing_raw,
                prev_kernel_raw.as_deref(),
                default_local_uuid,
                version,
                upg.kernel_raw,
            ),
            Err(Errno::ENOENT) => None,
            Err(e) => {
                let _ = fs.abort_close().await;
                return Err(e);
            }
        };
        if needs_upgrade || refreshed_bls.is_some() {
            let upgrade: vfs::Result<()> = async {
                let _defer = fs.defer_auto_commit();
                if needs_upgrade {
                    for (name, bytes) in defaults {
                        native_cowfs_write_file(&fs, &[], name, bytes, 0o644).await?;
                    }
                }
                if let Some(ref bls_bytes) = refreshed_bls {
                    native_cowfs_write_file(
                        &fs,
                        &["loader", "entries"],
                        abi::boot::BOOT_DEFAULT_ENTRY_ID,
                        bls_bytes,
                        0o644,
                    )
                    .await?;
                }
                fs.commit_tx_group().await?;
                Ok(())
            }
            .await;
            if let Err(e) = upgrade {
                let _ = fs.abort_close().await;
                return Err(e);
            }
        }
    }
    if prefer_ro && !fs.is_read_only() {
        let _ = fs.close_clean().await;
        let ro_fs = Rc::new(open(CowFsOpenMode::ReadOnly).await?);
        return Ok((ro_fs, true));
    }
    let read_only = fs.is_read_only();
    Ok((fs, read_only))
}

const NATIVE_STOCK_RECOVERY_DEFAULT_CMDLINE: &str =
    "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1";

fn seeded_native_default_bls_entry(
    uuid: Option<&str>,
    version: &str,
    signed_kernel_raw: Option<&[u8]>,
) -> abi::boot::BlsEntry {
    let mut entry = abi::boot::default_local_bls_entry(uuid, version);
    if let Some(raw) = signed_kernel_raw
        && let Ok(desc) = abi::boot::parse_kernel_descriptor(raw)
        && desc.is_uki()
        && let Some(def) = desc
            .default_cmdline
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        entry.options = vec![def.to_string()];
        if def.split_whitespace().any(|t| t == "os.recovery=1") {
            entry.title = "OS Recovery (CowFS)".into();
        }
    }
    entry
}

fn native_bls_matches_stock_ignoring_version(
    existing: &abi::boot::BlsEntry,
    stock: &abi::boot::BlsEntry,
) -> bool {
    existing.title == stock.title
        && existing.machine_id == stock.machine_id
        && existing.sort_key == stock.sort_key
        && existing.linux == stock.linux
        && existing.initrd == stock.initrd
        && existing.options == stock.options
        && existing.architecture == stock.architecture
}

fn stock_native_default_bls_refresh_for_upgrade(
    existing_raw: &[u8],
    prev_kernel_raw: Option<&[u8]>,
    default_local_uuid: Option<&str>,
    version: &str,
    kernel_raw: &[u8],
) -> Option<Vec<u8>> {
    let existing_text = std::str::from_utf8(existing_raw).ok()?;
    let existing_entry =
        abi::boot::parse_bls_entry(abi::boot::BOOT_DEFAULT_ENTRY_ID, existing_text).ok()?;
    let desc = abi::boot::parse_kernel_descriptor(kernel_raw).ok()?;
    if !desc.is_bootable_kernel() {
        return None;
    }
    let clean_uuid =
        default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
    let stock_auto = abi::boot::default_local_bls_entry(None, version);
    let stock_uuid = clean_uuid.map(|u| abi::boot::default_local_bls_entry(Some(u), version));
    let mut stock_recovery = abi::boot::default_local_bls_entry(None, version);
    stock_recovery.title = "OS Recovery (CowFS)".into();
    stock_recovery.options = vec![NATIVE_STOCK_RECOVERY_DEFAULT_CMDLINE.into()];
    let prev_auto =
        prev_kernel_raw.map(|raw| seeded_native_default_bls_entry(None, version, Some(raw)));
    let prev_uuid = prev_kernel_raw
        .zip(clean_uuid)
        .map(|(raw, u)| seeded_native_default_bls_entry(Some(u), version, Some(raw)));

    let matched_std_auto = native_bls_matches_stock_ignoring_version(&existing_entry, &stock_auto);
    let matched_std_uuid = stock_uuid
        .as_ref()
        .is_some_and(|s| native_bls_matches_stock_ignoring_version(&existing_entry, s));
    let matched_prev_or_recovery =
        native_bls_matches_stock_ignoring_version(&existing_entry, &stock_recovery)
            || prev_auto
                .as_ref()
                .is_some_and(|s| native_bls_matches_stock_ignoring_version(&existing_entry, s))
            || prev_uuid
                .as_ref()
                .is_some_and(|s| native_bls_matches_stock_ignoring_version(&existing_entry, s));
    if !matched_std_auto && !matched_std_uuid && !matched_prev_or_recovery {
        return None;
    }
    let target_uuid = if matched_std_auto && !desc.is_uki() {
        None
    } else {
        clean_uuid
    };
    let refreshed = seeded_native_default_bls_entry(target_uuid, version, Some(kernel_raw));
    if native_bls_matches_stock_ignoring_version(&existing_entry, &refreshed) {
        return None;
    }
    Some(abi::boot::format_bls_entry(&refreshed).into_bytes())
}

fn native_unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_native_esp_kernel(raw: &[u8]) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let kernel = abi::boot::parse_kernel_descriptor(raw).map_err(|_| Errno::ENOEXEC)?;
    if !kernel.is_bootable_kernel()
        || kernel.architecture != "wasm32"
        || kernel.wasm_path.trim().is_empty()
    {
        return Err(Errno::ENOEXEC);
    }
    Ok(kernel)
}

fn validate_native_esp_initramfs(raw: &[u8]) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let initrd = abi::boot::parse_kernel_descriptor(raw).map_err(|_| Errno::ENOEXEC)?;
    if initrd.kind != "os.wasm.initramfs"
        || initrd.architecture != "wasm32"
        || initrd.wasm_path.trim().is_empty()
    {
        return Err(Errno::ENOEXEC);
    }
    Ok(initrd)
}

fn verify_native_esp_kernel(
    raw: &[u8],
    sig: &[u8],
    trust: &os_image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            raw,
            sig,
            native_unix_now_secs(),
        )
        .map_err(|_| Errno::EACCES)?;
    validate_native_esp_kernel(raw)
}

fn verify_native_esp_initramfs(
    raw: &[u8],
    sig: &[u8],
    trust: &os_image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    trust
        .verify_dual_at(
            os_image::SIGNING_DOMAIN_KERNEL_V4,
            raw,
            sig,
            native_unix_now_secs(),
        )
        .map_err(|_| Errno::EACCES)?;
    validate_native_esp_initramfs(raw)
}

fn classify_sidecar_kind(name: &str) -> &'static str {
    if name.ends_with(".confext.raw") {
        "confext"
    } else if name.ends_with(".sysext.raw") {
        "sysext"
    } else if name.ends_with(".manifest.json") {
        "manifest"
    } else if name.ends_with(".sig.json") {
        "signature"
    } else if name.ends_with(".delegation.json") {
        "delegation"
    } else if name.ends_with(".cred") || name.ends_with(".creds") {
        "credential"
    } else if name.ends_with(".addon.wasm") || name.ends_with(".addon") {
        "addon"
    } else if name.ends_with(".raw") {
        "sysext"
    } else if name.ends_with(".conf") || name.ends_with(".cmdline") {
        "cmdline"
    } else if name.ends_with(".sig") {
        "signature"
    } else {
        "extra"
    }
}

async fn discover_native_esp_entry_sidecars_with_bytes(
    esp: &NativeCowFs,
    entry_id: &str,
) -> Result<Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>, String> {
    const MAX_SIDECARS: usize = 64;
    let max_per_file = crate::ext_ctl::STAGE1_EXTRA_PER_FILE_MAX;
    let max_total = crate::ext_ctl::STAGE1_EXTRA_TOTAL_MAX;
    if !abi::boot::valid_bls_entry_id(entry_id) {
        return Err(format!("invalid BLS entry id '{entry_id}'"));
    }
    let dir_name = format!("{entry_id}.extra.d");
    let cred = Cred::root();
    let loader_dir = match esp.lookup(&cred, &esp.root(), "loader").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => return Err("ESP /loader is not a directory".into()),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /loader: {e:?}")),
    };
    let entries_dir = match esp.lookup(&cred, &loader_dir, "entries").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => return Err("ESP /loader/entries is not a directory".into()),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /loader/entries: {e:?}")),
    };
    let extra_dir = match esp.lookup(&cred, &entries_dir, &dir_name).await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => {
            return Err(format!(
                "ESP sidecar path /boot/loader/entries/{dir_name} is not a regular directory (symlinks rejected)"
            ));
        }
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /loader/entries/{dir_name}: {e:?}")),
    };
    let mut names: Vec<String> = Vec::new();
    let listed = esp
        .read_dir(&cred, &extra_dir)
        .await
        .map_err(|e| format!("readdir /loader/entries/{dir_name}: {e:?}"))?;
    for de in listed {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if de.name.is_empty()
            || de.name.len() > 128
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control)
        {
            return Err(format!("invalid sidecar filename '{}'", de.name));
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > MAX_SIDECARS {
        return Err(format!(
            "too many sidecar files under /boot/loader/entries/{dir_name} (max {MAX_SIDECARS})"
        ));
    }
    let mut out = Vec::with_capacity(names.len());
    let mut total_bytes = 0usize;
    for name in names {
        let child = esp
            .lookup(&cred, &extra_dir, &name)
            .await
            .map_err(|e| format!("lookup sidecar {dir_name}/{name}: {e:?}"))?;
        if child.metadata.file_type != abi::fs::FileType::File {
            return Err(format!(
                "sidecar /boot/loader/entries/{dir_name}/{name} must be a regular file (symlinks/dirs rejected)"
            ));
        }
        if child.metadata.size > max_per_file as u64 {
            return Err(format!(
                "sidecar /boot/loader/entries/{dir_name}/{name} exceeds {max_per_file} byte limit"
            ));
        }
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = esp
            .open(&cred, &child.handle, &ro)
            .await
            .map_err(|e| format!("open sidecar {dir_name}/{name}: {e:?}"))?;
        let mut raw = Vec::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = match esp.read_at(&open, &mut buf, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = esp.release(&open).await;
                    return Err(format!("read sidecar {dir_name}/{name}: {e:?}"));
                }
            };
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_per_file {
                let _ = esp.release(&open).await;
                return Err(format!(
                    "sidecar /boot/loader/entries/{dir_name}/{name} exceeds {max_per_file} byte limit"
                ));
            }
            if total_bytes.saturating_add(raw.len()).saturating_add(n) > max_total {
                let _ = esp.release(&open).await;
                return Err(format!(
                    "sidecars under /boot/loader/entries/{dir_name} exceed {max_total} total byte limit"
                ));
            }
            raw.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        let _ = esp.release(&open).await;
        total_bytes = total_bytes.saturating_add(raw.len());
        let sidecar = abi::boot::ExtraSidecarEntry {
            kind: classify_sidecar_kind(&name).to_string(),
            sha384: os_image::digest(&raw),
            path: format!("/boot/loader/entries/{dir_name}/{name}"),
            name,
        };
        sidecar.validate()?;
        out.push((sidecar, raw));
    }
    Ok(out)
}

async fn discover_native_esp_homed_keys_with_bytes(
    esp: &NativeCowFs,
) -> Result<Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>, String> {
    let max_keys = abi::boot::MAX_HOMED_SIGNER_PINS;
    let max_bytes = crate::homed_seam::MAX_SIGNER_JSON_BYTES;
    let cred = Cred::root();
    let keys_dir = match esp.lookup(&cred, &esp.root(), "homed-keys").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(_) => {
            return Err(
                "ESP /boot/homed-keys is not a regular directory (symlinks rejected)".into(),
            );
        }
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(format!("lookup /homed-keys: {e:?}")),
    };
    let listed = esp
        .read_dir(&cred, &keys_dir)
        .await
        .map_err(|e| format!("readdir /homed-keys: {e:?}"))?;
    let mut names = Vec::new();
    for de in listed {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if !de.name.ends_with(".json") || de.name.starts_with('.') {
            continue;
        }
        if de.name.len() > 128
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control)
        {
            return Err(format!("invalid ESP homed key filename '{}'", de.name));
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > max_keys {
        return Err(format!(
            "too many signer keys under /boot/homed-keys (max {max_keys})"
        ));
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let child = esp
            .lookup(&cred, &keys_dir, &name)
            .await
            .map_err(|e| format!("lookup /homed-keys/{name}: {e:?}"))?;
        if child.metadata.file_type != abi::fs::FileType::File {
            return Err(format!(
                "ESP homed key /boot/homed-keys/{name} must be a regular file (symlinks rejected)"
            ));
        }
        if child.metadata.size > max_bytes as u64 {
            return Err(format!(
                "ESP homed key /boot/homed-keys/{name} exceeds {max_bytes} byte limit"
            ));
        }
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = esp
            .open(&cred, &child.handle, &ro)
            .await
            .map_err(|e| format!("open /homed-keys/{name}: {e:?}"))?;
        let mut raw = Vec::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match esp.read_at(&open, &mut buf, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = esp.release(&open).await;
                    return Err(format!("read /homed-keys/{name}: {e:?}"));
                }
            };
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_bytes {
                let _ = esp.release(&open).await;
                return Err(format!(
                    "ESP homed key /boot/homed-keys/{name} exceeds {max_bytes} byte limit"
                ));
            }
            raw.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        let _ = esp.release(&open).await;
        let pin = abi::boot::ExtraSidecarEntry {
            kind: "homed-key".to_string(),
            sha384: os_image::digest(&raw),
            path: format!("/boot/homed-keys/{name}"),
            name,
        };
        pin.validate()?;
        out.push((pin, raw));
    }
    Ok(out)
}

struct NativeResolvedStage1Esp {
    esp: NativeCowFs,
    esp_ro: bool,
    active: abi::boot::ActiveBootEntry,
    cmdline: String,
    locked_policy: abi::boot::LockedBootPolicy,
    verified_sidecars: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
    verified_homed_keys: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
    boot_esp_publisher_pins: crate::ext_ctl::BootEspPublisherPinsState,
    boot_state: abi::boot_ctl::BootStateStore,
    security_state: abi::boot_ctl::SecurityStateRecord,
}

async fn verify_native_esp_entry_kernel_and_initrds(
    esp: &NativeCowFs,
    entry: &abi::boot::BlsEntry,
    trust: Option<&os_image::Trust>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    is_primary: bool,
) -> Result<abi::boot::WasmKernelDescriptor, String> {
    let kpath = entry.kernel_path();
    let rel = kpath
        .strip_prefix("/boot/")
        .or_else(|| kpath.strip_prefix('/'))
        .unwrap_or(&kpath);
    let kparts: Vec<&str> = rel.split('/').collect();
    if kparts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(format!("invalid kernel path {kpath:?}"));
    }
    let kernel_raw = native_cowfs_read_file(esp, &kparts)
        .await
        .map_err(|e| format!("read kernel {kpath}: {e:?}"))?;
    let kernel = if let Some(trust) = trust {
        let mut sig_parts: Vec<String> = kparts.iter().map(|s| (*s).to_string()).collect();
        if let Some(last) = sig_parts.last_mut() {
            last.push_str(".sig");
        }
        let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
        let sig_raw = native_cowfs_read_file(esp, &sig_refs)
            .await
            .map_err(|e| format!("read kernel signature {kpath}.sig: {e:?}"))?;
        verify_native_esp_kernel(&kernel_raw, &sig_raw, trust)
            .map_err(|e| format!("verify kernel {kpath}: {e:?}"))?
    } else {
        validate_native_esp_kernel(&kernel_raw)
            .map_err(|e| format!("invalid kernel {kpath}: {e:?}"))?
    };
    if let Some(binding) = release_binding {
        if is_primary
            && trust.is_some()
            && os_image::digest(&kernel_raw) != binding.kernel_descriptor_sha384
        {
            return Err(format!(
                "ESP kernel descriptor {kpath} digest does not match selected release"
            ));
        }
        if kernel.sha384 != binding.client_kernel_sha384 {
            return Err(format!(
                "ESP kernel descriptor {kpath} sha384 does not match selected release"
            ));
        }
        if kernel.initramfs_sha384.as_deref() != Some(binding.initramfs_sha384) {
            return Err(format!(
                "ESP kernel descriptor {kpath} initramfs_sha384 does not match selected release initramfs"
            ));
        }
        if let Some(exp_root) = binding.root_template_sha384 {
            kernel
                .validate_uki_binding(
                    binding.client_kernel_sha384,
                    binding.initramfs_sha384,
                    Some(exp_root),
                )
                .map_err(|e| format!("ESP kernel descriptor {kpath} UKI binding: {e}"))?;
        }
    }
    let mut initrd_paths: Vec<String> = entry
        .initrd
        .iter()
        .map(|p| abi::boot::resolve_boot_artifact_path(p))
        .collect();
    if initrd_paths.is_empty()
        && let Some(k_initrd) = kernel.initramfs.as_deref()
    {
        initrd_paths.push(abi::boot::resolve_boot_artifact_path(k_initrd));
    }
    if (trust.is_some() || release_binding.is_some() || kernel.initramfs_sha384.is_some())
        && initrd_paths.is_empty()
    {
        return Err(
            "selected BLS entry / kernel descriptor missing required initramfs descriptor path"
                .to_string(),
        );
    }
    for ipath in &initrd_paths {
        let irel = ipath
            .strip_prefix("/boot/")
            .or_else(|| ipath.strip_prefix('/'))
            .unwrap_or(ipath.as_str());
        let iparts: Vec<&str> = irel.split('/').collect();
        if iparts.is_empty() || iparts.iter().any(|s| matches!(*s, "" | "." | "..")) {
            return Err(format!("invalid initramfs path {ipath:?}"));
        }
        let initrd_raw = native_cowfs_read_file(esp, &iparts)
            .await
            .map_err(|e| format!("read initramfs descriptor {ipath}: {e:?}"))?;
        let initrd = if let Some(trust) = trust {
            let mut isig_parts: Vec<String> = iparts.iter().map(|s| (*s).to_string()).collect();
            if let Some(last) = isig_parts.last_mut() {
                last.push_str(".sig");
            }
            let isig_refs: Vec<&str> = isig_parts.iter().map(String::as_str).collect();
            let isig_raw = native_cowfs_read_file(esp, &isig_refs)
                .await
                .map_err(|e| format!("read initramfs signature {ipath}.sig: {e:?}"))?;
            verify_native_esp_initramfs(&initrd_raw, &isig_raw, trust)
                .map_err(|e| format!("verify initramfs descriptor {ipath}: {e:?}"))?
        } else {
            validate_native_esp_initramfs(&initrd_raw)
                .map_err(|e| format!("invalid initramfs descriptor {ipath}: {e:?}"))?
        };
        if let Some(expected_initrd) = kernel.initramfs_sha384.as_deref() {
            initrd
                .validate_initramfs_binding(expected_initrd)
                .map_err(|e| {
                    format!(
                        "ESP initramfs descriptor {ipath} does not match kernel descriptor initramfs_sha384: {e}"
                    )
                })?;
        }
        if let Some(binding) = release_binding {
            if is_primary && trust.is_some() {
                let expected_desc_sha =
                    binding.initramfs_descriptor_sha384.ok_or_else(|| {
                        "missing release initramfs_descriptor_sha384 binding".to_string()
                    })?;
                if os_image::digest(&initrd_raw) != expected_desc_sha {
                    return Err(format!(
                        "ESP initramfs descriptor {ipath} digest does not match selected release initramfs_descriptor_sha384"
                    ));
                }
            }
            initrd
                .validate_initramfs_binding(binding.initramfs_sha384)
                .map_err(|e| {
                    format!(
                        "ESP initramfs descriptor {ipath} does not match mounted initramfs image: {e}"
                    )
                })?;
        }
    }
    Ok(kernel)
}

/// Open/seed (and on authenticated Release v4 upgrades, atomically update default OS files on)
/// the independent native ESP (`os-esp-boot-v1`), resolve the single BLS entry + cmdline
/// (`root=`, `os.usr=`, `init=`), validate (and when `trust` is present, cryptographically verify
/// under `os.kernel.v4` dual-sig) its kernel and ALL initramfs descriptors against the selected
/// release, and fail closed if a selected one-shot entry cannot be consumed because the ESP is
/// read-only (`BOOT-R3-P1-03`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn resolve_native_stage1_esp(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> Result<(NativeCowFs, bool, abi::boot::ActiveBootEntry, String), String> {
    let res = resolve_native_stage1_esp_with_policy(
        head_store,
        pack_store,
        boot_profile,
        clock,
        trust,
        signed_kernel,
        signed_initramfs,
        release_binding,
    )
    .await?;
    Ok((res.esp, res.esp_ro, res.active, res.cmdline))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn resolve_native_stage1_esp_with_policy(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
) -> Result<NativeResolvedStage1Esp, String> {
    resolve_native_stage1_esp_with_boot_state(
        head_store,
        pack_store,
        boot_profile,
        clock,
        trust,
        None,
        signed_kernel,
        signed_initramfs,
        release_binding,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_native_stage1_esp_with_boot_state(
    head_store: Rc<NativeSqliteHeadStore>,
    pack_store: Rc<NativePackStore>,
    boot_profile: &NativeBootProfile,
    clock: Rc<dyn Fn() -> Timespec>,
    trust: Option<&os_image::Trust>,
    trust_raw: Option<&[u8]>,
    signed_kernel: Option<(&[u8], &[u8])>,
    signed_initramfs: Option<(&[u8], &[u8])>,
    release_binding: Option<NativeEspReleaseBinding<'_>>,
    state_dir: Option<&Path>,
) -> Result<NativeResolvedStage1Esp, String> {
    let now_sec = (clock)().sec;
    let mut effective_security = match state_dir {
        Some(dir) => crate::boot_ctl::load_host_security_state(dir)?,
        None => abi::boot_ctl::SecurityStateRecord::new(),
    };
    if let Some(t) = trust {
        let trust_sec = crate::boot_ctl::security_state_from_trust(t, trust_raw, now_sec);
        effective_security.merge_monotonic(&trust_sec);
    }
    let effective_trust_pre =
        trust.map(|t| crate::boot_ctl::apply_security_state_to_trust(t, &effective_security));

    let version = abi::boot::boot_version_for_generation(boot_profile.generation.as_deref())?;
    let authenticated_upgrade = if let Some(trust) = effective_trust_pre.as_ref() {
        match (signed_kernel, signed_initramfs) {
            (Some((k_raw, k_sig)), Some((i_raw, i_sig))) => {
                let k_desc = verify_native_esp_kernel(k_raw, k_sig, trust)
                    .map_err(|e| format!("verify release kernel descriptor before ESP: {e:?}"))?;
                let i_desc = verify_native_esp_initramfs(i_raw, i_sig, trust)
                    .map_err(|e| format!("verify release initramfs descriptor before ESP: {e:?}"))?;
                if let Some(binding) = release_binding {
                    if os_image::digest(k_raw) != binding.kernel_descriptor_sha384 {
                        return Err(
                            "release kernel descriptor digest does not match selected release"
                                .into(),
                        );
                    }
                    k_desc
                        .validate_uki_binding(
                            binding.client_kernel_sha384,
                            binding.initramfs_sha384,
                            binding.root_template_sha384,
                        )
                        .map_err(|e| format!("release kernel descriptor binding mismatch: {e}"))?;
                    let expected_init_desc =
                        binding.initramfs_descriptor_sha384.ok_or_else(|| {
                            "missing release initramfs_descriptor_sha384 binding".to_string()
                        })?;
                    if os_image::digest(i_raw) != expected_init_desc {
                        return Err(
                            "release initramfs descriptor digest does not match selected release"
                                .into(),
                        );
                    }
                    i_desc
                        .validate_initramfs_binding(binding.initramfs_sha384)
                        .map_err(|e| {
                            format!("release initramfs descriptor binding mismatch: {e}")
                        })?;
                    Some(AuthenticatedNativeEspUpgrade {
                        kernel_raw: k_raw,
                        kernel_sig: k_sig,
                        initramfs_raw: i_raw,
                        initramfs_sig: i_sig,
                    })
                } else {
                    None
                }
            }
            (None, None) => None,
            _ => {
                return Err(
                    "authenticated native boot requires both signed kernel and signed initramfs descriptors"
                        .into(),
                );
            }
        }
    } else {
        None
    };
    let default_local_uuid = match &boot_profile.root {
        NativeRootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
        _ => None,
    };
    let (esp, esp_ro) = open_or_create_native_esp_with_mode(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        default_local_uuid,
        &version,
        Rc::clone(&clock),
        NativeEspSeed {
            signed_kernel,
            signed_initramfs,
            authenticated_upgrade,
        },
        release_binding,
        boot_profile.volatile,
    )
    .await
    .map_err(|e| format!("open independent ESP {}: {e:?}", abi::boot::ESP_VOLUME_ID))?;

    struct ResolvedEspPayload {
        active: abi::boot::ActiveBootEntry,
        cmdline: String,
        locked_policy: abi::boot::LockedBootPolicy,
        verified_sidecars: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
        verified_homed_keys: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)>,
        boot_esp_publisher_pins: crate::ext_ctl::BootEspPublisherPinsState,
        boot_state: abi::boot_ctl::BootStateStore,
        security_state: abi::boot_ctl::SecurityStateRecord,
    }

    let resolved: Result<ResolvedEspPayload, String> = async {
        // Reconcile out-of-`/var` monotonic security floor with any ESP mirror.
        if let Some(esp_sec) = crate::boot_ctl::read_esp_security_state(&esp).await {
            effective_security.merge_monotonic(&esp_sec);
        }
        let effective_trust =
            trust.map(|t| crate::boot_ctl::apply_security_state_to_trust(t, &effective_security));

        // Load per-install BootStateStore from host `$STATE/boot-state.json` (authoritative, safe
        // on RO/contended ESP), merging any ESP mirror without lowering `next_attempt_id`.
        let mut boot_state = match state_dir {
            Some(dir) => crate::boot_ctl::load_host_boot_state(dir)?,
            None => abi::boot_ctl::BootStateStore::new(),
        };
        if let Some(esp_boot) = crate::boot_ctl::read_esp_boot_state(&esp).await {
            crate::boot_ctl::merge_boot_state_with_esp(&mut boot_state, &esp_boot);
        }

        let loader_raw = native_cowfs_read_file(&esp, &["loader", "loader.conf"])
            .await
            .map_err(|e| format!("read {}: {e:?}", abi::boot::BOOT_LOADER_CONF))?;
        let loader_text = std::str::from_utf8(&loader_raw)
            .map_err(|_| format!("invalid UTF-8 in {}", abi::boot::BOOT_LOADER_CONF))?;
        let loader = abi::boot::parse_loader_conf(loader_text);

        let oneshot = match native_cowfs_read_file(&esp, &["loader", "oneshot"]).await {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|_| format!("invalid UTF-8 in {}", abi::boot::BOOT_ONESHOT_PATH))?
                    .trim();
                (!text.is_empty()).then(|| text.to_string())
            }
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(format!("read {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH)),
        };

        let cred = Cred::root();
        let dir_entries = async {
            let loader_dir = esp.lookup(&cred, &esp.root(), "loader").await?;
            let entries_dir = esp.lookup(&cred, &loader_dir.handle, "entries").await?;
            esp.read_dir(&cred, &entries_dir.handle).await
        }
        .await
        .map_err(|e| format!("list {}: {e:?}", abi::boot::BOOT_ENTRIES_DIR))?;

        let mut entries = Vec::new();
        for de in dir_entries
            .into_iter()
            .filter(|de| abi::boot::valid_bls_entry_id(&de.name))
        {
            let raw = native_cowfs_read_file(&esp, &["loader", "entries", &de.name])
                .await
                .map_err(|e| format!("read {}/{}: {e:?}", abi::boot::BOOT_ENTRIES_DIR, de.name))?;
            let text = std::str::from_utf8(&raw)
                .map_err(|_| format!("invalid UTF-8 in {}/{}", abi::boot::BOOT_ENTRIES_DIR, de.name))?;
            entries.push(
                abi::boot::parse_bls_entry_with_source(
                    abi::boot::BlsEntrySource::Local,
                    &de.name,
                    text,
                )
                .map_err(|e| format!("parse {}/{}: {e}", abi::boot::BOOT_ENTRIES_DIR, de.name))?,
            );
        }
        abi::boot::sort_bls_entries(&mut entries);
        let primary_entry = abi::boot::resolve_boot_entry(&entries, &loader, oneshot.as_deref())
            .ok_or_else(|| format!("no selectable BLS entry under {}", abi::boot::BOOT_ENTRIES_DIR))?
            .clone();
        let primary_qid = primary_entry.effective_qualified_id()?;

        // Evaluate all sorted BLS candidates so 3x unblessed exhaustion, revocation, or release
        // floor violation can automatically fall back to the highest-priority eligible blessed
        // entry `>= min_release_seq` within the exact same `BlsEntrySource` scope.
        let mut verified_kernels: HashMap<String, abi::boot::WasmKernelDescriptor> = HashMap::new();
        let mut entries_by_qid: HashMap<String, abi::boot::BlsEntry> = HashMap::new();
        let mut candidates: Vec<abi::boot_ctl::BootCandidate> = Vec::with_capacity(entries.len());
        let mut primary_verify_err: Option<String> = None;

        for entry in &entries {
            let qid = entry.effective_qualified_id()?;
            let is_primary = qid == primary_qid;
            entries_by_qid.insert(qid.clone(), entry.clone());
            match verify_native_esp_entry_kernel_and_initrds(
                &esp,
                entry,
                effective_trust.as_ref(),
                release_binding,
                is_primary,
            )
            .await
            {
                Ok(kdesc) => {
                    let release_seq = crate::boot_ctl::resolve_candidate_release_seq(
                        &boot_state,
                        &qid,
                        &entry.cmdline(),
                        kdesc.default_cmdline.as_deref(),
                        if is_primary {
                            release_binding.and_then(|b| b.release_seq)
                        } else {
                            None
                        },
                    );
                    candidates.push(abi::boot_ctl::BootCandidate {
                        qualified_id: qid.clone(),
                        source: entry.source.clone(),
                        release_seq,
                        uki_sha384: kdesc.sha384.clone(),
                        initrd_sha384: kdesc.initramfs_sha384.clone(),
                        signature_valid: true,
                    });
                    verified_kernels.insert(qid, kdesc);
                }
                Err(err) => {
                    if is_primary {
                        primary_verify_err = Some(err);
                    }
                    let release_seq = crate::boot_ctl::resolve_candidate_release_seq(
                        &boot_state,
                        &qid,
                        &entry.cmdline(),
                        None,
                        None,
                    );
                    candidates.push(abi::boot_ctl::BootCandidate {
                        qualified_id: qid,
                        source: entry.source.clone(),
                        release_seq,
                        uki_sha384: abi::boot::EMPTY_SHA384.to_string(),
                        initrd_sha384: None,
                        signature_valid: false,
                    });
                }
            }
        }

        let selection = match boot_state.begin_attempt_or_fallback(
            &primary_qid,
            &candidates,
            effective_security.min_release_seq,
            now_sec,
        ) {
            Ok(sel) => sel,
            Err(err) => {
                // Persist exhausted `Bad` status when primary ran out of tries and no fallback was
                // eligible so subsequent boots stay consistent.
                if let Some(dir) = state_dir {
                    let _ = crate::boot_ctl::save_host_boot_state(dir, &boot_state);
                }
                if let Some(orig) = primary_verify_err {
                    return Err(format!("{orig} ({err})"));
                }
                return Err(err.to_string());
            }
        };

        let selected = entries_by_qid
            .remove(&selection.attempt.qualified_id)
            .ok_or_else(|| {
                format!(
                    "selected boot entry '{}' missing from ESP map",
                    selection.attempt.qualified_id
                )
            })?;
        let kernel = verified_kernels
            .remove(&selection.attempt.qualified_id)
            .ok_or_else(|| {
                format!(
                    "verified kernel missing for selected entry '{}'",
                    selection.attempt.qualified_id
                )
            })?;
        let oneshot_used = !selection.fallback_used
            && (oneshot.as_deref() == Some(selected.id.as_str())
                || oneshot.as_deref() == Some(selected.qualified_id.as_str()));

        // R2-B1 / R2-H6 (#134): Share the exact UKI cmdline authority evaluator with the browser
        // kernel: never let unsigned BLS `options` replace a signed `os.wasm.uki` `default_cmdline`,
        // fail closed on blank UKI `default_cmdline`, and reject conflicting root= requests.
        abi::boot::check_uki_requested_root_conflict(&selected, &kernel, None, false)
            .map_err(|e| format!("UKI boot policy conflict (EPERM): {e}"))?;
        let mut cmdline =
            abi::boot::resolve_effective_cmdline_with_kernel(&selected, Some(&kernel), None)
                .map_err(|e| format!("UKI cmdline authority error (EPERM): {e}"))?;
        let parsed_target = abi::boot::parse_root_target_from_cmdline(&cmdline)
            .map_err(|e| format!("invalid BLS cmdline root=: {e}"))?;
        if let Some(raw_init) = abi::boot::cmdline_param(&cmdline, "init")
            && (!raw_init.starts_with('/')
                || raw_init.contains('\0')
                || raw_init.split('/').any(|s| s == ".."))
        {
            return Err(format!("invalid BLS init= parameter: {raw_init}"));
        }

        if !abi::boot::kernel_locks_uki_cmdline(&kernel)
            && !oneshot_used
            && selected.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(parsed_target, abi::boot::RootTarget::CowfsLocal { .. })
        {
            match &boot_profile.root {
                NativeRootSpec::Ephemeral => {
                    // `R2-H10`: Mount `--root ephemeral` strictly RO unless `systemd.volatile=yes`
                    // is explicitly active!
                    let rw_or_ro = if boot_profile.volatile { "rw" } else { "ro" };
                    cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral {} os.usr={} init=/usr/bin/init",
                        selected.kernel_path(),
                        rw_or_ro,
                        abi::boot::OS_USR_IMAGE_CURRENT
                    );
                }
                NativeRootSpec::CowFs {
                    writer_mode: NativeWriterMode::Exclusive,
                    ..
                } => {
                    let has_excl = abi::boot::cmdline_param(&cmdline, "rootflags")
                        .is_some_and(|rf| rf.split(',').map(str::trim).any(|o| o == "excl"));
                    if !has_excl {
                        if cmdline.contains("rootflags=") {
                            cmdline = cmdline.replacen("rootflags=", "rootflags=excl,", 1);
                        } else {
                            cmdline.push_str(" rootflags=excl");
                        }
                    }
                }
                _ => {}
            }
            if boot_profile.volatile
                && abi::boot::cmdline_param(&cmdline, "systemd.volatile").is_none()
            {
                cmdline.push_str(" systemd.volatile=yes");
            }
        }

        // Phase 4 (#135): Verify UKI cmdline authority, parse `os.sysext=`/`os.confext=`
        // selectors, discover `.extra.d/` sidecars AND `/boot/homed-keys/*.json` SHA-384 pins,
        // and validate `LockedBootPolicy` STRICTLY BEFORE consuming `loader/oneshot` (matching
        // browser `boot_stage.rs:2228-2296`!).
        abi::boot::verify_uki_cmdline_authority(&kernel, &cmdline)
            .map_err(|e| format!("UKI cmdline authority violation (EPERM): {e}"))?;
        let final_root_target = abi::boot::parse_root_target_from_cmdline(&cmdline)
            .map_err(|e| format!("invalid finalized BLS cmdline root=: {e}"))?;
        let volatile_mode = abi::boot::parse_systemd_volatile(&cmdline)
            .map_err(|e| format!("invalid systemd.volatile parameter: {e}"))?;
        let init_path = abi::boot::parse_init_from_cmdline(&cmdline);
        let sysext_selectors: Vec<String> = abi::boot::parse_ext_selectors(&cmdline, "os.sysext")
            .map_err(|e| format!("invalid os.sysext selector: {e}"))?
            .into_iter()
            .map(|s| s.to_token())
            .collect();
        let confext_selectors: Vec<String> =
            abi::boot::parse_ext_selectors(&cmdline, "os.confext")
                .map_err(|e| format!("invalid os.confext selector: {e}"))?
                .into_iter()
                .map(|s| s.to_token())
                .collect();
        let verified_sidecars =
            discover_native_esp_entry_sidecars_with_bytes(&esp, &selected.id).await?;
        let extra_sidecars: Vec<abi::boot::ExtraSidecarEntry> = verified_sidecars
            .iter()
            .map(|(entry, _)| entry.clone())
            .collect();
        let verified_homed_keys = discover_native_esp_homed_keys_with_bytes(&esp).await?;
        let boot_esp_publisher_pins =
            crate::ext_ctl::capture_esp_publisher_pins_from_fs(esp.as_ref())
                .await
                .map_err(|msg| format!("Stage 0 /boot/publisher-pins.json failed: {msg}"))?;
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> = verified_homed_keys
            .iter()
            .map(|(pin, _)| pin.clone())
            .collect();
        let qualified_id = selected.effective_qualified_id()?;
        let locked_policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: qualified_id.clone(),
            source: selected.source.clone(),
            entry_id: selected.id.clone(),
            uki_sha384: kernel.sha384.clone(),
            initrd_sha384: kernel.initramfs_sha384.clone(),
            default_cmdline: kernel.default_cmdline.clone(),
            expected_root_sha384: kernel.expected_root_sha384.clone(),
            extra_sidecars,
            effective_cmdline: cmdline.clone(),
            root_target: final_root_target,
            volatile_mode,
            init_path,
            locked_at_stage: "stage1".to_string(),
            attempt_id: Some(selection.attempt.attempt_id),
            sysext_selectors,
            confext_selectors,
            homed_signer_pins,
        };
        locked_policy
            .validate()
            .map_err(|e| format!("invalid locked boot policy: {e}"))?;

        // Fail closed on read-only oneshot consumption (`BOOT-R3-P1-03`) AFTER policy is locked.
        // Under `systemd.volatile=yes` (whether from `boot_profile.volatile` or BLS cmdline),
        // NEVER mutate or commit the ESP (`R2-M16`).
        if oneshot_used && !volatile_mode {
            if esp_ro {
                return Err(format!(
                    "cannot consume {} on read-only ESP (EROFS)",
                    abi::boot::BOOT_ONESHOT_PATH
                ));
            }
            native_cowfs_unlink_file(&esp, &["loader"], "oneshot")
                .await
                .map_err(|e| format!("unlink {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH))?;
            if let Err(e) = esp.commit_tx_group().await {
                let _ = esp.abort_close().await;
                return Err(format!(
                    "commit {} removal: {e:?}",
                    abi::boot::BOOT_ONESHOT_PATH
                ));
            }
        }

        // Durably persist per-install boot state and monotonic out-of-`/var` security floor
        // inside `$STATE` (works identically even when ESP is strictly read-only!).
        if let Some(dir) = state_dir {
            crate::boot_ctl::save_host_boot_state(dir, &boot_state)
                .map_err(|e| format!("persist host boot-state.json: {e}"))?;
            effective_security =
                crate::boot_ctl::merge_and_save_host_security_state(dir, &effective_security)
                    .map_err(|e| format!("persist host security-state.json: {e}"))?;
        }
        // Best-effort write-through to local ESP when writable (`EROFS`/`EBUSY` strictly non-fatal).
        if !esp_ro && !volatile_mode {
            crate::boot_ctl::try_write_esp_boot_state(&esp, &boot_state, volatile_mode).await;
            crate::boot_ctl::try_write_esp_security_state(&esp, &effective_security, volatile_mode)
                .await;
        }

        let active = abi::boot::ActiveBootEntry {
            entry_id: selected.id.clone(),
            source: selected.source.clone(),
            qualified_id,
            title: selected.title.clone(),
            version: selected.version.clone().unwrap_or_else(|| version.clone()),
            linux: selected.kernel_path(),
            initrd: selected.initrd.clone(),
            cmdline: cmdline.clone(),
            oneshot_used,
            fallback_used: selection.fallback_used,
            kernel: Some(kernel),
        };
        Ok(ResolvedEspPayload {
            active,
            cmdline,
            locked_policy,
            verified_sidecars,
            verified_homed_keys,
            boot_esp_publisher_pins,
            boot_state,
            security_state: effective_security,
        })
    }
    .await;

    match resolved {
        Ok(payload) => {
            // Under `systemd.volatile=yes` (whether from `boot_profile.volatile` or BLS cmdline),
            // reopen the ESP strictly `ReadOnly` so `/boot` cannot accept persistent writes (`H4`).
            let (esp, esp_ro) = if payload.locked_policy.volatile_mode && !esp_ro {
                let _ = esp.close_clean().await;
                let ro_cfg = CowFsConfig::local_native(Rc::clone(&clock));
                let ro_esp = Rc::new(
                    CowFs::open(
                        head_store,
                        pack_store,
                        VolumeId(abi::boot::ESP_VOLUME_ID.to_string()),
                        CowFsOpenMode::ReadOnly,
                        ro_cfg,
                    )
                    .await
                    .map_err(|e| format!("reopen volatile ESP RO: {e:?}"))?,
                );
                (ro_esp, true)
            } else {
                (esp, esp_ro)
            };
            Ok(NativeResolvedStage1Esp {
                esp,
                esp_ro,
                active: payload.active,
                cmdline: payload.cmdline,
                locked_policy: payload.locked_policy,
                verified_sidecars: payload.verified_sidecars,
                verified_homed_keys: payload.verified_homed_keys,
                boot_esp_publisher_pins: payload.boot_esp_publisher_pins,
                boot_state: payload.boot_state,
                security_state: payload.security_state,
            })
        }
        Err(err) => {
            let _ = esp.close_clean().await;
            Err(err)
        }
    }
}

/// Resolve and parse a signed UKI's `os.cowfs.root.sha384` head pin on native boot (`#134` R3-H11).
fn resolve_native_uki_cowtree_root_pin(
    uki_expected_root: Option<&str>,
    uki_expected_root_kind: Option<&str>,
    release_root_template_sha384: Option<&str>,
) -> Result<Option<cowtree::Digest>, String> {
    let raw_pin = match (uki_expected_root, uki_expected_root_kind) {
        (None, Some(_)) => {
            return Err("UKI expected_root_kind set without expected_root_sha384".into());
        }
        (None, None) => return Ok(None),
        (Some(uki), Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT)) => uki,
        (Some(uki), Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE)) => {
            if let Some(tpl) = release_root_template_sha384
                && uki != tpl
            {
                return Err(
                    "UKI expected_root_sha384 conflicts with authenticated release.root_template"
                        .into(),
                );
            }
            return Ok(None);
        }
        (Some(_), Some(_)) => return Err("unsupported UKI expected_root_kind".into()),
        (Some(uki), None) => match release_root_template_sha384 {
            Some(tpl) if uki == tpl => return Ok(None),
            Some(_) => {
                return Err(
                    "UKI expected_root_sha384 conflicts with authenticated release.root_template"
                        .into(),
                );
            }
            None => uki,
        },
    };
    let parsed = cowtree::Digest::from_hex(raw_pin.trim())
        .map_err(|_| "invalid 96-hex SHA-384 in UKI expected_root_sha384".to_string())?;
    if parsed == cowtree::Digest::ZERO {
        return Err("UKI expected_root_sha384 cannot be all-zero".into());
    }
    Ok(Some(parsed))
}

/// Verify an opened native `os-cowfs` root head matches the signed UKI `os.cowfs.root.sha384` pin
/// (`Errno::EACCES` on mismatch, `#134` R3-H11).
fn verify_native_cowfs_root_pin(
    actual_root: &cowtree::Digest,
    expected_pin: Option<cowtree::Digest>,
) -> vfs::Result<()> {
    if let Some(expected) = expected_pin
        && *actual_root != expected
    {
        return Err(Errno::EACCES);
    }
    Ok(())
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
        false,
    )
    .await?;
    Ok(())
}

impl KernelActor {
    /// Bootstrap Stage 1 (`initramfs`) VFS, local `/dev`, `/proc`, `/run`, `NativeSqliteHeadStore`,
    /// `NativePackStore`, and PID 1 (`early_init`) completely offline.
    #[allow(clippy::too_many_arguments)]
    pub async fn boot_stage1(
        instance_id: String,
        state_dir: PathBuf,
        release: VerifiedReleaseBundle,
        mut boot_profile: NativeBootProfile,
        writer_override: Option<NativeWriterMode>,
        wake: Arc<WakeBus>,
        ptys: Arc<PtyTable>,
        netd_config: crate::netd::NativeNetdConfig,
        overlay_config: NativeOverlayConfig,
    ) -> Result<(Self, Arc<SignalControl>, LoadedImage), String> {
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("create state dir {}: {e}", state_dir.display()))?;

        boot_profile = load_boot_profile(&state_dir, boot_profile, writer_override)?;

        let head_store = Rc::new(
            NativeSqliteHeadStore::open(&state_dir)
                .map_err(|e| format!("open NativeSqliteHeadStore: {e:?}"))?,
        );
        if !boot_profile.recovery
            && matches!(
                boot_profile.root,
                NativeRootSpec::CowFs { .. } | NativeRootSpec::Snapshot { .. }
            )
            && let Some(ver) = head_store
                .format_version()
                .await
                .map_err(|e| format!("read cowfs format_version: {e:?}"))?
            && ver != COWFS_FORMAT_VERSION
        {
            return Err(format!(
                "incompatible os-cowfs format_version {ver} (expected {COWFS_FORMAT_VERSION}): \
                 EPROTONOSUPPORT; refusing to mount or format (volume preserved untouched)"
            ));
        }
        let pack_store = Rc::new(
            NativePackStore::open(&state_dir)
                .map_err(|e| format!("open NativePackStore: {e:?}"))?,
        );

        let clock: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clock_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let ts = now_timespec();
            (ts.sec, ts.nsec)
        });
        let boot_ts = (clock)();

        // 1. Process table with PID 1 running `/init` (Stage 1 `early_init.wasm`).
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: instance_id.clone(),
                host: HOST_LABEL.to_string(),
            },
            boot_ts.sec,
        )));
        {
            let mut tbl = proc_table.borrow_mut();
            tbl.boot_init(HOST_LABEL, boot_ts.sec)
                .map_err(|e| format!("boot_init: {e}"))?;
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
                        runtime: Some("wasmtime".to_string()),
                        cloud_access: false,
                        new_remote: None,
                    },
                    boot_ts.sec,
                )
                .map_err(|e| format!("reexec pid 1: {e}"))?;
        }

        // 2. Stage 1 `tmpfs` `/` populated from signed `Kind::Initramfs`.
        let stage1_fs = Rc::new(MemFs::new(
            FsId("tmpfs:stage1-initramfs".to_string()),
            1,
            0,
            0,
            0o755,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        populate_stage1_tmpfs(&stage1_fs, &release.initramfs, &release.blobs)
            .await
            .map_err(|e| format!("populate stage1 tmpfs: {e:?}"))?;
        {
            let mut rc = Cred::root();
            rc.umask = 0;
            let _ = stage1_fs.mkdir(&rc, &stage1_fs.root(), "sys", 0o555).await;
        }

        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock_pair)));

        // Shared registries used by system mounters & ioctls.
        let vblk = Rc::new(VblkRegistry::new());
        let loop_reg = LoopRegistry::new();
        #[allow(clippy::arc_with_non_send_sync)]
        let dm_reg = Arc::new(DmCryptRegistry::new());
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let gui_reg = GuiDeviceRegistry::new(
            Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
            Rc::clone(&gui_caller),
        );
        let (overlay, tun_sink) = NativeOverlayRuntime::new(overlay_config, Arc::clone(&wake));
        let tun_reg = Rc::new(TunRegistry::with_policy(
            tun_sink,
            Rc::clone(&gui_caller),
            TunPolicy {
                allow_root_open: true,
            },
        ));
        overlay.bind_tun_registry(&tun_reg);
        let cowfs_mounts: CowFsMountList = Rc::new(RefCell::new(Vec::new()));
        let dm_cowfs_mounts: Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>> =
            Rc::new(RefCell::new(Vec::new()));
        let detached_dm_cowfs_to_close: Rc<RefCell<Vec<DetachedDmCowFs>>> =
            Rc::new(RefCell::new(Vec::new()));
        let boot_volatile_flag = Rc::new(Cell::new(boot_profile.volatile));
        let root_cowfs: RootCowFsCell = Rc::new(RefCell::new(None));
        let esp_cowfs_cell: RootCowFsCell = Rc::new(RefCell::new(None));
        let root_volume_uuid: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let sysroot_pin_ctx = NativeSysrootPinContext::default();

        let dev_backend = build_native_dev_backend_with_vblk_and_dm(
            loop_reg.clone(),
            gui_reg,
            Rc::clone(&vblk),
            Rc::clone(&tun_reg),
            Arc::clone(&dm_reg),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs".to_string()),
            1,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
            dev_backend,
        ));
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let tun_reg = Rc::clone(&dev_fs.backend().registry);

        // Seed `/dev/loop-control` (loop0..7 created on demand), `/dev/mapper/control`,
        // `/dev/display`, `/dev/input`, and placeholder `/dev/vd0` (attached to the native
        // head/pack store so `cowfsck` works before root mount!).
        {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let dev_root = dev_fs.root();
            let _ = dev_fs
                .mknod(&root_cred, &dev_root, "loop-control", 0o660, "loop:control")
                .await;
            loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::loopdev::LoopNodeManager>);
            let _ = dev_fs.register_dm_devices();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            let _ = dev_fs
                .mknod(&root_cred, &dev_root, "display", 0o600, "gui:display")
                .await;
            let _ = dev_fs
                .mknod(&root_cred, &dev_root, "input", 0o600, "gui:input")
                .await;
            let _ = dev_fs.register_tun_device();
            // Attach `/dev/vd0` to the unmounted store volume (if known) or store-wide probe device
            // so Stage 1 `early_init` -> `/bin/cowfsck volume:<uuid>` can invoke `COWFS_IOC_FSCK`
            // on `/dev/vd0` BEFORE mounting `/sysroot`!
            let initial_vol = match &boot_profile.root {
                NativeRootSpec::CowFs {
                    volume_uuid: Some(u),
                    ..
                }
                | NativeRootSpec::Snapshot { volume_uuid: u, .. } => u.clone(),
                _ => "unprovisioned".to_string(),
            };
            let pre_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId(initial_vol),
                Rc::clone(&head_store),
                Rc::clone(&pack_store),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clock),
            ));
            vblk.attach_named("vd0", pre_dev)
                .map_err(|e| format!("attach initial /dev/vd0: {e:?}"))?;
            let vd0_rdev = vblk
                .registered_rdev("vd0")
                .map_err(|e| format!("resolve initial /dev/vd0 rdev: {e:?}"))?;
            dev_fs
                .mknod(&root_cred, &dev_root, "vd0", 0o660, &vd0_rdev)
                .await
                .map_err(|e| format!("mknod initial /dev/vd0: {e:?}"))?;
        }

        let run_fs = Rc::new(MemFs::new(
            FsId("tmpfs:run".to_string()),
            2,
            0,
            0,
            0o755,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));

        // Register async `FsType::Cowfs` mounter (handles `/dev/vd0`, `volume:<uuid>`,
        // `snapshot:<uuid>@<snap>`, `/dev/loopN` & `/dev/mapper/<name>` `.cowpack`,
        // `subvol=@home`, first-boot seeding!).
        {
            struct NativeDmArchiveReader(Arc<vfs::dmcrypt::DmCryptDevice>);
            impl cowtree::archive::ArchiveReader for NativeDmArchiveReader {
                fn size(&self) -> vfs::BoxFuture<'_, u64> {
                    let sz = self.0.data_size();
                    Box::pin(async move { Ok(sz) })
                }
                fn read_at<'a>(&'a self, offset: u64, len: usize) -> vfs::BoxFuture<'a, Vec<u8>> {
                    Box::pin(async move {
                        if len == 0 {
                            return Ok(Vec::new());
                        }
                        let mut buf = vec![0u8; len];
                        let mut done = 0usize;
                        while done < len {
                            let n = self
                                .0
                                .read_at(offset.saturating_add(done as u64), &mut buf[done..])
                                .await?;
                            if n == 0 {
                                buf.truncate(done);
                                break;
                            }
                            done += n;
                        }
                        Ok(buf)
                    })
                }
            }

            let hs = Rc::clone(&head_store);
            let ps = Rc::clone(&pack_store);
            let clk = Rc::clone(&clock);
            let root_tpl = release.root_template.clone();
            let blobs = release.blobs.clone();
            let vblk_m = Rc::clone(&vblk);
            let dev_m = Rc::clone(&dev_fs);
            let run_m = Rc::clone(&run_fs);
            let loop_m = loop_reg.clone();
            let dm_m = Arc::clone(&dm_reg);
            let mounts_m = Rc::clone(&cowfs_mounts);
            let dm_mounts_m = Rc::clone(&dm_cowfs_mounts);
            let detached_dm_m = Rc::clone(&detached_dm_cowfs_to_close);
            let volatile_m = Rc::clone(&boot_volatile_flag);
            let root_cf_m = Rc::clone(&root_cowfs);
            let esp_cf_m = Rc::clone(&esp_cowfs_cell);
            let root_uuid_m = Rc::clone(&root_volume_uuid);
            let root_pin_ctx_m = sysroot_pin_ctx.clone();
            let state_dir_m = state_dir.clone();
            let profile_m = boot_profile.clone();

            factory.register_async_system_mounter(
                FsType::Cowfs,
                move |cred, source, flags, data| {
                    let hs = Rc::clone(&hs);
                    let ps = Rc::clone(&ps);
                    let clk = Rc::clone(&clk);
                    let root_tpl = root_tpl.clone();
                    let blobs = blobs.clone();
                    let vblk_m = Rc::clone(&vblk_m);
                    let dev_m = Rc::clone(&dev_m);
                    let run_m = Rc::clone(&run_m);
                    let loop_m = loop_m.clone();
                    let dm_m = Arc::clone(&dm_m);
                    let mounts_m = Rc::clone(&mounts_m);
                    let dm_mounts_m = Rc::clone(&dm_mounts_m);
                    let detached_dm_m = Rc::clone(&detached_dm_m);
                    let volatile_m = Rc::clone(&volatile_m);
                    let root_cf_m = Rc::clone(&root_cf_m);
                    let esp_cf_m = Rc::clone(&esp_cf_m);
                    let root_uuid_m = Rc::clone(&root_uuid_m);
                    let root_pin_ctx_m = root_pin_ctx_m.clone();
                    let state_dir_m = state_dir_m.clone();
                    let mut profile_m = profile_m.clone();

                    Box::pin(async move {
                        if cred.identity.id != 0 {
                            return Err(Errno::EPERM);
                        }
                        if is_non_block_tree_source(&source) {
                            return Err(Errno::ENOTBLK);
                        }
                        let opts = CowfsMountOptions::parse(data.as_deref())?;
                        let ro = flags.rdonly || opts.ro;
                        let acquiring_sysroot = root_pin_ctx_m.is_acquiring_sysroot();

                        // Case 1: `/dev/loopN` read-only `.cowpack` archive mount.
                        if let Some(loop_idx) = parse_loop_device_path(&source) {
                            if !ro {
                                return Err(Errno::EROFS);
                            }
                            let (file, _ro, _fmt, guard) = loop_m.acquire_mount(loop_idx, false)?;
                            let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                .with_subvol(&opts.subvol);
                            let reader = Rc::new(os_cowfs::FileRefArchiveReader(file));
                            let fs = Rc::new(
                                open_archive_cowfs(reader, format!("loop{loop_idx}"), cfg).await?,
                            );
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                &format!("loop{loop_idx}"),
                                None,
                                &opts.subvol,
                                &fs.current_head().root,
                            ) {
                                let _ = fs.close_clean().await;
                                drop(guard);
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) =
                                    verify_amutable_root_layout_errno(&fs, &format!("loop{loop_idx}"))
                                        .await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                drop(guard);
                                return Err(errno);
                            }
                            let root = fs.root();
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_on_release(move || drop(guard)),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 1b: `/dev/mapper/<name>` dm-crypt mount: supports BOTH RW/RO
                        // `os-cowfs` block-store containers (`os_cowfs::DmCryptBlockBacking`,
                        // magic `OSCOWB1\0`, `#135`) AND read-only `.cowpack` archives
                        // (`BOOT-R3-P1-02`).
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_device_path(&source) {
                            let (dm_dev, dm_guard) = dm_m.acquire_mount(dm_name, !ro)?;
                            let mut magic = [0u8; 8];
                            let n_magic = match dm_dev.read_at(0, &mut magic).await {
                                Ok(n) => n,
                                Err(e) => {
                                    drop(dm_guard);
                                    return Err(e);
                                }
                            };
                            if n_magic == 8 && magic == os_cowfs::BLOCK_STORE_MAGIC {
                                let backing =
                                    Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                                let store = match os_cowfs::open_block_store(backing).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        drop(dm_guard);
                                        return Err(e);
                                    }
                                };
                                let vid = store.volume_id();
                                let mode = if ro {
                                    CowFsOpenMode::ReadOnly
                                } else {
                                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                                };
                                let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                    .with_subvol(&opts.subvol);
                                let fs = match CowFs::open(
                                    Rc::new(store.clone()),
                                    Rc::new(store),
                                    vid,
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
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &format!("dm:{dm_name}"),
                                    None,
                                    &opts.subvol,
                                    &fs.current_head().root,
                                ) {
                                    let _ = fs.close_clean().await;
                                    drop(dm_guard);
                                    return Err(e);
                                }
                                if acquiring_sysroot
                                    && let Err((errno, msg)) =
                                        verify_amutable_root_layout_errno(&fs, &format!("dm:{dm_name}"))
                                            .await
                                {
                                    eprintln!("os-native: {msg}");
                                    let _ = fs.close_clean().await;
                                    drop(dm_guard);
                                    return Err(errno);
                                }
                                let root = fs.root();
                                let backing = build_dm_cowfs_mount_backing(
                                    &dm_mounts_m,
                                    &detached_dm_m,
                                    fs,
                                    ro,
                                    dm_guard,
                                );
                                return Ok(MountedFs {
                                    backing,
                                    root,
                                    root_in_fs: "/".to_string(),
                                });
                            }

                            if !ro {
                                drop(dm_guard);
                                return Err(Errno::EROFS);
                            }
                            let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                .with_subvol(&opts.subvol);
                            let reader = Rc::new(NativeDmArchiveReader(dm_dev));
                            let fs = match open_archive_cowfs(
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
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                &format!("dm:{dm_name}"),
                                None,
                                &opts.subvol,
                                &fs.current_head().root,
                            ) {
                                let _ = fs.close_clean().await;
                                drop(dm_guard);
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) =
                                    verify_amutable_root_layout_errno(&fs, &format!("dm:{dm_name}"))
                                        .await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                drop(dm_guard);
                                return Err(errno);
                            }
                            let root = fs.root();
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_on_release(move || drop(dm_guard)),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Always verify on-disk format version FIRST (never silently wipe/format!).
                        if let Some(ver) = hs.format_version().await?
                            && ver != COWFS_FORMAT_VERSION
                        {
                            return Err(Errno::EPROTONOSUPPORT);
                        }

                        // Case 2: `snapshot:<uuid>@<snap>` read-only mount.
                        if let Some(rest) = source.strip_prefix("snapshot:") {
                            let (vol, snap) = rest.split_once('@').ok_or(Errno::EINVAL)?;
                            if vol.is_empty() || snap.is_empty() {
                                return Err(Errno::EINVAL);
                            }
                            // R7-H12 (#134): When packaged native `early_init` mounts a subvolume
                            // (e.g. `/sysroot/home`, `subvol=@home`) of the already-verified Stage
                            // 1 snapshot root, serve it directly from that verified handle instead
                            // of reopening by mutable snapshot name.
                            if !acquiring_sysroot
                                && let Some(verified_snap) =
                                    root_pin_ctx_m.verified_snapshot_for(vol, snap)?
                            {
                                return mount_verified_snapshot_subvol(&verified_snap, &opts.subvol);
                            }
                            let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                .with_subvol(&opts.subvol);
                            let fs = Rc::new(
                                CowFs::open(
                                    Rc::clone(&hs),
                                    Rc::clone(&ps),
                                    VolumeId(vol.to_string()),
                                    CowFsOpenMode::Snapshot(snap.to_string()),
                                    cfg,
                                )
                                .await?,
                            );
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                vol,
                                Some(snap),
                                &opts.subvol,
                                &fs.current_head().root,
                            ) {
                                let _ = fs.close_clean().await;
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) = verify_amutable_root_layout_errno(
                                    &fs,
                                    &format!("{vol}@{snap}"),
                                )
                                .await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                return Err(errno);
                            }
                            if acquiring_sysroot {
                                root_pin_ctx_m.set_pending_snapshot_fs(&fs);
                            }
                            let root = fs.root();
                            let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_volume_device(dev),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 3: Existing already-mounted root volume subvolume view (e.g. `subvol=@home`).
                        // R5-H12 (#134): Always enforce the signed UKI `os.cowfs.root.sha384` pin
                        // when this reused subvolume view is mounted as Stage 1 `/sysroot`.
                        // R5-H17 (#134): Bind `CowFsVolumeDevice` to `&opts.subvol` (not primary `@`).
                        let existing_root = if opts.subvol != "@" {
                            root_cf_m.borrow().clone()
                        } else {
                            None
                        };
                        if let Some(existing) = existing_root {
                            let matches_existing = if let Some(vol) = source.strip_prefix("volume:") {
                                vol == existing.volume_id().0
                            } else if source == "/dev/vd0" {
                                true
                            } else if let Some(slot) = source.strip_prefix("/dev/") {
                                slot.starts_with("vd")
                                    && !slot.contains('/')
                                    && vblk_m
                                        .get(slot)
                                        .is_some_and(|d| d.volume_id() == existing.volume_id().0)
                            } else {
                                false
                            };
                            if matches_existing {
                                if !ro && existing.is_read_only() {
                                    return Err(Errno::EROFS);
                                }
                                if !existing.has_subvol(&opts.subvol) {
                                    return Err(Errno::ENOENT);
                                }
                                // R6-H8 / R7-H13 (#134): Require a clean, quiescent handle before
                                // reusing a live `CowFs` subvolume view during pinned `/sysroot`
                                // acquisition, and for signed read-only acquisition open an
                                // independent `CowFsOpenMode::ReadOnly` pinned handle rather than
                                // sharing the live writable parent's mutable overlay.
                                let pinned_sysroot = root_pin_ctx_m.is_acquiring_sysroot()
                                    && root_pin_ctx_m.has_expected_pin();
                                if pinned_sysroot && cowfs_has_dirty_overlay_seam(&existing) {
                                    return Err(Errno::EBUSY);
                                }
                                if pinned_sysroot && (ro || existing.is_read_only()) {
                                    return open_pinned_ro_subvol_isolated(
                                        &hs,
                                        &ps,
                                        &clk,
                                        &existing,
                                        &existing.volume_id().0,
                                        &opts.subvol,
                                        &root_pin_ctx_m,
                                        &mounts_m,
                                    )
                                    .await;
                                }
                                root_pin_ctx_m.verify_if_acquiring(
                                    &existing.volume_id().0,
                                    None,
                                    &opts.subvol,
                                    &existing.current_head().root,
                                )?;
                                let view = existing.open_subvol_view(&opts.subvol)?;
                                if acquiring_sysroot
                                    && let Err((errno, msg)) = verify_amutable_root_fs_errno(
                                        view.as_ref(),
                                        &format!("{}:{}", existing.volume_id().0, opts.subvol),
                                    )
                                    .await
                                {
                                    eprintln!("os-native: {msg}");
                                    return Err(errno);
                                }
                                let root = view.root();
                                let dev = Rc::new(cowfs_volume_device_for_subvol(
                                    Rc::clone(&existing),
                                    &opts.subvol,
                                ));
                                let backing = Rc::new(
                                    MountBacking::new(view, FsType::Cowfs)
                                        .with_ceilings(ro || existing.is_read_only(), false)
                                        .with_volume_device(dev),
                                );
                                return Ok(MountedFs {
                                    backing,
                                    root,
                                    root_in_fs: "/".to_string(),
                                });
                            }
                        }

                        // Case 3b: Reuse the already-open Stage 1 independent ESP (`volume:os-esp-boot-v1`)
                        // when Stage 1 `early_init` mounts `/sysroot/boot` or Stage 2 mounts `/boot`
                        // (`BOOT-R3-P1-03`). When explicitly selected as `/sysroot` itself, enforce
                        // the signed UKI `os.cowfs.root.sha384` head pin (`R4-H17`).
                        let existing_esp = if source.strip_prefix("volume:")
                            == Some(abi::boot::ESP_VOLUME_ID)
                        {
                            esp_cf_m.borrow().clone()
                        } else {
                            None
                        };
                        if let Some(esp_fs) = existing_esp {
                            // R6-H8 (#134): Require the requested subvolume to exist, reject a
                            // dirty overlay during pinned `/sysroot` acquisition, and mount/wrap
                            // the exact requested `opts.subvol` instead of unconditionally serving
                            // `esp_fs.root()`.
                            if !esp_fs.has_subvol(&opts.subvol) {
                                return Err(Errno::ENOENT);
                            }
                            let pinned_sysroot = root_pin_ctx_m.is_acquiring_sysroot()
                                && root_pin_ctx_m.has_expected_pin();
                            if pinned_sysroot && cowfs_has_dirty_overlay_seam(&esp_fs) {
                                return Err(Errno::EBUSY);
                            }
                            let esp_ro = ro || esp_fs.is_read_only() || volatile_m.get();
                            if pinned_sysroot && esp_ro {
                                return open_pinned_ro_subvol_isolated(
                                    &hs,
                                    &ps,
                                    &clk,
                                    &esp_fs,
                                    abi::boot::ESP_VOLUME_ID,
                                    &opts.subvol,
                                    &root_pin_ctx_m,
                                    &mounts_m,
                                )
                                .await;
                            }
                            root_pin_ctx_m.verify_if_acquiring(
                                abi::boot::ESP_VOLUME_ID,
                                None,
                                &opts.subvol,
                                &esp_fs.current_head().root,
                            )?;
                            let view = esp_fs.open_subvol_view(&opts.subvol)?;
                            if acquiring_sysroot
                                && let Err((errno, msg)) = verify_amutable_root_fs_errno(
                                    view.as_ref(),
                                    &format!("{}:{}", abi::boot::ESP_VOLUME_ID, opts.subvol),
                                )
                                .await
                            {
                                eprintln!("os-native: {msg}");
                                return Err(errno);
                            }
                            let root = view.root();
                            let dev = Rc::new(cowfs_volume_device_for_subvol(
                                Rc::clone(&esp_fs),
                                &opts.subvol,
                            ));
                            let backing = Rc::new(
                                MountBacking::new(view, FsType::Cowfs)
                                    .with_ceilings(esp_ro, false)
                                    .with_volume_device(dev),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 4: Primary RW/RO `os-cowfs` volume (`/dev/vd0` or `volume:<uuid>`).
                        // Reserve first-boot provisioning (`requested_vol = None`) strictly for an
                        // unprovisioned writable `/dev/vd0`; any unbound `/dev/vdX` or non-vblk
                        // `/dev/*` path fails closed with `ENODEV`/`ENOTBLK` (`BOOT-R3-P1-02`).
                        let requested_vol: Option<String> =
                            if let Some(u) = source.strip_prefix("volume:") {
                                if u.is_empty() {
                                    return Err(Errno::EINVAL);
                                }
                                Some(u.to_string())
                            } else if source == "/dev/vd0" {
                                match &profile_m.root {
                                    NativeRootSpec::CowFs { volume_uuid, .. } => {
                                        let existing = volume_uuid
                                            .clone()
                                            .or_else(|| root_uuid_m.borrow().clone());
                                        // Phase 4 (#135): Stage 1 `early_init` mounts `/sysroot`
                                        // strictly `MS_RDONLY`, so first-boot `/dev/vd0` seeding is
                                        // permitted during initial `/sysroot` acquisition and then
                                        // locked read-only at the VFS mount ceiling.
                                        if existing.is_none()
                                            && ro
                                            && !acquiring_sysroot
                                            && root_cf_m.borrow().is_none()
                                        {
                                            return Err(Errno::EROFS);
                                        }
                                        existing
                                    }
                                    _ => return Err(Errno::ENODEV),
                                }
                            } else if let Some(slot) = source.strip_prefix("/dev/") {
                                if !slot.starts_with("vd") || slot.contains('/') {
                                    return Err(Errno::ENOTBLK);
                                }
                                let dev = vblk_m.get(slot).ok_or(Errno::ENODEV)?;
                                Some(dev.volume_id().to_string())
                            } else {
                                return Err(Errno::ENOTBLK);
                            };

                        let writer_mode = if opts.excl {
                            WriterMode::Exclusive
                        } else {
                            WriterMode::ForkOnBusy
                        };

                        let is_sysroot_main_subvol = acquiring_sysroot && opts.subvol == "@";
                        let is_volatile = volatile_m.get();

                        let (fs, vol_uuid, first_seeded) = match requested_vol {
                            None => {
                                // `R2-M16`: Under `systemd.volatile=yes`, NEVER format a new
                                // persistent CowFS volume or persist an unprovisioned root UUID!
                                if is_volatile {
                                    return Err(Errno::EROFS);
                                }
                                // First boot: format new volume (`role=root`) & seed Amutable
                                // RootTemplate atomically.
                                let uuid = try_new_uuid_v4()?;
                                let vid = VolumeId(uuid.clone());
                                let now = (clk)();
                                CowFs::format_volume_with_role(
                                    &*hs,
                                    &*ps,
                                    vid.clone(),
                                    0,
                                    0,
                                    0o755,
                                    now,
                                    None,
                                    Some("root"),
                                )
                                .await?;
                                let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                    .with_subvol(&opts.subvol);
                                let fs = Rc::new(
                                    CowFs::open(
                                        Rc::clone(&hs),
                                        Rc::clone(&ps),
                                        vid.clone(),
                                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                                        cfg,
                                    )
                                    .await?,
                                );
                                if let Err(e) =
                                    seed_root_template_cowfs(&fs, &root_tpl, &blobs, &uuid).await
                                {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &uuid,
                                    None,
                                    &opts.subvol,
                                    &fs.current_head().root,
                                ) {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                if let NativeRootSpec::CowFs {
                                    ref mut volume_uuid,
                                    ..
                                } = profile_m.root
                                {
                                    *volume_uuid = Some(uuid.clone());
                                }
                                if let Err(e) = persist_boot_profile(&state_dir_m, &profile_m) {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                // In `systemd.volatile=yes` mode, reopen the newly seeded volume
                                // strictly `ReadOnly` so zero persistent disk writes can occur
                                // after first-boot provisioning.
                                let fs = if is_volatile {
                                    let _ = fs.close_clean().await;
                                    let ro_cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                        .with_subvol(&opts.subvol);
                                    Rc::new(
                                        CowFs::open(
                                            Rc::clone(&hs),
                                            Rc::clone(&ps),
                                            vid,
                                            CowFsOpenMode::ReadOnly,
                                            ro_cfg,
                                        )
                                        .await?,
                                    )
                                } else {
                                    fs
                                };
                                (fs, uuid, true)
                            }
                            Some(uuid) => {
                                let vid = VolumeId(uuid.clone());
                                // For persistent non-volatile Stage 1 `/sysroot` (`subvol=@`),
                                // open the underlying volume `ReadWrite` internally so `@var`,
                                // `@home`, and `@root` subvolume views stay persistently writable
                                // while the `@` root mount itself is locked strictly `MS_RDONLY`
                                // (`ceiling_rdonly = true`). Under `systemd.volatile=yes`, open
                                // strictly `ReadOnly` so zero disk writes are possible.
                                let want_rw = if is_sysroot_main_subvol {
                                    !is_volatile
                                } else {
                                    !ro
                                };
                                let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                    .with_subvol(&opts.subvol)
                                    .with_defer_orphan_reap(want_rw);
                                let fs = if want_rw {
                                    match CowFs::open(
                                        Rc::clone(&hs),
                                        Rc::clone(&ps),
                                        vid.clone(),
                                        CowFsOpenMode::ReadWrite(writer_mode),
                                        cfg,
                                    )
                                    .await
                                    {
                                        Ok(f) => Rc::new(f),
                                        Err(Errno::EROFS | Errno::EBUSY)
                                            if is_sysroot_main_subvol =>
                                        {
                                            let ro_cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                                .with_subvol(&opts.subvol);
                                            Rc::new(
                                                CowFs::open(
                                                    Rc::clone(&hs),
                                                    Rc::clone(&ps),
                                                    vid,
                                                    CowFsOpenMode::ReadOnly,
                                                    ro_cfg,
                                                )
                                                .await?,
                                            )
                                        }
                                        Err(e) => return Err(e),
                                    }
                                } else {
                                    Rc::new(
                                        CowFs::open(
                                            Rc::clone(&hs),
                                            Rc::clone(&ps),
                                            vid,
                                            CowFsOpenMode::ReadOnly,
                                            cfg,
                                        )
                                        .await?,
                                    )
                                };
                                let mounted_head = fs.current_head();
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &fs.volume_id().0,
                                    None,
                                    &opts.subvol,
                                    &mounted_head.root,
                                ) {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                if acquiring_sysroot
                                    && let Err((errno, msg)) =
                                        verify_amutable_root_layout_errno(&fs, &fs.volume_id().0)
                                            .await
                                {
                                    eprintln!("os-native: {msg}");
                                    let _ = fs.close_clean().await;
                                    return Err(errno);
                                }
                                match os_cowfs::fsck::verify_head(&*hs, &*ps, &mounted_head).await {
                                    Ok(rep) if rep.ok => {}
                                    Ok(_) => {
                                        let _ = fs.close_clean().await;
                                        return Err(Errno::EIO);
                                    }
                                    Err(e) => {
                                        let _ = fs.close_clean().await;
                                        return Err(e);
                                    }
                                }
                                if !fs.is_read_only()
                                    && !root_pin_ctx_m.has_expected_pin()
                                    && let Err(e) = fs.reap_orphans().await
                                {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                let actual_uuid = fs.volume_id().0.clone();
                                (fs, actual_uuid, false)
                            }
                        };

                        // Update `/dev/vd0` and `/run/os/root` strictly for the Stage 1 `/sysroot`
                        // root acquisition (never for later independent non-root CowFS mounts,
                        // e.g. after mounting a snapshot root at `/sysroot`, `R4-H17`).
                        let vol_dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                        let bind_as_root = acquiring_sysroot
                            || (source == "/dev/vd0"
                                && root_pin_ctx_m.verified_root().is_none()
                                && root_cf_m.borrow().is_none());
                        if bind_as_root {
                            if let Err(e) = rebind_vblk_slot(
                                &vblk_m,
                                &dev_m,
                                "vd0",
                                Rc::clone(&vol_dev) as Rc<dyn vfs::vblk::VolumeDevice>,
                            )
                            .await
                            {
                                let _ = fs.close_clean().await;
                                return Err(e);
                            }
                            let mut rcred = Cred::root();
                            rcred.umask = 0;
                            // Write `/run/os/root` onto `/run` so `early_init` sees the provisioned
                            // `volume_uuid`, `forked_from`, and `base_epoch` immediately!
                            let head = fs.current_head();
                            let root_meta_json = serde_json::to_vec_pretty(&json!({
                                "fstype": "cowfs",
                                "volume_uuid": vol_uuid,
                                "forked_from": fs.forked_from().map(|v| v.0),
                                "base_epoch": head.epoch,
                                "ephemeral_if_unmodified": head.ephemeral_if_unmodified,
                                "writer_mode": if opts.excl { "exclusive" } else { "fork_on_busy" },
                                "first_boot_seeded": first_seeded,
                                "mounted_at": (clk)().sec,
                            }))
                            .unwrap_or_default();
                            let os_dir = match run_m.lookup(&rcred, &run_m.root(), "os").await {
                                Ok(e) => Ok(e.handle),
                                Err(_) => run_m
                                    .mkdir(&rcred, &run_m.root(), "os", 0o755)
                                    .await
                                    .map(|e| e.handle),
                            };
                            if let Ok(os_h) = os_dir {
                                let _ = run_m.unlink(&rcred, &os_h, "root").await;
                                let mut o = OpenOptions::new();
                                o.write(true).create(true).truncate(true);
                                if let Ok((ent, open)) =
                                    run_m.create(&rcred, &os_h, "root", 0o444, &o).await
                                {
                                    let _ = run_m
                                        .write_at(&open, &root_meta_json, WriteAt::Offset(0))
                                        .await;
                                    let _ = run_m.release(&open).await;
                                    let _ = run_m
                                        .setattr(
                                            &rcred,
                                            &ent.handle,
                                            &SetAttr {
                                                mode: Some(0o444),
                                                uid: Some(0),
                                                gid: Some(0),
                                                ..SetAttr::default()
                                            },
                                        )
                                        .await;
                                }
                            }
                            *root_cf_m.borrow_mut() = Some(Rc::clone(&fs));
                            *root_uuid_m.borrow_mut() = Some(vol_uuid);
                        }
                        mounts_m.borrow_mut().push(Rc::clone(&fs));

                        let mount_ro = ro || is_sysroot_main_subvol || fs.is_read_only();
                        let root = fs.root();
                        let backing = Rc::new(
                            MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                .with_ceilings(mount_ro, false)
                                .with_volume_device(vol_dev),
                        );
                        Ok(MountedFs {
                            backing,
                            root,
                            root_in_fs: "/".to_string(),
                        })
                    })
                },
            );
        }

        // Register `FsType::Image` mounter for Stage 2 `/sysroot/usr` (`source == "release-v2"`).
        {
            let base_img = release.base.clone();
            let ext_imgs = release.extensions.clone();
            let blobs = release.blobs.clone();
            let clk = Rc::clone(&clock);
            factory.register_system_mounter(FsType::Image, move |cred, source, _flags, _data| {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if source != "release-v2" && source != "usr" {
                    return Err(Errno::ENOENT);
                }
                let entries = compose_system_image_entries(&base_img, &ext_imgs)
                    .map_err(|_| Errno::EINVAL)?;
                let img_fs = ImageFs::new(
                    FsId("image:stage2-usr".to_string()),
                    true,
                    (clk)(),
                    entries,
                    blobs.clone(),
                )?;
                let usr_root = img_fs.handle_at("/usr").ok_or(Errno::ENOENT)?;
                let backing = Rc::new(
                    MountBacking::new(Rc::new(img_fs), FsType::Image).with_ceilings(true, false),
                );
                Ok(MountedFs {
                    backing,
                    root: usr_root,
                    root_in_fs: "/usr".to_string(),
                })
            });
        }

        // Register async `FsType::TmpFs` mounter so `--root ephemeral` (`source == "ephemeral"`)
        // seeds `Kind::RootTemplate` onto a fresh in-memory root `tmpfs`, while normal `tmpfs`
        // mounts (like `/sysroot/tmp`) honor `mode=01777` etc.
        {
            let root_tpl = release.root_template.clone();
            let blobs = release.blobs.clone();
            let tmpfs_counter = Rc::new(Cell::new(10u64));
            let volatile_tmpfs = Rc::clone(&boot_volatile_flag);
            factory.register_async_system_mounter(
                FsType::TmpFs,
                move |cred, source, flags, data| {
                    let root_tpl = root_tpl.clone();
                    let blobs = blobs.clone();
                    let volatile_tmpfs = Rc::clone(&volatile_tmpfs);
                    let dev_id = tmpfs_counter.get();
                    tmpfs_counter.set(dev_id + 1);
                    Box::pin(async move {
                        let mem = if source == "ephemeral" {
                            let mem = Rc::new(MemFs::new(
                                FsId(format!("tmpfs:{source}:{dev_id}")),
                                dev_id,
                                0,
                                0,
                                0o755,
                                Box::new(|| {
                                    let ts = now_timespec();
                                    (ts.sec, ts.nsec)
                                }),
                            ));
                            populate_ephemeral_root_tmpfs(&mem, &root_tpl, &blobs).await?;
                            mem
                        } else {
                            Rc::new(MemFs::from_mount_options(
                                FsId(format!("tmpfs:{source}:{dev_id}")),
                                dev_id,
                                &cred,
                                data.as_deref(),
                                Box::new(|| {
                                    let ts = now_timespec();
                                    (ts.sec, ts.nsec)
                                }),
                            )?)
                        };
                        let root = mem.root();
                        // `R2-H10`: Enforce RO ceiling on `--root ephemeral` unless
                        // `systemd.volatile=yes` is explicitly active.
                        let ro_ceiling =
                            flags.rdonly || (source == "ephemeral" && !volatile_tmpfs.get());
                        let backing = Rc::new(
                            MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)
                                .with_ceilings(ro_ceiling, false),
                        );
                        Ok(MountedFs {
                            backing,
                            root,
                            root_in_fs: "/".to_string(),
                        })
                    })
                },
            );
        }

        let root_backing = Rc::new(MountBacking::new(
            stage1_fs as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let vfs = Vfs::boot(&instance_id, root_backing, "initramfs", factory.clone())
            .await
            .map_err(|e| format!("Vfs::boot: {e:?}"))?;

        // Wire 100% local `ProcBridge` hooks.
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

        // 3. `/proc` (100% local).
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
        .await
        .map_err(|e| format!("mount /proc: {e:?}"))?;

        // 3b. `/sys` (`SysFs` backed by live `vblk`/`loop`/`dm`/`tun`) and `/sys/fs/cgroup` (`CgroupFs`).
        {
            let sys_provider = RegistrySysFsProvider::new()
                .with_vblk(Rc::clone(&vblk))
                .with_loop(loop_reg.clone())
                .with_dm(Arc::clone(&dm_reg))
                .with_tun(Rc::clone(&tun_reg));
            let cg_bridge: Rc<dyn CgroupBridge> = Rc::new(NativeCgroupBridge {
                proc_table: Rc::clone(&proc_table),
            });
            let sys_provider_mounter = sys_provider.clone();
            factory.register_system_mounter(FsType::SysFs, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(new_sysfs(
                    FsId("sysfs".to_string()),
                    now_timespec(),
                    sys_provider_mounter.clone(),
                ));
                let root = fs.root();
                Ok(MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::SysFs)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let cg_bridge_mounter = Rc::clone(&cg_bridge);
            factory.register_system_mounter(FsType::Cgroup2, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(CgroupFs::new(
                    FsId("cgroup2".to_string()),
                    now_timespec(),
                    Rc::clone(&cg_bridge_mounter),
                ));
                let root = fs.root();
                Ok(MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::Cgroup2)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let km_mounter = vfs.kern_mounts().clone();
            factory.register_system_mounter(FsType::DebugFs, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(new_debugfs(
                    FsId("debugfs".to_string()),
                    now_timespec(),
                    Some(km_mounter.clone()),
                ));
                let root = fs.root();
                Ok(MountedFs {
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
            .await
            .map_err(|e| format!("mount /sys: {e:?}"))?;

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
            .await
            .map_err(|e| format!("mount /sys/fs/cgroup: {e:?}"))?;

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
            .await
            .map_err(|e| format!("mount /sys/kernel/security: {e:?}"))?;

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
            .await
            .map_err(|e| format!("mount /sys/kernel/debug: {e:?}"))?;
        }

        // 4. Local `/dev` and `/dev/pts`.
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
        .await
        .map_err(|e| format!("mount /dev: {e:?}"))?;

        let dev_pts = Rc::new(DevPtsFs::new(
            FsId("devpts".to_string()),
            1,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
            DefaultDeviceBackend,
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
        .await
        .map_err(|e| format!("mount /dev/pts: {e:?}"))?;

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
        .await
        .map_err(|e| format!("mount /dev/mqueue: {e:?}"))?;

        // 5. `/run` (`tmpfs` carrying `/run/os/boot-profile.json`, `/run/os/root`, sockets).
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
        .await
        .map_err(|e| format!("mount /run: {e:?}"))?;

        // 6. Stage 1 `/usr` (`ro,nodev` `ImageFs` from signed `Kind::Initramfs`).
        let s1_usr_entries = image_to_vfs_entries(&release.initramfs);
        let s1_usr_fs = ImageFs::new(
            FsId("image:stage1-usr".to_string()),
            true,
            boot_ts,
            s1_usr_entries,
            release.blobs.clone(),
        )
        .map_err(|e| format!("stage1 ImageFs: {e:?}"))?;
        if let Some(h) = s1_usr_fs.handle_at("/usr") {
            let usr_backing = Rc::new(
                MountBacking::new(Rc::new(s1_usr_fs), FsType::Image).with_ceilings(true, false),
            );
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                usr_backing,
                Some((h, "/usr".to_string())),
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
            .await
            .map_err(|e| format!("mount stage1 /usr: {e:?}"))?;
        }

        // 7. Write `/run/os/boot-profile.json` (`0444`).
        let _ = vfs.mkdirat(1, StartAnchor::Root, "/run/os", 0o755).await;
        let profile_bytes =
            serde_json::to_vec_pretty(&boot_profile).map_err(|e| format!("profile json: {e}"))?;
        write_file_on_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444)
            .await
            .map_err(|e| format!("write {BOOT_PROFILE_PATH}: {e:?}"))?;

        // 7b. Open/seed the independent native ESP (`os-esp-boot-v1`), resolve the single BLS
        //     entry + cmdline (`root=`, `os.usr=`, `init=`, `os.sysext=`, `os.confext=`,
        //     `systemd.volatile=`), discover `.extra.d/` sidecars + `/boot/homed-keys/*.json`
        //     pins BEFORE consuming `loader/oneshot`, stage verified `/.extra/` RO `MemFs`,
        //     mount ESP at Stage 1 `/boot`, write `/run/os/boot-policy.json` &
        //     `/run/os/boot-entry.json`, and set `/proc/cmdline` (`BOOT-R3-P1-03` / `#135`).
        let mut initial_locked_policy: Option<abi::boot::LockedBootPolicy> = None;
        let mut ext_ctl = crate::ext_ctl::NativeExtController::default();
        let mut homed_ctl = crate::homed_ctl::NativeHomedController::default();
        let mut boot_ctl = crate::boot_ctl::NativeBootCtlController::new(state_dir.clone());
        boot_ctl.trusted_anchor = release.trust.clone();
        boot_ctl.trusted_anchor_raw = release.trust_raw.clone();
        if let Some(trust) = release.trust.as_ref() {
            homed_ctl
                .signers
                .load_from_trust(trust)
                .map_err(|e| format!("load trusted homed signers from trust bundle: {e}"))?;
        }
        let mut stage1_extra_fs: Option<Rc<MemFs>> = None;
        if !boot_profile.recovery {
            if release.initramfs_sha384 != release.release.initramfs {
                return Err(
                    "mounted initramfs image digest does not match selected release.initramfs"
                        .into(),
                );
            }
            let signed_kernel = release
                .kernel_descriptor_raw
                .as_deref()
                .zip(release.kernel_signature_raw.as_deref());
            let signed_initramfs = release
                .initramfs_descriptor_raw
                .as_deref()
                .zip(release.initramfs_signature_raw.as_deref());
            let release_seq = release
                .release
                .effective_release_seq()
                .map_err(|e| format!("invalid release_seq: {e}"))?;
            let release_binding = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &release.release.kernel_descriptor_sha384,
                client_kernel_sha384: &release.release.loader.client_kernel_sha384,
                initramfs_sha384: &release.initramfs_sha384,
                initramfs_descriptor_sha384: release.initramfs_descriptor_sha384.as_deref(),
                root_template_sha384: Some(&release.release.root_template),
                release_seq,
            };
            let NativeResolvedStage1Esp {
                esp: esp_fs,
                esp_ro,
                active: active_entry,
                cmdline: effective_cmdline,
                locked_policy,
                verified_sidecars,
                verified_homed_keys,
                boot_esp_publisher_pins,
                boot_state: resolved_boot_state,
                security_state: resolved_security_state,
            } = resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&head_store),
                Rc::clone(&pack_store),
                &boot_profile,
                Rc::clone(&clock),
                release.trust.as_ref(),
                release.trust_raw.as_deref(),
                signed_kernel,
                signed_initramfs,
                Some(release_binding),
                Some(&state_dir),
            )
            .await?;
            boot_ctl.boot_state = resolved_boot_state;
            boot_ctl.security_state = resolved_security_state;
            boot_ctl.esp_fs = Some(Rc::clone(&esp_fs));
            boot_ctl.active_boot_entry = Some(active_entry.clone());
            boot_volatile_flag.set(locked_policy.volatile_mode);
            vfs.set_volatile_overlay_allowed(locked_policy.volatile_mode);

            // Re-verify & load Stage 0 ESP `/boot/homed-keys/*.json` against
            // `locked_policy.homed_signer_pins` (zero TOCTOU re-read from ESP!).
            if verified_homed_keys.len() != locked_policy.homed_signer_pins.len() {
                let _ = esp_fs.close_clean().await;
                return Err(
                    "ESP homed signer count diverges from LockedBootPolicy.homed_signer_pins"
                        .into(),
                );
            }
            for ((pin, raw), locked_pin) in verified_homed_keys
                .iter()
                .zip(locked_policy.homed_signer_pins.iter())
            {
                if pin != locked_pin || os_image::digest(raw) != locked_pin.sha384 {
                    let _ = esp_fs.close_clean().await;
                    return Err(format!(
                        "ESP homed signer '{}' SHA-384 mismatch against LockedBootPolicy",
                        pin.name
                    ));
                }
                match homed_ctl.signers.add_signer_json(raw) {
                    Ok(_) => {}
                    Err(crate::homed_seam::HomedError::RevokedSigner(kid)) => {
                        eprintln!(
                            "os-native: skipping revoked ESP homed signer '{}' ({kid})",
                            pin.name
                        );
                    }
                    Err(e) => {
                        let _ = esp_fs.close_clean().await;
                        return Err(format!("load ESP homed signer '{}': {e}", pin.name));
                    }
                }
            }

            // Stage verified `.extra.d/` sidecar bytes into immutable RO `/.extra` MemFs
            // (re-verifying SHA-384 against `locked_policy.extra_sidecars`, zero TOCTOU!).
            let extra_mem = match crate::ext_ctl::build_verified_stage1_extra_memfs(
                &verified_sidecars,
                &locked_policy,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            )
            .await
            {
                Ok(m) => m,
                Err(msg) => {
                    let _ = esp_fs.close_clean().await;
                    return Err(msg);
                }
            };
            let extra_backing = Rc::new(
                MountBacking::new(Rc::clone(&extra_mem) as Rc<dyn Filesystem>, FsType::TmpFs)
                    .with_ceilings(true, false),
            );
            if let Err(e) = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    extra_backing,
                    None,
                    "stage1-extra",
                    "/.extra",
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
                .await
            {
                let _ = esp_fs.close_clean().await;
                return Err(format!("mount Stage 1 /.extra: {e:?}"));
            }
            stage1_extra_fs = Some(extra_mem);
            ext_ctl.esp_fs = Some(Rc::clone(&esp_fs) as Rc<dyn Filesystem>);
            ext_ctl.boot_esp_publisher_pins = Some(boot_esp_publisher_pins);
            homed_ctl.esp_fs = Some(Rc::clone(&esp_fs));

            let uki_cowtree_pin = match active_entry.kernel.as_ref() {
                Some(kdesc) => resolve_native_uki_cowtree_root_pin(
                    kdesc.expected_root_sha384.as_deref(),
                    kdesc.expected_root_kind.as_deref(),
                    Some(&release.release.root_template),
                ),
                None => Ok(None),
            };
            let uki_cowtree_pin = match uki_cowtree_pin {
                Ok(pin) => pin,
                Err(msg) => {
                    let _ = esp_fs.close_clean().await;
                    return Err(format!("UKI root pin rejected (EACCES): {msg}"));
                }
            };
            if uki_cowtree_pin.is_some()
                && matches!(locked_policy.root_target, abi::boot::RootTarget::Ephemeral)
            {
                let _ = esp_fs.close_clean().await;
                return Err(
                    "UKI root pin rejected (EACCES): os.cowfs.root.sha384 cannot be satisfied by ephemeral tmpfs root"
                        .into(),
                );
            }
            sysroot_pin_ctx.set_expected_pin(uki_cowtree_pin);
            let esp_backing = Rc::new(
                MountBacking::new(Rc::clone(&esp_fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_ceilings(esp_ro, false)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                        &esp_fs,
                    )))),
            );
            if let Err(e) = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    esp_backing,
                    None,
                    &format!("cowfs:{}", abi::boot::ESP_VOLUME_ID),
                    "/boot",
                    MountFlags {
                        rdonly: esp_ro,
                        ..MountFlags::default()
                    },
                    if esp_ro { mount_flags::MS_RDONLY } else { 0 },
                    None,
                )
                .await
            {
                let _ = esp_fs.close_clean().await;
                return Err(format!("mount Stage 1 /boot ESP: {e:?}"));
            }
            let policy_bytes = match serde_json::to_vec_pretty(&locked_policy) {
                Ok(b) => b,
                Err(e) => {
                    let _ = esp_fs.close_clean().await;
                    return Err(format!("boot-policy json: {e}"));
                }
            };
            if let Err(e) =
                write_file_on_vfs(&vfs, abi::boot::BOOT_POLICY_PATH, &policy_bytes, 0o444).await
            {
                let _ = esp_fs.close_clean().await;
                return Err(format!("write {}: {e:?}", abi::boot::BOOT_POLICY_PATH));
            }
            let entry_bytes = match serde_json::to_vec_pretty(&active_entry) {
                Ok(b) => b,
                Err(e) => {
                    let _ = esp_fs.close_clean().await;
                    return Err(format!("boot-entry json: {e}"));
                }
            };
            if let Err(e) =
                write_file_on_vfs(&vfs, abi::boot::ACTIVE_BOOT_ENTRY_PATH, &entry_bytes, 0o444)
                    .await
            {
                let _ = esp_fs.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot::ACTIVE_BOOT_ENTRY_PATH
                ));
            }
            if let Some(ref attempt) = boot_ctl.boot_state.active_attempt
                && let Err(e) = crate::boot_ctl::project_boot_attempt_json(&vfs, attempt).await
            {
                let _ = esp_fs.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot_ctl::BOOT_ATTEMPT_RUNTIME_PATH
                ));
            }
            if let Err(e) =
                crate::boot_ctl::project_security_state_json(&vfs, &boot_ctl.security_state).await
            {
                let _ = esp_fs.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot_ctl::SECURITY_STATE_RUNTIME_PATH
                ));
            }
            if let Err(e) = crate::boot_ctl::project_soft_reboot_count(&vfs, 0).await {
                let _ = esp_fs.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot_ctl::SOFT_REBOOT_COUNT_PATH
                ));
            }
            vfs.set_cmdline(effective_cmdline);
            initial_locked_policy = Some(locked_policy);
            *esp_cowfs_cell.borrow_mut() = Some(Rc::clone(&esp_fs));
            cowfs_mounts.borrow_mut().push(esp_fs);
        } else {
            boot_ctl.boot_state = crate::boot_ctl::load_host_boot_state(&state_dir)?;
            let mut sec = crate::boot_ctl::load_host_security_state(&state_dir)?;
            if let Some(t) = release.trust.as_ref() {
                sec.merge_monotonic(&crate::boot_ctl::security_state_from_trust(
                    t,
                    release.trust_raw.as_deref(),
                    (clock)().sec,
                ));
            }
            boot_ctl.security_state = sec;
            let _ =
                crate::boot_ctl::project_security_state_json(&vfs, &boot_ctl.security_state).await;
            let _ = crate::boot_ctl::project_soft_reboot_count(&vfs, 0).await;
        }

        let pid1_sig = SignalControl::new();
        let mut sig_ctrls = HashMap::new();
        sig_ctrls.insert(1, Arc::clone(&pid1_sig));

        let exportd_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/exportd" || e.path == "/usr/bin/exportd.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let init_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/init" || e.path == "/usr/bin/init.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let kubelet_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/kubelet" || e.path == "/usr/bin/kubelet.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let netd_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/netd" || e.path == "/usr/bin/netd.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let trusted_gui_digests = extract_trusted_gui_digests(&release.base);

        let mut actor = Self {
            instance_id,
            state_dir,
            release: Some(release),
            boot_profile,
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store,
            pack_store,
            cowfs_mounts,
            dm_cowfs_mounts,
            detached_dm_cowfs_to_close,
            #[cfg(test)]
            fail_detached_dm_close_clean: Cell::new(None),
            root_cowfs,
            root_volume_uuid,
            sysroot_pin_ctx,
            ext: ext_ctl,
            homed: homed_ctl,
            boot_ctl,
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: false,
            boot_volatile_mode: boot_volatile_flag.get(),
            stage1_extra_fs,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::new(netd_config),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384,
            init_pids: HashSet::new(),
            init_sha384,
            kubelet_pids: HashSet::new(),
            kubelet_sha384,
            netd_pids: HashSet::new(),
            netd_sha384,
            trusted_gui_digests,
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls,
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock,
            closed: false,
        };
        if let Some(policy) = initial_locked_policy {
            actor
                .lock_boot_policy(policy)
                .map_err(|e| format!("lock boot policy: {e}"))?;
        }

        // Load `/init` (`early_init.wasm`) for PID 1.
        let pid1_image = match actor
            .load_executable(
                1,
                "/init",
                vec!["/init".to_string()],
                vec![
                    "PATH=/usr/bin:/bin:/sbin".to_string(),
                    "OS_BOOT_STAGE=1".to_string(),
                ],
                false,
            )
            .await
        {
            Ok(img) => img,
            Err(e) => {
                if let Err(ce) = actor.close_all_cowfs_clean_with_retry().await {
                    eprintln!("os-native: boot_host rollback storage close failed: {ce}");
                }
                return Err(format!("load Stage 1 /init: {e:?}"));
            }
        };

        Ok((actor, pid1_sig, pid1_image))
    }

    fn anchor_to_start(anchor: KAnchor) -> StartAnchor {
        match anchor {
            KAnchor::Root => StartAnchor::Root,
            KAnchor::Cwd => StartAnchor::AtFdCwd,
            KAnchor::Kfd(fd) => StartAnchor::DirFd(fd),
        }
    }

    fn peer_cred_for(&self, pid: u32) -> Result<PeerCred, Errno> {
        let tbl = self.proc_table.borrow();
        let snap = tbl.proc_snapshot(pid).ok_or(Errno::ESRCH)?;
        Ok(PeerCred {
            pid: snap.pid,
            uid: snap.uid,
            gid: snap.gid,
        })
    }

    fn identity_for(&self, pid: u32) -> Result<Identity, Errno> {
        self.vfs.process_cred(pid).map(|c| c.identity).or_else(|_| {
            let tbl = self.proc_table.borrow();
            let snap = tbl.proc_snapshot(pid).ok_or(Errno::ESRCH)?;
            Ok(Identity {
                id: snap.uid,
                group: snap.gid,
                groups: BTreeSet::from([snap.gid]),
            })
        })
    }

    fn deliver_signals(&self, deliveries: Vec<os_kernel::proc_table::SignalDelivery>) {
        let mut any = false;
        for d in deliveries {
            if let Some(ctrl) = self.sig_ctrls.get(&d.pid) {
                ctrl.deliver(d.signal);
                any = true;
            }
        }
        if any {
            self.wake.notify();
        }
    }

    fn effective_memory_limit(&self, cgroup: &str) -> Option<u64> {
        let tbl = self.proc_table.borrow();
        let mut best: Option<u64> = None;
        for anc in os_kernel::local_cgroups::ancestors(cgroup) {
            if let Ok(val) = tbl.cgroup_stat(&anc)
                && let Some(lim) = val
                    .get("memory.max")
                    .or_else(|| val.get("memory_max"))
                    .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()))
                && lim > 0
            {
                best = Some(best.map_or(lim, |b| b.min(lim)));
            }
        }
        best
    }

    async fn load_executable(
        &self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
    ) -> Result<LoadedImage, Errno> {
        let path_env = env
            .iter()
            .find_map(|e| e.strip_prefix("PATH="))
            .map(str::to_string);
        let resolved = self
            .vfs
            .resolve_exec(pid, file, argv, path_env.as_deref(), search)
            .await?;
        let cred = self.vfs.process_cred(pid)?;
        let size = resolved.entry.metadata.size;
        if size > abi::EXEC_MAX {
            let _ = resolved.file.close().await;
            return Err(Errno::EFBIG);
        }
        let mut raw = Vec::with_capacity(size as usize);
        let mut off = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match resolved.file.read_at_as(&cred, &mut buf, off).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    off += n as u64;
                }
                Err(e) => {
                    let _ = resolved.file.close().await;
                    return Err(e);
                }
            }
        }
        let _ = resolved.file.close().await;

        if raw.starts_with(b"\x7fELF") || !raw.starts_with(b"\0asm") {
            return Err(Errno::ENOEXEC);
        }

        let raw_sha384 = os_image::digest(&raw);
        let (wasm_bytes, is_rv1) = match self
            .release
            .as_ref()
            .map(|r| r.load_rv1_for_raw_sha384(&raw_sha384))
            .transpose()?
            .flatten()
        {
            Some(rv1) => (rv1, true),
            None => (raw, false),
        };
        let cgroup = self
            .proc_table
            .borrow()
            .proc_snapshot(pid)
            .map(|s| s.cgroup)
            .unwrap_or_else(|| "/".to_string());
        let memory_limit_bytes = self.effective_memory_limit(&cgroup);

        Ok(LoadedImage {
            resolved_path: resolved.resolved_path,
            argv: resolved.argv,
            env,
            raw_sha384,
            wasm_bytes,
            is_rv1,
            memory_limit_bytes,
        })
    }

    fn encode_rights_fd(&mut self, pid: u32, rfd: RightsFd) -> Result<InFlightFd, Errno> {
        match rfd {
            RightsFd::Kfd {
                kfd,
                is_dir,
                path_only,
                readable,
                writable,
                append,
                device,
                ..
            } => {
                let file = self.vfs.get_file(pid, kfd)?;
                Ok(InFlightFd::VfsFile {
                    file,
                    origin_pid: pid,
                    origin_token: None,
                    picker: None,
                    is_dir,
                    mount_ns: false,
                    device,
                    read: readable,
                    writable,
                    append,
                    path_only,
                })
            }
            RightsFd::UnixSock { sock_id, .. } => Ok(InFlightFd::UnixSocket(sock_id as SockId)),
            other @ (RightsFd::Pipe { .. }
            | RightsFd::PtyMaster { .. }
            | RightsFd::PtySlave { .. }) => {
                let handle = self.next_rights_handle;
                self.next_rights_handle = self.next_rights_handle.wrapping_add(1).max(1);
                let (master, number, readable, writable) = match &other {
                    RightsFd::PtyMaster { pty } => (true, pty.number, true, true),
                    RightsFd::PtySlave {
                        pty,
                        readable,
                        writable,
                    } => (false, pty.number, *readable, *writable),
                    RightsFd::Pipe { handle: ph } => (false, u32::MAX, !ph.is_writer, ph.is_writer),
                    _ => unreachable!(),
                };
                self.rights_side_table.insert(handle, other);
                Ok(InFlightFd::Pty {
                    handle,
                    master,
                    number,
                    readable,
                    writable,
                })
            }
        }
    }

    fn decode_rights_fd(
        &mut self,
        receiver_pid: u32,
        cloexec: bool,
        in_fd: InFlightFd,
    ) -> Result<RightsFd, Errno> {
        match in_fd {
            InFlightFd::VfsFile {
                file,
                is_dir,
                device,
                read,
                writable,
                append,
                path_only,
                ..
            } => {
                let kfd = self.vfs.insert_file(receiver_pid, file, cloexec)?;
                Ok(RightsFd::Kfd {
                    kfd,
                    is_dir,
                    path_only,
                    readable: read,
                    writable,
                    append,
                    nonblock: false,
                    device,
                })
            }
            InFlightFd::UnixSocket(sock_id) => {
                let info = self.socks.describe(receiver_pid, sock_id)?;
                Ok(RightsFd::UnixSock {
                    sock_id: u64::from(sock_id),
                    sock_type: info.sock_type.to_raw(),
                })
            }
            InFlightFd::Pty { handle, .. } => {
                self.rights_side_table.remove(&handle).ok_or(Errno::EBADF)
            }
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    pub(crate) async fn load_executable_pub(
        &self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
    ) -> Result<LoadedImage, Errno> {
        self.load_executable(pid, file, argv, env, search).await
    }

    /// Terminal teardown close helper (`R5-H7` / `R6-M19`): invokes `close_all_cowfs_clean()`
    /// and, if the first attempt fails (e.g., transient detached `DmCowFs` flush error), logs the
    /// error and retries once so a single transient flush failure never silently drops dirty state.
    pub(crate) async fn close_all_cowfs_clean_with_retry(&mut self) -> Result<bool, String> {
        match self.close_all_cowfs_clean().await {
            Ok(v) => Ok(v),
            Err(first_err) => {
                eprintln!(
                    "os-native: close_all_cowfs_clean failed ({first_err}); retrying once before teardown"
                );
                match self.close_all_cowfs_clean().await {
                    Ok(v) => Ok(v),
                    Err(retry_err) => {
                        eprintln!(
                            "os-native: final close_all_cowfs_clean retry failed: {retry_err}"
                        );
                        Err(retry_err)
                    }
                }
            }
        }
    }

    /// The owner must commit its output volumes before closing CowFs and replying to shutdown.
    pub(crate) async fn run_sandbox_loop(
        &mut self,
        mut rx: mpsc::UnboundedReceiver<KernelCmd>,
    ) -> Option<tokio::sync::oneshot::Sender<Result<bool, String>>> {
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(KernelCmd::Shutdown { reply }) => {
                            self.overlay.shutdown_all();
                            for ctrl in self.sig_ctrls.values() {
                                ctrl.deliver(abi::SIGKILL);
                            }
                            self.wake.notify();
                            return Some(reply);
                        }
                        Some(other) => {
                            self.handle_cmd(other).await;
                            let _ = self.drain_detached_dm_cowfs_to_close().await;
                            self.overlay.drain_pending(&self.tun_reg);
                        }
                        None => {
                            self.overlay.shutdown_all();
                            return None;
                        }
                    }
                }
                Some(ev) = self.overlay.actor_rx.recv() => {
                    self.overlay.apply_event(&self.tun_reg, ev);
                }
            }
        }
    }

    /// Drain a specific batch of detached `(DmCowFs, dm_guard)` pairs, re-queuing any failed
    /// items onto `self.detached_dm_cowfs_to_close` (preserving their dirty overlays and keeping
    /// their `dm_guard` alive for retry) and returning the first error encountered.
    async fn drain_detached_dm_cowfs_batch(&self, batch: Vec<DetachedDmCowFs>) -> Result<(), Errno> {
        let mut retry: Vec<DetachedDmCowFs> = Vec::new();
        let mut first_err: Option<Errno> = None;
        for (fs, dm_guard) in batch {
            let close_res = {
                #[cfg(test)]
                {
                    if let Some(errno) = self.fail_detached_dm_close_clean.take() {
                        Err(errno)
                    } else {
                        fs.close_clean().await
                    }
                }
                #[cfg(not(test))]
                {
                    fs.close_clean().await
                }
            };
            if let Err(e) = close_res {
                eprintln!(
                    "os-native: detached DmCowFs close_clean failed ({e:?}); retaining dirty fs and dm_guard for retry"
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
                retry.push((fs, dm_guard));
            } else {
                drop(fs);
                drop(dm_guard);
            }
        }
        if !retry.is_empty() {
            let mut queue = self.detached_dm_cowfs_to_close.borrow_mut();
            queue.extend(retry);
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Flush and cleanly close every dirty `DmCowFs` queued by `MountBacking::on_release`
    /// (e.g., after `MNT_DETACH` lazy unmount or final FD close on a detached mount) BEFORE
    /// dropping the `DmCowFs` and releasing its `DmMountGuard` (`R4-H7` / `R5-H7`).
    ///
    /// Whenever `fs.close_clean().await` returns `Err(e)`, `(fs, dm_guard)` is re-queued back
    /// onto `self.detached_dm_cowfs_to_close` (preserving the uncommitted dirty overlay and
    /// keeping `dm_guard` alive for retry) and the first error is returned after attempting all
    /// queued items.
    pub(crate) async fn drain_detached_dm_cowfs_to_close(&self) -> Result<(), Errno> {
        let pending: Vec<DetachedDmCowFs> =
            std::mem::take(&mut *self.detached_dm_cowfs_to_close.borrow_mut());
        self.drain_detached_dm_cowfs_batch(pending).await
    }

    /// Perform `vfs.umount2` and propagate drain errors ONLY for `DmCowFs` mounts detached by
    /// THIS specific `umount2` call (`R6-M20`). Any previously queued detached mounts are still
    /// best-effort retried (with failures retained in `self.detached_dm_cowfs_to_close` for
    /// periodic flush / `commit_all_cowfs` / `close_all_cowfs_clean`) without attributing their
    /// errors to an unrelated unmount.
    async fn umount2_and_drain_own_detached(
        &self,
        pid: u32,
        target: &str,
        flags: u32,
    ) -> Result<(), Errno> {
        let pre_len = self.detached_dm_cowfs_to_close.borrow().len();
        let res = self.vfs.umount2(pid, target, flags).await;
        let (pre_existing, newly_detached) = {
            let mut queue = self.detached_dm_cowfs_to_close.borrow_mut();
            let split_at = pre_len.min(queue.len());
            let newly = queue.split_off(split_at);
            let pre = std::mem::take(&mut *queue);
            (pre, newly)
        };
        let _ = self.drain_detached_dm_cowfs_batch(pre_existing).await;
        let own_drain_res = self.drain_detached_dm_cowfs_batch(newly_detached).await;
        res.and(own_drain_res)
    }

    async fn flush_dirty_cowfs_if_due(&self) {
        let _ = self.drain_detached_dm_cowfs_to_close().await;
        for m in self.homed.active_mounts.values() {
            if m.cowfs.dirty_deadline_elapsed() {
                let _ = m.cowfs.commit_tx_group().await;
            }
        }
        let dm_mounts: Vec<_> = self.dm_cowfs_mounts.borrow().clone();
        for fs in dm_mounts {
            if fs.dirty_deadline_elapsed() {
                let _ = fs.commit_tx_group().await;
            }
        }
        let mounts: Vec<_> = self.cowfs_mounts.borrow().clone();
        for fs in mounts {
            if fs.dirty_deadline_elapsed() {
                let _ = fs.commit_tx_group().await;
            }
        }
    }

    async fn commit_all_cowfs(&self) -> Result<(), Errno> {
        self.drain_detached_dm_cowfs_to_close().await?;
        for m in self.homed.active_mounts.values() {
            m.cowfs.commit_tx_group().await.map(|_| ())?;
        }
        let dm_mounts: Vec<_> = self.dm_cowfs_mounts.borrow().clone();
        for fs in dm_mounts {
            fs.commit_tx_group().await.map(|_| ())?;
        }
        let mounts: Vec<_> = self.cowfs_mounts.borrow().clone();
        for fs in mounts {
            fs.commit_tx_group().await.map(|_| ())?;
        }
        Ok(())
    }

    async fn close_all_cowfs_clean(&mut self) -> Result<bool, String> {
        if self.closed {
            return Ok(true);
        }
        // Commit & close detached + active `homed` + dm-crypt CowFs containers BEFORE removing
        // dm-crypt mappings and closing backing CowFs volumes (`R4-H7` / `R5-H7`).
        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
        self.drain_detached_dm_cowfs_to_close()
            .await
            .map_err(|e| format!("detached dm cowfs close_clean: {e:?}"))?;
        self.homed.commit_and_close_all(&dm_reg).await;
        close_mounts(&self.dm_cowfs_mounts, async |fs| fs.close_clean().await)
            .await
            .map_err(|e| format!("dm cowfs close_clean: {e:?}"))?;
        self.drain_detached_dm_cowfs_to_close()
            .await
            .map_err(|e| format!("detached dm cowfs close_clean: {e:?}"))?;
        // Drain remaining active dm-crypt mappings in reverse order before closing backing CowFs volumes.
        let root_cred = Cred::root();
        for dev in dm_reg.list_devices().into_iter().rev() {
            let _ = dm_reg.remove_mapping(&root_cred, &dev.name).await;
        }
        close_mounts(&self.cowfs_mounts, async |fs| fs.close_clean().await)
            .await
            .map_err(|e| format!("cowfs close_clean: {e:?}"))?;
        *self.root_cowfs.borrow_mut() = None;
        self.closed = true;
        Ok(true)
    }

    /// Check if PID 1 has pivoted into Stage 2 (`statfs("/").f_type != TMPFS_MAGIC`) and
    /// `/run/os/boot-healthy` exists.
    async fn inspect_snapshot(&self) -> HostInspect {
        let root_f_type = self
            .vfs
            .statfs(1, StartAnchor::Root, "/")
            .await
            .map(|s| s.f_type)
            .unwrap_or(0);
        let has_stage2_init = self
            .vfs
            .statat(1, StartAnchor::Root, "/usr/bin/init", false)
            .await
            .is_ok();
        let stage = if root_f_type == fs_magic::OS_COWFS_MAGIC || has_stage2_init {
            "stage2".to_string()
        } else if root_f_type == fs_magic::TMPFS_MAGIC {
            "stage1".to_string()
        } else {
            "unknown".to_string()
        };
        let boot_healthy = self
            .vfs
            .statat(1, StartAnchor::Root, BOOT_HEALTHY_PATH, false)
            .await
            .is_ok();
        let shutdown_clean = read_vfs_file_as_root(&self.vfs, "/run/os/shutdown")
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.get("clean").and_then(|c| c.as_bool()));
        let root_epoch = self
            .root_cowfs
            .borrow()
            .as_ref()
            .map(|fs| fs.current_head().epoch)
            .unwrap_or(0);
        HostInspect {
            instance_id: self.instance_id.clone(),
            release_id: self
                .release
                .as_ref()
                .map(|r| r.release_id.clone())
                .unwrap_or_else(|| "sandbox".to_string()),
            stage,
            boot_healthy,
            root_volume: self.root_volume_uuid.borrow().clone(),
            root_epoch,
            pids: self.proc_table.borrow().all_pids(),
            pty_numbers: self.ptys.list_numbers(),
            shutdown_clean,
        }
    }

    async fn apply_stage2_amutable_layout(&mut self) -> vfs::Result<()> {
        // Synthetic unit tests (e.g. `r6-b1-test`) construct bare `KernelActor` with no release,
        // no root `CowFs`, and no captured base `/etc`; skip Amutable Stage 2 layout mounts there.
        if self.release.is_none()
            && self.root_cowfs.borrow().is_none()
            && self.ext.base_etc.is_none()
        {
            return Ok(());
        }

        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root_cf_opt = self.root_cowfs.borrow().clone();
        let root_uuid_opt = self.root_volume_uuid.borrow().clone();

        // 1. Capture raw immutable base `/etc`, `/opt`, and `/usr` layers BEFORE any Stage 2
        //    overlay or extension mounts. Prefer raw `root_cowfs` handles for `/etc` and `/opt`
        //    so even if Stage 1 `early_init` already mounted an `/etc` `OverlayFs` (e.g. volatile
        //    mode), `base_etc` stays the genuine unlayered RO base layer (depth 0)!
        if let Some(ref root_cf) = root_cf_opt {
            if self.ext.base_etc.is_none()
                && let Ok(ent) = root_cf.lookup(&root_cred, &root_cf.root(), "etc").await
            {
                self.ext.base_etc = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_cf) as Rc<dyn Filesystem>,
                    root: ent.handle,
                    label: "base:/etc".into(),
                });
            }
            if self.ext.base_opt.is_none()
                && let Ok(ent) = root_cf.lookup(&root_cred, &root_cf.root(), "opt").await
            {
                self.ext.base_opt = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_cf) as Rc<dyn Filesystem>,
                    root: ent.handle,
                    label: "base:/opt".into(),
                });
            }
        }
        let _ = self.ext.ensure_base_layers_captured(&self.vfs).await;
        let _ = self.ext.load_immutable_host_os_release().await;
        self.vfs
            .set_volatile_overlay_allowed(self.boot_volatile_mode);

        // 2. Discover DPS volume roles (`var`, `home`, `usr`) not overridden by `/etc/fstab`
        //    (fail closed on ambiguous duplicate roles OR non-`ENOENT` `/etc/fstab` read/UTF-8
        //    errors, and NEVER infer roles from `/etc/crypttab` mapper names, `R2-M17`!).
        //    Also record whether `/etc/fstab` explicitly defines an active `/mnt` mount so we
        //    do NOT preempt it with an auto-mounted `tmpfs` (`R3-M19`).
        let mut overridden_roles = BTreeSet::new();
        let mut fstab_overrides_mnt = false;
        match read_vfs_file_as_root(&self.vfs, "/etc/fstab").await {
            Ok(fstab_raw) => {
                let fstab_str = std::str::from_utf8(&fstab_raw).map_err(|_| {
                    eprintln!("os-native: /etc/fstab is not valid UTF-8");
                    Errno::EINVAL
                })?;
                for entry in abi::boot::parse_fstab(fstab_str) {
                    if entry.is_swap_or_ignore() {
                        continue;
                    }
                    let Some(norm) = normalize_fstab_mount_path(&entry.file) else {
                        continue;
                    };
                    match norm.as_str() {
                        "/var" => {
                            overridden_roles.insert(abi::volume::VolumeRole::Var);
                        }
                        "/home" => {
                            overridden_roles.insert(abi::volume::VolumeRole::Home);
                        }
                        "/usr" => {
                            overridden_roles.insert(abi::volume::VolumeRole::Usr);
                        }
                        "/mnt" if !entry.parsed_options().noauto => {
                            fstab_overrides_mnt = true;
                        }
                        _ => {}
                    }
                }
            }
            Err(Errno::ENOENT) => {}
            Err(e) => {
                eprintln!("os-native: failed to read /etc/fstab: {e:?}");
                return Err(e);
            }
        }
        let dps_roles = if !self.boot_volatile_mode {
            discover_native_dps_roles(
                &self.head_store,
                &self.pack_store,
                &self.clock,
                root_uuid_opt.as_deref(),
                &overridden_roles,
            )
            .await
            .map_err(|msg| {
                eprintln!("os-native: {msg}");
                Errno::EEXIST
            })?
        } else {
            BTreeMap::new()
        };

        let root_dev = self
            .vfs
            .statat(1, StartAnchor::Root, "/", false)
            .await
            .map(|s| s.dev)
            .unwrap_or(0);

        // 3. Ensure `/.extra` is mounted strictly RO (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`)
        //    if Stage 1 `early_init` did not already bind-mount it into `/sysroot/.extra`.
        if let Some(ref extra_fs) = self.stage1_extra_fs {
            let extra_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/.extra", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !extra_mounted
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/.extra", false)
                    .await
                    .is_ok()
            {
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(extra_fs) as Rc<dyn Filesystem>, FsType::TmpFs)
                        .with_ceilings(true, false),
                );
                let _ = self
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        "stage1-extra",
                        "/.extra",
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
                    .await;
            }
        }

        // 4. Mount DPS `role=usr` strictly RO if discovered and `/usr` is not already mounted.
        if let Some(usr_vol) = dps_roles.get(&abi::volume::VolumeRole::Usr) {
            let usr_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/usr", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !usr_mounted {
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let fs = Rc::new(
                    CowFs::open(
                        Rc::clone(&self.head_store),
                        Rc::clone(&self.pack_store),
                        VolumeId(usr_vol.clone()),
                        CowFsOpenMode::ReadOnly,
                        cfg,
                    )
                    .await?,
                );
                let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev),
                );
                self.vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("volume:{usr_vol}"),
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
                self.ext.base_usr = Some(vfs::OverlayLayer {
                    fs: Rc::clone(&fs) as Rc<dyn Filesystem>,
                    root: fs.root(),
                    label: "base:/usr".into(),
                });
                self.cowfs_mounts.borrow_mut().push(fs);
            }
        }

        // 5. Mount writable `/var`, `/home`, and `/root` (`0700`):
        //    - `volatile_mode == true`: fresh ephemeral `tmpfs` (never mutates persistent disk!)
        //    - Non-volatile: DPS role (`var`/`home`) > root `@var`/`@home`/`@root` subvolume
        let make_tmpfs = |label: &str, dev_id: u64, mode: u16| {
            Rc::new(MemFs::new(
                FsId(label.to_string()),
                dev_id,
                0,
                0,
                mode,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            ))
        };

        if self.boot_volatile_mode {
            for (target, label, dev_id, mode) in [
                ("/var", "tmpfs:volatile-var", 9101u64, 0o755u16),
                ("/home", "tmpfs:volatile-home", 9102u64, 0o755u16),
                ("/root", "tmpfs:volatile-root", 9103u64, 0o700u16),
            ] {
                if self
                    .vfs
                    .statat(1, StartAnchor::Root, target, false)
                    .await
                    .is_ok()
                {
                    let mem = make_tmpfs(label, dev_id, mode);
                    let backing =
                        Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
                    let _ = self
                        .vfs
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
                        .await;
                }
            }
        } else {
            // `/var`: DPS `role=var` > `@var` subvol view (ONLY when NOT overridden in `/etc/fstab`, `H18`).
            let var_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/var", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !var_mounted
                && !overridden_roles.contains(&abi::volume::VolumeRole::Var)
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/var", false)
                    .await
                    .is_ok()
            {
                if let Some(var_vol) = dps_roles.get(&abi::volume::VolumeRole::Var) {
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    let fs = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(var_vol.clone()),
                            CowFsOpenMode::ReadWrite(WriterMode::ForkOnBusy),
                            cfg,
                        )
                        .await?,
                    );
                    let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_ceilings(fs.is_read_only(), false)
                            .with_volume_device(dev),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{var_vol}"),
                            "/var",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    self.cowfs_mounts.borrow_mut().push(fs);
                } else if let Some(ref root_cf) = root_cf_opt
                    && root_cf.has_subvol("@var")
                    && let Ok(view) = root_cf.open_subvol_view("@var")
                {
                    let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(root_cf), "@var"));
                    let ro_sub = root_cf.is_read_only();
                    let backing = Rc::new(
                        MountBacking::new(view, FsType::Cowfs)
                            .with_ceilings(ro_sub, false)
                            .with_volume_device(dev),
                    );
                    let _ = self
                        .vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{}", root_cf.volume_id().0),
                            "/var",
                            MountFlags {
                                rdonly: ro_sub,
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID
                                | mount_flags::MS_NODEV
                                | if ro_sub { mount_flags::MS_RDONLY } else { 0 },
                            None,
                        )
                        .await;
                }
            }

            // `/home`: DPS `role=home` > `@home` subvol view (ONLY when NOT overridden in `/etc/fstab`, `H18`).
            if !overridden_roles.contains(&abi::volume::VolumeRole::Home)
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/home", false)
                    .await
                    .is_ok()
            {
                if let Some(home_vol) = dps_roles.get(&abi::volume::VolumeRole::Home) {
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    let fs = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(home_vol.clone()),
                            CowFsOpenMode::ReadWrite(WriterMode::ForkOnBusy),
                            cfg,
                        )
                        .await?,
                    );
                    let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_ceilings(fs.is_read_only(), false)
                            .with_volume_device(dev),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{home_vol}"),
                            "/home",
                            MountFlags {
                                nosuid: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                            None,
                        )
                        .await?;
                    self.cowfs_mounts.borrow_mut().push(fs);
                } else {
                    let home_mounted = self
                        .vfs
                        .statat(1, StartAnchor::Root, "/home", false)
                        .await
                        .is_ok_and(|s| s.dev != root_dev);
                    if !home_mounted
                        && let Some(ref root_cf) = root_cf_opt
                        && root_cf.has_subvol("@home")
                        && let Ok(view) = root_cf.open_subvol_view("@home")
                    {
                        let dev =
                            Rc::new(cowfs_volume_device_for_subvol(Rc::clone(root_cf), "@home"));
                        let ro_sub = root_cf.is_read_only();
                        let backing = Rc::new(
                            MountBacking::new(view, FsType::Cowfs)
                                .with_ceilings(ro_sub, false)
                                .with_volume_device(dev),
                        );
                        let _ = self
                            .vfs
                            .mount_on_namespace(
                                &sys_ns,
                                &root_cred,
                                backing,
                                None,
                                &format!("volume:{}", root_cf.volume_id().0),
                                "/home",
                                MountFlags {
                                    rdonly: ro_sub,
                                    nosuid: true,
                                    nodev: true,
                                    ..MountFlags::default()
                                },
                                mount_flags::MS_NOSUID
                                    | mount_flags::MS_NODEV
                                    | if ro_sub { mount_flags::MS_RDONLY } else { 0 },
                                None,
                            )
                            .await;
                    }
                }
            }

            // `/root` (`0700`): `@root` subvol view if not yet mounted.
            let root_home_mounted = self
                .vfs
                .statat(1, StartAnchor::Root, "/root", false)
                .await
                .is_ok_and(|s| s.dev != root_dev);
            if !root_home_mounted
                && self
                    .vfs
                    .statat(1, StartAnchor::Root, "/root", false)
                    .await
                    .is_ok()
                && let Some(ref root_cf) = root_cf_opt
                && root_cf.has_subvol("@root")
                && let Ok(view) = root_cf.open_subvol_view("@root")
            {
                let dev = Rc::new(cowfs_volume_device_for_subvol(Rc::clone(root_cf), "@root"));
                let ro_sub = root_cf.is_read_only();
                let backing = Rc::new(
                    MountBacking::new(view, FsType::Cowfs)
                        .with_ceilings(ro_sub, false)
                        .with_volume_device(dev),
                );
                let _ = self
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("volume:{}", root_cf.volume_id().0),
                        "/root",
                        MountFlags {
                            rdonly: ro_sub,
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID
                            | mount_flags::MS_NODEV
                            | if ro_sub { mount_flags::MS_RDONLY } else { 0 },
                        None,
                    )
                    .await;
            }
        }

        // Ensure Phase 4 persistent state directories exist on writable `/var`.
        for (dir, mode) in [
            ("/var/lib", 0o755u16),
            ("/var/lib/extensions", 0o755u16),
            ("/var/lib/confexts", 0o755u16),
            ("/var/lib/os", 0o755u16),
            ("/var/lib/os/services", 0o755u16),
            ("/var/tmp", 0o1777u16),
            ("/var/log", 0o755u16),
        ] {
            let _ = self.vfs.mkdirat(1, StartAnchor::Root, dir, mode).await;
        }

        // Mount writable `/mnt` `tmpfs` (`0755 root:root`, `MS_NOSUID | MS_NODEV`) pre-creating
        // `local`, `shared`, `public`, and `sysroots` so submounts succeed on strictly RO `/`
        // (`R2-B3`), EXCEPT when `/etc/fstab` explicitly defines an active `/mnt` mount (`R3-M19`).
        if !fstab_overrides_mnt
            && let Ok(mnt_st) = self
                .vfs
                .statat(1, StartAnchor::Root, "/mnt", false)
                .await
            && mnt_st.dev == root_dev
        {
            let mnt_mem = make_tmpfs("tmpfs:stage2-mnt", 9106, 0o755);
            let mnt_root = mnt_mem.root();
            for sub in ["local", "shared", "public", "sysroots"] {
                let _ = mnt_mem.mkdir(&root_cred, &mnt_root, sub, 0o755).await;
            }
            let backing = Rc::new(MountBacking::new(
                mnt_mem as Rc<dyn Filesystem>,
                FsType::TmpFs,
            ));
            let _ = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    "tmpfs",
                    "/mnt",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                )
                .await;
        }

        // 6. Mount `/opt` strictly RO (`MS_RDONLY | MS_NOSUID | MS_NODEV`, `ceiling_rdonly = true`)
        //    and track it in `self.ext` (`H8`/`H21`), and `/opt/private` RW `tmpfs` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`).
        if let Some(base_opt) = self.ext.base_opt.clone() {
            let opt_is_overlay = self
                .vfs
                .statfs(1, StartAnchor::Root, "/opt")
                .await
                .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC);
            if !opt_is_overlay {
                let cfg = vfs::OverlayConfig {
                    locked_base_paths: vfs::default_locked_base_paths_for_target("/opt"),
                    ..Default::default()
                };
                if let Ok(opt_ov) = vfs::OverlayFs::new_ro(vec![base_opt], cfg) {
                    let opt_ov = opt_ov.with_id(FsId("overlay:stage2-opt".into()));
                    let backing = Rc::new(
                        MountBacking::new(Rc::new(opt_ov) as Rc<dyn Filesystem>, FsType::Overlay)
                            .with_ceilings(true, false),
                    );
                    let mflags = MountFlags {
                        rdonly: true,
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    };
                    let locked_flags =
                        mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV;
                    if let Ok(opt_mid) = self
                        .vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&backing),
                            None,
                            "overlay",
                            "/opt",
                            mflags,
                            locked_flags,
                            None,
                        )
                        .await
                    {
                        self.ext
                            .record_overlay_mount("/opt", opt_mid, backing, mflags, locked_flags);
                    }
                }
            }
        }
        let opt_dev = self
            .vfs
            .statat(1, StartAnchor::Root, "/opt", false)
            .await
            .map(|s| s.dev)
            .unwrap_or(0);
        if let Ok(priv_st) = self
            .vfs
            .statat(1, StartAnchor::Root, "/opt/private", false)
            .await
            && priv_st.dev == opt_dev
        {
            let mem = make_tmpfs("tmpfs:opt-private", 9104, 0o755);
            let backing = Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
            let _ = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    "tmpfs",
                    "/opt/private",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                    None,
                )
                .await;
        }

        // 7. Enforce `/etc`: strictly RO by default, or ephemeral `tmpfs` `OverlayFs` upper
        //    EXCLUSIVELY when `boot_volatile_mode == true`, ALWAYS binding locked base paths
        //    `["/os-release", "/initrd-release", "/os-trust", "/os/homed-keys"]` and tracking the
        //    mount in `self.ext` (`B6` / `H20` / `H21`).
        let etc_is_overlay = self
            .vfs
            .statfs(1, StartAnchor::Root, "/etc")
            .await
            .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC);
        let etc_tracked = self.ext.overlay_mounts.contains_key("/etc");
        if self.boot_volatile_mode {
            if etc_is_overlay && etc_tracked {
                // Capture `early_init`'s volatile upper/work pair from unified `VOLATILE_ETC_DIR`
                // (`0700 root:root`) if not already captured (`H20`).
                if self.ext.try_capture_volatile_etc_upper(&self.vfs).await.is_none() {
                    return Err(Errno::EROFS);
                }
            } else if let Some(base_etc) = self.ext.base_etc.clone() {
                // Either `/etc` wasn't overlaid yet OR it was overlaid outside `mount_checked`
                // (without verified `locked_base_paths`); rebuild with explicit locked paths (`B6`).
                let upper = if let Some(u) = self.ext.try_capture_volatile_etc_upper(&self.vfs).await
                {
                    u
                } else {
                    let upper_mem = make_tmpfs("tmpfs:volatile-etc-upper", 9105, 0o700);
                    let up_ent = upper_mem
                        .mkdir(&root_cred, &upper_mem.root(), "upper", 0o700)
                        .await?;
                    let wk_ent = upper_mem
                        .mkdir(&root_cred, &upper_mem.root(), "work", 0o700)
                        .await?;
                    let u = vfs::OverlayUpper {
                        fs: upper_mem as Rc<dyn Filesystem>,
                        upper_root: up_ent.handle,
                        work_root: wk_ent.handle,
                    };
                    self.ext.volatile_etc_upper = Some(u.clone());
                    u
                };
                if etc_is_overlay {
                    let _ = self.vfs.umount2(1, "/etc", 2).await;
                }
                let cfg = vfs::OverlayConfig {
                    allow_volatile_upper: true,
                    locked_base_paths: vfs::default_locked_base_paths_for_target("/etc"),
                    ..Default::default()
                };
                let etc_ov = vfs::OverlayFs::new_rw(vec![base_etc], upper, cfg)?
                    .with_id(FsId("overlay:stage2-etc-volatile".into()));
                let backing = Rc::new(MountBacking::new(
                    Rc::new(etc_ov) as Rc<dyn Filesystem>,
                    FsType::Overlay,
                ));
                let mflags = MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                };
                let locked_flags =
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC;
                let etc_mid = self
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        Rc::clone(&backing),
                        None,
                        "overlay",
                        "/etc",
                        mflags,
                        locked_flags,
                        None,
                    )
                    .await?;
                self.ext
                    .record_overlay_mount("/etc", etc_mid, backing, mflags, locked_flags);
            }
        } else if (!etc_is_overlay || !etc_tracked)
            && let Some(base_etc) = self.ext.base_etc.clone()
        {
            if etc_is_overlay {
                let _ = self.vfs.umount2(1, "/etc", 2).await;
            }
            let cfg = vfs::OverlayConfig {
                locked_base_paths: vfs::default_locked_base_paths_for_target("/etc"),
                ..Default::default()
            };
            let etc_ov = vfs::OverlayFs::new_ro(vec![base_etc], cfg)?
                .with_id(FsId("overlay:stage2-etc-ro".into()));
            let backing = Rc::new(
                MountBacking::new(Rc::new(etc_ov) as Rc<dyn Filesystem>, FsType::Overlay)
                    .with_ceilings(true, false),
            );
            let mflags = MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            };
            let locked_flags = mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC;
            let etc_mid = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&backing),
                    None,
                    "overlay",
                    "/etc",
                    mflags,
                    locked_flags,
                    None,
                )
                .await?;
            self.ext
                .record_overlay_mount("/etc", etc_mid, backing, mflags, locked_flags);
        }

        // 8. Load baked RO `/etc/os/homed-keys/*.json` signers strictly from immutable `base_etc`
        //    (NEVER merged `/etc`), failing closed on non-`ENOENT` errors (`H5`).
        if let Some(ref base_etc) = self.ext.base_etc {
            self.homed
                .load_base_etc_homed_keys(base_etc)
                .await
                .map_err(|msg| {
                    eprintln!("os-native: immutable /etc/os/homed-keys load failed: {msg}");
                    Errno::EACCES
                })?;
        }

        // `R2-B3`: Do NOT run `self.ext.auto_merge_stage2(...)` here during `chroot`! Any active
        // Stage 1 early confext overlay on `/etc` stays visible so PID 1 reads early confext
        // `/etc/fstab` and mounts `/var` first; PID 1 then triggers `EXT_IOC_STAGE2_AUTO_MERGE`
        // (`0x5457_0406`) after `mount_system_fstab(false)` completes!
        Ok(())
    }

    /// Roll back ALL Stage 1 early confext `/run` mounts, mountpoint directories, lowers file,
    /// and cached `/sysroot` base handles (`base_etc`, `base_opt`, `host_os_release`) so failed
    /// Stage 1 `/sysroot` acquisition never leaks stale mounts or handles onto a retry (`R3-M18`).
    /// Any mount ID whose detach fails or remains attached is retained in
    /// `self.ext.early_confext_mount_ids` so subsequent rollback retries never lose tracking (`R4-M11`).
    async fn rollback_stage1_early_confexts(&mut self, extra_dirs: &[String]) {
        let mounted = std::mem::take(&mut self.ext.early_confext_mount_ids);
        let sys_ns = self.vfs.system_namespace();
        let mut retained: Vec<(String, vfs::MountId)> = Vec::new();
        for (mnt_path, mid) in mounted.into_iter().rev() {
            if !sys_ns.borrow().contains_mount(mid) {
                let _ = self
                    .vfs
                    .unlinkat(1, StartAnchor::Root, &mnt_path, true)
                    .await;
                continue;
            }
            let detach_res = self.vfs.umount2_expected(1, &mnt_path, 2, Some(mid)).await;
            let still_attached = sys_ns.borrow().contains_mount(mid);
            if !still_attached {
                let _ = self
                    .vfs
                    .unlinkat(1, StartAnchor::Root, &mnt_path, true)
                    .await;
            } else {
                eprintln!(
                    "os-native: Stage 1 early confext rollback failed to detach {mnt_path} (mid {mid:?}, res={detach_res:?}, still_attached={still_attached}); retaining tracking"
                );
                retained.push((mnt_path, mid));
            }
        }
        retained.reverse();
        for dir in extra_dirs.iter().rev() {
            if !retained.iter().any(|(p, _)| p == dir) {
                let _ = self.vfs.unlinkat(1, StartAnchor::Root, dir, true).await;
            }
        }
        self.ext.early_confext_mount_ids = retained;
        let _ = self
            .vfs
            .unlinkat(
                1,
                StartAnchor::Root,
                crate::ext_ctl::EARLY_CONFEXT_LOWERS_PATH,
                false,
            )
            .await;
        let _ = self
            .vfs
            .unlinkat(
                1,
                StartAnchor::Root,
                crate::ext_ctl::EARLY_CONFEXT_MOUNT_DIR,
                true,
            )
            .await;
        self.ext.base_etc = None;
        self.ext.base_opt = None;
        self.ext.host_os_release = None;
        self.ext.active_confext.clear();
        self.ext.confext_merged = false;
        self.ext.stage1_satisfied_initrd_confexts.clear();
    }

    /// Capture raw immutable `/sysroot/etc` & `/sysroot/opt` base layers BEFORE `early_init`
    /// overlays `/sysroot/etc`, dual-verify Stage 1 `/.extra/confext/*` under `ExtensionScope::Initrd`,
    /// mount verified early confexts strictly RO under `/run/os/early-confexts/<name>`, and write
    /// `/run/os/early-confext-lowers` so `early_init` merges them onto `/sysroot/etc` BEFORE
    /// `/sysroot/etc/crypttab` + encrypted `/var` bring-up (`B8` / `M23`).
    pub(crate) async fn prepare_stage1_sysroot_early_confexts(&mut self) -> vfs::Result<()> {
        let mut created_dirs: Vec<String> = Vec::new();
        let res = self
            .prepare_stage1_sysroot_early_confexts_inner(&mut created_dirs)
            .await;
        if let Err(e) = res {
            self.rollback_stage1_early_confexts(&created_dirs).await;
            return Err(e);
        }
        Ok(())
    }

    async fn prepare_stage1_sysroot_early_confexts_inner(
        &mut self,
        created_dirs: &mut Vec<String>,
    ) -> vfs::Result<()> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 1. Capture unlayered base `/sysroot/etc` & `/sysroot/opt` directly before any overlay!
        let root_cf_opt = self.root_cowfs.borrow().clone();
        if let Some(ref root_cf) = root_cf_opt {
            if self.ext.base_etc.is_none()
                && let Ok(ent) = root_cf.lookup(&root_cred, &root_cf.root(), "etc").await
            {
                self.ext.base_etc = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_cf) as Rc<dyn Filesystem>,
                    root: ent.handle,
                    label: "base:/etc".into(),
                });
            }
            if self.ext.base_opt.is_none()
                && let Ok(ent) = root_cf.lookup(&root_cred, &root_cf.root(), "opt").await
            {
                self.ext.base_opt = Some(vfs::OverlayLayer {
                    fs: Rc::clone(root_cf) as Rc<dyn Filesystem>,
                    root: ent.handle,
                    label: "base:/opt".into(),
                });
            }
        }
        for (slot, path, label) in [
            ("etc", "/sysroot/etc", "base:/etc"),
            ("opt", "/sysroot/opt", "base:/opt"),
        ] {
            let already = if slot == "etc" {
                self.ext.base_etc.is_some()
            } else {
                self.ext.base_opt.is_some()
            };
            if already {
                continue;
            }
            if self
                .vfs
                .statfs(1, StartAnchor::Root, path)
                .await
                .is_ok_and(|s| s.f_type == fs_magic::OVERLAYFS_SUPER_MAGIC)
            {
                continue;
            }
            if let Ok(fd) = self
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    path,
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await
            {
                if let Ok(file) = self.vfs.get_file(1, fd) {
                    let layer = vfs::OverlayLayer {
                        fs: Rc::clone(file.fs()),
                        root: file.handle().clone(),
                        label: label.into(),
                    };
                    if slot == "etc" {
                        self.ext.base_etc = Some(layer);
                    } else {
                        self.ext.base_opt = Some(layer);
                    }
                }
                let _ = self.vfs.close(1, fd).await;
            }
        }

        // 2. Verify & mount Stage 1 `/.extra/confext/` early confexts into `/run/os/early-confexts/`
        //    and write `/run/os/early-confext-lowers` (`B8`).
        let Some(extra_fs) = self.stage1_extra_fs.clone() else {
            return Ok(());
        };
        let confext_sel: Vec<String> = self
            .locked_boot_policy()
            .as_ref()
            .map(|p| p.confext_selectors.clone())
            .unwrap_or_default();
        let has_extra_confexts = match extra_fs.lookup(&root_cred, &extra_fs.root(), "confext").await
        {
            Ok(e) if e.metadata.file_type == FileType::Dir => extra_fs
                .read_dir(&root_cred, &e.handle)
                .await
                .map(|entries| {
                    entries
                        .iter()
                        .any(|d| d.name != "." && d.name != ".." && d.name.ends_with(".raw"))
                })
                .unwrap_or(false),
            _ => false,
        };
        // `R2-H4`: When `/.extra/confext/` contains no early confext archives, do NOT fail Stage 1
        // boot for `/var`-only or `System`-scoped `os.confext=` selectors (those are enforced in
        // Stage 2 `EXT_IOC_STAGE2_AUTO_MERGE` once `/var` is mounted).
        if !has_extra_confexts {
            return Ok(());
        }
        let host_os = match self.ext.load_immutable_host_os_release().await {
            Ok(os) => os,
            Err(msg) => {
                eprintln!("os-native: Stage 1 early confext requires immutable base os-release: {msg}");
                return Err(Errno::EACCES);
            }
        };
        let pins = match self.ext.load_trusted_publisher_pins().await {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("os-native: Stage 1 publisher pins load failed: {msg}");
                return Err(Errno::EACCES);
            }
        };
        let trust = self.release.as_ref().and_then(|r| r.trust.clone());
        let (verified, rejected) = self
            .ext
            .verify_early_extra_confexts(
                &extra_fs,
                &host_os,
                trust.as_ref(),
                &pins,
                &confext_sel,
                Rc::clone(&self.clock),
                now_secs(),
            )
            .await
            .map_err(|e| {
                eprintln!("os-native: Stage 1 early confext verification failed: {e}");
                e.errno
            })?;
        for rej in rejected {
            if let Some(reason) = rej.rejection_reason {
                eprintln!(
                    "os-native: rejected Stage 1 early confext '{}' ({}): {reason}",
                    rej.name, rej.path
                );
            }
        }
        if verified.is_empty() {
            return Ok(());
        }
        // `R3-H10` / `R4-H9`: Validate the composed symlink graph across ALL selected Stage 1 early
        // confexts, any existing volatile `/etc` upper, AND immutable base `/etc` before mounting
        // them into `/run/os/early-confexts`.
        let volatile_etc_upper = if self.boot_volatile_mode {
            self.ext.try_capture_volatile_etc_upper(&self.vfs).await
        } else {
            None
        };
        let early_ext_layers: Vec<Rc<dyn Filesystem>> = verified
            .iter()
            .map(|l| Rc::clone(&l.archive_fs))
            .collect();
        self.ext
            .audit_composed_symlinks_with_upper(
                abi::ext_ctl::ExtensionClass::Confext,
                &early_ext_layers,
                volatile_etc_upper.as_ref(),
            )
            .await
            .map_err(|e| {
                eprintln!("os-native: Stage 1 composed confext symlink audit failed: {e}");
                e.errno
            })?;

        let sys_ns = self.vfs.system_namespace();
        let _ = self.vfs.mkdirat(1, StartAnchor::Root, "/run/os", 0o755).await;
        match self
            .vfs
            .mkdirat(
                1,
                StartAnchor::Root,
                crate::ext_ctl::EARLY_CONFEXT_MOUNT_DIR,
                0o700,
            )
            .await
        {
            Ok(_) | Err(Errno::EEXIST) => {}
            Err(e) => return Err(e),
        }

        let mut lower_lines: Vec<String> = Vec::new();
        let mut active_infos = Vec::new();
        for layer in verified {
            let mnt_path = format!(
                "{}/{}",
                crate::ext_ctl::EARLY_CONFEXT_MOUNT_DIR,
                layer.info.name
            );
            match self
                .vfs
                .mkdirat(1, StartAnchor::Root, &mnt_path, 0o700)
                .await
            {
                Ok(_) => created_dirs.push(mnt_path.clone()),
                Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&layer.archive_fs), FsType::Cowfs)
                    .with_ceilings(true, false),
            );
            let mid = self
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    backing,
                    None,
                    &format!("early-confext:{}", layer.info.name),
                    &mnt_path,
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
            self.ext.early_confext_mount_ids.push((mnt_path.clone(), mid));
            lower_lines.push(format!("{mnt_path}/etc"));
            active_infos.push(layer.info);
        }

        let lowers_text = format!("{}\n", lower_lines.join("\n"));
        write_file_on_vfs(
            &self.vfs,
            crate::ext_ctl::EARLY_CONFEXT_LOWERS_PATH,
            lowers_text.as_bytes(),
            0o444,
        )
        .await?;
        self.ext.record_stage1_early_confexts(active_infos);
        Ok(())
    }

    /// Mount Stage 1 `/sysroot/etc` `OverlayFs` directly with `default_locked_base_paths_for_target("/etc")`
    /// (`["/os-release", "/initrd-release", "/os-trust", "/os/homed-keys"]`), enforce `boot_volatile_mode`
    /// on any `upperdir=`, and register the live overlay in `self.ext` (`B6` / `H20` / `H21`).
    async fn mount_stage1_sysroot_etc_overlay_locked(
        &mut self,
        flags: u64,
        data: Option<&str>,
    ) -> vfs::Result<()> {
        let raw_data = data.ok_or(Errno::EINVAL)?;
        let mut lowerdir_opt: Option<String> = None;
        let mut upperdir_opt: Option<String> = None;
        let mut workdir_opt: Option<String> = None;
        for part in raw_data.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(v) = trimmed.strip_prefix("lowerdir=") {
                lowerdir_opt = Some(v.to_string());
            } else if let Some(v) = trimmed.strip_prefix("upperdir=") {
                upperdir_opt = Some(v.to_string());
            } else if let Some(v) = trimmed.strip_prefix("workdir=") {
                workdir_opt = Some(v.to_string());
            }
        }
        let lowerdir_raw = lowerdir_opt.ok_or(Errno::EINVAL)?;
        let lower_paths: Vec<&str> = lowerdir_raw
            .split(':')
            .filter(|s| !s.is_empty())
            .collect();
        if lower_paths.is_empty() || lower_paths.len() > vfs::fs::overlayfs::MAX_OVERLAY_LOWERS {
            return Err(Errno::EINVAL);
        }

        let bottom_lower_path = *lower_paths.last().ok_or(Errno::EINVAL)?;
        // `R3-B1`: Enforce bottom-most lowerdir identity for Stage 1 `/sysroot/etc` overlay mounts
        // so `locked_base_paths` always resolve from the genuine underlying `/sysroot/etc` dir.
        let bottom_canon = self
            .vfs
            .resolve_canonical_mount_target(1, bottom_lower_path)
            .await?;
        if bottom_canon != "/sysroot/etc" {
            return Err(Errno::EPERM);
        }

        let mut layers: Vec<vfs::OverlayLayer> = Vec::with_capacity(lower_paths.len());
        for lp in lower_paths {
            if lp == "/sysroot/etc"
                && let Some(ref base_etc) = self.ext.base_etc
            {
                layers.push(base_etc.clone());
                continue;
            }
            let fd = self
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    lp,
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await?;
            let layer_res = self.vfs.get_file(1, fd).map(|f| vfs::OverlayLayer {
                fs: Rc::clone(f.fs()),
                root: f.handle().clone(),
                label: lp.to_string(),
            });
            let _ = self.vfs.close(1, fd).await;
            layers.push(layer_res?);
        }
        if let Some(bottom_layer) = layers.last() {
            if let Some(ref base_etc) = self.ext.base_etc {
                if bottom_layer.fs.id() != base_etc.fs.id()
                    || bottom_layer.root.node != base_etc.root.node
                {
                    return Err(Errno::EPERM);
                }
            } else {
                let target_fd = self
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/sysroot/etc",
                        abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await?;
                let matches = self.vfs.get_file(1, target_fd).map(|tf| {
                    bottom_layer.fs.id() == tf.fs().id()
                        && bottom_layer.root.node == tf.handle().node
                });
                let _ = self.vfs.close(1, target_fd).await;
                if !matches? {
                    return Err(Errno::EPERM);
                }
            }
        }

        let locked_base_paths = vfs::default_locked_base_paths_for_target("/etc");
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let (backing, mflags, locked_flags) = match (upperdir_opt, workdir_opt) {
            (Some(up), Some(wk)) => {
                if !self.boot_volatile_mode || (flags & mount_flags::MS_RDONLY) != 0 {
                    return Err(Errno::EROFS);
                }
                let up_sf = self.vfs.statfs(1, StartAnchor::Root, &up).await?;
                let wk_sf = self.vfs.statfs(1, StartAnchor::Root, &wk).await?;
                if up_sf.f_type != fs_magic::TMPFS_MAGIC || wk_sf.f_type != fs_magic::TMPFS_MAGIC {
                    return Err(Errno::EPERM);
                }
                let up_fd = self
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        &up,
                        abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await?;
                let wk_fd = match self
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        &wk,
                        abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                {
                    Ok(fd) => fd,
                    Err(e) => {
                        let _ = self.vfs.close(1, up_fd).await;
                        return Err(e);
                    }
                };
                let upper_res = match (self.vfs.get_file(1, up_fd), self.vfs.get_file(1, wk_fd)) {
                    (Ok(uf), Ok(wf)) => Ok(vfs::OverlayUpper {
                        fs: Rc::clone(uf.fs()),
                        upper_root: uf.handle().clone(),
                        work_root: wf.handle().clone(),
                    }),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
                let _ = self.vfs.close(1, up_fd).await;
                let _ = self.vfs.close(1, wk_fd).await;
                let upper = upper_res?;
                // `R4-H9`: Audit composed symlinks across existing volatile upper, early confext
                // lowers, and immutable base `/etc` BEFORE attaching the volatile `/sysroot/etc`
                // overlay!
                if layers.len() > 1 {
                    self.ext
                        .audit_composed_etc_overlay_layers(
                            &layers[..layers.len() - 1],
                            layers.last(),
                            Some(&upper),
                        )
                        .await
                        .map_err(|e| {
                            eprintln!(
                                "os-native: Stage 1 volatile /sysroot/etc composed symlink audit failed: {e}"
                            );
                            e.errno
                        })?;
                }
                self.ext.volatile_etc_upper = Some(upper.clone());
                let cfg = vfs::OverlayConfig {
                    locked_base_paths,
                    max_lowers: vfs::fs::overlayfs::MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: true,
                };
                let ov = vfs::OverlayFs::new_rw(layers, upper, cfg)?
                    .with_id(FsId("overlay:stage1-sysroot-etc-volatile".into()));
                let backing = Rc::new(
                    MountBacking::new(Rc::new(ov) as Rc<dyn Filesystem>, FsType::Overlay)
                        .with_ceilings(false, false),
                );
                let mflags = MountFlags {
                    rdonly: false,
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                };
                let locked =
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC;
                (backing, mflags, locked)
            }
            (None, None) => {
                let cfg = vfs::OverlayConfig {
                    locked_base_paths,
                    max_lowers: vfs::fs::overlayfs::MAX_OVERLAY_LOWERS,
                    allow_volatile_upper: false,
                };
                let ov = vfs::OverlayFs::new_ro(layers, cfg)?
                    .with_id(FsId("overlay:stage1-sysroot-etc-ro".into()));
                let backing = Rc::new(
                    MountBacking::new(Rc::new(ov) as Rc<dyn Filesystem>, FsType::Overlay)
                        .with_ceilings(true, false),
                );
                let mflags = MountFlags {
                    rdonly: true,
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                };
                let locked = mount_flags::MS_RDONLY
                    | mount_flags::MS_NOSUID
                    | mount_flags::MS_NODEV
                    | mount_flags::MS_NOEXEC;
                (backing, mflags, locked)
            }
            _ => return Err(Errno::EINVAL),
        };

        let mid = self
            .vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::clone(&backing),
                None,
                "overlay",
                "/sysroot/etc",
                mflags,
                locked_flags,
                None,
            )
            .await?;
        self.ext
            .record_overlay_mount("/etc", mid, backing, mflags, locked_flags);
        Ok(())
    }

    /// Enforce protected-ancestor bottom-lower identity policy (`R3-B1`) on fresh `-t overlay`
    /// mounts whenever `target_shadows_locked_base_path(canon)` is true: the bottom-most `lowerdir`
    /// MUST match the canonical underlying target directory both by canonical path and by
    /// `(fs.id(), node)` so `OverlayFs` `locked_base_paths` cannot be forged from a caller layer.
    async fn verify_overlay_bottom_lower_matches_target(
        &self,
        pid: u32,
        target: &str,
        canon: &str,
        data: Option<&str>,
    ) -> vfs::Result<()> {
        let raw_data = data.ok_or(Errno::EINVAL)?;
        let opts = vfs::fs::overlayfs::parse_overlay_mount_options(raw_data)?;
        let bottom_lower = opts.lowerdirs.last().ok_or(Errno::EINVAL)?;
        let bottom_canon = self
            .vfs
            .resolve_canonical_mount_target(pid, bottom_lower)
            .await?;
        if bottom_canon != canon {
            return Err(Errno::EPERM);
        }
        let target_fd = self
            .vfs
            .openat(
                pid,
                StartAnchor::AtFdCwd,
                target,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await?;
        let bottom_fd = match self
            .vfs
            .openat(
                pid,
                StartAnchor::Root,
                bottom_lower,
                abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                0,
            )
            .await
        {
            Ok(fd) => fd,
            Err(e) => {
                let _ = self.vfs.close(pid, target_fd).await;
                return Err(e);
            }
        };
        let same_dir = match (
            self.vfs.get_file(pid, target_fd),
            self.vfs.get_file(pid, bottom_fd),
        ) {
            (Ok(tf), Ok(bf)) => {
                Ok(tf.fs().id() == bf.fs().id() && tf.handle().node == bf.handle().node)
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        let _ = self.vfs.close(pid, target_fd).await;
        let _ = self.vfs.close(pid, bottom_fd).await;
        if !same_dir? {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Shared checked mount implementation invoked by BOTH `KernelCmd::Mount` (Wasm `host_mount`
    /// used by packaged `early_init.wasm` and `switch_root`) AND RPC `Call::Mount` (`#134` R4-H17
    /// / R5-H12 / R6-B1). Binds `os.cowfs.root.sha384` head-pin verification strictly to Stage 1
    /// PID 1 `/sysroot` acquisition, commits the exact attached `MountId`, and verifies the exact
    /// source `MountId` strictly BEFORE mutating `/` on `switch_root` (`MS_MOVE`).
    pub(crate) async fn mount_checked(
        &mut self,
        pid: u32,
        source: &str,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> vfs::Result<()> {
        // Keep `Vfs` volatile-overlay flag synchronized with `boot_volatile_mode` (`R2-B5`).
        self.vfs
            .set_volatile_overlay_allowed(self.boot_volatile_mode);

        let proc_ns = self
            .vfs
            .process_namespace(pid)
            .unwrap_or_else(|_| self.vfs.system_namespace());
        let is_stage1_unswitched = pid == 1 && !proc_ns.borrow().is_root_switched();
        let is_stage1_move = is_stage1_unswitched
            && (flags & mount_flags::MS_MOVE) != 0
            && (flags & (mount_flags::MS_BIND | mount_flags::MS_REMOUNT)) == 0;
        let is_propagation_only = (flags
            & (mount_flags::MS_SHARED
                | mount_flags::MS_PRIVATE
                | mount_flags::MS_SLAVE
                | mount_flags::MS_UNBINDABLE))
            != 0
            && (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
            && fstype.is_none();
        let is_remount = (flags & mount_flags::MS_REMOUNT) != 0;

        // `R2-B5`: Resolve the canonical mountpoint target relative to the caller's mount
        // namespace root BEFORE checking locked paths, shadowed protected paths, non-volatile
        // writable-overlay guards, or Stage 1 `/sysroot/etc` / `/sysroot` intercepts — defeating
        // `"/"`, relative `.`, `//etc`, `/etc/.`, `/etc/./os-release`, and symlink aliases!
        let canonical_target = if !is_propagation_only && !is_remount {
            Some(self.vfs.resolve_canonical_mount_target(pid, target).await?)
        } else {
            None
        };

        if let Some(ref canon) = canonical_target {
            if vfs::is_locked_base_mount_target(canon) {
                return Err(Errno::EPERM);
            }
            let is_fresh_overlay = fstype == Some("overlay")
                && (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE)) == 0;
            let has_upperdir =
                data.is_some_and(|d| d.split(',').any(|p| p.trim().starts_with("upperdir=")));

            if !is_stage1_unswitched {
                if is_fresh_overlay {
                    if canon == "/" {
                        return Err(Errno::EPERM);
                    }
                    if has_upperdir && !self.boot_volatile_mode {
                        return Err(Errno::EROFS);
                    }
                    if vfs::target_shadows_locked_base_path(canon) {
                        self.verify_overlay_bottom_lower_matches_target(pid, target, canon, data)
                            .await?;
                    }
                } else if vfs::target_shadows_locked_base_path(canon) {
                    return Err(Errno::EPERM);
                }
            } else {
                // In Stage 1, intercept canonical `/sysroot/etc` `overlay` mounts so
                // `locked_base_paths` is ALWAYS bound and tracked across `switch_root` (`B6`/`R2-B5`).
                if is_fresh_overlay {
                    if canon == "/sysroot/etc" {
                        return self
                            .mount_stage1_sysroot_etc_overlay_locked(flags, data)
                            .await;
                    }
                    if has_upperdir && !self.boot_volatile_mode {
                        return Err(Errno::EROFS);
                    }
                    if vfs::target_shadows_locked_base_path(canon) {
                        self.verify_overlay_bottom_lower_matches_target(pid, target, canon, data)
                            .await?;
                    }
                } else if !is_stage1_move
                    && !matches!(canon.as_str(), "/sysroot" | "/sysroot/usr" | "/usr")
                    && vfs::target_shadows_locked_base_path(canon)
                {
                    return Err(Errno::EPERM);
                }
            }
        }

        if is_stage1_move && self.sysroot_pin_ctx.has_expected_pin() {
            let expected_root_source = self.sysroot_pin_ctx.expected_switch_root_mount_id();
            let moved_id = move_mount_root_expected_seam(
                &self.vfs,
                pid,
                source,
                target,
                flags,
                expected_root_source,
            )
            .await?;
            if proc_ns.borrow().is_root_switched() {
                self.sysroot_pin_ctx.verify_switch_root_mount_id(moved_id)?;
                self.sysroot_pin_ctx
                    .verify_switch_root_mount_id(proc_ns.borrow().root_mount_id())?;
                self.sysroot_pin_ctx.clear_verified_snapshot_fs();
            }
            return Ok(());
        }

        let is_sysroot_target = is_stage1_unswitched
            && (flags
                & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT))
                == 0
            && canonical_target.as_deref() == Some("/sysroot");
        let is_sysroot_acquire = is_sysroot_target && fstype == Some("cowfs");
        let _acquire_guard = self.sysroot_pin_ctx.begin_acquire(is_sysroot_acquire);
        if is_sysroot_acquire {
            let mount_id = mount_returning_id_seam(
                &self.vfs,
                pid,
                source,
                target,
                fstype,
                flags,
                data,
            )
            .await?;
            // `R2-H5`: Prepare Stage 1 early confexts FIRST and commit `/sysroot` acquisition
            // ONLY AFTER `prepare_stage1_sysroot_early_confexts()` succeeds; detach `/sysroot`
            // on ANY error so failed Stage 1 prep never leaves a half-committed `/sysroot`!
            let stage1_res = match self.prepare_stage1_sysroot_early_confexts().await {
                Ok(()) => self.sysroot_pin_ctx.commit_acquire(mount_id),
                Err(e) => Err(e),
            };
            if let Err(e) = stage1_res {
                // `R3-M18`: Clean up any Stage 1 `/run` early-confext mounts and cached base
                // handles (e.g. if `commit_acquire` failed after early confexts mounted).
                self.rollback_stage1_early_confexts(&[]).await;
                let detached = {
                    let mut ns_mut = proc_ns.borrow_mut();
                    if ns_mut.contains_mount(mount_id) {
                        ns_mut.detach_subtree(mount_id).ok()
                    } else {
                        None
                    }
                };
                if let Some(entries) = detached {
                    for entry in entries {
                        let _ = entry.root_open.close().await;
                        if let Some(att) = entry.parent {
                            let _ = att.mountpoint_open.close().await;
                        }
                    }
                }
                return Err(e);
            }
            Ok(())
        } else {
            self.vfs
                .mount(pid, source, target, fstype, flags, data)
                .await?;
            if is_sysroot_target
                && let Err(e) = self.prepare_stage1_sysroot_early_confexts().await
            {
                let _ = self.vfs.umount2(1, "/sysroot", 0).await;
                return Err(e);
            }
            if is_stage1_move && proc_ns.borrow().is_root_switched() {
                self.sysroot_pin_ctx
                    .verify_switch_root_mount_id(proc_ns.borrow().root_mount_id())?;
                self.sysroot_pin_ctx.clear_verified_snapshot_fs();
            }
            Ok(())
        }
    }

    /// Execute one `KernelCmd` inside the single-threaded `LocalSet` Kernel Actor.
    pub async fn handle_cmd(&mut self, cmd: KernelCmd) {
        match cmd {
            KernelCmd::OpenAt {
                pid,
                anchor,
                path,
                flags,
                mode,
                cloexec,
                reply,
            } => {
                self.gui_caller.set(Some(pid));
                let res = async {
                    let kfd = self
                        .vfs
                        .openat(pid, Self::anchor_to_start(anchor), &path, flags, mode)
                        .await?;
                    if cloexec {
                        let _ = self
                            .vfs
                            .process_fds(pid)?
                            .borrow_mut()
                            .set_cloexec(kfd, true);
                    }
                    let stat = self.vfs.fstat(pid, kfd).await?;
                    let is_dir = stat.is_dir();
                    let path_only = (flags & abi::O_PATH) != 0;
                    let device = stat.rdev.clone();
                    Ok(OpenFileReply {
                        kfd,
                        is_dir,
                        path_only,
                        device,
                        stat,
                    })
                }
                .await;
                self.gui_caller.set(None);
                let _ = reply.send(res);
            }
            KernelCmd::CloseKfd { pid, kfd, reply } => {
                let res = self.vfs.close(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::DupKfd {
                pid,
                kfd,
                cloexec,
                reply,
            } => {
                let res = self.vfs.dup(pid, kfd, 0, cloexec);
                let _ = reply.send(res);
            }
            KernelCmd::SetKfdCloexec {
                pid,
                kfd,
                cloexec,
                reply,
            } => {
                let res = self
                    .vfs
                    .process_fds(pid)
                    .and_then(|t| t.borrow_mut().set_cloexec(kfd, cloexec));
                let _ = reply.send(res);
            }
            KernelCmd::GetKfdCloexec { pid, kfd, reply } => {
                let res = self
                    .vfs
                    .process_fds(pid)
                    .and_then(|t| t.borrow().get_cloexec(kfd));
                let _ = reply.send(res);
            }
            KernelCmd::SetKfdAppend {
                pid,
                kfd,
                append,
                reply,
            } => {
                let res = self.vfs.get_file(pid, kfd).map(|f| {
                    f.set_append(append);
                });
                let _ = reply.send(res);
            }
            KernelCmd::IsKfdAppend { pid, kfd, reply } => {
                let res = self.vfs.get_file(pid, kfd).map(|f| f.is_append());
                let _ = reply.send(res);
            }
            KernelCmd::ReadKfd {
                pid,
                kfd,
                offset,
                len,
                reply,
            } => {
                self.gui_caller.set(Some(pid));
                let capped = len.min(4 * 1024 * 1024);
                let mut buf = vec![0u8; capped];
                let res = match offset {
                    Some(off) => self.vfs.pread(pid, kfd, &mut buf, off).await,
                    None => self.vfs.read(pid, kfd, &mut buf).await,
                }
                .map(|n| {
                    buf.truncate(n);
                    buf
                });
                self.gui_caller.set(None);
                let _ = reply.send(res);
            }
            KernelCmd::WriteKfd {
                pid,
                kfd,
                offset,
                data,
                reply,
            } => {
                self.gui_caller.set(Some(pid));
                let res = match offset {
                    Some(off) => self.vfs.pwrite(pid, kfd, &data, off).await,
                    None => self.vfs.write(pid, kfd, &data).await,
                };
                self.gui_caller.set(None);
                let _ = reply.send(res);
            }
            KernelCmd::SeekKfd {
                pid,
                kfd,
                offset,
                whence,
                reply,
            } => {
                let from = match whence {
                    0 => {
                        if offset < 0 {
                            let _ = reply.send(Err(Errno::EINVAL));
                            return;
                        }
                        SeekFrom::Start(offset as u64)
                    }
                    1 => SeekFrom::Current(offset),
                    2 => SeekFrom::End(offset),
                    _ => {
                        let _ = reply.send(Err(Errno::EINVAL));
                        return;
                    }
                };
                let res = self.vfs.lseek(pid, kfd, from).await;
                let _ = reply.send(res);
            }
            KernelCmd::FtruncateKfd {
                pid,
                kfd,
                size,
                reply,
            } => {
                let res = self.vfs.ftruncate(pid, kfd, size).await;
                let _ = reply.send(res);
            }
            KernelCmd::FsyncKfd {
                pid,
                kfd,
                data_only,
                reply,
            } => {
                let res = if data_only {
                    self.vfs.fdatasync(pid, kfd).await
                } else {
                    self.vfs.fsync(pid, kfd).await
                };
                let _ = reply.send(res);
            }
            KernelCmd::FstatKfd { pid, kfd, reply } => {
                let res = self.vfs.fstat(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::FutimensKfd {
                pid,
                kfd,
                atime,
                mtime,
                reply,
            } => {
                let res = self
                    .vfs
                    .fsetattr(
                        pid,
                        kfd,
                        &SetAttr {
                            atime,
                            mtime,
                            ..SetAttr::default()
                        },
                    )
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::ReaddirKfd { pid, kfd, reply } => {
                let res = self.vfs.fd_readdir(pid, kfd).await.map(|list| {
                    list.into_iter()
                        .map(|e| ReaddirEntry {
                            name: e.name,
                            ino: e.node.ino,
                            filetype: match e.file_type {
                                FileType::Dir => crate::errno::WASI_FILETYPE_DIRECTORY,
                                FileType::File => crate::errno::WASI_FILETYPE_REGULAR_FILE,
                                FileType::Symlink => crate::errno::WASI_FILETYPE_SYMBOLIC_LINK,
                                FileType::CharDevice => {
                                    crate::errno::WASI_FILETYPE_CHARACTER_DEVICE
                                }
                                FileType::Socket => crate::errno::WASI_FILETYPE_SOCKET_STREAM,
                                FileType::Fifo => crate::errno::WASI_FILETYPE_UNKNOWN,
                            },
                        })
                        .collect()
                });
                let _ = reply.send(res);
            }
            KernelCmd::StatAt {
                pid,
                anchor,
                path,
                follow,
                reply,
            } => {
                let res = self
                    .vfs
                    .statat(pid, Self::anchor_to_start(anchor), &path, follow)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::MkdirAt {
                pid,
                anchor,
                path,
                mode,
                reply,
            } => {
                let res = self
                    .vfs
                    .mkdirat(pid, Self::anchor_to_start(anchor), &path, mode)
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::UnlinkAt {
                pid,
                anchor,
                path,
                rmdir,
                reply,
            } => {
                let res = self
                    .vfs
                    .unlinkat(pid, Self::anchor_to_start(anchor), &path, rmdir)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::RenameAt {
                pid,
                from_anchor,
                from,
                to_anchor,
                to,
                noreplace,
                reply,
            } => {
                let rflags = if noreplace {
                    RenameFlags::NOREPLACE
                } else {
                    RenameFlags::empty()
                };
                let res = self
                    .vfs
                    .renameat(
                        pid,
                        Self::anchor_to_start(from_anchor),
                        &from,
                        Self::anchor_to_start(to_anchor),
                        &to,
                        rflags,
                    )
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::LinkAt {
                pid,
                from_anchor,
                from,
                to_anchor,
                to,
                follow,
                reply,
            } => {
                let res = self
                    .vfs
                    .linkat(
                        pid,
                        Self::anchor_to_start(from_anchor),
                        &from,
                        Self::anchor_to_start(to_anchor),
                        &to,
                        follow,
                    )
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::SymlinkAt {
                pid,
                target,
                anchor,
                path,
                reply,
            } => {
                let res = self
                    .vfs
                    .symlinkat(pid, &target, Self::anchor_to_start(anchor), &path)
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::ReadlinkAt {
                pid,
                anchor,
                path,
                reply,
            } => {
                let res = self
                    .vfs
                    .readlinkat(pid, Self::anchor_to_start(anchor), &path)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::UtimensAt {
                pid,
                anchor,
                path,
                atime,
                mtime,
                follow,
                reply,
            } => {
                let res = self
                    .vfs
                    .setattrat(
                        pid,
                        Self::anchor_to_start(anchor),
                        &path,
                        &SetAttr {
                            atime,
                            mtime,
                            ..SetAttr::default()
                        },
                        follow,
                    )
                    .await
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::Chdir { pid, path, reply } => {
                let res = self.vfs.chdir(pid, &path).await;
                let _ = reply.send(res);
            }
            KernelCmd::Fchdir { pid, kfd, reply } => {
                let res = self.vfs.fchdir(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::Getcwd { pid, reply } => {
                let res = self.vfs.getcwd(pid).await;
                let _ = reply.send(res);
            }
            KernelCmd::Chroot { pid, path, reply } => {
                let mut res = self.vfs.chroot(pid, &path).await;
                if res.is_ok()
                    && pid == 1
                    && !self.stage2_amutable_applied
                    && self.vfs.system_namespace().borrow().is_root_switched()
                {
                    // `R2-H5`: Record `stage2_amutable_applied = true` ONLY AFTER layout returns Ok.
                    res = self.apply_stage2_amutable_layout().await;
                    if res.is_ok() {
                        self.stage2_amutable_applied = true;
                    }
                }
                let _ = reply.send(res);
            }
            KernelCmd::Mount {
                pid,
                source,
                target,
                fstype,
                flags,
                data,
                reply,
            } => {
                // R6-B1 (#134): Route Wasm `host_mount` (`early_init.wasm` / `switch_root`)
                // through the exact same checked mount helper as RPC `Call::Mount`.
                let res = self
                    .mount_checked(
                        pid,
                        source.as_deref().unwrap_or(""),
                        &target,
                        fstype.as_deref(),
                        flags,
                        data.as_deref(),
                    )
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::Umount2 {
                pid,
                target,
                flags,
                reply,
            } => {
                let res = self.umount2_and_drain_own_detached(pid, &target, flags).await;
                let _ = reply.send(res);
            }
            KernelCmd::Statfs {
                pid,
                anchor,
                path,
                reply,
            } => {
                let res = self
                    .vfs
                    .statfs(pid, Self::anchor_to_start(anchor), &path)
                    .await;
                let _ = reply.send(res);
            }
            KernelCmd::Fstatfs { pid, kfd, reply } => {
                let res = self.vfs.fstatfs(pid, kfd).await;
                let _ = reply.send(res);
            }
            KernelCmd::Unshare { pid, flags, reply } => {
                let res = self.vfs.unshare(pid, flags);
                let _ = reply.send(res);
            }
            KernelCmd::Setns {
                pid,
                kfd,
                nstype,
                reply,
            } => {
                let res = self.vfs.setns(pid, kfd, nstype);
                let _ = reply.send(res);
            }
            KernelCmd::SetUmask { pid, umask, reply } => {
                let prev = self.vfs.set_umask(pid, umask & 0o777).unwrap_or(0o022);
                let _ = reply.send(prev);
            }
            KernelCmd::GuiPoll {
                pid,
                kfd,
                writing,
                reply,
            } => {
                let res = self.vfs.get_file(pid, kfd).and_then(|f| {
                    let dev = self.gui_reg.check(pid, f.open_ref())?;
                    Ok(match (dev, writing) {
                        (GuiDevice::Input, false) => self.gui_reg.ready(),
                        (GuiDevice::Display, true) => 1,
                        _ => 0,
                    })
                });
                let _ = reply.send(res);
            }
            KernelCmd::TunPoll {
                pid,
                kfd,
                writing,
                reply,
            } => {
                let res = self.vfs.get_file(pid, kfd).and_then(|f| {
                    let st = self.tun_reg.poll_open(f.open_ref(), writing)?;
                    Ok(SockPollReply {
                        ready: st.ready,
                        nbytes: st.nbytes,
                        hangup: st.hangup,
                    })
                });
                let _ = reply.send(res);
            }

            // ---- AF_UNIX ----
            KernelCmd::SockCreate {
                pid,
                sock_type,
                nonblock,
                reply,
            } => {
                let res = (|| {
                    let st = SockType::from_raw(sock_type)?;
                    let cred = self.peer_cred_for(pid)?;
                    let id = self.socks.create(pid, st, cred)?;
                    if nonblock {
                        self.socks.set_nonblock(pid, id, true)?;
                    }
                    Ok(u64::from(id))
                })();
                let _ = reply.send(res);
            }
            KernelCmd::SockPair {
                pid,
                sock_type,
                nonblock,
                reply,
            } => {
                let res = (|| {
                    let st = SockType::from_raw(sock_type)?;
                    let cred = self.peer_cred_for(pid)?;
                    let pair = self.socks.socketpair(pid, st, cred)?;
                    if nonblock {
                        let _ = self.socks.set_nonblock(pid, pair.sock_a, true);
                        let _ = self.socks.set_nonblock(pid, pair.sock_b, true);
                    }
                    Ok((u64::from(pair.sock_a), u64::from(pair.sock_b)))
                })();
                let _ = reply.send(res);
            }
            KernelCmd::SockSetNonblock {
                pid,
                sock_id,
                nonblock,
                reply,
            } => {
                let res = self
                    .socks
                    .set_nonblock(pid, sock_id as SockId, nonblock)
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::SockBind {
                pid,
                sock_id,
                path,
                reply,
            } => {
                let sid = sock_id as SockId;
                let res = async {
                    self.socks.begin_bind(pid, sid, &path)?;
                    match self
                        .vfs
                        .mksockat_with_parent(pid, StartAnchor::AtFdCwd, &path, 0o777)
                        .await
                    {
                        Ok((entry, pin, parent, name)) => {
                            let key = SocketInodeKey {
                                fs_id: entry.handle.fs.clone(),
                                node: entry.handle.node,
                            };
                            if let Err(e) = self.socks.finish_bind(pid, sid, key, path.clone()) {
                                self.socks.abort_bind(sid);
                                let _ = self
                                    .vfs
                                    .rollback_created_inode(
                                        pid,
                                        &pin,
                                        &parent,
                                        &name,
                                        entry.handle.node,
                                    )
                                    .await;
                                return Err(e);
                            }
                            Ok(())
                        }
                        Err(e) => {
                            self.socks.abort_bind(sid);
                            Err(e)
                        }
                    }
                }
                .await;
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockListen {
                pid,
                sock_id,
                backlog,
                reply,
            } => {
                let res = (|| {
                    let cred = self.peer_cred_for(pid)?;
                    self.socks.listen(pid, sock_id as SockId, backlog, cred)
                })();
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockAccept {
                pid,
                sock_id,
                nonblock_new,
                reply,
            } => {
                let res = (|| {
                    let cred = self.peer_cred_for(pid)?;
                    match self.socks.accept(pid, sock_id as SockId, cred) {
                        Ok(acc) => {
                            if nonblock_new {
                                let _ = self.socks.set_nonblock(pid, acc.sock_id, true);
                            }
                            Ok(Some((u64::from(acc.sock_id), acc.peer_cred)))
                        }
                        Err(Errno::EAGAIN) => Ok(None),
                        Err(e) => Err(e),
                    }
                })();
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockConnect {
                pid,
                sock_id,
                path,
                reply,
            } => {
                let res = async {
                    let cred = self.peer_cred_for(pid)?;
                    let entry = self
                        .vfs
                        .resolve_socket_inode(pid, StartAnchor::AtFdCwd, &path)
                        .await?;
                    let key = SocketInodeKey {
                        fs_id: entry.handle.fs.clone(),
                        node: entry.handle.node,
                    };
                    let conn = self
                        .socks
                        .connect(pid, sock_id as SockId, &key, path, cred)?;
                    Ok(conn.peer_cred)
                }
                .await;
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockShutdown {
                pid,
                sock_id,
                how,
                reply,
            } => {
                let res = self.socks.shutdown(pid, sock_id as SockId, how).map(|_| ());
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockSendMsg {
                pid,
                sock_id,
                data,
                fds,
                addr,
                flags,
                reply,
            } => {
                let _ = flags;
                let res = async {
                    let cred = self.peer_cred_for(pid)?;
                    let dest_key = if let Some(ref path) = addr {
                        let entry = self
                            .vfs
                            .resolve_socket_inode(pid, StartAnchor::AtFdCwd, path)
                            .await?;
                        Some(SocketInodeKey {
                            fs_id: entry.handle.fs.clone(),
                            node: entry.handle.node,
                        })
                    } else {
                        None
                    };
                    let mut encoded = Vec::with_capacity(fds.len());
                    let mut side_keys = Vec::new();
                    for rfd in fds {
                        match self.encode_rights_fd(pid, rfd) {
                            Ok(in_fd) => {
                                if let InFlightFd::Pty { handle, .. } = &in_fd {
                                    side_keys.push(*handle);
                                }
                                encoded.push(in_fd);
                            }
                            Err(e) => {
                                for k in side_keys {
                                    self.rights_side_table.remove(&k);
                                }
                                return Err(e);
                            }
                        }
                    }
                    let outcome = match self.socks.sendmsg(
                        pid,
                        sock_id as SockId,
                        &data,
                        encoded,
                        dest_key.as_ref(),
                        cred,
                        None,
                    ) {
                        Ok(o) => o,
                        Err(e) => {
                            for k in side_keys {
                                self.rights_side_table.remove(&k);
                            }
                            return Err(e);
                        }
                    };
                    Ok(outcome.sent)
                }
                .await;
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockRecvMsg {
                pid,
                sock_id,
                max_bytes,
                max_fds,
                flags,
                reply,
            } => {
                let cloexec = (flags & abi::socket::MSG_CMSG_CLOEXEC) != 0;
                let res = (|| {
                    let out = self.socks.recvmsg(
                        pid,
                        sock_id as SockId,
                        max_bytes,
                        max_fds,
                        flags,
                        None,
                    )?;
                    for dropped in out.dropped_fds {
                        if let InFlightFd::Pty { handle, .. } = dropped {
                            self.rights_side_table.remove(&handle);
                        }
                    }
                    let mut out_fds = Vec::with_capacity(out.fds.len());
                    let mut out_flags = out.out_flags;
                    for in_fd in out.fds {
                        match self.decode_rights_fd(pid, cloexec, in_fd) {
                            Ok(r) => out_fds.push(r),
                            Err(_) => out_flags |= abi::socket::MSG_CTRUNC,
                        }
                    }
                    let reported_len = if (flags & abi::socket::MSG_TRUNC) != 0 {
                        out.orig_len
                    } else {
                        out.data.len()
                    };
                    Ok(SockRecvReply {
                        data: out.data,
                        reported_len,
                        fds: out_fds,
                        peer_cred: out.peer_cred,
                        out_flags,
                    })
                })();
                self.wake.notify();
                let _ = reply.send(res);
            }
            KernelCmd::SockPeerCred {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.peer_cred(pid, sock_id as SockId);
                let _ = reply.send(res);
            }
            KernelCmd::SockGetsockname {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.getsockname(pid, sock_id as SockId);
                let _ = reply.send(res);
            }
            KernelCmd::SockGetpeername {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.getpeername(pid, sock_id as SockId);
                let _ = reply.send(res);
            }
            KernelCmd::SockGetsockopt {
                pid,
                sock_id,
                level,
                optname,
                reply,
            } => {
                let res = self
                    .socks
                    .getsockopt(pid, sock_id as SockId, level, optname);
                let _ = reply.send(res);
            }
            KernelCmd::SockSetsockopt {
                pid,
                sock_id,
                level,
                optname,
                val,
                reply,
            } => {
                let res = self
                    .socks
                    .setsockopt(pid, sock_id as SockId, level, optname, val)
                    .map(|_| ());
                let _ = reply.send(res);
            }
            KernelCmd::SockPoll {
                pid,
                sock_id,
                writing,
                reply,
            } => {
                let res =
                    self.socks
                        .poll(pid, sock_id as SockId, writing)
                        .map(|st| SockPollReply {
                            ready: st.ready,
                            nbytes: st.nbytes,
                            hangup: st.hangup,
                        });
                let _ = reply.send(res);
            }
            KernelCmd::SockHold {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.hold(pid, sock_id as SockId, 1);
                let _ = reply.send(res);
            }
            KernelCmd::SockClose {
                pid,
                sock_id,
                reply,
            } => {
                let res = self.socks.close(pid, sock_id as SockId, 1).map(|batch| {
                    for fd in batch.dropped_fds {
                        if let InFlightFd::Pty { handle, .. } = fd {
                            self.rights_side_table.remove(&handle);
                        }
                    }
                });
                self.wake.notify();
                let _ = reply.send(res);
            }

            // ---- Process / Signals / Credentials / Batch ----
            KernelCmd::SysBatch {
                pid,
                umask,
                calls,
                guest_fds,
                reply,
            } => {
                let results = self.eval_batch(pid, umask, calls, &guest_fds).await;
                let _ = reply.send(results);
            }
            KernelCmd::GetCreds { pid, reply } => {
                let res = self.eval_getcreds(pid).await;
                let _ = reply.send(res);
            }
            KernelCmd::GetProcParent {
                pid: _,
                target,
                reply,
            } => {
                let res = self
                    .proc_table
                    .borrow()
                    .proc_snapshot(target)
                    .map(|s| s.ppid)
                    .ok_or(Errno::ESRCH);
                let _ = reply.send(res);
            }
            KernelCmd::GetPgid { pid, target, reply } => {
                let res = self
                    .proc_table
                    .borrow()
                    .getpgid(HOST_LABEL, pid, target)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::GetSid { pid, target, reply } => {
                let res = self
                    .proc_table
                    .borrow()
                    .getsid(HOST_LABEL, pid, target)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::SetPgid {
                pid,
                target,
                pgid,
                reply,
            } => {
                let res = self
                    .proc_table
                    .borrow_mut()
                    .setpgid(HOST_LABEL, pid, target, pgid)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::SetSid { pid, reply } => {
                let res = self
                    .proc_table
                    .borrow_mut()
                    .setsid(HOST_LABEL, pid)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::Kill {
                pid,
                target,
                signal,
                reply,
            } => {
                let res = (|| {
                    let cred = self.identity_for(pid)?;
                    let deliveries = self
                        .proc_table
                        .borrow_mut()
                        .kill(&cred, Some(pid), Target::of(&target), signal, now_secs())
                        .map_err(|e| e.errno)?;
                    self.deliver_signals(deliveries);
                    Ok(())
                })();
                let _ = reply.send(res);
            }
            KernelCmd::KillPgrp { pgrp, signal } => {
                if pgrp != 0
                    && let Ok(deliveries) = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Group(pgrp),
                        signal,
                        now_secs(),
                    )
                {
                    self.deliver_signals(deliveries);
                }
            }
            KernelCmd::ReportStopped { pid, signal } => {
                let _ = self
                    .proc_table
                    .borrow_mut()
                    .report_stopped(HOST_LABEL, pid, signal);
                self.wake.notify();
            }
            KernelCmd::Waitpid {
                pid,
                target,
                options,
                host_reap,
                reply,
            } => {
                let res = if host_reap {
                    let target_pid = target.max(0) as u32;
                    let mut tbl = self.proc_table.borrow_mut();
                    match tbl.reap_init_child(HOST_LABEL, &Identity::root(), target_pid) {
                        Ok(proc) => Ok(WaitResult {
                            pid: proc.pid,
                            status: proc.status,
                            signal: proc.signal,
                            stopped: false,
                            continued: false,
                            nothing: false,
                        }),
                        Err(e) if e.errno == Errno::EAGAIN => Ok(WaitResult {
                            pid: 0,
                            status: 0,
                            signal: None,
                            stopped: false,
                            continued: false,
                            nothing: true,
                        }),
                        Err(e) => Err(e.errno),
                    }
                } else {
                    match self
                        .proc_table
                        .borrow_mut()
                        .waitpid(HOST_LABEL, pid, target, options)
                    {
                        Ok(WaitOutcome::Pending) => Ok(WaitResult {
                            pid: 0,
                            status: 0,
                            signal: None,
                            stopped: false,
                            continued: false,
                            nothing: true,
                        }),
                        Ok(WaitOutcome::Reaped(proc)) => Ok(WaitResult {
                            pid: proc.pid,
                            status: proc.status,
                            signal: proc.signal,
                            stopped: false,
                            continued: false,
                            nothing: false,
                        }),
                        Ok(WaitOutcome::Event { pid, status }) => {
                            let stopped = (status & 0xff) == 0x7f;
                            let continued = status == 0xffff;
                            let signal = stopped.then_some(((status >> 8) & 0xff) as u8);
                            Ok(WaitResult {
                                pid,
                                status,
                                signal,
                                stopped,
                                continued,
                                nothing: false,
                            })
                        }
                        Err(e) => Err(e.errno),
                    }
                };
                let _ = reply.send(res);
            }
            KernelCmd::ReserveMemory { pid, bytes, reply } => {
                let res = self
                    .proc_table
                    .borrow_mut()
                    .reserve_memory(HOST_LABEL, pid, bytes)
                    .map_err(|e| e.errno);
                let _ = reply.send(res);
            }
            KernelCmd::PrepareFork {
                parent_pid,
                fds,
                reply,
            } => {
                let res = self.prepare_fork(parent_pid, fds).await;
                let _ = reply.send(res);
            }
            KernelCmd::PrepareExec {
                pid,
                file,
                argv,
                env,
                search,
                reply,
            } => {
                let res = self.prepare_exec(pid, &file, argv, env, search).await;
                let _ = reply.send(res);
            }
            KernelCmd::PrepareSpawn {
                req,
                deadline,
                cancel,
                reply,
            } => {
                let is_aborted = |reply: &tokio::sync::oneshot::Sender<Result<crate::kernel_rpc::PreparedSpawn, Errno>>| {
                    reply.is_closed()
                        || cancel
                            .as_ref()
                            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
                        || deadline.is_some_and(|d| std::time::Instant::now() >= d)
                };
                if is_aborted(&reply) {
                    let _ = reply.send(Err(Errno::ETIMEDOUT));
                } else {
                    let host_owned = req.host_owned;
                    match self.prepare_spawn(*req).await {
                        Ok(prepared) => {
                            let child_pid = prepared.0;
                            if is_aborted(&reply) {
                                drop(prepared);
                                self.dispose_cancelled_spawn(child_pid, host_owned).await;
                                let _ = reply.send(Err(Errno::ETIMEDOUT));
                            } else if let Err(Ok(returned)) = reply.send(Ok(prepared)) {
                                drop(returned);
                                self.dispose_cancelled_spawn(child_pid, host_owned).await;
                            }
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
            }
            KernelCmd::ProcessExited {
                pid,
                code,
                signal,
                reply,
            } => {
                self.handle_process_exit(pid, code, signal).await;
                let _ = reply.send(());
            }
            KernelCmd::SetTty {
                pid,
                tty,
                tty_fds,
                reply,
            } => {
                if let Some(tty_num) = tty {
                    let _ = self
                        .proc_table
                        .borrow_mut()
                        .set_tty(HOST_LABEL, pid, tty_num, tty_fds);
                }
                let _ = reply.send(());
            }
            KernelCmd::GetProcTtyInfo { pid, reply } => {
                let info = self
                    .proc_table
                    .borrow()
                    .proc_snapshot(pid)
                    .map(|s| (s.pgid, s.sid, s.tty))
                    .unwrap_or((pid, pid, None));
                let _ = reply.send(info);
            }
            KernelCmd::PtyHangup { number, pgrp, sid } => {
                self.dev_pts.close_pty(number);
                self.ptys.remove(number);
                if pgrp != 0 {
                    let d1 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Group(pgrp),
                        abi::SIGHUP,
                        now_secs(),
                    );
                    if let Ok(d) = d1 {
                        self.deliver_signals(d);
                    }
                    let d2 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Group(pgrp),
                        abi::SIGCONT,
                        now_secs(),
                    );
                    if let Ok(d) = d2 {
                        self.deliver_signals(d);
                    }
                }
                if sid != 0 && sid != pgrp {
                    let d1 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Pid(sid),
                        abi::SIGHUP,
                        now_secs(),
                    );
                    if let Ok(d) = d1 {
                        self.deliver_signals(d);
                    }
                    let d2 = self.proc_table.borrow_mut().kill(
                        &Identity::root(),
                        None,
                        Target::Pid(sid),
                        abi::SIGCONT,
                        now_secs(),
                    );
                    if let Ok(d) = d2 {
                        self.deliver_signals(d);
                    }
                }
            }
            KernelCmd::AllocPty { pid, locked, reply } => {
                let res = self.identity_for(pid).map(|ident| {
                    let master = self.ptys.allocate_owned(ident.id, ident.group, locked);
                    self.dev_pts
                        .register_pty(master.number, ident.id, ident.group, 0o620);
                    master
                });
                let _ = reply.send(res);
            }
            KernelCmd::RegisterPty {
                number,
                uid,
                gid,
                mode,
                reply,
            } => {
                if let Some(pty) = self.ptys.get(number) {
                    pty.set_owner(uid, gid);
                }
                self.dev_pts.register_pty(number, uid, gid, mode);
                let _ = reply.send(());
            }
            KernelCmd::GetProcCredAndCtty { pid, reply } => {
                let res = self.identity_for(pid).map(|ident| {
                    let ctty = self
                        .proc_table
                        .borrow()
                        .proc_snapshot(pid)
                        .and_then(|s| s.tty);
                    (ident.id, ident.group, ctty)
                });
                let _ = reply.send(res);
            }
            KernelCmd::CommitCowfsNow { reply } => {
                let res = self.commit_all_cowfs().await;
                let _ = reply.send(res);
            }
            KernelCmd::Inspect { reply } => {
                let snap = self.inspect_snapshot().await;
                let _ = reply.send(snap);
            }
            KernelCmd::Shutdown { reply } => {
                // Terminate any remaining guest process threads cleanly before closing CowFs.
                for ctrl in self.sig_ctrls.values() {
                    ctrl.deliver(abi::SIGKILL);
                }
                self.wake.notify();
                let clean = self.close_all_cowfs_clean_with_retry().await;
                let _ = reply.send(clean);
            }
        }
    }

    async fn prepare_fork(
        &mut self,
        parent_pid: u32,
        parent_fds: BTreeMap<u32, GuestFdEntry>,
    ) -> Result<PreparedFork, Errno> {
        let child = self
            .proc_table
            .borrow_mut()
            .fork(HOST_LABEL, parent_pid, false, now_secs())
            .map_err(|e| e.errno)?;
        let child_pid = child.pid;
        if let Err(e) = self.vfs.fork_process(parent_pid, child_pid, 0) {
            let _ = self.proc_table.borrow_mut().exit(
                HOST_LABEL,
                child_pid,
                1,
                Some(abi::SIGKILL),
                now_secs(),
            );
            let _ =
                self.proc_table
                    .borrow_mut()
                    .waitpid(HOST_LABEL, parent_pid, child_pid as i32, 1);
            return Err(e);
        }

        // Hold AF_UNIX sockets for the forked child; PipeHandle / PtyMasterHandle / PtySlaveHandle
        // maintain refcounts automatically via RAII Clone/Drop.
        let mut child_fds = BTreeMap::new();
        for (gfd, entry) in parent_fds {
            let new_kind = match entry.kind {
                GuestFdKind::UnixSock {
                    sock_id,
                    sock_type,
                    nonblock,
                } => {
                    if let Err(e) = self.socks.hold(child_pid, sock_id as SockId, 1) {
                        self.socks.release_process(child_pid);
                        let _ = self.vfs.exit_process(child_pid).await;
                        let _ = self.proc_table.borrow_mut().exit(
                            HOST_LABEL,
                            child_pid,
                            1,
                            Some(abi::SIGKILL),
                            now_secs(),
                        );
                        let _ = self.proc_table.borrow_mut().waitpid(
                            HOST_LABEL,
                            parent_pid,
                            child_pid as i32,
                            1,
                        );
                        return Err(e);
                    }
                    GuestFdKind::UnixSock {
                        sock_id,
                        sock_type,
                        nonblock,
                    }
                }
                other => other,
            };
            child_fds.insert(
                gfd,
                GuestFdEntry {
                    kind: new_kind,
                    cloexec: entry.cloexec,
                },
            );
        }

        let ctrl = SignalControl::new();
        self.sig_ctrls.insert(child_pid, Arc::clone(&ctrl));
        self.wake.notify();
        Ok((child_pid, ctrl, child_fds))
    }

    async fn prepare_exec(
        &mut self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
    ) -> Result<LoadedImage, Errno> {
        let loaded = self.load_executable(pid, file, argv, env, search).await?;
        let _ = self.vfs.exec_preserve(pid).await;
        // `exec` NEVER grants `export_impersonate`; only PID 1 pivoting into Stage 2 `/usr/bin/init`
        // acquires verified `init` status.
        self.exportd_pids.remove(&pid);
        self.init_pids.remove(&pid);
        self.kubelet_pids.remove(&pid);
        self.netd_pids.remove(&pid);
        self.verified_gui_images.remove(&pid);
        self.gui_unit_images.remove(&pid);
        if let Some(img) =
            verified_gui_service(&loaded.resolved_path, &loaded.raw_sha384, &self.trusted_gui_digests)
        {
            self.verified_gui_images.insert(pid, img);
        }
        if pid == 1
            && loaded.resolved_path == "/usr/bin/init"
            && self
                .init_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.init_pids.insert(1);
        }
        let cwd = self.vfs.getcwd(pid).await.ok();
        let _ = self
            .proc_table
            .borrow_mut()
            .reexec(
                HOST_LABEL,
                pid,
                ReexecSpec {
                    path: loaded.resolved_path.clone(),
                    argv: loaded.argv.clone(),
                    env: loaded.env.clone(),
                    cwd,
                    runtime: Some(
                        if self.release.is_none() {
                            "resources-v1:wasmtime"
                        } else {
                            "wasmtime"
                        }
                        .to_string(),
                    ),
                    cloud_access: false,
                    new_remote: None,
                },
                now_secs(),
            )
            .map_err(|e| e.errno)?;
        // Once PID 1 pivots into Stage 2 `/usr/bin/init`, ensure `/run/mount/host.sock` is bound.
        // `/run/kubelet/host.sock` is bound LAZILY only when verified `/usr/bin/kubelet` runs!
        if pid == 1 {
            self.mount_host
                .ensure_bound(&self.vfs, &mut self.socks)
                .await;
        }
        self.wake.notify();
        Ok(loaded)
    }

    async fn prepare_spawn(&mut self, req: SpawnProcessReq) -> Result<PreparedSpawn, Errno> {
        let parent_pid = req.parent_pid;
        let parent_cred = self.vfs.process_cred(parent_pid)?;
        let parent_snap = self
            .proc_table
            .borrow()
            .proc_snapshot(parent_pid)
            .ok_or(Errno::ESRCH)?;

        // Resolve target credentials (honoring `ServiceGrant.user/group` for root or `host_uid` for host).
        let mut child_ident = parent_cred.identity.clone();
        if let Some(uid) = req.host_uid {
            let snap = VfsAccountFs::load(&self.vfs, &[])
                .await
                .map_err(|e| e.errno)?;
            if let Ok(pw) = self.accounts.resolve_uid(&snap, uid)
                && let Ok(id) = self.accounts.resolve_user(&snap, &pw.name)
            {
                child_ident = id;
            } else {
                child_ident = Identity {
                    id: uid,
                    group: uid,
                    groups: BTreeSet::from([uid]),
                };
            }
        }
        let parent_is_init = parent_pid == 1 || self.init_pids.contains(&parent_pid);
        if let Some(ref grant) = req.service_grant {
            if grant.export_impersonate && !parent_is_init {
                return Err(Errno::EPERM);
            }
            if parent_cred.identity.id != 0
                && (!grant.devices.is_empty()
                    || grant.mount_namespace == "isolated"
                    || grant.user.is_some()
                    || grant.group.is_some())
            {
                return Err(Errno::EPERM);
            }
            if let Some(ref user_spec) = grant.user {
                if parent_cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let snap = VfsAccountFs::load(&self.vfs, &[])
                    .await
                    .map_err(|e| e.errno)?;
                if let Ok(uid_num) = user_spec.parse::<u32>() {
                    let pw = self
                        .accounts
                        .resolve_uid(&snap, uid_num)
                        .map_err(|e| e.errno)?;
                    child_ident = self
                        .accounts
                        .resolve_user(&snap, &pw.name)
                        .map_err(|e| e.errno)?;
                } else {
                    child_ident = self
                        .accounts
                        .resolve_user(&snap, user_spec)
                        .map_err(|e| e.errno)?;
                }
            }
            if let Some(ref grp_spec) = grant.group {
                if parent_cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let snap = VfsAccountFs::load(&self.vfs, &[])
                    .await
                    .map_err(|e| e.errno)?;
                let groups = self.accounts.list_groups(&snap).map_err(|e| e.errno)?;
                let gid = if let Ok(gnum) = grp_spec.parse::<u32>() {
                    groups
                        .iter()
                        .find(|g| g.gid == gnum)
                        .map(|g| g.gid)
                        .ok_or(Errno::ENOENT)?
                } else {
                    groups
                        .iter()
                        .find(|g| g.name == *grp_spec)
                        .map(|g| g.gid)
                        .ok_or(Errno::ENOENT)?
                };
                child_ident.group = gid;
                child_ident.groups.insert(gid);
            }
        }

        // Allocate PID in `LocalProcessTable`.
        let child_pid = if req.host_owned {
            let mut spec = SpawnSpec::new(
                req.argv[0].clone(),
                LocalCred::local_only(child_ident.clone(), req.umask),
                HOST_LABEL,
            );
            spec.argv = req.argv.clone();
            spec.env = req.env.clone();
            spec.cwd = req.cwd.clone();
            spec.cgroup = req.cgroup.clone();
            spec.runtime = Some(
                if self.release.is_none() {
                    "resources-v1:wasmtime"
                } else {
                    "wasmtime"
                }
                .to_string(),
            );
            spec.ppid = Some(1);
            spec.pgid = req.pgroup;
            let spawned = self
                .proc_table
                .borrow_mut()
                .spawn(spec, now_secs())
                .map_err(|e| e.errno)?;
            spawned.pid
        } else {
            let forked = self
                .proc_table
                .borrow_mut()
                .fork(HOST_LABEL, parent_pid, true, now_secs())
                .map_err(|e| e.errno)?;
            let pid = forked.pid;
            if let Some(ref cg) = req.cgroup {
                let _ = self
                    .proc_table
                    .borrow_mut()
                    .cgroup_attach(&parent_cred.identity, pid, cg);
            }
            if child_ident.id != parent_cred.identity.id
                || child_ident.group != parent_cred.identity.group
            {
                let _ = self.proc_table.borrow_mut().set_authenticated_cred(
                    HOST_LABEL,
                    pid,
                    child_ident.clone(),
                    None,
                );
            }
            pid
        };

        if let Some(pg) = req.pgroup {
            let target_pg = if pg == 0 { child_pid } else { pg };
            let _ = self.proc_table.borrow_mut().setpgid(
                HOST_LABEL,
                child_pid,
                child_pid as i32,
                target_pg as i32,
            );
        }
        if req.setsid {
            let _ = self.proc_table.borrow_mut().setsid(HOST_LABEL, child_pid);
        }

        // Set up VFS context for child (fork from parent, apply privileged ServiceGrant
        // mount isolation BEFORE dropping child credentials, then apply fd redirections & load).
        if let Err(e) = self.vfs.fork_process(parent_pid, child_pid, 0) {
            let _ = self.proc_table.borrow_mut().exit(
                HOST_LABEL,
                child_pid,
                1,
                Some(abi::SIGKILL),
                now_secs(),
            );
            if req.host_owned {
                let _ = self.proc_table.borrow_mut().reap_init_child(
                    HOST_LABEL,
                    &Identity::root(),
                    child_pid,
                );
            } else {
                let _ = self.proc_table.borrow_mut().waitpid(
                    HOST_LABEL,
                    parent_pid,
                    child_pid as i32,
                    1,
                );
            }
            return Err(e);
        }

        // Helper macro-style closure for rolling back a partially created child on error.
        let mut spawn_err: Option<Errno> = None;

        // Apply `ServiceGrant` devices and isolated mount namespace + bind mounts while child
        // still inherits root (`parent_cred.identity.id == 0`) credentials!
        if let Some(ref grant) = req.service_grant {
            if !grant.devices.is_empty() {
                self.gui_reg.grant(child_pid, &grant.devices);
                self.tun_reg.grant(child_pid, &grant.devices);
            }
            if grant.mount_namespace == "isolated" {
                if let Err(e) = self.vfs.unshare(child_pid, unshare_flags::CLONE_NEWNS) {
                    spawn_err = Some(e);
                } else {
                    for bm in &grant.bind_mounts {
                        let mut mflags = mount_flags::MS_BIND;
                        if bm.read_only {
                            mflags |= mount_flags::MS_RDONLY;
                        }
                        if let Err(e) = self
                            .vfs
                            .mount(child_pid, &bm.source, &bm.target, None, mflags, None)
                            .await
                        {
                            spawn_err = Some(e);
                            break;
                        }
                    }
                }
            }
        }

        let child_vfs_cred = Cred {
            identity: child_ident.clone(),
            umask: req.umask & 0o777,
            token: None,
        };
        let _ = self.vfs.set_cred(child_pid, child_vfs_cred);

        // Apply `dup_kfds` (dup2), `clear_cloexec_kfds` (`dup2(fd, fd)`), and `close_kfds`
        // (overwritten kernel fds) before `exec_preserve` closes CLOEXEC kfds.
        let mut child_fds = req.fds;
        if spawn_err.is_none() {
            for (guest_fd, src_kfd, cloexec) in req.dup_kfds {
                if let Ok(new_kfd) = self.vfs.dup(child_pid, src_kfd, 0, cloexec)
                    && let Some(entry) = child_fds.get_mut(&guest_fd)
                    && let GuestFdKind::Kfd { ref mut kfd, .. } = entry.kind
                {
                    *kfd = new_kfd;
                }
            }
            for kfd in req.clear_cloexec_kfds {
                if let Ok(tbl) = self.vfs.process_fds(child_pid) {
                    let _ = tbl.borrow_mut().set_cloexec(kfd, false);
                }
            }
            for kfd in req.close_kfds {
                let _ = self.vfs.close(child_pid, kfd).await;
            }
            // Hold inherited AF_UNIX sockets; PipeHandle / PtyMasterHandle / PtySlaveHandle
            // are RAII-counted automatically.
            for entry in child_fds.values() {
                if let GuestFdKind::UnixSock { sock_id, .. } = entry.kind
                    && let Err(e) = self.socks.hold(child_pid, sock_id as SockId, 1)
                {
                    spawn_err = Some(e);
                    break;
                }
            }
        }

        if let Some(e) = spawn_err {
            self.gui_reg.process_exit(child_pid);
            self.tun_reg.process_exit(child_pid);
            self.socks.release_process(child_pid);
            let _ = self.vfs.exit_process(child_pid).await;
            let _ = self
                .proc_table
                .borrow_mut()
                .exit(HOST_LABEL, child_pid, 127, None, now_secs());
            if req.host_owned {
                let _ = self.proc_table.borrow_mut().reap_init_child(
                    HOST_LABEL,
                    &Identity::root(),
                    child_pid,
                );
            } else {
                let _ = self.proc_table.borrow_mut().waitpid(
                    HOST_LABEL,
                    parent_pid,
                    child_pid as i32,
                    1,
                );
            }
            return Err(e);
        }

        // Close CLOEXEC kernel fds on the child.
        let _ = self.vfs.exec_preserve(child_pid).await;

        if !req.cwd.is_empty() {
            let _ = self.vfs.chdir(child_pid, &req.cwd).await;
        }
        if let Some(tty) = req.ctty.or(parent_snap.tty) {
            let tty_fds: Vec<u32> = child_fds
                .iter()
                .filter_map(|(&fd, e)| matches!(e.kind, GuestFdKind::PtySlave { .. }).then_some(fd))
                .collect();
            let _ = self
                .proc_table
                .borrow_mut()
                .set_tty(HOST_LABEL, child_pid, tty, tty_fds);
        }

        // Resolve & load executable strictly inside the child's namespace & credentials!
        let search = !req.argv[0].contains('/');
        let loaded = match self
            .load_executable(
                child_pid,
                &req.argv[0],
                req.argv.clone(),
                req.env.clone(),
                search,
            )
            .await
        {
            Ok(img) => img,
            Err(e) => {
                // Clean up ALL child resources on failed spawn (including gui_reg, tun_reg & Host reaper).
                self.gui_reg.process_exit(child_pid);
                self.tun_reg.process_exit(child_pid);
                self.socks.release_process(child_pid);
                let _ = self.vfs.exit_process(child_pid).await;
                let _ =
                    self.proc_table
                        .borrow_mut()
                        .exit(HOST_LABEL, child_pid, 127, None, now_secs());
                if req.host_owned {
                    let _ = self.proc_table.borrow_mut().reap_init_child(
                        HOST_LABEL,
                        &Identity::root(),
                        child_pid,
                    );
                } else {
                    let _ = self.proc_table.borrow_mut().waitpid(
                        HOST_LABEL,
                        parent_pid,
                        child_pid as i32,
                        1,
                    );
                }
                return Err(e);
            }
        };

        let child_cwd = self.vfs.getcwd(child_pid).await.ok();
        let _ = self.proc_table.borrow_mut().reexec(
            HOST_LABEL,
            child_pid,
            ReexecSpec {
                path: loaded.resolved_path.clone(),
                argv: loaded.argv.clone(),
                env: loaded.env.clone(),
                cwd: child_cwd,
                runtime: Some(
                    if self.release.is_none() {
                        "resources-v1:wasmtime"
                    } else {
                        "wasmtime"
                    }
                    .to_string(),
                ),
                cloud_access: false,
                new_remote: None,
            },
            now_secs(),
        );

        let ctrl = SignalControl::new();
        self.sig_ctrls.insert(child_pid, Arc::clone(&ctrl));
        let wants_export_impersonate = req
            .service_grant
            .as_ref()
            .is_some_and(|g| g.export_impersonate);
        if parent_is_init
            && wants_export_impersonate
            && loaded.resolved_path == "/usr/bin/exportd"
            && self
                .exportd_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.exportd_pids.insert(child_pid);
        }
        if parent_is_init
            && loaded.resolved_path == "/usr/bin/init"
            && self
                .init_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.init_pids.insert(child_pid);
        }
        if parent_is_init
            && req.service_grant.is_some()
            && child_ident.id == 0
            && loaded.resolved_path == "/usr/bin/kubelet"
            && self
                .kubelet_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.kubelet_pids.insert(child_pid);
            self.kubelet_host
                .ensure_bound(&self.vfs, &mut self.socks)
                .await;
        }
        if parent_is_init
            && req.service_grant.is_some()
            && child_ident.id == 0
            && loaded.resolved_path == "/usr/bin/netd"
            && self
                .netd_sha384
                .as_deref()
                .is_some_and(|h| h == loaded.raw_sha384)
        {
            self.netd_pids.insert(child_pid);
            self.netd_host
                .ensure_bound(&self.vfs, &mut self.socks)
                .await;
        }
        if let Some(img) =
            verified_gui_service(&loaded.resolved_path, &loaded.raw_sha384, &self.trusted_gui_digests)
        {
            self.verified_gui_images.insert(child_pid, img);
            if parent_is_init && matches!(img, "desktop-shell" | "greeter") {
                self.gui_unit_images.insert(child_pid, img);
            }
        }
        self.wake.notify();
        Ok((child_pid, ctrl, child_fds, loaded))
    }

    async fn dispose_cancelled_spawn(&mut self, pid: u32, host_owned: bool) {
        self.handle_process_exit(pid, 137, Some(abi::SIGKILL)).await;
        if host_owned {
            let _ = self
                .proc_table
                .borrow_mut()
                .reap_init_child(HOST_LABEL, &Identity::root(), pid);
        }
    }

    async fn handle_process_exit(&mut self, pid: u32, code: i32, signal: Option<u8>) {
        self.sig_ctrls.remove(&pid);
        self.exportd_pids.remove(&pid);
        self.init_pids.remove(&pid);
        self.kubelet_pids.remove(&pid);
        self.netd_pids.remove(&pid);
        self.verified_gui_images.remove(&pid);
        self.gui_unit_images.remove(&pid);
        self.netd_host.on_process_exit(pid, &mut self.socks);
        self.export_bridge.release_process(pid).await;
        self.gui_reg.process_exit(pid);
        self.tun_reg.process_exit(pid);
        let batch = self.socks.release_process(pid);
        for fd in batch.dropped_fds {
            if let InFlightFd::Pty { handle, .. } = fd {
                self.rights_side_table.remove(&handle);
            }
        }
        let _ = self.vfs.exit_process(pid).await;
        if let Ok(report) =
            self.proc_table
                .borrow_mut()
                .exit(HOST_LABEL, pid, code, signal, now_secs())
        {
            self.deliver_signals(report.signals);
        }
        self.wake.notify();
    }

    fn resolve_homed_groups(
        &self,
        snap: &VfsAccountFs,
        active: &crate::homed_seam::ActiveHomedUser,
    ) -> (Vec<u32>, Vec<String>) {
        let rec = active.record();
        let mut gids = vec![rec.gid];
        let mut names = vec![rec.user_name.clone()];
        let merged_group = if let Ok(group_raw) =
            os_kernel::accounts::AccountFs::read_file(snap, "/etc/group")
            && let Ok(group_str) = std::str::from_utf8(&group_raw)
        {
            os_core::userdb::merge_group(group_str, &self.homed.registry.render_userdb_group())
        } else {
            self.homed.registry.render_userdb_group()
        };
        for g in os_core::userdb::parse_group(&merged_group) {
            let member = rec.member_of.iter().any(|m| m == &g.name)
                || g.members.iter().any(|m| m == &rec.user_name);
            if member {
                if !gids.contains(&g.gid) {
                    gids.push(g.gid);
                }
                if !names.contains(&g.name) {
                    names.push(g.name.clone());
                }
            }
        }
        (gids, names)
    }

    fn evaluate_homed_sudo(
        &self,
        snap: &VfsAccountFs,
        uid: u32,
        groups: &[u32],
        sid: u32,
        now: u64,
    ) -> Result<os_kernel::accounts::SudoCheck, Error> {
        let merged_fs = MergedHomedAccountFs {
            inner: snap,
            registry: &self.homed.registry,
        };
        let timestamps: BTreeMap<(u32, u32), u64> = self
            .homed_sudo_timestamps
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        self.accounts
            .check_sudo_with_timestamps(&merged_fs, uid, groups, sid, now, &timestamps)
    }

    async fn eval_getcreds(&self, pid: u32) -> Result<Creds, Error> {
        let (uid, sid) = {
            let tbl = self.proc_table.borrow();
            let snap = tbl.proc_snapshot(pid).ok_or(Errno::ESRCH)?;
            (snap.uid, snap.sid)
        };
        let snap = VfsAccountFs::load(&self.vfs, &[]).await?;
        let now = now_secs();
        match self.accounts.build_creds(&snap, uid, sid, now) {
            Ok(creds) => Ok(creds),
            Err(e) if e.errno == Errno::ENOENT => {
                if let Some(active) = self.homed.registry.get_by_uid(uid) {
                    let rec = active.record();
                    let (groups, group_names) = self.resolve_homed_groups(&snap, active);
                    let sudo_check = self.evaluate_homed_sudo(&snap, uid, &groups, sid, now)?;
                    let can_sudo = !matches!(sudo_check, os_kernel::accounts::SudoCheck::Denied);
                    let sudo_active =
                        matches!(sudo_check, os_kernel::accounts::SudoCheck::AllowedNoPassword);
                    return Ok(Creds {
                        uid: rec.uid,
                        gid: rec.gid,
                        groups,
                        user: rec.user_name.clone(),
                        group: rec.user_name.clone(),
                        group_names,
                        home: rec.home_directory.clone(),
                        signed_in: true,
                        can_sudo,
                        sudo_active,
                    });
                }
                if uid == 0 {
                    // Stage 1 initramfs has no `/etc/passwd` yet; PID 1 is root.
                    Ok(Creds {
                        uid: 0,
                        gid: 0,
                        groups: vec![0],
                        user: "root".into(),
                        group: "root".into(),
                        group_names: vec!["root".into()],
                        home: "/root".into(),
                        signed_in: true,
                        can_sudo: true,
                        sudo_active: true,
                    })
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    }

    async fn eval_batch(
        &mut self,
        pid: u32,
        umask: u16,
        calls: Vec<Call>,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
    ) -> Vec<abi::Return> {
        let prev_umask = self.vfs.set_umask(pid, umask & 0o777).ok();
        let mut results: Vec<abi::Return> = Vec::with_capacity(calls.len());
        let mut opened_kfds: HashMap<usize, u32> = HashMap::new();

        for (idx, call) in calls.into_iter().enumerate() {
            let res = self
                .eval_single_call(pid, idx, call, guest_fds, &mut opened_kfds)
                .await;
            results.push(res);
        }

        if let Some(prev) = prev_umask {
            let _ = self.vfs.set_umask(pid, prev);
        }
        results
    }

    fn resolve_fdref(
        fdref: FdRef,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &HashMap<usize, u32>,
    ) -> Result<u32, Errno> {
        match fdref {
            FdRef::Ref { call } => opened_kfds.get(&call).copied().ok_or(Errno::EBADF),
            FdRef::Fd(n) => {
                if n == abi::OS_FD_ROOT as u32 || n == abi::OS_FD_CWD as u32 {
                    return Ok(n);
                }
                if n >= SYS_KFD_OFFSET {
                    return Ok(n - SYS_KFD_OFFSET);
                }
                if let Some(GuestFdKind::Kfd { kfd, .. }) = guest_fds.get(&n) {
                    return Ok(*kfd);
                }
                Err(Errno::EBADF)
            }
        }
    }

    fn anchor_from_dirfd(
        dirfd: FdRef,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &HashMap<usize, u32>,
    ) -> Result<StartAnchor, Errno> {
        let raw = Self::resolve_fdref(dirfd, guest_fds, opened_kfds)?;
        if raw == abi::OS_FD_ROOT as u32 {
            Ok(StartAnchor::Root)
        } else if raw == abi::OS_FD_CWD as u32 {
            Ok(StartAnchor::AtFdCwd)
        } else {
            Ok(StartAnchor::DirFd(raw))
        }
    }

    async fn eval_single_call(
        &mut self,
        pid: u32,
        idx: usize,
        call: Call,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &mut HashMap<usize, u32>,
    ) -> abi::Return {
        match call {
            Call::Getcreds => match self.eval_getcreds(pid).await {
                Ok(c) => ret_ok(c),
                Err(e) => ret_err(e),
            },
            Call::Stat { path } => match self.vfs.statat(pid, StartAnchor::Root, &path, true).await
            {
                Ok(st) => ret_ok(st),
                Err(e) => ret_err(e),
            },
            Call::Lstat { path } => {
                match self.vfs.statat(pid, StartAnchor::Root, &path, false).await {
                    Ok(st) => ret_ok(st),
                    Err(e) => ret_err(e),
                }
            }
            Call::Getdents {
                path,
                cookie,
                count,
            } => {
                let lim = count.unwrap_or(1024).min(4096) as usize;
                match self
                    .vfs
                    .read_dir_page(pid, StartAnchor::Root, &path, cookie, lim)
                    .await
                {
                    Ok(page) => {
                        let mut out = Vec::with_capacity(page.entries.len());
                        for e in page.entries {
                            let child = if path == "/" {
                                format!("/{}", e.name)
                            } else {
                                format!("{}/{}", path.trim_end_matches('/'), e.name)
                            };
                            let st = self
                                .vfs
                                .statat(pid, StartAnchor::Root, &child, false)
                                .await
                                .ok();
                            out.push(abi::Dirent {
                                name: e.name,
                                stat: st,
                            });
                        }
                        ret_ok(out)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Access { path, mode } => {
                match self
                    .vfs
                    .accessat(pid, StartAnchor::Root, &path, mode, true)
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Readlink { path } => {
                match self.vfs.readlinkat(pid, StartAnchor::Root, &path).await {
                    Ok(target) => ret_ok(target),
                    Err(e) => ret_err(e),
                }
            }
            Call::Mkdir { path, mode } => {
                match self.vfs.mkdirat(pid, StartAnchor::Root, &path, mode).await {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Mknod { path, mode, rdev } => {
                if let Some(dev) = rdev {
                    match self
                        .vfs
                        .mknodat(pid, StartAnchor::Root, &path, mode, &dev)
                        .await
                    {
                        Ok(_) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    }
                } else {
                    match self
                        .vfs
                        .openat(
                            pid,
                            StartAnchor::Root,
                            &path,
                            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY,
                            mode,
                        )
                        .await
                    {
                        Ok(fd) => {
                            let _ = self.vfs.close(pid, fd).await;
                            ret_ok(Value::Null)
                        }
                        Err(e) => ret_err(e),
                    }
                }
            }
            Call::Rmdir { path } => {
                match self.vfs.unlinkat(pid, StartAnchor::Root, &path, true).await {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Unlink { path } => {
                match self
                    .vfs
                    .unlinkat(pid, StartAnchor::Root, &path, false)
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Rename {
                from,
                to,
                noreplace,
            } => {
                let rflags = if noreplace {
                    RenameFlags::NOREPLACE
                } else {
                    RenameFlags::empty()
                };
                match self
                    .vfs
                    .renameat(
                        pid,
                        StartAnchor::Root,
                        &from,
                        StartAnchor::Root,
                        &to,
                        rflags,
                    )
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Link { from, to, follow } => match self
                .vfs
                .linkat(
                    pid,
                    StartAnchor::Root,
                    &from,
                    StartAnchor::Root,
                    &to,
                    follow,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Symlink { target, path } => {
                match self
                    .vfs
                    .symlinkat(pid, &target, StartAnchor::Root, &path)
                    .await
                {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Chmod { path, mode } => match self
                .vfs
                .setattrat(
                    pid,
                    StartAnchor::Root,
                    &path,
                    &SetAttr {
                        mode: Some(mode & 0o7777),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Chown {
                path,
                uid,
                gid,
                nofollow,
            } => match self
                .vfs
                .setattrat(
                    pid,
                    StartAnchor::Root,
                    &path,
                    &SetAttr {
                        uid,
                        gid,
                        ..SetAttr::default()
                    },
                    !nofollow,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Utimens {
                path,
                atime,
                mtime,
                nofollow,
            } => match self
                .vfs
                .setattrat(
                    pid,
                    StartAnchor::Root,
                    &path,
                    &SetAttr {
                        atime,
                        mtime,
                        ..SetAttr::default()
                    },
                    !nofollow,
                )
                .await
            {
                Ok(_) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Statfs { path } => match self.vfs.statfs(pid, StartAnchor::Root, &path).await {
                Ok(s) => ret_ok(s),
                Err(e) => ret_err(e),
            },
            Call::Fstatfs { fd } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self.vfs.fstatfs(pid, kfd).await {
                    Ok(s) => ret_ok(s),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Mount {
                source,
                target,
                fstype,
                flags,
                data,
            } => match self
                .mount_checked(
                    pid,
                    &source,
                    &target,
                    fstype.as_deref(),
                    flags,
                    data.as_deref(),
                )
                .await
            {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Umount2 { target, flags } => {
                match self.umount2_and_drain_own_detached(pid, &target, flags).await {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Chdir { path } => match self.vfs.chdir(pid, &path).await {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Fchdir { fd } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self.vfs.fchdir(pid, kfd).await {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Getcwd => match self.vfs.getcwd(pid).await {
                Ok(cwd) => ret_ok(cwd),
                Err(e) => ret_err(e),
            },
            Call::Chroot { path } => match self.vfs.chroot(pid, &path).await {
                Ok(()) => {
                    if pid == 1
                        && !self.stage2_amutable_applied
                        && self.vfs.system_namespace().borrow().is_root_switched()
                    {
                        // `R2-H5`: Record `stage2_amutable_applied = true` ONLY AFTER layout returns Ok.
                        if let Err(e) = self.apply_stage2_amutable_layout().await {
                            return ret_err(e);
                        }
                        self.stage2_amutable_applied = true;
                    }
                    ret_ok(Value::Null)
                }
                Err(e) => ret_err(e),
            },
            Call::Unshare { flags } => match self.vfs.unshare(pid, flags) {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Setns { fd, nstype } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self.vfs.setns(pid, kfd, nstype) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::OpenAt {
                dirfd,
                path,
                flags,
                mode,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self.vfs.openat(pid, anchor, &path, flags, mode).await {
                    Ok(kfd) => {
                        opened_kfds.insert(idx, kfd);
                        let st = self.vfs.fstat(pid, kfd).await.unwrap_or_default();
                        ret_ok(opened_with_stat(kfd, st))
                    }
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::FstatAt {
                dirfd,
                path,
                nofollow,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self.vfs.statat(pid, anchor, &path, !nofollow).await {
                    Ok(st) => ret_ok(st),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::MkdirAt { dirfd, path, mode } => {
                match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                    Ok(anchor) => match self.vfs.mkdirat(pid, anchor, &path, mode).await {
                        Ok(_) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::UnlinkAt { dirfd, path, rmdir } => {
                match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                    Ok(anchor) => match self.vfs.unlinkat(pid, anchor, &path, rmdir).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::RenameAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                noreplace,
            } => {
                let rflags = if noreplace {
                    RenameFlags::NOREPLACE
                } else {
                    RenameFlags::empty()
                };
                match (
                    Self::anchor_from_dirfd(from_dirfd, guest_fds, opened_kfds),
                    Self::anchor_from_dirfd(to_dirfd, guest_fds, opened_kfds),
                ) {
                    (Ok(fa), Ok(ta)) => {
                        match self.vfs.renameat(pid, fa, &from, ta, &to, rflags).await {
                            Ok(()) => ret_ok(Value::Null),
                            Err(e) => ret_err(e),
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => ret_err(e),
                }
            }
            Call::LinkAt {
                from_dirfd,
                from,
                to_dirfd,
                to,
                follow,
            } => match (
                Self::anchor_from_dirfd(from_dirfd, guest_fds, opened_kfds),
                Self::anchor_from_dirfd(to_dirfd, guest_fds, opened_kfds),
            ) {
                (Ok(fa), Ok(ta)) => match self.vfs.linkat(pid, fa, &from, ta, &to, follow).await {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                (Err(e), _) | (_, Err(e)) => ret_err(e),
            },
            Call::SymlinkAt {
                target,
                dirfd,
                path,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self.vfs.symlinkat(pid, &target, anchor, &path).await {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::ReadlinkAt { dirfd, path } => {
                match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                    Ok(anchor) => match self.vfs.readlinkat(pid, anchor, &path).await {
                        Ok(target) => ret_ok(target),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::UtimensAt {
                dirfd,
                path,
                atime,
                mtime,
                nofollow,
            } => match Self::anchor_from_dirfd(dirfd, guest_fds, opened_kfds) {
                Ok(anchor) => match self
                    .vfs
                    .setattrat(
                        pid,
                        anchor,
                        &path,
                        &SetAttr {
                            atime,
                            mtime,
                            ..SetAttr::default()
                        },
                        !nofollow,
                    )
                    .await
                {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Getxattr {
                path,
                name,
                nofollow,
            } => match self
                .vfs
                .getxattrat(pid, StartAnchor::Root, &path, &name, !nofollow)
                .await
            {
                Ok(val) => ret_ok(abi::Bytes(val)),
                Err(e) => ret_err(e),
            },
            Call::Setxattr {
                path,
                name,
                value,
                flags,
                nofollow,
            } => {
                let xf = match flags {
                    0 => XattrFlags::empty(),
                    abi::XATTR_CREATE => XattrFlags::CREATE,
                    abi::XATTR_REPLACE => XattrFlags::REPLACE,
                    _ => return ret_err(Errno::EINVAL),
                };
                match self
                    .vfs
                    .setxattrat(
                        pid,
                        StartAnchor::Root,
                        &path,
                        &name,
                        &value.0,
                        xf,
                        !nofollow,
                    )
                    .await
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Listxattr { path, nofollow } => match self
                .vfs
                .listxattrat(pid, StartAnchor::Root, &path, !nofollow)
                .await
            {
                Ok(names) => ret_ok(names),
                Err(e) => ret_err(e),
            },
            Call::Removexattr {
                path,
                name,
                nofollow,
            } => match self
                .vfs
                .removexattrat(pid, StartAnchor::Root, &path, &name, !nofollow)
                .await
            {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            },
            Call::Open {
                path, flags, mode, ..
            } => {
                self.gui_caller.set(Some(pid));
                let res = self
                    .vfs
                    .openat(pid, StartAnchor::Root, &path, flags, mode)
                    .await;
                self.gui_caller.set(None);
                match res {
                    Ok(kfd) => {
                        opened_kfds.insert(idx, kfd);
                        let st = self.vfs.fstat(pid, kfd).await.unwrap_or_default();
                        ret_ok(opened_with_stat(kfd, st))
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Close { fd } | Call::Discard { fd } => {
                match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                    Ok(kfd) => match self.vfs.close(pid, kfd).await {
                        Ok(()) => ret_ok(abi::Closed::default()),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Fchmod { fd, mode } => match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                Ok(kfd) => match self
                    .vfs
                    .fsetattr(
                        pid,
                        kfd,
                        &SetAttr {
                            mode: Some(mode & 0o7777),
                            ..SetAttr::default()
                        },
                    )
                    .await
                {
                    Ok(_) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                },
                Err(e) => ret_err(e),
            },
            Call::Pread {
                fd,
                path,
                offset,
                count,
            } => {
                let lim = count.min(abi::INLINE_MAX) as usize;
                let mut buf = vec![0u8; lim];
                if let Some(fdref) = fd {
                    match Self::resolve_fdref(fdref, guest_fds, opened_kfds) {
                        Ok(kfd) => match self.vfs.pread(pid, kfd, &mut buf, offset).await {
                            Ok(n) => {
                                buf.truncate(n);
                                let size = self
                                    .vfs
                                    .fstat(pid, kfd)
                                    .await
                                    .map(|s| s.size)
                                    .unwrap_or(n as u64);
                                ret_ok(abi::Data {
                                    data: abi::Bytes(buf),
                                    size,
                                })
                            }
                            Err(e) => ret_err(e),
                        },
                        Err(e) => ret_err(e),
                    }
                } else if let Some(p) = path {
                    match self
                        .vfs
                        .openat(pid, StartAnchor::Root, &p, abi::O_RDONLY, 0)
                        .await
                    {
                        Ok(kfd) => {
                            let st = self.vfs.fstat(pid, kfd).await.unwrap_or_default();
                            let r = self.vfs.pread(pid, kfd, &mut buf, offset).await;
                            let _ = self.vfs.close(pid, kfd).await;
                            match r {
                                Ok(n) => {
                                    buf.truncate(n);
                                    ret_ok(abi::Data {
                                        data: abi::Bytes(buf),
                                        size: st.size,
                                    })
                                }
                                Err(e) => ret_err(e),
                            }
                        }
                        Err(e) => ret_err(e),
                    }
                } else {
                    ret_err(Errno::EINVAL)
                }
            }
            Call::Pwrite { fd, index, data } => {
                match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
                    Ok(kfd) => {
                        let off = index.saturating_mul(abi::INLINE_MAX);
                        match self.vfs.pwrite(pid, kfd, &data.0, off).await {
                            Ok(n) => ret_ok(json!({ "written": n })),
                            Err(e) => ret_err(e),
                        }
                    }
                    Err(e) => ret_err(e),
                }
            }

            // ---- Local OS Account Syscalls ----
            Call::Login {
                username,
                password,
                force,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(id) => id,
                    Err(e) => return ret_err(e),
                };
                if force && caller.id != 0 {
                    return ret_err(Errno::EPERM);
                }
                let snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let target_id = if force {
                    match self.accounts.resolve_user(&snap, &username) {
                        Ok(ident) => Ok(ident),
                        Err(e) if e.errno == Errno::ENOENT => {
                            if let Some(active) = self.homed.registry.get_by_name(&username) {
                                let rec = active.record();
                                let (gids, _) = self.resolve_homed_groups(&snap, active);
                                Ok(Identity {
                                    id: rec.uid,
                                    group: rec.gid,
                                    groups: gids.into_iter().collect(),
                                })
                            } else {
                                Err(e)
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    // `B1`: Restrict passwordless root local bootstrap strictly to host-namespace
                    // `uid == 0` callers (never unprivileged, container/unshared-ns, or remote-seat
                    // processes!). All other callers authenticate strictly via `authenticate_at`,
                    // which rejects empty `/etc/shadow` hashes with `EACCES`.
                    let is_host_ns = self
                        .vfs
                        .process_namespace(pid)
                        .is_ok_and(|ns| Rc::ptr_eq(&ns, &self.vfs.system_namespace()));
                    let local_auth = if caller.id == 0 && is_host_ns {
                        crate::homed_seam::authenticate_local_bootstrap_at(
                            &snap,
                            &username,
                            &password,
                            now_secs(),
                        )
                    } else {
                        self.accounts
                            .authenticate_at(&snap, &username, &password, now_secs())
                    };
                    match local_auth {
                        Ok(ident) => Ok(ident),
                        Err(e) if e.errno == Errno::ENOENT => {
                            match self
                                .homed
                                .registry
                                .authenticate_password(&username, password.as_bytes())
                            {
                                Ok(true) => {
                                    if let Some(active) = self.homed.registry.get_by_name(&username)
                                    {
                                        let rec = active.record();
                                        let (gids, _) = self.resolve_homed_groups(&snap, active);
                                        Ok(Identity {
                                            id: rec.uid,
                                            group: rec.gid,
                                            groups: gids.into_iter().collect(),
                                        })
                                    } else {
                                        Err(Error::new(Errno::ENOENT))
                                    }
                                }
                                Ok(false) => Err(Error::new(Errno::EACCES)),
                                Err(he) => Err(Error::because(he.errno(), he.to_string())),
                            }
                        }
                        Err(e) => Err(e),
                    }
                };
                match target_id {
                    Ok(ident) => {
                        self.exportd_pids.remove(&pid);
                        self.init_pids.remove(&pid);
                        self.kubelet_pids.remove(&pid);
                        self.netd_pids.remove(&pid);
                        self.verified_gui_images.remove(&pid);
                        self.gui_unit_images.remove(&pid);
                        let umask = self.vfs.process_cred(pid).map(|c| c.umask).unwrap_or(0o022);
                        let _ = self.proc_table.borrow_mut().set_authenticated_cred(
                            HOST_LABEL,
                            pid,
                            ident.clone(),
                            None,
                        );
                        let _ = self.vfs.set_cred(
                            pid,
                            Cred {
                                identity: ident,
                                umask,
                                token: None,
                            },
                        );
                        match self.eval_getcreds(pid).await {
                            Ok(c) => ret_ok(c),
                            Err(e) => ret_err(e),
                        }
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Logout => ret_ok(Value::Null),
            Call::Sudo { password, revoke } => {
                let (caller, sid) = match (
                    self.identity_for(pid),
                    self.proc_table.borrow().proc_snapshot(pid),
                ) {
                    (Ok(c), Some(s)) => (c, s.sid),
                    _ => return ret_err(Errno::ESRCH),
                };
                if revoke {
                    self.accounts.sudo_revoke(caller.id, sid);
                    self.homed_sudo_timestamps.remove(&(caller.id, sid));
                    return ret_ok(Value::Null);
                }
                let snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let now = now_secs();
                let pw_opt = (!password.is_empty()).then_some(password.as_str());
                // `R2-H9`: Evaluate dynamic `homed` `Call::Sudo` strictly against `/etc/sudoers`
                // using merged userdb accounts (NO hardcoded `"wheel"` fallback!).
                let sudo_res = if let Some(active) = self.homed.registry.get_by_uid(caller.id) {
                    let (gids, _) = self.resolve_homed_groups(&snap, active);
                    match self.evaluate_homed_sudo(&snap, caller.id, &gids, sid, now) {
                        Ok(os_kernel::accounts::SudoCheck::Denied) => Err(Error::because(
                            Errno::EPERM,
                            "user is not authorized for sudo in /etc/sudoers",
                        )),
                        Ok(os_kernel::accounts::SudoCheck::AllowedNoPassword) => {
                            self.homed_sudo_timestamps
                                .insert((caller.id, sid), now.saturating_add(300));
                            Ok(())
                        }
                        Ok(os_kernel::accounts::SudoCheck::RequiresPassword) => {
                            if password.is_empty() {
                                Err(Error::because(Errno::EACCES, "password required for sudo"))
                            } else {
                                match self.homed.registry.authenticate_password(
                                    &active.record().user_name,
                                    password.as_bytes(),
                                ) {
                                    Ok(true) => {
                                        self.homed_sudo_timestamps
                                            .insert((caller.id, sid), now.saturating_add(300));
                                        Ok(())
                                    }
                                    Ok(false) => Err(Error::new(Errno::EACCES)),
                                    Err(he) => Err(Error::because(he.errno(), he.to_string())),
                                }
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    self.accounts
                        .sudo_authenticate(&snap, &caller, sid, pw_opt, now)
                };
                match sudo_res {
                    Ok(()) => {
                        self.exportd_pids.remove(&pid);
                        self.init_pids.remove(&pid);
                        self.kubelet_pids.remove(&pid);
                        self.netd_pids.remove(&pid);
                        let umask = self.vfs.process_cred(pid).map(|c| c.umask).unwrap_or(0o022);
                        let root_id = Identity::root();
                        let _ = self.proc_table.borrow_mut().set_authenticated_cred(
                            HOST_LABEL,
                            pid,
                            root_id.clone(),
                            None,
                        );
                        let _ = self.vfs.set_cred(
                            pid,
                            Cred {
                                identity: root_id,
                                umask,
                                token: None,
                            },
                        );
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Passwd {
                username,
                password,
                current_password,
                force,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let is_homed_target = username
                    .as_deref()
                    .is_some_and(|u| self.homed.registry.get_by_name(u).is_some())
                    || (username.is_none() && self.homed.registry.get_by_uid(caller.id).is_some());
                if is_homed_target {
                    return ret_err(Error::because(
                        Errno::EOPNOTSUPP,
                        "systemd-homed user passwords must be changed via `homectl passwd`",
                    ));
                }
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let res = self.accounts.passwd(
                    &mut snap,
                    &caller,
                    username.as_deref(),
                    current_password.as_deref(),
                    &password,
                    force,
                    match random_salt() {
                        Ok(salt) => salt,
                        Err(e) => return ret_err(e),
                    },
                );
                match res {
                    Ok(()) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Useradd {
                name,
                create_home,
                home,
                group,
                groups,
                password,
                short_password,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let extra = home.as_deref().unwrap_or("");
                let mut snap = match VfsAccountFs::load(&self.vfs, &[extra]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let supp: Vec<String> = groups
                    .as_deref()
                    .unwrap_or("")
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                let res = self.accounts.useradd(
                    &mut snap,
                    &caller,
                    UseraddReq {
                        name,
                        uid: None,
                        group,
                        groups: supp,
                        gecos: None,
                        home,
                        shell: None,
                        create_home,
                        password,
                        short_password,
                    },
                    match random_salt() {
                        Ok(salt) => salt,
                        Err(e) => return ret_err(e),
                    },
                );
                match res {
                    Ok(entry) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(json!({
                            "name": entry.name,
                            "uid": entry.uid,
                            "gid": entry.gid,
                            "home": entry.home,
                        })),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Usermod {
                name,
                append,
                groups,
                group,
                home,
                move_home,
                rename,
                lock,
                unlock,
            } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let extra = home.as_deref().unwrap_or("");
                let mut snap = match VfsAccountFs::load(&self.vfs, &[extra]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let supp = groups.map(|g| {
                    g.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                });
                let res = self.accounts.usermod(
                    &mut snap,
                    &caller,
                    UsermodReq {
                        name,
                        rename,
                        group,
                        groups: supp,
                        append,
                        gecos: None,
                        home,
                        move_home,
                        shell: None,
                        lock,
                        unlock,
                    },
                );
                match res {
                    Ok(_) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Userdel { name, remove, .. } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                let res = self.accounts.userdel(&mut snap, &caller, &name, remove);
                match res {
                    Ok(()) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Groupadd { name } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.accounts.groupadd(&mut snap, &caller, &name) {
                    Ok(_) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Groupmod { name, new_name } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.accounts.groupmod(&mut snap, &caller, &name, &new_name) {
                    Ok(_) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::Groupdel { name } => {
                let caller = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let mut snap = match VfsAccountFs::load(&self.vfs, &[]).await {
                    Ok(s) => s,
                    Err(e) => return ret_err(e),
                };
                match self.accounts.groupdel(&mut snap, &caller, &name) {
                    Ok(()) => match snap.flush(&self.vfs).await {
                        Ok(()) => ret_ok(Value::Null),
                        Err(e) => ret_err(e),
                    },
                    Err(e) => ret_err(e),
                }
            }
            Call::InotifyAddWatch { .. } | Call::InotifyRmWatch { .. } => ret_err(Errno::ENOSYS),

            // ---- Process / Cgroup Registry Syscalls ----
            Call::Getpid => ret_ok(pid),
            Call::Getpgid { pid: target } => {
                match self.proc_table.borrow().getpgid(HOST_LABEL, pid, target) {
                    Ok(pgid) => ret_ok(json!({ "pgid": pgid })),
                    Err(e) => ret_err(e),
                }
            }
            Call::Getsid { pid: target } => {
                match self.proc_table.borrow().getsid(HOST_LABEL, pid, target) {
                    Ok(sid) => ret_ok(json!({ "sid": sid })),
                    Err(e) => ret_err(e),
                }
            }
            Call::Setpgid { pid: target, pgid } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .setpgid(HOST_LABEL, pid, target, pgid)
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Setsid => match self.proc_table.borrow_mut().setsid(HOST_LABEL, pid) {
                Ok(sid) => ret_ok(json!({ "sid": sid })),
                Err(e) => ret_err(e),
            },
            Call::Prctl { option, value } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .prctl(HOST_LABEL, pid, option, value)
                {
                    Ok(v) => ret_ok(v),
                    Err(e) => ret_err(e),
                }
            }
            Call::ProcStopped { signal } => {
                match self
                    .proc_table
                    .borrow_mut()
                    .report_stopped(HOST_LABEL, pid, signal)
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::Waitpid {
                pid: selector,
                options,
            } => match self
                .proc_table
                .borrow_mut()
                .waitpid(HOST_LABEL, pid, selector, options)
            {
                Ok(WaitOutcome::Pending) => ret_ok(json!({ "nothing": true })),
                Ok(WaitOutcome::Reaped(proc)) => ret_ok(proc),
                Ok(WaitOutcome::Event { pid, status }) => {
                    let stopped = (status & 0xff) == 0x7f;
                    let continued = status == 0xffff;
                    let signal = stopped.then_some(((status >> 8) & 0xff) as u8);
                    ret_ok(json!({
                        "pid": pid,
                        "stopped": stopped,
                        "continued": continued,
                        "signal": signal,
                        "status": status,
                    }))
                }
                Err(e) => ret_err(e),
            },
            Call::CgroupCreate {
                path,
                controllers,
                lifetime,
            } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                match self.proc_table.borrow_mut().cgroup_create(
                    &cred,
                    Some(pid),
                    &path,
                    controllers.as_deref(),
                    lifetime,
                ) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupRemove { path } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                match self.proc_table.borrow_mut().cgroup_remove(&cred, &path) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupSet { path, key, value } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                match self.proc_table.borrow_mut().cgroup_set(
                    &cred,
                    &path,
                    &key,
                    &value,
                    now_secs(),
                ) {
                    Ok(deliveries) => {
                        self.deliver_signals(deliveries);
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupAttach { pid: target, path } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                match self
                    .proc_table
                    .borrow_mut()
                    .cgroup_attach(&cred, target, &path)
                {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            Call::CgroupStat { path } => match self.proc_table.borrow().cgroup_stat(&path) {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            },
            Call::CgroupList { path } => ret_ok(self.proc_table.borrow().cgroup_list(&path)),
            Call::Kill {
                pid: target,
                signal,
            } => {
                let cred = match self.identity_for(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let sig = signal.unwrap_or(abi::SIGTERM);
                match self.proc_table.borrow_mut().kill(
                    &cred,
                    Some(pid),
                    Target::of(&target),
                    sig,
                    now_secs(),
                ) {
                    Ok(deliveries) => {
                        self.deliver_signals(deliveries);
                        ret_ok(Value::Null)
                    }
                    Err(e) => ret_err(e),
                }
            }
            Call::Wait { pid: target, .. } => {
                let sel = target.parse::<i32>().unwrap_or(-1);
                match self
                    .proc_table
                    .borrow_mut()
                    .waitpid(HOST_LABEL, pid, sel, 1)
                {
                    Ok(WaitOutcome::Reaped(proc)) => ret_ok(proc),
                    Ok(_) => ret_err(Errno::EAGAIN),
                    Err(e) => ret_err(e),
                }
            }

            // ---- Ioctl dispatch (FICLONE, COWFS_IOC_*, BLK_*, LOOP_*, GUI_IOC_*, PTY) ----
            Call::Ioctl { fd, request, arg } => {
                self.eval_ioctl(pid, fd, request, arg, guest_fds, opened_kfds)
                    .await
            }
        }
    }

    async fn eval_ioctl(
        &mut self,
        pid: u32,
        fd: FdRef,
        request: u32,
        arg: Value,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
        opened_kfds: &HashMap<usize, u32>,
    ) -> abi::Return {
        // 1. Check PTY ioctls on guest PTY descriptors (only for real guest WASI fds < SYS_KFD_OFFSET).
        if let FdRef::Fd(gfd) = fd
            && gfd < SYS_KFD_OFFSET
            && let Some(kind) = guest_fds.get(&gfd)
        {
            match kind {
                GuestFdKind::PtyMaster { pty, .. } => {
                    return self.eval_pty_ioctl(pid, &pty.pty, true, request, arg);
                }
                GuestFdKind::PtySlave { pty, .. } => {
                    return self.eval_pty_ioctl(pid, &pty.pty, false, request, arg);
                }
                _ => {}
            }
        }

        // 2. Kernel fd ioctls (`FICLONE`, `COWFS_IOC_*`, `BLK_*`, `LOOP_*`, `GUI_IOC_*`).
        let kfd = match Self::resolve_fdref(fd, guest_fds, opened_kfds) {
            Ok(k) => k,
            Err(e) => return ret_err(e),
        };

        if request == abi::export_ctl::EXPORT_DIR_IOCTL {
            let mut call: abi::export_ctl::ExportDirCall = match serde_json::from_value(arg) {
                Ok(c) => c,
                Err(_) => return ret_err(Errno::EINVAL),
            };
            if let abi::export_ctl::ExportDirCall::AdmitLocal {
                ref mut socket_fd, ..
            } = call
            {
                let gfd = *socket_fd;
                match guest_fds.get(&gfd) {
                    Some(GuestFdKind::UnixSock { sock_id, .. }) => *socket_fd = *sock_id as u32,
                    _ => return ret_err(Errno::ENOTSOCK),
                }
            }
            let ident = match self.identity_for(pid) {
                Ok(i) => i,
                Err(e) => return ret_err(e),
            };
            let unit = NativeExportGrant {
                peer: PeerCred {
                    pid,
                    uid: ident.id,
                    gid: ident.group,
                },
                export_impersonate: self.exportd_pids.contains(&pid),
            };
            return match self
                .export_bridge
                .dispatch(&self.vfs, &self.socks, &unit, kfd, call)
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        if request == abi::FICLONE {
            let src_raw = match arg.as_u64().and_then(|v| u32::try_from(v).ok()) {
                Some(n) => n,
                None => return ret_err(Errno::EINVAL),
            };
            let src_kfd = match Self::resolve_fdref(FdRef::Fd(src_raw), guest_fds, opened_kfds) {
                Ok(k) => k,
                Err(e) => return ret_err(e),
            };
            return match self.vfs.ficlone(pid, kfd, src_kfd).await {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            };
        }

        if request == cowfs_ioctl::FICLONERANGE {
            let mut range_arg = arg.clone();
            if let Some(obj) = range_arg.as_object_mut()
                && let Some(sf) = obj.get("src_fd").cloned()
                && let Ok(src_ref) = serde_json::from_value::<FdRef>(sf)
                && let Ok(src_kfd) = Self::resolve_fdref(src_ref, guest_fds, opened_kfds)
            {
                obj.insert("src_fd".to_string(), json!(src_kfd));
            }
            let req: abi::volume::FileCloneRangeReq = match serde_json::from_value(range_arg) {
                Ok(r) => r,
                Err(_) => return ret_err(Errno::EINVAL),
            };
            return match self.vfs.ficlone_range(pid, kfd, req).await {
                Ok(()) => ret_ok(Value::Null),
                Err(e) => ret_err(e),
            };
        }

        // Check `GUI_IOC_*`.
        if (0x4755_0000..=0x4755_00ff).contains(&request) {
            return self.eval_gui_ioctl(pid, kfd, request, arg, guest_fds);
        }

        let stat = match self.vfs.fstat(pid, kfd).await {
            Ok(s) => s,
            Err(e) => return ret_err(e),
        };

        // Check `/dev/ext-ctl` (`EXT_IOC_*`, `rdev == "ext-ctl"`, Phase 4 #135).
        if crate::ext_ctl::is_ext_ctl_ioctl(request)
            || stat.rdev.as_deref() == Some(crate::ext_ctl::EXT_CTL_RDEV)
        {
            let policy = self.locked_boot_policy();
            let sysext_sel = policy
                .as_ref()
                .map(|p| p.sysext_selectors.as_slice())
                .unwrap_or(&[]);
            let confext_sel = policy
                .as_ref()
                .map(|p| p.confext_selectors.as_slice())
                .unwrap_or(&[]);
            let volatile_mode = policy
                .as_ref()
                .map(|p| p.volatile_mode)
                .unwrap_or(self.boot_volatile_mode);
            let trust = self.release.as_ref().and_then(|r| r.trust.as_ref());
            return match self
                .ext
                .handle_ioctl(
                    &self.vfs,
                    pid,
                    kfd,
                    request,
                    arg,
                    trust,
                    Rc::clone(&self.clock),
                    volatile_mode,
                    sysext_sel,
                    confext_sel,
                    now_secs(),
                )
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `/dev/homed-ctl` (`HOMED_IOC_*`, `rdev == "homed-ctl"`, Phase 4 #135).
        if crate::homed_ctl::is_homed_ctl_ioctl(request)
            || stat.rdev.as_deref() == Some(crate::homed_ctl::HOMED_CTL_RDEV)
        {
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let proc_table = Rc::clone(&self.proc_table);
            let volatile_mode = self
                .locked_boot_policy()
                .as_ref()
                .map(|p| p.volatile_mode)
                .unwrap_or(self.boot_volatile_mode);
            let sudo_timestamps = &mut self.homed_sudo_timestamps;
            return match self
                .homed
                .handle_ioctl(
                    &self.vfs,
                    &dm_reg,
                    pid,
                    kfd,
                    request,
                    arg,
                    Rc::clone(&self.clock),
                    volatile_mode,
                    move |uid| {
                        let tbl = proc_table.borrow();
                        tbl.all_pids()
                            .into_iter()
                            .any(|p| tbl.proc_snapshot(p).is_some_and(|s| s.uid == uid))
                    },
                    |uid| {
                        sudo_timestamps.retain(|&(u, _), _| u != uid);
                    },
                )
                .await
            {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `/dev/boot-ctl` (`BOOT_IOC_*`, `rdev == "boot-ctl"`, Phase 5 #136).
        if crate::boot_ctl::NativeBootCtlController::is_boot_ctl_request(request)
            || stat.rdev.as_deref() == Some(crate::boot_ctl::BOOT_CTL_RDEV)
        {
            return match self.handle_boot_ctl_ioctl(pid, kfd, request, arg).await {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `TUN*` ioctls on `/dev/net/tun` (`rdev == "net:tun"`).
        if matches!(
            request,
            tun_ioctl::TUNSETIFF
                | tun_ioctl::TUNGETIFF
                | tun_ioctl::TUNGETFEATURES
                | tun_ioctl::TUN_IOC_INFO
                | tun_ioctl::TUN_IOC_STATS
                | tun_ioctl::TUN_IOC_SET_MTU
        ) || stat.rdev.as_deref() == Some(TUN_RDEV)
        {
            if stat.rdev.as_deref() != Some(TUN_RDEV) {
                return ret_err(Errno::ENOTTY);
            }
            let file = match self.vfs.get_file(pid, kfd) {
                Ok(f) => f,
                Err(e) => return ret_err(e),
            };
            let payload: Vec<u8> = if let Some(arr) = arg.as_array()
                && arr.len() == 40
                && arr.iter().all(|v| v.as_u64().is_some_and(|n| n <= 255))
            {
                arr.iter().map(|v| v.as_u64().unwrap() as u8).collect()
            } else if arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&arg).unwrap_or_default()
            };
            if request == tun_ioctl::TUNSETIFF {
                let prepared = match self.tun_reg.prepare_set_iff(file.open_ref(), &payload) {
                    Ok(p) => p,
                    Err(e) => return ret_err(e),
                };
                let pending = match self.overlay.prepare_attach(&prepared).await {
                    Ok(p) => p,
                    Err(e) => return ret_err(e),
                };
                let (tun_id, resp) = match self.tun_reg.commit_set_iff(
                    file.open_ref(),
                    prepared.name,
                    pending.binding.clone(),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        pending.abort();
                        return ret_err(e);
                    }
                };
                if let Err(e) = self.overlay.activate_committed(tun_id, pending) {
                    self.tun_reg.rollback_set_iff(file.open_ref());
                    return ret_err(e);
                }
                self.wake.notify();
                return ret_ok(resp);
            }
            return match self.tun_reg.ioctl_sync(file.open_ref(), request, &payload) {
                Ok(bytes) => {
                    if request == tun_ioctl::TUN_IOC_SET_MTU
                        && let Some(tun_id) = self.tun_reg.tun_id_for_open(file.open_ref())
                        && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                        && let Some(new_mtu) = val
                            .get("mtu")
                            .and_then(|v| v.as_u64())
                            .and_then(|v| u16::try_from(v).ok())
                    {
                        self.overlay.update_mtu(tun_id, new_mtu);
                    }
                    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    ret_ok(val)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check `DM_*` (`/dev/mapper/control`).
        if matches!(
            request,
            dm_ioctl::DM_DEV_CREATE
                | dm_ioctl::DM_DEV_REMOVE
                | dm_ioctl::DM_DEV_STATUS
                | dm_ioctl::DM_LIST_DEVICES
        ) || (stat.rdev.as_deref().is_some_and(is_dm_control_rdev)
            && !matches!(
                request,
                cowfs_ioctl::COWFS_IOC_MKFS
                    | cowfs_ioctl::COWFS_IOC_REPART_LIST
                    | cowfs_ioctl::COWFS_IOC_REPART_GROW
            ))
        {
            struct DmArgGuard(Value);
            impl Drop for DmArgGuard {
                fn drop(&mut self) {
                    if let Some(obj) = self.0.as_object_mut()
                        && let Some(Value::String(s)) = obj.get_mut("volume_key_b64")
                    {
                        zeroize::Zeroize::zeroize(s);
                    }
                }
            }
            let mut arg_guard = DmArgGuard(arg);
            if request == dm_ioctl::DM_DEV_CREATE
                && let Some(obj) = arg_guard.0.as_object_mut()
                && let Some(bf) = obj.get("backing_fd").cloned()
            {
                let backing_ref = match serde_json::from_value::<FdRef>(bf) {
                    Ok(r) => r,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                let backing_kfd = match Self::resolve_fdref(backing_ref, guest_fds, opened_kfds) {
                    Ok(fd) => fd,
                    Err(e) => return ret_err(e),
                };
                obj.insert("backing_fd".to_string(), json!(backing_kfd));
            }
            let payload = zeroize::Zeroizing::new(if arg_guard.0.is_null() {
                Vec::new()
            } else {
                match serde_json::to_vec(&arg_guard.0) {
                    Ok(v) => v,
                    Err(_) => return ret_err(Errno::EINVAL),
                }
            });
            drop(arg_guard);
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let res = dm_reg
                .ioctl_fd(&self.vfs, pid, kfd, request, &payload)
                .await;
            drop(payload);
            return match res {
                Ok(bytes) => {
                    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    ret_ok(val)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check `LOOP_*`.
        if matches!(
            request,
            loop_ioctl::LOOP_CTL_ADD
                | loop_ioctl::LOOP_CTL_REMOVE
                | loop_ioctl::LOOP_CTL_GET_FREE
                | loop_ioctl::LOOP_SET_FD
                | loop_ioctl::LOOP_CLR_FD
                | loop_ioctl::LOOP_GET_STATUS64
        ) || stat
            .rdev
            .as_deref()
            .is_some_and(|r| is_loop_control_rdev(r) || parse_loop_rdev(r).is_some())
        {
            let mut effective_arg = arg.clone();
            if request == loop_ioctl::LOOP_SET_FD
                && let Some(g) = arg.as_u64().and_then(|v| u32::try_from(v).ok())
                && let Ok(backing_kfd) = Self::resolve_fdref(FdRef::Fd(g), guest_fds, opened_kfds)
            {
                effective_arg = json!(backing_kfd);
            }
            let payload = serde_json::to_vec(&effective_arg).unwrap_or_default();
            return match self
                .loop_reg
                .ioctl_fd(&self.vfs, pid, kfd, request, &payload)
                .await
            {
                Ok(bytes) => {
                    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    ret_ok(val)
                }
                Err(e) => ret_err(e),
            };
        }

        // Check Phase 5 `COWFS_IOC_REPART_{LIST,GROW}` (`0x5457_0701..=0x5457_0702`).
        if matches!(
            request,
            cowfs_ioctl::COWFS_IOC_REPART_LIST | cowfs_ioctl::COWFS_IOC_REPART_GROW
        ) {
            return match self.handle_repart_ioctl(pid, kfd, &stat, request, arg).await {
                Ok(v) => ret_ok(v),
                Err(e) => ret_err(e),
            };
        }

        // Check `COWFS_IOC_*` & `BLK_*`.
        if is_cowfs_or_blk_ioctl(request) {
            let mut effective_arg = arg.clone();
            if matches!(
                request,
                cowfs_ioctl::COWFS_IOC_SEND
                    | cowfs_ioctl::COWFS_IOC_RECEIVE
                    | cowfs_ioctl::COWFS_IOC_OCI_IMPORT
                    | cowfs_ioctl::COWFS_IOC_OCI_EXPORT
            ) && let Some(obj) = effective_arg.as_object_mut()
                && let Some(sf) = obj.get("stream_fd").cloned()
                && let Ok(stream_ref) = serde_json::from_value::<FdRef>(sf)
                && let Ok(stream_kfd) = Self::resolve_fdref(stream_ref, guest_fds, opened_kfds)
            {
                obj.insert("stream_fd".to_string(), json!(stream_kfd));
            }
            let payload = if effective_arg.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&effective_arg).unwrap_or_default()
            };
            if request == cowfs_ioctl::COWFS_IOC_MKFS
                && stat
                    .rdev
                    .as_deref()
                    .is_some_and(|r| is_dm_control_rdev(r) || parse_dm_rdev(r).is_some())
            {
                let file = match self.vfs.get_file(pid, kfd) {
                    Ok(f) => f,
                    Err(e) => return ret_err(e),
                };
                if file.access() == vfs::Access::Path {
                    return ret_err(Errno::EBADF);
                }
                if file.is_virtual() {
                    return ret_err(Errno::ENOTTY);
                }
                let cred = match self.vfs.process_cred(pid) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                let meta = match file.metadata_as(&cred).await {
                    Ok(m) => m,
                    Err(e) => return ret_err(e),
                };
                if meta.file_type == FileType::CharDevice
                    && let Some(rdev) = meta.rdev.as_deref()
                {
                    if is_dm_control_rdev(rdev) {
                        if cred.identity.id != 0 {
                            return ret_err(Errno::EPERM);
                        }
                        return ret_err(Errno::ENOTBLK);
                    }
                    if let Some(dm_name) = parse_dm_rdev(rdev) {
                        if cred.identity.id != 0 {
                            return ret_err(Errno::EPERM);
                        }
                        let mkfs_req = match parse_mkfs_req_for_dm(&payload) {
                            Ok(r) => r,
                            Err(e) => return ret_err(e),
                        };
                        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
                        let now = (self.clock)();
                        return match mkfs_dm_cowfs(&dm_reg, dm_name, &mkfs_req, now).await {
                            Ok(info) => match serde_json::to_value(info) {
                                Ok(val) => ret_ok(val),
                                Err(_) => ret_err(Errno::EIO),
                            },
                            Err(e) => ret_err(e),
                        };
                    }
                }
            }
            if stat
                .rdev
                .as_deref()
                .is_some_and(|r| parse_vblk_rdev(r).is_some())
            {
                return match self
                    .vblk
                    .ioctl_fd(&self.vfs, pid, kfd, request, &payload)
                    .await
                {
                    Ok(bytes) => {
                        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        ret_ok(val)
                    }
                    Err(e) => ret_err(e),
                };
            }
            // Mounted `CowFs` directory/file `COWFS_IOC_*`.
            if let Ok(file) = self.vfs.get_file(pid, kfd)
                && let Some(pin) = file.mount_pin()
                && let Some(vol_dev) = pin.backing().cowfs_volume_device()
                && let Ok(cred) = self.vfs.process_cred(pid)
            {
                return match VblkRegistry::dispatch_volume_ioctl(
                    &**vol_dev,
                    None,
                    Some((&self.vfs, pid)),
                    &cred,
                    file.access().reads(),
                    pin.effective_flags().rdonly,
                    request,
                    &payload,
                )
                .await
                {
                    Ok(bytes) => {
                        let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                        ret_ok(val)
                    }
                    Err(e) => ret_err(e),
                };
            }
            return ret_err(Errno::ENOTTY);
        }

        ret_err(Errno::ENOTTY)
    }

    async fn handle_boot_ctl_ioctl(
        &mut self,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, abi::Error> {
        crate::boot_ctl::NativeBootCtlController::check_ioctl_gate(&self.vfs, pid, kfd, request)
            .await?;
        let volatile_mode = self
            .locked_boot_policy()
            .as_ref()
            .map(|p| p.volatile_mode)
            .unwrap_or(self.boot_volatile_mode);
        let now = now_secs();
        match request {
            abi::boot_ctl::BOOT_IOC_STATUS => {
                let resp = self.boot_ctl.handle_status();
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_BLESS => {
                let locked_attempt = self.locked_boot_policy().and_then(|p| p.attempt_id);
                let resp = self
                    .boot_ctl
                    .handle_bless(&self.vfs, &arg, locked_attempt, volatile_mode, now)
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_REGISTER_TRIES => {
                let resp = self
                    .boot_ctl
                    .handle_register_tries(&arg, volatile_mode, now)
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_GET_SECURITY_STATE => {
                let resp = self.boot_ctl.handle_get_security_state();
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SYNC_SECURITY_STATE => {
                let (verified_trust, merged_sec) = self
                    .boot_ctl
                    .handle_sync_security_state(&self.vfs, &arg, volatile_mode, now)
                    .await?;
                if let Some(ref mut rel) = self.release {
                    rel.trust = Some(verified_trust);
                    rel.trust_raw = self.boot_ctl.trusted_anchor_raw.clone();
                }
                serde_json::to_value(merged_sec).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_FACTORY_RESET => {
                let resp = self.handle_boot_factory_reset(&arg).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_CHECK => {
                let resp = self.handle_soft_reboot_check(&arg).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_PREPARE => {
                let resp = self.handle_soft_reboot_prepare(&arg).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_EXEC => {
                let resp = self.handle_soft_reboot_exec().await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }

    async fn seed_blank_var_dirs_on_vfs(&self) {
        for (dir, mode) in [
            ("/var/lib", 0o755u16),
            ("/var/lib/extensions", 0o755u16),
            ("/var/lib/confexts", 0o755u16),
            ("/var/lib/os", 0o755u16),
            ("/var/lib/os/services", 0o755u16),
            ("/var/tmp", 0o1777u16),
            ("/var/log", 0o755u16),
        ] {
            let _ = self.vfs.mkdirat(1, StartAnchor::Root, dir, mode).await;
        }
    }

    async fn mount_blank_tmpfs_at_var(&self) -> Result<(), abi::Error> {
        let sys_ns = self.vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mem = Rc::new(MemFs::new(
            FsId("tmpfs:var-reset".to_string()),
            9190,
            0,
            0,
            0o755,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        let backing = Rc::new(MountBacking::new(
            mem as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let _ = self.vfs.mkdirat(1, StartAnchor::Root, "/var", 0o755).await;
        self.vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                backing,
                None,
                "tmpfs",
                "/var",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await
            .map_err(abi::Error::from)?;
        self.seed_blank_var_dirs_on_vfs().await;
        Ok(())
    }

    async fn handle_boot_factory_reset(
        &mut self,
        arg: &Value,
    ) -> Result<abi::boot_ctl::BootFactoryResetResp, abi::Error> {
        let raw = crate::boot_ctl::NativeBootCtlController::decode_ioctl_arg_bytes(arg)?;
        let req: abi::boot_ctl::BootFactoryResetReq = serde_json::from_slice(&raw).map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid BootFactoryResetReq: {e}"))
        })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        if req.scope == abi::boot_ctl::BootFactoryResetScope::LocalAndCloudVar {
            return Err(abi::Error::because(
                Errno::EOPNOTSUPP,
                "local-only os-native runtime does not have a connected cloud /var transport",
            ));
        }

        let preserved_min_release_seq = self.boot_ctl.security_state.min_release_seq;
        let preserved_next_attempt_id = self.boot_ctl.boot_state.next_attempt_id;

        // Best-effort unlink of early-boot PQC host credential keypair on ESP (while strictly
        // preserving `security-state.json` and `boot-state.json`!).
        if let Some(ref esp) = self.boot_ctl.esp_fs
            && !esp.is_read_only()
            && !self.boot_volatile_mode
        {
            let _ = native_cowfs_unlink_file(esp, &["os", "credstore"], "host.mlkem1024.key").await;
            let _ = native_cowfs_unlink_file(esp, &["os", "credstore"], "host.mlkem1024.pub").await;
            let _ = esp.commit_tx_group().await;
        }

        // Identify the active mount at `/var` (if distinct from `/`).
        let var_mount_info: Option<(vfs::MountId, String, FsType)> = async {
            let fd = self
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/var",
                    abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .ok()?;
            let mid_opt = self
                .vfs
                .get_file(1, fd)
                .ok()
                .and_then(|f| f.mount_pin().map(|p| p.id()));
            let _ = self.vfs.close(1, fd).await;
            let mid = mid_opt?;
            let ns = self.vfs.system_namespace();
            let ns_ref = ns.borrow();
            if mid == ns_ref.root_mount_id() {
                return None;
            }
            let entry = ns_ref.mounts().get(&mid)?;
            Some((mid, entry.source.clone(), entry.slot.backing.fstype))
        }
        .await;

        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
        let mounted_dm_name = var_mount_info
            .as_ref()
            .and_then(|(_, src, _)| vfs::dmcrypt::parse_dm_device_path(src).map(str::to_string))
            .or_else(|| {
                dm_reg
                    .list_devices()
                    .into_iter()
                    .find(|st| st.name == "var" || st.label == "var" || st.label == "os-var")
                    .map(|st| st.name)
            });

        // Unmount `/var` if it is a separate mountpoint so backing CowFs / dm-crypt guards release.
        if var_mount_info.is_some() {
            let _ = self.umount2_and_drain_own_detached(1, "/var", 2).await;
        }

        let mut re_provisioned_var = false;
        let mut active_var_vol_id: Option<String> = None;

        if let Some(dm_name) = mounted_dm_name {
            let dm_status = dm_reg.status(&dm_name).map_err(abi::Error::from)?;
            // Close & drop any tracked `DmCowFs` backed by this mapper so `DmMountGuard` drops.
            let mut remaining = Vec::new();
            let mut to_close = Vec::new();
            for fs in self.dm_cowfs_mounts.borrow_mut().drain(..) {
                let vol_matches = fs.volume_id().0 == format!("dm:{dm_name}")
                    || fs.volume_id().0 == dm_status.uuid
                    || Rc::strong_count(&fs) == 1;
                if vol_matches {
                    to_close.push(fs);
                } else {
                    remaining.push(fs);
                }
            }
            *self.dm_cowfs_mounts.borrow_mut() = remaining;
            for fs in to_close {
                let _ = fs.close_clean().await;
            }
            // Tear down `dm-crypt` mapping (drops `XtsCipher`, zeroizing `VolumeKey`).
            let root_cred = Cred::root();
            dm_reg
                .remove_mapping(&root_cred, &dm_name)
                .await
                .map_err(abi::Error::from)?;
            // Cryptographically shred LUKS2 primary + secondary headers + keyslot areas with CSPRNG + fsync.
            crate::boot_ctl::crypto_shred_vfs_luks2_backing(
                &self.vfs,
                &dm_status.backing_path,
                dm_status.data_offset,
            )
            .await
            .map_err(abi::Error::from)?;
            // Re-provision blank writable `/var` mount for live operation until reboot.
            self.mount_blank_tmpfs_at_var().await?;
            re_provisioned_var = true;
        } else if let Some((_, ref src, FsType::Cowfs)) = var_mount_info
            && let Some(vol_uuid) = src.strip_prefix("volume:")
        {
            let root_uuid = self.root_volume_uuid.borrow().clone();
            if root_uuid.as_deref() == Some(vol_uuid) {
                // `/var` was mounted from the root volume's `@var` subvolume.
                let root_cf_opt = self.root_cowfs.borrow().clone();
                if let Some(root_cf) = root_cf_opt
                    && !root_cf.is_read_only()
                {
                    let _ = root_cf.delete_subvol("@var").await;
                    root_cf
                        .create_subvol("@var", 0o755)
                        .await
                        .map_err(abi::Error::from)?;
                    if let Ok(var_view) = root_cf.open_subvol_view("@var") {
                        for parts in [
                            &["lib"][..],
                            &["lib", "extensions"][..],
                            &["lib", "confexts"][..],
                            &["lib", "os"][..],
                            &["lib", "os", "services"][..],
                            &["tmp"][..],
                            &["log"][..],
                        ] {
                            let leaf_mode = if parts == ["tmp"] { 0o1777 } else { 0o755 };
                            let _ = ensure_subvol_dir_tree(&var_view, parts, leaf_mode).await;
                        }
                        let _ = root_cf.commit_tx_group().await;
                        let dev = Rc::new(cowfs_volume_device_for_subvol(
                            Rc::clone(&root_cf),
                            "@var",
                        ));
                        let backing = Rc::new(
                            MountBacking::new(var_view, FsType::Cowfs)
                                .with_ceilings(false, false)
                                .with_volume_device(dev),
                        );
                        let sys_ns = self.vfs.system_namespace();
                        let mut root_cred = Cred::root();
                        root_cred.umask = 0;
                        self.vfs
                            .mount_on_namespace(
                                &sys_ns,
                                &root_cred,
                                backing,
                                None,
                                &format!("volume:{vol_uuid}"),
                                "/var",
                                MountFlags {
                                    nosuid: true,
                                    nodev: true,
                                    ..MountFlags::default()
                                },
                                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                                None,
                            )
                            .await
                            .map_err(abi::Error::from)?;
                        re_provisioned_var = true;
                    }
                }
            } else {
                // Dedicated local `os-cowfs` `var` volume: close, delete volume + all snapshots,
                // re-format blank volume with DPS `role=var`, and remount at `/var`.
                let mut kept = Vec::new();
                let mut closed = Vec::new();
                for fs in self.cowfs_mounts.borrow_mut().drain(..) {
                    if fs.volume_id().0 == vol_uuid {
                        closed.push(fs);
                    } else {
                        kept.push(fs);
                    }
                }
                *self.cowfs_mounts.borrow_mut() = kept;
                for fs in closed {
                    let _ = fs.close_clean().await;
                }
                let vid = VolumeId(vol_uuid.to_string());
                self.head_store
                    .delete_volume(&vid)
                    .await
                    .map_err(abi::Error::from)?;
                CowFs::format_volume_with_role(
                    &*self.head_store,
                    &*self.pack_store,
                    vid.clone(),
                    0,
                    0,
                    0o755,
                    (self.clock)(),
                    Some("var"),
                    Some("var"),
                )
                .await
                .map_err(abi::Error::from)?;
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let new_fs = Rc::new(
                    CowFs::open(
                        Rc::clone(&self.head_store),
                        Rc::clone(&self.pack_store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        cfg,
                    )
                    .await
                    .map_err(abi::Error::from)?,
                );
                let _ = new_fs.set_repart_type("var").await;
                let _ = new_fs.set_repart_factory_reset(true).await;
                let _ = new_fs.commit_tx_group().await;
                let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&new_fs)));
                let backing = Rc::new(
                    MountBacking::new(Rc::clone(&new_fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_ceilings(false, false)
                        .with_volume_device(dev),
                );
                let sys_ns = self.vfs.system_namespace();
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                self.vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        backing,
                        None,
                        &format!("volume:{vol_uuid}"),
                        "/var",
                        MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                    .map_err(abi::Error::from)?;
                self.cowfs_mounts.borrow_mut().push(new_fs);
                self.seed_blank_var_dirs_on_vfs().await;
                active_var_vol_id = Some(vol_uuid.to_string());
                re_provisioned_var = true;
            }
        }

        // Wipe any other unmounted local `os-cowfs` volumes marked `role=var` or
        // `trusted.repart.factory_reset=yes` (strictly skipping ESP and root!).
        let root_uuid_snap = self.root_volume_uuid.borrow().clone();
        if let Ok(vols) = self.head_store.list_volumes().await {
            for head in vols {
                let vid_str = head.volume.0.as_str();
                if vid_str == abi::boot::ESP_VOLUME_ID
                    || root_uuid_snap.as_deref() == Some(vid_str)
                    || active_var_vol_id.as_deref() == Some(vid_str)
                {
                    continue;
                }
                let is_mounted = self
                    .cowfs_mounts
                    .borrow()
                    .iter()
                    .any(|m| m.volume_id().0 == vid_str);
                if is_mounted {
                    continue;
                }
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let should_reset = match CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    head.volume.clone(),
                    CowFsOpenMode::ReadOnly,
                    cfg,
                )
                .await
                {
                    Ok(fs) => {
                        let role = fs.volume_role().await.ok().flatten();
                        let fr = fs.repart_factory_reset().await.ok().flatten().unwrap_or(false);
                        let _ = fs.abort_close().await;
                        (fr || role.as_deref() == Some("var")).then_some(role)
                    }
                    Err(_) => None,
                };
                if let Some(role) = should_reset
                    && self.head_store.delete_volume(&head.volume).await.is_ok()
                {
                    let _ = CowFs::format_volume_with_role(
                        &*self.head_store,
                        &*self.pack_store,
                        head.volume.clone(),
                        0,
                        0,
                        0o755,
                        (self.clock)(),
                        role.as_deref(),
                        role.as_deref(),
                    )
                    .await;
                }
            }
        }

        if !re_provisioned_var {
            self.mount_blank_tmpfs_at_var().await?;
        }

        // Security state and `boot_state.next_attempt_id` MUST remain untouched outside `/var`!
        let _ = crate::boot_ctl::project_security_state_json(
            &self.vfs,
            &self.boot_ctl.security_state,
        )
        .await;
        if req.reboot {
            self.boot_ctl.factory_reset_pending = true;
            let _ = crate::boot_ctl::write_factory_reset_reboot_marker(&self.vfs).await;
        }

        Ok(abi::boot_ctl::BootFactoryResetResp {
            scope: req.scope,
            local_var_shredded: true,
            cloud_var_purged: false,
            purged_cloud_wraps: 0,
            purged_cloud_snapshots: 0,
            security_state_preserved: true,
            preserved_min_release_seq,
            preserved_next_attempt_id,
            reboot_armed: req.reboot,
        })
    }

    fn effective_trust_for_boot_ctl(&self) -> Option<os_image::Trust> {
        let base = self
            .boot_ctl
            .trusted_anchor
            .as_ref()
            .or_else(|| self.release.as_ref().and_then(|r| r.trust.as_ref()))?;
        Some(crate::boot_ctl::apply_security_state_to_trust(
            base,
            &self.boot_ctl.security_state,
        ))
    }

    async fn is_nextroot_distinct_mountpoint(&self, nextroot_path: &str) -> Result<bool, abi::Error> {
        let nr_st = self
            .vfs
            .statat(1, StartAnchor::Root, nextroot_path, false)
            .await
            .map_err(abi::Error::from)?;
        if !nr_st.is_dir() {
            return Err(abi::Error::new(Errno::ENOTDIR));
        }
        let run_st = self
            .vfs
            .statat(1, StartAnchor::Root, "/run", false)
            .await
            .map_err(abi::Error::from)?;
        Ok(nr_st.dev != run_st.dev)
    }

    async fn inspect_bls_soft_reboot_candidate(
        &self,
        qid: &str,
        active_policy: &abi::boot::LockedBootPolicy,
    ) -> Result<
        (
            abi::boot::BlsEntry,
            abi::boot::WasmKernelDescriptor,
            Option<u64>,
            bool,
            bool,
        ),
        abi::Error,
    > {
        let (source, entry_id) = abi::boot::parse_qualified_bls_id(qid)
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        if source != abi::boot::BlsEntrySource::Local {
            return Err(abi::Error::because(
                Errno::ENOENT,
                format!("unsupported non-local BLS source in '{qid}'"),
            ));
        }
        let esp = self
            .boot_ctl
            .esp_fs
            .as_ref()
            .ok_or_else(|| abi::Error::because(Errno::ENOENT, "ESP not mounted"))?;
        let raw = native_cowfs_read_file(esp, &["loader", "entries", &entry_id])
            .await
            .map_err(abi::Error::from)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| abi::Error::because(Errno::EINVAL, "BLS entry is not valid UTF-8"))?;
        let entry = abi::boot::parse_bls_entry_with_source(source, &entry_id, text)
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        let eff_trust = self.effective_trust_for_boot_ctl();
        let kdesc = verify_native_esp_entry_kernel_and_initrds(
            esp,
            &entry,
            eff_trust.as_ref(),
            None,
            false,
        )
        .await
        .map_err(|e| abi::Error::because(Errno::EACCES, e))?;
        let release_seq = crate::boot_ctl::resolve_candidate_release_seq(
            &self.boot_ctl.boot_state,
            qid,
            &entry.cmdline(),
            kdesc.default_cmdline.as_deref(),
            None,
        );
        let (kernel_match, initrd_match) = active_policy.matches_kernel_descriptor(&kdesc);
        Ok((entry, kdesc, release_seq, kernel_match, initrd_match))
    }

    async fn handle_soft_reboot_check(
        &self,
        arg: &Value,
    ) -> Result<abi::boot_ctl::BootSoftRebootCheckResp, abi::Error> {
        let raw = crate::boot_ctl::NativeBootCtlController::decode_ioctl_arg_bytes(arg)?;
        let req: abi::boot_ctl::BootSoftRebootCheckReq = serde_json::from_slice(&raw)
            .map_err(|e| {
                abi::Error::because(Errno::EINVAL, format!("invalid BootSoftRebootCheckReq: {e}"))
            })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        let active_policy = self.locked_boot_policy().ok_or_else(|| {
            abi::Error::because(Errno::EINVAL, "no active locked boot policy for soft-reboot")
        })?;

        if let Some(ref qid) = req.target_qualified_id {
            let (_entry, _kdesc, release_seq, kernel_match, initrd_match) =
                match self.inspect_bls_soft_reboot_candidate(qid, &active_policy).await {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                            eligible: false,
                            kernel_match: false,
                            initrd_match: false,
                            target_qualified_id: Some(qid.clone()),
                            reason: Some(e.to_string()),
                        });
                    }
                };
            if !kernel_match || !initrd_match {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match,
                    initrd_match,
                    target_qualified_id: Some(qid.clone()),
                    reason: Some(
                        "kernel or initrd SHA-384 digest mismatch; full reboot required (EXDEV)"
                            .into(),
                    ),
                });
            }
            if !self.boot_ctl.security_state.allows_release_seq(release_seq) {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match,
                    initrd_match,
                    target_qualified_id: Some(qid.clone()),
                    reason: Some(format!(
                        "candidate release_seq {:?} is below min_release_seq {}",
                        release_seq, self.boot_ctl.security_state.min_release_seq
                    )),
                });
            }
            return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: true,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(qid.clone()),
                reason: None,
            });
        }

        // Check pre-staged `/run/nextroot` (or already prepared plan).
        let nextroot = abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH;
        if let Some(ref plan) = self.boot_ctl.soft_reboot_plan
            && self
                .is_nextroot_distinct_mountpoint(&plan.nextroot_path)
                .await
                .unwrap_or(false)
        {
            return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: true,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(plan.target_qualified_id.clone()),
                reason: None,
            });
        }

        match self.is_nextroot_distinct_mountpoint(nextroot).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match: false,
                    initrd_match: false,
                    target_qualified_id: Some(active_policy.qualified_id.clone()),
                    reason: Some(format!("{nextroot} is not a distinct mountpoint")),
                });
            }
            Err(e) => {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match: false,
                    initrd_match: false,
                    target_qualified_id: Some(active_policy.qualified_id.clone()),
                    reason: Some(format!("{nextroot} unavailable: {e}")),
                });
            }
        }

        if let Some((kdesc, raw_k, sig_k)) =
            crate::boot_ctl::read_staged_nextroot_kernel_descriptor(&self.vfs, nextroot).await?
        {
            if let Some(ref trust) = self.effective_trust_for_boot_ctl() {
                let Some(sig) = sig_k.as_deref() else {
                    return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                        eligible: false,
                        kernel_match: false,
                        initrd_match: false,
                        target_qualified_id: Some(active_policy.qualified_id.clone()),
                        reason: Some("staged kernel descriptor missing dual signature".into()),
                    });
                };
                if verify_native_esp_kernel(&raw_k, sig, trust).is_err() {
                    return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                        eligible: false,
                        kernel_match: false,
                        initrd_match: false,
                        target_qualified_id: Some(active_policy.qualified_id.clone()),
                        reason: Some("staged kernel descriptor signature verification failed".into()),
                    });
                }
            }
            let (kernel_match, initrd_match) = active_policy.matches_kernel_descriptor(&kdesc);
            if !kernel_match || !initrd_match {
                return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match,
                    initrd_match,
                    target_qualified_id: Some(active_policy.qualified_id.clone()),
                    reason: Some(
                        "staged /run/nextroot kernel or initrd digest mismatch; full reboot required (EXDEV)"
                            .into(),
                    ),
                });
            }
        }

        if let Err(e) =
            crate::boot_ctl::validate_staged_nextroot_init(&self.vfs, nextroot, &active_policy.init_path)
                .await
        {
            return Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: false,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(active_policy.qualified_id.clone()),
                reason: Some(e.to_string()),
            });
        }

        Ok(abi::boot_ctl::BootSoftRebootCheckResp {
            eligible: true,
            kernel_match: true,
            initrd_match: true,
            target_qualified_id: Some(active_policy.qualified_id),
            reason: None,
        })
    }

    async fn prepare_existing_nextroot_plan(
        &mut self,
    ) -> Result<crate::boot_ctl::NativeSoftRebootPlan, abi::Error> {
        let active_policy = self.locked_boot_policy().ok_or_else(|| {
            abi::Error::because(Errno::EINVAL, "no active locked boot policy for soft-reboot")
        })?;
        let nextroot = abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH;
        if !self.is_nextroot_distinct_mountpoint(nextroot).await? {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!("{nextroot} must be a distinct mounted rootfs"),
            ));
        }
        if let Some((kdesc, raw_k, sig_k)) =
            crate::boot_ctl::read_staged_nextroot_kernel_descriptor(&self.vfs, nextroot).await?
        {
            if let Some(ref trust) = self.effective_trust_for_boot_ctl() {
                let sig = sig_k.as_deref().ok_or_else(|| {
                    abi::Error::because(
                        Errno::EACCES,
                        "staged /run/nextroot kernel descriptor missing dual signature",
                    )
                })?;
                verify_native_esp_kernel(&raw_k, sig, trust).map_err(|e| {
                    abi::Error::because(
                        Errno::EACCES,
                        format!("staged /run/nextroot kernel signature verification failed: {e:?}"),
                    )
                })?;
            }
            active_policy
                .check_soft_reboot_kernel_compat(&kdesc.sha384, kdesc.initramfs_sha384.as_deref())
                .map_err(|e| abi::Error::because(Errno::EXDEV, e))?;
        }

        let init_path = active_policy.init_path.clone();
        let init_sha384 =
            crate::boot_ctl::validate_staged_nextroot_init(&self.vfs, nextroot, &init_path).await?;
        let release_seq = self
            .boot_ctl
            .boot_state
            .active_attempt
            .as_ref()
            .and_then(|a| a.release_seq);
        if !self.boot_ctl.security_state.allows_release_seq(release_seq) {
            return Err(abi::Error::because(
                Errno::EACCES,
                format!(
                    "soft-reboot target release_seq {:?} is below min_release_seq {}",
                    release_seq, self.boot_ctl.security_state.min_release_seq
                ),
            ));
        }

        let candidate = crate::boot_ctl::candidate_from_active_policy(
            &active_policy,
            active_policy.qualified_id.clone(),
            active_policy.source.clone(),
            release_seq,
        );
        // Do NOT mutate `$STATE/boot-state.json` during PREPARE; keep the staged plan purely in
        // memory and commit `record_soft_reboot_attempt` strictly at `BOOT_IOC_SOFT_REBOOT_EXEC`.
        let attempt_id = self
            .boot_ctl
            .preview_soft_reboot_attempt_id(&candidate)?;

        let mut new_policy = active_policy.clone();
        new_policy.attempt_id = Some(attempt_id);
        new_policy.locked_at_stage = "soft-reboot".to_string();
        new_policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        let new_active_entry = self.boot_ctl.active_boot_entry.clone().unwrap_or_else(|| {
            abi::boot::ActiveBootEntry {
                entry_id: new_policy.entry_id.clone(),
                source: new_policy.source.clone(),
                qualified_id: new_policy.qualified_id.clone(),
                title: "OS Soft-Reboot".to_string(),
                version: "3.0.0-os".to_string(),
                linux: abi::boot::BOOT_DEFAULT_KERNEL_PATH.to_string(),
                initrd: Vec::new(),
                cmdline: new_policy.effective_cmdline.clone(),
                oneshot_used: false,
                fallback_used: false,
                kernel: None,
            }
        });

        Ok(crate::boot_ctl::NativeSoftRebootPlan {
            nextroot_path: nextroot.to_string(),
            target_qualified_id: new_policy.qualified_id.clone(),
            candidate,
            attempt_id,
            init_path,
            init_sha384: Some(init_sha384),
            new_policy,
            new_active_entry,
            staged_cowfs: None,
            staged_volume_uuid: None,
        })
    }

    async fn handle_soft_reboot_prepare(
        &mut self,
        arg: &Value,
    ) -> Result<abi::boot_ctl::BootSoftRebootPrepareResp, abi::Error> {
        let raw = crate::boot_ctl::NativeBootCtlController::decode_ioctl_arg_bytes(arg)?;
        let req: abi::boot_ctl::BootSoftRebootPrepareReq = serde_json::from_slice(&raw)
            .map_err(|e| {
                abi::Error::because(
                    Errno::EINVAL,
                    format!("invalid BootSoftRebootPrepareReq: {e}"),
                )
            })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        let active_policy = self.locked_boot_policy().ok_or_else(|| {
            abi::Error::because(Errno::EINVAL, "no active locked boot policy for soft-reboot")
        })?;

        if let Some(ref qid) = req.target_qualified_id {
            let (entry, kdesc, release_seq, kernel_match, initrd_match) = self
                .inspect_bls_soft_reboot_candidate(qid, &active_policy)
                .await?;
            if !kernel_match || !initrd_match {
                return Err(abi::Error::because(
                    Errno::EXDEV,
                    "kernel or initrd SHA-384 digest mismatch; full reboot required",
                ));
            }
            if !self.boot_ctl.security_state.allows_release_seq(release_seq) {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    format!(
                        "candidate '{qid}' release_seq {:?} is below min_release_seq {}",
                        release_seq, self.boot_ctl.security_state.min_release_seq
                    ),
                ));
            }

            abi::boot::check_uki_requested_root_conflict(&entry, &kdesc, None, false)
                .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
            let cmdline =
                abi::boot::resolve_effective_cmdline_with_kernel(&entry, Some(&kdesc), None)
                    .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
            abi::boot::verify_uki_cmdline_authority(&kdesc, &cmdline)
                .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
            let root_target = abi::boot::parse_root_target_from_cmdline(&cmdline)
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
            let volatile_mode = abi::boot::parse_systemd_volatile(&cmdline)
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
            let init_path = abi::boot::parse_init_from_cmdline(&cmdline);
            let sysext_selectors: Vec<String> =
                abi::boot::parse_ext_selectors(&cmdline, "os.sysext")
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?
                    .into_iter()
                    .map(|s| s.to_token())
                    .collect();
            let confext_selectors: Vec<String> =
                abi::boot::parse_ext_selectors(&cmdline, "os.confext")
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?
                    .into_iter()
                    .map(|s| s.to_token())
                    .collect();

            let nextroot = abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH;
            let _ = self.vfs.mkdirat(1, StartAnchor::Root, nextroot, 0o755).await;
            if self
                .is_nextroot_distinct_mountpoint(nextroot)
                .await
                .unwrap_or(false)
            {
                let _ = self.vfs.umount2(1, nextroot, 2).await;
            }

            let sys_ns = self.vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let mut staged_cowfs: Option<NativeCowFs> = None;
            let mut staged_volume_uuid: Option<String> = None;

            match &root_target {
                abi::boot::RootTarget::CowfsLocal { volume_uuid, .. } => {
                    let resolved_uuid = match volume_uuid.as_deref() {
                        None | Some("auto") => self
                            .root_volume_uuid
                            .borrow()
                            .clone()
                            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?,
                        Some(explicit) => explicit.to_string(),
                    };
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    let cf = Rc::new(
                        CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            VolumeId(resolved_uuid.clone()),
                            CowFsOpenMode::ReadOnly,
                            cfg,
                        )
                        .await
                        .map_err(abi::Error::from)?,
                    );
                    if let Some(pin) = resolve_native_uki_cowtree_root_pin(
                        kdesc.expected_root_sha384.as_deref(),
                        kdesc.expected_root_kind.as_deref(),
                        self.release
                            .as_ref()
                            .map(|r| r.release.root_template.as_str()),
                    )
                    .map_err(|e| abi::Error::because(Errno::EACCES, e))?
                    {
                        verify_native_cowfs_root_pin(&cf.current_head().root, Some(pin))
                            .map_err(abi::Error::from)?;
                    }
                    let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&cf)));
                    let backing = Rc::new(
                        MountBacking::new(Rc::clone(&cf) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_ceilings(true, false)
                            .with_volume_device(dev),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            &format!("volume:{resolved_uuid}"),
                            nextroot,
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(abi::Error::from)?;
                    staged_cowfs = Some(cf);
                    staged_volume_uuid = Some(resolved_uuid);
                }
                abi::boot::RootTarget::Ephemeral => {
                    let rel = self.release.as_ref().ok_or_else(|| {
                        abi::Error::because(Errno::ENOENT, "release bundle required for ephemeral nextroot")
                    })?;
                    let mem = Rc::new(MemFs::new(
                        FsId("tmpfs:soft-reboot-nextroot".to_string()),
                        9195,
                        0,
                        0,
                        0o755,
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    ));
                    populate_ephemeral_root_tmpfs(&mem, &rel.root_template, &rel.blobs)
                        .await
                        .map_err(abi::Error::from)?;
                    let backing = Rc::new(
                        MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)
                            .with_ceilings(true, false),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            "ephemeral",
                            nextroot,
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(abi::Error::from)?;
                }
                other => {
                    return Err(abi::Error::because(
                        Errno::EOPNOTSUPP,
                        format!("unsupported soft-reboot root target {other:?} on os-native"),
                    ));
                }
            }

            // Best-effort ensure standard preserve-mount directories exist inside `/run/nextroot`
            // when the staged root is writable (ignored on immutable RO roots).
            for stub in crate::boot_ctl::SOFT_REBOOT_PRESERVE_MOUNTS {
                let target_dir = format!("{nextroot}{stub}");
                let _ = self
                    .vfs
                    .mkdirat(1, StartAnchor::Root, &target_dir, 0o755)
                    .await;
            }
            let _ = self
                .vfs
                .mkdirat(1, StartAnchor::Root, &format!("{nextroot}/usr"), 0o755)
                .await;

            // Stage immutable `/usr` inside `/run/nextroot/usr` if init isn't already present there.
            let next_init_full = format!("{nextroot}{init_path}");
            if self
                .vfs
                .statat(1, StartAnchor::Root, &next_init_full, true)
                .await
                .is_err()
                && let Some(ref rel) = self.release
            {
                let entries = compose_system_image_entries(&rel.base, &rel.extensions)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
                let img_fs = ImageFs::new(
                    FsId("image:soft-reboot-usr".to_string()),
                    true,
                    (self.clock)(),
                    entries,
                    rel.blobs.clone(),
                )
                .map_err(abi::Error::from)?;
                if let Some(usr_root) = img_fs.handle_at("/usr") {
                    let usr_backing = Rc::new(
                        MountBacking::new(Rc::new(img_fs) as Rc<dyn Filesystem>, FsType::Image)
                            .with_ceilings(true, false),
                    );
                    self.vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            usr_backing,
                            Some((usr_root, "/usr".to_string())),
                            "release-v2",
                            &format!("{nextroot}/usr"),
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(abi::Error::from)?;
                }
            }

            let init_sha384 = match crate::boot_ctl::validate_staged_nextroot_init(
                &self.vfs, nextroot, &init_path,
            )
            .await
            {
                Ok(sha) => sha,
                Err(e) => {
                    let _ = self.vfs.umount2(1, nextroot, 2).await;
                    if let Some(cf) = staged_cowfs {
                        let _ = cf.close_clean().await;
                    }
                    return Err(e);
                }
            };

            let candidate = abi::boot_ctl::BootCandidate {
                qualified_id: qid.clone(),
                source: entry.source.clone(),
                release_seq,
                uki_sha384: kdesc.sha384.clone(),
                initrd_sha384: kdesc.initramfs_sha384.clone(),
                signature_valid: true,
            };
            // Do NOT mutate `$STATE/boot-state.json` during PREPARE; keep the staged plan purely
            // in memory and commit `record_soft_reboot_attempt` strictly at cutover (`EXEC`).
            let attempt_id = self
                .boot_ctl
                .preview_soft_reboot_attempt_id(&candidate)?;

            let new_policy = abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: qid.clone(),
                source: entry.source.clone(),
                entry_id: entry.id.clone(),
                uki_sha384: kdesc.sha384.clone(),
                initrd_sha384: kdesc.initramfs_sha384.clone(),
                default_cmdline: kdesc.default_cmdline.clone(),
                expected_root_sha384: kdesc.expected_root_sha384.clone(),
                extra_sidecars: active_policy.extra_sidecars.clone(),
                effective_cmdline: cmdline.clone(),
                root_target,
                volatile_mode,
                init_path: init_path.clone(),
                locked_at_stage: "soft-reboot".to_string(),
                attempt_id: Some(attempt_id),
                sysext_selectors,
                confext_selectors,
                homed_signer_pins: active_policy.homed_signer_pins.clone(),
            };
            new_policy
                .validate()
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

            let new_active_entry = abi::boot::ActiveBootEntry {
                entry_id: entry.id.clone(),
                source: entry.source.clone(),
                qualified_id: qid.clone(),
                title: entry.title.clone(),
                version: entry
                    .version
                    .clone()
                    .unwrap_or_else(|| "3.0.0-os".to_string()),
                linux: entry.kernel_path(),
                initrd: entry.initrd.clone(),
                cmdline,
                oneshot_used: false,
                fallback_used: false,
                kernel: Some(kdesc),
            };

            let resp = abi::boot_ctl::BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: nextroot.to_string(),
                target_qualified_id: qid.clone(),
                attempt_id,
                init_path: init_path.clone(),
            };
            self.boot_ctl.soft_reboot_plan = Some(crate::boot_ctl::NativeSoftRebootPlan {
                nextroot_path: nextroot.to_string(),
                target_qualified_id: qid.clone(),
                candidate,
                attempt_id,
                init_path,
                init_sha384: Some(init_sha384),
                new_policy,
                new_active_entry,
                staged_cowfs,
                staged_volume_uuid,
            });
            return Ok(resp);
        }

        // `use_existing_nextroot == true` with `target_qualified_id == None`:
        // Idempotently reuse an already-prepared plan if `/run/nextroot` is still mounted.
        if let Some(ref plan) = self.boot_ctl.soft_reboot_plan
            && self
                .is_nextroot_distinct_mountpoint(&plan.nextroot_path)
                .await
                .unwrap_or(false)
        {
            return Ok(abi::boot_ctl::BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: plan.nextroot_path.clone(),
                target_qualified_id: plan.target_qualified_id.clone(),
                attempt_id: plan.attempt_id,
                init_path: plan.init_path.clone(),
            });
        }

        let plan = self.prepare_existing_nextroot_plan().await?;
        let resp = abi::boot_ctl::BootSoftRebootPrepareResp {
            prepared: true,
            nextroot_path: plan.nextroot_path.clone(),
            target_qualified_id: plan.target_qualified_id.clone(),
            attempt_id: plan.attempt_id,
            init_path: plan.init_path.clone(),
        };
        self.boot_ctl.soft_reboot_plan = Some(plan);
        Ok(resp)
    }

    async fn handle_soft_reboot_exec(
        &mut self,
    ) -> Result<abi::boot_ctl::BootSoftRebootExecResp, abi::Error> {
        let mut plan = match self.boot_ctl.soft_reboot_plan.take() {
            Some(p) => p,
            None => self.prepare_existing_nextroot_plan().await?,
        };

        // Defense-in-depth: re-verify kernel/initrd compatibility and mounted `/run/nextroot`
        // before terminating stray processes or mutating `$STATE/boot-state.json`.
        if let Some(prev) = self.locked_boot_policy() {
            prev.check_soft_reboot_kernel_compat(
                plan.new_policy.uki_sha384(),
                plan.new_policy.initrd_sha384(),
            )
            .map_err(|e| abi::Error::because(Errno::EXDEV, e))?;
        }
        if !self
            .is_nextroot_distinct_mountpoint(&plan.nextroot_path)
            .await?
        {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!("{} must remain a distinct mounted rootfs", plan.nextroot_path),
            ));
        }

        // 1. Kill and reap ALL stray processes (`pid != 1`).
        let mut other_pids: Vec<u32> = self
            .proc_table
            .borrow()
            .all_pids()
            .into_iter()
            .filter(|&p| p != 1)
            .collect();
        other_pids.sort_unstable_by(|a, b| b.cmp(a));
        for &p in &other_pids {
            if let Some(ctrl) = self.sig_ctrls.remove(&p) {
                ctrl.deliver(abi::SIGKILL);
            }
            let _ = self.vfs.exit_process(p).await;
            self.socks.release_process(p);
            self.exportd_pids.remove(&p);
            self.init_pids.remove(&p);
            self.kubelet_pids.remove(&p);
            self.netd_pids.remove(&p);
            self.verified_gui_images.remove(&p);
            self.gui_unit_images.remove(&p);
            let _ = self.proc_table.borrow_mut().exit(
                HOST_LABEL,
                p,
                128 + i32::from(abi::SIGKILL),
                Some(abi::SIGKILL),
                now_secs(),
            );
        }
        {
            let mut tbl = self.proc_table.borrow_mut();
            for &p in &other_pids {
                let _ = tbl.waitpid(HOST_LABEL, 1, p as i32, 1);
                let _ = tbl.reap_init_child(HOST_LABEL, &Identity::root(), p);
            }
        }
        self.wake.notify();

        // 2. Retire all non-system mount namespaces.
        let _ = self.vfs.retire_non_system_namespaces();

        // 3. Close all non-stdio FDs on PID 1 (`kfd > 2`) and flush ReleaseQueue.
        self.vfs
            .close_non_stdio_fds(1)
            .await
            .map_err(abi::Error::from)?;
        self.rights_side_table.clear();
        self.socks.release_process(1);

        // 4. Revoke all runtime credentials, sudo caches, homed active bindings, and
        //    `/run/credentials/*` mounts, and reset `/run/os/boot-healthy`.
        self.homed_sudo_timestamps.clear();
        self.accounts = LocalAccountStore::new();
        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
        self.homed
            .deactivate_all_for_soft_reboot(&self.vfs, &dm_reg)
            .await;

        if let Ok(entries) = self
            .vfs
            .readdir(1, StartAnchor::Root, "/run/credentials")
            .await
        {
            for de in entries {
                if de.name == "." || de.name == ".." {
                    continue;
                }
                let unit_dir = format!("/run/credentials/{}", de.name);
                let _ = self.vfs.umount2(1, &unit_dir, 2 /* MNT_DETACH */).await;
                if self
                    .vfs
                    .unlinkat(1, StartAnchor::Root, &unit_dir, true)
                    .await
                    .is_err()
                {
                    let _ = self
                        .vfs
                        .unlinkat(1, StartAnchor::Root, &unit_dir, false)
                        .await;
                }
            }
        }
        let _ = self
            .vfs
            .unlinkat(1, StartAnchor::Root, BOOT_HEALTHY_PATH, false)
            .await;

        // 5. Clear old root/overlay bookkeeping and execute cycle-free atomic VFS root pivot!
        self.ext.overlay_mounts.clear();
        self.ext.base_usr = None;
        self.ext.base_opt = None;
        self.ext.base_etc = None;
        self.ext.host_os_release = None;
        self.ext.active_sysext.clear();
        self.ext.active_confext.clear();
        self.ext.sysext_merged = false;
        self.ext.confext_merged = false;
        self.ext.stage2_auto_merge_done = false;
        self.stage2_amutable_applied = false;

        self.vfs
            .soft_reboot_move(&plan.nextroot_path, crate::boot_ctl::SOFT_REBOOT_PRESERVE_MOUNTS)
            .await
            .map_err(abi::Error::from)?;

        if let Some(cf) = plan.staged_cowfs {
            *self.root_cowfs.borrow_mut() = Some(Rc::clone(&cf));
            self.cowfs_mounts.borrow_mut().push(cf);
            if plan.staged_volume_uuid.is_some() {
                *self.root_volume_uuid.borrow_mut() = plan.staged_volume_uuid.clone();
            }
        }
        let _ = self.ext.ensure_base_layers_captured(&self.vfs).await;
        let _ = self.ext.load_immutable_host_os_release().await;
        if let Some(ref base_etc) = self.ext.base_etc {
            let _ = self.homed.load_base_etc_homed_keys(base_etc).await;
        }

        // 6. Commit the new soft-reboot attempt into `$STATE/boot-state.json` strictly at cutover,
        //    replace LockedBootPolicy, increment soft-reboot counter, rewrite `/run/os/*` and
        //    `/proc/cmdline`, and return re-exec plan for in-place PID 1 respawn!
        let committed_attempt = self
            .boot_ctl
            .record_soft_reboot_attempt(
                &plan.candidate,
                plan.new_policy.volatile_mode,
                now_secs(),
            )
            .await?;
        plan.attempt_id = committed_attempt.attempt_id;
        plan.new_policy.attempt_id = Some(committed_attempt.attempt_id);
        plan.new_policy
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        self.replace_boot_policy_for_soft_reboot(plan.new_policy.clone())?;
        self.vfs.set_cmdline(plan.new_policy.effective_cmdline.clone());
        self.boot_volatile_mode = plan.new_policy.volatile_mode;
        self.vfs
            .set_volatile_overlay_allowed(plan.new_policy.volatile_mode);
        self.boot_ctl.soft_reboot_count = self.boot_ctl.soft_reboot_count.saturating_add(1);
        self.boot_ctl.active_boot_entry = Some(plan.new_active_entry.clone());
        if let Some(sha) = plan.init_sha384 {
            self.init_sha384 = Some(sha);
        }

        let _ = crate::boot_ctl::project_soft_reboot_count(
            &self.vfs,
            self.boot_ctl.soft_reboot_count,
        )
        .await;
        let _ = crate::boot_ctl::project_boot_policy_and_entry(
            &self.vfs,
            &plan.new_policy,
            &plan.new_active_entry,
        )
        .await;
        if let Some(ref attempt) = self.boot_ctl.boot_state.active_attempt {
            let _ = crate::boot_ctl::project_boot_attempt_json(&self.vfs, attempt).await;
        }
        let _ = crate::boot_ctl::project_security_state_json(
            &self.vfs,
            &self.boot_ctl.security_state,
        )
        .await;
        self.wake.notify();

        Ok(abi::boot_ctl::BootSoftRebootExecResp {
            reexec_path: plan.init_path,
            soft_reboot_count: self.boot_ctl.soft_reboot_count,
            attempt_id: plan.attempt_id,
        })
    }

    async fn read_cowfs_repart_info<H: os_cowfs::HeadStore + 'static, P: os_cowfs::PackStore + 'static>(
        fs: &CowFs<H, P>,
        fallback_size: u64,
        mounted: bool,
    ) -> abi::volume::RepartVolumeInfo {
        let cred = Cred::root();
        let label = fs
            .getxattr(&cred, &fs.root(), os_cowfs::XATTR_COWFS_LABEL)
            .await
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        let role = fs
            .volume_role()
            .await
            .ok()
            .flatten()
            .and_then(|r| abi::volume::VolumeRole::parse(&r));
        let repart_type = fs
            .repart_type()
            .await
            .ok()
            .flatten()
            .and_then(|t| abi::repart::RepartPartitionType::parse(&t));
        let repart_uuid = fs.repart_uuid().await.ok().flatten();
        let factory_reset = fs
            .repart_factory_reset()
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
        let size_bytes = fs
            .repart_size_bytes()
            .await
            .ok()
            .flatten()
            .unwrap_or(fallback_size);
        abi::volume::RepartVolumeInfo {
            volume: fs.volume_id().0.clone(),
            label,
            role,
            repart_type,
            repart_uuid,
            factory_reset,
            size_bytes,
            mounted,
            read_only: fs.is_read_only(),
        }
    }

    async fn handle_repart_ioctl(
        &mut self,
        pid: u32,
        kfd: u32,
        stat: &abi::Stat,
        request: u32,
        arg: Value,
    ) -> Result<Value, abi::Error> {
        let file = self.vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == vfs::Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let cred = self.vfs.process_cred(pid).map_err(abi::Error::from)?;
        if cred.identity.id != 0 {
            return Err(abi::Error::new(Errno::EPERM));
        }
        let is_vblk = stat
            .rdev
            .as_deref()
            .is_some_and(|r| parse_vblk_rdev(r).is_some());
        let dm_name_opt = stat.rdev.as_deref().and_then(parse_dm_rdev).map(str::to_string);
        let is_dm_ctl = stat.rdev.as_deref().is_some_and(is_dm_control_rdev);
        let mounted_vol_dev = file
            .mount_pin()
            .and_then(|pin| pin.backing().cowfs_volume_device().map(Rc::clone));

        if !is_vblk && dm_name_opt.is_none() && !is_dm_ctl && mounted_vol_dev.is_none() {
            return Err(abi::Error::new(Errno::ENOTTY));
        }

        if request == cowfs_ioctl::COWFS_IOC_REPART_LIST {
            if !file.access().reads() {
                return Err(abi::Error::new(Errno::EBADF));
            }
            let mut volumes = Vec::new();
            let mut seen_vols: HashSet<String> = HashSet::new();

            // 1. All local `NativeSqliteHeadStore` volumes.
            let heads = self
                .head_store
                .list_volumes()
                .await
                .map_err(abi::Error::from)?;
            let mounted_local: Vec<NativeCowFs> = self.cowfs_mounts.borrow().clone();
            for head in heads {
                let vid_str = head.volume.0.clone();
                if let Some(m) = mounted_local.iter().find(|f| f.volume_id().0 == vid_str) {
                    volumes.push(Self::read_cowfs_repart_info(m, 0, true).await);
                    seen_vols.insert(vid_str);
                } else {
                    let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                    if let Ok(fs) = CowFs::open(
                        Rc::clone(&self.head_store),
                        Rc::clone(&self.pack_store),
                        head.volume.clone(),
                        CowFsOpenMode::ReadOnly,
                        cfg,
                    )
                    .await
                    {
                        volumes.push(Self::read_cowfs_repart_info(&fs, 0, false).await);
                        let _ = fs.abort_close().await;
                        seen_vols.insert(vid_str);
                    }
                }
            }

            // 2. Active `dm-crypt` `BlockStore` `CowFs` volumes (mounted and unmounted).
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let mounted_dm: Vec<crate::homed_ctl::DmCowFs> = self.dm_cowfs_mounts.borrow().clone();
            for dm_fs in &mounted_dm {
                let vid_str = dm_fs.volume_id().0.clone();
                if seen_vols.insert(vid_str) {
                    let total = dm_fs.head_store_rc().total_bytes();
                    volumes.push(Self::read_cowfs_repart_info(dm_fs, total, true).await);
                }
            }
            for st in dm_reg.list_devices() {
                if let Ok((dm_dev, guard)) = dm_reg.acquire_mount(&st.name, false) {
                    let backing = Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                    if let Ok(store) = os_cowfs::open_block_store(backing).await {
                        let store = Rc::new(store);
                        let vid = store.volume_id();
                        if seen_vols.insert(vid.0.clone()) {
                            let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                            if let Ok(fs) = CowFs::open(
                                Rc::clone(&store),
                                Rc::clone(&store),
                                vid,
                                CowFsOpenMode::ReadOnly,
                                cfg,
                            )
                            .await
                            {
                                volumes.push(
                                    Self::read_cowfs_repart_info(&fs, store.total_bytes(), false)
                                        .await,
                                );
                                let _ = fs.abort_close().await;
                            }
                        }
                    }
                    drop(guard);
                }
            }

            return serde_json::to_value(abi::volume::RepartListResp { volumes })
                .map_err(|_| abi::Error::new(Errno::EIO));
        }

        // `COWFS_IOC_REPART_GROW` (`0x5457_0702`, RW, root only).
        if !file.access().writes() {
            return Err(abi::Error::new(Errno::EBADF));
        }
        if is_dm_ctl {
            return Err(abi::Error::new(Errno::ENOTBLK));
        }
        let payload = if arg.is_null() {
            return Err(abi::Error::new(Errno::EINVAL));
        } else {
            serde_json::to_vec(&arg).map_err(|_| abi::Error::new(Errno::EINVAL))?
        };
        if payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
            return Err(abi::Error::new(Errno::E2BIG));
        }
        let req: abi::volume::RepartGrowReq = serde_json::from_slice(&payload).map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid RepartGrowReq: {e}"))
        })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        // Branch 1: `/dev/mapper/<name>` -> real `BlockStore::grow_to` + `trusted.repart.*` xattrs.
        if let Some(dm_name) = dm_name_opt {
            let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
            let dm_status = dm_reg.status(&dm_name).map_err(abi::Error::from)?;
            let mounted_dm = self
                .dm_cowfs_mounts
                .borrow()
                .iter()
                .find(|f| {
                    f.volume_id().0 == format!("dm:{dm_name}")
                        || f.volume_id().0 == dm_status.uuid
                        || req.volume.as_deref() == Some(f.volume_id().0.as_str())
                })
                .cloned();
            if let Some(fs) = mounted_dm {
                if fs.is_read_only() {
                    return Err(abi::Error::new(Errno::EROFS));
                }
                let store = fs.head_store_rc();
                let old_size = store.total_bytes();
                let new_size = store
                    .grow_to(req.new_size_bytes)
                    .await
                    .map_err(abi::Error::from)?;
                fs.set_repart_size_bytes(new_size)
                    .await
                    .map_err(abi::Error::from)?;
                if let Some(pt) = req.repart_type {
                    fs.set_repart_type(pt.as_str())
                        .await
                        .map_err(abi::Error::from)?;
                    if let Some(role) = pt.volume_role()
                        && fs.volume_role().await.ok().flatten().is_none()
                    {
                        fs.set_volume_role(role.as_str())
                            .await
                            .map_err(abi::Error::from)?;
                    }
                }
                if let Some(ref uuid) = req.repart_uuid {
                    fs.set_repart_uuid(uuid).await.map_err(abi::Error::from)?;
                }
                if let Some(fr) = req.factory_reset {
                    fs.set_repart_factory_reset(fr)
                        .await
                        .map_err(abi::Error::from)?;
                }
                fs.commit_tx_group().await.map_err(abi::Error::from)?;
                let factory_reset = fs
                    .repart_factory_reset()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                let resp = abi::volume::RepartGrowResp {
                    volume: fs.volume_id().0.clone(),
                    old_size_bytes: old_size,
                    new_size_bytes: new_size,
                    grew: new_size > old_size,
                    factory_reset,
                };
                return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
            }

            // Unmounted `/dev/mapper/<name>`: open `BlockStore` exclusively, grow, stamp xattrs.
            let (dm_dev, dm_guard) = dm_reg
                .acquire_mount(&dm_name, true)
                .map_err(abi::Error::from)?;
            if dm_dev.mount_count() > 1 {
                drop(dm_guard);
                return Err(abi::Error::new(Errno::EBUSY));
            }
            let grow_res: Result<abi::volume::RepartGrowResp, abi::Error> = async {
                let backing = Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                let store = Rc::new(
                    os_cowfs::open_block_store(backing)
                        .await
                        .map_err(abi::Error::from)?,
                );
                let old_size = store.total_bytes();
                let new_size = store
                    .grow_to(req.new_size_bytes)
                    .await
                    .map_err(abi::Error::from)?;
                let vol_id = store.volume_id();
                let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
                let fs = CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    vol_id.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?;
                fs.set_repart_size_bytes(new_size)
                    .await
                    .map_err(abi::Error::from)?;
                if let Some(pt) = req.repart_type {
                    fs.set_repart_type(pt.as_str())
                        .await
                        .map_err(abi::Error::from)?;
                    if let Some(role) = pt.volume_role()
                        && fs.volume_role().await.ok().flatten().is_none()
                    {
                        fs.set_volume_role(role.as_str())
                            .await
                            .map_err(abi::Error::from)?;
                    }
                }
                if let Some(ref uuid) = req.repart_uuid {
                    fs.set_repart_uuid(uuid).await.map_err(abi::Error::from)?;
                }
                if let Some(fr) = req.factory_reset {
                    fs.set_repart_factory_reset(fr)
                        .await
                        .map_err(abi::Error::from)?;
                }
                let factory_reset = fs
                    .repart_factory_reset()
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                fs.close_clean().await.map_err(abi::Error::from)?;
                dm_dev.sync_all().await.map_err(abi::Error::from)?;
                Ok(abi::volume::RepartGrowResp {
                    volume: vol_id.0,
                    old_size_bytes: old_size,
                    new_size_bytes: new_size,
                    grew: new_size > old_size,
                    factory_reset,
                })
            }
            .await;
            drop(dm_guard);
            let resp = grow_res?;
            return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
        }

        // Branch 2: Logical `os-cowfs` volume via `/dev/vdN` or mounted `CowFs` fd.
        let target_vol_id = if let Some(ref explicit) = req.volume {
            explicit.clone()
        } else if let Some(ref vol_dev) = mounted_vol_dev {
            vol_dev.volume_id().to_string()
        } else if let Some(rdev) = stat.rdev.as_deref()
            && let Ok(dev) = self.vblk.device_for_rdev(rdev)
        {
            dev.volume_id().to_string()
        } else {
            return Err(abi::Error::new(Errno::EINVAL));
        };

        let existing_mounted = self
            .cowfs_mounts
            .borrow()
            .iter()
            .find(|f| f.volume_id().0 == target_vol_id)
            .cloned();
        let (fs, opened_temp) = if let Some(m) = existing_mounted {
            if m.is_read_only() {
                return Err(abi::Error::new(Errno::EROFS));
            }
            (m, false)
        } else {
            let cfg = CowFsConfig::local_native(Rc::clone(&self.clock));
            let opened = Rc::new(
                CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    VolumeId(target_vol_id.clone()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            (opened, true)
        };

        let res: Result<abi::volume::RepartGrowResp, abi::Error> = async {
            let old_size = fs
                .repart_size_bytes()
                .await
                .map_err(abi::Error::from)?
                .unwrap_or(0);
            if req.new_size_bytes < old_size {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    format!(
                        "cannot shrink repart volume '{target_vol_id}' ({} < {old_size})",
                        req.new_size_bytes
                    ),
                ));
            }
            fs.set_repart_size_bytes(req.new_size_bytes)
                .await
                .map_err(abi::Error::from)?;
            if let Some(pt) = req.repart_type {
                fs.set_repart_type(pt.as_str())
                    .await
                    .map_err(abi::Error::from)?;
                if let Some(role) = pt.volume_role()
                    && fs.volume_role().await.ok().flatten().is_none()
                {
                    fs.set_volume_role(role.as_str())
                        .await
                        .map_err(abi::Error::from)?;
                }
            }
            if let Some(ref uuid) = req.repart_uuid {
                fs.set_repart_uuid(uuid).await.map_err(abi::Error::from)?;
            }
            if let Some(fr) = req.factory_reset {
                fs.set_repart_factory_reset(fr)
                    .await
                    .map_err(abi::Error::from)?;
            }
            let factory_reset = fs
                .repart_factory_reset()
                .await
                .ok()
                .flatten()
                .unwrap_or(false);
            fs.commit_tx_group().await.map_err(abi::Error::from)?;
            Ok(abi::volume::RepartGrowResp {
                volume: target_vol_id.clone(),
                old_size_bytes: old_size,
                new_size_bytes: req.new_size_bytes,
                grew: req.new_size_bytes > old_size,
                factory_reset,
            })
        }
        .await;

        if opened_temp {
            let _ = fs.close_clean().await;
        }
        let resp = res?;
        serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
    }

    fn eval_gui_ioctl(
        &mut self,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
        guest_fds: &BTreeMap<u32, GuestFdKind>,
    ) -> abi::Return {
        let file = match self.vfs.get_file(pid, kfd) {
            Ok(f) => f,
            Err(e) => return ret_err(e),
        };
        let dev = match self.gui_reg.check(pid, file.open_ref()) {
            Ok(d) => d,
            Err(e) => return ret_err(e),
        };
        match request {
            gui_ioctl::INFO => {
                let versions = serde_json::from_value::<Vec<u32>>(
                    arg.get("versions").cloned().unwrap_or(json!([1])),
                )
                .unwrap_or_else(|_| vec![1]);
                let caps = serde_json::from_value::<Vec<String>>(
                    arg.get("required").cloned().unwrap_or(json!([])),
                )
                .unwrap_or_default();
                match os_gui_proto::negotiate(&versions, &caps) {
                    Ok(ver) => ret_ok(json!({
                        "version": ver,
                        "capabilities": os_gui_proto::CAPABILITIES,
                        "epoch": self.gui_reg.epoch(),
                    })),
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::NEXT_EVENT => {
                if dev != GuiDevice::Input {
                    return ret_err(Errno::ENOTTY);
                }
                match self.gui_reg.next() {
                    Ok(ev) => ret_ok(ev),
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::POLL => {
                if dev != GuiDevice::Input {
                    return ret_err(Errno::ENOTTY);
                }
                ret_ok(self.gui_reg.ready())
            }
            gui_ioctl::DISPLAY_CMD => {
                if dev != GuiDevice::Display {
                    return ret_err(Errno::ENOTTY);
                }
                let cmd: os_gui_proto::DisplayCmd = match serde_json::from_value(arg) {
                    Ok(c) => c,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                match self.gui_reg.present(cmd) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            gui_ioctl::PEER_ROLES => {
                if dev != GuiDevice::Display {
                    return ret_err(Errno::ENOTTY);
                }
                let sock_gfd = match arg.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    Some(n) => n,
                    None => return ret_err(Errno::EINVAL),
                };
                let sock_id = match guest_fds.get(&sock_gfd) {
                    Some(GuestFdKind::UnixSock { sock_id, .. }) => *sock_id as SockId,
                    _ => return ret_err(Errno::EBADF),
                };
                if self.socks.getsockname(pid, sock_id).ok().as_deref() != Some(os_gui_proto::SOCKET)
                {
                    return ret_err(Errno::EACCES);
                }
                let peer_cred = match self.socks.peer_cred(pid, sock_id) {
                    Ok(c) => c,
                    Err(e) => return ret_err(e),
                };
                self.gui_reg.track_peer(peer_cred.pid);
                let live = self
                    .proc_table
                    .borrow()
                    .proc_snapshot(peer_cred.pid)
                    .is_some_and(|p| p.state != abi::ProcState::Zombie);
                let grants = compute_native_peer_grants(
                    live,
                    self.gui_unit_images.get(&peer_cred.pid).copied(),
                    self.verified_gui_images
                        .get(&peer_cred.pid)
                        .copied()
                        .and_then(builtin_app_id_for_gui_service),
                    peer_cred.uid,
                );
                ret_ok(grants)
            }
            _ => ret_err(Errno::EOPNOTSUPP),
        }
    }

    fn eval_pty_ioctl(
        &mut self,
        pid: u32,
        pty: &Arc<crate::pty::PtyInstance>,
        is_master: bool,
        request: u32,
        arg: Value,
    ) -> abi::Return {
        match request {
            pty_ioctl::TCGETS => ret_ok(pty.termios()),
            pty_ioctl::TCSETS | pty_ioctl::TCSETSW | pty_ioctl::TCSETSF => {
                let termios: crate::pty::Termios = match serde_json::from_value(arg) {
                    Ok(t) => t,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                match pty.set_termios(termios, request == pty_ioctl::TCSETSF) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            pty_ioctl::TIOCGWINSZ => ret_ok(pty.winsize()),
            pty_ioctl::TIOCSWINSZ => {
                let ws: crate::pty::WinSize = match serde_json::from_value(arg) {
                    Ok(w) => w,
                    Err(_) => return ret_err(Errno::EINVAL),
                };
                match pty.set_winsize(ws) {
                    Ok(()) => ret_ok(Value::Null),
                    Err(e) => ret_err(e),
                }
            }
            pty_ioctl::TIOCGPTN => {
                if !is_master {
                    return ret_err(Errno::ENOTTY);
                }
                ret_ok(pty.number)
            }
            pty_ioctl::TIOCSPTLCK => {
                if !is_master {
                    return ret_err(Errno::ENOTTY);
                }
                let lock = arg.as_i64().unwrap_or(0) != 0;
                pty.set_locked(lock);
                ret_ok(Value::Null)
            }
            pty_ioctl::TIOCGPTLCK => {
                if !is_master {
                    return ret_err(Errno::ENOTTY);
                }
                ret_ok(if pty.is_locked() { 1 } else { 0 })
            }
            pty_ioctl::TIOCGPGRP => ret_ok(json!({ "pgrp": pty.pgrp() })),
            pty_ioctl::TIOCSPGRP => {
                let pgid = match arg.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    Some(p) if p > 0 => p,
                    _ => return ret_err(Errno::EINVAL),
                };
                pty.set_pgrp(pgid);
                ret_ok(Value::Null)
            }
            pty_ioctl::TIOCGSID => {
                let sid = pty.session();
                if sid == 0 {
                    ret_err(Errno::ENOTTY)
                } else {
                    ret_ok(json!({ "sid": sid }))
                }
            }
            pty_ioctl::TIOCSCTTY => {
                let snap = match self.proc_table.borrow().proc_snapshot(pid) {
                    Some(s) => s,
                    None => return ret_err(Errno::ESRCH),
                };
                if snap.sid != pid {
                    return ret_err(Errno::EPERM);
                }
                pty.set_session(snap.sid, snap.pgid);
                let _ = self.proc_table.borrow_mut().set_tty(
                    HOST_LABEL,
                    pid,
                    pty.number,
                    vec![0, 1, 2],
                );
                ret_ok(Value::Null)
            }
            pty_ioctl::TIOCNOTTY => ret_ok(Value::Null),
            _ => ret_err(Errno::ENOTTY),
        }
    }

    /// Run the single-threaded Kernel Actor event loop until `Shutdown` or channel close.
    pub async fn run_loop(mut self, mut rx: mpsc::UnboundedReceiver<KernelCmd>) {
        let mut tick_interval = tokio::time::interval(Duration::from_millis(25));
        let mut flush_interval = tokio::time::interval(Duration::from_secs(1));
        let netd_notify = self.netd_host.notify_handle();
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(KernelCmd::Shutdown { reply }) => {
                            self.netd_host.abort_all_tasks();
                            self.overlay.shutdown_all();
                            for ctrl in self.sig_ctrls.values() {
                                ctrl.deliver(abi::SIGKILL);
                            }
                            self.wake.notify();
                            let res = self.close_all_cowfs_clean_with_retry().await;
                            let _ = reply.send(res);
                            break;
                        }
                        Some(cmd) => {
                            self.handle_cmd(cmd).await;
                            self.overlay.drain_pending(&self.tun_reg);
                            if self.netd_host.tick(&mut self.socks, &self.proc_table, &self.netd_pids) {
                                self.wake.notify();
                            }
                        }
                        None => {
                            self.netd_host.abort_all_tasks();
                            self.overlay.shutdown_all();
                            if let Err(e) = self.close_all_cowfs_clean_with_retry().await {
                                eprintln!(
                                    "os-native: channel-EOF storage close failed after retry: {e}"
                                );
                            }
                            break;
                        }
                    }
                }
                Some(ev) = self.overlay.actor_rx.recv() => {
                    self.overlay.apply_event(&self.tun_reg, ev);
                }
                _ = netd_notify.notified() => {
                    if self.netd_host.tick(&mut self.socks, &self.proc_table, &self.netd_pids) {
                        self.wake.notify();
                    }
                }
                _ = tick_interval.tick() => {
                    let vol = self.root_volume_uuid.borrow().clone();
                    let m = self.mount_host.tick(&self.vfs, &mut self.socks, &self.proc_table, vol.as_deref(), &self.export_bridge, &mut self.rights_side_table).await;
                    let k = self
                        .kubelet_host
                        .tick(&self.state_dir, &mut self.socks, &self.kubelet_pids)
                        .await;
                    let n = self.netd_host.tick(&mut self.socks, &self.proc_table, &self.netd_pids);
                    if m || k || n {
                        self.wake.notify();
                    }
                }
                _ = flush_interval.tick() => {
                    self.flush_dirty_cowfs_if_due().await;
                }
            }
        }
    }
}

// Keep unused imports silent if feature flags differ.
#[allow(dead_code)]
fn _touch_imports() {
    let _ = (
        MSG_DONTWAIT,
        SOCK_STREAM,
        ProcState::Running,
        wasi_filetype_from_mode(0),
    );
}

async fn rebind_vblk_slot<B: vfs::devfs::DeviceBackend + 'static>(
    vblk: &VblkRegistry,
    dev_fs: &DevTmpFs<B>,
    slot: &str,
    device: Rc<dyn vfs::vblk::VolumeDevice>,
) -> vfs::Result<String> {
    match vblk.replace_named(slot, Rc::clone(&device)) {
        Ok(()) => {}
        Err(Errno::EBUSY) => {
            vblk.detach(slot)?;
            vblk.attach_named(slot, device)?;
        }
        Err(e) => return Err(e),
    }
    let rdev = vblk.registered_rdev(slot)?;
    let mut rcred = Cred::root();
    rcred.umask = 0;
    match dev_fs.unlink(&rcred, &dev_fs.root(), slot).await {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(e) => return Err(e),
    }
    dev_fs
        .mknod(&rcred, &dev_fs.root(), slot, 0o660, &rdev)
        .await?;
    Ok(rdev)
}

async fn close_mounts<T: Clone>(
    mounts: &RefCell<Vec<T>>,
    close: impl AsyncFn(T) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut failure = None;
    let count = mounts.borrow().len();
    for i in (0..count).rev() {
        let mount = mounts.borrow()[i].clone();
        match close(mount).await {
            Ok(()) => {
                mounts.borrow_mut().remove(i);
            }
            Err(e) => failure = Some(e),
        }
    }
    failure.map_or(Ok(()), Err)
}

fn parse_mkfs_req_for_dm(raw_payload: &[u8]) -> Result<abi::volume::CowfsMkfsReq, Errno> {
    if raw_payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG);
    }
    let req: abi::volume::CowfsMkfsReq = if raw_payload.is_empty() {
        abi::volume::CowfsMkfsReq::default()
    } else {
        serde_json::from_slice(raw_payload).map_err(|_| Errno::EINVAL)?
    };
    if let Some(ref lbl) = req.label
        && (lbl.contains('\0') || lbl.len() > 64)
    {
        return Err(Errno::EINVAL);
    }
    if let Some(ref vol) = req.volume
        && (vol.is_empty() || vol.len() > 255 || vol.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    Ok(req)
}

async fn mkfs_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
    req: &abi::volume::CowfsMkfsReq,
    now: Timespec,
) -> Result<abi::volume::CowfsInfoResp, Errno> {
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, true)?;
    if dm_dev.mount_count() > 1 {
        drop(dm_guard);
        return Err(Errno::EBUSY);
    }
    let format_res: Result<abi::volume::CowfsInfoResp, Errno> = async {
        let block_backing = Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
        let mut sb0_magic = [0u8; 8];
        let mut sb1_magic = [0u8; 8];
        let has_magic = dm_dev.data_size() >= os_cowfs::BLOCK_STORE_MIN_BYTES
            && (dm_dev
                .read_at(os_cowfs::SUPERBLOCK_SLOT_0_OFFSET, &mut sb0_magic)
                .await
                .is_ok_and(|n| n == 8 && sb0_magic == os_cowfs::BLOCK_STORE_MAGIC)
                || dm_dev
                    .read_at(os_cowfs::SUPERBLOCK_SLOT_1_OFFSET, &mut sb1_magic)
                    .await
                    .is_ok_and(|n| n == 8 && sb1_magic == os_cowfs::BLOCK_STORE_MAGIC));

        let existing = os_cowfs::open_block_store(Rc::clone(&block_backing)).await;
        if !req.force {
            match &existing {
                Ok(_) | Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EEXIST),
                Err(Errno::ENOSPC) => return Err(Errno::ENOSPC),
                Err(Errno::EINVAL) => return Err(Errno::EINVAL),
                Err(_) if has_magic => return Err(Errno::EEXIST),
                Err(_) => {}
            }
        }

        let target_vol = match (&req.volume, &existing) {
            (Some(explicit), _) => VolumeId(explicit.clone()),
            (None, Ok(store)) => store.volume_id(),
            (None, Err(_)) => VolumeId(format!("dm:{dm_name}")),
        };
        let mut head = match existing {
            Ok(store)
                if store.volume_id() == target_vol
                    && store.read_head(&target_vol).await.is_ok() =>
            {
                let lease = store
                    .acquire_writer(&target_vol, WriterMode::Exclusive)
                    .await?;
                let (new_head, initial_nodes) = CowFs::<
                    os_cowfs::BlockStore<os_cowfs::DmCryptBlockBacking>,
                    os_cowfs::BlockStore<os_cowfs::DmCryptBlockBacking>,
                >::build_initial_volume_nodes_with_role(
                    target_vol,
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )?;
                store
                    .reformat_volume_with_lease(lease, &new_head, &initial_nodes)
                    .await?
            }
            _ => {
                let store = os_cowfs::format_block_store(
                    Rc::clone(&block_backing),
                    target_vol.clone(),
                )
                .await?;
                CowFs::format_volume_with_role(
                    &store,
                    &store,
                    target_vol,
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )
                .await?
            }
        };
        if let Some(factory_reset) = req.repart_factory_reset {
            let store = Rc::new(os_cowfs::open_block_store(Rc::clone(&block_backing)).await?);
            let cfg = CowFsConfig::local_native(Rc::new(move || now));
            let fs = CowFs::open(
                Rc::clone(&store),
                Rc::clone(&store),
                head.volume.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg,
            )
            .await?;
            fs.set_repart_factory_reset(factory_reset).await?;
            fs.set_repart_size_bytes(store.total_bytes()).await?;
            fs.commit_tx_group().await?;
            head = fs.current_head();
            fs.close_clean().await?;
        }
        dm_dev.sync_all().await?;
        Ok(abi::volume::CowfsInfoResp {
            snapshot: None,
            format_version: COWFS_FORMAT_VERSION,
            volume: head.volume.0,
            root: cowtree::digest_to_hex(&head.root),
            incarnation: head.incarnation,
            fence: head.fence,
            epoch: head.epoch,
            writer_model: WriterModel::Local,
            durability: Durability::TreeCommit,
            read_only: false,
            parent_volume: None,
        })
    }
    .await;
    drop(dm_guard);
    format_res
}

#[tokio::test]
async fn failed_mount_close_is_retained_for_retry() {
    let mounts = RefCell::new(vec![1, 2]);
    assert_eq!(
        close_mounts(&mounts, async |id| if id == 1 {
            Err(Errno::EIO)
        } else {
            Ok(())
        })
        .await,
        Err(Errno::EIO)
    );
    assert_eq!(*mounts.borrow(), [1]);
    close_mounts(&mounts, async |_| Ok(())).await.unwrap();
    assert!(mounts.borrow().is_empty());
}

#[test]
fn writer_mode_and_volume_merge_independently() {
    use NativeWriterMode::*;
    let root = |id: Option<&str>, writer_mode| NativeRootSpec::CowFs {
        volume_uuid: id.map(str::to_owned),
        writer_mode,
    };
    let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
    fs::create_dir(&dir).unwrap();
    let persisted = NativeBootProfile {
        root: root(Some("old"), Exclusive),
        ..Default::default()
    };
    persist_boot_profile(&dir, &persisted).unwrap();
    let merged = load_boot_profile(&dir, NativeBootProfile::default(), Some(ForkOnBusy)).unwrap();
    assert_eq!(merged.root, root(Some("old"), ForkOnBusy));
    assert_eq!(
        load_boot_profile(&dir, NativeBootProfile::default(), None)
            .unwrap()
            .root,
        persisted.root
    );
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(
        merge_root_spec(
            root(Some("new"), ForkOnBusy),
            root(Some("old"), Exclusive),
            None
        ),
        root(Some("new"), Exclusive)
    );
}

#[tokio::test]
async fn vd0_rebinds_with_new_generation_on_provisioning_and_fork_on_busy() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec { sec: 1_700_000_000, nsec: 0 });
            let vblk = Rc::new(VblkRegistry::new());
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs".into()),
                1,
                Box::new(|| (1_700_000_000, 0)),
                vfs::vblk::VblkDeviceBackend::with_registry(
                    vfs::devfs::DefaultDeviceBackend,
                    Rc::clone(&vblk),
                ),
            ));

            // Initial pre-mount binding to `"unprovisioned"`.
            let pre_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("unprovisioned".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            vblk.attach_named("vd0", pre_dev).unwrap();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let rdev0 = vblk.registered_rdev("vd0").unwrap();
            assert_eq!(rdev0, "vblk:vd0");
            dev_fs
                .mknod(&rcred, &dev_fs.root(), "vd0", 0o660, &rdev0)
                .await
                .unwrap();

            // 1. First-boot provisioning changes UUID (`unprovisioned` -> `vol-provisioned`).
            let prov_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("vol-provisioned".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            let rdev1 = rebind_vblk_slot(&vblk, &dev_fs, "vd0", prov_dev)
                .await
                .unwrap();
            assert_eq!(rdev1, "vblk:vd0@2");
            assert_eq!(vblk.get("vd0").unwrap().volume_id(), "vol-provisioned");
            let ent1 = dev_fs.lookup(&rcred, &dev_fs.root(), "vd0").await.unwrap();
            assert_eq!(ent1.metadata.rdev.as_deref(), Some("vblk:vd0@2"));

            // 2. Same UUID upgrade (unmounted -> mounted) keeps generation.
            let same_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("vol-provisioned".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            let rdev1b = rebind_vblk_slot(&vblk, &dev_fs, "vd0", same_dev)
                .await
                .unwrap();
            assert_eq!(rdev1b, "vblk:vd0@2");

            // 3. ForkOnBusy changes UUID (`vol-provisioned` -> `vol-fork-child`) -> bumps generation!
            let fork_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("vol-fork-child".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            let rdev2 = rebind_vblk_slot(&vblk, &dev_fs, "vd0", fork_dev)
                .await
                .unwrap();
            assert_eq!(rdev2, "vblk:vd0@3");
            assert_eq!(vblk.get("vd0").unwrap().volume_id(), "vol-fork-child");
            let ent2 = dev_fs.lookup(&rcred, &dev_fs.root(), "vd0").await.unwrap();
            assert_eq!(ent2.metadata.rdev.as_deref(), Some("vblk:vd0@3"));

            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_stage1_esp_resolves_single_bls_entry_and_fails_closed_on_ro_oneshot() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> =
                Rc::new(|| Timespec { sec: 1_735_009_000, nsec: 0 });
            let profile = NativeBootProfile::default();

            // 1. First call creates/seeds independent ESP `os-esp-boot-v1` and selects `os-local.conf`.
            let (esp1, ro1, active1, cmdline1) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .expect("seed and resolve native ESP");
            assert!(!ro1);
            assert_eq!(active1.entry_id, abi::boot::BOOT_DEFAULT_ENTRY_ID);
            assert!(!active1.oneshot_used);
            assert!(cmdline1.contains("root=cowfs:UUID=auto"));

            // 2. Write a custom BLS entry + oneshot onto the live ESP while holding the exclusive lock.
            let custom = concat!(
                "title Native Custom\n",
                "version 2.0.0-os\n",
                "linux /vmlinuz-os-wasm\n",
                "options root=cowfs:UUID=vol-native-alt ro os.usr=none init=/sbin/custom-init\n",
            );
            native_cowfs_write_file(
                &esp1,
                &["loader", "entries"],
                "native-custom.conf",
                custom.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(
                &esp1,
                &["loader"],
                "oneshot",
                b"native-custom.conf\n",
                0o644,
            )
            .await
            .unwrap();
            esp1.commit_tx_group().await.unwrap();

            // 3. While `esp1` holds the exclusive lock, a concurrent native Stage 1 boot sees RO ESP
            //    and MUST fail closed with EROFS instead of silently reporting oneshot_used!
            let ro_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            {
                Ok(_) => panic!("RO ESP must refuse unconsumable oneshot"),
                Err(e) => e,
            };
            assert!(
                ro_err.contains("EROFS"),
                "expected EROFS on RO oneshot consumption, got: {ro_err}"
            );

            // Release exclusive lock and verify oneshot is now selected AND durably consumed.
            esp1.close_clean().await.unwrap();
            drop(esp1);

            let (esp2, ro2, active2, cmdline2) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .expect("consume oneshot on RW native ESP");
            assert!(!ro2);
            assert_eq!(active2.entry_id, "native-custom.conf");
            assert!(active2.oneshot_used);
            assert!(cmdline2.contains("root=cowfs:UUID=vol-native-alt"));
            assert!(cmdline2.contains("os.usr=none"));
            assert!(cmdline2.contains("init=/sbin/custom-init"));
            assert_eq!(
                native_cowfs_read_file(&esp2, &["loader", "oneshot"]).await,
                Err(Errno::ENOENT)
            );
            esp2.close_clean().await.unwrap();
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_stage1_esp_enforces_pqc_kernel_v3_signature_and_rejects_raw_wasm() {
    assert_eq!(
        validate_native_esp_kernel(b"\0asm\x01\0\0\0").unwrap_err(),
        Errno::ENOEXEC
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> =
                Rc::new(|| Timespec { sec: 1_735_009_001, nsec: 0 });
            let profile = NativeBootProfile::default();

            let seed = [0x55u8; 32];
            let slh_sk = crate::release::test_slh_secret_key(0x55);
            let pk = os_image::mldsa87_public_key_from_seed(&seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let mut trust = os_image::Trust::default();
            trust.add_release_key(&pk).unwrap();
            trust.add_release_slh_key(&slh_pk).unwrap();
            let client_kernel_sha = os_image::digest(b"\0asm\x01\0\0\0client-kernel");
            let initramfs_img_sha = os_image::digest(b"initramfs-image-manifest");
            let kernel_raw = serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                "3.0.0-os",
                &client_kernel_sha,
                &initramfs_img_sha,
            ))
            .unwrap();
            let kernel_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &kernel_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            let kernel_desc_sha = os_image::digest(&kernel_raw);
            let initrd_raw = serde_json::to_vec(
                &abi::boot::default_initramfs_descriptor_with_digest("3.0.0-os", &initramfs_img_sha),
            )
            .unwrap();
            let initrd_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &initrd_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            let initrd_desc_sha = os_image::digest(&initrd_raw);
            let binding = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &kernel_desc_sha,
                client_kernel_sha384: &client_kernel_sha,
                initramfs_sha384: &initramfs_img_sha,
                initramfs_descriptor_sha384: Some(&initrd_desc_sha),
                root_template_sha384: None,
                release_seq: None,
            };

            let (esp, _, active, _) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&kernel_raw, &kernel_sig)),
                Some((&initrd_raw, &initrd_sig)),
                Some(binding),
            )
            .await
            .expect("signed ESP kernel and initramfs binding must verify");
            assert!(active.kernel.is_some());

            // H2: Seeded ESP initramfs descriptor carries release.initramfs (NEVER EMPTY_SHA384!) + .sig.
            let seeded_initrd_raw = native_cowfs_read_file(&esp, &["initramfs-os.img"])
                .await
                .unwrap();
            let seeded_initrd = abi::boot::parse_kernel_descriptor(&seeded_initrd_raw).unwrap();
            assert_eq!(seeded_initrd.kind, "os.wasm.initramfs");
            assert_eq!(seeded_initrd.sha384, initramfs_img_sha);
            assert_ne!(seeded_initrd.sha384, abi::boot::EMPTY_SHA384);
            assert_eq!(
                native_cowfs_read_file(&esp, &["initramfs-os.img.sig"])
                    .await
                    .unwrap(),
                initrd_sig
            );

            // H2: Tampering ESP initramfs-os.img (with a valid signature for wrong digest) MUST fail closed!
            let bad_initrd =
                serde_json::to_vec(&abi::boot::default_initramfs_descriptor("3.0.0-os")).unwrap();
            let bad_initrd_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &bad_initrd,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img", &bad_initrd, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img.sig", &bad_initrd_sig, 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let initrd_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("mismatched ESP initramfs descriptor must fail closed"),
                Err(e) => e,
            };
            assert!(
                initrd_err.contains("initramfs descriptor") && initrd_err.contains("sha384"),
                "unexpected initrd error: {initrd_err}"
            );

            // H2: Multi-initrd BLS entry with an unsigned 2nd initrd MUST fail closed (checks ALL initrd entries!).
            let (esp, _) = open_or_create_native_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3.0.0-os",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img", &seeded_initrd_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img.sig", &initrd_sig, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-extra.img", &seeded_initrd_raw, 0o644)
                .await
                .unwrap();
            let multi_bls = concat!(
                "title Multi Initrd\n",
                "linux /vmlinuz-os-wasm\n",
                "initrd /initramfs-os.img\n",
                "initrd /initramfs-extra.img\n",
                "options root=cowfs:UUID=auto rw\n",
            );
            native_cowfs_write_file(
                &esp,
                &["loader", "entries"],
                "os-multi.conf",
                multi_bls.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp, &["loader"], "oneshot", b"os-multi.conf\n", 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let multi_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("unsigned 2nd initrd must fail closed"),
                Err(e) => e,
            };
            assert!(
                multi_err.contains("initramfs-extra.img.sig"),
                "expected missing 2nd initrd sig error, got: {multi_err}"
            );

            // Clean up oneshot/os-multi, then transplant a VALIDLY SIGNED kernel descriptor from
            // a DIFFERENT release -> MUST fail closed because of release binding check!
            let (esp, _) = open_or_create_native_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3.0.0-os",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
            )
            .await
            .unwrap();
            let _ = native_cowfs_unlink_file(&esp, &["loader"], "oneshot").await;
            let _ = native_cowfs_unlink_file(&esp, &["loader", "entries"], "os-multi.conf").await;
            let transplanted_raw =
                serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                    "3.0.0-os",
                    &os_image::digest(b"different-kernel"),
                    &initramfs_img_sha,
                ))
                .unwrap();
            let transplanted_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &transplanted_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm", &transplanted_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm.sig", &transplanted_sig, 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let transplant_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("transplanted kernel descriptor must fail closed"),
                Err(e) => e,
            };
            assert!(
                transplant_err.contains("does not match selected release"),
                "unexpected transplant error: {transplant_err}"
            );

            // Corrupt `.sig` on ESP -> signed Stage 1 boot MUST fail closed.
            let (esp, _) = open_or_create_native_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3.0.0-os",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm", &kernel_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm.sig", b"{}", 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("corrupt kernel signature must fail closed"),
                Err(e) => e,
            };
            assert!(
                err.contains("verify kernel") && err.contains("EACCES"),
                "unexpected error: {err}"
            );
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_stage1_esp_upgrades_changed_kernel_and_initramfs_preserving_custom_bls_entry() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> =
                Rc::new(|| Timespec { sec: 1_735_010_000, nsec: 0 });
            let profile = NativeBootProfile::default();

            let seed = [0x61u8; 32];
            let slh_sk = crate::release::test_slh_secret_key(0x61);
            let pk = os_image::mldsa87_public_key_from_seed(&seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let mut trust = os_image::Trust::default();
            trust.add_release_key(&pk).unwrap();
            trust.add_release_slh_key(&slh_pk).unwrap();

            let mk_pair = |ver: &str, k_tag: &[u8], i_tag: &[u8]| {
                let k_sha = os_image::digest(k_tag);
                let i_sha = os_image::digest(i_tag);
                let k_raw = serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                    ver, &k_sha, &i_sha,
                ))
                .unwrap();
                let k_sig = serde_json::to_vec(
                    &os_image::sign_dual_v4(
                        os_image::SIGNING_DOMAIN_KERNEL_V4,
                        &k_raw,
                        &seed,
                        &slh_sk,
                    )
                    .unwrap(),
                )
                .unwrap();
                let i_raw = serde_json::to_vec(
                    &abi::boot::default_initramfs_descriptor_with_digest(ver, &i_sha),
                )
                .unwrap();
                let i_sig = serde_json::to_vec(
                    &os_image::sign_dual_v4(
                        os_image::SIGNING_DOMAIN_KERNEL_V4,
                        &i_raw,
                        &seed,
                        &slh_sk,
                    )
                    .unwrap(),
                )
                .unwrap();
                let k_desc_sha = os_image::digest(&k_raw);
                let i_desc_sha = os_image::digest(&i_raw);
                (k_sha, i_sha, k_raw, k_sig, i_raw, i_sig, k_desc_sha, i_desc_sha)
            };

            let (k_sha_a, i_sha_a, k_raw_a, k_sig_a, i_raw_a, i_sig_a, kd_a, id_a) =
                mk_pair("3.0.0-a", b"native-kernel-a", b"native-initramfs-a");
            let (k_sha_b, i_sha_b, k_raw_b, k_sig_b, i_raw_b, i_sig_b, kd_b, id_b) =
                mk_pair("3.0.0-b", b"native-kernel-b", b"native-initramfs-b");
            assert_ne!(k_raw_a, k_raw_b);
            assert_ne!(i_raw_a, i_raw_b);

            let bind_a = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &kd_a,
                client_kernel_sha384: &k_sha_a,
                initramfs_sha384: &i_sha_a,
                initramfs_descriptor_sha384: Some(&id_a),
                root_template_sha384: None,
                release_seq: None,
            };
            let bind_b = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &kd_b,
                client_kernel_sha384: &k_sha_b,
                initramfs_sha384: &i_sha_b,
                initramfs_descriptor_sha384: Some(&id_b),
                root_template_sha384: None,
                release_seq: None,
            };

            // 1. Boot Release A -> seeds fresh ESP; add custom user BLS entry & custom kernel file.
            let (esp_a, ro_a, _, _) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&k_raw_a, &k_sig_a)),
                Some((&i_raw_a, &i_sig_a)),
                Some(bind_a),
            )
            .await
            .expect("Release A boots cleanly");
            assert!(!ro_a);
            let custom_bls = "title User Native Entry\nlinux /vmlinuz-user\ninitrd /initramfs-user.img\noptions root=cowfs:UUID=auto rw\n";
            native_cowfs_write_file(
                &esp_a,
                &["loader", "entries"],
                "os-user-native.conf",
                custom_bls.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp_a, &[], "vmlinuz-user", b"custom-user-kernel", 0o644)
                .await
                .unwrap();
            esp_a.commit_tx_group().await.unwrap();

            // 2. While `esp_a` holds the exclusive lock, Release B sees RO ESP -> MUST NOT write
            //    and verification MUST fail closed on Release A's stale files!
            let ro_b_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&k_raw_b, &k_sig_b)),
                Some((&i_raw_b, &i_sig_b)),
                Some(bind_b),
            )
            .await
            {
                Ok(_) => panic!("RO ESP with mismatched Release A artifacts must fail closed"),
                Err(e) => e,
            };
            assert!(
                ro_b_err.contains("does not match selected release"),
                "unexpected RO upgrade mismatch error: {ro_b_err}"
            );
            esp_a.close_clean().await.unwrap();
            drop(esp_a);

            // 3. Release lock -> Release B (DIFFERENT kernel + initramfs) boots cleanly against
            //    Release A's existing ESP, atomically updating the 4 default OS files while
            //    preserving the user's custom BLS entry and custom kernel file!
            let (esp_b, ro_b, active_b, _) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&k_raw_b, &k_sig_b)),
                Some((&i_raw_b, &i_sig_b)),
                Some(bind_b),
            )
            .await
            .expect("Release B upgrades existing ESP cleanly");
            assert!(!ro_b);
            assert_eq!(active_b.kernel.as_ref().unwrap().sha384, k_sha_b);
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["vmlinuz-os-wasm"]).await.unwrap(),
                k_raw_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["vmlinuz-os-wasm.sig"])
                    .await
                    .unwrap(),
                k_sig_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["initramfs-os.img"])
                    .await
                    .unwrap(),
                i_raw_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["initramfs-os.img.sig"])
                    .await
                    .unwrap(),
                i_sig_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["loader", "entries", "os-user-native.conf"])
                    .await
                    .unwrap(),
                custom_bls.as_bytes()
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["vmlinuz-user"]).await.unwrap(),
                b"custom-user-kernel"
            );
            esp_b.close_clean().await.unwrap();
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_boot_profile_rejects_non_ascii_generation_without_panicking() {
    let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
    fs::create_dir_all(&dir).unwrap();

    // Non-ASCII multi-byte UTF-8 generation where byte offset 12 is NOT a char boundary!
    for bad_gen in [
        "ééééééééééééé",
        "🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀",
        "0123456789aé",
        &"A".repeat(96),
        &"a".repeat(64),
        "",
    ] {
        let bad_profile = NativeBootProfile {
            generation: Some(bad_gen.to_string()),
            ..NativeBootProfile::default()
        };
        persist_boot_profile(&dir, &bad_profile).unwrap();
        let err = load_boot_profile(&dir, NativeBootProfile::default(), None).unwrap_err();
        assert!(
            err.contains("96-character lowercase hex"),
            "expected strict generation error for {bad_gen:?}, got: {err}"
        );

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
                let ps = Rc::new(NativePackStore::open(&dir).unwrap());
                let clk: Rc<dyn Fn() -> Timespec> =
                    Rc::new(|| Timespec { sec: 1_735_011_000, nsec: 0 });
                let err = match resolve_native_stage1_esp(
                    hs,
                    ps,
                    &bad_profile,
                    clk,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                {
                    Ok(_) => panic!("malformed generation {bad_gen:?} must not boot"),
                    Err(e) => e,
                };
                assert!(err.contains("96-character lowercase hex"));
            })
            .await;
    }

    // Valid 96-lowercase-hex generation loads cleanly.
    let valid_gen = os_image::digest(b"valid-native-generation");
    let good_profile = NativeBootProfile {
        generation: Some(valid_gen.clone()),
        ..NativeBootProfile::default()
    };
    persist_boot_profile(&dir, &good_profile).unwrap();
    let loaded = load_boot_profile(&dir, NativeBootProfile::default(), None).unwrap();
    assert_eq!(loaded.generation.as_deref(), Some(valid_gen.as_str()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_cgroup_bridge_reports_subtree_control_separately_from_controllers() {
    let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
        InstanceIdentity {
            instance: "native-cg-test".to_string(),
            host: HOST_LABEL.to_string(),
        },
        1_700_000_000,
    )));
    let bridge = NativeCgroupBridge { proc_table };
    let root_cred = Cred::root();
    bridge.create_cgroup(&root_cred, "/user/native-grp").unwrap();

    let info = bridge.stat_cgroup("/user/native-grp").unwrap();
    assert_eq!(info.controllers, "cpu io memory pids devices");
    assert_eq!(bridge.subtree_control("/user/native-grp").unwrap(), "");

    bridge
        .set_control(
            &root_cred,
            "/user/native-grp",
            "cgroup.subtree_control",
            "+cpu +pids",
        )
        .unwrap();
    assert_eq!(
        bridge.subtree_control("/user/native-grp").unwrap(),
        "cpu pids"
    );
    assert_eq!(
        bridge.stat_cgroup("/user/native-grp").unwrap().controllers,
        "cpu io memory pids devices"
    );
}

#[test]
fn r3_h11_native_uki_cowtree_root_pin_enforces_exact_head() {
    let head_a = "1a".repeat(48);
    let head_b = "2b".repeat(48);
    let tpl = "3c".repeat(48);
    let dig_a = cowtree::Digest::from_hex(&head_a).unwrap();
    let dig_b = cowtree::Digest::from_hex(&head_b).unwrap();

    let resolved = resolve_native_uki_cowtree_root_pin(
        Some(&head_a),
        Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
        Some(&tpl),
    )
    .unwrap();
    assert_eq!(resolved, Some(dig_a));
    assert_eq!(
        resolve_native_uki_cowtree_root_pin(
            Some(&tpl),
            Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
            Some(&tpl),
        )
        .unwrap(),
        None
    );
    assert!(
        resolve_native_uki_cowtree_root_pin(
            Some(&"00".repeat(48)),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&tpl),
        )
        .is_err()
    );
    assert_eq!(verify_native_cowfs_root_pin(&dig_a, Some(dig_a)), Ok(()));
    assert_eq!(verify_native_cowfs_root_pin(&dig_b, None), Ok(()));
    assert_eq!(
        verify_native_cowfs_root_pin(&dig_b, Some(dig_a)),
        Err(Errno::EACCES)
    );
}

#[test]
fn r4_h15_native_esp_upgrade_refreshes_stock_bls_without_overwriting_custom() {
    let tpl = "44".repeat(48);
    let rec_cmd = NATIVE_STOCK_RECOVERY_DEFAULT_CMDLINE;
    let rec_uki = abi::boot::default_uki_descriptor(
        "3.0.1-os",
        &"11".repeat(48),
        &"22".repeat(48),
        Some(rec_cmd),
        Some(&tpl),
    );
    let rec_raw = serde_json::to_vec(&rec_uki).unwrap();

    // An explicit `rw` entry conflicts with the recovery UKI's `ro` root mode.
    let stock_default = abi::boot::default_local_bls_entry(None, "3.0.0-os");
    let mut explicit_rw = stock_default.clone();
    explicit_rw.options = vec!["root=cowfs:UUID=auto rw".into()];
    assert!(abi::boot::check_uki_requested_root_conflict(&explicit_rw, &rec_uki, None, false).is_err());

    // Unmodified stock entry upgrades cleanly to recovery UKI `ro` entry.
    let upgraded_raw = stock_native_default_bls_refresh_for_upgrade(
        abi::boot::format_bls_entry(&stock_default).as_bytes(),
        None,
        None,
        "3.0.1-os",
        &rec_raw,
    )
    .expect("stock BLS entry must refresh on authenticated recovery UKI upgrade");
    let upgraded = abi::boot::parse_bls_entry(
        abi::boot::BOOT_DEFAULT_ENTRY_ID,
        std::str::from_utf8(&upgraded_raw).unwrap(),
    )
    .unwrap();
    assert_eq!(upgraded.title, "OS Recovery (CowFS)");
    assert_eq!(upgraded.options, vec![rec_cmd.to_string()]);
    assert!(abi::boot::check_uki_requested_root_conflict(&upgraded, &rec_uki, None, false).is_ok());

    // User-customized title/kernel/initrd/options are NEVER overwritten.
    for mutate in [
        (|e: &mut abi::boot::BlsEntry| e.title = "Custom Title".into()) as fn(&mut _),
        |e| e.linux = "/vmlinuz-custom".into(),
        |e| e.initrd = vec!["/initrd-custom.img".into()],
        |e| e.options = vec!["root=cowfs:UUID=auto ro quiet".into()],
    ] {
        let mut custom = stock_default.clone();
        mutate(&mut custom);
        assert!(
            stock_native_default_bls_refresh_for_upgrade(
                abi::boot::format_bls_entry(&custom).as_bytes(),
                None,
                None,
                "3.0.1-os",
                &rec_raw,
            )
            .is_none()
        );
    }

    // Recovery UKI -> standard generic kernel refreshes stock recovery entry back to stock `ro`.
    let generic = abi::boot::default_kernel_descriptor("3.0.2-os");
    let generic_raw = serde_json::to_vec(&generic).unwrap();
    let back_raw = stock_native_default_bls_refresh_for_upgrade(
        &upgraded_raw,
        Some(&rec_raw),
        None,
        "3.0.2-os",
        &generic_raw,
    )
    .expect("stock recovery BLS entry must refresh back to stock default for standard kernel");
    let back = abi::boot::parse_bls_entry(
        abi::boot::BOOT_DEFAULT_ENTRY_ID,
        std::str::from_utf8(&back_raw).unwrap(),
    )
    .unwrap();
    assert_eq!(back.title, "OS Local (CowFS)");
    assert!(back.options[0].contains(" ro "));
    assert!(!back.options[0].contains("os.recovery=1"));
}

#[test]
fn r4_h17_native_root_pin_bound_strictly_to_sysroot_acquisition() {
    let pin = cowtree::Digest::from_hex(&"aa".repeat(48)).unwrap();
    let other = cowtree::Digest::from_hex(&"bb".repeat(48)).unwrap();
    let ctx = NativeSysrootPinContext::default();
    ctx.set_expected_pin(Some(pin));

    // Target path helper handles absolute, relative, trailing slash, and `..`.
    assert!(is_stage1_sysroot_mount_target("/", "/sysroot"));
    assert!(is_stage1_sysroot_mount_target("/", "/sysroot/"));
    assert!(is_stage1_sysroot_mount_target("/", "sysroot"));
    assert!(is_stage1_sysroot_mount_target("/tmp", "../sysroot"));
    assert!(!is_stage1_sysroot_mount_target("/", "/sysroot/boot"));
    assert!(!is_stage1_sysroot_mount_target("/", "/mnt/other"));

    // Case 3b: Preopened ESP mounted at `/sysroot/boot` (`acquiring = false`) is NOT checked.
    {
        let _g = ctx.begin_acquire(false);
        assert_eq!(
            ctx.verify_if_acquiring(abi::boot::ESP_VOLUME_ID, None, "@", &other),
            Ok(())
        );
    }
    assert!(ctx.verified_root().is_none());

    // Case 3b: Preopened ESP selected as `/sysroot` (`acquiring = true`) MUST enforce pin.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring(abi::boot::ESP_VOLUME_ID, None, "@", &other),
            Err(Errno::EACCES)
        );
    }
    assert!(ctx.verified_root().is_none());

    // R5-H12: Pinned `commit_acquire` with `pending_verified == None` MUST fail closed (EACCES).
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(ctx.commit_acquire(vfs::MountId(7)), Err(Errno::EACCES));
    }
    assert!(ctx.verified_root().is_none());
    assert_eq!(
        ctx.verify_switch_root_mount_id(vfs::MountId(7)),
        Err(Errno::EACCES)
    );

    // Uncommitted `/sysroot` verify (e.g. attach failed after mounter returned) does NOT persist.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring(abi::boot::ESP_VOLUME_ID, None, "@", &pin),
            Ok(())
        );
    }
    assert!(ctx.verified_root().is_none());

    // Case 2: Snapshot root mounted at `/sysroot` verifies pin and records snapshot + MountId.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring("vol-1", Some("snap-1"), "@", &pin),
            Ok(())
        );
        assert_eq!(ctx.commit_acquire(vfs::MountId(11)), Ok(()));
    }
    assert_eq!(
        ctx.verified_root(),
        Some(NativeVerifiedRoot {
            volume_id: "vol-1".into(),
            snapshot: Some("snap-1".into()),
            subvol: "@".into(),
            root_digest: pin,
            mount_id: vfs::MountId(11),
        })
    );
    // R5-H12: `switch_root` MUST accept ONLY the exact verified `MountId`.
    assert_eq!(ctx.verify_switch_root_mount_id(vfs::MountId(11)), Ok(()));
    assert_eq!(
        ctx.verify_switch_root_mount_id(vfs::MountId(12)),
        Err(Errno::EACCES)
    );

    // R5-H12: Reused non-`@` subvolume (Case 3) verifies pin and records its subvolume + MountId.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring("vol-1", None, "@app", &other),
            Err(Errno::EACCES)
        );
        assert_eq!(ctx.commit_acquire(vfs::MountId(13)), Err(Errno::EACCES));
    }
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring("vol-1", None, "@app", &pin),
            Ok(())
        );
        assert_eq!(ctx.commit_acquire(vfs::MountId(14)), Ok(()));
    }
    assert_eq!(
        ctx.verified_root(),
        Some(NativeVerifiedRoot {
            volume_id: "vol-1".into(),
            snapshot: None,
            subvol: "@app".into(),
            root_digest: pin,
            mount_id: vfs::MountId(14),
        })
    );
    assert_eq!(ctx.verify_switch_root_mount_id(vfs::MountId(14)), Ok(()));
    assert_eq!(
        ctx.verify_switch_root_mount_id(vfs::MountId(11)),
        Err(Errno::EACCES)
    );

    // Later independent non-root CowFS mount is NOT spuriously checked against boot-root digest.
    {
        let _g = ctx.begin_acquire(false);
        assert_eq!(ctx.verify_if_acquiring("vol-2", None, "@", &other), Ok(()));
    }

    // Unpinned context allows empty pending commit and any switch_root mount ID.
    let unpinned = NativeSysrootPinContext::default();
    {
        let _g = unpinned.begin_acquire(true);
        assert_eq!(unpinned.commit_acquire(vfs::MountId(20)), Ok(()));
    }
    assert_eq!(
        unpinned.verify_switch_root_mount_id(vfs::MountId(99)),
        Ok(())
    );
}

#[tokio::test]
async fn r6_b1_and_r6_h8_kernel_cmd_mount_enforces_pin_pre_move_and_subvol_hygiene() {
    let dir = std::env::temp_dir().join(format!("r6-b1-{}", crate::dev_backend::new_uuid_v4()));
    fs::create_dir(&dir).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let now = Timespec {
                sec: 1_735_011_000,
                nsec: 0,
            };
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(move || now);
            let rcred = Cred::root();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true);
            let mut ro = abi::fs::OpenOptions::new();
            ro.read(true);

            // Prepare a real CowFS root volume (`vol-good`) with `@` and `@app` subvolumes.
            let good_vol = VolumeId("vol-good".into());
            CowFs::format_volume(&*hs, &*ps, good_vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let good_rw = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    good_vol.clone(),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            good_rw.create_subvol("@app", 0o755).await.unwrap();
            let root_h = good_rw.root();
            good_rw.mkdir(&rcred, &root_h, "carrier", 0o755).await.unwrap();
            let app_view = good_rw.open_subvol_view("@app").unwrap();
            let app_root = app_view.root();
            let (_, aoh) = app_view
                .create(&rcred, &app_root, "tag", 0o644, &wo)
                .await
                .unwrap();
            app_view
                .write_at(&aoh, b"subvol-app", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            app_view.release(&aoh).await.unwrap();
            let good_head = good_rw.commit_tx_group().await.unwrap();

            // R6-H8 Case 3: dirty uncommitted overlay on an already-open RW `CowFs` is detected
            // by `cowfs_has_dirty_overlay_seam` before verifying `current_head().root`!
            assert!(!cowfs_has_dirty_overlay_seam(&good_rw));
            let (_, doh) = app_view
                .create(&rcred, &app_root, "dirty", 0o644, &wo)
                .await
                .unwrap();
            app_view
                .write_at(&doh, b"uncommitted", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            app_view.release(&doh).await.unwrap();
            assert!(
                cowfs_has_dirty_overlay_seam(&good_rw),
                "R6-H8: uncommitted overlay write must be rejected during pinned acquisition"
            );
            let committed_head = good_rw.commit_tx_group().await.unwrap();
            assert!(!cowfs_has_dirty_overlay_seam(&good_rw));
            assert_ne!(committed_head.root, good_head.root);
            drop(app_view);
            good_rw.close_clean().await.unwrap();

            // R6-H8 Case 3b: Preopened ESP reuse verifies requested subvol exists and serves
            // the requested subvol (`@alt`), never silently falling back to `esp_fs.root()`.
            let esp_vol = VolumeId(abi::boot::ESP_VOLUME_ID.into());
            CowFs::format_volume(&*hs, &*ps, esp_vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let esp_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    esp_vol.clone(),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            esp_fs.create_subvol("@alt", 0o755).await.unwrap();
            let alt_view = esp_fs.open_subvol_view("@alt").unwrap();
            let alt_root = alt_view.root();
            let (_, eoh) = alt_view
                .create(&rcred, &alt_root, "which", 0o644, &wo)
                .await
                .unwrap();
            alt_view
                .write_at(&eoh, b"from-alt", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            alt_view.release(&eoh).await.unwrap();
            let eroot = esp_fs.root();
            let (_, roh) = esp_fs
                .create(&rcred, &eroot, "which", 0o644, &wo)
                .await
                .unwrap();
            esp_fs
                .write_at(&roh, b"from-primary", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            esp_fs.release(&roh).await.unwrap();
            esp_fs.commit_tx_group().await.unwrap();
            assert!(!esp_fs.has_subvol("@missing"));
            let alt_ent = alt_view.lookup(&rcred, &alt_root, "which").await.unwrap();
            let alt_oh = alt_view.open(&rcred, &alt_ent.handle, &ro).await.unwrap();
            let mut alt_buf = [0u8; 32];
            let alt_n = alt_view.read_at(&alt_oh, &mut alt_buf, 0).await.unwrap();
            assert_eq!(&alt_buf[..alt_n], b"from-alt");
            alt_view.release(&alt_oh).await.unwrap();
            drop(alt_view);

            // Build a Stage 1 `KernelActor` with a signed head pin and exercise `KernelCmd::Mount`
            // (the exact `wasi_host.rs` `host_mount` dispatch path used by `early_init.wasm`).
            let initramfs = Rc::new(MemFs::new(
                FsId("tmpfs:r6-b1-stage1".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let sysroot_pin_ctx = NativeSysrootPinContext::default();
            sysroot_pin_ctx.set_expected_pin(Some(committed_head.root));
            let pin_m = sysroot_pin_ctx.clone();
            let hs_m = Rc::clone(&hs);
            let ps_m = Rc::clone(&ps);
            let clk_m = Rc::clone(&clk);
            let esp_m = Rc::clone(&esp_fs);
            let factory = vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0)));
            factory.register_async_system_mounter(
                FsType::Cowfs,
                move |_cred, source, _flags, data| {
                    let pin_m = pin_m.clone();
                    let hs_m = Rc::clone(&hs_m);
                    let ps_m = Rc::clone(&ps_m);
                    let clk_m = Rc::clone(&clk_m);
                    let esp_m = Rc::clone(&esp_m);
                    Box::pin(async move {
                        let subvol = data
                            .as_deref()
                            .and_then(|d| d.strip_prefix("subvol="))
                            .unwrap_or("@");
                        if source == "volume:bad-head" {
                            let wrong_digest = cowtree::Digest::from_slice(&[0xee; 48]).unwrap();
                            pin_m.verify_if_acquiring("bad-head", None, subvol, &wrong_digest)?;
                        }
                        if source.strip_prefix("volume:") == Some(abi::boot::ESP_VOLUME_ID) {
                            if !esp_m.has_subvol(subvol) {
                                return Err(Errno::ENOENT);
                            }
                            if pin_m.is_acquiring_sysroot()
                                && pin_m.has_expected_pin()
                                && cowfs_has_dirty_overlay_seam(&esp_m)
                            {
                                return Err(Errno::EBUSY);
                            }
                            pin_m.verify_if_acquiring(
                                abi::boot::ESP_VOLUME_ID,
                                None,
                                subvol,
                                &esp_m.current_head().root,
                            )?;
                            let view = esp_m.open_subvol_view(subvol)?;
                            let root = view.root();
                            let dev = Rc::new(cowfs_volume_device_for_subvol(
                                Rc::clone(&esp_m),
                                subvol,
                            ));
                            return Ok(MountedFs {
                                backing: Rc::new(
                                    MountBacking::new(view, FsType::Cowfs)
                                        .with_ceilings(true, false)
                                        .with_volume_device(dev),
                                ),
                                root,
                                root_in_fs: "/".into(),
                            });
                        }
                        let vid = VolumeId(
                            source.strip_prefix("volume:").unwrap_or(&source).to_string(),
                        );
                        let fs = Rc::new(
                            CowFs::open(
                                hs_m,
                                ps_m,
                                vid,
                                CowFsOpenMode::ReadOnly,
                                CowFsConfig::local_native(clk_m).with_subvol(subvol),
                            )
                            .await?,
                        );
                        if let Err(e) = pin_m.verify_if_acquiring(
                            &fs.volume_id().0,
                            None,
                            subvol,
                            &fs.current_head().root,
                        ) {
                            let _ = fs.close_clean().await;
                            return Err(e);
                        }
                        let root = fs.root();
                        let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                        Ok(MountedFs {
                            backing: Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_volume_device(dev),
                            ),
                            root,
                            root_in_fs: "/".into(),
                        })
                    })
                },
            );
            let vfs = Vfs::boot(
                "r6-b1-test",
                Rc::new(MountBacking::new(initramfs, FsType::TmpFs)),
                "tmpfs",
                Rc::new(factory),
            )
            .await
            .unwrap();
            let sys_ns = vfs.system_namespace();
            let initial_root_id = sys_ns.borrow().root_mount_id();
            for p in ["/sysroot", "/decoy", "/carrier"] {
                vfs.mkdirat(1, StartAnchor::Root, p, 0o755).await.unwrap();
            }
            for (name, p) in [("decoy", "/decoy"), ("carrier", "/carrier")] {
                let mfs = Rc::new(MemFs::new(
                    FsId(format!("tmpfs:{name}")),
                    2,
                    0,
                    0,
                    0o755,
                    Box::new(|| (0, 0)),
                ));
                vfs.mount_on_namespace(
                    &sys_ns,
                    &rcred,
                    Rc::new(MountBacking::new(mfs, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    p,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            }

            let wake = WakeBus::new();
            let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
            let hook_tx = cmd_tx.clone();
            let hangup_tx = cmd_tx.clone();
            let ptys = PtyTable::new(
                Arc::new(move |pgrp, signal| {
                    let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
                }),
                Arc::new(move |number, pgrp, sid| {
                    let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
                }),
            );
            let loop_reg = LoopRegistry::new();
            let gui_caller = Rc::new(Cell::new(None));
            let headless_gui = Rc::new(HeadlessHostAdapter::default());
            let gui_reg = GuiDeviceRegistry::new(
                Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
                Rc::clone(&gui_caller),
            );
            let (overlay, tun_sink) =
                NativeOverlayRuntime::new(NativeOverlayConfig::default(), Arc::clone(&wake));
            let tun_reg = Rc::new(TunRegistry::with_policy(
                tun_sink,
                Rc::clone(&gui_caller),
                TunPolicy {
                    allow_root_open: false,
                },
            ));
            let dev_backend = crate::dev_backend::build_native_dev_backend(
                loop_reg.clone(),
                gui_reg,
                Rc::clone(&tun_reg),
            );
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs:r6-b1".into()),
                3,
                Box::new(|| (0, 0)),
                dev_backend,
            ));
            let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
            let tun_reg = Rc::clone(&dev_fs.backend().registry);
            let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
                InstanceIdentity {
                    instance: "r6-b1-test".into(),
                    host: "local".into(),
                },
                1,
            )));
            proc_table.borrow_mut().boot_init("local", 1).unwrap();
            let mut actor = KernelActor {
                instance_id: "r6-b1-test".into(),
                state_dir: dir.clone(),
                release: None,
                boot_profile: NativeBootProfile::default(),
                vfs: vfs.clone(),
                proc_table,
                accounts: LocalAccountStore::new(),
                head_store: Rc::clone(&hs),
                pack_store: Rc::clone(&ps),
                cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
                dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
                detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
                #[cfg(test)]
                fail_detached_dm_close_clean: Cell::new(None),
                root_cowfs: Rc::new(RefCell::new(None)),
                root_volume_uuid: Rc::new(RefCell::new(None)),
                sysroot_pin_ctx: sysroot_pin_ctx.clone(),
                ext: crate::ext_ctl::NativeExtController::default(),
                homed: crate::homed_ctl::NativeHomedController::default(),
                boot_ctl: crate::boot_ctl::NativeBootCtlController::new(dir.clone()),
                homed_sudo_timestamps: HashMap::new(),
                stage2_amutable_applied: false,
                boot_volatile_mode: false,
                stage1_extra_fs: None,
                dev_fs,
                dev_pts: Rc::new(DevPtsFs::new(
                    FsId("devpts:r6-b1".into()),
                    4,
                    Box::new(|| (0, 0)),
                    DefaultDeviceBackend,
                )),
                vblk: Rc::new(VblkRegistry::new()),
                loop_reg,
                gui_reg,
                gui_caller,
                _headless_gui: headless_gui,
                tun_reg,
                overlay,
                socks: UnixSocketTable::new(),
                mount_host: MountHostServer::new(),
                kubelet_host: crate::kubelet::KubeletHostServer::new(),
                netd_host: crate::netd::NetdHostServer::default(),
                export_bridge: NativeExportBridge::default(),
                exportd_pids: HashSet::new(),
                exportd_sha384: None,
                init_pids: HashSet::new(),
                init_sha384: None,
                kubelet_pids: HashSet::new(),
                kubelet_sha384: None,
                netd_pids: HashSet::new(),
                netd_sha384: None,
                trusted_gui_digests: HashMap::new(),
                verified_gui_images: HashMap::new(),
                gui_unit_images: HashMap::new(),
                sig_ctrls: HashMap::new(),
                rights_side_table: HashMap::new(),
                next_rights_handle: 1,
                wake,
                ptys,
                clock: Rc::clone(&clk),
                closed: false,
            };

            async fn send_mount(
                actor: &mut KernelActor,
                src: &str,
                tgt: &str,
                fstype: Option<&str>,
                flags: u64,
                data: Option<&str>,
            ) -> vfs::Result<()> {
                let (reply, rx) = tokio::sync::oneshot::channel();
                let cmd = KernelCmd::Mount {
                    pid: 1,
                    source: Some(src.to_string()),
                    target: tgt.to_string(),
                    fstype: fstype.map(str::to_string),
                    flags,
                    data: data.map(str::to_string),
                    reply,
                };
                actor.handle_cmd(cmd).await;
                rx.await.unwrap()
            }

            // 1. Mismatching CowFS head via `KernelCmd::Mount` (`host_mount`) MUST fail closed!
            let bad_res = send_mount(
                &mut actor,
                "volume:bad-head",
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                None,
            )
            .await;
            assert_eq!(bad_res, Err(Errno::EACCES));
            assert!(sysroot_pin_ctx.verified_root().is_none());

            // 2. `switch_root` `MS_MOVE` before any verified `/sysroot` MUST fail closed BEFORE
            // mutating the namespace!
            let early_move = send_mount(
                &mut actor,
                "/decoy",
                "/",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
            assert_eq!(early_move, Err(Errno::EACCES));
            assert!(!sys_ns.borrow().is_root_switched());
            assert_eq!(sys_ns.borrow().root_mount_id(), initial_root_id);

            // 2b. R6-H8 Case 3b: nonexistent ESP subvolume fails with ENOENT; dirty ESP fails
            // pinned `/sysroot` acquisition with EBUSY.
            let missing_esp = send_mount(
                &mut actor,
                &format!("volume:{}", abi::boot::ESP_VOLUME_ID),
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                Some("subvol=@missing"),
            )
            .await;
            assert_eq!(missing_esp, Err(Errno::ENOENT));
            let eroot_dirty = esp_fs.root();
            let (_, e_dirty_oh) = esp_fs
                .create(&rcred, &eroot_dirty, "pending", 0o644, &wo)
                .await
                .unwrap();
            esp_fs
                .write_at(&e_dirty_oh, b"dirty-esp", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            esp_fs.release(&e_dirty_oh).await.unwrap();
            let dirty_esp = send_mount(
                &mut actor,
                &format!("volume:{}", abi::boot::ESP_VOLUME_ID),
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                Some("subvol=@alt"),
            )
            .await;
            assert_eq!(dirty_esp, Err(Errno::EBUSY));
            esp_fs.commit_tx_group().await.unwrap();

            // 3. Matching CowFS head via `KernelCmd::Mount` succeeds and binds exact `MountId`.
            let ok_res = send_mount(
                &mut actor,
                "volume:vol-good",
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                None,
            )
            .await;
            assert_eq!(ok_res, Ok(()));
            let verified = sysroot_pin_ctx
                .verified_root()
                .expect("verified sysroot must be recorded");
            assert_eq!(verified.root_digest, committed_head.root);

            // 4. Non-root `MS_MOVE` (e.g. `/carrier` -> `/sysroot/carrier`) still succeeds.
            let carrier_move = send_mount(
                &mut actor,
                "/carrier",
                "/sysroot/carrier",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
            assert_eq!(carrier_move, Ok(()));
            assert!(!sys_ns.borrow().is_root_switched());

            // 5. Wrong `MountId` (`MS_MOVE` of `/decoy` onto `/`) via `KernelCmd::Mount` MUST fail
            // with EACCES strictly BEFORE switching `/`!
            let wrong_move = send_mount(
                &mut actor,
                "/decoy",
                "/",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
            assert_eq!(wrong_move, Err(Errno::EACCES));
            assert!(
                !sys_ns.borrow().is_root_switched(),
                "R6-B1: wrong MountId must be rejected BEFORE mutating /"
            );
            assert_eq!(sys_ns.borrow().root_mount_id(), initial_root_id);

            // 6. Exact verified `/sysroot` `MountId` promotes cleanly to `/`.
            let good_move = send_mount(
                &mut actor,
                "/sysroot",
                "/",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
            assert_eq!(good_move, Ok(()));
            assert!(sys_ns.borrow().is_root_switched());
            assert_eq!(sys_ns.borrow().root_mount_id(), verified.mount_id);

            esp_fs.close_clean().await.unwrap();
        })
        .await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r8_h12_snapshot_home_reuses_verified_handle_and_r8_h13_pinned_ro_isolated() {
    let dir = std::env::temp_dir().join(format!("r8-h12-h13-{}", crate::dev_backend::new_uuid_v4()));
    fs::create_dir(&dir).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let now = Timespec {
                sec: 1_735_021_000,
                nsec: 0,
            };
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(move || now);
            let rcred = Cred::root();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true);
            let mut trunc = abi::fs::OpenOptions::new();
            trunc.write(true);
            trunc.truncate(true);

            // Prepare volume with `@` and `@home` (`verified-home-v1`) and snapshot `boot-snap`.
            let vol = VolumeId("vol-r8-snap".into());
            CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let rw = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            rw.create_subvol("@home", 0o755).await.unwrap();
            let home_rw = rw.open_subvol_view("@home").unwrap();
            let hroot = home_rw.root();
            let (_, hoh) = home_rw
                .create(&rcred, &hroot, "marker", 0o644, &wo)
                .await
                .unwrap();
            home_rw
                .write_at(&hoh, b"verified-home-v1", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&hoh).await.unwrap();
            let signed_head = rw.commit_tx_group().await.unwrap();
            rw.create_snapshot("boot-snap").await.unwrap();

            // R7-H12: Acquire verified Stage 1 snapshot root and commit its `Weak` handle.
            let pin_ctx = NativeSysrootPinContext::default();
            pin_ctx.set_expected_pin(Some(signed_head.root));
            let snap_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::Snapshot("boot-snap".into()),
                    CowFsConfig::local_native(Rc::clone(&clk)).with_subvol("@"),
                )
                .await
                .unwrap(),
            );
            {
                let _g = pin_ctx.begin_acquire(true);
                pin_ctx
                    .verify_if_acquiring(&vol.0, Some("boot-snap"), "@", &snap_fs.current_head().root)
                    .unwrap();
                pin_ctx.set_pending_snapshot_fs(&snap_fs);
                pin_ctx.commit_acquire(vfs::MountId(42)).unwrap();
            }

            // Mutate `@home`, delete `boot-snap`, and recreate `boot-snap` with tampered bytes.
            let entry = home_rw.lookup(&rcred, &hroot, "marker").await.unwrap();
            let toh = home_rw.open(&rcred, &entry.handle, &trunc).await.unwrap();
            home_rw
                .write_at(&toh, b"tampered-home-v2", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&toh).await.unwrap();
            rw.commit_tx_group().await.unwrap();
            rw.delete_snapshot("boot-snap").await.unwrap();
            rw.create_snapshot("boot-snap").await.unwrap();

            // Mounting `/sysroot/home` via `verified_snapshot_for` MUST serve `verified-home-v1`.
            let reused = pin_ctx
                .verified_snapshot_for(&vol.0, "boot-snap")
                .unwrap()
                .expect("verified snapshot handle cached during Stage 1");
            assert_eq!(
                mount_verified_snapshot_subvol(&reused, "@missing").err(),
                Some(Errno::ENOENT)
            );
            let mounted_home = mount_verified_snapshot_subvol(&reused, "@home").unwrap();
            let stage1_root = Rc::new(MemFs::new(
                FsId("tmpfs:r8-s1".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let kvfs = Vfs::boot(
                "r8-native-test",
                Rc::new(MountBacking::new(stage1_root, FsType::TmpFs)),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0)))),
            )
            .await
            .unwrap();
            let kns = kvfs.system_namespace();
            kvfs.mkdirat(1, StartAnchor::Root, "/sysroot", 0o755)
                .await
                .unwrap();
            kvfs.mkdirat(1, StartAnchor::Root, "/sysroot/home", 0o755)
                .await
                .unwrap();
            let _home_mid = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    mounted_home.backing,
                    Some((mounted_home.root, mounted_home.root_in_fs)),
                    "snapshot:vol-r8-snap@boot-snap",
                    "/sysroot/home",
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .unwrap();
            let fd = kvfs
                .openat(1, StartAnchor::Root, "/sysroot/home/marker", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut got = [0u8; 64];
            let got_n = kvfs.read(1, fd, &mut got).await.unwrap();
            assert_eq!(&got[..got_n], b"verified-home-v1");
            kvfs.close(1, fd).await.unwrap();

            // Unmounting & dropping the Stage 1 snapshot root before `switch_root` fails closed
            // with `ESTALE` rather than reopening the mutable snapshot name.
            kvfs.umount2(1, "/sysroot/home", 0).await.unwrap();
            drop(reused);
            let _ = snap_fs.close_clean().await;
            assert_eq!(Rc::strong_count(&snap_fs), 1);
            drop(snap_fs);
            assert_eq!(
                pin_ctx.verified_snapshot_for(&vol.0, "boot-snap").err(),
                Some(Errno::ESTALE)
            );
            // Clearing after `switch_root` restores normal Stage 2 snapshot open (`Ok(None)`).
            pin_ctx.clear_verified_snapshot_fs();
            assert!(pin_ctx.verified_snapshot_for(&vol.0, "boot-snap").unwrap().is_none());

            // R7-H13: Signed read-only acquisition from a live writable handle opens an
            // independent `CowFsOpenMode::ReadOnly` pinned view unaffected by post-check
            // uncommitted OR committed writes to the writable parent.
            // Stamp Phase 4 `amutable-v1` + `etc_sha384` (`H19`) on `@home` since this test
            // acquires `@home` directly as a pinned `/sysroot`.
            home_rw.mkdir(&rcred, &hroot, "etc", 0o755).await.unwrap();
            home_rw
                .setxattr(
                    &rcred,
                    &hroot,
                    os_cowfs::XATTR_COWFS_LAYOUT_VERSION,
                    os_cowfs::AMUTABLE_LAYOUT_VERSION.as_bytes(),
                    abi::fs::XattrFlags::empty(),
                )
                .await
                .unwrap();
            let home_etc_sha = compute_cowfs_etc_sha384(home_rw.as_ref()).await.unwrap();
            home_rw
                .setxattr(
                    &rcred,
                    &hroot,
                    os_cowfs::XATTR_COWFS_ETC_SHA384,
                    home_etc_sha.as_bytes(),
                    abi::fs::XattrFlags::empty(),
                )
                .await
                .unwrap();
            rw.commit_tx_group().await.unwrap();
            let pinned_rw_head = rw.current_head();
            let ro_ctx = NativeSysrootPinContext::default();
            ro_ctx.set_expected_pin(Some(pinned_rw_head.root));
            let mounts: CowFsMountList = Rc::new(RefCell::new(Vec::new()));
            let isolated = {
                let _g = ro_ctx.begin_acquire(true);
                open_pinned_ro_subvol_isolated(
                    &hs,
                    &ps,
                    &clk,
                    &rw,
                    &vol.0,
                    "@home",
                    &ro_ctx,
                    &mounts,
                )
                .await
                .unwrap()
            };
            kvfs.mkdirat(1, StartAnchor::Root, "/ro-sysroot", 0o755)
                .await
                .unwrap();
            let ro_mid = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    isolated.backing,
                    Some((isolated.root, isolated.root_in_fs)),
                    "volume:vol-r8-snap",
                    "/ro-sysroot",
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .unwrap();

            // Uncommitted dirty overlay write through live writable parent handle.
            let entry2 = home_rw.lookup(&rcred, &hroot, "marker").await.unwrap();
            let doh = home_rw.open(&rcred, &entry2.handle, &trunc).await.unwrap();
            home_rw
                .write_at(&doh, b"dirty-uncommitted", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&doh).await.unwrap();
            assert!(cowfs_has_dirty_overlay_seam(&rw));
            let rfd1 = kvfs
                .openat(1, StartAnchor::Root, "/ro-sysroot/marker", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut rbuf1 = [0u8; 64];
            let rn1 = kvfs.read(1, rfd1, &mut rbuf1).await.unwrap();
            assert_eq!(&rbuf1[..rn1], b"tampered-home-v2");
            kvfs.close(1, rfd1).await.unwrap();

            // Committed write advancing the volume head in SQLite.
            rw.commit_tx_group().await.unwrap();
            let rfd2 = kvfs
                .openat(1, StartAnchor::Root, "/ro-sysroot/marker", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut rbuf2 = [0u8; 64];
            let rn2 = kvfs.read(1, rfd2, &mut rbuf2).await.unwrap();
            assert_eq!(&rbuf2[..rn2], b"tampered-home-v2");
            kvfs.close(1, rfd2).await.unwrap();

            kns.borrow_mut().detach_subtree(ro_mid).unwrap();
            let open_mounts = std::mem::take(&mut *mounts.borrow_mut());
            for m in open_mounts {
                let _ = m.close_clean().await;
            }
            drop(home_rw);
            rw.close_clean().await.unwrap();
        })
        .await;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase4_classify_sidecar_kind_and_extra_ordering_before_oneshot() {
    assert_eq!(classify_sidecar_kind("10-net.confext.raw"), "confext");
    assert_eq!(classify_sidecar_kind("20-dev.sysext.raw"), "sysext");
    assert_eq!(classify_sidecar_kind("10-net.manifest.json"), "manifest");
    assert_eq!(classify_sidecar_kind("10-net.sig.json"), "signature");
    assert_eq!(
        classify_sidecar_kind("10-net.delegation.json"),
        "delegation"
    );
    assert_eq!(classify_sidecar_kind("root.cred"), "credential");
    assert_eq!(classify_sidecar_kind("rogue.bin"), "extra");

    let dir = std::env::temp_dir().join(format!(
        "os-native-p4-extra-order-{}",
        try_new_uuid_v4().unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async {
        let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let profile = NativeBootProfile::default();

        // 1. Seed initial ESP cleanly.
        let first = resolve_native_stage1_esp_with_policy(
            Rc::clone(&hs),
            Rc::clone(&ps),
            &profile,
            Rc::clone(&clk),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("initial ESP seed");
        first.esp.close_clean().await.unwrap();

        // 2. Write a custom oneshot entry with `os.confext=net os.sysext=dev`, a bogus sidecar
        //    inside `<entry>.extra.d/`, AND a valid `/boot/homed-keys/test-signer.json`.
        let (esp, _ro) = open_or_create_native_esp(
            Rc::clone(&hs),
            Rc::clone(&ps),
            None,
            "3.0.0-os",
            Rc::clone(&clk),
            NativeEspSeed::default(),
            None,
        )
        .await
        .unwrap();
        let entry_id = "custom-oneshot.conf";
        let bls = format!(
            "title Custom Phase4\nversion 3.0.0-os\nlinux {}\ninitrd {}\noptions root=cowfs:UUID=auto ro os.confext=net os.sysext=dev\n",
            abi::boot::BOOT_DEFAULT_KERNEL_PATH,
            abi::boot::BOOT_DEFAULT_INITRD_PATH,
        );
        native_cowfs_write_file(
            &esp,
            &["loader", "entries"],
            entry_id,
            bls.as_bytes(),
            0o644,
        )
        .await
        .unwrap();
        native_cowfs_write_file(&esp, &["loader"], "oneshot", entry_id.as_bytes(), 0o644)
            .await
            .unwrap();
        let extra_dir = format!("{entry_id}.extra.d");
        let extra_h = native_cowfs_ensure_dir(&esp, &["loader", "entries", &extra_dir], 0o755)
            .await
            .unwrap();
        let rcred = Cred::root();
        esp.symlink(&rcred, &extra_h, "evil.confext.raw", "/etc/shadow")
            .await
            .unwrap();
        esp.commit_tx_group().await.unwrap();
        esp.close_clean().await.unwrap();

        // 3. Resolution MUST fail due to symlink sidecar AND `loader/oneshot` MUST STILL EXIST!
        let err = resolve_native_stage1_esp_with_policy(
            Rc::clone(&hs),
            Rc::clone(&ps),
            &profile,
            Rc::clone(&clk),
            None,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("symlink .extra.d/ sidecar must fail closed");
        assert!(err.contains("evil.confext.raw"), "err={err}");

        let (esp2, _ro2) = open_or_create_native_esp(
            Rc::clone(&hs),
            Rc::clone(&ps),
            None,
            "3.0.0-os",
            Rc::clone(&clk),
            NativeEspSeed::default(),
            None,
        )
        .await
        .unwrap();
        let still_there = native_cowfs_read_file(&esp2, &["loader", "oneshot"]).await;
        assert!(
            still_there.is_ok(),
            "loader/oneshot MUST NOT be consumed before .extra.d/ discovery & policy validation!"
        );

        // 4. Replace symlink sidecar with valid `.confext.raw` + `.manifest.json` + `.sig.json` +
        //    `/boot/homed-keys/signer.json`, then resolve cleanly.
        native_cowfs_unlink_file(&esp2, &["loader", "entries", &extra_dir], "evil.confext.raw")
            .await
            .unwrap();
        native_cowfs_write_file(
            &esp2,
            &["loader", "entries", &extra_dir],
            "10-net.confext.raw",
            b"raw-confext-bytes",
            0o644,
        )
        .await
        .unwrap();
        native_cowfs_write_file(
            &esp2,
            &["loader", "entries", &extra_dir],
            "10-net.manifest.json",
            b"{\"kind\":\"confext\"}",
            0o644,
        )
        .await
        .unwrap();
        native_cowfs_write_file(
            &esp2,
            &["loader", "entries", &extra_dir],
            "10-net.sig.json",
            b"{\"sig\":\"ok\"}",
            0o644,
        )
        .await
        .unwrap();
        let dsa_seed = ml_dsa::B32::from([0x11u8; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer_json = serde_json::to_vec(&abi::homed::HomedSignerKey {
            key_id: key_id.clone(),
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some("esp-test".into()),
            revoked: false,
        })
        .unwrap();
        native_cowfs_write_file(&esp2, &["homed-keys"], "signer.json", &signer_json, 0o644)
            .await
            .unwrap();
        esp2.commit_tx_group().await.unwrap();
        esp2.close_clean().await.unwrap();

        let resolved = resolve_native_stage1_esp_with_policy(
            Rc::clone(&hs),
            Rc::clone(&ps),
            &profile,
            Rc::clone(&clk),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("valid sidecar + homed signer resolution");
        assert!(resolved.active.oneshot_used);
        assert_eq!(resolved.locked_policy.confext_selectors, vec!["net"]);
        assert_eq!(resolved.locked_policy.sysext_selectors, vec!["dev"]);
        assert_eq!(resolved.locked_policy.extra_sidecars.len(), 3);
        assert_eq!(resolved.locked_policy.homed_signer_pins.len(), 1);
        assert_eq!(resolved.verified_homed_keys.len(), 1);
        assert!(
            native_cowfs_read_file(&resolved.esp, &["loader", "oneshot"])
                .await
                .is_err(),
            "loader/oneshot must be consumed after policy validation succeeds"
        );

        // 5. Stage verified bytes into immutable RO `/.extra/` MemFs (zero TOCTOU) & reject tamper.
        let extra_mem = crate::ext_ctl::build_verified_stage1_extra_memfs(
            &resolved.verified_sidecars,
            &resolved.locked_policy,
            Box::new(|| (1, 0)),
        )
        .await
        .expect("stage verified /.extra/ memfs");
        let rcred = Cred::root();
        let confext_dir = extra_mem
            .lookup(&rcred, &extra_mem.root(), "confext")
            .await
            .unwrap();
        assert!(
            extra_mem
                .lookup(&rcred, &confext_dir.handle, "10-net.raw")
                .await
                .is_ok()
        );
        assert!(
            extra_mem
                .lookup(&rcred, &confext_dir.handle, "10-net.manifest.json")
                .await
                .is_ok()
        );
        assert!(
            extra_mem
                .lookup(&rcred, &confext_dir.handle, "10-net.sig.json")
                .await
                .is_ok()
        );

        let mut tampered = resolved.verified_sidecars.clone();
        tampered[0].1[0] ^= 0xff;
        assert!(
            crate::ext_ctl::build_verified_stage1_extra_memfs(
                &tampered,
                &resolved.locked_policy,
                Box::new(|| (1, 0)),
            )
            .await
            .is_err(),
            "tampered sidecar bytes must fail SHA-384 re-verification"
        );

        resolved.esp.close_clean().await.unwrap();
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase4_amutable_root_seeding_legacy_cutover_and_dps_roles() {
    let dir = std::env::temp_dir().join(format!(
        "os-native-p4-amutable-{}",
        try_new_uuid_v4().unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async {
        let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let now = now_timespec();

        // 1. Legacy root lacking `trusted.cowfs.layout_version = "amutable-v1"` MUST fail closed.
        let legacy_vid = VolumeId("legacy-root-vol".into());
        CowFs::format_volume(&*hs, &*ps, legacy_vid.clone(), 0, 0, 0o755, now)
            .await
            .unwrap();
        let legacy_fs = CowFs::open(
            Rc::clone(&hs),
            Rc::clone(&ps),
            legacy_vid,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(Rc::clone(&clk)),
        )
        .await
        .unwrap();
        let legacy_err = verify_amutable_root_layout(&legacy_fs, "legacy-root-vol")
            .await
            .expect_err("legacy root without amutable-v1 must fail closed");
        assert!(
            legacy_err.contains("amutable_legacy_etc_reset_required"),
            "unexpected error: {legacy_err}"
        );
        legacy_fs.close_clean().await.unwrap();

        // 2. Seed fresh Amutable root from a synthetic RootTemplate containing legacy `/home/user`.
        let root_uuid = "amutable-root-vol";
        CowFs::format_volume_with_role(
            &*hs,
            &*ps,
            VolumeId(root_uuid.into()),
            0,
            0,
            0o755,
            now,
            None,
            Some("root"),
        )
        .await
        .unwrap();
        let root_fs = Rc::new(
            CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                VolumeId(root_uuid.into()),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(Rc::clone(&clk)),
            )
            .await
            .unwrap(),
        );
        let tpl = Image {
            format: "os-image-v2".into(),
            version: 2,
            kind: os_image::Kind::RootTemplate,
            name: "test-root".into(),
            revision: "1".into(),
            abi: 1,
            features: Vec::new(),
            level: 0,
            provenance: BTreeMap::new(),
            entries: vec![
                os_image::Entry {
                    path: "/".into(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    node: Node::Directory,
                },
                os_image::Entry {
                    path: "/home".into(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    node: Node::Directory,
                },
                os_image::Entry {
                    path: "/home/user".into(),
                    mode: 0o755,
                    uid: 1000,
                    gid: 1000,
                    node: Node::Directory,
                },
            ],
        };
        let blobs = LocalFileBlobStore::new(dir.join("blobs"));
        seed_root_template_cowfs(&root_fs, &tpl, &blobs, root_uuid)
            .await
            .expect("seed amutable root");
        verify_amutable_root_layout(&root_fs, root_uuid)
            .await
            .expect("seeded root must pass amutable layout check");
        assert_eq!(root_fs.volume_role().await.unwrap().as_deref(), Some("root"));
        assert!(root_fs.etc_sha384().await.unwrap().is_some());
        assert!(root_fs.has_subvol("@var"));
        assert!(root_fs.has_subvol("@home"));
        assert!(root_fs.has_subvol("@root"));

        let passwd = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["etc", "passwd"])
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(passwd.contains("root:x:0:0:"));
        assert!(!passwd.contains("user:x:1000:"));
        let shadow = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["etc", "shadow"])
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(shadow.contains("root::0:0:99999:7:::"));
        let etc_os = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["etc", "os-release"])
                .await
                .unwrap(),
        )
        .unwrap();
        let usr_os = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["usr", "lib", "os-release"])
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(etc_os, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE);
        assert_eq!(usr_os, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE);
        // Legacy `/home/user` MUST NOT be seeded.
        let rcred = Cred::root();
        let home_h = root_fs
            .lookup(&rcred, &root_fs.root(), "home")
            .await
            .unwrap()
            .handle;
        assert!(root_fs.lookup(&rcred, &home_h, "user").await.is_err());
        root_fs.close_clean().await.unwrap();

        // 3. DPS volume-role discovery (`var`, `home`, `usr`), overrides, and duplicate fail-closed.
        for (vol, role) in [
            ("dps-var-1", "var"),
            ("dps-home-1", "home"),
            ("dps-usr-1", "usr"),
        ] {
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                VolumeId(vol.into()),
                0,
                0,
                0o755,
                now,
                None,
                Some(role),
            )
            .await
            .unwrap();
        }
        let discovered = discover_native_dps_roles(
            &hs,
            &ps,
            &clk,
            Some(root_uuid),
            &BTreeSet::new(),
        )
        .await
        .expect("DPS discovery");
        assert_eq!(
            discovered.get(&abi::volume::VolumeRole::Var).map(String::as_str),
            Some("dps-var-1")
        );
        assert_eq!(
            discovered.get(&abi::volume::VolumeRole::Home).map(String::as_str),
            Some("dps-home-1")
        );
        assert_eq!(
            discovered.get(&abi::volume::VolumeRole::Usr).map(String::as_str),
            Some("dps-usr-1")
        );

        let mut overridden = BTreeSet::new();
        overridden.insert(abi::volume::VolumeRole::Var);
        let skipped = discover_native_dps_roles(&hs, &ps, &clk, Some(root_uuid), &overridden)
            .await
            .expect("DPS with override");
        assert!(!skipped.contains_key(&abi::volume::VolumeRole::Var));

        // Duplicate `var` role MUST fail closed!
        CowFs::format_volume_with_role(
            &*hs,
            &*ps,
            VolumeId("dps-var-2".into()),
            0,
            0,
            0o755,
            now,
            None,
            Some("var"),
        )
        .await
        .unwrap();
        let dup_err = discover_native_dps_roles(&hs, &ps, &clk, Some(root_uuid), &BTreeSet::new())
            .await
            .expect_err("duplicate DPS role must fail closed");
        assert!(dup_err.contains("duplicate"), "dup_err={dup_err}");
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase4_root_bootstrap_auth_homed_ctl_and_ext_ctl_parity() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async {
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let t = now_timespec();
            (t.sec, t.nsec)
        });
        let root_mem = Rc::new(MemFs::new(
            FsId("mem:p4-test".into()),
            50,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let mut rcred = Cred::root();
        rcred.umask = 0;
        for d in ["etc", "dev", "home", "run", "usr", "opt"] {
            root_mem.mkdir(&rcred, &root_mem.root(), d, 0o755).await.unwrap();
        }
        let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
        let vfs = Vfs::boot(
            "p4-test",
            Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
            "tmpfs",
            factory,
        )
        .await
        .unwrap();

        // Seed root-only `/etc/{passwd,group,shadow,os-release}` and `/dev` (`ext-ctl`, `homed-ctl`).
        write_file_on_vfs(&vfs, "/etc/passwd", AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(), 0o644)
            .await
            .unwrap();
        write_file_on_vfs(&vfs, "/etc/group", AMUTABLE_ROOT_ONLY_GROUP.as_bytes(), 0o644)
            .await
            .unwrap();
        write_file_on_vfs(&vfs, "/etc/shadow", AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(), 0o600)
            .await
            .unwrap();
        write_file_on_vfs(
            &vfs,
            "/etc/os-release",
            crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
            0o644,
        )
        .await
        .unwrap();

        #[allow(clippy::arc_with_non_send_sync)]
        let dm_reg = Arc::new(DmCryptRegistry::new());
        let (_overlay, tun_sink) =
            NativeOverlayRuntime::new(NativeOverlayConfig::default(), WakeBus::new());
        let dev_backend = build_native_dev_backend_with_vblk_and_dm(
            LoopRegistry::new(),
            GuiDeviceRegistry::new(
                Rc::new(HeadlessHostAdapter::default()),
                Rc::new(Cell::new(None)),
            ),
            Rc::new(VblkRegistry::new()),
            Rc::new(TunRegistry::new(tun_sink, Rc::new(Cell::new(None)))),
            Arc::clone(&dm_reg),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:p4".into()),
            51,
            Box::new(|| (1, 0)),
            dev_backend,
        ));
        let _ = dev_fs.register_dm_devices();
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &rcred,
            Rc::new(MountBacking::new(
                Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        // 1. Passwordless root local bootstrap auth succeeds for empty password, rejects bogus password.
        let snap = VfsAccountFs::load(&vfs, &[]).await.unwrap();
        let root_id =
            crate::homed_seam::authenticate_local_bootstrap_at(&snap, "root", "", now_secs())
                .expect("passwordless root local bootstrap must succeed");
        assert_eq!(root_id.id, 0);
        assert!(
            crate::homed_seam::authenticate_local_bootstrap_at(&snap, "root", "wrong", now_secs())
                .is_err(),
            "passwordless root must reject non-empty password"
        );

        // 2. `/dev/ext-ctl` security gates (O_PATH -> EBADF, RO merge -> EBADF, non-root -> EPERM,
        //    STATUS -> immutable host os-release).
        let mut ext_ctl = crate::ext_ctl::NativeExtController::default();
        let ext_ro_fd = vfs
            .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDONLY, 0)
            .await
            .unwrap();
        let status_val = ext_ctl
            .handle_ioctl(
                &vfs,
                1,
                ext_ro_fd,
                abi::ext_ctl::EXT_IOC_STATUS,
                json!({ "class": "confext" }),
                None,
                Rc::clone(&clk),
                false,
                &[],
                &[],
                now_secs(),
            )
            .await
            .expect("EXT_IOC_STATUS on RO /dev/ext-ctl");
        assert_eq!(status_val["host_os_release"]["id"], "os");
        assert_eq!(status_val["host_os_release"]["version_id"], "3");
        let ro_merge_err = ext_ctl
            .handle_ioctl(
                &vfs,
                1,
                ext_ro_fd,
                abi::ext_ctl::EXT_IOC_MERGE,
                json!({ "class": "confext" }),
                None,
                Rc::clone(&clk),
                false,
                &[],
                &[],
                now_secs(),
            )
            .await
            .expect_err("EXT_IOC_MERGE on RO fd must fail EBADF");
        assert_eq!(ro_merge_err.errno, Errno::EBADF);
        vfs.close(1, ext_ro_fd).await.unwrap();

        let ext_path_fd = vfs
            .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_PATH, 0)
            .await
            .unwrap();
        assert_eq!(
            ext_ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    ext_path_fd,
                    abi::ext_ctl::EXT_IOC_STATUS,
                    json!({ "class": "confext" }),
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &[],
                    now_secs(),
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EBADF
        );
        vfs.close(1, ext_path_fd).await.unwrap();

        // Spawn unprivileged PID 2 (uid 60001) and verify non-root RW `/dev/ext-ctl` MERGE -> EPERM.
        let pid2_cred = Cred {
            identity: Identity {
                id: 60001,
                group: 60001,
                groups: BTreeSet::from([60001]),
            },
            umask: 0o022,
            token: None,
        };
        vfs.fork_process(1, 2, 0).unwrap();
        vfs.set_cred(2, pid2_cred).unwrap();
        let ext_rw_root = vfs
            .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
            .await
            .unwrap();
        let ext_file = vfs.get_file(1, ext_rw_root).unwrap();
        let ext_rw_p2 = vfs.insert_file(2, ext_file, false).unwrap();
        assert_eq!(
            ext_ctl
                .handle_ioctl(
                    &vfs,
                    2,
                    ext_rw_p2,
                    abi::ext_ctl::EXT_IOC_MERGE,
                    json!({ "class": "confext" }),
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &[],
                    now_secs(),
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        vfs.close(2, ext_rw_p2).await.unwrap();
        vfs.close(1, ext_rw_root).await.unwrap();

        // 3. `/dev/homed-ctl` full LUKS2 + RW DmCryptBlockBacking CowFs + userdb roundtrip!
        let mut homed_ctl = crate::homed_ctl::NativeHomedController::default();
        let dsa_seed = ml_dsa::B32::from([0x22u8; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer = abi::homed::HomedSignerKey {
            key_id: key_id.clone(),
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some("local-test".into()),
            revoked: false,
        };
        homed_ctl.signers.add_signer_key(&signer).unwrap();

        let pw_salt = [0x42u8; 16];
        let kdf = os_luks2::kdf::KdfParams::Argon2id {
            time: 1,
            memory_kib: 47_104,
            cpus: 1,
        };
        let dk = os_luks2::kdf::derive_key(
            b"correct-horse-battery",
            &pw_salt,
            &kdf,
            32,
            &os_luks2::kdf::KdfLimits::default(),
        )
        .unwrap();
        let salt_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, pw_salt);
        let dk_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, &dk);
        let phc = format!("$argon2id$v=19$m=47104,t=1,p=1${salt_b64}${dk_b64}");
        let priv_sec = abi::homed::HomedPrivileged {
            hashed_password: vec![phc],
        };
        let priv_hash = crate::homed_seam::compute_privileged_hash_sha384(&priv_sec).unwrap();
        let record = abi::homed::HomedRecord {
            format: abi::homed::HOMED_RECORD_FORMAT.into(),
            version: abi::homed::HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid: 60001,
            gid: 60001,
            real_name: "Alice".into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: vec!["wheel".into()],
            environment: Vec::new(),
            storage: abi::homed::HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "11111111-2222-4333-8444-555555555555".into(),
                luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            quota_bytes: None,
            pqc_pubkey_b64: None,
            privileged_hash_sha384: priv_hash,
            revision: 1,
            last_change_usec: 1_700_000_000_000_000,
        };
        let transcript = abi::homed::encode_homed_record_transcript(&record).unwrap();
        let sig_bytes = sk
            .expanded_key()
            .sign_deterministic(
                &transcript,
                abi::homed::SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            )
            .unwrap()
            .encode()
            .to_vec();
        let signed = abi::homed::SignedHomedRecord {
            record,
            privileged: Some(priv_sec),
            signature: abi::homed::HomedSignature {
                alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: key_id,
                sig_b64: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &sig_bytes,
                ),
            },
        };

        let homed_rw = vfs
            .openat(1, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
            .await
            .unwrap();
        let create_resp = homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                1,
                homed_rw,
                abi::homed::HOMED_IOC_CREATE,
                json!({
                    "signed_record": signed,
                    "passphrase": "correct-horse-battery",
                    "activate": true,
                }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("HOMED_IOC_CREATE");
        assert_eq!(create_resp["user"]["user_name"], "alice");
        assert_eq!(create_resp["user"]["uid"], 60001);

        // Verify atomic `/run/systemd/userdb/passwd` projection has NO password hash!
        let userdb_pw = String::from_utf8(
            read_vfs_file_as_root(&vfs, abi::homed::HOMED_USERDB_PASSWD)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(userdb_pw.contains("alice:x:60001:60001:"));
        assert!(!userdb_pw.contains("$argon2id$"));

        // Write a persistent file inside encrypted `/home/alice` (RW DmCryptBlockBacking CowFs!).
        write_file_on_vfs(&vfs, "/home/alice/hello.txt", b"homed-encrypted-ok", 0o600)
            .await
            .unwrap();

        // Self-only INSPECT: PID 2 (uid 60001) succeeds; PID 3 (uid 60002) gets EPERM!
        let homed_ro_p2 = vfs
            .openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDONLY, 0)
            .await
            .unwrap();
        let insp = homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                2,
                homed_ro_p2,
                abi::homed::HOMED_IOC_INSPECT,
                json!({ "user_name": "alice" }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("self INSPECT must succeed");
        assert_eq!(insp["record"]["user_name"], "alice");
        vfs.close(2, homed_ro_p2).await.unwrap();

        vfs.fork_process(1, 3, 0).unwrap();
        vfs.set_cred(
            3,
            Cred {
                identity: Identity {
                    id: 60002,
                    group: 60002,
                    groups: BTreeSet::from([60002]),
                },
                umask: 0o022,
                token: None,
            },
        )
        .unwrap();
        let homed_ro_p3 = vfs
            .openat(3, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDONLY, 0)
            .await
            .unwrap();
        assert_eq!(
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    3,
                    homed_ro_p3,
                    abi::homed::HOMED_IOC_INSPECT,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        vfs.close(3, homed_ro_p3).await.unwrap();

        // DEACTIVATE rejects EBUSY while live process exists, then succeeds once idle.
        assert_eq!(
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_DEACTIVATE,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |uid| uid == 60001,
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                1,
                homed_rw,
                abi::homed::HOMED_IOC_DEACTIVATE,
                json!({ "user_name": "alice" }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("HOMED_IOC_DEACTIVATE");

        // ACTIVATE fails with wrong passphrase, then unlocks & recovers `hello.txt`!
        assert_eq!(
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ACTIVATE,
                    json!({
                        "user_name": "alice",
                        "passphrase": "wrong-password",
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                1,
                homed_rw,
                abi::homed::HOMED_IOC_ACTIVATE,
                json!({
                    "user_name": "alice",
                    "passphrase": "correct-horse-battery",
                }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("HOMED_IOC_ACTIVATE");
        let recovered = read_vfs_file_as_root(&vfs, "/home/alice/hello.txt")
            .await
            .expect("read encrypted hello.txt after reactivate");
        assert_eq!(recovered, b"homed-encrypted-ok");

        homed_ctl.commit_and_close_all(&dm_reg).await;
        vfs.close(1, homed_rw).await.unwrap();
    }));
}

#[cfg(test)]
mod phase4_r2_tests {
    use super::*;
    use os_cowfs::{CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec};
    use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "os-native-p4-r2-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn build_minimal_actor(
        dir: &std::path::Path,
        root_backing: Rc<MountBacking>,
        dev_fs_opt: Option<Rc<DevTmpFs<crate::dev_backend::NativeDevBackend>>>,
    ) -> (KernelActor, Rc<NativeSqliteHeadStore>, Rc<NativePackStore>) {
        let hs = Rc::new(NativeSqliteHeadStore::open(dir).unwrap());
        let ps = Rc::new(NativePackStore::open(dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let t = now_timespec();
            (t.sec, t.nsec)
        });
        let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
        let vfs = Vfs::boot("p4-r2", root_backing, "tmpfs", factory)
            .await
            .unwrap();

        let wake = WakeBus::new();
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
        let hook_tx = cmd_tx.clone();
        let hangup_tx = cmd_tx.clone();
        let ptys = PtyTable::new(
            Arc::new(move |pgrp, signal| {
                let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
            }),
            Arc::new(move |number, pgrp, sid| {
                let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
            }),
        );
        let loop_reg = LoopRegistry::new();
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let (overlay, tun_sink) =
            NativeOverlayRuntime::new(NativeOverlayConfig::default(), Arc::clone(&wake));
        let dev_fs = match dev_fs_opt {
            Some(d) => d,
            None => {
                let gui_reg = GuiDeviceRegistry::new(
                    Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
                    Rc::clone(&gui_caller),
                );
                let tun_reg = Rc::new(TunRegistry::with_policy(
                    tun_sink,
                    Rc::clone(&gui_caller),
                    TunPolicy {
                        allow_root_open: false,
                    },
                ));
                let dev_backend = crate::dev_backend::build_native_dev_backend(
                    loop_reg.clone(),
                    gui_reg,
                    Rc::clone(&tun_reg),
                );
                Rc::new(DevTmpFs::new(
                    FsId("devtmpfs:p4-r2".into()),
                    53,
                    Box::new(|| (1, 0)),
                    dev_backend,
                ))
            }
        };
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let tun_reg = Rc::clone(&dev_fs.backend().registry);
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: "p4-r2".into(),
                host: HOST_LABEL.into(),
            },
            1,
        )));
        proc_table.borrow_mut().boot_init(HOST_LABEL, 1).unwrap();

        let actor = KernelActor {
            instance_id: "p4-r2".into(),
            state_dir: dir.to_path_buf(),
            release: None,
            boot_profile: NativeBootProfile::default(),
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store: Rc::clone(&hs),
            pack_store: Rc::clone(&ps),
            cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
            #[cfg(test)]
            fail_detached_dm_close_clean: Cell::new(None),
            root_cowfs: Rc::new(RefCell::new(None)),
            root_volume_uuid: Rc::new(RefCell::new(None)),
            sysroot_pin_ctx: NativeSysrootPinContext::default(),
            ext: crate::ext_ctl::NativeExtController::default(),
            homed: crate::homed_ctl::NativeHomedController::default(),
            boot_ctl: crate::boot_ctl::NativeBootCtlController::new(dir.to_path_buf()),
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: false,
            boot_volatile_mode: false,
            stage1_extra_fs: None,
            dev_fs,
            dev_pts: Rc::new(DevPtsFs::new(
                FsId("devpts:p4-r2".into()),
                54,
                Box::new(|| (1, 0)),
                DefaultDeviceBackend,
            )),
            vblk: Rc::new(VblkRegistry::new()),
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::default(),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384: None,
            init_pids: HashSet::new(),
            init_sha384: None,
            kubelet_pids: HashSet::new(),
            kubelet_sha384: None,
            netd_pids: HashSet::new(),
            netd_sha384: None,
            trusted_gui_digests: HashMap::new(),
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls: HashMap::new(),
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock: clk,
            closed: false,
        };
        (actor, hs, ps)
    }

    fn make_argon2id_phc(password: &str, salt: [u8; 16]) -> String {
        let kdf = os_luks2::kdf::KdfParams::Argon2id {
            time: 1,
            memory_kib: 47_104,
            cpus: 1,
        };
        let dk = os_luks2::kdf::derive_key(
            password.as_bytes(),
            &salt,
            &kdf,
            32,
            &os_luks2::kdf::KdfLimits::default(),
        )
        .unwrap();
        let salt_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, salt);
        let dk_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, &dk);
        format!("$argon2id$v=19$m=47104,t=1,p=1${salt_b64}${dk_b64}")
    }

    fn make_homed_signer(
        seed_byte: u8,
        revoked: bool,
    ) -> (
        ml_dsa::SigningKey<ml_dsa::MlDsa87>,
        abi::homed::HomedSignerKey,
    ) {
        let dsa_seed = ml_dsa::B32::from([seed_byte; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer = abi::homed::HomedSignerKey {
            key_id,
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some(format!("signer-{seed_byte}")),
            revoked,
        };
        (sk, signer)
    }

    fn sign_homed_record(
        sk: &ml_dsa::SigningKey<ml_dsa::MlDsa87>,
        key_id: &str,
        record: abi::homed::HomedRecord,
        privileged: Option<abi::homed::HomedPrivileged>,
    ) -> abi::homed::SignedHomedRecord {
        let transcript = abi::homed::encode_homed_record_transcript(&record).unwrap();
        let sig_bytes = sk
            .expanded_key()
            .sign_deterministic(
                &transcript,
                abi::homed::SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            )
            .unwrap()
            .encode()
            .to_vec();
        abi::homed::SignedHomedRecord {
            record,
            privileged,
            signature: abi::homed::HomedSignature {
                alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: key_id.to_string(),
                sig_b64: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &sig_bytes,
                ),
            },
        }
    }

    fn make_alice_record(
        revision: u64,
        real_name: &str,
        uid: u32,
        member_of: Vec<&str>,
        shell: &str,
        phc: String,
    ) -> (abi::homed::HomedRecord, abi::homed::HomedPrivileged) {
        let priv_sec = abi::homed::HomedPrivileged {
            hashed_password: vec![phc],
        };
        let priv_hash = crate::homed_seam::compute_privileged_hash_sha384(&priv_sec).unwrap();
        let record = abi::homed::HomedRecord {
            format: abi::homed::HOMED_RECORD_FORMAT.into(),
            version: abi::homed::HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid,
            gid: 60001,
            real_name: real_name.into(),
            home_directory: "/home/alice".into(),
            shell: shell.into(),
            member_of: member_of.into_iter().map(String::from).collect(),
            environment: Vec::new(),
            storage: abi::homed::HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "11111111-2222-4333-8444-555555555555".into(),
                luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            quota_bytes: None,
            pqc_pubkey_b64: None,
            privileged_hash_sha384: priv_hash,
            revision,
            last_change_usec: 1_700_000_000_000_000 + revision,
        };
        (record, priv_sec)
    }

    #[test]
    fn phase4_r2_b1_b5_login_bootstrap_gate_and_open_stat() {
        let dir = unique_test_dir("b1-b5");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:b1-b5".into()),
                701,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "dev", "run"] {
                root_mem.mkdir(&rcred, &root_mem.root(), d, 0o755).await.unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;

            // Mount `/dev` with `ext-ctl` and `homed-ctl`.
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            write_file_on_vfs(&actor.vfs, "/etc/passwd", AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(), 0o644)
                .await
                .unwrap();
            write_file_on_vfs(&actor.vfs, "/etc/group", AMUTABLE_ROOT_ONLY_GROUP.as_bytes(), 0o644)
                .await
                .unwrap();
            write_file_on_vfs(&actor.vfs, "/etc/shadow", AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(), 0o600)
                .await
                .unwrap();

            let guest_fds = BTreeMap::new();
            let mut opened = HashMap::new();

            // B1.1: Unprivileged PID 2 (`uid 60001`) calling passwordless root Login MUST fail EACCES!
            actor.vfs.fork_process(1, 2, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    2,
                    Cred {
                        identity: Identity {
                            id: 60001,
                            group: 60001,
                            groups: BTreeSet::from([60001]),
                        },
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();
            let unpriv_res = actor
                .eval_single_call(
                    2,
                    0,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: false,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result();
            assert_eq!(unpriv_res.unwrap_err().errno, Errno::EACCES);
            assert_eq!(actor.vfs.process_cred(2).unwrap().identity.id, 60001);

            // B1.2: Unprivileged PID 2 with `force: true` MUST fail EPERM!
            let force_unpriv = actor
                .eval_single_call(
                    2,
                    1,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: true,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result();
            assert_eq!(force_unpriv.unwrap_err().errno, Errno::EPERM);

            // B1.3: Container / unshared mount-ns PID 3 (`CLONE_NEWNS`, even `uid 0`) MUST fail EACCES!
            actor
                .vfs
                .fork_process(1, 3, abi::unshare_flags::CLONE_NEWNS)
                .unwrap();
            let container_res = actor
                .eval_single_call(
                    3,
                    2,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: false,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result();
            assert_eq!(container_res.unwrap_err().errno, Errno::EACCES);

            // B1.4: Host-namespace `uid 0` PID 1 passwordless root bootstrap succeeds!
            let host_root_res = actor
                .eval_single_call(
                    1,
                    3,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: false,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result()
                .expect("host uid 0 local bootstrap must succeed");
            assert_eq!(host_root_res["uid"], 0);

            // B5.1: `Call::Open` on `/dev/ext-ctl` includes `stat` with `S_IFCHR` + `rdev == "ext-ctl"`.
            let open_ext = actor
                .eval_single_call(
                    1,
                    10,
                    Call::Open {
                        path: "/dev/ext-ctl".into(),
                        flags: abi::O_RDONLY,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result()
                .expect("Call::Open /dev/ext-ctl");
            let ext_st: abi::Stat = serde_json::from_value(open_ext["stat"].clone())
                .expect("Call::Open response must contain abi::Stat under 'stat'");
            assert_eq!(ext_st.mode & abi::S_IFMT, abi::S_IFCHR);
            assert_eq!(ext_st.rdev.as_deref(), Some(crate::ext_ctl::EXT_CTL_RDEV));
            let ext_kfd = opened.remove(&10).unwrap();
            actor.vfs.close(1, ext_kfd).await.unwrap();

            // B5.2: `Call::OpenAt` on `/dev/homed-ctl` includes `stat` with `S_IFCHR` + `rdev == "homed-ctl"`.
            let openat_homed = actor
                .eval_single_call(
                    1,
                    11,
                    Call::OpenAt {
                        dirfd: FdRef::Fd(abi::OS_FD_ROOT as u32),
                        path: "/dev/homed-ctl".into(),
                        flags: abi::O_RDONLY,
                        mode: 0,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result()
                .expect("Call::OpenAt /dev/homed-ctl");
            let homed_st: abi::Stat = serde_json::from_value(openat_homed["stat"].clone())
                .expect("Call::OpenAt response must contain abi::Stat under 'stat'");
            assert_eq!(homed_st.mode & abi::S_IFMT, abi::S_IFCHR);
            assert_eq!(homed_st.rdev.as_deref(), Some(crate::homed_ctl::HOMED_CTL_RDEV));
            let homed_kfd = opened.remove(&11).unwrap();
            actor.vfs.close(1, homed_kfd).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_r2_b2_b3_b4_h4_h6_homed_luks2_integrity_self_passwd_export_import_enroll() {
        let dir = unique_test_dir("homed-r2");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
            let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
                let t = now_timespec();
                (t.sec, t.nsec)
            });
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:homed-r2".into()),
                711,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "dev", "home", "run", "tmp"] {
                root_mem.mkdir(&rcred, &root_mem.root(), d, 0o755).await.unwrap();
            }
            let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
            let vfs = Vfs::boot(
                "homed-r2",
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let (_overlay, tun_sink) =
                NativeOverlayRuntime::new(NativeOverlayConfig::default(), WakeBus::new());
            let dev_backend = build_native_dev_backend_with_vblk_and_dm(
                LoopRegistry::new(),
                GuiDeviceRegistry::new(
                    Rc::new(HeadlessHostAdapter::default()),
                    Rc::new(Cell::new(None)),
                ),
                Rc::new(VblkRegistry::new()),
                Rc::new(TunRegistry::new(tun_sink, Rc::new(Cell::new(None)))),
                Arc::clone(&dm_reg),
            );
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs:homed-r2".into()),
                712,
                Box::new(|| (1, 0)),
                dev_backend,
            ));
            let _ = dev_fs.register_dm_devices();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &rcred,
                Rc::new(MountBacking::new(
                    Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                    FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            // R2-H2: `/dev/homed-ctl` is `0o644` (`DevTmpFs` default) and `HOMED_IOC_PASSWD` is
            // strictly `uid == 0`.
            let dev_st = vfs
                .statat(1, StartAnchor::Root, "/dev/homed-ctl", false)
                .await
                .unwrap();
            assert_eq!(dev_st.mode & 0o777, 0o644);

            let mut homed_ctl = crate::homed_ctl::NativeHomedController::default();
            let (sk, signer1) = make_homed_signer(0x31, false);
            homed_ctl.signers.add_signer_key(&signer1).unwrap();

            let homed_rw = vfs
                .openat(1, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // B2: `HOMED_IOC_CREATE` rejects passphrase mismatching `privileged.hashed_password`!
            let pw1 = "alpha-passphrase-1";
            let phc1 = make_argon2id_phc(pw1, [0x11u8; 16]);
            let (rec1, priv1) = make_alice_record(1, "Alice One", 60001, vec!["wheel"], "/bin/sh", phc1.clone());
            let signed1 = sign_homed_record(&sk, &signer1.key_id, rec1, Some(priv1));
            let bad_create = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_CREATE,
                    json!({
                        "signed_record": signed1,
                        "passphrase": "wrong-initial-passphrase",
                        "activate": true,
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect_err("CREATE must reject passphrase != PHC hash");
            assert_eq!(bad_create.errno, Errno::EACCES);

            // Valid `HOMED_IOC_CREATE` succeeds & mounts `16 MiB` LUKS2 `.home` (data_offset = 1 MiB).
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_CREATE,
                    json!({
                        "signed_record": signed1,
                        "passphrase": pw1,
                        "activate": true,
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_CREATE");

            // Write 64 KiB of non-trivial payload into encrypted CowFS (stored at offset >= 1 MiB!).
            let payload: Vec<u8> = (0u32..16384).flat_map(|i| i.to_le_bytes()).collect();
            write_file_on_vfs(&vfs, "/home/alice/big.bin", &payload, 0o600)
                .await
                .unwrap();

            // B2: `HOMED_IOC_UPDATE` rejects rollback (`rev 1`), immutable `uid` change, and bad `privileged_hash_sha384`.
            let (bad_uid_rec, _) = make_alice_record(2, "Alice BadUid", 60099, vec!["wheel"], "/bin/sh", phc1.clone());
            let bad_uid_signed = sign_homed_record(&sk, &signer1.key_id, bad_uid_rec, None);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": bad_uid_signed }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            let (bad_hash_rec, _) = make_alice_record(
                2,
                "Alice BadHash",
                60001,
                vec!["wheel"],
                "/bin/sh",
                make_argon2id_phc("different-secret", [0x22u8; 16]),
            );
            let bad_hash_signed = sign_homed_record(&sk, &signer1.key_id, bad_hash_rec, None);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": bad_hash_signed }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );

            // B3 + B2: Valid `HOMED_IOC_UPDATE` (rev 2) updates ONLY dual-header window (`<= 131_072` B),
            // leaving live encrypted CowFS payload at >= 1 MiB 100% intact!
            let (rec2, _) = make_alice_record(2, "Alice Two", 60001, vec!["wheel"], "/bin/sh", phc1.clone());
            let signed2 = sign_homed_record(&sk, &signer1.key_id, rec2, None);
            let upd = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_UPDATE,
                    json!({ "signed_record": signed2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_UPDATE rev 2");
            assert_eq!(upd["user"]["revision"], 2);
            assert_eq!(upd["user"]["real_name"], "Alice Two");
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload
            );
            // Rollback (re-sending rev 2) MUST fail EACCES!
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": signed2 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            // R2-H2 + R2-B2: Non-root `HOMED_IOC_PASSWD` is strictly rejected (`EACCES` on O_RDWR
            // open against `0o644` `/dev/homed-ctl`, `EBADF` on `O_RDONLY`, AND `EPERM` even if a
            // non-root caller holds an `O_RDWR` descriptor); root (`uid == 0`) 3-phase rotation
            // succeeds, revokes sudo for uid 60001, and preserves CowFS payload!
            vfs.fork_process(1, 2, 0).unwrap();
            vfs.set_cred(
                2,
                Cred {
                    identity: Identity {
                        id: 60001,
                        group: 60001,
                        groups: BTreeSet::from([60001]),
                    },
                    umask: 0o022,
                    token: None,
                },
            )
            .unwrap();

            let pw2 = "beta-passphrase-2";
            let phc2 = make_argon2id_phc(pw2, [0x33u8; 16]);
            let (rec3_ok, priv3_ok) = make_alice_record(
                3,
                "Alice Two",
                60001,
                vec!["wheel"],
                "/bin/sh",
                phc2.clone(),
            );
            let signed3_ok = sign_homed_record(&sk, &signer1.key_id, rec3_ok, Some(priv3_ok));

            // Non-root cannot open `0o644` `/dev/homed-ctl` with `O_RDWR` -> EACCES.
            assert_eq!(
                vfs.openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );

            // Non-root `HOMED_IOC_PASSWD` on O_RDONLY fd -> EBADF.
            let p2_ro = vfs
                .openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        2,
                        p2_ro,
                        abi::homed::HOMED_IOC_PASSWD,
                        json!({
                            "user_name": "alice",
                            "old_passphrase": pw1,
                            "new_passphrase": pw2,
                            "signed_record": signed3_ok,
                        }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            vfs.close(2, p2_ro).await.unwrap();

            // Even if `/dev/homed-ctl` is temporarily widened to `0o666` so uid 60001 acquires an
            // `O_RDWR` fd, `HOMED_IOC_PASSWD` MUST still return `EPERM` (`R2-H2`).
            vfs.setattrat(
                1,
                StartAnchor::Root,
                "/dev/homed-ctl",
                &SetAttr {
                    mode: Some(0o666),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .unwrap();
            let p2_rw = vfs
                .openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        2,
                        p2_rw,
                        abi::homed::HOMED_IOC_PASSWD,
                        json!({
                            "user_name": "alice",
                            "old_passphrase": pw1,
                            "new_passphrase": pw2,
                            "signed_record": signed3_ok,
                        }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            vfs.close(2, p2_rw).await.unwrap();
            vfs.setattrat(
                1,
                StartAnchor::Root,
                "/dev/homed-ctl",
                &SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .unwrap();

            // Root (`uid == 0`) 3-phase `HOMED_IOC_PASSWD` succeeds, revokes sudo for uid 60001,
            // and preserves CowFS payload (`R2-B2` / `R2-H2`)!
            let revoked_uid = Rc::new(Cell::new(None));
            let rev_cb = Rc::clone(&revoked_uid);
            let pw_resp = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_PASSWD,
                    json!({
                        "user_name": "alice",
                        "old_passphrase": pw1,
                        "new_passphrase": pw2,
                        "signed_record": signed3_ok,
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    move |uid| rev_cb.set(Some(uid)),
                )
                .await
                .expect("root HOMED_IOC_PASSWD must succeed");
            assert_eq!(pw_resp["revision"], 3);
            assert_eq!(revoked_uid.get(), Some(60001));
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload
            );

            // Deactivate `alice` -> `HOMED_IOC_UPDATE` on inactive user MUST return EBUSY (`B2`).
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_DEACTIVATE,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("deactivate alice");
            let (rec4, _) = make_alice_record(4, "Alice Four", 60001, vec!["wheel"], "/bin/sh", phc2.clone());
            let signed4 = sign_homed_record(&sk, &signer1.key_id, rec4, None);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": signed4 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBUSY
            );

            // B3 verification: Old passphrase fails `EACCES`; new passphrase unlocks & 64 KiB payload is 100% intact!
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ACTIVATE,
                        json!({ "user_name": "alice", "passphrase": pw1 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ACTIVATE,
                    json!({ "user_name": "alice", "passphrase": pw2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("reactivate with new password after UPDATE + PASSWD");
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload,
                "B3: CowFS payload starting at data_offset=1MiB MUST NOT be corrupted by UPDATE/PASSWD!"
            );

            // H6: Atomic `HOMED_IOC_EXPORT` + validated `HOMED_IOC_IMPORT` (`NOREPLACE`, alignment, roundtrip).
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_DEACTIVATE,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap();
            let exp_resp = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_EXPORT,
                    json!({ "user_name": "alice", "dest_path": "/tmp/alice-export.home" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_EXPORT");
            assert_eq!(exp_resp["bytes_written"], 16 * 1024 * 1024);

            // Import with `overwrite: false` onto existing `/home/alice.home` -> `EEXIST` (`NOREPLACE`).
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_IMPORT,
                        json!({
                            "src_path": "/tmp/alice-export.home",
                            "overwrite": false,
                        }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EEXIST
            );
            // Import of unaligned corrupt file -> `EINVAL`.
            write_file_on_vfs(&vfs, "/tmp/bad.home", b"not-aligned", 0o600)
                .await
                .unwrap();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_IMPORT,
                        json!({ "src_path": "/tmp/bad.home", "overwrite": true }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
            // Remove + re-import exported image + activate -> payload STILL intact!
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_REMOVE,
                    json!({ "user_name": "alice", "purge_storage": true }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap();
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_IMPORT,
                    json!({ "src_path": "/tmp/alice-export.home", "overwrite": false }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_IMPORT valid exported image");
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ACTIVATE,
                    json!({ "user_name": "alice", "passphrase": pw2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("activate re-imported alice");
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload
            );

            // H4: `HOMED_IOC_ENROLL_SIGNER` rejects volatile mode (`EROFS`), RO ESP (`EROFS`),
            // and cap overflow (`ENOSPC`) WITHOUT mutating in-memory `self.signers`!
            let (_, signer2) = make_homed_signer(0x44, false);
            let before_count = homed_ctl.signers.len();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ENROLL_SIGNER,
                        json!({ "signer": signer2 }),
                        Rc::clone(&clk),
                        true, // volatile_mode = true!
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EROFS
            );
            assert_eq!(homed_ctl.signers.len(), before_count);

            // Attach a ReadOnly CowFs ESP -> `EROFS` without mutating `signers`.
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let (esp_rw, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            esp_rw.close_clean().await.unwrap();
            let (esp_ro, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                true,
            )
            .await
            .unwrap();
            assert!(esp_ro.is_read_only());
            homed_ctl.esp_fs = Some(Rc::clone(&esp_ro));
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ENROLL_SIGNER,
                        json!({ "signer": signer2 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EROFS
            );
            assert_eq!(homed_ctl.signers.len(), before_count);
            esp_ro.close_clean().await.unwrap();

            // Attach RW CowFs ESP -> commit succeeds and updates `self.signers`; cap overflow -> `ENOSPC`!
            let (esp_rw2, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            homed_ctl.esp_fs = Some(Rc::clone(&esp_rw2));
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ENROLL_SIGNER,
                    json!({ "signer": signer2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("RW ESP enroll signer must succeed");
            assert_eq!(homed_ctl.signers.len(), before_count + 1);
            // Fill up to `MAX_HOMED_SIGNER_PINS` distinct signers and verify next enroll fails `ENOSPC`.
            let mut filler_idx = 0u32;
            while homed_ctl.signers.len() < abi::boot::MAX_HOMED_SIGNER_PINS {
                let mut pk = vec![0xA5u8; os_image::ML_DSA_87_PUBLIC_KEY_LEN];
                pk[0..4].copy_from_slice(&filler_idx.to_le_bytes());
                filler_idx += 1;
                let kid = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
                let s = abi::homed::HomedSignerKey {
                    key_id: kid,
                    alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                    public_key_b64: base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        &pk,
                    ),
                    label: Some(format!("filler-{filler_idx}")),
                    revoked: false,
                };
                homed_ctl.signers.add_signer_key(&s).unwrap();
            }
            assert_eq!(homed_ctl.signers.len(), abi::boot::MAX_HOMED_SIGNER_PINS);
            let (_, overflow_signer) = make_homed_signer(0xFE, false);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ENROLL_SIGNER,
                        json!({ "signer": overflow_signer }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::ENOSPC
            );

            esp_rw2.close_clean().await.unwrap();
            homed_ctl.commit_and_close_all(&dm_reg).await;
            vfs.close(1, homed_rw).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_r2_b6_b8_h7_h8_h20_h21_early_confext_locked_etc_opt_private_and_volatile_upper() {
        let dir = unique_test_dir("ext-r2");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            // 1. One shared dual-PQC publisher keypair (ONLY 2 SLH-DSA signatures in this test!).
            let mldsa_seed = [0x37u8; os_image::ML_DSA_87_SEED_LEN];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .expect("valid test SLH-DSA secret key");
            let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let pub_key_id = "r2-pub-k1".to_string();
            let pin = PublisherPin {
                key_id: pub_key_id.clone(),
                mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
                scope: CatalogScope::Private,
                publisher: "r2-pub".into(),
                revoked: false,
            };
            let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
            let now_u64 = now_secs();

            let mk_file = |path: &str, mode: u16, data: &[u8]| CowPackEntry {
                path: path.into(),
                kind: CowPackEntryKind::File(data.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let build_ddi = |kind: DdiKind, slug: &str, version: &str, entries: &[CowPackEntry]| {
                let (raw, res) =
                    pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
                let manifest = CatalogDdiManifestV4 {
                    schema_version: os_image::CATALOG_DDI_VERSION,
                    publisher: "r2-pub".into(),
                    scope: CatalogScope::Private,
                    kind,
                    slug: slug.into(),
                    version: version.into(),
                    publisher_key_id: pub_key_id.clone(),
                    key_epoch: 1,
                    root_digest_sha384: res.root_digest.to_hex(),
                    encryption_mode: None,
                    oci_ref: None,
                    volume_id: None,
                    tenant: None,
                    description: None,
                    architecture: Some("wasm32".into()),
                    size_bytes: Some(raw.len() as u64),
                    created_at: Some(now_u64),
                    release_seq: None,
                };
                let manifest_json = serde_json::to_vec(&manifest).unwrap();
                let sig = os_image::sign_catalog_ddi_v4(&manifest_json, &mldsa_seed, &slh_sk).unwrap();
                let sig_json = serde_json::to_vec(&sig).unwrap();
                (raw, manifest_json, sig_json)
            };

            // Dual-signed early+system confext (`10-early`) supplying `/etc/crypttab` + `/etc/early.conf`.
            let (early_raw, early_man, early_sig) = build_ddi(
                DdiKind::Confext,
                "10-early",
                "1.0.0",
                &[
                    mk_file(
                        "/etc/extension-release.d/extension-release.10-early",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=\"initrd system\"\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/etc/crypttab", 0o644, b"var_enc /boot/var.img none luks\n"),
                    mk_file("/etc/early.conf", 0o644, b"from-early-confext=1\n"),
                ],
            );

            // Dual-signed `/opt` + `/usr` sysext (`20-opttools`).
            let (sys_raw, sys_man, sys_sig) = build_ddi(
                DdiKind::Sysext,
                "20-opttools",
                "1.0.0",
                &[
                    mk_file(
                        "/usr/lib/extension-release.d/extension-release.20-opttools",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/usr/bin/ext-bin", 0o755, b"#!/bin/sh\necho ext\n"),
                    mk_file("/opt/ext/tool", 0o755, b"opt-sysext-tool\n"),
                ],
            );

            // 2. Stage 1 initramfs + `/sysroot` base filesystem + `stage1_extra_fs` (`/.extra/confext`).
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:stage1-ext".into()),
                721,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["sysroot", "run", "dev"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            actor.boot_volatile_mode = true;
            actor.vfs.set_volatile_overlay_allowed(true);

            // Mount writable `/run` tmpfs in Stage 1 (carried over to `/sysroot/run` across `switch_root`).
            let run_mem = Rc::new(MemFs::new(
                FsId("tmpfs:stage1-run".into()),
                722,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(run_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/run",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Mount `/sysroot` with base `/etc`, `/usr`, `/opt/private`, `/var`, `/home`, `/root`, `/run`, `/dev`.
            let sysroot_mem = Rc::new(MemFs::new(
                FsId("mem:sysroot-ext".into()),
                723,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);
            for d in ["etc", "usr", "opt", "var", "home", "root", "run", "dev", ".extra"] {
                sysroot_mem
                    .mkdir(&rcred, &sysroot_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let opt_h = sysroot_mem.lookup(&rcred, &sysroot_mem.root(), "opt").await.unwrap().handle;
            sysroot_mem.mkdir(&rcred, &opt_h, "private", 0o755).await.unwrap();
            let etc_h = sysroot_mem.lookup(&rcred, &sysroot_mem.root(), "etc").await.unwrap().handle;
            let os_h = sysroot_mem.mkdir(&rcred, &etc_h, "os", 0o755).await.unwrap().handle;
            sysroot_mem.mkdir(&rcred, &os_h, "homed-keys", 0o755).await.unwrap();
            let trust_h = sysroot_mem.mkdir(&rcred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            let (_, oh) = sysroot_mem
                .create(&rcred, &trust_h, "publisher-pins.json", 0o644, &wo)
                .await
                .unwrap();
            sysroot_mem.write_at(&oh, &pins_json, WriteAt::Offset(0)).await.unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, oh) = sysroot_mem
                .create(&rcred, &etc_h, "os-release", 0o644, &wo)
                .await
                .unwrap();
            sysroot_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    WriteAt::Offset(0),
                )
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, oh) = sysroot_mem
                .create(&rcred, &etc_h, "base-only.conf", 0o644, &wo)
                .await
                .unwrap();
            sysroot_mem.write_at(&oh, b"base=1\n", WriteAt::Offset(0)).await.unwrap();
            sysroot_mem.release(&oh).await.unwrap();

            let _sysroot_mid = actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(sysroot_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    0,
                    None,
                )
                .await
                .unwrap();

            // Populate `stage1_extra_fs` via `build_verified_stage1_extra_memfs` (testing Stage 1
            // `<entry>.extra.d/10-early.{confext.raw,manifest.json,sig.json}` -> `/.extra/confext/10-early.raw`!).
            let sidecar_specs: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)> = vec![
                ("10-early.confext.raw", "confext", early_raw.clone()),
                ("10-early.manifest.json", "manifest", early_man.clone()),
                ("10-early.sig.json", "sig", early_sig.clone()),
            ]
            .into_iter()
            .map(|(name, kind, bytes)| {
                (
                    abi::boot::ExtraSidecarEntry {
                        name: name.into(),
                        path: format!("/loader/entries/os-local.conf.extra.d/{name}"),
                        kind: kind.into(),
                        sha384: os_image::digest(&bytes),
                    },
                    bytes,
                )
            })
            .collect();
            let extra_policy = abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: "aa".repeat(48),
                initrd_sha384: None,
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: sidecar_specs.iter().map(|(e, _)| e.clone()).collect(),
                effective_cmdline: "root=cowfs:UUID=vol-ext-test ro systemd.volatile=yes".into(),
                root_target: abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: Some("vol-ext-test".into()),
                    subvol: "@".into(),
                    read_only: true,
                },
                volatile_mode: true,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: None,
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            let extra_mem = crate::ext_ctl::build_verified_stage1_extra_memfs(
                &sidecar_specs,
                &extra_policy,
                Box::new(|| (1, 0)),
            )
            .await
            .expect("build_verified_stage1_extra_memfs");
            actor.stage1_extra_fs = Some(extra_mem);

            // B8 + H7: Stage 1 early confext verification (with `release = None` -> `empty_v4_trust()`!)
            actor
                .prepare_stage1_sysroot_early_confexts()
                .await
                .expect("Stage 1 early confext verification must succeed");
            let lowers = String::from_utf8(
                read_vfs_file_as_root(&actor.vfs, crate::ext_ctl::EARLY_CONFEXT_LOWERS_PATH)
                    .await
                    .expect("early-confext-lowers must exist"),
            )
            .unwrap();
            assert_eq!(lowers.trim(), "/run/os/early-confexts/10-early/etc");

            // B6 + H20: Stage 1 mounts `/sysroot/etc` volatile overlay via unified `VOLATILE_ETC_DIR`!
            actor.vfs.mkdirat(1, StartAnchor::Root, "/run/os", 0o755).await.ok();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, crate::ext_ctl::VOLATILE_ETC_DIR, 0o700)
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/upper", crate::ext_ctl::VOLATILE_ETC_DIR),
                    0o700,
                )
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/work", crate::ext_ctl::VOLATILE_ETC_DIR),
                    0o700,
                )
                .await
                .unwrap();
            let opts = format!(
                "lowerdir=/run/os/early-confexts/10-early/etc:/sysroot/etc,upperdir={0}/upper,workdir={0}/work",
                crate::ext_ctl::VOLATILE_ETC_DIR
            );
            actor
                .mount_checked(1, "overlay", "/sysroot/etc", Some("overlay"), 0, Some(&opts))
                .await
                .expect("Stage 1 /sysroot/etc overlay mount");

            // B8: `/sysroot/etc/crypttab` from early confext IS visible BEFORE `switch_root`!
            let ct = read_vfs_file_as_root(&actor.vfs, "/sysroot/etc/crypttab")
                .await
                .expect("early confext /sysroot/etc/crypttab must be visible");
            assert!(String::from_utf8_lossy(&ct).contains("var_enc"));

            // B6: Locked `/sysroot/etc/os-release` and `/sysroot/etc/os/homed-keys` return EROFS,
            // while regular `/sysroot/etc/mutable.conf` IS writable in volatile upper!
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/sysroot/etc/os-release",
                        abi::O_WRONLY | abi::O_TRUNC,
                        0,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/sysroot/etc/os/homed-keys/evil.json",
                        abi::O_WRONLY | abi::O_CREAT,
                        0o644,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            write_file_on_vfs(&actor.vfs, "/sysroot/etc/mutable.conf", b"kept-across-ops=1\n", 0o644)
                .await
                .expect("volatile upper write must succeed");

            // Execute the real `switch_root` sequence: move `/run` -> `/sysroot/run`,
            // `chdir("/sysroot")`, `MS_MOVE "." "/"`, `chroot(".")` (which automatically invokes
            // `apply_stage2_amutable_layout` once PID 1's root points to Stage 2 `/`), `chdir("/")`!
            actor
                .mount_checked(1, "/run", "/sysroot/run", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/sysroot/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            let (ch_tx, ch_rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: ch_tx,
                })
                .await;
            ch_rx
                .await
                .unwrap()
                .expect("switch_root chroot('.') + Stage 2 Amutable layout");
            actor.vfs.chdir(1, "/").await.unwrap();
            assert!(actor.stage2_amutable_applied);

            // B6: Protection & volatile edits survive `switch_root` + Stage 2!
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/etc/os-release",
                        abi::O_WRONLY | abi::O_TRUNC,
                        0,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/etc/mutable.conf").await.unwrap(),
                b"kept-across-ops=1\n"
            );

            // H21 + H8: Write marker file inside `/opt/private`, stage `/opt`+`/usr` sysext, merge!
            write_file_on_vfs(&actor.vfs, "/opt/private/carrier.txt", b"opt-private-alive", 0o644)
                .await
                .unwrap();
            for (fname, data) in [
                ("/var/lib/extensions/20-opttools_1.0.0.raw", &sys_raw),
                ("/var/lib/extensions/20-opttools_1.0.0.manifest.json", &sys_man),
                ("/var/lib/extensions/20-opttools_1.0.0.sig.json", &sys_sig),
            ] {
                write_file_on_vfs(&actor.vfs, fname, data, 0o644).await.unwrap();
            }
            let ext_rw = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_MERGE,
                    json!({ "class": "sysext" }),
                    None,
                    Rc::clone(&actor.clock),
                    true,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("EXT_IOC_MERGE sysext");

            // Sysext files visible, `/opt/private/carrier.txt` preserved via `MS_MOVE`, and `/usr`+`/opt` have `nosuid` (`H8`)!
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/ext/tool").await.unwrap(),
                b"opt-sysext-tool\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/usr/bin/ext-bin").await.unwrap(),
                b"#!/bin/sh\necho ext\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/private/carrier.txt").await.unwrap(),
                b"opt-private-alive"
            );
            assert!(actor.ext.overlay_mounts["/usr"].flags.nosuid);
            assert!(actor.ext.overlay_mounts["/opt"].flags.nosuid);

            // H21: Failing `EXT_IOC_REFRESH` (missing pinned version) preserves prior sysext + `/opt/private`!
            assert_eq!(
                actor
                    .ext
                    .handle_ioctl(
                        &actor.vfs,
                        1,
                        ext_rw,
                        abi::ext_ctl::EXT_IOC_REFRESH,
                        json!({ "class": "sysext", "selector": ["20-opttools@9.9.9"] }),
                        None,
                        Rc::clone(&actor.clock),
                        true,
                        &[],
                        &[],
                        now_u64,
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/ext/tool").await.unwrap(),
                b"opt-sysext-tool\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/private/carrier.txt").await.unwrap(),
                b"opt-private-alive"
            );

            // H21: `EXT_IOC_UNMERGE` sysext removes `/opt/ext/tool` while preserving `/opt/private/carrier.txt`!
            actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_UNMERGE,
                    json!({ "class": "sysext" }),
                    None,
                    Rc::clone(&actor.clock),
                    true,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("EXT_IOC_UNMERGE sysext");
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/opt/ext/tool", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/private/carrier.txt").await.unwrap(),
                b"opt-private-alive"
            );

            // H20 + B6: `EXT_IOC_UNMERGE` confext preserves `/etc/mutable.conf` AND `/etc/os-release` lock!
            actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_UNMERGE,
                    json!({ "class": "confext" }),
                    None,
                    Rc::clone(&actor.clock),
                    true,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("EXT_IOC_UNMERGE confext");
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/etc/mutable.conf").await.unwrap(),
                b"kept-across-ops=1\n"
            );
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/etc/os-release",
                        abi::O_WRONLY | abi::O_TRUNC,
                        0,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );

            // H20: Missing volatile upper fails closed with `EROFS`!
            actor.ext.volatile_etc_upper = None;
            actor
                .vfs
                .unlinkat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/upper/mutable.conf", crate::ext_ctl::VOLATILE_ETC_DIR),
                    false,
                )
                .await
                .ok();
            actor
                .vfs
                .unlinkat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/upper", crate::ext_ctl::VOLATILE_ETC_DIR),
                    true,
                )
                .await
                .unwrap();
            assert_eq!(
                actor
                    .ext
                    .handle_ioctl(
                        &actor.vfs,
                        1,
                        ext_rw,
                        abi::ext_ctl::EXT_IOC_MERGE,
                        json!({ "class": "confext" }),
                        None,
                        Rc::clone(&actor.clock),
                        true,
                        &[],
                        &[],
                        now_u64,
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EROFS
            );

            actor.vfs.close(1, ext_rw).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_r2_h4_h5_h18_h19_volatile_esp_revoked_signer_fstab_override_and_etc_sha384() {
        let dir = unique_test_dir("h4-h5-h18-h19");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
            let now = now_timespec();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);

            // 1. H19: Seed `amutable-v1` root CowFS, verify SHA-384, tamper `/etc`, verify EACCES!
            let root_uuid = "h19-root-vol";
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                VolumeId(root_uuid.into()),
                0,
                0,
                0o755,
                now,
                None,
                Some("root"),
            )
            .await
            .unwrap();
            let root_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    VolumeId(root_uuid.into()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            let tpl = Image {
                format: "os-image-v2".into(),
                version: 2,
                kind: os_image::Kind::RootTemplate,
                name: "h19-root".into(),
                revision: "1".into(),
                abi: 1,
                features: Vec::new(),
                level: 0,
                provenance: BTreeMap::new(),
                entries: vec![
                    os_image::Entry {
                        path: "/".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/var".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/home".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/root".into(),
                        mode: 0o700,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/opt".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/opt/private".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/run".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                ],
            };
            let blobs = LocalFileBlobStore::new(dir.join("blobs"));
            seed_root_template_cowfs(&root_fs, &tpl, &blobs, root_uuid)
                .await
                .expect("seed amutable root");
            verify_amutable_root_layout_errno(&root_fs, root_uuid)
                .await
                .expect("freshly seeded root must match etc_sha384");

            // Create clean snapshot before tampering, then tamper `/etc/tampered` WITHOUT updating xattr!
            root_fs.create_snapshot("clean-snap").await.unwrap();
            let etc_h = root_fs
                .lookup(&rcred, &root_fs.root(), "etc")
                .await
                .unwrap()
                .handle;
            let (_, oh) = root_fs
                .create(&rcred, &etc_h, "tampered.conf", 0o644, &wo)
                .await
                .unwrap();
            root_fs
                .write_at(&oh, b"evil=1\n", WriteAt::Offset(0))
                .await
                .unwrap();
            root_fs.release(&oh).await.unwrap();
            root_fs.commit_tx_group().await.unwrap();

            let (tamper_errno, tamper_msg) =
                verify_amutable_root_layout_errno(&root_fs, root_uuid)
                    .await
                    .expect_err("tampered /etc must fail etc_sha384 verification");
            assert_eq!(tamper_errno, Errno::EACCES);
            assert!(tamper_msg.contains("etc_sha384"), "msg={tamper_msg}");

            // Clean snapshot still passes `verify_amutable_root_layout_errno` while tampered snapshot fails!
            root_fs.create_snapshot("tampered-snap").await.unwrap();
            let clean_snap = CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                VolumeId(root_uuid.into()),
                CowFsOpenMode::Snapshot("clean-snap".into()),
                CowFsConfig::local_native(Rc::clone(&clk)),
            )
            .await
            .unwrap();
            verify_amutable_root_layout_errno(&clean_snap, "h19@clean-snap")
                .await
                .expect("clean snapshot must pass etc_sha384 check");
            clean_snap.close_clean().await.unwrap();

            let tampered_snap = CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                VolumeId(root_uuid.into()),
                CowFsOpenMode::Snapshot("tampered-snap".into()),
                CowFsConfig::local_native(Rc::clone(&clk)),
            )
            .await
            .unwrap();
            assert_eq!(
                verify_amutable_root_layout_errno(&tampered_snap, "h19@tampered-snap")
                    .await
                    .unwrap_err()
                    .0,
                Errno::EACCES
            );
            tampered_snap.close_clean().await.unwrap();

            // Non-`@` subvol (`@var`) lacking `amutable-v1` + `etc_sha384` fails `verify_amutable_root_fs_errno`!
            let var_view = root_fs.open_subvol_view("@var").unwrap();
            assert_eq!(
                verify_amutable_root_fs_errno(var_view.as_ref(), "h19:@var")
                    .await
                    .unwrap_err()
                    .0,
                Errno::EPROTONOSUPPORT
            );
            drop(var_view);

            // Clean up tamper, write `/etc/fstab` overriding `/var` and `/home` (`H18`), re-stamp `etc_sha384`.
            root_fs.unlink(&rcred, &etc_h, "tampered.conf").await.unwrap();
            let _ = root_fs.unlink(&rcred, &etc_h, "fstab").await;
            let (_, oh) = root_fs
                .create(&rcred, &etc_h, "fstab", 0o644, &wo)
                .await
                .unwrap();
            root_fs
                .write_at(
                    &oh,
                    b"/dev/mapper/var_enc /var cowfs rw 0 0\n/dev/mapper/home_enc /home cowfs rw 0 0\n",
                    WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_fs.release(&oh).await.unwrap();
            let updated_etc_sha = compute_cowfs_etc_sha384(root_fs.as_ref()).await.unwrap();
            root_fs.set_etc_sha384(&updated_etc_sha).await.unwrap();
            root_fs.commit_tx_group().await.unwrap();
            verify_amutable_root_layout_errno(&root_fs, root_uuid)
                .await
                .expect("restamped root with fstab must pass");

            // 2. H18: `apply_stage2_amutable_layout` honors `/etc/fstab` overrides — MUST NOT
            //    hijack `/var` or `/home` with `@var`/`@home` subvols!
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(
                    MountBacking::new(Rc::clone(&root_fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_ceilings(true, false),
                ),
                None,
            )
            .await;
            *actor.root_cowfs.borrow_mut() = Some(Rc::clone(&root_fs));
            *actor.root_volume_uuid.borrow_mut() = Some(root_uuid.to_string());
            actor.boot_volatile_mode = false;
            let root_dev = actor
                .vfs
                .statat(1, StartAnchor::Root, "/", false)
                .await
                .unwrap()
                .dev;
            actor
                .apply_stage2_amutable_layout()
                .await
                .expect("apply_stage2_amutable_layout with fstab overrides");
            let var_st = actor.vfs.statat(1, StartAnchor::Root, "/var", false).await.unwrap();
            let home_st = actor.vfs.statat(1, StartAnchor::Root, "/home", false).await.unwrap();
            let root_home_st = actor.vfs.statat(1, StartAnchor::Root, "/root", false).await.unwrap();
            assert_eq!(
                var_st.dev, root_dev,
                "H18: @var subvol MUST NOT hijack /var when /etc/fstab overrides /var"
            );
            assert_eq!(
                home_st.dev, root_dev,
                "H18: @home subvol MUST NOT hijack /home when /etc/fstab overrides /home"
            );
            // Non-overridden `/root` STILL mounts `@root` subvol cleanly!
            assert_ne!(root_home_st.dev, root_dev);

            // 3. H4 + H5: Volatile RO ESP + revoked ESP homed signer skipped cleanly (never aborts boot)!
            let (esp_rw, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                Some(root_uuid),
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            let keys_dir = match esp_rw.lookup(&rcred, &esp_rw.root(), "homed-keys").await {
                Ok(e) => e.handle,
                Err(_) => esp_rw
                    .mkdir(&rcred, &esp_rw.root(), "homed-keys", 0o755)
                    .await
                    .unwrap()
                    .handle,
            };
            let (_, active_signer) = make_homed_signer(0x81, false);
            let (_, revoked_signer) = make_homed_signer(0x82, true);
            for (fname, s) in [
                ("01-active.json", &active_signer),
                ("02-revoked.json", &revoked_signer),
            ] {
                let raw = serde_json::to_vec(s).unwrap();
                let (_, oh) = esp_rw.create(&rcred, &keys_dir, fname, 0o644, &wo).await.unwrap();
                esp_rw.write_at(&oh, &raw, WriteAt::Offset(0)).await.unwrap();
                esp_rw.release(&oh).await.unwrap();
            }
            esp_rw.commit_tx_group().await.unwrap();
            esp_rw.close_clean().await.unwrap();

            // Reopen ESP with `prefer_ro = true` (`systemd.volatile=yes` -> `H4`)!
            let (esp_ro, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                Some(root_uuid),
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                true,
            )
            .await
            .unwrap();
            assert!(esp_ro.is_read_only(), "H4: volatile ESP MUST be ReadOnly");
            assert_eq!(
                esp_ro
                    .mkdir(&rcred, &esp_ro.root(), "should-fail-ro", 0o755)
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );

            // H5: Loading ESP `/homed-keys/*.json` loads active signer & skips revoked signer without error!
            let mut store = crate::homed_seam::TrustedHomedSignerStore::default();
            let kdir_ro = esp_ro
                .lookup(&rcred, &esp_ro.root(), "homed-keys")
                .await
                .unwrap()
                .handle;
            for de in esp_ro.read_dir(&rcred, &kdir_ro).await.unwrap() {
                if !de.name.ends_with(".json") {
                    continue;
                }
                let raw = native_cowfs_read_file(&esp_ro, &["homed-keys", &de.name])
                    .await
                    .unwrap();
                match store.add_signer_json(&raw) {
                    Ok(_) | Err(crate::homed_seam::HomedError::RevokedSigner(_)) => {}
                    Err(e) => panic!("unexpected signer load error for {}: {e}", de.name),
                }
            }
            assert!(store.is_trusted(&active_signer.key_id));
            assert!(!store.is_trusted(&revoked_signer.key_id));

            esp_ro.close_clean().await.unwrap();
            root_fs.close_clean().await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_b3_stage2_preserves_early_confext_fstab_mounts_mnt_and_merges_on_ext_ioc_stage2_auto_merge() {
        use os_cowfs::{CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec};
        use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};

        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-b3-stage2-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mldsa_seed = [0x91u8; 32];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .expect("valid test SLH-DSA secret key");
            let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let pub_key_id = "r2-b3-pub-k1".to_string();
            let now_u64 = now_secs();
            let pin = PublisherPin {
                key_id: pub_key_id.clone(),
                mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
                scope: CatalogScope::Private,
                publisher: "r2-b3-pub".into(),
                revoked: false,
            };
            let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
            let mk_file = |path: &str, mode: u16, content: &[u8]| CowPackEntry {
                path: path.to_string(),
                kind: CowPackEntryKind::File(content.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let build_ddi = |kind: DdiKind, slug: &str, version: &str, entries: &[CowPackEntry]| {
                let (raw, res) =
                    pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
                let manifest = CatalogDdiManifestV4 {
                    schema_version: os_image::CATALOG_DDI_VERSION,
                    publisher: "r2-b3-pub".into(),
                    scope: CatalogScope::Private,
                    kind,
                    slug: slug.into(),
                    version: version.into(),
                    publisher_key_id: pub_key_id.clone(),
                    key_epoch: 1,
                    root_digest_sha384: res.root_digest.to_hex(),
                    encryption_mode: None,
                    oci_ref: None,
                    volume_id: None,
                    tenant: None,
                    description: None,
                    architecture: Some("wasm32".into()),
                    size_bytes: Some(raw.len() as u64),
                    created_at: Some(now_u64),
                    release_seq: None,
                };
                let manifest_json = serde_json::to_vec(&manifest).unwrap();
                let sig = os_image::sign_catalog_ddi_v4(&manifest_json, &mldsa_seed, &slh_sk).unwrap();
                let sig_json = serde_json::to_vec(&sig).unwrap();
                (raw, manifest_json, sig_json)
            };

            // Initrd-ONLY early confext supplying `/etc/fstab` (for encrypted `/var`!).
            let (early_raw, early_man, early_sig) = build_ddi(
                DdiKind::Confext,
                "10-early-fstab",
                "1.0.0",
                &[
                    mk_file(
                        "/etc/extension-release.d/extension-release.10-early-fstab",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=initrd\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/etc/fstab", 0o644, b"/dev/mapper/var_enc /var cowfs defaults 0 0\n"),
                ],
            );
            // System sysext residing ONLY on the later-mounted `/var` volume!
            let (var_sys_raw, var_sys_man, var_sys_sig) = build_ddi(
                DdiKind::Sysext,
                "20-var-tool",
                "1.0.0",
                &[
                    mk_file(
                        "/usr/lib/extension-release.d/extension-release.20-var-tool",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/usr/bin/from-var-ext", 0o755, b"#!/bin/sh\necho var-ext\n"),
                ],
            );

            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:stage1-r2-b3".into()),
                731,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["sysroot", "run", "dev"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            actor.boot_volatile_mode = false;
            actor.vfs.set_volatile_overlay_allowed(false);

            let run_mem = Rc::new(MemFs::new(
                FsId("tmpfs:stage1-run-b3".into()),
                732,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(run_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/run",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Build `/sysroot` base filesystem with `/etc`, `/usr`, `/opt`, `/var`, `/mnt`, `/run`, `/dev`.
            let sysroot_mem = Rc::new(MemFs::new(
                FsId("mem:sysroot-r2-b3".into()),
                733,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var", "mnt", "run", "dev", "home", "root"] {
                sysroot_mem
                    .mkdir(&rcred, &sysroot_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = sysroot_mem.lookup(&rcred, &sysroot_mem.root(), "etc").await.unwrap().handle;
            let trust_h = sysroot_mem.mkdir(&rcred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = sysroot_mem.create(&rcred, &etc_h, "os-release", 0o444, &wo).await.unwrap();
            sysroot_mem
                .write_at(&oh, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(), abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, oh) = sysroot_mem.create(&rcred, &trust_h, "publisher-pins.json", 0o444, &wo).await.unwrap();
            sysroot_mem
                .write_at(&oh, &pins_json, abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();

            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(sysroot_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            let sidecar_specs: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)> = vec![
                ("10-early-fstab_1.0.0.confext.raw", "confext", early_raw),
                ("10-early-fstab_1.0.0.manifest.json", "manifest", early_man),
                ("10-early-fstab_1.0.0.sig.json", "sig", early_sig),
            ]
            .into_iter()
            .map(|(name, kind, bytes)| {
                (
                    abi::boot::ExtraSidecarEntry {
                        name: name.into(),
                        path: format!("/loader/entries/os-local.conf.extra.d/{name}"),
                        kind: kind.into(),
                        sha384: os_image::digest(&bytes),
                    },
                    bytes,
                )
            })
            .collect();
            let extra_policy = abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: "aa".repeat(48),
                initrd_sha384: None,
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: sidecar_specs.iter().map(|(e, _)| e.clone()).collect(),
                effective_cmdline: "root=cowfs:UUID=vol-b3 ro os.sysext=20-var-tool".into(),
                root_target: abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: Some("vol-b3".into()),
                    subvol: "@".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: None,
                sysext_selectors: vec!["20-var-tool".into()],
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            let extra_mem = crate::ext_ctl::build_verified_stage1_extra_memfs(
                &sidecar_specs,
                &extra_policy,
                Box::new(|| (1, 0)),
            )
            .await
            .unwrap();
            actor.stage1_extra_fs = Some(extra_mem);

            // Stage 1: prepare early confext + mount RO `/sysroot/etc` overlay with early confext!
            actor.prepare_stage1_sysroot_early_confexts().await.unwrap();
            actor
                .mount_checked(
                    1,
                    "overlay",
                    "/sysroot/etc",
                    Some("overlay"),
                    mount_flags::MS_RDONLY,
                    Some("lowerdir=/run/os/early-confexts/10-early-fstab/etc:/sysroot/etc"),
                )
                .await
                .unwrap();

            // Execute `switch_root` -> `chroot(".")`:
            // MUST succeed even though mandatory sysext `20-var-tool` is NOT mounted yet (because
            // `/var` hasn't been mounted yet!), MUST mount `/mnt` tmpfs, and MUST preserve the
            // Stage 1 initrd-only early confext `/etc/fstab`!
            actor
                .mount_checked(1, "/run", "/sysroot/run", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/sysroot/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            let (ch_tx, ch_rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: ch_tx,
                })
                .await;
            ch_rx
                .await
                .unwrap()
                .expect("R2-B3: chroot must succeed before /var is mounted");
            actor.vfs.chdir(1, "/").await.unwrap();
            assert!(actor.stage2_amutable_applied);
            assert!(!actor.ext.stage2_auto_merge_done);

            // 1. `/mnt` is now a writable tmpfs with standard carrier subdirs.
            let mnt_sf = actor.vfs.statfs(1, StartAnchor::Root, "/mnt").await.unwrap();
            assert_eq!(mnt_sf.f_type, fs_magic::TMPFS_MAGIC);
            for sub in ["local", "shared", "public", "sysroots"] {
                assert!(
                    actor
                        .vfs
                        .statat(1, StartAnchor::Root, &format!("/mnt/{sub}"), false)
                        .await
                        .is_ok()
                );
            }

            // 2. Initrd-only early confext `/etc/fstab` is STILL preserved after `chroot` so PID 1
            //    reads it in `mount_system_fstab(false)`!
            let fstab_after_chroot = read_vfs_file_as_root(&actor.vfs, "/etc/fstab")
                .await
                .expect("early confext /etc/fstab must survive chroot (R2-B3)");
            assert!(String::from_utf8_lossy(&fstab_after_chroot).contains("/dev/mapper/var_enc"));

            // 3. Simulate PID 1 mounting `/var` (carrying `/var/lib/extensions/20-var-tool`)!
            let var_mem = Rc::new(MemFs::new(
                FsId("tmpfs:mounted-var-b3".into()),
                734,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(var_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "/dev/mapper/var_enc",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.mkdirat(1, StartAnchor::Root, "/var/lib", 0o755).await.unwrap();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/var/lib/extensions", 0o755)
                .await
                .unwrap();
            for (p, data) in [
                ("/var/lib/extensions/20-var-tool_1.0.0.raw", &var_sys_raw),
                ("/var/lib/extensions/20-var-tool_1.0.0.manifest.json", &var_sys_man),
                ("/var/lib/extensions/20-var-tool_1.0.0.sig.json", &var_sys_sig),
            ] {
                write_file_on_vfs(&actor.vfs, p, data, 0o644).await.unwrap();
            }

            // 4. Non-root caller MUST be rejected (`EPERM`) on `EXT_IOC_STAGE2_AUTO_MERGE`!
            actor.vfs.fork_process(1, 2, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    2,
                    Cred {
                        identity: Identity {
                            id: 1000,
                            group: 1000,
                            groups: BTreeSet::from([1000]),
                        },
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();
            let p2_ro = actor
                .vfs
                .openat(2, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .ext
                    .handle_ioctl(
                        &actor.vfs,
                        2,
                        p2_ro,
                        abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
                        json!({}),
                        None,
                        Rc::clone(&actor.clock),
                        false,
                        &extra_policy.sysext_selectors,
                        &extra_policy.confext_selectors,
                        now_u64,
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(2, p2_ro).await.unwrap();

            // 5. PID 1 (`uid == 0`, `O_RDWR`) issues `EXT_IOC_STAGE2_AUTO_MERGE`: discovers `/var`
            //    sysext, transitions initrd-only confext out of `/etc`, and is idempotent!
            let ext_rw = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            let resp1 = actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
                    json!({}),
                    None,
                    Rc::clone(&actor.clock),
                    false,
                    &extra_policy.sysext_selectors,
                    &extra_policy.confext_selectors,
                    now_u64,
                )
                .await
                .expect("EXT_IOC_STAGE2_AUTO_MERGE must succeed once /var is mounted");
            assert_eq!(resp1, json!({ "merged": true }));
            assert!(actor.ext.stage2_auto_merge_done);
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/usr/bin/from-var-ext")
                    .await
                    .unwrap(),
                b"#!/bin/sh\necho var-ext\n"
            );
            // Initrd-only confext `/etc/fstab` is now transitioned out after PID 1 already read it!
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/etc/fstab", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            // Second call is an idempotent no-op!
            let resp2 = actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
                    json!({}),
                    None,
                    Rc::clone(&actor.clock),
                    false,
                    &extra_policy.sysext_selectors,
                    &extra_policy.confext_selectors,
                    now_u64,
                )
                .await
                .expect("idempotent second EXT_IOC_STAGE2_AUTO_MERGE must succeed");
            assert_eq!(resp2, json!({ "merged": false }));
            actor.vfs.close(1, ext_rw).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_h5_and_r2_m17_stage2_failure_not_recorded_and_fstab_errors_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-h5-m17-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r2-h5-stage1".into()),
                740,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            stage1_mem
                .mkdir(&rcred, &stage1_mem.root(), "sysroot", 0o755)
                .await
                .unwrap();

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r2-h5-root".into()),
                741,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var", "mnt", "home", "root"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&rcred, &root_mem.root(), "etc").await.unwrap().handle;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            // Write invalid UTF-8 `/etc/fstab` to force `apply_stage2_amutable_layout` failure (`R2-M17`).
            let (_, oh) = root_mem.create(&rcred, &etc_h, "fstab", 0o644, &wo).await.unwrap();
            root_mem
                .write_at(&oh, &[0xff, 0xfe, 0x00], abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();

            let (mut actor, hs, ps) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            // Capture `base_etc` so `apply_stage2_amutable_layout` executes real Stage 2 layout
            // (instead of taking the bare synthetic-actor fast path).
            actor.ext.base_etc = Some(vfs::OverlayLayer {
                fs: Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                root: etc_h.clone(),
                label: "base:/etc".into(),
            });
            // Perform real Stage 1 -> Stage 2 `MS_MOVE "." "/"` so `is_root_switched()` is true.
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&root_mem) as Rc<dyn Filesystem>,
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
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();

            // 1. R2-H5 + R2-M17: Invalid UTF-8 `/etc/fstab` fails Stage 2 AND leaves
            //    `stage2_amutable_applied == false` so retry runs!
            let (tx1, rx1) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: tx1,
                })
                .await;
            assert_eq!(rx1.await.unwrap().unwrap_err(), Errno::EINVAL);
            assert!(
                !actor.stage2_amutable_applied,
                "R2-H5: failed apply_stage2_amutable_layout MUST NOT set stage2_amutable_applied"
            );

            // 2. R2-M17: Replace `/etc/fstab` with empty and write `/etc/crypttab` with mapper
            //    name `"var"` -> MUST NOT suppress DPS `role=var` volume!
            root_mem.unlink(&rcred, &etc_h, "fstab").await.unwrap();
            let (_, oh) = root_mem.create(&rcred, &etc_h, "crypttab", 0o644, &wo).await.unwrap();
            root_mem
                .write_at(&oh, b"var /dev/vd1 none luks\n", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();

            // Provision a DPS `role=var` volume on `hs`/`ps`.
            let var_vid = VolumeId("vol-dps-var-m17".into());
            let now = Timespec { sec: 1_700_000_000, nsec: 0 };
            CowFs::format_volume_with_role(&*hs, &*ps, var_vid, 0, 0, 0o755, now, None, Some("var"))
                .await
                .unwrap();

            let root_dev = actor.vfs.statat(1, StartAnchor::Root, "/", false).await.unwrap().dev;
            let (tx2, rx2) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: tx2,
                })
                .await;
            rx2.await.unwrap().expect("retry chroot after fixing /etc/fstab must succeed");
            actor.vfs.chdir(1, "/").await.unwrap();
            assert!(actor.stage2_amutable_applied);
            let var_st = actor.vfs.statat(1, StartAnchor::Root, "/var", false).await.unwrap();
            assert_ne!(
                var_st.dev, root_dev,
                "R2-M17: crypttab mapper name 'var' must NOT suppress DPS role=var mount"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_b5_mount_checked_canonical_target_blocks_aliases_relative_and_root() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-b5-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r2-b5-stage1".into()),
                744,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            stage1_mem
                .mkdir(&rcred, &stage1_mem.root(), "sysroot", 0o755)
                .await
                .unwrap();

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r2-b5-root".into()),
                742,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "tmp", "mnt"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&rcred, &root_mem.root(), "etc").await.unwrap().handle;
            let os_h = root_mem.mkdir(&rcred, &etc_h, "os", 0o755).await.unwrap().handle;
            root_mem.mkdir(&rcred, &os_h, "homed-keys", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &etc_h, "os-trust", 0o755).await.unwrap();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = root_mem.create(&rcred, &etc_h, "os-release", 0o444, &wo).await.unwrap();
            root_mem
                .write_at(&oh, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(), abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();
            let tmp_h = root_mem.lookup(&rcred, &root_mem.root(), "tmp").await.unwrap().handle;
            root_mem.mkdir(&rcred, &tmp_h, "u", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &tmp_h, "w", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            actor.boot_volatile_mode = false;
            actor.vfs.set_volatile_overlay_allowed(false);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor.vfs.chroot(1, ".").await.unwrap();
            actor.vfs.chdir(1, "/").await.unwrap();

            // 1. Direct & aliased non-overlay mounts over `/`, `/etc`, `/etc/.`, `//etc`, `/etc/./os-release` -> EPERM.
            for target in ["/", "//etc", "/etc/.", "/etc/./os-release", "/etc/os/homed-keys"] {
                assert_eq!(
                    actor
                        .mount_checked(1, "tmpfs", target, Some("tmpfs"), 0, None)
                        .await
                        .unwrap_err(),
                    Errno::EPERM,
                    "target={target} must be blocked with EPERM (R2-B5)"
                );
            }

            // 2. Relative `.` from `cwd=/etc` MUST be blocked for BOTH tmpfs (`EPERM`) and
            //    writable overlay (`EROFS`)!
            actor.vfs.chdir(1, "/etc").await.unwrap();
            assert_eq!(
                actor
                    .mount_checked(1, "tmpfs", ".", Some("tmpfs"), 0, None)
                    .await
                    .unwrap_err(),
                Errno::EPERM,
                "relative '.' in /etc must be blocked with EPERM"
            );
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        ".",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/etc,upperdir=/tmp/u,workdir=/tmp/w"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS,
                "relative '.' writable overlay in non-volatile mode must return EROFS"
            );
            actor.vfs.chdir(1, "/").await.unwrap();

            // 3. Aliased writable overlay `//etc/.` -> EROFS, overlay on `/` -> EPERM!
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        "//etc/.",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/etc,upperdir=/tmp/u,workdir=/tmp/w"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            assert_eq!(
                actor
                    .mount_checked(1, "overlay", "/", Some("overlay"), 0, Some("lowerdir=/etc"))
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_h9_homed_sudo_evaluates_etc_sudoers_with_merged_userdb() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-h9-sudo-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r2-h9-sudo".into()),
                743,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "home", "root"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;

            // Seed `/etc/{passwd,group,shadow,sudoers}` where:
            // - `%wheel` is granted ALL, EXCEPT `alice` is explicitly denied (`alice ALL=(ALL:ALL) !ALL`)!
            // - `%ops` (non-wheel!) is granted ALL (password required)!
            write_file_on_vfs(&actor.vfs, "/etc/passwd", os_kernel::accounts::DEFAULT_PASSWD.as_bytes(), 0o644)
                .await
                .unwrap();
            let group_text = format!("{}ops:x:105:\n", os_kernel::accounts::DEFAULT_GROUP);
            write_file_on_vfs(&actor.vfs, "/etc/group", group_text.as_bytes(), 0o644)
                .await
                .unwrap();
            write_file_on_vfs(&actor.vfs, "/etc/shadow", os_kernel::accounts::DEFAULT_SHADOW.as_bytes(), 0o600)
                .await
                .unwrap();
            let sudoers = "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\nalice ALL=(ALL:ALL) !ALL\n%ops ALL=(ALL:ALL) ALL\n";
            write_file_on_vfs(&actor.vfs, "/etc/sudoers", sudoers.as_bytes(), 0o440)
                .await
                .unwrap();

            let (sk, signer) = make_homed_signer(0x71, false);
            let pw_alice = "alice-sudo-pass";
            let pw_bob = "bob-sudo-pass";
            let (rec_a, priv_a) = make_alice_record(
                1,
                "Alice Wheel Denied",
                60001,
                vec!["wheel"],
                "/bin/sh",
                make_argon2id_phc(pw_alice, [0x71u8; 16]),
            );
            let signed_a = sign_homed_record(&sk, &signer.key_id, rec_a, Some(priv_a));
            let priv_b = abi::homed::HomedPrivileged {
                hashed_password: vec![make_argon2id_phc(pw_bob, [0x72u8; 16])],
            };
            let rec_b = abi::homed::HomedRecord {
                format: abi::homed::HOMED_RECORD_FORMAT.into(),
                version: abi::homed::HOMED_RECORD_VERSION,
                user_name: "bob".into(),
                uid: 60002,
                gid: 60002,
                real_name: "Bob Ops Allowed".into(),
                home_directory: "/home/bob".into(),
                shell: "/bin/sh".into(),
                member_of: vec!["ops".into()],
                environment: Vec::new(),
                storage: abi::homed::HomedStorage::Luks2 {
                    image_path: "/home/bob.home".into(),
                    luks_uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee2".into(),
                    luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                    luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                quota_bytes: None,
                pqc_pubkey_b64: None,
                revision: 1,
                last_change_usec: 1_700_000_000_000_000,
                privileged_hash_sha384: crate::homed_seam::compute_privileged_hash_sha384(&priv_b)
                    .unwrap(),
            };
            let signed_b = sign_homed_record(&sk, &signer.key_id, rec_b, Some(priv_b));

            let static_pw = os_kernel::accounts::parse_passwd(os_kernel::accounts::DEFAULT_PASSWD).unwrap();
            let static_gr = os_kernel::accounts::parse_group(&group_text).unwrap();
            actor
                .homed
                .registry
                .register_active(signed_a, &static_pw, &static_gr, "/home/alice")
                .unwrap();
            actor
                .homed
                .registry
                .register_active(signed_b, &static_pw, &static_gr, "/home/bob")
                .unwrap();

            // Fork pid for `alice` (uid 60001, in `wheel` but denied in `/etc/sudoers`) and `bob` (uid 60002, in `ops`, NOT in `wheel`).
            let id_alice = Identity {
                id: 60001,
                group: 60001,
                groups: BTreeSet::from([60001, 10]),
            };
            let mut spec_alice = SpawnSpec::new(
                "sh",
                LocalCred::local_only(id_alice.clone(), 0o022),
                HOST_LABEL,
            );
            spec_alice.ppid = Some(1);
            let pid_alice = actor
                .proc_table
                .borrow_mut()
                .spawn(spec_alice, now_secs())
                .unwrap()
                .pid;
            actor.vfs.fork_process(1, pid_alice, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    pid_alice,
                    Cred {
                        identity: id_alice,
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();

            let id_bob = Identity {
                id: 60002,
                group: 60002,
                groups: BTreeSet::from([60002, 105]),
            };
            let mut spec_bob = SpawnSpec::new(
                "sh",
                LocalCred::local_only(id_bob.clone(), 0o022),
                HOST_LABEL,
            );
            spec_bob.ppid = Some(1);
            let pid_bob = actor
                .proc_table
                .borrow_mut()
                .spawn(spec_bob, now_secs())
                .unwrap()
                .pid;
            actor.vfs.fork_process(1, pid_bob, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    pid_bob,
                    Cred {
                        identity: id_bob,
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();

            // 1. `eval_getcreds` reflects `/etc/sudoers`, NOT hardcoded `"wheel"`!
            let creds_a = actor.eval_getcreds(pid_alice).await.unwrap();
            assert!(!creds_a.can_sudo, "alice denied in /etc/sudoers must have can_sudo=false");
            let creds_b = actor.eval_getcreds(pid_bob).await.unwrap();
            assert!(creds_b.can_sudo, "bob allowed via %ops in /etc/sudoers must have can_sudo=true");

            // 2. `Call::Sudo` for `alice` (in `wheel`, denied in `/etc/sudoers`) -> EPERM even with valid password!
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: pid_alice,
                    umask: 0o022,
                    calls: vec![abi::Call::Sudo {
                        password: pw_alice.into(),
                        revoke: false,
                    }],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            let res_a = rx.await.unwrap();
            assert_eq!(
                res_a[0].clone().into_result().unwrap_err().errno,
                Errno::EPERM,
                "R2-H9: wheel member denied by /etc/sudoers must fail EPERM"
            );

            // 3. `Call::Sudo` for `bob` (non-wheel, allowed via `%ops`) -> EACCES on empty/wrong pw, Ok on right pw -> uid 0!
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: pid_bob,
                    umask: 0o022,
                    calls: vec![abi::Call::Sudo {
                        password: String::new(),
                        revoke: false,
                    }],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            assert_eq!(
                rx.await.unwrap()[0].clone().into_result().unwrap_err().errno,
                Errno::EACCES
            );
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: pid_bob,
                    umask: 0o022,
                    calls: vec![abi::Call::Sudo {
                        password: pw_bob.into(),
                        revoke: false,
                    }],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            rx.await
                .unwrap()[0]
                .clone()
                .into_result()
                .expect("R2-H9: non-wheel homed user allowed via %ops in /etc/sudoers must succeed");
            assert_eq!(actor.vfs.process_cred(pid_bob).unwrap().identity.id, 0);
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_h10_and_r2_m16_ephemeral_ro_cmdline_and_volatile_oneshot_not_committed() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-h10-m16-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });

            // Seed ESP cleanly.
            let (esp_rw, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);

            // 1. R2-H10: Non-volatile `NativeRootSpec::Ephemeral` generates `root=tmpfs:ephemeral ro`!
            esp_rw.close_clean().await.unwrap();
            let eph_ro_profile = NativeBootProfile {
                root: NativeRootSpec::Ephemeral,
                volatile: false,
                ..NativeBootProfile::default()
            };
            let res_eph_ro = resolve_native_stage1_esp_with_policy(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &eph_ro_profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(
                res_eph_ro.cmdline.contains("root=tmpfs:ephemeral ro"),
                "non-volatile ephemeral cmdline must use ro (R2-H10): {}",
                res_eph_ro.cmdline
            );
            assert!(!res_eph_ro.locked_policy.volatile_mode);
            assert_eq!(
                res_eph_ro.boot_esp_publisher_pins,
                crate::ext_ctl::BootEspPublisherPinsState::Absent
            );
            res_eph_ro.esp.close_clean().await.unwrap();

            // 2. R2-M16: Volatile BLS oneshot entry (`systemd.volatile=yes` in BLS cmdline while
            //    `boot_profile.volatile == false`) MUST NOT unlink or commit `loader/oneshot`!
            let (esp_rw2, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            let loader_h = esp_rw2.lookup(&rcred, &esp_rw2.root(), "loader").await.unwrap().handle;
            let entries_h = esp_rw2.lookup(&rcred, &loader_h, "entries").await.unwrap().handle;
            let (_, oh) = esp_rw2
                .create(&rcred, &entries_h, "os-vol.conf", 0o644, &wo)
                .await
                .unwrap();
            esp_rw2
                .write_at(
                    &oh,
                    b"title Volatile Oneshot\nlinux /vmlinuz-os-wasm\noptions root=tmpfs:ephemeral rw systemd.volatile=yes os.usr=current init=/usr/bin/init\n",
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            esp_rw2.release(&oh).await.unwrap();
            let (_, oh) = esp_rw2
                .create(&rcred, &loader_h, "oneshot", 0o644, &wo)
                .await
                .unwrap();
            esp_rw2
                .write_at(&oh, b"os-vol.conf\n", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            esp_rw2.release(&oh).await.unwrap();
            esp_rw2.commit_tx_group().await.unwrap();
            esp_rw2.close_clean().await.unwrap();

            let res_vol = resolve_native_stage1_esp_with_policy(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &NativeBootProfile::default(),
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(res_vol.locked_policy.volatile_mode);
            assert!(res_vol.esp_ro, "volatile boot must reopen ESP strictly RO");
            assert!(res_vol.active.oneshot_used);
            // `loader/oneshot` MUST still exist on ESP (zero persistent ESP commit in volatile mode)!
            let still_present = native_cowfs_read_file(&res_vol.esp, &["loader", "oneshot"])
                .await
                .expect("R2-M16: volatile boot must NOT unlink or commit loader/oneshot");
            assert_eq!(String::from_utf8_lossy(&still_present).trim(), "os-vol.conf");
            res_vol.esp.close_clean().await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_b1_fresh_overlay_on_protected_ancestor_rejects_foreign_bottom_lower() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-b1-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r3-b1-stage1".into()),
                750,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["sysroot", "tmp"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let s1_tmp = stage1_mem
                .lookup(&rcred, &stage1_mem.root(), "tmp")
                .await
                .unwrap()
                .handle;
            stage1_mem
                .mkdir(&rcred, &s1_tmp, "fake_etc", 0o755)
                .await
                .unwrap();

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-b1-root".into()),
                751,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "tmp", "mnt"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&rcred, &root_mem.root(), "etc").await.unwrap().handle;
            let os_h = root_mem.mkdir(&rcred, &etc_h, "os", 0o755).await.unwrap().handle;
            root_mem.mkdir(&rcred, &os_h, "homed-keys", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &etc_h, "os-trust", 0o755).await.unwrap();
            let usr_h = root_mem.lookup(&rcred, &root_mem.root(), "usr").await.unwrap().handle;
            root_mem.mkdir(&rcred, &usr_h, "lib", 0o755).await.unwrap();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = root_mem.create(&rcred, &etc_h, "os-release", 0o444, &wo).await.unwrap();
            root_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();
            let tmp_h = root_mem.lookup(&rcred, &root_mem.root(), "tmp").await.unwrap().handle;
            let fake_etc = root_mem
                .mkdir(&rcred, &tmp_h, "fake_etc", 0o755)
                .await
                .unwrap()
                .handle;
            let (_, foh) = root_mem
                .create(&rcred, &fake_etc, "os-release", 0o644, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(&foh, b"ID=forged\n", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&foh).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            actor.boot_volatile_mode = false;
            actor.vfs.set_volatile_overlay_allowed(false);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // 1. Stage 1 `/sysroot/etc` overlay with foreign bottom lower MUST fail `EPERM`!
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        "/sysroot/etc",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/tmp/fake_etc"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM,
                "Stage 1 /sysroot/etc overlay with foreign bottom lower must fail EPERM"
            );

            // Switch to Stage 2 root.
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor.vfs.chroot(1, ".").await.unwrap();
            actor.vfs.chdir(1, "/").await.unwrap();

            // 2. Stage 2 `mount -t overlay -o lowerdir=/tmp/fake_etc /etc` MUST fail `EPERM`!
            for (target, opts) in [
                ("/etc", "lowerdir=/tmp/fake_etc"),
                ("//etc/.", "lowerdir=/tmp/fake_etc"),
                ("/etc", "lowerdir=/etc:/tmp/fake_etc"),
                ("/etc/os", "lowerdir=/tmp/fake_etc"),
                ("/usr", "lowerdir=/tmp/fake_etc"),
                ("/usr/lib", "lowerdir=/tmp/fake_etc"),
            ] {
                assert_eq!(
                    actor
                        .mount_checked(1, "overlay", target, Some("overlay"), 0, Some(opts))
                        .await
                        .unwrap_err(),
                    Errno::EPERM,
                    "R3-B1: overlay mount on {target} with {opts} must fail EPERM"
                );
            }

            // 3. Relative `.` from `cwd=/etc` with foreign bottom lower MUST also fail `EPERM`!
            actor.vfs.chdir(1, "/etc").await.unwrap();
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        ".",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/tmp/fake_etc"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
            actor.vfs.chdir(1, "/").await.unwrap();

            // 4. Genuine `/etc/os-release` remains untouched!
            let os_rel = read_vfs_file_as_root(&actor.vfs, "/etc/os-release")
                .await
                .unwrap();
            assert_eq!(os_rel, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m8_dm_cowfs_handle_dropped_from_dm_cowfs_mounts_on_unmount() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m8-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m8-root".into()),
                752,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["mnt", "img"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let mnt_h = root_mem.lookup(&rcred, &root_mem.root(), "mnt").await.unwrap().handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;

            // Create a 4 MiB LUKS2 backing file, unlock via `DmCryptRegistry`, format CowFs inside.
            let img_len = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
            let mut raw = vec![0u8; img_len as usize];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                os_luks2::format_to_writer(
                    &mut cur,
                    b"r3-m8-pass",
                    &os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    },
                )
                .unwrap();
            }
            write_file_on_vfs(&actor.vfs, "/img/enc.luks", &raw, 0o600)
                .await
                .unwrap();
            let fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/img/enc.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, fd).unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                b"r3-m8-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            actor.vfs.close(1, fd).await.unwrap();

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "r3-m8-vol".into(),
                    "/img/enc.luks".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();
            let (dm_dev, dm_guard) = dm_reg.acquire_mount("r3-m8-vol", true).unwrap();
            let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
            let store = os_cowfs::format_block_store(blk, VolumeId("vol-r3-m8".into()))
                .await
                .unwrap();
            let vid = store.volume_id();
            CowFs::format_volume(
                &store,
                &store,
                vid.clone(),
                0,
                0,
                0o755,
                Timespec {
                    sec: 1_700_000_000,
                    nsec: 0,
                },
            )
            .await
            .unwrap();
            let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let weak_fs = Rc::downgrade(&dm_fs);
            let backing = build_dm_cowfs_mount_backing(
                &actor.dm_cowfs_mounts,
                &actor.detached_dm_cowfs_to_close,
                dm_fs,
                false,
                dm_guard,
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    backing,
                    None,
                    "/dev/mapper/r3-m8-vol",
                    "/mnt/enc",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(actor.dm_cowfs_mounts.borrow().len(), 1);
            assert!(weak_fs.upgrade().is_some());

            // Unmount `/mnt/enc` -> strong handle MUST be dropped immediately from `dm_cowfs_mounts`!
            actor.vfs.umount2(1, "/mnt/enc", 0).await.unwrap();
            assert!(
                actor.dm_cowfs_mounts.borrow().is_empty(),
                "R3-M8: dm_cowfs_mounts must drop strong Rc<DmCowFs> on unmount"
            );
            assert!(
                weak_fs.upgrade().is_none(),
                "R3-M8: unmounted DmCowFs must not be retained alive by dm_cowfs_mounts"
            );
            // `dm_guard` was released on unmount, so removing the dm-crypt mapping succeeds immediately!
            dm_reg.remove_mapping(&rcred, "r3-m8-vol").await.unwrap();
            assert!(actor.close_all_cowfs_clean().await.unwrap());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m18_failed_stage1_early_confext_prep_cleans_up_run_mounts_and_cached_bases() {
        use os_cowfs::{CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec};
        use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};

        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m18-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mldsa_seed = [0x93u8; 32];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .unwrap();
            let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let now_u64 = now_secs();
            let pin = PublisherPin {
                key_id: "r3-m18-k1".into(),
                mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
                scope: CatalogScope::Private,
                publisher: "r3-m18-pub".into(),
                revoked: false,
            };
            let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
            let mk_file = |path: &str, mode: u16, content: &[u8]| CowPackEntry {
                path: path.to_string(),
                kind: CowPackEntryKind::File(content.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let (raw, res) = pack_entries_to_cowpack_vec(
                &[
                    mk_file(
                        "/etc/extension-release.d/extension-release.10-early-m18",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=initrd\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/etc/early-m18.conf", 0o644, b"ok=1\n"),
                ],
                &CowPackOptions::default(),
            )
            .unwrap();
            let manifest = CatalogDdiManifestV4 {
                schema_version: os_image::CATALOG_DDI_VERSION,
                publisher: "r3-m18-pub".into(),
                scope: CatalogScope::Private,
                kind: DdiKind::Confext,
                slug: "10-early-m18".into(),
                version: "1.0.0".into(),
                publisher_key_id: "r3-m18-k1".into(),
                key_epoch: 1,
                root_digest_sha384: res.root_digest.to_hex(),
                encryption_mode: None,
                oci_ref: None,
                volume_id: None,
                tenant: None,
                description: None,
                architecture: Some("wasm32".into()),
                size_bytes: Some(raw.len() as u64),
                created_at: Some(now_u64),
                release_seq: None,
            };
            let man_json = serde_json::to_vec(&manifest).unwrap();
            let sig_json = serde_json::to_vec(
                &os_image::sign_catalog_ddi_v4(&man_json, &mldsa_seed, &slh_sk).unwrap(),
            )
            .unwrap();

            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);

            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m18-stage1".into()),
                753,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["sysroot", "run"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let run_h = stage1_mem.lookup(&rcred, &stage1_mem.root(), "run").await.unwrap().handle;
            let run_os = stage1_mem.mkdir(&rcred, &run_h, "os", 0o755).await.unwrap().handle;
            // Obstruct `/run/os/early-confext-lowers` with a DIRECTORY so writing the lowers file
            // fails AFTER the early confext is mounted into `/run/os/early-confexts/10-early-m18`
            // and `base_etc`/`base_opt`/`host_os_release` are cached!
            stage1_mem
                .mkdir(&rcred, &run_os, "early-confext-lowers", 0o755)
                .await
                .unwrap();

            let sysroot_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m18-sysroot".into()),
                754,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let etc_h = sysroot_mem.mkdir(&rcred, &sysroot_mem.root(), "etc", 0o755).await.unwrap().handle;
            sysroot_mem.mkdir(&rcred, &sysroot_mem.root(), "opt", 0o755).await.unwrap();
            let trust_h = sysroot_mem.mkdir(&rcred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            let (_, oh) = sysroot_mem.create(&rcred, &etc_h, "os-release", 0o444, &wo).await.unwrap();
            sysroot_mem
                .write_at(&oh, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(), abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, ph) = sysroot_mem.create(&rcred, &trust_h, "publisher-pins.json", 0o444, &wo).await.unwrap();
            sysroot_mem.write_at(&ph, &pins_json, abi::fs::WriteAt::Offset(0)).await.unwrap();
            sysroot_mem.release(&ph).await.unwrap();

            let extra_fs = Rc::new(MemFs::new(
                FsId("mem:r3-m18-extra".into()),
                755,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let cdir = extra_fs.mkdir(&rcred, &extra_fs.root(), "confext", 0o755).await.unwrap().handle;
            for (n, b) in [
                ("10-early-m18_1.0.0.raw", &raw),
                ("10-early-m18_1.0.0.manifest.json", &man_json),
                ("10-early-m18_1.0.0.sig.json", &sig_json),
            ] {
                let (_, eh) = extra_fs.create(&rcred, &cdir, n, 0o644, &wo).await.unwrap();
                extra_fs.write_at(&eh, b, abi::fs::WriteAt::Offset(0)).await.unwrap();
                extra_fs.release(&eh).await.unwrap();
            }

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            actor.stage1_extra_fs = Some(extra_fs);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(sysroot_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // 1. Failing Stage 1 prep MUST clean up `/run` per-extension mounts AND cached base handles!
            actor
                .prepare_stage1_sysroot_early_confexts()
                .await
                .expect_err("obstructed early-confext-lowers must fail Stage 1 prep");
            assert!(
                actor.ext.early_confext_mount_ids.is_empty(),
                "R3-M18: /run per-extension mount tracking must be cleaned up on failure"
            );
            assert!(
                actor.ext.base_etc.is_none()
                    && actor.ext.base_opt.is_none()
                    && actor.ext.host_os_release.is_none(),
                "R3-M18: cached base handles and host_os_release must be cleared on failure"
            );
            assert!(
                actor.ext.stage1_satisfied_initrd_confexts.is_empty() && !actor.ext.confext_merged
            );
            assert_eq!(
                actor
                    .vfs
                    .statat(
                        1,
                        StartAnchor::Root,
                        "/run/os/early-confexts/10-early-m18",
                        false,
                    )
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "R3-M18: per-extension mountpoint dir must be unmounted and removed on failure"
            );

            // 2. Remove obstruction and retry -> succeeds cleanly with zero stale mounts!
            actor
                .vfs
                .unlinkat(1, StartAnchor::Root, "/run/os/early-confext-lowers", true)
                .await
                .unwrap();
            actor
                .prepare_stage1_sysroot_early_confexts()
                .await
                .expect("retry after cleaning up obstruction must succeed cleanly");
            assert_eq!(actor.ext.early_confext_mount_ids.len(), 1);
            assert!(actor.ext.base_etc.is_some());
            assert_eq!(
                actor
                    .ext
                    .stage1_satisfied_initrd_confexts
                    .get("10-early-m18")
                    .map(String::as_str),
                Some("1.0.0")
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m19_stage2_skips_mnt_tmpfs_when_fstab_defines_mnt() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m19-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);

            // Boot with `/etc/fstab` explicitly defining an active `/mnt` mount!
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m19-root".into()),
                756,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var", "mnt", "run", "tmp"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem.lookup(&rcred, &root_mem.root(), "etc").await.unwrap().handle;
            let (_, fh) = root_mem.create(&rcred, &etc_h, "fstab", 0o644, &wo).await.unwrap();
            root_mem
                .write_at(&fh, b"/dev/vd1 /mnt cowfs defaults 0 0\n", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&fh).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            let root_dev = actor.vfs.statat(1, StartAnchor::Root, "/", false).await.unwrap().dev;
            actor.apply_stage2_amutable_layout().await.unwrap();
            let mnt_st = actor.vfs.statat(1, StartAnchor::Root, "/mnt", false).await.unwrap();
            assert_eq!(
                mnt_st.dev, root_dev,
                "R3-M19: Stage 2 must NOT auto-mount tmpfs on /mnt when /etc/fstab defines /mnt"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m20_sudoers_account_snapshot_includes_etc_hostname() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m20-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m20-sudo".into()),
                757,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "home", "root"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;

            // Seed `/etc/hostname` = `workstation.internal` and host-qualified `/etc/sudoers`:
            // - `alice` is granted on `workstation` AND denied on foreign `otherhost` (previously
            //   BOTH broke when `/etc/hostname` was omitted from `VfsAccountFs`!).
            // - `bob` is granted ONLY on foreign `otherhost` (must remain denied on `workstation`!).
            write_file_on_vfs(
                &actor.vfs,
                "/etc/passwd",
                os_kernel::accounts::DEFAULT_PASSWD.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/group",
                os_kernel::accounts::DEFAULT_GROUP.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/shadow",
                os_kernel::accounts::DEFAULT_SHADOW.as_bytes(),
                0o600,
            )
            .await
            .unwrap();
            write_file_on_vfs(&actor.vfs, "/etc/hostname", b"workstation.internal\n", 0o644)
                .await
                .unwrap();
            let sudoers = "root ALL=(ALL:ALL) ALL\nalice workstation=(ALL:ALL) ALL\nalice otherhost=(ALL:ALL) !ALL\nbob otherhost=(ALL:ALL) ALL\n";
            write_file_on_vfs(&actor.vfs, "/etc/sudoers", sudoers.as_bytes(), 0o440)
                .await
                .unwrap();

            // Verify `VfsAccountFs::load` snapshots `/etc/hostname`.
            let snap = VfsAccountFs::load(&actor.vfs, &[]).await.unwrap();
            assert_eq!(
                os_kernel::accounts::AccountFs::read_file(&snap, "/etc/hostname").unwrap(),
                b"workstation.internal\n"
            );

            let (sk, signer) = make_homed_signer(0x75, false);
            let pw_alice = "alice-host-pass";
            let pw_bob = "bob-host-pass";
            let (rec_a, priv_a) = make_alice_record(
                1,
                "Alice Host Allowed",
                60001,
                vec![],
                "/bin/sh",
                make_argon2id_phc(pw_alice, [0x75u8; 16]),
            );
            let signed_a = sign_homed_record(&sk, &signer.key_id, rec_a, Some(priv_a));
            let priv_b = abi::homed::HomedPrivileged {
                hashed_password: vec![make_argon2id_phc(pw_bob, [0x76u8; 16])],
            };
            let rec_b = abi::homed::HomedRecord {
                format: abi::homed::HOMED_RECORD_FORMAT.into(),
                version: abi::homed::HOMED_RECORD_VERSION,
                user_name: "bob".into(),
                uid: 60002,
                gid: 60002,
                real_name: "Bob Foreign Host".into(),
                home_directory: "/home/bob".into(),
                shell: "/bin/sh".into(),
                member_of: vec![],
                environment: Vec::new(),
                storage: abi::homed::HomedStorage::Luks2 {
                    image_path: "/home/bob.home".into(),
                    luks_uuid: "bbbbbbbb-cccc-4ddd-8eee-fffffffffff2".into(),
                    luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                    luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                quota_bytes: None,
                pqc_pubkey_b64: None,
                revision: 1,
                last_change_usec: 1_700_000_000_000_000,
                privileged_hash_sha384: crate::homed_seam::compute_privileged_hash_sha384(&priv_b)
                    .unwrap(),
            };
            let signed_b = sign_homed_record(&sk, &signer.key_id, rec_b, Some(priv_b));
            let static_pw = os_kernel::accounts::parse_passwd(os_kernel::accounts::DEFAULT_PASSWD).unwrap();
            let static_gr = os_kernel::accounts::parse_group(os_kernel::accounts::DEFAULT_GROUP).unwrap();
            actor
                .homed
                .registry
                .register_active(signed_a, &static_pw, &static_gr, "/home/alice")
                .unwrap();
            actor
                .homed
                .registry
                .register_active(signed_b, &static_pw, &static_gr, "/home/bob")
                .unwrap();

            for (uid, name) in [(60001u32, "alice"), (60002u32, "bob")] {
                let id = Identity {
                    id: uid,
                    group: uid,
                    groups: BTreeSet::from([uid]),
                };
                let mut spec = SpawnSpec::new(
                    name,
                    LocalCred::local_only(id.clone(), 0o022),
                    HOST_LABEL,
                );
                spec.ppid = Some(1);
                let pid = actor
                    .proc_table
                    .borrow_mut()
                    .spawn(spec, now_secs())
                    .unwrap()
                    .pid;
                actor.vfs.fork_process(1, pid, 0).unwrap();
                actor
                    .vfs
                    .set_cred(
                        pid,
                        Cred {
                            identity: id,
                            umask: 0o022,
                            token: None,
                        },
                    )
                    .unwrap();
                let creds = actor.eval_getcreds(pid).await.unwrap();
                if uid == 60001 {
                    assert!(
                        creds.can_sudo,
                        "R3-M20: alice granted on workstation (and denied only on otherhost) must have can_sudo=true"
                    );
                } else {
                    assert!(
                        !creds.can_sudo,
                        "R3-M20: bob granted only on otherhost must have can_sudo=false on workstation"
                    );
                }
            }
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_h7_lazy_mnt_detach_dirty_dm_cowfs_preserves_committed_data() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r4-h7-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r4-h7-root".into()),
                761,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["mnt", "img"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let mnt_h = root_mem
                .lookup(&rcred, &root_mem.root(), "mnt")
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Create a 4 MiB LUKS2 backing file, unlock via `DmCryptRegistry`, format CowFs inside.
            let img_len = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
            let mut raw = vec![0u8; img_len as usize];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                os_luks2::format_to_writer(
                    &mut cur,
                    b"r4-h7-pass",
                    &os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    },
                )
                .unwrap();
            }
            write_file_on_vfs(&actor.vfs, "/img/enc.luks", &raw, 0o600)
                .await
                .unwrap();
            let fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/img/enc.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, fd).unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                b"r4-h7-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            actor.vfs.close(1, fd).await.unwrap();

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "r4-h7-vol".into(),
                    "/img/enc.luks".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            // Format the CowFs volume inside the dm-crypt container once.
            {
                let (dm_dev, dm_guard) = dm_reg.acquire_mount("r4-h7-vol", true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::format_block_store(blk, VolumeId("vol-r4-h7".into()))
                    .await
                    .unwrap();
                let vid = store.volume_id();
                CowFs::format_volume(
                    &store,
                    &store,
                    vid,
                    0,
                    0,
                    0o755,
                    Timespec {
                        sec: 1_700_000_000,
                        nsec: 0,
                    },
                )
                .await
                .unwrap();
                drop(dm_guard);
            }

            // Helper to open & mount the RW DmCowFs at `/mnt/enc`.
            async fn mount_dm(
                actor: &KernelActor,
                dm_reg: &Arc<vfs::drivers::dmcrypt::DmCryptRegistry>,
                rcred: &Cred,
            ) -> crate::homed_ctl::DmCowFs {
                let (dm_dev, dm_guard) = dm_reg.acquire_mount("r4-h7-vol", true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::open_block_store(blk).await.unwrap();
                let vid = store.volume_id();
                let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                    CowFs::open(
                        Rc::new(store.clone()),
                        Rc::new(store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        CowFsConfig::local_native(Rc::clone(&actor.clock)),
                    )
                    .await
                    .unwrap(),
                );
                let backing = build_dm_cowfs_mount_backing(
                    &actor.dm_cowfs_mounts,
                    &actor.detached_dm_cowfs_to_close,
                    Rc::clone(&dm_fs),
                    false,
                    dm_guard,
                );
                actor
                    .vfs
                    .mount_on_namespace(
                        &actor.vfs.system_namespace(),
                        rcred,
                        backing,
                        None,
                        "/dev/mapper/r4-h7-vol",
                        "/mnt/enc",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                dm_fs
            }

            // 1. Lazy `MNT_DETACH` (flags=2) with NO open FDs after writing uncommitted data:
            //    `on_release` MUST queue the dirty `DmCowFs` into `detached_dm_cowfs_to_close`
            //    (NOT drop it dirty!), and draining MUST commit all data before releasing `dm_guard`!
            let dm_fs1 = mount_dm(&actor, &dm_reg, &rcred).await;
            let f1 = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/enc/lazy1.txt",
                    abi::O_CREAT | abi::O_WRONLY,
                    0o644,
                )
                .await
                .unwrap();
            actor.vfs.pwrite(1, f1, b"lazy-detach-data-1", 0).await.unwrap();
            actor.vfs.close(1, f1).await.unwrap();
            assert!(dm_fs1.has_dirty_overlay());
            drop(dm_fs1);

            actor.vfs.umount2(1, "/mnt/enc", 2).await.unwrap();
            assert!(actor.dm_cowfs_mounts.borrow().is_empty());
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "R4-H7: dirty DmCowFs detached via MNT_DETACH must be queued for async flush/close"
            );
            actor.drain_detached_dm_cowfs_to_close().await.unwrap();
            assert!(actor.detached_dm_cowfs_to_close.borrow().is_empty());

            // 2. Lazy `MNT_DETACH` WITH an open writable FD, writing MORE bytes AFTER `MNT_DETACH`,
            //    then closing the FD -> `on_release` captures dirty `DmCowFs`, and `close_all_cowfs_clean`
            //    commits it before shutting down!
            let dm_fs2 = mount_dm(&actor, &dm_reg, &rcred).await;
            // First verify `lazy1.txt` survived reopen from disk!
            let read1 = read_vfs_file_as_root(&actor.vfs, "/mnt/enc/lazy1.txt")
                .await
                .expect("R4-H7: lazy1.txt must survive MNT_DETACH and reopen");
            assert_eq!(read1, b"lazy-detach-data-1");

            let f2 = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/enc/lazy2.txt",
                    abi::O_CREAT | abi::O_WRONLY,
                    0o644,
                )
                .await
                .unwrap();
            actor.vfs.umount2(1, "/mnt/enc", 2).await.unwrap();
            // Write AFTER `MNT_DETACH` returned, then close!
            actor
                .vfs
                .pwrite(1, f2, b"post-detach-open-fd-write", 0)
                .await
                .unwrap();
            drop(dm_fs2);
            actor.vfs.close(1, f2).await.unwrap();
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "R4-H7: final FD close on lazy-detached dirty DmCowFs must queue flush/close"
            );
            // Drain & verify `lazy2.txt` persisted durably to the LUKS2 block store!
            actor.drain_detached_dm_cowfs_to_close().await.unwrap();

            let (dm_dev_chk, dm_guard_chk) = dm_reg.acquire_mount("r4-h7-vol", false).unwrap();
            let blk_chk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev_chk));
            let store_chk = os_cowfs::open_block_store(blk_chk).await.unwrap();
            let vid_chk = store_chk.volume_id();
            let ro_fs = CowFs::open(
                Rc::new(store_chk.clone()),
                Rc::new(store_chk),
                vid_chk,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(Rc::clone(&actor.clock)),
            )
            .await
            .unwrap();
            let ent2 = ro_fs.lookup(&rcred, &ro_fs.root(), "lazy2.txt").await.unwrap();
            let mut ro_opts = abi::fs::OpenOptions::new();
            ro_opts.read(true);
            let open2 = ro_fs.open(&rcred, &ent2.handle, &ro_opts).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = ro_fs.read_at(&open2, &mut buf, 0).await.unwrap();
            ro_fs.release(&open2).await.unwrap();
            ro_fs.close_clean().await.unwrap();
            drop(dm_guard_chk);
            assert_eq!(
                &buf[..n],
                b"post-detach-open-fd-write",
                "R4-H7: post-MNT_DETACH open-FD write must be durably committed on release"
            );

            assert!(actor.close_all_cowfs_clean().await.unwrap());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_m11_rollback_stage1_early_confexts_retains_failed_detach_tracking() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r4-m11-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r4-m11-root".into()),
                762,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let run_h = root_mem.mkdir(&rcred, &root_mem.root(), "run", 0o755).await.unwrap().handle;
            let os_h = root_mem.mkdir(&rcred, &run_h, "os", 0o755).await.unwrap().handle;
            let ec_h = root_mem.mkdir(&rcred, &os_h, "early-confexts", 0o700).await.unwrap().handle;
            root_mem.mkdir(&rcred, &ec_h, "10-early", 0o700).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            let mnt_path = "/run/os/early-confexts/10-early".to_string();
            let sys_ns = actor.vfs.system_namespace();
            let conf_mem = Rc::new(MemFs::new(
                FsId("mem:r4-m11-conf".into()),
                763,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mid = actor
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &rcred,
                    Rc::new(MountBacking::new(conf_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "early-confext:10-early",
                    &mnt_path,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.ext.early_confext_mount_ids.push((mnt_path.clone(), mid));

            // Stack an obstructing over-mount on top of `mnt_path` so `umount2_expected(..., Some(mid))`
            // does NOT detach `mid` (the underlying mount stays attached in `sys_ns`).
            let obstruct_mem = Rc::new(MemFs::new(
                FsId("mem:r4-m11-obstruct".into()),
                764,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let obstruct_mid = actor
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &rcred,
                    Rc::new(MountBacking::new(
                        obstruct_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "obstruct",
                    &mnt_path,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            actor
                .rollback_stage1_early_confexts(std::slice::from_ref(&mnt_path))
                .await;
            assert!(
                sys_ns.borrow().contains_mount(mid),
                "obstructed early confext mount is still attached"
            );
            assert_eq!(
                actor.ext.early_confext_mount_ids,
                vec![(mnt_path.clone(), mid)],
                "R4-M11: rollback_stage1_early_confexts must retain mount ID whose detach did not complete"
            );

            // Remove the obstructing over-mount and retry rollback -> now detaches cleanly!
            actor
                .vfs
                .umount2_expected(1, &mnt_path, 2, Some(obstruct_mid))
                .await
                .unwrap();
            actor
                .rollback_stage1_early_confexts(std::slice::from_ref(&mnt_path))
                .await;
            assert!(
                !sys_ns.borrow().contains_mount(mid),
                "retry rollback must detach the retained early confext mount"
            );
            assert!(
                actor.ext.early_confext_mount_ids.is_empty(),
                "tracking must clear once detach actually succeeds"
            );

            // R5-L9: An already-gone mount ID (`!sys_ns.contains_mount(mid)`) MUST be dropped
            // cleanly during rollback instead of being retained forever when `umount2_expected`
            // would fail on the missing path!
            let gone_path = "/run/os/early-confexts/99-already-gone".to_string();
            actor
                .ext
                .early_confext_mount_ids
                .push((gone_path, vfs::MountId(999_999)));
            actor.rollback_stage1_early_confexts(&[]).await;
            assert!(
                actor.ext.early_confext_mount_ids.is_empty(),
                "R5-L9: rollback_stage1_early_confexts must drop mount IDs no longer in sys_ns"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r5_h7_transient_detached_dm_close_clean_error_retains_dirty_fs_and_retries() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r5-h7-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r5-h7-root".into()),
                765,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mnt_h = root_mem
                .mkdir(&rcred, &root_mem.root(), "mnt", 0o755)
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Create a formatted LUKS2 + CowFs image and open dm-crypt mapping.
            let img_fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/r5-h7.img",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            let img_size = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
            let mut raw = vec![0u8; img_size as usize];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                let fmt = os_luks2::FormatOptions {
                    data_offset: Some(1024 * 1024),
                    hdr_size: Some(65_536),
                    kdf: os_luks2::kdf::KdfParams::Argon2id {
                        time: 1,
                        memory_kib: 47_104,
                        cpus: 1,
                    },
                    ..os_luks2::FormatOptions::default()
                };
                let _ = os_luks2::format_to_writer(&mut cur, b"r5-h7-pass", &fmt).unwrap();
            }
            actor.vfs.ftruncate(1, img_fd, img_size).await.unwrap();
            actor
                .vfs
                .pwrite(1, img_fd, &raw[..1024 * 1024], 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, img_fd).unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&raw[..1024 * 1024]),
                b"r5-h7-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            actor.vfs.close(1, img_fd).await.unwrap();

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "r5-h7-vol".into(),
                    "/r5-h7.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();
            {
                let (dm_dev0, dm_guard0) = dm_reg.acquire_mount("r5-h7-vol", true).unwrap();
                let blk0 = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev0));
                let store0 = os_cowfs::format_block_store(blk0, VolumeId("vol-r5-h7".into()))
                    .await
                    .unwrap();
                let vid0 = store0.volume_id();
                CowFs::format_volume(
                    &store0,
                    &store0,
                    vid0,
                    0,
                    0,
                    0o755,
                    Timespec {
                        sec: 1_700_000_000,
                        nsec: 0,
                    },
                )
                .await
                .unwrap();
                drop(dm_guard0);
            }

            let (dm_dev, dm_guard) = dm_reg.acquire_mount("r5-h7-vol", true).unwrap();
            let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
            let store = os_cowfs::open_block_store(blk).await.unwrap();
            let vid = store.volume_id();
            let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let backing = build_dm_cowfs_mount_backing(
                &actor.dm_cowfs_mounts,
                &actor.detached_dm_cowfs_to_close,
                Rc::clone(&dm_fs),
                false,
                dm_guard,
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    backing,
                    None,
                    "/dev/mapper/r5-h7-vol",
                    "/mnt/enc",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Write uncommitted data to the RW DmCowFs and drop local Rc before MNT_DETACH.
            let fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/enc/transient.txt",
                    abi::O_CREAT | abi::O_WRONLY,
                    0o644,
                )
                .await
                .unwrap();
            actor
                .vfs
                .pwrite(1, fd, b"r5-h7-survives-transient-close-err", 0)
                .await
                .unwrap();
            actor.vfs.close(1, fd).await.unwrap();
            assert!(dm_fs.has_dirty_overlay());
            drop(dm_fs);

            // 1. Call::Umount2 with MNT_DETACH while a transient close_clean error is injected:
            //    MUST surface Err(EIO), re-queue (fs, dm_guard), keep dirty overlay intact, AND
            //    keep dm_guard alive (pinning the dm-crypt mapper EBUSY)!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let umount_ret = actor
                .eval_single_call(
                    1,
                    0,
                    Call::Umount2 {
                        target: "/mnt/enc".into(),
                        flags: 2,
                    },
                    &BTreeMap::new(),
                    &mut HashMap::new(),
                )
                .await;
            let umount_err = umount_ret
                .into_result()
                .expect_err("R5-H7: Call::Umount2 must surface detached DmCowFs drain error");
            assert_eq!(umount_err.errno, Errno::EIO);
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "R5-H7: failed close_clean must re-queue dirty (DmCowFs, dm_guard) for retry"
            );
            assert!(
                actor.detached_dm_cowfs_to_close.borrow()[0]
                    .0
                    .has_dirty_overlay(),
                "R5-H7: re-queued DmCowFs must still retain uncommitted dirty overlay"
            );
            assert_eq!(
                dm_reg
                    .remove_mapping(&rcred, "r5-h7-vol")
                    .await
                    .unwrap_err(),
                Errno::EBUSY,
                "R5-H7: dm_guard must remain alive while dirty DmCowFs awaits retry"
            );

            // 2. close_all_cowfs_clean while transient error recurs: MUST propagate Err, refuse to
            //    mark actor.closed = true, and still retain (fs, dm_guard)!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let close_err = actor
                .close_all_cowfs_clean()
                .await
                .expect_err("R5-H7: close_all_cowfs_clean must fail if detached DmCowFs flush fails");
            assert!(
                close_err.contains("detached dm cowfs close_clean"),
                "unexpected close error: {close_err}"
            );
            assert!(!actor.closed, "R5-H7: failed shutdown must not set actor.closed = true");
            assert_eq!(actor.detached_dm_cowfs_to_close.borrow().len(), 1);
            assert_eq!(
                dm_reg
                    .remove_mapping(&rcred, "r5-h7-vol")
                    .await
                    .unwrap_err(),
                Errno::EBUSY,
                "R5-H7: dm_guard must remain alive after failed shutdown attempt"
            );

            // 3. Retry succeeds cleanly, commits dirty data durably, and releases dm_guard!
            actor
                .drain_detached_dm_cowfs_to_close()
                .await
                .expect("R5-H7: retry drain must succeed once transient error clears");
            assert!(actor.detached_dm_cowfs_to_close.borrow().is_empty());

            // Verify uncommitted data actually survived the transient error and committed to disk!
            let (dm_dev_chk, dm_guard_chk) = dm_reg.acquire_mount("r5-h7-vol", false).unwrap();
            let blk_chk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev_chk));
            let store_chk = os_cowfs::open_block_store(blk_chk).await.unwrap();
            let vid_chk = store_chk.volume_id();
            let ro_fs = CowFs::open(
                Rc::new(store_chk.clone()),
                Rc::new(store_chk),
                vid_chk,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(Rc::clone(&actor.clock)),
            )
            .await
            .unwrap();
            let ent = ro_fs
                .lookup(&rcred, &ro_fs.root(), "transient.txt")
                .await
                .unwrap();
            let mut ro_opts = abi::fs::OpenOptions::new();
            ro_opts.read(true);
            let open = ro_fs.open(&rcred, &ent.handle, &ro_opts).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = ro_fs.read_at(&open, &mut buf, 0).await.unwrap();
            ro_fs.release(&open).await.unwrap();
            ro_fs.close_clean().await.unwrap();
            drop(dm_guard_chk);
            assert_eq!(
                &buf[..n],
                b"r5-h7-survives-transient-close-err",
                "R5-H7: uncommitted writes must survive transient close_clean error and commit on retry"
            );

            assert!(actor.close_all_cowfs_clean().await.unwrap());
            assert!(actor.closed);
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r6_m20_unrelated_umount2_does_not_inherit_prior_detached_drain_error() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r6-m20-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r6-m20-root".into()),
                766,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mnt_h = root_mem
                .mkdir(&rcred, &root_mem.root(), "mnt", 0o755)
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &mnt_h, "enc2", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &mnt_h, "other", 0o755).await.unwrap();
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Helper to format + map + mount a RW DmCowFs volume onto `mount_path`.
            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            let make_dm_mount = async |img_path: &str,
                                           mapper: &str,
                                           vol_id: &str,
                                           mount_path: &str|
                   -> crate::homed_ctl::DmCowFs {
                let img_fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        img_path,
                        abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                        0o600,
                    )
                    .await
                    .unwrap();
                let img_size = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
                let mut raw = vec![0u8; img_size as usize];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    let fmt = os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    };
                    let _ = os_luks2::format_to_writer(&mut cur, b"r6-m20-pass", &fmt).unwrap();
                }
                actor.vfs.ftruncate(1, img_fd, img_size).await.unwrap();
                actor
                    .vfs
                    .pwrite(1, img_fd, &raw[..1024 * 1024], 0)
                    .await
                    .unwrap();
                let backing_file = actor.vfs.get_file(1, img_fd).unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(&raw[..1024 * 1024]),
                    b"r6-m20-pass",
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                actor.vfs.close(1, img_fd).await.unwrap();
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.into(),
                        img_path.into(),
                        unlocked,
                        false,
                    )
                    .await
                    .unwrap();
                {
                    let (dm_dev0, dm_guard0) = dm_reg.acquire_mount(mapper, true).unwrap();
                    let blk0 = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev0));
                    let store0 = os_cowfs::format_block_store(blk0, VolumeId(vol_id.into()))
                        .await
                        .unwrap();
                    let vid0 = store0.volume_id();
                    CowFs::format_volume(
                        &store0,
                        &store0,
                        vid0,
                        0,
                        0,
                        0o755,
                        Timespec {
                            sec: 1_700_000_000,
                            nsec: 0,
                        },
                    )
                    .await
                    .unwrap();
                    drop(dm_guard0);
                }
                let (dm_dev, dm_guard) = dm_reg.acquire_mount(mapper, true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::open_block_store(blk).await.unwrap();
                let vid = store.volume_id();
                let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                    CowFs::open(
                        Rc::new(store.clone()),
                        Rc::new(store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        CowFsConfig::local_native(Rc::clone(&actor.clock)),
                    )
                    .await
                    .unwrap(),
                );
                let dm_backing = build_dm_cowfs_mount_backing(
                    &actor.dm_cowfs_mounts,
                    &actor.detached_dm_cowfs_to_close,
                    Rc::clone(&dm_fs),
                    false,
                    dm_guard,
                );
                let sys_ns = actor.vfs.system_namespace();
                let src = format!("/dev/mapper/{mapper}");
                actor
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &rcred,
                        dm_backing,
                        None,
                        &src,
                        mount_path,
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                dm_fs
            };

            let dm_fs1 = make_dm_mount("/m20-1.img", "r6-m20-vol1", "vol-m20-1", "/mnt/enc").await;
            let dm_fs2 = make_dm_mount("/m20-2.img", "r6-m20-vol2", "vol-m20-2", "/mnt/enc2").await;
            // Mount an unrelated TmpFs at `/mnt/other`.
            {
                let other_mem = Rc::new(MemFs::new(
                    FsId("mem:r6-m20-other".into()),
                    767,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let sys_ns = actor.vfs.system_namespace();
                actor
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &rcred,
                        Rc::new(MountBacking::new(
                            other_mem as Rc<dyn Filesystem>,
                            FsType::TmpFs,
                        )),
                        None,
                        "tmpfs",
                        "/mnt/other",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
            }

            // Write uncommitted files to both DmCowFs mounts and drop local Rcs.
            for (path, data) in [
                ("/mnt/enc/a.txt", b"m20-first-payload".as_slice()),
                ("/mnt/enc2/b.txt", b"m20-second-payload".as_slice()),
            ] {
                let fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        path,
                        abi::O_CREAT | abi::O_WRONLY,
                        0o644,
                    )
                    .await
                    .unwrap();
                actor.vfs.pwrite(1, fd, data, 0).await.unwrap();
                actor.vfs.close(1, fd).await.unwrap();
            }
            assert!(dm_fs1.has_dirty_overlay());
            assert!(dm_fs2.has_dirty_overlay());
            drop(dm_fs1);
            drop(dm_fs2);

            // 1. Detaching `/mnt/enc` with injected EIO MUST propagate EIO to THAT Umount2 call
            //    and keep `/mnt/enc` queued for retry.
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let err1 = actor
                .eval_single_call(
                    1,
                    0,
                    Call::Umount2 {
                        target: "/mnt/enc".into(),
                        flags: 2,
                    },
                    &BTreeMap::new(),
                    &mut HashMap::new(),
                )
                .await
                .into_result()
                .expect_err("Umount2 that detached failing mount must return EIO");
            assert_eq!(err1.errno, Errno::EIO);
            assert_eq!(actor.detached_dm_cowfs_to_close.borrow().len(), 1);

            // 2. Unmounting unrelated `/mnt/other` (`Call::Umount2`) while pre-existing `/mnt/enc`
            //    still fails MUST return `Ok` and retain `/mnt/enc` in the queue!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            actor
                .eval_single_call(
                    1,
                    0,
                    Call::Umount2 {
                        target: "/mnt/other".into(),
                        flags: 0,
                    },
                    &BTreeMap::new(),
                    &mut HashMap::new(),
                )
                .await
                .into_result()
                .expect("R6-M20: unrelated Call::Umount2 must NOT inherit prior detached drain EIO");
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "prior failing detached DmCowFs must remain queued for retry"
            );

            // 3. Unmounting `/mnt/enc2` (`KernelCmd::Umount2`) while pre-existing `/mnt/enc` still
            //    fails MUST return `Ok(())` because `/mnt/enc2`'s own drain succeeds, while `/mnt/enc`
            //    remains queued and surfaced by `close_all_cowfs_clean`!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let (tx_u, rx_u) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Umount2 {
                    pid: 1,
                    target: "/mnt/enc2".into(),
                    flags: 2,
                    reply: tx_u,
                })
                .await;
            rx_u.await
                .unwrap()
                .expect("R6-M20: KernelCmd::Umount2 for healthy mount must NOT fail from unrelated queued error");
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "only previously-failing /mnt/enc should remain queued"
            );

            // 4. `close_all_cowfs_clean` STILL surfaces the remaining dirty `/mnt/enc` failure,
            //    and succeeds once the transient error clears, committing BOTH volumes durably!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            assert!(
                actor.close_all_cowfs_clean().await.is_err(),
                "close_all_cowfs_clean must still surface remaining dirty detached mount error"
            );
            assert!(!actor.closed);
            assert!(actor.close_all_cowfs_clean().await.unwrap());
            assert!(actor.closed);
            assert!(actor.detached_dm_cowfs_to_close.borrow().is_empty());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r6_m19_terminal_teardown_and_channel_eof_retry_once_on_transient_error() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r6-m19-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            async fn setup_actor_with_dirty_detached(
                base_dir: &Path,
                mapper: &str,
                vol_id: &str,
                payload: &[u8],
            ) -> (KernelActor, Arc<DmCryptRegistry>) {
                let mut rcred = Cred::root();
                rcred.umask = 0;
                let root_mem = Rc::new(MemFs::new(
                    FsId(format!("mem:r6-m19-{vol_id}")),
                    768,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let mnt_h = root_mem
                    .mkdir(&rcred, &root_mem.root(), "mnt", 0o755)
                    .await
                    .unwrap()
                    .handle;
                root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();
                let (actor, _, _) = build_minimal_actor(
                    base_dir,
                    Rc::new(MountBacking::new(
                        root_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                )
                .await;
                let img_fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/m19.img",
                        abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                        0o600,
                    )
                    .await
                    .unwrap();
                let img_size = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
                let mut raw = vec![0u8; img_size as usize];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    let fmt = os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    };
                    let _ = os_luks2::format_to_writer(&mut cur, b"r6-m19-pass", &fmt).unwrap();
                }
                actor.vfs.ftruncate(1, img_fd, img_size).await.unwrap();
                actor
                    .vfs
                    .pwrite(1, img_fd, &raw[..1024 * 1024], 0)
                    .await
                    .unwrap();
                let backing_file = actor.vfs.get_file(1, img_fd).unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(&raw[..1024 * 1024]),
                    b"r6-m19-pass",
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                actor.vfs.close(1, img_fd).await.unwrap();
                let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.into(),
                        "/m19.img".into(),
                        unlocked,
                        false,
                    )
                    .await
                    .unwrap();
                {
                    let (dm_dev0, dm_guard0) = dm_reg.acquire_mount(mapper, true).unwrap();
                    let blk0 = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev0));
                    let store0 = os_cowfs::format_block_store(blk0, VolumeId(vol_id.into()))
                        .await
                        .unwrap();
                    let vid0 = store0.volume_id();
                    CowFs::format_volume(
                        &store0,
                        &store0,
                        vid0,
                        0,
                        0,
                        0o755,
                        Timespec {
                            sec: 1_700_000_000,
                            nsec: 0,
                        },
                    )
                    .await
                    .unwrap();
                    drop(dm_guard0);
                }
                let (dm_dev, dm_guard) = dm_reg.acquire_mount(mapper, true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::open_block_store(blk).await.unwrap();
                let vid = store.volume_id();
                let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                    CowFs::open(
                        Rc::new(store.clone()),
                        Rc::new(store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        CowFsConfig::local_native(Rc::clone(&actor.clock)),
                    )
                    .await
                    .unwrap(),
                );
                let dm_backing = build_dm_cowfs_mount_backing(
                    &actor.dm_cowfs_mounts,
                    &actor.detached_dm_cowfs_to_close,
                    Rc::clone(&dm_fs),
                    false,
                    dm_guard,
                );
                let sys_ns = actor.vfs.system_namespace();
                let src = format!("/dev/mapper/{mapper}");
                actor
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &rcred,
                        dm_backing,
                        None,
                        &src,
                        "/mnt/enc",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                let fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/mnt/enc/data.txt",
                        abi::O_CREAT | abi::O_WRONLY,
                        0o644,
                    )
                    .await
                    .unwrap();
                actor.vfs.pwrite(1, fd, payload, 0).await.unwrap();
                actor.vfs.close(1, fd).await.unwrap();
                assert!(dm_fs.has_dirty_overlay());
                drop(dm_fs);
                // Detach so `(dm_fs, dm_guard)` is queued on `detached_dm_cowfs_to_close`.
                actor.vfs.umount2(1, "/mnt/enc", 2).await.unwrap();
                assert_eq!(actor.detached_dm_cowfs_to_close.borrow().len(), 1);
                (actor, dm_reg)
            }

            // 1. `close_all_cowfs_clean_with_retry` (used by oci_runtime / sandbox / Shutdown)
            //    recovers from a single transient close_clean error without dropping dirty state!
            let dir1 = dir.join("retry");
            let _ = fs::create_dir_all(&dir1);
            let (mut actor1, _dm_reg1) = setup_actor_with_dirty_detached(
                &dir1,
                "r6-m19-vol1",
                "vol-m19-1",
                b"m19-teardown-retry-ok",
            )
            .await;
            actor1.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            assert!(
                actor1
                    .close_all_cowfs_clean_with_retry()
                    .await
                    .expect("R6-M19: single transient error must succeed on retry")
            );
            assert!(actor1.closed);
            assert!(actor1.detached_dm_cowfs_to_close.borrow().is_empty());

            // Verify durable data on `/m19.img` after `close_all_cowfs_clean_with_retry`!
            let rcred = Cred::root();
            let fd1 = actor1
                .vfs
                .openat(1, StartAnchor::Root, "/m19.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut hdr1 = vec![0u8; 1024 * 1024];
            actor1.vfs.pread(1, fd1, &mut hdr1, 0).await.unwrap();
            let unlocked1 = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&hdr1),
                b"r6-m19-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            let bf1 = actor1.vfs.get_file(1, fd1).unwrap();
            actor1.vfs.close(1, fd1).await.unwrap();
            let dm_chk1 = DmCryptRegistry::new();
            dm_chk1
                .create_mapping_from_unlocked(
                    &rcred,
                    bf1,
                    "chk1".into(),
                    "/m19.img".into(),
                    unlocked1,
                    true,
                )
                .await
                .unwrap();
            let (dev1, g1) = dm_chk1.acquire_mount("chk1", false).unwrap();
            let st1 = os_cowfs::open_block_store(Rc::new(os_cowfs::DmCryptBlockBacking(dev1)))
                .await
                .unwrap();
            let ro1 = CowFs::open(
                Rc::new(st1.clone()),
                Rc::new(st1.clone()),
                st1.volume_id(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(Rc::clone(&actor1.clock)),
            )
            .await
            .unwrap();
            let ent1 = ro1.lookup(&rcred, &ro1.root(), "data.txt").await.unwrap();
            let mut ro_opts = abi::fs::OpenOptions::new();
            ro_opts.read(true);
            let op1 = ro1.open(&rcred, &ent1.handle, &ro_opts).await.unwrap();
            let mut buf1 = vec![0u8; 64];
            let n1 = ro1.read_at(&op1, &mut buf1, 0).await.unwrap();
            ro1.release(&op1).await.unwrap();
            ro1.close_clean().await.unwrap();
            drop(g1);
            assert_eq!(&buf1[..n1], b"m19-teardown-retry-ok");

            // 2. `run_loop` channel-EOF (`None =>`) retries once on a single transient close error
            //    so dirty detached state is durably committed instead of dropped!
            let dir2 = dir.join("eof");
            let _ = fs::create_dir_all(&dir2);
            let (actor2, _dm_reg2) = setup_actor_with_dirty_detached(
                &dir2,
                "r6-m19-vol2",
                "vol-m19-2",
                b"m19-channel-eof-retry-ok",
            )
            .await;
            let vfs_chk2 = actor2.vfs.clone();
            let clk_chk2 = Rc::clone(&actor2.clock);
            actor2.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let (tx_eof, rx_eof) = mpsc::unbounded_channel();
            drop(tx_eof);
            actor2.run_loop(rx_eof).await;

            // Verify durable data on `/m19.img` after channel-EOF teardown!
            let fd2 = vfs_chk2
                .openat(1, StartAnchor::Root, "/m19.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut hdr2 = vec![0u8; 1024 * 1024];
            vfs_chk2.pread(1, fd2, &mut hdr2, 0).await.unwrap();
            let unlocked2 = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&hdr2),
                b"r6-m19-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            let bf2 = vfs_chk2.get_file(1, fd2).unwrap();
            vfs_chk2.close(1, fd2).await.unwrap();
            let dm_chk2 = DmCryptRegistry::new();
            dm_chk2
                .create_mapping_from_unlocked(
                    &rcred,
                    bf2,
                    "chk2".into(),
                    "/m19.img".into(),
                    unlocked2,
                    true,
                )
                .await
                .unwrap();
            let (dev2, g2) = dm_chk2.acquire_mount("chk2", false).unwrap();
            let st2 = os_cowfs::open_block_store(Rc::new(os_cowfs::DmCryptBlockBacking(dev2)))
                .await
                .unwrap();
            let ro2 = CowFs::open(
                Rc::new(st2.clone()),
                Rc::new(st2.clone()),
                st2.volume_id(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(clk_chk2),
            )
            .await
            .unwrap();
            let ent2 = ro2.lookup(&rcred, &ro2.root(), "data.txt").await.unwrap();
            let op2 = ro2.open(&rcred, &ent2.handle, &ro_opts).await.unwrap();
            let mut buf2 = vec![0u8; 64];
            let n2 = ro2.read_at(&op2, &mut buf2, 0).await.unwrap();
            ro2.release(&op2).await.unwrap();
            ro2.close_clean().await.unwrap();
            drop(g2);
            assert_eq!(
                &buf2[..n2],
                b"m19-channel-eof-retry-ok",
                "R6-M19: channel-EOF teardown must retry once and durably commit dirty detached DmCowFs"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r8_cowfs_ioc_mkfs_dm_crypt_formats_guards_and_mounts_rw() {
        let dir = unique_test_dir("r8-dm-mkfs");
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let rcred = Cred::root();
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r8-dm-mkfs".into()),
                91,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            for d in ["dev", "proc", "sys", "run", "tmp", "mnt", "img"] {
                root_mem.mkdir(&rcred, &root_mem.root(), d, 0o755).await.unwrap();
            }
            let mnt_h = root_mem
                .lookup(&rcred, &root_mem.root(), "mnt")
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "p4var", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            let make_luks = |pass: &[u8]| {
                let mut raw = vec![0u8; 2 * 1024 * 1024];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    os_luks2::format_to_writer(
                        &mut cur,
                        pass,
                        &os_luks2::FormatOptions {
                            data_offset: Some(1024 * 1024),
                            hdr_size: Some(65_536),
                            kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                                hash: "sha512".into(),
                                iterations: 1_000,
                            },
                            ..os_luks2::FormatOptions::default()
                        },
                    )
                    .unwrap();
                }
                raw
            };
            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            actor.dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&actor.dev_fs) as Rc<dyn DmNodeManager>);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for (path, mapper, pass, ro) in [
                ("/img/p4var.img", "p4var", b"p4var-pass".as_slice(), false),
                ("/img/p4ro.img", "p4ro", b"p4ro-pass".as_slice(), true),
            ] {
                let raw = make_luks(pass);
                write_file_on_vfs(&actor.vfs, path, &raw, 0o600)
                    .await
                    .unwrap();
                let fd = actor
                    .vfs
                    .openat(1, StartAnchor::Root, path, abi::O_RDWR, 0)
                    .await
                    .unwrap();
                let backing_file = actor.vfs.get_file(1, fd).unwrap();
                actor.vfs.close(1, fd).await.unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(raw.as_slice()),
                    pass,
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.to_string(),
                        path.to_string(),
                        unlocked,
                        ro,
                    )
                    .await
                    .unwrap();
            }

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();

            // 1. `/dev/mapper/control` -> `ENOTBLK` for root.
            let ctl_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/control",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ctl_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::ENOTBLK);
            actor.vfs.close(1, ctl_kfd).await.unwrap();

            // 2. `O_PATH` fd -> `EBADF`; non-root -> `EPERM`; read-only dm -> `EROFS`.
            let path_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_PATH | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(path_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EBADF);
            actor.vfs.close(1, path_kfd).await.unwrap();

            let unpriv_pid = 42u32;
            let unpriv_cred = Cred {
                identity: Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            actor
                .vfs
                .spawn_process(
                    unpriv_pid,
                    1,
                    unpriv_cred,
                    Some(actor.vfs.system_namespace()),
                    None,
                    None,
                )
                .unwrap();
            actor
                .vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    &SetAttr {
                        mode: Some(0o644),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
                .unwrap();
            let unpriv_kfd = actor
                .vfs
                .openat(
                    unpriv_pid,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    unpriv_pid,
                    FdRef::Fd(unpriv_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EPERM);
            actor.vfs.close(unpriv_pid, unpriv_kfd).await.unwrap();
            actor
                .vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    &SetAttr {
                        mode: Some(0o600),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
                .unwrap();

            let ro_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4ro",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ro_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EROFS);
            actor.vfs.close(1, ro_kfd).await.unwrap();

            // 3. Format `/dev/mapper/p4var` with `--role var`, `--label p4-var`.
            let dm_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "p4-var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("COWFS_IOC_MKFS on /dev/mapper/p4var must succeed");
            let info: abi::volume::CowfsInfoResp = serde_json::from_value(val).unwrap();
            assert_eq!(info.volume, "dm:p4var");
            assert_eq!(info.format_version, COWFS_FORMAT_VERSION);
            assert_eq!(info.incarnation, 1);
            assert_eq!(info.epoch, 0);
            assert!(!info.read_only);
            assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

            // 4. Without `--force` -> `EEXIST`.
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EEXIST);
            assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

            // 5. Mount RW via `DmCryptBlockBacking` + `open_block_store` + `CowFs::open`,
            //    check xattrs + persistence + `EBUSY` while mounted RW & RO.
            let mount_dm_cowfs = |actor: &KernelActor, ro: bool| {
                let dm_reg = Arc::clone(&dm_reg);
                let vfs = actor.vfs.clone();
                let dm_mounts = Rc::clone(&actor.dm_cowfs_mounts);
                let detached_dm = Rc::clone(&actor.detached_dm_cowfs_to_close);
                let clk = Rc::clone(&actor.clock);
                async move {
                    let (dm_dev, dm_guard) = dm_reg.acquire_mount("p4var", !ro).unwrap();
                    let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                    let store = os_cowfs::open_block_store(blk).await.unwrap();
                    let vid = store.volume_id();
                    let mode = if ro {
                        CowFsOpenMode::ReadOnly
                    } else {
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                    };
                    let fs: crate::homed_ctl::DmCowFs = Rc::new(
                        CowFs::open(
                            Rc::new(store.clone()),
                            Rc::new(store),
                            vid,
                            mode,
                            CowFsConfig::local_native(clk),
                        )
                        .await
                        .unwrap(),
                    );
                    let backing = build_dm_cowfs_mount_backing(
                        &dm_mounts,
                        &detached_dm,
                        fs,
                        ro,
                        dm_guard,
                    );
                    vfs.mount_on_namespace(
                        &vfs.system_namespace(),
                        &Cred::root(),
                        backing,
                        None,
                        "/dev/mapper/p4var",
                        "/mnt/p4var",
                        MountFlags {
                            rdonly: ro,
                            ..MountFlags::default()
                        },
                        if ro { mount_flags::MS_RDONLY } else { 0 },
                        None,
                    )
                    .await
                    .unwrap();
                }
            };

            mount_dm_cowfs(&actor, false).await;
            assert_eq!(
                actor
                    .vfs
                    .getxattrat(
                        1,
                        StartAnchor::Root,
                        "/mnt/p4var",
                        abi::volume::XATTR_COWFS_ROLE,
                        true,
                    )
                    .await
                    .unwrap(),
                b"var"
            );
            assert_eq!(
                actor
                    .vfs
                    .getxattrat(
                        1,
                        StartAnchor::Root,
                        "/mnt/p4var",
                        "trusted.cowfs.label",
                        true,
                    )
                    .await
                    .unwrap(),
                b"p4-var"
            );
            let marker_fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/p4var/marker",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            actor
                .vfs
                .write(1, marker_fd, b"stage1-extra-var-unlocked\n")
                .await
                .unwrap();
            actor.vfs.fsync(1, marker_fd).await.unwrap();
            actor.vfs.close(1, marker_fd).await.unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EBUSY);
            actor.vfs.umount2(1, "/mnt/p4var", 0).await.unwrap();

            mount_dm_cowfs(&actor, true).await;
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/mnt/p4var/marker")
                    .await
                    .unwrap(),
                b"stage1-extra-var-unlocked\n"
            );
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EBUSY);
            actor.vfs.umount2(1, "/mnt/p4var", 0).await.unwrap();

            // 6. `--force` reformat -> bumps incarnation to 2, clears previous files, updates label.
            let val2 = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true, "role": "var", "label": "p4-var-v2"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("--force reformat must succeed");
            let info2: abi::volume::CowfsInfoResp = serde_json::from_value(val2).unwrap();
            assert_eq!(info2.volume, "dm:p4var");
            assert_eq!(info2.incarnation, 2);
            actor.vfs.close(1, dm_kfd).await.unwrap();

            mount_dm_cowfs(&actor, false).await;
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/mnt/p4var/marker", true)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                actor
                    .vfs
                    .getxattrat(
                        1,
                        StartAnchor::Root,
                        "/mnt/p4var",
                        "trusted.cowfs.label",
                        true,
                    )
                    .await
                    .unwrap(),
                b"p4-var-v2"
            );
            actor.vfs.umount2(1, "/mnt/p4var", 0).await.unwrap();

            dm_reg.remove_mapping(&rcred, "p4var").await.unwrap();
            dm_reg.remove_mapping(&rcred, "p4ro").await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod phase5_native_tests {
    use super::*;
    use abi::boot::{
        BlsEntrySource, LockedBootPolicy, RootTarget, LOCKED_BOOT_POLICY_VERSION,
    };
    use abi::boot_ctl::{
        BootAttemptStatus, BootBlessAction, BootBlessResp, BootCandidate, BootEntryAttemptRecord,
        BootFactoryResetResp, BootFactoryResetScope, BootSoftRebootCheckResp,
        BootSoftRebootExecResp, BootSoftRebootPrepareResp, BootStateStore, BootStatusResp,
        SecurityStateRecord, BOOT_ATTEMPT_RUNTIME_PATH, BOOT_IOC_BLESS,
        BOOT_IOC_FACTORY_RESET, BOOT_IOC_GET_SECURITY_STATE, BOOT_IOC_REGISTER_TRIES,
        BOOT_IOC_SOFT_REBOOT_CHECK, BOOT_IOC_SOFT_REBOOT_EXEC, BOOT_IOC_SOFT_REBOOT_PREPARE,
        BOOT_IOC_STATUS, BOOT_IOC_SYNC_SECURITY_STATE, FACTORY_RESET_CONFIRM,
        SECURITY_STATE_RUNTIME_PATH, SOFT_REBOOT_COUNT_PATH,
    };
    use abi::repart::RepartPartitionType;
    use abi::volume::{RepartGrowResp, RepartListResp};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use os_image::{
        RotationSignatures, Trust, TrustRotation, TrustRotationRecord, ROTATION_VERSION,
        SIGNING_DOMAIN_TRUST_ROTATION_V3,
    };

    fn unique_p5_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "os-native-p5-{tag}-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn build_p5_actor(
        dir: &std::path::Path,
        instance_id: &str,
    ) -> (KernelActor, Rc<NativeSqliteHeadStore>, Rc<NativePackStore>) {
        let hs = Rc::new(NativeSqliteHeadStore::open(dir).unwrap());
        let ps = Rc::new(NativePackStore::open(dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let t = now_timespec();
            (t.sec, t.nsec)
        });
        let root_mem = Rc::new(MemFs::new(
            FsId(format!("mem:root-{instance_id}")),
            61,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let root_backing = Rc::new(MountBacking::new(root_mem, FsType::TmpFs));
        let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
        let vfs = Vfs::boot(instance_id, root_backing, "tmpfs", factory)
            .await
            .unwrap();

        let wake = WakeBus::new();
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
        let hook_tx = cmd_tx.clone();
        let hangup_tx = cmd_tx.clone();
        let ptys = PtyTable::new(
            Arc::new(move |pgrp, signal| {
                let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
            }),
            Arc::new(move |number, pgrp, sid| {
                let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
            }),
        );
        let loop_reg = LoopRegistry::new();
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let (overlay, tun_sink) =
            NativeOverlayRuntime::new(NativeOverlayConfig::default(), Arc::clone(&wake));
        let gui_reg = GuiDeviceRegistry::new(
            Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
            Rc::clone(&gui_caller),
        );
        let tun_reg = Rc::new(TunRegistry::with_policy(
            tun_sink,
            Rc::clone(&gui_caller),
            TunPolicy {
                allow_root_open: false,
            },
        ));
        let dev_backend = crate::dev_backend::build_native_dev_backend(
            loop_reg.clone(),
            gui_reg,
            Rc::clone(&tun_reg),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId(format!("devtmpfs:{instance_id}")),
            62,
            Box::new(|| (1, 0)),
            dev_backend,
        ));
        dev_fs.register_dm_devices().unwrap();
        dev_fs
            .backend()
            .dm_reg()
            .attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let dev_pts = Rc::new(DevPtsFs::new(
            FsId(format!("devpts:{instance_id}")),
            63,
            Box::new(|| (1, 0)),
            DefaultDeviceBackend,
        ));

        let mut rcred = Cred::root();
        rcred.umask = 0;
        let sys_ns = vfs.system_namespace();
        for d in [
            "/dev", "/proc", "/run", "/sys", "/boot", "/var", "/home", "/tmp", "/etc", "/usr",
            "/usr/bin",
        ] {
            let _ = vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
        }
        vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(
                Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        // Open stdin/stdout/stderr (`kfd 0, 1, 2`) on `/dev/null` matching real Stage 1/2 PID 1.
        for _ in 0..3 {
            let _ = vfs
                .openat(1, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                .await
                .unwrap();
        }
        let run_mem = Rc::new(MemFs::new(
            FsId(format!("tmpfs:run-{instance_id}")),
            64,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(run_mem, FsType::TmpFs)),
            None,
            "tmpfs",
            "/run",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        let proc_fs = Rc::new(ProcFs::new(
            FsId(format!("proc:{instance_id}")),
            Timespec { sec: 1, nsec: 0 },
            vfs::procfs::EmptyProcProvider,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(proc_fs, FsType::Proc)),
            None,
            "proc",
            "/proc",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: instance_id.into(),
                host: HOST_LABEL.into(),
            },
            1,
        )));
        proc_table.borrow_mut().boot_init(HOST_LABEL, 1).unwrap();

        let actor = KernelActor {
            instance_id: instance_id.into(),
            state_dir: dir.to_path_buf(),
            release: None,
            boot_profile: NativeBootProfile::default(),
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store: Rc::clone(&hs),
            pack_store: Rc::clone(&ps),
            cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
            #[cfg(test)]
            fail_detached_dm_close_clean: std::cell::Cell::new(None),
            root_cowfs: Rc::new(RefCell::new(None)),
            root_volume_uuid: Rc::new(RefCell::new(None)),
            sysroot_pin_ctx: Default::default(),
            ext: crate::ext_ctl::NativeExtController::default(),
            homed: crate::homed_ctl::NativeHomedController::default(),
            boot_ctl: crate::boot_ctl::NativeBootCtlController::new(dir.to_path_buf()),
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: false,
            boot_volatile_mode: false,
            stage1_extra_fs: None,
            dev_fs,
            dev_pts,
            vblk: Rc::new(VblkRegistry::new()),
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::default(),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384: None,
            init_pids: HashSet::new(),
            init_sha384: None,
            kubelet_pids: HashSet::new(),
            kubelet_sha384: None,
            netd_pids: HashSet::new(),
            netd_sha384: None,
            trusted_gui_digests: HashMap::new(),
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls: HashMap::new(),
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock: clk,
            closed: false,
        };
        (actor, hs, ps)
    }

    async fn write_vfs_file(vfs: &Vfs, path: &str, bytes: &[u8], mode: u16) {
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                path,
                abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                mode,
            )
            .await
            .unwrap();
        let mut off = 0u64;
        while (off as usize) < bytes.len() {
            let n = vfs.pwrite(1, fd, &bytes[off as usize..], off).await.unwrap();
            off += n as u64;
        }
        vfs.fsync(1, fd).await.unwrap();
        vfs.close(1, fd).await.unwrap();
    }

    #[test]
    fn phase5_boot_counting_and_3x_fallback_on_ro_esp_respects_min_release_seq() {
        let dir = unique_p5_dir("boot-count-fallback");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_050_000,
                nsec: 0,
            });
            let profile = NativeBootProfile::default();

            // 1. Seed initial ESP, then populate 3 BLS entries:
            //    - os-v3.conf (default, release_seq=3, 3 tries)
            //    - os-v2.conf (blessed Good, release_seq=2)
            //    - os-v1.conf (blessed Good, release_seq=1 — below min_release_seq=2!)
            let seed = resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
                None,
                Some(dir.as_path()),
            )
            .await
            .unwrap();
            let esp_rw = seed.esp;
            assert!(!seed.esp_ro);

            for (fname, title, ver, seq) in [
                ("os-v3.conf", "OS v3", "3.0.0-os", 3u64),
                ("os-v2.conf", "OS v2", "2.0.0-os", 2u64),
                ("os-v1.conf", "OS v1", "1.0.0-os", 1u64),
            ] {
                let text = format!(
                    "title {title}\nversion {ver}\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=auto ro os.release_seq={seq}\n"
                );
                native_cowfs_write_file(
                    &esp_rw,
                    &["loader", "entries"],
                    fname,
                    text.as_bytes(),
                    0o644,
                )
                .await
                .unwrap();
            }
            native_cowfs_write_file(
                &esp_rw,
                &["loader"],
                "loader.conf",
                b"default os-v3.conf\ntimeout 0\n",
                0o644,
            )
            .await
            .unwrap();
            esp_rw.commit_tx_group().await.unwrap();

            // Persist security floor (`min_release_seq = 2`) and initial boot state:
            // os-v3.conf has 3 tries left; os-v2.conf & os-v1.conf are blessed Good.
            let sec = SecurityStateRecord {
                min_release_seq: 2,
                trust_epoch: 2,
                ..SecurityStateRecord::default()
            };
            crate::boot_ctl::merge_and_save_host_security_state(&dir, &sec).unwrap();

            let mut store = BootStateStore::new();
            store
                .register_tries("local:os-v3.conf", 3, Some(3), 1_735_050_000)
                .unwrap();
            for qid in ["local:os-v2.conf", "local:os-v1.conf"] {
                let c = BootCandidate {
                    qualified_id: qid.into(),
                    source: BlsEntrySource::Local,
                    release_seq: Some(if qid.ends_with("v2.conf") { 2 } else { 1 }),
                    uki_sha384: os_image::digest(b"seed-uki"),
                    initrd_sha384: None,
                    signature_valid: true,
                };
                let s = store
                    .begin_attempt_or_fallback(qid, std::slice::from_ref(&c), 1, 1_735_050_000)
                    .unwrap();
                store
                    .bless_attempt(BootBlessAction::Good, s.attempt.attempt_id, 1_735_050_001)
                    .unwrap();
            }
            crate::boot_ctl::save_host_boot_state(&dir, &store).unwrap();

            // Keep `esp_rw` open so EVERY Stage 1 boot below opens the ESP STRICTLY READ-ONLY!
            let mut last_attempt_id = store.next_attempt_id - 1;
            for expected_left in [2u32, 1u32, 0u32] {
                let res = resolve_native_stage1_esp_with_boot_state(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    &profile,
                    Rc::clone(&clk),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(dir.as_path()),
                )
                .await
                .expect("unblessed boot attempt on RO ESP must persist counter to $STATE");
                assert!(res.esp_ro, "ESP must be RO while exclusive writer lock is held");
                assert_eq!(res.active.qualified_id, "local:os-v3.conf");
                assert!(!res.active.fallback_used);
                let aid = res.locked_policy.attempt_id.unwrap();
                assert!(aid > last_attempt_id);
                last_attempt_id = aid;
                let persisted = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
                let ent = persisted.entries.get("local:os-v3.conf").unwrap();
                assert_eq!(ent.tries_left, expected_left);
                assert_eq!(ent.status, BootAttemptStatus::Unblessed);
            }

            // 4th boot after 3 unblessed crashes on RO ESP -> marks os-v3 Bad & auto-falls back
            // to os-v2.conf (`release_seq=2 >= min_release_seq=2`), NEVER os-v1.conf!
            let fb = resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
                None,
                Some(dir.as_path()),
            )
            .await
            .expect("4th boot must auto-fallback to blessed os-v2.conf");
            assert!(fb.esp_ro);
            assert!(fb.active.fallback_used);
            assert_eq!(fb.active.qualified_id, "local:os-v2.conf");
            let persisted = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(
                persisted.entries.get("local:os-v3.conf").unwrap().status,
                BootAttemptStatus::Bad
            );

            // If min_release_seq rises to 3 while os-v3.conf is Bad, os-v2 (seq=2) and os-v1 (seq=1)
            // are BOTH below the floor -> MUST fail closed!
            let sec_strict = SecurityStateRecord {
                min_release_seq: 3,
                trust_epoch: 3,
                ..SecurityStateRecord::default()
            };
            crate::boot_ctl::merge_and_save_host_security_state(&dir, &sec_strict).unwrap();
            let err = match resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
                None,
                Some(dir.as_path()),
            )
            .await
            {
                Ok(_) => panic!("fallback below min_release_seq MUST fail closed"),
                Err(e) => e,
            };
            assert!(
                err.contains("boot-state") || err.contains("min_release_seq") || err.contains("fallback"),
                "unexpected error: {err}"
            );

            esp_rw.close_clean().await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_boot_ctl_ioctl_gates_exact_attempt_blessing_and_dual_sig_sync() {
        let dir = unique_p5_dir("boot-ctl-ioctls");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p5-ioctl").await;

            // Seed initial trust anchor (epoch 1) and active boot attempt (attempt_id=1).
            let root_seed = [0x11u8; 32];
            let root_slh_sk = crate::release::test_slh_secret_key(0x22);
            let root_pk = os_image::mldsa87_public_key_from_seed(&root_seed);
            let root_slh_pk = os_image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap();
            let rel_seed = [0x33u8; 32];
            let rel_slh_sk = crate::release::test_slh_secret_key(0x44);
            let rel_pk = os_image::mldsa87_public_key_from_seed(&rel_seed);
            let rel_slh_pk = os_image::slh_dsa_public_key_from_secret(&rel_slh_sk).unwrap();

            let mut t1 = Trust {
                epoch: 1,
                min_release_seq: 2,
                ..Trust::default()
            };
            t1.add_root_mldsa_key(&root_pk).unwrap();
            t1.add_root_slh_key(&root_slh_pk).unwrap();
            let rel_kid = t1.add_release_key(&rel_pk).unwrap();
            t1.add_release_slh_key(&rel_slh_pk).unwrap();
            let raw_t1 = serde_json::to_vec(&t1).unwrap();
            actor.boot_ctl.trusted_anchor = Some(t1.clone());
            actor.boot_ctl.trusted_anchor_raw = Some(raw_t1.clone());
            actor.boot_ctl.security_state =
                crate::boot_ctl::security_state_from_trust(&t1, Some(&raw_t1), 100);
            crate::boot_ctl::save_host_trust_and_security_state(
                &dir,
                &t1,
                &raw_t1,
                &actor.boot_ctl.security_state,
            )
            .unwrap();

            let cand = BootCandidate {
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                release_seq: Some(2),
                uki_sha384: os_image::digest(b"uki-live"),
                initrd_sha384: Some(os_image::digest(b"initrd-live")),
                signature_valid: true,
            };
            let sel = actor
                .boot_ctl
                .boot_state
                .begin_attempt_or_fallback(&cand.qualified_id, std::slice::from_ref(&cand), 2, 100)
                .unwrap();
            let aid = sel.attempt.attempt_id;
            crate::boot_ctl::save_host_boot_state(&dir, &actor.boot_ctl.boot_state).unwrap();
            crate::boot_ctl::project_boot_attempt_json(&actor.vfs, &sel.attempt)
                .await
                .unwrap();
            crate::boot_ctl::project_security_state_json(
                &actor.vfs,
                &actor.boot_ctl.security_state,
            )
            .await
            .unwrap();

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();

            // 1. O_PATH fd rejected with EBADF.
            let path_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_PATH, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(path_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_STATUS,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(1, path_fd).await.unwrap();

            // 2. O_RDONLY fd allows RO status/security queries, rejects mutating ioctls with EBADF.
            let ro_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let st_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ro_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_STATUS,
                    json!(null),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let st: BootStatusResp = serde_json::from_value(st_val).unwrap();
            assert_eq!(st.active_attempt.as_ref().unwrap().attempt_id, aid);
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ro_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": aid}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(1, ro_fd).await.unwrap();

            // 3. Non-root process rejected on mutating ioctl with EPERM.
            let unpriv_pid = 99u32;
            actor
                .vfs
                .spawn_process(
                    unpriv_pid,
                    1,
                    Cred {
                        identity: Identity {
                            id: 1000,
                            group: 1000,
                            groups: [1000].into_iter().collect(),
                        },
                        umask: 0o022,
                        token: None,
                    },
                    Some(actor.vfs.system_namespace()),
                    None,
                    None,
                )
                .unwrap();
            actor
                .vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    "/dev/boot-ctl",
                    &SetAttr {
                        mode: Some(0o666),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
                .unwrap();
            let unpriv_rw = actor
                .vfs
                .openat(unpriv_pid, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        unpriv_pid,
                        FdRef::Fd(unpriv_rw + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": aid}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            actor.vfs.close(unpriv_pid, unpriv_rw).await.unwrap();

            // 4. Exact attempt_id blessing (`ESTALE` on mismatch, succeeds on exact match) &
            //    `BOOT_IOC_REGISTER_TRIES`.
            let rw_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": aid + 10}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::ESTALE
            );
            let bless_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_BLESS,
                    json!({"action": "good", "expected_attempt_id": aid}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let bless: BootBlessResp = serde_json::from_value(bless_val).unwrap();
            assert_eq!(bless.attempt.attempt_id, aid);
            assert_eq!(bless.attempt.status, BootAttemptStatus::Good);
            let attempt_json = read_vfs_file_as_root(&actor.vfs, BOOT_ATTEMPT_RUNTIME_PATH)
                .await
                .unwrap();
            let projected_attempt: abi::boot_ctl::ActiveBootAttempt =
                serde_json::from_slice(&attempt_json).unwrap();
            assert_eq!(projected_attempt.status, BootAttemptStatus::Good);
            let st_attempt = actor
                .vfs
                .statat(1, StartAnchor::Root, BOOT_ATTEMPT_RUNTIME_PATH, false)
                .await
                .unwrap();
            assert_eq!(st_attempt.mode & 0o777, 0o444);

            let reg_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_REGISTER_TRIES,
                    json!({"qualified_id": "local:os-next.conf", "tries_left": 4}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let reg: BootEntryAttemptRecord = serde_json::from_value(reg_val).unwrap();
            assert_eq!(reg.tries_left, 4);
            assert_eq!(
                crate::boot_ctl::load_host_boot_state(&dir)
                    .unwrap()
                    .entries
                    .get("local:os-next.conf")
                    .unwrap()
                    .tries_left,
                4
            );

            // 5. Dual-sig verified `BOOT_IOC_SYNC_SECURITY_STATE` advances floor & revocations.
            let mut t2 = t1.clone();
            t2.epoch = 2;
            t2.min_release_seq = 9;
            t2.min_delegation_revocation_seq = 3;
            t2.revoked.insert(rel_kid.clone());
            t2.revoked_delegations.insert("del-compromised".into());
            let raw_t2 = serde_json::to_vec(&t2).unwrap();

            // Unsigned sync fails closed EACCES.
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SYNC_SECURITY_STATE,
                        json!({"trust_json": String::from_utf8(raw_t2.clone()).unwrap()}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            let rot = TrustRotation {
                format: "os.trust.rotation".into(),
                version: ROTATION_VERSION,
                epoch: 2,
                previous_trust_sha384: os_image::digest(&raw_t1),
                trust_b64: URL_SAFE_NO_PAD.encode(&raw_t2),
                min_delegation_revocation_seq: Some(3),
                revoked_delegations: vec!["del-compromised".into()],
            };
            let raw_rot = serde_json::to_vec(&rot).unwrap();
            let record = TrustRotationRecord {
                payload_b64: URL_SAFE_NO_PAD.encode(&raw_rot),
                signature: RotationSignatures {
                    format: "os.rotation-signatures".into(),
                    version: ROTATION_VERSION,
                    mldsa: os_image::sign_mldsa87(
                        SIGNING_DOMAIN_TRUST_ROTATION_V3,
                        &raw_rot,
                        &root_seed,
                    )
                    .unwrap(),
                    slh: os_image::sign_slh_dsa(
                        SIGNING_DOMAIN_TRUST_ROTATION_V3,
                        &raw_rot,
                        &root_slh_sk,
                    )
                    .unwrap(),
                },
            };
            let sync_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_SYNC_SECURITY_STATE,
                    json!({
                        "trust_json": String::from_utf8(raw_t2).unwrap(),
                        "rotation_json": serde_json::to_string(&record).unwrap(),
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("dual-signed TrustRotation sync must succeed");
            let synced: SecurityStateRecord = serde_json::from_value(sync_val).unwrap();
            assert_eq!(synced.min_release_seq, 9);
            assert_eq!(synced.trust_epoch, 2);
            assert!(synced.is_key_revoked(&rel_kid));
            assert!(synced.is_delegation_revoked("del-compromised"));

            let disk_sec = crate::boot_ctl::load_host_security_state(&dir).unwrap();
            assert_eq!(disk_sec.min_release_seq, 9);
            assert!(disk_sec.is_key_revoked(&rel_kid));
            let rt_sec: SecurityStateRecord = serde_json::from_slice(
                &read_vfs_file_as_root(&actor.vfs, SECURITY_STATE_RUNTIME_PATH)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(rt_sec.min_release_seq, 9);
            let get_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_GET_SECURITY_STATE,
                    json!(null),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let got_sec: SecurityStateRecord = serde_json::from_value(get_val).unwrap();
            assert_eq!(got_sec.min_release_seq, 9);

            actor.vfs.close(1, rw_fd).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_boot_ctl_crypto_factory_reset_shreds_luks2_var_and_preserves_security_state() {
        let dir = unique_p5_dir("factory-reset");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, hs, ps) = build_p5_actor(&dir, "p5-reset").await;

            // 1. Seed security floor (`min_release_seq=7`, revocations) & `next_attempt_id=12`.
            let revoked_kid = os_image::digest(b"revoked-key-1");
            actor.boot_ctl.security_state = SecurityStateRecord {
                min_release_seq: 7,
                trust_epoch: 3,
                revoked_keys: [revoked_kid.clone()].into_iter().collect(),
                min_delegation_revocation_seq: 2,
                revoked_delegations: ["revoked-del-1".into()].into_iter().collect(),
                ..SecurityStateRecord::default()
            };
            actor.boot_ctl.boot_state.next_attempt_id = 12;
            crate::boot_ctl::merge_and_save_host_security_state(
                &dir,
                &actor.boot_ctl.security_state,
            )
            .unwrap();
            crate::boot_ctl::save_host_boot_state(&dir, &actor.boot_ctl.boot_state).unwrap();

            // 2. Create LUKS2-encrypted `/run/var-luks2.img`, open `/dev/mapper/var`, format
            //    `BlockStore` `os-cowfs`, mount at `/var`, and populate secret key material.
            let mut raw_luks = vec![0u8; 3 * 1024 * 1024];
            let luks_opts = os_luks2::FormatOptions {
                label: "os-var".into(),
                uuid: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into()),
                sector_size: 512,
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1_000,
                },
                digest_iterations: 1_000,
                hdr_size: Some(16_384),
                keyslots_size: Some(524_288),
                data_offset: Some(1024 * 1024),
                ..os_luks2::FormatOptions::default()
            };
            os_luks2::format_to_writer(
                &mut std::io::Cursor::new(raw_luks.as_mut_slice()),
                b"factory-reset-pass",
                &luks_opts,
            )
            .unwrap();
            write_vfs_file(&actor.vfs, "/run/var-luks2.img", &raw_luks, 0o600).await;

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            let rcred = Cred::root();
            let bfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/run/var-luks2.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, bfd).unwrap();
            actor.vfs.close(1, bfd).await.unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw_luks.as_slice()),
                b"factory-reset-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "var".into(),
                    "/run/var-luks2.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let dm_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/var", abi::O_RDONLY, 0)
                .await
                .unwrap();
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "os-var", "repart_factory_reset": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            actor.vfs.close(1, dm_kfd).await.unwrap();

            // Mount `/dev/mapper/var` at `/var` and write secret credstore host key.
            let (dm_dev, dm_guard) = dm_reg.acquire_mount("var", true).unwrap();
            let store = os_cowfs::open_block_store(Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev)))
                .await
                .unwrap();
            let vid = store.volume_id();
            let var_fs: crate::homed_ctl::DmCowFs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let var_backing = build_dm_cowfs_mount_backing(
                &actor.dm_cowfs_mounts,
                &actor.detached_dm_cowfs_to_close,
                var_fs,
                false,
                dm_guard,
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    var_backing,
                    None,
                    "/dev/mapper/var",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for p in ["/var/lib", "/var/lib/os", "/var/lib/os/credstore"] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, p, 0o700).await;
            }
            write_vfs_file(
                &actor.vfs,
                "/var/lib/os/credstore/host.mlkem1024.key",
                b"TOP-SECRET-HOST-KEY",
                0o400,
            )
            .await;

            // 3. Wrong confirm string rejected with EINVAL; `/var` & LUKS2 untouched.
            let ctl_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_FACTORY_RESET,
                        json!({"confirm": "NOPE", "scope": "local_var_only", "reboot": false}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
            assert!(dm_reg.get_device("var").is_some());

            // 4. Execute Crypto Factory Reset with exact confirmation!
            let resp_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_FACTORY_RESET,
                    json!({
                        "confirm": FACTORY_RESET_CONFIRM,
                        "scope": "local_var_only",
                        "reboot": false,
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("BOOT_IOC_FACTORY_RESET must succeed");
            let resp: BootFactoryResetResp = serde_json::from_value(resp_val).unwrap();
            assert_eq!(resp.scope, BootFactoryResetScope::LocalVarOnly);
            assert!(resp.local_var_shredded);
            assert!(resp.security_state_preserved);
            assert_eq!(resp.preserved_min_release_seq, 7);
            assert_eq!(resp.preserved_next_attempt_id, 12);

            // `/dev/mapper/var` torn down & LUKS2 header CSPRNG-shredded!
            assert!(dm_reg.get_device("var").is_none());
            let shredded_img = read_vfs_file_as_root(&actor.vfs, "/run/var-luks2.img")
                .await
                .unwrap();
            assert!(
                !os_luks2::is_luks2(&mut std::io::Cursor::new(shredded_img.as_slice())).unwrap(),
                "LUKS2 header MUST be destroyed after crypto factory reset"
            );

            // Blank `/var` re-provisioned without old secret!
            assert_eq!(
                actor
                    .vfs
                    .statat(
                        1,
                        StartAnchor::Root,
                        "/var/lib/os/credstore/host.mlkem1024.key",
                        false,
                    )
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/var/lib/os", false)
                    .await
                    .is_ok()
            );

            // Out-of-`/var` security floor & `next_attempt_id` strictly preserved!
            let sec_after = crate::boot_ctl::load_host_security_state(&dir).unwrap();
            assert_eq!(sec_after.min_release_seq, 7);
            assert_eq!(sec_after.trust_epoch, 3);
            assert!(sec_after.is_key_revoked(&revoked_kid));
            assert!(sec_after.is_delegation_revoked("revoked-del-1"));
            let boot_after = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(boot_after.next_attempt_id, 12);

            // 5. Also verify dedicated local `os-cowfs` `var` volume factory reset!
            let _ = actor.vfs.umount2(1, "/var", 2).await;
            let var_vid = VolumeId("os-var-dedicated".into());
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                var_vid.clone(),
                0,
                0,
                0o755,
                (actor.clock)(),
                Some("var"),
                Some("var"),
            )
            .await
            .unwrap();
            let cf_var = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    var_vid.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let cf_dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&cf_var)));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(
                        MountBacking::new(Rc::clone(&cf_var) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_volume_device(cf_dev),
                    ),
                    None,
                    "volume:os-var-dedicated",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.cowfs_mounts.borrow_mut().push(cf_var);
            write_vfs_file(&actor.vfs, "/var/stale-secret.txt", b"wipe-me", 0o600).await;

            let resp2_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_FACTORY_RESET,
                    json!({
                        "confirm": FACTORY_RESET_CONFIRM,
                        "scope": "local_var_only",
                        "reboot": true,
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let resp2: BootFactoryResetResp = serde_json::from_value(resp2_val).unwrap();
            assert!(resp2.local_var_shredded);
            assert!(resp2.reboot_armed);
            assert_eq!(resp2.preserved_min_release_seq, 7);
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/var/stale-secret.txt", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            actor.vfs.close(1, ctl_fd).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_stage2_soft_reboot_check_prepare_exec_and_kernel_mismatch_exdev() {
        let dir = unique_p5_dir("soft-reboot");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p5-soft-reboot").await;
            let live_uki = os_image::digest(b"live-kernel-v3");
            let live_initrd = os_image::digest(b"live-initrd-v3");
            let mismatched_uki = os_image::digest(b"different-kernel-v4");

            let live_policy = LockedBootPolicy {
                version: LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: live_uki.clone(),
                initrd_sha384: Some(live_initrd.clone()),
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: Vec::new(),
                effective_cmdline: "root=cowfs:UUID=auto ro".into(),
                root_target: RootTarget::CowfsLocal {
                    volume_uuid: None,
                    subvol: "@root".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: Some(1),
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            actor.lock_boot_policy(live_policy).unwrap();

            // Mount a dedicated `/var` with persistent data, `/run/credentials/demo.service`,
            // `/run/os/boot-healthy`, stray child PID 2, non-system mount namespace, extra FD > 2,
            // and cached sudo timestamp.
            let rcred = Cred::root();
            let var_mem = Rc::new(MemFs::new(
                FsId("tmpfs:p5-var".into()),
                70,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(var_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:var",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(&actor.vfs, "/var/keep.txt", b"persisted-var", 0o644).await;
            write_vfs_file(&actor.vfs, "/etc/os-release", b"VERSION_ID=old-root\n", 0o644).await;

            for d in ["/run/os", "/run/credentials", "/run/credentials/demo.service", "/run/nextroot"] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            write_vfs_file(&actor.vfs, BOOT_HEALTHY_PATH, b"ok\n", 0o444).await;
            let cred_tmp = Rc::new(
                MemFs::from_mount_options(
                    FsId("tmpfs:demo-creds".into()),
                    71,
                    &rcred,
                    Some("mode=0700,size=4m"),
                    Box::new(|| (1, 0)),
                )
                .unwrap(),
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(cred_tmp, FsType::TmpFs)),
                    None,
                    "tmpfs:creds",
                    "/run/credentials/demo.service",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(
                &actor.vfs,
                "/run/credentials/demo.service/dbpass",
                b"ephemeral-secret",
                0o400,
            )
            .await;

            // Spawn stray child PID 2 + non-system mount namespace + sudo timestamp + extra FD.
            let mut sleep_spec = SpawnSpec::new(
                "/usr/bin/sleep",
                LocalCred::local_only(Identity::root(), 0o022),
                HOST_LABEL,
            );
            sleep_spec.ppid = Some(1);
            actor
                .proc_table
                .borrow_mut()
                .spawn(sleep_spec, 100)
                .unwrap();
            let (non_sys_ns, _ns_id) = actor.vfs.clone_namespace(&actor.vfs.system_namespace());
            actor
                .vfs
                .spawn_process(2, 1, Cred::root(), Some(Rc::clone(&non_sys_ns)), None, None)
                .unwrap();
            assert!(!non_sys_ns.borrow().mounts().is_empty());
            actor.homed_sudo_timestamps.insert((1, 0), 999);

            // Stage `/run/nextroot` as a distinct mountpoint with preserve stub dirs + valid init.
            let nextroot_mem = Rc::new(MemFs::new(
                FsId("tmpfs:nextroot".into()),
                72,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(nextroot_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:nextroot",
                    "/run/nextroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for d in [
                "/run/nextroot/proc",
                "/run/nextroot/dev",
                "/run/nextroot/run",
                "/run/nextroot/sys",
                "/run/nextroot/boot",
                "/run/nextroot/var",
                "/run/nextroot/home",
                "/run/nextroot/tmp",
                "/run/nextroot/etc",
                "/run/nextroot/usr",
                "/run/nextroot/usr/bin",
                "/run/nextroot/usr/lib",
            ] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            let next_init_wasm = b"\0asm\x01\x00\x00\x00next-init-payload";
            write_vfs_file(&actor.vfs, "/run/nextroot/usr/bin/init", next_init_wasm, 0o755).await;
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/etc/os-release",
                b"VERSION_ID=next-soft-reboot\n",
                0o644,
            )
            .await;

            // A. Kernel SHA-384 mismatch -> CHECK returns eligible=false, PREPARE returns EXDEV!
            let bad_kdesc = json!({
                "abi_version": 1,
                "kind": "os.wasm.uki",
                "name": "vmlinuz-os-wasm",
                "version": "3.0.0-os",
                "architecture": "wasm32",
                "wasm_path": "/vmlinuz-os-wasm",
                "sha384": mismatched_uki,
                "initramfs": "/initramfs.img",
                "initramfs_sha384": live_initrd,
            });
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/lib/os-kernel.json",
                serde_json::to_vec(&bad_kdesc).unwrap().as_slice(),
                0o444,
            )
            .await;

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let ctl_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            let check_bad: BootSoftRebootCheckResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_CHECK,
                        json!({"target_qualified_id": null}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(!check_bad.eligible);
            assert!(!check_bad.kernel_match);

            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EXDEV
            );

            // B. Non-PID-1 rejected on BOOT_IOC_SOFT_REBOOT_EXEC with EPERM!
            let pid2_ctl = actor
                .vfs
                .openat(2, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        2,
                        FdRef::Fd(pid2_ctl + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_EXEC,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            actor.vfs.close(2, pid2_ctl).await.unwrap();

            // C. Matching kernel + initrd digests -> CHECK -> PREPARE (idempotent) -> EXEC!
            let good_kdesc = json!({
                "abi_version": 1,
                "kind": "os.wasm.uki",
                "name": "vmlinuz-os-wasm",
                "version": "3.0.0-os",
                "architecture": "wasm32",
                "wasm_path": "/vmlinuz-os-wasm",
                "sha384": live_uki,
                "initramfs": "/initramfs.img",
                "initramfs_sha384": live_initrd,
            });
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/lib/os-kernel.json",
                serde_json::to_vec(&good_kdesc).unwrap().as_slice(),
                0o444,
            )
            .await;

            let check_ok: BootSoftRebootCheckResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_CHECK,
                        json!({"target_qualified_id": null}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(check_ok.eligible);
            assert!(check_ok.kernel_match);
            assert!(check_ok.initrd_match);

            let prep1: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(prep1.prepared);
            let prep2: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(prep2.attempt_id, prep1.attempt_id, "PREPARE must be idempotent");

            // Open an extra non-stdio FD (`kfd > 2`) on PID 1 to verify EXEC closes it.
            let extra_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/var/keep.txt", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert!(extra_fd > 2);

            let exec_resp: BootSoftRebootExecResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_EXEC,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect("Stage 2 soft-reboot EXEC must succeed for PID 1"),
            )
            .unwrap();
            assert_eq!(exec_resp.reexec_path, "/usr/bin/init");
            assert_eq!(exec_resp.soft_reboot_count, 1);
            assert_eq!(exec_resp.attempt_id, prep1.attempt_id);

            // Verify every single soft-reboot invariant on the SAME KernelActor:
            assert_eq!(actor.proc_table.borrow().all_pids(), vec![1]);
            assert!(
                non_sys_ns.borrow().mounts().is_empty(),
                "non-system mount namespace must be retired on soft-reboot"
            );
            assert!(
                matches!(actor.vfs.get_file(1, extra_fd), Err(Errno::EBADF)),
                "non-stdio FD must be closed on soft-reboot"
            );
            for stdio_fd in 0..=2u32 {
                assert!(
                    actor.vfs.get_file(1, stdio_fd).is_ok(),
                    "stdio fd {stdio_fd} must survive soft-reboot"
                );
            }
            assert!(actor.homed_sudo_timestamps.is_empty());
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, BOOT_HEALTHY_PATH, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/run/credentials/demo.service", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // New `/` is live while `/var` survived!
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/etc/os-release")
                    .await
                    .unwrap(),
                b"VERSION_ID=next-soft-reboot\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/var/keep.txt")
                    .await
                    .unwrap(),
                b"persisted-var"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, SOFT_REBOOT_COUNT_PATH)
                    .await
                    .unwrap(),
                b"1\n"
            );
            assert_eq!(
                actor.locked_boot_policy().unwrap().attempt_id,
                Some(exec_resp.attempt_id)
            );

            // In-place PID 1 re-exec on the SAME KernelActor succeeds and verifies init digest!
            let loaded = actor
                .prepare_exec(
                    1,
                    &exec_resp.reexec_path,
                    vec![exec_resp.reexec_path.clone()],
                    vec![format!("OS_SOFT_REBOOT_COUNT={}", exec_resp.soft_reboot_count)],
                    false,
                )
                .await
                .expect("in-place PID 1 re-exec after soft-reboot must succeed");
            assert_eq!(loaded.resolved_path, "/usr/bin/init");
            assert_eq!(loaded.wasm_bytes.as_slice(), next_init_wasm);
            assert!(actor.init_pids.contains(&1));
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_soft_reboot_prepare_without_exec_preserves_live_attempt_and_bless() {
        let dir = unique_p5_dir("soft-reboot-prepare-no-exec");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p5-sr-no-exec").await;
            let live_uki = os_image::digest(b"live-kernel-h3");
            let live_initrd = os_image::digest(b"live-initrd-h3");

            // Seed a real unblessed live boot attempt (`attempt_id = 1`, `tries_left = 2`) in
            // `$STATE/boot-state.json` and lock the matching `LockedBootPolicy`.
            let cand = BootCandidate {
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                release_seq: Some(1),
                uki_sha384: live_uki.clone(),
                initrd_sha384: Some(live_initrd.clone()),
                signature_valid: true,
            };
            let mut store = BootStateStore::new();
            let sel = store
                .begin_attempt_or_fallback(
                    &cand.qualified_id,
                    std::slice::from_ref(&cand),
                    1,
                    1_735_030_000,
                )
                .unwrap();
            assert_eq!(sel.attempt.attempt_id, 1);
            assert_eq!(store.next_attempt_id, 2);
            assert_eq!(store.entries["local:os-local.conf"].tries_left, 2);
            assert_eq!(store.entries["local:os-local.conf"].tries_done, 1);
            crate::boot_ctl::save_host_boot_state(&dir, &store).unwrap();
            actor.boot_ctl.boot_state = store;

            let live_policy = LockedBootPolicy {
                version: LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: live_uki.clone(),
                initrd_sha384: Some(live_initrd.clone()),
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: Vec::new(),
                effective_cmdline: "root=cowfs:UUID=auto ro".into(),
                root_target: RootTarget::CowfsLocal {
                    volume_uuid: None,
                    subvol: "@root".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: Some(1),
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            actor.lock_boot_policy(live_policy).unwrap();

            // Stage `/run/nextroot` as a distinct mountpoint with matching kernel descriptor + init.
            let rcred = Cred::root();
            for d in ["/run/os", "/run/nextroot"] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            let nextroot_mem = Rc::new(MemFs::new(
                FsId("tmpfs:nextroot-h3".into()),
                73,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(nextroot_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:nextroot",
                    "/run/nextroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for d in [
                "/run/nextroot/proc",
                "/run/nextroot/dev",
                "/run/nextroot/run",
                "/run/nextroot/sys",
                "/run/nextroot/boot",
                "/run/nextroot/var",
                "/run/nextroot/home",
                "/run/nextroot/tmp",
                "/run/nextroot/etc",
                "/run/nextroot/usr",
                "/run/nextroot/usr/bin",
                "/run/nextroot/usr/lib",
            ] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/bin/init",
                b"\0asm\x01\x00\x00\x00next-init-h3",
                0o755,
            )
            .await;
            let good_kdesc = json!({
                "abi_version": 1,
                "kind": "os.wasm.uki",
                "name": "vmlinuz-os-wasm",
                "version": "3.0.0-os",
                "architecture": "wasm32",
                "wasm_path": "/vmlinuz-os-wasm",
                "sha384": live_uki,
                "initramfs": "/initramfs.img",
                "initramfs_sha384": live_initrd,
            });
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/lib/os-kernel.json",
                serde_json::to_vec(&good_kdesc).unwrap().as_slice(),
                0o444,
            )
            .await;

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let ctl_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Run `BOOT_IOC_SOFT_REBOOT_PREPARE` without `EXEC` (even twice after aborting).
            let prep1: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(prep1.prepared);
            assert_eq!(prep1.attempt_id, 2);

            // Simulate an aborted prepare followed by a second fresh prepare.
            actor.boot_ctl.soft_reboot_plan = None;
            let prep2: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(prep2.attempt_id, 2);

            // Persistent `$STATE/boot-state.json`, `BOOT_IOC_STATUS`, and locked policy MUST remain
            // untouched (live `attempt_id == 1`, zero tries burned!).
            let persisted = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(persisted.active_attempt.as_ref().unwrap().attempt_id, 1);
            assert_eq!(
                persisted.active_attempt.as_ref().unwrap().status,
                BootAttemptStatus::Unblessed
            );
            assert_eq!(persisted.next_attempt_id, 2);
            assert_eq!(persisted.entries["local:os-local.conf"].tries_left, 2);
            assert_eq!(persisted.entries["local:os-local.conf"].tries_done, 1);
            assert_eq!(actor.locked_boot_policy().unwrap().attempt_id, Some(1));

            let status: BootStatusResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_STATUS,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(status.active_attempt.as_ref().unwrap().attempt_id, 1);
            assert_eq!(status.entries["local:os-local.conf"].tries_left, 2);

            // 2. Live `BOOT_IOC_BLESS` on `attempt_id = 1` MUST succeed (NO `ESTALE`!).
            let blessed: BootBlessResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": 1}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect("BOOT_IOC_BLESS on live attempt must succeed after PREPARE without EXEC"),
            )
            .unwrap();
            assert_eq!(blessed.attempt.attempt_id, 1);
            assert_eq!(blessed.attempt.status, BootAttemptStatus::Good);
            assert_eq!(blessed.entry.last_blessed_attempt_id, Some(1));
            assert_eq!(blessed.entry.tries_left, 2);

            let after_bless = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(after_bless.active_attempt.as_ref().unwrap().attempt_id, 1);
            assert_eq!(
                after_bless.active_attempt.as_ref().unwrap().status,
                BootAttemptStatus::Good
            );
            assert_eq!(after_bless.next_attempt_id, 2);

            // 3. Committing `BOOT_IOC_SOFT_REBOOT_EXEC` now advances persistent `$STATE/boot-state.json`
            //    to `attempt_id = 2`, rejecting stale bless `1` (`ESTALE`) and accepting bless `2`.
            let exec_resp: BootSoftRebootExecResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_EXEC,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect("EXEC must commit prepared soft-reboot attempt"),
            )
            .unwrap();
            assert_eq!(exec_resp.attempt_id, 2);
            assert_eq!(actor.locked_boot_policy().unwrap().attempt_id, Some(2));

            let after_exec = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(after_exec.active_attempt.as_ref().unwrap().attempt_id, 2);
            assert_eq!(after_exec.next_attempt_id, 3);
            assert_eq!(after_exec.entries["local:os-local.conf"].tries_done, 2);

            let ctl_fd2 = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd2 + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": 1}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::ESTALE
            );
            let blessed2: BootBlessResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd2 + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": 2}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(blessed2.attempt.attempt_id, 2);
            assert_eq!(blessed2.attempt.status, BootAttemptStatus::Good);
            actor.vfs.close(1, ctl_fd2).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_repart_ioctl_list_grow_and_credentials_ro_tmpfs_remount() {
        let dir = unique_p5_dir("repart-and-tmpfs");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, hs, ps) = build_p5_actor(&dir, "p5-repart").await;
            let rcred = Cred::root();

            // 1. Test `TmpFs` `MemFs::from_mount_options` + `MS_REMOUNT | MS_RDONLY` for
            //    `/run/credentials/demo.service/` on native!
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/run/credentials", 0o700)
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/run/credentials/demo.service", 0o700)
                .await
                .unwrap();
            let cred_mem = Rc::new(
                MemFs::from_mount_options(
                    FsId("tmpfs:creds-test".into()),
                    80,
                    &rcred,
                    Some("mode=0700,size=4m"),
                    Box::new(|| (1, 0)),
                )
                .unwrap(),
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(cred_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:creds",
                    "/run/credentials/demo.service",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(
                &actor.vfs,
                "/run/credentials/demo.service/api_key",
                b"secret-value",
                0o400,
            )
            .await;
            actor
                .vfs
                .mount(
                    1,
                    "tmpfs:creds",
                    "/run/credentials/demo.service",
                    Some("tmpfs"),
                    mount_flags::MS_REMOUNT
                        | mount_flags::MS_RDONLY
                        | mount_flags::MS_NOSUID
                        | mount_flags::MS_NODEV
                        | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .expect("MS_REMOUNT | MS_RDONLY on tmpfs credentials mount must succeed");
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/run/credentials/demo.service/api_key")
                    .await
                    .unwrap(),
                b"secret-value"
            );
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/run/credentials/demo.service/tamper",
                        abi::O_CREAT | abi::O_RDWR,
                        0o400,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS,
                "writes to RO-remounted /run/credentials/<unit>/ must fail EROFS"
            );

            // 2. Test `COWFS_IOC_REPART_LIST` + `COWFS_IOC_REPART_GROW` on `/dev/mapper/repartvar`:
            //    Format at 2 MiB (`data_size = 2 MiB`), close mapper, expand backing + reopen at
            //    4 MiB (`data_size = 0` dynamic), then invoke `COWFS_IOC_REPART_GROW` -> `BlockStore::grow_to`!
            let mut raw_luks = vec![0u8; 3 * 1024 * 1024]; // 1 MiB header + 2 MiB payload
            let luks_opts = os_luks2::FormatOptions {
                label: "repart-var".into(),
                uuid: Some("12345678-1234-4123-8123-123456789abc".into()),
                sector_size: 512,
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1_000,
                },
                digest_iterations: 1_000,
                hdr_size: Some(16_384),
                keyslots_size: Some(524_288),
                data_offset: Some(1024 * 1024),
                ..os_luks2::FormatOptions::default()
            };
            os_luks2::format_to_writer(
                &mut std::io::Cursor::new(raw_luks.as_mut_slice()),
                b"repart-pass",
                &luks_opts,
            )
            .unwrap();
            write_vfs_file(&actor.vfs, "/run/repart-var.img", &raw_luks, 0o600).await;

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            let open_repart_dm = |vfs: &Vfs, dm_reg: &Arc<vfs::dmcrypt::DmCryptRegistry>| {
                let vfs = vfs.clone();
                let dm_reg = Arc::clone(dm_reg);
                async move {
                    let img = read_vfs_file_as_root(&vfs, "/run/repart-var.img")
                        .await
                        .unwrap();
                    let bfd = vfs
                        .openat(1, StartAnchor::Root, "/run/repart-var.img", abi::O_RDWR, 0)
                        .await
                        .unwrap();
                    let bfile = vfs.get_file(1, bfd).unwrap();
                    vfs.close(1, bfd).await.unwrap();
                    let unlocked = os_luks2::open_from_reader(
                        &mut std::io::Cursor::new(img.as_slice()),
                        b"repart-pass",
                        &os_luks2::kdf::KdfLimits::default(),
                    )
                    .unwrap();
                    dm_reg
                        .create_mapping_from_unlocked(
                            &Cred::root(),
                            bfile,
                            "repartvar".into(),
                            "/run/repart-var.img".into(),
                            unlocked,
                            false,
                        )
                        .await
                        .unwrap();
                }
            };
            open_repart_dm(&actor.vfs, &dm_reg).await;

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let dm_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/repartvar", abi::O_RDONLY, 0)
                .await
                .unwrap();
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "repart-var", "repart_factory_reset": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            actor.vfs.close(1, dm_kfd).await.unwrap();

            // Tear down mapper, extend `/run/repart-var.img` from 3 MiB -> 5 MiB (4 MiB payload),
            // reopen mapper dynamically, and grow `BlockStore` via `COWFS_IOC_REPART_GROW`!
            dm_reg.remove_mapping(&rcred, "repartvar").await.unwrap();
            let bfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/run/repart-var.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            actor.vfs.ftruncate(1, bfd, 5 * 1024 * 1024).await.unwrap();
            actor.vfs.fsync(1, bfd).await.unwrap();
            actor.vfs.close(1, bfd).await.unwrap();
            open_repart_dm(&actor.vfs, &dm_reg).await;

            // RO fd is rejected with EBADF on mutating COWFS_IOC_REPART_GROW.
            let dm_ro_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/repartvar", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(dm_ro_kfd + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        json!({"new_size_bytes": 4 * 1024 * 1024}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(1, dm_ro_kfd).await.unwrap();

            let dm_kfd2 = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/repartvar", abi::O_RDWR, 0)
                .await
                .unwrap();
            // Shrinking below current 2 MiB fails EINVAL.
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(dm_kfd2 + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        json!({"new_size_bytes": 1024 * 1024}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );

            // Growing 2 MiB -> 4 MiB succeeds and stamps `trusted.repart.*` xattrs!
            let grow_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd2 + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    json!({
                        "new_size_bytes": 4 * 1024 * 1024,
                        "repart_type": "var",
                        "repart_uuid": "12345678-1234-4123-8123-123456789abc",
                        "factory_reset": true,
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("COWFS_IOC_REPART_GROW on /dev/mapper/repartvar must succeed");
            let grow: RepartGrowResp = serde_json::from_value(grow_val).unwrap();
            assert_eq!(grow.old_size_bytes, 2 * 1024 * 1024);
            assert_eq!(grow.new_size_bytes, 4 * 1024 * 1024);
            assert!(grow.grew);
            assert!(grow.factory_reset);

            // Also add a logical `os-cowfs` volume on `/dev/vd0`, grow its logical repart quota,
            // and verify `COWFS_IOC_REPART_LIST` reports BOTH volumes accurately!
            let log_vid = VolumeId("repart-logical-home".into());
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                log_vid.clone(),
                0,
                0,
                0o755,
                (actor.clock)(),
                Some("home"),
                Some("home"),
            )
            .await
            .unwrap();
            let log_dev = Rc::new(CowFsVolumeDevice::unmounted(
                log_vid.clone(),
                Rc::clone(&hs),
                Rc::clone(&ps),
                abi::contract::WriterModel::Local,
                abi::contract::Durability::TreeCommit,
                Rc::clone(&actor.clock),
            ));
            actor.vblk.attach_named("vd0", log_dev).unwrap();
            let rdev = actor.vblk.registered_rdev("vd0").unwrap();
            actor
                .dev_fs
                .mknod(&rcred, &actor.dev_fs.root(), "vd0", 0o660, &rdev)
                .await
                .unwrap();
            let vd0_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/vd0", abi::O_RDWR, 0)
                .await
                .unwrap();
            let log_grow: RepartGrowResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(vd0_kfd + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        json!({
                            "new_size_bytes": 16 * 1024 * 1024,
                            "repart_type": "home",
                            "factory_reset": false,
                        }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(log_grow.volume, "repart-logical-home");
            assert_eq!(log_grow.new_size_bytes, 16 * 1024 * 1024);
            assert!(log_grow.grew);

            let list: RepartListResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(dm_kfd2 + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_LIST,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            let dm_entry = list
                .volumes
                .iter()
                .find(|v| v.volume == "dm:repartvar")
                .expect("dm:repartvar must appear in COWFS_IOC_REPART_LIST");
            assert_eq!(dm_entry.repart_type, Some(RepartPartitionType::Var));
            assert_eq!(dm_entry.size_bytes, 4 * 1024 * 1024);
            assert!(dm_entry.factory_reset);

            let home_entry = list
                .volumes
                .iter()
                .find(|v| v.volume == "repart-logical-home")
                .expect("repart-logical-home must appear in COWFS_IOC_REPART_LIST");
            assert_eq!(home_entry.repart_type, Some(RepartPartitionType::Home));
            assert_eq!(home_entry.size_bytes, 16 * 1024 * 1024);
            assert!(!home_entry.factory_reset);

            actor.vfs.close(1, vd0_kfd).await.unwrap();
            actor.vfs.close(1, dm_kfd2).await.unwrap();
            dm_reg.remove_mapping(&rcred, "repartvar").await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }
}
