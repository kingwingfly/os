//! Pluggable native GUI host bridge for `os-native` (`Boundary::Gui` v1, #148 Phase 1).
//!
//! Keeps `crates/os-native` strictly free of windowing/GTK/WebKit/wgpu dependencies while giving
//! external native windowing hosts (`crates/os-native-gui`) and headless integration tests a
//! complete, security-enforced channel for:
//! - Receiving verified [`os_gui_proto::DisplayCmd`] and [`NativePixelCmd`] events from the
//!   kernel's `/dev/display` and Wasmtime `os.gui_{paint,resize}` host imports;
//! - Injecting host [`os_gui_proto::InputEvent`] and [`os_gui_proto::DisplayEvent`] notifications
//!   into `/dev/input`;
//! - Inspecting live surface bindings and reading kernel-pinned read-only asset ranges (`PIN_FD`)
//!   without path TOCTOU.

use crate::ext_ctl::NativeExtController;
use crate::kernel_rpc::WakeBus;
use abi::Errno;
use os_gui_proto::{DisplayCmd, GuiHostSink, MAX_PIXEL_SCENE_IN_FLIGHT, PixelSceneFrame, SurfaceId};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use tokio::sync::mpsc;
use vfs::gui_headless::HeadlessHostAdapter;
use vfs::{FileRef, FsType, MountNamespace, Vfs};

/// Maximum simultaneously pinned GUI file descriptors (`PIN_FD`), matching `client-kernel`.
pub const MAX_GUI_PINNED_FDS: usize = 128;

/// Maximum bytes read per pinned GUI asset range request (`1 MiB`), matching `client-kernel`.
pub const MAX_GUI_PIN_READ_CHUNK: usize = 1 << 20;

/// Maximum bytes returned per `READ_BUNDLE` ioctl chunk (`64 KiB`), matching `client-kernel`.
pub const GUI_BUNDLE_READ_CHUNK: usize = 65_536;

/// Pixel-surface command requested by a guest process via `os.gui_{paint,resize,submit}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativePixelOp {
    Paint {
        surface_id: SurfaceId,
        generation: u32,
        color: u32,
    },
    Resize {
        surface_id: SurfaceId,
        /// `Some(gen)` from versioned `os.gui_resize_gen` strictly pins to `b.generation`;
        /// `None` preserves legacy 3-arg `os.gui_resize` backwards compatibility.
        generation: Option<u32>,
        width: u32,
        height: u32,
    },
    SubmitScene {
        surface_id: SurfaceId,
        generation: u32,
        frame_id: u32,
        frame: PixelSceneFrame,
    },
}

/// Kernel-authenticated pixel-surface command forwarded to a native window host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativePixelCmd {
    Paint {
        surface_id: SurfaceId,
        owner_pid: u32,
        generation: u32,
        color: u32,
    },
    Resize {
        surface_id: SurfaceId,
        owner_pid: u32,
        generation: u32,
        width: u32,
        height: u32,
    },
    SubmitScene {
        surface_id: SurfaceId,
        owner_pid: u32,
        generation: u32,
        frame_id: u32,
        frame: PixelSceneFrame,
    },
}

/// Kernel-emitted system lifecycle transition forwarded to a native windowing host
/// (Stage 2 `systemd-soft-reboot` cutover or clean PID 1 `poweroff`/`reboot`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeSystemLifecycleEvent {
    SoftReboot {
        soft_reboot_count: u64,
        attempt_id: u64,
    },
    Shutdown {
        reboot: bool,
        boot_menu: bool,
    },
}

/// Outbound GUI event stream emitted by `os-native` toward a native windowing host
/// (`crates/os-native-gui`) or integration test harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeGuiEvent {
    Display(DisplayCmd),
    Pixel(NativePixelCmd),
    System(NativeSystemLifecycleEvent),
}

/// Login-eligible local POSIX or `systemd-homed` account summary surfaced to the native
/// Desktop Greeter / Lock Screen (`Boundary::Gui` v1, zero network).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLocalAccountSummary {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub has_password: bool,
    pub is_homed: bool,
    pub active: bool,
}

/// Snapshot of the currently active local desktop account and all login-eligible local accounts
/// (`/etc/passwd` + `/etc/shadow` + `systemd-homed` `60001..=60513`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeGreeterStatus {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub has_password: bool,
    pub accounts: Vec<NativeLocalAccountSummary>,
}

/// Public snapshot of a live mapped GUI surface binding (native parity with
/// `client-kernel::gui_surface_binding`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSurfaceBindingInfo {
    pub pid: u32,
    pub endpoint: u32,
    pub generation: u32,
    pub pixel: bool,
    pub uid: u32,
    pub verified_service: Option<String>,
}

/// Kernel-pinned read-only open file handle owned by a GUI surface (`PIN_FD`).
/// Never re-opens by path (zero TOCTOU) and is automatically dropped on `Unmap`,
/// `SeatReset`, or owner process exit.
pub struct PinnedGuiFd {
    pub surface_id: SurfaceId,
    pub owner_pid: u32,
    pub file: FileRef,
    pub size: u64,
}

/// Bounded in-flight `pixel-scene-v1` frame slots per surface: `(owner_pid, generation, frame_ids)`.
pub type InFlightScenesMap = Rc<RefCell<HashMap<SurfaceId, (u32, u32, VecDeque<u32>)>>>;

/// Per-kernel GUI bookkeeping owned by `KernelActor`.
pub struct NativeGuiState {
    pub pinned_fds: Rc<RefCell<HashMap<u64, PinnedGuiFd>>>,
    pub next_pin_id: u64,
    pub pick_fds: HashMap<u32, (u32, SurfaceId, u64)>,
    pub in_flight_scenes: InFlightScenesMap,
    pub event_tx: Option<mpsc::UnboundedSender<NativeGuiEvent>>,
}

impl Default for NativeGuiState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl NativeGuiState {
    pub fn new(event_tx: Option<mpsc::UnboundedSender<NativeGuiEvent>>) -> Self {
        Self {
            pinned_fds: Rc::new(RefCell::new(HashMap::new())),
            next_pin_id: 1,
            pick_fds: HashMap::new(),
            in_flight_scenes: Rc::new(RefCell::new(HashMap::new())),
            event_tx,
        }
    }

    /// Reserve one of at most `MAX_PIXEL_SCENE_IN_FLIGHT` (2) pending scene slots for
    /// `(surface_id, generation)` so a guest cannot flood an attached native host channel.
    pub fn try_reserve_scene_slot(
        &self,
        owner_pid: u32,
        surface_id: SurfaceId,
        generation: u32,
        frame_id: u32,
    ) -> Result<(), Errno> {
        if self.event_tx.is_none() {
            return Ok(());
        }
        let mut map = self.in_flight_scenes.borrow_mut();
        let entry = map
            .entry(surface_id)
            .or_insert_with(|| (owner_pid, generation, VecDeque::new()));
        if entry.0 != owner_pid || entry.1 != generation {
            entry.0 = owner_pid;
            entry.1 = generation;
            entry.2.clear();
        }
        if entry.2.len() >= MAX_PIXEL_SCENE_IN_FLIGHT {
            return Err(Errno::EAGAIN);
        }
        entry.2.push_back(frame_id);
        Ok(())
    }

    pub fn complete_scene_slot(&self, surface_id: SurfaceId, generation: u32, frame_id: u32) {
        let mut map = self.in_flight_scenes.borrow_mut();
        if let Some((_, stored_gen, queue)) = map.get_mut(&surface_id)
            && *stored_gen == generation
        {
            if let Some(pos) = queue.iter().position(|&id| id == frame_id) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                map.remove(&surface_id);
            }
        }
    }

    pub fn clear_scene_slots(&self, surface_id: SurfaceId) {
        self.in_flight_scenes.borrow_mut().remove(&surface_id);
    }

    pub fn emit_pixel(&self, cmd: NativePixelCmd) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(NativeGuiEvent::Pixel(cmd));
        }
    }

    pub fn emit_system(&self, event: NativeSystemLifecycleEvent) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(NativeGuiEvent::System(event));
        }
    }

    pub fn on_process_exit(&mut self, pid: u32) {
        self.pick_fds.remove(&pid);
        self.pinned_fds
            .borrow_mut()
            .retain(|_, pinned| pinned.owner_pid != pid);
        self.in_flight_scenes
            .borrow_mut()
            .retain(|_, (owner_pid, _, _)| *owner_pid != pid);
    }

    pub fn pin_fd(
        &mut self,
        surface_id: SurfaceId,
        owner_pid: u32,
        file: FileRef,
        size: u64,
    ) -> Result<u64, Errno> {
        let mut pins = self.pinned_fds.borrow_mut();
        if pins.len() >= MAX_GUI_PINNED_FDS {
            return Err(Errno::EMFILE);
        }
        let pin_id = self.next_pin_id;
        self.next_pin_id = self.next_pin_id.saturating_add(1).max(1);
        pins.insert(
            pin_id,
            PinnedGuiFd {
                surface_id,
                owner_pid,
                file,
                size,
            },
        );
        Ok(pin_id)
    }

    pub fn unpin_by_id(&self, pin_id: u64) {
        self.pinned_fds.borrow_mut().remove(&pin_id);
    }

    pub fn unpin_surface(&self, surface_id: SurfaceId) {
        self.pinned_fds
            .borrow_mut()
            .retain(|_, p| p.surface_id != surface_id);
    }

    pub fn lookup_pinned(&self, pin_id: u64, surface_id: SurfaceId) -> Result<(FileRef, u64, u32), Errno> {
        let pins = self.pinned_fds.borrow();
        let entry = pins.get(&pin_id).ok_or(Errno::ENOENT)?;
        if entry.surface_id != surface_id {
            return Err(Errno::EACCES);
        }
        Ok((entry.file.clone(), entry.size, entry.owner_pid))
    }
}

/// [`GuiHostSink`] implementation wired into `os-native`'s [`vfs::guidev::GuiDeviceRegistry`]:
/// keeps headless state synchronized, cleans pinned FDs on `Unmap`/`SeatReset`, forwards every
/// [`DisplayCmd`] onto the optional native host channel, and wakes waiters.
pub struct NativeGuiSinkAdapter {
    headless: Rc<HeadlessHostAdapter>,
    pinned_fds: Rc<RefCell<HashMap<u64, PinnedGuiFd>>>,
    in_flight_scenes: InFlightScenesMap,
    event_tx: Option<mpsc::UnboundedSender<NativeGuiEvent>>,
    wake: Arc<WakeBus>,
}

impl NativeGuiSinkAdapter {
    pub fn new(
        headless: Rc<HeadlessHostAdapter>,
        pinned_fds: Rc<RefCell<HashMap<u64, PinnedGuiFd>>>,
        in_flight_scenes: InFlightScenesMap,
        event_tx: Option<mpsc::UnboundedSender<NativeGuiEvent>>,
        wake: Arc<WakeBus>,
    ) -> Self {
        Self {
            headless,
            pinned_fds,
            in_flight_scenes,
            event_tx,
            wake,
        }
    }
}

impl GuiHostSink for NativeGuiSinkAdapter {
    fn display(&self, cmd: DisplayCmd) {
        match &cmd {
            DisplayCmd::Unmap { surface_id } => {
                self.pinned_fds
                    .borrow_mut()
                    .retain(|_, p| p.surface_id != *surface_id);
                self.in_flight_scenes.borrow_mut().remove(surface_id);
            }
            DisplayCmd::RecreatePixelCanvas { surface_id, .. } => {
                self.in_flight_scenes.borrow_mut().remove(surface_id);
            }
            DisplayCmd::SeatReset => {
                self.pinned_fds.borrow_mut().clear();
                self.in_flight_scenes.borrow_mut().clear();
            }
            _ => {}
        }
        self.headless.display(cmd.clone());
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(NativeGuiEvent::Display(cmd));
        }
        self.wake.notify();
    }
}

/// Verify that `f` originates strictly from a local immutable/trusted filesystem suitable for
/// `CHECK_BUNDLE` / `READ_BUNDLE` (parity with `client-kernel::gui_bridge::is_local_bundle_file`).
///
/// Admits `Image`, `TmpFs`, and `Cowfs`, plus unmodified `Overlay` lower files whose
/// `underlying_lower_origin` belongs to `ext.base_usr`, an active verified `sysext`/`confext`
/// lower layer, or a local `Image | TmpFs | Cowfs` mount in the caller's or system namespace.
/// Rejects remote/host/share filesystems and copied-up upper files (`EACCES`).
pub fn is_native_local_bundle_file(
    vfs: &Vfs,
    pid: u32,
    ext: &NativeExtController,
    f: &FileRef,
) -> bool {
    let Some(pin) = f.mount_pin() else {
        return false;
    };
    match pin.fstype() {
        FsType::Image | FsType::TmpFs | FsType::Cowfs => true,
        FsType::Overlay => {
            let Some((origin_fs, _)) = pin.fs().underlying_lower_origin(f.handle().node) else {
                return false;
            };
            if ext
                .base_usr
                .as_ref()
                .is_some_and(|layer| layer.fs.id() == &origin_fs)
            {
                return true;
            }
            if ext
                .active_sysext_fs_ids
                .iter()
                .any(|id| id == &origin_fs)
                || ext
                    .active_confext_fs_ids
                    .iter()
                    .any(|id| id == &origin_fs)
            {
                return true;
            }
            let check_ns = |ns: &Rc<RefCell<MountNamespace>>| {
                ns.borrow().mounts().values().any(|m| {
                    m.slot.backing.fs.id() == &origin_fs
                        && matches!(
                            m.slot.backing.fstype,
                            FsType::Image | FsType::TmpFs | FsType::Cowfs
                        )
                })
            };
            if let Ok(proc_ns) = vfs.process_namespace(pid)
                && check_ns(&proc_ns)
            {
                return true;
            }
            check_ns(&vfs.system_namespace())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vfs::memfs::MemFs;
    use vfs::{
        Access, Cred, DefaultFilesystemFactory, Filesystem, FsId, MountBacking, MountFlags,
        StartAnchor,
    };

    async fn boot_mem_vfs(tag: &str) -> Vfs {
        let mem = Rc::new(MemFs::new(
            FsId(format!("mem:{tag}")),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let backing = Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs));
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::new(|| (1, 0))));
        Vfs::boot(tag, backing, "tmpfs", factory).await.unwrap()
    }

    #[tokio::test]
    async fn gui_sink_adapter_forwards_commands_and_cleans_pinned_fds() {
        let headless = Rc::new(HeadlessHostAdapter::default());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut state = NativeGuiState::new(Some(tx.clone()));
        let wake = WakeBus::new();
        let sink = NativeGuiSinkAdapter::new(
            Rc::clone(&headless),
            Rc::clone(&state.pinned_fds),
            Rc::clone(&state.in_flight_scenes),
            Some(tx),
            Arc::clone(&wake),
        );

        let vfs = boot_mem_vfs("gui-pin-test").await;
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                "/asset.bin",
                abi::O_RDWR | abi::O_CREAT,
                0o644,
            )
            .await
            .unwrap();
        let file = vfs.get_file(1, fd).unwrap();
        let pin1 = state.pin_fd(10, 42, file.clone(), 16).unwrap();
        let pin2 = state.pin_fd(20, 42, file, 16).unwrap();
        assert!(state.lookup_pinned(pin1, 10).is_ok());
        assert_eq!(state.lookup_pinned(pin1, 20).err(), Some(Errno::EACCES));

        sink.display(DisplayCmd::Unmap { surface_id: 10 });
        assert_eq!(state.lookup_pinned(pin1, 10).err(), Some(Errno::ENOENT));
        assert!(state.lookup_pinned(pin2, 20).is_ok());
        assert!(matches!(
            rx.try_recv().unwrap(),
            NativeGuiEvent::Display(DisplayCmd::Unmap { surface_id: 10 })
        ));

        sink.display(DisplayCmd::SeatReset);
        assert_eq!(state.lookup_pinned(pin2, 20).err(), Some(Errno::ENOENT));
        assert!(matches!(
            rx.try_recv().unwrap(),
            NativeGuiEvent::Display(DisplayCmd::SeatReset)
        ));
    }

    #[tokio::test]
    async fn local_bundle_check_accepts_tmpfs_and_rejects_sharefs() {
        let vfs = boot_mem_vfs("bundle-root").await;
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                "/bundle.json",
                abi::O_RDWR | abi::O_CREAT,
                0o644,
            )
            .await
            .unwrap();
        let file = vfs.get_file(1, fd).unwrap();
        let ext = NativeExtController::default();
        assert!(is_native_local_bundle_file(&vfs, 1, &ext, &file));

        // Mount a non-local ShareFs backing (simulated with MemFs tagged ShareFs) and ensure refusal.
        vfs.mkdirat(1, StartAnchor::Root, "/remote", 0o755)
            .await
            .unwrap();
        let remote_mem = Rc::new(MemFs::new(
            FsId("sharefs:remote".into()),
            2,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &Cred::root(),
            Rc::new(MountBacking::new(remote_mem, FsType::ShareFs)),
            None,
            "sharefs",
            "/remote",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        let rfd = vfs
            .openat(
                1,
                StartAnchor::Root,
                "/remote/evil.json",
                abi::O_RDWR | abi::O_CREAT,
                0o644,
            )
            .await
            .unwrap();
        let rfile = vfs.get_file(1, rfd).unwrap();
        assert_eq!(rfile.access(), Access::ReadWrite);
        assert!(!is_native_local_bundle_file(&vfs, 1, &ext, &rfile));
    }
}
