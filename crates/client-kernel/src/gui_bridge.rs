//! Host-side seat transport. Surface bindings derive both ends from the accepted
//! socket. Public surface numbers alone grant no access to a process Worker.
use crate::{
    Kernel,
    vfs_engine::{json_to_js, map_errno},
};
use abi::{
    Bytes, Errno, gui_ioctl as ioc,
    socket::{PeerCred, SOCK_STREAM},
};
use os_gui_proto::*;
use js_sys::{Function, Promise, Reflect};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::HashMap, rc::Rc};
use vfs::{
    Access, FileType, Vfs,
    guidev::{GuiDevice, GuiDeviceRegistry},
    unix_sock::PickerRecipient,
};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::JsFuture;

const MAX_CONTROL_REPLY_BYTES: usize = 65_536;
const MAX_GUI_PINNED_FDS: usize = 128;
const MAX_GUI_PIN_READ_CHUNK: usize = 1 << 20;

/// Kernel-pinned read-only open file handle owned by a GUI surface (`StreamAsset`,
/// `PreviewJob`, or fd-backed `ExportFile`). Never re-opens by path (zero TOCTOU)
/// and is dropped automatically on surface `Unmap`, `SeatReset`, or explicit release.
pub(crate) struct PinnedGuiFd {
    pub(crate) surface_id: SurfaceId,
    pub(crate) owner_pid: u32,
    pub(crate) file: vfs::FileRef,
    pub(crate) size: u64,
}

fn is_local_bundle_file(
    vfs: &Vfs,
    pid: u32,
    rt: &crate::vfs_engine::VfsRuntime,
    f: &vfs::FileRef,
) -> bool {
    let Some(pin) = f.mount_pin() else {
        return false;
    };
    match pin.fstype() {
        vfs::FsType::Image | vfs::FsType::TmpFs | vfs::FsType::Cowfs => true,
        vfs::FsType::Overlay => {
            // `R6-H8`: NEVER blindly trust `managed_ext_fs_ids` — on CloudFS-root boot, `/etc` and
            // volatile `/opt` overlays sit over a `CloudFS` base layer! Strictly inspect the file's
            // unmodified `underlying_lower_origin` and admit ONLY files originating from:
            //   1. `rt.usr_fs_id` (immutable local `/usr` Image/CowFS),
            //   2. an active verified local extension layer (`active_sysext` / `active_confext`),
            //   3. a locally mounted `Image | TmpFs | Cowfs` filesystem in the caller's or system
            //      mount namespace.
            // Remote `Cloud`, `HostFs`, `HelperFs`, `ShareFs`, `Opfs`, and copied-up upper files
            // (where `underlying_lower_origin` returns `None`) are strictly rejected (`EACCES`).
            let Some((origin_fs, _)) = pin.fs().underlying_lower_origin(f.handle().node) else {
                return false;
            };
            if origin_fs == rt.usr_fs_id {
                return true;
            }
            {
                let ext = rt.ext_state.borrow();
                if ext.active_sysext.iter().any(|l| l.fs.id() == &origin_fs)
                    || ext.active_confext.iter().any(|l| l.fs.id() == &origin_fs)
                {
                    return true;
                }
            }
            let check_ns = |ns: &Rc<RefCell<vfs::MountNamespace>>| {
                ns.borrow().mounts().values().any(|m| {
                    m.slot.backing.fs.id() == &origin_fs
                        && matches!(
                            m.slot.backing.fstype,
                            vfs::FsType::Image | vfs::FsType::TmpFs | vfs::FsType::Cowfs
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

pub(crate) fn compute_peer_grants(
    live: bool,
    unit_image: Option<&str>,
    builtin_app: Option<&str>,
    peer_uid: u32,
    session_uid: u32,
    same_login_session: bool,
) -> PeerGrants {
    if !live {
        return PeerGrants::default();
    }
    if unit_image == Some("desktop-shell")
        && peer_uid == session_uid
        && (same_login_session || (peer_uid == 0 && session_uid == 0))
    {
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

pub(crate) fn validate_gui_control_request(
    is_system: bool,
    req_json: &str,
) -> Result<Value, Errno> {
    if req_json.len() > 4096 {
        return Err(Errno::E2BIG);
    }
    let val: Value = serde_json::from_str(req_json).map_err(|_| Errno::EINVAL)?;
    let op = val.get("op").and_then(Value::as_str).ok_or(Errno::EINVAL)?;
    let unit = val
        .get("unit")
        .and_then(Value::as_str)
        .ok_or(Errno::EINVAL)?;
    if !matches!(op, "start" | "stop" | "restart" | "status") {
        return Err(Errno::EPERM);
    }
    let allowed = if is_system {
        matches!(
            unit,
            "graphical.target"
                | "compositor.service"
                | "greeter.service"
                | "desktop-shell-root.service"
        )
    } else {
        matches!(unit, "graphical.target" | "desktop-shell.service")
    };
    if !allowed {
        return Err(Errno::EPERM);
    }
    Ok(json!({ "op": op, "unit": unit }))
}

pub(crate) fn validate_cloud_control_request(req_json: &str) -> Result<Value, Errno> {
    if req_json.len() > 4096 {
        return Err(Errno::E2BIG);
    }
    let val: Value = serde_json::from_str(req_json).map_err(|_| Errno::EINVAL)?;
    let op = val.get("op").and_then(Value::as_str).ok_or(Errno::EINVAL)?;
    let unit = val
        .get("unit")
        .and_then(Value::as_str)
        .ok_or(Errno::EINVAL)?;
    if !matches!(op, "start" | "stop" | "status") {
        return Err(Errno::EPERM);
    }
    let allowed = matches!(
        unit,
        "cloud-online.target"
            | "cloud.mount"
            | "devattach@archive.service"
            | "devattach@media.service"
            | "devattach@snd.service"
    );
    if !allowed {
        return Err(Errno::EPERM);
    }
    Ok(json!({ "op": op, "unit": unit }))
}

async fn host_call(func: &Function, arg: Value) -> Result<Value, JsValue> {
    let val = func.call1(&JsValue::UNDEFINED, &json_to_js(&arg)?)?;
    let resolved = if val.is_instance_of::<Promise>() {
        JsFuture::from(Promise::from(val)).await?
    } else {
        val
    };
    if resolved.is_undefined() || resolved.is_null() {
        return Ok(Value::Null);
    }
    let text: String = js_sys::JSON::stringify(&resolved)
        .map_err(|_| map_errno(Errno::EIO))?
        .into();
    serde_json::from_str(&text).map_err(|_| map_errno(Errno::EIO))
}

async fn socket_wait() -> Result<(), JsValue> {
    let p = Promise::new(&mut |resolve, _| {
        if let Ok(global) = Reflect::get(&js_sys::global(), &"setTimeout".into())
            && let Some(set_timeout) = global.dyn_ref::<Function>()
        {
            let _ = set_timeout.call2(&JsValue::UNDEFINED, &resolve, &JsValue::from(5));
        } else {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        }
    });
    let _ = JsFuture::from(p).await?;
    Ok(())
}

pub(crate) struct PendingBundleRead {
    file: vfs::FileRef,
    offset: Option<u64>,
    future: futures_util::future::LocalBoxFuture<'static, Result<Value, Errno>>,
}
impl PendingBundleRead {
    fn resume(pending: Option<Self>, file: vfs::FileRef, offset: Option<u64>) -> Self {
        if let Some(read) = pending
            && read.file.ptr_eq(&file)
            && read.offset == offset
        {
            return read;
        }
        let source = file.clone();
        let future = Box::pin(async move {
            let meta = source.metadata().await?;
            if meta.file_type != FileType::File {
                return Err(Errno::EINVAL);
            }
            if meta.size > MAX_BUNDLE as u64 {
                return Err(Errno::E2BIG);
            }
            let Some(offset) = offset else {
                return Ok(json!(meta.size));
            };
            let mut bytes = vec![0; 65536.min(meta.size.saturating_sub(offset) as usize)];
            let n = source.read_at(&mut bytes, offset).await?;
            bytes.truncate(n);
            Ok(json!(abi::Bytes(bytes)))
        });
        Self {
            file,
            offset,
            future,
        }
    }
}

pub(crate) struct BrowserGuiSink {
    pinned_fds: Rc<RefCell<HashMap<u64, PinnedGuiFd>>>,
}
impl BrowserGuiSink {
    pub(crate) fn new(pinned_fds: Rc<RefCell<HashMap<u64, PinnedGuiFd>>>) -> Self {
        Self { pinned_fds }
    }
}
impl GuiHostSink for BrowserGuiSink {
    fn display(&self, cmd: DisplayCmd) {
        match &cmd {
            DisplayCmd::Unmap { surface_id } => {
                self.pinned_fds
                    .borrow_mut()
                    .retain(|_, p| p.surface_id != *surface_id);
            }
            DisplayCmd::SeatReset => {
                self.pinned_fds.borrow_mut().clear();
            }
            _ => {}
        }
        #[cfg(target_arch = "wasm32")]
        if let Ok((global, sink)) = crate::cloudfs::installed("onGuiDisplayCmd")
            && let Ok(raw) = serde_json::to_string(&cmd)
        {
            let _ = sink.call1(&global, &raw.into());
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = cmd;
    }
}
impl Kernel {
    fn gui_registry(&self) -> Rc<GuiDeviceRegistry> {
        Rc::clone(&self.vfs_rt.borrow().dev_fs.backend().inner().registry)
    }
    pub(crate) fn check_gui_pick_delivery(
        &self,
        pid: u32,
        socket: u32,
        fd: u32,
    ) -> Result<Option<PickerRecipient>, Errno> {
        let rt = self.vfs_rt.borrow();
        let Some((_, surface, request)) = rt
            .proc_meta
            .get(&pid)
            .and_then(|m| m.gui_pick_fd)
            .filter(|(f, _, _)| *f == fd)
        else {
            return Ok(None);
        };
        let b = rt
            .dev_fs
            .backend()
            .inner()
            .registry
            .binding(surface)
            .map_err(|_| Errno::ECANCELED)?;
        if rt.unix_sock.borrow().peer_socket(pid, socket)? != b.endpoint {
            return Err(Errno::ECANCELED);
        }
        let recipient = {
            let session = &self.state.borrow().login_session;
            let owner = rt.proc_meta.get(&b.pid).ok_or(Errno::ECANCELED)?;
            if owner.login_session.as_deref() != Some(&session.id)
                || owner.login_generation != Some(session.generation())
            {
                return Err(Errno::ECANCELED);
            }
            PickerRecipient {
                pid: b.pid,
                endpoint: b.endpoint,
                surface,
                session: session.id.clone(),
                generation: session.generation(),
            }
        };
        drop(rt);
        let (global, validate) = crate::cloudfs::installed("onGuiPickCurrent")?;
        if validate
            .call1(&global, &(request as f64).into())
            .ok()
            .and_then(|v| v.as_bool())
            != Some(true)
        {
            return Err(Errno::ECANCELED);
        }
        Ok(Some(recipient))
    }
    pub(crate) async fn gui_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        fd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, Errno> {
        let file = vfs.process_fds(pid)?.borrow().get(fd)?;
        if file
            .mount_pin()
            .is_none_or(|p| p.fstype() != vfs::FsType::DevTmpFs)
        {
            return Err(Errno::ENOTTY);
        }
        let registry = self.gui_registry();
        let dev = registry.check(pid, file.open_ref())?;
        if request == ioc::INFO {
            let versions = serde_json::from_value::<Vec<u32>>(
                arg.get("versions").cloned().unwrap_or(json!([1])),
            )
            .map_err(|_| Errno::EINVAL)?;
            let caps = serde_json::from_value::<Vec<String>>(
                arg.get("required").cloned().unwrap_or(json!([])),
            )
            .map_err(|_| Errno::EINVAL)?;
            return Ok(
                json!({"version":negotiate(&versions,&caps)?,"capabilities":CAPABILITIES,"epoch":registry.epoch()}),
            );
        }
        if dev == GuiDevice::Input && file.access().reads() {
            return match request {
                ioc::NEXT_EVENT => Ok(json!(registry.next()?)),
                ioc::POLL => Ok(json!(registry.ready())),
                _ => Err(Errno::EOPNOTSUPP),
            };
        }
        if dev != GuiDevice::Display || !file.access().writes() {
            return Err(Errno::EBADF);
        }
        match request {
            ioc::WATCH_SHELL | ioc::TAKE_SHELL => {
                let nominee: u32 = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                // The named process must predate this compositor's command line. A PID
                // recycled during startup or between accept and event draining is ineligible.
                let live = self.state.borrow().table.alive_at_exec(nominee, pid);
                if request == ioc::TAKE_SHELL {
                    return Ok(json!(registry.take_shell(nominee) && live));
                }
                if live {
                    registry.watch_shell(nominee);
                }
                return Ok(json!(live));
            }
            ioc::PEER_ROLES => {
                let socket_fd: u32 = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                let rt = self.vfs_rt.borrow();
                let table = rt.unix_sock.borrow();
                if table.getsockname(pid, socket_fd)? != SOCKET {
                    return Err(Errno::EACCES);
                }
                let peer = table.peer_cred(pid, socket_fd)?;
                drop(table);
                registry.track_peer(peer.pid);
                let live = self.is_proc_live(peer.pid);
                let session = &self.state.borrow().login_session;
                let grants = if let Some(meta) = rt.proc_meta.get(&peer.pid) {
                    let same_session = meta.login_session.as_deref() == Some(&session.id)
                        && meta.login_generation == Some(session.generation());
                    compute_peer_grants(
                        live,
                        meta.unit_image,
                        meta.verified_builtin_app,
                        peer.uid,
                        session.uid,
                        same_session,
                    )
                } else {
                    PeerGrants::default()
                };
                return Ok(json!(grants));
            }
            ioc::DISPLAY_CMD => {
                let cmd: DisplayCmd = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                registry.present(cmd)?
            }
            ioc::BIND_SURFACE => {
                let b: BindSurface = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                let rt = self.vfs_rt.borrow();
                let table = rt.unix_sock.borrow();
                if table.getsockname(pid, b.socket_fd)? != SOCKET {
                    return Err(Errno::EACCES);
                }
                let peer = table.peer_cred(pid, b.socket_fd)?;
                registry.bind(b.surface_id, peer.pid, table.peer_socket(pid, b.socket_fd)?)?;
            }
            ioc::SIMULATE_LOSS => {
                let id = arg.as_u64().ok_or(Errno::EINVAL)?;
                let b = registry.binding(id)?;
                if !b.pixel {
                    return Err(Errno::EINVAL);
                }
                registry.enqueue(SeatEvent::Display(DisplayEvent::SurfaceDeviceLost {
                    surface_id: id,
                    generation: b.generation,
                    reason: "simulated".into(),
                    fallback: PixelBackend::Software2d,
                }))?;
            }
            ioc::ARM_PICK => {
                let (surface, request_id, fd): (u64, u64, u32) =
                    serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                let file = vfs.get_file(pid, fd)?;
                if file.access() != Access::Read {
                    return Err(Errno::EBADF);
                }
                self.vfs_rt
                    .borrow_mut()
                    .proc_meta
                    .get_mut(&pid)
                    .ok_or(Errno::ESRCH)?
                    .gui_pick_fd = Some((fd, surface, request_id));
            }
            ioc::CHECK_BUNDLE | ioc::READ_BUNDLE => {
                let (fd, offset) = if request == ioc::CHECK_BUNDLE {
                    (
                        serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?,
                        None,
                    )
                } else {
                    let (fd, offset): (u32, u64) =
                        serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                    (fd, Some(offset))
                };
                let f = vfs.get_file(pid, fd)?;
                let bundle_allowed = {
                    let rt = self.vfs_rt.borrow();
                    is_local_bundle_file(vfs, pid, &rt, &f)
                };
                if f.access() != Access::Read || !bundle_allowed {
                    return Err(Errno::EACCES);
                }
                // Poll a single local page per client per seat tick. Even a cold image
                // page can need asynchronous I/O. Closing the fd cancels pending work.
                let pending = self
                    .vfs_rt
                    .borrow_mut()
                    .proc_meta
                    .get_mut(&pid)
                    .ok_or(Errno::ESRCH)?
                    .gui_reads
                    .remove(&fd);
                let mut read = PendingBundleRead::resume(pending, f, offset);
                use std::task::{Context, Poll, Waker};
                match read
                    .future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                {
                    Poll::Ready(result) => return result,
                    Poll::Pending => {
                        self.vfs_rt
                            .borrow_mut()
                            .proc_meta
                            .get_mut(&pid)
                            .ok_or(Errno::ESRCH)?
                            .gui_reads
                            .insert(fd, read);
                        return Err(Errno::EAGAIN);
                    }
                }
            }
            ioc::PIN_FD => {
                let (surface_id, fd, max_bytes): (u64, u32, u64) =
                    serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                let cap = max_bytes.min(MAX_STREAM_ASSET_RANGE);
                let binding = registry.binding(surface_id)?;
                let file = vfs.get_file(pid, fd)?;
                if !file.access().reads() {
                    return Err(Errno::EBADF);
                }
                let meta = self
                    .with_proc_scope(binding.pid, async { file.metadata().await })
                    .await?;
                if meta.file_type != FileType::File {
                    return Err(Errno::EINVAL);
                }
                if meta.size > cap {
                    return Err(Errno::E2BIG);
                }
                let current_binding = registry.binding(surface_id)?;
                if current_binding.pid != binding.pid
                    || current_binding.endpoint != binding.endpoint
                {
                    return Err(Errno::ESTALE);
                }
                let mut rt = self.vfs_rt.borrow_mut();
                let pins_rc = Rc::clone(&rt.gui_pinned_fds);
                let mut pins = pins_rc.borrow_mut();
                if pins.len() >= MAX_GUI_PINNED_FDS {
                    return Err(Errno::EMFILE);
                }
                let pin_id = rt.next_gui_pin_id;
                rt.next_gui_pin_id = rt.next_gui_pin_id.saturating_add(1).max(1);
                pins.insert(
                    pin_id,
                    PinnedGuiFd {
                        surface_id,
                        owner_pid: binding.pid,
                        file,
                        size: meta.size,
                    },
                );
                return Ok(json!({ "pin_id": pin_id, "size": meta.size }));
            }
            ioc::UNPIN_SURFACE => {
                let pin_or_surface: Value = arg;
                if let Some(pin_id) = pin_or_surface.get("pin_id").and_then(Value::as_u64) {
                    self.vfs_rt
                        .borrow()
                        .gui_pinned_fds
                        .borrow_mut()
                        .remove(&pin_id);
                } else if let Some(surface_id) =
                    pin_or_surface.get("surface_id").and_then(Value::as_u64)
                {
                    self.vfs_rt
                        .borrow()
                        .gui_pinned_fds
                        .borrow_mut()
                        .retain(|_, p| p.surface_id != surface_id);
                } else {
                    return Err(Errno::EINVAL);
                }
            }
            _ => return Err(Errno::EOPNOTSUPP),
        }
        Ok(Value::Null)
    }
}
#[wasm_bindgen]
impl Kernel {
    pub fn gui_host_event(&self, raw: &str) -> Result<(), JsValue> {
        if raw.len() > 6 * MAX_CLIPBOARD + 1024 {
            return Err(map_errno(Errno::E2BIG));
        }
        let input: InputEvent =
            serde_json::from_str(raw).map_err(|_| map_errno(Errno::EINVAL))?;
        self.gui_registry()
            .enqueue(SeatEvent::Input(input))
            .map_err(map_errno)
    }
    pub fn gui_display_event(&self, pid: u32, raw: &str) -> Result<(), JsValue> {
        if raw.len() > 2048 {
            return Err(map_errno(Errno::E2BIG));
        }
        let e = serde_json::from_str(raw).map_err(|_| map_errno(Errno::EINVAL))?;
        let (id, g) = match &e {
            DisplayEvent::SurfaceDeviceLost {
                surface_id,
                generation,
                ..
            }
            | DisplayEvent::SurfaceReady {
                surface_id,
                generation,
                ..
            }
            | DisplayEvent::FramePresented {
                surface_id,
                generation,
                ..
            }
            | DisplayEvent::FrameDropped {
                surface_id,
                generation,
                ..
            } => (*surface_id, *generation),
        };
        let r = self.gui_registry();
        let b = r.binding(id).map_err(map_errno)?;
        if b.pid != pid || !b.pixel || g != b.generation {
            return Err(map_errno(Errno::EACCES));
        }
        r.enqueue(SeatEvent::Display(e)).map_err(map_errno)
    }
    pub fn gui_poll(&self, pid: u32, fd: u32, writing: bool) -> Result<u32, JsValue> {
        let rt = self.vfs_rt.borrow();
        let file = rt
            .vfs
            .process_fds(pid)
            .and_then(|fds| fds.borrow().get(fd))
            .map_err(map_errno)?;
        let registry = &rt.dev_fs.backend().inner().registry;
        match (
            registry.check(pid, file.open_ref()).map_err(map_errno)?,
            writing,
        ) {
            (GuiDevice::Display, true) if file.access().writes() => Ok(1),
            (GuiDevice::Input, false) if file.access().reads() => Ok(registry.ready() as u32),
            _ => Err(map_errno(Errno::EBADF)),
        }
    }
    pub fn gui_surface_binding(&self, surface_id: u64) -> Result<String, JsValue> {
        let b = self.gui_registry().binding(surface_id).map_err(map_errno)?;
        let (proc_uid, proc_cloud) = {
            let st = self.state.borrow();
            let proc_rec = st
                .table
                .proc(b.pid)
                .filter(|p| p.state != abi::ProcState::Zombie)
                .ok_or_else(|| map_errno(Errno::ESTALE))?;
            (proc_rec.cred.identity.id, proc_rec.cred.cloud_access)
        };
        let rt = self.vfs_rt.borrow();
        let owner = rt
            .proc_meta
            .get(&b.pid)
            .ok_or_else(|| map_errno(Errno::ESTALE))?;
        let cloud_access =
            proc_cloud && owner.cloud_access && !rt.cloud_mount.is_pid_cloud_denied(b.pid);
        Ok(json!({
            "pid": b.pid,
            "endpoint": b.endpoint,
            "generation": b.generation,
            "pixel": b.pixel,
            "uid": proc_uid,
            "cloudAccess": cloud_access,
            "isMounts": owner.verified_mounts_image,
            "isSettings": owner.verified_settings_image,
            "isPreview": owner.verified_preview_image,
            "isPresent": owner.verified_present_image,
            "session": owner.login_session,
            "loginGeneration": owner.login_generation,
        })
        .to_string())
    }

    /// Unprivileged session-scoped helper PID in the active login session (`PeerGrants::default()`,
    /// zero seat privileges) used for `/run/user/<uid>/desktop-actions.sock` and per-app control sockets.
    pub fn gui_session_helper(&self, session_id: &str) -> Result<u32, JsValue> {
        self.gui_session_helper_core(session_id).map_err(map_errno)
    }

    /// Ensure the per-user service manager `user-session@<uid>.service` is running on system PID 1
    /// for the active non-zero graphical login session UID (needed when switching accounts or
    /// booting a Cloud `/` sysroot as a non-1000 Cloud IAM user; #128).
    pub async fn ensure_user_session_rpc(
        &self,
        session_id: String,
        socket_op: Function,
    ) -> Result<JsValue, JsValue> {
        // Materialize & activate the VFS session namespace for `session_id` before starting the
        // user manager so immediate `gui_service_control_rpc(false, session_id, ...)` calls after
        // a local user switch (`gui_local_switch_user` / `login_refresh`) never hit `EACCES`.
        self.ensure_active_login_session_core(&session_id)
            .await
            .map_err(map_errno)?;
        let uid = {
            let st = self.state.borrow();
            if st.login_session.shutdown.is_some() || st.login_session.id != session_id {
                return Err(map_errno(Errno::EACCES));
            }
            st.login_session.uid
        };
        if uid == 0 {
            return json_to_js(&json!({ "status": "ok", "uid": 0 }));
        }
        let unit = format!("user-session@{uid}.service");
        self.send_init_control_rpc(
            true,
            None,
            json!({ "op": "start", "unit": unit }),
            socket_op,
        )
        .await
    }

    /// Whitelisted graphical unit control RPC against PID 1 (`/run/init/control.sock`) or
    /// the per-user manager (`/run/user/<uid>/manager.sock`).
    pub async fn gui_service_control_rpc(
        &self,
        is_system: bool,
        session_id: String,
        req_json: String,
        socket_op: Function,
    ) -> Result<JsValue, JsValue> {
        let req_val = validate_gui_control_request(is_system, &req_json).map_err(map_errno)?;
        self.send_init_control_rpc(is_system, Some(&session_id), req_val, socket_op)
            .await
    }

    /// Whitelisted seat power-control RPC (`"reboot"` or `"poweroff"`) against system PID 1
    /// (`/run/init/control.sock`), matching `systemd-logind` local seat reboot/poweroff policy (#128).
    pub async fn system_power_control_rpc(
        &self,
        op: String,
        socket_op: Function,
    ) -> Result<JsValue, JsValue> {
        if op != "reboot" && op != "poweroff" {
            return Err(map_errno(Errno::EPERM));
        }
        self.send_init_control_rpc(true, None, json!({ "op": op }), socket_op)
            .await
    }

    /// Whitelisted Cloud-online unit control RPC against PID 1 (`/run/init/control.sock`) for
    /// `cloud-online.target`, `cloud.mount`, and `devattach@{archive,media,present,snd}.service`.
    pub async fn cloud_service_control_rpc(
        &self,
        req_json: String,
        socket_op: Function,
    ) -> Result<JsValue, JsValue> {
        let req_val = validate_cloud_control_request(&req_json).map_err(map_errno)?;
        self.send_init_control_rpc(true, None, req_val, socket_op)
            .await
    }

    /// Capability-verify whether `owner_pid` (bound to `surface_id`) is authorized to perform a
    /// resumable cloud upload (`/api/pwrite`) into `dest` inside its own mount namespace and
    /// credentials. Returns `Ok(true)` ONLY when the surface binding, active login session,
    /// cloud access capability, `FsType::Cloud` mount check, and `W_OK | X_OK` permission check
    /// all pass.
    pub async fn gui_verify_cloud_upload(
        &self,
        surface_id: u64,
        owner_pid: u32,
        dest: String,
    ) -> Result<bool, JsValue> {
        if dest.is_empty()
            || !dest.starts_with('/')
            || dest.contains('\0')
            || dest.len() > abi::PATH_MAX
        {
            return Ok(false);
        }
        let check_preconditions = || -> Result<(Vfs, (u32, u32, u64)), ()> {
            let binding = self.gui_registry().binding(surface_id).map_err(|_| ())?;
            if binding.pid != owner_pid || !self.is_proc_live(owner_pid) {
                return Err(());
            }
            let st = self.state.borrow();
            if st.login_session.shutdown.is_some() {
                return Err(());
            }
            let proc_rec = st
                .table
                .proc(owner_pid)
                .filter(|p| p.state != abi::ProcState::Zombie)
                .ok_or(())?;
            if !proc_rec.cred.cloud_access {
                return Err(());
            }
            let cs = st.cloud_session.as_ref().ok_or(())?;
            if cs.revoked
                || cs.local_uid != st.account.uid
                || cs.login_generation != st.account_epoch
            {
                return Err(());
            }
            let expected_binding = (cs.cloud_uid, cs.local_uid, cs.login_generation);
            let session_id = st.login_session.id.clone();
            let session_gen = st.login_session.generation();
            drop(st);

            let rt = self.vfs_rt.borrow();
            if rt.cloud_mount.is_pid_cloud_denied(owner_pid) {
                return Err(());
            }
            let meta = rt.proc_meta.get(&owner_pid).ok_or(())?;
            if !meta.cloud_access
                || meta.login_session.as_deref() != Some(session_id.as_str())
                || meta.login_generation != Some(session_gen)
            {
                return Err(());
            }
            Ok((rt.vfs.clone(), expected_binding))
        };

        let Ok((vfs, expected_binding)) = check_preconditions() else {
            return Ok(false);
        };

        let opened = self
            .with_proc_scope(owner_pid, {
                let vfs = vfs.clone();
                let dest = dest.clone();
                async move {
                    vfs.open_file(
                        owner_pid,
                        vfs::StartAnchor::Root,
                        &dest,
                        abi::O_PATH | abi::O_DIRECTORY,
                        0,
                    )
                    .await
                }
            })
            .await;
        let Ok((file_ref, _)) = opened else {
            return Ok(false);
        };
        let is_writable_cloud = file_ref
            .mount_pin()
            .is_some_and(|p| p.fstype() == vfs::FsType::Cloud && !p.effective_rdonly());
        let _ = file_ref.close().await;
        if !is_writable_cloud {
            return Ok(false);
        }

        // Re-verify process liveness and cloud session binding across the await.
        // Remote POSIX DAC & ACL checks on the cloud directory are enforced authoritatively
        // by `OsAuthority` under the bound cloud session identity (`cs.cloud_uid`), which may
        // legitimately differ from `owner_pid`'s local UID (e.g. local `user` signed into cloud `root`).
        match check_preconditions() {
            Ok((_, current_binding)) => Ok(current_binding == expected_binding),
            Err(()) => Ok(false),
        }
    }

    /// Read a bounded slice (`<= 1 MiB`) from a kernel-pinned GUI surface file handle (`pin_id`).
    /// Verifies that the owning surface is still bound to the original `owner_pid` (zero TOCTOU).
    pub async fn gui_read_pinned(
        &self,
        pin_id: u64,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, JsValue> {
        let want = (length as usize).min(MAX_GUI_PIN_READ_CHUNK);
        let (file, surface_id, owner_pid, size) = {
            let rt = self.vfs_rt.borrow();
            let pins = rt.gui_pinned_fds.borrow();
            let pinned = pins.get(&pin_id).ok_or_else(|| map_errno(Errno::ENOENT))?;
            (
                pinned.file.clone(),
                pinned.surface_id,
                pinned.owner_pid,
                pinned.size,
            )
        };
        let binding = match self.gui_registry().binding(surface_id) {
            Ok(b) => b,
            Err(e) => {
                self.vfs_rt
                    .borrow()
                    .gui_pinned_fds
                    .borrow_mut()
                    .remove(&pin_id);
                return Err(map_errno(e));
            }
        };
        if binding.pid != owner_pid {
            self.vfs_rt
                .borrow()
                .gui_pinned_fds
                .borrow_mut()
                .remove(&pin_id);
            return Err(map_errno(Errno::ESTALE));
        }
        if offset >= size || want == 0 {
            return Ok(Vec::new());
        }
        let to_read = (size - offset).min(want as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let n = self
            .with_proc_scope(owner_pid, async { file.read_at(&mut buf, offset).await })
            .await
            .map_err(map_errno)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Release a single kernel-pinned GUI file handle.
    pub fn gui_release_pinned(&self, pin_id: u64) {
        self.vfs_rt
            .borrow()
            .gui_pinned_fds
            .borrow_mut()
            .remove(&pin_id);
    }

    /// Release all kernel-pinned GUI file handles owned by `surface_id` (or all if `surface_id == 0`).
    pub fn gui_release_surface_pins(&self, surface_id: u64) {
        let rt = self.vfs_rt.borrow();
        let mut pins = rt.gui_pinned_fds.borrow_mut();
        if surface_id == 0 {
            pins.clear();
        } else {
            pins.retain(|_, p| p.surface_id != surface_id);
        }
    }

    /// Return `{ username, uid, has_password, accounts }` for the active local user and all
    /// login-eligible local POSIX accounts so the in-session lock screen can unlock or switch users.
    pub async fn gui_local_lock_status(&self) -> Result<JsValue, JsValue> {
        let (vfs, uid, fallback_user, homed) = {
            let st = self.state.borrow();
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                st.account.uid,
                st.account.user.clone(),
                rt.homed_state.borrow().registry.clone(),
            )
        };
        let (username, uid, has_password, accounts) =
            crate::local_accounts::local_lock_status_with_homed(
                &vfs,
                uid,
                &fallback_user,
                Some(&homed),
            )
            .await
            .map_err(map_errno)?;
        json_to_js(&json!({
            "username": username,
            "uid": uid,
            "has_password": has_password,
            "accounts": accounts,
        }))
    }

    /// Authenticate against local `/etc/shadow` and switch the active desktop local user.
    pub async fn gui_local_switch_user(
        &self,
        username: String,
        password: String,
    ) -> Result<JsValue, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        match self.local_switch_desktop_user(&vfs, &username, &password).await {
            Ok(acc) => json_to_js(&json!({
                "username": acc.user,
                "uid": acc.uid,
                "gid": acc.gid,
                "home": acc.home,
            })),
            Err(err) => {
                let obj = js_sys::Object::new();
                let _ = Reflect::set(&obj, &"errno".into(), &JsValue::from_str(err.errno.text()));
                let msg = err
                    .detail
                    .unwrap_or_else(|| err.errno.text().to_owned());
                let _ = Reflect::set(&obj, &"message".into(), &JsValue::from_str(&msg));
                Err(obj.into())
            }
        }
    }

    /// Verify the active local user's password against `/etc/shadow` before unlocking the seat
    /// (stopping `greeter.service`). Succeeds passwordlessly when the user has not set a local
    /// password via `passwd`, and rejects with `EACCES` when a password is set and does not match.
    pub async fn gui_local_unlock_verify(&self, password: String) -> Result<bool, JsValue> {
        let (vfs, uid, fallback_user, homed) = {
            let st = self.state.borrow();
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                st.account.uid,
                st.account.user.clone(),
                rt.homed_state.borrow().registry.clone(),
            )
        };
        crate::local_accounts::local_unlock_verify_with_homed(
            &vfs,
            uid,
            &fallback_user,
            &password,
            Some(&homed),
        )
        .await
        .map_err(map_errno)?;
        Ok(true)
    }

    /// Read the active user's `$HOME/.config/os/settings.json` via the unprivileged session helper.
    pub async fn gui_read_user_settings(&self, session_id: String) -> Result<String, JsValue> {
        self.ensure_active_login_session_core(&session_id)
            .await
            .map_err(map_errno)?;
        let helper_pid = self.gui_session_helper(&session_id)?;
        let (vfs, home) = {
            let st = self.state.borrow();
            let home = st.account.home.clone();
            let vfs = self.vfs_rt.borrow().vfs.clone();
            (vfs, home)
        };
        let path = format!("{}/.config/os/settings.json", home.trim_end_matches('/'));
        let opened = self
            .with_proc_scope(helper_pid, {
                let vfs = vfs.clone();
                let path = path.clone();
                async move {
                    vfs.open_file(helper_pid, vfs::StartAnchor::Root, &path, abi::O_RDONLY, 0)
                        .await
                }
            })
            .await;
        let Ok((file, _)) = opened else {
            return Ok(String::new());
        };
        let mut buf = vec![0u8; 4096];
        let n = self
            .with_proc_scope(helper_pid, async { file.read_at(&mut buf, 0).await })
            .await
            .unwrap_or(0);
        let _ = file.close().await;
        buf.truncate(n);
        Ok(String::from_utf8(buf).unwrap_or_default())
    }

    /// Atomically persist the active user's `$HOME/.config/os/settings.json` (`0700` dirs, `0600` file).
    pub async fn gui_write_user_settings(
        &self,
        session_id: String,
        theme: String,
        dock_autohide: bool,
    ) -> Result<(), JsValue> {
        if !matches!(theme.as_str(), "light" | "dark") {
            return Err(map_errno(Errno::EINVAL));
        }
        self.ensure_active_login_session_core(&session_id)
            .await
            .map_err(map_errno)?;
        let helper_pid = self.gui_session_helper(&session_id)?;
        let (vfs, home) = {
            let st = self.state.borrow();
            let home = st.account.home.clone();
            let vfs = self.vfs_rt.borrow().vfs.clone();
            (vfs, home)
        };
        let base = home.trim_end_matches('/');
        let config_dir = format!("{base}/.config");
        let os_dir = format!("{config_dir}/os");
        let final_path = format!("{os_dir}/settings.json");
        let tmp_path = format!("{os_dir}/.settings.json.tmp.{}", crate::now_ms());
        let payload = format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({
                "version": 1,
                "theme": theme,
                "dock_autohide": dock_autohide,
            }))
            .map_err(|_| map_errno(Errno::EINVAL))?
        );
        self.with_proc_scope(helper_pid, async {
            match vfs
                .mkdirat(helper_pid, vfs::StartAnchor::Root, &config_dir, 0o700)
                .await
            {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            match vfs
                .mkdirat(helper_pid, vfs::StartAnchor::Root, &os_dir, 0o700)
                .await
            {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            let (file, _) = vfs
                .open_file(
                    helper_pid,
                    vfs::StartAnchor::Root,
                    &tmp_path,
                    abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                    0o600,
                )
                .await?;
            let write_res = file.write(payload.as_bytes()).await;
            let _ = file.close().await;
            write_res?;
            vfs.renameat(
                helper_pid,
                vfs::StartAnchor::Root,
                &tmp_path,
                vfs::StartAnchor::Root,
                &final_path,
                vfs::RenameFlags::default(),
            )
            .await
        })
        .await
        .map_err(map_errno)
    }
}

impl Kernel {
    pub(crate) fn gui_session_helper_core(&self, session_id: &str) -> Result<u32, Errno> {
        let mut state = self.state.borrow_mut();
        let mut rt = self.vfs_rt.borrow_mut();
        if state.login_session.shutdown.is_some()
            || state.login_session.id != session_id
            || rt.active_session_id.as_deref() != Some(session_id)
        {
            return Err(Errno::EACCES);
        }
        let vfs = rt.vfs.clone();
        let cloud_root = rt
            .mounted_root
            .as_ref()
            .is_some_and(|m| m.fstype == "cloudfs");
        let sess = rt.sessions.get_mut(session_id).ok_or(Errno::EACCES)?;
        let identity = state.account.identity();
        if sess.uid != identity.id
            || sess.gid != identity.group
            || state.login_session.uid != sess.uid
        {
            return Err(Errno::EACCES);
        }
        let login_gen = state.login_session.generation();
        if let Some(pid) = sess.gui_session_helper
            && state
                .table
                .proc(pid)
                .is_some_and(|p| p.state != abi::ProcState::Zombie)
        {
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                meta.login_generation = Some(login_gen);
            }
            return Ok(pid);
        }
        let mut spec = kernel::proc_table::SpawnSpec::new(
            "gui-session-helper",
            kernel::proc_table::LocalCred {
                identity: identity.clone(),
                umask: 0o022,
                remote: None,
                cloud_access: cloud_root,
                allowed_remote_scope: None,
            },
            "gui-session-helper",
        );
        spec.login_scope = Some(session_id.into());
        spec.initial_state = abi::ProcState::Running;
        let pid = state
            .table
            .spawn(spec, crate::now_secs())
            .map_err(|e| e.errno)?
            .pid;
        let ep = state.account_epoch;
        state.proc_account_epoch.insert(pid, ep);
        let cred = vfs::Cred::new(identity);
        if let Err(e) = vfs.spawn_process(
            pid,
            crate::INIT,
            cred.clone(),
            Some(sess.mnt_ns.clone()),
            None,
            None,
        ) {
            let _ = state
                .table
                .exit("gui-session-helper", pid, 1, None, crate::now_secs());
            return Err(e);
        }
        sess.gui_session_helper = Some(pid);
        rt.cloud_mount.set_cloud_access(pid, cloud_root);
        let mut meta = crate::vfs_engine::ProcessVfsMeta::with_cred(
            Some(session_id.into()),
            cloud_root,
            cred,
        );
        meta.login_generation = Some(login_gen);
        rt.proc_meta.insert(pid, meta);
        Ok(pid)
    }

    /// Idempotently materialize and activate `rt.sessions[session_id]` for the currently active
    /// login session (`state.login_session.id == session_id` and `state.login_session.uid ==
    /// state.account.uid`). Prevents `EACCES` when `gui_service_control_rpc(false, nextSid, ...)`
    /// runs after a local user switch (`gui_local_switch_user` / `login_refresh`) before a
    /// deferred `currentWorkspace()` calls `session_begin(nextSid, ...)`.
    pub(crate) async fn ensure_active_login_session_core(
        &self,
        session_id: &str,
    ) -> Result<(), Errno> {
        let identity = {
            let st = self.state.borrow();
            if st.login_session.shutdown.is_some() || st.login_session.id != session_id {
                return Err(Errno::EACCES);
            }
            let id = st.account.identity();
            if st.login_session.uid != id.id {
                return Err(Errno::EACCES);
            }
            id
        };
        let needs_begin = {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(sess) = rt.sessions.get_mut(session_id) {
                if sess.uid != identity.id {
                    return Err(Errno::EACCES);
                }
                sess.gid = identity.group;
                sess.groups = identity.groups.clone();
                sess.groups.insert(identity.group);
                rt.active_session_id = Some(session_id.to_owned());
                false
            } else {
                true
            }
        };
        if needs_begin {
            let groups: Vec<u32> = identity.groups.iter().copied().collect();
            Box::pin(self.session_begin_core(
                session_id.to_owned(),
                identity.id,
                identity.group,
                groups,
            ))
            .await?;
            // Re-verify login session did not rotate or shut down across the await.
            let still_active = {
                let st = self.state.borrow();
                st.login_session.shutdown.is_none()
                    && st.login_session.id == session_id
                    && st.login_session.uid == identity.id
                    && st.account.uid == identity.id
            };
            if !still_active {
                self.session_end_core(session_id.to_owned()).await;
                return Err(Errno::EACCES);
            }
        }
        Ok(())
    }

    async fn send_init_control_rpc(
        &self,
        is_system: bool,
        session_id: Option<&str>,
        req_val: Value,
        socket_op: Function,
    ) -> Result<JsValue, JsValue> {
        let (caller_pid, socket_path, expected_uid) = if is_system {
            (crate::INIT, "/run/init/control.sock".to_owned(), 0u32)
        } else {
            let sid = session_id.ok_or_else(|| map_errno(Errno::EACCES))?;
            self.ensure_active_login_session_core(sid)
                .await
                .map_err(map_errno)?;
            let helper = self.gui_session_helper(sid)?;
            let uid = self.state.borrow().login_session.uid;
            (helper, format!("/run/user/{uid}/manager.sock"), uid)
        };
        let mut frame_bytes = serde_json::to_vec(&req_val).map_err(|_| map_errno(Errno::EINVAL))?;
        frame_bytes.push(b'\n');

        let call = |args: Value| host_call(&socket_op, json!({"pid": caller_pid, "args": args}));
        let created = call(json!({"op":"create", "sockType": SOCK_STREAM})).await?;
        let sock_id = created["sockId"]
            .as_u64()
            .ok_or_else(|| map_errno(Errno::EIO))?;

        let result = async {
            let deadline = crate::now_ms() + 10_000;
            let connection = loop {
                if crate::now_ms() >= deadline {
                    return Err(map_errno(Errno::ETIMEDOUT));
                }
                match call(json!({"op":"connect", "sockId": sock_id, "path": socket_path})).await {
                    Ok(c) => break c,
                    Err(e)
                        if matches!(
                            Reflect::get(&e, &"errno".into())
                                .ok()
                                .and_then(|s| s.as_string())
                                .as_deref(),
                            Some("ENOENT" | "ECONNREFUSED")
                        ) =>
                    {
                        socket_wait().await?;
                    }
                    Err(e) => return Err(e),
                }
            };
            let server: PeerCred = serde_json::from_value(connection["peerCred"].clone())
                .map_err(|_| map_errno(Errno::EACCES))?;
            let valid_server = if is_system {
                server.pid == crate::INIT && server.uid == 0
            } else {
                self.is_service_image(server.pid, "init") && server.uid == expected_uid
            };
            if !valid_server {
                return Err(map_errno(Errno::EACCES));
            }
            let mut sent = 0usize;
            while sent < frame_bytes.len() {
                if crate::now_ms() >= deadline {
                    return Err(map_errno(Errno::ETIMEDOUT));
                }
                let chunk = &frame_bytes[sent..frame_bytes.len().min(sent + 4096)];
                match call(json!({"op":"sendmsg", "sockId": sock_id, "fds": [], "data": Bytes(chunk.to_vec())})).await {
                    Err(e)
                        if Reflect::get(&e, &"errno".into())
                            .ok()
                            .and_then(|s| s.as_string())
                            .as_deref()
                            == Some("EAGAIN") =>
                    {
                        socket_wait().await?;
                    }
                    Ok(r) => {
                        let n = r["sent"]
                            .as_u64()
                            .filter(|&n| n > 0 && n <= chunk.len() as u64)
                            .ok_or_else(|| map_errno(Errno::EPIPE))?;
                        sent += n as usize;
                    }
                    Err(e) => return Err(e),
                }
            }
            let mut response = Vec::new();
            loop {
                if crate::now_ms() >= deadline {
                    return Err(map_errno(Errno::ETIMEDOUT));
                }
                let r = call(json!({"op":"recvmsg", "sockId": sock_id, "sabStream": true, "bufLen": 4096, "maxFds": 0})).await?;
                if r["wouldBlock"] == true {
                    socket_wait().await?;
                    continue;
                }
                let bytes: Bytes = serde_json::from_value(r["data"].clone())
                    .map_err(|_| map_errno(Errno::EIO))?;
                if bytes.is_empty() {
                    return Err(map_errno(Errno::ECONNRESET));
                }
                if response.len() + bytes.len() > MAX_CONTROL_REPLY_BYTES {
                    return Err(map_errno(Errno::E2BIG));
                }
                response.extend_from_slice(&bytes);
                if response.ends_with(b"\n") {
                    let parsed: Value = serde_json::from_slice(&response)
                        .map_err(|_| map_errno(Errno::EIO))?;
                    return json_to_js(&parsed);
                }
            }
        }
        .await;
        let _ = call(json!({"op":"close", "sockId": sock_id})).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vfs::{
        Cred, FdTable, FileRef, Filesystem, FsId, OpenOptions, ReleaseQueue, memfs::MemFs,
        now_or_never,
    };

    #[test]
    fn pending_bundle_read_cannot_resume_after_fd_reuse() {
        let fs = Rc::new(MemFs::new(
            FsId("bundle".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let releases = ReleaseQueue::new();
        let create = |name, bytes: &[u8]| {
            let cred = Cred::root();
            let opts = *OpenOptions::new().read(true).write(true).create_new(true);
            let (entry, open) = now_or_never(fs.create(&cred, &fs.root(), name, 0o600, &opts))
                .unwrap()
                .unwrap();
            let file = FileRef::new(fs.clone(), open, entry.handle, cred, &opts, &releases);
            now_or_never(file.write(bytes)).unwrap().unwrap();
            file
        };
        let mut fds = FdTable::new();
        let fd = fds.insert(create("old", b"old"), false).unwrap();
        let pending = PendingBundleRead {
            file: fds.get(fd).unwrap(),
            offset: Some(0),
            future: Box::pin(std::future::pending()),
        };
        now_or_never(fds.close(fd)).unwrap().unwrap();
        assert_eq!(fds.insert(create("new", b"new"), false).unwrap(), fd);
        let read = PendingBundleRead::resume(Some(pending), fds.get(fd).unwrap(), Some(0));
        assert_eq!(
            now_or_never(read.future).unwrap().unwrap(),
            json!(abi::Bytes(b"new".to_vec()))
        );
    }

    #[test]
    fn peer_roles_grants_follow_kernel_privilege_matrix() {
        // desktop-shell.service (matching user + login session) -> Panel/Background/Launcher + host kind
        let shell = compute_peer_grants(true, Some("desktop-shell"), None, 1000, 1000, true);
        assert_eq!(
            shell.roles,
            vec![
                SurfaceRole::Panel,
                SurfaceRole::Background,
                SurfaceRole::Launcher
            ]
        );
        assert!(shell.allow_host_kind);
        assert_eq!(shell.builtin_app, None);

        // Manually executed /usr/bin/desktop-shell (unit_image = None) -> ZERO grants
        let manual = compute_peer_grants(true, None, None, 1000, 1000, true);
        assert_eq!(manual, PeerGrants::default());

        // desktop-shell from wrong session -> ZERO grants
        let wrong_sess = compute_peer_grants(true, Some("desktop-shell"), None, 1000, 1000, false);
        assert_eq!(wrong_sess, PeerGrants::default());

        // greeter.service as root -> Lock/Greeter + host kind
        let greeter = compute_peer_grants(true, Some("greeter"), None, 0, 1000, false);
        assert_eq!(greeter.roles, vec![SurfaceRole::Lock, SurfaceRole::Greeter]);
        assert!(greeter.allow_host_kind);
        assert_eq!(greeter.builtin_app, None);

        // greeter as non-root -> ZERO grants
        let bad_greeter = compute_peer_grants(true, Some("greeter"), None, 1000, 1000, true);
        assert_eq!(bad_greeter, PeerGrants::default());

        // Digest-verified built-in window apps receive ONLY `builtin_app` (never host roles!).
        for app in [
            "terminal",
            "files",
            "editor",
            "mounts",
            "settings",
            "sysmon",
            "preview",
            "present",
        ] {
            let g = compute_peer_grants(true, None, Some(app), 1000, 1000, true);
            assert!(g.roles.is_empty());
            assert!(!g.allow_host_kind);
            assert_eq!(g.builtin_app.as_deref(), Some(app));
        }

        // Exited process -> ZERO grants (even if verified built-in app)
        let dead = compute_peer_grants(false, Some("desktop-shell"), Some("settings"), 1000, 1000, true);
        assert_eq!(dead, PeerGrants::default());
    }

    #[test]
    fn gui_service_control_rpc_whitelists_only_graphical_units() {
        assert!(
            validate_gui_control_request(true, r#"{"op":"start","unit":"graphical.target"}"#)
                .is_ok()
        );
        assert!(
            validate_gui_control_request(true, r#"{"op":"restart","unit":"compositor.service"}"#)
                .is_ok()
        );
        assert!(
            validate_gui_control_request(true, r#"{"op":"start","unit":"greeter.service"}"#)
                .is_ok()
        );
        assert_eq!(
            validate_gui_control_request(true, r#"{"op":"poweroff","unit":"graphical.target"}"#),
            Err(Errno::EPERM)
        );
        assert_eq!(
            validate_gui_control_request(true, r#"{"op":"stop","unit":"mountd.service"}"#),
            Err(Errno::EPERM)
        );
        assert!(
            validate_gui_control_request(false, r#"{"op":"start","unit":"graphical.target"}"#)
                .is_ok()
        );
        assert!(
            validate_gui_control_request(
                false,
                r#"{"op":"status","unit":"desktop-shell.service"}"#
            )
            .is_ok()
        );
        assert_eq!(
            validate_gui_control_request(false, r#"{"op":"start","unit":"compositor.service"}"#),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn cloud_service_control_rpc_whitelists_only_cloud_units() {
        assert!(validate_cloud_control_request(r#"{"op":"start","unit":"cloud-online.target"}"#).is_ok());
        assert!(validate_cloud_control_request(r#"{"op":"stop","unit":"cloud.mount"}"#).is_ok());
        assert!(validate_cloud_control_request(r#"{"op":"start","unit":"devattach@archive.service"}"#).is_ok());
        assert!(validate_cloud_control_request(r#"{"op":"status","unit":"devattach@snd.service"}"#).is_ok());
        assert_eq!(
            validate_cloud_control_request(r#"{"op":"start","unit":"devattach@present.service"}"#),
            Err(Errno::EPERM)
        );
        assert_eq!(
            validate_cloud_control_request(r#"{"op":"status","unit":"devattach@present.service"}"#),
            Err(Errno::EPERM)
        );
        assert_eq!(
            validate_cloud_control_request(r#"{"op":"start","unit":"kubelet.service"}"#),
            Err(Errno::EPERM)
        );
        assert_eq!(
            validate_cloud_control_request(r#"{"op":"poweroff","unit":"cloud-online.target"}"#),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn ensure_active_login_session_allows_homed_user_switch_before_session_begin() {
        let kernel = Kernel::new("boot-gui-switch", "inst-gui-switch").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        vfs::now_or_never(async {
            for dir in ["/run", "/run/user", "/mnt", "/mnt/local", "/mnt/shared", "/opt", "/opt/private"] {
                let _ = vfs.mkdirat(crate::INIT, vfs::StartAnchor::Root, dir, 0o755).await;
            }
            // Start in root (uid 0) login session and initialize its VFS session namespace.
            let root_sid = kernel.state.borrow().login_session.id.clone();
            kernel
                .apply_account_update(crate::LocalAccount {
                    uid: 0,
                    gid: 0,
                    groups: vec![0],
                    user: "root".into(),
                    group: "root".into(),
                    home: "/root".into(),
                    shell: "/bin/sh".into(),
                    signed_in: true,
                });
            let root_sid_after = kernel.state.borrow().login_session.id.clone();
            let _ = root_sid;
            kernel
                .session_begin_core(root_sid_after.clone(), 0, 0, vec![0])
                .await
                .unwrap();

            // Simulate local greeter switch to dynamic `homed` user `alice` (uid 60001).
            // `apply_account_update` rotates `state.login_session.id` to `alice_sid`, while
            // `rt.active_session_id` is still `root_sid_after` and `rt.sessions` lacks `alice_sid`.
            kernel.apply_account_update(crate::LocalAccount {
                uid: 60_001,
                gid: 60_001,
                groups: vec![60_001, 10],
                user: "alice".into(),
                group: "alice".into(),
                home: "/home/alice".into(),
                shell: "/bin/sh".into(),
                signed_in: true,
            });
            let alice_sid = kernel.state.borrow().login_session.id.clone();
            assert_ne!(alice_sid, root_sid_after);

            // Before `ensure_active_login_session_core`, raw `gui_session_helper_core` rejects
            // with EACCES (the exact regression observed in `local-isolation`).
            assert_eq!(
                kernel.gui_session_helper_core(&alice_sid),
                Err(Errno::EACCES)
            );
            // Stale / wrong session IDs must stay rejected with EACCES.
            assert_eq!(
                kernel.ensure_active_login_session_core(&root_sid_after).await,
                Err(Errno::EACCES)
            );
            assert_eq!(
                kernel.ensure_active_login_session_core("bogus-sid").await,
                Err(Errno::EACCES)
            );

            // Materialize the active login session for `alice` (as `ensure_user_session_rpc` and
            // `send_init_control_rpc` now do) and verify `gui_session_helper_core` succeeds and
            // spawns an unprivileged helper with uid 60001 + gid 60001.
            kernel
                .ensure_active_login_session_core(&alice_sid)
                .await
                .unwrap();
            let helper_pid = kernel.gui_session_helper_core(&alice_sid).unwrap();
            let helper_cred = vfs.process_cred(helper_pid).unwrap();
            assert_eq!(helper_cred.identity.id, 60_001);
            assert_eq!(helper_cred.identity.group, 60_001);
            assert!(helper_cred.identity.groups.contains(&10));

            // Subsequent `session_end_core` of the old root session must NOT clear `alice_sid`.
            kernel.session_end_core(root_sid_after).await;
            assert_eq!(
                kernel.vfs_rt.borrow().active_session_id.as_deref(),
                Some(alice_sid.as_str())
            );
            assert_eq!(kernel.gui_session_helper_core(&alice_sid), Ok(helper_pid));
        })
        .unwrap();
    }

    #[test]
    fn r5_e2e4_concurrent_homed_switch_session_begin_and_login_inspect_no_borrow_panic() {
        let kernel = Kernel::new("boot-r5-e2e4", "inst-r5-e2e4").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        vfs::now_or_never(async {
            for dir in [
                "/etc",
                "/home",
                "/home/svcuser",
                "/run",
                "/run/user",
                "/mnt",
                "/mnt/local",
                "/mnt/shared",
                "/opt",
                "/opt/private",
            ] {
                let _ = vfs
                    .mkdirat(crate::INIT, vfs::StartAnchor::Root, dir, 0o755)
                    .await;
            }
            // Seed minimal `/etc/{passwd,group,shadow}` so `local_switch_desktop_user` &
            // `local_lock_status_with_homed` run the full VFS snapshot path.
            for (path, content, mode) in [
                ("/etc/passwd", kernel::accounts::DEFAULT_PASSWD, 0o644u16),
                ("/etc/group", kernel::accounts::DEFAULT_GROUP, 0o644u16),
                ("/etc/shadow", kernel::accounts::DEFAULT_SHADOW, 0o600u16),
            ] {
                let fd = vfs
                    .openat(
                        crate::INIT,
                        vfs::StartAnchor::Root,
                        path,
                        abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                        mode,
                    )
                    .await
                    .unwrap();
                let _ = vfs.write(crate::INIT, fd, content.as_bytes()).await.unwrap();
                let _ = vfs.close(crate::INIT, fd).await;
            }

            // Register an active `homed` user (`svcuser`, uid 60001) + mounted `/home/svcuser`.
            let pw = "svc-homed-pass-r5";
            let pw_hash = kernel::accounts::hash_password(pw, [0xCCu8; 16]);
            let priv_rec = abi::homed::HomedPrivileged {
                hashed_password: vec![pw_hash],
            };
            let priv_sha = image::digest(&abi::homed::encode_homed_privileged(&priv_rec).unwrap());
            let rec = abi::homed::HomedRecord {
                format: abi::homed::HOMED_RECORD_FORMAT.to_string(),
                version: abi::homed::HOMED_RECORD_VERSION,
                user_name: "svcuser".to_string(),
                uid: 60_001,
                gid: 60_001,
                real_name: "Service User".to_string(),
                home_directory: "/home/svcuser".to_string(),
                shell: "/bin/sh".to_string(),
                member_of: vec![],
                environment: vec![],
                quota_bytes: None,
                storage: abi::homed::HomedStorage::Luks2 {
                    image_path: "/home/svcuser.home".to_string(),
                    luks_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                    luks_cipher: abi::homed::HOMED_LUKS_CIPHER.to_string(),
                    luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                pqc_pubkey_b64: None,
                privileged_hash_sha384: priv_sha,
                revision: 1,
                last_change_usec: 1_735_000_000_000_000,
            };
            let signed = abi::homed::SignedHomedRecord {
                record: rec,
                signature: abi::homed::HomedSignature {
                    alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.to_string(),
                    signer_key_id: "a".repeat(96),
                    sig_b64: image::b64url_encode(&[0u8; 4627]),
                },
                privileged: Some(priv_rec),
            };
            let home_mem = Rc::new(MemFs::new(
                FsId("homed:svcuser".into()),
                77,
                60_001,
                60_001,
                0o700,
                Box::new(|| (0, 0)),
            ));
            let home_backing = Rc::new(vfs::MountBacking::new(
                home_mem.clone() as Rc<dyn Filesystem>,
                vfs::FsType::TmpFs,
            ));
            let sys_ns = vfs.system_namespace();
            let mnt_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &Cred::root(),
                    Rc::clone(&home_backing),
                    None,
                    "/dev/mapper/home-svcuser",
                    "/home/svcuser",
                    vfs::MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..vfs::MountFlags::default()
                    },
                    abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV,
                    None,
                )
                .await
                .unwrap();
            {
                let static_pw = kernel::accounts::parse_passwd(kernel::accounts::DEFAULT_PASSWD).unwrap();
                let static_gr = kernel::accounts::parse_group(kernel::accounts::DEFAULT_GROUP).unwrap();
                let rt = kernel.vfs_rt.borrow();
                let mut hst = rt.homed_state.borrow_mut();
                hst.registry
                    .register_active(signed, &static_pw, &static_gr, "/home/svcuser")
                    .unwrap();
                hst.active_mounts.insert(
                    "svcuser".to_string(),
                    crate::homed_bridge::ActiveHomedMount {
                        mount_point: "/home/svcuser".to_string(),
                        mount_id: mnt_id,
                        source_label: "/dev/mapper/home-svcuser".to_string(),
                        mflags: vfs::MountFlags {
                            nosuid: true,
                            nodev: true,
                            ..vfs::MountFlags::default()
                        },
                        locked_flags: abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV,
                        backing: home_backing,
                        mapper_name: Some("home-svcuser".to_string()),
                        fs: crate::homed_bridge::ActiveHomedFs::Mem {
                            fs: home_mem as Rc<dyn Filesystem>,
                        },
                    },
                );
                hst.mount_gen = hst.mount_gen.wrapping_add(1);
            }

            // Start in root session.
            kernel.apply_account_update(crate::LocalAccount {
                uid: 0,
                gid: 0,
                groups: vec![0],
                user: "root".into(),
                group: "root".into(),
                home: "/root".into(),
                shell: "/bin/sh".into(),
                signed_in: true,
            });
            let root_sid = kernel.state.borrow().login_session.id.clone();
            kernel
                .session_begin_core(root_sid.clone(), 0, 0, vec![0])
                .await
                .unwrap();

            // Concurrently run `local_switch_desktop_user("svcuser")` while polling
            // `login_session` inspect and `local_lock_status_with_homed`, mirroring
            // `svc-lifecycle-policies` (`switch_local_user` + `os:login-changed` + `loginSession()`).
            let inspect_req = r#"{"op":"inspect"}"#;
            let (switch_res, lock_res, inspect_res1) = futures_util::future::join3(
                kernel.local_switch_desktop_user(&vfs, "svcuser", pw),
                async {
                    let (uid, user, homed) = {
                        let st = kernel.state.borrow();
                        let rt = kernel.vfs_rt.borrow();
                        (
                            st.account.uid,
                            st.account.user.clone(),
                            rt.homed_state.borrow().registry.clone(),
                        )
                    };
                    crate::local_accounts::local_lock_status_with_homed(
                        &vfs,
                        uid,
                        &user,
                        Some(&homed),
                    )
                    .await
                },
                kernel.login_session_action(inspect_req, "tab-1"),
            )
            .await;
            let switched = switch_res.expect("switch to active homed svcuser must succeed");
            assert_eq!(switched.uid, 60_001);
            assert!(lock_res.is_ok());
            assert!(inspect_res1.is_ok());

            let svc_sid = kernel.state.borrow().login_session.id.clone();
            assert_ne!(svc_sid, root_sid);

            // Race concurrent `session_begin_core` + `ensure_active_login_session_core` +
            // `login_session_action(inspect)` for the newly rotated `svcuser` session.
            let (b1, b2, e1, e2, i2) = futures_util::future::join5(
                kernel.session_begin_core(svc_sid.clone(), 60_001, 60_001, vec![60_001]),
                kernel.session_begin_core(svc_sid.clone(), 60_001, 60_001, vec![60_001]),
                kernel.ensure_active_login_session_core(&svc_sid),
                kernel.ensure_active_login_session_core(&svc_sid),
                kernel.login_session_action(inspect_req, "tab-1"),
            )
            .await;
            assert!(b1.is_ok(), "session_begin_core #1: {b1:?}");
            assert!(b2.is_ok(), "session_begin_core #2: {b2:?}");
            assert!(e1.is_ok(), "ensure_active_login_session_core #1: {e1:?}");
            assert!(e2.is_ok(), "ensure_active_login_session_core #2: {e2:?}");
            let view_str = i2.expect("login_session inspect must succeed");
            let view: serde_json::Value = serde_json::from_str(&view_str).unwrap();
            assert_eq!(view["uid"], 60_001);
            assert_eq!(view["id"], svc_sid);

            // Verify `/home/svcuser` was reconciled into the session mount namespace.
            let helper_pid = kernel.gui_session_helper_core(&svc_sid).unwrap();
            let sess_ns = vfs.process_namespace(helper_pid).unwrap();
            let has_home = sess_ns
                .borrow()
                .mounts()
                .values()
                .any(|m| m.source == "/dev/mapper/home-svcuser");
            assert!(has_home, "svcuser session namespace must mount /home/svcuser");
        })
        .unwrap();
    }

    #[test]
    fn r6_e2e1_overlay_usr_allows_check_and_read_bundle_rejects_cloud_overlay() {
        let kernel = Kernel::new("boot-r6-e2e1", "inst-r6-e2e1").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let sys_ns = vfs.system_namespace();
            for d in ["/usr", "/mnt", "/mnt/cloud-base", "/mnt/cloud-ov"] {
                let _ = vfs
                    .mkdirat(crate::INIT, vfs::StartAnchor::Root, d, 0o755)
                    .await;
            }

            // 1. Mount a base `/usr` `FsType::Image` with a terminal HTML bundle.
            let base_usr_id = FsId("image:usr-r6-e2e1".into());
            let base_usr = Rc::new(MemFs::new(
                base_usr_id.clone(),
                301,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let bundle_bytes = b"<!doctype html><title>terminal</title>";
            let mut wo = OpenOptions::new();
            wo.write(true);
            let (_, fh) = base_usr
                .create(&root_cred, &base_usr.root(), "index.html", 0o644, &wo)
                .await
                .unwrap();
            base_usr
                .write_at(&fh, bundle_bytes, vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            base_usr.release(&fh).await.unwrap();
            kernel.vfs_rt.borrow_mut().usr_fs_id = base_usr_id;

            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(vfs::MountBacking::new(
                    Rc::clone(&base_usr) as Rc<dyn Filesystem>,
                    vfs::FsType::Image,
                )),
                None,
                "image:usr",
                "/usr",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // 2. Mount an `OverlayFs` over base `/usr` `ImageFs` with volatile upper
            //    (`systemd.volatile=yes` + `sysext`) AND register in `ext_state.managed_ext_fs_ids`.
            let vol_upper = crate::ext_bridge::make_ephemeral_volatile_upper(
                "usr-r6-e2e1",
                Box::new(|| (1, 0)),
            )
            .await
            .unwrap();
            let (ov_backing, ov_flags, ov_locked) = crate::ext_bridge::build_hierarchy_overlay(
                "/usr",
                vec![vfs::overlayfs::OverlayLayer {
                    fs: Rc::clone(&base_usr) as Rc<dyn Filesystem>,
                    root: base_usr.root(),
                    label: "base:/usr".to_string(),
                }],
                Some(vol_upper),
            )
            .unwrap();
            let ov_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&ov_backing),
                    None,
                    "overlay",
                    "/usr",
                    ov_flags,
                    ov_locked,
                    None,
                )
                .await
                .unwrap();
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .record_overlay_mount("/usr", ov_id, ov_backing);

            kernel
                .gui_registry()
                .grant(crate::INIT, &["display".to_string()]);
            let display_fd = kernel
                .with_proc_scope(
                    crate::INIT,
                    vfs.openat(
                        crate::INIT,
                        vfs::StartAnchor::Root,
                        "/dev/display",
                        abi::O_WRONLY,
                        0,
                    ),
                )
                .await
                .unwrap();

            // CHECK_BUNDLE + READ_BUNDLE MUST succeed on `/usr` OverlayFs over ImageFs!
            let bundle_fd = vfs
                .openat(
                    crate::INIT,
                    vfs::StartAnchor::Root,
                    "/usr/index.html",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            let size_val = kernel
                .gui_ioctl(&vfs, crate::INIT, display_fd, ioc::CHECK_BUNDLE, json!(bundle_fd))
                .await
                .expect("LIVE E2E #1: CHECK_BUNDLE must succeed on /usr OverlayFs over ImageFs");
            assert_eq!(size_val, json!(bundle_bytes.len()));
            let read_val = kernel
                .gui_ioctl(
                    &vfs,
                    crate::INIT,
                    display_fd,
                    ioc::READ_BUNDLE,
                    json!([bundle_fd, 0u64]),
                )
                .await
                .expect("LIVE E2E #1: READ_BUNDLE must succeed on /usr OverlayFs over ImageFs");
            let read_bytes: Bytes = serde_json::from_value(read_val).unwrap();
            assert_eq!(read_bytes.0, bundle_bytes);
            let _ = vfs.close(crate::INIT, bundle_fd).await;

            // 3. Also test an UNMANAGED OverlayFs over `FsType::Cloud`: MUST be rejected `EACCES`!
            let cloud_fs = Rc::new(MemFs::new(
                FsId("cloud:r6-e2e1".into()),
                302,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let (_, cfh) = cloud_fs
                .create(&root_cred, &cloud_fs.root(), "evil.html", 0o644, &wo)
                .await
                .unwrap();
            cloud_fs
                .write_at(&cfh, b"remote-cloud", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            cloud_fs.release(&cfh).await.unwrap();
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(vfs::MountBacking::new(
                    Rc::clone(&cloud_fs) as Rc<dyn Filesystem>,
                    vfs::FsType::Cloud,
                )),
                None,
                "cloud",
                "/mnt/cloud-base",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let cloud_ov = Rc::new(
                vfs::overlayfs::OverlayFs::new_ro(
                    vec![vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&cloud_fs) as Rc<dyn Filesystem>,
                        root: cloud_fs.root(),
                        label: "cloud-lower".to_string(),
                    }],
                    vfs::overlayfs::OverlayConfig::default(),
                )
                .unwrap(),
            );
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(vfs::MountBacking::new(cloud_ov, vfs::FsType::Overlay)),
                None,
                "overlay",
                "/mnt/cloud-ov",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let cloud_fd = vfs
                .openat(
                    crate::INIT,
                    vfs::StartAnchor::Root,
                    "/mnt/cloud-ov/evil.html",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            assert_eq!(
                kernel
                    .gui_ioctl(&vfs, crate::INIT, display_fd, ioc::CHECK_BUNDLE, json!(cloud_fd))
                    .await
                    .unwrap_err(),
                Errno::EACCES,
                "OverlayFs backed by remote CloudFs MUST be rejected with EACCES"
            );
            assert_eq!(
                kernel
                    .gui_ioctl(
                        &vfs,
                        crate::INIT,
                        display_fd,
                        ioc::READ_BUNDLE,
                        json!([cloud_fd, 0u64]),
                    )
                    .await
                    .unwrap_err(),
                Errno::EACCES,
                "READ_BUNDLE on OverlayFs backed by remote CloudFs MUST be rejected with EACCES"
            );
            let _ = vfs.close(crate::INIT, cloud_fd).await;
            let _ = vfs.close(crate::INIT, display_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r7_h8_managed_cloudfs_etc_overlay_rejected_while_local_usr_overlay_allowed() {
        let kernel = Kernel::new("boot-r7-h8", "inst-r7-h8").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let sys_ns = vfs.system_namespace();
        now_or_never(async {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            for dir in ["/usr", "/etc", "/mnt", "/mnt/cloud-root"] {
                let _ = vfs.mkdirat(crate::INIT, vfs::StartAnchor::Root, dir, 0o755).await;
            }
            let mut wo = OpenOptions::new();
            wo.write(true);

            // 1. Local `/usr` ImageFs under a volatile OverlayFs registered in `managed_ext_fs_ids`.
            let base_usr_id = FsId("image:usr-r7-h8".into());
            let base_usr = Rc::new(MemFs::new(
                base_usr_id.clone(),
                311,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let (_, fh) = base_usr
                .create(&root_cred, &base_usr.root(), "app.html", 0o644, &wo)
                .await
                .unwrap();
            base_usr
                .write_at(&fh, b"<html>local-usr</html>", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            base_usr.release(&fh).await.unwrap();
            kernel.vfs_rt.borrow_mut().usr_fs_id = base_usr_id;

            let vol_usr_upper = crate::ext_bridge::make_ephemeral_volatile_upper(
                "usr-r7-h8",
                Box::new(|| (1, 0)),
            )
            .await
            .unwrap();
            let (usr_ov_backing, usr_ov_flags, usr_ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay(
                    "/usr",
                    vec![vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&base_usr) as Rc<dyn Filesystem>,
                        root: base_usr.root(),
                        label: "base:/usr".to_string(),
                    }],
                    Some(vol_usr_upper),
                )
                .unwrap();
            let usr_ov_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&usr_ov_backing),
                    None,
                    "overlay",
                    "/usr",
                    usr_ov_flags,
                    usr_ov_locked,
                    None,
                )
                .await
                .unwrap();
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .record_overlay_mount("/usr", usr_ov_id, usr_ov_backing);

            // 2. CloudFS-root `/etc` overlay REGISTERED in `ext_state.managed_ext_fs_ids`
            //    (exact R6-H8 scenario on CloudFS-root boot!).
            let cloud_root_fs = Rc::new(MemFs::new(
                FsId("cloud:root-r7-h8".into()),
                312,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let etc_dir = cloud_root_fs
                .mkdir(&root_cred, &cloud_root_fs.root(), "etc", 0o755)
                .await
                .unwrap();
            let (_, cfh) = cloud_root_fs
                .create(&root_cred, &etc_dir.handle, "remote.html", 0o644, &wo)
                .await
                .unwrap();
            cloud_root_fs
                .write_at(&cfh, b"<html>cloud-etc</html>", vfs::WriteAt::Offset(0))
                .await
                .unwrap();
            cloud_root_fs.release(&cfh).await.unwrap();
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(vfs::MountBacking::new(
                    Rc::clone(&cloud_root_fs) as Rc<dyn Filesystem>,
                    vfs::FsType::Cloud,
                )),
                None,
                "cloud",
                "/mnt/cloud-root",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let vol_etc_upper = crate::ext_bridge::make_ephemeral_volatile_upper(
                "etc-r7-h8",
                Box::new(|| (1, 0)),
            )
            .await
            .unwrap();
            let (etc_ov_backing, etc_ov_flags, etc_ov_locked) =
                crate::ext_bridge::build_hierarchy_overlay(
                    "/etc",
                    vec![vfs::overlayfs::OverlayLayer {
                        fs: Rc::clone(&cloud_root_fs) as Rc<dyn Filesystem>,
                        root: etc_dir.handle,
                        label: "base:/etc".to_string(),
                    }],
                    Some(vol_etc_upper),
                )
                .unwrap();
            let etc_ov_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&etc_ov_backing),
                    None,
                    "overlay",
                    "/etc",
                    etc_ov_flags,
                    etc_ov_locked,
                    None,
                )
                .await
                .unwrap();
            kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow_mut()
                .record_overlay_mount("/etc", etc_ov_id, etc_ov_backing);

            kernel
                .gui_registry()
                .grant(crate::INIT, &["display".to_string()]);
            let display_fd = kernel
                .with_proc_scope(
                    crate::INIT,
                    vfs.openat(
                        crate::INIT,
                        vfs::StartAnchor::Root,
                        "/dev/display",
                        abi::O_WRONLY,
                        0,
                    ),
                )
                .await
                .unwrap();

            // Local `/usr` overlay over ImageFs -> ALLOWED!
            let usr_fd = vfs
                .openat(
                    crate::INIT,
                    vfs::StartAnchor::Root,
                    "/usr/app.html",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            assert_eq!(
                kernel
                    .gui_ioctl(&vfs, crate::INIT, display_fd, ioc::CHECK_BUNDLE, json!(usr_fd))
                    .await
                    .expect("R6-H8: local /usr overlay over ImageFs must be allowed"),
                json!(b"<html>local-usr</html>".len())
            );
            let _ = vfs.close(crate::INIT, usr_fd).await;

            // Managed CloudFS-backed `/etc` overlay -> REJECTED `EACCES`!
            let etc_fd = vfs
                .openat(
                    crate::INIT,
                    vfs::StartAnchor::Root,
                    "/etc/remote.html",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            assert_eq!(
                kernel
                    .gui_ioctl(&vfs, crate::INIT, display_fd, ioc::CHECK_BUNDLE, json!(etc_fd))
                    .await
                    .unwrap_err(),
                Errno::EACCES,
                "R6-H8: CloudFS-backed managed /etc overlay MUST be rejected with EACCES!"
            );
            assert_eq!(
                kernel
                    .gui_ioctl(
                        &vfs,
                        crate::INIT,
                        display_fd,
                        ioc::READ_BUNDLE,
                        json!([etc_fd, 0u64]),
                    )
                    .await
                    .unwrap_err(),
                Errno::EACCES,
                "R6-H8: READ_BUNDLE on CloudFS-backed managed /etc overlay MUST be rejected EACCES!"
            );
            let _ = vfs.close(crate::INIT, etc_fd).await;
            let _ = vfs.close(crate::INIT, display_fd).await;
        })
        .unwrap();
    }
}
