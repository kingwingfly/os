//! `/usr/bin/settings`: GNOME/COSMIC-style System Settings GUI process.
//!
//! Connects to `/run/gui/seat0.sock` over `AF_UNIX`, renders inside a sealed Document surface
//! (`/usr/share/gui/settings/settings.json`), persists per-user appearance & dock settings to
//! `~/.config/os/settings.json`, enforces single-instance IPC over `/run/user/<uid>/settings.sock`,
//! and mediates privileged account/cloud & live desktop operations through the unified compositor-
//! and kernel-fenced `ClientReq::Portal` IPC. Imports ZERO `gui_*` Wasm functions.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use os_gui_proto::{
    AccountPortalAction, AccountPortalOutcome, ClientEvent, ClientReq, DesktopPortalAction,
    DocumentSource, PortalRequest, PortalResponse, Rect, SETTINGS_BUNDLE, SOCKET, Size, SurfaceId,
    SurfaceKind, SurfaceRole, SurfaceSpec, TransferItem, frame, sha384_hex, take_frame,
};
use abi::socket::{MSG_DONTWAIT, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_NONBLOCK};
use abi::{Call, Errno, Stat};
use os_posix::process::getuid;
use os_posix::socket::{UnixListener, UnixStream};
use os_services::gui_doc::{DocChunkAssembler, chunk_document_message};
use os_services::settings::{
    SETTINGS_REL_PATH, SettingsControlReply, SettingsControlReq, SettingsCore, SettingsHostMsg,
    SettingsSection, SettingsUiMsg, load_settings_file, normalize_theme, read_system_boot_summary,
};
use serde_json::{Value, json};

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "wasi")]
#[unsafe(no_mangle)]
pub extern "C" fn settings_signal_handler(sig: u32) {
    if matches!(sig, 1 | 2 | 15) {
        STOP.store(true, Ordering::SeqCst);
    }
}

fn install_signals() {
    #[cfg(target_os = "wasi")]
    {
        #[link(wasm_import_module = "wasix_32v1")]
        unsafe extern "C" {
            fn callback_signal(name: *const u8, len: usize);
        }
        #[link(wasm_import_module = "os")]
        unsafe extern "C" {
            fn sigaction(sig: u32, kind: u32, mask: u32, flags: u32) -> i32;
        }
        let name = b"settings_signal_handler";
        // SAFETY: static exported signal callback; scalar WASI signal dispositions.
        unsafe {
            callback_signal(name.as_ptr(), name.len());
            for sig in [1, 2, 15] {
                let _ = sigaction(sig, 2, 0, 0);
            }
        }
    }
}

fn lstat_path(path: &str) -> Result<Stat, Errno> {
    let reply = os_posix::batch(&[Call::Lstat {
        path: path.to_owned(),
    }])
    .map_err(|e| os_posix::errno_of(&e).unwrap_or(Errno::EIO))?;
    let val = reply
        .results
        .into_iter()
        .next()
        .ok_or(Errno::EIO)?
        .into_result()
        .map_err(|e| e.errno)?;
    serde_json::from_value(val).map_err(|_| Errno::EIO)
}

fn send_all(stream: &UnixStream, bytes: &[u8]) -> Result<(), Errno> {
    let mut off = 0;
    while off < bytes.len() {
        match stream.send(&bytes[off..], MSG_NOSIGNAL) {
            Ok(0) => return Err(Errno::EPIPE),
            Ok(n) => off += n,
            Err(Errno::EINTR) => continue,
            Err(Errno::EAGAIN) => std::thread::sleep(Duration::from_millis(2)),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_json_line(stream: &UnixStream, timeout_ms: u64) -> Result<Value, Errno> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            return serde_json::from_slice(&buf[..pos]).map_err(|_| Errno::EINVAL);
        }
        if Instant::now() >= deadline {
            return Err(Errno::ETIMEDOUT);
        }
        match stream.recv(&mut tmp, MSG_DONTWAIT) {
            Ok(0) => {
                if !buf.is_empty() {
                    return serde_json::from_slice(&buf).map_err(|_| Errno::EINVAL);
                }
                return Err(Errno::EPIPE);
            }
            Ok(n) => {
                if buf.len() + n > 8192 {
                    return Err(Errno::E2BIG);
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(Errno::EINTR) => continue,
            Err(Errno::EAGAIN) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(e),
        }
    }
}

fn send_desktop_action(uid: u32, payload: &Value) -> Result<(), Errno> {
    let sock_path = format!("/run/user/{uid}/desktop-actions.sock");
    let stream = UnixStream::connect(&sock_path)?;
    let peer = stream.peer_cred()?;
    if peer.uid != uid {
        return Err(Errno::EACCES);
    }
    let mut bytes = serde_json::to_vec(payload).map_err(|_| Errno::EINVAL)?;
    bytes.push(b'\n');
    send_all(&stream, &bytes)?;
    let _ = read_json_line(&stream, 2_000);
    Ok(())
}

fn try_forward_to_existing(uid: u32, section: Option<&str>) -> Result<bool, Errno> {
    let sock_path = format!("/run/user/{uid}/settings.sock");
    let stream = match UnixStream::connect(&sock_path) {
        Ok(s) => s,
        Err(Errno::ENOENT | Errno::ECONNREFUSED) => return Ok(false),
        Err(e) => return Err(e),
    };
    let peer = stream.peer_cred()?;
    if peer.uid != uid {
        return Err(Errno::EACCES);
    }
    let req = SettingsControlReq::Focus {
        section: section.map(str::to_owned),
    };
    let mut bytes = serde_json::to_vec(&req).map_err(|_| Errno::EINVAL)?;
    bytes.push(b'\n');
    send_all(&stream, &bytes)?;
    let _ = read_json_line(&stream, 2_000);
    let _ = send_desktop_action(uid, &json!({ "op": "focus_app", "app_id": "settings" }));
    Ok(true)
}

fn bind_control_socket(uid: u32) -> (Option<UnixListener>, Option<String>, Option<u64>) {
    let dir = format!("/run/user/{uid}");
    if std::fs::create_dir_all(&dir).is_err() {
        return (None, None, None);
    }
    let Ok(dir_st) = lstat_path(&dir) else {
        return (None, None, None);
    };
    if (dir_st.mode & abi::S_IFMT) != abi::S_IFDIR || dir_st.uid != uid {
        return (None, None, None);
    }
    if (dir_st.mode & 0o7777) != 0o700 {
        if os_posix::chmod(Path::new(&dir), 0o700).is_err() {
            return (None, None, None);
        }
        let Ok(rechecked) = lstat_path(&dir) else {
            return (None, None, None);
        };
        if (rechecked.mode & abi::S_IFMT) != abi::S_IFDIR
            || rechecked.uid != uid
            || (rechecked.mode & 0o7777) != 0o700
        {
            return (None, None, None);
        }
    }
    let sock_path = format!("{dir}/settings.sock");
    if let Ok(existing) = lstat_path(&sock_path) {
        if (existing.mode & abi::S_IFMT) != abi::S_IFSOCK || existing.uid != uid {
            return (None, None, None);
        }
        let _ = std::fs::remove_file(&sock_path);
    }
    match UnixListener::bind_with_mode(&sock_path, 0o600) {
        Ok(listener) => {
            let _ = listener.set_nonblocking(true);
            let sock_ino = lstat_path(&sock_path)
                .ok()
                .filter(|st| {
                    (st.mode & abi::S_IFMT) == abi::S_IFSOCK
                        && st.uid == uid
                        && (st.mode & 0o7777) == 0o600
                })
                .map(|st| st.ino);
            if sock_ino.is_none() {
                drop(listener);
                let _ = std::fs::remove_file(&sock_path);
                return (None, None, None);
            }
            (Some(listener), Some(sock_path), sock_ino)
        }
        Err(_) => (None, None, None),
    }
}

fn cleanup_control_socket(path: Option<&str>, expected_ino: Option<u64>) {
    let Some(path) = path else {
        return;
    };
    if let Some(ino) = expected_ino
        && let Ok(st) = lstat_path(path)
        && st.ino != ino
    {
        return;
    }
    let _ = std::fs::remove_file(path);
}

struct SeatConn {
    stream: UnixStream,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
}

impl SeatConn {
    fn connect() -> Result<Self, Errno> {
        let mut attempts = 0;
        let stream = loop {
            if STOP.load(Ordering::SeqCst) {
                return Err(Errno::EINTR);
            }
            match UnixStream::connect(SOCKET) {
                Ok(s) => break s,
                Err(Errno::ENOENT | Errno::ECONNREFUSED) if attempts < 200 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => return Err(e),
            }
        };
        Ok(Self {
            stream,
            rx_buf: Vec::new(),
            tx_buf: Vec::new(),
        })
    }

    fn send_blocking(&mut self, req: &ClientReq) -> Result<(), Errno> {
        let bytes = frame(req)?;
        send_all(&self.stream, &bytes)
    }

    fn recv_blocking(&mut self) -> Result<ClientEvent, Errno> {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(ev) = take_frame(&mut self.rx_buf)? {
                return Ok(ev);
            }
            match self.stream.recv(&mut tmp, 0) {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => self.rx_buf.extend_from_slice(&tmp[..n]),
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => return Err(e),
            }
        }
    }

    fn queue(&mut self, req: &ClientReq) -> Result<(), Errno> {
        let bytes = frame(req)?;
        self.tx_buf.extend_from_slice(&bytes);
        self.flush_nonblocking()
    }

    fn flush_nonblocking(&mut self) -> Result<(), Errno> {
        while !self.tx_buf.is_empty() {
            match self.stream.send(&self.tx_buf, MSG_NOSIGNAL | MSG_DONTWAIT) {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => {
                    self.tx_buf.drain(..n);
                }
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn drain_events(&mut self) -> Result<Vec<ClientEvent>, Errno> {
        let mut out = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match self.stream.recv(&mut tmp, MSG_DONTWAIT) {
                Ok(0) => {
                    while let Some(ev) = take_frame(&mut self.rx_buf)? {
                        out.push(ev);
                    }
                    if out.is_empty() {
                        return Err(Errno::EPIPE);
                    }
                    return Ok(out);
                }
                Ok(n) => self.rx_buf.extend_from_slice(&tmp[..n]),
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => break,
                Err(e) => return Err(e),
            }
        }
        while let Some(ev) = take_frame(&mut self.rx_buf)? {
            out.push(ev);
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingSeatReq {
    AccountProbe,
    DesktopProbe,
    MutatingPortal,
    FinalizeSaKey,
    ClipboardRead,
    Other,
}

struct PendingSaKey {
    org_slug: String,
    sa_id: String,
    label: Option<String>,
    expires_at: Option<u64>,
    binding: os_services::settings::PendingSaKeyBinding,
}

fn probe_cloud_ctl_identity() -> Result<os_services::settings::CloudCtlIdentity, String> {
    let (status, body) = invoke_cloud_ctl("GET", "/api/cloud/context", None);
    os_services::settings::parse_cloud_ctl_identity(status, &body)
}

fn valid_sa_path_segment(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && val != "."
        && val != ".."
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

const MAX_CTRL_ACCEPTS_PER_TICK: usize = 4;
const MAX_PENDING_CTRL_CLIENTS: usize = 8;
const MAX_CTRL_LINE_BYTES: usize = 8 * 1024;
const CTRL_CLIENT_TIMEOUT: Duration = Duration::from_millis(500);

struct PendingControlClient {
    stream: UnixStream,
    rx: Vec<u8>,
    tx: Option<Vec<u8>>,
    tx_off: usize,
    deadline: Instant,
}

struct SettingsApp {
    uid: u32,
    seat: SeatConn,
    surface_id: SurfaceId,
    core: SettingsCore,
    doc_ready: bool,
    chunk_seq: u64,
    doc_asm: DocChunkAssembler,
    account_probe_in_flight: bool,
    desktop_probe_in_flight: bool,
    mutating_in_flight: bool,
    finalize_sa_key_in_flight: bool,
    pending_sa_key: Option<PendingSaKey>,
    pending_finalize_sa_key: Option<AccountPortalAction>,
    pending_refresh: bool,
    pending_reqs: VecDeque<PendingSeatReq>,
    ctrl_listener: Option<UnixListener>,
    ctrl_clients: Vec<PendingControlClient>,
    ctrl_path: Option<String>,
    ctrl_ino: Option<u64>,
    pending_events: VecDeque<ClientEvent>,
    closing: bool,
}

fn run_bootctl_cmd(uid: u32, sub_args: &[String]) -> Result<(), String> {
    let mut argv = Vec::with_capacity(sub_args.len() + 2);
    if uid != 0 {
        argv.push("/usr/bin/sudo".to_string());
    }
    argv.push("/usr/bin/bootctl".to_string());
    argv.extend_from_slice(sub_args);
    let child = os_posix::process::spawn(&argv, os_posix::process::Stdin::Null)
        .map_err(|e| format!("failed to launch bootctl: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("bootctl wait failed: {e}"))?;
    if status.code() == Some(0) {
        Ok(())
    } else {
        Err(format!(
            "bootctl exited with status {}",
            status.code().unwrap_or(1)
        ))
    }
}

impl SettingsApp {
    fn queue_seat(&mut self, kind: PendingSeatReq, req: &ClientReq) -> Result<(), Errno> {
        self.seat.queue(req)?;
        self.pending_reqs.push_back(kind);
        Ok(())
    }

    fn send_doc_msg(&mut self, msg: &SettingsHostMsg) -> Result<(), Errno> {
        if !self.doc_ready {
            return Ok(());
        }
        let payload = serde_json::to_string(msg).map_err(|_| Errno::EINVAL)?;
        self.chunk_seq = self.chunk_seq.wrapping_add(1);
        for chunk in chunk_document_message(self.chunk_seq, &payload) {
            self.queue_seat(
                PendingSeatReq::Other,
                &ClientReq::DocumentReply {
                    surface_id: self.surface_id,
                    text: chunk,
                },
            )?;
        }
        Ok(())
    }

    fn push_snapshot(&mut self) -> Result<(), Errno> {
        self.core.boot = read_system_boot_summary();
        let msg = self.core.snapshot_msg();
        self.send_doc_msg(&msg)
    }

    fn request_account_status(&mut self) -> Result<(), Errno> {
        if self.account_probe_in_flight || self.finalize_sa_key_in_flight {
            self.pending_refresh = true;
            return Ok(());
        }
        self.pending_refresh = false;
        self.account_probe_in_flight = true;
        self.queue_seat(
            PendingSeatReq::AccountProbe,
            &ClientReq::Portal {
                surface_id: self.surface_id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::Status {},
                },
            },
        )
    }

    fn send_or_queue_finalize_sa_key(&mut self, action: AccountPortalAction) -> Result<(), Errno> {
        if self.account_probe_in_flight || self.finalize_sa_key_in_flight {
            self.pending_finalize_sa_key = Some(action);
            return Ok(());
        }
        self.finalize_sa_key_in_flight = true;
        self.queue_seat(
            PendingSeatReq::FinalizeSaKey,
            &ClientReq::Portal {
                surface_id: self.surface_id,
                request: PortalRequest::Account { action },
            },
        )
    }

    fn request_desktop_prefs(&mut self) -> Result<(), Errno> {
        if self.desktop_probe_in_flight {
            return Ok(());
        }
        self.desktop_probe_in_flight = true;
        self.queue_seat(
            PendingSeatReq::DesktopProbe,
            &ClientReq::Portal {
                surface_id: self.surface_id,
                request: PortalRequest::Desktop {
                    action: DesktopPortalAction::GetPreferences {},
                },
            },
        )
    }

    fn send_mutating_portal(&mut self, request: PortalRequest) -> Result<(), Errno> {
        if self.mutating_in_flight {
            self.core.error = Some("Another settings action is already in progress.".into());
            return self.push_snapshot();
        }
        self.mutating_in_flight = true;
        self.core.busy = true;
        self.core.error = None;
        self.core.notice = None;
        self.push_snapshot()?;
        self.queue_seat(
            PendingSeatReq::MutatingPortal,
            &ClientReq::Portal {
                surface_id: self.surface_id,
                request,
            },
        )
    }

    fn handle_ui_msg(&mut self, msg: SettingsUiMsg) -> Result<(), Errno> {
        match msg {
            SettingsUiMsg::Ready {} => {
                self.doc_ready = true;
                self.push_snapshot()?;
                self.request_account_status()?;
                self.request_desktop_prefs()?;
            }
            SettingsUiMsg::Refresh {} => {
                self.core.error = None;
                self.request_account_status()?;
                self.request_desktop_prefs()?;
            }
            SettingsUiMsg::SelectSection { section } => {
                self.core.section = SettingsSection::parse(&section);
                self.core.error = None;
                self.push_snapshot()?;
            }
            SettingsUiMsg::CloudSignIn {
                username,
                password,
                scope,
            } => {
                let user = username.trim().to_owned();
                if user.is_empty() || password.is_empty() {
                    self.core.error = Some("Enter both cloud username and password.".into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::CloudSignIn {
                        username: user,
                        password,
                        scope,
                    },
                })?;
            }
            SettingsUiMsg::CloudRegister {
                username,
                password,
                scope,
            } => {
                let user = username.trim().to_owned();
                if user.is_empty() || password.is_empty() {
                    self.core.error = Some("Enter both cloud username and password.".into());
                    return self.push_snapshot();
                }
                if password.len() > 512 || password.contains('\0') {
                    self.core.error = Some(
                        "Cloud password must be at most 512 UTF-8 bytes and contain no NUL characters.".into(),
                    );
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::CloudRegister {
                        username: user,
                        password,
                        scope,
                    },
                })?;
            }
            SettingsUiMsg::CloudSignOut {} => {
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::CloudSignOut {},
                })?;
            }
            SettingsUiMsg::SwitchLocalUser {} => {
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::SwitchLocalUser {},
                })?;
            }
            SettingsUiMsg::OpenMounts { tab } => {
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::OpenMounts { tab },
                })?;
            }
            SettingsUiMsg::CreateSaKey {
                org_slug,
                sa_id,
                label,
                expires_at,
            } => {
                let org_slug = org_slug.trim().to_owned();
                let sa_id = sa_id.trim().to_owned();
                if !valid_sa_path_segment(&org_slug) || !valid_sa_path_segment(&sa_id) {
                    self.core.error = Some("Valid organization and service account identifiers are required.".into());
                    return self.push_snapshot();
                }
                if self.mutating_in_flight
                    || self.finalize_sa_key_in_flight
                    || self.pending_finalize_sa_key.is_some()
                {
                    self.core.error = Some("Another settings action is already in progress.".into());
                    return self.push_snapshot();
                }
                // Codex H1: Capture initiating Cloud identity + generation (both from Settings state
                // AND live `/dev/cloud-ctl`) BEFORE requesting SA keypair generation.
                let binding = match os_services::settings::capture_sa_key_binding(
                    self.core.cloud_identity_gen,
                    &self.core.cloud,
                    probe_cloud_ctl_identity(),
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.core.notice = None;
                        self.core.error = Some(msg);
                        return self.push_snapshot();
                    }
                };
                self.pending_sa_key = Some(PendingSaKey {
                    org_slug: org_slug.clone(),
                    sa_id: sa_id.clone(),
                    label: label.clone(),
                    expires_at,
                    binding,
                });
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::CreateSaKey {
                        org_slug,
                        sa_id,
                        label,
                        expires_at,
                    },
                })?;
            }
            SettingsUiMsg::VaultAction {
                op,
                enabled,
                password,
                new_password,
                recovery_key,
                username,
                user_id,
            } => {
                let op = op.trim().to_owned();
                if !matches!(
                    op.as_str(),
                    "unlock"
                        | "lock"
                        | "set_strict_volatile"
                        | "enroll_vault"
                        | "change_password"
                        | "recover"
                        | "rotate_identity"
                        | "verify_recovery_key"
                ) {
                    self.core.error = Some(format!("Unsupported vault action: {op}"));
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::VaultAction {
                        op,
                        enabled,
                        password,
                        new_password,
                        recovery_key,
                        username,
                        user_id,
                    },
                })?;
            }
            SettingsUiMsg::CreateSysroot {
                org_slug,
                namespace_slug,
                slug,
                backing,
                image_ref,
                bootable,
            } => {
                match create_sysroot_via_cloud_ctl(
                    &org_slug,
                    &namespace_slug,
                    &slug,
                    backing,
                    image_ref.as_deref(),
                    bootable,
                ) {
                    Ok(notice) => {
                        self.core.error = None;
                        self.core.notice = Some(notice);
                        self.push_snapshot()?;
                        self.request_account_status()?;
                    }
                    Err(err) => {
                        self.core.notice = None;
                        self.core.error = Some(err);
                        self.push_snapshot()?;
                    }
                }
            }
            SettingsUiMsg::BootstrapSysroot {
                org_slug,
                namespace_slug,
                slug,
                sysroot_id,
                backing,
                tenant,
                volume_id,
            } => {
                match bootstrap_sysroot_via_cloud_ctl(
                    &org_slug,
                    &namespace_slug,
                    &slug,
                    &sysroot_id,
                    backing,
                    tenant,
                    volume_id,
                ) {
                    Ok(mountpoint) => {
                        self.core.error = None;
                        self.core.notice = Some(format!(
                            "Bootstrapped \"{org_slug}/{namespace_slug}/{slug}\" at {mountpoint} as a Bootable OS."
                        ));
                        self.push_snapshot()?;
                        self.request_account_status()?;
                    }
                    Err(err) => {
                        self.core.notice = None;
                        self.core.error = Some(err);
                        self.push_snapshot()?;
                    }
                }
            }
            SettingsUiMsg::AttachSysroot {
                org_slug,
                namespace_slug,
                slug,
                sysroot_id,
                backing,
                tenant,
                volume_id,
                read_only,
            } => {
                match attach_sysroot_via_cloud_ctl(
                    &org_slug,
                    &namespace_slug,
                    &slug,
                    &sysroot_id,
                    backing,
                    tenant,
                    volume_id,
                    read_only,
                ) {
                    Ok(resp) => {
                        self.core.error = None;
                        self.core.notice = Some(format!(
                            "Attached {org_slug}/{namespace_slug}/{slug} at {}{}.",
                            resp.mountpoint,
                            if resp.read_only { " (ro)" } else { "" }
                        ));
                        self.push_snapshot()?;
                        self.request_account_status()?;
                    }
                    Err(err) => {
                        self.core.notice = None;
                        self.core.error = Some(err);
                        self.push_snapshot()?;
                    }
                }
            }
            SettingsUiMsg::SetCloudBootPref { pref } => {
                // Write a real BLS Type #1 entry into the independent `/boot` ESP and set
                // `default` in `/boot/loader/loader.conf` via `bootctl` (#128).
                let boot_res = if let Some(ref p) = pref
                    && p.pin_default
                {
                    let bls = abi::boot::cloud_sysroot_bls_entry(
                        &p.org_slug,
                        &p.namespace_slug,
                        &p.sysroot_slug,
                        p.backing.as_str(),
                        p.read_only,
                        "2.0.0-os",
                    );
                    run_bootctl_cmd(
                        self.uid,
                        &[
                            "add".into(),
                            bls.id.clone(),
                            "--title".into(),
                            bls.title.clone(),
                            "--linux".into(),
                            bls.linux.clone(),
                            "--initrd".into(),
                            "/initramfs-os.img".into(),
                            "--version".into(),
                            "2.0.0-os".into(),
                            "--sort-key".into(),
                            "os-cloud".into(),
                            "--options".into(),
                            bls.cmdline(),
                        ],
                    )
                    .and_then(|()| run_bootctl_cmd(self.uid, &["set-default".into(), bls.id]))
                } else {
                    run_bootctl_cmd(
                        self.uid,
                        &[
                            "set-default".into(),
                            abi::boot::BOOT_DEFAULT_ENTRY_ID.into(),
                        ],
                    )
                };
                self.core.boot = read_system_boot_summary();
                if let Err(err) = boot_res {
                    self.core.error = Some(format!("Failed updating /boot ESP: {err}"));
                    return self.push_snapshot();
                }
                self.core.error = None;
                self.core.notice = Some(if let Some(p) = pref.filter(|p| p.pin_default) {
                    format!(
                        "Added \"{}/{}/{}\" to /boot ESP and set as default (reboot to switch /).",
                        p.org_slug, p.namespace_slug, p.sysroot_slug
                    )
                } else {
                    "Restored os-local.conf as the default boot entry in /boot ESP.".into()
                });
                return self.push_snapshot();
            }
            SettingsUiMsg::SetBreakGlass { disabled } => {
                let (status, resp_body) = invoke_cloud_ctl(
                    "POST",
                    "/api/cloud/admin/break-glass",
                    Some(json!({ "disabled": disabled })),
                );
                if (200..300).contains(&status) {
                    self.core.error = None;
                    self.core.notice = Some(if disabled {
                        "Break-glass root cloud sign-in disabled.".into()
                    } else {
                        "Break-glass root cloud sign-in re-enabled.".into()
                    });
                    self.push_snapshot()?;
                    self.request_account_status()?;
                } else {
                    self.core.notice = None;
                    self.core.error = Some(
                        resp_body
                            .get("error")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("HTTP {status}")),
                    );
                    self.push_snapshot()?;
                }
            }
            SettingsUiMsg::SetPreferences {
                theme,
                dock_autohide,
            } => {
                if let Err(err) = self.core.save_preferences(&theme, dock_autohide) {
                    self.core.error = Some(format!("Failed saving {}: {err}", self.core.settings_path));
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Desktop {
                    action: DesktopPortalAction::ApplyPreferences {
                        theme: self.core.theme.clone(),
                        dock_autohide,
                    },
                })?;
            }
            SettingsUiMsg::SetFullscreen { active } => {
                self.send_mutating_portal(PortalRequest::Desktop {
                    action: DesktopPortalAction::SetFullscreen { active },
                })?;
            }
            SettingsUiMsg::CopyText { text } => {
                self.queue_seat(
                    PendingSeatReq::Other,
                    &ClientReq::ClipboardWrite {
                        surface_id: self.surface_id,
                        item: TransferItem {
                            mime: "text/plain".into(),
                            data: text.into_bytes().into(),
                        },
                    },
                )?;
            }
            SettingsUiMsg::CloudApi {
                req_id,
                method,
                path,
                body,
            } => {
                let method_upper = method.to_ascii_uppercase();
                let (status, resp_body) = if !matches!(
                    method_upper.as_str(),
                    "GET" | "HEAD" | "POST" | "PATCH" | "PUT" | "DELETE"
                ) || !(path == "/api/cloud" || path.starts_with("/api/cloud/"))
                    || path.contains("..")
                {
                    (
                        400,
                        json!({ "error": "invalid Cloud API method or path" }),
                    )
                } else {
                    invoke_cloud_ctl(&method_upper, &path, body)
                };
                self.send_doc_msg(&SettingsHostMsg::CloudApiReply {
                    req_id,
                    status,
                    body: resp_body,
                })?;
            }
            SettingsUiMsg::SetBootDefault { entry_id } => {
                let trimmed = entry_id.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with('-')
                    || !abi::boot::valid_bls_entry_id(trimmed)
                {
                    self.core.notice = None;
                    self.core.error = Some(format!("Invalid boot entry ID: {entry_id}"));
                } else {
                    match run_bootctl_cmd(
                        self.uid,
                        &["set-default".into(), "--".into(), trimmed.to_string()],
                    ) {
                        Ok(()) => {
                            self.core.error = None;
                            self.core.notice =
                                Some(format!("Default boot entry set to {trimmed}"));
                        }
                        Err(e) => {
                            self.core.notice = None;
                            self.core.error = Some(e);
                        }
                    }
                }
                self.push_snapshot()?;
            }
            SettingsUiMsg::SetBootOneshot { entry_id } => {
                let trimmed = entry_id.trim();
                if !trimmed.is_empty()
                    && (trimmed.starts_with('-') || !abi::boot::valid_bls_entry_id(trimmed))
                {
                    self.core.notice = None;
                    self.core.error = Some(format!("Invalid one-shot boot entry ID: {entry_id}"));
                } else {
                    let args = if trimmed.is_empty() {
                        vec!["set-oneshot".into()]
                    } else {
                        vec!["set-oneshot".into(), "--".into(), trimmed.to_string()]
                    };
                    match run_bootctl_cmd(self.uid, &args) {
                        Ok(()) => {
                            self.core.error = None;
                            self.core.notice = Some(if trimmed.is_empty() {
                                "Cleared one-shot boot entry".into()
                            } else {
                                format!("Scheduled one-shot boot into {trimmed}")
                            });
                        }
                        Err(e) => {
                            self.core.notice = None;
                            self.core.error = Some(e);
                        }
                    }
                }
                self.push_snapshot()?;
            }
            SettingsUiMsg::SetBootTimeout { timeout } => {
                let trimmed = timeout.trim();
                let valid_timeout = !trimmed.is_empty()
                    && !trimmed.starts_with('-')
                    && (matches!(trimmed, "menu-force" | "menu-hidden")
                        || trimmed
                            .strip_suffix('s')
                            .unwrap_or(trimmed)
                            .parse::<u32>()
                            .is_ok());
                if !valid_timeout {
                    self.core.notice = None;
                    self.core.error = Some(format!("Invalid boot menu timeout: {timeout}"));
                } else {
                    match run_bootctl_cmd(
                        self.uid,
                        &["set-timeout".into(), "--".into(), trimmed.to_string()],
                    ) {
                        Ok(()) => {
                            self.core.error = None;
                            self.core.notice =
                                Some(format!("Boot menu timeout set to {trimmed}"));
                        }
                        Err(e) => {
                            self.core.notice = None;
                            self.core.error = Some(e);
                        }
                    }
                }
                self.push_snapshot()?;
            }
        }
        Ok(())
    }

    fn poll_control_socket(&mut self) -> Result<(), Errno> {
        let now = Instant::now();
        if let Some(listener) = self.ctrl_listener.as_ref() {
            for _ in 0..MAX_CTRL_ACCEPTS_PER_TICK {
                if self.ctrl_clients.len() >= MAX_PENDING_CTRL_CLIENTS {
                    break;
                }
                match listener.accept_flags(SOCK_NONBLOCK | SOCK_CLOEXEC) {
                    Ok((stream, peer)) => {
                        if peer.uid != self.uid {
                            continue;
                        }
                        self.ctrl_clients.push(PendingControlClient {
                            stream,
                            rx: Vec::new(),
                            tx: None,
                            tx_off: 0,
                            deadline: now + CTRL_CLIENT_TIMEOUT,
                        });
                    }
                    Err(Errno::EAGAIN | Errno::EINTR) => break,
                    Err(_) => break,
                }
            }
        }

        let pending = std::mem::take(&mut self.ctrl_clients);
        let mut keep = Vec::with_capacity(pending.len());
        let mut buf = [0u8; 4096];
        for mut client in pending {
            if now >= client.deadline {
                continue;
            }
            if client.tx.is_none() {
                let mut eof = false;
                let mut broken = false;
                loop {
                    match client.stream.recv(&mut buf, MSG_DONTWAIT) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => {
                            if client.rx.len() + n > MAX_CTRL_LINE_BYTES {
                                broken = true;
                                break;
                            }
                            client.rx.extend_from_slice(&buf[..n]);
                            if client.rx.contains(&b'\n') {
                                break;
                            }
                        }
                        Err(Errno::EAGAIN) => break,
                        Err(Errno::EINTR) => continue,
                        Err(_) => {
                            broken = true;
                            break;
                        }
                    }
                }
                if broken {
                    continue;
                }
                if client.rx.contains(&b'\n') || eof {
                    if client.rx.is_empty() && eof {
                        continue;
                    }
                    let line = match client.rx.iter().position(|&b| b == b'\n') {
                        Some(pos) => &client.rx[..pos],
                        None => &client.rx[..],
                    };
                    let parsed = serde_json::from_slice::<Value>(line)
                        .map_err(|_| Errno::EINVAL)
                        .and_then(|val| {
                            serde_json::from_value::<SettingsControlReq>(val)
                                .map_err(|_| Errno::EINVAL)
                        });
                    let reply = match parsed {
                        Ok(SettingsControlReq::Focus { section }) => {
                            if let Some(sec) = section {
                                self.core.section = SettingsSection::parse(&sec);
                            }
                            self.push_snapshot()?;
                            self.request_account_status()?;
                            SettingsControlReply {
                                ok: true,
                                section: Some(self.core.section.as_str().into()),
                                error: None,
                            }
                        }
                        Ok(SettingsControlReq::Refresh {}) => {
                            self.request_account_status()?;
                            SettingsControlReply {
                                ok: true,
                                section: Some(self.core.section.as_str().into()),
                                error: None,
                            }
                        }
                        Ok(SettingsControlReq::SyncPreferences {
                            theme,
                            dock_autohide,
                            fullscreen,
                        }) => {
                            self.core.theme = normalize_theme(&theme);
                            self.core.dock_autohide = dock_autohide;
                            self.core.fullscreen = fullscreen;
                            self.core.prefs_loaded = true;
                            self.push_snapshot()?;
                            SettingsControlReply {
                                ok: true,
                                section: Some(self.core.section.as_str().into()),
                                error: None,
                            }
                        }
                        Ok(SettingsControlReq::Status {}) => SettingsControlReply {
                            ok: true,
                            section: Some(self.core.section.as_str().into()),
                            error: None,
                        },
                        Err(e) => SettingsControlReply {
                            ok: false,
                            section: None,
                            error: Some(e.text().into()),
                        },
                    };
                    if let Ok(mut out) = serde_json::to_vec(&reply) {
                        out.push(b'\n');
                        client.tx = Some(out);
                        client.tx_off = 0;
                    } else {
                        continue;
                    }
                }
            }

            if let Some(ref tx) = client.tx {
                let mut done = false;
                while client.tx_off < tx.len() {
                    match client
                        .stream
                        .send(&tx[client.tx_off..], MSG_DONTWAIT | MSG_NOSIGNAL)
                    {
                        Ok(0) => {
                            done = true;
                            break;
                        }
                        Ok(n) => {
                            client.tx_off += n;
                        }
                        Err(Errno::EAGAIN) => break,
                        Err(Errno::EINTR) => continue,
                        Err(_) => {
                            done = true;
                            break;
                        }
                    }
                }
                if done || client.tx_off >= tx.len() {
                    continue;
                }
            }
            keep.push(client);
        }
        self.ctrl_clients = keep;
        Ok(())
    }

    fn run(mut self) -> Result<(), Errno> {
        loop {
            if STOP.load(Ordering::SeqCst) {
                break;
            }
            match self.seat.drain_events() {
                Ok(events) => self.pending_events.extend(events),
                Err(Errno::EPIPE | Errno::ECONNRESET) => break,
                Err(e) => return Err(e),
            }

            while let Some(ev) = self.pending_events.pop_front() {
                match ev {
                    ClientEvent::CloseRequested { surface_id } if surface_id == self.surface_id => {
                        self.closing = true;
                        break;
                    }
                    ClientEvent::DocumentMessage { surface_id, text }
                        if surface_id == self.surface_id =>
                    {
                        if let Some(full) = self.doc_asm.feed(&text).into_payload(&text)
                            && let Ok(msg) = serde_json::from_str::<SettingsUiMsg>(&full)
                        {
                            self.handle_ui_msg(msg)?;
                        }
                    }
                    ClientEvent::PortalResult {
                        surface_id,
                        response,
                    } if surface_id == self.surface_id => match response {
                        PortalResponse::Account { outcome } => match outcome {
                            AccountPortalOutcome::SaKeyGenerated {
                                key_request_id,
                                kid,
                                public_jwk_json,
                                kem_public_key_b64,
                            } => {
                                // Codex H1: Register ONLY the public key material via this
                                // process's scoped `/dev/cloud-ctl` handle (preserving process
                                // read-only & org restrictions!), then notify the host to either
                                // display (on success + matching account) or zeroize the private key.
                                self.mutating_in_flight = false;
                                let pending = self.pending_sa_key.take();
                                let (committed, err_msg) = match pending {
                                    None => (
                                        false,
                                        Some("No pending Service Account key request matched.".into()),
                                    ),
                                    Some(p) => {
                                        // Codex H1: Re-verify initiating Cloud account + generation
                                        // AND live `/dev/cloud-ctl` identity BEFORE submitting the
                                        // registration POST. Abort & tell browser to discard pending
                                        // private key if changed!
                                        if let Err(mismatch_err) =
                                            os_services::settings::verify_sa_key_commit_binding(
                                                &p.binding,
                                                self.core.cloud_identity_gen,
                                                &self.core.cloud,
                                                probe_cloud_ctl_identity(),
                                            )
                                        {
                                            (false, Some(mismatch_err))
                                        } else {
                                            match serde_json::from_str::<Value>(&public_jwk_json) {
                                                Err(_) => (
                                                    false,
                                                    Some("Generated Service Account public JWK was malformed.".into()),
                                                ),
                                                Ok(public_jwk) => {
                                                    let mut req_body = json!({
                                                        "public_jwk": public_jwk,
                                                        "kem_public_key_b64": kem_public_key_b64,
                                                    });
                                                    if let Some(lbl) = p
                                                        .label
                                                        .as_deref()
                                                        .map(str::trim)
                                                        .filter(|s| !s.is_empty())
                                                    {
                                                        req_body["label"] = Value::String(lbl.to_owned());
                                                    }
                                                    if let Some(exp) = p.expires_at {
                                                        req_body["expires_at"] = Value::Number(exp.into());
                                                    }
                                                    let path = format!(
                                                        "/api/cloud/orgs/{}/service-accounts/{}/keys",
                                                        p.org_slug, p.sa_id
                                                    );
                                                    let (status, resp_body) =
                                                        invoke_cloud_ctl_with_expected_account(
                                                            "POST",
                                                            &path,
                                                            Some(req_body),
                                                            Some(&p.binding.ctl_identity),
                                                        );
                                                    if (200..300).contains(&status) {
                                                        (true, None)
                                                    } else {
                                                        let detail = resp_body
                                                            .get("error")
                                                            .and_then(Value::as_str)
                                                            .map(str::to_owned)
                                                            .unwrap_or_else(|| format!("HTTP {status}"));
                                                        (false, Some(detail))
                                                    }
                                                }
                                            }
                                        }
                                    }
                                };
                                self.core.busy = true;
                                self.send_or_queue_finalize_sa_key(
                                    AccountPortalAction::FinalizeSaKey {
                                        key_request_id,
                                        committed,
                                        kid,
                                        error: err_msg,
                                    },
                                )?;
                            }
                            other => {
                                if self.finalize_sa_key_in_flight {
                                    self.finalize_sa_key_in_flight = false;
                                    self.core.apply_account_outcome(other);
                                    self.push_snapshot()?;
                                    if self.pending_refresh && !self.account_probe_in_flight {
                                        self.request_account_status()?;
                                    }
                                } else if self.pending_sa_key.is_some()
                                    && self.account_probe_in_flight
                                    && matches!(other, AccountPortalOutcome::State { .. })
                                {
                                    // Background AccountProbe returned while CreateSaKey is still running.
                                    self.account_probe_in_flight = false;
                                    self.core.apply_account_outcome(other);
                                    self.core.busy = true;
                                    self.push_snapshot()?;
                                    if let Some(action) = self.pending_finalize_sa_key.take() {
                                        self.send_or_queue_finalize_sa_key(action)?;
                                    }
                                } else if self.mutating_in_flight && self.core.busy {
                                    self.mutating_in_flight = false;
                                    self.pending_sa_key = None;
                                    self.core.apply_account_outcome(other);
                                    self.push_snapshot()?;
                                    if self.pending_refresh
                                        && !self.account_probe_in_flight
                                        && !self.finalize_sa_key_in_flight
                                    {
                                        self.request_account_status()?;
                                    }
                                } else {
                                    self.account_probe_in_flight = false;
                                    let keep_busy = self.pending_finalize_sa_key.is_some();
                                    self.core.apply_account_outcome(other);
                                    if keep_busy {
                                        self.core.busy = true;
                                    }
                                    self.push_snapshot()?;
                                    if let Some(action) = self.pending_finalize_sa_key.take() {
                                        self.send_or_queue_finalize_sa_key(action)?;
                                    } else if self.pending_refresh && !self.account_probe_in_flight {
                                        self.request_account_status()?;
                                    }
                                }
                            }
                        }
                        PortalResponse::Desktop { outcome } => {
                            let was_mutating = self.mutating_in_flight && self.core.busy;
                            if was_mutating {
                                self.mutating_in_flight = false;
                            } else {
                                self.desktop_probe_in_flight = false;
                            }
                            let prev_had_disk = self.core.has_disk_prefs;
                            let disk_theme = self.core.theme.clone();
                            let disk_dock = self.core.dock_autohide;
                            self.core.apply_desktop_outcome(outcome);
                            // If user had a persisted ~/.config/os/settings.json on startup,
                            // keep disk values authoritative when initial GetPreferences only
                            // reflects fullscreen state.
                            if !was_mutating && prev_had_disk {
                                self.core.theme = disk_theme;
                                self.core.dock_autohide = disk_dock;
                            }
                            self.push_snapshot()?;
                        }
                        PortalResponse::Mounts { .. } => {
                            self.mutating_in_flight = false;
                            self.core.busy = false;
                        }
                    },
                    ClientEvent::PasteRequested { surface_id } if surface_id == self.surface_id => {
                        self.queue_seat(
                            PendingSeatReq::ClipboardRead,
                            &ClientReq::ClipboardRead { surface_id },
                        )?;
                    }
                    ClientEvent::Clipboard { item } => {
                        if self.pending_reqs.front() == Some(&PendingSeatReq::ClipboardRead) {
                            let _ = self.pending_reqs.pop_front();
                        }
                        let text = String::from_utf8_lossy(&item.data).into_owned();
                        self.send_doc_msg(&SettingsHostMsg::Paste { text })?;
                    }
                    ClientEvent::Ok => {
                        let _ = self.pending_reqs.pop_front();
                    }
                    ClientEvent::Error { errno } => {
                        let kind = self.pending_reqs.pop_front();
                        match kind {
                            Some(PendingSeatReq::AccountProbe) => {
                                self.account_probe_in_flight = false;
                                if let Some(action) = self.pending_finalize_sa_key.take() {
                                    self.send_or_queue_finalize_sa_key(action)?;
                                }
                            }
                            Some(PendingSeatReq::DesktopProbe) => {
                                self.desktop_probe_in_flight = false;
                            }
                            Some(PendingSeatReq::MutatingPortal) => {
                                self.mutating_in_flight = false;
                                self.pending_sa_key = None;
                                self.core.busy = false;
                                self.core.error = Some(match errno {
                                    Errno::EACCES => "Permission denied. Click the button again to confirm.".into(),
                                    Errno::EBUSY => "Another system dialog is in progress.".into(),
                                    other => other.text().into(),
                                });
                                self.push_snapshot()?;
                            }
                            Some(PendingSeatReq::FinalizeSaKey) => {
                                self.finalize_sa_key_in_flight = false;
                                self.core.busy = false;
                                self.core.error = Some(format!(
                                    "Failed finalizing Service Account key ({}).",
                                    errno.text()
                                ));
                                self.push_snapshot()?;
                                if self.pending_refresh && !self.account_probe_in_flight {
                                    self.request_account_status()?;
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }

            if self.closing {
                break;
            }
            self.poll_control_socket()?;
            self.seat.flush_nonblocking()?;
            std::thread::sleep(Duration::from_millis(12));
        }

        let _ = self.seat.send_blocking(&ClientReq::Destroy {
            surface_id: self.surface_id,
        });
        cleanup_control_socket(self.ctrl_path.as_deref(), self.ctrl_ino);
        Ok(())
    }
}

fn build_cloud_ctl_ioctl_arg(
    method: &str,
    path: &str,
    body: Option<Value>,
    expected_account: Option<&os_services::settings::CloudCtlIdentity>,
) -> Result<Value, String> {
    use abi::sysroot::CloudApiIoctlReq;
    let req = CloudApiIoctlReq {
        method: method.to_owned(),
        path: path.to_owned(),
        body,
    };
    let mut arg = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(expected) = expected_account
        && let Some(obj) = arg.as_object_mut()
    {
        // Codex H1: Pass expected initiating Cloud account snapshot via `/dev/cloud-ctl` headers
        // so `crates/client-kernel/src/cloud_session.rs` verifies them atomically under lock
        // before forwarding upstream (returning HTTP 409 `cloud_account_changed` on mismatch).
        obj.insert(
            "headers".into(),
            json!({
                "X-Cloud-Expected-Uid": expected.uid.to_string(),
                "X-Cloud-Expected-User": expected.username,
            }),
        );
    }
    Ok(arg)
}

fn invoke_cloud_ctl(method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    invoke_cloud_ctl_with_expected_account(method, path, body, None)
}

fn invoke_cloud_ctl_with_expected_account(
    method: &str,
    path: &str,
    body: Option<Value>,
    expected_account: Option<&os_services::settings::CloudCtlIdentity>,
) -> (u16, Value) {
    use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlResp};
    let open_reply = match os_posix::batch(&[abi::Call::Open {
        path: CLOUD_CTL_DEVICE.into(),
        flags: abi::O_RDWR,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }]) {
        Ok(r) => r,
        Err(e) => return (500, json!({ "error": format!("cloud-ctl open failed: {e}") })),
    };
    let opened = match open_reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))
        .and_then(|r| r.into_result())
    {
        Ok(v) => v,
        Err(e) => return (500, json!({ "error": format!("cloud-ctl open failed: {e}") })),
    };
    let Some(fd) = opened["fd"].as_u64() else {
        return (500, json!({ "error": "cloud-ctl returned no fd" }));
    };
    let fd = fd as u32;
    let ioctl_res = build_cloud_ctl_ioctl_arg(method, path, body, expected_account)
        .and_then(|arg| {
            os_posix::batch(&[abi::Call::Ioctl {
                fd: fd.into(),
                request: CLOUD_CTL_IOCTL,
                arg,
            }])
            .map_err(|e| e.to_string())
        })
        .and_then(|rep| {
            rep.results
                .into_iter()
                .next()
                .ok_or_else(|| "empty ioctl reply".to_owned())?
                .into_result()
                .map_err(|e| e.to_string())
        })
        .and_then(|raw| serde_json::from_value::<CloudApiIoctlResp>(raw).map_err(|e| e.to_string()));
    let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
    match ioctl_res {
        Ok(resp) => (resp.status, resp.body),
        Err(msg) => (502, json!({ "error": msg })),
    }
}

fn invoke_cloud_attach(
    req: &abi::sysroot::CloudAttachSysrootReq,
) -> Result<abi::sysroot::CloudAttachSysrootResp, String> {
    use abi::sysroot::{CLOUD_ATTACH_IOCTL, CLOUD_CTL_DEVICE, CloudAttachSysrootResp};
    let open_reply = os_posix::batch(&[abi::Call::Open {
        path: CLOUD_CTL_DEVICE.into(),
        flags: abi::O_RDWR,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }])
    .map_err(|e| format!("cloud-ctl open failed: {e}"))?;
    let opened = open_reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))
        .and_then(|r| r.into_result())
        .map_err(|e| format!("cloud-ctl open failed: {e}"))?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cloud-ctl returned no fd".to_owned())? as u32;
    let res = serde_json::to_value(req)
        .map_err(|e| e.to_string())
        .and_then(|arg| {
            os_posix::batch(&[abi::Call::Ioctl {
                fd: fd.into(),
                request: CLOUD_ATTACH_IOCTL,
                arg,
            }])
            .map_err(|e| e.to_string())
        })
        .and_then(|rep| {
            rep.results
                .into_iter()
                .next()
                .ok_or_else(|| "empty ioctl reply".to_owned())?
                .into_result()
                .map_err(|e| e.to_string())
        })
        .and_then(|raw| serde_json::from_value::<CloudAttachSysrootResp>(raw).map_err(|e| e.to_string()));
    let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
    res
}

fn validate_sysroot_coords(
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
) -> Result<(), String> {
    if abi::sysroot::valid_slug(org_slug)
        && abi::sysroot::valid_slug(namespace_slug)
        && abi::sysroot::valid_slug(slug)
    {
        Ok(())
    } else {
        Err("Invalid org/namespace/sysroot slug.".into())
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_sysroot_via_cloud_ctl(
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
    sysroot_id: &str,
    backing: abi::sysroot::SysrootBacking,
    tenant: Option<String>,
    volume_id: Option<String>,
    read_only: bool,
) -> Result<abi::sysroot::CloudAttachSysrootResp, String> {
    validate_sysroot_coords(org_slug, namespace_slug, slug)?;
    invoke_cloud_attach(&abi::sysroot::CloudAttachSysrootReq {
        sysroot_id: sysroot_id.to_owned(),
        org_slug: org_slug.to_owned(),
        namespace_slug: namespace_slug.to_owned(),
        slug: slug.to_owned(),
        backing,
        tenant,
        volume_id,
        read_only,
        mountpoint: None,
    })
}

fn bootstrap_sysroot_via_cloud_ctl(
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
    sysroot_id: &str,
    backing: abi::sysroot::SysrootBacking,
    tenant: Option<String>,
    volume_id: Option<String>,
) -> Result<String, String> {
    use abi::sysroot::{DEFAULT_SYSROOT_ID, LABEL_OS_BOOTABLE, LABEL_OS_USR, SysrootBacking};
    validate_sysroot_coords(org_slug, namespace_slug, slug)?;
    if matches!(backing, SysrootBacking::Oci) {
        return Err("Cannot run os-strap on an immutable OCI sysroot.".into());
    }
    let attached = attach_sysroot_via_cloud_ctl(
        org_slug,
        namespace_slug,
        slug,
        sysroot_id,
        backing,
        tenant,
        volume_id,
        false,
    )?;
    let expected_mp = if sysroot_id == DEFAULT_SYSROOT_ID {
        "/mnt/cloud".to_owned()
    } else {
        format!("/mnt/sysroots/{org_slug}/{namespace_slug}/{slug}")
    };
    if attached.mountpoint != expected_mp || attached.read_only {
        return Err(format!("Expected a writable sysroot at {expected_mp}."));
    }
    let root_spec = format!(
        "{}:sr:{org_slug}:{namespace_slug}:{slug}",
        backing.as_str()
    );
    let argv = vec![
        "/usr/bin/os-strap".to_owned(),
        expected_mp.clone(),
        "--root".to_owned(),
        root_spec,
        "--hostname".to_owned(),
        slug.to_owned(),
        "--verify-bootable".to_owned(),
    ];
    let child = os_posix::process::spawn(&argv, os_posix::process::Stdin::Null)
        .map_err(|e| format!("failed to launch os-strap: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("os-strap wait failed: {e}"))?;
    if status.code() != Some(0) {
        return Err(format!(
            "os-strap --verify-bootable failed (status {})",
            status.code().unwrap_or(1)
        ));
    }
    let patch_path = format!("/api/cloud/orgs/{org_slug}/namespaces/{namespace_slug}/sysroots/{slug}");
    let (http_status, patch_body) = invoke_cloud_ctl(
        "PATCH",
        &patch_path,
        Some(json!({
            "labels": {
                LABEL_OS_BOOTABLE: "true",
                LABEL_OS_USR: abi::boot::OS_USR_IMAGE_CURRENT,
            }
        })),
    );
    let confirmed = (200..300).contains(&http_status)
        && patch_body
            .get("sysroot")
            .and_then(|s| s.get("labels"))
            .and_then(|l| l.get(LABEL_OS_BOOTABLE))
            .and_then(Value::as_str)
            == Some("true");
    if !confirmed {
        let msg = patch_body
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Bootable label was not confirmed (HTTP {http_status})."));
        return Err(msg);
    }
    Ok(expected_mp)
}

fn create_sysroot_via_cloud_ctl(
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
    backing: abi::sysroot::SysrootBacking,
    image_ref: Option<&str>,
    bootable: bool,
) -> Result<String, String> {
    use abi::sysroot::LABEL_OS_BOOTABLE;
    validate_sysroot_coords(org_slug, namespace_slug, slug)?;
    let mut payload = json!({
        "slug": slug,
        "backing": backing,
        "bootable": false,
    });
    if let Some(img) = image_ref
        && !img.trim().is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("image_ref".into(), Value::String(img.trim().to_owned()));
    }
    let post_path = format!("/api/cloud/orgs/{org_slug}/namespaces/{namespace_slug}/sysroots");
    let (status, data) = invoke_cloud_ctl("POST", &post_path, Some(payload));
    if !(200..300).contains(&status) {
        let msg = data
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(msg);
    }
    let sr = data
        .get("sysroot")
        .ok_or_else(|| "Cloud returned a missing sysroot record.".to_owned())?;
    let expected_id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
    if sr.get("id").and_then(Value::as_str) != Some(expected_id.as_str())
        || sr.get("org_slug").and_then(Value::as_str) != Some(org_slug)
        || sr.get("namespace_slug").and_then(Value::as_str) != Some(namespace_slug)
        || sr.get("slug").and_then(Value::as_str) != Some(slug)
        || sr.get("backing").and_then(Value::as_str) != Some(backing.as_str())
    {
        return Err("Cloud returned a different or invalid sysroot.".into());
    }
    let bootable_label = sr
        .get("labels")
        .and_then(|l| l.get(LABEL_OS_BOOTABLE))
        .and_then(Value::as_str);
    if !matches!(bootable_label, None | Some("false") | Some("0"))
        || sr.get("bootable").and_then(Value::as_bool) == Some(true)
    {
        return Err("Cloud did not confirm creation of a non-bootable sysroot.".into());
    }
    let strapped_note = if bootable {
        let tenant = sr
            .get("tenant")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let volume_id = sr
            .get("volume_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mp = bootstrap_sysroot_via_cloud_ctl(
            org_slug,
            namespace_slug,
            slug,
            &expected_id,
            backing,
            tenant,
            volume_id,
        )?;
        format!(" and bootstrapped OS layout at {mp}")
    } else {
        String::new()
    };
    Ok(format!(
        "Created {}{} sysroot \"{org_slug}/{namespace_slug}/{slug}\"{strapped_note}.",
        if bootable { "bootable OS " } else { "" },
        backing.as_str(),
    ))
}

fn resolve_user_home(uid: u32) -> String {
    if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
        for line in text.lines() {
            let fields: Vec<&str> = line.trim().split(':').collect();
            if fields.len() == 7
                && fields[2].parse::<u32>().ok() == Some(uid)
                && !fields[5].is_empty()
            {
                return fields[5].to_owned();
            }
        }
    }
    if let Ok(h) = std::env::var("HOME")
        && !h.is_empty()
        && (uid == 0 || h != "/")
    {
        return h;
    }
    if uid == 0 {
        "/root".into()
    } else {
        "/home/user".into()
    }
}

fn run() -> Result<(), Errno> {
    os_posix::init_preopens().map_err(|_| Errno::EIO)?;
    install_signals();

    let mut initial_section: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("Usage: settings [--section accounts|system|appearance]");
                return Ok(());
            }
            "--section" => {
                if let Some(val) = args.next() {
                    initial_section = Some(val);
                }
            }
            other if !other.starts_with('-') && initial_section.is_none() => {
                initial_section = Some(other.to_owned());
            }
            _ => {}
        }
    }

    let uid = getuid();
    if let Ok(true) = try_forward_to_existing(uid, initial_section.as_deref()) {
        return Ok(());
    }

    let (ctrl_listener, ctrl_path, ctrl_ino) = bind_control_socket(uid);
    let home = resolve_user_home(uid);
    let settings_path = PathBuf::from(&home).join(SETTINGS_REL_PATH);
    let disk_prefs = load_settings_file(&settings_path);
    let core = SettingsCore::new(
        initial_section
            .as_deref()
            .map(SettingsSection::parse)
            .unwrap_or(SettingsSection::Accounts),
        settings_path.display().to_string(),
        disk_prefs,
    );

    let bundle_bytes = std::fs::read(SETTINGS_BUNDLE).map_err(|e| {
        eprintln!("settings: failed to read {SETTINGS_BUNDLE}: {e}");
        Errno::ENOENT
    })?;
    let expected_sha384 = sha384_hex(&bundle_bytes);

    let mut seat = SeatConn::connect()?;
    seat.send_blocking(&ClientReq::Hello {
        versions: vec![1],
        required: vec!["document".into(), "portal".into(), "clipboard".into()],
    })?;
    match seat.recv_blocking()? {
        ClientEvent::Hello { .. } => {}
        ClientEvent::Error { errno } => {
            cleanup_control_socket(ctrl_path.as_deref(), ctrl_ino);
            return Err(errno);
        }
        _ => {
            cleanup_control_socket(ctrl_path.as_deref(), ctrl_ino);
            return Err(Errno::EIO);
        }
    }

    seat.send_blocking(&ClientReq::CreateSurface {
        spec: SurfaceSpec {
            role: SurfaceRole::Window,
            kind: SurfaceKind::Document(DocumentSource {
                bundle_path: SETTINGS_BUNDLE.into(),
                expected_sha384,
            }),
            title: "Settings".into(),
            rect: Rect {
                x: 120,
                y: 44,
                width: 820,
                height: 580,
            },
            min_size: Size {
                width: 320,
                height: 260,
            },
            max_size: None,
            resizable: true,
            app_id: Some("settings".into()),
        },
    })?;

    let mut pending_events = VecDeque::new();
    let surface_id = loop {
        match seat.recv_blocking()? {
            ClientEvent::Created { surface_id } => break surface_id,
            ClientEvent::Error { errno } => {
                cleanup_control_socket(ctrl_path.as_deref(), ctrl_ino);
                return Err(errno);
            }
            ev => pending_events.push_back(ev),
        }
    };

    let app = SettingsApp {
        uid,
        seat,
        surface_id,
        core,
        doc_ready: false,
        chunk_seq: 0,
        doc_asm: DocChunkAssembler::default(),
        account_probe_in_flight: false,
        desktop_probe_in_flight: false,
        mutating_in_flight: false,
        finalize_sa_key_in_flight: false,
        pending_sa_key: None,
        pending_finalize_sa_key: None,
        pending_refresh: false,
        pending_reqs: VecDeque::new(),
        ctrl_listener,
        ctrl_clients: Vec::new(),
        ctrl_path,
        ctrl_ino,
        pending_events,
        closing: false,
    };
    app.run()
}

fn main() {
    if let Err(err) = run() {
        eprintln!("settings: {}", err.text());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_ctl_ioctl_arg_includes_expected_account_headers_for_sa_key_binding() {
        let id = os_services::settings::CloudCtlIdentity {
            uid: 1042,
            username: "alice".into(),
        };
        let arg = build_cloud_ctl_ioctl_arg(
            "POST",
            "/api/cloud/orgs/acme/service-accounts/ci/keys",
            Some(json!({ "public_jwk": { "kty": "AKP" } })),
            Some(&id),
        )
        .expect("build ioctl arg");
        assert_eq!(arg["method"], "POST");
        assert_eq!(arg["path"], "/api/cloud/orgs/acme/service-accounts/ci/keys");
        assert_eq!(arg["headers"]["X-Cloud-Expected-Uid"], "1042");
        assert_eq!(arg["headers"]["X-Cloud-Expected-User"], "alice");

        let plain = build_cloud_ctl_ioctl_arg("GET", "/api/cloud/context", None, None)
            .expect("build plain ioctl arg");
        assert!(plain.get("headers").is_none());
    }
}
