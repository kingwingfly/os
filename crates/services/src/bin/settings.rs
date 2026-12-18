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
    DocumentSource, MAX_CLOUD_API_REQ_BODY_BYTES, PortalRequest, PortalResponse, Rect,
    SETTINGS_BUNDLE, SOCKET, Size, SurfaceId, SurfaceKind, SurfaceRole, SurfaceSpec, TransferItem,
    frame, sha384_hex, take_frame, valid_cloud_api_method, valid_cloud_api_path,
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
    CloudApiGet,
    CloudApiMut,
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

enum CloudApiTarget {
    Ui {
        req_id: u32,
    },
    CreateSysroot {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        backing: abi::sysroot::SysrootBacking,
        bootable: bool,
    },
    BootstrapPatchLabel {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        expected_mp: String,
    },
    SetBreakGlass {
        disabled: bool,
    },
    SaKeyProbeStart {
        org_slug: String,
        sa_id: String,
        label: Option<String>,
        expires_at: Option<u64>,
    },
    SaKeyProbeCommit {
        key_request_id: String,
        kid: String,
        public_jwk_json: String,
        kem_public_key_b64: String,
        pending: PendingSaKey,
    },
    SaKeyRegisterCommit {
        key_request_id: String,
        kid: String,
    },
}

struct VerifyCatalogParams {
    scope: Option<String>,
    kind: Option<String>,
    org: Option<String>,
    target_scope_org: Option<String>,
    include_revoked: bool,
}

struct QueuedCloudApi {
    portal_req_id: u32,
    method: String,
    path: String,
    body_json: Option<String>,
    verify_catalog: Option<VerifyCatalogParams>,
    expected_uid: Option<u32>,
    target: CloudApiTarget,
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

fn valid_publisher_key_id(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && val != "."
        && val != ".."
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn valid_ddi_slug(val: &str) -> bool {
    let b = val.as_bytes();
    let is_alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 64
        && is_alnum(b[0])
        && is_alnum(b[b.len() - 1])
        && b.iter().all(|&c| is_alnum(c) || c == b'-')
}

fn valid_ddi_version(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && !val.starts_with('.')
        && !val.contains("..")
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn valid_lower_hex_96(val: &str) -> bool {
    val.len() == 96
        && val
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_catalog_id(val: &str) -> bool {
    let mut parts = val.split(':');
    let (Some("ddi"), Some(org_seg), Some(slug), Some(version), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    (org_seg == "official_public" || valid_ddi_slug(org_seg))
        && valid_ddi_slug(slug)
        && valid_ddi_version(version)
}

fn valid_oci_ref(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 256
        && !val.contains("..")
        && val.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
}

fn valid_boot_artifact_rel_path(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 256
        && val.starts_with('/')
        && !val.contains("..")
        && !val.contains("//")
        && val.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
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
    next_cloud_api_id: u32,
    cloud_api_get_in_flight: Option<QueuedCloudApi>,
    cloud_api_mut_in_flight: Option<QueuedCloudApi>,
    cloud_api_get_queue: VecDeque<QueuedCloudApi>,
    cloud_api_mut_queue: VecDeque<QueuedCloudApi>,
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
        self.core.mounted_sysroots = os_services::settings::read_mounted_sysroots();
        let msg = self.core.snapshot_msg();
        self.send_doc_msg(&msg)
    }

    fn request_account_status(&mut self) -> Result<(), Errno> {
        if self.account_probe_in_flight
            || self.finalize_sa_key_in_flight
            || self.cloud_api_get_in_flight.is_some()
        {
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
        if self.account_probe_in_flight
            || self.finalize_sa_key_in_flight
            || self.cloud_api_get_in_flight.is_some()
        {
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

    fn alloc_cloud_api_id(&mut self) -> u32 {
        let mut id = self.next_cloud_api_id.wrapping_add(1);
        if id == 0 {
            id = 1;
        }
        self.next_cloud_api_id = id;
        id
    }

    fn pump_account_non_mutating(&mut self) -> Result<(), Errno> {
        if self.account_probe_in_flight
            || self.finalize_sa_key_in_flight
            || self.cloud_api_get_in_flight.is_some()
        {
            return Ok(());
        }
        if let Some(action) = self.pending_finalize_sa_key.take() {
            return self.send_or_queue_finalize_sa_key(action);
        }
        if let Some(item) = self.cloud_api_get_queue.pop_front() {
            let action = if let Some(ref vc) = item.verify_catalog {
                AccountPortalAction::VerifyCatalog {
                    request_id: item.portal_req_id,
                    scope: vc.scope.clone(),
                    kind: vc.kind.clone(),
                    org: vc.org.clone(),
                    target_scope_org: vc.target_scope_org.clone(),
                    include_revoked: vc.include_revoked,
                    expected_uid: item.expected_uid,
                }
            } else {
                AccountPortalAction::CloudApi {
                    request_id: item.portal_req_id,
                    method: item.method.clone(),
                    path: item.path.clone(),
                    body_json: None,
                    expected_uid: item.expected_uid,
                }
            };
            let req = ClientReq::Portal {
                surface_id: self.surface_id,
                request: PortalRequest::Account { action },
            };
            self.cloud_api_get_in_flight = Some(item);
            return self.queue_seat(PendingSeatReq::CloudApiGet, &req);
        }
        if self.pending_refresh {
            return self.request_account_status();
        }
        Ok(())
    }

    fn pump_account_mutating(&mut self) -> Result<(), Errno> {
        if self.mutating_in_flight || self.cloud_api_mut_in_flight.is_some() {
            return Ok(());
        }
        if let Some(item) = self.cloud_api_mut_queue.pop_front() {
            let req = ClientReq::Portal {
                surface_id: self.surface_id,
                request: PortalRequest::Account {
                    action: AccountPortalAction::CloudApi {
                        request_id: item.portal_req_id,
                        method: item.method.clone(),
                        path: item.path.clone(),
                        body_json: item.body_json.clone(),
                        expected_uid: item.expected_uid,
                    },
                },
            };
            self.cloud_api_mut_in_flight = Some(item);
            return self.queue_seat(PendingSeatReq::CloudApiMut, &req);
        }
        Ok(())
    }

    fn enqueue_cloud_api(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        target: CloudApiTarget,
    ) -> Result<(), Errno> {
        let expected_uid = self
            .core
            .cloud
            .context
            .as_ref()
            .filter(|c| c.signed_in)
            .map(|c| c.uid);
        self.enqueue_cloud_api_with_uid(method, path, body, expected_uid, target)
    }

    fn enqueue_cloud_api_with_uid(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        expected_uid: Option<u32>,
        target: CloudApiTarget,
    ) -> Result<(), Errno> {
        let method_upper = method.trim().to_ascii_uppercase();
        if !valid_cloud_api_method(&method_upper) || !valid_cloud_api_path(path) {
            return self.complete_cloud_api(
                target,
                400,
                json!({ "error": "invalid Cloud API method or path" }),
            );
        }
        let body_json = if method_upper == "GET" {
            None
        } else if let Some(val) = body.filter(|v| !v.is_null()) {
            match serde_json::to_string(&val) {
                Ok(s) if s.len() <= MAX_CLOUD_API_REQ_BODY_BYTES && !s.contains('\0') => Some(s),
                Ok(_) => {
                    return self.complete_cloud_api(
                        target,
                        413,
                        json!({ "error": "Cloud API request body exceeds limit" }),
                    );
                }
                Err(_) => {
                    return self.complete_cloud_api(
                        target,
                        400,
                        json!({ "error": "invalid Cloud API JSON body" }),
                    );
                }
            }
        } else {
            None
        };
        let portal_req_id = self.alloc_cloud_api_id();
        let queued = QueuedCloudApi {
            portal_req_id,
            method: method_upper.clone(),
            path: path.to_owned(),
            body_json,
            verify_catalog: None,
            expected_uid,
            target,
        };
        if method_upper == "GET" {
            if self.cloud_api_get_queue.len() >= 64 {
                return self.complete_cloud_api(
                    queued.target,
                    429,
                    json!({ "error": "too many queued Cloud API requests" }),
                );
            }
            self.cloud_api_get_queue.push_back(queued);
            self.pump_account_non_mutating()
        } else {
            if self.cloud_api_mut_queue.len() >= 16 {
                return self.complete_cloud_api(
                    queued.target,
                    429,
                    json!({ "error": "too many queued Cloud API mutations" }),
                );
            }
            self.cloud_api_mut_queue.push_back(queued);
            self.pump_account_mutating()
        }
    }

    fn complete_cloud_api(
        &mut self,
        target: CloudApiTarget,
        status: u16,
        body: Value,
    ) -> Result<(), Errno> {
        let err_text = || {
            body.get("error")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("HTTP {status}"))
        };
        match target {
            CloudApiTarget::Ui { req_id } => {
                self.send_doc_msg(&SettingsHostMsg::CloudApiReply {
                    req_id,
                    status,
                    body,
                })?;
            }
            CloudApiTarget::SetBreakGlass { disabled } => {
                self.core.busy = false;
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
                    self.core.error = Some(err_text());
                    self.push_snapshot()?;
                }
            }
            CloudApiTarget::CreateSysroot {
                org_slug,
                namespace_slug,
                slug,
                backing,
                bootable,
            } => {
                use abi::sysroot::LABEL_OS_BOOTABLE;
                if !(200..300).contains(&status) {
                    self.core.busy = false;
                    self.core.notice = None;
                    self.core.error = Some(err_text());
                    return self.push_snapshot();
                }
                let Some(sr) = body.get("sysroot") else {
                    self.core.busy = false;
                    self.core.notice = None;
                    self.core.error = Some("Cloud returned a missing sysroot record.".into());
                    return self.push_snapshot();
                };
                let expected_id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                if sr.get("id").and_then(Value::as_str) != Some(expected_id.as_str())
                    || sr.get("org_slug").and_then(Value::as_str) != Some(org_slug.as_str())
                    || sr.get("namespace_slug").and_then(Value::as_str)
                        != Some(namespace_slug.as_str())
                    || sr.get("slug").and_then(Value::as_str) != Some(slug.as_str())
                    || sr.get("backing").and_then(Value::as_str) != Some(backing.as_str())
                {
                    self.core.busy = false;
                    self.core.notice = None;
                    self.core.error = Some("Cloud returned a different or invalid sysroot.".into());
                    return self.push_snapshot();
                }
                let is_oci = matches!(backing, abi::sysroot::SysrootBacking::Oci);
                let bootable_label = sr
                    .get("labels")
                    .and_then(|l| l.get(LABEL_OS_BOOTABLE))
                    .and_then(Value::as_str);
                if !is_oci
                    && (!matches!(bootable_label, None | Some("false") | Some("0"))
                        || sr.get("bootable").and_then(Value::as_bool) == Some(true))
                {
                    self.core.busy = false;
                    self.core.notice = None;
                    self.core.error =
                        Some("Cloud did not confirm creation of a non-bootable sysroot.".into());
                    return self.push_snapshot();
                }
                if bootable && !is_oci {
                    let tenant = sr
                        .get("tenant")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let volume_id = sr
                        .get("volume_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let claim_generation = sr
                        .get("claim_generation")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let scope = self.core.cloud.scope.clone();
                    match bootstrap_sysroot_stage1(
                        &org_slug,
                        &namespace_slug,
                        &slug,
                        &expected_id,
                        backing,
                        tenant,
                        volume_id,
                        claim_generation,
                        Some(&scope),
                    ) {
                        Ok(expected_mp) => {
                            let patch_path = format!(
                                "/api/cloud/orgs/{org_slug}/namespaces/{namespace_slug}/sysroots/{slug}"
                            );
                            self.enqueue_cloud_api(
                                "PATCH",
                                &patch_path,
                                Some(json!({
                                    "labels": {
                                        abi::sysroot::LABEL_OS_BOOTABLE: "true",
                                        abi::sysroot::LABEL_OS_USR: abi::boot::OS_USR_IMAGE_CURRENT,
                                    }
                                })),
                                CloudApiTarget::BootstrapPatchLabel {
                                    org_slug,
                                    namespace_slug,
                                    slug,
                                    expected_mp,
                                },
                            )?;
                        }
                        Err(err) => {
                            self.core.busy = false;
                            self.core.notice = None;
                            self.core.error = Some(format!(
                                "Created claim \"{org_slug}/{namespace_slug}/{slug}\", but Make Bootable failed: {err}"
                            ));
                            self.core.bump_feedback();
                            self.push_snapshot()?;
                            self.request_account_status()?;
                        }
                    }
                } else {
                    self.core.busy = false;
                    self.core.error = None;
                    let gen_note = sr
                        .get("claim_generation")
                        .and_then(Value::as_u64)
                        .filter(|&g| g > 0)
                        .map(|g| format!(" (gen #{g})"))
                        .unwrap_or_default();
                    self.core.notice = Some(format!(
                        "Created {} claim \"{org_slug}/{namespace_slug}/{slug}\"{gen_note}.",
                        backing.as_str(),
                    ));
                    self.core.bump_feedback();
                    self.push_snapshot()?;
                    self.request_account_status()?;
                }
            }
            CloudApiTarget::BootstrapPatchLabel {
                org_slug,
                namespace_slug,
                slug,
                expected_mp,
            } => {
                use abi::sysroot::LABEL_OS_BOOTABLE;
                self.core.busy = false;
                let confirmed = (200..300).contains(&status)
                    && body
                        .get("sysroot")
                        .and_then(|s| s.get("labels"))
                        .and_then(|l| l.get(LABEL_OS_BOOTABLE))
                        .and_then(Value::as_str)
                        == Some("true");
                if confirmed {
                    self.core.error = None;
                    self.core.notice = Some(format!(
                        "Bootstrapped \"{org_slug}/{namespace_slug}/{slug}\" at {expected_mp} as a Bootable OS."
                    ));
                    self.core.bump_feedback();
                    self.push_snapshot()?;
                    self.request_account_status()?;
                } else {
                    self.core.notice = None;
                    self.core.error = Some(if (200..300).contains(&status) {
                        format!("Bootable label was not confirmed (HTTP {status}).")
                    } else {
                        err_text()
                    });
                    self.core.bump_feedback();
                    self.push_snapshot()?;
                }
            }
            CloudApiTarget::SaKeyProbeStart {
                org_slug,
                sa_id,
                label,
                expires_at,
            } => {
                let probe = os_services::settings::parse_cloud_ctl_identity(status, &body);
                match os_services::settings::capture_sa_key_binding(
                    self.core.cloud_identity_gen,
                    &self.core.cloud,
                    probe,
                ) {
                    Ok(binding) => {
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
                    Err(msg) => {
                        self.core.busy = false;
                        self.core.notice = None;
                        self.core.error = Some(msg);
                        self.push_snapshot()?;
                    }
                }
            }
            CloudApiTarget::SaKeyProbeCommit {
                key_request_id,
                kid,
                public_jwk_json,
                kem_public_key_b64,
                pending,
            } => {
                let probe = os_services::settings::parse_cloud_ctl_identity(status, &body);
                if let Err(mismatch_err) = os_services::settings::verify_sa_key_commit_binding(
                    &pending.binding,
                    self.core.cloud_identity_gen,
                    &self.core.cloud,
                    probe,
                ) {
                    self.core.busy = true;
                    return self.send_or_queue_finalize_sa_key(
                        AccountPortalAction::FinalizeSaKey {
                            key_request_id,
                            committed: false,
                            kid,
                            error: Some(mismatch_err),
                        },
                    );
                }
                let Ok(public_jwk) = serde_json::from_str::<Value>(&public_jwk_json) else {
                    self.core.busy = true;
                    return self.send_or_queue_finalize_sa_key(
                        AccountPortalAction::FinalizeSaKey {
                            key_request_id,
                            committed: false,
                            kid,
                            error: Some("Generated Service Account public JWK was malformed.".into()),
                        },
                    );
                };
                let mut req_body = json!({
                    "public_jwk": public_jwk,
                    "kem_public_key_b64": kem_public_key_b64,
                });
                if let Some(lbl) = pending
                    .label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    req_body["label"] = Value::String(lbl.to_owned());
                }
                if let Some(exp) = pending.expires_at {
                    req_body["expires_at"] = Value::Number(exp.into());
                }
                let path = format!(
                    "/api/cloud/orgs/{}/service-accounts/{}/keys",
                    pending.org_slug, pending.sa_id
                );
                let expected_uid = Some(pending.binding.ctl_identity.uid);
                self.enqueue_cloud_api_with_uid(
                    "POST",
                    &path,
                    Some(req_body),
                    expected_uid,
                    CloudApiTarget::SaKeyRegisterCommit {
                        key_request_id,
                        kid,
                    },
                )?;
            }
            CloudApiTarget::SaKeyRegisterCommit {
                key_request_id,
                kid,
            } => {
                let valid_ok_body = body.is_object()
                    && body.get("error").is_none()
                    && body
                        .get("key")
                        .and_then(|k| k.get("kid"))
                        .and_then(Value::as_str)
                        == Some(kid.as_str());
                let (committed, error) = if (200..300).contains(&status) && valid_ok_body {
                    (true, None)
                } else {
                    (false, Some(err_text()))
                };
                self.core.busy = true;
                self.send_or_queue_finalize_sa_key(AccountPortalAction::FinalizeSaKey {
                    key_request_id,
                    committed,
                    kid,
                    error,
                })?;
            }
        }
        Ok(())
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
        if self.mutating_in_flight || self.cloud_api_mut_in_flight.is_some() {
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
                    self.core.error = Some(
                        "Valid organization and service account identifiers are required.".into(),
                    );
                    return self.push_snapshot();
                }
                if self.mutating_in_flight
                    || self.cloud_api_mut_in_flight.is_some()
                    || self.finalize_sa_key_in_flight
                    || self.pending_finalize_sa_key.is_some()
                {
                    self.core.error = Some("Another settings action is already in progress.".into());
                    return self.push_snapshot();
                }
                // Codex H1: Probe live Cloud session identity via unprivileged AccountPortal::CloudApi
                // before initiating keypair generation (works even with `/dev/cloud-ctl` 0o600 root:root).
                self.core.busy = true;
                self.core.error = None;
                self.core.notice = None;
                self.push_snapshot()?;
                let initial_expected_uid = self
                    .core
                    .cloud
                    .context
                    .as_ref()
                    .filter(|c| c.signed_in)
                    .map(|c| c.uid);
                self.enqueue_cloud_api_with_uid(
                    "GET",
                    "/api/cloud/context",
                    None,
                    initial_expected_uid,
                    CloudApiTarget::SaKeyProbeStart {
                        org_slug,
                        sa_id,
                        label,
                        expires_at,
                    },
                )?;
            }
            SettingsUiMsg::CloudSudo { password } => {
                if password.is_empty() || password.len() > 512 || password.contains('\0') {
                    self.core.error = Some("Enter your Cloud password for step-up re-authentication.".into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::CloudSudo { password },
                })?;
            }
            SettingsUiMsg::GeneratePublisherKey {
                org_slug,
                label,
                custody_mode,
            } => {
                let org_slug = org_slug.trim().to_owned();
                let custody_mode = custody_mode.trim().to_owned();
                if !valid_sa_path_segment(&org_slug) {
                    self.core.error = Some("Valid organization slug is required.".into());
                    return self.push_snapshot();
                }
                if !matches!(custody_mode.as_str(), "wrapped" | "offline_ci") {
                    self.core.error = Some("Publisher key custody mode must be wrapped or offline_ci.".into());
                    return self.push_snapshot();
                }
                let label = label.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
                if label
                    .as_deref()
                    .is_some_and(|s| s.len() > 128 || s.chars().any(|c| c.is_control()))
                {
                    self.core.error = Some("Publisher key label must be at most 128 printable characters.".into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::GeneratePublisherKey {
                        org_slug,
                        label,
                        custody_mode,
                    },
                })?;
            }
            SettingsUiMsg::RewrapPublisherKey {
                org_slug,
                publisher_key_id,
            } => {
                let org_slug = org_slug.trim().to_owned();
                let publisher_key_id = publisher_key_id.trim().to_owned();
                if !valid_sa_path_segment(&org_slug) || !valid_publisher_key_id(&publisher_key_id) {
                    self.core.error = Some("Valid organization and publisher key ID are required.".into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::RewrapPublisherKey {
                        org_slug,
                        publisher_key_id,
                    },
                })?;
            }
            SettingsUiMsg::ApproveDekRequest {
                volume_id,
                request_id,
                tenant,
                requester_kem_kid_hex,
                requester_kem_pk_b64,
            } => {
                let volume_id = volume_id.trim().to_owned();
                let request_id = request_id.trim().to_owned();
                let tenant = tenant.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
                let requester_kem_kid_hex = requester_kem_kid_hex.trim().to_ascii_lowercase();
                let requester_kem_pk_b64 = requester_kem_pk_b64.trim().to_owned();
                if !valid_sa_path_segment(&volume_id)
                    || !valid_sa_path_segment(&request_id)
                    || tenant.as_deref().is_some_and(|t| !valid_sa_path_segment(t))
                    || requester_kem_kid_hex.is_empty()
                    || !requester_kem_kid_hex.bytes().all(|b| b.is_ascii_hexdigit())
                    || requester_kem_pk_b64.is_empty()
                {
                    self.core.error = Some("Invalid DEK request approval parameters.".into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::ApproveDekRequest {
                        volume_id,
                        request_id,
                        tenant,
                        requester_kem_kid_hex,
                        requester_kem_pk_b64,
                    },
                })?;
            }
            SettingsUiMsg::RotateVolumeDek { volume_id, tenant } => {
                let volume_id = volume_id.trim().to_owned();
                let tenant = tenant.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
                if !valid_sa_path_segment(&volume_id)
                    || tenant.as_deref().is_some_and(|t| !valid_sa_path_segment(t))
                {
                    self.core.error = Some("Valid volume identifier is required.".into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::RotateVolumeDek { volume_id, tenant },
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
                catalog_id,
                image_ref,
                bootable,
            } => {
                if let Err(err) = validate_sysroot_coords(&org_slug, &namespace_slug, &slug) {
                    self.core.notice = None;
                    self.core.error = Some(err);
                    return self.push_snapshot();
                }
                let catalog_id_clean = catalog_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let image_ref_clean = image_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let is_oci = matches!(backing, abi::sysroot::SysrootBacking::Oci);
                if is_oci {
                    if catalog_id_clean.is_none() && image_ref_clean.is_none() {
                        self.core.notice = None;
                        self.core.error = Some(
                            "Image-backed (oci) claims require a verified catalog_id or image_ref."
                                .into(),
                        );
                        return self.push_snapshot();
                    }
                    if let Some(ref cid) = catalog_id_clean
                        && !valid_catalog_id(cid)
                    {
                        self.core.notice = None;
                        self.core.error = Some(
                            "Invalid catalog_id (expected ddi:<org|official_public>:<slug>:<version>)."
                                .into(),
                        );
                        return self.push_snapshot();
                    }
                    if let Some(ref img) = image_ref_clean
                        && !valid_oci_ref(img)
                    {
                        self.core.notice = None;
                        self.core.error = Some("Invalid image_ref for OCI claim.".into());
                        return self.push_snapshot();
                    }
                }
                let mut payload = json!({
                    "slug": slug,
                    "backing": backing,
                    "bootable": if is_oci { bootable } else { false },
                });
                if is_oci
                    && let Some(obj) = payload.as_object_mut()
                {
                    if let Some(cid) = catalog_id_clean {
                        obj.insert("catalog_id".into(), Value::String(cid));
                    }
                    if let Some(img) = image_ref_clean {
                        obj.insert("image_ref".into(), Value::String(img));
                    }
                }
                let post_path = format!(
                    "/api/cloud/orgs/{org_slug}/namespaces/{namespace_slug}/sysroots"
                );
                self.core.busy = true;
                self.core.error = None;
                self.core.notice = None;
                self.push_snapshot()?;
                self.enqueue_cloud_api(
                    "POST",
                    &post_path,
                    Some(payload),
                    CloudApiTarget::CreateSysroot {
                        org_slug,
                        namespace_slug,
                        slug,
                        backing,
                        bootable,
                    },
                )?;
            }
            SettingsUiMsg::BootstrapSysroot {
                org_slug,
                namespace_slug,
                slug,
                sysroot_id,
                backing,
                tenant,
                volume_id,
                claim_generation,
            } => {
                self.core.busy = true;
                self.core.error = None;
                self.core.notice = None;
                self.push_snapshot()?;
                let scope = self.core.cloud.scope.clone();
                match bootstrap_sysroot_stage1(
                    &org_slug,
                    &namespace_slug,
                    &slug,
                    &sysroot_id,
                    backing,
                    tenant,
                    volume_id,
                    claim_generation,
                    Some(&scope),
                ) {
                    Ok(expected_mp) => {
                        let patch_path = format!(
                            "/api/cloud/orgs/{org_slug}/namespaces/{namespace_slug}/sysroots/{slug}"
                        );
                        self.push_snapshot()?;
                        self.enqueue_cloud_api(
                            "PATCH",
                            &patch_path,
                            Some(json!({
                                "labels": {
                                    abi::sysroot::LABEL_OS_BOOTABLE: "true",
                                    abi::sysroot::LABEL_OS_USR: abi::boot::OS_USR_IMAGE_CURRENT,
                                }
                            })),
                            CloudApiTarget::BootstrapPatchLabel {
                                org_slug,
                                namespace_slug,
                                slug,
                                expected_mp,
                            },
                        )?;
                    }
                    Err(err) => {
                        self.core.busy = false;
                        self.core.notice = None;
                        self.core.error = Some(err);
                        self.core.bump_feedback();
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
                claim_generation,
            } => {
                self.core.busy = true;
                self.core.error = None;
                self.core.notice = None;
                self.push_snapshot()?;
                let scope = self.core.cloud.scope.clone();
                match attach_sysroot_via_cloud_ctl(
                    &org_slug,
                    &namespace_slug,
                    &slug,
                    &sysroot_id,
                    backing,
                    tenant,
                    volume_id,
                    read_only,
                    claim_generation,
                    Some(&scope),
                ) {
                    Ok(resp) => {
                        self.core.busy = false;
                        self.core.error = None;
                        let gen_note = if claim_generation > 0 {
                            format!(" [gen #{claim_generation}]")
                        } else {
                            String::new()
                        };
                        self.core.notice = Some(format!(
                            "Attached {org_slug}/{namespace_slug}/{slug}{gen_note} at {}{}.",
                            resp.mountpoint,
                            if resp.read_only { " (ro)" } else { "" }
                        ));
                        self.core.bump_feedback();
                        self.push_snapshot()?;
                        self.request_account_status()?;
                    }
                    Err(err) => {
                        self.core.busy = false;
                        self.core.notice = None;
                        self.core.error = Some(err);
                        self.core.bump_feedback();
                        self.push_snapshot()?;
                    }
                }
            }
            SettingsUiMsg::UnmountSysroot {
                org_slug,
                namespace_slug,
                slug,
            } => {
                if let Err(err) = validate_sysroot_coords(&org_slug, &namespace_slug, &slug) {
                    self.core.notice = None;
                    self.core.error = Some(err);
                    self.core.bump_feedback();
                    self.push_snapshot()?;
                    return Ok(());
                }
                let target = format!("/mnt/sysroots/{org_slug}/{namespace_slug}/{slug}");
                self.core.busy = true;
                self.core.error = None;
                self.core.notice = None;
                self.push_snapshot()?;
                let umount_res = os_posix::batch(&[abi::Call::Umount2 {
                    target: target.clone(),
                    flags: 0,
                }])
                .map_err(|e| (os_posix::errno_of(&e), e.to_string()))
                .and_then(|rep| {
                    rep.results
                        .into_iter()
                        .next()
                        .ok_or_else(|| (Some(Errno::EIO), "empty umount reply".to_owned()))?
                        .into_result()
                        .map(|_| ())
                        .map_err(|e| (Some(e.errno), e.to_string()))
                });
                self.core.busy = false;
                match umount_res {
                    Ok(()) => {
                        self.core.error = None;
                        self.core.notice = Some(format!(
                            "Unmounted {org_slug}/{namespace_slug}/{slug} from {target}."
                        ));
                    }
                    Err((Some(Errno::EPERM | Errno::EACCES), _)) => {
                        self.core.notice = None;
                        self.core.error = Some(format!(
                            "Permission denied unmounting {target}. Unmount in Terminal with: sudo umount {target}"
                        ));
                    }
                    Err((Some(Errno::EBUSY), _)) => {
                        self.core.notice = None;
                        self.core.error = Some(format!(
                            "{target} is busy (an open file or terminal is using it). Close handles under {target} and retry."
                        ));
                    }
                    Err((_, msg)) => {
                        self.core.notice = None;
                        self.core.error = Some(format!("Failed unmounting {target}: {msg}"));
                    }
                }
                self.core.bump_feedback();
                self.push_snapshot()?;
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
                        "1.0.0-os",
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
                            "1.0.0-os".into(),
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
                    self.core.bump_feedback();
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
                self.core.bump_feedback();
                return self.push_snapshot();
            }
            SettingsUiMsg::SetBreakGlass { disabled } => {
                self.core.busy = true;
                self.core.error = None;
                self.core.notice = None;
                self.push_snapshot()?;
                self.enqueue_cloud_api(
                    "POST",
                    "/api/cloud/admin/break-glass",
                    Some(json!({ "disabled": disabled })),
                    CloudApiTarget::SetBreakGlass { disabled },
                )?;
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
                self.enqueue_cloud_api(&method, &path, body, CloudApiTarget::Ui { req_id })?;
            }
            SettingsUiMsg::SetBootDefault { entry_id } => {
                let trimmed = entry_id.trim();
                let local_id = if trimmed.is_empty() || trimmed.starts_with('-') {
                    Err(format!("Invalid boot entry ID: {entry_id}"))
                } else {
                    match abi::boot::parse_local_or_qualified_bls_id(trimmed) {
                        Ok((abi::boot::BlsEntrySource::Local, id)) => Ok(id),
                        Ok((abi::boot::BlsEntrySource::Cloud { .. }, _)) => Err(
                            "Cloud ESP entries cannot be pinned directly into local /boot/loader/loader.conf; select them from Stage 0 or save a local entry."
                                .into(),
                        ),
                        Err(_) => Err(format!("Invalid boot entry ID: {entry_id}")),
                    }
                };
                match local_id {
                    Err(msg) => {
                        self.core.notice = None;
                        self.core.error = Some(msg);
                    }
                    Ok(id) => match run_bootctl_cmd(
                        self.uid,
                        &["set-default".into(), "--".into(), id.clone()],
                    ) {
                        Ok(()) => {
                            self.core.error = None;
                            self.core.notice =
                                Some(format!("Default boot entry set to local:{id}"));
                        }
                        Err(e) => {
                            self.core.notice = None;
                            self.core.error = Some(e);
                        }
                    },
                }
                self.push_snapshot()?;
            }
            SettingsUiMsg::SetBootOneshot { entry_id } => {
                let trimmed = entry_id.trim();
                let parsed = if trimmed.is_empty() {
                    Ok(None)
                } else if trimmed.starts_with('-') {
                    Err(format!("Invalid one-shot boot entry ID: {entry_id}"))
                } else {
                    match abi::boot::parse_local_or_qualified_bls_id(trimmed) {
                        Ok((abi::boot::BlsEntrySource::Local, id)) => Ok(Some(id)),
                        Ok((abi::boot::BlsEntrySource::Cloud { .. }, _)) => Err(
                            "Cloud ESP entries cannot be written as local /boot oneshot targets."
                                .into(),
                        ),
                        Err(_) => Err(format!("Invalid one-shot boot entry ID: {entry_id}")),
                    }
                };
                match parsed {
                    Err(msg) => {
                        self.core.notice = None;
                        self.core.error = Some(msg);
                    }
                    Ok(maybe_id) => {
                        let args = match maybe_id.as_ref() {
                            None => vec!["set-oneshot".into()],
                            Some(id) => vec!["set-oneshot".into(), "--".into(), id.clone()],
                        };
                        match run_bootctl_cmd(self.uid, &args) {
                            Ok(()) => {
                                self.core.error = None;
                                self.core.notice = Some(match maybe_id {
                                    None => "Cleared one-shot boot entry".into(),
                                    Some(id) => format!("Scheduled one-shot boot into local:{id}"),
                                });
                            }
                            Err(e) => {
                                self.core.notice = None;
                                self.core.error = Some(e);
                            }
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
            SettingsUiMsg::AddBootEntry {
                entry_id,
                title,
                version,
                options,
                linux,
                initrd,
                sort_key,
                set_default,
            } => {
                let raw_id = entry_id.trim();
                let bare_id = if raw_id.starts_with('-') || raw_id.is_empty() {
                    Err("Valid BLS entry filename (e.g. os-ddi-app.conf) is required.".to_owned())
                } else {
                    let normalized = if raw_id.ends_with(".conf") {
                        raw_id.to_owned()
                    } else {
                        format!("{raw_id}.conf")
                    };
                    match abi::boot::parse_local_or_qualified_bls_id(&normalized) {
                        Ok((abi::boot::BlsEntrySource::Local, id)) => Ok(id),
                        _ => Err(format!("Invalid local BLS entry ID: {entry_id}")),
                    }
                };
                let title_clean = title.trim().to_owned();
                let version_clean = version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("1.0.0-os")
                    .to_owned();
                let linux_clean = linux
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/vmlinuz-os-wasm")
                    .to_owned();
                let initrd_clean = initrd
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/initramfs-os.img")
                    .to_owned();
                let sort_key_clean = sort_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("os-catalog")
                    .to_owned();
                let opts_clean = options.trim().to_owned();

                let validation: Result<String, String> = bare_id.and_then(|id| {
                    if title_clean.is_empty()
                        || title_clean.len() > 128
                        || title_clean.chars().any(char::is_control)
                    {
                        return Err(
                            "Boot entry title must be 1..=128 printable characters.".into()
                        );
                    }
                    if version_clean.len() > 128
                        || version_clean.chars().any(char::is_control)
                        || version_clean.starts_with('-')
                    {
                        return Err("Invalid boot entry version.".into());
                    }
                    if !valid_boot_artifact_rel_path(&linux_clean)
                        || !valid_boot_artifact_rel_path(&initrd_clean)
                    {
                        return Err("Kernel/UKI and initrd paths must be safe absolute paths.".into());
                    }
                    if !valid_sa_path_segment(&sort_key_clean) || sort_key_clean.starts_with('-') {
                        return Err("Invalid BLS sort-key.".into());
                    }
                    if opts_clean.is_empty()
                        || !abi::boot::valid_boot_cmdline(&opts_clean)
                        || !opts_clean.split_whitespace().any(|t| t.starts_with("root="))
                    {
                        return Err(
                            "Boot entry options must be a valid cmdline containing root=...".into(),
                        );
                    }
                    Ok(id)
                });
                match validation {
                    Err(msg) => {
                        self.core.notice = None;
                        self.core.error = Some(msg);
                    }
                    Ok(id) => {
                        let cmd_res = run_bootctl_cmd(
                            self.uid,
                            &[
                                "add".into(),
                                id.clone(),
                                "--title".into(),
                                title_clean.clone(),
                                "--linux".into(),
                                linux_clean,
                                "--initrd".into(),
                                initrd_clean,
                                "--version".into(),
                                version_clean,
                                "--sort-key".into(),
                                sort_key_clean,
                                "--options".into(),
                                opts_clean,
                            ],
                        )
                        .and_then(|()| {
                            if set_default {
                                run_bootctl_cmd(
                                    self.uid,
                                    &["set-default".into(), "--".into(), id.clone()],
                                )
                            } else {
                                Ok(())
                            }
                        });
                        match cmd_res {
                            Ok(()) => {
                                self.core.error = None;
                                self.core.notice = Some(if set_default {
                                    format!(
                                        "Added boot entry local:{id} (\"{title_clean}\") and set as default."
                                    )
                                } else {
                                    format!("Added boot entry local:{id} (\"{title_clean}\").")
                                });
                            }
                            Err(e) => {
                                self.core.notice = None;
                                self.core.error = Some(format!("Failed adding boot entry: {e}"));
                            }
                        }
                    }
                }
                self.push_snapshot()?;
            }
            SettingsUiMsg::VerifyCatalog {
                req_id,
                scope,
                kind,
                org,
                target_scope_org,
                include_revoked,
            } => {
                let scope_clean = scope
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let kind_clean = kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let org_clean = org
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let target_scope_org_clean = target_scope_org
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if scope_clean
                    .as_deref()
                    .is_some_and(|s| !matches!(s, "official_public" | "private" | "org"))
                {
                    return self.complete_cloud_api(
                        CloudApiTarget::Ui { req_id },
                        400,
                        json!({ "error": "Invalid catalog scope filter (allowed: official_public, private, org)." }),
                    );
                }
                if kind_clean
                    .as_deref()
                    .is_some_and(|k| !matches!(k, "rootfs" | "boot" | "sysext" | "confext" | "home"))
                {
                    return self.complete_cloud_api(
                        CloudApiTarget::Ui { req_id },
                        400,
                        json!({ "error": "Invalid DDI kind filter." }),
                    );
                }
                if org_clean
                    .as_deref()
                    .is_some_and(|o| !valid_sa_path_segment(o))
                {
                    return self.complete_cloud_api(
                        CloudApiTarget::Ui { req_id },
                        400,
                        json!({ "error": "Invalid organization filter slug." }),
                    );
                }
                if target_scope_org_clean
                    .as_deref()
                    .is_some_and(|o| !valid_sa_path_segment(o))
                {
                    return self.complete_cloud_api(
                        CloudApiTarget::Ui { req_id },
                        400,
                        json!({ "error": "Invalid target organization scope slug." }),
                    );
                }
                if self.cloud_api_get_queue.len() >= 64 {
                    return self.complete_cloud_api(
                        CloudApiTarget::Ui { req_id },
                        429,
                        json!({ "error": "too many queued Cloud API requests" }),
                    );
                }
                let expected_uid = self
                    .core
                    .cloud
                    .context
                    .as_ref()
                    .filter(|c| c.signed_in)
                    .map(|c| c.uid);
                let portal_req_id = self.alloc_cloud_api_id();
                self.cloud_api_get_queue.push_back(QueuedCloudApi {
                    portal_req_id,
                    method: "GET".into(),
                    path: "/api/cloud/catalog".into(),
                    body_json: None,
                    verify_catalog: Some(VerifyCatalogParams {
                        scope: scope_clean,
                        kind: kind_clean,
                        org: org_clean,
                        target_scope_org: target_scope_org_clean,
                        include_revoked,
                    }),
                    expected_uid,
                    target: CloudApiTarget::Ui { req_id },
                });
                self.pump_account_non_mutating()?;
            }
            SettingsUiMsg::PublishCatalogDdi {
                org_slug,
                publisher_key_id,
                scope,
                kind,
                slug,
                version,
                root_digest_sha384,
                tenant,
                volume_id,
                oci_ref,
                delegation_id,
                description,
                architecture,
                size_bytes,
            } => {
                let org_slug = org_slug.trim().to_owned();
                let publisher_key_id = publisher_key_id.trim().to_owned();
                let scope = scope.trim().to_owned();
                let kind = kind.trim().to_owned();
                let slug = slug.trim().to_owned();
                let version = version.trim().to_owned();
                let root_digest_sha384 = root_digest_sha384.trim().to_ascii_lowercase();
                let tenant = tenant
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let volume_id = volume_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let oci_ref = oci_ref
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let delegation_id = delegation_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let description = description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let architecture = architecture
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                let err_msg: Option<&'static str> = if !matches!(
                    scope.as_str(),
                    "official_public" | "private" | "org"
                ) {
                    Some("Only official_public, private, and org catalog scopes are allowed (3rd-party public images are disabled).")
                } else if !matches!(
                    kind.as_str(),
                    "rootfs" | "boot" | "sysext" | "confext" | "home"
                ) {
                    Some("DDI kind must be rootfs, boot, sysext, confext, or home.")
                } else if !valid_sa_path_segment(&org_slug) || org_slug.len() > 64 {
                    Some("Valid organization / workspace slug is required.")
                } else if !valid_publisher_key_id(&publisher_key_id) {
                    Some("Valid publisher key ID is required.")
                } else if !valid_ddi_slug(&slug) {
                    Some("DDI slug must be 1-64 lowercase letters, digits, and hyphens.")
                } else if !valid_ddi_version(&version) {
                    Some("Invalid DDI version string.")
                } else if !valid_lower_hex_96(&root_digest_sha384) {
                    Some("root_digest_sha384 must be 96 lowercase hex characters (SHA-384).")
                } else if tenant.is_some() != volume_id.is_some() {
                    Some("tenant and volume_id must both be specified or both omitted.")
                } else if tenant.as_deref().is_some_and(|t| {
                    t.len() > 64
                        || !t
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }) {
                    Some("Invalid tenant identifier.")
                } else if volume_id.as_deref().is_some_and(|v| !valid_sa_path_segment(v)) {
                    Some("Invalid volume_id.")
                } else if oci_ref.as_deref().is_some_and(|r| !valid_oci_ref(r)) {
                    Some("Invalid oci_ref.")
                } else if delegation_id.is_some() && scope != "official_public" {
                    Some("Cold-root delegation_id is restricted strictly to official_public scope.")
                } else if delegation_id
                    .as_deref()
                    .is_some_and(|d| !valid_sa_path_segment(d))
                {
                    Some("Invalid delegation_id.")
                } else if description
                    .as_deref()
                    .is_some_and(|d| d.len() > 512 || d.chars().any(char::is_control))
                {
                    Some("Description must be at most 512 printable characters.")
                } else if architecture
                    .as_deref()
                    .is_some_and(|a| !valid_sa_path_segment(a) || a.len() > 64)
                {
                    Some("Invalid architecture string.")
                } else {
                    None
                };
                if let Some(msg) = err_msg {
                    self.core.notice = None;
                    self.core.error = Some(msg.into());
                    return self.push_snapshot();
                }
                self.send_mutating_portal(PortalRequest::Account {
                    action: AccountPortalAction::PublishCatalogDdi {
                        org_slug,
                        publisher_key_id,
                        scope,
                        kind,
                        slug,
                        version,
                        root_digest_sha384,
                        tenant,
                        volume_id,
                        oci_ref,
                        delegation_id,
                        description,
                        architecture,
                        size_bytes,
                    },
                })?;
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
                            AccountPortalOutcome::CloudApiResult {
                                request_id,
                                http_status,
                                body_json,
                            } => {
                                let item = if self
                                    .cloud_api_get_in_flight
                                    .as_ref()
                                    .is_some_and(|p| p.portal_req_id == request_id)
                                {
                                    self.cloud_api_get_in_flight.take()
                                } else if self
                                    .cloud_api_mut_in_flight
                                    .as_ref()
                                    .is_some_and(|p| p.portal_req_id == request_id)
                                {
                                    self.cloud_api_mut_in_flight.take()
                                } else {
                                    None
                                };
                                if let Some(item) = item {
                                    let parsed = if body_json.trim().is_empty() {
                                        json!({})
                                    } else {
                                        serde_json::from_str::<Value>(&body_json)
                                            .unwrap_or_else(|_| json!({ "raw": body_json }))
                                    };
                                    self.complete_cloud_api(item.target, http_status, parsed)?;
                                }
                                self.pump_account_non_mutating()?;
                                self.pump_account_mutating()?;
                            }
                            AccountPortalOutcome::SaKeyGenerated {
                                key_request_id,
                                kid,
                                public_jwk_json,
                                kem_public_key_b64,
                            } => {
                                // Codex H1: Re-verify live Cloud account identity via unprivileged
                                // AccountPortal::CloudApi before posting public key material, then
                                // notify the host to display (on success + matching account) or zeroize.
                                self.mutating_in_flight = false;
                                match self.pending_sa_key.take() {
                                    None => {
                                        self.core.busy = true;
                                        self.send_or_queue_finalize_sa_key(
                                            AccountPortalAction::FinalizeSaKey {
                                                key_request_id,
                                                committed: false,
                                                kid,
                                                error: Some(
                                                    "No pending Service Account key request matched."
                                                        .into(),
                                                ),
                                            },
                                        )?;
                                    }
                                    Some(pending) => {
                                        self.core.busy = true;
                                        let expected_uid = Some(pending.binding.ctl_identity.uid);
                                        self.enqueue_cloud_api_with_uid(
                                            "GET",
                                            "/api/cloud/context",
                                            None,
                                            expected_uid,
                                            CloudApiTarget::SaKeyProbeCommit {
                                                key_request_id,
                                                kid,
                                                public_jwk_json,
                                                kem_public_key_b64,
                                                pending,
                                            },
                                        )?;
                                    }
                                }
                                self.pump_account_mutating()?;
                            }
                            other => {
                                if self.finalize_sa_key_in_flight
                                    && !matches!(other, AccountPortalOutcome::State { .. })
                                {
                                    self.finalize_sa_key_in_flight = false;
                                    self.core.apply_account_outcome(other);
                                    self.push_snapshot()?;
                                    self.pump_account_non_mutating()?;
                                } else if self.pending_sa_key.is_some()
                                    && self.account_probe_in_flight
                                    && matches!(other, AccountPortalOutcome::State { .. })
                                {
                                    // Background AccountProbe returned while CreateSaKey is still running.
                                    self.account_probe_in_flight = false;
                                    self.core.apply_account_outcome(other);
                                    self.core.busy = true;
                                    self.push_snapshot()?;
                                    self.pump_account_non_mutating()?;
                                } else if self.mutating_in_flight && self.core.busy {
                                    self.mutating_in_flight = false;
                                    self.pending_sa_key = None;
                                    self.core.apply_account_outcome(other);
                                    self.push_snapshot()?;
                                    self.pump_account_non_mutating()?;
                                    self.pump_account_mutating()?;
                                } else if matches!(
                                    other,
                                    AccountPortalOutcome::Canceled { .. }
                                        | AccountPortalOutcome::Error { .. }
                                ) && (self.cloud_api_mut_in_flight.is_some()
                                    || self.cloud_api_get_in_flight.is_some())
                                {
                                    let (http_status, detail) = match other {
                                        AccountPortalOutcome::Canceled { errno } => {
                                            (499, format!("Request cancelled ({})", errno.text()))
                                        }
                                        AccountPortalOutcome::Error { errno, detail } => (
                                            if errno == Errno::EACCES { 403 } else { 502 },
                                            if detail.is_empty() {
                                                errno.text().into()
                                            } else {
                                                detail
                                            },
                                        ),
                                        _ => (502, "Unexpected portal outcome".into()),
                                    };
                                    if let Some(item) = self
                                        .cloud_api_mut_in_flight
                                        .take()
                                        .or_else(|| self.cloud_api_get_in_flight.take())
                                    {
                                        self.complete_cloud_api(
                                            item.target,
                                            http_status,
                                            json!({ "error": detail }),
                                        )?;
                                    }
                                    self.pump_account_non_mutating()?;
                                    self.pump_account_mutating()?;
                                } else {
                                    self.account_probe_in_flight = false;
                                    let keep_busy = self.pending_finalize_sa_key.is_some();
                                    self.core.apply_account_outcome(other);
                                    if keep_busy {
                                        self.core.busy = true;
                                    }
                                    self.push_snapshot()?;
                                    self.pump_account_non_mutating()?;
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
                                self.pump_account_non_mutating()?;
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
                                self.pump_account_mutating()?;
                            }
                            Some(PendingSeatReq::FinalizeSaKey) => {
                                self.finalize_sa_key_in_flight = false;
                                self.core.busy = false;
                                self.core.error = Some(format!(
                                    "Failed finalizing Service Account key ({}).",
                                    errno.text()
                                ));
                                self.push_snapshot()?;
                                self.pump_account_non_mutating()?;
                            }
                            Some(PendingSeatReq::CloudApiGet) => {
                                if let Some(item) = self.cloud_api_get_in_flight.take() {
                                    let (st, msg) = portal_errno_to_http(errno);
                                    self.complete_cloud_api(item.target, st, json!({ "error": msg }))?;
                                }
                                self.pump_account_non_mutating()?;
                            }
                            Some(PendingSeatReq::CloudApiMut) => {
                                if let Some(item) = self.cloud_api_mut_in_flight.take() {
                                    let (st, msg) = portal_errno_to_http(errno);
                                    self.complete_cloud_api(item.target, st, json!({ "error": msg }))?;
                                }
                                self.pump_account_mutating()?;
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

fn portal_errno_to_http(errno: Errno) -> (u16, String) {
    match errno {
        Errno::EACCES | Errno::EPERM => (
            403,
            "Permission denied. Click the button again to confirm.".into(),
        ),
        Errno::EINVAL => (400, "Invalid Cloud API request.".into()),
        Errno::E2BIG => (413, "Cloud API payload too large.".into()),
        Errno::EBUSY => (429, "Another portal request is already in progress.".into()),
        other => (502, format!("Cloud API portal failed ({})", other.text())),
    }
}

fn build_cloud_attach_ioctl_arg(
    req: &abi::sysroot::CloudAttachSysrootReq,
    claim_generation: u64,
) -> Result<Value, String> {
    let mut arg = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if claim_generation > 0
        && let Some(obj) = arg.as_object_mut()
    {
        // Forward monotonic `cloudfs` claim generation (`#994` §2) cleanly across the ioctl boundary.
        obj.insert("claim_generation".into(), Value::Number(claim_generation.into()));
    }
    Ok(arg)
}

fn format_cloud_ctl_attach_error(
    errno: Option<Errno>,
    raw_msg: &str,
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
    read_only: bool,
) -> String {
    let is_eacces = matches!(errno, Some(Errno::EACCES | Errno::EPERM))
        || raw_msg.contains("EACCES")
        || raw_msg.to_ascii_lowercase().contains("permission denied");
    if is_eacces {
        let ro_flag = if read_only { " --ro" } else { "" };
        format!(
            "Permission denied opening /dev/cloud-ctl (0600 root:root). Attach in Terminal with: sudo sysrootctl attach {org_slug} {namespace_slug} {slug}{ro_flag}"
        )
    } else {
        format!("cloud-ctl open failed: {raw_msg}")
    }
}

fn format_cloud_attach_ioctl_error(
    errno: Option<Errno>,
    raw_msg: &str,
    req: &abi::sysroot::CloudAttachSysrootReq,
    scope: Option<&abi::auth_v2::RemoteScope>,
) -> String {
    use abi::sysroot::SysrootBacking;
    let coords = format!("{}/{}/{}", req.org_slug, req.namespace_slug, req.slug);
    match errno {
        Some(Errno::EACCES | Errno::EPERM) => {
            if let Some(sc) = scope {
                if matches!(req.backing, SysrootBacking::Cowfs) && !sc.volumes {
                    return "Cloud session does not include the 'Volumes' scope. Sign out of Cloud and sign back in with 'Volumes' checked.".into();
                }
                if matches!(req.backing, SysrootBacking::Cloudfs) && !sc.cloud_fs {
                    return "Cloud session does not include the 'Cloud filesystem' scope. Sign out of Cloud and sign back in with 'Cloud filesystem (cloudfs)' checked.".into();
                }
                let vol_forced_ro = matches!(req.backing, SysrootBacking::Cowfs)
                    && (sc.volumes_ro
                        || req
                            .volume_id
                            .as_deref()
                            .is_some_and(|v| sc.ro_volume_ids.iter().any(|r| r == v)));
                if !req.read_only && (sc.sysroot_ro || vol_forced_ro) {
                    return format!(
                        "This Cloud session is pinned read-only for '{coords}'. Sign out of Cloud and sign back in with write access, or check 'Read-only'."
                    );
                }
            }
            format!(
                "Access denied attaching '{coords}' ({raw_msg}). Check your Cloud session scopes (Volumes / Cloud filesystem) and org permissions."
            )
        }
        Some(Errno::EBUSY) => format!(
            "Claim '{coords}' is currently locked by another active exclusive writer lease (EBUSY). If another tab is open or you refreshed without unmounting, wait up to 60s for the lease to expire and retry, or attach Read-only."
        ),
        Some(Errno::ENOENT) => {
            if matches!(req.backing, SysrootBacking::Cowfs) && req.read_only {
                format!(
                    "Volume '{coords}' has not been formatted yet (ENOENT). Uncheck 'Read-only' and click Attach (or Make Bootable) once to initialize it."
                )
            } else {
                format!("Backing store for '{coords}' was not found ({raw_msg}).")
            }
        }
        _ => format!("Failed attaching '{coords}': {raw_msg}"),
    }
}

fn invoke_cloud_attach(
    req: &abi::sysroot::CloudAttachSysrootReq,
    claim_generation: u64,
    scope: Option<&abi::auth_v2::RemoteScope>,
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
    .map_err(|e| {
        format_cloud_ctl_attach_error(
            os_posix::errno_of(&e),
            &e.to_string(),
            &req.org_slug,
            &req.namespace_slug,
            &req.slug,
            req.read_only,
        )
    })?;
    let opened = open_reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))
        .and_then(|r| r.into_result())
        .map_err(|e| {
            format_cloud_ctl_attach_error(
                Some(e.errno),
                &e.to_string(),
                &req.org_slug,
                &req.namespace_slug,
                &req.slug,
                req.read_only,
            )
        })?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cloud-ctl returned no fd".to_owned())? as u32;
    let res = build_cloud_attach_ioctl_arg(req, claim_generation)
        .and_then(|arg| {
            os_posix::batch(&[abi::Call::Ioctl {
                fd: fd.into(),
                request: CLOUD_ATTACH_IOCTL,
                arg,
            }])
            .map_err(|e| {
                format_cloud_attach_ioctl_error(os_posix::errno_of(&e), &e.to_string(), req, scope)
            })
        })
        .and_then(|rep| {
            rep.results
                .into_iter()
                .next()
                .ok_or_else(|| "empty ioctl reply".to_owned())?
                .into_result()
                .map_err(|e| {
                    format_cloud_attach_ioctl_error(Some(e.errno), &e.to_string(), req, scope)
                })
        })
        .and_then(|raw| {
            serde_json::from_value::<CloudAttachSysrootResp>(raw).map_err(|e| e.to_string())
        });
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
    claim_generation: u64,
    scope: Option<&abi::auth_v2::RemoteScope>,
) -> Result<abi::sysroot::CloudAttachSysrootResp, String> {
    validate_sysroot_coords(org_slug, namespace_slug, slug)?;
    if sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID {
        return Err(
            "Legacy shared sysroot sr:default:default:default is retired; select an explicit storage claim."
                .into(),
        );
    }
    if matches!(backing, abi::sysroot::SysrootBacking::Cloudfs) && claim_generation == 0 {
        return Err(
            "CloudFS claim generation is unavailable; refresh claims before attaching (requires claim_generation >= 1)."
                .into(),
        );
    }
    let effective_read_only = if matches!(backing, abi::sysroot::SysrootBacking::Oci) {
        true
    } else {
        read_only
    };
    invoke_cloud_attach(
        &abi::sysroot::CloudAttachSysrootReq {
            sysroot_id: sysroot_id.to_owned(),
            org_slug: org_slug.to_owned(),
            namespace_slug: namespace_slug.to_owned(),
            slug: slug.to_owned(),
            backing,
            tenant,
            volume_id,
            read_only: effective_read_only,
            mountpoint: None,
            claim_generation,
        },
        claim_generation,
        scope,
    )
}

#[allow(clippy::too_many_arguments)]
fn bootstrap_sysroot_stage1(
    org_slug: &str,
    namespace_slug: &str,
    slug: &str,
    sysroot_id: &str,
    backing: abi::sysroot::SysrootBacking,
    tenant: Option<String>,
    volume_id: Option<String>,
    claim_generation: u64,
    scope: Option<&abi::auth_v2::RemoteScope>,
) -> Result<String, String> {
    use abi::sysroot::SysrootBacking;
    validate_sysroot_coords(org_slug, namespace_slug, slug)?;
    if matches!(backing, SysrootBacking::Oci) {
        return Err("Cannot bootstrap an immutable OCI sysroot.".into());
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
        claim_generation,
        scope,
    )?;
    let expected_mp = format!("/mnt/sysroots/{org_slug}/{namespace_slug}/{slug}");
    if attached.mountpoint != expected_mp || attached.read_only {
        return Err(format!("Expected a writable sysroot at {expected_mp}."));
    }
    let root_spec = format!(
        "{}:sr:{org_slug}:{namespace_slug}:{slug}",
        backing.as_str()
    );
    let argv = vec![
        "/usr/bin/sysrootctl".to_owned(),
        "init-root".to_owned(),
        expected_mp.clone(),
        "--root".to_owned(),
        root_spec,
        "--hostname".to_owned(),
        slug.to_owned(),
        "--verify-bootable".to_owned(),
    ];
    let child = os_posix::process::spawn(&argv, os_posix::process::Stdin::Null)
        .map_err(|e| format!("failed to launch sysrootctl init-root: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("sysrootctl init-root wait failed: {e}"))?;
    if status.code() != Some(0) {
        return Err(format!(
            "sysrootctl init-root --verify-bootable failed (status {})",
            status.code().unwrap_or(1)
        ));
    }
    Ok(expected_mp)
}

fn resolve_user_home(uid: u32) -> String {
    if let Some((_name, home)) = os_services::userdb::lookup_passwd_by_uid(uid)
        && !home.is_empty()
    {
        return home;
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
        "/".into()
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
        next_cloud_api_id: 0,
        cloud_api_get_in_flight: None,
        cloud_api_mut_in_flight: None,
        cloud_api_get_queue: VecDeque::new(),
        cloud_api_mut_queue: VecDeque::new(),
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
    fn cloud_attach_ioctl_arg_carries_claim_generation_and_formats_eacces() {
        let req = abi::sysroot::CloudAttachSysrootReq {
            sysroot_id: "sr:acme:default:shared".into(),
            org_slug: "acme".into(),
            namespace_slug: "default".into(),
            slug: "shared".into(),
            backing: abi::sysroot::SysrootBacking::Cloudfs,
            tenant: Some("org-acme".into()),
            volume_id: None,
            read_only: true,
            mountpoint: None,
            claim_generation: 0,
        };
        let with_gen = build_cloud_attach_ioctl_arg(&req, 4).expect("attach arg with generation");
        assert_eq!(with_gen["claim_generation"], 4);
        assert_eq!(with_gen["sysroot_id"], "sr:acme:default:shared");

        let zero_gen = build_cloud_attach_ioctl_arg(&req, 0).expect("attach arg without generation");
        assert_eq!(zero_gen["claim_generation"], 0);

        let msg = format_cloud_ctl_attach_error(
            Some(Errno::EACCES),
            "Permission denied",
            "acme",
            "default",
            "shared",
            true,
        );
        assert!(msg.contains("0600 root:root"));
        assert!(msg.contains("sudo sysrootctl attach acme default shared --ro"));

        let retired = attach_sysroot_via_cloud_ctl(
            "default",
            "default",
            "default",
            abi::sysroot::DEFAULT_SYSROOT_ID,
            abi::sysroot::SysrootBacking::Cloudfs,
            None,
            None,
            false,
            1,
            None,
        )
        .unwrap_err();
        assert!(retired.contains("retired"));

        let cowfs_req = abi::sysroot::CloudAttachSysrootReq {
            sysroot_id: "sr:personal-0:default:1".into(),
            org_slug: "personal-0".into(),
            namespace_slug: "default".into(),
            slug: "1".into(),
            backing: abi::sysroot::SysrootBacking::Cowfs,
            tenant: Some("org-personal-0".into()),
            volume_id: Some("sr_personal-0_default_1".into()),
            read_only: false,
            mountpoint: None,
            claim_generation: 0,
        };
        let no_vol_scope = abi::auth_v2::RemoteScope::default();
        let no_vol_msg = format_cloud_attach_ioctl_error(
            Some(Errno::EACCES),
            "EACCES",
            &cowfs_req,
            Some(&no_vol_scope),
        );
        assert!(no_vol_msg.contains("'Volumes' scope"));

        let ro_scope = abi::auth_v2::RemoteScope {
            volumes: true,
            volumes_ro: true,
            ..Default::default()
        };
        let ro_msg = format_cloud_attach_ioctl_error(
            Some(Errno::EACCES),
            "EACCES",
            &cowfs_req,
            Some(&ro_scope),
        );
        assert!(ro_msg.contains("pinned read-only"));

        let busy_msg = format_cloud_attach_ioctl_error(
            Some(Errno::EBUSY),
            "EBUSY",
            &cowfs_req,
            Some(&abi::auth_v2::RemoteScope {
                volumes: true,
                ..Default::default()
            }),
        );
        assert!(busy_msg.contains("exclusive writer lease"));
        assert!(busy_msg.contains("60s"));

        let no_cfs_msg = format_cloud_attach_ioctl_error(
            Some(Errno::EACCES),
            "EACCES",
            &req,
            Some(&no_vol_scope),
        );
        assert!(no_cfs_msg.contains("'Cloud filesystem' scope"));

        let unfmt_ro_req = abi::sysroot::CloudAttachSysrootReq {
            read_only: true,
            ..cowfs_req
        };
        let enoent_msg = format_cloud_attach_ioctl_error(
            Some(Errno::ENOENT),
            "ENOENT",
            &unfmt_ro_req,
            None,
        );
        assert!(enoent_msg.contains("has not been formatted yet"));
    }
}
