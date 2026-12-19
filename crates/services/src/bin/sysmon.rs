//! `/usr/bin/sysmon`: builtin unprivileged System Monitor / Control Plane GUI process.
//!
//! Connects to `/run/gui/seat0.sock` over `AF_UNIX`, renders inside a sealed Document surface
//! (`/usr/share/gui/sysmon/sysmon.json`), speaks directly to all 8 `/run/systemd/io.systemd.*`
//! Varlink sockets over `AF_UNIX` (verifying `stream.peer_cred()?.uid == 0` on every connection),
//! enforces single-instance IPC over `/run/user/<uid>/sysmon.sock`, and copies deterministic
//! OpenAPI 3.1.0 / `.varlink` IDL schemas directly via `ClientReq::ClipboardWrite`.
//!
//! Zero host portals (`ClientReq::Portal`) and zero `gui_*` Wasm imports/exports.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use abi::socket::{MSG_DONTWAIT, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_NONBLOCK};
use abi::{Call, Errno, Stat};
use os_gui_proto::{
    ClientEvent, ClientReq, DocumentSource, MAX_CLIPBOARD, Rect, SOCKET, SYSMON_BUNDLE, Size,
    SurfaceId, SurfaceKind, SurfaceRole, SurfaceSpec, TransferItem, frame, sha384_hex, take_frame,
};
use os_posix::process::getuid;
use os_posix::socket::{UnixListener, UnixStream};
use os_services::gui_doc::{DocChunkAssembler, chunk_document_message};
use os_services::sysmon::{
    LiveInterfaceProbe, RefreshBatch, SubsystemError, SysmonControlReply,
    SysmonControlReq, SysmonCore, SysmonHostMsg, SysmonTab, SysmonUiMsg, ToastLevel,
    UnitActionKind, UnitRowView, format_bytes_human, parse_boot_status, parse_ext_list,
    parse_ext_status,
    parse_home_inspect, parse_home_list, parse_manager_description, parse_repart_inspect,
    parse_repart_list, parse_security_state, parse_soft_reboot_check, parse_sysupdate_check,
    parse_sysupdate_list, parse_tpm2_status, parse_unit_action_status, parse_units_list,
    parse_varlink_get_info, parse_varlink_interface_description, scan_cgroup_hierarchy,
    subsystem_error_from_io, subsystem_error_from_varlink, valid_unit_name, valid_username,
    valid_volume_name,
};
use os_varlink::{
    ALL_SYSTEMD_INTERFACES, MAX_VARLINK_FRAME_BYTES, VarlinkCall, VarlinkResponse,
    decode_response_frame, drain_wire_frames, encode_frame, socket_path_for_interface,
};
use serde_json::{Value, json};

const MAX_CONTROL_LINE_BYTES: usize = 8192;
const MAX_CONTROL_PEERS_PER_TICK: usize = 16;
const VARLINK_READ_TIMEOUT_MS: u64 = 3_000;
const VARLINK_UPDATE_CHECK_TIMEOUT_MS: u64 = 5_000;
const VARLINK_MUTATE_TIMEOUT_MS: u64 = 10_000;
const TAB_STALE_REFRESH_SECS: u64 = 5;
const STARTUP_RETRY_LIMIT: u8 = 5;
const STARTUP_RETRY_INTERVAL_MS: u64 = 1_000;
const UNIT_SETTLE_POLL_LIMIT: u8 = 40;
const UNIT_SETTLE_POLL_INTERVAL_MS: u64 = 250;

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "wasi")]
#[unsafe(no_mangle)]
pub extern "C" fn __sysmon_signal(sig: u32) {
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
            fn sigaction(signal: u32, kind: u32, mask: u32, flags: u32) -> i32;
        }
        let name = b"__sysmon_signal";
        // SAFETY: valid static callback name and scalar signal numbers.
        // Set SA_RESTART (0x10000000) so blocking sleeps/I/O never panic on EINTR
        // while STOP is checked promptly in the main event loop.
        unsafe {
            callback_signal(name.as_ptr(), name.len());
            let _ = sigaction(13, 2, 0, 0x10000000); // SIGPIPE
            for sig in [1, 2, 15] {
                let _ = sigaction(sig, 2, 0, 0x10000000);
            }
        }
    }
}

fn poll_fds(read_fds: &[u32], write_fds: &[u32], timeout_ms: u64) {
    #[cfg(target_os = "wasi")]
    {
        #[link(wasm_import_module = "wasi_snapshot_preview1")]
        unsafe extern "C" {
            fn poll_oneoff(
                input: *const u8,
                output: *mut u8,
                count: usize,
                events: *mut usize,
            ) -> u32;
        }
        let total = read_fds.len() + write_fds.len() + 1;
        let mut input = vec![0u64; total * 6];
        let mut output = vec![0u64; total * 4];
        // SAFETY: `input` is aligned and holds `total * 48` writable bytes.
        let in_bytes: &mut [u8] =
            unsafe { std::slice::from_raw_parts_mut(input.as_mut_ptr().cast::<u8>(), total * 48) };
        let mut idx = 0usize;
        for &fd in read_fds {
            let at = idx * 48;
            in_bytes[at..at + 8].copy_from_slice(&(idx as u64).to_le_bytes());
            in_bytes[at + 8] = 1; // fd_read
            in_bytes[at + 16..at + 20].copy_from_slice(&fd.to_le_bytes());
            idx += 1;
        }
        for &fd in write_fds {
            let at = idx * 48;
            in_bytes[at..at + 8].copy_from_slice(&(idx as u64).to_le_bytes());
            in_bytes[at + 8] = 2; // fd_write
            in_bytes[at + 16..at + 20].copy_from_slice(&fd.to_le_bytes());
            idx += 1;
        }
        let at = idx * 48;
        in_bytes[at..at + 8].copy_from_slice(&(idx as u64).to_le_bytes());
        in_bytes[at + 8] = 0; // clock
        in_bytes[at + 16..at + 20].copy_from_slice(&1u32.to_le_bytes()); // monotonic
        in_bytes[at + 24..at + 32]
            .copy_from_slice(&timeout_ms.saturating_mul(1_000_000).to_le_bytes());
        let mut events = 0usize;
        // SAFETY: aligned buffers sized for `total` subscriptions and events.
        let _ = unsafe {
            poll_oneoff(
                in_bytes.as_ptr(),
                output.as_mut_ptr().cast::<u8>(),
                total,
                &mut events,
            )
        };
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let _ = (read_fds, write_fds);
        std::thread::sleep(Duration::from_millis(timeout_ms));
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn resolve_caller_user(uid: u32) -> String {
    if let Some((name, _home)) = os_services::userdb::lookup_passwd_by_uid(uid)
        && !name.is_empty()
    {
        return name;
    }
    if uid == 0 {
        "root".to_owned()
    } else {
        format!("uid-{uid}")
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
            Err(Errno::EAGAIN | Errno::EINTR) => {
                poll_fds(&[], &[stream.as_raw_fd()], 10);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_json_line(stream: &UnixStream, timeout_ms: u64) -> Result<Value, Errno> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if let Some(nl) = raw.iter().position(|&b| b == b'\n') {
            return serde_json::from_slice(&raw[..nl]).map_err(|_| Errno::EINVAL);
        }
        let now = Instant::now();
        if now >= deadline {
            if !raw.is_empty() {
                return serde_json::from_slice(&raw).map_err(|_| Errno::EINVAL);
            }
            return Err(Errno::ETIMEDOUT);
        }
        match stream.recv(&mut buf, MSG_DONTWAIT) {
            Ok(0) => {
                if !raw.is_empty() {
                    return serde_json::from_slice(&raw).map_err(|_| Errno::EINVAL);
                }
                return Err(Errno::EPIPE);
            }
            Ok(n) => {
                if raw.len() + n > 65_536 {
                    return Err(Errno::E2BIG);
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(Errno::EAGAIN | Errno::EINTR) => {
                let rem = deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .min(20) as u64;
                poll_fds(&[stream.as_raw_fd()], &[], rem.max(1));
            }
            Err(e) => return Err(e),
        }
    }
}

fn send_desktop_action(uid: u32, payload: &Value) -> Result<(), Errno> {
    let path = format!("/run/user/{uid}/desktop-actions.sock");
    let stream = UnixStream::connect(&path)?;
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

fn try_forward_to_existing(uid: u32, tab: Option<&str>) -> Result<bool, Errno> {
    let sock_path = format!("/run/user/{uid}/sysmon.sock");
    let stream = match UnixStream::connect(&sock_path) {
        Ok(s) => s,
        Err(Errno::ENOENT | Errno::ECONNREFUSED) => return Ok(false),
        Err(e) => return Err(e),
    };
    let peer = stream.peer_cred()?;
    if peer.uid != uid {
        return Err(Errno::EACCES);
    }
    let req = SysmonControlReq::Focus {
        tab: tab.map(str::to_owned),
    };
    let mut bytes = serde_json::to_vec(&req).map_err(|_| Errno::EINVAL)?;
    bytes.push(b'\n');
    send_all(&stream, &bytes)?;
    let _ = read_json_line(&stream, 5_000);
    let _ = send_desktop_action(uid, &json!({ "op": "focus_app", "app_id": "sysmon" }));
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
    let sock_path = format!("{dir}/sysmon.sock");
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

// ---------------------------------------------------------------------------
// Direct AF_UNIX Varlink Client (peer_cred().uid == 0 Verified)
// ---------------------------------------------------------------------------

struct VarlinkConn {
    socket_path: String,
    stream: UnixStream,
    read_buf: Vec<u8>,
    poisoned: bool,
}

impl VarlinkConn {
    fn connect_interface(iface: &str) -> Result<Self, SubsystemError> {
        let socket_path = socket_path_for_interface(iface);
        let stream = UnixStream::connect(&socket_path).map_err(|errno| {
            subsystem_error_from_io(
                errno.text(),
                format!("connect {socket_path}: {}", errno.text()),
            )
        })?;
        // Security invariant: only trust root-owned `varlinkd` sockets (`uid == 0`).
        let peer = stream.peer_cred().map_err(|errno| {
            subsystem_error_from_io(
                errno.text(),
                format!("peer_cred {socket_path}: {}", errno.text()),
            )
        })?;
        if peer.uid != 0 {
            return Err(subsystem_error_from_io(
                Errno::EACCES.text(),
                format!(
                    "refused non-root Varlink socket {socket_path} (peer uid {})",
                    peer.uid
                ),
            ));
        }
        let _ = stream.set_nonblocking(true);
        Ok(Self {
            socket_path,
            stream,
            read_buf: Vec::new(),
            poisoned: false,
        })
    }

    fn call(
        &mut self,
        method: &str,
        parameters: Value,
        timeout_ms: u64,
    ) -> Result<Value, SubsystemError> {
        if self.poisoned {
            return Err(subsystem_error_from_io(
                Errno::EPIPE.text(),
                format!("Varlink connection to {} closed after prior transport error", self.socket_path),
            ));
        }
        let req = VarlinkCall::new(method, parameters);
        req.validate()
            .map_err(|e| subsystem_error_from_varlink(&e))?;
        let wire = encode_frame(&req)
            .map_err(|e| subsystem_error_from_io("FrameError", format!("encode {method}: {e}")))?;

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut written = 0usize;
        while written < wire.len() {
            let now = Instant::now();
            if now >= deadline {
                self.poisoned = true;
                return Err(subsystem_error_from_io(
                    Errno::ETIMEDOUT.text(),
                    format!("timed out sending {method} to {}", self.socket_path),
                ));
            }
            match self
                .stream
                .send(&wire[written..], MSG_NOSIGNAL | MSG_DONTWAIT)
            {
                Ok(0) => {
                    self.poisoned = true;
                    return Err(subsystem_error_from_io(
                        Errno::EPIPE.text(),
                        format!("EOF while sending {method} to {}", self.socket_path),
                    ));
                }
                Ok(n) => written += n,
                Err(Errno::EAGAIN | Errno::EINTR) => {
                    let rem = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .min(20) as u64;
                    poll_fds(&[], &[self.stream.as_raw_fd()], rem.max(1));
                }
                Err(errno) => {
                    self.poisoned = true;
                    return Err(subsystem_error_from_io(
                        errno.text(),
                        format!("send {method} to {}: {}", self.socket_path, errno.text()),
                    ));
                }
            }
        }

        let mut chunk = [0u8; 8192];
        loop {
            match drain_wire_frames(&mut self.read_buf) {
                Ok(frames) => {
                    if let Some(raw) = frames.into_iter().next() {
                        let resp = decode_response_frame(&raw).map_err(|e| {
                            self.poisoned = true;
                            subsystem_error_from_io(
                                "FrameError",
                                format!("decode {method} reply from {}: {e}", self.socket_path),
                            )
                        })?;
                        return match resp {
                            VarlinkResponse::Reply(reply) => Ok(reply.parameters),
                            VarlinkResponse::Error(err) => Err(subsystem_error_from_varlink(&err)),
                        };
                    }
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(subsystem_error_from_io(
                        "FrameError",
                        format!("framing error on {}: {e}", self.socket_path),
                    ));
                }
            }

            let now = Instant::now();
            if now >= deadline {
                self.poisoned = true;
                return Err(subsystem_error_from_io(
                    Errno::ETIMEDOUT.text(),
                    format!("timed out waiting for {method} on {}", self.socket_path),
                ));
            }

            match self.stream.recv(&mut chunk, MSG_DONTWAIT) {
                Ok(0) => {
                    self.poisoned = true;
                    return Err(subsystem_error_from_io(
                        Errno::EPIPE.text(),
                        format!("unexpected EOF waiting for {method} on {}", self.socket_path),
                    ));
                }
                Ok(n) => {
                    if self.read_buf.len().saturating_add(n) > MAX_VARLINK_FRAME_BYTES {
                        self.poisoned = true;
                        self.read_buf.clear();
                        return Err(subsystem_error_from_io(
                            Errno::E2BIG.text(),
                            format!("oversized Varlink reply from {}", self.socket_path),
                        ));
                    }
                    self.read_buf.extend_from_slice(&chunk[..n]);
                }
                Err(Errno::EAGAIN | Errno::EINTR) => {
                    let rem = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .min(25) as u64;
                    poll_fds(&[self.stream.as_raw_fd()], &[], rem.max(1));
                }
                Err(errno) => {
                    self.poisoned = true;
                    return Err(subsystem_error_from_io(
                        errno.text(),
                        format!("recv {method} on {}: {}", self.socket_path, errno.text()),
                    ));
                }
            }
        }
    }
}

fn oneshot_varlink_call(
    iface: &str,
    method: &str,
    parameters: Value,
    timeout_ms: u64,
) -> Result<Value, SubsystemError> {
    let mut conn = VarlinkConn::connect_interface(iface)?;
    conn.call(method, parameters, timeout_ms)
}

// ---------------------------------------------------------------------------
// Compositor Seat0 Connection
// ---------------------------------------------------------------------------

struct SeatConn {
    socket: UnixStream,
    in_buf: Vec<u8>,
    out_queue: VecDeque<(Vec<u8>, usize)>,
}

impl SeatConn {
    fn connect() -> Result<Self, Errno> {
        let mut attempts = 0;
        let socket = loop {
            if STOP.load(Ordering::SeqCst) {
                return Err(Errno::EINTR);
            }
            match UnixStream::connect(SOCKET) {
                Ok(s) => break s,
                Err(Errno::ENOENT | Errno::ECONNREFUSED) if attempts < 250 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        };
        Ok(Self {
            socket,
            in_buf: Vec::new(),
            out_queue: VecDeque::new(),
        })
    }

    fn send_blocking(&mut self, req: &ClientReq) -> Result<(), Errno> {
        let bytes = frame(req)?;
        send_all(&self.socket, &bytes)
    }

    fn recv_blocking(&mut self) -> Result<ClientEvent, Errno> {
        loop {
            if let Some(ev) = take_frame(&mut self.in_buf)? {
                return Ok(ev);
            }
            let mut chunk = [0u8; 4096];
            match self.socket.recv(&mut chunk, 0) {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => self.in_buf.extend_from_slice(&chunk[..n]),
                Err(Errno::EINTR | Errno::EAGAIN) => {
                    poll_fds(&[self.socket.as_raw_fd()], &[], 10);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn queue(&mut self, req: &ClientReq) -> Result<(), Errno> {
        let bytes = frame(req)?;
        self.out_queue.push_back((bytes, 0));
        self.flush()
    }

    fn has_pending_writes(&self) -> bool {
        !self.out_queue.is_empty()
    }

    fn flush(&mut self) -> Result<(), Errno> {
        while let Some((bytes, off)) = self.out_queue.front_mut() {
            match self
                .socket
                .send(&bytes[*off..], MSG_NOSIGNAL | MSG_DONTWAIT)
            {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => {
                    *off += n;
                    if *off >= bytes.len() {
                        self.out_queue.pop_front();
                    }
                }
                Err(Errno::EAGAIN | Errno::EINTR) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn drain_events(&mut self) -> Result<Vec<ClientEvent>, Errno> {
        let mut chunk = [0u8; 8192];
        loop {
            match self.socket.recv(&mut chunk, MSG_DONTWAIT) {
                Ok(0) => {
                    let mut events = Vec::new();
                    while let Some(ev) = take_frame(&mut self.in_buf)? {
                        events.push(ev);
                    }
                    if events.is_empty() {
                        return Err(Errno::EPIPE);
                    }
                    return Ok(events);
                }
                Ok(n) => self.in_buf.extend_from_slice(&chunk[..n]),
                Err(Errno::EAGAIN | Errno::EINTR) => break,
                Err(e) => return Err(e),
            }
        }
        let mut events = Vec::new();
        while let Some(ev) = take_frame(&mut self.in_buf)? {
            events.push(ev);
        }
        Ok(events)
    }

    fn fd(&self) -> u32 {
        self.socket.as_raw_fd()
    }
}

// ---------------------------------------------------------------------------
// Application Controller
// ---------------------------------------------------------------------------

fn unit_needs_settle(action: UnitActionKind, row: &UnitRowView) -> bool {
    if matches!(
        row.state.as_str(),
        "activating" | "deactivating" | "reloading" | "restarting"
    ) {
        return true;
    }
    match action {
        UnitActionKind::Start | UnitActionKind::Restart => {
            row.state != "failed" && (row.state != "active" || row.pid.is_none())
        }
        UnitActionKind::Stop => row.state == "active",
        UnitActionKind::Reload => false,
    }
}

enum PendingSeatReq {
    Other,
    Clipboard(String),
}

struct PendingControlPeer {
    stream: UnixStream,
    rx: Vec<u8>,
    tx: Option<(Vec<u8>, usize)>,
    accepted_at: Instant,
}

struct SysmonApp {
    seat: SeatConn,
    surface_id: SurfaceId,
    uid: u32,
    core: SysmonCore,
    doc_ready: bool,
    chunk_seq: u64,
    doc_asm: DocChunkAssembler,
    pending_reqs: VecDeque<PendingSeatReq>,
    idl_cache: BTreeMap<String, String>,
    last_refresh: Option<Instant>,
    startup_retries: u8,
    pending_unit_settle: Option<(String, UnitActionKind, Instant, u8)>,
    ctrl_listener: Option<UnixListener>,
    ctrl_peers: Vec<PendingControlPeer>,
    ctrl_path: Option<String>,
    ctrl_ino: Option<u64>,
    pending_events: VecDeque<ClientEvent>,
    closing: bool,
}

impl SysmonApp {
    fn queue_seat(&mut self, kind: PendingSeatReq, req: &ClientReq) -> Result<(), Errno> {
        self.seat.queue(req)?;
        self.pending_reqs.push_back(kind);
        Ok(())
    }

    fn send_doc_msg(&mut self, msg: &SysmonHostMsg) -> Result<(), Errno> {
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

    fn send_toast(&mut self, level: ToastLevel, message: impl Into<String>) -> Result<(), Errno> {
        self.send_doc_msg(&SysmonHostMsg::Toast {
            level,
            message: message.into(),
        })
    }

    fn push_snapshot(&mut self) -> Result<(), Errno> {
        let msg = self.core.snapshot();
        self.send_doc_msg(&msg)
    }

    /// Perform a fault-isolated refresh across all 8 `/run/systemd/io.systemd.*` sockets.
    fn refresh_all(&mut self) {
        let mut manager = Err(subsystem_error_from_io("Offline", "io.systemd.Manager offline"));
        let mut units = Err(subsystem_error_from_io("Offline", "io.systemd.Manager offline"));
        let mut boot = Err(subsystem_error_from_io("Offline", "io.systemd.Boot offline"));
        let mut security = Err(subsystem_error_from_io("Offline", "io.systemd.Boot offline"));
        let mut tpm2 = Err(subsystem_error_from_io("Offline", "io.systemd.Credentials offline"));
        let mut sysext_status = Err(subsystem_error_from_io("Offline", "io.systemd.Sysext offline"));
        let mut sysext_list = Err(subsystem_error_from_io("Offline", "io.systemd.Sysext offline"));
        let mut confext_status =
            Err(subsystem_error_from_io("Offline", "io.systemd.Confext offline"));
        let mut confext_list =
            Err(subsystem_error_from_io("Offline", "io.systemd.Confext offline"));
        let mut sysupdate_list =
            Err(subsystem_error_from_io("Offline", "io.systemd.SysUpdate offline"));
        let mut repart_list = Err(subsystem_error_from_io("Offline", "io.systemd.Repart offline"));
        let mut home_list = Err(subsystem_error_from_io("Offline", "io.systemd.Home offline"));

        let mut interface_probes = Vec::with_capacity(ALL_SYSTEMD_INTERFACES.len());

        for &iface in ALL_SYSTEMD_INTERFACES {
            let mut conn = match VarlinkConn::connect_interface(iface) {
                Ok(c) => c,
                Err(err) => {
                    self.idl_cache.remove(iface);
                    match iface {
                        "io.systemd.Manager" => {
                            manager = Err(err.clone());
                            units = Err(err.clone());
                        }
                        "io.systemd.Boot" => {
                            boot = Err(err.clone());
                            security = Err(err.clone());
                        }
                        "io.systemd.SysUpdate" => {
                            sysupdate_list = Err(err.clone());
                        }
                        "io.systemd.Sysext" => {
                            sysext_status = Err(err.clone());
                            sysext_list = Err(err.clone());
                        }
                        "io.systemd.Confext" => {
                            confext_status = Err(err.clone());
                            confext_list = Err(err.clone());
                        }
                        "io.systemd.Home" => {
                            home_list = Err(err.clone());
                        }
                        "io.systemd.Credentials" => {
                            tpm2 = Err(err.clone());
                        }
                        "io.systemd.Repart" => {
                            repart_list = Err(err.clone());
                        }
                        _ => {}
                    }
                    interface_probes.push(LiveInterfaceProbe {
                        name: iface.to_owned(),
                        online: false,
                        vendor: None,
                        product: None,
                        version: None,
                        idl_source: None,
                        error: Some(err.message),
                    });
                    continue;
                }
            };

            let (online, vendor, product, version, probe_err) = match conn.call(
                "org.varlink.service.GetInfo",
                json!({}),
                VARLINK_READ_TIMEOUT_MS,
            ) {
                Ok(info_params) => {
                    let info = parse_varlink_get_info(&info_params);
                    (true, info.vendor, info.product, info.version, None)
                }
                Err(err) => (false, None, None, None, Some(err.message)),
            };

            let idl_source = if online {
                if let Some(cached) = self.idl_cache.get(iface) {
                    Some(cached.clone())
                } else {
                    match conn.call(
                        "org.varlink.service.GetInterfaceDescription",
                        json!({ "interface": iface }),
                        VARLINK_READ_TIMEOUT_MS,
                    ) {
                        Ok(desc_params) => {
                            let desc = parse_varlink_interface_description(&desc_params);
                            if let Some(ref text) = desc {
                                self.idl_cache.insert(iface.to_owned(), text.clone());
                            }
                            desc
                        }
                        Err(_) => None,
                    }
                }
            } else {
                None
            };

            interface_probes.push(LiveInterfaceProbe {
                name: iface.to_owned(),
                online,
                vendor,
                product,
                version,
                idl_source,
                error: probe_err,
            });

            if !online {
                continue;
            }

            match iface {
                "io.systemd.Manager" => {
                    manager = conn
                        .call("io.systemd.Manager.Describe", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_manager_description(&p));
                    units = conn
                        .call("io.systemd.Manager.ListUnits", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_units_list(&p));
                }
                "io.systemd.Boot" => {
                    boot = conn
                        .call("io.systemd.Boot.GetStatus", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_boot_status(&p));
                    security = conn
                        .call(
                            "io.systemd.Boot.GetSecurityState",
                            json!({}),
                            VARLINK_READ_TIMEOUT_MS,
                        )
                        .and_then(|p| parse_security_state(&p));
                }
                "io.systemd.SysUpdate" => {
                    sysupdate_list = conn
                        .call("io.systemd.SysUpdate.List", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_sysupdate_list(&p));
                }
                "io.systemd.Sysext" => {
                    sysext_status = conn
                        .call("io.systemd.Sysext.Status", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_ext_status(&p));
                    sysext_list = conn
                        .call("io.systemd.Sysext.List", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_ext_list(&p));
                }
                "io.systemd.Confext" => {
                    confext_status = conn
                        .call("io.systemd.Confext.Status", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_ext_status(&p));
                    confext_list = conn
                        .call("io.systemd.Confext.List", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_ext_list(&p));
                }
                "io.systemd.Home" => {
                    let uid = self.uid;
                    home_list = conn
                        .call("io.systemd.Home.List", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_home_list(&p, uid));
                }
                "io.systemd.Credentials" => {
                    tpm2 = conn
                        .call(
                            "io.systemd.Credentials.HasTpm2",
                            json!({}),
                            VARLINK_READ_TIMEOUT_MS,
                        )
                        .and_then(|p| parse_tpm2_status(&p));
                }
                "io.systemd.Repart" => {
                    repart_list = conn
                        .call("io.systemd.Repart.List", json!({}), VARLINK_READ_TIMEOUT_MS)
                        .and_then(|p| parse_repart_list(&p));
                }
                _ => {}
            }
        }

        self.core.apply_refresh(RefreshBatch {
            updated_epoch_ms: now_epoch_ms(),
            manager,
            units,
            boot,
            security,
            tpm2,
            sysext_status,
            sysext_list,
            confext_status,
            confext_list,
            sysupdate_list,
            repart_list,
            home_list,
            interface_probes,
            cgroups: scan_cgroup_hierarchy(Path::new("/sys/fs/cgroup")),
        });
        self.last_refresh = Some(Instant::now());
    }

    fn write_clipboard(&mut self, text: String, success_toast: String) -> Result<(), Errno> {
        if text.is_empty() {
            return self.send_toast(ToastLevel::Error, "Nothing to copy to clipboard.");
        }
        if text.len() > MAX_CLIPBOARD {
            return self.send_toast(
                ToastLevel::Error,
                format!(
                    "Payload ({}) exceeds clipboard limit ({}).",
                    format_bytes_human(text.len() as u64),
                    format_bytes_human(MAX_CLIPBOARD as u64)
                ),
            );
        }
        self.queue_seat(
            PendingSeatReq::Clipboard(success_toast),
            &ClientReq::ClipboardWrite {
                surface_id: self.surface_id,
                item: TransferItem {
                    mime: "text/plain".into(),
                    data: text.into_bytes().into(),
                },
            },
        )
    }

    fn handle_unit_action(&mut self, unit: String, action: UnitActionKind) -> Result<(), Errno> {
        if !valid_unit_name(&unit) {
            return self.send_toast(ToastLevel::Error, "Invalid unit name.");
        }
        if !self.core.can_manage_units() {
            return self.send_toast(
                ToastLevel::Error,
                "Administrator access (uid 0) is required to manage system services.",
            );
        }
        self.core.busy_unit = Some(unit.clone());
        let res = oneshot_varlink_call(
            "io.systemd.Manager",
            action.varlink_method(),
            json!({ "unit": unit }),
            VARLINK_MUTATE_TIMEOUT_MS,
        )
        .and_then(|p| parse_unit_action_status(&p));
        self.core.busy_unit = None;

        match res {
            Ok(updated) => {
                if unit_needs_settle(action, &updated) {
                    self.pending_unit_settle =
                        Some((unit.clone(), action, Instant::now(), 0));
                } else {
                    self.pending_unit_settle = None;
                }
                self.core.apply_unit_update(updated);
                self.push_snapshot()?;
                self.send_toast(
                    ToastLevel::Success,
                    format!("{} {}", action.past_tense(), unit),
                )
            }
            Err(err) => {
                self.refresh_all();
                self.push_snapshot()?;
                self.send_toast(
                    ToastLevel::Error,
                    format!("{unit}: {}", err.message),
                )
            }
        }
    }

    fn handle_ui_msg(&mut self, msg: SysmonUiMsg) -> Result<(), Errno> {
        match msg {
            SysmonUiMsg::Ready {} => {
                self.doc_ready = true;
                self.refresh_all();
                self.push_snapshot()?;
            }
            SysmonUiMsg::Refresh {} => {
                self.refresh_all();
                self.push_snapshot()?;
            }
            SysmonUiMsg::SelectTab { tab } => {
                self.core.select_tab_raw(&tab);
                if self
                    .last_refresh
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(TAB_STALE_REFRESH_SECS))
                {
                    self.refresh_all();
                }
                self.push_snapshot()?;
            }
            SysmonUiMsg::SoftRebootCheck { entry } => {
                let params = match entry {
                    Some(ref e) if !e.is_empty() => {
                        if e.len() > 128 || e.bytes().any(|b| b == 0 || b.is_ascii_control()) {
                            let reply = self.core.apply_soft_reboot_check(Err(
                                subsystem_error_from_io("EINVAL", "Invalid boot entry identifier"),
                            ));
                            return self.send_doc_msg(&reply);
                        }
                        json!({ "entry": e })
                    }
                    _ => json!({}),
                };
                let res = oneshot_varlink_call(
                    "io.systemd.Boot",
                    "io.systemd.Boot.SoftRebootCheck",
                    params,
                    VARLINK_READ_TIMEOUT_MS,
                )
                .and_then(|p| parse_soft_reboot_check(&p));
                let reply = self.core.apply_soft_reboot_check(res);
                self.send_doc_msg(&reply)?;
            }
            SysmonUiMsg::UnitAction { unit, action } => {
                self.handle_unit_action(unit, action)?;
            }
            SysmonUiMsg::CheckUpdates {} => {
                let res = oneshot_varlink_call(
                    "io.systemd.SysUpdate",
                    "io.systemd.SysUpdate.Check",
                    json!({}),
                    VARLINK_UPDATE_CHECK_TIMEOUT_MS,
                )
                .and_then(|p| parse_sysupdate_check(&p));
                let reply = self.core.apply_update_check(res);
                self.send_doc_msg(&reply)?;
                self.push_snapshot()?;
            }
            SysmonUiMsg::InspectVolume { volume } => {
                if !valid_volume_name(&volume) {
                    return self.send_doc_msg(&SysmonHostMsg::VolumeDetail {
                        volume,
                        partition: None,
                        error: Some("Invalid volume name.".to_owned()),
                    });
                }
                let msg = match oneshot_varlink_call(
                    "io.systemd.Repart",
                    "io.systemd.Repart.Inspect",
                    json!({ "volume": volume }),
                    VARLINK_READ_TIMEOUT_MS,
                )
                .and_then(|p| parse_repart_inspect(&p))
                {
                    Ok(partition) => SysmonHostMsg::VolumeDetail {
                        volume,
                        partition: Some(partition),
                        error: None,
                    },
                    Err(err) => SysmonHostMsg::VolumeDetail {
                        volume,
                        partition: None,
                        error: Some(err.message),
                    },
                };
                self.send_doc_msg(&msg)?;
            }
            SysmonUiMsg::InspectHome { user } => {
                if !valid_username(&user) {
                    return self.send_doc_msg(&SysmonHostMsg::HomeDetail {
                        user,
                        record: None,
                        error: Some("Invalid username.".to_owned()),
                    });
                }
                if self.uid != 0
                    && !self.core.storage.homes.is_empty()
                    && !self.core.can_inspect_home(&user)
                {
                    return self.send_doc_msg(&SysmonHostMsg::HomeDetail {
                        user,
                        record: None,
                        error: Some(
                            "Only root or this user can inspect full portable home metadata."
                                .to_owned(),
                        ),
                    });
                }
                let msg = match oneshot_varlink_call(
                    "io.systemd.Home",
                    "io.systemd.Home.Inspect",
                    json!({ "user": user }),
                    VARLINK_READ_TIMEOUT_MS,
                )
                .and_then(|p| parse_home_inspect(&p))
                {
                    Ok(record) => SysmonHostMsg::HomeDetail {
                        user,
                        record: Some(record),
                        error: None,
                    },
                    Err(err) => SysmonHostMsg::HomeDetail {
                        user,
                        record: None,
                        error: Some(err.message),
                    },
                };
                self.send_doc_msg(&msg)?;
            }
            SysmonUiMsg::LoadSchema { interface, format } => {
                match self.core.render_schema(interface.as_deref(), format) {
                    Ok(rendered) => {
                        self.send_doc_msg(&SysmonHostMsg::SchemaDoc {
                            interface: rendered.interface,
                            format: rendered.format,
                            text: rendered.text,
                            byte_len: rendered.byte_len,
                            path_count: rendered.path_count,
                            schema_count: rendered.schema_count,
                        })?;
                    }
                    Err(err) => {
                        self.send_toast(ToastLevel::Error, err)?;
                    }
                }
            }
            SysmonUiMsg::CopySchema { interface, format } => {
                match self.core.render_schema(interface.as_deref(), format) {
                    Ok(rendered) => {
                        let scope = rendered
                            .interface
                            .as_deref()
                            .map(|i| format!("{i} "))
                            .unwrap_or_default();
                        let toast = format!(
                            "Copied {}{} ({})",
                            scope,
                            format.label(),
                            format_bytes_human(rendered.byte_len as u64)
                        );
                        self.write_clipboard(rendered.text, toast)?;
                    }
                    Err(err) => {
                        self.send_toast(ToastLevel::Error, err)?;
                    }
                }
            }
            SysmonUiMsg::CopyText { text, label } => {
                let toast = match label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(lbl) => format!("Copied {lbl}"),
                    None => "Copied to clipboard".to_owned(),
                };
                self.write_clipboard(text, toast)?;
            }
        }
        Ok(())
    }

    fn dispatch_control_line(&mut self, line: &[u8]) -> SysmonControlReply {
        match serde_json::from_slice::<SysmonControlReq>(line) {
            Ok(SysmonControlReq::Focus { tab }) => {
                if let Some(t) = tab {
                    self.core.select_tab_raw(&t);
                }
                // Push the tab transition immediately before running the full Varlink refresh
                // so callers observe prompt tab switching even while refresh_all queries 8 sockets.
                let _ = self.push_snapshot();
                let _ = self.seat.flush();
                self.refresh_all();
                let _ = self.push_snapshot();
                SysmonControlReply {
                    ok: true,
                    tab: Some(self.core.tab.as_str().to_owned()),
                    error: None,
                }
            }
            Ok(SysmonControlReq::Refresh { .. }) => {
                self.refresh_all();
                let _ = self.push_snapshot();
                SysmonControlReply {
                    ok: true,
                    tab: Some(self.core.tab.as_str().to_owned()),
                    error: None,
                }
            }
            Ok(SysmonControlReq::Status {}) => SysmonControlReply {
                ok: true,
                tab: Some(self.core.tab.as_str().to_owned()),
                error: None,
            },
            Err(_) => SysmonControlReply {
                ok: false,
                tab: None,
                error: Some("invalid control request".to_owned()),
            },
        }
    }

    fn service_control_socket(&mut self) -> Result<(), Errno> {
        const CONTROL_PEER_TIMEOUT: Duration = Duration::from_millis(1_000);
        if let Some(ref listener) = self.ctrl_listener {
            while self.ctrl_peers.len() < MAX_CONTROL_PEERS_PER_TICK {
                match listener.accept_flags(SOCK_CLOEXEC | SOCK_NONBLOCK) {
                    Ok((stream, peer)) => {
                        if peer.uid == self.uid || peer.uid == 0 {
                            self.ctrl_peers.push(PendingControlPeer {
                                stream,
                                rx: Vec::new(),
                                tx: None,
                                accepted_at: Instant::now(),
                            });
                        }
                    }
                    Err(Errno::EAGAIN | Errno::EINTR) => break,
                    Err(_) => break,
                }
            }
        }
        if self.ctrl_peers.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let peers = std::mem::take(&mut self.ctrl_peers);
        let mut remaining = Vec::with_capacity(peers.len());
        let mut buf = [0u8; 1024];
        for mut peer in peers {
            if now.duration_since(peer.accepted_at) >= CONTROL_PEER_TIMEOUT {
                continue;
            }
            if peer.tx.is_none() {
                let mut eof = false;
                let mut fatal = false;
                while peer.rx.len() < MAX_CONTROL_LINE_BYTES && !peer.rx.contains(&b'\n') {
                    match peer.stream.recv(&mut buf, MSG_DONTWAIT) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => {
                            let take = n.min(MAX_CONTROL_LINE_BYTES - peer.rx.len());
                            peer.rx.extend_from_slice(&buf[..take]);
                        }
                        Err(Errno::EAGAIN | Errno::EINTR) => break,
                        Err(_) => {
                            fatal = true;
                            break;
                        }
                    }
                }
                if fatal {
                    continue;
                }
                let complete = peer.rx.contains(&b'\n')
                    || eof
                    || peer.rx.len() >= MAX_CONTROL_LINE_BYTES;
                if !complete {
                    remaining.push(peer);
                    continue;
                }
                if peer.rx.is_empty() && eof {
                    continue;
                }
                let line_len = peer
                    .rx
                    .iter()
                    .position(|&b| b == b'\n')
                    .unwrap_or(peer.rx.len());
                let reply = self.dispatch_control_line(&peer.rx[..line_len]);
                if let Ok(mut out) = serde_json::to_vec(&reply) {
                    out.push(b'\n');
                    peer.tx = Some((out, 0));
                } else {
                    continue;
                }
            }
            if let Some((ref out, ref mut off)) = peer.tx {
                let mut keep = false;
                while *off < out.len() {
                    match peer
                        .stream
                        .send(&out[*off..], MSG_DONTWAIT | MSG_NOSIGNAL)
                    {
                        Ok(0) => break,
                        Ok(n) => *off += n,
                        Err(Errno::EAGAIN | Errno::EINTR) => {
                            keep = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if keep && *off < out.len() {
                    remaining.push(peer);
                }
            }
        }
        self.ctrl_peers = remaining;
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
                            && let Ok(msg) = serde_json::from_str::<SysmonUiMsg>(&full)
                        {
                            self.handle_ui_msg(msg)?;
                        }
                    }
                    ClientEvent::Ok => {
                        if let Some(PendingSeatReq::Clipboard(toast)) =
                            self.pending_reqs.pop_front()
                        {
                            self.send_toast(ToastLevel::Success, toast)?;
                        }
                    }
                    ClientEvent::Error { errno } => {
                        if let Some(PendingSeatReq::Clipboard(_)) = self.pending_reqs.pop_front() {
                            self.send_toast(
                                ToastLevel::Error,
                                format!("Clipboard write failed: {}", errno.text()),
                            )?;
                        }
                    }
                    _ => {}
                }
            }
            if self.closing || STOP.load(Ordering::SeqCst) {
                break;
            }

            // If launched while `varlinkd` is still binding its 8 sockets, retry briefly
            // until all 8 sockets come online, then stay quiet for deterministic DOM stability.
            if self.doc_ready
                && self.core.varlink_online < self.core.varlink_total
                && self.startup_retries < STARTUP_RETRY_LIMIT
                && self
                    .last_refresh
                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(STARTUP_RETRY_INTERVAL_MS))
            {
                self.startup_retries += 1;
                self.refresh_all();
                let _ = self.push_snapshot();
            }

            // Follow async `Type=notify` / transitioning unit lifecycle changes (e.g.
            // `activating` -> `active` with live PID) briefly after a user-initiated action,
            // then return to quiet idle once settled.
            if self.doc_ready
                && let Some((unit_name, action, last_poll, tries)) =
                    self.pending_unit_settle.clone()
                && last_poll.elapsed() >= Duration::from_millis(UNIT_SETTLE_POLL_INTERVAL_MS)
            {
                let next_tries = tries.saturating_add(1);
                match oneshot_varlink_call(
                    "io.systemd.Manager",
                    "io.systemd.Manager.GetUnitStatus",
                    json!({ "unit": unit_name }),
                    VARLINK_READ_TIMEOUT_MS,
                )
                .and_then(|p| parse_unit_action_status(&p))
                {
                    Ok(updated) => {
                        let still_settling = unit_needs_settle(action, &updated)
                            && next_tries < UNIT_SETTLE_POLL_LIMIT;
                        self.pending_unit_settle = if still_settling {
                            Some((unit_name, action, Instant::now(), next_tries))
                        } else {
                            None
                        };
                        self.core.apply_unit_update(updated);
                        let _ = self.push_snapshot();
                    }
                    Err(_) => {
                        self.pending_unit_settle = if next_tries < UNIT_SETTLE_POLL_LIMIT {
                            Some((unit_name, action, Instant::now(), next_tries))
                        } else {
                            None
                        };
                    }
                }
            }

            self.service_control_socket()?;
            self.seat.flush()?;

            let mut read_fds = vec![self.seat.fd()];
            if let Some(ref listener) = self.ctrl_listener {
                read_fds.push(listener.as_raw_fd());
            }
            let mut write_fds = Vec::new();
            if self.seat.has_pending_writes() {
                write_fds.push(self.seat.fd());
            }
            for peer in &self.ctrl_peers {
                if peer.tx.is_some() {
                    write_fds.push(peer.stream.as_raw_fd());
                } else {
                    read_fds.push(peer.stream.as_raw_fd());
                }
            }
            poll_fds(&read_fds, &write_fds, 100);
        }

        let _ = self.seat.send_blocking(&ClientReq::Destroy {
            surface_id: self.surface_id,
        });
        cleanup_control_socket(self.ctrl_path.take().as_deref(), self.ctrl_ino.take());
        Ok(())
    }
}

fn parse_cli_tab(args: &[String]) -> Result<Option<String>, Errno> {
    let mut cli_tab: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tab" => {
                let Some(t) = args.get(i + 1) else {
                    return Err(Errno::EINVAL);
                };
                cli_tab = Some(t.clone());
                i += 2;
            }
            arg if arg.starts_with("--tab=") => {
                let val = arg.trim_start_matches("--tab=");
                if val.is_empty() {
                    return Err(Errno::EINVAL);
                }
                cli_tab = Some(val.to_owned());
                i += 1;
            }
            arg if !arg.starts_with('-') && cli_tab.is_none() => {
                cli_tab = Some(arg.to_owned());
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(cli_tab)
}

fn run() -> Result<(), Errno> {
    os_posix::init_preopens().map_err(|_| Errno::EIO)?;
    install_signals();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|s| matches!(s.as_str(), "--help" | "-h")) {
        println!("Usage: sysmon [--tab overview|services|updates|storage|api]");
        return Ok(());
    }

    let cli_tab = parse_cli_tab(&args)?;
    let uid = getuid();
    if try_forward_to_existing(uid, cli_tab.as_deref())? {
        return Ok(());
    }

    let bundle_bytes = std::fs::read(SYSMON_BUNDLE).map_err(|e| {
        eprintln!("sysmon: failed to read {SYSMON_BUNDLE}: {e}");
        os_posix::errno_of(&e).unwrap_or(Errno::ENOENT)
    })?;
    let expected_sha384 = sha384_hex(&bundle_bytes);

    let mut seat = SeatConn::connect()?;
    seat.send_blocking(&ClientReq::Hello {
        versions: vec![1],
        required: vec!["document".into(), "clipboard".into()],
    })?;
    match seat.recv_blocking()? {
        ClientEvent::Hello { version: 1 } => {}
        ClientEvent::Error { errno } => return Err(errno),
        _ => return Err(Errno::EPROTONOSUPPORT),
    }

    seat.send_blocking(&ClientReq::CreateSurface {
        spec: SurfaceSpec {
            role: SurfaceRole::Window,
            kind: SurfaceKind::Document(DocumentSource {
                bundle_path: SYSMON_BUNDLE.into(),
                expected_sha384,
            }),
            title: "System Monitor".into(),
            rect: Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
            min_size: Size {
                width: 320,
                height: 260,
            },
            max_size: None,
            resizable: true,
            app_id: Some("sysmon".into()),
        },
    })?;

    let surface_id = match seat.recv_blocking()? {
        ClientEvent::Created { surface_id } => surface_id,
        ClientEvent::Error { errno } => return Err(errno),
        _ => return Err(Errno::EIO),
    };

    let (ctrl_listener, ctrl_path, ctrl_ino) = bind_control_socket(uid);
    let caller_user = resolve_caller_user(uid);
    let initial_tab = cli_tab
        .as_deref()
        .map(SysmonTab::parse)
        .unwrap_or(SysmonTab::Overview);
    let core = SysmonCore::new(uid, caller_user, initial_tab);

    let app = SysmonApp {
        seat,
        surface_id,
        uid,
        core,
        doc_ready: false,
        chunk_seq: 0,
        doc_asm: DocChunkAssembler::default(),
        pending_reqs: VecDeque::new(),
        idl_cache: BTreeMap::new(),
        last_refresh: None,
        startup_retries: 0,
        pending_unit_settle: None,
        ctrl_listener,
        ctrl_peers: Vec::new(),
        ctrl_path,
        ctrl_ino,
        pending_events: VecDeque::new(),
        closing: false,
    };

    app.run()
}

fn main() {
    if let Err(err) = run() {
        eprintln!("sysmon: {err:?}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_tab_argument_parsing_supports_flag_equals_and_positional() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse_cli_tab(&s(&[])), Ok(None));
        assert_eq!(
            parse_cli_tab(&s(&["--tab", "services"])),
            Ok(Some("services".to_owned()))
        );
        assert_eq!(
            parse_cli_tab(&s(&["--tab=api"])),
            Ok(Some("api".to_owned()))
        );
        assert_eq!(
            parse_cli_tab(&s(&["storage"])),
            Ok(Some("storage".to_owned()))
        );
        assert_eq!(parse_cli_tab(&s(&["--tab"])), Err(Errno::EINVAL));
        assert_eq!(parse_cli_tab(&s(&["--tab="])), Err(Errno::EINVAL));
    }
}
