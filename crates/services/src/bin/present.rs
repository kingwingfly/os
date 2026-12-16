//! `/usr/bin/present`: standalone userspace Presentation GUI application (`#122`).
//!
//! Runs as an ordinary unprivileged WASI GUI process under `compositor`, renders inside a sealed
//! Document surface (`/usr/share/gui/present/present.json`), enforces single-instance IPC over
//! `/run/user/<uid>/present.sock`, and communicates with the generic WebSocket channel hub
//! (`/api/ws/channels`) exclusively over `/run/ws.sock` (`os_posix::ws`).

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use abi::socket::{MSG_DONTWAIT, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_NONBLOCK};
use abi::ws_ctl::{WsFrame, valid_channel_name};
use abi::{ACL_ACCESS, Call, Errno, FdRef, Stat};
use os_core::acl::Entries as AclEntries;
use os_gui_proto::{
    ClientEvent, ClientReq, DocumentSource, MediaControlOp, MediaEventPayload, PRESENT_BUNDLE,
    PreviewJobKind, PreviewJobOutput, Rect, SOCKET, Size, SurfaceId, SurfaceKind, SurfaceRole,
    SurfaceSpec, TransferItem, frame, sha384_hex, take_frame,
};
use os_posix::process::getuid;
use os_posix::socket::{UnixListener, UnixStream};
use os_posix::ws::{WsSocket, ws_http};
use os_services::gui_doc::{DocChunkAssembler, chunk_document_message};
use os_services::present::{
    ActiveRoomView, LiveSoundView, MAX_DECK_BYTES, PeerInfo, PresentControlReply,
    PresentControlReq, PresentHostMsg, PresentUiMsg, RoomSummary, SpeakRequest, WriterInfo,
    clamp_slide_pos, derive_room_name, normalize_access, parse_room_summary,
};
use os_services::preview::{Slide, slides as parse_slides};
use serde_json::{Value, json};

const MAX_CONTROL_LINE_BYTES: usize = 8192;
const MAX_CONTROL_PEERS_PER_TICK: usize = 16;
/// Standard Linux `users` group GID granted to every signed-in Cloud account.
const CLOUD_USERS_GID: u32 = 100;

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "wasi")]
#[unsafe(no_mangle)]
pub extern "C" fn __present_signal(sig: u32) {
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
        let name = b"__present_signal";
        // SAFETY: valid static callback symbol name and scalar POSIX signal numbers.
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
        in_bytes[at + 16..at + 20].copy_from_slice(&1u32.to_le_bytes());
        in_bytes[at + 24..at + 32].copy_from_slice(&(timeout_ms * 1_000_000).to_le_bytes());
        let mut events = 0usize;
        // SAFETY: aligned buffers sized for `total` subscriptions/events.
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

struct SeatOutMsg {
    bytes: Vec<u8>,
    off: usize,
    fd: Option<File>,
}

struct SeatConn {
    socket: UnixStream,
    in_buf: Vec<u8>,
    out_queue: VecDeque<SeatOutMsg>,
}

impl SeatConn {
    fn connect() -> Result<Self, Errno> {
        let mut attempts = 0;
        let socket = loop {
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
        let mut off = 0;
        while off < bytes.len() {
            match self.socket.send(&bytes[off..], MSG_NOSIGNAL) {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => off += n,
                Err(Errno::EAGAIN | Errno::EINTR) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn recv_blocking(&mut self) -> Result<ClientEvent, Errno> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(ev) = take_frame(&mut self.in_buf)? {
                return Ok(ev);
            }
            match self.socket.recv(&mut chunk, 0) {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => self.in_buf.extend_from_slice(&chunk[..n]),
                Err(Errno::EAGAIN | Errno::EINTR) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => return Err(e),
            }
        }
    }

    fn queue_req(&mut self, req: &ClientReq) -> Result<(), Errno> {
        self.queue_req_with_fd(req, None)
    }

    fn queue_req_with_fd(&mut self, req: &ClientReq, fd: Option<File>) -> Result<(), Errno> {
        let has_fd = fd.is_some();
        self.out_queue.push_back(SeatOutMsg {
            bytes: frame(req)?,
            off: 0,
            fd,
        });
        if has_fd {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !self.out_queue.is_empty() {
                self.flush_nonblocking()?;
                if !self.out_queue.is_empty() {
                    if Instant::now() >= deadline {
                        return Err(Errno::ETIMEDOUT);
                    }
                    poll_fds(&[], &[self.fd()], 10);
                }
            }
            Ok(())
        } else {
            self.flush_nonblocking()
        }
    }

    fn flush_nonblocking(&mut self) -> Result<(), Errno> {
        while let Some(m) = self.out_queue.front_mut() {
            let rights: Vec<u32> = m.fd.iter().map(|f| f.as_raw_fd() as u32).collect();
            let res = if rights.is_empty() {
                self.socket
                    .send(&m.bytes[m.off..], MSG_NOSIGNAL | MSG_DONTWAIT)
            } else {
                self.socket.send_with_fds(
                    &m.bytes[m.off..],
                    &rights,
                    MSG_NOSIGNAL | MSG_DONTWAIT,
                )
            };
            match res {
                Ok(0) => return Err(Errno::EPIPE),
                Ok(n) => {
                    m.fd.take();
                    m.off += n;
                    if m.off >= m.bytes.len() {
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
                Ok(0) => return Err(Errno::EPIPE),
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

fn lstat_path(path: &str) -> io::Result<Stat> {
    let reply = os_posix::batch(&[Call::Lstat {
        path: path.to_owned(),
    }])?;
    let val = reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::other("empty lstat reply"))?
        .into_result()
        .map_err(|e| io::Error::other(e.to_string()))?;
    serde_json::from_value::<Stat>(val).map_err(|e| io::Error::other(e.to_string()))
}

fn sys_call(call: Call) -> Result<Value, abi::Error> {
    let reply = os_posix::batch(&[call])
        .map_err(|e| abi::Error::from(os_posix::errno_of(&e).unwrap_or(Errno::EIO)))?;
    reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))?
        .into_result()
}

fn send_all(stream: &UnixStream, bytes: &[u8]) -> Result<(), Errno> {
    let mut off = 0;
    while off < bytes.len() {
        match stream.send(&bytes[off..], MSG_NOSIGNAL) {
            Ok(0) => return Err(Errno::EPIPE),
            Ok(n) => off += n,
            Err(Errno::EAGAIN | Errno::EINTR) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn control_sock_path(uid: u32) -> String {
    format!("/run/user/{uid}/present.sock")
}

fn bind_control_socket(uid: u32) -> (Option<UnixListener>, String, Option<u64>) {
    let dir = format!("/run/user/{uid}");
    let _ = std::fs::create_dir_all(&dir);
    let path = control_sock_path(uid);
    let _ = std::fs::remove_file(&path);
    match UnixListener::bind_with_mode(&path, 0o600) {
        Ok(listener) => {
            let _ = listener.set_nonblocking(true);
            let ino = lstat_path(&path).ok().map(|s| s.ino);
            (Some(listener), path, ino)
        }
        Err(_) => (None, path, None),
    }
}

fn try_forward_to_existing(uid: u32, req: &PresentControlReq) -> Result<Option<PresentControlReply>, String> {
    let path = control_sock_path(uid);
    let stream = match UnixStream::connect(&path) {
        Ok(s) => s,
        Err(Errno::ENOENT | Errno::ECONNREFUSED) => return Ok(None),
        Err(e) => return Err(format!("connect {path}: {e:?}")),
    };
    let peer = stream.peer_cred().map_err(|e| format!("peercred: {e:?}"))?;
    if peer.uid != uid {
        return Err("present control socket peer UID mismatch".into());
    }
    let line = format!("{}\n", serde_json::to_string(req).map_err(|e| e.to_string())?);
    send_all(&stream, line.as_bytes()).map_err(|e| format!("send control req: {e:?}"))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(8000);
    while Instant::now() < deadline {
        if let Some(nl) = raw.iter().position(|&b| b == b'\n') {
            let rep: PresentControlReply =
                serde_json::from_slice(&raw[..nl]).map_err(|e| e.to_string())?;
            return Ok(Some(rep));
        }
        match stream.recv(&mut buf, MSG_DONTWAIT) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > 32_768 {
                    return Err("control reply too large".into());
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(Errno::EAGAIN | Errno::EINTR) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(format!("recv control reply: {e:?}")),
        }
    }
    Err("timed out waiting for present app".into())
}

fn lookup_home_dir(uid: u32) -> String {
    if let Some((_name, home)) = os_services::userdb::lookup_passwd_by_uid(uid)
        && !home.is_empty()
    {
        return home;
    }
    std::env::var("HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".into())
}

fn resolve_abs_path(raw: &str, home_dir: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') {
        return trimmed.to_owned();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let base = home_dir.trim_end_matches('/');
        return if base.is_empty() {
            format!("/{rest}")
        } else {
            format!("{base}/{rest}")
        };
    }
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_else(|| "/".into());
    if cwd != "/" {
        let candidate = format!("{}/{trimmed}", cwd.trim_end_matches('/'));
        if std::fs::metadata(&candidate).is_ok() {
            return candidate;
        }
    }
    if home_dir != "/" && !home_dir.is_empty() {
        let home_candidate = format!("{}/{trimmed}", home_dir.trim_end_matches('/'));
        if std::fs::metadata(&home_candidate).is_ok() || cwd == "/" {
            return home_candidate;
        }
    }
    if cwd == "/" {
        format!("/{trimmed}")
    } else {
        format!("{}/{trimmed}", cwd.trim_end_matches('/'))
    }
}

fn collect_decks_in(dir: &str, depth: usize, slides_out: &mut Vec<String>, md_out: &mut Vec<String>) {
    if slides_out.len() + md_out.len() >= 32 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    for name in names {
        if slides_out.len() + md_out.len() >= 32 {
            break;
        }
        let full = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", dir.trim_end_matches('/'))
        };
        let Ok(meta) = std::fs::metadata(&full) else {
            continue;
        };
        if meta.is_dir() {
            if depth > 0 {
                collect_decks_in(&full, depth - 1, slides_out, md_out);
            }
        } else if meta.is_file() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".slides.md") || lower.ends_with(".slides") || lower.ends_with(".pdf") {
                slides_out.push(full);
            } else if lower.ends_with(".md") {
                md_out.push(full);
            }
        }
    }
}

fn scan_available_decks(home_dir: &str, cloud_user: Option<&str>) -> Vec<String> {
    let mut slides = Vec::new();
    let mut md = Vec::new();
    if !home_dir.is_empty() {
        collect_decks_in(home_dir, 2, &mut slides, &mut md);
    }
    let mounts = live_mounted_cloudfs_mounts();
    for m in &mounts {
        if m.mountpoint == "/" {
            continue;
        }
        if let Some(user) = cloud_user.filter(|u| !u.is_empty() && !u.contains('/')) {
            collect_decks_in(
                &format!("{}/home/{user}", m.mountpoint),
                1,
                &mut slides,
                &mut md,
            );
        }
        if m.mountpoint.starts_with("/mnt/sysroots/") {
            collect_decks_in(&m.mountpoint, 1, &mut slides, &mut md);
        }
    }
    slides.extend(md);
    slides.sort();
    slides.dedup();
    slides.truncate(24);
    slides
}

enum LoadedDeck {
    Markdown {
        path: String,
        title: String,
        content: String,
        slides: Vec<Vec<Slide>>,
    },
    Pdf {
        path: String,
        title: String,
        bytes: Vec<u8>,
    },
}

impl LoadedDeck {
    fn path(&self) -> &str {
        match self {
            LoadedDeck::Markdown { path, .. } | LoadedDeck::Pdf { path, .. } => path,
        }
    }
    fn title(&self) -> &str {
        match self {
            LoadedDeck::Markdown { title, .. } | LoadedDeck::Pdf { title, .. } => title,
        }
    }
}

fn load_local_deck(raw_path: &str, home_dir: &str) -> Result<LoadedDeck, String> {
    let abs = resolve_abs_path(raw_path, home_dir);
    let bytes = std::fs::read(&abs).map_err(|e| format!("{abs}: {e}"))?;
    if bytes.len() as u64 > MAX_DECK_BYTES {
        return Err(format!(
            "{abs}: file exceeds 50 MiB limit ({} bytes)",
            bytes.len()
        ));
    }
    let title = abs
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("Slides")
        .to_owned();
    let is_pdf = abs.to_ascii_lowercase().ends_with(".pdf") || bytes.starts_with(b"%PDF-");
    if is_pdf {
        if !bytes.starts_with(b"%PDF-") {
            return Err(format!("{abs}: invalid PDF header"));
        }
        return Ok(LoadedDeck::Pdf {
            path: abs,
            title,
            bytes,
        });
    }
    let content = String::from_utf8(bytes)
        .map_err(|_| format!("{abs}: only UTF-8 Markdown slide decks and PDF files are supported"))?;
    let parsed = parse_slides(&content, &abs);
    if parsed.is_empty() {
        return Err(format!("{abs}: file contains no slides"));
    }
    Ok(LoadedDeck::Markdown {
        path: abs,
        title,
        content,
        slides: parsed,
    })
}

fn parse_peers_value(arr: Option<&Value>) -> Vec<PeerInfo> {
    let Some(items) = arr.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| {
            Some(PeerInfo {
                peer_id: v.get("peer_id")?.as_str()?.to_owned(),
                name: v
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("guest")
                    .to_owned(),
                uid: v.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32,
                is_owner: v.get("is_owner").and_then(Value::as_bool).unwrap_or(false),
                writable: v.get("writable").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect()
}

fn parse_writers_value(arr: Option<&Value>) -> Vec<WriterInfo> {
    let Some(items) = arr.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| {
            Some(WriterInfo {
                uid: v.get("uid")?.as_u64()? as u32,
                username: v.get("username")?.as_str()?.to_owned(),
            })
        })
        .collect()
}

struct LobbyState {
    rooms: Vec<RoomSummary>,
    authenticated: bool,
    cloud_user: Option<String>,
}

fn fetch_lobby_state() -> Result<LobbyState, String> {
    let (status, body) = ws_http("GET", "/api/ws/channels?kind=present", None)
        .map_err(|e| format!("failed to list rooms: {e}"))?;
    if status != 200 {
        let msg = body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("failed to list rooms");
        return Err(msg.to_owned());
    }
    let authenticated = body
        .get("authenticated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cloud_user = body
        .get("user")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let rooms = body
        .get("channels")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(parse_room_summary).collect())
        .unwrap_or_default();
    Ok(LobbyState {
        rooms,
        authenticated,
        cloud_user,
    })
}

struct PresentApp {
    seat: SeatConn,
    surface_id: SurfaceId,
    uid: u32,
    home_dir: String,
    doc_ready: bool,
    chunk_seq: u64,
    media_req_seq: u64,
    job_seq: u64,
    doc_asm: DocChunkAssembler,
    ctrl_listener: Option<UnixListener>,
    ctrl_path: String,
    ctrl_ino: Option<u64>,
    authenticated: bool,
    cloud_user: Option<String>,
    decks: Vec<String>,
    rooms: Vec<RoomSummary>,
    active: Option<ActiveRoomView>,
    ws: Option<WsSocket>,
    pending_listen: Option<(u64, u32, String, String)>,
    pdf_doc_id: Option<u32>,
    pdf_last_rendered_page: Option<u32>,
    error: Option<String>,
    notice: Option<String>,
    closing: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MountedCloudFs {
    mountpoint: String,
    sysroot_id: String,
    read_only: bool,
}

impl MountedCloudFs {
    fn srv_present_dir(&self, room_name: &str) -> String {
        if self.mountpoint == "/" {
            format!("/srv/present/{room_name}")
        } else {
            format!("{}/srv/present/{room_name}", self.mountpoint)
        }
    }

    fn srv_rel_path(&self, rel: &str) -> String {
        if self.mountpoint == "/" {
            format!("/srv/{rel}")
        } else {
            format!("{}/srv/{rel}", self.mountpoint)
        }
    }
}

fn is_cloudfs_path(path: &str) -> bool {
    os_posix::statfs(Path::new(path))
        .is_ok_and(|s| s.f_type == abi::contract::fs_magic::OS_CLOUD_MAGIC)
}

fn is_cloud_mounted() -> bool {
    is_cloudfs_path("/mnt/cloud")
}

/// Parse `/proc/mounts` for all explicit `cloudfs` (`fstype == "cloud"`) sysroot mounts
/// (excluding the retired `sr:default:default:default` claim and `/mnt/public`), keeping the
/// latest mount entry per mountpoint.
fn parse_mounted_cloudfs_mounts(mounts: &str) -> Vec<MountedCloudFs> {
    let mut by_mp: BTreeMap<String, MountedCloudFs> = BTreeMap::new();
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let (Some(source), Some(target), Some(fstype), opts) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if fstype != "cloud" {
            continue;
        }
        let eligible_target = target == "/mnt/cloud"
            || target.starts_with("/mnt/sysroots/")
            || target == "/";
        if !eligible_target {
            continue;
        }
        let Some(sr) = source.strip_prefix("cloud:") else {
            continue;
        };
        let sr = sr.split_once('@').map_or(sr, |(base, _)| base);
        if sr.starts_with("sr:") && sr != abi::sysroot::DEFAULT_SYSROOT_ID {
            let read_only = opts.is_some_and(|o| o.split(',').any(|flag| flag == "ro"));
            by_mp.insert(
                target.to_owned(),
                MountedCloudFs {
                    mountpoint: target.to_owned(),
                    sysroot_id: sr.to_owned(),
                    read_only,
                },
            );
        } else {
            by_mp.remove(target);
        }
    }
    let mut out: Vec<MountedCloudFs> = by_mp.into_values().collect();
    // Prioritize `/mnt/cloud`, then `/mnt/sysroots/...`, then `/` (CloudFS root boot).
    out.sort_by(|a, b| {
        let rank = |mp: &str| {
            if mp == "/mnt/cloud" {
                0u8
            } else if mp.starts_with("/mnt/sysroots/") {
                1u8
            } else {
                2u8
            }
        };
        rank(&a.mountpoint)
            .cmp(&rank(&b.mountpoint))
            .then_with(|| a.mountpoint.cmp(&b.mountpoint))
    });
    out
}

fn live_mounted_cloudfs_mounts() -> Vec<MountedCloudFs> {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    parse_mounted_cloudfs_mounts(&mounts)
        .into_iter()
        .filter(|m| is_cloudfs_path(&m.mountpoint))
        .collect()
}

fn select_writable_cloudfs_mount(mounts: &[MountedCloudFs]) -> Result<&MountedCloudFs, String> {
    if let Some(rw) = mounts.iter().find(|m| !m.read_only) {
        return Ok(rw);
    }
    if !mounts.is_empty() {
        return Err(
            "Mounted CloudFS (cloudfs) claim is read-only. Re-attach a writable 'cloudfs' claim in Settings → Cloud Storage & Sysroots to host a presentation."
                .into(),
        );
    }
    Err(
        "No writable CloudFS (cloudfs) claim is mounted. Sign in with 'Cloud filesystem' enabled, then create and Attach a 'cloudfs' claim in Settings → Cloud Storage & Sysroots (or run 'sudo sysrootctl attach <org> <ns> <slug>')."
            .into(),
    )
}

#[cfg(test)]
fn parse_mounted_cloud_sysroot(mounts: &str) -> Option<String> {
    let parsed = parse_mounted_cloudfs_mounts(mounts);
    parsed.first().map(|m| m.sysroot_id.clone())
}

fn set_posix_acl(path: &str, entries: &AclEntries) -> Result<(), String> {
    let encoded = serde_json::to_vec(entries).map_err(|e| e.to_string())?;
    let reply = os_posix::batch(&[Call::Setxattr {
        path: path.to_owned(),
        name: ACL_ACCESS.into(),
        value: encoded.into(),
        flags: 0,
        nofollow: false,
    }])
    .map_err(|e| format!("{path}: setfacl: {e}"))?;
    if let Some(res) = reply.results.into_iter().next() {
        res.into_result()
            .map_err(|e| format!("{path}: setfacl: {e}"))?;
    }
    Ok(())
}

fn build_acl_entries(is_dir: bool, access: &str, writer_uids: &[u32]) -> AclEntries {
    let owner_bits = if is_dir { 7 } else { 6 };
    let reader_bits = if is_dir { 5 } else { 4 };
    match access {
        "public" => AclEntries {
            user: owner_bits,
            group: reader_bits,
            other: reader_bits,
            mask: None,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
        },
        "authenticated" => {
            let mut groups = BTreeMap::new();
            groups.insert(CLOUD_USERS_GID, reader_bits);
            AclEntries {
                user: owner_bits,
                group: 0,
                other: 0,
                mask: Some(reader_bits),
                users: BTreeMap::new(),
                groups,
            }
        }
        _ => {
            let mut users = BTreeMap::new();
            for &uid in writer_uids {
                users.insert(uid, reader_bits);
            }
            let mask = (!users.is_empty()).then_some(reader_bits);
            AclEntries {
                user: owner_bits,
                group: 0,
                other: 0,
                mask,
                users,
                groups: BTreeMap::new(),
            }
        }
    }
}

fn apply_staged_permissions(room_name: &str, access: &str, writers: &[WriterInfo]) {
    if !valid_channel_name(room_name) {
        return;
    }
    let writer_uids: Vec<u32> = writers.iter().map(|w| w.uid).collect();
    let dir_acl = build_acl_entries(true, access, &writer_uids);
    let file_acl = build_acl_entries(false, access, &writer_uids);
    for mount in live_mounted_cloudfs_mounts()
        .into_iter()
        .filter(|m| !m.read_only)
    {
        let dir = mount.srv_present_dir(room_name);
        if !Path::new(&dir).is_dir() {
            continue;
        }
        let _ = set_posix_acl(&dir, &dir_acl);
        for fname in ["deck.pdf", "deck.slides.md"] {
            let fpath = format!("{dir}/{fname}");
            if Path::new(&fpath).is_file() {
                let _ = set_posix_acl(&fpath, &file_acl);
            }
        }
    }
}

fn cleanup_staged_deck(room_name: &str) {
    if !valid_channel_name(room_name) {
        return;
    }
    for mount in live_mounted_cloudfs_mounts()
        .into_iter()
        .filter(|m| !m.read_only)
    {
        let dir = mount.srv_present_dir(room_name);
        if !Path::new(&dir).is_dir() {
            continue;
        }
        let _ = std::fs::remove_file(format!("{dir}/deck.pdf"));
        let _ = std::fs::remove_file(format!("{dir}/deck.slides.md"));
        let _ = std::fs::remove_dir(&dir);
    }
}

fn stage_deck_in_cloudfs(room_name: &str, deck: &LoadedDeck) -> Result<(String, String), String> {
    let mounts = live_mounted_cloudfs_mounts();
    let target = select_writable_cloudfs_mount(&mounts)?;
    let srv_root = if target.mountpoint == "/" {
        "/srv".to_owned()
    } else {
        format!("{}/srv", target.mountpoint)
    };
    let present_root = format!("{srv_root}/present");
    if let Err(e) = std::fs::create_dir(&srv_root)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(format!("failed to create {srv_root}: {e}"));
    }
    if let Err(e) = std::fs::create_dir(&present_root)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(format!("failed to create {present_root}: {e}"));
    }
    let dir = target.srv_present_dir(room_name);
    if let Err(e) = std::fs::create_dir(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(format!("failed to create stage directory {dir}: {e}"));
    }
    // Keep staged directory private until channel registration succeeds.
    let _ = set_posix_acl(&dir, &build_acl_entries(true, "private", &[]));
    let _ = std::fs::remove_file(format!("{dir}/deck.pdf"));
    let _ = std::fs::remove_file(format!("{dir}/deck.slides.md"));
    let (fname, payload): (&str, &[u8]) = match deck {
        LoadedDeck::Pdf { bytes, .. } => ("deck.pdf", bytes.as_slice()),
        LoadedDeck::Markdown { content, .. } => ("deck.slides.md", content.as_bytes()),
    };
    let dest = format!("{dir}/{fname}");
    std::fs::write(&dest, payload).map_err(|e| format!("failed to stage deck to {dest}: {e}"))?;
    let _ = set_posix_acl(&dest, &build_acl_entries(false, "private", &[]));
    Ok((
        format!("/srv/present/{room_name}/{fname}"),
        target.sysroot_id.clone(),
    ))
}

fn resolve_staged_deck_path_with(srv_path: &str, cloud_mounted: bool) -> Option<String> {
    let rel = srv_path.strip_prefix("/srv/")?;
    if rel.is_empty() || rel.contains("..") || rel.starts_with('/') {
        return None;
    }
    if cloud_mounted {
        Some(format!("/mnt/cloud/srv/{rel}"))
    } else {
        Some(format!("/mnt/public/{rel}"))
    }
}

fn resolve_staged_deck_path(srv_path: &str, deck_sysroot: Option<&str>) -> Option<String> {
    let rel = srv_path.strip_prefix("/srv/")?;
    if rel.is_empty() || rel.contains("..") || rel.starts_with('/') {
        return None;
    }
    let mounts = live_mounted_cloudfs_mounts();
    if let Some(sr) = deck_sysroot {
        for m in mounts.iter().filter(|m| m.sysroot_id == sr) {
            let candidate = m.srv_rel_path(rel);
            if Path::new(&candidate).exists() {
                return Some(candidate);
            }
        }
    }
    for m in &mounts {
        let candidate = m.srv_rel_path(rel);
        if Path::new(&candidate).exists() {
            return Some(candidate);
        }
    }
    if is_cloud_mounted() {
        let primary = resolve_staged_deck_path_with(srv_path, true)?;
        if Path::new(&primary).exists() {
            return Some(primary);
        }
    }
    resolve_staged_deck_path_with(srv_path, false)
}

impl PresentApp {
    fn alloc_media_req(&mut self) -> u64 {
        self.media_req_seq = self.media_req_seq.wrapping_add(1);
        self.media_req_seq
    }

    fn alloc_job_id(&mut self) -> u64 {
        self.job_seq = self.job_seq.wrapping_add(1);
        self.job_seq
    }

    fn close_pdf(&mut self) {
        if let Some(doc_id) = self.pdf_doc_id.take() {
            let job_id = self.alloc_job_id();
            let _ = self.seat.queue_req(&ClientReq::PreviewJob {
                surface_id: self.surface_id,
                job_id,
                kind: PreviewJobKind::PdfClose { doc_id },
            });
        }
        self.pdf_last_rendered_page = None;
    }

    fn open_pdf_file(&mut self, path: &str) -> Result<(), String> {
        self.close_pdf();
        let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
        let job_id = self.alloc_job_id();
        self.seat
            .queue_req_with_fd(
                &ClientReq::PreviewJob {
                    surface_id: self.surface_id,
                    job_id,
                    kind: PreviewJobKind::PdfOpen {},
                },
                Some(file),
            )
            .map_err(|e| format!("failed to open PDF renderer: {e:?}"))?;
        Ok(())
    }

    fn request_pdf_page_if_needed(&mut self) {
        let Some(doc_id) = self.pdf_doc_id else {
            return;
        };
        let Some(room) = self.active.as_mut() else {
            return;
        };
        if room.format != "pdf" || room.pdf_pages == 0 {
            return;
        }
        let page = room.column.min(room.pdf_pages - 1) as u32;
        if self.pdf_last_rendered_page == Some(page) {
            return;
        }
        self.pdf_last_rendered_page = Some(page);
        room.pdf_loading = true;
        let job_id = self.alloc_job_id();
        let _ = self.seat.queue_req(&ClientReq::PreviewJob {
            surface_id: self.surface_id,
            job_id,
            kind: PreviewJobKind::PdfRender {
                doc_id,
                page,
                width: 1600,
            },
        });
    }

    fn handle_preview_job_result(&mut self, output: PreviewJobOutput) {
        match output {
            PreviewJobOutput::PdfOpened { doc_id, pages } => {
                if self.active.as_ref().is_some_and(|r| r.format == "pdf") {
                    self.pdf_doc_id = Some(doc_id);
                    self.pdf_last_rendered_page = None;
                    if let Some(room) = self.active.as_mut() {
                        room.pdf_doc_id = doc_id;
                        room.pdf_pages = pages.len();
                        if !pages.is_empty() && room.column >= pages.len() {
                            room.column = pages.len() - 1;
                        }
                        room.row = 0;
                    }
                    self.request_pdf_page_if_needed();
                    self.push_snapshot();
                } else {
                    let job_id = self.alloc_job_id();
                    let _ = self.seat.queue_req(&ClientReq::PreviewJob {
                        surface_id: self.surface_id,
                        job_id,
                        kind: PreviewJobKind::PdfClose { doc_id },
                    });
                }
            }
            PreviewJobOutput::PdfRendered {
                doc_id,
                page,
                width,
                height,
            } => {
                if self.pdf_doc_id == Some(doc_id) {
                    if let Some(room) = self.active.as_mut() {
                        room.pdf_loading = false;
                    }
                    self.send_doc_msg(&PresentHostMsg::PdfRendered {
                        doc_id,
                        page,
                        width,
                        height,
                    });
                    self.push_snapshot();
                }
            }
            PreviewJobOutput::Error { detail } => {
                if let Some(room) = self.active.as_mut() {
                    room.pdf_loading = false;
                }
                if !detail.is_empty() {
                    self.error = Some(format!("PDF render error: {detail}"));
                }
                self.push_snapshot();
            }
            _ => {}
        }
    }

    fn sync_room_state_ws(&self) {
        let Some(room) = self.active.as_ref() else {
            return;
        };
        if !room.writable || room.ended.is_some() {
            return;
        }
        let Some(ws) = self.ws.as_ref() else {
            return;
        };
        let audio_val = room
            .room_audio
            .as_deref()
            .map(Value::from)
            .unwrap_or(Value::Null);
        let _ = ws.send_json(&json!({
            "op": "state",
            "state": {
                "column": room.column,
                "row": room.row,
                "audio": audio_val,
            },
        }));
    }

    fn stop_audio_playback(&mut self) {
        if let Some((_, fd, _, _)) = self.pending_listen.take() {
            let _ = sys_call(Call::Close { fd: FdRef::Fd(fd) });
        }
        let req_id = self.alloc_media_req();
        let _ = self.seat.queue_req(&ClientReq::MediaControl {
            surface_id: self.surface_id,
            request_id: req_id,
            control: MediaControlOp::StopListen { stream_id: None },
        });
        if let Some(room) = self.active.as_mut() {
            room.listening = false;
        }
    }

    fn start_listening_room_audio(&mut self) {
        let Some(device) = self
            .active
            .as_ref()
            .and_then(|r| r.room_audio.clone())
            .filter(|d| d.starts_with("/dev/snd/"))
        else {
            self.error = Some("No live audio stream in this room.".into());
            return;
        };
        self.stop_audio_playback();
        let opened = match sys_call(Call::Open {
            path: device.clone(),
            flags: abi::O_RDONLY,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }) {
            Ok(v) => v,
            Err(e) => {
                self.error = Some(format!("Unable to open audio stream {device}: {}", e.errno.text()));
                return;
            }
        };
        let Some(fd) = opened.get("fd").and_then(Value::as_u64).map(|v| v as u32) else {
            self.error = Some("Failed to open audio stream descriptor.".into());
            return;
        };
        let offered = match sys_call(Call::Ioctl {
            fd: FdRef::Fd(fd),
            request: abi::SND_LISTEN,
            arg: Value::Null,
        }) {
            Ok(v) => v,
            Err(e) => {
                let _ = sys_call(Call::Close { fd: FdRef::Fd(fd) });
                self.error = Some(format!("Audio stream unavailable: {}", e.errno.text()));
                return;
            }
        };
        let Some(offer_sdp) = offered.get("sdp").and_then(Value::as_str) else {
            let _ = sys_call(Call::Close { fd: FdRef::Fd(fd) });
            self.error = Some("Audio stream offered no SDP.".into());
            return;
        };
        let session = offered
            .get("session")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let label = device
            .strip_prefix("/dev/snd/")
            .unwrap_or(&device)
            .to_owned();
        let req_id = self.alloc_media_req();
        self.pending_listen = Some((req_id, fd, session, device.clone()));
        let _ = self.seat.queue_req(&ClientReq::MediaControl {
            surface_id: self.surface_id,
            request_id: req_id,
            control: MediaControlOp::ListenSdp {
                stream_id: device,
                label,
                offer_sdp: offer_sdp.to_owned(),
                is_voice: false,
            },
        });
    }

    fn trigger_go_live(&mut self, keep: bool) {
        let Some(room) = self.active.as_ref() else {
            return;
        };
        let path = if room.path.starts_with('/') {
            room.path.clone()
        } else {
            format!("{}/presentation.slides.md", self.home_dir.trim_end_matches('/'))
        };
        let req_id = self.alloc_media_req();
        let _ = self.seat.queue_req(&ClientReq::MediaControl {
            surface_id: self.surface_id,
            request_id: req_id,
            control: MediaControlOp::GoLive { path, keep },
        });
    }

    fn handle_media_event(&mut self, payload: MediaEventPayload) {
        match payload {
            MediaEventPayload::LiveSoundState {
                active,
                device,
                recording,
                since_ms,
                progress,
                note,
                ..
            } => {
                let mut publish_audio_change = false;
                if let Some(room) = self.active.as_mut() {
                    let prev_audio = room.room_audio.clone();
                    let next_audio = if active {
                        device.clone().or_else(|| room.room_audio.clone())
                    } else {
                        None
                    };
                    if room.writable && prev_audio != next_audio {
                        room.room_audio = next_audio;
                        publish_audio_change = true;
                    }
                    room.live_sound = Some(LiveSoundView {
                        active,
                        device,
                        recording,
                        since_ms,
                        progress,
                        note,
                    });
                }
                if publish_audio_change {
                    self.sync_room_state_ws();
                }
                self.push_snapshot();
            }
            MediaEventPayload::SdpAnswer {
                request_id, sdp, ..
            } => {
                if let Some((pending_req, fd, session, _dev)) = self.pending_listen.take() {
                    if pending_req == request_id {
                        let res = sys_call(Call::Ioctl {
                            fd: FdRef::Fd(fd),
                            request: abi::SND_ANSWER,
                            arg: json!({ "session": session, "sdp": sdp }),
                        });
                        let _ = sys_call(Call::Close { fd: FdRef::Fd(fd) });
                        if res.is_ok() {
                            if let Some(room) = self.active.as_mut() {
                                room.listening = true;
                            }
                        } else {
                            self.error = Some("Failed to connect live audio stream.".into());
                        }
                        self.push_snapshot();
                    } else {
                        let _ = sys_call(Call::Close { fd: FdRef::Fd(fd) });
                    }
                }
            }
            MediaEventPayload::StreamState { state, .. } => {
                if matches!(state.as_str(), "failed" | "stopped_by_user") {
                    if let Some(room) = self.active.as_mut() {
                        room.listening = false;
                    }
                    self.push_snapshot();
                }
            }
            MediaEventPayload::Error { detail, .. } if !detail.is_empty() => {
                self.error = Some(detail);
                self.push_snapshot();
            }
            _ => {}
        }
    }
    fn send_doc_msg(&mut self, msg: &PresentHostMsg) {
        if !self.doc_ready {
            return;
        }
        if let Ok(raw) = serde_json::to_string(msg) {
            self.chunk_seq = self.chunk_seq.wrapping_add(1);
            for part in chunk_document_message(self.chunk_seq, &raw) {
                let _ = self.seat.queue_req(&ClientReq::DocumentReply {
                    surface_id: self.surface_id,
                    text: part,
                });
            }
        }
    }

    fn push_snapshot(&mut self) {
        if !self.doc_ready {
            return;
        }
        let view = if self.active.is_some() {
            "stage"
        } else {
            "lobby"
        };
        let msg = PresentHostMsg::Snapshot {
            view: view.to_owned(),
            authenticated: self.authenticated,
            cloud_user: self.cloud_user.clone(),
            decks: self.decks.clone(),
            rooms: self.rooms.clone(),
            room: self.active.clone(),
            error: self.error.clone(),
            notice: self.notice.clone(),
        };
        self.send_doc_msg(&msg);
    }

    fn update_title(&mut self) {
        let title = match &self.active {
            Some(r) => format!("Present — {}", r.name),
            None => "Present".to_owned(),
        };
        let _ = self.seat.queue_req(&ClientReq::SetTitle {
            surface_id: self.surface_id,
            title,
        });
    }

    fn refresh_lobby(&mut self) {
        match fetch_lobby_state() {
            Ok(state) => {
                self.rooms = state.rooms;
                self.authenticated = state.authenticated;
                self.cloud_user = state.cloud_user;
                self.error = None;
            }
            Err(e) => {
                self.error = Some(e);
            }
        }
        self.decks = scan_available_decks(&self.home_dir, self.cloud_user.as_deref());
    }

    fn leave_current_room(&mut self) {
        let was_live = self
            .active
            .as_ref()
            .and_then(|r| r.live_sound.as_ref())
            .is_some_and(|s| s.active);
        if was_live {
            self.trigger_go_live(false);
        }
        self.stop_audio_playback();
        self.close_pdf();
        if let Some(mut sock) = self.ws.take() {
            sock.send_close(1000, "leave");
        }
        self.active = None;
        self.error = None;
        self.notice = None;
        self.update_title();
    }

    fn host_deck(
        &mut self,
        path: &str,
        room_opt: Option<&str>,
        access_opt: Option<&str>,
    ) -> Result<String, String> {
        let access = normalize_access(access_opt)?;
        let deck = load_local_deck(path, &self.home_dir)?;
        let room_name = match room_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                if !valid_channel_name(r) {
                    return Err(format!(
                        "Invalid room name '{r}' (use lowercase letters, digits, '.', '_', '-')"
                    ));
                }
                r.to_owned()
            }
            None => derive_room_name(deck.path()),
        };

        // Ensure user is signed in to Cloud before attempting to stage into CloudFS `/srv/present`.
        let (who_status, who_body) = ws_http("GET", "/api/ws/channels?kind=present", None)
            .map_err(|e| format!("failed to check Cloud session: {e}"))?;
        let is_authed = who_status == 200
            && who_body
                .get("authenticated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if !is_authed {
            return Err("Sign in to open a channel; guests may only join public channels".into());
        }

        // Stage the deck ONCE in a mounted writable `cloudfs` claim (`/mnt/cloud` or
        // `/mnt/sysroots/<org>/<ns>/<slug>`). The WebSocket channel carries only a lightweight
        // file reference (`deck`, `deck_sysroot`) & slide-turn sync state.
        let (srv_deck, deck_sysroot) = stage_deck_in_cloudfs(&room_name, &deck)?;
        let mut meta = match &deck {
            LoadedDeck::Pdf { path, title, bytes } => json!({
                "title": title,
                "path": path,
                "deck": srv_deck,
                "format": "pdf",
                "mime": "application/pdf",
                "size": bytes.len(),
            }),
            LoadedDeck::Markdown {
                path,
                title,
                content,
                ..
            } => json!({
                "title": title,
                "path": path,
                "deck": srv_deck,
                "format": "markdown",
                "mime": "text/markdown; charset=utf-8",
                "size": content.len(),
            }),
        };
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("deck_sysroot".into(), json!(deck_sysroot));
        }

        let body = json!({
            "name": room_name,
            "access": access,
            "kind": "present",
            "meta": meta,
            "state": {
                "column": 0,
                "row": 0,
            },
        });
        let (status, resp) = ws_http("POST", "/api/ws/channels", Some(body))
            .map_err(|e| {
                cleanup_staged_deck(&room_name);
                format!("failed to open room: {e}")
            })?;
        if status != 200 && status != 201 {
            cleanup_staged_deck(&room_name);
            let msg = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("failed to create presentation room");
            return Err(msg.to_owned());
        }

        // Sync POSIX permissions & ACLs on `/mnt/cloud/srv/present/<room>` with room access.
        let writers = parse_writers_value(resp.get("channel").and_then(|c| c.get("writers")));
        apply_staged_permissions(&room_name, &access, &writers);

        self.join_room_internal(&room_name, Some(deck))?;
        Ok(format!(
            "Presenting '{}' in room '{}' (access: {})",
            path, room_name, access
        ))
    }

    fn join_room_internal(
        &mut self,
        room_name: &str,
        preloaded: Option<LoadedDeck>,
    ) -> Result<(), String> {
        let name = room_name.trim();
        if !valid_channel_name(name) {
            return Err(format!("Invalid room name '{name}'"));
        }
        // Check channel exists & is readable via REST first so we get crisp HTTP status messages!
        let (status, info) = ws_http("GET", &format!("/api/ws/channels/{name}"), None)
            .map_err(|e| format!("failed to query room '{name}': {e}"))?;
        if status != 200 {
            let msg = info
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("room not found or access denied");
            return Err(msg.to_owned());
        }
        let ch = info.get("channel").unwrap_or(&info);
        let owner = ch
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let access = ch
            .get("access")
            .and_then(Value::as_str)
            .unwrap_or("public")
            .to_owned();
        let is_owner = ch.get("is_owner").and_then(Value::as_bool).unwrap_or(false);
        let writable = ch.get("writable").and_then(Value::as_bool).unwrap_or(false);
        let writers = parse_writers_value(ch.get("writers"));
        let meta = ch.get("meta");
        let path = preloaded
            .as_ref()
            .map(|d| d.path().to_owned())
            .or_else(|| meta.and_then(|m| m.get("path")).and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        let title = preloaded
            .as_ref()
            .map(|d| d.title().to_owned())
            .or_else(|| meta.and_then(|m| m.get("title")).and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| name.to_owned());
        let format_str = match &preloaded {
            Some(LoadedDeck::Pdf { .. }) => "pdf",
            Some(LoadedDeck::Markdown { .. }) => "markdown",
            None => meta
                .and_then(|m| m.get("format"))
                .and_then(Value::as_str)
                .unwrap_or("markdown"),
        }
        .to_owned();
        let staged_srv_path = meta
            .and_then(|m| m.get("deck"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let deck_sysroot = meta
            .and_then(|m| m.get("deck_sysroot"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        let mut pdf_vfs_path: Option<String> = None;
        let slides = if format_str == "pdf" {
            if let Some(LoadedDeck::Pdf { path: local_p, .. }) = preloaded {
                pdf_vfs_path = Some(local_p);
            } else if let Some(ref srv) = staged_srv_path {
                let vfs_path = resolve_staged_deck_path(srv, deck_sysroot.as_deref())
                    .ok_or_else(|| format!("invalid deck path '{srv}'"))?;
                pdf_vfs_path = Some(vfs_path);
            } else {
                return Err("PDF room is missing a staged deck file reference".into());
            }
            Vec::new()
        } else if let Some(LoadedDeck::Markdown { slides, .. }) = preloaded {
            slides
        } else if let Some(ref srv) = staged_srv_path {
            let vfs_path = resolve_staged_deck_path(srv, deck_sysroot.as_deref())
                .ok_or_else(|| format!("invalid deck path '{srv}'"))?;
            let content = std::fs::read_to_string(&vfs_path)
                .map_err(|e| format!("failed to read presentation deck ({vfs_path}): {e}"))?;
            parse_slides(&content, if path.is_empty() { name } else { &path })
        } else if let Some(content) = meta.and_then(|m| m.get("content")).and_then(Value::as_str) {
            parse_slides(content, if path.is_empty() { name } else { &path })
        } else if !path.is_empty() {
            match load_local_deck(&path, &self.home_dir) {
                Ok(LoadedDeck::Markdown { slides, .. }) => slides,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let state_v = ch.get("state");
        let raw_col = state_v
            .and_then(|s| s.get("column"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let raw_row = state_v
            .and_then(|s| s.get("row"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let room_audio = state_v
            .and_then(|s| s.get("audio"))
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("/dev/snd/"))
            .map(str::to_owned);
        let (column, row) = if format_str == "pdf" {
            (raw_col, 0)
        } else {
            clamp_slide_pos(&slides, raw_col, raw_row)
        };

        let sock = WsSocket::connect(&format!("/api/ws/channels/{name}"))
            .map_err(|e| format!("failed to connect room WebSocket '{name}': {e}"))?;

        if let Some(mut old) = self.ws.take() {
            old.send_close(1000, "switch");
        }
        self.stop_audio_playback();
        self.close_pdf();
        self.ws = Some(sock);
        self.error = None;
        self.notice = None;
        let is_pdf = format_str == "pdf";
        self.active = Some(ActiveRoomView {
            name: name.to_owned(),
            owner,
            access,
            is_owner,
            writable,
            title,
            path,
            format: format_str,
            slides,
            pdf_doc_id: 0,
            pdf_pages: 0,
            pdf_loading: is_pdf,
            column,
            row,
            host_column: column,
            host_row: row,
            following: true,
            peers: Vec::new(),
            writers,
            requests: Vec::new(),
            my_peer_id: String::new(),
            asked: false,
            live_sound: None,
            room_audio,
            listening: false,
            ended: None,
        });
        if let Some(vfs_pdf) = pdf_vfs_path
            && let Err(err) = self.open_pdf_file(&vfs_pdf)
        {
            self.error = Some(err);
        }
        self.update_title();
        Ok(())
    }

    fn handle_ws_text(&mut self, text: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(text) else {
            return;
        };
        let event = msg.get("event").and_then(Value::as_str).unwrap_or("");
        let mut changed = false;

        match event {
            "welcome" => {
                if let Some(room) = self.active.as_mut() {
                    room.my_peer_id = msg
                        .get("peer_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    if let Some(o) = msg.get("owner").and_then(Value::as_str) {
                        room.owner = o.to_owned();
                    }
                    if let Some(a) = msg.get("access").and_then(Value::as_str) {
                        room.access = a.to_owned();
                    }
                    room.is_owner = msg
                        .get("is_owner")
                        .and_then(Value::as_bool)
                        .unwrap_or(room.is_owner);
                    room.writable = msg
                        .get("writable")
                        .and_then(Value::as_bool)
                        .unwrap_or(room.writable);
                    room.peers = parse_peers_value(msg.get("peers"));
                    room.writers = parse_writers_value(msg.get("writers"));
                    if let Some(meta) = msg.get("meta") {
                        if let Some(t) = meta.get("title").and_then(Value::as_str) {
                            room.title = t.to_owned();
                        }
                        if let Some(p) = meta.get("path").and_then(Value::as_str) {
                            room.path = p.to_owned();
                        }
                        if let Some(content) = meta.get("content").and_then(Value::as_str) {
                            let parsed = parse_slides(
                                content,
                                if room.path.is_empty() {
                                    &room.name
                                } else {
                                    &room.path
                                },
                            );
                            if !parsed.is_empty() {
                                room.slides = parsed;
                            }
                        }
                    }
                    if let Some(st) = msg.get("state") {
                        let col = st.get("column").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let row = st.get("row").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let (c, r) = if room.format == "pdf" {
                            let c = if room.pdf_pages > 0 {
                                col.min(room.pdf_pages - 1)
                            } else {
                                col
                            };
                            (c, 0)
                        } else {
                            clamp_slide_pos(&room.slides, col, row)
                        };
                        room.host_column = c;
                        room.host_row = r;
                        if room.writable || room.following {
                            room.column = c;
                            room.row = r;
                        }
                        if let Some(a) = st.get("audio") {
                            room.room_audio = a
                                .as_str()
                                .filter(|s| s.starts_with("/dev/snd/"))
                                .map(str::to_owned);
                        }
                    }
                    changed = true;
                }
                self.request_pdf_page_if_needed();
            }
            "state" => {
                if let Some(room) = self.active.as_mut() {
                    if let Some(meta) = msg.get("meta") {
                        if let Some(t) = meta.get("title").and_then(Value::as_str) {
                            room.title = t.to_owned();
                        }
                        if let Some(p) = meta.get("path").and_then(Value::as_str) {
                            room.path = p.to_owned();
                        }
                        if let Some(content) = meta.get("content").and_then(Value::as_str) {
                            let parsed = parse_slides(
                                content,
                                if room.path.is_empty() {
                                    &room.name
                                } else {
                                    &room.path
                                },
                            );
                            if !parsed.is_empty() {
                                room.slides = parsed;
                            }
                        }
                    }
                    if let Some(st) = msg.get("state") {
                        let col = st
                            .get("column")
                            .and_then(Value::as_u64)
                            .unwrap_or(room.host_column as u64)
                            as usize;
                        let row = st
                            .get("row")
                            .and_then(Value::as_u64)
                            .unwrap_or(room.host_row as u64) as usize;
                        let (c, r) = if room.format == "pdf" {
                            let c = if room.pdf_pages > 0 {
                                col.min(room.pdf_pages - 1)
                            } else {
                                col
                            };
                            (c, 0)
                        } else {
                            clamp_slide_pos(&room.slides, col, row)
                        };
                        room.host_column = c;
                        room.host_row = r;
                        if room.writable || room.following {
                            room.column = c;
                            room.row = r;
                        }
                        if let Some(a) = st.get("audio") {
                            let next = a
                                .as_str()
                                .filter(|s| s.starts_with("/dev/snd/"))
                                .map(str::to_owned);
                            if next.is_none() && room.listening {
                                room.listening = false;
                            }
                            room.room_audio = next;
                        }
                    }
                    changed = true;
                }
                self.request_pdf_page_if_needed();
            }
            "peer_joined" => {
                if let Some(room) = self.active.as_mut()
                    && let Some(pid) = msg.get("peer_id").and_then(Value::as_str)
                {
                    room.peers.retain(|p| p.peer_id != pid);
                    room.peers.push(PeerInfo {
                        peer_id: pid.to_owned(),
                        name: msg
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("guest")
                            .to_owned(),
                        uid: msg.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32,
                        is_owner: msg
                            .get("is_owner")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        writable: msg
                            .get("writable")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    });
                    changed = true;
                }
            }
            "peer_left" => {
                if let Some(room) = self.active.as_mut()
                    && let Some(pid) = msg.get("peer_id").and_then(Value::as_str)
                {
                    room.peers.retain(|p| p.peer_id != pid);
                    room.requests.retain(|r| r.peer_id != pid);
                    changed = true;
                }
            }
            "from_peer" => {
                if let Some(room) = self.active.as_mut()
                    && room.is_owner
                    && let Some(pid) = msg.get("peer_id").and_then(Value::as_str)
                    && let Some(payload) = msg.get("payload")
                {
                    let kind = payload.get("type").and_then(Value::as_str).unwrap_or("");
                    if kind == "ask_to_speak" {
                        let name = msg
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("guest")
                            .to_owned();
                        let uid = msg.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
                        if !room.requests.iter().any(|r| r.peer_id == pid) {
                            room.requests.push(SpeakRequest {
                                peer_id: pid.to_owned(),
                                name: name.clone(),
                                uid,
                            });
                        }
                        self.notice = Some(format!("{name} asked to speak"));
                        changed = true;
                    } else if kind == "withdraw_ask" {
                        room.requests.retain(|r| r.peer_id != pid);
                        changed = true;
                    }
                }
            }
            "from_owner" => {
                if let Some(room) = self.active.as_mut()
                    && let Some(payload) = msg.get("payload")
                {
                    let kind = payload.get("type").and_then(Value::as_str).unwrap_or("");
                    if kind == "speak_allowed" {
                        room.asked = false;
                        self.notice = Some("Host granted you presenter controls".into());
                        changed = true;
                    } else if kind == "speak_dismissed" {
                        room.asked = false;
                        self.notice = Some("Host dismissed your request".into());
                        changed = true;
                    }
                }
            }
            "access" => {
                if let Some(room) = self.active.as_mut()
                    && let Some(w) = msg.get("writable").and_then(Value::as_bool)
                {
                    room.writable = w;
                    if w {
                        room.asked = false;
                        room.following = true;
                        room.column = room.host_column;
                        room.row = room.host_row;
                    }
                    changed = true;
                }
            }
            "channel_updated" => {
                if let Some(room) = self.active.as_mut()
                    && let Some(acc) = msg.get("access").and_then(Value::as_str)
                {
                    room.access = acc.to_owned();
                    if room.is_owner {
                        apply_staged_permissions(&room.name, &room.access, &room.writers);
                    }
                    changed = true;
                }
            }
            "writers_updated" => {
                if let Some(room) = self.active.as_mut() {
                    room.writers = parse_writers_value(msg.get("writers"));
                    if room.is_owner {
                        apply_staged_permissions(&room.name, &room.access, &room.writers);
                    }
                    changed = true;
                }
            }
            "closed" => {
                if let Some(room) = self.active.as_mut() {
                    if room.is_owner {
                        cleanup_staged_deck(&room.name);
                    }
                    room.ended = Some("The presentation ended.".into());
                    room.writable = false;
                    self.ws = None;
                    changed = true;
                }
            }
            "revoked" => {
                if let Some(room) = self.active.as_mut() {
                    room.ended = Some("Access to this presentation was revoked by the host.".into());
                    room.writable = false;
                    self.ws = None;
                    changed = true;
                }
            }
            "error" => {
                if let Some(err) = msg.get("error").and_then(Value::as_str) {
                    self.error = Some(err.to_owned());
                    changed = true;
                }
            }
            _ => {}
        }

        if changed {
            self.request_pdf_page_if_needed();
            self.push_snapshot();
        }
    }

    fn poll_ws(&mut self) {
        let mut texts = Vec::new();
        let mut closed_reason: Option<String> = None;
        if let Some(sock) = self.ws.as_mut() {
            loop {
                match sock.try_recv() {
                    Ok(Some(WsFrame::Text(t))) => texts.push(t),
                    Ok(Some(WsFrame::Binary(_))) => {}
                    Ok(Some(WsFrame::Close { reason, .. })) => {
                        closed_reason = Some(reason);
                        break;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        closed_reason = Some("disconnected".into());
                        break;
                    }
                }
            }
        }
        for t in texts {
            self.handle_ws_text(&t);
        }
        if let Some(reason) = closed_reason {
            self.ws = None;
            if let Some(room) = self.active.as_mut()
                && room.ended.is_none()
            {
                room.ended = Some(if reason == "revoked" {
                    "Access to this presentation was revoked by the host.".into()
                } else {
                    "The presentation ended.".into()
                });
                room.writable = false;
                self.push_snapshot();
            }
        }
    }

    fn handle_ui_msg(&mut self, msg: PresentUiMsg) {
        self.error = None;
        match msg {
            PresentUiMsg::Ready => {
                self.doc_ready = true;
                if self.active.is_none() {
                    self.refresh_lobby();
                }
                self.push_snapshot();
            }
            PresentUiMsg::RefreshLobby => {
                self.refresh_lobby();
                self.push_snapshot();
            }
            PresentUiMsg::HostDeck { path, room, access } => {
                match self.host_deck(&path, room.as_deref(), access.as_deref()) {
                    Ok(note) => {
                        self.notice = Some(note);
                    }
                    Err(e) => {
                        self.error = Some(e);
                    }
                }
                self.push_snapshot();
            }
            PresentUiMsg::JoinRoom { room } => {
                if let Err(e) = self.join_room_internal(&room, None) {
                    self.error = Some(e);
                }
                self.push_snapshot();
            }
            PresentUiMsg::LeaveRoom => {
                self.leave_current_room();
                self.refresh_lobby();
                self.push_snapshot();
            }
            PresentUiMsg::GoSlide { column, row } => {
                let mut moved = false;
                let mut should_broadcast = false;
                if let Some(room) = self.active.as_mut()
                    && room.ended.is_none()
                {
                    if room.format == "pdf" {
                        if room.pdf_pages > 0 {
                            let c = column.min(room.pdf_pages - 1);
                            room.column = c;
                            room.row = 0;
                            moved = true;
                        }
                    } else {
                        let (c, r) = clamp_slide_pos(&room.slides, column, row);
                        room.column = c;
                        room.row = r;
                        moved = true;
                    }
                    if moved {
                        if room.writable {
                            room.host_column = room.column;
                            room.host_row = room.row;
                            room.following = true;
                            should_broadcast = true;
                        } else {
                            room.following =
                                room.column == room.host_column && room.row == room.host_row;
                        }
                    }
                }
                if moved {
                    self.request_pdf_page_if_needed();
                    if should_broadcast {
                        self.sync_room_state_ws();
                    }
                    self.push_snapshot();
                }
            }
            PresentUiMsg::FollowHost => {
                let mut jumped = false;
                if let Some(room) = self.active.as_mut()
                    && room.ended.is_none()
                {
                    room.following = true;
                    room.column = room.host_column;
                    room.row = room.host_row;
                    jumped = true;
                }
                if jumped {
                    self.request_pdf_page_if_needed();
                    self.push_snapshot();
                }
            }
            PresentUiMsg::SetAccess { access } => {
                if let Some(room) = self.active.as_ref()
                    && room.is_owner
                    && let Some(ws) = self.ws.as_ref()
                    && let Ok(norm) = normalize_access(Some(&access))
                {
                    let _ = ws.send_json(&json!({
                        "op": "set_access",
                        "access": norm,
                    }));
                }
            }
            PresentUiMsg::AddCohost { username } => {
                let u = username.trim();
                if !u.is_empty()
                    && let Some(room) = self.active.as_ref()
                    && room.is_owner
                    && let Some(ws) = self.ws.as_ref()
                {
                    let _ = ws.send_json(&json!({
                        "op": "grant_writer",
                        "username": u,
                    }));
                }
            }
            PresentUiMsg::RemoveCohost { username } => {
                let u = username.trim();
                if !u.is_empty()
                    && let Some(room) = self.active.as_ref()
                    && room.is_owner
                    && let Some(ws) = self.ws.as_ref()
                {
                    let _ = ws.send_json(&json!({
                        "op": "revoke_writer",
                        "username": u,
                    }));
                }
            }
            PresentUiMsg::AskToSpeak => {
                if let Some(room) = self.active.as_mut()
                    && !room.is_owner
                    && !room.writable
                    && room.ended.is_none()
                    && let Some(ws) = self.ws.as_ref()
                {
                    room.asked = true;
                    let _ = ws.send_json(&json!({
                        "op": "to_owner",
                        "payload": { "type": "ask_to_speak" },
                    }));
                    self.notice = Some("Request sent to host".into());
                    self.push_snapshot();
                }
            }
            PresentUiMsg::WithdrawAsk => {
                if let Some(room) = self.active.as_mut()
                    && room.asked
                    && let Some(ws) = self.ws.as_ref()
                {
                    room.asked = false;
                    let _ = ws.send_json(&json!({
                        "op": "to_owner",
                        "payload": { "type": "withdraw_ask" },
                    }));
                    self.notice = None;
                    self.push_snapshot();
                }
            }
            PresentUiMsg::AllowPeer { peer_id } => {
                if let Some(room) = self.active.as_mut()
                    && room.is_owner
                    && let Some(ws) = self.ws.as_ref()
                {
                    room.requests.retain(|r| r.peer_id != peer_id);
                    for p in &mut room.peers {
                        if p.peer_id == peer_id {
                            p.writable = true;
                        }
                    }
                    let _ = ws.send_json(&json!({
                        "op": "grant_writer",
                        "peer_id": peer_id,
                    }));
                    let _ = ws.send_json(&json!({
                        "op": "to_peer",
                        "peer_id": peer_id,
                        "payload": { "type": "speak_allowed" },
                    }));
                    self.push_snapshot();
                }
            }
            PresentUiMsg::DismissPeer { peer_id } => {
                if let Some(room) = self.active.as_mut()
                    && room.is_owner
                    && let Some(ws) = self.ws.as_ref()
                {
                    room.requests.retain(|r| r.peer_id != peer_id);
                    for p in &mut room.peers {
                        if p.peer_id == peer_id {
                            p.writable = false;
                        }
                    }
                    let _ = ws.send_json(&json!({
                        "op": "revoke_writer",
                        "peer_id": peer_id,
                    }));
                    let _ = ws.send_json(&json!({
                        "op": "to_peer",
                        "peer_id": peer_id,
                        "payload": { "type": "speak_dismissed" },
                    }));
                    self.push_snapshot();
                }
            }
            PresentUiMsg::StopRoom => {
                if let Some(room) = self.active.as_ref()
                    && room.is_owner
                {
                    let room_name = room.name.clone();
                    if let Some(ws) = self.ws.as_ref() {
                        let _ = ws.send_json(&json!({ "op": "close" }));
                    }
                    cleanup_staged_deck(&room_name);
                    self.leave_current_room();
                    self.refresh_lobby();
                    self.notice = Some("Presentation stopped.".into());
                    self.push_snapshot();
                }
            }
            PresentUiMsg::GoLive { keep } => {
                if let Some(room) = self.active.as_ref()
                    && room.writable
                    && room.ended.is_none()
                {
                    self.trigger_go_live(keep);
                }
            }
            PresentUiMsg::StopLiveSound => {
                if self
                    .active
                    .as_ref()
                    .and_then(|r| r.live_sound.as_ref())
                    .is_some_and(|s| s.active)
                {
                    self.trigger_go_live(false);
                }
            }
            PresentUiMsg::ListenAudio => {
                self.start_listening_room_audio();
                self.push_snapshot();
            }
            PresentUiMsg::StopListenAudio => {
                self.stop_audio_playback();
                self.push_snapshot();
            }
            PresentUiMsg::CopyText { text } => {
                let _ = self.seat.queue_req(&ClientReq::ClipboardWrite {
                    surface_id: self.surface_id,
                    item: TransferItem {
                        mime: "text/plain".into(),
                        data: text.into_bytes().into(),
                    },
                });
            }
        }
    }

    fn handle_control_req(&mut self, req: PresentControlReq) -> PresentControlReply {
        match req {
            PresentControlReq::Focus {} => PresentControlReply {
                ok: true,
                room: self.active.as_ref().map(|r| r.name.clone()),
                stdout: None,
                error: None,
            },
            PresentControlReq::Lobby {} => {
                if self.active.is_none() {
                    self.refresh_lobby();
                    self.push_snapshot();
                }
                PresentControlReply {
                    ok: true,
                    room: self.active.as_ref().map(|r| r.name.clone()),
                    stdout: None,
                    error: None,
                }
            }
            PresentControlReq::Host { path, room, access } => {
                match self.host_deck(&path, room.as_deref(), access.as_deref()) {
                    Ok(line) => {
                        let rname = self.active.as_ref().map(|r| r.name.clone());
                        self.push_snapshot();
                        PresentControlReply {
                            ok: true,
                            room: rname,
                            stdout: Some(line),
                            error: None,
                        }
                    }
                    Err(err) => {
                        self.error = Some(err.clone());
                        self.push_snapshot();
                        PresentControlReply {
                            ok: false,
                            room: None,
                            stdout: None,
                            error: Some(err),
                        }
                    }
                }
            }
            PresentControlReq::Join { room } => match self.join_room_internal(&room, None) {
                Ok(()) => {
                    self.push_snapshot();
                    PresentControlReply {
                        ok: true,
                        room: Some(room.clone()),
                        stdout: Some(format!("Joined room '{room}'")),
                        error: None,
                    }
                }
                Err(err) => {
                    self.error = Some(err.clone());
                    self.push_snapshot();
                    PresentControlReply {
                        ok: false,
                        room: None,
                        stdout: None,
                        error: Some(err),
                    }
                }
            },
        }
    }

    fn poll_control(&mut self) {
        let mut accepted = Vec::new();
        if let Some(ref listener) = self.ctrl_listener {
            for _ in 0..MAX_CONTROL_PEERS_PER_TICK {
                match listener.accept_flags(SOCK_CLOEXEC | SOCK_NONBLOCK) {
                    Ok((stream, peer)) => accepted.push((stream, peer)),
                    Err(Errno::EAGAIN | Errno::EINTR) => break,
                    Err(_) => break,
                }
            }
        }
        for (stream, peer) in accepted {
            if peer.uid != self.uid && peer.uid != 0 {
                continue;
            }
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                if raw.contains(&b'\n') {
                    break;
                }
                match stream.recv(&mut buf, MSG_DONTWAIT) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw.len() + n > MAX_CONTROL_LINE_BYTES {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    Err(Errno::EAGAIN | Errno::EINTR) => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            let line = raw
                .iter()
                .position(|&b| b == b'\n')
                .map(|nl| &raw[..nl])
                .unwrap_or(&raw);
            let reply = match serde_json::from_slice::<PresentControlReq>(line) {
                Ok(req) => self.handle_control_req(req),
                Err(e) => PresentControlReply {
                    ok: false,
                    room: None,
                    stdout: None,
                    error: Some(format!("invalid control request: {e}")),
                },
            };
            if let Ok(encoded) = serde_json::to_string(&reply) {
                let _ = send_all(&stream, format!("{encoded}\n").as_bytes());
            }
        }
    }

    fn run(mut self) -> Result<(), Errno> {
        let _ = self.seat.socket.set_nonblocking(true);
        while !STOP.load(Ordering::SeqCst) && !self.closing {
            self.poll_control();
            self.poll_ws();
            let events = match self.seat.drain_events() {
                Ok(ev) => ev,
                Err(Errno::EPIPE | Errno::ECONNRESET) => break,
                Err(e) => return Err(e),
            };
            for ev in events {
                match ev {
                    ClientEvent::CloseRequested { surface_id }
                        if surface_id == self.surface_id =>
                    {
                        self.closing = true;
                        break;
                    }
                    ClientEvent::PasteRequested { surface_id }
                        if surface_id == self.surface_id =>
                    {
                        let _ = self
                            .seat
                            .queue_req(&ClientReq::ClipboardRead { surface_id });
                    }
                    ClientEvent::Clipboard { item } => {
                        let text = String::from_utf8_lossy(&item.data).into_owned();
                        self.send_doc_msg(&PresentHostMsg::Paste { text });
                    }
                    ClientEvent::MediaEvent {
                        surface_id,
                        payload,
                    } if surface_id == self.surface_id => {
                        self.handle_media_event(payload);
                    }
                    ClientEvent::PreviewJobResult {
                        surface_id, output, ..
                    } if surface_id == self.surface_id => {
                        self.handle_preview_job_result(output);
                    }
                    ClientEvent::DocumentMessage { surface_id, text }
                        if surface_id == self.surface_id =>
                    {
                        if let Some(full) = self.doc_asm.feed(&text).into_payload(&text)
                            && let Ok(ui_msg) = serde_json::from_str::<PresentUiMsg>(&full)
                        {
                            self.handle_ui_msg(ui_msg);
                        }
                    }
                    _ => {}
                }
            }
            if self.closing {
                break;
            }
            if let Err(Errno::EPIPE | Errno::ECONNRESET) = self.seat.flush_nonblocking() {
                break;
            }
            let mut rfds = vec![self.seat.fd()];
            if let Some(ref l) = self.ctrl_listener {
                rfds.push(l.as_raw_fd());
            }
            if let Some(ref ws) = self.ws {
                rfds.push(ws.as_raw_fd());
            }
            let mut wfds = Vec::new();
            if !self.seat.out_queue.is_empty() {
                wfds.push(self.seat.fd());
            }
            poll_fds(&rfds, &wfds, 30);
        }

        self.close_pdf();
        if let Some(mut ws) = self.ws.take() {
            ws.send_close(1000, "closed");
        }
        let _ = self.seat.send_blocking(&ClientReq::Destroy {
            surface_id: self.surface_id,
        });
        if let Some(ino) = self.ctrl_ino
            && lstat_path(&self.ctrl_path).ok().map(|s| s.ino) == Some(ino)
        {
            let _ = std::fs::remove_file(&self.ctrl_path);
        }
        Ok(())
    }
}

fn parse_startup_req() -> Result<PresentControlReq, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut host_path: Option<String> = None;
    let mut join_room: Option<String> = None;
    let mut room: Option<String> = None;
    let mut access: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                host_path = args.get(i + 1).cloned();
                i += 2;
            }
            "--join" => {
                join_room = args.get(i + 1).cloned();
                i += 2;
            }
            "--room" | "-n" => {
                room = args.get(i + 1).cloned();
                i += 2;
            }
            "--access" => {
                access = args.get(i + 1).cloned();
                i += 2;
            }
            "--" => {
                if let Some(rest) = args.get(i + 1)
                    && host_path.is_none()
                    && join_room.is_none()
                {
                    host_path = Some(rest.clone());
                }
                break;
            }
            arg if !arg.starts_with('-') => {
                if host_path.is_none() && join_room.is_none() {
                    host_path = Some(arg.to_owned());
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    if let Some(p) = host_path {
        Ok(PresentControlReq::Host {
            path: p,
            room,
            access,
        })
    } else if let Some(r) = join_room {
        Ok(PresentControlReq::Join { room: r })
    } else {
        Ok(PresentControlReq::Lobby {})
    }
}

fn run() -> Result<(), String> {
    let _ = os_posix::init_preopens();
    install_signals();
    let startup = parse_startup_req()?;
    let uid = getuid();

    if let Some(rep) = try_forward_to_existing(uid, &startup)? {
        if let Some(line) = rep.stdout {
            println!("{line}");
        }
        if !rep.ok {
            return Err(rep.error.unwrap_or_else(|| "present request failed".into()));
        }
        return Ok(());
    }

    let bundle_bytes = std::fs::read(PRESENT_BUNDLE)
        .map_err(|e| format!("failed to read {PRESENT_BUNDLE}: {e}"))?;
    let expected_sha384 = sha384_hex(&bundle_bytes);

    let mut seat = SeatConn::connect().map_err(|e| format!("connect seat: {e:?}"))?;
    seat.send_blocking(&ClientReq::Hello {
        versions: vec![1],
        required: vec![
            "document".into(),
            "fullscreen".into(),
            "clipboard".into(),
            "preview-compute".into(),
        ],
    })
    .map_err(|e| format!("seat hello: {e:?}"))?;
    match seat.recv_blocking().map_err(|e| format!("seat recv: {e:?}"))? {
        ClientEvent::Hello { version: 1 } => {}
        ClientEvent::Error { errno } => return Err(format!("seat error: {errno:?}")),
        _ => return Err("unsupported compositor protocol".into()),
    }

    seat.send_blocking(&ClientReq::CreateSurface {
        spec: SurfaceSpec {
            role: SurfaceRole::Window,
            kind: SurfaceKind::Document(DocumentSource {
                bundle_path: PRESENT_BUNDLE.into(),
                expected_sha384,
            }),
            title: "Present".into(),
            rect: Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
            min_size: Size {
                width: 360,
                height: 260,
            },
            max_size: None,
            resizable: true,
            app_id: Some("present".into()),
        },
    })
    .map_err(|e| format!("create surface: {e:?}"))?;

    let surface_id = match seat.recv_blocking().map_err(|e| format!("create recv: {e:?}"))? {
        ClientEvent::Created { surface_id } => surface_id,
        ClientEvent::Error { errno } => return Err(format!("create surface error: {errno:?}")),
        _ => return Err("unexpected compositor reply".into()),
    };

    let (ctrl_listener, ctrl_path, ctrl_ino) = bind_control_socket(uid);
    let home_dir = lookup_home_dir(uid);
    let mut app = PresentApp {
        seat,
        surface_id,
        uid,
        home_dir,
        doc_ready: false,
        chunk_seq: 0,
        media_req_seq: 0,
        job_seq: 0,
        doc_asm: DocChunkAssembler::default(),
        ctrl_listener,
        ctrl_path,
        ctrl_ino,
        authenticated: false,
        cloud_user: None,
        decks: Vec::new(),
        rooms: Vec::new(),
        active: None,
        ws: None,
        pending_listen: None,
        pdf_doc_id: None,
        pdf_last_rendered_page: None,
        error: None,
        notice: None,
        closing: false,
    };

    match startup {
        PresentControlReq::Host { path, room, access } => {
            match app.host_deck(&path, room.as_deref(), access.as_deref()) {
                Ok(line) => {
                    println!("{line}");
                    let _ = io::stdout().flush();
                }
                Err(err) => {
                    let _ = app.seat.send_blocking(&ClientReq::Destroy {
                        surface_id: app.surface_id,
                    });
                    if let Some(ino) = app.ctrl_ino
                        && lstat_path(&app.ctrl_path).ok().map(|s| s.ino) == Some(ino)
                    {
                        let _ = std::fs::remove_file(&app.ctrl_path);
                    }
                    return Err(err);
                }
            }
        }
        PresentControlReq::Join { room } => {
            if let Err(err) = app.join_room_internal(&room, None) {
                let _ = app.seat.send_blocking(&ClientReq::Destroy {
                    surface_id: app.surface_id,
                });
                if let Some(ino) = app.ctrl_ino
                    && lstat_path(&app.ctrl_path).ok().map(|s| s.ino) == Some(ino)
                {
                    let _ = std::fs::remove_file(&app.ctrl_path);
                }
                return Err(err);
            }
            println!("Joined room '{room}'");
            let _ = io::stdout().flush();
        }
        PresentControlReq::Lobby {} | PresentControlReq::Focus {} => {}
    }

    app.run().map_err(|e| format!("present loop error: {e:?}"))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("present: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_acl_entries_covers_public_authenticated_and_private_with_cohosts() {
        // Public dir (755) & file (644), no extended ACL mask/entries.
        let pub_dir = build_acl_entries(true, "public", &[2001]);
        assert_eq!((pub_dir.user, pub_dir.group, pub_dir.other), (7, 5, 5));
        assert_eq!(pub_dir.mask, None);
        assert!(pub_dir.users.is_empty());
        assert!(pub_dir.groups.is_empty());

        let pub_file = build_acl_entries(false, "public", &[2001]);
        assert_eq!((pub_file.user, pub_file.group, pub_file.other), (6, 4, 4));
        assert_eq!(pub_file.mask, None);

        // Authenticated grants `CLOUD_USERS_GID` (100) r-x on dir and r-- on file, masked accordingly.
        let auth_dir = build_acl_entries(true, "authenticated", &[]);
        assert_eq!((auth_dir.user, auth_dir.group, auth_dir.other), (7, 0, 0));
        assert_eq!(auth_dir.mask, Some(5));
        assert_eq!(auth_dir.groups.get(&CLOUD_USERS_GID), Some(&5));
        assert!(auth_dir.users.is_empty());

        let auth_file = build_acl_entries(false, "authenticated", &[]);
        assert_eq!((auth_file.user, auth_file.group, auth_file.other), (6, 0, 0));
        assert_eq!(auth_file.mask, Some(4));
        assert_eq!(auth_file.groups.get(&CLOUD_USERS_GID), Some(&4));

        // Private without writers has no mask and no user/group grants (owner-only 700/600).
        let priv_empty_dir = build_acl_entries(true, "private", &[]);
        assert_eq!(
            (priv_empty_dir.user, priv_empty_dir.group, priv_empty_dir.other),
            (7, 0, 0)
        );
        assert_eq!(priv_empty_dir.mask, None);
        assert!(priv_empty_dir.users.is_empty());

        // Private with co-host writers grants each co-host uid r-x (dir) or r-- (file).
        let priv_cohost_dir = build_acl_entries(true, "private", &[2001, 2002]);
        assert_eq!(priv_cohost_dir.mask, Some(5));
        assert_eq!(priv_cohost_dir.users.get(&2001), Some(&5));
        assert_eq!(priv_cohost_dir.users.get(&2002), Some(&5));
        assert!(priv_cohost_dir.groups.is_empty());

        let priv_cohost_file = build_acl_entries(false, "private", &[2001, 2002]);
        assert_eq!(
            (priv_cohost_file.user, priv_cohost_file.group, priv_cohost_file.other),
            (6, 0, 0)
        );
        assert_eq!(priv_cohost_file.mask, Some(4));
        assert_eq!(priv_cohost_file.users.get(&2001), Some(&4));
        assert_eq!(priv_cohost_file.users.get(&2002), Some(&4));
    }

    #[test]
    fn resolve_staged_deck_path_routes_cloud_vs_public_and_blocks_escapes() {
        assert_eq!(
            resolve_staged_deck_path_with("/srv/present/q4/deck.slides.md", true).as_deref(),
            Some("/mnt/cloud/srv/present/q4/deck.slides.md")
        );
        assert_eq!(
            resolve_staged_deck_path_with("/srv/present/q4/deck.pdf", false).as_deref(),
            Some("/mnt/public/present/q4/deck.pdf")
        );

        // Rejects non-`/srv/` paths, empty relative paths, leading slashes, and `..` traversal.
        for bad in [
            "/etc/passwd",
            "/srv/",
            "/srv//present/deck.pdf",
            "/srv/present/../secret.txt",
            "srv/present/deck.pdf",
        ] {
            assert_eq!(resolve_staged_deck_path_with(bad, true), None, "bad={bad}");
            assert_eq!(resolve_staged_deck_path_with(bad, false), None, "bad={bad}");
        }
    }

    #[test]
    fn parse_mounted_cloud_sysroot_extracts_explicit_claim() {
        let mounts = "\
cowfs:root / cowfs rw 0 0
cloud:sr:personal-1000:default:live /mnt/cloud cloud rw 0 0
cloud:public-srv /mnt/public cloud ro 0 0
";
        assert_eq!(
            parse_mounted_cloud_sysroot(mounts).as_deref(),
            Some("sr:personal-1000:default:live")
        );
        // Ignores retired default sysroot and handles optional `@gen` suffix.
        assert_eq!(
            parse_mounted_cloud_sysroot("cloud:sr:default:default:default /mnt/cloud cloud rw 0 0\n"),
            None
        );
        assert_eq!(
            parse_mounted_cloud_sysroot("cloud:sr:acme:default:decks@2 /mnt/cloud cloud rw 0 0\n")
                .as_deref(),
            Some("sr:acme:default:decks")
        );

        // Phase 2 (#133): explicit `cloudfs` claims mounted under `/mnt/sysroots/...` are
        // discovered automatically, prioritizing writable `/mnt/cloud` over `/mnt/sysroots/...`.
        let sysroot_mounts = parse_mounted_cloudfs_mounts(
            "\
cowfs:root / cowfs ro 0 0
cloud:sr:personal-0:default:decks@1 /mnt/sysroots/personal-0/default/decks cloud rw,nosuid,nodev 0 0
cloud:public-srv /mnt/public cloud ro 0 0
",
        );
        assert_eq!(sysroot_mounts.len(), 1);
        let chosen = select_writable_cloudfs_mount(&sysroot_mounts).expect("select sysroot mount");
        assert_eq!(chosen.mountpoint, "/mnt/sysroots/personal-0/default/decks");
        assert_eq!(chosen.sysroot_id, "sr:personal-0:default:decks");
        assert_eq!(
            chosen.srv_present_dir("q4"),
            "/mnt/sysroots/personal-0/default/decks/srv/present/q4"
        );

        // Read-only cloudfs mount produces an explicit read-only error.
        let ro_mounts = parse_mounted_cloudfs_mounts(
            "cloud:sr:personal-0:default:decks /mnt/sysroots/personal-0/default/decks cloud ro 0 0\n",
        );
        let ro_err = select_writable_cloudfs_mount(&ro_mounts).unwrap_err();
        assert!(ro_err.contains("read-only"), "unexpected ro err: {ro_err}");

        // No cloudfs mount tells the user to attach a cloudfs claim in Settings.
        let empty_err = select_writable_cloudfs_mount(&[]).unwrap_err();
        assert!(empty_err.contains("cloudfs"), "unexpected empty err: {empty_err}");
        assert!(empty_err.contains("Settings"), "unexpected empty err: {empty_err}");

        // Booted directly into a CloudFS root (`/`) stages under `/srv/present/<room>`.
        let root_mounts = parse_mounted_cloudfs_mounts(
            "cloud:sr:personal-0:default:os@1 / cloud rw,nosuid,nodev 0 0\n",
        );
        let root_chosen = select_writable_cloudfs_mount(&root_mounts).expect("select root cloudfs");
        assert_eq!(root_chosen.srv_present_dir("demo"), "/srv/present/demo");
    }
}
