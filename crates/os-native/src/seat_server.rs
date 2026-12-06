//! Dual-mode remote seat/PTY server (Unix `0600`, TCP JSON-lines, and RFC-6455 WebSocket)
//! plus `$STATE/host-ctl.sock` (`0600`) live token management and immediate client revocation.

use crate::boot::NativeOsHost;
use crate::pty::{PtyInstance, WinSize};
use crate::seat_proto::{
    ClientFrame, ControlReply, ControlRequest, ServerFrame, TokenRecord, TokenStore,
    negotiate_host_adapter,
};
use abi::Errno;
use abi::contract::{Boundary, Hello};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_tunnel::{
    CLIENT_FINISHED_LEN, CLIENT_HELLO_MAX_LEN, CLIENT_HELLO_MIN_LEN, FRAME_OVERHEAD, FramingMode,
    IdentityKeypair, MAX_FRAME_PLAINTEXT_LEN, ML_DSA_87_SEED_LEN, NonceReplayCache, PeerAuth,
    ReceivedFrame, TunnelConfig, TunnelResponder, TunnelSession, build_prologue,
};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

pub(crate) const CTL_LINE_MAX: usize = 64 * 1024;
pub(crate) const WS_HDR_LINE_MAX: usize = 8 * 1024;
pub(crate) const FRAME_TEXT_MAX: usize = 16 * 1024 * 1024;
pub(crate) const SEAT_PROLOGUE_KIND: &str = "seat";
pub(crate) const SEAT_CHANNEL_TCP: &str = "host-adapter-v2/tcp";
pub(crate) const SEAT_CHANNEL_WS: &str = "host-adapter-v2/ws";
pub(crate) const SEAT_INITIATOR_ID: &str = "seat-client";
pub(crate) const SEAT_RESPONDER_ID: &str = "seat-server";
pub(crate) const SEAT_TUNNEL_MAX_RECORD: usize = MAX_FRAME_PLAINTEXT_LEN + FRAME_OVERHEAD;
pub(crate) const SEAT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Build the canonical `pqc-tunnel` prologue for remote native seat TCP / WebSocket connections.
pub(crate) fn seat_tunnel_prologue(is_ws: bool) -> Vec<u8> {
    let channel_id = if is_ws {
        SEAT_CHANNEL_WS
    } else {
        SEAT_CHANNEL_TCP
    };
    build_prologue(
        SEAT_PROLOGUE_KIND,
        channel_id,
        b"",
        SEAT_INITIATOR_ID,
        SEAT_RESPONDER_ID,
    )
}

/// Read a single UTF-8 newline-delimited line with a strict upper bound to prevent OOM DoS.
pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds maximum length",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_len {
            reader.consume(avail_len);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line exceeds maximum length",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid utf-8 line"))
}

/// Configuration for `SeatServer`.
#[derive(Clone, Debug)]
pub struct SeatServerConfig {
    pub state_dir: PathBuf,
    pub unix_seat_path: Option<PathBuf>,
    pub tcp_listen: Option<SocketAddr>,
    /// Optional path to persisted 32-byte ML-DSA-87 host key seed (`0600`).
    /// When `None` and `ephemeral_host_key == false`, defaults to `$STATE/seat-host-key`.
    pub host_key_path: Option<PathBuf>,
    /// When `true`, generates a fresh in-memory ML-DSA-87 host keypair without persisting to disk.
    pub ephemeral_host_key: bool,
}

impl SeatServerConfig {
    pub fn default_for(state_dir: PathBuf) -> Self {
        let unix_seat_path = Some(state_dir.join("seat.sock"));
        Self {
            state_dir,
            unix_seat_path,
            tcp_listen: None,
            host_key_path: None,
            ephemeral_host_key: false,
        }
    }
}

/// Load or atomically generate a persisted 32-byte ML-DSA-87 host keypair seed with mode `0600`.
///
/// Enforces `O_NOFOLLOW`, owner UID match, regular file type, `flock` exclusion, and refuses any
/// existing seed file with group or world permission bits (`mode & 0o077 != 0`).
pub fn load_or_create_host_keypair(path: &Path) -> Result<IdentityKeypair, String> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create host key dir {}: {e}", parent.display()))?;
    }

    let lock_path = lock_path_for(path);
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("open host key lock {}: {e}", lock_path.display()))?;
    let lock_meta = lock_file
        .metadata()
        .map_err(|e| format!("stat host key lock {}: {e}", lock_path.display()))?;
    let euid = unsafe { libc::geteuid() };
    if !lock_meta.file_type().is_file() || lock_meta.uid() != euid {
        return Err(format!(
            "refusing to use host key lock {}: expected an owned regular file",
            lock_path.display()
        ));
    }
    let lock_fd = lock_file.as_raw_fd();
    let _ = unsafe { libc::fchmod(lock_fd, 0o600) };
    loop {
        let rc = unsafe { libc::flock(lock_fd, libc::LOCK_EX) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("flock {}: {err}", lock_path.display()));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to load seat host key {}: expected a regular file (not symlink)",
                    path.display()
                ));
            }
            if meta.uid() != euid {
                return Err(format!(
                    "refusing to load seat host key {}: owned by uid {}, expected {euid}",
                    path.display(),
                    meta.uid()
                ));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "refusing to load seat host key {}: insecure mode {mode:04o} (expected 0600)",
                    path.display()
                ));
            }
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(|e| format!("open seat host key {}: {e}", path.display()))?;
            let fmeta = file
                .metadata()
                .map_err(|e| format!("fstat seat host key {}: {e}", path.display()))?;
            if !fmeta.file_type().is_file() || fmeta.uid() != euid || (fmeta.mode() & 0o077) != 0 {
                return Err(format!(
                    "refusing to load seat host key {}: unsafe metadata",
                    path.display()
                ));
            }
            let mut raw = Zeroizing::new(Vec::with_capacity(ML_DSA_87_SEED_LEN + 1));
            file.by_ref()
                .take((ML_DSA_87_SEED_LEN + 1) as u64)
                .read_to_end(&mut raw)
                .map_err(|e| format!("read seat host key {}: {e}", path.display()))?;
            if raw.len() != ML_DSA_87_SEED_LEN {
                return Err(format!(
                    "invalid seat host key {}: expected {ML_DSA_87_SEED_LEN} bytes, got {}",
                    path.display(),
                    raw.len()
                ));
            }
            IdentityKeypair::from_seed_slice(raw.as_slice())
                .map_err(|e| format!("decode seat host key {}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let identity = IdentityKeypair::generate()
                .map_err(|e| format!("generate ML-DSA-87 seat host keypair: {e}"))?;
            crate::dev_backend::atomic_replace(path, identity.seed())
                .map_err(|e| format!("persist seat host key {}: {e:?}", path.display()))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
            Ok(identity)
        }
        Err(e) => Err(format!("inspect seat host key {}: {e}", path.display())),
    }
}

/// Active client connection registry keyed by `token_id` for immediate live revocation.
#[derive(Default)]
struct LiveSessions {
    by_token: HashMap<String, Vec<(u64, mpsc::UnboundedSender<String>)>>,
    next_id: u64,
}

impl LiveSessions {
    fn register(&mut self, token_id: &str) -> (u64, mpsc::UnboundedReceiver<String>) {
        self.next_id += 1;
        let conn_id = self.next_id;
        let (tx, rx) = mpsc::unbounded_channel();
        self.by_token
            .entry(token_id.to_string())
            .or_default()
            .push((conn_id, tx));
        (conn_id, rx)
    }

    fn unregister(&mut self, token_id: &str, conn_id: u64) {
        if let Some(list) = self.by_token.get_mut(token_id) {
            list.retain(|(id, _)| *id != conn_id);
            if list.is_empty() {
                self.by_token.remove(token_id);
            }
        }
    }

    fn revoke(&mut self, token_id: &str, reason: &str) -> usize {
        let Some(list) = self.by_token.remove(token_id) else {
            return 0;
        };
        let mut count = 0;
        for (_, tx) in list {
            if tx.send(reason.to_string()).is_ok() {
                count += 1;
            }
        }
        count
    }
}

/// Exclusive advisory lock + exact `(dev, ino)` ownership guard for a bound Unix socket.
/// Dropping this guard unlinks `path` ONLY while still holding the lock and ONLY if `path`
/// still refers to the exact `(dev, ino)` socket created by this instance, then releases the lock.
#[derive(Debug)]
struct BoundUnixSocket {
    path: PathBuf,
    dev: u64,
    ino: u64,
    _lock_file: std::fs::File,
}

impl Drop for BoundUnixSocket {
    fn drop(&mut self) {
        let _ = remove_bound_socket(&self.path, self.dev, self.ino);
    }
}

/// Shared state for all remote seat listeners and `$STATE/host-ctl.sock`.
pub struct SeatServerHandle {
    pub host: Arc<NativeOsHost>,
    pub tokens: Arc<TokenStore>,
    pub ctl_sock_path: PathBuf,
    pub unix_seat_path: Option<PathBuf>,
    pub tcp_addr: Option<SocketAddr>,
    pub host_key_path: Option<PathBuf>,
    host_identity: Arc<IdentityKeypair>,
    nonce_cache: Arc<Mutex<NonceReplayCache>>,
    ctl_socket: Mutex<Option<BoundUnixSocket>>,
    unix_seat_socket: Mutex<Option<BoundUnixSocket>>,
    sessions: Arc<Mutex<LiveSessions>>,
    shutdown_tx: watch::Sender<bool>,
}

impl SeatServerHandle {
    /// Start `$STATE/host-ctl.sock` (`0600`), optional `$STATE/seat.sock` (`0600`), and optional
    /// Pure-PQC (`pqc-tunnel` `Stream` mode) TCP/WebSocket listener on the current Tokio runtime.
    pub async fn start(
        host: Arc<NativeOsHost>,
        cfg: SeatServerConfig,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(&cfg.state_dir)
            .map_err(|e| format!("create state dir {}: {e}", cfg.state_dir.display()))?;

        let (host_key_path, host_identity) = if cfg.ephemeral_host_key {
            let id = IdentityKeypair::generate()
                .map_err(|e| format!("generate ephemeral ML-DSA-87 host key: {e}"))?;
            (None, Arc::new(id))
        } else {
            let kp_path = cfg
                .host_key_path
                .clone()
                .unwrap_or_else(|| cfg.state_dir.join("seat-host-key"));
            let id = load_or_create_host_keypair(&kp_path)?;
            (Some(kp_path), Arc::new(id))
        };
        let host_key_id_hex = host_identity.key_id_hex();

        let tokens = Arc::new(TokenStore::new(&cfg.state_dir));
        let sessions = Arc::new(Mutex::new(LiveSessions::default()));
        let nonce_cache = Arc::new(Mutex::new(NonceReplayCache::with_default_capacity()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let ctl_sock_path = cfg.state_dir.join("host-ctl.sock");
        let (ctl_listener, ctl_guard) = bind_unix_0600(&ctl_sock_path)?;

        let (unix_listener, unix_guard) = match &cfg.unix_seat_path {
            Some(p) => {
                let (listener, guard) = bind_unix_0600(p)?;
                (Some((p.clone(), listener)), Some(guard))
            }
            None => (None, None),
        };

        let (tcp_addr, tcp_listener) = match cfg.tcp_listen {
            Some(addr) => {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|e| format!("bind TCP {addr}: {e}"))?;
                let bound = listener
                    .local_addr()
                    .map_err(|e| format!("local_addr: {e}"))?;
                eprintln!(
                    "os-native: seat server ML-DSA-87 host key_id={host_key_id_hex} listen={bound}"
                );
                (Some(bound), Some(listener))
            }
            None => (None, None),
        };

        let handle = Arc::new(Self {
            host,
            tokens,
            ctl_sock_path,
            unix_seat_path: cfg.unix_seat_path,
            tcp_addr,
            host_key_path,
            host_identity,
            nonce_cache,
            ctl_socket: Mutex::new(Some(ctl_guard)),
            unix_seat_socket: Mutex::new(unix_guard),
            sessions,
            shutdown_tx,
        });

        // 1. Spawn `$STATE/host-ctl.sock` listener.
        {
            let h = Arc::clone(&handle);
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        res = ctl_listener.accept() => {
                            let Ok((stream, _)) = res else { break };
                            let h2 = Arc::clone(&h);
                            tokio::spawn(async move {
                                handle_ctl_conn(h2, stream).await;
                            });
                        }
                    }
                }
            });
        }

        // 2. Spawn local Unix seat listener (0600 local IPC, if configured).
        if let Some((_path, listener)) = unix_listener {
            let h = Arc::clone(&handle);
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else { break };
                            let h2 = Arc::clone(&h);
                            tokio::spawn(async move {
                                let (r, w) = tokio::io::split(stream);
                                let reader: BufReader<DynRead> = BufReader::new(Box::new(r));
                                let (rx, reader_task) = spawn_unix_frame_reader(reader);
                                serve_seat_client(
                                    h2,
                                    rx,
                                    FrameWriter::JsonLines(Box::new(w)),
                                    reader_task,
                                )
                                .await;
                            });
                        }
                    }
                }
            });
        }

        // 3. Spawn dual-mode TCP / RFC-6455 WebSocket seat listener (if configured).
        if let Some(listener) = tcp_listener {
            let h = Arc::clone(&handle);
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else { break };
                            let h2 = Arc::clone(&h);
                            tokio::spawn(async move {
                                serve_tcp_or_ws(h2, stream).await;
                            });
                        }
                    }
                }
            });
        }

        Ok(handle)
    }

    /// Return this seat server's 96-hex-character SHA-384 ML-DSA-87 host `key_id`.
    pub fn host_key_id_hex(&self) -> String {
        self.host_identity.key_id_hex()
    }

    /// Revoke token(s) persistently AND immediately sever every active connection using them.
    pub fn revoke_token_live(&self, id_or_prefix: &str) -> Result<(Vec<String>, usize), String> {
        let ids = self.tokens.revoke_token(id_or_prefix)?;
        let mut disconnected = 0usize;
        let mut guard = self.sessions.lock().unwrap();
        for id in &ids {
            disconnected += guard.revoke(id, "token revoked");
        }
        Ok((ids, disconnected))
    }

    /// Stop all listeners and remove only the Unix socket inodes bound by this instance.
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self
            .ctl_socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let _ = self
            .unix_seat_socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

impl Drop for SeatServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lock_path_for(sock_path: &Path) -> PathBuf {
    let mut os = sock_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_socket_lock(sock_path: &Path) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let lock_path = lock_path_for(sock_path);
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("open socket lock {}: {e}", lock_path.display()))?;
    let meta = lock_file
        .metadata()
        .map_err(|e| format!("stat socket lock {}: {e}", lock_path.display()))?;
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(format!(
            "refusing to use socket lock {}: expected an owned regular file",
            lock_path.display()
        ));
    }
    let fd = lock_file.as_raw_fd();
    let _ = unsafe { libc::fchmod(fd, 0o600) };
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(lock_file);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Err(format!(
                "unix socket {} is already owned by a live seat server instance",
                sock_path.display()
            ));
        }
        return Err(format!("flock {}: {err}", lock_path.display()));
    }
}

fn remove_stale_owned_socket(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == unsafe { libc::geteuid() } => {
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(format!(
                        "refusing to replace live unix socket {}",
                        path.display()
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err(format!(
                        "refusing to replace live unix socket {}",
                        path.display()
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    match std::fs::remove_file(path) {
                        Ok(()) => {}
                        Err(rm) if rm.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rm) => {
                            return Err(format!("remove stale socket {}: {rm}", path.display()));
                        }
                    }
                }
                Err(e) => return Err(format!("probe socket {}: {e}", path.display())),
            }
        }
        Ok(_) => {
            return Err(format!(
                "refusing to replace {}: expected an owned Unix socket",
                path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect socket {}: {e}", path.display())),
    }
    Ok(())
}

fn remove_bound_socket(path: &Path, expected_dev: u64, expected_ino: u64) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    match std::fs::symlink_metadata(path) {
        Ok(meta)
            if meta.file_type().is_socket()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.dev() == expected_dev
                && meta.ino() == expected_ino =>
        {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("remove socket {}: {e}", path.display())),
            }
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("inspect socket {}: {e}", path.display())),
    }
}

fn bind_unix_0600(path: &Path) -> Result<(UnixListener, BoundUnixSocket), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    // Fail fast before creating a companion lockfile if `path` is not an owned Unix socket.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == unsafe { libc::geteuid() } => {}
        Ok(_) => {
            return Err(format!(
                "refusing to replace {}: expected an owned Unix socket",
                path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect socket {}: {e}", path.display())),
    }

    let lock_file = acquire_socket_lock(path)?;
    remove_stale_owned_socket(path)?;
    let listener =
        UnixListener::bind(path).map_err(|e| format!("bind unix {}: {e}", path.display()))?;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => meta,
        Ok(_) => {
            return Err(format!("bound path {} is not a Unix socket", path.display()));
        }
        Err(e) => {
            let _ = std::fs::remove_file(path);
            return Err(format!("stat bound socket {}: {e}", path.display()));
        }
    };
    let guard = BoundUnixSocket {
        path: path.to_path_buf(),
        dev: meta.dev(),
        ino: meta.ino(),
        _lock_file: lock_file,
    };
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        drop(guard);
        return Err(format!("chmod 0600 {}: {e}", path.display()));
    }
    Ok((listener, guard))
}

async fn handle_ctl_conn(handle: Arc<SeatServerHandle>, stream: tokio::net::UnixStream) {
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    while let Ok(Some(line)) = read_bounded_line(&mut reader, CTL_LINE_MAX).await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<ControlRequest>(trimmed) {
            Ok(ControlRequest::CreateToken {
                uid,
                label,
                allowed_seats,
                can_exec,
                ttl_secs,
            }) => match handle
                .tokens
                .create_token(uid, label, allowed_seats, can_exec, ttl_secs)
            {
                Ok((record, token)) => ControlReply::TokenCreated { record, token },
                Err(message) => ControlReply::Error { message },
            },
            Ok(ControlRequest::ListTokens) => match handle.tokens.list_tokens() {
                Ok(tokens) => ControlReply::Tokens { tokens },
                Err(message) => ControlReply::Error { message },
            },
            Ok(ControlRequest::RevokeToken { id_or_prefix }) => {
                match handle.revoke_token_live(&id_or_prefix) {
                    Ok((token_ids, disconnected_clients)) => ControlReply::Revoked {
                        token_ids,
                        disconnected_clients,
                    },
                    Err(message) => ControlReply::Error { message },
                }
            }
            Ok(ControlRequest::Inspect) => ControlReply::Inspect(handle.host.inspect().await),
            Err(e) => ControlReply::Error {
                message: format!("invalid control request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&reply).unwrap_or_else(|_| {
            "{\"status\":\"error\",\"message\":\"serialize failed\"}".to_string()
        });
        out.push('\n');
        if w.write_all(out.as_bytes()).await.is_err() {
            break;
        }
        let _ = w.flush().await;
    }
}

// ---------------------------------------------------------------------------
// Dual-mode Transport: Local Unix JSON-lines + Pure-PQC `Stream` TCP / WS
// ---------------------------------------------------------------------------

pub(crate) type DynRead = Box<dyn AsyncRead + Unpin + Send>;
pub(crate) type DynWrite = Box<dyn AsyncWrite + Unpin + Send>;

pub(crate) enum ReaderEvent {
    Text(String),
    Ping(Vec<u8>),
    Closed,
    Err(String),
}

/// Strictly bounded `[len: u32 BE][payload]` binary record read (validates bounds BEFORE allocating).
pub(crate) async fn read_tcp_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    min_len: usize,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = reader
            .read(&mut len_buf[read..])
            .await
            .map_err(|e| format!("pqc tcp record header read: {e}"))?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err("unexpected eof mid pqc tcp record header".into());
        }
        read += n;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len < min_len || len > max_len {
        return Err(format!(
            "pqc tcp record length {len} outside allowed range {min_len}..={max_len}"
        ));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("pqc tcp record payload read: {e}"))?;
    Ok(Some(payload))
}

/// Write a `[len: u32 BE][payload]` binary record for TCP `pqc-tunnel` framing.
pub(crate) async fn write_tcp_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > SEAT_TUNNEL_MAX_RECORD {
        return Err(format!(
            "pqc tcp record length {} exceeds max {SEAT_TUNNEL_MAX_RECORD}",
            payload.len()
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len_be)
        .await
        .map_err(|e| format!("pqc tcp record header write: {e}"))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| format!("pqc tcp record payload write: {e}"))?;
    writer.flush().await.map_err(|e| e.to_string())
}

/// Read a single bounded binary WebSocket record during a `pqc-tunnel` handshake.
/// Strictly rejects plaintext RFC-6455 Text (`0x1`) frames (zero backwards compatibility).
pub(crate) async fn read_ws_binary_record<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    mut writer: Option<&mut W>,
    require_masked: bool,
    frag_buf: &mut Option<WsFragState>,
    min_len: usize,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
    loop {
        match ws_read_event_bounded(reader, require_masked, frag_buf, max_len).await? {
            Some(WsEvent::Binary(data)) => {
                if data.len() < min_len || data.len() > max_len {
                    return Err(format!(
                        "pqc ws record length {} outside allowed range {min_len}..={max_len}",
                        data.len()
                    ));
                }
                return Ok(Some(data));
            }
            Some(WsEvent::Text(_)) => {
                return Err(
                    "plaintext ws text frame rejected; pqc-tunnel binary framing required".into(),
                );
            }
            Some(WsEvent::Ping(p)) => {
                if let Some(ref mut w) = writer {
                    let _ = ws_write_frame(*w, 0xA, &p, !require_masked).await;
                }
            }
            Some(WsEvent::Close) | None => return Ok(None),
        }
    }
}

pub(crate) enum RawRecordWriter {
    Tcp(DynWrite),
    WebSocket { writer: DynWrite, mask: bool },
}

impl RawRecordWriter {
    async fn write_record(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Self::Tcp(w) => write_tcp_record(w, data).await,
            Self::WebSocket { writer, mask } => ws_write_frame(writer, 0x2, data, *mask).await,
        }
    }

    async fn send_pong(&mut self, payload: &[u8]) -> Result<(), String> {
        if let Self::WebSocket { writer, mask } = self {
            ws_write_frame(writer, 0xA, payload, *mask).await?;
        }
        Ok(())
    }

    async fn close_graceful(&mut self) {
        if let Self::WebSocket { writer, mask } = self {
            let _ = ws_write_frame(writer, 0x8, &[], *mask).await;
        }
    }
}

/// Bounded queue limits for outbound seat plaintext chunks retained while an automatic
/// PCS rekey completes at an epoch record/byte boundary.
const MAX_PENDING_APP_CHUNKS: usize = 64;
const MAX_PENDING_APP_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (2x FRAME_TEXT_MAX)

pub(crate) struct SharedTunnelState {
    pub(crate) session: TunnelSession,
    pub(crate) pending_control: VecDeque<Vec<u8>>,
    pub(crate) pending_data: VecDeque<Vec<u8>>,
    pub(crate) pending_data_bytes: usize,
}

impl SharedTunnelState {
    pub(crate) fn new(session: TunnelSession) -> Self {
        Self {
            session,
            pending_control: VecDeque::new(),
            pending_data: VecDeque::new(),
            pending_data_bytes: 0,
        }
    }

    /// Drain all queued control records (`RekeyResponse` / `RekeyInit`) FIRST, then seal as many
    /// retained FIFO application data chunks as fit inside the active epoch.
    ///
    /// Never drops an already-sequenced control frame or a queued data chunk behind a failing
    /// `seal()`: when `would_exceed_epoch(chunk.len())` or `EpochLimitReached` hits, emits
    /// `RekeyInit` independently and leaves the chunk in `pending_data` until rotation completes.
    fn drain_ready_records(&mut self) -> (Vec<Vec<u8>>, Option<String>) {
        let mut out: Vec<Vec<u8>> = self.pending_control.drain(..).collect();
        while let Some(chunk_len) = self.pending_data.front().map(Vec::len) {
            if !self.session.is_established() {
                return (out, Some("pqc-tunnel is not established".into()));
            }
            let at_hard_limit = self.session.would_exceed_epoch(chunk_len);
            if (self.session.needs_rekey() || at_hard_limit) && !self.session.has_pending_rekey() {
                match self.session.initiate_rekey() {
                    Ok(rk) => out.push(rk),
                    Err(e) => return (out, Some(format!("pqc-tunnel rekey init: {e}"))),
                }
            }
            if at_hard_limit {
                // Leave `chunk` at the head of `pending_data`; it will be flushed automatically
                // once `RekeyCompleted` (or `RekeyResponse`) rotates `send` to `new_epoch`.
                break;
            }
            let seal_res = {
                let chunk = self.pending_data.front().expect("checked front");
                self.session.seal(chunk)
            };
            match seal_res {
                Ok(sealed) => {
                    if let Some(done) = self.pending_data.pop_front() {
                        self.pending_data_bytes =
                            self.pending_data_bytes.saturating_sub(done.len());
                    }
                    out.push(sealed);
                }
                Err(pqc_tunnel::TunnelError::EpochLimitReached(_)) => {
                    if !self.session.has_pending_rekey() {
                        match self.session.initiate_rekey() {
                            Ok(rk) => out.push(rk),
                            Err(e) => return (out, Some(format!("pqc-tunnel rekey init: {e}"))),
                        }
                    }
                    break;
                }
                Err(e) => return (out, Some(format!("pqc-tunnel seal: {e}"))),
            }
        }
        (out, None)
    }
}

/// Thread-safe ordered `pqc-tunnel` `Stream` writer guaranteeing that `RekeyResponse` /
/// `RekeyInit` control frames are ALWAYS written BEFORE any subsequent higher-epoch frame,
/// retaining application chunks across hard epoch-cap rekeys without stalling or reordering,
/// with strict lock ordering (`raw` async mutex -> `state` sync mutex) and zero deadlock risk.
#[derive(Clone)]
pub(crate) struct PqcStreamWriter {
    raw: Arc<tokio::sync::Mutex<RawRecordWriter>>,
    state: Arc<Mutex<SharedTunnelState>>,
}

impl PqcStreamWriter {
    pub(crate) fn new(raw: RawRecordWriter, state: Arc<Mutex<SharedTunnelState>>) -> Self {
        Self {
            raw: Arc::new(tokio::sync::Mutex::new(raw)),
            state,
        }
    }

    pub(crate) async fn flush_pending(&self) -> Result<(), String> {
        let mut raw = self.raw.lock().await;
        let (frames, err) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.drain_ready_records()
        };
        for f in frames {
            raw.write_record(&f).await?;
        }
        if let Some(e) = err {
            return Err(e);
        }
        Ok(())
    }

    pub(crate) async fn send_json_line(&self, json: &str) -> Result<(), String> {
        let mut payload = Vec::with_capacity(json.len() + 1);
        payload.extend_from_slice(json.as_bytes());
        payload.push(b'\n');
        if payload.len() > FRAME_TEXT_MAX {
            return Err("seat frame exceeds maximum length".into());
        }
        let num_chunks = payload.len().div_ceil(MAX_FRAME_PLAINTEXT_LEN);
        let mut raw = self.raw.lock().await;
        let (records, err): (Vec<Vec<u8>>, Option<String>) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.session.is_established() {
                return Err("pqc-tunnel is not established".into());
            }
            if st.pending_data.len().saturating_add(num_chunks) > MAX_PENDING_APP_CHUNKS
                || st.pending_data_bytes.saturating_add(payload.len()) > MAX_PENDING_APP_BYTES
            {
                let (mut flushed, _) = st.drain_ready_records();
                if st.pending_data.len().saturating_add(num_chunks) > MAX_PENDING_APP_CHUNKS
                    || st.pending_data_bytes.saturating_add(payload.len()) > MAX_PENDING_APP_BYTES
                {
                    // Ensure any pending rekey control is still flushed even on queue full.
                    if (st.session.needs_rekey() || st.session.would_exceed_epoch(payload.len()))
                        && !st.session.has_pending_rekey()
                        && let Ok(rk) = st.session.initiate_rekey()
                    {
                        flushed.push(rk);
                    }
                    (flushed, Some("pqc-tunnel pending rekey queue full".into()))
                } else {
                    for chunk in payload.chunks(MAX_FRAME_PLAINTEXT_LEN) {
                        st.pending_data.push_back(chunk.to_vec());
                        st.pending_data_bytes += chunk.len();
                    }
                    let (more, err) = st.drain_ready_records();
                    flushed.extend(more);
                    (flushed, err)
                }
            } else {
                for chunk in payload.chunks(MAX_FRAME_PLAINTEXT_LEN) {
                    st.pending_data.push_back(chunk.to_vec());
                    st.pending_data_bytes += chunk.len();
                }
                st.drain_ready_records()
            }
        };
        for rec in records {
            raw.write_record(&rec).await?;
        }
        if let Some(e) = err {
            return Err(e);
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) async fn initiate_rekey(&self) -> Result<(), String> {
        let mut raw = self.raw.lock().await;
        let records: Vec<Vec<u8>> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut out: Vec<Vec<u8>> = st.pending_control.drain(..).collect();
            let rk = st
                .session
                .initiate_rekey()
                .map_err(|e| format!("pqc-tunnel rekey init: {e}"))?;
            out.push(rk);
            out
        };
        for rec in records {
            raw.write_record(&rec).await?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn epochs(&self) -> (u32, u32) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.session.send_epoch(), st.session.recv_epoch())
    }

    pub(crate) async fn send_pong(&self, payload: &[u8]) -> Result<(), String> {
        let mut raw = self.raw.lock().await;
        raw.send_pong(payload).await
    }

    pub(crate) async fn close_graceful(&self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.session.close();
            st.pending_control.clear();
            st.pending_data.clear();
            st.pending_data_bytes = 0;
        }
        let mut raw = self.raw.lock().await;
        raw.close_graceful().await;
    }
}

/// Spawn a cancel-safe reader task decrypting `pqc-tunnel` `Stream` binary records into UTF-8
/// newline-delimited JSON frames (`<= FRAME_TEXT_MAX`). Rejects plaintext WS text frames!
pub(crate) fn spawn_pqc_stream_reader(
    mut reader: BufReader<DynRead>,
    is_ws: bool,
    require_masked: bool,
    mut frag_buf: Option<WsFragState>,
    state: Arc<Mutex<SharedTunnelState>>,
    pqc_writer: PqcStreamWriter,
) -> (mpsc::Receiver<ReaderEvent>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let mut line_buf: Vec<u8> = Vec::new();
        loop {
            let record = if !is_ws {
                match read_tcp_record(&mut reader, FRAME_OVERHEAD, SEAT_TUNNEL_MAX_RECORD).await {
                    Ok(Some(rec)) => rec,
                    Ok(None) => {
                        let _ = tx.send(ReaderEvent::Closed).await;
                        break;
                    }
                    Err(e) => {
                        let _ = tx.send(ReaderEvent::Err(e)).await;
                        break;
                    }
                }
            } else {
                match ws_read_event_bounded(
                    &mut reader,
                    require_masked,
                    &mut frag_buf,
                    SEAT_TUNNEL_MAX_RECORD,
                )
                .await
                {
                    Ok(Some(WsEvent::Binary(rec))) => rec,
                    Ok(Some(WsEvent::Text(_))) => {
                        let _ = tx
                            .send(ReaderEvent::Err(
                                "plaintext ws text frame rejected on pqc-tunnel seat socket".into(),
                            ))
                            .await;
                        break;
                    }
                    Ok(Some(WsEvent::Ping(p))) => {
                        if tx.send(ReaderEvent::Ping(p)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    Ok(Some(WsEvent::Close)) | Ok(None) => {
                        let _ = tx.send(ReaderEvent::Closed).await;
                        break;
                    }
                    Err(e) => {
                        let _ = tx.send(ReaderEvent::Err(e)).await;
                        break;
                    }
                }
            };

            let open_res = {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                match st.session.open(&record) {
                    Ok(ReceivedFrame::Data(pt)) => Ok(Some((pt, false))),
                    Ok(ReceivedFrame::RekeyResponse { response_frame, .. }) => {
                        st.pending_control.push_back(response_frame);
                        Ok(Some((Vec::new(), true)))
                    }
                    Ok(ReceivedFrame::RekeyCompleted { .. }) => {
                        let need_flush =
                            !st.pending_control.is_empty() || !st.pending_data.is_empty();
                        if need_flush {
                            Ok(Some((Vec::new(), true)))
                        } else {
                            Ok(None)
                        }
                    }
                    Ok(ReceivedFrame::RekeyIgnored) => Ok(None),
                    Err(e) => Err(format!("pqc-tunnel open failed: {e}")),
                }
            };

            match open_res {
                Ok(None) => {}
                Ok(Some((_, true))) => {
                    let w = pqc_writer.clone();
                    tokio::spawn(async move {
                        let _ = w.flush_pending().await;
                    });
                }
                Ok(Some((pt, false))) => {
                    if line_buf.len().saturating_add(pt.len()) > FRAME_TEXT_MAX {
                        let _ = tx
                            .send(ReaderEvent::Err("decrypted seat frame exceeds 16 MiB".into()))
                            .await;
                        break;
                    }
                    line_buf.extend_from_slice(&pt);
                    while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                        let raw_line: Vec<u8> = line_buf.drain(..=pos).collect();
                        let Ok(s) = String::from_utf8(raw_line) else {
                            let _ = tx
                                .send(ReaderEvent::Err("invalid utf-8 in seat frame".into()))
                                .await;
                            return;
                        };
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if tx.send(ReaderEvent::Text(trimmed.to_string())).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(ReaderEvent::Err(e)).await;
                    break;
                }
            }
        }
    });
    (rx, task)
}

/// Complete the mandatory 3-flight Pure-PQC responder handshake (`ClientHello` -> `ServerHello` ->
/// `ClientFinished`) on a remote TCP or WebSocket seat connection.
///
/// Strictly refuses to return until `ClientFinished` verifies in constant time
/// (`session.is_established() == true`). Any plaintext frame or pre-`ClientFinished` data frame
/// fails closed immediately!
pub(crate) async fn server_pqc_handshake(
    host_identity: &IdentityKeypair,
    nonce_cache: &Mutex<NonceReplayCache>,
    reader: &mut BufReader<DynRead>,
    writer: &mut DynWrite,
    is_ws: bool,
    frag_buf: &mut Option<WsFragState>,
) -> Result<TunnelSession, String> {
    let client_hello = if is_ws {
        read_ws_binary_record(
            reader,
            Some(writer),
            true,
            frag_buf,
            CLIENT_HELLO_MIN_LEN,
            CLIENT_HELLO_MAX_LEN,
        )
        .await?
        .ok_or_else(|| "eof before pqc ClientHello".to_string())?
    } else {
        read_tcp_record(reader, CLIENT_HELLO_MIN_LEN, CLIENT_HELLO_MAX_LEN)
            .await?
            .ok_or_else(|| "eof before pqc ClientHello".to_string())?
    };

    let cfg = TunnelConfig {
        prologue: seat_tunnel_prologue(is_ws),
        mode: FramingMode::Stream,
        // Seat client authorization is enforced strictly via scoped bearer token transmitted
        // INSIDE the established tunnel after ClientFinished verifies.
        peer_auth: PeerAuth::Tofu,
        include_local_pk: true,
        psk: None,
    };
    let (mut responder, server_hello) = {
        let mut cache = nonce_cache.lock().unwrap_or_else(|e| e.into_inner());
        TunnelResponder::accept(host_identity, cfg, &client_hello, &mut cache)
            .map_err(|e| format!("pqc ClientHello rejected: {e}"))?
    };
    debug_assert!(!responder.is_established());

    if is_ws {
        ws_write_frame(writer, 0x2, &server_hello, false).await?;
    } else {
        write_tcp_record(writer, &server_hello).await?;
    }

    // Flight 3: mandatory standalone 49-byte `ClientFinished` (`[0x03][confirm_i: 48B]`).
    // Any bare `FRAME_DATA` (`0x10`) or plaintext token sent before `ClientFinished` fails closed!
    let client_finished = if is_ws {
        read_ws_binary_record(
            reader,
            Some(writer),
            true,
            frag_buf,
            CLIENT_FINISHED_LEN,
            CLIENT_FINISHED_LEN,
        )
        .await?
        .ok_or_else(|| "eof before pqc ClientFinished".to_string())?
    } else {
        read_tcp_record(reader, CLIENT_FINISHED_LEN, CLIENT_FINISHED_LEN)
            .await?
            .ok_or_else(|| "eof before pqc ClientFinished".to_string())?
    };

    let session = responder
        .finish(&client_finished)
        .map_err(|e| format!("pqc ClientFinished rejected: {e}"))?;
    if !session.is_established() {
        return Err("pqc session failed to establish".into());
    }
    Ok(session)
}

enum FrameWriter {
    JsonLines(DynWrite),
    PqcStream(PqcStreamWriter),
}

impl FrameWriter {
    async fn send_frame(&mut self, frame: &ServerFrame) -> Result<(), String> {
        let json = serde_json::to_string(frame).map_err(|e| format!("serialize frame: {e}"))?;
        match self {
            Self::JsonLines(writer) => {
                writer
                    .write_all(json.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                writer.write_all(b"\n").await.map_err(|e| e.to_string())?;
                writer.flush().await.map_err(|e| e.to_string())
            }
            Self::PqcStream(pqc) => pqc.send_json_line(&json).await,
        }
    }

    async fn send_pong(&mut self, payload: &[u8]) -> Result<(), String> {
        if let Self::PqcStream(pqc) = self {
            pqc.send_pong(payload).await?;
        }
        Ok(())
    }

    async fn close_graceful(&mut self) {
        if let Self::PqcStream(pqc) = self {
            pqc.close_graceful().await;
        }
    }
}

fn spawn_unix_frame_reader(
    mut reader: BufReader<DynRead>,
) -> (mpsc::Receiver<ReaderEvent>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        loop {
            match read_bounded_line(&mut reader, FRAME_TEXT_MAX).await {
                Ok(Some(line)) => {
                    let t = line.trim();
                    if t.is_empty() {
                        continue;
                    }
                    if tx.send(ReaderEvent::Text(t.to_string())).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(ReaderEvent::Closed).await;
                    break;
                }
                Err(e) => {
                    let _ = tx.send(ReaderEvent::Err(format!("read error: {e}"))).await;
                    break;
                }
            }
        }
    });
    (rx, task)
}

async fn recv_text_with_timeout(
    rx: &mut mpsc::Receiver<ReaderEvent>,
    writer: &mut FrameWriter,
    timeout: Duration,
) -> Result<Option<String>, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for frame".into());
        }
        match tokio::time::timeout(rem, rx.recv()).await {
            Ok(Some(ReaderEvent::Text(t))) => return Ok(Some(t)),
            Ok(Some(ReaderEvent::Ping(p))) => {
                let _ = writer.send_pong(&p).await;
            }
            Ok(Some(ReaderEvent::Closed)) | Ok(None) => return Ok(None),
            Ok(Some(ReaderEvent::Err(e))) => return Err(e),
            Err(_) => return Err("timed out waiting for frame".into()),
        }
    }
}

async fn serve_tcp_or_ws(handle: Arc<SeatServerHandle>, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let mut peek = [0u8; 4];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let is_http_ws = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return;
        }
        let n = match tokio::time::timeout(rem, stream.peek(&mut peek)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return,
        };
        if n >= 4 {
            break &peek == b"GET ";
        }
        if peek[..n] != b"GET "[..n] {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let (r, w) = tokio::io::split(stream);
    let mut reader: BufReader<DynRead> = BufReader::new(Box::new(r));
    let mut writer: DynWrite = Box::new(w);

    let mut frag_buf: Option<WsFragState> = None;
    if is_http_ws {
        match tokio::time::timeout(
            SEAT_HANDSHAKE_TIMEOUT,
            ws_server_handshake(&mut reader, &mut writer),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => return,
        }
    }

    // Mandatory Pure-PQC 3-flight handshake (`ClientHello` -> `ServerHello` -> `ClientFinished`).
    // Server MUST NOT accept or process bearer tokens or any seat RPC before `is_established()`.
    let session = match tokio::time::timeout(
        SEAT_HANDSHAKE_TIMEOUT,
        server_pqc_handshake(
            &handle.host_identity,
            &handle.nonce_cache,
            &mut reader,
            &mut writer,
            is_http_ws,
            &mut frag_buf,
        ),
    )
    .await
    {
        Ok(Ok(sess)) if sess.is_established() => sess,
        _ => {
            if is_http_ws {
                let _ = ws_write_frame(&mut writer, 0x8, &[], false).await;
            }
            return;
        }
    };

    let state = Arc::new(Mutex::new(SharedTunnelState::new(session)));
    let raw_writer = if is_http_ws {
        RawRecordWriter::WebSocket {
            writer,
            mask: false,
        }
    } else {
        RawRecordWriter::Tcp(writer)
    };
    let pqc_writer = PqcStreamWriter::new(raw_writer, Arc::clone(&state));
    let (rx, reader_task) = spawn_pqc_stream_reader(
        reader,
        is_http_ws,
        true,
        frag_buf,
        state,
        pqc_writer.clone(),
    );
    serve_seat_client(handle, rx, FrameWriter::PqcStream(pqc_writer), reader_task).await;
}

async fn serve_seat_client(
    handle: Arc<SeatServerHandle>,
    mut rx: mpsc::Receiver<ReaderEvent>,
    mut io: FrameWriter,
    reader_task: tokio::task::JoinHandle<()>,
) {
    // 1. Mandatory `HostAdapter v2` Hello negotiation (`EPROTONOSUPPORT` on mismatch).
    let hello_text = match recv_text_with_timeout(&mut rx, &mut io, Duration::from_secs(10)).await {
        Ok(Some(t)) => t,
        _ => {
            reader_task.abort();
            return;
        }
    };
    let peer_hello = match serde_json::from_str::<ClientFrame>(&hello_text) {
        Ok(ClientFrame::Hello { boundary, versions }) => Hello { boundary, versions },
        _ => {
            // Also accept raw `abi::contract::Hello` JSON directly!
            match serde_json::from_str::<Hello>(&hello_text) {
                Ok(h) => h,
                Err(_) => {
                    let _ = io
                        .send_frame(&ServerFrame::err(
                            Errno::EPROTONOSUPPORT,
                            "expected HostAdapter v2 Hello frame",
                        ))
                        .await;
                    io.close_graceful().await;
                    reader_task.abort();
                    return;
                }
            }
        }
    };
    let version = match negotiate_host_adapter(&peer_hello) {
        Ok(v) => v,
        Err(errno) => {
            let _ = io
                .send_frame(&ServerFrame::err(
                    errno,
                    format!(
                        "HostAdapter negotiation failed: boundary={:?}, versions={:?}",
                        peer_hello.boundary, peer_hello.versions
                    ),
                ))
                .await;
            io.close_graceful().await;
            reader_task.abort();
            return;
        }
    };
    if io
        .send_frame(&ServerFrame::HelloOk {
            boundary: Boundary::HostAdapter,
            version,
            instance_id: handle.host.instance_id.clone(),
            release_id: handle.host.release_id.clone(),
        })
        .await
        .is_err()
    {
        reader_task.abort();
        return;
    }

    // 2. Mandatory token authentication (`EACCES` on missing/invalid/expired/revoked token).
    let auth_text = match recv_text_with_timeout(&mut rx, &mut io, Duration::from_secs(10)).await {
        Ok(Some(t)) => t,
        _ => {
            reader_task.abort();
            return;
        }
    };
    let token_str = match serde_json::from_str::<ClientFrame>(&auth_text) {
        Ok(ClientFrame::Auth { token }) => token,
        _ => {
            let _ = io
                .send_frame(&ServerFrame::err(
                    Errno::EACCES,
                    "authentication required before seat operations",
                ))
                .await;
            io.close_graceful().await;
            reader_task.abort();
            return;
        }
    };
    let tok: TokenRecord = match handle.tokens.authenticate(&token_str) {
        Ok(rec) => rec,
        Err(errno) => {
            let _ = io
                .send_frame(&ServerFrame::err(
                    errno,
                    "invalid, expired, or revoked seat token",
                ))
                .await;
            io.close_graceful().await;
            reader_task.abort();
            return;
        }
    };

    let (conn_id, mut revoke_rx) = handle.sessions.lock().unwrap().register(&tok.id);
    if io
        .send_frame(&ServerFrame::AuthOk {
            token_id: tok.id.clone(),
            uid: tok.uid,
            allowed_seats: tok.allowed_seats.clone(),
            can_exec: tok.can_exec,
        })
        .await
        .is_err()
    {
        handle.sessions.lock().unwrap().unregister(&tok.id, conn_id);
        reader_task.abort();
        return;
    }

    // Compute exact idle-expiry deadline from `tok.expires_at`.
    let expiry_deadline = tok.expires_at.map(|exp| {
        let target = std::time::UNIX_EPOCH + Duration::from_secs(exp);
        let rem = target
            .duration_since(std::time::SystemTime::now())
            .unwrap_or(Duration::ZERO);
        tokio::time::Instant::now() + rem
    });

    // 3. Authenticated session loop (supports attach/input/resize/detach, exec, list_seats, inspect,
    //    immediate live revocation interrupt, and proactive idle token expiry!).
    let mut attached: Option<(Arc<PtyInstance>, u64, mpsc::Receiver<Vec<u8>>)> = None;

    loop {
        let expiry_fut = async {
            match expiry_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };
        if let Some((ref pty, sub_id, ref mut out_rx)) = attached {
            let seat_num = pty.number;
            tokio::select! {
                reason = revoke_rx.recv() => {
                    let msg = reason.unwrap_or_else(|| "token revoked".to_string());
                    let _ = io.send_frame(&ServerFrame::err(Errno::EACCES, msg)).await;
                    io.close_graceful().await;
                    pty.unsubscribe(sub_id);
                    break;
                }
                _ = expiry_fut => {
                    let _ = io.send_frame(&ServerFrame::err(Errno::EACCES, "seat token expired")).await;
                    io.close_graceful().await;
                    pty.unsubscribe(sub_id);
                    break;
                }
                chunk = out_rx.recv() => {
                    if tok.is_expired(crate::kernel_actor::now_secs()) {
                        let _ = io.send_frame(&ServerFrame::err(Errno::EACCES, "seat token expired")).await;
                        io.close_graceful().await;
                        pty.unsubscribe(sub_id);
                        break;
                    }
                    match chunk {
                        Some(bytes) => {
                            if io.send_frame(&ServerFrame::Output {
                                seat: seat_num,
                                data_b64: B64.encode(&bytes),
                            }).await.is_err() {
                                pty.unsubscribe(sub_id);
                                break;
                            }
                        }
                        None => {
                            pty.unsubscribe(sub_id);
                            let _ = io.send_frame(&ServerFrame::err(Errno::ENOBUFS, "seat output queue overflowed; reconnect to resume from scrollback")).await;
                            break;
                        }
                    }
                }
                ev = rx.recv() => {
                    match ev {
                        Some(ReaderEvent::Ping(p)) => {
                            if io.send_pong(&p).await.is_err() {
                                pty.unsubscribe(sub_id);
                                break;
                            }
                        }
                        Some(ReaderEvent::Text(text)) => {
                            if !handle_authed_frame(&handle, &tok, &mut io, &mut attached, &text).await {
                                if let Some((p, sid, _)) = attached.take() {
                                    p.unsubscribe(sid);
                                }
                                break;
                            }
                        }
                        Some(ReaderEvent::Closed) | Some(ReaderEvent::Err(_)) | None => {
                            pty.unsubscribe(sub_id);
                            break;
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                reason = revoke_rx.recv() => {
                    let msg = reason.unwrap_or_else(|| "token revoked".to_string());
                    let _ = io.send_frame(&ServerFrame::err(Errno::EACCES, msg)).await;
                    io.close_graceful().await;
                    break;
                }
                _ = expiry_fut => {
                    let _ = io.send_frame(&ServerFrame::err(Errno::EACCES, "seat token expired")).await;
                    io.close_graceful().await;
                    break;
                }
                ev = rx.recv() => {
                    match ev {
                        Some(ReaderEvent::Ping(p)) => {
                            if io.send_pong(&p).await.is_err() {
                                break;
                            }
                        }
                        Some(ReaderEvent::Text(text)) => {
                            if !handle_authed_frame(&handle, &tok, &mut io, &mut attached, &text).await {
                                break;
                            }
                        }
                        Some(ReaderEvent::Closed) | Some(ReaderEvent::Err(_)) | None => {
                            break;
                        }
                    }
                }
            }
        }
    }

    if let Some((p, sid, _)) = attached.take() {
        p.unsubscribe(sid);
    }
    handle.sessions.lock().unwrap().unregister(&tok.id, conn_id);
    reader_task.abort();
}

type AttachedPty = (Arc<PtyInstance>, u64, mpsc::Receiver<Vec<u8>>);

async fn handle_authed_frame(
    handle: &Arc<SeatServerHandle>,
    tok: &TokenRecord,
    io: &mut FrameWriter,
    attached: &mut Option<AttachedPty>,
    text: &str,
) -> bool {
    // Re-check expiry on every frame.
    if tok.is_expired(crate::kernel_actor::now_secs()) {
        let _ = io
            .send_frame(&ServerFrame::err(Errno::EACCES, "seat token expired"))
            .await;
        io.close_graceful().await;
        return false;
    }

    let frame = match serde_json::from_str::<ClientFrame>(text) {
        Ok(f) => f,
        Err(e) => {
            let _ = io
                .send_frame(&ServerFrame::err(
                    Errno::EINVAL,
                    format!("invalid client frame: {e}"),
                ))
                .await;
            return true;
        }
    };

    match frame {
        ClientFrame::Hello { .. } | ClientFrame::Auth { .. } => {
            let _ = io
                .send_frame(&ServerFrame::err(Errno::EINVAL, "already authenticated"))
                .await;
            true
        }
        ClientFrame::ListSeats => {
            let seats: Vec<u32> = handle
                .host
                .kernel
                .ptys
                .list_numbers()
                .into_iter()
                .filter(|&n| tok.permits_seat(n))
                .collect();
            io.send_frame(&ServerFrame::Seats { seats }).await.is_ok()
        }
        ClientFrame::Inspect => {
            let info = handle.host.inspect().await;
            io.send_frame(&ServerFrame::Inspect(info)).await.is_ok()
        }
        ClientFrame::Attach {
            seat,
            spawn_if_missing,
            cols,
            rows,
        } => {
            let resolved_target: Result<u32, (Errno, String)> = match seat {
                Some(s) => {
                    if !tok.permits_seat(s) {
                        Err((
                            Errno::EACCES,
                            format!("token does not allow attaching to seat {s}"),
                        ))
                    } else {
                        Ok(s)
                    }
                }
                None => {
                    if tok.permits_seat(0) && handle.host.kernel.ptys.get(0).is_some() {
                        Ok(0)
                    } else if !tok.allowed_seats.is_empty() {
                        if let Some(&existing) = tok
                            .allowed_seats
                            .iter()
                            .find(|&&s| handle.host.kernel.ptys.get(s).is_some())
                        {
                            Ok(existing)
                        } else {
                            Ok(tok.allowed_seats[0])
                        }
                    } else {
                        Ok(0)
                    }
                }
            };
            let target_seat = match resolved_target {
                Ok(s) => s,
                Err((errno, msg)) => {
                    let _ = io.send_frame(&ServerFrame::err(errno, msg)).await;
                    return true;
                }
            };
            if let Some((old_pty, old_sub, _)) = attached.take() {
                old_pty.unsubscribe(old_sub);
            }
            let pty = match handle.host.kernel.ptys.get(target_seat) {
                Some(p) => p,
                None if spawn_if_missing => {
                    match handle
                        .host
                        .allocate_and_spawn_seat_shell(Some(target_seat), tok.uid)
                        .await
                    {
                        Ok(p) => p,
                        Err(Errno::EEXIST) => match handle.host.kernel.ptys.get(target_seat) {
                            Some(p) => p,
                            None => {
                                let _ = io
                                    .send_frame(&ServerFrame::err(
                                        Errno::ENOENT,
                                        format!("seat {target_seat} vanished during attach"),
                                    ))
                                    .await;
                                return true;
                            }
                        },
                        Err(e) => {
                            let _ = io
                                .send_frame(&ServerFrame::err(
                                    e,
                                    "failed to spawn shell on new seat",
                                ))
                                .await;
                            return true;
                        }
                    }
                }
                None => {
                    let _ = io
                        .send_frame(&ServerFrame::err(
                            Errno::ENOENT,
                            format!("seat {target_seat} does not exist"),
                        ))
                        .await;
                    return true;
                }
            };
            if let (Some(columns), Some(rows)) = (cols, rows) {
                let _ = pty.set_winsize(WinSize {
                    columns,
                    rows,
                    width: 0,
                    height: 0,
                });
            }
            let ws = pty.winsize();
            let (sub_id, snap, rx) = pty.subscribe();
            let seat_num = pty.number;
            *attached = Some((pty, sub_id, rx));
            io.send_frame(&ServerFrame::Attached {
                seat: seat_num,
                cols: ws.columns,
                rows: ws.rows,
                scrollback_b64: B64.encode(&snap),
            })
            .await
            .is_ok()
        }
        ClientFrame::Input { data_b64 } => {
            let Some((pty, _, _)) = attached.as_ref() else {
                let _ = io
                    .send_frame(&ServerFrame::err(Errno::ENOTCONN, "not attached to a seat"))
                    .await;
                return true;
            };
            let bytes = match B64.decode(&data_b64) {
                Ok(b) => b,
                Err(_) => {
                    let _ = io
                        .send_frame(&ServerFrame::err(Errno::EINVAL, "invalid base64 input"))
                        .await;
                    return true;
                }
            };
            let mut offset = 0;
            let result = loop {
                match pty.write_master(&bytes[offset..], true, || Ok(())) {
                    Ok(n) => {
                        offset += n;
                        if offset == bytes.len() {
                            break Ok(());
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            if let Err(e) = result {
                let _ = io
                    .send_frame(&ServerFrame::err(
                        e,
                        format!("PTY input accepted {offset} of {} bytes", bytes.len()),
                    ))
                    .await;
            }
            true
        }
        ClientFrame::Resize { cols, rows } => {
            let Some((pty, _, _)) = attached.as_ref() else {
                let _ = io
                    .send_frame(&ServerFrame::err(Errno::ENOTCONN, "not attached to a seat"))
                    .await;
                return true;
            };
            if let Err(e) = pty.set_winsize(WinSize {
                columns: cols,
                rows,
                width: 0,
                height: 0,
            }) {
                let _ = io.send_frame(&ServerFrame::err(e, "invalid winsize")).await;
            }
            true
        }
        ClientFrame::Detach => {
            if let Some((pty, sub_id, _)) = attached.take() {
                let seat = pty.number;
                pty.unsubscribe(sub_id);
                return io.send_frame(&ServerFrame::Detached { seat }).await.is_ok();
            }
            true
        }
        ClientFrame::Exec {
            argv,
            env,
            cwd,
            stdin_b64,
            timeout_ms,
        } => {
            if !tok.can_exec {
                let _ = io
                    .send_frame(&ServerFrame::err(
                        Errno::EACCES,
                        "token does not have exec permission",
                    ))
                    .await;
                return true;
            }
            let stdin = match stdin_b64 {
                Some(b64) => match B64.decode(&b64) {
                    Ok(b) => b,
                    Err(_) => {
                        let _ = io
                            .send_frame(&ServerFrame::err(Errno::EINVAL, "invalid stdin_b64"))
                            .await;
                        return true;
                    }
                },
                None => Vec::new(),
            };
            let timeout = Duration::from_millis(timeout_ms.unwrap_or(30_000).clamp(100, 300_000));
            match handle
                .host
                .exec_command(tok.uid, argv, env, cwd, stdin, timeout)
                .await
            {
                Ok(out) => io
                    .send_frame(&ServerFrame::ExecResult {
                        exit_code: out.exit_code,
                        signal: out.signal,
                        stdout_b64: B64.encode(&out.stdout),
                        stderr_b64: B64.encode(&out.stderr),
                    })
                    .await
                    .is_ok(),
                Err(e) => io
                    .send_frame(&ServerFrame::err(e, "exec failed"))
                    .await
                    .is_ok(),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency RFC-6455 WebSocket Framing + RFC-3174 SHA-1
// ---------------------------------------------------------------------------

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) fn ws_accept_key(sec_ws_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_ws_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    B64.encode(sha1_rfc3174(&input))
}

pub(crate) async fn ws_server_handshake(
    reader: &mut BufReader<DynRead>,
    writer: &mut DynWrite,
) -> Result<(), String> {
    let mut key: Option<String> = None;
    let mut saw_end = false;
    for i in 0..64 {
        let Some(line) = read_bounded_line(reader, WS_HDR_LINE_MAX)
            .await
            .map_err(|e| format!("ws handshake read: {e}"))?
        else {
            return Err("eof during ws handshake".into());
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            saw_end = true;
            break;
        }
        if i > 0
            && let Some((k, v)) = trimmed.split_once(':')
            && k.eq_ignore_ascii_case("sec-websocket-key")
        {
            key = Some(v.trim().to_string());
        }
    }
    if !saw_end {
        let _ = writer
            .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err("ws handshake header count exceeded".into());
    }
    let Some(key) = key else {
        let _ = writer
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err("missing Sec-WebSocket-Key".into());
    };
    let accept = ws_accept_key(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    writer
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| format!("ws handshake write: {e}"))?;
    writer.flush().await.map_err(|e| e.to_string())
}

pub(crate) struct WsRawFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

pub(crate) enum WsEvent {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}

#[derive(Default)]
pub(crate) struct WsFragState {
    pub opcode: u8,
    pub buf: Vec<u8>,
}

#[cfg(test)]
pub(crate) async fn ws_read_raw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    require_masked: bool,
) -> Result<Option<WsRawFrame>, String> {
    ws_read_raw_frame_bounded(reader, require_masked, FRAME_TEXT_MAX).await
}

pub(crate) async fn ws_read_raw_frame_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    require_masked: bool,
    max_payload_len: usize,
) -> Result<Option<WsRawFrame>, String> {
    let mut hdr = [0u8; 2];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("ws read header: {e}")),
    }
    let fin = (hdr[0] & 0x80) != 0;
    if (hdr[0] & 0x70) != 0 {
        return Err("unsupported ws rsv bits".into());
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    if require_masked && !masked {
        return Err("RFC 6455 violation: unmasked client ws frame".into());
    }
    if !require_masked && masked {
        return Err("RFC 6455 violation: masked server ws frame".into());
    }
    let is_control = opcode >= 0x8;
    if is_control {
        if !matches!(opcode, 0x8 | 0x9 | 0xA) {
            return Err(format!("unsupported ws control opcode 0x{opcode:x}"));
        }
        if !fin {
            return Err("RFC 6455 violation: fragmented ws control frame".into());
        }
    } else if !matches!(opcode, 0x0 | 0x1 | 0x2) {
        return Err(format!("unsupported ws opcode 0x{opcode:x}"));
    }
    let len_code = hdr[1] & 0x7f;
    if is_control && len_code > 125 {
        return Err("RFC 6455 violation: ws control frame > 125 bytes or extended length".into());
    }
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut b = [0u8; 2];
            reader
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("ws len16: {e}"))?;
            let n = u16::from_be_bytes(b);
            if n < 126 {
                return Err("RFC 6455 violation: nonminimal 16-bit ws payload length".into());
            }
            usize::from(n)
        }
        127 => {
            let mut b = [0u8; 8];
            reader
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("ws len64: {e}"))?;
            let n = u64::from_be_bytes(b);
            if (n & (1u64 << 63)) != 0 {
                return Err("RFC 6455 violation: 64-bit ws payload length MSB must be 0".into());
            }
            if n < 65_536 {
                return Err("RFC 6455 violation: nonminimal 64-bit ws payload length".into());
            }
            if n > max_payload_len as u64 {
                return Err(format!("ws frame exceeds {max_payload_len} bytes"));
            }
            n as usize
        }
        _ => unreachable!(),
    };
    if is_control {
        if opcode == 0x8 && payload_len == 1 {
            return Err("RFC 6455 violation: ws close frame payload cannot be 1 byte".into());
        }
    } else if payload_len > max_payload_len {
        return Err(format!("ws frame exceeds {max_payload_len} bytes"));
    }
    let mut mask = [0u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .await
            .map_err(|e| format!("ws mask: {e}"))?;
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("ws payload: {e}"))?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
    }
    if opcode == 0x8 {
        if payload.len() == 1 {
            return Err("RFC 6455 violation: ws close frame payload cannot be 1 byte".into());
        }
        if payload.len() >= 2 && std::str::from_utf8(&payload[2..]).is_err() {
            return Err("RFC 6455 violation: invalid utf-8 in ws close reason".into());
        }
    }
    Ok(Some(WsRawFrame {
        fin,
        opcode,
        payload,
    }))
}

pub(crate) async fn ws_read_event<R: AsyncRead + Unpin>(
    reader: &mut R,
    require_masked: bool,
    frag_buf: &mut Option<WsFragState>,
) -> Result<Option<WsEvent>, String> {
    ws_read_event_bounded(reader, require_masked, frag_buf, FRAME_TEXT_MAX).await
}

pub(crate) async fn ws_read_event_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    require_masked: bool,
    frag_buf: &mut Option<WsFragState>,
    max_msg_len: usize,
) -> Result<Option<WsEvent>, String> {
    loop {
        let Some(frame) = ws_read_raw_frame_bounded(reader, require_masked, max_msg_len).await?
        else {
            return Ok(None);
        };
        match frame.opcode {
            0x8 => {
                if frame.payload.len() == 1 {
                    return Err(
                        "RFC 6455 violation: ws close frame payload cannot be 1 byte".into(),
                    );
                }
                if frame.payload.len() >= 2 && std::str::from_utf8(&frame.payload[2..]).is_err() {
                    return Err("RFC 6455 violation: invalid utf-8 in ws close reason".into());
                }
                return Ok(Some(WsEvent::Close));
            }
            0x9 => return Ok(Some(WsEvent::Ping(frame.payload))),
            0xA => {}
            0x1 => {
                if frag_buf.is_some() {
                    return Err("unexpected ws text frame during fragmented message".into());
                }
                if frame.fin {
                    let text = String::from_utf8(frame.payload)
                        .map_err(|_| "invalid utf-8 in ws text frame".to_string())?;
                    return Ok(Some(WsEvent::Text(text)));
                }
                *frag_buf = Some(WsFragState {
                    opcode: 0x1,
                    buf: frame.payload,
                });
            }
            0x2 => {
                if frag_buf.is_some() {
                    return Err("unexpected ws binary frame during fragmented message".into());
                }
                if frame.fin {
                    return Ok(Some(WsEvent::Binary(frame.payload)));
                }
                *frag_buf = Some(WsFragState {
                    opcode: 0x2,
                    buf: frame.payload,
                });
            }
            0x0 => {
                let Some(state) = frag_buf.as_mut() else {
                    return Err("unexpected ws continuation frame".into());
                };
                if state.buf.len().saturating_add(frame.payload.len()) > max_msg_len {
                    return Err(format!("fragmented ws message exceeds {max_msg_len} bytes"));
                }
                state.buf.extend_from_slice(&frame.payload);
                if frame.fin {
                    let assembled = frag_buf.take().unwrap_or_default();
                    if assembled.opcode == 0x2 {
                        return Ok(Some(WsEvent::Binary(assembled.buf)));
                    }
                    let text = String::from_utf8(assembled.buf)
                        .map_err(|_| "invalid utf-8 in fragmented ws text frame".to_string())?;
                    return Ok(Some(WsEvent::Text(text)));
                }
            }
            other => return Err(format!("unsupported ws opcode 0x{other:x}")),
        }
    }
}

pub(crate) async fn ws_write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_payload: bool,
) -> Result<(), String> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask_payload { 0x80u8 } else { 0u8 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask_payload {
        let mut mask = [0u8; 4];
        crate::dev_backend::fill_os_random(&mut mask)
            .map_err(|e| format!("WS mask entropy: {e:?}"))?;
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    writer
        .write_all(&out)
        .await
        .map_err(|e| format!("ws write: {e}"))?;
    writer.flush().await.map_err(|e| e.to_string())
}

/// Pure-Rust RFC-3174 SHA-1 used strictly for the RFC-6455 `Sec-WebSocket-Accept` header.
fn sha1_rfc3174(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_vector() {
        // RFC 6455 Section 1.3 canonical test vector
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn bounded_line_and_rfc6455_validation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Oversized line without newline fails immediately with InvalidData.
            let huge = [b'x'; 200];
            let mut r = BufReader::new(&huge[..]);
            let err = read_bounded_line(&mut r, 64).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

            // Unmasked client frame rejected when require_masked=true.
            let unmasked = [0x81u8, 0x02, b'h', b'i'];
            let mut cursor = &unmasked[..];
            assert!(ws_read_raw_frame(&mut cursor, true).await.is_err());

            // Control frame (Ping 0x9) > 125 bytes rejected.
            let mut big_ping = vec![0x89u8, 0x80 | 126, 0x00, 126, 0, 0, 0, 0];
            big_ping.resize(big_ping.len() + 126, b'a');
            let mut cursor = &big_ping[..];
            assert!(ws_read_raw_frame(&mut cursor, true).await.is_err());

            // Fragmented control frame (!fin on Ping) rejected.
            let frag_ping = [0x09u8, 0x80, 0, 0, 0, 0];
            let mut cursor = &frag_ping[..];
            assert!(ws_read_raw_frame(&mut cursor, true).await.is_err());

            // Fragmented text frame with interleaved Ping reassembles cleanly!
            let mut wire = Vec::new();
            // Fragment 1: fin=0, opcode=1, masked=1 (mask=0), payload="hel"
            wire.extend_from_slice(&[0x01, 0x83, 0, 0, 0, 0, b'h', b'e', b'l']);
            // Interleaved Ping: fin=1, opcode=9, masked=1 (mask=0), payload="p"
            wire.extend_from_slice(&[0x89, 0x81, 0, 0, 0, 0, b'p']);
            // Continuation final: fin=1, opcode=0, masked=1 (mask=0), payload="lo"
            wire.extend_from_slice(&[0x80, 0x82, 0, 0, 0, 0, b'l', b'o']);
            let mut cursor = &wire[..];
            let mut frag = None;
            assert!(matches!(
                ws_read_event(&mut cursor, true, &mut frag).await.unwrap(),
                Some(WsEvent::Ping(p)) if p == b"p"
            ));
            assert!(matches!(
                ws_read_event(&mut cursor, true, &mut frag).await.unwrap(),
                Some(WsEvent::Text(s)) if s == "hello"
            ));
        });
    }
}

#[tokio::test]
async fn unix_listener_refuses_existing_regular_file_and_symlink() {
    let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("file");
    let link = dir.join("link");
    std::fs::write(&file, b"keep").unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    for p in [&file, &link] {
        assert!(bind_unix_0600(p).is_err());
    }
    assert!(link.is_symlink());
    assert_eq!(std::fs::read(file).unwrap(), b"keep");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn concurrent_unix_listener_preserves_live_socket_and_checks_bound_inode() {
    use std::os::unix::fs::MetadataExt;

    let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
    std::fs::create_dir(&dir).unwrap();
    let sock = dir.join("host-ctl.sock");

    // First instance acquires lock and binds socket.
    let (listener1, guard1) = bind_unix_0600(&sock).expect("first bind succeeds");
    let meta1 = std::fs::symlink_metadata(&sock).unwrap();

    // Second concurrent instance on the same path fails WITHOUT unlinking the live socket.
    let err = bind_unix_0600(&sock).unwrap_err();
    assert!(
        err.contains("already owned"),
        "expected lock conflict error, got: {err}"
    );
    let meta_after = std::fs::symlink_metadata(&sock).unwrap();
    assert_eq!((meta1.dev(), meta1.ino()), (meta_after.dev(), meta_after.ino()));
    // Live listener still accepts connections!
    let client = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (_server_stream, _) = listener1.accept().await.unwrap();
    drop(client);

    // If the path was externally replaced with a different socket inode, dropping guard1 must NOT
    // unlink the replacement socket!
    std::fs::remove_file(&sock).unwrap();
    let _replacement = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let meta_rep = std::fs::symlink_metadata(&sock).unwrap();
    assert_ne!(meta_rep.ino(), meta1.ino());
    drop(guard1);
    drop(listener1);
    assert!(
        sock.exists(),
        "dropping old guard must not unlink a socket with a different (dev, ino)"
    );
    assert_eq!(std::fs::symlink_metadata(&sock).unwrap().ino(), meta_rep.ino());

    // Even without our lockfile, bind_unix_0600 refuses to displace a live externally bound listener.
    let live_err = bind_unix_0600(&sock).unwrap_err();
    assert!(
        live_err.contains("live unix socket"),
        "expected live listener rejection, got: {live_err}"
    );
    assert!(sock.exists());

    // Once the live listener is closed (leaving a stale socket file), a fresh bind reclaims it cleanly.
    drop(_replacement);
    let (_listener2, guard2) = bind_unix_0600(&sock).expect("stale socket reclaimed cleanly");
    assert!(sock.exists());
    drop(guard2);
    assert!(!sock.exists(), "dropping active guard removes its own bound socket");

    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn seat_ws_allows_125b_ping_during_49b_client_finished_and_rejects_nonminimal_lengths() {
    use pqc_tunnel::{CLIENT_FINISHED_LEN, TunnelInitiator};

    // 1. Valid 100-byte and 125-byte Ping control frames during 49-byte ClientFinished flight!
    let (mut client_end, server_end) = tokio::io::duplex(4096);
    let (srv_r, srv_w) = tokio::io::split(server_end);
    let mut srv_reader = BufReader::new(srv_r);
    let mut srv_writer = srv_w;
    let mut frag = None;

    let ping_payload = vec![0xABu8; 125];
    let cf_payload = vec![0x03u8; CLIENT_FINISHED_LEN];
    let ping_copy = ping_payload.clone();
    let cf_copy = cf_payload.clone();
    let client_task = tokio::spawn(async move {
        // Send 125-byte masked Ping (> 49B ClientFinished data cap), then 49-byte ClientFinished.
        ws_write_frame(&mut client_end, 0x9, &ping_copy, true)
            .await
            .unwrap();
        ws_write_frame(&mut client_end, 0x2, &cf_copy, true)
            .await
            .unwrap();
        // Verify server replied with an unmasked 125-byte Pong!
        let mut r = BufReader::new(client_end);
        let pong = ws_read_raw_frame_bounded(&mut r, false, 0)
            .await
            .unwrap()
            .expect("pong");
        assert_eq!(pong.opcode, 0xA);
        assert_eq!(pong.payload, ping_copy);
    });

    let got_cf = read_ws_binary_record(
        &mut srv_reader,
        Some(&mut srv_writer),
        true,
        &mut frag,
        CLIENT_FINISHED_LEN,
        CLIENT_FINISHED_LEN,
    )
    .await
    .expect("125B ping must be allowed during 49B ClientFinished")
    .expect("ClientFinished bytes");
    assert_eq!(got_cf, cf_payload);
    client_task.await.unwrap();

    // 2. Data frame of 50 bytes during 49-byte ClientFinished flight MUST still reject!
    let (mut c2, s2) = tokio::io::duplex(1024);
    ws_write_frame(&mut c2, 0x2, &[0x03u8; CLIENT_FINISHED_LEN + 1], true)
        .await
        .unwrap();
    let mut r2 = BufReader::new(s2);
    let mut frag2 = None;
    let mut sink: Option<&mut tokio::io::DuplexStream> = None;
    assert!(
        read_ws_binary_record(
            &mut r2,
            sink.as_deref_mut(),
            true,
            &mut frag2,
            CLIENT_FINISHED_LEN,
            CLIENT_FINISHED_LEN,
        )
        .await
        .is_err()
    );

    // 3. Nonminimal 16-bit length encoding (len_code=126 with length=125) rejected per RFC 6455 §5.2!
    let mut nonmin16 = vec![0x82u8, 0x80 | 126, 0x00, 125, 0, 0, 0, 0];
    nonmin16.resize(nonmin16.len() + 125, 0);
    let Err(err16) = ws_read_raw_frame_bounded(&mut &nonmin16[..], true, 1024).await else {
        panic!("expected nonminimal 16-bit ws length rejection");
    };
    assert!(err16.contains("nonminimal 16-bit"), "got: {err16}");

    // 4. Nonminimal 64-bit length encoding (len_code=127 with length=65535) rejected per RFC 6455 §5.2!
    let mut nonmin64 = vec![0x82u8, 0x80 | 127];
    nonmin64.extend_from_slice(&65_535u64.to_be_bytes());
    let Err(err64) = ws_read_raw_frame_bounded(&mut &nonmin64[..], true, 128 * 1024).await else {
        panic!("expected nonminimal 64-bit ws length rejection");
    };
    assert!(err64.contains("nonminimal 64-bit"), "got: {err64}");

    // 5. 64-bit length with MSB set rejected per RFC 6455 §5.2!
    let mut msb_set = vec![0x82u8, 0x80 | 127];
    msb_set.extend_from_slice(&(1u64 << 63).to_be_bytes());
    let Err(err_msb) = ws_read_raw_frame_bounded(&mut &msb_set[..], true, 128 * 1024).await else {
        panic!("expected 64-bit MSB ws length rejection");
    };
    assert!(err_msb.contains("MSB"), "got: {err_msb}");

    // 6. Control frame using 16-bit extended length (even for len=10) rejected per RFC 6455 §5.5!
    let ctrl_ext = vec![0x89u8, 0x80 | 126, 0x00, 10, 0, 0, 0, 0];
    assert!(
        ws_read_raw_frame_bounded(&mut &ctrl_ext[..], true, 1024)
            .await
            .is_err()
    );

    // 6b. L3 regression (RFC 6455 §5.5.1): Close frames with length 1 or invalid UTF-8 reason
    //     in `payload[2..]` MUST be rejected; empty Close, 2-byte status code, and valid UTF-8
    //     reason MUST be accepted.
    let mask_frame = |opcode: u8, payload: &[u8]| -> Vec<u8> {
        let mask = [0x37u8, 0xfa, 0x21, 0x3d];
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x80 | opcode);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    };
    let mut frag = None;
    let close_empty = mask_frame(0x8, &[]);
    assert!(matches!(
        ws_read_event_bounded(&mut &close_empty[..], true, &mut frag, 1024).await,
        Ok(Some(WsEvent::Close))
    ));
    let close_code_only = mask_frame(0x8, &1000u16.to_be_bytes());
    assert!(matches!(
        ws_read_event_bounded(&mut &close_code_only[..], true, &mut frag, 1024).await,
        Ok(Some(WsEvent::Close))
    ));
    let mut close_valid_utf8_payload = 1000u16.to_be_bytes().to_vec();
    close_valid_utf8_payload.extend_from_slice("normal goodbye ✓".as_bytes());
    let close_valid_utf8 = mask_frame(0x8, &close_valid_utf8_payload);
    assert!(matches!(
        ws_read_event_bounded(&mut &close_valid_utf8[..], true, &mut frag, 1024).await,
        Ok(Some(WsEvent::Close))
    ));
    let close_len_1 = mask_frame(0x8, &[0x03]);
    assert!(
        ws_read_event_bounded(&mut &close_len_1[..], true, &mut frag, 1024)
            .await
            .is_err(),
        "1-byte Close payload must be rejected"
    );
    let close_bad_utf8 = mask_frame(0x8, &[0x03, 0xe8, 0xff, 0xfe]);
    assert!(
        ws_read_raw_frame_bounded(&mut &close_bad_utf8[..], true, 1024)
            .await
            .is_err(),
        "invalid UTF-8 Close reason must be rejected by raw frame reader"
    );
    assert!(
        ws_read_event_bounded(&mut &close_bad_utf8[..], true, &mut frag, 1024)
            .await
            .is_err(),
        "invalid UTF-8 Close reason must be rejected by event reader"
    );
    let close_truncated_utf8 = mask_frame(0x8, &[0x03, 0xe8, 0xe2, 0x82]);
    assert!(
        ws_read_event_bounded(&mut &close_truncated_utf8[..], true, &mut frag, 1024)
            .await
            .is_err(),
        "truncated multi-byte UTF-8 Close reason must be rejected"
    );

    // 7. H4 regression: PqcStreamWriter at hard record AND byte epoch limits sends `RekeyInit`
    //    independently, retains application payload, and automatically flushes after rotation!
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = seat_tunnel_prologue(false);
    let mut cache = NonceReplayCache::with_default_capacity();
    let (init, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();
    let (mut resp, msg2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue,
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
        &msg1,
        &mut cache,
    )
    .unwrap();
    let (mut sess_i, cf) = init.finish(&msg2).unwrap();
    let sess_r = resp.finish(&cf).unwrap();

    // Jump initiator to MAX_BYTES_PER_EPOCH - 5 so a normal JSON line exceeds remaining allowance!
    sess_i.tighten_send_epoch_usage(1, pqc_tunnel::MAX_BYTES_PER_EPOCH - 5);

    let (cli_sock, srv_sock) = tokio::io::duplex(64 * 1024);
    let (cr, cw) = tokio::io::split(cli_sock);
    let (sr, sw) = tokio::io::split(srv_sock);

    let cli_state = Arc::new(Mutex::new(SharedTunnelState::new(sess_i)));
    let cli_writer = PqcStreamWriter::new(RawRecordWriter::Tcp(Box::new(cw)), Arc::clone(&cli_state));
    let (_cli_rx, cli_task) = spawn_pqc_stream_reader(
        BufReader::new(Box::new(cr)),
        false,
        false,
        None,
        Arc::clone(&cli_state),
        cli_writer.clone(),
    );

    let srv_state = Arc::new(Mutex::new(SharedTunnelState::new(sess_r)));
    let srv_writer = PqcStreamWriter::new(RawRecordWriter::Tcp(Box::new(sw)), Arc::clone(&srv_state));
    let (mut srv_rx, srv_task) = spawn_pqc_stream_reader(
        BufReader::new(Box::new(sr)),
        false,
        false,
        None,
        Arc::clone(&srv_state),
        srv_writer.clone(),
    );

    // Write exceeds the 5-byte remaining allowance -> must emit RekeyInit, retain payload,
    // rotate to epoch 1 when responder returns RekeyResp, and deliver the exact JSON line!
    let msg_a = r#"{"type":"ping","seq":1,"pad":"exceeds-5-bytes"}"#;
    cli_writer
        .send_json_line(msg_a)
        .await
        .expect("send at byte cap must not fail/stall");
    let got_a = tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
        .await
        .expect("timed out waiting for flushed message after byte-cap rekey")
        .expect("event");
    match got_a {
        ReaderEvent::Text(ref s) => assert_eq!(s, msg_a),
        ReaderEvent::Err(e) => panic!("unexpected reader error: {e}"),
        ReaderEvent::Closed => panic!("unexpected reader close"),
        ReaderEvent::Ping(_) => panic!("unexpected ping"),
    }
    assert_eq!(cli_writer.epochs(), (1, 1));
    assert_eq!(srv_writer.epochs(), (1, 1));

    // Now test hard RECORD cap on epoch 1 -> rotates cleanly to epoch 2 and delivers msg_b!
    cli_state
        .lock()
        .unwrap()
        .session
        .tighten_send_epoch_usage(pqc_tunnel::MAX_RECORDS_PER_EPOCH, 0);
    let msg_b = r#"{"type":"ping","seq":2,"pad":"at-record-cap"}"#;
    cli_writer
        .send_json_line(msg_b)
        .await
        .expect("send at record cap must not fail/stall");
    let got_b = tokio::time::timeout(Duration::from_secs(3), srv_rx.recv())
        .await
        .expect("timed out waiting for flushed message after record-cap rekey")
        .expect("event");
    match got_b {
        ReaderEvent::Text(ref s) => assert_eq!(s, msg_b),
        ReaderEvent::Err(e) => panic!("unexpected reader error: {e}"),
        ReaderEvent::Closed => panic!("unexpected reader close"),
        ReaderEvent::Ping(_) => panic!("unexpected ping"),
    }
    assert_eq!(cli_writer.epochs(), (2, 2));
    assert_eq!(srv_writer.epochs(), (2, 2));

    cli_task.abort();
    srv_task.abort();
}
