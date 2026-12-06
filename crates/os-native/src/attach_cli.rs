//! Remote seat/PTY client (`os-native attach`, `os-native exec`, and `$STATE/host-ctl.sock`
//! client for `os-native token create|list|revoke` & `os-native inspect`).
//!
//! Remote `tcp://` and `ws://` connections are strictly wrapped in `pqc-tunnel` (`Stream` mode:
//! `ML-KEM-1024` + `ML-DSA-87` + `HKDF-SHA-384` + `AES-256-GCM`) authenticated by the seat
//! server's ML-DSA-87 host keypair via either explicit `--host-key-pin <96-hex-sha384-key-id>`
//! OR TOFU persisted in `~/.config/os-native/seat_known_hosts` (mode `0600`, failing loudly on
//! any host key pin change). Seat bearer tokens are transmitted ONLY inside the established
//! encrypted `pqc-tunnel`!

use crate::dev_backend::fill_os_random;
use crate::seat_proto::{
    ClientFrame, ControlReply, ControlRequest, ServerFrame, TokenStore, server_hello,
};
use crate::seat_server::{
    DynRead, DynWrite, FRAME_TEXT_MAX, PqcStreamWriter, RawRecordWriter, ReaderEvent,
    SEAT_HANDSHAKE_TIMEOUT, SharedTunnelState, WS_HDR_LINE_MAX, WsFragState, read_bounded_line,
    read_tcp_record, read_ws_binary_record, seat_tunnel_prologue, spawn_pqc_stream_reader,
    write_tcp_record, ws_accept_key, ws_write_frame,
};
use abi::contract::{Boundary, HOST_ADAPTER_VERSION};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_tunnel::{
    FramingMode, HANDSHAKE_NONCE_LEN, IdentityKeypair, KEY_ID_LEN, PeerAuth, SERVER_HELLO_MAX_LEN,
    SERVER_HELLO_MIN_LEN, TunnelConfig, TunnelInitiator, TunnelSession, format_key_id_hex,
    parse_key_id_hex,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::mpsc;

const KNOWN_HOSTS_ALG: &str = "ml-dsa-87-sha384";
/// Hard byte ceiling (`1 MiB`) for `seat_known_hosts`. Files exceeding this size FAIL CLOSED
/// immediately — never silently truncated or rewritten.
const MAX_KNOWN_HOSTS_BYTES: usize = 1024 * 1024;

/// Host key verification & client identity options for remote TCP / WebSocket seat connections.
#[derive(Clone, Debug, Default)]
pub struct SeatConnectOptions {
    /// Explicit out-of-band 96-hex-character SHA-384 `key_id` pin (`--host-key-pin`).
    /// When `Some`, strictly enforces this exact key ID without reading or writing `seat_known_hosts`.
    pub host_key_pin: Option<String>,
    /// Override path for the `0600` TOFU known-hosts file
    /// (defaults to `~/.config/os-native/seat_known_hosts`).
    pub known_hosts_path: Option<PathBuf>,
    /// Optional client ML-DSA-87 identity keypair (defaults to a fresh ephemeral keypair).
    pub client_identity: Option<IdentityKeypair>,
}

/// Default TOFU known-hosts path: `~/.config/os-native/seat_known_hosts`.
pub fn default_known_hosts_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            "HOME is unset; pass --host-key-pin <96-hex-sha384-key-id> or --known-hosts <path>"
                .to_string()
        })?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("os-native")
        .join("seat_known_hosts"))
}

/// Validate and normalize a remote seat `host:port` key for `seat_known_hosts`.
pub fn normalize_seat_host_key(host_port: &str) -> Result<String, String> {
    let trimmed = host_port.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'#' | b'/' | b'\\')
        })
    {
        return Err(format!("invalid remote seat host key '{host_port}'"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validate a CLI `--host-key-pin <96-hex-sha384-key-id>` string, rejecting invalid hex or all-zeros.
pub fn parse_host_key_pin(raw: &str) -> Result<[u8; KEY_ID_LEN], String> {
    let kid = parse_key_id_hex(raw.trim()).map_err(|_| {
        format!(
            "invalid --host-key-pin '{}': expected 96 hex characters (SHA-384 of ML-DSA-87 public key)",
            raw.trim()
        )
    })?;
    if kid.iter().all(|&b| b == 0) {
        return Err("invalid --host-key-pin: key_id must not be all-zeros".into());
    }
    Ok(kid)
}

fn known_hosts_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Create any missing parent directories for `path` with mode `0o700`.
/// NEVER calls `chmod` on a pre-existing parent directory (or one created concurrently).
fn ensure_private_parent_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;

    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let mut missing = Vec::new();
    let mut cur = parent;
    loop {
        match std::fs::metadata(cur) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(format!(
                        "known_hosts parent {} is not a directory",
                        cur.display()
                    ));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                match cur.parent().filter(|p| !p.as_os_str().is_empty()) {
                    Some(p) => cur = p,
                    None => break,
                }
            }
            Err(e) => return Err(format!("stat dir {}: {e}", cur.display())),
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    for dir in missing.into_iter().rev() {
        match builder.create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("create dir {}: {e}", dir.display())),
        }
    }
    Ok(())
}

fn acquire_known_hosts_lock(path: &Path, exclusive: bool) -> Result<Option<std::fs::File>, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if exclusive {
        ensure_private_parent_dir(path)?;
    } else if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Ok(None);
    }

    let lock_path = known_hosts_lock_path(path);
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("open known_hosts lock {}: {e}", lock_path.display()))?;
    let meta = lock_file
        .metadata()
        .map_err(|e| format!("stat known_hosts lock {}: {e}", lock_path.display()))?;
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(format!(
            "refusing to use known_hosts lock {}: expected owned regular file",
            lock_path.display()
        ));
    }
    let fd = lock_file.as_raw_fd();
    let _ = unsafe { libc::fchmod(fd, 0o600) };
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        let rc = unsafe { libc::flock(fd, op) };
        if rc == 0 {
            return Ok(Some(lock_file));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("flock {}: {err}", lock_path.display()));
    }
}

fn read_known_hosts_unlocked(path: &Path) -> Result<Vec<(String, [u8; KEY_ID_LEN])>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = unsafe { libc::geteuid() };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("inspect known_hosts {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read known_hosts {}: expected regular file (not symlink)",
            path.display()
        ));
    }
    if meta.uid() != euid {
        return Err(format!(
            "refusing to read known_hosts {}: owned by uid {}, expected {euid}",
            path.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "refusing to read known_hosts {}: insecure mode {mode:04o} (expected 0600)",
            path.display()
        ));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open known_hosts {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("stat known_hosts {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() || fmeta.uid() != euid {
        return Err(format!(
            "refusing to read known_hosts {}: expected owned regular file",
            path.display()
        ));
    }
    let fmode = fmeta.permissions().mode() & 0o777;
    if (fmode & 0o077) != 0 {
        return Err(format!(
            "refusing to read known_hosts {}: insecure mode {fmode:04o} (expected 0600)",
            path.display()
        ));
    }
    if fmeta.len() > MAX_KNOWN_HOSTS_BYTES as u64 {
        return Err(format!(
            "refusing to read known_hosts {}: size {} bytes exceeds 1 MiB ({MAX_KNOWN_HOSTS_BYTES} bytes) limit; remove stale entries or pass --host-key-pin",
            path.display(),
            fmeta.len()
        ));
    }
    let mut raw_bytes = Vec::new();
    file.by_ref()
        .take((MAX_KNOWN_HOSTS_BYTES + 1) as u64)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("read known_hosts {}: {e}", path.display()))?;
    if raw_bytes.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err(format!(
            "refusing to read known_hosts {}: file exceeds 1 MiB ({MAX_KNOWN_HOSTS_BYTES} bytes) limit; remove stale entries or pass --host-key-pin",
            path.display()
        ));
    }
    let raw = String::from_utf8(raw_bytes)
        .map_err(|e| format!("invalid UTF-8 in known_hosts {}: {e}", path.display()))?;

    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(host), Some(alg), Some(hex_kid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "malformed seat_known_hosts entry at {}:{}",
                path.display(),
                idx + 1
            ));
        };
        if alg != KNOWN_HOSTS_ALG {
            return Err(format!(
                "unsupported algorithm '{alg}' in seat_known_hosts at {}:{}",
                path.display(),
                idx + 1
            ));
        }
        let norm_host = normalize_seat_host_key(host)?;
        let kid = parse_host_key_pin(hex_kid).map_err(|e| {
            format!(
                "invalid key_id in seat_known_hosts at {}:{}: {e}",
                path.display(),
                idx + 1
            )
        })?;
        entries.push((norm_host, kid));
    }
    Ok(entries)
}

/// Look up an existing TOFU host key pin in `path` for `host_key`.
pub fn lookup_known_host(path: &Path, host_key: &str) -> Result<Option<[u8; KEY_ID_LEN]>, String> {
    let norm = normalize_seat_host_key(host_key)?;
    let _flock = acquire_known_hosts_lock(path, false)?;
    let entries = read_known_hosts_unlocked(path)?;
    let mut found: Option<[u8; KEY_ID_LEN]> = None;
    for (h, kid) in entries {
        if h == norm {
            if let Some(prev) = found
                && prev != kid
            {
                return Err(format!(
                    "WARNING: conflicting ML-DSA-87 host key pins for '{norm}' in {}",
                    path.display()
                ));
            }
            found = Some(kid);
        }
    }
    Ok(found)
}

fn format_tofu_changed_error(
    host_key: &str,
    expected_kid: &[u8; KEY_ID_LEN],
    received_kid: Option<&[u8; KEY_ID_LEN]>,
    known_hosts_path: &Path,
) -> String {
    let expected_hex = format_key_id_hex(expected_kid);
    let got_part = match received_kid {
        Some(rk) => format!("; server presented {}", format_key_id_hex(rk)),
        None => "; server rejected pinned host key_id (key changed or MITM)".to_string(),
    };
    format!(
        "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED for '{host_key}'! \
         Possible man-in-the-middle attack or unannounced seat host key rotation. \
         Expected ML-DSA-87 SHA-384 key_id {expected_hex}{got_part}. \
         Refusing to connect or transmit seat bearer token! \
         Verify the server fingerprint out-of-band and remove the stale line from {} \
         or connect with --host-key-pin <new-96-hex-key-id>.",
        known_hosts_path.display()
    )
}

fn format_explicit_pin_mismatch_error(
    host_key: &str,
    expected_kid: &[u8; KEY_ID_LEN],
    received_kid: Option<&[u8; KEY_ID_LEN]>,
) -> String {
    let expected_hex = format_key_id_hex(expected_kid);
    let got_part = match received_kid {
        Some(rk) => format!("; server presented {}", format_key_id_hex(rk)),
        None => "; server rejected pinned host key_id".to_string(),
    };
    format!(
        "HOST KEY PIN MISMATCH for '{host_key}': expected ML-DSA-87 SHA-384 key_id \
         {expected_hex}{got_part}. Refusing to connect or transmit seat bearer token!"
    )
}

/// Atomically persist a first-seen TOFU host key pin in `path` with mode `0600`.
/// Re-checks under exclusive `flock` to close any concurrent TOCTOU race!
pub fn record_known_host_tofu(
    path: &Path,
    host_key: &str,
    kid: &[u8; KEY_ID_LEN],
) -> Result<(), String> {
    let norm = normalize_seat_host_key(host_key)?;
    let _flock = acquire_known_hosts_lock(path, true)?;
    let mut entries = read_known_hosts_unlocked(path)?;
    for (h, existing) in &entries {
        if h == &norm {
            if existing == kid {
                return Ok(());
            }
            return Err(format_tofu_changed_error(&norm, existing, Some(kid), path));
        }
    }
    entries.push((norm, *kid));
    let mut out = String::from(
        "# os-native Pure-PQC seat server known hosts (ML-DSA-87 SHA-384 key_id)\n",
    );
    for (h, k) in &entries {
        out.push_str(h);
        out.push(' ');
        out.push_str(KNOWN_HOSTS_ALG);
        out.push(' ');
        out.push_str(&format_key_id_hex(k));
        out.push('\n');
    }
    if out.len() > MAX_KNOWN_HOSTS_BYTES {
        return Err(format!(
            "refusing to write known_hosts {}: updated size {} bytes exceeds 1 MiB ({MAX_KNOWN_HOSTS_BYTES} bytes) limit",
            path.display(),
            out.len()
        ));
    }
    crate::dev_backend::atomic_replace(path, out.as_bytes())
        .map_err(|e| format!("persist known_hosts {}: {e:?}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
    Ok(())
}

/// Peek `id_kid_r` from a raw `ServerHello` frame strictly for diagnostic mismatch reporting.
fn peek_server_hello_key_id(raw: &[u8]) -> Option<[u8; KEY_ID_LEN]> {
    let start = 3 + HANDSHAKE_NONCE_LEN;
    let end = start + KEY_ID_LEN;
    if raw.len() < end {
        return None;
    }
    raw[start..end].try_into().ok()
}

enum PinPolicy {
    Explicit([u8; KEY_ID_LEN]),
    TofuExisting {
        expected: [u8; KEY_ID_LEN],
        path: PathBuf,
    },
    TofuFirstUse {
        path: PathBuf,
    },
}

async fn client_pqc_handshake(
    host_key: &str,
    opts: &SeatConnectOptions,
    reader: &mut BufReader<DynRead>,
    writer: &mut DynWrite,
    is_ws: bool,
    frag_buf: &mut Option<WsFragState>,
) -> Result<TunnelSession, String> {
    let norm_host = normalize_seat_host_key(host_key)?;
    let pin_policy = if let Some(ref raw_pin) = opts.host_key_pin {
        PinPolicy::Explicit(parse_host_key_pin(raw_pin)?)
    } else {
        let kh_path = match &opts.known_hosts_path {
            Some(p) => p.clone(),
            None => default_known_hosts_path()?,
        };
        match lookup_known_host(&kh_path, &norm_host)? {
            Some(expected) => PinPolicy::TofuExisting {
                expected,
                path: kh_path,
            },
            None => PinPolicy::TofuFirstUse { path: kh_path },
        }
    };

    let peer_auth = match &pin_policy {
        PinPolicy::Explicit(kid) => PeerAuth::PinnedKeyId(*kid),
        PinPolicy::TofuExisting { expected, .. } => PeerAuth::PinnedKeyId(*expected),
        PinPolicy::TofuFirstUse { .. } => PeerAuth::Tofu,
    };

    let local_identity = match &opts.client_identity {
        Some(id) => id.clone(),
        None => IdentityKeypair::generate()
            .map_err(|e| format!("generate ephemeral client ML-DSA-87 identity: {e}"))?,
    };
    let cfg = TunnelConfig {
        prologue: seat_tunnel_prologue(is_ws),
        mode: FramingMode::Stream,
        peer_auth,
        include_local_pk: true,
        psk: None,
    };
    let (initiator, client_hello) = TunnelInitiator::start(&local_identity, cfg)
        .map_err(|e| format!("start pqc-tunnel handshake: {e}"))?;

    if is_ws {
        ws_write_frame(writer, 0x2, &client_hello, true).await?;
    } else {
        write_tcp_record(writer, &client_hello).await?;
    }

    let recv_res = if is_ws {
        read_ws_binary_record(
            reader,
            Some(writer),
            false,
            frag_buf,
            SERVER_HELLO_MIN_LEN,
            SERVER_HELLO_MAX_LEN,
        )
        .await
    } else {
        read_tcp_record(reader, SERVER_HELLO_MIN_LEN, SERVER_HELLO_MAX_LEN).await
    };
    let server_hello = match recv_res {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(match &pin_policy {
                PinPolicy::Explicit(expected) => {
                    format_explicit_pin_mismatch_error(&norm_host, expected, None)
                }
                PinPolicy::TofuExisting { expected, path } => {
                    format_tofu_changed_error(&norm_host, expected, None, path)
                }
                PinPolicy::TofuFirstUse { .. } => {
                    "server closed connection before pqc ServerHello".into()
                }
            });
        }
        Err(e) => return Err(format!("pqc ServerHello read failed: {e}")),
    };

    let (mut session, client_finished) = match initiator.finish(&server_hello) {
        Ok(pair) => pair,
        Err(pqc_tunnel::TunnelError::IdentityMismatch) => {
            let received = peek_server_hello_key_id(&server_hello);
            return Err(match &pin_policy {
                PinPolicy::Explicit(expected) => {
                    format_explicit_pin_mismatch_error(&norm_host, expected, received.as_ref())
                }
                PinPolicy::TofuExisting { expected, path } => {
                    format_tofu_changed_error(&norm_host, expected, received.as_ref(), path)
                }
                PinPolicy::TofuFirstUse { .. } => {
                    "pqc ServerHello failed self-certified ML-DSA-87 identity verification".into()
                }
            });
        }
        Err(e) => return Err(format!("pqc ServerHello verification failed: {e}")),
    };

    // Persist TOFU pin atomically (mode 0600) BEFORE sending ClientFinished or any bearer token!
    if let PinPolicy::TofuFirstUse { ref path } = pin_policy {
        let peer_kid = session.peer_key_id();
        record_known_host_tofu(path, &norm_host, &peer_kid)?;
        eprintln!(
            "os-native: TOFU pinned seat host '{norm_host}' ML-DSA-87 SHA-384 key_id={} in {}",
            format_key_id_hex(&peer_kid),
            path.display()
        );
    }

    // Consume pending ClientFinished and transmit Flight 3 standalone.
    let _ = session.take_client_finished();
    if is_ws {
        ws_write_frame(writer, 0x2, &client_finished, true).await?;
    } else {
        write_tcp_record(writer, &client_finished).await?;
    }
    Ok(session)
}

enum ClientWriter {
    UnixJsonLines(DynWrite),
    PqcStream(PqcStreamWriter),
}

fn spawn_unix_client_reader(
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

/// Async client speaking `HostAdapter v2` over local `0600` Unix socket, Pure-PQC encrypted TCP,
/// or Pure-PQC encrypted RFC-6455 WebSocket.
pub struct SeatClient {
    rx: mpsc::Receiver<ReaderEvent>,
    writer: ClientWriter,
    reader_task: tokio::task::JoinHandle<()>,
    peer_key_id_hex: Option<String>,
}

impl Drop for SeatClient {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl SeatClient {
    /// Connect to `unix:///path`, `tcp://host:port`, `ws://host:port[/path]`, or a bare socket path
    /// using default TOFU verification (`~/.config/os-native/seat_known_hosts`) for remote TCP/WS.
    pub async fn connect(target: &str) -> Result<Self, String> {
        Self::connect_with_options(target, SeatConnectOptions::default()).await
    }

    /// Connect with explicit host key pinning (`--host-key-pin`) or custom TOFU `known_hosts` path.
    pub async fn connect_with_options(
        target: &str,
        opts: SeatConnectOptions,
    ) -> Result<Self, String> {
        if let Some(rest) = target.strip_prefix("ws://") {
            let (host_port, path) = match rest.split_once('/') {
                Some((hp, p)) => (hp, format!("/{p}")),
                None => (rest, "/".to_string()),
            };
            let stream = TcpStream::connect(host_port)
                .await
                .map_err(|e| format!("connect ws://{host_port}: {e}"))?;
            let _ = stream.set_nodelay(true);
            let (r, w) = tokio::io::split(stream);
            let mut reader: BufReader<DynRead> = BufReader::new(Box::new(r));
            let mut writer: DynWrite = Box::new(w);
            let mut nonce = [0u8; 16];
            fill_os_random(&mut nonce).map_err(|e| format!("WebSocket nonce: {e:?}"))?;
            let key = B64.encode(nonce);
            let req = format!(
                "GET {path} HTTP/1.1\r\n\
                 Host: {host_port}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: {key}\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            );
            writer
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("ws req write: {e}"))?;
            writer.flush().await.map_err(|e| e.to_string())?;

            let mut status_ok = false;
            let mut accept_ok = false;
            let mut saw_end = false;
            let expected_accept = ws_accept_key(&key);
            for i in 0..64 {
                let Some(line) = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                    .await
                    .map_err(|e| format!("ws resp read: {e}"))?
                else {
                    return Err("unexpected eof in ws response".into());
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    saw_end = true;
                    break;
                }
                if i == 0 && trimmed.contains("101") {
                    status_ok = true;
                } else if let Some((k, v)) = trimmed.split_once(':')
                    && k.eq_ignore_ascii_case("sec-websocket-accept")
                    && v.trim() == expected_accept
                {
                    accept_ok = true;
                }
            }
            if !saw_end || !status_ok || !accept_ok {
                return Err("websocket upgrade rejected by server".into());
            }

            let mut frag_buf: Option<WsFragState> = None;
            let session = tokio::time::timeout(
                SEAT_HANDSHAKE_TIMEOUT,
                client_pqc_handshake(host_port, &opts, &mut reader, &mut writer, true, &mut frag_buf),
            )
            .await
            .map_err(|_| "pqc-tunnel handshake over ws timed out".to_string())??;
            let peer_kid = session.peer_key_id_hex();
            let state = Arc::new(Mutex::new(SharedTunnelState::new(session)));
            let pqc_writer = PqcStreamWriter::new(
                RawRecordWriter::WebSocket { writer, mask: true },
                Arc::clone(&state),
            );
            let (rx, reader_task) = spawn_pqc_stream_reader(
                reader,
                true,
                false,
                frag_buf,
                state,
                pqc_writer.clone(),
            );
            Ok(Self {
                rx,
                writer: ClientWriter::PqcStream(pqc_writer),
                reader_task,
                peer_key_id_hex: Some(peer_kid),
            })
        } else if let Some(addr) = target.strip_prefix("tcp://") {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("connect tcp://{addr}: {e}"))?;
            let _ = stream.set_nodelay(true);
            let (r, w) = tokio::io::split(stream);
            let mut reader: BufReader<DynRead> = BufReader::new(Box::new(r));
            let mut writer: DynWrite = Box::new(w);
            let mut frag_buf: Option<WsFragState> = None;
            let session = tokio::time::timeout(
                SEAT_HANDSHAKE_TIMEOUT,
                client_pqc_handshake(addr, &opts, &mut reader, &mut writer, false, &mut frag_buf),
            )
            .await
            .map_err(|_| "pqc-tunnel handshake over tcp timed out".to_string())??;
            let peer_kid = session.peer_key_id_hex();
            let state = Arc::new(Mutex::new(SharedTunnelState::new(session)));
            let pqc_writer =
                PqcStreamWriter::new(RawRecordWriter::Tcp(writer), Arc::clone(&state));
            let (rx, reader_task) = spawn_pqc_stream_reader(
                reader,
                false,
                false,
                None,
                state,
                pqc_writer.clone(),
            );
            Ok(Self {
                rx,
                writer: ClientWriter::PqcStream(pqc_writer),
                reader_task,
                peer_key_id_hex: Some(peer_kid),
            })
        } else {
            let path = target.strip_prefix("unix://").unwrap_or(target);
            let stream = UnixStream::connect(path)
                .await
                .map_err(|e| format!("connect unix://{path}: {e}"))?;
            let (r, w) = tokio::io::split(stream);
            let (rx, reader_task) = spawn_unix_client_reader(BufReader::new(Box::new(r)));
            Ok(Self {
                rx,
                writer: ClientWriter::UnixJsonLines(Box::new(w)),
                reader_task,
                peer_key_id_hex: None,
            })
        }
    }

    /// Returns `true` when connected over an established Pure-PQC `pqc-tunnel` (TCP or WS).
    pub fn is_pqc_encrypted(&self) -> bool {
        matches!(self.writer, ClientWriter::PqcStream(_))
    }

    /// Verified 96-hex SHA-384 `key_id` of the remote seat server (`None` for local Unix sockets).
    pub fn peer_key_id_hex(&self) -> Option<&str> {
        self.peer_key_id_hex.as_deref()
    }

    /// Initiate a fresh ephemeral ML-KEM-1024 PCS rekey on a remote TCP/WS seat tunnel.
    pub async fn initiate_rekey(&mut self) -> Result<(), String> {
        match &self.writer {
            ClientWriter::PqcStream(pqc) => pqc.initiate_rekey().await,
            ClientWriter::UnixJsonLines(_) => {
                Err("local unix socket seat connection does not use pqc-tunnel".into())
            }
        }
    }

    /// Current `(send_epoch, recv_epoch)` on a remote TCP/WS seat tunnel.
    pub fn tunnel_epochs(&self) -> Option<(u32, u32)> {
        match &self.writer {
            ClientWriter::PqcStream(pqc) => Some(pqc.epochs()),
            ClientWriter::UnixJsonLines(_) => None,
        }
    }

    pub async fn send(&mut self, frame: &ClientFrame) -> Result<(), String> {
        let json = serde_json::to_string(frame).map_err(|e| e.to_string())?;
        match &mut self.writer {
            ClientWriter::UnixJsonLines(writer) => {
                writer
                    .write_all(json.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                writer.write_all(b"\n").await.map_err(|e| e.to_string())?;
                writer.flush().await.map_err(|e| e.to_string())
            }
            ClientWriter::PqcStream(pqc) => pqc.send_json_line(&json).await,
        }
    }

    /// Cancel-safe receive of the next `ServerFrame`.
    pub async fn recv(&mut self) -> Result<Option<ServerFrame>, String> {
        loop {
            match self.rx.recv().await {
                Some(ReaderEvent::Text(text)) => {
                    let frame: ServerFrame = serde_json::from_str(&text)
                        .map_err(|e| format!("parse server frame: {e}"))?;
                    return Ok(Some(frame));
                }
                Some(ReaderEvent::Ping(payload)) => {
                    if let ClientWriter::PqcStream(pqc) = &self.writer {
                        let _ = pqc.send_pong(&payload).await;
                    }
                }
                Some(ReaderEvent::Closed) | None => return Ok(None),
                Some(ReaderEvent::Err(e)) => return Err(e),
            }
        }
    }

    /// Perform standard `HostAdapter v2` handshake + bearer token authentication.
    /// For remote TCP/WS connections, both `Hello` and `Auth { token }` flow strictly inside the
    /// already-established encrypted `pqc-tunnel`!
    pub async fn handshake_and_auth(&mut self, token: &str) -> Result<ServerFrame, String> {
        let hello = server_hello();
        self.send(&ClientFrame::Hello {
            boundary: hello.boundary,
            versions: hello.versions,
        })
        .await?;
        match self.recv().await? {
            Some(ServerFrame::HelloOk {
                boundary: Boundary::HostAdapter,
                version: HOST_ADAPTER_VERSION,
                ..
            }) => {}
            Some(ServerFrame::Error { errno, message, .. }) => {
                return Err(format!("{errno}: {message}"));
            }
            other => return Err(format!("unexpected hello reply: {other:?}")),
        }
        self.send(&ClientFrame::Auth {
            token: token.to_string(),
        })
        .await?;
        match self.recv().await? {
            Some(ok @ ServerFrame::AuthOk { .. }) => Ok(ok),
            Some(ServerFrame::Error { errno, message, .. }) => Err(format!("{errno}: {message}")),
            other => Err(format!("unexpected auth reply: {other:?}")),
        }
    }

    /// Send input bytes to the currently attached PTY seat.
    pub async fn send_input(&mut self, data: &[u8]) -> Result<(), String> {
        self.send(&ClientFrame::Input {
            data_b64: B64.encode(data),
        })
        .await
    }

    /// Resize the currently attached PTY seat.
    pub async fn send_resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
        self.send(&ClientFrame::Resize { cols, rows }).await
    }
}

/// Send a control request to a live `$STATE/host-ctl.sock` if present, or fall back to offline
/// `$STATE/seat-tokens.json` when the OS daemon is not currently running.
pub async fn send_control_request(
    state_dir: &Path,
    req: ControlRequest,
) -> Result<ControlReply, String> {
    let sock_path = state_dir.join("host-ctl.sock");
    match UnixStream::connect(&sock_path).await {
        Ok(stream) => {
            let (r, mut w) = tokio::io::split(stream);
            let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
            line.push('\n');
            w.write_all(line.as_bytes())
                .await
                .map_err(|e| format!("write host-ctl.sock: {e}"))?;
            w.flush().await.map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(r);
            let Some(resp) = read_bounded_line(&mut reader, 1024 * 1024)
                .await
                .map_err(|e| format!("read host-ctl.sock: {e}"))?
            else {
                return Err("host-ctl.sock closed without reply".into());
            };
            return serde_json::from_str::<ControlReply>(resp.trim())
                .map_err(|e| format!("parse control reply: {e}"));
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) => {}
        Err(e) => {
            return Err(format!("connect {}: {e}", sock_path.display()));
        }
    }

    // Offline fallback for token operations when daemon is not running.
    let store = TokenStore::new(state_dir);
    match req {
        ControlRequest::CreateToken {
            uid,
            label,
            allowed_seats,
            can_exec,
            ttl_secs,
        } => {
            let (record, token) =
                store.create_token(uid, label, allowed_seats, can_exec, ttl_secs)?;
            Ok(ControlReply::TokenCreated { record, token })
        }
        ControlRequest::ListTokens => Ok(ControlReply::Tokens {
            tokens: store.list_tokens()?,
        }),
        ControlRequest::RevokeToken { id_or_prefix } => {
            let token_ids = store.revoke_token(&id_or_prefix)?;
            Ok(ControlReply::Revoked {
                token_ids,
                disconnected_clients: 0,
            })
        }
        ControlRequest::Inspect => Err(format!(
            "no running os-native daemon found at {}",
            sock_path.display()
        )),
    }
}

/// Interactive CLI `os-native attach` loop forwarding stdin -> seat and seat output -> stdout.
pub async fn run_attach_cli(
    target: &str,
    token: &str,
    seat: Option<u32>,
    spawn_if_missing: bool,
) -> Result<i32, String> {
    run_attach_cli_with_options(
        target,
        token,
        seat,
        spawn_if_missing,
        SeatConnectOptions::default(),
    )
    .await
}

/// Interactive CLI `os-native attach` with explicit `--host-key-pin` / TOFU options.
pub async fn run_attach_cli_with_options(
    target: &str,
    token: &str,
    seat: Option<u32>,
    spawn_if_missing: bool,
    opts: SeatConnectOptions,
) -> Result<i32, String> {
    let mut client = SeatClient::connect_with_options(target, opts).await?;
    client.handshake_and_auth(token).await?;

    let (cols, rows) = terminal_size().unwrap_or((80, 24));
    client
        .send(&ClientFrame::Attach {
            seat,
            spawn_if_missing,
            cols: Some(cols),
            rows: Some(rows),
        })
        .await?;

    let attached_frame = client
        .recv()
        .await?
        .ok_or_else(|| "connection closed before attach reply".to_string())?;
    match attached_frame {
        ServerFrame::Attached { scrollback_b64, .. } => {
            if let Ok(bytes) = B64.decode(&scrollback_b64)
                && !bytes.is_empty()
            {
                use std::io::Write;
                let _ = std::io::stdout().write_all(&bytes);
                let _ = std::io::stdout().flush();
            }
        }
        ServerFrame::Error { errno, message, .. } => {
            return Err(format!("{errno}: {message}"));
        }
        other => return Err(format!("unexpected attach reply: {other:?}")),
    }

    let _raw_guard = RawTerminalGuard::enter_if_tty();

    let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if in_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut exit_code = 0i32;
    loop {
        tokio::select! {
            maybe_in = in_rx.recv() => {
                match maybe_in {
                    Some(bytes) => {
                        // Ctrl-] (0x1d) detaches cleanly in interactive mode.
                        if bytes.len() == 1 && bytes[0] == 0x1d {
                            let _ = client.send(&ClientFrame::Detach).await;
                            break;
                        }
                        if client.send_input(&bytes).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = client.send(&ClientFrame::Detach).await;
                        break;
                    }
                }
            }
            frame = client.recv() => {
                match frame {
                    Ok(Some(ServerFrame::Output { data_b64, .. })) => {
                        if let Ok(bytes) = B64.decode(&data_b64) {
                            use std::io::Write;
                            let _ = std::io::stdout().write_all(&bytes);
                            let _ = std::io::stdout().flush();
                        }
                    }
                    Ok(Some(ServerFrame::Detached { .. })) | Ok(None) => break,
                    Ok(Some(ServerFrame::Error { errno, message, .. })) => {
                        eprintln!("\r\nos-native attach: {errno}: {message}");
                        exit_code = 1;
                        break;
                    }
                    Ok(Some(_)) => {}
                    Err(e) => {
                        eprintln!("\r\nos-native attach: {e}");
                        exit_code = 1;
                        break;
                    }
                }
            }
        }
    }

    Ok(exit_code)
}

/// Non-interactive CLI `os-native exec` over `HostAdapter v2`.
pub async fn run_exec_cli(
    target: &str,
    token: &str,
    argv: Vec<String>,
    cwd: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<i32, String> {
    run_exec_cli_with_options(
        target,
        token,
        argv,
        cwd,
        timeout_ms,
        SeatConnectOptions::default(),
    )
    .await
}

/// Non-interactive CLI `os-native exec` with explicit `--host-key-pin` / TOFU options.
pub async fn run_exec_cli_with_options(
    target: &str,
    token: &str,
    argv: Vec<String>,
    cwd: Option<String>,
    timeout_ms: Option<u64>,
    opts: SeatConnectOptions,
) -> Result<i32, String> {
    let mut client = SeatClient::connect_with_options(target, opts).await?;
    client.handshake_and_auth(token).await?;
    client
        .send(&ClientFrame::Exec {
            argv,
            env: Vec::new(),
            cwd,
            stdin_b64: None,
            timeout_ms,
        })
        .await?;
    match client.recv().await? {
        Some(ServerFrame::ExecResult {
            exit_code,
            stdout_b64,
            stderr_b64,
            ..
        }) => {
            use std::io::Write;
            if let Ok(out) = B64.decode(&stdout_b64) {
                let _ = std::io::stdout().write_all(&out);
                let _ = std::io::stdout().flush();
            }
            if let Ok(err) = B64.decode(&stderr_b64) {
                let _ = std::io::stderr().write_all(&err);
                let _ = std::io::stderr().flush();
            }
            Ok(exit_code)
        }
        Some(ServerFrame::Error { errno, message, .. }) => Err(format!("{errno}: {message}")),
        other => Err(format!("unexpected exec reply: {other:?}")),
    }
}

fn terminal_size() -> Option<(u16, u16)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}

struct RawTerminalGuard {
    orig: Option<libc::termios>,
}

impl RawTerminalGuard {
    fn enter_if_tty() -> Self {
        unsafe {
            if libc::isatty(libc::STDIN_FILENO) != 1 {
                return Self { orig: None };
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) != 0 {
                return Self { orig: None };
            }
            let mut raw = orig;
            libc::cfmakeraw(&mut raw);
            let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw);
            Self { orig: Some(orig) }
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.orig.take() {
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig);
            }
        }
    }
}

#[cfg(test)]
mod pqc_seat_tests {
    use super::*;
    use crate::seat_proto::negotiate_host_adapter;
    use crate::seat_server::{load_or_create_host_keypair, server_pqc_handshake, ws_server_handshake};
    use abi::Errno;
    use abi::contract::Hello;
    use pqc_tunnel::NonceReplayCache;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Spawn a dual-mode TCP/WS loopback server executing the exact `seat_server` Pure-PQC
    /// `server_pqc_handshake` + `PqcStreamWriter` + `spawn_pqc_stream_reader` + `TokenStore` auth.
    async fn spawn_pqc_seat_harness(
        host_identity: Arc<IdentityKeypair>,
        tokens: Arc<TokenStore>,
    ) -> (
        SocketAddr,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let nonce_cache = Arc::new(Mutex::new(NonceReplayCache::with_default_capacity()));
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let auth_calls_bg = Arc::clone(&auth_calls);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let id = Arc::clone(&host_identity);
                let nc = Arc::clone(&nonce_cache);
                let toks = Arc::clone(&tokens);
                let calls = Arc::clone(&auth_calls_bg);
                tokio::spawn(async move {
                    let mut peek = [0u8; 4];
                    let n = match stream.peek(&mut peek).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let is_ws = n >= 4 && &peek == b"GET ";
                    let (r, w) = tokio::io::split(stream);
                    let mut reader: BufReader<DynRead> = BufReader::new(Box::new(r));
                    let mut writer: DynWrite = Box::new(w);
                    let mut frag = None;
                    if is_ws && ws_server_handshake(&mut reader, &mut writer).await.is_err() {
                        return;
                    }
                    let Ok(session) =
                        server_pqc_handshake(&id, &nc, &mut reader, &mut writer, is_ws, &mut frag)
                            .await
                    else {
                        return;
                    };
                    assert!(session.is_established());
                    let state = Arc::new(Mutex::new(SharedTunnelState::new(session)));
                    let raw_w = if is_ws {
                        RawRecordWriter::WebSocket {
                            writer,
                            mask: false,
                        }
                    } else {
                        RawRecordWriter::Tcp(writer)
                    };
                    let pqc_w = PqcStreamWriter::new(raw_w, Arc::clone(&state));
                    let (mut rx, rt) =
                        spawn_pqc_stream_reader(reader, is_ws, true, frag, state, pqc_w.clone());

                    // 1. Hello
                    let Some(ReaderEvent::Text(h_txt)) = rx.recv().await else {
                        rt.abort();
                        return;
                    };
                    let Ok(ClientFrame::Hello { boundary, versions }) =
                        serde_json::from_str(&h_txt)
                    else {
                        rt.abort();
                        return;
                    };
                    let Ok(version) = negotiate_host_adapter(&Hello { boundary, versions }) else {
                        let _ = pqc_w
                            .send_json_line(
                                &serde_json::to_string(&ServerFrame::err(
                                    Errno::EPROTONOSUPPORT,
                                    "bad version",
                                ))
                                .unwrap(),
                            )
                            .await;
                        rt.abort();
                        return;
                    };
                    let _ = pqc_w
                        .send_json_line(
                            &serde_json::to_string(&ServerFrame::HelloOk {
                                boundary: Boundary::HostAdapter,
                                version,
                                instance_id: "inst-test".into(),
                                release_id: "rel-test".into(),
                            })
                            .unwrap(),
                        )
                        .await;

                    // 2. Auth (strictly AFTER ClientFinished!)
                    let Some(ReaderEvent::Text(a_txt)) = rx.recv().await else {
                        rt.abort();
                        return;
                    };
                    let Ok(ClientFrame::Auth { token }) = serde_json::from_str(&a_txt) else {
                        rt.abort();
                        return;
                    };
                    calls.fetch_add(1, Ordering::SeqCst);
                    let reply = match toks.authenticate(&token) {
                        Ok(rec) => ServerFrame::AuthOk {
                            token_id: rec.id,
                            uid: rec.uid,
                            allowed_seats: rec.allowed_seats,
                            can_exec: rec.can_exec,
                        },
                        Err(e) => ServerFrame::err(e, "invalid token"),
                    };
                    let _ = pqc_w
                        .send_json_line(&serde_json::to_string(&reply).unwrap())
                        .await;

                    // 3. Respond to ListSeats so we can verify traffic after PCS rekey.
                    while let Some(ev) = rx.recv().await {
                        match ev {
                            ReaderEvent::Text(t) => {
                                if matches!(serde_json::from_str(&t), Ok(ClientFrame::ListSeats)) {
                                    let _ = pqc_w
                                        .send_json_line(
                                            &serde_json::to_string(&ServerFrame::Seats {
                                                seats: vec![0, 2],
                                            })
                                            .unwrap(),
                                        )
                                        .await;
                                }
                            }
                            ReaderEvent::Ping(p) => {
                                let _ = pqc_w.send_pong(&p).await;
                            }
                            _ => break,
                        }
                    }
                    rt.abort();
                });
            }
        });
        (addr, auth_calls, task)
    }

    /// Spawn a passive TCP wire-tap proxy recording every byte sent in both directions.
    async fn spawn_wiretap(
        upstream: SocketAddr,
    ) -> (SocketAddr, Arc<Mutex<Vec<u8>>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let cap_bg = Arc::clone(&captured);
        let task = tokio::spawn(async move {
            loop {
                let Ok((cli, _)) = listener.accept().await else {
                    break;
                };
                let Ok(srv) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let (mut cr, mut cw) = tokio::io::split(cli);
                let (mut sr, mut sw) = tokio::io::split(srv);
                let c1 = Arc::clone(&cap_bg);
                let c2 = Arc::clone(&cap_bg);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = cr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        c1.lock().unwrap().extend_from_slice(&buf[..n]);
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sw.shutdown().await;
                });
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        c2.lock().unwrap().extend_from_slice(&buf[..n]);
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = cw.shutdown().await;
                });
            }
        });
        (addr, captured, task)
    }

    #[tokio::test]
    async fn host_key_persistence_0600_and_symlink_or_world_readable_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-seat-hk-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("seat-host-key");

        let id1 = load_or_create_host_keypair(&key_path).expect("create host key");
        assert_eq!(id1.key_id_hex().len(), 96);
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "host key seed MUST be 0600");

        let id2 = load_or_create_host_keypair(&key_path).expect("reload host key");
        assert_eq!(id1.key_id_hex(), id2.key_id_hex());

        // Symlink MUST be rejected.
        let link = dir.join("host-key-link");
        std::os::unix::fs::symlink(&key_path, &link).unwrap();
        assert!(load_or_create_host_keypair(&link).is_err());

        // Group/world-readable file (0644) MUST be rejected!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_host_keypair(&key_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn seat_pqc_tunnel_pinned_tofu_rotation_wiretap_and_rekey() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-seat-pqc-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let known_hosts = dir.join("cfg").join("seat_known_hosts");

        let tokens = Arc::new(TokenStore::new(&dir));
        let (tok_rec, secret_token) = tokens
            .create_token(1000, "pqc-unit".into(), vec![0, 2], true, Some(3600))
            .unwrap();

        let host_id = Arc::new(
            load_or_create_host_keypair(&dir.join("seat-host-key")).expect("host key"),
        );
        let host_kid_hex = host_id.key_id_hex();
        let (srv_addr, auth_calls, srv_task) =
            spawn_pqc_seat_harness(Arc::clone(&host_id), Arc::clone(&tokens)).await;
        let (tap_addr, captured, tap_task) = spawn_wiretap(srv_addr).await;

        // 1. Explicit `--host-key-pin` over TCP succeeds and encrypts bearer token on wire!
        let mut tcp_cli = SeatClient::connect_with_options(
            &format!("tcp://{tap_addr}"),
            SeatConnectOptions {
                host_key_pin: Some(host_kid_hex.clone()),
                known_hosts_path: Some(known_hosts.clone()),
                client_identity: None,
            },
        )
        .await
        .expect("pinned TCP connect");
        assert!(tcp_cli.is_pqc_encrypted());
        assert_eq!(tcp_cli.peer_key_id_hex(), Some(host_kid_hex.as_str()));
        assert!(
            !known_hosts.exists(),
            "explicit --host-key-pin must not modify seat_known_hosts"
        );
        let auth_ok = tcp_cli.handshake_and_auth(&secret_token).await.unwrap();
        assert!(matches!(auth_ok, ServerFrame::AuthOk { token_id, .. } if token_id == tok_rec.id));

        // PCS rekey over active Stream seat session (epoch 0 -> 1).
        tcp_cli.initiate_rekey().await.expect("initiate rekey");
        tcp_cli.send(&ClientFrame::ListSeats).await.unwrap();
        assert!(matches!(
            tcp_cli.recv().await.unwrap(),
            Some(ServerFrame::Seats { seats }) if seats == vec![0, 2]
        ));
        assert_eq!(tcp_cli.tunnel_epochs(), Some((1, 1)));
        drop(tcp_cli);

        // 2. Explicit wrong `--host-key-pin` fails LOUDLY!
        let wrong_pin = "ab".repeat(48);
        let pin_err = match SeatClient::connect_with_options(
            &format!("tcp://{tap_addr}"),
            SeatConnectOptions {
                host_key_pin: Some(wrong_pin),
                known_hosts_path: Some(known_hosts.clone()),
                client_identity: None,
            },
        )
        .await
        {
            Ok(_) => panic!("wrong pin must fail"),
            Err(e) => e,
        };
        assert!(
            pin_err.contains("HOST KEY PIN MISMATCH"),
            "expected loud pin mismatch error, got: {pin_err}"
        );

        // 3. TOFU first connect over WebSocket writes 0600 `seat_known_hosts`!
        let mut ws_cli = SeatClient::connect_with_options(
            &format!("ws://{tap_addr}/seat"),
            SeatConnectOptions {
                host_key_pin: None,
                known_hosts_path: Some(known_hosts.clone()),
                client_identity: None,
            },
        )
        .await
        .expect("TOFU WS connect");
        assert!(ws_cli.is_pqc_encrypted());
        assert_eq!(ws_cli.peer_key_id_hex(), Some(host_kid_hex.as_str()));
        let kh_mode = std::fs::metadata(&known_hosts).unwrap().permissions().mode() & 0o777;
        assert_eq!(kh_mode, 0o600, "seat_known_hosts MUST be created with mode 0600");
        let auth_ok_ws = ws_cli.handshake_and_auth(&secret_token).await.unwrap();
        assert!(matches!(auth_ok_ws, ServerFrame::AuthOk { .. }));
        drop(ws_cli);

        // Subsequent TOFU TCP connect to same host:port matches stored pin!
        let mut tcp_tofu2 = SeatClient::connect_with_options(
            &format!("tcp://{tap_addr}"),
            SeatConnectOptions {
                host_key_pin: None,
                known_hosts_path: Some(known_hosts.clone()),
                client_identity: None,
            },
        )
        .await
        .expect("second TOFU connect matches pin");
        assert!(tcp_tofu2.handshake_and_auth(&secret_token).await.is_ok());
        drop(tcp_tofu2);

        // Passive wire-tap MUST NOT see plaintext bearer token or HostAdapter JSON anywhere!
        let raw_wire = captured.lock().unwrap().clone();
        assert!(!raw_wire.is_empty());
        assert!(
            !raw_wire
                .windows(secret_token.len())
                .any(|w| w == secret_token.as_bytes()),
            "seat bearer token MUST NEVER appear in plaintext on TCP/WS wire!"
        );
        assert!(
            !raw_wire.windows(b"auth_ok".len()).any(|w| w == b"auth_ok"),
            "seat protocol JSON must be encrypted inside pqc-tunnel!"
        );

        // 4. Host key rotation / MITM on same `host:port` MUST FAIL LOUDLY in TOFU mode!
        let rotated_id = Arc::new(IdentityKeypair::generate().unwrap());
        let (rot_addr, rot_auth_calls, rot_task) =
            spawn_pqc_seat_harness(Arc::clone(&rotated_id), Arc::clone(&tokens)).await;
        // Pre-seed `known_hosts` for `rot_addr` with the OLD host's key_id.
        record_known_host_tofu(&known_hosts, &rot_addr.to_string(), &host_id.key_id()).unwrap();
        let mitm_err = match SeatClient::connect_with_options(
            &format!("tcp://{rot_addr}"),
            SeatConnectOptions {
                host_key_pin: None,
                known_hosts_path: Some(known_hosts.clone()),
                client_identity: None,
            },
        )
        .await
        {
            Ok(_) => panic!("changed host key must fail loudly"),
            Err(e) => e,
        };
        assert!(
            mitm_err.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"),
            "expected loud MITM/rotation warning, got: {mitm_err}"
        );
        assert_eq!(rot_auth_calls.load(Ordering::SeqCst), 0);

        // 5. Server rejects raw plaintext Auth JSON before handshake (token NEVER processed).
        let calls_before = auth_calls.load(Ordering::SeqCst);
        {
            let mut raw_tcp = TcpStream::connect(srv_addr).await.unwrap();
            let plain = format!("{{\"type\":\"auth\",\"token\":\"{secret_token}\"}}\n");
            let _ = raw_tcp.write_all(plain.as_bytes()).await;
            let _ = raw_tcp.flush().await;
            let mut reply = [0u8; 64];
            let n = raw_tcp.read(&mut reply).await.unwrap_or(0);
            assert_eq!(n, 0, "server must close raw plaintext TCP connection immediately");
        }

        // 6. Server rejects bare `FRAME_DATA` carrying encrypted `Auth { token }` sent BEFORE `ClientFinished`!
        {
            let mut raw_tcp = TcpStream::connect(srv_addr).await.unwrap();
            let cli_id = IdentityKeypair::generate().unwrap();
            let cfg = TunnelConfig {
                prologue: seat_tunnel_prologue(false),
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::PinnedKeyId(host_id.key_id()),
                include_local_pk: true,
                psk: None,
            };
            let (init, msg1) = TunnelInitiator::start(&cli_id, cfg).unwrap();
            write_tcp_record(&mut raw_tcp, &msg1).await.unwrap();
            let msg2 = read_tcp_record(&mut raw_tcp, SERVER_HELLO_MIN_LEN, SERVER_HELLO_MAX_LEN)
                .await
                .unwrap()
                .expect("ServerHello");
            let (mut sess, _cf_withheld) = init.finish(&msg2).unwrap();
            // Send encrypted Auth FRAME_DATA WITHOUT sending ClientFinished first!
            let early_auth = sess
                .seal(format!("{{\"type\":\"auth\",\"token\":\"{secret_token}\"}}\n").as_bytes())
                .unwrap();
            let _ = write_tcp_record(&mut raw_tcp, &early_auth).await;
            let mut reply = [0u8; 64];
            let n = raw_tcp.read(&mut reply).await.unwrap_or(0);
            assert_eq!(
                n, 0,
                "server MUST reject FRAME_DATA before ClientFinished verifies"
            );

            // Replaying `msg1` on a second connection MUST also be rejected by NonceReplayCache!
            let mut replay_tcp = TcpStream::connect(srv_addr).await.unwrap();
            let _ = write_tcp_record(&mut replay_tcp, &msg1).await;
            let n2 = replay_tcp.read(&mut reply).await.unwrap_or(0);
            assert_eq!(n2, 0, "replayed ClientHello must be rejected");
        }

        // 7. Server rejects plaintext WS Text frame immediately after HTTP 101 upgrade!
        {
            let mut raw_ws = TcpStream::connect(srv_addr).await.unwrap();
            let key = B64.encode([7u8; 16]);
            let req = format!(
                "GET /seat HTTP/1.1\r\nHost: {srv_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            raw_ws.write_all(req.as_bytes()).await.unwrap();
            let mut r = BufReader::new(raw_ws);
            loop {
                let line = read_bounded_line(&mut r, WS_HDR_LINE_MAX)
                    .await
                    .unwrap()
                    .unwrap();
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut stream = r.into_inner();
            let _ = ws_write_frame(
                &mut stream,
                0x1,
                format!("{{\"type\":\"auth\",\"token\":\"{secret_token}\"}}").as_bytes(),
                true,
            )
            .await;
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            // Server sends either EOF or WS Close (opcode 0x8) — never AuthOk!
            if n > 0 {
                assert_eq!(buf[0] & 0x0f, 0x8, "expected WS close on plaintext text frame");
            }
        }

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(
            auth_calls.load(Ordering::SeqCst),
            calls_before,
            "server MUST NOT process any bearer token before ClientFinished verifies"
        );

        rot_task.abort();
        tap_task.abort();
        srv_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h6_known_hosts_over_1mib_fails_closed_without_truncation_or_tofu_override() {
        let dir = std::env::temp_dir().join(format!(
            "os-kh-oversize-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("seat_known_hosts");

        let filler_kid = format_key_id_hex(&[0x11u8; KEY_ID_LEN]);
        let target_kid = [0x22u8; KEY_ID_LEN];
        let target_line = format!(
            "target.example:9443 {KNOWN_HOSTS_ALG} {}\n",
            format_key_id_hex(&target_kid)
        );
        // Build a file whose first exact 1 MiB ends cleanly on a valid line boundary, with
        // `target.example:9443` sitting just past byte 1_048_576!
        let mut content = String::new();
        let mut idx = 0usize;
        while content.len() < MAX_KNOWN_HOSTS_BYTES {
            let line = format!("h{idx:06}.example:9443 {KNOWN_HOSTS_ALG} {filler_kid}\n");
            if content.len() + line.len() > MAX_KNOWN_HOSTS_BYTES {
                let rem = MAX_KNOWN_HOSTS_BYTES - content.len();
                if rem == 1 {
                    content.push('\n');
                } else {
                    content.push('#');
                    content.extend(std::iter::repeat_n('x', rem - 2));
                    content.push('\n');
                }
                break;
            }
            content.push_str(&line);
            idx += 1;
        }
        assert_eq!(content.len(), MAX_KNOWN_HOSTS_BYTES);
        content.push_str(&target_line);
        assert!(content.len() > MAX_KNOWN_HOSTS_BYTES);

        std::fs::write(&kh, content.as_bytes()).unwrap();
        std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Lookup MUST fail closed (NOT return Ok(None) treating `target.example:9443` as TOFU!).
        let err = lookup_known_host(&kh, "target.example:9443").unwrap_err();
        assert!(
            err.contains("exceeds 1 MiB"),
            "expected explicit 1 MiB limit error, got: {err}"
        );

        // Recording a replacement pin MUST also fail closed and leave the file byte-for-byte intact!
        let attacker_kid = [0x99u8; KEY_ID_LEN];
        let rec_err = record_known_host_tofu(&kh, "target.example:9443", &attacker_kid).unwrap_err();
        assert!(
            rec_err.contains("exceeds 1 MiB"),
            "expected explicit 1 MiB limit error on write, got: {rec_err}"
        );
        assert_eq!(
            std::fs::read(&kh).unwrap(),
            content.as_bytes(),
            "oversized known_hosts must NEVER be truncated or overwritten"
        );

        // Exact 1 MiB boundary still parses cleanly!
        let exact_bytes = &content.as_bytes()[..MAX_KNOWN_HOSTS_BYTES];
        std::fs::write(&kh, exact_bytes).unwrap();
        std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            lookup_known_host(&kh, "h000000.example:9443").unwrap(),
            Some([0x11u8; KEY_ID_LEN])
        );
        // Trying to append a new host that would push the file past 1 MiB fails closed too!
        assert!(record_known_host_tofu(&kh, "overflow.example:9443", &target_kid).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_hosts_preserves_existing_parent_dir_mode_and_sets_0700_only_for_new_dirs() {
        let base = std::env::temp_dir().join(format!(
            "os-kh-perms-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Pre-existing parent directory (0755) MUST retain 0755 after record_known_host_tofu!
        let kh_existing = base.join("seat_known_hosts");
        let kid = [0x33u8; KEY_ID_LEN];
        record_known_host_tofu(&kh_existing, "host1.example:9443", &kid).unwrap();
        let existing_mode = std::fs::metadata(&base).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            existing_mode, 0o755,
            "pre-existing parent directory mode must NOT be chmodded to 0700"
        );
        let file_mode = std::fs::metadata(&kh_existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        // 2. Newly created nested parent directories MUST be created with mode 0700 while
        //    still leaving the pre-existing `base` ancestor at 0755!
        let nested_a = base.join("new-parent");
        let nested_b = nested_a.join("sub");
        let kh_new = nested_b.join("seat_known_hosts");
        record_known_host_tofu(&kh_new, "host2.example:9443", &kid).unwrap();
        assert_eq!(
            std::fs::metadata(&base).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(&nested_a).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&nested_b).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
