#![forbid(unsafe_code)]
//! `varlinkctl` CLI applet — Varlink IPC inspection, IDL validation, OpenAPI 3.1.0 projection,
//! and local (`AF_UNIX`) + remote (`tls://` Wave F `os_strict` TLS 1.3 & `pqc-tunnel://` Stream
//! E2EE) method invocation (Phase 6 #137).
//!
//! Subcommands:
//! - `validate-idl --builtin | <FILE...> [--json[=pretty|short|off]]`
//! - `info <ADDRESS> [REMOTE_OPTS] [--json[=pretty|short|off]]`
//! - `list-interfaces <ADDRESS> [REMOTE_OPTS] [--json[=pretty|short|off]]`
//! - `list-methods <ADDRESS> [INTERFACE] [REMOTE_OPTS] [--json[=pretty|short|off]]`
//! - `introspect <ADDRESS> [INTERFACE] [REMOTE_OPTS] [--openapi] [--json[=pretty|short|off]]`
//! - `openapi [--builtin | <ADDRESS> [INTERFACE]] [REMOTE_OPTS] [--title=STR] [--version=STR]`
//! - `call <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON] [REMOTE_OPTS] [--more] [--oneway] [--json[=pretty|short]]`

use crate::bless_boot::JsonMode;
use abi::Errno;
use abi::net_ctl::TlsMode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use os_posix::net::NetStream;
use os_varlink::{
    ALL_SYSTEMD_INTERFACES, InterfaceDef, MAX_VARLINK_FRAME_BYTES, ORG_VARLINK_SERVICE_INTERFACE,
    REMOTE_AUTH_PARAM_KEY, RemoteAuthEnvelope, VarlinkCall, VarlinkError, VarlinkResponse,
    all_builtin_interfaces, attach_remote_auth, builtin_idl_source, decode_response_frame,
    drain_wire_frames, encode_frame, generate_openapi_3_1, parse_builtin_interface, parse_idl,
    socket_path_for_interface, split_qualified_method, valid_interface_name,
};
use pqc_tunnel::{
    FRAME_OVERHEAD, FramingMode, IdentityKeypair, MAX_FRAME_PLAINTEXT_LEN,
    ML_DSA_87_PUBLIC_KEY_LEN, PeerAuth, ReceivedFrame, SERVER_HELLO_MAX_LEN, SERVER_HELLO_MIN_LEN,
    TunnelConfig, TunnelInitiator, build_prologue, parse_key_id_hex,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const DEFAULT_OPENAPI_TITLE: &str = "OS Varlink Control Plane";
pub const DEFAULT_OPENAPI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Canonical `pqc-tunnel` prologue channel kind for remote Varlink Stream E2EE sessions.
pub const VARLINK_PQC_PROLOGUE_KIND: &str = "varlink";
/// Default `pqc-tunnel` channel identifier when `--channel-id` is omitted.
pub const DEFAULT_VARLINK_PQC_CHANNEL_ID: &str = "varlink-tcp";
/// Canonical initiator endpoint identifier bound into the `pqc-tunnel` Varlink prologue.
pub const VARLINK_PQC_INITIATOR_ID: &str = "varlinkctl";
/// Canonical responder endpoint identifier bound into the `pqc-tunnel` Varlink prologue.
pub const VARLINK_PQC_RESPONDER_ID: &str = "varlinkd";
const REMOTE_CONNECT_TIMEOUT_MS: u64 = 15_000;
const MAX_BEARER_JWT_FILE_BYTES: usize = 16 * 1024 + 64;

pub const USAGE: &str = "\
Usage: varlinkctl COMMAND [OPTIONS]

Inspect, validate, project to OpenAPI 3.1.0, and call local or remote Varlink IPC services.

Address forms (<ADDRESS>):
  unix:/run/systemd/io.systemd.<Name>
  /run/systemd/io.systemd.<Name>
  io.systemd.<Name>
  tls://<host>:<port>          Wave F os_strict TLS 1.3 via /run/netd.sock
  pqc-tunnel://<host>:<port>   Pure-PQC Stream E2EE (ML-KEM-1024 + ML-DSA-87 + AES-256-GCM)

Commands:
  validate-idl --builtin | <FILE...> [--json[=pretty|short|off]]
      Parse and validate built-in or file-based .varlink IDL definitions.
  info <ADDRESS> [--json[=pretty|short|off]]
      Query org.varlink.service.GetInfo on <ADDRESS>.
  list-interfaces <ADDRESS> [--json[=pretty|short|off]]
      List interfaces exported on <ADDRESS>.
  list-methods <ADDRESS> [INTERFACE] [--json[=pretty|short|off]]
      List fully-qualified methods exported by [INTERFACE] (or all interfaces) on <ADDRESS>.
  introspect <ADDRESS> [INTERFACE] [--openapi] [--json[=pretty|short|off]]
      Print .varlink IDL description(s) or OpenAPI 3.1.0 JSON (--openapi) from <ADDRESS>.
  openapi [--builtin | <ADDRESS> [INTERFACE]] [--title=STR] [--version=STR]
      Emit deterministic OpenAPI 3.1.0 JSON for built-in or live Varlink interface(s).
  call <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON] [--more] [--oneway] [--json[=pretty|short]]
      Invoke <INTERFACE.METHOD> on <ADDRESS> with optional JSON object parameters (default {}).

Options:
  --json[=pretty|short|off]  control JSON output formatting
  --openapi                  emit OpenAPI 3.1.0 JSON (introspect)
  --builtin                  target embedded built-in Varlink IDLs (validate-idl, openapi)
  --more                     request streaming multi-reply frames (call)
  --oneway                   fire-and-forget call without awaiting reply (call)
  --title=STR                OpenAPI info.title override (openapi, introspect --openapi)
  --version=STR              OpenAPI info.version override (openapi, introspect --openapi)
  --bearer-jwt JWT           RFC 9964 ML-DSA-87 Service Account JWT for remote calls (_auth)
  --bearer-jwt-file PATH     read bearer JWT from regular file (mutually exclusive with --bearer-jwt)
  --org-id ORG_ID            target organization scope (org:<slug>) attached to _auth
  --target-host HOST         target host identifier attached to _auth
  --peer-pk B64_OR_HEX       pinned ML-DSA-87 peer public key (base64/base64url) or 96-hex key_id (REQUIRED for pqc-tunnel://)
  --insecure-tofu            explicitly allow unauthenticated TOFU on pqc-tunnel:// (disables server key pinning)
  --channel-id ID            pqc-tunnel channel_id bound into handshake prologue (default: varlink-tcp)
  -h, --help                 display this help and exit";

/// Parsed local or remote Varlink transport address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VarlinkAddress {
    /// Local `AF_UNIX` filesystem socket path (`/run/systemd/...`).
    Unix(String),
    /// Remote TCP+TLS (`os_strict` TLS 1.3 via `/run/netd.sock` `TlsMode::On`).
    Tls { host: String, port: u16 },
    /// Remote `pqc-tunnel` Stream E2EE (`ML-KEM-1024 + ML-DSA-87 + AES-256-GCM`) over TCP.
    PqcTunnel { host: String, port: u16 },
}

impl VarlinkAddress {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Tls { .. } | Self::PqcTunnel { .. })
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::Unix(path) => path.clone(),
            Self::Tls { host, port } => format!("tls://{host}:{port}"),
            Self::PqcTunnel { host, port } => format!("pqc-tunnel://{host}:{port}"),
        }
    }
}

/// Client-side options for `pqc-tunnel://` Stream E2EE handshakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqcTunnelClientOptions {
    pub peer_auth: PeerAuth,
    pub channel_id: String,
}

impl Default for PqcTunnelClientOptions {
    fn default() -> Self {
        Self {
            peer_auth: PeerAuth::Tofu,
            channel_id: DEFAULT_VARLINK_PQC_CHANNEL_ID.to_owned(),
        }
    }
}

/// Build the canonical `pqc-tunnel` Stream prologue for remote Varlink sessions.
pub fn build_varlink_tunnel_prologue(channel_id: &str) -> Vec<u8> {
    build_prologue(
        VARLINK_PQC_PROLOGUE_KIND,
        channel_id,
        b"",
        VARLINK_PQC_INITIATOR_ID,
        VARLINK_PQC_RESPONDER_ID,
    )
}

fn parse_host_port(rest: &str, scheme: &str) -> Result<(String, u16), String> {
    if rest.is_empty()
        || rest.len() > 300
        || rest
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(format!(
            "invalid {scheme} Varlink address '{scheme}{rest}' (expected {scheme}<host>:<port>)"
        ));
    }
    let (host, port_str) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((ipv6, after_close)) = after_open.split_once("]:") else {
            return Err(format!(
                "invalid {scheme} IPv6 address '{scheme}{rest}' (expected {scheme}[<ipv6>]:<port>)"
            ));
        };
        (ipv6, after_close)
    } else {
        let Some((h, p)) = rest.rsplit_once(':') else {
            return Err(format!(
                "invalid {scheme} Varlink address '{scheme}{rest}' (missing :<port>)"
            ));
        };
        if h.contains(':') {
            return Err(format!(
                "invalid {scheme} Varlink address '{scheme}{rest}' (wrap IPv6 host in brackets)"
            ));
        }
        (h, p)
    };
    if host.is_empty() || host.len() > 253 {
        return Err(format!(
            "invalid {scheme} Varlink address '{scheme}{rest}' (empty or oversized host)"
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        format!("invalid {scheme} Varlink port '{port_str}' in '{scheme}{rest}'")
    })?;
    if port == 0 {
        return Err(format!(
            "invalid {scheme} Varlink port 0 in '{scheme}{rest}'"
        ));
    }
    Ok((host.to_owned(), port))
}

/// Normalize a local `<ADDRESS>` into a canonical `AF_UNIX` filesystem socket path.
///
/// Accepts `unix:/path`, bare `/path`, or short interface name `io.systemd.<Name>`.
pub fn normalize_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Varlink address must not be empty or contain NUL".to_owned());
    }
    let path = if let Some(stripped) = trimmed.strip_prefix("unix:") {
        if !stripped.starts_with('/') {
            return Err(format!(
                "invalid unix: Varlink address '{raw}' (expected absolute path after unix:)"
            ));
        }
        stripped.to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else if valid_interface_name(trimmed) {
        socket_path_for_interface(trimmed)
    } else {
        return Err(format!(
            "invalid Varlink address '{raw}' (expected unix:/path, /path, io.systemd.<Name>, tls://host:port, or pqc-tunnel://host:port)"
        ));
    };
    if path.split('/').any(|seg| seg == "..") {
        return Err(format!("invalid Varlink address '{raw}' (path traversal forbidden)"));
    }
    Ok(path)
}

/// Parse any local (`unix:/path`, `/path`, `io.systemd.<Name>`) or remote (`tls://<host>:<port>`,
/// `pqc-tunnel://<host>:<port>`) Varlink `<ADDRESS>`.
pub fn parse_address(raw: &str) -> Result<VarlinkAddress, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Varlink address must not be empty or contain NUL".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (host, port) = parse_host_port(rest, "tls://")?;
        Ok(VarlinkAddress::Tls { host, port })
    } else if let Some(rest) = trimmed.strip_prefix("pqc-tunnel://") {
        let (host, port) = parse_host_port(rest, "pqc-tunnel://")?;
        Ok(VarlinkAddress::PqcTunnel { host, port })
    } else {
        normalize_address(trimmed).map(VarlinkAddress::Unix)
    }
}

/// Abstract Varlink client transport so `varlinkctl` works over live `AF_UNIX`, `tls://`, and
/// `pqc-tunnel://` transports on both WASI and native Unix, AND in unit tests with an in-process hub.
pub trait VarlinkTransport {
    fn exchange(
        &mut self,
        socket_path: &str,
        call: &VarlinkCall,
    ) -> Result<Vec<VarlinkResponse>, String>;

    fn exchange_address(
        &mut self,
        address: &VarlinkAddress,
        call: &VarlinkCall,
        tunnel_opts: &PqcTunnelClientOptions,
    ) -> Result<Vec<VarlinkResponse>, String> {
        let _ = tunnel_opts;
        match address {
            VarlinkAddress::Unix(path) => self.exchange(path, call),
            VarlinkAddress::Tls { host, port } => Err(format!(
                "tls://{host}:{port} remote transport unsupported by this transport backend"
            )),
            VarlinkAddress::PqcTunnel { host, port } => Err(format!(
                "pqc-tunnel://{host}:{port} remote transport unsupported by this transport backend"
            )),
        }
    }
}

struct NetStreamIo(NetStream);

impl Read for NetStreamIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Ok(n) => return Ok(n),
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(errno) => return Err(io::Error::other(errno.text())),
            }
        }
    }
}

impl Write for NetStreamIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match self.0.write(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "netd stream closed during write",
                    ));
                }
                Ok(n) => return Ok(n),
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(errno) => return Err(io::Error::other(errno.text())),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn exchange_nul_varlink_stream<S: Read + Write>(
    stream: &mut S,
    label: &str,
    call: &VarlinkCall,
) -> Result<Vec<VarlinkResponse>, String> {
    call.validate().map_err(|e| e.to_string())?;
    let frame = encode_frame(call).map_err(|e| format!("encode call: {e}"))?;
    stream
        .write_all(&frame)
        .map_err(|e| format!("write {label}: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush {label}: {e}"))?;
    if call.oneway {
        return Ok(Vec::new());
    }

    let mut responses = Vec::new();
    let mut read_buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let raw_frames = drain_wire_frames(&mut read_buf)
            .map_err(|e| format!("decode response framing from {label}: {e}"))?;
        for raw in raw_frames {
            let resp = decode_response_frame(&raw)
                .map_err(|e| format!("decode response from {label}: {e}"))?;
            let done = match &resp {
                VarlinkResponse::Reply(r) => !r.continues,
                VarlinkResponse::Error(_) => true,
            };
            responses.push(resp);
            if done {
                return Ok(responses);
            }
        }

        match stream.read(&mut tmp) {
            Ok(0) => {
                if responses.is_empty() {
                    return Err(format!("unexpected EOF from {label}"));
                }
                return Ok(responses);
            }
            Ok(n) => {
                read_buf.extend_from_slice(&tmp[..n]);
                if read_buf.len() > MAX_VARLINK_FRAME_BYTES {
                    return Err(format!("oversized response frame from {label}"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read {label}: {e}")),
        }
    }
}

fn write_pqc_record<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    let len = u32::try_from(payload.len())
        .map_err(|_| "pqc-tunnel wire record exceeds u32 length".to_owned())?;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|e| format!("write pqc-tunnel record length: {e}"))?;
    writer
        .write_all(payload)
        .map_err(|e| format!("write pqc-tunnel record body: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("flush pqc-tunnel record: {e}"))?;
    Ok(())
}

fn read_pqc_record<R: Read>(
    reader: &mut R,
    min_len: usize,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match reader.read(&mut len_buf[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err("unexpected EOF in pqc-tunnel record header".to_owned()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read pqc-tunnel record header: {e}")),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len < min_len || len > max_len {
        return Err(format!(
            "pqc-tunnel record length {len} outside permitted bounds [{min_len}, {max_len}]"
        ));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| format!("read pqc-tunnel record body ({len} bytes): {e}"))?;
    Ok(Some(payload))
}

/// Run a full `pqc-tunnel` Stream E2EE (`TunnelInitiator::start/finish` +
/// `build_prologue("varlink", ...)` + `seal_with_client_finished` / `open`) exchange carrying a
/// NUL-delimited [`VarlinkCall`] (with `_auth`) and reading authenticated [`VarlinkResponse`]s.
pub fn exchange_pqc_tunnel_stream<S: Read + Write>(
    stream: &mut S,
    label: &str,
    call: &VarlinkCall,
    opts: &PqcTunnelClientOptions,
) -> Result<Vec<VarlinkResponse>, String> {
    call.validate().map_err(|e| e.to_string())?;
    let wire_call = encode_frame(call).map_err(|e| format!("encode call: {e}"))?;
    if wire_call.len() > MAX_FRAME_PLAINTEXT_LEN {
        return Err(format!(
            "encoded Varlink call ({} bytes) exceeds pqc-tunnel frame ceiling ({MAX_FRAME_PLAINTEXT_LEN} bytes)",
            wire_call.len()
        ));
    }

    let local_identity = IdentityKeypair::generate()
        .map_err(|e| format!("generate ephemeral ML-DSA-87 identity for {label}: {e}"))?;
    let prologue = build_varlink_tunnel_prologue(&opts.channel_id);
    let cfg = TunnelConfig {
        prologue,
        mode: FramingMode::Stream,
        peer_auth: opts.peer_auth.clone(),
        include_local_pk: true,
        psk: None,
    };
    let (initiator, client_hello) = TunnelInitiator::start(&local_identity, cfg)
        .map_err(|e| format!("start pqc-tunnel handshake with {label}: {e}"))?;

    write_pqc_record(stream, &client_hello)
        .map_err(|e| format!("{label}: send ClientHello: {e}"))?;

    let server_hello = read_pqc_record(stream, SERVER_HELLO_MIN_LEN, SERVER_HELLO_MAX_LEN)
        .map_err(|e| format!("{label}: read ServerHello: {e}"))?
        .ok_or_else(|| format!("{label}: peer closed before pqc-tunnel ServerHello"))?;

    let (mut session, _client_finished) = initiator
        .finish(&server_hello)
        .map_err(|e| format!("{label}: pqc-tunnel handshake verification failed: {e}"))?;

    // Piggyback Flight 3 (`ClientFinished`) onto the first encrypted Varlink call frame so the
    // responder verifies ClientFinished in constant time before decrypting the call.
    let encrypted_call = match session.seal_with_client_finished(&wire_call) {
        Ok(ct) => ct,
        Err(e) => {
            session.close();
            return Err(format!("{label}: pqc-tunnel seal failed: {e}"));
        }
    };
    if let Err(e) = write_pqc_record(stream, &encrypted_call) {
        session.close();
        return Err(format!("{label}: send encrypted Varlink call: {e}"));
    }

    if call.oneway {
        session.close();
        return Ok(Vec::new());
    }

    let max_frame_wire = MAX_FRAME_PLAINTEXT_LEN + FRAME_OVERHEAD;
    let mut responses = Vec::new();
    let mut read_buf = Vec::new();
    let result = 'recv: loop {
        let Some(cipher_frame) = (match read_pqc_record(stream, FRAME_OVERHEAD, max_frame_wire) {
            Ok(opt) => opt,
            Err(e) => break 'recv Err(format!("{label}: read encrypted Varlink response: {e}")),
        }) else {
            if responses.is_empty() {
                break 'recv Err(format!(
                    "{label}: unexpected EOF awaiting encrypted Varlink response"
                ));
            }
            break 'recv Ok(responses);
        };

        let opened = match session.open(&cipher_frame) {
            Ok(frame) => frame,
            Err(e) => {
                break 'recv Err(format!(
                    "{label}: pqc-tunnel response decryption/authentication failed: {e}"
                ));
            }
        };

        match opened {
            ReceivedFrame::Data(plaintext) => {
                read_buf.extend_from_slice(&plaintext);
                if read_buf.len() > MAX_VARLINK_FRAME_BYTES {
                    break 'recv Err(format!("oversized Varlink response frame from {label}"));
                }
                let raw_frames = match drain_wire_frames(&mut read_buf) {
                    Ok(frames) => frames,
                    Err(e) => {
                        break 'recv Err(format!(
                            "decode Varlink response framing from {label}: {e}"
                        ));
                    }
                };
                for raw in raw_frames {
                    let resp = match decode_response_frame(&raw) {
                        Ok(r) => r,
                        Err(e) => {
                            break 'recv Err(format!("decode Varlink response from {label}: {e}"));
                        }
                    };
                    let done = match &resp {
                        VarlinkResponse::Reply(r) => !r.continues,
                        VarlinkResponse::Error(_) => true,
                    };
                    responses.push(resp);
                    if done {
                        session.close();
                        return Ok(responses);
                    }
                }
            }
            ReceivedFrame::RekeyResponse { response_frame, .. } => {
                if let Err(e) = write_pqc_record(stream, &response_frame) {
                    break 'recv Err(format!("{label}: send pqc-tunnel RekeyResp: {e}"));
                }
            }
            ReceivedFrame::RekeyCompleted { .. } | ReceivedFrame::RekeyIgnored => {}
        }
    };

    session.close();
    result
}

/// Live local (`AF_UNIX`) + remote (`tls://` & `pqc-tunnel://`) Varlink client transport.
pub struct OsUnixVarlinkTransport;

impl VarlinkTransport for OsUnixVarlinkTransport {
    fn exchange(
        &mut self,
        socket_path: &str,
        call: &VarlinkCall,
    ) -> Result<Vec<VarlinkResponse>, String> {
        call.validate().map_err(|e| e.to_string())?;
        let frame = encode_frame(call).map_err(|e| format!("encode call: {e}"))?;

        #[cfg(target_os = "wasi")]
        {
            use os_posix::socket::{MSG_NOSIGNAL, UnixStream};

            let stream = UnixStream::connect(socket_path).map_err(|errno| {
                format!("connect {socket_path}: {}", errno.text())
            })?;
            let mut written = 0usize;
            while written < frame.len() {
                match stream.send(&frame[written..], MSG_NOSIGNAL) {
                    Ok(0) => return Err(format!("connection closed while sending to {socket_path}")),
                    Ok(n) => written += n,
                    Err(Errno::EINTR) => continue,
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(errno) => return Err(format!("send {socket_path}: {}", errno.text())),
                }
            }
            if call.oneway {
                return Ok(Vec::new());
            }

            let mut responses = Vec::new();
            let mut read_buf = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                let raw_frames = drain_wire_frames(&mut read_buf)
                    .map_err(|e| format!("decode response framing from {socket_path}: {e}"))?;
                for raw in raw_frames {
                    let resp = decode_response_frame(&raw)
                        .map_err(|e| format!("decode response from {socket_path}: {e}"))?;
                    let done = match &resp {
                        VarlinkResponse::Reply(r) => !r.continues,
                        VarlinkResponse::Error(_) => true,
                    };
                    responses.push(resp);
                    if done {
                        return Ok(responses);
                    }
                }

                match stream.recv(&mut tmp, 0) {
                    Ok(0) => {
                        if responses.is_empty() {
                            return Err(format!("unexpected EOF from {socket_path}"));
                        }
                        return Ok(responses);
                    }
                    Ok(n) => {
                        read_buf.extend_from_slice(&tmp[..n]);
                        if read_buf.len() > MAX_VARLINK_FRAME_BYTES {
                            return Err(format!("oversized response frame from {socket_path}"));
                        }
                    }
                    Err(Errno::EINTR) => continue,
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(errno) => return Err(format!("recv {socket_path}: {}", errno.text())),
                }
            }
        }

        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use os_varlink::VarlinkFrameReader;
            use std::os::unix::net::UnixStream;

            let mut stream = UnixStream::connect(socket_path)
                .map_err(|e| format!("connect {socket_path}: {e}"))?;
            stream
                .write_all(&frame)
                .map_err(|e| format!("write {socket_path}: {e}"))?;
            stream
                .flush()
                .map_err(|e| format!("flush {socket_path}: {e}"))?;
            if call.oneway {
                return Ok(Vec::new());
            }

            let mut reader = VarlinkFrameReader::new(stream);
            let mut responses = Vec::new();
            loop {
                match reader
                    .read_response()
                    .map_err(|e| format!("read response from {socket_path}: {e}"))?
                {
                    Some(resp) => {
                        let done = match &resp {
                            VarlinkResponse::Reply(r) => !r.continues,
                            VarlinkResponse::Error(_) => true,
                        };
                        responses.push(resp);
                        if done {
                            return Ok(responses);
                        }
                    }
                    None => {
                        if responses.is_empty() {
                            return Err(format!("unexpected EOF from {socket_path}"));
                        }
                        return Ok(responses);
                    }
                }
            }
        }

        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = (socket_path, frame);
            Err("AF_UNIX Varlink transport is unsupported on this target".to_owned())
        }
    }

    fn exchange_address(
        &mut self,
        address: &VarlinkAddress,
        call: &VarlinkCall,
        tunnel_opts: &PqcTunnelClientOptions,
    ) -> Result<Vec<VarlinkResponse>, String> {
        match address {
            VarlinkAddress::Unix(path) => self.exchange(path, call),
            VarlinkAddress::Tls { host, port } => {
                let label = address.display_label();
                let net_stream = NetStream::connect_raw(
                    host,
                    *port,
                    TlsMode::On,
                    Some(REMOTE_CONNECT_TIMEOUT_MS),
                )
                .map_err(|e| format!("connect {label} (os_strict TLS 1.3 via netd): {e}"))?;
                let mut io_stream = NetStreamIo(net_stream);
                exchange_nul_varlink_stream(&mut io_stream, &label, call)
            }
            VarlinkAddress::PqcTunnel { host, port } => {
                let label = address.display_label();
                #[cfg(target_os = "wasi")]
                {
                    let net_stream = NetStream::connect_raw(
                        host,
                        *port,
                        TlsMode::Off,
                        Some(REMOTE_CONNECT_TIMEOUT_MS),
                    )
                    .map_err(|e| format!("connect {label} via netd: {e}"))?;
                    let mut io_stream = NetStreamIo(net_stream);
                    exchange_pqc_tunnel_stream(&mut io_stream, &label, call, tunnel_opts)
                }
                #[cfg(not(target_os = "wasi"))]
                {
                    use std::net::TcpStream;
                    use std::time::Duration;

                    let mut stream = TcpStream::connect((host.as_str(), *port))
                        .map_err(|e| format!("connect {label}: {e}"))?;
                    let timeout = Duration::from_millis(REMOTE_CONNECT_TIMEOUT_MS);
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(timeout));
                    exchange_pqc_tunnel_stream(&mut stream, &label, call, tunnel_opts)
                }
            }
        }
    }
}

fn format_varlink_error(err: &VarlinkError) -> String {
    let params_json = serde_json::to_string(&err.parameters).unwrap_or_else(|_| "{}".to_owned());
    format!("varlinkctl: {}: {params_json}", err.error)
}

fn format_json(val: &Value, mode: JsonMode) -> String {
    match mode {
        JsonMode::Short => serde_json::to_string(val).unwrap_or_default(),
        JsonMode::Pretty | JsonMode::Off => serde_json::to_string_pretty(val).unwrap_or_default(),
    }
}

fn parse_json_mode(raw: &str) -> Result<JsonMode, String> {
    match raw {
        "pretty" => Ok(JsonMode::Pretty),
        "short" => Ok(JsonMode::Short),
        "off" => Ok(JsonMode::Off),
        other => Err(format!(
            "invalid --json mode '{other}' (expected pretty|short|off)"
        )),
    }
}

fn take_val(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_owned());
    }
    let Some(next) = args.get(*idx + 1) else {
        return Err(format!("option '{flag}' requires a value"));
    };
    *idx += 1;
    Ok(next.clone())
}

#[derive(Default)]
struct CliFlags {
    json: Option<JsonMode>,
    openapi: bool,
    builtin: bool,
    more: bool,
    oneway: bool,
    title: Option<String>,
    version: Option<String>,
    bearer_jwt: Option<Zeroizing<String>>,
    bearer_jwt_file: Option<String>,
    org_id: Option<String>,
    target_host: Option<String>,
    peer_pk: Option<String>,
    insecure_tofu: bool,
    channel_id: Option<String>,
    help: bool,
}

fn split_subcommand_and_flags(args: &[String]) -> Result<(Option<String>, Vec<String>, CliFlags), String> {
    let mut flags = CliFlags::default();
    let mut command: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    let mut after_ddash = false;

    while i < args.len() {
        let arg = args[i].as_str();
        if after_ddash {
            if command.is_none() {
                command = Some(args[i].clone());
            } else {
                pos.push(args[i].clone());
            }
            i += 1;
            continue;
        }
        if arg == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => {
                flags.help = true;
                return Ok((command, pos, flags));
            }
            "--json" => {
                flags.json = Some(parse_json_mode(inline.unwrap_or("pretty"))?);
            }
            "--openapi" => {
                flags.openapi = true;
            }
            "--builtin" => {
                flags.builtin = true;
            }
            "--more" => {
                flags.more = true;
            }
            "--oneway" => {
                flags.oneway = true;
            }
            "--title" => {
                flags.title = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--version" => {
                flags.version = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--bearer-jwt" => {
                flags.bearer_jwt = Some(Zeroizing::new(take_val(args, &mut i, inline, flag)?));
            }
            "--bearer-jwt-file" => {
                flags.bearer_jwt_file = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--org-id" => {
                flags.org_id = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--target-host" => {
                flags.target_host = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--peer-pk" => {
                flags.peer_pk = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--insecure-tofu" => {
                flags.insecure_tofu = true;
            }
            "--channel-id" => {
                flags.channel_id = Some(take_val(args, &mut i, inline, flag)?);
            }
            other if other.starts_with('-') => {
                return Err(format!("unsupported option '{other}'"));
            }
            _ => {
                if command.is_none() {
                    command = Some(args[i].clone());
                } else {
                    pos.push(args[i].clone());
                }
            }
        }
        i += 1;
    }

    Ok((command, pos, flags))
}

struct ResolvedRemoteEndpoint {
    address: VarlinkAddress,
    auth: Option<RemoteAuthEnvelope>,
    tunnel_opts: PqcTunnelClientOptions,
}

fn read_bearer_jwt_file(path: &str) -> Result<Zeroizing<String>, String> {
    let p = Path::new(path);
    let meta = fs::metadata(p).map_err(|e| format!("stat --bearer-jwt-file '{path}': {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("--bearer-jwt-file '{path}' must be a regular file"));
    }
    if meta.len() > MAX_BEARER_JWT_FILE_BYTES as u64 {
        return Err(format!(
            "--bearer-jwt-file '{path}' exceeds maximum size ({MAX_BEARER_JWT_FILE_BYTES} bytes)"
        ));
    }
    let raw = Zeroizing::new(
        fs::read_to_string(p).map_err(|e| format!("read --bearer-jwt-file '{path}': {e}"))?,
    );
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(format!("--bearer-jwt-file '{path}' is empty"));
    }
    Ok(Zeroizing::new(trimmed))
}

fn parse_peer_pk_auth(raw: &str) -> Result<PeerAuth, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--peer-pk must not be empty".to_owned());
    }
    if trimmed.len() == 96
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        let kid = parse_key_id_hex(trimmed)
            .map_err(|e| format!("invalid --peer-pk SHA-384 key_id hex: {e}"))?;
        return Ok(PeerAuth::PinnedKeyId(kid));
    }
    let decoded = BASE64_STD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|e| format!("invalid --peer-pk base64/hex encoding: {e}"))?;
    if decoded.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(format!(
            "invalid --peer-pk decoded length {} (expected {ML_DSA_87_PUBLIC_KEY_LEN}-byte ML-DSA-87 public key or 96-hex key_id)",
            decoded.len()
        ));
    }
    Ok(PeerAuth::PinnedPublicKey(decoded))
}

fn resolve_endpoint(raw_address: &str, flags: &CliFlags) -> Result<ResolvedRemoteEndpoint, String> {
    let address = parse_address(raw_address)?;
    if flags.bearer_jwt.is_some() && flags.bearer_jwt_file.is_some() {
        return Err("--bearer-jwt and --bearer-jwt-file are mutually exclusive".to_owned());
    }
    let jwt_opt: Option<Zeroizing<String>> = match (&flags.bearer_jwt, &flags.bearer_jwt_file) {
        (Some(inline), None) => Some(inline.clone()),
        (None, Some(path)) => Some(read_bearer_jwt_file(path)?),
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!(),
    };
    let auth = match jwt_opt {
        Some(jwt) => {
            let env = RemoteAuthEnvelope {
                bearer_jwt: jwt.as_str().to_owned(),
                org_id: flags.org_id.clone(),
                target_host: flags.target_host.clone(),
            };
            env.validate().map_err(|e| e.to_string())?;
            Some(env)
        }
        None => {
            if flags.org_id.is_some() || flags.target_host.is_some() {
                return Err(
                    "--org-id and --target-host require --bearer-jwt or --bearer-jwt-file"
                        .to_owned(),
                );
            }
            if address.is_remote() {
                return Err(format!(
                    "remote Varlink address '{}' requires --bearer-jwt or --bearer-jwt-file",
                    address.display_label()
                ));
            }
            None
        }
    };

    if flags.peer_pk.is_some() && flags.insecure_tofu {
        return Err("--peer-pk and --insecure-tofu are mutually exclusive".to_owned());
    }
    let peer_auth = match (&address, flags.peer_pk.as_deref()) {
        (_, Some(raw)) => parse_peer_pk_auth(raw)?,
        (VarlinkAddress::PqcTunnel { .. }, None) => {
            if flags.insecure_tofu {
                PeerAuth::Tofu
            } else {
                return Err(format!(
                    "pqc-tunnel address '{}' requires --peer-pk <b64-or-hex> to pin responder ML-DSA-87 identity before transmitting Bearer JWTs (pass --insecure-tofu only to explicitly opt into unauthenticated TOFU)",
                    address.display_label()
                ));
            }
        }
        (_, None) => PeerAuth::Tofu,
    };
    let channel_id = match flags.channel_id.as_deref() {
        Some(ch) => {
            if ch.is_empty()
                || ch.len() > 256
                || ch.contains('\0')
                || ch.chars().any(char::is_control)
            {
                return Err("invalid --channel-id (must be non-empty, <= 256 bytes, no control chars)".to_owned());
            }
            ch.to_owned()
        }
        None => DEFAULT_VARLINK_PQC_CHANNEL_ID.to_owned(),
    };

    Ok(ResolvedRemoteEndpoint {
        address,
        auth,
        tunnel_opts: PqcTunnelClientOptions {
            peer_auth,
            channel_id,
        },
    })
}

fn prepare_outbound_call(
    mut call: VarlinkCall,
    auth: Option<&RemoteAuthEnvelope>,
) -> Result<VarlinkCall, (String, i32)> {
    if let Some(env) = auth {
        if call
            .parameters
            .as_object()
            .is_some_and(|obj| obj.contains_key(REMOTE_AUTH_PARAM_KEY))
        {
            return Err((
                "varlinkctl: cannot supply both _auth inside PARAMETERS_JSON and --bearer-jwt"
                    .to_owned(),
                2,
            ));
        }
        attach_remote_auth(&mut call, env.clone())
            .map_err(|e| (format!("varlinkctl: {e}"), 2))?;
    }
    Ok(call)
}

fn call_single(
    transport: &mut dyn VarlinkTransport,
    endpoint: &ResolvedRemoteEndpoint,
    call: VarlinkCall,
) -> Result<Value, (String, i32)> {
    let outbound = prepare_outbound_call(call, endpoint.auth.as_ref())?;
    let responses = transport
        .exchange_address(&endpoint.address, &outbound, &endpoint.tunnel_opts)
        .map_err(|e| (format!("varlinkctl: {e}"), 1))?;
    let Some(first) = responses.into_iter().next() else {
        return Err(("varlinkctl: empty reply from Varlink server".to_owned(), 1));
    };
    match first {
        VarlinkResponse::Reply(reply) => Ok(reply.parameters),
        VarlinkResponse::Error(err) => Err((format_varlink_error(&err), 1)),
    }
}

fn fetch_service_interfaces(
    transport: &mut dyn VarlinkTransport,
    endpoint: &ResolvedRemoteEndpoint,
) -> Result<(Value, Vec<String>), (String, i32)> {
    let info = call_single(
        transport,
        endpoint,
        VarlinkCall::empty("org.varlink.service.GetInfo"),
    )?;
    let ifaces: Vec<String> = info["interfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    Ok((info, ifaces))
}

struct FetchedInterfaceDesc {
    name: String,
    raw: String,
    def: InterfaceDef,
}

fn fetch_interface_descriptions(
    transport: &mut dyn VarlinkTransport,
    endpoint: &ResolvedRemoteEndpoint,
    explicit_iface: Option<&str>,
) -> Result<Vec<FetchedInterfaceDesc>, (String, i32)> {
    let target_ifaces = match explicit_iface {
        Some(iface) => vec![iface.to_owned()],
        None => {
            let (_info, mut ifaces) = fetch_service_interfaces(transport, endpoint)?;
            ifaces.sort();
            ifaces
        }
    };

    let mut out = Vec::with_capacity(target_ifaces.len());
    for iface in target_ifaces {
        let params = call_single(
            transport,
            endpoint,
            VarlinkCall::new(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": iface }),
            ),
        )?;
        let Some(desc) = params.get("description").and_then(Value::as_str) else {
            return Err((
                format!("varlinkctl: GetInterfaceDescription({iface}) returned missing description"),
                1,
            ));
        };
        let parsed = parse_idl(desc).map_err(|e| {
            (
                format!("varlinkctl: failed to parse IDL for '{iface}': {e}"),
                1,
            )
        })?;
        out.push(FetchedInterfaceDesc {
            name: iface,
            raw: desc.to_owned(),
            def: parsed,
        });
    }
    Ok(out)
}

fn run_validate_idl(pos: &[String], flags: &CliFlags) -> (Option<String>, Option<String>, i32) {
    if !flags.builtin && pos.is_empty() {
        return (
            None,
            Some("varlinkctl validate-idl: pass --builtin or one or more <FILE...>".to_owned()),
            2,
        );
    }

    let mut entries: Vec<Value> = Vec::new();
    let mut text_lines: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut all_valid = true;

    if flags.builtin {
        let mut names = vec![ORG_VARLINK_SERVICE_INTERFACE];
        names.extend_from_slice(ALL_SYSTEMD_INTERFACES);
        for name in names {
            let src = builtin_idl_source(name).unwrap_or("");
            match parse_idl(src) {
                Ok(def) => {
                    text_lines.push(format!(
                        "OK    {} (methods={}, types={}, errors={})",
                        def.name,
                        def.methods.len(),
                        def.types.len(),
                        def.errors.len()
                    ));
                    entries.push(json!({
                        "source": format!("builtin:{name}"),
                        "interface": def.name,
                        "valid": true,
                        "methods": def.methods.len(),
                        "types": def.types.len(),
                        "errors": def.errors.len(),
                    }));
                }
                Err(e) => {
                    all_valid = false;
                    let msg = format!("builtin:{name}: {e}");
                    errors.push(msg.clone());
                    entries.push(json!({
                        "source": format!("builtin:{name}"),
                        "interface": name,
                        "valid": false,
                        "error": e.to_string(),
                    }));
                }
            }
        }
    }

    for file in pos {
        let path = Path::new(file);
        match fs::read_to_string(path) {
            Ok(src) => match parse_idl(&src) {
                Ok(def) => {
                    text_lines.push(format!(
                        "OK    {} ({}: methods={}, types={}, errors={})",
                        def.name,
                        file,
                        def.methods.len(),
                        def.types.len(),
                        def.errors.len()
                    ));
                    entries.push(json!({
                        "source": file,
                        "interface": def.name,
                        "valid": true,
                        "methods": def.methods.len(),
                        "types": def.types.len(),
                        "errors": def.errors.len(),
                    }));
                }
                Err(e) => {
                    all_valid = false;
                    let msg = format!("{file}: {e}");
                    errors.push(msg);
                    entries.push(json!({
                        "source": file,
                        "interface": null,
                        "valid": false,
                        "error": e.to_string(),
                    }));
                }
            },
            Err(e) => {
                all_valid = false;
                let msg = format!("read {file}: {e}");
                errors.push(msg.clone());
                entries.push(json!({
                    "source": file,
                    "interface": null,
                    "valid": false,
                    "error": msg,
                }));
            }
        }
    }

    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    let code = if all_valid { 0 } else { 1 };
    if json_mode != JsonMode::Off {
        let doc = json!({
            "valid": all_valid,
            "interfaces": entries,
        });
        let err = if all_valid {
            None
        } else {
            Some(format!("varlinkctl validate-idl: {}", errors.join("; ")))
        };
        (Some(format_json(&doc, json_mode)), err, code)
    } else if all_valid {
        (Some(text_lines.join("\n")), None, 0)
    } else {
        (
            (!text_lines.is_empty()).then(|| text_lines.join("\n")),
            Some(format!("varlinkctl validate-idl: {}", errors.join("; "))),
            1,
        )
    }
}

fn run_info(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.len() != 1 {
        return (
            None,
            Some("varlinkctl info: expected exactly one <ADDRESS>".to_owned()),
            2,
        );
    }
    let endpoint = match resolve_endpoint(&pos[0], flags) {
        Ok(ep) => ep,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let (info, ifaces) = match fetch_service_interfaces(transport, &endpoint) {
        Ok(v) => v,
        Err((e, code)) => return (None, Some(e), code),
    };
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        (Some(format_json(&info, json_mode)), None, 0)
    } else {
        let out = format!(
            "Vendor:     {}\nProduct:    {}\nVersion:    {}\nURL:        {}\nInterfaces:\n{}",
            info["vendor"].as_str().unwrap_or(""),
            info["product"].as_str().unwrap_or(""),
            info["version"].as_str().unwrap_or(""),
            info["url"].as_str().unwrap_or(""),
            ifaces
                .iter()
                .map(|i| format!("  {i}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        (Some(out), None, 0)
    }
}

fn run_list_interfaces(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.len() != 1 {
        return (
            None,
            Some("varlinkctl list-interfaces: expected exactly one <ADDRESS>".to_owned()),
            2,
        );
    }
    let endpoint = match resolve_endpoint(&pos[0], flags) {
        Ok(ep) => ep,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let (_info, ifaces) = match fetch_service_interfaces(transport, &endpoint) {
        Ok(v) => v,
        Err((e, code)) => return (None, Some(e), code),
    };
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        (
            Some(format_json(&json!({ "interfaces": ifaces }), json_mode)),
            None,
            0,
        )
    } else {
        (Some(ifaces.join("\n")), None, 0)
    }
}

fn run_list_methods(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.is_empty() || pos.len() > 2 {
        return (
            None,
            Some("varlinkctl list-methods: expected <ADDRESS> [INTERFACE]".to_owned()),
            2,
        );
    }
    let endpoint = match resolve_endpoint(&pos[0], flags) {
        Ok(ep) => ep,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let descs = match fetch_interface_descriptions(transport, &endpoint, pos.get(1).map(String::as_str)) {
        Ok(d) => d,
        Err((e, code)) => return (None, Some(e), code),
    };
    let mut methods: Vec<String> = Vec::new();
    for item in &descs {
        for m in &item.def.methods {
            methods.push(format!("{}.{}", item.name, m.name));
        }
    }
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        (
            Some(format_json(&json!({ "methods": methods }), json_mode)),
            None,
            0,
        )
    } else {
        (Some(methods.join("\n")), None, 0)
    }
}

fn run_introspect(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.is_empty() || pos.len() > 2 {
        return (
            None,
            Some("varlinkctl introspect: expected <ADDRESS> [INTERFACE]".to_owned()),
            2,
        );
    }
    let endpoint = match resolve_endpoint(&pos[0], flags) {
        Ok(ep) => ep,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let descs = match fetch_interface_descriptions(transport, &endpoint, pos.get(1).map(String::as_str)) {
        Ok(d) => d,
        Err((e, code)) => return (None, Some(e), code),
    };
    if flags.openapi {
        let refs: Vec<&InterfaceDef> = descs.iter().map(|d| &d.def).collect();
        let title = flags.title.as_deref().unwrap_or(DEFAULT_OPENAPI_TITLE);
        let version = flags.version.as_deref().unwrap_or(DEFAULT_OPENAPI_VERSION);
        let doc = generate_openapi_3_1(&refs, title, version);
        let mode = flags.json.unwrap_or(JsonMode::Pretty);
        return (Some(format_json(&doc, mode)), None, 0);
    }
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        let items: Vec<Value> = descs
            .iter()
            .map(|d| {
                json!({
                    "interface": d.name,
                    "description": d.raw,
                    "methods": d.def.methods.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
                    "types": d.def.types.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
                    "errors": d.def.errors.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
                })
            })
            .collect();
        (
            Some(format_json(&json!({ "interfaces": items }), json_mode)),
            None,
            0,
        )
    } else {
        let joined = descs
            .iter()
            .map(|d| d.raw.trim_end())
            .collect::<Vec<_>>()
            .join("\n\n");
        (Some(joined), None, 0)
    }
}

fn run_openapi(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    let title = flags.title.as_deref().unwrap_or(DEFAULT_OPENAPI_TITLE);
    let version = flags.version.as_deref().unwrap_or(DEFAULT_OPENAPI_VERSION);
    let mode = flags.json.unwrap_or(JsonMode::Pretty);

    let defs: Vec<InterfaceDef> = if flags.builtin || pos.is_empty() {
        if let Some(iface) = pos.first() {
            match parse_builtin_interface(iface) {
                Some(def) => vec![def],
                None => {
                    return (
                        None,
                        Some(format!(
                            "varlinkctl openapi: unknown built-in interface '{iface}'"
                        )),
                        1,
                    );
                }
            }
        } else {
            all_builtin_interfaces()
        }
    } else {
        if pos.len() > 2 {
            return (
                None,
                Some("varlinkctl openapi: expected [--builtin [INTERFACE] | <ADDRESS> [INTERFACE]]".to_owned()),
                2,
            );
        }
        let endpoint = match resolve_endpoint(&pos[0], flags) {
            Ok(ep) => ep,
            Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
        };
        let descs = match fetch_interface_descriptions(transport, &endpoint, pos.get(1).map(String::as_str)) {
            Ok(d) => d,
            Err((e, code)) => return (None, Some(e), code),
        };
        descs.into_iter().map(|d| d.def).collect()
    };

    let refs: Vec<&InterfaceDef> = defs.iter().collect();
    let doc = generate_openapi_3_1(&refs, title, version);
    (Some(format_json(&doc, mode)), None, 0)
}

fn run_call(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.len() < 2 || pos.len() > 3 {
        return (
            None,
            Some("varlinkctl call: expected <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON]".to_owned()),
            2,
        );
    }
    if flags.oneway && flags.more {
        return (
            None,
            Some("varlinkctl call: --oneway and --more are mutually exclusive".to_owned()),
            2,
        );
    }
    let endpoint = match resolve_endpoint(&pos[0], flags) {
        Ok(ep) => ep,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let method = &pos[1];
    if split_qualified_method(method).is_none() {
        return (
            None,
            Some(format!(
                "varlinkctl call: invalid fully-qualified method '{method}' (expected <interface>.<Method>)"
            )),
            2,
        );
    }
    let parameters: Value = match pos.get(2) {
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                return (
                    None,
                    Some("varlinkctl call: PARAMETERS_JSON must be a JSON object".to_owned()),
                    2,
                );
            }
            Err(e) => {
                return (
                    None,
                    Some(format!("varlinkctl call: invalid PARAMETERS_JSON: {e}")),
                    2,
                );
            }
        },
        None => json!({}),
    };

    let call = match prepare_outbound_call(
        VarlinkCall {
            method: method.clone(),
            parameters,
            more: flags.more,
            oneway: flags.oneway,
            upgrade: false,
        },
        endpoint.auth.as_ref(),
    ) {
        Ok(c) => c,
        Err((msg, code)) => return (None, Some(msg), code),
    };
    let responses = match transport.exchange_address(&endpoint.address, &call, &endpoint.tunnel_opts) {
        Ok(r) => r,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 1),
    };
    if flags.oneway {
        return (None, None, 0);
    }
    let mode = flags.json.unwrap_or(JsonMode::Pretty);
    let mut rendered = Vec::new();
    for resp in responses {
        match resp {
            VarlinkResponse::Reply(reply) => {
                rendered.push(format_json(&reply.parameters, mode));
            }
            VarlinkResponse::Error(err) => {
                let partial = (!rendered.is_empty()).then(|| rendered.join("\n"));
                return (partial, Some(format_varlink_error(&err)), 1);
            }
        }
    }
    (Some(rendered.join("\n")), None, 0)
}

pub fn run_with(
    args: &[String],
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    let (cmd_opt, pos, flags) = match split_subcommand_and_flags(args) {
        Ok(v) => v,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    if flags.help {
        return (Some(USAGE.to_owned()), None, 0);
    }
    let Some(cmd) = cmd_opt else {
        return (
            None,
            Some(format!("varlinkctl: missing subcommand\n{USAGE}")),
            2,
        );
    };
    match cmd.as_str() {
        "help" => (Some(USAGE.to_owned()), None, 0),
        "validate-idl" => run_validate_idl(&pos, &flags),
        "info" => run_info(&pos, &flags, transport),
        "list-interfaces" => run_list_interfaces(&pos, &flags, transport),
        "list-methods" => run_list_methods(&pos, &flags, transport),
        "introspect" => run_introspect(&pos, &flags, transport),
        "openapi" => run_openapi(&pos, &flags, transport),
        "call" => run_call(&pos, &flags, transport),
        other => (
            None,
            Some(format!(
                "varlinkctl: unknown subcommand '{other}' (expected validate-idl|info|list-interfaces|list-methods|introspect|openapi|call)"
            )),
            2,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut transport = OsUnixVarlinkTransport;
    let (out, err, code) = run_with(args, &mut transport);
    if let Some(msg) = out {
        println!("{msg}");
    }
    if let Some(msg) = err {
        eprintln!("{msg}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varlinkd::{VarlinkBackend, VarlinkDaemonHub};
    use abi::Errno;
    use abi::boot::BlsEntrySource;
    use abi::boot_ctl::{
        ActiveBootAttempt, BootAttemptStatus, BootBlessReq, BootBlessResp, BootFactoryResetReq,
        BootFactoryResetResp, BootSoftRebootCheckReq, BootSoftRebootCheckResp,
        BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, BootStatusResp,
        BootSyncSecurityStateReq, SecurityStateRecord,
    };
    use abi::ext_ctl::{
        ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp, ExtRefreshReq, ExtRefreshResp,
        ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp,
    };
    use abi::homed::{
        HomedActivateReq, HomedActivateResp, HomedCreateReq, HomedCreateResp, HomedDeactivateReq,
        HomedDeactivateResp, HomedInspectReq, HomedInspectResp, HomedListReq, HomedListResp,
        HomedRemoveReq, HomedRemoveResp,
    };
    use abi::tpm_ctl::{AttestationBackend as _, SoftwareVault, TpmEventLogResp, TpmStatusResp};
    use abi::volume::{RepartGrowReq, RepartGrowResp, RepartListResp};
    use os_varlink::{PeerCred, decode_response_frame, encode_frame};
    use std::io;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    struct StubBackend;

    impl VarlinkBackend for StubBackend {
        fn manager_send_control(
            &mut self,
            _request: Value,
        ) -> Result<crate::service::Reply, VarlinkError> {
            Ok(crate::service::Reply::Units { units: Vec::new() })
        }
        fn boot_status(&mut self) -> io::Result<BootStatusResp> {
            Ok(BootStatusResp {
                active_attempt: Some(ActiveBootAttempt {
                    attempt_id: 1,
                    qualified_id: "local:os-local.conf".into(),
                    source: BlsEntrySource::Local,
                    release_seq: Some(1),
                    uki_sha384: "a".repeat(96),
                    initrd_sha384: None,
                    started_at_sec: 1_700_000_000,
                    status: BootAttemptStatus::Good,
                    fallback_used: false,
                }),
                entries: Default::default(),
                soft_reboot_count: 0,
                factory_reset_pending: false,
            })
        }
        fn boot_bless(&mut self, _req: &BootBlessReq) -> io::Result<BootBlessResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn boot_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(SecurityStateRecord::new())
        }
        fn boot_sync_security_state(
            &mut self,
            _req: &BootSyncSecurityStateReq,
        ) -> io::Result<SecurityStateRecord> {
            Ok(SecurityStateRecord::new())
        }
        fn boot_factory_reset(
            &mut self,
            _req: &BootFactoryResetReq,
        ) -> io::Result<BootFactoryResetResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn boot_soft_reboot_check(
            &mut self,
            _req: &BootSoftRebootCheckReq,
        ) -> io::Result<BootSoftRebootCheckResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn boot_soft_reboot_prepare(
            &mut self,
            _req: &BootSoftRebootPrepareReq,
        ) -> io::Result<BootSoftRebootPrepareResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn sysupdate_exec(&mut self, _args: &[String]) -> (Option<String>, Option<String>, i32) {
            (Some("{}".into()), None, 0)
        }
        fn ext_status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
            Ok(ExtStatusResp {
                class: req.class,
                merged: false,
                hierarchies: vec!["/usr".into()],
                volatile: false,
                active: Vec::new(),
                host_os_release: None,
            })
        }
        fn ext_list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
            Ok(ExtListResp {
                class: req.class,
                candidates: Vec::new(),
            })
        }
        fn ext_merge(&mut self, _req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn ext_unmerge(&mut self, _req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn ext_refresh(&mut self, _req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn home_list(&mut self, _req: &HomedListReq) -> io::Result<HomedListResp> {
            Ok(HomedListResp { users: Vec::new() })
        }
        fn home_inspect(&mut self, _req: &HomedInspectReq) -> io::Result<HomedInspectResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn home_activate(&mut self, _req: &HomedActivateReq) -> io::Result<HomedActivateResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn home_deactivate(&mut self, _req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn home_create(&mut self, _req: &HomedCreateReq) -> io::Result<HomedCreateResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn home_remove(&mut self, _req: &HomedRemoveReq) -> io::Result<HomedRemoveResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
            Ok(SoftwareVault::new().status().unwrap())
        }
        fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
            Ok(SoftwareVault::new().event_log().unwrap())
        }
        fn creds_exec(
            &mut self,
            _args: &[String],
            _stdin_override: Option<&[u8]>,
        ) -> (Option<Vec<u8>>, Option<String>, i32) {
            (Some(b"{\"credentials\":[]}".to_vec()), None, 0)
        }
        fn repart_list(&mut self) -> io::Result<RepartListResp> {
            Ok(RepartListResp {
                volumes: Vec::new(),
            })
        }
        fn repart_grow(&mut self, _req: &RepartGrowReq) -> io::Result<RepartGrowResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
    }

    struct InProcessHubTransport {
        hub: VarlinkDaemonHub<StubBackend>,
        peer: PeerCred,
    }

    impl VarlinkTransport for InProcessHubTransport {
        fn exchange(
            &mut self,
            socket_path: &str,
            call: &VarlinkCall,
        ) -> Result<Vec<VarlinkResponse>, String> {
            let iface = socket_path
                .strip_prefix("/run/systemd/")
                .ok_or_else(|| format!("unknown socket path '{socket_path}'"))?;
            let wire_in = encode_frame(call).map_err(|e| e.to_string())?;
            let Some(wire_out) = self.hub.handle_wire_frame(iface, self.peer, &wire_in) else {
                return Ok(Vec::new());
            };
            let resp = decode_response_frame(&wire_out).map_err(|e| e.to_string())?;
            Ok(vec![resp])
        }
    }

    #[test]
    fn normalize_address_accepts_unix_bare_and_short_interface_forms() {
        assert_eq!(
            normalize_address("unix:/run/systemd/io.systemd.Boot").unwrap(),
            "/run/systemd/io.systemd.Boot"
        );
        assert_eq!(
            normalize_address("/run/systemd/io.systemd.Boot").unwrap(),
            "/run/systemd/io.systemd.Boot"
        );
        assert_eq!(
            normalize_address("io.systemd.Boot").unwrap(),
            "/run/systemd/io.systemd.Boot"
        );
        assert!(normalize_address("unix:relative/path").is_err());
        assert!(normalize_address("/run/../etc/passwd").is_err());
    }

    #[test]
    fn validate_idl_builtin_and_file_and_openapi_3_1_projection() {
        let mut transport = InProcessHubTransport {
            hub: VarlinkDaemonHub::new(StubBackend),
            peer: PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            },
        };

        // 1. validate-idl --builtin succeeds for all 9 built-in IDLs.
        let (out, err, code) = run_with(&s(&["validate-idl", "--builtin", "--json=short"]), &mut transport);
        assert_eq!((err, code), (None, 0));
        let doc: Value = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(doc["valid"], true);
        assert_eq!(doc["interfaces"].as_array().unwrap().len(), 9);

        // 2. validate-idl <bad-file> fails closed with exit 1.
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let tag: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let bad_file = std::env::temp_dir().join(format!("bad-idl-{tag}.varlink"));
        fs::write(&bad_file, "interface 123invalid\nmethod Broken(\n").unwrap();
        let (_, bad_err, bad_code) = run_with(
            &s(&["validate-idl", bad_file.to_str().unwrap()]),
            &mut transport,
        );
        assert_eq!(bad_code, 1);
        assert!(bad_err.is_some());
        let _ = fs::remove_file(&bad_file);

        // 3. openapi --builtin emits deterministic OpenAPI 3.1.0 JSON!
        let (oa1, err1, code1) = run_with(&s(&["openapi", "--builtin"]), &mut transport);
        let (oa2, err2, code2) = run_with(&s(&["openapi", "--builtin"]), &mut transport);
        assert_eq!((err1, code1), (None, 0));
        assert_eq!((err2, code2), (None, 0));
        assert_eq!(oa1, oa2, "OpenAPI 3.1.0 projection must be byte-identical");
        let oa_doc: Value = serde_json::from_str(&oa1.unwrap()).unwrap();
        assert_eq!(oa_doc["openapi"], "3.1.0");
        assert!(oa_doc["paths"]["/v1/io.systemd.Boot/GetStatus"].is_object());
    }

    #[test]
    fn varlinkctl_info_list_introspect_openapi_and_call_wire_framing() {
        let mut transport = InProcessHubTransport {
            hub: VarlinkDaemonHub::new(StubBackend),
            peer: PeerCred {
                pid: 42,
                uid: 1000,
                gid: 1000,
            },
        };

        // info
        let (info_out, info_err, info_code) = run_with(
            &s(&["info", "unix:/run/systemd/io.systemd.Boot", "--json=short"]),
            &mut transport,
        );
        assert_eq!((info_err, info_code), (None, 0));
        let info_doc: Value = serde_json::from_str(&info_out.unwrap()).unwrap();
        assert_eq!(info_doc["product"], "os-varlinkd");

        // list-interfaces
        let (li_out, li_err, li_code) =
            run_with(&s(&["list-interfaces", "io.systemd.Boot"]), &mut transport);
        assert_eq!((li_err, li_code), (None, 0));
        assert!(li_out.unwrap().contains("io.systemd.Boot"));

        // list-methods
        let (lm_out, lm_err, lm_code) = run_with(
            &s(&["list-methods", "io.systemd.Boot", "io.systemd.Boot"]),
            &mut transport,
        );
        assert_eq!((lm_err, lm_code), (None, 0));
        assert!(lm_out.unwrap().contains("io.systemd.Boot.GetStatus"));

        // introspect --openapi
        let (ioa_out, ioa_err, ioa_code) = run_with(
            &s(&["introspect", "/run/systemd/io.systemd.Credentials", "--openapi"]),
            &mut transport,
        );
        assert_eq!((ioa_err, ioa_code), (None, 0));
        let ioa_doc: Value = serde_json::from_str(&ioa_out.unwrap()).unwrap();
        assert_eq!(ioa_doc["openapi"], "3.1.0");
        assert!(ioa_doc["paths"]["/v1/io.systemd.Credentials/HasTpm2"].is_object());

        // call (allowed for uid 1000) -> pure JSON of reply.parameters on stdout
        let (call_out, call_err, call_code) = run_with(
            &s(&[
                "call",
                "io.systemd.Credentials",
                "io.systemd.Credentials.HasTpm2",
                "--json=short",
            ]),
            &mut transport,
        );
        assert_eq!((call_err, call_code), (None, 0));
        let call_doc: Value = serde_json::from_str(&call_out.unwrap()).unwrap();
        assert_eq!(call_doc["status"]["has_tpm2"], false);
        assert_eq!(call_doc["status"]["backend"], "software-vault");

        // call (denied for uid 1000) -> stderr includes exact PermissionDenied error name, exit 1!
        let (den_out, den_err, den_code) = run_with(
            &s(&[
                "call",
                "io.systemd.Boot",
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
            ]),
            &mut transport,
        );
        assert_eq!(den_code, 1);
        assert!(den_out.is_none());
        assert!(
            den_err
                .unwrap()
                .starts_with("varlinkctl: org.varlink.service.PermissionDenied: ")
        );
    }

    #[test]
    fn parse_address_supports_unix_tls_and_pqc_tunnel_and_rejects_malformed() {
        assert_eq!(
            parse_address("unix:/run/systemd/io.systemd.Boot").unwrap(),
            VarlinkAddress::Unix("/run/systemd/io.systemd.Boot".to_owned())
        );
        assert_eq!(
            parse_address("/run/systemd/io.systemd.Boot").unwrap(),
            VarlinkAddress::Unix("/run/systemd/io.systemd.Boot".to_owned())
        );
        assert_eq!(
            parse_address("io.systemd.Boot").unwrap(),
            VarlinkAddress::Unix("/run/systemd/io.systemd.Boot".to_owned())
        );
        assert_eq!(
            parse_address("tls://control.example.internal:8443").unwrap(),
            VarlinkAddress::Tls {
                host: "control.example.internal".to_owned(),
                port: 8443,
            }
        );
        assert_eq!(
            parse_address("tls://[::1]:9443").unwrap(),
            VarlinkAddress::Tls {
                host: "::1".to_owned(),
                port: 9443,
            }
        );
        assert_eq!(
            parse_address("pqc-tunnel://127.0.0.1:7443").unwrap(),
            VarlinkAddress::PqcTunnel {
                host: "127.0.0.1".to_owned(),
                port: 7443,
            }
        );
        assert_eq!(
            parse_address("pqc-tunnel://[::1]:7443").unwrap(),
            VarlinkAddress::PqcTunnel {
                host: "::1".to_owned(),
                port: 7443,
            }
        );

        for bad in [
            "",
            "tls://",
            "tls://host-only",
            "tls://host:0",
            "tls://host:99999",
            "tls://host:8443/path",
            "tls://user@host:8443",
            "tls://::1:8443",
            "pqc-tunnel://",
            "pqc-tunnel://host:0",
            "pqc-tunnel://host:7443?q=1",
            "pqc-tunnel://bad host:7443",
        ] {
            assert!(
                parse_address(bad).is_err(),
                "expected malformed address '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn remote_flags_auth_injection_and_fail_closed_validation() {
        use os_varlink::VarlinkReply;

        struct RecordingRemoteTransport {
            seen: Vec<(VarlinkAddress, VarlinkCall, PqcTunnelClientOptions)>,
        }

        impl VarlinkTransport for RecordingRemoteTransport {
            fn exchange(
                &mut self,
                _socket_path: &str,
                _call: &VarlinkCall,
            ) -> Result<Vec<VarlinkResponse>, String> {
                unreachable!("remote test uses exchange_address")
            }

            fn exchange_address(
                &mut self,
                address: &VarlinkAddress,
                call: &VarlinkCall,
                tunnel_opts: &PqcTunnelClientOptions,
            ) -> Result<Vec<VarlinkResponse>, String> {
                self.seen
                    .push((address.clone(), call.clone(), tunnel_opts.clone()));
                let reply = match call.method.as_str() {
                    "org.varlink.service.GetInfo" => VarlinkReply::ok(json!({
                        "vendor": "os",
                        "product": "os-varlinkd",
                        "version": "0.1.0",
                        "url": "https://varlink.org",
                        "interfaces": ["org.varlink.service", "io.systemd.Boot"],
                    })),
                    "org.varlink.service.GetInterfaceDescription" => {
                        let iface = call.parameters["interface"].as_str().unwrap_or("");
                        let desc = builtin_idl_source(iface).unwrap();
                        VarlinkReply::ok(json!({ "description": desc }))
                    }
                    _ => VarlinkReply::ok(json!({ "ok": true })),
                };
                Ok(vec![VarlinkResponse::Reply(reply)])
            }
        }

        let mut transport = RecordingRemoteTransport { seen: Vec::new() };

        // 1. Remote address without --bearer-jwt MUST fail closed (exit 2).
        let (_, err, code) = run_with(
            &s(&["call", "tls://node1.internal:8443", "io.systemd.Boot.GetStatus"]),
            &mut transport,
        );
        assert_eq!(code, 2);
        assert!(err.unwrap().contains("--bearer-jwt"));
        assert!(transport.seen.is_empty());

        // 2. --org-id without --bearer-jwt fails closed (exit 2).
        let (_, err, code) = run_with(
            &s(&[
                "call",
                "io.systemd.Boot",
                "io.systemd.Boot.GetStatus",
                "--org-id",
                "org:acme",
            ]),
            &mut transport,
        );
        assert_eq!(code, 2);
        assert!(err.unwrap().contains("--bearer-jwt"));

        // 3. --bearer-jwt and --bearer-jwt-file are mutually exclusive (exit 2).
        let (_, err, code) = run_with(
            &s(&[
                "call",
                "tls://node1.internal:8443",
                "io.systemd.Boot.GetStatus",
                "--bearer-jwt",
                "a.b.c",
                "--bearer-jwt-file",
                "/tmp/nonexistent.jwt",
            ]),
            &mut transport,
        );
        assert_eq!(code, 2);
        assert!(err.unwrap().contains("mutually exclusive"));

        // 4. Inline _auth in PARAMETERS_JSON combined with --bearer-jwt fails closed (exit 2).
        let (_, err, code) = run_with(
            &s(&[
                "call",
                "tls://node1.internal:8443",
                "io.systemd.Boot.GetStatus",
                r#"{"_auth":{"bearer_jwt":"evil"}}"#,
                "--bearer-jwt",
                "hdr.pay.sig",
            ]),
            &mut transport,
        );
        assert_eq!(code, 2);
        assert!(err.unwrap().contains("_auth"));

        // 5. tls:// call injects `_auth: { bearer_jwt, org_id, target_host }` cleanly.
        let (out, err, code) = run_with(
            &s(&[
                "call",
                "tls://node1.internal:8443",
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
                "--bearer-jwt",
                "hdr.pay.sig",
                "--org-id",
                "org:acme",
                "--target-host",
                "node-1",
                "--json=short",
            ]),
            &mut transport,
        );
        assert_eq!((err, code), (None, 0));
        assert_eq!(out.unwrap(), r#"{"ok":true}"#);
        let (addr, call, _opts) = transport.seen.last().unwrap();
        assert_eq!(
            addr,
            &VarlinkAddress::Tls {
                host: "node1.internal".to_owned(),
                port: 8443,
            }
        );
        assert_eq!(call.parameters["action"], "good");
        assert_eq!(call.parameters["_auth"]["bearer_jwt"], "hdr.pay.sig");
        assert_eq!(call.parameters["_auth"]["org_id"], "org:acme");
        assert_eq!(call.parameters["_auth"]["target_host"], "node-1");

        // 6. --bearer-jwt-file + --peer-pk + --channel-id work across info/list-interfaces/
        //    list-methods/introspect/openapi over pqc-tunnel://!
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let tag: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let jwt_file = std::env::temp_dir().join(format!("varlinkctl-jwt-{tag}.txt"));
        fs::write(&jwt_file, "file-hdr.file-pay.file-sig\n").unwrap();

        let peer_id = IdentityKeypair::generate().unwrap();
        let peer_pk_b64 = BASE64_STD.encode(peer_id.public_key());

        for subcmd in [
            s(&[
                "info",
                "pqc-tunnel://127.0.0.1:7443",
                "--bearer-jwt-file",
                jwt_file.to_str().unwrap(),
                "--org-id=org:acme",
                "--target-host=browser-1",
                "--peer-pk",
                &peer_pk_b64,
                "--channel-id=varlink-chan-42",
                "--json=short",
            ]),
            s(&[
                "list-interfaces",
                "pqc-tunnel://127.0.0.1:7443",
                "--bearer-jwt-file",
                jwt_file.to_str().unwrap(),
                "--org-id=org:acme",
                "--peer-pk",
                &peer_id.key_id_hex(),
            ]),
            s(&[
                "list-methods",
                "pqc-tunnel://127.0.0.1:7443",
                "io.systemd.Boot",
                "--bearer-jwt-file",
                jwt_file.to_str().unwrap(),
                "--peer-pk",
                &peer_pk_b64,
            ]),
            s(&[
                "introspect",
                "pqc-tunnel://127.0.0.1:7443",
                "io.systemd.Boot",
                "--bearer-jwt-file",
                jwt_file.to_str().unwrap(),
                "--peer-pk",
                &peer_pk_b64,
            ]),
            s(&[
                "openapi",
                "pqc-tunnel://127.0.0.1:7443",
                "io.systemd.Boot",
                "--bearer-jwt-file",
                jwt_file.to_str().unwrap(),
                "--peer-pk",
                &peer_pk_b64,
            ]),
        ] {
            let prev_len = transport.seen.len();
            let (out, err, code) = run_with(&subcmd, &mut transport);
            assert_eq!((err, code), (None, 0), "subcmd={subcmd:?}");
            assert!(out.is_some());
            assert!(transport.seen.len() > prev_len);
            let (addr, call, tunnel_opts) = transport.seen.last().unwrap();
            assert_eq!(
                addr,
                &VarlinkAddress::PqcTunnel {
                    host: "127.0.0.1".to_owned(),
                    port: 7443,
                }
            );
            assert_eq!(
                call.parameters["_auth"]["bearer_jwt"],
                "file-hdr.file-pay.file-sig"
            );
            if subcmd[0] == "info" {
                assert_eq!(tunnel_opts.channel_id, "varlink-chan-42");
                assert_eq!(
                    tunnel_opts.peer_auth,
                    PeerAuth::PinnedPublicKey(peer_id.public_key().to_vec())
                );
            } else if subcmd[0] == "list-interfaces" {
                assert_eq!(
                    tunnel_opts.peer_auth,
                    PeerAuth::PinnedKeyId(peer_id.key_id())
                );
            }
        }

        let _ = fs::remove_file(&jwt_file);
    }

    #[test]
    fn e2e_loopback_pqc_tunnel_stream_varlinkctl_authorized_denied_and_tampered() {
        use os_cloud_iam::iam::{IamBindingRecord, ROLE_OWNER, ROLE_SYSROOT_READER};
        use os_varlink::{
            CallerIdentity, RemoteAuthContext, SaKeyEntry, ServiceMeta, VarlinkReply,
            VarlinkService, decode_call_frame, extract_and_strip_remote_auth,
        };
        use pqc_tunnel::{
            CLIENT_FINISHED_LEN, CLIENT_HELLO_MAX_LEN, CLIENT_HELLO_MIN_LEN, NonceReplayCache,
            TunnelResponder,
        };
        use std::collections::BTreeMap;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::thread;

        let now_sec = 1_750_000_000u64;
        let channel_id = "varlink-e2e-loopback";
        let responder_id = Arc::new(IdentityKeypair::generate().unwrap());
        let responder_pk_b64 = BASE64_STD.encode(responder_id.public_key());

        // Mint real RFC 9964 ML-DSA-87 Service Account JWTs (Owner + Viewer).
        let mint_sa_jwt = |sa_kp: &IdentityKeypair, kid: &str, email: &str, jti: &str, org_id: &str| {
            let header = json!({
                "alg": "ML-DSA-87",
                "typ": "JWT",
                "kid": kid,
            });
            let claims = json!({
                "iss": email,
                "sub": email,
                "aud": "varlink.os.example",
                "iat": now_sec,
                "nbf": now_sec,
                "exp": now_sec + 600,
                "jti": jti,
                "org_id": org_id,
            });
            let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let signing_input = format!("{hdr_b64}.{pay_b64}");
            let sig = sa_kp.sign(signing_input.as_bytes(), b"").unwrap();
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
            format!("{signing_input}.{sig_b64}")
        };

        let owner_kp = IdentityKeypair::generate().unwrap();
        let viewer_kp = IdentityKeypair::generate().unwrap();
        let owner_jwt = mint_sa_jwt(&owner_kp, "kid-owner", "owner@acme.sa.os", "jti-owner-1", "org:acme");
        let viewer_jwt = mint_sa_jwt(&viewer_kp, "kid-viewer", "viewer@acme.sa.os", "jti-viewer-1", "org:acme");

        let mut sa_keys = BTreeMap::new();
        sa_keys.insert(
            "kid-owner".to_owned(),
            SaKeyEntry {
                kid: "kid-owner".to_owned(),
                sa_id: "sa:acme:owner".to_owned(),
                sa_email: "owner@acme.sa.os".to_owned(),
                principal: "serviceAccount:acme:owner".to_owned(),
                org_id: "org:acme".to_owned(),
                ml_dsa_87_pub_b64: URL_SAFE_NO_PAD.encode(owner_kp.public_key()),
                extra_principals: Vec::new(),
                revoked: false,
                expires_at: None,
                sa_disabled: false,
            },
        );
        sa_keys.insert(
            "kid-viewer".to_owned(),
            SaKeyEntry {
                kid: "kid-viewer".to_owned(),
                sa_id: "sa:acme:viewer".to_owned(),
                sa_email: "viewer@acme.sa.os".to_owned(),
                principal: "serviceAccount:acme:viewer".to_owned(),
                org_id: "org:acme".to_owned(),
                ml_dsa_87_pub_b64: URL_SAFE_NO_PAD.encode(viewer_kp.public_key()),
                extra_principals: Vec::new(),
                revoked: false,
                expires_at: None,
                sa_disabled: false,
            },
        );
        let bindings = vec![
            IamBindingRecord {
                id: "b-owner".to_owned(),
                org_id: "org:acme".to_owned(),
                resource_id: "org:acme".to_owned(),
                role: ROLE_OWNER.to_owned(),
                principal: "serviceAccount:acme:owner".to_owned(),
                condition: None,
                synthetic: false,
                created_by: 1,
                created_at: 1000,
            },
            IamBindingRecord {
                id: "b-viewer".to_owned(),
                org_id: "org:acme".to_owned(),
                resource_id: "org:acme".to_owned(),
                role: ROLE_SYSROOT_READER.to_owned(),
                principal: "serviceAccount:acme:viewer".to_owned(),
                condition: None,
                synthetic: false,
                created_by: 1,
                created_at: 1000,
            },
        ];

        let mut service = VarlinkService::new(ServiceMeta::default());
        service.register_all_systemd_interfaces();
        service.register_method_handler("io.systemd.Boot.Bless", |_method, params, caller| {
            // Verify `_auth` was stripped before reaching the handler!
            assert!(
                params.get(REMOTE_AUTH_PARAM_KEY).is_none(),
                "_auth MUST be stripped before handler runs"
            );
            let principal = match caller {
                CallerIdentity::Remote(p) => p.principal.clone(),
                CallerIdentity::Local(_) => panic!("expected remote caller"),
            };
            Ok(VarlinkReply::ok(json!({
                "blessed": true,
                "action": params["action"],
                "principal": principal,
            })))
        });
        let service = Arc::new(service);
        let sa_keys = Arc::new(sa_keys);
        let bindings = Arc::new(bindings);

        // Spawn a loopback TCP responder handling:
        // conn 1: authorized Owner `io.systemd.Boot.Bless`
        // conn 2: authorized Owner `org.varlink.service.GetInfo`
        // conn 3: unauthorized Viewer `io.systemd.Boot.Bless` -> PermissionDenied
        // conn 4: wrong-org Owner -> PermissionDenied
        // conn 5: tampered ciphertext response -> client rejects AEAD tag fail-closed!
        // conn 6: wrong pinned --peer-pk -> client aborts handshake before sending ClientFinished!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let responder_id_srv = Arc::clone(&responder_id);
        let service_srv = Arc::clone(&service);
        let sa_keys_srv = Arc::clone(&sa_keys);
        let bindings_srv = Arc::clone(&bindings);

        let server_thread = thread::spawn(move || {
            let mut replay_cache = NonceReplayCache::with_default_capacity();
            for conn_idx in 0..6usize {
                let (mut sock, _) = listener.accept().unwrap();
                let Some(client_hello) =
                    read_pqc_record(&mut sock, CLIENT_HELLO_MIN_LEN, CLIENT_HELLO_MAX_LEN).unwrap()
                else {
                    continue;
                };
                let cfg = TunnelConfig {
                    prologue: build_varlink_tunnel_prologue(channel_id),
                    mode: FramingMode::Stream,
                    peer_auth: PeerAuth::Tofu,
                    include_local_pk: true,
                    psk: None,
                };
                let (mut responder, server_hello) = match TunnelResponder::accept(
                    &responder_id_srv,
                    cfg,
                    &client_hello,
                    &mut replay_cache,
                ) {
                    Ok(pair) => pair,
                    Err(pqc_tunnel::TunnelError::IdentityMismatch) if conn_idx == 5 => continue,
                    Err(e) => panic!("unexpected responder accept error on conn {conn_idx}: {e}"),
                };
                write_pqc_record(&mut sock, &server_hello).unwrap();

                let max_in = CLIENT_FINISHED_LEN + MAX_FRAME_PLAINTEXT_LEN + FRAME_OVERHEAD;
                let Some(piggybacked) = read_pqc_record(&mut sock, CLIENT_FINISHED_LEN + FRAME_OVERHEAD, max_in).unwrap() else {
                    // conn 6: client detected IdentityMismatch and dropped connection before sending ClientFinished/JWT!
                    continue;
                };
                let (mut session, plaintext) =
                    responder.open_after_client_finished(&piggybacked).unwrap();
                let mut call = decode_call_frame(&plaintext).unwrap();
                let auth_opt = extract_and_strip_remote_auth(&mut call).unwrap();
                let response: VarlinkResponse = match auth_opt {
                    Some(env) => {
                        let ctx = RemoteAuthContext {
                            envelope: &env,
                            expected_audience: "varlink.os.example",
                            expected_issuer: None,
                            resource_id: "org:acme",
                            host_org_id: "org:acme",
                            host_id: Some("node-1"),
                            resource_kind: None,
                            now_sec,
                            policy_epoch: 1,
                            key_lookup: sa_keys_srv.as_ref(),
                            bindings: bindings_srv.as_slice(),
                            deny_policies: &[],
                            custom_roles: &[],
                            tag_bindings: &[],
                        };
                        service_srv.dispatch_remote(&ctx, &call).into()
                    }
                    None => VarlinkResponse::Error(VarlinkError::permission_denied(
                        "missing _auth credentials",
                    )),
                };
                let wire_resp = match &response {
                    VarlinkResponse::Reply(r) => encode_frame(r).unwrap(),
                    VarlinkResponse::Error(e) => encode_frame(e).unwrap(),
                };
                let mut ct_resp = session.seal(&wire_resp).unwrap();
                if conn_idx == 4 {
                    // Flip a bit in the AEAD ciphertext/tag to simulate MITM tampering!
                    let last = ct_resp.len() - 1;
                    ct_resp[last] ^= 0x80;
                }
                write_pqc_record(&mut sock, &ct_resp).unwrap();
                session.close();
            }
        });

        let addr_arg = format!("pqc-tunnel://127.0.0.1:{port}");
        let mut live = OsUnixVarlinkTransport;

        // 1. Authorized Owner call succeeds end-to-end over pqc-tunnel Stream E2EE!
        let (out1, err1, code1) = run_with(
            &s(&[
                "call",
                &addr_arg,
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:acme",
                "--target-host",
                "node-1",
                "--peer-pk",
                &responder_pk_b64,
                "--channel-id",
                channel_id,
                "--json=short",
            ]),
            &mut live,
        );
        assert_eq!((err1, code1), (None, 0));
        let doc1: Value = serde_json::from_str(&out1.unwrap()).unwrap();
        assert_eq!(doc1["blessed"], true);
        assert_eq!(doc1["action"], "good");
        assert_eq!(doc1["principal"], "serviceAccount:acme:owner");

        // 2. Authorized remote `info` succeeds over pqc-tunnel Stream E2EE!
        let (out2, err2, code2) = run_with(
            &s(&[
                "info",
                &addr_arg,
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:acme",
                "--target-host",
                "node-1",
                "--peer-pk",
                &responder_pk_b64,
                "--channel-id",
                channel_id,
                "--json=short",
            ]),
            &mut live,
        );
        assert_eq!((err2, code2), (None, 0));
        let doc2: Value = serde_json::from_str(&out2.unwrap()).unwrap();
        assert_eq!(doc2["product"], "os-varlinkd");
        assert!(
            doc2["interfaces"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "io.systemd.Boot")
        );

        // 3. Unauthorized Viewer calling mutating `Boot.Bless` -> PermissionDenied!
        let (out3, err3, code3) = run_with(
            &s(&[
                "call",
                &addr_arg,
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
                "--bearer-jwt",
                &viewer_jwt,
                "--org-id",
                "org:acme",
                "--target-host",
                "node-1",
                "--peer-pk",
                &responder_pk_b64,
                "--channel-id",
                channel_id,
            ]),
            &mut live,
        );
        assert_eq!(code3, 1);
        assert!(out3.is_none());
        assert!(
            err3.as_deref()
                .is_some_and(|e| e.starts_with("varlinkctl: org.varlink.service.PermissionDenied: ")),
            "expected PermissionDenied for Viewer on Boot.Bless, got: {err3:?}"
        );

        // 4. Cross-org mismatch (`--org-id org:evil`) -> PermissionDenied!
        let (out4, err4, code4) = run_with(
            &s(&[
                "call",
                &addr_arg,
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:evil",
                "--target-host",
                "node-1",
                "--peer-pk",
                &responder_pk_b64,
                "--channel-id",
                channel_id,
            ]),
            &mut live,
        );
        assert_eq!(code4, 1);
        assert!(out4.is_none());
        assert!(
            err4.as_deref()
                .is_some_and(|e| e.starts_with("varlinkctl: org.varlink.service.PermissionDenied: ")),
            "expected PermissionDenied for cross-org call, got: {err4:?}"
        );

        // 5. Tampered ciphertext response MUST fail closed (AEAD tag mismatch)!
        let (out5, err5, code5) = run_with(
            &s(&[
                "call",
                &addr_arg,
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:acme",
                "--target-host",
                "node-1",
                "--peer-pk",
                &responder_pk_b64,
                "--channel-id",
                channel_id,
            ]),
            &mut live,
        );
        assert_eq!(code5, 1);
        assert!(out5.is_none());
        assert!(
            err5.as_deref()
                .is_some_and(|e| e.contains("decryption/authentication failed")),
            "expected AEAD tamper rejection, got: {err5:?}"
        );

        // 6. Wrong pinned `--peer-pk` fails closed during handshake (responder rejects
        //    mismatched `expected_id_kid_r` with IdentityMismatch before ServerHello, and client
        //    aborts before ever transmitting ClientFinished or the bearer JWT)!
        let wrong_peer = IdentityKeypair::generate().unwrap();
        let wrong_pk_b64 = BASE64_STD.encode(wrong_peer.public_key());
        let (out6, err6, code6) = run_with(
            &s(&[
                "call",
                &addr_arg,
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:acme",
                "--target-host",
                "node-1",
                "--peer-pk",
                &wrong_pk_b64,
                "--channel-id",
                channel_id,
            ]),
            &mut live,
        );
        assert_eq!(code6, 1);
        assert!(out6.is_none());
        assert!(
            err6.as_deref().is_some_and(|e| {
                e.contains("handshake verification failed")
                    || e.contains("peer closed before pqc-tunnel ServerHello")
            }),
            "expected peer-pk IdentityMismatch failure, got: {err6:?}"
        );

        server_thread.join().unwrap();
    }

    #[test]
    fn pqc_tunnel_requires_peer_pk_by_default_and_allows_explicit_insecure_tofu() {
        use os_varlink::VarlinkReply;

        struct ProbeTransport {
            seen: Vec<(VarlinkAddress, VarlinkCall, PqcTunnelClientOptions)>,
        }
        impl VarlinkTransport for ProbeTransport {
            fn exchange(
                &mut self,
                _socket_path: &str,
                _call: &VarlinkCall,
            ) -> Result<Vec<VarlinkResponse>, String> {
                unreachable!("remote test uses exchange_address")
            }
            fn exchange_address(
                &mut self,
                address: &VarlinkAddress,
                call: &VarlinkCall,
                tunnel_opts: &PqcTunnelClientOptions,
            ) -> Result<Vec<VarlinkResponse>, String> {
                self.seen
                    .push((address.clone(), call.clone(), tunnel_opts.clone()));
                Ok(vec![VarlinkResponse::Reply(VarlinkReply::ok(json!({ "ok": true })))])
            }
        }

        let mut transport = ProbeTransport { seen: Vec::new() };
        let peer_id = IdentityKeypair::generate().unwrap();
        let peer_pk_b64 = BASE64_STD.encode(peer_id.public_key());

        // 1. Omitting `--peer-pk` on `pqc-tunnel://` MUST fail closed BEFORE handshake/transport!
        let (out, err, code) = run_with(
            &s(&[
                "call",
                "pqc-tunnel://127.0.0.1:7443",
                "io.systemd.Boot.GetStatus",
                "--bearer-jwt",
                "hdr.pay.sig",
            ]),
            &mut transport,
        );
        assert_eq!(code, 2);
        assert!(out.is_none());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("--peer-pk") && e.contains("--insecure-tofu")),
            "expected clear --peer-pk requirement error, got: {err:?}"
        );
        assert!(
            transport.seen.is_empty(),
            "transport MUST NOT be contacted (Bearer JWT must never be sent) when --peer-pk is omitted!"
        );

        // 2. Passing both `--peer-pk` and `--insecure-tofu` fails closed as mutually exclusive.
        let (_, err_both, code_both) = run_with(
            &s(&[
                "call",
                "pqc-tunnel://127.0.0.1:7443",
                "io.systemd.Boot.GetStatus",
                "--bearer-jwt",
                "hdr.pay.sig",
                "--peer-pk",
                &peer_pk_b64,
                "--insecure-tofu",
            ]),
            &mut transport,
        );
        assert_eq!(code_both, 2);
        assert!(
            err_both
                .as_deref()
                .is_some_and(|e| e.contains("mutually exclusive")),
            "got: {err_both:?}"
        );
        assert!(transport.seen.is_empty());

        // 3. Explicit `--insecure-tofu` opts into `PeerAuth::Tofu` intentionally.
        let (out_tofu, err_tofu, code_tofu) = run_with(
            &s(&[
                "call",
                "pqc-tunnel://127.0.0.1:7443",
                "io.systemd.Boot.GetStatus",
                "--bearer-jwt",
                "hdr.pay.sig",
                "--insecure-tofu",
            ]),
            &mut transport,
        );
        assert_eq!((err_tofu, code_tofu), (None, 0));
        assert!(out_tofu.is_some());
        assert_eq!(transport.seen.len(), 1);
        assert_eq!(transport.seen[0].2.peer_auth, PeerAuth::Tofu);
    }
}
