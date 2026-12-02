//! General-purpose same-origin WebSocket & channel socket client over `/run/ws.sock` (`#122`).
//!
//! Any WASI userspace process (GUI application or headless CLI) can connect to `/run/ws.sock`
//! via standard `AF_UNIX` `SOCK_STREAM` to:
//! 1. Call [`ws_http`] for one-shot JSON REST requests against `/api/ws/...` (e.g. list/open/update/close channels).
//! 2. Call [`WsSocket::connect`] to upgrade the Unix stream into a framed bidirectional WebSocket
//!    connection (`[u8 tag][u32_be len][payload]`) against `/api/ws/...`.

use crate::socket::{MSG_DONTWAIT, MSG_NOSIGNAL, UnixStream};
use abi::ws_ctl::{
    WS_FRAME_MAX_BYTES, WS_SOCK, WsFrame, WsSocketReq, WsSocketResp, decode_json_frame,
    encode_json_frame, encode_ws_frame, try_decode_ws_frame, valid_ws_path,
};
use abi::{Errno, Error};
use serde_json::Value;

fn send_all_with(
    mut send: impl FnMut(&[u8]) -> Result<usize, Errno>,
    data: &[u8],
) -> Result<(), Error> {
    let mut off = 0;
    while off < data.len() {
        let end = (off + 32 * 1024).min(data.len());
        match send(&data[off..end]) {
            Ok(0) => return Err(Error::because(Errno::EPIPE, "ws socket peer closed")),
            Ok(n) => off += n,
            Err(Errno::EAGAIN) => {
                std::thread::yield_now();
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn send_all(sock: &UnixStream, data: &[u8]) -> Result<(), Error> {
    send_all_with(|chunk| sock.send(chunk, MSG_NOSIGNAL), data)
}

fn read_control_resp_with(
    mut recv: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
    leftover: &mut Vec<u8>,
) -> Result<WsSocketResp, Error> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut expected: Option<usize> = None;
    loop {
        if let Some(total) = expected
            && buf.len() >= total
        {
            let resp: WsSocketResp = decode_json_frame(&buf[4..total])?;
            if buf.len() > total {
                leftover.extend_from_slice(&buf[total..]);
            }
            return Ok(resp);
        }
        match recv(&mut tmp) {
            Ok(0) => {
                return Err(Error::because(
                    Errno::ECONNRESET,
                    "ws socket closed before reply",
                ));
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if expected.is_none() && buf.len() >= 4 {
                    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    if len == 0 || len > WS_FRAME_MAX_BYTES {
                        return Err(Error::because(
                            Errno::EMSGSIZE,
                            "ws control reply exceeds limit",
                        ));
                    }
                    expected = Some(4 + len);
                }
            }
            Err(Errno::EAGAIN) => {
                std::thread::yield_now();
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn read_control_resp(sock: &UnixStream, leftover: &mut Vec<u8>) -> Result<WsSocketResp, Error> {
    read_control_resp_with(|buf| sock.recv(buf, 0), leftover)
}

fn map_ws_http_rejection(status: u16, body: &Value) -> Error {
    let msg = body
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("WebSocket rejected (HTTP {status})"));
    let errno = match status {
        401 | 403 => Errno::EACCES,
        404 => Errno::ENOENT,
        409 => Errno::EBUSY,
        _ => Errno::ECONNREFUSED,
    };
    Error::because(errno, msg)
}

/// Perform a single JSON REST request against same-origin `/api/ws/...` via `/run/ws.sock`.
pub fn ws_http(method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value), Error> {
    ws_http_via(WS_SOCK, method, path, body)
}

/// Perform a single JSON REST request against `/api/ws/...` over an explicit socket path.
pub fn ws_http_via(
    sock_path: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<(u16, Value), Error> {
    if !valid_ws_path(path) {
        return Err(Error::because(Errno::EINVAL, "invalid /api/ws path"));
    }
    let sock = UnixStream::connect(sock_path)
        .map_err(|e| Error::because(e, format!("connect {sock_path}")))?;
    let frame = encode_json_frame(&WsSocketReq::Http {
        method: method.to_ascii_uppercase(),
        path: path.to_owned(),
        body,
    })?;
    send_all(&sock, &frame)?;
    let mut leftover = Vec::new();
    match read_control_resp(&sock, &mut leftover)? {
        WsSocketResp::HttpReply { status, body } => Ok((status, body)),
        WsSocketResp::Error { errno, message } => Err(Error::because(errno, message)),
        WsSocketResp::Connected {} => Err(Error::because(
            Errno::EIO,
            "unexpected reply to http request",
        )),
    }
}

/// Live same-origin WebSocket connection bridged over `/run/ws.sock`.
pub struct WsSocket {
    sock: UnixStream,
    rx_buf: Vec<u8>,
    closed: bool,
}

impl WsSocket {
    /// Connect to a same-origin WebSocket endpoint under `/api/ws/...` via `/run/ws.sock`.
    pub fn connect(path: &str) -> Result<Self, Error> {
        Self::connect_via(WS_SOCK, path)
    }

    /// Connect to a same-origin WebSocket endpoint over an explicit Unix socket path.
    pub fn connect_via(sock_path: &str, path: &str) -> Result<Self, Error> {
        if !valid_ws_path(path) {
            return Err(Error::because(Errno::EINVAL, "invalid /api/ws path"));
        }
        let sock = UnixStream::connect(sock_path)
            .map_err(|e| Error::because(e, format!("connect {sock_path}")))?;
        let frame = encode_json_frame(&WsSocketReq::Connect {
            path: path.to_owned(),
        })?;
        send_all(&sock, &frame)?;
        let mut rx_buf = Vec::new();
        match read_control_resp(&sock, &mut rx_buf)? {
            WsSocketResp::Connected {} => {
                let _ = sock.set_nonblocking(true);
                Ok(Self {
                    sock,
                    rx_buf,
                    closed: false,
                })
            }
            WsSocketResp::Error { errno, message } => Err(Error::because(errno, message)),
            WsSocketResp::HttpReply { status, body } => Err(map_ws_http_rejection(status, &body)),
        }
    }

    /// Send a UTF-8 text WebSocket message.
    pub fn send_text(&self, text: &str) -> Result<(), Error> {
        let bytes = encode_ws_frame(&WsFrame::Text(text.to_owned()))?;
        send_all(&self.sock, &bytes)
    }

    /// Serialize and send a JSON value as a WebSocket text message.
    pub fn send_json(&self, val: &Value) -> Result<(), Error> {
        let encoded =
            serde_json::to_string(val).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?;
        self.send_text(&encoded)
    }

    /// Send a binary WebSocket message.
    pub fn send_binary(&self, data: &[u8]) -> Result<(), Error> {
        let bytes = encode_ws_frame(&WsFrame::Binary(data.to_vec()))?;
        send_all(&self.sock, &bytes)
    }

    /// Send a WebSocket close frame.
    pub fn send_close(&mut self, code: u16, reason: &str) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Ok(bytes) = encode_ws_frame(&WsFrame::Close {
            code,
            reason: reason.to_owned(),
        }) {
            let _ = send_all(&self.sock, &bytes);
        }
    }

    /// Non-blocking poll for the next complete WebSocket frame.
    ///
    /// Returns `Ok(None)` when no complete frame is ready yet, `Ok(Some(WsFrame::Close { .. }))`
    /// when the peer or bridge closes the connection, or `Err(..)` on protocol/socket failure.
    pub fn try_recv(&mut self) -> Result<Option<WsFrame>, Error> {
        if let Some((frame, used)) = try_decode_ws_frame(&self.rx_buf)? {
            self.rx_buf.drain(..used);
            if matches!(frame, WsFrame::Close { .. }) {
                self.closed = true;
            }
            return Ok(Some(frame));
        }
        if self.closed {
            return Ok(None);
        }
        let mut tmp = [0u8; 8192];
        loop {
            match self.sock.recv(&mut tmp, MSG_DONTWAIT) {
                Ok(0) => {
                    self.closed = true;
                    return Ok(Some(WsFrame::Close {
                        code: 1006,
                        reason: "eof".into(),
                    }));
                }
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    if self.rx_buf.len() > WS_FRAME_MAX_BYTES + 16 {
                        self.closed = true;
                        return Err(Error::because(Errno::EMSGSIZE, "ws rx buffer exceeded"));
                    }
                    if let Some((frame, used)) = try_decode_ws_frame(&self.rx_buf)? {
                        self.rx_buf.drain(..used);
                        if matches!(frame, WsFrame::Close { .. }) {
                            self.closed = true;
                        }
                        return Ok(Some(frame));
                    }
                }
                Err(Errno::EAGAIN) => return Ok(None),
                Err(e) => {
                    self.closed = true;
                    return Err(e.into());
                }
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn as_raw_fd(&self) -> u32 {
        self.sock.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn rejects_paths_outside_api_ws() {
        let too_long = format!("/api/ws/{}", "a".repeat(520));
        for bad in [
            "/api/fs",
            "/api/ws2",
            "/api/ws/../fs",
            "/api/ws/has space",
            "/api/ws/has\nctl",
            too_long.as_str(),
        ] {
            let err = ws_http("GET", bad, None).unwrap_err();
            assert_eq!(err.errno, Errno::EINVAL, "ws_http should reject {bad:?}");
            let err = WsSocket::connect(bad).err().unwrap();
            assert_eq!(err.errno, Errno::EINVAL, "WsSocket::connect should reject {bad:?}");
        }
    }

    #[test]
    fn read_control_resp_handles_fragmentation_pipelining_and_size_bounds() {
        let mut wire = encode_json_frame(&WsSocketResp::Connected {}).unwrap();
        let pipelined_frame = encode_ws_frame(&WsFrame::Text("hello".into())).unwrap();
        wire.extend_from_slice(&pipelined_frame);

        // Deliver a fragmented header, an interspersed EAGAIN, and then the rest of the
        // control response pipelined together with the first WebSocket frame in one recv.
        let mut chunks: VecDeque<Result<Vec<u8>, Errno>> = VecDeque::from([
            Ok(wire[..2].to_vec()),
            Err(Errno::EAGAIN),
            Ok(wire[2..6].to_vec()),
            Ok(wire[6..].to_vec()),
        ]);
        let mut leftover = Vec::new();
        let resp = read_control_resp_with(
            |dst| match chunks.pop_front() {
                Some(Ok(bytes)) => {
                    dst[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            },
            &mut leftover,
        )
        .unwrap();
        assert_eq!(resp, WsSocketResp::Connected {});
        assert_eq!(leftover, pipelined_frame);

        // Zero-length control reply -> EMSGSIZE.
        let mut zero_sent = false;
        let err = read_control_resp_with(
            |dst| {
                if !zero_sent {
                    zero_sent = true;
                    dst[..4].copy_from_slice(&0u32.to_be_bytes());
                    Ok(4)
                } else {
                    Ok(0)
                }
            },
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EMSGSIZE);

        // Oversized control reply (> WS_FRAME_MAX_BYTES) -> EMSGSIZE.
        let mut big_sent = false;
        let err = read_control_resp_with(
            |dst| {
                if !big_sent {
                    big_sent = true;
                    dst[..4].copy_from_slice(&((WS_FRAME_MAX_BYTES as u32) + 1).to_be_bytes());
                    Ok(4)
                } else {
                    Ok(0)
                }
            },
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EMSGSIZE);

        // Premature EOF -> ECONNRESET.
        let err = read_control_resp_with(|_| Ok(0), &mut Vec::new()).unwrap_err();
        assert_eq!(err.errno, Errno::ECONNRESET);
    }

    #[test]
    fn send_all_and_http_rejection_mapping() {
        // Chunked >32KiB send with EAGAIN retry.
        let payload = vec![0xabu8; 70 * 1024];
        let mut sent = Vec::new();
        let mut calls = 0usize;
        send_all_with(
            |chunk| {
                calls += 1;
                assert!(chunk.len() <= 32 * 1024);
                if calls == 2 {
                    return Err(Errno::EAGAIN);
                }
                let take = chunk.len().min(10 * 1024);
                sent.extend_from_slice(&chunk[..take]);
                Ok(take)
            },
            &payload,
        )
        .unwrap();
        assert_eq!(sent, payload);

        // Peer close (`Ok(0)`) -> EPIPE.
        assert_eq!(
            send_all_with(|_| Ok(0), b"hi").unwrap_err().errno,
            Errno::EPIPE
        );

        // HTTP upgrade rejection status -> Errno mapping.
        let e401 = map_ws_http_rejection(401, &serde_json::json!({"error": "denied"}));
        assert_eq!(e401.errno, Errno::EACCES);
        assert!(e401.to_string().contains("denied"));
        assert_eq!(
            map_ws_http_rejection(403, &serde_json::json!({})).errno,
            Errno::EACCES
        );
        assert_eq!(
            map_ws_http_rejection(404, &serde_json::json!({})).errno,
            Errno::ENOENT
        );
        assert_eq!(
            map_ws_http_rejection(409, &serde_json::json!({})).errno,
            Errno::EBUSY
        );
        let e500 = map_ws_http_rejection(500, &serde_json::json!({}));
        assert_eq!(e500.errno, Errno::ECONNREFUSED);
        assert!(e500.to_string().contains("500"));
    }
}
