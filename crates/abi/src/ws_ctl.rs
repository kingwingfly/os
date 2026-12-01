//! Minimal `/run/ws.sock` `AF_UNIX` socket wire contract for same-origin WebSocket & channel
//! socket bridging (`#122`).
//!
//! Any userspace WASI process (GUI app or headless CLI) connects to `/run/ws.sock` via standard
//! `AF_UNIX` `SOCK_STREAM`, sends a length-prefixed [`WsSocketReq`] (`[u32_be len][json]`), reads
//! a [`WsSocketResp`], and—on `Connect`—exchanges length-prefixed [`WsFrame`] frames
//! (`[u8 tag][u32_be len][payload]`) directly over the socket until closed.

use crate::{Errno, Error};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

/// Public local Unix stream socket served by the host WebSocket bridge (`0666`).
pub const WS_SOCK: &str = "/run/ws.sock";

/// Hard upper bound for a single WebSocket control or message frame (256 KiB).
pub const WS_FRAME_MAX_BYTES: usize = 256 * 1024;

/// Frame tags used after `WsSocketReq::Connect` succeeds.
pub const WS_TAG_TEXT: u8 = 0x01;
pub const WS_TAG_BINARY: u8 = 0x02;
pub const WS_TAG_CLOSE: u8 = 0x03;

/// Initial request sent over a freshly connected `/run/ws.sock` stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum WsSocketReq {
    /// Upgrade this Unix stream into a live WebSocket connected to same-origin `path`
    /// (must start with `/api/ws/`).
    Connect { path: String },
    /// Perform a single JSON REST request against same-origin `/api/ws/...` and close.
    Http {
        method: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<Value>,
    },
}

/// Reply returned by `/run/ws.sock` before switching to framed WebSocket traffic (or closing).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WsSocketResp {
    Connected {},
    HttpReply {
        status: u16,
        body: Value,
    },
    Error {
        errno: Errno,
        message: String,
    },
}

/// Framed WebSocket message exchanged after `WsSocketResp::Connected`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Close { code: u16, reason: String },
}

/// Validate that a requested `/run/ws.sock` path stays strictly under same-origin `/api/ws/`.
pub fn valid_ws_path(path: &str) -> bool {
    (path == "/api/ws" || path.starts_with("/api/ws/"))
        && path.len() <= 512
        && !path.contains("..")
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Validate a channel slug (`[a-z0-9][a-z0-9._-]{0,63}`).
pub fn valid_channel_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Encode a length-prefixed JSON control message (`[u32_be len][json]`).
pub fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let payload =
        serde_json::to_vec(value).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?;
    if payload.is_empty() || payload.len() > WS_FRAME_MAX_BYTES {
        return Err(Error::because(Errno::E2BIG, "ws control frame out of bounds"));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a JSON control frame payload.
pub fn decode_json_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, Error> {
    if payload.is_empty() || payload.len() > WS_FRAME_MAX_BYTES {
        return Err(Error::because(Errno::EINVAL, "ws control frame out of bounds"));
    }
    serde_json::from_slice(payload).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))
}

/// Encode a [`WsFrame`] as `[u8 tag][u32_be len][payload]`.
pub fn encode_ws_frame(frame: &WsFrame) -> Result<Vec<u8>, Error> {
    let (tag, body): (u8, Vec<u8>) = match frame {
        WsFrame::Text(s) => (WS_TAG_TEXT, s.as_bytes().to_vec()),
        WsFrame::Binary(b) => (WS_TAG_BINARY, b.clone()),
        WsFrame::Close { code, reason } => {
            let mut b = Vec::with_capacity(2 + reason.len());
            b.extend_from_slice(&code.to_be_bytes());
            b.extend_from_slice(reason.as_bytes());
            (WS_TAG_CLOSE, b)
        }
    };
    if body.len() > WS_FRAME_MAX_BYTES {
        return Err(Error::because(Errno::EMSGSIZE, "ws frame exceeds limit"));
    }
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Try decoding one complete [`WsFrame`] from the front of `buf`, returning `(frame, bytes_consumed)`.
pub fn try_decode_ws_frame(buf: &[u8]) -> Result<Option<(WsFrame, usize)>, Error> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let tag = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > WS_FRAME_MAX_BYTES {
        return Err(Error::because(Errno::EMSGSIZE, "ws frame exceeds limit"));
    }
    let total = 5 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let payload = &buf[5..total];
    let frame = match tag {
        WS_TAG_TEXT => {
            let s = String::from_utf8(payload.to_vec())
                .map_err(|_| Error::because(Errno::EINVAL, "invalid utf-8 ws text frame"))?;
            WsFrame::Text(s)
        }
        WS_TAG_BINARY => WsFrame::Binary(payload.to_vec()),
        WS_TAG_CLOSE => {
            let code = if payload.len() >= 2 {
                u16::from_be_bytes([payload[0], payload[1]])
            } else {
                1000
            };
            let reason = if payload.len() > 2 {
                String::from_utf8_lossy(&payload[2..]).into_owned()
            } else {
                String::new()
            };
            WsFrame::Close { code, reason }
        }
        _ => return Err(Error::because(Errno::EINVAL, "unknown ws frame tag")),
    };
    Ok(Some((frame, total)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_ctl_frames_and_paths_round_trip() {
        assert!(valid_ws_path("/api/ws/channels"));
        assert!(valid_ws_path("/api/ws/channels/talk-1?kind=present"));
        assert!(!valid_ws_path("/api/fs"));
        assert!(!valid_ws_path("/api/ws/../fs"));
        assert!(valid_channel_name("talk-1"));
        assert!(!valid_channel_name("-bad"));
        assert!(!valid_channel_name("BadName"));

        let req = WsSocketReq::Connect {
            path: "/api/ws/channels/demo".into(),
        };
        let encoded = encode_json_frame(&req).unwrap();
        let len = u32::from_be_bytes(encoded[..4].try_into().unwrap()) as usize;
        assert_eq!(decode_json_frame::<WsSocketReq>(&encoded[4..4 + len]).unwrap(), req);

        for frame in [
            WsFrame::Text(r#"{"op":"publish","payload":{"hi":1}}"#.into()),
            WsFrame::Binary(vec![1, 2, 3, 4]),
            WsFrame::Close {
                code: 1000,
                reason: "done".into(),
            },
        ] {
            let bytes = encode_ws_frame(&frame).unwrap();
            let (decoded, used) = try_decode_ws_frame(&bytes).unwrap().unwrap();
            assert_eq!(decoded, frame);
            assert_eq!(used, bytes.len());
            assert!(try_decode_ws_frame(&bytes[..bytes.len() - 1]).unwrap().is_none());
        }
    }
}
