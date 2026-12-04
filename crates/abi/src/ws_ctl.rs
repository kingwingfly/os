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

    #[test]
    fn ws_path_channel_and_frame_bounds_reject_malformed_inputs() {
        // Exact `/api/ws` allowed, `/api/ws2` rejected, 512B boundary, spaces/control/`..` rejected.
        assert!(valid_ws_path("/api/ws"));
        assert!(valid_ws_path("/api/ws/"));
        let max_path = format!("/api/ws/{}", "a".repeat(512 - "/api/ws/".len()));
        assert_eq!(max_path.len(), 512);
        assert!(valid_ws_path(&max_path));
        assert!(!valid_ws_path(&format!("{max_path}a")));
        for bad_path in [
            "",
            "/api/ws2",
            "/api/ws2/channels",
            "/api/ws/has space",
            "/api/ws/has\nnewline",
            "/api/ws/has\0nul",
            "/api/ws/channels/..",
            "/api/ws/a..b",
        ] {
            assert!(!valid_ws_path(bad_path), "expected invalid path {bad_path:?}");
        }

        // Channel names: empty, 64 vs 65 chars, leading `.` / `_` / `-`.
        assert!(valid_channel_name("a"));
        assert!(valid_channel_name("0"));
        let max_ch = "a".repeat(64);
        assert!(valid_channel_name(&max_ch));
        assert!(!valid_channel_name(&format!("{max_ch}a")));
        for bad_ch in ["", ".dot", "_under", "-dash", "a/b", "a b", "Upper"] {
            assert!(!valid_channel_name(bad_ch), "expected invalid channel {bad_ch:?}");
        }

        // JSON control frame bounds (`E2BIG` on encode, `EINVAL` on empty/oversized decode) and `deny_unknown_fields`.
        let oversized_req = WsSocketReq::Connect {
            path: "a".repeat(WS_FRAME_MAX_BYTES),
        };
        assert_eq!(encode_json_frame(&oversized_req).unwrap_err().errno, Errno::E2BIG);
        assert_eq!(
            decode_json_frame::<WsSocketReq>(&[]).unwrap_err().errno,
            Errno::EINVAL
        );
        assert_eq!(
            decode_json_frame::<WsSocketReq>(&vec![b' '; WS_FRAME_MAX_BYTES + 1])
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        assert!(
            decode_json_frame::<WsSocketReq>(
                br#"{"op":"connect","path":"/api/ws/channels/a","extra":1}"#
            )
            .is_err()
        );
        assert!(
            decode_json_frame::<WsSocketResp>(br#"{"kind":"connected","extra":true}"#).is_err()
        );
        let http_req = WsSocketReq::Http {
            method: "POST".into(),
            path: "/api/ws/channels".into(),
            body: Some(serde_json::json!({"name": "demo"})),
        };
        let http_bytes = encode_json_frame(&http_req).unwrap();
        assert_eq!(
            decode_json_frame::<WsSocketReq>(&http_bytes[4..]).unwrap(),
            http_req
        );

        // WsFrame size bounds (`EMSGSIZE`), partial headers, unknown tags, bad UTF-8, short Close, pipelining.
        let max_bin = encode_ws_frame(&WsFrame::Binary(vec![7u8; WS_FRAME_MAX_BYTES])).unwrap();
        let (dec_max, used_max) = try_decode_ws_frame(&max_bin).unwrap().unwrap();
        assert_eq!(used_max, max_bin.len());
        assert!(matches!(dec_max, WsFrame::Binary(v) if v.len() == WS_FRAME_MAX_BYTES));

        let over_bin = WsFrame::Binary(vec![0u8; WS_FRAME_MAX_BYTES + 1]);
        assert_eq!(encode_ws_frame(&over_bin).unwrap_err().errno, Errno::EMSGSIZE);

        // Partial header (0..=4 bytes) returns Ok(None).
        for partial_len in 0..=4 {
            assert!(try_decode_ws_frame(&max_bin[..partial_len]).unwrap().is_none());
        }

        // Declared frame length > WS_FRAME_MAX_BYTES returns EMSGSIZE immediately on 5-byte header.
        let mut huge_hdr = vec![WS_TAG_BINARY];
        huge_hdr.extend_from_slice(&((WS_FRAME_MAX_BYTES as u32) + 1).to_be_bytes());
        assert_eq!(
            try_decode_ws_frame(&huge_hdr).unwrap_err().errno,
            Errno::EMSGSIZE
        );

        // Unknown tag -> EINVAL.
        let unknown_tag = [0x99u8, 0, 0, 0, 0];
        assert_eq!(
            try_decode_ws_frame(&unknown_tag).unwrap_err().errno,
            Errno::EINVAL
        );

        // Invalid UTF-8 in Text frame -> EINVAL.
        let bad_utf8 = [WS_TAG_TEXT, 0, 0, 0, 2, 0xff, 0xfe];
        assert_eq!(
            try_decode_ws_frame(&bad_utf8).unwrap_err().errno,
            Errno::EINVAL
        );

        // 0-byte and 1-byte Close payloads default to code 1000 and empty reason.
        let close_0 = [WS_TAG_CLOSE, 0, 0, 0, 0];
        assert_eq!(
            try_decode_ws_frame(&close_0).unwrap().unwrap(),
            (
                WsFrame::Close {
                    code: 1000,
                    reason: String::new()
                },
                5
            )
        );
        let close_1 = [WS_TAG_CLOSE, 0, 0, 0, 1, 0x03];
        assert_eq!(
            try_decode_ws_frame(&close_1).unwrap().unwrap(),
            (
                WsFrame::Close {
                    code: 1000,
                    reason: String::new()
                },
                6
            )
        );
        let close_2 = [WS_TAG_CLOSE, 0, 0, 0, 2, 0x03, 0xe9]; // 1001
        assert_eq!(
            try_decode_ws_frame(&close_2).unwrap().unwrap(),
            (
                WsFrame::Close {
                    code: 1001,
                    reason: String::new()
                },
                7
            )
        );

        // Pipelined frames decode sequentially with exact byte offsets.
        let f1 = WsFrame::Text("one".into());
        let f2 = WsFrame::Binary(vec![9, 8]);
        let mut stream = encode_ws_frame(&f1).unwrap();
        let f1_len = stream.len();
        stream.extend_from_slice(&encode_ws_frame(&f2).unwrap());
        let (d1, u1) = try_decode_ws_frame(&stream).unwrap().unwrap();
        assert_eq!((d1, u1), (f1, f1_len));
        let (d2, u2) = try_decode_ws_frame(&stream[u1..]).unwrap().unwrap();
        assert_eq!((d2, u2), (f2, stream.len() - f1_len));
    }
}
