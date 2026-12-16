//! NUL-delimited (`\0`) Varlink wire framing, standard call/reply/error messages,
//! and remote authentication envelope handling.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};

/// Maximum wire size (in bytes, including the trailing NUL delimiter) of a single
/// Varlink JSON frame (`4 MiB`).
pub const MAX_VARLINK_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum permitted length of a compact JWT inside [`RemoteAuthEnvelope::bearer_jwt`].
pub const MAX_BEARER_JWT_BYTES: usize = 16 * 1024;

/// Reserved parameter key used to carry [`RemoteAuthEnvelope`] inside a remote
/// [`VarlinkCall::parameters`] object. Always stripped before invoking method handlers.
pub const REMOTE_AUTH_PARAM_KEY: &str = "_auth";

// ---------------------------------------------------------------------------
// Standard Varlink & systemd Error Names
// ---------------------------------------------------------------------------

pub const ERR_INTERFACE_NOT_FOUND: &str = "org.varlink.service.InterfaceNotFound";
pub const ERR_METHOD_NOT_FOUND: &str = "org.varlink.service.MethodNotFound";
pub const ERR_METHOD_NOT_IMPLEMENTED: &str = "org.varlink.service.MethodNotImplemented";
pub const ERR_INVALID_PARAMETER: &str = "org.varlink.service.InvalidParameter";
pub const ERR_PERMISSION_DENIED: &str = "org.varlink.service.PermissionDenied";
pub const ERR_SYSTEMD_ERROR: &str = "io.systemd.Error";

fn default_empty_object() -> Value {
    Value::Object(Map::new())
}

const fn is_false(b: &bool) -> bool {
    !*b
}

// ---------------------------------------------------------------------------
// Wire Message Types
// ---------------------------------------------------------------------------

/// A Varlink JSON method call message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarlinkCall {
    /// Fully-qualified method name (`<interface>.<Method>`).
    pub method: String,
    /// Method input parameters (JSON object; defaults to `{}`).
    #[serde(default = "default_empty_object")]
    pub parameters: Value,
    /// Request streaming multiple replies (`continues: true` until final reply).
    #[serde(default, skip_serializing_if = "is_false")]
    pub more: bool,
    /// Fire-and-forget call; server MUST NOT send a reply.
    #[serde(default, skip_serializing_if = "is_false")]
    pub oneway: bool,
    /// Request connection protocol upgrade after reply.
    #[serde(default, skip_serializing_if = "is_false")]
    pub upgrade: bool,
}

impl VarlinkCall {
    /// Create a standard request/reply call with the given method and parameters object.
    pub fn new(method: impl Into<String>, parameters: Value) -> Self {
        Self {
            method: method.into(),
            parameters,
            more: false,
            oneway: false,
            upgrade: false,
        }
    }

    /// Create a standard request/reply call with empty `{}` parameters.
    pub fn empty(method: impl Into<String>) -> Self {
        Self::new(method, default_empty_object())
    }

    /// Split `self.method` into `(interface_name, method_name)`.
    pub fn split_method(&self) -> Option<(&str, &str)> {
        split_qualified_method(&self.method)
    }

    /// Validate wire-level invariants of a [`VarlinkCall`].
    pub fn validate(&self) -> Result<(), VarlinkError> {
        if self.split_method().is_none() {
            return Err(VarlinkError::invalid_parameter("method"));
        }
        if !self.parameters.is_object() {
            return Err(VarlinkError::invalid_parameter("parameters"));
        }
        if self.oneway && (self.more || self.upgrade) {
            return Err(VarlinkError::invalid_parameter("oneway"));
        }
        if self.more && self.upgrade {
            return Err(VarlinkError::invalid_parameter("upgrade"));
        }
        Ok(())
    }
}

/// Split a fully-qualified Varlink method name (`<interface>.<Method>`) into
/// `(interface, method)` validating basic syntax.
pub fn split_qualified_method(qualified: &str) -> Option<(&str, &str)> {
    if qualified.is_empty()
        || !qualified.is_ascii()
        || qualified.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return None;
    }
    let (iface, method) = qualified.rsplit_once('.')?;
    if !crate::idl::valid_interface_name(iface) || method.is_empty() {
        return None;
    }
    let first = method.as_bytes()[0];
    if !first.is_ascii_uppercase() || !method.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some((iface, method))
}

/// A Varlink JSON method reply message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarlinkReply {
    /// Reply output parameters (JSON object; defaults to `{}`).
    #[serde(default = "default_empty_object")]
    pub parameters: Value,
    /// When `true`, more streaming replies follow for a `more: true` call.
    #[serde(default, skip_serializing_if = "is_false")]
    pub continues: bool,
}

impl VarlinkReply {
    /// Construct a final (non-continuing) reply.
    pub fn ok(parameters: Value) -> Self {
        Self {
            parameters,
            continues: false,
        }
    }

    /// Construct a streaming intermediate reply (`continues: true`).
    pub fn continuing(parameters: Value) -> Self {
        Self {
            parameters,
            continues: true,
        }
    }
}

/// A Varlink JSON error reply message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarlinkError {
    /// Fully-qualified Varlink error name (e.g. `org.varlink.service.PermissionDenied`).
    pub error: String,
    /// Structured error parameters (JSON object; defaults to `{}`).
    #[serde(default = "default_empty_object")]
    pub parameters: Value,
}

impl VarlinkError {
    /// Construct a Varlink error with explicit name and parameter object.
    pub fn new(error: impl Into<String>, parameters: Value) -> Self {
        Self {
            error: error.into(),
            parameters,
        }
    }

    pub fn interface_not_found(interface: impl Into<String>) -> Self {
        Self::new(
            ERR_INTERFACE_NOT_FOUND,
            json!({ "interface": interface.into() }),
        )
    }

    pub fn method_not_found(method: impl Into<String>) -> Self {
        Self::new(ERR_METHOD_NOT_FOUND, json!({ "method": method.into() }))
    }

    pub fn method_not_implemented(method: impl Into<String>) -> Self {
        Self::new(
            ERR_METHOD_NOT_IMPLEMENTED,
            json!({ "method": method.into() }),
        )
    }

    pub fn invalid_parameter(parameter: impl Into<String>) -> Self {
        Self::new(
            ERR_INVALID_PARAMETER,
            json!({ "parameter": parameter.into() }),
        )
    }

    pub fn permission_denied(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        let params = if reason.is_empty() {
            default_empty_object()
        } else {
            json!({ "reason": reason })
        };
        Self::new(ERR_PERMISSION_DENIED, params)
    }

    pub fn systemd_error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(
            ERR_SYSTEMD_ERROR,
            json!({
                "code": code.into(),
                "message": message.into(),
            }),
        )
    }
}

impl fmt::Display for VarlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error, self.parameters)
    }
}

impl std::error::Error for VarlinkError {}

/// Decoded server response frame: either a normal [`VarlinkReply`] or a [`VarlinkError`].
#[derive(Clone, Debug, PartialEq)]
pub enum VarlinkResponse {
    Reply(VarlinkReply),
    Error(VarlinkError),
}

impl VarlinkResponse {
    /// Convert into a `Result<VarlinkReply, VarlinkError>`.
    pub fn into_result(self) -> Result<VarlinkReply, VarlinkError> {
        match self {
            Self::Reply(reply) => Ok(reply),
            Self::Error(err) => Err(err),
        }
    }

    /// Encode this response as a NUL-delimited Varlink wire frame.
    pub fn encode_frame(&self) -> Result<Vec<u8>, FrameError> {
        match self {
            Self::Reply(reply) => encode_frame(reply),
            Self::Error(err) => encode_frame(err),
        }
    }
}

impl From<Result<VarlinkReply, VarlinkError>> for VarlinkResponse {
    fn from(res: Result<VarlinkReply, VarlinkError>) -> Self {
        match res {
            Ok(reply) => Self::Reply(reply),
            Err(err) => Self::Error(err),
        }
    }
}

// ---------------------------------------------------------------------------
// Remote Authentication Envelope (Preamble or `_auth` Metadata)
// ---------------------------------------------------------------------------

/// Authentication metadata attached to remote Varlink sessions or calls.
///
/// Carried either in a transport connection preamble ([`RemoteTransportPreamble`])
/// or under the reserved `_auth` key of [`VarlinkCall::parameters`], which is
/// ALWAYS stripped before method parameters reach a handler.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteAuthEnvelope {
    /// RFC 9964 `ML-DSA-87` compact JWT bearer credential.
    pub bearer_jwt: String,
    /// Optional explicit target organization scope (`org:<slug>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// Optional target host identifier for host-scoped remote dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
}

impl RemoteAuthEnvelope {
    /// Validate basic syntax and length bounds of the remote auth envelope.
    pub fn validate(&self) -> Result<(), VarlinkError> {
        if self.bearer_jwt.is_empty()
            || self.bearer_jwt.len() > MAX_BEARER_JWT_BYTES
            || !self.bearer_jwt.is_ascii()
            || self
                .bearer_jwt
                .bytes()
                .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(VarlinkError::permission_denied(
                "invalid or missing bearer_jwt in remote auth envelope",
            ));
        }
        if let Some(ref org_id) = self.org_id
            && (org_id.is_empty()
                || org_id.len() > 128
                || org_id
                    .chars()
                    .any(|c| c == '\0' || c.is_control() || c.is_whitespace()))
        {
            return Err(VarlinkError::invalid_parameter("_auth.org_id"));
        }
        if let Some(ref host) = self.target_host
            && (host.is_empty()
                || host.len() > 256
                || host
                    .chars()
                    .any(|c| c == '\0' || c.is_control() || c.is_whitespace()))
        {
            return Err(VarlinkError::invalid_parameter("_auth.target_host"));
        }
        Ok(())
    }
}

/// Optional connection-start preamble frame for remote Varlink transports
/// (`os_strict` TLS 1.3 or `pqc-tunnel` Stream).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteTransportPreamble {
    pub auth: RemoteAuthEnvelope,
}

/// Attach a [`RemoteAuthEnvelope`] into `call.parameters["_auth"]`.
pub fn attach_remote_auth(
    call: &mut VarlinkCall,
    auth: RemoteAuthEnvelope,
) -> Result<(), VarlinkError> {
    auth.validate()?;
    let Some(obj) = call.parameters.as_object_mut() else {
        return Err(VarlinkError::invalid_parameter("parameters"));
    };
    let val = serde_json::to_value(auth).map_err(|_| VarlinkError::invalid_parameter("_auth"))?;
    obj.insert(REMOTE_AUTH_PARAM_KEY.to_owned(), val);
    Ok(())
}

/// Remove and parse any `_auth` entry from a parameter object so method handlers
/// NEVER observe transport authentication metadata.
pub fn strip_remote_auth_from_params(
    params: &mut Value,
) -> Result<Option<RemoteAuthEnvelope>, VarlinkError> {
    let Some(obj) = params.as_object_mut() else {
        return Err(VarlinkError::invalid_parameter("parameters"));
    };
    let Some(raw) = obj.remove(REMOTE_AUTH_PARAM_KEY) else {
        return Ok(None);
    };
    let env: RemoteAuthEnvelope =
        serde_json::from_value(raw).map_err(|_| VarlinkError::invalid_parameter("_auth"))?;
    env.validate()?;
    Ok(Some(env))
}

/// Extract and strip `_auth` from `call.parameters` before handing the call to a method handler.
pub fn extract_and_strip_remote_auth(
    call: &mut VarlinkCall,
) -> Result<Option<RemoteAuthEnvelope>, VarlinkError> {
    strip_remote_auth_from_params(&mut call.parameters)
}

// ---------------------------------------------------------------------------
// Bounded NUL-Delimited Framing Codec
// ---------------------------------------------------------------------------

/// Errors produced while reading, writing, or decoding NUL-delimited Varlink wire frames.
#[derive(Debug)]
pub enum FrameError {
    EmptyFrame,
    FrameTooLarge { max: usize },
    EmbeddedNul,
    MissingNulTerminator,
    UnexpectedEof,
    InvalidUtf8(std::str::Utf8Error),
    InvalidJson(String),
    InvalidMessage(String),
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => write!(f, "empty Varlink frame"),
            Self::FrameTooLarge { max } => {
                write!(f, "Varlink frame exceeds maximum allowed {max} bytes")
            }
            Self::EmbeddedNul => write!(f, "embedded NUL byte inside Varlink frame payload"),
            Self::MissingNulTerminator => {
                write!(f, "Varlink frame missing trailing NUL (0x00) delimiter")
            }
            Self::UnexpectedEof => {
                write!(f, "unexpected EOF before Varlink NUL delimiter")
            }
            Self::InvalidUtf8(e) => write!(f, "invalid UTF-8 in Varlink frame: {e}"),
            Self::InvalidJson(e) => write!(f, "invalid JSON in Varlink frame: {e}"),
            Self::InvalidMessage(e) => write!(f, "invalid Varlink message: {e}"),
            Self::Io(e) => write!(f, "I/O error reading/writing Varlink frame: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Frame an already-serialized JSON payload with a trailing NUL (`\0`), enforcing
/// [`MAX_VARLINK_FRAME_BYTES`] and rejecting empty payloads or embedded NUL bytes.
pub fn encode_frame_bytes(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() >= MAX_VARLINK_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            max: MAX_VARLINK_FRAME_BYTES,
        });
    }
    if payload.contains(&0) {
        return Err(FrameError::EmbeddedNul);
    }
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.extend_from_slice(payload);
    out.push(0);
    Ok(out)
}

/// Serialize `msg` as JSON and frame it with a trailing NUL (`\0`) byte.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(msg).map_err(|e| FrameError::InvalidJson(e.to_string()))?;
    encode_frame_bytes(&payload)
}

/// Validate a single complete NUL-terminated wire frame and return the JSON payload slice
/// without the trailing NUL delimiter.
pub fn decode_frame_bytes(frame: &[u8]) -> Result<&[u8], FrameError> {
    if frame.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if frame.len() > MAX_VARLINK_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            max: MAX_VARLINK_FRAME_BYTES,
        });
    }
    let Some((&last, payload)) = frame.split_last() else {
        return Err(FrameError::EmptyFrame);
    };
    if last != 0 {
        return Err(FrameError::MissingNulTerminator);
    }
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.contains(&0) {
        return Err(FrameError::EmbeddedNul);
    }
    let _ = std::str::from_utf8(payload).map_err(FrameError::InvalidUtf8)?;
    Ok(payload)
}

/// Decode a single complete NUL-terminated Varlink frame into `T`.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, FrameError> {
    let payload = decode_frame_bytes(frame)?;
    serde_json::from_slice(payload).map_err(|e| FrameError::InvalidJson(e.to_string()))
}

/// Decode and validate a single NUL-terminated [`VarlinkCall`] frame.
pub fn decode_call_frame(frame: &[u8]) -> Result<VarlinkCall, FrameError> {
    let call: VarlinkCall = decode_frame(frame)?;
    call.validate()
        .map_err(|e| FrameError::InvalidMessage(e.to_string()))?;
    Ok(call)
}

/// Decode a single NUL-terminated server response frame into [`VarlinkResponse`].
pub fn decode_response_frame(frame: &[u8]) -> Result<VarlinkResponse, FrameError> {
    let payload = decode_frame_bytes(frame)?;
    let val: Value =
        serde_json::from_slice(payload).map_err(|e| FrameError::InvalidJson(e.to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(FrameError::InvalidMessage(
            "Varlink response must be a JSON object".into(),
        ));
    };
    if obj.contains_key("error") {
        let err: VarlinkError =
            serde_json::from_value(val).map_err(|e| FrameError::InvalidJson(e.to_string()))?;
        if !err.parameters.is_object() {
            return Err(FrameError::InvalidMessage(
                "Varlink error parameters must be a JSON object".into(),
            ));
        }
        Ok(VarlinkResponse::Error(err))
    } else {
        let reply: VarlinkReply =
            serde_json::from_value(val).map_err(|e| FrameError::InvalidJson(e.to_string()))?;
        if !reply.parameters.is_object() {
            return Err(FrameError::InvalidMessage(
                "Varlink reply parameters must be a JSON object".into(),
            ));
        }
        Ok(VarlinkResponse::Reply(reply))
    }
}

/// Write a single NUL-delimited Varlink frame to `writer` and flush.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), FrameError> {
    let frame = encode_frame(msg)?;
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

/// Read the next NUL-delimited raw JSON payload (excluding the NUL delimiter) from a
/// buffered reader without ever buffering more than [`MAX_VARLINK_FRAME_BYTES`].
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub fn read_frame_raw<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut payload = Vec::new();
    let max_payload = MAX_VARLINK_FRAME_BYTES - 1;
    loop {
        let chunk = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::Io(e)),
        };
        if chunk.is_empty() {
            if payload.is_empty() {
                return Ok(None);
            }
            return Err(FrameError::UnexpectedEof);
        }
        if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
            if payload.len().saturating_add(nul_pos) > max_payload {
                reader.consume(nul_pos + 1);
                return Err(FrameError::FrameTooLarge {
                    max: MAX_VARLINK_FRAME_BYTES,
                });
            }
            payload.extend_from_slice(&chunk[..nul_pos]);
            reader.consume(nul_pos + 1);
            if payload.is_empty() {
                return Err(FrameError::EmptyFrame);
            }
            let _ = std::str::from_utf8(&payload).map_err(FrameError::InvalidUtf8)?;
            return Ok(Some(payload));
        }
        let chunk_len = chunk.len();
        if payload.len().saturating_add(chunk_len) > max_payload {
            reader.consume(chunk_len);
            return Err(FrameError::FrameTooLarge {
                max: MAX_VARLINK_FRAME_BYTES,
            });
        }
        payload.extend_from_slice(chunk);
        reader.consume(chunk_len);
    }
}

/// Read and deserialize the next NUL-delimited Varlink frame from a buffered reader.
pub fn read_frame<R: BufRead, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, FrameError> {
    let Some(payload) = read_frame_raw(reader)? else {
        return Ok(None);
    };
    serde_json::from_slice(&payload)
        .map(Some)
        .map_err(|e| FrameError::InvalidJson(e.to_string()))
}

/// Streaming bounded NUL-delimited Varlink frame reader supporting pipelined messages.
///
/// Once a frame exceeds [`MAX_VARLINK_FRAME_BYTES`], the reader latches a permanent `poisoned`
/// state so unconsumed tail bytes from the oversized frame can never be misinterpreted as a
/// subsequent Varlink message.
pub struct VarlinkFrameReader<R: Read> {
    inner: BufReader<R>,
    poisoned: bool,
}

impl<R: Read> VarlinkFrameReader<R> {
    /// Wrap `reader` in a bounded Varlink frame reader.
    pub fn new(reader: R) -> Self {
        Self {
            inner: BufReader::new(reader),
            poisoned: false,
        }
    }

    /// Returns `true` if this reader has been permanently poisoned by an oversized frame.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn read_raw_checked(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if self.poisoned {
            return Err(FrameError::FrameTooLarge {
                max: MAX_VARLINK_FRAME_BYTES,
            });
        }
        match read_frame_raw(&mut self.inner) {
            Ok(frame) => Ok(frame),
            Err(FrameError::FrameTooLarge { max }) => {
                self.poisoned = true;
                Err(FrameError::FrameTooLarge { max })
            }
            Err(err) => Err(err),
        }
    }

    /// Read the next NUL-delimited frame decoded as `T`.
    pub fn read_next<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FrameError> {
        let Some(payload) = self.read_raw_checked()? else {
            return Ok(None);
        };
        serde_json::from_slice(&payload)
            .map(Some)
            .map_err(|e| FrameError::InvalidJson(e.to_string()))
    }

    /// Read and validate the next [`VarlinkCall`].
    pub fn read_call(&mut self) -> Result<Option<VarlinkCall>, FrameError> {
        let Some(call) = self.read_next::<VarlinkCall>()? else {
            return Ok(None);
        };
        call.validate()
            .map_err(|e| FrameError::InvalidMessage(e.to_string()))?;
        Ok(Some(call))
    }

    /// Read the next [`VarlinkResponse`].
    pub fn read_response(&mut self) -> Result<Option<VarlinkResponse>, FrameError> {
        let Some(mut payload) = self.read_raw_checked()? else {
            return Ok(None);
        };
        payload.push(0);
        decode_response_frame(&payload).map(Some)
    }

    /// Unwrap the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }
}

/// Drain all complete NUL-terminated raw frames (including trailing NUL) from an
/// incremental byte buffer, keeping any incomplete trailing prefix in `buf`.
///
/// Fails closed with [`FrameError::FrameTooLarge`] if any frame or buffered incomplete
/// prefix exceeds [`MAX_VARLINK_FRAME_BYTES`].
pub fn drain_wire_frames(buf: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, FrameError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while let Some(rel_nul) = buf[offset..].iter().position(|&b| b == 0) {
        let frame_len = rel_nul + 1;
        if frame_len > MAX_VARLINK_FRAME_BYTES {
            buf.clear();
            return Err(FrameError::FrameTooLarge {
                max: MAX_VARLINK_FRAME_BYTES,
            });
        }
        if rel_nul == 0 {
            buf.drain(..offset + 1);
            return Err(FrameError::EmptyFrame);
        }
        frames.push(buf[offset..offset + frame_len].to_vec());
        offset += frame_len;
    }
    if offset > 0 {
        buf.drain(..offset);
    }
    if buf.len() >= MAX_VARLINK_FRAME_BYTES {
        buf.clear();
        return Err(FrameError::FrameTooLarge {
            max: MAX_VARLINK_FRAME_BYTES,
        });
    }
    Ok(frames)
}
