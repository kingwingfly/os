//! Sandboxed `SurfaceKind::Document` bundle verifier, strict CSP custom-protocol server,
//! navigation firewall, and typed `window.gui` IPC codec (#148 Phase 3).
//!
//! Security invariants (matching `web/gui/document-frame.js`):
//! - Re-verifies `VerifiedDocument` SHA-384 (`script_sha384` and `style_sha384`) before serving.
//! - Isolates every Document surface into its own unguessable per-surface origin
//!   `os-surface://s-<surface_id>-<128bit-nonce>/` with ephemeral (`incognito`) WebKitGTK storage.
//! - Enforces strict CSP (`default-src 'none'; script-src 'self'; connect-src 'none'; frame-src 'none';
//!   object-src 'none'; base-uri 'none'; form-action 'none'`).
//! - Blocks all external navigation (`http://`, `https://`, `file://`, `javascript:`, `data:`,
//!   cross-surface `os-surface://` origins) and all popups (`NewWindowResponse::Deny`).
//! - Authenticates every WebView->Host IPC message with a per-surface secret `ipc_token`, enforces
//!   strict `#[serde(deny_unknown_fields)]` schemas and byte ceilings, and never exposes host paths
//!   or PQC vault secrets to untrusted Document JS.

use os_gui_proto::{
    HitRegion, InputEvent, KeyInput, MAX_CLIPBOARD, MAX_DOCUMENT_MESSAGE, Shortcut, SurfaceId,
    VerifiedDocument, sha384_hex,
};
use serde::Deserialize;
use std::sync::Arc;

/// Custom URI scheme used for per-surface sandboxed Document origins (`os-surface://s-<id>-<nonce>/`).
pub const DOCUMENT_URI_SCHEME: &str = "os-surface";

/// Strict Content Security Policy applied both as an HTTP header and a `<meta>` tag on every
/// Document surface.
pub const DOCUMENT_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'";

/// Maximum raw IPC JSON payload accepted from a Document WebView (`6 * MAX_CLIPBOARD + 2048`).
pub const MAX_DOCUMENT_IPC_BYTES: usize = 6 * MAX_CLIPBOARD + 2048;

/// Maximum pinned asset range read length (`1 MiB`), matching `os-native` and `document-frame.js`.
pub const MAX_DOCUMENT_ASSET_RANGE: u32 = 1 << 20;

/// Map a canonical built-in OS GUI `app_id` to its default launch argv.
/// Unknown IDs fail closed (`None`).
pub fn builtin_app_launch_argv(app_id: &str) -> Option<Vec<String>> {
    match app_id {
        "terminal" => Some(vec!["/usr/bin/terminal".into()]),
        "files" => Some(vec!["/usr/bin/files".into()]),
        "mounts" => Some(vec!["/usr/bin/mounts".into()]),
        "editor" => Some(vec!["/usr/bin/editor".into(), "/tmp/untitled.txt".into()]),
        "preview" | "manual" => Some(vec!["/usr/bin/preview".into(), "--manual".into()]),
        "settings" => Some(vec!["/usr/bin/settings".into()]),
        "present" | "present-app" => Some(vec!["/usr/bin/present-app".into()]),
        "sysmon" => Some(vec!["/usr/bin/sysmon".into()]),
        _ => None,
    }
}

/// Map a canonical built-in OS GUI `app_id` to its immutable `/usr/bin/*` executable path.
/// Unknown IDs fail closed (`None`).
pub fn builtin_app_exec_path(app_id: &str) -> Option<&'static str> {
    match app_id {
        "terminal" => Some("/usr/bin/terminal"),
        "files" => Some("/usr/bin/files"),
        "mounts" => Some("/usr/bin/mounts"),
        "editor" => Some("/usr/bin/editor"),
        "preview" | "manual" => Some("/usr/bin/preview"),
        "settings" => Some("/usr/bin/settings"),
        "present" | "present-app" => Some("/usr/bin/present-app"),
        "sysmon" => Some("/usr/bin/sysmon"),
        _ => None,
    }
}

/// All 8 built-in OS GUI applications supported in Rootless and Desktop modes.
pub const BUILTIN_GUI_APPS: &[(&str, &str)] = &[
    ("terminal", "/usr/bin/terminal"),
    ("files", "/usr/bin/files"),
    ("mounts", "/usr/bin/mounts"),
    ("editor", "/usr/bin/editor"),
    ("preview", "/usr/bin/preview"),
    ("settings", "/usr/bin/settings"),
    ("present-app", "/usr/bin/present-app"),
    ("sysmon", "/usr/bin/sysmon"),
];

/// Generate a 128-bit lowercase hex capability token from OS CSPRNG.
pub fn random_token_hex() -> Result<String, String> {
    let mut raw = [0u8; 16];
    os_native::dev_backend::fill_os_random(&mut raw)
        .map_err(|e| format!("CSPRNG failed generating Document token: {e:?}"))?;
    Ok(hex_lower(&raw))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time string comparison for per-surface IPC capability tokens.
pub(crate) fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Standard RFC 4648 base64 encoder (zero extra crate dependencies).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Verified, immutable, ready-to-serve Document surface bundle isolated to one random origin.
#[derive(Clone, Debug)]
pub struct PreparedDocumentBundle {
    pub surface_id: SurfaceId,
    pub origin_host: String,
    pub ipc_token: String,
    pub dispatch_hook: String,
    pub index_html: Arc<Vec<u8>>,
    pub app_css: Arc<Vec<u8>>,
    pub bridge_js: Arc<Vec<u8>>,
    pub app_js: Arc<Vec<u8>>,
}

impl PreparedDocumentBundle {
    /// Re-verify SHA-384 digests of `verified.bundle.{js,css}` and build the sandboxed
    /// custom-protocol bundle assets (`index.html`, `app.css`, `bridge.js`, `app.js`).
    pub fn prepare(
        surface_id: SurfaceId,
        verified: &VerifiedDocument,
        initial_theme: &str,
    ) -> Result<Self, String> {
        let actual_js = sha384_hex(verified.bundle.js.as_bytes());
        if actual_js != verified.script_sha384 {
            return Err(format!(
                "Document surface {surface_id} JS SHA-384 mismatch (expected {}, got {actual_js})",
                verified.script_sha384
            ));
        }
        let actual_css = sha384_hex(verified.bundle.css.as_bytes());
        if actual_css != verified.style_sha384 {
            return Err(format!(
                "Document surface {surface_id} CSS SHA-384 mismatch (expected {}, got {actual_css})",
                verified.style_sha384
            ));
        }

        let origin_nonce = random_token_hex()?;
        let ipc_token = random_token_hex()?;
        let dispatch_nonce = random_token_hex()?;
        let origin_host = format!("s-{surface_id}-{origin_nonce}");
        let dispatch_hook = format!("__osGuiDispatch_{dispatch_nonce}");
        let theme = if initial_theme == "dark" {
            "dark"
        } else {
            "light"
        };

        let escaped_html_json = serde_json::to_string(&verified.bundle.html)
            .map_err(|e| format!("serialize bundle html: {e}"))?
            .replace('<', "\\u003c");

        let index_html = format!(
            "<!doctype html>\
             <html data-theme=\"{theme}\">\
             <head>\
             <meta charset=\"utf-8\">\
             <meta http-equiv=\"Content-Security-Policy\" content=\"{DOCUMENT_CSP}\">\
             <link rel=\"stylesheet\" href=\"/app.css\">\
             </head>\
             <body>\
             <script type=\"application/json\" id=\"os-gui-html\">{escaped_html_json}</script>\
             <script src=\"/bridge.js\"></script>\
             <script src=\"/app.js\"></script>\
             </body>\
             </html>"
        );
        let bridge_js = build_window_gui_bridge_js(&ipc_token, &dispatch_hook);

        Ok(Self {
            surface_id,
            origin_host,
            ipc_token,
            dispatch_hook,
            index_html: Arc::new(index_html.into_bytes()),
            app_css: Arc::new(verified.bundle.css.as_bytes().to_vec()),
            bridge_js: Arc::new(bridge_js.into_bytes()),
            app_js: Arc::new(verified.bundle.js.as_bytes().to_vec()),
        })
    }

    pub fn entry_url(&self) -> String {
        format!("{DOCUMENT_URI_SCHEME}://{}/index.html", self.origin_host)
    }

    /// Serve a custom-protocol request strictly scoped to this surface's origin.
    /// Returns `(http_status, content_type, body)`.
    pub fn serve_request(&self, uri: &str) -> (u16, &'static str, Vec<u8>) {
        let Some(path) = parse_surface_request_path(&self.origin_host, uri) else {
            return (403, "text/plain; charset=utf-8", b"Forbidden".to_vec());
        };
        match path {
            "/" | "/index.html" => (200, "text/html; charset=utf-8", (*self.index_html).clone()),
            "/app.css" => (200, "text/css; charset=utf-8", (*self.app_css).clone()),
            "/bridge.js" => (
                200,
                "application/javascript; charset=utf-8",
                (*self.bridge_js).clone(),
            ),
            "/app.js" => (
                200,
                "application/javascript; charset=utf-8",
                (*self.app_js).clone(),
            ),
            _ => (404, "text/plain; charset=utf-8", b"Not Found".to_vec()),
        }
    }
}

/// Extract the clean path from `uri` iff it strictly targets `os-surface://<origin_host>/...`
/// with zero path traversal (`..`).
fn parse_surface_request_path<'a>(origin_host: &str, uri: &'a str) -> Option<&'a str> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case(DOCUMENT_URI_SCHEME) {
        return None;
    }
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let (host, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, "/"),
    };
    if !host.eq_ignore_ascii_case(origin_host) {
        return None;
    }
    if path.contains("..") || path.contains('\\') || path.contains('\0') {
        return None;
    }
    Some(path)
}

/// Strict WebView navigation firewall: permits ONLY the surface's own initial `/index.html`
/// document (`os-surface://<origin_host>/index.html` or `/`) and denies EVERY external URL
/// (`http://`, `https://`, `file://`, `javascript:`, `data:`, `blob:`, cross-surface origins).
pub fn is_allowed_surface_navigation(origin_host: &str, url: &str) -> bool {
    matches!(
        parse_surface_request_path(origin_host, url),
        Some("/" | "/index.html")
    )
}

/// Build the hardened `/bridge.js` script that:
/// 1. Mounts verified `bundle.html` via `<template>` (preventing inline script execution),
/// 2. Captures `window.ipc.postMessage` with a closed-over per-surface `ipc_token`,
/// 3. Defines and freezes `window.gui` (`send`, `requestAssetRange`, `onmessage`, `onbinary`)
///    with identical validation/backpressure/causal ordering to `web/gui/document-frame.js`,
/// 4. Installs trusted input listeners (`focusin`, `pointer*`, `keydown`, `keyup`, `paste`,
///    blocked `copy`/`cut`/`dragover`/`drop`),
/// 5. Registers the non-enumerable secret `dispatch_hook` for host->WebView delivery.
pub fn build_window_gui_bridge_js(ipc_token: &str, dispatch_hook: &str) -> String {
    let token_json = serde_json::to_string(ipc_token).unwrap_or_else(|_| "\"\"".into());
    let hook_json = serde_json::to_string(dispatch_hook).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(function() {{
  'use strict';
  const TOKEN = {token_json};
  const HOOK = {hook_json};
  const rawIpc = window.ipc && typeof window.ipc.postMessage === 'function'
    ? window.ipc.postMessage.bind(window.ipc)
    : function() {{}};
  try {{ delete window.ipc; }} catch (_) {{}}

  const encode = TextEncoder.prototype.encode.bind(new TextEncoder());
  const defer = typeof queueMicrotask === 'function'
    ? queueMicrotask.bind(window)
    : (p => fn => p.then(fn))(Promise.resolve());

  function postEnvelope(payload) {{
    rawIpc(JSON.stringify({{ token: TOKEN, payload }}));
  }}

  function decodeBase64(b64) {{
    if (!b64) return new Uint8Array(0);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }}

  function reservedShortcut(e) {{
    if (e.isComposing || e.keyCode === 229) return null;
    if (e.altKey && !e.ctrlKey && !e.metaKey && (e.code === 'Backquote' || e.key === '`')) {{
      return e.shiftKey ? 'previous' : 'next';
    }}
    if (e.altKey && e.ctrlKey) {{
      switch (e.key) {{
        case 'ArrowLeft': return 'left';
        case 'ArrowRight': return 'right';
        case 'ArrowUp': return 'maximize';
        case 'ArrowDown': return 'restore';
        case 'l':
        case 'L': return 'lock';
        default: return null;
      }}
    }}
    return e.altKey && e.key === 'F4' ? 'close' : null;
  }}

  let onmessage = null, onbinary = null;
  let head = null, tail = null, pending = 0, serial = 0, acknowledged = 0, pasteChord = false;
  let booted = false, inHead = null, inTail = null, draining = false;

  function deliver(data) {{
    if (typeof data?.text === 'string') onmessage?.(data.text);
    else if (data && typeof data.type === 'string') onbinary?.(data);
  }}

  function drainInbox() {{
    if (draining || !booted) return;
    draining = true;
    try {{
      while (inHead) {{
        const item = inHead;
        inHead = item.next;
        if (!inHead) inTail = null;
        deliver(item.data);
      }}
    }} finally {{
      draining = false;
      if (inHead) defer(drainInbox);
    }}
  }}

  function enqueueIncoming(data) {{
    if (!booted || draining || inHead) {{
      const item = {{ data, next: null }};
      if (inTail) inTail.next = item; else inHead = item;
      inTail = item;
      if (booted && !draining) drainInbox();
      return;
    }}
    deliver(data);
  }}

  function sendControl(event) {{
    postEnvelope({{ type: 'control', serial: ++serial, event }});
  }}

  Object.defineProperty(window, 'gui', {{
    configurable: false,
    enumerable: true,
    value: Object.freeze({{
      send(text) {{
        if (typeof text !== 'string') return 'EINVAL';
        if (encode(text).byteLength > {MAX_DOCUMENT_MESSAGE}) return 'E2BIG';
        if (pending >= 128) return 'EAGAIN';
        if (serial === acknowledged) {{
          postEnvelope({{ type: 'message', text }});
        }} else {{
          const item = {{ serial, text, next: null }};
          if (tail) tail.next = item; else head = item;
          tail = item;
          pending++;
        }}
        return null;
      }},
      requestAssetRange(reqId, assetId, offset, length) {{
        if (!Number.isSafeInteger(reqId) || !Number.isSafeInteger(assetId)
          || !Number.isSafeInteger(offset) || offset < 0
          || !Number.isSafeInteger(length) || length <= 0 || length > {MAX_DOCUMENT_ASSET_RANGE}) {{
          return 'EINVAL';
        }}
        postEnvelope({{ type: 'asset_read', req_id: reqId, asset_id: assetId, offset, length }});
        return null;
      }},
      set onmessage(fn) {{ onmessage = typeof fn === 'function' ? fn : null; }},
      set onbinary(fn) {{ onbinary = typeof fn === 'function' ? fn : null; }},
    }}),
  }});

  Object.defineProperty(window, HOOK, {{
    configurable: false,
    writable: false,
    enumerable: false,
    value(msg) {{
      if (!msg || typeof msg !== 'object') return;
      if (msg.kind === 'message') {{
        enqueueIncoming({{ text: String(msg.text ?? '') }});
        return;
      }}
      if (msg.kind === 'theme') {{
        const next = msg.theme === 'dark' ? 'dark' : 'light';
        document.documentElement.dataset.theme = next;
        dispatchEvent(new CustomEvent('os-theme', {{ detail: next }}));
        return;
      }}
      if (msg.kind === 'cli-loading') {{
        dispatchEvent(new CustomEvent('os-cli-loading', {{ detail: typeof msg.label === 'string' ? msg.label : '' }}));
        return;
      }}
      if (msg.kind === 'control-result') {{
        const ack = msg.serial;
        if (!Number.isSafeInteger(ack) || ack <= acknowledged || ack > serial) return;
        acknowledged = Math.max(acknowledged, ack);
        const accepted = msg.accepted === true;
        while (head && head.serial <= ack) {{
          if (accepted && head.serial === ack) postEnvelope({{ type: 'message', text: head.text }});
          head = head.next;
          pending--;
        }}
        if (!head) tail = null;
        return;
      }}
      if (msg.kind === 'asset-range') {{
        enqueueIncoming({{
          type: 'asset-range',
          req_id: msg.req_id,
          bytes: msg.error ? null : decodeBase64(msg.bytes_b64 || ''),
          error: msg.error || undefined,
        }});
        return;
      }}
      if (msg.kind === 'asset-chunk') {{
        enqueueIncoming({{
          type: 'asset-chunk',
          asset_id: msg.asset_id,
          mime: msg.mime || undefined,
          bytes: decodeBase64(msg.bytes_b64 || ''),
        }});
        return;
      }}
      if (msg.kind === 'asset-eof') {{
        enqueueIncoming({{
          type: 'asset-eof',
          asset_id: msg.asset_id,
          mime: msg.mime || undefined,
          error: msg.error || undefined,
        }});
        return;
      }}
      if (msg.kind === 'asset-ready') {{
        enqueueIncoming({{
          type: 'asset-ready',
          asset_id: msg.asset_id,
          mime: msg.mime || '',
          size: Number(msg.size || 0),
        }});
        return;
      }}
      if (msg.kind === 'pdf-frame') {{
        enqueueIncoming({{
          type: 'pdf-frame',
          doc_id: msg.doc_id,
          page: msg.page,
          width: msg.width,
          height: msg.height,
          pixels: decodeBase64(msg.pixels_b64 || ''),
        }});
      }}
    }},
  }});

  // Mount verified static HTML markup via <template> before /app.js executes.
  const htmlNode = document.getElementById('os-gui-html');
  if (htmlNode) {{
    try {{
      const html = JSON.parse(htmlNode.textContent || '""');
      const tpl = document.createElement('template');
      tpl.innerHTML = html;
      document.body.append(tpl.content);
    }} finally {{
      htmlNode.remove();
    }}
  }}

  addEventListener('focusin', e => {{
    if (e.isTrusted) sendControl({{ op: 'focus_request' }});
  }}, true);

  addEventListener('pointerdown', e => {{
    if (!e.isTrusted || e.button !== 0) return;
    sendControl({{
      op: 'pointer_down',
      pointer_id: e.pointerId || 1,
      button: 0,
      x: Math.round(e.clientX || 0),
      y: Math.round(e.clientY || 0),
      pressed_at: Math.round(performance.timeOrigin + e.timeStamp),
    }});
  }}, true);

  addEventListener('pointermove', e => {{
    if (e.isTrusted && e.buttons) {{
      sendControl({{
        op: 'pointer_move',
        pointer_id: e.pointerId || 1,
        x: Math.round(e.clientX || 0),
        y: Math.round(e.clientY || 0),
      }});
    }}
  }}, true);

  for (const type of ['pointerup', 'pointercancel']) {{
    addEventListener(type, e => {{
      if (e.isTrusted && (type !== 'pointerup' || e.button === 0)) {{
        sendControl({{
          op: 'pointer_up',
          pointer_id: e.pointerId || 1,
          button: 0,
          x: Math.round(e.clientX || 0),
          y: Math.round(e.clientY || 0),
          canceled: type !== 'pointerup',
        }});
      }}
    }}, true);
  }}

  for (const type of ['copy', 'cut', 'paste', 'dragover', 'drop']) {{
    addEventListener(type, e => {{
      e.preventDefault();
      e.stopImmediatePropagation();
      if (type === 'paste' && e.isTrusted) {{
        pasteChord = false;
        const raw = e.clipboardData ? (e.clipboardData.getData('text/plain') || '') : '';
        const text = raw ? raw : null;
        if (text === null || encode(text).byteLength <= {MAX_DOCUMENT_ASSET_RANGE}) {{
          sendControl({{ op: 'paste', text }});
        }}
      }}
    }}, true);
  }}

  addEventListener('keydown', e => {{
    if (!e.isTrusted || e.isComposing || e.keyCode === 229) return;
    const sc = reservedShortcut(e);
    if (sc || e.key === 'Escape') {{
      if (sc) {{ e.preventDefault(); e.stopImmediatePropagation(); }}
      sendControl({{ op: 'shortcut', key: sc || 'cancel' }});
    }} else {{
      pasteChord = (e.ctrlKey || e.metaKey) && (e.key === 'v' || e.key === 'V');
      sendControl({{
        op: 'key',
        key: e.key || '',
        code: e.code || '',
        ctrl: !!e.ctrlKey,
        alt: !!e.altKey,
        shift: !!e.shiftKey,
        meta: !!e.metaKey,
        paste: false,
      }});
    }}
  }}, true);

  addEventListener('keyup', e => {{
    if (e.isTrusted && pasteChord && (e.key === 'v' || e.key === 'V')) {{
      pasteChord = false;
      sendControl({{ op: 'paste', text: null }});
    }}
  }}, true);

  document.addEventListener('DOMContentLoaded', () => {{
    defer(() => {{
      booted = true;
      drainInbox();
      postEnvelope({{ type: 'ready' }});
    }});
  }}, {{ once: true }});
}})();
"#
    )
}

/// Authenticated WebView->Host IPC envelope parsed with strict `deny_unknown_fields`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentIpcEnvelope {
    pub token: String,
    pub payload: DocumentIpcPayload,
}

/// Typed payload sent from `/bridge.js` to the native Rust host.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DocumentIpcPayload {
    Ready,
    Message {
        text: String,
    },
    AssetRead {
        req_id: u64,
        asset_id: u64,
        offset: u64,
        length: u32,
    },
    Control {
        serial: u64,
        event: DocumentControlEvent,
    },
}

/// Trusted user-input control event captured inside a Document WebView.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DocumentControlEvent {
    FocusRequest,
    PointerDown {
        pointer_id: u32,
        #[serde(default)]
        button: i16,
        #[serde(default)]
        x: i32,
        #[serde(default)]
        y: i32,
        #[serde(default)]
        pressed_at: u64,
    },
    PointerMove {
        pointer_id: u32,
        x: i32,
        y: i32,
    },
    PointerUp {
        pointer_id: u32,
        #[serde(default)]
        button: i16,
        #[serde(default)]
        x: i32,
        #[serde(default)]
        y: i32,
        #[serde(default)]
        canceled: bool,
    },
    Key {
        key: String,
        code: String,
        #[serde(default)]
        ctrl: bool,
        #[serde(default)]
        alt: bool,
        #[serde(default)]
        shift: bool,
        #[serde(default)]
        meta: bool,
        #[serde(default)]
        paste: bool,
    },
    Shortcut {
        key: String,
    },
    Paste {
        #[serde(default)]
        text: Option<String>,
    },
}

impl DocumentControlEvent {
    /// Convert a validated WebView control event into a `Boundary::Gui` v1 [`InputEvent`].
    pub fn into_input_event(self, surface_id: SurfaceId) -> Option<InputEvent> {
        match self {
            Self::FocusRequest => Some(InputEvent::FocusRequest { surface_id }),
            Self::PointerDown {
                pointer_id,
                button,
                x,
                y,
                pressed_at,
            } => Some(InputEvent::PointerDown {
                surface_id,
                hit_region: HitRegion::Content,
                x,
                y,
                pointer_id,
                timestamp_ms: pressed_at,
                button,
            }),
            Self::PointerMove { pointer_id, x, y } => Some(InputEvent::PointerMove {
                surface_id,
                pointer_id,
                x,
                y,
            }),
            Self::PointerUp {
                pointer_id,
                button,
                x,
                y,
                canceled,
            } => Some(InputEvent::PointerUp {
                surface_id,
                pointer_id,
                button,
                x,
                y,
                canceled,
            }),
            Self::Key {
                key,
                code,
                ctrl,
                alt,
                shift,
                meta,
                paste,
            } => Some(InputEvent::Key {
                surface_id,
                paste,
                input: KeyInput {
                    key,
                    code,
                    ctrl,
                    alt,
                    shift,
                    meta,
                    composing: false,
                },
            }),
            Self::Shortcut { key } => {
                let sc = match key.as_str() {
                    "next" => Shortcut::Next,
                    "previous" => Shortcut::Previous,
                    "left" => Shortcut::Left,
                    "right" => Shortcut::Right,
                    "maximize" => Shortcut::Maximize,
                    "restore" => Shortcut::Restore,
                    "cancel" => Shortcut::Cancel,
                    "close" => Shortcut::Close,
                    _ => return None,
                };
                Some(InputEvent::Shortcut {
                    surface_id,
                    key: sc,
                })
            }
            Self::Paste { text } => {
                if let Some(ref t) = text
                    && t.len() > MAX_CLIPBOARD
                {
                    return None;
                }
                Some(InputEvent::Paste { surface_id, text })
            }
        }
    }
}

/// Parse and authenticate a raw JSON string received from a Document WebView's IPC handler.
pub fn parse_document_ipc(
    expected_token: &str,
    raw: &str,
) -> Result<DocumentIpcPayload, &'static str> {
    if raw.len() > MAX_DOCUMENT_IPC_BYTES {
        return Err("E2BIG");
    }
    let env: DocumentIpcEnvelope = serde_json::from_str(raw).map_err(|_| "EINVAL")?;
    if !ct_eq_str(&env.token, expected_token) {
        return Err("EACCES");
    }
    match &env.payload {
        DocumentIpcPayload::Message { text } if text.len() > MAX_DOCUMENT_MESSAGE => {
            return Err("E2BIG");
        }
        DocumentIpcPayload::AssetRead { length, .. }
            if *length == 0 || *length > MAX_DOCUMENT_ASSET_RANGE =>
        {
            return Err("EINVAL");
        }
        _ => {}
    }
    Ok(env.payload)
}

/// Build safe `evaluate_script` JS delivering an object payload to a surface's secret dispatch hook.
fn build_dispatch_call(dispatch_hook: &str, payload: &serde_json::Value) -> String {
    let hook_json = serde_json::to_string(dispatch_hook).unwrap_or_else(|_| "\"\"".into());
    let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "null".into());
    format!("window[{hook_json}]&&window[{hook_json}]({payload_json});")
}

pub fn build_dispatch_message_js(dispatch_hook: &str, text: &str) -> String {
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({ "kind": "message", "text": text }),
    )
}

pub fn build_dispatch_control_ack_js(dispatch_hook: &str, serial: u64, accepted: bool) -> String {
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({ "kind": "control-result", "serial": serial, "accepted": accepted }),
    )
}

pub fn build_dispatch_theme_js(dispatch_hook: &str, theme: &str) -> String {
    let normalized = if theme == "dark" { "dark" } else { "light" };
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({ "kind": "theme", "theme": normalized }),
    )
}

pub fn build_dispatch_asset_range_js(
    dispatch_hook: &str,
    req_id: u64,
    result: Result<&[u8], &str>,
) -> String {
    let payload = match result {
        Ok(bytes) => serde_json::json!({
            "kind": "asset-range",
            "req_id": req_id,
            "bytes_b64": base64_encode(bytes),
        }),
        Err(err) => serde_json::json!({
            "kind": "asset-range",
            "req_id": req_id,
            "error": err,
        }),
    };
    build_dispatch_call(dispatch_hook, &payload)
}

pub fn build_dispatch_asset_ready_js(
    dispatch_hook: &str,
    asset_id: u64,
    mime: &str,
    size: u64,
) -> String {
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({
            "kind": "asset-ready",
            "asset_id": asset_id,
            "mime": mime,
            "size": size,
        }),
    )
}

pub fn build_dispatch_pdf_frame_js(
    dispatch_hook: &str,
    doc_id: u32,
    page: u32,
    width: u32,
    height: u32,
    pixels: &[u8],
) -> String {
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({
            "kind": "pdf-frame",
            "doc_id": doc_id,
            "page": page,
            "width": width,
            "height": height,
            "pixels_b64": base64_encode(pixels),
        }),
    )
}

pub fn build_dispatch_asset_chunk_js(
    dispatch_hook: &str,
    asset_id: u64,
    mime: &str,
    bytes: &[u8],
) -> String {
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({
            "kind": "asset-chunk",
            "asset_id": asset_id,
            "mime": mime,
            "bytes_b64": base64_encode(bytes),
        }),
    )
}

pub fn build_dispatch_asset_eof_js(
    dispatch_hook: &str,
    asset_id: u64,
    mime: &str,
    error: Option<&str>,
) -> String {
    build_dispatch_call(
        dispatch_hook,
        &serde_json::json!({
            "kind": "asset-eof",
            "asset_id": asset_id,
            "mime": mime,
            "error": error,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_gui_proto::{DocumentBundle, DocumentSource, verify_document};

    fn sample_verified_doc() -> VerifiedDocument {
        let raw = serde_json::to_vec(&DocumentBundle {
            html: "<div id=\"app\">Hello</script></div>".into(),
            css: "#app { color: teal; }".into(),
            js: "window.gui.send('ready');".into(),
        })
        .unwrap();
        verify_document(
            &DocumentSource {
                bundle_path: "/usr/share/gui/sample.json".into(),
                expected_sha384: sha384_hex(&raw),
            },
            &raw,
        )
        .unwrap()
    }

    #[test]
    fn prepared_bundle_rechecks_digests_and_enforces_csp_and_origin() {
        let doc = sample_verified_doc();
        let prep = PreparedDocumentBundle::prepare(42, &doc, "dark").unwrap();
        assert!(prep.origin_host.starts_with("s-42-"));

        // Serves index.html, app.css, bridge.js, app.js ONLY for its exact origin.
        let (status, mime, html_bytes) = prep.serve_request(&prep.entry_url());
        assert_eq!(status, 200);
        assert!(mime.contains("text/html"));
        let html = String::from_utf8(html_bytes).unwrap();
        assert!(html.contains(DOCUMENT_CSP));
        assert!(html.contains("data-theme=\"dark\""));
        // Raw `</script>` inside bundle HTML is escaped so it cannot break out of JSON tag.
        assert!(!html.contains("</script></div>"));

        let (st_css, _, css) =
            prep.serve_request(&format!("os-surface://{}/app.css", prep.origin_host));
        assert_eq!(st_css, 200);
        assert_eq!(css, b"#app { color: teal; }");

        let (st_js, _, js) =
            prep.serve_request(&format!("os-surface://{}/app.js", prep.origin_host));
        assert_eq!(st_js, 200);
        assert_eq!(js, b"window.gui.send('ready');");

        // Cross-origin, traversal, and unknown paths fail closed!
        assert_eq!(
            prep.serve_request("os-surface://s-99-other/index.html").0,
            403
        );
        assert_eq!(
            prep.serve_request(&format!("os-surface://{}/../etc/passwd", prep.origin_host))
                .0,
            403
        );
        assert_eq!(
            prep.serve_request(&format!("os-surface://{}/unknown.js", prep.origin_host))
                .0,
            404
        );

        // Tampered script_sha384 MUST be rejected before serving.
        let mut tampered = doc;
        tampered.script_sha384 = "0".repeat(96);
        assert!(PreparedDocumentBundle::prepare(42, &tampered, "light").is_err());
    }

    #[test]
    fn navigation_firewall_blocks_all_external_and_cross_surface_urls() {
        let origin = "s-7-deadbeef0123456789abcdef01234567";
        assert!(is_allowed_surface_navigation(
            origin,
            &format!("os-surface://{origin}/index.html")
        ));
        assert!(is_allowed_surface_navigation(
            origin,
            &format!("os-surface://{origin}/index.html#section")
        ));
        assert!(is_allowed_surface_navigation(
            origin,
            &format!("os-surface://{origin}/")
        ));

        for blocked in [
            "https://example.com/",
            "http://127.0.0.1:8787/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "blob:https://example.com/123",
            "about:blank",
            "os-surface://s-8-other/index.html",
            &format!("os-surface://{origin}/app.js"),
            &format!("os-surface://{origin}/../index.html"),
        ] {
            assert!(
                !is_allowed_surface_navigation(origin, blocked),
                "expected navigation to '{blocked}' to be blocked"
            );
        }
    }

    #[test]
    fn ipc_parser_enforces_token_schema_and_size_bounds() {
        let tok = "a".repeat(32);
        let ok_msg = parse_document_ipc(
            &tok,
            &serde_json::json!({
                "token": tok,
                "payload": { "type": "message", "text": "hello" }
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            ok_msg,
            DocumentIpcPayload::Message {
                text: "hello".into()
            }
        );

        // Wrong token rejected EACCES.
        assert_eq!(
            parse_document_ipc(
                &tok,
                &serde_json::json!({
                    "token": "b".repeat(32),
                    "payload": { "type": "message", "text": "hello" }
                })
                .to_string(),
            ),
            Err("EACCES")
        );

        // Unknown fields rejected EINVAL (`deny_unknown_fields`).
        assert_eq!(
            parse_document_ipc(
                &tok,
                &serde_json::json!({
                    "token": tok,
                    "extra": 1,
                    "payload": { "type": "ready" }
                })
                .to_string(),
            ),
            Err("EINVAL")
        );

        // Oversized DocumentMessage (> 4096 bytes) rejected E2BIG.
        assert_eq!(
            parse_document_ipc(
                &tok,
                &serde_json::json!({
                    "token": tok,
                    "payload": { "type": "message", "text": "x".repeat(MAX_DOCUMENT_MESSAGE + 1) }
                })
                .to_string(),
            ),
            Err("E2BIG")
        );

        // Oversized or zero-length AssetRead rejected EINVAL.
        assert_eq!(
            parse_document_ipc(
                &tok,
                &serde_json::json!({
                    "token": tok,
                    "payload": { "type": "asset_read", "req_id": 1, "asset_id": 2, "offset": 0, "length": 0 }
                })
                .to_string(),
            ),
            Err("EINVAL")
        );
        assert_eq!(
            parse_document_ipc(
                &tok,
                &serde_json::json!({
                    "token": tok,
                    "payload": { "type": "asset_read", "req_id": 1, "asset_id": 2, "offset": 0, "length": MAX_DOCUMENT_ASSET_RANGE + 1 }
                })
                .to_string(),
            ),
            Err("EINVAL")
        );
    }

    #[test]
    fn builtin_app_exec_path_maps_all_8_apps_and_fails_closed() {
        assert_eq!(BUILTIN_GUI_APPS.len(), 8);
        for &(app_id, expected) in BUILTIN_GUI_APPS {
            assert_eq!(builtin_app_exec_path(app_id), Some(expected));
        }
        assert_eq!(builtin_app_exec_path("present"), Some("/usr/bin/present-app"));
        assert_eq!(builtin_app_exec_path("../bin/sh"), None);
        assert_eq!(builtin_app_exec_path("unknown"), None);
    }

    #[test]
    fn base64_encoder_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
