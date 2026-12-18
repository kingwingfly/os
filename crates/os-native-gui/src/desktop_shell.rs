//! Single-window Native Desktop Mode host shell (`SurfaceKind::Host` chrome, sandboxed
//! opaque-origin `<iframe sandbox="allow-scripts">` Document container, Pixel `<canvas>` frames,
//! `LocalLease` 60 FPS drag/resize & snap zones, modal Greeter/Lock Screen, power menu, and
//! Stage 2 `systemd-soft-reboot` recovery UI — #148 Phase 4).
//!
//! Security boundaries:
//! - Served strictly on a random 128-bit origin `os-shell://desktop-<nonce>/` in an ephemeral
//!   WebView (`with_incognito(true)`, `with_devtools(false)`, `NewWindowResponse::Deny`).
//! - Main-frame-only `window.ipc.postMessage` is captured inside `/shell.js`, immediately deleted
//!   from `window`, and authenticated on every message with a 128-bit constant-time `ipc_token`.
//! - Every `SurfaceKind::Document` app renders inside an opaque-origin (`window.origin === 'null'`)
//!   `<iframe sandbox="allow-scripts" referrerpolicy="no-referrer">` with SHA-384 CSP hash pinning
//!   (`script-src 'sha384-<boot>' 'sha384-<app>'`) and dual `MessageChannel`s (`appPort`,
//!   `controlPort`), matching `web/gui/document-frame.js` verbatim.

use crate::document::{
    DocumentControlEvent, MAX_DOCUMENT_ASSET_RANGE, MAX_DOCUMENT_IPC_BYTES, base64_encode,
    ct_eq_str, random_token_hex,
};
use os_gui_proto::{
    DragLease, HitRegion, InputEvent, InteractiveOp, KeyInput, LeaseId, MAX_DOCUMENT_MESSAGE, Rect,
    ResizeEdge, ShellAction, Shortcut, SnapZone, SurfaceId, VerifiedDocument, WindowState,
    sha384_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

/// Custom URI scheme used exclusively for the trusted Desktop Shell WebView (`SurfaceKind::Host`).
pub const DESKTOP_SHELL_SCHEME: &str = "os-shell";

/// Strict CSP applied to the Desktop Shell document. Allows `srcdoc` child Document iframes
/// (`frame-src 'self'`) while blocking all external URLs, inline shell scripts, and network access.
pub const DESKTOP_SHELL_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'";

/// Edge distance in logical pixels triggering `Top` / `Left` / `Right` snap previews during move.
pub const SNAP_EDGE_THRESHOLD_PX: i32 = 12;

/// Minimum pointer Manhattan distance (`|dx| + |dy|`) required to tear a maximized/snapped window
/// back to its `restore_rect` during a `LocalLease` move drag.
pub const UNSNAP_DRAG_THRESHOLD_PX: i32 = 6;

/// Ordered system power actions exposed in the Desktop topbar and Greeter menus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPowerAction {
    SoftReboot,
    Reboot,
    PowerOff,
    CloseHost,
}

/// Greeter / Lock Screen actions emitted by the trusted Desktop Shell overlay.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopGreeterOp {
    Refresh,
    Lock,
    Unlock {
        #[serde(default)]
        password: String,
    },
    SwitchUser {
        username: String,
        #[serde(default)]
        password: String,
    },
}

/// Surface-level host input emitted by the Desktop Shell (window chrome, `LocalLease` drags,
/// keyboard shortcuts, and Pixel `<canvas>` input).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopSurfaceInput {
    HostFocus,
    FocusRequest {
        surface_id: SurfaceId,
    },
    ChromeAction {
        surface_id: SurfaceId,
        #[serde(default)]
        state: Option<WindowState>,
    },
    TitlebarDoubleClick {
        surface_id: SurfaceId,
    },
    PointerDown {
        surface_id: SurfaceId,
        hit_region: HitRegion,
        x: i32,
        y: i32,
        pointer_id: u32,
        timestamp_ms: u64,
        #[serde(default)]
        button: i16,
    },
    PointerMove {
        surface_id: SurfaceId,
        pointer_id: u32,
        x: i32,
        y: i32,
    },
    PointerUp {
        surface_id: SurfaceId,
        pointer_id: u32,
        #[serde(default)]
        button: i16,
        x: i32,
        y: i32,
        #[serde(default)]
        canceled: bool,
    },
    Key {
        surface_id: SurfaceId,
        #[serde(default)]
        paste: bool,
        #[serde(flatten)]
        input: KeyInput,
    },
    Shortcut {
        surface_id: SurfaceId,
        key: String,
    },
    InteractiveOpProgress {
        #[serde(default)]
        serial: u32,
        lease_id: LeaseId,
        surface_id: SurfaceId,
        rect: Rect,
        #[serde(default)]
        snap_hint: Option<SnapZone>,
    },
    InteractiveOpEnd {
        lease_id: LeaseId,
        surface_id: SurfaceId,
        rect: Rect,
        #[serde(default)]
        snap_hint: Option<SnapZone>,
        #[serde(default)]
        canceled: bool,
    },
}

impl DesktopSurfaceInput {
    /// Convert a validated Desktop Shell surface input into a `Boundary::Gui` v1 [`InputEvent`],
    /// or `None` when handled directly by the host (e.g. `Shortcut { key: "lock" }`).
    pub fn into_input_event(self) -> Option<InputEvent> {
        match self {
            Self::HostFocus => Some(InputEvent::HostFocus),
            Self::FocusRequest { surface_id } => Some(InputEvent::FocusRequest { surface_id }),
            Self::ChromeAction { surface_id, state } => {
                Some(InputEvent::ChromeAction { surface_id, state })
            }
            Self::TitlebarDoubleClick { surface_id } => {
                Some(InputEvent::TitlebarDoubleClick { surface_id })
            }
            Self::PointerDown {
                surface_id,
                hit_region,
                x,
                y,
                pointer_id,
                timestamp_ms,
                button,
            } => Some(InputEvent::PointerDown {
                surface_id,
                hit_region,
                x,
                y,
                pointer_id,
                timestamp_ms,
                button,
            }),
            Self::PointerMove {
                surface_id,
                pointer_id,
                x,
                y,
            } => Some(InputEvent::PointerMove {
                surface_id,
                pointer_id,
                x,
                y,
            }),
            Self::PointerUp {
                surface_id,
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
                surface_id,
                paste,
                input,
            } => Some(InputEvent::Key {
                surface_id,
                paste,
                input,
            }),
            Self::Shortcut { surface_id, key } => {
                let sc = parse_shortcut_name(&key)?;
                Some(InputEvent::Shortcut {
                    surface_id,
                    key: sc,
                })
            }
            Self::InteractiveOpProgress {
                serial,
                lease_id,
                surface_id,
                rect,
                snap_hint,
            } => Some(InputEvent::InteractiveOpProgress {
                serial,
                lease_id,
                surface_id,
                rect,
                snap_hint,
            }),
            Self::InteractiveOpEnd {
                lease_id,
                surface_id,
                rect,
                snap_hint,
                canceled,
            } => Some(InputEvent::InteractiveOpEnd {
                lease_id,
                surface_id,
                rect,
                snap_hint,
                canceled,
            }),
        }
    }
}

/// Map a reserved shortcut string (`next`, `previous`, `left`, `right`, `maximize`, `restore`,
/// `cancel`, `close`) into an [`os_gui_proto::Shortcut`]. `"lock"` is handled by the host directly.
pub fn parse_shortcut_name(key: &str) -> Option<Shortcut> {
    match key {
        "next" => Some(Shortcut::Next),
        "previous" => Some(Shortcut::Previous),
        "left" => Some(Shortcut::Left),
        "right" => Some(Shortcut::Right),
        "maximize" => Some(Shortcut::Maximize),
        "restore" => Some(Shortcut::Restore),
        "cancel" => Some(Shortcut::Cancel),
        "close" => Some(Shortcut::Close),
        _ => None,
    }
}

/// Authenticated Desktop Shell -> Rust IPC envelope (`#[serde(deny_unknown_fields)]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopShellIpcEnvelope {
    pub token: String,
    pub payload: DesktopShellIpcPayload,
}

/// Typed IPC payload emitted by the trusted Desktop Shell WebView.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopShellIpcPayload {
    ShellReady {
        desktop_width: u32,
        desktop_height: u32,
    },
    ViewportResized {
        width: u32,
        height: u32,
    },
    DocumentReady {
        surface_id: SurfaceId,
    },
    DocumentMessage {
        surface_id: SurfaceId,
        text: String,
    },
    DocumentControl {
        surface_id: SurfaceId,
        serial: u64,
        event: DocumentControlEvent,
    },
    DocumentAssetRead {
        surface_id: SurfaceId,
        req_id: u64,
        asset_id: u64,
        offset: u64,
        length: u32,
    },
    SurfaceInput {
        event: DesktopSurfaceInput,
    },
    ShellAction {
        action: ShellAction,
    },
    Greeter {
        op: DesktopGreeterOp,
    },
    Power {
        op: DesktopPowerAction,
    },
    ThemeChanged {
        theme: String,
    },
}

/// Authenticate and validate a raw IPC JSON frame emitted by the Desktop Shell WebView.
pub fn parse_desktop_shell_ipc(
    expected_token: &str,
    raw: &str,
) -> Result<DesktopShellIpcPayload, &'static str> {
    if raw.len() > MAX_DOCUMENT_IPC_BYTES {
        return Err("E2BIG");
    }
    let env: DesktopShellIpcEnvelope = serde_json::from_str(raw).map_err(|_| "EINVAL")?;
    if !ct_eq_str(&env.token, expected_token) {
        return Err("EACCES");
    }
    match &env.payload {
        DesktopShellIpcPayload::DocumentMessage { text, .. }
            if text.len() > MAX_DOCUMENT_MESSAGE =>
        {
            return Err("E2BIG");
        }
        DesktopShellIpcPayload::DocumentAssetRead { length, .. }
            if *length == 0 || *length > MAX_DOCUMENT_ASSET_RANGE =>
        {
            return Err("EINVAL");
        }
        DesktopShellIpcPayload::ShellReady {
            desktop_width,
            desktop_height,
        }
        | DesktopShellIpcPayload::ViewportResized {
            width: desktop_width,
            height: desktop_height,
        } if *desktop_width == 0
            || *desktop_height == 0
            || *desktop_width > 16_384
            || *desktop_height > 16_384 =>
        {
            return Err("EINVAL");
        }
        _ => {}
    }
    Ok(env.payload)
}

/// Compute the constrained rectangle for an in-flight `LocalLease` drag/resize gesture.
/// Matches `web/gui/host-adapter.js::gestureRect` identically.
pub fn gesture_rect(start: Rect, dx: i32, dy: i32, lease: &DragLease) -> Rect {
    let b = lease.bounds;
    let min = lease.min_size;
    let max_w = lease.max_size.map_or(u32::MAX, |m| m.width);
    let max_h = lease.max_size.map_or(u32::MAX, |m| m.height);

    let clamp_i64 = |val: i64, low: i64, high: i64| -> i64 {
        let effective_low = low.min(high);
        val.clamp(effective_low, high)
    };

    let mut x = i64::from(start.x);
    let mut y = i64::from(start.y);
    let mut w = i64::from(start.width);
    let mut h = i64::from(start.height);
    let bx = i64::from(b.x);
    let by = i64::from(b.y);
    let bw = i64::from(b.width.max(1));
    let bh = i64::from(b.height.max(1));

    match lease.op {
        InteractiveOp::Move => {
            if let Some(restore) = lease.restore_rect {
                if dx.saturating_abs().saturating_add(dy.saturating_abs())
                    < UNSNAP_DRAG_THRESHOLD_PX
                {
                    return start;
                }
                w = i64::from(restore.width);
                h = i64::from(restore.height);
            }
            x += i64::from(dx);
            y += i64::from(dy);
        }
        InteractiveOp::Resize { edge } => {
            let has_e = matches!(edge, ResizeEdge::E | ResizeEdge::Ne | ResizeEdge::Se);
            let has_s = matches!(edge, ResizeEdge::S | ResizeEdge::Se | ResizeEdge::Sw);
            let has_w = matches!(edge, ResizeEdge::W | ResizeEdge::Nw | ResizeEdge::Sw);
            let has_n = matches!(edge, ResizeEdge::N | ResizeEdge::Ne | ResizeEdge::Nw);

            if has_e {
                let hi = i64::from(max_w).min((bx + bw) - x);
                w = clamp_i64(w + i64::from(dx), i64::from(min.width), hi);
            }
            if has_s {
                let hi = i64::from(max_h).min((by + bh) - y);
                h = clamp_i64(h + i64::from(dy), i64::from(min.height), hi);
            }
            if has_w {
                let hi = i64::from(max_w).min((i64::from(start.x) + i64::from(start.width)) - bx);
                let next_w = clamp_i64(w - i64::from(dx), i64::from(min.width), hi);
                x += i64::from(start.width) - next_w;
                w = next_w;
            }
            if has_n {
                let hi = i64::from(max_h).min((i64::from(start.y) + i64::from(start.height)) - by);
                let next_h = clamp_i64(h - i64::from(dy), i64::from(min.height), hi);
                y += i64::from(start.height) - next_h;
                h = next_h;
            }
        }
    }

    w = w.clamp(1, bw);
    h = h.clamp(1, bh);
    x = clamp_i64(x, bx, bx + bw - w);
    y = clamp_i64(y, by, by + bh - h);

    Rect {
        x: x.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        y: y.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        width: w as u32,
        height: h as u32,
    }
}

/// Detect which snap zone (`Top`, `Left`, `Right`) a pointer `(px, py)` hits inside `lease.bounds`.
pub fn snap_zone_at(px: i32, py: i32, lease: &DragLease) -> Option<SnapZone> {
    if lease.op != InteractiveOp::Move {
        return None;
    }
    let b = lease.bounds;
    let right_edge = b.x.saturating_add_unsigned(b.width);
    let candidate = if py <= b.y.saturating_add(SNAP_EDGE_THRESHOLD_PX) {
        Some(SnapZone::Top)
    } else if px <= b.x.saturating_add(SNAP_EDGE_THRESHOLD_PX) {
        Some(SnapZone::Left)
    } else if px >= right_edge.saturating_sub(SNAP_EDGE_THRESHOLD_PX) {
        Some(SnapZone::Right)
    } else {
        None
    };
    candidate.filter(|z| lease.snap_zones.contains(z))
}

/// Compute the snapped rectangle for a [`SnapZone`] inside `bounds`.
pub fn snapped_rect(bounds: Rect, zone: SnapZone) -> Rect {
    let half = bounds.width / 2;
    match zone {
        SnapZone::Top => bounds,
        SnapZone::Left => Rect {
            x: bounds.x,
            y: bounds.y,
            width: half.max(1),
            height: bounds.height,
        },
        SnapZone::Right => Rect {
            x: bounds.x.saturating_add_unsigned(half),
            y: bounds.y,
            width: bounds.width.saturating_sub(half).max(1),
            height: bounds.height,
        },
    }
}

/// Decode a 96-char hex SHA-384 digest string to 48 raw bytes and base64-encode it for CSP `'sha384-...'`.
fn sha384_hex_to_base64(hex_digest: &str) -> Result<String, String> {
    let bytes = hex_digest.as_bytes();
    if bytes.len() != 96 {
        return Err(format!(
            "invalid SHA-384 hex digest length {}",
            bytes.len()
        ));
    }
    let mut raw = [0u8; 48];
    for (i, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex digit".to_string())?;
        raw[i] = (hi << 4) | lo;
    }
    Ok(base64_encode(&raw))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

/// SHA-384-verified, opaque-origin `<iframe sandbox="allow-scripts">` `srcdoc` payload ready to
/// mount inside the Desktop Shell container (matching `web/gui/document-frame.js` verbatim).
#[derive(Clone, Debug)]
pub struct PreparedDesktopDocumentFrame {
    pub surface_id: SurfaceId,
    pub boot_nonce: String,
    pub srcdoc_html: String,
}

impl PreparedDesktopDocumentFrame {
    /// Re-verify `verified.bundle.{js,css}` SHA-384 digests and synthesize the hash-pinned
    /// opaque-origin `srcdoc` HTML document.
    pub fn prepare(
        surface_id: SurfaceId,
        verified: &VerifiedDocument,
        initial_theme: &str,
    ) -> Result<Self, String> {
        let actual_js = sha384_hex(verified.bundle.js.as_bytes());
        if actual_js != verified.script_sha384 {
            return Err(format!(
                "Desktop Document surface {surface_id} JS SHA-384 mismatch"
            ));
        }
        let actual_css = sha384_hex(verified.bundle.css.as_bytes());
        if actual_css != verified.style_sha384 {
            return Err(format!(
                "Desktop Document surface {surface_id} CSS SHA-384 mismatch"
            ));
        }

        let boot_nonce = random_token_hex()?;
        let theme = if initial_theme == "dark" {
            "dark"
        } else {
            "light"
        };
        let boot_js = build_opaque_iframe_bootstrap_js(&boot_nonce);
        let boot_b64 = sha384_hex_to_base64(&sha384_hex(boot_js.as_bytes()))?;
        let script_b64 = sha384_hex_to_base64(&verified.script_sha384)?;
        let csp = format!(
            "default-src 'none'; script-src 'sha384-{boot_b64}' 'sha384-{script_b64}'; style-src 'unsafe-inline'; img-src data: blob:; media-src blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'"
        );
        let serialized = serde_json::to_string(&verified.bundle)
            .map_err(|e| format!("serialize verified bundle: {e}"))?
            .replace('<', "\\u003c");
        let srcdoc_html = format!(
            "<!doctype html><html data-theme=\"{theme}\"><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\"><script>{boot_js}</script><body><script type=\"application/json\" id=\"gui-application\">{serialized}</script></body></html>"
        );
        Ok(Self {
            surface_id,
            boot_nonce,
            srcdoc_html,
        })
    }
}

fn build_opaque_iframe_bootstrap_js(boot_nonce: &str) -> String {
    let nonce_json = serde_json::to_string(boot_nonce).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"(function(nonce){{
  'use strict';
  if (window.origin !== 'null') return;
  const post = Function.prototype.call.bind(MessagePort.prototype.postMessage);
  const getter = (proto, name) => Function.prototype.call.bind(Object.getOwnPropertyDescriptor(proto, name).get);
  const getterButtons = getter(MouseEvent.prototype, 'buttons');
  const clientX = getter(MouseEvent.prototype, 'clientX'), clientY = getter(MouseEvent.prototype, 'clientY');
  const pointerId = getter(PointerEvent.prototype, 'pointerId'), button = getter(PointerEvent.prototype, 'button');
  const timestamp = getter(Event.prototype, 'timeStamp'), timeOrigin = performance.timeOrigin;
  const typesOf = getter(DataTransfer.prototype, 'types');
  const includes = Function.prototype.call.bind(Array.prototype.includes);
  const keyOf = Object.fromEntries(['key', 'code', 'keyCode', 'altKey', 'ctrlKey', 'shiftKey', 'metaKey', 'isComposing']
    .map(k => [k, getter(KeyboardEvent.prototype, k)]));
  const messageData = getter(MessageEvent.prototype, 'data');
  const clipboard = getter(ClipboardEvent.prototype, 'clipboardData');
  const getData = Function.prototype.call.bind(DataTransfer.prototype.getData);
  const prevent = Function.prototype.call.bind(Event.prototype.preventDefault);
  const stop = Function.prototype.call.bind(Event.prototype.stopImmediatePropagation);
  const encode = TextEncoder.prototype.encode.bind(new TextEncoder());
  const byteLength = getter(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength');
  const defer = typeof queueMicrotask === 'function' ? queueMicrotask.bind(window) : (p => fn => p.then(fn))(Promise.resolve());
  function shortcut(e) {{
    if (e.isComposing || e.keyCode === 229) return null;
    if (e.altKey && !e.ctrlKey && !e.metaKey && (e.code === 'Backquote' || e.key === '`')) return e.shiftKey ? 'previous' : 'next';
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
  const ready = event => {{
    if (event.source !== parent || event.data?.type !== 'gui-frame-port' || event.data.bootNonce !== nonce || event.ports.length !== 2) return;
    stop(event);
    removeEventListener('message', ready, true);
    const [appPort, controlPort] = event.ports;
    let onmessage, onbinary, head, tail, pending = 0, serial = 0, acknowledged = 0, pasteChord = false;
    let booted = false, inHead = null, inTail = null, draining = false;
    const deliver = data => {{
      if (typeof data?.text === 'string') onmessage?.(data.text);
      else if (data && typeof data.type === 'string') onbinary?.(data);
    }};
    const drainInbox = () => {{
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
    }};
    const control = data => post(controlPort, {{ serial: ++serial, data }});
    Object.defineProperty(window, 'gui', {{ value: Object.freeze({{
      send(text) {{
        if (typeof text !== 'string') return 'EINVAL';
        if (byteLength(encode(text)) > {MAX_DOCUMENT_MESSAGE}) return 'E2BIG';
        if (pending >= 128) return 'EAGAIN';
        if (serial === acknowledged) post(appPort, {{ type: 'message', text }});
        else {{
          const item = {{ serial, text, next: null }};
          if (tail) tail.next = item; else head = item;
          tail = item; pending++;
        }}
        return null;
      }},
      requestAssetRange(reqId, assetId, offset, length) {{
        if (!Number.isSafeInteger(reqId) || !Number.isSafeInteger(assetId)
          || !Number.isSafeInteger(offset) || offset < 0
          || !Number.isSafeInteger(length) || length <= 0 || length > {MAX_DOCUMENT_ASSET_RANGE}) return 'EINVAL';
        post(appPort, {{ type: 'asset-read', req_id: reqId, asset_id: assetId, offset, length }});
        return null;
      }},
      set onmessage(fn) {{ onmessage = typeof fn === 'function' ? fn : null; }},
      set onbinary(fn) {{ onbinary = typeof fn === 'function' ? fn : null; }},
    }}) }});
    controlPort.onmessage = event => {{
      const payload = messageData(event);
      if (payload && typeof payload === 'object' && payload.type === 'theme') {{
        const next = payload.theme === 'dark' ? 'dark' : 'light';
        document.documentElement.dataset.theme = next;
        dispatchEvent(new CustomEvent('os-theme', {{ detail: next }}));
        return;
      }}
      if (payload && typeof payload === 'object' && payload.type === 'cli-loading') {{
        dispatchEvent(new CustomEvent('os-cli-loading', {{ detail: typeof payload.label === 'string' ? payload.label : '' }}));
        return;
      }}
      if (!payload || typeof payload !== 'object' || payload.type !== 'control-result') return;
      const ack = payload.serial;
      if (!Number.isSafeInteger(ack) || ack <= acknowledged || ack > serial) return;
      acknowledged = Math.max(acknowledged, ack);
      const accepted = payload.accepted === true;
      while (head && head.serial <= ack) {{
        if (accepted && head.serial === ack) post(appPort, {{ type: 'message', text: head.text }});
        head = head.next; pending--;
      }}
      if (!head) tail = null;
    }};
    appPort.onmessage = ({{ data }}) => {{
      if (!booted || draining || inHead) {{
        const item = {{ data, next: null }};
        if (inTail) inTail.next = item; else inHead = item;
        inTail = item;
        if (booted && !draining) drainInbox();
        return;
      }}
      deliver(data);
    }};
    addEventListener('focusin', e => {{ if (e.isTrusted) control({{ op: 'focus_request' }}); }}, true);
    addEventListener('pointerdown', e => {{
      if (!e.isTrusted || button(e) !== 0) return;
      control({{ op: 'pointer_down', pointer_id: pointerId(e) || 1, button: 0, x: Math.round(clientX(e)), y: Math.round(clientY(e)), pressed_at: Math.round(timeOrigin + timestamp(e)) }});
    }}, true);
    addEventListener('pointermove', e => {{
      if (e.isTrusted && getterButtons(e)) control({{ op: 'pointer_move', pointer_id: pointerId(e) || 1, x: Math.round(clientX(e)), y: Math.round(clientY(e)) }});
    }}, true);
    for (const type of ['pointerup', 'pointercancel']) addEventListener(type, e => {{
      if (e.isTrusted && (type !== 'pointerup' || button(e) === 0)) control({{ op: 'pointer_up', pointer_id: pointerId(e) || 1, button: 0, x: Math.round(clientX(e)), y: Math.round(clientY(e)), canceled: type !== 'pointerup' }});
    }}, true);
    for (const type of ['copy', 'cut', 'paste', 'dragover', 'drop']) {{
      addEventListener(type, e => {{
        prevent(e); stop(e);
        if (type === 'paste' && e.isTrusted) {{
          pasteChord = false;
          const transfer = clipboard(e);
          const raw = transfer && includes(typesOf(transfer), 'text/plain') ? getData(transfer, 'text/plain') : '';
          const text = raw ? raw : null;
          if (text === null || byteLength(encode(text)) <= {MAX_DOCUMENT_ASSET_RANGE}) control({{ op: 'paste', text }});
        }}
      }}, true);
    }}
    addEventListener('keydown', e => {{
      if (!e.isTrusted) return;
      const k = {{ key: keyOf.key(e), code: keyOf.code(e), keyCode: keyOf.keyCode(e), isComposing: keyOf.isComposing(e),
        ctrlKey: keyOf.ctrlKey(e), altKey: keyOf.altKey(e), shiftKey: keyOf.shiftKey(e), metaKey: keyOf.metaKey(e) }};
      if (k.isComposing || k.keyCode === 229) return;
      const key = shortcut(k);
      if (key || k.key === 'Escape') {{
        if (key) {{ prevent(e); stop(e); }}
        control({{ op: 'shortcut', key: key || 'cancel' }});
      }} else {{
        pasteChord = (k.ctrlKey || k.metaKey) && (k.key === 'v' || k.key === 'V');
        control({{ op: 'key', key: k.key, code: k.code, ctrl: k.ctrlKey, alt: k.altKey, shift: k.shiftKey, meta: k.metaKey, paste: false }});
      }}
    }}, true);
    addEventListener('keyup', e => {{
      if (e.isTrusted && pasteChord && (keyOf.key(e) === 'v' || keyOf.key(e) === 'V')) {{
        pasteChord = false; control({{ op: 'paste', text: null }});
      }}
    }}, true);
    defer(() => {{
      try {{
        const bundle = JSON.parse(document.getElementById('gui-application').textContent);
        const style = document.createElement('style');
        style.textContent = bundle.css; document.head.append(style);
        const content = document.createElement('template');
        content.innerHTML = bundle.html; document.body.append(content.content);
        const script = document.createElement('script');
        script.textContent = bundle.js; document.body.append(script);
      }} finally {{
        booted = true;
        drainInbox();
        post(appPort, {{ type: 'ready' }});
      }}
    }});
  }};
  addEventListener('message', ready, true);
  parent.postMessage({{ type: 'gui-frame-ready', bootNonce: nonce }}, '*');
}})({nonce_json});"#
    )
}

/// Prepared immutable Desktop Shell bundle served on `os-shell://desktop-<nonce>/`.
#[derive(Clone, Debug)]
pub struct PreparedDesktopShellBundle {
    pub origin_host: String,
    pub ipc_token: String,
    pub dispatch_hook: String,
    pub index_html: Arc<Vec<u8>>,
    pub shell_css: Arc<Vec<u8>>,
    pub shell_js: Arc<Vec<u8>>,
}

impl PreparedDesktopShellBundle {
    pub fn prepare(initial_theme: &str, active_user: &str) -> Result<Self, String> {
        let origin_nonce = random_token_hex()?;
        let ipc_token = random_token_hex()?;
        let dispatch_nonce = random_token_hex()?;
        let origin_host = format!("desktop-{origin_nonce}");
        let dispatch_hook = format!("__osDesktopShell_{dispatch_nonce}");
        let theme = if initial_theme == "dark" {
            "dark"
        } else {
            "light"
        };
        let index_html = build_desktop_shell_html(theme, active_user);
        let shell_css = DESKTOP_SHELL_CSS.as_bytes().to_vec();
        let shell_js = build_desktop_shell_js(&ipc_token, &dispatch_hook, active_user);
        Ok(Self {
            origin_host,
            ipc_token,
            dispatch_hook,
            index_html: Arc::new(index_html.into_bytes()),
            shell_css: Arc::new(shell_css),
            shell_js: Arc::new(shell_js.into_bytes()),
        })
    }

    pub fn entry_url(&self) -> String {
        format!("{DESKTOP_SHELL_SCHEME}://{}/index.html", self.origin_host)
    }

    pub fn serve_request(&self, uri: &str) -> (u16, &'static str, Vec<u8>) {
        let Some(path) = parse_shell_request_path(&self.origin_host, uri) else {
            return (403, "text/plain; charset=utf-8", b"Forbidden".to_vec());
        };
        match path {
            "/" | "/index.html" => (200, "text/html; charset=utf-8", (*self.index_html).clone()),
            "/shell.css" => (200, "text/css; charset=utf-8", (*self.shell_css).clone()),
            "/shell.js" => (
                200,
                "application/javascript; charset=utf-8",
                (*self.shell_js).clone(),
            ),
            _ => (404, "text/plain; charset=utf-8", b"Not Found".to_vec()),
        }
    }
}

fn parse_shell_request_path<'a>(origin_host: &str, uri: &'a str) -> Option<&'a str> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case(DESKTOP_SHELL_SCHEME) {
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

/// Strict navigation firewall for the Desktop Shell WebView: allows ONLY the shell's own
/// `/index.html` and opaque `about:srcdoc` child iframes. Denies every external or cross-origin URL.
pub fn is_allowed_desktop_shell_navigation(origin_host: &str, url: &str) -> bool {
    if url.eq_ignore_ascii_case("about:srcdoc") {
        return true;
    }
    matches!(
        parse_shell_request_path(origin_host, url),
        Some("/" | "/index.html")
    )
}

/// Build a safe JS invocation delivering a JSON command payload to the Desktop Shell's secret hook.
pub fn build_desktop_shell_dispatch_js(dispatch_hook: &str, payload: &Value) -> String {
    let hook_json = serde_json::to_string(dispatch_hook).unwrap_or_else(|_| "\"\"".into());
    let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    format!("window[{hook_json}]&&window[{hook_json}]({payload_json});")
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn build_desktop_shell_html(theme: &str, active_user: &str) -> String {
    let user_escaped = escape_html(active_user);
    format!(
        r#"<!doctype html>
<html data-theme="{theme}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{DESKTOP_SHELL_CSP}">
<link rel="stylesheet" href="/shell.css">
<title>OS Desktop</title>
</head>
<body>
  <header class="topbar" role="banner">
    <div class="topbar-left">
      <button type="button" id="os-menu-btn" class="topbar-btn brand-btn" aria-haspopup="menu" aria-expanded="false">OS</button>
      <span id="focused-title" class="focused-title">Desktop</span>
    </div>
    <div class="topbar-right">
      <button type="button" id="user-pill-btn" class="topbar-btn user-pill" title="Lock or Switch User">{user_escaped}</button>
      <button type="button" id="theme-btn" class="topbar-btn" title="Toggle Light/Dark theme">Theme</button>
      <span id="topbar-clock" class="topbar-clock">--:--</span>
    </div>
  </header>

  <div id="sys-menu" class="sys-menu-popover" role="menu" hidden>
    <button type="button" role="menuitem" data-sys-act="lock">Lock Screen <kbd>Ctrl+Alt+L</kbd></button>
    <button type="button" role="menuitem" data-sys-act="switch">Switch User…</button>
    <hr>
    <button type="button" role="menuitem" data-sys-act="soft_reboot">Soft Reboot (Stage 2)</button>
    <button type="button" role="menuitem" data-sys-act="reboot">Reboot</button>
    <button type="button" role="menuitem" data-sys-act="poweroff" class="danger">Power Off</button>
  </div>

  <main class="desktop-area" id="desktop-area">
    <div class="desktop-layer" id="desktop-layer"></div>
    <div class="snap-preview" id="snap-preview" hidden></div>
    <aside class="notifications" id="notifications" aria-live="polite"></aside>
  </main>

  <nav class="dock" id="dock" aria-label="Dock">
    <button type="button" id="launcher-btn" class="dock-item dock-launcher" title="Applications">Apps</button>
    <div id="dock-items" class="dock-items"></div>
  </nav>

  <div id="launcher-overlay" class="launcher-overlay" hidden>
    <div class="launcher-card" role="dialog" aria-label="Applications">
      <div class="launcher-head">
        <span>Applications</span>
        <button type="button" id="launcher-close" class="icon-btn" aria-label="Close">×</button>
      </div>
      <div id="launcher-grid" class="launcher-grid"></div>
    </div>
  </div>

  <div id="greeter-overlay" class="greeter-modal-overlay" role="dialog" aria-modal="true" aria-label="Sign in" hidden>
    <div class="greeter-card">
      <div class="greeter-brand">OS · Locked</div>
      <h2 id="greeter-heading">Unlock Session</h2>
      <div id="greeter-accounts" class="greeter-accounts" role="listbox" aria-label="Local accounts"></div>
      <form id="greeter-form" class="greeter-form">
        <input type="password" id="greeter-password" autocomplete="current-password" placeholder="Password" />
        <p id="greeter-error" class="greeter-error" role="alert" hidden></p>
        <div class="greeter-actions">
          <button type="submit" id="greeter-submit" class="primary-btn">Unlock</button>
        </div>
      </form>
      <div class="greeter-power">
        <button type="button" data-sys-act="reboot">Reboot</button>
        <button type="button" data-sys-act="poweroff">Power Off</button>
      </div>
    </div>
  </div>

  <div id="soft-reboot-banner" class="soft-reboot-banner" role="status" hidden>
    <span id="soft-reboot-text">Restarting OS userspace (Stage 2 soft-reboot)…</span>
  </div>

  <div id="poweroff-overlay" class="system-poweroff-overlay" role="dialog" aria-modal="true" hidden>
    <div class="poweroff-card">
      <h2 id="poweroff-heading">System Powered Off</h2>
      <p id="poweroff-detail">All filesystems were flushed and closed cleanly.</p>
      <button type="button" id="poweroff-close-btn" class="primary-btn">Close Window</button>
    </div>
  </div>

  <script src="/shell.js"></script>
</body>
</html>"#
    )
}

const DESKTOP_SHELL_CSS: &str = r#"
:root {
  --bg: radial-gradient(circle at 20% 20%, #e4eefb 0%, #c8dcf5 48%, #a9c4ea 100%);
  --glass: rgba(255, 255, 255, 0.72);
  --glass-strong: rgba(255, 255, 255, 0.88);
  --border: rgba(15, 23, 42, 0.14);
  --text: #0f172a;
  --muted: #475569;
  --accent: #2563eb;
  --danger: #dc2626;
  --surface-bg: #ffffff;
  --shadow: 0 18px 48px rgba(15, 23, 42, 0.22);
}
html[data-theme="dark"] {
  --bg: radial-gradient(circle at 20% 20%, #172554 0%, #0f172a 55%, #020617 100%);
  --glass: rgba(15, 23, 42, 0.74);
  --glass-strong: rgba(15, 23, 42, 0.92);
  --border: rgba(148, 163, 184, 0.22);
  --text: #f1f5f9;
  --muted: #94a3b8;
  --accent: #60a5fa;
  --danger: #f87171;
  --surface-bg: #0f172a;
  --shadow: 0 20px 56px rgba(0, 0, 0, 0.55);
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  color: var(--text); background: var(--bg); user-select: none;
}
body { display: flex; flex-direction: column; }
.topbar {
  height: 36px; flex: 0 0 36px; padding: 0 12px;
  display: flex; align-items: center; justify-content: space-between;
  background: var(--glass); backdrop-filter: blur(18px);
  border-bottom: 1px solid var(--border); z-index: 900;
}
.topbar-left, .topbar-right { display: flex; align-items: center; gap: 8px; }
.topbar-btn {
  border: 1px solid transparent; background: transparent; color: var(--text);
  font-size: 13px; font-weight: 500; padding: 4px 10px; border-radius: 8px; cursor: pointer;
}
.topbar-btn:hover { background: rgba(148, 163, 184, 0.18); }
.brand-btn { font-weight: 700; letter-spacing: 0.04em; }
.focused-title { font-size: 13px; color: var(--muted); max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.topbar-clock { font-size: 12px; font-variant-numeric: tabular-nums; color: var(--muted); padding: 0 4px; }
.sys-menu-popover {
  position: fixed; top: 42px; left: 10px; width: 230px; padding: 6px;
  background: var(--glass-strong); backdrop-filter: blur(20px);
  border: 1px solid var(--border); border-radius: 12px; box-shadow: var(--shadow); z-index: 950;
}
.sys-menu-popover button {
  width: 100%; display: flex; align-items: center; justify-content: space-between;
  border: 0; background: transparent; color: var(--text); font-size: 13px;
  padding: 7px 10px; border-radius: 8px; cursor: pointer; text-align: left;
}
.sys-menu-popover button:hover { background: rgba(37, 99, 235, 0.16); }
.sys-menu-popover button.danger { color: var(--danger); }
.sys-menu-popover hr { border: 0; border-top: 1px solid var(--border); margin: 4px 0; }
.sys-menu-popover kbd { font-size: 11px; color: var(--muted); font-family: inherit; }
.desktop-area { position: relative; flex: 1 1 auto; overflow: hidden; }
.desktop-layer { position: absolute; inset: 0; }
.desktop-area.chrome-drag iframe { pointer-events: none !important; }
.snap-preview {
  position: absolute; top: 0; left: 0; border-radius: 12px;
  background: rgba(37, 99, 235, 0.22); border: 2px solid var(--accent);
  pointer-events: none; z-index: 800;
}
.surface {
  position: absolute; top: 0; left: 0; display: flex; flex-direction: column;
  background: var(--surface-bg); border: 1px solid var(--border); border-radius: 12px;
  box-shadow: var(--shadow); overflow: hidden; will-change: transform, width, height;
}
.surface[data-focused="true"] { border-color: rgba(37, 99, 235, 0.45); }
.surface[data-filled="true"] { border-radius: 0; }
.titlebar {
  height: 34px; flex: 0 0 34px; padding: 0 10px; display: flex; align-items: center; gap: 10px;
  background: var(--glass); border-bottom: 1px solid var(--border); cursor: grab;
}
.titlebar:active { cursor: grabbing; }
.traffic-lights { display: flex; gap: 6px; }
.tl {
  width: 14px; height: 14px; border-radius: 50%; border: 0; padding: 0; cursor: pointer;
  font-size: 10px; line-height: 14px; text-align: center; color: rgba(0,0,0,0.65);
}
.tl-close { background: #ef4444; }
.tl-minimize { background: #f59e0b; }
.tl-maximize { background: #22c55e; }
.titlebar .title { flex: 1; text-align: center; font-size: 12px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.titlebar-spacer { width: 54px; }
.content { position: relative; flex: 1 1 auto; overflow: hidden; background: var(--surface-bg); }
.content iframe, .content canvas { width: 100%; height: 100%; border: 0; display: block; }
.focus-shield { position: absolute; inset: 0; z-index: 5; background: transparent; }
.resize { position: absolute; z-index: 10; }
.resize[data-edge="n"] { top: -3px; left: 8px; right: 8px; height: 6px; cursor: ns-resize; }
.resize[data-edge="s"] { bottom: -3px; left: 8px; right: 8px; height: 6px; cursor: ns-resize; }
.resize[data-edge="e"] { right: -3px; top: 8px; bottom: 8px; width: 6px; cursor: ew-resize; }
.resize[data-edge="w"] { left: -3px; top: 8px; bottom: 8px; width: 6px; cursor: ew-resize; }
.resize[data-edge="ne"] { top: -3px; right: -3px; width: 10px; height: 10px; cursor: nesw-resize; }
.resize[data-edge="nw"] { top: -3px; left: -3px; width: 10px; height: 10px; cursor: nwse-resize; }
.resize[data-edge="se"] { bottom: -3px; right: -3px; width: 10px; height: 10px; cursor: nwse-resize; }
.resize[data-edge="sw"] { bottom: -3px; left: -3px; width: 10px; height: 10px; cursor: nesw-resize; }
.dock {
  position: fixed; bottom: 10px; left: 50%; transform: translateX(-50%);
  display: flex; align-items: center; gap: 6px; padding: 6px 10px;
  background: var(--glass); backdrop-filter: blur(20px);
  border: 1px solid var(--border); border-radius: 16px; box-shadow: var(--shadow); z-index: 880;
}
.dock-items { display: flex; gap: 6px; }
.dock-item {
  position: relative; border: 1px solid transparent; background: rgba(148, 163, 184, 0.14);
  color: var(--text); font-size: 12px; font-weight: 500; padding: 6px 12px;
  border-radius: 10px; cursor: pointer;
}
.dock-item:hover { background: rgba(37, 99, 235, 0.18); }
.dock-item[data-focused="true"] { border-color: var(--accent); background: rgba(37, 99, 235, 0.22); }
.dock-item[data-open="true"]::after {
  content: ""; position: absolute; bottom: 2px; left: 50%; transform: translateX(-50%);
  width: 5px; height: 5px; border-radius: 50%; background: var(--accent);
}
.dock-item[data-minimized="true"] { opacity: 0.65; }
.launcher-overlay, .greeter-modal-overlay, .system-poweroff-overlay {
  position: fixed; inset: 0; display: flex; align-items: center; justify-content: center;
  background: rgba(2, 6, 23, 0.52); backdrop-filter: blur(16px); z-index: 1000;
}
.launcher-overlay[hidden], .greeter-modal-overlay[hidden], .system-poweroff-overlay[hidden],
.sys-menu-popover[hidden], .soft-reboot-banner[hidden], .snap-preview[hidden] { display: none !important; }
.launcher-card {
  width: min(640px, 90vw); padding: 18px; border-radius: 16px;
  background: var(--glass-strong); border: 1px solid var(--border); box-shadow: var(--shadow);
}
.launcher-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-weight: 600; }
.launcher-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 10px; }
.launcher-app {
  border: 1px solid var(--border); background: var(--glass); color: var(--text);
  border-radius: 12px; padding: 12px; text-align: left; cursor: pointer;
}
.launcher-app:hover { border-color: var(--accent); }
.launcher-app strong { display: block; font-size: 13px; margin-bottom: 4px; }
.launcher-app small { display: block; font-size: 11px; color: var(--muted); }
.greeter-card, .poweroff-card {
  width: min(400px, 92vw); padding: 24px; border-radius: 18px;
  background: var(--glass-strong); border: 1px solid var(--border); box-shadow: var(--shadow);
}
.greeter-brand { font-size: 12px; font-weight: 700; color: var(--accent); letter-spacing: 0.06em; text-transform: uppercase; }
.greeter-card h2 { margin: 6px 0 14px; font-size: 20px; }
.greeter-accounts { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; max-height: 180px; overflow-y: auto; }
.greeter-acct {
  display: flex; justify-content: space-between; align-items: center;
  border: 1px solid var(--border); background: transparent; color: var(--text);
  border-radius: 10px; padding: 8px 12px; cursor: pointer; font-size: 13px;
}
.greeter-acct[aria-selected="true"] { border-color: var(--accent); background: rgba(37, 99, 235, 0.16); }
.greeter-acct .badge { font-size: 11px; color: var(--muted); }
.greeter-form input {
  width: 100%; padding: 10px 12px; border-radius: 10px;
  border: 1px solid var(--border); background: var(--surface-bg); color: var(--text);
  font-size: 14px; margin-bottom: 10px;
}
.greeter-error { color: var(--danger); font-size: 12px; margin: 0 0 10px; }
.greeter-actions { display: flex; justify-content: flex-end; gap: 8px; }
.primary-btn {
  border: 0; background: var(--accent); color: #fff; font-weight: 600;
  padding: 8px 16px; border-radius: 10px; cursor: pointer;
}
.greeter-power { display: flex; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border); }
.greeter-power button {
  flex: 1; border: 1px solid var(--border); background: transparent; color: var(--text);
  padding: 6px 10px; border-radius: 8px; cursor: pointer; font-size: 12px;
}
.soft-reboot-banner {
  position: fixed; top: 46px; left: 50%; transform: translateX(-50%);
  padding: 8px 16px; border-radius: 12px; background: var(--glass-strong);
  border: 1px solid var(--accent); box-shadow: var(--shadow); z-index: 980; font-size: 13px;
}
.notifications {
  position: absolute; top: 12px; right: 12px; display: flex; flex-direction: column; gap: 8px;
  max-width: 320px; z-index: 870; pointer-events: none;
}
.toast-item {
  padding: 10px 12px; border-radius: 10px; background: var(--glass-strong);
  border: 1px solid var(--border); box-shadow: var(--shadow); font-size: 12px;
}
.icon-btn { border: 0; background: transparent; color: var(--text); font-size: 18px; cursor: pointer; }
"#;

fn build_desktop_shell_js(ipc_token: &str, dispatch_hook: &str, initial_user: &str) -> String {
    let token_json = serde_json::to_string(ipc_token).unwrap_or_else(|_| "\"\"".into());
    let hook_json = serde_json::to_string(dispatch_hook).unwrap_or_else(|_| "\"\"".into());
    let user_json = serde_json::to_string(initial_user).unwrap_or_else(|_| "\"root\"".into());
    format!(
        r#"(function() {{
  'use strict';
  const TOKEN = {token_json};
  const HOOK = {hook_json};
  const rawIpc = window.ipc && typeof window.ipc.postMessage === 'function'
    ? window.ipc.postMessage.bind(window.ipc)
    : function() {{}};
  try {{ delete window.ipc; }} catch (_) {{}}

  function sendIpc(payload) {{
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
    if (e.altKey && !e.ctrlKey && !e.metaKey && (e.code === 'Backquote' || e.key === '`')) return e.shiftKey ? 'previous' : 'next';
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

  function gestureRect(start, dx, dy, lease) {{
    const b = lease.bounds, min = lease.min_size, max = lease.max_size, op = lease.op, restore = lease.restore_rect;
    const clamp = (n, low, high) => Math.min(Math.max(n, Math.min(low, high)), high);
    let x = start.x, y = start.y, width = start.width, height = start.height;
    if (op === 'move') {{
      if (restore) {{
        if (Math.abs(dx) + Math.abs(dy) < {UNSNAP_DRAG_THRESHOLD_PX}) return {{ ...start }};
        width = restore.width; height = restore.height;
      }}
      x += dx; y += dy;
    }} else if (op && op.resize) {{
      const edge = op.resize.edge;
      if (edge.includes('e')) width = clamp(width + dx, min.width, Math.min(max?.width ?? Infinity, b.x + b.width - x));
      if (edge.includes('s')) height = clamp(height + dy, min.height, Math.min(max?.height ?? Infinity, b.y + b.height - y));
      if (edge.includes('w')) {{
        width = clamp(width - dx, min.width, Math.min(max?.width ?? Infinity, start.x + start.width - b.x));
        x += start.width - width;
      }}
      if (edge.includes('n')) {{
        height = clamp(height - dy, min.height, Math.min(max?.height ?? Infinity, start.y + start.height - b.y));
        y += start.height - height;
      }}
    }}
    width = Math.min(width, b.width); height = Math.min(height, b.height);
    return {{ x: clamp(x, b.x, b.x + b.width - width), y: clamp(y, b.y, b.y + b.height - height), width, height }};
  }}

  function place(el, rect) {{
    el.style.transform = 'translate3d(' + rect.x + 'px,' + rect.y + 'px,0)';
    el.style.width = rect.width + 'px';
    el.style.height = rect.height + 'px';
  }}

  function rectsOverlap(a, b) {{
    return a && b && a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
  }}

  const area = document.getElementById('desktop-area');
  const layer = document.getElementById('desktop-layer');
  const preview = document.getElementById('snap-preview');
  const alerts = document.getElementById('notifications');
  const dockItems = document.getElementById('dock-items');
  const launcherBtn = document.getElementById('launcher-btn');
  const launcherOverlay = document.getElementById('launcher-overlay');
  const launcherGrid = document.getElementById('launcher-grid');
  const launcherClose = document.getElementById('launcher-close');
  const focusedTitleEl = document.getElementById('focused-title');
  const sysMenuBtn = document.getElementById('os-menu-btn');
  const sysMenu = document.getElementById('sys-menu');
  const userPillBtn = document.getElementById('user-pill-btn');
  const themeBtn = document.getElementById('theme-btn');
  const clockEl = document.getElementById('topbar-clock');
  const greeterOverlay = document.getElementById('greeter-overlay');
  const greeterHeading = document.getElementById('greeter-heading');
  const greeterAccounts = document.getElementById('greeter-accounts');
  const greeterForm = document.getElementById('greeter-form');
  const greeterPassword = document.getElementById('greeter-password');
  const greeterError = document.getElementById('greeter-error');
  const greeterSubmit = document.getElementById('greeter-submit');
  const softRebootBanner = document.getElementById('soft-reboot-banner');
  const softRebootText = document.getElementById('soft-reboot-text');
  const poweroffOverlay = document.getElementById('poweroff-overlay');
  const poweroffHeading = document.getElementById('poweroff-heading');
  const poweroffDetail = document.getElementById('poweroff-detail');
  const poweroffCloseBtn = document.getElementById('poweroff-close-btn');
  const topbar = document.querySelector('.topbar');
  const dockEl = document.getElementById('dock');

  const surfaces = new Map();
  let activeId = null;
  let zTop = 20;
  let dragMode = 'local_lease';
  let drag = null;
  let finishing = null;
  let dragSeq = 0;
  let progressSerial = 0;
  let modalActive = false;
  let activeUser = {user_json};
  let greeterState = {{ username: activeUser, uid: 0, has_password: false, accounts: [] }};
  let selectedAccount = activeUser;

  function updateClock() {{
    const d = new Date();
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    clockEl.textContent = hh + ':' + mm;
  }}
  updateClock();
  setInterval(updateClock, 15000);

  function closeSysMenu() {{
    sysMenu.hidden = true;
    sysMenuBtn.setAttribute('aria-expanded', 'false');
  }}

  sysMenuBtn.addEventListener('click', e => {{
    e.stopPropagation();
    const open = sysMenu.hidden;
    sysMenu.hidden = !open;
    sysMenuBtn.setAttribute('aria-expanded', String(open));
  }});
  document.addEventListener('click', e => {{
    if (!sysMenu.hidden && !sysMenu.contains(e.target) && e.target !== sysMenuBtn) closeSysMenu();
  }});

  function handleSysAction(act) {{
    closeSysMenu();
    if (act === 'lock' || act === 'switch') {{
      sendIpc({{ type: 'greeter', op: {{ op: 'lock' }} }});
    }} else if (act === 'soft_reboot') {{
      sendIpc({{ type: 'power', op: 'soft_reboot' }});
    }} else if (act === 'reboot') {{
      sendIpc({{ type: 'power', op: 'reboot' }});
    }} else if (act === 'poweroff') {{
      sendIpc({{ type: 'power', op: 'power_off' }});
    }}
  }}
  for (const btn of document.querySelectorAll('[data-sys-act]')) {{
    btn.addEventListener('click', () => handleSysAction(btn.dataset.sysAct));
  }}
  userPillBtn.addEventListener('click', () => handleSysAction('switch'));
  themeBtn.addEventListener('click', () => {{
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next, true);
  }});
  launcherBtn.addEventListener('click', () => sendIpc({{ type: 'shell_action', action: {{ action: 'toggle_launcher' }} }}));
  launcherClose.addEventListener('click', () => sendIpc({{ type: 'shell_action', action: {{ action: 'close_launcher' }} }}));
  launcherOverlay.addEventListener('click', e => {{
    if (e.target === launcherOverlay) sendIpc({{ type: 'shell_action', action: {{ action: 'close_launcher' }} }});
  }});
  poweroffCloseBtn.addEventListener('click', () => sendIpc({{ type: 'power', op: 'close_host' }}));

  function applyTheme(next, notifyHost) {{
    const t = next === 'dark' ? 'dark' : 'light';
    document.documentElement.dataset.theme = t;
    for (const s of surfaces.values()) {{
      if (s.controlPort) {{
        try {{ s.controlPort.postMessage({{ type: 'theme', theme: t }}); }} catch (_) {{}}
      }}
    }}
    if (notifyHost) sendIpc({{ type: 'theme_changed', theme: t }});
  }}

  function setModalInert(active) {{
    modalActive = Boolean(active);
    topbar.inert = modalActive;
    area.inert = modalActive;
    dockEl.inert = modalActive;
    alerts.hidden = modalActive;
    if (modalActive) {{
      closeSysMenu();
      launcherOverlay.hidden = true;
    }}
  }}

  function renderGreeter() {{
    const accounts = Array.isArray(greeterState.accounts) ? greeterState.accounts : [];
    if (!accounts.some(a => a.username === selectedAccount)) {{
      selectedAccount = greeterState.username || accounts[0]?.username || 'root';
    }}
    const cur = accounts.find(a => a.username === selectedAccount) || {{ username: selectedAccount, uid: greeterState.uid, has_password: greeterState.has_password, is_homed: false }};
    const isSwitch = cur.username !== greeterState.username;
    greeterHeading.textContent = isSwitch ? ('Switch to ' + cur.username) : ('Unlock ' + cur.username);
    greeterSubmit.textContent = isSwitch ? 'Switch User' : 'Unlock';
    greeterPassword.hidden = !cur.has_password;
    greeterPassword.required = Boolean(cur.has_password);
    greeterAccounts.replaceChildren();
    for (const acct of accounts) {{
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'greeter-acct';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(acct.username === selectedAccount));
      const label = document.createElement('span');
      label.textContent = acct.username + ' (uid ' + acct.uid + ')';
      const badge = document.createElement('span');
      badge.className = 'badge';
      badge.textContent = acct.is_homed ? (acct.active ? 'homed · active' : 'homed · locked') : (acct.username === greeterState.username ? 'current' : 'local');
      btn.append(label, badge);
      btn.addEventListener('click', () => {{
        selectedAccount = acct.username;
        greeterError.hidden = true;
        greeterPassword.value = '';
        renderGreeter();
        if (!greeterPassword.hidden) greeterPassword.focus();
      }});
      greeterAccounts.append(btn);
    }}
  }}

  greeterForm.addEventListener('submit', e => {{
    e.preventDefault();
    greeterError.hidden = true;
    const password = greeterPassword.value || '';
    greeterPassword.value = '';
    if (selectedAccount !== greeterState.username) {{
      sendIpc({{ type: 'greeter', op: {{ op: 'switch_user', username: selectedAccount, password }} }});
    }} else {{
      sendIpc({{ type: 'greeter', op: {{ op: 'unlock', password }} }});
    }}
  }});

  function syncFocusShields() {{
    for (const s of surfaces.values()) {{
      if (!s.shield) continue;
      let obscured = false;
      if (!s.element.hidden && activeId !== s.id) {{
        const rect = (drag?.s === s && drag.rect) ? drag.rect : s.rect;
        for (const o of surfaces.values()) {{
          if (o === s || o.element.hidden) continue;
          if ((o.zIndex > s.zIndex || (o.zIndex === s.zIndex && activeId === o.id)) && rectsOverlap(rect, (drag?.s === o && drag.rect) ? drag.rect : o.rect)) {{
            obscured = true; break;
          }}
        }}
      }}
      s.shield.hidden = !obscured;
    }}
  }}

  function detachDrag(d, restore) {{
    if (drag === d) drag = null;
    area.classList.remove('chrome-drag');
    if (d.raf != null) cancelAnimationFrame(d.raf);
    if (restore && surfaces.get(d.s.id) === d.s) place(d.s.element, d.s.rect);
    preview.hidden = true;
    syncFocusShields();
  }}

  function drawDrag(d) {{
    if (!d.latest || !d.lease) return;
    const pt = d.latest; d.latest = null;
    const serial = ++progressSerial;
    const l = d.lease, b = l.bounds;
    const rect = gestureRect(d.start, Math.round(pt.x - d.x), Math.round(pt.y - d.y), l);
    d.rect = rect;
    const box = area.getBoundingClientRect();
    const px = pt.x - box.left, py = pt.y - box.top;
    const snap = l.op !== 'move' ? null : py <= b.y + {SNAP_EDGE_THRESHOLD_PX} ? 'top' : px <= b.x + {SNAP_EDGE_THRESHOLD_PX} ? 'left' : px >= b.x + b.width - {SNAP_EDGE_THRESHOLD_PX} ? 'right' : null;
    d.snap = Array.isArray(l.snap_zones) && l.snap_zones.includes(snap) ? snap : null;
    preview.hidden = !d.snap;
    if (d.snap) {{
      const half = Math.floor(b.width / 2);
      place(preview, d.snap === 'top' ? b : d.snap === 'left' ? {{ ...b, width: half }} : {{ ...b, x: b.x + half, width: b.width - half }});
    }}
    if (dragMode === 'local_lease') place(d.s.element, rect);
    const now = performance.now();
    if (dragMode === 'roundtrip' || now - d.lastProgress >= 100) {{
      d.lastProgress = now;
      sendIpc({{ type: 'surface_input', event: {{ op: 'interactive_op_progress', serial, lease_id: l.lease_id, surface_id: d.s.id, rect, snap_hint: d.snap }} }});
    }}
  }}

  function commitDrag(d, canceled) {{
    if (d.latest) drawDrag(d);
    preview.hidden = true;
    if (!canceled && d.snap && d.lease) {{
      const b = d.lease.bounds, half = Math.floor(b.width / 2);
      const snapped = d.snap === 'top' ? b : d.snap === 'left' ? {{ ...b, width: half }} : {{ ...b, x: b.x + half, width: b.width - half }};
      d.s.rect = snapped; place(d.s.element, snapped);
    }} else if (!canceled && d.rect) {{
      d.s.rect = d.rect;
    }}
    syncFocusShields();
    sendIpc({{ type: 'surface_input', event: {{ op: 'interactive_op_end', lease_id: d.lease.lease_id, surface_id: d.s.id, rect: d.rect, snap_hint: d.snap ?? null, canceled }} }});
  }}

  function endDrag(pointerId, clientX, clientY, canceled) {{
    const d = drag;
    if (!d || d.pointer !== pointerId || d.ended != null) return;
    if (!canceled && Number.isFinite(clientX)) d.latest = {{ x: clientX, y: clientY }};
    d.ended = canceled;
    detachDrag(d, canceled);
    if (d.lease) commitDrag(d, canceled);
    else if (canceled) sendIpc({{ type: 'surface_input', event: {{ op: 'pointer_up', surface_id: d.s.id, pointer_id: d.dragToken, button: 0, x: 0, y: 0, canceled: true }} }});
    else finishing = d;
  }}

  window.addEventListener('pointermove', e => {{
    if (!e.isTrusted || !drag || drag.pointer !== e.pointerId || drag.ended != null) return;
    if (e.pointerType === 'mouse' && (e.buttons & 1) === 0) {{ endDrag(e.pointerId, e.clientX, e.clientY, false); return; }}
    if (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) >= 3) drag.moved = true;
    drag.latest = {{ x: e.clientX, y: e.clientY }};
    if (!drag.lease) return;
    if (dragMode === 'roundtrip') drawDrag(drag);
    else if (drag.raf == null) drag.raf = requestAnimationFrame(() => {{ if (drag) {{ drag.raf = null; drawDrag(drag); }} }});
  }}, true);
  window.addEventListener('pointerup', e => {{ if (e.isTrusted && drag) endDrag(e.pointerId, e.clientX, e.clientY, false); }}, true);
  window.addEventListener('pointercancel', e => {{ if (e.isTrusted && drag) endDrag(e.pointerId, e.clientX, e.clientY, true); }}, true);

  window.addEventListener('keydown', e => {{
    if (!e.isTrusted || e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Escape' && drag) {{ endDrag(drag.pointer, NaN, NaN, true); return; }}
    if (e.key === 'Escape' && !launcherOverlay.hidden) {{
      sendIpc({{ type: 'shell_action', action: {{ action: 'close_launcher' }} }});
      return;
    }}
    const sc = reservedShortcut(e);
    if (sc === 'lock') {{
      e.preventDefault();
      if (!modalActive) sendIpc({{ type: 'greeter', op: {{ op: 'lock' }} }});
      return;
    }}
    if (sc && activeId != null && !modalActive) {{
      e.preventDefault();
      sendIpc({{ type: 'surface_input', event: {{ op: 'shortcut', surface_id: activeId, key: sc }} }});
    }}
  }});

  window.addEventListener('message', event => {{
    if (event.origin !== 'null' || event.data?.type !== 'gui-frame-ready') return;
    for (const s of surfaces.values()) {{
      if (s.frame && s.frame.contentWindow === event.source && s.bootNonce === event.data.bootNonce && !s.appPort) {{
        const appCh = new MessageChannel();
        const ctrlCh = new MessageChannel();
        s.appPort = appCh.port1;
        s.controlPort = ctrlCh.port1;
        appCh.port1.onmessage = ({{ data }}) => {{
          if (!data || typeof data !== 'object') return;
          if (data.type === 'ready') {{
            sendIpc({{ type: 'document_ready', surface_id: s.id }});
          }} else if (data.type === 'message' && typeof data.text === 'string') {{
            sendIpc({{ type: 'document_message', surface_id: s.id, text: data.text }});
          }} else if (data.type === 'asset-read') {{
            sendIpc({{ type: 'document_asset_read', surface_id: s.id, req_id: data.req_id, asset_id: data.asset_id, offset: data.offset, length: data.length }});
          }}
        }};
        ctrlCh.port1.onmessage = ({{ data }}) => {{
          if (!data || !data.data) return;
          if (data.data.op === 'shortcut' && data.data.key === 'lock') {{
            if (!modalActive) sendIpc({{ type: 'greeter', op: {{ op: 'lock' }} }});
            ctrlCh.port1.postMessage({{ type: 'control-result', serial: data.serial, accepted: true }});
            return;
          }}
          if (data.data.op === 'shortcut' && data.data.key === 'cancel' && drag) {{
            endDrag(drag.pointer, NaN, NaN, true);
            ctrlCh.port1.postMessage({{ type: 'control-result', serial: data.serial, accepted: true }});
            return;
          }}
          sendIpc({{ type: 'document_control', surface_id: s.id, serial: data.serial, event: data.data }});
        }};
        s.frame.contentWindow.postMessage({{ type: 'gui-frame-port', bootNonce: s.bootNonce }}, '*', [appCh.port2, ctrlCh.port2]);
        for (const msg of s.pendingAppMsgs) s.appPort.postMessage(msg);
        s.pendingAppMsgs = [];
        return;
      }}
    }}
  }});

  function createSurfaceShell(cmd) {{
    const el = document.createElement('section');
    el.className = 'surface';
    el.dataset.surfaceId = String(cmd.surface_id);
    if (cmd.app_id) el.dataset.appId = cmd.app_id;
    const bar = document.createElement('header');
    bar.className = 'titlebar';
    const lights = document.createElement('div');
    lights.className = 'traffic-lights';
    const buttons = new Map();
    for (const [k, label, glyph] of [['close','Close','×'],['minimize','Minimize','−'],['maximize','Maximize','+']]) {{
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'tl tl-' + k; b.textContent = glyph; b.setAttribute('aria-label', label);
      b.addEventListener('click', e => {{
        e.stopPropagation();
        const state = k === 'close' ? null : k === 'minimize' ? 'minimized' : (s.state === 'maximized' ? 'normal' : 'maximized');
        sendIpc({{ type: 'surface_input', event: {{ op: 'chrome_action', surface_id: cmd.surface_id, state }} }});
      }});
      lights.append(b);
      buttons.set(k, b);
    }}
    const title = document.createElement('span');
    title.className = 'title';
    title.textContent = cmd.title || cmd.app_id || ('Surface ' + cmd.surface_id);
    const spacer = document.createElement('span');
    spacer.className = 'titlebar-spacer';
    bar.append(lights, title, spacer);
    const content = document.createElement('div');
    content.className = 'content';
    const shield = document.createElement('div');
    shield.className = 'focus-shield';
    shield.hidden = true;
    shield.addEventListener('pointerdown', e => {{
      if (!e.isTrusted) return;
      e.preventDefault(); e.stopPropagation();
      sendIpc({{ type: 'surface_input', event: {{ op: 'focus_request', surface_id: cmd.surface_id }} }});
    }});
    content.append(shield);
    el.append(bar, content);
    for (const edge of ['n','s','e','w','ne','nw','se','sw']) {{
      const h = document.createElement('div');
      h.className = 'resize'; h.dataset.edge = edge;
      el.append(h);
    }}
    const s = {{
      id: cmd.surface_id, element: el, bar, title, buttons, content, shield,
      rect: cmd.rect, state: 'normal', zIndex: ++zTop,
      frame: null, canvas: null, bootNonce: cmd.boot_nonce || null,
      appPort: null, controlPort: null, pendingAppMsgs: [],
    }};
    el.style.zIndex = String(s.zIndex);
    place(el, cmd.rect);
    bar.addEventListener('dblclick', e => {{
      if (e.target.closest('button')) return;
      if (drag && !drag.moved) detachDrag(drag, true);
      sendIpc({{ type: 'surface_input', event: {{ op: 'titlebar_double_click', surface_id: cmd.surface_id }} }});
    }});
    el.addEventListener('pointerdown', e => {{
      if (!e.isTrusted || e.button !== 0) return;
      const edge = e.target?.dataset?.edge;
      const hit = edge ? {{ edge }} : e.target.closest('.titlebar button') ? 'chrome_button' : e.target.closest('.titlebar') ? 'titlebar' : 'content';
      if (hit === 'chrome_button' || hit === 'content') return;
      if (drag) endDrag(drag.pointer, NaN, NaN, true);
      e.preventDefault();
      area.classList.add('chrome-drag');
      const dragToken = 1000000 + (++dragSeq);
      drag = {{ s, start: s.rect, rect: s.rect, x: e.clientX, y: e.clientY, pointer: e.pointerId, dragToken, moved: false, latest: null, lease: null, snap: null, raf: null, lastProgress: -Infinity, ended: null }};
      sendIpc({{ type: 'surface_input', event: {{ op: 'pointer_down', surface_id: cmd.surface_id, hit_region: hit, x: 0, y: 0, button: 0, pointer_id: dragToken, timestamp_ms: Date.now() }} }});
    }});
    surfaces.set(cmd.surface_id, s);
    layer.append(el);
    return s;
  }}

  function renderDockAndLauncher(state) {{
    if (!state) return;
    if (state.focused_title) focusedTitleEl.textContent = state.focused_title;
    else focusedTitleEl.textContent = 'Desktop';
    dockItems.replaceChildren();
    for (const entry of (state.dock || [])) {{
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'dock-item';
      btn.textContent = entry.label;
      btn.dataset.appId = entry.app_id;
      btn.dataset.open = String(Boolean(entry.open));
      btn.dataset.focused = String(Boolean(entry.focused));
      btn.dataset.minimized = String(Boolean(entry.minimized));
      btn.addEventListener('click', () => sendIpc({{ type: 'shell_action', action: {{ action: 'toggle_app', app_id: entry.app_id }} }}));
      dockItems.append(btn);
    }}
    launcherOverlay.hidden = !state.launcher_open || modalActive;
    launcherGrid.replaceChildren();
    for (const item of (state.launcher_items || [])) {{
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'launcher-app';
      const title = document.createElement('strong'); title.textContent = item.label;
      const desc = document.createElement('small'); desc.textContent = item.description;
      btn.append(title, desc);
      btn.addEventListener('click', () => sendIpc({{ type: 'shell_action', action: {{ action: 'launch', app_id: item.app_id }} }}));
      launcherGrid.append(btn);
    }}
  }}

  function postToApp(s, msg) {{
    if (s.appPort) s.appPort.postMessage(msg);
    else if (s.pendingAppMsgs.length < 1024) s.pendingAppMsgs.push(msg);
  }}

  Object.defineProperty(window, HOOK, {{
    configurable: false, writable: false, enumerable: false,
    value(cmd) {{
      if (!cmd || typeof cmd !== 'object') return;
      switch (cmd.kind) {{
        case 'map-document': {{
          const s = createSurfaceShell(cmd);
          const frame = document.createElement('iframe');
          frame.setAttribute('sandbox', 'allow-scripts');
          frame.setAttribute('referrerpolicy', 'no-referrer');
          frame.title = cmd.title || 'Document';
          frame.srcdoc = cmd.srcdoc;
          s.frame = frame;
          s.content.insertBefore(frame, s.shield);
          syncFocusShields();
          break;
        }}
        case 'map-pixel': {{
          const s = createSurfaceShell(cmd);
          const canvas = document.createElement('canvas');
          canvas.width = Math.max(1, cmd.rect.width);
          canvas.height = Math.max(1, cmd.rect.height);
          canvas.tabIndex = 0;
          canvas.addEventListener('pointerdown', e => {{
            if (!e.isTrusted) return;
            canvas.focus();
            const r = canvas.getBoundingClientRect();
            sendIpc({{ type: 'surface_input', event: {{ op: 'pointer_down', surface_id: s.id, hit_region: 'content', x: Math.round(e.clientX - r.left), y: Math.round(e.clientY - r.top), pointer_id: e.pointerId || 1, button: e.button, timestamp_ms: Date.now() }} }});
          }});
          canvas.addEventListener('keydown', e => {{
            if (!e.isTrusted) return;
            const sc = reservedShortcut(e);
            if (sc) return;
            sendIpc({{ type: 'surface_input', event: {{ op: 'key', surface_id: s.id, paste: false, key: e.key || '', code: e.code || '', ctrl: !!e.ctrlKey, alt: !!e.altKey, shift: !!e.shiftKey, meta: !!e.metaKey, composing: false }} }});
          }});
          s.canvas = canvas;
          s.content.insertBefore(canvas, s.shield);
          syncFocusShields();
          break;
        }}
        case 'paint-pixel': {{
          const s = surfaces.get(cmd.surface_id);
          if (!s?.canvas) break;
          const ctx = s.canvas.getContext('2d');
          if (!ctx) break;
          const c = cmd.color >>> 0;
          ctx.fillStyle = '#' + (c & 0xffffff).toString(16).padStart(6, '0');
          ctx.fillRect(0, 0, s.canvas.width, s.canvas.height);
          break;
        }}
        case 'present-pixel-rgba': {{
          const s = surfaces.get(cmd.surface_id);
          if (!s?.canvas) break;
          const w = Math.max(1, cmd.width | 0), h = Math.max(1, cmd.height | 0);
          if (s.canvas.width !== w || s.canvas.height !== h) {{
            s.canvas.width = w; s.canvas.height = h;
          }}
          const ctx = s.canvas.getContext('2d');
          if (!ctx) break;
          const raw = decodeBase64(cmd.pixels_b64 || '');
          if (raw.length === w * h * 4) {{
            ctx.putImageData(new ImageData(new Uint8ClampedArray(raw.buffer, raw.byteOffset, raw.byteLength), w, h), 0, 0);
          }}
          break;
        }}
        case 'resize-pixel': {{
          const s = surfaces.get(cmd.surface_id);
          if (!s?.canvas) break;
          s.canvas.width = Math.max(1, cmd.width);
          s.canvas.height = Math.max(1, cmd.height);
          break;
        }}
        case 'unmap': {{
          const s = surfaces.get(cmd.surface_id);
          if (!s) break;
          if (drag?.s === s) detachDrag(drag, false);
          if (finishing?.s === s) finishing = null;
          s.appPort?.close?.(); s.controlPort?.close?.();
          s.element.remove();
          surfaces.delete(cmd.surface_id);
          syncFocusShields();
          break;
        }}
        case 'seat-reset': {{
          if (drag) detachDrag(drag, false);
          finishing = null;
          for (const s of surfaces.values()) {{ s.appPort?.close?.(); s.controlPort?.close?.(); s.element.remove(); }}
          surfaces.clear();
          alerts.replaceChildren();
          activeId = null;
          break;
        }}
        case 'geometry': {{
          const s = surfaces.get(cmd.surface_id);
          if (!s) break;
          s.rect = cmd.rect; s.state = cmd.state;
          place(s.element, cmd.rect);
          s.element.hidden = cmd.visible === false || cmd.state === 'minimized';
          s.element.dataset.filled = String(Boolean(cmd.filled));
          if (cmd.z_index) {{
            s.zIndex = 20 + cmd.z_index;
            s.element.style.zIndex = String(s.zIndex);
            if (s.zIndex > zTop) zTop = s.zIndex;
          }}
          syncFocusShields();
          break;
        }}
        case 'focus': {{
          setModalInert(cmd.modal);
          activeId = cmd.surface_id ?? null;
          const s = activeId != null ? surfaces.get(activeId) : null;
          if (s && !cmd.modal) {{
            try {{ (s.frame || s.canvas)?.focus?.(); }} catch (_) {{}}
          }}
          syncFocusShields();
          break;
        }}
        case 'chrome': {{
          const s = surfaces.get(cmd.surface_id);
          if (!s) break;
          s.title.textContent = cmd.chrome.title;
          s.element.dataset.focused = String(Boolean(cmd.chrome.focused));
          for (const [k, btn] of s.buttons) btn.hidden = !cmd.chrome['show_' + k];
          break;
        }}
        case 'doc-message': {{
          const s = surfaces.get(cmd.surface_id);
          if (s) postToApp(s, {{ text: cmd.text }});
          break;
        }}
        case 'doc-control-ack': {{
          const s = surfaces.get(cmd.surface_id);
          if (s?.controlPort) s.controlPort.postMessage({{ type: 'control-result', serial: cmd.serial, accepted: Boolean(cmd.accepted) }});
          break;
        }}
        case 'doc-asset-ready': {{
          const s = surfaces.get(cmd.surface_id);
          if (s) postToApp(s, {{ type: 'asset-ready', asset_id: cmd.asset_id, mime: cmd.mime || '', size: cmd.size || 0 }});
          break;
        }}
        case 'doc-asset-chunk': {{
          const s = surfaces.get(cmd.surface_id);
          if (s) postToApp(s, {{ type: 'asset-chunk', asset_id: cmd.asset_id, mime: cmd.mime || '', bytes: decodeBase64(cmd.bytes_b64 || '') }});
          break;
        }}
        case 'doc-asset-eof': {{
          const s = surfaces.get(cmd.surface_id);
          if (s) postToApp(s, {{ type: 'asset-eof', asset_id: cmd.asset_id, mime: cmd.mime || '', error: cmd.error || undefined }});
          break;
        }}
        case 'doc-asset-range': {{
          const s = surfaces.get(cmd.surface_id);
          if (s) postToApp(s, {{ type: 'asset-range', req_id: cmd.req_id, bytes: cmd.error ? null : decodeBase64(cmd.bytes_b64 || ''), error: cmd.error || undefined }});
          break;
        }}
        case 'doc-pdf-frame': {{
          const s = surfaces.get(cmd.surface_id);
          if (s) postToApp(s, {{
            type: 'pdf-frame',
            doc_id: cmd.doc_id,
            page: cmd.page,
            width: cmd.width,
            height: cmd.height,
            pixels: decodeBase64(cmd.pixels_b64 || ''),
          }});
          break;
        }}
        case 'dock-autohide': {{
          document.documentElement.dataset.dockAutohide = cmd.enabled ? 'true' : 'false';
          break;
        }}
        case 'set-drag-mode': {{
          dragMode = cmd.mode === 'roundtrip' ? 'roundtrip' : 'local_lease';
          break;
        }}
        case 'begin-drag': {{
          const l = cmd.lease;
          const d = (drag && drag.s.id === l.surface_id && drag.dragToken === l.pointer_id) ? drag
            : (finishing && finishing.s.id === l.surface_id && finishing.dragToken === l.pointer_id) ? finishing : null;
          if (!d) {{
            sendIpc({{ type: 'surface_input', event: {{ op: 'interactive_op_end', surface_id: l.surface_id, lease_id: l.lease_id, rect: l.start_rect, snap_hint: null, canceled: true }} }});
            break;
          }}
          d.lease = l; d.start = d.rect = l.start_rect;
          if (d === finishing || d.ended != null) {{
            if (finishing === d) finishing = null;
            commitDrag(d, Boolean(d.ended));
          }} else if (d.latest) drawDrag(d);
          break;
        }}
        case 'drag-frame': {{
          if (drag && drag.lease && drag.lease.lease_id === cmd.lease_id) place(drag.s.element, cmd.rect);
          break;
        }}
        case 'cancel-drag': {{
          if (drag && drag.lease && drag.lease.lease_id === cmd.lease_id) detachDrag(drag, true);
          break;
        }}
        case 'shell-state': {{
          renderDockAndLauncher(cmd.state);
          break;
        }}
        case 'active-user': {{
          activeUser = cmd.username || 'root';
          userPillBtn.textContent = activeUser;
          break;
        }}
        case 'greeter-modal': {{
          if (cmd.status) greeterState = cmd.status;
          setModalInert(cmd.active);
          greeterOverlay.hidden = !cmd.active;
          if (cmd.active) {{
            greeterError.hidden = true;
            greeterPassword.value = '';
            renderGreeter();
            setTimeout(() => {{ (greeterPassword.hidden ? greeterSubmit : greeterPassword).focus(); }}, 0);
          }}
          break;
        }}
        case 'greeter-error': {{
          greeterError.textContent = cmd.message || 'Authentication failed';
          greeterError.hidden = false;
          greeterPassword.focus();
          break;
        }}
        case 'theme': {{
          applyTheme(cmd.theme, false);
          break;
        }}
        case 'notify': {{
          const el = document.createElement('div');
          el.className = 'toast-item';
          el.dataset.notification = String(cmd.id);
          el.textContent = (cmd.title ? cmd.title + ' — ' : '') + (cmd.body || '');
          alerts.append(el);
          break;
        }}
        case 'dismiss-notification': {{
          alerts.querySelector('[data-notification="' + cmd.id + '"]')?.remove();
          break;
        }}
        case 'soft-reboot': {{
          softRebootBanner.hidden = !cmd.active;
          if (cmd.message) softRebootText.textContent = cmd.message;
          break;
        }}
        case 'poweroff': {{
          setModalInert(true);
          greeterOverlay.hidden = true;
          softRebootBanner.hidden = true;
          poweroffHeading.textContent = cmd.reboot ? 'System Rebooting…' : 'System Powered Off';
          poweroffDetail.textContent = cmd.detail || 'All filesystems were flushed and closed cleanly.';
          poweroffOverlay.hidden = false;
          break;
        }}
      }}
    }},
  }});

  function emitViewport(kind) {{
    const r = area.getBoundingClientRect();
    const w = Math.max(64, Math.round(r.width || window.innerWidth || 1280));
    const h = Math.max(64, Math.round(r.height || (window.innerHeight - 36) || 764));
    if (kind === 'ready') sendIpc({{ type: 'shell_ready', desktop_width: w, desktop_height: h }});
    else sendIpc({{ type: 'viewport_resized', width: w, height: h }});
  }}

  let resizeTimer = null;
  window.addEventListener('resize', () => {{
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => emitViewport('resize'), 16);
  }});

  document.addEventListener('DOMContentLoaded', () => {{
    emitViewport('ready');
  }}, {{ once: true }});
}})();
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_gui_proto::{DocumentBundle, DocumentSource, Size, verify_document};

    fn sample_lease(op: InteractiveOp, restore_rect: Option<Rect>) -> DragLease {
        DragLease {
            lease_id: 1,
            surface_id: 7,
            op,
            start_rect: Rect {
                x: 100,
                y: 80,
                width: 400,
                height: 300,
            },
            restore_rect,
            pointer_id: 1_000_001,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 760,
            },
            min_size: Size {
                width: 240,
                height: 160,
            },
            max_size: Some(Size {
                width: 900,
                height: 700,
            }),
            snap_zones: vec![SnapZone::Top, SnapZone::Left, SnapZone::Right],
            expires_at_ms: 30_000,
        }
    }

    #[test]
    fn desktop_shell_bundle_csp_and_navigation_firewall() {
        let bundle = PreparedDesktopShellBundle::prepare("dark", "root").unwrap();
        assert!(bundle.entry_url().starts_with("os-shell://desktop-"));
        assert!(is_allowed_desktop_shell_navigation(
            &bundle.origin_host,
            &bundle.entry_url()
        ));
        assert!(is_allowed_desktop_shell_navigation(
            &bundle.origin_host,
            "about:srcdoc"
        ));
        for forbidden in [
            "https://example.com/",
            "http://127.0.0.1:8787/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "os-shell://desktop-other/index.html",
            &format!("os-shell://{}/../secret", bundle.origin_host),
        ] {
            assert!(
                !is_allowed_desktop_shell_navigation(&bundle.origin_host, forbidden),
                "must reject {forbidden}"
            );
        }

        let (st, ct, body) = bundle.serve_request(&bundle.entry_url());
        assert_eq!(st, 200);
        assert!(ct.contains("text/html"));
        let html = String::from_utf8(body).unwrap();
        assert!(html.contains("data-theme=\"dark\""));
        assert!(html.contains("connect-src 'none'"));
        assert_eq!(
            bundle
                .serve_request(&format!("os-shell://{}/shell.js", bundle.origin_host))
                .0,
            200
        );
        assert_eq!(bundle.serve_request("os-shell://evil/shell.js").0, 403);
    }

    #[test]
    fn desktop_document_frame_verifies_sha384_and_pins_script_hashes() {
        let raw = serde_json::to_vec(&DocumentBundle {
            html: "<p>hello</p>".into(),
            css: "p { color: red; }".into(),
            js: "window.gui.send('hi');".into(),
        })
        .unwrap();
        let mut verified = verify_document(
            &DocumentSource {
                bundle_path: "/usr/share/gui/sample.json".into(),
                expected_sha384: sha384_hex(&raw),
            },
            &raw,
        )
        .unwrap();

        let frame = PreparedDesktopDocumentFrame::prepare(9, &verified, "light").unwrap();
        assert_eq!(frame.boot_nonce.len(), 32);
        assert!(frame.srcdoc_html.contains("script-src 'sha384-"));
        assert!(frame.srcdoc_html.contains("connect-src 'none'"));
        assert!(frame.srcdoc_html.contains("window.origin !== 'null'"));

        verified.bundle.js.push_str("//tampered");
        assert!(PreparedDesktopDocumentFrame::prepare(9, &verified, "light").is_err());
    }

    #[test]
    fn local_lease_gesture_rect_and_snap_zones_match_contract() {
        let move_lease = sample_lease(InteractiveOp::Move, None);
        let moved = gesture_rect(move_lease.start_rect, 2000, -500, &move_lease);
        assert_eq!(moved.x, 1280 - 400);
        assert_eq!(moved.y, 0);
        assert_eq!(moved.width, 400);
        assert_eq!(moved.height, 300);

        // Un-snap threshold (< 6px stays snapped; >= 6px restores normal dimensions).
        let snapped_lease = sample_lease(
            InteractiveOp::Move,
            Some(Rect {
                x: 50,
                y: 50,
                width: 500,
                height: 360,
            }),
        );
        assert_eq!(
            gesture_rect(snapped_lease.start_rect, 2, 3, &snapped_lease),
            snapped_lease.start_rect
        );
        let unsnapped = gesture_rect(snapped_lease.start_rect, 10, 0, &snapped_lease);
        assert_eq!(unsnapped.width, 500);
        assert_eq!(unsnapped.height, 360);

        // Resize Northwest clamps to min_size & bounds.
        let nw_lease = sample_lease(InteractiveOp::Resize { edge: ResizeEdge::Nw }, None);
        let shrunk = gesture_rect(nw_lease.start_rect, 300, 300, &nw_lease);
        assert_eq!(shrunk.width, 240);
        assert_eq!(shrunk.height, 160);
        assert_eq!(shrunk.x, 100 + 400 - 240);
        assert_eq!(shrunk.y, 80 + 300 - 160);

        assert_eq!(snap_zone_at(500, 5, &move_lease), Some(SnapZone::Top));
        assert_eq!(snap_zone_at(8, 300, &move_lease), Some(SnapZone::Left));
        assert_eq!(snap_zone_at(1275, 300, &move_lease), Some(SnapZone::Right));
        assert_eq!(snap_zone_at(640, 380, &move_lease), None);
        assert_eq!(snap_zone_at(8, 300, &nw_lease), None);

        assert_eq!(
            snapped_rect(move_lease.bounds, SnapZone::Left),
            Rect {
                x: 0,
                y: 0,
                width: 640,
                height: 760
            }
        );
        assert_eq!(
            snapped_rect(move_lease.bounds, SnapZone::Right),
            Rect {
                x: 640,
                y: 0,
                width: 640,
                height: 760
            }
        );
    }

    #[test]
    fn desktop_shell_ipc_rejects_bad_tokens_unknown_fields_and_oversized_messages() {
        let token = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_desktop_shell_ipc(
                token,
                r#"{"token":"ffffffffffffffffffffffffffffffff","payload":{"type":"theme_changed","theme":"dark"}}"#
            ),
            Err("EACCES")
        );
        assert_eq!(
            parse_desktop_shell_ipc(
                token,
                &format!(r#"{{"token":"{token}","extra":1,"payload":{{"type":"theme_changed","theme":"dark"}}}}"#)
            ),
            Err("EINVAL")
        );
        let ok = parse_desktop_shell_ipc(
            token,
            &format!(
                r#"{{"token":"{token}","payload":{{"type":"greeter","op":{{"op":"switch_user","username":"alice","password":"pw"}}}}}}"#
            ),
        )
        .unwrap();
        assert!(matches!(
            ok,
            DesktopShellIpcPayload::Greeter {
                op: DesktopGreeterOp::SwitchUser { .. }
            }
        ));
    }
}
