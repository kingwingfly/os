//! Standalone Presentation application model & wire messages (`#122`).
//!
//! Presentation is a 100% userspace application (`/usr/bin/present`) communicating over
//! the generic WebSocket / channel socket bridge (`/run/ws.sock` -> `/api/ws/channels`),
//! with ZERO kernel device drivers (`/dev/present` is gone).

use crate::preview::Slide;
use abi::ws_ctl::valid_channel_name;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Upper bound for staged presentation decks (50 MiB, stored in CloudFS `/srv/present/<room>/`).
pub const MAX_DECK_BYTES: u64 = 50 * 1024 * 1024;

/// Single-instance control socket requests sent to `/run/user/<uid>/present.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PresentControlReq {
    Lobby {},
    Focus {},
    Host {
        path: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        access: Option<String>,
    },
    Join {
        room: String,
    },
}

/// Reply returned over `/run/user/<uid>/present.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentControlReply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Summary of an active presentation room shown in the Lobby.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomSummary {
    pub name: String,
    pub owner: String,
    pub access: String,
    pub title: String,
    pub path: String,
    pub peers: usize,
    pub is_owner: bool,
    pub writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: String,
    pub name: String,
    pub uid: u32,
    pub is_owner: bool,
    pub writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterInfo {
    pub uid: u32,
    pub username: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeakRequest {
    pub peer_id: String,
    pub name: String,
    pub uid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSoundView {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<String>,
    pub since_ms: u64,
    pub progress: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Active room state pushed to the sealed Document UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRoomView {
    pub name: String,
    pub owner: String,
    pub access: String,
    pub is_owner: bool,
    pub writable: bool,
    pub title: String,
    pub path: String,
    pub format: String,
    pub slides: Vec<Vec<Slide>>,
    pub pdf_doc_id: u32,
    pub pdf_pages: usize,
    pub pdf_loading: bool,
    pub column: usize,
    pub row: usize,
    pub host_column: usize,
    pub host_row: usize,
    pub following: bool,
    pub peers: Vec<PeerInfo>,
    pub writers: Vec<WriterInfo>,
    pub requests: Vec<SpeakRequest>,
    pub my_peer_id: String,
    pub asked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_sound: Option<LiveSoundView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_audio: Option<String>,
    pub listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
}

/// Messages sent from `/usr/bin/present` (WASI) -> `web/gui/present/present.js` (WebView).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum PresentHostMsg {
    Snapshot {
        view: String,
        authenticated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cloud_user: Option<String>,
        decks: Vec<String>,
        rooms: Vec<RoomSummary>,
        room: Option<ActiveRoomView>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notice: Option<String>,
    },
    Paste {
        text: String,
    },
    PdfRendered {
        doc_id: u32,
        page: u32,
        width: u32,
        height: u32,
    },
}

/// Messages sent from `web/gui/present/present.js` (WebView) -> `/usr/bin/present` (WASI).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum PresentUiMsg {
    Ready,
    RefreshLobby,
    HostDeck {
        path: String,
        #[serde(default)]
        room: Option<String>,
        #[serde(default)]
        access: Option<String>,
    },
    JoinRoom {
        room: String,
    },
    LeaveRoom,
    GoSlide {
        column: usize,
        row: usize,
    },
    FollowHost,
    SetAccess {
        access: String,
    },
    AddCohost {
        username: String,
    },
    RemoveCohost {
        username: String,
    },
    AskToSpeak,
    WithdrawAsk,
    AllowPeer {
        peer_id: String,
    },
    DismissPeer {
        peer_id: String,
    },
    StopRoom,
    GoLive {
        keep: bool,
    },
    StopLiveSound,
    ListenAudio,
    StopListenAudio,
    CopyText {
        text: String,
    },
}

/// Derive a valid channel slug (`[a-z0-9][a-z0-9._-]{0,63}`) from a deck filename or room label.
pub fn derive_room_name(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let stem = base
        .strip_suffix(".slides.md")
        .or_else(|| base.strip_suffix(".md"))
        .or_else(|| base.rsplit_once('.').map(|(s, _)| s))
        .unwrap_or(base);
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in stem.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_') {
            slug.push(c);
            last_dash = false;
        } else if !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    let trimmed = slug.trim_matches(|c| matches!(c, '-' | '.' | '_'));
    if !trimmed.is_empty() && valid_channel_name(trimmed) {
        trimmed.to_owned()
    } else {
        "slides".to_owned()
    }
}

/// Validate a room access level (`public`, `authenticated`, `private`).
pub fn normalize_access(raw: Option<&str>) -> Result<String, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("public") => Ok("public".into()),
        Some("authenticated") => Ok("authenticated".into()),
        Some("private") => Ok("private".into()),
        Some(other) => Err(format!(
            "Invalid access '{other}' (use public, authenticated, or private)"
        )),
    }
}

/// Parse a `GET /api/ws/channels?kind=present` channel object into a [`RoomSummary`].
pub fn parse_room_summary(v: &Value) -> Option<RoomSummary> {
    let name = v.get("name")?.as_str()?.to_owned();
    let owner = v
        .get("owner")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let access = v
        .get("access")
        .and_then(Value::as_str)
        .unwrap_or("public")
        .to_owned();
    let meta = v.get("meta");
    let path = meta
        .and_then(|m| m.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let title = meta
        .and_then(|m| m.get("title"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            path.rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&name)
                .to_owned()
        });
    let peers = v.get("peers").and_then(Value::as_u64).unwrap_or(0) as usize;
    let is_owner = v.get("is_owner").and_then(Value::as_bool).unwrap_or(false);
    let writable = v.get("writable").and_then(Value::as_bool).unwrap_or(false);
    Some(RoomSummary {
        name,
        owner,
        access,
        title,
        path,
        peers,
        is_owner,
        writable,
    })
}

/// Clamp `(column, row)` to the valid bounds of a parsed 2D slide deck.
pub fn clamp_slide_pos(slides: &[Vec<Slide>], col: usize, row: usize) -> (usize, usize) {
    if slides.is_empty() {
        return (0, 0);
    }
    let c = col.min(slides.len() - 1);
    let r = if slides[c].is_empty() {
        0
    } else {
        row.min(slides[c].len() - 1)
    };
    (c, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_room_name_produces_valid_channel_slugs() {
        assert_eq!(derive_room_name("/home/user/My Talk.slides.md"), "my-talk");
        assert_eq!(derive_room_name("Q4_Roadmap.md"), "q4_roadmap");
        assert_eq!(derive_room_name("!!!.md"), "slides");
        assert!(valid_channel_name(&derive_room_name("/a/b/Deck 2026!.slides.md")));
    }

    #[test]
    fn normalize_access_validates_strictly() {
        assert_eq!(normalize_access(None).unwrap(), "public");
        assert_eq!(normalize_access(Some("authenticated")).unwrap(), "authenticated");
        assert_eq!(normalize_access(Some("private")).unwrap(), "private");
        assert!(normalize_access(Some("secret")).is_err());
    }
}
