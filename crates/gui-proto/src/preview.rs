//! Preview compute jobs, media stream controls, and session event operations.

use serde::{Deserialize, Serialize};

pub const MAX_STREAM_ASSET_BLOB: u64 = 64 << 20;
pub const MAX_STREAM_ASSET_RANGE: u64 = 1 << 30;
pub const MAX_STREAM_ASSETS_PER_SURFACE: usize = 32;
pub const MAX_PDF_BYTES: u64 = 100_000_000;
pub const MAX_ARCHIVE_BYTES: u64 = 50_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetStreamMode {
    Blob,
    RangePull,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreviewJobKind {
    PdfOpen {},
    PdfRender {
        doc_id: u32,
        page: u32,
        width: u32,
    },
    PdfClose {
        doc_id: u32,
    },
    ListArchive {},
    Diagram {
        source: String,
    },
    Highlight {
        language: String,
        group: String,
        text: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfPageSize {
    pub width_milli: u32,
    pub height_milli: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveMember {
    pub path: String,
    pub size: u64,
    pub directory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreviewJobOutput {
    PdfOpened {
        doc_id: u32,
        pages: Vec<PdfPageSize>,
    },
    PdfRendered {
        doc_id: u32,
        page: u32,
        width: u32,
        height: u32,
    },
    PdfClosed {},
    ArchiveListed {
        entries: Vec<ArchiveMember>,
        more: bool,
    },
    Text {
        text: String,
    },
    Error {
        detail: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum MediaControlOp {
    OpenSpeaker {
        path: String,
    },
    BroadcastPresent {
        path: String,
        column: u32,
        row: u32,
    },
    ListenSdp {
        stream_id: String,
        label: String,
        offer_sdp: String,
        #[serde(default)]
        is_voice: bool,
    },
    StopListen {
        #[serde(default)]
        stream_id: Option<String>,
    },
    CaptureMicOffer {
        stream_id: String,
    },
    CaptureMicAnswer {
        stream_id: String,
        answer_sdp: String,
    },
    StopCapture {
        stream_id: String,
    },
    GoLive {
        path: String,
        keep: bool,
    },
    FetchPresentState {
        device: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum MediaEventPayload {
    SpeakerOpened {
        request_id: u64,
        ok: bool,
    },
    PresentBroadcast {
        path: String,
        column: u32,
        row: u32,
    },
    PresentState {
        request_id: u64,
        device: String,
        #[serde(default)]
        body_json: Option<String>,
        #[serde(default)]
        error: Option<String>,
    },
    SdpAnswer {
        request_id: u64,
        stream_id: String,
        sdp: String,
    },
    MicOffer {
        request_id: u64,
        stream_id: String,
        sdp: String,
        mid: String,
    },
    MicConnected {
        request_id: u64,
        stream_id: String,
    },
    StreamState {
        stream_id: String,
        state: String,
    },
    LiveSoundState {
        #[serde(default)]
        device: Option<String>,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        recording: Option<String>,
        #[serde(default)]
        since_ms: u64,
        #[serde(default)]
        progress: String,
        #[serde(default)]
        note: Option<String>,
        active: bool,
    },
    Error {
        request_id: u64,
        #[serde(default)]
        stream_id: Option<String>,
        detail: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionEventOp {
    Subscribe {},
    Unsubscribe {},
    Send { payload_json: String },
}

