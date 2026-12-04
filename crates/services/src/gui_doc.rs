//! Shared GUI Document surface message chunking and bounded reassembly.
//!
//! GUI v1 caps each `ClientReq::DocumentReply` and `InputEvent::DocumentMessage`
//! payload at `os_gui_proto::MAX_DOCUMENT_MESSAGE` (4096 UTF-8 bytes). Any Document
//! application (such as `/usr/bin/terminal` or `/usr/bin/files`) can reuse these
//! helpers to split larger JSON payloads at UTF-8 character boundaries while
//! accounting for JSON string escaping overhead.

use os_gui_proto::MAX_DOCUMENT_MESSAGE;
use serde::Deserialize;

/// Maximum wire size reserved for any single `DocumentReply` JSON payload.
pub const MAX_CHUNK_WIRE_BYTES: usize = MAX_DOCUMENT_MESSAGE - 64;

/// Hard upper bound on a reassembled chunked Document message (`256 KiB`).
pub const MAX_ASSEMBLED_DOCUMENT_BYTES: usize = 256 * 1024;

/// Maximum number of chunks allowed for a single assembled message.
const MAX_CHUNKS: usize = 256;

/// Split an arbitrary UTF-8 JSON payload into one or more wire frames, each strictly
/// `<= MAX_DOCUMENT_MESSAGE` (4096) UTF-8 bytes so `ClientReq::DocumentReply` never overflows.
pub fn chunk_document_message(seq: u64, payload: &str) -> Vec<String> {
    if payload.len() <= MAX_CHUNK_WIRE_BYTES {
        return vec![payload.to_owned()];
    }
    // Split on UTF-8 char boundaries while accounting for JSON escaping overhead of `d`.
    // Reserve generous room for envelope `{"t":"chunk","id":...,"i":...,"n":...,"d":"..."}` (~80 bytes).
    let max_encoded_d = MAX_CHUNK_WIRE_BYTES - 120;
    let mut slices: Vec<&str> = Vec::new();
    let mut start = 0usize;
    while start < payload.len() {
        let mut end = start;
        let mut encoded_len = 0usize;
        for (rel_idx, ch) in payload[start..].char_indices() {
            let char_json_len = match ch {
                '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
                c if (c as u32) < 0x20 => 6,
                c => c.len_utf8(),
            };
            if encoded_len + char_json_len > max_encoded_d && end > start {
                break;
            }
            encoded_len += char_json_len;
            end = start + rel_idx + ch.len_utf8();
        }
        if end == start {
            // Guaranteed progress for any single character.
            let ch = payload[start..].chars().next().unwrap();
            end = start + ch.len_utf8();
        }
        slices.push(&payload[start..end]);
        start = end;
    }

    let total = slices.len();
    slices
        .into_iter()
        .enumerate()
        .map(|(i, part)| {
            let frame = serde_json::json!({
                "t": "chunk",
                "id": seq,
                "i": i,
                "n": total,
                "d": part,
            })
            .to_string();
            debug_assert!(frame.len() <= MAX_DOCUMENT_MESSAGE);
            frame
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkEnvelope {
    t: String,
    id: u64,
    i: u32,
    n: u32,
    d: String,
}

/// Explicit classification returned by [`DocChunkAssembler::feed`] so both the
/// compositor activation gate and Document applications stay strictly in sync on
/// partial, non-chunk, and malformed chunk frames (`USER3-P1-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedOutcome {
    /// All chunks for the message arrived; contains the complete reassembled payload.
    Complete(String),
    /// Valid chunk accepted; waiting for remaining chunks of this message.
    Incomplete,
    /// Frame is not a `"t":"chunk"` envelope (any buffered chunk state was reset).
    NotChunk,
    /// Frame claimed `"t":"chunk"` but violated the strict envelope schema, bounds,
    /// or duplicate-index / byte-cap invariants (any buffered chunk state was reset).
    InvalidChunk,
}

impl FeedOutcome {
    /// Return the deliverable message payload for Document applications (`Some` for
    /// `Complete` or `NotChunk`, `None` for `Incomplete` or `InvalidChunk`).
    pub fn into_payload<'a>(self, raw: &'a str) -> Option<std::borrow::Cow<'a, str>> {
        match self {
            Self::Complete(full) => Some(std::borrow::Cow::Owned(full)),
            Self::NotChunk => Some(std::borrow::Cow::Borrowed(raw)),
            Self::Incomplete | Self::InvalidChunk => None,
        }
    }
}

/// Bounded assembler for `{"t":"chunk","id":u64,"i":u32,"n":u32,"d":"..."}` frames
/// with configurable payload and chunk limits (defaults to `256 KiB` / `256` chunks).
#[derive(Clone, Debug)]
pub struct DocChunkAssembler {
    id: u64,
    total: usize,
    parts: Vec<Option<String>>,
    received_bytes: usize,
    max_bytes: usize,
    max_chunks: usize,
}

impl Default for DocChunkAssembler {
    fn default() -> Self {
        Self::with_limits(MAX_ASSEMBLED_DOCUMENT_BYTES, MAX_CHUNKS)
    }
}

impl DocChunkAssembler {
    /// Construct a chunk assembler with explicit payload-byte and chunk-count bounds.
    pub fn with_limits(max_bytes: usize, max_chunks: usize) -> Self {
        Self {
            id: 0,
            total: 0,
            parts: Vec::new(),
            received_bytes: 0,
            max_bytes,
            max_chunks,
        }
    }

    /// Return the active in-flight chunk sequence ID, if any chunks are currently buffered.
    pub fn active_id(&self) -> Option<u64> {
        (self.total > 0).then_some(self.id)
    }

    /// Reset all partially received chunk state.
    pub fn reset(&mut self) {
        self.id = 0;
        self.total = 0;
        self.parts.clear();
        self.received_bytes = 0;
    }

    /// Push one chunk; returns the complete reassembled string once all `n` parts arrive.
    pub fn push(&mut self, id: u64, idx: u32, total: u32, data: String) -> Option<String> {
        match self.push_outcome(id, idx, total, data) {
            FeedOutcome::Complete(full) => Some(full),
            FeedOutcome::Incomplete | FeedOutcome::InvalidChunk | FeedOutcome::NotChunk => None,
        }
    }

    fn push_outcome(&mut self, id: u64, idx: u32, total: u32, data: String) -> FeedOutcome {
        let Ok(total) = usize::try_from(total) else {
            self.reset();
            return FeedOutcome::InvalidChunk;
        };
        let Ok(idx) = usize::try_from(idx) else {
            self.reset();
            return FeedOutcome::InvalidChunk;
        };
        if total == 0 || total > self.max_chunks || idx >= total {
            self.reset();
            return FeedOutcome::InvalidChunk;
        }
        if self.total == 0 || self.id != id || self.total != total {
            self.id = id;
            self.total = total;
            self.parts = vec![None; total];
            self.received_bytes = 0;
        }
        if self.parts[idx].is_some() {
            self.reset();
            return FeedOutcome::InvalidChunk;
        }
        if self.received_bytes.saturating_add(data.len()) > self.max_bytes {
            self.reset();
            return FeedOutcome::InvalidChunk;
        }
        self.received_bytes += data.len();
        self.parts[idx] = Some(data);
        if self.parts.iter().all(Option::is_some) {
            let mut out = String::with_capacity(self.received_bytes);
            for part in self.parts.drain(..).flatten() {
                out.push_str(&part);
            }
            self.reset();
            return FeedOutcome::Complete(out);
        }
        FeedOutcome::Incomplete
    }

    /// Feed a raw Document JSON frame, resetting partial chunk state whenever a non-chunk
    /// or malformed chunk envelope is observed so senders cannot desync chunk reassembly.
    pub fn feed(&mut self, raw: &str) -> FeedOutcome {
        let is_chunk_tag = serde_json::from_str::<serde_json::Value>(raw)
            .ok()
            .and_then(|v| {
                v.as_object()
                    .and_then(|o| o.get("t"))
                    .and_then(serde_json::Value::as_str)
                    .map(|s| s == "chunk")
            })
            .unwrap_or(false);
        if !is_chunk_tag {
            self.reset();
            return FeedOutcome::NotChunk;
        }
        let Ok(env) = serde_json::from_str::<ChunkEnvelope>(raw) else {
            self.reset();
            return FeedOutcome::InvalidChunk;
        };
        if env.t != "chunk" {
            self.reset();
            return FeedOutcome::InvalidChunk;
        }
        self.push_outcome(env.id, env.i, env.n, env.d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn chunk_and_reassemble_unicode_and_escapes() {
        let big = "\"\\界🚀\n".repeat(1500);
        let chunks = chunk_document_message(7, &big);
        assert!(chunks.len() > 2);
        let mut asm = DocChunkAssembler::default();
        let mut completed = None;
        for (idx, frame) in chunks.iter().enumerate() {
            assert!(
                frame.len() <= MAX_DOCUMENT_MESSAGE,
                "chunk {idx} exceeded {MAX_DOCUMENT_MESSAGE} bytes: {}",
                frame.len()
            );
            let parsed: Value = serde_json::from_str(frame).unwrap();
            assert_eq!(parsed["t"], "chunk");
            assert_eq!(parsed["id"], 7);
            assert_eq!(parsed["i"], idx);
            assert_eq!(parsed["n"], chunks.len());
            let next = asm.feed(frame);
            if idx + 1 < chunks.len() {
                assert_eq!(next, FeedOutcome::Incomplete);
            } else {
                completed = match next {
                    FeedOutcome::Complete(s) => Some(s),
                    other => panic!("expected Complete on last chunk, got {other:?}"),
                };
            }
        }
        assert_eq!(completed.as_deref(), Some(big.as_str()));
    }

    #[test]
    fn assembler_passes_non_chunks_resets_on_invalid_and_enforces_256kib_cap() {
        let mut asm = DocChunkAssembler::default();
        assert_eq!(asm.feed(r#"{"t":"ready"}"#), FeedOutcome::NotChunk);
        assert_eq!(
            asm.feed(r#"{"t":"chunk","id":1,"i":0,"n":2,"d":"hello "}"#),
            FeedOutcome::Incomplete
        );
        // Malformed chunk with unknown field MUST return InvalidChunk AND reset buffered chunk 0!
        assert_eq!(
            asm.feed(r#"{"t":"chunk","extra":1}"#),
            FeedOutcome::InvalidChunk
        );
        assert_eq!(asm.active_id(), None);
        // Sending chunk 1 after reset must NOT complete the earlier chunk 0!
        assert_eq!(
            asm.feed(r#"{"t":"chunk","id":1,"i":1,"n":2,"d":"world"}"#),
            FeedOutcome::Incomplete
        );
        // Non-chunk frame MUST also reset partial buffered state!
        assert_eq!(asm.feed(r#"{"t":"ping"}"#), FeedOutcome::NotChunk);
        assert_eq!(asm.active_id(), None);

        // Normal 2-part assembly and duplicate rejection.
        assert_eq!(asm.push(1, 1, 2, "world".into()), None);
        assert_eq!(asm.push(1, 0, 2, "hello ".into()).as_deref(), Some("hello world"));
        assert_eq!(asm.push(1, 1, 2, "world".into()), None);
        // Duplicate index resets and fails.
        assert_eq!(
            asm.feed(r#"{"t":"chunk","id":1,"i":1,"n":2,"d":"dup"}"#),
            FeedOutcome::InvalidChunk
        );
        assert_eq!(asm.active_id(), None);

        let huge = "x".repeat(MAX_ASSEMBLED_DOCUMENT_BYTES + 1);
        assert_eq!(asm.push(2, 0, 1, huge), None);
        assert_eq!(asm.push(3, 0, 0, "bad".into()), None);
        assert_eq!(asm.push(3, 2, 2, "bad".into()), None);
    }
}
