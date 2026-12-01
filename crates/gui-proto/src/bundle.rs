//! Sealed Document bundle paths and SHA-256 verification helpers.

use abi::Errno;
use os_sha256::sha256_hex;
use serde::{Deserialize, Serialize};

pub const SAMPLE_BUNDLE: &str = "/usr/share/gui/samples/doc-view.json";
pub const TERMINAL_BUNDLE: &str = "/usr/share/gui/terminal/terminal.json";
pub const FILES_BUNDLE: &str = "/usr/share/gui/files/files.json";
pub const MOUNTS_BUNDLE: &str = "/usr/share/gui/mounts/mounts.json";
pub const SETTINGS_BUNDLE: &str = "/usr/share/gui/settings/settings.json";
pub const EDITOR_BUNDLE: &str = "/usr/share/gui/editor/editor.json";
pub const PREVIEW_BUNDLE: &str = "/usr/share/gui/preview/preview.json";
pub const PRESENT_BUNDLE: &str = "/usr/share/gui/present/present.json";
pub const MAX_BUNDLE: usize = 2 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentSource {
    pub bundle_path: String,
    pub expected_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentBundle {
    pub html: String,
    pub css: String,
    pub js: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDocument {
    pub content_sha256: String,
    pub script_sha256: String,
    pub style_sha256: String,
    pub bundle: DocumentBundle,
}

pub fn verify_document(source: &DocumentSource, raw: &[u8]) -> Result<VerifiedDocument, Errno> {
    if raw.len() > MAX_BUNDLE {
        return Err(Errno::E2BIG);
    }
    let content_sha256 = sha256_hex(raw);
    if content_sha256 != source.expected_sha256 {
        return Err(Errno::EIO);
    }
    let bundle: DocumentBundle = serde_json::from_slice(raw).map_err(|_| Errno::EINVAL)?;
    Ok(VerifiedDocument {
        content_sha256,
        script_sha256: sha256_hex(bundle.js.as_bytes()),
        style_sha256: sha256_hex(bundle.css.as_bytes()),
        bundle,
    })
}
