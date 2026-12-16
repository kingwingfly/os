//! Sealed Document bundle paths and SHA-384 verification helpers.

use abi::Errno;
pub use os_sha256::{sha384_bytes, sha384_hex};
use serde::{Deserialize, Serialize};

pub const SAMPLE_BUNDLE: &str = "/usr/share/gui/samples/doc-view.json";
pub const TERMINAL_BUNDLE: &str = "/usr/share/gui/terminal/terminal.json";
pub const FILES_BUNDLE: &str = "/usr/share/gui/files/files.json";
pub const MOUNTS_BUNDLE: &str = "/usr/share/gui/mounts/mounts.json";
pub const SETTINGS_BUNDLE: &str = "/usr/share/gui/settings/settings.json";
pub const EDITOR_BUNDLE: &str = "/usr/share/gui/editor/editor.json";
pub const PREVIEW_BUNDLE: &str = "/usr/share/gui/preview/preview.json";
pub const PRESENT_BUNDLE: &str = "/usr/share/gui/present/present.json";
pub const SYSMON_BUNDLE: &str = "/usr/share/gui/sysmon/sysmon.json";
pub const MAX_BUNDLE: usize = 2 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentSource {
    pub bundle_path: String,
    pub expected_sha384: String,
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
    pub content_sha384: String,
    pub script_sha384: String,
    pub style_sha384: String,
    pub bundle: DocumentBundle,
}

pub fn verify_document(source: &DocumentSource, raw: &[u8]) -> Result<VerifiedDocument, Errno> {
    if raw.len() > MAX_BUNDLE {
        return Err(Errno::E2BIG);
    }
    let content_sha384 = sha384_hex(raw);
    if content_sha384 != source.expected_sha384 {
        return Err(Errno::EIO);
    }
    let bundle: DocumentBundle = serde_json::from_slice(raw).map_err(|_| Errno::EINVAL)?;
    Ok(VerifiedDocument {
        content_sha384,
        script_sha384: sha384_hex(bundle.js.as_bytes()),
        style_sha384: sha384_hex(bundle.css.as_bytes()),
        bundle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha384_matches_fips_180_4_vectors() {
        assert_eq!(
            sha384_hex(b""),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            sha384_hex(b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha384_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
    }
}
