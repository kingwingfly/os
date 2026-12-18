//! Control device ioctl contract, strict `os-release(5)` / `extension-release` parsers, and
//! `vpick` filename parsing for dual-signed `sysext` and `confext` DDIs (Phase 4 #135).
//!
//! Uses instance-local `/dev/ext-ctl` with typed JSON ioctl payloads in the `0x5457_04xx` range
//! so the frozen 74-variant `abi::Call` syscall table remains unchanged.

use crate::boot::{valid_ext_selector_slug, valid_vpick_version};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Instance-local character device node for `systemd-sysext` and `systemd-confext` control.
pub const EXT_CTL_DEVICE: &str = "/dev/ext-ctl";
/// Query merge status and active extensions for an [`ExtensionClass`] (RO, any user).
pub const EXT_IOC_STATUS: u32 = 0x5457_0401;
/// List discovered extension candidates and verification/selection status (RO, any user).
pub const EXT_IOC_LIST: u32 = 0x5457_0402;
/// Verify and merge extensions for an [`ExtensionClass`] (RW, live caller `uid == 0` only).
pub const EXT_IOC_MERGE: u32 = 0x5457_0403;
/// Unmerge active extensions and restore immutable base mounts (RW, live caller `uid == 0` only).
pub const EXT_IOC_UNMERGE: u32 = 0x5457_0404;
/// Atomically re-discover, verify, and swap extension overlays (RW, live caller `uid == 0` only).
pub const EXT_IOC_REFRESH: u32 = 0x5457_0405;
/// Trigger Stage 2 automatic extension merge after `/etc/fstab` mounts (including `/var`) are
/// active (RW, live caller `uid == 0` only).
pub const EXT_IOC_STAGE2_AUTO_MERGE: u32 = 0x5457_0406;

/// Maximum permitted byte length of an `os-release` or `extension-release` file (64 KiB).
pub const MAX_OS_RELEASE_BYTES: usize = 64 * 1024;
/// Maximum number of distinct keys accepted in one `os-release` / `extension-release` file.
pub const MAX_OS_RELEASE_KEYS: usize = 256;
/// Maximum permitted byte length of a single unescaped `os-release` value.
pub const MAX_OS_RELEASE_VALUE_BYTES: usize = 4096;
/// Required `ARCHITECTURE` value for WebAssembly extensions in this OS.
pub const EXPECTED_EXTENSION_ARCH: &str = "wasm32";

/// Shadowing-priority search directories (highest -> lowest) for `sysext` DDIs.
pub const SYSEXT_SEARCH_DIRS: &[&str] = &[
    "/.extra/sysext",
    "/run/extensions",
    "/etc/extensions",
    "/var/lib/extensions",
];
/// Shadowing-priority search directories (highest -> lowest) for `confext` DDIs.
/// Intentionally excludes `/etc/confexts` to prevent self-referential recursion.
pub const CONFEXT_SEARCH_DIRS: &[&str] =
    &["/.extra/confext", "/run/confexts", "/var/lib/confexts"];
/// Canonical system storage directory for immutable `DdiKind::App` images.
pub const APPS_SYSTEM_DIR: &str = "/var/lib/apps";
/// Canonical user-relative storage directory (`~/.local/share/os/apps`) for unprivileged `DdiKind::App` images.
pub const APPS_USER_REL_DIR: &str = ".local/share/os/apps";
/// Canonical read-only runtime launcher projection directory for verified system apps.
pub const APPS_RUNTIME_DIR: &str = "/run/os/apps";

/// Extension overlay class managed by `/dev/ext-ctl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtensionClass {
    Sysext,
    Confext,
}

impl ExtensionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sysext => "sysext",
            Self::Confext => "confext",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "sysext" => Some(Self::Sysext),
            "confext" => Some(Self::Confext),
            _ => None,
        }
    }

    /// Target filesystem hierarchies managed by this extension class.
    pub const fn hierarchies(self) -> &'static [&'static str] {
        match self {
            Self::Sysext => &["/usr", "/opt"],
            Self::Confext => &["/etc"],
        }
    }

    /// Priority-ordered discovery directories (highest precedence first).
    pub const fn search_dirs(self) -> &'static [&'static str] {
        match self {
            Self::Sysext => SYSEXT_SEARCH_DIRS,
            Self::Confext => CONFEXT_SEARCH_DIRS,
        }
    }

    /// Canonical `extension-release` file path inside an extension image tree.
    pub fn release_file_path(self, name: &str) -> String {
        match self {
            Self::Sysext => format!("/usr/lib/extension-release.d/extension-release.{name}"),
            Self::Confext => format!("/etc/extension-release.d/extension-release.{name}"),
        }
    }
}

impl fmt::Display for ExtensionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discoverable Disk Image (DDI) class for `importctl --class=` and `pacman`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageClass {
    Rootfs,
    Boot,
    Sysext,
    Confext,
    App,
    Home,
}

impl ImageClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rootfs => "rootfs",
            Self::Boot => "boot",
            Self::Sysext => "sysext",
            Self::Confext => "confext",
            Self::App => "app",
            Self::Home => "home",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "rootfs" => Some(Self::Rootfs),
            "boot" => Some(Self::Boot),
            "sysext" => Some(Self::Sysext),
            "confext" => Some(Self::Confext),
            "app" => Some(Self::App),
            "home" => Some(Self::Home),
            _ => None,
        }
    }
}

impl fmt::Display for ImageClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Valid scopes listed in `SYSEXT_SCOPE` (or `CONFEXT_SCOPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtensionScope {
    Initrd,
    System,
    Portable,
}

impl ExtensionScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initrd => "initrd",
            Self::System => "system",
            Self::Portable => "portable",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "initrd" => Some(Self::Initrd),
            "system" => Some(Self::System),
            "portable" => Some(Self::Portable),
            _ => None,
        }
    }
}

impl fmt::Display for ExtensionScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ============================================================================
// `/dev/ext-ctl` Strict JSON Ioctl DTOs
// ============================================================================

/// Request payload for [`EXT_IOC_STATUS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtStatusReq {
    pub class: ExtensionClass,
}

/// Response payload for [`EXT_IOC_STATUS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtStatusResp {
    pub class: ExtensionClass,
    pub merged: bool,
    pub hierarchies: Vec<String>,
    pub volatile: bool,
    #[serde(default)]
    pub active: Vec<ActiveExtInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_os_release: Option<OsRelease>,
}

/// Request payload for [`EXT_IOC_LIST`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtListReq {
    pub class: ExtensionClass,
}

/// Response payload for [`EXT_IOC_LIST`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtListResp {
    pub class: ExtensionClass,
    #[serde(default)]
    pub candidates: Vec<ExtCandidateInfo>,
}

/// One discovered local extension candidate reported by `list`, `merge`, or `refresh`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtCandidateInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub path: String,
    pub source_dir: String,
    pub selected: bool,
    pub merged: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<ExtensionScope>,
    #[serde(default)]
    pub reload_manager: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_digest_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

/// One currently verified and merged extension layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveExtInfo {
    pub name: String,
    pub version: String,
    pub path: String,
    pub source_dir: String,
    pub hierarchies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<ExtensionScope>,
    #[serde(default)]
    pub reload_manager: bool,
    pub root_digest_sha384: String,
    pub publisher: String,
}

/// Request payload for [`EXT_IOC_MERGE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtMergeReq {
    pub class: ExtensionClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<Vec<String>>,
}

/// Response payload for [`EXT_IOC_MERGE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtMergeResp {
    pub class: ExtensionClass,
    #[serde(default)]
    pub active: Vec<ActiveExtInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<ExtCandidateInfo>,
    #[serde(default)]
    pub reload_manager_requested: bool,
}

/// Request payload for [`EXT_IOC_UNMERGE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtUnmergeReq {
    pub class: ExtensionClass,
}

/// Response payload for [`EXT_IOC_UNMERGE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtUnmergeResp {
    pub class: ExtensionClass,
    #[serde(default)]
    pub unmerged: Vec<String>,
    #[serde(default)]
    pub reload_manager_requested: bool,
}

/// Request payload for [`EXT_IOC_REFRESH`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtRefreshReq {
    pub class: ExtensionClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<Vec<String>>,
}

/// Response payload for [`EXT_IOC_REFRESH`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtRefreshResp {
    pub class: ExtensionClass,
    #[serde(default)]
    pub active: Vec<ActiveExtInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<ExtCandidateInfo>,
    #[serde(default)]
    pub reload_manager_requested: bool,
}

/// Request payload for [`EXT_IOC_STAGE2_AUTO_MERGE`] (empty JSON object `{}`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtStage2AutoMergeReq {}

/// Response payload for [`EXT_IOC_STAGE2_AUTO_MERGE`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtStage2AutoMergeResp {
    pub merged: bool,
}

// ============================================================================
// Strict `os-release(5)` & `extension-release` Parsers
// ============================================================================

fn valid_env_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_uppercase()
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

fn valid_os_id_token(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_release_level_token(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && !val.contains("..")
        && val.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'~' | b'^')
        })
}

fn parse_env_bool(raw: &str, key: &str) -> Result<bool, String> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" => Ok(true),
        "0" | "no" | "false" => Ok(false),
        _ => Err(format!(
            "invalid boolean value '{raw}' for {key} (expected 0|1|yes|no|true|false)"
        )),
    }
}

fn parse_env_value(raw: &str, line_no: usize) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(format!("line {line_no}: trailing backslash in double-quoted value"));
                    };
                    match next {
                        '"' | '\\' | '$' | '`' => out.push(next),
                        _ => {
                            return Err(format!(
                                "line {line_no}: unsupported escape '\\{next}' in double-quoted value"
                            ));
                        }
                    }
                }
                other => out.push(other),
            }
            if out.len() > MAX_OS_RELEASE_VALUE_BYTES {
                return Err(format!(
                    "line {line_no}: value exceeds {MAX_OS_RELEASE_VALUE_BYTES} bytes"
                ));
            }
        }
        if !closed {
            return Err(format!("line {line_no}: unclosed double quote"));
        }
        if !chars.all(|c| c == ' ') {
            return Err(format!(
                "line {line_no}: unexpected trailing characters after closing double quote"
            ));
        }
        return Ok(out);
    }

    if let Some(rest) = raw.strip_prefix('\'') {
        let Some((val, trailing)) = rest.split_once('\'') else {
            return Err(format!("line {line_no}: unclosed single quote"));
        };
        if !trailing.chars().all(|c| c == ' ') {
            return Err(format!(
                "line {line_no}: unexpected trailing characters after closing single quote"
            ));
        }
        if val.len() > MAX_OS_RELEASE_VALUE_BYTES {
            return Err(format!(
                "line {line_no}: value exceeds {MAX_OS_RELEASE_VALUE_BYTES} bytes"
            ));
        }
        return Ok(val.to_string());
    }

    let trimmed = raw.trim_end_matches(' ');
    if trimmed.len() > MAX_OS_RELEASE_VALUE_BYTES {
        return Err(format!(
            "line {line_no}: value exceeds {MAX_OS_RELEASE_VALUE_BYTES} bytes"
        ));
    }
    if trimmed.chars().any(|c| {
        c == ' ' || matches!(c, '"' | '\'' | '`' | '$' | '\\' | ';' | '|' | '&' | '<' | '>')
    }) {
        return Err(format!(
            "line {line_no}: unquoted value contains forbidden whitespace, quote, or shell metacharacter"
        ));
    }
    Ok(trimmed.to_string())
}

/// Strictly parse an `os-release(5)` key=value document into an ordered map.
///
/// Rejects inputs exceeding [`MAX_OS_RELEASE_BYTES`] (64 KiB), NUL bytes, any control character
/// other than Unix LF (`\n`), malformed keys, duplicate keys, unclosed quotes, unsupported
/// escapes, and trailing tokens after quoted values.
pub fn parse_os_release_fields(text: &str) -> Result<BTreeMap<String, String>, String> {
    if text.len() > MAX_OS_RELEASE_BYTES {
        return Err(format!(
            "os-release exceeds maximum size of {MAX_OS_RELEASE_BYTES} bytes"
        ));
    }
    if text.chars().any(|c| c == '\0' || (c.is_control() && c != '\n')) {
        return Err("os-release contains NUL or forbidden control character".into());
    }
    let mut fields = BTreeMap::new();
    for (idx, line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start_matches(' ');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = trimmed.split_once('=') else {
            return Err(format!("line {line_no}: expected KEY=VALUE assignment"));
        };
        if !valid_env_key(key) {
            return Err(format!("line {line_no}: invalid os-release key '{key}'"));
        }
        if fields.contains_key(key) {
            return Err(format!("line {line_no}: duplicate os-release key '{key}'"));
        }
        if fields.len() >= MAX_OS_RELEASE_KEYS {
            return Err(format!(
                "os-release exceeds maximum of {MAX_OS_RELEASE_KEYS} keys"
            ));
        }
        let val = parse_env_value(raw_val, line_no)?;
        fields.insert(key.to_string(), val);
    }
    Ok(fields)
}

fn parse_id_like(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for tok in raw.split(' ') {
        if tok.is_empty() {
            continue;
        }
        if !valid_os_id_token(tok) {
            return Err(format!("invalid ID_LIKE token '{tok}'"));
        }
        if seen.insert(tok) {
            out.push(tok.to_string());
        }
    }
    Ok(out)
}

fn parse_scope_list(raw: &str, key: &str) -> Result<Vec<ExtensionScope>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for tok in raw.split(' ') {
        if tok.is_empty() {
            continue;
        }
        let scope = ExtensionScope::parse(tok).ok_or_else(|| {
            format!("invalid {key} token '{tok}' (expected subset of initrd|system|portable)")
        })?;
        if !seen.insert(scope) {
            return Err(format!("duplicate {key} token '{tok}'"));
        }
        out.push(scope);
    }
    if out.is_empty() {
        return Err(format!("{key} must list at least one scope when specified"));
    }
    Ok(out)
}

/// Strictly parsed host `/etc/os-release` (or `/usr/lib/os-release`) metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsRelease {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub id_like: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysext_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confext_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pretty_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

impl OsRelease {
    /// Strictly parse UTF-8 bytes of an `os-release(5)` file.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_OS_RELEASE_BYTES {
            return Err(format!(
                "os-release exceeds maximum size of {MAX_OS_RELEASE_BYTES} bytes"
            ));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| "os-release must be valid UTF-8".to_string())?;
        Self::parse(text)
    }

    /// Strictly parse an `os-release(5)` string.
    pub fn parse(text: &str) -> Result<Self, String> {
        let fields = parse_os_release_fields(text)?;
        let id = fields
            .get("ID")
            .cloned()
            .ok_or_else(|| "os-release missing required ID field".to_string())?;
        let id_like = match fields.get("ID_LIKE") {
            Some(raw) => parse_id_like(raw)?,
            None => Vec::new(),
        };
        let version_id = fields.get("VERSION_ID").cloned();
        let sysext_level = fields.get("SYSEXT_LEVEL").cloned();
        let confext_level = fields.get("CONFEXT_LEVEL").cloned();
        let pretty_name = fields.get("PRETTY_NAME").cloned();
        let architecture = fields.get("ARCHITECTURE").cloned();
        let parsed = Self {
            id,
            id_like,
            version_id,
            sysext_level,
            confext_level,
            pretty_name,
            architecture,
            fields,
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate structural invariants of this [`OsRelease`] record.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_os_id_token(&self.id) || self.id == "_any" {
            return Err(format!("invalid host os-release ID '{}'", self.id));
        }
        for like in &self.id_like {
            if !valid_os_id_token(like) {
                return Err(format!("invalid host os-release ID_LIKE token '{like}'"));
            }
        }
        if let Some(ref v) = self.version_id
            && !valid_release_level_token(v)
        {
            return Err(format!("invalid host os-release VERSION_ID '{v}'"));
        }
        if let Some(ref l) = self.sysext_level
            && !valid_release_level_token(l)
        {
            return Err(format!("invalid host os-release SYSEXT_LEVEL '{l}'"));
        }
        if let Some(ref l) = self.confext_level
            && !valid_release_level_token(l)
        {
            return Err(format!("invalid host os-release CONFEXT_LEVEL '{l}'"));
        }
        if let Some(ref p) = self.pretty_name
            && (p.len() > MAX_OS_RELEASE_VALUE_BYTES
                || p.chars().any(|c| c == '\0' || c.is_control()))
        {
            return Err("invalid host os-release PRETTY_NAME".into());
        }
        if let Some(ref a) = self.architecture
            && !valid_os_id_token(a)
        {
            return Err(format!("invalid host os-release ARCHITECTURE '{a}'"));
        }
        Ok(())
    }
}

/// Strictly parsed `extension-release.d/extension-release.<NAME>` metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionRelease {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub id_like: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysext_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confext_level: Option<String>,
    #[serde(default = "default_extension_scope")]
    pub sysext_scope: Vec<ExtensionScope>,
    pub architecture: String,
    #[serde(default)]
    pub extension_reload_manager: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

fn default_extension_scope() -> Vec<ExtensionScope> {
    vec![ExtensionScope::System, ExtensionScope::Portable]
}

impl ExtensionRelease {
    /// Strictly parse UTF-8 bytes of an `extension-release.<NAME>` file.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_OS_RELEASE_BYTES {
            return Err(format!(
                "extension-release exceeds maximum size of {MAX_OS_RELEASE_BYTES} bytes"
            ));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "extension-release must be valid UTF-8".to_string())?;
        Self::parse(text)
    }

    /// Strictly parse and validate an `extension-release.<NAME>` string.
    pub fn parse(text: &str) -> Result<Self, String> {
        let fields = parse_os_release_fields(text)?;
        let id = fields
            .get("ID")
            .cloned()
            .ok_or_else(|| "extension-release missing required ID field".to_string())?;
        let id_like = match fields.get("ID_LIKE") {
            Some(raw) => parse_id_like(raw)?,
            None => Vec::new(),
        };
        let version_id = fields.get("VERSION_ID").cloned();
        let sysext_level = fields.get("SYSEXT_LEVEL").cloned();
        let confext_level = fields.get("CONFEXT_LEVEL").cloned();
        let sysext_scope_parsed = fields
            .get("SYSEXT_SCOPE")
            .map(|raw| parse_scope_list(raw, "SYSEXT_SCOPE"))
            .transpose()?;
        let confext_scope_parsed = fields
            .get("CONFEXT_SCOPE")
            .map(|raw| parse_scope_list(raw, "CONFEXT_SCOPE"))
            .transpose()?;
        let sysext_scope = match (sysext_scope_parsed, confext_scope_parsed) {
            (Some(s), Some(c)) => {
                let ss: BTreeSet<_> = s.iter().copied().collect();
                let cs: BTreeSet<_> = c.iter().copied().collect();
                if ss != cs {
                    return Err("conflicting SYSEXT_SCOPE and CONFEXT_SCOPE values".into());
                }
                s
            }
            (Some(s), None) => s,
            (None, Some(c)) => c,
            (None, None) => default_extension_scope(),
        };
        let architecture = fields
            .get("ARCHITECTURE")
            .cloned()
            .ok_or_else(|| "extension-release missing required ARCHITECTURE field".to_string())?;
        let extension_reload_manager = match fields.get("EXTENSION_RELOAD_MANAGER") {
            Some(raw) => parse_env_bool(raw, "EXTENSION_RELOAD_MANAGER")?,
            None => false,
        };
        let parsed = Self {
            id,
            id_like,
            version_id,
            sysext_level,
            confext_level,
            sysext_scope,
            architecture,
            extension_reload_manager,
            fields,
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate extension-release fields, enforcing `ARCHITECTURE == "wasm32"` and unique scopes.
    pub fn validate(&self) -> Result<(), String> {
        if self.id != "_any" && !valid_os_id_token(&self.id) {
            return Err(format!("invalid extension-release ID '{}'", self.id));
        }
        for like in &self.id_like {
            if !valid_os_id_token(like) {
                return Err(format!("invalid extension-release ID_LIKE token '{like}'"));
            }
        }
        if let Some(ref v) = self.version_id
            && !valid_release_level_token(v)
        {
            return Err(format!("invalid extension-release VERSION_ID '{v}'"));
        }
        if let Some(ref l) = self.sysext_level
            && !valid_release_level_token(l)
        {
            return Err(format!("invalid extension-release SYSEXT_LEVEL '{l}'"));
        }
        if let Some(ref l) = self.confext_level
            && !valid_release_level_token(l)
        {
            return Err(format!("invalid extension-release CONFEXT_LEVEL '{l}'"));
        }
        if self.sysext_scope.is_empty() {
            return Err("extension-release scope list must not be empty".into());
        }
        let mut seen = BTreeSet::new();
        for &scope in &self.sysext_scope {
            if !seen.insert(scope) {
                return Err(format!(
                    "duplicate extension-release scope '{}'",
                    scope.as_str()
                ));
            }
        }
        if self.architecture != EXPECTED_EXTENSION_ARCH {
            return Err(format!(
                "unsupported extension ARCHITECTURE '{}' (expected '{EXPECTED_EXTENSION_ARCH}')",
                self.architecture
            ));
        }
        Ok(())
    }

    /// Verify that this extension matches the immutable host [`OsRelease`] for `class` and `scope`.
    ///
    /// Rules (fail-closed):
    /// - Both `self` and `host` pass strict `validate()`.
    /// - `ARCHITECTURE == "wasm32"` (and matches `host.architecture` when set).
    /// - `scope` is present in `self.sysext_scope`.
    /// - `ID == "_any"` matches any host ID (still checking any explicitly specified `*_LEVEL` or
    ///   `VERSION_ID` on the extension against `host`).
    /// - Otherwise `ID` must equal `host.id` or an entry in `host.id_like`.
    /// - For `class`, if either extension or host sets `SYSEXT_LEVEL` (for `Sysext`) or
    ///   `CONFEXT_LEVEL` (for `Confext`), both must set it and match exactly; if the extension
    ///   also explicitly sets `VERSION_ID`, it must still match `host.version_id` (`R2-M3`).
    ///   Otherwise both must set `VERSION_ID` and match exactly.
    pub fn matches_host(
        &self,
        host: &OsRelease,
        class: ExtensionClass,
        scope: ExtensionScope,
    ) -> Result<(), String> {
        self.validate()?;
        host.validate()?;
        if let Some(ref host_arch) = host.architecture
            && host_arch != EXPECTED_EXTENSION_ARCH
        {
            return Err(format!(
                "host ARCHITECTURE '{host_arch}' does not match extension ARCHITECTURE '{}'",
                self.architecture
            ));
        }
        if !self.sysext_scope.contains(&scope) {
            return Err(format!(
                "extension does not permit scope '{}'",
                scope.as_str()
            ));
        }

        let (ext_level, host_level, level_key) = match class {
            ExtensionClass::Sysext => (&self.sysext_level, &host.sysext_level, "SYSEXT_LEVEL"),
            ExtensionClass::Confext => (&self.confext_level, &host.confext_level, "CONFEXT_LEVEL"),
        };

        if self.id == "_any" {
            if let Some(el) = ext_level
                && host_level.as_deref() != Some(el.as_str())
            {
                return Err(format!(
                    "extension {level_key}='{el}' does not match host {level_key}={host_level:?}"
                ));
            }
            if let Some(ev) = &self.version_id
                && host.version_id.as_deref() != Some(ev.as_str())
            {
                return Err(format!(
                    "extension VERSION_ID='{ev}' does not match host VERSION_ID={:?}",
                    host.version_id
                ));
            }
            return Ok(());
        }

        let id_ok = self.id == host.id || host.id_like.iter().any(|like| like == &self.id);
        if !id_ok {
            return Err(format!(
                "extension ID '{}' does not match host ID '{}' (ID_LIKE={:?})",
                self.id, host.id, host.id_like
            ));
        }

        if ext_level.is_some() || host_level.is_some() {
            if ext_level != host_level {
                return Err(format!(
                    "extension {level_key}={ext_level:?} does not match host {level_key}={host_level:?}"
                ));
            }
            if let Some(ev) = &self.version_id
                && host.version_id.as_deref() != Some(ev.as_str())
            {
                return Err(format!(
                    "extension VERSION_ID={:?} does not match host VERSION_ID={:?}",
                    Some(ev),
                    host.version_id
                ));
            }
            return Ok(());
        }

        match (&self.version_id, &host.version_id) {
            (Some(ev), Some(hv)) if ev == hv => Ok(()),
            (ev, hv) => Err(format!(
                "extension VERSION_ID={ev:?} does not match host VERSION_ID={hv:?}"
            )),
        }
    }
}

/// Known non-`wasm32` architecture tokens rejected when appearing as a trailing `_<arch>` suffix
/// in a `vpick` filename.
const UNSUPPORTED_VPICK_ARCHES: &[&str] = &[
    "x86-64",
    "x86_64",
    "x86",
    "amd64",
    "i386",
    "i686",
    "arm64",
    "aarch64",
    "arm",
    "arm-be",
    "arm64-be",
    "riscv64",
    "riscv32",
    "s390x",
    "s390",
    "ppc64",
    "ppc64-le",
    "ppc64le",
    "ppc",
    "ppc-le",
    "loongarch64",
    "mips64",
    "mips64-le",
    "mips",
    "mips-le",
    "sparc64",
    "sparc",
    "ia64",
    "alpha",
    "m68k",
    "sh4",
    "parisc",
    "parisc64",
    "arc",
    "wasm64",
];

/// Parse a flat (`<name>.raw`) or `vpick`-versioned (`<name>_<version>[_wasm32].raw`) extension
/// filename for `expected_name`.
///
/// Returns:
/// - `Some("")` for flat `<expected_name>.raw` (version comes from the sibling signed manifest),
/// - `Some(version)` for `<expected_name>_<version>.raw` or `<expected_name>_<version>_wasm32.raw`
///   (supporting `_` inside `<version>` per [`valid_vpick_version`]),
/// - `None` for dotfiles, path traversal (`..`, `/`, `\`), control/whitespace characters, invalid
///   slugs or versions, unsupported architecture suffixes (e.g. `_x86-64`, `_arm64`), or mismatched
///   names.
pub fn parse_vpick_filename(stem: &str, expected_name: &str) -> Option<String> {
    if !valid_ext_selector_slug(expected_name) {
        return None;
    }
    if stem.is_empty()
        || stem.len() > 255
        || stem.starts_with('.')
        || stem.contains("..")
        || stem.contains(['/', '\\', '\0'])
        || stem.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let base = stem.strip_suffix(".raw")?;
    if base == expected_name {
        return Some(String::new());
    }
    let rest = base.strip_prefix(expected_name)?.strip_prefix('_')?;
    if rest.is_empty() || rest == EXPECTED_EXTENSION_ARCH || rest.ends_with('_') {
        return None;
    }
    let ver = if let Some(v) = rest.strip_suffix("_wasm32") {
        if v.is_empty()
            || v == EXPECTED_EXTENSION_ARCH
            || v.ends_with('_')
            || v.ends_with("_wasm32")
        {
            return None;
        }
        v
    } else {
        rest
    };
    if ver.ends_with('_')
        || ver.split('_').any(|seg| seg.is_empty() || seg == EXPECTED_EXTENSION_ARCH)
        || UNSUPPORTED_VPICK_ARCHES.iter().any(|arch| {
            ver == *arch
                || ver
                    .strip_suffix(arch)
                    .is_some_and(|prefix| prefix.ends_with('_'))
        })
        || !valid_vpick_version(ver)
    {
        return None;
    }
    Some(ver.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_scopes_and_constants_match_contract() {
        assert_eq!(EXT_CTL_DEVICE, "/dev/ext-ctl");
        assert_eq!(EXT_IOC_STATUS, 0x5457_0401);
        assert_eq!(EXT_IOC_LIST, 0x5457_0402);
        assert_eq!(EXT_IOC_MERGE, 0x5457_0403);
        assert_eq!(EXT_IOC_UNMERGE, 0x5457_0404);
        assert_eq!(EXT_IOC_REFRESH, 0x5457_0405);
        assert_eq!(EXT_IOC_STAGE2_AUTO_MERGE, 0x5457_0406);

        assert_eq!(ExtensionClass::parse("sysext"), Some(ExtensionClass::Sysext));
        assert_eq!(
            ExtensionClass::parse("confext"),
            Some(ExtensionClass::Confext)
        );
        assert_eq!(ExtensionClass::parse("rootfs"), None);
        assert_eq!(ExtensionClass::Sysext.hierarchies(), &["/usr", "/opt"]);
        assert_eq!(ExtensionClass::Confext.hierarchies(), &["/etc"]);
        assert_eq!(
            ExtensionClass::Sysext.release_file_path("dev"),
            "/usr/lib/extension-release.d/extension-release.dev"
        );
        assert_eq!(
            ExtensionClass::Confext.release_file_path("net"),
            "/etc/extension-release.d/extension-release.net"
        );
        assert!(!ExtensionClass::Confext.search_dirs().contains(&"/etc/confexts"));

        for (raw, class) in [
            ("rootfs", ImageClass::Rootfs),
            ("boot", ImageClass::Boot),
            ("sysext", ImageClass::Sysext),
            ("confext", ImageClass::Confext),
            ("app", ImageClass::App),
            ("home", ImageClass::Home),
        ] {
            assert_eq!(ImageClass::parse(raw), Some(class));
            assert_eq!(class.as_str(), raw);
            assert_eq!(class.to_string(), raw);
        }
        assert_eq!(ImageClass::parse("kernel"), None);
    }

    #[test]
    fn ioctl_dtos_round_trip_and_deny_unknown_fields() {
        let host = OsRelease::parse("ID=\"os\"\nVERSION_ID=\"3\"\nPRETTY_NAME=\"OS 3\"\n").unwrap();
        let active = ActiveExtInfo {
            name: "devtools".into(),
            version: "1.2.3".into(),
            path: "/var/lib/extensions/devtools.v/devtools_1.2.3_wasm32.raw".into(),
            source_dir: "/var/lib/extensions".into(),
            hierarchies: vec!["/usr".into(), "/opt".into()],
            scope: vec![ExtensionScope::System],
            reload_manager: true,
            root_digest_sha384: "a".repeat(96),
            publisher: "root".into(),
        };
        let status = ExtStatusResp {
            class: ExtensionClass::Sysext,
            merged: true,
            hierarchies: vec!["/usr".into(), "/opt".into()],
            volatile: false,
            active: vec![active.clone()],
            host_os_release: Some(host),
        };
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(serde_json::from_str::<ExtStatusResp>(&json).unwrap(), status);

        let cand = ExtCandidateInfo {
            name: "devtools".into(),
            version: Some("1.2.3".into()),
            path: "/var/lib/extensions/devtools.v/devtools_1.2.3.raw".into(),
            source_dir: "/var/lib/extensions".into(),
            selected: true,
            merged: true,
            verified: true,
            rejection_reason: None,
            scope: vec![ExtensionScope::System, ExtensionScope::Portable],
            reload_manager: false,
            root_digest_sha384: Some("b".repeat(96)),
            publisher: Some("root".into()),
        };
        let list = ExtListResp {
            class: ExtensionClass::Sysext,
            candidates: vec![cand.clone()],
        };
        assert_eq!(
            serde_json::from_str::<ExtListResp>(&serde_json::to_string(&list).unwrap()).unwrap(),
            list
        );

        let merge_req = ExtMergeReq {
            class: ExtensionClass::Confext,
            selector: Some(vec!["netcfg@1.0".into()]),
        };
        assert_eq!(
            serde_json::from_str::<ExtMergeReq>(&serde_json::to_string(&merge_req).unwrap())
                .unwrap(),
            merge_req
        );
        let refresh = ExtRefreshResp {
            class: ExtensionClass::Sysext,
            active: vec![active],
            rejected: vec![cand],
            reload_manager_requested: true,
        };
        assert_eq!(
            serde_json::from_str::<ExtRefreshResp>(&serde_json::to_string(&refresh).unwrap())
                .unwrap(),
            refresh
        );

        assert!(serde_json::from_str::<ExtStatusReq>(r#"{"class":"sysext","extra":1}"#).is_err());
        assert!(serde_json::from_str::<ExtListReq>(r#"{"class":"confext","x":true}"#).is_err());
        assert!(serde_json::from_str::<ExtMergeReq>(r#"{"class":"sysext","force":true}"#).is_err());
        assert!(
            serde_json::from_str::<ExtUnmergeReq>(r#"{"class":"confext","extra":"no"}"#).is_err()
        );
        assert!(
            serde_json::from_str::<ExtRefreshReq>(r#"{"class":"sysext","skip_verify":true}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<ExtUnmergeResp>(
                r#"{"class":"confext","unmerged":[],"extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ExtMergeResp>(r#"{"class":"sysext","active":[],"extra":1}"#)
                .is_err()
        );
        let stage2_req = ExtStage2AutoMergeReq::default();
        assert_eq!(serde_json::to_string(&stage2_req).unwrap(), "{}");
        assert_eq!(
            serde_json::from_str::<ExtStage2AutoMergeReq>("{}").unwrap(),
            stage2_req
        );
        assert!(serde_json::from_str::<ExtStage2AutoMergeReq>(r#"{"extra":1}"#).is_err());
        let stage2_resp = ExtStage2AutoMergeResp { merged: true };
        assert_eq!(
            serde_json::from_str::<ExtStage2AutoMergeResp>(
                &serde_json::to_string(&stage2_resp).unwrap()
            )
            .unwrap(),
            stage2_resp
        );
        assert!(
            serde_json::from_str::<ExtStage2AutoMergeResp>(r#"{"merged":true,"extra":1}"#).is_err()
        );
    }

    #[test]
    fn os_release_strict_parser_handles_quotes_and_rejects_malformed() {
        let doc = "\
# comment
  # indented comment

ID=os
ID_LIKE=\"linux-wasm posix\"
VERSION_ID='3'
PRETTY_NAME=\"OS \\\"Amutable\\\" \\$3 \\\\ `ok`\"
HOME_URL=https://example.org/os
";
        let os = OsRelease::parse(doc).unwrap();
        assert_eq!(os.id, "os");
        assert_eq!(os.id_like, vec!["linux-wasm", "posix"]);
        assert_eq!(os.version_id.as_deref(), Some("3"));
        assert_eq!(os.pretty_name.as_deref(), Some("OS \"Amutable\" $3 \\ `ok`"));
        assert_eq!(
            os.fields.get("HOME_URL").map(String::as_str),
            Some("https://example.org/os")
        );

        // Duplicate keys rejected.
        assert!(OsRelease::parse("ID=os\nID=other\n").is_err());
        // Missing ID rejected.
        assert!(OsRelease::parse("VERSION_ID=3\n").is_err());
        // Host ID cannot be `_any`.
        assert!(OsRelease::parse("ID=_any\nVERSION_ID=3\n").is_err());
        // NUL and control characters rejected.
        assert!(OsRelease::parse("ID=os\0\n").is_err());
        assert!(OsRelease::parse("ID=os\r\n").is_err());
        assert!(OsRelease::parse("ID=os\x1b[31m\n").is_err());
        assert!(OsRelease::parse("ID=os\t\n").is_err());
        // Unclosed quotes & trailing garbage rejected.
        assert!(OsRelease::parse("ID=\"os\n").is_err());
        assert!(OsRelease::parse("ID='os\n").is_err());
        assert!(OsRelease::parse("ID=\"os\"junk\n").is_err());
        assert!(OsRelease::parse("ID='os'junk\n").is_err());
        assert!(OsRelease::parse("ID=\"os\\\"\n").is_err());
        assert!(OsRelease::parse("ID=\"os\\n\"\n").is_err());
        assert!(OsRelease::parse("ID=foo\"bar\n").is_err());
        assert!(OsRelease::parse("ID=foo bar\n").is_err());
        // Invalid keys / missing '=' rejected.
        assert!(OsRelease::parse("id=os\n").is_err());
        assert!(OsRelease::parse("1ID=os\n").is_err());
        assert!(OsRelease::parse("NO_EQUALS\n").is_err());
        // Size > 64 KiB rejected.
        let oversized = format!("ID=os\n# {}\n", "a".repeat(MAX_OS_RELEASE_BYTES));
        assert!(OsRelease::parse(&oversized).is_err());
        assert!(OsRelease::parse_bytes(oversized.as_bytes()).is_err());
    }

    #[test]
    fn extension_release_validation_and_host_matching() {
        let host = OsRelease::parse("ID=\"os\"\nID_LIKE=\"amutable\"\nVERSION_ID=\"3\"\n").unwrap();

        let ext = ExtensionRelease::parse(
            "ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nEXTENSION_RELOAD_MANAGER=yes\n",
        )
        .unwrap();
        assert_eq!(
            ext.sysext_scope,
            vec![ExtensionScope::System, ExtensionScope::Portable]
        );
        assert!(ext.extension_reload_manager);
        ext.matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
            .unwrap();
        ext.matches_host(&host, ExtensionClass::Confext, ExtensionScope::Portable)
            .unwrap();
        // Default scope excludes initrd.
        assert!(
            ext.matches_host(&host, ExtensionClass::Sysext, ExtensionScope::Initrd)
                .is_err()
        );

        // Matches host ID_LIKE.
        let like_ext = ExtensionRelease::parse(
            "ID=amutable\nVERSION_ID=3\nARCHITECTURE=wasm32\nSYSEXT_SCOPE=\"initrd system\"\n",
        )
        .unwrap();
        like_ext
            .matches_host(&host, ExtensionClass::Confext, ExtensionScope::Initrd)
            .unwrap();

        // Spoofing via extension's own ID_LIKE MUST NOT match host ID.
        let spoof = ExtensionRelease::parse(
            "ID=other\nID_LIKE=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
        )
        .unwrap();
        assert!(
            spoof
                .matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );

        // VERSION_ID mismatch rejected.
        let wrong_ver =
            ExtensionRelease::parse("ID=os\nVERSION_ID=2\nARCHITECTURE=wasm32\n").unwrap();
        assert!(
            wrong_ver
                .matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );
        // Missing VERSION_ID when *_LEVEL unset rejected.
        let no_ver = ExtensionRelease::parse("ID=os\nARCHITECTURE=wasm32\n").unwrap();
        assert!(
            no_ver
                .matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );

        // ID=_any matches without VERSION_ID, still checks scope & arch & explicit level.
        let any_ext = ExtensionRelease::parse("ID=_any\nARCHITECTURE=wasm32\n").unwrap();
        any_ext
            .matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
            .unwrap();
        let any_wrong_level =
            ExtensionRelease::parse("ID=_any\nSYSEXT_LEVEL=9\nARCHITECTURE=wasm32\n").unwrap();
        assert!(
            any_wrong_level
                .matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );

        // SYSEXT_LEVEL / CONFEXT_LEVEL exact match rules.
        let host_leveled = OsRelease::parse(
            "ID=os\nVERSION_ID=3\nSYSEXT_LEVEL=2.1\nCONFEXT_LEVEL=4\n",
        )
        .unwrap();
        let ext_level_ok =
            ExtensionRelease::parse("ID=os\nSYSEXT_LEVEL=2.1\nARCHITECTURE=wasm32\n").unwrap();
        ext_level_ok
            .matches_host(&host_leveled, ExtensionClass::Sysext, ExtensionScope::System)
            .unwrap();
        // Same ext fails for Confext (missing CONFEXT_LEVEL=4).
        assert!(
            ext_level_ok
                .matches_host(&host_leveled, ExtensionClass::Confext, ExtensionScope::System)
                .is_err()
        );
        // Extension with SYSEXT_LEVEL fails against host lacking SYSEXT_LEVEL.
        assert!(
            ext_level_ok
                .matches_host(&host, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );
        // Extension lacking SYSEXT_LEVEL fails against host requiring SYSEXT_LEVEL.
        assert!(
            ext.matches_host(&host_leveled, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );
        // R2-M3: explicit VERSION_ID mismatch MUST be rejected even when SYSEXT_LEVEL/CONFEXT_LEVEL matches.
        let ext_level_bad_ver = ExtensionRelease::parse(
            "ID=os\nVERSION_ID=99\nSYSEXT_LEVEL=2.1\nARCHITECTURE=wasm32\n",
        )
        .unwrap();
        assert!(
            ext_level_bad_ver
                .matches_host(&host_leveled, ExtensionClass::Sysext, ExtensionScope::System)
                .is_err()
        );
        let ext_level_good_ver = ExtensionRelease::parse(
            "ID=os\nVERSION_ID=3\nSYSEXT_LEVEL=2.1\nARCHITECTURE=wasm32\n",
        )
        .unwrap();
        ext_level_good_ver
            .matches_host(&host_leveled, ExtensionClass::Sysext, ExtensionScope::System)
            .unwrap();
        let any_level_bad_ver = ExtensionRelease::parse(
            "ID=_any\nVERSION_ID=99\nCONFEXT_LEVEL=4\nARCHITECTURE=wasm32\n",
        )
        .unwrap();
        assert!(
            any_level_bad_ver
                .matches_host(&host_leveled, ExtensionClass::Confext, ExtensionScope::System)
                .is_err()
        );
        let any_level_good_ver = ExtensionRelease::parse(
            "ID=_any\nVERSION_ID=3\nCONFEXT_LEVEL=4\nARCHITECTURE=wasm32\n",
        )
        .unwrap();
        any_level_good_ver
            .matches_host(&host_leveled, ExtensionClass::Confext, ExtensionScope::System)
            .unwrap();

        // Invalid arch, scope, bool, or conflicting SYSEXT_SCOPE/CONFEXT_SCOPE rejected.
        for bad in [
            "ID=os\nVERSION_ID=3\n",
            "ID=os\nVERSION_ID=3\nARCHITECTURE=x86-64\n",
            "ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nSYSEXT_SCOPE=\n",
            "ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nSYSEXT_SCOPE=\"system bogus\"\n",
            "ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nSYSEXT_SCOPE=\"system system\"\n",
            "ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nSYSEXT_SCOPE=system\nCONFEXT_SCOPE=initrd\n",
            "ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nEXTENSION_RELOAD_MANAGER=maybe\n",
        ] {
            assert!(
                ExtensionRelease::parse(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn vpick_filename_parsing_accepts_canonical_and_rejects_bad() {
        assert_eq!(parse_vpick_filename("demo.raw", "demo"), Some("".into()));
        assert_eq!(
            parse_vpick_filename("demo_1.2.3.raw", "demo"),
            Some("1.2.3".into())
        );
        assert_eq!(
            parse_vpick_filename("demo_1.2.3_wasm32.raw", "demo"),
            Some("1.2.3".into())
        );
        assert_eq!(
            parse_vpick_filename("my-ext_2.0~rc1+git1_wasm32.raw", "my-ext"),
            Some("2.0~rc1+git1".into())
        );
        assert_eq!(
            parse_vpick_filename("demo_1.0^patch2.raw", "demo"),
            Some("1.0^patch2".into())
        );
        // R2-L4: versions containing `_` (matching `valid_vpick_version`) work with & without `_wasm32`.
        assert_eq!(
            parse_vpick_filename("demo_1_rc1.raw", "demo"),
            Some("1_rc1".into())
        );
        assert_eq!(
            parse_vpick_filename("demo_1_rc1_wasm32.raw", "demo"),
            Some("1_rc1".into())
        );
        assert_eq!(
            parse_vpick_filename("demo_1.0_patch_2_wasm32.raw", "demo"),
            Some("1.0_patch_2".into())
        );

        for (file, name) in [
            ("", "demo"),
            (".demo.raw", "demo"),
            ("..raw", "demo"),
            ("../demo.raw", "demo"),
            ("sub/demo.raw", "demo"),
            ("demo_1..2.raw", "demo"),
            ("demo_.raw", "demo"),
            ("demo_1.0_.raw", "demo"),
            ("demo_1__2.raw", "demo"),
            ("demo__wasm32.raw", "demo"),
            ("demo_1.0__wasm32.raw", "demo"),
            ("demo_wasm32.raw", "demo"),
            ("demo_1.0_x86-64.raw", "demo"),
            ("demo_1.0_x86_64.raw", "demo"),
            ("demo_1.0_arm64.raw", "demo"),
            ("demo_1.0_x86-64_wasm32.raw", "demo"),
            ("demo_1.0_wasm32_wasm32.raw", "demo"),
            ("demo_1.0_wasm32_extra.raw", "demo"),
            ("demo_~rc1.raw", "demo"),
            ("demo.raw.bak", "demo"),
            ("demo", "demo"),
            ("other_1.0.raw", "demo"),
            ("demo-2_1.0.raw", "demo"),
            ("demo.raw", "BadSlug"),
            ("demo.raw", "-demo"),
            ("demo_1.0.raw\0", "demo"),
            ("demo_1.0 .raw", "demo"),
        ] {
            assert_eq!(
                parse_vpick_filename(file, name),
                None,
                "expected None for ({file:?}, {name:?})"
            );
        }
    }
}
