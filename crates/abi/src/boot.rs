//! Linux-native `/boot` (Boot Loader Specification / `systemd-boot`), `/etc/fstab`,
//! `/etc/crypttab`, Linux LUKS2 / `dm-crypt` device-mapper status types, and Multi-Kernel
//! WASM Boot Contract v1 (`#125`).
//!
//! Pure, deterministic, zero-I/O types and parsers shared across `os-vfs`, `os-client-kernel`,
//! `os-services`, `os-utilities`, `os-core`, `os-native`, and `xtask`.

use crate::contract::mount_flags;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

// ============================================================================
// Standard Linux Boot, Fstab, Crypttab, and Runtime Paths
// ============================================================================

pub const BOOT_DIR: &str = "/boot";
pub const BOOT_LOADER_DIR: &str = "/boot/loader";
pub const BOOT_LOADER_CONF: &str = "/boot/loader/loader.conf";
pub const BOOT_ENTRIES_DIR: &str = "/boot/loader/entries";
pub const BOOT_ONESHOT_PATH: &str = "/boot/loader/oneshot";
pub const BOOT_DEFAULT_ENTRY_ID: &str = "os-local.conf";
pub const BOOT_DEFAULT_KERNEL_PATH: &str = "/boot/vmlinuz-os-wasm";
pub const BOOT_DEFAULT_INITRD_PATH: &str = "/boot/initramfs-os.img";

/// Deterministic volume UUID for the dedicated local EFI System Partition (`/boot`).
pub const ESP_VOLUME_ID: &str = "os-esp-boot-v1";
/// Canonical immutable `/usr` DDI selector referring to the active Release v2 base image.
pub const OS_USR_IMAGE_CURRENT: &str = "current";

pub const FSTAB_PATH: &str = "/etc/fstab";
pub const CRYPTTAB_PATH: &str = "/etc/crypttab";
pub const CRYPT_KEYS_DIR: &str = "/etc/cryptsetup-keys.d";
pub const DEV_MAPPER_DIR: &str = "/dev/mapper";
pub const DEV_MAPPER_CONTROL: &str = "/dev/mapper/control";
/// Shared upper bound on LUKS2 keyfile size across `cryptsetup` and Stage 1 `/etc/crypttab` (`USER3-P2-04`).
pub const LUKS2_MAX_KEYFILE_BYTES: usize = 8 * 1024 * 1024;

pub const ACTIVE_BOOT_ENTRY_PATH: &str = "/run/os/boot-entry.json";
pub const CRYPTTAB_STATUS_PATH: &str = "/run/crypttab/status.json";
pub const PROC_CMDLINE_PATH: &str = "/proc/cmdline";

pub const KERNEL_ABI_VERSION: u32 = 1;

/// FIPS 180-4 SHA-384 of the empty byte slice `b""`.
pub const EMPTY_SHA384: &str =
    "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b";

pub fn is_lower_hex_sha384(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Format a BLS/kernel boot version string from an optional 96-lowercase-hex Release v3 digest,
/// validating the digest before slicing so malformed or non-ASCII values never panic.
pub fn boot_version_for_generation(generation: Option<&str>) -> Result<String, String> {
    match generation {
        None => Ok("2.0.0-os".to_string()),
        Some(g) => {
            if !is_lower_hex_sha384(g) {
                return Err(
                    "generation must be a 96-character lowercase hex SHA-384 digest".into(),
                );
            }
            Ok(format!("2.0.0-os+{}", &g[..12]))
        }
    }
}

// ============================================================================
// Multi-Kernel WASM Boot Contract v1 (Pure-PQC SHA-384 + os.kernel.v3)
// ============================================================================

/// Verifiable kernel artifact descriptor stored at `/boot/vmlinuz-<name>` so Stage 0 can
/// inspect, verify (`os.kernel.v3` ML-DSA-87 signature + SHA-384 kernel/initramfs digests), and
/// boot alternative WASM kernel implementations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmKernelDescriptor {
    pub abi_version: u32,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub architecture: String,
    /// Boot-stage WASM binary path or asset URI (e.g. `"/client_kernel_bg.wasm"` or `"/boot/..."`).
    pub wasm_path: String,
    /// Mandatory lowercase 96-hex SHA-384 digest of the WASM binary.
    pub sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs: Option<String>,
    /// Lowercase 96-hex SHA-384 digest of the initramfs image (mandatory when `initramfs` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_sha384: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl WasmKernelDescriptor {
    /// Enforce Release v3 artifact binding (H2 / C2): verify that this kernel descriptor binds to
    /// the exact SHA-384 digest of `client_kernel_bg.wasm` and (when expected) the exact SHA-384
    /// digest of the full `Kind::Initramfs` image manifest.
    pub fn validate_release_binding(
        &self,
        expected_kernel_sha384: &str,
        expected_initramfs_sha384: Option<&str>,
    ) -> Result<(), String> {
        if self.kind != "os.wasm.kernel" || self.architecture != "wasm32" {
            return Err("descriptor is not a wasm32 os.wasm.kernel".into());
        }
        if !is_lower_hex_sha384(expected_kernel_sha384) {
            return Err("expected kernel sha384 is invalid".into());
        }
        if self.sha384 != expected_kernel_sha384 {
            return Err(format!(
                "kernel descriptor sha384 {} does not match release client_kernel_sha384 {}",
                self.sha384, expected_kernel_sha384
            ));
        }
        if let Some(expected_init) = expected_initramfs_sha384 {
            if !is_lower_hex_sha384(expected_init) {
                return Err("expected initramfs sha384 is invalid".into());
            }
            if self.initramfs_sha384.as_deref() != Some(expected_init) {
                return Err(format!(
                    "kernel descriptor initramfs_sha384 {:?} does not match release initramfs {}",
                    self.initramfs_sha384, expected_init
                ));
            }
        }
        Ok(())
    }

    /// Enforce Release v3 initramfs descriptor binding (F1 / H2): verify that this descriptor is
    /// a `wasm32` `os.wasm.initramfs` descriptor whose `sha384` matches the exact SHA-384 digest
    /// of the full `Kind::Initramfs` image manifest (`release.initramfs`).
    pub fn validate_initramfs_binding(&self, release_initramfs_sha384: &str) -> Result<(), String> {
        if self.kind != "os.wasm.initramfs" || self.architecture != "wasm32" {
            return Err("descriptor is not a wasm32 os.wasm.initramfs".into());
        }
        if !is_lower_hex_sha384(release_initramfs_sha384) {
            return Err("expected initramfs sha384 is invalid".into());
        }
        if self.sha384 != release_initramfs_sha384 {
            return Err(format!(
                "initramfs descriptor sha384 {} does not match release initramfs {}",
                self.sha384, release_initramfs_sha384
            ));
        }
        Ok(())
    }
}

pub fn default_kernel_descriptor_with_digests(
    version: &str,
    kernel_sha384: &str,
    initramfs_sha384: &str,
) -> WasmKernelDescriptor {
    WasmKernelDescriptor {
        abi_version: KERNEL_ABI_VERSION,
        kind: "os.wasm.kernel".into(),
        name: "os-wasm".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/pkg/client_kernel_bg.wasm".into(),
        sha384: kernel_sha384.into(),
        initramfs: Some(BOOT_DEFAULT_INITRD_PATH.into()),
        initramfs_sha384: Some(initramfs_sha384.into()),
        capabilities: vec![
            "bls-v1".into(),
            "fstab-v1".into(),
            "crypttab-v1".into(),
            "cowfs".into(),
            "tmpfs".into(),
            "procfs".into(),
            "devtmpfs".into(),
            "sharefs".into(),
            "cloudfs".into(),
        ],
    }
}

pub fn default_kernel_descriptor(version: &str) -> WasmKernelDescriptor {
    default_kernel_descriptor_with_digests(version, EMPTY_SHA384, EMPTY_SHA384)
}

pub fn default_initramfs_descriptor_with_digest(
    version: &str,
    initramfs_sha384: &str,
) -> WasmKernelDescriptor {
    WasmKernelDescriptor {
        abi_version: KERNEL_ABI_VERSION,
        kind: "os.wasm.initramfs".into(),
        name: "initramfs-os".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/usr/bin/early_init.wasm".into(),
        sha384: initramfs_sha384.into(),
        initramfs: None,
        initramfs_sha384: None,
        capabilities: vec!["cowfsck".into(), "switch_root".into(), "crypttab-v1".into()],
    }
}

pub fn default_initramfs_descriptor(version: &str) -> WasmKernelDescriptor {
    default_initramfs_descriptor_with_digest(version, EMPTY_SHA384)
}

/// Strictly parse and validate a JSON [`WasmKernelDescriptor`].
///
/// Rejects raw `\0asm` binaries unconditionally (production paths require a signed JSON
/// descriptor with explicit SHA-384 kernel and initramfs digests verified under `os.kernel.v3`).
pub fn parse_kernel_descriptor(raw: &[u8]) -> Result<WasmKernelDescriptor, String> {
    if raw.len() >= 4 && &raw[..4] == b"\0asm" {
        return Err(
            "unsigned raw WASM kernel binaries are rejected; provide a signed WasmKernelDescriptor JSON"
                .into(),
        );
    }
    let desc: WasmKernelDescriptor =
        serde_json::from_slice(raw).map_err(|e| format!("invalid kernel descriptor: {e}"))?;
    if desc.abi_version != KERNEL_ABI_VERSION {
        return Err(format!(
            "unsupported kernel boot ABI version {} (expected {KERNEL_ABI_VERSION})",
            desc.abi_version
        ));
    }
    if desc.name.trim().is_empty() {
        return Err("kernel descriptor missing name".into());
    }
    if desc.wasm_path.trim().is_empty() {
        return Err("kernel descriptor missing wasm_path".into());
    }
    if !is_lower_hex_sha384(&desc.sha384) {
        return Err("kernel descriptor missing valid 96-hex sha384 digest".into());
    }
    if desc.initramfs.is_some() {
        if !desc
            .initramfs_sha384
            .as_deref()
            .is_some_and(is_lower_hex_sha384)
        {
            return Err("kernel descriptor with initramfs requires valid 96-hex initramfs_sha384 digest".into());
        }
    } else if let Some(ref init_sha) = desc.initramfs_sha384
        && !is_lower_hex_sha384(init_sha)
    {
        return Err("kernel descriptor has invalid initramfs_sha384 digest".into());
    }
    Ok(desc)
}

// ============================================================================
// Boot Loader Specification (BLS Type #1 / `systemd-boot`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoaderTimeout {
    Seconds(u32),
    MenuForce,
    MenuHidden,
}

impl Default for LoaderTimeout {
    fn default() -> Self {
        Self::Seconds(0)
    }
}

/// Parsed `/boot/loader/loader.conf` (`systemd-boot` format).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoaderConfig {
    pub default: Option<String>,
    pub timeout: LoaderTimeout,
    pub console_mode: Option<String>,
    pub editor: bool,
    pub auto_entries: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<(String, String)>,
}

impl Default for LoaderConfig {
    fn default() -> Self {
        Self {
            default: Some(BOOT_DEFAULT_ENTRY_ID.into()),
            timeout: LoaderTimeout::Seconds(0),
            console_mode: Some("keep".into()),
            editor: true,
            auto_entries: true,
            extra: Vec::new(),
        }
    }
}

fn parse_bool_yes_no(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "off" => Some(false),
        _ => None,
    }
}

pub fn parse_loader_conf(text: &str) -> LoaderConfig {
    let mut cfg = LoaderConfig {
        default: None,
        timeout: LoaderTimeout::Seconds(0),
        console_mode: None,
        editor: true,
        auto_entries: true,
        extra: Vec::new(),
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("").trim();
        let val = parts.next().unwrap_or("").trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        match key {
            "default" => cfg.default = Some(val.to_string()),
            "timeout" => {
                cfg.timeout = match val {
                    "menu-force" => LoaderTimeout::MenuForce,
                    "menu-hidden" => LoaderTimeout::MenuHidden,
                    other => LoaderTimeout::Seconds(other.parse::<u32>().unwrap_or(0)),
                };
            }
            "console-mode" => cfg.console_mode = Some(val.to_string()),
            "editor" => {
                if let Some(b) = parse_bool_yes_no(val) {
                    cfg.editor = b;
                }
            }
            "auto-entries" => {
                if let Some(b) = parse_bool_yes_no(val) {
                    cfg.auto_entries = b;
                }
            }
            other => cfg.extra.push((other.to_string(), val.to_string())),
        }
    }
    cfg
}

pub fn format_loader_conf(cfg: &LoaderConfig) -> String {
    let mut out = String::from("# systemd-boot loader configuration (/boot/loader/loader.conf)\n");
    if let Some(ref def) = cfg.default {
        out.push_str(&format!("default {def}\n"));
    }
    match cfg.timeout {
        LoaderTimeout::Seconds(s) => out.push_str(&format!("timeout {s}\n")),
        LoaderTimeout::MenuForce => out.push_str("timeout menu-force\n"),
        LoaderTimeout::MenuHidden => out.push_str("timeout menu-hidden\n"),
    }
    if let Some(ref mode) = cfg.console_mode {
        out.push_str(&format!("console-mode {mode}\n"));
    }
    out.push_str(&format!("editor {}\n", if cfg.editor { "yes" } else { "no" }));
    if !cfg.auto_entries {
        out.push_str("auto-entries no\n");
    }
    for (k, v) in &cfg.extra {
        out.push_str(&format!("{k} {v}\n"));
    }
    out
}

/// Validate a BLS entry filename (`<name>.conf`, no path traversal).
pub fn valid_bls_entry_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.ends_with(".conf")
        && !id.starts_with('.')
        && !id.contains(['/', '\\', '\0'])
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// Canonicalize a BLS `linux` / `initrd` path into an absolute `/boot/...` path.
pub fn resolve_boot_artifact_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("/boot/") {
        trimmed.to_string()
    } else if let Some(rel) = trimmed.strip_prefix('/') {
        format!("/boot/{rel}")
    } else {
        format!("/boot/{trimmed}")
    }
}

/// Standard Boot Loader Specification Type #1 entry (`/boot/loader/entries/<id>.conf`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsEntry {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<String>,
    pub linux: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub initrd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
}

impl BlsEntry {
    /// Concatenated kernel command line (`options` lines joined by single space).
    pub fn cmdline(&self) -> String {
        self.options
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Full Linux `/proc/cmdline` string prefixed with `BOOT_IMAGE=<linux>`.
    pub fn full_proc_cmdline(&self) -> String {
        let opts = self.cmdline();
        let boot_img = resolve_boot_artifact_path(&self.linux);
        if opts.is_empty() {
            format!("BOOT_IMAGE={boot_img}")
        } else {
            format!("BOOT_IMAGE={boot_img} {opts}")
        }
    }

    /// Parse kernel cmdline tokens into `(key, Option<value>)` pairs (respecting quotes).
    pub fn cmdline_params(&self) -> Vec<(String, Option<String>)> {
        parse_cmdline_params(&self.cmdline())
    }

    /// Extract the value of a kernel parameter (last occurrence wins, matching Linux kernel).
    pub fn param(&self, key: &str) -> Option<String> {
        self.cmdline_params()
            .into_iter()
            .rev()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v)
    }

    /// Returns true if a bare flag token (e.g. `ro`, `rw`, `recovery`, `quiet`) is present.
    pub fn has_flag(&self, flag: &str) -> bool {
        self.cmdline_params()
            .iter()
            .any(|(k, v)| k == flag && v.is_none())
    }

    /// Optional `fallback=<entry.conf>` target specified in `options`.
    pub fn fallback_entry(&self) -> Option<String> {
        self.param("fallback")
    }

    /// Resolve the `linux` path under `/boot/...`.
    pub fn kernel_path(&self) -> String {
        resolve_boot_artifact_path(&self.linux)
    }
}

pub fn parse_cmdline_params(cmdline: &str) -> Vec<(String, Option<String>)> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in cmdline.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
        .into_iter()
        .map(|tok| match tok.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (tok, None),
        })
        .collect()
}

pub fn parse_bls_entry(id: &str, text: &str) -> Result<BlsEntry, String> {
    if !valid_bls_entry_id(id) {
        return Err(format!("invalid BLS entry id '{id}'"));
    }
    let mut title: Option<String> = None;
    let mut version: Option<String> = None;
    let mut machine_id: Option<String> = None;
    let mut sort_key: Option<String> = None;
    let mut linux: Option<String> = None;
    let mut initrd: Vec<String> = Vec::new();
    let mut options: Vec<String> = Vec::new();
    let mut architecture: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("").trim();
        let val = parts.next().unwrap_or("").trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        match key {
            "title" => title = Some(val.to_string()),
            "version" => version = Some(val.to_string()),
            "machine-id" => machine_id = Some(val.to_string()),
            "sort-key" => sort_key = Some(val.to_string()),
            "linux" | "efi" => linux = Some(val.to_string()),
            "initrd" => initrd.push(val.to_string()),
            "options" => options.push(val.to_string()),
            "architecture" => architecture = Some(val.to_string()),
            _ => {}
        }
    }

    let linux = linux.ok_or_else(|| format!("BLS entry '{id}' missing required 'linux' field"))?;
    let title = title.unwrap_or_else(|| id.trim_end_matches(".conf").to_string());
    Ok(BlsEntry {
        id: id.to_string(),
        title,
        version,
        machine_id,
        sort_key,
        linux,
        initrd,
        options,
        architecture,
    })
}

pub fn format_bls_entry(entry: &BlsEntry) -> String {
    let mut out = String::new();
    out.push_str(&format!("title        {}\n", entry.title));
    if let Some(ref v) = entry.version {
        out.push_str(&format!("version      {v}\n"));
    }
    if let Some(ref mid) = entry.machine_id {
        out.push_str(&format!("machine-id   {mid}\n"));
    }
    if let Some(ref sk) = entry.sort_key {
        out.push_str(&format!("sort-key     {sk}\n"));
    }
    if let Some(ref arch) = entry.architecture {
        out.push_str(&format!("architecture {arch}\n"));
    }
    out.push_str(&format!("linux        {}\n", entry.linux));
    for initrd in &entry.initrd {
        out.push_str(&format!("initrd       {initrd}\n"));
    }
    for opt in &entry.options {
        if !opt.trim().is_empty() {
            out.push_str(&format!("options      {}\n", opt.trim()));
        }
    }
    out
}

/// Natural version comparison (BLS / systemd `strverscmp` style).
pub fn compare_version_str(a: &str, b: &str) -> Ordering {
    let mut ai = a.as_bytes().iter().peekable();
    let mut bi = b.as_bytes().iter().peekable();
    while ai.peek().is_some() || bi.peek().is_some() {
        match (ai.peek().copied(), bi.peek().copied()) {
            (Some(ac), Some(bc)) if ac.is_ascii_digit() && bc.is_ascii_digit() => {
                let mut an = String::new();
                while let Some(&&c) = ai.peek() {
                    if c.is_ascii_digit() {
                        an.push(c as char);
                        ai.next();
                    } else {
                        break;
                    }
                }
                let mut bn = String::new();
                while let Some(&&c) = bi.peek() {
                    if c.is_ascii_digit() {
                        bn.push(c as char);
                        bi.next();
                    } else {
                        break;
                    }
                }
                let at = an.trim_start_matches('0');
                let bt = bn.trim_start_matches('0');
                let ord = at.len().cmp(&bt.len()).then_with(|| at.cmp(bt));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(&ac), Some(&bc)) => {
                ai.next();
                bi.next();
                let ord = ac.cmp(&bc);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => break,
        }
    }
    Ordering::Equal
}

/// Sort BLS entries in standard `systemd-boot` order:
/// `sort-key` ascending (entries with `sort-key` first), then `version` descending, then `id` ascending.
pub fn sort_bls_entries(entries: &mut [BlsEntry]) {
    entries.sort_by(|a, b| match (&a.sort_key, &b.sort_key) {
        (Some(sa), Some(sb)) => sa
            .cmp(sb)
            .then_with(|| {
                compare_version_str(
                    b.version.as_deref().unwrap_or(""),
                    a.version.as_deref().unwrap_or(""),
                )
            })
            .then_with(|| a.id.cmp(&b.id)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => compare_version_str(
            b.version.as_deref().unwrap_or(""),
            a.version.as_deref().unwrap_or(""),
        )
        .then_with(|| a.id.cmp(&b.id)),
    });
}

/// Simple BLS glob pattern match (`*` and `?`) used by `loader.conf` `default` (e.g. `os-*.conf`).
pub fn bls_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Resolve the entry that Stage 0 / `systemd-boot` should boot:
/// 1. `oneshot` exact or glob match (consumed once on boot),
/// 2. `loader.default` exact or glob match,
/// 3. First entry in sorted BLS order.
pub fn resolve_boot_entry<'a>(
    entries: &'a [BlsEntry],
    loader: &LoaderConfig,
    oneshot: Option<&str>,
) -> Option<&'a BlsEntry> {
    if let Some(one) = oneshot.map(str::trim).filter(|s| !s.is_empty())
        && let Some(found) = entries
            .iter()
            .find(|e| e.id == one || bls_glob_match(one, &e.id))
    {
        return Some(found);
    }
    if let Some(def) = loader.default.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(found) = entries
            .iter()
            .find(|e| e.id == def || bls_glob_match(def, &e.id))
    {
        return Some(found);
    }
    entries.first()
}

/// Runtime record written to `/run/os/boot-entry.json` (`0444`) by Stage 1 so `bootctl status`,
/// Settings, and `/proc/cmdline` observe the exact active BLS boot entry & kernel descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBootEntry {
    pub entry_id: String,
    pub title: String,
    pub version: String,
    pub linux: String,
    #[serde(default)]
    pub initrd: Vec<String>,
    pub cmdline: String,
    pub oneshot_used: bool,
    pub fallback_used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<WasmKernelDescriptor>,
}

pub fn default_loader_conf_text() -> String {
    format_loader_conf(&LoaderConfig::default())
}

pub fn default_local_bls_entry(volume_uuid: Option<&str>, version: &str) -> BlsEntry {
    let root_arg = match volume_uuid.filter(|u| !u.is_empty() && *u != "auto") {
        Some(uuid) => format!("root=cowfs:UUID={uuid}"),
        None => "root=cowfs:UUID=auto".to_string(),
    };
    BlsEntry {
        id: BOOT_DEFAULT_ENTRY_ID.into(),
        title: "OS Local (CowFS)".into(),
        version: Some(version.into()),
        machine_id: None,
        sort_key: Some("os".into()),
        linux: "/vmlinuz-os-wasm".into(),
        initrd: vec!["/initramfs-os.img".into()],
        options: vec![format!(
            "{root_arg} rw rootflags=subvol=@ os.usr={OS_USR_IMAGE_CURRENT} init=/usr/bin/init"
        )],
        architecture: Some("wasm32".into()),
    }
}

pub fn cloud_sysroot_bls_entry(
    org_slug: &str,
    ns_slug: &str,
    sr_slug: &str,
    backing: &str,
    read_only: bool,
    version: &str,
) -> BlsEntry {
    let id = format!("os-cloud-{org_slug}-{ns_slug}-{sr_slug}.conf");
    let rw_flag = if read_only { "ro" } else { "rw" };
    BlsEntry {
        id,
        title: format!("OS Cloud ({org_slug}/{ns_slug}/{sr_slug})"),
        version: Some(version.into()),
        machine_id: None,
        sort_key: Some("os-cloud".into()),
        linux: "/vmlinuz-os-wasm".into(),
        initrd: vec!["/initramfs-os.img".into()],
        options: vec![format!(
            "root={backing}:sr:{org_slug}:{ns_slug}:{sr_slug} {rw_flag} os.usr={OS_USR_IMAGE_CURRENT} init=/usr/bin/init"
        )],
        architecture: Some("wasm32".into()),
    }
}

// ============================================================================
// Stage 0 / Stage 1 Root Target, DDI `/usr` Declaration, & Failure DTOs (#128)
// ============================================================================

/// Parsed `root=` + `rootflags=` + `ro`/`rw` boot root specification from a BLS cmdline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RootTarget {
    /// Browser-local OPFS `os-cowfs` volume (`root=cowfs:UUID=<uuid>` or `root=UUID=<uuid>`).
    /// `volume_uuid == None` denotes `UUID=auto` (primary local OS volume).
    CowfsLocal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        volume_uuid: Option<String>,
        subvol: String,
        read_only: bool,
    },
    /// Multi-writer CloudFS sysroot (`root=cloudfs:sr:<org>:<ns>:<slug>` or `root=cloudfs:default`).
    CloudFs {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        read_only: bool,
    },
    /// Remote `StorageVolume` `os-cowfs` sysroot (`root=cowfs:sr:<org>:<ns>:<slug>`).
    ///
    /// Defaults to mandatory client-side zero-knowledge encryption (`public_unencrypted == false`).
    /// Immutable signed public sysroots may opt in via `ro rootflags=public_unencrypted`.
    RemoteCowfs {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        subvol: String,
        read_only: bool,
        #[serde(default)]
        public_unencrypted: bool,
    },
    /// OCI-backed remote `os-cowfs` sysroot (`root=oci:sr:<org>:<ns>:<slug>`).
    Oci {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        subvol: String,
        read_only: bool,
    },
    /// In-memory ephemeral `tmpfs` root (`root=tmpfs:ephemeral` or `root=ephemeral`).
    Ephemeral,
}

impl RootTarget {
    pub fn is_cloud(&self) -> bool {
        matches!(
            self,
            Self::CloudFs { .. } | Self::RemoteCowfs { .. } | Self::Oci { .. }
        )
    }

    /// Declared Wave E encryption policy for this root target (`Encrypted` by default;
    /// `PublicUnencrypted` strictly when `cowfs:sr` opts in with `ro rootflags=public_unencrypted`).
    pub const fn encryption_mode(&self) -> crate::VolumeEncryptionMode {
        match self {
            Self::RemoteCowfs {
                public_unencrypted: true,
                ..
            } => crate::VolumeEncryptionMode::PublicUnencrypted,
            _ => crate::VolumeEncryptionMode::Encrypted,
        }
    }

    pub fn cloud_sysroot_coords(&self) -> Option<(&str, &str, &str)> {
        match self {
            Self::CloudFs {
                org_slug,
                namespace_slug,
                slug,
                ..
            }
            | Self::RemoteCowfs {
                org_slug,
                namespace_slug,
                slug,
                ..
            }
            | Self::Oci {
                org_slug,
                namespace_slug,
                slug,
                ..
            } => Some((org_slug, namespace_slug, slug)),
            _ => None,
        }
    }

    pub fn is_read_only(&self) -> bool {
        match self {
            Self::CowfsLocal { read_only, .. }
            | Self::CloudFs { read_only, .. }
            | Self::RemoteCowfs { read_only, .. }
            | Self::Oci { read_only, .. } => *read_only,
            Self::Ephemeral => false,
        }
    }
}

/// Structured Stage 1 boot failure returned to Stage 0 Boot Menu (never silently hidden).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage1FailureKind {
    CloudAuthRequired,
    CloudOffline,
    CloudAccessDenied,
    NotBootable,
    SubvolMissing,
    VolumeMissing,
    MountFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage1Failure {
    pub kind: Stage1FailureKind,
    pub entry_id: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_spec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Parse a `key=value` parameter from a Linux kernel command line (last occurrence wins).
pub fn cmdline_param(cmdline: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    cmdline
        .split_whitespace()
        .rev()
        .find_map(|tok| tok.strip_prefix(&prefix).map(str::to_string))
}

/// Check if a standalone flag (e.g. `ro`, `rw`, `quiet`) is present on the kernel command line.
pub fn cmdline_has_flag(cmdline: &str, flag: &str) -> bool {
    cmdline.split_whitespace().any(|tok| tok == flag)
}

/// Resolve the init executable path from cmdline (`init=...`, defaulting to `"/usr/bin/init"`).
pub fn parse_init_from_cmdline(cmdline: &str) -> String {
    cmdline_param(cmdline, "init")
        .filter(|p| p.starts_with('/') && !p.contains(".."))
        .unwrap_or_else(|| "/usr/bin/init".to_string())
}

/// Parse `rd.luks.name=<uuid>=<mapper>` tokens from a kernel command line (Arch/systemd style).
pub fn parse_rd_luks_from_cmdline(cmdline: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for tok in cmdline.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("rd.luks.name=")
            && let Some((dev, mapper)) = rest.split_once('=')
            && !dev.is_empty()
            && valid_mapper_name(mapper)
        {
            out.push((dev.to_string(), mapper.to_string()));
        }
    }
    out
}

/// Parse `root=` + `rootflags=` + `ro`/`rw` from a kernel command line into a [`RootTarget`].
pub fn parse_root_target_from_cmdline(cmdline: &str) -> Result<RootTarget, String> {
    let root_raw = cmdline_param(cmdline, "root")
        .ok_or_else(|| "missing root= kernel parameter".to_string())?;
    let rootflags = cmdline_param(cmdline, "rootflags").unwrap_or_default();

    let mut subvol = "@".to_string();
    let mut read_only = false;
    let mut public_unencrypted = false;
    for tok in cmdline.split_whitespace() {
        match tok {
            "ro" => read_only = true,
            "rw" => read_only = false,
            _ => {}
        }
    }
    for opt in rootflags.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(sv) = opt.strip_prefix("subvol=") {
            let trimmed = sv.trim_start_matches('/');
            if !trimmed.is_empty() {
                subvol = trimmed.to_string();
            }
        } else if opt == "ro" {
            read_only = true;
        } else if opt == "rw" {
            read_only = false;
        } else if opt == "public_unencrypted" {
            public_unencrypted = true;
        }
    }

    if root_raw == "ephemeral" || root_raw == "tmpfs:ephemeral" {
        return Ok(RootTarget::Ephemeral);
    }

    if let Some(rest) = root_raw
        .strip_prefix("cowfs:UUID=")
        .or_else(|| root_raw.strip_prefix("UUID="))
    {
        if rest.is_empty() {
            return Err("empty root=UUID= value".to_string());
        }
        let volume_uuid = if rest == "auto" {
            None
        } else {
            Some(rest.to_string())
        };
        return Ok(RootTarget::CowfsLocal {
            volume_uuid,
            subvol,
            read_only,
        });
    }

    let parse_sr_triplet = |s: &str| -> Result<(String, String, String), String> {
        if s == "default" {
            return Ok(("default".into(), "default".into(), "default".into()));
        }
        let body = s.strip_prefix("sr:").unwrap_or(s);
        let parts: Vec<&str> = body.split(':').collect();
        if parts.len() == 3
            && parts.iter().all(|p| crate::sysroot::valid_slug(p))
        {
            Ok((parts[0].into(), parts[1].into(), parts[2].into()))
        } else {
            Err(format!("invalid sysroot coordinate '{s}' (expected sr:<org>:<ns>:<slug>)"))
        }
    };

    if let Some(rest) = root_raw.strip_prefix("cloudfs:") {
        let (org_slug, namespace_slug, slug) = parse_sr_triplet(rest)?;
        return Ok(RootTarget::CloudFs {
            org_slug,
            namespace_slug,
            slug,
            read_only,
        });
    }

    if let Some(rest) = root_raw.strip_prefix("cowfs:sr:") {
        if public_unencrypted && !read_only {
            return Err(
                "rootflags=public_unencrypted on cowfs:sr requires read-only (ro) immutable sysroot"
                    .to_string(),
            );
        }
        let (org_slug, namespace_slug, slug) = parse_sr_triplet(rest)?;
        return Ok(RootTarget::RemoteCowfs {
            org_slug,
            namespace_slug,
            slug,
            subvol,
            read_only,
            public_unencrypted,
        });
    }

    if let Some(rest) = root_raw.strip_prefix("oci:sr:") {
        let (org_slug, namespace_slug, slug) = parse_sr_triplet(rest)?;
        return Ok(RootTarget::Oci {
            org_slug,
            namespace_slug,
            slug,
            subvol,
            read_only,
        });
    }

    Err(format!("unsupported root= specification '{root_raw}'"))
}

/// Determine whether a sysroot explicitly declares an immutable `/usr` DDI image via either
/// BLS cmdline (`os.usr=<spec>`) or `/etc/fstab` (`<spec> /usr image ...`).
///
/// Returns `None` if neither is declared — enforcing strict Linux bootability (plain data
/// volumes without `/usr/bin/init` and without an explicit `/usr` DDI declaration refuse to boot).
pub fn parse_usr_image_spec(cmdline: &str, fstab_text: Option<&str>) -> Option<String> {
    if let Some(spec) = cmdline_param(cmdline, "os.usr") {
        let trimmed = spec.trim();
        if !trimmed.is_empty() && trimmed != "none" {
            return Some(trimmed.to_string());
        }
        if trimmed == "none" {
            return None;
        }
    }
    if let Some(raw) = fstab_text {
        for entry in parse_fstab(raw) {
            if entry.file.trim_end_matches('/') == "/usr" && entry.vfstype == "image" {
                let opts = entry.parsed_options();
                if let Some(tok) = opts.raw_tokens.iter().find_map(|t| t.strip_prefix("os.usr="))
                    && !tok.is_empty()
                {
                    return Some(tok.to_string());
                }
                if !entry.spec.is_empty() {
                    return Some(entry.spec);
                }
                return Some(OS_USR_IMAGE_CURRENT.to_string());
            }
        }
    }
    None
}

// ============================================================================
// Standard 6-Column Linux `/etc/fstab`
// ============================================================================

/// Parsed 6-column Linux `/etc/fstab` record (`fstab(5)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FstabEntry {
    pub spec: String,
    pub file: String,
    pub vfstype: String,
    pub options: String,
    pub freq: u32,
    pub passno: u32,
}

/// Decoded fstab control flags + kernel `mount(2)` flags + fs-specific option data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FstabOptions {
    pub mount_flags: u64,
    pub fs_data: String,
    pub noauto: bool,
    pub nofail: bool,
    pub netdev: bool,
    pub user: bool,
    pub raw_tokens: Vec<String>,
}

/// Unescape octal escapes (`\040`, `\011`, `\012`, `\134`) as specified by `getmntent(3)` / `fstab(5)`.
pub fn unescape_fstab_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| matches!(b, b'0'..=b'7'))
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn escape_fstab_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            other => out.push(other),
        }
    }
    out
}

pub fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let freq = cols.get(4).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let passno = cols.get(5).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        entries.push(FstabEntry {
            spec: unescape_fstab_field(cols[0]),
            file: unescape_fstab_field(cols[1]),
            vfstype: unescape_fstab_field(cols[2]),
            options: unescape_fstab_field(cols[3]),
            freq,
            passno,
        });
    }
    entries
}

pub fn format_fstab(entries: &[FstabEntry]) -> String {
    let mut out = String::from(
        "# Static information about the filesystems.\n\
         # See fstab(5) for details.\n\
         # <file system>                         <dir>         <type>   <options>                       <dump> <pass>\n",
    );
    for e in entries {
        out.push_str(&format!(
            "{:<39} {:<13} {:<8} {:<31} {}      {}\n",
            escape_fstab_field(&e.spec),
            escape_fstab_field(&e.file),
            escape_fstab_field(&e.vfstype),
            escape_fstab_field(&e.options),
            e.freq,
            e.passno,
        ));
    }
    out
}

impl FstabEntry {
    pub fn parsed_options(&self) -> FstabOptions {
        parse_fstab_options(&self.options)
    }

    pub fn is_swap_or_ignore(&self) -> bool {
        matches!(self.vfstype.as_str(), "swap" | "ignore" | "none")
            && !self.parsed_options().raw_tokens.iter().any(|t| t == "bind" || t == "rbind")
    }
}

pub fn parse_fstab_options(options_csv: &str) -> FstabOptions {
    let mut out = FstabOptions::default();
    let mut data_parts: Vec<String> = Vec::new();
    for raw in options_csv.split(',') {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        out.raw_tokens.push(tok.to_string());
        match tok {
            "defaults" => {
                out.mount_flags &= !(mount_flags::MS_RDONLY
                    | mount_flags::MS_NOSUID
                    | mount_flags::MS_NODEV
                    | mount_flags::MS_NOEXEC
                    | mount_flags::MS_SYNCHRONOUS);
            }
            "ro" | "rdonly" => out.mount_flags |= mount_flags::MS_RDONLY,
            "rw" => out.mount_flags &= !mount_flags::MS_RDONLY,
            "nosuid" => out.mount_flags |= mount_flags::MS_NOSUID,
            "suid" => out.mount_flags &= !mount_flags::MS_NOSUID,
            "nodev" => out.mount_flags |= mount_flags::MS_NODEV,
            "dev" => out.mount_flags &= !mount_flags::MS_NODEV,
            "noexec" => out.mount_flags |= mount_flags::MS_NOEXEC,
            "exec" => out.mount_flags &= !mount_flags::MS_NOEXEC,
            "nosymfollow" => out.mount_flags |= mount_flags::MS_NOSYMFOLLOW,
            "symfollow" => out.mount_flags &= !mount_flags::MS_NOSYMFOLLOW,
            "sync" => out.mount_flags |= mount_flags::MS_SYNCHRONOUS,
            "async" => out.mount_flags &= !mount_flags::MS_SYNCHRONOUS,
            "dirsync" => out.mount_flags |= mount_flags::MS_DIRSYNC,
            "nodirsync" => out.mount_flags &= !mount_flags::MS_DIRSYNC,
            "bind" => out.mount_flags |= mount_flags::MS_BIND,
            "rbind" => out.mount_flags |= mount_flags::MS_BIND | mount_flags::MS_REC,
            "noatime" => {
                out.mount_flags = (out.mount_flags
                    & !(mount_flags::MS_RELATIME | mount_flags::MS_STRICTATIME))
                    | mount_flags::MS_NOATIME;
            }
            "atime" => out.mount_flags &= !mount_flags::MS_NOATIME,
            "nodiratime" => out.mount_flags |= mount_flags::MS_NODIRATIME,
            "diratime" => out.mount_flags &= !mount_flags::MS_NODIRATIME,
            "relatime" => {
                out.mount_flags = (out.mount_flags
                    & !(mount_flags::MS_NOATIME | mount_flags::MS_STRICTATIME))
                    | mount_flags::MS_RELATIME;
            }
            "norelatime" => out.mount_flags &= !mount_flags::MS_RELATIME,
            "strictatime" => {
                out.mount_flags = (out.mount_flags
                    & !(mount_flags::MS_NOATIME | mount_flags::MS_RELATIME))
                    | mount_flags::MS_STRICTATIME;
            }
            "lazytime" => out.mount_flags |= mount_flags::MS_LAZYTIME,
            "remount" => out.mount_flags |= mount_flags::MS_REMOUNT,
            // Standard fstab-only control options (NEVER passed to kernel mount(2) fs data!)
            "noauto" => out.noauto = true,
            "auto" => out.noauto = false,
            "nofail" => out.nofail = true,
            "fail" => out.nofail = false,
            "_netdev" => out.netdev = true,
            "user" | "users" => out.user = true,
            "nouser" => out.user = false,
            other if other.starts_with("x-") || other.starts_with("comment=") => {}
            other => data_parts.push(other.to_string()),
        }
    }
    out.fs_data = data_parts.join(",");
    out
}

/// Resolve an fstab `spec` (`UUID=...`, `LABEL=...`, `sr:...`, `/dev/mapper/...`, or raw path/source)
/// to the kernel `mount(2)` source string.
pub fn resolve_fstab_source(spec: &str, fstype: &str) -> String {
    if let Some(uuid) = spec.strip_prefix("UUID=") {
        if fstype == "cowfs" {
            return format!("volume:{uuid}");
        }
        return uuid.to_string();
    }
    spec.to_string()
}

/// Evaluate Linux `mount -a -O <test-opts>` option filtering (e.g. `no_netdev`, `_netdev`, `nofail`).
pub fn matches_test_opts(entry: &FstabEntry, test_opts: &str) -> bool {
    let parsed = entry.parsed_options();
    for raw in test_opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(neg) = raw.strip_prefix("no") {
            let has = match neg {
                "_netdev" => parsed.netdev,
                "nofail" => parsed.nofail,
                "noauto" => parsed.noauto,
                other => parsed.raw_tokens.iter().any(|t| t == other),
            };
            if has {
                return false;
            }
        } else {
            let has = match raw {
                "_netdev" => parsed.netdev,
                "nofail" => parsed.nofail,
                "noauto" => parsed.noauto,
                other => parsed.raw_tokens.iter().any(|t| t == other),
            };
            if !has {
                return false;
            }
        }
    }
    true
}

pub fn default_fstab(root_uuid: Option<&str>) -> String {
    let root_spec = match root_uuid.filter(|u| !u.is_empty() && *u != "auto") {
        Some(uuid) => format!("UUID={uuid}"),
        None => "UUID=auto".to_string(),
    };
    format_fstab(&[
        FstabEntry {
            spec: root_spec,
            file: "/".into(),
            vfstype: "cowfs".into(),
            options: "rw,relatime,subvol=@".into(),
            freq: 0,
            passno: 1,
        },
        FstabEntry {
            spec: format!("UUID={ESP_VOLUME_ID}"),
            file: BOOT_DIR.into(),
            vfstype: "cowfs".into(),
            options: "rw,relatime,subvol=@".into(),
            freq: 0,
            passno: 2,
        },
        FstabEntry {
            spec: "os-base".into(),
            file: "/usr".into(),
            vfstype: "image".into(),
            options: format!("ro,os.usr={OS_USR_IMAGE_CURRENT}"),
            freq: 0,
            passno: 0,
        },
        FstabEntry {
            spec: "tmpfs".into(),
            file: "/tmp".into(),
            vfstype: "tmpfs".into(),
            options: "rw,nosuid,nodev,mode=1777".into(),
            freq: 0,
            passno: 0,
        },
        FstabEntry {
            spec: "cloud-public".into(),
            file: "/mnt/public".into(),
            vfstype: "sharefs".into(),
            options: "ro,nosuid,nodev,nofail,_netdev".into(),
            freq: 0,
            passno: 0,
        },
    ])
}

pub fn default_cloud_fstab(root_spec: &str, backing: &str, read_only: bool) -> String {
    let vfstype = match backing {
        "cowfs" | "oci" => "cowfs",
        _ => "cloudfs",
    };
    let root_opts = if read_only {
        "ro,_netdev"
    } else {
        "rw,_netdev"
    };
    format_fstab(&[
        FstabEntry {
            spec: root_spec.into(),
            file: "/".into(),
            vfstype: vfstype.into(),
            options: root_opts.into(),
            freq: 0,
            passno: 1,
        },
        FstabEntry {
            spec: format!("UUID={ESP_VOLUME_ID}"),
            file: BOOT_DIR.into(),
            vfstype: "cowfs".into(),
            options: "rw,relatime,subvol=@".into(),
            freq: 0,
            passno: 2,
        },
        FstabEntry {
            spec: "os-base".into(),
            file: "/usr".into(),
            vfstype: "image".into(),
            options: format!("ro,os.usr={OS_USR_IMAGE_CURRENT}"),
            freq: 0,
            passno: 0,
        },
        FstabEntry {
            spec: "tmpfs".into(),
            file: "/tmp".into(),
            vfstype: "tmpfs".into(),
            options: "rw,nosuid,nodev,mode=1777".into(),
            freq: 0,
            passno: 0,
        },
        FstabEntry {
            spec: "cloud-public".into(),
            file: "/mnt/public".into(),
            vfstype: "sharefs".into(),
            options: "ro,nosuid,nodev,nofail,_netdev".into(),
            freq: 0,
            passno: 0,
        },
    ])
}

// ============================================================================
// Standard 4-Column Linux `/etc/crypttab`
// ============================================================================

/// Parsed 4-column Linux `/etc/crypttab` entry (`crypttab(5)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrypttabEntry {
    pub name: String,
    pub device: String,
    pub key_file: Option<String>,
    pub options: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrypttabOptions {
    pub luks: bool,
    pub nofail: bool,
    pub noauto: bool,
    pub readonly: bool,
    pub discard: bool,
    pub tries: u32,
}

pub fn valid_mapper_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name != "."
        && name != ".."
        && name != "control"
        && !name.starts_with('.')
        && !name.contains(['/', '\\', '\0'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strictly parse `/etc/crypttab`, returning an error with line number if any non-comment line
/// has fewer than 2 columns or an invalid mapper name.
pub fn parse_crypttab_strict(text: &str) -> Result<Vec<CrypttabEntry>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 2 {
            return Err(format!(
                "crypttab line {line_no}: expected at least 2 columns (<name> <device>)"
            ));
        }
        let name = cols[0].to_string();
        if !valid_mapper_name(&name) {
            return Err(format!(
                "crypttab line {line_no}: invalid mapper name '{name}'"
            ));
        }
        let device = cols[1].to_string();
        let key_file = cols
            .get(2)
            .copied()
            .filter(|k| !k.is_empty() && *k != "none" && *k != "-")
            .map(str::to_string);
        let options = cols
            .get(3)
            .map(|o| {
                o.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        out.push(CrypttabEntry {
            name,
            device,
            key_file,
            options,
        });
    }
    Ok(out)
}

pub fn parse_crypttab(text: &str) -> Vec<CrypttabEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let name = cols[0].to_string();
        if !valid_mapper_name(&name) {
            continue;
        }
        let device = cols[1].to_string();
        let key_file = cols
            .get(2)
            .copied()
            .filter(|k| !k.is_empty() && *k != "none" && *k != "-")
            .map(str::to_string);
        let options = cols
            .get(3)
            .map(|o| {
                o.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        out.push(CrypttabEntry {
            name,
            device,
            key_file,
            options,
        });
    }
    out
}

pub fn format_crypttab(entries: &[CrypttabEntry]) -> String {
    let mut out = String::from(
        "# Configuration for encrypted block devices and containers.\n\
         # See crypttab(5) for details.\n\
         # <name>          <device>                            <keyfile|none>                    <options>\n",
    );
    for e in entries {
        let key = e.key_file.as_deref().unwrap_or("none");
        let opts = if e.options.is_empty() {
            "luks".to_string()
        } else {
            e.options.join(",")
        };
        out.push_str(&format!("{:<17} {:<35} {:<33} {}\n", e.name, e.device, key, opts));
    }
    out
}

impl CrypttabEntry {
    pub fn parsed_options(&self) -> CrypttabOptions {
        let mut opts = CrypttabOptions {
            luks: true,
            tries: 3,
            ..Default::default()
        };
        for tok in &self.options {
            match tok.as_str() {
                "luks" | "luks1" | "luks2" => opts.luks = true,
                "nofail" => opts.nofail = true,
                "noauto" => opts.noauto = true,
                "readonly" | "read-only" | "ro" => opts.readonly = true,
                "discard" | "allow-discards" => opts.discard = true,
                other => {
                    if let Some(n) = other.strip_prefix("tries=")
                        && let Ok(parsed) = n.parse::<u32>()
                    {
                        opts.tries = parsed;
                    }
                }
            }
        }
        opts
    }
}

pub fn default_crypttab() -> String {
    String::from(
        "# Configuration for encrypted block devices and containers.\n\
         # See crypttab(5) for details.\n\
         # <name>          <device>                            <keyfile|none>                    <options>\n\
         # vault           /var/lib/vault.luks                 /etc/cryptsetup-keys.d/vault.key  luks,nofail\n",
    )
}

/// Non-secret metadata for an active kernel `dm-crypt` LUKS2 mapping (`/dev/mapper/<name>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptMappingStatus {
    pub name: String,
    pub type_name: String,
    pub device_path: String,
    pub backing_path: String,
    pub cipher: String,
    pub key_bits: u16,
    pub kdf: String,
    pub sector_size: u32,
    pub data_offset: u64,
    pub data_size: u64,
    pub read_only: bool,
    pub uuid: String,
    pub label: String,
    pub dm_minor: u32,
}

/// Helper map of known device-mapper unlocked paths (`/dev/mapper/<name>`) for resolution.
pub fn resolve_mapper_device(
    spec: &str,
    active: &BTreeMap<String, CryptMappingStatus>,
) -> Option<String> {
    let name = spec.strip_prefix("/dev/mapper/")?;
    active.get(name).map(|m| m.device_path.clone())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bls_loader_and_entries_roundtrip_sort_and_glob() {
        let loader_text = "# comment\ndefault os-cloud-*.conf\ntimeout 5\nconsole-mode max\neditor no\n";
        let loader = parse_loader_conf(loader_text);
        assert_eq!(loader.default.as_deref(), Some("os-cloud-*.conf"));
        assert_eq!(loader.timeout, LoaderTimeout::Seconds(5));
        assert_eq!(loader.console_mode.as_deref(), Some("max"));
        assert!(!loader.editor);
        let rt = parse_loader_conf(&format_loader_conf(&loader));
        assert_eq!(rt, loader);

        let e_local = default_local_bls_entry(Some("1111-2222"), "2.1.0");
        let e_cloud = cloud_sysroot_bls_entry("acme", "prod", "app", "cloudfs", false, "2.2.0");
        let e_alt = parse_bls_entry(
            "os-alt.conf",
            "title Alt Kernel\nversion 2.10.0\nsort-key os\nlinux /vmlinuz-alt\ninitrd /initramfs-alt.img\noptions root=cowfs:UUID=1111-2222 rw\noptions quiet\n",
        )
        .unwrap();
        assert_eq!(e_alt.cmdline(), "root=cowfs:UUID=1111-2222 rw quiet");
        assert_eq!(e_alt.param("root").as_deref(), Some("cowfs:UUID=1111-2222"));
        assert!(e_alt.has_flag("quiet"));

        let mut list = vec![e_local.clone(), e_cloud.clone(), e_alt.clone()];
        sort_bls_entries(&mut list);
        // `sort-key os` comes before `os-cloud`, and version `2.10.0` > `2.1.0`!
        assert_eq!(list[0].id, "os-alt.conf");
        assert_eq!(list[1].id, "os-local.conf");
        assert_eq!(list[2].id, "os-cloud-acme-prod-app.conf");

        // Glob default selects cloud entry.
        let picked = resolve_boot_entry(&list, &loader, None).unwrap();
        assert_eq!(picked.id, "os-cloud-acme-prod-app.conf");
        // Oneshot overrides default.
        let oneshot = resolve_boot_entry(&list, &loader, Some("os-local.conf")).unwrap();
        assert_eq!(oneshot.id, "os-local.conf");
    }

    #[test]
    fn fstab_parses_six_columns_escapes_and_control_options() {
        let raw = r#"
# comment
UUID=abc-123          /             cowfs   rw,relatime,subvol=@           0 1
tmpfs                 /mnt/my\040dir tmpfs  rw,nosuid,nodev,noauto,mode=1777 0 0
sr:acme:prod:team     /mnt/team     cloudfs rw,nofail,_netdev              0 0
"#;
        let entries = parse_fstab(raw);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].spec, "UUID=abc-123");
        assert_eq!(resolve_fstab_source(&entries[0].spec, &entries[0].vfstype), "volume:abc-123");
        let o0 = entries[0].parsed_options();
        assert_eq!(o0.fs_data, "subvol=@");
        assert!(!o0.noauto && !o0.nofail && !o0.netdev);

        assert_eq!(entries[1].file, "/mnt/my dir");
        let o1 = entries[1].parsed_options();
        assert!(o1.noauto);
        assert_eq!(o1.fs_data, "mode=1777");
        assert_ne!(o1.mount_flags & mount_flags::MS_NOSUID, 0);

        let o2 = entries[2].parsed_options();
        assert!(o2.nofail && o2.netdev);
        assert!(o2.fs_data.is_empty());
        assert!(!matches_test_opts(&entries[2], "no_netdev"));
        assert!(matches_test_opts(&entries[2], "_netdev"));
        assert!(matches_test_opts(&entries[0], "no_netdev"));
    }

    #[test]
    fn crypttab_parses_standard_four_columns() {
        let raw = "# comment\nvault /var/lib/vault.luks /etc/cryptsetup-keys.d/vault.key luks,nofail,tries=5\nscratch UUID=999 none luks,noauto,readonly\n";
        let entries = parse_crypttab(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "vault");
        assert_eq!(
            entries[0].key_file.as_deref(),
            Some("/etc/cryptsetup-keys.d/vault.key")
        );
        let o0 = entries[0].parsed_options();
        assert!(o0.luks && o0.nofail && !o0.noauto && o0.tries == 5);
        assert!(entries[1].key_file.is_none());
        let o1 = entries[1].parsed_options();
        assert!(o1.noauto && o1.readonly);
    }

    #[test]
    fn kernel_descriptor_requires_sha384_and_rejects_raw_wasm_and_invalid() {
        let k_sha = os_sha256::sha384_hex(b"kernel-wasm");
        let i_sha = os_sha256::sha384_hex(b"initramfs-wasm");
        let def = default_kernel_descriptor_with_digests("2.3.0", &k_sha, &i_sha);
        let raw_json = serde_json::to_vec(&def).unwrap();
        assert_eq!(parse_kernel_descriptor(&raw_json).unwrap(), def);

        let initrd = default_initramfs_descriptor_with_digest("2.3.0", &i_sha);
        let initrd_json = serde_json::to_vec(&initrd).unwrap();
        assert_eq!(parse_kernel_descriptor(&initrd_json).unwrap(), initrd);

        // Bad ABI version rejected.
        let mut bad_abi = def.clone();
        bad_abi.abi_version = KERNEL_ABI_VERSION + 1;
        let err = parse_kernel_descriptor(&serde_json::to_vec(&bad_abi).unwrap()).unwrap_err();
        assert!(err.contains("ABI version"), "unexpected error: {err}");

        // Empty/whitespace name rejected.
        let mut empty_name = def.clone();
        empty_name.name = "   ".into();
        let err = parse_kernel_descriptor(&serde_json::to_vec(&empty_name).unwrap()).unwrap_err();
        assert!(err.contains("missing name"), "unexpected error: {err}");

        // Legacy 64-hex SHA-256 digest rejected.
        let mut bad_sha = def.clone();
        bad_sha.sha384 = "a".repeat(64);
        assert!(parse_kernel_descriptor(&serde_json::to_vec(&bad_sha).unwrap()).is_err());

        // Missing initramfs_sha384 when initramfs is present rejected.
        let mut missing_init_sha = def;
        missing_init_sha.initramfs_sha384 = None;
        assert!(
            parse_kernel_descriptor(&serde_json::to_vec(&missing_init_sha).unwrap()).is_err()
        );

        // Malformed JSON rejected.
        assert!(parse_kernel_descriptor(b"not-json").is_err());

        // Unsigned raw `\0asm` binary is REJECTED unconditionally in production parser.
        let wasm = b"\0asm\x01\x00\x00\x00extra-section";
        let err = parse_kernel_descriptor(wasm).unwrap_err();
        assert!(err.contains("raw WASM"), "unexpected error: {err}");
    }

    #[test]
    fn kernel_descriptor_release_binding_and_generation_validation() {
        let k_sha = os_sha256::sha384_hex(b"kernel-wasm");
        let i_sha = os_sha256::sha384_hex(b"initramfs-img");
        let other_sha = os_sha256::sha384_hex(b"other-artifact");
        let desc = default_kernel_descriptor_with_digests("3.0.0", &k_sha, &i_sha);

        desc.validate_release_binding(&k_sha, Some(&i_sha)).unwrap();
        assert!(desc.validate_release_binding(&other_sha, Some(&i_sha)).is_err());
        assert!(desc.validate_release_binding(&k_sha, Some(&other_sha)).is_err());
        assert!(desc.validate_release_binding("not-hex", Some(&i_sha)).is_err());

        let initrd = default_initramfs_descriptor_with_digest("3.0.0", &i_sha);
        assert!(initrd.validate_release_binding(&i_sha, None).is_err());
        initrd.validate_initramfs_binding(&i_sha).unwrap();
        assert!(initrd.validate_initramfs_binding(&other_sha).is_err());
        assert!(initrd.validate_initramfs_binding("not-hex").is_err());
        assert!(desc.validate_initramfs_binding(&i_sha).is_err());
        let mut wrong_arch_initrd = initrd.clone();
        wrong_arch_initrd.architecture = "x86_64".into();
        assert!(wrong_arch_initrd.validate_initramfs_binding(&i_sha).is_err());

        assert_eq!(boot_version_for_generation(None).unwrap(), "2.0.0-os");
        assert_eq!(
            boot_version_for_generation(Some(&k_sha)).unwrap(),
            format!("2.0.0-os+{}", &k_sha[..12])
        );
        // Rejects non-ASCII (potential UTF-8 slice panic), uppercase hex, short SHA-256, empty.
        for bad in [
            "",
            &"a".repeat(64),
            &"A".repeat(96),
            "éééééééééééééééééééééééééééééééééééééééééééééééé",
            "0123456789aé",
        ] {
            assert!(
                boot_version_for_generation(Some(bad)).is_err(),
                "expected error for generation {bad:?}"
            );
        }
    }

    #[test]
    fn bls_entry_id_cmdline_parsing_sorting_glob_and_loader_edge_cases() {
        // valid_bls_entry_id boundaries & path traversal rejection.
        assert!(valid_bls_entry_id("os-local.conf"));
        assert!(valid_bls_entry_id("entry_1@v2.0.conf"));
        let max_id = format!("{}.conf", "a".repeat(123));
        assert_eq!(max_id.len(), 128);
        assert!(valid_bls_entry_id(&max_id));
        let over_id = format!("{}.conf", "a".repeat(124));
        assert_eq!(over_id.len(), 129);
        assert!(!valid_bls_entry_id(&over_id));
        for bad in [
            "",
            ".conf",
            ".hidden.conf",
            "../evil.conf",
            "sub/entry.conf",
            "sub\\entry.conf",
            "missing-ext",
            "has space.conf",
            "nul\0.conf",
        ] {
            assert!(!valid_bls_entry_id(bad), "expected invalid id {bad:?}");
        }

        // parse_cmdline_params quoted values, last-occurrence-wins, has_flag rejects key=val.
        let params = parse_cmdline_params(
            r#"root="LABEL=My Root" foo=first foo=second ro key=val quiet"#,
        );
        assert_eq!(params[0], ("root".into(), Some("LABEL=My Root".into())));
        assert_eq!(params[3], ("ro".into(), None));

        // parse_bls_entry: efi alias, omitted title fallback, error on missing linux / invalid id.
        assert!(parse_bls_entry("../bad.conf", "linux /vmlinuz").is_err());
        assert!(parse_bls_entry("no-linux.conf", "title Missing Kernel\n").is_err());

        let efi_entry = parse_bls_entry(
            "rescue-boot.conf",
            "efi vmlinuz-rescue\noptions foo=first foo=second ro key=val fallback=os-local.conf\n",
        )
        .unwrap();
        assert_eq!(efi_entry.title, "rescue-boot");
        assert_eq!(efi_entry.kernel_path(), "/boot/vmlinuz-rescue");
        assert_eq!(resolve_boot_artifact_path("/boot/vmlinuz-a"), "/boot/vmlinuz-a");
        assert_eq!(resolve_boot_artifact_path("/vmlinuz-a"), "/boot/vmlinuz-a");
        assert_eq!(resolve_boot_artifact_path("vmlinuz-a"), "/boot/vmlinuz-a");
        assert_eq!(efi_entry.param("foo").as_deref(), Some("second"));
        assert!(efi_entry.has_flag("ro"));
        assert!(!efi_entry.has_flag("key"));
        assert_eq!(efi_entry.fallback_entry().as_deref(), Some("os-local.conf"));
        assert_eq!(
            efi_entry.full_proc_cmdline(),
            "BOOT_IMAGE=/boot/vmlinuz-rescue foo=first foo=second ro key=val fallback=os-local.conf"
        );

        let rt = parse_bls_entry("rescue-boot.conf", &format_bls_entry(&efi_entry)).unwrap();
        assert_eq!(rt, efi_entry);

        // compare_version_str & sort_bls_entries: leading zeros, sort-key presence, id tie-break.
        assert_eq!(compare_version_str("01", "1"), Ordering::Equal);
        assert_eq!(compare_version_str("002", "10"), Ordering::Less);
        assert_eq!(compare_version_str("2.10.0", "2.2.0"), Ordering::Greater);
        assert_eq!(compare_version_str("1.0", "1.0.1"), Ordering::Less);

        let mk = |id: &str, sort_key: Option<&str>, version: Option<&str>| BlsEntry {
            id: id.into(),
            title: id.into(),
            version: version.map(str::to_string),
            machine_id: None,
            sort_key: sort_key.map(str::to_string),
            linux: "/vmlinuz".into(),
            initrd: vec![],
            options: vec![],
            architecture: None,
        };
        let mut entries = vec![
            mk("no-key-b.conf", None, Some("1.0")),
            mk("no-key-a.conf", None, Some("1.0")),
            mk("key-b.conf", Some("aa"), Some("01.0")),
            mk("key-a.conf", Some("aa"), Some("1.0")),
            mk("key-high.conf", Some("aa"), Some("10.0")),
        ];
        sort_bls_entries(&mut entries);
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "key-high.conf",
                "key-a.conf",
                "key-b.conf",
                "no-key-a.conf",
                "no-key-b.conf",
            ]
        );

        // bls_glob_match: `?`, multi-`*`, backtracking.
        assert!(bls_glob_match("os-?.conf", "os-1.conf"));
        assert!(!bls_glob_match("os-?.conf", "os-12.conf"));
        assert!(!bls_glob_match("os-?.conf", "os-.conf"));
        assert!(bls_glob_match("os-*-*.conf", "os-cloud-prod-app.conf"));
        assert!(bls_glob_match("*ab", "ababab"));
        assert!(bls_glob_match("a*bc*d", "axbcxbcxd"));
        assert!(!bls_glob_match("a*bc*e", "axbcxbcxd"));
        assert!(bls_glob_match("os-*", "os-"));

        // resolve_boot_entry: empty list, unmatched oneshot/default fallback.
        let loader_empty = LoaderConfig::default();
        assert!(resolve_boot_entry(&[], &loader_empty, Some("anything")).is_none());

        let loader_missing = LoaderConfig {
            default: Some("does-not-exist-*.conf".into()),
            ..LoaderConfig::default()
        };
        assert_eq!(
            resolve_boot_entry(&entries, &loader_missing, Some("missing-oneshot.conf"))
                .unwrap()
                .id,
            "key-high.conf"
        );
        let loader_specific = LoaderConfig {
            default: Some("no-key-b.conf".into()),
            ..LoaderConfig::default()
        };
        assert_eq!(
            resolve_boot_entry(&entries, &loader_specific, Some("missing-oneshot.conf"))
                .unwrap()
                .id,
            "no-key-b.conf"
        );
        assert_eq!(
            resolve_boot_entry(&entries, &loader_specific, Some("no-key-?.conf"))
                .unwrap()
                .id,
            "no-key-a.conf"
        );

        // parse_loader_conf & format_loader_conf: menu-force, menu-hidden, auto-entries no, extra preservation.
        let mf = parse_loader_conf(
            "default os-*.conf\ntimeout menu-force\nauto-entries no\neditor off\ncustom-opt hello world\n",
        );
        assert_eq!(mf.timeout, LoaderTimeout::MenuForce);
        assert!(!mf.auto_entries);
        assert!(!mf.editor);
        assert_eq!(mf.extra, vec![("custom-opt".into(), "hello world".into())]);
        assert_eq!(parse_loader_conf(&format_loader_conf(&mf)), mf);

        let mh = parse_loader_conf("timeout menu-hidden\n");
        assert_eq!(mh.timeout, LoaderTimeout::MenuHidden);
        assert_eq!(parse_loader_conf(&format_loader_conf(&mh)).timeout, LoaderTimeout::MenuHidden);

        let bad_t = parse_loader_conf("timeout not-a-number\n");
        assert_eq!(bad_t.timeout, LoaderTimeout::Seconds(0));
    }

    #[test]
    fn fstab_and_crypttab_edge_cases() {
        // Escaping & unescaping: \040, \011, \012, \134, and invalid/truncated octal preserved safely.
        let weird = "/mnt/a b\tc\nd\\e";
        let escaped = escape_fstab_field(weird);
        assert_eq!(escaped, r"/mnt/a\040b\011c\012d\134e");
        assert_eq!(unescape_fstab_field(&escaped), weird);
        assert_eq!(unescape_fstab_field(r"/mnt/\999\08\04"), r"/mnt/\999\08\04");

        // `none` with bind/rbind is NOT ignored, while swap/ignore/plain-none ARE ignored.
        let mk_fstab = |vfstype: &str, options: &str| FstabEntry {
            spec: "/src".into(),
            file: "/dst".into(),
            vfstype: vfstype.into(),
            options: options.into(),
            freq: 0,
            passno: 0,
        };
        assert!(mk_fstab("swap", "defaults").is_swap_or_ignore());
        assert!(mk_fstab("ignore", "defaults").is_swap_or_ignore());
        assert!(mk_fstab("none", "defaults").is_swap_or_ignore());
        assert!(!mk_fstab("none", "bind").is_swap_or_ignore());
        assert!(!mk_fstab("none", "rbind,ro").is_swap_or_ignore());

        // `defaults` resets prior ro/nosuid/nodev/noexec/sync; `x-*` and `comment=` stripped from fs_data.
        let opts = parse_fstab_options(
            "ro,nosuid,nodev,noexec,sync,defaults,x-systemd.automount,comment=cloud,subvol=@,noatime,relatime",
        );
        assert_eq!(opts.mount_flags & mount_flags::MS_RDONLY, 0);
        assert_eq!(opts.mount_flags & mount_flags::MS_NOSUID, 0);
        assert_eq!(opts.mount_flags & mount_flags::MS_NODEV, 0);
        assert_eq!(opts.mount_flags & mount_flags::MS_NOEXEC, 0);
        assert_eq!(opts.mount_flags & mount_flags::MS_SYNCHRONOUS, 0);
        assert_eq!(opts.mount_flags & mount_flags::MS_NOATIME, 0);
        assert_ne!(opts.mount_flags & mount_flags::MS_RELATIME, 0);
        assert_eq!(opts.fs_data, "subvol=@");

        let bind_opts = parse_fstab_options("rbind,nosymfollow,lazytime,remount,user,auto,fail");
        assert_ne!(bind_opts.mount_flags & mount_flags::MS_BIND, 0);
        assert_ne!(bind_opts.mount_flags & mount_flags::MS_REC, 0);
        assert_ne!(bind_opts.mount_flags & mount_flags::MS_NOSYMFOLLOW, 0);
        assert_ne!(bind_opts.mount_flags & mount_flags::MS_LAZYTIME, 0);
        assert_ne!(bind_opts.mount_flags & mount_flags::MS_REMOUNT, 0);
        assert!(bind_opts.user && !bind_opts.noauto && !bind_opts.nofail);

        // Compound matches_test_opts.
        let net_entry = mk_fstab("sharefs", "ro,nofail,_netdev,noauto");
        assert!(matches_test_opts(&net_entry, "_netdev,nofail,ro"));
        assert!(!matches_test_opts(&net_entry, "_netdev,rw"));
        assert!(!matches_test_opts(&net_entry, "no_netdev,nofail"));
        assert!(!matches_test_opts(&net_entry, "nonofail"));
        assert!(!matches_test_opts(&net_entry, "nonoauto"));
        assert!(matches_test_opts(&net_entry, "noauto,norw"));

        // format_fstab & default_fstab round-trip + resolve_fstab_source.
        let def_auto = parse_fstab(&default_fstab(None));
        assert_eq!(def_auto[0].spec, "UUID=auto");
        let def_uuid = parse_fstab(&default_fstab(Some("1234-5678")));
        assert_eq!(def_uuid[0].spec, "UUID=1234-5678");
        assert_eq!(resolve_fstab_source("UUID=1234-5678", "cowfs"), "volume:1234-5678");
        assert_eq!(resolve_fstab_source("UUID=1234-5678", "ext4"), "1234-5678");
        assert_eq!(resolve_fstab_source("/dev/mapper/v", "cowfs"), "/dev/mapper/v");

        // Crypttab: valid_mapper_name rejections, format_crypttab round-trip, options edge cases.
        assert!(valid_mapper_name("vault_01-a.b"));
        assert!(valid_mapper_name(&"m".repeat(127)));
        assert!(!valid_mapper_name(&"m".repeat(128)));
        for bad in [
            "",
            ".",
            "..",
            "control",
            ".hidden",
            "a/b",
            "a\\b",
            "a\0b",
            "a b",
            "bad@name",
        ] {
            assert!(!valid_mapper_name(bad), "expected invalid mapper {bad:?}");
        }

        let crypt_raw = "\
# comment
bad/name /var/lib/a.luks none luks
onlyonecol
vault /var/lib/vault.luks - ro,discard,tries=bad
data /var/lib/data.luks /etc/cryptsetup-keys.d/data.key luks2,allow-discards,tries=0
";
        let crypts = parse_crypttab(crypt_raw);
        assert_eq!(crypts.len(), 2);
        assert_eq!(crypts[0].name, "vault");
        assert!(crypts[0].key_file.is_none());
        let co0 = crypts[0].parsed_options();
        assert!(co0.readonly && co0.discard && co0.tries == 3);
        let co1 = crypts[1].parsed_options();
        assert!(co1.luks && co1.discard && !co1.readonly && co1.tries == 0);

        // format_crypttab round-trip (empty options defaults to `luks`, None key_file -> `none`).
        let formatted = format_crypttab(&[
            CrypttabEntry {
                name: "bare".into(),
                device: "/var/lib/bare.luks".into(),
                key_file: None,
                options: vec![],
            },
            crypts[1].clone(),
        ]);
        let reparsed = parse_crypttab(&formatted);
        assert_eq!(reparsed[0].options, vec!["luks".to_string()]);
        assert_eq!(reparsed[0].key_file, None);
        assert_eq!(reparsed[1], crypts[1]);

        let mut active = BTreeMap::new();
        active.insert(
            "vault".into(),
            CryptMappingStatus {
                name: "vault".into(),
                type_name: "LUKS2".into(),
                device_path: "/dev/mapper/vault".into(),
                backing_path: "/var/lib/vault.luks".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "argon2id".into(),
                sector_size: 512,
                data_offset: 1_048_576,
                data_size: 1_048_576,
                read_only: false,
                uuid: "u-1".into(),
                label: String::new(),
                dm_minor: 0,
            },
        );
        assert_eq!(
            resolve_mapper_device("/dev/mapper/vault", &active).as_deref(),
            Some("/dev/mapper/vault")
        );
        assert_eq!(resolve_mapper_device("/dev/mapper/missing", &active), None);
        assert_eq!(resolve_mapper_device("/var/lib/vault.luks", &active), None);
    }

    #[test]
    fn root_target_and_usr_ddi_parsing_follow_linux_bls_and_fstab() {
        assert_eq!(
            parse_root_target_from_cmdline(
                "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=vol-123 rw rootflags=subvol=@work,compress=zstd os.usr=current init=/usr/bin/init"
            )
            .unwrap(),
            RootTarget::CowfsLocal {
                volume_uuid: Some("vol-123".into()),
                subvol: "@work".into(),
                read_only: false,
            }
        );
        assert_eq!(
            parse_root_target_from_cmdline("root=UUID=auto ro rootflags=subvol=/@ro").unwrap(),
            RootTarget::CowfsLocal {
                volume_uuid: None,
                subvol: "@ro".into(),
                read_only: true,
            }
        );
        assert_eq!(
            parse_root_target_from_cmdline("root=cloudfs:sr:acme:prod:app rw").unwrap(),
            RootTarget::CloudFs {
                org_slug: "acme".into(),
                namespace_slug: "prod".into(),
                slug: "app".into(),
                read_only: false,
            }
        );
        assert_eq!(
            parse_root_target_from_cmdline("root=cowfs:sr:acme:dev:box ro rootflags=subvol=@snap")
                .unwrap(),
            RootTarget::RemoteCowfs {
                org_slug: "acme".into(),
                namespace_slug: "dev".into(),
                slug: "box".into(),
                subvol: "@snap".into(),
                read_only: true,
                public_unencrypted: false,
            }
        );
        let pub_sr = parse_root_target_from_cmdline(
            "root=cowfs:sr:acme:sys:base ro rootflags=subvol=@,public_unencrypted",
        )
        .unwrap();
        assert_eq!(
            pub_sr.encryption_mode(),
            crate::VolumeEncryptionMode::PublicUnencrypted
        );
        // Writable public_unencrypted cowfs:sr sysroot MUST be rejected.
        assert!(
            parse_root_target_from_cmdline(
                "root=cowfs:sr:acme:sys:base rw rootflags=public_unencrypted"
            )
            .is_err()
        );
        assert_eq!(
            parse_root_target_from_cmdline("root=oci:sr:acme:prod:img rw").unwrap(),
            RootTarget::Oci {
                org_slug: "acme".into(),
                namespace_slug: "prod".into(),
                slug: "img".into(),
                subvol: "@".into(),
                read_only: false,
            }
        );
        assert_eq!(
            parse_root_target_from_cmdline("root=tmpfs:ephemeral").unwrap(),
            RootTarget::Ephemeral
        );
        assert!(parse_root_target_from_cmdline("quiet").is_err());
        assert!(parse_root_target_from_cmdline("root=cloudfs:bad/slug").is_err());

        // Strict `/usr` DDI resolution: cmdline `os.usr=` > `/etc/fstab` `/usr image` > None.
        let local_fstab = default_fstab(Some("vol-123"));
        assert_eq!(
            parse_usr_image_spec("root=cowfs:UUID=vol-123 rw", Some(&local_fstab)).as_deref(),
            Some("current")
        );
        assert_eq!(
            parse_usr_image_spec("root=cowfs:UUID=vol-123 os.usr=release:abc", None).as_deref(),
            Some("release:abc")
        );
        assert_eq!(
            parse_usr_image_spec("root=cowfs:UUID=vol-123 os.usr=none", Some(&local_fstab)),
            None
        );
        assert_eq!(
            parse_usr_image_spec("root=cloudfs:sr:acme:prod:data rw", None),
            None
        );

        // Arch-style rd.luks.name parsing.
        assert_eq!(
            parse_rd_luks_from_cmdline(
                "rd.luks.name=1d07ec29-c1c1-49c6-ab14-4f1897a042b1=CRYPT root=/dev/mapper/CRYPT"
            ),
            vec![(
                "1d07ec29-c1c1-49c6-ab14-4f1897a042b1".into(),
                "CRYPT".into()
            )]
        );
    }
}
