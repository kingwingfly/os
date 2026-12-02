//! Linux-native `/boot` (Boot Loader Specification / `systemd-boot`), `/etc/fstab`,
//! `/etc/crypttab`, authenticated `OSLUKS1` container encryption (RFC 8439 ChaCha20-Poly1305 +
//! RFC 2898 PBKDF2-HMAC-SHA256), and Multi-Kernel WASM Boot Contract v1 (`#125`).
//!
//! Pure, deterministic, zero-I/O types and parsers shared across `os-vfs`, `os-client-kernel`,
//! `os-services`, `os-utilities`, `os-core`, `os-native`, and `xtask`.

use crate::contract::mount_flags;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use os_sha256::ResumableSha256;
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

pub const ACTIVE_BOOT_ENTRY_PATH: &str = "/run/os/boot-entry.json";
pub const CRYPTTAB_STATUS_PATH: &str = "/run/crypttab/status.json";
pub const PROC_CMDLINE_PATH: &str = "/proc/cmdline";

pub const KERNEL_ABI_VERSION: u32 = 1;

// ============================================================================
// Multi-Kernel WASM Boot Contract v1
// ============================================================================

/// Verifiable kernel artifact descriptor stored at `/boot/vmlinuz-<name>` so Stage 0 can
/// inspect, verify, and boot alternative WASM kernel implementations (foundation for `pacman`
/// and `pacstrap` multi-kernel installations).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmKernelDescriptor {
    pub abi_version: u32,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub architecture: String,
    /// Boot-stage WASM binary path or asset URI (e.g. `"/client-kernel.wasm"` or `"/boot/..."`).
    pub wasm_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

pub fn default_kernel_descriptor(version: &str) -> WasmKernelDescriptor {
    WasmKernelDescriptor {
        abi_version: KERNEL_ABI_VERSION,
        kind: "os.wasm.kernel".into(),
        name: "os-wasm".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/pkg/client_kernel_bg.wasm".into(),
        sha256: None,
        initramfs: Some(BOOT_DEFAULT_INITRD_PATH.into()),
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

pub fn default_initramfs_descriptor(version: &str) -> WasmKernelDescriptor {
    WasmKernelDescriptor {
        abi_version: KERNEL_ABI_VERSION,
        kind: "os.wasm.initramfs".into(),
        name: "initramfs-os".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/usr/bin/early_init.wasm".into(),
        sha256: None,
        initramfs: None,
        capabilities: vec!["cowfsck".into(), "switch_root".into(), "crypttab-v1".into()],
    }
}

pub fn parse_kernel_descriptor(raw: &[u8]) -> Result<WasmKernelDescriptor, String> {
    // Support either JSON kernel descriptors (default) or raw WASM binaries (`\0asm` magic)
    // dropped directly into `/boot/vmlinuz-*` by a future `pacstrap` / `pacman` package!
    if raw.len() >= 4 && &raw[..4] == b"\0asm" {
        return Ok(WasmKernelDescriptor {
            abi_version: KERNEL_ABI_VERSION,
            kind: "os.wasm.kernel".into(),
            name: "custom-wasm".into(),
            version: "0.0.0".into(),
            architecture: "wasm32".into(),
            wasm_path: String::new(),
            sha256: Some(os_sha256::sha256_hex(raw)),
            initramfs: None,
            capabilities: vec!["raw-wasm".into()],
        });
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
    RemoteCowfs {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        subvol: String,
        read_only: bool,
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
        let (org_slug, namespace_slug, slug) = parse_sr_triplet(rest)?;
        return Ok(RootTarget::RemoteCowfs {
            org_slug,
            namespace_slug,
            slug,
            subvol,
            read_only,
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
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains(['/', '\\', '\0'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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

/// Active device-mapper mapping record persisted under `/run/crypttab/status.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptMappingStatus {
    pub name: String,
    pub mapper_path: String,
    pub backing_device: String,
    pub cipher: String,
    pub kdf: String,
    pub key_bits: u32,
    pub read_only: bool,
    pub label: Option<String>,
    pub uuid: String,
}

// ============================================================================
// Pure-Rust Authenticated Container Encryption (`OSLUKS1`)
// PBKDF2-HMAC-SHA256 (RFC 2898) + ChaCha20-Poly1305 (RFC 8439)
// ============================================================================

pub const OSLUKS_MAGIC: &[u8; 8] = b"OSLUKS1\0";
pub const OSLUKS_HEADER_LEN: usize = 4096;
pub const OSLUKS_CIPHER_NAME: &str = "chacha20-poly1305";
pub const OSLUKS_KDF_NAME: &str = "pbkdf2-hmac-sha256";
pub const OSLUKS_DEFAULT_ITERATIONS: u32 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsLuksHeader {
    pub version: u32,
    pub uuid: String,
    pub label: Option<String>,
    pub cipher: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt_b64: String,
    pub key_nonce_b64: String,
    pub wrapped_master_key_b64: String,
    pub payload_nonce_b64: String,
    pub payload_len: u64,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    os_sha256::sha256_bytes(data)
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = ResumableSha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize_bytes();

    let mut outer = ResumableSha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize_bytes()
}

/// RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte key.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iters {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    state[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    state[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block(key, counter, nonce);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

/// RFC 8439 Poly1305 authenticator using exact 5×26-bit limb arithmetic (mod 2^130 - 5).
fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp r per RFC 8439 §2.5.
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let t0 = u32::from_le_bytes(r_bytes[0..4].try_into().unwrap()) as u64;
    let t1 = u32::from_le_bytes(r_bytes[4..8].try_into().unwrap()) as u64;
    let t2 = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap()) as u64;
    let t3 = u32::from_le_bytes(r_bytes[12..16].try_into().unwrap()) as u64;

    let r0 = t0 & 0x03ff_ffff;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
    let r4 = t3 >> 8;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let b0 = u32::from_le_bytes(block[0..4].try_into().unwrap()) as u64;
        let b1 = u32::from_le_bytes(block[4..8].try_into().unwrap()) as u64;
        let b2 = u32::from_le_bytes(block[8..12].try_into().unwrap()) as u64;
        let b3 = u32::from_le_bytes(block[12..16].try_into().unwrap()) as u64;
        let hibit = (block[16] as u64) << 24;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | hibit;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    // Full carry & conditional reduction mod (2^130 - 5).
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let g4 = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
    let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    let k0 = u32::from_le_bytes(otk[16..20].try_into().unwrap()) as u64;
    let k1 = u32::from_le_bytes(otk[20..24].try_into().unwrap()) as u64;
    let k2 = u32::from_le_bytes(otk[24..28].try_into().unwrap()) as u64;
    let k3 = u32::from_le_bytes(otk[28..32].try_into().unwrap()) as u64;

    let f0 = f0 + k0;
    let f1 = f1 + k1 + (f0 >> 32);
    let f2 = f2 + k2 + (f1 >> 32);
    let f3 = f3 + k3 + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_mac(&otk, &mac_data)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RFC 8439 ChaCha20-Poly1305 authenticated encryption (`ciphertext || 16-byte tag`).
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut ct = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ct);
    let tag = poly1305_aead_tag(key, nonce, aad, &ct);
    ct.extend_from_slice(&tag);
    ct
}

/// RFC 8439 ChaCha20-Poly1305 authenticated decryption.
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext_and_tag.len() < 16 {
        return Err("ciphertext truncated".into());
    }
    let split = ciphertext_and_tag.len() - 16;
    let (ct, tag) = ciphertext_and_tag.split_at(split);
    let expected = poly1305_aead_tag(key, nonce, aad, ct);
    if !ct_eq(tag, &expected) {
        return Err("authentication tag verification failed (wrong key or tampered data)".into());
    }
    let mut pt = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Ok(pt)
}

fn decode_fixed<const N: usize>(b64: &str, field: &str) -> Result<[u8; N], String> {
    let raw = STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid base64 in {field}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("invalid byte length for {field} (expected {N})"))
}

/// Check whether `raw` begins with the `OSLUKS1\0` magic header.
pub fn is_osluks_container(raw: &[u8]) -> bool {
    raw.len() >= OSLUKS_HEADER_LEN && &raw[..8] == OSLUKS_MAGIC
}

/// Inspect the unencrypted metadata header of an `OSLUKS1` container.
pub fn luks_inspect_header(raw: &[u8]) -> Result<OsLuksHeader, String> {
    if !is_osluks_container(raw) {
        return Err("not an OSLUKS1 encrypted container".into());
    }
    let json_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    if json_len == 0 || 12 + json_len > OSLUKS_HEADER_LEN {
        return Err("corrupt OSLUKS1 header length".into());
    }
    let header: OsLuksHeader = serde_json::from_slice(&raw[12..12 + json_len])
        .map_err(|e| format!("invalid OSLUKS1 header JSON: {e}"))?;
    if header.version != 1 {
        return Err(format!("unsupported OSLUKS version {}", header.version));
    }
    Ok(header)
}

/// Format a new `OSLUKS1` encrypted container with caller-supplied entropy (`salt`, `master_key`,
/// `key_nonce`, `payload_nonce`) and initial plaintext payload.
#[allow(clippy::too_many_arguments)]
pub fn luks_format(
    passphrase_or_key: &[u8],
    plaintext: &[u8],
    uuid: &str,
    label: Option<String>,
    iterations: u32,
    salt: [u8; 16],
    master_key: [u8; 32],
    key_nonce: [u8; 12],
    payload_nonce: [u8; 12],
) -> Result<Vec<u8>, String> {
    let kek = pbkdf2_hmac_sha256(passphrase_or_key, &salt, iterations);
    let wrapped_mk = chacha20_poly1305_seal(&kek, &key_nonce, uuid.as_bytes(), &master_key);
    let sealed_payload =
        chacha20_poly1305_seal(&master_key, &payload_nonce, uuid.as_bytes(), plaintext);

    let header = OsLuksHeader {
        version: 1,
        uuid: uuid.to_string(),
        label,
        cipher: OSLUKS_CIPHER_NAME.into(),
        kdf: OSLUKS_KDF_NAME.into(),
        iterations: iterations.max(1),
        salt_b64: STANDARD.encode(salt),
        key_nonce_b64: STANDARD.encode(key_nonce),
        wrapped_master_key_b64: STANDARD.encode(&wrapped_mk),
        payload_nonce_b64: STANDARD.encode(payload_nonce),
        payload_len: plaintext.len() as u64,
    };
    encode_osluks_container(&header, &sealed_payload)
}

fn encode_osluks_container(header: &OsLuksHeader, sealed_payload: &[u8]) -> Result<Vec<u8>, String> {
    let hdr_json = serde_json::to_vec(header).map_err(|e| e.to_string())?;
    if 12 + hdr_json.len() > OSLUKS_HEADER_LEN {
        return Err("OSLUKS1 header exceeds 4096 bytes".into());
    }
    let mut out = vec![0u8; OSLUKS_HEADER_LEN + sealed_payload.len()];
    out[0..8].copy_from_slice(OSLUKS_MAGIC);
    out[8..12].copy_from_slice(&(hdr_json.len() as u32).to_le_bytes());
    out[12..12 + hdr_json.len()].copy_from_slice(&hdr_json);
    out[OSLUKS_HEADER_LEN..].copy_from_slice(sealed_payload);
    Ok(out)
}

/// Unlock an `OSLUKS1` container, returning `(header, master_key, decrypted_plaintext)`.
pub fn luks_open(
    raw: &[u8],
    passphrase_or_key: &[u8],
) -> Result<(OsLuksHeader, [u8; 32], Vec<u8>), String> {
    let header = luks_inspect_header(raw)?;
    let salt: [u8; 16] = decode_fixed(&header.salt_b64, "salt")?;
    let key_nonce: [u8; 12] = decode_fixed(&header.key_nonce_b64, "key_nonce")?;
    let payload_nonce: [u8; 12] = decode_fixed(&header.payload_nonce_b64, "payload_nonce")?;
    let wrapped_mk = STANDARD
        .decode(&header.wrapped_master_key_b64)
        .map_err(|e| format!("invalid wrapped_master_key: {e}"))?;

    let kek = pbkdf2_hmac_sha256(passphrase_or_key, &salt, header.iterations);
    let mk_vec = chacha20_poly1305_open(&kek, &key_nonce, header.uuid.as_bytes(), &wrapped_mk)
        .map_err(|_| "incorrect passphrase or keyfile for OSLUKS1 container".to_string())?;
    let master_key: [u8; 32] = mk_vec
        .try_into()
        .map_err(|_| "corrupt master key size".to_string())?;
    let plaintext = chacha20_poly1305_open(
        &master_key,
        &payload_nonce,
        header.uuid.as_bytes(),
        &raw[OSLUKS_HEADER_LEN..],
    )?;
    Ok((header, master_key, plaintext))
}

/// Re-encrypt an updated plaintext payload using the container's existing header + unlocked
/// master key and a fresh 12-byte payload nonce.
pub fn luks_reseal_payload(
    header: &OsLuksHeader,
    master_key: &[u8; 32],
    plaintext: &[u8],
    new_payload_nonce: [u8; 12],
) -> Result<Vec<u8>, String> {
    let sealed_payload =
        chacha20_poly1305_seal(master_key, &new_payload_nonce, header.uuid.as_bytes(), plaintext);
    let mut updated = header.clone();
    updated.payload_nonce_b64 = STANDARD.encode(new_payload_nonce);
    updated.payload_len = plaintext.len() as u64;
    encode_osluks_container(&updated, &sealed_payload)
}

/// Helper map of known device-mapper unlocked paths (`/dev/mapper/<name>`) for resolution.
pub fn resolve_mapper_device(spec: &str, active: &BTreeMap<String, CryptMappingStatus>) -> Option<String> {
    let name = spec.strip_prefix("/dev/mapper/")?;
    active.get(name).map(|m| m.mapper_path.clone())
}

// ============================================================================
// Unit Tests (including RFC 6070 & RFC 8439 Cryptographic Test Vectors)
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
    fn rfc6070_pbkdf2_hmac_sha256_vector() {
        // Test vector: password="password", salt="salt", c=1
        // Expected: 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        let hex: String = dk.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn rfc8439_chacha20_poly1305_aead_vector() {
        // Exact RFC 8439 Section 2.8.2 test vector!
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let expected_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];
        let sealed = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(&sealed[..114], &expected_ct);
        assert_eq!(&sealed[114..], &expected_tag);
        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened.as_slice(), pt);

        // Tampering fails authentication.
        let mut tampered = sealed.clone();
        tampered[10] ^= 1;
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &tampered).is_err());
    }

    #[test]
    fn osluks1_format_open_reseal_and_wrong_key_reject() {
        let container = luks_format(
            b"hunter2",
            b"secret-payload-contents",
            "vol-crypt-1",
            Some("vault".into()),
            100,
            [1u8; 16],
            [2u8; 32],
            [3u8; 12],
            [4u8; 12],
        )
        .unwrap();
        assert!(is_osluks_container(&container));
        let (hdr, mk, pt) = luks_open(&container, b"hunter2").unwrap();
        assert_eq!(hdr.uuid, "vol-crypt-1");
        assert_eq!(hdr.label.as_deref(), Some("vault"));
        assert_eq!(pt, b"secret-payload-contents");
        assert!(luks_open(&container, b"wrong-pass").is_err());

        let updated = luks_reseal_payload(&hdr, &mk, b"updated-secret", [5u8; 12]).unwrap();
        let (_, _, pt2) = luks_open(&updated, b"hunter2").unwrap();
        assert_eq!(pt2, b"updated-secret");
    }

    #[test]
    fn kernel_descriptor_parses_json_and_raw_wasm_and_rejects_invalid() {
        let def = default_kernel_descriptor("2.3.0");
        let raw_json = serde_json::to_vec(&def).unwrap();
        assert_eq!(parse_kernel_descriptor(&raw_json).unwrap(), def);

        let initrd = default_initramfs_descriptor("2.3.0");
        let initrd_json = serde_json::to_vec(&initrd).unwrap();
        assert_eq!(parse_kernel_descriptor(&initrd_json).unwrap(), initrd);

        // Bad ABI version rejected.
        let mut bad_abi = def.clone();
        bad_abi.abi_version = KERNEL_ABI_VERSION + 1;
        let err = parse_kernel_descriptor(&serde_json::to_vec(&bad_abi).unwrap()).unwrap_err();
        assert!(err.contains("ABI version"), "unexpected error: {err}");

        // Empty/whitespace name rejected.
        let mut empty_name = def;
        empty_name.name = "   ".into();
        let err = parse_kernel_descriptor(&serde_json::to_vec(&empty_name).unwrap()).unwrap_err();
        assert!(err.contains("missing name"), "unexpected error: {err}");

        // Malformed JSON rejected.
        assert!(parse_kernel_descriptor(b"not-json").is_err());

        // Raw `\0asm` binary accepted with computed SHA-256 and `raw-wasm` capability.
        let wasm = b"\0asm\x01\x00\x00\x00extra-section";
        let raw_desc = parse_kernel_descriptor(wasm).unwrap();
        assert_eq!(raw_desc.abi_version, KERNEL_ABI_VERSION);
        assert_eq!(raw_desc.name, "custom-wasm");
        assert_eq!(raw_desc.sha256.as_deref(), Some(os_sha256::sha256_hex(wasm).as_str()));
        assert_eq!(raw_desc.capabilities, vec!["raw-wasm".to_string()]);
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
        assert!(valid_mapper_name(&"m".repeat(64)));
        assert!(!valid_mapper_name(&"m".repeat(65)));
        for bad in ["", ".hidden", "..", "a/b", "a\\b", "a\0b", "a b", "bad@name"] {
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
                mapper_path: "/dev/mapper/vault".into(),
                backing_device: "/var/lib/vault.luks".into(),
                cipher: OSLUKS_CIPHER_NAME.into(),
                kdf: OSLUKS_KDF_NAME.into(),
                key_bits: 256,
                read_only: false,
                label: None,
                uuid: "u-1".into(),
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
    fn pbkdf2_multi_iteration_long_key_and_aead_and_osluks1_header_validation() {
        let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

        // PBKDF2-HMAC-SHA256 known vectors for c=2, c=4096, and c=0 clamp to c=1.
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 0)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );

        // RFC 4231 Test Case 6 (>64B key hashed with SHA-256 first) & PBKDF2 long-password equivalence.
        let long_key = [0xaau8; 131];
        assert_eq!(
            to_hex(&hmac_sha256(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        let hashed_long_key = os_sha256::sha256_bytes(&long_key);
        assert_eq!(
            pbkdf2_hmac_sha256(&long_key, b"salt", 5),
            pbkdf2_hmac_sha256(&hashed_long_key, b"salt", 5)
        );

        // ChaCha20-Poly1305: empty plaintext, AAD tamper, tag tamper, truncated <16B.
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let sealed_empty = chacha20_poly1305_seal(&key, &nonce, b"aad-v1", b"");
        assert_eq!(sealed_empty.len(), 16);
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, b"aad-v1", &sealed_empty).unwrap(),
            b""
        );
        assert!(chacha20_poly1305_open(&key, &nonce, b"aad-v2", &sealed_empty).is_err());
        let mut flipped_tag = sealed_empty.clone();
        flipped_tag[15] ^= 0x80;
        assert!(chacha20_poly1305_open(&key, &nonce, b"aad-v1", &flipped_tag).is_err());
        assert!(chacha20_poly1305_open(&key, &nonce, b"aad-v1", &[]).is_err());
        assert!(chacha20_poly1305_open(&key, &nonce, b"aad-v1", &[0u8; 15]).is_err());

        // OSLUKS1 malformed / tampered header & payload checks.
        let valid = luks_format(
            b"pass",
            b"",
            "uuid-1",
            None,
            0, // clamped to 1
            [1u8; 16],
            [2u8; 32],
            [3u8; 12],
            [4u8; 12],
        )
        .unwrap();
        let (hdr, _, pt) = luks_open(&valid, b"pass").unwrap();
        assert_eq!(hdr.iterations, 1);
        assert!(pt.is_empty());

        // Truncated <4096 and bad magic.
        assert!(!is_osluks_container(&valid[..OSLUKS_HEADER_LEN - 1]));
        assert!(luks_inspect_header(&valid[..OSLUKS_HEADER_LEN - 1]).is_err());
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert!(!is_osluks_container(&bad_magic));
        assert!(luks_inspect_header(&bad_magic).is_err());

        // json_len == 0 and json_len overflow.
        let mut zero_len = valid.clone();
        zero_len[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert!(luks_inspect_header(&zero_len).is_err());
        let mut big_len = valid.clone();
        big_len[8..12].copy_from_slice(&(OSLUKS_HEADER_LEN as u32).to_le_bytes());
        assert!(luks_inspect_header(&big_len).is_err());

        // version != 1 rejected.
        let mut bad_ver_hdr = hdr.clone();
        bad_ver_hdr.version = 2;
        let bad_ver = encode_osluks_container(&bad_ver_hdr, &valid[OSLUKS_HEADER_LEN..]).unwrap();
        assert!(luks_inspect_header(&bad_ver).is_err());

        // Bad base64 and bad decoded byte length rejected by luks_open.
        let mut bad_b64_hdr = hdr.clone();
        bad_b64_hdr.salt_b64 = "!!!not-base64!!!".into();
        let bad_b64 = encode_osluks_container(&bad_b64_hdr, &valid[OSLUKS_HEADER_LEN..]).unwrap();
        assert!(luks_open(&bad_b64, b"pass").is_err());

        let mut short_salt_hdr = hdr.clone();
        short_salt_hdr.salt_b64 = STANDARD.encode([1u8; 8]);
        let short_salt =
            encode_osluks_container(&short_salt_hdr, &valid[OSLUKS_HEADER_LEN..]).unwrap();
        assert!(luks_open(&short_salt, b"pass").is_err());

        // Header UUID tamper breaks AAD authentication on wrapped master key & payload.
        let mut tampered_uuid_hdr = hdr;
        tampered_uuid_hdr.uuid = "uuid-tampered".into();
        let tampered_uuid =
            encode_osluks_container(&tampered_uuid_hdr, &valid[OSLUKS_HEADER_LEN..]).unwrap();
        assert!(luks_open(&tampered_uuid, b"pass").is_err());

        // Payload ciphertext tamper rejected by luks_open.
        let mut tampered_payload = valid.clone();
        *tampered_payload.last_mut().unwrap() ^= 0x01;
        assert!(luks_open(&tampered_payload, b"pass").is_err());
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
            }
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
