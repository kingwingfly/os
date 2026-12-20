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
pub const BOOT_POLICY_PATH: &str = "/run/os/boot-policy.json";
pub const CRYPTTAB_STATUS_PATH: &str = "/run/crypttab/status.json";
pub const PROC_CMDLINE_PATH: &str = "/proc/cmdline";

pub const KERNEL_ABI_VERSION: u32 = 1;
/// Hard ceiling on raw WASM kernel binary size (`25 MiB`, matching the browser WASM size gate).
pub const MAX_KERNEL_WASM_BYTES: usize = 25 * 1024 * 1024;
/// Hard ceiling on optional paired kernel JS glue bytes (`4 MiB`).
pub const MAX_KERNEL_JS_GLUE_BYTES: usize = 4 * 1024 * 1024;
/// Standard WebAssembly binary magic + version 1 header (`\0asm\x01\x00\x00\x00`).
pub const WASM_MAGIC_HEADER: &[u8; 8] = b"\0asm\x01\x00\x00\x00";
pub const KERNEL_KIND_KERNEL: &str = "os.wasm.kernel";
pub const KERNEL_KIND_INITRAMFS: &str = "os.wasm.initramfs";
/// Unified Boot Bundle (UKI equivalent) descriptor kind (`#134` Phase 3, dual-signed under `os.kernel.v4`).
pub const KERNEL_KIND_UKI: &str = "os.wasm.uki";
/// `WasmKernelDescriptor::expected_root_kind` value for an `os.release.v4` `Kind::RootTemplate`
/// JSON manifest SHA-384 digest (`#134` R2-H5).
pub const EXPECTED_ROOT_KIND_ROOT_TEMPLATE: &str = "os.image.root_template.json.sha384";
/// `WasmKernelDescriptor::expected_root_kind` value for an `os-cowfs` cowtree Merkle root head
/// SHA-384 digest (`#134` R2-H5).
pub const EXPECTED_ROOT_KIND_COWFS_ROOT: &str = "os.cowfs.root.sha384";
/// Current schema version for [`LockedBootPolicy`] (`/run/os/boot-policy.json`).
pub const LOCKED_BOOT_POLICY_VERSION: u32 = 1;
/// Maximum byte length of a `tenant` or `volume_id` segment in a source-qualified Cloud BLS ID.
pub const MAX_BLS_SOURCE_SEGMENT_LEN: usize = 128;
/// Maximum byte length of a validated boot kernel command line (`default_cmdline` / `effective_cmdline`).
pub const MAX_BOOT_CMDLINE_LEN: usize = 4096;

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

/// Validate a kernel command line string (`default_cmdline` / `effective_cmdline`):
/// bounded byte length, no NUL bytes, and no Unicode/ASCII control characters.
pub fn valid_boot_cmdline(cmdline: &str) -> bool {
    cmdline.len() <= MAX_BOOT_CMDLINE_LEN
        && !cmdline.contains('\0')
        && !cmdline.chars().any(char::is_control)
}

fn valid_boot_abs_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && path.len() <= 4096
        && !path.contains('\0')
        && !path.chars().any(char::is_control)
        && path[1..]
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

// ============================================================================
// Multi-Kernel WASM Boot Contract v1 (Pure-PQC SHA-384 + os.kernel.v4 / UKI)
// ============================================================================

/// Canonical resolved location for a [`WasmKernelDescriptor::wasm_path`] payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelWasmLocation {
    /// Bundled default release kernel (`"/pkg/client_kernel_bg.wasm"` or `"/client_kernel_bg.wasm"`).
    BundledRelease,
    /// Staged offline/online release generation asset (`"/boot/releases/<96-hex>/assets/<path>"`).
    StagedRelease {
        release_id: String,
        asset_path: String,
    },
    /// Alternative kernel WASM binary stored directly on the active `/boot` ESP volume
    /// (e.g. `"/boot/kernels/slot-b.wasm"` or `"/kernels/slot-b.wasm"`).
    EspPath {
        rel_parts: Vec<String>,
        canonical_path: String,
    },
}

/// Returns `true` when `wasm_path` names the default bundled release kernel asset.
pub fn is_bundled_kernel_wasm_path(wasm_path: &str) -> bool {
    matches!(
        wasm_path.trim(),
        "/pkg/client_kernel_bg.wasm" | "/client_kernel_bg.wasm"
    )
}

/// Strictly classify and sanitize a [`WasmKernelDescriptor::wasm_path`] for Stage 0 dispatch.
///
/// Rejects empty paths, relative paths, traversal segments (`.` / `..`), NUL/control characters,
/// backslashes, URL schemes, and `/api/...` paths.
pub fn resolve_kernel_wasm_location(wasm_path: &str) -> Result<KernelWasmLocation, String> {
    let trimmed = wasm_path.trim();
    if !valid_boot_abs_path(trimmed) || trimmed.contains('\\') {
        return Err(format!("invalid kernel wasm_path '{trimmed}'"));
    }
    if trimmed == "/api" || trimmed.starts_with("/api/") {
        return Err(format!("disallowed kernel wasm_path '{trimmed}'"));
    }
    if is_bundled_kernel_wasm_path(trimmed) {
        return Ok(KernelWasmLocation::BundledRelease);
    }
    if let Some(rest) = trimmed.strip_prefix("/boot/releases/") {
        let Some((rel_id, asset_rest)) = rest.split_once("/assets/") else {
            return Err(format!("malformed staged release wasm_path '{trimmed}'"));
        };
        if !is_lower_hex_sha384(rel_id) {
            return Err(format!("invalid staged release id in wasm_path '{trimmed}'"));
        }
        let asset_path = format!("/{asset_rest}");
        if !valid_boot_abs_path(&asset_path)
            || asset_path == "/boot"
            || asset_path.starts_with("/boot/")
            || asset_path == "/api"
            || asset_path.starts_with("/api/")
        {
            return Err(format!("invalid staged release asset in wasm_path '{trimmed}'"));
        }
        return Ok(KernelWasmLocation::StagedRelease {
            release_id: rel_id.to_string(),
            asset_path,
        });
    }
    let rel = trimmed
        .strip_prefix("/boot/")
        .or_else(|| trimmed.strip_prefix('/'))
        .ok_or_else(|| format!("invalid ESP kernel wasm_path '{trimmed}'"))?;
    let rel_parts: Vec<String> = rel.split('/').map(str::to_string).collect();
    if rel_parts.is_empty()
        || rel_parts
            .iter()
            .any(|s| s.is_empty() || s == "." || s == ".." || s.len() > 255)
    {
        return Err(format!("invalid ESP kernel wasm_path '{trimmed}'"));
    }
    Ok(KernelWasmLocation::EspPath {
        canonical_path: format!("/boot/{}", rel_parts.join("/")),
        rel_parts,
    })
}

/// Validate that raw kernel payload bytes are bounded (`8..=25 MiB`) and carry the WebAssembly v1
/// binary magic header (`\0asm\x01\x00\x00\x00`).
pub fn validate_wasm_binary_header(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < WASM_MAGIC_HEADER.len() {
        return Err("kernel WASM payload truncated (< 8 bytes)".into());
    }
    if bytes.len() > MAX_KERNEL_WASM_BYTES {
        return Err(format!(
            "kernel WASM payload exceeds {MAX_KERNEL_WASM_BYTES} byte limit"
        ));
    }
    if &bytes[..WASM_MAGIC_HEADER.len()] != WASM_MAGIC_HEADER {
        return Err("kernel payload is not a valid WebAssembly v1 binary".into());
    }
    Ok(())
}

/// Verifiable kernel or Unified Boot Bundle (UKI) artifact descriptor stored at `/boot/vmlinuz-<name>`
/// so Stage 0 can inspect, verify (`os.kernel.v4` dual `ML-DSA-87` + `SLH-DSA-SHA2-256s` signature +
/// SHA-384 kernel/initramfs/root digests), and boot alternative WASM kernel implementations.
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
    /// Lowercase 96-hex SHA-384 digest of the initramfs image (mandatory when `initramfs` is set or `is_uki()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_sha384: Option<String>,
    /// Optional UKI default kernel command line (no NUL or control characters, `<= 4096` bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cmdline: Option<String>,
    /// Optional lowercase 96-hex SHA-384 digest of the expected root image bound to this UKI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_sha384: Option<String>,
    /// Optional semantic kind of `expected_root_sha384`
    /// (`"os.image.root_template.json.sha384"` for a release root-template JSON manifest digest
    /// vs `"os.cowfs.root.sha384"` for an `os-cowfs` cowtree Merkle root head; `#134` R2-H5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_kind: Option<String>,
    /// Optional monotonic release sequence (`>= 1`) cryptographically bound inside the dual-signed
    /// kernel/UKI descriptor for Stage 0 anti-rollback enforcement across A/B multi-kernel entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    /// Optional path to a paired `wasm-bindgen` JS glue file on `/boot` ESP or staged release
    /// (must be paired with `js_glue_sha384`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_glue_path: Option<String>,
    /// Mandatory lowercase 96-hex SHA-384 digest of `js_glue_path` whenever `js_glue_path` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_glue_sha384: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl WasmKernelDescriptor {
    /// Returns `true` if this descriptor represents a Unified Boot Bundle (`os.wasm.uki`).
    pub fn is_uki(&self) -> bool {
        self.kind == KERNEL_KIND_UKI
    }

    /// Returns `true` if this descriptor is a bootable kernel (`os.wasm.kernel` or `os.wasm.uki`).
    pub fn is_bootable_kernel(&self) -> bool {
        self.kind == KERNEL_KIND_KERNEL || self.kind == KERNEL_KIND_UKI
    }

    /// Return the cryptographically bound monotonic `release_seq` (`>= 1`) from `self.release_seq`
    /// or a signed UKI's `default_cmdline` (`os.release_seq=<N>`).
    pub fn effective_release_seq(&self) -> Option<u64> {
        if let Some(seq) = self.release_seq
            && seq > 0
        {
            return Some(seq);
        }
        self.default_cmdline
            .as_deref()
            .and_then(|cmd| cmdline_param(cmd, "os.release_seq"))
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|&seq| seq > 0)
    }

    /// Validate structural invariants of this descriptor (ABI version, digests, UKI fields,
    /// `release_seq`, and optional paired JS glue pin).
    pub fn validate(&self) -> Result<(), String> {
        if self.abi_version != KERNEL_ABI_VERSION {
            return Err(format!(
                "unsupported kernel boot ABI version {} (expected {KERNEL_ABI_VERSION})",
                self.abi_version
            ));
        }
        if self.name.trim().is_empty() {
            return Err("kernel descriptor missing name".into());
        }
        if self.wasm_path.trim().is_empty() {
            return Err("kernel descriptor missing wasm_path".into());
        }
        if self.is_bootable_kernel() {
            resolve_kernel_wasm_location(&self.wasm_path)?;
        }
        if !is_lower_hex_sha384(&self.sha384) {
            return Err("kernel descriptor missing valid 96-hex sha384 digest".into());
        }
        if self.initramfs.is_some() || self.is_uki() {
            if !self
                .initramfs_sha384
                .as_deref()
                .is_some_and(is_lower_hex_sha384)
            {
                return Err(
                    "kernel descriptor with initramfs or UKI kind requires valid 96-hex initramfs_sha384 digest"
                        .into(),
                );
            }
        } else if let Some(ref init_sha) = self.initramfs_sha384
            && !is_lower_hex_sha384(init_sha)
        {
            return Err("kernel descriptor has invalid initramfs_sha384 digest".into());
        }
        if let Some(ref cmdline) = self.default_cmdline
            && !valid_boot_cmdline(cmdline)
        {
            return Err(
                "kernel descriptor default_cmdline contains NUL/control characters or exceeds max length"
                    .into(),
            );
        }
        if let Some(seq) = self.release_seq {
            if seq == 0 {
                return Err("kernel descriptor release_seq must be >= 1".into());
            }
            if let Some(cmd_seq) = self
                .default_cmdline
                .as_deref()
                .and_then(|cmd| cmdline_param(cmd, "os.release_seq"))
                .and_then(|raw| raw.trim().parse::<u64>().ok())
                && cmd_seq != seq
            {
                return Err(format!(
                    "kernel descriptor release_seq {seq} disagrees with default_cmdline os.release_seq={cmd_seq}"
                ));
            }
        }
        match (self.js_glue_path.as_deref(), self.js_glue_sha384.as_deref()) {
            (Some(path), Some(sha)) => {
                resolve_kernel_wasm_location(path)
                    .map_err(|e| format!("kernel descriptor js_glue_path invalid: {e}"))?;
                if !is_lower_hex_sha384(sha) {
                    return Err(
                        "kernel descriptor js_glue_sha384 must be a 96-character lowercase hex SHA-384 digest"
                            .into(),
                    );
                }
            }
            (Some(_), None) => {
                return Err("kernel descriptor js_glue_path requires js_glue_sha384".into());
            }
            (None, Some(_)) => {
                return Err("kernel descriptor js_glue_sha384 requires js_glue_path".into());
            }
            (None, None) => {}
        }
        if let Some(ref root_sha) = self.expected_root_sha384
            && !is_lower_hex_sha384(root_sha)
        {
            return Err(
                "kernel descriptor expected_root_sha384 must be a 96-character lowercase hex SHA-384 digest"
                    .into(),
            );
        }
        if let Some(ref root_kind) = self.expected_root_kind {
            if !matches!(
                root_kind.as_str(),
                EXPECTED_ROOT_KIND_ROOT_TEMPLATE | EXPECTED_ROOT_KIND_COWFS_ROOT
            ) {
                return Err(format!(
                    "kernel descriptor expected_root_kind '{root_kind}' is unsupported"
                ));
            }
            if self.expected_root_sha384.is_none() {
                return Err(
                    "kernel descriptor expected_root_kind requires expected_root_sha384".into(),
                );
            }
        }
        Ok(())
    }

    /// Enforce multi-kernel payload binding: verifies this descriptor is a valid `wasm32`
    /// `os.wasm.kernel` or `os.wasm.uki`, its `sha384` matches the exact SHA-384 digest of the
    /// actual `wasm_path` binary selected for dispatch, and (when provided) its `initramfs_sha384`
    /// and `expected_root_sha384` match the mounted Stage 1 initramfs/root expectations.
    pub fn validate_multi_kernel_payload(
        &self,
        actual_wasm_sha384: &str,
        expected_initramfs_sha384: Option<&str>,
        expected_root_sha384: Option<&str>,
    ) -> Result<(), String> {
        self.validate_release_binding(actual_wasm_sha384, expected_initramfs_sha384)?;
        if let Some(expected_root) = expected_root_sha384 {
            if !is_lower_hex_sha384(expected_root) {
                return Err("expected root sha384 is invalid".into());
            }
            if self.expected_root_kind.as_deref() == Some(EXPECTED_ROOT_KIND_COWFS_ROOT) {
                if self.expected_root_sha384.is_none() {
                    return Err(
                        "kernel descriptor expected_root_kind=os.cowfs.root.sha384 missing expected_root_sha384"
                            .into(),
                    );
                }
                return Ok(());
            }
            match self.expected_root_sha384.as_deref() {
                Some(desc_root) if desc_root != expected_root => {
                    return Err(format!(
                        "kernel descriptor expected_root_sha384 {desc_root} does not match expected root {expected_root}"
                    ));
                }
                None if self.is_uki() => {
                    return Err(
                        "UKI descriptor missing required expected_root_sha384 binding".into(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Enforce Release artifact binding (H2 / C2 / Phase 3 UKI): verify that this descriptor is a
    /// `wasm32` `os.wasm.kernel` or `os.wasm.uki` bound to the exact SHA-384 digest of
    /// `client_kernel_bg.wasm` and (when expected) the exact SHA-384 digest of the `Kind::Initramfs`
    /// image manifest, and that any present UKI fields (`default_cmdline`, `expected_root_sha384`)
    /// are well-formed.
    pub fn validate_release_binding(
        &self,
        expected_kernel_sha384: &str,
        expected_initramfs_sha384: Option<&str>,
    ) -> Result<(), String> {
        if !self.is_bootable_kernel() || self.architecture != "wasm32" {
            return Err("descriptor is not a wasm32 os.wasm.kernel or os.wasm.uki".into());
        }
        self.validate()?;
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

    /// Enforce full UKI / kernel descriptor binding including `expected_root_sha384`.
    ///
    /// When `expected_root_sha384` is `Some(root)`:
    /// - If `self.expected_root_sha384` is `Some(desc_root)`, it MUST equal `root`.
    /// - If `self.is_uki()`, `self.expected_root_sha384` MUST be present and equal `root`.
    pub fn validate_uki_binding(
        &self,
        expected_kernel_sha384: &str,
        expected_initramfs_sha384: &str,
        expected_root_sha384: Option<&str>,
    ) -> Result<(), String> {
        self.validate_release_binding(expected_kernel_sha384, Some(expected_initramfs_sha384))?;
        if let Some(expected_root) = expected_root_sha384 {
            if !is_lower_hex_sha384(expected_root) {
                return Err("expected root sha384 is invalid".into());
            }
            if self.expected_root_kind.as_deref() == Some(EXPECTED_ROOT_KIND_COWFS_ROOT) {
                // Dedicated cowtree Merkle head pin (`os.cowfs.root.sha384`): verified against
                // the mounted `os-cowfs` root head rather than the release root-template JSON.
                if self.expected_root_sha384.is_none() {
                    return Err(
                        "kernel descriptor expected_root_kind=os.cowfs.root.sha384 missing expected_root_sha384"
                            .into(),
                    );
                }
                return Ok(());
            }
            match self.expected_root_sha384.as_deref() {
                Some(desc_root) if desc_root != expected_root => {
                    return Err(format!(
                        "kernel descriptor expected_root_sha384 {desc_root} does not match expected root {expected_root}"
                    ));
                }
                None if self.is_uki() => {
                    return Err(
                        "UKI descriptor missing required expected_root_sha384 binding".into(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Enforce Release initramfs descriptor binding (F1 / H2): verify that this descriptor is
    /// a `wasm32` `os.wasm.initramfs` descriptor whose `sha384` matches the exact SHA-384 digest
    /// of the full `Kind::Initramfs` image manifest (`release.initramfs`).
    pub fn validate_initramfs_binding(&self, release_initramfs_sha384: &str) -> Result<(), String> {
        if self.kind != KERNEL_KIND_INITRAMFS || self.architecture != "wasm32" {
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
        kind: KERNEL_KIND_KERNEL.into(),
        name: "os-wasm".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/pkg/client_kernel_bg.wasm".into(),
        sha384: kernel_sha384.into(),
        initramfs: Some(BOOT_DEFAULT_INITRD_PATH.into()),
        initramfs_sha384: Some(initramfs_sha384.into()),
        default_cmdline: None,
        expected_root_sha384: None,
        expected_root_kind: None,
        release_seq: None,
        js_glue_path: None,
        js_glue_sha384: None,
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

/// Construct a Unified Boot Bundle (`os.wasm.uki`) descriptor bundling kernel digest, initrd
/// digest, optional default command line, and optional expected root image `SHA-384` digest.
pub fn default_uki_descriptor(
    version: &str,
    kernel_sha384: &str,
    initramfs_sha384: &str,
    default_cmdline: Option<&str>,
    expected_root_sha384: Option<&str>,
) -> WasmKernelDescriptor {
    WasmKernelDescriptor {
        abi_version: KERNEL_ABI_VERSION,
        kind: KERNEL_KIND_UKI.into(),
        name: "os-wasm-uki".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/pkg/client_kernel_bg.wasm".into(),
        sha384: kernel_sha384.into(),
        initramfs: Some(BOOT_DEFAULT_INITRD_PATH.into()),
        initramfs_sha384: Some(initramfs_sha384.into()),
        default_cmdline: default_cmdline.map(str::to_string),
        expected_root_sha384: expected_root_sha384.map(str::to_string),
        expected_root_kind: None,
        release_seq: None,
        js_glue_path: None,
        js_glue_sha384: None,
        capabilities: vec![
            "uki-v1".into(),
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

pub fn default_initramfs_descriptor_with_digest(
    version: &str,
    initramfs_sha384: &str,
) -> WasmKernelDescriptor {
    WasmKernelDescriptor {
        abi_version: KERNEL_ABI_VERSION,
        kind: KERNEL_KIND_INITRAMFS.into(),
        name: "initramfs-os".into(),
        version: version.into(),
        architecture: "wasm32".into(),
        wasm_path: "/usr/bin/early_init.wasm".into(),
        sha384: initramfs_sha384.into(),
        initramfs: None,
        initramfs_sha384: None,
        default_cmdline: None,
        expected_root_sha384: None,
        expected_root_kind: None,
        release_seq: None,
        js_glue_path: None,
        js_glue_sha384: None,
        capabilities: vec!["cowfsck".into(), "switch_root".into(), "crypttab-v1".into()],
    }
}

/// Extract the parameter key name from a whitespace-delimited kernel command-line token.
pub fn cmdline_token_key(tok: &str) -> &str {
    tok.split_once('=').map_or(tok, |(k, _)| k)
}

/// Returns `true` when `kernel` is a signed Unified Boot Bundle (`os.wasm.uki`).
///
/// Every `os.wasm.uki` locks security-critical cmdline authority (`#134` H2 / R2-H6) and MUST
/// carry a non-empty `default_cmdline` (absent/blank defaults fail closed rather than falling
/// back to unsigned BLS `options`).
pub fn kernel_locks_uki_cmdline(kernel: &WasmKernelDescriptor) -> bool {
    kernel.is_uki()
}

/// Security-critical kernel command line parameters that unsigned BLS `options` or caller
/// `cmdlineOverride` must NEVER override or inject when booting a signed `os.wasm.uki`
/// (`#134` H2 / R2-H6).
pub fn is_uki_locked_cmdline_key(key: &str) -> bool {
    matches!(
        key,
        "root"
            | "rootflags"
            | "rootfstype"
            | "rootwait"
            | "rootdigest"
            | "pinned_root"
            | "ro"
            | "rw"
            | "init"
            | "initrd"
            | "BOOT_IMAGE"
            | "os.usr"
            | "os.root"
            | "os.root.sha384"
            | "os.recovery"
            | "os.fsck"
            | "os.esp"
            | "os.policy"
            | "os.trust"
            | "os.verify"
            | "os.sysext"
            | "os.confext"
            | "systemd.volatile"
            | "systemd.unit"
            | "systemd.debug-shell"
            | "systemd.mask"
            | "systemd.wants"
            | "systemd.setenv"
            | "rd.luks"
            | "rd.break"
            | "rd.shell"
            | "rd.emergency"
            | "single"
            | "emergency"
            | "rescue"
            | "S"
            | "1"
            | "selinux"
            | "enforcing"
            | "apparmor"
            | "lockdown"
            | "module.sig_enforce"
    ) || key.starts_with("rd.luks.")
        || key.starts_with("luks.")
        || key.starts_with("rd.break.")
        || key.starts_with("rd.shell.")
        || key.starts_with("systemd.")
        || key.starts_with("os.root.")
        || key.starts_with("os.usr.")
        || key.starts_with("os.trust.")
        || key.starts_with("os.policy.")
        || key.starts_with("os.sysext.")
        || key.starts_with("os.confext.")
        || key.starts_with("ima_")
}

/// Shared browser + `os-native` effective kernel command line evaluator (`#134` H2 / R2-H6).
///
/// For `os.wasm.uki`:
/// - Fails closed if `default_cmdline` is missing or whitespace-only (NEVER falls back to
///   unsigned BLS `options` or `cmdlineOverride`).
/// - Treats the signed `default_cmdline` as authoritative and appends only non-security-critical
///   tokens whose keys are neither locked nor already present in `default_cmdline`.
pub fn resolve_effective_cmdline_with_kernel(
    entry: &BlsEntry,
    kernel: Option<&WasmKernelDescriptor>,
    cmdline: Option<&str>,
) -> Result<String, String> {
    if let Some(k) = kernel
        && k.is_uki()
    {
        let Some(def) = k
            .default_cmdline
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "signed UKI (os.wasm.uki) requires a non-empty authoritative default_cmdline"
                    .into(),
            );
        };
        let def_keys: std::collections::BTreeSet<&str> =
            def.split_whitespace().map(cmdline_token_key).collect();
        let bls_cmd = entry.cmdline();
        let extra_src = cmdline.unwrap_or(&bls_cmd);
        let mut out = format!("BOOT_IMAGE={} {def}", entry.kernel_path());
        for tok in extra_src.split_whitespace() {
            let key = cmdline_token_key(tok);
            if is_uki_locked_cmdline_key(key) || def_keys.contains(key) {
                continue;
            }
            out.push(' ');
            out.push_str(tok);
        }
        return Ok(out);
    }
    Ok(match cmdline {
        Some(custom) => format!("BOOT_IMAGE={} {}", entry.kernel_path(), custom.trim()),
        None => {
            if entry.cmdline().is_empty()
                && let Some(def) = kernel
                    .and_then(|k| k.default_cmdline.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                return Ok(format!("BOOT_IMAGE={} {def}", entry.kernel_path()));
            }
            entry.full_proc_cmdline()
        }
    })
}

/// Fail closed (`R2-B1`) if a signed `os.wasm.uki` binds `root=` in `default_cmdline` while the
/// caller's selected BLS `options`, `cmdlineOverride`, or Stage 0 cloud boot hints explicitly
/// target a conflicting root (preventing Stage 0 from minting cloud/catalog credentials while
/// Stage 1 silently boots a local root).
pub fn check_uki_requested_root_conflict(
    entry: &BlsEntry,
    kernel: &WasmKernelDescriptor,
    cmdline: Option<&str>,
    has_cloud_root_hints: bool,
) -> Result<(), String> {
    if !kernel.is_uki() {
        return Ok(());
    }
    let Some(def) = kernel
        .default_cmdline
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(
            "signed UKI (os.wasm.uki) requires a non-empty authoritative default_cmdline".into(),
        );
    };
    let def_has_root = def.split_whitespace().any(|t| cmdline_token_key(t) == "root");
    if !def_has_root {
        return Ok(());
    }
    let def_root = parse_root_target_from_cmdline(def)?;
    let def_is_cloud = matches!(
        def_root,
        RootTarget::CloudFs { .. } | RootTarget::Oci { .. } | RootTarget::RemoteCowfs { .. }
    );
    if has_cloud_root_hints && !def_is_cloud {
        return Err(
            "selected cloud/catalog boot target conflicts with root-bound signed UKI default_cmdline"
                .into(),
        );
    }
    let bls_cmd = entry.cmdline();
    let req_src = cmdline.unwrap_or(&bls_cmd);
    let req_has_root = req_src
        .split_whitespace()
        .any(|t| cmdline_token_key(t) == "root");
    if req_has_root {
        let req_root = parse_root_target_from_cmdline(req_src).map_err(|e| {
            format!("requested BLS root= conflicts with root-bound signed UKI ({e})")
        })?;
        let req_is_cloud = matches!(
            req_root,
            RootTarget::CloudFs { .. } | RootTarget::Oci { .. } | RootTarget::RemoteCowfs { .. }
        );
        if (req_is_cloud || def_is_cloud) && req_root != def_root {
            return Err(
                "requested cloud/catalog root= conflicts with root-bound signed UKI default_cmdline"
                    .into(),
            );
        }
        if req_root != def_root {
            return Err(
                "requested root= disagrees with root-bound signed UKI default_cmdline".into(),
            );
        }
    }
    Ok(())
}

/// Defense-in-depth verifier ensuring `effective_cmdline` preserves every locked and signed token
/// of an `os.wasm.uki`'s mandatory non-empty `default_cmdline` (`#134` H2 / R2-H6).
pub fn verify_uki_cmdline_authority(
    kernel: &WasmKernelDescriptor,
    effective_cmdline: &str,
) -> Result<(), String> {
    if !kernel.is_uki() {
        return Ok(());
    }
    let Some(def) = kernel
        .default_cmdline
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(
            "signed UKI (os.wasm.uki) requires a non-empty authoritative default_cmdline".into(),
        );
    };
    let def_tokens: Vec<&str> = def.split_whitespace().collect();
    let def_keys: std::collections::BTreeSet<&str> =
        def_tokens.iter().map(|t| cmdline_token_key(t)).collect();
    let def_locked: Vec<&str> = def_tokens
        .iter()
        .copied()
        .filter(|t| {
            let k = cmdline_token_key(t);
            is_uki_locked_cmdline_key(k) || def_keys.contains(k)
        })
        .collect();
    let eff_tokens: Vec<&str> = effective_cmdline.split_whitespace().collect();
    let eff_body = match eff_tokens.first() {
        Some(first) if first.starts_with("BOOT_IMAGE=") => &eff_tokens[1..],
        _ => &eff_tokens[..],
    };
    let eff_locked: Vec<&str> = eff_body
        .iter()
        .copied()
        .filter(|t| {
            let k = cmdline_token_key(t);
            is_uki_locked_cmdline_key(k) || def_keys.contains(k)
        })
        .collect();
    if eff_locked != def_locked {
        return Err(
            "effective_cmdline attempted to override or inject security-critical signed UKI default_cmdline parameter"
                .into(),
        );
    }
    if let Ok(def_root) = parse_root_target_from_cmdline(def) {
        let eff_root = parse_root_target_from_cmdline(effective_cmdline)?;
        if eff_root != def_root {
            return Err(
                "effective_cmdline root target disagrees with signed UKI default_cmdline".into(),
            );
        }
    }
    if parse_init_from_cmdline(effective_cmdline) != parse_init_from_cmdline(def) {
        return Err("effective_cmdline init= disagrees with signed UKI default_cmdline".into());
    }
    let def_vol = parse_systemd_volatile(def)?;
    let eff_vol = parse_systemd_volatile(effective_cmdline)?;
    if eff_vol != def_vol {
        return Err(
            "effective_cmdline systemd.volatile disagrees with signed UKI default_cmdline".into(),
        );
    }
    Ok(())
}

pub fn default_initramfs_descriptor(version: &str) -> WasmKernelDescriptor {
    default_initramfs_descriptor_with_digest(version, EMPTY_SHA384)
}

/// Strictly parse and validate a JSON [`WasmKernelDescriptor`].
///
/// Rejects raw `\0asm` binaries unconditionally (production paths require a dual-signed JSON
/// descriptor with explicit SHA-384 kernel and initramfs digests verified under `os.kernel.v4`).
pub fn parse_kernel_descriptor(raw: &[u8]) -> Result<WasmKernelDescriptor, String> {
    if raw.len() >= 4 && &raw[..4] == b"\0asm" {
        return Err(
            "unsigned raw WASM kernel binaries are rejected; provide a signed WasmKernelDescriptor JSON"
                .into(),
        );
    }
    let desc: WasmKernelDescriptor =
        serde_json::from_slice(raw).map_err(|e| format!("invalid kernel descriptor: {e}"))?;
    desc.validate()?;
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
///
/// Strictly accepts bare on-disk filenames only (rejects `local:` / `cloud:` prefixes,
/// `:`, `/`, `\`, NUL, and whitespace).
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

/// Validate a `tenant` or `volume_id` segment inside a [`BlsEntrySource::Cloud`] identifier:
/// non-empty, `<= 128` bytes, ASCII `[A-Za-z0-9._-]`, rejecting `.`, `..`, embedded `..`,
/// `:`, `/`, `\`, NUL, control chars, and whitespace.
pub fn valid_bls_source_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= MAX_BLS_SOURCE_SEGMENT_LEN
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Authoritative origin of a Boot Loader Specification entry (`#134` Phase 3).
///
/// Isolates local ESP entries (`local:<id>`) from Cloud `/boot` ESP entries
/// (`cloud:<tenant>/<volume_id>/<id>`) so identical filenames cannot redirect local
/// `.extra.d/` sidecars, `crypttab` prompts, globs, `oneshot`, or boot counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlsEntrySource {
    #[default]
    Local,
    Cloud {
        tenant: String,
        volume_id: String,
    },
}

impl<'de> Deserialize<'de> for BlsEntrySource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawBlsEntrySource {
            kind: String,
            tenant: Option<String>,
            volume_id: Option<String>,
        }
        let raw = RawBlsEntrySource::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "local" => {
                if raw.tenant.is_some() || raw.volume_id.is_some() {
                    return Err(serde::de::Error::custom(
                        "local BlsEntrySource must not include tenant or volume_id",
                    ));
                }
                Ok(Self::Local)
            }
            "cloud" => {
                let tenant = raw
                    .tenant
                    .ok_or_else(|| serde::de::Error::missing_field("tenant"))?;
                let volume_id = raw
                    .volume_id
                    .ok_or_else(|| serde::de::Error::missing_field("volume_id"))?;
                Ok(Self::Cloud { tenant, volume_id })
            }
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["local", "cloud"],
            )),
        }
    }
}

impl BlsEntrySource {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Local => Ok(()),
            Self::Cloud { tenant, volume_id } => {
                if !valid_bls_source_segment(tenant) {
                    return Err(format!("invalid cloud BLS tenant segment '{tenant}'"));
                }
                if !valid_bls_source_segment(volume_id) {
                    return Err(format!("invalid cloud BLS volume_id segment '{volume_id}'"));
                }
                Ok(())
            }
        }
    }

    pub const fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }

    pub const fn is_cloud(&self) -> bool {
        matches!(self, Self::Cloud { .. })
    }

    /// Format the canonical source-qualified BLS identifier for `entry_id`.
    pub fn qualify(&self, entry_id: &str) -> Result<String, String> {
        format_qualified_bls_id(self, entry_id)
    }
}

/// Format a canonical source-qualified BLS entry identifier:
/// - `Local` -> `"local:<entry_id>"`
/// - `Cloud { tenant, volume_id }` -> `"cloud:<tenant>/<volume_id>/<entry_id>"`
pub fn format_qualified_bls_id(source: &BlsEntrySource, entry_id: &str) -> Result<String, String> {
    source.validate()?;
    if !valid_bls_entry_id(entry_id) {
        return Err(format!("invalid BLS entry id '{entry_id}'"));
    }
    match source {
        BlsEntrySource::Local => Ok(format!("local:{entry_id}")),
        BlsEntrySource::Cloud { tenant, volume_id } => {
            Ok(format!("cloud:{tenant}/{volume_id}/{entry_id}"))
        }
    }
}

/// Strictly parse a source-qualified BLS entry identifier (`"local:<id>"` or
/// `"cloud:<tenant>/<volume_id>/<id>"`). Rejects bare filenames, unknown schemes,
/// extra/missing slashes, whitespace, control chars, and invalid segments.
pub fn parse_qualified_bls_id(raw: &str) -> Result<(BlsEntrySource, String), String> {
    if let Some(id) = raw.strip_prefix("local:") {
        if !valid_bls_entry_id(id) {
            return Err(format!("invalid local qualified BLS entry id '{raw}'"));
        }
        return Ok((BlsEntrySource::Local, id.to_string()));
    }
    if let Some(rest) = raw.strip_prefix("cloud:") {
        let mut parts = rest.split('/');
        let (Some(tenant), Some(volume_id), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "invalid cloud qualified BLS entry id '{raw}' (expected cloud:<tenant>/<volume_id>/<entry_id>)"
            ));
        };
        if !valid_bls_source_segment(tenant) {
            return Err(format!(
                "invalid tenant segment in qualified BLS entry id '{raw}'"
            ));
        }
        if !valid_bls_source_segment(volume_id) {
            return Err(format!(
                "invalid volume_id segment in qualified BLS entry id '{raw}'"
            ));
        }
        if !valid_bls_entry_id(id) {
            return Err(format!(
                "invalid entry filename in qualified BLS entry id '{raw}'"
            ));
        }
        return Ok((
            BlsEntrySource::Cloud {
                tenant: tenant.to_string(),
                volume_id: volume_id.to_string(),
            },
            id.to_string(),
        ));
    }
    Err(format!(
        "qualified BLS entry id must start with 'local:' or 'cloud:': '{raw}'"
    ))
}

/// Parse either an explicit source-qualified BLS ID (`local:...` / `cloud:...`) or a legacy bare
/// `<name>.conf` filename, resolving bare IDs **strictly** to [`BlsEntrySource::Local`].
pub fn parse_local_or_qualified_bls_id(raw: &str) -> Result<(BlsEntrySource, String), String> {
    if raw.starts_with("local:") || raw.starts_with("cloud:") {
        return parse_qualified_bls_id(raw);
    }
    if raw.contains(':') {
        return Err(format!("unsupported BLS entry source scheme in '{raw}'"));
    }
    if !valid_bls_entry_id(raw) {
        return Err(format!("invalid bare BLS entry id '{raw}'"));
    }
    Ok((BlsEntrySource::Local, raw.to_string()))
}

fn valid_bls_glob_pattern(pat: &str) -> bool {
    !pat.is_empty()
        && pat.len() <= 128
        && !pat.starts_with('.')
        && !pat.contains([':', '/', '\\', '\0'])
        && pat.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'*' | b'?')
        })
}

fn parse_scoped_bls_selector<'a>(
    raw: &'a str,
    scope: &BlsEntrySource,
) -> Option<&'a str> {
    if let Some(pat) = raw.strip_prefix("local:") {
        return (scope.is_local() && valid_bls_glob_pattern(pat)).then_some(pat);
    }
    if let Some(rest) = raw.strip_prefix("cloud:") {
        let mut parts = rest.split('/');
        let (Some(tenant), Some(volume_id), Some(pat), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        if !valid_bls_source_segment(tenant)
            || !valid_bls_source_segment(volume_id)
            || !valid_bls_glob_pattern(pat)
        {
            return None;
        }
        return match scope {
            BlsEntrySource::Cloud {
                tenant: st,
                volume_id: sv,
            } if st == tenant && sv == volume_id => Some(pat),
            _ => None,
        };
    }
    if raw.contains(':') {
        return None;
    }
    valid_bls_glob_pattern(raw).then_some(raw)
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
    #[serde(default)]
    pub source: BlsEntrySource,
    #[serde(default)]
    pub qualified_id: String,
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
    /// Return this entry's canonical source-qualified ID, verifying consistency when
    /// `self.qualified_id` is already populated.
    pub fn effective_qualified_id(&self) -> Result<String, String> {
        let expected = format_qualified_bls_id(&self.source, &self.id)?;
        if !self.qualified_id.is_empty() && self.qualified_id != expected {
            return Err(format!(
                "BLS entry qualified_id '{}' disagrees with source/id '{expected}'",
                self.qualified_id
            ));
        }
        Ok(expected)
    }

    /// Tag this entry with an explicit [`BlsEntrySource`] and populate `qualified_id`.
    pub fn with_source(mut self, source: BlsEntrySource) -> Result<Self, String> {
        let qid = format_qualified_bls_id(&source, &self.id)?;
        self.source = source;
        self.qualified_id = qid;
        Ok(self)
    }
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
        source: BlsEntrySource::Local,
        qualified_id: format!("local:{id}"),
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

/// Parse a BLS Type #1 entry and assign its authoritative [`BlsEntrySource`] + `qualified_id`.
pub fn parse_bls_entry_with_source(
    source: BlsEntrySource,
    id: &str,
    text: &str,
) -> Result<BlsEntry, String> {
    parse_bls_entry(id, text)?.with_source(source)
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

/// Compare two `vpick` / extension version strings using systemd `strverscmp` rules:
/// `~` (pre-release) < end-of-string < `-` < `^` < `.` < `_` < `+` < ASCII letters < ASCII digits.
///
/// Numeric runs are compared by mathematical value after stripping leading `'0'` digits, without
/// heap allocation or integer overflow on arbitrarily long runs.
pub fn compare_vpick_version(a: &str, b: &str) -> Ordering {
    enum Token<'a> {
        Tilde,
        End,
        Dash,
        Caret,
        Dot,
        Underscore,
        Plus,
        Alpha(u8),
        Num(&'a [u8]),
        Other(u8),
    }

    impl Token<'_> {
        const fn rank(&self) -> u8 {
            match self {
                Self::Tilde => 0,
                Self::End => 1,
                Self::Dash => 2,
                Self::Caret => 3,
                Self::Dot => 4,
                Self::Underscore => 5,
                Self::Plus => 6,
                Self::Alpha(_) => 7,
                Self::Num(_) => 8,
                Self::Other(_) => 9,
            }
        }
    }

    fn next_token<'a>(input: &mut &'a [u8]) -> Token<'a> {
        let Some(&first) = input.first() else {
            return Token::End;
        };
        if first.is_ascii_digit() {
            let len = input
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
            let (run, rest) = input.split_at(len);
            *input = rest;
            let trimmed_start = run.iter().take_while(|&&c| c == b'0').count();
            return Token::Num(&run[trimmed_start..]);
        }
        *input = &input[1..];
        match first {
            b'~' => Token::Tilde,
            b'-' => Token::Dash,
            b'^' => Token::Caret,
            b'.' => Token::Dot,
            b'_' => Token::Underscore,
            b'+' => Token::Plus,
            c if c.is_ascii_alphabetic() => Token::Alpha(c),
            c => Token::Other(c),
        }
    }

    let mut ab = a.as_bytes();
    let mut bb = b.as_bytes();
    while !ab.is_empty() || !bb.is_empty() {
        let ta = next_token(&mut ab);
        let tb = next_token(&mut bb);
        let ord = match (ta, tb) {
            (Token::Num(an), Token::Num(bn)) => an.len().cmp(&bn.len()).then_with(|| an.cmp(bn)),
            (Token::Alpha(ac), Token::Alpha(bc)) => ac.cmp(&bc),
            (Token::Other(ac), Token::Other(bc)) => ac.cmp(&bc),
            (x, y) => x.rank().cmp(&y.rank()),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// Maximum number of extension selectors accepted in one kernel command line or [`LockedBootPolicy`].
pub const MAX_EXT_SELECTORS: usize = 256;
/// Maximum number of ESP `homed` signer key pins accepted in [`LockedBootPolicy`].
pub const MAX_HOMED_SIGNER_PINS: usize = 256;

/// Validate an extension slug (`[a-z0-9]([a-z0-9-]*[a-z0-9])?`, 1..=64 ASCII bytes).
pub fn valid_ext_selector_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Validate a `vpick` version string (`1..=128` ASCII bytes, leading alphanumeric, no `".."`,
/// containing only `[A-Za-z0-9._+-~^]`).
pub fn valid_vpick_version(version: &str) -> bool {
    let b = version.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && !version.contains("..")
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-' | b'~' | b'^')
        })
}

/// Parsed `os.sysext=` / `os.confext=` kernel command-line selector token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtSelector {
    /// Disable all extensions of this class (`none`).
    None,
    /// Enable the highest valid version of `<name>`.
    Include(String),
    /// Pin `<name>` strictly to exact version `<version>` (`<name>@<version>`).
    PinVersion { name: String, version: String },
    /// Exclude `<name>` (`-<name>`).
    Exclude(String),
}

impl ExtSelector {
    /// Strictly parse a single selector token (`none`, `<name>`, `<name>@<version>`, or `-<name>`).
    pub fn parse(token: &str) -> Result<Self, String> {
        if token.is_empty()
            || token.contains('\0')
            || token.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!("invalid extension selector token '{token}'"));
        }
        if token == "none" {
            return Ok(Self::None);
        }
        if let Some(excluded) = token.strip_prefix('-') {
            if excluded == "none" || !valid_ext_selector_slug(excluded) {
                return Err(format!(
                    "invalid excluded extension selector '{token}'"
                ));
            }
            return Ok(Self::Exclude(excluded.to_string()));
        }
        if let Some((name, version)) = token.split_once('@') {
            if name == "none"
                || !valid_ext_selector_slug(name)
                || !valid_vpick_version(version)
            {
                return Err(format!(
                    "invalid pinned extension selector '{token}'"
                ));
            }
            return Ok(Self::PinVersion {
                name: name.to_string(),
                version: version.to_string(),
            });
        }
        if !valid_ext_selector_slug(token) {
            return Err(format!("invalid extension selector '{token}'"));
        }
        Ok(Self::Include(token.to_string()))
    }

    /// Format this selector back to its canonical command-line token.
    pub fn to_token(&self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Include(name) => name.clone(),
            Self::PinVersion { name, version } => format!("{name}@{version}"),
            Self::Exclude(name) => format!("-{name}"),
        }
    }
}

/// Strictly parse repeated and/or comma-separated extension selectors (e.g. `os.sysext=` or
/// `os.confext=`) from a kernel command line.
///
/// Fails closed on bare `key` (missing `=`), empty values, empty comma segments, control
/// characters, invalid slugs/versions, or exceeding [`MAX_EXT_SELECTORS`].
pub fn parse_ext_selectors(cmdline: &str, key: &str) -> Result<Vec<ExtSelector>, String> {
    if key.is_empty()
        || key.contains('=')
        || key.contains('\0')
        || key.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!("invalid extension selector key '{key}'"));
    }
    let mut out = Vec::new();
    for (param_key, val) in parse_cmdline_params(cmdline) {
        if param_key != key {
            continue;
        }
        let raw = val.ok_or_else(|| format!("{key} requires an explicit selector value"))?;
        if raw.is_empty() {
            return Err(format!("{key} selector value must not be empty"));
        }
        for part in raw.split(',') {
            if out.len() >= MAX_EXT_SELECTORS {
                return Err(format!(
                    "{key} exceeds maximum of {MAX_EXT_SELECTORS} selectors"
                ));
            }
            out.push(ExtSelector::parse(part)?);
        }
    }
    Ok(out)
}

/// Sort BLS entries in standard `systemd-boot` order:
/// `sort-key` ascending (entries with `sort-key` first), then `version` descending, then `id`
/// ascending, breaking identical-filename ties deterministically by `source` (`Local` before `Cloud`).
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
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.source.cmp(&b.source)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => compare_version_str(
            b.version.as_deref().unwrap_or(""),
            a.version.as_deref().unwrap_or(""),
        )
        .then_with(|| a.id.cmp(&b.id))
        .then_with(|| a.source.cmp(&b.source)),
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

fn entry_matches_scope(entry: &BlsEntry, scope: &BlsEntrySource) -> bool {
    entry.source == *scope && entry.effective_qualified_id().is_ok()
}

/// Resolve the entry that Stage 0 / `systemd-boot` should boot within a **single** [`BlsEntrySource`]:
/// 1. `oneshot` exact or glob match inside `scope` (consumed once on boot),
/// 2. `loader.default` exact or glob match inside `scope`,
/// 3. First valid entry in sorted BLS order belonging strictly to `scope`.
///
/// Globs (e.g. `os-*.conf`), bare filenames, `oneshot`, and qualified selectors pointing to a
/// different source **never** cross between `Local` and `Cloud`, or across two different Cloud ESPs.
pub fn resolve_boot_entry_scoped<'a>(
    entries: &'a [BlsEntry],
    loader: &LoaderConfig,
    oneshot: Option<&str>,
    scope: &BlsEntrySource,
) -> Option<&'a BlsEntry> {
    if scope.validate().is_err() {
        return None;
    }
    if let Some(one) = oneshot.map(str::trim).filter(|s| !s.is_empty())
        && let Some(pat) = parse_scoped_bls_selector(one, scope)
        && let Some(found) = entries
            .iter()
            .find(|e| entry_matches_scope(e, scope) && (e.id == pat || bls_glob_match(pat, &e.id)))
    {
        return Some(found);
    }
    if let Some(def) = loader.default.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(pat) = parse_scoped_bls_selector(def, scope)
        && let Some(found) = entries
            .iter()
            .find(|e| entry_matches_scope(e, scope) && (e.id == pat || bls_glob_match(pat, &e.id)))
    {
        return Some(found);
    }
    entries.iter().find(|e| entry_matches_scope(e, scope))
}

/// Resolve a **local** ESP boot entry (`scope = BlsEntrySource::Local`).
///
/// Legacy bare `<name>.conf` / glob patterns in local `loader.conf` and `oneshot` resolve
/// **strictly** to [`BlsEntrySource::Local`] entries and never match Cloud ESP entries.
pub fn resolve_boot_entry<'a>(
    entries: &'a [BlsEntry],
    loader: &LoaderConfig,
    oneshot: Option<&str>,
) -> Option<&'a BlsEntry> {
    resolve_boot_entry_scoped(entries, loader, oneshot, &BlsEntrySource::Local)
}

/// Strictly look up a single BLS entry by exact source-qualified ID (`local:<id>` or
/// `cloud:<tenant>/<volume_id>/<id>`), rejecting ambiguous/bare IDs and tampered `qualified_id`s.
pub fn find_boot_entry_by_qualified_id<'a>(
    entries: &'a [BlsEntry],
    raw_qualified_id: &str,
) -> Result<Option<&'a BlsEntry>, String> {
    let (source, id) = parse_qualified_bls_id(raw_qualified_id)?;
    let expected_qid = format_qualified_bls_id(&source, &id)?;
    Ok(entries.iter().find(|e| {
        e.source == source
            && e.id == id
            && e.effective_qualified_id().as_deref() == Ok(expected_qid.as_str())
    }))
}

/// Runtime record written to `/run/os/boot-entry.json` (`0444`) by Stage 1 so `bootctl status`,
/// Settings, and `/proc/cmdline` observe the exact active BLS boot entry & kernel descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBootEntry {
    pub entry_id: String,
    #[serde(default)]
    pub source: BlsEntrySource,
    #[serde(default)]
    pub qualified_id: String,
    pub title: String,
    pub version: String,
    pub linux: String,
    #[serde(default)]
    pub initrd: Vec<String>,
    pub cmdline: String,
    pub oneshot_used: bool,
    pub fallback_used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<WasmKernelDescriptor>,
}

/// Ordered sidecar artifact discovered under `<entry>.extra.d/` on the **same** ESP as the
/// selected BLS entry and bound into [`LockedBootPolicy`] prior to `crypttab` unlock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraSidecarEntry {
    pub name: String,
    pub kind: String,
    pub sha384: String,
    pub path: String,
}

impl ExtraSidecarEntry {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 128
            || self.name == "."
            || self.name == ".."
            || self.name.contains(['/', '\\', '\0'])
            || self.name.chars().any(char::is_control)
        {
            return Err(format!("invalid sidecar name '{}'", self.name));
        }
        if self.kind.is_empty()
            || self.kind.len() > 64
            || !self
                .kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(format!("invalid sidecar kind '{}'", self.kind));
        }
        if !is_lower_hex_sha384(&self.sha384) {
            return Err("sidecar sha384 must be a 96-character lowercase hex SHA-384 digest".into());
        }
        if !valid_boot_abs_path(&self.path) {
            return Err(format!("invalid sidecar path '{}'", self.path));
        }
        Ok(())
    }
}

/// Immutable write-once boot policy finalized at Stage 1 (`/run/os/boot-policy.json`, `0444`)
/// **before** prompting for any `crypttab` passphrase or unlocking `/var` (`#134` Phase 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedBootPolicy {
    pub version: u32,
    pub qualified_id: String,
    pub source: BlsEntrySource,
    pub entry_id: String,
    pub uki_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_sha384: Option<String>,
    #[serde(default)]
    pub extra_sidecars: Vec<ExtraSidecarEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sysext_selectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confext_selectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub homed_signer_pins: Vec<ExtraSidecarEntry>,
    pub effective_cmdline: String,
    pub root_target: RootTarget,
    pub volatile_mode: bool,
    pub init_path: String,
    pub locked_at_stage: String,
    /// Monotonic per-install boot-attempt identifier bound by Stage 0 prior to Stage 1
    /// (`None` for legacy/Phase 3-4 policies serialized before Phase 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<u64>,
}

impl LockedBootPolicy {
    /// Return the locked UKI / kernel SHA-384 digest.
    pub fn uki_sha384(&self) -> &str {
        &self.uki_sha384
    }

    /// Return the optional locked initrd SHA-384 digest.
    pub fn initrd_sha384(&self) -> Option<&str> {
        self.initrd_sha384.as_deref()
    }

    /// Return the optional Stage 0 boot-attempt identifier bound to this policy.
    pub const fn attempt_id(&self) -> Option<u64> {
        self.attempt_id
    }

    /// Bind a monotonic per-install boot `attempt_id` (`>= 1`) onto this policy.
    pub fn with_attempt_id(mut self, attempt_id: u64) -> Result<Self, String> {
        if attempt_id == 0 {
            return Err("locked boot policy attempt_id must be >= 1".into());
        }
        self.attempt_id = Some(attempt_id);
        Ok(self)
    }

    /// Compare candidate kernel (`uki_sha384`) and initrd (`initrd_sha384`) digests against this
    /// active locked policy for Stage 2 `systemd-soft-reboot` eligibility.
    ///
    /// Returns `(kernel_match, initrd_match)`. Invalid digest strings always return `false`.
    pub fn matches_kernel_and_initrd(
        &self,
        candidate_uki_sha384: &str,
        candidate_initrd_sha384: Option<&str>,
    ) -> (bool, bool) {
        let kernel_match =
            is_lower_hex_sha384(candidate_uki_sha384) && self.uki_sha384 == candidate_uki_sha384;
        let initrd_match = match (self.initrd_sha384.as_deref(), candidate_initrd_sha384) {
            (None, None) => true,
            (Some(active), Some(cand)) => is_lower_hex_sha384(cand) && active == cand,
            _ => false,
        };
        (kernel_match, initrd_match)
    }

    /// Compare a verified [`WasmKernelDescriptor`] against this active locked policy's kernel and
    /// initrd digests for Stage 2 `systemd-soft-reboot` eligibility.
    pub fn matches_kernel_descriptor(&self, desc: &WasmKernelDescriptor) -> (bool, bool) {
        self.matches_kernel_and_initrd(&desc.sha384, desc.initramfs_sha384.as_deref())
    }

    /// Verify that a candidate kernel and initrd are digest-identical to this active policy so a
    /// Stage 2 soft-reboot may proceed without a full reboot.
    pub fn check_soft_reboot_kernel_compat(
        &self,
        candidate_uki_sha384: &str,
        candidate_initrd_sha384: Option<&str>,
    ) -> Result<(), String> {
        let (kernel_match, initrd_match) =
            self.matches_kernel_and_initrd(candidate_uki_sha384, candidate_initrd_sha384);
        if !kernel_match && !initrd_match {
            return Err(
                "soft-reboot refused: candidate kernel (uki_sha384) and initrd (initrd_sha384) digests differ; full reboot required"
                    .into(),
            );
        }
        if !kernel_match {
            return Err(
                "soft-reboot refused: candidate kernel (uki_sha384) digest differs; full reboot required"
                    .into(),
            );
        }
        if !initrd_match {
            return Err(
                "soft-reboot refused: candidate initrd (initrd_sha384) digest differs; full reboot required"
                    .into(),
            );
        }
        Ok(())
    }
    /// Strictly validate every digest, source-qualified identifier, sidecar, cmdline, and flag.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != LOCKED_BOOT_POLICY_VERSION {
            return Err(format!(
                "unsupported locked boot policy version {} (expected {LOCKED_BOOT_POLICY_VERSION})",
                self.version
            ));
        }
        let expected_qid = format_qualified_bls_id(&self.source, &self.entry_id)?;
        if self.qualified_id != expected_qid {
            return Err(format!(
                "locked boot policy qualified_id '{}' does not match source/entry_id '{expected_qid}'",
                self.qualified_id
            ));
        }
        if !is_lower_hex_sha384(&self.uki_sha384) {
            return Err("locked boot policy uki_sha384 must be a 96-hex SHA-384 digest".into());
        }
        if let Some(ref initrd) = self.initrd_sha384
            && !is_lower_hex_sha384(initrd)
        {
            return Err("locked boot policy initrd_sha384 must be a 96-hex SHA-384 digest".into());
        }
        if let Some(ref def_cmd) = self.default_cmdline
            && !valid_boot_cmdline(def_cmd)
        {
            return Err("locked boot policy default_cmdline is invalid".into());
        }
        if let Some(ref root_sha) = self.expected_root_sha384
            && !is_lower_hex_sha384(root_sha)
        {
            return Err(
                "locked boot policy expected_root_sha384 must be a 96-hex SHA-384 digest".into(),
            );
        }
        for sidecar in &self.extra_sidecars {
            sidecar.validate()?;
        }
        if self.sysext_selectors.len() > MAX_EXT_SELECTORS {
            return Err(format!(
                "locked boot policy sysext_selectors exceeds maximum of {MAX_EXT_SELECTORS}"
            ));
        }
        for sel in &self.sysext_selectors {
            ExtSelector::parse(sel)
                .map_err(|e| format!("locked boot policy sysext_selectors: {e}"))?;
        }
        if self.confext_selectors.len() > MAX_EXT_SELECTORS {
            return Err(format!(
                "locked boot policy confext_selectors exceeds maximum of {MAX_EXT_SELECTORS}"
            ));
        }
        for sel in &self.confext_selectors {
            ExtSelector::parse(sel)
                .map_err(|e| format!("locked boot policy confext_selectors: {e}"))?;
        }
        if self.homed_signer_pins.len() > MAX_HOMED_SIGNER_PINS {
            return Err(format!(
                "locked boot policy homed_signer_pins exceeds maximum of {MAX_HOMED_SIGNER_PINS}"
            ));
        }
        for pin in &self.homed_signer_pins {
            pin.validate()
                .map_err(|e| format!("locked boot policy homed_signer_pins: {e}"))?;
            if pin.kind != "homed-key" {
                return Err(format!(
                    "locked boot policy homed_signer_pins entry '{}' has invalid kind '{}' (expected 'homed-key')",
                    pin.name, pin.kind
                ));
            }
            if pin
                .path
                .strip_prefix("/boot/homed-keys/")
                .is_none_or(str::is_empty)
            {
                return Err(format!(
                    "locked boot policy homed_signer_pins entry '{}' has invalid path '{}' (expected '/boot/homed-keys/<file>')",
                    pin.name, pin.path
                ));
            }
        }
        if !valid_boot_cmdline(&self.effective_cmdline) {
            return Err("locked boot policy effective_cmdline is invalid".into());
        }
        let parsed_volatile =
            parse_systemd_volatile(&self.effective_cmdline).map_err(str::to_string)?;
        if parsed_volatile != self.volatile_mode {
            return Err(
                "locked boot policy volatile_mode disagrees with effective_cmdline systemd.volatile"
                    .into(),
            );
        }
        if !valid_boot_abs_path(&self.init_path) {
            return Err(format!(
                "locked boot policy init_path '{}' is invalid",
                self.init_path
            ));
        }
        if self.locked_at_stage.is_empty()
            || self.locked_at_stage.len() > 32
            || !self
                .locked_at_stage
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return Err(format!(
                "locked boot policy locked_at_stage '{}' is invalid",
                self.locked_at_stage
            ));
        }
        if self.attempt_id == Some(0) {
            return Err("locked boot policy attempt_id must be >= 1".into());
        }
        Ok(())
    }
}

/// Strictly parse `systemd.volatile=` from a Linux kernel command line.
///
/// Accepts `yes|no|0|1|true|false` (ASCII case-insensitive; last occurrence wins when all
/// occurrences are valid). Fails closed on bare `systemd.volatile`, empty value, or any
/// unsupported value (such as `state`, `overlay`, `maybe`, etc.).
pub fn parse_systemd_volatile(cmdline: &str) -> Result<bool, &'static str> {
    let mut result = false;
    for (key, val) in parse_cmdline_params(cmdline) {
        if key != "systemd.volatile" {
            continue;
        }
        let raw = val.ok_or("systemd.volatile requires an explicit boolean value")?;
        match raw.to_ascii_lowercase().as_str() {
            "yes" | "1" | "true" => result = true,
            "no" | "0" | "false" => result = false,
            _ => {
                return Err("invalid systemd.volatile value (expected yes|no|0|1|true|false)");
            }
        }
    }
    Ok(result)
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
        source: BlsEntrySource::Local,
        qualified_id: format!("local:{BOOT_DEFAULT_ENTRY_ID}"),
        title: "OS Local (CowFS)".into(),
        version: Some(version.into()),
        machine_id: None,
        sort_key: Some("os".into()),
        linux: "/vmlinuz-os-wasm".into(),
        initrd: vec!["/initramfs-os.img".into()],
        options: vec![format!(
            "{root_arg} ro rootflags=subvol=@ os.usr={OS_USR_IMAGE_CURRENT} init=/usr/bin/init"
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
    let qualified_id = format!("local:{id}");
    let rw_flag = if read_only { "ro" } else { "rw" };
    BlsEntry {
        id,
        source: BlsEntrySource::Local,
        qualified_id,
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
            options: "ro,relatime,subvol=@".into(),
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
// Shared Cold-Boot `VerifiedBootPlan` (pacstrap, Stage 0/1, os-native)
// ============================================================================

/// Current schema version for [`VerifiedBootPlan`].
pub const VERIFIED_BOOT_PLAN_VERSION: u32 = 1;
/// Canonical ESP path where `pacstrap` records its validated [`VerifiedBootPlan`].
pub const VERIFIED_BOOT_PLAN_ESP_REL: &str = "loader/verified-boot-plan.json";

/// Validate an `os.usr=` selector supported by Stage 1/2 boot (`"current"`, `"release-v2"`,
/// `"os-usr"`, or `"release:<token>"`). Unsupported `"sha384:..."`, legacy `"sha256:..."`, and
/// `"none"` are rejected for cold-boot Amutable plans.
pub fn is_valid_usr_image_spec(spec: &str) -> bool {
    if matches!(spec, OS_USR_IMAGE_CURRENT | "release-v2" | "os-usr") {
        return true;
    }
    if let Some(tok) = spec.strip_prefix("release:") {
        return !tok.is_empty()
            && tok.len() <= 128
            && tok.as_bytes()[0].is_ascii_alphanumeric()
            && !tok.contains("..")
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    }
    false
}

/// Shared cold-boot verification plan proving that a target ESP + root volume/subvolume + optional
/// LUKS2 `crypttab` + verified UKI/kernel + BLS Type #1 entry form a genuinely cold-bootable
/// Amutable system across both browser Stage 0/1 and native `os-native`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedBootPlan {
    pub version: u32,
    pub deployment_id: String,
    pub bls_entry_id: String,
    pub qualified_id: String,
    pub root_target: RootTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_volume_uuid: Option<String>,
    pub subvol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esp_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_manifest_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_usr_sha384: Option<String>,
    pub kernel_path: String,
    pub kernel_desc_sha384: String,
    pub wasm_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_sha384: Option<String>,
    pub effective_cmdline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cryptroot_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cryptroot_luks_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_ddis: Vec<String>,
    pub init_path: String,
}

impl VerifiedBootPlan {
    /// Validate structural, digest, subvolume, cryptroot, and command-line invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != VERIFIED_BOOT_PLAN_VERSION {
            return Err(format!(
                "unsupported VerifiedBootPlan version {} (expected {VERIFIED_BOOT_PLAN_VERSION})",
                self.version
            ));
        }
        if self.deployment_id.trim().is_empty()
            || self.deployment_id.len() > 128
            || self.deployment_id.chars().any(char::is_control)
        {
            return Err("invalid VerifiedBootPlan deployment_id".into());
        }
        if !valid_bls_entry_id(&self.bls_entry_id) {
            return Err(format!(
                "invalid VerifiedBootPlan bls_entry_id '{}'",
                self.bls_entry_id
            ));
        }
        let (_src, entry_id) = parse_qualified_bls_id(&self.qualified_id)?;
        if entry_id != self.bls_entry_id {
            return Err(format!(
                "VerifiedBootPlan qualified_id '{}' disagrees with bls_entry_id '{}'",
                self.qualified_id, self.bls_entry_id
            ));
        }
        if !valid_boot_abs_path(&self.kernel_path) {
            return Err(format!(
                "invalid VerifiedBootPlan kernel_path '{}'",
                self.kernel_path
            ));
        }
        if !valid_boot_abs_path(&self.init_path) {
            return Err(format!(
                "invalid VerifiedBootPlan init_path '{}'",
                self.init_path
            ));
        }
        if self.subvol.is_empty()
            || self.subvol.len() > 128
            || self.subvol.contains(['/', '\\', '\0', ','])
            || self.subvol.chars().any(char::is_control)
        {
            return Err(format!("invalid VerifiedBootPlan subvol '{}'", self.subvol));
        }
        if !is_lower_hex_sha384(&self.kernel_desc_sha384) {
            return Err("VerifiedBootPlan kernel_desc_sha384 must be 96 lowercase hex chars".into());
        }
        if !is_lower_hex_sha384(&self.wasm_sha384) {
            return Err("VerifiedBootPlan wasm_sha384 must be 96 lowercase hex chars".into());
        }
        if let Some(ref sha) = self.initramfs_sha384
            && !is_lower_hex_sha384(sha)
        {
            return Err("VerifiedBootPlan initramfs_sha384 must be 96 lowercase hex chars".into());
        }
        if let Some(ref sha) = self.expected_root_digest
            && !is_lower_hex_sha384(sha)
        {
            return Err(
                "VerifiedBootPlan expected_root_digest must be 96 lowercase hex chars".into(),
            );
        }
        if let Some(ref sha) = self.release_manifest_sha384
            && !is_lower_hex_sha384(sha)
        {
            return Err(
                "VerifiedBootPlan release_manifest_sha384 must be 96 lowercase hex chars".into(),
            );
        }
        if let Some(ref sha) = self.base_usr_sha384
            && !is_lower_hex_sha384(sha)
        {
            return Err("VerifiedBootPlan base_usr_sha384 must be 96 lowercase hex chars".into());
        }
        if !valid_boot_cmdline(&self.effective_cmdline) || self.effective_cmdline.trim().is_empty()
        {
            return Err("invalid VerifiedBootPlan effective_cmdline".into());
        }
        let parsed_root = parse_root_target_from_cmdline(&self.effective_cmdline)?;
        if parsed_root != self.root_target {
            return Err("VerifiedBootPlan effective_cmdline root target disagrees with root_target".into());
        }
        if let RootTarget::CowfsLocal {
            ref volume_uuid,
            ref subvol,
            read_only,
        } = self.root_target
        {
            if !read_only {
                return Err(
                    "VerifiedBootPlan local root must specify read-only ('ro') Amutable root mount"
                        .into(),
                );
            }
            if subvol != &self.subvol {
                return Err(format!(
                    "VerifiedBootPlan subvol '{}' disagrees with root_target subvol '{subvol}'",
                    self.subvol
                ));
            }
            if volume_uuid != &self.root_volume_uuid {
                return Err(
                    "VerifiedBootPlan root_volume_uuid disagrees with root_target volume_uuid"
                        .into(),
                );
            }
        }
        if parse_init_from_cmdline(&self.effective_cmdline) != self.init_path {
            return Err(
                "VerifiedBootPlan effective_cmdline init= disagrees with init_path".into(),
            );
        }
        if let Some(usr_spec) = cmdline_param(&self.effective_cmdline, "os.usr") {
            if !is_valid_usr_image_spec(&usr_spec) {
                return Err(format!(
                    "VerifiedBootPlan effective_cmdline has invalid os.usr='{usr_spec}'"
                ));
            }
        }
        match (&self.cryptroot_name, &self.cryptroot_luks_uuid) {
            (Some(mapper), Some(luks_uuid)) => {
                if !valid_mapper_name(mapper) {
                    return Err(format!("invalid cryptroot_name '{mapper}'"));
                }
                if luks_uuid.trim().is_empty()
                    || luks_uuid.len() > 128
                    || luks_uuid.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(format!("invalid cryptroot_luks_uuid '{luks_uuid}'"));
                }
                let rd_luks = parse_rd_luks_from_cmdline(&self.effective_cmdline);
                let expected_dev = format!("UUID={luks_uuid}");
                let has_binding = rd_luks.iter().any(|(dev, name)| {
                    name == mapper && (dev == luks_uuid || dev == &expected_dev)
                });
                if !has_binding {
                    return Err(format!(
                        "VerifiedBootPlan effective_cmdline missing rd.luks.name={luks_uuid}={mapper} for encrypted root"
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "VerifiedBootPlan cryptroot_name and cryptroot_luks_uuid must either both be set or both be absent"
                        .into(),
                );
            }
        }
        if self.staged_ddis.len() > 256 {
            return Err("VerifiedBootPlan staged_ddis exceeds limit (256)".into());
        }
        for ddi in &self.staged_ddis {
            if ddi.trim().is_empty() || ddi.len() > 256 || ddi.chars().any(char::is_control) {
                return Err(format!("invalid staged DDI entry '{ddi}'"));
            }
        }
        Ok(())
    }

    /// Cross-verify this plan against actual on-disk target ESP BLS entry, verified kernel/UKI
    /// descriptor, target `/etc/fstab`, and optional `/etc/crypttab`.
    pub fn verify_with_descriptors(
        &self,
        entry: &BlsEntry,
        kernel: &WasmKernelDescriptor,
        fstab_text: &str,
        crypttab_text: Option<&str>,
    ) -> Result<(), String> {
        self.validate()?;
        kernel.validate()?;
        if entry.id != self.bls_entry_id {
            return Err(format!(
                "BLS entry id '{}' disagrees with VerifiedBootPlan '{}'",
                entry.id, self.bls_entry_id
            ));
        }
        let norm_entry_linux = if entry.linux.starts_with('/') {
            entry.linux.clone()
        } else {
            format!("/{}", entry.linux)
        };
        if norm_entry_linux != self.kernel_path {
            return Err(format!(
                "BLS entry linux '{}' disagrees with VerifiedBootPlan kernel_path '{}'",
                entry.linux, self.kernel_path
            ));
        }
        if kernel.sha384 != self.wasm_sha384 {
            return Err(format!(
                "kernel descriptor sha384 '{}' disagrees with VerifiedBootPlan '{}'",
                kernel.sha384, self.wasm_sha384
            ));
        }
        if self.initramfs_sha384.is_some() && kernel.initramfs_sha384 != self.initramfs_sha384 {
            return Err(
                "kernel descriptor initramfs_sha384 disagrees with VerifiedBootPlan".into(),
            );
        }
        if kernel.initramfs_sha384.is_some()
            && entry.initrd.is_empty()
            && kernel.initramfs.is_none()
        {
            return Err(
                "kernel descriptor binds initramfs_sha384 but BLS entry/kernel declares no initrd path"
                    .into(),
            );
        }
        if kernel.is_uki() {
            check_uki_requested_root_conflict(entry, kernel, None, false)?;
            verify_uki_cmdline_authority(kernel, &self.effective_cmdline)?;
            if let (Some(desc_root), Some(plan_root)) = (
                kernel.expected_root_sha384.as_deref(),
                self.expected_root_digest.as_deref(),
            ) && desc_root != plan_root
            {
                return Err(format!(
                    "root-bound UKI expected_root_sha384 '{desc_root}' disagrees with target root digest '{plan_root}'"
                ));
            }
        }
        let fstab = parse_fstab(fstab_text);
        let root_entry = fstab
            .iter()
            .find(|e| e.file == "/")
            .ok_or_else(|| "target /etc/fstab missing '/' root mount entry".to_string())?;
        if root_entry.vfstype == "cowfs" {
            let parsed_opts = root_entry.parsed_options();
            let subvol_ok = parsed_opts
                .raw_tokens
                .iter()
                .any(|t| t == &format!("subvol={}", self.subvol) || t == &format!("subvol=/{}", self.subvol));
            if !subvol_ok {
                return Err(format!(
                    "target /etc/fstab '/' entry options '{}' missing subvol={}",
                    root_entry.options, self.subvol
                ));
            }
            if let Some(ref vol_uuid) = self.root_volume_uuid {
                let expected_uuid_spec = format!("UUID={vol_uuid}");
                if root_entry.spec != expected_uuid_spec && root_entry.spec != "UUID=auto" {
                    return Err(format!(
                        "target /etc/fstab '/' spec '{}' disagrees with root_volume_uuid '{}'",
                        root_entry.spec, vol_uuid
                    ));
                }
            }
        }
        let boot_entry = fstab
            .iter()
            .find(|e| e.file == BOOT_DIR)
            .ok_or_else(|| "target /etc/fstab missing '/boot' ESP mount entry".to_string())?;
        if let Some(ref esp_uuid) = self.esp_uuid {
            let expected_esp = format!("UUID={esp_uuid}");
            if boot_entry.spec != expected_esp {
                return Err(format!(
                    "target /etc/fstab '/boot' spec '{}' disagrees with VerifiedBootPlan esp_uuid '{}'",
                    boot_entry.spec, esp_uuid
                ));
            }
        }
        if let Some(ct_text) = crypttab_text {
            let entries = parse_crypttab_strict(ct_text)?;
            if let (Some(mapper), Some(luks_uuid)) = (
                self.cryptroot_name.as_deref(),
                self.cryptroot_luks_uuid.as_deref(),
            ) {
                let expected_dev = format!("UUID={luks_uuid}");
                let matched = entries.iter().any(|e| {
                    e.name == mapper && (e.device == expected_dev || e.device == luks_uuid)
                });
                if !matched {
                    return Err(format!(
                        "target /etc/crypttab missing LUKS2 mapping '{mapper}' -> '{expected_dev}'"
                    ));
                }
            }
        } else if self.cryptroot_name.is_some() {
            return Err("VerifiedBootPlan requires /etc/crypttab for encrypted root".into());
        }
        Ok(())
    }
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
            source: BlsEntrySource::Local,
            qualified_id: format!("local:{id}"),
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

    #[test]
    fn uki_descriptor_validation_and_binding() {
        let k_sha = os_sha256::sha384_hex(b"kernel-wasm");
        let i_sha = os_sha256::sha384_hex(b"initramfs-img");
        let r_sha = os_sha256::sha384_hex(b"root-template-img");
        let other_sha = os_sha256::sha384_hex(b"other-root-img");

        // Legacy kernel descriptor omits UKI optional fields when None.
        let legacy = default_kernel_descriptor_with_digests("4.0.0", &k_sha, &i_sha);
        assert!(!legacy.is_uki());
        assert!(legacy.is_bootable_kernel());
        let legacy_json = serde_json::to_string(&legacy).unwrap();
        assert!(!legacy_json.contains("default_cmdline"));
        assert!(!legacy_json.contains("expected_root_sha384"));

        // UKI descriptor round-trip & binding.
        let uki = default_uki_descriptor(
            "4.0.0",
            &k_sha,
            &i_sha,
            Some("root=cowfs:UUID=auto ro os.usr=current quiet"),
            Some(&r_sha),
        );
        assert_eq!(uki.kind, KERNEL_KIND_UKI);
        assert!(uki.is_uki());
        assert!(uki.is_bootable_kernel());
        let raw = serde_json::to_vec(&uki).unwrap();
        assert_eq!(parse_kernel_descriptor(&raw).unwrap(), uki);
        uki.validate_release_binding(&k_sha, Some(&i_sha)).unwrap();
        uki.validate_uki_binding(&k_sha, &i_sha, Some(&r_sha))
            .unwrap();

        // Mismatched expected_root_sha384 rejected.
        assert!(
            uki.validate_uki_binding(&k_sha, &i_sha, Some(&other_sha))
                .is_err()
        );
        // UKI missing expected_root_sha384 fails when caller requires root binding.
        let uki_no_root = default_uki_descriptor("4.0.0", &k_sha, &i_sha, None, None);
        assert!(uki_no_root.validate().is_ok());
        assert!(
            uki_no_root
                .validate_uki_binding(&k_sha, &i_sha, Some(&r_sha))
                .is_err()
        );
        // Non-UKI kernel descriptor with no expected_root_sha384 still passes validate_uki_binding,
        // but if expected_root_sha384 IS set on it, it must match!
        legacy
            .validate_uki_binding(&k_sha, &i_sha, Some(&r_sha))
            .unwrap();
        let mut legacy_wrong_root = legacy.clone();
        legacy_wrong_root.expected_root_sha384 = Some(other_sha.clone());
        assert!(
            legacy_wrong_root
                .validate_uki_binding(&k_sha, &i_sha, Some(&r_sha))
                .is_err()
        );

        // UKI without initramfs_sha384 rejected even when initramfs is None.
        let mut uki_no_initrd = uki.clone();
        uki_no_initrd.initramfs = None;
        uki_no_initrd.initramfs_sha384 = None;
        assert!(parse_kernel_descriptor(&serde_json::to_vec(&uki_no_initrd).unwrap()).is_err());

        // Malformed expected_root_sha384 rejected.
        for bad_root in ["".to_string(), "a".repeat(64), r_sha.to_ascii_uppercase()] {
            let mut bad = uki.clone();
            bad.expected_root_sha384 = Some(bad_root);
            assert!(parse_kernel_descriptor(&serde_json::to_vec(&bad).unwrap()).is_err());
        }

        // Control chars, NUL, and oversized default_cmdline rejected.
        let oversized = "a".repeat(MAX_BOOT_CMDLINE_LEN + 1);
        for bad_cmd in [
            "quiet\0evil",
            "quiet\ninit=/bin/sh",
            "quiet\rinit=/bin/sh",
            "quiet\tinit=/bin/sh",
            "quiet\x1b[31m",
            "quiet\x7f",
            oversized.as_str(),
        ] {
            let mut bad = uki.clone();
            bad.default_cmdline = Some(bad_cmd.into());
            assert!(
                parse_kernel_descriptor(&serde_json::to_vec(&bad).unwrap()).is_err(),
                "expected invalid cmdline {bad_cmd:?}"
            );
        }

        // Unknown fields still rejected (`deny_unknown_fields`).
        let mut v = serde_json::to_value(&uki).unwrap();
        v["extra_untrusted"] = serde_json::json!(true);
        assert!(parse_kernel_descriptor(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn source_qualified_bls_ids_and_isolation() {
        let local = BlsEntrySource::Local;
        let cloud_a = BlsEntrySource::Cloud {
            tenant: "acme_prod.1".into(),
            volume_id: "esp-vol-1".into(),
        };
        let cloud_b = BlsEntrySource::Cloud {
            tenant: "acme_prod.1".into(),
            volume_id: "esp-vol-2".into(),
        };

        // valid_bls_entry_id remains strictly bare filenames only.
        assert!(valid_bls_entry_id("os-local.conf"));
        assert!(!valid_bls_entry_id("local:os-local.conf"));
        assert!(!valid_bls_entry_id("cloud:acme/esp-1/os-local.conf"));

        // Formatting & strict parsing.
        assert_eq!(
            format_qualified_bls_id(&local, "os-local.conf").unwrap(),
            "local:os-local.conf"
        );
        assert_eq!(
            format_qualified_bls_id(&cloud_a, "os-local.conf").unwrap(),
            "cloud:acme_prod.1/esp-vol-1/os-local.conf"
        );
        assert_eq!(
            parse_qualified_bls_id("local:os-local.conf").unwrap(),
            (local.clone(), "os-local.conf".into())
        );
        assert_eq!(
            parse_qualified_bls_id("cloud:acme_prod.1/esp-vol-1/os-local.conf").unwrap(),
            (cloud_a.clone(), "os-local.conf".into())
        );

        // Legacy bare helper resolves bare IDs strictly to Local, rejects unknown schemes.
        assert_eq!(
            parse_local_or_qualified_bls_id("os-local.conf").unwrap(),
            (local.clone(), "os-local.conf".into())
        );
        assert_eq!(
            parse_local_or_qualified_bls_id("cloud:acme_prod.1/esp-vol-1/os-local.conf").unwrap(),
            (cloud_a.clone(), "os-local.conf".into())
        );
        assert!(parse_local_or_qualified_bls_id("remote:os-local.conf").is_err());

        // Strict parse_qualified_bls_id rejections.
        let over_seg = "t".repeat(MAX_BLS_SOURCE_SEGMENT_LEN + 1);
        let over_qid = format!("cloud:{over_seg}/vol/os-local.conf");
        for bad in [
            "",
            "os-local.conf",
            " local:os-local.conf",
            "local:os-local.conf ",
            "local:../evil.conf",
            "local:a/b.conf",
            "remote:os-local.conf",
            "cloud:",
            "cloud:acme/os-local.conf",
            "cloud:acme/vol/extra/os-local.conf",
            "cloud:/vol/os-local.conf",
            "cloud:acme//os-local.conf",
            "cloud:./vol/os-local.conf",
            "cloud:../vol/os-local.conf",
            "cloud:a..b/vol/os-local.conf",
            "cloud:acme/../os-local.conf",
            "cloud:acme/./os-local.conf",
            "cloud:a:b/vol/os-local.conf",
            "cloud:acme/v\\1/os-local.conf",
            "cloud:acme/v 1/os-local.conf",
            "cloud:acme/v\x00x/os-local.conf",
            "cloud:acme/v\x01x/os-local.conf",
            "cloud:acme/v\n1/os-local.conf",
            "cloud:acme/vol/notconf",
            over_qid.as_str(),
        ] {
            assert!(
                parse_qualified_bls_id(bad).is_err(),
                "expected invalid qualified BLS id {bad:?}"
            );
        }

        // BlsEntrySource serde + strict deny_unknown_fields on both Local and Cloud variants.
        let src_json = serde_json::to_value(&cloud_a).unwrap();
        assert_eq!(
            src_json,
            serde_json::json!({"kind": "cloud", "tenant": "acme_prod.1", "volume_id": "esp-vol-1"})
        );
        assert_eq!(
            serde_json::from_value::<BlsEntrySource>(src_json).unwrap(),
            cloud_a
        );
        assert_eq!(
            serde_json::from_value::<BlsEntrySource>(serde_json::json!({"kind": "local"})).unwrap(),
            BlsEntrySource::Local
        );
        for bad_src in [
            serde_json::json!({"kind": "local", "extra": 1}),
            serde_json::json!({"kind": "local", "tenant": "acme"}),
            serde_json::json!({"kind": "cloud", "tenant": "acme", "volume_id": "v1", "extra": 1}),
            serde_json::json!({"kind": "cloud", "tenant": "acme"}),
            serde_json::json!({"kind": "remote"}),
        ] {
            assert!(
                serde_json::from_value::<BlsEntrySource>(bad_src.clone()).is_err(),
                "expected invalid BlsEntrySource {bad_src}"
            );
        }

        // Collision isolation: Cloud entries carry HIGHER version so they sort BEFORE Local!
        let e_cloud_a_main = parse_bls_entry_with_source(
            cloud_a.clone(),
            "os-local.conf",
            "title Cloud A Main\nversion 9.0.0\nsort-key os\nlinux /vmlinuz\n",
        )
        .unwrap();
        let e_cloud_a_alt = parse_bls_entry_with_source(
            cloud_a.clone(),
            "os-alt.conf",
            "title Cloud A Alt\nversion 8.0.0\nsort-key os\nlinux /vmlinuz\n",
        )
        .unwrap();
        let e_cloud_b_main = parse_bls_entry_with_source(
            cloud_b.clone(),
            "os-local.conf",
            "title Cloud B Main\nversion 9.5.0\nsort-key os\nlinux /vmlinuz\n",
        )
        .unwrap();
        let e_local_main = parse_bls_entry(
            "os-local.conf",
            "title Local Main\nversion 1.0.0\nsort-key os\nlinux /vmlinuz\n",
        )
        .unwrap();
        let mut merged = vec![
            e_local_main.clone(),
            e_cloud_a_main.clone(),
            e_cloud_a_alt.clone(),
            e_cloud_b_main.clone(),
        ];
        sort_bls_entries(&mut merged);
        assert_eq!(merged[0].source, cloud_b);
        assert_eq!(merged[1].source, cloud_a);

        // Local glob and oneshot NEVER cross into Cloud ESP entries.
        let glob_loader = LoaderConfig {
            default: Some("os-*.conf".into()),
            ..LoaderConfig::default()
        };
        assert_eq!(
            resolve_boot_entry(&merged, &glob_loader, None).unwrap(),
            &e_local_main
        );
        assert_eq!(
            resolve_boot_entry(&merged, &glob_loader, Some("os-alt.conf")).unwrap(),
            &e_local_main
        );
        assert_eq!(
            resolve_boot_entry(
                &merged,
                &glob_loader,
                Some("cloud:acme_prod.1/esp-vol-1/os-local.conf")
            )
            .unwrap(),
            &e_local_main
        );
        // When only Cloud entries exist, local resolution returns None (no cross-source fallback).
        let cloud_only = vec![e_cloud_a_main.clone(), e_cloud_b_main.clone()];
        assert!(resolve_boot_entry(&cloud_only, &glob_loader, None).is_none());

        // Scoped resolution for Cloud A matches only Cloud A (never Local or Cloud B).
        assert_eq!(
            resolve_boot_entry_scoped(&merged, &glob_loader, None, &cloud_a).unwrap(),
            &e_cloud_a_main
        );
        assert_eq!(
            resolve_boot_entry_scoped(
                &merged,
                &glob_loader,
                Some("cloud:acme_prod.1/esp-vol-1/os-alt.conf"),
                &cloud_a
            )
            .unwrap(),
            &e_cloud_a_alt
        );
        assert_eq!(
            resolve_boot_entry_scoped(
                &merged,
                &glob_loader,
                Some("cloud:acme_prod.1/esp-vol-2/os-local.conf"),
                &cloud_a
            )
            .unwrap(),
            &e_cloud_a_main
        );
        assert_eq!(
            resolve_boot_entry_scoped(&merged, &glob_loader, Some("local:os-local.conf"), &cloud_a)
                .unwrap(),
            &e_cloud_a_main
        );

        // Exact lookup by qualified_id distinguishes identical filenames cleanly.
        assert_eq!(
            find_boot_entry_by_qualified_id(&merged, "local:os-local.conf").unwrap(),
            Some(&e_local_main)
        );
        assert_eq!(
            find_boot_entry_by_qualified_id(&merged, "cloud:acme_prod.1/esp-vol-2/os-local.conf")
                .unwrap(),
            Some(&e_cloud_b_main)
        );
        assert!(find_boot_entry_by_qualified_id(&merged, "os-local.conf").is_err());

        // Tampered qualified_id disagreeing with source/id is ignored (fail-closed).
        let mut tampered = e_local_main.clone();
        tampered.qualified_id = "cloud:evil/vol/os-local.conf".into();
        assert!(tampered.effective_qualified_id().is_err());
        assert!(resolve_boot_entry(&[tampered.clone()], &glob_loader, None).is_none());
        assert_eq!(
            find_boot_entry_by_qualified_id(&[tampered], "local:os-local.conf").unwrap(),
            None
        );

        // Legacy JSON without `source` / `qualified_id` deserializes cleanly to Local.
        let legacy_active: ActiveBootEntry = serde_json::from_value(serde_json::json!({
            "entry_id": "os-local.conf",
            "title": "OS Local",
            "version": "4.0.0",
            "linux": "/vmlinuz-os-wasm",
            "cmdline": "root=cowfs:UUID=auto rw",
            "oneshot_used": false,
            "fallback_used": false
        }))
        .unwrap();
        assert_eq!(legacy_active.source, BlsEntrySource::Local);
        assert_eq!(legacy_active.qualified_id, "");
    }

    #[test]
    fn locked_boot_policy_serde_validation_and_systemd_volatile() {
        // parse_systemd_volatile positive & negative matrix.
        assert!(!parse_systemd_volatile("root=cowfs:UUID=auto rw quiet").unwrap());
        for truthy in ["yes", "1", "true", "YES", "True"] {
            assert!(
                parse_systemd_volatile(&format!("root=ephemeral systemd.volatile={truthy}"))
                    .unwrap(),
                "expected true for {truthy}"
            );
        }
        for falsy in ["no", "0", "false", "NO", "False"] {
            assert!(
                !parse_systemd_volatile(&format!("root=ephemeral systemd.volatile={falsy}"))
                    .unwrap(),
                "expected false for {falsy}"
            );
        }
        // Last valid occurrence wins.
        assert!(!parse_systemd_volatile("systemd.volatile=yes systemd.volatile=no").unwrap());
        assert!(parse_systemd_volatile("systemd.volatile=0 systemd.volatile=1").unwrap());
        // Quoted inside another parameter's value does not trigger.
        assert!(!parse_systemd_volatile(r#"note="systemd.volatile=yes" rw"#).unwrap());
        // Invalid values fail closed even when followed by a valid token.
        for bad in [
            "systemd.volatile",
            "systemd.volatile=",
            "systemd.volatile=state",
            "systemd.volatile=overlay",
            "systemd.volatile=y",
            "systemd.volatile=n",
            "systemd.volatile=on",
            "systemd.volatile=off",
            "systemd.volatile=2",
            "systemd.volatile=maybe",
            "systemd.volatile=bogus systemd.volatile=yes",
        ] {
            assert!(
                parse_systemd_volatile(bad).is_err(),
                "expected error for {bad:?}"
            );
        }

        let uki_sha = os_sha256::sha384_hex(b"uki");
        let initrd_sha = os_sha256::sha384_hex(b"initrd");
        let root_sha = os_sha256::sha384_hex(b"root");
        let sidecar_sha = os_sha256::sha384_hex(b"sidecar");
        let policy = LockedBootPolicy {
            version: LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "cloud:acme/esp-1/os-local.conf".into(),
            source: BlsEntrySource::Cloud {
                tenant: "acme".into(),
                volume_id: "esp-1".into(),
            },
            entry_id: "os-local.conf".into(),
            uki_sha384: uki_sha.clone(),
            initrd_sha384: Some(initrd_sha),
            default_cmdline: Some("root=cowfs:UUID=auto ro".into()),
            expected_root_sha384: Some(root_sha),
            extra_sidecars: vec![ExtraSidecarEntry {
                name: "10-debug.addon".into(),
                kind: "addon".into(),
                sha384: sidecar_sha.clone(),
                path: "/boot/loader/entries/os-local.conf.extra.d/10-debug.addon".into(),
            }],
            sysext_selectors: vec!["devtools@1.2.0".into(), "-legacy".into()],
            confext_selectors: vec!["netcfg".into()],
            homed_signer_pins: vec![ExtraSidecarEntry {
                name: "local-host.json".into(),
                kind: "homed-key".into(),
                sha384: sidecar_sha,
                path: "/boot/homed-keys/local-host.json".into(),
            }],
            effective_cmdline: "root=cowfs:UUID=auto ro systemd.volatile=yes".into(),
            root_target: RootTarget::CowfsLocal {
                volume_uuid: None,
                subvol: "@".into(),
                read_only: true,
            },
            volatile_mode: true,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: Some(7),
        };
        policy.validate().unwrap();
        assert_eq!(policy.attempt_id(), Some(7));
        assert_eq!(policy.uki_sha384(), uki_sha);
        assert_eq!(policy.initrd_sha384(), policy.initrd_sha384.as_deref());
        assert_eq!(
            policy.matches_kernel_and_initrd(&uki_sha, policy.initrd_sha384.as_deref()),
            (true, true)
        );
        assert!(
            policy
                .check_soft_reboot_kernel_compat(&uki_sha, policy.initrd_sha384.as_deref())
                .is_ok()
        );
        let other_sha = os_sha256::sha384_hex(b"other");
        assert_eq!(
            policy.matches_kernel_and_initrd(&other_sha, policy.initrd_sha384.as_deref()),
            (false, true)
        );
        assert!(
            policy
                .check_soft_reboot_kernel_compat(&other_sha, policy.initrd_sha384.as_deref())
                .is_err()
        );
        assert_eq!(
            policy.matches_kernel_and_initrd(&uki_sha, Some(&other_sha)),
            (true, false)
        );
        assert!(
            policy
                .check_soft_reboot_kernel_compat(&uki_sha, Some(&other_sha))
                .is_err()
        );
        assert_eq!(policy.matches_kernel_and_initrd(&uki_sha, None), (true, false));
        assert!(policy.clone().with_attempt_id(0).is_err());
        assert_eq!(policy.clone().with_attempt_id(9).unwrap().attempt_id(), Some(9));
        let json = serde_json::to_vec(&policy).unwrap();
        let rt: LockedBootPolicy = serde_json::from_slice(&json).unwrap();
        assert_eq!(rt, policy);

        // deny_unknown_fields on LockedBootPolicy and ExtraSidecarEntry.
        let mut v = serde_json::to_value(&policy).unwrap();
        v["unknown"] = serde_json::json!(1);
        assert!(serde_json::from_value::<LockedBootPolicy>(v).is_err());

        let mut sv = serde_json::to_value(&policy.extra_sidecars[0]).unwrap();
        sv["unknown"] = serde_json::json!(1);
        assert!(serde_json::from_value::<ExtraSidecarEntry>(sv).is_err());

        // Inconsistent qualified_id, volatile_mode, version, sidecar path, init_path rejected.
        let mut bad_qid = policy.clone();
        bad_qid.qualified_id = "local:os-local.conf".into();
        assert!(bad_qid.validate().is_err());

        let mut bad_vol = policy.clone();
        bad_vol.volatile_mode = false;
        assert!(bad_vol.validate().is_err());

        // Silent volatile_mode: true without explicit systemd.volatile=yes MUST fail.
        let mut silent_vol = policy.clone();
        silent_vol.effective_cmdline = "root=cowfs:UUID=auto ro".into();
        silent_vol.volatile_mode = true;
        assert!(silent_vol.validate().is_err());
        silent_vol.volatile_mode = false;
        assert!(silent_vol.validate().is_ok());

        // Omitting optional Phase 4/5 fields deserializes via #[serde(default)] and skips when empty.
        let mut min_val = serde_json::to_value(&silent_vol).unwrap();
        min_val.as_object_mut().unwrap().remove("sysext_selectors");
        min_val.as_object_mut().unwrap().remove("confext_selectors");
        min_val.as_object_mut().unwrap().remove("homed_signer_pins");
        min_val.as_object_mut().unwrap().remove("attempt_id");
        let min_policy: LockedBootPolicy = serde_json::from_value(min_val).unwrap();
        assert!(min_policy.sysext_selectors.is_empty());
        assert!(min_policy.confext_selectors.is_empty());
        assert!(min_policy.homed_signer_pins.is_empty());
        assert_eq!(min_policy.attempt_id, None);
        min_policy.validate().unwrap();
        let min_ser = serde_json::to_value(&min_policy).unwrap();
        assert!(min_ser.get("sysext_selectors").is_none());
        assert!(min_ser.get("confext_selectors").is_none());
        assert!(min_ser.get("homed_signer_pins").is_none());
        assert!(min_ser.get("attempt_id").is_none());

        let mut bad_attempt = policy.clone();
        bad_attempt.attempt_id = Some(0);
        assert!(bad_attempt.validate().is_err());

        // Invalid selector or homed signer pin in LockedBootPolicy MUST fail.
        let mut bad_sel = policy.clone();
        bad_sel.sysext_selectors = vec!["../escape".into()];
        assert!(bad_sel.validate().is_err());
        let mut bad_csel = policy.clone();
        bad_csel.confext_selectors = vec!["foo@".into()];
        assert!(bad_csel.validate().is_err());
        let mut bad_pin = policy.clone();
        bad_pin.homed_signer_pins[0].sha384 = "ABCD".into();
        assert!(bad_pin.validate().is_err());

        // R2-L5: homed_signer_pins MUST enforce kind == "homed-key" and "/boot/homed-keys/" prefix.
        let mut bad_pin_kind = policy.clone();
        bad_pin_kind.homed_signer_pins[0].kind = "addon".into();
        assert!(bad_pin_kind.validate().is_err());
        let mut bad_pin_path = policy.clone();
        bad_pin_path.homed_signer_pins[0].path = "/boot/loader/entries/local-host.json".into();
        assert!(bad_pin_path.validate().is_err());
        let mut bad_pin_dir = policy.clone();
        bad_pin_dir.homed_signer_pins[0].path = "/boot/homed-keys/".into();
        assert!(bad_pin_dir.validate().is_err());

        let mut bad_ver = policy.clone();
        bad_ver.version = 2;
        assert!(bad_ver.validate().is_err());

        let mut bad_sidecar = policy.clone();
        bad_sidecar.extra_sidecars[0].path = "/boot/../etc/shadow".into();
        assert!(bad_sidecar.validate().is_err());

        let mut bad_init = policy.clone();
        bad_init.init_path = "/usr//bin/init".into();
        assert!(bad_init.validate().is_err());

        let mut bad_stage = policy;
        bad_stage.locked_at_stage = "Stage 1!".into();
        assert!(bad_stage.validate().is_err());
    }

    #[test]
    fn phase4_ro_defaults_uki_ext_locks_selectors_and_vpick_cmp() {
        // Default BLS entry and default fstab mount `/` strictly read-only.
        let bls = default_local_bls_entry(Some("1111-2222"), "4.0.0");
        assert!(bls.has_flag("ro"));
        assert!(!bls.has_flag("rw"));
        let fstab = parse_fstab(&default_fstab(Some("1111-2222")));
        assert_eq!(fstab[0].file, "/");
        assert_eq!(fstab[0].options, "ro,relatime,subvol=@");
        assert_ne!(
            fstab[0].parsed_options().mount_flags & mount_flags::MS_RDONLY,
            0
        );

        // UKI cmdline locks os.sysext / os.confext and sub-key prefixes.
        for key in [
            "os.sysext",
            "os.confext",
            "os.sysext.extra",
            "os.confext.policy",
        ] {
            assert!(is_uki_locked_cmdline_key(key), "expected locked key {key}");
        }
        assert!(!is_uki_locked_cmdline_key("os.sysext2"));
        assert!(!is_uki_locked_cmdline_key("quiet"));

        // ExtSelector parsing (repeated + comma-separated) and serde round-trip.
        let parsed = parse_ext_selectors(
            "root=cowfs:UUID=auto ro os.sysext=base,dev@1.2.3~rc1 os.confext=net os.sysext=-old,none",
            "os.sysext",
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                ExtSelector::Include("base".into()),
                ExtSelector::PinVersion {
                    name: "dev".into(),
                    version: "1.2.3~rc1".into(),
                },
                ExtSelector::Exclude("old".into()),
                ExtSelector::None,
            ]
        );
        for sel in &parsed {
            let tok = sel.to_token();
            assert_eq!(ExtSelector::parse(&tok).unwrap(), *sel);
            let json = serde_json::to_string(sel).unwrap();
            assert_eq!(serde_json::from_str::<ExtSelector>(&json).unwrap(), *sel);
        }
        assert_eq!(
            parse_ext_selectors("os.confext=netcfg@2.0^git1", "os.confext").unwrap(),
            vec![ExtSelector::PinVersion {
                name: "netcfg".into(),
                version: "2.0^git1".into(),
            }]
        );
        assert_eq!(parse_ext_selectors("quiet ro", "os.sysext").unwrap(), vec![]);
        for bad in [
            "os.sysext",
            "os.sysext=",
            "os.sysext=,",
            "os.sysext=a,,b",
            "os.sysext=a,",
            "os.sysext=,a",
            "os.sysext=-none",
            "os.sysext=none@1.0",
            "os.sysext=foo@",
            "os.sysext=@1.0",
            "os.sysext=foo@1.0@2.0",
            "os.sysext=-foo@1.0",
            "os.sysext=BadUpper",
            "os.sysext=../etc",
            "os.sysext=foo@..1",
            "os.sysext=foo@~rc1",
        ] {
            assert!(
                parse_ext_selectors(bad, "os.sysext").is_err(),
                "expected error for {bad:?}"
            );
        }
        assert!(parse_ext_selectors("os.sysext=a", "").is_err());
        assert!(parse_ext_selectors("os.sysext=a", "os.sysext=1").is_err());

        // systemd strverscmp_improved ordering for compare_vpick_version.
        let ordered = [
            "1.0~~a",
            "1.0~",
            "1.0~alpha1",
            "1.0~beta1",
            "1.0~rc1",
            "1.0~rc2",
            "1.0~rc10",
            "1.0",
            "1.0-1",
            "1.0-2",
            "1.0^",
            "1.0^git1",
            "1.0^git2",
            "1.0.0",
            "1.0.1",
            "1.0.2",
            "1.0.10",
            "1.0a",
            "1.0b",
            "1.1",
            "1.2",
            "1.10",
            "2.0",
            "99999999999999999999999999999999999",
            "100000000000000000000000000000000000",
        ];
        for i in 0..ordered.len() {
            assert_eq!(compare_vpick_version(ordered[i], ordered[i]), Ordering::Equal);
            for j in (i + 1)..ordered.len() {
                assert_eq!(
                    compare_vpick_version(ordered[i], ordered[j]),
                    Ordering::Less,
                    "expected {:?} < {:?}",
                    ordered[i],
                    ordered[j]
                );
                assert_eq!(
                    compare_vpick_version(ordered[j], ordered[i]),
                    Ordering::Greater,
                    "expected {:?} > {:?}",
                    ordered[j],
                    ordered[i]
                );
            }
        }
        // Leading-zero numeric equivalence without overflow/allocation bloat.
        assert_eq!(compare_vpick_version("1.01", "1.1"), Ordering::Equal);
        assert_eq!(compare_vpick_version("1.000", "1.0"), Ordering::Equal);
        assert_eq!(
            compare_vpick_version("00000000000000000000000002", "2"),
            Ordering::Equal
        );
        assert_eq!(compare_vpick_version("1.09", "1.10"), Ordering::Less);
        assert_eq!(compare_vpick_version("1.a", "1.0"), Ordering::Less);
    }

    #[test]
    fn verified_boot_plan_validation_and_cold_boot_cross_checks() {
        let wasm_sha = os_sha256::sha384_hex(b"wasm-kernel");
        let initrd_sha = os_sha256::sha384_hex(b"initrd");
        let base_usr_sha = os_sha256::sha384_hex(b"base-usr");
        let kernel = default_kernel_descriptor_with_digests("2.1.0", &wasm_sha, &initrd_sha);
        let kernel_bytes = serde_json::to_vec(&kernel).unwrap();
        let kernel_desc_sha = os_sha256::sha384_hex(&kernel_bytes);
        let vol_uuid = "11111111-2222-4333-8444-555555555555";
        let luks_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let opts = format!(
            "root=cowfs:UUID={vol_uuid} ro rootflags=subvol=@ rd.luks.name={luks_uuid}=cryptroot os.usr={OS_USR_IMAGE_CURRENT} init=/usr/bin/init"
        );
        let bls = BlsEntry {
            id: "os-local.conf".into(),
            source: BlsEntrySource::Local,
            qualified_id: "local:os-local.conf".into(),
            title: "OS 2.1.0".into(),
            version: Some("2.1.0".into()),
            machine_id: None,
            sort_key: Some("os".into()),
            linux: "/vmlinuz-os-wasm".into(),
            initrd: vec!["/initramfs-os.img".into()],
            options: vec![opts.clone()],
            architecture: None,
        };
        let eff_cmd =
            resolve_effective_cmdline_with_kernel(&bls, Some(&kernel), None).unwrap();
        let plan = VerifiedBootPlan {
            version: VERIFIED_BOOT_PLAN_VERSION,
            deployment_id: "pacstrap-1".into(),
            bls_entry_id: "os-local.conf".into(),
            qualified_id: "local:os-local.conf".into(),
            kernel_path: "/vmlinuz-os-wasm".into(),
            kernel_desc_sha384: kernel_desc_sha,
            wasm_sha384: wasm_sha,
            initramfs_sha384: Some(initrd_sha),
            expected_root_digest: None,
            effective_cmdline: eff_cmd,
            root_target: parse_root_target_from_cmdline(&opts).unwrap(),
            root_volume_uuid: Some(vol_uuid.into()),
            subvol: "@".into(),
            esp_uuid: Some("1234-ABCD".into()),
            cryptroot_name: Some("cryptroot".into()),
            cryptroot_luks_uuid: Some(luks_uuid.into()),
            init_path: "/usr/bin/init".into(),
            release_manifest_sha384: None,
            base_usr_sha384: Some(base_usr_sha),
            staged_ddis: vec!["base@2.1.0".into()],
        };
        let fstab = format!(
            "UUID={vol_uuid} / cowfs ro,relatime,subvol=@ 0 1\nUUID=1234-ABCD /boot vfat defaults 0 2\n"
        );
        let crypttab = format!("cryptroot UUID={luks_uuid} none luks\n");
        plan.verify_with_descriptors(&bls, &kernel, &fstab, Some(&crypttab))
            .unwrap();

        // Unknown JSON field rejected.
        let mut val = serde_json::to_value(&plan).unwrap();
        val["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<VerifiedBootPlan>(val).is_err());

        // Mutable rw root rejected.
        let mut rw_plan = plan.clone();
        rw_plan.effective_cmdline = rw_plan.effective_cmdline.replace(" ro ", " rw ");
        rw_plan.root_target = parse_root_target_from_cmdline(&rw_plan.effective_cmdline).unwrap();
        assert!(rw_plan.validate().is_err());

        // Missing rd.luks.name binding rejected.
        let mut bad_luks = plan.clone();
        bad_luks.effective_cmdline = bad_luks
            .effective_cmdline
            .replace(&format!(" rd.luks.name={luks_uuid}=cryptroot"), "");
        assert!(bad_luks.validate().is_err());

        // Wrong fstab subvol rejected.
        let bad_fstab = format!(
            "UUID={vol_uuid} / cowfs ro,relatime,subvol=@wrong 0 1\nUUID=1234-ABCD /boot vfat defaults 0 2\n"
        );
        assert!(
            plan.verify_with_descriptors(&bls, &kernel, &bad_fstab, Some(&crypttab))
                .is_err()
        );

        // Missing crypttab when cryptroot_name is set rejected.
        assert!(
            plan.verify_with_descriptors(&bls, &kernel, &fstab, None)
                .is_err()
        );
    }

    #[test]
    fn dynamic_multikernel_wasm_location_header_and_descriptor_validation() {
        let rel_id = "11".repeat(48);
        assert!(is_bundled_kernel_wasm_path("/client_kernel_bg.wasm"));
        assert!(is_bundled_kernel_wasm_path("/pkg/client_kernel_bg.wasm"));
        assert!(!is_bundled_kernel_wasm_path("/kernels/slot-b.wasm"));

        assert_eq!(
            resolve_kernel_wasm_location("/client_kernel_bg.wasm").unwrap(),
            KernelWasmLocation::BundledRelease
        );
        assert_eq!(
            resolve_kernel_wasm_location(&format!("/boot/releases/{rel_id}/assets/client_kernel_bg.wasm"))
                .unwrap(),
            KernelWasmLocation::StagedRelease {
                release_id: rel_id,
                asset_path: "/client_kernel_bg.wasm".into(),
            }
        );
        assert_eq!(
            resolve_kernel_wasm_location("/kernels/slot-b.wasm").unwrap(),
            KernelWasmLocation::EspPath {
                rel_parts: vec!["kernels".into(), "slot-b.wasm".into()],
                canonical_path: "/boot/kernels/slot-b.wasm".into(),
            }
        );
        assert_eq!(
            resolve_kernel_wasm_location("/boot/kernels/slot-b.wasm").unwrap(),
            KernelWasmLocation::EspPath {
                rel_parts: vec!["kernels".into(), "slot-b.wasm".into()],
                canonical_path: "/boot/kernels/slot-b.wasm".into(),
            }
        );
        assert!(resolve_kernel_wasm_location("relative.wasm").is_err());
        assert!(resolve_kernel_wasm_location("/kernels/../escape.wasm").is_err());
        assert!(resolve_kernel_wasm_location("/api/evil.wasm").is_err());
        assert!(resolve_kernel_wasm_location("/kernels\\evil.wasm").is_err());

        // WASM magic/version header validation.
        validate_wasm_binary_header(b"\0asm\x01\x00\x00\x00").unwrap();
        assert!(validate_wasm_binary_header(b"").is_err());
        assert!(validate_wasm_binary_header(b"\0asm\x02\x00\x00\x00").is_err());
        assert!(validate_wasm_binary_header(b"{\"kind\":\"os.wasm.kernel\"}").is_err());

        // Multi-kernel WasmKernelDescriptor fields (release_seq + optional js_glue_path/sha384).
        let wasm_bytes = b"\0asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00";
        let wasm_sha = os_sha256::sha384_hex(wasm_bytes);
        let initrd_sha = os_sha256::sha384_hex(b"initrd");
        let root_sha = os_sha256::sha384_hex(b"root-image");
        let glue_sha = os_sha256::sha384_hex(b"export default function() {}");
        let mut desc = default_uki_descriptor(
            "2.2.0",
            &wasm_sha,
            &initrd_sha,
            Some("root=cowfs:UUID=auto ro os.release_seq=42 init=/usr/bin/init"),
            Some(&root_sha),
        );
        desc.wasm_path = "/kernels/slot-b.wasm".into();
        desc.release_seq = Some(42);
        desc.js_glue_path = Some("/kernels/slot-b.js".into());
        desc.js_glue_sha384 = Some(glue_sha);
        desc.validate().unwrap();
        assert_eq!(desc.effective_release_seq(), Some(42));
        desc.validate_multi_kernel_payload(&wasm_sha, Some(&initrd_sha), Some(&root_sha))
            .unwrap();

        // Mismatched WASM / initramfs / root digest fails closed.
        let wrong_sha = os_sha256::sha384_hex(b"wrong");
        assert!(
            desc.validate_multi_kernel_payload(&wrong_sha, Some(&initrd_sha), Some(&root_sha))
                .is_err()
        );
        assert!(
            desc.validate_multi_kernel_payload(&wasm_sha, Some(&wrong_sha), Some(&root_sha))
                .is_err()
        );
        assert!(
            desc.validate_multi_kernel_payload(&wasm_sha, Some(&initrd_sha), Some(&wrong_sha))
                .is_err()
        );

        // Mismatched release_seq vs default_cmdline fails closed.
        let mut bad_seq = desc.clone();
        bad_seq.release_seq = Some(99);
        assert!(bad_seq.validate().is_err());

        // Unpaired js_glue_path without js_glue_sha384 fails closed.
        let mut bad_glue = desc.clone();
        bad_glue.js_glue_sha384 = None;
        assert!(bad_glue.validate().is_err());

        // Release seq 0 rejected.
        let mut zero_seq = desc.clone();
        zero_seq.default_cmdline = Some("root=cowfs:UUID=auto ro init=/usr/bin/init".into());
        zero_seq.release_seq = Some(0);
        assert!(zero_seq.validate().is_err());
    }
}
