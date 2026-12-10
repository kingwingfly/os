#![forbid(unsafe_code)]
//! Declarative `/usr/lib/repart.d/*.conf` partition/volume schema, parser, UEFI Discoverable
//! Partitions Specification (DPS) Type GUIDs, and Phase-6 runtime-probed `Encrypt=tpm2` support
//! (Phase 5 #136 / Phase 6 #137).

use crate::volume::VolumeRole;
use crate::{Errno, Error};
use serde::{Deserialize, Serialize};
use std::fmt;

pub use crate::contract::cowfs_ioctl::{COWFS_IOC_REPART_GROW, COWFS_IOC_REPART_LIST};

/// Priority-ordered discovery directories for `systemd-repart` definitions (highest precedence first).
pub const REPART_SEARCH_DIRS: &[&str] =
    &["/etc/repart.d", "/run/repart.d", "/usr/lib/repart.d"];
/// Maximum permitted byte length of a single `repart.d/*.conf` definition file (64 KiB).
pub const MAX_REPART_CONF_BYTES: usize = 64 * 1024;
/// Maximum number of `CopyFiles=` directives allowed in a single `repart.d` definition.
pub const MAX_REPART_COPY_FILES: usize = 64;
/// Default proportional allocation weight (`Weight=`).
pub const DEFAULT_REPART_WEIGHT: u32 = 1000;
/// Maximum allowed proportional allocation weight (`Weight=`).
pub const MAX_REPART_WEIGHT: u32 = 1_000_000;
/// Logical/LUKS2 alignment granularity in bytes (4 KiB).
pub const REPART_SECTOR_BYTES: u64 = 4096;

/// Extended attribute storing the `repart.d` partition type on `os-cowfs` `ROOT_INO`.
pub const XATTR_REPART_TYPE: &str = "trusted.repart.type";
/// Extended attribute storing the canonical partition UUID on `os-cowfs` `ROOT_INO`.
pub const XATTR_REPART_UUID: &str = "trusted.repart.uuid";
/// Extended attribute storing `FactoryReset=` (`"yes"` / `"no"`) on `os-cowfs` `ROOT_INO`.
pub const XATTR_REPART_FACTORY_RESET: &str = "trusted.repart.factory_reset";
/// Extended attribute storing logical target size in bytes on `os-cowfs` `ROOT_INO`.
pub const XATTR_REPART_SIZE_BYTES: &str = "trusted.repart.size_bytes";

/// Diagnostic returned when `Encrypt=tpm2` (or `tpm2+*`) is requested on a host where runtime
/// `/dev/tpm-ctl` probing reports `has_tpm2 == false`.
pub const TPM2_UNSUPPORTED_DIAGNOSTIC: &str = "Encrypt=tpm2 requires an active TPM2 device (/dev/tpm-ctl has_tpm2=true); no TPM2 hardware is available on this host (use Encrypt=key-file or Encrypt=pqc)";

/// UAPI / UEFI Discoverable Partitions Specification Type GUIDs (canonical lowercase RFC 4122).
pub const DPS_GUID_ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
pub const DPS_GUID_ROOT: &str = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
pub const DPS_GUID_USR: &str = "8484680c-9521-48c6-9c11-b0720656f69e";
pub const DPS_GUID_VAR: &str = "4d21b016-b534-45c2-a9fb-5c16e091fd2d";
pub const DPS_GUID_HOME: &str = "933ac7e1-2eb4-4f13-b844-0e14e2aef915";
pub const DPS_GUID_SWAP: &str = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f";
pub const DPS_GUID_LINUX_GENERIC: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";

fn default_repart_weight() -> u32 {
    DEFAULT_REPART_WEIGHT
}

fn default_true() -> bool {
    true
}

/// Validate a canonical lowercase RFC 4122 UUID (`8-4-4-4-12` lowercase hex).
pub fn valid_repart_uuid(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
    }
    true
}

/// Validate a `Label=` string (GPT allows up to 36 UTF-16 code units; capped at 64 UTF-8 bytes;
/// forbids NUL and control characters).
pub fn valid_repart_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.encode_utf16().count() <= 36
        && !label.contains('\0')
        && !label.chars().any(char::is_control)
}

/// Validate a clean absolute path accepted in `CopyFiles=` (`"/"` or canonical `"/a/b"` without
/// `.`, `..`, empty segments, NUL, or control characters).
pub fn valid_repart_abs_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.len() > 4096
        || path.contains('\0')
        || path.chars().any(char::is_control)
    {
        return false;
    }
    if path == "/" {
        return true;
    }
    path[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

/// Parse a canonical lowercase RFC 4122 UUID into UEFI GPT mixed-endian 16-byte GUID order
/// (`data1` LE, `data2` LE, `data3` LE, `data4` BE).
pub fn parse_guid_to_gpt_bytes(guid: &str) -> Result<[u8; 16], String> {
    if !valid_repart_uuid(guid) {
        return Err(format!("invalid canonical lowercase UUID '{guid}'"));
    }
    let b = guid.as_bytes();
    let raw_byte = |pos: usize| -> u8 {
        hex_byte(b[pos], b[pos + 1]).expect("validated hex")
    };
    Ok([
        // data1 (bytes 0..8) little-endian
        raw_byte(6),
        raw_byte(4),
        raw_byte(2),
        raw_byte(0),
        // data2 (bytes 9..13) little-endian
        raw_byte(11),
        raw_byte(9),
        // data3 (bytes 14..18) little-endian
        raw_byte(16),
        raw_byte(14),
        // data4 (bytes 19..23 and 24..36) big-endian
        raw_byte(19),
        raw_byte(21),
        raw_byte(24),
        raw_byte(26),
        raw_byte(28),
        raw_byte(30),
        raw_byte(32),
        raw_byte(34),
    ])
}

/// Format a UEFI GPT mixed-endian 16-byte GUID into canonical lowercase RFC 4122 UUID text.
pub fn gpt_bytes_to_guid_str(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Partition / volume type accepted by `Type=` in `repart.d/*.conf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepartPartitionType {
    Esp,
    Root,
    Usr,
    Var,
    Home,
    Swap,
    LinuxGeneric,
}

impl RepartPartitionType {
    pub const ALL: &'static [Self] = &[
        Self::Esp,
        Self::Root,
        Self::Usr,
        Self::Var,
        Self::Home,
        Self::Swap,
        Self::LinuxGeneric,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Esp => "esp",
            Self::Root => "root",
            Self::Usr => "usr",
            Self::Var => "var",
            Self::Home => "home",
            Self::Swap => "swap",
            Self::LinuxGeneric => "linux-generic",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "esp" => Some(Self::Esp),
            "root" => Some(Self::Root),
            "usr" => Some(Self::Usr),
            "var" => Some(Self::Var),
            "home" => Some(Self::Home),
            "swap" => Some(Self::Swap),
            "linux-generic" => Some(Self::LinuxGeneric),
            _ => None,
        }
    }

    /// Map this partition type to the `os-cowfs` DPS [`VolumeRole`], if applicable.
    pub const fn volume_role(self) -> Option<VolumeRole> {
        match self {
            Self::Esp => Some(VolumeRole::Esp),
            Self::Root => Some(VolumeRole::Root),
            Self::Usr => Some(VolumeRole::Usr),
            Self::Var => Some(VolumeRole::Var),
            Self::Home => Some(VolumeRole::Home),
            Self::Swap | Self::LinuxGeneric => None,
        }
    }

    /// Canonical lowercase RFC 4122 Discoverable Partitions Specification Type GUID.
    pub const fn dps_type_guid(self) -> &'static str {
        match self {
            Self::Esp => DPS_GUID_ESP,
            Self::Root => DPS_GUID_ROOT,
            Self::Usr => DPS_GUID_USR,
            Self::Var => DPS_GUID_VAR,
            Self::Home => DPS_GUID_HOME,
            Self::Swap => DPS_GUID_SWAP,
            Self::LinuxGeneric => DPS_GUID_LINUX_GENERIC,
        }
    }

    /// UEFI GPT mixed-endian 16-byte DPS Type GUID.
    pub fn dps_type_guid_bytes(self) -> [u8; 16] {
        parse_guid_to_gpt_bytes(self.dps_type_guid()).expect("constant DPS GUID is valid")
    }

    /// Reverse-lookup a [`RepartPartitionType`] from a canonical lowercase DPS Type GUID string.
    pub fn from_dps_type_guid(guid: &str) -> Option<Self> {
        match guid {
            DPS_GUID_ESP => Some(Self::Esp),
            DPS_GUID_ROOT => Some(Self::Root),
            DPS_GUID_USR => Some(Self::Usr),
            DPS_GUID_VAR => Some(Self::Var),
            DPS_GUID_HOME => Some(Self::Home),
            DPS_GUID_SWAP => Some(Self::Swap),
            DPS_GUID_LINUX_GENERIC => Some(Self::LinuxGeneric),
            _ => None,
        }
    }

    /// Reverse-lookup a [`RepartPartitionType`] from a UEFI GPT mixed-endian 16-byte Type GUID.
    pub fn from_dps_type_guid_bytes(bytes: &[u8; 16]) -> Option<Self> {
        Self::from_dps_type_guid(&gpt_bytes_to_guid_str(bytes))
    }
}

impl fmt::Display for RepartPartitionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Encryption policy accepted by `Encrypt=` in `repart.d/*.conf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepartEncryptMode {
    #[default]
    Off,
    KeyFile,
    Pqc,
    Tpm2,
}

impl RepartEncryptMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::KeyFile => "key-file",
            Self::Pqc => "pqc",
            Self::Tpm2 => "tpm2",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "off" | "no" | "false" | "0" => Some(Self::Off),
            "key-file" => Some(Self::KeyFile),
            "pqc" => Some(Self::Pqc),
            "tpm2" => Some(Self::Tpm2),
            s if s.starts_with("tpm2+") => Some(Self::Tpm2),
            _ => None,
        }
    }

    /// Validate static encryption mode support.
    ///
    /// As of Phase 6 (#137), [`Self::Tpm2`] is statically valid; runtime `/dev/tpm-ctl` probing
    /// decides hardware availability via [`Self::ensure_supported_with_tpm2`].
    pub fn ensure_supported(self) -> Result<(), Error> {
        match self {
            Self::Off | Self::KeyFile | Self::Pqc | Self::Tpm2 => Ok(()),
        }
    }

    /// Enforce runtime encryption support given whether `/dev/tpm-ctl` reports an active TPM2.
    ///
    /// Rejects [`Self::Tpm2`] with [`Errno::EOPNOTSUPP`] and [`TPM2_UNSUPPORTED_DIAGNOSTIC`]
    /// whenever `has_tpm2` is `false`.
    pub fn ensure_supported_with_tpm2(self, has_tpm2: bool) -> Result<(), Error> {
        match self {
            Self::Tpm2 if !has_tpm2 => Err(Error::because(
                Errno::EOPNOTSUPP,
                TPM2_UNSUPPORTED_DIAGNOSTIC,
            )),
            Self::Off | Self::KeyFile | Self::Pqc | Self::Tpm2 => Ok(()),
        }
    }
}

impl fmt::Display for RepartEncryptMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validate static encryption mode support (Phase 6 accepts [`RepartEncryptMode::Tpm2`];
/// runtime `/dev/tpm-ctl` availability is gated by [`check_repart_encrypt_supported_with_tpm2`]).
pub fn check_repart_encrypt_supported(mode: RepartEncryptMode) -> Result<(), Error> {
    mode.ensure_supported()
}

/// Enforce runtime encryption mode support based on the `/dev/tpm-ctl` `has_tpm2` probe.
pub fn check_repart_encrypt_supported_with_tpm2(
    mode: RepartEncryptMode,
    has_tpm2: bool,
) -> Result<(), Error> {
    mode.ensure_supported_with_tpm2(has_tpm2)
}

/// Filesystem format accepted by `Format=` in `repart.d/*.conf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepartFormat {
    #[default]
    Cowfs,
    Raw,
}

impl RepartFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cowfs => "cowfs",
            Self::Raw => "raw",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "cowfs" => Some(Self::Cowfs),
            "raw" | "empty" | "swap" => Some(Self::Raw),
            _ => None,
        }
    }
}

impl fmt::Display for RepartFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed `CopyFiles=SRC[:DEST]` directive copied into a newly provisioned partition/volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartCopyFiles {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl RepartCopyFiles {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (src, dst) = match trimmed.split_once(':') {
            Some((s, d)) => {
                if d.contains(':') {
                    return Err(format!("invalid CopyFiles directive '{trimmed}' (extra ':')"));
                }
                (s, Some(d.to_string()))
            }
            None => (trimmed, None),
        };
        let entry = Self {
            source: src.to_string(),
            target: dst,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_repart_abs_path(&self.source) {
            return Err(format!("invalid CopyFiles source path '{}'", self.source));
        }
        if let Some(ref dst) = self.target
            && !valid_repart_abs_path(dst)
        {
            return Err(format!("invalid CopyFiles target path '{dst}'"));
        }
        Ok(())
    }
}

/// Declarative partition/volume definition parsed from `/usr/lib/repart.d/*.conf`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub partition_type: RepartPartitionType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub format: RepartFormat,
    #[serde(default)]
    pub encrypt: RepartEncryptMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_min_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_max_bytes: Option<u64>,
    #[serde(default = "default_repart_weight")]
    pub weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_min_bytes: Option<u64>,
    #[serde(default = "default_true")]
    pub grow_file_system: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copy_files: Vec<RepartCopyFiles>,
    #[serde(default)]
    pub factory_reset: bool,
}

impl RepartDefinition {
    /// Validate structural invariants of this definition (ranges, label, UUID, CopyFiles).
    ///
    /// [`RepartEncryptMode::Tpm2`] is structurally valid; callers executing provisioning probe
    /// `/dev/tpm-ctl` at runtime and enforce availability via [`Self::ensure_supported_with_tpm2`].
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref name) = self.filename
            && (!name.ends_with(".conf")
                || name.len() <= 5
                || name.len() > 128
                || name.contains(['/', '\\', '\0'])
                || name.starts_with('.')
                || name.chars().any(char::is_control))
        {
            return Err(format!("invalid repart filename '{name}'"));
        }
        if let Some(ref label) = self.label
            && !valid_repart_label(label)
        {
            return Err(format!("invalid repart Label '{label}'"));
        }
        if let Some(ref uuid) = self.uuid
            && !valid_repart_uuid(uuid)
        {
            return Err(format!(
                "invalid repart UUID '{uuid}' (expected canonical lowercase RFC 4122)"
            ));
        }
        if self.weight > MAX_REPART_WEIGHT {
            return Err(format!(
                "repart Weight={} exceeds maximum {MAX_REPART_WEIGHT}",
                self.weight
            ));
        }
        if let (Some(min), Some(max)) = (self.size_min_bytes, self.size_max_bytes)
            && min > max
        {
            return Err(format!(
                "repart SizeMinBytes ({min}) exceeds SizeMaxBytes ({max})"
            ));
        }
        if self.copy_files.len() > MAX_REPART_COPY_FILES {
            return Err(format!(
                "repart CopyFiles exceeds maximum of {MAX_REPART_COPY_FILES}"
            ));
        }
        for cf in &self.copy_files {
            cf.validate()?;
        }
        if self.partition_type == RepartPartitionType::Swap && self.format == RepartFormat::Cowfs {
            return Err("repart Type=swap cannot use Format=cowfs (use Format=raw)".into());
        }
        Ok(())
    }

    /// Validate static support policy (`Encrypt=tpm2` is statically accepted in Phase 6).
    pub fn ensure_supported(&self) -> Result<(), Error> {
        self.encrypt.ensure_supported()
    }

    /// Enforce runtime support policy given whether `/dev/tpm-ctl` reports `has_tpm2`.
    pub fn ensure_supported_with_tpm2(&self, has_tpm2: bool) -> Result<(), Error> {
        self.encrypt.ensure_supported_with_tpm2(has_tpm2)
    }
}

/// Parse a `SizeMinBytes=` / `SizeMaxBytes=` / `PaddingMinBytes=` byte size with optional IEC
/// suffix (`K`/`Ki`/`KB`/`KiB`, `M`/`Mi`/`MB`/`MiB`, `G`/`Gi`/`GB`/`GiB`, `T`/`Ti`/`TB`/`TiB`).
pub fn parse_repart_bytes(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty byte size".into());
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (digits, suffix) = trimmed.split_at(split_idx);
    if digits.is_empty() {
        return Err(format!("invalid byte size '{trimmed}'"));
    }
    let base: u64 = digits
        .parse()
        .map_err(|_| format!("byte size integer overflow in '{trimmed}'"))?;
    let mult: u64 = match suffix.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KI" | "KB" | "KIB" => 1024,
        "M" | "MI" | "MB" | "MIB" => 1024u64 * 1024,
        "G" | "GI" | "GB" | "GIB" => 1024u64 * 1024 * 1024,
        "T" | "TI" | "TB" | "TIB" => 1024u64 * 1024 * 1024 * 1024,
        other => return Err(format!("unsupported byte size suffix '{other}' in '{trimmed}'")),
    };
    base.checked_mul(mult)
        .ok_or_else(|| format!("byte size overflow in '{trimmed}'"))
}

/// Round `bytes` up to a 4096-byte sector boundary (`0` stays `0`).
pub fn align_up_sector(bytes: u64) -> Result<u64, String> {
    let rem = bytes % REPART_SECTOR_BYTES;
    if rem == 0 {
        Ok(bytes)
    } else {
        bytes
            .checked_add(REPART_SECTOR_BYTES - rem)
            .ok_or_else(|| format!("sector alignment overflow for {bytes}"))
    }
}

fn parse_repart_bool(key: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean '{other}' for {key}= (expected yes|no|true|false|1|0)"
        )),
    }
}

/// Returns `true` if a `.conf` override file masks a lower-precedence definition (empty or
/// comments/whitespace only).
pub fn is_repart_masked(text: &str) -> bool {
    text.lines().all(|line| {
        let t = line.trim();
        t.is_empty() || t.starts_with('#') || t.starts_with(';')
    })
}

/// Strictly parse a single declarative `repart.d/*.conf` file (`[Partition]` INI section).
///
/// Rejects unknown sections, keys outside `[Partition]`, unknown keys, missing `Type=`,
/// malformed sizes/UUIDs/booleans, and `SizeMinBytes > SizeMaxBytes`.
pub fn parse_repart_conf(filename: Option<&str>, text: &str) -> Result<RepartDefinition, String> {
    if text.len() > MAX_REPART_CONF_BYTES {
        return Err(format!(
            "repart definition exceeds maximum length of {MAX_REPART_CONF_BYTES} bytes"
        ));
    }
    if text.contains('\0') {
        return Err("repart definition contains NUL byte".into());
    }

    let mut in_partition = false;
    let mut saw_partition = false;
    let mut partition_type: Option<RepartPartitionType> = None;
    let mut label: Option<String> = None;
    let mut uuid: Option<String> = None;
    let mut priority: i32 = 0;
    let mut format: Option<RepartFormat> = None;
    let mut encrypt = RepartEncryptMode::Off;
    let mut size_min_bytes: Option<u64> = None;
    let mut size_max_bytes: Option<u64> = None;
    let mut weight: u32 = DEFAULT_REPART_WEIGHT;
    let mut padding_min_bytes: Option<u64> = None;
    let mut grow_file_system = true;
    let mut copy_files: Vec<RepartCopyFiles> = Vec::new();
    let mut factory_reset = false;

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1];
            if section != "Partition" {
                return Err(format!(
                    "line {line_no}: unsupported section '[{section}]' (only [Partition] is allowed)"
                ));
            }
            in_partition = true;
            saw_partition = true;
            continue;
        }
        if !in_partition {
            return Err(format!(
                "line {line_no}: directive outside [Partition] section"
            ));
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "line {line_no}: malformed assignment (expected Key=Value)"
            ));
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Type" => {
                let pt = RepartPartitionType::parse(val).ok_or_else(|| {
                    format!(
                        "line {line_no}: unsupported Type='{val}' (expected esp|root|usr|var|home|swap|linux-generic)"
                    )
                })?;
                partition_type = Some(pt);
            }
            "Label" => {
                if val.is_empty() {
                    label = None;
                } else {
                    label = Some(val.to_string());
                }
            }
            "UUID" => {
                if val.is_empty() {
                    uuid = None;
                } else {
                    let lower = val.to_ascii_lowercase();
                    if !valid_repart_uuid(&lower) {
                        return Err(format!("line {line_no}: invalid UUID='{val}'"));
                    }
                    uuid = Some(lower);
                }
            }
            "Priority" => {
                priority = val
                    .parse::<i32>()
                    .map_err(|_| format!("line {line_no}: invalid Priority='{val}'"))?;
            }
            "Format" => {
                let fmt = RepartFormat::parse(val).ok_or_else(|| {
                    format!("line {line_no}: unsupported Format='{val}' (expected cowfs|raw)")
                })?;
                format = Some(fmt);
            }
            "Encrypt" => {
                encrypt = RepartEncryptMode::parse(val).ok_or_else(|| {
                    format!(
                        "line {line_no}: unsupported Encrypt='{val}' (expected off|key-file|pqc|tpm2)"
                    )
                })?;
            }
            "SizeMinBytes" => {
                size_min_bytes = Some(
                    parse_repart_bytes(val)
                        .map_err(|e| format!("line {line_no}: SizeMinBytes: {e}"))?,
                );
            }
            "SizeMaxBytes" => {
                size_max_bytes = Some(
                    parse_repart_bytes(val)
                        .map_err(|e| format!("line {line_no}: SizeMaxBytes: {e}"))?,
                );
            }
            "Weight" => {
                weight = val
                    .parse::<u32>()
                    .map_err(|_| format!("line {line_no}: invalid Weight='{val}'"))?;
            }
            "PaddingMinBytes" => {
                padding_min_bytes = Some(
                    parse_repart_bytes(val)
                        .map_err(|e| format!("line {line_no}: PaddingMinBytes: {e}"))?,
                );
            }
            "GrowFileSystem" => {
                grow_file_system = parse_repart_bool("GrowFileSystem", val)
                    .map_err(|e| format!("line {line_no}: {e}"))?;
            }
            "CopyFiles" => {
                if val.is_empty() {
                    copy_files.clear();
                } else {
                    if copy_files.len() >= MAX_REPART_COPY_FILES {
                        return Err(format!(
                            "line {line_no}: CopyFiles exceeds maximum of {MAX_REPART_COPY_FILES}"
                        ));
                    }
                    copy_files.push(
                        RepartCopyFiles::parse(val)
                            .map_err(|e| format!("line {line_no}: {e}"))?,
                    );
                }
            }
            "FactoryReset" => {
                factory_reset = parse_repart_bool("FactoryReset", val)
                    .map_err(|e| format!("line {line_no}: {e}"))?;
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown key '{other}' in [Partition]"
                ));
            }
        }
    }

    if !saw_partition {
        return Err("repart definition missing required [Partition] section".into());
    }
    let partition_type =
        partition_type.ok_or_else(|| "repart definition missing required Type= key".to_string())?;
    let format = format.unwrap_or(match partition_type {
        RepartPartitionType::Swap => RepartFormat::Raw,
        _ => RepartFormat::Cowfs,
    });

    let def = RepartDefinition {
        filename: filename.map(str::to_string),
        partition_type,
        label,
        uuid,
        priority,
        format,
        encrypt,
        size_min_bytes,
        size_max_bytes,
        weight,
        padding_min_bytes,
        grow_file_system,
        copy_files,
        factory_reset,
    };
    def.validate()?;
    Ok(def)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dps_type_guids_roundtrip_mixed_endian_and_roles() {
        for pt in RepartPartitionType::ALL {
            let guid = pt.dps_type_guid();
            assert!(valid_repart_uuid(guid), "{pt:?} guid {guid}");
            let bytes = pt.dps_type_guid_bytes();
            assert_eq!(gpt_bytes_to_guid_str(&bytes), guid);
            assert_eq!(RepartPartitionType::from_dps_type_guid(guid), Some(*pt));
            assert_eq!(
                RepartPartitionType::from_dps_type_guid_bytes(&bytes),
                Some(*pt)
            );
            assert_eq!(RepartPartitionType::parse(pt.as_str()), Some(*pt));
        }

        // Verify exact UEFA mixed-endian byte layout for ESP GUID c12a7328-f81f-11d2-ba4b-00a0c93ec93b.
        assert_eq!(
            RepartPartitionType::Esp.dps_type_guid_bytes(),
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9,
                0x3e, 0xc9, 0x3b,
            ]
        );
        assert_eq!(RepartPartitionType::Esp.volume_role(), Some(VolumeRole::Esp));
        assert_eq!(RepartPartitionType::Root.volume_role(), Some(VolumeRole::Root));
        assert_eq!(RepartPartitionType::Usr.volume_role(), Some(VolumeRole::Usr));
        assert_eq!(RepartPartitionType::Var.volume_role(), Some(VolumeRole::Var));
        assert_eq!(RepartPartitionType::Home.volume_role(), Some(VolumeRole::Home));
        assert_eq!(RepartPartitionType::Swap.volume_role(), None);
        assert_eq!(RepartPartitionType::LinuxGeneric.volume_role(), None);
    }

    #[test]
    fn parse_valid_repart_conf_and_all_fields() {
        let conf = r#"
# Persistent encrypted /var volume
[Partition]
Type=var
Label=os-var
UUID=550E8400-E29B-41D4-A716-446655440000
Priority=10
Format=cowfs
Encrypt=pqc
SizeMinBytes=64M
SizeMaxBytes=2G
Weight=2500
PaddingMinBytes=4K
GrowFileSystem=yes
CopyFiles=/usr/share/factory/var:/
CopyFiles=/etc/skel:/skel
FactoryReset=yes
"#;
        let def = parse_repart_conf(Some("20-var.conf"), conf).unwrap();
        assert_eq!(def.filename.as_deref(), Some("20-var.conf"));
        assert_eq!(def.partition_type, RepartPartitionType::Var);
        assert_eq!(def.label.as_deref(), Some("os-var"));
        assert_eq!(
            def.uuid.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(def.priority, 10);
        assert_eq!(def.format, RepartFormat::Cowfs);
        assert_eq!(def.encrypt, RepartEncryptMode::Pqc);
        assert_eq!(def.size_min_bytes, Some(64 * 1024 * 1024));
        assert_eq!(def.size_max_bytes, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(def.weight, 2500);
        assert_eq!(def.padding_min_bytes, Some(4096));
        assert!(def.grow_file_system);
        assert!(def.factory_reset);
        assert_eq!(
            def.copy_files,
            vec![
                RepartCopyFiles {
                    source: "/usr/share/factory/var".into(),
                    target: Some("/".into()),
                },
                RepartCopyFiles {
                    source: "/etc/skel".into(),
                    target: Some("/skel".into()),
                },
            ]
        );
        def.ensure_supported().unwrap();

        // JSON roundtrip & deny_unknown_fields.
        let val = serde_json::to_value(&def).unwrap();
        assert_eq!(
            serde_json::from_value::<RepartDefinition>(val.clone()).unwrap(),
            def
        );
        let mut extra = val;
        extra["bogus"] = serde_json::json!(1);
        assert!(serde_json::from_value::<RepartDefinition>(extra).is_err());
    }

    #[test]
    fn tpm2_encrypt_mode_passes_static_validation_and_gates_on_runtime_tpm2() {
        for raw_enc in ["tpm2", "tpm2+key-file", "TPM2"] {
            let conf = format!("[Partition]\nType=var\nEncrypt={raw_enc}\n");
            let def = parse_repart_conf(Some("30-tpm.conf"), &conf).unwrap();
            assert_eq!(def.encrypt, RepartEncryptMode::Tpm2);

            // Phase 6 removes unconditional static Phase-5 rejection of Encrypt=tpm2.
            def.validate().unwrap();
            def.ensure_supported().unwrap();
            check_repart_encrypt_supported(RepartEncryptMode::Tpm2).unwrap();

            // Runtime probe determines hardware availability.
            def.ensure_supported_with_tpm2(true).unwrap();
            check_repart_encrypt_supported_with_tpm2(RepartEncryptMode::Tpm2, true).unwrap();

            let err = def.ensure_supported_with_tpm2(false).unwrap_err();
            assert_eq!(err.errno, Errno::EOPNOTSUPP);
            assert_eq!(err.detail.as_deref(), Some(TPM2_UNSUPPORTED_DIAGNOSTIC));
            assert_eq!(
                check_repart_encrypt_supported_with_tpm2(RepartEncryptMode::Tpm2, false),
                Err(err)
            );
        }
        for mode in [
            RepartEncryptMode::Off,
            RepartEncryptMode::KeyFile,
            RepartEncryptMode::Pqc,
        ] {
            assert!(check_repart_encrypt_supported(mode).is_ok());
            assert!(check_repart_encrypt_supported_with_tpm2(mode, false).is_ok());
            assert!(check_repart_encrypt_supported_with_tpm2(mode, true).is_ok());
        }
    }

    #[test]
    fn parser_rejects_unknown_keys_sections_invalid_sizes_and_bad_swap_format() {
        assert!(parse_repart_conf(None, "").is_err());
        assert!(is_repart_masked("# masked\n; comment\n   \n"));
        assert!(!is_repart_masked("[Partition]\nType=var\n"));
        assert!(parse_repart_conf(None, "Type=var\n").is_err());
        assert!(parse_repart_conf(None, "[Other]\nType=var\n").is_err());
        assert!(parse_repart_conf(None, "[Partition]\nLabel=no-type\n").is_err());
        assert!(parse_repart_conf(None, "[Partition]\nType=var\nUnknownKey=1\n").is_err());
        assert!(
            parse_repart_conf(None, "[Partition]\nType=var\nSizeMinBytes=100M\nSizeMaxBytes=50M\n")
                .is_err()
        );
        assert!(
            parse_repart_conf(None, "[Partition]\nType=var\nCopyFiles=../escape\n").is_err()
        );
        assert!(parse_repart_conf(None, "[Partition]\nType=swap\nFormat=cowfs\n").is_err());

        // Type=swap defaults Format= to Raw cleanly.
        let swap = parse_repart_conf(None, "[Partition]\nType=swap\nSizeMinBytes=128MiB\n").unwrap();
        assert_eq!(swap.format, RepartFormat::Raw);
        assert_eq!(swap.size_min_bytes, Some(128 * 1024 * 1024));
        assert_eq!(align_up_sector(4097).unwrap(), 8192);
        assert_eq!(align_up_sector(4096).unwrap(), 4096);
        assert_eq!(COWFS_IOC_REPART_LIST, 0x5457_0701);
        assert_eq!(COWFS_IOC_REPART_GROW, 0x5457_0702);
    }
}
