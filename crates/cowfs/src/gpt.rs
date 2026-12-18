#![forbid(unsafe_code)]

//! Pure-Rust UEFI GUID Partition Table (GPT) implementation and bounded partition slice backing
//! for Phase 5 (`#136`) declarative `systemd-repart` and raw `os-native` block images.
//!
//! Layout on disk (512-byte logical sectors):
//! - LBA `0`: Protective MBR (`0xEE` partition spanning disk, `0x55AA` signature)
//! - LBA `1`: Primary GPT Header (`"EFI PART"`, revision `1.0`, 92 bytes, IEEE CRC32)
//! - LBA `2..=33`: Primary 128-entry Partition Entry Array (`16_384` bytes, IEEE CRC32)
//! - LBA `34..=last_usable_lba`: Usable partition area (partitions 1 MiB / `2048`-LBA aligned)
//! - LBA `(total_lbas - 33)..=(total_lbas - 2)`: Backup 128-entry Partition Entry Array
//! - LBA `total_lbas - 1`: Backup GPT Header

use crate::block_store::BlockBacking;
use abi::Errno;
use cowtree::sha384;
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::str::FromStr;
use vfs::{BoxFuture, Result};

/// Standard UEFI GPT logical block (sector) size in bytes (`512` B).
pub const GPT_SECTOR_SIZE: u64 = 512;
/// Standard 1 MiB partition alignment in 512-byte LBAs (`2048` LBAs = `1_048_576` B).
pub const GPT_ALIGN_LBAS: u64 = 2048;
/// Standard 1 MiB partition alignment in bytes (`1_048_576` B).
pub const GPT_ALIGN_BYTES: u64 = GPT_ALIGN_LBAS * GPT_SECTOR_SIZE;
/// 4 KiB filesystem/block-store sector granularity in 512-byte LBAs (`8` LBAs = `4096` B).
pub const GPT_BLOCK_ALIGN_LBAS: u64 = 8;

/// UEFI GPT header signature (`"EFI PART"`).
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";
/// UEFI GPT header revision 1.0 (`0x0001_0000`).
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;
/// Standard UEFI GPT header size (`92` bytes).
pub const GPT_HEADER_SIZE: u32 = 92;
/// Standard number of partition entries (`128`).
pub const GPT_ENTRY_COUNT: u32 = 128;
/// Standard partition entry size (`128` bytes).
pub const GPT_ENTRY_SIZE: u32 = 128;
/// Number of 512-byte LBAs occupied by the 128-entry partition array (`16_384 / 512 = 32`).
pub const GPT_ENTRY_ARRAY_LBAS: u64 =
    (GPT_ENTRY_COUNT as u64 * GPT_ENTRY_SIZE as u64) / GPT_SECTOR_SIZE;
/// First usable LBA immediately following MBR (LBA 0), Primary Header (LBA 1), and Primary Array
/// (LBAs 2..=33).
pub const GPT_FIRST_USABLE_LBA: u64 = 2 + GPT_ENTRY_ARRAY_LBAS;
/// Minimum total disk size in LBAs (`34` primary + `1` usable + `33` backup = `68` LBAs).
pub const GPT_MIN_DISK_LBAS: u64 = GPT_FIRST_USABLE_LBA + 1 + GPT_ENTRY_ARRAY_LBAS + 1;
/// Maximum UTF-16LE code units in a GPT partition name (`72 / 2 = 36`).
pub const GPT_NAME_MAX_UTF16_UNITS: usize = 36;

/// GPT partition attribute bit 59: factory-resettable partition (`systemd-repart` `FactoryReset=yes`).
pub const GPT_ATTR_FACTORY_RESET: u64 = 1u64 << 59;
/// GPT partition attribute bit 60: read-only partition (UAPI DPS).
pub const GPT_ATTR_READ_ONLY: u64 = 1u64 << 60;
/// GPT partition attribute bit 63: do not auto-mount (UAPI DPS).
pub const GPT_ATTR_NO_AUTO: u64 = 1u64 << 63;

/// EFI System Partition (ESP): `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`.
pub const GPT_TYPE_ESP: GptGuid = GptGuid([
    0xc1, 0x2a, 0x73, 0x28, 0xf8, 0x1f, 0x11, 0xd2, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
]);
/// UAPI DPS Root Partition (`x86-64`): `4f68bce3-e8cd-4db1-96e7-fbcaf984b709`.
pub const GPT_TYPE_ROOT: GptGuid = GptGuid([
    0x4f, 0x68, 0xbc, 0xe3, 0xe8, 0xcd, 0x4d, 0xb1, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84, 0xb7, 0x09,
]);
/// UAPI DPS Root Partition (`arm64`): `b921b045-1df0-41c3-af44-4c6f280d3fae`.
pub const GPT_TYPE_ROOT_ARM64: GptGuid = GptGuid([
    0xb9, 0x21, 0xb0, 0x45, 0x1d, 0xf0, 0x41, 0xc3, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d, 0x3f, 0xae,
]);
/// UAPI DPS `/usr` Partition (`x86-64`): `8484680c-9521-48c6-9c11-b0720656f69e`.
pub const GPT_TYPE_USR: GptGuid = GptGuid([
    0x84, 0x84, 0x68, 0x0c, 0x95, 0x21, 0x48, 0xc6, 0x9c, 0x11, 0xb0, 0x72, 0x06, 0x56, 0xf6, 0x9e,
]);
/// UAPI DPS `/usr` Partition (`arm64`): `b0e01050-ee5f-4390-949a-9101b17104e9`.
pub const GPT_TYPE_USR_ARM64: GptGuid = GptGuid([
    0xb0, 0xe0, 0x10, 0x50, 0xee, 0x5f, 0x43, 0x90, 0x94, 0x9a, 0x91, 0x01, 0xb1, 0x71, 0x04, 0xe9,
]);
/// UAPI DPS `/var` Partition: `4d21b016-b534-45c2-a9fb-5c16e091fd2d`.
pub const GPT_TYPE_VAR: GptGuid = GptGuid([
    0x4d, 0x21, 0xb0, 0x16, 0xb5, 0x34, 0x45, 0xc2, 0xa9, 0xfb, 0x5c, 0x16, 0xe0, 0x91, 0xfd, 0x2d,
]);
/// UAPI DPS `/home` Partition: `933ac7e1-2eb4-4f13-b844-0e14e2aef915`.
pub const GPT_TYPE_HOME: GptGuid = GptGuid([
    0x93, 0x3a, 0xc7, 0xe1, 0x2e, 0xb4, 0x4f, 0x13, 0xb8, 0x44, 0x0e, 0x14, 0xe2, 0xae, 0xf9, 0x15,
]);
/// Linux Swap Partition: `0657fd6d-a4ab-43c4-84e5-0933c84b4f4f`.
pub const GPT_TYPE_SWAP: GptGuid = GptGuid([
    0x06, 0x57, 0xfd, 0x6d, 0xa4, 0xab, 0x43, 0xc4, 0x84, 0xe5, 0x09, 0x33, 0xc8, 0x4b, 0x4f, 0x4f,
]);
/// Linux Generic Filesystem Data Partition: `0fc63daf-8483-4772-8e79-3d69d8477de4`.
pub const GPT_TYPE_LINUX_GENERIC: GptGuid = GptGuid([
    0x0f, 0xc6, 0x3d, 0xaf, 0x84, 0x83, 0x47, 0x72, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
]);
/// Linux LUKS Partition: `ca7d7ccb-63ed-4c53-861c-1742536059cc`.
pub const GPT_TYPE_LUKS: GptGuid = GptGuid([
    0xca, 0x7d, 0x7c, 0xcb, 0x63, 0xed, 0x4c, 0x53, 0x86, 0x1c, 0x17, 0x42, 0x53, 0x60, 0x59, 0xcc,
]);
/// OS CowFS Boot/ESP Partition (`os-esp-boot-v1`, distinct from standard FAT32 UEFI ESP):
/// `2f58e2a4-8c3b-4d7f-a9c1-6e8b3a5f2d10`.
pub const GPT_TYPE_OS_ESP: GptGuid = GptGuid([
    0x2f, 0x58, 0xe2, 0xa4, 0x8c, 0x3b, 0x4d, 0x7f, 0xa9, 0xc1, 0x6e, 0x8b, 0x3a, 0x5f, 0x2d, 0x10,
]);

/// Compute IEEE 802.3 CRC-32 (used by UEFI GPT headers and partition arrays).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// RFC 4122 / UEFI GPT GUID stored in canonical big-endian RFC 4122 byte order, with explicit
/// UEFI mixed-endian serialization (`to_efi_bytes` / `from_efi_bytes`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GptGuid(pub [u8; 16]);

impl GptGuid {
    /// All-zero GUID (unused GPT partition slot sentinel).
    pub const ZERO: Self = Self([0u8; 16]);

    /// Construct from canonical big-endian RFC 4122 bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow canonical big-endian RFC 4122 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Decode from UEFI GPT on-disk mixed-endian 16-byte layout (LE `u32`, LE `u16`, LE `u16`,
    /// BE `u16`, BE `[u8; 6]`).
    pub const fn from_efi_bytes(efi: [u8; 16]) -> Self {
        Self([
            efi[3], efi[2], efi[1], efi[0], efi[5], efi[4], efi[7], efi[6], efi[8], efi[9],
            efi[10], efi[11], efi[12], efi[13], efi[14], efi[15],
        ])
    }

    /// Encode to UEFI GPT on-disk mixed-endian 16-byte layout.
    pub const fn to_efi_bytes(&self) -> [u8; 16] {
        let b = self.0;
        [
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ]
    }

    /// Returns `true` if all 16 bytes are zero.
    pub const fn is_zero(&self) -> bool {
        let b = self.0;
        (b[0]
            | b[1]
            | b[2]
            | b[3]
            | b[4]
            | b[5]
            | b[6]
            | b[7]
            | b[8]
            | b[9]
            | b[10]
            | b[11]
            | b[12]
            | b[13]
            | b[14]
            | b[15])
            == 0
    }

    /// Parse a canonical dashed UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, ASCII hex).
    pub fn parse(raw: &str) -> Result<Self> {
        let bytes = raw.as_bytes();
        if bytes.len() != 36
            || bytes[8] != b'-'
            || bytes[13] != b'-'
            || bytes[18] != b'-'
            || bytes[23] != b'-'
        {
            return Err(Errno::EINVAL);
        }
        let mut out = [0u8; 16];
        let mut oi = 0usize;
        let mut i = 0usize;
        while i < 36 {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                i += 1;
                continue;
            }
            let hi = hex_nibble(bytes[i]).ok_or(Errno::EINVAL)?;
            let lo = hex_nibble(bytes[i + 1]).ok_or(Errno::EINVAL)?;
            out[oi] = (hi << 4) | lo;
            oi += 1;
            i += 2;
        }
        Ok(Self(out))
    }

    /// Format as canonical lowercase RFC 4122 UUID string (`8-4-4-4-12`).
    pub fn to_uuid_string(&self) -> String {
        let b = self.0;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }

    /// Map a Discoverable Partitions Specification (DPS) or Arch fdisk short name to its Type GUID.
    pub fn for_dps_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "esp" | "efi" | "uefi" => Some(GPT_TYPE_ESP),
            "os-esp" | "cowfs-esp" => Some(GPT_TYPE_OS_ESP),
            "root" | "root-x86-64" => Some(GPT_TYPE_ROOT),
            "root-arm64" => Some(GPT_TYPE_ROOT_ARM64),
            "usr" | "usr-x86-64" => Some(GPT_TYPE_USR),
            "usr-arm64" => Some(GPT_TYPE_USR_ARM64),
            "var" => Some(GPT_TYPE_VAR),
            "home" => Some(GPT_TYPE_HOME),
            "swap" => Some(GPT_TYPE_SWAP),
            "linux" | "linux-generic" | "filesystem" => Some(GPT_TYPE_LINUX_GENERIC),
            "luks" | "crypto_luks" | "crypt" => Some(GPT_TYPE_LUKS),
            _ => None,
        }
    }

    /// Return the canonical DPS short name for known DPS Type GUIDs.
    pub const fn dps_name(&self) -> Option<&'static str> {
        match self.0 {
            x if bytes_eq16(x, GPT_TYPE_ESP.0) => Some("esp"),
            x if bytes_eq16(x, GPT_TYPE_OS_ESP.0) => Some("os-esp"),
            x if bytes_eq16(x, GPT_TYPE_ROOT.0) || bytes_eq16(x, GPT_TYPE_ROOT_ARM64.0) => {
                Some("root")
            }
            x if bytes_eq16(x, GPT_TYPE_USR.0) || bytes_eq16(x, GPT_TYPE_USR_ARM64.0) => {
                Some("usr")
            }
            x if bytes_eq16(x, GPT_TYPE_VAR.0) => Some("var"),
            x if bytes_eq16(x, GPT_TYPE_HOME.0) => Some("home"),
            x if bytes_eq16(x, GPT_TYPE_SWAP.0) => Some("swap"),
            x if bytes_eq16(x, GPT_TYPE_LINUX_GENERIC.0) => Some("linux-generic"),
            x if bytes_eq16(x, GPT_TYPE_LUKS.0) => Some("luks"),
            _ => None,
        }
    }

    /// Human-readable partition type name matching Linux `fdisk`/`cfdisk` tables.
    pub const fn display_type_name(&self) -> &'static str {
        match self.0 {
            x if bytes_eq16(x, GPT_TYPE_ESP.0) => "EFI System",
            x if bytes_eq16(x, GPT_TYPE_OS_ESP.0) => "OS CowFS ESP",
            x if bytes_eq16(x, GPT_TYPE_ROOT.0) => "Linux root (x86-64)",
            x if bytes_eq16(x, GPT_TYPE_ROOT_ARM64.0) => "Linux root (ARM-64)",
            x if bytes_eq16(x, GPT_TYPE_USR.0) => "Linux /usr (x86-64)",
            x if bytes_eq16(x, GPT_TYPE_USR_ARM64.0) => "Linux /usr (ARM-64)",
            x if bytes_eq16(x, GPT_TYPE_VAR.0) => "Linux /var",
            x if bytes_eq16(x, GPT_TYPE_HOME.0) => "Linux home",
            x if bytes_eq16(x, GPT_TYPE_SWAP.0) => "Linux swap",
            x if bytes_eq16(x, GPT_TYPE_LINUX_GENERIC.0) => "Linux filesystem",
            x if bytes_eq16(x, GPT_TYPE_LUKS.0) => "Linux LUKS",
            _ => "Unknown",
        }
    }

    /// Derive a deterministic non-zero RFC 4122 v4/v5-shaped GUID from a namespace GUID and label.
    pub fn derive_deterministic(namespace: &Self, domain: &[u8]) -> Self {
        let mut input = Vec::with_capacity(16 + domain.len());
        input.extend_from_slice(&namespace.0);
        input.extend_from_slice(domain);
        let digest = sha384(&input);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest.as_slice()[..16]);
        // Version 5 (name-based) + RFC 4122 variant 10xx.
        bytes[6] = (bytes[6] & 0x0F) | 0x50;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Self(bytes)
    }
}

const fn bytes_eq16(a: [u8; 16], b: [u8; 16]) -> bool {
    let mut i = 0;
    while i < 16 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for GptGuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uuid_string())
    }
}

impl fmt::Debug for GptGuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GptGuid({})", self.to_uuid_string())
    }
}

impl FromStr for GptGuid {
    type Err = Errno;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for GptGuid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_uuid_string())
    }
}

impl<'de> Deserialize<'de> for GptGuid {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(|_| serde::de::Error::custom("invalid GPT GUID"))
    }
}

/// One active partition entry in a [`GptDisk`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptPartition {
    /// 0-based slot index inside the 128-entry GPT partition array.
    pub index: u32,
    pub type_guid: GptGuid,
    pub unique_guid: GptGuid,
    pub first_lba: u64,
    /// Inclusive ending LBA (`last_lba >= first_lba`).
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartition {
    /// Byte offset where this partition begins (`first_lba * 512`).
    pub fn start_byte(&self) -> u64 {
        self.first_lba.saturating_mul(GPT_SECTOR_SIZE)
    }

    /// Exclusive ending byte offset (`(last_lba + 1) * 512`).
    pub fn end_byte(&self) -> u64 {
        self.last_lba
            .saturating_add(1)
            .saturating_mul(GPT_SECTOR_SIZE)
    }

    /// Number of 512-byte LBAs spanned by this partition.
    pub fn lba_len(&self) -> u64 {
        self.last_lba
            .saturating_sub(self.first_lba)
            .saturating_add(1)
    }

    /// Total partition capacity in bytes.
    pub fn byte_len(&self) -> u64 {
        self.lba_len().saturating_mul(GPT_SECTOR_SIZE)
    }

    /// Returns `true` if [`GPT_ATTR_FACTORY_RESET`] (bit 59) is set.
    pub fn is_factory_reset(&self) -> bool {
        self.attributes & GPT_ATTR_FACTORY_RESET != 0
    }

    /// Returns `true` if [`GPT_ATTR_READ_ONLY`] (bit 60) is set.
    pub fn is_read_only(&self) -> bool {
        self.attributes & GPT_ATTR_READ_ONLY != 0
    }
}

/// Declarative partition specification for [`GptDisk::plan_and_apply_partitions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptPartitionSpec {
    pub type_guid: GptGuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_guid: Option<GptGuid>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_min_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_max_bytes: Option<u64>,
    /// Proportional free-space growth weight (`0` = fixed at minimum size; default `1000`).
    pub weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_min_bytes: Option<u64>,
    /// When `true`, an existing matching partition may extend into adjacent/trailing free space.
    pub grow_filesystem: bool,
    /// GPT partition attributes (e.g. [`GPT_ATTR_FACTORY_RESET`], [`GPT_ATTR_READ_ONLY`]).
    pub attributes: u64,
}

impl GptPartitionSpec {
    /// Construct a default specification for `type_guid` and `name` (`weight = 1000`,
    /// `grow_filesystem = true`, no size caps, zero attributes).
    pub fn new(type_guid: GptGuid, name: impl Into<String>) -> Self {
        Self {
            type_guid,
            unique_guid: None,
            name: name.into(),
            size_min_bytes: None,
            size_max_bytes: None,
            weight: 1000,
            padding_min_bytes: None,
            grow_filesystem: true,
            attributes: 0,
        }
    }
}

/// Action taken (or planned) for one specification in [`GptDisk::plan_and_apply_partitions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GptPlanAction {
    Unchanged,
    Grow,
    Create,
}

/// Result entry emitted for each specification by [`GptDisk::plan_and_apply_partitions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptPlanEntry {
    pub action: GptPlanAction,
    pub partition: GptPartition,
    /// Prior partition byte length when `action == GptPlanAction::Grow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_byte_len: Option<u64>,
}

#[derive(Clone, Debug)]
pub(crate) struct RawGptHeader {
    pub(crate) header_size: u32,
    pub(crate) my_lba: u64,
    pub(crate) alternate_lba: u64,
    pub(crate) first_usable_lba: u64,
    pub(crate) last_usable_lba: u64,
    pub(crate) disk_guid: GptGuid,
    pub(crate) partition_entry_lba: u64,
    pub(crate) num_entries: u32,
    pub(crate) entry_size: u32,
    pub(crate) array_crc32: u32,
}

/// Diagnostic outcome when inspecting Primary and Backup GPT headers on a disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GptDiagnostic {
    /// Both Primary and Backup GPT headers and arrays are valid and match.
    Clean(GptDisk),
    /// Disk has no GPT header (empty/uninitialized).
    NoGpt,
    /// Primary GPT is corrupt while Backup GPT is valid (requires explicit recovery).
    PrimaryCorruptBackupValid(GptDisk),
    /// Backup GPT is corrupt while Primary GPT is valid (requires explicit recovery).
    BackupCorruptPrimaryValid(GptDisk),
    /// Both Primary and Backup GPTs have valid CRCs but disagree (fail closed; require explicit repair).
    Contradictory { primary: GptDisk, backup: GptDisk },
    /// Disk metadata is unreadable or malformed.
    Corrupt(String),
}

/// Pure-Rust UEFI GPT partition table representation supporting creation, verified parsing,
/// declarative partition planning/growth, and Backup GPT relocation when a disk image grows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptDisk {
    disk_guid: GptGuid,
    total_lbas: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    partitions: Vec<GptPartition>,
    /// Previous Backup GPT header LBA when opened from a grown disk image or after [`Self::grow_disk`].
    stale_backup_lba: Option<u64>,
}

impl GptDisk {
    /// Create a fresh empty GPT layout for a disk image of `disk_size_bytes`.
    pub fn create_empty(disk_size_bytes: u64, disk_guid: GptGuid) -> Result<Self> {
        if disk_guid.is_zero() || !disk_size_bytes.is_multiple_of(GPT_SECTOR_SIZE) {
            return Err(Errno::EINVAL);
        }
        let total_lbas = disk_size_bytes / GPT_SECTOR_SIZE;
        if total_lbas < GPT_MIN_DISK_LBAS {
            return Err(Errno::ENOSPC);
        }
        let first_usable_lba = GPT_FIRST_USABLE_LBA;
        let last_usable_lba = total_lbas - 1 - GPT_ENTRY_ARRAY_LBAS - 1;
        Ok(Self {
            disk_guid,
            total_lbas,
            first_usable_lba,
            last_usable_lba,
            partitions: Vec::new(),
            stale_backup_lba: None,
        })
    }

    /// Open and strictly verify a UEFI GPT disk image (Protective MBR, Primary GPT Header + Array
    /// CRC, Backup GPT Header + Array CRC, UTF-16LE names, bounds, and overlap checks).
    ///
    /// If the underlying backing image grew since the GPT was last written, the existing Backup
    /// GPT at `primary.alternate_lba` is verified, `total_lbas` and `last_usable_lba` are expanded
    /// to the new image geometry, and [`Self::needs_backup_relocation`] becomes `true` so the next
    /// [`Self::write_to`] relocates the Backup GPT to the new `last_lba`.
    pub fn open<R: Read + Seek>(reader: &mut R) -> Result<Self> {
        let disk_bytes = reader.seek(SeekFrom::End(0)).map_err(|_| Errno::EIO)?;
        if !disk_bytes.is_multiple_of(GPT_SECTOR_SIZE) {
            return Err(Errno::EINVAL);
        }
        let disk_lbas = disk_bytes / GPT_SECTOR_SIZE;
        if disk_lbas < GPT_MIN_DISK_LBAS {
            return Err(Errno::EIO);
        }
        let disk_last_lba = disk_lbas - 1;

        // 1. Validate Protective MBR at LBA 0.
        let mut mbr = [0u8; GPT_SECTOR_SIZE as usize];
        read_lba_exact(reader, 0, &mut mbr)?;
        validate_protective_mbr(&mbr)?;

        // 2. Read & validate Primary GPT Header at LBA 1.
        let mut primary_sec = [0u8; GPT_SECTOR_SIZE as usize];
        read_lba_exact(reader, 1, &mut primary_sec)?;
        let primary = decode_gpt_header(&primary_sec)?;
        if primary.my_lba != 1
            || primary.disk_guid.is_zero()
            || primary.num_entries == 0
            || primary.num_entries > 1024
            || primary.entry_size < GPT_ENTRY_SIZE
            || !primary.entry_size.is_multiple_of(8)
        {
            return Err(Errno::EIO);
        }
        let array_bytes_u64 = u64::from(primary.num_entries)
            .checked_mul(u64::from(primary.entry_size))
            .ok_or(Errno::EIO)?;
        let array_lbas = array_bytes_u64.div_ceil(GPT_SECTOR_SIZE);
        let primary_array_end = primary
            .partition_entry_lba
            .checked_add(array_lbas)
            .ok_or(Errno::EIO)?;
        if primary.partition_entry_lba < 2
            || primary_array_end > primary.first_usable_lba
            || primary.first_usable_lba > primary.last_usable_lba
            || primary.alternate_lba > disk_last_lba
            || primary.alternate_lba
                <= primary
                    .last_usable_lba
                    .checked_add(array_lbas)
                    .ok_or(Errno::EIO)?
        {
            return Err(Errno::EIO);
        }

        // 3. Read & verify Primary Partition Entry Array CRC32.
        let array_len = usize::try_from(array_bytes_u64).map_err(|_| Errno::EIO)?;
        let mut primary_array = vec![0u8; array_len];
        read_exact_at(
            reader,
            primary.partition_entry_lba.checked_mul(GPT_SECTOR_SIZE).ok_or(Errno::EIO)?,
            &mut primary_array,
        )?;
        if crc32_ieee(&primary_array) != primary.array_crc32 {
            return Err(Errno::EIO);
        }

        // 4. Read & verify Backup GPT Header + Backup Partition Entry Array at `primary.alternate_lba`.
        let mut backup_sec = [0u8; GPT_SECTOR_SIZE as usize];
        read_lba_exact(reader, primary.alternate_lba, &mut backup_sec)?;
        let backup = decode_gpt_header(&backup_sec)?;
        if backup.my_lba != primary.alternate_lba
            || backup.alternate_lba != 1
            || backup.disk_guid != primary.disk_guid
            || backup.first_usable_lba != primary.first_usable_lba
            || backup.last_usable_lba != primary.last_usable_lba
            || backup.num_entries != primary.num_entries
            || backup.entry_size != primary.entry_size
            || backup.array_crc32 != primary.array_crc32
            || backup.header_size != primary.header_size
        {
            return Err(Errno::EIO);
        }
        let backup_array_end = backup
            .partition_entry_lba
            .checked_add(array_lbas)
            .ok_or(Errno::EIO)?;
        if backup.partition_entry_lba <= backup.last_usable_lba
            || backup_array_end > backup.my_lba
        {
            return Err(Errno::EIO);
        }
        let mut backup_array = vec![0u8; array_len];
        read_exact_at(
            reader,
            backup.partition_entry_lba.checked_mul(GPT_SECTOR_SIZE).ok_or(Errno::EIO)?,
            &mut backup_array,
        )?;
        if crc32_ieee(&backup_array) != backup.array_crc32 || backup_array != primary_array {
            return Err(Errno::EIO);
        }

        // 5. Decode active partition entries and strictly validate bounds/names/overlaps against
        //    the on-disk header's `first_usable_lba..=last_usable_lba`.
        let mut partitions = Vec::new();
        let entry_size = primary.entry_size as usize;
        for idx in 0..primary.num_entries {
            let off = (idx as usize) * entry_size;
            let raw = &primary_array[off..off + entry_size];
            let type_guid = GptGuid::from_efi_bytes(raw[0..16].try_into().map_err(|_| Errno::EIO)?);
            if type_guid.is_zero() {
                continue;
            }
            let unique_guid =
                GptGuid::from_efi_bytes(raw[16..32].try_into().map_err(|_| Errno::EIO)?);
            let first_lba = u64::from_le_bytes(raw[32..40].try_into().map_err(|_| Errno::EIO)?);
            let last_lba = u64::from_le_bytes(raw[40..48].try_into().map_err(|_| Errno::EIO)?);
            let attributes = u64::from_le_bytes(raw[48..56].try_into().map_err(|_| Errno::EIO)?);
            let name = decode_utf16le_name(&raw[56..128])?;
            if unique_guid.is_zero()
                || first_lba > last_lba
                || first_lba < primary.first_usable_lba
                || last_lba > primary.last_usable_lba
            {
                return Err(Errno::EIO);
            }
            partitions.push(GptPartition {
                index: idx,
                type_guid,
                unique_guid,
                first_lba,
                last_lba,
                attributes,
                name,
            });
        }

        let (total_lbas, last_usable_lba, stale_backup_lba) =
            if primary.alternate_lba < disk_last_lba {
                let new_last_usable = disk_last_lba
                    .checked_sub(GPT_ENTRY_ARRAY_LBAS + 1)
                    .ok_or(Errno::EIO)?;
                (disk_lbas, new_last_usable, Some(primary.alternate_lba))
            } else {
                (disk_lbas, primary.last_usable_lba, None)
            };

        let disk = Self {
            disk_guid: primary.disk_guid,
            total_lbas,
            first_usable_lba: primary.first_usable_lba,
            last_usable_lba,
            partitions,
            stale_backup_lba,
        };
        disk.validate().map_err(|_| Errno::EIO)?;
        Ok(disk)
    }

    /// Crash-safe GPT commit:
    /// 1. Write Protective MBR (LBA 0)
    /// 2. Write **Backup** Partition Entry Array + **Backup** GPT Header -> durability barrier
    /// 3. Write **Primary** Partition Entry Array (LBAs 2..=33) + **Primary** GPT Header (LBA 1) -> durability barrier
    /// 4. Clear stale relocated backup header if the disk grew -> durability barrier
    ///
    /// A power loss during step 2 leaves the prior Primary GPT intact; a power loss during step 3
    /// leaves the already-synced Backup GPT intact for explicit recovery.
    pub fn write_to<W: Write + Seek>(&self, writer: &mut W) -> Result<()> {
        self.write_to_durable(writer, |w| w.flush())
    }

    /// Crash-safe GPT commit with an explicit durability barrier (e.g., `File::sync_all`)
    /// invoked between the Backup GPT commit and the Primary GPT commit.
    pub fn write_to_durable<W: Write + Seek>(
        &self,
        writer: &mut W,
        mut sync_barrier: impl FnMut(&mut W) -> std::io::Result<()>,
    ) -> Result<()> {
        self.validate()?;

        let last_lba = self.total_lbas - 1;
        let backup_array_lba = last_lba - GPT_ENTRY_ARRAY_LBAS;

        // 1. Protective MBR (LBA 0).
        let mbr = encode_protective_mbr(self.total_lbas);
        write_lba_exact(writer, 0, &mbr)?;

        // 2. Partition Entry Array (128 entries * 128 bytes = 16_384 bytes).
        let array = self.encode_partition_array()?;
        let array_crc = crc32_ieee(&array);

        // 3. Backup Array + Backup Header at end of disk, followed by a real durability barrier.
        write_exact_at(writer, backup_array_lba * GPT_SECTOR_SIZE, &array)?;
        let backup_hdr = encode_gpt_header(
            last_lba,
            1,
            self.first_usable_lba,
            self.last_usable_lba,
            self.disk_guid,
            backup_array_lba,
            array_crc,
        );
        write_lba_exact(writer, last_lba, &backup_hdr)?;
        writer.flush().map_err(|_| Errno::EIO)?;
        sync_barrier(writer).map_err(|_| Errno::EIO)?;

        // 4. Primary Array (LBAs 2..=33) + Primary Header (LBA 1), followed by durability barrier.
        write_exact_at(writer, 2 * GPT_SECTOR_SIZE, &array)?;
        let primary_hdr = encode_gpt_header(
            1,
            last_lba,
            self.first_usable_lba,
            self.last_usable_lba,
            self.disk_guid,
            2,
            array_crc,
        );
        write_lba_exact(writer, 1, &primary_hdr)?;
        writer.flush().map_err(|_| Errno::EIO)?;
        sync_barrier(writer).map_err(|_| Errno::EIO)?;

        // 5. If Backup GPT was relocated after disk growth, clear the stale old backup header
        //    sector ONLY if no active partition now spans that LBA.
        if let Some(old_lba) = self.stale_backup_lba
            && old_lba >= self.first_usable_lba
            && old_lba < backup_array_lba
            && !self
                .partitions
                .iter()
                .any(|p| old_lba >= p.first_lba && old_lba <= p.last_lba)
        {
            let zero_sector = [0u8; GPT_SECTOR_SIZE as usize];
            write_lba_exact(writer, old_lba, &zero_sector)?;
            writer.flush().map_err(|_| Errno::EIO)?;
            sync_barrier(writer).map_err(|_| Errno::EIO)?;
        }

        Ok(())
    }

    /// Inspect both Primary and Backup GPT copies independently without mutating the disk,
    /// distinguishing clean, absent, single-copy-corrupt, and contradictory tables.
    pub fn diagnose<R: Read + Seek>(reader: &mut R) -> GptDiagnostic {
        let Ok(disk_bytes) = reader.seek(SeekFrom::End(0)) else {
            return GptDiagnostic::Corrupt("failed to seek disk end".into());
        };
        if !disk_bytes.is_multiple_of(GPT_SECTOR_SIZE) {
            return GptDiagnostic::Corrupt("disk size is not a multiple of 512 bytes".into());
        }
        let disk_lbas = disk_bytes / GPT_SECTOR_SIZE;
        if disk_lbas < GPT_MIN_DISK_LBAS {
            return GptDiagnostic::NoGpt;
        }
        let disk_last_lba = disk_lbas - 1;
        let mut mbr = [0u8; GPT_SECTOR_SIZE as usize];
        if read_lba_exact(reader, 0, &mut mbr).is_err() {
            return GptDiagnostic::Corrupt("failed to read LBA 0".into());
        }
        let mut primary_sec = [0u8; GPT_SECTOR_SIZE as usize];
        let mut backup_sec = [0u8; GPT_SECTOR_SIZE as usize];
        if read_lba_exact(reader, 1, &mut primary_sec).is_err()
            || read_lba_exact(reader, disk_last_lba, &mut backup_sec).is_err()
        {
            return GptDiagnostic::Corrupt("failed to read GPT header sectors".into());
        }
        if primary_sec[0..8] != GPT_SIGNATURE && backup_sec[0..8] != GPT_SIGNATURE {
            return GptDiagnostic::NoGpt;
        }
        if let Ok(clean) = Self::open(reader) {
            return GptDiagnostic::Clean(clean);
        }

        let decode_side = |hdr_sec: &[u8; GPT_SECTOR_SIZE as usize], expected_my_lba: u64, reader: &mut R| -> Option<GptDisk> {
            let hdr = decode_gpt_header(hdr_sec).ok()?;
            // Strict upper bounds before allocating `num_entries * entry_size` to prevent DoS/OOM.
            const MAX_DIAGNOSE_ENTRY_SIZE: u32 = 512;
            const MAX_DIAGNOSE_ARRAY_BYTES: u64 = 128 * 1024;
            if hdr.my_lba != expected_my_lba
                || hdr.disk_guid.is_zero()
                || hdr.num_entries == 0
                || hdr.num_entries > GPT_ENTRY_COUNT
                || hdr.entry_size < GPT_ENTRY_SIZE
                || hdr.entry_size > MAX_DIAGNOSE_ENTRY_SIZE
                || !hdr.entry_size.is_multiple_of(8)
            {
                return None;
            }
            let array_bytes = u64::from(hdr.num_entries).checked_mul(u64::from(hdr.entry_size))?;
            if array_bytes > MAX_DIAGNOSE_ARRAY_BYTES {
                return None;
            }
            let array_offset = hdr.partition_entry_lba.checked_mul(GPT_SECTOR_SIZE)?;
            let array_end = array_offset.checked_add(array_bytes)?;
            if hdr.partition_entry_lba < 2 || array_end > disk_bytes {
                return None;
            }
            let array_len = usize::try_from(array_bytes).ok()?;
            let mut arr = vec![0u8; array_len];
            read_exact_at(reader, array_offset, &mut arr).ok()?;
            if crc32_ieee(&arr) != hdr.array_crc32 {
                return None;
            }
            let partitions = decode_partition_entries(&hdr, &arr).ok()?;
            let disk = GptDisk {
                disk_guid: hdr.disk_guid,
                total_lbas: disk_lbas,
                first_usable_lba: hdr.first_usable_lba,
                last_usable_lba: hdr.last_usable_lba,
                partitions,
                stale_backup_lba: None,
            };
            disk.validate().ok()?;
            Some(disk)
        };

        let p_disk = decode_side(&primary_sec, 1, reader);
        let b_disk = decode_side(&backup_sec, disk_last_lba, reader);
        match (p_disk, b_disk) {
            (Some(primary), Some(backup)) => {
                if validate_protective_mbr(&mbr).is_err() {
                    GptDiagnostic::Corrupt("invalid protective MBR".into())
                } else {
                    GptDiagnostic::Contradictory { primary, backup }
                }
            }
            (Some(primary), None) => GptDiagnostic::BackupCorruptPrimaryValid(primary),
            (None, Some(backup)) => GptDiagnostic::PrimaryCorruptBackupValid(backup),
            (None, None) => GptDiagnostic::Corrupt("both Primary and Backup GPT headers are invalid".into()),
        }
    }

    /// Construct a validated [`GptDisk`] directly from pre-parsed fields (used by async reader).
    pub(crate) fn from_verified_parts(
        disk_guid: GptGuid,
        total_lbas: u64,
        first_usable_lba: u64,
        last_usable_lba: u64,
        partitions: Vec<GptPartition>,
        stale_backup_lba: Option<u64>,
    ) -> Result<Self> {
        let disk = Self {
            disk_guid,
            total_lbas,
            first_usable_lba,
            last_usable_lba,
            partitions,
            stale_backup_lba,
        };
        disk.validate()?;
        Ok(disk)
    }

    pub(crate) fn stale_backup_lba(&self) -> Option<u64> {
        self.stale_backup_lba
    }

    /// Disk GUID recorded in both Primary and Backup GPT headers.
    pub fn disk_guid(&self) -> GptGuid {
        self.disk_guid
    }

    /// Total disk capacity in bytes (`total_lbas * 512`).
    pub fn disk_size_bytes(&self) -> u64 {
        self.total_lbas.saturating_mul(GPT_SECTOR_SIZE)
    }

    /// Total disk capacity in 512-byte LBAs.
    pub fn total_lbas(&self) -> u64 {
        self.total_lbas
    }

    /// First usable LBA (`>= 34`).
    pub fn first_usable_lba(&self) -> u64 {
        self.first_usable_lba
    }

    /// Last usable LBA (inclusive, immediately before the Backup Partition Entry Array).
    pub fn last_usable_lba(&self) -> u64 {
        self.last_usable_lba
    }

    /// Returns `true` when the disk grew and Backup GPT needs relocation on [`Self::write_to`].
    pub fn needs_backup_relocation(&self) -> bool {
        self.stale_backup_lba.is_some()
    }

    /// All active partitions in slot order.
    pub fn partitions(&self) -> &[GptPartition] {
        &self.partitions
    }

    /// Iterate over all partitions matching `type_guid`.
    pub fn find_by_type(&self, type_guid: &GptGuid) -> impl Iterator<Item = &GptPartition> {
        let target = *type_guid;
        self.partitions
            .iter()
            .filter(move |p| p.type_guid == target)
    }

    /// Look up a partition by its 0-based slot index (`0..128`).
    pub fn find_by_slot(&self, slot_index: u32) -> Option<&GptPartition> {
        self.partitions.iter().find(|p| p.index == slot_index)
    }

    /// Return the lowest unused 0-based partition slot index (`0..128`).
    pub fn next_free_slot(&self) -> Option<u32> {
        let used: HashSet<u32> = self.partitions.iter().map(|p| p.index).collect();
        (0..GPT_ENTRY_COUNT).find(|i| !used.contains(i))
    }

    /// Add one partition at an explicit 0-based slot `index` (`0..128`) and LBA range
    /// `[first_lba, last_lba]`, rejecting occupied slots, duplicate GUIDs, invalid names, or overlaps.
    #[allow(clippy::too_many_arguments)]
    pub fn add_partition_at_slot(
        &mut self,
        index: u32,
        type_guid: GptGuid,
        unique_guid: GptGuid,
        first_lba: u64,
        last_lba: u64,
        attributes: u64,
        name: impl Into<String>,
    ) -> Result<&GptPartition> {
        let name = name.into();
        if index >= GPT_ENTRY_COUNT
            || type_guid.is_zero()
            || unique_guid.is_zero()
            || first_lba > last_lba
            || first_lba < self.first_usable_lba
            || last_lba > self.last_usable_lba
        {
            return Err(Errno::EINVAL);
        }
        validate_utf16le_name(&name)?;
        if self.partitions.iter().any(|p| p.index == index)
            || self.partitions.iter().any(|p| p.unique_guid == unique_guid)
        {
            return Err(Errno::EEXIST);
        }
        if self
            .partitions
            .iter()
            .any(|p| first_lba <= p.last_lba && last_lba >= p.first_lba)
        {
            return Err(Errno::EINVAL);
        }
        self.partitions.push(GptPartition {
            index,
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
        });
        self.partitions.sort_by_key(|p| p.index);
        self.partitions
            .iter()
            .find(|p| p.index == index)
            .ok_or(Errno::EIO)
    }

    /// Delete the partition at 0-based slot `slot_index` (preserving other slot numbers/holes).
    pub fn delete_partition(&mut self, slot_index: u32) -> Result<GptPartition> {
        let pos = self
            .partitions
            .iter()
            .position(|p| p.index == slot_index)
            .ok_or(Errno::ENOENT)?;
        Ok(self.partitions.remove(pos))
    }

    /// Change the Type GUID of the partition at 0-based slot `slot_index`.
    pub fn set_partition_type(&mut self, slot_index: u32, type_guid: GptGuid) -> Result<()> {
        if type_guid.is_zero() {
            return Err(Errno::EINVAL);
        }
        let part = self
            .partitions
            .iter_mut()
            .find(|p| p.index == slot_index)
            .ok_or(Errno::ENOENT)?;
        part.type_guid = type_guid;
        Ok(())
    }

    /// Change the UTF-16LE partition name of the partition at 0-based slot `slot_index`.
    pub fn set_partition_name(&mut self, slot_index: u32, name: impl Into<String>) -> Result<()> {
        let name = name.into();
        validate_utf16le_name(&name)?;
        let part = self
            .partitions
            .iter_mut()
            .find(|p| p.index == slot_index)
            .ok_or(Errno::ENOENT)?;
        part.name = name;
        Ok(())
    }

    /// Update the GPT attribute flags of the partition at 0-based slot `slot_index`.
    pub fn set_partition_attributes(&mut self, slot_index: u32, attributes: u64) -> Result<()> {
        let part = self
            .partitions
            .iter_mut()
            .find(|p| p.index == slot_index)
            .ok_or(Errno::ENOENT)?;
        part.attributes = attributes;
        Ok(())
    }

    /// Compute sorted inclusive free-space LBA regions `(first_lba, last_lba)` within usable LBAs.
    pub fn free_regions(&self) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = self
            .partitions
            .iter()
            .map(|p| (p.first_lba, p.last_lba))
            .collect();
        ranges.sort_unstable_by_key(|&(start, _)| start);
        let mut regions = Vec::new();
        let mut cursor = self.first_usable_lba;
        for (start, end) in ranges {
            if start > cursor {
                regions.push((cursor, start - 1));
            }
            cursor = cursor.max(end.saturating_add(1));
        }
        if cursor <= self.last_usable_lba {
            regions.push((cursor, self.last_usable_lba));
        }
        regions
    }

    /// Look up a partition by its unique partition GUID.
    pub fn find_by_unique_guid(&self, unique_guid: &GptGuid) -> Option<&GptPartition> {
        self.partitions
            .iter()
            .find(|p| p.unique_guid == *unique_guid)
    }

    /// Expand the logical disk geometry to `new_disk_size_bytes` (rejecting shrink or non-512B
    /// alignment), marking the Backup GPT for relocation on [`Self::write_to`].
    pub fn grow_disk(&mut self, new_disk_size_bytes: u64) -> Result<()> {
        if !new_disk_size_bytes.is_multiple_of(GPT_SECTOR_SIZE) {
            return Err(Errno::EINVAL);
        }
        let new_total_lbas = new_disk_size_bytes / GPT_SECTOR_SIZE;
        if new_total_lbas < self.total_lbas {
            return Err(Errno::EINVAL);
        }
        if new_total_lbas == self.total_lbas {
            return Ok(());
        }
        if self.stale_backup_lba.is_none() {
            self.stale_backup_lba = Some(self.total_lbas - 1);
        }
        self.total_lbas = new_total_lbas;
        self.last_usable_lba = new_total_lbas - 1 - GPT_ENTRY_ARRAY_LBAS - 1;
        Ok(())
    }

    /// Strictly validate the entire partition table (GUIDs, UTF-16LE names, slot bounds, LBA
    /// bounds, uniqueness, and zero overlaps).
    pub fn validate(&self) -> Result<()> {
        if self.disk_guid.is_zero() || self.total_lbas < GPT_MIN_DISK_LBAS {
            return Err(Errno::EINVAL);
        }
        let max_usable = self.total_lbas - 1 - GPT_ENTRY_ARRAY_LBAS - 1;
        if self.first_usable_lba < GPT_FIRST_USABLE_LBA
            || self.last_usable_lba > max_usable
            || self.first_usable_lba > self.last_usable_lba
        {
            return Err(Errno::EINVAL);
        }

        let mut seen_slots = HashSet::with_capacity(self.partitions.len());
        let mut seen_guids = HashSet::with_capacity(self.partitions.len());
        let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(self.partitions.len());

        for p in &self.partitions {
            if p.index >= GPT_ENTRY_COUNT
                || p.type_guid.is_zero()
                || p.unique_guid.is_zero()
                || p.first_lba > p.last_lba
                || p.first_lba < self.first_usable_lba
                || p.last_lba > self.last_usable_lba
            {
                return Err(Errno::EINVAL);
            }
            validate_utf16le_name(&p.name)?;
            if !seen_slots.insert(p.index) || !seen_guids.insert(p.unique_guid) {
                return Err(Errno::EINVAL);
            }
            ranges.push((p.first_lba, p.last_lba));
        }

        ranges.sort_unstable_by_key(|&(start, _)| start);
        for pair in ranges.windows(2) {
            if pair[0].1 >= pair[1].0 {
                return Err(Errno::EINVAL);
            }
        }
        Ok(())
    }

    /// Add one partition at an explicit LBA range `[first_lba, last_lba]`, rejecting invalid
    /// bounds, duplicate unique GUIDs, overly long UTF-16LE names, full tables, or overlaps.
    pub fn add_partition(
        &mut self,
        type_guid: GptGuid,
        unique_guid: GptGuid,
        first_lba: u64,
        last_lba: u64,
        attributes: u64,
        name: impl Into<String>,
    ) -> Result<&GptPartition> {
        let name = name.into();
        if type_guid.is_zero()
            || unique_guid.is_zero()
            || first_lba > last_lba
            || first_lba < self.first_usable_lba
            || last_lba > self.last_usable_lba
        {
            return Err(Errno::EINVAL);
        }
        validate_utf16le_name(&name)?;
        if self.partitions.iter().any(|p| p.unique_guid == unique_guid) {
            return Err(Errno::EEXIST);
        }
        if self
            .partitions
            .iter()
            .any(|p| first_lba <= p.last_lba && last_lba >= p.first_lba)
        {
            return Err(Errno::EINVAL);
        }
        let used_slots: HashSet<u32> = self.partitions.iter().map(|p| p.index).collect();
        let index = (0..GPT_ENTRY_COUNT)
            .find(|i| !used_slots.contains(i))
            .ok_or(Errno::ENOSPC)?;

        self.partitions.push(GptPartition {
            index,
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
        });
        Ok(self.partitions.last().expect("just pushed partition"))
    }

    /// Extend an existing partition's `last_lba` in place (never shrinking or moving `first_lba`),
    /// validating bounds and zero overlap with subsequent partitions.
    pub fn extend_partition(
        &mut self,
        unique_guid: &GptGuid,
        new_last_lba: u64,
    ) -> Result<&GptPartition> {
        let pos = self
            .partitions
            .iter()
            .position(|p| p.unique_guid == *unique_guid)
            .ok_or(Errno::ENOENT)?;
        let cur_first = self.partitions[pos].first_lba;
        let cur_last = self.partitions[pos].last_lba;
        if new_last_lba < cur_last || new_last_lba > self.last_usable_lba {
            return Err(Errno::EINVAL);
        }
        if self
            .partitions
            .iter()
            .enumerate()
            .any(|(i, p)| i != pos && cur_first <= p.last_lba && new_last_lba >= p.first_lba)
        {
            return Err(Errno::EINVAL);
        }
        self.partitions[pos].last_lba = new_last_lba;
        Ok(&self.partitions[pos])
    }

    /// Dry-run declarative partition planning without mutating `self`.
    pub fn plan_partitions(&self, specs: &[GptPartitionSpec]) -> Result<Vec<GptPlanEntry>> {
        let mut working = self.clone();
        working.plan_and_apply_partitions(specs)
    }

    /// Declaratively reconcile `specs` against this GPT table (`systemd-repart` algorithm):
    ///
    /// - Preserves every existing partition in place (`first_lba` never moves; existing data is
    ///   never shrunk or deleted).
    /// - Matches existing partitions by `unique_guid`, then `(type_guid, name)`, then `type_guid`.
    /// - Allocates remaining free space across growing/new partitions honoring `size_min_bytes`,
    ///   `size_max_bytes`, `padding_min_bytes`, proportional `weight`, 1 MiB (`2048`-LBA) start
    ///   alignment, and 4 KiB (`8`-LBA) size alignment.
    /// - Atomic on failure: if validation or space allocation fails, `self` is unchanged.
    pub fn plan_and_apply_partitions(
        &mut self,
        specs: &[GptPartitionSpec],
    ) -> Result<Vec<GptPlanEntry>> {
        self.validate()?;
        for spec in specs {
            if spec.type_guid.is_zero() {
                return Err(Errno::EINVAL);
            }
            if let Some(u) = spec.unique_guid
                && u.is_zero()
            {
                return Err(Errno::EINVAL);
            }
            validate_utf16le_name(&spec.name)?;
            if let (Some(min_b), Some(max_b)) = (spec.size_min_bytes, spec.size_max_bytes)
                && min_b > max_b
            {
                return Err(Errno::EINVAL);
            }
        }

        let mut working = self.clone();

        // 1. Match existing partitions deterministically without moving or deleting any.
        let mut claimed_existing = vec![false; working.partitions.len()];
        let mut spec_to_existing: Vec<Option<usize>> = vec![None; specs.len()];

        // Pass 1a: match by explicit unique_guid.
        for (si, spec) in specs.iter().enumerate() {
            if let Some(want_guid) = spec.unique_guid
                && let Some((pi, _)) = working
                    .partitions
                    .iter()
                    .enumerate()
                    .find(|(pi, p)| !claimed_existing[*pi] && p.unique_guid == want_guid)
            {
                claimed_existing[pi] = true;
                spec_to_existing[si] = Some(pi);
            }
        }
        // Pass 1b: match by (type_guid, non-empty name).
        for (si, spec) in specs.iter().enumerate() {
            if spec_to_existing[si].is_some() || spec.name.is_empty() {
                continue;
            }
            if let Some((pi, _)) = working.partitions.iter().enumerate().find(|(pi, p)| {
                !claimed_existing[*pi] && p.type_guid == spec.type_guid && p.name == spec.name
            }) {
                claimed_existing[pi] = true;
                spec_to_existing[si] = Some(pi);
            }
        }
        // Pass 1c: match by type_guid.
        for (si, spec) in specs.iter().enumerate() {
            if spec_to_existing[si].is_some() {
                continue;
            }
            if let Some((pi, _)) = working
                .partitions
                .iter()
                .enumerate()
                .find(|(pi, p)| !claimed_existing[*pi] && p.type_guid == spec.type_guid)
            {
                claimed_existing[pi] = true;
                spec_to_existing[si] = Some(pi);
            }
        }

        let mut actions: Vec<GptPlanAction> = vec![GptPlanAction::Unchanged; specs.len()];
        let mut old_lens: Vec<Option<u64>> = vec![None; specs.len()];

        // Sort existing partitions by LBA position to find gaps and the last existing partition.
        let mut by_lba: Vec<usize> = (0..working.partitions.len()).collect();
        by_lba.sort_by_key(|&pi| working.partitions[pi].first_lba);
        let last_existing_pi = by_lba.last().copied();

        // 2. Grow any non-final existing matched partition into its bounded gap before the next
        //    existing partition (if `grow_filesystem` is enabled).
        for win in by_lba.windows(2) {
            let pi = win[0];
            let next_pi = win[1];
            let Some(si) = spec_to_existing.iter().position(|&m| m == Some(pi)) else {
                continue;
            };
            let spec = &specs[si];
            if !spec.grow_filesystem {
                continue;
            }
            let pad_lbas = pad_bytes_to_lbas(spec.padding_min_bytes.unwrap_or(0));
            let gap_limit_end = working.partitions[next_pi]
                .first_lba
                .saturating_sub(1)
                .saturating_sub(pad_lbas);
            let cur_first = working.partitions[pi].first_lba;
            let cur_last = working.partitions[pi].last_lba;
            let cur_lbas = working.partitions[pi].lba_len();
            if gap_limit_end <= cur_last {
                continue;
            }
            let max_in_gap = align_down_block_lbas(gap_limit_end - cur_first + 1);
            let max_cap = spec
                .size_max_bytes
                .map(bytes_to_lbas_floor_block)
                .unwrap_or(u64::MAX);
            let min_req = spec
                .size_min_bytes
                .map(bytes_to_lbas_ceil_block)
                .unwrap_or(0);
            let desired = if spec.weight > 0 {
                max_in_gap.min(max_cap)
            } else {
                min_req.min(max_in_gap).min(max_cap)
            };
            if desired > cur_lbas {
                let old_bytes = working.partitions[pi].byte_len();
                working.partitions[pi].last_lba = cur_first + desired - 1;
                actions[si] = GptPlanAction::Grow;
                old_lens[si] = Some(old_bytes);
            }
        }

        // 3. Collect trailing pool: optionally the last existing partition (if matched and
        //    growable) followed by all unmatched new specs in declaration order.
        let new_spec_indices: Vec<usize> = (0..specs.len())
            .filter(|&si| spec_to_existing[si].is_none())
            .collect();

        let last_existing_si = last_existing_pi
            .and_then(|pi| spec_to_existing.iter().position(|&m| m == Some(pi)));

        if new_spec_indices.is_empty() {
            // Only the last existing partition (if any) can grow into the trailing free space.
            if let (Some(pi), Some(si)) = (last_existing_pi, last_existing_si) {
                let spec = &specs[si];
                if spec.grow_filesystem {
                    let pad_lbas = pad_bytes_to_lbas(spec.padding_min_bytes.unwrap_or(0));
                    let max_end = working.last_usable_lba.saturating_sub(pad_lbas);
                    let cur_first = working.partitions[pi].first_lba;
                    let cur_last = working.partitions[pi].last_lba;
                    let cur_lbas = working.partitions[pi].lba_len();
                    if max_end > cur_last {
                        let avail_lbas = align_down_block_lbas(max_end - cur_first + 1);
                        let max_cap = spec
                            .size_max_bytes
                            .map(bytes_to_lbas_floor_block)
                            .unwrap_or(u64::MAX);
                        let min_req = spec
                            .size_min_bytes
                            .map(bytes_to_lbas_ceil_block)
                            .unwrap_or(0);
                        let desired = if spec.weight > 0 {
                            avail_lbas.min(max_cap)
                        } else {
                            min_req.min(avail_lbas).min(max_cap)
                        };
                        if desired > cur_lbas {
                            let old_bytes = working.partitions[pi].byte_len();
                            working.partitions[pi].last_lba = cur_first + desired - 1;
                            actions[si] = GptPlanAction::Grow;
                            old_lens[si] = Some(old_bytes);
                        }
                    }
                }
            }
        } else {
            // Allocate trailing free space across [optional growing last_existing] + new specs.
            allocate_trailing_partitions(
                &mut working,
                specs,
                last_existing_pi,
                last_existing_si,
                &new_spec_indices,
                &mut spec_to_existing,
                &mut actions,
                &mut old_lens,
            )?;
        }

        working.validate()?;
        let mut results = Vec::with_capacity(specs.len());
        for si in 0..specs.len() {
            let pi = spec_to_existing[si].ok_or(Errno::EIO)?;
            results.push(GptPlanEntry {
                action: actions[si],
                partition: working.partitions[pi].clone(),
                old_byte_len: old_lens[si],
            });
        }
        *self = working;
        Ok(results)
    }

    pub(crate) fn encode_partition_array(&self) -> Result<Vec<u8>> {
        let mut array = vec![0u8; (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as usize];
        for p in &self.partitions {
            if p.index >= GPT_ENTRY_COUNT {
                return Err(Errno::EINVAL);
            }
            let off = (p.index * GPT_ENTRY_SIZE) as usize;
            let slot = &mut array[off..off + GPT_ENTRY_SIZE as usize];
            slot[0..16].copy_from_slice(&p.type_guid.to_efi_bytes());
            slot[16..32].copy_from_slice(&p.unique_guid.to_efi_bytes());
            slot[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
            slot[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
            slot[48..56].copy_from_slice(&p.attributes.to_le_bytes());
            encode_utf16le_name(&p.name, &mut slot[56..128])?;
        }
        Ok(array)
    }
}

struct TrailingItem {
    spec_idx: usize,
    existing_pi: Option<usize>,
    /// Maximum allowed partition size in LBAs.
    max_lbas: u64,
    /// Minimum trailing padding after this partition in LBAs.
    pad_lbas: u64,
    weight: u32,
    /// Assigned size in LBAs (updated by allocator).
    alloc_lbas: u64,
}

#[allow(clippy::too_many_arguments)]
fn allocate_trailing_partitions(
    working: &mut GptDisk,
    specs: &[GptPartitionSpec],
    last_existing_pi: Option<usize>,
    last_existing_si: Option<usize>,
    new_spec_indices: &[usize],
    spec_to_existing: &mut [Option<usize>],
    actions: &mut [GptPlanAction],
    old_lens: &mut [Option<u64>],
) -> Result<()> {
    let mut items: Vec<TrailingItem> = Vec::with_capacity(new_spec_indices.len() + 1);

    let grow_last_existing = match (last_existing_pi, last_existing_si) {
        (Some(pi), Some(si)) if specs[si].grow_filesystem => {
            let cur_lbas = working.partitions[pi].lba_len();
            let max_lbas = specs[si]
                .size_max_bytes
                .map(bytes_to_lbas_floor_block)
                .unwrap_or(u64::MAX)
                .max(cur_lbas);
            let min_lbas = specs[si]
                .size_min_bytes
                .map(bytes_to_lbas_ceil_block)
                .unwrap_or(cur_lbas)
                .max(cur_lbas);
            if min_lbas > max_lbas {
                return Err(Errno::EINVAL);
            }
            if specs[si].weight > 0 || min_lbas > cur_lbas {
                Some((pi, si, cur_lbas, min_lbas, max_lbas))
            } else {
                None
            }
        }
        _ => None,
    };

    let region_start_lba = if let Some((pi, si, _cur_lbas, min_lbas, max_lbas)) = grow_last_existing
    {
        let pad_lbas = pad_bytes_to_lbas(specs[si].padding_min_bytes.unwrap_or(0));
        items.push(TrailingItem {
            spec_idx: si,
            existing_pi: Some(pi),
            max_lbas,
            pad_lbas,
            weight: specs[si].weight,
            alloc_lbas: min_lbas,
        });
        working.partitions[pi].first_lba
    } else if let Some(pi) = last_existing_pi {
        let pad = last_existing_si
            .and_then(|si| specs[si].padding_min_bytes)
            .map(pad_bytes_to_lbas)
            .unwrap_or(0);
        let after = working.partitions[pi]
            .last_lba
            .checked_add(1)
            .and_then(|v| v.checked_add(pad))
            .ok_or(Errno::ENOSPC)?;
        align_up_lba(after, GPT_ALIGN_LBAS)?
    } else {
        align_up_lba(working.first_usable_lba, GPT_ALIGN_LBAS)?
    };

    for &si in new_spec_indices {
        let spec = &specs[si];
        let max_lbas = spec
            .size_max_bytes
            .map(bytes_to_lbas_floor_block)
            .unwrap_or(u64::MAX);
        let default_min = GPT_ALIGN_LBAS.min(max_lbas).max(GPT_BLOCK_ALIGN_LBAS);
        let min_lbas = spec
            .size_min_bytes
            .map(bytes_to_lbas_ceil_block)
            .unwrap_or(default_min)
            .max(GPT_BLOCK_ALIGN_LBAS);
        if min_lbas > max_lbas {
            return Err(Errno::EINVAL);
        }
        let pad_lbas = pad_bytes_to_lbas(spec.padding_min_bytes.unwrap_or(0));
        items.push(TrailingItem {
            spec_idx: si,
            existing_pi: None,
            max_lbas,
            pad_lbas,
            weight: spec.weight,
            alloc_lbas: min_lbas,
        });
    }

    // Helper: compute exact total LBAs consumed from `region_start_lba` to the end of the final
    // partition + final padding, respecting 1 MiB start alignment for every newly created partition.
    let total_span_lbas = |items: &[TrailingItem]| -> Result<u64> {
        let mut cursor = region_start_lba;
        for (idx, it) in items.iter().enumerate() {
            if it.existing_pi.is_none() {
                cursor = align_up_lba(cursor, GPT_ALIGN_LBAS)?;
            }
            cursor = cursor
                .checked_add(it.alloc_lbas)
                .and_then(|v| v.checked_add(it.pad_lbas))
                .ok_or(Errno::ENOSPC)?;
            if idx + 1 == items.len() {
                // Final item ends at `cursor - 1` (inclusive).
                return Ok(cursor.saturating_sub(region_start_lba));
            }
        }
        Ok(0)
    };

    let total_usable_from_region = working
        .last_usable_lba
        .checked_add(1)
        .and_then(|end| end.checked_sub(region_start_lba))
        .ok_or(Errno::ENOSPC)?;

    let min_span = total_span_lbas(&items)?;
    if min_span > total_usable_from_region {
        return Err(Errno::ENOSPC);
    }

    // Water-filling proportional distribution in 1 MiB (`GPT_ALIGN_LBAS`) quanta so every
    // subsequent partition boundary stays cleanly 1 MiB aligned with zero unexpected gaps.
    let mut free_lbas = total_usable_from_region - min_span;
    let mut free_blocks = free_lbas / GPT_ALIGN_LBAS;

    while free_blocks > 0 {
        let mut active: Vec<usize> = Vec::new();
        let mut total_weight: u128 = 0;
        for (i, it) in items.iter().enumerate() {
            if it.weight > 0 && it.max_lbas.saturating_sub(it.alloc_lbas) >= GPT_ALIGN_LBAS {
                active.push(i);
                total_weight += u128::from(it.weight);
            }
        }
        if active.is_empty() || total_weight == 0 {
            break;
        }

        let mut capped_any = false;
        let mut granted: Vec<(usize, u64)> = Vec::with_capacity(active.len());
        let mut granted_sum = 0u64;

        for &i in &active {
            let cap_blocks = items[i].max_lbas.saturating_sub(items[i].alloc_lbas) / GPT_ALIGN_LBAS;
            let share = ((u128::from(free_blocks) * u128::from(items[i].weight)) / total_weight)
                as u64;
            if share >= cap_blocks {
                granted.push((i, cap_blocks));
                granted_sum += cap_blocks;
                capped_any = true;
            } else {
                granted.push((i, share));
                granted_sum += share;
            }
        }

        if capped_any {
            for (i, blocks) in granted {
                if blocks > 0 {
                    items[i].alloc_lbas += blocks * GPT_ALIGN_LBAS;
                }
            }
            free_blocks = free_blocks.saturating_sub(granted_sum);
            continue;
        }

        // No item hit its cap: apply floor shares, then distribute rounding remainder blocks
        // one-by-one in descending weight order (tie-break: later/last partition first).
        for (i, blocks) in granted {
            if blocks > 0 {
                items[i].alloc_lbas += blocks * GPT_ALIGN_LBAS;
            }
        }
        let mut rem = free_blocks.saturating_sub(granted_sum);
        active.sort_by(|&a, &b| items[b].weight.cmp(&items[a].weight).then_with(|| b.cmp(&a)));
        for &i in &active {
            if rem == 0 {
                break;
            }
            if items[i].max_lbas.saturating_sub(items[i].alloc_lbas) >= GPT_ALIGN_LBAS {
                items[i].alloc_lbas += GPT_ALIGN_LBAS;
                rem -= 1;
            }
        }
        break;
    }

    // Recompute exact remaining sub-1MiB LBAs; give 4 KiB-aligned remainder to the final
    // partition if it has positive weight and headroom below `max_lbas`.
    let used_span = total_span_lbas(&items)?;
    if used_span > total_usable_from_region {
        return Err(Errno::ENOSPC);
    }
    free_lbas = total_usable_from_region - used_span;
    if let Some(last) = items.last_mut()
        && last.weight > 0
        && free_lbas >= GPT_BLOCK_ALIGN_LBAS
    {
        let headroom = last.max_lbas.saturating_sub(last.alloc_lbas);
        let extra = align_down_block_lbas(free_lbas.min(headroom));
        if extra > 0 {
            last.alloc_lbas += extra;
        }
    }

    // Materialize every trailing item onto `working`.
    let mut cursor = region_start_lba;
    let mut existing_guids: HashSet<GptGuid> =
        working.partitions.iter().map(|p| p.unique_guid).collect();

    for it in items {
        let si = it.spec_idx;
        let spec = &specs[si];
        if let Some(pi) = it.existing_pi {
            let cur_first = working.partitions[pi].first_lba;
            let new_last = cur_first + it.alloc_lbas - 1;
            if new_last > working.partitions[pi].last_lba {
                let old_bytes = working.partitions[pi].byte_len();
                working.partitions[pi].last_lba = new_last;
                actions[si] = GptPlanAction::Grow;
                old_lens[si] = Some(old_bytes);
            }
            cursor = new_last + 1 + it.pad_lbas;
        } else {
            cursor = align_up_lba(cursor, GPT_ALIGN_LBAS)?;
            let first_lba = cursor;
            let last_lba = first_lba
                .checked_add(it.alloc_lbas)
                .and_then(|v| v.checked_sub(1))
                .ok_or(Errno::ENOSPC)?;
            if last_lba > working.last_usable_lba {
                return Err(Errno::ENOSPC);
            }
            let unique_guid = match spec.unique_guid {
                Some(g) => {
                    if !existing_guids.insert(g) {
                        return Err(Errno::EEXIST);
                    }
                    g
                }
                None => {
                    let mut nonce = 0u32;
                    loop {
                        let domain = format!(
                            "repart:{}:{}:{}:{}",
                            si,
                            spec.type_guid.to_uuid_string(),
                            spec.name,
                            nonce
                        );
                        let cand =
                            GptGuid::derive_deterministic(&working.disk_guid, domain.as_bytes());
                        if !cand.is_zero() && existing_guids.insert(cand) {
                            break cand;
                        }
                        nonce = nonce.checked_add(1).ok_or(Errno::ENOSPC)?;
                    }
                }
            };
            working.add_partition(
                spec.type_guid,
                unique_guid,
                first_lba,
                last_lba,
                spec.attributes,
                spec.name.clone(),
            )?;
            let pi = working.partitions.len() - 1;
            spec_to_existing[si] = Some(pi);
            actions[si] = GptPlanAction::Create;
            old_lens[si] = None;
            cursor = last_lba + 1 + it.pad_lbas;
        }
    }

    Ok(())
}

/// Strictly bounded sub-range adapter `[start_byte, end_byte)` over any random-access stream `T`,
/// implementing synchronous `Read + Write + Seek` as well as [`BlockBacking`].
pub struct SliceBlockBacking<T> {
    inner: RefCell<T>,
    start_byte: u64,
    end_byte: u64,
    pos: Cell<u64>,
    sector_size: u32,
    read_only: bool,
}

impl<T> SliceBlockBacking<T> {
    /// Wrap `inner` restricted strictly to `[start_byte, end_byte)` with `sector_size` (`512` or `4096`).
    pub fn new(
        inner: T,
        start_byte: u64,
        end_byte: u64,
        sector_size: u32,
        read_only: bool,
    ) -> Result<Self> {
        if start_byte >= end_byte || !matches!(sector_size, 512 | 4096) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            inner: RefCell::new(inner),
            start_byte,
            end_byte,
            pos: Cell::new(0),
            sector_size,
            read_only,
        })
    }

    /// Wrap `inner` bounded strictly to the byte range of `partition`.
    pub fn from_partition(
        inner: T,
        partition: &GptPartition,
        sector_size: u32,
        read_only: bool,
    ) -> Result<Self> {
        Self::new(
            inner,
            partition.start_byte(),
            partition.end_byte(),
            sector_size,
            read_only,
        )
    }

    /// Inclusive starting byte offset in the underlying backing stream.
    pub fn start_byte(&self) -> u64 {
        self.start_byte
    }

    /// Exclusive ending byte offset in the underlying backing stream.
    pub fn end_byte(&self) -> u64 {
        self.end_byte
    }

    /// Total length in bytes of this partition slice (`end_byte - start_byte`).
    pub fn len(&self) -> u64 {
        self.end_byte - self.start_byte
    }

    /// Returns `true` if `len() == 0` (always `false` for validated slices).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured logical sector size (`512` or `4096`).
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Returns `true` when opened read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Consume the adapter and return the wrapped stream.
    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: Read + Seek> Read for SliceBlockBacking<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let pos = self.pos.get();
        let len = self.len();
        if pos >= len {
            return Ok(0);
        }
        let max_read = usize::try_from(len - pos).unwrap_or(usize::MAX);
        let want = buf.len().min(max_read);
        let mut inner = self.inner.borrow_mut();
        inner.seek(SeekFrom::Start(self.start_byte + pos))?;
        let n = inner.read(&mut buf[..want])?;
        self.pos.set(pos + n as u64);
        Ok(n)
    }
}

impl<T: Write + Seek> Write for SliceBlockBacking<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "slice block backing is read-only",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let pos = self.pos.get();
        let len = self.len();
        if pos >= len {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write past slice block backing end",
            ));
        }
        let max_write = usize::try_from(len - pos).unwrap_or(usize::MAX);
        let want = buf.len().min(max_write);
        let mut inner = self.inner.borrow_mut();
        inner.seek(SeekFrom::Start(self.start_byte + pos))?;
        let n = inner.write(&buf[..want])?;
        self.pos.set(pos + n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.inner.borrow_mut().flush()
    }
}

impl<T: Seek> Seek for SliceBlockBacking<T> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let len = self.len();
        let next = match style {
            SeekFrom::Start(off) => off,
            SeekFrom::End(delta) => {
                let res = i128::from(len) + i128::from(delta);
                if res < 0 || res > i128::from(len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "seek outside slice bounds",
                    ));
                }
                res as u64
            }
            SeekFrom::Current(delta) => {
                let res = i128::from(self.pos.get()) + i128::from(delta);
                if res < 0 || res > i128::from(len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "seek outside slice bounds",
                    ));
                }
                res as u64
            }
        };
        if next > len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek past slice end",
            ));
        }
        self.inner
            .borrow_mut()
            .seek(SeekFrom::Start(self.start_byte + next))?;
        self.pos.set(next);
        Ok(next)
    }
}

impl<T: Read + Write + Seek> BlockBacking for SliceBlockBacking<T> {
    fn byte_len(&self) -> u64 {
        self.len()
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let total = self.len();
            let sec = u64::from(self.sector_size);
            if !offset.is_multiple_of(sec) || !(dst.len() as u64).is_multiple_of(sec) {
                return Err(Errno::EINVAL);
            }
            if offset > total {
                return Err(Errno::EIO);
            }
            if dst.is_empty() || offset == total {
                return Ok(0);
            }
            let want = dst
                .len()
                .min(usize::try_from(total - offset).unwrap_or(usize::MAX));
            let abs_off = self.start_byte.checked_add(offset).ok_or(Errno::EIO)?;
            let mut inner = self.inner.borrow_mut();
            inner
                .seek(SeekFrom::Start(abs_off))
                .map_err(|_| Errno::EIO)?;
            let mut done = 0usize;
            while done < want {
                match inner.read(&mut dst[done..want]) {
                    Ok(0) => return Err(Errno::EIO),
                    Ok(n) => done += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(Errno::EIO),
                }
            }
            Ok(done)
        })
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            let total = self.len();
            let sec = u64::from(self.sector_size);
            if !offset.is_multiple_of(sec) || !(src.len() as u64).is_multiple_of(sec) {
                return Err(Errno::EINVAL);
            }
            if offset > total {
                return Err(Errno::EIO);
            }
            if src.is_empty() {
                return Ok(0);
            }
            if offset
                .checked_add(src.len() as u64)
                .is_none_or(|end| end > total)
            {
                return Err(Errno::ENOSPC);
            }
            let abs_off = self.start_byte.checked_add(offset).ok_or(Errno::ENOSPC)?;
            let mut inner = self.inner.borrow_mut();
            inner
                .seek(SeekFrom::Start(abs_off))
                .map_err(|_| Errno::EIO)?;
            let mut done = 0usize;
            while done < src.len() {
                match inner.write(&src[done..]) {
                    Ok(0) => return Err(Errno::EIO),
                    Ok(n) => done += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(Errno::EIO),
                }
            }
            Ok(done)
        })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.read_only {
                return Ok(());
            }
            self.inner.borrow_mut().flush().map_err(|_| Errno::EIO)
        })
    }
}

pub(crate) fn decode_partition_entries(
    hdr: &RawGptHeader,
    array: &[u8],
) -> Result<Vec<GptPartition>> {
    let mut partitions = Vec::new();
    let entry_size = hdr.entry_size as usize;
    for idx in 0..hdr.num_entries {
        let off = (idx as usize) * entry_size;
        let raw = &array[off..off + entry_size];
        let type_guid = GptGuid::from_efi_bytes(raw[0..16].try_into().map_err(|_| Errno::EIO)?);
        if type_guid.is_zero() {
            continue;
        }
        let unique_guid =
            GptGuid::from_efi_bytes(raw[16..32].try_into().map_err(|_| Errno::EIO)?);
        let first_lba = u64::from_le_bytes(raw[32..40].try_into().map_err(|_| Errno::EIO)?);
        let last_lba = u64::from_le_bytes(raw[40..48].try_into().map_err(|_| Errno::EIO)?);
        let attributes = u64::from_le_bytes(raw[48..56].try_into().map_err(|_| Errno::EIO)?);
        let name = decode_utf16le_name(&raw[56..128])?;
        if unique_guid.is_zero()
            || first_lba > last_lba
            || first_lba < hdr.first_usable_lba
            || last_lba > hdr.last_usable_lba
        {
            return Err(Errno::EIO);
        }
        partitions.push(GptPartition {
            index: idx,
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
        });
    }
    Ok(partitions)
}

pub(crate) fn encode_protective_mbr(total_lbas: u64) -> [u8; GPT_SECTOR_SIZE as usize] {
    let mut mbr = [0u8; GPT_SECTOR_SIZE as usize];
    let size_lba = total_lbas.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    let p0 = &mut mbr[446..462];
    p0[0] = 0x00; // non-bootable
    p0[1..4].copy_from_slice(&[0x00, 0x02, 0x00]); // Starting CHS (LBA 1)
    p0[4] = 0xEE; // GPT Protective MBR
    p0[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]); // Ending CHS
    p0[8..12].copy_from_slice(&1u32.to_le_bytes()); // Starting LBA = 1
    p0[12..16].copy_from_slice(&size_lba.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

pub(crate) fn validate_protective_mbr(mbr: &[u8; GPT_SECTOR_SIZE as usize]) -> Result<()> {
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Err(Errno::EIO);
    }
    let has_gpt_protective = (0..4).any(|i| {
        let off = 446 + i * 16;
        let os_type = mbr[off + 4];
        let start_lba = u32::from_le_bytes([
            mbr[off + 8],
            mbr[off + 9],
            mbr[off + 10],
            mbr[off + 11],
        ]);
        let size_lba = u32::from_le_bytes([
            mbr[off + 12],
            mbr[off + 13],
            mbr[off + 14],
            mbr[off + 15],
        ]);
        os_type == 0xEE && start_lba == 1 && size_lba > 0
    });
    if !has_gpt_protective {
        return Err(Errno::EIO);
    }
    Ok(())
}

pub(crate) fn encode_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: GptGuid,
    partition_entry_lba: u64,
    array_crc32: u32,
) -> [u8; GPT_SECTOR_SIZE as usize] {
    let mut hdr = [0u8; GPT_SECTOR_SIZE as usize];
    hdr[0..8].copy_from_slice(&GPT_SIGNATURE);
    hdr[8..12].copy_from_slice(&GPT_REVISION_1_0.to_le_bytes());
    hdr[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());
    // [16..20] header CRC32 (computed below with zeros here)
    // [20..24] reserved = 0
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(&disk_guid.to_efi_bytes());
    hdr[72..80].copy_from_slice(&partition_entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&GPT_ENTRY_COUNT.to_le_bytes());
    hdr[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
    hdr[88..92].copy_from_slice(&array_crc32.to_le_bytes());

    let crc = crc32_ieee(&hdr[..GPT_HEADER_SIZE as usize]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

pub(crate) fn decode_gpt_header(sec: &[u8; GPT_SECTOR_SIZE as usize]) -> Result<RawGptHeader> {
    if sec[0..8] != GPT_SIGNATURE {
        return Err(Errno::EIO);
    }
    let revision = u32::from_le_bytes(sec[8..12].try_into().map_err(|_| Errno::EIO)?);
    if revision != GPT_REVISION_1_0 {
        return Err(Errno::EIO);
    }
    let header_size = u32::from_le_bytes(sec[12..16].try_into().map_err(|_| Errno::EIO)?);
    if header_size < GPT_HEADER_SIZE || header_size as usize > GPT_SECTOR_SIZE as usize {
        return Err(Errno::EIO);
    }
    let stored_crc = u32::from_le_bytes(sec[16..20].try_into().map_err(|_| Errno::EIO)?);
    let reserved = u32::from_le_bytes(sec[20..24].try_into().map_err(|_| Errno::EIO)?);
    if reserved != 0 {
        return Err(Errno::EIO);
    }
    let mut crc_buf = sec[..header_size as usize].to_vec();
    crc_buf[16..20].fill(0);
    if crc32_ieee(&crc_buf) != stored_crc {
        return Err(Errno::EIO);
    }

    let my_lba = u64::from_le_bytes(sec[24..32].try_into().map_err(|_| Errno::EIO)?);
    let alternate_lba = u64::from_le_bytes(sec[32..40].try_into().map_err(|_| Errno::EIO)?);
    let first_usable_lba = u64::from_le_bytes(sec[40..48].try_into().map_err(|_| Errno::EIO)?);
    let last_usable_lba = u64::from_le_bytes(sec[48..56].try_into().map_err(|_| Errno::EIO)?);
    let disk_guid = GptGuid::from_efi_bytes(sec[56..72].try_into().map_err(|_| Errno::EIO)?);
    let partition_entry_lba = u64::from_le_bytes(sec[72..80].try_into().map_err(|_| Errno::EIO)?);
    let num_entries = u32::from_le_bytes(sec[80..84].try_into().map_err(|_| Errno::EIO)?);
    let entry_size = u32::from_le_bytes(sec[84..88].try_into().map_err(|_| Errno::EIO)?);
    let array_crc32 = u32::from_le_bytes(sec[88..92].try_into().map_err(|_| Errno::EIO)?);

    Ok(RawGptHeader {
        header_size,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        partition_entry_lba,
        num_entries,
        entry_size,
        array_crc32,
    })
}

fn validate_utf16le_name(name: &str) -> Result<()> {
    if name.contains('\0') {
        return Err(Errno::EINVAL);
    }
    if name.encode_utf16().count() > GPT_NAME_MAX_UTF16_UNITS {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn encode_utf16le_name(name: &str, out: &mut [u8]) -> Result<()> {
    validate_utf16le_name(name)?;
    out.fill(0);
    for (i, unit) in name.encode_utf16().enumerate() {
        let off = i * 2;
        out[off..off + 2].copy_from_slice(&unit.to_le_bytes());
    }
    Ok(())
}

fn decode_utf16le_name(raw: &[u8]) -> Result<String> {
    if raw.len() != GPT_NAME_MAX_UTF16_UNITS * 2 {
        return Err(Errno::EIO);
    }
    let mut units = Vec::with_capacity(GPT_NAME_MAX_UTF16_UNITS);
    let (chunks, _) = raw.as_chunks::<2>();
    for &[lo, hi] in chunks {
        let u = u16::from_le_bytes([lo, hi]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16(&units).map_err(|_| Errno::EIO)
}

fn align_up_lba(val: u64, align: u64) -> Result<u64> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem).ok_or(Errno::ENOSPC)
    }
}

fn align_down_block_lbas(lbas: u64) -> u64 {
    lbas - (lbas % GPT_BLOCK_ALIGN_LBAS)
}

fn bytes_to_lbas_ceil_block(bytes: u64) -> u64 {
    let raw_lbas = bytes.div_ceil(GPT_SECTOR_SIZE);
    let rem = raw_lbas % GPT_BLOCK_ALIGN_LBAS;
    if rem == 0 {
        raw_lbas
    } else {
        raw_lbas.saturating_add(GPT_BLOCK_ALIGN_LBAS - rem)
    }
}

fn bytes_to_lbas_floor_block(bytes: u64) -> u64 {
    align_down_block_lbas(bytes / GPT_SECTOR_SIZE)
}

fn pad_bytes_to_lbas(bytes: u64) -> u64 {
    if bytes == 0 {
        0
    } else {
        bytes_to_lbas_ceil_block(bytes)
    }
}

fn read_lba_exact<R: Read + Seek>(
    reader: &mut R,
    lba: u64,
    dst: &mut [u8; GPT_SECTOR_SIZE as usize],
) -> Result<()> {
    let off = lba.checked_mul(GPT_SECTOR_SIZE).ok_or(Errno::EIO)?;
    read_exact_at(reader, off, dst)
}

fn read_exact_at<R: Read + Seek>(reader: &mut R, offset: u64, dst: &mut [u8]) -> Result<()> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|_| Errno::EIO)?;
    reader.read_exact(dst).map_err(|_| Errno::EIO)
}

fn write_lba_exact<W: Write + Seek>(
    writer: &mut W,
    lba: u64,
    src: &[u8; GPT_SECTOR_SIZE as usize],
) -> Result<()> {
    let off = lba.checked_mul(GPT_SECTOR_SIZE).ok_or(Errno::EIO)?;
    write_exact_at(writer, off, src)
}

fn write_exact_at<W: Write + Seek>(writer: &mut W, offset: u64, src: &[u8]) -> Result<()> {
    writer
        .seek(SeekFrom::Start(offset))
        .map_err(|_| Errno::EIO)?;
    writer.write_all(src).map_err(|_| Errno::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_store::{format_block_store, open_block_store};
    use crate::fs::{CowFs, CowFsConfig, CowFsOpenMode};
    use crate::fsck::verify_volume;
    use abi::fs::{OpenOptions, Timespec, WriteAt};
    use cowtree::{VolumeId, WriterMode};
    use std::io::Cursor;
    use std::rc::Rc;
    use vfs::{Cred, Filesystem, now_or_never};

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn crc32_ieee_matches_standard_vector_and_guid_mixed_endian_round_trips() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);

        // ESP GUID mixed-endian verification per UEFI Spec Appendix A.
        assert_eq!(
            GPT_TYPE_ESP.to_uuid_string(),
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        );
        assert_eq!(
            GPT_TYPE_ESP.to_efi_bytes(),
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
                0xc9, 0x3b
            ]
        );
        assert_eq!(
            GptGuid::from_efi_bytes(GPT_TYPE_ESP.to_efi_bytes()),
            GPT_TYPE_ESP
        );

        for (name, guid) in [
            ("esp", GPT_TYPE_ESP),
            ("root", GPT_TYPE_ROOT),
            ("usr", GPT_TYPE_USR),
            ("var", GPT_TYPE_VAR),
            ("home", GPT_TYPE_HOME),
            ("swap", GPT_TYPE_SWAP),
            ("linux-generic", GPT_TYPE_LINUX_GENERIC),
        ] {
            assert_eq!(GptGuid::for_dps_name(name), Some(guid));
            assert_eq!(guid.dps_name(), Some(name));
            assert_eq!(GptGuid::parse(&guid.to_uuid_string()).unwrap(), guid);
        }
        assert_eq!(GPT_ATTR_FACTORY_RESET, 1u64 << 59);
    }

    #[test]
    fn create_add_dps_partitions_write_reopen_and_verify_mbr_and_backup_header() {
        let disk_guid = GptGuid::parse("11223344-5566-4777-8899-aabbccddeeff").unwrap();
        let esp_uid = GptGuid::parse("aaaaaaaa-1111-4111-8111-111111111111").unwrap();
        let root_uid = GptGuid::parse("bbbbbbbb-2222-4222-8222-222222222222").unwrap();
        let var_uid = GptGuid::parse("cccccccc-3333-4333-8333-333333333333").unwrap();

        let disk_bytes = 16 * MIB;
        let mut disk = GptDisk::create_empty(disk_bytes, disk_guid).unwrap();
        assert_eq!(disk.total_lbas(), disk_bytes / 512);
        assert_eq!(disk.first_usable_lba(), 34);
        assert_eq!(disk.last_usable_lba(), disk_bytes / 512 - 34);

        disk.add_partition(GPT_TYPE_ESP, esp_uid, 2048, 6143, 0, "ESP")
            .unwrap();
        disk.add_partition(
            GPT_TYPE_ROOT,
            root_uid,
            6144,
            16383,
            GPT_ATTR_READ_ONLY,
            "root-x86-64",
        )
        .unwrap();
        disk.add_partition(
            GPT_TYPE_VAR,
            var_uid,
            16384,
            30719,
            GPT_ATTR_FACTORY_RESET,
            "var-data-日本語",
        )
        .unwrap();

        let mut img = Cursor::new(vec![0u8; disk_bytes as usize]);
        disk.write_to(&mut img).unwrap();

        // Verify Protective MBR bytes directly.
        let raw = img.get_ref();
        assert_eq!(&raw[510..512], &[0x55, 0xAA]);
        assert_eq!(raw[446 + 4], 0xEE);
        assert_eq!(u32::from_le_bytes(raw[446 + 8..446 + 12].try_into().unwrap()), 1);

        // Verify Primary Header at LBA 1 and Backup Header at last_lba.
        let last_lba = (disk_bytes / 512) - 1;
        let primary_off = 512usize;
        let backup_off = (last_lba * 512) as usize;
        assert_eq!(&raw[primary_off..primary_off + 8], b"EFI PART");
        assert_eq!(&raw[backup_off..backup_off + 8], b"EFI PART");
        assert_eq!(
            u64::from_le_bytes(raw[backup_off + 24..backup_off + 32].try_into().unwrap()),
            last_lba
        );
        assert_eq!(
            u64::from_le_bytes(raw[backup_off + 32..backup_off + 40].try_into().unwrap()),
            1
        );

        // Reopen & verify round-trip fidelity (GUIDs, UTF-16LE names, attributes, LBAs).
        let reopened = GptDisk::open(&mut img).unwrap();
        assert_eq!(reopened.disk_guid(), disk_guid);
        assert_eq!(reopened.partitions().len(), 3);
        assert!(!reopened.needs_backup_relocation());

        let var = reopened.find_by_unique_guid(&var_uid).unwrap();
        assert_eq!(var.type_guid, GPT_TYPE_VAR);
        assert_eq!(var.name, "var-data-日本語");
        assert!(var.is_factory_reset());
        assert!(!var.is_read_only());
        assert_eq!(var.start_byte(), 16384 * 512);
        assert_eq!(var.byte_len(), 7 * MIB);

        let root = reopened.find_by_type(&GPT_TYPE_ROOT).next().unwrap();
        assert!(root.is_read_only());
        assert!(!root.is_factory_reset());
    }

    #[test]
    fn reject_overlapping_partitions_and_corrupt_primary_or_backup_crc() {
        let disk_guid = GptGuid::parse("11223344-5566-4777-8899-aabbccddeeff").unwrap();
        let u1 = GptGuid::parse("00000001-0000-4000-8000-000000000001").unwrap();
        let u2 = GptGuid::parse("00000002-0000-4000-8000-000000000002").unwrap();
        let u3 = GptGuid::parse("00000003-0000-4000-8000-000000000003").unwrap();

        let disk_bytes = 8 * MIB;
        let mut disk = GptDisk::create_empty(disk_bytes, disk_guid).unwrap();
        disk.add_partition(GPT_TYPE_ROOT, u1, 2048, 6143, 0, "root")
            .unwrap();

        // Overlapping ranges are rejected immediately.
        assert_eq!(
            disk.add_partition(GPT_TYPE_VAR, u2, 6143, 8191, 0, "overlap-edge"),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            disk.add_partition(GPT_TYPE_VAR, u2, 3000, 4000, 0, "overlap-inside"),
            Err(Errno::EINVAL)
        );
        // Duplicate unique GUID rejected with EEXIST.
        assert_eq!(
            disk.add_partition(GPT_TYPE_VAR, u1, 6144, 8191, 0, "dup-guid"),
            Err(Errno::EEXIST)
        );
        // Overly long UTF-16LE name (> 36 code units) rejected.
        assert_eq!(
            disk.add_partition(GPT_TYPE_VAR, u3, 6144, 8191, 0, "x".repeat(37)),
            Err(Errno::EINVAL)
        );

        let mut base = vec![0u8; disk_bytes as usize];
        disk.write_to(&mut Cursor::new(&mut base)).unwrap();

        // 1. Corrupt primary header CRC -> rejected with EIO.
        let mut bad_primary = base.clone();
        bad_primary[512 + 16] ^= 0xFF;
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&mut bad_primary)),
            Err(Errno::EIO)
        );

        // 2. Corrupt primary partition array byte -> array CRC mismatch -> EIO.
        let mut bad_array = base.clone();
        bad_array[1024 + 60] ^= 0x01;
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&mut bad_array)),
            Err(Errno::EIO)
        );

        // 3. Corrupt backup header CRC -> rejected with EIO.
        let mut bad_backup = base.clone();
        let backup_off = (disk_bytes - 512) as usize;
        bad_backup[backup_off + 16] ^= 0x55;
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&mut bad_backup)),
            Err(Errno::EIO)
        );

        // 4. Corrupt protective MBR signature -> rejected with EIO.
        let mut bad_mbr = base.clone();
        bad_mbr[510] = 0x00;
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&mut bad_mbr)),
            Err(Errno::EIO)
        );

        // 5. Craft overlapping entries directly on disk with valid CRCs -> rejected on open!
        let mut crafted = base;
        let slot1 = 1024 + 128;
        crafted[slot1..slot1 + 16].copy_from_slice(&GPT_TYPE_VAR.to_efi_bytes());
        crafted[slot1 + 16..slot1 + 32].copy_from_slice(&u2.to_efi_bytes());
        crafted[slot1 + 32..slot1 + 40].copy_from_slice(&4096u64.to_le_bytes()); // overlaps u1!
        crafted[slot1 + 40..slot1 + 48].copy_from_slice(&8191u64.to_le_bytes());
        let new_array = crafted[1024..1024 + 16_384].to_vec();
        let new_array_crc = crc32_ieee(&new_array);
        let backup_array_off = ((disk_bytes / 512 - 33) * 512) as usize;
        crafted[backup_array_off..backup_array_off + 16_384].copy_from_slice(&new_array);
        for hdr_off in [512usize, (disk_bytes - 512) as usize] {
            crafted[hdr_off + 88..hdr_off + 92].copy_from_slice(&new_array_crc.to_le_bytes());
            crafted[hdr_off + 16..hdr_off + 20].fill(0);
            let hc = crc32_ieee(&crafted[hdr_off..hdr_off + 92]);
            crafted[hdr_off + 16..hdr_off + 20].copy_from_slice(&hc.to_le_bytes());
        }
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&mut crafted)),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn plan_and_apply_partitions_honors_weights_caps_growth_and_backup_relocation() {
        let disk_guid = GptGuid::parse("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d").unwrap();
        let mut disk = GptDisk::create_empty(16 * MIB, disk_guid).unwrap();

        let mut esp_spec = GptPartitionSpec::new(GPT_TYPE_ESP, "esp");
        esp_spec.size_min_bytes = Some(2 * MIB);
        esp_spec.size_max_bytes = Some(2 * MIB);
        esp_spec.weight = 0;

        let mut root_spec = GptPartitionSpec::new(GPT_TYPE_ROOT, "root");
        root_spec.size_min_bytes = Some(4 * MIB);
        root_spec.size_max_bytes = Some(5 * MIB);
        root_spec.weight = 1000;
        root_spec.attributes = GPT_ATTR_READ_ONLY;

        let mut var_spec = GptPartitionSpec::new(GPT_TYPE_VAR, "var");
        var_spec.size_min_bytes = Some(2 * MIB);
        var_spec.weight = 3000;
        var_spec.attributes = GPT_ATTR_FACTORY_RESET;

        let specs = vec![esp_spec, root_spec, var_spec];

        // Dry-run plan does not mutate `disk`.
        let dry = disk.plan_partitions(&specs).unwrap();
        assert!(disk.partitions().is_empty());
        assert_eq!(dry.len(), 3);
        assert!(dry.iter().all(|e| e.action == GptPlanAction::Create));

        // Apply plan and check exact constraints.
        let applied = disk.plan_and_apply_partitions(&specs).unwrap();
        assert_eq!(applied, dry);
        assert_eq!(applied[0].partition.first_lba, GPT_ALIGN_LBAS);
        assert_eq!(applied[0].partition.byte_len(), 2 * MIB);
        assert_eq!(applied[1].partition.first_lba % GPT_ALIGN_LBAS, 0);
        assert_eq!(applied[1].partition.byte_len(), 5 * MIB); // hit size_max_bytes cap
        assert_eq!(applied[2].partition.first_lba % GPT_ALIGN_LBAS, 0);
        assert!(applied[2].partition.byte_len() > 7 * MIB); // absorbed surplus
        assert_eq!(applied[2].partition.byte_len() % 4096, 0);
        assert!(applied[2].partition.is_factory_reset());

        // Re-running plan_and_apply_partitions is strictly idempotent.
        let second = disk.plan_and_apply_partitions(&specs).unwrap();
        assert!(second.iter().all(|e| e.action == GptPlanAction::Unchanged));

        // Write 16 MiB image, format a live CowFs BlockStore inside the `var` partition slice!
        let mut img = vec![0u8; (16 * MIB) as usize];
        disk.write_to(&mut Cursor::new(&mut img)).unwrap();

        let var_part = applied[2].partition.clone();
        let vol = VolumeId("var-gpt-vol".into());
        let now = Timespec { sec: 200, nsec: 0 };
        img = now_or_never(async {
            let slice = Rc::new(
                SliceBlockBacking::from_partition(Cursor::new(img), &var_part, 4096, false)
                    .unwrap(),
            );
            let store = Rc::new(format_block_store(Rc::clone(&slice), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            drop(store);
            Rc::try_unwrap(slice)
                .ok()
                .expect("unique slice rc")
                .into_inner()
                .into_inner()
        })
        .unwrap();

        // Grow the raw disk image from 16 MiB -> 32 MiB!
        img.resize((32 * MIB) as usize, 0);

        // Open grown image -> detects backup GPT relocation need, verifies old backup GPT intact!
        let mut grown_disk = GptDisk::open(&mut Cursor::new(&mut img)).unwrap();
        assert!(grown_disk.needs_backup_relocation());
        assert_eq!(grown_disk.disk_size_bytes(), 32 * MIB);

        // Re-run plan_and_apply_partitions -> ESP & Root stay untouched, Var grows into +16 MiB!
        let grow_plan = grown_disk.plan_and_apply_partitions(&specs).unwrap();
        assert_eq!(grow_plan[0].action, GptPlanAction::Unchanged);
        assert_eq!(grow_plan[1].action, GptPlanAction::Unchanged);
        assert_eq!(grow_plan[2].action, GptPlanAction::Grow);
        assert_eq!(grow_plan[2].old_byte_len, Some(var_part.byte_len()));
        assert_eq!(grow_plan[2].partition.first_lba, var_part.first_lba);
        assert!(grow_plan[2].partition.byte_len() >= var_part.byte_len() + 15 * MIB);

        // Write relocated Backup GPT to end of 32 MiB image and reopen cleanly!
        grown_disk.write_to(&mut Cursor::new(&mut img)).unwrap();
        let reopened = GptDisk::open(&mut Cursor::new(&mut img)).unwrap();
        assert!(!reopened.needs_backup_relocation());
        assert_eq!(reopened.disk_size_bytes(), 32 * MIB);
        let grown_var = reopened.find_by_unique_guid(&var_part.unique_guid).unwrap();
        assert_eq!(grown_var.byte_len(), grow_plan[2].partition.byte_len());

        // Grow BlockStore inside the extended partition slice and verify fsck!
        img = now_or_never(async {
            let slice = Rc::new(
                SliceBlockBacking::from_partition(Cursor::new(img), grown_var, 4096, false)
                    .unwrap(),
            );
            let store = Rc::new(open_block_store(Rc::clone(&slice)).await.unwrap());
            assert_eq!(store.total_bytes(), var_part.byte_len());
            let new_size = store.grow_to(grown_var.byte_len()).await.unwrap();
            assert_eq!(new_size, grown_var.byte_len());

            let fs = CowFs::open(
                store.clone(),
                store.clone(),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_browser(Rc::new(move || now)),
            )
            .await
            .unwrap();
            let mut rw = OpenOptions::new();
            rw.read(true).write(true);
            let (_, fd) = fs
                .create(&Cred::root(), &fs.root(), "grown.txt", 0o644, &rw)
                .await
                .unwrap();
            let _ = fs
                .write_at(&fd, b"stored-in-grown-gpt-partition", WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fd).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();
            drop(fs);

            let report = verify_volume(&*store, &*store, &vol).await.unwrap();
            assert!(report.ok, "fsck failed: {:?}", report.errors);
            drop(store);
            Rc::try_unwrap(slice)
                .ok()
                .expect("unique slice rc")
                .into_inner()
                .into_inner()
        })
        .unwrap();

        // Final GPT reopen verifies writing inside the partition NEVER touched GPT headers!
        let verified_gpt = GptDisk::open(&mut Cursor::new(&mut img)).unwrap();
        assert_eq!(verified_gpt.partitions().len(), 3);
    }

    #[test]
    fn slice_block_backing_strictly_bounds_read_write_seek_and_block_io() {
        let mut backing = vec![0xAAu8; 32 * 1024];
        {
            let mut slice = SliceBlockBacking::new(
                Cursor::new(&mut backing[..]),
                8192,
                16384,
                4096,
                false,
            )
            .unwrap();
            assert_eq!(slice.len(), 8192);

            // Seek bounds.
            assert_eq!(slice.seek(SeekFrom::End(0)).unwrap(), 8192);
            assert!(slice.seek(SeekFrom::Start(8193)).is_err());
            assert!(slice.seek(SeekFrom::Current(1)).is_err());
            assert!(slice.seek(SeekFrom::End(-8193)).is_err());

            // Write at end fails cleanly without touching bytes outside [8192, 16384).
            assert_eq!(
                slice.write(b"nope").unwrap_err().kind(),
                io::ErrorKind::WriteZero
            );

            // Fill entire slice via Write + Read back.
            slice.seek(SeekFrom::Start(0)).unwrap();
            let pattern = vec![0x55u8; 8192];
            slice.write_all(&pattern).unwrap();
            Write::flush(&mut slice).unwrap();

            // BlockBacking read_at / write_at enforce bounds and sector alignment.
            now_or_never(async {
                let mut out = vec![0u8; 4096];
                assert_eq!(slice.read_at(4096, &mut out).await.unwrap(), 4096);
                assert!(out.iter().all(|&b| b == 0x55));
                assert_eq!(slice.read_at(1, &mut out).await, Err(Errno::EINVAL));
                assert_eq!(
                    slice.write_at(4096, &vec![0x11u8; 8192]).await,
                    Err(Errno::ENOSPC)
                );
            })
            .unwrap();
        }
        // Guard bytes before 8192 and after 16384 are 100% untouched.
        assert!(backing[..8192].iter().all(|&b| b == 0xAA));
        assert!(backing[8192..16384].iter().all(|&b| b == 0x55));
        assert!(backing[16384..].iter().all(|&b| b == 0xAA));
    }
}
