//! Linux LUKS2 binary header and JSON metadata parsing, validation, and serialization.
//!
//! Strictly conforms to the Linux LUKS2 On-Disk Format Specification (compatible with
//! `cryptsetup 2.8.9`), with dual-header (`LUKS\xba\xbe` primary / `SKUL\xba\xbe` secondary)
//! checksum validation, `seqid` preference, corrupt-copy fallback, and overflow-checked region
//! overlap enforcement.

use crate::Luks2Error;
use crate::af::{AfHash, DEFAULT_AF_STRIPES, MAX_AF_STRIPES, af_split_len};
use crate::cipher::{CIPHER_AES_XTS_PLAIN64, KEYSLOT_SECTOR_SIZE, XTS_AES256_KEY_LEN};
use crate::kdf::{KdfParams, validate_pbkdf2_hash};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{Read, Seek, SeekFrom};
use subtle::ConstantTimeEq;

/// Primary binary header magic (`"LUKS\xba\xbe"`).
pub const LUKS2_MAGIC_PRIMARY: [u8; 6] = [0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe];
/// Secondary binary header magic (`"SKUL\xba\xbe"`).
pub const LUKS2_MAGIC_SECONDARY: [u8; 6] = [0x53, 0x4b, 0x55, 0x4c, 0xba, 0xbe];

/// LUKS2 header format version (`2`).
pub const LUKS2_VERSION: u16 = 2;

/// Fixed size of the LUKS2 binary header (`4096` bytes).
pub const LUKS2_BIN_HDR_LEN: usize = 4096;

/// Default total size of a single LUKS2 metadata area (binary header + JSON area = `16 KiB`).
pub const DEFAULT_HDR_SIZE: u64 = 16_384;
/// Default JSON metadata area size (`16 KiB - 4 KiB = 12 KiB`).
pub const DEFAULT_JSON_SIZE: u64 = DEFAULT_HDR_SIZE - LUKS2_BIN_HDR_LEN as u64;

/// Valid LUKS2 header area sizes (powers of 2 from 16 KiB through 4 MiB, per LUKS2 spec).
pub const VALID_HDR_SIZES: [u64; 9] = [
    16_384,    // 16 KiB
    32_768,    // 32 KiB
    65_536,    // 64 KiB
    131_072,   // 128 KiB
    262_144,   // 256 KiB
    524_288,   // 512 KiB
    1_048_576, // 1 MiB
    2_097_152, // 2 MiB
    4_194_304, // 4 MiB
];

/// Maximum permitted `keyslots_size` (`128 MiB`, matching LUKS2 specification upper bound).
pub const MAX_KEYSLOTS_AREA_SIZE: u64 = 128 * 1024 * 1024;

/// Maximum permitted single keyslot raw area size (`4 MiB`, DoS/OOM guard).
pub const MAX_SINGLE_KEYSLOT_AREA_SIZE: u64 = 4 * 1024 * 1024;

/// Maximum JSON object/array nesting depth accepted in LUKS2 metadata and token payloads.
pub const MAX_JSON_NESTING_DEPTH: usize = 64;

/// Standard Linux LUKS2 data offset (`16 MiB`) used for devices `>= 32 MiB`.
pub const STANDARD_DATA_OFFSET: u64 = 16 * 1024 * 1024;
/// Standard Linux LUKS2 keyslots area size (`16 MiB - 32 KiB = 16_744_448` bytes).
pub const STANDARD_KEYSLOTS_SIZE: u64 = STANDARD_DATA_OFFSET - 2 * DEFAULT_HDR_SIZE;

/// Compact spec-compliant LUKS2 data offset (`1 MiB`) used for smaller images (`< 32 MiB`).
pub const COMPACT_DATA_OFFSET: u64 = 1024 * 1024;
/// Compact spec-compliant keyslots area size (`1 MiB - 32 KiB = 1_015_808` bytes = `992 KiB`).
pub const COMPACT_KEYSLOTS_SIZE: u64 = COMPACT_DATA_OFFSET - 2 * DEFAULT_HDR_SIZE;

/// Threshold device size (`32 MiB`) below which compact 1 MiB header sizing is selected automatically.
pub const COMPACT_DEVICE_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Binary header field offsets and lengths.
const OFF_MAGIC: usize = 0x000;
const OFF_VERSION: usize = 0x006;
const OFF_HDR_SIZE: usize = 0x008;
const OFF_SEQID: usize = 0x010;
const OFF_LABEL: usize = 0x018;
const LEN_LABEL: usize = 48;
const OFF_CSUM_ALG: usize = 0x048;
const LEN_CSUM_ALG: usize = 32;
const OFF_SALT: usize = 0x068;
const LEN_SALT: usize = 64;
const OFF_UUID: usize = 0x0a8;
const LEN_UUID: usize = 40;
const OFF_SUBSYSTEM: usize = 0x0d0;
const LEN_SUBSYSTEM: usize = 48;
const OFF_HDR_OFFSET: usize = 0x100;
const OFF_PAD1: usize = 0x108;
const OFF_CSUM: usize = 0x1c0;
const LEN_CSUM: usize = 64;
const OFF_PAD2: usize = 0x200;

/// Supported binary header checksum algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumAlg {
    Sha256,
    Sha512,
}

impl ChecksumAlg {
    pub fn parse(name: &str) -> Result<Self, Luks2Error> {
        match name {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(Luks2Error::Unsupported(format!(
                "unsupported LUKS2 header checksum algorithm '{other}'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub fn compute(self, bin_hdr_zeroed_csum: &[u8; LUKS2_BIN_HDR_LEN], json_area: &[u8]) -> [u8; LEN_CSUM] {
        let mut out = [0u8; LEN_CSUM];
        match self {
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(bin_hdr_zeroed_csum);
                h.update(json_area);
                let digest = h.finalize();
                out[..32].copy_from_slice(&digest);
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                h.update(bin_hdr_zeroed_csum);
                h.update(json_area);
                let digest = h.finalize();
                out[..64].copy_from_slice(&digest);
            }
        }
        out
    }
}

/// Parsed 4096-byte LUKS2 binary header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryHeader {
    pub is_secondary: bool,
    pub version: u16,
    pub hdr_size: u64,
    pub seqid: u64,
    pub label: String,
    pub csum_alg: ChecksumAlg,
    pub salt: [u8; LEN_SALT],
    pub uuid: String,
    pub subsystem: String,
    pub hdr_offset: u64,
    pub csum: [u8; LEN_CSUM],
}

impl BinaryHeader {
    /// Serialize this binary header and compute its SHA-256/SHA-512 checksum over the combined
    /// 4096-byte binary header (with checksum field zeroed) and NUL-padded JSON area.
    pub fn serialize_with_json(&self, json_bytes: &[u8]) -> Result<Vec<u8>, Luks2Error> {
        if !VALID_HDR_SIZES.contains(&self.hdr_size) {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid LUKS2 hdr_size: {}",
                self.hdr_size
            )));
        }
        let json_area_len = (self.hdr_size as usize)
            .checked_sub(LUKS2_BIN_HDR_LEN)
            .ok_or_else(|| Luks2Error::InvalidArgument("hdr_size smaller than binary header".into()))?;
        // Spec requires at least one NUL byte terminator after JSON text.
        if json_bytes.len() >= json_area_len {
            return Err(Luks2Error::NoSpace(format!(
                "LUKS2 JSON metadata ({} bytes) exceeds JSON area capacity ({} bytes)",
                json_bytes.len(),
                json_area_len - 1
            )));
        }
        if json_bytes.contains(&0) {
            return Err(Luks2Error::InvalidArgument(
                "LUKS2 JSON metadata contains embedded NUL byte".into(),
            ));
        }

        let mut bin = [0u8; LUKS2_BIN_HDR_LEN];
        let magic = if self.is_secondary {
            LUKS2_MAGIC_SECONDARY
        } else {
            LUKS2_MAGIC_PRIMARY
        };
        bin[OFF_MAGIC..OFF_MAGIC + 6].copy_from_slice(&magic);
        bin[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&LUKS2_VERSION.to_be_bytes());
        bin[OFF_HDR_SIZE..OFF_HDR_SIZE + 8].copy_from_slice(&self.hdr_size.to_be_bytes());
        bin[OFF_SEQID..OFF_SEQID + 8].copy_from_slice(&self.seqid.to_be_bytes());
        write_nul_padded(&mut bin[OFF_LABEL..OFF_LABEL + LEN_LABEL], &self.label, "label")?;
        write_nul_padded(
            &mut bin[OFF_CSUM_ALG..OFF_CSUM_ALG + LEN_CSUM_ALG],
            self.csum_alg.as_str(),
            "csum_alg",
        )?;
        bin[OFF_SALT..OFF_SALT + LEN_SALT].copy_from_slice(&self.salt);
        write_nul_padded(&mut bin[OFF_UUID..OFF_UUID + LEN_UUID], &self.uuid, "uuid")?;
        write_nul_padded(
            &mut bin[OFF_SUBSYSTEM..OFF_SUBSYSTEM + LEN_SUBSYSTEM],
            &self.subsystem,
            "subsystem",
        )?;
        bin[OFF_HDR_OFFSET..OFF_HDR_OFFSET + 8].copy_from_slice(&self.hdr_offset.to_be_bytes());

        let mut json_area = vec![0u8; json_area_len];
        json_area[..json_bytes.len()].copy_from_slice(json_bytes);

        let csum = self.csum_alg.compute(&bin, &json_area);
        bin[OFF_CSUM..OFF_CSUM + LEN_CSUM].copy_from_slice(&csum);

        let mut full = Vec::with_capacity(self.hdr_size as usize);
        full.extend_from_slice(&bin);
        full.extend_from_slice(&json_area);
        Ok(full)
    }

    /// Parse a 4096-byte binary header buffer at `expected_offset` (without verifying checksum yet).
    pub fn parse_raw(
        raw: &[u8; LUKS2_BIN_HDR_LEN],
        expect_secondary: bool,
        expected_offset: u64,
    ) -> Result<Self, Luks2Error> {
        let expected_magic = if expect_secondary {
            LUKS2_MAGIC_SECONDARY
        } else {
            LUKS2_MAGIC_PRIMARY
        };
        if raw[OFF_MAGIC..OFF_MAGIC + 6] != expected_magic {
            return Err(Luks2Error::NotLuks2);
        }
        let version = u16::from_be_bytes([raw[OFF_VERSION], raw[OFF_VERSION + 1]]);
        if version != LUKS2_VERSION {
            return Err(Luks2Error::Unsupported(format!(
                "unsupported LUKS version {version} (expected 2)"
            )));
        }
        let hdr_size = u64::from_be_bytes(raw[OFF_HDR_SIZE..OFF_HDR_SIZE + 8].try_into().unwrap());
        if !VALID_HDR_SIZES.contains(&hdr_size) {
            return Err(Luks2Error::InvalidHeader(format!(
                "invalid LUKS2 hdr_size {hdr_size} (must be power of 2 in 16 KiB..=4 MiB)"
            )));
        }
        let seqid = u64::from_be_bytes(raw[OFF_SEQID..OFF_SEQID + 8].try_into().unwrap());
        if seqid == 0 {
            return Err(Luks2Error::InvalidHeader("LUKS2 seqid must be >= 1".into()));
        }
        let label = read_nul_padded_utf8(&raw[OFF_LABEL..OFF_LABEL + LEN_LABEL], "label")?;
        let csum_alg_str =
            read_nul_padded_utf8(&raw[OFF_CSUM_ALG..OFF_CSUM_ALG + LEN_CSUM_ALG], "csum_alg")?;
        let csum_alg = ChecksumAlg::parse(&csum_alg_str)?;

        let mut salt = [0u8; LEN_SALT];
        salt.copy_from_slice(&raw[OFF_SALT..OFF_SALT + LEN_SALT]);

        let uuid = read_nul_padded_utf8(&raw[OFF_UUID..OFF_UUID + LEN_UUID], "uuid")?;
        if uuid.is_empty() {
            return Err(Luks2Error::InvalidHeader("LUKS2 header uuid is empty".into()));
        }
        let subsystem =
            read_nul_padded_utf8(&raw[OFF_SUBSYSTEM..OFF_SUBSYSTEM + LEN_SUBSYSTEM], "subsystem")?;

        let hdr_offset =
            u64::from_be_bytes(raw[OFF_HDR_OFFSET..OFF_HDR_OFFSET + 8].try_into().unwrap());
        if hdr_offset != expected_offset {
            return Err(Luks2Error::InvalidHeader(format!(
                "LUKS2 hdr_offset {hdr_offset} does not match actual offset {expected_offset}"
            )));
        }
        if expect_secondary && hdr_offset != hdr_size {
            return Err(Luks2Error::InvalidHeader(format!(
                "secondary LUKS2 hdr_offset {hdr_offset} does not equal hdr_size {hdr_size}"
            )));
        }

        // Verify reserved padding bytes are zero per LUKS2 specification.
        if raw[OFF_PAD1..OFF_CSUM].iter().any(|&b| b != 0)
            || raw[OFF_PAD2..LUKS2_BIN_HDR_LEN].iter().any(|&b| b != 0)
        {
            return Err(Luks2Error::InvalidHeader(
                "non-zero bytes in reserved LUKS2 binary header padding".into(),
            ));
        }

        let mut csum = [0u8; LEN_CSUM];
        csum.copy_from_slice(&raw[OFF_CSUM..OFF_CSUM + LEN_CSUM]);

        Ok(Self {
            is_secondary: expect_secondary,
            version,
            hdr_size,
            seqid,
            label,
            csum_alg,
            salt,
            uuid,
            subsystem,
            hdr_offset,
            csum,
        })
    }
}

fn write_nul_padded(dst: &mut [u8], value: &str, field: &str) -> Result<(), Luks2Error> {
    let bytes = value.as_bytes();
    if bytes.contains(&0) {
        return Err(Luks2Error::InvalidArgument(format!(
            "LUKS2 header {field} contains NUL byte"
        )));
    }
    if bytes.len() >= dst.len() {
        return Err(Luks2Error::InvalidArgument(format!(
            "LUKS2 header {field} is too long ({} bytes, max {})",
            bytes.len(),
            dst.len() - 1
        )));
    }
    dst.fill(0);
    dst[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn read_nul_padded_utf8(src: &[u8], field: &str) -> Result<String, Luks2Error> {
    let nul_pos = src.iter().position(|&b| b == 0).ok_or_else(|| {
        Luks2Error::InvalidHeader(format!("LUKS2 header {field} is not NUL-terminated"))
    })?;
    if src[nul_pos..].iter().any(|&b| b != 0) {
        return Err(Luks2Error::InvalidHeader(format!(
            "LUKS2 header {field} has non-zero trailing bytes after NUL"
        )));
    }
    std::str::from_utf8(&src[..nul_pos])
        .map(str::to_string)
        .map_err(|_| Luks2Error::InvalidHeader(format!("LUKS2 header {field} is not valid UTF-8")))
}

/// Validate a lowercase RFC 4122 UUID string (`8-4-4-4-12` hex digits).
pub fn is_valid_uuid(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

/// Generate a fresh RFC 4122 version 4 lowercase UUID using `getrandom`.
pub fn generate_uuid_v4() -> Result<String, Luks2Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| Luks2Error::Rng(format!("getrandom failed generating UUID: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant RFC 4122
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

// ============================================================================
// LUKS2 JSON Metadata Schema
// ============================================================================

/// String-encoded `u64` serde helper matching Linux LUKS2 JSON metadata.
mod string_u64 {
    use super::*;

    pub fn serialize<S: Serializer>(val: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&val.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let raw = String::deserialize(d)?;
        parse_strict_u64(&raw).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn parse_strict_u64(raw: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid LUKS2 unsigned integer string '{raw}'"));
    }
    raw.parse::<u64>()
        .map_err(|_| format!("LUKS2 unsigned integer overflow '{raw}'"))
}

/// LUKS2 segment size: either `"dynamic"` or a stringified byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentSize {
    Dynamic,
    Fixed(u64),
}

impl Serialize for SegmentSize {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Dynamic => s.serialize_str("dynamic"),
            Self::Fixed(n) => s.serialize_str(&n.to_string()),
        }
    }
}

impl<'de> Deserialize<'de> for SegmentSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        if raw == "dynamic" {
            Ok(Self::Dynamic)
        } else {
            parse_strict_u64(&raw)
                .map(Self::Fixed)
                .map_err(serde::de::Error::custom)
        }
    }
}

/// Top-level LUKS2 JSON metadata object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Luks2Metadata {
    pub keyslots: BTreeMap<String, Keyslot>,
    #[serde(default)]
    pub tokens: BTreeMap<String, serde_json::Value>,
    pub segments: BTreeMap<String, Segment>,
    pub digests: BTreeMap<String, DigestEntry>,
    pub config: Luks2Config,
}

/// Keyslot priority per Linux LUKS2 On-Disk Format Specification (`0` = ignore, `1` = normal
/// [default when absent], `2` = prefer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyslotPriority {
    Ignore = 0,
    Normal = 1,
    Prefer = 2,
}

impl Serialize for KeyslotPriority {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for KeyslotPriority {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(d)?;
        match raw {
            0 => Ok(Self::Ignore),
            1 => Ok(Self::Normal),
            2 => Ok(Self::Prefer),
            other => Err(serde::de::Error::custom(format!(
                "invalid LUKS2 keyslot priority {other} (expected 0, 1, or 2)"
            ))),
        }
    }
}

/// A LUKS2 keyslot entry (`keyslots["<id>"]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keyslot {
    #[serde(rename = "type")]
    pub slot_type: String,
    pub key_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub af: Option<KeyslotAf>,
    pub area: KeyslotArea,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KeyslotKdf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<KeyslotPriority>,
}

/// Anti-forensic splitter object inside a `luks2` keyslot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyslotAf {
    #[serde(rename = "type")]
    pub af_type: String,
    pub stripes: u32,
    pub hash: String,
}

/// Keyslot binary area descriptor (`area`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyslotArea {
    #[serde(rename = "type")]
    pub area_type: String,
    #[serde(with = "string_u64")]
    pub offset: u64,
    #[serde(with = "string_u64")]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_size: Option<usize>,
}

/// Keyslot KDF descriptor (`kdf`) including base64-encoded salt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum KeyslotKdf {
    Argon2id {
        time: u32,
        memory: u32,
        cpus: u32,
        salt: String,
    },
    Argon2i {
        time: u32,
        memory: u32,
        cpus: u32,
        salt: String,
    },
    Pbkdf2 {
        hash: String,
        iterations: u32,
        salt: String,
    },
}

impl KeyslotKdf {
    /// Extract KDF parameters (without salt).
    pub fn params(&self) -> KdfParams {
        match self {
            Self::Argon2id {
                time, memory, cpus, ..
            } => KdfParams::Argon2id {
                time: *time,
                memory_kib: *memory,
                cpus: *cpus,
            },
            Self::Argon2i {
                time, memory, cpus, ..
            } => KdfParams::Argon2i {
                time: *time,
                memory_kib: *memory,
                cpus: *cpus,
            },
            Self::Pbkdf2 {
                hash, iterations, ..
            } => KdfParams::Pbkdf2 {
                hash: hash.clone(),
                iterations: *iterations,
            },
        }
    }

    /// Decode the base64-encoded salt.
    pub fn decode_salt(&self) -> Result<Vec<u8>, Luks2Error> {
        let raw = match self {
            Self::Argon2id { salt, .. }
            | Self::Argon2i { salt, .. }
            | Self::Pbkdf2 { salt, .. } => salt,
        };
        BASE64
            .decode(raw)
            .map_err(|e| Luks2Error::InvalidHeader(format!("invalid base64 KDF salt: {e}")))
    }

    /// Construct a `KeyslotKdf` from parameters and raw salt bytes.
    pub fn from_params(params: &KdfParams, salt: &[u8]) -> Self {
        let salt_b64 = BASE64.encode(salt);
        match params {
            KdfParams::Argon2id {
                time,
                memory_kib,
                cpus,
            } => Self::Argon2id {
                time: *time,
                memory: *memory_kib,
                cpus: *cpus,
                salt: salt_b64,
            },
            KdfParams::Argon2i {
                time,
                memory_kib,
                cpus,
            } => Self::Argon2i {
                time: *time,
                memory: *memory_kib,
                cpus: *cpus,
                salt: salt_b64,
            },
            KdfParams::Pbkdf2 { hash, iterations } => Self::Pbkdf2 {
                hash: hash.clone(),
                iterations: *iterations,
                salt: salt_b64,
            },
        }
    }
}

/// Data segment descriptor (`segments["<id>"]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    #[serde(rename = "type")]
    pub segment_type: String,
    #[serde(with = "string_u64")]
    pub offset: u64,
    pub size: SegmentSize,
    #[serde(default, with = "string_u64")]
    pub iv_tweak: u64,
    #[serde(default)]
    pub encryption: String,
    #[serde(default)]
    pub sector_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<Vec<String>>,
}

/// Volume key digest descriptor (`digests["<id>"]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestEntry {
    #[serde(rename = "type")]
    pub digest_type: String,
    pub keyslots: Vec<String>,
    pub segments: Vec<String>,
    pub hash: String,
    pub iterations: u32,
    pub salt: String,
    pub digest: String,
}

impl DigestEntry {
    pub fn decode_salt(&self) -> Result<Vec<u8>, Luks2Error> {
        BASE64
            .decode(&self.salt)
            .map_err(|e| Luks2Error::InvalidHeader(format!("invalid base64 digest salt: {e}")))
    }

    pub fn decode_digest(&self) -> Result<Vec<u8>, Luks2Error> {
        BASE64
            .decode(&self.digest)
            .map_err(|e| Luks2Error::InvalidHeader(format!("invalid base64 digest value: {e}")))
    }
}

/// Mandatory/optional LUKS2 requirements object inside `config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Luks2Requirements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandatory: Option<Vec<String>>,
}

/// Global LUKS2 configuration object (`config`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Luks2Config {
    #[serde(with = "string_u64")]
    pub json_size: u64,
    #[serde(with = "string_u64")]
    pub keyslots_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Luks2Requirements>,
}

/// Validated single header copy (binary header + parsed JSON metadata).
#[derive(Clone, Debug)]
pub struct ParsedHeaderCopy {
    pub binary: BinaryHeader,
    pub metadata: Luks2Metadata,
    pub raw_json: String,
}

/// Result of dual-header reading, validation, and active-copy selection.
#[derive(Clone, Debug)]
pub struct LoadedHeaders {
    pub active: ParsedHeaderCopy,
    pub primary_valid: bool,
    pub secondary_valid: bool,
    pub recovered_from_secondary: bool,
}

/// Compute the 4096-byte aligned raw keyslot area size for a given `key_size` and `stripes`.
pub fn aligned_keyslot_area_size(key_size: usize, stripes: u32) -> Result<u64, Luks2Error> {
    let af_len = af_split_len(key_size, stripes)? as u64;
    let rem = af_len % 4096;
    let aligned = if rem == 0 {
        af_len
    } else {
        af_len
            .checked_add(4096 - rem)
            .ok_or_else(|| Luks2Error::InvalidArgument("keyslot area size overflow".into()))?
    };
    if aligned > MAX_SINGLE_KEYSLOT_AREA_SIZE {
        return Err(Luks2Error::InvalidArgument(format!(
            "keyslot area size {aligned} exceeds cap {MAX_SINGLE_KEYSLOT_AREA_SIZE}"
        )));
    }
    Ok(aligned)
}

/// Validate a parsed binary header and JSON metadata together for structural, bounds, and
/// non-overlap invariants WITHOUT enforcing activation feature support.
///
/// Keeping structural validation separate from [`validate_header_support`] ensures dual-header
/// recovery reconciles primary and secondary `seqid`s FIRST so a valid newer header carrying
/// unsupported mandatory requirements, `dm-integrity`, or multi-segment layouts is never silently
/// downgraded to an older header copy.
pub fn validate_header_structure(
    binary: &BinaryHeader,
    metadata: &Luks2Metadata,
) -> Result<(), Luks2Error> {
    let expected_json_size = binary
        .hdr_size
        .checked_sub(LUKS2_BIN_HDR_LEN as u64)
        .ok_or_else(|| Luks2Error::InvalidHeader("hdr_size smaller than 4096".into()))?;
    if metadata.config.json_size != expected_json_size {
        return Err(Luks2Error::InvalidHeader(format!(
            "config.json_size ({}) != hdr_size - 4096 ({expected_json_size})",
            metadata.config.json_size
        )));
    }

    let keyslots_size = metadata.config.keyslots_size;
    if !keyslots_size.is_multiple_of(4096) || keyslots_size > MAX_KEYSLOTS_AREA_SIZE {
        return Err(Luks2Error::InvalidHeader(format!(
            "invalid config.keyslots_size {keyslots_size} (must be 4096-aligned and <= {MAX_KEYSLOTS_AREA_SIZE})"
        )));
    }

    let keyslots_start = binary
        .hdr_size
        .checked_mul(2)
        .ok_or_else(|| Luks2Error::InvalidHeader("2 * hdr_size overflow".into()))?;
    let keyslots_end = keyslots_start
        .checked_add(keyslots_size)
        .ok_or_else(|| Luks2Error::InvalidHeader("keyslots area end overflow".into()))?;

    // Track all allocated on-disk intervals [start, end) for overlap checks.
    let mut intervals: Vec<(u64, u64, String)> = Vec::new();
    intervals.push((0, binary.hdr_size, "primary header".into()));
    intervals.push((binary.hdr_size, keyslots_start, "secondary header".into()));

    for (slot_id, ks) in &metadata.keyslots {
        if !is_decimal_id(slot_id) {
            return Err(Luks2Error::InvalidHeader(format!(
                "invalid keyslot id '{slot_id}'"
            )));
        }
        let area_off = ks.area.offset;
        let area_size = ks.area.size;
        if ks.area.area_type == "raw" {
            if area_size == 0 || area_size > MAX_SINGLE_KEYSLOT_AREA_SIZE {
                return Err(Luks2Error::InvalidHeader(format!(
                    "keyslot {slot_id} area size {area_size} out of allowed range 1..={MAX_SINGLE_KEYSLOT_AREA_SIZE}"
                )));
            }
            if area_off % (KEYSLOT_SECTOR_SIZE as u64) != 0
                || area_size % (KEYSLOT_SECTOR_SIZE as u64) != 0
            {
                return Err(Luks2Error::InvalidHeader(format!(
                    "keyslot {slot_id} area offset/size must be 512-byte aligned"
                )));
            }
        }
        if area_size > 0 {
            let area_end = area_off
                .checked_add(area_size)
                .ok_or_else(|| Luks2Error::Overlap(format!("keyslot {slot_id} area overflow")))?;
            if area_off < keyslots_start || area_end > keyslots_end {
                return Err(Luks2Error::Overlap(format!(
                    "keyslot {slot_id} area [{area_off}, {area_end}) outside keyslots region [{keyslots_start}, {keyslots_end})"
                )));
            }
            intervals.push((area_off, area_end, format!("keyslot {slot_id}")));
        }

        if ks.slot_type == "luks2" {
            let af = ks.af.as_ref().ok_or_else(|| {
                Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing af object"))
            })?;
            if af.stripes == 0 || af.stripes > MAX_AF_STRIPES {
                return Err(Luks2Error::InvalidHeader(format!(
                    "keyslot {slot_id} af.stripes {} out of allowed range 1..={MAX_AF_STRIPES}",
                    af.stripes
                )));
            }
            if ks.area.area_type == "raw" {
                if ks.key_size == 0 {
                    return Err(Luks2Error::InvalidHeader(format!(
                        "keyslot {slot_id} key_size must be non-zero"
                    )));
                }
                let af_len = af_split_len(ks.key_size, af.stripes)? as u64;
                let af_padded = round_up_sector(af_len, KEYSLOT_SECTOR_SIZE as u64)?;
                if af_padded > area_size {
                    return Err(Luks2Error::InvalidHeader(format!(
                        "keyslot {slot_id} area size {area_size} smaller than required AF payload {af_padded}"
                    )));
                }
                if ks.area.encryption.is_none() {
                    return Err(Luks2Error::InvalidHeader(format!(
                        "keyslot {slot_id} missing area.encryption"
                    )));
                }
                if ks.area.key_size.is_none() {
                    return Err(Luks2Error::InvalidHeader(format!(
                        "keyslot {slot_id} missing area.key_size"
                    )));
                }
            }
            if ks.kdf.is_none() {
                return Err(Luks2Error::InvalidHeader(format!(
                    "keyslot {slot_id} missing kdf object"
                )));
            }
        }
    }

    if metadata.segments.is_empty() {
        return Err(Luks2Error::InvalidHeader("LUKS2 metadata has no segments".into()));
    }

    for (seg_id, seg) in &metadata.segments {
        if !is_decimal_id(seg_id) {
            return Err(Luks2Error::InvalidHeader(format!(
                "invalid segment id '{seg_id}'"
            )));
        }
        if seg.offset < keyslots_end {
            return Err(Luks2Error::Overlap(format!(
                "segment {seg_id} offset {} overlaps metadata/keyslots end {keyslots_end}",
                seg.offset
            )));
        }
        if seg.segment_type == "crypt" {
            if seg.sector_size == 0 {
                return Err(Luks2Error::InvalidHeader(format!(
                    "segment {seg_id} sector_size must be non-zero"
                )));
            }
            if seg.offset % (seg.sector_size as u64) != 0 {
                return Err(Luks2Error::InvalidHeader(format!(
                    "segment {seg_id} offset {} is not aligned to sector_size {}",
                    seg.offset, seg.sector_size
                )));
            }
        }
        let seg_end = match seg.size {
            SegmentSize::Dynamic => u64::MAX,
            SegmentSize::Fixed(len) => {
                if len == 0
                    || (seg.segment_type == "crypt"
                        && seg.sector_size > 0
                        && len % (seg.sector_size as u64) != 0)
                {
                    return Err(Luks2Error::InvalidHeader(format!(
                        "segment {seg_id} size {len} must be non-zero and sector-aligned"
                    )));
                }
                seg.offset.checked_add(len).ok_or_else(|| {
                    Luks2Error::Overlap(format!("segment {seg_id} offset + size overflow"))
                })?
            }
        };
        intervals.push((seg.offset, seg_end, format!("segment {seg_id}")));
    }

    // Check pairwise non-overlap across headers, keyslots, and data segments.
    intervals.sort_by_key(|(start, end, _)| (*start, *end));
    for pair in intervals.windows(2) {
        let (a_start, a_end, a_name) = &pair[0];
        let (b_start, _b_end, b_name) = &pair[1];
        if a_end > b_start {
            return Err(Luks2Error::Overlap(format!(
                "overlapping LUKS2 regions: {a_name} [{a_start}, {a_end}) overlaps {b_name} starting at {b_start}"
            )));
        }
    }

    // Validate digest references point to known keyslots and segments.
    for (dig_id, dig) in &metadata.digests {
        if !is_decimal_id(dig_id) {
            return Err(Luks2Error::InvalidHeader(format!(
                "invalid digest id '{dig_id}'"
            )));
        }
        for ks_id in &dig.keyslots {
            if !metadata.keyslots.contains_key(ks_id) {
                return Err(Luks2Error::InvalidHeader(format!(
                    "digest {dig_id} references missing keyslot '{ks_id}'"
                )));
            }
        }
        for seg_id in &dig.segments {
            if !metadata.segments.contains_key(seg_id) {
                return Err(Luks2Error::InvalidHeader(format!(
                    "digest {dig_id} references missing segment '{seg_id}'"
                )));
            }
        }
    }

    // Validate token IDs and basic LUKS2 token object structure (`"type"` string).
    // Reject leading-zero and out-of-range IDs consistently with `validate_token_id` (`R2-L2`).
    for (tok_id, tok_val) in &metadata.tokens {
        if !is_decimal_id(tok_id)
            || (tok_id.len() > 1 && tok_id.starts_with('0'))
            || tok_id.parse::<u32>().is_err()
        {
            return Err(Luks2Error::InvalidHeader(format!(
                "invalid token id '{tok_id}'"
            )));
        }
        validate_token_value_inner(tok_val, false).map_err(|msg| {
            Luks2Error::InvalidHeader(format!("invalid token '{tok_id}': {msg}"))
        })?;
    }

    Ok(())
}

/// Validate that a single `"luks2"` keyslot uses algorithms supported by `os-luks2`.
pub fn validate_keyslot_support(slot_id: &str, ks: &Keyslot) -> Result<(), Luks2Error> {
    if ks.area.area_type != "raw" {
        return Err(Luks2Error::Unsupported(format!(
            "unsupported keyslot {slot_id} area type '{}'",
            ks.area.area_type
        )));
    }
    if ks.key_size != XTS_AES256_KEY_LEN {
        return Err(Luks2Error::Unsupported(format!(
            "keyslot {slot_id} unsupported key_size {} (only 64-byte / 512-bit AES-256-XTS is supported)",
            ks.key_size
        )));
    }
    let af = ks.af.as_ref().ok_or_else(|| {
        Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing af object"))
    })?;
    if af.af_type != "luks1" {
        return Err(Luks2Error::Unsupported(format!(
            "keyslot {slot_id} unsupported AF type '{}'",
            af.af_type
        )));
    }
    let _ = AfHash::parse(&af.hash)?;
    let area_enc = ks.area.encryption.as_deref().ok_or_else(|| {
        Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing area.encryption"))
    })?;
    if area_enc != CIPHER_AES_XTS_PLAIN64 {
        return Err(Luks2Error::Unsupported(format!(
            "keyslot {slot_id} unsupported area encryption '{area_enc}'"
        )));
    }
    let area_key_size = ks.area.key_size.ok_or_else(|| {
        Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing area.key_size"))
    })?;
    if area_key_size != XTS_AES256_KEY_LEN {
        return Err(Luks2Error::Unsupported(format!(
            "keyslot {slot_id} unsupported area.key_size {area_key_size} (only 64-byte / 512-bit AES-256-XTS is supported)"
        )));
    }
    if let Some(KeyslotKdf::Pbkdf2 { hash, .. }) = &ks.kdf {
        validate_pbkdf2_hash(hash)?;
    }
    Ok(())
}

/// Validate activation feature support on the reconciled authoritative LUKS2 metadata.
///
/// Fails closed with [`Luks2Error::Unsupported`] on:
/// - non-empty `config.requirements.mandatory`
/// - multi-segment layouts (`segments.len() != 1`)
/// - non-`"crypt"` segments, `dm-integrity` (`segment.integrity.is_some()`), or non-empty semantic
///   `segment.flags`
/// - unsupported segment cipher or sector size
/// - containers where no `"luks2"` keyslot uses supported encryption/AF/area parameters
pub fn validate_metadata_support(metadata: &Luks2Metadata) -> Result<(), Luks2Error> {
    if let Some(reqs) = &metadata.config.requirements
        && let Some(mandatory) = &reqs.mandatory
        && !mandatory.is_empty()
    {
        return Err(Luks2Error::Unsupported(format!(
            "unsupported mandatory LUKS2 requirements: {}",
            mandatory.join(", ")
        )));
    }

    if metadata.segments.len() != 1 {
        return Err(Luks2Error::Unsupported(format!(
            "multi-segment LUKS2 containers ({} segments) are not supported",
            metadata.segments.len()
        )));
    }

    let (seg_id, seg) = metadata
        .segments
        .iter()
        .next()
        .ok_or_else(|| Luks2Error::InvalidHeader("LUKS2 metadata has no segments".into()))?;
    if seg.segment_type != "crypt" {
        return Err(Luks2Error::Unsupported(format!(
            "segment {seg_id} unsupported type '{}'",
            seg.segment_type
        )));
    }
    if seg.integrity.is_some() {
        return Err(Luks2Error::Unsupported(format!(
            "segment {seg_id} uses dm-integrity authenticated encryption which is not supported"
        )));
    }
    if let Some(flags) = &seg.flags
        && !flags.is_empty()
    {
        return Err(Luks2Error::Unsupported(format!(
            "segment {seg_id} has unsupported semantic flags: {}",
            flags.join(", ")
        )));
    }
    if !matches!(seg.sector_size, 512 | 4096) {
        return Err(Luks2Error::Unsupported(format!(
            "segment {seg_id} unsupported sector_size {} (expected 512 or 4096)",
            seg.sector_size
        )));
    }
    if seg.encryption != CIPHER_AES_XTS_PLAIN64 {
        return Err(Luks2Error::Unsupported(format!(
            "segment {seg_id} unsupported encryption '{}'",
            seg.encryption
        )));
    }

    // Check keyslot support: if `luks2` keyslots exist, at least one must be supported (while
    // individual unsupported keyslots are skipped during unlock). If there are only non-`luks2`
    // keyslots, fail closed with `Unsupported`.
    let mut saw_luks2 = false;
    let mut supported_luks2 = 0usize;
    let mut first_ks_unsupported: Option<Luks2Error> = None;
    for (slot_id, ks) in &metadata.keyslots {
        if ks.slot_type != "luks2" {
            continue;
        }
        saw_luks2 = true;
        match validate_keyslot_support(slot_id, ks) {
            Ok(()) => supported_luks2 += 1,
            Err(Luks2Error::Unsupported(msg)) => {
                if first_ks_unsupported.is_none() {
                    first_ks_unsupported = Some(Luks2Error::Unsupported(msg));
                }
            }
            Err(other) => return Err(other),
        }
    }
    if saw_luks2 && supported_luks2 == 0 {
        if let Some(err) = first_ks_unsupported {
            return Err(err);
        }
    } else if !saw_luks2 && !metadata.keyslots.is_empty() {
        return Err(Luks2Error::Unsupported(
            "LUKS2 container has no supported 'luks2' keyslots".into(),
        ));
    }

    // Check volume-key digest support for the primary segment: at least one bound digest must use
    // supported PBKDF2-HMAC-SHA512 (rejecting SHA-256 digests cleanly on inspect/isLuks/open).
    let mut saw_seg_digest = false;
    let mut supported_seg_digest = 0usize;
    let mut first_dig_unsupported: Option<Luks2Error> = None;
    for (dig_id, dig) in &metadata.digests {
        if !dig.segments.iter().any(|s| s == seg_id) {
            continue;
        }
        saw_seg_digest = true;
        if dig.digest_type != "pbkdf2" {
            if first_dig_unsupported.is_none() {
                first_dig_unsupported = Some(Luks2Error::Unsupported(format!(
                    "digest {dig_id} unsupported type '{}'",
                    dig.digest_type
                )));
            }
            continue;
        }
        match validate_pbkdf2_hash(&dig.hash) {
            Ok(()) => supported_seg_digest += 1,
            Err(err) => {
                if first_dig_unsupported.is_none() {
                    first_dig_unsupported = Some(err);
                }
            }
        }
    }
    if saw_seg_digest && supported_seg_digest == 0
        && let Some(err) = first_dig_unsupported
    {
        return Err(err);
    }

    Ok(())
}

/// Validate activation feature support on the reconciled authoritative LUKS2 header.
pub fn validate_header_support(
    _binary: &BinaryHeader,
    metadata: &Luks2Metadata,
) -> Result<(), Luks2Error> {
    validate_metadata_support(metadata)
}

/// Validate a parsed binary header and JSON metadata together for both structural invariants and
/// activation feature support.
pub fn validate_header_and_metadata(
    binary: &BinaryHeader,
    metadata: &Luks2Metadata,
) -> Result<(), Luks2Error> {
    validate_header_structure(binary, metadata)?;
    validate_header_support(binary, metadata)
}

pub(crate) fn round_up_sector(len: u64, sector_size: u64) -> Result<u64, Luks2Error> {
    let rem = len % sector_size;
    if rem == 0 {
        Ok(len)
    } else {
        len.checked_add(sector_size - rem)
            .ok_or_else(|| Luks2Error::InvalidHeader("sector alignment overflow".into()))
    }
}

pub(crate) fn is_decimal_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

/// Validate a caller-supplied LUKS2 token identifier (canonical non-negative decimal integer
/// string fitting in `u32`, e.g. `"0"`, `"1"`, rejecting negative values, leading zeros, and
/// overflow).
pub fn validate_token_id(id: &str) -> Result<(), Luks2Error> {
    if !is_decimal_id(id) || (id.len() > 1 && id.starts_with('0')) || id.parse::<u32>().is_err() {
        return Err(Luks2Error::InvalidArgument(format!(
            "invalid LUKS2 token id '{id}' (expected canonical non-negative decimal u32 string)"
        )));
    }
    Ok(())
}

/// Validate a caller-supplied LUKS2 token JSON value: must be a JSON object with a non-empty,
/// NUL-free `"type"` string, bounded nesting depth, and (when present) `"keyslots"` as an array
/// of decimal ID strings.
pub fn validate_token_value(value: &serde_json::Value) -> Result<(), Luks2Error> {
    validate_token_value_inner(value, true).map_err(Luks2Error::InvalidArgument)
}

fn validate_token_value_inner(value: &serde_json::Value, strict_keyslots: bool) -> Result<(), String> {
    check_json_value_depth(value, 0)?;
    let Some(obj) = value.as_object() else {
        return Err("LUKS2 token must be a JSON object".into());
    };
    let Some(tok_type) = obj.get("type").and_then(serde_json::Value::as_str) else {
        return Err("LUKS2 token object missing string 'type' field".into());
    };
    if tok_type.is_empty() || tok_type.contains('\0') {
        return Err("LUKS2 token 'type' field must be non-empty without NUL".into());
    }
    if let Some(ks_val) = obj.get("keyslots") {
        let Some(arr) = ks_val.as_array() else {
            return Err("LUKS2 token 'keyslots' field must be an array of strings".into());
        };
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err("LUKS2 token 'keyslots' entries must be strings".into());
            };
            if strict_keyslots && (!is_decimal_id(s) || (s.len() > 1 && s.starts_with('0'))) {
                return Err(format!("LUKS2 token 'keyslots' contains invalid id '{s}'"));
            }
        }
    }
    Ok(())
}

fn check_json_value_depth(value: &serde_json::Value, depth: usize) -> Result<(), String> {
    if depth > MAX_JSON_NESTING_DEPTH {
        return Err(format!(
            "LUKS2 token JSON nesting depth exceeds {MAX_JSON_NESTING_DEPTH}"
        ));
    }
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                check_json_value_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                check_json_value_depth(val, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

struct NoDupJsonSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for NoDupJsonSeed {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds {MAX_JSON_NESTING_DEPTH}"
            )));
        }
        deserializer.deserialize_any(NoDupJsonVisitor { depth: self.depth })
    }
}

struct NoDupJsonVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for NoDupJsonVisitor {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _v: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _v: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _v: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _v: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(NoDupJsonSeed {
                depth: self.depth + 1,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key '{key}'"
                )));
            }
            map.next_value_seed(NoDupJsonSeed {
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }
}

/// Validate that `raw_json` is syntactically valid JSON with no duplicate object keys (including
/// escaped equivalents) and bounded nesting depth (`<= MAX_JSON_NESTING_DEPTH`).
pub fn validate_json_no_duplicate_keys(raw_json: &str) -> Result<(), Luks2Error> {
    let mut de = serde_json::Deserializer::from_str(raw_json);
    NoDupJsonSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| Luks2Error::InvalidHeader(format!("invalid LUKS2 JSON metadata: {e}")))?;
    de.end()
        .map_err(|e| Luks2Error::InvalidHeader(format!("trailing bytes in LUKS2 JSON: {e}")))
}

/// Verify an already-serialized LUKS2 header copy (binary header + NUL-padded JSON area) in
/// memory for checksum validity, strict JSON formatting, and structural invariants.
pub(crate) fn verify_serialized_header(
    buf: &[u8],
    expect_secondary: bool,
    expected_offset: u64,
) -> Result<(), Luks2Error> {
    if buf.len() < LUKS2_BIN_HDR_LEN {
        return Err(Luks2Error::InvalidHeader(
            "serialized LUKS2 header smaller than binary header".into(),
        ));
    }
    let bin_raw: &[u8; LUKS2_BIN_HDR_LEN] = buf[..LUKS2_BIN_HDR_LEN]
        .try_into()
        .map_err(|_| Luks2Error::InvalidHeader("invalid binary header length".into()))?;
    let binary = BinaryHeader::parse_raw(bin_raw, expect_secondary, expected_offset)?;
    if buf.len() as u64 != binary.hdr_size {
        return Err(Luks2Error::InvalidHeader(
            "serialized LUKS2 header length mismatch".into(),
        ));
    }
    let json_area = &buf[LUKS2_BIN_HDR_LEN..];
    let mut zeroed = *bin_raw;
    zeroed[OFF_CSUM..OFF_CSUM + LEN_CSUM].fill(0);
    let computed = binary.csum_alg.compute(&zeroed, json_area);
    if !bool::from(computed.ct_eq(&binary.csum)) {
        return Err(Luks2Error::ChecksumMismatch(
            "serialized LUKS2 header self-check failed".into(),
        ));
    }
    Ok(())
}

/// Read and strictly validate a single LUKS2 header copy (binary header + JSON area + checksum).
fn read_single_header<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    expect_secondary: bool,
) -> Result<ParsedHeaderCopy, Luks2Error> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut bin_raw = [0u8; LUKS2_BIN_HDR_LEN];
    if let Err(err) = reader.read_exact(&mut bin_raw) {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(Luks2Error::NotLuks2);
        }
        return Err(Luks2Error::Io(err));
    }

    let binary = BinaryHeader::parse_raw(&bin_raw, expect_secondary, offset)?;
    let json_area_len = (binary.hdr_size as usize)
        .checked_sub(LUKS2_BIN_HDR_LEN)
        .ok_or_else(|| Luks2Error::InvalidHeader("hdr_size < 4096".into()))?;

    let mut json_area = vec![0u8; json_area_len];
    if let Err(err) = reader.read_exact(&mut json_area) {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(Luks2Error::InvalidHeader(
                "truncated LUKS2 JSON metadata area".into(),
            ));
        }
        return Err(Luks2Error::Io(err));
    }

    // Recompute checksum over zeroed-csum binary header + full JSON area and verify constant-time.
    let mut zeroed_bin = bin_raw;
    zeroed_bin[OFF_CSUM..OFF_CSUM + LEN_CSUM].fill(0);
    let computed_csum = binary.csum_alg.compute(&zeroed_bin, &json_area);
    if !bool::from(computed_csum.ct_eq(&binary.csum)) {
        return Err(Luks2Error::ChecksumMismatch(format!(
            "{} LUKS2 header checksum mismatch at offset {offset}",
            if expect_secondary { "secondary" } else { "primary" }
        )));
    }

    // Parse NUL-terminated UTF-8 JSON area, rejecting non-zero trailing garbage.
    let nul_pos = json_area.iter().position(|&b| b == 0).ok_or_else(|| {
        Luks2Error::InvalidHeader("LUKS2 JSON area is missing NUL terminator".into())
    })?;
    if json_area[nul_pos..].iter().any(|&b| b != 0) {
        return Err(Luks2Error::InvalidHeader(
            "LUKS2 JSON area contains non-zero bytes after NUL terminator".into(),
        ));
    }
    let raw_json = std::str::from_utf8(&json_area[..nul_pos])
        .map_err(|_| Luks2Error::InvalidHeader("LUKS2 JSON area is not valid UTF-8".into()))?
        .to_string();

    validate_json_no_duplicate_keys(&raw_json)?;
    let metadata: Luks2Metadata = serde_json::from_str(&raw_json)
        .map_err(|e| Luks2Error::InvalidHeader(format!("invalid LUKS2 JSON metadata: {e}")))?;

    validate_header_structure(&binary, &metadata)?;

    Ok(ParsedHeaderCopy {
        binary,
        metadata,
        raw_json,
    })
}

/// Read, checksum-verify, and structurally reconcile primary (`LUKS\xba\xbe`) and secondary
/// (`SKUL\xba\xbe`) LUKS2 headers by UUID and highest `seqid` BEFORE enforcing activation feature
/// support.
pub fn load_headers_structural<R: Read + Seek>(
    reader: &mut R,
) -> Result<LoadedHeaders, Luks2Error> {
    let primary_res = read_single_header(reader, 0, false);

    let secondary_res = match &primary_res {
        Ok(primary) => read_single_header(reader, primary.binary.hdr_size, true),
        Err(Luks2Error::Io(_)) => return primary_res.map(|_| unreachable!()),
        Err(_) => probe_secondary_header(reader),
    };

    match (primary_res, secondary_res) {
        (Ok(primary), Ok(secondary)) => {
            if primary.binary.uuid != secondary.binary.uuid {
                return Err(Luks2Error::InvalidHeader(format!(
                    "LUKS2 primary UUID '{}' does not match secondary UUID '{}'",
                    primary.binary.uuid, secondary.binary.uuid
                )));
            }
            if primary.binary.seqid == secondary.binary.seqid {
                if primary.binary.salt == secondary.binary.salt {
                    return Err(Luks2Error::InvalidHeader(
                        "LUKS2 primary and secondary headers must have distinct salts".into(),
                    ));
                }
                if primary.binary.hdr_size != secondary.binary.hdr_size {
                    return Err(Luks2Error::InvalidHeader(
                        "LUKS2 primary and secondary hdr_size mismatch".into(),
                    ));
                }
                if primary.metadata != secondary.metadata {
                    return Err(Luks2Error::InvalidHeader(
                        "LUKS2 primary and secondary metadata differ at identical seqid".into(),
                    ));
                }
                Ok(LoadedHeaders {
                    active: primary,
                    primary_valid: true,
                    secondary_valid: true,
                    recovered_from_secondary: false,
                })
            } else if secondary.binary.seqid > primary.binary.seqid {
                Ok(LoadedHeaders {
                    active: secondary,
                    primary_valid: true,
                    secondary_valid: true,
                    recovered_from_secondary: true,
                })
            } else {
                Ok(LoadedHeaders {
                    active: primary,
                    primary_valid: true,
                    secondary_valid: true,
                    recovered_from_secondary: false,
                })
            }
        }
        (Ok(_), Err(Luks2Error::Io(e))) => Err(Luks2Error::Io(e)),
        // Any non-IO error from `read_single_header` (including unverified `parse_raw`
        // `Unsupported` caused by a torn write or bit-flip in `version` or `csum_alg` before
        // checksum verification) indicates an unverified/corrupt sibling copy; recover from the
        // checksum-valid copy. Post-reconciliation feature checks run in `load_headers`.
        (Ok(primary), Err(_)) => Ok(LoadedHeaders {
            active: primary,
            primary_valid: true,
            secondary_valid: false,
            recovered_from_secondary: false,
        }),
        (Err(_), Ok(secondary)) => Ok(LoadedHeaders {
            active: secondary,
            primary_valid: false,
            secondary_valid: true,
            recovered_from_secondary: true,
        }),
        (Err(primary_err), Err(secondary_err)) => match (primary_err, secondary_err) {
            (Luks2Error::Io(e), _) | (_, Luks2Error::Io(e)) => Err(Luks2Error::Io(e)),
            (Luks2Error::Unsupported(msg), _) | (_, Luks2Error::Unsupported(msg)) => {
                Err(Luks2Error::Unsupported(msg))
            }
            (primary_err, _) => Err(primary_err),
        },
    }
}

/// Read, verify, reconcile primary (`LUKS\xba\xbe`) and secondary (`SKUL\xba\xbe`) LUKS2 headers
/// by highest `seqid`, and enforce activation feature support on the winning header.
pub fn load_headers<R: Read + Seek>(reader: &mut R) -> Result<LoadedHeaders, Luks2Error> {
    let loaded = load_headers_structural(reader)?;
    validate_header_support(&loaded.active.binary, &loaded.active.metadata)?;
    Ok(loaded)
}

/// Probe all spec-defined LUKS2 secondary header offsets when the primary header is corrupt.
fn probe_secondary_header<R: Read + Seek>(reader: &mut R) -> Result<ParsedHeaderCopy, Luks2Error> {
    let mut last_err = Luks2Error::NotLuks2;
    for &offset in &VALID_HDR_SIZES {
        match read_single_header(reader, offset, true) {
            Ok(hdr) => return Ok(hdr),
            Err(Luks2Error::Io(io_err)) => return Err(Luks2Error::Io(io_err)),
            Err(err) => {
                if matches!(err, Luks2Error::Unsupported(_))
                    || !matches!(last_err, Luks2Error::Unsupported(_))
                {
                    last_err = err;
                }
            }
        }
    }
    Err(last_err)
}

/// Helper to construct default `KeyslotAf` (`luks1`, `4000` stripes, `sha512`).
pub fn default_luks1_af() -> KeyslotAf {
    KeyslotAf {
        af_type: "luks1".to_string(),
        stripes: DEFAULT_AF_STRIPES,
        hash: AfHash::Sha512.as_str().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v4_generation_and_validation() {
        let u1 = generate_uuid_v4().unwrap();
        let u2 = generate_uuid_v4().unwrap();
        assert!(is_valid_uuid(&u1), "invalid uuid {u1}");
        assert!(is_valid_uuid(&u2), "invalid uuid {u2}");
        assert_ne!(u1, u2);
        assert_eq!(&u1[14..15], "4");
        assert!(!is_valid_uuid("NOT-A-UUID"));
        assert!(!is_valid_uuid(&u1.to_uppercase()));
    }

    #[test]
    fn aligned_area_sizes_match_linux_cryptsetup() {
        assert_eq!(aligned_keyslot_area_size(64, 4000).unwrap(), 258_048);
        assert_eq!(aligned_keyslot_area_size(32, 4000).unwrap(), 131_072);
    }

    #[test]
    fn keyslot_priority_serializes_as_luks2_spec_integers() {
        assert_eq!(serde_json::to_string(&KeyslotPriority::Ignore).unwrap(), "0");
        assert_eq!(serde_json::to_string(&KeyslotPriority::Normal).unwrap(), "1");
        assert_eq!(serde_json::to_string(&KeyslotPriority::Prefer).unwrap(), "2");
        assert_eq!(
            serde_json::from_str::<KeyslotPriority>("0").unwrap(),
            KeyslotPriority::Ignore
        );
        assert_eq!(
            serde_json::from_str::<KeyslotPriority>("1").unwrap(),
            KeyslotPriority::Normal
        );
        assert_eq!(
            serde_json::from_str::<KeyslotPriority>("2").unwrap(),
            KeyslotPriority::Prefer
        );
        // Reject strings and out-of-range integers per LUKS2 wire spec.
        assert!(serde_json::from_str::<KeyslotPriority>("\"prefer\"").is_err());
        assert!(serde_json::from_str::<KeyslotPriority>("\"normal\"").is_err());
        assert!(serde_json::from_str::<KeyslotPriority>("\"ignore\"").is_err());
        assert!(serde_json::from_str::<KeyslotPriority>("3").is_err());
        assert!(serde_json::from_str::<KeyslotPriority>("-1").is_err());
    }
}
