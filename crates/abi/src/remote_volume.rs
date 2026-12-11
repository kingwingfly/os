//! Boundary::Volume v2. The local stores use these same content addresses and head records.
use crate::{Errno, fs::Timespec, volume::CowfsGcResp};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

pub const REMOTE_VOLUME_PROTOCOL: u32 = crate::contract::VOLUME_VERSION;
pub const WRITER_LEASE_TTL_SECS: u64 = 60;
pub const WRITER_RENEW_INTERVAL_SECS: u64 = 20;
pub const WRITER_SELF_FENCE_MARGIN_SECS: u64 = 10;
pub const RO_PIN_TTL_SECS: u64 = 120;
pub const STAGING_PIN_TTL_SECS: u64 = 300;
pub const GC_GRACE_WINDOW_SECS: u64 = 600;
pub const PACK_MAX_BYTES: usize = 8 * 1024 * 1024;
pub const NODE_MAX_BYTES: usize = 16 * 1024;
pub const CONTROL_BODY_MAX: usize = 10 * 1024 * 1024;
pub const EXTENT_MAX_BYTES: u32 = 1024 * 1024;

/// Reserved pack entry flag bit for future compression (rejected until implemented).
pub const PACK_FLAG_COMPRESSED: u16 = 0x0001;
/// Pack entry flag bit marking AES-256-GCM encrypted payload (Wave E).
pub const PACK_FLAG_ENC_AES256GCM: u16 = 0x0002;
/// Bitmask of all defined `COWP` v2 entry flags.
pub const PACK_KNOWN_FLAGS: u16 = PACK_FLAG_COMPRESSED | PACK_FLAG_ENC_AES256GCM;
/// Maximum ciphertext/nonce/tag framing overhead above `EXTENT_MAX_BYTES` for encrypted entries.
pub const PACK_ENC_OVERHEAD_BYTES: u32 = 256;
/// Length of the per-pack random salt prefix stored in every encrypted `COWP` v2 block payload.
pub const PACK_ENC_SALT_BYTES: u32 = 32;
/// Length of the big-endian `u64` block ordinal prefix stored in every encrypted `COWP` v2 block.
pub const PACK_ENC_ORDINAL_BYTES: u32 = 8;
/// Length of the unencrypted header prefix (`pack_salt[32] || block_ordinal[8]`) per encrypted block.
pub const PACK_ENC_HEADER_BYTES: u32 = PACK_ENC_SALT_BYTES + PACK_ENC_ORDINAL_BYTES;
/// Length of the AES-256-GCM authentication tag per encrypted `COWP` v2 block.
pub const PACK_ENC_TAG_BYTES: u32 = 16;
/// Exact framing overhead (`pack_salt[32] + block_ordinal[8] + gcm_tag[16] = 56B`) added to each
/// encrypted `COWP` v2 block payload.
pub const PACK_ENC_FRAMING_BYTES: u32 = PACK_ENC_HEADER_BYTES + PACK_ENC_TAG_BYTES;

const _: () = assert!(PACK_ENC_FRAMING_BYTES <= PACK_ENC_OVERHEAD_BYTES);

/// Key rotation epoch for a CowFS volume lineage (`0` is reserved strictly for
/// [`VolumeEncryptionMode::PublicUnencrypted`]; encrypted volumes start at `1`).
pub type KeyEpoch = u32;
/// Reserved `KeyEpoch` value for [`VolumeEncryptionMode::PublicUnencrypted`] objects and packs.
pub const KEY_EPOCH_UNENCRYPTED: KeyEpoch = 0;
/// Initial `KeyEpoch` value for newly created [`VolumeEncryptionMode::Encrypted`] volume lineages.
pub const KEY_EPOCH_INITIAL: KeyEpoch = 1;
/// Existing [`Errno`] returned (HTTP 412) when a volume requires key-epoch rotation before
/// admitting new writes or pack seals; paired with [`VolumeError::rekey_required`].
pub const ERRNO_REKEY_REQUIRED: Errno = Errno::ESTALE;
/// Canonical lowercase hex length of a `SHA-384` `DekWrapV2` key identifier (`48B = 96 hex`).
pub const KEY_ID_HEX_LEN: usize = 96;
/// Maximum number of forked ancestor lineages tracked in [`VolumeEncryptionMeta`].
pub const MAX_ANCESTOR_LINEAGES: usize = 256;
/// Maximum number of per-recipient [`StoredDekWrap`] entries in one [`KeyEpochUpdate`].
pub const MAX_DEK_WRAPS_PER_UPDATE: usize = 512;
/// Maximum UTF-8 byte length of a serialized `DekWrapV2` JSON string (~8.8 KiB nominal).
pub const MAX_DEK_WRAP_JSON_BYTES: usize = 16 * 1024;
/// Maximum byte length of a sealed `COWK` v2 `LineageKeyring` blob (`<= 256 KiB`).
pub const MAX_SEALED_KEYRING_BYTES: usize = 256 * 1024;
/// Maximum number of recipient key IDs in one `RevokeMemberRequireRekey` call.
pub const MAX_REVOKED_RECIPIENT_KIDS: usize = 512;

/// Validate a strict 96-character lowercase hex `SHA-384` key identifier (`recipient_kid_hex` or
/// `granter_kid_hex`).
pub fn is_valid_key_id_hex(s: &str) -> bool {
    s.len() == KEY_ID_HEX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a non-empty deduplicated list of revoked `recipient_kid_hex` identifiers.
pub fn validate_revoked_recipient_kids(kids: &[String]) -> Result<(), Errno> {
    if kids.is_empty() || kids.len() > MAX_REVOKED_RECIPIENT_KIDS {
        return Err(Errno::EINVAL);
    }
    let mut seen = std::collections::HashSet::with_capacity(kids.len());
    for kid in kids {
        if !is_valid_key_id_hex(kid) || !seen.insert(kid.as_str()) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

/// Explicit per-volume encryption policy (Wave E locked policy).
///
/// Private tenant and user volumes default to mandatory client-side zero-knowledge
/// [`Self::Encrypted`] (Option 2 authoritative outer graph + IND-CPA `COWP` v2 packs).
/// [`Self::PublicUnencrypted`] is strictly opt-in for immutable signed `cowfs:sr` sysroots and
/// explicit public OCI exports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeEncryptionMode {
    #[default]
    Encrypted,
    PublicUnencrypted,
}

impl VolumeEncryptionMode {
    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::Encrypted)
    }

    pub const fn allows_key_epoch(self, epoch: KeyEpoch) -> bool {
        match self {
            Self::Encrypted => epoch >= KEY_EPOCH_INITIAL,
            Self::PublicUnencrypted => epoch == KEY_EPOCH_UNENCRYPTED,
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_lower<const N: usize>(hex: &str) -> Result<[u8; N], Errno> {
    if hex.len() != N * 2 || !hex.is_ascii() {
        return Err(Errno::EINVAL);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble_lower(bytes[i * 2]).ok_or(Errno::EINVAL)?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1]).ok_or(Errno::EINVAL)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// 48-byte SHA-384 content address for CowTree/CowFS nodes, data blocks, packs, and roots.
///
/// Serializes as 96 lowercase hex characters in human-readable formats (JSON) and as 48 raw bytes
/// in binary formats.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasDigest(pub [u8; 48]);

impl CasDigest {
    pub const LEN: usize = 48;
    pub const HEX_LEN: usize = 96;
    pub const ZERO: Self = Self([0u8; 48]);

    pub const fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex_lower(&self.0)
    }

    pub fn from_hex(hex: &str) -> Result<Self, Errno> {
        decode_hex_lower::<48>(hex).map(Self)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Errno> {
        let arr: [u8; 48] = bytes.try_into().map_err(|_| Errno::EINVAL)?;
        Ok(Self(arr))
    }
}

impl Default for CasDigest {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for CasDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CasDigest({})", self.to_hex())
    }
}

impl fmt::Display for CasDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for CasDigest {
    type Err = Errno;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl AsRef<[u8]> for CasDigest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 48]> for CasDigest {
    fn as_ref(&self) -> &[u8; 48] {
        &self.0
    }
}

impl Deref for CasDigest {
    type Target = [u8; 48];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<[u8; 48]> for CasDigest {
    fn from(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }
}

impl From<CasDigest> for [u8; 48] {
    fn from(digest: CasDigest) -> Self {
        digest.0
    }
}

impl TryFrom<&[u8]> for CasDigest {
    type Error = Errno;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(bytes)
    }
}

impl Serialize for CasDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for CasDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            struct HexVisitor;
            impl de::Visitor<'_> for HexVisitor {
                type Value = CasDigest;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a 96-character lowercase SHA-384 hex string")
                }

                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    CasDigest::from_hex(v)
                        .map_err(|_| E::custom("invalid 96-char lowercase SHA-384 hex digest"))
                }
            }
            deserializer.deserialize_str(HexVisitor)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = CasDigest;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("48 raw SHA-384 digest bytes")
                }

                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    CasDigest::from_slice(v)
                        .map_err(|_| E::invalid_length(v.len(), &"48 digest bytes"))
                }

                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = [0u8; 48];
                    for (idx, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(idx, &"48 digest bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(49, &"48 digest bytes"));
                    }
                    Ok(CasDigest(out))
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// 32-byte SHA-256 digest used exclusively for OCI Distribution Specification blobs, manifests,
/// and layers (`sha256:<64 lowercase hex>`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OciSha256(pub [u8; 32]);

impl OciSha256 {
    pub const LEN: usize = 32;
    pub const HEX_LEN: usize = 64;
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex_lower(&self.0)
    }

    pub fn to_prefixed(&self) -> String {
        format!("sha256:{}", self.to_hex())
    }

    pub fn from_hex(hex: &str) -> Result<Self, Errno> {
        decode_hex_lower::<32>(hex).map(Self)
    }

    pub fn from_prefixed(digest: &str) -> Result<Self, Errno> {
        let hex = digest.strip_prefix("sha256:").ok_or(Errno::EINVAL)?;
        Self::from_hex(hex)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Errno> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| Errno::EINVAL)?;
        Ok(Self(arr))
    }
}

impl Default for OciSha256 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for OciSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OciSha256({})", self.to_hex())
    }
}

impl fmt::Display for OciSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for OciSha256 {
    type Err = Errno;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl AsRef<[u8]> for OciSha256 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 32]> for OciSha256 {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Deref for OciSha256 {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<[u8; 32]> for OciSha256 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<OciSha256> for [u8; 32] {
    fn from(digest: OciSha256) -> Self {
        digest.0
    }
}

impl TryFrom<&[u8]> for OciSha256 {
    type Error = Errno;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(bytes)
    }
}

impl Serialize for OciSha256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for OciSha256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            struct HexVisitor;
            impl de::Visitor<'_> for HexVisitor {
                type Value = OciSha256;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a 64-character lowercase SHA-256 hex string")
                }

                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    OciSha256::from_hex(v)
                        .map_err(|_| E::custom("invalid 64-char lowercase SHA-256 hex digest"))
                }
            }
            deserializer.deserialize_str(HexVisitor)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = OciSha256;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("32 raw SHA-256 digest bytes")
                }

                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    OciSha256::from_slice(v)
                        .map_err(|_| E::invalid_length(v.len(), &"32 digest bytes"))
                }

                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = [0u8; 32];
                    for (idx, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(idx, &"32 digest bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(33, &"32 digest bytes"));
                    }
                    Ok(OciSha256(out))
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// Format a 48-byte `CasDigest` as 96 lowercase hex characters.
pub fn digest_to_hex(digest: &CasDigest) -> String {
    digest.to_hex()
}

/// Parse a strict 96-character lowercase hex string into a `CasDigest`.
pub fn digest_from_hex(hex: &str) -> Result<CasDigest, Errno> {
    CasDigest::from_hex(hex)
}

/// Format a 32-byte `OciSha256` as 64 lowercase hex characters.
pub fn oci_sha256_to_hex(digest: &OciSha256) -> String {
    digest.to_hex()
}

/// Parse a strict 64-character lowercase hex string into an `OciSha256`.
pub fn oci_sha256_from_hex(hex: &str) -> Result<OciSha256, Errno> {
    OciSha256::from_hex(hex)
}

/// Parse a strict `sha256:<64 lowercase hex>` OCI digest string into an `OciSha256`.
pub fn oci_sha256_from_prefixed(digest: &str) -> Result<OciSha256, Errno> {
    OciSha256::from_prefixed(digest)
}

/// 16-byte immutable origin lineage identifier created per root CowFS volume lineage and
/// preserved across cheap O(1) `Op::Fork` operations so historical roots and packs remain
/// decryptable via lineage keyring grants.
///
/// Serializes as 32 lowercase hex characters in human-readable formats (JSON) and as 16 raw bytes
/// in binary formats.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineageId(pub [u8; 16]);

impl LineageId {
    pub const LEN: usize = 16;
    pub const HEX_LEN: usize = 32;
    pub const ZERO: Self = Self([0u8; 16]);

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub const fn is_zero(&self) -> bool {
        u128::from_be_bytes(self.0) == 0
    }

    pub fn to_hex(&self) -> String {
        encode_hex_lower(&self.0)
    }

    pub fn from_hex(hex: &str) -> Result<Self, Errno> {
        decode_hex_lower::<16>(hex).map(Self)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Errno> {
        let arr: [u8; 16] = bytes.try_into().map_err(|_| Errno::EINVAL)?;
        Ok(Self(arr))
    }
}

impl Default for LineageId {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for LineageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LineageId({})", self.to_hex())
    }
}

impl fmt::Display for LineageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for LineageId {
    type Err = Errno;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl AsRef<[u8]> for LineageId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 16]> for LineageId {
    fn as_ref(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Deref for LineageId {
    type Target = [u8; 16];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<[u8; 16]> for LineageId {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl From<LineageId> for [u8; 16] {
    fn from(id: LineageId) -> Self {
        id.0
    }
}

impl TryFrom<&[u8]> for LineageId {
    type Error = Errno;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(bytes)
    }
}

impl Serialize for LineageId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for LineageId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            struct HexVisitor;
            impl de::Visitor<'_> for HexVisitor {
                type Value = LineageId;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a 32-character lowercase hex lineage ID")
                }

                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    LineageId::from_hex(v)
                        .map_err(|_| E::custom("invalid 32-char lowercase hex lineage ID"))
                }
            }
            deserializer.deserialize_str(HexVisitor)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = LineageId;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("16 raw lineage ID bytes")
                }

                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    LineageId::from_slice(v)
                        .map_err(|_| E::invalid_length(v.len(), &"16 lineage ID bytes"))
                }

                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = [0u8; 16];
                    for (idx, slot) in out.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(idx, &"16 lineage ID bytes"))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(17, &"16 lineage ID bytes"));
                    }
                    Ok(LineageId(out))
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// Format a 16-byte `LineageId` as 32 lowercase hex characters.
pub fn lineage_id_to_hex(id: &LineageId) -> String {
    id.to_hex()
}

/// Parse a strict 32-character lowercase hex string into a `LineageId`.
pub fn lineage_id_from_hex(hex: &str) -> Result<LineageId, Errno> {
    LineageId::from_hex(hex)
}

/// Authoritative per-volume encryption policy and epoch state tracked by `StorageVolume` DO and
/// exposed on [`VolumeHead`], `GetEncryptionMeta`, `GetDekWraps`, and `RotateKeyEpoch`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeEncryptionMeta {
    #[serde(default)]
    pub mode: VolumeEncryptionMode,
    #[serde(default)]
    pub origin_lineage_id: LineageId,
    #[serde(default)]
    pub key_epoch: KeyEpoch,
    #[serde(default)]
    pub min_write_epoch: KeyEpoch,
    #[serde(default)]
    pub rekey_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestor_lineages: Vec<LineageId>,
}

impl VolumeEncryptionMeta {
    /// Canonical metadata for an opt-in immutable signed `PublicUnencrypted` volume/sysroot.
    pub const fn public_unencrypted() -> Self {
        Self {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            origin_lineage_id: LineageId::ZERO,
            key_epoch: KEY_EPOCH_UNENCRYPTED,
            min_write_epoch: KEY_EPOCH_UNENCRYPTED,
            rekey_required: false,
            ancestor_lineages: Vec::new(),
        }
    }

    /// Canonical metadata for an active `Encrypted` volume at `(origin_lineage_id, key_epoch >= 1)`.
    pub fn encrypted(origin_lineage_id: LineageId, key_epoch: KeyEpoch) -> Result<Self, Errno> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            mode: VolumeEncryptionMode::Encrypted,
            origin_lineage_id,
            key_epoch,
            min_write_epoch: key_epoch,
            rekey_required: false,
            ancestor_lineages: Vec::new(),
        })
    }

    /// Validate structural invariants of this encryption metadata.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES {
            return Err(Errno::EINVAL);
        }
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => {
                if !self.origin_lineage_id.is_zero()
                    || self.key_epoch != KEY_EPOCH_UNENCRYPTED
                    || self.min_write_epoch != KEY_EPOCH_UNENCRYPTED
                    || self.rekey_required
                    || !self.ancestor_lineages.is_empty()
                {
                    return Err(Errno::EINVAL);
                }
            }
            VolumeEncryptionMode::Encrypted => {
                if self.origin_lineage_id.is_zero()
                    || self.key_epoch < KEY_EPOCH_INITIAL
                    || self.min_write_epoch < KEY_EPOCH_INITIAL
                {
                    return Err(Errno::EINVAL);
                }
                if self.rekey_required {
                    // When an exhausted volume at `key_epoch == u32::MAX` is revoked, the server
                    // stores 64-bit `min_write_epoch = u32::MAX + 1` and saturates the `u32` wire
                    // field to `u32::MAX` while keeping `rekey_required = true` (permanent RO).
                    let epoch_exhausted =
                        self.key_epoch == u32::MAX && self.min_write_epoch == u32::MAX;
                    if !epoch_exhausted && self.min_write_epoch <= self.key_epoch {
                        return Err(Errno::EINVAL);
                    }
                } else if self.min_write_epoch > self.key_epoch {
                    return Err(Errno::EINVAL);
                }
                let mut seen = std::collections::HashSet::with_capacity(self.ancestor_lineages.len());
                for &anc in &self.ancestor_lineages {
                    if anc.is_zero() || anc == self.origin_lineage_id || !seen.insert(anc) {
                        return Err(Errno::EINVAL);
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether a new write / pack `Seal` tagged with `epoch` may be admitted right now.
    pub const fn allows_write_epoch(&self, epoch: KeyEpoch) -> bool {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => epoch == KEY_EPOCH_UNENCRYPTED,
            VolumeEncryptionMode::Encrypted => {
                !self.rekey_required && epoch >= self.min_write_epoch && epoch == self.key_epoch
            }
        }
    }

    /// Whether an existing node/block tagged with `lineage` belongs to this volume's lineage
    /// chain (`origin_lineage_id` or a recorded forked ancestor).
    pub fn allows_lineage(&self, lineage: &LineageId) -> bool {
        self.mode == VolumeEncryptionMode::Encrypted
            && !lineage.is_zero()
            && (*lineage == self.origin_lineage_id || self.ancestor_lineages.contains(lineage))
    }
}

/// Opaque wire carrier for a canonical JSON-encoded signed `pqc_auth::DekWrapV2`.
///
/// Kept string-typed in `os-abi` so `os-abi` and `os-client-kernel` never depend on `ml-kem`,
/// `ml-dsa`, or `pqc-auth`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredDekWrap {
    pub recipient_kid_hex: String,
    pub granter_kid_hex: String,
    pub origin_lineage_id: LineageId,
    pub key_epoch: KeyEpoch,
    pub wrap_json: String,
}

impl StoredDekWrap {
    pub fn validate(&self) -> Result<(), Errno> {
        if !is_valid_key_id_hex(&self.recipient_kid_hex)
            || !is_valid_key_id_hex(&self.granter_kid_hex)
            || self.origin_lineage_id.is_zero()
            || self.key_epoch < KEY_EPOCH_INITIAL
            || self.wrap_json.is_empty()
            || self.wrap_json.len() > MAX_DEK_WRAP_JSON_BYTES
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Atomic key-epoch initialization or rotation payload submitted to `StorageVolume` DO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEpochUpdate {
    pub origin_lineage_id: LineageId,
    pub new_key_epoch: KeyEpoch,
    pub wraps: Vec<StoredDekWrap>,
    /// Optional canonical `COWK` v2 sealed `LineageKeyring` carrying historical rotated epochs and
    /// forked ancestor lineage DEKs, wrapped under `(origin_lineage_id, new_key_epoch)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_keyring: Vec<u8>,
}

impl KeyEpochUpdate {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.origin_lineage_id.is_zero()
            || self.new_key_epoch < KEY_EPOCH_INITIAL
            || self.wraps.is_empty()
            || self.wraps.len() > MAX_DEK_WRAPS_PER_UPDATE
            || self.sealed_keyring.len() > MAX_SEALED_KEYRING_BYTES
        {
            return Err(Errno::EINVAL);
        }
        let mut recipients = std::collections::HashSet::with_capacity(self.wraps.len());
        for w in &self.wraps {
            w.validate()?;
            if w.origin_lineage_id != self.origin_lineage_id
                || w.key_epoch != self.new_key_epoch
                || !recipients.insert(w.recipient_kid_hex.as_str())
            {
                return Err(Errno::EINVAL);
            }
        }
        Ok(())
    }
}

/// 48-byte SHA-384 content address for CoW B+tree nodes and 64 KiB data blocks/extents.
pub type Digest = CasDigest;

/// Explicit remote target for the existing managed-device MKFS ioctl.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteDeviceFormat {
    pub remote: crate::volume::CowfsMkfsReq,
}

/// Stable volume UUID (`os-vol:<uuid>`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VolumeId(pub String);

/// Immutable pack identifier encoded as strict 96-character lowercase SHA-384 hex.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PackId(pub String);

impl PackId {
    pub fn is_valid_str(s: &str) -> bool {
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        s.len() == CasDigest::HEX_LEN && s.bytes().all(hex)
    }

    pub fn validate(&self) -> Result<(), Errno> {
        Self::is_valid_str(&self.0)
            .then_some(())
            .ok_or(Errno::EINVAL)
    }

    pub fn parse(s: impl Into<String>) -> Result<Self, Errno> {
        let id = Self(s.into());
        id.validate()?;
        Ok(id)
    }

    pub fn from_digest(digest: &CasDigest) -> Self {
        Self(digest.to_hex())
    }

    pub fn as_digest(&self) -> Result<CasDigest, Errno> {
        CasDigest::from_hex(&self.0)
    }
}

impl<'de> Deserialize<'de> for PackId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(d)?)
            .map_err(|_| serde::de::Error::custom("invalid pack identifier"))
    }
}

fn timestamp<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Timespec, D::Error> {
    let time = Timespec::deserialize(deserializer)?;
    if time.nsec >= 1_000_000_000 {
        return Err(serde::de::Error::custom("invalid timestamp nanoseconds"));
    }
    Ok(time)
}

/// Committed volume head. Uses `(incarnation, fence, epoch)` for both local Web Lock/flock
/// fencing (`fence = local_fence`) and remote R2+DO triple-fencing (#80) with zero conversion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeHead {
    pub format_version: u32,
    pub volume: VolumeId,
    /// Rotated on restore/re-seed; never decremented.
    pub incarnation: u64,
    /// Monotonic writer grant counter (`local_fence` locally; DO grant fence remotely).
    pub fence: u64,
    /// Monotonic commit counter; CAS requires `epoch == expected_epoch` -> `epoch + 1`.
    pub epoch: u64,
    /// SHA-384 root digest of the single-map CoW B+tree (`CasDigest::ZERO` forbidden after mkfs).
    pub root: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_volume: Option<VolumeId>,
    /// True for concurrent-tab auto-forks: pruned on clean shutdown if `modified == false`.
    #[serde(default)]
    pub ephemeral_if_unmodified: bool,
    #[serde(default)]
    pub modified: bool,
    #[serde(deserialize_with = "timestamp")]
    pub updated_at: Timespec,
    /// Optional Wave E encryption policy & epoch state exposed authoritatively on `Head`,
    /// `Attached`, `Pinned`, `Receipt`, and `Fork` responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<VolumeEncryptionMeta>,
}

impl VolumeHead {
    /// A new writer can change the fence without changing the committed revision.
    pub fn same_revision(&self, other: &Self) -> bool {
        self.incarnation == other.incarnation
            && self.epoch == other.epoch
            && self.root == other.root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WriterMode {
    /// Fail with `Errno::EBUSY` if another writer holds `os-vol:<uuid>` / `flock`.
    Exclusive,
    /// If held by another tab/host, atomically fork the last committed head (`O(1)`).
    ForkOnBusy,
    /// Increment `fence` to take over writer rights, fencing the prior holder with `ESTALE`.
    ForceTakeover,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockLoc {
    pub pack_id: PackId,
    pub offset: u32,
    /// Stored byte length in the pack.
    pub len: u32,
    /// Uncompressed plaintext logical byte length (`<= 1 MiB`).
    pub raw_len: u32,
    /// Bit 0 = reserved compression (`PACK_FLAG_COMPRESSED`), bit 1 = AES-256-GCM (`PACK_FLAG_ENC_AES256GCM`).
    pub flags: u16,
}

impl BlockLoc {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.flags & !PACK_KNOWN_FLAGS != 0
            || self.flags & PACK_FLAG_COMPRESSED != 0
            || self.len == 0
            || u64::from(self.offset) + u64::from(self.len) > PACK_MAX_BYTES as u64
        {
            return Err(Errno::EIO);
        }
        if self.flags & PACK_FLAG_ENC_AES256GCM != 0 {
            // Encrypted entries MUST keep `raw_len == 0` in the clear (no plaintext length leak)
            // and store `[pack_salt: 32B][block_ordinal: 8B][ciphertext(1..=1MiB) || tag: 16B]`.
            if self.raw_len != 0
                || self.len <= PACK_ENC_FRAMING_BYTES
                || self.len > EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES
            {
                return Err(Errno::EIO);
            }
        } else if self.raw_len == 0 || self.raw_len != self.len || self.len > EXTENT_MAX_BYTES {
            return Err(Errno::EIO);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackMeta {
    pub pack_id: PackId,
    pub size: u32,
    pub entry_count: u32,
    #[serde(deserialize_with = "timestamp")]
    pub created_at: Timespec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackIndexEntry {
    pub digest: Digest,
    pub offset: u32,
    pub len: u32,
    pub raw_len: u32,
    pub flags: u16,
}

/// Self-describing trailer at the end of every immutable `<= 8 MiB` `COWP` v2 pack file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackTrailer {
    pub magic: [u8; 4],
    pub version: u16,
    /// Key epoch for encrypted packs (`0` = plaintext in Wave A; `> 0` = AES-256-GCM in Wave E).
    pub key_epoch: u32,
    /// Authoritative 16-byte origin lineage ID bound inside the `COWP` v2 wire trailer
    /// (`LineageId::ZERO` for unencrypted packs; strictly non-zero for AES-256-GCM packs).
    #[serde(default)]
    pub origin_lineage_id: LineageId,
    pub entries: Vec<PackIndexEntry>,
    pub trailer_sha384: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRequest {
    /// Idempotency key (`receipts[op_id]` prevents duplicate apply on retry).
    pub op_id: [u8; 16],
    pub volume: VolumeId,
    pub expected_incarnation: u64,
    pub expected_fence: u64,
    pub expected_epoch: u64,
    pub new_root: Digest,
    /// New immutable `<= 16 KiB` CoW B+tree nodes written in the same atomic transaction.
    pub put_nodes: Vec<(Digest, Vec<u8>)>,
    /// Pack metadata for packs already flushed + closed in `PackStore`.
    pub put_packs: Vec<PackMeta>,
    /// Block digest -> `BlockLoc` index entries for blocks in `put_packs`.
    pub put_blocks: Vec<(Digest, BlockLoc)>,
    #[serde(deserialize_with = "timestamp")]
    pub committed_at: Timespec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecord {
    pub volume: VolumeId,
    pub name: String,
    pub root: Digest,
    pub epoch: u64,
    #[serde(deserialize_with = "timestamp")]
    pub created_at: Timespec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkRequest {
    pub source_volume: VolumeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_snapshot: Option<String>,
    pub source_root: Digest,
    pub new_volume: VolumeId,
    pub ephemeral_if_unmodified: bool,
    #[serde(deserialize_with = "timestamp")]
    pub created_at: Timespec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fence {
    pub incarnation: u64,
    pub fence: u64,
}
impl From<&VolumeHead> for Fence {
    fn from(head: &VolumeHead) -> Self {
        Self {
            incarnation: head.incarnation,
            fence: head.fence,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub volume: VolumeId,
    pub call: Operation,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        #[derive(Deserialize)]
        struct Envelope {
            version: u32,
        }
        // Parse the original bytes twice to preserve duplicate-field checks inside v1 calls.
        let Envelope { version, .. } = serde_json::from_slice(bytes).map_err(|_| Errno::EINVAL)?;
        if version != REMOTE_VOLUME_PROTOCOL {
            return Err(Errno::EPROTONOSUPPORT);
        }
        serde_json::from_slice(bytes).map_err(|_| Errno::EINVAL)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Hello {
        versions: Vec<u32>,
    },
    FormatVersion {},
    BeginReceive {},
    CreateVolume {
        head: VolumeHead,
        nodes: Vec<(Digest, Vec<u8>)>,
        /// Optional explicit encryption policy (`None` defaults to `Encrypted` for private remote
        /// volumes; `PublicUnencrypted` is strictly opt-in for immutable signed `cowfs:sr`
        /// sysroots and explicit public OCI exports).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption_mode: Option<VolumeEncryptionMode>,
        /// Optional initial epoch `1` DEK wraps + sealed keyring for atomic encrypted creation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_epoch: Option<KeyEpochUpdate>,
    },
    ReadHead {},
    ListVolumes {},
    AttachRw {
        mode: WriterMode,
    },
    Renew {
        lease: Fence,
    },
    DetachRw {
        lease: Fence,
    },
    PinRo {
        snapshot: Option<String>,
        root: Option<Digest>,
    },
    RenewRo {
        pin_id: String,
    },
    UnpinRo {
        pin_id: String,
    },
    GetNode {
        digest: Digest,
    },
    LookupBlock {
        digest: Digest,
    },
    Commit {
        request: CommitRequest,
    },
    StageObjects {
        lease: Fence,
        nodes: Vec<(Digest, Vec<u8>)>,
        packs: Vec<PackMeta>,
        blocks: Vec<(Digest, BlockLoc)>,
    },
    Receive {
        request: CommitRequest,
        snapshot: Option<String>,
    },
    Status {
        op_id: [u8; 16],
        /// With no receipt, a dead fence proves the operation can no longer publish.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease: Option<Fence>,
    },
    CreateSnapshot {
        name: String,
        head: VolumeHead,
    },
    GetSnapshot {
        name: String,
    },
    ListSnapshots {},
    DeleteSnapshot {
        name: String,
        head: VolumeHead,
    },
    Fork {
        request: ForkRequest,
    },
    CheckNoReaders {},
    DeleteVolume {
        expected: Option<VolumeHead>,
        only_unmodified: bool,
    },
    ReformatVolume {
        expected: VolumeHead,
        head: VolumeHead,
        nodes: Vec<(Digest, Vec<u8>)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption_mode: Option<VolumeEncryptionMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_epoch: Option<KeyEpochUpdate>,
    },
    /// Cryptographically factory-reset a volume (Phase 5 #136): purge ALL historical
    /// `volume_dek_wraps`, `volume_keyrings`, snapshots, pins, leases, and prior data references,
    /// advance `incarnation`, and optionally seed a clean blank epoch-1 replacement volume with a
    /// strictly fresh `origin_lineage_id`.
    FactoryResetVolume {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected: Option<VolumeHead>,
        #[serde(default)]
        force_evict_readers: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_head: Option<VolumeHead>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        new_nodes: Vec<(Digest, Vec<u8>)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption_mode: Option<VolumeEncryptionMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_epoch: Option<KeyEpochUpdate>,
    },
    /// Fetch authoritative [`VolumeEncryptionMeta`] for this volume.
    GetEncryptionMeta {},
    /// Fetch signed [`StoredDekWrap`] records for `recipient_kid_hex` (optionally filtered to one
    /// `key_epoch`) plus the latest sealed `LineageKeyring` if stored.
    GetDekWraps {
        recipient_kid_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_epoch: Option<KeyEpoch>,
    },
    /// Initialize epoch `1` on an encrypted volume or atomically rotate to `current_epoch + 1`
    /// (`>= min_write_epoch`), clearing `rekey_required` under a live writer fence.
    RotateKeyEpoch {
        lease: Fence,
        update: KeyEpochUpdate,
    },
    /// Explicitly initialize a volume's encryption mode (`Encrypted` with optional epoch `1`
    /// update, or opt-in `PublicUnencrypted` for immutable signed `cowfs:sr` sysroots).
    InitVolumeMode {
        mode: VolumeEncryptionMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_epoch: Option<KeyEpochUpdate>,
    },
    /// Atomically revoke listed recipient DEK wraps and set `rekey_required = true` (bumping
    /// `min_write_epoch = key_epoch + 1` so stale-epoch pack seals/commits fail with `ESTALE`).
    RevokeMemberRequireRekey {
        revoked_recipient_kids: Vec<String>,
    },
    RotateIncarnation {},
    ListPacks {},
    RunGc {},
}

impl Operation {
    pub fn writes(&self) -> bool {
        !matches!(
            self,
            Self::Hello { .. }
                | Self::FormatVersion {}
                | Self::ReadHead {}
                | Self::ListVolumes {}
                | Self::PinRo { .. }
                | Self::RenewRo { .. }
                | Self::UnpinRo { .. }
                | Self::GetNode { .. }
                | Self::LookupBlock { .. }
                | Self::Status { .. }
                | Self::GetSnapshot { .. }
                | Self::ListSnapshots {}
                | Self::CheckNoReaders {}
                | Self::ListPacks {}
                | Self::GetEncryptionMeta {}
                | Self::GetDekWraps { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub op_id: [u8; 16],
    pub payload_hash: Digest,
    pub head: VolumeHead,
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Status {
    Pending,
    Committed(Receipt),
    Aborted { errno: Errno },
}

/// Result returned by [`Operation::FactoryResetVolume`] summarizing purged cryptographic wraps,
/// snapshots, keyrings, and the strictly advanced incarnation / fresh origin lineage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactoryResetResp {
    pub purged_wraps: u64,
    pub purged_snapshots: u64,
    pub purged_keyrings: u64,
    pub new_incarnation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_origin_lineage_id: Option<LineageId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Done,
    Version {
        version: u32,
        tenant: String,
    },
    Head(VolumeHead),
    Heads(Vec<VolumeHead>),
    Attached {
        head: VolumeHead,
        forked_from: Option<VolumeId>,
        expires: u64,
    },
    Pinned {
        expires: u64,
        head: VolumeHead,
        pin_id: String,
    },
    Renewed {
        expires: u64,
    },
    Node(Vec<u8>),
    Block(Option<BlockLoc>),
    Receipt(Receipt),
    Status(Status),
    Snapshot(SnapshotRecord),
    Snapshots(Vec<SnapshotRecord>),
    Packs(Vec<PackId>),
    Deleted(bool),
    Gc(CowfsGcResp),
    EncryptionMeta(VolumeEncryptionMeta),
    DekWraps {
        meta: VolumeEncryptionMeta,
        wraps: Vec<StoredDekWrap>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sealed_keyring: Option<Vec<u8>>,
    },
    FactoryReset(FactoryResetResp),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeError {
    pub errno: Errno,
    /// `true` when `errno == ERRNO_REKEY_REQUIRED` (`ESTALE`) specifically because the volume's
    /// writer epoch is stale after a member revocation and requires `RotateKeyEpoch`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rekey_required: bool,
}

impl VolumeError {
    pub const fn new(errno: Errno) -> Self {
        Self {
            errno,
            rekey_required: false,
        }
    }

    pub const fn rekey_required() -> Self {
        Self {
            errno: ERRNO_REKEY_REQUIRED,
            rekey_required: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_ids_require_strict_96_lowercase_hex() {
        for good in ["ad".repeat(48), "0123456789abcdef".repeat(6)] {
            let id = PackId::parse(good).unwrap();
            assert_eq!(
                serde_json::from_value::<PackId>(serde_json::to_value(&id).unwrap()).unwrap(),
                id
            );
            assert!(id.as_digest().is_ok());
        }
        for bad in [
            "../escape",
            "a/b",
            "a\\b",
            "\0",
            " ",
            "",
            &"a".repeat(64),
            &"A".repeat(96),
            &"a".repeat(95),
            &"a".repeat(97),
            "00112233-4455-6677-8899-aabbccddeeff",
            "00112233-4455-6677-8899-AABBCCDDEEFF",
            "00112233445566778899aabbccddeeff",
        ] {
            assert!(PackId::parse(bad).is_err(), "expected failure for {bad:?}");
            assert!(serde_json::from_value::<PackId>(serde_json::json!(bad)).is_err());
        }
    }

    #[test]
    fn cas_digest_and_oci_sha256_serde_and_validation() {
        let cas = CasDigest([0xab; 48]);
        let cas_json = serde_json::to_string(&cas).unwrap();
        assert_eq!(cas_json, format!("\"{}\"", "ab".repeat(48)));
        assert_eq!(serde_json::from_str::<CasDigest>(&cas_json).unwrap(), cas);
        assert_eq!(digest_to_hex(&cas), "ab".repeat(48));
        assert_eq!(digest_from_hex(&"ab".repeat(48)).unwrap(), cas);

        let oci = OciSha256([0xcd; 32]);
        let oci_json = serde_json::to_string(&oci).unwrap();
        assert_eq!(oci_json, format!("\"{}\"", "cd".repeat(32)));
        assert_eq!(serde_json::from_str::<OciSha256>(&oci_json).unwrap(), oci);
        assert_eq!(oci_sha256_to_hex(&oci), "cd".repeat(32));
        assert_eq!(oci_sha256_from_hex(&"cd".repeat(32)).unwrap(), oci);
        assert_eq!(
            oci_sha256_from_prefixed(&format!("sha256:{}", "cd".repeat(32))).unwrap(),
            oci
        );
        assert_eq!(oci.to_prefixed(), format!("sha256:{}", "cd".repeat(32)));

        // Cross-length / uppercase / JSON array rejections
        assert!(serde_json::from_str::<CasDigest>(&oci_json).is_err());
        assert!(serde_json::from_str::<OciSha256>(&cas_json).is_err());
        assert!(CasDigest::from_hex(&"AB".repeat(48)).is_err());
        assert!(OciSha256::from_hex(&"CD".repeat(32)).is_err());
        assert!(OciSha256::from_prefixed(&"cd".repeat(32)).is_err());
        assert!(OciSha256::from_prefixed(&format!("sha384:{}", "cd".repeat(32))).is_err());
        assert!(serde_json::from_value::<CasDigest>(serde_json::json!(vec![0u8; 48])).is_err());
        assert!(serde_json::from_value::<OciSha256>(serde_json::json!(vec![0u8; 32])).is_err());
    }

    #[test]
    fn cas_digest_and_oci_sha256_binary_serde() {
        // Minimal non-human-readable Serde harness to verify binary path emits raw 48/32 bytes.
        struct RawBytesSer;
        #[derive(Debug)]
        struct Err(String);
        impl fmt::Display for Err {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::error::Error for Err {}
        impl serde::ser::Error for Err {
            fn custom<T: fmt::Display>(msg: T) -> Self {
                Self(msg.to_string())
            }
        }
        impl serde::de::Error for Err {
            fn custom<T: fmt::Display>(msg: T) -> Self {
                Self(msg.to_string())
            }
        }
        impl Serializer for RawBytesSer {
            type Ok = Vec<u8>;
            type Error = Err;
            type SerializeSeq = serde::ser::Impossible<Vec<u8>, Err>;
            type SerializeTuple = serde::ser::Impossible<Vec<u8>, Err>;
            type SerializeTupleStruct = serde::ser::Impossible<Vec<u8>, Err>;
            type SerializeTupleVariant = serde::ser::Impossible<Vec<u8>, Err>;
            type SerializeMap = serde::ser::Impossible<Vec<u8>, Err>;
            type SerializeStruct = serde::ser::Impossible<Vec<u8>, Err>;
            type SerializeStructVariant = serde::ser::Impossible<Vec<u8>, Err>;
            fn is_human_readable(&self) -> bool {
                false
            }
            fn serialize_bytes(self, v: &[u8]) -> Result<Vec<u8>, Err> {
                Ok(v.to_vec())
            }
            fn serialize_bool(self, _: bool) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_i8(self, _: i8) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_i16(self, _: i16) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_i32(self, _: i32) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_i64(self, _: i64) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_u8(self, _: u8) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_u16(self, _: u16) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_u32(self, _: u32) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_u64(self, _: u64) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_f32(self, _: f32) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_f64(self, _: f64) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_char(self, _: char) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_str(self, _: &str) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_none(self) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_unit(self) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_unit_struct(self, _: &'static str) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, _: &T) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<Vec<u8>, Err> { unreachable!() }
            fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Err> { unreachable!() }
            fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Err> { unreachable!() }
            fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Err> { unreachable!() }
            fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Err> { unreachable!() }
            fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Err> { unreachable!() }
            fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Err> { unreachable!() }
            fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Err> { unreachable!() }
        }
        struct RawBytesDe<'a>(&'a [u8]);
        impl<'de> Deserializer<'de> for RawBytesDe<'de> {
            type Error = Err;
            fn is_human_readable(&self) -> bool {
                false
            }
            fn deserialize_bytes<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Err> {
                visitor.visit_borrowed_bytes(self.0)
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string byte_buf option unit
                unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
            }
            fn deserialize_any<V: de::Visitor<'de>>(self, _: V) -> Result<V::Value, Err> {
                unreachable!()
            }
        }

        let cas = CasDigest([0x5a; 48]);
        let raw_cas = cas.serialize(RawBytesSer).unwrap();
        assert_eq!(raw_cas.len(), 48);
        assert_eq!(CasDigest::deserialize(RawBytesDe(&raw_cas)).unwrap(), cas);
        assert!(CasDigest::deserialize(RawBytesDe(&[0u8; 32])).is_err());

        let oci = OciSha256([0x3c; 32]);
        let raw_oci = oci.serialize(RawBytesSer).unwrap();
        assert_eq!(raw_oci.len(), 32);
        assert_eq!(OciSha256::deserialize(RawBytesDe(&raw_oci)).unwrap(), oci);
        assert!(OciSha256::deserialize(RawBytesDe(&[0u8; 48])).is_err());
    }

    #[test]
    fn block_loc_validate_supports_wave_e_flag_and_rejects_unknown() {
        let pack_id = PackId("12".repeat(48));
        let plain = BlockLoc {
            pack_id: pack_id.clone(),
            offset: 0,
            len: 4096,
            raw_len: 4096,
            flags: 0,
        };
        assert!(plain.validate().is_ok());

        let plain_mismatch = BlockLoc {
            raw_len: 2048,
            ..plain.clone()
        };
        assert_eq!(plain_mismatch.validate(), Err(Errno::EIO));

        let enc_max = BlockLoc {
            pack_id: pack_id.clone(),
            offset: 0,
            len: EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES,
            raw_len: 0,
            flags: PACK_FLAG_ENC_AES256GCM,
        };
        assert!(enc_max.validate().is_ok());

        let enc_min = BlockLoc {
            len: PACK_ENC_FRAMING_BYTES + 1,
            ..enc_max.clone()
        };
        assert!(enc_min.validate().is_ok());

        let enc_empty_pt = BlockLoc {
            len: PACK_ENC_FRAMING_BYTES,
            ..enc_max.clone()
        };
        assert_eq!(enc_empty_pt.validate(), Err(Errno::EIO));

        let enc_too_big = BlockLoc {
            len: EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES + 1,
            ..enc_max.clone()
        };
        assert_eq!(enc_too_big.validate(), Err(Errno::EIO));

        let enc_nonzero_raw_len = BlockLoc {
            len: 4096 + PACK_ENC_FRAMING_BYTES,
            raw_len: 4096,
            ..enc_max.clone()
        };
        assert_eq!(enc_nonzero_raw_len.validate(), Err(Errno::EIO));

        let reserved_compressed = BlockLoc {
            flags: PACK_FLAG_COMPRESSED,
            ..plain.clone()
        };
        assert_eq!(reserved_compressed.validate(), Err(Errno::EIO));

        let unknown_flag = BlockLoc {
            flags: 0x0004,
            ..plain
        };
        assert_eq!(unknown_flag.validate(), Err(Errno::EIO));
    }

    #[test]
    fn volume_encryption_mode_and_lineage_id_roundtrip() {
        assert_eq!(
            VolumeEncryptionMode::default(),
            VolumeEncryptionMode::Encrypted
        );
        assert!(VolumeEncryptionMode::Encrypted.is_encrypted());
        assert!(!VolumeEncryptionMode::PublicUnencrypted.is_encrypted());
        assert!(!VolumeEncryptionMode::Encrypted.allows_key_epoch(0));
        assert!(VolumeEncryptionMode::Encrypted.allows_key_epoch(1));
        assert!(VolumeEncryptionMode::PublicUnencrypted.allows_key_epoch(0));
        assert!(!VolumeEncryptionMode::PublicUnencrypted.allows_key_epoch(1));

        let enc_json = serde_json::to_string(&VolumeEncryptionMode::Encrypted).unwrap();
        assert_eq!(enc_json, "\"encrypted\"");
        let pub_json = serde_json::to_string(&VolumeEncryptionMode::PublicUnencrypted).unwrap();
        assert_eq!(pub_json, "\"public_unencrypted\"");
        assert_eq!(
            serde_json::from_str::<VolumeEncryptionMode>(&enc_json).unwrap(),
            VolumeEncryptionMode::Encrypted
        );
        assert_eq!(
            serde_json::from_str::<VolumeEncryptionMode>(&pub_json).unwrap(),
            VolumeEncryptionMode::PublicUnencrypted
        );

        let id = LineageId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        assert!(!id.is_zero());
        assert!(LineageId::ZERO.is_zero());
        let hex = lineage_id_to_hex(&id);
        assert_eq!(hex, "0123456789abcdeffedcba9876543210");
        assert_eq!(lineage_id_from_hex(&hex).unwrap(), id);
        // Reject uppercase hex and wrong lengths.
        assert_eq!(
            lineage_id_from_hex(&hex.to_ascii_uppercase()),
            Err(Errno::EINVAL)
        );
        assert_eq!(lineage_id_from_hex("0123"), Err(Errno::EINVAL));
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{hex}\""));
        assert_eq!(serde_json::from_str::<LineageId>(&json).unwrap(), id);
    }

    #[test]
    fn wire_timestamp_requires_normalized_nanoseconds() {
        for (nsec, valid) in [
            (999_999_999, true),
            (1_000_000_000, false),
            (u32::MAX, false),
        ] {
            let op = Operation::Fork {
                request: ForkRequest {
                    source_volume: VolumeId("src".into()),
                    source_snapshot: None,
                    source_root: CasDigest([7; 48]),
                    new_volume: VolumeId("dst".into()),
                    ephemeral_if_unmodified: false,
                    created_at: Timespec { sec: 3, nsec },
                },
            };
            let raw = serde_json::to_vec(&Request {
                version: REMOTE_VOLUME_PROTOCOL,
                volume: VolumeId("src".into()),
                call: op,
            })
            .unwrap();
            assert_eq!(
                Request::decode(&raw).map(|_| ()),
                if valid { Ok(()) } else { Err(Errno::EINVAL) }
            );
        }
    }

    #[test]
    fn wire_version_and_strict_fields() {
        assert_eq!(REMOTE_VOLUME_PROTOCOL, 2);
        let raw = r#"{"version":2,"volume":"data","call":{"op":"renew","lease":{"incarnation":2,"fence":3}}}"#;
        let req: Request = serde_json::from_str(raw).unwrap();
        assert_eq!(serde_json::to_string(&req).unwrap(), raw);
        assert!(
            serde_json::from_str::<Request>(
                &raw.replace("\"fence\":3", "\"fence\":3,\"admin\":true")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Request>(
                &raw.replace("\"version\":2", "\"version\":2,\"tenant\":0")
            )
            .is_err()
        );
    }

    #[test]
    fn wave_e_encryption_meta_wraps_and_epoch_update_validation() {
        let pub_meta = VolumeEncryptionMeta::public_unencrypted();
        assert!(pub_meta.validate().is_ok());
        assert!(pub_meta.allows_write_epoch(0));
        assert!(!pub_meta.allows_write_epoch(1));

        let lin = LineageId([0x11; 16]);
        let anc = LineageId([0x22; 16]);
        let mut enc_meta = VolumeEncryptionMeta::encrypted(lin, 2).unwrap();
        enc_meta.ancestor_lineages.push(anc);
        assert!(enc_meta.validate().is_ok());
        assert!(enc_meta.allows_write_epoch(2));
        assert!(!enc_meta.allows_write_epoch(1));
        assert!(enc_meta.allows_lineage(&lin));
        assert!(enc_meta.allows_lineage(&anc));
        assert!(!enc_meta.allows_lineage(&LineageId([0x33; 16])));

        // rekey_required requires min_write_epoch > key_epoch and blocks writes at old epoch.
        let mut rekey = enc_meta.clone();
        rekey.rekey_required = true;
        assert_eq!(rekey.validate(), Err(Errno::EINVAL));
        rekey.min_write_epoch = 3;
        assert!(rekey.validate().is_ok());
        assert!(!rekey.allows_write_epoch(2));
        assert!(!rekey.allows_write_epoch(3));

        // Saturated epoch-exhausted wire state (`key_epoch == u32::MAX`, `min_write_epoch == u32::MAX`,
        // `rekey_required == true`) stays readable while still blocking all writes.
        let mut exhausted = VolumeEncryptionMeta::encrypted(lin, u32::MAX).unwrap();
        exhausted.rekey_required = true;
        assert!(exhausted.validate().is_ok());
        assert!(!exhausted.allows_write_epoch(u32::MAX));
        exhausted.min_write_epoch = u32::MAX - 1;
        assert_eq!(exhausted.validate(), Err(Errno::EINVAL));

        // Duplicate or self ancestor rejected.
        let mut dup_anc = enc_meta.clone();
        dup_anc.ancestor_lineages.push(anc);
        assert_eq!(dup_anc.validate(), Err(Errno::EINVAL));
        let mut self_anc = enc_meta.clone();
        self_anc.ancestor_lineages.push(lin);
        assert_eq!(self_anc.validate(), Err(Errno::EINVAL));

        // StoredDekWrap and KeyEpochUpdate bounds & duplicate recipient checks.
        let r1 = "ab".repeat(48);
        let r2 = "cd".repeat(48);
        let g = "ef".repeat(48);
        let w1 = StoredDekWrap {
            recipient_kid_hex: r1.clone(),
            granter_kid_hex: g.clone(),
            origin_lineage_id: lin,
            key_epoch: 3,
            wrap_json: "{\"version\":2}".to_string(),
        };
        assert!(w1.validate().is_ok());
        let upd = KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 3,
            wraps: vec![w1.clone()],
            sealed_keyring: vec![1, 2, 3],
        };
        assert!(upd.validate().is_ok());
        let dup_upd = KeyEpochUpdate {
            wraps: vec![w1.clone(), w1],
            ..upd.clone()
        };
        assert_eq!(dup_upd.validate(), Err(Errno::EINVAL));
        let bad_kid = StoredDekWrap {
            recipient_kid_hex: "AB".repeat(48),
            granter_kid_hex: g,
            origin_lineage_id: lin,
            key_epoch: 3,
            wrap_json: "{}".to_string(),
        };
        assert_eq!(bad_kid.validate(), Err(Errno::EINVAL));
        assert!(validate_revoked_recipient_kids(&[r1.clone(), r2]).is_ok());
        assert_eq!(
            validate_revoked_recipient_kids(&[r1.clone(), r1]),
            Err(Errno::EINVAL)
        );
        assert_eq!(validate_revoked_recipient_kids(&[]), Err(Errno::EINVAL));

        // Read vs write classification of new operations.
        assert!(!Operation::GetEncryptionMeta {}.writes());
        assert!(
            !Operation::GetDekWraps {
                recipient_kid_hex: "aa".repeat(48),
                key_epoch: None,
            }
            .writes()
        );
        assert!(
            Operation::RotateKeyEpoch {
                lease: Fence {
                    incarnation: 1,
                    fence: 1,
                },
                update: upd,
            }
            .writes()
        );
        assert!(
            Operation::InitVolumeMode {
                mode: VolumeEncryptionMode::PublicUnencrypted,
                initial_epoch: None,
            }
            .writes()
        );
        assert!(
            Operation::RevokeMemberRequireRekey {
                revoked_recipient_kids: vec!["aa".repeat(48)],
            }
            .writes()
        );

        // VolumeError roundtrip with and without rekey_required flag.
        let plain_err = VolumeError::new(Errno::ESTALE);
        assert_eq!(
            serde_json::to_string(&plain_err).unwrap(),
            r#"{"errno":"ESTALE"}"#
        );
        let rekey_err = VolumeError::rekey_required();
        let rekey_json = serde_json::to_string(&rekey_err).unwrap();
        assert_eq!(
            rekey_json,
            r#"{"errno":"ESTALE","rekey_required":true}"#
        );
        assert_eq!(
            serde_json::from_str::<VolumeError>(&rekey_json).unwrap(),
            rekey_err
        );

        // Phase 5 FactoryResetVolume operation & FactoryResetResp roundtrip and deny_unknown_fields.
        let reset_op = Operation::FactoryResetVolume {
            expected: None,
            force_evict_readers: true,
            new_head: None,
            new_nodes: Vec::new(),
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: None,
        };
        assert!(reset_op.writes());
        let reset_req = Request {
            version: REMOTE_VOLUME_PROTOCOL,
            volume: VolumeId("var-vol".into()),
            call: reset_op,
        };
        let reset_bytes = serde_json::to_vec(&reset_req).unwrap();
        let decoded_req = Request::decode(&reset_bytes).unwrap();
        assert!(matches!(
            decoded_req.call,
            Operation::FactoryResetVolume {
                force_evict_readers: true,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                ..
            }
        ));
        // Unknown fields on FactoryResetVolume MUST fail closed.
        let bad_reset = r#"{"version":2,"volume":"var-vol","call":{"op":"factory_reset_volume","force_evict_readers":true,"bogus":1}}"#;
        assert_eq!(Request::decode(bad_reset.as_bytes()).map(|_| ()), Err(Errno::EINVAL));

        let fr_resp = FactoryResetResp {
            purged_wraps: 4,
            purged_snapshots: 2,
            purged_keyrings: 1,
            new_incarnation: 9,
            new_origin_lineage_id: Some(LineageId([0x77; 16])),
        };
        let wrapped = Response::FactoryReset(fr_resp.clone());
        let wrapped_json = serde_json::to_string(&wrapped).unwrap();
        let rt_resp: Response = serde_json::from_str(&wrapped_json).unwrap();
        match rt_resp {
            Response::FactoryReset(inner) => assert_eq!(inner, fr_resp),
            other => panic!("unexpected response variant: {other:?}"),
        }
        assert!(
            serde_json::from_str::<FactoryResetResp>(
                r#"{"purged_wraps":1,"purged_snapshots":0,"purged_keyrings":0,"new_incarnation":2,"extra":true}"#
            )
            .is_err()
        );
    }
}
