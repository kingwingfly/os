//! Pure-Rust, `#![forbid(unsafe_code)]` Linux LUKS2 container library (`os-luks2`).
//!
//! Provides spec-compliant Linux LUKS2 formatting, header inspection, passphrase unlocking,
//! dual-header recovery, bounded KDF execution (wasm32 OOM/DoS protection), and sector-level
//! `aes-xts-plain64` encryption/decryption using audited RustCrypto crates.

#![forbid(unsafe_code)]

pub mod af;
pub mod cipher;
pub mod header;
pub mod kdf;

use crate::af::{AfHash, DEFAULT_AF_STRIPES, af_merge, af_split, af_split_len};
use crate::cipher::{
    CIPHER_AES_XTS_PLAIN64, KEYSLOT_SECTOR_SIZE, XTS_AES256_KEY_LEN, XtsCipher,
};
use crate::header::{
    BinaryHeader, COMPACT_DATA_OFFSET, COMPACT_DEVICE_THRESHOLD, ChecksumAlg, DEFAULT_HDR_SIZE,
    DigestEntry, Keyslot, KeyslotArea, KeyslotKdf, KeyslotPriority, LUKS2_BIN_HDR_LEN, Luks2Config,
    Luks2Metadata, ParsedHeaderCopy, STANDARD_DATA_OFFSET, Segment, SegmentSize, VALID_HDR_SIZES,
    aligned_keyslot_area_size, default_luks1_af, generate_uuid_v4, is_valid_uuid, load_headers,
    round_up_sector, validate_header_and_metadata, validate_json_no_duplicate_keys,
    validate_token_id, validate_token_value, verify_serialized_header,
};
pub use crate::header::{
    validate_header_support, validate_keyslot_support, validate_metadata_support,
};
use crate::kdf::{
    DEFAULT_DIGEST_ITERATIONS, DEFAULT_SALT_LEN, KdfLimits, KdfParams, KdfUnlockBudget,
    SHA512_DIGEST_LEN, compute_pbkdf2_digest, derive_key, validate_pbkdf2_hash,
    verify_pbkdf2_digest,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Errors returned by `os-luks2` operations.
#[derive(Debug)]
pub enum Luks2Error {
    /// Underlying streaming I/O failure.
    Io(std::io::Error),
    /// Input does not contain a recognizable LUKS2 header.
    NotLuks2,
    /// Structurally malformed binary header or JSON metadata.
    InvalidHeader(String),
    /// Header SHA-256/SHA-512 checksum mismatch.
    ChecksumMismatch(String),
    /// Overlapping header, keyslot, or data segment byte ranges.
    Overlap(String),
    /// Passphrase did not unlock any active keyslot.
    WrongPassphrase,
    /// KDF or digest parameters exceed configured [`KdfLimits`].
    KdfLimitExceeded(String),
    /// KDF derivation error.
    Kdf(String),
    /// Unsupported LUKS2 feature, cipher, hash, sector size, or mandatory requirement.
    Unsupported(String),
    /// Invalid caller-supplied argument or format option.
    InvalidArgument(String),
    /// Insufficient header JSON metadata space or keyslot area space (`ENOSPC`).
    NoSpace(String),
    /// Requested LUKS2 token identifier does not exist (`ENOENT`).
    TokenNotFound(String),
    /// System CSPRNG (`getrandom`) error.
    Rng(String),
}

impl fmt::Display for Luks2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::NotLuks2 => write!(f, "not a LUKS2 container"),
            Self::InvalidHeader(msg) => write!(f, "invalid LUKS2 header: {msg}"),
            Self::ChecksumMismatch(msg) => write!(f, "LUKS2 checksum mismatch: {msg}"),
            Self::Overlap(msg) => write!(f, "LUKS2 region overlap: {msg}"),
            Self::WrongPassphrase => write!(f, "no key available with this passphrase"),
            Self::KdfLimitExceeded(msg) => write!(f, "KDF resource limit exceeded: {msg}"),
            Self::Kdf(msg) => write!(f, "KDF error: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported LUKS2 feature: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::NoSpace(msg) => write!(f, "no space left in LUKS2 metadata area: {msg}"),
            Self::TokenNotFound(msg) => write!(f, "LUKS2 token not found: {msg}"),
            Self::Rng(msg) => write!(f, "CSPRNG error: {msg}"),
        }
    }
}

impl std::error::Error for Luks2Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Luks2Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Zeroizing volume (master) key wrapper with redacted [`fmt::Debug`] and constant-time equality.
#[derive(Clone, Eq)]
pub struct VolumeKey(Zeroizing<Vec<u8>>);

impl PartialEq for VolumeKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeKey")
            .field("bits", &(self.0.len() * 8))
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl VolumeKey {
    /// Wrap raw 64-byte AES-256-XTS volume key bytes in a zeroizing container.
    ///
    /// Wraps `bytes` in [`Zeroizing`] immediately so even rejected buffers are zeroized on drop.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Luks2Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != XTS_AES256_KEY_LEN {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid volume key length {} bytes (expected 64 for 512-bit AES-256-XTS)",
                bytes.len()
            )));
        }
        Ok(Self(bytes))
    }

    /// Generate a fresh random 64-byte AES-256-XTS volume key.
    pub fn generate(len: usize) -> Result<Self, Luks2Error> {
        if len != XTS_AES256_KEY_LEN {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid volume key length {len} bytes (expected 64 for 512-bit AES-256-XTS)"
            )));
        }
        let mut buf = Zeroizing::new(vec![0u8; len]);
        getrandom::fill(&mut buf)
            .map_err(|e| Luks2Error::Rng(format!("getrandom failed generating volume key: {e}")))?;
        Ok(Self(buf))
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key length in bytes (`64`).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the key is empty (never true for valid keys).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Key length in bits (`512`).
    pub fn bits(&self) -> u32 {
        (self.0.len() * 8) as u32
    }
}

/// Non-secret summary of a single LUKS2 keyslot for `luksDump` / `status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyslotSummary {
    pub id: String,
    pub key_bits: u32,
    pub cipher: String,
    pub kdf: KdfParams,
    pub af_stripes: u32,
    pub af_hash: String,
    pub area_offset: u64,
    pub area_size: u64,
}

/// Non-secret metadata parsed from a validated LUKS2 container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Luks2Info {
    pub uuid: String,
    pub label: String,
    pub subsystem: String,
    pub seqid: u64,
    pub hdr_size: u64,
    pub json_size: u64,
    pub keyslots_size: u64,
    pub data_offset: u64,
    pub data_size: Option<u64>,
    pub sector_size: u32,
    pub iv_tweak: u64,
    pub cipher: String,
    pub key_bits: u32,
    pub kdf: String,
    pub keyslots: Vec<KeyslotSummary>,
    pub primary_valid: bool,
    pub secondary_valid: bool,
    pub recovered_from_secondary: bool,
    pub raw_json: String,
    pub metadata: Luks2Metadata,
}

impl Luks2Info {
    /// Validate that this container's reconciled metadata uses only features, ciphers, sector
    /// sizes, and keyslots supported for activation by `os-luks2`.
    pub fn validate_support(&self) -> Result<(), Luks2Error> {
        validate_metadata_support(&self.metadata)
    }
}

/// Result of successfully unlocking or formatting a LUKS2 container.
pub struct UnlockedVolume {
    pub info: Luks2Info,
    pub volume_key: VolumeKey,
    pub keyslot_id: String,
}

impl fmt::Debug for UnlockedVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVolume")
            .field("uuid", &self.info.uuid)
            .field("cipher", &self.info.cipher)
            .field("key_bits", &self.info.key_bits)
            .field("keyslot_id", &self.keyslot_id)
            .field("volume_key", &self.volume_key)
            .finish()
    }
}

impl UnlockedVolume {
    /// Construct an [`XtsCipher`] ready for sector encryption/decryption of the data segment.
    pub fn cipher(&self) -> Result<XtsCipher, Luks2Error> {
        XtsCipher::new(&self.info.cipher, self.volume_key.as_bytes())
    }
}

/// Options for formatting a new Linux LUKS2 container via [`format_to_writer`].
#[derive(Clone)]
pub struct FormatOptions {
    /// Optional volume label (max 47 UTF-8 bytes).
    pub label: String,
    /// Optional subsystem label (max 47 UTF-8 bytes).
    pub subsystem: String,
    /// Optional explicit lowercase RFC 4122 UUID (`None` generates a random v4 UUID).
    pub uuid: Option<String>,
    /// Cipher string (default `"aes-xts-plain64"`).
    pub cipher: String,
    /// Total XTS key size in bits (strictly `512` = AES-256-XTS).
    pub key_bits: u32,
    /// Data segment sector size in bytes (`512` default or `4096`).
    pub sector_size: u32,
    /// Keyslot KDF parameters (default `argon2id`, 32 MiB, 4 iterations, 1 thread).
    pub kdf: KdfParams,
    /// PBKDF2 iterations for the LUKS2 volume-key digest (default `1000`).
    pub digest_iterations: u32,
    /// Optional explicit keyslots area size in bytes (4096-aligned).
    pub keyslots_size: Option<u64>,
    /// Optional explicit data segment byte offset (4096-aligned and sector-aligned).
    pub data_offset: Option<u64>,
    /// Optional total backing device/file size in bytes; used to pick standard 16 MiB (`>= 32 MiB`)
    /// vs compact 1 MiB (`< 32 MiB`) metadata layout automatically when `keyslots_size` and
    /// `data_offset` are not explicitly set.
    pub device_size: Option<u64>,
    /// Optional fixed data segment size (`None` writes `"dynamic"`, matching Linux `cryptsetup`).
    pub data_size: Option<u64>,
    /// Optional total size of each LUKS2 metadata area (binary header + JSON area).
    /// Must be a member of [`header::VALID_HDR_SIZES`] (e.g. `16_384`, `32_768`, `65_536`).
    /// Defaults to `None` (`16_384` bytes for backward compatibility).
    pub hdr_size: Option<u64>,
    /// Optional initial LUKS2 tokens written atomically into both headers during format.
    /// Each key must be a canonical decimal ID (`"0"`, `"1"`, ...) and each value must be a JSON
    /// object containing a non-empty `"type"` string fitting inside `hdr_size - 4096`.
    pub initial_tokens: BTreeMap<String, serde_json::Value>,
    /// Optional caller-provided volume key (for deterministic tests or `--volume-key-file`).
    pub volume_key: Option<VolumeKey>,
}

impl fmt::Debug for FormatOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token_ids: Vec<&str> = self.initial_tokens.keys().map(String::as_str).collect();
        f.debug_struct("FormatOptions")
            .field("label", &self.label)
            .field("subsystem", &self.subsystem)
            .field("uuid", &self.uuid)
            .field("cipher", &self.cipher)
            .field("key_bits", &self.key_bits)
            .field("sector_size", &self.sector_size)
            .field("kdf", &self.kdf)
            .field("digest_iterations", &self.digest_iterations)
            .field("hdr_size", &self.hdr_size)
            .field("initial_token_ids", &token_ids)
            .field("keyslots_size", &self.keyslots_size)
            .field("data_offset", &self.data_offset)
            .field("device_size", &self.device_size)
            .field("data_size", &self.data_size)
            .field("volume_key", &self.volume_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            label: String::new(),
            subsystem: String::new(),
            uuid: None,
            cipher: CIPHER_AES_XTS_PLAIN64.to_string(),
            key_bits: 512,
            sector_size: 512,
            kdf: KdfParams::default_argon2id(),
            digest_iterations: DEFAULT_DIGEST_ITERATIONS,
            hdr_size: None,
            initial_tokens: BTreeMap::new(),
            keyslots_size: None,
            data_offset: None,
            device_size: None,
            data_size: None,
            volume_key: None,
        }
    }
}

impl FormatOptions {
    /// Validate all formatting options and resolve `(keyslots_size, data_offset)` without
    /// performing any I/O or allocating key material.
    pub fn validate(&self) -> Result<(u64, u64), Luks2Error> {
        if self.cipher != CIPHER_AES_XTS_PLAIN64 {
            return Err(Luks2Error::Unsupported(format!(
                "unsupported cipher '{}' (expected '{CIPHER_AES_XTS_PLAIN64}')",
                self.cipher
            )));
        }
        let key_size = match self.key_bits {
            512 => XTS_AES256_KEY_LEN,
            other => {
                return Err(Luks2Error::Unsupported(format!(
                    "unsupported key_bits {other} (only 512-bit AES-256-XTS is supported)"
                )));
            }
        };
        if !matches!(self.sector_size, 512 | 4096) {
            return Err(Luks2Error::InvalidArgument(format!(
                "unsupported sector_size {} (expected 512 or 4096)",
                self.sector_size
            )));
        }
        if self.label.as_bytes().contains(&0) || self.label.len() >= 48 {
            return Err(Luks2Error::InvalidArgument(
                "LUKS2 label must be at most 47 UTF-8 bytes without NUL".into(),
            ));
        }
        if self.subsystem.as_bytes().contains(&0) || self.subsystem.len() >= 48 {
            return Err(Luks2Error::InvalidArgument(
                "LUKS2 subsystem must be at most 47 UTF-8 bytes without NUL".into(),
            ));
        }

        let limits = KdfLimits::default();
        limits.validate(&self.kdf)?;
        limits.validate_pbkdf2_iterations(self.digest_iterations, "digest PBKDF2")?;

        if let Some(u) = &self.uuid
            && !is_valid_uuid(u)
        {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid RFC 4122 lowercase UUID '{u}'"
            )));
        }
        if let Some(vk) = &self.volume_key
            && vk.len() != key_size
        {
            return Err(Luks2Error::InvalidArgument(format!(
                "provided volume_key length {} does not match key_bits {}",
                vk.len(),
                self.key_bits
            )));
        }

        let hdr_size = self.hdr_size.unwrap_or(DEFAULT_HDR_SIZE);
        if !VALID_HDR_SIZES.contains(&hdr_size) {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid LUKS2 hdr_size {hdr_size} (must be a member of VALID_HDR_SIZES)"
            )));
        }
        let json_size = hdr_size
            .checked_sub(LUKS2_BIN_HDR_LEN as u64)
            .ok_or_else(|| Luks2Error::InvalidArgument("hdr_size smaller than 4096".into()))?;
        for (tok_id, tok_val) in &self.initial_tokens {
            validate_token_id(tok_id)?;
            validate_token_value(tok_val)?;
        }

        let keyslots_start = hdr_size
            .checked_mul(2)
            .ok_or_else(|| Luks2Error::InvalidArgument("2 * hdr_size overflow".into()))?;
        let ks0_area_size = aligned_keyslot_area_size(key_size, DEFAULT_AF_STRIPES)?;
        let (keyslots_size, data_offset) = resolve_format_layout(
            keyslots_start,
            ks0_area_size,
            self.sector_size as u64,
            self.keyslots_size,
            self.data_offset,
            self.device_size,
        )?;

        // Check exact JSON metadata size budget (including `initial_tokens` and mandatory NUL
        // terminator) before performing any KDF derivation or disk I/O.
        let seg_size = match self.data_size {
            Some(sz) => SegmentSize::Fixed(sz),
            None => SegmentSize::Dynamic,
        };
        let proto_meta = build_format_metadata(
            key_size,
            keyslots_start,
            ks0_area_size,
            &self.cipher,
            &self.kdf,
            &[0u8; DEFAULT_SALT_LEN],
            data_offset,
            seg_size,
            self.sector_size,
            self.digest_iterations,
            &[0u8; DEFAULT_SALT_LEN],
            &[0u8; SHA512_DIGEST_LEN],
            self.initial_tokens.clone(),
            json_size,
            keyslots_size,
        );
        let proto_json = serialize_metadata_checked(&proto_meta, hdr_size)?;
        drop(proto_json);

        if let Some(dev_sz) = self.device_size {
            let min_dev = data_offset
                .checked_add(self.sector_size as u64)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset overflow".into()))?;
            if dev_sz < min_dev {
                return Err(Luks2Error::InvalidArgument(format!(
                    "device size {dev_sz} is too small for data_offset {data_offset} + sector_size {}",
                    self.sector_size
                )));
            }
        }

        if let Some(sz) = self.data_size {
            if sz == 0 || !sz.is_multiple_of(self.sector_size as u64) {
                return Err(Luks2Error::InvalidArgument(format!(
                    "data_size {sz} must be non-zero and a multiple of sector_size {}",
                    self.sector_size
                )));
            }
            let seg_end = data_offset
                .checked_add(sz)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset + data_size overflow".into()))?;
            if let Some(dev_sz) = self.device_size
                && seg_end > dev_sz
            {
                return Err(Luks2Error::InvalidArgument(format!(
                    "data_offset + data_size ({seg_end}) exceeds device_size ({dev_sz})"
                )));
            }
        }

        Ok((keyslots_size, data_offset))
    }
}

/// Fast streaming probe returning `Ok(true)` if `reader` contains a valid, supported Linux LUKS2
/// header (primary or recoverable secondary), `Ok(false)` if not LUKS2, `Err(Luks2Error::Unsupported)`
/// if a recognizable LUKS/LUKS2 container uses unsupported version/requirements/features, or
/// `Err(Luks2Error::Io)` on underlying I/O failures.
pub fn is_luks2<R: Read + Seek>(reader: &mut R) -> Result<bool, Luks2Error> {
    match load_headers(reader) {
        Ok(_) => Ok(true),
        Err(Luks2Error::Io(e)) => Err(Luks2Error::Io(e)),
        Err(Luks2Error::Unsupported(msg)) => Err(Luks2Error::Unsupported(msg)),
        Err(_) => Ok(false),
    }
}

/// Inspect a LUKS2 container from a streaming reader without unlocking any keyslot.
pub fn inspect_from_reader<R: Read + Seek>(reader: &mut R) -> Result<Luks2Info, Luks2Error> {
    let loaded = load_headers(reader)?;
    build_info(
        &loaded.active,
        loaded.primary_valid,
        loaded.secondary_valid,
        loaded.recovered_from_secondary,
    )
}

/// Format a new Linux LUKS2 container onto `writer` (streaming, never buffers the data segment).
///
/// Writes the primary binary header + JSON area at `0`, the secondary binary header + JSON area
/// (with an independent 64-byte salt and checksum) at `16 KiB`, keyslot `"0"` at `32 KiB`, and
/// zeroes any unused metadata gap up to `data_offset` without touching bytes beyond `data_offset`.
pub fn format_to_writer<W: Write + Seek>(
    writer: &mut W,
    passphrase: &[u8],
    opts: &FormatOptions,
) -> Result<UnlockedVolume, Luks2Error> {
    let (keyslots_size, data_offset) = opts.validate()?;
    let key_size = match opts.key_bits {
        512 => XTS_AES256_KEY_LEN,
        _ => unreachable!("validated by FormatOptions::validate"),
    };
    let limits = KdfLimits::default();
    let uuid = match &opts.uuid {
        Some(u) => u.clone(),
        None => generate_uuid_v4()?,
    };

    let hdr_size = opts.hdr_size.unwrap_or(DEFAULT_HDR_SIZE);
    let json_size = hdr_size
        .checked_sub(LUKS2_BIN_HDR_LEN as u64)
        .ok_or_else(|| Luks2Error::InvalidArgument("hdr_size smaller than 4096".into()))?;
    let keyslots_start = hdr_size
        .checked_mul(2)
        .ok_or_else(|| Luks2Error::InvalidArgument("2 * hdr_size overflow".into()))?;
    let ks0_area_size = aligned_keyslot_area_size(key_size, DEFAULT_AF_STRIPES)?;
    let seg_size = match opts.data_size {
        Some(sz) => SegmentSize::Fixed(sz),
        None => SegmentSize::Dynamic,
    };

    // Volume key (master key).
    let volume_key = match &opts.volume_key {
        Some(vk) => vk.clone(),
        None => VolumeKey::generate(key_size)?,
    };

    // Fresh CSPRNG salts: independent 64 B header salts + 32 B KDF salt + 32 B digest salt.
    let mut primary_salt = [0u8; 64];
    let mut secondary_salt = [0u8; 64];
    let mut kdf_salt = Zeroizing::new([0u8; DEFAULT_SALT_LEN]);
    let mut digest_salt = Zeroizing::new([0u8; DEFAULT_SALT_LEN]);
    fill_random(&mut primary_salt)?;
    loop {
        fill_random(&mut secondary_salt)?;
        if secondary_salt != primary_salt {
            break;
        }
    }
    fill_random(&mut *kdf_salt)?;
    fill_random(&mut *digest_salt)?;

    // Derive KEK from passphrase, AF-split volume key (SHA-512), and encrypt keyslot 0 area in 512 B sectors.
    let area_key = derive_key(passphrase, &*kdf_salt, &opts.kdf, key_size, &limits)?;
    let af_buf = af_split(volume_key.as_bytes(), DEFAULT_AF_STRIPES, AfHash::Sha512)?;
    let enc_len = round_up_sector(af_buf.len() as u64, KEYSLOT_SECTOR_SIZE as u64)? as usize;
    let mut encrypted_area = Zeroizing::new(vec![0u8; enc_len]);
    encrypted_area[..af_buf.len()].copy_from_slice(&af_buf);

    let area_cipher = XtsCipher::new(&opts.cipher, &area_key)?;
    area_cipher.encrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut encrypted_area)?;

    // Compute PBKDF2-HMAC-SHA512 digest of volume key (64 bytes, matching `cryptsetup --hash sha512`).
    let digest_bytes = compute_pbkdf2_digest(
        volume_key.as_bytes(),
        &*digest_salt,
        "sha512",
        opts.digest_iterations,
        SHA512_DIGEST_LEN,
        &limits,
    )?;

    // Build LUKS2 JSON metadata (including validated `initial_tokens`).
    let metadata = build_format_metadata(
        key_size,
        keyslots_start,
        ks0_area_size,
        &opts.cipher,
        &opts.kdf,
        &*kdf_salt,
        data_offset,
        seg_size,
        opts.sector_size,
        opts.digest_iterations,
        &*digest_salt,
        digest_bytes.as_slice(),
        opts.initial_tokens.clone(),
        json_size,
        keyslots_size,
    );

    let raw_json = serialize_metadata_checked(&metadata, hdr_size)?;

    let primary_bin = BinaryHeader {
        is_secondary: false,
        version: header::LUKS2_VERSION,
        hdr_size,
        seqid: 1,
        label: opts.label.clone(),
        csum_alg: ChecksumAlg::Sha256,
        salt: primary_salt,
        uuid: uuid.clone(),
        subsystem: opts.subsystem.clone(),
        hdr_offset: 0,
        csum: [0u8; 64],
    };
    let secondary_bin = BinaryHeader {
        is_secondary: true,
        version: header::LUKS2_VERSION,
        hdr_size,
        seqid: 1,
        label: opts.label.clone(),
        csum_alg: ChecksumAlg::Sha256,
        salt: secondary_salt,
        uuid,
        subsystem: opts.subsystem.clone(),
        hdr_offset: hdr_size,
        csum: [0u8; 64],
    };

    // Sanity-validate generated metadata before writing anything to disk.
    validate_header_and_metadata(&primary_bin, &metadata)?;
    validate_header_and_metadata(&secondary_bin, &metadata)?;

    let primary_bytes = primary_bin.serialize_with_json(raw_json.as_bytes())?;
    let secondary_bytes = secondary_bin.serialize_with_json(raw_json.as_bytes())?;

    // Stream metadata + keyslot 0 + zeroed metadata gap up to data_offset.
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(&primary_bytes)?;
    writer.write_all(&secondary_bytes)?;
    writer.write_all(&encrypted_area)?;

    let written_so_far = keyslots_start
        .checked_add(encrypted_area.len() as u64)
        .ok_or_else(|| Luks2Error::InvalidArgument("written length overflow".into()))?;
    if data_offset > written_so_far {
        write_zeros(writer, data_offset - written_so_far)?;
    }
    writer.flush()?;

    let active = ParsedHeaderCopy {
        binary: primary_bin,
        metadata,
        raw_json,
    };
    let info = build_info(&active, true, true, false)?;

    Ok(UnlockedVolume {
        info,
        volume_key,
        keyslot_id: "0".to_string(),
    })
}

/// Unlock a LUKS2 container from a streaming reader using `passphrase`, enforcing `limits`.
///
/// Validates dual headers, prefers the higher `seqid`, falls back cleanly if one header copy is
/// corrupt, enforces [`KdfLimits`] before running Argon2/PBKDF2, and verifies the recovered volume
/// key against the LUKS2 PBKDF2 digest in constant time.
pub fn open_from_reader<R: Read + Seek>(
    reader: &mut R,
    passphrase: &[u8],
    limits: &KdfLimits,
) -> Result<UnlockedVolume, Luks2Error> {
    let loaded = load_headers(reader)?;
    let active = &loaded.active;
    validate_header_support(&active.binary, &active.metadata)?;
    let mut info = build_info(
        active,
        loaded.primary_valid,
        loaded.secondary_valid,
        loaded.recovered_from_secondary,
    )?;

    if active.metadata.segments.len() != 1 {
        return Err(Luks2Error::Unsupported(format!(
            "multi-segment LUKS2 containers ({} segments) are not supported",
            active.metadata.segments.len()
        )));
    }
    let primary_segment_id = active
        .metadata
        .segments
        .keys()
        .next()
        .map(String::as_str)
        .ok_or_else(|| Luks2Error::InvalidHeader("no crypt segment present".into()))?;

    // Order active `luks2` keyslots bound to `primary_segment_id`: `prefer` (2) first, then
    // `normal` (1)/absent, skipping `ignore` (0) and unbound slots (`R4-M17`).
    let candidate_ids = ordered_candidate_keyslot_ids(&active.metadata, primary_segment_id);

    let mut budget = KdfUnlockBudget::new(*limits);
    let mut limit_error: Option<Luks2Error> = None;
    let mut unsupported_error: Option<Luks2Error> = None;

    for slot_id in candidate_ids {
        let ks = &active.metadata.keyslots[slot_id];
        let Some(digest) =
            find_digest_for_keyslot_and_segment(&active.metadata, slot_id, primary_segment_id)
        else {
            continue;
        };
        if digest.digest_type != "pbkdf2" {
            if unsupported_error.is_none() {
                unsupported_error = Some(Luks2Error::Unsupported(format!(
                    "unsupported digest type '{}' on keyslot {slot_id}",
                    digest.digest_type
                )));
            }
            continue;
        }
        if let Err(err) = validate_pbkdf2_hash(&digest.hash) {
            if unsupported_error.is_none() {
                unsupported_error = Some(err);
            }
            continue;
        }

        if let Err(err) = validate_keyslot_support(slot_id, ks) {
            match err {
                Luks2Error::Unsupported(msg) => {
                    if unsupported_error.is_none() {
                        unsupported_error = Some(Luks2Error::Unsupported(msg));
                    }
                    continue;
                }
                other => return Err(other),
            }
        }

        let kdf = ks.kdf.as_ref().ok_or_else(|| {
            Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing kdf"))
        })?;
        let af = ks.af.as_ref().ok_or_else(|| {
            Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing af"))
        })?;
        let area_enc = ks.area.encryption.as_deref().ok_or_else(|| {
            Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing area.encryption"))
        })?;
        let area_key_size = ks.area.key_size.ok_or_else(|| {
            Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing area.key_size"))
        })?;

        // Validate cheap metadata/geometry and base64 fields BEFORE charging KDF budget or
        // running expensive Argon2/PBKDF2 derivations.
        let kdf_salt = kdf.decode_salt()?;
        if kdf_salt.len() < 8 || kdf_salt.len() > 1024 {
            return Err(Luks2Error::InvalidHeader(format!(
                "keyslot {slot_id} KDF salt length {} out of allowed range 8..=1024",
                kdf_salt.len()
            )));
        }
        let digest_salt = digest.decode_salt()?;
        if digest_salt.is_empty() || digest_salt.len() > 1024 {
            return Err(Luks2Error::InvalidHeader(format!(
                "keyslot {slot_id} digest salt length {} out of allowed range 1..=1024",
                digest_salt.len()
            )));
        }
        let expected_digest = digest.decode_digest()?;
        if !(20..=64).contains(&expected_digest.len()) {
            return Err(Luks2Error::InvalidHeader(format!(
                "keyslot {slot_id} digest length {} out of allowed range 20..=64",
                expected_digest.len()
            )));
        }
        let af_hash = AfHash::parse(&af.hash)?;
        let af_len = af_split_len(ks.key_size, af.stripes)?;
        let read_len = round_up_sector(af_len as u64, KEYSLOT_SECTOR_SIZE as u64)? as usize;
        if read_len as u64 > ks.area.size {
            return Err(Luks2Error::InvalidHeader(format!(
                "keyslot {slot_id} area too small for AF payload"
            )));
        }

        let kdf_params = kdf.params();
        if let Err(err) = budget.try_reserve(&kdf_params, digest.iterations) {
            match err {
                Luks2Error::Unsupported(msg) => {
                    if unsupported_error.is_none() {
                        unsupported_error = Some(Luks2Error::Unsupported(msg));
                    }
                    continue;
                }
                Luks2Error::KdfLimitExceeded(msg) => {
                    if limit_error.is_none() {
                        limit_error = Some(Luks2Error::KdfLimitExceeded(msg));
                    }
                    if budget.keyslots_exhausted() {
                        break;
                    }
                    continue;
                }
                other => return Err(other),
            }
        }

        let area_key = derive_key(passphrase, &kdf_salt, &kdf_params, area_key_size, limits)?;

        // Read only this keyslot's encrypted AF payload (bounded by MAX_SINGLE_KEYSLOT_AREA_SIZE).
        reader.seek(SeekFrom::Start(ks.area.offset))?;
        let mut area_buf = Zeroizing::new(vec![0u8; read_len]);
        reader.read_exact(&mut area_buf)?;

        // Keyslot raw area is always encrypted in 512-byte sectors starting at sector 0.
        let area_cipher = XtsCipher::new(area_enc, &area_key)?;
        area_cipher.decrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut area_buf)?;

        let candidate_key = af_merge(&area_buf[..af_len], ks.key_size, af.stripes, af_hash)?;

        if verify_pbkdf2_digest(
            &candidate_key,
            &digest_salt,
            &digest.hash,
            digest.iterations,
            &expected_digest,
            limits,
        )? {
            let volume_key = VolumeKey(candidate_key);
            // Ensure volume key matches segment cipher key length requirements.
            let _ = XtsCipher::new(&info.cipher, volume_key.as_bytes())?;
            // Populate activation key_bits and kdf from the ACTUAL slot that unlocked the segment.
            info.key_bits = (ks.key_size as u32).saturating_mul(8);
            info.kdf = kdf_params.type_name().to_string();
            return Ok(UnlockedVolume {
                info,
                volume_key,
                keyslot_id: slot_id.to_string(),
            });
        }
    }

    if let Some(err) = limit_error {
        return Err(err);
    }
    if let Some(err) = unsupported_error {
        return Err(err);
    }
    Err(Luks2Error::WrongPassphrase)
}

/// Read and verify all LUKS2 JSON tokens from the authoritative (highest valid `seqid`) header.
pub fn read_tokens<R: Read + Seek>(
    reader: &mut R,
) -> Result<BTreeMap<String, serde_json::Value>, Luks2Error> {
    let loaded = load_headers(reader)?;
    Ok(loaded.active.metadata.tokens)
}

/// Insert or replace a validated LUKS2 JSON token atomically across both headers by bumping
/// `seqid`.
///
/// Validates `token_id`, `token_value`, dual-header structure/support, checksums, and exact JSON
/// size budget (`< hdr_size - 4096`) **before** touching disk. Writes and flushes the inactive
/// (backup/older/corrupt) header copy first with `seqid + 1`, then writes and flushes the
/// previously active copy with `seqid + 1`, ensuring a crash at any byte boundary leaves at least
/// one complete, checksum-valid header intact.
pub fn write_token<IO: Read + Write + Seek>(
    io: &mut IO,
    token_id: &str,
    token_value: serde_json::Value,
) -> Result<(), Luks2Error> {
    validate_token_id(token_id)?;
    validate_token_value(&token_value)?;

    let loaded = load_headers(io)?;
    let mut new_meta = loaded.active.metadata.clone();
    new_meta.tokens.insert(token_id.to_string(), token_value);

    commit_dual_headers(io, &loaded.active.binary, &new_meta)?;
    Ok(())
}

/// Remove a LUKS2 JSON token atomically across both headers by bumping `seqid`.
///
/// Returns [`Luks2Error::TokenNotFound`] without touching disk if `token_id` is absent.
pub fn remove_token<IO: Read + Write + Seek>(
    io: &mut IO,
    token_id: &str,
) -> Result<(), Luks2Error> {
    validate_token_id(token_id)?;

    let loaded = load_headers(io)?;
    let mut new_meta = loaded.active.metadata.clone();
    if new_meta.tokens.remove(token_id).is_none() {
        return Err(Luks2Error::TokenNotFound(format!(
            "LUKS2 token '{token_id}' does not exist"
        )));
    }

    commit_dual_headers(io, &loaded.active.binary, &new_meta)?;
    Ok(())
}

/// Atomically replace the keyslot unlocked by `old_passphrase` with a new keyslot derived from
/// `new_passphrase` and `kdf_opts` using default [`KdfLimits`].
///
/// Crash-safety protocol:
/// 1. Validates `kdf_opts` and verifies `old_passphrase` -> recovers volume key in [`Zeroizing`].
///    A wrong passphrase leaves the container byte-for-byte untouched.
/// 2. Allocates a fresh unused keyslot ID and a disjoint 4096-byte aligned raw keyslot area,
///    pre-validates the replacement dual headers and JSON size budget (`< hdr_size - 4096`).
/// 3. Encrypts the AF-split volume key under `new_passphrase`, writes it to the new disjoint
///    keyslot area, and flushes.
/// 4. Commits both LUKS2 headers atomically (`seqid + 1`, backup header first + flush, then
///    previously active header + flush).
/// 5. **Only after** both headers at `seqid + 1` are flushed, overwrites the old keyslot area
///    with CSPRNG bytes followed by zeros and flushes so a mid-change crash can never lock out
///    both passphrases.
pub fn change_passphrase<IO: Read + Write + Seek>(
    io: &mut IO,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf_opts: &KdfParams,
) -> Result<(), Luks2Error> {
    change_passphrase_with_limits(
        io,
        old_passphrase,
        new_passphrase,
        kdf_opts,
        &KdfLimits::default(),
    )
}

/// Variant of [`change_passphrase`] accepting explicit [`KdfLimits`].
pub fn change_passphrase_with_limits<IO: Read + Write + Seek>(
    io: &mut IO,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf_opts: &KdfParams,
    limits: &KdfLimits,
) -> Result<(), Luks2Error> {
    limits.validate(kdf_opts)?;

    // Recover and authenticate the volume key in a Zeroizing wrapper; wrong passphrase fails
    // before any write or allocation touches the device.
    let loaded = load_headers(io)?;
    let unlocked = open_from_reader(io, old_passphrase, limits)?;
    let active_bin = &loaded.active.binary;
    let old_meta = &loaded.active.metadata;

    let old_slot_id = unlocked.keyslot_id.as_str();
    let old_ks = old_meta.keyslots.get(old_slot_id).ok_or_else(|| {
        Luks2Error::InvalidHeader(format!("unlocked keyslot '{old_slot_id}' missing"))
    })?;
    let old_area_offset = old_ks.area.offset;
    let old_area_size = old_ks.area.size;
    let old_priority = old_ks.priority;

    let primary_segment_id = old_meta
        .segments
        .keys()
        .next()
        .map(String::as_str)
        .ok_or_else(|| Luks2Error::InvalidHeader("no crypt segment present".into()))?;
    let has_primary_digest = old_meta.digests.values().any(|d| {
        d.keyslots.iter().any(|k| k == old_slot_id)
            && d.segments.iter().any(|s| s == primary_segment_id)
    });
    if !has_primary_digest {
        return Err(Luks2Error::InvalidHeader(format!(
            "no volume-key digest binds keyslot '{old_slot_id}' to segment '{primary_segment_id}'"
        )));
    }

    let key_size = unlocked.volume_key.len();
    let new_area_size = aligned_keyslot_area_size(key_size, DEFAULT_AF_STRIPES)?;
    let new_slot_id = allocate_free_keyslot_id(old_meta)?;

    // Generate fresh KDF salt and build replacement metadata in memory before allocating disk
    // space or touching disk, verifying `new_slot_id` remains reachable within `limits`.
    let mut new_kdf_salt = Zeroizing::new([0u8; DEFAULT_SALT_LEN]);
    fill_random(&mut *new_kdf_salt)?;

    let mut new_meta = old_meta.clone();
    new_meta.keyslots.remove(old_slot_id);
    new_meta.keyslots.insert(
        new_slot_id.clone(),
        Keyslot {
            slot_type: "luks2".to_string(),
            key_size,
            af: Some(default_luks1_af()),
            area: KeyslotArea {
                area_type: "raw".to_string(),
                offset: 0,
                size: new_area_size,
                encryption: Some(CIPHER_AES_XTS_PLAIN64.to_string()),
                key_size: Some(key_size),
            },
            kdf: Some(KeyslotKdf::from_params(kdf_opts, &*new_kdf_salt)),
            priority: old_priority,
        },
    );
    // Remap ALL digests referencing `old_slot_id` to `new_slot_id`.
    for dig in new_meta.digests.values_mut() {
        let already_has_new = dig.keyslots.iter().any(|k| k == &new_slot_id);
        let mut remapped = Vec::with_capacity(dig.keyslots.len());
        let mut inserted_new = already_has_new;
        for ks_ref in dig.keyslots.drain(..) {
            if ks_ref == old_slot_id {
                if !inserted_new {
                    remapped.push(new_slot_id.clone());
                    inserted_new = true;
                }
            } else {
                remapped.push(ks_ref);
            }
        }
        dig.keyslots = remapped;
    }

    // R3-H1: Verify `new_slot_id` stays reachable within `limits` BEFORE allocating/writing!
    verify_keyslots_reachable_within_limits(
        &new_meta,
        primary_segment_id,
        &[new_slot_id.as_str()],
        limits,
        false,
    )?;

    let new_area_offset = allocate_free_keyslot_area(active_bin, old_meta, new_area_size)?;
    if let Some(ks) = new_meta.keyslots.get_mut(&new_slot_id) {
        ks.area.offset = new_area_offset;
    }

    // Remap every LUKS2 token's `"keyslots"` array from `old_slot_id` to `new_slot_id` inside
    // the same dual-header commit so tokens (e.g. `os.homed.record`) never dangle on a deleted slot.
    for token in new_meta.tokens.values_mut() {
        if let Some(keyslots) = token
            .get_mut("keyslots")
            .and_then(serde_json::Value::as_array_mut)
        {
            let already_has_new = keyslots
                .iter()
                .any(|v| v.as_str() == Some(new_slot_id.as_str()));
            let mut inserted_new = already_has_new;
            let mut remapped = Vec::with_capacity(keyslots.len());
            for entry in keyslots.drain(..) {
                if entry.as_str() == Some(old_slot_id) {
                    if !inserted_new {
                        remapped.push(serde_json::Value::String(new_slot_id.clone()));
                        inserted_new = true;
                    }
                } else {
                    remapped.push(entry);
                }
            }
            *keyslots = remapped;
        }
    }

    // Prepare & verify dual headers BEFORE writing anything to disk (size budget / overlap guard).
    let prepared = prepare_dual_headers(active_bin, &new_meta)?;

    let area_key = derive_key(new_passphrase, &*new_kdf_salt, kdf_opts, key_size, limits)?;
    let af_buf = af_split(
        unlocked.volume_key.as_bytes(),
        DEFAULT_AF_STRIPES,
        AfHash::Sha512,
    )?;
    let enc_len = round_up_sector(af_buf.len() as u64, KEYSLOT_SECTOR_SIZE as u64)? as usize;
    let mut encrypted_area = Zeroizing::new(vec![0u8; enc_len]);
    encrypted_area[..af_buf.len()].copy_from_slice(&af_buf);
    let area_cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &area_key)?;
    area_cipher.encrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut encrypted_area)?;

    // Step 1: Write replacement encrypted keyslot area into unused disjoint offset & flush.
    io.seek(SeekFrom::Start(new_area_offset))?;
    io.write_all(&encrypted_area)?;
    if new_area_size > encrypted_area.len() as u64 {
        write_zeros(io, new_area_size - encrypted_area.len() as u64)?;
    }
    io.flush()?;

    // Step 2: Commit both dual headers atomically (backup header first + flush, active second + flush).
    write_prepared_dual_headers(io, active_bin.is_secondary, active_bin.hdr_size, &prepared)?;

    // Step 3: Only after both headers at `seqid + 1` are durable, wipe old keyslot material.
    wipe_region_random_then_zero(io, old_area_offset, old_area_size)?;
    io.flush()?;

    Ok(())
}

/// Phase 1 of crash-safe two-phase passphrase rotation using default [`KdfLimits`]: unlocks
/// `old_passphrase`, allocates a disjoint keyslot ID and raw area for `new_passphrase`, keeps
/// BOTH keyslots active in all digests referencing the unlocked slot, commits dual headers, and
/// returns `(old_slot_id, new_slot_id)`.
pub fn add_passphrase_keyslot<IO: Read + Write + Seek>(
    io: &mut IO,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf_opts: &KdfParams,
) -> Result<(String, String), Luks2Error> {
    add_passphrase_keyslot_with_limits(
        io,
        old_passphrase,
        new_passphrase,
        kdf_opts,
        &KdfLimits::default(),
    )
}

/// Phase 1 of crash-safe two-phase passphrase rotation with explicit [`KdfLimits`].
///
/// Crash-safety protocol (`R2-B2`):
/// 1. Unlocks `old_passphrase` (`old_slot_id`) and validates `kdf_opts` before touching disk.
/// 2. Allocates a disjoint `new_slot_id` and 4096-byte aligned raw keyslot area, adding
///    `new_slot_id` to every digest and token keyslot array referencing `old_slot_id` while
///    **keeping `old_slot_id` active**.
/// 3. Pre-validates dual headers and JSON size budget before writing the encrypted keyslot area
///    and flushing.
/// 4. Commits dual headers (`seqid + 1`, backup first + flush, then active + flush) and returns
///    `(old_slot_id, new_slot_id)`.
///
/// After the caller durably updates any upper-layer identity file (e.g. encrypted `~/.identity`),
/// complete rotation with [`kill_keyslot_and_put_token`].
pub fn add_passphrase_keyslot_with_limits<IO: Read + Write + Seek>(
    io: &mut IO,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf_opts: &KdfParams,
    limits: &KdfLimits,
) -> Result<(String, String), Luks2Error> {
    limits.validate(kdf_opts)?;

    let loaded = load_headers(io)?;
    let unlocked = open_from_reader(io, old_passphrase, limits)?;
    let active_bin = &loaded.active.binary;
    let old_meta = &loaded.active.metadata;

    let old_slot_id = unlocked.keyslot_id.as_str();
    let old_ks = old_meta.keyslots.get(old_slot_id).ok_or_else(|| {
        Luks2Error::InvalidHeader(format!("unlocked keyslot '{old_slot_id}' missing"))
    })?;
    let old_priority = old_ks.priority;

    let primary_segment_id = old_meta
        .segments
        .keys()
        .next()
        .map(String::as_str)
        .ok_or_else(|| Luks2Error::InvalidHeader("no crypt segment present".into()))?;
    let has_primary_digest = old_meta.digests.values().any(|d| {
        d.keyslots.iter().any(|k| k == old_slot_id)
            && d.segments.iter().any(|s| s == primary_segment_id)
    });
    if !has_primary_digest {
        return Err(Luks2Error::InvalidHeader(format!(
            "no volume-key digest binds keyslot '{old_slot_id}' to segment '{primary_segment_id}'"
        )));
    }

    // R3-H1 / R4-M17: Fail closed BEFORE allocating or writing anything if adding a new active
    // primary-segment-bound keyslot would exceed `limits.max_keyslots_tried` (ignoring unbound
    // imported slots that `open_from_reader` skips before charging `KdfUnlockBudget`).
    let active_non_ignore_after_add = ordered_candidate_keyslot_ids(old_meta, primary_segment_id)
        .len()
        .saturating_add(1);
    if active_non_ignore_after_add > limits.max_keyslots_tried {
        return Err(Luks2Error::KdfLimitExceeded(format!(
            "adding keyslot would leave {active_non_ignore_after_add} active non-Ignore keyslots, exceeding max_keyslots_tried ({})",
            limits.max_keyslots_tried
        )));
    }

    let key_size = unlocked.volume_key.len();
    let new_area_size = aligned_keyslot_area_size(key_size, DEFAULT_AF_STRIPES)?;
    let new_slot_id = allocate_free_keyslot_id(old_meta)?;

    let mut new_kdf_salt = Zeroizing::new([0u8; DEFAULT_SALT_LEN]);
    fill_random(&mut *new_kdf_salt)?;

    let mut new_meta = old_meta.clone();
    new_meta.keyslots.insert(
        new_slot_id.clone(),
        Keyslot {
            slot_type: "luks2".to_string(),
            key_size,
            af: Some(default_luks1_af()),
            area: KeyslotArea {
                area_type: "raw".to_string(),
                offset: 0,
                size: new_area_size,
                encryption: Some(CIPHER_AES_XTS_PLAIN64.to_string()),
                key_size: Some(key_size),
            },
            kdf: Some(KeyslotKdf::from_params(kdf_opts, &*new_kdf_salt)),
            priority: old_priority,
        },
    );

    // Add `new_slot_id` to all digests referencing `old_slot_id`, KEEPING `old_slot_id` active.
    for dig in new_meta.digests.values_mut() {
        if dig.keyslots.iter().any(|k| k == old_slot_id)
            && !dig.keyslots.iter().any(|k| k == &new_slot_id)
        {
            dig.keyslots.push(new_slot_id.clone());
        }
    }

    // R3-H1: Verify BOTH `old_slot_id` and `new_slot_id` remain reachable within `limits`
    // (including `max_keyslots_tried` and cumulative Argon2/PBKDF2 unlock budgets) BEFORE
    // allocating a raw keyslot area or writing anything to disk!
    verify_keyslots_reachable_within_limits(
        &new_meta,
        primary_segment_id,
        &[old_slot_id, new_slot_id.as_str()],
        limits,
        true,
    )?;

    let new_area_offset = allocate_free_keyslot_area(active_bin, old_meta, new_area_size)?;
    if let Some(ks) = new_meta.keyslots.get_mut(&new_slot_id) {
        ks.area.offset = new_area_offset;
    }

    // Add `new_slot_id` to any token keyslot array referencing `old_slot_id` while keeping `old_slot_id`.
    for token in new_meta.tokens.values_mut() {
        if let Some(keyslots) = token
            .get_mut("keyslots")
            .and_then(serde_json::Value::as_array_mut)
            && keyslots.iter().any(|v| v.as_str() == Some(old_slot_id))
            && !keyslots
                .iter()
                .any(|v| v.as_str() == Some(new_slot_id.as_str()))
        {
            keyslots.push(serde_json::Value::String(new_slot_id.clone()));
        }
    }

    let prepared = prepare_dual_headers(active_bin, &new_meta)?;

    let area_key = derive_key(new_passphrase, &*new_kdf_salt, kdf_opts, key_size, limits)?;
    let af_buf = af_split(
        unlocked.volume_key.as_bytes(),
        DEFAULT_AF_STRIPES,
        AfHash::Sha512,
    )?;
    let enc_len = round_up_sector(af_buf.len() as u64, KEYSLOT_SECTOR_SIZE as u64)? as usize;
    let mut encrypted_area = Zeroizing::new(vec![0u8; enc_len]);
    encrypted_area[..af_buf.len()].copy_from_slice(&af_buf);
    let area_cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &area_key)?;
    area_cipher.encrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut encrypted_area)?;

    // Write new keyslot material to disjoint offset & flush before touching headers.
    io.seek(SeekFrom::Start(new_area_offset))?;
    io.write_all(&encrypted_area)?;
    if new_area_size > encrypted_area.len() as u64 {
        write_zeros(io, new_area_size - encrypted_area.len() as u64)?;
    }
    io.flush()?;

    // Commit both headers atomically (`seqid + 1`).
    write_prepared_dual_headers(io, active_bin.is_secondary, active_bin.hdr_size, &prepared)?;

    Ok((old_slot_id.to_string(), new_slot_id))
}

/// Phase 2 of crash-safe two-phase passphrase rotation (`R2-B2`): removes `kill_slot_id` from
/// keyslots, digests, and token keyslot arrays, optionally sets `token_id -> token_value` in the
/// SAME atomic dual-header commit, flushes both headers, and finally zeroes `kill_slot_id`'s old
/// keyslot area and flushes.
///
/// Fails closed BEFORE touching disk if:
/// - `token_id` and `token_value` are not both `Some` or both `None`,
/// - `kill_slot_id` does not exist in active metadata,
/// - killing `kill_slot_id` would leave zero other non-`Ignore` active `"luks2"` keyslots bound
///   to the primary segment digest (`R3-M16`), or
/// - `token_value` is invalid or references `kill_slot_id`.
pub fn kill_keyslot_and_put_token<IO: Read + Write + Seek>(
    io: &mut IO,
    kill_slot_id: &str,
    token_id: Option<&str>,
    token_value: Option<serde_json::Value>,
) -> Result<(), Luks2Error> {
    let token_update = match (token_id, token_value) {
        (Some(tid), Some(tval)) => {
            validate_token_id(tid)?;
            validate_token_value(&tval)?;
            if tval
                .get("keyslots")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(kill_slot_id)))
            {
                return Err(Luks2Error::InvalidArgument(format!(
                    "replacement token '{tid}' must not reference killed keyslot '{kill_slot_id}'"
                )));
            }
            Some((tid.to_string(), tval))
        }
        (None, None) => None,
        _ => {
            return Err(Luks2Error::InvalidArgument(
                "token_id and token_value must both be Some or both be None".into(),
            ));
        }
    };

    let loaded = load_headers(io)?;
    let active_bin = &loaded.active.binary;
    let old_meta = &loaded.active.metadata;

    let kill_ks = old_meta.keyslots.get(kill_slot_id).ok_or_else(|| {
        Luks2Error::InvalidArgument(format!("LUKS2 keyslot '{kill_slot_id}' does not exist"))
    })?;
    let kill_area_offset = kill_ks.area.offset;
    let kill_area_size = kill_ks.area.size;

    let primary_segment_id = old_meta
        .segments
        .keys()
        .next()
        .map(String::as_str)
        .ok_or_else(|| Luks2Error::InvalidHeader("no crypt segment present".into()))?;
    let has_other_active_slot = old_meta.digests.values().any(|dig| {
        dig.segments.iter().any(|s| s == primary_segment_id)
            && dig.keyslots.iter().any(|ks_id| {
                ks_id != kill_slot_id
                    && old_meta.keyslots.get(ks_id).is_some_and(|ks| {
                        ks.slot_type == "luks2"
                            && ks.priority != Some(KeyslotPriority::Ignore)
                    })
            })
    });
    if !has_other_active_slot {
        return Err(Luks2Error::InvalidArgument(format!(
            "cannot kill keyslot '{kill_slot_id}': no other non-Ignore active LUKS2 keyslot remains in primary digest"
        )));
    }

    let mut new_meta = old_meta.clone();
    new_meta.keyslots.remove(kill_slot_id);
    for dig in new_meta.digests.values_mut() {
        dig.keyslots.retain(|ks_id| ks_id != kill_slot_id);
    }
    for token in new_meta.tokens.values_mut() {
        if let Some(keyslots) = token
            .get_mut("keyslots")
            .and_then(serde_json::Value::as_array_mut)
        {
            keyslots.retain(|v| v.as_str() != Some(kill_slot_id));
        }
    }
    if let Some((tid, tval)) = token_update {
        new_meta.tokens.insert(tid, tval);
    }

    let prepared = prepare_dual_headers(active_bin, &new_meta)?;
    write_prepared_dual_headers(io, active_bin.is_secondary, active_bin.hdr_size, &prepared)?;

    if kill_area_size > 0 {
        wipe_region_random_then_zero(io, kill_area_offset, kill_area_size)?;
        io.flush()?;
    }

    Ok(())
}

struct PreparedDualHeaders {
    seqid: u64,
    primary_bytes: Vec<u8>,
    secondary_bytes: Vec<u8>,
}

fn prepare_dual_headers(
    active_bin: &BinaryHeader,
    new_metadata: &Luks2Metadata,
) -> Result<PreparedDualHeaders, Luks2Error> {
    let hdr_size = active_bin.hdr_size;
    if !VALID_HDR_SIZES.contains(&hdr_size) {
        return Err(Luks2Error::InvalidHeader(format!(
            "invalid LUKS2 hdr_size {hdr_size}"
        )));
    }
    let next_seqid = active_bin
        .seqid
        .checked_add(1)
        .ok_or_else(|| Luks2Error::InvalidHeader("LUKS2 seqid overflow".into()))?;

    let mut primary_salt = [0u8; 64];
    let mut secondary_salt = [0u8; 64];
    loop {
        fill_random(&mut primary_salt)?;
        if primary_salt != active_bin.salt {
            break;
        }
    }
    loop {
        fill_random(&mut secondary_salt)?;
        if secondary_salt != primary_salt && secondary_salt != active_bin.salt {
            break;
        }
    }

    let primary_bin = BinaryHeader {
        is_secondary: false,
        version: header::LUKS2_VERSION,
        hdr_size,
        seqid: next_seqid,
        label: active_bin.label.clone(),
        csum_alg: active_bin.csum_alg,
        salt: primary_salt,
        uuid: active_bin.uuid.clone(),
        subsystem: active_bin.subsystem.clone(),
        hdr_offset: 0,
        csum: [0u8; 64],
    };
    let secondary_bin = BinaryHeader {
        is_secondary: true,
        version: header::LUKS2_VERSION,
        hdr_size,
        seqid: next_seqid,
        label: active_bin.label.clone(),
        csum_alg: active_bin.csum_alg,
        salt: secondary_salt,
        uuid: active_bin.uuid.clone(),
        subsystem: active_bin.subsystem.clone(),
        hdr_offset: hdr_size,
        csum: [0u8; 64],
    };

    validate_header_and_metadata(&primary_bin, new_metadata)?;
    validate_header_and_metadata(&secondary_bin, new_metadata)?;

    let raw_json = serialize_metadata_checked(new_metadata, hdr_size)?;
    let primary_bytes = primary_bin.serialize_with_json(raw_json.as_bytes())?;
    let secondary_bytes = secondary_bin.serialize_with_json(raw_json.as_bytes())?;

    verify_serialized_header(&primary_bytes, false, 0)?;
    verify_serialized_header(&secondary_bytes, true, hdr_size)?;

    Ok(PreparedDualHeaders {
        seqid: next_seqid,
        primary_bytes,
        secondary_bytes,
    })
}

fn write_prepared_dual_headers<IO: Write + Seek>(
    io: &mut IO,
    active_is_secondary: bool,
    hdr_size: u64,
    prepared: &PreparedDualHeaders,
) -> Result<(), Luks2Error> {
    // Always overwrite the inactive (backup/older/corrupt) copy FIRST and flush so a crash at
    // any byte boundary leaves at least one intact checksum-valid header (`seqid` or `seqid + 1`).
    if active_is_secondary {
        io.seek(SeekFrom::Start(0))?;
        io.write_all(&prepared.primary_bytes)?;
        io.flush()?;

        io.seek(SeekFrom::Start(hdr_size))?;
        io.write_all(&prepared.secondary_bytes)?;
        io.flush()?;
    } else {
        io.seek(SeekFrom::Start(hdr_size))?;
        io.write_all(&prepared.secondary_bytes)?;
        io.flush()?;

        io.seek(SeekFrom::Start(0))?;
        io.write_all(&prepared.primary_bytes)?;
        io.flush()?;
    }
    Ok(())
}

fn commit_dual_headers<IO: Write + Seek>(
    io: &mut IO,
    active_bin: &BinaryHeader,
    new_metadata: &Luks2Metadata,
) -> Result<u64, Luks2Error> {
    let prepared = prepare_dual_headers(active_bin, new_metadata)?;
    write_prepared_dual_headers(io, active_bin.is_secondary, active_bin.hdr_size, &prepared)?;
    Ok(prepared.seqid)
}

fn serialize_metadata_checked(
    metadata: &Luks2Metadata,
    hdr_size: u64,
) -> Result<String, Luks2Error> {
    let json_area_len = (hdr_size as usize)
        .checked_sub(LUKS2_BIN_HDR_LEN)
        .ok_or_else(|| Luks2Error::InvalidArgument("hdr_size smaller than 4096".into()))?;
    let raw_json = serde_json::to_string(metadata)
        .map_err(|e| Luks2Error::InvalidHeader(format!("failed to serialize LUKS2 JSON: {e}")))?;
    if raw_json.as_bytes().contains(&0) {
        return Err(Luks2Error::InvalidArgument(
            "LUKS2 JSON metadata contains embedded NUL byte".into(),
        ));
    }
    if raw_json.len() >= json_area_len {
        return Err(Luks2Error::NoSpace(format!(
            "LUKS2 JSON metadata ({} bytes) exceeds JSON area capacity ({} bytes)",
            raw_json.len(),
            json_area_len - 1
        )));
    }
    validate_json_no_duplicate_keys(&raw_json)?;
    Ok(raw_json)
}

/// Order active `"luks2"` keyslots bound to `primary_segment_id` in exact [`open_from_reader`]
/// evaluation precedence: `prefer` (2) first, then `normal` (1)/absent, skipping `ignore` (0) and
/// keyslots not bound to `primary_segment_id` (`R4-M17`), tie-broken by numeric ID.
fn ordered_candidate_keyslot_ids<'a>(
    metadata: &'a Luks2Metadata,
    primary_segment_id: &str,
) -> Vec<&'a str> {
    let mut candidate_ids: Vec<(u8, u64, &str)> = Vec::new();
    for (id, ks) in &metadata.keyslots {
        if ks.slot_type != "luks2" {
            continue;
        }
        if find_digest_for_keyslot_and_segment(metadata, id, primary_segment_id).is_none() {
            continue;
        }
        let prio_rank = match ks.priority {
            Some(KeyslotPriority::Prefer) => 0u8,
            Some(KeyslotPriority::Normal) | None => 1u8,
            Some(KeyslotPriority::Ignore) => continue,
        };
        let numeric_id = id.parse::<u64>().unwrap_or(u64::MAX);
        candidate_ids.push((prio_rank, numeric_id, id.as_str()));
    }
    candidate_ids.sort();
    candidate_ids.into_iter().map(|(_, _, id)| id).collect()
}

/// Simulate [`open_from_reader`]'s exact slot evaluation order and [`KdfUnlockBudget`] reservation
/// to guarantee every slot in `required_slot_ids` remains reachable within `limits` (`R3-H1`).
fn verify_keyslots_reachable_within_limits(
    metadata: &Luks2Metadata,
    primary_segment_id: &str,
    required_slot_ids: &[&str],
    limits: &KdfLimits,
    require_total_within_budget: bool,
) -> Result<(), Luks2Error> {
    for &req_id in required_slot_ids {
        if find_digest_for_keyslot_and_segment(metadata, req_id, primary_segment_id).is_none() {
            return Err(Luks2Error::InvalidHeader(format!(
                "keyslot '{req_id}' is not bound to primary segment '{primary_segment_id}'"
            )));
        }
    }
    let candidate_ids = ordered_candidate_keyslot_ids(metadata, primary_segment_id);
    if require_total_within_budget && candidate_ids.len() > limits.max_keyslots_tried {
        return Err(Luks2Error::KdfLimitExceeded(format!(
            "adding keyslot would leave {} active non-Ignore keyslots, exceeding max_keyslots_tried ({})",
            candidate_ids.len(),
            limits.max_keyslots_tried
        )));
    }

    let mut budget = KdfUnlockBudget::new(*limits);
    let mut reached = vec![false; required_slot_ids.len()];

    for slot_id in candidate_ids {
        let req_idx = required_slot_ids.iter().position(|&id| id == slot_id);
        let ks = &metadata.keyslots[slot_id];
        let Some(digest) =
            find_digest_for_keyslot_and_segment(metadata, slot_id, primary_segment_id)
        else {
            if req_idx.is_some() {
                return Err(Luks2Error::InvalidHeader(format!(
                    "keyslot '{slot_id}' is not bound to primary segment '{primary_segment_id}'"
                )));
            }
            continue;
        };
        if digest.digest_type != "pbkdf2" {
            if req_idx.is_some() {
                return Err(Luks2Error::Unsupported(format!(
                    "unsupported digest type '{}' on keyslot {slot_id}",
                    digest.digest_type
                )));
            }
            continue;
        }
        if let Err(err) = validate_pbkdf2_hash(&digest.hash) {
            if req_idx.is_some() {
                return Err(err);
            }
            continue;
        }
        if let Err(err) = validate_keyslot_support(slot_id, ks) {
            match err {
                Luks2Error::Unsupported(msg) => {
                    if req_idx.is_some() {
                        return Err(Luks2Error::Unsupported(msg));
                    }
                    continue;
                }
                other => return Err(other),
            }
        }
        let kdf = ks.kdf.as_ref().ok_or_else(|| {
            Luks2Error::InvalidHeader(format!("keyslot {slot_id} missing kdf"))
        })?;
        let kdf_params = kdf.params();
        match budget.try_reserve(&kdf_params, digest.iterations) {
            Ok(()) => {
                if let Some(idx) = req_idx {
                    reached[idx] = true;
                    if reached.iter().all(|&r| r) {
                        return Ok(());
                    }
                }
            }
            Err(Luks2Error::Unsupported(msg)) => {
                if req_idx.is_some() {
                    return Err(Luks2Error::Unsupported(msg));
                }
                continue;
            }
            Err(Luks2Error::KdfLimitExceeded(msg)) => {
                if req_idx.is_some() {
                    return Err(Luks2Error::KdfLimitExceeded(format!(
                        "keyslot '{slot_id}' unreachable within unlock KDF budget: {msg}"
                    )));
                }
                if budget.keyslots_exhausted() {
                    break;
                }
                continue;
            }
            Err(other) => return Err(other),
        }
    }

    for (idx, &is_reached) in reached.iter().enumerate() {
        if !is_reached {
            return Err(Luks2Error::KdfLimitExceeded(format!(
                "keyslot '{}' unreachable within max_keyslots_tried ({}) and unlock KDF limits",
                required_slot_ids[idx], limits.max_keyslots_tried
            )));
        }
    }
    Ok(())
}

fn allocate_free_keyslot_id(metadata: &Luks2Metadata) -> Result<String, Luks2Error> {
    // LUKS2 supports 32 standard slots by convention; cap search at 1024 to stay bounded.
    for id in 0u32..1024 {
        let s = id.to_string();
        if !metadata.keyslots.contains_key(&s) {
            return Ok(s);
        }
    }
    Err(Luks2Error::NoSpace(
        "no free LUKS2 keyslot ID available".into(),
    ))
}

fn allocate_free_keyslot_area(
    binary: &BinaryHeader,
    metadata: &Luks2Metadata,
    needed_size: u64,
) -> Result<u64, Luks2Error> {
    let region_start = binary
        .hdr_size
        .checked_mul(2)
        .ok_or_else(|| Luks2Error::InvalidHeader("2 * hdr_size overflow".into()))?;
    let region_end = region_start
        .checked_add(metadata.config.keyslots_size)
        .ok_or_else(|| Luks2Error::InvalidHeader("keyslots region end overflow".into()))?;

    let mut used: Vec<(u64, u64)> = Vec::with_capacity(metadata.keyslots.len());
    for ks in metadata.keyslots.values() {
        if ks.area.size > 0 {
            let end = ks
                .area
                .offset
                .checked_add(ks.area.size)
                .ok_or_else(|| Luks2Error::Overlap("keyslot area end overflow".into()))?;
            used.push((ks.area.offset, end));
        }
    }
    used.sort_unstable();

    let mut cursor = round_up_sector(region_start, 4096)?;
    for (u_start, u_end) in used {
        if let Some(cand_end) = cursor.checked_add(needed_size)
            && cand_end <= u_start
            && cand_end <= region_end
        {
            return Ok(cursor);
        }
        if u_end > cursor {
            cursor = round_up_sector(u_end, 4096)?;
        }
    }
    if let Some(cand_end) = cursor.checked_add(needed_size)
        && cand_end <= region_end
    {
        return Ok(cursor);
    }
    Err(Luks2Error::NoSpace(format!(
        "insufficient contiguous space in LUKS2 keyslots area for {needed_size}-byte replacement keyslot"
    )))
}

fn wipe_region_random_then_zero<IO: Write + Seek>(
    io: &mut IO,
    offset: u64,
    len: u64,
) -> Result<(), Luks2Error> {
    let mut rng_buf = Zeroizing::new(vec![0u8; len.min(65_536) as usize]);
    if !rng_buf.is_empty() {
        io.seek(SeekFrom::Start(offset))?;
        let mut rem = len;
        while rem > 0 {
            let n = rem.min(rng_buf.len() as u64) as usize;
            fill_random(&mut rng_buf[..n])?;
            io.write_all(&rng_buf[..n])?;
            rem -= n as u64;
        }
    }
    io.seek(SeekFrom::Start(offset))?;
    write_zeros(io, len)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_format_metadata(
    key_size: usize,
    keyslots_start: u64,
    ks0_area_size: u64,
    cipher: &str,
    kdf: &KdfParams,
    kdf_salt: &[u8],
    data_offset: u64,
    seg_size: SegmentSize,
    sector_size: u32,
    digest_iterations: u32,
    digest_salt: &[u8],
    digest_bytes: &[u8],
    tokens: BTreeMap<String, serde_json::Value>,
    json_size: u64,
    keyslots_size: u64,
) -> Luks2Metadata {
    let mut keyslots = BTreeMap::new();
    keyslots.insert(
        "0".to_string(),
        Keyslot {
            slot_type: "luks2".to_string(),
            key_size,
            af: Some(default_luks1_af()),
            area: KeyslotArea {
                area_type: "raw".to_string(),
                offset: keyslots_start,
                size: ks0_area_size,
                encryption: Some(cipher.to_string()),
                key_size: Some(key_size),
            },
            kdf: Some(KeyslotKdf::from_params(kdf, kdf_salt)),
            priority: None,
        },
    );

    let mut segments = BTreeMap::new();
    segments.insert(
        "0".to_string(),
        Segment {
            segment_type: "crypt".to_string(),
            offset: data_offset,
            size: seg_size,
            iv_tweak: 0,
            encryption: cipher.to_string(),
            sector_size,
            integrity: None,
            flags: None,
        },
    );

    let mut digests = BTreeMap::new();
    digests.insert(
        "0".to_string(),
        DigestEntry {
            digest_type: "pbkdf2".to_string(),
            keyslots: vec!["0".to_string()],
            segments: vec!["0".to_string()],
            hash: "sha512".to_string(),
            iterations: digest_iterations,
            salt: BASE64.encode(digest_salt),
            digest: BASE64.encode(digest_bytes),
        },
    );

    Luks2Metadata {
        keyslots,
        tokens,
        segments,
        digests,
        config: Luks2Config {
            json_size,
            keyslots_size,
            flags: None,
            requirements: None,
        },
    }
}

fn find_digest_for_keyslot_and_segment<'a>(
    metadata: &'a Luks2Metadata,
    slot_id: &str,
    segment_id: &str,
) -> Option<&'a DigestEntry> {
    metadata.digests.values().find(|d| {
        d.keyslots.iter().any(|k| k == slot_id) && d.segments.iter().any(|s| s == segment_id)
    })
}

fn resolve_format_layout(
    keyslots_start: u64,
    min_keyslot_area: u64,
    sector_size: u64,
    explicit_keyslots_size: Option<u64>,
    explicit_data_offset: Option<u64>,
    device_size: Option<u64>,
) -> Result<(u64, u64), Luks2Error> {
    let min_keyslots_size = round_up_sector(min_keyslot_area, 4096)?;

    match (explicit_keyslots_size, explicit_data_offset) {
        (Some(ks_sz), Some(doff)) => {
            if ks_sz % 4096 != 0 || ks_sz < min_keyslots_size || ks_sz > header::MAX_KEYSLOTS_AREA_SIZE {
                return Err(Luks2Error::InvalidArgument(format!(
                    "keyslots_size {ks_sz} must be 4096-aligned and in {min_keyslots_size}..={}",
                    header::MAX_KEYSLOTS_AREA_SIZE
                )));
            }
            let min_doff = keyslots_start
                .checked_add(ks_sz)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset overflow".into()))?;
            if doff < min_doff || doff % 4096 != 0 || doff % sector_size != 0 {
                return Err(Luks2Error::InvalidArgument(format!(
                    "data_offset {doff} must be >= {min_doff} and aligned to 4096 and sector_size {sector_size}"
                )));
            }
            Ok((ks_sz, doff))
        }
        (Some(ks_sz), None) => {
            if ks_sz % 4096 != 0 || ks_sz < min_keyslots_size || ks_sz > header::MAX_KEYSLOTS_AREA_SIZE {
                return Err(Luks2Error::InvalidArgument(format!(
                    "keyslots_size {ks_sz} must be 4096-aligned and in {min_keyslots_size}..={}",
                    header::MAX_KEYSLOTS_AREA_SIZE
                )));
            }
            let raw_doff = keyslots_start
                .checked_add(ks_sz)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset overflow".into()))?;
            let doff = round_up_sector(raw_doff, sector_size.max(4096))?;
            Ok((ks_sz, doff))
        }
        (None, Some(doff)) => {
            let min_doff = keyslots_start
                .checked_add(min_keyslots_size)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset overflow".into()))?;
            if doff < min_doff || doff % 4096 != 0 || doff % sector_size != 0 {
                return Err(Luks2Error::InvalidArgument(format!(
                    "data_offset {doff} must be >= {min_doff} and aligned to 4096 and sector_size {sector_size}"
                )));
            }
            let ks_sz = doff - keyslots_start;
            if ks_sz > header::MAX_KEYSLOTS_AREA_SIZE {
                return Err(Luks2Error::InvalidArgument(format!(
                    "implied keyslots_size {ks_sz} exceeds max {}",
                    header::MAX_KEYSLOTS_AREA_SIZE
                )));
            }
            Ok((ks_sz, doff))
        }
        (None, None) => {
            // Always reserve capacity for >= 2 keyslots in auto-sized layouts (including compact
            // `< 32 MiB` containers with larger `hdr_size`, `R2-M7`) so passphrase rotation never
            // fails with `NoSpace`.
            let min_auto_keyslots_size = min_keyslots_size
                .checked_mul(2)
                .ok_or_else(|| Luks2Error::InvalidArgument("keyslots_size overflow".into()))?;
            let min_doff = keyslots_start
                .checked_add(min_auto_keyslots_size)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset overflow".into()))?;
            if let Some(dev_sz) = device_size
                && dev_sz < COMPACT_DEVICE_THRESHOLD
            {
                if COMPACT_DATA_OFFSET >= min_doff {
                    return Ok((COMPACT_DATA_OFFSET - keyslots_start, COMPACT_DATA_OFFSET));
                }
                let aligned_doff = round_up_sector(min_doff, sector_size.max(4096))?;
                return Ok((aligned_doff - keyslots_start, aligned_doff));
            }
            if STANDARD_DATA_OFFSET >= min_doff {
                Ok((STANDARD_DATA_OFFSET - keyslots_start, STANDARD_DATA_OFFSET))
            } else {
                let aligned_doff = round_up_sector(min_doff, sector_size.max(4096))?;
                Ok((aligned_doff - keyslots_start, aligned_doff))
            }
        }
    }
}

fn build_info(
    active: &ParsedHeaderCopy,
    primary_valid: bool,
    secondary_valid: bool,
    recovered_from_secondary: bool,
) -> Result<Luks2Info, Luks2Error> {
    let seg = active
        .metadata
        .segments
        .get("0")
        .or_else(|| active.metadata.segments.values().next())
        .ok_or_else(|| Luks2Error::InvalidHeader("no crypt segment present".into()))?;

    let mut keyslots = Vec::new();
    let mut primary_key_bits: Option<u32> = None;
    let mut primary_kdf: Option<String> = None;

    for (id, ks) in &active.metadata.keyslots {
        if ks.slot_type != "luks2" {
            continue;
        }
        let Some(kdf) = &ks.kdf else { continue };
        let Some(af) = &ks.af else { continue };
        let kdf_params = kdf.params();
        let bits = (ks.key_size as u32).saturating_mul(8);
        if primary_key_bits.is_none() {
            primary_key_bits = Some(bits);
            primary_kdf = Some(kdf_params.type_name().to_string());
        }
        keyslots.push(KeyslotSummary {
            id: id.clone(),
            key_bits: bits,
            cipher: ks
                .area
                .encryption
                .clone()
                .unwrap_or_else(|| seg.encryption.clone()),
            kdf: kdf_params,
            af_stripes: af.stripes,
            af_hash: af.hash.clone(),
            area_offset: ks.area.offset,
            area_size: ks.area.size,
        });
    }

    let data_size = match seg.size {
        SegmentSize::Dynamic => None,
        SegmentSize::Fixed(n) => Some(n),
    };

    Ok(Luks2Info {
        uuid: active.binary.uuid.clone(),
        label: active.binary.label.clone(),
        subsystem: active.binary.subsystem.clone(),
        seqid: active.binary.seqid,
        hdr_size: active.binary.hdr_size,
        json_size: active.metadata.config.json_size,
        keyslots_size: active.metadata.config.keyslots_size,
        data_offset: seg.offset,
        data_size,
        sector_size: seg.sector_size,
        iv_tweak: seg.iv_tweak,
        cipher: seg.encryption.clone(),
        key_bits: primary_key_bits.unwrap_or(512),
        kdf: primary_kdf.unwrap_or_else(|| "unknown".to_string()),
        keyslots,
        primary_valid,
        secondary_valid,
        recovered_from_secondary,
        raw_json: active.raw_json.clone(),
        metadata: active.metadata.clone(),
    })
}

fn fill_random(dst: &mut [u8]) -> Result<(), Luks2Error> {
    getrandom::fill(dst).map_err(|e| Luks2Error::Rng(format!("getrandom failed: {e}")))
}

fn write_zeros<W: Write>(writer: &mut W, mut remaining: u64) -> Result<(), Luks2Error> {
    static CHUNK: [u8; 65_536] = [0u8; 65_536];
    while remaining > 0 {
        let n = remaining.min(CHUNK.len() as u64) as usize;
        writer.write_all(&CHUNK[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{COMPACT_KEYSLOTS_SIZE, LUKS2_BIN_HDR_LEN};
    use std::io::Cursor;

    fn fast_pbkdf2_opts(device_size: u64) -> FormatOptions {
        FormatOptions {
            label: "test-vol".into(),
            subsystem: "os-luks2".into(),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1000,
            },
            digest_iterations: 1000,
            device_size: Some(device_size),
            ..Default::default()
        }
    }

    #[test]
    fn format_inspect_open_and_sector_crypto_roundtrip() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"correct-horse-battery", &opts).unwrap();
        assert_eq!(formatted.info.data_offset, COMPACT_DATA_OFFSET);
        assert_eq!(formatted.info.keyslots_size, COMPACT_KEYSLOTS_SIZE);
        assert_eq!(formatted.info.key_bits, 512);
        assert_eq!(formatted.info.sector_size, 512);
        assert_eq!(formatted.info.label, "test-vol");
        assert_eq!(formatted.info.subsystem, "os-luks2");
        assert!(formatted.info.primary_valid && formatted.info.secondary_valid);

        assert!(is_luks2(&mut backing).unwrap());

        let inspected = inspect_from_reader(&mut backing).unwrap();
        assert_eq!(inspected.uuid, formatted.info.uuid);
        assert_eq!(inspected.data_offset, COMPACT_DATA_OFFSET);

        let unlocked = open_from_reader(
            &mut backing,
            b"correct-horse-battery",
            &KdfLimits::default(),
        )
        .unwrap();
        assert_eq!(unlocked.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        assert_eq!(unlocked.keyslot_id, "0");

        // Wrong passphrase must fail cleanly.
        let err = open_from_reader(&mut backing, b"wrong-pass", &KdfLimits::default()).unwrap_err();
        assert!(matches!(err, Luks2Error::WrongPassphrase));

        // Encrypt & decrypt sector at data_offset.
        let cipher = unlocked.cipher().unwrap();
        let plain = [0x42u8; 512];
        let mut sector = plain;
        cipher.encrypt_sector(7, unlocked.info.iv_tweak, &mut sector).unwrap();
        assert_ne!(sector, plain);
        cipher.decrypt_sector(7, unlocked.info.iv_tweak, &mut sector).unwrap();
        assert_eq!(sector, plain);
    }

    #[test]
    fn corrupt_primary_falls_back_to_secondary_and_vice_versa() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"pass123", &opts).unwrap();
        let original = backing.into_inner();

        // Corrupt primary header checksum/magic -> must recover from secondary!
        let mut corrupt_primary = original.clone();
        corrupt_primary[0] ^= 0xff;
        let mut c1 = Cursor::new(corrupt_primary);
        assert!(is_luks2(&mut c1).unwrap());
        let u1 = open_from_reader(&mut c1, b"pass123", &KdfLimits::default()).unwrap();
        assert!(!u1.info.primary_valid);
        assert!(u1.info.secondary_valid);
        assert!(u1.info.recovered_from_secondary);
        assert_eq!(u1.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // Corrupt secondary header -> must still open via primary!
        let mut corrupt_secondary = original.clone();
        corrupt_secondary[DEFAULT_HDR_SIZE as usize + 12] ^= 0xff;
        let mut c2 = Cursor::new(corrupt_secondary);
        assert!(is_luks2(&mut c2).unwrap());
        let u2 = open_from_reader(&mut c2, b"pass123", &KdfLimits::default()).unwrap();
        assert!(u2.info.primary_valid);
        assert!(!u2.info.secondary_valid);
        assert!(!u2.info.recovered_from_secondary);
        assert_eq!(u2.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // Corrupt both -> must reject!
        let mut corrupt_both = original;
        corrupt_both[0] ^= 0xff;
        corrupt_both[DEFAULT_HDR_SIZE as usize] ^= 0xff;
        let mut c3 = Cursor::new(corrupt_both);
        assert!(!is_luks2(&mut c3).unwrap());
        assert!(open_from_reader(&mut c3, b"pass123", &KdfLimits::default()).is_err());
    }

    #[test]
    fn higher_seqid_secondary_header_wins() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"seqpass", &opts).unwrap();
        let mut raw = backing.into_inner();

        // Rebuild secondary header with seqid = 5 and a new label.
        let mut sec_bin = BinaryHeader::parse_raw(
            raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + LUKS2_BIN_HDR_LEN]
                .try_into()
                .unwrap(),
            true,
            DEFAULT_HDR_SIZE,
        )
        .unwrap();
        sec_bin.seqid = 5;
        sec_bin.label = "newer-label".into();
        let sec_bytes = sec_bin
            .serialize_with_json(formatted.info.raw_json.as_bytes())
            .unwrap();
        raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2].copy_from_slice(&sec_bytes);

        let mut c = Cursor::new(raw);
        let u = open_from_reader(&mut c, b"seqpass", &KdfLimits::default()).unwrap();
        assert_eq!(u.info.seqid, 5);
        assert_eq!(u.info.label, "newer-label");
        assert!(u.info.primary_valid && u.info.secondary_valid);
        assert!(u.info.recovered_from_secondary);
    }

    #[test]
    fn rejects_overlap_bad_json_size_and_mandatory_requirements() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"pass", &opts).unwrap();
        let raw = backing.into_inner();

        let primary_bin = BinaryHeader::parse_raw(
            raw[..LUKS2_BIN_HDR_LEN].try_into().unwrap(),
            false,
            0,
        )
        .unwrap();

        // 1. Mismatched config.json_size
        let mut bad_json_sz = formatted.info.metadata.clone();
        bad_json_sz.config.json_size = 4096;
        assert!(matches!(
            validate_header_and_metadata(&primary_bin, &bad_json_sz),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // 2. Overlapping segment into keyslots area
        let mut bad_overlap = formatted.info.metadata.clone();
        bad_overlap.segments.get_mut("0").unwrap().offset = 65_536;
        assert!(matches!(
            validate_header_and_metadata(&primary_bin, &bad_overlap),
            Err(Luks2Error::Overlap(_))
        ));

        // 3. Keyslot area outside keyslots region
        let mut bad_ks_area = formatted.info.metadata.clone();
        bad_ks_area.keyslots.get_mut("0").unwrap().area.offset = 16_384;
        assert!(matches!(
            validate_header_and_metadata(&primary_bin, &bad_ks_area),
            Err(Luks2Error::Overlap(_))
        ));

        // 4. Unknown mandatory requirement
        let mut bad_req = formatted.info.metadata.clone();
        bad_req.config.requirements = Some(header::Luks2Requirements {
            mandatory: Some(vec!["online-reencrypt-v2".into()]),
        });
        assert!(matches!(
            validate_header_and_metadata(&primary_bin, &bad_req),
            Err(Luks2Error::Unsupported(_))
        ));
    }

    #[test]
    fn open_enforces_kdf_limits_before_running_kdf() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = FormatOptions {
            kdf: KdfParams::Argon2id {
                time: 4,
                memory_kib: 8192,
                cpus: 1,
            },
            digest_iterations: 1000,
            device_size: Some(2 * 1024 * 1024),
            ..Default::default()
        };
        format_to_writer(&mut backing, b"argon-pass", &opts).unwrap();

        let tight_limits = KdfLimits {
            max_memory_kib: 4096,
            ..Default::default()
        };
        let err = open_from_reader(&mut backing, b"argon-pass", &tight_limits).unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));

        // Normal limits unlock cleanly.
        let unlocked =
            open_from_reader(&mut backing, b"argon-pass", &KdfLimits::default()).unwrap();
        assert_eq!(unlocked.info.kdf, "argon2id");
    }

    #[test]
    fn debug_redacts_volume_key_and_unlocked_volume() {
        let vk = VolumeKey::from_bytes(vec![0xde; 64]).unwrap();
        let dbg = format!("{vk:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("dede"));
        assert!(!dbg.contains("222"));

        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let mut opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        opts.volume_key = Some(vk);
        let opts_dbg = format!("{opts:?}");
        assert!(opts_dbg.contains("<redacted>"));
        assert!(!opts_dbg.contains("222"));

        let unlocked = format_to_writer(&mut backing, b"p", &opts).unwrap();
        let u_dbg = format!("{unlocked:?}");
        assert!(u_dbg.contains("<redacted>"));
        assert!(!u_dbg.contains("222"));
    }

    #[test]
    fn is_luks2_returns_false_on_empty_short_and_non_luks_buffers() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(!is_luks2(&mut empty).unwrap());

        let mut short = Cursor::new(vec![0x55u8; 512]);
        assert!(!is_luks2(&mut short).unwrap());

        let mut random_like = Cursor::new(vec![0xaa_u8; 65_536]);
        assert!(!is_luks2(&mut random_like).unwrap());
    }

    #[test]
    fn higher_seqid_unsupported_mandatory_req_never_downgrades() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"seqpass", &opts).unwrap();
        let base_raw = backing.into_inner();

        let mut unsupported_meta = formatted.info.metadata.clone();
        unsupported_meta.config.requirements = Some(header::Luks2Requirements {
            mandatory: Some(vec!["online-reencrypt-v2".into()]),
        });
        let unsupported_json = serde_json::to_string(&unsupported_meta).unwrap();

        // Case A: primary has higher seqid (2) with unsupported mandatory requirement,
        // while secondary has older seqid (1) without mandatory requirements -> MUST NOT downgrade!
        let mut raw_a = base_raw.clone();
        let mut pri_bin = BinaryHeader::parse_raw(
            raw_a[..LUKS2_BIN_HDR_LEN].try_into().unwrap(),
            false,
            0,
        )
        .unwrap();
        pri_bin.seqid = 2;
        let pri_bytes = pri_bin
            .serialize_with_json(unsupported_json.as_bytes())
            .unwrap();
        raw_a[..DEFAULT_HDR_SIZE as usize].copy_from_slice(&pri_bytes);

        let mut ca = Cursor::new(raw_a);
        assert!(matches!(
            open_from_reader(&mut ca, b"seqpass", &KdfLimits::default()),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(
            inspect_from_reader(&mut ca),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(is_luks2(&mut ca), Err(Luks2Error::Unsupported(_))));

        // Case B: secondary has higher seqid (3) with unsupported mandatory requirement,
        // while primary has older seqid (1) -> MUST NOT activate stale primary!
        let mut raw_b = base_raw;
        let mut sec_bin = BinaryHeader::parse_raw(
            raw_b[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + LUKS2_BIN_HDR_LEN]
                .try_into()
                .unwrap(),
            true,
            DEFAULT_HDR_SIZE,
        )
        .unwrap();
        sec_bin.seqid = 3;
        let sec_bytes = sec_bin
            .serialize_with_json(unsupported_json.as_bytes())
            .unwrap();
        raw_b[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2]
            .copy_from_slice(&sec_bytes);

        let mut cb = Cursor::new(raw_b);
        assert!(matches!(
            open_from_reader(&mut cb, b"seqpass", &KdfLimits::default()),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(is_luks2(&mut cb), Err(Luks2Error::Unsupported(_))));
    }

    #[test]
    fn rejects_dm_integrity_segment_flags_and_multi_segment_containers() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"segpass", &opts).unwrap();
        let base_raw = backing.into_inner();

        let rebuild = |meta: &Luks2Metadata| -> Vec<u8> {
            let mut raw = base_raw.clone();
            let json = serde_json::to_string(meta).unwrap();
            let pri_bin = BinaryHeader::parse_raw(
                raw[..LUKS2_BIN_HDR_LEN].try_into().unwrap(),
                false,
                0,
            )
            .unwrap();
            let sec_bin = BinaryHeader::parse_raw(
                raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + LUKS2_BIN_HDR_LEN]
                    .try_into()
                    .unwrap(),
                true,
                DEFAULT_HDR_SIZE,
            )
            .unwrap();
            let pb = pri_bin.serialize_with_json(json.as_bytes()).unwrap();
            let sb = sec_bin.serialize_with_json(json.as_bytes()).unwrap();
            raw[..DEFAULT_HDR_SIZE as usize].copy_from_slice(&pb);
            raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2].copy_from_slice(&sb);
            raw
        };

        // 1. dm-integrity segment -> Unsupported
        let mut integrity_meta = formatted.info.metadata.clone();
        integrity_meta.segments.get_mut("0").unwrap().integrity = Some(serde_json::json!({
            "type": "hmac(sha256)",
            "journal_encryption": "none",
            "journal_integrity": "none",
            "key_size": 32
        }));
        let mut c1 = Cursor::new(rebuild(&integrity_meta));
        assert!(matches!(
            open_from_reader(&mut c1, b"segpass", &KdfLimits::default()),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(is_luks2(&mut c1), Err(Luks2Error::Unsupported(_))));

        // 2. Semantic segment flags -> Unsupported
        let mut flagged_meta = formatted.info.metadata.clone();
        flagged_meta.segments.get_mut("0").unwrap().flags = Some(vec!["in-reencryption".into()]);
        let mut c2 = Cursor::new(rebuild(&flagged_meta));
        assert!(matches!(
            open_from_reader(&mut c2, b"segpass", &KdfLimits::default()),
            Err(Luks2Error::Unsupported(_))
        ));

        // 3. Multi-segment container -> Unsupported
        let mut multi_meta = formatted.info.metadata.clone();
        multi_meta.segments.get_mut("0").unwrap().size = SegmentSize::Fixed(512 * 1024);
        multi_meta.segments.insert(
            "1".into(),
            Segment {
                segment_type: "crypt".into(),
                offset: COMPACT_DATA_OFFSET + 512 * 1024,
                size: SegmentSize::Dynamic,
                iv_tweak: 1024,
                encryption: CIPHER_AES_XTS_PLAIN64.into(),
                sector_size: 512,
                integrity: None,
                flags: None,
            },
        );
        let mut c3 = Cursor::new(rebuild(&multi_meta));
        assert!(matches!(
            open_from_reader(&mut c3, b"segpass", &KdfLimits::default()),
            Err(Luks2Error::Unsupported(_))
        ));
    }

    #[test]
    fn unlocked_volume_uses_actual_keyslot_bits_and_kdf_and_respects_priority() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"slot1-pass", &opts).unwrap();
        let mut raw = backing.into_inner();

        // Add an earlier unbound keyslot "0" (with different key_size = 32 / 256-bit and Ignore
        // priority 0) and move the real bound slot to "1" (512-bit, Prefer priority 2).
        let mut meta = formatted.info.metadata.clone();
        let mut slot1 = meta.keyslots.remove("0").unwrap();
        slot1.priority = Some(KeyslotPriority::Prefer);

        let mut dummy_slot0 = slot1.clone();
        dummy_slot0.key_size = 32; // 256-bit
        dummy_slot0.area.offset = slot1.area.offset + slot1.area.size;
        dummy_slot0.area.size = aligned_keyslot_area_size(32, DEFAULT_AF_STRIPES).unwrap();
        dummy_slot0.area.key_size = Some(32);
        dummy_slot0.kdf = Some(KeyslotKdf::from_params(
            &KdfParams::Argon2id {
                time: 4,
                memory_kib: 8192,
                cpus: 1,
            },
            &[0x33; 32],
        ));
        dummy_slot0.priority = Some(KeyslotPriority::Ignore);

        meta.keyslots.insert("0".into(), dummy_slot0);
        meta.keyslots.insert("1".into(), slot1);
        meta.digests.get_mut("0").unwrap().keyslots = vec!["1".into()];

        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("\"priority\":0"));
        assert!(json.contains("\"priority\":2"));

        let pri_bin = BinaryHeader::parse_raw(raw[..LUKS2_BIN_HDR_LEN].try_into().unwrap(), false, 0)
            .unwrap();
        let sec_bin = BinaryHeader::parse_raw(
            raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + LUKS2_BIN_HDR_LEN]
                .try_into()
                .unwrap(),
            true,
            DEFAULT_HDR_SIZE,
        )
        .unwrap();
        raw[..DEFAULT_HDR_SIZE as usize]
            .copy_from_slice(&pri_bin.serialize_with_json(json.as_bytes()).unwrap());
        raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2]
            .copy_from_slice(&sec_bin.serialize_with_json(json.as_bytes()).unwrap());

        let mut cur = Cursor::new(raw);
        let unlocked = open_from_reader(&mut cur, b"slot1-pass", &KdfLimits::default()).unwrap();
        assert_eq!(unlocked.keyslot_id, "1");
        assert_eq!(unlocked.info.key_bits, 512);
        assert_eq!(unlocked.info.kdf, "pbkdf2");
    }

    #[test]
    fn format_options_validate_rejects_bad_inputs_before_io() {
        let bad_cipher = FormatOptions {
            cipher: "aes-cbc-essiv:sha256".into(),
            ..Default::default()
        };
        assert!(matches!(bad_cipher.validate(), Err(Luks2Error::Unsupported(_))));

        let bad_size = FormatOptions {
            device_size: Some(65_536),
            ..Default::default()
        };
        assert!(matches!(
            bad_size.validate(),
            Err(Luks2Error::InvalidArgument(_))
        ));

        let bad_label = FormatOptions {
            label: "x".repeat(48),
            ..Default::default()
        };
        assert!(matches!(
            bad_label.validate(),
            Err(Luks2Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn open_enforces_aggregate_kdf_budget_across_multiple_keyslots() {
        // Format container with slot 0 (Argon2id 2048 KiB, t=2 -> work=4096).
        let mut backing = Cursor::new(vec![0u8; 4 * 1024 * 1024]);
        let opts = FormatOptions {
            kdf: KdfParams::Argon2id {
                time: 2,
                memory_kib: 2048,
                cpus: 1,
            },
            digest_iterations: 100,
            keyslots_size: Some(2 * 1024 * 1024),
            data_offset: Some(2 * 1024 * 1024 + DEFAULT_HDR_SIZE * 2),
            device_size: Some(4 * 1024 * 1024),
            ..Default::default()
        };
        let formatted = format_to_writer(&mut backing, b"slot0-secret", &opts).unwrap();
        let mut raw = backing.into_inner();
        let mut meta = load_headers(&mut Cursor::new(&raw)).unwrap().active.metadata;

        // Add slot 1 (Argon2id 2048 KiB, t=2) and slot 2 (PBKDF2 500 iters) unlocking the same VK.
        let limits = KdfLimits::default();
        let ks_area_sz = meta.keyslots["0"].area.size;
        let slot1_off = meta.keyslots["0"].area.offset + ks_area_sz;
        let slot2_off = slot1_off + ks_area_sz;

        let write_slot = |raw: &mut [u8],
                          off: u64,
                          pass: &[u8],
                          salt: &[u8; 32],
                          kdf: &KdfParams| {
            let area_key =
                derive_key(pass, salt, kdf, formatted.volume_key.len(), &limits).unwrap();
            let af_buf = af_split(
                formatted.volume_key.as_bytes(),
                DEFAULT_AF_STRIPES,
                AfHash::Sha512,
            )
            .unwrap();
            let enc_len =
                round_up_sector(af_buf.len() as u64, KEYSLOT_SECTOR_SIZE as u64).unwrap() as usize;
            let mut enc = vec![0u8; enc_len];
            enc[..af_buf.len()].copy_from_slice(&af_buf);
            let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &area_key).unwrap();
            cipher
                .encrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut enc)
                .unwrap();
            raw[off as usize..off as usize + enc_len].copy_from_slice(&enc);
        };

        let s1_kdf = KdfParams::Argon2id {
            time: 2,
            memory_kib: 2048,
            cpus: 1,
        };
        let s1_salt = [0x21u8; 32];
        write_slot(&mut raw, slot1_off, b"slot1-secret", &s1_salt, &s1_kdf);
        meta.keyslots.insert(
            "1".into(),
            Keyslot {
                slot_type: "luks2".into(),
                key_size: formatted.volume_key.len(),
                af: Some(default_luks1_af()),
                area: KeyslotArea {
                    area_type: "raw".into(),
                    offset: slot1_off,
                    size: ks_area_sz,
                    encryption: Some(CIPHER_AES_XTS_PLAIN64.into()),
                    key_size: Some(formatted.volume_key.len()),
                },
                kdf: Some(KeyslotKdf::from_params(&s1_kdf, &s1_salt)),
                priority: None,
            },
        );

        let s2_kdf = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 500,
        };
        let s2_salt = [0x22u8; 32];
        write_slot(&mut raw, slot2_off, b"slot2-secret", &s2_salt, &s2_kdf);
        meta.keyslots.insert(
            "2".into(),
            Keyslot {
                slot_type: "luks2".into(),
                key_size: formatted.volume_key.len(),
                af: Some(default_luks1_af()),
                area: KeyslotArea {
                    area_type: "raw".into(),
                    offset: slot2_off,
                    size: ks_area_sz,
                    encryption: Some(CIPHER_AES_XTS_PLAIN64.into()),
                    key_size: Some(formatted.volume_key.len()),
                },
                kdf: Some(KeyslotKdf::from_params(&s2_kdf, &s2_salt)),
                priority: None,
            },
        );

        meta.digests
            .get_mut("0")
            .unwrap()
            .keyslots
            .extend(["1".into(), "2".into()]);

        let json = serde_json::to_string(&meta).unwrap();
        let pri_bin = BinaryHeader::parse_raw(
            raw[..header::LUKS2_BIN_HDR_LEN].try_into().unwrap(),
            false,
            0,
        )
        .unwrap();
        let sec_bin = BinaryHeader::parse_raw(
            raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + header::LUKS2_BIN_HDR_LEN]
                .try_into()
                .unwrap(),
            true,
            DEFAULT_HDR_SIZE,
        )
        .unwrap();
        raw[..DEFAULT_HDR_SIZE as usize]
            .copy_from_slice(&pri_bin.serialize_with_json(json.as_bytes()).unwrap());
        raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2]
            .copy_from_slice(&sec_bin.serialize_with_json(json.as_bytes()).unwrap());

        // 1. Aggregate Argon2 memory cap (3000 KiB) admits slot 0 (2048 KiB) but blocks slot 1
        //    (cumulative 4096 KiB > 3000 KiB), returning KdfLimitExceeded instead of running slot 1.
        let mem_capped = KdfLimits {
            max_total_argon2_memory_kib: 3000,
            ..Default::default()
        };
        let err = open_from_reader(&mut Cursor::new(&raw), b"slot1-secret", &mem_capped)
            .unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));
        // Yet slot 2 (PBKDF2, zero Argon2 memory) still succeeds within the remaining budget!
        let u2 = open_from_reader(&mut Cursor::new(&raw), b"slot2-secret", &mem_capped).unwrap();
        assert_eq!(u2.keyslot_id, "2");

        // 2. Aggregate keyslot attempt cap (1) stops after slot 0 and reports KdfLimitExceeded.
        let count_capped = KdfLimits {
            max_keyslots_tried: 1,
            ..Default::default()
        };
        assert!(matches!(
            open_from_reader(&mut Cursor::new(&raw), b"slot2-secret", &count_capped),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));

        // 3. Aggregate PBKDF2 cap (650 < slot0 digest 100 + slot1 digest 100 + slot2 500 + digest 100 = 800)
        //    blocks slot 2 while still letting slot 1 succeed.
        let pbkdf2_capped = KdfLimits {
            max_total_pbkdf2_iterations: 650,
            ..Default::default()
        };
        assert!(matches!(
            open_from_reader(&mut Cursor::new(&raw), b"slot2-secret", &pbkdf2_capped),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));
        let u1 =
            open_from_reader(&mut Cursor::new(&raw), b"slot1-secret", &pbkdf2_capped).unwrap();
        assert_eq!(u1.keyslot_id, "1");
    }

    #[test]
    fn root_reexported_support_validators_accept_valid_and_reject_unsupported_metadata() {
        let mut raw = vec![0u8; 2 * 1024 * 1024];
        let opts = FormatOptions {
            device_size: Some(raw.len() as u64),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1000,
            },
            digest_iterations: 100,
            ..Default::default()
        };
        format_to_writer(&mut Cursor::new(&mut raw), b"valid-pass", &opts).unwrap();

        let info = inspect_from_reader(&mut Cursor::new(&raw)).unwrap();
        info.validate_support().unwrap();
        validate_metadata_support(&info.metadata).unwrap();
        validate_keyslot_support("0", &info.metadata.keyslots["0"]).unwrap();

        // Unsupported mandatory requirement -> Unsupported.
        let mut bad_req = info.clone();
        bad_req.metadata.config.requirements = Some(header::Luks2Requirements {
            mandatory: Some(vec!["online-reencrypt-v2".into()]),
        });
        assert!(matches!(
            bad_req.validate_support(),
            Err(Luks2Error::Unsupported(_))
        ));

        // Unsupported keyslot area encryption -> validate_keyslot_support returns Unsupported.
        let mut bad_ks = info.metadata.keyslots["0"].clone();
        bad_ks.area.encryption = Some("serpent-xts-plain64".into());
        assert!(matches!(
            validate_keyslot_support("0", &bad_ks),
            Err(Luks2Error::Unsupported(_))
        ));

        // AES-128-XTS keyslot key_size or area.key_size (32 bytes) -> Unsupported.
        let mut bad_key_sz = info.metadata.keyslots["0"].clone();
        bad_key_sz.key_size = 32;
        assert!(matches!(
            validate_keyslot_support("0", &bad_key_sz),
            Err(Luks2Error::Unsupported(_))
        ));
        let mut bad_area_sz = info.metadata.keyslots["0"].clone();
        bad_area_sz.area.key_size = Some(32);
        assert!(matches!(
            validate_keyslot_support("0", &bad_area_sz),
            Err(Luks2Error::Unsupported(_))
        ));

        // SHA-256 AF hash or PBKDF2 KDF hash -> Unsupported.
        let mut bad_af = info.metadata.keyslots["0"].clone();
        bad_af.af.as_mut().unwrap().hash = "sha256".into();
        assert!(matches!(
            validate_keyslot_support("0", &bad_af),
            Err(Luks2Error::Unsupported(_))
        ));
        let mut bad_kdf = info.metadata.keyslots["0"].clone();
        bad_kdf.kdf = Some(KeyslotKdf::Pbkdf2 {
            hash: "sha256".into(),
            iterations: 1000,
            salt: BASE64.encode([0x11u8; 32]),
        });
        assert!(matches!(
            validate_keyslot_support("0", &bad_kdf),
            Err(Luks2Error::Unsupported(_))
        ));

        // SHA-256 volume-key digest -> validate_metadata_support returns Unsupported.
        let mut bad_dig = info.metadata.clone();
        bad_dig.digests.get_mut("0").unwrap().hash = "sha256".into();
        assert!(matches!(
            validate_metadata_support(&bad_dig),
            Err(Luks2Error::Unsupported(_))
        ));
    }

    #[test]
    fn enforces_aes256_xts_and_sha512_on_format_and_open_while_accepting_sha512_header_csum() {
        // 1. FormatOptions rejects AES-128-XTS (256-bit) and PBKDF2-SHA256 cleanly.
        let aes128_opts = FormatOptions {
            key_bits: 256,
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        assert!(matches!(
            aes128_opts.validate(),
            Err(Luks2Error::Unsupported(_))
        ));
        let mut dummy = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        assert!(matches!(
            format_to_writer(&mut dummy, b"pass", &aes128_opts),
            Err(Luks2Error::Unsupported(_))
        ));

        let sha256_kdf_opts = FormatOptions {
            kdf: KdfParams::Pbkdf2 {
                hash: "sha256".into(),
                iterations: 1000,
            },
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        assert!(matches!(
            sha256_kdf_opts.validate(),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(
            format_to_writer(&mut dummy, b"pass", &sha256_kdf_opts),
            Err(Luks2Error::Unsupported(_))
        ));

        // 2. VolumeKey strictly requires 64 bytes (rejects 32-byte AES-128 key).
        assert!(matches!(
            VolumeKey::from_bytes(vec![0xaa; 32]),
            Err(Luks2Error::InvalidArgument(_))
        ));
        assert!(matches!(
            VolumeKey::generate(32),
            Err(Luks2Error::InvalidArgument(_))
        ));

        // 3. Valid container emits binary header csum_alg="sha256", af.hash="sha512",
        //    digest.hash="sha512" (64B), and also reads cleanly when binary header uses "sha512".
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let formatted = format_to_writer(
            &mut backing,
            b"hardened-pass",
            &fast_pbkdf2_opts(2 * 1024 * 1024),
        )
        .unwrap();
        let raw = backing.into_inner();
        assert_eq!(formatted.info.keyslots[0].af_hash, "sha512");
        assert_eq!(formatted.info.metadata.digests["0"].hash, "sha512");
        assert_eq!(
            formatted.info.metadata.digests["0"].decode_digest().unwrap().len(),
            SHA512_DIGEST_LEN
        );

        let mut pri_bin = BinaryHeader::parse_raw(
            raw[..LUKS2_BIN_HDR_LEN].try_into().unwrap(),
            false,
            0,
        )
        .unwrap();
        assert_eq!(pri_bin.csum_alg, ChecksumAlg::Sha256);

        // Re-sign both headers using SHA-512 binary header checksum -> must still open cleanly!
        let mut sha512_csum_raw = raw.clone();
        let mut sec_bin = BinaryHeader::parse_raw(
            raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + LUKS2_BIN_HDR_LEN]
                .try_into()
                .unwrap(),
            true,
            DEFAULT_HDR_SIZE,
        )
        .unwrap();
        pri_bin.csum_alg = ChecksumAlg::Sha512;
        sec_bin.csum_alg = ChecksumAlg::Sha512;
        let pb = pri_bin
            .serialize_with_json(formatted.info.raw_json.as_bytes())
            .unwrap();
        let sb = sec_bin
            .serialize_with_json(formatted.info.raw_json.as_bytes())
            .unwrap();
        sha512_csum_raw[..DEFAULT_HDR_SIZE as usize].copy_from_slice(&pb);
        sha512_csum_raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2]
            .copy_from_slice(&sb);
        let u = open_from_reader(
            &mut Cursor::new(sha512_csum_raw),
            b"hardened-pass",
            &KdfLimits::default(),
        )
        .unwrap();
        assert_eq!(u.volume_key.as_bytes(), formatted.volume_key.as_bytes());
    }

    /// Fault-injecting streaming `Read + Write + Seek` wrapper used to simulate power-cut /
    /// partial-write crashes at exact write-call or byte counts.
    struct CrashIo {
        inner: Cursor<Vec<u8>>,
        fail_after_bytes: Option<usize>,
        written_bytes: usize,
        flushes: usize,
        fail_on_flush: Option<usize>,
    }

    impl CrashIo {
        fn new(buf: Vec<u8>) -> Self {
            Self {
                inner: Cursor::new(buf),
                fail_after_bytes: None,
                written_bytes: 0,
                flushes: 0,
                fail_on_flush: None,
            }
        }

        fn fail_after_writing(mut self, bytes: usize) -> Self {
            self.fail_after_bytes = Some(bytes);
            self
        }

        fn into_inner(self) -> Vec<u8> {
            self.inner.into_inner()
        }
    }

    impl Read for CrashIo {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Seek for CrashIo {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    impl Write for CrashIo {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(limit) = self.fail_after_bytes {
                if self.written_bytes >= limit {
                    return Err(std::io::Error::other("simulated power loss"));
                }
                let allow = (limit - self.written_bytes).min(buf.len());
                if allow < buf.len() {
                    let n = self.inner.write(&buf[..allow])?;
                    self.written_bytes += n;
                    return Err(std::io::Error::other("simulated torn write"));
                }
            }
            let n = self.inner.write(buf)?;
            self.written_bytes += n;
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            if self.fail_on_flush == Some(self.flushes) {
                return Err(std::io::Error::other("simulated flush failure"));
            }
            self.inner.flush()
        }
    }

    fn realistic_homed_mldsa87_token(revision: u64) -> serde_json::Value {
        // ML-DSA-87 signature is 4,627 bytes raw -> 6,170 chars unpadded base64url.
        let sig_b64 = "A".repeat(6_170);
        let signer_key_id = "ab".repeat(48); // 96-hex SHA-384
        let priv_hash = "cd".repeat(48);
        let tok = serde_json::json!({
            "type": "os.homed.record",
            "keyslots": ["0"],
            "version": 1,
            "userName": "alice",
            "uid": 60001,
            "gid": 60001,
            "realName": "Alice Example",
            "homeDirectory": "/home/alice",
            "shell": "/usr/bin/osh",
            "memberOf": ["wheel"],
            "environment": {
                "EDITOR": "/usr/bin/editor",
                "LANG": "C.UTF-8"
            },
            "quotaBytes": 1_073_741_824u64,
            "storage": {
                "kind": "luks2",
                "imagePath": "/home/alice.home",
                "luksCipher": "aes-xts-plain64",
                "luksVolumeKeySize": 64
            },
            "revision": revision,
            "lastChangeUSec": 1_765_000_000_000_000u64,
            "privileged_hash_sha384": priv_hash,
            "signature": {
                "alg": "ml-dsa-87",
                "signer_key_id": signer_key_id,
                "sig_b64": sig_b64
            },
            "padding": "z".repeat(400)
        });
        assert!(serde_json::to_string(&tok).unwrap().len() >= 7_000);
        tok
    }

    #[test]
    fn format_64k_and_32k_headers_with_realistic_7k_homed_token() {
        let token = realistic_homed_mldsa87_token(1);
        let mut initial_tokens = BTreeMap::new();
        initial_tokens.insert("0".to_string(), token.clone());

        for hdr_size in [32_768u64, 65_536u64] {
            let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
            let opts = FormatOptions {
                hdr_size: Some(hdr_size),
                initial_tokens: initial_tokens.clone(),
                ..fast_pbkdf2_opts(2 * 1024 * 1024)
            };
            let formatted = format_to_writer(&mut backing, b"homed-secret", &opts).unwrap();
            assert_eq!(formatted.info.hdr_size, hdr_size);
            assert_eq!(formatted.info.json_size, hdr_size - 4096);
            assert_eq!(formatted.info.data_offset, COMPACT_DATA_OFFSET);
            assert_eq!(formatted.info.keyslots_size, COMPACT_DATA_OFFSET - 2 * hdr_size);
            assert_eq!(formatted.info.keyslots[0].area_offset, 2 * hdr_size);
            assert!(formatted.info.primary_valid && formatted.info.secondary_valid);

            let tokens = read_tokens(&mut backing).unwrap();
            assert_eq!(tokens.len(), 1);
            assert_eq!(tokens.get("0"), Some(&token));

            let unlocked =
                open_from_reader(&mut backing, b"homed-secret", &KdfLimits::default()).unwrap();
            assert_eq!(unlocked.volume_key.as_bytes(), formatted.volume_key.as_bytes());

            // Corrupt primary header -> secondary probed cleanly at `hdr_size` preserves token!
            let mut raw = backing.into_inner();
            raw[0] ^= 0xff;
            let mut degraded = Cursor::new(raw);
            let recovered_tokens = read_tokens(&mut degraded).unwrap();
            assert_eq!(recovered_tokens.get("0"), Some(&token));
            let u2 = open_from_reader(&mut degraded, b"homed-secret", &KdfLimits::default())
                .unwrap();
            assert!(!u2.info.primary_valid);
            assert!(u2.info.secondary_valid);
            assert!(u2.info.recovered_from_secondary);
            assert_eq!(u2.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        }

        // Invalid hdr_size rejected before I/O.
        for bad in [0u64, 4096, 8192, 24_576, 8 * 1024 * 1024] {
            let opts = FormatOptions {
                hdr_size: Some(bad),
                ..fast_pbkdf2_opts(2 * 1024 * 1024)
            };
            assert!(matches!(opts.validate(), Err(Luks2Error::InvalidArgument(_))));
        }

        // Oversized initial token (> hdr_size - 4096) rejected with NoSpace before touching disk.
        let mut huge_tokens = BTreeMap::new();
        huge_tokens.insert(
            "0".into(),
            serde_json::json!({
                "type": "os.homed.record",
                "blob": "X".repeat(62_000),
            }),
        );
        let huge_opts = FormatOptions {
            hdr_size: Some(65_536),
            initial_tokens: huge_tokens,
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        assert!(matches!(huge_opts.validate(), Err(Luks2Error::NoSpace(_))));
        let sentinel = vec![0x5a_u8; 2 * 1024 * 1024];
        let mut cur = Cursor::new(sentinel.clone());
        assert!(matches!(
            format_to_writer(&mut cur, b"pass", &huge_opts),
            Err(Luks2Error::NoSpace(_))
        ));
        assert_eq!(cur.into_inner(), sentinel);

        // Debug redacts/omits full token payload while displaying token IDs and hdr_size.
        let dbg_opts = FormatOptions {
            hdr_size: Some(65_536),
            initial_tokens,
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        let dbg_str = format!("{dbg_opts:?}");
        assert!(dbg_str.contains("65536"));
        assert!(!dbg_str.contains(&"A".repeat(100)));
    }

    #[test]
    fn write_and_remove_token_dual_header_and_crash_fallback() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = FormatOptions {
            hdr_size: Some(65_536),
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        format_to_writer(&mut backing, b"tokpass", &opts).unwrap();
        assert!(read_tokens(&mut backing).unwrap().is_empty());

        let tok_v1 = realistic_homed_mldsa87_token(1);
        write_token(&mut backing, "0", tok_v1.clone()).unwrap();
        let info1 = inspect_from_reader(&mut backing).unwrap();
        assert_eq!(info1.seqid, 2);
        assert!(info1.primary_valid && info1.secondary_valid);
        assert_eq!(read_tokens(&mut backing).unwrap().get("0"), Some(&tok_v1));

        // Reject bad token IDs, invalid token shapes, and oversized payloads without mutating disk.
        let snap = backing.get_ref().clone();
        for bad_id in ["", "-1", "01", "abc", "99999999999"] {
            assert!(matches!(
                write_token(&mut backing, bad_id, tok_v1.clone()),
                Err(Luks2Error::InvalidArgument(_))
            ));
        }
        for bad_val in [
            serde_json::json!("not-an-object"),
            serde_json::json!({"missing_type": true}),
            serde_json::json!({"type": ""}),
            serde_json::json!({"type": 42}),
            serde_json::json!({"type": "custom", "keyslots": "not-array"}),
            serde_json::json!({"type": "custom", "keyslots": ["-1"]}),
        ] {
            assert!(matches!(
                write_token(&mut backing, "1", bad_val),
                Err(Luks2Error::InvalidArgument(_))
            ));
        }
        let too_big = serde_json::json!({
            "type": "os.homed.record",
            "blob": "B".repeat(60_000),
        });
        assert!(matches!(
            write_token(&mut backing, "1", too_big),
            Err(Luks2Error::NoSpace(_))
        ));
        assert!(matches!(
            remove_token(&mut backing, "9"),
            Err(Luks2Error::TokenNotFound(_))
        ));
        assert_eq!(backing.get_ref(), &snap);

        // Crash Case A: torn write during FIRST (secondary backup) header -> primary (seqid=2, v1) wins!
        let tok_v2 = realistic_homed_mldsa87_token(2);
        let mut crash_a = CrashIo::new(snap.clone()).fail_after_writing(2048);
        assert!(matches!(
            write_token(&mut crash_a, "0", tok_v2.clone()),
            Err(Luks2Error::Io(_))
        ));
        let mut cur_a = Cursor::new(crash_a.into_inner());
        let info_a = inspect_from_reader(&mut cur_a).unwrap();
        assert_eq!(info_a.seqid, 2);
        assert!(info_a.primary_valid && !info_a.secondary_valid);
        assert_eq!(read_tokens(&mut cur_a).unwrap().get("0"), Some(&tok_v1));

        // Crash Case B: first (secondary backup) header completes (65_536 B), torn write during
        // SECOND (primary) header -> secondary (seqid=3, v2) wins cleanly!
        let mut crash_b = CrashIo::new(snap).fail_after_writing(65_536 + 1024);
        assert!(matches!(
            write_token(&mut crash_b, "0", tok_v2.clone()),
            Err(Luks2Error::Io(_))
        ));
        let degraded_raw = crash_b.into_inner();
        let mut cur_b = Cursor::new(degraded_raw.clone());
        let info_b = inspect_from_reader(&mut cur_b).unwrap();
        assert_eq!(info_b.seqid, 3);
        assert!(!info_b.primary_valid && info_b.secondary_valid);
        assert!(info_b.recovered_from_secondary);
        assert_eq!(read_tokens(&mut cur_b).unwrap().get("0"), Some(&tok_v2));

        // Crash Case C: updating from degraded secondary-only state writes PRIMARY first, so a
        // torn write during first write leaves the sole surviving secondary (seqid=3, v2) intact!
        let tok_v3 = realistic_homed_mldsa87_token(3);
        let mut crash_c = CrashIo::new(degraded_raw.clone()).fail_after_writing(512);
        assert!(matches!(
            write_token(&mut crash_c, "0", tok_v3.clone()),
            Err(Luks2Error::Io(_))
        ));
        let mut cur_c = Cursor::new(crash_c.into_inner());
        let info_c = inspect_from_reader(&mut cur_c).unwrap();
        assert_eq!(info_c.seqid, 3);
        assert!(!info_c.primary_valid && info_c.secondary_valid);
        assert_eq!(read_tokens(&mut cur_c).unwrap().get("0"), Some(&tok_v2));

        // Clean write from degraded state heals BOTH headers at seqid=4 with v3.
        let mut healed = Cursor::new(degraded_raw);
        write_token(&mut healed, "0", tok_v3.clone()).unwrap();
        let info_h = inspect_from_reader(&mut healed).unwrap();
        assert_eq!(info_h.seqid, 4);
        assert!(info_h.primary_valid && info_h.secondary_valid);
        assert_eq!(read_tokens(&mut healed).unwrap().get("0"), Some(&tok_v3));

        // remove_token bumps seqid=5 and removes token from both headers.
        remove_token(&mut healed, "0").unwrap();
        let info_r = inspect_from_reader(&mut healed).unwrap();
        assert_eq!(info_r.seqid, 5);
        assert!(info_r.primary_valid && info_r.secondary_valid);
        assert!(read_tokens(&mut healed).unwrap().is_empty());
    }

    #[test]
    fn change_passphrase_atomic_preserves_vk_tokens_and_survives_mid_change_crashes() {
        let tok = realistic_homed_mldsa87_token(7);
        let mut initial_tokens = BTreeMap::new();
        initial_tokens.insert("0".into(), tok.clone());

        let kdf_fast = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1000,
        };
        let opts = FormatOptions {
            hdr_size: Some(65_536),
            initial_tokens,
            kdf: kdf_fast.clone(),
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let formatted = format_to_writer(&mut backing, b"old-secret", &opts).unwrap();
        let old_slot_off = formatted.info.keyslots[0].area_offset as usize;
        let old_slot_sz = formatted.info.keyslots[0].area_size as usize;
        let orig_raw = backing.get_ref().clone();

        // Wrong old passphrase leaves header and image byte-for-byte untouched.
        assert!(matches!(
            change_passphrase(&mut backing, b"wrong-old", b"new-secret", &kdf_fast),
            Err(Luks2Error::WrongPassphrase)
        ));
        assert_eq!(backing.get_ref(), &orig_raw);

        // Successful passphrase change -> old fails, new unlocks SAME volume key, old slot wiped!
        let new_kdf = KdfParams::Argon2id {
            time: 2,
            memory_kib: 1024,
            cpus: 1,
        };
        change_passphrase(&mut backing, b"old-secret", b"new-secret", &new_kdf).unwrap();
        assert!(matches!(
            open_from_reader(&mut backing, b"old-secret", &KdfLimits::default()),
            Err(Luks2Error::WrongPassphrase)
        ));
        let u_new = open_from_reader(&mut backing, b"new-secret", &KdfLimits::default()).unwrap();
        assert_eq!(u_new.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        assert_eq!(u_new.keyslot_id, "1");
        assert_eq!(u_new.info.seqid, 2);
        assert_eq!(u_new.info.kdf, "argon2id");
        assert!(u_new.info.primary_valid && u_new.info.secondary_valid);
        let mut expected_tok_slot1 = tok.clone();
        expected_tok_slot1["keyslots"] = serde_json::json!(["1"]);
        assert_eq!(
            read_tokens(&mut backing).unwrap().get("0"),
            Some(&expected_tok_slot1)
        );
        assert!(
            backing.get_ref()[old_slot_off..old_slot_off + old_slot_sz]
                .iter()
                .all(|&b| b == 0),
            "old keyslot area must be wiped after dual-header commit"
        );

        // Second rotation cleanly reuses slot "0" without exhausting keyslots area and remaps token back to "0".
        change_passphrase(&mut backing, b"new-secret", b"third-secret", &kdf_fast).unwrap();
        assert!(matches!(
            open_from_reader(&mut backing, b"new-secret", &KdfLimits::default()),
            Err(Luks2Error::WrongPassphrase)
        ));
        let u_third =
            open_from_reader(&mut backing, b"third-secret", &KdfLimits::default()).unwrap();
        assert_eq!(u_third.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        assert_eq!(u_third.keyslot_id, "0");
        assert_eq!(u_third.info.seqid, 3);
        assert_eq!(read_tokens(&mut backing).unwrap().get("0"), Some(&tok));

        // Crash matrix: at EVERY interruption boundary, either old OR new unlocks (never neither!).
        let hdr_sz = 65_536usize;
        let cut_points = [
            4096,                         // mid new-keyslot write
            old_slot_sz + 1024,           // mid backup header write
            old_slot_sz + hdr_sz + 1024,  // after backup header commit, mid active header write
            old_slot_sz + 2 * hdr_sz + 4096, // after dual header commit, mid old-slot wipe
        ];
        for (idx, cut) in cut_points.into_iter().enumerate() {
            let mut cio = CrashIo::new(orig_raw.clone()).fail_after_writing(cut);
            assert!(
                matches!(
                    change_passphrase(&mut cio, b"old-secret", b"crash-new", &kdf_fast),
                    Err(Luks2Error::Io(_))
                ),
                "cut_point[{idx}]={cut} should inject I/O error"
            );
            let mut check = Cursor::new(cio.into_inner());
            let old_ok = open_from_reader(&mut check, b"old-secret", &KdfLimits::default());
            let new_ok = open_from_reader(&mut check, b"crash-new", &KdfLimits::default());
            assert!(
                old_ok.is_ok() || new_ok.is_ok(),
                "cut_point[{idx}]={cut} locked out BOTH passphrases!"
            );
            let vk = old_ok.or(new_ok).unwrap().volume_key;
            assert_eq!(vk.as_bytes(), formatted.volume_key.as_bytes());
        }

        // Single-slot tight keyslots_size cannot fit a disjoint replacement keyslot -> NoSpace!
        let tight_opts = FormatOptions {
            keyslots_size: Some(old_slot_sz as u64),
            data_offset: Some(DEFAULT_HDR_SIZE * 2 + old_slot_sz as u64),
            device_size: Some(2 * 1024 * 1024),
            ..fast_pbkdf2_opts(2 * 1024 * 1024)
        };
        let mut tight = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        format_to_writer(&mut tight, b"tight-old", &tight_opts).unwrap();
        let tight_snap = tight.get_ref().clone();
        assert!(matches!(
            change_passphrase(&mut tight, b"tight-old", b"tight-new", &kdf_fast),
            Err(Luks2Error::NoSpace(_))
        ));
        assert_eq!(tight.get_ref(), &tight_snap);
    }

    #[test]
    fn rejects_duplicate_json_keys_deep_nesting_and_negative_or_overflow_offsets() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"duppass", &opts).unwrap();
        let base_raw = backing.into_inner();

        let resign = |bad_json: &str| -> Vec<u8> {
            let mut raw = base_raw.clone();
            let pri_bin = BinaryHeader::parse_raw(
                raw[..LUKS2_BIN_HDR_LEN].try_into().unwrap(),
                false,
                0,
            )
            .unwrap();
            let sec_bin = BinaryHeader::parse_raw(
                raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize + LUKS2_BIN_HDR_LEN]
                    .try_into()
                    .unwrap(),
                true,
                DEFAULT_HDR_SIZE,
            )
            .unwrap();
            raw[..DEFAULT_HDR_SIZE as usize]
                .copy_from_slice(&pri_bin.serialize_with_json(bad_json.as_bytes()).unwrap());
            raw[DEFAULT_HDR_SIZE as usize..DEFAULT_HDR_SIZE as usize * 2]
                .copy_from_slice(&sec_bin.serialize_with_json(bad_json.as_bytes()).unwrap());
            raw
        };

        // Duplicate nested token key and Unicode-escaped duplicate key (`\u0074ype` == `type`).
        let dup_tok_json = formatted.info.raw_json.replace(
            "\"tokens\":{}",
            "\"tokens\":{\"0\":{\"type\":\"a\",\"type\":\"b\"}}",
        );
        assert!(matches!(
            inspect_from_reader(&mut Cursor::new(resign(&dup_tok_json))),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let esc_dup_json = formatted.info.raw_json.replace(
            "\"tokens\":{}",
            "\"tokens\":{\"0\":{\"type\":\"a\",\"\\u0074ype\":\"b\"}}",
        );
        assert!(matches!(
            inspect_from_reader(&mut Cursor::new(resign(&esc_dup_json))),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // Negative offset and u64 overflow offset.
        let neg_off_json = formatted
            .info
            .raw_json
            .replacen("\"offset\":\"1048576\"", "\"offset\":\"-4096\"", 1);
        assert!(matches!(
            inspect_from_reader(&mut Cursor::new(resign(&neg_off_json))),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let ovf_off_json = formatted.info.raw_json.replacen(
            "\"offset\":\"1048576\"",
            "\"offset\":\"18446744073709551616\"",
            1,
        );
        assert!(matches!(
            inspect_from_reader(&mut Cursor::new(resign(&ovf_off_json))),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // Deeply nested token rejected by validate_token_value / write_token.
        let mut nested = serde_json::json!("leaf");
        for _ in 0..70 {
            nested = serde_json::json!({ "n": nested });
        }
        let deep_tok = serde_json::json!({ "type": "custom", "deep": nested });
        let mut c = Cursor::new(base_raw);
        assert!(matches!(
            write_token(&mut c, "0", deep_tok),
            Err(Luks2Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn dual_header_recovery_falls_back_on_unverified_version_or_csum_alg_corruption() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"recover-pass", &opts).unwrap();
        let clean = backing.into_inner();
        let hdr_size = formatted.info.hdr_size as usize;

        // 1. Primary header torn/flipped `version` (bytes 6..8) -> falls back to secondary.
        for bad_ver in [1u16, 3u16, 0xffffu16] {
            let mut raw = clean.clone();
            raw[6..8].copy_from_slice(&bad_ver.to_be_bytes());
            let mut c = Cursor::new(raw);
            assert!(is_luks2(&mut c).unwrap());
            let info = inspect_from_reader(&mut c).unwrap();
            assert!(!info.primary_valid);
            assert!(info.secondary_valid);
            assert!(info.recovered_from_secondary);
            let unlocked = open_from_reader(&mut c, b"recover-pass", &KdfLimits::default()).unwrap();
            assert_eq!(unlocked.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        }

        // 2. Primary header torn/flipped `csum_alg` (bytes 0x48..0x68) -> falls back to secondary.
        for bad_alg in [b"sha\0\0\0" as &[u8], b"sha257", b"whirlp"] {
            let mut raw = clean.clone();
            raw[0x48..0x48 + bad_alg.len()].copy_from_slice(bad_alg);
            let mut c = Cursor::new(raw);
            assert!(is_luks2(&mut c).unwrap());
            let info = inspect_from_reader(&mut c).unwrap();
            assert!(!info.primary_valid);
            assert!(info.secondary_valid);
            assert!(info.recovered_from_secondary);
            let unlocked = open_from_reader(&mut c, b"recover-pass", &KdfLimits::default()).unwrap();
            assert_eq!(unlocked.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        }

        // 3. Secondary header torn/flipped `version` or `csum_alg` -> falls back to primary.
        {
            let mut raw = clean.clone();
            raw[hdr_size + 6..hdr_size + 8].copy_from_slice(&3u16.to_be_bytes());
            let mut c = Cursor::new(raw);
            assert!(is_luks2(&mut c).unwrap());
            let info = inspect_from_reader(&mut c).unwrap();
            assert!(info.primary_valid);
            assert!(!info.secondary_valid);
            assert!(!info.recovered_from_secondary);
            let unlocked = open_from_reader(&mut c, b"recover-pass", &KdfLimits::default()).unwrap();
            assert_eq!(unlocked.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        }
        {
            let mut raw = clean.clone();
            raw[hdr_size + 0x48..hdr_size + 0x48 + 6].copy_from_slice(b"sha257");
            let mut c = Cursor::new(raw);
            assert!(is_luks2(&mut c).unwrap());
            let info = inspect_from_reader(&mut c).unwrap();
            assert!(info.primary_valid);
            assert!(!info.secondary_valid);
            assert!(!info.recovered_from_secondary);
        }

        // 4. Neither header validates (genuine LUKS1 or both corrupted in version/csum_alg) -> Unsupported!
        {
            let mut raw = clean.clone();
            raw[6..8].copy_from_slice(&1u16.to_be_bytes());
            raw[hdr_size..hdr_size + 6].fill(0);
            let mut c = Cursor::new(raw);
            assert!(matches!(is_luks2(&mut c), Err(Luks2Error::Unsupported(_))));
            assert!(matches!(
                inspect_from_reader(&mut c),
                Err(Luks2Error::Unsupported(_))
            ));
        }
        {
            let mut raw = clean;
            raw[0x48..0x48 + 6].copy_from_slice(b"whirlp");
            raw[hdr_size + 0x48..hdr_size + 0x48 + 6].copy_from_slice(b"whirlp");
            let mut c = Cursor::new(raw);
            assert!(matches!(
                inspect_from_reader(&mut c),
                Err(Luks2Error::Unsupported(_))
            ));
        }
    }

    #[test]
    fn change_passphrase_remaps_all_digests_and_token_keyslots_atomically() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"old-pw", &opts).unwrap();

        // Add a second digest referencing slot "0" AND tokens bound to slot "0" (plus an unbound token).
        let mut meta = formatted.info.metadata.clone();
        let dup_digest = meta.digests.get("0").unwrap().clone();
        meta.digests.insert("1".to_string(), dup_digest);
        meta.tokens.insert(
            "0".to_string(),
            serde_json::json!({
                "type": "os.homed.record",
                "keyslots": ["0"],
                "record": { "userName": "alice" }
            }),
        );
        meta.tokens.insert(
            "1".to_string(),
            serde_json::json!({
                "type": "custom.multi",
                "keyslots": ["0", "7"]
            }),
        );
        meta.tokens.insert(
            "2".to_string(),
            serde_json::json!({
                "type": "custom.unbound",
                "keyslots": []
            }),
        );
        let loaded = load_headers(&mut backing).unwrap();
        let prepared = prepare_dual_headers(&loaded.active.binary, &meta).unwrap();
        write_prepared_dual_headers(
            &mut backing,
            loaded.active.binary.is_secondary,
            loaded.active.binary.hdr_size,
            &prepared,
        )
        .unwrap();

        // Rotate passphrase "old-pw" -> "new-pw" (moves slot "0" -> "1").
        let kdf_fast = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1_000,
        };
        change_passphrase(&mut backing, b"old-pw", b"new-pw", &kdf_fast).unwrap();

        assert!(matches!(
            open_from_reader(&mut backing, b"old-pw", &KdfLimits::default()),
            Err(Luks2Error::WrongPassphrase)
        ));
        let unlocked1 = open_from_reader(&mut backing, b"new-pw", &KdfLimits::default()).unwrap();
        assert_eq!(unlocked1.keyslot_id, "1");
        assert_eq!(unlocked1.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        let info1 = inspect_from_reader(&mut backing).unwrap();
        assert!(info1.primary_valid && info1.secondary_valid);
        assert_eq!(info1.metadata.digests["0"].keyslots, vec!["1"]);
        assert_eq!(info1.metadata.digests["1"].keyslots, vec!["1"]);
        assert_eq!(
            info1.metadata.tokens["0"]["keyslots"],
            serde_json::json!(["1"])
        );
        assert_eq!(
            info1.metadata.tokens["1"]["keyslots"],
            serde_json::json!(["1", "7"])
        );
        assert_eq!(
            info1.metadata.tokens["2"]["keyslots"],
            serde_json::json!([])
        );

        // Rotate a second time ("new-pw" -> "third-pw", slot "1" -> "0") and verify remapping again.
        change_passphrase(&mut backing, b"new-pw", b"third-pw", &kdf_fast).unwrap();
        let unlocked2 = open_from_reader(&mut backing, b"third-pw", &KdfLimits::default()).unwrap();
        assert_eq!(unlocked2.keyslot_id, "0");
        assert_eq!(unlocked2.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        let info2 = inspect_from_reader(&mut backing).unwrap();
        assert_eq!(info2.metadata.digests["0"].keyslots, vec!["0"]);
        assert_eq!(info2.metadata.digests["1"].keyslots, vec!["0"]);
        assert_eq!(
            info2.metadata.tokens["0"]["keyslots"],
            serde_json::json!(["0"])
        );
        assert_eq!(
            info2.metadata.tokens["1"]["keyslots"],
            serde_json::json!(["0", "7"])
        );
        assert_eq!(
            info2.metadata.tokens["2"]["keyslots"],
            serde_json::json!([])
        );
    }

    #[test]
    fn two_phase_passphrase_rotation_and_compact_large_hdr_capacity() {
        // R2-M7: compact (< 32 MiB) container whose `2 * hdr_size` reaches/exceeds `1 MiB`
        // MUST STILL reserve >= 2 keyslot areas so rotation never fails with `NoSpace`.
        let compact_size = 4 * 1024 * 1024u64;
        let mut backing = Cursor::new(vec![0u8; compact_size as usize]);
        let mut opts = fast_pbkdf2_opts(compact_size);
        opts.hdr_size = Some(512 * 1024); // 2 * 512 KiB = 1 MiB == COMPACT_DATA_OFFSET
        opts.initial_tokens.insert(
            "0".to_string(),
            serde_json::json!({
                "type": "os.homed.record",
                "keyslots": ["0"],
                "revision": 1
            }),
        );
        let formatted = format_to_writer(&mut backing, b"pw-phase1", &opts).unwrap();
        let ks_area = aligned_keyslot_area_size(64, DEFAULT_AF_STRIPES).unwrap();
        assert!(
            formatted.info.keyslots_size >= ks_area * 2,
            "compact container must reserve >= 2 keyslot areas (got {}, need >= {})",
            formatted.info.keyslots_size,
            ks_area * 2
        );

        let kdf_fast = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1_000,
        };
        let limits = KdfLimits::default();

        // Phase 0 guard: cannot kill the only active keyslot.
        assert!(matches!(
            kill_keyslot_and_put_token(&mut backing, "0", None, None),
            Err(Luks2Error::InvalidArgument(_))
        ));

        // Phase 1: add new keyslot while KEEPING old keyslot active!
        let (old_slot, new_slot) = add_passphrase_keyslot_with_limits(
            &mut backing,
            b"pw-phase1",
            b"pw-phase2",
            &kdf_fast,
            &limits,
        )
        .unwrap();
        assert_eq!(old_slot, "0");
        assert_eq!(new_slot, "1");

        // Record old keyslot area location to verify zeroing after Phase 2.
        let mid_info = inspect_from_reader(&mut backing).unwrap();
        assert!(mid_info.primary_valid && mid_info.secondary_valid);
        assert_eq!(mid_info.keyslots.len(), 2);
        let old_area = mid_info.metadata.keyslots[&old_slot].area.clone();

        // BOTH old and new passphrases unlock the exact same volume key during transition!
        let u_old = open_from_reader(&mut backing, b"pw-phase1", &limits).unwrap();
        let u_new = open_from_reader(&mut backing, b"pw-phase2", &limits).unwrap();
        assert_eq!(u_old.keyslot_id, old_slot);
        assert_eq!(u_new.keyslot_id, new_slot);
        assert_eq!(u_old.volume_key.as_bytes(), formatted.volume_key.as_bytes());
        assert_eq!(u_new.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // Mismatched token_id/token_value rejected without modifying headers.
        assert!(matches!(
            kill_keyslot_and_put_token(&mut backing, &old_slot, Some("0"), None),
            Err(Luks2Error::InvalidArgument(_))
        ));
        // Replacement token referencing killed slot rejected.
        assert!(matches!(
            kill_keyslot_and_put_token(
                &mut backing,
                &old_slot,
                Some("0"),
                Some(serde_json::json!({"type": "os.homed.record", "keyslots": ["0"]})),
            ),
            Err(Luks2Error::InvalidArgument(_))
        ));

        // Phase 2: kill old keyslot + atomically update token "0" in ONE dual-header commit.
        let new_tok = serde_json::json!({
            "type": "os.homed.record",
            "keyslots": [new_slot.clone()],
            "revision": 2
        });
        kill_keyslot_and_put_token(&mut backing, &old_slot, Some("0"), Some(new_tok.clone()))
            .unwrap();

        // Old passphrase now fails; ONLY new passphrase unlocks; token updated; old area zeroed.
        assert!(matches!(
            open_from_reader(&mut backing, b"pw-phase1", &limits),
            Err(Luks2Error::WrongPassphrase)
        ));
        let u_final = open_from_reader(&mut backing, b"pw-phase2", &limits).unwrap();
        assert_eq!(u_final.keyslot_id, new_slot);
        assert_eq!(
            u_final.volume_key.as_bytes(),
            formatted.volume_key.as_bytes()
        );
        let final_info = inspect_from_reader(&mut backing).unwrap();
        assert!(final_info.primary_valid && final_info.secondary_valid);
        assert_eq!(final_info.keyslots.len(), 1);
        assert_eq!(final_info.metadata.digests["0"].keyslots, vec![new_slot]);
        assert_eq!(final_info.metadata.tokens.get("0"), Some(&new_tok));
        let raw = backing.into_inner();
        let wiped = &raw[old_area.offset as usize..(old_area.offset + old_area.size) as usize];
        assert!(wiped.iter().all(|&b| b == 0), "killed keyslot area must be zeroed");
    }

    #[test]
    fn on_disk_leading_zero_token_id_rejected_consistently() {
        let mut backing = Cursor::new(vec![0u8; 2 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(2 * 1024 * 1024);
        let formatted = format_to_writer(&mut backing, b"pw", &opts).unwrap();

        let mut bad_meta = formatted.info.metadata.clone();
        bad_meta.tokens.insert(
            "01".to_string(),
            serde_json::json!({ "type": "custom", "keyslots": [] }),
        );
        let loaded = load_headers(&mut backing).unwrap();
        assert!(matches!(
            header::validate_header_structure(&loaded.active.binary, &bad_meta),
            Err(Luks2Error::InvalidHeader(_))
        ));
    }

    #[test]
    fn r3_h1_rotation_respects_max_keyslots_tried_boundary_without_modifying_disk() {
        let dev_size = 8 * 1024 * 1024u64;
        let mut backing = Cursor::new(vec![0u8; dev_size as usize]);
        let mut opts = fast_pbkdf2_opts(dev_size);
        opts.keyslots_size = Some(4 * 1024 * 1024);
        opts.data_offset = Some(4 * 1024 * 1024 + 32 * 1024);
        let formatted = format_to_writer(&mut backing, b"pw-0", &opts).unwrap();

        let kdf_fast = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1_000,
        };
        let limits = KdfLimits::default();
        assert_eq!(limits.max_keyslots_tried, 8);

        // Grow container from 1 active slot ("0") to 7 active slots ("0".."6"):
        // each call stays <= 8 active slots and succeeds!
        for i in 1..=6 {
            let pw = format!("pw-{i}");
            let (old_id, new_id) = add_passphrase_keyslot_with_limits(
                &mut backing,
                b"pw-0",
                pw.as_bytes(),
                &kdf_fast,
                &limits,
            )
            .unwrap();
            assert_eq!(old_id, "0");
            assert_eq!(new_id, i.to_string());
        }

        // 7-slot -> 8-slot transition (`0..=6` + `"7"` = 8 <= max_keyslots_tried) MUST SUCCEED
        // and leave BOTH slot `"0"` and slot `"7"` unlockable under `limits`!
        let (old_id, new_id) = add_passphrase_keyslot_with_limits(
            &mut backing,
            b"pw-0",
            b"pw-7",
            &kdf_fast,
            &limits,
        )
        .unwrap();
        assert_eq!(old_id, "0");
        assert_eq!(new_id, "7");
        let u0 = open_from_reader(&mut backing, b"pw-0", &limits).unwrap();
        let u7 = open_from_reader(&mut backing, b"pw-7", &limits).unwrap();
        assert_eq!(u0.keyslot_id, "0");
        assert_eq!(u7.keyslot_id, "7");
        assert_eq!(u7.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // 8-slot boundary (`0..=7`): adding a 9th active slot `"8"` would exceed
        // `limits.max_keyslots_tried` (8) -> MUST return `KdfLimitExceeded` WITHOUT touching disk!
        let snapshot_8 = backing.get_ref().clone();
        assert!(matches!(
            add_passphrase_keyslot_with_limits(
                &mut backing,
                b"pw-0",
                b"pw-8",
                &kdf_fast,
                &limits,
            ),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));
        assert_eq!(
            backing.get_ref(),
            &snapshot_8,
            "rejected 8-slot rotation must leave container byte-for-byte untouched"
        );

        // Marking slot `"7"` as `KeyslotPriority::Ignore` reduces active non-Ignore slots to 7:
        // now adding `"8"` yields 8 active non-Ignore slots (`0..=6, 8`) <= 8 and MUST succeed!
        let loaded = load_headers(&mut backing).unwrap();
        let mut meta_with_ignore = loaded.active.metadata.clone();
        meta_with_ignore.keyslots.get_mut("7").unwrap().priority = Some(KeyslotPriority::Ignore);
        commit_dual_headers(&mut backing, &loaded.active.binary, &meta_with_ignore).unwrap();

        let (old_id2, new_id2) = add_passphrase_keyslot_with_limits(
            &mut backing,
            b"pw-0",
            b"pw-8-ok",
            &kdf_fast,
            &limits,
        )
        .unwrap();
        assert_eq!(old_id2, "0");
        assert_eq!(new_id2, "8");
        let u8 = open_from_reader(&mut backing, b"pw-8-ok", &limits).unwrap();
        assert_eq!(u8.keyslot_id, "8");
        assert_eq!(u8.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // 9 active non-Ignore slots (`0..=8`, by flipping `"7"` back to `Normal`):
        // BOTH `add_passphrase_keyslot_with_limits` AND `change_passphrase_with_limits` MUST
        // reject rotating slot `"0"` (which would allocate `"9"`, unreachable at position 9 > 8)
        // with `KdfLimitExceeded` and zero disk writes!
        let loaded9 = load_headers(&mut backing).unwrap();
        let mut meta9 = loaded9.active.metadata.clone();
        meta9.keyslots.get_mut("7").unwrap().priority = Some(KeyslotPriority::Normal);
        commit_dual_headers(&mut backing, &loaded9.active.binary, &meta9).unwrap();

        let snapshot_9 = backing.get_ref().clone();
        assert!(matches!(
            add_passphrase_keyslot_with_limits(
                &mut backing,
                b"pw-0",
                b"pw-9-fail",
                &kdf_fast,
                &limits,
            ),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));
        assert!(matches!(
            change_passphrase_with_limits(
                &mut backing,
                b"pw-0",
                b"pw-9-fail",
                &kdf_fast,
                &limits,
            ),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));
        assert_eq!(
            backing.get_ref(),
            &snapshot_9,
            "rejected 9-slot rotations must leave container byte-for-byte untouched"
        );

        // Cumulative KDF budget guard: even with only 2 active slots, if `new_slot` would exceed
        // `max_total_pbkdf2_iterations` when evaluated after existing slots, fail closed cleanly!
        let mut small_backing = Cursor::new(vec![0u8; 4 * 1024 * 1024]);
        let small_opts = fast_pbkdf2_opts(4 * 1024 * 1024);
        format_to_writer(&mut small_backing, b"pw-a", &small_opts).unwrap();
        let tight_limits = KdfLimits {
            max_total_pbkdf2_iterations: 2_500, // slot 0 uses 1000+1000=2000; adding slot 1 needs 4000 > 2500
            ..KdfLimits::default()
        };
        let snap_small = small_backing.get_ref().clone();
        assert!(matches!(
            add_passphrase_keyslot_with_limits(
                &mut small_backing,
                b"pw-a",
                b"pw-b",
                &kdf_fast,
                &tight_limits,
            ),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));
        assert_eq!(small_backing.get_ref(), &snap_small);
    }

    #[test]
    fn r3_m16_kill_keyslot_rejects_ignore_only_survivor_without_modifying_disk() {
        let mut backing = Cursor::new(vec![0u8; 4 * 1024 * 1024]);
        let opts = fast_pbkdf2_opts(4 * 1024 * 1024);
        format_to_writer(&mut backing, b"pw-active", &opts).unwrap();

        let kdf_fast = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1_000,
        };
        let limits = KdfLimits::default();
        let (slot0, slot1) = add_passphrase_keyslot_with_limits(
            &mut backing,
            b"pw-active",
            b"pw-ignored",
            &kdf_fast,
            &limits,
        )
        .unwrap();
        assert_eq!(slot0, "0");
        assert_eq!(slot1, "1");

        // Mark slot `"1"` as `KeyslotPriority::Ignore` so `"0"` is the ONLY non-Ignore slot!
        let loaded = load_headers(&mut backing).unwrap();
        let mut meta = loaded.active.metadata.clone();
        meta.keyslots.get_mut("1").unwrap().priority = Some(KeyslotPriority::Ignore);
        commit_dual_headers(&mut backing, &loaded.active.binary, &meta).unwrap();

        // Killing the last non-Ignore keyslot (`"0"`) MUST be rejected without modifying disk!
        let snapshot = backing.get_ref().clone();
        assert!(matches!(
            kill_keyslot_and_put_token(&mut backing, "0", None, None),
            Err(Luks2Error::InvalidArgument(_))
        ));
        assert_eq!(
            backing.get_ref(),
            &snapshot,
            "rejected kill_keyslot_and_put_token must not modify disk"
        );

        // Killing the `Ignore` slot (`"1"`) while non-Ignore slot `"0"` survives MUST succeed!
        kill_keyslot_and_put_token(&mut backing, "1", None, None).unwrap();
        let unlocked = open_from_reader(&mut backing, b"pw-active", &limits).unwrap();
        assert_eq!(unlocked.keyslot_id, "0");
    }

    #[test]
    fn r4_m17_unbound_keyslots_do_not_count_against_max_keyslots_tried_on_rotation() {
        let dev_size = 8 * 1024 * 1024u64;
        let mut backing = Cursor::new(vec![0u8; dev_size as usize]);
        let mut opts = fast_pbkdf2_opts(dev_size);
        opts.keyslots_size = Some(4 * 1024 * 1024);
        opts.data_offset = Some(4 * 1024 * 1024 + 32 * 1024);
        let formatted = format_to_writer(&mut backing, b"pw-0", &opts).unwrap();

        let kdf_fast = KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1_000,
        };
        let limits = KdfLimits::default();
        assert_eq!(limits.max_keyslots_tried, 8);

        // Populate 8 slots ("0".."7"), then detach slot "7" from the primary digest and add
        // a second unbound slot "8" (referenced only by a digest with `segments: []`).
        for i in 1..=7 {
            let pw = format!("pw-{i}");
            let (_, new_id) = add_passphrase_keyslot_with_limits(
                &mut backing,
                b"pw-0",
                pw.as_bytes(),
                &kdf_fast,
                &limits,
            )
            .unwrap();
            assert_eq!(new_id, i.to_string());
        }

        let loaded = load_headers(&mut backing).unwrap();
        let mut meta = loaded.active.metadata.clone();
        // Detach slot "7" from all digests (completely unbound imported keyslot).
        for dig in meta.digests.values_mut() {
            dig.keyslots.retain(|id| id != "7");
        }
        // Create a second unbound keyslot "8" at a disjoint offset, referenced only by an
        // unbound digest (`segments: []`, NOT bound to the primary segment "0").
        let mut unbound_ks = meta.keyslots["7"].clone();
        unbound_ks.area.offset =
            allocate_free_keyslot_area(&loaded.active.binary, &meta, unbound_ks.area.size)
                .unwrap();
        meta.keyslots.insert("8".to_string(), unbound_ks);
        let mut unbound_digest = meta.digests["0"].clone();
        unbound_digest.keyslots = vec!["8".to_string()];
        unbound_digest.segments = Vec::new();
        meta.digests.insert("1".to_string(), unbound_digest);
        commit_dual_headers(&mut backing, &loaded.active.binary, &meta).unwrap();

        // We now have 7 primary-bound active slots ("0".."6") + 2 unbound active slots ("7", "8")
        // = 9 total non-Ignore keyslots. `ordered_candidate_keyslot_ids` MUST ignore unbound slots,
        // so adding an 8th primary-bound slot ("9") succeeds and unlocks cleanly under `limits`!
        let loaded_check = load_headers(&mut backing).unwrap();
        assert_eq!(
            ordered_candidate_keyslot_ids(&loaded_check.active.metadata, "0").len(),
            7
        );
        let (old_id, new_id) = add_passphrase_keyslot_with_limits(
            &mut backing,
            b"pw-0",
            b"pw-9-bound",
            &kdf_fast,
            &limits,
        )
        .unwrap();
        assert_eq!(old_id, "0");
        assert_eq!(new_id, "9");
        let u9 = open_from_reader(&mut backing, b"pw-9-bound", &limits).unwrap();
        assert_eq!(u9.keyslot_id, "9");
        assert_eq!(u9.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // With 8 primary-bound slots ("0".."6", "9") + 2 unbound slots ("7", "8"):
        // - `change_passphrase_with_limits` replaces a bound slot (stays at 8 bound <= 8) -> MUST succeed!
        change_passphrase_with_limits(
            &mut backing,
            b"pw-9-bound",
            b"pw-9-rotated",
            &kdf_fast,
            &limits,
        )
        .unwrap();
        let u_rot = open_from_reader(&mut backing, b"pw-9-rotated", &limits).unwrap();
        assert_eq!(u_rot.volume_key.as_bytes(), formatted.volume_key.as_bytes());

        // - Adding a 9th primary-bound slot STILL exceeds `max_keyslots_tried` (8) -> MUST reject
        //   with `KdfLimitExceeded` without modifying disk!
        let snap = backing.get_ref().clone();
        assert!(matches!(
            add_passphrase_keyslot_with_limits(
                &mut backing,
                b"pw-0",
                b"pw-over-limit",
                &kdf_fast,
                &limits,
            ),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));
        assert_eq!(backing.get_ref(), &snap);
    }
}
