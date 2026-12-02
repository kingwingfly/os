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
    CIPHER_AES_XTS_PLAIN64, KEYSLOT_SECTOR_SIZE, XTS_AES128_KEY_LEN, XTS_AES256_KEY_LEN, XtsCipher,
};
use crate::header::{
    BinaryHeader, COMPACT_DATA_OFFSET, COMPACT_DEVICE_THRESHOLD, COMPACT_KEYSLOTS_SIZE,
    ChecksumAlg, DEFAULT_HDR_SIZE, DEFAULT_JSON_SIZE, DigestEntry, Keyslot, KeyslotArea,
    KeyslotKdf, KeyslotPriority, Luks2Config, Luks2Metadata, ParsedHeaderCopy,
    STANDARD_DATA_OFFSET, STANDARD_KEYSLOTS_SIZE, Segment, SegmentSize, aligned_keyslot_area_size,
    default_luks1_af, generate_uuid_v4, is_valid_uuid, load_headers, round_up_sector,
    validate_header_and_metadata,
};
use crate::kdf::{
    DEFAULT_DIGEST_ITERATIONS, DEFAULT_SALT_LEN, KdfLimits, KdfParams, SHA256_DIGEST_LEN,
    compute_pbkdf2_digest, derive_key, verify_pbkdf2_digest,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};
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

/// Zeroizing volume (master) key wrapper with redacted [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct VolumeKey(Zeroizing<Vec<u8>>);

impl fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeKey")
            .field("bits", &(self.0.len() * 8))
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl VolumeKey {
    /// Wrap raw volume key bytes in a zeroizing container.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Luks2Error> {
        if !matches!(bytes.len(), XTS_AES128_KEY_LEN | XTS_AES256_KEY_LEN) {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid volume key length {} bytes (expected 32 or 64)",
                bytes.len()
            )));
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Generate a fresh random volume key of `len` bytes (`32` or `64`).
    pub fn generate(len: usize) -> Result<Self, Luks2Error> {
        if !matches!(len, XTS_AES128_KEY_LEN | XTS_AES256_KEY_LEN) {
            return Err(Luks2Error::InvalidArgument(format!(
                "invalid volume key length {len} bytes (expected 32 or 64)"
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

    /// Key length in bytes (`32` or `64`).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the key is empty (never true for valid keys).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Key length in bits (`256` or `512`).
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
    /// Total XTS key size in bits (`512` default = AES-256-XTS, or `256` = AES-128-XTS).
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
    /// Optional caller-provided volume key (for deterministic tests or `--volume-key-file`).
    pub volume_key: Option<VolumeKey>,
}

impl fmt::Debug for FormatOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormatOptions")
            .field("label", &self.label)
            .field("subsystem", &self.subsystem)
            .field("uuid", &self.uuid)
            .field("cipher", &self.cipher)
            .field("key_bits", &self.key_bits)
            .field("sector_size", &self.sector_size)
            .field("kdf", &self.kdf)
            .field("digest_iterations", &self.digest_iterations)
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
            keyslots_size: None,
            data_offset: None,
            device_size: None,
            data_size: None,
            volume_key: None,
        }
    }
}

/// Fast streaming probe returning `Ok(true)` if `reader` contains a valid Linux LUKS2 header
/// (primary or recoverable secondary), `Ok(false)` if not LUKS2, or `Err(Luks2Error::Io)` on
/// underlying I/O failures.
pub fn is_luks2<R: Read + Seek>(reader: &mut R) -> Result<bool, Luks2Error> {
    match load_headers(reader) {
        Ok(_) => Ok(true),
        Err(Luks2Error::Io(e)) => Err(Luks2Error::Io(e)),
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
    if opts.cipher != CIPHER_AES_XTS_PLAIN64 {
        return Err(Luks2Error::Unsupported(format!(
            "unsupported cipher '{}' (expected '{CIPHER_AES_XTS_PLAIN64}')",
            opts.cipher
        )));
    }
    let key_size = match opts.key_bits {
        512 => XTS_AES256_KEY_LEN,
        256 => XTS_AES128_KEY_LEN,
        other => {
            return Err(Luks2Error::InvalidArgument(format!(
                "unsupported key_bits {other} (expected 512 or 256)"
            )));
        }
    };
    if !matches!(opts.sector_size, 512 | 4096) {
        return Err(Luks2Error::InvalidArgument(format!(
            "unsupported sector_size {} (expected 512 or 4096)",
            opts.sector_size
        )));
    }

    let limits = KdfLimits::default();
    limits.validate(&opts.kdf)?;
    limits.validate_pbkdf2_iterations(opts.digest_iterations, "digest PBKDF2")?;

    let uuid = match &opts.uuid {
        Some(u) => {
            if !is_valid_uuid(u) {
                return Err(Luks2Error::InvalidArgument(format!(
                    "invalid RFC 4122 lowercase UUID '{u}'"
                )));
            }
            u.clone()
        }
        None => generate_uuid_v4()?,
    };

    let hdr_size = DEFAULT_HDR_SIZE;
    let json_size = DEFAULT_JSON_SIZE;
    let keyslots_start = hdr_size * 2; // 32_768
    let ks0_area_size = aligned_keyslot_area_size(key_size, DEFAULT_AF_STRIPES)?;

    let (keyslots_size, data_offset) = resolve_format_layout(
        keyslots_start,
        ks0_area_size,
        opts.sector_size as u64,
        opts.keyslots_size,
        opts.data_offset,
        opts.device_size,
    )?;

    if let Some(dev_sz) = opts.device_size {
        let min_dev = data_offset
            .checked_add(opts.sector_size as u64)
            .ok_or_else(|| Luks2Error::InvalidArgument("data_offset overflow".into()))?;
        if dev_sz < min_dev {
            return Err(Luks2Error::InvalidArgument(format!(
                "device size {dev_sz} is too small for data_offset {data_offset} + sector_size {}",
                opts.sector_size
            )));
        }
    }

    let seg_size = match opts.data_size {
        Some(sz) => {
            if sz == 0 || !sz.is_multiple_of(opts.sector_size as u64) {
                return Err(Luks2Error::InvalidArgument(format!(
                    "data_size {sz} must be non-zero and a multiple of sector_size {}",
                    opts.sector_size
                )));
            }
            let seg_end = data_offset
                .checked_add(sz)
                .ok_or_else(|| Luks2Error::InvalidArgument("data_offset + data_size overflow".into()))?;
            if let Some(dev_sz) = opts.device_size
                && seg_end > dev_sz
            {
                return Err(Luks2Error::InvalidArgument(format!(
                    "data_offset + data_size ({seg_end}) exceeds device_size ({dev_sz})"
                )));
            }
            SegmentSize::Fixed(sz)
        }
        None => SegmentSize::Dynamic,
    };

    // Volume key (master key).
    let volume_key = match &opts.volume_key {
        Some(vk) => {
            if vk.len() != key_size {
                return Err(Luks2Error::InvalidArgument(format!(
                    "provided volume_key length {} does not match key_bits {}",
                    vk.len(),
                    opts.key_bits
                )));
            }
            vk.clone()
        }
        None => VolumeKey::generate(key_size)?,
    };

    // Fresh CSPRNG salts: independent 64 B header salts + 32 B KDF salt + 32 B digest salt.
    let mut primary_salt = [0u8; 64];
    let mut secondary_salt = [0u8; 64];
    let mut kdf_salt = [0u8; DEFAULT_SALT_LEN];
    let mut digest_salt = [0u8; DEFAULT_SALT_LEN];
    fill_random(&mut primary_salt)?;
    loop {
        fill_random(&mut secondary_salt)?;
        if secondary_salt != primary_salt {
            break;
        }
    }
    fill_random(&mut kdf_salt)?;
    fill_random(&mut digest_salt)?;

    // Derive KEK from passphrase, AF-split volume key, and encrypt keyslot 0 area in 512 B sectors.
    let area_key = derive_key(passphrase, &kdf_salt, &opts.kdf, key_size, &limits)?;
    let af_buf = af_split(volume_key.as_bytes(), DEFAULT_AF_STRIPES, AfHash::Sha256)?;
    let enc_len = round_up_sector(af_buf.len() as u64, KEYSLOT_SECTOR_SIZE as u64)? as usize;
    let mut encrypted_area = Zeroizing::new(vec![0u8; enc_len]);
    encrypted_area[..af_buf.len()].copy_from_slice(&af_buf);

    let area_cipher = XtsCipher::new(&opts.cipher, &area_key)?;
    area_cipher.encrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut encrypted_area)?;

    // Compute PBKDF2-HMAC-SHA256 digest of volume key.
    let digest_bytes = compute_pbkdf2_digest(
        volume_key.as_bytes(),
        &digest_salt,
        "sha256",
        opts.digest_iterations,
        SHA256_DIGEST_LEN,
        &limits,
    )?;

    // Build LUKS2 JSON metadata.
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
                encryption: Some(opts.cipher.clone()),
                key_size: Some(key_size),
            },
            kdf: Some(KeyslotKdf::from_params(&opts.kdf, &kdf_salt)),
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
            encryption: opts.cipher.clone(),
            sector_size: opts.sector_size,
        },
    );

    let mut digests = BTreeMap::new();
    digests.insert(
        "0".to_string(),
        DigestEntry {
            digest_type: "pbkdf2".to_string(),
            keyslots: vec!["0".to_string()],
            segments: vec!["0".to_string()],
            hash: "sha256".to_string(),
            iterations: opts.digest_iterations,
            salt: BASE64.encode(digest_salt),
            digest: BASE64.encode(digest_bytes.as_slice()),
        },
    );

    let metadata = Luks2Metadata {
        keyslots,
        tokens: BTreeMap::new(),
        segments,
        digests,
        config: Luks2Config {
            json_size,
            keyslots_size,
            flags: None,
            requirements: None,
        },
    };

    let raw_json = serde_json::to_string(&metadata)
        .map_err(|e| Luks2Error::InvalidHeader(format!("failed to serialize LUKS2 JSON: {e}")))?;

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
    let info = build_info(
        active,
        loaded.primary_valid,
        loaded.secondary_valid,
        loaded.recovered_from_secondary,
    )?;

    // Order active `luks2` keyslots: `prefer` first, then `normal`/default, skipping `ignore`.
    let mut candidate_ids: Vec<(u8, u64, &str)> = Vec::new();
    for (id, ks) in &active.metadata.keyslots {
        if ks.slot_type != "luks2" {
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

    let mut limit_error: Option<Luks2Error> = None;

    let primary_segment_id = if active.metadata.segments.contains_key("0") {
        "0"
    } else {
        active
            .metadata
            .segments
            .keys()
            .next()
            .map(String::as_str)
            .ok_or_else(|| Luks2Error::InvalidHeader("no crypt segment present".into()))?
    };

    for (_, _, slot_id) in candidate_ids {
        let ks = &active.metadata.keyslots[slot_id];
        let Some(digest) = find_digest_for_keyslot_and_segment(&active.metadata, slot_id, primary_segment_id) else {
            continue;
        };
        if digest.digest_type != "pbkdf2" {
            continue;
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

        let kdf_params = kdf.params();
        if let Err(err) = limits.validate(&kdf_params) {
            if limit_error.is_none() {
                limit_error = Some(err);
            }
            continue;
        }
        if let Err(err) = limits.validate_pbkdf2_iterations(digest.iterations, "digest PBKDF2") {
            if limit_error.is_none() {
                limit_error = Some(err);
            }
            continue;
        }

        let kdf_salt = kdf.decode_salt()?;
        let area_key = derive_key(passphrase, &kdf_salt, &kdf_params, area_key_size, limits)?;

        // Read only this keyslot's encrypted AF payload (bounded by MAX_SINGLE_KEYSLOT_AREA_SIZE).
        let af_len = af_split_len(ks.key_size, af.stripes)?;
        let read_len = round_up_sector(af_len as u64, KEYSLOT_SECTOR_SIZE as u64)? as usize;
        if read_len as u64 > ks.area.size {
            return Err(Luks2Error::InvalidHeader(format!(
                "keyslot {slot_id} area too small for AF payload"
            )));
        }

        reader.seek(SeekFrom::Start(ks.area.offset))?;
        let mut area_buf = Zeroizing::new(vec![0u8; read_len]);
        reader.read_exact(&mut area_buf)?;

        // Keyslot raw area is always encrypted in 512-byte sectors starting at sector 0.
        let area_cipher = XtsCipher::new(area_enc, &area_key)?;
        area_cipher.decrypt_area(0, 0, KEYSLOT_SECTOR_SIZE, &mut area_buf)?;

        let af_hash = AfHash::parse(&af.hash)?;
        let candidate_key = af_merge(&area_buf[..af_len], ks.key_size, af.stripes, af_hash)?;

        let digest_salt = digest.decode_salt()?;
        let expected_digest = digest.decode_digest()?;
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
    Err(Luks2Error::WrongPassphrase)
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
            if let Some(dev_sz) = device_size
                && dev_sz < COMPACT_DEVICE_THRESHOLD
            {
                return Ok((COMPACT_KEYSLOTS_SIZE, COMPACT_DATA_OFFSET));
            }
            Ok((STANDARD_KEYSLOTS_SIZE, STANDARD_DATA_OFFSET))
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
    use crate::header::LUKS2_BIN_HDR_LEN;
    use std::io::Cursor;

    fn fast_pbkdf2_opts(device_size: u64) -> FormatOptions {
        FormatOptions {
            label: "test-vol".into(),
            subsystem: "os-luks2".into(),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha256".into(),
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
}
