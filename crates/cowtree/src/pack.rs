//! Immutable `<= 8 MiB` `COWP` v2 pack encoder, trailer decoder, and block SHA-384 verification.
//!
//! Binary layout:
//! - `[0..payload_end]`: concatenated block payloads (each `<= 1 MiB` plaintext, or
//!   `<= 1 MiB + 256` when encrypted under Wave E `PACK_FLAG_ENC_AES256GCM`)
//! - `[payload_end..trailer_end]`: trailer index:
//!   `magic[4] ("COWP") || version[2] (2 BE) || key_epoch[4] (u32 BE; 0 = plaintext) || origin_lineage_id[16] (all zero when plaintext; non-zero when encrypted) || count[4] (BE) || entries[count * 62]`
//!   where each entry is `digest[48] || offset[4] || len[4] || raw_len[4] || flags[2]`.
//! - `[trailer_end..pack_end]` (56-byte footer):
//!   `trailer_len[4] (BE) || trailer_sha384[48] || footer_magic[4] ("COWP")`.

use crate::crypto::{
    LineageKeyring, PackEncryptionCtx, derive_pack_cipher, generate_pack_salt,
    open_encrypted_pack_block_verified, seal_encrypted_pack_block_into,
};
use crate::store::{
    BlockLoc, CasDigest, Digest, KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KeyEpoch, LineageId,
    PACK_ENC_FRAMING_BYTES, PACK_ENC_SALT_BYTES, PACK_FLAG_COMPRESSED, PACK_FLAG_ENC_AES256GCM,
    PACK_KNOWN_FLAGS, PackId, PackIndexEntry, PackTrailer,
};
use crate::{EXTENT_MAX_BYTES, PACK_MAGIC, PACK_MAX_BYTES, PACK_VERSION, digest_to_hex, sha384};
use abi::Errno;
use aes_gcm::Aes256Gcm;
use std::collections::HashMap;
use vfs::Result;

pub const PACK_TRAILER_HEADER_BYTES: usize = 30;
pub const PACK_INDEX_ENTRY_BYTES: usize = 62;
pub const PACK_FOOTER_BYTES: usize = 56;

/// Verify `sha384(bytes) == expected` BEFORE exposing block bytes (`Errno::EIO` on corruption).
pub fn verify_block_digest(expected: &Digest, bytes: &[u8]) -> Result<()> {
    if &sha384(bytes) != expected {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Shared `COWP` v2 pack entry validation enforced across [`PackBuilder`], [`PackWriter`],
/// [`encode_pack`], [`encode_encrypted_pack`], and [`decode_pack_trailer_bytes`]:
/// - Unknown flag bits and reserved `PACK_FLAG_COMPRESSED` are rejected.
/// - Plaintext packs (`key_epoch == 0`): every entry has `flags == 0` and
///   `0 < len == raw_len <= EXTENT_MAX_BYTES` (`1 MiB`).
/// - Wave E encrypted packs (`key_epoch >= 1`): every entry has `flags == PACK_FLAG_ENC_AES256GCM`,
///   `raw_len == 0` (no plaintext length leak in the clear), and
///   `PACK_ENC_FRAMING_BYTES < len <= EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES` (`57..=1MiB+56`).
/// - Mixing plaintext and encrypted entries inside the same pack is forbidden.
pub fn validate_v2_pack_entry(
    entry: &PackIndexEntry,
    key_epoch: KeyEpoch,
    oversize_err: Errno,
    invalid_err: Errno,
) -> Result<()> {
    if entry.flags & !PACK_KNOWN_FLAGS != 0 || entry.flags & PACK_FLAG_COMPRESSED != 0 {
        return Err(invalid_err);
    }
    if entry.len == 0 {
        return Err(invalid_err);
    }
    if entry.flags & PACK_FLAG_ENC_AES256GCM != 0 {
        if key_epoch < KEY_EPOCH_INITIAL {
            return Err(invalid_err);
        }
        if entry.raw_len != 0 {
            return Err(invalid_err);
        }
        if entry.len <= PACK_ENC_FRAMING_BYTES {
            return Err(invalid_err);
        }
        if entry.len > EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES {
            return Err(oversize_err);
        }
    } else {
        if key_epoch != KEY_EPOCH_UNENCRYPTED {
            return Err(invalid_err);
        }
        if entry.raw_len == 0 {
            return Err(invalid_err);
        }
        if entry.raw_len > EXTENT_MAX_BYTES || entry.len > EXTENT_MAX_BYTES {
            return Err(oversize_err);
        }
        if entry.raw_len != entry.len {
            return Err(invalid_err);
        }
    }
    Ok(())
}

/// Sealed immutable pack ready to be written once to [`crate::PackStore`].
#[derive(Clone, Debug)]
pub struct BuiltPack {
    pub pack_id: PackId,
    /// `0` for `PublicUnencrypted` packs; `>= 1` for Wave E AES-256-GCM encrypted packs.
    pub key_epoch: KeyEpoch,
    /// `LineageId::ZERO` for `PublicUnencrypted` packs; non-zero origin lineage for encrypted packs.
    pub origin_lineage_id: LineageId,
    pub bytes: Vec<u8>,
    pub entries: Vec<PackIndexEntry>,
    pub locations: Vec<(Digest, BlockLoc)>,
}

/// Accumulates content-addressed blocks and flushes them into one or more immutable `<= 8 MiB`
/// `COWP` v2 packs. Plaintext packs perform intra-batch deduplication; encrypted packs
/// (`with_encryption`) generate a fresh random 256-bit `pack_salt` per pack and encrypt every
/// pushed block with a unique monotonically increasing `block_ordinal` (IND-CPA, `raw_len == 0`).
#[derive(Default)]
pub struct PackBuilder {
    payload: Vec<u8>,
    entries: Vec<PackIndexEntry>,
    seen: HashMap<Digest, usize>,
    finished: Vec<BuiltPack>,
    streaming: bool,
    encryption: Option<PackEncryptionCtx>,
    current_salt: Option<[u8; PACK_ENC_SALT_BYTES as usize]>,
    current_pack_cipher: Option<Aes256Gcm>,
}

impl PackBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `PackBuilder` configured for optional Wave E IND-CPA pack encryption.
    pub fn with_encryption(enc: Option<&PackEncryptionCtx>) -> Result<Self> {
        if let Some(ctx) = enc
            && (ctx.key_epoch < KEY_EPOCH_INITIAL || ctx.origin_lineage_id.is_zero())
        {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            encryption: enc.cloned(),
            ..Self::default()
        })
    }

    /// Limit the working set of a long-running transfer, including the per-block index.
    /// The caller deduplicates blocks in already published packs.
    pub fn streaming() -> Self {
        Self {
            streaming: true,
            ..Self::default()
        }
    }

    /// Streaming `PackBuilder` variant accepting optional Wave E IND-CPA pack encryption.
    pub fn streaming_with_encryption(enc: Option<&PackEncryptionCtx>) -> Result<Self> {
        let mut b = Self::with_encryption(enc)?;
        b.streaming = true;
        Ok(b)
    }

    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    pub fn contains(&self, digest: &Digest) -> bool {
        self.seen.contains_key(digest)
    }

    fn current_encoded_size(&self) -> usize {
        self.payload.len()
            + PACK_TRAILER_HEADER_BYTES
            + self.entries.len() * PACK_INDEX_ENTRY_BYTES
            + PACK_FOOTER_BYTES
    }

    fn size_limit(&self) -> usize {
        if self.streaming {
            2 * 1024 * 1024
        } else {
            PACK_MAX_BYTES
        }
    }

    /// Add one raw plaintext block (`0 < bytes.len() <= 1 MiB`) with its precomputed `digest`.
    /// Rejects use on an encrypted `PackBuilder` (call [`Self::push_block`] instead so each block
    /// receives a unique per-pack ordinal and ciphertext `CasDigest`).
    /// Splits into a new pack automatically when adding would exceed `PACK_MAX_BYTES` (`8 MiB`).
    pub fn push(&mut self, digest: Digest, bytes: &[u8]) -> Result<()> {
        if self.encryption.is_some() {
            return Err(Errno::EINVAL);
        }
        if bytes.is_empty() {
            return Err(Errno::EINVAL);
        }
        if bytes.len() > EXTENT_MAX_BYTES as usize {
            return Err(Errno::EFBIG);
        }
        if self.seen.contains_key(&digest) {
            return Ok(());
        }
        let added = bytes.len() + PACK_INDEX_ENTRY_BYTES;
        let limit = self.size_limit();
        if !self.entries.is_empty()
            && (self.current_encoded_size() + added > limit
                || self.streaming && self.entries.len() >= 1024)
        {
            self.seal_current()?;
        }
        if self.current_encoded_size() + added > PACK_MAX_BYTES {
            return Err(Errno::EFBIG);
        }
        let offset = u32::try_from(self.payload.len()).map_err(|_| Errno::EFBIG)?;
        let len = u32::try_from(bytes.len()).map_err(|_| Errno::EFBIG)?;
        self.payload.extend_from_slice(bytes);
        let idx = self.entries.len();
        self.entries.push(PackIndexEntry {
            digest,
            offset,
            len,
            raw_len: len,
            flags: 0,
        });
        self.seen.insert(digest, idx);
        Ok(())
    }

    /// Add one logical plaintext block (`0 < plaintext.len() <= 1 MiB`), automatically encrypting
    /// it when this builder holds a [`PackEncryptionCtx`] (returning the stored ciphertext
    /// `CasDigest`) or storing it unencrypted otherwise (returning `sha384(plaintext)`).
    ///
    /// Encrypted pushes never deduplicate identical plaintexts (true IND-CPA); when splitting
    /// into a new pack, a fresh random 256-bit `pack_salt` is generated and `block_ordinal`
    /// resets to `0`.
    pub fn push_block(&mut self, plaintext: &[u8]) -> Result<Digest> {
        if self.encryption.is_none() {
            let digest = sha384(plaintext);
            self.push(digest, plaintext)?;
            return Ok(digest);
        }
        if plaintext.is_empty() {
            return Err(Errno::EINVAL);
        }
        if plaintext.len() > EXTENT_MAX_BYTES as usize {
            return Err(Errno::EFBIG);
        }
        let stored_len = plaintext
            .len()
            .checked_add(PACK_ENC_FRAMING_BYTES as usize)
            .ok_or(Errno::EFBIG)?;
        let added = stored_len
            .checked_add(PACK_INDEX_ENTRY_BYTES)
            .ok_or(Errno::EFBIG)?;
        let limit = self.size_limit();
        // Split BEFORE choosing `pack_salt` and `block_ordinal` so the new block starts at
        // ordinal 0 under the new pack's fresh random 256-bit `pack_salt`.
        if !self.entries.is_empty()
            && (self.current_encoded_size() + added > limit
                || self.streaming && self.entries.len() >= 1024)
        {
            self.seal_current()?;
        }
        if self.current_encoded_size() + added > PACK_MAX_BYTES {
            return Err(Errno::EFBIG);
        }
        let ctx = self.encryption.as_ref().expect("checked above");
        let salt = match self.current_salt {
            Some(s) => s,
            None => {
                let s = generate_pack_salt()?;
                let cipher = derive_pack_cipher(ctx, &s)?;
                self.current_salt = Some(s);
                self.current_pack_cipher = Some(cipher);
                s
            }
        };
        let cipher = match self.current_pack_cipher.as_ref() {
            Some(c) => c,
            None => {
                let c = derive_pack_cipher(ctx, &salt)?;
                self.current_pack_cipher.insert(c)
            }
        };
        let ordinal = u64::try_from(self.entries.len()).map_err(|_| Errno::EFBIG)?;
        let offset = u32::try_from(self.payload.len()).map_err(|_| Errno::EFBIG)?;
        let len = u32::try_from(stored_len).map_err(|_| Errno::EFBIG)?;
        let (digest, flags) = seal_encrypted_pack_block_into(
            ctx,
            cipher,
            &salt,
            ordinal,
            0,
            plaintext,
            &mut self.payload,
        )?;
        let idx = self.entries.len();
        self.entries.push(PackIndexEntry {
            digest,
            offset,
            len,
            raw_len: 0,
            flags,
        });
        self.seen.insert(digest, idx);
        Ok(digest)
    }

    fn seal_current(&mut self) -> Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.payload);
        let entries = std::mem::take(&mut self.entries);
        // Always clear `current_salt` and cached pack cipher so the next pack generates a fresh
        // random 256-bit salt and derived cipher.
        self.current_salt = None;
        self.current_pack_cipher = None;
        if self.streaming {
            self.seen.clear();
        }
        let (key_epoch, origin_lineage_id) = self
            .encryption
            .as_ref()
            .map_or((KEY_EPOCH_UNENCRYPTED, LineageId::ZERO), |c| {
                (c.key_epoch, c.origin_lineage_id)
            });
        let built = encode_pack_parts(payload, entries, key_epoch, origin_lineage_id)?;
        self.finished.push(built);
        Ok(())
    }

    /// Drain any packs that were sealed by previous `push()` / `push_block()` calls so streaming
    /// callers (`cowfs receive`, `.cowpack` export) can flush `<= 8 MiB` packs incrementally
    /// without buffering multiple packs in RAM.
    pub fn drain_finished(&mut self) -> Vec<BuiltPack> {
        std::mem::take(&mut self.finished)
    }

    /// Finalize all buffered blocks into immutable `<= 8 MiB` packs.
    pub fn finish(mut self) -> Result<Vec<BuiltPack>> {
        self.seal_current()?;
        Ok(self.finished)
    }
}

/// High-level `COWP` v2 pack writer accepting `Option<&PackEncryptionCtx>`.
///
/// Generates a fresh random 256-bit `pack_salt` per immutable pack when encrypted and seals every
/// block with a unique sequential `block_ordinal` and `raw_len == 0`.
pub struct PackWriter {
    inner: PackBuilder,
}

impl PackWriter {
    pub fn new(enc: Option<&PackEncryptionCtx>) -> Result<Self> {
        Ok(Self {
            inner: PackBuilder::with_encryption(enc)?,
        })
    }

    pub fn streaming(enc: Option<&PackEncryptionCtx>) -> Result<Self> {
        Ok(Self {
            inner: PackBuilder::streaming_with_encryption(enc)?,
        })
    }

    pub fn is_encrypted(&self) -> bool {
        self.inner.is_encrypted()
    }

    pub fn push_block(&mut self, plaintext: &[u8]) -> Result<Digest> {
        self.inner.push_block(plaintext)
    }

    pub fn drain_finished(&mut self) -> Vec<BuiltPack> {
        self.inner.drain_finished()
    }

    pub fn finish(self) -> Result<Vec<BuiltPack>> {
        self.inner.finish()
    }
}

/// Verified reader over a complete immutable `COWP` v2 pack byte slice, supporting both plaintext
/// (`enc = None`, `key_epoch = 0`) and IND-CPA encrypted (`enc = Some(ctx)`, `key_epoch >= 1`)
/// packs without permitting silent downgrade between encrypted and plaintext entries.
pub struct PackReader<'a> {
    bytes: &'a [u8],
    trailer: PackTrailer,
}

impl<'a> PackReader<'a> {
    /// Verify the `COWP` v2 footer, trailer SHA-384, and every index entry invariant.
    pub fn from_bytes(pack_bytes: &'a [u8]) -> Result<Self> {
        let trailer = decode_pack_trailer(pack_bytes)?;
        Ok(Self {
            bytes: pack_bytes,
            trailer,
        })
    }

    pub fn trailer(&self) -> &PackTrailer {
        &self.trailer
    }

    pub fn key_epoch(&self) -> KeyEpoch {
        self.trailer.key_epoch
    }

    pub fn origin_lineage_id(&self) -> LineageId {
        self.trailer.origin_lineage_id
    }

    pub fn len(&self) -> usize {
        self.trailer.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trailer.entries.is_empty()
    }

    /// Read, verify `SHA-384`, and (when encrypted) authenticate & decrypt entry `index`.
    ///
    /// Security invariants:
    /// - Refuses plaintext packs when `enc.is_some()` (`Errno::EIO`, anti-downgrade).
    /// - Refuses encrypted packs when `enc.is_none()` (`Errno::EACCES`).
    /// - Refuses epoch mismatch (`ctx.key_epoch != trailer.key_epoch`, `Errno::EIO`).
    /// - Strictly requires the embedded `block_ordinal` inside encrypted blocks to equal `index as u64`.
    pub fn read_entry(&self, index: usize, enc: Option<&PackEncryptionCtx>) -> Result<Vec<u8>> {
        let entry = self.trailer.entries.get(index).ok_or(Errno::ENOENT)?;
        let start = entry.offset as usize;
        let end = start
            .checked_add(entry.len as usize)
            .ok_or(Errno::EIO)?;
        let stored = self.bytes.get(start..end).ok_or(Errno::EIO)?;
        if let Some(ctx) = enc
            && ctx.origin_lineage_id != self.trailer.origin_lineage_id
        {
            return Err(Errno::EIO);
        }
        Self::open_block(stored, entry, self.trailer.key_epoch, Some(index as u64), enc)
    }

    /// Read entry `index` from an encrypted pack using `keyring` to locate `(lineage_id, key_epoch)`.
    /// Returns `Errno::EACCES` if the key is missing, or `Errno::EIO` if the pack is unencrypted.
    pub fn read_entry_with_keyring(
        &self,
        index: usize,
        lineage_id: LineageId,
        keyring: &LineageKeyring,
    ) -> Result<Vec<u8>> {
        if self.trailer.key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EIO);
        }
        let ctx = keyring
            .pack_encryption_ctx(lineage_id, self.trailer.key_epoch)
            .ok_or(Errno::EACCES)?;
        self.read_entry(index, Some(&ctx))
    }

    /// Locate and read the first entry matching `digest`.
    pub fn read_block_by_digest(
        &self,
        digest: &CasDigest,
        enc: Option<&PackEncryptionCtx>,
    ) -> Result<Vec<u8>> {
        let idx = self
            .trailer
            .entries
            .iter()
            .position(|e| &e.digest == digest)
            .ok_or(Errno::ENOENT)?;
        self.read_entry(idx, enc)
    }

    /// Verify and optionally decrypt a standalone `COWP` v2 block slice retrieved by `PackIndexEntry`.
    pub fn open_block(
        stored_payload: &[u8],
        entry: &PackIndexEntry,
        key_epoch: KeyEpoch,
        expected_ordinal: Option<u64>,
        enc: Option<&PackEncryptionCtx>,
    ) -> Result<Vec<u8>> {
        validate_v2_pack_entry(entry, key_epoch, Errno::EIO, Errno::EIO)?;
        if stored_payload.len() != entry.len as usize {
            return Err(Errno::EIO);
        }
        if entry.flags & PACK_FLAG_ENC_AES256GCM != 0 {
            let ctx = enc.ok_or(Errno::EACCES)?;
            if ctx.key_epoch != key_epoch {
                return Err(Errno::EIO);
            }
            open_encrypted_pack_block_verified(
                ctx,
                &entry.digest,
                expected_ordinal,
                entry.flags,
                entry.raw_len,
                stored_payload,
            )
        } else {
            // Never silently accept plaintext when caller requires encryption.
            if enc.is_some() {
                return Err(Errno::EIO);
            }
            verify_block_digest(&entry.digest, stored_payload)?;
            Ok(stored_payload.to_vec())
        }
    }
}

/// Encode a slice of `(digest, raw_bytes)` blocks into a single `<= 8 MiB` plaintext `COWP` v2 pack.
pub fn encode_pack(blocks: &[(Digest, Vec<u8>)]) -> Result<BuiltPack> {
    let mut payload = Vec::new();
    let mut entries = Vec::with_capacity(blocks.len());
    for (digest, bytes) in blocks {
        if bytes.len() > EXTENT_MAX_BYTES as usize {
            return Err(Errno::EFBIG);
        }
        let offset = u32::try_from(payload.len()).map_err(|_| Errno::EFBIG)?;
        let len = u32::try_from(bytes.len()).map_err(|_| Errno::EFBIG)?;
        let entry = PackIndexEntry {
            digest: *digest,
            offset,
            len,
            raw_len: len,
            flags: 0,
        };
        validate_v2_pack_entry(&entry, KEY_EPOCH_UNENCRYPTED, Errno::EFBIG, Errno::EINVAL)?;
        payload.extend_from_slice(bytes);
        entries.push(entry);
    }
    encode_pack_parts(payload, entries, KEY_EPOCH_UNENCRYPTED, LineageId::ZERO)
}

/// Encode a slice of plaintext blocks into a single `<= 8 MiB` IND-CPA encrypted `COWP` v2 pack
/// under a fresh random 256-bit `pack_salt` (`flags = PACK_FLAG_ENC_AES256GCM`, `raw_len = 0`).
pub fn encode_encrypted_pack(ctx: &PackEncryptionCtx, blocks: &[&[u8]]) -> Result<BuiltPack> {
    if ctx.key_epoch < KEY_EPOCH_INITIAL || ctx.origin_lineage_id.is_zero() {
        return Err(Errno::EINVAL);
    }
    let pack_salt = generate_pack_salt()?;
    let cipher = derive_pack_cipher(ctx, &pack_salt)?;
    let total_payload_est: usize = blocks
        .iter()
        .map(|b| b.len().saturating_add(PACK_ENC_FRAMING_BYTES as usize))
        .sum();
    let mut payload = Vec::with_capacity(total_payload_est.min(PACK_MAX_BYTES));
    let mut entries = Vec::with_capacity(blocks.len());
    for (i, plaintext) in blocks.iter().enumerate() {
        let ordinal = u64::try_from(i).map_err(|_| Errno::EFBIG)?;
        let offset = u32::try_from(payload.len()).map_err(|_| Errno::EFBIG)?;
        let (digest, flags) = seal_encrypted_pack_block_into(
            ctx,
            &cipher,
            &pack_salt,
            ordinal,
            0,
            plaintext,
            &mut payload,
        )?;
        let len = u32::try_from(payload.len() - offset as usize).map_err(|_| Errno::EFBIG)?;
        let entry = PackIndexEntry {
            digest,
            offset,
            len,
            raw_len: 0,
            flags,
        };
        validate_v2_pack_entry(&entry, ctx.key_epoch, Errno::EFBIG, Errno::EINVAL)?;
        entries.push(entry);
    }
    encode_pack_parts(payload, entries, ctx.key_epoch, ctx.origin_lineage_id)
}

fn validate_trailer_lineage(
    key_epoch: KeyEpoch,
    origin_lineage_id: LineageId,
    invalid_err: Errno,
) -> Result<()> {
    if key_epoch >= KEY_EPOCH_INITIAL {
        if origin_lineage_id.is_zero() {
            return Err(invalid_err);
        }
    } else if !origin_lineage_id.is_zero() {
        return Err(invalid_err);
    }
    Ok(())
}

fn encode_pack_parts(
    mut payload: Vec<u8>,
    entries: Vec<PackIndexEntry>,
    key_epoch: KeyEpoch,
    origin_lineage_id: LineageId,
) -> Result<BuiltPack> {
    validate_trailer_lineage(key_epoch, origin_lineage_id, Errno::EINVAL)?;
    let payload_limit = u32::try_from(payload.len()).map_err(|_| Errno::EFBIG)?;
    for entry in &entries {
        validate_v2_pack_entry(entry, key_epoch, Errno::EFBIG, Errno::EINVAL)?;
        if entry.flags & PACK_FLAG_ENC_AES256GCM != 0 {
            if origin_lineage_id.is_zero() {
                return Err(Errno::EINVAL);
            }
        } else if !origin_lineage_id.is_zero() {
            return Err(Errno::EINVAL);
        }
        let end = entry.offset.checked_add(entry.len).ok_or(Errno::EFBIG)?;
        if end > payload_limit {
            return Err(Errno::EINVAL);
        }
    }
    let trailer_len = PACK_TRAILER_HEADER_BYTES + entries.len() * PACK_INDEX_ENTRY_BYTES;
    let total_len = payload.len() + trailer_len + PACK_FOOTER_BYTES;
    if total_len > PACK_MAX_BYTES {
        return Err(Errno::EFBIG);
    }
    let mut trailer = Vec::with_capacity(trailer_len);
    trailer.extend_from_slice(&PACK_MAGIC);
    trailer.extend_from_slice(&PACK_VERSION.to_be_bytes());
    trailer.extend_from_slice(&key_epoch.to_be_bytes());
    trailer.extend_from_slice(origin_lineage_id.as_slice());
    let count = u32::try_from(entries.len()).map_err(|_| Errno::EFBIG)?;
    trailer.extend_from_slice(&count.to_be_bytes());
    for entry in &entries {
        trailer.extend_from_slice(entry.digest.as_slice());
        trailer.extend_from_slice(&entry.offset.to_be_bytes());
        trailer.extend_from_slice(&entry.len.to_be_bytes());
        trailer.extend_from_slice(&entry.raw_len.to_be_bytes());
        trailer.extend_from_slice(&entry.flags.to_be_bytes());
    }
    debug_assert_eq!(trailer.len(), trailer_len);
    let trailer_sha384 = sha384(&trailer);
    let trailer_len_u32 = u32::try_from(trailer.len()).map_err(|_| Errno::EFBIG)?;

    payload.reserve(trailer.len() + PACK_FOOTER_BYTES);
    payload.extend_from_slice(&trailer);
    payload.extend_from_slice(&trailer_len_u32.to_be_bytes());
    payload.extend_from_slice(trailer_sha384.as_slice());
    payload.extend_from_slice(&PACK_MAGIC);

    let pack_digest = sha384(&payload);
    let pack_id = PackId(digest_to_hex(&pack_digest));
    let locations = entries
        .iter()
        .map(|e| {
            (
                e.digest,
                BlockLoc {
                    pack_id: pack_id.clone(),
                    offset: e.offset,
                    len: e.len,
                    raw_len: e.raw_len,
                    flags: e.flags,
                },
            )
        })
        .collect();

    Ok(BuiltPack {
        pack_id,
        key_epoch,
        origin_lineage_id,
        bytes: payload,
        entries,
        locations,
    })
}

/// Parse the 56-byte footer at the end of a `COWP` v2 pack file, returning
/// `(trailer_len, trailer_sha384)`.
pub fn decode_pack_footer(footer: &[u8]) -> Result<(u32, Digest)> {
    if footer.len() != PACK_FOOTER_BYTES {
        return Err(Errno::EIO);
    }
    if footer[52..56] != PACK_MAGIC {
        return Err(Errno::EIO);
    }
    let trailer_len = u32::from_be_bytes([footer[0], footer[1], footer[2], footer[3]]);
    let trailer_sha384 = CasDigest::from_slice(&footer[4..52]).map_err(|_| Errno::EIO)?;
    if (trailer_len as usize) < PACK_TRAILER_HEADER_BYTES || (trailer_len as usize) > PACK_MAX_BYTES
    {
        return Err(Errno::EIO);
    }
    Ok((trailer_len, trailer_sha384))
}

/// Decode and SHA-384 verify a `COWP` v2 pack trailer section against `expected_sha384` from the
/// footer.
pub fn decode_pack_trailer_bytes(
    trailer_bytes: &[u8],
    expected_sha384: Digest,
    payload_limit: u32,
) -> Result<PackTrailer> {
    if sha384(trailer_bytes) != expected_sha384 {
        return Err(Errno::EIO);
    }
    if trailer_bytes.len() < PACK_TRAILER_HEADER_BYTES {
        return Err(Errno::EIO);
    }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&trailer_bytes[0..4]);
    if magic != PACK_MAGIC {
        return Err(Errno::EIO);
    }
    let version = u16::from_be_bytes([trailer_bytes[4], trailer_bytes[5]]);
    if version != PACK_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let key_epoch = u32::from_be_bytes([
        trailer_bytes[6],
        trailer_bytes[7],
        trailer_bytes[8],
        trailer_bytes[9],
    ]);
    let origin_lineage_id =
        LineageId::from_slice(&trailer_bytes[10..26]).map_err(|_| Errno::EIO)?;
    validate_trailer_lineage(key_epoch, origin_lineage_id, Errno::EIO)?;
    let count = u32::from_be_bytes([
        trailer_bytes[26],
        trailer_bytes[27],
        trailer_bytes[28],
        trailer_bytes[29],
    ]) as usize;
    let expected_len = PACK_TRAILER_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(PACK_INDEX_ENTRY_BYTES)
                .ok_or(Errno::EIO)?,
        )
        .ok_or(Errno::EIO)?;
    if trailer_bytes.len() != expected_len {
        return Err(Errno::EIO);
    }
    let mut entries = Vec::with_capacity(count.min(4096));
    let mut cursor = PACK_TRAILER_HEADER_BYTES;
    for _ in 0..count {
        let digest =
            CasDigest::from_slice(&trailer_bytes[cursor..cursor + 48]).map_err(|_| Errno::EIO)?;
        cursor += 48;
        let offset = u32::from_be_bytes(trailer_bytes[cursor..cursor + 4].try_into().unwrap());
        cursor += 4;
        let len = u32::from_be_bytes(trailer_bytes[cursor..cursor + 4].try_into().unwrap());
        cursor += 4;
        let raw_len = u32::from_be_bytes(trailer_bytes[cursor..cursor + 4].try_into().unwrap());
        cursor += 4;
        let flags = u16::from_be_bytes(trailer_bytes[cursor..cursor + 2].try_into().unwrap());
        cursor += 2;
        let entry = PackIndexEntry {
            digest,
            offset,
            len,
            raw_len,
            flags,
        };
        validate_v2_pack_entry(&entry, key_epoch, Errno::EIO, Errno::EIO)?;
        if entry.flags & PACK_FLAG_ENC_AES256GCM != 0 {
            if origin_lineage_id.is_zero() {
                return Err(Errno::EIO);
            }
        } else if !origin_lineage_id.is_zero() {
            return Err(Errno::EIO);
        }
        let end = offset.checked_add(len).ok_or(Errno::EIO)?;
        if end > payload_limit {
            return Err(Errno::EIO);
        }
        entries.push(entry);
    }
    Ok(PackTrailer {
        magic,
        version,
        key_epoch,
        origin_lineage_id,
        entries,
        trailer_sha384: expected_sha384,
    })
}

/// Decode and verify the trailer from a complete pack buffer.
pub fn decode_pack_trailer(pack_bytes: &[u8]) -> Result<PackTrailer> {
    if pack_bytes.len() < PACK_TRAILER_HEADER_BYTES + PACK_FOOTER_BYTES
        || pack_bytes.len() > PACK_MAX_BYTES
    {
        return Err(Errno::EIO);
    }
    let footer_start = pack_bytes.len() - PACK_FOOTER_BYTES;
    let (trailer_len, trailer_sha) = decode_pack_footer(&pack_bytes[footer_start..])?;
    let trailer_start = footer_start
        .checked_sub(trailer_len as usize)
        .ok_or(Errno::EIO)?;
    let payload_limit = u32::try_from(trailer_start).map_err(|_| Errno::EIO)?;
    decode_pack_trailer_bytes(
        &pack_bytes[trailer_start..footer_start],
        trailer_sha,
        payload_limit,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_builder_splits_at_8mib_and_verifies_cowp_v2_trailer() {
        assert_eq!(PACK_TRAILER_HEADER_BYTES, 30);
        assert_eq!(PACK_INDEX_ENTRY_BYTES, 62);
        assert_eq!(PACK_FOOTER_BYTES, 56);

        let mut builder = PackBuilder::new();
        // Push 130 distinct 64 KiB blocks (> 8 MiB) -> must split into 2 packs <= 8 MiB each.
        for i in 0u32..130 {
            let mut block = vec![0u8; 64 * 1024];
            block[0..4].copy_from_slice(&i.to_le_bytes());
            let digest = sha384(&block);
            builder.push(digest, &block).unwrap();
        }
        let packs = builder.finish().unwrap();
        assert_eq!(packs.len(), 2);
        for p in &packs {
            assert!(p.bytes.len() <= PACK_MAX_BYTES);
            assert_eq!(p.pack_id.0.len(), 96);
            assert_eq!(p.pack_id.0, digest_to_hex(&sha384(&p.bytes)));
            let trailer = decode_pack_trailer(&p.bytes).unwrap();
            assert_eq!(trailer.entries.len(), p.entries.len());
            assert_eq!(trailer.magic, PACK_MAGIC);
            assert_eq!(trailer.version, PACK_VERSION);
            assert_eq!(trailer.key_epoch, 0);
            assert_eq!(trailer.origin_lineage_id, LineageId::ZERO);
            assert_eq!(p.origin_lineage_id, LineageId::ZERO);
            for e in &trailer.entries {
                assert_eq!(e.flags, 0);
                assert_eq!(e.raw_len, e.len);
            }
        }
        // Bit-flip in trailer fails verification with EIO.
        let mut corrupt = packs[0].bytes.clone();
        let idx = corrupt.len() - PACK_FOOTER_BYTES - 1;
        corrupt[idx] ^= 0x80;
        assert_eq!(decode_pack_trailer(&corrupt), Err(Errno::EIO));
    }

    #[test]
    fn cowp_v2_trailer_accepts_wave_e_encrypted_entries_and_rejects_bad_flags() {
        let lineage = LineageId([0x9a; 16]);
        let mut trailer = Vec::with_capacity(PACK_TRAILER_HEADER_BYTES + PACK_INDEX_ENTRY_BYTES);
        trailer.extend_from_slice(&PACK_MAGIC);
        trailer.extend_from_slice(&PACK_VERSION.to_be_bytes());
        trailer.extend_from_slice(&7u32.to_be_bytes()); // key_epoch = 7
        trailer.extend_from_slice(lineage.as_slice()); // origin_lineage_id (non-zero for encrypted)
        trailer.extend_from_slice(&1u32.to_be_bytes()); // count = 1
        let dig = CasDigest([0x42; 48]);
        let enc_len = EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES;
        trailer.extend_from_slice(dig.as_slice());
        trailer.extend_from_slice(&0u32.to_be_bytes()); // offset
        trailer.extend_from_slice(&enc_len.to_be_bytes()); // len
        trailer.extend_from_slice(&0u32.to_be_bytes()); // raw_len == 0 (no plaintext length leak)
        trailer.extend_from_slice(&PACK_FLAG_ENC_AES256GCM.to_be_bytes());

        let decoded =
            decode_pack_trailer_bytes(&trailer, sha384(&trailer), enc_len).unwrap();
        assert_eq!(decoded.key_epoch, 7);
        assert_eq!(decoded.origin_lineage_id, lineage);
        assert_eq!(decoded.entries[0].flags, PACK_FLAG_ENC_AES256GCM);
        assert_eq!(decoded.entries[0].len, enc_len);
        assert_eq!(decoded.entries[0].raw_len, 0);

        // JSON serde round-trip preserves `origin_lineage_id` and defaults cleanly when omitted.
        let json = serde_json::to_string(&decoded).unwrap();
        let roundtrip: PackTrailer = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, decoded);
        let mut val: serde_json::Value = serde_json::from_str(&json).unwrap();
        val.as_object_mut().unwrap().remove("origin_lineage_id");
        let defaulted: PackTrailer = serde_json::from_value(val).unwrap();
        assert_eq!(defaulted.origin_lineage_id, LineageId::ZERO);

        // Encrypted pack with zero `origin_lineage_id` rejected with EIO.
        let mut zero_lineage = trailer.clone();
        zero_lineage[10..26].copy_from_slice(&[0u8; 16]);
        assert_eq!(
            decode_pack_trailer_bytes(&zero_lineage, sha384(&zero_lineage), enc_len),
            Err(Errno::EIO)
        );

        // Unencrypted pack with non-zero `origin_lineage_id` rejected with EIO.
        let mut plain_nonzero_lineage =
            Vec::with_capacity(PACK_TRAILER_HEADER_BYTES + PACK_INDEX_ENTRY_BYTES);
        plain_nonzero_lineage.extend_from_slice(&PACK_MAGIC);
        plain_nonzero_lineage.extend_from_slice(&PACK_VERSION.to_be_bytes());
        plain_nonzero_lineage.extend_from_slice(&0u32.to_be_bytes()); // key_epoch = 0
        plain_nonzero_lineage.extend_from_slice(lineage.as_slice()); // forbidden on plaintext
        plain_nonzero_lineage.extend_from_slice(&1u32.to_be_bytes());
        plain_nonzero_lineage.extend_from_slice(dig.as_slice());
        plain_nonzero_lineage.extend_from_slice(&0u32.to_be_bytes());
        plain_nonzero_lineage.extend_from_slice(&64u32.to_be_bytes());
        plain_nonzero_lineage.extend_from_slice(&64u32.to_be_bytes());
        plain_nonzero_lineage.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(
                &plain_nonzero_lineage,
                sha384(&plain_nonzero_lineage),
                64
            ),
            Err(Errno::EIO)
        );

        // Legacy 14-byte trailer header (missing `origin_lineage_id`) rejected with EIO.
        let mut legacy = Vec::with_capacity(14 + PACK_INDEX_ENTRY_BYTES);
        legacy.extend_from_slice(&PACK_MAGIC);
        legacy.extend_from_slice(&PACK_VERSION.to_be_bytes());
        legacy.extend_from_slice(&7u32.to_be_bytes());
        legacy.extend_from_slice(&1u32.to_be_bytes());
        legacy.extend_from_slice(&trailer[PACK_TRAILER_HEADER_BYTES..]);
        assert_eq!(
            decode_pack_trailer_bytes(&legacy, sha384(&legacy), enc_len),
            Err(Errno::EIO)
        );

        // Non-zero raw_len on encrypted entry rejected.
        let mut nonzero_raw = trailer.clone();
        let raw_off = trailer.len() - 6;
        nonzero_raw[raw_off..raw_off + 4].copy_from_slice(&EXTENT_MAX_BYTES.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(&nonzero_raw, sha384(&nonzero_raw), enc_len),
            Err(Errno::EIO)
        );

        // Encrypted entry with key_epoch == 0 rejected.
        let mut zero_epoch = trailer.clone();
        zero_epoch[6..10].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(&zero_epoch, sha384(&zero_epoch), enc_len),
            Err(Errno::EIO)
        );

        // Plaintext entry inside key_epoch > 0 pack rejected (no mixed packs).
        let mut mixed_plain = trailer.clone();
        let len_off = trailer.len() - 10;
        let flag_off = trailer.len() - 2;
        mixed_plain[len_off..len_off + 4].copy_from_slice(&4096u32.to_be_bytes());
        mixed_plain[raw_off..raw_off + 4].copy_from_slice(&4096u32.to_be_bytes());
        mixed_plain[flag_off..flag_off + 2].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(&mixed_plain, sha384(&mixed_plain), enc_len),
            Err(Errno::EIO)
        );

        // Unknown flag bit rejected.
        let mut unknown_flag = trailer.clone();
        unknown_flag[flag_off..flag_off + 2].copy_from_slice(&0x0004u16.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(&unknown_flag, sha384(&unknown_flag), enc_len),
            Err(Errno::EIO)
        );

        // Reserved compression flag rejected.
        let mut comp_flag = trailer.clone();
        comp_flag[flag_off..flag_off + 2].copy_from_slice(&PACK_FLAG_COMPRESSED.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(&comp_flag, sha384(&comp_flag), enc_len),
            Err(Errno::EIO)
        );

        // Legacy v1 version rejected with EPROTONOSUPPORT.
        let mut v1 = trailer;
        v1[4..6].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            decode_pack_trailer_bytes(&v1, sha384(&v1), enc_len),
            Err(Errno::EPROTONOSUPPORT)
        );
    }

    #[test]
    fn encrypted_pack_writer_reader_roundtrip_rotates_salt_and_prevents_downgrade() {
        let lineage = LineageId([0x77; 16]);
        let dek = crate::crypto::VolumeDek::generate().unwrap();
        let ctx = PackEncryptionCtx::new(lineage, 3, dek.clone()).unwrap();
        let identical_block = vec![0x55u8; 64 * 1024];

        // Streaming writer splits at 2 MiB; pushing 40 identical 64 KiB blocks yields 2 packs
        // with distinct random pack_salts, distinct ciphertext digests, and raw_len == 0.
        let mut writer = PackWriter::streaming(Some(&ctx)).unwrap();
        assert!(writer.is_encrypted());
        let mut digests = Vec::new();
        for _ in 0..40 {
            digests.push(writer.push_block(&identical_block).unwrap());
        }
        let packs = writer.finish().unwrap();
        assert!(packs.len() >= 2);

        // All ciphertext digests must be distinct (IND-CPA across ordinals and packs).
        let unique: std::collections::HashSet<_> = digests.iter().copied().collect();
        assert_eq!(unique.len(), 40);

        let mut salts = std::collections::HashSet::new();
        let mut keyring = LineageKeyring::new();
        keyring.insert(lineage, 3, dek).unwrap();

        for pack in &packs {
            assert_eq!(pack.key_epoch, 3);
            assert_eq!(pack.origin_lineage_id, lineage);
            assert_eq!(pack.pack_id.0, digest_to_hex(&sha384(&pack.bytes)));
            let reader = PackReader::from_bytes(&pack.bytes).unwrap();
            assert_eq!(reader.key_epoch(), 3);
            assert_eq!(reader.origin_lineage_id(), lineage);
            assert!(!reader.is_empty());

            let first_salt: [u8; 32] = pack.bytes[0..32].try_into().unwrap();
            assert!(salts.insert(first_salt), "each pack must rotate pack_salt");

            for (idx, entry) in reader.trailer().entries.iter().enumerate() {
                assert_eq!(entry.flags, PACK_FLAG_ENC_AES256GCM);
                assert_eq!(entry.raw_len, 0);
                let loc = &pack.locations[idx].1;
                assert!(loc.validate().is_ok());
                let start = entry.offset as usize;
                assert_eq!(&pack.bytes[start..start + 32], &first_salt);
                assert_eq!(
                    u64::from_be_bytes(pack.bytes[start + 32..start + 40].try_into().unwrap()),
                    idx as u64
                );
                let pt = reader.read_entry(idx, Some(&ctx)).unwrap();
                assert_eq!(pt, identical_block);
                let pt_kr = reader.read_entry_with_keyring(idx, lineage, &keyring).unwrap();
                assert_eq!(pt_kr, identical_block);
            }
            // Reading encrypted pack without encryption context fails with EACCES.
            assert_eq!(reader.read_entry(0, None), Err(Errno::EACCES));
        }

        // Plaintext pack MUST be rejected when caller passes `Some(&ctx)` (anti-downgrade).
        let mut plain_writer = PackWriter::new(None).unwrap();
        let pd = plain_writer.push_block(b"public-sysroot-block").unwrap();
        let plain_pack = plain_writer.finish().unwrap().pop().unwrap();
        let plain_reader = PackReader::from_bytes(&plain_pack.bytes).unwrap();
        assert_eq!(plain_reader.key_epoch(), 0);
        assert_eq!(
            plain_reader.read_block_by_digest(&pd, None).unwrap(),
            b"public-sysroot-block"
        );
        assert_eq!(
            plain_reader.read_block_by_digest(&pd, Some(&ctx)),
            Err(Errno::EIO)
        );
        assert_eq!(
            plain_reader.read_entry_with_keyring(0, lineage, &keyring),
            Err(Errno::EIO)
        );

        // encode_encrypted_pack round-trip + by-digest lookup + lineage mismatch / zero rejection.
        let single = encode_encrypted_pack(&ctx, &[b"alpha", b"beta", b"alpha"]).unwrap();
        assert_eq!(single.origin_lineage_id, lineage);
        assert_ne!(single.entries[0].digest, single.entries[2].digest);
        let sr = PackReader::from_bytes(&single.bytes).unwrap();
        assert_eq!(sr.origin_lineage_id(), lineage);
        assert_eq!(
            sr.read_block_by_digest(&single.entries[1].digest, Some(&ctx))
                .unwrap(),
            b"beta"
        );
        let other_ctx = PackEncryptionCtx::new(
            LineageId([0x88; 16]),
            3,
            crate::crypto::VolumeDek::generate().unwrap(),
        )
        .unwrap();
        assert_eq!(sr.read_entry(0, Some(&other_ctx)), Err(Errno::EIO));
        let bad_zero_ctx = PackEncryptionCtx {
            origin_lineage_id: LineageId::ZERO,
            key_epoch: 3,
            dek: crate::crypto::VolumeDek::generate().unwrap(),
        };
        assert_eq!(
            PackBuilder::with_encryption(Some(&bad_zero_ctx)).err(),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            encode_encrypted_pack(&bad_zero_ctx, &[b"alpha"]).err(),
            Some(Errno::EINVAL)
        );
    }
}
