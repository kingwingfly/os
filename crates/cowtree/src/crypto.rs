//! Client-side zero-knowledge symmetric cryptographic primitives for CowTree / CowFS (Wave E,
//! Option 2 authoritative outer graph envelopes, IND-CPA `COWP` v2 pack block encryption, and
//! encrypted `LineageKeyring`).
//!
//! Security & bundle-size invariants:
//! - Symmetric-only: uses ONLY `aes-gcm`, `pqc-common` (`HKDF-SHA-384` + `encode_fields`), `sha2`,
//!   `subtle`, `zeroize`, and `getrandom` — NEVER depends on `ml-kem` or `ml-dsa` so
//!   `client_kernel_bg.wasm` stays below the 25 MiB Cloudflare asset ceiling.
//! - Zero RNG calls at module initialization / global scope (`workerd` safe).
//! - All secret keys and decrypted plaintext scratch buffers are wrapped in `Zeroizing` /
//!   `ZeroizeOnDrop`.

use crate::key::{KIND_EXTENT_DATA, TreeKey};
use crate::node::{
    ExtentDataValue, InternalEntry, KEY_TAIL_MAX_BYTES, LeafEntry, Node, ROOT_FEATURE_ACCOUNTING,
    ROOT_FEATURE_RAW_BLOCK, RootObject,
};
use crate::store::{
    BlockLoc, CasDigest, KEY_EPOCH_INITIAL, KeyEpoch, LineageId, PACK_ENC_FRAMING_BYTES,
    PACK_ENC_ORDINAL_BYTES, PACK_ENC_SALT_BYTES, PACK_FLAG_COMPRESSED, PACK_FLAG_ENC_AES256GCM,
    PACK_KNOWN_FLAGS, VolumeEncryptionMode,
};
use crate::{COWFS_FORMAT_VERSION, EXTENT_MAX_BYTES, INLINE_MAX_BYTES, NODE_MAX_BYTES, sha384};
use abi::Errno;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, AeadInOut, Payload},
};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use vfs::Result;
use zeroize::{ZeroizeOnDrop, Zeroizing};

// ---------------------------------------------------------------------------
// Constants & Domain Separators
// ---------------------------------------------------------------------------

/// Magic prefix for Option 2 encrypted CowTree node & root envelopes (`COWE`),
/// unmistakably distinct from plaintext `Node` (`COWN`) and `RootObject` (`OSCOWFS2`).
pub const ENVELOPE_MAGIC: [u8; 4] = *b"COWE";
/// Wire version of Option 2 encrypted CowTree envelopes.
pub const ENVELOPE_VERSION: u8 = 2;
/// `EncryptedNodeEnvelope::kind` discriminant for a B+tree [`Node`].
pub const ENVELOPE_KIND_NODE: u8 = 1;
/// `EncryptedNodeEnvelope::kind` discriminant for a volume [`RootObject`].
pub const ENVELOPE_KIND_ROOT: u8 = 2;
/// Sentinel `node_level` stored in `EnvelopeKind::RootObject` outer headers (`0xFF`).
/// Concrete B+tree node levels are strictly restricted to `0..=254`.
pub const ENVELOPE_ROOT_NODE_LEVEL: u8 = 0xFF;
/// Sentinel `outer_edges[i].1` level for `RootObject` subvolume roots when no concrete tree level
/// is declared (server checks `kind >= 0`, matching plaintext `RootObject` verification).
pub const ENVELOPE_EDGE_LEVEL_ANY: u8 = 0xFF;
/// Random AES-256-GCM nonce length (96 bits).
pub const ENVELOPE_NONCE_BYTES: usize = 12;
/// AES-256-GCM authentication tag length (128 bits).
pub const ENVELOPE_TAG_BYTES: usize = 16;
/// Fixed byte overhead of the Option 2 outer header:
/// `magic[4] + version[1] + kind[1] + origin_lineage_id[16] + key_epoch[4] + node_level[1]
///  + outer_edges_count[2] + outer_blocks_count[2] + nonce[12] + enc_payload_len[4] = 47`.
pub const ENVELOPE_FIXED_HEADER_BYTES: usize = 47;
/// Encoded size of one `outer_edges` entry (`CasDigest[48] || child_level[1]`).
pub const ENVELOPE_EDGE_BYTES: usize = CasDigest::LEN + 1;
/// Maximum canonical byte length of a serialized encrypted envelope (matches `NODE_MAX_BYTES`).
pub const ENVELOPE_MAX_BYTES: usize = NODE_MAX_BYTES;

/// Minimum inner plaintext header for an encrypted `Node` (`level[1] + flags[1] + count[4]`).
const INNER_NODE_HEADER_BYTES: usize = 6;
/// Minimum inner plaintext size for one `InternalEntry` (`ino[8] + kind[1] + tail_len[2] + idx[2]`).
const INNER_INTERNAL_MIN_ENTRY_BYTES: usize = 13;
/// Minimum inner plaintext size for one outline `EXTENT_DATA` `LeafEntry`
/// (`ino[8] + kind[1] + tail_len[2] + val_len[4] + tag[1] + len[4] + idx[2] + block_offset[4]`).
const INNER_LEAF_OUTLINE_MIN_ENTRY_BYTES: usize = 26;
/// Encoded length of an indexed outline `EXTENT_DATA` value inside an encrypted leaf.
const INNER_OUTLINE_EXTENT_VALUE_BYTES: usize = 1 + 4 + 2 + 4;
/// Minimum inner plaintext header for an encrypted `RootObject`
/// (`format_version[4] + features[8] + uuid_len[2] + next_ino[8] + generation[8] + has_parent[1] + subvol_count[4]`).
const INNER_ROOT_MIN_HEADER_BYTES: usize = 35;
/// Minimum inner plaintext size for one subvolume entry (`name_len[2] + edge_idx[2] + level[1]`).
const INNER_ROOT_MIN_SUBVOL_BYTES: usize = 5;

/// Strict maximum number of unique `outer_edges` entries that can fit in a `NODE_MAX_BYTES`
/// encrypted `Node::Internal` envelope (`(16384 - 47 - 16 - 6) / (49 + 13) = 263`).
pub const ENVELOPE_MAX_NODE_EDGES: usize = (ENVELOPE_MAX_BYTES
    - ENVELOPE_FIXED_HEADER_BYTES
    - ENVELOPE_TAG_BYTES
    - INNER_NODE_HEADER_BYTES)
    / (ENVELOPE_EDGE_BYTES + INNER_INTERNAL_MIN_ENTRY_BYTES);
/// Strict maximum number of unique `outer_edges` entries that can fit in a `NODE_MAX_BYTES`
/// encrypted `RootObject` envelope (`(16384 - 47 - 16 - 35) / (49 + 5) = 301`).
pub const ENVELOPE_MAX_ROOT_EDGES: usize = (ENVELOPE_MAX_BYTES
    - ENVELOPE_FIXED_HEADER_BYTES
    - ENVELOPE_TAG_BYTES
    - INNER_ROOT_MIN_HEADER_BYTES)
    / (ENVELOPE_EDGE_BYTES + INNER_ROOT_MIN_SUBVOL_BYTES);
/// Strict maximum number of unique `outer_blocks` entries that can fit in a `NODE_MAX_BYTES`
/// encrypted `Node::Leaf` envelope (`(16384 - 47 - 16 - 6) / (48 + 26) = 220`).
pub const ENVELOPE_MAX_NODE_BLOCKS: usize = (ENVELOPE_MAX_BYTES
    - ENVELOPE_FIXED_HEADER_BYTES
    - ENVELOPE_TAG_BYTES
    - INNER_NODE_HEADER_BYTES)
    / (CasDigest::LEN + INNER_LEAF_OUTLINE_MIN_ENTRY_BYTES);

/// HKDF-SHA-384 salt for per-lineage/epoch node encryption keys (`k_node`).
pub const NODE_HKDF_SALT: &[u8] = b"os.cowfs.node-key.v2";
/// HKDF-SHA-384 info domain label for `k_node`.
pub const NODE_HKDF_INFO: &[u8] = b"os.cowfs.node-enc.v2";
/// AEAD AAD domain label for Option 2 encrypted node & root envelopes.
pub const NODE_AAD_DOMAIN: &[u8] = b"os.cowfs.node.v2";

/// HKDF-SHA-384 salt for per-pack data block encryption keys (`k_pack`).
pub const PACK_HKDF_SALT: &[u8] = b"os.cowfs.pack-key.v2";
/// HKDF-SHA-384 info domain label for `k_pack`.
pub const PACK_HKDF_INFO: &[u8] = b"os.cowfs.pack-enc.v2";
/// AEAD AAD domain label for IND-CPA `COWP` v2 pack blocks.
pub const PACK_BLOCK_AAD_DOMAIN: &[u8] = b"os.cowfs.block.v2";

/// Magic prefix for canonical binary encrypted [`LineageKeyring`] blobs (`COWK`).
pub const KEYRING_MAGIC: [u8; 4] = *b"COWK";
/// Wire version of canonical binary encrypted [`LineageKeyring`] blobs.
pub const KEYRING_VERSION: u8 = 2;
/// Fixed header size of a sealed [`LineageKeyring`] (`magic[4] + version[1] + nonce[12] + len[4]`).
pub const KEYRING_FIXED_HEADER_BYTES: usize = 4 + 1 + ENVELOPE_NONCE_BYTES + 4;
/// Plaintext byte size of one keyring entry (`lineage_id[16] + key_epoch[4] + dek[32]`).
pub const KEYRING_ENTRY_BYTES: usize = LineageId::LEN + 4 + VolumeDek::LEN;
/// Maximum number of `(LineageId, KeyEpoch) -> VolumeDek` entries accepted in a [`LineageKeyring`].
pub const KEYRING_MAX_ENTRIES: usize = 4096;
/// Maximum canonical byte length of a sealed [`LineageKeyring`] blob.
pub const KEYRING_MAX_BYTES: usize =
    KEYRING_FIXED_HEADER_BYTES + 4 + KEYRING_MAX_ENTRIES * KEYRING_ENTRY_BYTES + ENVELOPE_TAG_BYTES;
/// HKDF-SHA-384 salt for deriving the domain-separated `k_keyring` AEAD subkey.
pub const KEYRING_HKDF_SALT: &[u8] = b"os.cowfs.keyring-key.v2";
/// HKDF-SHA-384 info domain label for `k_keyring`.
pub const KEYRING_HKDF_INFO: &[u8] = b"os.cowfs.keyring-enc.v2";
/// AEAD AAD domain label for sealed [`LineageKeyring`] blobs.
pub const KEYRING_AAD_DOMAIN: &[u8] = b"os.cowfs.keyring.v2";

const EXTENT_TAG_INLINE: u8 = 0;
const EXTENT_TAG_OUTLINE: u8 = 1;

fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| Errno::EIO)
}

/// Generate a fresh non-zero 128-bit [`LineageId`] using the platform CSPRNG.
pub fn generate_lineage_id() -> Result<LineageId> {
    let mut bytes = [0u8; LineageId::LEN];
    for _ in 0..4 {
        fill_random(&mut bytes)?;
        let id = LineageId(bytes);
        if !id.is_zero() {
            return Ok(id);
        }
    }
    Err(Errno::EIO)
}

/// Generate a fresh random 256-bit `pack_salt` for an encrypted `COWP` v2 pack.
pub fn generate_pack_salt() -> Result<[u8; PACK_ENC_SALT_BYTES as usize]> {
    let mut salt = [0u8; PACK_ENC_SALT_BYTES as usize];
    fill_random(&mut salt)?;
    Ok(salt)
}

// ---------------------------------------------------------------------------
// VolumeDek
// ---------------------------------------------------------------------------

/// 256-bit per-`(LineageId, KeyEpoch)` volume Data Encryption Key, automatically zeroized on drop.
///
/// Equality comparison runs in constant time via `subtle::ConstantTimeEq`.
#[derive(Clone, ZeroizeOnDrop)]
pub struct VolumeDek(Zeroizing<[u8; 32]>);

impl VolumeDek {
    pub const LEN: usize = 32;

    /// Generate a fresh random 256-bit volume DEK using the platform CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; Self::LEN]);
        fill_random(raw.as_mut())?;
        Ok(Self(raw))
    }

    /// Construct from a 32-byte array, wrapping it immediately in `Zeroizing`.
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Construct from an already-`Zeroizing` 32-byte key buffer without extra copies.
    pub fn from_zeroizing(bytes: Zeroizing<[u8; Self::LEN]>) -> Self {
        Self(bytes)
    }

    /// Construct from a byte slice, rejecting any length other than 32 bytes with `Errno::EINVAL`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; Self::LEN] = bytes.try_into().map_err(|_| Errno::EINVAL)?;
        Ok(Self::from_bytes(arr))
    }

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl PartialEq for VolumeDek {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for VolumeDek {}

impl fmt::Debug for VolumeDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeDek(<redacted>)")
    }
}

// ---------------------------------------------------------------------------
// PackEncryptionCtx & IND-CPA COWP v2 Pack Block Encryption
// ---------------------------------------------------------------------------

/// Active write/read encryption context binding a volume's immutable `origin_lineage_id`,
/// `key_epoch >= 1`, and [`VolumeDek`].
#[derive(Clone, ZeroizeOnDrop)]
pub struct PackEncryptionCtx {
    #[zeroize(skip)]
    pub origin_lineage_id: LineageId,
    #[zeroize(skip)]
    pub key_epoch: KeyEpoch,
    pub dek: VolumeDek,
}

impl PackEncryptionCtx {
    /// Construct a validated encryption context, rejecting `LineageId::ZERO` or `key_epoch == 0`
    /// (`Errno::EINVAL`).
    pub fn new(origin_lineage_id: LineageId, key_epoch: KeyEpoch, dek: VolumeDek) -> Result<Self> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            origin_lineage_id,
            key_epoch,
            dek,
        })
    }

    /// Seal a B+tree [`Node`] under this context's `(origin_lineage_id, key_epoch, dek)`.
    pub fn seal_node(&self, node: &Node) -> Result<(CasDigest, Vec<u8>)> {
        EncryptedNodeEnvelope::seal_node(node, self.origin_lineage_id, self.key_epoch, &self.dek)
    }

    /// Seal a [`RootObject`] under this context's `(origin_lineage_id, key_epoch, dek)`.
    pub fn seal_root(&self, root: &RootObject) -> Result<(CasDigest, Vec<u8>)> {
        EncryptedRootEnvelope::seal_root(root, self.origin_lineage_id, self.key_epoch, &self.dek)
    }

    /// Seal a [`RootObject`] with explicit per-subvolume child tree levels under this context's
    /// `(origin_lineage_id, key_epoch, dek)`.
    pub fn seal_root_with_levels(
        &self,
        root: &RootObject,
        subvol_levels: &BTreeMap<String, u8>,
    ) -> Result<(CasDigest, Vec<u8>)> {
        EncryptedRootEnvelope::seal_root_with_levels(
            root,
            subvol_levels,
            self.origin_lineage_id,
            self.key_epoch,
            &self.dek,
        )
    }
}

impl fmt::Debug for PackEncryptionCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackEncryptionCtx")
            .field("origin_lineage_id", &self.origin_lineage_id)
            .field("key_epoch", &self.key_epoch)
            .field("dek", &"<redacted>")
            .finish()
    }
}

/// Derive the 256-bit per-pack AES-256-GCM key `k_pack`:
/// `HKDF-SHA-384(ikm = dek, salt = b"os.cowfs.pack-key.v2",
///               info = encode_fields(&[b"os.cowfs.pack-enc.v2", lineage, epoch_be, pack_salt]))[..32]`.
pub fn derive_pack_key(
    dek: &VolumeDek,
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
) -> Result<Zeroizing<[u8; 32]>> {
    if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    Ok(Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        dek.as_bytes(),
        PACK_HKDF_SALT,
        &[
            PACK_HKDF_INFO,
            origin_lineage_id.as_slice(),
            &key_epoch.to_be_bytes(),
            pack_salt.as_slice(),
        ],
    )))
}

/// Construct the unique deterministic 96-bit per-block nonce inside a salted pack:
/// `0u32.to_be_bytes() || block_ordinal.to_be_bytes()`.
pub fn pack_block_nonce(block_ordinal: u64) -> [u8; ENVELOPE_NONCE_BYTES] {
    let mut nonce = [0u8; ENVELOPE_NONCE_BYTES];
    nonce[4..12].copy_from_slice(&block_ordinal.to_be_bytes());
    nonce
}

/// Build the canonical AEAD additional authenticated data for an encrypted `COWP` v2 pack block.
pub fn pack_block_aad(
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
    block_ordinal: u64,
    flags: u16,
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        PACK_BLOCK_AAD_DOMAIN,
        origin_lineage_id.as_slice(),
        &key_epoch.to_be_bytes(),
        pack_salt.as_slice(),
        &block_ordinal.to_be_bytes(),
        &flags.to_be_bytes(),
    ])
}

/// Derive the per-pack AES-256-GCM cipher for `(ctx, pack_salt)` so pack builders can reuse
/// key expansion & GHASH tables across all blocks sharing a pack salt.
pub(crate) fn derive_pack_cipher(
    ctx: &PackEncryptionCtx,
    pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
) -> Result<Aes256Gcm> {
    let k_pack = derive_pack_key(&ctx.dek, ctx.origin_lineage_id, ctx.key_epoch, pack_salt)?;
    Ok(<Aes256Gcm as KeyInit>::new((&*k_pack).into()))
}

/// Encrypt one non-empty data block directly into `dst` using a pre-derived `cipher` for
/// `(ctx, pack_salt)`, avoiding intermediate ciphertext/stored-payload allocations and copies.
///
/// Returns `(ciphertext_digest, effective_flags)` and leaves `dst` unchanged on error.
pub(crate) fn seal_encrypted_pack_block_into(
    ctx: &PackEncryptionCtx,
    cipher: &Aes256Gcm,
    pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
    block_ordinal: u64,
    flags: u16,
    plaintext: &[u8],
    dst: &mut Vec<u8>,
) -> Result<(CasDigest, u16)> {
    if ctx.key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    if plaintext.is_empty() {
        return Err(Errno::EINVAL);
    }
    if plaintext.len() > EXTENT_MAX_BYTES as usize {
        return Err(Errno::EFBIG);
    }
    if flags & !PACK_KNOWN_FLAGS != 0 || flags & PACK_FLAG_COMPRESSED != 0 {
        return Err(Errno::EINVAL);
    }
    let effective_flags = flags | PACK_FLAG_ENC_AES256GCM;
    let nonce_bytes = pack_block_nonce(block_ordinal);
    let aad = pack_block_aad(
        ctx.origin_lineage_id,
        ctx.key_epoch,
        pack_salt,
        block_ordinal,
        effective_flags,
    );
    let nonce = Nonce::from(nonce_bytes);
    let stored_len = PACK_ENC_FRAMING_BYTES as usize + plaintext.len();
    let start = dst.len();
    dst.reserve(stored_len);
    dst.extend_from_slice(pack_salt);
    dst.extend_from_slice(&block_ordinal.to_be_bytes());
    let ct_start = dst.len();
    dst.extend_from_slice(plaintext);
    let tag = match cipher.encrypt_inout_detached(&nonce, &aad, (&mut dst[ct_start..]).into()) {
        Ok(tag) => tag,
        Err(_) => {
            dst.truncate(start);
            return Err(Errno::EIO);
        }
    };
    dst.extend_from_slice(tag.as_slice());
    debug_assert_eq!(dst.len() - start, stored_len);
    let digest = sha384(&dst[start..]);
    Ok((digest, effective_flags))
}

/// Encrypt one non-empty data block (`1 <= plaintext.len() <= EXTENT_MAX_BYTES`) into the
/// canonical IND-CPA `COWP` v2 stored payload `[pack_salt: 32B][block_ordinal: 8B][ct || tag_16B]`.
///
/// Callers MUST supply a fresh random 256-bit `pack_salt` per immutable pack and a strictly
/// unique `block_ordinal` per block within that pack (never reusing `(pack_salt, block_ordinal)`).
///
/// Returns `(ciphertext_digest, stored_payload, effective_flags)` where
/// `ciphertext_digest = SHA-384(stored_payload)` and `effective_flags = flags | PACK_FLAG_ENC_AES256GCM`.
/// The corresponding `COWP` v2 index entry MUST record `raw_len = 0` in the clear.
pub fn seal_encrypted_pack_block(
    ctx: &PackEncryptionCtx,
    pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
    block_ordinal: u64,
    flags: u16,
    plaintext: &[u8],
) -> Result<(CasDigest, Vec<u8>, u16)> {
    if ctx.key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    if plaintext.is_empty() {
        return Err(Errno::EINVAL);
    }
    if plaintext.len() > EXTENT_MAX_BYTES as usize {
        return Err(Errno::EFBIG);
    }
    if flags & !PACK_KNOWN_FLAGS != 0 || flags & PACK_FLAG_COMPRESSED != 0 {
        return Err(Errno::EINVAL);
    }
    let cipher = derive_pack_cipher(ctx, pack_salt)?;
    let mut stored = Vec::with_capacity(PACK_ENC_FRAMING_BYTES as usize + plaintext.len());
    let (digest, effective_flags) = seal_encrypted_pack_block_into(
        ctx,
        &cipher,
        pack_salt,
        block_ordinal,
        flags,
        plaintext,
        &mut stored,
    )?;
    Ok((digest, stored, effective_flags))
}

/// Decrypt and authenticate an encrypted `COWP` v2 stored block payload
/// `[pack_salt: 32B][block_ordinal: 8B][ciphertext || tag_16B]`.
///
/// Strictly enforces:
/// - `ctx.key_epoch >= 1`
/// - `flags == PACK_FLAG_ENC_AES256GCM` (no unknown bits, no reserved compression flag)
/// - `raw_len == 0` (rejects non-zero plaintext length leaked in the clear)
/// - stored payload length implies `1 <= plaintext.len() <= EXTENT_MAX_BYTES`
/// - embedded `block_ordinal == expected_ordinal`
/// - AES-256-GCM tag + canonical AAD bound to `(origin_lineage_id, key_epoch, pack_salt, block_ordinal, flags)`
pub fn open_encrypted_pack_block(
    ctx: &PackEncryptionCtx,
    expected_ordinal: u64,
    flags: u16,
    raw_len: u32,
    stored_payload: &[u8],
) -> Result<Vec<u8>> {
    if ctx.key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    if flags & !PACK_KNOWN_FLAGS != 0
        || flags & PACK_FLAG_COMPRESSED != 0
        || flags & PACK_FLAG_ENC_AES256GCM == 0
        || raw_len != 0
    {
        return Err(Errno::EIO);
    }
    let min_len = PACK_ENC_FRAMING_BYTES as usize + 1;
    let max_len = EXTENT_MAX_BYTES as usize + PACK_ENC_FRAMING_BYTES as usize;
    if stored_payload.len() < min_len || stored_payload.len() > max_len {
        return Err(Errno::EIO);
    }
    let salt_len = PACK_ENC_SALT_BYTES as usize;
    let ord_end = salt_len + PACK_ENC_ORDINAL_BYTES as usize;
    let pack_salt: [u8; PACK_ENC_SALT_BYTES as usize] = stored_payload[..salt_len]
        .try_into()
        .map_err(|_| Errno::EIO)?;
    let stored_ordinal = u64::from_be_bytes(
        stored_payload[salt_len..ord_end]
            .try_into()
            .map_err(|_| Errno::EIO)?,
    );
    if stored_ordinal != expected_ordinal {
        return Err(Errno::EIO);
    }
    let k_pack = derive_pack_key(&ctx.dek, ctx.origin_lineage_id, ctx.key_epoch, &pack_salt)?;
    let nonce_bytes = pack_block_nonce(stored_ordinal);
    let aad = pack_block_aad(
        ctx.origin_lineage_id,
        ctx.key_epoch,
        &pack_salt,
        stored_ordinal,
        flags,
    );
    let cipher = <Aes256Gcm as KeyInit>::new((&*k_pack).into());
    let nonce = Nonce::from(nonce_bytes);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &stored_payload[ord_end..],
                aad: &aad,
            },
        )
        .map_err(|_| Errno::EIO)?;
    if pt.is_empty() || pt.len() > EXTENT_MAX_BYTES as usize {
        return Err(Errno::EIO);
    }
    Ok(pt)
}

/// Verify `SHA-384(stored_payload) == expected_digest` FIRST, then decrypt via
/// [`open_encrypted_pack_block`].
///
/// When `expected_ordinal` is `Some(ord)`, requires `stored_ordinal == ord`.
/// When `expected_ordinal` is `None` (e.g. direct HTTP Range GET by `BlockLoc`), uses the
/// SHA-384-authenticated and AEAD-AAD-bound ordinal embedded in bytes `[32..40]`.
pub fn open_encrypted_pack_block_verified(
    ctx: &PackEncryptionCtx,
    expected_digest: &CasDigest,
    expected_ordinal: Option<u64>,
    flags: u16,
    raw_len: u32,
    stored_payload: &[u8],
) -> Result<Vec<u8>> {
    let min_len = PACK_ENC_FRAMING_BYTES as usize + 1;
    let max_len = EXTENT_MAX_BYTES as usize + PACK_ENC_FRAMING_BYTES as usize;
    if stored_payload.len() < min_len || stored_payload.len() > max_len {
        return Err(Errno::EIO);
    }
    if &sha384(stored_payload) != expected_digest {
        return Err(Errno::EIO);
    }
    let salt_len = PACK_ENC_SALT_BYTES as usize;
    let ord_end = salt_len + PACK_ENC_ORDINAL_BYTES as usize;
    let ord = match expected_ordinal {
        Some(o) => o,
        None => u64::from_be_bytes(
            stored_payload[salt_len..ord_end]
                .try_into()
                .map_err(|_| Errno::EIO)?,
        ),
    };
    open_encrypted_pack_block(ctx, ord, flags, raw_len, stored_payload)
}

/// Verify `SHA-384(stored_payload) == expected_digest` ONCE, then decrypt an encrypted `COWP` v2
/// block against `keyring` (supporting active epoch, historical rotated epochs, and forked
/// ancestor lineages).
///
/// Tries `preferred` `(LineageId, KeyEpoch)` first as an O(1) fast path, then scans remaining
/// entries matching `known_epoch` (when `Some`) in reverse `(lineage, epoch)` order.
/// Returns `Errno::EACCES` if no candidate key exists in `keyring`, or `Errno::EIO` on digest,
/// metadata, ordinal, or AEAD failure.
#[allow(clippy::too_many_arguments)]
pub fn open_encrypted_pack_block_with_keyring(
    keyring: &LineageKeyring,
    preferred: Option<(LineageId, KeyEpoch)>,
    known_epoch: Option<KeyEpoch>,
    expected_digest: &CasDigest,
    expected_ordinal: Option<u64>,
    flags: u16,
    raw_len: u32,
    stored_payload: &[u8],
) -> Result<Vec<u8>> {
    if flags & !PACK_KNOWN_FLAGS != 0
        || flags & PACK_FLAG_COMPRESSED != 0
        || flags & PACK_FLAG_ENC_AES256GCM == 0
        || raw_len != 0
    {
        return Err(Errno::EIO);
    }
    let min_len = PACK_ENC_FRAMING_BYTES as usize + 1;
    let max_len = EXTENT_MAX_BYTES as usize + PACK_ENC_FRAMING_BYTES as usize;
    if stored_payload.len() < min_len || stored_payload.len() > max_len {
        return Err(Errno::EIO);
    }
    if &sha384(stored_payload) != expected_digest {
        return Err(Errno::EIO);
    }
    let salt_len = PACK_ENC_SALT_BYTES as usize;
    let ord_end = salt_len + PACK_ENC_ORDINAL_BYTES as usize;
    let pack_salt: [u8; PACK_ENC_SALT_BYTES as usize] = stored_payload[..salt_len]
        .try_into()
        .map_err(|_| Errno::EIO)?;
    let stored_ordinal = u64::from_be_bytes(
        stored_payload[salt_len..ord_end]
            .try_into()
            .map_err(|_| Errno::EIO)?,
    );
    if let Some(exp) = expected_ordinal
        && stored_ordinal != exp
    {
        return Err(Errno::EIO);
    }
    let nonce = Nonce::from(pack_block_nonce(stored_ordinal));
    let ct = &stored_payload[ord_end..];
    let try_one = |lineage: LineageId, epoch: KeyEpoch, dek: &VolumeDek| -> Option<Vec<u8>> {
        let aad = pack_block_aad(lineage, epoch, &pack_salt, stored_ordinal, flags);
        if let Some(cached) = keyring.get_cached_pack_cipher(lineage, epoch, &pack_salt) {
            let pt = cached
                .decrypt(&nonce, Payload { msg: ct, aad: &aad })
                .ok()?;
            if pt.is_empty() || pt.len() > EXTENT_MAX_BYTES as usize {
                return None;
            }
            return Some(pt);
        }
        let k_pack = derive_pack_key(dek, lineage, epoch, &pack_salt).ok()?;
        let cipher = <Aes256Gcm as KeyInit>::new((&*k_pack).into());
        let pt = cipher
            .decrypt(&nonce, Payload { msg: ct, aad: &aad })
            .ok()?;
        if pt.is_empty() || pt.len() > EXTENT_MAX_BYTES as usize {
            return None;
        }
        keyring.cache_pack_cipher(lineage, epoch, pack_salt, Arc::new(cipher));
        Some(pt)
    };

    let mut tried = false;
    if let Some((pref_lin, pref_ep)) = preferred
        && known_epoch.is_none_or(|ke| ke == pref_ep)
        && let Some(dek) = keyring.get(&pref_lin, pref_ep)
    {
        tried = true;
        if let Some(pt) = try_one(pref_lin, pref_ep, dek) {
            return Ok(pt);
        }
    }
    for (&(lin, ep), dek) in keyring.entries.iter().rev() {
        if preferred == Some((lin, ep)) || known_epoch.is_some_and(|ke| ke != ep) {
            continue;
        }
        tried = true;
        if let Some(pt) = try_one(lin, ep, dek) {
            return Ok(pt);
        }
    }
    if !tried {
        Err(Errno::EACCES)
    } else {
        Err(Errno::EIO)
    }
}

/// Decrypt a stored `COWP` v2 pack block strictly under the caller-declared `(expected_lineage,
/// expected_epoch)` pair — NEVER falling back to another lineage at the same epoch in `keyring`.
#[allow(clippy::too_many_arguments)]
pub fn open_encrypted_pack_block_exact(
    keyring: &LineageKeyring,
    expected_lineage: LineageId,
    expected_epoch: KeyEpoch,
    expected_digest: &CasDigest,
    expected_ordinal: Option<u64>,
    flags: u16,
    raw_len: u32,
    stored_payload: &[u8],
) -> Result<Vec<u8>> {
    if flags & !PACK_KNOWN_FLAGS != 0
        || flags & PACK_FLAG_COMPRESSED != 0
        || flags & PACK_FLAG_ENC_AES256GCM == 0
        || raw_len != 0
    {
        return Err(Errno::EIO);
    }
    let min_len = PACK_ENC_FRAMING_BYTES as usize + 1;
    let max_len = EXTENT_MAX_BYTES as usize + PACK_ENC_FRAMING_BYTES as usize;
    if stored_payload.len() < min_len || stored_payload.len() > max_len {
        return Err(Errno::EIO);
    }
    if &sha384(stored_payload) != expected_digest {
        return Err(Errno::EIO);
    }
    let salt_len = PACK_ENC_SALT_BYTES as usize;
    let ord_end = salt_len + PACK_ENC_ORDINAL_BYTES as usize;
    let pack_salt: [u8; PACK_ENC_SALT_BYTES as usize] = stored_payload[..salt_len]
        .try_into()
        .map_err(|_| Errno::EIO)?;
    let stored_ordinal = u64::from_be_bytes(
        stored_payload[salt_len..ord_end]
            .try_into()
            .map_err(|_| Errno::EIO)?,
    );
    if let Some(exp) = expected_ordinal
        && stored_ordinal != exp
    {
        return Err(Errno::EIO);
    }
    let cipher = keyring.pack_cipher_or_init(expected_lineage, expected_epoch, &pack_salt)?;
    let aad = pack_block_aad(
        expected_lineage,
        expected_epoch,
        &pack_salt,
        stored_ordinal,
        flags,
    );
    let nonce = Nonce::from(pack_block_nonce(stored_ordinal));
    let ct = &stored_payload[ord_end..];
    let pt = cipher
        .decrypt(&nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| Errno::EIO)?;
    if pt.is_empty() || pt.len() > EXTENT_MAX_BYTES as usize {
        return Err(Errno::EIO);
    }
    Ok(pt)
}

/// Shared symmetric Option 2 encryption hook for `CowTree` and `CowFs` mounts.
///
/// Wraps `Option<Arc<LineageKeyring>>`, an active `(LineageId, KeyEpoch)` write/fast-path-read
/// epoch, and explicit [`VolumeEncryptionMode`]. Fails closed against plaintext downgrade whenever
/// `mode == VolumeEncryptionMode::Encrypted`.
#[derive(Clone, Debug)]
pub struct VolumeCryptoContext {
    pub mode: VolumeEncryptionMode,
    /// Active `(origin_lineage_id, key_epoch)` used when sealing newly written nodes, roots,
    /// and `COWP` v2 packs (`None` strictly for `PublicUnencrypted` or key-agnostic RO mounts).
    pub active_write: Option<(LineageId, KeyEpoch)>,
    /// Shared read/write keyring covering active epoch, historical rotated epochs, and forked
    /// ancestor lineages (`None` strictly for `PublicUnencrypted`).
    pub keyring: Option<Arc<LineageKeyring>>,
}

impl VolumeCryptoContext {
    /// Explicit opt-in unencrypted context (immutable signed `cowfs:sr` sysroots / public OCI).
    pub const fn public_unencrypted() -> Self {
        Self {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            active_write: None,
            keyring: None,
        }
    }

    /// Locked encrypted context (`mode == Encrypted`, no keyring/DEKs). Callers MUST fail closed
    /// with `Errno::EACCES` before consulting any cached plaintext node, data block, or overlay.
    pub const fn locked_encrypted() -> Self {
        Self {
            mode: VolumeEncryptionMode::Encrypted,
            active_write: None,
            keyring: None,
        }
    }

    /// Encrypted read-write context validating `origin_lineage_id != 0`, `key_epoch >= 1`, and
    /// that `keyring` holds the active write DEK.
    pub fn encrypted_rw(
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        keyring: Arc<LineageKeyring>,
    ) -> Result<Self> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        if !keyring.contains(&origin_lineage_id, key_epoch) {
            return Err(Errno::EACCES);
        }
        Ok(Self {
            mode: VolumeEncryptionMode::Encrypted,
            active_write: Some((origin_lineage_id, key_epoch)),
            keyring: Some(keyring),
        })
    }

    /// Encrypted read-only context able to decrypt any `(lineage, epoch)` present in `keyring`.
    /// Rejects all write sealing with `Errno::EACCES`.
    pub fn encrypted_ro(keyring: Arc<LineageKeyring>) -> Self {
        Self {
            mode: VolumeEncryptionMode::Encrypted,
            active_write: None,
            keyring: Some(keyring),
        }
    }

    /// Encrypted read-only context with a preferred `(origin_lineage_id, key_epoch)` fast-path
    /// hint for block decryption.
    pub fn encrypted_ro_with_hint(
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        keyring: Arc<LineageKeyring>,
    ) -> Result<Self> {
        Self::encrypted_rw(origin_lineage_id, key_epoch, keyring)
    }

    pub const fn is_encrypted(&self) -> bool {
        self.mode.is_encrypted()
    }

    /// Returns `true` when this context represents a locked encrypted mount (`mode == Encrypted`
    /// with `keyring == None`).
    pub const fn is_locked(&self) -> bool {
        self.mode.is_encrypted() && self.keyring.is_none()
    }

    /// Return the active [`PackEncryptionCtx`] for sealing new nodes/roots/packs, or `Ok(None)`
    /// for `PublicUnencrypted`. Fails closed with `Errno::EACCES` if `Encrypted` lacks a key.
    pub fn active_pack_ctx(&self) -> Result<Option<PackEncryptionCtx>> {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => Ok(None),
            VolumeEncryptionMode::Encrypted => {
                let (lineage, epoch) = self.active_write.ok_or(Errno::EACCES)?;
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                let ctx = kr.pack_encryption_ctx(lineage, epoch).ok_or(Errno::EACCES)?;
                Ok(Some(ctx))
            }
        }
    }

    /// Encode a B+tree [`Node`] according to `self.mode`.
    pub fn encode_node(&self, node: &Node) -> Result<(CasDigest, Vec<u8>)> {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => node.encode(),
            VolumeEncryptionMode::Encrypted => {
                let (lineage, epoch) = self.active_write.ok_or(Errno::EACCES)?;
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                let cipher = kr.node_cipher(lineage, epoch)?;
                EncryptedNodeEnvelope::seal_node_with_cipher(node, lineage, epoch, &cipher)
            }
        }
    }

    /// Verify and decode a B+tree [`Node`], strictly failing closed against plaintext/encrypted
    /// mode mismatch.
    pub fn decode_node(&self, expected: &CasDigest, bytes: &[u8]) -> Result<Node> {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => Node::decode_verified(expected, bytes),
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EIO);
                }
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                let (node, _) = EncryptedNodeEnvelope::open_node_with_keyring(expected, bytes, kr)?;
                Ok(node)
            }
        }
    }

    /// Encode a volume [`RootObject`] according to `self.mode`.
    pub fn encode_root(&self, root: &RootObject) -> Result<(CasDigest, Vec<u8>)> {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => root.encode(),
            VolumeEncryptionMode::Encrypted => {
                let (lineage, epoch) = self.active_write.ok_or(Errno::EACCES)?;
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                let cipher = kr.node_cipher(lineage, epoch)?;
                EncryptedRootEnvelope::seal_root_with_cipher(root, None, lineage, epoch, &cipher)
            }
        }
    }

    /// Encode a volume [`RootObject`] declaring exact per-subvolume child tree levels (`0..=254`).
    pub fn encode_root_with_levels(
        &self,
        root: &RootObject,
        subvol_levels: &BTreeMap<String, u8>,
    ) -> Result<(CasDigest, Vec<u8>)> {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => root.encode(),
            VolumeEncryptionMode::Encrypted => {
                let (lineage, epoch) = self.active_write.ok_or(Errno::EACCES)?;
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                let cipher = kr.node_cipher(lineage, epoch)?;
                EncryptedRootEnvelope::seal_root_with_cipher(
                    root,
                    Some(subvol_levels),
                    lineage,
                    epoch,
                    &cipher,
                )
            }
        }
    }

    /// Verify and decode a volume [`RootObject`], strictly failing closed against
    /// plaintext/encrypted mode mismatch.
    pub fn decode_root(&self, expected: &CasDigest, bytes: &[u8]) -> Result<RootObject> {
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => RootObject::decode_verified(expected, bytes),
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EIO);
                }
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                let (root, _) = EncryptedRootEnvelope::open_root_with_keyring(expected, bytes, kr)?;
                Ok(root)
            }
        }
    }

    /// Verify `SHA-384` and optionally decrypt a stored `COWP` v2 block payload fetched via `loc`.
    /// Fails closed on plaintext blocks when `self.mode == Encrypted`, and on encrypted blocks
    /// when `self.mode == PublicUnencrypted`.
    pub fn open_block(
        &self,
        expected_digest: &CasDigest,
        loc: &BlockLoc,
        stored_payload: &[u8],
        known_epoch: Option<KeyEpoch>,
    ) -> Result<Vec<u8>> {
        loc.validate()?;
        if stored_payload.len() != loc.len as usize {
            return Err(Errno::EIO);
        }
        match self.mode {
            VolumeEncryptionMode::PublicUnencrypted => {
                if loc.flags & PACK_FLAG_ENC_AES256GCM != 0 {
                    return Err(Errno::EIO);
                }
                if &sha384(stored_payload) != expected_digest {
                    return Err(Errno::EIO);
                }
                Ok(stored_payload.to_vec())
            }
            VolumeEncryptionMode::Encrypted => {
                if loc.flags & PACK_FLAG_ENC_AES256GCM == 0 || loc.raw_len != 0 {
                    return Err(Errno::EIO);
                }
                let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
                open_encrypted_pack_block_with_keyring(
                    kr,
                    self.active_write,
                    known_epoch,
                    expected_digest,
                    None,
                    loc.flags,
                    loc.raw_len,
                    stored_payload,
                )
            }
        }
    }

    /// Verify `SHA-384` and decrypt a stored encrypted `COWP` v2 block payload strictly under the
    /// pack trailer's declared `(expected_lineage, expected_epoch)` — never accepting ciphertext
    /// authenticated under a different same-epoch lineage in the keyring.
    pub fn open_block_for_lineage_epoch(
        &self,
        expected_digest: &CasDigest,
        loc: &BlockLoc,
        stored_payload: &[u8],
        expected_lineage: LineageId,
        expected_epoch: KeyEpoch,
        expected_ordinal: Option<u64>,
    ) -> Result<Vec<u8>> {
        loc.validate()?;
        if stored_payload.len() != loc.len as usize {
            return Err(Errno::EIO);
        }
        if !self.mode.is_encrypted() {
            return Err(Errno::EIO);
        }
        if loc.flags & PACK_FLAG_ENC_AES256GCM == 0 || loc.raw_len != 0 {
            return Err(Errno::EIO);
        }
        let kr = self.keyring.as_deref().ok_or(Errno::EACCES)?;
        open_encrypted_pack_block_exact(
            kr,
            expected_lineage,
            expected_epoch,
            expected_digest,
            expected_ordinal,
            loc.flags,
            loc.raw_len,
            stored_payload,
        )
    }
}

/// Conservative fixed outer-envelope byte overhead used by `CowTree` node splitting when
/// `VolumeCryptoContext::is_encrypted()` is `true` (`47 + 16 + 6 = 69`).
pub const ENVELOPE_NODE_SPLIT_HEADER_BYTES: usize =
    ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES + INNER_NODE_HEADER_BYTES;
/// Worst-case per-entry byte delta for an outline `LeafEntry` inside a `COWE` v2 envelope (`+2B`).
pub const ENVELOPE_LEAF_ENTRY_MAX_DELTA: usize = 2;
/// Worst-case per-entry byte delta for an `InternalEntry` inside a `COWE` v2 envelope (`+3B`).
pub const ENVELOPE_INTERNAL_ENTRY_MAX_DELTA: usize = 3;

// ---------------------------------------------------------------------------
// LineageKeyring
// ---------------------------------------------------------------------------

const PACK_CIPHER_CACHE_MAX: usize = 4;

type PackCipherCacheKey = (LineageId, KeyEpoch, [u8; PACK_ENC_SALT_BYTES as usize]);

/// In-memory map of `(LineageId, KeyEpoch) -> VolumeDek` supporting historical rotated epochs
/// AND forked parent lineages. Zeroizes every stored DEK and cached cipher automatically on drop.
#[derive(Default)]
pub struct LineageKeyring {
    entries: BTreeMap<(LineageId, KeyEpoch), VolumeDek>,
    /// Per-`(LineageId, KeyEpoch)` cached `Aes256Gcm` node ciphers (zeroized on drop via `aes-gcm`
    /// `zeroize` feature) so node/root seal/open avoids repeated HKDF + key schedule expansion.
    node_ciphers: Mutex<BTreeMap<(LineageId, KeyEpoch), Arc<Aes256Gcm>>>,
    /// Small MRU cache of derived per-pack `Aes256Gcm` ciphers for reads (wiped on remove/drop).
    pack_ciphers: Mutex<Vec<(PackCipherCacheKey, Arc<Aes256Gcm>)>>,
}

impl Clone for LineageKeyring {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            node_ciphers: Mutex::new(BTreeMap::new()),
            pack_ciphers: Mutex::new(Vec::new()),
        }
    }
}

impl PartialEq for LineageKeyring {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for LineageKeyring {}

impl Drop for LineageKeyring {
    fn drop(&mut self) {
        self.entries.clear();
        if let Ok(mut nc) = self.node_ciphers.lock() {
            nc.clear();
        }
        if let Ok(mut pc) = self.pack_ciphers.lock() {
            pc.clear();
        }
    }
}

impl ZeroizeOnDrop for LineageKeyring {}

impl fmt::Debug for LineageKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<(LineageId, KeyEpoch)> = self.entries.keys().copied().collect();
        f.debug_struct("LineageKeyring")
            .field("len", &self.entries.len())
            .field("keys", &keys)
            .finish()
    }
}

/// Derive the domain-separated 256-bit `k_keyring` AES-256-GCM subkey for sealing/opening a
/// [`LineageKeyring`].
pub fn derive_keyring_key(
    wrapping_dek: &VolumeDek,
    wrapping_lineage: LineageId,
    wrapping_epoch: KeyEpoch,
) -> Result<Zeroizing<[u8; 32]>> {
    if wrapping_lineage.is_zero() || wrapping_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    Ok(Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        wrapping_dek.as_bytes(),
        KEYRING_HKDF_SALT,
        &[
            KEYRING_HKDF_INFO,
            wrapping_lineage.as_slice(),
            &wrapping_epoch.to_be_bytes(),
        ],
    )))
}

/// Canonical AEAD AAD for a sealed [`LineageKeyring`]:
/// `encode_fields(&[b"os.cowfs.keyring.v2", &wrapping_lineage, &wrapping_epoch.to_be_bytes()])`.
pub fn keyring_aad(wrapping_lineage: LineageId, wrapping_epoch: KeyEpoch) -> Vec<u8> {
    pqc_common::encode_fields(&[
        KEYRING_AAD_DOMAIN,
        wrapping_lineage.as_slice(),
        &wrapping_epoch.to_be_bytes(),
    ])
}

impl LineageKeyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn invalidate_cached_ciphers(&self, lineage: LineageId, epoch: KeyEpoch) {
        if let Ok(mut nc) = self.node_ciphers.lock() {
            nc.remove(&(lineage, epoch));
        }
        if let Ok(mut pc) = self.pack_ciphers.lock() {
            pc.retain(|((l, e, _), _)| !(*l == lineage && *e == epoch));
        }
    }

    pub(crate) fn node_cipher(
        &self,
        lineage: LineageId,
        epoch: KeyEpoch,
    ) -> Result<Arc<Aes256Gcm>> {
        let dek = self.get(&lineage, epoch).ok_or(Errno::EACCES)?;
        if let Ok(nc) = self.node_ciphers.lock()
            && let Some(cipher) = nc.get(&(lineage, epoch))
        {
            return Ok(Arc::clone(cipher));
        }
        let k_node = derive_node_key(dek, lineage, epoch)?;
        let cipher = Arc::new(<Aes256Gcm as KeyInit>::new((&*k_node).into()));
        if let Ok(mut nc) = self.node_ciphers.lock() {
            nc.insert((lineage, epoch), Arc::clone(&cipher));
        }
        Ok(cipher)
    }

    fn get_cached_pack_cipher(
        &self,
        lineage: LineageId,
        epoch: KeyEpoch,
        pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
    ) -> Option<Arc<Aes256Gcm>> {
        let mut pc = self.pack_ciphers.lock().ok()?;
        let pos = pc
            .iter()
            .position(|((l, e, s), _)| *l == lineage && *e == epoch && s == pack_salt)?;
        let entry = pc.remove(pos);
        let cipher = Arc::clone(&entry.1);
        pc.push(entry);
        Some(cipher)
    }

    fn cache_pack_cipher(
        &self,
        lineage: LineageId,
        epoch: KeyEpoch,
        pack_salt: [u8; PACK_ENC_SALT_BYTES as usize],
        cipher: Arc<Aes256Gcm>,
    ) {
        if let Ok(mut pc) = self.pack_ciphers.lock() {
            if let Some(pos) = pc
                .iter()
                .position(|((l, e, s), _)| *l == lineage && *e == epoch && s == &pack_salt)
            {
                pc.remove(pos);
            } else if pc.len() >= PACK_CIPHER_CACHE_MAX {
                pc.remove(0);
            }
            pc.push(((lineage, epoch, pack_salt), cipher));
        }
    }

    fn pack_cipher_or_init(
        &self,
        lineage: LineageId,
        epoch: KeyEpoch,
        pack_salt: &[u8; PACK_ENC_SALT_BYTES as usize],
    ) -> Result<Arc<Aes256Gcm>> {
        let dek = self.get(&lineage, epoch).ok_or(Errno::EACCES)?;
        if let Some(cached) = self.get_cached_pack_cipher(lineage, epoch, pack_salt) {
            return Ok(cached);
        }
        let k_pack = derive_pack_key(dek, lineage, epoch, pack_salt)?;
        let cipher = Arc::new(<Aes256Gcm as KeyInit>::new((&*k_pack).into()));
        self.cache_pack_cipher(lineage, epoch, *pack_salt, Arc::clone(&cipher));
        Ok(cipher)
    }

    /// Insert or replace a DEK for `(lineage, epoch)`. Rejects `LineageId::ZERO` or `epoch == 0`
    /// with `Errno::EINVAL` and growth beyond [`KEYRING_MAX_ENTRIES`] with `Errno::ENOSPC`.
    pub fn insert(
        &mut self,
        lineage: LineageId,
        epoch: KeyEpoch,
        dek: VolumeDek,
    ) -> Result<Option<VolumeDek>> {
        if lineage.is_zero() || epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let key = (lineage, epoch);
        if !self.entries.contains_key(&key) && self.entries.len() >= KEYRING_MAX_ENTRIES {
            return Err(Errno::ENOSPC);
        }
        self.invalidate_cached_ciphers(lineage, epoch);
        Ok(self.entries.insert(key, dek))
    }

    /// Look up the DEK for `(lineage, epoch)`.
    pub fn get(&self, lineage: &LineageId, epoch: KeyEpoch) -> Option<&VolumeDek> {
        if lineage.is_zero() || epoch < KEY_EPOCH_INITIAL {
            return None;
        }
        self.entries.get(&(*lineage, epoch))
    }

    pub fn contains(&self, lineage: &LineageId, epoch: KeyEpoch) -> bool {
        self.get(lineage, epoch).is_some()
    }

    pub fn remove(&mut self, lineage: &LineageId, epoch: KeyEpoch) -> Option<VolumeDek> {
        self.invalidate_cached_ciphers(*lineage, epoch);
        self.entries.remove(&(*lineage, epoch))
    }

    /// Return the highest registered `(KeyEpoch, &VolumeDek)` for `lineage`, if any.
    pub fn latest_epoch(&self, lineage: &LineageId) -> Option<(KeyEpoch, &VolumeDek)> {
        self.entries
            .range((*lineage, KEY_EPOCH_INITIAL)..=(*lineage, KeyEpoch::MAX))
            .next_back()
            .map(|((_, epoch), dek)| (*epoch, dek))
    }

    /// Iterate over registered `(LineageId, KeyEpoch)` identifiers in canonical ascending order
    /// without exposing secret DEK material.
    pub fn iter_keys(&self) -> impl Iterator<Item = (LineageId, KeyEpoch)> + '_ {
        self.entries.keys().copied()
    }

    /// Build a [`PackEncryptionCtx`] for `(lineage, epoch)` if present in this keyring.
    pub fn pack_encryption_ctx(
        &self,
        lineage: LineageId,
        epoch: KeyEpoch,
    ) -> Option<PackEncryptionCtx> {
        let dek = self.get(&lineage, epoch)?.clone();
        PackEncryptionCtx::new(lineage, epoch, dek).ok()
    }

    /// Atomically merge all entries from `other` into `self`.
    ///
    /// Rejects conflicting DEK values for an already-present `(LineageId, KeyEpoch)` in constant
    /// time (`Errno::EINVAL`) and rejects exceeding [`KEYRING_MAX_ENTRIES`] (`Errno::ENOSPC`)
    /// without partially mutating `self`.
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        let mut additions = 0usize;
        for (key, other_dek) in &other.entries {
            if let Some(existing) = self.entries.get(key) {
                if existing != other_dek {
                    return Err(Errno::EINVAL);
                }
            } else {
                additions += 1;
            }
        }
        if self.entries.len() + additions > KEYRING_MAX_ENTRIES {
            return Err(Errno::ENOSPC);
        }
        for (key, other_dek) in &other.entries {
            self.entries
                .entry(*key)
                .or_insert_with(|| other_dek.clone());
        }
        Ok(())
    }

    /// Serialize and encrypt this keyring into canonical binary `COWK` v2 format using
    /// `AES-256-GCM` with a fresh random 12-byte nonce, domain-separated `k_keyring`, and
    /// `AAD = encode_fields(&[b"os.cowfs.keyring.v2", &wrapping_lineage, &wrapping_epoch.to_be_bytes()])`.
    pub fn seal_keyring(
        &self,
        wrapping_lineage: LineageId,
        wrapping_epoch: KeyEpoch,
        wrapping_dek: &VolumeDek,
    ) -> Result<Vec<u8>> {
        if wrapping_lineage.is_zero() || wrapping_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        if self.entries.len() > KEYRING_MAX_ENTRIES {
            return Err(Errno::E2BIG);
        }
        let mut pt = Zeroizing::new(Vec::with_capacity(
            4 + self.entries.len() * KEYRING_ENTRY_BYTES,
        ));
        let count = u32::try_from(self.entries.len()).map_err(|_| Errno::E2BIG)?;
        pt.extend_from_slice(&count.to_be_bytes());
        for ((lineage, epoch), dek) in &self.entries {
            if lineage.is_zero() || *epoch < KEY_EPOCH_INITIAL {
                return Err(Errno::EINVAL);
            }
            pt.extend_from_slice(lineage.as_slice());
            pt.extend_from_slice(&epoch.to_be_bytes());
            pt.extend_from_slice(dek.as_slice());
        }
        let k_keyring = derive_keyring_key(wrapping_dek, wrapping_lineage, wrapping_epoch)?;
        let aad = keyring_aad(wrapping_lineage, wrapping_epoch);
        let mut nonce = [0u8; ENVELOPE_NONCE_BYTES];
        fill_random(&mut nonce)?;
        let cipher = <Aes256Gcm as KeyInit>::new((&*k_keyring).into());
        let gcm_nonce = Nonce::from(nonce);
        let enc_payload = cipher
            .encrypt(
                &gcm_nonce,
                Payload {
                    msg: pt.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| Errno::EIO)?;
        drop(pt);

        let enc_len = u32::try_from(enc_payload.len()).map_err(|_| Errno::E2BIG)?;
        let mut out = Vec::with_capacity(KEYRING_FIXED_HEADER_BYTES + enc_payload.len());
        out.extend_from_slice(&KEYRING_MAGIC);
        out.push(KEYRING_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&enc_len.to_be_bytes());
        out.extend_from_slice(&enc_payload);
        Ok(out)
    }

    /// Decrypt and strictly validate a canonical binary `COWK` v2 [`LineageKeyring`].
    pub fn open_keyring(
        bytes: &[u8],
        wrapping_lineage: LineageId,
        wrapping_epoch: KeyEpoch,
        wrapping_dek: &VolumeDek,
    ) -> Result<Self> {
        if wrapping_lineage.is_zero() || wrapping_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        if bytes.len() < KEYRING_FIXED_HEADER_BYTES + 4 + ENVELOPE_TAG_BYTES
            || bytes.len() > KEYRING_MAX_BYTES
        {
            return Err(Errno::EIO);
        }
        if bytes[0..4] != KEYRING_MAGIC {
            return Err(Errno::EIO);
        }
        if bytes[4] != KEYRING_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let nonce: [u8; ENVELOPE_NONCE_BYTES] = bytes[5..17].try_into().map_err(|_| Errno::EIO)?;
        let enc_len = u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]) as usize;
        if KEYRING_FIXED_HEADER_BYTES.checked_add(enc_len) != Some(bytes.len()) {
            return Err(Errno::EIO);
        }

        let k_keyring = derive_keyring_key(wrapping_dek, wrapping_lineage, wrapping_epoch)?;
        let aad = keyring_aad(wrapping_lineage, wrapping_epoch);
        let cipher = <Aes256Gcm as KeyInit>::new((&*k_keyring).into());
        let gcm_nonce = Nonce::from(nonce);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &gcm_nonce,
                    Payload {
                        msg: &bytes[KEYRING_FIXED_HEADER_BYTES..],
                        aad: &aad,
                    },
                )
                .map_err(|_| Errno::EIO)?,
        );
        if pt.len() < 4 {
            return Err(Errno::EIO);
        }
        let count = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]) as usize;
        if count > KEYRING_MAX_ENTRIES {
            return Err(Errno::EIO);
        }
        let expected_pt_len = 4usize
            .checked_add(count.checked_mul(KEYRING_ENTRY_BYTES).ok_or(Errno::EIO)?)
            .ok_or(Errno::EIO)?;
        if pt.len() != expected_pt_len {
            return Err(Errno::EIO);
        }

        let mut entries = BTreeMap::new();
        let mut cursor = 4usize;
        let mut prev: Option<(LineageId, KeyEpoch)> = None;
        for _ in 0..count {
            let lineage =
                LineageId::from_slice(&pt[cursor..cursor + LineageId::LEN]).map_err(|_| Errno::EIO)?;
            cursor += LineageId::LEN;
            if lineage.is_zero() {
                return Err(Errno::EIO);
            }
            let epoch = u32::from_be_bytes(
                pt[cursor..cursor + 4]
                    .try_into()
                    .map_err(|_| Errno::EIO)?,
            );
            cursor += 4;
            if epoch < KEY_EPOCH_INITIAL {
                return Err(Errno::EIO);
            }
            let key = (lineage, epoch);
            if let Some(p) = prev
                && key <= p
            {
                return Err(Errno::EIO);
            }
            prev = Some(key);
            let mut raw_dek = Zeroizing::new([0u8; VolumeDek::LEN]);
            raw_dek.copy_from_slice(&pt[cursor..cursor + VolumeDek::LEN]);
            cursor += VolumeDek::LEN;
            entries.insert(key, VolumeDek::from_zeroizing(raw_dek));
        }
        debug_assert_eq!(cursor, pt.len());
        Ok(Self {
            entries,
            node_ciphers: Mutex::new(BTreeMap::new()),
            pack_ciphers: Mutex::new(Vec::new()),
        })
    }
}

// ---------------------------------------------------------------------------
// Option 2 Authoritative Outer Graph Envelopes
// ---------------------------------------------------------------------------

/// Discriminant distinguishing encrypted B+tree [`Node`] envelopes from encrypted [`RootObject`]
/// envelopes inside the shared `COWE` v2 wire format.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EnvelopeKind {
    Node = ENVELOPE_KIND_NODE,
    RootObject = ENVELOPE_KIND_ROOT,
}

impl EnvelopeKind {
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            ENVELOPE_KIND_NODE => Ok(Self::Node),
            ENVELOPE_KIND_ROOT => Ok(Self::RootObject),
            _ => Err(Errno::EIO),
        }
    }
}

/// Server-inspectable authenticated plaintext outer header of a `COWE` v2 envelope.
///
/// Contains everything `StorageVolume` DO needs for `verify_nodes`, GC reachability, and
/// `scope.allows` without ever touching a DEK or seeing filenames, inline files, xattrs, or
/// symlink targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OuterEnvelopeMeta {
    pub version: u8,
    pub kind: EnvelopeKind,
    pub origin_lineage_id: LineageId,
    pub key_epoch: KeyEpoch,
    pub node_level: u8,
    pub outer_edges: Vec<(CasDigest, u8)>,
    pub outer_blocks: Vec<CasDigest>,
    pub nonce: [u8; ENVELOPE_NONCE_BYTES],
    pub enc_payload_len: usize,
}

impl OuterEnvelopeMeta {
    /// Map to `StorageVolume` DO's `nodes.kind` SQLite convention (`-1` for `RootObject`,
    /// `0..=254` for B+tree `Node`).
    pub const fn storage_node_kind(&self) -> i16 {
        match self.kind {
            EnvelopeKind::RootObject => -1,
            EnvelopeKind::Node => self.node_level as i16,
        }
    }
}

/// Fast prefix predicate distinguishing a `COWE` v2 encrypted envelope from plaintext `COWN`
/// nodes and `OSCOWFS2` root objects.
pub fn is_encrypted_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(&ENVELOPE_MAGIC)
}

/// Derive the 256-bit per-`(origin_lineage_id, key_epoch)` AES-256-GCM node key `k_node`:
/// `HKDF-SHA-384(ikm = dek, salt = b"os.cowfs.node-key.v2",
///               info = encode_fields(&[b"os.cowfs.node-enc.v2", lineage, epoch_be]))[..32]`.
pub fn derive_node_key(
    dek: &VolumeDek,
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
) -> Result<Zeroizing<[u8; 32]>> {
    if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    Ok(Zeroizing::new(pqc_common::hkdf_sha384_derive::<32>(
        dek.as_bytes(),
        NODE_HKDF_SALT,
        &[
            NODE_HKDF_INFO,
            origin_lineage_id.as_slice(),
            &key_epoch.to_be_bytes(),
        ],
    )))
}

/// Encode `outer_edges` canonically (`count: u16 BE || (digest[48] || level[1])*`).
fn encode_outer_edges(edges: &[(CasDigest, u8)]) -> Result<Vec<u8>> {
    let count = u16::try_from(edges.len()).map_err(|_| Errno::EIO)?;
    let mut out = Vec::with_capacity(2 + edges.len() * ENVELOPE_EDGE_BYTES);
    out.extend_from_slice(&count.to_be_bytes());
    for (digest, level) in edges {
        out.extend_from_slice(digest.as_slice());
        out.push(*level);
    }
    Ok(out)
}

/// Encode `outer_blocks` canonically (`count: u16 BE || digest[48]*`).
fn encode_outer_blocks(blocks: &[CasDigest]) -> Result<Vec<u8>> {
    let count = u16::try_from(blocks.len()).map_err(|_| Errno::EIO)?;
    let mut out = Vec::with_capacity(2 + blocks.len() * CasDigest::LEN);
    out.extend_from_slice(&count.to_be_bytes());
    for digest in blocks {
        out.extend_from_slice(digest.as_slice());
    }
    Ok(out)
}

/// Build the canonical AEAD additional authenticated data binding every outer header field:
/// `encode_fields(&[b"os.cowfs.node.v2", &[kind], &origin_lineage_id, &key_epoch.to_be_bytes(),
///                  &[node_level], canonical_outer_edges_bytes, canonical_outer_blocks_bytes])`.
pub fn envelope_aad(
    kind: EnvelopeKind,
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    node_level: u8,
    canonical_outer_edges_bytes: &[u8],
    canonical_outer_blocks_bytes: &[u8],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        NODE_AAD_DOMAIN,
        &[kind as u8],
        origin_lineage_id.as_slice(),
        &key_epoch.to_be_bytes(),
        &[node_level],
        canonical_outer_edges_bytes,
        canonical_outer_blocks_bytes,
    ])
}

struct ParsedEnvelopeRef<'a> {
    meta: OuterEnvelopeMeta,
    edges_wire: &'a [u8],
    blocks_wire: &'a [u8],
    enc_payload: &'a [u8],
}

fn validate_outer_invariants(
    kind: EnvelopeKind,
    key_epoch: KeyEpoch,
    node_level: u8,
    outer_edges: &[(CasDigest, u8)],
    outer_blocks: &[CasDigest],
    enc_payload_len: usize,
) -> Result<()> {
    if key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EIO);
    }
    let min_inner = match kind {
        EnvelopeKind::Node => {
            if node_level == ENVELOPE_ROOT_NODE_LEVEL {
                return Err(Errno::EIO);
            }
            if node_level == 0 {
                if !outer_edges.is_empty() || outer_blocks.len() > ENVELOPE_MAX_NODE_BLOCKS {
                    return Err(Errno::EIO);
                }
                INNER_NODE_HEADER_BYTES + outer_blocks.len() * INNER_LEAF_OUTLINE_MIN_ENTRY_BYTES
            } else {
                if outer_edges.is_empty()
                    || outer_edges.len() > ENVELOPE_MAX_NODE_EDGES
                    || !outer_blocks.is_empty()
                {
                    return Err(Errno::EIO);
                }
                let expected_child_level = node_level - 1;
                for &(_, lvl) in outer_edges {
                    if lvl != expected_child_level {
                        return Err(Errno::EIO);
                    }
                }
                INNER_NODE_HEADER_BYTES + outer_edges.len() * INNER_INTERNAL_MIN_ENTRY_BYTES
            }
        }
        EnvelopeKind::RootObject => {
            if node_level != ENVELOPE_ROOT_NODE_LEVEL
                || outer_edges.len() > ENVELOPE_MAX_ROOT_EDGES
                || !outer_blocks.is_empty()
            {
                return Err(Errno::EIO);
            }
            INNER_ROOT_MIN_HEADER_BYTES + outer_edges.len() * INNER_ROOT_MIN_SUBVOL_BYTES
        }
    };
    let mut prev_edge: Option<CasDigest> = None;
    for &(digest, _) in outer_edges {
        if let Some(p) = prev_edge
            && digest <= p
        {
            return Err(Errno::EIO);
        }
        prev_edge = Some(digest);
    }
    let mut prev_block: Option<CasDigest> = None;
    for &digest in outer_blocks {
        if let Some(p) = prev_block
            && digest <= p
        {
            return Err(Errno::EIO);
        }
        prev_block = Some(digest);
    }
    if enc_payload_len < min_inner + ENVELOPE_TAG_BYTES {
        return Err(Errno::EIO);
    }
    Ok(())
}

fn parse_outer_envelope_ref(bytes: &[u8]) -> Result<ParsedEnvelopeRef<'_>> {
    if bytes.len() > ENVELOPE_MAX_BYTES
        || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
    {
        return Err(Errno::EIO);
    }
    if bytes[0..4] != ENVELOPE_MAGIC {
        return Err(Errno::EIO);
    }
    let version = bytes[4];
    if version != ENVELOPE_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let kind = EnvelopeKind::from_u8(bytes[5])?;
    let origin_lineage_id = LineageId::from_slice(&bytes[6..22]).map_err(|_| Errno::EIO)?;
    if origin_lineage_id.is_zero() {
        return Err(Errno::EIO);
    }
    let key_epoch = u32::from_be_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    if key_epoch < KEY_EPOCH_INITIAL {
        return Err(Errno::EIO);
    }
    let node_level = bytes[26];
    let mut cursor = 27usize;

    let edges_start = cursor;
    let edges_count = read_u16(bytes, &mut cursor)? as usize;
    let max_edges = match kind {
        EnvelopeKind::Node if node_level == 0 => 0,
        EnvelopeKind::Node if node_level == ENVELOPE_ROOT_NODE_LEVEL => return Err(Errno::EIO),
        EnvelopeKind::Node => ENVELOPE_MAX_NODE_EDGES,
        EnvelopeKind::RootObject if node_level == ENVELOPE_ROOT_NODE_LEVEL => {
            ENVELOPE_MAX_ROOT_EDGES
        }
        EnvelopeKind::RootObject => return Err(Errno::EIO),
    };
    if edges_count > max_edges {
        return Err(Errno::EIO);
    }
    if kind == EnvelopeKind::Node && node_level >= 1 && edges_count == 0 {
        return Err(Errno::EIO);
    }
    let edges_bytes_len = edges_count
        .checked_mul(ENVELOPE_EDGE_BYTES)
        .ok_or(Errno::EIO)?;
    let edges_body = read_slice(bytes, &mut cursor, edges_bytes_len)?;
    let edges_wire = &bytes[edges_start..cursor];

    let mut outer_edges = Vec::with_capacity(edges_count);
    let mut prev_edge: Option<CasDigest> = None;
    let (edge_chunks, edge_rem) = edges_body.as_chunks::<ENVELOPE_EDGE_BYTES>();
    if !edge_rem.is_empty() {
        return Err(Errno::EIO);
    }
    for chunk in edge_chunks {
        let digest = CasDigest::from_slice(&chunk[..CasDigest::LEN]).map_err(|_| Errno::EIO)?;
        let edge_level = chunk[CasDigest::LEN];
        if let Some(p) = prev_edge
            && digest <= p
        {
            return Err(Errno::EIO);
        }
        if kind == EnvelopeKind::Node && edge_level != node_level - 1 {
            return Err(Errno::EIO);
        }
        prev_edge = Some(digest);
        outer_edges.push((digest, edge_level));
    }

    let blocks_start = cursor;
    let blocks_count = read_u16(bytes, &mut cursor)? as usize;
    let max_blocks = match kind {
        EnvelopeKind::Node if node_level == 0 => ENVELOPE_MAX_NODE_BLOCKS,
        _ => 0,
    };
    if blocks_count > max_blocks {
        return Err(Errno::EIO);
    }
    let blocks_bytes_len = blocks_count.checked_mul(CasDigest::LEN).ok_or(Errno::EIO)?;
    let blocks_body = read_slice(bytes, &mut cursor, blocks_bytes_len)?;
    let blocks_wire = &bytes[blocks_start..cursor];

    let mut outer_blocks = Vec::with_capacity(blocks_count);
    let mut prev_block: Option<CasDigest> = None;
    let (block_chunks, block_rem) = blocks_body.as_chunks::<{ CasDigest::LEN }>();
    if !block_rem.is_empty() {
        return Err(Errno::EIO);
    }
    for chunk in block_chunks {
        let digest = CasDigest(*chunk);
        if let Some(p) = prev_block
            && digest <= p
        {
            return Err(Errno::EIO);
        }
        prev_block = Some(digest);
        outer_blocks.push(digest);
    }

    let nonce_slice = read_slice(bytes, &mut cursor, ENVELOPE_NONCE_BYTES)?;
    let nonce: [u8; ENVELOPE_NONCE_BYTES] = nonce_slice.try_into().map_err(|_| Errno::EIO)?;
    let enc_payload_len = read_u32(bytes, &mut cursor)? as usize;
    if cursor.checked_add(enc_payload_len) != Some(bytes.len()) {
        return Err(Errno::EIO);
    }
    let enc_payload = &bytes[cursor..];
    validate_outer_invariants(
        kind,
        key_epoch,
        node_level,
        &outer_edges,
        &outer_blocks,
        enc_payload_len,
    )?;

    Ok(ParsedEnvelopeRef {
        meta: OuterEnvelopeMeta {
            version,
            kind,
            origin_lineage_id,
            key_epoch,
            node_level,
            outer_edges,
            outer_blocks,
            nonce,
            enc_payload_len,
        },
        edges_wire,
        blocks_wire,
        enc_payload,
    })
}

/// Zero-knowledge server-side inspection of a canonical `COWE` v2 envelope header.
///
/// Parses and strictly validates the outer header (`magic`, `version == 2`, `kind`,
/// `origin_lineage_id`, `key_epoch >= 1`, `node_level`, canonical strictly-ascending deduplicated
/// `outer_edges` & `outer_blocks`, exact bounds, and exact byte length with no trailing bytes)
/// WITHOUT requiring a DEK.
pub fn inspect_outer_envelope(bytes: &[u8]) -> Result<OuterEnvelopeMeta> {
    parse_outer_envelope_ref(bytes).map(|p| p.meta)
}

/// Verify `SHA-384(bytes) == expected` FIRST, then inspect the canonical `COWE` v2 outer header.
pub fn inspect_outer_envelope_verified(
    expected: &CasDigest,
    bytes: &[u8],
) -> Result<OuterEnvelopeMeta> {
    if bytes.len() > ENVELOPE_MAX_BYTES
        || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
    {
        return Err(Errno::EIO);
    }
    if &sha384(bytes) != expected {
        return Err(Errno::EIO);
    }
    inspect_outer_envelope(bytes)
}

/// Canonical Option 2 encrypted envelope carrying an authenticated plaintext outer graph header
/// and an AES-256-GCM encrypted inner [`Node`] or [`RootObject`] referencing outer digests solely
/// via `u16` table indices.
///
/// `node_digest = CasDigest(SHA-384(canonical_envelope_bytes))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNodeEnvelope {
    pub version: u8,
    pub kind: EnvelopeKind,
    pub origin_lineage_id: LineageId,
    pub key_epoch: KeyEpoch,
    pub node_level: u8,
    pub outer_edges: Vec<(CasDigest, u8)>,
    pub outer_blocks: Vec<CasDigest>,
    pub nonce: [u8; ENVELOPE_NONCE_BYTES],
    pub enc_payload: Vec<u8>,
}

impl EncryptedNodeEnvelope {
    /// Return the plaintext outer metadata projection of this envelope.
    pub fn meta(&self) -> OuterEnvelopeMeta {
        OuterEnvelopeMeta {
            version: self.version,
            kind: self.kind,
            origin_lineage_id: self.origin_lineage_id,
            key_epoch: self.key_epoch,
            node_level: self.node_level,
            outer_edges: self.outer_edges.clone(),
            outer_blocks: self.outer_blocks.clone(),
            nonce: self.nonce,
            enc_payload_len: self.enc_payload.len(),
        }
    }

    /// Serialize this envelope into canonical wire bytes, validating all outer invariants and
    /// `encoded.len() <= ENVELOPE_MAX_BYTES`. Returns `(node_digest, canonical_bytes)`.
    pub fn encode(&self) -> Result<(CasDigest, Vec<u8>)> {
        if self.version != ENVELOPE_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        if self.origin_lineage_id.is_zero() {
            return Err(Errno::EIO);
        }
        validate_outer_invariants(
            self.kind,
            self.key_epoch,
            self.node_level,
            &self.outer_edges,
            &self.outer_blocks,
            self.enc_payload.len(),
        )?;
        let edges_wire = encode_outer_edges(&self.outer_edges)?;
        let blocks_wire = encode_outer_blocks(&self.outer_blocks)?;
        let total = ENVELOPE_FIXED_HEADER_BYTES
            + self.outer_edges.len() * ENVELOPE_EDGE_BYTES
            + self.outer_blocks.len() * CasDigest::LEN
            + self.enc_payload.len();
        if total > ENVELOPE_MAX_BYTES {
            return Err(match self.kind {
                EnvelopeKind::RootObject => Errno::ENOSPC,
                EnvelopeKind::Node => Errno::EIO,
            });
        }
        let enc_len = u32::try_from(self.enc_payload.len()).map_err(|_| Errno::EIO)?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.push(self.version);
        out.push(self.kind as u8);
        out.extend_from_slice(self.origin_lineage_id.as_slice());
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        out.push(self.node_level);
        out.extend_from_slice(&edges_wire);
        out.extend_from_slice(&blocks_wire);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&enc_len.to_be_bytes());
        out.extend_from_slice(&self.enc_payload);
        debug_assert_eq!(out.len(), total);
        let digest = sha384(&out);
        Ok((digest, out))
    }

    /// Decode an encrypted envelope without checking its content digest (validates all canonical
    /// outer header invariants).
    pub fn decode_unverified(bytes: &[u8]) -> Result<Self> {
        let parsed = parse_outer_envelope_ref(bytes)?;
        Ok(Self {
            version: parsed.meta.version,
            kind: parsed.meta.kind,
            origin_lineage_id: parsed.meta.origin_lineage_id,
            key_epoch: parsed.meta.key_epoch,
            node_level: parsed.meta.node_level,
            outer_edges: parsed.meta.outer_edges,
            outer_blocks: parsed.meta.outer_blocks,
            nonce: parsed.meta.nonce,
            enc_payload: parsed.enc_payload.to_vec(),
        })
    }

    /// Verify `SHA-384(bytes) == expected` BEFORE decoding the canonical outer envelope.
    pub fn decode_verified(expected: &CasDigest, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > ENVELOPE_MAX_BYTES
            || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
        {
            return Err(Errno::EIO);
        }
        if &sha384(bytes) != expected {
            return Err(Errno::EIO);
        }
        Self::decode_unverified(bytes)
    }

    /// Compute the canonical AEAD AAD bytes for this envelope.
    pub fn aad_bytes(&self) -> Result<Vec<u8>> {
        let edges_wire = encode_outer_edges(&self.outer_edges)?;
        let blocks_wire = encode_outer_blocks(&self.outer_blocks)?;
        Ok(envelope_aad(
            self.kind,
            self.origin_lineage_id,
            self.key_epoch,
            self.node_level,
            &edges_wire,
            &blocks_wire,
        ))
    }

    /// Compute the exact serialized `COWE` v2 envelope byte size for `node` without running RNG
    /// or AES-GCM (for exact B+tree node split budgeting against `NODE_MAX_BYTES`).
    pub fn encoded_size_for_node(node: &Node) -> Result<usize> {
        let (_, outer_edges, outer_blocks, pt_len) = prepare_node_tables_and_size(node)?;
        Ok(ENVELOPE_FIXED_HEADER_BYTES
            + outer_edges.len() * ENVELOPE_EDGE_BYTES
            + outer_blocks.len() * CasDigest::LEN
            + pt_len
            + ENVELOPE_TAG_BYTES)
    }

    pub(crate) fn seal_node_with_cipher(
        node: &Node,
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        cipher: &Aes256Gcm,
    ) -> Result<(CasDigest, Vec<u8>)> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let (node_level, outer_edges, outer_blocks, pt) = encode_inner_node(node)?;
        let total = ENVELOPE_FIXED_HEADER_BYTES
            + outer_edges.len() * ENVELOPE_EDGE_BYTES
            + outer_blocks.len() * CasDigest::LEN
            + pt.len()
            + ENVELOPE_TAG_BYTES;
        if total > ENVELOPE_MAX_BYTES {
            return Err(Errno::EIO);
        }
        let mut nonce = [0u8; ENVELOPE_NONCE_BYTES];
        fill_random(&mut nonce)?;
        seal_envelope_parts_with_cipher(
            EnvelopeKind::Node,
            origin_lineage_id,
            key_epoch,
            node_level,
            &outer_edges,
            &outer_blocks,
            nonce,
            &pt,
            cipher,
        )
    }

    /// Seal a B+tree [`Node`] into a canonical Option 2 `COWE` v2 envelope with a fresh random
    /// 96-bit nonce. Replaces every child and outline-extent `CasDigest` inside `enc_payload` with
    /// a `u16` index into the canonically sorted, deduplicated `outer_edges` / `outer_blocks`.
    ///
    /// Returns `(node_digest, canonical_envelope_bytes)` where
    /// `node_digest = SHA-384(canonical_envelope_bytes)`.
    pub fn seal_node(
        node: &Node,
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        dek: &VolumeDek,
    ) -> Result<(CasDigest, Vec<u8>)> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let k_node = derive_node_key(dek, origin_lineage_id, key_epoch)?;
        let cipher = <Aes256Gcm as KeyInit>::new((&*k_node).into());
        Self::seal_node_with_cipher(node, origin_lineage_id, key_epoch, &cipher)
    }

    /// Verify `SHA-384(bytes) == expected`, authenticate the outer header & AAD, decrypt, and
    /// strictly validate & reconstruct a B+tree [`Node`] from its `u16` outer-table indices.
    pub fn open_node(
        expected: &CasDigest,
        bytes: &[u8],
        dek: &VolumeDek,
    ) -> Result<(Node, OuterEnvelopeMeta)> {
        if bytes.len() > ENVELOPE_MAX_BYTES
            || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
        {
            return Err(Errno::EIO);
        }
        if &sha384(bytes) != expected {
            return Err(Errno::EIO);
        }
        let parsed = parse_outer_envelope_ref(bytes)?;
        if parsed.meta.kind != EnvelopeKind::Node {
            return Err(Errno::EIO);
        }
        let pt = decrypt_envelope_ref(&parsed, dek)?;
        let node = decode_inner_node(
            &pt,
            parsed.meta.node_level,
            &parsed.meta.outer_edges,
            &parsed.meta.outer_blocks,
        )?;
        Ok((node, parsed.meta))
    }

    /// Like [`Self::open_node`], additionally rejecting envelopes whose outer
    /// `(origin_lineage_id, key_epoch)` does not match `(expected_lineage, expected_epoch)`.
    pub fn open_node_with_expected_key(
        expected: &CasDigest,
        bytes: &[u8],
        expected_lineage: LineageId,
        expected_epoch: KeyEpoch,
        dek: &VolumeDek,
    ) -> Result<Node> {
        if expected_lineage.is_zero() || expected_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        if bytes.len() > ENVELOPE_MAX_BYTES
            || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
        {
            return Err(Errno::EIO);
        }
        if &sha384(bytes) != expected {
            return Err(Errno::EIO);
        }
        let parsed = parse_outer_envelope_ref(bytes)?;
        if parsed.meta.kind != EnvelopeKind::Node
            || parsed.meta.origin_lineage_id != expected_lineage
            || parsed.meta.key_epoch != expected_epoch
        {
            return Err(Errno::EIO);
        }
        let pt = decrypt_envelope_ref(&parsed, dek)?;
        decode_inner_node(
            &pt,
            parsed.meta.node_level,
            &parsed.meta.outer_edges,
            &parsed.meta.outer_blocks,
        )
    }

    /// Verify `SHA-384(bytes) == expected`, look up `(origin_lineage_id, key_epoch)` in `keyring`
    /// (returning `Errno::EACCES` if the key is absent), and decrypt & strictly validate the node.
    pub fn open_node_with_keyring(
        expected: &CasDigest,
        bytes: &[u8],
        keyring: &LineageKeyring,
    ) -> Result<(Node, OuterEnvelopeMeta)> {
        if bytes.len() > ENVELOPE_MAX_BYTES
            || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
        {
            return Err(Errno::EIO);
        }
        if &sha384(bytes) != expected {
            return Err(Errno::EIO);
        }
        let parsed = parse_outer_envelope_ref(bytes)?;
        if parsed.meta.kind != EnvelopeKind::Node {
            return Err(Errno::EIO);
        }
        let cipher =
            keyring.node_cipher(parsed.meta.origin_lineage_id, parsed.meta.key_epoch)?;
        let pt = decrypt_envelope_ref_with_cipher(&parsed, &cipher)?;
        let node = decode_inner_node(
            &pt,
            parsed.meta.node_level,
            &parsed.meta.outer_edges,
            &parsed.meta.outer_blocks,
        )?;
        Ok((node, parsed.meta))
    }
}

/// Typed companion wrapper around [`EncryptedNodeEnvelope`] specifically representing an encrypted
/// volume [`RootObject`] (`kind == EnvelopeKind::RootObject`, `node_level == 0xFF`).
///
/// Only live subvolume root pointers (`root.subvols.values()`) are placed in `outer_edges`;
/// historical provenance (`root.parent_root`) remains encrypted inside `enc_payload` so old roots
/// can be garbage-collected and root-history linkage stays hidden from the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedRootEnvelope(EncryptedNodeEnvelope);

impl EncryptedRootEnvelope {
    pub fn as_envelope(&self) -> &EncryptedNodeEnvelope {
        &self.0
    }

    pub fn into_envelope(self) -> EncryptedNodeEnvelope {
        self.0
    }

    pub fn meta(&self) -> OuterEnvelopeMeta {
        self.0.meta()
    }

    pub fn decode_unverified(bytes: &[u8]) -> Result<Self> {
        let env = EncryptedNodeEnvelope::decode_unverified(bytes)?;
        if env.kind != EnvelopeKind::RootObject {
            return Err(Errno::EIO);
        }
        Ok(Self(env))
    }

    pub fn decode_verified(expected: &CasDigest, bytes: &[u8]) -> Result<Self> {
        let env = EncryptedNodeEnvelope::decode_verified(expected, bytes)?;
        if env.kind != EnvelopeKind::RootObject {
            return Err(Errno::EIO);
        }
        Ok(Self(env))
    }

    /// Compute the exact serialized `COWE` v2 envelope byte size for `root`.
    pub fn encoded_size_for_root(root: &RootObject) -> Result<usize> {
        let (outer_edges, pt) = encode_inner_root(root, None)?;
        Ok(ENVELOPE_FIXED_HEADER_BYTES
            + outer_edges.len() * ENVELOPE_EDGE_BYTES
            + pt.len()
            + ENVELOPE_TAG_BYTES)
    }

    pub(crate) fn seal_root_with_cipher(
        root: &RootObject,
        subvol_levels: Option<&BTreeMap<String, u8>>,
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        cipher: &Aes256Gcm,
    ) -> Result<(CasDigest, Vec<u8>)> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let (outer_edges, pt) = encode_inner_root(root, subvol_levels)?;
        let total = ENVELOPE_FIXED_HEADER_BYTES
            + outer_edges.len() * ENVELOPE_EDGE_BYTES
            + pt.len()
            + ENVELOPE_TAG_BYTES;
        if total > ENVELOPE_MAX_BYTES {
            return Err(Errno::ENOSPC);
        }
        let mut nonce = [0u8; ENVELOPE_NONCE_BYTES];
        fill_random(&mut nonce)?;
        seal_envelope_parts_with_cipher(
            EnvelopeKind::RootObject,
            origin_lineage_id,
            key_epoch,
            ENVELOPE_ROOT_NODE_LEVEL,
            &outer_edges,
            &[],
            nonce,
            &pt,
            cipher,
        )
    }

    /// Seal a [`RootObject`] using [`ENVELOPE_EDGE_LEVEL_ANY`] (`0xFF`) for subvolume root edge
    /// levels (matching plaintext `RootObject` verification where the server checks `kind >= 0`).
    pub fn seal_root(
        root: &RootObject,
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        dek: &VolumeDek,
    ) -> Result<(CasDigest, Vec<u8>)> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let (outer_edges, pt) = encode_inner_root(root, None)?;
        seal_root_inner(&outer_edges, &pt, origin_lineage_id, key_epoch, dek)
    }

    /// Seal a [`RootObject`] declaring explicit child tree levels (`0..=254` or `0xFF`) for
    /// subvolumes present in `subvol_levels` (omitted subvolumes default to
    /// [`ENVELOPE_EDGE_LEVEL_ANY`]). Rejects conflicting levels for two subvolumes sharing the same
    /// root `CasDigest` with `Errno::EINVAL`.
    pub fn seal_root_with_levels(
        root: &RootObject,
        subvol_levels: &BTreeMap<String, u8>,
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
        dek: &VolumeDek,
    ) -> Result<(CasDigest, Vec<u8>)> {
        if origin_lineage_id.is_zero() || key_epoch < KEY_EPOCH_INITIAL {
            return Err(Errno::EINVAL);
        }
        let (outer_edges, pt) = encode_inner_root(root, Some(subvol_levels))?;
        seal_root_inner(&outer_edges, &pt, origin_lineage_id, key_epoch, dek)
    }

    /// Verify `SHA-384(bytes) == expected`, decrypt, and strictly validate a [`RootObject`].
    pub fn open_root(
        expected: &CasDigest,
        bytes: &[u8],
        dek: &VolumeDek,
    ) -> Result<(RootObject, OuterEnvelopeMeta)> {
        let (root, _, meta) = Self::open_root_with_levels(expected, bytes, dek)?;
        Ok((root, meta))
    }

    /// Verify `SHA-384(bytes) == expected`, decrypt, and strictly validate a [`RootObject`],
    /// also returning each subvolume's authenticated declared child level (`0..=254` or `0xFF`).
    pub fn open_root_with_levels(
        expected: &CasDigest,
        bytes: &[u8],
        dek: &VolumeDek,
    ) -> Result<(RootObject, BTreeMap<String, u8>, OuterEnvelopeMeta)> {
        if bytes.len() > ENVELOPE_MAX_BYTES
            || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
        {
            return Err(Errno::EIO);
        }
        if &sha384(bytes) != expected {
            return Err(Errno::EIO);
        }
        let parsed = parse_outer_envelope_ref(bytes)?;
        if parsed.meta.kind != EnvelopeKind::RootObject {
            return Err(Errno::EIO);
        }
        let pt = decrypt_envelope_ref(&parsed, dek)?;
        let (root, levels) =
            decode_inner_root(&pt, &parsed.meta.outer_edges, &parsed.meta.outer_blocks)?;
        Ok((root, levels, parsed.meta))
    }

    /// Like [`Self::open_root`], looking up `(origin_lineage_id, key_epoch)` in `keyring`
    /// (returning `Errno::EACCES` if the key is absent).
    pub fn open_root_with_keyring(
        expected: &CasDigest,
        bytes: &[u8],
        keyring: &LineageKeyring,
    ) -> Result<(RootObject, OuterEnvelopeMeta)> {
        if bytes.len() > ENVELOPE_MAX_BYTES
            || bytes.len() < ENVELOPE_FIXED_HEADER_BYTES + ENVELOPE_TAG_BYTES
        {
            return Err(Errno::EIO);
        }
        if &sha384(bytes) != expected {
            return Err(Errno::EIO);
        }
        let parsed = parse_outer_envelope_ref(bytes)?;
        if parsed.meta.kind != EnvelopeKind::RootObject {
            return Err(Errno::EIO);
        }
        let cipher =
            keyring.node_cipher(parsed.meta.origin_lineage_id, parsed.meta.key_epoch)?;
        let pt = decrypt_envelope_ref_with_cipher(&parsed, &cipher)?;
        let (root, _) =
            decode_inner_root(&pt, &parsed.meta.outer_edges, &parsed.meta.outer_blocks)?;
        Ok((root, parsed.meta))
    }
}

fn seal_root_inner(
    outer_edges: &[(CasDigest, u8)],
    pt: &[u8],
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    dek: &VolumeDek,
) -> Result<(CasDigest, Vec<u8>)> {
    let total = ENVELOPE_FIXED_HEADER_BYTES
        + outer_edges.len() * ENVELOPE_EDGE_BYTES
        + pt.len()
        + ENVELOPE_TAG_BYTES;
    if total > ENVELOPE_MAX_BYTES {
        return Err(Errno::ENOSPC);
    }
    let mut nonce = [0u8; ENVELOPE_NONCE_BYTES];
    fill_random(&mut nonce)?;
    let k_node = derive_node_key(dek, origin_lineage_id, key_epoch)?;
    let cipher = <Aes256Gcm as KeyInit>::new((&*k_node).into());
    seal_envelope_parts_with_cipher(
        EnvelopeKind::RootObject,
        origin_lineage_id,
        key_epoch,
        ENVELOPE_ROOT_NODE_LEVEL,
        outer_edges,
        &[],
        nonce,
        pt,
        &cipher,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_envelope_parts_with_cipher(
    kind: EnvelopeKind,
    origin_lineage_id: LineageId,
    key_epoch: KeyEpoch,
    node_level: u8,
    outer_edges: &[(CasDigest, u8)],
    outer_blocks: &[CasDigest],
    nonce: [u8; ENVELOPE_NONCE_BYTES],
    pt: &[u8],
    cipher: &Aes256Gcm,
) -> Result<(CasDigest, Vec<u8>)> {
    if origin_lineage_id.is_zero() {
        return Err(Errno::EIO);
    }
    let enc_payload_len = pt
        .len()
        .checked_add(ENVELOPE_TAG_BYTES)
        .ok_or(Errno::EIO)?;
    validate_outer_invariants(
        kind,
        key_epoch,
        node_level,
        outer_edges,
        outer_blocks,
        enc_payload_len,
    )?;
    let edges_wire = encode_outer_edges(outer_edges)?;
    let blocks_wire = encode_outer_blocks(outer_blocks)?;
    let total = ENVELOPE_FIXED_HEADER_BYTES
        + outer_edges.len() * ENVELOPE_EDGE_BYTES
        + outer_blocks.len() * CasDigest::LEN
        + enc_payload_len;
    if total > ENVELOPE_MAX_BYTES {
        return Err(match kind {
            EnvelopeKind::RootObject => Errno::ENOSPC,
            EnvelopeKind::Node => Errno::EIO,
        });
    }
    let enc_len = u32::try_from(enc_payload_len).map_err(|_| Errno::EIO)?;
    let aad = envelope_aad(
        kind,
        origin_lineage_id,
        key_epoch,
        node_level,
        &edges_wire,
        &blocks_wire,
    );
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION);
    out.push(kind as u8);
    out.extend_from_slice(origin_lineage_id.as_slice());
    out.extend_from_slice(&key_epoch.to_be_bytes());
    out.push(node_level);
    out.extend_from_slice(&edges_wire);
    out.extend_from_slice(&blocks_wire);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc_len.to_be_bytes());
    let ct_start = out.len();
    out.extend_from_slice(pt);
    let gcm_nonce = Nonce::from(nonce);
    let tag = cipher
        .encrypt_inout_detached(&gcm_nonce, &aad, (&mut out[ct_start..]).into())
        .map_err(|_| Errno::EIO)?;
    out.extend_from_slice(tag.as_slice());
    debug_assert_eq!(out.len(), total);
    let digest = sha384(&out);
    Ok((digest, out))
}

fn decrypt_envelope_ref_with_cipher(
    parsed: &ParsedEnvelopeRef<'_>,
    cipher: &Aes256Gcm,
) -> Result<Zeroizing<Vec<u8>>> {
    let aad = envelope_aad(
        parsed.meta.kind,
        parsed.meta.origin_lineage_id,
        parsed.meta.key_epoch,
        parsed.meta.node_level,
        parsed.edges_wire,
        parsed.blocks_wire,
    );
    let gcm_nonce = Nonce::from(parsed.meta.nonce);
    let pt = cipher
        .decrypt(
            &gcm_nonce,
            Payload {
                msg: parsed.enc_payload,
                aad: &aad,
            },
        )
        .map_err(|_| Errno::EIO)?;
    Ok(Zeroizing::new(pt))
}

fn decrypt_envelope_ref(
    parsed: &ParsedEnvelopeRef<'_>,
    dek: &VolumeDek,
) -> Result<Zeroizing<Vec<u8>>> {
    let k_node = derive_node_key(dek, parsed.meta.origin_lineage_id, parsed.meta.key_epoch)?;
    let cipher = <Aes256Gcm as KeyInit>::new((&*k_node).into());
    decrypt_envelope_ref_with_cipher(parsed, &cipher)
}

// ---------------------------------------------------------------------------
// Inner Plaintext Codecs (u16-indexed)
// ---------------------------------------------------------------------------

#[allow(clippy::type_complexity)]
fn prepare_node_tables_and_size(
    node: &Node,
) -> Result<(u8, Vec<(CasDigest, u8)>, Vec<CasDigest>, usize)> {
    match node {
        Node::Leaf { entries } => {
            let mut block_set: Vec<CasDigest> = Vec::new();
            let mut pt_len = INNER_NODE_HEADER_BYTES;
            let mut prev: Option<&TreeKey> = None;
            for entry in entries {
                if entry.key.tail.len() > KEY_TAIL_MAX_BYTES {
                    return Err(Errno::E2BIG);
                }
                if let Some(p) = prev
                    && entry.key <= *p
                {
                    return Err(Errno::EIO);
                }
                prev = Some(&entry.key);
                let val_len = if entry.key.kind == KIND_EXTENT_DATA {
                    match ExtentDataValue::decode(&entry.value)? {
                        ExtentDataValue::Inline(data) => 3 + data.len(),
                        ExtentDataValue::Extent { digest, .. } => {
                            block_set.push(digest);
                            INNER_OUTLINE_EXTENT_VALUE_BYTES
                        }
                    }
                } else {
                    entry.value.len()
                };
                pt_len = pt_len
                    .checked_add(8 + 1 + 2 + entry.key.tail.len() + 4 + val_len)
                    .ok_or(Errno::EIO)?;
            }
            block_set.sort_unstable();
            block_set.dedup();
            if block_set.len() > ENVELOPE_MAX_NODE_BLOCKS {
                return Err(Errno::EIO);
            }
            Ok((0, Vec::new(), block_set, pt_len))
        }
        Node::Internal { level, entries } => {
            if *level == 0 || *level == ENVELOPE_ROOT_NODE_LEVEL || entries.is_empty() {
                return Err(Errno::EIO);
            }
            let child_level = *level - 1;
            let mut child_digests: Vec<CasDigest> = Vec::with_capacity(entries.len());
            let mut pt_len = INNER_NODE_HEADER_BYTES;
            let mut prev: Option<&TreeKey> = None;
            for entry in entries {
                if entry.key.tail.len() > KEY_TAIL_MAX_BYTES {
                    return Err(Errno::E2BIG);
                }
                if let Some(p) = prev
                    && entry.key <= *p
                {
                    return Err(Errno::EIO);
                }
                prev = Some(&entry.key);
                child_digests.push(entry.child);
                pt_len = pt_len
                    .checked_add(8 + 1 + 2 + entry.key.tail.len() + 2)
                    .ok_or(Errno::EIO)?;
            }
            child_digests.sort_unstable();
            child_digests.dedup();
            // Reject distinct internal separator keys pointing to the same child node.
            if child_digests.len() != entries.len() || child_digests.len() > ENVELOPE_MAX_NODE_EDGES {
                return Err(Errno::EIO);
            }
            let outer_edges = child_digests
                .into_iter()
                .map(|d| (d, child_level))
                .collect();
            Ok((*level, outer_edges, Vec::new(), pt_len))
        }
    }
}

#[allow(clippy::type_complexity)]
fn encode_inner_node(
    node: &Node,
) -> Result<(u8, Vec<(CasDigest, u8)>, Vec<CasDigest>, Zeroizing<Vec<u8>>)> {
    let (node_level, outer_edges, outer_blocks, pt_len) = prepare_node_tables_and_size(node)?;
    let mut pt = Zeroizing::new(Vec::with_capacity(pt_len));
    pt.push(node_level);
    pt.push(0); // flags (must be 0)
    match node {
        Node::Leaf { entries } => {
            let count = u32::try_from(entries.len()).map_err(|_| Errno::EIO)?;
            pt.extend_from_slice(&count.to_be_bytes());
            for entry in entries {
                let tail_len = u16::try_from(entry.key.tail.len()).map_err(|_| Errno::EIO)?;
                pt.extend_from_slice(&entry.key.ino.to_be_bytes());
                pt.push(entry.key.kind);
                pt.extend_from_slice(&tail_len.to_be_bytes());
                pt.extend_from_slice(&entry.key.tail);
                if entry.key.kind == KIND_EXTENT_DATA {
                    match ExtentDataValue::decode(&entry.value)? {
                        ExtentDataValue::Inline(data) => {
                            let vlen = u32::try_from(3 + data.len()).map_err(|_| Errno::EIO)?;
                            pt.extend_from_slice(&vlen.to_be_bytes());
                            pt.push(EXTENT_TAG_INLINE);
                            pt.extend_from_slice(&(data.len() as u16).to_be_bytes());
                            pt.extend_from_slice(&data);
                        }
                        ExtentDataValue::Extent {
                            len,
                            digest,
                            block_offset,
                        } => {
                            let idx = outer_blocks
                                .binary_search(&digest)
                                .map_err(|_| Errno::EIO)?;
                            let idx_u16 = u16::try_from(idx).map_err(|_| Errno::EIO)?;
                            pt.extend_from_slice(
                                &(INNER_OUTLINE_EXTENT_VALUE_BYTES as u32).to_be_bytes(),
                            );
                            pt.push(EXTENT_TAG_OUTLINE);
                            pt.extend_from_slice(&len.to_be_bytes());
                            pt.extend_from_slice(&idx_u16.to_be_bytes());
                            pt.extend_from_slice(&block_offset.to_be_bytes());
                        }
                    }
                } else {
                    let vlen = u32::try_from(entry.value.len()).map_err(|_| Errno::EIO)?;
                    pt.extend_from_slice(&vlen.to_be_bytes());
                    pt.extend_from_slice(&entry.value);
                }
            }
        }
        Node::Internal { entries, .. } => {
            let count = u32::try_from(entries.len()).map_err(|_| Errno::EIO)?;
            pt.extend_from_slice(&count.to_be_bytes());
            for entry in entries {
                let tail_len = u16::try_from(entry.key.tail.len()).map_err(|_| Errno::EIO)?;
                let idx = outer_edges
                    .binary_search_by(|(d, _)| d.cmp(&entry.child))
                    .map_err(|_| Errno::EIO)?;
                let idx_u16 = u16::try_from(idx).map_err(|_| Errno::EIO)?;
                pt.extend_from_slice(&entry.key.ino.to_be_bytes());
                pt.push(entry.key.kind);
                pt.extend_from_slice(&tail_len.to_be_bytes());
                pt.extend_from_slice(&entry.key.tail);
                pt.extend_from_slice(&idx_u16.to_be_bytes());
            }
        }
    }
    debug_assert_eq!(pt.len(), pt_len);
    Ok((node_level, outer_edges, outer_blocks, pt))
}

fn decode_inner_node(
    pt: &[u8],
    outer_level: u8,
    outer_edges: &[(CasDigest, u8)],
    outer_blocks: &[CasDigest],
) -> Result<Node> {
    if pt.len() < INNER_NODE_HEADER_BYTES {
        return Err(Errno::EIO);
    }
    let mut cursor = 0usize;
    let level = read_u8(pt, &mut cursor)?;
    if level != outer_level || level == ENVELOPE_ROOT_NODE_LEVEL {
        return Err(Errno::EIO);
    }
    let flags = read_u8(pt, &mut cursor)?;
    if flags != 0 {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let count = read_u32(pt, &mut cursor)? as usize;

    if level == 0 {
        if !outer_edges.is_empty() {
            return Err(Errno::EIO);
        }
        let max_possible = (pt.len() - INNER_NODE_HEADER_BYTES) / 15;
        if count > max_possible {
            return Err(Errno::EIO);
        }
        let mut used_blocks = vec![false; outer_blocks.len()];
        let mut entries = Vec::with_capacity(count);
        let mut prev: Option<&TreeKey> = None;
        for _ in 0..count {
            let key = read_key(pt, &mut cursor)?;
            let val_len = read_u32(pt, &mut cursor)? as usize;
            let raw_val = read_slice(pt, &mut cursor, val_len)?;
            if let Some(p) = prev
                && key <= *p
            {
                return Err(Errno::EIO);
            }
            let value = if key.kind == KIND_EXTENT_DATA {
                let mut vc = 0usize;
                let tag = read_u8(raw_val, &mut vc)?;
                match tag {
                    EXTENT_TAG_INLINE => {
                        let dlen = read_u16(raw_val, &mut vc)? as usize;
                        if dlen > INLINE_MAX_BYTES {
                            return Err(Errno::EIO);
                        }
                        let data = read_slice(raw_val, &mut vc, dlen)?;
                        if vc != raw_val.len() {
                            return Err(Errno::EIO);
                        }
                        ExtentDataValue::Inline(data.to_vec()).encode()?
                    }
                    EXTENT_TAG_OUTLINE => {
                        if raw_val.len() != INNER_OUTLINE_EXTENT_VALUE_BYTES {
                            return Err(Errno::EIO);
                        }
                        let len = read_u32(raw_val, &mut vc)?;
                        let idx = read_u16(raw_val, &mut vc)? as usize;
                        let block_offset = read_u32(raw_val, &mut vc)?;
                        if vc != raw_val.len() || len == 0 || len > EXTENT_MAX_BYTES {
                            return Err(Errno::EIO);
                        }
                        let digest = *outer_blocks.get(idx).ok_or(Errno::EIO)?;
                        used_blocks[idx] = true;
                        ExtentDataValue::Extent {
                            len,
                            digest,
                            block_offset,
                        }
                        .encode()?
                    }
                    _ => return Err(Errno::EIO),
                }
            } else {
                raw_val.to_vec()
            };
            entries.push(LeafEntry { key, value });
            prev = entries.last().map(|e| &e.key);
        }
        if cursor != pt.len() {
            return Err(Errno::EIO);
        }
        // Every declared outer block MUST be referenced (prevents phantom GC pinning).
        if !used_blocks.iter().all(|&u| u) {
            return Err(Errno::EIO);
        }
        Ok(Node::Leaf { entries })
    } else {
        if count == 0 || !outer_blocks.is_empty() {
            return Err(Errno::EIO);
        }
        let max_possible = (pt.len() - INNER_NODE_HEADER_BYTES) / INNER_INTERNAL_MIN_ENTRY_BYTES;
        if count > max_possible {
            return Err(Errno::EIO);
        }
        let expected_child_level = level - 1;
        let mut used_edges = vec![false; outer_edges.len()];
        let mut entries = Vec::with_capacity(count);
        let mut prev: Option<&TreeKey> = None;
        for _ in 0..count {
            let key = read_key(pt, &mut cursor)?;
            let idx = read_u16(pt, &mut cursor)? as usize;
            if let Some(p) = prev
                && key <= *p
            {
                return Err(Errno::EIO);
            }
            let &(child, edge_level) = outer_edges.get(idx).ok_or(Errno::EIO)?;
            if edge_level != expected_child_level {
                return Err(Errno::EIO);
            }
            if used_edges[idx] {
                return Err(Errno::EIO);
            }
            used_edges[idx] = true;
            entries.push(InternalEntry { key, child });
            prev = entries.last().map(|e| &e.key);
        }
        if cursor != pt.len() {
            return Err(Errno::EIO);
        }
        // Every declared outer edge MUST be referenced (prevents phantom GC pinning).
        if !used_edges.iter().all(|&u| u) {
            return Err(Errno::EIO);
        }
        Ok(Node::Internal { level, entries })
    }
}

type EncodedRootInner = (Vec<(CasDigest, u8)>, Zeroizing<Vec<u8>>);

fn encode_inner_root(
    root: &RootObject,
    subvol_levels: Option<&BTreeMap<String, u8>>,
) -> Result<EncodedRootInner> {
    let mut edge_map: BTreeMap<CasDigest, u8> = BTreeMap::new();
    for (name, digest) in &root.subvols {
        let lvl = subvol_levels
            .and_then(|m| m.get(name).copied())
            .unwrap_or(ENVELOPE_EDGE_LEVEL_ANY);
        if let Some(&existing) = edge_map.get(digest)
            && existing != lvl
        {
            return Err(Errno::EINVAL);
        }
        edge_map.insert(*digest, lvl);
    }
    if edge_map.len() > ENVELOPE_MAX_ROOT_EDGES {
        return Err(Errno::ENOSPC);
    }
    let outer_edges: Vec<(CasDigest, u8)> = edge_map.into_iter().collect();

    let include_accounting = (root.features & ROOT_FEATURE_ACCOUNTING) != 0
        || root.allocated_bytes != 0
        || root.inode_count != 0;
    let include_catalog = (root.features & crate::node::ROOT_FEATURE_SUBVOL_CATALOG) != 0
        || root.subvol_catalog.is_some();
    let mut features = root.features;
    if include_accounting {
        features |= ROOT_FEATURE_ACCOUNTING;
    }
    if include_catalog {
        features |= crate::node::ROOT_FEATURE_SUBVOL_CATALOG;
    }

    let mut pt = Zeroizing::new(Vec::with_capacity(256));
    pt.extend_from_slice(&root.format_version.to_be_bytes());
    pt.extend_from_slice(&features.to_be_bytes());
    let uuid_bytes = root.volume_uuid.as_bytes();
    let uuid_len = u16::try_from(uuid_bytes.len()).map_err(|_| Errno::EINVAL)?;
    pt.extend_from_slice(&uuid_len.to_be_bytes());
    pt.extend_from_slice(uuid_bytes);
    pt.extend_from_slice(&root.next_ino.to_be_bytes());
    pt.extend_from_slice(&root.generation.to_be_bytes());
    match &root.parent_root {
        Some(parent) => {
            pt.push(1);
            pt.extend_from_slice(parent.as_slice());
        }
        None => pt.push(0),
    }
    let subvol_count = u32::try_from(root.subvols.len()).map_err(|_| Errno::EINVAL)?;
    pt.extend_from_slice(&subvol_count.to_be_bytes());
    for (name, digest) in &root.subvols {
        let nb = name.as_bytes();
        let nlen = u16::try_from(nb.len()).map_err(|_| Errno::EINVAL)?;
        let idx = outer_edges
            .binary_search_by(|(d, _)| d.cmp(digest))
            .map_err(|_| Errno::EIO)?;
        let idx_u16 = u16::try_from(idx).map_err(|_| Errno::EIO)?;
        let lvl = outer_edges[idx].1;
        pt.extend_from_slice(&nlen.to_be_bytes());
        pt.extend_from_slice(nb);
        pt.extend_from_slice(&idx_u16.to_be_bytes());
        pt.push(lvl);
    }
    if include_accounting {
        pt.extend_from_slice(&root.allocated_bytes.to_be_bytes());
        pt.extend_from_slice(&root.inode_count.to_be_bytes());
    }
    if include_catalog {
        let default_cat = crate::node::SubvolCatalog::default();
        let cat = root.subvol_catalog.as_ref().unwrap_or(&default_cat);
        crate::node::encode_subvol_catalog(&mut pt, cat)?;
    }
    Ok((outer_edges, pt))
}

fn decode_inner_root(
    pt: &[u8],
    outer_edges: &[(CasDigest, u8)],
    outer_blocks: &[CasDigest],
) -> Result<(RootObject, BTreeMap<String, u8>)> {
    if !outer_blocks.is_empty() || pt.len() < INNER_ROOT_MIN_HEADER_BYTES {
        return Err(Errno::EIO);
    }
    let mut cursor = 0usize;
    let format_version = read_u32(pt, &mut cursor)?;
    if format_version != COWFS_FORMAT_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let features = read_u64(pt, &mut cursor)?;
    if features
        & !(ROOT_FEATURE_ACCOUNTING
            | ROOT_FEATURE_RAW_BLOCK
            | crate::node::ROOT_FEATURE_SUBVOL_CATALOG)
        != 0
    {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let uuid_len = read_u16(pt, &mut cursor)? as usize;
    let uuid_slice = read_slice(pt, &mut cursor, uuid_len)?;
    let volume_uuid = std::str::from_utf8(uuid_slice)
        .map_err(|_| Errno::EIO)?
        .to_string();
    let next_ino = read_u64(pt, &mut cursor)?;
    let generation = read_u64(pt, &mut cursor)?;
    let has_parent = read_u8(pt, &mut cursor)?;
    let parent_root = match has_parent {
        0 => None,
        1 => {
            let slice = read_slice(pt, &mut cursor, CasDigest::LEN)?;
            Some(CasDigest::from_slice(slice).map_err(|_| Errno::EIO)?)
        }
        _ => return Err(Errno::EIO),
    };
    let subvol_count = read_u32(pt, &mut cursor)? as usize;
    let max_subvols = (pt.len() - cursor) / INNER_ROOT_MIN_SUBVOL_BYTES;
    if subvol_count > max_subvols {
        return Err(Errno::EIO);
    }
    let mut used_edges = vec![false; outer_edges.len()];
    let mut subvols = BTreeMap::new();
    let mut levels = BTreeMap::new();
    let mut prev_name: Option<String> = None;
    for _ in 0..subvol_count {
        let nlen = read_u16(pt, &mut cursor)? as usize;
        let name = std::str::from_utf8(read_slice(pt, &mut cursor, nlen)?)
            .map_err(|_| Errno::EIO)?
            .to_string();
        if let Some(prev) = &prev_name
            && name <= *prev
        {
            return Err(Errno::EIO);
        }
        let idx = read_u16(pt, &mut cursor)? as usize;
        let expected_level = read_u8(pt, &mut cursor)?;
        let &(digest, outer_level) = outer_edges.get(idx).ok_or(Errno::EIO)?;
        if outer_level != expected_level {
            return Err(Errno::EIO);
        }
        used_edges[idx] = true;
        prev_name = Some(name.clone());
        subvols.insert(name.clone(), digest);
        levels.insert(name, expected_level);
    }
    let (allocated_bytes, inode_count) = if (features & ROOT_FEATURE_ACCOUNTING) != 0 {
        let alloc = read_u64(pt, &mut cursor)?;
        let inos = read_u64(pt, &mut cursor)?;
        (alloc, inos)
    } else {
        (0, 0)
    };
    let subvol_catalog = if (features & crate::node::ROOT_FEATURE_SUBVOL_CATALOG) != 0 {
        Some(crate::node::decode_subvol_catalog(pt, &mut cursor, &subvols)?)
    } else {
        None
    };
    if cursor != pt.len() {
        return Err(Errno::EIO);
    }
    // Every declared outer edge MUST be referenced (prevents phantom GC pinning).
    if !used_edges.iter().all(|&u| u) {
        return Err(Errno::EIO);
    }
    Ok((
        RootObject {
            format_version,
            features,
            volume_uuid,
            subvols,
            next_ino,
            generation,
            parent_root,
            allocated_bytes,
            inode_count,
            subvol_catalog,
        },
        levels,
    ))
}

fn read_slice<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = cursor.checked_add(len).ok_or(Errno::EIO)?;
    if end > bytes.len() {
        return Err(Errno::EIO);
    }
    let slice = &bytes[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8> {
    Ok(read_slice(bytes, cursor, 1)?[0])
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16> {
    let s = read_slice(bytes, cursor, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32> {
    let s = read_slice(bytes, cursor, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64> {
    let s = read_slice(bytes, cursor, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_key(bytes: &[u8], cursor: &mut usize) -> Result<TreeKey> {
    let ino = read_u64(bytes, cursor)?;
    let kind = read_u8(bytes, cursor)?;
    let tail_len = read_u16(bytes, cursor)? as usize;
    if tail_len > KEY_TAIL_MAX_BYTES {
        return Err(Errno::EIO);
    }
    let tail = read_slice(bytes, cursor, tail_len)?.to_vec();
    Ok(TreeKey { ino, kind, tail })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_lineage(byte: u8) -> LineageId {
        LineageId([byte; 16])
    }

    fn test_dek(byte: u8) -> VolumeDek {
        VolumeDek::from_bytes([byte; 32])
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[allow(clippy::too_many_arguments)]
    fn forge_raw_envelope(
        kind: EnvelopeKind,
        lineage: LineageId,
        epoch: KeyEpoch,
        node_level: u8,
        outer_edges: &[(CasDigest, u8)],
        outer_blocks: &[CasDigest],
        pt: &[u8],
        dek: &VolumeDek,
    ) -> (CasDigest, Vec<u8>) {
        let edges_wire = encode_outer_edges(outer_edges).unwrap();
        let blocks_wire = encode_outer_blocks(outer_blocks).unwrap();
        let aad = envelope_aad(kind, lineage, epoch, node_level, &edges_wire, &blocks_wire);
        let k_node = derive_node_key(dek, lineage, epoch).unwrap();
        let nonce = [0x7au8; ENVELOPE_NONCE_BYTES];
        let cipher = <Aes256Gcm as KeyInit>::new((&*k_node).into());
        let gcm_nonce = Nonce::from(nonce);
        let enc_payload = cipher
            .encrypt(&gcm_nonce, Payload { msg: pt, aad: &aad })
            .unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.push(ENVELOPE_VERSION);
        out.push(kind as u8);
        out.extend_from_slice(lineage.as_slice());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.push(node_level);
        out.extend_from_slice(&edges_wire);
        out.extend_from_slice(&blocks_wire);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&(enc_payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&enc_payload);
        (sha384(&out), out)
    }

    #[test]
    fn leaf_node_roundtrip_hides_metadata_inline_files_xattrs_symlinks_and_is_ind_cpa() {
        let lineage = test_lineage(0x11);
        let epoch = 3;
        let dek = test_dek(0x22);
        let blk_a = CasDigest([0xaa; 48]);
        let blk_b = CasDigest([0x12; 48]);
        let secret_inline = b"SUPER-SECRET-INLINE-FILE-CONTENT-UNDER-2KIB";
        let secret_filename = "top_secret_payroll_2026.csv";
        let secret_xattr_name = "user.secret_classification";
        let secret_xattr_val = b"TOP-SECRET-COMPARTMENT-X";
        let secret_symlink = b"/vault/private/master-key.pem";

        let mut entries = vec![
            LeafEntry {
                key: TreeKey::inode_item(2),
                value: secret_symlink.to_vec(),
            },
            LeafEntry {
                key: TreeKey::dir_item(1, secret_filename),
                value: vec![0, 0, 0, 0, 0, 0, 0, 2, 1],
            },
            LeafEntry {
                key: TreeKey::extent_data(2, 0),
                value: ExtentDataValue::Inline(secret_inline.to_vec())
                    .encode()
                    .unwrap(),
            },
            LeafEntry {
                key: TreeKey::extent_data(3, 0),
                value: ExtentDataValue::Extent {
                    len: 65_536,
                    digest: blk_a,
                    block_offset: 0,
                }
                .encode()
                .unwrap(),
            },
            // Duplicate reference to blk_a should deduplicate cleanly in outer_blocks.
            LeafEntry {
                key: TreeKey::extent_data(3, 65_536),
                value: ExtentDataValue::Extent {
                    len: 65_536,
                    digest: blk_a,
                    block_offset: 0,
                }
                .encode()
                .unwrap(),
            },
            LeafEntry {
                key: TreeKey::extent_data(3, 131_072),
                value: ExtentDataValue::Extent {
                    len: 4096,
                    digest: blk_b,
                    block_offset: 0,
                }
                .encode()
                .unwrap(),
            },
            LeafEntry {
                key: TreeKey::xattr_item(2, secret_xattr_name),
                value: secret_xattr_val.to_vec(),
            },
        ];
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        let leaf = Node::Leaf { entries };

        let expected_size = EncryptedNodeEnvelope::encoded_size_for_node(&leaf).unwrap();
        let (d1, bytes1) = EncryptedNodeEnvelope::seal_node(&leaf, lineage, epoch, &dek).unwrap();
        let (d2, bytes2) = EncryptedNodeEnvelope::seal_node(&leaf, lineage, epoch, &dek).unwrap();
        assert_eq!(bytes1.len(), expected_size);
        assert_eq!(bytes2.len(), expected_size);
        assert!(is_encrypted_envelope(&bytes1));
        assert_eq!(sha384(&bytes1), d1);

        // IND-CPA: encrypting the identical node twice produces distinct digests and ciphertexts.
        assert_ne!(d1, d2);
        assert_ne!(bytes1, bytes2);

        // Plaintext node decoder rejects COWE envelopes immediately.
        assert_eq!(Node::decode_verified(&d1, &bytes1), Err(Errno::EIO));

        // Zero-knowledge privacy: none of the sensitive metadata/content appears in ciphertext.
        assert!(!contains_subslice(&bytes1, secret_inline));
        assert!(!contains_subslice(&bytes1, secret_filename.as_bytes()));
        assert!(!contains_subslice(&bytes1, secret_xattr_name.as_bytes()));
        assert!(!contains_subslice(&bytes1, secret_xattr_val));
        assert!(!contains_subslice(&bytes1, secret_symlink));

        // Server zero-knowledge inspection extracts exact sorted deduplicated outer_blocks.
        let meta = inspect_outer_envelope_verified(&d1, &bytes1).unwrap();
        assert_eq!(meta.version, ENVELOPE_VERSION);
        assert_eq!(meta.kind, EnvelopeKind::Node);
        assert_eq!(meta.origin_lineage_id, lineage);
        assert_eq!(meta.key_epoch, epoch);
        assert_eq!(meta.node_level, 0);
        assert_eq!(meta.storage_node_kind(), 0);
        assert!(meta.outer_edges.is_empty());
        assert_eq!(meta.outer_blocks, vec![blk_b, blk_a]); // strictly ascending

        // Reader decrypts and reconstructs the exact Node.
        let (opened, opened_meta) = EncryptedNodeEnvelope::open_node(&d1, &bytes1, &dek).unwrap();
        assert_eq!(opened, leaf);
        assert_eq!(opened_meta, meta);

        // Wrong DEK fails AEAD verification.
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&d1, &bytes1, &test_dek(0x99)),
            Err(Errno::EIO)
        );
        // Key epoch 0 rejected.
        assert_eq!(
            EncryptedNodeEnvelope::seal_node(&leaf, lineage, 0, &dek),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn internal_node_and_root_envelope_roundtrip_and_aad_tamper_checks() {
        let lineage = test_lineage(0x33);
        let epoch = 2;
        let dek = test_dek(0x44);
        let child_hi = CasDigest([0xf0; 48]);
        let child_mid = CasDigest([0x80; 48]);
        let child_lo = CasDigest([0x10; 48]);
        let internal = Node::Internal {
            level: 2,
            entries: vec![
                InternalEntry {
                    key: TreeKey::inode_item(1),
                    child: child_hi,
                },
                InternalEntry {
                    key: TreeKey::inode_item(50),
                    child: child_lo,
                },
                InternalEntry {
                    key: TreeKey::inode_item(99),
                    child: child_mid,
                },
            ],
        };
        let (nd, nbytes) =
            EncryptedNodeEnvelope::seal_node(&internal, lineage, epoch, &dek).unwrap();
        assert_eq!(
            nbytes.len(),
            EncryptedNodeEnvelope::encoded_size_for_node(&internal).unwrap()
        );
        let nmeta = inspect_outer_envelope(&nbytes).unwrap();
        assert_eq!(nmeta.kind, EnvelopeKind::Node);
        assert_eq!(nmeta.node_level, 2);
        assert_eq!(nmeta.storage_node_kind(), 2);
        assert_eq!(
            nmeta.outer_edges,
            vec![(child_lo, 1), (child_mid, 1), (child_hi, 1)]
        );
        assert!(nmeta.outer_blocks.is_empty());

        let (dec_node, _) = EncryptedNodeEnvelope::open_node(&nd, &nbytes, &dek).unwrap();
        assert_eq!(dec_node, internal);

        // Tampering an outer edge (even updating node digest) MUST fail AAD authentication.
        let mut tampered_edge = nbytes.clone();
        tampered_edge[29] ^= 0x01; // first byte of outer_edges[0].digest
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&sha384(&tampered_edge), &tampered_edge, &dek),
            Err(Errno::EIO)
        );

        // Tampering origin_lineage_id or key_epoch fails key derivation & AAD.
        let mut tampered_lin = nbytes.clone();
        tampered_lin[6] ^= 0x01;
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&sha384(&tampered_lin), &tampered_lin, &dek),
            Err(Errno::EIO)
        );

        // RootObject roundtrip with parent_root hidden inside ciphertext (NOT in outer_edges).
        let mut subvols = BTreeMap::new();
        subvols.insert("@".to_string(), nd);
        subvols.insert("@home".to_string(), child_lo);
        let parent_root = CasDigest([0xde; 48]);
        let root = RootObject {
            format_version: COWFS_FORMAT_VERSION,
            features: ROOT_FEATURE_ACCOUNTING,
            volume_uuid: "vol-secret-uuid-999".to_string(),
            subvols,
            next_ino: 42,
            generation: 7,
            parent_root: Some(parent_root),
            allocated_bytes: 512 * 1024,
            inode_count: 17,
            subvol_catalog: None,
        };
        let (rd, rbytes) = EncryptedRootEnvelope::seal_root(&root, lineage, epoch, &dek).unwrap();
        assert_eq!(
            rbytes.len(),
            EncryptedRootEnvelope::encoded_size_for_root(&root).unwrap()
        );
        assert!(!contains_subslice(&rbytes, b"vol-secret-uuid-999"));
        assert!(!contains_subslice(&rbytes, b"@home"));
        assert!(!contains_subslice(&rbytes, parent_root.as_slice()));

        // Plaintext RootObject decoder rejects COWE envelope.
        assert_eq!(RootObject::decode_verified(&rd, &rbytes), Err(Errno::EIO));
        // Wrong envelope kind rejected.
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&rd, &rbytes, &dek),
            Err(Errno::EIO)
        );
        assert_eq!(
            EncryptedRootEnvelope::open_root(&nd, &nbytes, &dek),
            Err(Errno::EIO)
        );

        let rmeta = inspect_outer_envelope_verified(&rd, &rbytes).unwrap();
        assert_eq!(rmeta.kind, EnvelopeKind::RootObject);
        assert_eq!(rmeta.node_level, ENVELOPE_ROOT_NODE_LEVEL);
        assert_eq!(rmeta.storage_node_kind(), -1);
        assert_eq!(rmeta.outer_edges.len(), 2);
        assert!(
            rmeta
                .outer_edges
                .iter()
                .all(|(_, l)| *l == ENVELOPE_EDGE_LEVEL_ANY)
        );
        assert!(!rmeta.outer_edges.iter().any(|(d, _)| *d == parent_root));

        let (dec_root, _) = EncryptedRootEnvelope::open_root(&rd, &rbytes, &dek).unwrap();
        assert_eq!(dec_root, root);

        // Explicit subvol levels roundtrip & conflicting shared-digest level rejected.
        let mut levels = BTreeMap::new();
        levels.insert("@".to_string(), 2);
        levels.insert("@home".to_string(), 1);
        let (rd2, rbytes2) =
            EncryptedRootEnvelope::seal_root_with_levels(&root, &levels, lineage, epoch, &dek)
                .unwrap();
        let (dec_root2, dec_levels, _) =
            EncryptedRootEnvelope::open_root_with_levels(&rd2, &rbytes2, &dek).unwrap();
        assert_eq!(dec_root2, root);
        assert_eq!(dec_levels, levels);

        let mut shared_subvols = BTreeMap::new();
        shared_subvols.insert("@".to_string(), nd);
        shared_subvols.insert("@clone".to_string(), nd);
        let shared_root = RootObject {
            subvols: shared_subvols,
            ..root
        };
        let mut bad_levels = BTreeMap::new();
        bad_levels.insert("@".to_string(), 2);
        bad_levels.insert("@clone".to_string(), 0);
        assert_eq!(
            EncryptedRootEnvelope::seal_root_with_levels(
                &shared_root,
                &bad_levels,
                lineage,
                epoch,
                &dek
            ),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn envelope_rejects_oob_index_phantom_edges_mismatched_levels_duplicates_and_trailing() {
        let lineage = test_lineage(0x55);
        let epoch = 1;
        let dek = test_dek(0x66);
        let c1 = CasDigest([0x11; 48]);
        let c2 = CasDigest([0x22; 48]);

        // (a) Out-of-bounds u16 edge index inside a validly encrypted Internal node.
        let mut oob_pt = vec![1u8, 0]; // level=1, flags=0
        oob_pt.extend_from_slice(&1u32.to_be_bytes()); // count=1
        oob_pt.extend_from_slice(&1u64.to_be_bytes()); // ino=1
        oob_pt.push(1); // kind
        oob_pt.extend_from_slice(&0u16.to_be_bytes()); // tail_len=0
        oob_pt.extend_from_slice(&1u16.to_be_bytes()); // OOB idx=1 (only 1 outer edge)
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            1,
            &[(c1, 0)],
            &[],
            &oob_pt,
            &dek,
        );
        assert!(inspect_outer_envelope(&raw).is_ok());
        assert_eq!(EncryptedNodeEnvelope::open_node(&d, &raw, &dek), Err(Errno::EIO));

        // (a2) Out-of-bounds u16 block index inside a validly encrypted Leaf node.
        let mut oob_leaf = vec![0u8, 0]; // level=0, flags=0
        oob_leaf.extend_from_slice(&1u32.to_be_bytes()); // count=1
        oob_leaf.extend_from_slice(&2u64.to_be_bytes()); // ino=2
        oob_leaf.push(KIND_EXTENT_DATA);
        oob_leaf.extend_from_slice(&8u16.to_be_bytes());
        oob_leaf.extend_from_slice(&0u64.to_be_bytes());
        oob_leaf.extend_from_slice(&(INNER_OUTLINE_EXTENT_VALUE_BYTES as u32).to_be_bytes());
        oob_leaf.push(EXTENT_TAG_OUTLINE);
        oob_leaf.extend_from_slice(&4096u32.to_be_bytes());
        oob_leaf.extend_from_slice(&5u16.to_be_bytes()); // OOB block idx
        oob_leaf.extend_from_slice(&0u32.to_be_bytes());
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            0,
            &[],
            &[c1],
            &oob_leaf,
            &dek,
        );
        assert_eq!(EncryptedNodeEnvelope::open_node(&d, &raw, &dek), Err(Errno::EIO));

        // (b1) Mismatched child level in Node::Internal outer_edges (level=2 expects child level=1, got 0).
        let mut valid_int_pt = vec![2u8, 0];
        valid_int_pt.extend_from_slice(&1u32.to_be_bytes());
        valid_int_pt.extend_from_slice(&1u64.to_be_bytes());
        valid_int_pt.push(1);
        valid_int_pt.extend_from_slice(&0u16.to_be_bytes());
        valid_int_pt.extend_from_slice(&0u16.to_be_bytes());
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            2,
            &[(c1, 0)], // wrong child level
            &[],
            &valid_int_pt,
            &dek,
        );
        assert_eq!(inspect_outer_envelope(&raw), Err(Errno::EIO));
        assert_eq!(EncryptedNodeEnvelope::open_node(&d, &raw, &dek), Err(Errno::EIO));
        // Also verify inner reader rejects mismatched level directly.
        assert_eq!(decode_inner_node(&valid_int_pt, 2, &[(c1, 0)], &[]), Err(Errno::EIO));

        // (b2) Mismatched child level in RootObject (passes outer inspect, caught by open_root!).
        let mut bad_root_pt = Vec::new();
        bad_root_pt.extend_from_slice(&COWFS_FORMAT_VERSION.to_be_bytes());
        bad_root_pt.extend_from_slice(&0u64.to_be_bytes()); // features
        bad_root_pt.extend_from_slice(&1u16.to_be_bytes());
        bad_root_pt.push(b'v');
        bad_root_pt.extend_from_slice(&2u64.to_be_bytes()); // next_ino
        bad_root_pt.extend_from_slice(&1u64.to_be_bytes()); // generation
        bad_root_pt.push(0); // parent_root = None
        bad_root_pt.extend_from_slice(&1u32.to_be_bytes()); // subvol_count = 1
        bad_root_pt.extend_from_slice(&1u16.to_be_bytes());
        bad_root_pt.push(b'@');
        bad_root_pt.extend_from_slice(&0u16.to_be_bytes()); // idx = 0
        bad_root_pt.push(1); // inner claims level 1, outer declares level 3
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::RootObject,
            lineage,
            epoch,
            ENVELOPE_ROOT_NODE_LEVEL,
            &[(c1, 3)],
            &[],
            &bad_root_pt,
            &dek,
        );
        assert!(inspect_outer_envelope(&raw).is_ok());
        assert_eq!(
            EncryptedRootEnvelope::open_root(&d, &raw, &dek),
            Err(Errno::EIO)
        );

        // (c1) Unreferenced phantom outer edge in Internal node (declares c1, c2; references only c1).
        let mut phantom_int = vec![1u8, 0];
        phantom_int.extend_from_slice(&2u32.to_be_bytes());
        for ino in [1u64, 2u64] {
            phantom_int.extend_from_slice(&ino.to_be_bytes());
            phantom_int.push(1);
            phantom_int.extend_from_slice(&0u16.to_be_bytes());
            phantom_int.extend_from_slice(&0u16.to_be_bytes()); // both point to idx=0 (c1)
        }
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            1,
            &[(c1, 0), (c2, 0)],
            &[],
            &phantom_int,
            &dek,
        );
        assert!(inspect_outer_envelope(&raw).is_ok());
        assert_eq!(EncryptedNodeEnvelope::open_node(&d, &raw, &dek), Err(Errno::EIO));

        // (c2) Unreferenced phantom outer block in Leaf node.
        let mut phantom_leaf = vec![0u8, 0];
        phantom_leaf.extend_from_slice(&2u32.to_be_bytes());
        for off in [0u64, 4096u64] {
            phantom_leaf.extend_from_slice(&2u64.to_be_bytes());
            phantom_leaf.push(KIND_EXTENT_DATA);
            phantom_leaf.extend_from_slice(&8u16.to_be_bytes());
            phantom_leaf.extend_from_slice(&off.to_be_bytes());
            phantom_leaf.extend_from_slice(&(INNER_OUTLINE_EXTENT_VALUE_BYTES as u32).to_be_bytes());
            phantom_leaf.push(EXTENT_TAG_OUTLINE);
            phantom_leaf.extend_from_slice(&4096u32.to_be_bytes());
            phantom_leaf.extend_from_slice(&0u16.to_be_bytes()); // both point to c1; c2 unreferenced
            phantom_leaf.extend_from_slice(&0u32.to_be_bytes());
        }
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            0,
            &[],
            &[c1, c2],
            &phantom_leaf,
            &dek,
        );
        assert!(inspect_outer_envelope(&raw).is_ok());
        assert_eq!(EncryptedNodeEnvelope::open_node(&d, &raw, &dek), Err(Errno::EIO));

        // (d) Duplicate outer_edges and duplicate outer_blocks rejected by outer inspector & reader.
        let (d, dup_edge_raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            1,
            &[(c1, 0), (c1, 0)],
            &[],
            &phantom_int,
            &dek,
        );
        assert_eq!(inspect_outer_envelope(&dup_edge_raw), Err(Errno::EIO));
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&d, &dup_edge_raw, &dek),
            Err(Errno::EIO)
        );

        let (d, dup_blk_raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            0,
            &[],
            &[c1, c1],
            &phantom_leaf,
            &dek,
        );
        assert_eq!(inspect_outer_envelope(&dup_blk_raw), Err(Errno::EIO));
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&d, &dup_blk_raw, &dek),
            Err(Errno::EIO)
        );

        // (e1) Trailing byte inside decrypted inner payload rejected.
        let mut trailing_pt = vec![0u8, 0, 0, 0, 0, 0]; // empty leaf
        trailing_pt.push(0x99); // trailing garbage inside AEAD plaintext
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            0,
            &[],
            &[],
            &trailing_pt,
            &dek,
        );
        assert_eq!(EncryptedNodeEnvelope::open_node(&d, &raw, &dek), Err(Errno::EIO));

        // (e2) Trailing byte after outer enc_payload rejected by inspector.
        let (_, mut valid_raw) =
            EncryptedNodeEnvelope::seal_node(&Node::empty_leaf(), lineage, epoch, &dek).unwrap();
        valid_raw.push(0x00);
        assert_eq!(inspect_outer_envelope(&valid_raw), Err(Errno::EIO));

        // (f) Unsupported envelope version rejected with EPROTONOSUPPORT.
        let (_, mut bad_ver) =
            EncryptedNodeEnvelope::seal_node(&Node::empty_leaf(), lineage, epoch, &dek).unwrap();
        bad_ver[4] = ENVELOPE_VERSION + 1;
        assert_eq!(
            inspect_outer_envelope(&bad_ver),
            Err(Errno::EPROTONOSUPPORT)
        );
    }

    #[test]
    fn lineage_keyring_roundtrip_multi_epoch_forked_and_wrong_key_rejected() {
        let parent_lin = test_lineage(0x01);
        let child_lin = generate_lineage_id().unwrap();
        assert!(!child_lin.is_zero());
        assert_ne!(parent_lin, child_lin);

        let dek_p1 = VolumeDek::generate().unwrap();
        let dek_p2 = VolumeDek::generate().unwrap();
        let dek_c1 = VolumeDek::generate().unwrap();
        let wrapping_dek = VolumeDek::generate().unwrap();

        let mut kr = LineageKeyring::new();
        assert_eq!(kr.insert(parent_lin, 0, dek_p1.clone()), Err(Errno::EINVAL));
        kr.insert(parent_lin, 1, dek_p1.clone()).unwrap();
        kr.insert(parent_lin, 2, dek_p2.clone()).unwrap();
        kr.insert(child_lin, 1, dek_c1.clone()).unwrap();
        assert_eq!(kr.len(), 3);
        assert_eq!(kr.latest_epoch(&parent_lin), Some((2, &dek_p2)));
        assert_eq!(kr.latest_epoch(&child_lin), Some((1, &dek_c1)));
        assert_eq!(format!("{dek_p1:?}"), "VolumeDek(<redacted>)");

        let sealed1 = kr.seal_keyring(child_lin, 2, &wrapping_dek).unwrap();
        let sealed2 = kr.seal_keyring(child_lin, 2, &wrapping_dek).unwrap();
        // Random 12-byte nonce ensures IND-CPA sealing.
        assert_ne!(sealed1, sealed2);
        // No raw DEK bytes leak into the sealed blob.
        assert!(!contains_subslice(&sealed1, dek_p1.as_slice()));
        assert!(!contains_subslice(&sealed1, dek_c1.as_slice()));

        let opened = LineageKeyring::open_keyring(&sealed1, child_lin, 2, &wrapping_dek).unwrap();
        assert_eq!(opened, kr);
        assert_eq!(opened.get(&parent_lin, 1), Some(&dek_p1));
        assert_eq!(opened.get(&parent_lin, 2), Some(&dek_p2));
        assert_eq!(opened.get(&child_lin, 1), Some(&dek_c1));

        // Open envelopes from both historical parent epoch and forked child lineage via keyring.
        let leaf = Node::empty_leaf();
        let (dp, bp) = EncryptedNodeEnvelope::seal_node(&leaf, parent_lin, 1, &dek_p1).unwrap();
        let (dc, bc) = EncryptedNodeEnvelope::seal_node(&leaf, child_lin, 1, &dek_c1).unwrap();
        assert_eq!(
            EncryptedNodeEnvelope::open_node_with_keyring(&dp, &bp, &opened)
                .unwrap()
                .0,
            leaf
        );
        assert_eq!(
            EncryptedNodeEnvelope::open_node_with_keyring(&dc, &bc, &opened)
                .unwrap()
                .0,
            leaf
        );
        let (d_missing, b_missing) =
            EncryptedNodeEnvelope::seal_node(&leaf, child_lin, 9, &wrapping_dek).unwrap();
        assert_eq!(
            EncryptedNodeEnvelope::open_node_with_keyring(&d_missing, &b_missing, &opened),
            Err(Errno::EACCES)
        );

        // Wrong wrapping key, lineage, or epoch rejected.
        assert_eq!(
            LineageKeyring::open_keyring(&sealed1, child_lin, 2, &dek_c1),
            Err(Errno::EIO)
        );
        assert_eq!(
            LineageKeyring::open_keyring(&sealed1, parent_lin, 2, &wrapping_dek),
            Err(Errno::EIO)
        );
        assert_eq!(
            LineageKeyring::open_keyring(&sealed1, child_lin, 3, &wrapping_dek),
            Err(Errno::EIO)
        );
        assert_eq!(
            LineageKeyring::open_keyring(&sealed1, child_lin, 0, &wrapping_dek),
            Err(Errno::EINVAL)
        );

        // Atomic merge rejects conflicting DEK for same (lineage, epoch).
        let mut conflicting = LineageKeyring::new();
        conflicting.insert(parent_lin, 1, dek_c1.clone()).unwrap();
        conflicting.insert(child_lin, 7, wrapping_dek.clone()).unwrap();
        assert_eq!(kr.merge(&conflicting), Err(Errno::EINVAL));
        assert!(!kr.contains(&child_lin, 7)); // untouched on error
    }

    #[test]
    fn encrypted_pack_block_ind_cpa_and_tamper_rejection() {
        let lineage = test_lineage(0xab);
        let epoch = 4;
        let dek = test_dek(0xcd);
        let ctx = PackEncryptionCtx::new(lineage, epoch, dek).unwrap();
        let salt1 = generate_pack_salt().unwrap();
        let salt2 = generate_pack_salt().unwrap();
        let plaintext = vec![0x42u8; 4096];

        let (d0, p0, f0) = seal_encrypted_pack_block(&ctx, &salt1, 0, 0, &plaintext).unwrap();
        let (d1, p1, f1) = seal_encrypted_pack_block(&ctx, &salt1, 1, 0, &plaintext).unwrap();
        let (d2, p2, f2) = seal_encrypted_pack_block(&ctx, &salt2, 0, 0, &plaintext).unwrap();
        assert_eq!(f0, PACK_FLAG_ENC_AES256GCM);
        assert_eq!(f1, PACK_FLAG_ENC_AES256GCM);
        assert_eq!(f2, PACK_FLAG_ENC_AES256GCM);
        assert_eq!(p0.len(), plaintext.len() + PACK_ENC_FRAMING_BYTES as usize);
        assert_eq!(sha384(&p0), d0);

        // IND-CPA: identical plaintext gives distinct digests & ciphertexts across ordinals and salts.
        assert_ne!(d0, d1);
        assert_ne!(d0, d2);
        assert_ne!(p0[40..], p1[40..]);
        assert_ne!(p0[40..], p2[40..]);

        // Round-trip succeeds with matching metadata and raw_len == 0.
        assert_eq!(
            open_encrypted_pack_block(&ctx, 0, f0, 0, &p0).unwrap(),
            plaintext
        );
        assert_eq!(
            open_encrypted_pack_block_verified(&ctx, &d1, Some(1), f1, 0, &p1).unwrap(),
            plaintext
        );
        assert_eq!(
            open_encrypted_pack_block_verified(&ctx, &d2, None, f2, 0, &p2).unwrap(),
            plaintext
        );

        // Non-zero raw_len rejected (no plaintext length leak in clear).
        assert_eq!(
            open_encrypted_pack_block(&ctx, 0, f0, 4096, &p0),
            Err(Errno::EIO)
        );
        // Missing encryption flag rejected.
        assert_eq!(
            open_encrypted_pack_block(&ctx, 0, 0, 0, &p0),
            Err(Errno::EIO)
        );
        // Wrong expected ordinal rejected.
        assert_eq!(
            open_encrypted_pack_block(&ctx, 1, f0, 0, &p0),
            Err(Errno::EIO)
        );
        // Tampered pack_salt fails AEAD.
        let mut bad_salt = p0.clone();
        bad_salt[0] ^= 0x01;
        assert_eq!(
            open_encrypted_pack_block(&ctx, 0, f0, 0, &bad_salt),
            Err(Errno::EIO)
        );
        // Tampered ordinal header fails AEAD even if expected_ordinal adjusted to match.
        let mut bad_ord = p0.clone();
        bad_ord[39] ^= 0x01;
        assert_eq!(
            open_encrypted_pack_block(&ctx, 1, f0, 0, &bad_ord),
            Err(Errno::EIO)
        );
        // Wrong lineage_id, key_epoch, or DEK fails AEAD.
        let wrong_lin = PackEncryptionCtx::new(test_lineage(0xff), epoch, test_dek(0xcd)).unwrap();
        assert_eq!(
            open_encrypted_pack_block(&wrong_lin, 0, f0, 0, &p0),
            Err(Errno::EIO)
        );
        let wrong_epoch =
            PackEncryptionCtx::new(lineage, epoch + 1, test_dek(0xcd)).unwrap();
        assert_eq!(
            open_encrypted_pack_block(&wrong_epoch, 0, f0, 0, &p0),
            Err(Errno::EIO)
        );
        let wrong_dek = PackEncryptionCtx::new(lineage, epoch, test_dek(0xee)).unwrap();
        assert_eq!(
            open_encrypted_pack_block(&wrong_dek, 0, f0, 0, &p0),
            Err(Errno::EIO)
        );
        // Digest mismatch caught before decryption.
        assert_eq!(
            open_encrypted_pack_block_verified(&ctx, &d1, Some(0), f0, 0, &p0),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn rejects_duplicate_internal_separator_child_index() {
        let lineage = test_lineage(0x41);
        let epoch = 1;
        let dek = test_dek(0x42);
        let child_lo = CasDigest([0x10; 48]);
        let child_hi = CasDigest([0x20; 48]);

        // Encoder rejects two distinct separator keys pointing to the same child digest.
        let dup_node = Node::Internal {
            level: 1,
            entries: vec![
                InternalEntry {
                    key: TreeKey::inode_item(1),
                    child: child_lo,
                },
                InternalEntry {
                    key: TreeKey::inode_item(2),
                    child: child_hi,
                },
                InternalEntry {
                    key: TreeKey::inode_item(3),
                    child: child_lo,
                },
            ],
        };
        assert_eq!(
            EncryptedNodeEnvelope::seal_node(&dup_node, lineage, epoch, &dek),
            Err(Errno::EIO)
        );

        // Forged authenticated inner payload with 3 distinct keys pointing to indices [0, 1, 0]
        // (so every declared outer edge IS referenced, yet index 0 is duplicated) MUST fail decode!
        let mut pt = Vec::new();
        pt.push(1u8); // level
        pt.push(0u8); // flags
        pt.extend_from_slice(&3u32.to_be_bytes()); // count = 3
        for (ino, idx) in [(1u64, 0u16), (2u64, 1u16), (3u64, 0u16)] {
            pt.extend_from_slice(&ino.to_be_bytes());
            pt.push(crate::KIND_INODE_ITEM);
            pt.extend_from_slice(&0u16.to_be_bytes());
            pt.extend_from_slice(&idx.to_be_bytes());
        }
        let outer_edges = vec![(child_lo, 0u8), (child_hi, 0u8)];
        let (d, raw) = forge_raw_envelope(
            EnvelopeKind::Node,
            lineage,
            epoch,
            1,
            &outer_edges,
            &[],
            &pt,
            &dek,
        );
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&d, &raw, &dek),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn rejects_zero_lineage_in_cowe_seal_parse_and_keyring() {
        let zero = LineageId::ZERO;
        let epoch = 1;
        let dek = test_dek(0x55);
        let leaf = Node::empty_leaf();
        let root = RootObject {
            format_version: COWFS_FORMAT_VERSION,
            features: ROOT_FEATURE_ACCOUNTING,
            volume_uuid: "vol-zero".into(),
            subvols: BTreeMap::new(),
            next_ino: 2,
            generation: 1,
            parent_root: None,
            allocated_bytes: 0,
            inode_count: 1,
            subvol_catalog: None,
        };
        let levels = BTreeMap::new();

        assert_eq!(
            EncryptedNodeEnvelope::seal_node(&leaf, zero, epoch, &dek),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            EncryptedRootEnvelope::seal_root(&root, zero, epoch, &dek),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            EncryptedRootEnvelope::seal_root_with_levels(&root, &levels, zero, epoch, &dek),
            Err(Errno::EINVAL)
        );
        assert!(PackEncryptionCtx::new(zero, epoch, dek.clone()).is_err());
        assert!(derive_node_key(&dek, zero, epoch).is_err());
        assert!(derive_pack_key(&dek, zero, epoch, &[0x11; 32]).is_err());
        assert!(derive_keyring_key(&dek, zero, epoch).is_err());

        let mut kr = LineageKeyring::new();
        assert_eq!(kr.insert(zero, epoch, dek.clone()), Err(Errno::EINVAL));
        assert!(kr.get(&zero, epoch).is_none());
        assert_eq!(kr.seal_keyring(zero, epoch, &dek), Err(Errno::EINVAL));
        assert_eq!(
            LineageKeyring::open_keyring(&[0u8; 64], zero, epoch, &dek),
            Err(Errno::EINVAL)
        );

        // Forge raw COWE v2 bytes with reserved all-zero origin_lineage_id and verify parsers reject it.
        let valid_lineage = test_lineage(0x66);
        let (_, mut bytes) =
            EncryptedNodeEnvelope::seal_node(&leaf, valid_lineage, epoch, &dek).unwrap();
        bytes[6..22].fill(0);
        let forged_digest = sha384(&bytes);
        assert_eq!(inspect_outer_envelope(&bytes), Err(Errno::EIO));
        assert_eq!(
            inspect_outer_envelope_verified(&forged_digest, &bytes),
            Err(Errno::EIO)
        );
        assert_eq!(
            EncryptedNodeEnvelope::decode_unverified(&bytes),
            Err(Errno::EIO)
        );
        assert_eq!(
            EncryptedNodeEnvelope::open_node(&forged_digest, &bytes, &dek),
            Err(Errno::EIO)
        );
        assert_eq!(
            EncryptedNodeEnvelope::open_node_with_expected_key(
                &forged_digest,
                &bytes,
                zero,
                epoch,
                &dek,
            ),
            Err(Errno::EINVAL)
        );
        // Locked context predicate check.
        let locked = VolumeCryptoContext::locked_encrypted();
        assert!(locked.is_encrypted());
        assert!(locked.is_locked());
        assert!(!VolumeCryptoContext::public_unencrypted().is_locked());
    }
}
