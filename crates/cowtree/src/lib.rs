//! MIT pure-Rust single-map Merkle Copy-on-Write B+tree storage engine (`os-cowtree`, #77).
//!
//! Portable across native hosts and `wasm32-unknown-unknown` with zero DOM, `web-sys`, or
//! `wasm-bindgen` types (`docs/architecture/contract.md` §2.2, §2.15).

pub mod archive;
pub mod arena;
pub mod btree;
pub mod crypto;
pub mod key;
#[cfg(any(test, feature = "test-store"))]
pub mod memory;
pub mod node;
pub mod pack;
pub mod store;
pub mod stream;

use sha2::{Digest as _, Sha256, Sha384};

pub use archive::{
    ARCHIVE_FOOTER_BYTES, ARCHIVE_FOOTER_MAGIC, ARCHIVE_HEADER_BYTES, ARCHIVE_HEADER_MAGIC,
    ARCHIVE_VERSION, ArchiveBlockEntry, ArchiveFooter, ArchiveIndex, ArchiveNodeEntry,
    ArchivePackEntry, ArchiveReader, ArchiveWriter, open_archive_index, probe_archive_footer,
};
pub use arena::{Arena, ArenaConfig, ArenaStats};
pub use btree::{CowTree, TreeOverlay};
pub use crypto::{
    ENVELOPE_EDGE_BYTES, ENVELOPE_EDGE_LEVEL_ANY, ENVELOPE_FIXED_HEADER_BYTES,
    ENVELOPE_INTERNAL_ENTRY_MAX_DELTA, ENVELOPE_KIND_NODE, ENVELOPE_KIND_ROOT,
    ENVELOPE_LEAF_ENTRY_MAX_DELTA, ENVELOPE_MAGIC, ENVELOPE_MAX_BYTES, ENVELOPE_MAX_NODE_BLOCKS,
    ENVELOPE_MAX_NODE_EDGES, ENVELOPE_MAX_ROOT_EDGES, ENVELOPE_NODE_SPLIT_HEADER_BYTES,
    ENVELOPE_NONCE_BYTES, ENVELOPE_ROOT_NODE_LEVEL, ENVELOPE_TAG_BYTES, ENVELOPE_VERSION,
    EncryptedNodeEnvelope, EncryptedRootEnvelope, EnvelopeKind, KEYRING_AAD_DOMAIN,
    KEYRING_ENTRY_BYTES, KEYRING_FIXED_HEADER_BYTES, KEYRING_HKDF_INFO, KEYRING_HKDF_SALT,
    KEYRING_MAGIC, KEYRING_MAX_BYTES, KEYRING_MAX_ENTRIES, KEYRING_VERSION, LineageKeyring,
    NODE_AAD_DOMAIN, NODE_HKDF_INFO, NODE_HKDF_SALT, OuterEnvelopeMeta, PACK_BLOCK_AAD_DOMAIN,
    PACK_HKDF_INFO, PACK_HKDF_SALT, PackEncryptionCtx, VolumeCryptoContext, VolumeDek,
    derive_keyring_key, derive_node_key, derive_pack_key, envelope_aad, generate_lineage_id,
    generate_pack_salt, inspect_outer_envelope, inspect_outer_envelope_verified,
    is_encrypted_envelope, keyring_aad, open_encrypted_pack_block,
    open_encrypted_pack_block_verified, open_encrypted_pack_block_with_keyring, pack_block_aad,
    pack_block_nonce, seal_encrypted_pack_block,
};
pub use key::{
    KIND_DIR_INDEX, KIND_DIR_ITEM, KIND_EXTENT_DATA, KIND_INODE_ITEM, KIND_INODE_REF,
    KIND_ORPHAN_ITEM, KIND_RAW_BLOCK_META, KIND_XATTR_ITEM, RAW_BLOCK_INO, TreeKey,
};
pub use node::{
    ExtentDataValue, InternalEntry, KEY_TAIL_MAX_BYTES, LeafEntry, Node, RAW_VOLUME_MAX_BLOCK_SIZE,
    RAW_VOLUME_MAX_SIZE_BYTES, RAW_VOLUME_META_BYTES, RAW_VOLUME_META_VERSION,
    RAW_VOLUME_MIN_BLOCK_SIZE, ROOT_FEATURE_ACCOUNTING, ROOT_FEATURE_RAW_BLOCK,
    ROOT_FEATURE_SUBVOL_CATALOG, RawVolumeMeta, RootObject, SUBVOL_FIRST_ID, SUBVOL_FLAG_READ_ONLY,
    SUBVOL_TOP_LEVEL_ID, SubvolCatalog, SubvolCatalogEntry,
};
pub use pack::{
    BuiltPack, PackBuilder, PackReader, PackWriter, decode_pack_trailer, encode_encrypted_pack,
    encode_pack, validate_v2_pack_entry, verify_block_digest,
};
pub use store::{
    BlockLoc, CasDigest, CommitRequest, Digest, ERRNO_REKEY_REQUIRED, ForkRequest, GcLockGuard,
    GcRoot, HeadStore, KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KEY_ID_HEX_LEN, KeyEpoch,
    KeyEpochUpdate, LineageId, MAX_ANCESTOR_LINEAGES, MAX_DEK_WRAP_JSON_BYTES,
    MAX_DEK_WRAPS_PER_UPDATE, MAX_REVOKED_RECIPIENT_KIDS, MAX_SEALED_KEYRING_BYTES, OciSha256,
    PACK_ENC_FRAMING_BYTES, PACK_ENC_HEADER_BYTES, PACK_ENC_ORDINAL_BYTES, PACK_ENC_OVERHEAD_BYTES,
    PACK_ENC_SALT_BYTES, PACK_ENC_TAG_BYTES, PACK_FLAG_COMPRESSED, PACK_FLAG_ENC_AES256GCM,
    PACK_KNOWN_FLAGS, PackId, PackIndexEntry, PackMeta, PackStore, PackTrailer,
    ReceiveCommitRequest, RoPinGuard, SnapshotRecord, StoredDekWrap, VolumeEncryptionMeta,
    VolumeEncryptionMode, VolumeHead, VolumeId, WriterLease, WriterLockGuard, WriterMode,
    digest_from_hex, digest_to_hex, is_valid_key_id_hex, lineage_id_from_hex, lineage_id_to_hex,
    oci_sha256_from_hex, oci_sha256_from_prefixed, oci_sha256_to_hex,
    validate_revoked_recipient_kids,
};
pub use stream::{
    FRAME_BLOCK, FRAME_END, FRAME_NODE, STREAM_CHUNK_BYTES, STREAM_FLAG_INCREMENTAL, STREAM_MAGIC,
    STREAM_VERSION, StreamDecoder, StreamEncoder, StreamEvent, StreamHeader,
};

/// On-disk / IndexedDB format version (`contract.md` §2.15, §6).
pub const COWFS_FORMAT_VERSION: u32 = abi::contract::COWFS_FORMAT_VERSION;
/// Root object magic (`OSCOWFS2`, `contract.md` §2.15).
pub const COWFS_ROOT_MAGIC: [u8; 8] = *b"OSCOWFS2";
/// Maximum serialized CoW B+tree node size (`16 KiB`).
pub const NODE_MAX_BYTES: usize = 16 * 1024;
/// Fixed aligned logical data block size (`64 KiB`).
pub const BLOCK_SIZE: u32 = 64 * 1024;
/// Maximum contiguous blocks covered by one `EXTENT_DATA` item (`<= 1 MiB`).
pub const EXTENT_MAX_BLOCKS: u32 = 16;
/// Maximum logical extent length (`1 MiB`).
pub const EXTENT_MAX_BYTES: u32 = BLOCK_SIZE * EXTENT_MAX_BLOCKS;
/// Maximum inline regular-file data stored directly inside a B+tree leaf (`2 KiB`).
pub const INLINE_MAX_BYTES: usize = 2 * 1024;
/// Maximum immutable pack file size (`8 MiB`).
pub const PACK_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Pack trailer & footer magic (`COWP`).
pub const PACK_MAGIC: [u8; 4] = *b"COWP";
/// Pack trailer format version (`COWP` v2).
pub const PACK_VERSION: u16 = 2;

// Fixed wasm32 slab arena budgets (32 MiB total; R7, #77).
pub const ARENA_TREE_LRU_BYTES: usize = 8 * 1024 * 1024;
pub const ARENA_CLEAN_DATA_BYTES: usize = 16 * 1024 * 1024;
pub const ARENA_DIRTY_BYTES: usize = 8 * 1024 * 1024;

/// Compute SHA-384 content address over raw CowTree/CowFS bytes.
pub fn sha384(bytes: &[u8]) -> CasDigest {
    let mut hasher = Sha384::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut digest = [0u8; 48];
    digest.copy_from_slice(&out);
    CasDigest(digest)
}

/// Compute SHA-256 digest strictly for OCI Distribution Specification artifacts (blobs,
/// manifests, configs, layers). Never use for CowTree/CowFS CAS addressing.
pub fn oci_sha256(bytes: &[u8]) -> OciSha256 {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    OciSha256(digest)
}

/// Scrub sensitive plaintext bytes in place using `zeroize` (volatile-barrier clear).
pub fn zeroize_bytes(bytes: &mut [u8]) {
    zeroize::Zeroize::zeroize(bytes);
}
