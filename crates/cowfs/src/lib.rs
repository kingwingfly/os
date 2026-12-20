//! MIT pure-Rust POSIX Copy-on-Write filesystem (`os-cowfs`, #77) layered over `os-cowtree`
//! single-map Merkle CoW B+trees and pluggable [`HeadStore`] / [`PackStore`] backends.
//!
//! Portable across native hosts and `wasm32-unknown-unknown` with zero DOM, `web-sys`, or
//! `wasm-bindgen` dependencies (`docs/architecture/contract.md` §2.2, §2.5, §2.15, §3, §5).

pub mod archive_pack;
pub mod block_store;
pub mod fs;
pub mod fsck;
pub mod gc;
pub mod gpt;
pub mod inode;
pub mod ioctl;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_sqlite;
pub mod oci_client;
pub mod oci_snapshot;
pub mod oci_tar;
pub mod orphan;
pub mod partition;
pub mod raw_lba;
pub mod reencrypt;
pub mod remote;
pub mod replication;
pub use remote::{
    RemoteHeadStore, RemoteHttpReply, RemotePackStore, RemoteVolumeBackend, RemoteVolumeStore,
    RemoteVolumeTransport,
};
pub mod send_recv;
pub mod vfat;

pub use archive_pack::{
    ArchiveHeadStore, ArchivePackStore, CowPackEntry, CowPackEntryKind, CowPackLimits,
    CowPackOptions, CowPackResult, FileRefArchiveReader, SliceArchiveReader, export_archive_pack,
    export_archive_pack_with_crypto, open_archive_cowfs, pack_dir_tree_to_cowpack,
    pack_entries_to_cowpack, pack_entries_to_cowpack_vec,
};
pub use block_store::{
    ARENA_START_OFFSET, BLOCK_STORE_DEFAULT_SECTOR_SIZE, BLOCK_STORE_MAGIC, BLOCK_STORE_MIN_BYTES,
    BLOCK_STORE_VERSION, BlockBacking, BlockStore, DmCryptBlockBacking, MAX_INDEX_BYTES,
    MemBlockBacking, RECORD_HEADER_BYTES, RECORD_KIND_INDEX, RECORD_KIND_NODE, RECORD_KIND_PACK,
    RECORD_MAGIC, RECORD_OVERHEAD_BYTES, RECORD_TRAILER_BYTES, SUPERBLOCK_SIZE,
    SUPERBLOCK_SLOT_0_OFFSET, SUPERBLOCK_SLOT_1_OFFSET, SyncBlockBacking, format_block_store,
    open_block_store,
};
pub use cowtree::store::{
    BlockLoc, CasDigest, CommitRequest, Digest, ERRNO_REKEY_REQUIRED, ForkRequest, GcLockGuard,
    GcRoot, HeadStore, KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KEY_ID_HEX_LEN, KeyEpoch,
    KeyEpochUpdate, LineageId, MAX_ANCESTOR_LINEAGES, MAX_DEK_WRAP_JSON_BYTES,
    MAX_DEK_WRAPS_PER_UPDATE, MAX_REVOKED_RECIPIENT_KIDS, MAX_SEALED_KEYRING_BYTES, OciSha256,
    PACK_ENC_FRAMING_BYTES, PACK_ENC_HEADER_BYTES, PACK_ENC_ORDINAL_BYTES, PACK_ENC_OVERHEAD_BYTES,
    PACK_ENC_SALT_BYTES, PACK_ENC_TAG_BYTES, PACK_FLAG_COMPRESSED, PACK_FLAG_ENC_AES256GCM,
    PACK_KNOWN_FLAGS, PackId, PackIndexEntry, PackMeta, PackStore, PackTrailer,
    ReceiveCommitRequest, RoPinGuard, SnapshotRecord, StoredDekWrap, VolumeEncryptionMeta,
    VolumeEncryptionMode, VolumeHead, VolumeId, WriterLease, WriterLockGuard, WriterMode,
};
pub use cowtree::{
    ARENA_CLEAN_DATA_BYTES, ARENA_DIRTY_BYTES, ARENA_TREE_LRU_BYTES, ArenaConfig, ArenaStats,
    BLOCK_SIZE, COWFS_FORMAT_VERSION, COWFS_ROOT_MAGIC, ENVELOPE_EDGE_BYTES,
    ENVELOPE_EDGE_LEVEL_ANY, ENVELOPE_FIXED_HEADER_BYTES, ENVELOPE_INTERNAL_ENTRY_MAX_DELTA,
    ENVELOPE_KIND_NODE, ENVELOPE_KIND_ROOT, ENVELOPE_LEAF_ENTRY_MAX_DELTA, ENVELOPE_MAGIC,
    ENVELOPE_MAX_BYTES, ENVELOPE_MAX_NODE_BLOCKS, ENVELOPE_MAX_NODE_EDGES, ENVELOPE_MAX_ROOT_EDGES,
    ENVELOPE_NODE_SPLIT_HEADER_BYTES, ENVELOPE_NONCE_BYTES, ENVELOPE_ROOT_NODE_LEVEL,
    ENVELOPE_TAG_BYTES, ENVELOPE_VERSION, EXTENT_MAX_BLOCKS, EXTENT_MAX_BYTES,
    EncryptedNodeEnvelope, EncryptedRootEnvelope, EnvelopeKind, INLINE_MAX_BYTES,
    KEY_TAIL_MAX_BYTES, KEYRING_AAD_DOMAIN, KEYRING_ENTRY_BYTES, KEYRING_FIXED_HEADER_BYTES,
    KEYRING_HKDF_INFO, KEYRING_HKDF_SALT, KEYRING_MAGIC, KEYRING_MAX_BYTES, KEYRING_MAX_ENTRIES,
    KEYRING_VERSION, KIND_RAW_BLOCK_META, LineageKeyring, NODE_AAD_DOMAIN, NODE_HKDF_INFO,
    NODE_HKDF_SALT, NODE_MAX_BYTES, OuterEnvelopeMeta, PACK_BLOCK_AAD_DOMAIN, PACK_HKDF_INFO,
    PACK_HKDF_SALT, PACK_MAGIC, PACK_MAX_BYTES, PACK_VERSION, PackBuilder, PackEncryptionCtx,
    PackReader, PackWriter, RAW_BLOCK_INO, ROOT_FEATURE_ACCOUNTING, ROOT_FEATURE_RAW_BLOCK,
    ROOT_FEATURE_SUBVOL_CATALOG, RawVolumeMeta, SUBVOL_FIRST_ID, SUBVOL_FLAG_READ_ONLY,
    SUBVOL_TOP_LEVEL_ID, SubvolCatalog, SubvolCatalogEntry, VolumeCryptoContext, VolumeDek, derive_keyring_key, derive_node_key,
    derive_pack_key, digest_from_hex, digest_to_hex, encode_encrypted_pack, envelope_aad,
    generate_lineage_id, generate_pack_salt, inspect_outer_envelope,
    inspect_outer_envelope_verified, is_encrypted_envelope, is_valid_key_id_hex, keyring_aad,
    lineage_id_from_hex, lineage_id_to_hex, oci_sha256, oci_sha256_from_hex,
    oci_sha256_from_prefixed, oci_sha256_to_hex, open_encrypted_pack_block,
    open_encrypted_pack_block_verified, open_encrypted_pack_block_with_keyring, pack_block_aad,
    pack_block_nonce, seal_encrypted_pack_block, sha384, validate_revoked_recipient_kids,
};
pub use fs::{
    AMUTABLE_LAYOUT_VERSION, CowFs, CowFsClock, CowFsConfig, CowFsOpenMode, DEFAULT_SUBVOL,
    DIRTY_COMMIT_DEADLINE_SECS, ROOT_INO, VALID_COWFS_ROLES, VALID_REPART_TYPES,
    XATTR_COWFS_ETC_SHA384, XATTR_COWFS_LABEL, XATTR_COWFS_LAYOUT_VERSION, XATTR_COWFS_ROLE,
    XATTR_REPART_FACTORY_RESET, XATTR_REPART_SIZE_BYTES, XATTR_REPART_TYPE, XATTR_REPART_UUID,
    is_valid_cowfs_role, is_valid_repart_type, is_valid_sha384_hex,
};
pub use fsck::{
    FsckReport, verify_archive_file, verify_root_reachable, verify_snapshot, verify_volume,
    verify_volume_strict,
};
pub use gc::{GcReport, collect_garbage, collect_garbage_with_grace};
pub use gpt::{
    GPT_ALIGN_BYTES, GPT_ALIGN_LBAS, GPT_ATTR_FACTORY_RESET, GPT_ATTR_NO_AUTO, GPT_ATTR_READ_ONLY,
    GPT_BLOCK_ALIGN_LBAS, GPT_ENTRY_ARRAY_LBAS, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE,
    GPT_FIRST_USABLE_LBA, GPT_HEADER_SIZE, GPT_MIN_DISK_LBAS, GPT_NAME_MAX_UTF16_UNITS,
    GPT_REVISION_1_0, GPT_SECTOR_SIZE, GPT_SIGNATURE, GPT_TYPE_ESP, GPT_TYPE_HOME,
    GPT_TYPE_LINUX_GENERIC, GPT_TYPE_LUKS, GPT_TYPE_OS_ESP, GPT_TYPE_ROOT, GPT_TYPE_ROOT_ARM64,
    GPT_TYPE_SWAP, GPT_TYPE_USR, GPT_TYPE_USR_ARM64, GPT_TYPE_VAR, GptDiagnostic, GptDisk, GptGuid,
    GptPartition, GptPartitionSpec, GptPlanAction, GptPlanEntry, SliceBlockBacking, crc32_ieee,
};
pub use ioctl::{CowFsVolumeDevice, cowfs_ioctl_mounted};
pub use partition::{
    MemRawBlockDevice, PartitionBlockDevice, PartitionableBlockDevice, VolumeDeviceBlockBacking,
    apply_mount_subvol_options, diagnose_gpt_async, dm_geometry, open_cowfs_on_block_device,
    open_gpt_async, probe_block_device, probe_dm_device, probe_header_bytes, read_raw_exact,
    resolve_mount_subvol_name, write_gpt_async, write_raw_aligned,
};
pub use oci_client::{
    BearerChallenge, OciClient, OciHttpReply, OciTransport, attach_pqc_signature,
    mirror_oci_artifact, parse_www_authenticate, verify_pqc_referrers,
};
pub use oci_snapshot::{
    BLOCKDIR_MAGIC, COWFS_PACK_ID_ANNOTATION, NODEPACK_MAGIC, OciPushOptions,
    OciSnapshotHeadStore, OciSnapshotPackStore, decode_blockdir, decode_nodepack, encode_blockdirs,
    encode_nodepacks, open_oci_snapshot_cowfs, pull_cowfs_snapshot, push_cowfs_snapshot,
};
pub use oci_tar::{
    OciExportedLayer, OciExportedLayerMeta, OciImportReport, OciTarExportOptions,
    OciTarImportOptions, OciTarLayerInput, SetuidPolicy, SymlinkPolicy, build_oci_image_config,
    build_oci_image_manifest, export_and_push_oci_image, export_cowfs_oci_tar_layer,
    export_cowfs_oci_tar_layer_to_writer, import_oci_tar_layers, import_oci_tar_layers_into_cowfs,
};
pub use raw_lba::{
    FenceValidator, RawBlockConfig, RawBlockFencingState, RawBlockInfo, RawBlockOpenMode,
    RawBlockVolume, RawBlockVolumeDevice,
};
pub use reencrypt::{
    ReencryptReport, ReencryptedVolumeTree, reencrypt_volume_store, reencrypt_volume_tree,
};
pub use replication::{
    FAILOVER_PROMOTION_VERSION, FailoverPromotionPayload, MAX_REPLICATION_CHUNKS,
    MemoryRegionReplicaStore, REPLICATION_MANIFEST_VERSION, RegionChunkStore, RegionRole,
    ReplicaRegionState, ReplicatedSnapshotRef, ReplicationApplyReport, ReplicationChunkEntry,
    ReplicationChunkKind, ReplicationTrustAnchor, SignedFailoverPromotion,
    SnapshotReplicationManifest, SnapshotReplicationPayload, WrappedDekMetadata,
    apply_replicated_snapshot, build_replication_payload_from_cowfs, compute_chunks_merkle_digest,
    failover_promotion_transcript, plan_incremental_delta, promote_replica_to_primary,
    replication_manifest_transcript, verify_failover_promotion, verify_replication_manifest,
};
#[cfg(any(feature = "signing", test))]
pub use replication::{sign_failover_promotion, sign_replication_manifest};
pub use send_recv::{
    FileRefSink, FileRefSource, ReceiveTarget, SliceSource, StreamSink, StreamSource, VecSink,
    receive_snapshot, send_snapshot, send_snapshot_with_crypto,
};
pub use vfat::{FAT32_MAX_CLUSTERS, FAT32_MIN_CLUSTERS, VfatBpb, VfatFs};
