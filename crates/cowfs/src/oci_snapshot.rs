//! Native `cowfs` Snapshot Artifact v2 (`application/vnd.os.cowfs.snapshot.v1`) over the immutable
//! `COWP` v2 pack store (`docs/architecture/contract.md` §2.15; #81).
//!
//! - Zero byte-format conversion: `COWP` v2 packs (addressed internally by 48-byte SHA-384
//!   `CasDigest` / `PackId`) are pushed and pulled verbatim as OCI blobs addressed by their real
//!   `OciSha256` (`sha256:<64-hex>`), with an explicit manifest-authenticated
//!   `org.os.cowfs.pack_id` annotation binding each `(CasDigest <-> OciSha256)` pair.
//! - Deterministic binary `NodePack` (`COWNP2\0\0`) and `BlockDir` (`COWBD2\0\0`) enable lazy
//!   read-only mounting with **zero `COWP` data packs fetched at mount** and bounded `<= 1 MiB`
//!   SHA-384-verified HTTP `Range` reads.
//! - Large volumes shard automatically into an OCI Image Index (`application/vnd.oci.image.index.v1+json`)
//!   of self-contained shard manifests with zero origin hostnames or external URLs.

use crate::fs::{AsyncMutex, CowFs, CowFsConfig, CowFsOpenMode};
use crate::inode::ExtentDataValue;
use crate::oci_client::{OciClient, OciTransport, verify_pqc_referrers_dual_at};
use abi::Errno;
use abi::contract::{Durability, WriterModel};
use abi::fs::Timespec;
use abi::registry::{CowfsOciPullResp, CowfsOciPushResp};
use cowtree::pack::{
    PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer, decode_pack_trailer_bytes,
    verify_block_digest,
};
use cowtree::{
    BlockLoc, COWFS_FORMAT_VERSION, CasDigest, CommitRequest, Digest, ENVELOPE_EDGE_LEVEL_ANY,
    ENVELOPE_ROOT_NODE_LEVEL, EXTENT_MAX_BYTES, EnvelopeKind, ForkRequest, GcLockGuard, GcRoot,
    HeadStore, KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KIND_EXTENT_DATA, KeyEpoch,
    KeyEpochUpdate, LineageId,
    NODE_MAX_BYTES, Node, OciSha256, PACK_ENC_FRAMING_BYTES, PACK_FLAG_ENC_AES256GCM,
    PACK_MAX_BYTES, PackId, PackMeta, PackStore, PackTrailer, ReceiveCommitRequest, RoPinGuard,
    RootObject, SnapshotRecord, VolumeCryptoContext, VolumeEncryptionMeta, VolumeEncryptionMode,
    VolumeHead, VolumeId, WriterLease, WriterMode, digest_from_hex, digest_to_hex,
    inspect_outer_envelope_verified, is_encrypted_envelope, lineage_id_from_hex,
    lineage_id_to_hex, oci_sha256, oci_sha256_from_prefixed, sha384,
};
use os_oci::{
    COWFS_BLOCKDIR_LAYER_MEDIA_TYPE, COWFS_NODEPACK_LAYER_MEDIA_TYPE, COWFS_PACK_LAYER_MEDIA_TYPE,
    COWFS_SNAPSHOT_ARTIFACT_TYPE, COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE,
    COWFS_SNAPSHOT_SHARD_ARTIFACT_TYPE, CowfsSnapshotConfig, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, OciDescriptor, OciImageIndex, OciImageManifest,
};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use vfs::{BoxFuture, Result};

/// Magic header for `NodePack` blobs (`COWNP2\0\0`, SHA-384 `CasDigest` entries).
pub const NODEPACK_MAGIC: [u8; 8] = *b"COWNP2\0\0";
/// Magic header for `BlockDir` blobs (`COWBD2\0\0`, SHA-384 `CasDigest` entries).
pub const BLOCKDIR_MAGIC: [u8; 8] = *b"COWBD2\0\0";
/// Manifest descriptor annotation binding an OCI `COWP` pack layer's `OciSha256` to its
/// CowFS SHA-384 `CasDigest` (`PackId`).
pub const COWFS_PACK_ID_ANNOTATION: &str = "org.os.cowfs.pack_id";
/// Authoritative OCI manifest/index annotation recording the snapshot encryption mode
/// (`"encrypted"` or `"public_unencrypted"`).
pub const COWFS_ENCRYPTION_MODE_ANNOTATION: &str = "org.os.cowfs.encryption_mode";
/// Authoritative OCI manifest/index annotation recording the 32-char lowercase hex
/// `origin_lineage_id` of an `"encrypted"` Option 2 snapshot artifact.
pub const COWFS_ORIGIN_LINEAGE_ID_ANNOTATION: &str = "org.os.cowfs.origin_lineage_id";
/// Authoritative OCI manifest/index annotation recording the canonical decimal `key_epoch`
/// (`>= 1`) of an `"encrypted"` Option 2 snapshot artifact's root envelope.
pub const COWFS_KEY_EPOCH_ANNOTATION: &str = "org.os.cowfs.key_epoch";
/// Annotation value for encrypted Option 2 snapshots (`COWE` v2 + IND-CPA `COWP` v2).
pub const ENCRYPTION_MODE_ENCRYPTED: &str = "encrypted";
/// Annotation value for explicit opt-in unencrypted snapshots (`PublicUnencrypted`).
pub const ENCRYPTION_MODE_PUBLIC_UNENCRYPTED: &str = "public_unencrypted";
pub const SNAPSHOT_ARTIFACT_FORMAT: &str = "os.cowfs.snapshot";
pub const SNAPSHOT_ARTIFACT_VERSION: u32 = 2;
const NODEPACK_VERSION: u16 = 2;
const BLOCKDIR_VERSION: u16 = 2;
const NODEPACK_MAX_SHARD_BYTES: usize = 4 * 1024 * 1024;
const BLOCKDIR_MAX_SHARD_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for [`push_cowfs_snapshot`].
#[derive(Clone, Debug)]
pub struct OciPushOptions {
    /// Maximum `COWP` pack layers per shard manifest (default `128`).
    pub max_layers_per_shard: usize,
    /// Emit an OCI Image Index even if all packs fit in a single shard.
    pub force_index: bool,
    /// Optional extra annotations merged into the top-level manifest/index so staged kubelet
    /// attempts receive an attempt-unique manifest digest while `COWP` packs stay deduplicated.
    /// Attempting to spoof `org.os.cowfs.{encryption_mode,origin_lineage_id,key_epoch}` is
    /// rejected with `Errno::EINVAL`.
    pub extra_annotations: BTreeMap<String, String>,
    /// Explicit opt-in required to export a `PublicUnencrypted` volume as plaintext OCI layers.
    ///
    /// **Locked policy**: setting `allow_public_unencrypted = true` when exporting an `Encrypted`
    /// volume is rejected fail-closed with `Errno::EACCES` (an encrypted volume MUST stay
    /// encrypted in OCI layers and is NEVER silently decrypted or downgraded).
    pub allow_public_unencrypted: bool,
    /// When `true` (the default), unannotated legacy local volumes (`VolumeHead.encryption == None`)
    /// are rejected fail-closed with `Errno::EACCES` even if `allow_public_unencrypted == true`;
    /// plaintext export requires BOTH `allow_public_unencrypted == true` AND an explicit
    /// `PublicUnencrypted` volume head (set `strict_encryption_policy = false` only for explicit
    /// migration of legacy unannotated local volumes alongside `allow_public_unencrypted = true`).
    pub strict_encryption_policy: bool,
    /// Optional mandatory 48-byte cowtree Merkle root head SHA-384 (`#134` R2-H10).
    /// When set, `push_pinned_snapshot` fails closed (`Errno::ESTALE`) inside the GC lock if the
    /// pinned `VolumeHead.root` differs before uploading any packs.
    pub expected_root_digest: Option<Digest>,
}

impl Default for OciPushOptions {
    fn default() -> Self {
        Self {
            max_layers_per_shard: 128,
            force_index: false,
            extra_annotations: BTreeMap::new(),
            allow_public_unencrypted: false,
            strict_encryption_policy: true,
            expected_root_digest: None,
        }
    }
}

impl OciPushOptions {
    /// Strict Wave E push options (identical to [`Default::default`]).
    pub fn strict() -> Self {
        Self::default()
    }
}

/// Wave E encryption policy options for [`pull_cowfs_snapshot_with_options`],
/// [`pull_cowfs_snapshot_to_remote`], and [`open_oci_snapshot_cowfs_with_options`].
#[derive(Clone, Debug, Default)]
pub struct OciPullOptions {
    /// Explicitly allow importing or lazily mounting `public_unencrypted` (or legacy unannotated)
    /// plaintext OCI snapshots. Defaults to `false` (fail closed with `Errno::EACCES` against
    /// plaintext downgrade).
    pub allow_public_unencrypted: bool,
    /// Optional Wave E [`VolumeCryptoContext`] for authenticated verification during pull (when
    /// `None`, encrypted snapshots undergo strict Option 2 zero-knowledge `fsck` verification) or
    /// lazy decryption during mount.
    pub crypto: Option<VolumeCryptoContext>,
    /// Optional signed [`KeyEpochUpdate`] establishing the imported snapshot's
    /// `(origin_lineage_id, key_epoch)` on an empty remote destination volume (`generation == 0`)
    /// via `Op::InitVolumeMode { mode: Encrypted, initial_epoch: Some(update) }` BEFORE
    /// `BeginReceive` / staging envelopes (Wave E H8). When supplied, its
    /// `(origin_lineage_id, new_key_epoch)` MUST exactly match the validated OCI manifest
    /// annotations (`Errno::EINVAL` otherwise).
    pub initial_epoch: Option<KeyEpochUpdate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedSnapshotEncryption {
    Encrypted {
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
    },
    PublicUnencrypted,
    LegacyUnannotated,
}

impl ParsedSnapshotEncryption {
    const fn is_encrypted(self) -> bool {
        matches!(self, Self::Encrypted { .. })
    }

    fn to_meta(self) -> Result<Option<VolumeEncryptionMeta>> {
        match self {
            Self::Encrypted {
                origin_lineage_id,
                key_epoch,
            } => Ok(Some(VolumeEncryptionMeta::encrypted(
                origin_lineage_id,
                key_epoch,
            )?)),
            Self::PublicUnencrypted => Ok(Some(VolumeEncryptionMeta::public_unencrypted())),
            Self::LegacyUnannotated => Ok(None),
        }
    }
}

fn is_reserved_encryption_annotation(key: &str) -> bool {
    matches!(
        key,
        COWFS_ENCRYPTION_MODE_ANNOTATION
            | COWFS_ORIGIN_LINEAGE_ID_ANNOTATION
            | COWFS_KEY_EPOCH_ANNOTATION
    )
}

fn parse_encryption_annotations(
    ann: Option<&BTreeMap<String, String>>,
) -> Result<ParsedSnapshotEncryption> {
    let mode = ann
        .and_then(|a| a.get(COWFS_ENCRYPTION_MODE_ANNOTATION))
        .map(String::as_str);
    let lineage_raw = ann
        .and_then(|a| a.get(COWFS_ORIGIN_LINEAGE_ID_ANNOTATION))
        .map(String::as_str);
    let epoch_raw = ann
        .and_then(|a| a.get(COWFS_KEY_EPOCH_ANNOTATION))
        .map(String::as_str);

    match mode {
        Some(ENCRYPTION_MODE_ENCRYPTED) => {
            let lin_str = lineage_raw.ok_or(Errno::EINVAL)?;
            let origin_lineage_id = lineage_id_from_hex(lin_str)?;
            if origin_lineage_id.is_zero() {
                return Err(Errno::EINVAL);
            }
            let ep_str = epoch_raw.ok_or(Errno::EINVAL)?;
            let key_epoch = ep_str.parse::<KeyEpoch>().map_err(|_| Errno::EINVAL)?;
            if key_epoch < KEY_EPOCH_INITIAL || key_epoch.to_string() != ep_str {
                return Err(Errno::EINVAL);
            }
            Ok(ParsedSnapshotEncryption::Encrypted {
                origin_lineage_id,
                key_epoch,
            })
        }
        Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED) => {
            if lineage_raw.is_some() || epoch_raw.is_some() {
                return Err(Errno::EINVAL);
            }
            Ok(ParsedSnapshotEncryption::PublicUnencrypted)
        }
        Some(_) => Err(Errno::EINVAL),
        None => {
            if lineage_raw.is_some() || epoch_raw.is_some() {
                return Err(Errno::EINVAL);
            }
            Ok(ParsedSnapshotEncryption::LegacyUnannotated)
        }
    }
}

fn encryption_annotations(enc: ParsedSnapshotEncryption) -> BTreeMap<String, String> {
    let mut ann = BTreeMap::new();
    match enc {
        ParsedSnapshotEncryption::Encrypted {
            origin_lineage_id,
            key_epoch,
        } => {
            ann.insert(
                COWFS_ENCRYPTION_MODE_ANNOTATION.into(),
                ENCRYPTION_MODE_ENCRYPTED.into(),
            );
            ann.insert(
                COWFS_ORIGIN_LINEAGE_ID_ANNOTATION.into(),
                lineage_id_to_hex(&origin_lineage_id),
            );
            ann.insert(COWFS_KEY_EPOCH_ANNOTATION.into(), key_epoch.to_string());
        }
        ParsedSnapshotEncryption::PublicUnencrypted
        | ParsedSnapshotEncryption::LegacyUnannotated => {
            ann.insert(
                COWFS_ENCRYPTION_MODE_ANNOTATION.into(),
                ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into(),
            );
        }
    }
    ann
}

fn validate_pack_trailer_for_mode(trailer: &PackTrailer, is_encrypted: bool) -> Result<()> {
    if is_encrypted {
        if trailer.key_epoch < KEY_EPOCH_INITIAL || trailer.origin_lineage_id.is_zero() {
            return Err(Errno::EACCES);
        }
        for e in &trailer.entries {
            if e.flags != PACK_FLAG_ENC_AES256GCM
                || e.raw_len != 0
                || e.len <= PACK_ENC_FRAMING_BYTES
                || e.len > EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES
            {
                return Err(Errno::EACCES);
            }
        }
    } else {
        if trailer.key_epoch != KEY_EPOCH_UNENCRYPTED || !trailer.origin_lineage_id.is_zero() {
            return Err(Errno::EACCES);
        }
        for e in &trailer.entries {
            if e.flags != 0 || e.raw_len == 0 || e.raw_len != e.len || e.len > EXTENT_MAX_BYTES {
                return Err(Errno::EACCES);
            }
        }
    }
    Ok(())
}

/// Encode `(digest, raw_node_bytes)` pairs into one or more deterministic `<= 4 MiB` `COWNP2\0\0`
/// `NodePack` shards with entries sorted strictly ascending by digest.
pub fn encode_nodepacks(mut nodes: Vec<(Digest, Vec<u8>)>) -> Result<Vec<Vec<u8>>> {
    nodes.sort_by_key(|a| a.0);
    nodes.dedup_by(|a, b| a.0 == b.0);
    let mut shards: Vec<Vec<u8>> = Vec::new();
    let mut batch: Vec<(Digest, Vec<u8>)> = Vec::new();
    let mut cur_len = 8 + 2 + 4;
    for (digest, bytes) in nodes {
        if bytes.len() > NODE_MAX_BYTES {
            return Err(Errno::EFBIG);
        }
        let entry_len = CasDigest::LEN + 4 + bytes.len();
        if !batch.is_empty() && cur_len + entry_len > NODEPACK_MAX_SHARD_BYTES {
            shards.push(encode_single_nodepack(&batch)?);
            batch.clear();
            cur_len = 8 + 2 + 4;
        }
        batch.push((digest, bytes));
        cur_len += entry_len;
    }
    if !batch.is_empty() || shards.is_empty() {
        shards.push(encode_single_nodepack(&batch)?);
    }
    Ok(shards)
}

fn encode_single_nodepack(entries: &[(Digest, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&NODEPACK_MAGIC);
    out.extend_from_slice(&NODEPACK_VERSION.to_be_bytes());
    let count = u32::try_from(entries.len()).map_err(|_| Errno::EFBIG)?;
    out.extend_from_slice(&count.to_be_bytes());
    for (digest, bytes) in entries {
        let len = u32::try_from(bytes.len()).map_err(|_| Errno::EFBIG)?;
        out.extend_from_slice(digest.as_slice());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Decode and SHA-384-verify a `COWNP2\0\0` `NodePack` blob.
pub fn decode_nodepack(bytes: &[u8]) -> Result<Vec<(Digest, Vec<u8>)>> {
    if bytes.len() < 14 || bytes[0..8] != NODEPACK_MAGIC {
        return Err(Errno::EIO);
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != NODEPACK_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let count = u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let mut cursor = 14usize;
    let mut out = Vec::with_capacity(count.min(4096));
    let mut prev: Option<Digest> = None;
    for _ in 0..count {
        let entry_hdr_end = cursor.checked_add(CasDigest::LEN + 4).ok_or(Errno::EIO)?;
        if entry_hdr_end > bytes.len() {
            return Err(Errno::EIO);
        }
        let digest =
            CasDigest::from_slice(&bytes[cursor..cursor + CasDigest::LEN]).map_err(|_| Errno::EIO)?;
        cursor += CasDigest::LEN;
        if let Some(p) = prev
            && digest <= p
        {
            return Err(Errno::EIO);
        }
        prev = Some(digest);
        let len = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let data_end = cursor.checked_add(len).ok_or(Errno::EIO)?;
        if len > NODE_MAX_BYTES || data_end > bytes.len() {
            return Err(Errno::EIO);
        }
        let raw = bytes[cursor..data_end].to_vec();
        cursor = data_end;
        if sha384(&raw) != digest {
            return Err(Errno::EIO);
        }
        out.push((digest, raw));
    }
    if cursor != bytes.len() {
        return Err(Errno::EIO);
    }
    Ok(out)
}

/// Encode `(block_digest, BlockLoc)` entries into one or more deterministic `<= 4 MiB` `COWBD2\0\0`
/// `BlockDir` shards with entries sorted strictly ascending by `block_digest`.
pub fn encode_blockdirs(
    pack_ids: &[Digest],
    mut entries: Vec<(Digest, u32, u32, u32)>,
) -> Result<Vec<Vec<u8>>> {
    entries.sort_by_key(|a| a.0);
    entries.dedup_by(|a, b| a.0 == b.0);
    let header_len = 8 + 2 + 4 + pack_ids.len() * CasDigest::LEN + 4;
    if header_len >= BLOCKDIR_MAX_SHARD_BYTES {
        return Err(Errno::EFBIG);
    }
    const ENTRY_BYTES: usize = CasDigest::LEN + 12; // 60
    let max_entries_per_shard = ((BLOCKDIR_MAX_SHARD_BYTES - header_len) / ENTRY_BYTES).max(1);
    if entries.is_empty() {
        return Ok(vec![encode_single_blockdir(pack_ids, &[])?]);
    }
    let mut shards = Vec::new();
    for chunk in entries.chunks(max_entries_per_shard) {
        shards.push(encode_single_blockdir(pack_ids, chunk)?);
    }
    Ok(shards)
}

fn encode_single_blockdir(
    pack_ids: &[Digest],
    entries: &[(Digest, u32, u32, u32)],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(
        18 + pack_ids.len() * CasDigest::LEN + entries.len() * (CasDigest::LEN + 12),
    );
    out.extend_from_slice(&BLOCKDIR_MAGIC);
    out.extend_from_slice(&BLOCKDIR_VERSION.to_be_bytes());
    let pcount = u32::try_from(pack_ids.len()).map_err(|_| Errno::EFBIG)?;
    out.extend_from_slice(&pcount.to_be_bytes());
    for pid in pack_ids {
        out.extend_from_slice(pid.as_slice());
    }
    let ecount = u32::try_from(entries.len()).map_err(|_| Errno::EFBIG)?;
    out.extend_from_slice(&ecount.to_be_bytes());
    for (bdig, pack_idx, offset, len) in entries {
        out.extend_from_slice(bdig.as_slice());
        out.extend_from_slice(&pack_idx.to_be_bytes());
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
    }
    Ok(out)
}

/// Decode a `COWBD2\0\0` `BlockDir` blob into plaintext `(block_digest, BlockLoc)` mappings.
pub fn decode_blockdir(bytes: &[u8]) -> Result<Vec<(Digest, BlockLoc)>> {
    decode_blockdir_with_mode(bytes, false)
}

/// Decode a `COWBD2\0\0` `BlockDir` blob using the manifest-authenticated encryption mode
/// (`encrypted = true` populates `flags = PACK_FLAG_ENC_AES256GCM, raw_len = 0`).
pub fn decode_blockdir_with_mode(bytes: &[u8], encrypted: bool) -> Result<Vec<(Digest, BlockLoc)>> {
    if bytes.len() < 18 || bytes[0..8] != BLOCKDIR_MAGIC {
        return Err(Errno::EIO);
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != BLOCKDIR_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let pack_count = u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let mut cursor = 14usize;
    let packs_bytes = pack_count.checked_mul(CasDigest::LEN).ok_or(Errno::EIO)?;
    let packs_end = cursor
        .checked_add(packs_bytes)
        .and_then(|v| v.checked_add(4))
        .ok_or(Errno::EIO)?;
    if packs_end > bytes.len() {
        return Err(Errno::EIO);
    }
    let mut pack_ids = Vec::with_capacity(pack_count);
    for _ in 0..pack_count {
        let d =
            CasDigest::from_slice(&bytes[cursor..cursor + CasDigest::LEN]).map_err(|_| Errno::EIO)?;
        cursor += CasDigest::LEN;
        pack_ids.push(PackId(digest_to_hex(&d)));
    }
    let entry_count = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
    cursor += 4;
    let entries_bytes = entry_count
        .checked_mul(CasDigest::LEN + 12)
        .ok_or(Errno::EIO)?;
    if cursor.checked_add(entries_bytes) != Some(bytes.len()) {
        return Err(Errno::EIO);
    }
    let mut out = Vec::with_capacity(entry_count.min(4096));
    let mut prev: Option<Digest> = None;
    for _ in 0..entry_count {
        let bdig =
            CasDigest::from_slice(&bytes[cursor..cursor + CasDigest::LEN]).map_err(|_| Errno::EIO)?;
        cursor += CasDigest::LEN;
        if let Some(p) = prev
            && bdig <= p
        {
            return Err(Errno::EIO);
        }
        prev = Some(bdig);
        let pack_idx = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let offset = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap());
        cursor += 4;
        let len = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap());
        cursor += 4;
        let pack_id = pack_ids.get(pack_idx).ok_or(Errno::EIO)?.clone();
        let loc = if encrypted {
            BlockLoc {
                pack_id,
                offset,
                len,
                raw_len: 0,
                flags: PACK_FLAG_ENC_AES256GCM,
            }
        } else {
            BlockLoc {
                pack_id,
                offset,
                len,
                raw_len: len,
                flags: 0,
            }
        };
        loc.validate()?;
        out.push((bdig, loc));
    }
    Ok(out)
}

async fn upload_blob_if_missing<T: OciTransport>(
    client: &OciClient<T>,
    repo: &str,
    bytes: &[u8],
) -> Result<(String, u64, bool)> {
    let digest = oci_sha256(bytes).to_prefixed();
    let size = bytes.len() as u64;
    if client.head_blob(repo, &digest).await?.is_some() {
        return Ok((digest, size, false));
    }
    client.put_blob_monolithic(repo, &digest, bytes).await?;
    Ok((digest, size, true))
}

/// Push a pinned `cowfs` volume head or named snapshot to an OCI Distribution v1.1 registry
/// as a zero-conversion `application/vnd.os.cowfs.snapshot.v1` artifact (single manifest or
/// sharded OCI Image Index).
#[allow(clippy::too_many_arguments)]
pub async fn push_cowfs_snapshot<H: HeadStore, P: PackStore, T: OciTransport>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    snapshot: Option<&str>,
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    opts: OciPushOptions,
) -> Result<CowfsOciPushResp> {
    push_cowfs_snapshot_pinned(
        head_store, pack_store, volume, None, snapshot, client, repo, reference, opts,
    )
    .await
}

/// Push a `cowfs` volume or snapshot with an optional pinned read-only [`VolumeHead`].
#[allow(clippy::too_many_arguments)]
pub async fn push_cowfs_snapshot_pinned<H: HeadStore, P: PackStore, T: OciTransport>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    exact_head: Option<&VolumeHead>,
    snapshot: Option<&str>,
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    opts: OciPushOptions,
) -> Result<CowfsOciPushResp> {
    if let Some(ver) = head_store.format_version().await?
        && ver != COWFS_FORMAT_VERSION
    {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let _gc = head_store.acquire_gc_lock(false).await?;
    let (head, pin) = head_store.pin_view(volume, snapshot, exact_head).await?;
    let res = push_pinned_snapshot(
        head_store, pack_store, volume, &head, client, repo, reference, opts,
    )
    .await;
    if let Some(p) = pin {
        let _ = head_store.unpin_ro_root(p).await;
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn push_pinned_snapshot<H: HeadStore, P: PackStore, T: OciTransport>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    head: &VolumeHead,
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    opts: OciPushOptions,
) -> Result<CowfsOciPushResp> {
    if opts
        .extra_annotations
        .keys()
        .any(|k| is_reserved_encryption_annotation(k))
    {
        return Err(Errno::EINVAL);
    }
    let root_digest = head.root;
    if let Some(expected) = opts.expected_root_digest
        && root_digest != expected
    {
        return Err(Errno::ESTALE);
    }
    let raw_root = head_store.get_node(&root_digest).await?;
    let root_is_cowe = is_encrypted_envelope(&raw_root);

    if let Some(ref meta) = head.encryption {
        meta.validate()?;
    }

    let mut visited: HashSet<Digest> = HashSet::new();
    let mut nodes: Vec<(Digest, Vec<u8>)> = Vec::new();
    let mut blocks_by_pack: BTreeMap<PackId, Vec<(Digest, BlockLoc)>> = BTreeMap::new();
    let mut seen_blocks: HashSet<Digest> = HashSet::new();

    let (export_enc, subvols_map): (ParsedSnapshotEncryption, BTreeMap<String, String>) =
        match (head.encryption.as_ref(), root_is_cowe) {
            (Some(meta), false) if meta.mode == VolumeEncryptionMode::Encrypted => {
                // Plaintext root on an Encrypted volume — fail closed against downgrade.
                return Err(Errno::EACCES);
            }
            (Some(meta), true) if meta.mode == VolumeEncryptionMode::PublicUnencrypted => {
                // Contradictory metadata: encrypted envelope on PublicUnencrypted volume.
                return Err(Errno::EINVAL);
            }
            (meta_opt, true) => {
                // Locked policy: NEVER export an Encrypted volume with `public_unencrypted`.
                if opts.allow_public_unencrypted {
                    return Err(Errno::EACCES);
                }
                let root_meta = inspect_outer_envelope_verified(&root_digest, &raw_root)?;
                if root_meta.kind != EnvelopeKind::RootObject
                    || root_meta.node_level != ENVELOPE_ROOT_NODE_LEVEL
                    || root_meta.origin_lineage_id.is_zero()
                    || root_meta.key_epoch < KEY_EPOCH_INITIAL
                    || !root_meta.outer_blocks.is_empty()
                {
                    return Err(Errno::EIO);
                }
                if let Some(meta) = meta_opt
                    && !meta.allows_lineage(&root_meta.origin_lineage_id)
                {
                    return Err(Errno::EACCES);
                }
                visited.insert(root_digest);
                nodes.push((root_digest, raw_root));

                let mut verified_levels: HashMap<Digest, u8> = HashMap::new();
                let mut stack: Vec<(Digest, Option<u8>)> = root_meta
                    .outer_edges
                    .iter()
                    .rev()
                    .map(|&(d, lvl)| (d, (lvl != ENVELOPE_EDGE_LEVEL_ANY).then_some(lvl)))
                    .collect();

                while let Some((d, expected_level)) = stack.pop() {
                    if let Some(&cached) = verified_levels.get(&d) {
                        if expected_level.is_some_and(|exp| exp != cached) {
                            return Err(Errno::EIO);
                        }
                        continue;
                    }
                    let raw = head_store.get_node(&d).await?;
                    if !is_encrypted_envelope(&raw) {
                        return Err(Errno::EACCES);
                    }
                    let env_meta = inspect_outer_envelope_verified(&d, &raw)?;
                    if env_meta.kind != EnvelopeKind::Node
                        || env_meta.node_level == ENVELOPE_ROOT_NODE_LEVEL
                        || env_meta.origin_lineage_id.is_zero()
                        || env_meta.key_epoch < KEY_EPOCH_INITIAL
                        || expected_level.is_some_and(|exp| exp != env_meta.node_level)
                    {
                        return Err(Errno::EIO);
                    }
                    if let Some(meta) = meta_opt
                        && !meta.allows_lineage(&env_meta.origin_lineage_id)
                    {
                        return Err(Errno::EACCES);
                    }
                    verified_levels.insert(d, env_meta.node_level);
                    visited.insert(d);
                    nodes.push((d, raw));
                    if env_meta.node_level > 0 {
                        let child_level = env_meta.node_level - 1;
                        for &(child, edge_lvl) in env_meta.outer_edges.iter().rev() {
                            if edge_lvl != child_level {
                                return Err(Errno::EIO);
                            }
                            stack.push((child, Some(child_level)));
                        }
                    } else {
                        for bdig in env_meta.outer_blocks {
                            if seen_blocks.insert(bdig) {
                                let loc =
                                    head_store.lookup_block(&bdig).await?.ok_or(Errno::EIO)?;
                                loc.validate()?;
                                if loc.flags != PACK_FLAG_ENC_AES256GCM || loc.raw_len != 0 {
                                    return Err(Errno::EACCES);
                                }
                                blocks_by_pack
                                    .entry(loc.pack_id.clone())
                                    .or_default()
                                    .push((bdig, loc));
                            }
                        }
                    }
                }
                // Omit subvolume names from plaintext OCI config JSON for encrypted snapshots.
                (
                    ParsedSnapshotEncryption::Encrypted {
                        origin_lineage_id: root_meta.origin_lineage_id,
                        key_epoch: root_meta.key_epoch,
                    },
                    BTreeMap::new(),
                )
            }
            (Some(meta), false) => {
                debug_assert_eq!(meta.mode, VolumeEncryptionMode::PublicUnencrypted);
                if !opts.allow_public_unencrypted {
                    return Err(Errno::EACCES);
                }
                let root_obj = RootObject::decode_verified(&root_digest, &raw_root)?;
                visited.insert(root_digest);
                nodes.push((root_digest, raw_root));
                walk_plaintext_nodes(
                    head_store,
                    &root_obj,
                    &mut visited,
                    &mut nodes,
                    &mut seen_blocks,
                    &mut blocks_by_pack,
                )
                .await?;
                let subvols = root_obj
                    .subvols
                    .iter()
                    .map(|(k, v)| (k.clone(), digest_to_hex(v)))
                    .collect();
                (ParsedSnapshotEncryption::PublicUnencrypted, subvols)
            }
            (None, false) => {
                // Wave E H6: reject unannotated plaintext heads unless the caller explicitly sets
                // `allow_public_unencrypted = true` AND disables `strict_encryption_policy` for
                // legacy local volume migration. Production defaults require an explicit
                // `PublicUnencrypted` head + `allow_public_unencrypted = true`.
                if opts.strict_encryption_policy || !opts.allow_public_unencrypted {
                    return Err(Errno::EACCES);
                }
                let root_obj = RootObject::decode_verified(&root_digest, &raw_root)?;
                visited.insert(root_digest);
                nodes.push((root_digest, raw_root));
                walk_plaintext_nodes(
                    head_store,
                    &root_obj,
                    &mut visited,
                    &mut nodes,
                    &mut seen_blocks,
                    &mut blocks_by_pack,
                )
                .await?;
                let subvols = root_obj
                    .subvols
                    .iter()
                    .map(|(k, v)| (k.clone(), digest_to_hex(v)))
                    .collect();
                (ParsedSnapshotEncryption::PublicUnencrypted, subvols)
            }
        };

    let node_count = nodes.len() as u64;
    let nodepack_blobs = encode_nodepacks(nodes)?;
    let all_pack_ids: Vec<PackId> = blocks_by_pack.keys().cloned().collect();
    let max_packs = opts.max_layers_per_shard.max(1);
    let enc_ann = encryption_annotations(export_enc);

    // Partition packs into shards (each shard has <= `max_packs` raw COWP pack layers).
    let pack_chunks: Vec<&[PackId]> = if all_pack_ids.is_empty() {
        vec![&[]]
    } else {
        all_pack_ids.chunks(max_packs).collect()
    };
    let use_index = opts.force_index || pack_chunks.len() > 1;
    let shard_count = pack_chunks.len() as u32;

    let mut packs_pushed = 0u64;
    let mut bytes_pushed = 0u64;
    let mut shard_descriptors: Vec<OciDescriptor> = Vec::with_capacity(pack_chunks.len());
    let mut single_manifest_bytes: Option<Vec<u8>> = None;

    for (idx, chunk) in pack_chunks.iter().enumerate() {
        let mut layers: Vec<OciDescriptor> = Vec::new();
        let mut shard_bytes = 0u64;

        // Shard 0 carries all NodePack layers (tree nodes + RootObject).
        if idx == 0 {
            for np in &nodepack_blobs {
                let (digest, size, uploaded) = upload_blob_if_missing(client, repo, np).await?;
                if uploaded {
                    bytes_pushed = bytes_pushed.saturating_add(size);
                }
                shard_bytes = shard_bytes.saturating_add(size);
                layers.push(OciDescriptor {
                    media_type: COWFS_NODEPACK_LAYER_MEDIA_TYPE.into(),
                    digest,
                    size,
                    urls: None,
                    annotations: None,
                    artifact_type: None,
                    platform: None,
                    data: None,
                });
            }
        }

        // Build BlockDir covering this shard's packs.
        let mut shard_pack_digests: Vec<Digest> = Vec::with_capacity(chunk.len());
        let mut shard_block_entries: Vec<(Digest, u32, u32, u32)> = Vec::new();
        for (pi, pid) in chunk.iter().enumerate() {
            let p_dig = digest_from_hex(&pid.0)?;
            shard_pack_digests.push(p_dig);
            if let Some(blks) = blocks_by_pack.get(pid) {
                for (bdig, loc) in blks {
                    shard_block_entries.push((*bdig, pi as u32, loc.offset, loc.len));
                }
            }
        }
        let blockdir_blobs = encode_blockdirs(&shard_pack_digests, shard_block_entries)?;
        for bd in &blockdir_blobs {
            let (digest, size, uploaded) = upload_blob_if_missing(client, repo, bd).await?;
            if uploaded {
                bytes_pushed = bytes_pushed.saturating_add(size);
            }
            shard_bytes = shard_bytes.saturating_add(size);
            layers.push(OciDescriptor {
                media_type: COWFS_BLOCKDIR_LAYER_MEDIA_TYPE.into(),
                digest,
                size,
                urls: None,
                annotations: None,
                artifact_type: None,
                platform: None,
                data: None,
            });
        }

        // Push raw immutable COWP v2 packs directly (ZERO byte-format conversion!), computing the
        // real OCI SHA-256 blob digest and binding it to the CowFS SHA-384 PackId in manifest
        // annotations (`org.os.cowfs.pack_id`).
        for pid in *chunk {
            let pack_len = pack_store.stat_pack(pid).await?.ok_or(Errno::EIO)?;
            if pack_len > PACK_MAX_BYTES as u64 {
                return Err(Errno::EFBIG);
            }
            let raw_pack = pack_store.read_pack_range(pid, 0, pack_len as u32).await?;
            if raw_pack.len() as u64 != pack_len || digest_to_hex(&sha384(&raw_pack)) != pid.0 {
                return Err(Errno::EIO);
            }
            let trailer = decode_pack_trailer(&raw_pack)?;
            validate_pack_trailer_for_mode(&trailer, export_enc.is_encrypted())?;
            if let Some(expected_blks) = blocks_by_pack.get(pid) {
                let mut by_dig: HashMap<Digest, (u32, u32, u32, u16)> =
                    HashMap::with_capacity(trailer.entries.len());
                for e in &trailer.entries {
                    by_dig.insert(e.digest, (e.offset, e.len, e.raw_len, e.flags));
                }
                for (bdig, loc) in expected_blks {
                    if by_dig.get(bdig) != Some(&(loc.offset, loc.len, loc.raw_len, loc.flags)) {
                        return Err(Errno::EIO);
                    }
                }
            }
            let oci_digest = oci_sha256(&raw_pack).to_prefixed();
            let size = if let Some(remote_len) = client.head_blob(repo, &oci_digest).await? {
                if remote_len != pack_len {
                    return Err(Errno::EIO);
                }
                remote_len
            } else {
                client
                    .put_blob_monolithic(repo, &oci_digest, &raw_pack)
                    .await?;
                packs_pushed = packs_pushed.saturating_add(1);
                bytes_pushed = bytes_pushed.saturating_add(raw_pack.len() as u64);
                raw_pack.len() as u64
            };
            shard_bytes = shard_bytes.saturating_add(size);
            let mut pack_ann = BTreeMap::new();
            pack_ann.insert(COWFS_PACK_ID_ANNOTATION.into(), pid.0.clone());
            layers.push(OciDescriptor {
                media_type: COWFS_PACK_LAYER_MEDIA_TYPE.into(),
                digest: oci_digest,
                size,
                urls: None,
                annotations: Some(pack_ann),
                artifact_type: None,
                platform: None,
                data: None,
            });
        }

        let cfg = CowfsSnapshotConfig {
            format: SNAPSHOT_ARTIFACT_FORMAT.into(),
            version: SNAPSHOT_ARTIFACT_VERSION,
            cowfs_format_version: COWFS_FORMAT_VERSION,
            volume_uuid: volume.0.clone(),
            root_digest: digest_to_hex(&root_digest),
            subvols: subvols_map.clone(),
            shard_index: idx as u32,
            shard_count,
            node_count: if idx == 0 { node_count } else { 0 },
            pack_count: chunk.len() as u64,
            total_bytes: shard_bytes,
        };
        let cfg_bytes = serde_json::to_vec(&cfg).map_err(|_| Errno::EIO)?;
        let (cfg_digest, cfg_size, cfg_uploaded) =
            upload_blob_if_missing(client, repo, &cfg_bytes).await?;
        if cfg_uploaded {
            bytes_pushed = bytes_pushed.saturating_add(cfg_size);
        }

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(if use_index {
                COWFS_SNAPSHOT_SHARD_ARTIFACT_TYPE.into()
            } else {
                COWFS_SNAPSHOT_ARTIFACT_TYPE.into()
            }),
            config: OciDescriptor {
                media_type: COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE.into(),
                digest: cfg_digest,
                size: cfg_size,
                urls: None,
                annotations: None,
                artifact_type: None,
                platform: None,
                data: None,
            },
            layers,
            subject: None,
            annotations: {
                let mut m_ann = enc_ann.clone();
                if !use_index {
                    for (k, v) in &opts.extra_annotations {
                        m_ann.insert(k.clone(), v.clone());
                    }
                }
                Some(m_ann)
            },
        };
        let manifest_bytes = serde_json::to_vec(&manifest).map_err(|_| Errno::EIO)?;
        if use_index {
            let shard_digest = oci_sha256(&manifest_bytes).to_prefixed();
            let (pushed, _) = client
                .put_manifest(
                    repo,
                    &shard_digest,
                    OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                    &manifest_bytes,
                )
                .await?;
            let mut ann = BTreeMap::new();
            ann.insert("org.os.cowfs.shard.index".into(), idx.to_string());
            ann.insert("org.os.cowfs.shard.count".into(), shard_count.to_string());
            shard_descriptors.push(OciDescriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                digest: pushed,
                size: manifest_bytes.len() as u64,
                urls: None,
                annotations: Some(ann),
                artifact_type: Some(COWFS_SNAPSHOT_SHARD_ARTIFACT_TYPE.into()),
                platform: None,
                data: None,
            });
        } else {
            single_manifest_bytes = Some(manifest_bytes);
        }
    }

    if use_index {
        let mut ann = enc_ann.clone();
        ann.insert("org.os.cowfs.root".into(), digest_to_hex(&root_digest));
        ann.insert("org.os.cowfs.volume".into(), volume.0.clone());
        for (k, v) in &opts.extra_annotations {
            ann.insert(k.clone(), v.clone());
        }
        let index = OciImageIndex {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
            artifact_type: Some(COWFS_SNAPSHOT_ARTIFACT_TYPE.into()),
            manifests: shard_descriptors,
            subject: None,
            annotations: Some(ann),
        };
        use base64::Engine as _;
        const MAX_INLINE_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
        let index_bytes = serde_json::to_vec(&index).map_err(|_| Errno::EIO)?;
        let (digest, _) = client
            .put_manifest(repo, reference, OCI_IMAGE_INDEX_MEDIA_TYPE, &index_bytes)
            .await?;
        let manifest_bytes_b64 = (index_bytes.len() <= MAX_INLINE_MANIFEST_BYTES)
            .then(|| base64::engine::general_purpose::STANDARD.encode(&index_bytes));
        Ok(CowfsOciPushResp {
            repo: repo.into(),
            reference: reference.into(),
            manifest_digest: digest,
            media_type: OCI_IMAGE_INDEX_MEDIA_TYPE.into(),
            shards: shard_count,
            packs_pushed,
            bytes_pushed,
            volume: Some(volume.0.clone()),
            root_sha384: Some(digest_to_hex(&root_digest)),
            manifest_size: Some(index_bytes.len() as u64),
            manifest_bytes_b64,
        })
    } else {
        use base64::Engine as _;
        const MAX_INLINE_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
        let raw = single_manifest_bytes.ok_or(Errno::EIO)?;
        let (digest, _) = client
            .put_manifest(repo, reference, OCI_IMAGE_MANIFEST_MEDIA_TYPE, &raw)
            .await?;
        let manifest_bytes_b64 = (raw.len() <= MAX_INLINE_MANIFEST_BYTES)
            .then(|| base64::engine::general_purpose::STANDARD.encode(&raw));
        Ok(CowfsOciPushResp {
            repo: repo.into(),
            reference: reference.into(),
            manifest_digest: digest,
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            shards: 1,
            packs_pushed,
            bytes_pushed,
            volume: Some(volume.0.clone()),
            root_sha384: Some(digest_to_hex(&root_digest)),
            manifest_size: Some(raw.len() as u64),
            manifest_bytes_b64,
        })
    }
}

async fn walk_plaintext_nodes<H: HeadStore>(
    head_store: &H,
    root_obj: &RootObject,
    visited: &mut HashSet<Digest>,
    nodes: &mut Vec<(Digest, Vec<u8>)>,
    seen_blocks: &mut HashSet<Digest>,
    blocks_by_pack: &mut BTreeMap<PackId, Vec<(Digest, BlockLoc)>>,
) -> Result<()> {
    for sv_root in root_obj.subvols.values() {
        let mut stack = vec![*sv_root];
        while let Some(d) = stack.pop() {
            if !visited.insert(d) {
                continue;
            }
            let raw = head_store.get_node(&d).await?;
            if is_encrypted_envelope(&raw) {
                return Err(Errno::EACCES);
            }
            let node = Node::decode_verified(&d, &raw)?;
            nodes.push((d, raw));
            match node {
                Node::Internal { entries, .. } => {
                    for e in entries.into_iter().rev() {
                        if !visited.contains(&e.child) {
                            stack.push(e.child);
                        }
                    }
                }
                Node::Leaf { entries } => {
                    for e in entries {
                        if e.key.kind != KIND_EXTENT_DATA {
                            continue;
                        }
                        if let ExtentDataValue::Extent { digest: bdig, .. } =
                            ExtentDataValue::decode(&e.value)?
                            && seen_blocks.insert(bdig)
                        {
                            let loc = head_store.lookup_block(&bdig).await?.ok_or(Errno::EIO)?;
                            loc.validate()?;
                            if loc.flags != 0 || loc.raw_len != loc.len {
                                return Err(Errno::EACCES);
                            }
                            blocks_by_pack
                                .entry(loc.pack_id.clone())
                                .or_default()
                                .push((bdig, loc));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

struct ResolvedSnapshot {
    manifest_digest: String,
    root_digest: Digest,
    volume_uuid: String,
    encryption: ParsedSnapshotEncryption,
    nodes: HashMap<Digest, Vec<u8>>,
    blocks: HashMap<Digest, BlockLoc>,
    /// Explicit manifest-authenticated `(CasDigest PackId -> (OciSha256, pack_size))` mapping.
    packs: HashMap<PackId, (OciSha256, u64)>,
}

async fn resolve_snapshot_metadata<T: OciTransport>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    allow_public_unencrypted: bool,
) -> Result<ResolvedSnapshot> {
    let (top_digest, _top_mt, top_bytes) = client.get_manifest(repo, reference).await?;
    let val: serde_json::Value = os_image::parse(&top_bytes).map_err(|_| Errno::EIO)?;
    let obj = val.as_object().ok_or(Errno::EIO)?;

    // Bounded resource caps protecting wasm32 and native callers from unbounded OCI snapshot OOM.
    const MAX_SNAPSHOT_SHARDS: usize = 256;
    const MAX_SNAPSHOT_NODES: usize = 250_000;
    const MAX_SNAPSHOT_NODE_BYTES: usize = 64 * 1024 * 1024;
    const MAX_SNAPSHOT_BLOCKS: usize = 500_000;
    const MAX_SNAPSHOT_PACKS: usize = 65_536;

    let mut shard_manifests: Vec<OciImageManifest> = Vec::new();
    let top_encryption: ParsedSnapshotEncryption;
    if obj.contains_key("manifests") {
        let index: OciImageIndex = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
        if index.artifact_type.as_deref() != Some(COWFS_SNAPSHOT_ARTIFACT_TYPE) {
            return Err(Errno::EINVAL);
        }
        if index.manifests.is_empty() {
            return Err(Errno::EIO);
        }
        if index.manifests.len() > MAX_SNAPSHOT_SHARDS {
            return Err(Errno::EFBIG);
        }
        top_encryption = parse_encryption_annotations(index.annotations.as_ref())?;
        for desc in &index.manifests {
            if os_oci::parse_sha256_digest(&desc.digest).is_none() {
                return Err(Errno::EIO);
            }
            let (_d, _mt, raw) = client.get_manifest(repo, &desc.digest).await?;
            let m: OciImageManifest = os_image::parse(&raw).map_err(|_| Errno::EIO)?;
            let shard_enc = parse_encryption_annotations(m.annotations.as_ref())?;
            if shard_enc != top_encryption {
                return Err(Errno::EACCES);
            }
            shard_manifests.push(m);
        }
    } else if obj.contains_key("config") && obj.contains_key("layers") {
        let m: OciImageManifest = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
        if m.effective_artifact_type() != Some(COWFS_SNAPSHOT_ARTIFACT_TYPE)
            && m.config.media_type != COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE
        {
            return Err(Errno::EINVAL);
        }
        top_encryption = parse_encryption_annotations(m.annotations.as_ref())?;
        shard_manifests.push(m);
    } else {
        return Err(Errno::EINVAL);
    }

    if !top_encryption.is_encrypted() && !allow_public_unencrypted {
        return Err(Errno::EACCES);
    }
    let is_encrypted = top_encryption.is_encrypted();

    let mut root_digest: Option<Digest> = None;
    let mut volume_uuid: Option<String> = None;
    let mut nodes: HashMap<Digest, Vec<u8>> = HashMap::new();
    let mut node_bytes_total = 0usize;
    let mut blocks: HashMap<Digest, BlockLoc> = HashMap::new();
    let mut packs: HashMap<PackId, (OciSha256, u64)> = HashMap::new();
    let mut oci_to_pack: HashMap<OciSha256, PackId> = HashMap::new();

    for manifest in &shard_manifests {
        if manifest.config.media_type != COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE {
            return Err(Errno::EINVAL);
        }
        let cfg_bytes = client.get_blob(repo, &manifest.config.digest).await?;
        let cfg: CowfsSnapshotConfig = os_image::parse(&cfg_bytes).map_err(|_| Errno::EIO)?;
        if cfg.format != SNAPSHOT_ARTIFACT_FORMAT || cfg.version != SNAPSHOT_ARTIFACT_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        if cfg.cowfs_format_version != COWFS_FORMAT_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let rd = digest_from_hex(&cfg.root_digest)?;
        if let Some(prev) = root_digest {
            if prev != rd {
                return Err(Errno::EIO);
            }
        } else {
            root_digest = Some(rd);
            volume_uuid = Some(cfg.volume_uuid);
        }

        for layer in &manifest.layers {
            match layer.media_type.as_str() {
                COWFS_NODEPACK_LAYER_MEDIA_TYPE => {
                    let raw = client.get_blob(repo, &layer.digest).await?;
                    for (d, node_bytes) in decode_nodepack(&raw)? {
                        if !nodes.contains_key(&d) {
                            node_bytes_total = node_bytes_total
                                .checked_add(node_bytes.len())
                                .ok_or(Errno::EFBIG)?;
                            if nodes.len() >= MAX_SNAPSHOT_NODES
                                || node_bytes_total > MAX_SNAPSHOT_NODE_BYTES
                            {
                                return Err(Errno::EFBIG);
                            }
                            nodes.insert(d, node_bytes);
                        }
                    }
                }
                COWFS_BLOCKDIR_LAYER_MEDIA_TYPE => {
                    let raw = client.get_blob(repo, &layer.digest).await?;
                    for (bdig, loc) in decode_blockdir_with_mode(&raw, is_encrypted)? {
                        if !blocks.contains_key(&bdig) {
                            if blocks.len() >= MAX_SNAPSHOT_BLOCKS {
                                return Err(Errno::EFBIG);
                            }
                            blocks.insert(bdig, loc);
                        }
                    }
                }
                COWFS_PACK_LAYER_MEDIA_TYPE => {
                    // Metadata only! ZERO COWP data packs downloaded here!
                    let oci_digest =
                        oci_sha256_from_prefixed(&layer.digest).map_err(|_| Errno::EIO)?;
                    if layer.size > PACK_MAX_BYTES as u64 {
                        return Err(Errno::EFBIG);
                    }
                    let raw_pid = layer
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(COWFS_PACK_ID_ANNOTATION))
                        .ok_or(Errno::EIO)?;
                    let pid = PackId::parse(raw_pid.clone()).map_err(|_| Errno::EIO)?;
                    if let Some(&(prev_oci, prev_size)) = packs.get(&pid) {
                        if prev_oci != oci_digest || prev_size != layer.size {
                            return Err(Errno::EIO);
                        }
                    } else {
                        if packs.len() >= MAX_SNAPSHOT_PACKS {
                            return Err(Errno::EFBIG);
                        }
                        if let Some(prev_pid) = oci_to_pack.get(&oci_digest)
                            && prev_pid != &pid
                        {
                            return Err(Errno::EIO);
                        }
                        oci_to_pack.insert(oci_digest, pid.clone());
                        packs.insert(pid, (oci_digest, layer.size));
                    }
                }
                _ => {}
            }
        }
    }

    let root_digest = root_digest.ok_or(Errno::EIO)?;
    let root_raw = nodes.get(&root_digest).ok_or(Errno::EIO)?;
    match top_encryption {
        ParsedSnapshotEncryption::Encrypted {
            origin_lineage_id,
            key_epoch,
        } => {
            if !is_encrypted_envelope(root_raw) {
                return Err(Errno::EACCES);
            }
            let root_meta = inspect_outer_envelope_verified(&root_digest, root_raw)?;
            if root_meta.kind != EnvelopeKind::RootObject
                || root_meta.node_level != ENVELOPE_ROOT_NODE_LEVEL
                || root_meta.origin_lineage_id != origin_lineage_id
                || root_meta.key_epoch != key_epoch
                || !root_meta.outer_blocks.is_empty()
            {
                return Err(Errno::EACCES);
            }
            for (d, raw) in &nodes {
                if *d == root_digest {
                    continue;
                }
                if !is_encrypted_envelope(raw) {
                    return Err(Errno::EACCES);
                }
                let meta = inspect_outer_envelope_verified(d, raw)?;
                if meta.kind != EnvelopeKind::Node
                    || meta.origin_lineage_id.is_zero()
                    || meta.key_epoch < KEY_EPOCH_INITIAL
                {
                    return Err(Errno::EACCES);
                }
            }
        }
        ParsedSnapshotEncryption::PublicUnencrypted
        | ParsedSnapshotEncryption::LegacyUnannotated => {
            if is_encrypted_envelope(root_raw) {
                return Err(Errno::EACCES);
            }
            let _root_obj = RootObject::decode_verified(&root_digest, root_raw)?;
            for (d, raw) in &nodes {
                if *d != root_digest && is_encrypted_envelope(raw) {
                    return Err(Errno::EACCES);
                }
            }
        }
    }
    // Verify every block location references a pack declared in the artifact.
    for loc in blocks.values() {
        let Some(&(_, psize)) = packs.get(&loc.pack_id) else {
            return Err(Errno::EIO);
        };
        if u64::from(loc.offset).saturating_add(u64::from(loc.len)) > psize {
            return Err(Errno::EIO);
        }
    }

    Ok(ResolvedSnapshot {
        manifest_digest: top_digest,
        root_digest,
        volume_uuid: volume_uuid.unwrap_or_else(|| format!("oci-{repo}")),
        encryption: top_encryption,
        nodes,
        blocks,
        packs,
    })
}

/// Pull a `cowfs` snapshot artifact from an OCI registry into a destination local or remote
/// `HeadStore`/`PackStore` with zero byte-format conversion, full Merkle verification, and
/// atomic head/snapshot publication.
///
/// Refuses plaintext downgrade when the destination volume is already `Encrypted`, and validates
/// that OCI manifest encryption annotations match actual `COWE` v2 / `COWP` v2 blob formats.
/// Pull a `cowfs` snapshot artifact from an OCI registry using strict Wave E defaults
/// (`allow_public_unencrypted = false`; plaintext snapshots are rejected with `Errno::EACCES`).
///
/// For explicit `public_unencrypted` opt-in, authenticated `VolumeCryptoContext` verification, or
/// remote restore `initial_epoch`, call [`pull_cowfs_snapshot_with_options`] (or
/// [`pull_cowfs_snapshot_to_remote`] when restoring an encrypted snapshot onto an empty remote
/// `StorageVolume` DO).
#[allow(clippy::too_many_arguments)]
pub async fn pull_cowfs_snapshot<T: OciTransport, H: HeadStore, P: PackStore>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    dest_head_store: &H,
    dest_pack_store: &P,
    dest_volume: &VolumeId,
    snapshot_name: Option<&str>,
    now: Timespec,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
) -> Result<CowfsOciPullResp> {
    pull_cowfs_snapshot_with_options(
        client,
        repo,
        reference,
        dest_head_store,
        dest_pack_store,
        dest_volume,
        snapshot_name,
        now,
        trust,
        allow_unsigned_dev,
        OciPullOptions::default(),
    )
    .await
}

fn validate_pull_options_for_snapshot(
    encryption: ParsedSnapshotEncryption,
    opts: &OciPullOptions,
) -> Result<()> {
    let snap_is_encrypted = encryption.is_encrypted();
    if let Some(ref ctx) = opts.crypto
        && ctx.is_encrypted() != snap_is_encrypted
    {
        return Err(Errno::EACCES);
    }
    match (encryption, opts.initial_epoch.as_ref()) {
        (
            ParsedSnapshotEncryption::Encrypted {
                origin_lineage_id,
                key_epoch,
            },
            Some(upd),
        ) => {
            upd.validate().map_err(|_| Errno::EINVAL)?;
            if upd.origin_lineage_id != origin_lineage_id || upd.new_key_epoch != key_epoch {
                return Err(Errno::EINVAL);
            }
        }
        (ParsedSnapshotEncryption::Encrypted { .. }, None) => {}
        (_, Some(_)) => return Err(Errno::EINVAL),
        (_, None) => {}
    }
    Ok(())
}

/// Restore an OCI `cowfs` snapshot artifact into a [`crate::remote::RemoteVolumeStore`], adopting
/// the imported snapshot's `(origin_lineage_id, key_epoch)` on an empty remote destination volume
/// (`generation == 0` / `ENOENT`) via `Op::InitVolumeMode { mode: Encrypted, initial_epoch }`
/// strictly **BEFORE** `BeginReceive` or staging envelopes (Wave E H8).
///
/// Fails closed with:
/// - `Errno::EINVAL` if `opts.initial_epoch` fails validation or does not match the validated OCI
///   manifest annotations `(org.os.cowfs.origin_lineage_id, org.os.cowfs.key_epoch)`, or if the
///   destination is `PublicUnencrypted` while the snapshot is `Encrypted`;
/// - `Errno::EACCES` if restoring an `Encrypted` snapshot onto an empty or populated remote volume
///   whose lineage does not match and no matching `opts.initial_epoch` was supplied (or if restoring
///   a plaintext snapshot without `opts.allow_public_unencrypted = true`).
#[allow(clippy::too_many_arguments)]
pub async fn pull_cowfs_snapshot_to_remote<
    T: OciTransport,
    R: crate::remote::RemoteVolumeTransport,
>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    dest_store: &crate::remote::RemoteVolumeStore<R>,
    dest_volume: &VolumeId,
    snapshot_name: Option<&str>,
    now: Timespec,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
    opts: OciPullOptions,
) -> Result<CowfsOciPullResp> {
    if let Some((scoped_h, scoped_p)) = dest_store.scoped_stores(dest_volume) {
        return pull_cowfs_snapshot_to_remote_scoped(
            client,
            repo,
            reference,
            &scoped_h,
            &scoped_p,
            dest_volume,
            snapshot_name,
            now,
            trust,
            allow_unsigned_dev,
            opts,
        )
        .await;
    }
    pull_cowfs_snapshot_to_remote_scoped(
        client,
        repo,
        reference,
        dest_store,
        dest_store,
        dest_volume,
        snapshot_name,
        now,
        trust,
        allow_unsigned_dev,
        opts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pull_cowfs_snapshot_to_remote_scoped<
    T: OciTransport,
    R: crate::remote::RemoteVolumeTransport,
    P: PackStore,
>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    dest_head_store: &crate::remote::RemoteVolumeStore<R>,
    dest_pack_store: &P,
    dest_volume: &VolumeId,
    snapshot_name: Option<&str>,
    now: Timespec,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
    opts: OciPullOptions,
) -> Result<CowfsOciPullResp> {
    if let Some(ver) = dest_head_store.format_version().await?
        && ver != COWFS_FORMAT_VERSION
    {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let (pinned_ref, verified_key) = if let Some(t) = trust {
        let (digest, key_id, _slh_kid) =
            verify_pqc_referrers_dual_at(client, repo, reference, t, Some(now.sec)).await?;
        (digest, Some(key_id))
    } else if allow_unsigned_dev {
        (reference.to_string(), None)
    } else {
        return Err(Errno::EACCES);
    };
    let resolved =
        resolve_snapshot_metadata(client, repo, &pinned_ref, opts.allow_public_unencrypted).await?;
    validate_pull_options_for_snapshot(resolved.encryption, &opts)?;

    let mut opts = opts;
    if let ParsedSnapshotEncryption::Encrypted {
        origin_lineage_id,
        key_epoch,
    } = resolved.encryption
    {
        match dest_head_store.read_head(dest_volume).await {
            Err(Errno::ENOENT) => {
                // Fresh remote volume (`generation == 0`): establish the imported snapshot's
                // lineage + epoch wraps via `InitVolumeMode` BEFORE `BeginReceive` / staging
                // envelopes so the DO never allocates an unrelated random lineage!
                if let Some(upd) = opts.initial_epoch.take() {
                    let adopted = dest_head_store
                        .init_volume_mode(VolumeEncryptionMode::Encrypted, Some(upd))
                        .await?;
                    adopted.validate().map_err(|_| Errno::EIO)?;
                    if !adopted.mode.is_encrypted()
                        || !adopted.allows_lineage(&origin_lineage_id)
                        || adopted.key_epoch < key_epoch
                    {
                        return Err(Errno::EACCES);
                    }
                } else {
                    match dest_head_store.get_encryption_meta().await {
                        Ok(meta) => {
                            meta.validate().map_err(|_| Errno::EINVAL)?;
                            if meta.mode == VolumeEncryptionMode::PublicUnencrypted {
                                return Err(Errno::EINVAL);
                            }
                            if !meta.allows_lineage(&origin_lineage_id)
                                || meta.key_epoch < key_epoch
                            {
                                return Err(Errno::EACCES);
                            }
                        }
                        Err(Errno::ENOENT) => return Err(Errno::EACCES),
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(existing_head) => {
                if let Some(ref meta) = existing_head.encryption {
                    if meta.mode == VolumeEncryptionMode::PublicUnencrypted {
                        return Err(Errno::EINVAL);
                    }
                    if !meta.allows_lineage(&origin_lineage_id) {
                        return Err(Errno::EACCES);
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }

    pull_cowfs_snapshot_with_resolved(
        client,
        repo,
        resolved,
        verified_key,
        dest_head_store,
        dest_pack_store,
        dest_volume,
        snapshot_name,
        now,
        opts,
    )
    .await
}

/// Pull a `cowfs` snapshot artifact from an OCI registry with explicit Wave E [`OciPullOptions`].
///
/// Requires `opts.allow_public_unencrypted == true` to import plaintext snapshots (otherwise fails
/// closed with `Errno::EACCES`). Always validates that manifest `org.os.cowfs.encryption_mode`
/// annotations match actual `COWE` v2 node envelopes and `COWP` v2 pack entries.
#[allow(clippy::too_many_arguments)]
pub async fn pull_cowfs_snapshot_with_options<T: OciTransport, H: HeadStore, P: PackStore>(
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    dest_head_store: &H,
    dest_pack_store: &P,
    dest_volume: &VolumeId,
    snapshot_name: Option<&str>,
    now: Timespec,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
    opts: OciPullOptions,
) -> Result<CowfsOciPullResp> {
    if let Some(ver) = dest_head_store.format_version().await?
        && ver != COWFS_FORMAT_VERSION
    {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let (pinned_ref, verified_key) = if let Some(t) = trust {
        let (digest, key_id, _slh_kid) =
            verify_pqc_referrers_dual_at(client, repo, reference, t, Some(now.sec)).await?;
        (digest, Some(key_id))
    } else if allow_unsigned_dev {
        (reference.to_string(), None)
    } else {
        return Err(Errno::EACCES);
    };

    let resolved =
        resolve_snapshot_metadata(client, repo, &pinned_ref, opts.allow_public_unencrypted).await?;
    validate_pull_options_for_snapshot(resolved.encryption, &opts)?;
    pull_cowfs_snapshot_with_resolved(
        client,
        repo,
        resolved,
        verified_key,
        dest_head_store,
        dest_pack_store,
        dest_volume,
        snapshot_name,
        now,
        opts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pull_cowfs_snapshot_with_resolved<T: OciTransport, H: HeadStore, P: PackStore>(
    client: &OciClient<T>,
    repo: &str,
    resolved: ResolvedSnapshot,
    verified_key: Option<String>,
    dest_head_store: &H,
    dest_pack_store: &P,
    dest_volume: &VolumeId,
    snapshot_name: Option<&str>,
    now: Timespec,
    opts: OciPullOptions,
) -> Result<CowfsOciPullResp> {
    let snap_is_encrypted = resolved.encryption.is_encrypted();
    let _gc = dest_head_store.acquire_gc_lock(false).await?;

    let acquired_lease: Option<WriterLease>;
    let expected_lease = match dest_head_store.read_head(dest_volume).await {
        Ok(existing_head) => {
            let existing_enc = existing_head.encryption.as_ref().map(|m| m.mode);
            let existing_root_cowe = dest_head_store
                .get_node(&existing_head.root)
                .await
                .is_ok_and(|raw| is_encrypted_envelope(&raw));
            if (existing_enc == Some(VolumeEncryptionMode::Encrypted) || existing_root_cowe)
                && !snap_is_encrypted
            {
                return Err(Errno::EACCES);
            }
            if existing_enc == Some(VolumeEncryptionMode::PublicUnencrypted) && snap_is_encrypted {
                return Err(Errno::EINVAL);
            }
            if let ParsedSnapshotEncryption::Encrypted {
                origin_lineage_id, ..
            } = resolved.encryption
                && let Some(ref meta) = existing_head.encryption
                && !meta.allows_lineage(&origin_lineage_id)
            {
                return Err(Errno::EACCES);
            }
            let lease = dest_head_store
                .acquire_writer(dest_volume, WriterMode::Exclusive)
                .await?;
            let triple = (lease.incarnation, lease.fence, lease.epoch);
            acquired_lease = Some(lease);
            Some(triple)
        }
        Err(Errno::ENOENT) => {
            if let (
                ParsedSnapshotEncryption::Encrypted {
                    origin_lineage_id,
                    key_epoch,
                },
                Some(upd),
            ) = (resolved.encryption, opts.initial_epoch.as_ref())
            {
                // Adopt the imported encrypted snapshot's `(origin_lineage_id, key_epoch)` and
                // DEK wrap manifest strictly BEFORE `reserve_receive` (`Op::BeginReceive`) so an
                // empty remote volume does not allocate an unrelated random lineage (Wave E H8).
                let adopted = dest_head_store
                    .adopt_receive_initial_epoch(dest_volume, upd)
                    .await?;
                adopted.validate().map_err(|_| Errno::EIO)?;
                if !adopted.mode.is_encrypted()
                    || !adopted.allows_lineage(&origin_lineage_id)
                    || adopted.key_epoch < key_epoch
                {
                    return Err(Errno::EACCES);
                }
            }
            let reserved = dest_head_store.reserve_receive(dest_volume).await?;
            if let (
                Some(lease),
                ParsedSnapshotEncryption::Encrypted {
                    origin_lineage_id,
                    key_epoch,
                },
            ) = (reserved.as_ref(), resolved.encryption)
                && let Some(ref meta) = lease.head.encryption
            {
                if meta.mode == VolumeEncryptionMode::PublicUnencrypted {
                    let _ = dest_head_store.release_writer(reserved.unwrap()).await;
                    return Err(Errno::EINVAL);
                }
                if !meta.allows_lineage(&origin_lineage_id) || meta.key_epoch < key_epoch {
                    let _ = dest_head_store.release_writer(reserved.unwrap()).await;
                    return Err(Errno::EACCES);
                }
            }
            acquired_lease = reserved;
            acquired_lease
                .as_ref()
                .map(|l| (l.incarnation, l.fence, l.epoch))
        }
        Err(e) => return Err(e),
    };

    let res = async {
        let mut referenced_blocks: HashSet<Digest> = HashSet::new();
        for (d, raw) in &resolved.nodes {
            if snap_is_encrypted {
                let env = inspect_outer_envelope_verified(d, raw)?;
                referenced_blocks.extend(env.outer_blocks);
            } else if *d != resolved.root_digest
                && let Node::Leaf { entries } = Node::decode_verified(d, raw)?
            {
                for e in entries {
                    if e.key.kind == KIND_EXTENT_DATA
                        && let ExtentDataValue::Extent { digest, .. } =
                            ExtentDataValue::decode(&e.value)?
                    {
                        referenced_blocks.insert(digest);
                    }
                }
            }
        }
        let existing_loc_matches_mode = |existing: &BlockLoc| -> bool {
            if snap_is_encrypted {
                existing.flags == PACK_FLAG_ENC_AES256GCM && existing.raw_len == 0
            } else {
                existing.flags == 0 && existing.raw_len == existing.len
            }
        };

        let mut packs_pulled = 0u64;
        let mut put_packs: Vec<PackMeta> = Vec::new();
        let mut put_blocks: Vec<(Digest, BlockLoc)> = Vec::new();

        for (pack_id, &(oci_digest, expected_size)) in &resolved.packs {
            match dest_pack_store.stat_pack(pack_id).await {
                Ok(None) => {
                    let blob_digest = oci_digest.to_prefixed();
                    let raw_pack = client.get_blob(repo, &blob_digest).await?;
                    // Verify exact size AND BOTH digests (OCI SHA-256 + CowFS SHA-384 CasDigest).
                    if raw_pack.len() as u64 != expected_size
                        || oci_sha256(&raw_pack) != oci_digest
                        || digest_to_hex(&sha384(&raw_pack)) != pack_id.0
                    {
                        return Err(Errno::EIO);
                    }
                    let trailer = decode_pack_trailer(&raw_pack)?;
                    validate_pack_trailer_for_mode(&trailer, snap_is_encrypted)?;
                    // Verify every block digest inside the COWP pack before writing.
                    for e in &trailer.entries {
                        let start = e.offset as usize;
                        let end = start.checked_add(e.len as usize).ok_or(Errno::EIO)?;
                        if end > raw_pack.len() {
                            return Err(Errno::EIO);
                        }
                        verify_block_digest(&e.digest, &raw_pack[start..end])?;
                    }
                    let mut meta = dest_pack_store.write_pack(pack_id, &raw_pack).await?;
                    meta.created_at = now;
                    let locs: Vec<(Digest, BlockLoc)> = trailer
                        .entries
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
                    dest_head_store
                        .stage_objects(&[], std::slice::from_ref(&meta), &locs, now)
                        .await?;
                    put_packs.push(meta);
                    put_blocks.extend(locs);
                    packs_pulled = packs_pulled.saturating_add(1);
                }
                Ok(Some(existing_len)) => {
                    // Pack already exists on destination: verify its length AND both digests
                    // (CasDigest + OciSha256), reuse already-indexed authorized blocks by digest
                    // without calling `stage_objects` without a pack pin (Wave E restore reuse),
                    // and only acquire a staging pin via `write_pack` if referenced blocks in this
                    // pack are not yet indexed on the destination.
                    if existing_len != expected_size {
                        return Err(Errno::EIO);
                    }
                    let read_len = u32::try_from(existing_len).map_err(|_| Errno::EIO)?;
                    let raw_pack = match dest_pack_store.read_pack_range(pack_id, 0, read_len).await
                    {
                        Ok(bytes) => bytes,
                        Err(Errno::EACCES) => {
                            // Scoped shared pack: full-pack range read denied because the pack
                            // also holds blocks belonging to another volume. Allow reuse strictly
                            // when every referenced block attributed to this pack is already
                            // indexed & visible via `lookup_block` (each range + SHA-384 digest is
                            // verified immediately below by `verify_root_reachable_with_crypto`).
                            let mut saw_any = false;
                            for (digest, b_loc) in &resolved.blocks {
                                if b_loc.pack_id != *pack_id || !referenced_blocks.contains(digest)
                                {
                                    continue;
                                }
                                saw_any = true;
                                match dest_head_store.lookup_block(digest).await? {
                                    Some(existing) if existing_loc_matches_mode(&existing) => {}
                                    _ => return Err(Errno::EACCES),
                                }
                            }
                            if !saw_any {
                                return Err(Errno::EACCES);
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    if raw_pack.len() as u64 != expected_size
                        || oci_sha256(&raw_pack) != oci_digest
                        || digest_to_hex(&sha384(&raw_pack)) != pack_id.0
                    {
                        return Err(Errno::EIO);
                    }
                    let trailer = decode_pack_trailer(&raw_pack)?;
                    validate_pack_trailer_for_mode(&trailer, snap_is_encrypted)?;
                    let mut missing_locs: Vec<(Digest, BlockLoc)> = Vec::new();
                    for e in &trailer.entries {
                        let start = e.offset as usize;
                        let end = start.checked_add(e.len as usize).ok_or(Errno::EIO)?;
                        if end > raw_pack.len() {
                            return Err(Errno::EIO);
                        }
                        verify_block_digest(&e.digest, &raw_pack[start..end])?;
                        if !referenced_blocks.contains(&e.digest) {
                            continue;
                        }
                        let loc = BlockLoc {
                            pack_id: pack_id.clone(),
                            offset: e.offset,
                            len: e.len,
                            raw_len: e.raw_len,
                            flags: e.flags,
                        };
                        match dest_head_store.lookup_block(&e.digest).await? {
                            Some(existing)
                                if existing == loc || existing_loc_matches_mode(&existing) => {}
                            _ => missing_locs.push((e.digest, loc)),
                        }
                    }
                    if !missing_locs.is_empty() {
                        let mut meta = dest_pack_store.write_pack(pack_id, &raw_pack).await?;
                        meta.created_at = now;
                        dest_head_store
                            .stage_objects(&[], std::slice::from_ref(&meta), &missing_locs, now)
                            .await?;
                        put_packs.push(meta);
                        put_blocks.extend(missing_locs);
                    }
                }
                Err(Errno::EACCES) => {
                    // Scoped shared pack where even `stat_pack` returns `EACCES`: allow reuse
                    // strictly when every referenced block attributed to this pack is already
                    // indexed & visible via `lookup_block` (each range, SHA-384 digest, framing,
                    // uniform `pack_salt`, and AEAD tag is verified below by fsck).
                    let mut saw_any = false;
                    for (digest, b_loc) in &resolved.blocks {
                        if b_loc.pack_id != *pack_id || !referenced_blocks.contains(digest) {
                            continue;
                        }
                        saw_any = true;
                        match dest_head_store.lookup_block(digest).await? {
                            Some(existing) if existing_loc_matches_mode(&existing) => {}
                            _ => return Err(Errno::EACCES),
                        }
                    }
                    if !saw_any {
                        return Err(Errno::EACCES);
                    }
                }
                Err(e) => return Err(e),
            }
        }

        // Wave E restore reuse: check digest presence on the destination store first and stage
        // ONLY missing nodes so already-stored inherited ancestor / historical-epoch nodes are
        // reused by digest rather than resubmitted as newly staged writes.
        let mut put_nodes: Vec<(Digest, Vec<u8>)> = Vec::new();
        for (digest, bytes) in resolved.nodes {
            match dest_head_store.get_node(&digest).await {
                Ok(existing) => {
                    if existing != bytes {
                        return Err(Errno::EIO);
                    }
                }
                Err(Errno::ENOENT) => {
                    put_nodes.push((digest, bytes));
                }
                Err(e) => return Err(e),
            }
        }
        let nodes_pulled = put_nodes.len() as u64;
        if !put_nodes.is_empty() {
            dest_head_store
                .stage_objects(&put_nodes, &[], &[], now)
                .await?;
        }

        let verify_epoch = expected_lease.map_or(0, |(_, _, ep)| ep.saturating_add(1));
        let report = crate::fsck::verify_root_reachable_with_crypto(
            dest_head_store,
            dest_pack_store,
            &dest_volume.0,
            verify_epoch,
            resolved.root_digest,
            opts.crypto.as_ref(),
        )
        .await?;
        if !report.ok {
            return Err(Errno::EIO);
        }

        let mut op_seed = Vec::with_capacity(112);
        op_seed.extend_from_slice(resolved.root_digest.as_slice());
        op_seed.extend_from_slice(dest_volume.0.as_bytes());
        op_seed.push(0);
        if let Some((inc, fence, ep)) = expected_lease {
            op_seed.extend_from_slice(&inc.to_be_bytes());
            op_seed.extend_from_slice(&fence.to_be_bytes());
            op_seed.extend_from_slice(&ep.to_be_bytes());
        }
        if let Some(snap) = snapshot_name {
            op_seed.extend_from_slice(snap.as_bytes());
        }
        op_seed.extend_from_slice(&now.sec.to_be_bytes());
        op_seed.extend_from_slice(&now.nsec.to_be_bytes());
        let op_hash = sha384(&op_seed);
        let mut op_id = [0u8; 16];
        op_id.copy_from_slice(&op_hash[..16]);
        let req = ReceiveCommitRequest {
            op_id,
            volume: dest_volume.clone(),
            expected_lease,
            new_root: resolved.root_digest,
            put_nodes,
            put_packs,
            put_blocks,
            snapshot_name: snapshot_name.map(str::to_owned),
            committed_at: now,
        };
        let head = dest_head_store.commit_received_root(&req).await?;
        Ok(CowfsOciPullResp {
            volume: head.volume.0,
            root: digest_to_hex(&head.root),
            epoch: head.epoch,
            manifest_digest: resolved.manifest_digest,
            snapshot: snapshot_name.map(str::to_owned),
            verified_key,
            packs_pulled,
            nodes_pulled,
        })
    }
    .await;

    if let Some(lease) = acquired_lease {
        let _ = dest_head_store.release_writer(lease).await;
    }
    res
}

struct OciRoPin;
impl RoPinGuard for OciRoPin {}

struct OciGcGuard;
impl GcLockGuard for OciGcGuard {}

/// Lazy read-only [`HeadStore`] backed by verified `NodePack`s and `BlockDir`s from an OCI
/// `cowfs` snapshot artifact. Zero `COWP` data packs are fetched at mount time.
pub struct OciSnapshotHeadStore<T: OciTransport> {
    volume: VolumeId,
    repo: String,
    manifest_digest: String,
    root_digest: Digest,
    encryption: Option<VolumeEncryptionMeta>,
    verified_key: Option<String>,
    nodes: HashMap<Digest, Vec<u8>>,
    blocks: HashMap<Digest, BlockLoc>,
    pack_ids: HashSet<PackId>,
    _marker: std::marker::PhantomData<T>,
}

/// Lazy read-only [`PackStore`] fetching `COWP` byte ranges on demand via bounded `<= 1 MiB`
/// (+56B Wave E encryption framing when encrypted) HTTP `Range` requests (max 4 concurrent via
/// `[AsyncMutex; 4]`) against the configured registry.
pub struct OciSnapshotPackStore<T: OciTransport> {
    client: OciClient<T>,
    repo: String,
    encrypted: bool,
    packs: HashMap<PackId, (OciSha256, u64)>,
    reads: [AsyncMutex; 4],
    next_read: Cell<usize>,
}

impl<T: OciTransport> OciSnapshotHeadStore<T> {
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    pub fn verified_key(&self) -> Option<&str> {
        self.verified_key.as_deref()
    }

    pub fn repo(&self) -> &str {
        &self.repo
    }

    pub fn synthetic_head(&self) -> VolumeHead {
        VolumeHead {
            format_version: COWFS_FORMAT_VERSION,
            volume: self.volume.clone(),
            incarnation: 1,
            fence: 1,
            epoch: 0,
            root: self.root_digest,
            parent_volume: None,
            ephemeral_if_unmodified: false,
            modified: false,
            updated_at: Timespec { sec: 0, nsec: 0 },
            encryption: self.encryption.clone(),
        }
    }
}

impl<T: OciTransport> HeadStore for OciSnapshotHeadStore<T> {
    fn filesystem_identity(&self, _v: &VolumeId) -> String {
        format!("cowfs:oci/{}@{}", self.repo, self.manifest_digest)
    }

    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async { Ok(Some(COWFS_FORMAT_VERSION)) })
    }

    fn grace_window_secs(&self) -> u64 {
        0
    }

    fn create_volume<'a>(
        &'a self,
        _head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if volume == &self.volume {
                Ok(self.synthetic_head())
            } else {
                Err(Errno::ENOENT)
            }
        })
    }

    fn list_volumes(&self) -> BoxFuture<'_, Vec<VolumeHead>> {
        Box::pin(async move { Ok(vec![self.synthetic_head()]) })
    }

    fn commit_received_root<'a>(
        &'a self,
        _req: &'a ReceiveCommitRequest,
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn pin_ro_root<'a>(
        &'a self,
        volume: &'a VolumeId,
        snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async move {
            if volume != &self.volume || snapshot.is_some() {
                return Err(Errno::ENOENT);
            }
            Ok((
                self.synthetic_head(),
                Box::new(OciRoPin) as Box<dyn RoPinGuard>,
            ))
        })
    }

    fn unpin_ro_root<'a>(&'a self, _pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn acquire_writer<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn renew_writer<'a>(&'a self, _lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn release_writer<'a>(&'a self, _lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let raw = self.nodes.get(digest).ok_or(Errno::ENOENT)?;
            if sha384(raw) != *digest {
                return Err(Errno::EIO);
            }
            Ok(raw.clone())
        })
    }

    fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move { Ok(self.blocks.get(digest).cloned()) })
    }

    fn commit_head<'a>(&'a self, _req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn create_snapshot<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _name: &'a str,
        _head: &'a VolumeHead,
        _now: Timespec,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn get_snapshot<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async { Err(Errno::ENOENT) })
    }

    fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            if volume == &self.volume {
                Ok(Vec::new())
            } else {
                Err(Errno::ENOENT)
            }
        })
    }

    fn delete_snapshot<'a>(&'a self, _volume: &'a VolumeId, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn fork_volume<'a>(&'a self, _req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn delete_volume<'a>(&'a self, _volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn delete_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn reformat_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _new_head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async move {
            if exclusive {
                Err(Errno::EROFS)
            } else {
                Ok(Box::new(OciGcGuard) as Box<dyn GcLockGuard>)
            }
        })
    }

    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async move {
            Ok(vec![GcRoot {
                volume: self.volume.clone(),
                root: self.root_digest,
                pinned_until: None,
            }])
        })
    }

    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move { Ok(self.pack_ids.clone()) })
    }

    fn prune_abandoned_ephemeral_forks(
        &self,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'_, usize> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn sweep_metadata<'a>(
        &'a self,
        _keep_nodes: &'a HashSet<Digest>,
        _keep_packs: &'a HashSet<PackId>,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async { Err(Errno::EROFS) })
    }
}

impl<T: OciTransport> PackStore for OciSnapshotPackStore<T> {
    fn write_pack<'a>(&'a self, _pack_id: &'a PackId, _bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn read_pack_range<'a>(
        &'a self,
        pack_id: &'a PackId,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let max_len = if self.encrypted {
                EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES
            } else {
                EXTENT_MAX_BYTES
            };
            if len > max_len {
                return Err(Errno::EFBIG);
            }
            let &(oci_digest, pack_size) = self.packs.get(pack_id).ok_or(Errno::ENOENT)?;
            let end = u64::from(offset)
                .checked_add(u64::from(len))
                .ok_or(Errno::EIO)?;
            if end > pack_size {
                return Err(Errno::EIO);
            }
            let slot = self.next_read.get() % self.reads.len();
            self.next_read.set(slot.wrapping_add(1));
            let _guard = self.reads[slot].lock().await;
            let blob_digest = oci_digest.to_prefixed();
            self.client
                .get_blob_range(&self.repo, &blob_digest, u64::from(offset), u64::from(len))
                .await
        })
    }

    fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let &(_, pack_size) = self.packs.get(pack_id).ok_or(Errno::ENOENT)?;
            let pack_len = u32::try_from(pack_size).map_err(|_| Errno::EIO)?;
            if (pack_len as usize) < PACK_FOOTER_BYTES || (pack_len as usize) > PACK_MAX_BYTES {
                return Err(Errno::EIO);
            }
            let footer_off = pack_len - PACK_FOOTER_BYTES as u32;
            let footer = self
                .read_pack_range(pack_id, footer_off, PACK_FOOTER_BYTES as u32)
                .await?;
            let (trailer_len, trailer_sha) = decode_pack_footer(&footer)?;
            let trailer_off = footer_off.checked_sub(trailer_len).ok_or(Errno::EIO)?;
            let trailer_bytes = self
                .read_pack_range(pack_id, trailer_off, trailer_len)
                .await?;
            decode_pack_trailer_bytes(&trailer_bytes, trailer_sha, trailer_off)
        })
    }

    fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move { Ok(self.packs.get(pack_id).map(|&(_, size)| size)) })
    }

    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move {
            let mut ids: Vec<PackId> = self.packs.keys().cloned().collect();
            ids.sort();
            Ok(ids)
        })
    }

    fn delete_pack<'a>(&'a self, _pack_id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }
}

/// Mount an OCI `cowfs` snapshot artifact lazily read-only (`WriterModel::Immutable`).
/// Downloads ONLY manifest(s) + config + `NodePack`(s) + `BlockDir`(s) at mount time (**ZERO `COWP`
/// data packs fetched at mount**); file data is fetched lazily via bounded `<= 1 MiB` HTTP `Range`
/// requests and SHA-384 verified against Merkle extent digests on every read.
///
/// Requires a `trust` anchor (verifying an ML-DSA-87 `os.oci.artifact.v3` referrer signature and
/// pinning the resolved subject digest) unless `allow_unsigned_dev` is explicitly `true`.
pub async fn open_oci_snapshot_cowfs<T: OciTransport>(
    client: OciClient<T>,
    repo: &str,
    reference: &str,
    config: CowFsConfig,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
) -> Result<CowFs<OciSnapshotHeadStore<T>, OciSnapshotPackStore<T>>> {
    // Wave E H6: never implicitly enable plaintext! Callers mounting a `public_unencrypted`
    // snapshot MUST call `open_oci_snapshot_cowfs_with_options` with
    // `allow_public_unencrypted: true`.
    open_oci_snapshot_cowfs_with_options(
        client,
        repo,
        reference,
        config,
        trust,
        allow_unsigned_dev,
        OciPullOptions::default(),
    )
    .await
}

/// Mount an OCI `cowfs` snapshot artifact lazily read-only with explicit Wave E [`OciPullOptions`].
pub async fn open_oci_snapshot_cowfs_with_options<T: OciTransport>(
    client: OciClient<T>,
    repo: &str,
    reference: &str,
    config: CowFsConfig,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
    opts: OciPullOptions,
) -> Result<CowFs<OciSnapshotHeadStore<T>, OciSnapshotPackStore<T>>> {
    open_oci_snapshot_cowfs_pinned(
        client,
        repo,
        reference,
        config,
        trust,
        allow_unsigned_dev,
        opts,
        None,
    )
    .await
}

/// Mount an OCI `cowfs` snapshot artifact lazily read-only with explicit Wave E [`OciPullOptions`]
/// and an optional mandatory 48-byte cowtree Merkle root head pin (`expected_root_digest`, `#134`
/// R2-B3 / R2-H5). Rejects all-zero or mismatched resolved/opened heads with `Errno::EACCES`.
#[allow(clippy::too_many_arguments)]
pub async fn open_oci_snapshot_cowfs_pinned<T: OciTransport>(
    client: OciClient<T>,
    repo: &str,
    reference: &str,
    mut config: CowFsConfig,
    trust: Option<&os_image::Trust>,
    allow_unsigned_dev: bool,
    opts: OciPullOptions,
    expected_root_digest: Option<Digest>,
) -> Result<CowFs<OciSnapshotHeadStore<T>, OciSnapshotPackStore<T>>> {
    if expected_root_digest == Some(Digest::ZERO) {
        return Err(Errno::EACCES);
    }
    if config.crypto.is_none()
        && let Some(ctx) = opts.crypto
    {
        config.crypto = Some(ctx);
    }
    let (pinned_ref, verified_key) = if let Some(t) = trust {
        let now_sec = (config.clock)().sec;
        let (digest, key_id, _slh_kid) =
            verify_pqc_referrers_dual_at(&client, repo, reference, t, Some(now_sec)).await?;
        (digest, Some(key_id))
    } else if allow_unsigned_dev {
        (reference.to_string(), None)
    } else {
        return Err(Errno::EACCES);
    };
    let resolved =
        resolve_snapshot_metadata(&client, repo, &pinned_ref, opts.allow_public_unencrypted)
            .await?;
    if let Some(expected_root) = expected_root_digest
        && resolved.root_digest != expected_root
    {
        return Err(Errno::EACCES);
    }
    let snap_is_encrypted = resolved.encryption.is_encrypted();
    match config.crypto.as_ref() {
        Some(ctx) if ctx.is_encrypted() && !snap_is_encrypted => return Err(Errno::EACCES),
        Some(ctx) if !ctx.is_encrypted() && snap_is_encrypted => return Err(Errno::EACCES),
        None if snap_is_encrypted => return Err(Errno::EACCES),
        _ => {}
    }
    let encryption_meta = resolved.encryption.to_meta()?;
    let volume = VolumeId(resolved.volume_uuid);
    let pack_ids: HashSet<PackId> = resolved.packs.keys().cloned().collect();

    let head_store = Rc::new(OciSnapshotHeadStore {
        volume: volume.clone(),
        repo: repo.to_string(),
        manifest_digest: resolved.manifest_digest,
        root_digest: resolved.root_digest,
        encryption: encryption_meta,
        verified_key,
        nodes: resolved.nodes,
        blocks: resolved.blocks,
        pack_ids,
        _marker: std::marker::PhantomData,
    });
    let pack_store = Rc::new(OciSnapshotPackStore {
        client,
        repo: repo.to_string(),
        encrypted: snap_is_encrypted,
        packs: resolved.packs,
        reads: Default::default(),
        next_read: Cell::new(0),
    });

    config.capabilities.writer_model = WriterModel::Immutable;
    config.capabilities.durability = Durability::FencedCommit;
    let fs = CowFs::open(
        head_store,
        pack_store,
        volume,
        CowFsOpenMode::ReadOnly,
        config,
    )
    .await?;
    if let Some(expected_root) = expected_root_digest
        && fs.current_head().root != expected_root
    {
        let _ = fs.close_clean().await;
        return Err(Errno::EACCES);
    }
    Ok(fs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci_client::OciHttpReply;
    use abi::fs::{OpenOptions, WriteAt};
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
    use cowtree::{LineageKeyring, VolumeDek, generate_lineage_id};
    use std::cell::RefCell;
    use std::sync::Arc;
    use vfs::{Cred, Filesystem};

    #[derive(Default)]
    struct InMemRegistry {
        blobs: RefCell<HashMap<String, Vec<u8>>>,
        manifests: RefCell<HashMap<String, (String, Vec<u8>)>>,
    }

    impl InMemRegistry {
        fn client(self: &Rc<Self>) -> OciClient<Self> {
            OciClient::new("https://registry.test", Rc::clone(self))
        }
    }

    impl OciTransport for InMemRegistry {
        fn request<'a>(
            &'a self,
            method: &'a str,
            url: &'a str,
            headers: &'a [(String, String)],
            body: &'a [u8],
        ) -> BoxFuture<'a, OciHttpReply> {
            let method = method.to_string();
            let url = url.to_string();
            let headers = headers.to_vec();
            let body = body.to_vec();
            Box::pin(async move {
                let path = url.strip_prefix("https://registry.test").unwrap_or(&url);
                let (path_only, query) = path.split_once('?').unwrap_or((path, ""));
                if let Some(rest) = path_only.strip_prefix("/v2/") {
                    if let Some((repo, tail)) = rest.split_once("/blobs/uploads/") {
                        let _ = (repo, tail);
                        if let Some(dig) = query.strip_prefix("digest=") {
                            self.blobs.borrow_mut().insert(dig.to_string(), body);
                            return Ok(OciHttpReply {
                                status: 201,
                                headers: vec![("docker-content-digest".into(), dig.to_string())],
                                body: vec![],
                            });
                        }
                        return Ok(OciHttpReply {
                            status: 202,
                            headers: vec![("location".into(), format!("{path_only}up1"))],
                            body: vec![],
                        });
                    }
                    if let Some((_, dig)) = rest.split_once("/blobs/") {
                        if method == "PUT" {
                            self.blobs.borrow_mut().insert(dig.to_string(), body);
                            return Ok(OciHttpReply {
                                status: 201,
                                headers: vec![],
                                body: vec![],
                            });
                        }
                        let blobs = self.blobs.borrow();
                        let Some(data) = blobs.get(dig) else {
                            return Ok(OciHttpReply {
                                status: 404,
                                headers: vec![],
                                body: vec![],
                            });
                        };
                        if method == "HEAD" {
                            return Ok(OciHttpReply {
                                status: 200,
                                headers: vec![("content-length".into(), data.len().to_string())],
                                body: vec![],
                            });
                        }
                        if let Some((_, rng)) = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                            && let Some(spec) = rng.strip_prefix("bytes=")
                            && let Some((s, e)) = spec.split_once('-')
                        {
                            let start: usize = s.parse().unwrap();
                            let end: usize = e.parse().unwrap();
                            let slice = data[start..=end].to_vec();
                            return Ok(OciHttpReply {
                                status: 206,
                                headers: vec![(
                                    "content-range".into(),
                                    format!("bytes {start}-{end}/{}", data.len()),
                                )],
                                body: slice,
                            });
                        }
                        return Ok(OciHttpReply {
                            status: 200,
                            headers: vec![("content-length".into(), data.len().to_string())],
                            body: data.clone(),
                        });
                    }
                    if let Some((_, reference)) = rest.split_once("/manifests/") {
                        if method == "PUT" {
                            let mt = headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                                .map(|(_, v)| v.clone())
                                .unwrap_or_else(|| OCI_IMAGE_MANIFEST_MEDIA_TYPE.into());
                            let dig = oci_sha256(&body).to_prefixed();
                            self.manifests
                                .borrow_mut()
                                .insert(reference.to_string(), (mt.clone(), body.clone()));
                            self.manifests
                                .borrow_mut()
                                .insert(dig.clone(), (mt, body));
                            return Ok(OciHttpReply {
                                status: 201,
                                headers: vec![("docker-content-digest".into(), dig)],
                                body: vec![],
                            });
                        }
                        let mans = self.manifests.borrow();
                        let Some((mt, data)) = mans.get(reference) else {
                            return Ok(OciHttpReply {
                                status: 404,
                                headers: vec![],
                                body: vec![],
                            });
                        };
                        let dig = oci_sha256(data).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 200,
                            headers: vec![
                                ("content-type".into(), mt.clone()),
                                ("docker-content-digest".into(), dig),
                            ],
                            body: data.clone(),
                        });
                    }
                }
                Ok(OciHttpReply {
                    status: 404,
                    headers: vec![],
                    body: vec![],
                })
            })
        }
    }

    fn clock() -> crate::CowFsClock {
        Rc::new(|| Timespec {
            sec: 1_700_000_500,
            nsec: 0,
        })
    }

    #[test]
    fn encrypted_oci_export_stays_encrypted_leaks_zero_plaintext_and_roundtrips() {
        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("priv-enc-vol".into());
            let now = (clock())();
            let lineage = generate_lineage_id().unwrap();
            let dek = VolumeDek::generate().unwrap();
            let mut kr = LineageKeyring::new();
            kr.insert(lineage, 1, dek).unwrap();
            let crypto = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr)).unwrap();

            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                Some("PRIVATE_LABEL_MARKER"),
                Some(&crypto),
            )
            .await
            .unwrap();
            let fs = CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(crypto.clone()),
            )
            .await
            .unwrap();
            let cred = Cred::root();
            let rh = fs.root();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true);

            let inline_name = "ULTRA_SECRET_INLINE_FILENAME.txt";
            let inline_secret = b"INLINE_TOP_SECRET_UNDER_2KIB_PAYLOAD_9911";
            let (_, fi) = fs.create(&cred, &rh, inline_name, 0o600, &wopts).await.unwrap();
            fs.write_at(&fi, inline_secret, WriteAt::Offset(0)).await.unwrap();
            fs.release(&fi).await.unwrap();

            let outline_name = "CLASSIFIED_BIG_FILE_NAME.bin";
            let mut outline_secret = vec![0x42u8; 96 * 1024];
            let needle = b"OUTLINE_SECRET_MARKER_XYZZY_7744";
            outline_secret[128..128 + needle.len()].copy_from_slice(needle);
            let (_, fb) = fs.create(&cred, &rh, outline_name, 0o600, &wopts).await.unwrap();
            fs.write_at(&fb, &outline_secret, WriteAt::Offset(0)).await.unwrap();
            fs.release(&fb).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();

            let reg = Rc::new(InMemRegistry::default());
            let client = reg.client();

            // Locked policy: exporting an Encrypted volume with `allow_public_unencrypted = true`
            // MUST fail closed with EACCES!
            assert_eq!(
                push_cowfs_snapshot(
                    &*hs,
                    &*ps,
                    &vol,
                    None,
                    &client,
                    "org/priv",
                    "bad",
                    OciPushOptions {
                        allow_public_unencrypted: true,
                        ..OciPushOptions::default()
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // Spoofing encryption annotations via `extra_annotations` MUST fail with EINVAL.
            let mut spoof = BTreeMap::new();
            spoof.insert(
                COWFS_ENCRYPTION_MODE_ANNOTATION.into(),
                ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into(),
            );
            assert_eq!(
                push_cowfs_snapshot(
                    &*hs,
                    &*ps,
                    &vol,
                    None,
                    &client,
                    "org/priv",
                    "spoof",
                    OciPushOptions {
                        extra_annotations: spoof,
                        ..OciPushOptions::default()
                    },
                )
                .await
                .unwrap_err(),
                Errno::EINVAL
            );

            // Default encrypted push succeeds (also test sharded OCI Image Index).
            let pushed = push_cowfs_snapshot(
                &*hs,
                &*ps,
                &vol,
                None,
                &client,
                "org/priv",
                "v1",
                OciPushOptions {
                    force_index: true,
                    ..OciPushOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(pushed.media_type, OCI_IMAGE_INDEX_MEDIA_TYPE);

            // Verify manifest annotations on index and shard manifest.
            let (_, _, idx_bytes) = client.get_manifest("org/priv", "v1").await.unwrap();
            let idx: OciImageIndex = serde_json::from_slice(&idx_bytes).unwrap();
            let ann = idx.annotations.as_ref().unwrap();
            assert_eq!(
                ann.get(COWFS_ENCRYPTION_MODE_ANNOTATION).map(String::as_str),
                Some(ENCRYPTION_MODE_ENCRYPTED)
            );
            assert_eq!(
                ann.get(COWFS_ORIGIN_LINEAGE_ID_ANNOTATION).map(String::as_str),
                Some(lineage_id_to_hex(&lineage).as_str())
            );
            assert_eq!(
                ann.get(COWFS_KEY_EPOCH_ANNOTATION).map(String::as_str),
                Some("1")
            );

            // Scan EVERY uploaded OCI blob AND manifest: zero plaintext content, inline data,
            // filenames, label, or subvolume names!
            let secrets: &[&[u8]] = &[
                inline_name.as_bytes(),
                inline_secret,
                outline_name.as_bytes(),
                needle,
                b"PRIVATE_LABEL_MARKER",
            ];
            for (dig, raw) in reg.blobs.borrow().iter() {
                for s in secrets {
                    assert!(
                        !raw.windows(s.len()).any(|w| w == *s),
                        "plaintext secret leaked into OCI blob {dig}"
                    );
                }
            }
            for (rf, (_, raw)) in reg.manifests.borrow().iter() {
                for s in secrets {
                    assert!(
                        !raw.windows(s.len()).any(|w| w == *s),
                        "plaintext secret leaked into OCI manifest {rf}"
                    );
                }
            }

            // Lazy RO mount without DEK fails closed with EACCES.
            assert_eq!(
                open_oci_snapshot_cowfs_with_options(
                    reg.client(),
                    "org/priv",
                    "v1",
                    CowFsConfig::local_native(clock()),
                    None,
                    true,
                    OciPullOptions::default(),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // Lazy RO mount WITH keyring succeeds and decrypts both inline & outline files!
            let mounted = open_oci_snapshot_cowfs_with_options(
                reg.client(),
                "org/priv",
                "v1",
                CowFsConfig::local_native(clock()).with_crypto(crypto.clone()),
                None,
                true,
                OciPullOptions::default(),
            )
            .await
            .unwrap();
            let mut ropts = OpenOptions::new();
            ropts.read(true);
            let ei = mounted.lookup(&cred, &mounted.root(), inline_name).await.unwrap();
            let ohi = mounted.open(&cred, &ei.handle, &ropts).await.unwrap();
            let mut bi = vec![0u8; 256];
            let ni = mounted.read_at(&ohi, &mut bi, 0).await.unwrap();
            assert_eq!(&bi[..ni], inline_secret);
            mounted.release(&ohi).await.unwrap();

            let eb = mounted.lookup(&cred, &mounted.root(), outline_name).await.unwrap();
            let ohb = mounted.open(&cred, &eb.handle, &ropts).await.unwrap();
            let mut bb = vec![0u8; outline_secret.len()];
            let nb = mounted.read_at(&ohb, &mut bb, 0).await.unwrap();
            assert_eq!(&bb[..nb], outline_secret.as_slice());
            mounted.release(&ohb).await.unwrap();

            // Pull into fresh store works both zero-knowledge (`crypto: None`) and authenticated!
            let dst_hs = Rc::new(MemoryHeadStore::new());
            let dst_ps = Rc::new(MemoryPackStore::new());
            let dst_vol = VolumeId("pulled-enc".into());
            pull_cowfs_snapshot_with_options(
                &client,
                "org/priv",
                "v1",
                &*dst_hs,
                &*dst_ps,
                &dst_vol,
                None,
                now,
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(crypto),
                    initial_epoch: None,
                },
            )
            .await
            .unwrap();
            assert!(
                crate::fsck::verify_volume_zk(&*dst_hs, &*dst_ps, &dst_vol)
                    .await
                    .unwrap()
                    .ok
            );
        })
        .unwrap();
    }

    #[test]
    fn oci_rejects_plaintext_export_without_opt_in_and_rejects_downgrade_on_import() {
        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let pub_vol = VolumeId("pub-sysroot".into());
            let now = (clock())();
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                pub_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();

            let reg = Rc::new(InMemRegistry::default());
            let client = reg.client();

            // Annotated PublicUnencrypted volume requires explicit `allow_public_unencrypted: true`!
            assert_eq!(
                push_cowfs_snapshot(
                    &*hs,
                    &*ps,
                    &pub_vol,
                    None,
                    &client,
                    "org/pub",
                    "v1",
                    OciPushOptions::default(),
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // With explicit opt-in, push succeeds and stamps `public_unencrypted`.
            push_cowfs_snapshot(
                &*hs,
                &*ps,
                &pub_vol,
                None,
                &client,
                "org/pub",
                "v1",
                OciPushOptions {
                    allow_public_unencrypted: true,
                    ..OciPushOptions::default()
                },
            )
            .await
            .unwrap();

            // Importing plaintext with default `OciPullOptions` (`allow_public_unencrypted = false`)
            // MUST fail closed with EACCES!
            let dst_hs = Rc::new(MemoryHeadStore::new());
            let dst_ps = Rc::new(MemoryPackStore::new());
            assert_eq!(
                pull_cowfs_snapshot_with_options(
                    &client,
                    "org/pub",
                    "v1",
                    &*dst_hs,
                    &*dst_ps,
                    &VolumeId("dst".into()),
                    None,
                    now,
                    None,
                    true,
                    OciPullOptions::default(),
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // Downgrade attack: rewrite plaintext manifest annotations to claim `"encrypted"` ->
            // import MUST reject because actual root blob is NOT a COWE v2 envelope!
            let (_, mt, m_bytes) = client.get_manifest("org/pub", "v1").await.unwrap();
            let mut forged: OciImageManifest = serde_json::from_slice(&m_bytes).unwrap();
            let lin = generate_lineage_id().unwrap();
            let mut fake_ann = BTreeMap::new();
            fake_ann.insert(
                COWFS_ENCRYPTION_MODE_ANNOTATION.into(),
                ENCRYPTION_MODE_ENCRYPTED.into(),
            );
            fake_ann.insert(
                COWFS_ORIGIN_LINEAGE_ID_ANNOTATION.into(),
                lineage_id_to_hex(&lin),
            );
            fake_ann.insert(COWFS_KEY_EPOCH_ANNOTATION.into(), "1".into());
            forged.annotations = Some(fake_ann);
            let forged_bytes = serde_json::to_vec(&forged).unwrap();
            client
                .put_manifest("org/pub", "forged-enc", &mt, &forged_bytes)
                .await
                .unwrap();
            assert_eq!(
                pull_cowfs_snapshot_with_options(
                    &client,
                    "org/pub",
                    "forged-enc",
                    &*dst_hs,
                    &*dst_ps,
                    &VolumeId("dst".into()),
                    None,
                    now,
                    None,
                    true,
                    OciPullOptions::default(),
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // Pulling plaintext snapshot over an existing Encrypted destination volume MUST fail!
            let dek = VolumeDek::generate().unwrap();
            let mut kr = LineageKeyring::new();
            kr.insert(lin, 1, dek).unwrap();
            let enc_ctx = VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr)).unwrap();
            let enc_vol = VolumeId("existing-enc".into());
            CowFs::format_volume_with_crypto(
                &*dst_hs,
                &*dst_ps,
                enc_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&enc_ctx),
            )
            .await
            .unwrap();
            assert_eq!(
                pull_cowfs_snapshot_with_options(
                    &client,
                    "org/pub",
                    "v1",
                    &*dst_hs,
                    &*dst_ps,
                    &enc_vol,
                    None,
                    now,
                    None,
                    true,
                    OciPullOptions {
                        allow_public_unencrypted: true,
                        crypto: None,
                        initial_epoch: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            // Explicit opt-in pull into a fresh destination volume succeeds.
            pull_cowfs_snapshot_with_options(
                &client,
                "org/pub",
                "v1",
                &*dst_hs,
                &*dst_ps,
                &VolumeId("fresh-pub".into()),
                None,
                now,
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: true,
                    crypto: None,
                    initial_epoch: None,
                },
            )
            .await
            .unwrap();
        })
        .unwrap();
    }

    #[test]
    fn h6_default_push_pull_and_lazy_mount_reject_plaintext_and_unannotated_heads() {
        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let now = (clock())();
            let reg = Rc::new(InMemRegistry::default());
            let client = reg.client();

            // Default `OciPushOptions` MUST have `strict_encryption_policy == true` and
            // `allow_public_unencrypted == false`.
            let def = OciPushOptions::default();
            assert!(!def.allow_public_unencrypted);
            assert!(def.strict_encryption_policy);

            // Unannotated local plaintext head (`encryption: None`) rejected by default AND even
            // with `allow_public_unencrypted: true` when `strict_encryption_policy` stays true!
            let legacy_vol = VolumeId("unannotated-plain".into());
            CowFs::format_volume(&*hs, &*ps, legacy_vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            assert_eq!(
                push_cowfs_snapshot(
                    &*hs,
                    &*ps,
                    &legacy_vol,
                    None,
                    &client,
                    "org/legacy",
                    "v1",
                    OciPushOptions::default(),
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            assert_eq!(
                push_cowfs_snapshot(
                    &*hs,
                    &*ps,
                    &legacy_vol,
                    None,
                    &client,
                    "org/legacy",
                    "v1",
                    OciPushOptions {
                        allow_public_unencrypted: true,
                        ..OciPushOptions::default()
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            assert_eq!(
                push_cowfs_snapshot(
                    &*hs,
                    &*ps,
                    &legacy_vol,
                    None,
                    &client,
                    "org/legacy",
                    "v1",
                    OciPushOptions {
                        allow_public_unencrypted: false,
                        strict_encryption_policy: false,
                        ..OciPushOptions::default()
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // Annotated PublicUnencrypted volume requires explicit `allow_public_unencrypted: true`.
            let pub_vol = VolumeId("pub-vol".into());
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                pub_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();
            push_cowfs_snapshot(
                &*hs,
                &*ps,
                &pub_vol,
                None,
                &client,
                "org/pub-h6",
                "v1",
                OciPushOptions {
                    allow_public_unencrypted: true,
                    ..OciPushOptions::default()
                },
            )
            .await
            .unwrap();

            // Default `pull_cowfs_snapshot` wrapper rejects plaintext even on a fresh destination!
            let dst_hs = Rc::new(MemoryHeadStore::new());
            let dst_ps = Rc::new(MemoryPackStore::new());
            assert_eq!(
                pull_cowfs_snapshot(
                    &client,
                    "org/pub-h6",
                    "v1",
                    &*dst_hs,
                    &*dst_ps,
                    &VolumeId("fresh-dst".into()),
                    None,
                    now,
                    None,
                    true,
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // Default `open_oci_snapshot_cowfs` wrapper rejects plaintext when crypto is None!
            assert_eq!(
                open_oci_snapshot_cowfs(
                    client.clone(),
                    "org/pub-h6",
                    "v1",
                    CowFsConfig::local_native(clock()),
                    None,
                    true,
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );

            // Explicit `open_oci_snapshot_cowfs_with_options` with `allow_public_unencrypted: true`
            // succeeds on the public snapshot.
            let ro = open_oci_snapshot_cowfs_with_options(
                client,
                "org/pub-h6",
                "v1",
                CowFsConfig::local_native(clock()),
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: true,
                    ..OciPullOptions::default()
                },
            )
            .await
            .unwrap();
            ro.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn h8_remote_encrypted_restore_adopts_imported_lineage_before_begin_receive() {
        use crate::remote::{RemoteHttpReply, RemoteVolumeStore, RemoteVolumeTransport};
        use abi::remote_volume::{Operation as Op, Receipt, Response as Reply, VolumeError};
        use std::cell::RefCell;

        struct MockRestoreTransport {
            ops_log: RefCell<Vec<String>>,
            meta: RefCell<Option<VolumeEncryptionMeta>>,
            head: RefCell<Option<VolumeHead>>,
            nodes: RefCell<HashMap<Digest, Vec<u8>>>,
            packs: RefCell<HashMap<PackId, Vec<u8>>>,
            blocks: RefCell<HashMap<Digest, BlockLoc>>,
            in_receive: RefCell<bool>,
        }

        impl MockRestoreTransport {
            fn new() -> Self {
                Self {
                    ops_log: RefCell::new(Vec::new()),
                    meta: RefCell::new(None),
                    head: RefCell::new(None),
                    nodes: RefCell::new(HashMap::new()),
                    packs: RefCell::new(HashMap::new()),
                    blocks: RefCell::new(HashMap::new()),
                    in_receive: RefCell::new(false),
                }
            }

            fn json_ok(reply: Reply) -> RemoteHttpReply {
                let body = serde_json::to_vec(&reply).unwrap();
                RemoteHttpReply {
                    status: 200,
                    content_length: Some(body.len() as u64),
                    body,
                }
            }

            fn err(status: u16, errno: Errno) -> RemoteHttpReply {
                let body = serde_json::to_vec(&VolumeError::new(errno)).unwrap();
                RemoteHttpReply {
                    status,
                    content_length: Some(body.len() as u64),
                    body,
                }
            }
        }

        #[derive(Clone)]
        struct SharedMock(Rc<MockRestoreTransport>);

        impl RemoteVolumeTransport for SharedMock {
            fn monotonic_seconds(&self) -> u64 {
                100
            }

            fn fetch<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                _headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, RemoteHttpReply> {
                let inner = Rc::clone(&self.0);
                let method = method.to_string();
                let path = path.to_string();
                let body = body.to_vec();
                Box::pin(async move {
                    if path.contains("/rpc") {
                        let req: abi::remote_volume::Request =
                            serde_json::from_slice(&body).unwrap();
                        let op = req.call;
                        let tag = match &op {
                            Op::Hello { .. } => "Hello",
                            Op::FormatVersion {} => "FormatVersion",
                            Op::ReadHead {} => "ReadHead",
                            Op::GetEncryptionMeta {} => "GetEncryptionMeta",
                            Op::InitVolumeMode { .. } => "InitVolumeMode",
                            Op::BeginReceive {} => "BeginReceive",
                            Op::StageObjects { .. } => "StageObjects",
                            Op::Receive { .. } => "Receive",
                            Op::DetachRw { .. } => "DetachRw",
                            Op::GetNode { .. } => "GetNode",
                            Op::LookupBlock { .. } => "LookupBlock",
                            _ => "Other",
                        };
                        inner.ops_log.borrow_mut().push(tag.into());
                        return Ok(match op {
                            Op::Hello { versions } => MockRestoreTransport::json_ok(
                                Reply::Version {
                                    version: versions[0],
                                    tenant: "test-tenant".into(),
                                },
                            ),
                            Op::FormatVersion {} => MockRestoreTransport::json_ok(Reply::Version {
                                version: COWFS_FORMAT_VERSION,
                                tenant: "test-tenant".into(),
                            }),
                            Op::ReadHead {} => match inner.head.borrow().clone() {
                                Some(h) => MockRestoreTransport::json_ok(Reply::Head(h)),
                                None => MockRestoreTransport::err(404, Errno::ENOENT),
                            },
                            Op::GetEncryptionMeta {} => {
                                // Mimic DO `ensure_volume_encryption`: allocate random lineage if unset!
                                let mut m = inner.meta.borrow_mut();
                                if m.is_none() {
                                    *m = Some(
                                        VolumeEncryptionMeta::encrypted(
                                            generate_lineage_id().unwrap(),
                                            1,
                                        )
                                        .unwrap(),
                                    );
                                }
                                MockRestoreTransport::json_ok(Reply::EncryptionMeta(
                                    m.clone().unwrap(),
                                ))
                            }
                            Op::InitVolumeMode {
                                mode,
                                initial_epoch,
                            } => {
                                if inner.head.borrow().is_some() {
                                    return Ok(MockRestoreTransport::err(409, Errno::EEXIST));
                                }
                                let upd = initial_epoch.unwrap();
                                upd.validate().unwrap();
                                assert_eq!(mode, VolumeEncryptionMode::Encrypted);
                                let adopted = VolumeEncryptionMeta::encrypted(
                                    upd.origin_lineage_id,
                                    upd.new_key_epoch,
                                )
                                .unwrap();
                                *inner.meta.borrow_mut() = Some(adopted.clone());
                                MockRestoreTransport::json_ok(Reply::EncryptionMeta(adopted))
                            }
                            Op::BeginReceive {} => {
                                let mut m = inner.meta.borrow_mut();
                                if m.is_none() {
                                    *m = Some(
                                        VolumeEncryptionMeta::encrypted(
                                            generate_lineage_id().unwrap(),
                                            1,
                                        )
                                        .unwrap(),
                                    );
                                }
                                *inner.in_receive.borrow_mut() = true;
                                let h = VolumeHead {
                                    format_version: COWFS_FORMAT_VERSION,
                                    volume: VolumeId("remote-dst".into()),
                                    incarnation: 1,
                                    fence: 1,
                                    epoch: 0,
                                    root: CasDigest::ZERO,
                                    parent_volume: None,
                                    ephemeral_if_unmodified: false,
                                    modified: false,
                                    updated_at: (clock())(),
                                    encryption: m.clone(),
                                };
                                MockRestoreTransport::json_ok(Reply::Attached {
                                    head: h,
                                    forked_from: None,
                                    expires: 160,
                                })
                            }
                            Op::StageObjects { nodes, blocks, .. } => {
                                let active_meta = inner.meta.borrow().clone().unwrap();
                                for (d, raw) in nodes {
                                    let env = inspect_outer_envelope_verified(&d, &raw).unwrap();
                                    if !active_meta.allows_lineage(&env.origin_lineage_id) {
                                        return Ok(MockRestoreTransport::err(403, Errno::EACCES));
                                    }
                                    inner.nodes.borrow_mut().insert(d, raw);
                                }
                                for (d, loc) in blocks {
                                    inner.blocks.borrow_mut().insert(d, loc);
                                }
                                MockRestoreTransport::json_ok(Reply::Done)
                            }
                            Op::GetNode { digest } => match inner.nodes.borrow().get(&digest) {
                                Some(b) => MockRestoreTransport::json_ok(Reply::Node(b.clone())),
                                None => MockRestoreTransport::err(404, Errno::ENOENT),
                            },
                            Op::LookupBlock { digest } => MockRestoreTransport::json_ok(
                                Reply::Block(inner.blocks.borrow().get(&digest).cloned()),
                            ),
                            Op::Receive { request, snapshot } => {
                                let h = VolumeHead {
                                    format_version: COWFS_FORMAT_VERSION,
                                    volume: request.volume.clone(),
                                    incarnation: request.expected_incarnation,
                                    fence: request.expected_fence,
                                    epoch: request.expected_epoch + 1,
                                    root: request.new_root,
                                    parent_volume: None,
                                    ephemeral_if_unmodified: false,
                                    modified: true,
                                    updated_at: request.committed_at,
                                    encryption: inner.meta.borrow().clone(),
                                };
                                *inner.head.borrow_mut() = Some(h.clone());
                                let payload = match snapshot.as_deref() {
                                    Some(name) => serde_json::to_vec(&(&request, name)).unwrap(),
                                    None => serde_json::to_vec(&request).unwrap(),
                                };
                                MockRestoreTransport::json_ok(Reply::Receipt(Receipt {
                                    op_id: request.op_id,
                                    payload_hash: sha384(&payload),
                                    head: h,
                                }))
                            }
                            Op::DetachRw { .. } => {
                                *inner.in_receive.borrow_mut() = false;
                                MockRestoreTransport::json_ok(Reply::Done)
                            }
                            _ => MockRestoreTransport::err(500, Errno::EIO),
                        });
                    }
                    if path.contains("/packs/") {
                        let pid_str = path.rsplit('/').next().unwrap();
                        let pid = PackId(pid_str.to_string());
                        if method == "HEAD" {
                            if let Some(p) = inner.packs.borrow().get(&pid) {
                                return Ok(RemoteHttpReply {
                                    status: 200,
                                    content_length: Some(p.len() as u64),
                                    body: vec![],
                                });
                            }
                            return Ok(MockRestoreTransport::err(404, Errno::ENOENT));
                        }
                        if method == "PUT" {
                            let tr = decode_pack_trailer(&body).unwrap();
                            let meta = PackMeta {
                                pack_id: pid.clone(),
                                size: body.len() as u32,
                                entry_count: tr.entries.len() as u32,
                                created_at: (clock())(),
                            };
                            inner.packs.borrow_mut().insert(pid, body);
                            let resp_body = serde_json::to_vec(&meta).unwrap();
                            return Ok(RemoteHttpReply {
                                status: 200,
                                content_length: Some(resp_body.len() as u64),
                                body: resp_body,
                            });
                        }
                    }
                    Ok(MockRestoreTransport::err(404, Errno::ENOENT))
                })
            }
        }

        vfs::now_or_never(async {
            let now = (clock())();
            let src_hs = Rc::new(MemoryHeadStore::new());
            let src_ps = Rc::new(MemoryPackStore::new());
            let src_vol = VolumeId("enc-backup-src".into());
            let lin = generate_lineage_id().unwrap();
            let dek = VolumeDek::generate().unwrap();
            let mut kr = LineageKeyring::new();
            kr.insert(lin, 2, dek.clone()).unwrap();
            let sealed_keyring = kr.seal_keyring(lin, 2, &dek).unwrap();
            let enc_ctx = VolumeCryptoContext::encrypted_rw(lin, 2, Arc::new(kr)).unwrap();
            CowFs::format_volume_with_crypto(
                &*src_hs,
                &*src_ps,
                src_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&enc_ctx),
            )
            .await
            .unwrap();
            let fs = CowFs::open(
                src_hs.clone(),
                src_ps.clone(),
                src_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(enc_ctx.clone()),
            )
            .await
            .unwrap();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true);
            let (_, fh) = fs
                .create(&Cred::root(), &fs.root(), "inline.txt", 0o600, &wopts)
                .await
                .unwrap();
            fs.write_at(&fh, b"inline-encrypted-backup", WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fh).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();

            let reg = Rc::new(InMemRegistry::default());
            let client = reg.client();
            push_cowfs_snapshot(
                &*src_hs,
                &*src_ps,
                &src_vol,
                None,
                &client,
                "org/enc-backup",
                "v2",
                OciPushOptions::default(),
            )
            .await
            .unwrap();

            let mk_update = |u_lin: LineageId, u_ep: KeyEpoch| KeyEpochUpdate {
                origin_lineage_id: u_lin,
                new_key_epoch: u_ep,
                wraps: vec![cowtree::StoredDekWrap {
                    recipient_kid_hex: "a".repeat(96),
                    granter_kid_hex: "b".repeat(96),
                    origin_lineage_id: u_lin,
                    key_epoch: u_ep,
                    wrap_json: r#"{"v":2}"#.into(),
                }],
                sealed_keyring: sealed_keyring.clone(),
            };

            // 1. Missing `initial_epoch` on fresh remote volume with unrelated random lineage
            //    MUST fail closed with EACCES before calling `BeginReceive` / `StageObjects`!
            let dst_vol = VolumeId("remote-dst".into());
            let t_missing = Rc::new(MockRestoreTransport::new());
            let store_missing = RemoteVolumeStore::new(dst_vol.clone(), SharedMock(t_missing.clone()));
            assert_eq!(
                pull_cowfs_snapshot_to_remote(
                    &client,
                    "org/enc-backup",
                    "v2",
                    &store_missing,
                    &dst_vol,
                    None,
                    now,
                    None,
                    true,
                    OciPullOptions::default(),
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            assert!(!t_missing.ops_log.borrow().iter().any(|s| s == "StageObjects"));

            // 2. Mismatched `initial_epoch` lineage or epoch MUST fail closed with EINVAL before
            //    sending `InitVolumeMode`!
            let t_bad = Rc::new(MockRestoreTransport::new());
            let store_bad = RemoteVolumeStore::new(dst_vol.clone(), SharedMock(t_bad.clone()));
            assert_eq!(
                pull_cowfs_snapshot_to_remote(
                    &client,
                    "org/enc-backup",
                    "v2",
                    &store_bad,
                    &dst_vol,
                    None,
                    now,
                    None,
                    true,
                    OciPullOptions {
                        initial_epoch: Some(mk_update(generate_lineage_id().unwrap(), 2)),
                        ..OciPullOptions::default()
                    },
                )
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert!(!t_bad.ops_log.borrow().iter().any(|s| s == "InitVolumeMode"));

            // 3. Matching `initial_epoch` calls `InitVolumeMode` strictly BEFORE `BeginReceive`,
            //    adopts `(lin, 2)`, stages envelopes cleanly, and commits the restored head!
            let t_ok = Rc::new(MockRestoreTransport::new());
            let store_ok = RemoteVolumeStore::new(dst_vol.clone(), SharedMock(t_ok.clone()));
            let resp = pull_cowfs_snapshot_to_remote(
                &client,
                "org/enc-backup",
                "v2",
                &store_ok,
                &dst_vol,
                None,
                now,
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(enc_ctx),
                    initial_epoch: Some(mk_update(lin, 2)),
                },
            )
            .await
            .unwrap();
            assert_eq!(resp.volume, "remote-dst");
            let ops = t_ok.ops_log.borrow();
            let init_idx = ops.iter().position(|s| s == "InitVolumeMode").unwrap();
            let begin_idx = ops.iter().position(|s| s == "BeginReceive").unwrap();
            let stage_idx = ops.iter().position(|s| s == "StageObjects").unwrap();
            assert!(
                init_idx < begin_idx && begin_idx < stage_idx,
                "expected InitVolumeMode < BeginReceive < StageObjects, got {ops:?}"
            );
            let adopted = t_ok.meta.borrow().clone().unwrap();
            assert_eq!(adopted.origin_lineage_id, lin);
            assert_eq!(adopted.key_epoch, 2);
        })
        .unwrap();
    }

    #[test]
    fn restore_reuse_skips_existing_ancestor_nodes_and_unpinned_pack_blocks() {
        use crate::remote::{RemoteHttpReply, RemoteVolumeStore, RemoteVolumeTransport};
        use abi::remote_volume::{Operation as Op, Receipt, Response as Reply, VolumeError};
        use std::cell::RefCell;

        #[derive(Default)]
        struct StrictRestoreState {
            meta: Option<VolumeEncryptionMeta>,
            head: Option<VolumeHead>,
            nodes: HashMap<Digest, Vec<u8>>,
            blocks: HashMap<Digest, BlockLoc>,
            packs: HashMap<PackId, Vec<u8>>,
            pinned_packs: HashSet<(u64, PackId)>,
            fence: u64,
            stage_calls: usize,
            put_pack_calls: usize,
            staged_nodes_total: usize,
            staged_blocks_total: usize,
        }

        #[derive(Clone)]
        struct StrictTransport(Rc<RefCell<StrictRestoreState>>);

        impl StrictTransport {
            fn json_ok(r: Reply) -> RemoteHttpReply {
                let body = serde_json::to_vec(&r).unwrap();
                RemoteHttpReply {
                    status: 200,
                    content_length: Some(body.len() as u64),
                    body,
                }
            }
            fn err(status: u16, errno: Errno) -> RemoteHttpReply {
                let body = serde_json::to_vec(&VolumeError::new(errno)).unwrap();
                RemoteHttpReply {
                    status,
                    content_length: Some(body.len() as u64),
                    body,
                }
            }
        }

        impl RemoteVolumeTransport for StrictTransport {
            fn monotonic_seconds(&self) -> u64 {
                100
            }
            fn fetch<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, RemoteHttpReply> {
                let st_rc = self.0.clone();
                let method = method.to_string();
                let path = path.to_string();
                let headers = headers.to_vec();
                let body = body.to_vec();
                Box::pin(async move {
                    let mut st = st_rc.borrow_mut();
                    if path.contains("/rpc") {
                        let req: abi::remote_volume::Request =
                            serde_json::from_slice(&body).unwrap();
                        let op = req.call;
                        return Ok(match op {
                            Op::Hello { .. } => Self::json_ok(Reply::Version {
                                version: abi::contract::Boundary::Volume.version(),
                                tenant: "t1".into(),
                            }),
                            Op::FormatVersion {} => Self::json_ok(Reply::Version {
                                version: COWFS_FORMAT_VERSION,
                                tenant: "t1".into(),
                            }),
                            Op::ReadHead {} => match st.head.clone() {
                                Some(h) => Self::json_ok(Reply::Head(h)),
                                None => Self::err(404, Errno::ENOENT),
                            },
                            Op::GetEncryptionMeta {} => {
                                let meta = st.meta.clone().unwrap_or_else(|| {
                                    VolumeEncryptionMeta::encrypted(
                                        generate_lineage_id().unwrap(),
                                        1,
                                    )
                                    .unwrap()
                                });
                                Self::json_ok(Reply::EncryptionMeta(meta))
                            }
                            Op::InitVolumeMode {
                                mode,
                                initial_epoch,
                            } => {
                                assert_eq!(mode, VolumeEncryptionMode::Encrypted);
                                let upd = initial_epoch.unwrap();
                                upd.validate().unwrap();
                                let meta = VolumeEncryptionMeta::encrypted(
                                    upd.origin_lineage_id,
                                    upd.new_key_epoch,
                                )
                                .unwrap();
                                st.meta = Some(meta.clone());
                                Self::json_ok(Reply::EncryptionMeta(meta))
                            }
                            Op::BeginReceive {} => {
                                st.fence += 1;
                                let h = VolumeHead {
                                    format_version: COWFS_FORMAT_VERSION,
                                    volume: VolumeId("strict-dst".into()),
                                    incarnation: 1,
                                    fence: st.fence,
                                    epoch: 0,
                                    root: CasDigest::ZERO,
                                    parent_volume: None,
                                    ephemeral_if_unmodified: false,
                                    modified: false,
                                    updated_at: (clock())(),
                                    encryption: st.meta.clone(),
                                };
                                Self::json_ok(Reply::Attached {
                                    head: h,
                                    forked_from: None,
                                    expires: 999,
                                })
                            }
                            Op::AttachRw { .. } => {
                                let mut h = match st.head.clone() {
                                    Some(h) => h,
                                    None => return Ok(Self::err(404, Errno::ENOENT)),
                                };
                                st.fence += 1;
                                h.fence = st.fence;
                                h.encryption = st.meta.clone();
                                st.head = Some(h.clone());
                                Self::json_ok(Reply::Attached {
                                    head: h,
                                    forked_from: None,
                                    expires: 999,
                                })
                            }
                            Op::StageObjects {
                                lease,
                                nodes,
                                packs,
                                blocks,
                            } => {
                                st.stage_calls += 1;
                                st.staged_nodes_total += nodes.len();
                                st.staged_blocks_total += blocks.len();
                                let allow_historical = st.head.is_none();
                                let meta = st.meta.clone().unwrap();
                                // Mirror storage_do.rs:5088-5099: every staged block MUST reference
                                // a pack listed in `packs` that holds a verified staging pin for
                                // this exact fence!
                                let mut pins: HashSet<PackId> = HashSet::new();
                                for p in &packs {
                                    if !st.pinned_packs.contains(&(lease.fence, p.pack_id.clone()))
                                    {
                                        return Ok(Self::err(500, Errno::EIO));
                                    }
                                    pins.insert(p.pack_id.clone());
                                }
                                for (d, loc) in blocks {
                                    if !pins.contains(&loc.pack_id) {
                                        return Ok(Self::err(500, Errno::EIO));
                                    }
                                    st.blocks.insert(d, loc);
                                }
                                // Mirror storage_do.rs:5133-5160: once a head exists
                                // (`!allow_historical`), resubmitting any ancestor-lineage or
                                // stale-epoch node MUST fail!
                                for (d, raw) in nodes {
                                    let env = inspect_outer_envelope_verified(&d, &raw).unwrap();
                                    let is_own = env.origin_lineage_id == meta.origin_lineage_id;
                                    if !is_own && (!allow_historical || env.kind == EnvelopeKind::RootObject)
                                    {
                                        return Ok(Self::err(400, Errno::EINVAL));
                                    }
                                    if !allow_historical && !meta.allows_write_epoch(env.key_epoch) {
                                        return Ok(Self::err(409, Errno::ESTALE));
                                    }
                                    st.nodes.insert(d, raw);
                                }
                                Self::json_ok(Reply::Done)
                            }
                            Op::GetNode { digest } => match st.nodes.get(&digest) {
                                Some(b) => Self::json_ok(Reply::Node(b.clone())),
                                None => Self::err(404, Errno::ENOENT),
                            },
                            Op::LookupBlock { digest } => {
                                Self::json_ok(Reply::Block(st.blocks.get(&digest).cloned()))
                            }
                            Op::Receive { request, snapshot } => {
                                let allow_historical = st.head.is_none();
                                let mut meta = st.meta.clone().unwrap();
                                for (d, raw) in &request.put_nodes {
                                    let env = inspect_outer_envelope_verified(d, raw).unwrap();
                                    let is_own = env.origin_lineage_id == meta.origin_lineage_id;
                                    if !is_own {
                                        if allow_historical && *d != request.new_root {
                                            if !meta.ancestor_lineages.contains(&env.origin_lineage_id)
                                            {
                                                meta.ancestor_lineages.push(env.origin_lineage_id);
                                            }
                                        } else {
                                            return Ok(Self::err(400, Errno::EINVAL));
                                        }
                                    }
                                    st.nodes.insert(*d, raw.clone());
                                }
                                for (d, loc) in &request.put_blocks {
                                    if !st
                                        .pinned_packs
                                        .contains(&(request.expected_fence, loc.pack_id.clone()))
                                    {
                                        return Ok(Self::err(500, Errno::EIO));
                                    }
                                    st.blocks.insert(*d, loc.clone());
                                }
                                // Ensure root is present and all existing nodes satisfy allows_lineage.
                                let root_raw = st.nodes.get(&request.new_root).unwrap();
                                let root_env =
                                    inspect_outer_envelope_verified(&request.new_root, root_raw)
                                        .unwrap();
                                assert_eq!(root_env.origin_lineage_id, meta.origin_lineage_id);
                                st.meta = Some(meta.clone());
                                let h = VolumeHead {
                                    format_version: COWFS_FORMAT_VERSION,
                                    volume: request.volume.clone(),
                                    incarnation: request.expected_incarnation,
                                    fence: request.expected_fence,
                                    epoch: request.expected_epoch + 1,
                                    root: request.new_root,
                                    parent_volume: None,
                                    ephemeral_if_unmodified: false,
                                    modified: true,
                                    updated_at: request.committed_at,
                                    encryption: Some(meta),
                                };
                                st.head = Some(h.clone());
                                let payload = match snapshot.as_deref() {
                                    Some(name) => serde_json::to_vec(&(&request, name)).unwrap(),
                                    None => serde_json::to_vec(&request).unwrap(),
                                };
                                Self::json_ok(Reply::Receipt(Receipt {
                                    op_id: request.op_id,
                                    payload_hash: sha384(&payload),
                                    head: h,
                                }))
                            }
                            Op::DetachRw { .. } => Self::json_ok(Reply::Done),
                            _ => Self::err(500, Errno::EIO),
                        });
                    }
                    if path.contains("/packs/") {
                        let pid = PackId(path.rsplit('/').next().unwrap().to_string());
                        if method == "HEAD" {
                            return Ok(match st.packs.get(&pid) {
                                Some(p) => RemoteHttpReply {
                                    status: 200,
                                    content_length: Some(p.len() as u64),
                                    body: vec![],
                                },
                                None => Self::err(404, Errno::ENOENT),
                            });
                        }
                        if method == "GET" {
                            let Some(p) = st.packs.get(&pid) else {
                                return Ok(Self::err(404, Errno::ENOENT));
                            };
                            let range_hdr = headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                                .map(|(_, v)| v.as_str())
                                .unwrap();
                            let spec = range_hdr.strip_prefix("bytes=").unwrap();
                            let (a, b) = spec.split_once('-').unwrap();
                            let start: usize = a.parse().unwrap();
                            let end: usize = b.parse().unwrap();
                            let slice = p[start..=end].to_vec();
                            return Ok(RemoteHttpReply {
                                status: 206,
                                content_length: Some(slice.len() as u64),
                                body: slice,
                            });
                        }
                        if method == "PUT" {
                            st.put_pack_calls += 1;
                            let fence: u64 = headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("x-os-fence"))
                                .unwrap()
                                .1
                                .parse()
                                .unwrap();
                            let tr = decode_pack_trailer(&body).unwrap();
                            let meta = PackMeta {
                                pack_id: pid.clone(),
                                size: body.len() as u32,
                                entry_count: tr.entries.len() as u32,
                                created_at: (clock())(),
                            };
                            st.packs.insert(pid.clone(), body);
                            st.pinned_packs.insert((fence, pid));
                            let resp_body = serde_json::to_vec(&meta).unwrap();
                            return Ok(RemoteHttpReply {
                                status: 200,
                                content_length: Some(resp_body.len() as u64),
                                body: resp_body,
                            });
                        }
                    }
                    Ok(Self::err(404, Errno::ENOENT))
                })
            }
        }

        vfs::now_or_never(async {
            let now = (clock())();
            let src_hs = Rc::new(MemoryHeadStore::new());
            let src_ps = Rc::new(MemoryPackStore::new());

            // Build parent encrypted volume (`parent_lin`, epoch 1) with an 8 KiB extent file so a
            // real `COWP` v2 pack + `COWE` v2 leaf node are produced under `parent_lin`.
            let parent_vol = VolumeId("reuse-parent".into());
            let parent_lin = generate_lineage_id().unwrap();
            let parent_dek = VolumeDek::generate().unwrap();
            let mut pkr = LineageKeyring::new();
            pkr.insert(parent_lin, 1, parent_dek.clone()).unwrap();
            let parent_ctx =
                VolumeCryptoContext::encrypted_rw(parent_lin, 1, Arc::new(pkr)).unwrap();
            CowFs::format_volume_with_crypto(
                &*src_hs,
                &*src_ps,
                parent_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&parent_ctx),
            )
            .await
            .unwrap();
            let pfs = CowFs::open(
                src_hs.clone(),
                src_ps.clone(),
                parent_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(parent_ctx),
            )
            .await
            .unwrap();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true);
            let (_, fh) = pfs
                .create(&Cred::root(), &pfs.root(), "ancestor.bin", 0o600, &wopts)
                .await
                .unwrap();
            let ancestor_data = vec![0x41u8; 8 * 1024];
            pfs.write_at(&fh, &ancestor_data, WriteAt::Offset(0))
                .await
                .unwrap();
            pfs.release(&fh).await.unwrap();
            // Create a second subvolume `@base` so its entire `parent_lin` leaf node remains
            // untouched and inherited across child commits!
            pfs.create_subvol("@base", 0o755).await.unwrap();
            pfs.commit_tx_group().await.unwrap();
            let parent_head = pfs.current_head();
            pfs.close_clean().await.unwrap();

            // Fork into child volume (`child_lin`, epoch 2) carrying `parent_lin` in keyring.
            let child_vol = VolumeId("reuse-child".into());
            let child_lin = generate_lineage_id().unwrap();
            let child_dek = VolumeDek::generate().unwrap();
            let mut ckr = LineageKeyring::new();
            ckr.insert(parent_lin, 1, parent_dek).unwrap();
            ckr.insert(child_lin, 2, child_dek.clone()).unwrap();
            let sealed_kr = ckr.seal_keyring(child_lin, 2, &child_dek).unwrap();
            let child_ctx =
                VolumeCryptoContext::encrypted_rw(child_lin, 2, Arc::new(ckr)).unwrap();
            src_hs
                .create_volume(
                    &VolumeHead {
                        format_version: COWFS_FORMAT_VERSION,
                        volume: child_vol.clone(),
                        incarnation: 1,
                        fence: 1,
                        epoch: 0,
                        root: parent_head.root,
                        parent_volume: Some(parent_vol.clone()),
                        ephemeral_if_unmodified: false,
                        modified: false,
                        updated_at: now,
                        encryption: Some(VolumeEncryptionMeta {
                            mode: VolumeEncryptionMode::Encrypted,
                            origin_lineage_id: child_lin,
                            key_epoch: 2,
                            min_write_epoch: 2,
                            rekey_required: false,
                            ancestor_lineages: vec![parent_lin],
                        }),
                    },
                    &[],
                )
                .await
                .unwrap();
            // Open child with rotated write key `(child_lin, 2)` and write `v1.bin` into `@`.
            let cfs = CowFs::open(
                src_hs.clone(),
                src_ps.clone(),
                child_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(child_ctx.clone()),
            )
            .await
            .unwrap();
            let (_, fh1) = cfs
                .create(&Cred::root(), &cfs.root(), "v1.bin", 0o600, &wopts)
                .await
                .unwrap();
            cfs.write_at(&fh1, &vec![0x42u8; 8 * 1024], WriteAt::Offset(0))
                .await
                .unwrap();
            cfs.release(&fh1).await.unwrap();
            cfs.commit_tx_group().await.unwrap();

            let reg = Rc::new(InMemRegistry::default());
            let client = reg.client();
            push_cowfs_snapshot(
                &*src_hs,
                &*src_ps,
                &child_vol,
                None,
                &client,
                "org/forked-reuse",
                "v1",
                OciPushOptions::default(),
            )
            .await
            .unwrap();

            // Write `v2.bin` into `@` (keeping inherited `@base` ancestor node and `ancestor.bin`
            // / `v1.bin` packs untouched!) and push `v2`.
            let (_, fh2) = cfs
                .create(&Cred::root(), &cfs.root(), "v2.bin", 0o600, &wopts)
                .await
                .unwrap();
            cfs.write_at(&fh2, &vec![0x43u8; 8 * 1024], WriteAt::Offset(0))
                .await
                .unwrap();
            cfs.release(&fh2).await.unwrap();
            cfs.commit_tx_group().await.unwrap();
            cfs.close_clean().await.unwrap();

            push_cowfs_snapshot(
                &*src_hs,
                &*src_ps,
                &child_vol,
                None,
                &client,
                "org/forked-reuse",
                "v2",
                OciPushOptions::default(),
            )
            .await
            .unwrap();

            let init_upd = KeyEpochUpdate {
                origin_lineage_id: child_lin,
                new_key_epoch: 2,
                wraps: vec![cowtree::StoredDekWrap {
                    recipient_kid_hex: "a".repeat(96),
                    granter_kid_hex: "b".repeat(96),
                    origin_lineage_id: child_lin,
                    key_epoch: 2,
                    wrap_json: r#"{"v":2}"#.into(),
                }],
                sealed_keyring: sealed_kr,
            };

            let dst_vol = VolumeId("strict-dst".into());
            let state = Rc::new(RefCell::new(StrictRestoreState::default()));
            let store = RemoteVolumeStore::new(dst_vol.clone(), StrictTransport(state.clone()));

            // 1. Initial empty-volume restore of `v1` installs ancestor node (`@base`) + both packs.
            let r1 = pull_cowfs_snapshot_to_remote(
                &client,
                "org/forked-reuse",
                "v1",
                &store,
                &dst_vol,
                None,
                now,
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(child_ctx.clone()),
                    initial_epoch: Some(init_upd),
                },
            )
            .await
            .unwrap();
            assert!(r1.packs_pulled >= 2, "expected parent + v1 packs pulled, got {}", r1.packs_pulled);
            assert!(
                state
                    .borrow()
                    .meta
                    .as_ref()
                    .unwrap()
                    .ancestor_lineages
                    .contains(&parent_lin),
                "initial restore must record inherited ancestor lineage"
            );

            // 2. Repeated restore of identical `v1` onto already-populated volume MUST NOT stage
            //    unpinned pack locations OR resubmit existing ancestor nodes!
            {
                let mut st = state.borrow_mut();
                st.stage_calls = 0;
                st.put_pack_calls = 0;
                st.staged_nodes_total = 0;
                st.staged_blocks_total = 0;
            }
            let r1_repeat = pull_cowfs_snapshot_with_options(
                &client,
                "org/forked-reuse",
                "v1",
                &store,
                &store,
                &dst_vol,
                Some("v1-repeat"),
                Timespec { sec: now.sec + 1, nsec: 0 },
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(child_ctx.clone()),
                    initial_epoch: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(r1_repeat.packs_pulled, 0);
            assert_eq!(r1_repeat.nodes_pulled, 0);
            assert_eq!(state.borrow().stage_calls, 0);
            assert_eq!(state.borrow().put_pack_calls, 0);

            // 3. Overlapping restore of `v2` onto already-populated volume reuses existing ancestor
            //    nodes & packs by digest and stages ONLY the brand-new `v2` pack & child nodes!
            {
                let mut st = state.borrow_mut();
                st.stage_calls = 0;
                st.put_pack_calls = 0;
                st.staged_nodes_total = 0;
                st.staged_blocks_total = 0;
            }
            let r2 = pull_cowfs_snapshot_with_options(
                &client,
                "org/forked-reuse",
                "v2",
                &store,
                &store,
                &dst_vol,
                None,
                Timespec { sec: now.sec + 2, nsec: 0 },
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(child_ctx.clone()),
                    initial_epoch: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(r2.packs_pulled, 1, "only the single new v2 pack should be fetched");
            assert!(r2.nodes_pulled > 0, "new v2 child nodes should be staged");
            assert_eq!(state.borrow().put_pack_calls, 1);

            // 4. Orphan unindexed pack on destination: pack exists in `PackStore`, but `blocks` is
            //    empty -> pull acquires a staging pin via `write_pack` and stages WITH `PackMeta`
            //    (never `packs = &[]`), succeeding cleanly!
            let orphan_state = Rc::new(RefCell::new(StrictRestoreState::default()));
            for (pid, bytes) in state.borrow().packs.iter() {
                orphan_state.borrow_mut().packs.insert(pid.clone(), bytes.clone());
            }
            let orphan_store = RemoteVolumeStore::new(
                VolumeId("strict-dst".into()),
                StrictTransport(orphan_state.clone()),
            );
            let r_orphan = pull_cowfs_snapshot_to_remote(
                &client,
                "org/forked-reuse",
                "v1",
                &orphan_store,
                &VolumeId("strict-dst".into()),
                None,
                Timespec { sec: now.sec + 3, nsec: 0 },
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(child_ctx),
                    initial_epoch: Some(KeyEpochUpdate {
                        origin_lineage_id: child_lin,
                        new_key_epoch: 2,
                        wraps: vec![cowtree::StoredDekWrap {
                            recipient_kid_hex: "a".repeat(96),
                            granter_kid_hex: "b".repeat(96),
                            origin_lineage_id: child_lin,
                            key_epoch: 2,
                            wrap_json: r#"{"v":2}"#.into(),
                        }],
                        sealed_keyring: vec![1, 2, 3],
                    }),
                },
            )
            .await
            .unwrap();
            assert_eq!(r_orphan.packs_pulled, 0, "existing orphan packs should not be re-fetched from OCI");
            assert!(
                orphan_state.borrow().put_pack_calls >= 2,
                "orphan packs with missing block rows must acquire a staging pin via write_pack"
            );
        })
        .unwrap();
    }

    #[test]
    fn wave_e_shared_pack_restore_reuse_and_fsck_succeed_when_trailer_returns_eacces() {
        use std::cell::Cell;

        struct SharedScopedPackStore {
            inner: Rc<MemoryPackStore>,
            shared_pack: PackId,
            allowed_ranges: Vec<(u32, u32)>,
            deny_stat: Cell<bool>,
            trailer_eacces_hits: Cell<usize>,
            full_read_eacces_hits: Cell<usize>,
            range_reads: Cell<usize>,
            write_calls: Cell<usize>,
            tamper_offset: Cell<Option<usize>>,
        }

        impl PackStore for SharedScopedPackStore {
            fn write_pack<'a>(
                &'a self,
                pack_id: &'a PackId,
                bytes: &'a [u8],
            ) -> BoxFuture<'a, PackMeta> {
                self.write_calls.set(self.write_calls.get() + 1);
                self.inner.write_pack(pack_id, bytes)
            }
            fn read_pack_range<'a>(
                &'a self,
                pack_id: &'a PackId,
                offset: u32,
                len: u32,
            ) -> BoxFuture<'a, Vec<u8>> {
                Box::pin(async move {
                    if *pack_id == self.shared_pack {
                        let req_end = offset.checked_add(len).ok_or(Errno::EIO)?;
                        let authorized = self
                            .allowed_ranges
                            .iter()
                            .any(|&(s, l)| offset >= s && req_end <= s.saturating_add(l));
                        if !authorized {
                            self.full_read_eacces_hits
                                .set(self.full_read_eacces_hits.get() + 1);
                            return Err(Errno::EACCES);
                        }
                        self.range_reads.set(self.range_reads.get() + 1);
                    }
                    let mut out = self.inner.read_pack_range(pack_id, offset, len).await?;
                    if *pack_id == self.shared_pack
                        && let Some(pos) = self.tamper_offset.get()
                        && pos >= offset as usize
                        && pos < (offset as usize) + out.len()
                    {
                        out[pos - offset as usize] ^= 0xff;
                    }
                    Ok(out)
                })
            }
            fn verify_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, ()> {
                Box::pin(async move {
                    if *pack_id == self.shared_pack {
                        self.trailer_eacces_hits
                            .set(self.trailer_eacces_hits.get() + 1);
                        return Err(Errno::EACCES);
                    }
                    self.inner.verify_pack_trailer(pack_id).await
                })
            }
            fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
                Box::pin(async move {
                    if *pack_id == self.shared_pack {
                        self.trailer_eacces_hits
                            .set(self.trailer_eacces_hits.get() + 1);
                        return Err(Errno::EACCES);
                    }
                    self.inner.read_pack_trailer(pack_id).await
                })
            }
            fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
                Box::pin(async move {
                    if *pack_id == self.shared_pack && self.deny_stat.get() {
                        return Err(Errno::EACCES);
                    }
                    self.inner.stat_pack(pack_id).await
                })
            }
            fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
                self.inner.list_packs()
            }
            fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, ()> {
                self.inner.delete_pack(pack_id)
            }
        }

        vfs::now_or_never(async {
            let now = (clock())();
            let lin = LineageId([0x71; 16]);
            let dek = cowtree::VolumeDek::generate().unwrap();
            let mut kr = cowtree::LineageKeyring::new();
            kr.insert(lin, 1, dek).unwrap();
            let crypto =
                VolumeCryptoContext::encrypted_rw(lin, 1, std::sync::Arc::new(kr)).unwrap();

            // Write 3 files in ONE tx-group so all 3 encrypted blocks live inside ONE shared COWP
            // v2 pack, then delete `foreign.bin` so the pushed snapshot references ONLY `a.bin`
            // and `b.bin` while the immutable shared pack still retains the foreign entry.
            let src_hs = Rc::new(MemoryHeadStore::new());
            let src_ps = Rc::new(MemoryPackStore::new());
            let src_vol = VolumeId("shared-src".into());
            CowFs::format_volume_with_crypto(
                &*src_hs,
                &*src_ps,
                src_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&crypto),
            )
            .await
            .unwrap();
            let cfs = CowFs::open(
                src_hs.clone(),
                src_ps.clone(),
                src_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(crypto.clone()),
            )
            .await
            .unwrap();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true);
            for (name, fill) in [("a.bin", 0x11u8), ("foreign.bin", 0x22u8), ("b.bin", 0x33u8)] {
                let (_, fh) = cfs
                    .create(&Cred::root(), &cfs.root(), name, 0o600, &wopts)
                    .await
                    .unwrap();
                cfs.write_at(&fh, &vec![fill; 8 * 1024], WriteAt::Offset(0))
                    .await
                    .unwrap();
                cfs.release(&fh).await.unwrap();
            }
            cfs.commit_tx_group().await.unwrap();
            let src_packs = src_ps.list_packs().await.unwrap();
            assert_eq!(src_packs.len(), 1, "all 3 blocks must share one COWP v2 pack");
            let shared_pid = src_packs[0].clone();
            let shared_len = src_ps.stat_pack(&shared_pid).await.unwrap().unwrap() as u32;
            let shared_raw = src_ps.read_pack_range(&shared_pid, 0, shared_len).await.unwrap();
            let shared_trailer = decode_pack_trailer(&shared_raw).unwrap();
            assert_eq!(shared_trailer.entries.len(), 3);
            assert_eq!(shared_trailer.origin_lineage_id, lin);

            // Remove `foreign.bin` so the snapshot pushed to OCI references only the 2 owned blocks.
            cfs.unlink(&Cred::root(), &cfs.root(), "foreign.bin")
                .await
                .unwrap();
            cfs.commit_tx_group().await.unwrap();
            cfs.close_clean().await.unwrap();

            let reg = Rc::new(InMemRegistry::default());
            let client = reg.client();
            push_cowfs_snapshot(
                &*src_hs,
                &*src_ps,
                &src_vol,
                None,
                &client,
                "org/shared-reuse",
                "v1",
                OciPushOptions::default(),
            )
            .await
            .unwrap();

            // Determine the exact 2 referenced blocks belonging to `a.bin` and `b.bin`.
            let owned_entries: Vec<&cowtree::PackIndexEntry> = {
                let head = src_hs.read_head(&src_vol).await.unwrap();
                let mut stack = vec![head.root];
                let mut ref_digs = HashSet::new();
                while let Some(d) = stack.pop() {
                    let raw = src_hs.get_node(&d).await.unwrap();
                    let env = inspect_outer_envelope_verified(&d, &raw).unwrap();
                    stack.extend(env.outer_edges.into_iter().map(|(c, _)| c));
                    ref_digs.extend(env.outer_blocks);
                }
                assert_eq!(ref_digs.len(), 2);
                shared_trailer
                    .entries
                    .iter()
                    .filter(|e| ref_digs.contains(&e.digest))
                    .collect()
            };
            assert_eq!(owned_entries.len(), 2);

            // Pre-populate destination with the shared pack, indexing ONLY the 2 authorized entries.
            let dst_hs = Rc::new(MemoryHeadStore::new());
            let dst_inner_ps = Rc::new(MemoryPackStore::new());
            let meta = dst_inner_ps.write_pack(&shared_pid, &shared_raw).await.unwrap();
            let owned_locs: Vec<(Digest, BlockLoc)> = owned_entries
                .iter()
                .map(|e| {
                    (
                        e.digest,
                        BlockLoc {
                            pack_id: shared_pid.clone(),
                            offset: e.offset,
                            len: e.len,
                            raw_len: e.raw_len,
                            flags: e.flags,
                        },
                    )
                })
                .collect();
            dst_hs
                .stage_objects(&[], &[meta], &owned_locs, now)
                .await
                .unwrap();

            let scoped_ps = SharedScopedPackStore {
                inner: dst_inner_ps.clone(),
                shared_pack: shared_pid.clone(),
                allowed_ranges: owned_entries.iter().map(|e| (e.offset, e.len)).collect(),
                deny_stat: Cell::new(false),
                trailer_eacces_hits: Cell::new(0),
                full_read_eacces_hits: Cell::new(0),
                range_reads: Cell::new(0),
                write_calls: Cell::new(0),
                tamper_offset: Cell::new(None),
            };

            let dst_vol = VolumeId("shared-dst".into());
            let resp = pull_cowfs_snapshot_with_options(
                &client,
                "org/shared-reuse",
                "v1",
                &*dst_hs,
                &scoped_ps,
                &dst_vol,
                Some("snap1"),
                now,
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(crypto.clone()),
                    initial_epoch: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(resp.packs_pulled, 0, "authorized shared pack must be reused");
            assert_eq!(scoped_ps.write_calls.get(), 0, "must not re-upload shared pack");
            assert!(scoped_ps.full_read_eacces_hits.get() >= 1);
            assert!(scoped_ps.trailer_eacces_hits.get() >= 1);
            assert_eq!(scoped_ps.range_reads.get(), 2, "both owned blocks must be verified");

            // Standalone ZK fsck on the restored volume also succeeds under trailer EACCES.
            let zk = crate::fsck::verify_volume_zk(&*dst_hs, &scoped_ps, &dst_vol)
                .await
                .unwrap();
            assert!(zk.ok, "zk fsck failed on shared pack volume: {:?}", zk.errors);

            // `stat_pack -> Err(Errno::EACCES)` also reuses authorized blocks + verifies via fsck.
            scoped_ps.deny_stat.set(true);
            let resp2 = pull_cowfs_snapshot_with_options(
                &client,
                "org/shared-reuse",
                "v1",
                &*dst_hs,
                &scoped_ps,
                &dst_vol,
                Some("snap2"),
                Timespec { sec: now.sec + 1, nsec: 0 },
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(crypto.clone()),
                    initial_epoch: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(resp2.packs_pulled, 0);
            scoped_ps.deny_stat.set(false);

            // Corrupting a byte inside an owned entry causes fsck to reject the restore with EIO.
            scoped_ps
                .tamper_offset
                .set(Some(owned_entries[0].offset as usize + 40));
            let err = pull_cowfs_snapshot_with_options(
                &client,
                "org/shared-reuse",
                "v1",
                &*dst_hs,
                &scoped_ps,
                &dst_vol,
                Some("snap-bad"),
                Timespec { sec: now.sec + 2, nsec: 0 },
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: false,
                    crypto: Some(crypto),
                    initial_epoch: None,
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, Errno::EIO);
        })
        .unwrap();
    }

    #[test]
    fn r2_b3_open_oci_snapshot_enforces_expected_root_digest_and_both_encryption_modes() {
        vfs::now_or_never(async {
            let now = Timespec { sec: 1_700_000_000, nsec: 0 };
            let reg = Rc::new(InMemRegistry::default());
            let client = OciClient::new("", reg.clone());

            // 1. Official public plaintext snapshot: rejected when `allow_public_unencrypted == false`,
            //    rejected when `expected_root_digest` mismatches, succeeds when both match!
            let pub_hs = Rc::new(MemoryHeadStore::new());
            let pub_ps = Rc::new(MemoryPackStore::new());
            let pub_vol = VolumeId("vol-pub".into());
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            CowFs::format_volume_with_crypto(
                &*pub_hs,
                &*pub_ps,
                pub_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();
            let pub_fs = CowFs::open(
                pub_hs.clone(),
                pub_ps.clone(),
                pub_vol.clone(),
                CowFsOpenMode::ReadWrite(crate::WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(pub_ctx.clone()),
            )
            .await
            .unwrap();
            let pub_root = pub_fs.current_head().root;
            pub_fs.close_clean().await.unwrap();
            let push_pub = push_cowfs_snapshot(
                &*pub_hs,
                &*pub_ps,
                &pub_vol,
                None,
                &client,
                "official/base",
                "v1",
                OciPushOptions {
                    allow_public_unencrypted: true,
                    ..OciPushOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(push_pub.volume.as_deref(), Some("vol-pub"));
            assert_eq!(
                push_pub.root_sha384.as_deref(),
                Some(digest_to_hex(&pub_root).as_str())
            );
            assert!(push_pub.manifest_bytes_b64.is_some());

            let wrong_root = cowtree::CasDigest([0x55; 48]);
            assert_eq!(
                open_oci_snapshot_cowfs_pinned(
                    client.clone(),
                    "official/base",
                    &push_pub.manifest_digest,
                    CowFsConfig::local_native(clock()),
                    None,
                    true,
                    OciPullOptions {
                        allow_public_unencrypted: false,
                        ..OciPullOptions::default()
                    },
                    Some(pub_root),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            assert_eq!(
                open_oci_snapshot_cowfs_pinned(
                    client.clone(),
                    "official/base",
                    &push_pub.manifest_digest,
                    CowFsConfig::local_native(clock()),
                    None,
                    true,
                    OciPullOptions {
                        allow_public_unencrypted: true,
                        crypto: Some(pub_ctx.clone()),
                        ..OciPullOptions::default()
                    },
                    Some(wrong_root),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            let opened_pub = open_oci_snapshot_cowfs_pinned(
                client.clone(),
                "official/base",
                &push_pub.manifest_digest,
                CowFsConfig::local_native(clock()),
                None,
                true,
                OciPullOptions {
                    allow_public_unencrypted: true,
                    crypto: Some(pub_ctx),
                    ..OciPullOptions::default()
                },
                Some(pub_root),
            )
            .await
            .unwrap();
            assert_eq!(opened_pub.current_head().root, pub_root);
            opened_pub.close_clean().await.unwrap();

            // 2. Encrypted snapshot: rejected without crypto, rejected on wrong expected_root_digest,
            //    succeeds when authorized Wave E crypto + matching expected_root_digest are supplied!
            let enc_hs = Rc::new(MemoryHeadStore::new());
            let enc_ps = Rc::new(MemoryPackStore::new());
            let enc_vol = VolumeId("vol-enc".into());
            let lin = generate_lineage_id().unwrap();
            let dek = VolumeDek::from_bytes([0x77; 32]);
            let mut kr = LineageKeyring::new();
            kr.insert(lin, 1, dek).unwrap();
            let enc_ctx = VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr)).unwrap();
            CowFs::format_volume_with_crypto(
                &*enc_hs,
                &*enc_ps,
                enc_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&enc_ctx),
            )
            .await
            .unwrap();
            let enc_fs = CowFs::open(
                enc_hs.clone(),
                enc_ps.clone(),
                enc_vol.clone(),
                CowFsOpenMode::ReadWrite(crate::WriterMode::Exclusive),
                CowFsConfig::local_native(clock()).with_crypto(enc_ctx.clone()),
            )
            .await
            .unwrap();
            let enc_root = enc_fs.current_head().root;
            enc_fs.close_clean().await.unwrap();
            let push_enc = push_cowfs_snapshot(
                &*enc_hs,
                &*enc_ps,
                &enc_vol,
                None,
                &client,
                "acme/app",
                "v1",
                OciPushOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                open_oci_snapshot_cowfs_pinned(
                    client.clone(),
                    "acme/app",
                    &push_enc.manifest_digest,
                    CowFsConfig::local_native(clock()),
                    None,
                    true,
                    OciPullOptions::default(),
                    Some(enc_root),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            assert_eq!(
                open_oci_snapshot_cowfs_pinned(
                    client.clone(),
                    "acme/app",
                    &push_enc.manifest_digest,
                    CowFsConfig::local_native(clock()),
                    None,
                    true,
                    OciPullOptions {
                        crypto: Some(enc_ctx.clone()),
                        ..OciPullOptions::default()
                    },
                    Some(wrong_root),
                )
                .await
                .err(),
                Some(Errno::EACCES)
            );
            let opened_enc = open_oci_snapshot_cowfs_pinned(
                client,
                "acme/app",
                &push_enc.manifest_digest,
                CowFsConfig::local_native(clock()),
                None,
                true,
                OciPullOptions {
                    crypto: Some(enc_ctx),
                    ..OciPullOptions::default()
                },
                Some(enc_root),
            )
            .await
            .unwrap();
            assert_eq!(opened_enc.current_head().root, enc_root);
            opened_enc.close_clean().await.unwrap();
        })
        .unwrap();
    }
}
