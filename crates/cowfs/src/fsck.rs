//! Offline/read-only volume integrity checker (`os_cowfs::fsck::verify_volume`, Blueprint §1.2,
//! §3.2, `contract.md` §2.15).
//!
//! Verifies:
//! 1. `HeadStore::format_version()` matches `COWFS_FORMAT_VERSION` (refusing incompatible formats
//!    with `EPROTONOSUPPORT` without mutating any volume data).
//! 2. `RootObject` SHA-256, magic `"OSCOWFS1"`, and format version.
//! 3. Every reachable CoW B+tree node's SHA-256, `<= 16 KiB` size bound, strictly sorted keys,
//!    and internal separator key bounds.
//! 4. Filesystem invariants: root inode `1` is a directory; every `DIR_ITEM` matches a
//!    `DIR_INDEX` and targets an existing `INODE_ITEM`.
//! 5. Every out-of-line `EXTENT_DATA` block exists in `HeadStore::lookup_block`, reads cleanly
//!    from `PackStore::read_pack_range`, and matches its exact SHA-256 digest.
//! 6. Every referenced pack's self-describing `COWP` trailer passes SHA-256 verification.

use crate::archive_pack::ArchiveHeadStore;
use crate::fs::ROOT_INO;
use crate::inode::{DirIndexValue, DirItemValue, ExtentDataValue, InodeItem};
use abi::Errno;
use abi::fs::FileType;
use abi::volume::CowfsFsckResp;
use cowtree::archive::ArchiveReader;
use cowtree::stream::STREAM_CHUNK_BYTES;
use cowtree::{
    COWFS_FORMAT_VERSION, Digest, ENVELOPE_EDGE_LEVEL_ANY, ENVELOPE_ROOT_NODE_LEVEL,
    EXTENT_MAX_BYTES, EncryptedNodeEnvelope, EncryptedRootEnvelope, EnvelopeKind, HeadStore,
    KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KIND_DIR_INDEX, KIND_DIR_ITEM, KIND_EXTENT_DATA,
    KIND_INODE_ITEM, KIND_INODE_REF, KIND_ORPHAN_ITEM, KIND_RAW_BLOCK_META, KIND_XATTR_ITEM,
    KeyEpoch, Node, PACK_ENC_FRAMING_BYTES, PACK_ENC_HEADER_BYTES, PACK_ENC_SALT_BYTES,
    PACK_FLAG_ENC_AES256GCM, PACK_MAX_BYTES, PackId, PackStore, PackTrailer, RAW_BLOCK_INO,
    ROOT_FEATURE_RAW_BLOCK, RawVolumeMeta, RootObject, TreeKey, VolumeCryptoContext,
    VolumeEncryptionMeta, VolumeEncryptionMode, digest_to_hex, inspect_outer_envelope_verified,
    is_encrypted_envelope, verify_block_digest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use vfs::Result;

/// Detailed integrity report returned by [`verify_volume`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsckReport {
    pub ok: bool,
    pub volume: String,
    pub epoch: u64,
    pub subvols_checked: usize,
    pub nodes_verified: usize,
    pub extents_verified: usize,
    pub packs_verified: usize,
    pub orphan_inodes: usize,
    pub errors: Vec<String>,
}

/// Verify an exact `root_digest` and every reachable subvolume, CoW B+tree node, extent block,
/// and pack trailer against `head_store` + `pack_store` without mutating any data.
///
/// Automatically dispatches `COWE` v2 encrypted roots to Option 2 zero-knowledge verification
/// (no DEK required) and plaintext roots to full plaintext Merkle + POSIX verification.
/// For explicit authenticated verification of encrypted volumes, call
/// [`verify_root_reachable_with_crypto`]. For strict zero-knowledge-only verification (rejecting
/// plaintext roots), call [`verify_root_reachable_zk`].
///
/// Used by [`verify_head_pinned`], [`verify_snapshot`], [`verify_archive_file`], and pre-commit
/// validation inside `cowfs receive`.
pub async fn verify_root_reachable<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume_label: &str,
    epoch: u64,
    root_digest: Digest,
) -> Result<FsckReport> {
    verify_root_reachable_inner(
        head_store,
        pack_store,
        volume_label,
        epoch,
        root_digest,
        None,
        None,
        false,
    )
    .await
}

/// Strict Option 2 zero-knowledge verification of an encrypted `root_digest` (NO DEK required).
///
/// Rejects plaintext roots, verifies every reachable `COWE` v2 envelope via
/// [`inspect_outer_envelope_verified`], strictly ascending deduplicated `outer_edges` and
/// `outer_blocks`, child level invariants, zero dangling edges/blocks, and enforces that every
/// referenced `COWP` v2 pack has `key_epoch >= 1` and exclusively `PACK_FLAG_ENC_AES256GCM`
/// entries with `raw_len == 0` (zero mixed plaintext/encrypted entries).
pub async fn verify_root_reachable_zk<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume_label: &str,
    epoch: u64,
    root_digest: Digest,
) -> Result<FsckReport> {
    verify_root_reachable_inner(
        head_store,
        pack_store,
        volume_label,
        epoch,
        root_digest,
        None,
        None,
        true,
    )
    .await
}

/// Verify an exact `root_digest` with an optional Wave E [`VolumeCryptoContext`]:
/// - `Some(ctx)` with `ctx.is_encrypted()`: full Option 2 **authenticated** verification —
///   verifies outer `COWE` v2 envelope headers, decrypts every node & root with exact `u16` outer
///   index usage (rejecting unreferenced phantom `outer_edges` / `outer_blocks`), checks all
///   B+tree and POSIX invariants, and verifies every `COWP` v2 block's AES-256-GCM authentication
///   tag. Rejects plaintext roots (`report.ok == false`). Returns `Err(Errno::EACCES)` when the
///   keyring lacks a required `(origin_lineage_id, key_epoch)` DEK.
/// - `Some(ctx)` with `!ctx.is_encrypted()` (`PublicUnencrypted`): full plaintext verification;
///   rejects encrypted `COWE` v2 roots and encrypted `COWP` v2 packs.
/// - `None`: auto-dispatches `COWE` v2 roots to strict zero-knowledge verification and plaintext
///   roots to plaintext verification.
pub async fn verify_root_reachable_with_crypto<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume_label: &str,
    epoch: u64,
    root_digest: Digest,
    crypto: Option<&VolumeCryptoContext>,
) -> Result<FsckReport> {
    verify_root_reachable_inner(
        head_store,
        pack_store,
        volume_label,
        epoch,
        root_digest,
        crypto,
        None,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_root_reachable_inner<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume_label: &str,
    epoch: u64,
    root_digest: Digest,
    crypto: Option<&VolumeCryptoContext>,
    expected_encryption: Option<&VolumeEncryptionMeta>,
    require_zk_encrypted: bool,
) -> Result<FsckReport> {
    if let Some(ver) = head_store.format_version().await?
        && ver != COWFS_FORMAT_VERSION
    {
        return Err(Errno::EPROTONOSUPPORT);
    }

    let mut report = FsckReport {
        ok: true,
        volume: volume_label.to_string(),
        epoch,
        ..FsckReport::default()
    };

    if let Some(enc_meta) = expected_encryption
        && let Err(e) = enc_meta.validate()
    {
        report
            .errors
            .push(format!("invalid VolumeHead encryption metadata: {e:?}"));
        report.ok = false;
        return Ok(report);
    }

    let raw_root = match head_store.get_node(&root_digest).await {
        Ok(b) => b,
        Err(e) => {
            report.errors.push(format!("missing root node: {e:?}"));
            report.ok = false;
            return Ok(report);
        }
    };

    let root_is_cowe = is_encrypted_envelope(&raw_root);
    if let Some(enc_meta) = expected_encryption {
        match (enc_meta.mode, root_is_cowe) {
            (VolumeEncryptionMode::Encrypted, false) => {
                report.errors.push(
                    "encryption mode mismatch: volume head requires Encrypted COWE v2 root, found plaintext"
                        .into(),
                );
                report.ok = false;
                return Ok(report);
            }
            (VolumeEncryptionMode::PublicUnencrypted, true) => {
                report.errors.push(
                    "encryption mode mismatch: volume head declares PublicUnencrypted, found COWE v2 envelope"
                        .into(),
                );
                report.ok = false;
                return Ok(report);
            }
            _ => {}
        }
    }

    if require_zk_encrypted {
        if !root_is_cowe {
            report.errors.push(
                "zero-knowledge fsck requires an Encrypted COWE v2 root envelope, found plaintext"
                    .into(),
            );
            report.ok = false;
            return Ok(report);
        }
        verify_root_zero_knowledge(
            head_store,
            pack_store,
            root_digest,
            &raw_root,
            expected_encryption,
            &mut report,
        )
        .await?;
        report.ok = report.errors.is_empty();
        return Ok(report);
    }

    match (crypto, root_is_cowe) {
        (None, true) => {
            verify_root_zero_knowledge(
                head_store,
                pack_store,
                root_digest,
                &raw_root,
                expected_encryption,
                &mut report,
            )
            .await?;
            report.ok = report.errors.is_empty();
            return Ok(report);
        }
        (Some(ctx), false) if ctx.is_encrypted() => {
            report.errors.push(
                "authenticated fsck expected COWE v2 encrypted root envelope, found plaintext"
                    .into(),
            );
            report.ok = false;
            return Ok(report);
        }
        (Some(ctx), true) if !ctx.is_encrypted() => {
            report.errors.push(
                "public_unencrypted fsck rejected COWE v2 encrypted root envelope".into(),
            );
            report.ok = false;
            return Ok(report);
        }
        _ => {}
    }

    let (root_obj, declared_subvol_levels): (RootObject, Option<HashMap<Digest, u8>>) =
        if let Some(ctx) = crypto.filter(|c| c.is_encrypted()) {
            let keyring = ctx.keyring.as_ref().ok_or(Errno::EACCES)?;
            let (r, root_meta) =
                match EncryptedRootEnvelope::open_root_with_keyring(&root_digest, &raw_root, keyring)
                {
                    Ok(pair) => pair,
                    Err(Errno::EACCES) => return Err(Errno::EACCES),
                    Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EPROTONOSUPPORT),
                    Err(e) => {
                        report.errors.push(format!(
                            "corrupt or unauthenticated COWE v2 root object {root_digest:?}: {e:?}"
                        ));
                        report.ok = false;
                        return Ok(report);
                    }
                };
            if let Err(msg) = validate_outer_meta_strict(
                &root_meta,
                EnvelopeKind::RootObject,
                Some(ENVELOPE_ROOT_NODE_LEVEL),
                expected_encryption,
            ) {
                report.errors.push(format!("root envelope: {msg}"));
                report.ok = false;
                return Ok(report);
            }
            // Enforce exact 1:1 correspondence between outer_edges and decrypted subvol roots
            // (zero unreferenced phantom outer edges).
            let mut inner_edges: Vec<Digest> = r.subvols.values().copied().collect();
            inner_edges.sort();
            inner_edges.dedup();
            let outer_digests: Vec<Digest> =
                root_meta.outer_edges.iter().map(|(d, _)| *d).collect();
            if inner_edges != outer_digests {
                report.errors.push(
                    "root envelope outer_edges does not exactly match decrypted subvolume roots (phantom or missing edge)"
                        .into(),
                );
                report.ok = false;
                return Ok(report);
            }
            let mut level_map = HashMap::with_capacity(root_meta.outer_edges.len());
            for &(d, lvl) in &root_meta.outer_edges {
                if lvl != ENVELOPE_EDGE_LEVEL_ANY {
                    if lvl == ENVELOPE_ROOT_NODE_LEVEL {
                        report
                            .errors
                            .push("root envelope declares invalid child level 0xFF".into());
                        report.ok = false;
                        return Ok(report);
                    }
                    level_map.insert(d, lvl);
                }
            }
            report.nodes_verified += 1;
            (r, Some(level_map))
        } else {
            let r = match RootObject::decode_verified(&root_digest, &raw_root) {
                Ok(r) => {
                    report.nodes_verified += 1;
                    r
                }
                Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EPROTONOSUPPORT),
                Err(e) => {
                    report
                        .errors
                        .push(format!("corrupt root object {root_digest:?}: {e:?}"));
                    report.ok = false;
                    return Ok(report);
                }
            };
            (r, None)
        };

    let mut verified_nodes: HashSet<Digest> = HashSet::new();
    let mut verified_blocks: HashMap<Digest, Option<u32>> = HashMap::new();
    let mut verified_packs: HashMap<PackId, VerifiedPackIndex> = HashMap::new();

    if !root_obj.subvols.contains_key(crate::DEFAULT_SUBVOL) {
        report.errors.push(format!(
            "root object missing required default subvolume '{}'",
            crate::DEFAULT_SUBVOL
        ));
    }

    let is_raw_block = (root_obj.features & ROOT_FEATURE_RAW_BLOCK) != 0;

    for (subvol_name, subvol_root) in &root_obj.subvols {
        report.subvols_checked += 1;
        let declared_root_level = declared_subvol_levels
            .as_ref()
            .and_then(|m| m.get(subvol_root).copied());
        let subvol_res = if is_raw_block {
            verify_raw_block_subvol(
                head_store,
                pack_store,
                subvol_name,
                *subvol_root,
                declared_root_level,
                crypto,
                expected_encryption,
                &mut verified_nodes,
                &mut verified_blocks,
                &mut verified_packs,
                &mut report,
            )
            .await
        } else {
            verify_subvol(
                head_store,
                pack_store,
                subvol_name,
                *subvol_root,
                declared_root_level,
                root_obj.next_ino,
                crypto,
                expected_encryption,
                &mut verified_nodes,
                &mut verified_blocks,
                &mut verified_packs,
                &mut report,
            )
            .await
        };
        subvol_res.or_else(|err| {
            if !matches!(err, Errno::EIO | Errno::ENOENT | Errno::EINVAL) {
                return Err(err);
            }
            report.errors.push(format!(
                "subvol {subvol_name}: invalid tree or metadata relationship ({err:?})"
            ));
            Ok(())
        })?;
        if report.errors.len() >= 32 {
            break;
        }
    }

    report.ok = report.errors.is_empty();
    Ok(report)
}

struct PackEntryRecord {
    offset: u32,
    len: u32,
    raw_len: u32,
    flags: u16,
    ordinal: u64,
}

struct VerifiedPackMeta {
    origin_lineage_id: cowtree::LineageId,
    key_epoch: KeyEpoch,
    pack_salt: Option<[u8; PACK_ENC_SALT_BYTES as usize]>,
    entries: HashMap<Digest, PackEntryRecord>,
}

enum VerifiedPackState {
    /// Full `COWP` v2 trailer was readable and verified.
    Full(VerifiedPackMeta),
    /// Shared scoped pack where `stat_pack` / `read_pack_trailer` returned `Errno::EACCES`
    /// because the pack holds foreign entries outside this volume's scope. Every referenced entry
    /// owned by this volume is verified directly via `read_pack_range(offset, len)`.
    ScopedShared {
        pack_salt: Option<[u8; PACK_ENC_SALT_BYTES as usize]>,
        seen_ordinals: HashSet<u64>,
        seen_ranges: HashMap<Digest, (u32, u32)>,
        byte_ranges: BTreeMap<u32, u32>,
    },
    /// Trailer read returned a non-`EACCES` error or failed validation (fail closed).
    Failed,
}

type VerifiedPackIndex = VerifiedPackState;

fn validate_strictly_ascending_edges(edges: &[(Digest, u8)]) -> bool {
    let mut prev: Option<Digest> = None;
    for &(d, _) in edges {
        if let Some(p) = prev
            && d <= p
        {
            return false;
        }
        prev = Some(d);
    }
    true
}

fn validate_strictly_ascending_blocks(blocks: &[Digest]) -> bool {
    let mut prev: Option<Digest> = None;
    for &d in blocks {
        if let Some(p) = prev
            && d <= p
        {
            return false;
        }
        prev = Some(d);
    }
    true
}

fn validate_outer_meta_strict(
    meta: &cowtree::OuterEnvelopeMeta,
    expected_kind: EnvelopeKind,
    expected_level: Option<u8>,
    expected_encryption: Option<&VolumeEncryptionMeta>,
) -> std::result::Result<(), String> {
    if meta.kind != expected_kind {
        return Err(format!(
            "unexpected envelope kind {:?} (expected {expected_kind:?})",
            meta.kind
        ));
    }
    if meta.origin_lineage_id.is_zero() {
        return Err("zero origin_lineage_id in COWE v2 envelope".into());
    }
    if meta.key_epoch < KEY_EPOCH_INITIAL {
        return Err(format!("invalid key_epoch {} in COWE v2 envelope", meta.key_epoch));
    }
    if let Some(em) = expected_encryption
        && !em.allows_lineage(&meta.origin_lineage_id)
    {
        return Err(format!(
            "envelope origin_lineage_id {} not authorized by volume lineage metadata",
            meta.origin_lineage_id
        ));
    }
    if !validate_strictly_ascending_edges(&meta.outer_edges) {
        return Err("outer_edges not strictly ascending / contains duplicates".into());
    }
    if !validate_strictly_ascending_blocks(&meta.outer_blocks) {
        return Err("outer_blocks not strictly ascending / contains duplicates".into());
    }
    match expected_kind {
        EnvelopeKind::RootObject => {
            if meta.node_level != ENVELOPE_ROOT_NODE_LEVEL {
                return Err(format!(
                    "root envelope has node_level {} (expected 0xFF)",
                    meta.node_level
                ));
            }
            if !meta.outer_blocks.is_empty() {
                return Err("root envelope must have empty outer_blocks".into());
            }
        }
        EnvelopeKind::Node => {
            if meta.node_level == ENVELOPE_ROOT_NODE_LEVEL {
                return Err("node envelope has reserved root level 0xFF".into());
            }
            if let Some(exp) = expected_level
                && meta.node_level != exp
            {
                return Err(format!(
                    "node envelope level {} != expected child level {exp}",
                    meta.node_level
                ));
            }
            if meta.node_level == 0 {
                if !meta.outer_edges.is_empty() {
                    return Err("leaf envelope must have empty outer_edges".into());
                }
            } else {
                if meta.outer_edges.is_empty() {
                    return Err("internal envelope must have non-empty outer_edges".into());
                }
                if !meta.outer_blocks.is_empty() {
                    return Err("internal envelope must have empty outer_blocks".into());
                }
                let child_lvl = meta.node_level - 1;
                for &(_, edge_lvl) in &meta.outer_edges {
                    if edge_lvl != child_lvl {
                        return Err(format!(
                            "internal envelope (level {}) declares invalid edge level {edge_lvl}",
                            meta.node_level
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Indexed pack trailer entries plus validated declared `key_epoch` and shared `pack_salt`.
fn validate_pack_trailer_mode(
    pack_id: &PackId,
    trailer: &PackTrailer,
    expect_encrypted: bool,
) -> std::result::Result<VerifiedPackMeta, String> {
    if expect_encrypted {
        if trailer.key_epoch < KEY_EPOCH_INITIAL {
            return Err(format!(
                "pack {} has unencrypted key_epoch {} in encrypted volume",
                pack_id.0, trailer.key_epoch
            ));
        }
        if trailer.origin_lineage_id.is_zero() {
            return Err(format!(
                "pack {} has zero origin_lineage_id in encrypted volume",
                pack_id.0
            ));
        }
        let mut entries = HashMap::with_capacity(trailer.entries.len());
        for (ordinal, e) in trailer.entries.iter().enumerate() {
            if e.flags != PACK_FLAG_ENC_AES256GCM {
                return Err(format!(
                    "pack {} contains entry with invalid flags 0x{:04x} (expected PACK_FLAG_ENC_AES256GCM; no mixed plaintext/encrypted entries)",
                    pack_id.0, e.flags
                ));
            }
            if e.raw_len != 0 {
                return Err(format!(
                    "pack {} contains encrypted entry with non-zero raw_len {}",
                    pack_id.0, e.raw_len
                ));
            }
            if e.len <= PACK_ENC_FRAMING_BYTES
                || e.len > EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES
            {
                return Err(format!(
                    "pack {} contains encrypted entry with out-of-range len {}",
                    pack_id.0, e.len
                ));
            }
            let rec = PackEntryRecord {
                offset: e.offset,
                len: e.len,
                raw_len: e.raw_len,
                flags: e.flags,
                ordinal: ordinal as u64,
            };
            if entries.insert(e.digest, rec).is_some() {
                return Err(format!(
                    "pack {} contains duplicate encrypted entry digest at ordinal {ordinal}",
                    pack_id.0
                ));
            }
        }
        Ok(VerifiedPackMeta {
            origin_lineage_id: trailer.origin_lineage_id,
            key_epoch: trailer.key_epoch,
            pack_salt: None,
            entries,
        })
    } else {
        if trailer.key_epoch != KEY_EPOCH_UNENCRYPTED {
            return Err(format!(
                "pack {} has encrypted key_epoch {} in plaintext volume",
                pack_id.0, trailer.key_epoch
            ));
        }
        if !trailer.origin_lineage_id.is_zero() {
            return Err(format!(
                "pack {} has non-zero origin_lineage_id {} in plaintext volume",
                pack_id.0, trailer.origin_lineage_id
            ));
        }
        let mut entries = HashMap::with_capacity(trailer.entries.len());
        for (ordinal, e) in trailer.entries.iter().enumerate() {
            if e.flags != 0 || e.raw_len == 0 || e.raw_len != e.len || e.len > EXTENT_MAX_BYTES {
                return Err(format!(
                    "pack {} contains encrypted or malformed entry (flags=0x{:04x}, len={}, raw_len={}) in plaintext volume",
                    pack_id.0, e.flags, e.len, e.raw_len
                ));
            }
            entries.insert(
                e.digest,
                PackEntryRecord {
                    offset: e.offset,
                    len: e.len,
                    raw_len: e.raw_len,
                    flags: e.flags,
                    ordinal: ordinal as u64,
                },
            );
        }
        Ok(VerifiedPackMeta {
            origin_lineage_id: trailer.origin_lineage_id,
            key_epoch: trailer.key_epoch,
            pack_salt: None,
            entries,
        })
    }
}

async fn verify_encrypted_pack_framing<P: PackStore>(
    pack_store: &P,
    pack_id: &PackId,
    trailer: &PackTrailer,
) -> std::result::Result<Option<[u8; PACK_ENC_SALT_BYTES as usize]>, String> {
    let salt_len = PACK_ENC_SALT_BYTES as usize;
    let hdr_len = PACK_ENC_HEADER_BYTES as usize;
    let mut shared_salt: Option<[u8; PACK_ENC_SALT_BYTES as usize]> = None;
    for (idx, e) in trailer.entries.iter().enumerate() {
        let hdr = pack_store
            .read_pack_range(pack_id, e.offset, PACK_ENC_HEADER_BYTES)
            .await
            .map_err(|err| {
                format!(
                    "pack {} entry {idx} framing header read failed: {err:?}",
                    pack_id.0
                )
            })?;
        if hdr.len() != hdr_len {
            return Err(format!(
                "pack {} entry {idx} truncated framing header ({} < {hdr_len})",
                pack_id.0,
                hdr.len()
            ));
        }
        let mut salt = [0u8; PACK_ENC_SALT_BYTES as usize];
        salt.copy_from_slice(&hdr[..salt_len]);
        let stored_ord = u64::from_be_bytes(hdr[salt_len..hdr_len].try_into().unwrap());
        let expected_ord = idx as u64;
        if stored_ord != expected_ord {
            return Err(format!(
                "pack {} entry {idx} has mismatched block_ordinal {stored_ord} (expected {expected_ord})",
                pack_id.0
            ));
        }
        match shared_salt {
            Some(prev) if prev != salt => {
                return Err(format!(
                    "pack {} entry {idx} has mismatched pack_salt (all encrypted entries must share one 32-byte pack_salt)",
                    pack_id.0
                ));
            }
            None => shared_salt = Some(salt),
            _ => {}
        }
    }
    Ok(shared_salt)
}

async fn ensure_pack_verified<P: PackStore>(
    pack_store: &P,
    label: &str,
    pack_id: &PackId,
    expect_encrypted: bool,
    verified_packs: &mut HashMap<PackId, VerifiedPackIndex>,
    report: &mut FsckReport,
) -> bool {
    if let Some(existing) = verified_packs.get(pack_id) {
        return !matches!(existing, VerifiedPackState::Failed);
    }
    if verified_packs.len() == 8192 {
        verified_packs.clear();
    }
    report.packs_verified += 1;
    let state = match pack_store.read_pack_trailer(pack_id).await {
        Ok(trailer) => match validate_pack_trailer_mode(pack_id, &trailer, expect_encrypted) {
            Ok(mut m) => {
                if expect_encrypted {
                    match verify_encrypted_pack_framing(pack_store, pack_id, &trailer).await {
                        Ok(salt) => {
                            m.pack_salt = salt;
                            VerifiedPackState::Full(m)
                        }
                        Err(msg) => {
                            report.errors.push(format!("{label}: {msg}"));
                            VerifiedPackState::Failed
                        }
                    }
                } else {
                    VerifiedPackState::Full(m)
                }
            }
            Err(msg) => {
                report.errors.push(format!("{label}: {msg}"));
                VerifiedPackState::Failed
            }
        },
        Err(Errno::EACCES) => VerifiedPackState::ScopedShared {
            pack_salt: None,
            seen_ordinals: HashSet::new(),
            seen_ranges: HashMap::new(),
            byte_ranges: BTreeMap::new(),
        },
        Err(e) => {
            report.errors.push(format!(
                "{label}: pack {} trailer verification failed: {e:?}",
                pack_id.0
            ));
            VerifiedPackState::Failed
        }
    };
    let ok = !matches!(state, VerifiedPackState::Failed);
    verified_packs.insert(pack_id.clone(), state);
    ok
}

async fn verify_root_zero_knowledge<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    root_digest: Digest,
    raw_root: &[u8],
    expected_encryption: Option<&VolumeEncryptionMeta>,
    report: &mut FsckReport,
) -> Result<()> {
    let root_meta = match inspect_outer_envelope_verified(&root_digest, raw_root) {
        Ok(m) => m,
        Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EPROTONOSUPPORT),
        Err(e) => {
            report.errors.push(format!(
                "corrupt COWE v2 root envelope {root_digest:?}: {e:?}"
            ));
            return Ok(());
        }
    };
    if let Err(msg) = validate_outer_meta_strict(
        &root_meta,
        EnvelopeKind::RootObject,
        Some(ENVELOPE_ROOT_NODE_LEVEL),
        expected_encryption,
    ) {
        report.errors.push(format!("root envelope: {msg}"));
        return Ok(());
    }
    report.nodes_verified += 1;
    report.subvols_checked = root_meta.outer_edges.len();
    if root_meta.outer_edges.is_empty() {
        report
            .errors
            .push("root envelope has zero subvolume outer_edges".into());
        return Ok(());
    }

    let mut verified_nodes: HashMap<Digest, u8> = HashMap::new();
    let mut verified_blocks: HashSet<Digest> = HashSet::new();
    let mut verified_packs: HashMap<PackId, VerifiedPackIndex> = HashMap::new();
    let mut stack: Vec<(Digest, Option<u8>)> = Vec::with_capacity(root_meta.outer_edges.len());

    for &(child, declared_level) in root_meta.outer_edges.iter().rev() {
        let exp = (declared_level != ENVELOPE_EDGE_LEVEL_ANY).then_some(declared_level);
        stack.push((child, exp));
    }

    while let Some((digest, expected_level)) = stack.pop() {
        if report.errors.len() >= 32 {
            break;
        }
        if let Some(&cached_level) = verified_nodes.get(&digest) {
            if let Some(exp) = expected_level
                && cached_level != exp
            {
                report.errors.push(format!(
                    "node {digest:?}: level {cached_level} != expected child level {exp}"
                ));
            }
            continue;
        }
        let raw = match head_store.get_node(&digest).await {
            Ok(b) => b,
            Err(e) => {
                report.errors.push(format!(
                    "dangling COWE v2 outer edge {digest:?}: {e:?}"
                ));
                continue;
            }
        };
        if !is_encrypted_envelope(&raw) {
            report.errors.push(format!(
                "mixed plaintext node {digest:?} referenced from encrypted COWE v2 volume"
            ));
            continue;
        }
        let meta = match inspect_outer_envelope_verified(&digest, &raw) {
            Ok(m) => m,
            Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EPROTONOSUPPORT),
            Err(e) => {
                report.errors.push(format!(
                    "corrupt COWE v2 node envelope {digest:?}: {e:?}"
                ));
                continue;
            }
        };
        if let Err(msg) =
            validate_outer_meta_strict(&meta, EnvelopeKind::Node, expected_level, expected_encryption)
        {
            report.errors.push(format!("node {digest:?}: {msg}"));
            continue;
        }
        if verified_nodes.len() == 65_536 {
            verified_nodes.clear();
        }
        verified_nodes.insert(digest, meta.node_level);
        report.nodes_verified += 1;

        if meta.node_level > 0 {
            let child_level = meta.node_level - 1;
            for &(child, _) in meta.outer_edges.iter().rev() {
                stack.push((child, Some(child_level)));
            }
        } else {
            for bdig in &meta.outer_blocks {
                if report.errors.len() >= 32 {
                    break;
                }
                if !verified_blocks.contains(bdig) {
                    let _ = verify_extent_block(
                        head_store,
                        pack_store,
                        "zk",
                        bdig,
                        true,
                        None,
                        &mut verified_packs,
                        report,
                    )
                    .await;
                    if verified_blocks.len() == 65_536 {
                        verified_blocks.clear();
                    }
                    verified_blocks.insert(*bdig);
                }
                report.extents_verified += 1;
            }
        }
    }
    Ok(())
}

/// Verify an exact pinned `cowfs` [`cowtree::VolumeHead`] end-to-end without mutating any data.
///
/// Caller MUST already protect `head` from concurrent garbage collection (e.g., by holding the
/// shared GC lock `head_store.acquire_gc_lock(false)` or an active RO/writer pin). For callers
/// without an outer GC lock, use [`verify_head`] or [`verify_volume`].
///
/// Returns `Err(Errno::EPROTONOSUPPORT)` on incompatible format version. Structural and checksum
/// corruptions are recorded in `report.errors` (`report.ok == false`).
pub async fn verify_head_pinned<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    head: &cowtree::VolumeHead,
) -> Result<FsckReport> {
    verify_head_pinned_with_crypto(head_store, pack_store, head, None).await
}

/// Verify an exact pinned [`cowtree::VolumeHead`] with an optional Wave E [`VolumeCryptoContext`],
/// cross-checking `head.encryption` against the actual root envelope format.
pub async fn verify_head_pinned_with_crypto<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    head: &cowtree::VolumeHead,
    crypto: Option<&VolumeCryptoContext>,
) -> Result<FsckReport> {
    if head.format_version != COWFS_FORMAT_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    verify_root_reachable_inner(
        head_store,
        pack_store,
        &head.volume.0,
        head.epoch,
        head.root,
        crypto,
        head.encryption.as_ref(),
        false,
    )
    .await
}

/// Verify a named snapshot inside `volume` end-to-end while holding the shared GC lock.
pub async fn verify_snapshot<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
    snapshot: &str,
) -> Result<(Digest, FsckReport)> {
    verify_snapshot_with_crypto(head_store, pack_store, volume, snapshot, None).await
}

/// Verify a named snapshot inside `volume` with an optional Wave E [`VolumeCryptoContext`].
pub async fn verify_snapshot_with_crypto<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
    snapshot: &str,
    crypto: Option<&VolumeCryptoContext>,
) -> Result<(Digest, FsckReport)> {
    if snapshot.is_empty() || snapshot.contains(['/', '\0']) {
        return Err(Errno::EINVAL);
    }
    let (head, report) =
        verify_view_inner(head_store, pack_store, volume, Some(snapshot), None, crypto, false)
            .await?;
    Ok((head.root, report))
}

/// Verify a self-contained read-only `.cowpack` (`OSCOWA1\0`) archive file end-to-end via
/// zero-copy `ArchiveReader::read_at` calls without loading the whole file into memory.
///
/// Returns `Err(Errno::EPROTONOSUPPORT)` on incompatible archive/root format version.
/// Any header, footer, index, pack, node, or block corruption returns `Ok(resp)` with
/// `resp.ok == false` and descriptive `resp.errors` (causing `cowfsck --archive` to exit `4`).
pub async fn verify_archive_file<R: ArchiveReader + 'static>(
    reader: Rc<R>,
    label: &str,
) -> Result<CowfsFsckResp> {
    verify_archive_file_with_crypto(reader, label, None, false).await
}

/// Verify a `.cowpack` archive with optional Wave E [`VolumeCryptoContext`] (authenticated mode)
/// or strict zero-knowledge Option 2 mode (`require_zk_encrypted = true`).
pub async fn verify_archive_file_with_crypto<R: ArchiveReader + 'static>(
    reader: Rc<R>,
    label: &str,
    crypto: Option<&VolumeCryptoContext>,
    require_zk_encrypted: bool,
) -> Result<CowfsFsckResp> {
    // Distinguish errors raised by the backing provider (including EIO) from
    // EIO produced by format and digest checks above that provider.
    let observed = Rc::new(ObservedReader {
        reader,
        error: Default::default(),
    });
    let result =
        verify_archive_contents(observed.clone(), label, crypto, require_zk_encrypted).await;
    match observed.error.get() {
        Some(err) => Err(err),
        None => result,
    }
}

struct ObservedReader<R> {
    reader: Rc<R>,
    error: std::cell::Cell<Option<Errno>>,
}

impl<R: ArchiveReader> ArchiveReader for ObservedReader<R> {
    fn size(&self) -> vfs::BoxFuture<'_, u64> {
        Box::pin(async move {
            self.reader
                .size()
                .await
                .inspect_err(|err| self.error.set(Some(*err)))
        })
    }
    fn read_at(&self, off: u64, len: usize) -> vfs::BoxFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.reader
                .read_at(off, len)
                .await
                .inspect_err(|err| self.error.set(Some(*err)))
        })
    }
}

async fn verify_archive_contents<R: ArchiveReader + 'static>(
    reader: Rc<R>,
    label: &str,
    crypto: Option<&VolumeCryptoContext>,
    require_zk_encrypted: bool,
) -> Result<CowfsFsckResp> {
    let (hs, ps) = match ArchiveHeadStore::open(reader, label.to_string()).await {
        Ok(pair) => pair,
        Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EPROTONOSUPPORT),
        Err(e) => {
            return Ok(CowfsFsckResp {
                ok: false,
                volume: label.to_string(),
                format_version: COWFS_FORMAT_VERSION,
                epoch: 0,
                root: String::new(),
                subvols_checked: 0,
                nodes_verified: 0,
                extents_verified: 0,
                packs_verified: 0,
                orphan_inodes: 0,
                errors: vec![format!(
                    "archive header/footer/index verification failed: {e:?}"
                )],
            });
        }
    };

    let root_digest = hs.footer().root_digest;
    let mut report = verify_root_reachable_inner(
        &hs,
        &ps,
        label,
        0,
        root_digest,
        crypto,
        None,
        require_zk_encrypted,
    )
    .await?;

    // Stream-verify every indexed pack's full SHA-384 in bounded `64 KiB` chunks so any bit-flip
    // anywhere inside a pack (even in padding or unreferenced regions) is detected.
    for idx in 0..hs.index().packs.len() {
        let pack_entry = hs.index().pack_at(&**hs.reader(), idx).await?;
        if report.errors.len() >= 32 {
            break;
        }
        let mut hasher = Sha384::new();
        let mut rem = pack_entry.len as usize;
        let mut off = pack_entry.offset;
        let mut io_failed = false;
        while rem > 0 {
            let take = rem.min(STREAM_CHUNK_BYTES);
            match hs.reader().read_at(off, take).await {
                Ok(chunk) if chunk.len() == take => {
                    hasher.update(&chunk);
                    off = off.saturating_add(take as u64);
                    rem -= take;
                }
                Ok(_) => {
                    report
                        .errors
                        .push(format!("archive pack #{idx}: short read"));
                    io_failed = true;
                    break;
                }
                Err(e) => {
                    report
                        .errors
                        .push(format!("archive pack #{idx}: read failed: {e:?}"));
                    io_failed = true;
                    break;
                }
            }
        }
        if !io_failed {
            let actual = hasher.finalize();
            if actual.as_slice() != pack_entry.digest.as_slice() {
                report.errors.push(format!(
                    "archive pack #{idx} ({}): SHA-384 mismatch",
                    digest_to_hex(&pack_entry.digest)
                ));
            }
        }
    }

    for idx in 0..hs.index().nodes.len() {
        if report.errors.len() >= 32 {
            break;
        }
        let node = hs.index().node_at(&**hs.reader(), idx).await?;
        if hs.get_node(&node.digest).await.is_err() {
            report.errors.push(format!(
                "archive node #{idx}: invalid length prefix or digest"
            ));
        }
    }
    report.packs_verified = report.packs_verified.max(hs.index().packs.len());
    report.ok = report.errors.is_empty();

    Ok(CowfsFsckResp {
        ok: report.ok,
        volume: label.to_string(),
        format_version: COWFS_FORMAT_VERSION,
        epoch: 0,
        root: digest_to_hex(&root_digest),
        subvols_checked: report.subvols_checked,
        nodes_verified: report.nodes_verified,
        extents_verified: report.extents_verified,
        packs_verified: report.packs_verified,
        orphan_inodes: report.orphan_inodes,
        errors: report.errors,
    })
}

/// Verify an exact [`cowtree::VolumeHead`] end-to-end while holding the shared GC lock so
/// concurrent garbage collection cannot sweep objects belonging to `head` during the scan.
pub async fn verify_head<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    head: &cowtree::VolumeHead,
) -> Result<FsckReport> {
    verify_view(head_store, pack_store, &head.volume, None, Some(head))
        .await
        .map(|(_, report)| report)
}

/// Verify a `cowfs` volume end-to-end without mutating any data.
///
/// Acquires the shared GC lock BEFORE reading the volume head so concurrent GC cannot sweep
/// objects reachable from the head being scanned.
///
/// Returns `Err(Errno::EPROTONOSUPPORT)` on incompatible format version and `Err(Errno::ENOENT)`
/// if `volume` does not exist. Structural and checksum corruptions are recorded in `report.errors`
/// (`report.ok == false`).
pub async fn verify_volume<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
) -> Result<FsckReport> {
    verify_view(head_store, pack_store, volume, None, None)
        .await
        .map(|(_, report)| report)
}

/// Verify an encrypted `cowfs` volume in strict Option 2 zero-knowledge mode (NO DEK required).
pub async fn verify_volume_zk<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
) -> Result<FsckReport> {
    verify_view_inner(head_store, pack_store, volume, None, None, None, true)
        .await
        .map(|(_, report)| report)
}

/// Verify a `cowfs` volume with an optional Wave E [`VolumeCryptoContext`] (authenticated mode
/// when `Some(ctx)` with `ctx.is_encrypted()`).
pub async fn verify_volume_with_crypto<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
    crypto: Option<&VolumeCryptoContext>,
) -> Result<FsckReport> {
    verify_view_inner(head_store, pack_store, volume, None, None, crypto, false)
        .await
        .map(|(_, report)| report)
}

pub(crate) async fn verify_view<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
    snapshot: Option<&str>,
    exact: Option<&cowtree::VolumeHead>,
) -> Result<(cowtree::VolumeHead, FsckReport)> {
    verify_view_inner(head_store, pack_store, volume, snapshot, exact, None, false).await
}

async fn verify_view_inner<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
    snapshot: Option<&str>,
    exact: Option<&cowtree::VolumeHead>,
    crypto: Option<&VolumeCryptoContext>,
    require_zk_encrypted: bool,
) -> Result<(cowtree::VolumeHead, FsckReport)> {
    let _gc_guard = head_store.acquire_gc_lock(false).await?;
    if head_store
        .format_version()
        .await?
        .is_some_and(|v| v != COWFS_FORMAT_VERSION)
    {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let (head, pin) = head_store.pin_view(volume, snapshot, exact).await?;
    let result = if head.format_version != COWFS_FORMAT_VERSION {
        Err(Errno::EPROTONOSUPPORT)
    } else {
        verify_root_reachable_inner(
            head_store,
            pack_store,
            &head.volume.0,
            head.epoch,
            head.root,
            crypto,
            head.encryption.as_ref(),
            require_zk_encrypted,
        )
        .await
    };
    if let Some(pin) = pin {
        head_store.unpin_ro_root(pin).await?;
    }
    Ok((head, result?))
}

/// Same as [`verify_volume`], returning `Err(Errno::EIO)` if any integrity error was detected.
pub async fn verify_volume_strict<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    volume: &cowtree::VolumeId,
) -> Result<FsckReport> {
    let report = verify_volume(head_store, pack_store, volume).await?;
    if !report.ok {
        return Err(Errno::EIO);
    }
    Ok(report)
}

async fn verify_tree_structure<H: HeadStore>(
    head_store: &H,
    root_digest: Digest,
    declared_root_level: Option<u8>,
    crypto: Option<&VolumeCryptoContext>,
    expected_encryption: Option<&VolumeEncryptionMeta>,
    verified_nodes: &mut HashSet<Digest>,
    report: &mut FsckReport,
) -> Result<()> {
    // An exact first-key match inside disjoint sibling intervals proves unique ownership.
    // A repeated child cannot satisfy both intervals, and each edge must decrease the level.
    type WalkFrame = (Digest, Option<u8>, Option<TreeKey>, Option<TreeKey>);
    // Stack of (digest, expected_level, lower_bound_inclusive, upper_bound_exclusive).
    let mut stack: Vec<WalkFrame> = vec![(root_digest, declared_root_level, None, None)];
    let enc_keyring = match crypto {
        Some(ctx) if ctx.is_encrypted() => Some(ctx.keyring.as_ref().ok_or(Errno::EACCES)?),
        _ => None,
    };

    while let Some((digest, expected_level, lo, hi)) = stack.pop() {
        let raw = head_store.get_node(&digest).await?;
        let node = if let Some(keyring) = enc_keyring {
            if !is_encrypted_envelope(&raw) {
                return Err(Errno::EIO);
            }
            let (node, meta) =
                EncryptedNodeEnvelope::open_node_with_keyring(&digest, &raw, keyring)?;
            validate_outer_meta_strict(&meta, EnvelopeKind::Node, expected_level, expected_encryption)
                .map_err(|_| Errno::EIO)?;
            // Explicit belt-and-suspenders check that outer_edges / outer_blocks contain ZERO
            // unreferenced phantom entries relative to the decrypted inner node.
            match &node {
                Node::Internal { level, entries } => {
                    if meta.node_level != *level || !meta.outer_blocks.is_empty() {
                        return Err(Errno::EIO);
                    }
                    let mut inner_edges: Vec<Digest> = entries.iter().map(|e| e.child).collect();
                    inner_edges.sort();
                    inner_edges.dedup();
                    let outer_digests: Vec<Digest> =
                        meta.outer_edges.iter().map(|(d, _)| *d).collect();
                    if inner_edges != outer_digests {
                        return Err(Errno::EIO);
                    }
                }
                Node::Leaf { entries } => {
                    if meta.node_level != 0 || !meta.outer_edges.is_empty() {
                        return Err(Errno::EIO);
                    }
                    let mut inner_blocks: Vec<Digest> = Vec::new();
                    for e in entries {
                        if e.key.kind != KIND_EXTENT_DATA {
                            continue;
                        }
                        if let ExtentDataValue::Extent { digest: bdig, .. } =
                            ExtentDataValue::decode(&e.value)?
                        {
                            inner_blocks.push(bdig);
                        }
                    }
                    inner_blocks.sort();
                    inner_blocks.dedup();
                    if inner_blocks != meta.outer_blocks {
                        return Err(Errno::EIO);
                    }
                }
            }
            node
        } else {
            if is_encrypted_envelope(&raw) {
                return Err(Errno::EIO);
            }
            Node::decode_verified(&digest, &raw)?
        };
        if expected_level.is_some_and(|level| level != node.level()) {
            return Err(Errno::EIO);
        }
        let (first, last) = match &node {
            Node::Internal { entries, .. } => (
                entries.first().map(|e| &e.key),
                entries.last().map(|e| &e.key),
            ),
            Node::Leaf { entries } => (
                entries.first().map(|e| &e.key),
                entries.last().map(|e| &e.key),
            ),
        };
        // The allocator's exclusive upper bound cannot represent an inode after u64::MAX.
        if last.is_some_and(|key| key.ino == u64::MAX) {
            return Err(Errno::EIO);
        }
        if lo.as_ref().is_some_and(|bound| Some(bound) != first)
            || hi
                .as_ref()
                .is_some_and(|bound| last.is_none_or(|key| key >= bound))
        {
            return Err(Errno::EIO);
        }
        if verified_nodes.len() == 8192 {
            verified_nodes.clear();
        }
        if verified_nodes.insert(digest) {
            report.nodes_verified += 1;
        }
        if let Node::Internal { level, entries } = node {
            if entries.is_empty() || level == 0 {
                return Err(Errno::EIO);
            }
            for (i, entry) in entries.iter().enumerate() {
                let upper = entries
                    .get(i + 1)
                    .map(|e| e.key.clone())
                    .or_else(|| hi.clone());
                stack.push((entry.child, Some(level - 1), Some(entry.key.clone()), upper));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn verify_raw_block_subvol<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    subvol_name: &str,
    root_digest: Digest,
    declared_root_level: Option<u8>,
    crypto: Option<&VolumeCryptoContext>,
    expected_encryption: Option<&VolumeEncryptionMeta>,
    verified_nodes: &mut HashSet<Digest>,
    verified_blocks: &mut HashMap<Digest, Option<u32>>,
    verified_packs: &mut HashMap<PackId, VerifiedPackIndex>,
    report: &mut FsckReport,
) -> Result<()> {
    verify_tree_structure(
        head_store,
        root_digest,
        declared_root_level,
        crypto,
        expected_encryption,
        verified_nodes,
        report,
    )
    .await?;
    let arena = std::cell::RefCell::new(cowtree::Arena::new(cowtree::ArenaConfig {
        tree_lru_bytes: 512 * 1024,
        clean_data_bytes: 0,
        dirty_bytes: 0,
    }));
    let tree = cowtree::CowTree::with_crypto(head_store, &arena, crypto);
    let expect_encrypted = crypto.is_some_and(VolumeCryptoContext::is_encrypted);
    let raw_meta = tree
        .get(&root_digest, &TreeKey::raw_block_meta())
        .await?
        .ok_or(Errno::EIO)?;
    let meta = RawVolumeMeta::decode(&raw_meta)?;
    let bs = u64::from(meta.block_size);

    let mut start = TreeKey::ino_start(0);
    let end = TreeKey::new(u64::MAX, u8::MAX, vec![]);
    let mut prev_extent_end: u64 = 0;
    let mut seen_meta = false;

    loop {
        let page = tree.scan_range(&root_digest, &start, &end, 64).await?;
        let Some((last, _)) = page.last() else { break };
        start = last.clone();
        start.tail.push(0);
        for (key, value) in page {
            if key.ino != RAW_BLOCK_INO {
                report.errors.push(format!(
                    "subvol {subvol_name}: unexpected raw volume ino {}",
                    key.ino
                ));
                continue;
            }
            match key.kind {
                KIND_RAW_BLOCK_META => {
                    if !key.tail.is_empty() || seen_meta {
                        report.errors.push(format!(
                            "subvol {subvol_name}: duplicate or malformed raw block metadata key"
                        ));
                    } else {
                        RawVolumeMeta::decode(&value)?;
                        seen_meta = true;
                    }
                }
                KIND_EXTENT_DATA => {
                    let Some(lba_off) = key.tail_u64() else {
                        report.errors.push(format!(
                            "subvol {subvol_name}: malformed raw LBA extent key tail"
                        ));
                        continue;
                    };
                    let ExtentDataValue::Extent {
                        len,
                        digest,
                        block_offset,
                    } = ExtentDataValue::decode(&value)?
                    else {
                        report.errors.push(format!(
                            "subvol {subvol_name}: inline extent forbidden in raw block volume at offset {lba_off}"
                        ));
                        continue;
                    };
                    if len == 0
                        || len > EXTENT_MAX_BYTES
                        || !lba_off.is_multiple_of(bs)
                        || !u64::from(len).is_multiple_of(bs)
                    {
                        report.errors.push(format!(
                            "subvol {subvol_name}: unaligned raw LBA extent offset={lba_off} len={len} block_size={bs}"
                        ));
                        continue;
                    }
                    let Some(ext_end) = lba_off.checked_add(u64::from(len)) else {
                        report.errors.push(format!(
                            "subvol {subvol_name}: raw LBA extent overflow at offset={lba_off}"
                        ));
                        continue;
                    };
                    if ext_end > meta.size_bytes {
                        report.errors.push(format!(
                            "subvol {subvol_name}: raw LBA extent [{lba_off}..{ext_end}) exceeds size {}",
                            meta.size_bytes
                        ));
                        continue;
                    }
                    if lba_off < prev_extent_end {
                        report.errors.push(format!(
                            "subvol {subvol_name}: overlapping raw LBA extents at offset={lba_off} < prev_end={prev_extent_end}"
                        ));
                        continue;
                    }
                    prev_extent_end = ext_end;

                    let backing_len = if let Some(&cached) = verified_blocks.get(&digest) {
                        cached
                    } else {
                        let size = verify_extent_block(
                            head_store,
                            pack_store,
                            subvol_name,
                            &digest,
                            expect_encrypted,
                            crypto,
                            verified_packs,
                            report,
                        )
                        .await;
                        if verified_blocks.len() == 8192 {
                            verified_blocks.clear();
                        }
                        verified_blocks.insert(digest, size);
                        size
                    };
                    if let Some(size) = backing_len
                        && block_offset.checked_add(len).is_none_or(|e| e > size)
                    {
                        report.errors.push(format!(
                            "subvol {subvol_name}: raw extent slice exceeds backing block length {size}"
                        ));
                    }
                    report.extents_verified += 1;
                }
                other => {
                    report.errors.push(format!(
                        "subvol {subvol_name}: unexpected key kind 0x{other:02x} in raw block volume"
                    ));
                }
            }
            if report.errors.len() >= 32 {
                return Ok(());
            }
        }
    }
    if !seen_meta {
        report
            .errors
            .push(format!("subvol {subvol_name}: missing raw block metadata"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn verify_subvol<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    subvol_name: &str,
    root_digest: Digest,
    declared_root_level: Option<u8>,
    next_ino: u64,
    crypto: Option<&VolumeCryptoContext>,
    expected_encryption: Option<&VolumeEncryptionMeta>,
    verified_nodes: &mut HashSet<Digest>,
    verified_blocks: &mut HashMap<Digest, Option<u32>>,
    verified_packs: &mut HashMap<PackId, VerifiedPackIndex>,
    report: &mut FsckReport,
) -> Result<()> {
    verify_tree_structure(
        head_store,
        root_digest,
        declared_root_level,
        crypto,
        expected_encryption,
        verified_nodes,
        report,
    )
    .await?;
    // Only perform indexed lookups after every separator and child edge is validated.
    let arena = std::cell::RefCell::new(cowtree::Arena::new(cowtree::ArenaConfig {
        tree_lru_bytes: 512 * 1024,
        clean_data_bytes: 0,
        dirty_bytes: 0,
    }));
    let tree = cowtree::CowTree::with_crypto(head_store, &arena, crypto);
    let expect_encrypted = crypto.is_some_and(VolumeCryptoContext::is_encrypted);
    let inode = async |ino| {
        let bytes = tree
            .get(&root_digest, &TreeKey::inode_item(ino))
            .await?
            .ok_or(Errno::EIO)?;
        InodeItem::decode(&bytes)
    };
    if inode(ROOT_INO).await?.file_type != FileType::Dir {
        return Err(Errno::EIO);
    }
    // Keys for each inode are contiguous, including across scan pages. Keep
    // only that inode's counters while checking both directions of each link,
    // plus every live directory's unique parent link for root-reachability / cycle detection.
    let mut current: Option<(u64, InodeItem)> = None;
    let mut refs = 0u32;
    let mut subdirs = 0u32;
    let mut extent_end = 0u64;
    let mut live_dirs: HashSet<u64> = HashSet::new();
    let mut dir_parent: HashMap<u64, u64> = HashMap::new();
    let check_links = |ino: u64, item: &InodeItem, refs: u32, subdirs: u32| -> Result<()> {
        let expected = if item.file_type == FileType::Dir && item.nlink != 0 {
            if refs != u32::from(ino != ROOT_INO) {
                return Err(Errno::EIO);
            }
            subdirs.checked_add(2).ok_or(Errno::EIO)?
        } else {
            refs
        };
        if item.nlink != expected {
            return Err(Errno::EIO);
        }
        Ok(())
    };
    let mut start = TreeKey::ino_start(0);
    let end = TreeKey::new(u64::MAX, u8::MAX, vec![]);
    loop {
        let page = tree.scan_range(&root_digest, &start, &end, 64).await?;
        let Some((last, _)) = page.last() else { break };
        start = last.clone();
        start.tail.push(0);
        for (key, value) in page {
            if key.ino != 0 && current.as_ref().is_none_or(|(ino, _)| *ino != key.ino) {
                if let Some((ino, prev)) = current.take() {
                    check_links(ino, &prev, refs, subdirs)?;
                }
                if key.kind != KIND_INODE_ITEM {
                    return Err(Errno::EIO);
                }
                let item = InodeItem::decode(&value)?;
                if item.nlink == 0
                    && tree
                        .get(&root_digest, &TreeKey::orphan_item(key.ino))
                        .await?
                        .is_none()
                {
                    return Err(Errno::EIO);
                }
                if item.file_type == FileType::Dir && item.nlink != 0 {
                    live_dirs.insert(key.ino);
                }
                current = Some((key.ino, item));
                refs = 0;
                subdirs = 0;
                extent_end = 0;
            }
            if key.ino == 0 && key.kind != KIND_ORPHAN_ITEM {
                return Err(Errno::EIO);
            }
            match key.kind {
                KIND_INODE_ITEM => {
                    if !key.tail.is_empty() || key.ino >= next_ino {
                        return Err(Errno::EIO);
                    }
                }
                KIND_INODE_REF => {
                    let (parent, name) = key.tail_inode_ref().ok_or(Errno::EIO)?;
                    let raw = tree
                        .get(&root_digest, &TreeKey::dir_item(parent, name))
                        .await?
                        .ok_or(Errno::EIO)?;
                    if !value.is_empty() || DirItemValue::decode(&raw)?.child_ino != key.ino {
                        return Err(Errno::EIO);
                    }
                    if let Some((cur_ino, ref cur_item)) = current
                        && cur_ino == key.ino
                        && cur_item.file_type == FileType::Dir
                        && cur_item.nlink != 0
                        && dir_parent.insert(key.ino, parent).is_some()
                    {
                        return Err(Errno::EIO);
                    }
                    refs = refs.checked_add(1).ok_or(Errno::EIO)?;
                }
                KIND_DIR_ITEM => {
                    let item = DirItemValue::decode(&value)?;
                    let index = tree
                        .get(&root_digest, &TreeKey::dir_index(key.ino, item.dir_index))
                        .await?
                        .ok_or(Errno::EIO)?;
                    let idx = DirIndexValue::decode(&index)?;
                    let child = inode(item.child_ino).await?;
                    let parent = &current.as_ref().ok_or(Errno::EIO)?.1;
                    if parent.file_type != FileType::Dir
                        || parent.nlink == 0
                        || item.child_ino == ROOT_INO
                        || item.child_ino == key.ino
                        || vfs::check_component(&idx.name).is_err()
                        || tree
                            .get(
                                &root_digest,
                                &TreeKey::inode_ref(item.child_ino, key.ino, &idx.name),
                            )
                            .await?
                            .is_none()
                    {
                        return Err(Errno::EIO);
                    }
                    if child.file_type == FileType::Dir {
                        subdirs = subdirs.checked_add(1).ok_or(Errno::EIO)?;
                    }
                    if idx.name.as_bytes() != key.tail
                        || idx.child_ino != item.child_ino
                        || idx.child_gen != item.child_gen
                        || idx.file_type != item.file_type
                        || child.nlink == 0
                        || child.generation != item.child_gen
                        || child.file_type != item.file_type
                    {
                        return Err(Errno::EIO);
                    }
                }
                KIND_DIR_INDEX => {
                    let idx = DirIndexValue::decode(&value)?;
                    let item = tree
                        .get(&root_digest, &TreeKey::dir_item(key.ino, &idx.name))
                        .await?
                        .ok_or(Errno::EIO)?;
                    if Some(DirItemValue::decode(&item)?.dir_index) != key.tail_u64() {
                        return Err(Errno::EIO);
                    }
                }
                KIND_ORPHAN_ITEM => {
                    let ino = key.tail_u64().ok_or(Errno::EIO)?;
                    if key.ino != 0
                        || ino == ROOT_INO
                        || !value.is_empty()
                        || inode(ino).await?.nlink != 0
                        || !tree
                            .scan_range(
                                &root_digest,
                                &TreeKey::kind_start(ino, cowtree::KIND_INODE_REF),
                                &TreeKey::kind_end(ino, cowtree::KIND_INODE_REF),
                                1,
                            )
                            .await?
                            .is_empty()
                    {
                        return Err(Errno::EIO);
                    }
                    report.orphan_inodes += 1;
                }
                KIND_EXTENT_DATA => {
                    let owner = &current.as_ref().ok_or(Errno::EIO)?.1;
                    let off = key.tail_u64().ok_or(Errno::EIO)?;
                    let extent = ExtentDataValue::decode(&value)?;
                    if owner.file_type != FileType::File
                        || off < extent_end
                        || extent.byte_len() == 0
                    {
                        return Err(Errno::EIO);
                    }
                    extent_end = off.checked_add(extent.byte_len()).ok_or(Errno::EIO)?;
                    // Out-of-line extents cover allocated blocks, including padding past EOF.
                    if let ExtentDataValue::Extent {
                        len,
                        digest,
                        block_offset,
                    } = extent
                    {
                        let backing_len = if let Some(&cached) = verified_blocks.get(&digest) {
                            cached
                        } else {
                            let size = verify_extent_block(
                                head_store,
                                pack_store,
                                subvol_name,
                                &digest,
                                expect_encrypted,
                                crypto,
                                verified_packs,
                                report,
                            )
                            .await;
                            if verified_blocks.len() == 8192 {
                                verified_blocks.clear();
                            }
                            verified_blocks.insert(digest, size);
                            size
                        };
                        if let Some(size) = backing_len
                            && block_offset.checked_add(len).is_none_or(|end| end > size)
                        {
                            report.errors.push(format!("subvol {subvol_name}: extent slice exceeds backing block length {size}"));
                        }
                    }
                    report.extents_verified += 1;
                }
                KIND_XATTR_ITEM => {}
                _ => return Err(Errno::EIO),
            }
            if report.errors.len() >= 32 {
                return Ok(());
            }
        }
    }
    if let Some((ino, item)) = current {
        check_links(ino, &item, refs, subdirs)?;
    }
    // Verify every live non-orphan directory reaches `ROOT_INO` (rejects disconnected
    // directory cycles of any length, `KERNEL2-P2-11`).
    if !live_dirs.contains(&ROOT_INO) {
        return Err(Errno::EIO);
    }
    let mut reach_state: HashMap<u64, u8> = HashMap::with_capacity(live_dirs.len());
    reach_state.insert(ROOT_INO, 2);
    let mut path = Vec::new();
    for &start_ino in &live_dirs {
        if reach_state.get(&start_ino).copied() == Some(2) {
            continue;
        }
        path.clear();
        let mut cur = start_ino;
        loop {
            match reach_state.get(&cur).copied() {
                Some(2) => break,
                Some(1) => return Err(Errno::EIO), // Disconnected cycle detected!
                _ => {
                    reach_state.insert(cur, 1);
                    path.push(cur);
                    let Some(&parent) = dir_parent.get(&cur) else {
                        return Err(Errno::EIO);
                    };
                    if !live_dirs.contains(&parent) {
                        return Err(Errno::EIO);
                    }
                    cur = parent;
                }
            }
        }
        for node in &path {
            reach_state.insert(*node, 2);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn verify_extent_block<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    subvol_name: &str,
    block_digest: &Digest,
    expect_encrypted: bool,
    crypto: Option<&VolumeCryptoContext>,
    verified_packs: &mut HashMap<PackId, VerifiedPackIndex>,
    report: &mut FsckReport,
) -> Option<u32> {
    let loc = match head_store.lookup_block(block_digest).await {
        Ok(Some(loc)) => loc,
        Ok(None) => {
            report
                .errors
                .push(format!("subvol {subvol_name}: unindexed block digest"));
            return None;
        }
        Err(e) => {
            report
                .errors
                .push(format!("subvol {subvol_name}: block lookup failed: {e:?}"));
            return None;
        }
    };
    if loc.validate().is_err() {
        report.errors.push(format!(
            "subvol {subvol_name}: invalid v2 block index entry in pack {}",
            loc.pack_id.0
        ));
        return None;
    }
    if expect_encrypted {
        if loc.flags != PACK_FLAG_ENC_AES256GCM || loc.raw_len != 0 {
            report.errors.push(format!(
                "subvol {subvol_name}: block index entry in pack {} lacks PACK_FLAG_ENC_AES256GCM or has non-zero raw_len {}",
                loc.pack_id.0, loc.raw_len
            ));
            return None;
        }
    } else if loc.flags != 0 || loc.raw_len != loc.len {
        report.errors.push(format!(
            "subvol {subvol_name}: encrypted or malformed block index entry in plaintext pack {}",
            loc.pack_id.0
        ));
        return None;
    }
    if !ensure_pack_verified(
        pack_store,
        &format!("subvol {subvol_name}"),
        &loc.pack_id,
        expect_encrypted,
        verified_packs,
        report,
    )
    .await
    {
        return None;
    }
    let full_expect = match verified_packs.get(&loc.pack_id) {
        Some(VerifiedPackState::Full(pack_meta)) => {
            let expected_ordinal = match pack_meta.entries.get(block_digest) {
                Some(rec)
                    if rec.offset == loc.offset
                        && rec.len == loc.len
                        && rec.raw_len == loc.raw_len
                        && rec.flags == loc.flags =>
                {
                    rec.ordinal
                }
                _ => {
                    report.errors.push(format!(
                        "subvol {subvol_name}: block index entry disagrees with COWP v2 trailer in pack {}",
                        loc.pack_id.0
                    ));
                    return None;
                }
            };
            Some((
                pack_meta.origin_lineage_id,
                pack_meta.key_epoch,
                pack_meta.pack_salt,
                expected_ordinal,
            ))
        }
        Some(VerifiedPackState::ScopedShared { .. }) => None,
        Some(VerifiedPackState::Failed) | None => return None,
    };
    let Some(range_end) = loc
        .offset
        .checked_add(loc.len)
        .filter(|end| (*end as usize) <= PACK_MAX_BYTES)
    else {
        report.errors.push(format!(
            "subvol {subvol_name}: block byte range exceeds PACK_MAX_BYTES in pack {}",
            loc.pack_id.0
        ));
        return None;
    };
    match pack_store
        .read_pack_range(&loc.pack_id, loc.offset, loc.len)
        .await
    {
        Ok(bytes) => {
            if bytes.len() != loc.len as usize {
                report.errors.push(format!(
                    "subvol {subvol_name}: short pack read in pack {}",
                    loc.pack_id.0
                ));
                return None;
            }
            if let Err(e) = verify_block_digest(block_digest, &bytes) {
                report.errors.push(format!(
                    "subvol {subvol_name}: block digest mismatch in pack {}: {e:?}",
                    loc.pack_id.0
                ));
                return None;
            }
            if expect_encrypted {
                let salt_len = PACK_ENC_SALT_BYTES as usize;
                let hdr_len = PACK_ENC_HEADER_BYTES as usize;
                if bytes.len() <= PACK_ENC_FRAMING_BYTES as usize {
                    report.errors.push(format!(
                        "subvol {subvol_name}: truncated encrypted block in pack {}",
                        loc.pack_id.0
                    ));
                    return None;
                }
                let mut salt = [0u8; PACK_ENC_SALT_BYTES as usize];
                salt.copy_from_slice(&bytes[..salt_len]);
                let stored_ord =
                    u64::from_be_bytes(bytes[salt_len..hdr_len].try_into().unwrap());
                let known_origin = if let Some((
                    trailer_lineage,
                    trailer_key_epoch,
                    expected_pack_salt,
                    expected_ordinal,
                )) = full_expect
                {
                    if let Some(exp_salt) = expected_pack_salt
                        && salt != exp_salt
                    {
                        report.errors.push(format!(
                            "subvol {subvol_name}: block pack_salt disagrees with pack {} shared salt",
                            loc.pack_id.0
                        ));
                        return None;
                    }
                    if stored_ord != expected_ordinal {
                        report.errors.push(format!(
                            "subvol {subvol_name}: block_ordinal {stored_ord} disagrees with positional index {expected_ordinal} in pack {}",
                            loc.pack_id.0
                        ));
                        return None;
                    }
                    Some((trailer_lineage, trailer_key_epoch, expected_ordinal))
                } else {
                    if let Some(VerifiedPackState::ScopedShared {
                        pack_salt,
                        seen_ordinals,
                        seen_ranges,
                        byte_ranges,
                    }) = verified_packs.get_mut(&loc.pack_id)
                    {
                        match *pack_salt {
                            Some(prev) if prev != salt => {
                                report.errors.push(format!(
                                    "subvol {subvol_name}: shared pack {} entry has mismatched pack_salt",
                                    loc.pack_id.0
                                ));
                                return None;
                            }
                            None => *pack_salt = Some(salt),
                            _ => {}
                        }
                        if let Some(&prev_range) = seen_ranges.get(block_digest) {
                            if prev_range != (loc.offset, loc.len) {
                                report.errors.push(format!(
                                    "subvol {subvol_name}: shared pack {} entry range disagrees with prior verified location",
                                    loc.pack_id.0
                                ));
                                return None;
                            }
                        } else {
                            if !seen_ordinals.insert(stored_ord) {
                                report.errors.push(format!(
                                    "subvol {subvol_name}: shared pack {} contains duplicate encrypted block_ordinal {stored_ord}",
                                    loc.pack_id.0
                                ));
                                return None;
                            }
                            let overlaps_prev = byte_ranges
                                .range(..=loc.offset)
                                .next_back()
                                .is_some_and(|(_, &prev_end)| prev_end > loc.offset);
                            let overlaps_next = byte_ranges
                                .range(loc.offset..)
                                .next()
                                .is_some_and(|(&next_start, _)| range_end > next_start);
                            if overlaps_prev || overlaps_next {
                                report.errors.push(format!(
                                    "subvol {subvol_name}: shared pack {} contains overlapping entry byte ranges",
                                    loc.pack_id.0
                                ));
                                return None;
                            }
                            byte_ranges.insert(loc.offset, range_end);
                            seen_ranges.insert(*block_digest, (loc.offset, loc.len));
                        }
                    }
                    None
                };
                if let Some(ctx) = crypto.filter(|c| c.is_encrypted()) {
                    // When the full trailer was readable, authenticate strictly under the pack's
                    // exact declared `(trailer.origin_lineage_id, trailer.key_epoch)` (Wave E
                    // Round-4b #7: NEVER fall back to another same-epoch lineage in the keyring!).
                    // For scoped shared packs where `read_pack_trailer` returned `EACCES`,
                    // authenticate against the volume's authorized keyring (which binds lineage,
                    // epoch, pack_salt, block_ordinal, flags, and raw_len in HKDF/AAD).
                    let auth_res = match known_origin {
                        Some((lin, ep, ord)) => ctx.open_block_for_lineage_epoch(
                            block_digest,
                            &loc,
                            &bytes,
                            lin,
                            ep,
                            Some(ord),
                        ),
                        None => ctx.open_block(block_digest, &loc, &bytes, None),
                    };
                    match auth_res {
                        Ok(pt) => Some(pt.len() as u32),
                        Err(e) => {
                            let detail = match known_origin {
                                Some((lin, ep, _)) => format!(
                                    " for declared trailer origin_lineage_id {lin} key_epoch {ep}"
                                ),
                                None => " in scoped shared pack".to_string(),
                            };
                            report.errors.push(format!(
                                "subvol {subvol_name}: encrypted block AES-256-GCM authentication failed in pack {}{detail}: {e:?}",
                                loc.pack_id.0
                            ));
                            None
                        }
                    }
                } else {
                    // Zero-knowledge mode: ciphertext SHA-384, uniform pack_salt, block_ordinal
                    // (exact positional when full trailer readable; distinct across entries in
                    // scoped shared packs), and COWP v2 encrypted flags verified.
                    Some(loc.len.saturating_sub(PACK_ENC_FRAMING_BYTES))
                }
            } else {
                Some(loc.len)
            }
        }
        Err(e) => {
            report.errors.push(format!(
                "subvol {subvol_name}: pack read failed for {}: {e:?}",
                loc.pack_id.0
            ));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fs::Timespec;
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
    use cowtree::{Arena, ArenaConfig, CowTree, TreeOverlay};

    #[test]
    fn fsck_rejects_disconnected_directory_cycle() {
        vfs::now_or_never(async {
            let hs = MemoryHeadStore::new();
            let ps = MemoryPackStore::new();
            let now = Timespec { sec: 10, nsec: 0 };

            // Build a valid root inode (1) plus a detached 2-directory cycle (10 <-> 11)
            // whose local nlink (3), DIR_ITEM, DIR_INDEX, and INODE_REF invariants all pass!
            let mut ov = TreeOverlay::new();
            let mk_dir = |nlink: u32| {
                InodeItem {
                    file_type: FileType::Dir,
                    mode: 0o755,
                    nlink,
                    uid: 0,
                    gid: 0,
                    size: 4096,
                    generation: 1,
                    rdev: None,
                    symlink_target: None,
                    atime: now,
                    mtime: now,
                    ctime: now,
                    next_dir_index: 2,
                    acl_present: false,
                    default_acl_present: false,
                }
                .encode()
            };
            ov.put(TreeKey::inode_item(ROOT_INO), mk_dir(2));
            ov.put(TreeKey::inode_item(10), mk_dir(3));
            ov.put(TreeKey::inode_item(11), mk_dir(3));

            let add_edge = |ov: &mut TreeOverlay, parent: u64, child: u64, name: &str| {
                ov.put(
                    TreeKey::dir_item(parent, name),
                    DirItemValue {
                        child_ino: child,
                        child_gen: 1,
                        file_type: FileType::Dir,
                        dir_index: 1,
                    }
                    .encode(),
                );
                ov.put(
                    TreeKey::dir_index(parent, 1),
                    DirIndexValue {
                        child_ino: child,
                        child_gen: 1,
                        file_type: FileType::Dir,
                        name: name.into(),
                    }
                    .encode(),
                );
                ov.put(TreeKey::inode_ref(child, parent, name), Vec::new());
            };
            add_edge(&mut ov, 10, 11, "b");
            add_edge(&mut ov, 11, 10, "a");

            let (empty_digest, empty_bytes) = Node::Leaf { entries: Vec::new() }.encode().unwrap();
            hs.stage_objects(&[(empty_digest, empty_bytes)], &[], &[], now)
                .await
                .unwrap();

            let arena = std::cell::RefCell::new(Arena::new(ArenaConfig::fixed_32mib()));
            let tree = CowTree::new(&hs, &arena);
            let ops = ov.take_sorted_ops();
            let (sv_root, mut new_nodes) = tree.apply_batch(&empty_digest, &ops).await.unwrap();
            let mut subvols = std::collections::BTreeMap::new();
            subvols.insert("default".to_string(), sv_root);
            let root_obj = RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: "cycle-vol".into(),
                subvols,
                next_ino: 12,
                generation: 1,
                parent_root: None,
                allocated_bytes: 0,
                inode_count: 3,
                subvol_catalog: None,
            };
            let (root_digest, root_bytes) = root_obj.encode().unwrap();
            new_nodes.push((root_digest, root_bytes));
            hs.stage_objects(&new_nodes, &[], &[], now).await.unwrap();

            let report = verify_root_reachable(&hs, &ps, "cycle-vol", 1, root_digest)
                .await
                .unwrap();
            assert!(
                !report.ok,
                "disconnected directory cycle must fail fsck: {report:?}"
            );
        })
        .unwrap();
    }

    fn test_clock() -> crate::CowFsClock {
        Rc::new(|| Timespec {
            sec: 1_700_000_123,
            nsec: 0,
        })
    }

    fn build_raw_cowp_pack(
        key_epoch: u32,
        entries: &[(&[u8], u32, u16)],
    ) -> (PackId, Vec<u8>, Vec<(Digest, cowtree::BlockLoc)>) {
        let mut payload = Vec::new();
        let mut trailer = Vec::new();
        trailer.extend_from_slice(b"COWP");
        trailer.extend_from_slice(&2u16.to_be_bytes());
        trailer.extend_from_slice(&key_epoch.to_be_bytes());
        let origin_lineage_id = if key_epoch >= KEY_EPOCH_INITIAL {
            cowtree::LineageId([0x11; 16])
        } else {
            cowtree::LineageId::ZERO
        };
        trailer.extend_from_slice(origin_lineage_id.as_slice());
        trailer.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        let mut raw_locs = Vec::new();
        for &(data, raw_len, flags) in entries {
            let offset = payload.len() as u32;
            let len = data.len() as u32;
            let dig = cowtree::sha384(data);
            payload.extend_from_slice(data);
            trailer.extend_from_slice(dig.as_slice());
            trailer.extend_from_slice(&offset.to_be_bytes());
            trailer.extend_from_slice(&len.to_be_bytes());
            trailer.extend_from_slice(&raw_len.to_be_bytes());
            trailer.extend_from_slice(&flags.to_be_bytes());
            raw_locs.push((dig, offset, len, raw_len, flags));
        }
        let trailer_sha = cowtree::sha384(&trailer);
        let mut pack = payload;
        pack.extend_from_slice(&trailer);
        pack.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
        pack.extend_from_slice(trailer_sha.as_slice());
        pack.extend_from_slice(b"COWP");
        let pack_id = PackId(digest_to_hex(&cowtree::sha384(&pack)));
        let locs = raw_locs
            .into_iter()
            .map(|(dig, offset, len, raw_len, flags)| {
                (
                    dig,
                    cowtree::BlockLoc {
                        pack_id: pack_id.clone(),
                        offset,
                        len,
                        raw_len,
                        flags,
                    },
                )
            })
            .collect();
        (pack_id, pack, locs)
    }

    async fn setup_encrypted_volume(
        vol_name: &str,
    ) -> (
        Rc<MemoryHeadStore>,
        Rc<MemoryPackStore>,
        cowtree::VolumeId,
        cowtree::LineageId,
        cowtree::VolumeDek,
        cowtree::VolumeDek,
        VolumeCryptoContext,
        cowtree::VolumeHead,
    ) {
        use abi::fs::{OpenOptions, WriteAt};
        use vfs::{Cred, Filesystem};

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = cowtree::VolumeId(vol_name.into());
        let now = Timespec {
            sec: 1_700_000_123,
            nsec: 0,
        };
        let lineage = cowtree::generate_lineage_id().unwrap();
        let dek1 = cowtree::VolumeDek::generate().unwrap();
        let mut kr1 = cowtree::LineageKeyring::new();
        kr1.insert(lineage, 1, dek1.clone()).unwrap();
        let crypto1 =
            VolumeCryptoContext::encrypted_rw(lineage, 1, std::sync::Arc::new(kr1)).unwrap();

        crate::CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            Some("fsck-enc"),
            Some(&crypto1),
        )
        .await
        .unwrap();

        let fs = crate::CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            crate::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
            crate::CowFsConfig::local_native(test_clock()).with_crypto(crypto1),
        )
        .await
        .unwrap();
        let cred = Cred::root();
        let rh = fs.root();
        let mut wopts = OpenOptions::new();
        wopts.write(true).create(true);

        let (_, f_inline) = fs
            .create(&cred, &rh, "inline-secret.txt", 0o600, &wopts)
            .await
            .unwrap();
        fs.write_at(&f_inline, b"tiny-top-secret-value", WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&f_inline).await.unwrap();

        let (_, f_big) = fs
            .create(&cred, &rh, "outline-e1.bin", 0o600, &wopts)
            .await
            .unwrap();
        fs.write_at(&f_big, &vec![0xA5u8; 96 * 1024], WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&f_big).await.unwrap();
        fs.commit_tx_group().await.unwrap();

        // Rotate to epoch 2 keeping epoch 1 in keyring and write enough files to grow tree depth.
        let dek2 = cowtree::VolumeDek::generate().unwrap();
        let mut kr2 = cowtree::LineageKeyring::new();
        kr2.insert(lineage, 1, dek1.clone()).unwrap();
        kr2.insert(lineage, 2, dek2.clone()).unwrap();
        let crypto2 =
            VolumeCryptoContext::encrypted_rw(lineage, 2, std::sync::Arc::new(kr2)).unwrap();
        fs.set_crypto(crypto2.clone());

        for i in 0..48 {
            let name = format!("dir_entry_padding_{i:03}_secret.txt");
            let (_, fh) = fs.create(&cred, &rh, &name, 0o600, &wopts).await.unwrap();
            let payload = format!("inline-epoch2-payload-{i:03}-{}", "x".repeat(220));
            fs.write_at(&fh, payload.as_bytes(), WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fh).await.unwrap();
        }
        let (_, f_e2) = fs
            .create(&cred, &rh, "outline-e2.bin", 0o600, &wopts)
            .await
            .unwrap();
        fs.write_at(&f_e2, &vec![0x3Cu8; 64 * 1024], WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&f_e2).await.unwrap();
        let head = fs.commit_tx_group().await.unwrap();
        fs.close_clean().await.unwrap();

        (hs, ps, vol, lineage, dek1, dek2, crypto2, head)
    }

    #[test]
    fn fsck_option2_zk_and_authenticated_clean_multi_epoch() {
        vfs::now_or_never(async {
            let (hs, ps, vol, lineage, dek1, _dek2, crypto2, _head) =
                setup_encrypted_volume("enc-clean").await;

            // Zero-knowledge mode (no DEK required).
            let zk = verify_volume_zk(&*hs, &*ps, &vol).await.unwrap();
            assert!(zk.ok, "zk fsck failed: {:?}", zk.errors);
            assert!(zk.nodes_verified >= 3);
            assert!(zk.extents_verified >= 2);
            assert!(zk.packs_verified >= 2);

            // Auto-dispatch `verify_volume` also handles COWE v2 roots in ZK mode.
            let auto = verify_volume(&*hs, &*ps, &vol).await.unwrap();
            assert!(auto.ok, "auto fsck failed: {:?}", auto.errors);
            assert_eq!(auto.nodes_verified, zk.nodes_verified);

            // Authenticated mode with full keyring (epochs 1 + 2) succeeds.
            let auth = verify_volume_with_crypto(&*hs, &*ps, &vol, Some(&crypto2))
                .await
                .unwrap();
            assert!(auth.ok, "authenticated fsck failed: {:?}", auth.errors);
            assert!(auth.nodes_verified >= 3);
            assert!(auth.extents_verified >= 50);
            assert!(auth.packs_verified >= 2);

            // Missing epoch 2 key in keyring fails closed with EACCES.
            let mut partial_kr = cowtree::LineageKeyring::new();
            partial_kr.insert(lineage, 1, dek1).unwrap();
            let partial = VolumeCryptoContext::encrypted_ro(std::sync::Arc::new(partial_kr));
            assert_eq!(
                verify_volume_with_crypto(&*hs, &*ps, &vol, Some(&partial))
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );

            // PublicUnencrypted context rejects COWE v2 volume.
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            let pub_rep = verify_volume_with_crypto(&*hs, &*ps, &vol, Some(&pub_ctx))
                .await
                .unwrap();
            assert!(!pub_rep.ok);

            // Wrong 32-byte DEK for (lineage, 2) fails authenticated root decryption (ok == false).
            let mut wrong_kr = cowtree::LineageKeyring::new();
            wrong_kr
                .insert(lineage, 2, cowtree::VolumeDek::generate().unwrap())
                .unwrap();
            let wrong_ctx = VolumeCryptoContext::encrypted_ro(std::sync::Arc::new(wrong_kr));
            let wrong_rep = verify_volume_with_crypto(&*hs, &*ps, &vol, Some(&wrong_ctx))
                .await
                .unwrap();
            assert!(!wrong_rep.ok);
        })
        .unwrap();
    }

    #[test]
    fn fsck_option2_rejects_tampered_and_dangling_outer_edges() {
        vfs::now_or_never(async {
            let (hs, ps, _vol, _lineage, _dek1, _dek2, crypto2, head) =
                setup_encrypted_volume("enc-tampered-edge").await;
            let now = Timespec { sec: 20, nsec: 0 };
            let raw_root = hs.get_node(&head.root).await.unwrap();
            let orig_env = EncryptedNodeEnvelope::decode_verified(&head.root, &raw_root).unwrap();

            // 1. Dangling outer edge (child digest missing from HeadStore).
            let mut dangling_env = orig_env.clone();
            let missing_digest = cowtree::sha384(b"missing-child-node");
            dangling_env.outer_edges = vec![(missing_digest, ENVELOPE_EDGE_LEVEL_ANY)];
            let (dangling_root, dangling_bytes) = dangling_env.encode().unwrap();
            hs.stage_objects(&[(dangling_root, dangling_bytes)], &[], &[], now)
                .await
                .unwrap();
            let rep = verify_root_reachable_zk(&*hs, &*ps, "dangling", 1, dangling_root)
                .await
                .unwrap();
            assert!(!rep.ok, "dangling edge must fail zk fsck: {rep:?}");

            // 2. Tampered child level in root outer_edges (claims level 0 when child is internal,
            //    or claims level 99 when child is smaller).
            let (sv_dig, _) = orig_env.outer_edges[0];
            let sv_raw = hs.get_node(&sv_dig).await.unwrap();
            let sv_meta = inspect_outer_envelope_verified(&sv_dig, &sv_raw).unwrap();
            let bad_lvl = sv_meta.node_level.wrapping_add(1).min(200);
            let mut bad_lvl_env = orig_env.clone();
            bad_lvl_env.outer_edges = vec![(sv_dig, bad_lvl)];
            let (bad_lvl_root, bad_lvl_bytes) = bad_lvl_env.encode().unwrap();
            hs.stage_objects(&[(bad_lvl_root, bad_lvl_bytes)], &[], &[], now)
                .await
                .unwrap();
            let rep_lvl = verify_root_reachable_zk(&*hs, &*ps, "bad-lvl", 1, bad_lvl_root)
                .await
                .unwrap();
            assert!(!rep_lvl.ok, "wrong declared child level must fail zk fsck");

            // 3. Unsorted / duplicate outer edges (crafted raw COWE bytes bypassing encode()).
            let mut dup_bytes = raw_root.clone();
            // Header layout: magic(4)+ver(1)+kind(1)+lineage(16)+epoch(4)+level(1) = 27;
            // edges_count u16 BE at [27..29], followed by edges (49B each).
            let edge_slice = dup_bytes[29..29 + 49].to_vec();
            dup_bytes[27..29].copy_from_slice(&2u16.to_be_bytes());
            dup_bytes.splice(29 + 49..29 + 49, edge_slice);
            let dup_root = cowtree::sha384(&dup_bytes);
            hs.stage_objects(&[(dup_root, dup_bytes)], &[], &[], now)
                .await
                .unwrap();
            let rep_dup = verify_root_reachable_zk(&*hs, &*ps, "dup-edge", 1, dup_root)
                .await
                .unwrap();
            assert!(!rep_dup.ok, "duplicate outer edge must fail zk fsck");

            // 4. Plaintext child node referenced by encrypted COWE v2 root -> rejected.
            let (plain_dig, plain_bytes) = Node::Leaf { entries: vec![] }.encode().unwrap();
            let mut mixed_env = orig_env.clone();
            mixed_env.outer_edges = vec![(plain_dig, 0)];
            let (mixed_root, mixed_bytes) = mixed_env.encode().unwrap();
            hs.stage_objects(
                &[(plain_dig, plain_bytes), (mixed_root, mixed_bytes)],
                &[],
                &[],
                now,
            )
            .await
            .unwrap();
            let rep_mixed = verify_root_reachable_zk(&*hs, &*ps, "mixed", 1, mixed_root)
                .await
                .unwrap();
            assert!(!rep_mixed.ok, "plaintext child in encrypted tree must fail");

            // 5. Mode mismatch on VolumeHead (Encrypted head with plaintext root).
            let mut plain_head = head.clone();
            let mut subvols = std::collections::BTreeMap::new();
            subvols.insert("default".to_string(), plain_dig);
            let (pr_dig, pr_bytes) = RootObject {
                format_version: COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: "enc-tampered-edge".into(),
                subvols,
                next_ino: 2,
                generation: 1,
                parent_root: None,
                allocated_bytes: 0,
                inode_count: 1,
                subvol_catalog: None,
            }
            .encode()
            .unwrap();
            hs.stage_objects(&[(pr_dig, pr_bytes)], &[], &[], now)
                .await
                .unwrap();
            plain_head.root = pr_dig;
            let rep_mm = verify_head_pinned_with_crypto(&*hs, &*ps, &plain_head, Some(&crypto2))
                .await
                .unwrap();
            assert!(!rep_mm.ok, "plaintext root on Encrypted head must fail");
        })
        .unwrap();
    }

    #[test]
    fn fsck_option2_rejects_phantom_outer_edge_and_phantom_block() {
        vfs::now_or_never(async {
            let (hs, ps, _vol, lineage, _dek1, dek2, crypto2, head) =
                setup_encrypted_volume("enc-phantom").await;
            let now = Timespec { sec: 21, nsec: 0 };

            // Create a valid decoy COWE v2 leaf node so ZK reachability succeeds.
            let (decoy_dig, decoy_bytes) =
                EncryptedNodeEnvelope::seal_node(&Node::empty_leaf(), lineage, 2, &dek2).unwrap();
            hs.stage_objects(&[(decoy_dig, decoy_bytes)], &[], &[], now)
                .await
                .unwrap();

            // Inject the valid decoy node as an extra phantom edge in root's outer_edges.
            let raw_root = hs.get_node(&head.root).await.unwrap();
            let mut phantom_root_env =
                EncryptedNodeEnvelope::decode_verified(&head.root, &raw_root).unwrap();
            phantom_root_env.outer_edges.push((decoy_dig, 0));
            phantom_root_env.outer_edges.sort_by_key(|(d, _)| *d);
            phantom_root_env.outer_edges.dedup_by_key(|(d, _)| *d);
            let (phantom_root_dig, phantom_root_bytes) = phantom_root_env.encode().unwrap();
            hs.stage_objects(&[(phantom_root_dig, phantom_root_bytes)], &[], &[], now)
                .await
                .unwrap();

            // ZK passes because the phantom edge points to a valid COWE v2 node...
            let zk_rep = verify_root_reachable_zk(&*hs, &*ps, "phantom-root", 1, phantom_root_dig)
                .await
                .unwrap();
            assert!(zk_rep.ok, "expected valid outer graph in zk: {zk_rep:?}");

            // ...while authenticated mode MUST reject the phantom edge!
            let auth_rep = verify_root_reachable_with_crypto(
                &*hs,
                &*ps,
                "phantom-root",
                1,
                phantom_root_dig,
                Some(&crypto2),
            )
            .await
            .unwrap();
            assert!(
                !auth_rep.ok,
                "authenticated fsck must reject phantom outer edge"
            );

            // Also test phantom outer_block on an empty leaf node.
            let pctx = cowtree::PackEncryptionCtx::new(lineage, 2, dek2.clone()).unwrap();
            let mut pb = cowtree::PackBuilder::with_encryption(Some(&pctx)).unwrap();
            let decoy_blk = pb.push_block(b"decoy-block-bytes").unwrap();
            let built = pb.finish().unwrap();
            for bp in built {
                let meta = ps.write_pack(&bp.pack_id, &bp.bytes).await.unwrap();
                hs.stage_objects(&[], &[meta], &bp.locations, now)
                    .await
                    .unwrap();
            }
            let padded_leaf = Node::Leaf {
                entries: vec![cowtree::LeafEntry {
                    key: TreeKey::inode_item(ROOT_INO),
                    value: vec![0x11u8; 64],
                }],
            };
            let (leaf_d, leaf_b) =
                EncryptedNodeEnvelope::seal_node(&padded_leaf, lineage, 2, &dek2).unwrap();
            let mut phantom_leaf_env =
                EncryptedNodeEnvelope::decode_verified(&leaf_d, &leaf_b).unwrap();
            phantom_leaf_env.outer_blocks = vec![decoy_blk];
            let (pl_dig, pl_bytes) = phantom_leaf_env.encode().unwrap();
            let mut subvols = std::collections::BTreeMap::new();
            subvols.insert("default".to_string(), pl_dig);
            let r_obj = RootObject {
                format_version: COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: "enc-phantom".into(),
                subvols,
                next_ino: 2,
                generation: 1,
                parent_root: None,
                allocated_bytes: 0,
                inode_count: 1,
                subvol_catalog: None,
            };
            let (pr_dig, pr_bytes) =
                EncryptedRootEnvelope::seal_root(&r_obj, lineage, 2, &dek2).unwrap();
            hs.stage_objects(&[(pl_dig, pl_bytes), (pr_dig, pr_bytes)], &[], &[], now)
                .await
                .unwrap();

            assert!(
                verify_root_reachable_zk(&*hs, &*ps, "phantom-blk", 1, pr_dig)
                    .await
                    .unwrap()
                    .ok
            );
            assert!(
                !verify_root_reachable_with_crypto(
                    &*hs,
                    &*ps,
                    "phantom-blk",
                    1,
                    pr_dig,
                    Some(&crypto2),
                )
                .await
                .unwrap()
                .ok,
                "authenticated fsck must reject phantom outer block"
            );
        })
        .unwrap();
    }

    #[derive(Default)]
    struct RawPackStore {
        packs: std::cell::RefCell<HashMap<PackId, Vec<u8>>>,
    }

    impl PackStore for RawPackStore {
        fn write_pack<'a>(
            &'a self,
            pack_id: &'a PackId,
            bytes: &'a [u8],
        ) -> vfs::BoxFuture<'a, cowtree::PackMeta> {
            let pid = pack_id.clone();
            let data = bytes.to_vec();
            Box::pin(async move {
                let size = data.len() as u32;
                self.packs.borrow_mut().insert(pid.clone(), data);
                Ok(cowtree::PackMeta {
                    pack_id: pid,
                    size,
                    entry_count: 1,
                    created_at: Timespec { sec: 0, nsec: 0 },
                })
            })
        }

        fn read_pack_range<'a>(
            &'a self,
            pack_id: &'a PackId,
            offset: u32,
            len: u32,
        ) -> vfs::BoxFuture<'a, Vec<u8>> {
            let pid = pack_id.clone();
            Box::pin(async move {
                let guard = self.packs.borrow();
                let data = guard.get(&pid).ok_or(Errno::ENOENT)?;
                let start = offset as usize;
                let end = start.checked_add(len as usize).ok_or(Errno::EIO)?;
                data.get(start..end).map(|s| s.to_vec()).ok_or(Errno::EIO)
            })
        }

        fn read_pack_trailer<'a>(
            &'a self,
            pack_id: &'a PackId,
        ) -> vfs::BoxFuture<'a, PackTrailer> {
            let pid = pack_id.clone();
            Box::pin(async move {
                let guard = self.packs.borrow();
                let data = guard.get(&pid).ok_or(Errno::ENOENT)?;
                cowtree::pack::decode_pack_trailer(data)
            })
        }

        fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> vfs::BoxFuture<'a, Option<u64>> {
            let pid = pack_id.clone();
            Box::pin(async move { Ok(self.packs.borrow().get(&pid).map(|d| d.len() as u64)) })
        }

        fn list_packs(&self) -> vfs::BoxFuture<'_, Vec<PackId>> {
            Box::pin(async move { Ok(self.packs.borrow().keys().cloned().collect()) })
        }

        fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> vfs::BoxFuture<'a, ()> {
            let pid = pack_id.clone();
            Box::pin(async move {
                self.packs.borrow_mut().remove(&pid);
                Ok(())
            })
        }
    }

    #[test]
    fn fsck_option2_rejects_nonzero_raw_len_mixed_pack_and_corrupted_ciphertext() {
        vfs::now_or_never(async {
            let hs = MemoryHeadStore::new();
            let ps = RawPackStore::default();
            let now = Timespec { sec: 22, nsec: 0 };
            let lineage = cowtree::generate_lineage_id().unwrap();
            let dek = cowtree::VolumeDek::generate().unwrap();
            let mut kr = cowtree::LineageKeyring::new();
            kr.insert(lineage, 1, dek.clone()).unwrap();
            let crypto = VolumeCryptoContext::encrypted_ro(std::sync::Arc::new(kr));
            let salt = cowtree::generate_pack_salt().unwrap();
            let pctx = cowtree::PackEncryptionCtx::new(lineage, 1, dek.clone()).unwrap();
            let (_, valid_ct, _) = cowtree::seal_encrypted_pack_block(
                &pctx,
                &salt,
                0,
                PACK_FLAG_ENC_AES256GCM,
                &[0x77u8; 4096],
            )
            .unwrap();

            let stage_single_block_root = |blk_dig: Digest,
                                           pack_id: PackId,
                                           pack_bytes: Vec<u8>,
                                           locs: Vec<(Digest, cowtree::BlockLoc)>| {
                let hs = &hs;
                let ps = &ps;
                let dek = &dek;
                async move {
                    let meta = ps.write_pack(&pack_id, &pack_bytes).await.unwrap();
                    hs.stage_objects(&[], &[meta], &locs, now).await.unwrap();
                    let dir_item = InodeItem {
                        file_type: FileType::Dir,
                        mode: 0o755,
                        nlink: 2,
                        uid: 0,
                        gid: 0,
                        size: 0,
                        generation: 1,
                        rdev: None,
                        symlink_target: None,
                        atime: now,
                        mtime: now,
                        ctime: now,
                        next_dir_index: 2,
                        acl_present: false,
                        default_acl_present: false,
                    }
                    .encode();
                    let file_item = InodeItem {
                        file_type: FileType::File,
                        mode: 0o600,
                        nlink: 1,
                        uid: 0,
                        gid: 0,
                        size: 4096,
                        generation: 1,
                        rdev: None,
                        symlink_target: None,
                        atime: now,
                        mtime: now,
                        ctime: now,
                        next_dir_index: 1,
                        acl_present: false,
                        default_acl_present: false,
                    }
                    .encode();
                    let entries = vec![
                        cowtree::LeafEntry {
                            key: TreeKey::inode_item(ROOT_INO),
                            value: dir_item,
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::dir_item(ROOT_INO, "f"),
                            value: DirItemValue {
                                child_ino: 2,
                                child_gen: 1,
                                file_type: FileType::File,
                                dir_index: 1,
                            }
                            .encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::dir_index(ROOT_INO, 1),
                            value: DirIndexValue {
                                child_ino: 2,
                                child_gen: 1,
                                file_type: FileType::File,
                                name: "f".into(),
                            }
                            .encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::inode_item(2),
                            value: file_item,
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::inode_ref(2, ROOT_INO, "f"),
                            value: vec![],
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::extent_data(2, 0),
                            value: ExtentDataValue::Extent {
                                len: 4096,
                                digest: blk_dig,
                                block_offset: 0,
                            }
                            .encode()
                            .unwrap(),
                        },
                    ];
                    let (ld, lb) =
                        EncryptedNodeEnvelope::seal_node(&Node::Leaf { entries }, lineage, 1, dek)
                            .unwrap();
                    let mut subvols = std::collections::BTreeMap::new();
                    subvols.insert("default".to_string(), ld);
                    let r = RootObject {
                        format_version: COWFS_FORMAT_VERSION,
                        features: 0,
                        volume_uuid: "enc-pack-check".into(),
                        subvols,
                        next_ino: 3,
                        generation: 1,
                        parent_root: None,
                        allocated_bytes: 4096,
                        inode_count: 2,
                        subvol_catalog: None,
                    };
                    let (rd, rb) = EncryptedRootEnvelope::seal_root(&r, lineage, 1, dek).unwrap();
                    hs.stage_objects(&[(ld, lb), (rd, rb)], &[], &[], now)
                        .await
                        .unwrap();
                    rd
                }
            };

            // 1. Non-zero raw_len in COWP v2 trailer -> rejected in BOTH ZK and authenticated modes!
            let (pid_nz, bytes_nz, mut locs_nz) =
                build_raw_cowp_pack(1, &[(&valid_ct, 4096, PACK_FLAG_ENC_AES256GCM)]);
            let dig_nz = locs_nz[0].0;
            locs_nz[0].1.raw_len = 0; // Even if BlockLoc pretends raw_len==0, trailer rejects!
            let r_nz = stage_single_block_root(dig_nz, pid_nz, bytes_nz, locs_nz).await;
            assert!(
                !verify_root_reachable_zk(&hs, &ps, "nz", 1, r_nz)
                    .await
                    .unwrap()
                    .ok,
                "non-zero raw_len pack must fail zk fsck"
            );
            assert!(
                !verify_root_reachable_with_crypto(&hs, &ps, "nz", 1, r_nz, Some(&crypto))
                    .await
                    .unwrap()
                    .ok,
                "non-zero raw_len pack must fail authenticated fsck"
            );

            // 2. Mixed plaintext + encrypted entries inside same COWP v2 pack -> rejected!
            let mut ct_mixed = valid_ct.clone();
            ct_mixed[0] ^= 0x01; // distinct digest
            let (pid_mix, bytes_mix, locs_mix) = build_raw_cowp_pack(
                1,
                &[
                    (&ct_mixed, 0, PACK_FLAG_ENC_AES256GCM),
                    (b"plaintext-sneak-in", 18, 0),
                ],
            );
            let r_mix =
                stage_single_block_root(locs_mix[0].0, pid_mix, bytes_mix, vec![locs_mix[0].clone()])
                    .await;
            assert!(
                !verify_root_reachable_zk(&hs, &ps, "mix", 1, r_mix)
                    .await
                    .unwrap()
                    .ok,
                "mixed plaintext/encrypted pack must fail zk fsck"
            );

            // 3. Corrupted block ciphertext / AES-256-GCM auth tag with valid recomputed SHA-384:
            //    ZK passes outer SHA-384 + flags, authenticated mode MUST catch the forged GCM tag!
            let mut tampered_ct = valid_ct.clone();
            let last = tampered_ct.len() - 1;
            tampered_ct[last] ^= 0x80; // flip AES-GCM tag bit
            let (pid_bad, bytes_bad, locs_bad) =
                build_raw_cowp_pack(1, &[(&tampered_ct, 0, PACK_FLAG_ENC_AES256GCM)]);
            let r_bad = stage_single_block_root(locs_bad[0].0, pid_bad, bytes_bad, locs_bad).await;
            assert!(
                verify_root_reachable_zk(&hs, &ps, "bad-tag", 1, r_bad)
                    .await
                    .unwrap()
                    .ok,
                "outer SHA-384 of tampered ciphertext is still consistent for zk mode"
            );
            let auth_bad =
                verify_root_reachable_with_crypto(&hs, &ps, "bad-tag", 1, r_bad, Some(&crypto))
                    .await
                    .unwrap();
            assert!(
                !auth_bad.ok,
                "authenticated fsck MUST reject corrupted AES-256-GCM block tag"
            );
            assert!(
                auth_bad
                    .errors
                    .iter()
                    .any(|e| e.contains("AES-256-GCM authentication failed")),
                "unexpected errors: {:?}",
                auth_bad.errors
            );

            // 4. Medium 1: mismatched `pack_salt` across entries in the same COWP v2 pack MUST be
            //    rejected in BOTH ZK and authenticated fsck!
            let salt_a = [0x11u8; PACK_ENC_SALT_BYTES as usize];
            let salt_b = [0x22u8; PACK_ENC_SALT_BYTES as usize];
            let pctx_e1 = cowtree::PackEncryptionCtx::new(lineage, 1, dek.clone()).unwrap();
            let ct_salt_a = cowtree::seal_encrypted_pack_block(
                &pctx_e1,
                &salt_a,
                0,
                PACK_FLAG_ENC_AES256GCM,
                &vec![0xAA; 4096],
            )
            .unwrap();
            let ct_salt_b = cowtree::seal_encrypted_pack_block(
                &pctx_e1,
                &salt_b,
                1,
                PACK_FLAG_ENC_AES256GCM,
                &vec![0xBB; 4096],
            )
            .unwrap();
            let (pid_salt, bytes_salt, locs_salt) = build_raw_cowp_pack(
                1,
                &[
                    (&ct_salt_a.1, 0, PACK_FLAG_ENC_AES256GCM),
                    (&ct_salt_b.1, 0, PACK_FLAG_ENC_AES256GCM),
                ],
            );
            let r_salt = stage_single_block_root(
                locs_salt[0].0,
                pid_salt,
                bytes_salt,
                vec![locs_salt[0].clone()],
            )
            .await;
            let zk_salt = verify_root_reachable_zk(&hs, &ps, "salt", 1, r_salt)
                .await
                .unwrap();
            assert!(!zk_salt.ok, "mismatched pack_salt must fail zk fsck");
            assert!(
                zk_salt.errors.iter().any(|e| e.contains("pack_salt")),
                "unexpected salt errors: {:?}",
                zk_salt.errors
            );
            assert!(
                !verify_root_reachable_with_crypto(&hs, &ps, "salt", 1, r_salt, Some(&crypto))
                    .await
                    .unwrap()
                    .ok,
                "mismatched pack_salt must fail authenticated fsck"
            );

            // 5. Medium 1: mismatched embedded `block_ordinal` (entry 0 claiming ordinal 1) MUST be
            //    rejected in BOTH ZK and authenticated fsck!
            let ct_wrong_ord = cowtree::seal_encrypted_pack_block(
                &pctx_e1,
                &salt_a,
                1,
                PACK_FLAG_ENC_AES256GCM,
                &vec![0xCC; 4096],
            )
            .unwrap();
            let (pid_ord, bytes_ord, locs_ord) =
                build_raw_cowp_pack(1, &[(&ct_wrong_ord.1, 0, PACK_FLAG_ENC_AES256GCM)]);
            let r_ord = stage_single_block_root(locs_ord[0].0, pid_ord, bytes_ord, locs_ord).await;
            let zk_ord = verify_root_reachable_zk(&hs, &ps, "ord", 1, r_ord)
                .await
                .unwrap();
            assert!(!zk_ord.ok, "mismatched block_ordinal must fail zk fsck");
            assert!(
                zk_ord.errors.iter().any(|e| e.contains("block_ordinal")),
                "unexpected ordinal errors: {:?}",
                zk_ord.errors
            );
            assert!(
                !verify_root_reachable_with_crypto(&hs, &ps, "ord", 1, r_ord, Some(&crypto))
                    .await
                    .unwrap()
                    .ok,
                "mismatched block_ordinal must fail authenticated fsck"
            );

            // 6. Medium 1: wrong declared `trailer.key_epoch` (block encrypted under epoch 1,
            //    keyring holds BOTH epoch 1 AND epoch 2 DEKs, trailer falsely claims epoch 2) MUST
            //    be rejected by authenticated fsck — never silently falling back to epoch 1!
            let dek2 = cowtree::VolumeDek::generate().unwrap();
            let mut multi_kr = cowtree::LineageKeyring::new();
            multi_kr.insert(lineage, 1, dek.clone()).unwrap();
            multi_kr.insert(lineage, 2, dek2).unwrap();
            let multi_crypto =
                VolumeCryptoContext::encrypted_rw(lineage, 2, std::sync::Arc::new(multi_kr))
                    .unwrap();
            let ct_e1_ord0 = cowtree::seal_encrypted_pack_block(
                &pctx_e1,
                &salt_a,
                0,
                PACK_FLAG_ENC_AES256GCM,
                &vec![0xDD; 4096],
            )
            .unwrap();
            let (pid_ep, bytes_ep, locs_ep) =
                build_raw_cowp_pack(2, &[(&ct_e1_ord0.1, 0, PACK_FLAG_ENC_AES256GCM)]);
            let r_ep = stage_single_block_root(locs_ep[0].0, pid_ep, bytes_ep, locs_ep).await;
            let auth_ep = verify_root_reachable_with_crypto(
                &hs,
                &ps,
                "wrong-epoch",
                1,
                r_ep,
                Some(&multi_crypto),
            )
            .await
            .unwrap();
            assert!(
                !auth_ep.ok,
                "wrong declared trailer.key_epoch must fail authenticated fsck even when historical epoch 1 key is in keyring"
            );
            assert!(
                auth_ep.errors.iter().any(|e| e.contains("key_epoch 2")),
                "unexpected wrong-epoch errors: {:?}",
                auth_ep.errors
            );
        })
        .unwrap();
    }

    #[test]
    fn fsck_scoped_shared_pack_fallback_verifies_entries_and_fails_closed_on_faults() {
        use std::cell::RefCell;

        struct ScopedTrailerPackStore {
            packs: RefCell<HashMap<PackId, Vec<u8>>>,
            trailer_err: RefCell<HashMap<PackId, Errno>>,
            allowed_ranges: RefCell<HashMap<PackId, Vec<(u32, u32)>>>,
        }

        impl PackStore for ScopedTrailerPackStore {
            fn write_pack<'a>(
                &'a self,
                pack_id: &'a PackId,
                bytes: &'a [u8],
            ) -> vfs::BoxFuture<'a, cowtree::PackMeta> {
                Box::pin(async move {
                    self.packs
                        .borrow_mut()
                        .insert(pack_id.clone(), bytes.to_vec());
                    Ok(cowtree::PackMeta {
                        pack_id: pack_id.clone(),
                        size: bytes.len() as u32,
                        entry_count: 1,
                        created_at: Timespec { sec: 1, nsec: 0 },
                    })
                })
            }
            fn read_pack_range<'a>(
                &'a self,
                pack_id: &'a PackId,
                offset: u32,
                len: u32,
            ) -> vfs::BoxFuture<'a, Vec<u8>> {
                Box::pin(async move {
                    if let Some(ranges) = self.allowed_ranges.borrow().get(pack_id) {
                        let req_end = offset.checked_add(len).ok_or(Errno::EIO)?;
                        let ok = ranges
                            .iter()
                            .any(|&(s, l)| offset >= s && req_end <= s.saturating_add(l));
                        if !ok {
                            return Err(Errno::EACCES);
                        }
                    }
                    let guard = self.packs.borrow();
                    let data = guard.get(pack_id).ok_or(Errno::ENOENT)?;
                    let start = offset as usize;
                    let end = start.checked_add(len as usize).ok_or(Errno::EIO)?;
                    Ok(data.get(start..end).ok_or(Errno::EIO)?.to_vec())
                })
            }
            fn verify_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> vfs::BoxFuture<'a, ()> {
                Box::pin(async move {
                    if let Some(&err) = self.trailer_err.borrow().get(pack_id) {
                        return Err(err);
                    }
                    Ok(())
                })
            }
            fn read_pack_trailer<'a>(
                &'a self,
                pack_id: &'a PackId,
            ) -> vfs::BoxFuture<'a, PackTrailer> {
                Box::pin(async move {
                    if let Some(&err) = self.trailer_err.borrow().get(pack_id) {
                        return Err(err);
                    }
                    let guard = self.packs.borrow();
                    let data = guard.get(pack_id).ok_or(Errno::ENOENT)?;
                    cowtree::pack::decode_pack_trailer(data)
                })
            }
            fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> vfs::BoxFuture<'a, Option<u64>> {
                Box::pin(async move {
                    Ok(self.packs.borrow().get(pack_id).map(|b| b.len() as u64))
                })
            }
            fn list_packs(&self) -> vfs::BoxFuture<'_, Vec<PackId>> {
                Box::pin(async move { Ok(self.packs.borrow().keys().cloned().collect()) })
            }
            fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> vfs::BoxFuture<'a, ()> {
                Box::pin(async move {
                    self.packs.borrow_mut().remove(pack_id);
                    Ok(())
                })
            }
        }

        vfs::now_or_never(async {
            let now = Timespec { sec: 100, nsec: 0 };
            let lineage = cowtree::LineageId([0x4c; 16]);
            let dek = cowtree::VolumeDek::generate().unwrap();
            let mut kr = cowtree::LineageKeyring::new();
            kr.insert(lineage, 1, dek.clone()).unwrap();
            let crypto =
                VolumeCryptoContext::encrypted_rw(lineage, 1, std::sync::Arc::new(kr)).unwrap();
            let pctx = cowtree::PackEncryptionCtx::new(lineage, 1, dek.clone()).unwrap();

            let hs = MemoryHeadStore::new();
            let ps = ScopedTrailerPackStore {
                packs: RefCell::new(HashMap::new()),
                trailer_err: RefCell::new(HashMap::new()),
                allowed_ranges: RefCell::new(HashMap::new()),
            };

            let stage_two_block_root = |d1: Digest,
                                        d2: Digest,
                                        pid: PackId,
                                        raw_pack: Vec<u8>,
                                        locs: Vec<(Digest, cowtree::BlockLoc)>| {
                let hs = &hs;
                let ps = &ps;
                let crypto = &crypto;
                async move {
                    let meta = ps.write_pack(&pid, &raw_pack).await.unwrap();
                    hs.stage_objects(&[], &[meta], &locs, now).await.unwrap();
                    let dir = InodeItem {
                        file_type: FileType::Dir,
                        mode: 0o755,
                        nlink: 2,
                        uid: 0,
                        gid: 0,
                        size: 0,
                        generation: 1,
                        rdev: None,
                        symlink_target: None,
                        atime: now,
                        mtime: now,
                        ctime: now,
                        next_dir_index: 3,
                        acl_present: false,
                        default_acl_present: false,
                    };
                    let mk_file = || InodeItem {
                        file_type: FileType::File,
                        mode: 0o600,
                        nlink: 1,
                        uid: 0,
                        gid: 0,
                        size: 4096,
                        generation: 1,
                        rdev: None,
                        symlink_target: None,
                        atime: now,
                        mtime: now,
                        ctime: now,
                        next_dir_index: 1,
                        acl_present: false,
                        default_acl_present: false,
                    };
                    let mut entries = vec![
                        cowtree::LeafEntry {
                            key: TreeKey::inode_item(ROOT_INO),
                            value: dir.encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::dir_item(ROOT_INO, "a"),
                            value: DirItemValue {
                                child_ino: 2,
                                child_gen: 1,
                                file_type: FileType::File,
                                dir_index: 1,
                            }
                            .encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::dir_index(ROOT_INO, 1),
                            value: DirIndexValue {
                                child_ino: 2,
                                child_gen: 1,
                                file_type: FileType::File,
                                name: "a".into(),
                            }
                            .encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::dir_item(ROOT_INO, "b"),
                            value: DirItemValue {
                                child_ino: 3,
                                child_gen: 1,
                                file_type: FileType::File,
                                dir_index: 2,
                            }
                            .encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::dir_index(ROOT_INO, 2),
                            value: DirIndexValue {
                                child_ino: 3,
                                child_gen: 1,
                                file_type: FileType::File,
                                name: "b".into(),
                            }
                            .encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::inode_item(2),
                            value: mk_file().encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::inode_ref(2, ROOT_INO, "a"),
                            value: vec![],
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::extent_data(2, 0),
                            value: ExtentDataValue::Extent {
                                digest: d1,
                                len: 4096,
                                block_offset: 0,
                            }
                            .encode()
                            .unwrap(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::inode_item(3),
                            value: mk_file().encode(),
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::inode_ref(3, ROOT_INO, "b"),
                            value: vec![],
                        },
                        cowtree::LeafEntry {
                            key: TreeKey::extent_data(3, 0),
                            value: ExtentDataValue::Extent {
                                digest: d2,
                                len: 4096,
                                block_offset: 0,
                            }
                            .encode()
                            .unwrap(),
                        },
                    ];
                    entries.sort_by(|a, b| a.key.cmp(&b.key));
                    let leaf = Node::Leaf { entries };
                    let (ld, lb) = crypto.encode_node(&leaf).unwrap();
                    let mut subvols = std::collections::BTreeMap::new();
                    subvols.insert("@".to_string(), ld);
                    let mut levels = std::collections::BTreeMap::new();
                    levels.insert("@".to_string(), 0u8);
                    let root = RootObject {
                        format_version: COWFS_FORMAT_VERSION,
                        features: 0,
                        volume_uuid: "shared-fsck".into(),
                        subvols,
                        next_ino: 4,
                        generation: 1,
                        parent_root: None,
                        allocated_bytes: 8192,
                        inode_count: 3,
                        subvol_catalog: None,
                    };
                    let (rd, rb) = crypto.encode_root_with_levels(&root, &levels).unwrap();
                    hs.stage_objects(&[(ld, lb), (rd, rb)], &[], &[], now)
                        .await
                        .unwrap();
                    rd
                }
            };

            // 1. Valid shared encrypted pack (entries 0 & 2 owned; entry 1 foreign), trailer
            //    returns EACCES -> both ZK and authenticated fsck succeed via per-entry range reads.
            let built = cowtree::encode_encrypted_pack(
                &pctx,
                &[&vec![0x11; 4096], &vec![0x22; 4096], &vec![0x33; 4096]],
            )
            .unwrap();
            let loc0 = built.locations[0].clone();
            let loc2 = built.locations[2].clone();
            ps.trailer_err
                .borrow_mut()
                .insert(built.pack_id.clone(), Errno::EACCES);
            ps.allowed_ranges.borrow_mut().insert(
                built.pack_id.clone(),
                vec![(loc0.1.offset, loc0.1.len), (loc2.1.offset, loc2.1.len)],
            );
            let r_ok = stage_two_block_root(
                loc0.0,
                loc2.0,
                built.pack_id.clone(),
                built.bytes.clone(),
                vec![loc0.clone(), loc2.clone()],
            )
            .await;
            let zk_ok = verify_root_reachable_zk(&hs, &ps, "shared-ok", 1, r_ok)
                .await
                .unwrap();
            assert!(zk_ok.ok, "zk fsck should pass on valid shared pack: {:?}", zk_ok.errors);
            let auth_ok =
                verify_root_reachable_with_crypto(&hs, &ps, "shared-ok", 1, r_ok, Some(&crypto))
                    .await
                    .unwrap();
            assert!(
                auth_ok.ok,
                "authenticated fsck should pass on valid shared pack: {:?}",
                auth_ok.errors
            );

            // 2. Non-EACCES trailer error (EIO) still fails closed.
            ps.trailer_err
                .borrow_mut()
                .insert(built.pack_id.clone(), Errno::EIO);
            assert!(
                !verify_root_reachable_zk(&hs, &ps, "shared-eio", 1, r_ok)
                    .await
                    .unwrap()
                    .ok
            );

            // 3. EACCES on a referenced entry's own byte range fails closed.
            ps.trailer_err
                .borrow_mut()
                .insert(built.pack_id.clone(), Errno::EACCES);
            ps.allowed_ranges
                .borrow_mut()
                .insert(built.pack_id.clone(), vec![(loc0.1.offset, loc0.1.len)]);
            assert!(
                !verify_root_reachable_with_crypto(&hs, &ps, "shared-denied-entry", 1, r_ok, Some(&crypto))
                    .await
                    .unwrap()
                    .ok
            );

            // 4. Mismatched `pack_salt` across 2 entries in a shared pack fails closed in BOTH modes.
            let salt_a = [0xAAu8; PACK_ENC_SALT_BYTES as usize];
            let salt_b = [0xBBu8; PACK_ENC_SALT_BYTES as usize];
            let e_a = cowtree::seal_encrypted_pack_block(&pctx, &salt_a, 0, 0, &vec![0x44; 4096])
                .unwrap();
            let e_b = cowtree::seal_encrypted_pack_block(&pctx, &salt_b, 1, 0, &vec![0x55; 4096])
                .unwrap();
            let (pid_ms, bytes_ms, locs_ms) = build_raw_cowp_pack(
                1,
                &[
                    (&e_a.1, 0, PACK_FLAG_ENC_AES256GCM),
                    (&e_b.1, 0, PACK_FLAG_ENC_AES256GCM),
                ],
            );
            ps.trailer_err
                .borrow_mut()
                .insert(pid_ms.clone(), Errno::EACCES);
            let r_ms = stage_two_block_root(
                locs_ms[0].0,
                locs_ms[1].0,
                pid_ms,
                bytes_ms,
                locs_ms,
            )
            .await;
            let zk_ms = verify_root_reachable_zk(&hs, &ps, "shared-salt", 1, r_ms)
                .await
                .unwrap();
            assert!(!zk_ms.ok && zk_ms.errors.iter().any(|e| e.contains("pack_salt")));
            assert!(
                !verify_root_reachable_with_crypto(&hs, &ps, "shared-salt", 1, r_ms, Some(&crypto))
                    .await
                    .unwrap()
                    .ok
            );

            // 5. Duplicate `block_ordinal` across 2 distinct entries in a shared pack fails closed.
            let e_dup_a =
                cowtree::seal_encrypted_pack_block(&pctx, &salt_a, 0, 0, &vec![0x65; 4096])
                    .unwrap();
            let e_dup = cowtree::seal_encrypted_pack_block(&pctx, &salt_a, 0, 0, &vec![0x66; 4096])
                .unwrap();
            let (pid_do, bytes_do, locs_do) = build_raw_cowp_pack(
                1,
                &[
                    (&e_dup_a.1, 0, PACK_FLAG_ENC_AES256GCM),
                    (&e_dup.1, 0, PACK_FLAG_ENC_AES256GCM),
                ],
            );
            ps.trailer_err
                .borrow_mut()
                .insert(pid_do.clone(), Errno::EACCES);
            let r_do = stage_two_block_root(
                locs_do[0].0,
                locs_do[1].0,
                pid_do,
                bytes_do,
                locs_do,
            )
            .await;
            let zk_do = verify_root_reachable_zk(&hs, &ps, "shared-dup-ord", 1, r_do)
                .await
                .unwrap();
            assert!(!zk_do.ok && zk_do.errors.iter().any(|e| e.contains("block_ordinal")));

            // 6. Corrupted AES-256-GCM tag (with recomputed SHA-384) fails closed when keyed.
            let mut bad_ct = e_a.1.clone();
            *bad_ct.last_mut().unwrap() ^= 0x80;
            let e_good2 =
                cowtree::seal_encrypted_pack_block(&pctx, &salt_a, 2, 0, &vec![0x77; 4096])
                    .unwrap();
            let (pid_tag, bytes_tag, locs_tag) = build_raw_cowp_pack(
                1,
                &[
                    (&bad_ct, 0, PACK_FLAG_ENC_AES256GCM),
                    (&e_good2.1, 0, PACK_FLAG_ENC_AES256GCM),
                ],
            );
            ps.trailer_err
                .borrow_mut()
                .insert(pid_tag.clone(), Errno::EACCES);
            let r_tag = stage_two_block_root(
                locs_tag[0].0,
                locs_tag[1].0,
                pid_tag,
                bytes_tag,
                locs_tag,
            )
            .await;
            let auth_tag =
                verify_root_reachable_with_crypto(&hs, &ps, "shared-bad-tag", 1, r_tag, Some(&crypto))
                    .await
                    .unwrap();
            assert!(
                !auth_tag.ok
                    && auth_tag
                        .errors
                        .iter()
                        .any(|e| e.contains("AES-256-GCM authentication failed")),
                "expected AEAD failure in scoped shared pack: {:?}",
                auth_tag.errors
            );

            // 7. Wave E Round-4b (#7): When a COWP v2 pack has a readable Full trailer, fsck MUST
            //    authenticate entries strictly under `trailer.origin_lineage_id` (NEVER accepting
            //    ciphertext authenticated under a different same-epoch lineage in the keyring!).
            let lin_other = cowtree::LineageId([0x11; 16]); // matches `build_raw_cowp_pack`'s declared header lineage
            let dek_other = cowtree::VolumeDek::generate().unwrap();
            let mut dual_kr = cowtree::LineageKeyring::new();
            dual_kr.insert(lineage, 1, dek.clone()).unwrap();
            dual_kr.insert(lin_other, 1, dek_other).unwrap();
            let dual_crypto =
                cowtree::VolumeCryptoContext::encrypted_rw(lineage, 1, std::sync::Arc::new(dual_kr))
                    .unwrap();
            // Entries below are sealed under `lineage` (`[0x4c; 16]`, epoch 1), while
            // `build_raw_cowp_pack(1, ...)` stamps trailer `origin_lineage_id = [0x11; 16]`!
            let e_lin_a =
                cowtree::seal_encrypted_pack_block(&pctx, &salt_a, 0, 0, &vec![0x33; 4096])
                    .unwrap();
            let e_lin_b =
                cowtree::seal_encrypted_pack_block(&pctx, &salt_a, 1, 0, &vec![0x44; 4096])
                    .unwrap();
            let (pid_mismatch, bytes_mismatch, locs_mismatch) = build_raw_cowp_pack(
                1,
                &[
                    (&e_lin_a.1, 0, PACK_FLAG_ENC_AES256GCM),
                    (&e_lin_b.1, 0, PACK_FLAG_ENC_AES256GCM),
                ],
            );
            // Notice: Full trailer IS readable (NOT in `ps.trailer_err`).
            let r_mismatch = stage_two_block_root(
                locs_mismatch[0].0,
                locs_mismatch[1].0,
                pid_mismatch,
                bytes_mismatch,
                locs_mismatch,
            )
            .await;
            let auth_mismatch = verify_root_reachable_with_crypto(
                &hs,
                &ps,
                "full-trailer-wrong-lineage",
                1,
                r_mismatch,
                Some(&dual_crypto),
            )
            .await
            .unwrap();
            assert!(
                !auth_mismatch.ok
                    && auth_mismatch
                        .errors
                        .iter()
                        .any(|e| e.contains("declared trailer origin_lineage_id")),
                "expected strict trailer origin_lineage_id rejection: {:?}",
                auth_mismatch.errors
            );
            // Sanity: matching trailer `origin_lineage_id == lin` succeeds cleanly under `dual_crypto`.
            let built_ok =
                cowtree::encode_encrypted_pack(&pctx, &[&vec![0x33; 4096], &vec![0x44; 4096]])
                    .unwrap();
            let ok_locs: Vec<(Digest, cowtree::BlockLoc)> = built_ok
                .entries
                .iter()
                .map(|e| {
                    (
                        e.digest,
                        cowtree::BlockLoc {
                            pack_id: built_ok.pack_id.clone(),
                            offset: e.offset,
                            len: e.len,
                            raw_len: e.raw_len,
                            flags: e.flags,
                        },
                    )
                })
                .collect();
            let r_ok = stage_two_block_root(
                ok_locs[0].0,
                ok_locs[1].0,
                built_ok.pack_id,
                built_ok.bytes,
                ok_locs,
            )
            .await;
            let auth_ok = verify_root_reachable_with_crypto(
                &hs,
                &ps,
                "full-trailer-matching-lineage",
                1,
                r_ok,
                Some(&dual_crypto),
            )
            .await
            .unwrap();
            assert!(auth_ok.ok, "matching trailer lineage must pass: {:?}", auth_ok.errors);
        })
        .unwrap();
    }
}
