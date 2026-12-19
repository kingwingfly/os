use super::leases::fresh;
use super::leases::save;
use super::leases::snapshot;
use super::objects::mark;
use super::reset::fence_volume_generation;
use super::wraps::InheritedWrapInference;
use super::wraps::infer_inherited_active_wrap_epoch;
use super::wraps::load_persisted_active_wrap_epoch;
use super::wraps::mark_volume_wraps_initialized;
use super::wraps::resolve_active_wrap_epoch;
use super::wraps::set_active_wrap_epoch;
use super::wraps::volume_ever_initialized_wraps;
use super::*;
use crate::{
    auth,
    db::{self, Db, int, text},
};
use abi::{Errno, fs::Timespec};
use cowtree::{
    CasDigest, KEY_EPOCH_INITIAL, MAX_ANCESTOR_LINEAGES, VolumeEncryptionMeta,
    VolumeEncryptionMode, VolumeHead, VolumeId, digest_from_hex, digest_to_hex as hex,
    generate_lineage_id, lineage_id_from_hex, lineage_id_to_hex,
};
use serde::Deserialize;
use std::collections::HashSet;

pub(super) const STORAGE_SCHEMA_VERSION: u32 = 4;
pub(super) const GENERATIONS: &str = "CREATE TABLE IF NOT EXISTS volume_generations(volume TEXT NOT NULL,generation TEXT NOT NULL,retired INTEGER NOT NULL,PRIMARY KEY(volume,generation))";
pub(super) const VOLUME_ENCRYPTION_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_encryption(volume_id TEXT PRIMARY KEY,mode TEXT NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,min_write_epoch INTEGER NOT NULL,rekey_required INTEGER NOT NULL DEFAULT 0,ancestor_lineages_json TEXT NOT NULL DEFAULT '[]',wraps_initialized INTEGER NOT NULL DEFAULT 0,active_wrap_lineage TEXT,active_wrap_epoch INTEGER)";
pub(super) const VOLUME_DEK_WRAPS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_dek_wraps(volume_id TEXT NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,recipient_kid_hex TEXT NOT NULL,granter_kid_hex TEXT NOT NULL,wrap_json TEXT NOT NULL,pending_rotation_handoff INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(volume_id,origin_lineage_id,key_epoch,recipient_kid_hex))";
pub(super) const VOLUME_DEK_REQUEST_RECEIPTS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_dek_request_receipts(request_id TEXT PRIMARY KEY,volume_id TEXT NOT NULL,volume_incarnation INTEGER NOT NULL DEFAULT 0,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,recipient_kid_hex TEXT NOT NULL,granter_kid_hex TEXT NOT NULL,dek_commit_b64 TEXT NOT NULL,wrap_sha384_hex TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'installed',attempt_seq INTEGER NOT NULL DEFAULT 0,installed_at INTEGER NOT NULL)";
pub(super) const VOLUME_KEYRINGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_keyrings(volume_id TEXT NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,sealed_keyring TEXT NOT NULL,PRIMARY KEY(volume_id,origin_lineage_id,key_epoch))";
pub(super) const VOLUME_REVOKED_KIDS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_revoked_kids(volume_id TEXT NOT NULL,recipient_kid_hex TEXT NOT NULL,revoked_at INTEGER NOT NULL,had_wrap INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(volume_id,recipient_kid_hex))";
pub(super) const VOLUME_PENDING_ROTATION_HANDOFFS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_pending_rotation_handoffs(volume_id TEXT NOT NULL,old_recipient_kid_hex TEXT NOT NULL,replacement_recipient_kid_hex TEXT,flagged_at INTEGER NOT NULL,PRIMARY KEY(volume_id,old_recipient_kid_hex))";
pub(super) const VOLUME_STAGED_ROTATION_HANDOFFS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_staged_rotation_handoffs(volume_id TEXT NOT NULL,old_recipient_kid_hex TEXT NOT NULL,update_json TEXT NOT NULL,granter_dsa_pks_json TEXT NOT NULL,staged_at INTEGER NOT NULL,raw_tenant TEXT NOT NULL DEFAULT '',handoff_sha384_hex TEXT NOT NULL DEFAULT '',PRIMARY KEY(volume_id,old_recipient_kid_hex))";
pub(super) const NODE_ENCRYPTION_TABLE: &str = "CREATE TABLE IF NOT EXISTS node_encryption(digest TEXT PRIMARY KEY,encrypted INTEGER NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL)";
pub(super) const PACK_EPOCHS_TABLE: &str = "CREATE TABLE IF NOT EXISTS pack_epochs(pack_id TEXT PRIMARY KEY,key_epoch INTEGER NOT NULL,origin_lineage_id TEXT)";
pub(super) const OCI_CLAIM_PINS_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_pins(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,created_at INTEGER NOT NULL,verifier_version INTEGER NOT NULL DEFAULT 0,readable_by_claim INTEGER NOT NULL DEFAULT 0,restore_epoch INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(sysroot_id,generation,repo,digest))";
pub(super) const OCI_CLAIM_PINS_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS oci_claim_pins_manifest ON oci_claim_pins(repo,digest)";
pub(super) const OCI_CLAIM_PIN_BLOBS_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_pin_blobs(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,verifier_version INTEGER NOT NULL DEFAULT 0,readable_by_claim INTEGER NOT NULL DEFAULT 0,restore_epoch INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(sysroot_id,generation,repo,digest))";
pub(super) const OCI_CLAIM_PIN_BLOBS_REPO_INDEX: &str = "CREATE INDEX IF NOT EXISTS oci_claim_pin_blobs_repo_digest ON oci_claim_pin_blobs(repo,digest)";
pub(super) const OCI_CLAIM_PIN_BLOBS_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS oci_claim_pin_blobs_digest ON oci_claim_pin_blobs(digest)";
pub(super) const OCI_CLAIM_META_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_meta(id INTEGER PRIMARY KEY CHECK(id = 1), backfill_pending INTEGER NOT NULL DEFAULT 0, scan_complete INTEGER NOT NULL DEFAULT 0, reconcile_restore INTEGER NOT NULL DEFAULT 0, backfill_cursor TEXT NOT NULL DEFAULT '', verifier_version INTEGER NOT NULL DEFAULT 0, scan_target_version INTEGER NOT NULL DEFAULT 0, orphan_prune_pending INTEGER NOT NULL DEFAULT 0, restore_epoch INTEGER NOT NULL DEFAULT 0)";
pub(super) const OCI_CLAIM_UNRESOLVED_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_unresolved(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,reason TEXT NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(sysroot_id,generation))";
pub(super) const OCI_CLAIM_UNRESOLVED_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS oci_claim_unresolved_manifest ON oci_claim_unresolved(repo,digest)";
pub(super) const OCI_CLAIM_ACK_OUTBOX_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_ack_outbox(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,outcome TEXT NOT NULL,error_text TEXT NOT NULL DEFAULT '',verified_signer_ids_json TEXT NOT NULL DEFAULT '',updated_at INTEGER NOT NULL,PRIMARY KEY(sysroot_id,generation))";
pub(super) const OCI_CLAIM_RECONCILE_SEEN_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_reconcile_seen(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,PRIMARY KEY(sysroot_id,generation))";
pub(super) const OCI_CLAIM_SCHEMA: &[&str] = &[
    OCI_CLAIM_PINS_TABLE,
    OCI_CLAIM_PINS_INDEX,
    OCI_CLAIM_PIN_BLOBS_TABLE,
    OCI_CLAIM_PIN_BLOBS_REPO_INDEX,
    OCI_CLAIM_PIN_BLOBS_INDEX,
    OCI_CLAIM_META_TABLE,
    OCI_CLAIM_UNRESOLVED_TABLE,
    OCI_CLAIM_UNRESOLVED_INDEX,
    OCI_CLAIM_ACK_OUTBOX_TABLE,
    OCI_CLAIM_RECONCILE_SEEN_TABLE,
];
pub(super) const ENCRYPTION_SCHEMA: &[&str] = &[
    VOLUME_ENCRYPTION_TABLE,
    VOLUME_DEK_WRAPS_TABLE,
    VOLUME_DEK_REQUEST_RECEIPTS_TABLE,
    VOLUME_KEYRINGS_TABLE,
    VOLUME_REVOKED_KIDS_TABLE,
    VOLUME_PENDING_ROTATION_HANDOFFS_TABLE,
    VOLUME_STAGED_ROTATION_HANDOFFS_TABLE,
    NODE_ENCRYPTION_TABLE,
    PACK_EPOCHS_TABLE,
];
pub(crate) const SCHEMA: &[&str] = &[
    GENERATIONS,
    VOLUME_ENCRYPTION_TABLE,
    VOLUME_DEK_WRAPS_TABLE,
    VOLUME_DEK_REQUEST_RECEIPTS_TABLE,
    VOLUME_KEYRINGS_TABLE,
    VOLUME_REVOKED_KIDS_TABLE,
    VOLUME_PENDING_ROTATION_HANDOFFS_TABLE,
    VOLUME_STAGED_ROTATION_HANDOFFS_TABLE,
    NODE_ENCRYPTION_TABLE,
    PACK_EPOCHS_TABLE,
    "CREATE TABLE schema_meta(version INTEGER NOT NULL,tenant TEXT NOT NULL,store_incarnation INTEGER NOT NULL,checkpoint_seq INTEGER NOT NULL,checkpoint_nonce TEXT NOT NULL,publication_seq INTEGER NOT NULL,prev_checkpoint TEXT,pending_publish INTEGER NOT NULL DEFAULT 0,verify_restore INTEGER NOT NULL DEFAULT 0,inventory_cursor TEXT)",
    "CREATE TABLE volumes(volume TEXT PRIMARY KEY, format_version INTEGER NOT NULL, incarnation INTEGER NOT NULL, fence INTEGER NOT NULL, epoch INTEGER NOT NULL, root TEXT NOT NULL, parent_volume TEXT, ephemeral INTEGER NOT NULL, modified INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
    "CREATE TABLE writer_leases(volume TEXT PRIMARY KEY,incarnation INTEGER NOT NULL,fence INTEGER NOT NULL,owner TEXT NOT NULL,expires INTEGER NOT NULL)",
    "CREATE TABLE ro_pins(pin_id TEXT PRIMARY KEY,volume TEXT NOT NULL,owner TEXT NOT NULL,root TEXT NOT NULL,expires INTEGER NOT NULL)",
    "CREATE INDEX ro_pins_root ON ro_pins(volume,root,expires)",
    "CREATE TABLE grace_pins(volume TEXT NOT NULL,root TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(volume,root))",
    "CREATE TABLE snapshots(volume TEXT NOT NULL,name TEXT NOT NULL,root TEXT NOT NULL,epoch INTEGER NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(volume,name))",
    "CREATE INDEX snapshots_root ON snapshots(volume,root)",
    "CREATE TABLE receipts(volume TEXT NOT NULL,op_id TEXT NOT NULL,payload_hash TEXT NOT NULL,status TEXT NOT NULL,rekey_required INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(volume,op_id))",
    "CREATE TABLE nodes(digest TEXT PRIMARY KEY,kind INTEGER NOT NULL,data_b64 TEXT NOT NULL,created_at INTEGER NOT NULL)",
    "CREATE TABLE node_edges(parent TEXT NOT NULL,child TEXT NOT NULL,PRIMARY KEY(parent,child))",
    "CREATE TABLE node_blocks(parent TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(parent,digest))",
    "CREATE TABLE packs(pack_id TEXT PRIMARY KEY,size INTEGER NOT NULL,entry_count INTEGER NOT NULL,status TEXT NOT NULL,etag TEXT,created_at INTEGER NOT NULL,retain_until INTEGER NOT NULL DEFAULT 0,owner_volume TEXT)",
    "CREATE TABLE pack_entries(pack_id TEXT NOT NULL,offset INTEGER NOT NULL,end_offset INTEGER NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(pack_id,offset))",
    "CREATE TABLE blocks(digest TEXT PRIMARY KEY,pack_id TEXT NOT NULL,loc TEXT NOT NULL)",
    "CREATE INDEX blocks_pack ON blocks(pack_id)",
    "CREATE TABLE staging_pins(id TEXT PRIMARY KEY,volume TEXT NOT NULL,incarnation INTEGER NOT NULL,fence INTEGER NOT NULL,pack_id TEXT NOT NULL,expires INTEGER NOT NULL,verified INTEGER NOT NULL)",
    "CREATE INDEX staging_pack ON staging_pins(pack_id)",
    "CREATE INDEX staging_writer ON staging_pins(volume,incarnation,fence,expires)",
    "CREATE TABLE staged_pack_entries(pin TEXT NOT NULL,digest TEXT NOT NULL,offset INTEGER NOT NULL,loc TEXT NOT NULL,PRIMARY KEY(pin,digest,offset))",
    "CREATE TABLE staged_nodes(volume TEXT NOT NULL,incarnation INTEGER NOT NULL,fence INTEGER NOT NULL,digest TEXT NOT NULL,data_b64 TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(volume,incarnation,fence,digest))",
    "CREATE TABLE staged_blocks(pin TEXT NOT NULL,digest TEXT NOT NULL,offset INTEGER NOT NULL,PRIMARY KEY(pin,digest,offset))",
    "CREATE TABLE indexed_volumes(volume TEXT PRIMARY KEY)",
    "CREATE TABLE volume_roots(volume TEXT NOT NULL,root TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(volume,root))",
    "CREATE INDEX volume_roots_expiry ON volume_roots(volume,expires)",
    "CREATE TABLE volume_nodes(volume TEXT NOT NULL,digest TEXT NOT NULL,refs INTEGER NOT NULL,PRIMARY KEY(volume,digest))",
    "CREATE TABLE volume_blocks(volume TEXT NOT NULL,digest TEXT NOT NULL,refs INTEGER NOT NULL,PRIMARY KEY(volume,digest))",
    "CREATE TABLE gc_state(singleton INTEGER PRIMARY KEY, last_mark INTEGER NOT NULL)",
    "CREATE TABLE gc_pending_deletes(namespace TEXT NOT NULL DEFAULT 'cas',pack_id TEXT NOT NULL,in_flight INTEGER NOT NULL,delete_after INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(namespace,pack_id))",
    "CREATE TABLE quarantined_volumes(volume TEXT PRIMARY KEY)",
    "CREATE TABLE registry_blobs(digest TEXT PRIMARY KEY,size INTEGER NOT NULL,etag TEXT NOT NULL,status TEXT NOT NULL,created_at INTEGER NOT NULL,retain_until INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE registry_repo_blobs(repo TEXT NOT NULL,digest TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(repo,digest))",
    "CREATE INDEX registry_repo_blobs_digest ON registry_repo_blobs(digest)",
    "CREATE TABLE registry_manifests(repo TEXT NOT NULL,digest TEXT NOT NULL,media_type TEXT NOT NULL,artifact_type TEXT,subject_digest TEXT,size INTEGER NOT NULL,annotations_json TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(repo,digest))",
    "CREATE INDEX registry_manifests_subject ON registry_manifests(repo,subject_digest)",
    "CREATE TABLE registry_tags(repo TEXT NOT NULL,tag TEXT NOT NULL,digest TEXT NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(repo,tag))",
    "CREATE TABLE registry_manifest_refs(repo TEXT NOT NULL,manifest_digest TEXT NOT NULL,ref_kind TEXT NOT NULL,ref_digest TEXT NOT NULL,PRIMARY KEY(repo,manifest_digest,ref_kind,ref_digest))",
    "CREATE INDEX registry_manifest_refs_target ON registry_manifest_refs(ref_kind,ref_digest)",
    "CREATE INDEX registry_manifest_refs_rev ON registry_manifest_refs(repo,ref_kind,ref_digest,manifest_digest)",
    "CREATE TABLE catalog_forks(op TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL, revision TEXT NOT NULL)",
    "CREATE TABLE inventory_cursors(prefix TEXT PRIMARY KEY,cursor TEXT)",
    "CREATE TABLE registry_uploads(upload_id TEXT PRIMARY KEY,repo TEXT NOT NULL,owner TEXT NOT NULL,received_bytes INTEGER NOT NULL,part_count INTEGER NOT NULL,sha_state_b64 TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'open',revision INTEGER NOT NULL DEFAULT 0,digest TEXT,ordered_parts TEXT,final_chunk_offset INTEGER,final_chunk_len INTEGER,final_chunk_sha256 TEXT,created_at INTEGER NOT NULL,expires INTEGER NOT NULL)",
    "CREATE TABLE registry_upload_chunks(upload_id TEXT NOT NULL,part_idx INTEGER NOT NULL,offset INTEGER NOT NULL,len INTEGER NOT NULL,r2_key TEXT NOT NULL,PRIMARY KEY(upload_id,part_idx))",
    "CREATE TABLE registry_pending_deletes(r2_key TEXT PRIMARY KEY,in_flight INTEGER NOT NULL,delete_after INTEGER NOT NULL DEFAULT 0)",
    OCI_CLAIM_PINS_TABLE,
    OCI_CLAIM_PINS_INDEX,
    OCI_CLAIM_PIN_BLOBS_TABLE,
    OCI_CLAIM_PIN_BLOBS_REPO_INDEX,
    OCI_CLAIM_PIN_BLOBS_INDEX,
    OCI_CLAIM_META_TABLE,
    OCI_CLAIM_UNRESOLVED_TABLE,
    OCI_CLAIM_UNRESOLVED_INDEX,
    OCI_CLAIM_ACK_OUTBOX_TABLE,
    OCI_CLAIM_RECONCILE_SEEN_TABLE,
];

#[derive(Deserialize)]
pub(super) struct HeadRow {
    volume: VolumeId,
    format_version: u32,
    #[serde(deserialize_with = "db::exact_u64")]
    incarnation: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    fence: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    epoch: u64,
    root: String,
    parent_volume: Option<VolumeId>,
    ephemeral: u8,
    modified: u8,
    #[serde(deserialize_with = "db::exact_u64")]
    updated_at: u64,
}
pub(super) fn inventory_cursor(db: &Db, prefix: &str) -> Option<String> {
    string(
        db,
        "SELECT cursor v FROM inventory_cursors WHERE prefix=? AND cursor IS NOT NULL",
        vec![text(prefix)],
    )
}
pub(super) fn save_inventory_cursor(db: &mut Db, prefix: &str, cursor: Option<&str>) {
    db.run(
        "INSERT OR REPLACE INTO inventory_cursors(prefix,cursor) VALUES(?,?)",
        vec![text(prefix), cursor.into()],
    );
}

#[allow(dead_code)]
pub(super) fn apply_catalog_fork(db: &mut Db, cmd: CatalogFork) -> VResult<Option<VolumeHead>> {
    apply_catalog_fork_with_options(db, cmd, None, false, None, false)
}

#[allow(dead_code)]
pub(super) fn apply_catalog_fork_with_snapshot(
    db: &mut Db,
    cmd: CatalogFork,
    source_snapshot: Option<&str>,
) -> VResult<Option<VolumeHead>> {
    apply_catalog_fork_with_options(db, cmd, source_snapshot, false, None, false)
}

pub(super) fn apply_catalog_fork_with_options(
    db: &mut Db,
    cmd: CatalogFork,
    source_snapshot: Option<&str>,
    dst_allow_public_unencrypted: bool,
    dst_expected_public_root_sha384: Option<&str>,
    source_is_catalog_volume: bool,
) -> VResult<Option<VolumeHead>> {
    if let Some(snap) = source_snapshot
        && (snap.is_empty() || snap.len() > 255 || snap.contains('\0'))
    {
        return Err(Errno::EINVAL);
    }
    let src_gen = if source_is_catalog_volume && cmd.source_generation.is_empty() {
        None
    } else {
        Some(cmd.source_generation.as_str())
    };
    fence_volume_generation(db, &cmd.source, src_gen, false)?;
    if let Some(res) = &cmd.commit {
        fence_volume_generation(db, &res.target, Some(&res.target_generation), false)?;
        let revision = serde_json::json!(res.source_head).to_string();
        if number(
            db,
            "SELECT 1 n FROM catalog_forks WHERE op=? AND source=? AND target=? AND revision=?",
            vec![
                text(&res.op),
                text(&cmd.source.0),
                text(&res.target.0),
                text(&revision),
            ],
        )
        .is_some()
        {
            return Ok(res.source_head.clone());
        }
    }
    let has_writer = |v: &VolumeId| {
        number(
            db,
            "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
            vec![text(&v.0), int(auth::now())],
        )
        .is_some()
    };
    let current = if let Some(snap_name) = source_snapshot {
        let snap = snapshot(db, &cmd.source, snap_name)?;
        let mut h = head(db, &cmd.source)?;
        // Pin strictly to the immutable snapshot root/epoch/timestamp while leaving incarnation
        // and fence normalized so concurrent HEAD writer lease renewals do not spuriously fail
        // snapshot-clone forks with ESTALE.
        h.incarnation = 0;
        h.fence = 0;
        h.root = snap.root;
        h.epoch = snap.epoch;
        h.updated_at = snap.created_at;
        Some(h)
    } else {
        match head(db, &cmd.source) {
            Ok(h) => Some(h),
            Err(Errno::ENOENT) if has_writer(&cmd.source) => return Err(Errno::EBUSY),
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(e),
        }
    };
    let Some(res) = cmd.commit else {
        return Ok(current);
    };
    if current != res.source_head {
        return Err(Errno::ESTALE);
    }
    if has_writer(&res.target) {
        return Err(Errno::EBUSY);
    }
    let revision = serde_json::json!(res.source_head).to_string();
    let before = checkpoint(db)?;
    if let Some(h) = current.as_ref() {
        let mut fork = fresh(db, &res.target, h.root)?;
        fork.parent_volume = Some(cmd.source.clone());
        copy_volume_encryption_for_fork(
            db,
            &cmd.source,
            &res.target,
            &mut fork,
            dst_allow_public_unencrypted,
            dst_expected_public_root_sha384,
        )?;
        // Phase 3 R2 H6: Forked `PublicUnencrypted` catalog children start sealed at `epoch >= 1`
        // (never `0`) so the immutable `EROFS` guard in `Op::AttachRw` applies immediately.
        if fork
            .encryption
            .as_ref()
            .is_some_and(|m| !m.mode.is_encrypted())
        {
            fork.epoch = h.epoch.max(1);
        }
        save(db, &fork);
    } else if !matches!(head(db, &res.target), Err(Errno::ENOENT)) {
        return Err(Errno::EEXIST);
    } else if let Some(dst_meta) = load_encryption_meta(db, &res.target)?
        && dst_meta.mode.is_encrypted()
        && load_encryption_meta(db, &cmd.source)?.is_some_and(|sm| !sm.mode.is_encrypted())
    {
        return Err(Errno::EACCES);
    }
    db.run(
        "INSERT INTO catalog_forks(op,source,target,revision) VALUES(?,?,?,?)",
        vec![
            text(&res.op),
            text(&cmd.source.0),
            text(&res.target.0),
            text(&revision),
        ],
    );
    advance(db, &before)?;
    Ok(current)
}

pub(super) fn head(db: &Db, v: &VolumeId) -> VResult<VolumeHead> {
    let sql = "SELECT volume,format_version,CAST(incarnation AS TEXT) incarnation,CAST(fence AS TEXT) fence,CAST(epoch AS TEXT) epoch,root,parent_volume,ephemeral,modified,CAST(updated_at AS TEXT) updated_at FROM volumes WHERE volume=?";
    let h = db
        .rows::<HeadRow>(sql, vec![text(&v.0)])
        .pop()
        .ok_or(Errno::ENOENT)?;
    if h.format_version != cowtree::COWFS_FORMAT_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    Ok(VolumeHead {
        volume: h.volume,
        format_version: h.format_version,
        incarnation: h.incarnation,
        fence: h.fence,
        epoch: h.epoch,
        root: digest_from_hex(&h.root)?,
        parent_volume: h.parent_volume,
        ephemeral_if_unmodified: h.ephemeral != 0,
        modified: h.modified != 0,
        updated_at: Timespec {
            sec: h.updated_at,
            nsec: 0,
        },
        encryption: load_encryption_meta(db, v)?,
    })
}

/// Reconcile encryption wrap/pack ownership invariants on canonical StorageVolume SQLite tables.
pub(super) fn migrate_wave_e_columns(db: &mut Db) {
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 1 \
         WHERE wraps_initialized = 0 AND (\
             volume_id IN (SELECT DISTINCT volume_id FROM volume_dek_wraps) \
             OR volume_id IN (SELECT DISTINCT volume_id FROM volume_keyrings) \
             OR volume_id IN (SELECT DISTINCT volume_id FROM volume_dek_request_receipts) \
             OR volume_id IN (SELECT DISTINCT volume_id FROM volume_revoked_kids WHERE had_wrap != 0) \
             OR key_epoch > 1 \
             OR (rekey_required != 0 AND ancestor_lineages_json = '[]')\
         )",
        vec![],
    );
    // Reconcile authoritative `(active_wrap_lineage, active_wrap_epoch)` for volumes whose own
    // lineage has already been wrapped or carries own-lineage evidence.
    db.run(
        "UPDATE volume_encryption \
         SET active_wrap_lineage = origin_lineage_id, active_wrap_epoch = key_epoch \
         WHERE active_wrap_lineage IS NULL \
           AND mode = 'encrypted' \
           AND (\
               EXISTS(SELECT 1 FROM volume_dek_wraps w WHERE w.volume_id = volume_encryption.volume_id AND w.origin_lineage_id = volume_encryption.origin_lineage_id) \
               OR EXISTS(SELECT 1 FROM volume_keyrings k WHERE k.volume_id = volume_encryption.volume_id AND k.origin_lineage_id = volume_encryption.origin_lineage_id) \
               OR EXISTS(SELECT 1 FROM volume_dek_request_receipts r WHERE r.volume_id = volume_encryption.volume_id AND r.origin_lineage_id = volume_encryption.origin_lineage_id) \
               OR EXISTS(SELECT 1 FROM node_encryption ne WHERE ne.origin_lineage_id = volume_encryption.origin_lineage_id \
                   AND (ne.digest IN (SELECT root FROM volumes WHERE volume = volume_encryption.volume_id) \
                     OR ne.digest IN (SELECT digest FROM volume_nodes WHERE volume = volume_encryption.volume_id) \
                     OR ne.digest IN (SELECT root FROM snapshots WHERE volume = volume_encryption.volume_id))) \
               OR key_epoch > 1 \
               OR (wraps_initialized != 0 AND ancestor_lineages_json = '[]')\
           )",
        vec![],
    );
    let unpinned_forks = strings(
        db,
        "SELECT volume_id v FROM volume_encryption \
         WHERE active_wrap_lineage IS NULL \
           AND mode = 'encrypted' \
           AND ancestor_lineages_json != '[]'",
        vec![],
    );
    for vid in unpinned_forks {
        let v = VolumeId(vid);
        let Ok(Some(meta)) = load_encryption_meta(db, &v) else {
            continue;
        };
        match infer_inherited_active_wrap_epoch(db, &v, &meta) {
            InheritedWrapInference::Pinned(lin, ep) => {
                mark_volume_wraps_initialized(db, &v);
                set_active_wrap_epoch(db, &v, &lin, ep);
            }
            InheritedWrapInference::Ambiguous => {
                // Fail closed: pin to the fork's own un-wrapped `(origin_lineage_id, key_epoch)`
                // so `resolve_active_wrap_epoch` returns `None` and requires explicit recovery.
                mark_volume_wraps_initialized(db, &v);
                set_active_wrap_epoch(
                    db,
                    &v,
                    &lineage_id_to_hex(&meta.origin_lineage_id),
                    meta.key_epoch,
                );
            }
            InheritedWrapInference::None => {}
        }
    }
    db.run(VOLUME_STAGED_ROTATION_HANDOFFS_TABLE, vec![]);
    backfill_pack_owner_volumes(db);
}

/// H7: Stamp legacy/unclassified `packs.owner_volume IS NULL` rows with the sticky shared
/// sentinel `''` (NEVER promoting single-survivor `NULL` packs to exclusive ownership, because a
/// previously shared pack whose other volume already expired could otherwise expose foreign
/// unreachable entries to the sole surviving volume).
pub(super) fn backfill_pack_owner_volumes(db: &mut Db) {
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE owner_volume IS NULL AND status != 'deleting'",
        vec![],
    );
}

/// Sentinel 64-bit `min_write_epoch` stored in SQLite when a volume at `key_epoch == u32::MAX`
/// is revoked (`u64::from(u32::MAX) + 1 = 4_294_967_296`), permanently write-fencing the
/// exhausted volume without returning `ENOSPC` during tenant-wide revocations.
pub(super) const EPOCH_EXHAUSTED_MIN_WRITE: u64 = (u32::MAX as u64) + 1;

#[derive(Deserialize)]
pub(super) struct EncryptionRow {
    mode: String,
    origin_lineage_id: String,
    key_epoch: u32,
    #[serde(deserialize_with = "db::exact_u64")]
    min_write_epoch: u64,
    rekey_required: u8,
    ancestor_lineages_json: String,
}

pub(super) fn validate_encryption_meta_u64(
    meta: &VolumeEncryptionMeta,
    min_write_epoch_u64: u64,
) -> VResult<()> {
    if min_write_epoch_u64 <= u64::from(u32::MAX) {
        if u64::from(meta.min_write_epoch) != min_write_epoch_u64 {
            return Err(Errno::EINVAL);
        }
        if meta.mode == VolumeEncryptionMode::Encrypted
            && meta.rekey_required
            && min_write_epoch_u64 <= u64::from(meta.key_epoch)
        {
            return Err(Errno::EINVAL);
        }
        return meta.validate();
    }
    if min_write_epoch_u64 != EPOCH_EXHAUSTED_MIN_WRITE
        || meta.mode != VolumeEncryptionMode::Encrypted
        || meta.origin_lineage_id.is_zero()
        || meta.key_epoch != u32::MAX
        || meta.min_write_epoch != u32::MAX
        || !meta.rekey_required
        || meta.ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES
    {
        return Err(Errno::EINVAL);
    }
    let mut seen = HashSet::with_capacity(meta.ancestor_lineages.len());
    for &anc in &meta.ancestor_lineages {
        if anc.is_zero() || anc == meta.origin_lineage_id || !seen.insert(anc) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

pub(super) fn mode_to_str(mode: VolumeEncryptionMode) -> &'static str {
    match mode {
        VolumeEncryptionMode::Encrypted => "encrypted",
        VolumeEncryptionMode::PublicUnencrypted => "public_unencrypted",
    }
}

pub(super) fn mode_from_str(s: &str) -> VResult<VolumeEncryptionMode> {
    match s {
        "encrypted" => Ok(VolumeEncryptionMode::Encrypted),
        "public_unencrypted" => Ok(VolumeEncryptionMode::PublicUnencrypted),
        _ => Err(Errno::EIO),
    }
}

pub(super) fn load_encryption_meta_u64(
    db: &Db,
    v: &VolumeId,
) -> VResult<Option<(VolumeEncryptionMeta, u64)>> {
    let Some(row) = db
        .rows::<EncryptionRow>(
            "SELECT mode, origin_lineage_id, key_epoch, CAST(min_write_epoch AS TEXT) min_write_epoch, rekey_required, ancestor_lineages_json \
             FROM volume_encryption WHERE volume_id = ?",
            vec![text(&v.0)],
        )
        .pop()
    else {
        return Ok(None);
    };
    let mode = mode_from_str(&row.mode)?;
    let origin_lineage_id = lineage_id_from_hex(&row.origin_lineage_id).map_err(|_| Errno::EIO)?;
    let ancestor_hexes: Vec<String> = parse(&row.ancestor_lineages_json)?;
    if ancestor_hexes.len() > MAX_ANCESTOR_LINEAGES {
        return Err(Errno::EIO);
    }
    let mut ancestor_lineages = Vec::with_capacity(ancestor_hexes.len());
    for h in ancestor_hexes {
        ancestor_lineages.push(lineage_id_from_hex(&h).map_err(|_| Errno::EIO)?);
    }
    let wire_min_write = u32::try_from(row.min_write_epoch).unwrap_or(u32::MAX);
    let meta = VolumeEncryptionMeta {
        mode,
        origin_lineage_id,
        key_epoch: row.key_epoch,
        min_write_epoch: wire_min_write,
        rekey_required: row.rekey_required != 0,
        ancestor_lineages,
    };
    validate_encryption_meta_u64(&meta, row.min_write_epoch).map_err(|_| Errno::EIO)?;
    Ok(Some((meta, row.min_write_epoch)))
}

pub(super) fn load_encryption_meta(db: &Db, v: &VolumeId) -> VResult<Option<VolumeEncryptionMeta>> {
    Ok(load_encryption_meta_u64(db, v)?.map(|(m, _)| m))
}

pub(super) fn save_encryption_meta_u64(
    db: &mut Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
    min_write_epoch_u64: u64,
) -> VResult<()> {
    validate_encryption_meta_u64(meta, min_write_epoch_u64)?;
    let ancestor_hexes: Vec<String> = meta
        .ancestor_lineages
        .iter()
        .map(lineage_id_to_hex)
        .collect();
    db.run(
        "INSERT INTO volume_encryption(\
            volume_id, mode, origin_lineage_id, key_epoch, min_write_epoch, rekey_required, ancestor_lineages_json, wraps_initialized, active_wrap_lineage, active_wrap_epoch\
         ) VALUES(\
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, \
            COALESCE((SELECT wraps_initialized FROM volume_encryption WHERE volume_id = ?1), 0), \
            (SELECT active_wrap_lineage FROM volume_encryption WHERE volume_id = ?1), \
            (SELECT active_wrap_epoch FROM volume_encryption WHERE volume_id = ?1)\
         ) \
         ON CONFLICT(volume_id) DO UPDATE SET \
            mode = excluded.mode, \
            origin_lineage_id = excluded.origin_lineage_id, \
            key_epoch = excluded.key_epoch, \
            min_write_epoch = excluded.min_write_epoch, \
            rekey_required = excluded.rekey_required, \
            ancestor_lineages_json = excluded.ancestor_lineages_json",
        vec![
            text(&v.0),
            text(mode_to_str(meta.mode)),
            text(&lineage_id_to_hex(&meta.origin_lineage_id)),
            int(meta.key_epoch),
            int(min_write_epoch_u64),
            int(u8::from(meta.rekey_required)),
            text(&json(&ancestor_hexes)?),
        ],
    );
    Ok(())
}

pub(super) fn save_encryption_meta(
    db: &mut Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> VResult<()> {
    save_encryption_meta_u64(db, v, meta, u64::from(meta.min_write_epoch))
}

pub(super) fn ensure_volume_encryption_u64(
    db: &mut Db,
    v: &VolumeId,
) -> VResult<(VolumeEncryptionMeta, u64)> {
    if let Some(pair) = load_encryption_meta_u64(db, v)? {
        return Ok(pair);
    }
    let lineage = generate_lineage_id()?;
    let meta = VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?;
    let min_u64 = u64::from(meta.min_write_epoch);
    save_encryption_meta_u64(db, v, &meta, min_u64)?;
    Ok((meta, min_u64))
}

/// Default every private tenant/user volume strictly to `VolumeEncryptionMode::Encrypted`
/// (`key_epoch = 1`, `min_write_epoch = 1`, fresh CSPRNG `origin_lineage_id`) when no explicit
/// `volume_encryption` row has been initialized yet.
pub(super) fn ensure_volume_encryption(db: &mut Db, v: &VolumeId) -> VResult<VolumeEncryptionMeta> {
    Ok(ensure_volume_encryption_u64(db, v)?.0)
}

pub(super) fn head_with_encryption(db: &mut Db, v: &VolumeId) -> VResult<VolumeHead> {
    let mut h = head(db, v)?;
    if h.encryption.is_none() {
        h.encryption = Some(ensure_volume_encryption(db, v)?);
    }
    Ok(h)
}

/// Cheap O(1) `Op::Fork` / `ForkOnBusy` / catalog-fork lineage preservation & key isolation.
///
/// Security invariants:
/// 1. NEVER overwrites an already-initialized `Encrypted` destination row with `PublicUnencrypted`
///    (or uninitialized plaintext), returning `Errno::EACCES`.
/// 2. When `src` is `PublicUnencrypted`, requires `dst_allow_public_unencrypted` (`Errno::EACCES`)
///    so non-catalog private destinations cannot silently inherit plaintext mode.
/// 3. When `src` is `Encrypted`, mints a fresh CSPRNG `origin_lineage_id` for the child, preserves
///    `src.origin_lineage_id` (plus `src.ancestor_lineages`, up to `MAX_ANCESTOR_LINEAGES`) in
///    `child.ancestor_lineages`, copies non-revoked historical wraps + `sealed_keyring` +
///    `volume_revoked_kids` + pending rotation handoffs (so inherited reads work immediately),
///    AND sets `rekey_required = true`, `min_write_epoch = key_epoch + 1` so the first post-fork
///    write on the child MUST rotate to a fresh write DEK wrapped strictly to the child volume's
///    own authorized `members-keys` set (preventing parent-only recipients from decrypting child
///    post-fork writes).
pub(super) fn copy_volume_encryption_for_fork(
    db: &mut Db,
    src: &VolumeId,
    dst: &VolumeId,
    dst_head: &mut VolumeHead,
    dst_allow_public_unencrypted: bool,
    dst_expected_public_root_sha384: Option<&str>,
) -> VResult<()> {
    let src_meta = load_encryption_meta(db, src)?;
    if let Some(dst_meta) = load_encryption_meta(db, dst)?
        && dst_meta.mode.is_encrypted()
        && src_meta.as_ref().is_none_or(|sm| !sm.mode.is_encrypted())
    {
        return Err(Errno::EACCES);
    }
    let Some(meta) = src_meta else {
        return Ok(());
    };
    let child_meta = match meta.mode {
        VolumeEncryptionMode::PublicUnencrypted => {
            if !dst_allow_public_unencrypted {
                return Err(Errno::EACCES);
            }
            // Phase 3 R7 (`R6-H5`): Require every `PublicUnencrypted` fork seal to match the
            // dual-signed `expected_public_root_sha384` carried in the verified grant/request.
            let Some(exp_hex) = dst_expected_public_root_sha384 else {
                return Err(Errno::EACCES);
            };
            let expected = digest_from_hex(exp_hex).map_err(|_| Errno::EACCES)?;
            if dst_head.root != expected {
                return Err(Errno::EACCES);
            }
            // Phase 3 R2 H6: Initialize every `PublicUnencrypted` forked child at `epoch >= 1`
            // so `Op::AttachRw` immediately enforces `EROFS` across all fork paths.
            if dst_head.epoch < 1 {
                dst_head.epoch = 1;
            }
            meta.clone()
        }
        VolumeEncryptionMode::Encrypted => {
            let mut ancestor_lineages = Vec::with_capacity(meta.ancestor_lineages.len() + 1);
            ancestor_lineages.push(meta.origin_lineage_id);
            for &anc in &meta.ancestor_lineages {
                if !ancestor_lineages.contains(&anc) {
                    ancestor_lineages.push(anc);
                }
            }
            if ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES {
                return Err(Errno::ENOSPC);
            }
            let mut child_lineage = generate_lineage_id()?;
            while child_lineage == meta.origin_lineage_id
                || ancestor_lineages.contains(&child_lineage)
            {
                child_lineage = generate_lineage_id()?;
            }
            VolumeEncryptionMeta {
                mode: VolumeEncryptionMode::Encrypted,
                origin_lineage_id: child_lineage,
                key_epoch: KEY_EPOCH_INITIAL,
                min_write_epoch: KEY_EPOCH_INITIAL + 1,
                rekey_required: true,
                ancestor_lineages,
            }
        }
    };
    let src_initialized = volume_ever_initialized_wraps(db, src);
    let src_active_epoch = if meta.mode.is_encrypted() {
        load_persisted_active_wrap_epoch(db, src)
            .or_else(|| resolve_active_wrap_epoch(db, src, &meta))
            .or_else(|| {
                src_initialized
                    .then(|| (lineage_id_to_hex(&meta.origin_lineage_id), meta.key_epoch))
            })
    } else {
        None
    };
    save_encryption_meta(db, dst, &child_meta)?;
    if child_meta.mode.is_encrypted() {
        if src_initialized {
            mark_volume_wraps_initialized(db, dst);
        }
        if let Some((ref lin, ep)) = src_active_epoch {
            set_active_wrap_epoch(db, dst, lin, ep);
        }
        db.run(
            "INSERT OR REPLACE INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at, had_wrap) \
             SELECT ?1, recipient_kid_hex, revoked_at, had_wrap FROM volume_revoked_kids WHERE volume_id = ?2",
            vec![text(&dst.0), text(&src.0)],
        );
        db.run(
            "INSERT OR REPLACE INTO volume_pending_rotation_handoffs(volume_id, old_recipient_kid_hex, replacement_recipient_kid_hex, flagged_at) \
             SELECT ?1, h.old_recipient_kid_hex, h.replacement_recipient_kid_hex, h.flagged_at \
             FROM volume_pending_rotation_handoffs h \
             WHERE h.volume_id = ?2 \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = h.old_recipient_kid_hex)",
            vec![text(&dst.0), text(&src.0)],
        );
        db.run(
            "INSERT OR REPLACE INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
             SELECT ?1, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff \
             FROM volume_dek_wraps w \
             WHERE w.volume_id = ?2 \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex)",
            vec![text(&dst.0), text(&src.0)],
        );
        db.run(
            "INSERT OR REPLACE INTO volume_keyrings(volume_id, origin_lineage_id, key_epoch, sealed_keyring) \
             SELECT ?1, origin_lineage_id, key_epoch, sealed_keyring FROM volume_keyrings WHERE volume_id = ?2",
            vec![text(&dst.0), text(&src.0)],
        );
    }
    dst_head.encryption = Some(child_meta);
    if dst_head.root != CasDigest::ZERO
        && number(
            db,
            "SELECT 1 n FROM packs WHERE owner_volume = ? OR owner_volume IS NULL LIMIT 1",
            vec![text(&src.0)],
        )
        .is_some()
        && let Ok(marks) = mark(db, vec![hex(&dst_head.root)])
    {
        for pid in marks.packs {
            db.run(
                "UPDATE packs SET owner_volume = '' WHERE pack_id = ? AND (owner_volume IS NULL OR owner_volume != '')",
                vec![text(&pid)],
            );
        }
    }
    Ok(())
}
