use super::oci_claims::OCI_CLAIM_MAX_BLOBS;
use super::oci_claims::OCI_CLAIM_MAX_GRAPH_EDGES;
use super::oci_claims::OCI_CLAIM_MAX_MANIFESTS;
use super::oci_claims::OCI_EMPTY_JSON_SHA256_HEX;
use super::oci_claims::OCI_SQL_PAGE_SIZE;
use super::oci_claims::consume_edge_budget;
use super::schema::OCI_CLAIM_SCHEMA;
use super::*;
use crate::db::{Db, int, text};
use abi::Errno;
use cowtree::oci_sha256_from_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Idempotently create `STORAGE` DO OCI claim pin tables using the canonical schema and arm
/// live reconciliation if any pin rows carry an older verifier version.
pub(crate) fn migrate_oci_claim_schema(db: &mut Db) {
    for sql in OCI_CLAIM_SCHEMA {
        db.run(sql, vec![]);
    }
    // Covering reverse-edge index so keyset-paged reverse walks seek by
    // `(repo, ref_kind, ref_digest, manifest_digest)` without post-filtering unrelated rows.
    if number(
        db,
        "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='registry_manifest_refs'",
        vec![],
    )
    .is_some()
    {
        db.run(
            "CREATE INDEX IF NOT EXISTS registry_manifest_refs_rev ON registry_manifest_refs(repo,ref_kind,ref_digest,manifest_digest)",
            vec![],
        );
    }
    let has_meta_row = number(db, "SELECT 1 n FROM oci_claim_meta WHERE id=1", vec![]).is_some();
    let has_legacy_empty_repo = number(
        db,
        "SELECT 1 n FROM oci_claim_pin_blobs b
         WHERE b.repo=''
           AND NOT EXISTS(
             SELECT 1 FROM oci_claim_unresolved u
             WHERE u.sysroot_id = b.sysroot_id AND u.generation = b.generation
           )
         LIMIT 1",
        vec![],
    )
    .is_some();
    let has_old_pin_version = number(
        db,
        "SELECT 1 n FROM oci_claim_pins p
         WHERE p.verifier_version < ?1
           AND NOT EXISTS(
             SELECT 1 FROM oci_claim_unresolved u
             WHERE u.sysroot_id = p.sysroot_id AND u.generation = p.generation
           )
         LIMIT 1",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some()
        || number(
            db,
            "SELECT 1 n FROM oci_claim_pin_blobs b
             WHERE b.verifier_version < ?1
               AND NOT EXISTS(
                 SELECT 1 FROM oci_claim_unresolved u
                 WHERE u.sysroot_id = b.sysroot_id AND u.generation = b.generation
               )
             LIMIT 1",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some();
    let meta_needs_upgrade = has_meta_row
        && number(
            db,
            "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND verifier_version < ?",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some();
    let already_scanning_or_pruning = number(
        db,
        "SELECT 1 n FROM oci_claim_meta
         WHERE id=1 AND (
           (backfill_pending=1 AND scan_complete=0 AND reconcile_restore=1 AND scan_target_version >= ?1)
           OR (orphan_prune_pending=1 AND verifier_version >= ?1)
         )",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some();
    if (meta_needs_upgrade || has_legacy_empty_repo || has_old_pin_version)
        && !already_scanning_or_pruning
    {
        let (next_epoch, saturated) = if !has_meta_row {
            next_oci_restore_epoch_db(db)
        } else {
            (1, false)
        };
        if saturated {
            db.run("UPDATE oci_claim_pins SET readable_by_claim=0", vec![]);
            db.run("UPDATE oci_claim_pin_blobs SET readable_by_claim=0", vec![]);
        }
        db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
        db.run(
            "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending, restore_epoch)
             VALUES(1, 1, 0, 1, '', 0, ?1, 0, ?2)
             ON CONFLICT(id) DO UPDATE SET
               backfill_pending=1,
               scan_complete=0,
               reconcile_restore=1,
               backfill_cursor='',
               scan_target_version=?1,
               orphan_prune_pending=0",
            vec![int(OCI_CLAIM_VERIFIER_VERSION), int(next_epoch)],
        );
    }
}

/// Phase 3 R8 (`R7-H2`): Compute `max(restore_epoch) + 1` (at least `1`, capped at `i64::MAX`)
/// across `oci_claim_meta`, `oci_claim_pins`, and `oci_claim_pin_blobs`. Returns
/// `(next_epoch, saturated)`; when `saturated` is `true`, callers must also clear
/// `readable_by_claim = 0` on both pin tables so no surviving row can match the clamped epoch.
pub(super) fn next_oci_restore_epoch_db(db: &Db) -> (u64, bool) {
    let max_col = |table: &str, where_clause: &str| -> u64 {
        let has_col = number(
            db,
            &format!("SELECT 1 n FROM pragma_table_info('{table}') WHERE name='restore_epoch'"),
            vec![],
        )
        .is_some();
        if !has_col {
            return 0;
        }
        number(
            db,
            &format!("SELECT COALESCE(MAX(restore_epoch), 0) n FROM {table}{where_clause}"),
            vec![],
        )
        .unwrap_or(0)
    };
    let max_seen = max_col("oci_claim_meta", " WHERE id=1")
        .max(max_col("oci_claim_pins", ""))
        .max(max_col("oci_claim_pin_blobs", ""));
    let max_i64 = i64::MAX as u64;
    if max_seen >= max_i64 {
        (max_i64, true)
    } else {
        (max_seen.saturating_add(1).max(1), false)
    }
}

/// Phase 3 R8 (`R7-H2`): Rebuild a missing `oci_claim_meta` row using `max(restore_epoch) + 1`
/// across both pin tables (at least `1`) with `reconcile_restore = 1` so surviving pins cannot
/// authorize reads before re-verification completes.
pub(crate) fn rebuild_missing_oci_claim_meta_db(db: &mut Db) {
    let (next_epoch, saturated) = next_oci_restore_epoch_db(db);
    if saturated {
        db.run("UPDATE oci_claim_pins SET readable_by_claim=0", vec![]);
        db.run("UPDATE oci_claim_pin_blobs SET readable_by_claim=0", vec![]);
    }
    db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
    db.run(
        "INSERT OR REPLACE INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending, restore_epoch)
         VALUES(1, 1, 0, 1, '', 0, ?1, 0, ?2)",
        vec![int(OCI_CLAIM_VERIFIER_VERSION), int(next_epoch)],
    );
}

pub(crate) fn current_oci_restore_epoch_db(db: &Db) -> u64 {
    number(
        db,
        "SELECT restore_epoch n FROM oci_claim_meta WHERE id=1",
        vec![],
    )
    .unwrap_or(0)
}

/// Phase 3 R7 (`R6-H1` + `R6-H3`): Query local manifest claim holders. A row is marked
/// `readable = true` ONLY when `readable_by_claim = 1`, `verifier_version >= OCI_CLAIM_VERIFIER_VERSION`,
/// AND `restore_epoch == current_oci_restore_epoch_db(db)`.
pub(crate) fn query_oci_manifest_claim_holders_db(
    db: &Db,
    repo: &str,
    digest: &str,
    is_claim_scoped: bool,
) -> Vec<ClaimPinHolder> {
    #[derive(Deserialize)]
    struct HolderRow {
        repo: String,
        sysroot_id: String,
        generation: String,
        readable: i64,
    }
    let cur_epoch = current_oci_restore_epoch_db(db);
    let rows = if is_claim_scoped {
        db.rows::<HolderRow>(
            "SELECT DISTINCT repo, sysroot_id, generation, 1 AS readable
             FROM oci_claim_pins
             WHERE repo=?1 AND digest=?2
               AND readable_by_claim=1
               AND verifier_version >= ?3
               AND restore_epoch = ?4",
            vec![
                text(repo),
                text(digest),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(cur_epoch),
            ],
        )
    } else {
        db.rows::<HolderRow>(
            "SELECT repo, sysroot_id, generation,
                    MAX(CASE WHEN readable_by_claim=1 AND verifier_version >= ?3 AND restore_epoch = ?4 THEN 1 ELSE 0 END) AS readable
             FROM oci_claim_pins
             WHERE repo=?1 AND digest=?2
             GROUP BY repo, sysroot_id, generation",
            vec![
                text(repo),
                text(digest),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(cur_epoch),
            ],
        )
    };
    rows.into_iter()
        .map(|r| ClaimPinHolder {
            repo: r.repo,
            sysroot_id: r.sysroot_id,
            generation: r.generation,
            readable: r.readable != 0,
        })
        .collect()
}

/// Phase 3 R7 (`R6-H1` + `R6-H3`): Query local blob claim holders, distinguishing verified
/// readable holders (`readable = true`) from GC retention-only / pre-verification holders
/// (`readable = false`).
pub(crate) fn query_oci_blob_claim_holders_db(
    db: &Db,
    repo: &str,
    digest: &str,
    is_claim_scoped: bool,
) -> Vec<ClaimPinHolder> {
    #[derive(Deserialize)]
    struct HolderRow {
        repo: String,
        sysroot_id: String,
        generation: String,
        readable: i64,
    }
    let cur_epoch = current_oci_restore_epoch_db(db);
    let rows = if is_claim_scoped {
        db.rows::<HolderRow>(
            "SELECT DISTINCT repo, sysroot_id, generation, 1 AS readable
             FROM oci_claim_pin_blobs
             WHERE repo=?1 AND digest=?2
               AND readable_by_claim=1
               AND verifier_version >= ?3
               AND restore_epoch = ?4",
            vec![
                text(repo),
                text(digest),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(cur_epoch),
            ],
        )
    } else {
        db.rows::<HolderRow>(
            "SELECT repo, sysroot_id, generation,
                    MAX(CASE WHEN readable_by_claim=1 AND verifier_version >= ?3 AND restore_epoch = ?4 THEN 1 ELSE 0 END) AS readable
             FROM oci_claim_pin_blobs
             WHERE repo=?1 AND digest=?2
             GROUP BY repo, sysroot_id, generation",
            vec![
                text(repo),
                text(digest),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(cur_epoch),
            ],
        )
    };
    rows.into_iter()
        .map(|r| ClaimPinHolder {
            repo: r.repo,
            sysroot_id: r.sysroot_id,
            generation: r.generation,
            readable: r.readable != 0,
        })
        .collect()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn oci_claim_backfill_pending(db: &Db) -> bool {
    number(
        db,
        "SELECT backfill_pending n FROM oci_claim_meta WHERE id=1",
        vec![],
    ) == Some(1)
}

pub(crate) fn oci_claim_has_pending_outbox(db: &Db) -> bool {
    number(db, "SELECT 1 n FROM oci_claim_ack_outbox LIMIT 1", vec![]).is_some()
}

pub(crate) fn oci_claim_needs_verifier_upgrade(db: &Db) -> bool {
    if oci_claim_orphan_prune_pending(db)
        && number(
            db,
            "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND verifier_version >= ?",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some()
    {
        return false;
    }
    number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND verifier_version < ?",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some()
        || number(
            db,
            "SELECT 1 n FROM oci_claim_pins p
             WHERE p.verifier_version < ?1
               AND NOT EXISTS(
                 SELECT 1 FROM oci_claim_unresolved u
                 WHERE u.sysroot_id = p.sysroot_id AND u.generation = p.generation
               )
             LIMIT 1",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some()
        || number(
            db,
            "SELECT 1 n FROM oci_claim_pin_blobs b
             WHERE b.verifier_version < ?1
               AND NOT EXISTS(
                 SELECT 1 FROM oci_claim_unresolved u
                 WHERE u.sysroot_id = b.sysroot_id AND u.generation = b.generation
               )
             LIMIT 1",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some()
}

pub(crate) fn oci_claim_orphan_prune_pending(db: &Db) -> bool {
    number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND orphan_prune_pending=1",
        vec![],
    )
    .is_some()
}

pub(crate) fn oci_claim_backfill_needs_scan(db: &Db) -> bool {
    number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND backfill_pending=1 AND scan_complete=0",
        vec![],
    )
    .is_some()
}

pub(crate) fn oci_claim_has_pending_work(db: &Db) -> bool {
    oci_claim_backfill_needs_scan(db)
        || oci_claim_has_pending_outbox(db)
        || oci_claim_needs_verifier_upgrade(db)
        || oci_claim_orphan_prune_pending(db)
}

/// True when local `oci_claim_pins` / `oci_claim_pin_blobs` cannot yet be treated as a complete
/// inventory of the tenant's `ready` digest-only OCI claims under the current verifier version.
pub(crate) fn oci_claim_migration_incomplete_db(db: &Db) -> bool {
    oci_claim_backfill_needs_scan(db) || oci_claim_needs_verifier_upgrade(db)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct OciClaimAckOutboxRow {
    pub sysroot_id: String,
    pub generation: String,
    pub outcome: String,
    pub error_text: String,
    pub verified_signer_ids_json: String,
    pub updated_at: u64,
}

/// Phase 3 R6 (R5-H2): Idempotently persist an AUTHORITY notification (`pinned` or `unresolved`)
/// inside the SAME SQLite transaction as pin/quarantine/cursor updates so crashes before HTTP
/// delivery can never leave STORAGE completed while AUTHORITY holds stale `oci_pin_verified`.
pub(crate) fn enqueue_oci_claim_ack_outbox_db(
    db: &mut Db,
    sysroot_id: &str,
    generation: &str,
    outcome: &str,
    error_text: &str,
    verified_signer_ids_json: &str,
    now: u64,
) {
    db.run(
        "INSERT INTO oci_claim_ack_outbox(sysroot_id, generation, outcome, error_text, verified_signer_ids_json, updated_at)
         VALUES(?,?,?,?,?,?)
         ON CONFLICT(sysroot_id, generation) DO UPDATE SET
           outcome=excluded.outcome,
           error_text=excluded.error_text,
           verified_signer_ids_json=excluded.verified_signer_ids_json,
           updated_at=excluded.updated_at",
        vec![
            text(sysroot_id),
            text(generation),
            text(outcome),
            text(error_text),
            text(verified_signer_ids_json),
            int(now),
        ],
    );
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, 1, 0, 0, '', 0, 0, 0)
         ON CONFLICT(id) DO UPDATE SET backfill_pending=1",
        vec![],
    );
}

pub(crate) fn list_oci_claim_ack_outbox_batch_db(
    db: &Db,
    limit: usize,
) -> Vec<OciClaimAckOutboxRow> {
    let cap = limit.clamp(1, 128);
    db.rows::<OciClaimAckOutboxRow>(
        "SELECT sysroot_id, generation, outcome, error_text, verified_signer_ids_json, updated_at
         FROM oci_claim_ack_outbox
         ORDER BY sysroot_id ASC, generation ASC LIMIT ?",
        vec![int(cap)],
    )
}

/// Delete only outbox entries whose exact snapshot was acknowledged by AUTHORITY `200`, and clear
/// `backfill_pending` ONLY when `scan_complete = 1`, zero unresolved rows remain, and zero outbox
/// rows remain.
pub(crate) fn ack_oci_claim_outbox_batch_db(db: &mut Db, acked: &[OciClaimAckOutboxRow]) {
    for row in acked {
        db.run(
            "DELETE FROM oci_claim_ack_outbox
             WHERE sysroot_id=? AND generation=? AND outcome=? AND error_text=?
               AND verified_signer_ids_json=? AND updated_at=?",
            vec![
                text(&row.sysroot_id),
                text(&row.generation),
                text(&row.outcome),
                text(&row.error_text),
                text(&row.verified_signer_ids_json),
                int(row.updated_at),
            ],
        );
    }
    maybe_clear_oci_backfill_pending_db(db);
}

pub(super) fn maybe_clear_oci_backfill_pending_db(db: &mut Db) {
    let scan_done = number(
        db,
        "SELECT 1 n FROM oci_claim_meta
         WHERE id=1 AND scan_complete=1 AND orphan_prune_pending=0 AND verifier_version >= ?",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some();
    if scan_done
        && number(db, "SELECT 1 n FROM oci_claim_unresolved LIMIT 1", vec![]).is_none()
        && number(db, "SELECT 1 n FROM oci_claim_ack_outbox LIMIT 1", vec![]).is_none()
    {
        db.run(
            "UPDATE oci_claim_meta SET backfill_pending=0 WHERE id=1",
            vec![],
        );
    }
}

pub(crate) fn record_oci_reconcile_seen_db(db: &mut Db, sysroot_id: &str, generation: &str) {
    db.run(
        "INSERT OR IGNORE INTO oci_claim_reconcile_seen(sysroot_id, generation) VALUES(?,?)",
        vec![text(sysroot_id), text(generation)],
    );
}

/// Phase 3 R6 (R5-M1): List local `(sysroot_id, generation)` holders present in `oci_claim_pins`
/// or `oci_claim_unresolved` that were NOT seen during the completed full restore/upgrade scan.
pub(crate) fn list_unseen_local_oci_claim_generations_db(
    db: &Db,
    limit: usize,
) -> Vec<(String, String)> {
    #[derive(Deserialize)]
    struct PairRow {
        sysroot_id: String,
        generation: String,
    }
    let cap = limit.clamp(1, 256);
    db.rows::<PairRow>(
        "SELECT DISTINCT u.sysroot_id, u.generation FROM (
           SELECT sysroot_id, generation FROM oci_claim_pins
           UNION
           SELECT sysroot_id, generation FROM oci_claim_pin_blobs
           UNION
           SELECT sysroot_id, generation FROM oci_claim_unresolved
         ) u
         WHERE NOT EXISTS(
           SELECT 1 FROM oci_claim_reconcile_seen s
           WHERE s.sysroot_id = u.sysroot_id AND s.generation = u.generation
         )
         ORDER BY u.sysroot_id ASC, u.generation ASC LIMIT ?",
        vec![int(cap)],
    )
    .into_iter()
    .map(|r| (r.sysroot_id, r.generation))
    .collect()
}

/// Phase 3 R6 (R5-M1): Release surplus local pin generations confirmed absent by AUTHORITY, mark
/// non-orphan candidates as seen so paging terminates cleanly, and clear `orphan_prune_pending`
/// when no unseen local generations remain.
pub(crate) fn apply_confirmed_orphan_prune_db(
    db: &mut Db,
    candidates: &[(String, String)],
    confirmed_orphans: &[(String, String)],
) -> usize {
    let orphan_set: HashSet<(&str, &str)> = confirmed_orphans
        .iter()
        .map(|(s, g)| (s.as_str(), g.as_str()))
        .collect();
    let mut removed = 0usize;
    for (sr_id, gen_id) in candidates {
        if orphan_set.contains(&(sr_id.as_str(), gen_id.as_str())) {
            if unpin_oci_claim_db(db, sr_id, gen_id) {
                removed += 1;
            }
        } else {
            record_oci_reconcile_seen_db(db, sr_id, gen_id);
        }
    }
    if list_unseen_local_oci_claim_generations_db(db, 1).is_empty() {
        db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
        db.run(
            "UPDATE oci_claim_meta SET orphan_prune_pending=0 WHERE id=1",
            vec![],
        );
        maybe_clear_oci_backfill_pending_db(db);
    }
    removed
}

pub(super) fn oci_claim_backfill_state(db: &Db) -> (bool, String) {
    #[derive(Deserialize)]
    struct MetaRow {
        reconcile_restore: i64,
        backfill_cursor: String,
    }
    match db
        .rows::<MetaRow>(
            "SELECT reconcile_restore, backfill_cursor FROM oci_claim_meta WHERE id=1",
            vec![],
        )
        .pop()
    {
        Some(r) => (r.reconcile_restore != 0, r.backfill_cursor),
        None => (false, String::new()),
    }
}

pub(crate) fn record_oci_claim_unresolved_db(
    db: &mut Db,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    digest: &str,
    reason: &str,
    now: u64,
) {
    db.run(
        "INSERT OR REPLACE INTO oci_claim_unresolved(sysroot_id, generation, repo, digest, reason, updated_at) VALUES(?,?,?,?,?,?)",
        vec![
            text(sysroot_id),
            text(generation),
            text(repo),
            text(digest),
            text(reason),
            int(now),
        ],
    );
    // Preserve GC retention on any previously pinned rows for this generation while immediately
    // revoking claim-scoped readability until re-verification passes (R5-H1 + R5-H4).
    db.run(
        "UPDATE oci_claim_pins SET readable_by_claim=0 WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    db.run(
        "UPDATE oci_claim_pin_blobs SET readable_by_claim=0 WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, 1, 0, 0, '', 0, 0, 0)
         ON CONFLICT(id) DO UPDATE SET backfill_pending=1",
        vec![],
    );
}

pub(super) fn save_oci_backfill_cursor_db(db: &mut Db, cursor: &str, reconcile_restore: bool) {
    let target_ver = if reconcile_restore {
        OCI_CLAIM_VERIFIER_VERSION
    } else {
        0
    };
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, 1, 0, ?1, ?2, 0, ?3, 0)
         ON CONFLICT(id) DO UPDATE SET
           backfill_pending=1,
           scan_complete=0,
           reconcile_restore=excluded.reconcile_restore,
           backfill_cursor=excluded.backfill_cursor,
           scan_target_version=CASE WHEN excluded.reconcile_restore=1 THEN excluded.scan_target_version ELSE oci_claim_meta.scan_target_version END",
        vec![int(u8::from(reconcile_restore)), text(cursor), int(target_ver)],
    );
}

/// Phase 3 R5/R6 (R4-H3 + R5-H1 + R5-H2 + R5-M1): Mark the active backfill scan complete.
/// Stamps `verifier_version = OCI_CLAIM_VERIFIER_VERSION` once a full `reconcile_restore` scan
/// has visited every `ready` generation, arms `orphan_prune_pending` if surplus restored local
/// pin generations exist, and clears `backfill_pending` ONLY when zero unresolved claims, zero
/// pending outbox acks, and zero pending orphan prunes remain.
pub(crate) fn finish_oci_backfill_scan_db(db: &mut Db) {
    let was_full_reconcile = number(
        db,
        "SELECT reconcile_restore n FROM oci_claim_meta WHERE id=1",
        vec![],
    ) == Some(1);
    let cur_ver = number(
        db,
        "SELECT verifier_version n FROM oci_claim_meta WHERE id=1",
        vec![],
    )
    .unwrap_or(0);
    let new_ver = if was_full_reconcile {
        OCI_CLAIM_VERIFIER_VERSION
    } else {
        cur_ver
    };
    let prune_pending =
        was_full_reconcile && !list_unseen_local_oci_claim_generations_db(db, 1).is_empty();
    if was_full_reconcile && !prune_pending {
        db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
    }
    let has_unresolved =
        number(db, "SELECT 1 n FROM oci_claim_unresolved LIMIT 1", vec![]).is_some();
    let has_outbox = oci_claim_has_pending_outbox(db);
    let keep_pending =
        has_unresolved || has_outbox || prune_pending || new_ver < OCI_CLAIM_VERIFIER_VERSION;
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, ?1, 1, 0, '', ?2, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
           backfill_pending=excluded.backfill_pending,
           scan_complete=1,
           reconcile_restore=0,
           backfill_cursor='',
           verifier_version=excluded.verifier_version,
           scan_target_version=excluded.scan_target_version,
           orphan_prune_pending=excluded.orphan_prune_pending",
        vec![
            int(u8::from(keep_pending)),
            int(new_ver),
            int(u8::from(prune_pending)),
        ],
    );
}

pub(crate) fn mark_oci_restore_reconcile_pending_db(db: &mut Db) {
    if number(
        db,
        "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_meta'",
        vec![],
    )
    .is_some()
    {
        if number(
            db,
            "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_reconcile_seen'",
            vec![],
        )
        .is_some()
        {
            db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
        }
        // Discard any pre-restore outbox notifications so an obsolete pre-restore `pinned` row
        // cannot be delivered to AUTHORITY before the full `reconcile_restore = 1` scan re-checks
        // every `ready` generation against the restored checkpoint (`R5-H1` + `R5-H2`).
        if number(
            db,
            "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_ack_outbox'",
            vec![],
        )
        .is_some()
        {
            db.run("DELETE FROM oci_claim_ack_outbox", vec![]);
        }
        // Bump `restore_epoch` (`R6-H1` + `R7-H2`) above both `oci_claim_meta` and every row in
        // `oci_claim_pins` / `oci_claim_pin_blobs` so ALL pre-restore pins become retention-only
        // (`readable = false`) in O(1) until re-verified by the new full reconciliation scan!
        let (next_epoch, saturated) = next_oci_restore_epoch_db(db);
        if saturated {
            db.run("UPDATE oci_claim_pins SET readable_by_claim=0", vec![]);
            db.run("UPDATE oci_claim_pin_blobs SET readable_by_claim=0", vec![]);
        }
        db.run(
            "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending, restore_epoch)
             VALUES(1, 1, 0, 1, '', 0, ?1, 0, ?2)
             ON CONFLICT(id) DO UPDATE SET
               backfill_pending=1,
               scan_complete=0,
               reconcile_restore=1,
               backfill_cursor='',
               verifier_version=0,
               scan_target_version=?1,
               orphan_prune_pending=0,
               restore_epoch=?2",
            vec![int(OCI_CLAIM_VERIFIER_VERSION), int(next_epoch)],
        );
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn has_local_oci_claim_pin_db(
    db: &Db,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    root_digest: &str,
) -> bool {
    let cur_epoch = current_oci_restore_epoch_db(db);
    let has_root = number(
        db,
        "SELECT 1 n FROM oci_claim_pins
         WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?
           AND verifier_version >= ? AND readable_by_claim=1 AND restore_epoch=?
         LIMIT 1",
        vec![
            text(sysroot_id),
            text(generation),
            text(repo),
            text(root_digest),
            int(OCI_CLAIM_VERIFIER_VERSION),
            int(cur_epoch),
        ],
    )
    .is_some();
    if !has_root {
        return false;
    }
    number(
        db,
        "SELECT 1 n FROM oci_claim_pins WHERE sysroot_id=? AND generation=? AND (verifier_version < ? OR restore_epoch != ?) LIMIT 1",
        vec![
            text(sysroot_id),
            text(generation),
            int(OCI_CLAIM_VERIFIER_VERSION),
            int(cur_epoch),
        ],
    )
    .is_none()
        && number(
            db,
            "SELECT 1 n FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=? AND (repo='' OR verifier_version < ? OR restore_epoch != ?) LIMIT 1",
            vec![
                text(sysroot_id),
                text(generation),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(cur_epoch),
            ],
        )
        .is_none()
}

/// Separated OCI claim graph (`#134` R5-H4 + R5-H9):
/// - `snapshot_manifests` / `snapshot_blobs`: strictly reachable via outgoing `registry_manifest_refs`
///   edges from `root_digest` (`readable_by_claim = 1`).
/// - `referrer_manifests` / `referrer_blobs`: inbound `application/vnd.os.signature.v4+json`
///   referrers and their outgoing objects (`readable_by_claim = 0` for GC retention unless
///   individually promoted after cryptographic dual-signature verification against release trust!).
#[derive(Debug)]
pub(crate) struct OciManifestGraph {
    pub snapshot_manifests: Vec<String>,
    pub snapshot_blobs: Vec<String>,
    pub referrer_manifests: Vec<String>,
    pub referrer_blobs: Vec<String>,
    pub root_media_type: String,
}

/// Phase 3 R6 (R5-H4 + R5-H9): Collect exact `(repo, root_digest)` manifest DAG and inbound v4
/// signature referrers using keyset SQL `LIMIT` pagination (`OCI_SQL_PAGE_SIZE`), enforcing
/// `OCI_CLAIM_MAX_MANIFESTS` (512) and `OCI_CLAIM_MAX_BLOBS` (65,536) **on enqueue** so huge
/// fan-out fails immediately with `Errno::EINVAL` before exhausting request memory.
pub(crate) fn collect_oci_manifest_graph_split_db(
    db: &Db,
    tenant: &str,
    repo: &str,
    root_digest: &str,
) -> VResult<OciManifestGraph> {
    collect_oci_manifest_graph_split_db_with_edge_limit(
        db,
        tenant,
        repo,
        root_digest,
        OCI_CLAIM_MAX_GRAPH_EDGES,
    )
}

pub(super) fn collect_oci_manifest_graph_split_db_with_edge_limit(
    db: &Db,
    tenant: &str,
    repo: &str,
    root_digest: &str,
    max_graph_edges: usize,
) -> VResult<OciManifestGraph> {
    if !os_oci::valid_repo_name(repo) {
        return Err(Errno::EINVAL);
    }
    oci_sha256_from_hex(root_digest)?;
    let root_media_type = string(
        db,
        "SELECT media_type v FROM registry_manifests WHERE repo=? AND digest=?",
        vec![text(repo), text(root_digest)],
    )
    .ok_or(Errno::ENOENT)?;

    #[derive(Deserialize)]
    struct RefRow {
        ref_kind: String,
        ref_digest: String,
    }

    let mut seen_manifests: HashSet<String> = HashSet::new();
    let mut seen_blobs: HashSet<String> = HashSet::new();
    let mut snapshot_manifests: Vec<String> = Vec::new();
    let mut snapshot_blobs: Vec<String> = Vec::new();
    let mut referrer_manifests: Vec<String> = Vec::new();
    let mut referrer_blobs: Vec<String> = Vec::new();
    let mut snap_queue = std::collections::VecDeque::new();
    let mut ref_queue = std::collections::VecDeque::new();
    // Phase 3 R7 (`R6-H6`): Single shared inspected-edge SQL row budget across the entire call
    // (Pass 1 outgoing refs + Pass 2 inbound referrers + Pass 2 referrer outgoing refs).
    let mut edges_remaining = max_graph_edges;

    seen_manifests.insert(root_digest.to_owned());
    snap_queue.push_back(root_digest.to_owned());

    let check_manifest_live = |md: &str| -> VResult<()> {
        if number(
            db,
            "SELECT 1 n FROM registry_manifests WHERE repo=? AND digest=?",
            vec![text(repo), text(md)],
        )
        .is_none()
        {
            return Err(Errno::ENOENT);
        }
        let mkey = manifest_key(tenant, md);
        if number(
            db,
            "SELECT 1 n FROM registry_pending_deletes WHERE r2_key=? LIMIT 1",
            vec![text(&mkey)],
        )
        .is_some()
        {
            return Err(Errno::ENOENT);
        }
        Ok(())
    };

    // Pass 1: Strictly outgoing snapshot DAG (`readable_by_claim = 1`).
    while let Some(md) = snap_queue.pop_front() {
        check_manifest_live(&md)?;
        snapshot_manifests.push(md.clone());
        let mut last_kind = String::new();
        let mut last_dig = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE.min(edges_remaining.saturating_add(1));
            let refs = db.rows::<RefRow>(
                "SELECT ref_kind, ref_digest FROM registry_manifest_refs
                 WHERE repo=?1 AND manifest_digest=?2
                   AND (ref_kind > ?3 OR (ref_kind = ?3 AND ref_digest > ?4))
                 ORDER BY ref_kind ASC, ref_digest ASC LIMIT ?5",
                vec![
                    text(repo),
                    text(&md),
                    text(&last_kind),
                    text(&last_dig),
                    int(page_limit),
                ],
            );
            if refs.is_empty() {
                break;
            }
            let got = refs.len();
            if !consume_edge_budget(&mut edges_remaining, got) {
                return Err(Errno::EINVAL);
            }
            if let Some(last) = refs.last() {
                last_kind = last.ref_kind.clone();
                last_dig = last.ref_digest.clone();
            }
            for r in refs {
                oci_sha256_from_hex(&r.ref_digest)?;
                match r.ref_kind.as_str() {
                    "manifest" => {
                        if !seen_manifests.contains(&r.ref_digest) {
                            if seen_manifests.len() >= OCI_CLAIM_MAX_MANIFESTS {
                                return Err(Errno::EINVAL);
                            }
                            seen_manifests.insert(r.ref_digest.clone());
                            snap_queue.push_back(r.ref_digest);
                        }
                    }
                    "blob" => {
                        if !seen_blobs.contains(&r.ref_digest) {
                            if seen_blobs.len() >= OCI_CLAIM_MAX_BLOBS {
                                return Err(Errno::EINVAL);
                            }
                            seen_blobs.insert(r.ref_digest.clone());
                            snapshot_blobs.push(r.ref_digest);
                        }
                    }
                    _ => return Err(Errno::EINVAL),
                }
            }
            if got < page_limit {
                break;
            }
        }
    }

    // Pass 2: Inbound `application/vnd.os.signature.v4+json` referrers targeting any snapshot
    // manifest, plus their outgoing refs (GC-retained with `readable_by_claim = 0` by default).
    for sm in &snapshot_manifests {
        let mut last_ref_dig = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE.min(edges_remaining.saturating_add(1));
            let referrers = strings(
                db,
                "SELECT digest v FROM registry_manifests
                 WHERE repo=?1 AND subject_digest=?2 AND artifact_type=?3
                   AND digest > ?4
                   AND NOT EXISTS(
                     SELECT 1 FROM registry_pending_deletes pd
                     WHERE pd.r2_key = ('t/' || ?5 || '/manifests/' || registry_manifests.digest)
                   )
                 ORDER BY digest ASC LIMIT ?6",
                vec![
                    text(repo),
                    text(sm),
                    text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
                    text(&last_ref_dig),
                    text(tenant),
                    int(page_limit),
                ],
            );
            if referrers.is_empty() {
                break;
            }
            let got = referrers.len();
            if !consume_edge_budget(&mut edges_remaining, got) {
                return Err(Errno::EINVAL);
            }
            last_ref_dig = referrers.last().cloned().unwrap_or_default();
            for rdig in referrers {
                oci_sha256_from_hex(&rdig)?;
                if !seen_manifests.contains(&rdig) {
                    if seen_manifests.len() >= OCI_CLAIM_MAX_MANIFESTS {
                        return Err(Errno::EINVAL);
                    }
                    seen_manifests.insert(rdig.clone());
                    ref_queue.push_back(rdig);
                }
            }
            if got < page_limit {
                break;
            }
        }
    }

    while let Some(rmd) = ref_queue.pop_front() {
        check_manifest_live(&rmd)?;
        referrer_manifests.push(rmd.clone());
        let mut last_kind = String::new();
        let mut last_dig = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE.min(edges_remaining.saturating_add(1));
            let refs = db.rows::<RefRow>(
                "SELECT ref_kind, ref_digest FROM registry_manifest_refs
                 WHERE repo=?1 AND manifest_digest=?2
                   AND (ref_kind > ?3 OR (ref_kind = ?3 AND ref_digest > ?4))
                 ORDER BY ref_kind ASC, ref_digest ASC LIMIT ?5",
                vec![
                    text(repo),
                    text(&rmd),
                    text(&last_kind),
                    text(&last_dig),
                    int(page_limit),
                ],
            );
            if refs.is_empty() {
                break;
            }
            let got = refs.len();
            if !consume_edge_budget(&mut edges_remaining, got) {
                return Err(Errno::EINVAL);
            }
            if let Some(last) = refs.last() {
                last_kind = last.ref_kind.clone();
                last_dig = last.ref_digest.clone();
            }
            for r in refs {
                oci_sha256_from_hex(&r.ref_digest)?;
                match r.ref_kind.as_str() {
                    "manifest" => {
                        if !seen_manifests.contains(&r.ref_digest) {
                            if seen_manifests.len() >= OCI_CLAIM_MAX_MANIFESTS {
                                return Err(Errno::EINVAL);
                            }
                            seen_manifests.insert(r.ref_digest.clone());
                            ref_queue.push_back(r.ref_digest);
                        }
                    }
                    "blob" => {
                        if !seen_blobs.contains(&r.ref_digest) {
                            if seen_blobs.len() >= OCI_CLAIM_MAX_BLOBS {
                                return Err(Errno::EINVAL);
                            }
                            seen_blobs.insert(r.ref_digest.clone());
                            referrer_blobs.push(r.ref_digest);
                        }
                    }
                    _ => return Err(Errno::EINVAL),
                }
            }
            if got < page_limit {
                break;
            }
        }
    }

    for bd in snapshot_blobs.iter().chain(referrer_blobs.iter()) {
        if number(
            db,
            "SELECT 1 n FROM registry_blobs WHERE digest=? AND status='sealed' LIMIT 1",
            vec![text(bd)],
        )
        .is_none()
        {
            return Err(Errno::ENOENT);
        }
        if number(
            db,
            "SELECT 1 n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? LIMIT 1",
            vec![text(bd)],
        )
        .is_some()
        {
            return Err(Errno::ENOENT);
        }
    }
    Ok(OciManifestGraph {
        snapshot_manifests,
        snapshot_blobs,
        referrer_manifests,
        referrer_blobs,
        root_media_type,
    })
}

/// Verify exact `(repo, root_digest)` membership inside `registry_manifests`, ensure no manifest
/// or referenced blob in the DAG (including inbound OCI v4 signature referrers via
/// `subject_digest`, Phase 3 R4 H3) is missing or pending GC, and return `(manifests, blobs, mt)`.
pub(crate) fn collect_oci_manifest_graph_db(
    db: &Db,
    tenant: &str,
    repo: &str,
    root_digest: &str,
) -> VResult<(Vec<String>, Vec<String>, String)> {
    let g = collect_oci_manifest_graph_split_db(db, tenant, repo, root_digest)?;
    let mut manifests = g.snapshot_manifests;
    manifests.extend(g.referrer_manifests);
    let mut blobs = g.snapshot_blobs;
    blobs.extend(g.referrer_blobs);
    Ok((manifests, blobs, g.root_media_type))
}

/// Phase 3 R6 (R5-H1 + R5-H4): Record durable GC retention pins and claim-scoped readability flags
/// (`readable_by_claim = 1` ONLY for outgoing snapshot DAG objects and explicitly supplied
/// cryptographically verified `(referrer_digest, verified_sig_blob_hex)` pairs + empty `{}` config;
/// unverified referrers & ancillary blobs remain GC-retained with `readable_by_claim = 0`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn pin_oci_claim_with_verified_referrers_db(
    db: &mut Db,
    tenant: &str,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    root_digest: &str,
    verified_referrers: &[(String, String)],
    now: u64,
) -> VResult<()> {
    if sysroot_id.is_empty() || generation.is_empty() {
        return Err(Errno::EINVAL);
    }
    let g = collect_oci_manifest_graph_split_db(db, tenant, repo, root_digest)?;
    db.run(
        "DELETE FROM oci_claim_pins WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    db.run(
        "DELETE FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    let restore_epoch = current_oci_restore_epoch_db(db);
    for md in &g.snapshot_manifests {
        db.run(
            "INSERT OR REPLACE INTO oci_claim_pins(sysroot_id, generation, repo, digest, created_at, verifier_version, readable_by_claim, restore_epoch) VALUES(?,?,?,?,?,?,1,?)",
            vec![
                text(sysroot_id),
                text(generation),
                text(repo),
                text(md),
                int(now),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(restore_epoch),
            ],
        );
    }
    for md in &g.referrer_manifests {
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pins(sysroot_id, generation, repo, digest, created_at, verifier_version, readable_by_claim, restore_epoch) VALUES(?,?,?,?,?,?,0,?)",
            vec![
                text(sysroot_id),
                text(generation),
                text(repo),
                text(md),
                int(now),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(restore_epoch),
            ],
        );
    }
    for bd in &g.snapshot_blobs {
        db.run(
            "INSERT OR REPLACE INTO oci_claim_pin_blobs(sysroot_id, generation, repo, digest, verifier_version, readable_by_claim, restore_epoch) VALUES(?,?,?,?,?,1,?)",
            vec![
                text(sysroot_id),
                text(generation),
                text(repo),
                text(bd),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(restore_epoch),
            ],
        );
    }
    for bd in &g.referrer_blobs {
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pin_blobs(sysroot_id, generation, repo, digest, verifier_version, readable_by_claim, restore_epoch) VALUES(?,?,?,?,?,0,?)",
            vec![
                text(sysroot_id),
                text(generation),
                text(repo),
                text(bd),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(restore_epoch),
            ],
        );
    }
    if !verified_referrers.is_empty() {
        let mut promoted_any = false;
        for (ref_dig, sig_blob_hex) in verified_referrers {
            let ref_in_graph = g.referrer_manifests.iter().any(|m| m == ref_dig)
                || g.snapshot_manifests.iter().any(|m| m == ref_dig);
            let sig_in_graph = g.referrer_blobs.iter().any(|b| b == sig_blob_hex)
                || g.snapshot_blobs.iter().any(|b| b == sig_blob_hex);
            if ref_in_graph && sig_in_graph {
                db.run(
                    "UPDATE oci_claim_pins SET readable_by_claim=1 WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?",
                    vec![text(sysroot_id), text(generation), text(repo), text(ref_dig)],
                );
                db.run(
                    "UPDATE oci_claim_pin_blobs SET readable_by_claim=1 WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?",
                    vec![text(sysroot_id), text(generation), text(repo), text(sig_blob_hex)],
                );
                promoted_any = true;
            }
        }
        if promoted_any {
            // Allow reading the universal constant empty config `{}` if referenced by the referrer.
            db.run(
                "UPDATE oci_claim_pin_blobs SET readable_by_claim=1 WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?",
                vec![
                    text(sysroot_id),
                    text(generation),
                    text(repo),
                    text(OCI_EMPTY_JSON_SHA256_HEX),
                ],
            );
        }
    }
    db.run(
        "DELETE FROM oci_claim_unresolved WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    if number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND (reconcile_restore=1 OR orphan_prune_pending=1)",
        vec![],
    )
    .is_some()
    {
        record_oci_reconcile_seen_db(db, sysroot_id, generation);
    }
    maybe_clear_oci_backfill_pending_db(db);
    Ok(())
}

/// Record durable GC retention pins for a verified digest-only OCI sysroot claim in
/// `oci_claim_pins` and `oci_claim_pin_blobs` (idempotent on `(sysroot_id, generation)`).
#[cfg(test)]
pub(crate) fn pin_oci_claim_db(
    db: &mut Db,
    tenant: &str,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    root_digest: &str,
    now: u64,
) -> VResult<()> {
    pin_oci_claim_with_verified_referrers_db(
        db,
        tenant,
        sysroot_id,
        generation,
        repo,
        root_digest,
        &[],
        now,
    )
}

/// Release all GC retention pins (and any unresolved tracking row) held by `(sysroot_id, generation)`.
/// Returns `true` if any pin or unresolved row was removed.
pub(crate) fn unpin_oci_claim_db(db: &mut Db, sysroot_id: &str, generation: &str) -> bool {
    let had_manifest = number(
        db,
        "DELETE FROM oci_claim_pins WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    let had_blob = number(
        db,
        "DELETE FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    let had_unresolved = number(
        db,
        "DELETE FROM oci_claim_unresolved WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    let had_outbox = number(
        db,
        "DELETE FROM oci_claim_ack_outbox WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    db.run(
        "DELETE FROM oci_claim_reconcile_seen WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    if had_unresolved || had_outbox {
        maybe_clear_oci_backfill_pending_db(db);
    }
    had_manifest || had_blob || had_unresolved
}
