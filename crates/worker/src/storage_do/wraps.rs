use super::leases::validate_volume;
use super::rotation::own_lineage_wrap_count;
use super::rotation::wrap_count;
use super::schema::VOLUME_DEK_REQUEST_RECEIPTS_TABLE;
use super::schema::load_encryption_meta_u64;
use super::*;
use crate::{
    auth,
    db::{self, Db, int, text},
};
use abi::{
    Errno,
    remote_volume::{self as w},
};
use cowtree::{
    KEY_EPOCH_INITIAL, VolumeEncryptionMeta, VolumeId, lineage_id_from_hex, lineage_id_to_hex,
};
use serde::Deserialize;

pub(super) fn is_kid_revoked(db: &Db, v: &VolumeId, recipient_kid_hex: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_revoked_kids WHERE volume_id = ? AND recipient_kid_hex = ?",
        vec![text(&v.0), text(recipient_kid_hex)],
    )
    .is_some()
}

pub(super) fn is_kid_pending_rotation(db: &Db, v: &VolumeId, recipient_kid_hex: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
        vec![text(&v.0), text(recipient_kid_hex)],
    )
    .is_some()
}

pub(super) fn is_authorized_pending_rotation_handoff(
    db: &Db,
    g: &Grant,
    v: &VolumeId,
    recipient_kid_hex: &str,
) -> bool {
    #[derive(Deserialize)]
    struct HandoffRow {
        replacement_recipient_kid_hex: Option<String>,
    }
    let Some(row) = db
        .rows::<HandoffRow>(
            "SELECT replacement_recipient_kid_hex FROM volume_pending_rotation_handoffs \
             WHERE volume_id = ? AND old_recipient_kid_hex = ?",
            vec![text(&v.0), text(recipient_kid_hex)],
        )
        .pop()
    else {
        return false;
    };
    if let Some(repl) = row.replacement_recipient_kid_hex.as_deref()
        && g.has_caller_kem_kid(repl)
    {
        return true;
    }
    !g.tenant.starts_with("org-") && (g.can_read || g.can_write)
}

pub(super) fn record_revoked_kid(db: &mut Db, v: &VolumeId, kid: &str, ts: u64, had_wrap: bool) {
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at, had_wrap) \
         VALUES(?1, ?2, ?3, ?4) \
         ON CONFLICT(volume_id, recipient_kid_hex) DO UPDATE SET \
             revoked_at = excluded.revoked_at, \
             had_wrap = MAX(volume_revoked_kids.had_wrap, excluded.had_wrap)",
        vec![text(&v.0), text(kid), int(ts), int(u8::from(had_wrap))],
    );
}

pub(super) fn kid_has_wrap_or_handoff(db: &Db, v: &VolumeId, kid: &str) -> bool {
    number(
        db,
        "SELECT 1 n WHERE \
         EXISTS(SELECT 1 FROM volume_dek_wraps WHERE volume_id = ?1 AND recipient_kid_hex = ?2) \
         OR EXISTS(SELECT 1 FROM volume_pending_rotation_handoffs WHERE volume_id = ?1 AND (old_recipient_kid_hex = ?2 OR replacement_recipient_kid_hex = ?2)) \
         OR EXISTS(SELECT 1 FROM volume_staged_rotation_handoffs WHERE volume_id = ?1 AND old_recipient_kid_hex = ?2)",
        vec![text(&v.0), text(kid)],
    )
    .is_some()
}

pub(super) fn purge_pending_rotation_handoffs(db: &mut Db, v: &VolumeId) {
    let old_kids = strings(
        db,
        "SELECT old_recipient_kid_hex v FROM volume_pending_rotation_handoffs WHERE volume_id = ?",
        vec![text(&v.0)],
    );
    if old_kids.is_empty() {
        return;
    }
    let ts = auth::now();
    for kid in old_kids {
        db.run(
            "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&v.0), text(&kid)],
        );
        record_revoked_kid(db, v, &kid, ts, true);
    }
    db.run(
        "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ?",
        vec![text(&v.0)],
    );
}

pub(super) fn list_revoked_kids(db: &Db, v: &VolumeId) -> Vec<String> {
    strings(
        db,
        "SELECT recipient_kid_hex v FROM volume_revoked_kids WHERE volume_id = ?1 \
         UNION SELECT old_recipient_kid_hex v FROM volume_pending_rotation_handoffs WHERE volume_id = ?1 \
         ORDER BY v",
        vec![text(&v.0)],
    )
}

pub(super) fn load_persisted_active_wrap_epoch(db: &Db, v: &VolumeId) -> Option<(String, u32)> {
    #[derive(Deserialize)]
    struct Row {
        active_wrap_lineage: Option<String>,
        #[serde(default)]
        active_wrap_epoch: Option<String>,
    }
    let row = db
        .rows::<Row>(
            "SELECT active_wrap_lineage, CAST(active_wrap_epoch AS TEXT) AS active_wrap_epoch \
             FROM volume_encryption WHERE volume_id = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .pop()?;
    let lin = row.active_wrap_lineage.filter(|s| !s.is_empty())?;
    let ep = row
        .active_wrap_epoch
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&e| e >= KEY_EPOCH_INITIAL)?;
    Some((lin, ep))
}

pub(super) fn set_active_wrap_epoch(db: &mut Db, v: &VolumeId, lineage_hex: &str, key_epoch: u32) {
    if lineage_hex.is_empty() || key_epoch < KEY_EPOCH_INITIAL {
        return;
    }
    db.run(
        "UPDATE volume_encryption SET active_wrap_lineage = ?1, active_wrap_epoch = ?2 WHERE volume_id = ?3",
        vec![text(lineage_hex), int(key_epoch), text(&v.0)],
    );
}

pub(super) fn epoch_has_any_wrap(db: &Db, v: &VolumeId, lineage_hex: &str, key_epoch: u32) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 LIMIT 1",
        vec![text(&v.0), text(lineage_hex), int(key_epoch)],
    )
    .is_some()
}

pub(super) enum InheritedWrapInference {
    /// Authoritatively determined `(origin_lineage_id_hex, key_epoch)` for an inherited fork.
    /// May have zero surviving wraps when keyrings/receipts/nodes/packs witness a higher epoch
    /// whose wraps were deleted pre-upgrade.
    Pinned(String, u32),
    /// Initialized legacy fork whose active inherited epoch cannot be proven unambiguously (e.g.,
    /// pre-upgrade revocation without a confirming ancestor `key_epoch <= wrap_epoch`); callers
    /// must fail closed and require explicit recovery rather than promoting a historical holder.
    Ambiguous,
    /// No inherited wrap or encryption metadata exists for any ancestor lineage.
    None,
}

/// Infer the authoritative inherited `(origin_lineage_id_hex, key_epoch)` for a legacy unpinned
/// (`active_wrap_lineage IS NULL`) epoch-1 encrypted fork (H4).
///
/// Inspects `meta.ancestor_lineages` from closest immediate parent to oldest root ancestor across
/// wraps, keyrings, approved-wrap receipts, referenced `node_encryption`, and referenced
/// `pack_epochs`, stopping at the closest ancestor with any evidence.
pub(super) fn infer_inherited_active_wrap_epoch(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> InheritedWrapInference {
    // R5 H3 & M1: Inspect the child's OWN lineage evidence and wrap-bearing revocation tombstones
    // (`had_wrap != 0`) BEFORE considering any ancestor lineage. On pre-pin `dev` forks, a child
    // could have seeded its own epoch-1 wrap via `fork_initial_seed` without a sealed keyring and
    // later revoked its sole own-lineage holder while leaving an inherited parent wrap behind;
    // failing closed to `Ambiguous` guarantees historical parent holders are never promoted.
    let has_revoked = number(
        db,
        "SELECT 1 n FROM volume_revoked_kids WHERE volume_id = ? AND had_wrap != 0 LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some();
    if has_revoked {
        return InheritedWrapInference::Ambiguous;
    }
    let own_hex = lineage_id_to_hex(&meta.origin_lineage_id);
    let has_own_evidence = number(
        db,
        "SELECT 1 n WHERE \
         EXISTS(SELECT 1 FROM volume_dek_wraps WHERE volume_id = ?1 AND origin_lineage_id = ?2) \
         OR EXISTS(SELECT 1 FROM volume_keyrings WHERE volume_id = ?1 AND origin_lineage_id = ?2) \
         OR EXISTS(SELECT 1 FROM volume_dek_request_receipts WHERE volume_id = ?1 AND origin_lineage_id = ?2) \
         OR EXISTS(SELECT 1 FROM node_encryption ne WHERE ne.origin_lineage_id = ?2 \
             AND (ne.digest IN (SELECT root FROM volumes WHERE volume = ?1) \
               OR ne.digest IN (SELECT digest FROM volume_nodes WHERE volume = ?1) \
               OR ne.digest IN (SELECT root FROM snapshots WHERE volume = ?1))) \
         OR EXISTS(SELECT 1 FROM pack_epochs pe \
             JOIN blocks b ON b.pack_id = pe.pack_id \
             JOIN volume_blocks vb ON vb.digest = b.digest \
             WHERE vb.volume = ?1 AND pe.origin_lineage_id = ?2)",
        vec![text(&v.0), text(&own_hex)],
    )
    .is_some();
    if has_own_evidence {
        return InheritedWrapInference::Ambiguous;
    }
    for (idx, anc) in meta.ancestor_lineages.iter().enumerate() {
        let anc_hex = lineage_id_to_hex(anc);
        let wrap_best = number(
            db,
            "SELECT key_epoch n FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 \
             ORDER BY key_epoch DESC LIMIT 1",
            vec![text(&v.0), text(&anc_hex)],
        )
        .unwrap_or(0);
        let mut non_wrap_best: u64 = 0;
        for sql in [
            "SELECT key_epoch n FROM volume_keyrings \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 \
             ORDER BY key_epoch DESC LIMIT 1",
            "SELECT key_epoch n FROM volume_dek_request_receipts \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 \
             ORDER BY key_epoch DESC LIMIT 1",
            "SELECT ne.key_epoch n FROM node_encryption ne \
             WHERE ne.origin_lineage_id = ?2 \
               AND (ne.digest IN (SELECT root FROM volumes WHERE volume = ?1) \
                 OR ne.digest IN (SELECT digest FROM volume_nodes WHERE volume = ?1) \
                 OR ne.digest IN (SELECT root FROM snapshots WHERE volume = ?1)) \
             ORDER BY ne.key_epoch DESC LIMIT 1",
            "SELECT pe.key_epoch n FROM pack_epochs pe \
             JOIN blocks b ON b.pack_id = pe.pack_id \
             JOIN volume_blocks vb ON vb.digest = b.digest \
             WHERE vb.volume = ?1 AND pe.origin_lineage_id = ?2 \
             ORDER BY pe.key_epoch DESC LIMIT 1",
        ] {
            if let Some(ep) = number(db, sql, vec![text(&v.0), text(&anc_hex)]) {
                non_wrap_best = non_wrap_best.max(ep);
            }
        }
        let best = wrap_best.max(non_wrap_best);
        if best == 0 {
            continue;
        }
        let Ok(best_u32) = u32::try_from(best) else {
            return InheritedWrapInference::Ambiguous;
        };
        // R4 H3: Never skip past an intermediate ancestor that exhibits evidence of its own
        // epoch-1 wrap (`fork_initial_seed`), revocation tombstone, pin to a different lineage,
        // unpinned `wraps_initialized`, receipt, or own-lineage encrypted data — even when
        // `has_revoked == false` on `v` or when `non_wrap_best > wrap_best`.
        for skipped in &meta.ancestor_lineages[..idx] {
            let skipped_hex = lineage_id_to_hex(skipped);
            let skipped_dirty = number(
                db,
                "SELECT 1 n WHERE \
                 EXISTS(SELECT 1 FROM volume_dek_wraps WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM volume_keyrings WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM volume_dek_request_receipts WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM node_encryption WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM pack_epochs WHERE origin_lineage_id = ?1) \
                 OR EXISTS(\
                     SELECT 1 FROM volume_encryption ve \
                      WHERE ve.origin_lineage_id = ?1 \
                        AND (ve.key_epoch != ?2 \
                             OR (ve.active_wrap_lineage IS NOT NULL AND ve.active_wrap_lineage != ?3) \
                             OR EXISTS(SELECT 1 FROM volume_revoked_kids rk WHERE rk.volume_id = ve.volume_id AND rk.had_wrap != 0) \
                             OR (ve.wraps_initialized != 0 \
                                 AND (ve.active_wrap_lineage IS NULL \
                                      OR ve.active_wrap_lineage != ?3 \
                                      OR NOT EXISTS(SELECT 1 FROM volume_dek_wraps w WHERE w.volume_id = ve.volume_id AND w.origin_lineage_id = ?3))))\
                 )",
                vec![text(&skipped_hex), int(KEY_EPOCH_INITIAL), text(&anc_hex)],
            )
            .is_some();
            if skipped_dirty {
                return InheritedWrapInference::Ambiguous;
            }
        }
        return InheritedWrapInference::Pinned(anc_hex, best_u32);
    }
    if volume_ever_initialized_wraps(db, v) {
        InheritedWrapInference::Ambiguous
    } else {
        InheritedWrapInference::None
    }
}

/// Resolve the single authoritative `(origin_lineage_id_hex, key_epoch)` carrying active wraps
/// for `v` (H9):
/// - Once an effective `(active_wrap_lineage, active_wrap_epoch)` has been recorded (at wrap
///   installation, rotation, fork, or pre-revocation), NEVER fall back to an earlier epoch or
///   ancestor lineage when its wraps are deleted/revoked — return `None` instead!
/// - When unpinned (pre-migration inherited fork), infer the effective ancestor epoch across all
///   authoritative per-volume metadata (H4) and fail closed (`None`) if that epoch has no
///   surviving wraps or is ambiguous after pre-upgrade revocation.
pub(super) fn resolve_active_wrap_epoch(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> Option<(String, u32)> {
    let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
    if let Some((pinned_lin, pinned_ep)) = load_persisted_active_wrap_epoch(db, v) {
        let (eff_lin, eff_ep) = if pinned_lin == cur_lineage_hex && meta.key_epoch > pinned_ep {
            (cur_lineage_hex, meta.key_epoch)
        } else {
            (pinned_lin, pinned_ep)
        };
        return epoch_has_any_wrap(db, v, &eff_lin, eff_ep).then_some((eff_lin, eff_ep));
    }
    let current_lineage_ever_wrapped = own_lineage_wrap_count(db, v, &meta.origin_lineage_id) > 0
        || meta.key_epoch > KEY_EPOCH_INITIAL
        || number(
            db,
            "SELECT 1 n FROM volume_keyrings WHERE volume_id = ?1 AND origin_lineage_id = ?2 LIMIT 1",
            vec![text(&v.0), text(&cur_lineage_hex)],
        )
        .is_some()
        || (meta.ancestor_lineages.is_empty() && volume_ever_initialized_wraps(db, v));
    if current_lineage_ever_wrapped {
        return epoch_has_any_wrap(db, v, &cur_lineage_hex, meta.key_epoch)
            .then_some((cur_lineage_hex, meta.key_epoch));
    }
    match infer_inherited_active_wrap_epoch(db, v, meta) {
        InheritedWrapInference::Pinned(anc_hex, anc_ep) => {
            epoch_has_any_wrap(db, v, &anc_hex, anc_ep).then_some((anc_hex, anc_ep))
        }
        InheritedWrapInference::Ambiguous | InheritedWrapInference::None => None,
    }
}

pub(super) fn mark_volume_wraps_initialized(db: &mut Db, v: &VolumeId) {
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 1 WHERE volume_id = ?",
        vec![text(&v.0)],
    );
}

/// True once `v` has ever been initialized with a DEK wrap (even if every holder was later
/// revoked and `volume_dek_wraps` is now empty).
pub(super) fn volume_ever_initialized_wraps(db: &Db, v: &VolumeId) -> bool {
    if wrap_count(db, v) > 0 {
        return true;
    }
    if number(
        db,
        "SELECT 1 n FROM volume_encryption \
         WHERE volume_id = ?1 \
           AND (wraps_initialized != 0 \
                OR key_epoch > ?2 \
                OR (rekey_required != 0 AND ancestor_lineages_json = '[]')) \
         LIMIT 1",
        vec![text(&v.0), int(KEY_EPOCH_INITIAL)],
    )
    .is_some()
    {
        return true;
    }
    if number(
        db,
        "SELECT 1 n FROM volume_keyrings WHERE volume_id = ? LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some()
    {
        return true;
    }
    if number(
        db,
        "SELECT 1 n FROM volume_revoked_kids WHERE volume_id = ? AND had_wrap != 0 LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some()
    {
        return true;
    }
    number(
        db,
        "SELECT 1 n FROM volume_dek_request_receipts WHERE volume_id = ? LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some()
}

/// Verify that at least one non-revoked outgoing key in `revoked_kids` actually holds a current
/// wrap (active or `pending_rotation_handoff = 1`) at the authoritative epoch for `v`, or is a
/// registered non-revoked pending rotation replacement key (for chained identity rotations).
pub(super) fn outgoing_kid_holds_current_wrap(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
    holders: &ActiveWrapHoldersReply,
    revoked_kids: &[String],
) -> bool {
    let live_outgoing: Vec<&str> = revoked_kids
        .iter()
        .map(String::as_str)
        .filter(|kid| !is_kid_revoked(db, v, kid))
        .collect();
    if live_outgoing.is_empty() {
        return false;
    }
    if live_outgoing
        .iter()
        .any(|kid| holders.pending_replacement_kids.iter().any(|r| r == kid))
    {
        return true;
    }
    let Some((target_lin, target_ep)) = resolve_active_wrap_epoch(db, v, meta) else {
        return false;
    };
    live_outgoing.iter().any(|kid| {
        number(
            db,
            "SELECT 1 n FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 \
               AND recipient_kid_hex = ?4 LIMIT 1",
            vec![text(&v.0), text(&target_lin), int(target_ep), text(kid)],
        )
        .is_some()
    })
}

/// Query active non-revoked wrap holders, pending rotation handoff replacement kids, total wrap
/// count, initialization state, revoked kids, and current encryption epoch metadata for `v`.
pub(crate) fn active_wrap_holders_db(
    db: &Db,
    v: &VolumeId,
    caller_kem_kid: Option<&str>,
) -> VResult<ActiveWrapHoldersReply> {
    let total_wraps = wrap_count(db, v);
    let initialized = volume_ever_initialized_wraps(db, v);
    let revoked_kids = list_revoked_kids(db, v);
    let meta_opt = load_encryption_meta_u64(db, v)?;
    let volume_exists = meta_opt.is_some()
        || number(
            db,
            "SELECT 1 n FROM volumes WHERE volume = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .is_some();
    let is_encrypted = meta_opt
        .as_ref()
        .is_some_and(|(m, _)| m.mode.is_encrypted());
    let mut target_epoch: Option<(String, u32)> = None;
    let (rekey_required, origin_lineage_id_hex, key_epoch, active_kids, caller_active_wrap) =
        if let Some((meta, min_write_u64)) = meta_opt {
            if !meta.mode.is_encrypted() {
                (false, None, 0, Vec::new(), None)
            } else {
                let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
                target_epoch = resolve_active_wrap_epoch(db, v, &meta);
                let active = if let Some((ref t_lin, t_ep)) = target_epoch {
                    strings(
                        db,
                        "SELECT DISTINCT w.recipient_kid_hex v \
                         FROM volume_dek_wraps w \
                         WHERE w.volume_id = ?1 \
                           AND w.origin_lineage_id = ?2 \
                           AND w.key_epoch = ?3 \
                           AND w.pending_rotation_handoff = 0 \
                           AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex) \
                           AND NOT EXISTS(SELECT 1 FROM volume_pending_rotation_handoffs p WHERE p.volume_id = ?1 AND p.old_recipient_kid_hex = w.recipient_kid_hex) \
                         ORDER BY v",
                        vec![text(&v.0), text(t_lin), int(t_ep)],
                    )
                } else {
                    Vec::new()
                };
                let caller_wrap = if let Some(ck) = caller_kem_kid
                    && !is_kid_revoked(db, v, ck)
                    && !is_kid_pending_rotation(db, v, ck)
                {
                    string(
                        db,
                        "SELECT wrap_json v FROM volume_dek_wraps \
                         WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 \
                           AND recipient_kid_hex = ?4 AND pending_rotation_handoff = 0 \
                         LIMIT 1",
                        vec![
                            text(&v.0),
                            text(&cur_lineage_hex),
                            int(meta.key_epoch),
                            text(ck),
                        ],
                    )
                    .and_then(|raw| serde_json::from_str::<pqc_auth::DekWrapV2>(&raw).ok())
                } else {
                    None
                };
                let fenced = meta.rekey_required || min_write_u64 > u64::from(meta.key_epoch);
                (
                    fenced,
                    Some(cur_lineage_hex),
                    meta.key_epoch,
                    active,
                    caller_wrap,
                )
            }
        } else {
            (false, None, 0, Vec::new(), None)
        };
    let pending_replacement_kids = if let Some((ref t_lin, t_ep)) = target_epoch {
        strings(
            db,
            "SELECT DISTINCT p.replacement_recipient_kid_hex v \
             FROM volume_pending_rotation_handoffs p \
             WHERE p.volume_id = ?1 \
               AND p.replacement_recipient_kid_hex IS NOT NULL \
               AND EXISTS(SELECT 1 FROM volume_dek_wraps w WHERE w.volume_id = ?1 AND w.origin_lineage_id = ?2 AND w.key_epoch = ?3 AND w.recipient_kid_hex = p.old_recipient_kid_hex) \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = p.old_recipient_kid_hex) \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r2 WHERE r2.volume_id = ?1 AND r2.recipient_kid_hex = p.replacement_recipient_kid_hex) \
               AND NOT EXISTS(SELECT 1 FROM volume_pending_rotation_handoffs p2 WHERE p2.volume_id = ?1 AND p2.old_recipient_kid_hex = p.replacement_recipient_kid_hex) \
             ORDER BY v",
            vec![text(&v.0), text(t_lin), int(t_ep)],
        )
    } else {
        Vec::new()
    };
    Ok(ActiveWrapHoldersReply {
        wrap_count: total_wraps,
        initialized,
        volume_exists,
        is_encrypted,
        active_kids,
        pending_replacement_kids,
        revoked_kids,
        rekey_required,
        origin_lineage_id_hex,
        key_epoch,
        caller_active_wrap,
    })
}

pub(super) fn valid_receipt_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

#[derive(Deserialize)]
pub(super) struct ReceiptRow {
    request_id: String,
    volume_id: String,
    #[serde(default, deserialize_with = "db::exact_u64")]
    volume_incarnation: u64,
    origin_lineage_id: String,
    key_epoch: u32,
    recipient_kid_hex: String,
    granter_kid_hex: String,
    dek_commit_b64: String,
    #[serde(default)]
    wrap_sha384_hex: String,
    status: String,
    #[serde(default, deserialize_with = "db::exact_u64")]
    attempt_seq: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    installed_at: u64,
}

pub(super) fn load_wrap_receipt(db: &Db, request_id: &str) -> Option<ReceiptRow> {
    db.rows::<ReceiptRow>(
        "SELECT request_id, volume_id, CAST(volume_incarnation AS TEXT) AS volume_incarnation, \
                origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, \
                dek_commit_b64, wrap_sha384_hex, status, \
                CAST(attempt_seq AS TEXT) AS attempt_seq, \
                CAST(installed_at AS TEXT) AS installed_at \
         FROM volume_dek_request_receipts WHERE request_id = ? LIMIT 1",
        vec![text(request_id)],
    )
    .pop()
}

/// Query `volume_dek_request_receipts` for `request_id` (H8). When `fence_if_absent` is `true`
/// and no `'installed'` receipt exists, atomically writes/advances a `'fenced'` tombstone with
/// `attempt_seq = MAX(attempt_seq, fence_attempt_seq.max(1))` so any delayed in-flight install
/// from an earlier timed-out attempt is permanently rejected with `409 approval_attempt_fenced`.
pub(crate) fn check_approved_wrap_receipt_db(
    db: &mut Db,
    v: &VolumeId,
    request_id: &str,
    recipient_kid_hex: Option<&str>,
    fence_if_absent: bool,
    fence_attempt_seq: u64,
) -> VResult<(CheckApprovedWrapReceiptReply, bool)> {
    validate_volume(v)?;
    if !valid_receipt_request_id(request_id) {
        return Err(Errno::EINVAL);
    }
    if let Some(rk) = recipient_kid_hex
        && !w::is_valid_key_id_hex(rk)
    {
        return Err(Errno::EINVAL);
    }
    db.run(VOLUME_DEK_REQUEST_RECEIPTS_TABLE, vec![]);
    if let Some(row) = load_wrap_receipt(db, request_id) {
        if row.volume_id != v.0 {
            return Err(Errno::EACCES);
        }
        if row.status == "installed" {
            if let Some(expected_rk) = recipient_kid_hex
                && row.recipient_kid_hex != expected_rk
            {
                return Err(Errno::EACCES);
            }
            return Ok((
                CheckApprovedWrapReceiptReply {
                    installed: true,
                    fenced: false,
                    fenced_attempt_seq: row.attempt_seq,
                    receipt: Some(ApprovedWrapReceipt {
                        request_id: row.request_id,
                        volume_id: row.volume_id,
                        volume_incarnation: row.volume_incarnation,
                        origin_lineage_id: row.origin_lineage_id,
                        key_epoch: row.key_epoch,
                        recipient_kid_hex: row.recipient_kid_hex,
                        granter_kid_hex: row.granter_kid_hex,
                        dek_commit_b64: row.dek_commit_b64,
                        wrap_sha384_hex: row.wrap_sha384_hex,
                        installed_at: row.installed_at,
                    }),
                },
                false,
            ));
        }
        let target_seq = row.attempt_seq.max(fence_attempt_seq.max(1));
        if fence_if_absent && target_seq > row.attempt_seq {
            let now = auth::now();
            db.run(
                "UPDATE volume_dek_request_receipts \
                 SET attempt_seq = ?1, installed_at = ?2 \
                 WHERE request_id = ?3 AND status = 'fenced'",
                vec![int(target_seq), int(now), text(request_id)],
            );
            return Ok((
                CheckApprovedWrapReceiptReply {
                    installed: false,
                    fenced: true,
                    fenced_attempt_seq: target_seq,
                    receipt: None,
                },
                true,
            ));
        }
        return Ok((
            CheckApprovedWrapReceiptReply {
                installed: false,
                fenced: true,
                fenced_attempt_seq: row.attempt_seq,
                receipt: None,
            },
            false,
        ));
    }
    if fence_if_absent {
        let now = auth::now();
        let vol_inc = number(
            db,
            "SELECT incarnation n FROM volumes WHERE volume = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .unwrap_or(0);
        let fence_seq = fence_attempt_seq.max(1);
        db.run(
            "INSERT INTO volume_dek_request_receipts(\
                request_id, volume_id, volume_incarnation, origin_lineage_id, key_epoch, \
                recipient_kid_hex, granter_kid_hex, dek_commit_b64, wrap_sha384_hex, \
                status, attempt_seq, installed_at\
             ) VALUES(?, ?, ?, '', 0, ?, '', '', '', 'fenced', ?, ?)",
            vec![
                text(request_id),
                text(&v.0),
                int(vol_inc),
                text(recipient_kid_hex.unwrap_or("")),
                int(fence_seq),
                int(now),
            ],
        );
        return Ok((
            CheckApprovedWrapReceiptReply {
                installed: false,
                fenced: true,
                fenced_attempt_seq: fence_seq,
                receipt: None,
            },
            true,
        ));
    }
    Ok((
        CheckApprovedWrapReceiptReply {
            installed: false,
            fenced: false,
            fenced_attempt_seq: 0,
            receipt: None,
        },
        false,
    ))
}

/// Verify and persist one approved `DekWrapV2` for an existing volume at its current
/// `(origin_lineage_id, key_epoch)`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn install_approved_wrap_db(
    db: &mut Db,
    v: &VolumeId,
    wrap: &pqc_auth::DekWrapV2,
    caller_keys: &[CallerPqcKey],
) -> std::result::Result<(), InstallWrapErr> {
    install_approved_wrap_with_receipt_db(db, v, wrap, caller_keys, None, 0)
}

/// Verify and persist one approved `DekWrapV2` and (when `request_id` is provided) atomically
/// record its durable receipt in `volume_dek_request_receipts`, enforcing monotonic `attempt_seq`
/// fencing against delayed earlier attempts that were already reverted (H8).
pub(crate) fn install_approved_wrap_with_receipt_db(
    db: &mut Db,
    v: &VolumeId,
    wrap: &pqc_auth::DekWrapV2,
    caller_keys: &[CallerPqcKey],
    request_id: Option<&str>,
    attempt_seq: u64,
) -> std::result::Result<(), InstallWrapErr> {
    if validate_volume(v).is_err() {
        return Err(InstallWrapErr::InvalidWrap("invalid_volume_id"));
    }
    if let Some(rid) = request_id
        && !valid_receipt_request_id(rid)
    {
        return Err(InstallWrapErr::InvalidWrap("invalid_request_id"));
    }
    if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION || wrap.key_epoch < KEY_EPOCH_INITIAL {
        return Err(InstallWrapErr::InvalidWrap("invalid_wrap_version_or_epoch"));
    }
    let Ok(lineage) = lineage_id_from_hex(&wrap.origin_lineage_id_hex) else {
        return Err(InstallWrapErr::InvalidWrap("invalid_lineage_id"));
    };
    if lineage.is_zero()
        || !w::is_valid_key_id_hex(&wrap.recipient_kid_hex)
        || !w::is_valid_key_id_hex(&wrap.granter_kid_hex)
    {
        return Err(InstallWrapErr::InvalidWrap("invalid_wrap_key_ids"));
    }
    let wrap_json = serde_json::to_string(wrap).map_err(|_| InstallWrapErr::Internal)?;
    let stored = w::StoredDekWrap {
        recipient_kid_hex: wrap.recipient_kid_hex.clone(),
        granter_kid_hex: wrap.granter_kid_hex.clone(),
        origin_lineage_id: lineage,
        key_epoch: wrap.key_epoch,
        wrap_json: wrap_json.clone(),
    };
    if stored.validate().is_err() {
        return Err(InstallWrapErr::InvalidWrap("invalid_wrap_framing"));
    }
    let Some(granter_key) = caller_keys
        .iter()
        .find(|k| k.dsa_kid_hex == wrap.granter_kid_hex)
    else {
        return Err(InstallWrapErr::Forbidden("granter_key_mismatch"));
    };
    let Ok(caller_vk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &granter_key.ml_dsa_87_pk_b64,
        "ml_dsa_87_pk_b64",
    ) else {
        return Err(InstallWrapErr::Forbidden("invalid_granter_key"));
    };
    if pqc_auth::volume_key_id_hex(&caller_vk) != wrap.granter_kid_hex {
        return Err(InstallWrapErr::Forbidden("granter_key_mismatch"));
    }
    if is_kid_revoked(db, v, &granter_key.kem_kid_hex)
        || is_kid_pending_rotation(db, v, &granter_key.kem_kid_hex)
    {
        return Err(InstallWrapErr::Forbidden("caller_key_revoked"));
    }
    pqc_auth::verify_volume_dek_wrap_v2_signature(wrap, &caller_vk)
        .map_err(|_| InstallWrapErr::Forbidden("invalid_wrap_signature"))?;

    if let Some(rid) = request_id {
        db.run(VOLUME_DEK_REQUEST_RECEIPTS_TABLE, vec![]);
        if let Some(prior) = load_wrap_receipt(db, rid) {
            if prior.status == "installed" {
                if prior.volume_id == v.0 && prior.recipient_kid_hex == wrap.recipient_kid_hex {
                    return Ok(());
                }
                return Err(InstallWrapErr::Conflict("request_id_conflict"));
            }
            if prior.volume_id != v.0 {
                return Err(InstallWrapErr::Conflict("request_id_conflict"));
            }
            if attempt_seq == 0 || attempt_seq <= prior.attempt_seq {
                return Err(InstallWrapErr::Conflict("approval_attempt_fenced"));
            }
        }
    }

    let Some((meta, min_write_u64)) =
        load_encryption_meta_u64(db, v).map_err(|_| InstallWrapErr::Internal)?
    else {
        return Err(InstallWrapErr::NotFound);
    };
    if !meta.mode.is_encrypted() {
        return Err(InstallWrapErr::NotEncrypted);
    }
    if meta.rekey_required || min_write_u64 > u64::from(meta.key_epoch) {
        return Err(InstallWrapErr::RekeyRequired);
    }
    let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
    if wrap.origin_lineage_id_hex != cur_lineage_hex || wrap.key_epoch != meta.key_epoch {
        return Err(InstallWrapErr::StaleEpochOrLineage);
    }
    if is_kid_revoked(db, v, &wrap.recipient_kid_hex)
        || is_kid_pending_rotation(db, v, &wrap.recipient_kid_hex)
    {
        return Err(InstallWrapErr::Forbidden("recipient_key_revoked"));
    }
    let mut caller_wrap_json: Option<String> = None;
    for ck in caller_keys {
        if is_kid_revoked(db, v, &ck.kem_kid_hex) || is_kid_pending_rotation(db, v, &ck.kem_kid_hex)
        {
            continue;
        }
        if let Some(raw) = string(
            db,
            "SELECT wrap_json v FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 \
               AND recipient_kid_hex = ?4 AND pending_rotation_handoff = 0 \
             LIMIT 1",
            vec![
                text(&v.0),
                text(&cur_lineage_hex),
                int(meta.key_epoch),
                text(&ck.kem_kid_hex),
            ],
        ) {
            caller_wrap_json = Some(raw);
            break;
        }
    }
    let Some(caller_raw) = caller_wrap_json else {
        return Err(InstallWrapErr::Forbidden("caller_has_no_active_wrap"));
    };
    let caller_wrap: pqc_auth::DekWrapV2 =
        serde_json::from_str(&caller_raw).map_err(|_| InstallWrapErr::Internal)?;
    if !auth::ct_eq_secret(
        wrap.dek_commit_b64.as_bytes(),
        caller_wrap.dek_commit_b64.as_bytes(),
    ) {
        return Err(InstallWrapErr::InvalidWrap("dek_commit_mismatch"));
    }
    db.run(
        "INSERT OR REPLACE INTO volume_dek_wraps(\
            volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff\
         ) VALUES(?, ?, ?, ?, ?, ?, 0)",
        vec![
            text(&v.0),
            text(&cur_lineage_hex),
            int(meta.key_epoch),
            text(&wrap.recipient_kid_hex),
            text(&wrap.granter_kid_hex),
            text(&wrap_json),
        ],
    );
    if let Some(rid) = request_id {
        let vol_inc = number(
            db,
            "SELECT incarnation n FROM volumes WHERE volume = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .unwrap_or(0);
        let wrap_digest = os_image::digest(wrap_json.as_bytes());
        db.run(
            "INSERT OR REPLACE INTO volume_dek_request_receipts(\
                request_id, volume_id, volume_incarnation, origin_lineage_id, key_epoch, \
                recipient_kid_hex, granter_kid_hex, dek_commit_b64, wrap_sha384_hex, \
                status, attempt_seq, installed_at\
             ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'installed', ?, ?)",
            vec![
                text(rid),
                text(&v.0),
                int(vol_inc),
                text(&cur_lineage_hex),
                int(meta.key_epoch),
                text(&wrap.recipient_kid_hex),
                text(&wrap.granter_kid_hex),
                text(&wrap.dek_commit_b64),
                text(&wrap_digest),
                int(attempt_seq),
                int(auth::now()),
            ],
        );
    }
    mark_volume_wraps_initialized(db, v);
    set_active_wrap_epoch(db, v, &cur_lineage_hex, meta.key_epoch);
    Ok(())
}

/// Authority-side helper querying `/internal/volume-active-wrap-holders` on the tenant's
/// `StorageVolume` DO.
pub(crate) async fn fetch_active_wrap_holders(
    env: &Env,
    tenant: &str,
    volume: &VolumeId,
    caller_kem_kid_hex: Option<&str>,
) -> VResult<ActiveWrapHoldersReply> {
    let cmd = ActiveWrapHoldersCmd {
        tenant: tenant.to_owned(),
        volume_id: volume.clone(),
        caller_kem_kid_hex: caller_kem_kid_hex.map(str::to_owned),
    };
    let body = serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/volume-active-wrap-holders", &init)
        .map_err(|_| Errno::EIO)?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{tenant}")))
        .map_err(|_| Errno::EIO)?
        .fetch_with_request(req)
        .await
        .map_err(|_| Errno::EIO)?;
    if resp.status_code() == 403 {
        return Err(Errno::EACCES);
    }
    if resp.status_code() == 400 {
        return Err(Errno::EINVAL);
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO);
    }
    resp.json().await.map_err(|_| Errno::EIO)
}

/// Authority-side helper delivering `/internal/install-approved-wrap` to the tenant's
/// `StorageVolume` DO. Returns `Ok(())` or `Err((http_status, error_code))`.
pub(crate) async fn send_install_approved_wrap(
    env: &Env,
    tenant: &str,
    volume: &VolumeId,
    wrap: &pqc_auth::DekWrapV2,
    caller_keys: &[CallerPqcKey],
    request_id: &str,
    attempt_seq: u64,
) -> std::result::Result<(), (u16, String)> {
    let cmd = InstallApprovedWrapCmd {
        tenant: tenant.to_owned(),
        volume_id: volume.clone(),
        wrap: wrap.clone(),
        caller_keys: caller_keys.to_vec(),
        request_id: Some(request_id.to_owned()),
        attempt_seq,
    };
    let body = serde_json::to_string(&cmd).map_err(|_| (400, "invalid_request".to_owned()))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/install-approved-wrap", &init)
        .map_err(|_| (500, "internal_error".to_owned()))?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{tenant}")))
        .map_err(|_| (500, "internal_error".to_owned()))?
        .fetch_with_request(req)
        .await
        .map_err(|_| (500, "internal_error".to_owned()))?;
    let status = resp.status_code();
    if status == 200 {
        return Ok(());
    }
    let code = resp
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|v| v.get("error").and_then(|s| s.as_str()).map(str::to_owned))
        .unwrap_or_else(|| "storage_error".to_owned());
    Err((status, code))
}

/// Authority-side helper querying (and optionally fencing) `/internal/check-approved-wrap-receipt`
/// on the tenant's `StorageVolume` DO during ambiguous DEK approval recovery (H8).
pub(crate) async fn fetch_approved_wrap_receipt(
    env: &Env,
    tenant: &str,
    volume: &VolumeId,
    request_id: &str,
    recipient_kid_hex: Option<&str>,
    fence_if_absent: bool,
    fence_attempt_seq: u64,
) -> VResult<CheckApprovedWrapReceiptReply> {
    let cmd = CheckApprovedWrapReceiptCmd {
        tenant: tenant.to_owned(),
        volume_id: volume.clone(),
        request_id: request_id.to_owned(),
        recipient_kid_hex: recipient_kid_hex.map(str::to_owned),
        fence_if_absent,
        fence_attempt_seq,
    };
    let body = serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let req = Request::new_with_init(
        "https://storage/internal/check-approved-wrap-receipt",
        &init,
    )
    .map_err(|_| Errno::EIO)?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{tenant}")))
        .map_err(|_| Errno::EIO)?
        .fetch_with_request(req)
        .await
        .map_err(|_| Errno::EIO)?;
    if resp.status_code() == 403 {
        return Err(Errno::EACCES);
    }
    if resp.status_code() == 400 {
        return Err(Errno::EINVAL);
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO);
    }
    resp.json().await.map_err(|_| Errno::EIO)
}
