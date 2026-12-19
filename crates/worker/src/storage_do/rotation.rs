use super::leases::validate_volume;
use super::objects::block;
use super::objects::clear_foreign_pack_owner;
use super::schema::ensure_volume_encryption;
use super::schema::ensure_volume_encryption_u64;
use super::schema::head;
use super::schema::load_encryption_meta;
use super::schema::load_encryption_meta_u64;
use super::schema::save_encryption_meta;
use super::schema::save_encryption_meta_u64;
use super::wraps::is_kid_pending_rotation;
use super::wraps::is_kid_revoked;
use super::wraps::kid_has_wrap_or_handoff;
use super::wraps::list_revoked_kids;
use super::wraps::mark_volume_wraps_initialized;
use super::wraps::outgoing_kid_holds_current_wrap;
use super::wraps::record_revoked_kid;
use super::wraps::resolve_active_wrap_epoch;
use super::wraps::set_active_wrap_epoch;
use super::*;
use crate::{
    auth,
    db::{self, Db, int, text},
};
use abi::{
    Errno,
    remote_volume::{self as w},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use cowtree::{
    BlockLoc, CasDigest, ENVELOPE_TAG_BYTES, KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED,
    KEYRING_ENTRY_BYTES, KEYRING_FIXED_HEADER_BYTES, KEYRING_MAGIC, KEYRING_MAX_BYTES,
    KEYRING_VERSION, KeyEpoch, LineageId, MAX_SEALED_KEYRING_BYTES, PACK_FLAG_ENC_AES256GCM,
    PackIndexEntry, VolumeEncryptionMeta, VolumeEncryptionMode, VolumeId, inspect_outer_envelope,
    is_encrypted_envelope, lineage_id_from_hex, lineage_id_to_hex, validate_v2_pack_entry,
};
use serde::Deserialize;
use std::collections::HashSet;

pub(super) fn wrap_count(db: &Db, v: &VolumeId) -> u64 {
    number(
        db,
        "SELECT COUNT(*) n FROM volume_dek_wraps WHERE volume_id = ?",
        vec![text(&v.0)],
    )
    .unwrap_or(0)
}

pub(super) fn own_lineage_wrap_count(db: &Db, v: &VolumeId, lineage: &LineageId) -> u64 {
    number(
        db,
        "SELECT COUNT(*) n FROM volume_dek_wraps WHERE volume_id = ? AND origin_lineage_id = ?",
        vec![text(&v.0), text(&lineage_id_to_hex(lineage))],
    )
    .unwrap_or(0)
}

pub(super) fn validate_revoke_member_keys_cmd(cmd: &RevokeMemberKeysCmd) -> VResult<()> {
    w::validate_revoked_recipient_kids(&cmd.revoked_recipient_kids)?;
    if let Some(ref v) = cmd.volume_id {
        validate_volume(v)?;
    }
    for v in &cmd.exclude_volume_ids {
        validate_volume(v)?;
    }
    if let Some(ref repl) = cmd.replacement_recipient_kid
        && !w::is_valid_key_id_hex(repl)
    {
        return Err(Errno::EINVAL);
    }
    if cmd.handoffs.len() > 256 {
        return Err(Errno::EINVAL);
    }
    if (!cmd.handoffs.is_empty()
        || !cmd.expected_staged_handoffs.is_empty()
        || !cmd.sole_writer_volume_ids.is_empty()
        || cmd.writer_policy.is_some()
        || cmd.defer_tenant_sweep)
        && cmd.reason != RevocationReason::IdentityRotation
    {
        return Err(Errno::EINVAL);
    }
    let mut seen_vols: HashSet<&str> =
        HashSet::with_capacity(cmd.handoffs.len() + cmd.expected_staged_handoffs.len());
    for h in &cmd.handoffs {
        validate_volume(&h.volume_id)?;
        if !seen_vols.insert(h.volume_id.0.as_str()) {
            return Err(Errno::EINVAL);
        }
    }
    for d in &cmd.expected_staged_handoffs {
        if !abi::auth_v2::valid_id(&d.volume_id)
            || !auth::is_valid_sha384_hex(&d.handoff_sha384_hex)
            || !seen_vols.insert(d.volume_id.as_str())
        {
            return Err(Errno::EINVAL);
        }
        if let Some(ref t) = d.tenant
            && !t.is_empty()
            && !abi::cluster_state::valid_tenant_name(t)
        {
            return Err(Errno::EINVAL);
        }
    }
    for vid in &cmd.sole_writer_volume_ids {
        if !abi::auth_v2::valid_id(vid) {
            return Err(Errno::EINVAL);
        }
    }
    if let Some(ref wp) = cmd.writer_policy {
        for kid in &wp.default_policy.writer_recipient_kids {
            if !w::is_valid_key_id_hex(kid) {
                return Err(Errno::EINVAL);
            }
        }
        for (vid, vp) in &wp.per_volume {
            if !abi::auth_v2::valid_id(vid) {
                return Err(Errno::EINVAL);
            }
            for kid in &vp.writer_recipient_kids {
                if !w::is_valid_key_id_hex(kid) {
                    return Err(Errno::EINVAL);
                }
            }
        }
    }
    Ok(())
}

/// Inspect all encrypted volumes in this tenant DO and return snapshots for those holding a
/// non-revoked DEK wrap targeting `recipient_kid_hex`.
pub(super) fn list_rotation_volumes_db(
    db: &Db,
    recipient_kid_hex: &str,
) -> VResult<Vec<RotationVolumeDoInfo>> {
    if !w::is_valid_key_id_hex(recipient_kid_hex) {
        return Err(Errno::EINVAL);
    }
    #[derive(Deserialize)]
    struct WrapRow {
        recipient_kid_hex: String,
        granter_kid_hex: String,
        origin_lineage_id: String,
        key_epoch: u32,
        wrap_json: String,
    }
    #[derive(Deserialize)]
    struct ActiveWrapInfo {
        recipient_kid_hex: String,
        pending_rotation_handoff: u8,
    }
    let vol_ids = strings(
        db,
        "SELECT volume_id v FROM volume_encryption WHERE mode = 'encrypted' ORDER BY volume_id",
        vec![],
    );
    let mut out = Vec::new();
    for vid in vol_ids {
        let v = VolumeId(vid);
        if is_kid_revoked(db, &v, recipient_kid_hex) {
            continue;
        }
        let Some(meta) = load_encryption_meta(db, &v)? else {
            continue;
        };
        if !meta.mode.is_encrypted() {
            continue;
        }
        let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
        let rows = db.rows::<WrapRow>(
            "SELECT recipient_kid_hex, granter_kid_hex, origin_lineage_id, key_epoch, wrap_json \
             FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND recipient_kid_hex = ?2 \
             ORDER BY CASE WHEN origin_lineage_id = ?3 THEN 0 ELSE 1 END, key_epoch DESC",
            vec![text(&v.0), text(recipient_kid_hex), text(&cur_lineage_hex)],
        );
        if rows.is_empty() {
            continue;
        }
        let mut wraps = Vec::with_capacity(rows.len());
        for row in rows {
            wraps.push(w::StoredDekWrap {
                recipient_kid_hex: row.recipient_kid_hex,
                granter_kid_hex: row.granter_kid_hex,
                origin_lineage_id: lineage_id_from_hex(&row.origin_lineage_id)
                    .map_err(|_| Errno::EIO)?,
                key_epoch: row.key_epoch,
                wrap_json: row.wrap_json,
            });
        }
        let target_epoch = resolve_active_wrap_epoch(db, &v, &meta);
        let holders = active_wrap_holders_db(db, &v, None)?;
        let mut has_target_rev = false;
        let mut rem_target_active = 0usize;
        let mut other_set = std::collections::BTreeSet::new();
        if let Some((ref t_lin, t_ep)) = target_epoch {
            let target_wraps = db.rows::<ActiveWrapInfo>(
                "SELECT recipient_kid_hex, pending_rotation_handoff \
                 FROM volume_dek_wraps w \
                 WHERE w.volume_id = ?1 \
                   AND w.origin_lineage_id = ?2 \
                   AND w.key_epoch = ?3 \
                   AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex)",
                vec![text(&v.0), text(t_lin), int(t_ep)],
            );
            for wrow in &target_wraps {
                if wrow.recipient_kid_hex == recipient_kid_hex {
                    has_target_rev = true;
                } else if wrow.pending_rotation_handoff == 0
                    && !is_kid_pending_rotation(db, &v, &wrow.recipient_kid_hex)
                {
                    rem_target_active += 1;
                    other_set.insert(wrow.recipient_kid_hex.clone());
                }
            }
        }
        for repl in &holders.pending_replacement_kids {
            if repl != recipient_kid_hex {
                other_set.insert(repl.clone());
            }
        }
        let sole_owner = has_target_rev && rem_target_active == 0;
        let other_active_wrap_kids: Vec<String> = other_set.into_iter().collect();
        let load_keyring = |lineage: &LineageId, ep: KeyEpoch| -> VResult<Option<String>> {
            string(
                db,
                "SELECT sealed_keyring v FROM volume_keyrings \
                 WHERE volume_id = ? AND origin_lineage_id = ? AND key_epoch = ?",
                vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(ep)],
            )
            .map(|b64| {
                STANDARD
                    .decode(b64)
                    .map(|raw| URL_SAFE_NO_PAD.encode(raw))
                    .map_err(|_| Errno::EIO)
            })
            .transpose()
        };
        let mut sealed_keyring_b64 = load_keyring(&meta.origin_lineage_id, meta.key_epoch)?;
        if sealed_keyring_b64.is_none()
            && let Some(first) = wraps.first()
            && (first.origin_lineage_id != meta.origin_lineage_id
                || first.key_epoch != meta.key_epoch)
        {
            sealed_keyring_b64 = load_keyring(&first.origin_lineage_id, first.key_epoch)?;
        }
        // Fail closed on any head-read error OTHER than `ENOENT` — never treat I/O or corrupt head
        // rows as an empty volume during identity rotation inventory!
        let h_opt = match head(db, &v) {
            Ok(h) => Some(h),
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(e),
        };
        let head_epoch = h_opt.as_ref().map(|h| h.epoch).unwrap_or(0);
        let populated = h_opt.is_some_and(|h| h.root != CasDigest::ZERO);
        let revoked_kids = list_revoked_kids(db, &v);
        out.push(RotationVolumeDoInfo {
            volume_id: v.0,
            head_epoch,
            populated,
            sole_owner,
            meta,
            wraps,
            sealed_keyring_b64,
            revoked_kids,
            other_active_wrap_kids,
        });
    }
    Ok(out)
}

/// Return sorted volume IDs still holding an unresolved `volume_pending_rotation_handoffs` row for
/// `old_recipient_kid_hex`.
pub(super) fn pending_rotation_handoff_volumes_db(
    db: &Db,
    old_recipient_kid_hex: &str,
) -> VResult<Vec<String>> {
    if !w::is_valid_key_id_hex(old_recipient_kid_hex) {
        return Err(Errno::EINVAL);
    }
    Ok(strings(
        db,
        "SELECT volume_id v FROM volume_pending_rotation_handoffs \
         WHERE old_recipient_kid_hex = ? ORDER BY volume_id",
        vec![text(old_recipient_kid_hex)],
    ))
}

/// Apply revocation to one encrypted volume. Returns `Ok((meta, changed))`.
///
/// For `RevocationReason::MemberRemoved`, matching wraps are ALWAYS deleted immediately and recorded
/// in `volume_revoked_kids`.
/// For `RevocationReason::IdentityRotation`, if deleting `revoked_recipient_kids` would leave a
/// populated encrypted volume with **zero** remaining active (`pending_rotation_handoff = 0`,
/// non-revoked) wraps at the current epoch (or across the entire volume), those wraps are retained
/// flagged `pending_rotation_handoff = 1` instead of dropped, while immediately setting
/// `rekey_required = true` and bumping `min_write_epoch = max(min_write_epoch, key_epoch + 1)` so
/// stale-epoch writes are blocked until `RotateKeyEpoch` durably stores replacement wrap(s) and
/// atomically purges the old key ID into `volume_revoked_kids`.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_revoke_on_volume_with_reason(
    db: &mut Db,
    v: &VolumeId,
    revoked_recipient_kids: &[String],
    reason: RevocationReason,
    replacement_recipient_kid: Option<&str>,
    idempotent_skip: bool,
    writer_policy: Option<&VolumeWriterPolicy>,
    force_sole_writer: bool,
) -> VResult<(VolumeEncryptionMeta, bool)> {
    w::validate_revoked_recipient_kids(revoked_recipient_kids)?;
    let (mut meta, cur_min_write_u64) = ensure_volume_encryption_u64(db, v)?;
    if !meta.mode.is_encrypted() {
        return Err(Errno::EINVAL);
    }
    // Use 64-bit arithmetic so revoking a volume imported at `key_epoch == u32::MAX` records
    // `min_write_epoch = 4_294_967_296` (`EPOCH_EXHAUSTED_MIN_WRITE`), permanently write-fencing
    // the exhausted volume without ever failing tenant-wide revocation with `ENOSPC`.
    let next_epoch_u64 = u64::from(meta.key_epoch) + 1;
    let new_min_write_u64 = cur_min_write_u64.max(next_epoch_u64);
    let ts = auth::now();
    let rev_set: HashSet<&str> = revoked_recipient_kids.iter().map(String::as_str).collect();

    if reason == RevocationReason::MemberRemoved {
        if idempotent_skip {
            let all_done = revoked_recipient_kids.iter().all(|kid| {
                is_kid_revoked(db, v, kid)
                    && !is_kid_pending_rotation(db, v, kid)
                    && number(
                        db,
                        "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                        vec![text(&v.0), text(kid)],
                    )
                    .is_none()
                    && number(
                        db,
                        "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND replacement_recipient_kid_hex = ? LIMIT 1",
                        vec![text(&v.0), text(kid)],
                    )
                    .is_none()
            });
            if all_done {
                return Ok((meta, false));
            }
        }
        // Phase 2 (#133): only fence writes (`rekey_required = true`) when a revoked key actually
        // holds an active wrap (or pending rotation handoff wrap) on this volume. Removing an
        // unapproved org member still records the revocation tombstone without blocking writers.
        let had_active_wrap = revoked_recipient_kids.iter().any(|kid| {
            number(
                db,
                "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                vec![text(&v.0), text(kid)],
            )
            .is_some()
                || number(
                    db,
                    "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND (old_recipient_kid_hex = ? OR replacement_recipient_kid_hex = ?) LIMIT 1",
                    vec![text(&v.0), text(kid), text(kid)],
                )
                .is_some()
        });
        let any_new_revocation = revoked_recipient_kids
            .iter()
            .any(|kid| !is_kid_revoked(db, v, kid));
        if had_active_wrap || wrap_count(db, v) > 0 {
            if let Some((lin, ep)) = resolve_active_wrap_epoch(db, v, &meta) {
                set_active_wrap_epoch(db, v, &lin, ep);
            }
            mark_volume_wraps_initialized(db, v);
        }
        for kid in revoked_recipient_kids {
            let kid_had = kid_has_wrap_or_handoff(db, v, kid);
            record_revoked_kid(db, v, kid, ts, kid_had);
            db.run(
                "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "UPDATE volume_pending_rotation_handoffs SET replacement_recipient_kid_hex = NULL WHERE volume_id = ? AND replacement_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
        }
        if had_active_wrap {
            meta.rekey_required = true;
            meta.min_write_epoch = u32::try_from(new_min_write_u64).unwrap_or(u32::MAX);
            save_encryption_meta_u64(db, v, &meta, new_min_write_u64)?;
        }
        return Ok((meta, had_active_wrap || any_new_revocation));
    }

    // `RevocationReason::IdentityRotation`: update any chained pending handoff replacement pointer.
    let mut chained_updated = false;
    if let Some(repl) = replacement_recipient_kid {
        for old_kid in revoked_recipient_kids {
            if number(
                db,
                "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND replacement_recipient_kid_hex = ? LIMIT 1",
                vec![text(&v.0), text(old_kid)],
            )
            .is_some()
            {
                db.run(
                    "UPDATE volume_pending_rotation_handoffs SET replacement_recipient_kid_hex = ? \
                     WHERE volume_id = ? AND replacement_recipient_kid_hex = ?",
                    vec![text(repl), text(&v.0), text(old_kid)],
                );
                chained_updated = true;
            }
        }
    }

    if idempotent_skip && !chained_updated {
        let all_done = revoked_recipient_kids.iter().all(|kid| {
            let revoked_clean = is_kid_revoked(db, v, kid)
                && !is_kid_pending_rotation(db, v, kid)
                && number(
                    db,
                    "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                    vec![text(&v.0), text(kid)],
                )
                .is_none();
            let pending_clean = meta.rekey_required
                && is_kid_pending_rotation(db, v, kid)
                && string(
                    db,
                    "SELECT replacement_recipient_kid_hex v FROM volume_pending_rotation_handoffs \
                     WHERE volume_id = ? AND old_recipient_kid_hex = ? AND replacement_recipient_kid_hex IS NOT NULL",
                    vec![text(&v.0), text(kid)],
                )
                .as_deref()
                    == replacement_recipient_kid;
            revoked_clean || pending_clean
        });
        if all_done {
            return Ok((meta, false));
        }
    }

    #[derive(Deserialize)]
    struct ActiveWrapInfo {
        origin_lineage_id: String,
        key_epoch: u32,
        recipient_kid_hex: String,
        pending_rotation_handoff: u8,
    }
    let all_wraps = db.rows::<ActiveWrapInfo>(
        "SELECT origin_lineage_id, key_epoch, recipient_kid_hex, pending_rotation_handoff \
         FROM volume_dek_wraps w \
         WHERE w.volume_id = ?1 \
           AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex)",
        vec![text(&v.0)],
    );
    // H9: Pin and evaluate active holders/writers strictly against the single authoritative
    // `(origin_lineage_id, key_epoch)` (current lineage epoch, or inherited fork epoch before
    // first child rotation) — NEVER counting historical-epoch writers as active remaining writers!
    let active_epoch = resolve_active_wrap_epoch(db, v, &meta);
    if let Some((ref lin, ep)) = active_epoch {
        set_active_wrap_epoch(db, v, lin, ep);
    }
    let writer_set: Option<HashSet<&str>> =
        writer_policy.filter(|wp| wp.caller_can_write).map(|wp| {
            wp.writer_recipient_kids
                .iter()
                .map(String::as_str)
                .collect()
        });
    let mut has_cur_rev = false;
    let mut rem_cur_active = 0usize;
    let mut rem_cur_active_writers = 0usize;
    let mut has_any_rev = false;
    let mut has_repl_cur = false;
    for wrow in &all_wraps {
        let in_rev = rev_set.contains(wrow.recipient_kid_hex.as_str());
        let is_cur = active_epoch
            .as_ref()
            .is_some_and(|(lin, ep)| wrow.origin_lineage_id == *lin && wrow.key_epoch == *ep);
        if in_rev {
            has_any_rev = true;
            if is_cur {
                has_cur_rev = true;
            }
        } else if wrow.pending_rotation_handoff == 0 && is_cur {
            rem_cur_active += 1;
            if replacement_recipient_kid == Some(wrow.recipient_kid_hex.as_str()) {
                has_repl_cur = true;
            }
            if writer_set
                .as_ref()
                .is_some_and(|ws| ws.contains(wrow.recipient_kid_hex.as_str()))
            {
                rem_cur_active_writers += 1;
            }
        }
    }
    let no_remaining_wraps = has_cur_rev && rem_cur_active == 0;
    // Handoff completeness: never delete the rotating sole current-epoch writer's old wrap just
    // because a read-only viewer or a historical-epoch writer holds a wrap — retain
    // `pending_rotation_handoff = 1` whenever zero remaining active current-epoch non-revoked
    // wraps belong to a principal with write permission.
    let no_remaining_writer_wraps = if force_sole_writer {
        has_cur_rev && !has_repl_cur
    } else if writer_set.is_some() {
        has_cur_rev && rem_cur_active_writers == 0
    } else {
        false
    };
    let would_strand = no_remaining_wraps || no_remaining_writer_wraps;

    let any_new_revocation = revoked_recipient_kids
        .iter()
        .any(|kid| !is_kid_revoked(db, v, kid));
    if has_any_rev || !all_wraps.is_empty() {
        mark_volume_wraps_initialized(db, v);
    }
    for kid in revoked_recipient_kids {
        let kid_has_wrap = all_wraps.iter().any(|wrow| wrow.recipient_kid_hex == *kid);
        if would_strand && kid_has_wrap {
            db.run(
                "UPDATE volume_dek_wraps SET pending_rotation_handoff = 1 \
                 WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "INSERT OR REPLACE INTO volume_pending_rotation_handoffs(volume_id, old_recipient_kid_hex, replacement_recipient_kid_hex, flagged_at) \
                 VALUES(?, ?, ?, ?)",
                vec![
                    text(&v.0),
                    text(kid),
                    replacement_recipient_kid.into(),
                    int(ts),
                ],
            );
        } else {
            let kid_had = kid_has_wrap || kid_has_wrap_or_handoff(db, v, kid);
            record_revoked_kid(db, v, kid, ts, kid_had);
            db.run(
                "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
        }
    }
    if has_any_rev || chained_updated {
        meta.rekey_required = true;
        meta.min_write_epoch = u32::try_from(new_min_write_u64).unwrap_or(u32::MAX);
        save_encryption_meta_u64(db, v, &meta, new_min_write_u64)?;
    }
    Ok((meta, has_any_rev || chained_updated || any_new_revocation))
}

pub(super) fn apply_revoke_on_volume(
    db: &mut Db,
    v: &VolumeId,
    revoked_recipient_kids: &[String],
) -> VResult<VolumeEncryptionMeta> {
    apply_revoke_on_volume_with_reason(
        db,
        v,
        revoked_recipient_kids,
        RevocationReason::MemberRemoved,
        None,
        false,
        None,
        false,
    )
    .map(|(m, _)| m)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HandoffApply {
    Applied,
    AlreadyDone,
    NotApplicable,
}

pub(super) enum HandoffCheck {
    Ready(VolumeEncryptionMeta),
    AlreadyDone,
    NotApplicable,
}

pub(super) fn validate_rotation_handoff_for_volume(
    db: &Db,
    handoff: &VolumeHandoffCmd,
    revoked_kids: &[String],
    replacement_kid: Option<&str>,
    granter_dsa_pks_b64: &[String],
    iam_allowed_kids: Option<&[String]>,
) -> VResult<HandoffCheck> {
    let v = &handoff.volume_id;
    validate_volume(v)?;
    let update = &handoff.update;
    let Some((meta, min_write_epoch_u64)) = load_encryption_meta_u64(db, v)? else {
        return Ok(HandoffCheck::NotApplicable);
    };
    if !meta.mode.is_encrypted() {
        return Ok(HandoffCheck::NotApplicable);
    }
    if meta.origin_lineage_id != update.origin_lineage_id {
        return Err(Errno::ESTALE);
    }
    let all_revoked = !revoked_kids.is_empty()
        && revoked_kids.iter().all(|k| {
            is_kid_revoked(db, v, k)
                && number(
                    db,
                    "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                    vec![text(&v.0), text(k)],
                )
                .is_none()
        });
    if all_revoked && meta.key_epoch >= update.new_key_epoch {
        return Ok(HandoffCheck::AlreadyDone);
    }
    let has_own_wraps = own_lineage_wrap_count(db, v, &meta.origin_lineage_id) > 0;
    let head_opt = match head(db, v) {
        Ok(h) => Some(h),
        Err(Errno::ENOENT) => None,
        Err(e) => return Err(e),
    };
    let head_epoch = head_opt.as_ref().map(|h| h.epoch).unwrap_or(0);
    let populated = head_opt.as_ref().is_some_and(|h| h.root != CasDigest::ZERO);
    let fork_seed = !has_own_wraps
        && head_epoch == 0
        && !meta.ancestor_lineages.is_empty()
        && meta.rekey_required
        && meta.key_epoch == KEY_EPOCH_INITIAL
        && min_write_epoch_u64 == u64::from(KEY_EPOCH_INITIAL) + 1
        && update.new_key_epoch == KEY_EPOCH_INITIAL;
    let Some(expected_next) = meta.key_epoch.checked_add(1) else {
        return Err(Errno::ESTALE);
    };
    if !fork_seed
        && (u64::from(update.new_key_epoch) < min_write_epoch_u64
            || update.new_key_epoch != expected_next)
    {
        return Err(Errno::ESTALE);
    }

    update.validate()?;
    if populated {
        validate_populated_handoff_keyring(&update.sealed_keyring)?;
    } else {
        validate_sealed_keyring_bytes(&update.sealed_keyring)?;
    }
    let mut allowed_vks = Vec::with_capacity(granter_dsa_pks_b64.len());
    for pk_b64 in granter_dsa_pks_b64 {
        if let Ok(pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
            pk_b64,
            "handoff_granter_dsa_pk_b64",
        ) {
            allowed_vks.push((pqc_auth::volume_key_id_hex(&pk), pk));
        }
    }
    if allowed_vks.is_empty() {
        return Err(Errno::EACCES);
    }
    let rev_set: HashSet<&str> = revoked_kids.iter().map(String::as_str).collect();
    let expected_lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    let mut expected_commit: Option<String> = None;
    let mut expected_granter_kid: Option<String> = None;
    let mut saw_replacement = replacement_kid.is_none();
    for stored in &update.wraps {
        if rev_set.contains(stored.recipient_kid_hex.as_str())
            || is_kid_revoked(db, v, &stored.recipient_kid_hex)
            || is_kid_pending_rotation(db, v, &stored.recipient_kid_hex)
        {
            return Err(Errno::EACCES);
        }
        if replacement_kid == Some(stored.recipient_kid_hex.as_str()) {
            saw_replacement = true;
        }
        let wrap: pqc_auth::DekWrapV2 =
            serde_json::from_str(&stored.wrap_json).map_err(|_| Errno::EINVAL)?;
        if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
            || wrap.origin_lineage_id_hex != expected_lineage_hex
            || wrap.key_epoch != stored.key_epoch
            || wrap.recipient_kid_hex != stored.recipient_kid_hex
            || wrap.granter_kid_hex != stored.granter_kid_hex
        {
            return Err(Errno::EINVAL);
        }
        match &expected_granter_kid {
            None => expected_granter_kid = Some(wrap.granter_kid_hex.clone()),
            Some(gk) if gk != &wrap.granter_kid_hex => return Err(Errno::EINVAL),
            Some(_) => {}
        }
        let (_, vk) = allowed_vks
            .iter()
            .find(|(kid, _)| kid == &wrap.granter_kid_hex)
            .ok_or(Errno::EACCES)?;
        pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, vk).map_err(|_| Errno::EACCES)?;
        match &expected_commit {
            None => expected_commit = Some(wrap.dek_commit_b64.clone()),
            Some(commit) if commit != &wrap.dek_commit_b64 => return Err(Errno::EINVAL),
            Some(_) => {}
        }
    }
    if !saw_replacement {
        return Err(Errno::EINVAL);
    }
    // Phase 2 (#133) approved-only rotation invariant:
    // 1. At least one non-revoked outgoing `revoked_kid` MUST hold an active wrap (or pending
    //    rotation handoff wrap / chained replacement) at the authoritative epoch on this volume
    //    before a handoff may rotate the DEK or admit `replacement_kid`.
    // 2. Fail closed when `iam_allowed_kids` is absent (`None`) on any initialized volume.
    // 3. Every submitted recipient wrap must be either in `(existing_approved ∩ iam_allowed)` or
    //    the rotating user's own `replacement_kid` (in `iam_allowed` on `Apply`; at most 1 staged
    //    replacement kid on pre-rotation `Stage`).
    // 4. Strict-subset check: every holder in `(existing_approved ∩ iam_allowed)` MUST receive a
    //    wrap so approved co-holders are never silently dropped (`ESTALE`).
    let holders = active_wrap_holders_db(db, v, None)?;
    if !outgoing_kid_holds_current_wrap(db, v, &meta, &holders, revoked_kids) {
        return Err(Errno::EACCES);
    }
    let Some(iam_slice) = iam_allowed_kids else {
        return Err(Errno::EACCES);
    };
    let iam_set: HashSet<&str> = iam_slice.iter().map(String::as_str).collect();
    let existing_approved: HashSet<&str> = holders
        .active_kids
        .iter()
        .chain(holders.pending_replacement_kids.iter())
        .map(String::as_str)
        .filter(|kid| !rev_set.contains(kid))
        .collect();
    let mut submitted_recipients: HashSet<&str> = HashSet::with_capacity(update.wraps.len());
    let mut staged_new_count = 0usize;
    for stored in &update.wraps {
        let kid = stored.recipient_kid_hex.as_str();
        submitted_recipients.insert(kid);
        if existing_approved.contains(kid) {
            if !iam_set.contains(kid) {
                return Err(Errno::EACCES);
            }
            continue;
        }
        match replacement_kid {
            Some(repl) if repl == kid => {
                if !iam_set.contains(kid) {
                    return Err(Errno::EACCES);
                }
            }
            Some(_) => return Err(Errno::EACCES),
            None => {
                // During pre-rotation `Stage`, the rotating user's future replacement key is not
                // yet committed to `user_pqc_keys` (so it is absent from `iam_set`); allow at most
                // one such staged key and verify it matches `replacement_kid` (and `iam_set`) on
                // final `Apply`.
                staged_new_count += 1;
                if staged_new_count > 1 {
                    return Err(Errno::EACCES);
                }
            }
        }
    }
    for req_kid in &existing_approved {
        if iam_set.contains(req_kid) && !submitted_recipients.contains(req_kid) {
            return Err(Errno::ESTALE);
        }
    }
    Ok(HandoffCheck::Ready(meta))
}

/// Apply one pre-signed identity-rotation `KeyEpochUpdate` handoff targeting `replacement_kid`.
/// Returns `Ok(HandoffApply::Applied)` when the handoff mutated the volume, `AlreadyDone` if it
/// was already applied idempotently (no checkpoint bump needed), `NotApplicable` if the volume was
/// absent or unencrypted, and `Err(EINVAL | EACCES | ESTALE)` when the handoff fails permanent
/// validation (incompatible epoch/lineage, revoked co-recipient, bad signature, empty keyring on a
/// populated volume, or malformed wrap/keyring) so the caller records it in `skipped_handoffs` and
/// still applies the volume's non-stranding `IdentityRotation` revocation without deadlocking the
/// tenant outbox.
pub(super) fn apply_rotation_handoff(
    db: &mut Db,
    handoff: &VolumeHandoffCmd,
    revoked_kids: &[String],
    replacement_kid: Option<&str>,
    granter_dsa_pks_b64: &[String],
    iam_allowed_kids: Option<&[String]>,
) -> VResult<HandoffApply> {
    let mut meta = match validate_rotation_handoff_for_volume(
        db,
        handoff,
        revoked_kids,
        replacement_kid,
        granter_dsa_pks_b64,
        iam_allowed_kids,
    )? {
        HandoffCheck::Ready(m) => m,
        HandoffCheck::AlreadyDone => return Ok(HandoffApply::AlreadyDone),
        HandoffCheck::NotApplicable => return Ok(HandoffApply::NotApplicable),
    };
    let v = &handoff.volume_id;
    let update = &handoff.update;
    save_key_epoch_update(db, v, update);
    let ts = auth::now();
    for kid in revoked_kids {
        db.run(
            "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&v.0), text(kid)],
        );
        record_revoked_kid(db, v, kid, ts, true);
        db.run(
            "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
            vec![text(&v.0), text(kid)],
        );
        db.run(
            "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
            vec![text(&v.0), text(kid)],
        );
    }
    // B2: Only clear the rotating user's own `revoked_kids` (deleted above). Never call
    // `purge_pending_rotation_handoffs` here so other recipients' `pending_rotation_handoff = 1`
    // recovery wraps remain intact until they complete their own rotation recovery!
    meta.key_epoch = update.new_key_epoch;
    meta.min_write_epoch = update.new_key_epoch;
    meta.rekey_required = false;
    meta.validate()?;
    save_encryption_meta(db, v, &meta)?;
    Ok(HandoffApply::Applied)
}

pub(super) fn validate_rotation_handoffs_cmd(cmd: &RotationHandoffsCmd) -> VResult<()> {
    if cmd.handoffs.len() > 256 {
        return Err(Errno::EINVAL);
    }
    if cmd.handoff_granter_dsa_pks_b64.is_empty() {
        return Err(Errno::EINVAL);
    }
    for kid in &cmd.old_recipient_kids {
        if !w::is_valid_key_id_hex(kid) {
            return Err(Errno::EINVAL);
        }
    }
    if let Some(ref repl) = cmd.replacement_recipient_kid
        && !w::is_valid_key_id_hex(repl)
    {
        return Err(Errno::EINVAL);
    }
    match cmd.mode {
        RotationHandoffsMode::Stage => {
            if cmd.old_recipient_kids.len() != 1 || cmd.replacement_recipient_kid.is_some() {
                return Err(Errno::EINVAL);
            }
        }
        RotationHandoffsMode::Apply => {
            if cmd.old_recipient_kids.is_empty() {
                return Err(Errno::EACCES);
            }
            if cmd.replacement_recipient_kid.is_none() {
                return Err(Errno::EINVAL);
            }
        }
    }
    let mut seen = HashSet::with_capacity(cmd.handoffs.len());
    for h in &cmd.handoffs {
        validate_volume(&h.volume_id)?;
        if let Some(ref rt) = h.raw_tenant
            && (rt.is_empty() || rt != &cmd.tenant)
        {
            return Err(Errno::EINVAL);
        }
        if !seen.insert(h.volume_id.0.as_str()) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

pub(super) fn is_rotation_already_completed_for_volume(
    db: &Db,
    v: &VolumeId,
    old_kids: &[String],
    repl_kid: &str,
    expected_lineage: Option<&LineageId>,
    min_key_epoch: Option<u32>,
) -> VResult<bool> {
    if old_kids.is_empty() {
        return Ok(false);
    }
    let Some(meta) = load_encryption_meta(db, v)? else {
        return Ok(false);
    };
    if !meta.mode.is_encrypted() {
        return Ok(false);
    }
    if let Some(lin) = expected_lineage
        && &meta.origin_lineage_id != lin
    {
        return Ok(false);
    }
    if let Some(ep) = min_key_epoch
        && meta.key_epoch < ep
    {
        return Ok(false);
    }
    let any_old_revoked_clean = old_kids.iter().any(|k| {
        is_kid_revoked(db, v, k)
            && !is_kid_pending_rotation(db, v, k)
            && number(
                db,
                "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                vec![text(&v.0), text(k)],
            )
            .is_none()
    });
    if !any_old_revoked_clean {
        return Ok(false);
    }
    let has_active_repl = number(
        db,
        "SELECT 1 n FROM volume_dek_wraps \
         WHERE volume_id = ? AND recipient_kid_hex = ? AND pending_rotation_handoff = 0 LIMIT 1",
        vec![text(&v.0), text(repl_kid)],
    )
    .is_some();
    Ok(has_active_repl)
}

#[allow(dead_code)]
pub(super) fn apply_rotation_handoffs_cmd(
    db: &mut Db,
    cmd: &RotationHandoffsCmd,
) -> VResult<RotationHandoffsOutcome> {
    apply_rotation_handoffs_cmd_with_iam(db, cmd, None)
}

pub(super) fn apply_rotation_handoffs_cmd_with_iam(
    db: &mut Db,
    cmd: &RotationHandoffsCmd,
    iam_by_vol: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> VResult<RotationHandoffsOutcome> {
    validate_rotation_handoffs_cmd(cmd)?;
    let mut outcome = RotationHandoffsOutcome::default();
    match cmd.mode {
        RotationHandoffsMode::Stage => {
            let old_kid = &cmd.old_recipient_kids[0];
            let granters_json = json(&cmd.handoff_granter_dsa_pks_b64)?;
            let ts = auth::now();
            for h in &cmd.handoffs {
                let vol_iam = iam_by_vol.and_then(|m| m.get(&h.volume_id.0).map(Vec::as_slice));
                match validate_rotation_handoff_for_volume(
                    db,
                    h,
                    &cmd.old_recipient_kids,
                    None,
                    &cmd.handoff_granter_dsa_pks_b64,
                    vol_iam,
                )? {
                    HandoffCheck::Ready(_) => {
                        let upd_json = json(&h.update)?;
                        let raw_tenant = h.raw_tenant.as_deref().unwrap_or("");
                        let digest_hex = auth::rotate_identity_handoff_item_sha384_hex(
                            &auth::RotateHandoffDigestItem {
                                tenant: h.raw_tenant.as_deref(),
                                volume_id: &h.volume_id.0,
                                update: &h.update,
                            },
                        )
                        .map_err(|_| Errno::EINVAL)?;
                        db.run(
                            "INSERT OR REPLACE INTO volume_staged_rotation_handoffs(\
                                volume_id, old_recipient_kid_hex, update_json, granter_dsa_pks_json, \
                                staged_at, raw_tenant, handoff_sha384_hex\
                             ) VALUES(?, ?, ?, ?, ?, ?, ?)",
                            vec![
                                text(&h.volume_id.0),
                                text(old_kid),
                                text(&upd_json),
                                text(&granters_json),
                                int(ts),
                                text(raw_tenant),
                                text(&digest_hex),
                            ],
                        );
                        outcome.staged += 1;
                        outcome.staged_items.push(auth::StagedHandoffDigest {
                            tenant: h.raw_tenant.clone(),
                            volume_id: h.volume_id.0.clone(),
                            handoff_sha384_hex: digest_hex,
                        });
                    }
                    HandoffCheck::AlreadyDone => outcome.already_done += 1,
                    HandoffCheck::NotApplicable => {}
                }
            }
        }
        RotationHandoffsMode::Apply => {
            let Some(repl_kid) = cmd.replacement_recipient_kid.as_deref() else {
                return Err(Errno::EINVAL);
            };
            for h in &cmd.handoffs {
                // B2: Require an active matching `volume_pending_rotation_handoffs` row so an
                // ordinary writer with no pending rotation can NEVER advance epochs without a
                // writer lease (still permitting idempotent replay of an already-applied handoff).
                let matching_old_kids: Vec<String> = cmd
                    .old_recipient_kids
                    .iter()
                    .filter(|old_kid| {
                        number(
                            db,
                            "SELECT 1 n FROM volume_pending_rotation_handoffs \
                             WHERE volume_id = ? AND old_recipient_kid_hex = ? \
                               AND replacement_recipient_kid_hex = ? LIMIT 1",
                            vec![text(&h.volume_id.0), text(old_kid), text(repl_kid)],
                        )
                        .is_some()
                    })
                    .cloned()
                    .collect();
                if matching_old_kids.is_empty() {
                    if is_rotation_already_completed_for_volume(
                        db,
                        &h.volume_id,
                        &cmd.old_recipient_kids,
                        repl_kid,
                        Some(&h.update.origin_lineage_id),
                        Some(h.update.new_key_epoch),
                    )? {
                        outcome.already_done += 1;
                        continue;
                    }
                    return Err(Errno::EACCES);
                }
                let vol_iam = iam_by_vol.and_then(|m| m.get(&h.volume_id.0).map(Vec::as_slice));
                match apply_rotation_handoff(
                    db,
                    h,
                    &matching_old_kids,
                    Some(repl_kid),
                    &cmd.handoff_granter_dsa_pks_b64,
                    vol_iam,
                ) {
                    Ok(HandoffApply::Applied) => outcome.applied += 1,
                    Ok(HandoffApply::AlreadyDone) => outcome.already_done += 1,
                    Ok(HandoffApply::NotApplicable) => {}
                    Err(e @ (Errno::EINVAL | Errno::EACCES | Errno::ESTALE | Errno::ENOSPC)) => {
                        outcome.skipped_handoffs.push(SkippedRotationHandoff {
                            volume_id: h.volume_id.0.clone(),
                            errno: format!("{e:?}"),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(outcome)
}

#[allow(dead_code)]
pub(super) fn apply_revoke_member_keys_cmd(
    db: &mut Db,
    cmd: &RevokeMemberKeysCmd,
) -> VResult<RevokeMemberKeysOutcome> {
    apply_revoke_member_keys_cmd_with_iam(db, cmd, None)
}

pub(super) fn apply_revoke_member_keys_cmd_with_iam(
    db: &mut Db,
    cmd: &RevokeMemberKeysCmd,
    iam_by_vol: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> VResult<RevokeMemberKeysOutcome> {
    validate_revoke_member_keys_cmd(cmd)?;
    let excluded: HashSet<&str> = cmd
        .exclude_volume_ids
        .iter()
        .map(|v| v.0.as_str())
        .collect();
    let is_excluded = |vid: &str| {
        excluded.contains(vid) || (cmd.exclude_sysroot_prefix && vid.starts_with("sr_"))
    };
    let mut handled_vols: HashSet<String> = HashSet::new();
    let mut outcome = RevokeMemberKeysOutcome::default();
    if cmd.reason == RevocationReason::IdentityRotation {
        for h in &cmd.handoffs {
            if let Some(ref target) = cmd.volume_id
                && target != &h.volume_id
            {
                continue;
            }
            if is_excluded(h.volume_id.0.as_str()) {
                continue;
            }
            for old_kid in &cmd.revoked_recipient_kids {
                db.run(
                    "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                    vec![text(&h.volume_id.0), text(old_kid)],
                );
            }
            let vol_iam = iam_by_vol.and_then(|m| m.get(&h.volume_id.0).map(Vec::as_slice));
            match apply_rotation_handoff(
                db,
                h,
                &cmd.revoked_recipient_kids,
                cmd.replacement_recipient_kid.as_deref(),
                &cmd.handoff_granter_dsa_pks_b64,
                vol_iam,
            ) {
                Ok(HandoffApply::Applied) => {
                    handled_vols.insert(h.volume_id.0.clone());
                    outcome.revoked_volumes += 1;
                }
                Ok(HandoffApply::AlreadyDone) => {
                    handled_vols.insert(h.volume_id.0.clone());
                }
                Ok(HandoffApply::NotApplicable) => {}
                Err(e @ (Errno::EINVAL | Errno::EACCES | Errno::ESTALE | Errno::ENOSPC)) => {
                    // Permanent per-volume handoff rejection: skip applying this handoff, record
                    // it in `skipped_handoffs`, and fall through so this volume STILL receives
                    // `IdentityRotation` revocation (keeping `pending_rotation_handoff = 1` for
                    // sole-owner/sole-writer populated volumes) without aborting unrelated volumes
                    // or sticking the tenant revocation outbox.
                    outcome.skipped_handoffs.push(SkippedRotationHandoff {
                        volume_id: h.volume_id.0.clone(),
                        errno: format!("{e:?}"),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        // Apply ONLY pre-staged rotation handoffs explicitly authorized in
        // `cmd.expected_staged_handoffs` whose recomputed canonical SHA-384 matches in constant
        // time (blocking replaced/injected/tampered staged keyrings).
        #[derive(Deserialize)]
        struct StagedRow {
            old_recipient_kid_hex: String,
            update_json: String,
            granter_dsa_pks_json: String,
            #[serde(default)]
            raw_tenant: String,
            #[serde(default)]
            handoff_sha384_hex: String,
        }
        let rev_set: HashSet<&str> = cmd
            .revoked_recipient_kids
            .iter()
            .map(String::as_str)
            .collect();
        for expected in &cmd.expected_staged_handoffs {
            if let Some(ref target) = cmd.volume_id
                && target.0 != expected.volume_id
            {
                continue;
            }
            if is_excluded(expected.volume_id.as_str()) {
                continue;
            }
            let matching_rows: Vec<StagedRow> = db
                .rows::<StagedRow>(
                    "SELECT old_recipient_kid_hex, update_json, granter_dsa_pks_json, raw_tenant, handoff_sha384_hex \
                     FROM volume_staged_rotation_handoffs \
                     WHERE volume_id = ? ORDER BY old_recipient_kid_hex",
                    vec![text(&expected.volume_id)],
                )
                .into_iter()
                .filter(|r| rev_set.contains(r.old_recipient_kid_hex.as_str()))
                .collect();
            for r in &matching_rows {
                db.run(
                    "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                    vec![text(&expected.volume_id), text(&r.old_recipient_kid_hex)],
                );
            }
            if handled_vols.contains(&expected.volume_id) {
                continue;
            }
            let Some(repl_kid) = cmd.replacement_recipient_kid.as_deref() else {
                outcome.skipped_handoffs.push(SkippedRotationHandoff {
                    volume_id: expected.volume_id.clone(),
                    errno: "EINVAL".into(),
                });
                continue;
            };
            let vol_id = VolumeId(expected.volume_id.clone());
            if matching_rows.is_empty() {
                if is_rotation_already_completed_for_volume(
                    db,
                    &vol_id,
                    &cmd.revoked_recipient_kids,
                    repl_kid,
                    None,
                    None,
                )? {
                    handled_vols.insert(expected.volume_id.clone());
                } else {
                    outcome.skipped_handoffs.push(SkippedRotationHandoff {
                        volume_id: expected.volume_id.clone(),
                        errno: "ENOENT".into(),
                    });
                }
                continue;
            }
            let expected_raw_tenant = expected.tenant.as_deref().unwrap_or("");
            let mut verified_pair: Option<(w::KeyEpochUpdate, Vec<String>)> = None;
            let mut mismatch_errno = "EACCES";
            for row in matching_rows {
                let (Ok(update), Ok(granters)) = (
                    serde_json::from_str::<w::KeyEpochUpdate>(&row.update_json),
                    serde_json::from_str::<Vec<String>>(&row.granter_dsa_pks_json),
                ) else {
                    mismatch_errno = "EINVAL";
                    continue;
                };
                if row.raw_tenant != expected_raw_tenant {
                    mismatch_errno = "EACCES";
                    continue;
                }
                let Ok(recomputed) =
                    auth::rotate_identity_handoff_item_sha384_hex(&auth::RotateHandoffDigestItem {
                        tenant: expected.tenant.as_deref(),
                        volume_id: &expected.volume_id,
                        update: &update,
                    })
                else {
                    mismatch_errno = "EINVAL";
                    continue;
                };
                if !auth::ct_eq_secret(
                    recomputed.as_bytes(),
                    expected.handoff_sha384_hex.as_bytes(),
                ) {
                    mismatch_errno = "EACCES";
                    continue;
                }
                if !row.handoff_sha384_hex.is_empty()
                    && !auth::ct_eq_secret(recomputed.as_bytes(), row.handoff_sha384_hex.as_bytes())
                {
                    mismatch_errno = "EACCES";
                    continue;
                }
                if !update.wraps.iter().any(|w| w.recipient_kid_hex == repl_kid) {
                    mismatch_errno = "EINVAL";
                    continue;
                }
                verified_pair = Some((update, granters));
                break;
            }
            let Some((update, mut granters)) = verified_pair else {
                outcome.skipped_handoffs.push(SkippedRotationHandoff {
                    volume_id: expected.volume_id.clone(),
                    errno: mismatch_errno.into(),
                });
                continue;
            };
            for pk in &cmd.handoff_granter_dsa_pks_b64 {
                if !granters.contains(pk) {
                    granters.push(pk.clone());
                }
            }
            let staged_cmd = VolumeHandoffCmd {
                volume_id: vol_id,
                update,
                raw_tenant: expected.tenant.clone().filter(|t| !t.is_empty()),
            };
            let vol_iam =
                iam_by_vol.and_then(|m| m.get(&staged_cmd.volume_id.0).map(Vec::as_slice));
            match apply_rotation_handoff(
                db,
                &staged_cmd,
                &cmd.revoked_recipient_kids,
                Some(repl_kid),
                &granters,
                vol_iam,
            ) {
                Ok(HandoffApply::Applied) => {
                    handled_vols.insert(expected.volume_id.clone());
                    outcome.revoked_volumes += 1;
                }
                Ok(HandoffApply::AlreadyDone) => {
                    handled_vols.insert(expected.volume_id.clone());
                }
                Ok(HandoffApply::NotApplicable) => {}
                Err(e @ (Errno::EINVAL | Errno::EACCES | Errno::ESTALE | Errno::ENOSPC)) => {
                    outcome.skipped_handoffs.push(SkippedRotationHandoff {
                        volume_id: expected.volume_id.clone(),
                        errno: format!("{e:?}"),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        if cmd.defer_tenant_sweep {
            return Ok(outcome);
        }
        // Discard any remaining unreferenced/leftover staged handoffs for `revoked_recipient_kids`
        // WITHOUT applying them (only PoP-bound `expected_staged_handoffs` may be applied).
        #[derive(Deserialize)]
        struct StagedKeyRow {
            volume_id: String,
            old_recipient_kid_hex: String,
        }
        let leftover = db.rows::<StagedKeyRow>(
            "SELECT volume_id, old_recipient_kid_hex FROM volume_staged_rotation_handoffs \
             ORDER BY volume_id, old_recipient_kid_hex",
            vec![],
        );
        for row in leftover {
            if !rev_set.contains(row.old_recipient_kid_hex.as_str()) {
                continue;
            }
            if let Some(ref target) = cmd.volume_id
                && target.0 != row.volume_id
            {
                continue;
            }
            if is_excluded(row.volume_id.as_str()) {
                continue;
            }
            db.run(
                "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&row.volume_id), text(&row.old_recipient_kid_hex)],
            );
        }
    }
    let sole_writer_set: HashSet<&str> = cmd
        .sole_writer_volume_ids
        .iter()
        .map(String::as_str)
        .collect();
    let targets = if let Some(v) = cmd.volume_id.as_ref() {
        let exists = load_encryption_meta(db, v)?.is_some() || head(db, v).is_ok();
        if exists {
            vec![v.0.clone()]
        } else {
            Vec::new()
        }
    } else {
        strings(
            db,
            "SELECT volume_id v FROM volume_encryption WHERE mode = 'encrypted' \
             UNION SELECT volume v FROM volumes WHERE volume NOT IN (SELECT volume_id FROM volume_encryption)",
            vec![],
        )
    };
    for id in targets {
        if handled_vols.contains(&id) || is_excluded(id.as_str()) {
            continue;
        }
        let vol = VolumeId(id);
        let meta = match load_encryption_meta(db, &vol)? {
            Some(m) if !m.mode.is_encrypted() => continue,
            Some(m) => m,
            None => ensure_volume_encryption(db, &vol)?,
        };
        let has_data_or_wraps = wrap_count(db, &vol) > 0
            || number(
                db,
                "SELECT 1 n FROM volumes WHERE volume = ?",
                vec![text(&vol.0)],
            )
            .is_some();
        if has_data_or_wraps || cmd.volume_id.is_some() {
            let vol_writer_policy = cmd.writer_policy.as_ref().map(|p| p.for_volume(&vol.0));
            let force_sole_writer = sole_writer_set.contains(vol.0.as_str());
            let (_, changed) = apply_revoke_on_volume_with_reason(
                db,
                &vol,
                &cmd.revoked_recipient_kids,
                cmd.reason,
                cmd.replacement_recipient_kid.as_deref(),
                true,
                vol_writer_policy,
                force_sole_writer,
            )?;
            if changed {
                outcome.revoked_volumes += 1;
            }
        } else if meta.mode.is_encrypted() {
            // Fresh pre-initialized volume with no data/wraps yet: still record revoked kids so
            // epoch-1 initialization cannot wrap DEKs to a removed/rotated key.
            let ts = auth::now();
            let mut any_new = false;
            for kid in &cmd.revoked_recipient_kids {
                if !is_kid_revoked(db, &vol, kid) {
                    record_revoked_kid(db, &vol, kid, ts, false);
                    any_new = true;
                }
            }
            if any_new {
                outcome.revoked_volumes += 1;
            }
        }
    }
    Ok(outcome)
}

#[cfg(test)]
pub(super) fn apply_tenant_key_revocation(
    db: &mut Db,
    volume_id: Option<&VolumeId>,
    revoked_recipient_kids: &[String],
) -> VResult<usize> {
    apply_revoke_member_keys_cmd(
        db,
        &RevokeMemberKeysCmd {
            tenant: String::new(),
            volume_id: volume_id.cloned(),
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: revoked_recipient_kids.to_vec(),
            reason: RevocationReason::MemberRemoved,
            replacement_recipient_kid: None,
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        },
    )
    .map(|o| o.revoked_volumes)
}

/// Zero-knowledge structural check of a canonical `COWK` v2 sealed `LineageKeyring` header.
/// Returns the declared number of `(lineage_id, key_epoch, dek)` entries (`0` when empty).
pub(crate) fn validate_sealed_keyring_bytes(bytes: &[u8]) -> VResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let max_len = KEYRING_MAX_BYTES.min(MAX_SEALED_KEYRING_BYTES);
    let min_len = KEYRING_FIXED_HEADER_BYTES + 4 + ENVELOPE_TAG_BYTES;
    if bytes.len() < min_len || bytes.len() > max_len {
        return Err(Errno::EINVAL);
    }
    if bytes[0..4] != KEYRING_MAGIC {
        return Err(Errno::EINVAL);
    }
    if bytes[4] != KEYRING_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let enc_len = u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]) as usize;
    if KEYRING_FIXED_HEADER_BYTES.checked_add(enc_len) != Some(bytes.len()) {
        return Err(Errno::EINVAL);
    }
    let entries_bytes = enc_len
        .checked_sub(4 + ENVELOPE_TAG_BYTES)
        .ok_or(Errno::EINVAL)?;
    if !entries_bytes.is_multiple_of(KEYRING_ENTRY_BYTES) {
        return Err(Errno::EINVAL);
    }
    Ok(entries_bytes / KEYRING_ENTRY_BYTES)
}

/// Reject empty (or zero-entry) `sealed_keyring` payloads on populated encrypted volume rotation
/// handoffs (`Errno::EINVAL`) so rotating a key epoch never orphans historical ciphertext DEKs.
pub(crate) fn validate_populated_handoff_keyring(bytes: &[u8]) -> VResult<usize> {
    if bytes.is_empty() {
        return Err(Errno::EINVAL);
    }
    let count = validate_sealed_keyring_bytes(bytes)?;
    if count == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(count)
}

pub(super) fn sealed_keyring_entry_count(
    db: &Db,
    v: &VolumeId,
    lineage: &LineageId,
    epoch: KeyEpoch,
) -> usize {
    let Some(b64) = string(
        db,
        "SELECT sealed_keyring v FROM volume_keyrings \
         WHERE volume_id = ? AND origin_lineage_id = ? AND key_epoch = ?",
        vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(epoch)],
    ) else {
        return 0;
    };
    let Ok(bytes) = STANDARD.decode(b64) else {
        return 0;
    };
    validate_sealed_keyring_bytes(&bytes).unwrap_or(0)
}

/// Returns `Some(entry_count)` strictly during an initial empty-volume `BeginReceive` restore
/// (no committed `volumes` row yet, `!meta.rekey_required`) whose `initial_epoch` registered a
/// multi-entry (`>= 2`) `COWK` v2 `sealed_keyring` carrying historical epochs / ancestor lineages.
pub(super) fn initial_receive_historical_cap(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> Option<usize> {
    if !meta.mode.is_encrypted() || meta.rekey_required || head(db, v).is_ok() {
        return None;
    }
    let count = sealed_keyring_entry_count(db, v, &meta.origin_lineage_id, meta.key_epoch);
    (count >= 2).then_some(count)
}

/// Verify every `StoredDekWrap` inside a `KeyEpochUpdate`:
/// - structural bounds & unique recipients (`update.validate()`),
/// - optional `COWK` v2 `sealed_keyring` outer framing,
/// - zero revoked `recipient_kid_hex` targets (`EACCES`),
/// - canonical `pqc_auth::DekWrapV2` JSON with exact `(origin_lineage_id, key_epoch,
///   recipient_kid_hex, granter_kid_hex)` parity,
/// - authenticated caller `ML-DSA-87` signature via `verify_volume_dek_wrap_v2_signature`
///   (rejecting keyless callers or mismatched/forged granter keys with `EACCES`),
/// - identical `dek_commit_b64` across all wraps in the update (anti-split-brain).
pub(super) fn verify_key_epoch_update(
    db: &Db,
    g: &Grant,
    v: &VolumeId,
    update: &w::KeyEpochUpdate,
    iam_allowed_kids: Option<&[String]>,
) -> VResult<()> {
    update.validate()?;
    validate_sealed_keyring_bytes(&update.sealed_keyring)?;
    let expected_lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    let mut expected_commit: Option<String> = None;
    let mut expected_granter_kid: Option<String> = None;
    let mut granter_kem_kid: Option<String> = None;
    for stored in &update.wraps {
        if is_kid_revoked(db, v, &stored.recipient_kid_hex)
            || is_kid_pending_rotation(db, v, &stored.recipient_kid_hex)
        {
            return Err(Errno::EACCES);
        }
        let wrap: pqc_auth::DekWrapV2 =
            serde_json::from_str(&stored.wrap_json).map_err(|_| Errno::EINVAL)?;
        if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
            || wrap.origin_lineage_id_hex != expected_lineage_hex
            || wrap.key_epoch != stored.key_epoch
            || wrap.recipient_kid_hex != stored.recipient_kid_hex
            || wrap.granter_kid_hex != stored.granter_kid_hex
        {
            return Err(Errno::EINVAL);
        }
        match &expected_granter_kid {
            None => expected_granter_kid = Some(wrap.granter_kid_hex.clone()),
            Some(gk) if gk != &wrap.granter_kid_hex => return Err(Errno::EINVAL),
            Some(_) => {}
        }
        let (caller_kem_kid, caller_vk) = g
            .caller_key_for_dsa(&wrap.granter_kid_hex)
            .ok_or(Errno::EACCES)?;
        if let Some(ref c_kem) = caller_kem_kid
            && is_kid_revoked(db, v, c_kem)
        {
            return Err(Errno::EACCES);
        }
        if granter_kem_kid.is_none() {
            granter_kem_kid = caller_kem_kid;
        }
        pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, &caller_vk)
            .map_err(|_| Errno::EACCES)?;
        match &expected_commit {
            None => expected_commit = Some(wrap.dek_commit_b64.clone()),
            Some(commit) if commit != &wrap.dek_commit_b64 => return Err(Errno::EINVAL),
            Some(_) => {}
        }
    }
    // Phase 2 (#133) approved-only recipient & caller-wrap enforcement:
    // - On truly uninitialized genesis (`wrap_count == 0 && !initialized`): caller-only
    //   (`g.has_caller_kem_kid`), intersected with `iam_allowed_kids` if supplied.
    // - Once initialized (including when the last holder was revoked and `wrap_count == 0`, and
    //   including forked children inheriting parent wraps):
    //   1. Fail closed if `iam_allowed_kids` is `None`.
    //   2. Require the signing caller (`granter_kid_hex`'s paired KEM key) to hold an active
    //      non-revoked wrap (or registered pending-rotation handoff replacement) at the current
    //      authoritative epoch (closest populated ancestor epoch on a freshly forked child).
    //   3. Require submitted recipients to match `(approved_existing ∩ iam_allowed)` EXACTLY:
    //      reject unapproved/non-IAM recipients (`EACCES`) and reject strict subsets that omit
    //      an approved remaining IAM-allowed holder (`ESTALE`).
    let holders = active_wrap_holders_db(db, v, None)?;
    if holders.is_uninitialized_genesis() {
        let iam_set: Option<HashSet<&str>> =
            iam_allowed_kids.map(|kids| kids.iter().map(String::as_str).collect());
        for stored in &update.wraps {
            let kid = stored.recipient_kid_hex.as_str();
            if let Some(ref iam) = iam_set
                && !iam.contains(kid)
            {
                return Err(Errno::EACCES);
            }
            if !g.has_caller_kem_kid(kid) {
                return Err(Errno::EACCES);
            }
        }
        return Ok(());
    }
    let Some(iam_slice) = iam_allowed_kids else {
        return Err(Errno::EACCES);
    };
    let iam_set: HashSet<&str> = iam_slice.iter().map(String::as_str).collect();
    let approved_existing: HashSet<&str> = holders
        .active_kids
        .iter()
        .chain(holders.pending_replacement_kids.iter())
        .map(String::as_str)
        .collect();
    if approved_existing.is_empty() {
        return Err(Errno::EACCES);
    }
    let Some(ref signer_kem_kid) = granter_kem_kid else {
        return Err(Errno::EACCES);
    };
    if !approved_existing.contains(signer_kem_kid.as_str()) {
        return Err(Errno::EACCES);
    }
    let required_recipients: HashSet<&str> = approved_existing
        .iter()
        .copied()
        .filter(|kid| iam_set.contains(kid))
        .collect();
    let mut submitted_recipients: HashSet<&str> = HashSet::with_capacity(update.wraps.len());
    for stored in &update.wraps {
        let kid = stored.recipient_kid_hex.as_str();
        if !required_recipients.contains(kid) {
            return Err(Errno::EACCES);
        }
        submitted_recipients.insert(kid);
    }
    if required_recipients
        .iter()
        .any(|kid| !submitted_recipients.contains(kid))
    {
        return Err(Errno::ESTALE);
    }
    Ok(())
}

pub(super) fn save_key_epoch_update(db: &mut Db, v: &VolumeId, update: &w::KeyEpochUpdate) {
    let lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    for stored in &update.wraps {
        db.run(
            "INSERT OR REPLACE INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
             VALUES(?, ?, ?, ?, ?, ?, 0)",
            vec![
                text(&v.0),
                text(&lineage_hex),
                int(stored.key_epoch),
                text(&stored.recipient_kid_hex),
                text(&stored.granter_kid_hex),
                text(&stored.wrap_json),
            ],
        );
    }
    if !update.wraps.is_empty() {
        mark_volume_wraps_initialized(db, v);
        set_active_wrap_epoch(db, v, &lineage_hex, update.new_key_epoch);
    }
    if !update.sealed_keyring.is_empty() {
        db.run(
            "INSERT OR REPLACE INTO volume_keyrings(volume_id, origin_lineage_id, key_epoch, sealed_keyring) \
             VALUES(?, ?, ?, ?)",
            vec![
                text(&v.0),
                text(&lineage_hex),
                int(update.new_key_epoch),
                text(&STANDARD.encode(&update.sealed_keyring)),
            ],
        );
    }
}

/// Validate a clean epoch-1 `KeyEpochUpdate` supplied to `Op::FactoryResetVolume` BEFORE
/// purging prior rows: enforces cryptographic lineage break (`sealed_keyring` strictly empty,
/// `new_key_epoch == 1`), caller-only genesis recipients intersected with `iam_allowed_kids`,
/// non-revoked recipient/granter kids, and verified `ML-DSA-87` `DekWrapV2` signatures.
pub(super) fn verify_factory_reset_initial_epoch(
    db: &Db,
    g: &Grant,
    v: &VolumeId,
    update: &w::KeyEpochUpdate,
    iam_allowed_kids: Option<&[String]>,
) -> VResult<()> {
    update.validate()?;
    if update.new_key_epoch != KEY_EPOCH_INITIAL {
        return Err(Errno::EINVAL);
    }
    if !update.sealed_keyring.is_empty() {
        return Err(Errno::EINVAL);
    }
    let expected_lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    let mut expected_commit: Option<String> = None;
    let mut expected_granter_kid: Option<String> = None;
    let iam_set: Option<HashSet<&str>> =
        iam_allowed_kids.map(|kids| kids.iter().map(String::as_str).collect());
    for stored in &update.wraps {
        if is_kid_revoked(db, v, &stored.recipient_kid_hex) {
            return Err(Errno::EACCES);
        }
        if let Some(ref iam) = iam_set
            && !iam.contains(stored.recipient_kid_hex.as_str())
        {
            return Err(Errno::EACCES);
        }
        if !g.has_caller_kem_kid(&stored.recipient_kid_hex) {
            return Err(Errno::EACCES);
        }
        let wrap: pqc_auth::DekWrapV2 =
            serde_json::from_str(&stored.wrap_json).map_err(|_| Errno::EINVAL)?;
        if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
            || wrap.origin_lineage_id_hex != expected_lineage_hex
            || wrap.key_epoch != stored.key_epoch
            || wrap.recipient_kid_hex != stored.recipient_kid_hex
            || wrap.granter_kid_hex != stored.granter_kid_hex
        {
            return Err(Errno::EINVAL);
        }
        match &expected_granter_kid {
            None => expected_granter_kid = Some(wrap.granter_kid_hex.clone()),
            Some(gk) if gk != &wrap.granter_kid_hex => return Err(Errno::EINVAL),
            Some(_) => {}
        }
        let (caller_kem_kid, caller_vk) = g
            .caller_key_for_dsa(&wrap.granter_kid_hex)
            .ok_or(Errno::EACCES)?;
        if let Some(ref c_kem) = caller_kem_kid
            && is_kid_revoked(db, v, c_kem)
        {
            return Err(Errno::EACCES);
        }
        pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, &caller_vk)
            .map_err(|_| Errno::EACCES)?;
        match &expected_commit {
            None => expected_commit = Some(wrap.dek_commit_b64.clone()),
            Some(commit) if commit != &wrap.dek_commit_b64 => return Err(Errno::EINVAL),
            Some(_) => {}
        }
    }
    Ok(())
}

/// Validate `COWP` v2 pack `key_epoch` and entries against a volume's encryption policy.
/// Shared between `PackGateway` upload verification and `StorageVolume` DO `Action::Seal`.
#[cfg(test)]
pub(crate) fn validate_pack_for_encryption(
    meta: &VolumeEncryptionMeta,
    key_epoch: KeyEpoch,
    entries: &[PackIndexEntry],
) -> VolResult<()> {
    validate_pack_for_encryption_with_restore(meta, key_epoch, entries, false)
}

#[cfg(test)]
pub(crate) fn validate_pack_for_encryption_with_restore(
    meta: &VolumeEncryptionMeta,
    key_epoch: KeyEpoch,
    entries: &[PackIndexEntry],
    allow_historical_restore: bool,
) -> VolResult<()> {
    validate_pack_for_encryption_with_lineage(
        meta,
        key_epoch,
        None,
        entries,
        allow_historical_restore,
    )
}

/// Validate `COWP` v2 pack `key_epoch`, optional declared `origin_lineage_id`, and entries against
/// a volume's encryption policy. Outside `allow_historical_restore` empty-volume receive, any
/// supplied `origin_lineage_id` MUST match `meta.origin_lineage_id` (H5-remote).
///
/// Note: `COWP` v2's 30-byte trailer header (`magic[4] || version[2] || key_epoch[4] ||
/// origin_lineage_id[16] || count[4]`, `crates/cowtree/src/pack.rs`) carries both `key_epoch` and
/// the authoritative `origin_lineage_id` (which is also bound inside AES-256-GCM AAD / HKDF), and
/// `Action::Seal` requires & records per-pack `origin_lineage_id` in `pack_epochs` to block
/// cross-lineage pack admission and re-sealing.
pub(crate) fn validate_pack_for_encryption_with_lineage(
    meta: &VolumeEncryptionMeta,
    key_epoch: KeyEpoch,
    origin_lineage_id: Option<LineageId>,
    entries: &[PackIndexEntry],
    allow_historical_restore: bool,
) -> VolResult<()> {
    match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            if key_epoch < KEY_EPOCH_INITIAL {
                return Err(Errno::EINVAL.into());
            }
            if let Some(lin) = origin_lineage_id {
                if lin.is_zero() {
                    return Err(Errno::EINVAL.into());
                }
                if !allow_historical_restore && lin != meta.origin_lineage_id {
                    return Err(Errno::EINVAL.into());
                }
            }
            for e in entries {
                validate_v2_pack_entry(e, key_epoch, Errno::EFBIG, Errno::EINVAL)?;
                if e.flags != PACK_FLAG_ENC_AES256GCM || e.raw_len != 0 {
                    return Err(Errno::EINVAL.into());
                }
            }
            let epoch_ok = if allow_historical_restore {
                // During initial empty-volume encrypted snapshot restore with a multi-entry
                // `sealed_keyring`, inherited ancestor-lineage packs carry the parent lineage's
                // independent `key_epoch >= 1` (which may exceed the child's `meta.key_epoch`).
                !meta.rekey_required
            } else {
                meta.allows_write_epoch(key_epoch)
            };
            if !epoch_ok {
                return Err(VolErr::rekey_required());
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if key_epoch != KEY_EPOCH_UNENCRYPTED || origin_lineage_id.is_some() {
                return Err(Errno::EINVAL.into());
            }
            for e in entries {
                validate_v2_pack_entry(e, key_epoch, Errno::EFBIG, Errno::EINVAL)?;
                if (e.flags & PACK_FLAG_ENC_AES256GCM) != 0 || e.flags != 0 || e.raw_len != e.len {
                    return Err(Errno::EINVAL.into());
                }
            }
        }
    }
    Ok(())
}

pub(super) fn validate_block_loc_for_mode(
    mode: VolumeEncryptionMode,
    loc: &BlockLoc,
) -> VResult<()> {
    loc.validate()?;
    match mode {
        VolumeEncryptionMode::Encrypted => {
            if loc.flags != PACK_FLAG_ENC_AES256GCM || loc.raw_len != 0 {
                return Err(Errno::EINVAL);
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if (loc.flags & PACK_FLAG_ENC_AES256GCM) != 0
                || loc.flags != 0
                || loc.raw_len != loc.len
            {
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok(())
}

pub(super) fn load_pack_epoch_and_lineage(
    db: &Db,
    pack_id: &str,
) -> VResult<Option<(KeyEpoch, Option<LineageId>)>> {
    #[derive(Deserialize)]
    struct PackEpochRow {
        #[serde(deserialize_with = "db::exact_u64")]
        key_epoch: u64,
        origin_lineage_id: Option<String>,
    }
    let Some(row) = db
        .rows::<PackEpochRow>(
            "SELECT CAST(key_epoch AS TEXT) key_epoch, origin_lineage_id FROM pack_epochs WHERE pack_id = ?",
            vec![text(pack_id)],
        )
        .pop()
    else {
        return Ok(None);
    };
    let ep = u32::try_from(row.key_epoch).map_err(|_| Errno::EIO)?;
    let lin = match row.origin_lineage_id.as_deref().filter(|s| !s.is_empty()) {
        Some(hex_str) => Some(lineage_id_from_hex(hex_str).map_err(|_| Errno::EIO)?),
        None => None,
    };
    Ok(Some((ep, lin)))
}

pub(super) fn verify_pack_epoch_for_commit(
    db: &Db,
    pack_id: &str,
    meta: &VolumeEncryptionMeta,
    newly_staged: bool,
    allow_historical_restore: bool,
) -> VolResult<()> {
    let recorded = load_pack_epoch_and_lineage(db, pack_id)?;
    let (pack_epoch, pack_lineage) = match recorded {
        Some(pair) => pair,
        None if newly_staged => return Err(Errno::EIO.into()),
        None => (KEY_EPOCH_UNENCRYPTED, None),
    };
    match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            if pack_epoch < KEY_EPOCH_INITIAL {
                return Err(Errno::EINVAL.into());
            }
            if !allow_historical_restore && let Some(lin) = pack_lineage {
                if newly_staged && lin != meta.origin_lineage_id {
                    return Err(Errno::EINVAL.into());
                }
                if !newly_staged && !meta.allows_lineage(&lin) {
                    return Err(Errno::EINVAL.into());
                }
            }
            let epoch_ok = if allow_historical_restore {
                !meta.rekey_required
            } else {
                meta.allows_write_epoch(pack_epoch)
            };
            if newly_staged && !epoch_ok {
                return Err(VolErr::rekey_required());
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if pack_epoch != KEY_EPOCH_UNENCRYPTED {
                return Err(Errno::EINVAL.into());
            }
        }
    }
    Ok(())
}

pub(super) fn load_node_encryption_info(
    db: &Db,
    digest_hex: &str,
) -> VResult<(bool, LineageId, KeyEpoch)> {
    #[derive(Deserialize)]
    struct NodeEncRow {
        encrypted: u8,
        origin_lineage_id: String,
        key_epoch: u32,
    }
    if let Some(row) = db
        .rows::<NodeEncRow>(
            "SELECT encrypted, origin_lineage_id, key_epoch FROM node_encryption WHERE digest = ?",
            vec![text(digest_hex)],
        )
        .pop()
    {
        return Ok((
            row.encrypted != 0,
            lineage_id_from_hex(&row.origin_lineage_id).map_err(|_| Errno::EIO)?,
            row.key_epoch,
        ));
    }
    let data = string(
        db,
        "SELECT data_b64 v FROM nodes WHERE digest = ?",
        vec![text(digest_hex)],
    )
    .ok_or(Errno::EIO)?;
    let bytes = STANDARD.decode(data).map_err(|_| Errno::EIO)?;
    if is_encrypted_envelope(&bytes) {
        let env = inspect_outer_envelope(&bytes)?;
        Ok((true, env.origin_lineage_id, env.key_epoch))
    } else {
        Ok((false, LineageId::ZERO, KEY_EPOCH_UNENCRYPTED))
    }
}

pub(super) fn verify_existing_node_encryption(
    db: &Db,
    digest_hex: &str,
    meta: &VolumeEncryptionMeta,
) -> VResult<()> {
    let (encrypted, lineage, _) = load_node_encryption_info(db, digest_hex)?;
    match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            if !encrypted || !meta.allows_lineage(&lineage) {
                return Err(Errno::EINVAL);
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if encrypted {
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok(())
}

/// During initial empty-volume encrypted restore (`restore_keyring_entries.is_some()`), when the
/// caller reuses an existing visible node by digest without resubmitting it in `put_nodes`, verify
/// the node and its entire reachable `node_edges` subtree are encrypted with non-zero lineages,
/// clear foreign `packs.owner_volume` on any shared `node_blocks`, enforce exact root
/// `(origin_lineage_id, key_epoch)` when `is_root`, and register any distinct non-root ancestor
/// lineages into `meta.ancestor_lineages` up to `max_ancestors`.
pub(super) fn verify_and_adopt_existing_subtree_for_restore(
    db: &mut Db,
    v: &VolumeId,
    start_digest_hex: &str,
    is_root: bool,
    meta: &mut VolumeEncryptionMeta,
    max_ancestors: usize,
    visited: &mut HashSet<String>,
) -> VolResult<()> {
    let mut stack = vec![(start_digest_hex.to_owned(), is_root)];
    while let Some((cur, cur_is_root)) = stack.pop() {
        let (encrypted, lineage, epoch) = load_node_encryption_info(db, &cur)?;
        if !encrypted || lineage.is_zero() {
            return Err(Errno::EINVAL.into());
        }
        let is_own_lineage = lineage == meta.origin_lineage_id;
        if cur_is_root {
            if !is_own_lineage {
                return Err(Errno::EINVAL.into());
            }
            if meta.rekey_required || epoch != meta.key_epoch {
                return Err(VolErr::rekey_required());
            }
        } else {
            if !is_own_lineage && !meta.ancestor_lineages.contains(&lineage) {
                if meta.ancestor_lineages.len() >= max_ancestors {
                    return Err(Errno::EINVAL.into());
                }
                meta.ancestor_lineages.push(lineage);
            }
            let epoch_ok = !meta.rekey_required
                && if is_own_lineage {
                    epoch >= KEY_EPOCH_INITIAL && epoch <= meta.key_epoch
                } else {
                    epoch >= KEY_EPOCH_INITIAL
                };
            if !epoch_ok {
                return Err(VolErr::rekey_required());
            }
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        for bd in strings(
            db,
            "SELECT digest v FROM node_blocks WHERE parent = ?",
            vec![text(&cur)],
        ) {
            let loc = block(db, &bd)?.ok_or(Errno::EIO)?;
            validate_block_loc_for_mode(VolumeEncryptionMode::Encrypted, &loc)?;
            clear_foreign_pack_owner(db, &loc.pack_id.0, v);
        }
        for child in strings(
            db,
            "SELECT child v FROM node_edges WHERE parent = ?",
            vec![text(&cur)],
        ) {
            if !visited.contains(&child) {
                stack.push((child, false));
            }
        }
    }
    Ok(())
}

/// Returns `true` iff volume `v` holds at least one active (non-revoked, not
/// `pending_rotation_handoff`) `volume_dek_wraps` row matching exact `(lineage, epoch)` (M4).
pub(super) fn has_active_wrap_for_epoch(
    db: &Db,
    v: &VolumeId,
    lineage: &LineageId,
    epoch: KeyEpoch,
) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_dek_wraps w \
         WHERE w.volume_id = ?1 \
           AND w.origin_lineage_id = ?2 \
           AND w.key_epoch = ?3 \
           AND w.pending_rotation_handoff = 0 \
           AND NOT EXISTS( \
             SELECT 1 FROM volume_revoked_kids r \
             WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex \
           ) \
         LIMIT 1",
        vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(epoch)],
    )
    .is_some()
}

/// Check whether `v` is already initialized in `Encrypted` mode with the **exact same**
/// `(origin_lineage_id, new_key_epoch, sealed_keyring, canonical wrap set)` as `upd` so
/// `adopt_receive_initial_epoch` retries cleanly after a lost reply or interrupted pull before
/// head publication, while rejecting any conflicting manifest with `Errno::EEXIST`.
pub(super) fn matches_initialized_epoch_manifest(
    db: &Db,
    v: &VolumeId,
    em: &VolumeEncryptionMeta,
    min_write_epoch_u64: u64,
    upd: &w::KeyEpochUpdate,
) -> VResult<bool> {
    if em.mode != VolumeEncryptionMode::Encrypted
        || em.rekey_required
        || em.origin_lineage_id != upd.origin_lineage_id
        || em.key_epoch != upd.new_key_epoch
        || min_write_epoch_u64 != u64::from(upd.new_key_epoch)
        || !em.ancestor_lineages.is_empty()
    {
        return Ok(false);
    }
    #[derive(Deserialize)]
    struct KeyringRow {
        origin_lineage_id: String,
        key_epoch: u32,
        sealed_keyring: String,
    }
    let lineage_hex = lineage_id_to_hex(&upd.origin_lineage_id);
    let keyrings = db.rows::<KeyringRow>(
        "SELECT origin_lineage_id, key_epoch, sealed_keyring FROM volume_keyrings WHERE volume_id = ?",
        vec![text(&v.0)],
    );
    if upd.sealed_keyring.is_empty() {
        if !keyrings.is_empty() {
            return Ok(false);
        }
    } else {
        if keyrings.len() != 1 {
            return Ok(false);
        }
        let kr = &keyrings[0];
        if kr.origin_lineage_id != lineage_hex || kr.key_epoch != upd.new_key_epoch {
            return Ok(false);
        }
        let stored_raw = STANDARD
            .decode(&kr.sealed_keyring)
            .map_err(|_| Errno::EIO)?;
        if stored_raw != upd.sealed_keyring {
            return Ok(false);
        }
    }
    #[derive(Deserialize)]
    struct StoredWrapRow {
        origin_lineage_id: String,
        key_epoch: u32,
        recipient_kid_hex: String,
        granter_kid_hex: String,
        wrap_json: String,
        pending_rotation_handoff: u8,
    }
    let stored_rows = db.rows::<StoredWrapRow>(
        "SELECT origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff \
         FROM volume_dek_wraps WHERE volume_id = ?",
        vec![text(&v.0)],
    );
    if stored_rows.len() != upd.wraps.len()
        || stored_rows.iter().any(|r| r.pending_rotation_handoff != 0)
    {
        return Ok(false);
    }
    let mut stored_set: Vec<(String, u32, String, String, String)> = stored_rows
        .into_iter()
        .map(|r| {
            (
                r.origin_lineage_id,
                r.key_epoch,
                r.recipient_kid_hex,
                r.granter_kid_hex,
                r.wrap_json,
            )
        })
        .collect();
    let mut incoming_set: Vec<(String, u32, String, String, String)> = upd
        .wraps
        .iter()
        .map(|w| {
            (
                lineage_id_to_hex(&w.origin_lineage_id),
                w.key_epoch,
                w.recipient_kid_hex.clone(),
                w.granter_kid_hex.clone(),
                w.wrap_json.clone(),
            )
        })
        .collect();
    stored_set.sort_unstable();
    incoming_set.sort_unstable();
    Ok(stored_set == incoming_set)
}
