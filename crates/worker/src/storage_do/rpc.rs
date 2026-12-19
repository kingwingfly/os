use super::leases::authorized_root;
use super::leases::compare;
use super::leases::empty_head;
use super::leases::fresh;
use super::leases::grant_writer;
use super::leases::readers;
use super::leases::save;
use super::leases::snapshot;
use super::leases::validate_volume;
use super::leases::verify_lease;
use super::leases::writer_head;
use super::objects::NodeScope;
use super::objects::abandon;
use super::objects::begin;
use super::objects::block;
use super::objects::commit;
use super::objects::ensure_volume_index;
use super::objects::is_exclusive_pack_owner;
use super::objects::node_kind;
use super::objects::seal_with_lineage;
use super::objects::stage_objects;
use super::objects::staged_loc;
use super::objects::staged_node;
use super::objects::sync_root;
use super::objects::verify_nodes;
use super::objects::visible_block;
use super::objects::visible_node;
use super::objects::visible_pack;
use super::reset::clear_volume;
use super::reset::clear_volume_keep_revoked;
use super::reset::factory_reset_purge_volume;
use super::reset::fence_action_generation;
use super::reset::fence_volume_generation;
use super::reset::grace;
use super::reset::has_committed_receipt;
use super::reset::status_with_rekey;
use super::rotation::apply_revoke_on_volume;
use super::rotation::matches_initialized_epoch_manifest;
use super::rotation::own_lineage_wrap_count;
use super::rotation::save_key_epoch_update;
use super::rotation::verify_factory_reset_initial_epoch;
use super::rotation::verify_key_epoch_update;
use super::rotation::wrap_count;
use super::schema::copy_volume_encryption_for_fork;
use super::schema::ensure_volume_encryption;
use super::schema::ensure_volume_encryption_u64;
use super::schema::head;
use super::schema::head_with_encryption;
use super::schema::load_encryption_meta;
use super::schema::load_encryption_meta_u64;
use super::schema::save_encryption_meta;
use super::wraps::is_authorized_pending_rotation_handoff;
use super::wraps::is_kid_revoked;
use super::wraps::list_revoked_kids;
use super::wraps::load_persisted_active_wrap_epoch;
use super::wraps::mark_volume_wraps_initialized;
use super::wraps::purge_pending_rotation_handoffs;
use super::wraps::resolve_active_wrap_epoch;
use super::wraps::set_active_wrap_epoch;
use super::wraps::volume_ever_initialized_wraps;
use super::*;
use crate::{
    auth,
    db::{Db, int, text},
};
use abi::{
    Errno,
    auth_v2::valid_id,
    remote_volume::{self as w, Operation as Op, Response as Reply},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cowtree::{
    CasDigest, KEY_EPOCH_INITIAL, KeyEpoch, LineageId, PackId, VolumeEncryptionMeta,
    VolumeEncryptionMode, VolumeHead, VolumeId, WriterMode, digest_to_hex as hex,
    generate_lineage_id, lineage_id_from_hex, lineage_id_to_hex,
};
use serde::Deserialize;
use std::collections::HashSet;

#[cfg(test)]
pub(super) fn dispatch(
    db: &mut Db,
    cmd: Command,
    quota: u64,
    retain: u64,
) -> VolResult<serde_json::Value> {
    let fork_allow_public = cmd.grant.allow_public_unencrypted;
    let fork_expected_public_root = cmd.grant.expected_public_root_sha384.clone();
    dispatch_with_fork_policy(
        db,
        cmd,
        quota,
        retain,
        fork_allow_public,
        fork_expected_public_root.as_deref(),
        None,
    )
}

pub(super) fn dispatch_with_fork_policy(
    db: &mut Db,
    cmd: Command,
    quota: u64,
    retain: u64,
    fork_allow_public: bool,
    fork_expected_public_root: Option<&str>,
    iam_allowed_kids: Option<&[String]>,
) -> VolResult<serde_json::Value> {
    let Command {
        grant: g,
        volume: v,
        action,
    } = cmd;
    validate_volume(&v)?;
    if !g.permits(&v, &action) {
        return Err(Errno::EACCES.into());
    }
    fence_action_generation(
        db,
        &v,
        g.volume_generation.as_deref(),
        matches!(action, Action::Abandon { .. }),
    )?;
    if number(
        db,
        "SELECT 1 n FROM quarantined_volumes WHERE volume=?",
        vec![text(&v.0)],
    )
    .is_some()
        && !matches!(
            action,
            Action::Rpc(Op::Hello { .. } | Op::FormatVersion {} | Op::RunGc {} | Op::Status { .. })
                | Action::RevokedKids
                | Action::ActiveWrapHolders
        )
    {
        return Err(Errno::EIO.into());
    }
    let scoped = !g.scope.volume_ids.is_empty();
    if scoped {
        ensure_volume_index(db, &v);
    }
    let value = match action {
        Action::Rpc(Op::RunGc {}) if g.tenant_admin => {
            serde_json::to_value(Reply::Gc(collect(db, retain)?))
        }
        Action::Rpc(op) => serde_json::to_value(rpc_with_fork_policy(
            db,
            &g,
            &v,
            op,
            fork_allow_public,
            fork_expected_public_root,
            iam_allowed_kids,
        )?),
        Action::Begin {
            pack_id,
            size,
            lease,
        } => serde_json::to_value(begin(db, &g, &v, lease, &pack_id, size, quota)?),
        Action::Seal {
            pack_id,
            id,
            lease,
            key_epoch,
            origin_lineage_id,
            entries,
            etag,
        } => serde_json::to_value(seal_with_lineage(
            db,
            &g,
            &v,
            lease,
            &pack_id,
            &id,
            key_epoch,
            origin_lineage_id,
            (etag, entries),
        )?),
        Action::Abandon { pack_id, id } => {
            abandon(db, &v, &pack_id, &id);
            Ok(serde_json::Value::Null)
        }
        Action::RevokedKids => serde_json::to_value(list_revoked_kids(db, &v)),
        Action::ActiveWrapHolders => {
            serde_json::to_value(active_wrap_holders_db(db, &v, g.kem_kid_hex.as_deref())?)
        }
        Action::InstallApprovedWrap {
            wrap,
            request_id,
            attempt_seq,
        } => {
            if !g.can_revoke_members() {
                return Err(Errno::EACCES.into());
            }
            let mut keys = g.caller_keys.clone();
            if let (Some(kem), Some(dsa), Some(pk)) = (
                g.kem_kid_hex.clone(),
                g.dsa_kid_hex.clone(),
                g.ml_dsa_87_pk_b64.clone(),
            ) && !keys
                .iter()
                .any(|k| k.dsa_kid_hex == dsa && k.kem_kid_hex == kem)
            {
                keys.push(CallerPqcKey {
                    kem_kid_hex: kem,
                    dsa_kid_hex: dsa,
                    ml_dsa_87_pk_b64: pk,
                });
            }
            install_approved_wrap_with_receipt_db(
                db,
                &v,
                &wrap,
                &keys,
                request_id.as_deref(),
                attempt_seq,
            )
            .map_err(InstallWrapErr::to_vol_err)?;
            Ok(serde_json::json!({ "ok": true }))
        }
        Action::CheckApprovedWrapReceipt {
            request_id,
            recipient_kid_hex,
            fence_if_absent,
            fence_attempt_seq,
        } => {
            if fence_if_absent && !g.can_revoke_members() {
                return Err(Errno::EACCES.into());
            }
            let (reply, _) = check_approved_wrap_receipt_db(
                db,
                &v,
                &request_id,
                recipient_kid_hex.as_deref(),
                fence_if_absent,
                fence_attempt_seq,
            )?;
            Ok(serde_json::to_value(&reply).map_err(|_| Errno::EIO)?)
        }
        Action::Stat {
            pack_id,
            read,
            range,
        } => {
            writer_head(db, &v, &g)?;
            let uploading = number(db, "SELECT p.size n FROM packs p JOIN staging_pins s USING(pack_id) JOIN writer_leases l USING(volume,incarnation,fence)
                   WHERE p.pack_id=? AND s.volume=? AND l.owner=? AND s.verified=1 AND s.expires>?4 AND l.expires>?4
                   AND EXISTS(SELECT 1 FROM staged_blocks WHERE pin=s.id)",vec![text(&pack_id.0),text(&v.0),text(&g.owner),int(auth::now())]);
            if scoped && uploading.is_none() && !visible_pack(db, &v, &pack_id.0) {
                return Err(Errno::ENOENT.into());
            }
            let size = uploading
                .or_else(|| {
                    number(
                        db,
                        "SELECT size n FROM packs WHERE pack_id=? AND status='sealed'",
                        vec![text(&pack_id.0)],
                    )
                })
                .ok_or(Errno::ENOENT)?;
            if read && scoped {
                let (first, last) = range
                    .as_deref()
                    .and_then(|r| os_core::byte_range(r, size))
                    .ok_or(Errno::EACCES)?;
                let range_end = last.checked_add(1).ok_or(Errno::EACCES)?;
                let now_ts = auth::now();
                let expected_entries = number(
                    db,
                    "SELECT entry_count n FROM packs WHERE pack_id = ?",
                    vec![text(&pack_id.0)],
                );
                let total_entries = number(
                    db,
                    "SELECT COUNT(*) n FROM pack_entries WHERE pack_id = ?",
                    vec![text(&pack_id.0)],
                );
                let valid_index = expected_entries.is_some()
                    && total_entries == expected_entries
                    && total_entries != Some(0);
                // H7: A pack created/sealed exclusively by `v` with zero foreign volume references
                // keeps ownership even after individual unreachable entries expire from `v`'s
                // `volume_blocks` while another live entry stays visible (so `cowfsck` trailer
                // checks and full-pack OCI export continue to succeed without leaking foreign
                // volumes' packs).
                let exclusive_owner =
                    valid_index && is_exclusive_pack_owner(db, &pack_id.0, &v, now_ts);
                if !exclusive_owner {
                    let payload_bytes = number(
                        db,
                        "SELECT COALESCE(MAX(end_offset), 0) n FROM pack_entries WHERE pack_id = ?",
                        vec![text(&pack_id.0)],
                    )
                    .unwrap_or(0);
                    // Sealing validates contiguous, disjoint payload entries in `[0, payload_bytes)`.
                    // Count authorized bytes covering the requested payload intersection, including
                    // entries staged by this live writer.
                    let payload_req_end = range_end.min(payload_bytes);
                    let payload_req_len = payload_req_end.saturating_sub(first);
                    let covered = if payload_req_len > 0 {
                        number(
                            db,
                            "SELECT COALESCE(SUM(MIN(e.end_offset,?3)-MAX(e.offset,?2)),0) n
                             FROM pack_entries e WHERE e.pack_id=?1 AND e.offset<?3 AND e.end_offset>?2 AND
                             (EXISTS(SELECT 1 FROM volume_blocks b WHERE b.volume=?4 AND b.digest=e.digest)
                              OR EXISTS(SELECT 1 FROM staging_pins s JOIN writer_leases l USING(volume,incarnation,fence)
                                JOIN staged_blocks b ON b.pin=s.id WHERE s.volume=?4 AND s.pack_id=?1 AND s.verified=1
                                AND l.owner=?5 AND s.expires>?6 AND l.expires>?6 AND b.digest=e.digest AND b.offset=e.offset))",
                            vec![
                                text(&pack_id.0),
                                int(first),
                                int(payload_req_end),
                                text(&v.0),
                                text(&g.owner),
                                int(now_ts),
                            ],
                        )
                    } else {
                        Some(0)
                    };
                    if covered != Some(payload_req_len) {
                        return Err(Errno::EACCES.into());
                    }
                    // Trailer + footer bytes `[payload_bytes, size)` summarize every entry in the
                    // pack. For shared or legacy (`owner_volume IS NULL`) packs, allow reading them
                    // ONLY when EVERY `pack_entries` row belongs to volume `v`.
                    if range_end > payload_bytes {
                        let foreign_entries = number(
                            db,
                            "SELECT COUNT(*) n FROM pack_entries e
                             WHERE e.pack_id = ?1
                               AND NOT (
                                 EXISTS(SELECT 1 FROM volume_blocks b WHERE b.volume = ?2 AND b.digest = e.digest)
                                 OR EXISTS(
                                   SELECT 1 FROM staging_pins s JOIN writer_leases l USING(volume,incarnation,fence)
                                   JOIN staged_blocks b ON b.pin = s.id
                                   WHERE s.volume = ?2 AND s.pack_id = ?1 AND s.verified = 1
                                     AND l.owner = ?3 AND s.expires > ?4 AND l.expires > ?4
                                     AND b.digest = e.digest AND b.offset = e.offset
                                 )
                               )",
                            vec![
                                text(&pack_id.0),
                                text(&v.0),
                                text(&g.owner),
                                int(now_ts),
                            ],
                        );
                        if !valid_index || foreign_entries != Some(0) {
                            return Err(Errno::EACCES.into());
                        }
                    }
                }
            }
            serde_json::to_value(size)
        }
    };
    value.map_err(|_| Errno::EIO.into())
}
pub(super) fn rpc(db: &mut Db, g: &Grant, v: &VolumeId, op: Op) -> VolResult<Reply> {
    rpc_with_fork_policy(
        db,
        g,
        v,
        op,
        g.allow_public_unencrypted,
        g.expected_public_root_sha384.as_deref(),
        None,
    )
}

pub(super) fn rpc_with_fork_policy(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    op: Op,
    fork_allow_public: bool,
    fork_expected_public_root: Option<&str>,
    iam_allowed_kids: Option<&[String]>,
) -> VolResult<Reply> {
    let scoped = !g.scope.volume_ids.is_empty();
    match op {
        Op::Hello { versions } => {
            use abi::contract::{Boundary, Hello, negotiate};
            let boundary = Boundary::Volume;
            let ours = Hello {
                boundary,
                versions: vec![boundary.version()],
            };
            let version =
                negotiate(&ours, &Hello { boundary, versions }).ok_or(Errno::EPROTONOSUPPORT)?;
            Ok(Reply::Version {
                version,
                tenant: g.tenant.clone(),
            })
        }
        Op::FormatVersion {} => Ok(Reply::Version {
            version: cowtree::COWFS_FORMAT_VERSION,
            tenant: g.tenant.clone(),
        }),
        Op::CreateVolume {
            head: h,
            nodes,
            encryption_mode,
            initial_epoch,
        } => {
            if h.volume != *v {
                return Err(Errno::EINVAL.into());
            }
            if h.format_version != cowtree::COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT.into());
            }
            if let (Some(explicit), Some(he)) = (encryption_mode, h.encryption.as_ref())
                && explicit != he.mode
            {
                return Err(Errno::EINVAL.into());
            }
            let requested_mode = encryption_mode.or_else(|| h.encryption.as_ref().map(|e| e.mode));
            let mut new = fresh(db, v, h.root)?;
            let meta = if let Some(existing) = load_encryption_meta(db, v)? {
                if let Some(req_mode) = requested_mode
                    && req_mode != existing.mode
                {
                    if existing.mode.is_encrypted() && !req_mode.is_encrypted() {
                        return Err(Errno::EACCES.into());
                    }
                    return Err(Errno::EINVAL.into());
                }
                match existing.mode {
                    VolumeEncryptionMode::PublicUnencrypted => {
                        if initial_epoch.is_some() {
                            return Err(Errno::EINVAL.into());
                        }
                        // Phase 3 R6 (R5-H8): Never trust previously persisted `InitVolumeMode`
                        // `PublicUnencrypted` past staging expiry — re-verify active authorization!
                        if !g.can_use_public_unencrypted(v) {
                            return Err(Errno::EACCES.into());
                        }
                    }
                    VolumeEncryptionMode::Encrypted => {
                        let populated_genesis = h.root != CasDigest::ZERO || !nodes.is_empty();
                        if populated_genesis && initial_epoch.is_none() {
                            return Err(Errno::EINVAL.into());
                        }
                        if let Some(ref he) = h.encryption
                            && !he.origin_lineage_id.is_zero()
                            && he.origin_lineage_id != existing.origin_lineage_id
                        {
                            return Err(Errno::EINVAL.into());
                        }
                        if let Some(ref upd) = initial_epoch {
                            if wrap_count(db, v) > 0 || volume_ever_initialized_wraps(db, v) {
                                return Err(Errno::EEXIST.into());
                            }
                            if upd.new_key_epoch != existing.key_epoch
                                || upd.origin_lineage_id != existing.origin_lineage_id
                            {
                                return Err(Errno::EINVAL.into());
                            }
                            verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                        }
                    }
                }
                existing
            } else {
                let mode = requested_mode.unwrap_or(VolumeEncryptionMode::Encrypted);
                match mode {
                    VolumeEncryptionMode::PublicUnencrypted => {
                        if initial_epoch.is_some() {
                            return Err(Errno::EINVAL.into());
                        }
                        if !g.can_use_public_unencrypted(v) {
                            return Err(Errno::EACCES.into());
                        }
                        VolumeEncryptionMeta::public_unencrypted()
                    }
                    VolumeEncryptionMode::Encrypted => {
                        let populated_genesis = h.root != CasDigest::ZERO || !nodes.is_empty();
                        if populated_genesis && initial_epoch.is_none() {
                            return Err(Errno::EINVAL.into());
                        }
                        let lineage = if let Some(ref upd) = initial_epoch {
                            if upd.new_key_epoch != KEY_EPOCH_INITIAL {
                                return Err(Errno::EINVAL.into());
                            }
                            if let Some(ref he) = h.encryption
                                && !he.origin_lineage_id.is_zero()
                                && he.origin_lineage_id != upd.origin_lineage_id
                            {
                                return Err(Errno::EINVAL.into());
                            }
                            verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                            upd.origin_lineage_id
                        } else if let Some(ref he) = h.encryption
                            && !he.origin_lineage_id.is_zero()
                        {
                            he.origin_lineage_id
                        } else {
                            generate_lineage_id()?
                        };
                        VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?
                    }
                }
            };
            verify_nodes(
                db,
                v,
                h.root,
                &nodes,
                NodeScope::SuppliedOnly,
                &HashSet::new(),
                &meta,
            )?;
            save_encryption_meta(db, v, &meta)?;
            if let Some(ref upd) = initial_epoch {
                save_key_epoch_update(db, v, upd);
            }
            new.encryption = Some(meta);
            save(db, &new);
            Ok(Reply::Head(new))
        }
        Op::ReadHead {} => Ok(Reply::Head(head_with_encryption(db, v)?)),
        Op::ListVolumes {} => Ok(Reply::Heads(
            strings(db, "SELECT volume v FROM volumes ORDER BY volume", vec![])
                .into_iter()
                .filter(|id| g.scope.allows_volume(id, false))
                .map(|id| head_with_encryption(db, &VolumeId(id)))
                .collect::<VResult<_>>()?,
        )),
        Op::AttachRw { mode } => {
            let mut h = head_with_encryption(db, v)?;
            // Once a `PublicUnencrypted` catalog sysroot has been committed or forked
            // (`epoch >= 1`), it is permanently immutable — refuse further RW writer leases
            // (`EROFS`). Initial publish at `epoch == 0` requires explicit `allow_public_unencrypted`.
            if h.encryption
                .as_ref()
                .is_some_and(|m| !m.mode.is_encrypted())
            {
                if h.epoch >= 1 {
                    return Err(Errno::EROFS.into());
                }
                if !g.can_use_public_unencrypted(v) {
                    return Err(Errno::EACCES.into());
                }
            }
            let busy = number(
                db,
                "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
                vec![text(&v.0), int(auth::now())],
            )
            .is_some();
            let mut forked_from = None;
            if mode == WriterMode::ForceTakeover && !g.admin {
                return Err(Errno::EACCES.into());
            }
            if busy {
                match mode {
                    WriterMode::Exclusive => return Err(Errno::EBUSY.into()),
                    WriterMode::ForkOnBusy => {
                        if !g.can_read {
                            return Err(Errno::EACCES.into());
                        }
                        let dest = VolumeId(g.fork_destination.clone().ok_or(Errno::EACCES)?);
                        fence_volume_generation(db, &dest, g.fork_generation.as_deref(), false)?;
                        h = fresh(db, &dest, h.root)?;
                        h.parent_volume = Some(v.clone());
                        h.ephemeral_if_unmodified = true;
                        copy_volume_encryption_for_fork(
                            db,
                            v,
                            &dest,
                            &mut h,
                            fork_allow_public,
                            fork_expected_public_root,
                        )?;
                        if h.encryption
                            .as_ref()
                            .is_some_and(|m| !m.mode.is_encrypted())
                            && h.epoch >= 1
                        {
                            return Err(Errno::EROFS.into());
                        }
                        forked_from = Some(v.clone());
                    }
                    WriterMode::ForceTakeover => {}
                }
            }
            h.fence = next(h.fence)?;
            save(db, &h);
            Ok(grant_writer(db, g, h, forked_from))
        }
        Op::BeginReceive {} => {
            let mut h = fresh(db, v, CasDigest::ZERO)?;
            h.fence = 1;
            let meta = ensure_volume_encryption(db, v)?;
            // Phase 3 R7 (`R6-M8`): Re-verify active unexpired staging/official authorization on
            // `BeginReceive` for `PublicUnencrypted` volumes.
            if !meta.mode.is_encrypted() && !g.can_use_public_unencrypted(v) {
                return Err(Errno::EACCES.into());
            }
            h.encryption = Some(meta);
            Ok(grant_writer(db, g, h, None))
        }
        Op::Renew { lease } => {
            let h = writer_head(db, v, g)?;
            verify_lease(db, &h, lease, g)?;
            let meta = ensure_volume_encryption(db, v)?;
            // Phase 3 R7 (`R6-M8`): Do not renew writer leases or staging pins past public staging expiry.
            if !meta.mode.is_encrypted() {
                if h.epoch >= 1 {
                    return Err(Errno::EROFS.into());
                }
                if !g.can_use_public_unencrypted(v) {
                    return Err(Errno::EACCES.into());
                }
            }
            let expires = auth::now() + w::WRITER_LEASE_TTL_SECS;
            db.run(
                "UPDATE writer_leases SET expires=? WHERE volume=?",
                vec![int(expires), text(&v.0)],
            );
            let time = auth::now();
            for table in ["staging_pins", "staged_nodes"] {
                db.run(
                    &format!("UPDATE {table} SET expires=? WHERE volume=? AND incarnation=? AND fence=? AND expires>?"),
                    vec![int(time + w::STAGING_PIN_TTL_SECS), text(&v.0), int(lease.incarnation), int(lease.fence), int(time)],
                );
            }
            Ok(Reply::Renewed { expires })
        }
        Op::DetachRw { lease } => {
            verify_lease(db, &writer_head(db, v, g)?, lease, g)?;
            db.run("DELETE FROM writer_leases WHERE volume=?", vec![text(&v.0)]);
            Ok(Reply::Done)
        }
        Op::PinRo {
            snapshot: name,
            root,
        } => {
            let mut h = head_with_encryption(db, v)?;
            if let Some(s) = name {
                let snap = snapshot(db, v, &s)?;
                h.root = snap.root;
                h.epoch = snap.epoch;
            }
            if let Some(root) = root {
                let prior_pin = number(
                    db,
                    "SELECT 1 n FROM ro_pins WHERE volume=? AND root=? AND owner=? LIMIT 1",
                    vec![text(&v.0), text(&hex(&root)), text(&g.owner)],
                )
                .is_some();
                if !(authorized_root(db, v, &root) || prior_pin)
                    || node_kind(db, &root, -1).is_err()
                {
                    return Err(Errno::ESTALE.into());
                }
                h.root = root;
            }
            node_kind(db, &h.root, -1)?;
            let pin_id = auth::random_token();
            db.run(
                "INSERT INTO ro_pins VALUES(?,?,?,?,?)",
                vec![
                    text(&pin_id),
                    text(&v.0),
                    text(&g.owner),
                    text(&hex(&h.root)),
                    int(auth::now() + w::RO_PIN_TTL_SECS),
                ],
            );
            sync_root(db, v, &hex(&h.root));
            Ok(Reply::Pinned {
                head: h,
                pin_id,
                expires: auth::now() + w::RO_PIN_TTL_SECS,
            })
        }
        Op::RenewRo { pin_id } => {
            let sql = "UPDATE ro_pins SET expires=? WHERE pin_id=? AND volume=? AND owner=? AND expires>? RETURNING 1 n";
            let args = vec![
                int(auth::now() + w::RO_PIN_TTL_SECS),
                text(&pin_id),
                text(&v.0),
                text(&g.owner),
                int(auth::now()),
            ];
            if number(db, sql, args).is_none() {
                return Err(Errno::ESTALE.into());
            }
            Ok(Reply::Renewed {
                expires: auth::now() + w::RO_PIN_TTL_SECS,
            })
        }
        Op::UnpinRo { pin_id } => {
            if let Some(root) = string(
                db,
                "DELETE FROM ro_pins WHERE pin_id=? AND volume=? AND owner=? RETURNING root v",
                vec![text(&pin_id), text(&v.0), text(&g.owner)],
            ) {
                sync_root(db, v, &root);
            }
            Ok(Reply::Done)
        }
        Op::GetNode { digest } => {
            writer_head(db, v, g)?;
            let key = hex(&digest);
            if let Some(bytes) = staged_node(db, g, v, &key) {
                return Ok(Reply::Node(STANDARD.decode(bytes).map_err(|_| Errno::EIO)?));
            }
            if scoped && !visible_node(db, v, &key) {
                return Err(Errno::ENOENT.into());
            }
            let data = string(
                db,
                "SELECT data_b64 v FROM nodes WHERE digest=?",
                vec![text(&key)],
            )
            .ok_or(Errno::ENOENT)?;
            Ok(Reply::Node(STANDARD.decode(data).map_err(|_| Errno::EIO)?))
        }
        Op::LookupBlock { digest } => {
            writer_head(db, v, g)?;
            let key = hex(&digest);
            if let Some(loc) = staged_loc(db, g, v, &key)? {
                return Ok(Reply::Block(Some(loc)));
            }
            if scoped && !visible_block(db, v, &key) {
                return Ok(Reply::Block(None));
            }
            Ok(Reply::Block(block(db, &key)?))
        }
        Op::Commit { request } => commit(db, g, v, request, None, false),
        Op::Receive { request, snapshot } => commit(db, g, v, request, snapshot, true),
        Op::StageObjects {
            lease,
            nodes,
            packs,
            blocks,
        } => stage_objects(db, g, v, lease, nodes, packs, blocks),
        Op::Status { op_id, lease } => {
            let (mut outcome, saved_rekey) = status_with_rekey(db, v, &op_id)?;
            if matches!(
                outcome,
                w::Status::Aborted {
                    errno: Errno::ESTALE
                }
            ) && saved_rekey
            {
                return Err(VolErr::rekey_required());
            }
            if matches!(outcome, w::Status::Pending)
                && let Some(f) = lease
                && number(db, "SELECT 1 n FROM writer_leases WHERE volume=? AND incarnation=? AND fence=? AND expires>?",
                    vec![text(&v.0),int(f.incarnation),int(f.fence),int(auth::now())]).is_none()
            {
                outcome = w::Status::Aborted { errno: Errno::ESTALE };
            }
            Ok(Reply::Status(outcome))
        }
        Op::CreateSnapshot {
            name,
            head: expected,
        } => {
            let h = head(db, v)?;
            compare(db, &h, &expected, g)?;
            if !valid_id(&name) {
                return Err(Errno::EINVAL.into());
            }
            if snapshot(db, v, &name).is_ok() {
                return Err(Errno::EEXIST.into());
            }
            db.run(
                "INSERT INTO snapshots VALUES(?,?,?,?,?)",
                vec![
                    text(&v.0),
                    text(&name),
                    text(&hex(&h.root)),
                    int(h.epoch),
                    int(auth::now()),
                ],
            );
            sync_root(db, v, &hex(&h.root));
            Ok(Reply::Snapshot(snapshot(db, v, &name)?))
        }
        Op::GetSnapshot { name } => Ok(Reply::Snapshot(snapshot(db, v, &name)?)),
        Op::ListSnapshots {} => Ok(Reply::Snapshots(
            strings(
                db,
                "SELECT name v FROM snapshots WHERE volume=? ORDER BY name",
                vec![text(&v.0)],
            )
            .iter()
            .map(|n| snapshot(db, v, n))
            .collect::<VResult<_>>()?,
        )),
        Op::DeleteSnapshot {
            name,
            head: expected,
        } => {
            compare(db, &head(db, v)?, &expected, g)?;
            let old = snapshot(db, v, &name)?;
            db.run(
                "DELETE FROM snapshots WHERE volume=? AND name=?",
                vec![text(&v.0), text(&name)],
            );
            sync_root(db, v, &hex(&old.root));
            Ok(Reply::Done)
        }
        Op::Fork { request: r } => {
            if r.source_volume != *v || g.fork_destination.as_deref() != Some(&r.new_volume.0) {
                return Err(Errno::EACCES.into());
            }
            let root = r.source_root;
            let authorized = if let Some(n) = r.source_snapshot {
                snapshot(db, v, &n)?.root == root
            } else {
                authorized_root(db, v, &root)
            };
            if !authorized {
                return Err(Errno::ESTALE.into());
            }
            ensure_volume_encryption(db, v)?;
            fence_volume_generation(db, &r.new_volume, g.fork_generation.as_deref(), false)?;
            // R4 H5: Never let `Op::Fork` overwrite a deleted encrypted destination's
            // initialization marker / revoked-holder set inside the same catalog generation.
            if volume_ever_initialized_wraps(db, &r.new_volume) {
                return Err(Errno::EEXIST.into());
            }
            let mut h = fresh(db, &r.new_volume, root)?;
            h.parent_volume = Some(v.clone());
            h.ephemeral_if_unmodified = r.ephemeral_if_unmodified;
            copy_volume_encryption_for_fork(
                db,
                v,
                &r.new_volume,
                &mut h,
                fork_allow_public,
                fork_expected_public_root,
            )?;
            save(db, &h);
            Ok(Reply::Head(h))
        }
        Op::CheckNoReaders {} => {
            readers(db, v)?;
            Ok(Reply::Done)
        }
        Op::DeleteVolume {
            expected,
            only_unmodified,
        } => {
            let h = head(db, v)?;
            if let Some(e) = expected {
                compare(db, &h, &e, g)?;
            } else if number(
                db,
                "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
                vec![text(&v.0), int(auth::now())],
            )
            .is_some()
            {
                return Err(Errno::EBUSY.into());
            }
            let enc_meta = load_encryption_meta(db, v)?;
            // B3: A committed `PublicUnencrypted` catalog sysroot (`epoch >= 1`) is permanently
            // protected against deletion by ordinary writers so pinned boot cannot be broken;
            // retirement requires `/internal/catalog-delete` or explicit `tenant_admin` scope.
            if enc_meta.as_ref().is_some_and(|m| !m.mode.is_encrypted())
                && h.epoch >= 1
                && !g.tenant_admin
            {
                return Err(Errno::EROFS.into());
            }
            // H5: Deleting an initialized encrypted volume while its catalog generation remains
            // live MUST require an active non-revoked wrap holder (matching `ReformatVolume` H10),
            // so an unapproved writer cannot wipe the volume and reopen caller-only genesis.
            // Internal catalog/sysroot deletion uses `/internal/catalog-delete` (`purge_volume`).
            let initialized_enc_pin = if let Some(meta) =
                enc_meta.as_ref().filter(|m| m.mode.is_encrypted())
                && volume_ever_initialized_wraps(db, v)
            {
                let holders = active_wrap_holders_db(db, v, None)?;
                let caller_approved = holders
                    .active_kids
                    .iter()
                    .chain(holders.pending_replacement_kids.iter())
                    .any(|kid| g.has_caller_kem_kid(kid) && !is_kid_revoked(db, v, kid));
                if !caller_approved {
                    return Err(Errno::EACCES.into());
                }
                Some(
                    load_persisted_active_wrap_epoch(db, v)
                        .or_else(|| resolve_active_wrap_epoch(db, v, meta))
                        .unwrap_or_else(|| {
                            (lineage_id_to_hex(&meta.origin_lineage_id), meta.key_epoch)
                        }),
                )
            } else {
                None
            };
            if only_unmodified && (!h.ephemeral_if_unmodified || h.modified) {
                return Ok(Reply::Deleted(false));
            }
            readers(db, v)?;
            grace(db, &h);
            if let (Some(meta), Some((pin_lin, pin_ep))) = (enc_meta.as_ref(), initialized_enc_pin)
            {
                clear_volume_keep_revoked(db, v);
                // Retain initialization/pinned-epoch marker until `/internal/catalog-delete`
                // retires or advances `volume_generations`, preventing same-generation genesis
                // takeover after deletion.
                save_encryption_meta(db, v, meta)?;
                mark_volume_wraps_initialized(db, v);
                set_active_wrap_epoch(db, v, &pin_lin, pin_ep);
            } else {
                clear_volume(db, v);
            }
            Ok(Reply::Deleted(true))
        }
        Op::ReformatVolume {
            expected,
            head: new,
            nodes,
            encryption_mode,
            initial_epoch,
        } => {
            let h = head(db, v)?;
            compare(db, &h, &expected, g)?;
            let existing = ensure_volume_encryption(db, v)?;
            // B3: Once a `PublicUnencrypted` catalog sysroot has committed (`epoch >= 1`), it is
            // permanently immutable — refuse `ReformatVolume` even while the initial writer lease
            // is live and zero readers are pinned.
            if !existing.mode.is_encrypted() && h.epoch >= 1 {
                return Err(Errno::EROFS.into());
            }
            readers(db, v)?;
            if new.volume != *v {
                return Err(Errno::EINVAL.into());
            }
            if new.format_version != cowtree::COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT.into());
            }
            if let (Some(explicit), Some(ne)) = (encryption_mode, new.encryption.as_ref())
                && explicit != ne.mode
            {
                return Err(Errno::EINVAL.into());
            }
            let target_mode = encryption_mode
                .or_else(|| new.encryption.as_ref().map(|e| e.mode))
                .unwrap_or(existing.mode);
            // NEVER allow downgrading an already-initialized `Encrypted` volume to `PublicUnencrypted`.
            if existing.mode.is_encrypted() && !target_mode.is_encrypted() {
                return Err(Errno::EACCES.into());
            }
            let was_initialized = volume_ever_initialized_wraps(db, v);
            let prev_holders = if was_initialized {
                Some(active_wrap_holders_db(db, v, None)?)
            } else {
                None
            };
            let meta = match target_mode {
                VolumeEncryptionMode::PublicUnencrypted => {
                    if initial_epoch.is_some() {
                        return Err(Errno::EINVAL.into());
                    }
                    if !g.can_use_public_unencrypted(v) {
                        return Err(Errno::EACCES.into());
                    }
                    VolumeEncryptionMeta::public_unencrypted()
                }
                VolumeEncryptionMode::Encrypted => {
                    let populated_genesis = new.root != CasDigest::ZERO || !nodes.is_empty();
                    if populated_genesis && initial_epoch.is_none() {
                        return Err(Errno::EINVAL.into());
                    }
                    // H10: Empty `ReformatVolume` (`initial_epoch: None`) on an already-initialized
                    // encrypted volume MUST require an active non-revoked wrap holder (never let
                    // an unapproved writer wipe contents and reset `wraps_initialized` to `0`!).
                    if initial_epoch.is_none() && was_initialized {
                        let caller_approved = prev_holders.as_ref().is_some_and(|h| {
                            h.active_kids
                                .iter()
                                .chain(h.pending_replacement_kids.iter())
                                .any(|kid| g.has_caller_kem_kid(kid) && !is_kid_revoked(db, v, kid))
                        });
                        if !caller_approved {
                            return Err(Errno::EACCES.into());
                        }
                    }
                    let lineage = if let Some(ref upd) = initial_epoch {
                        if upd.new_key_epoch != KEY_EPOCH_INITIAL {
                            return Err(Errno::EINVAL.into());
                        }
                        if let Some(ref ne) = new.encryption
                            && !ne.origin_lineage_id.is_zero()
                            && ne.origin_lineage_id != upd.origin_lineage_id
                        {
                            return Err(Errno::EINVAL.into());
                        }
                        verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                        upd.origin_lineage_id
                    } else if let Some(ref ne) = new.encryption
                        && !ne.origin_lineage_id.is_zero()
                    {
                        ne.origin_lineage_id
                    } else {
                        generate_lineage_id()?
                    };
                    if existing.mode.is_encrypted()
                        && existing.rekey_required
                        && lineage == existing.origin_lineage_id
                    {
                        return Err(VolErr::rekey_required());
                    }
                    VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?
                }
            };
            verify_nodes(
                db,
                v,
                new.root,
                &nodes,
                NodeScope::SuppliedOnly,
                &HashSet::new(),
                &meta,
            )?;
            grace(db, &h);
            clear_volume_keep_revoked(db, v);
            let mut h = fresh(db, v, new.root)?;
            h.fence = 1;
            save_encryption_meta(db, v, &meta)?;
            if let Some(ref upd) = initial_epoch {
                save_key_epoch_update(db, v, upd);
            } else if was_initialized && meta.mode.is_encrypted() {
                mark_volume_wraps_initialized(db, v);
                set_active_wrap_epoch(
                    db,
                    v,
                    &lineage_id_to_hex(&meta.origin_lineage_id),
                    meta.key_epoch,
                );
            }
            h.encryption = Some(meta);
            save(db, &h);
            Ok(Reply::Head(h))
        }
        Op::RotateIncarnation {} => {
            if !g.tenant_admin {
                return Err(Errno::EACCES.into());
            }
            rotate(db, &checkpoint(db)?)?;
            Ok(Reply::Head(head_with_encryption(db, v)?))
        }
        Op::ListPacks {} => {
            head(db, v)?;

            Ok(Reply::Packs(
                strings(
                    db,
                    "SELECT pack_id v FROM packs WHERE status='sealed' ORDER BY pack_id",
                    vec![],
                )
                .into_iter()
                .filter(|id| !scoped || visible_pack(db, v, id))
                .map(PackId)
                .collect(),
            ))
        }
        Op::GetEncryptionMeta {} => {
            let meta = if let Some(m) = load_encryption_meta(db, v)? {
                m
            } else if head(db, v).is_ok() {
                ensure_volume_encryption(db, v)?
            } else {
                return Err(Errno::ENOENT.into());
            };
            Ok(Reply::EncryptionMeta(meta))
        }
        Op::GetDekWraps {
            recipient_kid_hex,
            key_epoch,
        } => {
            if !w::is_valid_key_id_hex(&recipient_kid_hex) {
                return Err(Errno::EINVAL.into());
            }
            if let Some(ep) = key_epoch
                && ep < KEY_EPOCH_INITIAL
            {
                return Err(Errno::EINVAL.into());
            }
            if is_kid_revoked(db, v, &recipient_kid_hex) {
                return Err(Errno::EACCES.into());
            }
            // Non-admin callers may only fetch wraps bound to their own authenticated ML-KEM kid,
            // or a retained `pending_rotation_handoff` sole-owner wrap handed off to their new key.
            if !g.admin
                && !g.tenant_admin
                && !g.has_caller_kem_kid(&recipient_kid_hex)
                && !is_authorized_pending_rotation_handoff(db, g, v, &recipient_kid_hex)
            {
                return Err(Errno::EACCES.into());
            }
            let meta = if let Some(m) = load_encryption_meta(db, v)? {
                m
            } else if head(db, v).is_ok() {
                ensure_volume_encryption(db, v)?
            } else {
                return Err(Errno::ENOENT.into());
            };
            if !meta.mode.is_encrypted() {
                return Ok(Reply::DekWraps {
                    meta,
                    wraps: Vec::new(),
                    sealed_keyring: None,
                });
            }
            #[derive(Deserialize)]
            struct WrapRow {
                recipient_kid_hex: String,
                granter_kid_hex: String,
                origin_lineage_id: String,
                key_epoch: u32,
                wrap_json: String,
            }
            let rows = if let Some(ep) = key_epoch {
                db.rows::<WrapRow>(
                    "SELECT recipient_kid_hex, granter_kid_hex, origin_lineage_id, key_epoch, wrap_json \
                     FROM volume_dek_wraps \
                     WHERE volume_id = ? AND recipient_kid_hex = ? AND key_epoch = ? \
                     ORDER BY key_epoch DESC",
                    vec![text(&v.0), text(&recipient_kid_hex), int(ep)],
                )
            } else {
                db.rows::<WrapRow>(
                    "SELECT recipient_kid_hex, granter_kid_hex, origin_lineage_id, key_epoch, wrap_json \
                     FROM volume_dek_wraps \
                     WHERE volume_id = ? AND recipient_kid_hex = ? \
                     ORDER BY key_epoch DESC",
                    vec![text(&v.0), text(&recipient_kid_hex)],
                )
            };
            let mut wraps = Vec::with_capacity(rows.len());
            for row in rows {
                let origin_lineage_id =
                    lineage_id_from_hex(&row.origin_lineage_id).map_err(|_| Errno::EIO)?;
                wraps.push(w::StoredDekWrap {
                    recipient_kid_hex: row.recipient_kid_hex,
                    granter_kid_hex: row.granter_kid_hex,
                    origin_lineage_id,
                    key_epoch: row.key_epoch,
                    wrap_json: row.wrap_json,
                });
            }
            let load_keyring = |lineage: &LineageId, ep: KeyEpoch| -> VResult<Option<Vec<u8>>> {
                string(
                    db,
                    "SELECT sealed_keyring v FROM volume_keyrings \
                     WHERE volume_id = ? AND origin_lineage_id = ? AND key_epoch = ?",
                    vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(ep)],
                )
                .map(|b64| STANDARD.decode(b64).map_err(|_| Errno::EIO))
                .transpose()
            };
            let target_epoch = key_epoch.unwrap_or(meta.key_epoch);
            let mut sealed_keyring = load_keyring(&meta.origin_lineage_id, target_epoch)?;
            if sealed_keyring.is_none()
                && key_epoch.is_none()
                && let Some(first) = wraps.first()
                && (first.origin_lineage_id != meta.origin_lineage_id
                    || first.key_epoch != target_epoch)
            {
                sealed_keyring = load_keyring(&first.origin_lineage_id, first.key_epoch)?;
            }
            Ok(Reply::DekWraps {
                meta,
                wraps,
                sealed_keyring,
            })
        }
        Op::RotateKeyEpoch { lease, update } => {
            let h = writer_head(db, v, g)?;
            verify_lease(db, &h, lease, g)?;
            let (mut meta, min_write_epoch_u64) = ensure_volume_encryption_u64(db, v)?;
            if !meta.mode.is_encrypted() {
                return Err(Errno::EINVAL.into());
            }
            update.validate()?;
            if update.origin_lineage_id != meta.origin_lineage_id {
                return Err(Errno::EINVAL.into());
            }
            let has_wraps = wrap_count(db, v) > 0;
            let ever_initialized = volume_ever_initialized_wraps(db, v);
            let has_own_wraps = own_lineage_wrap_count(db, v, &meta.origin_lineage_id) > 0;
            let initial_seed = !has_wraps
                && !ever_initialized
                && h.epoch == 0
                && !meta.rekey_required
                && meta.key_epoch == KEY_EPOCH_INITIAL
                && min_write_epoch_u64 == u64::from(KEY_EPOCH_INITIAL)
                && update.new_key_epoch == KEY_EPOCH_INITIAL;
            // Freshly forked child (`origin_lineage_id` is brand-new with 0 wraps, parent lineage
            // is in `ancestor_lineages`, `rekey_required = true`, `epoch = 0`): accept epoch 1
            // (browser `init_epoch_one_on_empty_volume` first-mount) in addition to epoch 2.
            let fork_initial_seed = !has_own_wraps
                && h.epoch == 0
                && !meta.ancestor_lineages.is_empty()
                && meta.rekey_required
                && meta.key_epoch == KEY_EPOCH_INITIAL
                && min_write_epoch_u64 == u64::from(KEY_EPOCH_INITIAL) + 1
                && update.new_key_epoch == KEY_EPOCH_INITIAL;
            if !initial_seed && !fork_initial_seed {
                if u64::from(update.new_key_epoch) < min_write_epoch_u64 {
                    return Err(VolErr::rekey_required());
                }
                let expected_next = meta.key_epoch.checked_add(1).ok_or(Errno::ENOSPC)?;
                if update.new_key_epoch != expected_next {
                    return Err(Errno::EINVAL.into());
                }
            }
            verify_key_epoch_update(db, g, v, &update, iam_allowed_kids)?;
            save_key_epoch_update(db, v, &update);
            purge_pending_rotation_handoffs(db, v);
            meta.key_epoch = update.new_key_epoch;
            meta.min_write_epoch = update.new_key_epoch;
            meta.rekey_required = false;
            meta.validate()?;
            save_encryption_meta(db, v, &meta)?;
            Ok(Reply::EncryptionMeta(meta))
        }
        Op::InitVolumeMode {
            mode,
            initial_epoch,
        } => {
            if !mode.is_encrypted()
                && load_encryption_meta(db, v)?.is_some_and(|m| m.mode.is_encrypted())
            {
                return Err(Errno::EACCES.into());
            }
            if wrap_count(db, v) > 0 || volume_ever_initialized_wraps(db, v) {
                let existing_head = match head(db, v) {
                    Ok(h) => Some(h),
                    Err(Errno::ENOENT) => None,
                    Err(e) => return Err(e.into()),
                };
                let head_empty = existing_head
                    .as_ref()
                    .is_none_or(|h| h.epoch == 0 && !h.modified && h.root == CasDigest::ZERO);
                let has_published_state = number(
                    db,
                    "SELECT 1 n FROM snapshots WHERE volume = ? LIMIT 1",
                    vec![text(&v.0)],
                )
                .is_some()
                    || has_committed_receipt(db, v);
                if !mode.is_encrypted() || !head_empty || has_published_state {
                    return Err(Errno::EEXIST.into());
                }
                let Some(ref upd) = initial_epoch else {
                    return Err(Errno::EEXIST.into());
                };
                // Always verify caller authority, ML-DSA-87 signatures, and non-revoked recipients
                // BEFORE comparing against persisted wraps so retries fail closed cleanly.
                // Map strict-subset mismatch (`ESTALE`) to `EEXIST` because an idempotent retry of
                // `InitVolumeMode` with fewer wraps conflicts with the already-initialized manifest.
                match verify_key_epoch_update(db, g, v, upd, iam_allowed_kids) {
                    Ok(()) => {}
                    Err(Errno::ESTALE) => return Err(Errno::EEXIST.into()),
                    Err(e) => return Err(e.into()),
                }
                if let Some((em, min_write_u64)) = load_encryption_meta_u64(db, v)?
                    && matches_initialized_epoch_manifest(db, v, &em, min_write_u64, upd)?
                {
                    return Ok(Reply::EncryptionMeta(em));
                }
                return Err(Errno::EEXIST.into());
            }
            for table in ["snapshots", "staged_nodes", "staging_pins"] {
                if number(
                    db,
                    &format!("SELECT 1 n FROM {table} WHERE volume = ? LIMIT 1"),
                    vec![text(&v.0)],
                )
                .is_some()
                {
                    return Err(Errno::EEXIST.into());
                }
            }
            if has_committed_receipt(db, v) {
                return Err(Errno::EEXIST.into());
            }
            let existing_head = match head(db, v) {
                Ok(h) => Some(h),
                Err(Errno::ENOENT) => None,
                Err(e) => return Err(e.into()),
            };
            if existing_head
                .as_ref()
                .is_some_and(|h| h.epoch > 0 || h.modified)
            {
                if !mode.is_encrypted()
                    && load_encryption_meta(db, v)?.is_none_or(|m| m.mode.is_encrypted())
                {
                    return Err(Errno::EACCES.into());
                }
                return Err(Errno::EEXIST.into());
            }
            let truly_empty = existing_head
                .as_ref()
                .is_none_or(|h| h.epoch == 0 && !h.modified && h.root == CasDigest::ZERO);
            let existing_meta = load_encryption_meta(db, v)?;
            match mode {
                VolumeEncryptionMode::PublicUnencrypted => {
                    if initial_epoch.is_some() {
                        return Err(Errno::EINVAL.into());
                    }
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| m.mode.is_encrypted())
                    {
                        return Err(Errno::EACCES.into());
                    }
                    if existing_head.is_some() {
                        return Err(Errno::EACCES.into());
                    }
                    if !g.can_use_public_unencrypted(v) {
                        return Err(Errno::EACCES.into());
                    }
                    let meta = VolumeEncryptionMeta::public_unencrypted();
                    save_encryption_meta(db, v, &meta)?;
                    Ok(Reply::EncryptionMeta(meta))
                }
                VolumeEncryptionMode::Encrypted => {
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| !m.mode.is_encrypted())
                        && existing_head.is_some()
                    {
                        return Err(Errno::EEXIST.into());
                    }
                    let meta = if let Some(em) = existing_meta.filter(|m| m.mode.is_encrypted()) {
                        if em.rekey_required {
                            return Err(Errno::EEXIST.into());
                        }
                        if let Some(ref upd) = initial_epoch {
                            if truly_empty {
                                verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                                let m = VolumeEncryptionMeta::encrypted(
                                    upd.origin_lineage_id,
                                    upd.new_key_epoch,
                                )?;
                                save_encryption_meta(db, v, &m)?;
                                save_key_epoch_update(db, v, upd);
                                m
                            } else {
                                if em.key_epoch != KEY_EPOCH_INITIAL
                                    || upd.new_key_epoch != em.key_epoch
                                    || upd.origin_lineage_id != em.origin_lineage_id
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                                verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                                save_key_epoch_update(db, v, upd);
                                em
                            }
                        } else {
                            if em.key_epoch != KEY_EPOCH_INITIAL {
                                return Err(Errno::EEXIST.into());
                            }
                            em
                        }
                    } else if let Some(ref upd) = initial_epoch {
                        if !truly_empty && upd.new_key_epoch != KEY_EPOCH_INITIAL {
                            return Err(Errno::EINVAL.into());
                        }
                        verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                        let m = VolumeEncryptionMeta::encrypted(
                            upd.origin_lineage_id,
                            upd.new_key_epoch,
                        )?;
                        save_encryption_meta(db, v, &m)?;
                        save_key_epoch_update(db, v, upd);
                        m
                    } else {
                        let m = VolumeEncryptionMeta::encrypted(
                            generate_lineage_id()?,
                            KEY_EPOCH_INITIAL,
                        )?;
                        save_encryption_meta(db, v, &m)?;
                        m
                    };
                    Ok(Reply::EncryptionMeta(meta))
                }
            }
        }
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids,
        } => {
            if !g.can_revoke_members() {
                return Err(Errno::EACCES.into());
            }
            w::validate_revoked_recipient_kids(&revoked_recipient_kids)?;
            if load_encryption_meta(db, v)?.is_none() && head(db, v).is_err() {
                return Err(Errno::ENOENT.into());
            }
            let meta = apply_revoke_on_volume(db, v, &revoked_recipient_kids)?;
            Ok(Reply::EncryptionMeta(meta))
        }
        Op::RunGc {} => Err(Errno::EACCES.into()),
        Op::FactoryResetVolume {
            expected,
            force_evict_readers,
            new_head,
            new_nodes,
            encryption_mode,
            initial_epoch,
        } => {
            if !g.can_write || !g.scope.allows_volume(&v.0, true) {
                return Err(Errno::EACCES.into());
            }
            let existing_head = match head(db, v) {
                Ok(h) => Some(h),
                Err(Errno::ENOENT) => None,
                Err(e) => return Err(e.into()),
            };
            let existing_enc = load_encryption_meta(db, v)?;

            // Fail-closed: reject PublicUnencrypted unless caller is tenant_admin.
            if existing_enc
                .as_ref()
                .is_some_and(|m| !m.mode.is_encrypted())
                && !g.tenant_admin
            {
                return Err(Errno::EACCES.into());
            }

            // Fail-closed: on wrap-initialized encrypted volumes require caller holds an active
            // non-revoked wrap OR grant.tenant_admin.
            let existing_is_encrypted = existing_enc.as_ref().is_none_or(|m| m.mode.is_encrypted());
            let wraps_initialized = volume_ever_initialized_wraps(db, v) || wrap_count(db, v) > 0;
            if existing_is_encrypted && wraps_initialized && !g.tenant_admin {
                let holders = active_wrap_holders_db(db, v, None)?;
                let caller_approved = holders
                    .active_kids
                    .iter()
                    .chain(holders.pending_replacement_kids.iter())
                    .any(|kid| g.has_caller_kem_kid(kid) && !is_kid_revoked(db, v, kid));
                if !caller_approved {
                    return Err(Errno::EACCES.into());
                }
            }

            // Optional CAS head verification + active reader/writer eviction gating.
            if let Some(ref exp) = expected {
                let Some(ref h) = existing_head else {
                    return Err(Errno::ENOENT.into());
                };
                compare(db, h, exp, g)?;
                if !force_evict_readers {
                    readers(db, v)?;
                }
            } else if !force_evict_readers {
                readers(db, v)?;
                if number(
                    db,
                    "SELECT 1 n FROM writer_leases WHERE volume=? AND owner!=? AND expires>?",
                    vec![text(&v.0), text(&g.owner), int(auth::now())],
                )
                .is_some()
                {
                    return Err(Errno::EBUSY.into());
                }
            }

            // Collect ALL prior lineages for strict cryptographic lineage break enforcement.
            let mut forbidden_lineages: HashSet<LineageId> = HashSet::new();
            if let Some(ref enc) = existing_enc
                && enc.mode.is_encrypted()
            {
                if !enc.origin_lineage_id.is_zero() {
                    forbidden_lineages.insert(enc.origin_lineage_id);
                }
                for &anc in &enc.ancestor_lineages {
                    if !anc.is_zero() {
                        forbidden_lineages.insert(anc);
                    }
                }
            }
            for table in [
                "volume_dek_wraps",
                "volume_keyrings",
                "volume_dek_request_receipts",
            ] {
                for lin_hex in strings(
                    db,
                    &format!("SELECT DISTINCT origin_lineage_id v FROM {table} WHERE volume_id=?"),
                    vec![text(&v.0)],
                ) {
                    if let Ok(lin) = lineage_id_from_hex(&lin_hex)
                        && !lin.is_zero()
                    {
                        forbidden_lineages.insert(lin);
                    }
                }
            }

            // Validate replacement payload BEFORE purging any state so failed calls mutate nothing.
            if new_head.is_none() && !new_nodes.is_empty() {
                return Err(Errno::EINVAL.into());
            }
            if encryption_mode == Some(VolumeEncryptionMode::PublicUnencrypted)
                && (!g.tenant_admin
                    || existing_enc.as_ref().is_some_and(|m| m.mode.is_encrypted())
                    || !g.can_use_public_unencrypted(v))
            {
                return Err(Errno::EACCES.into());
            }
            if let Some(ref upd) = initial_epoch {
                verify_factory_reset_initial_epoch(db, g, v, upd, iam_allowed_kids)?;
                if forbidden_lineages.contains(&upd.origin_lineage_id) {
                    return Err(Errno::EINVAL.into());
                }
            }

            let reinit_plan: Option<(Option<VolumeHead>, VolumeEncryptionMeta)> =
                if let Some(ref nh) = new_head {
                    if nh.volume != *v {
                        return Err(Errno::EINVAL.into());
                    }
                    if nh.format_version != cowtree::COWFS_FORMAT_VERSION {
                        return Err(Errno::EPROTONOSUPPORT.into());
                    }
                    if nh.parent_volume.is_some() {
                        return Err(Errno::EINVAL.into());
                    }
                    if let Some(ref ne) = nh.encryption {
                        ne.validate()?;
                        if !ne.ancestor_lineages.is_empty() || ne.rekey_required {
                            return Err(Errno::EINVAL.into());
                        }
                    }
                    if let (Some(explicit), Some(ne)) = (encryption_mode, nh.encryption.as_ref())
                        && explicit != ne.mode
                    {
                        return Err(Errno::EINVAL.into());
                    }
                    let target_mode = encryption_mode
                        .or_else(|| nh.encryption.as_ref().map(|e| e.mode))
                        .unwrap_or(VolumeEncryptionMode::Encrypted);
                    if existing_enc.as_ref().is_some_and(|m| m.mode.is_encrypted())
                        && !target_mode.is_encrypted()
                    {
                        return Err(Errno::EACCES.into());
                    }
                    let meta = match target_mode {
                        VolumeEncryptionMode::PublicUnencrypted => {
                            if initial_epoch.is_some() {
                                return Err(Errno::EINVAL.into());
                            }
                            if !g.tenant_admin || !g.can_use_public_unencrypted(v) {
                                return Err(Errno::EACCES.into());
                            }
                            VolumeEncryptionMeta::public_unencrypted()
                        }
                        VolumeEncryptionMode::Encrypted => {
                            let populated = nh.root != CasDigest::ZERO || !new_nodes.is_empty();
                            if populated && initial_epoch.is_none() {
                                return Err(Errno::EINVAL.into());
                            }
                            if let Some(ref ne) = nh.encryption {
                                if ne.key_epoch != KEY_EPOCH_INITIAL
                                    || ne.min_write_epoch != KEY_EPOCH_INITIAL
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                                if !ne.origin_lineage_id.is_zero()
                                    && forbidden_lineages.contains(&ne.origin_lineage_id)
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                            }
                            let lineage = if let Some(ref upd) = initial_epoch {
                                if let Some(ref ne) = nh.encryption
                                    && !ne.origin_lineage_id.is_zero()
                                    && ne.origin_lineage_id != upd.origin_lineage_id
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                                upd.origin_lineage_id
                            } else if let Some(ref ne) = nh.encryption
                                && !ne.origin_lineage_id.is_zero()
                            {
                                ne.origin_lineage_id
                            } else {
                                let mut fresh_lin = generate_lineage_id()?;
                                while forbidden_lineages.contains(&fresh_lin) {
                                    fresh_lin = generate_lineage_id()?;
                                }
                                fresh_lin
                            };
                            VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?
                        }
                    };
                    verify_nodes(
                        db,
                        v,
                        nh.root,
                        &new_nodes,
                        NodeScope::SuppliedOnly,
                        &HashSet::new(),
                        &meta,
                    )?;
                    Some((Some(nh.clone()), meta))
                } else if let Some(ref upd) = initial_epoch {
                    if encryption_mode == Some(VolumeEncryptionMode::PublicUnencrypted) {
                        return Err(Errno::EINVAL.into());
                    }
                    let meta =
                        VolumeEncryptionMeta::encrypted(upd.origin_lineage_id, KEY_EPOCH_INITIAL)?;
                    Some((None, meta))
                } else {
                    None
                };

            // Strictly monotonic incarnation fencing across resets.
            let prior_inc = checkpoint(db)?
                .store_incarnation
                .max(existing_head.as_ref().map_or(0, |h| h.incarnation));
            let new_incarnation = next(prior_inc)?;

            let (purged_wraps, purged_snapshots, purged_keyrings) =
                factory_reset_purge_volume(db, v);
            db.run(
                "UPDATE schema_meta SET store_incarnation=?",
                vec![int(new_incarnation)],
            );

            let new_origin_lineage_id = if let Some((opt_head, meta)) = reinit_plan {
                let lin_out = meta.mode.is_encrypted().then_some(meta.origin_lineage_id);
                save_encryption_meta(db, v, &meta)?;
                if let Some(ref upd) = initial_epoch {
                    save_key_epoch_update(db, v, upd);
                }
                if let Some(nh) = opt_head {
                    let mut clean_head = empty_head(v, nh.root, new_incarnation);
                    clean_head.encryption = Some(meta);
                    save(db, &clean_head);
                }
                lin_out
            } else {
                None
            };

            Ok(Reply::FactoryReset(w::FactoryResetResp {
                purged_wraps,
                purged_snapshots,
                purged_keyrings,
                new_incarnation,
                new_origin_lineage_id,
            }))
        }
    }
}
