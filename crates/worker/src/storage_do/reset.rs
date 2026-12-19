use super::*;
use crate::{
    auth,
    db::{Db, int, text},
};
use abi::{
    Errno,
    remote_volume::{self as w, Operation as Op},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cowtree::{Digest, VolumeHead, VolumeId, digest_to_hex as hex};
use serde::Deserialize;

pub(super) fn grace(db: &mut Db, h: &VolumeHead) {
    db.run(
        "INSERT OR REPLACE INTO grace_pins VALUES(?,?,?)",
        vec![
            text(&h.volume.0),
            text(&hex(&h.root)),
            int(auth::now() + w::GC_GRACE_WINDOW_SECS),
        ],
    );
}
pub(super) fn clear_volume_keep_revoked(db: &mut Db, v: &VolumeId) {
    for table in [
        "indexed_volumes",
        "volume_roots",
        "volume_nodes",
        "volume_blocks",
        "writer_leases",
        "staging_pins",
        "receipts",
        "ro_pins",
        "snapshots",
        "volumes",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume=?"),
            vec![text(&v.0)],
        );
    }
    for table in [
        "volume_dek_wraps",
        "volume_keyrings",
        "volume_encryption",
        "volume_pending_rotation_handoffs",
        "volume_staged_rotation_handoffs",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume_id=?"),
            vec![text(&v.0)],
        );
    }
    db.run(
        "DELETE FROM staged_pack_entries WHERE pin NOT IN (SELECT id FROM staging_pins)",
        vec![],
    );
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE owner_volume = ?",
        vec![text(&v.0)],
    );
}
pub(super) fn clear_volume(db: &mut Db, v: &VolumeId) {
    clear_volume_keep_revoked(db, v);
    db.run(
        "DELETE FROM volume_revoked_kids WHERE volume_id=?",
        vec![text(&v.0)],
    );
}
pub(super) fn purge_volume(db: &mut Db, v: &VolumeId) {
    clear_volume(db, v);
    for table in ["staged_nodes", "grace_pins", "quarantined_volumes"] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume=?"),
            vec![text(&v.0)],
        );
    }
    db.run(
        "DELETE FROM staged_blocks WHERE pin NOT IN (SELECT id FROM staging_pins)",
        vec![],
    );
    db.run(
        "DELETE FROM catalog_forks WHERE source=?1 OR target=?1",
        vec![text(&v.0)],
    );
}

/// Cryptographically purge all historical wraps, keyrings, receipts, handoffs, snapshots, pins,
/// leases, staging state, and volume data references for `v` (preserving `volume_revoked_kids`
/// and never creating a 600s `grace_pins` retention row). Returns `(purged_wraps,
/// purged_snapshots, purged_keyrings)`.
pub(super) fn factory_reset_purge_volume(db: &mut Db, v: &VolumeId) -> (u64, u64, u64) {
    let purged_wraps = number(
        db,
        "SELECT COUNT(*) n FROM volume_dek_wraps WHERE volume_id=?",
        vec![text(&v.0)],
    )
    .unwrap_or(0);
    let purged_snapshots = number(
        db,
        "SELECT COUNT(*) n FROM snapshots WHERE volume=?",
        vec![text(&v.0)],
    )
    .unwrap_or(0);
    let purged_keyrings = number(
        db,
        "SELECT COUNT(*) n FROM volume_keyrings WHERE volume_id=?",
        vec![text(&v.0)],
    )
    .unwrap_or(0);

    for table in [
        "volume_dek_wraps",
        "volume_keyrings",
        "volume_dek_request_receipts",
        "volume_pending_rotation_handoffs",
        "volume_staged_rotation_handoffs",
        "volume_encryption",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume_id=?"),
            vec![text(&v.0)],
        );
    }
    for table in [
        "snapshots",
        "ro_pins",
        "grace_pins",
        "writer_leases",
        "staging_pins",
        "staged_nodes",
        "volume_roots",
        "volume_nodes",
        "volume_blocks",
        "indexed_volumes",
        "receipts",
        "volumes",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume=?"),
            vec![text(&v.0)],
        );
    }
    db.run(
        "DELETE FROM staged_pack_entries WHERE pin NOT IN (SELECT id FROM staging_pins)",
        vec![],
    );
    db.run(
        "DELETE FROM staged_blocks WHERE pin NOT IN (SELECT id FROM staging_pins)",
        vec![],
    );
    db.run(
        "DELETE FROM catalog_forks WHERE source=?1 OR target=?1",
        vec![text(&v.0)],
    );
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE owner_volume = ?",
        vec![text(&v.0)],
    );
    (purged_wraps, purged_snapshots, purged_keyrings)
}

/// A retired generation is permanently fenced, even after another generation is retired.
/// Legacy catalog entries may adopt their original data once during the schema upgrade.
pub(super) fn fence_volume_generation(
    db: &mut Db,
    v: &VolumeId,
    generation: Option<&str>,
    deleting: bool,
) -> VResult<bool> {
    let Some(generation) = generation else {
        if number(
            db,
            "SELECT 1 n FROM volume_generations WHERE volume=? LIMIT 1",
            vec![text(&v.0)],
        )
        .is_some()
        {
            return Err(Errno::ESTALE);
        }
        return Ok(false);
    };
    if !crate::tenancy::valid_generation(generation) {
        return Err(Errno::ESTALE);
    }
    let state = number(
        db,
        "SELECT retired n FROM volume_generations WHERE volume=? AND generation=?",
        vec![text(&v.0), text(generation)],
    );
    if state == Some(1) {
        return if deleting {
            Ok(false)
        } else {
            Err(Errno::ESTALE)
        };
    }
    if !deleting && state == Some(0) {
        return Ok(false);
    }
    let live = string(
        db,
        "SELECT generation v FROM volume_generations WHERE volume=? AND retired=0",
        vec![text(&v.0)],
    );
    if deleting && live.as_deref().is_some_and(|g| g != generation) {
        return Err(Errno::ESTALE);
    }
    purge_volume(db, v);
    db.run(
        "UPDATE volume_generations SET retired=1 WHERE volume=? AND retired=0",
        vec![text(&v.0)],
    );
    db.run(
        "INSERT OR REPLACE INTO volume_generations VALUES(?,?,?)",
        vec![text(&v.0), text(generation), int(u8::from(deleting))],
    );
    Ok(true)
}

pub(super) fn fence_action_generation(
    db: &mut Db,
    volume: &VolumeId,
    generation: Option<&str>,
    abandon: bool,
) -> VResult<()> {
    // Abandon carries an existing upload capability. It may release its reservation after
    // credentials expire, but only a freshly authorized request can activate a generation.
    if abandon && let Some(generation) = generation {
        if number(
            db,
            "SELECT 1 n FROM volume_generations WHERE volume=? AND generation=? AND retired=0",
            vec![text(&volume.0), text(generation)],
        )
        .is_none()
        {
            return Err(Errno::ESTALE);
        }
        return Ok(());
    }
    fence_volume_generation(db, volume, generation, false).map(|_| ())
}

pub(super) fn save_status_with_rekey(
    db: &mut Db,
    v: &VolumeId,
    id: &[u8; 16],
    hash: &Digest,
    status: &w::Status,
    rekey_required: bool,
) -> VResult<()> {
    db.run(
        "INSERT OR IGNORE INTO receipts(volume,op_id,payload_hash,status,rekey_required) VALUES(?,?,?,?,?)",
        vec![
            text(&v.0),
            text(&STANDARD.encode(id)),
            text(&hex(hash)),
            text(&json(status)?),
            int(u8::from(rekey_required)),
        ],
    );
    Ok(())
}
pub(super) fn save_status(
    db: &mut Db,
    v: &VolumeId,
    id: &[u8; 16],
    hash: &Digest,
    status: &w::Status,
) -> VResult<()> {
    save_status_with_rekey(db, v, id, hash, status, false)
}
pub(super) fn status_with_rekey(
    db: &Db,
    v: &VolumeId,
    id: &[u8; 16],
) -> VResult<(w::Status, bool)> {
    #[derive(Deserialize)]
    struct ReceiptRow {
        status: String,
        #[serde(default)]
        rekey_required: u8,
    }
    let Some(row) = db
        .rows::<ReceiptRow>(
            "SELECT status, rekey_required FROM receipts WHERE volume=? AND op_id=?",
            vec![text(&v.0), text(&STANDARD.encode(id))],
        )
        .pop()
    else {
        return Ok((w::Status::Pending, false));
    };
    Ok((parse(&row.status)?, row.rekey_required != 0))
}
pub(super) fn status(db: &Db, v: &VolumeId, id: &[u8; 16]) -> VResult<w::Status> {
    status_with_rekey(db, v, id).map(|(s, _)| s)
}
/// Return `true` iff `v` has at least one non-aborted (committed or unrecognized/legacy) receipt.
/// Aborted `Commit`/`Receive` receipts (`Status::Aborted`) never publish a volume head and must
/// not block idempotent `InitVolumeMode` retries during `adopt_receive_initial_epoch`.
pub(super) fn has_committed_receipt(db: &Db, v: &VolumeId) -> bool {
    let statuses = strings(
        db,
        "SELECT DISTINCT status v FROM receipts WHERE volume = ?",
        vec![text(&v.0)],
    );
    statuses
        .into_iter()
        .any(|raw| match parse::<w::Status>(&raw) {
            Ok(w::Status::Aborted { .. } | w::Status::Pending) => false,
            Ok(w::Status::Committed(_)) | Err(_) => true,
        })
}

impl Grant {
    pub(crate) fn has_caller_kem_kid(&self, kid: &str) -> bool {
        self.kem_kid_hex.as_deref() == Some(kid)
            || self.caller_keys.iter().any(|k| k.kem_kid_hex == kid)
    }

    pub(crate) fn caller_key_for_dsa(
        &self,
        dsa_kid_hex: &str,
    ) -> Option<(Option<String>, [u8; pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN])> {
        let decode_and_check = |pk_b64: &str| {
            let pk = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
                pk_b64,
                "ml_dsa_87_pk_b64",
            )
            .ok()?;
            (pqc_auth::volume_key_id_hex(&pk) == dsa_kid_hex).then_some(pk)
        };
        if self.dsa_kid_hex.as_deref() == Some(dsa_kid_hex)
            && let Some(pk_b64) = self.ml_dsa_87_pk_b64.as_deref()
            && let Some(pk) = decode_and_check(pk_b64)
        {
            return Some((self.kem_kid_hex.clone(), pk));
        }
        for key in &self.caller_keys {
            if key.dsa_kid_hex == dsa_kid_hex
                && let Some(pk) = decode_and_check(&key.ml_dsa_87_pk_b64)
            {
                return Some((Some(key.kem_kid_hex.clone()), pk));
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn caller_dsa_pk_for(
        &self,
        dsa_kid_hex: &str,
    ) -> Option<[u8; pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN]> {
        self.caller_key_for_dsa(dsa_kid_hex).map(|(_, pk)| pk)
    }

    pub(crate) fn can_use_public_unencrypted(&self, _volume: &VolumeId) -> bool {
        self.allow_public_unencrypted
    }

    pub(crate) fn can_revoke_members(&self) -> bool {
        self.can_write && (self.admin || self.tenant_admin || !self.tenant.starts_with("org-"))
    }

    pub(crate) fn permits(&self, volume: &VolumeId, action: &Action) -> bool {
        let (needs_read, needs_write) = match action {
            Action::Stat { .. } => (true, false),
            Action::RevokedKids | Action::ActiveWrapHolders => (false, false),
            Action::InstallApprovedWrap { .. } => (false, true),
            Action::CheckApprovedWrapReceipt {
                fence_if_absent, ..
            } => (false, *fence_if_absent),
            Action::Begin { .. } | Action::Seal { .. } | Action::Abandon { .. } => (false, true),
            Action::Rpc(Op::Hello { .. } | Op::FormatVersion {}) => (false, false),
            Action::Rpc(Op::Fork { .. }) => (true, true),
            Action::Rpc(op) => (!op.writes(), op.writes()),
        };
        (self.can_read || self.can_write)
            && (!needs_read || self.can_read)
            && (!needs_write || self.can_write)
            && self.scope.allows_volume(&volume.0, needs_write)
    }
}

#[cfg(all(test, unix))]
pub(crate) fn test_storage_db(tenant: &str) -> Db {
    let mut db = Db::testing(&[SCHEMA]);
    db.run(
        "INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,?,1,1,'start',1)",
        vec![text(tenant)],
    );
    db
}
