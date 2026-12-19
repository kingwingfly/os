use super::leases::save;
use super::leases::verify_lease;
use super::leases::writer_head;
use super::reset::grace;
use super::reset::save_status;
use super::reset::status_with_rekey;
use super::rotation::has_active_wrap_for_epoch;
use super::rotation::initial_receive_historical_cap;
use super::rotation::load_node_encryption_info;
use super::rotation::load_pack_epoch_and_lineage;
use super::rotation::validate_block_loc_for_mode;
use super::rotation::verify_and_adopt_existing_subtree_for_restore;
use super::rotation::verify_existing_node_encryption;
use super::rotation::verify_pack_epoch_for_commit;
use super::rpc::rpc;
use super::schema::ensure_volume_encryption;
use super::schema::head;
#[cfg(test)]
use super::schema::load_encryption_meta;
use super::schema::save_encryption_meta;
use super::*;
use crate::{
    auth,
    db::{Db, int, text},
};
use abi::{
    Errno,
    remote_volume::{self as w, Operation as Op, Response as Reply},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cowtree::{
    BlockLoc, CasDigest, Digest, ENVELOPE_EDGE_LEVEL_ANY, EnvelopeKind, KEY_EPOCH_INITIAL,
    KEY_EPOCH_UNENCRYPTED, KeyEpoch, LineageId, MAX_ANCESTOR_LINEAGES, Node, PackId,
    PackIndexEntry, PackMeta, RootObject, VolumeEncryptionMeta, VolumeEncryptionMode, VolumeId,
    digest_from_hex, digest_to_hex as hex, inspect_outer_envelope_verified, is_encrypted_envelope,
    lineage_id_to_hex, sha384,
};
use serde::Deserialize;
use std::collections::HashSet;

pub(super) fn block(db: &Db, key: &str) -> VResult<Option<BlockLoc>> {
    string(
        db,
        "SELECT loc v FROM blocks JOIN packs USING(pack_id) WHERE digest=? AND status='sealed'",
        vec![text(key)],
    )
    .map(|s| parse(&s))
    .transpose()
}
pub(super) fn node_kind(db: &Db, d: &Digest, level: i16) -> VResult<()> {
    if number(
        db,
        "SELECT 1 n FROM nodes WHERE digest=? AND kind=?",
        vec![text(&hex(d)), int(level)],
    )
    .is_none()
    {
        return Err(Errno::EIO);
    }
    Ok(())
}
// A volume's index counts distinct live parents of each immutable node or block. Adding a
// root stops at shared subtrees. Removing its last reference visits only newly unreachable
// objects. Forks stay O(1): an index is materialized on the first scoped access to a volume.
pub(super) fn indexed(db: &Db, v: &VolumeId) -> bool {
    number(
        db,
        "SELECT 1 n FROM indexed_volumes WHERE volume=?",
        vec![text(&v.0)],
    )
    .is_some()
}
pub(super) fn visible_node(db: &Db, v: &VolumeId, digest: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_nodes WHERE volume=? AND digest=?",
        vec![text(&v.0), text(digest)],
    )
    .is_some()
}
pub(super) fn visible_block(db: &Db, v: &VolumeId, digest: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_blocks WHERE volume=? AND digest=?",
        vec![text(&v.0), text(digest)],
    )
    .is_some()
}
pub(super) fn visible_pack(db: &Db, v: &VolumeId, pack: &str) -> bool {
    number(db, "SELECT 1 n FROM blocks b JOIN volume_blocks v ON v.digest=b.digest WHERE b.pack_id=? AND v.volume=? LIMIT 1",
           vec![text(pack), text(&v.0)]).is_some()
}
pub(super) fn clear_foreign_pack_owner(db: &mut Db, pack_id: &str, v: &VolumeId) {
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE pack_id = ? AND (owner_volume IS NULL OR owner_volume != ?)",
        vec![text(pack_id), text(&v.0)],
    );
}
pub(super) fn is_exclusive_pack_owner(db: &Db, pack_id: &str, v: &VolumeId, now_ts: u64) -> bool {
    let Some(owner) = string(
        db,
        "SELECT owner_volume v FROM packs WHERE pack_id = ? AND owner_volume IS NOT NULL",
        vec![text(pack_id)],
    ) else {
        return false;
    };
    if owner.is_empty() || owner != v.0 {
        return false;
    }
    let has_foreign_block = number(
        db,
        "SELECT 1 n FROM pack_entries e \
         JOIN volume_blocks vb ON vb.digest = e.digest \
         WHERE e.pack_id = ?1 AND vb.volume != ?2 LIMIT 1",
        vec![text(pack_id), text(&v.0)],
    )
    .is_some();
    if has_foreign_block {
        return false;
    }
    let has_foreign_stage = number(
        db,
        "SELECT 1 n FROM staging_pins sp \
         WHERE sp.pack_id = ?1 AND sp.volume != ?2 AND sp.expires > ?3 LIMIT 1",
        vec![text(pack_id), text(&v.0), int(now_ts)],
    )
    .is_some();
    if has_foreign_stage {
        return false;
    }
    number(
        db,
        "SELECT 1 n FROM staging_pins sp \
         JOIN staged_blocks sb ON sb.pin = sp.id \
         JOIN pack_entries e ON e.pack_id = ?1 AND e.digest = sb.digest \
         WHERE sp.volume != ?2 AND sp.expires > ?3 LIMIT 1",
        vec![text(pack_id), text(&v.0), int(now_ts)],
    )
    .is_none()
}
pub(super) fn change_ref(db: &mut Db, table: &str, v: &VolumeId, digest: &str, add: bool) -> bool {
    let args = vec![text(&v.0), text(digest)];
    if add {
        return number(
            db,
            &format!(
                "INSERT INTO {table} VALUES(?,?,1) ON CONFLICT(volume,digest) DO UPDATE SET refs=refs+1 RETURNING refs n"
            ),
            args,
        ) == Some(1);
    }
    if number(
        db,
        &format!("DELETE FROM {table} WHERE volume=? AND digest=? AND refs=1 RETURNING 1 n"),
        args.clone(),
    )
    .is_some()
    {
        return true;
    }
    db.run(
        &format!("UPDATE {table} SET refs=refs-1 WHERE volume=? AND digest=?"),
        args,
    );
    false
}
pub(super) fn sync_root(db: &mut Db, v: &VolumeId, root: &str) {
    if !indexed(db, v) {
        return;
    }
    let args = vec![text(&v.0), text(root)];
    let existing = number(
        db,
        "SELECT expires n FROM volume_roots WHERE volume=? AND root=?",
        args.clone(),
    );
    // Zero denotes a timeless head/snapshot. Timed pins contribute their latest live expiry.
    let expires = number(
        db,
        "SELECT MIN(n) n FROM (
          SELECT 0 n FROM volumes WHERE volume=?1 AND root=?2 UNION ALL
          SELECT 0 FROM snapshots WHERE volume=?1 AND root=?2 UNION ALL
          SELECT MAX(expires) FROM (
            SELECT expires FROM ro_pins WHERE volume=?1 AND root=?2 AND expires>?3 UNION ALL
            SELECT expires FROM grace_pins WHERE volume=?1 AND root=?2 AND expires>?3)
          ) HAVING MIN(n) IS NOT NULL",
        vec![text(&v.0), text(root), int(auth::now())],
    );
    if existing == expires {
        return;
    }
    if let Some(end) = expires {
        db.run(
            "INSERT OR REPLACE INTO volume_roots VALUES(?,?,?)",
            vec![text(&v.0), text(root), int(end)],
        );
    } else {
        db.run("DELETE FROM volume_roots WHERE volume=? AND root=?", args);
    }
    if existing.is_some() == expires.is_some() {
        return;
    }
    let add = expires.is_some();
    let mut work = vec![root.to_owned()];
    while let Some(node) = work.pop() {
        if change_ref(db, "volume_nodes", v, &node, add) {
            work.extend(strings(
                db,
                "SELECT child v FROM node_edges WHERE parent=?",
                vec![text(&node)],
            ));
            for block in strings(
                db,
                "SELECT digest v FROM node_blocks WHERE parent=?",
                vec![text(&node)],
            ) {
                change_ref(db, "volume_blocks", v, &block, add);
            }
        }
    }
}
pub(super) fn ensure_volume_index(db: &mut Db, v: &VolumeId) {
    let roots = if indexed(db, v) {
        strings(
            db,
            "SELECT root v FROM volume_roots WHERE volume=? AND expires>0 AND expires<=?",
            vec![text(&v.0), int(auth::now())],
        )
    } else {
        db.run("INSERT INTO indexed_volumes VALUES(?)", vec![text(&v.0)]);
        strings(db,"SELECT root v FROM volumes WHERE volume=?1 UNION SELECT root FROM snapshots WHERE volume=?1
          UNION SELECT root FROM ro_pins WHERE volume=?1 AND expires>?2 UNION SELECT root FROM grace_pins WHERE volume=?1 AND expires>?2",vec![text(&v.0),int(auth::now())])
    };
    for root in roots {
        sync_root(db, v, &root);
    }
}
#[derive(Default)]
pub(super) struct Marks {
    pub(super) incomplete: bool,
    pub(super) nodes: HashSet<String>,
    pub(super) blocks: HashSet<String>,
    pub(super) packs: HashSet<String>,
}
pub(super) fn roots(db: &Db) -> Vec<String> {
    strings(
        db,
        "SELECT root v FROM volumes UNION SELECT root FROM snapshots UNION SELECT root FROM ro_pins WHERE expires>?1 UNION SELECT root FROM grace_pins WHERE expires>?1",
        vec![int(auth::now())],
    )
}
pub(super) fn mark(db: &Db, mut stack: Vec<String>) -> VResult<Marks> {
    let mut marks = Marks::default();
    while let Some(node) = stack.pop() {
        if !marks.nodes.insert(node.clone()) {
            continue;
        }
        if number(
            db,
            "SELECT 1 n FROM nodes WHERE digest=?",
            vec![text(&node)],
        )
        .is_none()
        {
            marks.incomplete = true;
            continue;
        }
        stack.extend(strings(
            db,
            "SELECT child v FROM node_edges WHERE parent=?",
            vec![text(&node)],
        ));
        for d in strings(
            db,
            "SELECT digest v FROM node_blocks WHERE parent=?",
            vec![text(&node)],
        ) {
            if marks.blocks.insert(d.clone()) {
                if let Some(loc) = block(db, &d)? {
                    marks.packs.insert(loc.pack_id.0);
                } else {
                    marks.incomplete = true;
                }
            }
        }
    }
    Ok(marks)
}
#[derive(Clone, Copy)]
pub(super) enum NodeScope<'a> {
    Tenant,
    Volume(&'a VolumeId),
    SuppliedOnly,
}
impl NodeScope<'_> {
    pub(super) fn allows(
        self,
        db: &Db,
        digest: &str,
        lookup: fn(&Db, &VolumeId, &str) -> bool,
    ) -> bool {
        match self {
            Self::Tenant => true,
            Self::Volume(v) => lookup(db, v, digest),
            Self::SuppliedOnly => false,
        }
    }
}
/// Index each newly verified node's direct edges. Previously committed nodes carry the same
/// invariant. GC follows the same edges, including children of young, unpublished nodes.
///
/// On `Encrypted` volumes, Option 2 zero-knowledge verification runs strictly over authenticated
/// `COWE` v2 plaintext `outer_edges` & `outer_blocks` without ever reading `enc_payload`.
pub(super) fn verify_nodes(
    db: &mut Db,
    v: &VolumeId,
    root: Digest,
    nodes: &[(Digest, Vec<u8>)],
    scope: NodeScope,
    admitted: &HashSet<String>,
    meta: &VolumeEncryptionMeta,
) -> VolResult<()> {
    let mut scratch = meta.clone();
    verify_nodes_with_restore(db, v, root, nodes, scope, admitted, &mut scratch, None)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_nodes_with_restore(
    db: &mut Db,
    v: &VolumeId,
    root: Digest,
    nodes: &[(Digest, Vec<u8>)],
    scope: NodeScope,
    admitted: &HashSet<String>,
    meta: &mut VolumeEncryptionMeta,
    restore_keyring_entries: Option<usize>,
) -> VolResult<()> {
    let mut supplied = HashSet::new();
    let mut children = Vec::new();
    let max_ancestors = restore_keyring_entries
        .map(|cap| MAX_ANCESTOR_LINEAGES.min(cap.saturating_sub(1)))
        .unwrap_or(0);
    for (d, bytes) in nodes {
        let key = hex(d);
        supplied.insert(key.clone());
        let (kind, encrypted_flag, node_lineage_hex, node_epoch) = match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let env = inspect_outer_envelope_verified(d, bytes)?;
                if env.origin_lineage_id.is_zero() {
                    return Err(Errno::EINVAL.into());
                }
                // H5: Ordinary commits/genesis (`restore_keyring_entries.is_none()`) MUST carry
                // the volume's own `origin_lineage_id` on every newly uploaded node/root. Already-
                // stored inherited ancestor nodes remain reachable by digest via `outer_edges`.
                let is_own_lineage = env.origin_lineage_id == meta.origin_lineage_id;
                let is_root = *d == root || env.kind == EnvelopeKind::RootObject;
                if !is_own_lineage {
                    if restore_keyring_entries.is_some() && !is_root {
                        if !meta.ancestor_lineages.contains(&env.origin_lineage_id) {
                            if meta.ancestor_lineages.len() >= max_ancestors {
                                return Err(Errno::EINVAL.into());
                            }
                            meta.ancestor_lineages.push(env.origin_lineage_id);
                        }
                    } else {
                        return Err(Errno::EINVAL.into());
                    }
                }
                // H8: During initial empty-volume encrypted snapshot restore with a multi-entry
                // `sealed_keyring`, inherited ancestor-lineage nodes have independent parent epoch
                // counters (`key_epoch >= 1`, even if `> meta.key_epoch`), own-lineage nodes stay
                // within `1..=meta.key_epoch`, and the root MUST match exact `meta.key_epoch`.
                let epoch_ok = if restore_keyring_entries.is_some() {
                    !meta.rekey_required
                        && if is_root {
                            env.key_epoch == meta.key_epoch
                        } else if is_own_lineage {
                            env.key_epoch >= KEY_EPOCH_INITIAL && env.key_epoch <= meta.key_epoch
                        } else {
                            env.key_epoch >= KEY_EPOCH_INITIAL
                        }
                } else {
                    meta.allows_write_epoch(env.key_epoch)
                };
                if !epoch_ok {
                    return Err(VolErr::rekey_required());
                }
                let kind = match env.kind {
                    EnvelopeKind::RootObject => {
                        if env.outer_edges.is_empty() {
                            return Err(Errno::EIO.into());
                        }
                        // M2: Reject wildcard `0xff` child levels on `EncryptedRootEnvelope` outer
                        // edges; every subvolume edge must declare its exact verified `node_level`.
                        for &(child, edge_level) in &env.outer_edges {
                            if edge_level == ENVELOPE_EDGE_LEVEL_ANY {
                                return Err(Errno::EINVAL.into());
                            }
                            children.push((key.clone(), child, Some(i16::from(edge_level))));
                        }
                        -1i16
                    }
                    EnvelopeKind::Node => {
                        if env.node_level >= 1 {
                            for &(child, edge_level) in &env.outer_edges {
                                if edge_level != env.node_level - 1 {
                                    return Err(Errno::EIO.into());
                                }
                                children.push((
                                    key.clone(),
                                    child,
                                    Some(i16::from(env.node_level) - 1),
                                ));
                            }
                        } else {
                            for &digest in &env.outer_blocks {
                                let bd = hex(&digest);
                                if !admitted.contains(&bd) && !scope.allows(db, &bd, visible_block)
                                {
                                    return Err(Errno::EIO.into());
                                }
                                let loc = block(db, &bd)?.ok_or(Errno::EIO)?;
                                validate_block_loc_for_mode(VolumeEncryptionMode::Encrypted, &loc)?;
                                if restore_keyring_entries.is_none()
                                    && let Some((_, Some(pack_lin))) =
                                        load_pack_epoch_and_lineage(db, &loc.pack_id.0)?
                                    && !meta.allows_lineage(&pack_lin)
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                                clear_foreign_pack_owner(db, &loc.pack_id.0, v);
                                db.run(
                                    "INSERT OR IGNORE INTO node_blocks VALUES(?,?)",
                                    vec![text(&key), text(&bd)],
                                );
                            }
                        }
                        i16::from(env.node_level)
                    }
                };
                (
                    kind,
                    1u8,
                    lineage_id_to_hex(&env.origin_lineage_id),
                    env.key_epoch,
                )
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let kind = if bytes.starts_with(&cowtree::COWFS_ROOT_MAGIC) {
                    let r = RootObject::decode_verified(d, bytes)?;
                    if r.subvols.is_empty() {
                        return Err(Errno::EIO.into());
                    }
                    for child in r.subvols.values() {
                        children.push((key.clone(), *child, None));
                    }
                    -1i16
                } else {
                    let n = Node::decode_verified(d, bytes)?;
                    let level = n.level();
                    match n {
                        Node::Internal { entries, .. } => {
                            for e in entries {
                                children.push((key.clone(), e.child, Some(i16::from(level) - 1)));
                            }
                        }
                        Node::Leaf { entries } => {
                            for e in entries {
                                if e.key.kind == cowtree::KIND_EXTENT_DATA
                                    && let cowtree::node::ExtentDataValue::Extent {
                                        digest,
                                        len,
                                        block_offset,
                                    } = cowtree::node::ExtentDataValue::decode(&e.value)?
                                {
                                    let bd = hex(&digest);
                                    if !admitted.contains(&bd)
                                        && !scope.allows(db, &bd, visible_block)
                                    {
                                        return Err(Errno::EIO.into());
                                    }
                                    let loc = block(db, &bd)?.ok_or(Errno::EIO)?;
                                    validate_block_loc_for_mode(
                                        VolumeEncryptionMode::PublicUnencrypted,
                                        &loc,
                                    )?;
                                    if block_offset
                                        .checked_add(len)
                                        .is_none_or(|end| end > loc.raw_len)
                                    {
                                        return Err(Errno::EIO.into());
                                    }
                                    clear_foreign_pack_owner(db, &loc.pack_id.0, v);
                                    db.run(
                                        "INSERT OR IGNORE INTO node_blocks VALUES(?,?)",
                                        vec![text(&key), text(&bd)],
                                    );
                                }
                            }
                        }
                    }
                    i16::from(level)
                };
                (
                    kind,
                    0u8,
                    lineage_id_to_hex(&LineageId::ZERO),
                    KEY_EPOCH_UNENCRYPTED,
                )
            }
        };
        db.run(
            "INSERT OR IGNORE INTO nodes VALUES(?,?,?,?)",
            vec![
                text(&key),
                int(kind),
                text(&STANDARD.encode(bytes)),
                int(auth::now()),
            ],
        );
        db.run(
            "INSERT OR IGNORE INTO node_encryption(digest, encrypted, origin_lineage_id, key_epoch) VALUES(?,?,?,?)",
            vec![
                text(&key),
                int(encrypted_flag),
                text(&node_lineage_hex),
                int(node_epoch),
            ],
        );
    }
    let mut restore_visited = HashSet::new();
    for (parent, child, level) in children {
        let key = hex(&child);
        let is_supplied = supplied.contains(&key);
        if !is_supplied && !scope.allows(db, &key, visible_node) {
            return Err(Errno::EIO.into());
        }
        if let Some(l) = level {
            node_kind(db, &child, l)?;
        } else if number(
            db,
            "SELECT 1 n FROM nodes WHERE digest=? AND kind>=0",
            vec![text(&key)],
        )
        .is_none()
        {
            return Err(Errno::EIO.into());
        }
        if !is_supplied {
            if restore_keyring_entries.is_some() && meta.mode.is_encrypted() {
                verify_and_adopt_existing_subtree_for_restore(
                    db,
                    v,
                    &key,
                    false,
                    meta,
                    max_ancestors,
                    &mut restore_visited,
                )?;
            } else {
                verify_existing_node_encryption(db, &key, meta)?;
            }
        }
        db.run(
            "INSERT OR IGNORE INTO node_edges VALUES(?,?)",
            vec![text(&parent), text(&key)],
        );
    }
    let root_key = hex(&root);
    let root_supplied = supplied.contains(&root_key);
    if !root_supplied && !scope.allows(db, &root_key, visible_node) {
        return Err(Errno::EIO.into());
    }
    node_kind(db, &root, -1)?;
    if !root_supplied {
        if restore_keyring_entries.is_some() && meta.mode.is_encrypted() {
            verify_and_adopt_existing_subtree_for_restore(
                db,
                v,
                &root_key,
                true,
                meta,
                max_ancestors,
                &mut restore_visited,
            )?;
        } else {
            verify_existing_node_encryption(db, &root_key, meta)?;
        }
    }
    Ok(())
}

/// Staging admits immutable objects for a bounded time without making a head visible.
/// These joins bind every provisional read to the current writer and DO clock.
pub(super) fn staged_node(db: &Db, g: &Grant, v: &VolumeId, key: &str) -> Option<String> {
    string(db, "SELECT n.data_b64 v FROM staged_nodes n JOIN writer_leases l USING(volume,incarnation,fence)
            WHERE n.volume=? AND n.digest=? AND l.owner=? AND n.expires>?4 AND l.expires>?4",
           vec![text(&v.0), text(key), text(&g.owner), int(auth::now())])
}
pub(super) fn staged_loc(db: &Db, g: &Grant, v: &VolumeId, key: &str) -> VResult<Option<BlockLoc>> {
    string(db, "SELECT e.loc v FROM staged_blocks b JOIN staged_pack_entries e USING(pin,digest,offset)
           JOIN staging_pins s ON s.id=b.pin JOIN writer_leases l USING(volume,incarnation,fence)
           WHERE s.volume=? AND b.digest=? AND l.owner=? AND s.verified=1 AND s.expires>?4 AND l.expires>?4 LIMIT 1",
           vec![text(&v.0), text(key), text(&g.owner), int(auth::now())]).map(|s| parse(&s)).transpose()
}
pub(super) fn stage_objects(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    nodes: Vec<(Digest, Vec<u8>)>,
    packs: Vec<PackMeta>,
    blocks: Vec<(Digest, BlockLoc)>,
) -> VolResult<Reply> {
    let h = writer_head(db, v, g)?;
    verify_lease(db, &h, lease, g)?;
    let meta = ensure_volume_encryption(db, v)?;
    // Phase 3 R7 (`R6-M8`): Require live `can_use_public_unencrypted` on `StageObjects`.
    if !meta.mode.is_encrypted() {
        if h.epoch >= 1 {
            return Err(Errno::EROFS.into());
        }
        if !g.can_use_public_unencrypted(v) {
            return Err(Errno::EACCES.into());
        }
    }
    if meta.mode.is_encrypted() && meta.rekey_required {
        return Err(VolErr::rekey_required());
    }
    let restore_cap = initial_receive_historical_cap(db, v, &meta);
    let allow_historical = restore_cap.is_some();
    let max_ancestors = restore_cap
        .map(|cap| MAX_ANCESTOR_LINEAGES.min(cap.saturating_sub(1)))
        .unwrap_or(0);
    let mut seen_ancestors: HashSet<LineageId> = meta.ancestor_lineages.iter().copied().collect();
    let scope = if g.scope.volume_ids.is_empty() {
        NodeScope::Tenant
    } else {
        NodeScope::Volume(v)
    };
    let mut pins = std::collections::HashMap::new();
    for pack in packs {
        let pin = string(db, "SELECT s.id v FROM staging_pins s JOIN packs p USING(pack_id)
                    WHERE s.volume=? AND s.incarnation=? AND s.fence=? AND s.pack_id=? AND s.verified=1
                    AND s.expires>? AND p.size=? AND p.entry_count=? LIMIT 1",
                    vec![text(&v.0),int(lease.incarnation),int(lease.fence),text(&pack.pack_id.0),
                         int(auth::now()),int(pack.size),int(pack.entry_count)]).ok_or(Errno::EIO)?;
        verify_pack_epoch_for_commit(db, &pack.pack_id.0, &meta, true, allow_historical)?;
        pins.insert(pack.pack_id, pin);
    }
    for (d, loc) in blocks {
        validate_block_loc_for_mode(meta.mode, &loc)?;
        let digest = hex(&d);
        let Some(pin) = pins.get(&loc.pack_id) else {
            // Allow clean idempotent digest reuse when the exact sealed `BlockLoc` already exists
            // and is authorized under caller's scope (no staging pin needed); reject anything else
            // with `EIO` (matching `commit`).
            let existing = block(db, &digest)?;
            if existing.as_ref() != Some(&loc) || !scope.allows(db, &digest, visible_block) {
                return Err(Errno::EIO.into());
            }
            if meta.mode.is_encrypted()
                && !allow_historical
                && let Some((_, Some(pack_lin))) = load_pack_epoch_and_lineage(db, &loc.pack_id.0)?
                && !meta.allows_lineage(&pack_lin)
            {
                return Err(Errno::EINVAL.into());
            }
            continue;
        };
        let verified = string(
            db,
            "SELECT loc v FROM staged_pack_entries WHERE pin=? AND digest=? AND offset=?",
            vec![text(pin), text(&digest), int(loc.offset)],
        )
        .ok_or(Errno::EIO)?;
        if parse::<BlockLoc>(&verified)? != loc {
            return Err(Errno::EIO.into());
        }
        db.run(
            "INSERT OR IGNORE INTO staged_blocks VALUES(?,?,?)",
            vec![text(pin), text(&digest), int(loc.offset)],
        );
    }
    for (d, bytes) in nodes {
        let digest_hex = hex(&d);
        let encoded_b64 = STANDARD.encode(&bytes);
        match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(&bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let env = inspect_outer_envelope_verified(&d, &bytes)?;
                if env.origin_lineage_id.is_zero() {
                    return Err(Errno::EINVAL.into());
                }
                if env.kind == EnvelopeKind::RootObject
                    && env
                        .outer_edges
                        .iter()
                        .any(|&(_, edge_level)| edge_level == ENVELOPE_EDGE_LEVEL_ANY)
                {
                    return Err(Errno::EINVAL.into());
                }
                // Reuse already-stored authorized identical non-root ancestor/historical nodes
                // without re-staging them as new writes during repeated/overlapping restores.
                let is_root = env.kind == EnvelopeKind::RootObject;
                if !is_root
                    && scope.allows(db, &digest_hex, visible_node)
                    && string(
                        db,
                        "SELECT data_b64 v FROM nodes WHERE digest = ?",
                        vec![text(&digest_hex)],
                    )
                    .as_deref()
                        == Some(encoded_b64.as_str())
                    && verify_existing_node_encryption(db, &digest_hex, &meta).is_ok()
                {
                    continue;
                }
                let is_own_lineage = env.origin_lineage_id == meta.origin_lineage_id;
                if !is_own_lineage {
                    if allow_historical && !is_root {
                        if !seen_ancestors.contains(&env.origin_lineage_id) {
                            if seen_ancestors.len() >= max_ancestors {
                                return Err(Errno::EINVAL.into());
                            }
                            seen_ancestors.insert(env.origin_lineage_id);
                        }
                    } else {
                        return Err(Errno::EINVAL.into());
                    }
                }
                let epoch_ok = if allow_historical {
                    !meta.rekey_required
                        && if is_root {
                            env.key_epoch == meta.key_epoch
                        } else if is_own_lineage {
                            env.key_epoch >= KEY_EPOCH_INITIAL && env.key_epoch <= meta.key_epoch
                        } else {
                            env.key_epoch >= KEY_EPOCH_INITIAL
                        }
                } else {
                    meta.allows_write_epoch(env.key_epoch)
                };
                if !epoch_ok {
                    return Err(VolErr::rekey_required());
                }
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if is_encrypted_envelope(&bytes) {
                    return Err(Errno::EINVAL.into());
                }
                if bytes.starts_with(&cowtree::COWFS_ROOT_MAGIC) {
                    RootObject::decode_verified(&d, &bytes)?;
                } else {
                    Node::decode_verified(&d, &bytes)?;
                }
            }
        }
        db.run(
            "INSERT OR REPLACE INTO staged_nodes VALUES(?,?,?,?,?,?)",
            vec![
                text(&v.0),
                int(lease.incarnation),
                int(lease.fence),
                text(&digest_hex),
                text(&encoded_b64),
                int(auth::now() + w::STAGING_PIN_TTL_SECS),
            ],
        );
    }
    Ok(Reply::Done)
}

/// Fold only provisional objects reached by this publication into its ordinary commit checks.
pub(super) fn discover_staged(
    db: &Db,
    g: &Grant,
    r: &mut w::CommitRequest,
    meta: &VolumeEncryptionMeta,
) -> VolResult<()> {
    if number(
        db,
        "SELECT 1 n FROM staged_nodes WHERE volume=? AND incarnation=? AND fence=? LIMIT 1",
        vec![
            text(&r.volume.0),
            int(r.expected_incarnation),
            int(r.expected_fence),
        ],
    )
    .is_none()
    {
        return Ok(());
    }
    let mut work = vec![r.new_root];
    let mut found = HashSet::new();
    let mut blocks = HashSet::new();
    let mut packs: HashSet<_> = r.put_packs.iter().map(|p| p.pack_id.clone()).collect();
    let supplied: std::collections::HashMap<_, _> =
        r.put_nodes.iter().map(|(d, b)| (*d, b)).collect();
    work.extend(supplied.keys().copied());
    let mut extra = Vec::new();
    let fold_block = |digest: Digest,
                      blocks: &mut HashSet<Digest>,
                      packs: &mut HashSet<PackId>,
                      put_packs: &mut Vec<PackMeta>,
                      put_blocks: &mut Vec<(Digest, BlockLoc)>|
     -> VResult<()> {
        if blocks.insert(digest)
            && let Some(loc) = staged_loc(db, g, &r.volume, &hex(&digest))?
        {
            if packs.insert(loc.pack_id.clone()) {
                #[derive(Deserialize)]
                struct Size {
                    size: u32,
                    entry_count: u32,
                }
                let p = db
                    .rows::<Size>(
                        "SELECT size,entry_count FROM packs WHERE pack_id=? AND status!='deleting'",
                        vec![text(&loc.pack_id.0)],
                    )
                    .pop()
                    .ok_or(Errno::EIO)?;
                put_packs.push(PackMeta {
                    pack_id: loc.pack_id.clone(),
                    size: p.size,
                    entry_count: p.entry_count,
                    created_at: now(),
                });
            }
            put_blocks.push((digest, loc));
        }
        Ok(())
    };
    while let Some(d) = work.pop() {
        if !found.insert(d) {
            continue;
        }
        let staged;
        let bytes = if let Some(bytes) = supplied.get(&d) {
            bytes.as_slice()
        } else {
            let Some(encoded) = staged_node(db, g, &r.volume, &hex(&d)) else {
                continue;
            };
            staged = STANDARD.decode(encoded).map_err(|_| Errno::EIO)?;
            extra.push((d, staged.clone()));
            staged.as_slice()
        };
        match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let env = inspect_outer_envelope_verified(&d, bytes)?;
                work.extend(env.outer_edges.into_iter().map(|(child, _)| child));
                for digest in env.outer_blocks {
                    fold_block(
                        digest,
                        &mut blocks,
                        &mut packs,
                        &mut r.put_packs,
                        &mut r.put_blocks,
                    )?;
                }
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                if bytes.starts_with(&cowtree::COWFS_ROOT_MAGIC) {
                    work.extend(
                        RootObject::decode_verified(&d, bytes)?
                            .subvols
                            .into_values(),
                    );
                } else {
                    match Node::decode_verified(&d, bytes)? {
                        Node::Internal { entries, .. } => {
                            work.extend(entries.into_iter().map(|e| e.child))
                        }
                        Node::Leaf { entries } => {
                            for e in entries {
                                if e.key.kind == cowtree::KIND_EXTENT_DATA
                                    && let cowtree::node::ExtentDataValue::Extent { digest, .. } =
                                        cowtree::node::ExtentDataValue::decode(&e.value)?
                                {
                                    fold_block(
                                        digest,
                                        &mut blocks,
                                        &mut packs,
                                        &mut r.put_packs,
                                        &mut r.put_blocks,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    r.put_nodes.extend(extra);
    Ok(())
}
pub(super) fn publication_hash(r: &w::CommitRequest, snapshot: Option<&str>) -> VResult<Digest> {
    let bytes = match snapshot {
        Some(name) => json(&(r, name))?,
        None => json(r)?,
    };
    Ok(sha384(bytes.as_bytes()))
}
pub(super) fn commit(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    mut r: w::CommitRequest,
    snapshot_name: Option<String>,
    receive: bool,
) -> VolResult<Reply> {
    if r.volume != *v {
        return Err(Errno::EINVAL.into());
    }
    let hash = publication_hash(&r, snapshot_name.as_deref())?;
    if let Some(saved) = string(
        db,
        "SELECT payload_hash v FROM receipts WHERE volume=? AND op_id=?",
        vec![text(&v.0), text(&STANDARD.encode(r.op_id))],
    ) {
        if saved != hex(&hash) {
            return Err(Errno::EINVAL.into());
        }
        let (saved_status, saved_rekey) = status_with_rekey(db, v, &r.op_id)?;
        return match saved_status {
            w::Status::Committed(rec) => Ok(Reply::Receipt(rec)),
            w::Status::Aborted {
                errno: Errno::ESTALE,
            } if saved_rekey => Err(VolErr::rekey_required()),
            w::Status::Aborted { errno } => Err(errno.into()),
            _ => Err(Errno::EIO.into()),
        };
    }
    let initial_receive = receive && head(db, v).is_err();
    let mut h = if receive {
        writer_head(db, v, g)?
    } else {
        head(db, v)?
    };
    verify_lease(
        db,
        &h,
        w::Fence {
            incarnation: r.expected_incarnation,
            fence: r.expected_fence,
        },
        g,
    )?;
    let mut meta = ensure_volume_encryption(db, v)?;
    if !meta.mode.is_encrypted() {
        if h.epoch >= 1 {
            return Err(Errno::EROFS.into());
        }
        // Phase 3 R6/R7 (R5-H8 + R6-H5): Re-verify active unexpired staging/official authorization
        // AND enforce the dual-signed `expected_public_root_sha384` on every initial epoch-0 -> epoch-1
        // `PublicUnencrypted` seal so a staging grant for root A can never permanently seal root B!
        if !g.can_use_public_unencrypted(v) {
            return Err(Errno::EACCES.into());
        }
        let Some(exp_hex) = g.expected_public_root_sha384.as_deref() else {
            return Err(Errno::EACCES.into());
        };
        let expected = digest_from_hex(exp_hex).map_err(|_| Errno::EACCES)?;
        if r.new_root != expected {
            return Err(Errno::EACCES.into());
        }
    }
    if meta.mode.is_encrypted() && meta.rekey_required {
        return Err(VolErr::rekey_required());
    }
    if h.epoch != r.expected_epoch {
        return Err(Errno::EAGAIN.into());
    }
    // M4: Initial `Receive` publishing a populated encrypted volume (`root != ZERO`) MUST have at
    // least one active (non-revoked, non-pending-rotation) `volume_dek_wraps` row matching the
    // root's `(origin_lineage_id, key_epoch)` (re-verified against the root envelope below).
    let initial_encrypted_receive = receive
        && (initial_receive || (h.epoch == 0 && h.root == CasDigest::ZERO))
        && meta.mode.is_encrypted()
        && r.new_root != CasDigest::ZERO;
    if initial_encrypted_receive
        && !has_active_wrap_for_epoch(db, v, &meta.origin_lineage_id, meta.key_epoch)
    {
        return Err(Errno::EINVAL.into());
    }
    let restore_cap = if initial_receive {
        initial_receive_historical_cap(db, v, &meta)
    } else {
        None
    };
    let allow_historical = restore_cap.is_some();
    discover_staged(db, g, &mut r, &meta)?;
    let scope = if g.scope.volume_ids.is_empty() {
        NodeScope::Tenant
    } else {
        NodeScope::Volume(v)
    };
    let mut admitted = HashSet::new();
    let mut consumed = Vec::new();
    for p in &r.put_packs {
        let args = vec![
            text(&p.pack_id.0),
            text(&v.0),
            int(h.incarnation),
            int(h.fence),
            int(auth::now()),
        ];
        let pins = strings(
            db,
            "SELECT id v FROM staging_pins WHERE pack_id=? AND volume=? AND incarnation=? AND fence=? AND expires>? AND verified=1",
            args,
        );
        let sealed = number(
            db,
            "SELECT 1 n FROM packs WHERE pack_id=? AND status='sealed'",
            vec![text(&p.pack_id.0)],
        )
        .is_some();
        if pins.is_empty() && (!sealed || !scope.allows(db, &p.pack_id.0, visible_pack)) {
            return Err(Errno::EIO.into());
        }
        let sql = "SELECT 1 n FROM packs WHERE pack_id=? AND size=? AND entry_count=? AND status!='deleting'";
        let args = vec![text(&p.pack_id.0), int(p.size), int(p.entry_count)];
        if number(db, sql, args).is_none() {
            return Err(Errno::EIO.into());
        }
        verify_pack_epoch_for_commit(db, &p.pack_id.0, &meta, !pins.is_empty(), allow_historical)?;
        db.run(
            "UPDATE packs SET status='sealed', owner_volume = CASE WHEN owner_volume = ?2 AND ?2 != '' THEN owner_volume ELSE '' END WHERE pack_id=?1",
            vec![text(&p.pack_id.0), text(&v.0)],
        );
        consumed.extend(pins);
    }
    for (d, loc) in &r.put_blocks {
        validate_block_loc_for_mode(meta.mode, loc)?;
        let key = hex(d);
        let existing = block(db, &key)?;
        let authorized = existing.as_ref() == Some(loc) && scope.allows(db, &key, visible_block);
        if !authorized
            && !consumed.iter().any(|pin| {
                string(
                    db,
                    "SELECT loc v FROM staged_pack_entries WHERE pin=? AND digest=? AND offset=?",
                    vec![text(pin), text(&key), int(loc.offset)],
                )
                .and_then(|s| parse::<BlockLoc>(&s).ok())
                .as_ref()
                    == Some(loc)
            })
        {
            return Err(Errno::EIO.into());
        }
        clear_foreign_pack_owner(db, &loc.pack_id.0, v);
        // Keep a healthy canonical location shared by existing volumes. Restore verification
        // evicts corrupt locations, allowing a verified replacement to become canonical.
        if existing.is_none() {
            db.run(
                "INSERT OR REPLACE INTO blocks VALUES(?,?,?)",
                vec![text(&key), text(&loc.pack_id.0), text(&json(loc)?)],
            );
        }
        admitted.insert(key);
    }
    let orig_ancestor_len = meta.ancestor_lineages.len();
    verify_nodes_with_restore(
        db,
        v,
        r.new_root,
        &r.put_nodes,
        scope,
        &admitted,
        &mut meta,
        restore_cap,
    )?;
    if initial_encrypted_receive {
        let (root_enc, root_lineage, root_epoch) =
            load_node_encryption_info(db, &hex(&r.new_root))?;
        if !root_enc || !has_active_wrap_for_epoch(db, v, &root_lineage, root_epoch) {
            return Err(Errno::EINVAL.into());
        }
    }
    if meta.ancestor_lineages.len() != orig_ancestor_len {
        save_encryption_meta(db, v, &meta)?;
    }
    for (digest, _) in &r.put_nodes {
        db.run(
            "DELETE FROM staged_nodes WHERE volume=? AND incarnation=? AND fence=? AND digest=?",
            vec![
                text(&v.0),
                int(h.incarnation),
                int(h.fence),
                text(&hex(digest)),
            ],
        );
    }
    for pin in consumed {
        db.run("DELETE FROM staged_blocks WHERE pin=?", vec![text(&pin)]);
        db.run(
            "DELETE FROM staged_pack_entries WHERE pin=?",
            vec![text(&pin)],
        );
        db.run("DELETE FROM staging_pins WHERE id=?", vec![text(&pin)]);
    }
    let old_root = h.root;
    if h.root != CasDigest::ZERO {
        grace(db, &h);
    }
    h.root = r.new_root;
    h.epoch = next(h.epoch)?;
    h.modified = true;
    h.updated_at = now();
    h.encryption = Some(meta);
    save(db, &h);
    sync_root(db, v, &hex(&old_root));
    db.run(
        "UPDATE schema_meta SET publication_seq=publication_seq+1",
        vec![],
    );
    if let Some(name) = snapshot_name {
        rpc(
            db,
            g,
            v,
            Op::CreateSnapshot {
                name,
                head: h.clone(),
            },
        )?;
    }
    let rec = w::Receipt {
        op_id: r.op_id,
        payload_hash: hash,
        head: h,
    };
    save_status(db, v, &r.op_id, &hash, &w::Status::Committed(rec.clone()))?;
    Ok(Reply::Receipt(rec))
}

pub(super) fn begin(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    p: &PackId,
    size: u32,
    quota: u64,
) -> VolResult<BeginReply> {
    let h = writer_head(db, v, g)?;
    verify_lease(db, &h, lease, g)?;
    let meta = ensure_volume_encryption(db, v)?;
    if !meta.mode.is_encrypted() {
        if h.epoch >= 1 {
            return Err(Errno::EROFS.into());
        }
        if !g.can_use_public_unencrypted(v) {
            return Err(Errno::EACCES.into());
        }
    }
    if meta.mode.is_encrypted() && meta.rekey_required {
        return Err(VolErr::rekey_required());
    }
    digest_from_hex(&p.0)?;
    if size as usize > w::PACK_MAX_BYTES {
        return Err(Errno::EFBIG.into());
    }
    if number(
        db,
        "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
        vec![text(&p.0)],
    ) == Some(1)
    {
        return Err(Errno::EAGAIN.into());
    }
    db.run(
        "DELETE FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
        vec![text(&p.0)],
    );
    db.run(
        "UPDATE packs SET status='staged' WHERE pack_id=? AND status IN ('deleting','corrupt')",
        vec![text(&p.0)],
    );
    let allow_historical_restore_epochs = initial_receive_historical_cap(db, v, &meta).is_some();
    if let Some(existing) = number(
        db,
        "SELECT size n FROM packs WHERE pack_id=?",
        vec![text(&p.0)],
    ) {
        if existing != size as u64 {
            return Err(Errno::EIO.into());
        }
        if meta.mode.is_encrypted()
            && !allow_historical_restore_epochs
            && let Some((_, Some(existing_lin))) = load_pack_epoch_and_lineage(db, &p.0)?
            && existing_lin != meta.origin_lineage_id
        {
            return Err(Errno::EINVAL.into());
        }
        clear_foreign_pack_owner(db, &p.0, v);
    } else {
        let used = used_quota_bytes(db)?;
        if used.saturating_add(size.into()) > quota {
            return Err(Errno::EDQUOT.into());
        }
        db.run(
            "INSERT INTO packs(pack_id,size,entry_count,status,created_at,owner_volume) VALUES(?,?,0,'staged',?,?)",
            vec![text(&p.0), int(size), int(auth::now()), text(&v.0)],
        );
    }
    let id = auth::random_token();
    db.run(
        "INSERT INTO staging_pins VALUES(?,?,?,?,?,?,0)",
        vec![
            text(&id),
            text(&v.0),
            int(lease.incarnation),
            int(lease.fence),
            text(&p.0),
            int(auth::now() + w::STAGING_PIN_TTL_SECS),
        ],
    );
    Ok(BeginReply {
        id,
        encryption: meta,
        allow_historical_restore_epochs,
    })
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn seal(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    p: &PackId,
    id: &str,
    key_epoch: KeyEpoch,
    etag_entries: (String, Vec<PackIndexEntry>),
) -> VolResult<PackMeta> {
    let test_lineage = load_encryption_meta(db, v)
        .ok()
        .flatten()
        .filter(|m| m.mode.is_encrypted())
        .map(|m| m.origin_lineage_id);
    seal_with_lineage(
        db,
        g,
        v,
        lease,
        p,
        id,
        key_epoch,
        test_lineage,
        etag_entries,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn seal_with_lineage(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    p: &PackId,
    id: &str,
    key_epoch: KeyEpoch,
    origin_lineage_id: Option<LineageId>,
    (etag, entries): (String, Vec<PackIndexEntry>),
) -> VolResult<PackMeta> {
    let h = writer_head(db, v, g)?;
    verify_lease(db, &h, lease, g)?;
    let seal_meta = ensure_volume_encryption(db, v)?;
    if !seal_meta.mode.is_encrypted() {
        if h.epoch >= 1 {
            return Err(Errno::EROFS.into());
        }
        if !g.can_use_public_unencrypted(v) {
            return Err(Errno::EACCES.into());
        }
    }
    let sql = "SELECT 1 n FROM staging_pins WHERE id=? AND volume=? AND incarnation=? AND fence=? AND pack_id=? AND expires>?";
    let args = vec![
        text(id),
        text(&v.0),
        int(lease.incarnation),
        int(lease.fence),
        text(&p.0),
        int(auth::now()),
    ];
    if number(db, sql, args).is_none() {
        return Err(Errno::ESTALE.into());
    }
    let meta = ensure_volume_encryption(db, v)?;
    let allow_historical = initial_receive_historical_cap(db, v, &meta).is_some();
    if meta.mode.is_encrypted() && origin_lineage_id.is_none() {
        return Err(Errno::EINVAL.into());
    }
    validate_pack_for_encryption_with_lineage(
        &meta,
        key_epoch,
        origin_lineage_id,
        &entries,
        allow_historical,
    )?;
    let existing_pack = load_pack_epoch_and_lineage(db, &p.0)?;
    let existing_pack_lineage = if let Some((existing_epoch, existing_lin)) = existing_pack {
        if existing_epoch != key_epoch {
            return Err(Errno::EINVAL.into());
        }
        if meta.mode.is_encrypted()
            && let Some(existing_lin) = existing_lin
        {
            if !allow_historical && existing_lin != meta.origin_lineage_id {
                return Err(Errno::EINVAL.into());
            }
            if let Some(declared) = origin_lineage_id
                && declared != existing_lin
            {
                return Err(Errno::EINVAL.into());
            }
        }
        existing_lin
    } else {
        None
    };
    let recorded_lineage_hex: Option<String> = match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            let declared = origin_lineage_id.ok_or(Errno::EINVAL)?;
            let authoritative = existing_pack_lineage.unwrap_or(declared);
            Some(lineage_id_to_hex(&authoritative))
        }
        VolumeEncryptionMode::PublicUnencrypted => None,
    };
    let size = number(
        db,
        "SELECT size n FROM packs WHERE pack_id=? AND status!='deleting'",
        vec![text(&p.0)],
    )
    .ok_or(Errno::ESTALE)? as u32;
    let entry_count = entries.len() as u32;
    for e in entries {
        let loc = BlockLoc {
            pack_id: p.clone(),
            offset: e.offset,
            len: e.len,
            raw_len: e.raw_len,
            flags: e.flags,
        };
        validate_block_loc_for_mode(meta.mode, &loc)?;
        db.run(
            "INSERT OR IGNORE INTO pack_entries VALUES(?,?,?,?)",
            vec![
                text(&p.0),
                int(e.offset),
                int(e.offset.checked_add(e.len).ok_or(Errno::EIO)?),
                text(&hex(&e.digest)),
            ],
        );
        db.run(
            "INSERT OR REPLACE INTO staged_pack_entries VALUES(?,?,?,?)",
            vec![
                text(id),
                text(&hex(&e.digest)),
                int(e.offset),
                text(&json(&loc)?),
            ],
        );
    }
    db.run(
        "INSERT OR REPLACE INTO pack_epochs(pack_id, key_epoch, origin_lineage_id) VALUES(?, ?, ?)",
        vec![
            text(&p.0),
            int(key_epoch),
            recorded_lineage_hex.as_deref().into(),
        ],
    );
    db.run(
        "UPDATE packs SET entry_count=?1,etag=?2,owner_volume = CASE WHEN owner_volume = ?4 AND ?4 != '' THEN owner_volume ELSE '' END WHERE pack_id=?3",
        vec![int(entry_count), text(&etag), text(&p.0), text(&v.0)],
    );
    db.run(
        "UPDATE staging_pins SET verified=1,expires=? WHERE id=?",
        vec![int(auth::now() + w::STAGING_PIN_TTL_SECS), text(id)],
    );
    Ok(PackMeta {
        pack_id: p.clone(),
        size,
        entry_count,
        created_at: now(),
    })
}
pub(super) fn abandon(db: &mut Db, v: &VolumeId, p: &PackId, id: &str) {
    db.run(
        "DELETE FROM staging_pins WHERE id=? AND pack_id=? AND volume=?",
        vec![text(id), text(&p.0), text(&v.0)],
    );
    db.run("DELETE FROM staged_pack_entries WHERE pin=? AND NOT EXISTS(SELECT 1 FROM staging_pins WHERE id=?)",vec![text(id),text(id)]);
    // A very slow stream can finish after its reservation was already swept. Queue the canonical
    // `cas` key for DO-owned reference-counted GC even if its old row is gone. Any other live
    // uploader or committed head keeps it safe — the gateway NEVER deletes canonical R2 keys directly.
    let enqueue = "INSERT OR IGNORE INTO gc_pending_deletes(namespace, pack_id, in_flight, delete_after)
                   SELECT 'cas', ?1, 0, COALESCE((SELECT retain_until FROM packs WHERE pack_id=?1), 0)
                   WHERE NOT EXISTS(SELECT 1 FROM packs WHERE pack_id=?1 AND status='sealed')
                     AND NOT EXISTS(SELECT 1 FROM staging_pins WHERE volume!='__registry__' AND pack_id=?1)";
    db.run(enqueue, vec![text(&p.0)]);
    let mark = "UPDATE packs SET status='deleting' WHERE pack_id=? AND EXISTS(SELECT 1 FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=packs.pack_id)";
    db.run(mark, vec![text(&p.0)]);
}
