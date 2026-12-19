use super::objects::mark;
use super::objects::roots;
use super::objects::sync_root;
use super::reset::clear_volume;
use super::*;
use crate::{
    auth,
    db::{Db, int, text},
};
use abi::{
    remote_volume::{self as w},
    volume::CowfsGcResp,
};
use cowtree::VolumeId;
use serde::Deserialize;
use std::collections::HashSet;

pub(crate) fn collect(db: &mut Db, retain: u64) -> VResult<CowfsGcResp> {
    let time = auth::now();
    let old = time.saturating_sub(w::GC_GRACE_WINDOW_SECS);
    // Expire abandoned OCI chunked upload sessions and queue their staged R2 parts for deletion.
    db.run(
        "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after)
         SELECT c.r2_key, 0, ?1 FROM registry_upload_chunks c
         JOIN registry_uploads u ON u.upload_id = c.upload_id
         WHERE u.expires <= ?1",
        vec![int(time)],
    );
    db.run(
        "DELETE FROM registry_upload_chunks WHERE upload_id IN (SELECT upload_id FROM registry_uploads WHERE expires <= ?)",
        vec![int(time)],
    );
    db.run(
        "DELETE FROM registry_uploads WHERE expires <= ?",
        vec![int(time)],
    );
    db.run(
        "INSERT OR IGNORE INTO gc_pending_deletes(namespace, pack_id, in_flight, delete_after)
         SELECT DISTINCT 'cas', s.pack_id, 0, MAX(p.retain_until, ?1)
         FROM staging_pins s JOIN packs p USING(pack_id)
         WHERE s.volume != '__registry__' AND s.verified=0 AND s.expires<=?1 AND p.status='staged'
           AND NOT EXISTS(SELECT 1 FROM staging_pins live WHERE live.volume!='__registry__' AND live.pack_id=s.pack_id AND live.expires>?1)",
        vec![int(time)],
    );
    #[derive(Deserialize)]
    struct TimedRoot {
        volume: VolumeId,
        root: String,
    }
    let expired = db.rows::<TimedRoot>(
        "SELECT volume,root FROM ro_pins WHERE expires<=?1
        UNION SELECT volume,root FROM grace_pins WHERE expires<=?1",
        vec![int(time)],
    );
    for pin in expired {
        sync_root(db, &pin.volume, &pin.root);
    }
    for table in [
        "writer_leases",
        "staging_pins",
        "staged_nodes",
        "grace_pins",
        "ro_pins",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE expires<=?"),
            vec![int(time)],
        );
    }
    db.run(
        "DELETE FROM staged_pack_entries WHERE pin NOT IN(SELECT id FROM staging_pins)",
        vec![],
    );
    let abandoned = strings(
        db,
        "SELECT volume v FROM volumes WHERE ephemeral=1 AND modified=0 AND updated_at<=? AND volume NOT IN(SELECT volume FROM writer_leases UNION SELECT volume FROM ro_pins WHERE expires>? UNION SELECT volume FROM snapshots)",
        vec![int(old), int(time)],
    );
    if !abandoned.is_empty() {
        let previous = checkpoint(db)?;
        for id in abandoned {
            clear_volume(db, &VolumeId(id));
        }
        advance(db, &previous)?;
    }
    db.run(
        "DELETE FROM staged_blocks WHERE pin NOT IN(SELECT id FROM staging_pins)",
        vec![],
    );
    let mut live = roots(db);
    let live_roots = live.len();
    live.extend(strings(
        db,
        "SELECT digest v FROM nodes WHERE created_at>?",
        vec![int(old)],
    ));
    let mut m = mark(db, live)?;
    m.packs.extend(strings(
        db,
        "SELECT pack_id v FROM staging_pins WHERE volume != '__registry__'",
        vec![],
    ));
    let vol_live_packs = m.packs;
    // Physically separate R2 namespaces (`t/{t}/cas/{sha384}` vs `t/{t}/oci/sha256/{sha256}`):
    // volume GC and OCI registry GC track their live sets and pending deletes independently with
    // zero cross-namespace collision.
    let reg_live_blobs: HashSet<String> = strings(
        db,
        "SELECT ref_digest v FROM registry_manifest_refs WHERE ref_kind='blob'
         UNION SELECT digest v FROM oci_claim_pin_blobs
         UNION SELECT digest v FROM registry_repo_blobs WHERE created_at>?1
         UNION SELECT digest v FROM registry_blobs WHERE status!='deleting' AND created_at>?1
         UNION SELECT pack_id v FROM staging_pins WHERE volume='__registry__'",
        vec![int(old)],
    )
    .into_iter()
    .collect();

    for n in strings(
        db,
        "SELECT digest v FROM nodes WHERE created_at<=?",
        vec![int(old)],
    ) {
        if !m.nodes.contains(&n) {
            db.run("DELETE FROM nodes WHERE digest=?", vec![text(&n)]);
            db.run("DELETE FROM node_encryption WHERE digest=?", vec![text(&n)]);
            db.run("DELETE FROM node_edges WHERE parent=?", vec![text(&n)]);
            db.run("DELETE FROM node_blocks WHERE parent=?", vec![text(&n)]);
        }
    }
    let mut swept = Vec::new();
    for p in strings(
        db,
        "SELECT pack_id v FROM packs WHERE status!='deleting' AND (created_at<=? OR status='staged') ORDER BY pack_id",
        vec![int(old)],
    ) {
        if !vol_live_packs.contains(&p) {
            let sealed = number(
                db,
                "SELECT 1 n FROM packs WHERE pack_id=? AND status='sealed'",
                vec![text(&p)],
            )
            .is_some();
            db.run("DELETE FROM blocks WHERE pack_id=?", vec![text(&p)]);
            db.run(
                "UPDATE packs SET status='deleting',retain_until=MAX(retain_until,?) WHERE pack_id=?",
                vec![int(if sealed {time + retain} else {time}),text(&p)],
            );
            db.run(
                "INSERT INTO gc_pending_deletes(namespace,pack_id,in_flight,delete_after)
                 SELECT 'cas',pack_id,0,retain_until FROM packs WHERE pack_id=?
                 ON CONFLICT(namespace,pack_id) DO UPDATE SET delete_after=MAX(gc_pending_deletes.delete_after, excluded.delete_after)",
                vec![text(&p)],
            );
            swept.push(p);
        }
    }
    // Sweep dead OCI registry blobs into the dedicated `'oci'` namespace.
    for d in strings(
        db,
        "SELECT digest v FROM registry_blobs WHERE status!='deleting' AND created_at<=? ORDER BY digest",
        vec![int(old)],
    ) {
        if !reg_live_blobs.contains(&d) {
            db.run(
                "DELETE FROM registry_repo_blobs WHERE digest=?",
                vec![text(&d)],
            );
            let delete_at = time.saturating_add(retain);
            db.run(
                "UPDATE registry_blobs SET status='deleting', retain_until=MAX(retain_until, ?) WHERE digest=?",
                vec![int(delete_at), text(&d)],
            );
            db.run(
                "INSERT INTO gc_pending_deletes(namespace,pack_id,in_flight,delete_after)
                 SELECT 'oci',digest,0,retain_until FROM registry_blobs WHERE digest=?
                 ON CONFLICT(namespace,pack_id) DO UPDATE SET delete_after=MAX(gc_pending_deletes.delete_after, excluded.delete_after)",
                vec![text(&d)],
            );
            swept.push(d);
        }
    }
    for d in strings(
        db,
        "SELECT digest v FROM blocks JOIN packs USING(pack_id) WHERE created_at<=?",
        vec![int(old)],
    ) {
        if !m.blocks.contains(&d) {
            db.run("DELETE FROM blocks WHERE digest=?", vec![text(&d)]);
        }
    }
    db.run(
        "INSERT OR REPLACE INTO gc_state VALUES(1,?)",
        vec![int(time)],
    );
    Ok(CowfsGcResp {
        live_roots,
        live_nodes: m.nodes.len(),
        live_blocks: m.blocks.len(),
        live_packs: vol_live_packs.len() + reg_live_blobs.len(),
        swept_packs: swept,
    })
}
