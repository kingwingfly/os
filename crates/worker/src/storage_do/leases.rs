use super::objects::sync_root;
use super::schema::head;
use super::schema::load_encryption_meta;
use super::*;
use crate::{
    auth,
    db::{self, Db, int, text},
};
use abi::{
    Errno,
    auth_v2::valid_id,
    fs::Timespec,
    remote_volume::{self as w, Response as Reply},
};
use cowtree::{
    CasDigest, Digest, SnapshotRecord, VolumeHead, VolumeId, digest_from_hex, digest_to_hex as hex,
};
use serde::Deserialize;

pub(super) fn save(db: &mut Db, h: &VolumeHead) {
    db.run(
        "INSERT OR REPLACE INTO volumes VALUES(?,?,?,?,?,?,?,?,?,?)",
        vec![
            text(&h.volume.0),
            int(h.format_version),
            int(h.incarnation),
            int(h.fence),
            int(h.epoch),
            text(&hex(&h.root)),
            h.parent_volume.as_ref().map(|v| v.0.as_str()).into(),
            int(h.ephemeral_if_unmodified as u8),
            int(h.modified as u8),
            int(h.updated_at.sec),
        ],
    );
    sync_root(db, &h.volume, &hex(&h.root));
}
pub(super) fn verify_lease(db: &Db, h: &VolumeHead, l: w::Fence, g: &Grant) -> VResult<()> {
    let sql = "SELECT 1 n FROM writer_leases WHERE volume=? AND incarnation=? AND fence=? AND owner=? AND expires>?";
    let args = vec![
        text(&h.volume.0),
        int(l.incarnation),
        int(l.fence),
        text(&g.owner),
        int(auth::now()),
    ];
    if w::Fence::from(h) != l || number(db, sql, args).is_none() {
        return Err(Errno::ESTALE);
    }
    Ok(())
}
pub(super) fn compare(db: &Db, h: &VolumeHead, expected: &VolumeHead, g: &Grant) -> VResult<()> {
    verify_lease(db, h, expected.into(), g)?;
    if h.volume != expected.volume || h.epoch != expected.epoch || h.root != expected.root {
        Err(Errno::EAGAIN)
    } else {
        Ok(())
    }
}
pub(super) fn validate_volume(v: &VolumeId) -> VResult<()> {
    let id = &v.0;
    if id.starts_with('/')
        || ["hostfs:", "opfs:", "helperfs:", "sharefs:", "cloud:"]
            .iter()
            .any(|prefix| id.starts_with(prefix))
    {
        Err(Errno::ENOTBLK)
    } else if !valid_id(id) {
        Err(Errno::EINVAL)
    } else {
        Ok(())
    }
}
pub(super) fn fresh(db: &mut Db, v: &VolumeId, root: Digest) -> VResult<VolumeHead> {
    validate_volume(v)?;
    if number(
        db,
        "SELECT 1 n FROM volumes WHERE volume=?",
        vec![text(&v.0)],
    )
    .is_some()
    {
        return Err(Errno::EEXIST);
    }
    if number(
        db,
        "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
        vec![text(&v.0), int(auth::now())],
    )
    .is_some()
    {
        return Err(Errno::EBUSY);
    }
    let incarnation = next(checkpoint(db)?.store_incarnation)?;
    db.run(
        "UPDATE schema_meta SET store_incarnation=?",
        vec![int(incarnation)],
    );
    Ok(empty_head(v, root, incarnation))
}

pub(super) fn empty_head(v: &VolumeId, root: Digest, incarnation: u64) -> VolumeHead {
    VolumeHead {
        volume: v.clone(),
        format_version: cowtree::COWFS_FORMAT_VERSION,
        incarnation,
        fence: 0,
        epoch: 0,
        root,
        parent_volume: None,
        ephemeral_if_unmodified: false,
        modified: false,
        updated_at: now(),
        encryption: None,
    }
}
/// A receive reservation grants exclusive staging rights without publishing a volume.
pub(super) fn writer_head(db: &Db, v: &VolumeId, g: &Grant) -> VResult<VolumeHead> {
    match head(db, v) {
        Err(Errno::ENOENT) => {
            let incarnation = number(db, "SELECT CAST(incarnation AS TEXT) n FROM writer_leases WHERE volume=? AND owner=? AND expires>?", vec![text(&v.0), text(&g.owner),int(auth::now())]).ok_or(Errno::ENOENT)?;
            let mut h = empty_head(v, CasDigest::ZERO, incarnation);
            h.fence = 1;
            h.encryption = load_encryption_meta(db, v)?;
            Ok(h)
        }
        result => result,
    }
}
pub(super) fn grant_writer(
    db: &mut Db,
    g: &Grant,
    h: VolumeHead,
    forked_from: Option<VolumeId>,
) -> Reply {
    let expires = auth::now() + w::WRITER_LEASE_TTL_SECS;
    db.run(
        "INSERT OR REPLACE INTO writer_leases VALUES(?,?,?,?,?)",
        vec![
            text(&h.volume.0),
            int(h.incarnation),
            int(h.fence),
            text(&g.owner),
            int(expires),
        ],
    );
    Reply::Attached {
        head: h,
        forked_from,
        expires,
    }
}
pub(super) fn authorized_root(db: &Db, v: &VolumeId, root: &Digest) -> bool {
    number(
        db,
        "SELECT 1 n WHERE EXISTS(SELECT 1 FROM volumes WHERE volume=?1 AND root=?2)
         OR EXISTS(SELECT 1 FROM snapshots WHERE volume=?1 AND root=?2)
         OR EXISTS(SELECT 1 FROM ro_pins WHERE volume=?1 AND root=?2 AND expires>?3)
         OR EXISTS(SELECT 1 FROM grace_pins WHERE volume=?1 AND root=?2 AND expires>?3)",
        vec![text(&v.0), text(&hex(root)), int(auth::now())],
    )
    .is_some()
}
pub(super) fn snapshot(db: &Db, v: &VolumeId, name: &str) -> VResult<SnapshotRecord> {
    #[derive(Deserialize)]
    struct Row {
        root: String,
        #[serde(deserialize_with = "db::exact_u64")]
        epoch: u64,
        #[serde(deserialize_with = "db::exact_u64")]
        created_at: u64,
    }
    let sql = "SELECT root,CAST(epoch AS TEXT) epoch,CAST(created_at AS TEXT) created_at FROM snapshots WHERE volume=? AND name=?";
    let s = db
        .rows::<Row>(sql, vec![text(&v.0), text(name)])
        .pop()
        .ok_or(Errno::ENOENT)?;
    Ok(SnapshotRecord {
        volume: v.clone(),
        name: name.into(),
        root: digest_from_hex(&s.root)?,
        epoch: s.epoch,
        created_at: Timespec {
            sec: s.created_at,
            nsec: 0,
        },
    })
}
pub(super) fn readers(db: &Db, v: &VolumeId) -> VResult<()> {
    if number(
        db,
        "SELECT 1 n FROM ro_pins WHERE volume=? AND expires>? LIMIT 1",
        vec![text(&v.0), int(auth::now())],
    )
    .is_some()
    {
        Err(Errno::EBUSY)
    } else {
        Ok(())
    }
}
