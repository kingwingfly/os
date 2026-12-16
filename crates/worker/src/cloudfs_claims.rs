//! Named `cloudfs` RWX Filestore/NFS claims & monotonic `generation` binding (Phase 2, `#133`).
//!
//! `AUTHORITY("filesystem")` remains the primary control-plane Durable Object, while the implicit
//! global default `cloudfs` sysroot (`sr:default:default:default`) is retired. Every `cloudfs`
//! request (`POST /api/fs` and `POST /api/fs/data`) must present explicit `X-OS-Sysroot` and
//! `X-OS-Sysroot-Generation` (positive base-10 integer `>= 1`) headers.
//!
//! Retired claim rows are preserved in `cloudfs_claims` (`state = 'deleted'`, `deleted_at`) so
//! recreating a claim with the same `(namespace_id, slug)` monotonically increments `generation`
//! (`1 -> 2 -> 3`). Edge authorization rejects stale generations with HTTP `409`
//! `{ "error": "stale_claim_generation", "expected": ..., "received": ... }` instead of silently
//! routing a stale client to a recreated secondary DO.

use crate::{
    api, auth,
    db::{Db, int, text},
};
use abi::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{Request, Response, SqlStorage, State};

/// Client-supplied header identifying the expected monotonic `cloudfs` claim generation.
pub(crate) const SYSROOT_GENERATION_HEADER: &str = "X-OS-Sysroot-Generation";

/// Worker-injected internal header carrying the verified numeric `cloudfs` claim generation from
/// the Worker edge to the secondary `cloudfs` DO. Stripped from untrusted client requests at edge.
pub(crate) const HDR_INTERNAL_CLAIM_GEN: &str = "X-OS-Internal-Claim-Generation";

/// Additive SQLite DDL for `cloudfs_claims` in the primary `OsAuthority` (`"filesystem"`) DO.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS cloudfs_claims(\
        id TEXT PRIMARY KEY, \
        org_id TEXT NOT NULL, \
        namespace_id TEXT NOT NULL, \
        slug TEXT NOT NULL, \
        do_name TEXT NOT NULL UNIQUE, \
        generation INTEGER NOT NULL DEFAULT 1, \
        state TEXT NOT NULL DEFAULT 'active', \
        created_by INTEGER NOT NULL, \
        created_at INTEGER NOT NULL, \
        deleted_at INTEGER, \
        UNIQUE(namespace_id, slug)\
    )",
    "CREATE INDEX IF NOT EXISTS cloudfs_claims_org ON cloudfs_claims(org_id, state)",
    "CREATE TABLE IF NOT EXISTS cloudfs_cred_claims(\
        credential TEXT NOT NULL, \
        sysroot_id TEXT NOT NULL, \
        do_name TEXT NOT NULL, \
        claim_generation INTEGER NOT NULL DEFAULT 0, \
        ns TEXT NOT NULL DEFAULT '', \
        PRIMARY KEY(credential, do_name)\
    )",
    "CREATE INDEX IF NOT EXISTS cloudfs_cred_claims_sysroot ON cloudfs_cred_claims(sysroot_id)",
    "CREATE TABLE IF NOT EXISTS cloudfs_cred_fanout_pending(\
        id INTEGER PRIMARY KEY AUTOINCREMENT, \
        sysroot_id TEXT NOT NULL, \
        do_name TEXT NOT NULL, \
        claim_generation INTEGER NOT NULL DEFAULT 0, \
        op TEXT NOT NULL, \
        ns TEXT NOT NULL DEFAULT '', \
        old_hash TEXT NOT NULL, \
        new_hash TEXT NOT NULL DEFAULT '', \
        revoke_old INTEGER NOT NULL DEFAULT 0, \
        created_at INTEGER NOT NULL, \
        attempts INTEGER NOT NULL DEFAULT 0, \
        last_error TEXT, \
        event_seq INTEGER NOT NULL DEFAULT 0, \
        lease_owner TEXT, \
        lease_until INTEGER NOT NULL DEFAULT 0\
    )",
    "CREATE TABLE IF NOT EXISTS cloudfs_cred_fanout_seq(\
        do_name TEXT PRIMARY KEY, \
        last_seq INTEGER NOT NULL DEFAULT 0\
    )",
    "CREATE INDEX IF NOT EXISTS cloudfs_cred_fanout_sysroot \
        ON cloudfs_cred_fanout_pending(sysroot_id, id)",
    "CREATE INDEX IF NOT EXISTS cloudfs_cred_fanout_hashes \
        ON cloudfs_cred_fanout_pending(sysroot_id, old_hash, new_hash)",
];

/// Idempotently create `cloudfs_claims` tables and additive columns (matches `db::create(sql)` style).
pub(crate) fn schema(sql: &SqlStorage) -> worker::Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    #[derive(Deserialize)]
    struct Col {
        name: String,
    }
    let cols: Vec<Col> = sql
        .exec("PRAGMA table_info(cloudfs_cred_claims)", None)?
        .to_array()
        .unwrap_or_default();
    if !cols.iter().any(|c| c.name == "claim_generation") {
        let _ = sql.exec(
            "ALTER TABLE cloudfs_cred_claims ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 0",
            None,
        );
    }
    if !cols.iter().any(|c| c.name == "ns") {
        let _ = sql.exec(
            "ALTER TABLE cloudfs_cred_claims ADD COLUMN ns TEXT NOT NULL DEFAULT ''",
            None,
        );
    }
    let fcols: Vec<Col> = sql
        .exec("PRAGMA table_info(cloudfs_cred_fanout_pending)", None)?
        .to_array()
        .unwrap_or_default();
    if !fcols.iter().any(|c| c.name == "event_seq") {
        let _ = sql.exec(
            "ALTER TABLE cloudfs_cred_fanout_pending ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0",
            None,
        );
    }
    if !fcols.iter().any(|c| c.name == "lease_owner") {
        let _ = sql.exec(
            "ALTER TABLE cloudfs_cred_fanout_pending ADD COLUMN lease_owner TEXT",
            None,
        );
    }
    if !fcols.iter().any(|c| c.name == "lease_until") {
        let _ = sql.exec(
            "ALTER TABLE cloudfs_cred_fanout_pending ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0",
            None,
        );
    }
    let _ = sql.exec(
        "UPDATE cloudfs_cred_fanout_pending SET event_seq = id WHERE event_seq = 0",
        None,
    );
    let _ = sql.exec(
        "INSERT INTO cloudfs_cred_fanout_seq(do_name, last_seq) \
         SELECT do_name, MAX(event_seq) FROM cloudfs_cred_fanout_pending GROUP BY do_name \
         ON CONFLICT(do_name) DO UPDATE SET last_seq = MAX(cloudfs_cred_fanout_seq.last_seq, excluded.last_seq)",
        None,
    );
    Ok(())
}

/// Idempotently create `cloudfs_claims` tables inside an active `Db` transaction or unit test.
#[allow(dead_code)] // Called by `allocate_or_recreate_claim`/`retire_claim` & integration hooks.
pub(crate) fn ensure_schema(db: &mut Db) {
    for &stmt in SCHEMA {
        db.run(stmt, vec![]);
    }
    #[derive(Deserialize)]
    struct Col {
        name: String,
    }
    let cols = db.rows::<Col>("PRAGMA table_info(cloudfs_cred_claims)", vec![]);
    if !cols.iter().any(|c| c.name == "claim_generation") {
        db.run(
            "ALTER TABLE cloudfs_cred_claims ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
    if !cols.iter().any(|c| c.name == "ns") {
        db.run(
            "ALTER TABLE cloudfs_cred_claims ADD COLUMN ns TEXT NOT NULL DEFAULT ''",
            vec![],
        );
    }
    let fcols = db.rows::<Col>("PRAGMA table_info(cloudfs_cred_fanout_pending)", vec![]);
    if !fcols.iter().any(|c| c.name == "event_seq") {
        db.run(
            "ALTER TABLE cloudfs_cred_fanout_pending ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
    if !fcols.iter().any(|c| c.name == "lease_owner") {
        db.run(
            "ALTER TABLE cloudfs_cred_fanout_pending ADD COLUMN lease_owner TEXT",
            vec![],
        );
    }
    if !fcols.iter().any(|c| c.name == "lease_until") {
        db.run(
            "ALTER TABLE cloudfs_cred_fanout_pending ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
    db.run(
        "UPDATE cloudfs_cred_fanout_pending SET event_seq = id WHERE event_seq = 0",
        vec![],
    );
    db.run(
        "INSERT INTO cloudfs_cred_fanout_seq(do_name, last_seq) \
         SELECT do_name, MAX(event_seq) FROM cloudfs_cred_fanout_pending GROUP BY do_name \
         ON CONFLICT(do_name) DO UPDATE SET last_seq = MAX(cloudfs_cred_fanout_seq.last_seq, excluded.last_seq)",
        vec![],
    );
}

fn has_fanout_table(db: &Db) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cloudfs_cred_fanout_pending' LIMIT 1",
        vec![],
    )
    .is_empty()
}

fn has_fanout_seq_table(db: &Db) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cloudfs_cred_fanout_seq' LIMIT 1",
        vec![],
    )
    .is_empty()
}

fn ensure_fanout_ready(db: &mut Db) {
    if !has_fanout_table(db) || !has_fanout_seq_table(db) {
        ensure_schema(db);
    }
}

fn next_fanout_event_seq(db: &mut Db, do_name: &str) -> u64 {
    #[derive(Deserialize)]
    struct SeqRow {
        #[serde(deserialize_with = "crate::db::exact_u64")]
        seq: u64,
    }
    let floor = db
        .rows::<SeqRow>(
            "SELECT CAST(COALESCE(MAX(event_seq), 0) AS TEXT) AS seq \
             FROM cloudfs_cred_fanout_pending WHERE do_name = ?",
            vec![text(do_name)],
        )
        .pop()
        .map(|r| r.seq)
        .unwrap_or(0);
    db.run(
        "INSERT INTO cloudfs_cred_fanout_seq(do_name, last_seq) VALUES(?1, ?2) \
         ON CONFLICT(do_name) DO UPDATE SET last_seq = MAX(last_seq, ?3) + 1",
        vec![text(do_name), int(floor.saturating_add(1)), int(floor)],
    );
    db.rows::<SeqRow>(
        "SELECT CAST(last_seq AS TEXT) AS seq FROM cloudfs_cred_fanout_seq WHERE do_name = ?",
        vec![text(do_name)],
    )
    .pop()
    .map(|r| r.seq)
    .unwrap_or_else(|| floor.saturating_add(1))
}

fn has_sysroots_table(db: &Db) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sysroots' LIMIT 1",
        vec![],
    )
    .is_empty()
}

fn has_claims_table(db: &Db) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cloudfs_claims' LIMIT 1",
        vec![],
    )
    .is_empty()
}

fn has_cred_claims_table(db: &Db) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cloudfs_cred_claims' LIMIT 1",
        vec![],
    )
    .is_empty()
}

/// Record that `credential_hash` was authorized on secondary `cloudfs` DO `(sysroot_id, do_name)`
/// so token rotation (`derive`) and revocation can fan out `vfs_open_grants` updates. Returns
/// `true` strictly when a new tracking row was inserted or updated (keeping repeat calls read-only).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn record_cred_claim(
    db: &mut Db,
    credential_hash: &str,
    sysroot_id: &str,
    do_name: &str,
) -> bool {
    record_cred_claim_scoped(db, credential_hash, sysroot_id, do_name, 0, "")
}

/// Generation- and namespace-bound variant of [`record_cred_claim`].
pub(crate) fn record_cred_claim_scoped(
    db: &mut Db,
    credential_hash: &str,
    sysroot_id: &str,
    do_name: &str,
    claim_generation: u64,
    ns: &str,
) -> bool {
    if credential_hash.is_empty()
        || sysroot_id.is_empty()
        || sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
        || do_name.is_empty()
        || do_name == "filesystem"
    {
        return false;
    }
    if !has_cred_claims_table(db) {
        ensure_schema(db);
    } else if !db
        .rows::<Value>(
            "SELECT 1 FROM cloudfs_cred_claims \
             WHERE credential = ? AND do_name = ? AND claim_generation = ? AND ns = ? LIMIT 1",
            vec![
                text(credential_hash),
                text(do_name),
                int(claim_generation),
                text(ns),
            ],
        )
        .is_empty()
    {
        return false;
    }
    db.run(
        "INSERT INTO cloudfs_cred_claims(credential, sysroot_id, do_name, claim_generation, ns) \
         VALUES(?, ?, ?, ?, ?) \
         ON CONFLICT(credential, do_name) DO UPDATE SET \
             sysroot_id = excluded.sysroot_id, \
             claim_generation = CASE WHEN excluded.claim_generation > 0 THEN excluded.claim_generation ELSE cloudfs_cred_claims.claim_generation END, \
             ns = CASE WHEN excluded.ns != '' THEN excluded.ns ELSE cloudfs_cred_claims.ns END",
        vec![
            text(credential_hash),
            text(sysroot_id),
            text(do_name),
            int(claim_generation),
            text(ns),
        ],
    );
    true
}

/// Secondary `cloudfs` DO target tracked for a service credential hash.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub(crate) struct CredClaimTarget {
    pub sysroot_id: String,
    pub do_name: String,
    #[serde(default, deserialize_with = "crate::db::exact_u64")]
    pub claim_generation: u64,
    #[serde(default)]
    pub ns: String,
}

/// Return all secondary `cloudfs` DOs previously authorized for `credential_hash`.
pub(crate) fn list_cred_claims(db: &Db, credential_hash: &str) -> Vec<CredClaimTarget> {
    if credential_hash.is_empty() || !has_cred_claims_table(db) {
        return Vec::new();
    }
    db.rows::<CredClaimTarget>(
        "SELECT sysroot_id, do_name, CAST(claim_generation AS TEXT) AS claim_generation, ns \
         FROM cloudfs_cred_claims WHERE credential = ? ORDER BY do_name",
        vec![text(credential_hash)],
    )
}

/// Return secondary `cloudfs` DO targets for `credential_hash` restricted to namespace `ns`
/// (legacy rows with empty `ns = ''` are also matched).
pub(crate) fn list_cred_claims_for_ns(
    db: &Db,
    credential_hash: &str,
    ns: &str,
) -> Vec<CredClaimTarget> {
    list_cred_claims(db, credential_hash)
        .into_iter()
        .filter(|t| t.ns.is_empty() || ns.is_empty() || t.ns == ns)
        .collect()
}

/// Remove secondary `cloudfs` DO tracking rows for a revoked/expired `credential_hash`.
pub(crate) fn delete_cred_claims(db: &mut Db, credential_hash: &str) {
    if credential_hash.is_empty() || !has_cred_claims_table(db) {
        return;
    }
    db.run(
        "DELETE FROM cloudfs_cred_claims WHERE credential = ?",
        vec![text(credential_hash)],
    );
}

/// Remove secondary `cloudfs` DO tracking rows for `credential_hash` matching namespace `ns`
/// (including legacy rows with empty `ns = ''`).
pub(crate) fn delete_cred_claims_for_ns(db: &mut Db, credential_hash: &str, ns: &str) {
    if credential_hash.is_empty() || !has_cred_claims_table(db) {
        return;
    }
    if ns.is_empty() {
        delete_cred_claims(db, credential_hash);
        return;
    }
    db.run(
        "DELETE FROM cloudfs_cred_claims WHERE credential = ? AND (ns = '' OR ns = ?)",
        vec![text(credential_hash), text(ns)],
    );
}

/// Durable secondary DO credential fan-out outbox row (`cloudfs_cred_fanout_pending`, H12).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub(crate) struct PendingCredFanout {
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub id: u64,
    pub sysroot_id: String,
    pub do_name: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub claim_generation: u64,
    pub op: String,
    pub ns: String,
    pub old_hash: String,
    pub new_hash: String,
    pub revoke_old: u8,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub attempts: u64,
    #[serde(default, deserialize_with = "crate::db::exact_u64")]
    pub event_seq: u64,
}

pub(crate) const FANOUT_EXPIRY_KIND: &str = "cloudfs_fanout";
pub(crate) const FANOUT_EXPIRY_ID: &str = "pending";

/// Atomically enqueue an `inherit` (`old_hash -> new_hash`, optional `revoke_old`) outbox event
/// inside the primary credential mutation transaction and arm the DO alarm for retry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enqueue_fanout_inherit(
    db: &mut Db,
    sysroot_id: &str,
    do_name: &str,
    claim_generation: u64,
    ns: &str,
    old_hash: &str,
    new_hash: &str,
    revoke_old: bool,
    now: u64,
) {
    if sysroot_id.is_empty()
        || sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
        || do_name.is_empty()
        || do_name == "filesystem"
        || old_hash.is_empty()
        || new_hash.is_empty()
    {
        return;
    }
    ensure_fanout_ready(db);
    let event_seq = next_fanout_event_seq(db, do_name);
    db.run(
        "INSERT INTO cloudfs_cred_fanout_pending(\
            sysroot_id, do_name, claim_generation, op, ns, old_hash, new_hash, revoke_old, created_at, event_seq\
         ) VALUES(?, ?, ?, 'inherit', ?, ?, ?, ?, ?, ?)",
        vec![
            text(sysroot_id),
            text(do_name),
            int(claim_generation),
            text(ns),
            text(old_hash),
            text(new_hash),
            int(u8::from(revoke_old)),
            int(now),
            int(event_seq),
        ],
    );
    db.set_expiry(FANOUT_EXPIRY_KIND, FANOUT_EXPIRY_ID, now.saturating_add(1));
}

/// Atomically enqueue a `revoke` (`old_hash`) outbox event inside the primary credential
/// revocation/expiry transaction and arm the DO alarm for retry.
pub(crate) fn enqueue_fanout_revoke(
    db: &mut Db,
    sysroot_id: &str,
    do_name: &str,
    claim_generation: u64,
    ns: &str,
    hash: &str,
    now: u64,
) {
    if sysroot_id.is_empty()
        || sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
        || do_name.is_empty()
        || do_name == "filesystem"
        || hash.is_empty()
    {
        return;
    }
    ensure_fanout_ready(db);
    let event_seq = next_fanout_event_seq(db, do_name);
    db.run(
        "INSERT INTO cloudfs_cred_fanout_pending(\
            sysroot_id, do_name, claim_generation, op, ns, old_hash, new_hash, revoke_old, created_at, event_seq\
         ) VALUES(?, ?, ?, 'revoke', ?, ?, '', 0, ?, ?)",
        vec![
            text(sysroot_id),
            text(do_name),
            int(claim_generation),
            text(ns),
            text(hash),
            int(now),
            int(event_seq),
        ],
    );
    db.set_expiry(FANOUT_EXPIRY_KIND, FANOUT_EXPIRY_ID, now.saturating_add(1));
}

/// List oldest pending outbox rows (optionally restricted to one `sysroot_id`) in strict FIFO order.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn list_pending_fanout(
    db: &Db,
    sysroot_id: Option<&str>,
    limit: usize,
) -> Vec<PendingCredFanout> {
    if limit == 0 || !has_fanout_table(db) {
        return Vec::new();
    }
    let has_seq = has_fanout_seq_table(db);
    let seq_expr = if has_seq {
        "CAST(CASE WHEN event_seq > 0 THEN event_seq ELSE id END AS TEXT) AS event_seq"
    } else {
        "CAST(id AS TEXT) AS event_seq"
    };
    match sysroot_id {
        Some(sr) => db.rows::<PendingCredFanout>(
            &format!(
                "SELECT CAST(id AS TEXT) AS id, sysroot_id, do_name, \
                        CAST(claim_generation AS TEXT) AS claim_generation, \
                        op, ns, old_hash, new_hash, revoke_old, CAST(attempts AS TEXT) AS attempts, \
                        {seq_expr} \
                 FROM cloudfs_cred_fanout_pending \
                 WHERE sysroot_id = ? ORDER BY id ASC LIMIT ?"
            ),
            vec![text(sr), int(limit as u64)],
        ),
        None => db.rows::<PendingCredFanout>(
            &format!(
                "SELECT CAST(id AS TEXT) AS id, sysroot_id, do_name, \
                        CAST(claim_generation AS TEXT) AS claim_generation, \
                        op, ns, old_hash, new_hash, revoke_old, CAST(attempts AS TEXT) AS attempts, \
                        {seq_expr} \
                 FROM cloudfs_cred_fanout_pending \
                 ORDER BY id ASC LIMIT ?"
            ),
            vec![int(limit as u64)],
        ),
    }
}

/// Atomically claim up to `limit` pending fan-out rows under a per-`do_name` drain lease (H6).
/// Excludes ANY `do_name` that currently has an active lease owned by another drain so concurrent
/// drains never dispatch two events to the same secondary DO out of FIFO `event_seq` order.
pub(crate) fn claim_pending_fanout(
    db: &mut Db,
    sysroot_id: Option<&str>,
    limit: usize,
    lease_owner: &str,
    now: u64,
    lease_secs: u64,
) -> Vec<PendingCredFanout> {
    if limit == 0 || lease_owner.is_empty() || !has_fanout_table(db) {
        return Vec::new();
    }
    ensure_fanout_ready(db);
    let lease_until = now.saturating_add(lease_secs.max(1));
    let rows = match sysroot_id {
        Some(sr) => db.rows::<PendingCredFanout>(
            "SELECT CAST(p.id AS TEXT) AS id, p.sysroot_id, p.do_name, \
                    CAST(p.claim_generation AS TEXT) AS claim_generation, \
                    p.op, p.ns, p.old_hash, p.new_hash, p.revoke_old, \
                    CAST(p.attempts AS TEXT) AS attempts, \
                    CAST(CASE WHEN p.event_seq > 0 THEN p.event_seq ELSE p.id END AS TEXT) AS event_seq \
             FROM cloudfs_cred_fanout_pending p \
             WHERE p.sysroot_id = ?1 \
               AND NOT EXISTS (\
                   SELECT 1 FROM cloudfs_cred_fanout_pending p2 \
                   WHERE p2.do_name = p.do_name \
                     AND p2.lease_until > ?2 \
                     AND p2.lease_owner IS NOT NULL \
                     AND p2.lease_owner != '' \
                     AND p2.lease_owner != ?3\
               ) \
             ORDER BY p.event_seq ASC, p.id ASC LIMIT ?4",
            vec![text(sr), int(now), text(lease_owner), int(limit as u64)],
        ),
        None => db.rows::<PendingCredFanout>(
            "SELECT CAST(p.id AS TEXT) AS id, p.sysroot_id, p.do_name, \
                    CAST(p.claim_generation AS TEXT) AS claim_generation, \
                    p.op, p.ns, p.old_hash, p.new_hash, p.revoke_old, \
                    CAST(p.attempts AS TEXT) AS attempts, \
                    CAST(CASE WHEN p.event_seq > 0 THEN p.event_seq ELSE p.id END AS TEXT) AS event_seq \
             FROM cloudfs_cred_fanout_pending p \
             WHERE NOT EXISTS (\
                   SELECT 1 FROM cloudfs_cred_fanout_pending p2 \
                   WHERE p2.do_name = p.do_name \
                     AND p2.lease_until > ?1 \
                     AND p2.lease_owner IS NOT NULL \
                     AND p2.lease_owner != '' \
                     AND p2.lease_owner != ?2\
               ) \
             ORDER BY p.event_seq ASC, p.id ASC LIMIT ?3",
            vec![int(now), text(lease_owner), int(limit as u64)],
        ),
    };
    for row in &rows {
        db.run(
            "UPDATE cloudfs_cred_fanout_pending \
             SET lease_owner = ?1, lease_until = ?2 WHERE id = ?3",
            vec![text(lease_owner), int(lease_until), int(row.id)],
        );
    }
    rows
}

/// Release any in-flight drain leases held by `lease_owner` (optionally scoped to one `do_name`).
pub(crate) fn release_fanout_lease(db: &mut Db, lease_owner: &str, do_name: Option<&str>) {
    if lease_owner.is_empty() || !has_fanout_table(db) || !has_fanout_seq_table(db) {
        return;
    }
    match do_name {
        Some(target) => db.run(
            "UPDATE cloudfs_cred_fanout_pending \
             SET lease_owner = NULL, lease_until = 0 \
             WHERE lease_owner = ?1 AND do_name = ?2",
            vec![text(lease_owner), text(target)],
        ),
        None => db.run(
            "UPDATE cloudfs_cred_fanout_pending \
             SET lease_owner = NULL, lease_until = 0 \
             WHERE lease_owner = ?1",
            vec![text(lease_owner)],
        ),
    }
}

/// Return `true` if any pending fan-out row exists for `sysroot_id` (or globally if `None`).
pub(crate) fn has_pending_fanout(db: &Db, sysroot_id: Option<&str>) -> bool {
    if !has_fanout_table(db) {
        return false;
    }
    match sysroot_id {
        Some(sr) => !db
            .rows::<Value>(
                "SELECT 1 FROM cloudfs_cred_fanout_pending WHERE sysroot_id = ? LIMIT 1",
                vec![text(sr)],
            )
            .is_empty(),
        None => !db
            .rows::<Value>(
                "SELECT 1 FROM cloudfs_cred_fanout_pending LIMIT 1",
                vec![],
            )
            .is_empty(),
    }
}

/// Return `true` if any pending fan-out row exists matching `(sysroot_id, token_hash)`.
pub(crate) fn has_pending_fanout_for_token(db: &Db, sysroot_id: &str, token_hash: &str) -> bool {
    if sysroot_id.is_empty() || token_hash.is_empty() || !has_fanout_table(db) {
        return false;
    }
    !db.rows::<Value>(
        "SELECT 1 FROM cloudfs_cred_fanout_pending \
         WHERE sysroot_id = ? AND (old_hash = ? OR new_hash = ?) LIMIT 1",
        vec![text(sysroot_id), text(token_hash), text(token_hash)],
    )
    .is_empty()
}

/// Dequeue one delivered outbox row (only after receiving HTTP `2xx` from the secondary DO).
pub(crate) fn complete_pending_fanout(db: &mut Db, id: u64) {
    if !has_fanout_table(db) {
        return;
    }
    db.run(
        "DELETE FROM cloudfs_cred_fanout_pending WHERE id = ?",
        vec![int(id)],
    );
    if !has_pending_fanout(db, None) {
        db.clear_expiry(FANOUT_EXPIRY_KIND, FANOUT_EXPIRY_ID);
    }
}

/// Record a failed fan-out delivery attempt, retaining the row, releasing its drain lease, and
/// scheduling an alarm retry.
pub(crate) fn record_fanout_failure(db: &mut Db, id: u64, error: &str, now: u64) {
    if !has_fanout_table(db) {
        return;
    }
    let trimmed: String = error.chars().take(256).collect();
    if has_fanout_seq_table(db) {
        db.run(
            "UPDATE cloudfs_cred_fanout_pending \
             SET attempts = attempts + 1, last_error = ?, lease_owner = NULL, lease_until = 0 \
             WHERE id = ?",
            vec![text(&trimmed), int(id)],
        );
    } else {
        db.run(
            "UPDATE cloudfs_cred_fanout_pending \
             SET attempts = attempts + 1, last_error = ? WHERE id = ?",
            vec![text(&trimmed), int(id)],
        );
    }
    db.set_expiry(FANOUT_EXPIRY_KIND, FANOUT_EXPIRY_ID, now.saturating_add(5));
}

/// Return whether a `RemoteScope` permits continuing to access `sysroot_id` (`sr:<org>:<ns>:<slug>`).
pub(crate) fn scope_allows_sysroot_id(scope: &abi::auth_v2::RemoteScope, sysroot_id: &str) -> bool {
    if !scope.cloud_fs {
        return false;
    }
    if let Some(ref only_sr) = scope.sysroot_id
        && only_sr != sysroot_id
    {
        return false;
    }
    let Ok((org_id, ns_id, _, _)) = parse_claim_id(sysroot_id) else {
        return false;
    };
    if let Some(ref only_org) = scope.org_id
        && only_org != &org_id
    {
        return false;
    }
    if let Some(ref only_ns) = scope.namespace_id
        && only_ns != &ns_id
    {
        return false;
    }
    true
}

pub(crate) fn parse_claim_id(
    id: &str,
) -> std::result::Result<(String, String, String, String), Errno> {
    if id == abi::sysroot::DEFAULT_SYSROOT_ID {
        return Err(Errno::EACCES);
    }
    let rest = id.strip_prefix("sr:").ok_or(Errno::EINVAL)?;
    let mut parts = rest.split(':');
    let org_slug = parts.next().ok_or(Errno::EINVAL)?;
    let ns_slug = parts.next().ok_or(Errno::EINVAL)?;
    let slug = parts.next().ok_or(Errno::EINVAL)?;
    if parts.next().is_some()
        || !abi::sysroot::valid_slug(org_slug)
        || !abi::sysroot::valid_slug(ns_slug)
        || !abi::sysroot::valid_slug(slug)
    {
        return Err(Errno::EINVAL);
    }
    if os_cloud_iam::tenancy::sysroot_id_for(org_slug, ns_slug, slug) != id {
        return Err(Errno::EINVAL);
    }
    Ok((
        format!("org:{org_slug}"),
        format!("ns:{org_slug}:{ns_slug}"),
        slug.to_owned(),
        os_cloud_iam::tenancy::cloudfs_do_name(id),
    ))
}

/// Persisted named `cloudfs` claim record (`state` is `'active'` or `'deleted'`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloudfsClaim {
    pub id: String,
    pub org_id: String,
    pub namespace_id: String,
    pub slug: String,
    pub do_name: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub generation: u64,
    pub state: String,
    pub created_by: u32,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    pub created_at: u64,
    #[serde(default)]
    pub deleted_at: Option<u64>,
}

fn derive_claim_id(org_id: &str, namespace_id: &str, slug: &str) -> std::result::Result<String, Errno> {
    if !abi::sysroot::valid_slug(slug) {
        return Err(Errno::EINVAL);
    }
    let org_slug = org_id.strip_prefix("org:").ok_or(Errno::EINVAL)?;
    let ns_rest = namespace_id.strip_prefix("ns:").ok_or(Errno::EINVAL)?;
    let (ns_org_slug, ns_slug) = ns_rest.split_once(':').ok_or(Errno::EINVAL)?;
    if ns_org_slug != org_slug
        || !abi::sysroot::valid_slug(org_slug)
        || !abi::sysroot::valid_slug(ns_slug)
    {
        return Err(Errno::EINVAL);
    }
    let id = os_cloud_iam::tenancy::sysroot_id_for(org_slug, ns_slug, slug);
    if id == abi::sysroot::DEFAULT_SYSROOT_ID {
        return Err(Errno::EACCES);
    }
    Ok(id)
}

/// Allocate a fresh `cloudfs` claim (`generation = 1`), or recreate a previously retired claim
/// for the same `(namespace_id, slug)` with strictly incremented monotonic `generation`
/// (`1 -> 2 -> 3`). Deleted rows are never removed from `cloudfs_claims`.
///
/// Integration seam hooked into `tenancy.rs` sysroot creation by `p2-integrator`.
#[allow(dead_code)]
pub(crate) fn allocate_or_recreate_claim(
    db: &mut Db,
    org_id: &str,
    namespace_id: &str,
    slug: &str,
    do_name: &str,
    created_by: u32,
) -> std::result::Result<CloudfsClaim, Errno> {
    ensure_schema(db);
    let id = derive_claim_id(org_id, namespace_id, slug)?;
    if do_name.is_empty()
        || do_name == "filesystem"
        || do_name != os_cloud_iam::tenancy::cloudfs_do_name(&id)
    {
        return Err(Errno::EINVAL);
    }
    let now = auth::now();
    let existing = db
        .rows::<CloudfsClaim>(
            "SELECT id, org_id, namespace_id, slug, do_name, CAST(generation AS TEXT) AS generation, \
                    state, created_by, CAST(created_at AS TEXT) AS created_at, deleted_at \
             FROM cloudfs_claims WHERE namespace_id = ? AND slug = ?",
            vec![text(namespace_id), text(slug)],
        )
        .pop();
    if let Some(prev) = existing {
        if prev.state == "active" {
            return Err(Errno::EEXIST);
        }
        let next_gen = prev
            .generation
            .checked_add(1)
            .filter(|&g| g <= i64::MAX as u64)
            .ok_or(Errno::ENOSPC)?;
        db.run(
            "UPDATE cloudfs_claims \
             SET org_id = ?, do_name = ?, generation = ?, state = 'active', \
                 created_by = ?, created_at = ?, deleted_at = NULL \
             WHERE id = ?",
            vec![
                text(org_id),
                text(do_name),
                int(next_gen),
                int(created_by),
                int(now),
                text(&prev.id),
            ],
        );
        return lookup_active_claim(db, &prev.id).ok_or(Errno::EIO);
    }
    // Guard against conflicting `id` or `do_name` owned by a different `(namespace_id, slug)`.
    if !db
        .rows::<Value>(
            "SELECT 1 FROM cloudfs_claims WHERE id = ? OR do_name = ? LIMIT 1",
            vec![text(&id), text(do_name)],
        )
        .is_empty()
    {
        return Err(Errno::EEXIST);
    }
    db.run(
        "INSERT INTO cloudfs_claims(\
            id, org_id, namespace_id, slug, do_name, generation, state, created_by, created_at, deleted_at\
         ) VALUES(?, ?, ?, ?, ?, 1, 'active', ?, ?, NULL)",
        vec![
            text(&id),
            text(org_id),
            text(namespace_id),
            text(slug),
            text(do_name),
            int(created_by),
            int(now),
        ],
    );
    lookup_active_claim(db, &id).ok_or(Errno::EIO)
}

/// Mark a `cloudfs` claim `'deleted'` while preserving its row and highest `generation` so any
/// subsequent recreation increments monotonically (`1 -> 2 -> 3`).
///
/// Defensive H3 behavior: when no `cloudfs_claims` row exists for `id`, ONLY inserts a legacy
/// `generation = 1, state = 'deleted'` tombstone if evidence of the legacy claim exists (`sysroots`
/// row or `cloudfs_cred_claims` row for `id`); never writes spurious tombstones for nonexistent
/// claims and never wipes `cloudfs_cred_claims` before verifying the claim matches.
#[allow(dead_code)]
pub(crate) fn retire_claim(
    db: &mut Db,
    id: &str,
    now: u64,
) -> std::result::Result<Option<CloudfsClaim>, Errno> {
    retire_claim_inner(db, id, None, false, now)
}

/// Generation-pinned retirement helper for callers (`finish_sysroot_delete`) that already proved
/// via `DELETE FROM sysroots ... RETURNING id` that the claim incarnation was deleted.
/// - `expected_generation = Some(g)`: retires ONLY if `cloudfs_claims` holds `generation == g`
///   (never touches a recreated successor generation or inserts a spurious tombstone).
/// - `expected_generation = None`: legacy pre-Phase-2 sysroot without a `cloudfs_claims` row at
///   delete-prepare time; inserts a `generation = 1` tombstone if still rowless, retires `gen = 1`
///   if present, and NEVER touches a recreated successor with `generation > 1`.
#[allow(dead_code)]
pub(crate) fn retire_claim_generation(
    db: &mut Db,
    id: &str,
    expected_generation: Option<u64>,
    now: u64,
) -> std::result::Result<Option<CloudfsClaim>, Errno> {
    retire_claim_inner(db, id, expected_generation, expected_generation.is_none(), now)
}

fn retire_claim_inner(
    db: &mut Db,
    id: &str,
    expected_generation: Option<u64>,
    caller_proved_legacy_delete: bool,
    now: u64,
) -> std::result::Result<Option<CloudfsClaim>, Errno> {
    if id == abi::sysroot::DEFAULT_SYSROOT_ID {
        return Err(Errno::EACCES);
    }
    let (org_id, namespace_id, slug, do_name) = parse_claim_id(id)?;
    let existing = if has_claims_table(db) {
        db.rows::<CloudfsClaim>(
            "SELECT id, org_id, namespace_id, slug, do_name, CAST(generation AS TEXT) AS generation, \
                    state, created_by, CAST(created_at AS TEXT) AS created_at, deleted_at \
             FROM cloudfs_claims WHERE id = ?",
            vec![text(id)],
        )
        .pop()
    } else {
        None
    };
    let Some(existing) = existing else {
        if expected_generation.is_some() {
            return Ok(None);
        }
        let has_cred_claim = has_cred_claims_table(db)
            && !db
                .rows::<Value>(
                    "SELECT 1 FROM cloudfs_cred_claims WHERE sysroot_id = ? LIMIT 1",
                    vec![text(id)],
                )
                .is_empty();
        let has_sysroot = has_sysroots_table(db)
            && !db
                .rows::<Value>(
                    "SELECT 1 FROM sysroots WHERE id = ? LIMIT 1",
                    vec![text(id)],
                )
                .is_empty();
        if !caller_proved_legacy_delete && !has_cred_claim && !has_sysroot {
            return Ok(None);
        }
        ensure_schema(db);
        if has_cred_claim {
            db.run(
                "DELETE FROM cloudfs_cred_claims WHERE sysroot_id = ?",
                vec![text(id)],
            );
        }
        db.run(
            "INSERT OR IGNORE INTO cloudfs_claims(\
                id, org_id, namespace_id, slug, do_name, generation, state, created_by, created_at, deleted_at\
             ) VALUES(?, ?, ?, ?, ?, 1, 'deleted', 0, ?, ?)",
            vec![
                text(id),
                text(&org_id),
                text(&namespace_id),
                text(&slug),
                text(&do_name),
                int(now),
                int(now),
            ],
        );
        return Ok(db
            .rows::<CloudfsClaim>(
                "SELECT id, org_id, namespace_id, slug, do_name, CAST(generation AS TEXT) AS generation, \
                        state, created_by, CAST(created_at AS TEXT) AS created_at, deleted_at \
                 FROM cloudfs_claims WHERE id = ?",
                vec![text(id)],
            )
            .pop());
    };
    if let Some(exp_gen) = expected_generation
        && existing.generation != exp_gen
    {
        return Ok(None);
    }
    if caller_proved_legacy_delete && existing.generation > 1 {
        return Ok(None);
    }
    if existing.state == "deleted" {
        return Ok(Some(existing));
    }
    ensure_schema(db);
    db.run(
        "DELETE FROM cloudfs_cred_claims WHERE sysroot_id = ? AND (claim_generation = 0 OR claim_generation <= ?)",
        vec![text(id), int(existing.generation)],
    );
    db.run(
        "DELETE FROM cloudfs_cred_fanout_pending WHERE sysroot_id = ? AND (claim_generation = 0 OR claim_generation <= ?)",
        vec![text(id), int(existing.generation)],
    );
    db.run(
        "UPDATE cloudfs_claims SET state = 'deleted', deleted_at = ? WHERE id = ? AND generation = ? AND state = 'active'",
        vec![int(now), text(id), int(existing.generation)],
    );
    Ok(db
        .rows::<CloudfsClaim>(
            "SELECT id, org_id, namespace_id, slug, do_name, CAST(generation AS TEXT) AS generation, \
                    state, created_by, CAST(created_at AS TEXT) AS created_at, deleted_at \
             FROM cloudfs_claims WHERE id = ?",
            vec![text(id)],
        )
        .pop())
}

/// Look up an active (`state = 'active'`) `cloudfs` claim by sysroot ID.
#[allow(dead_code)]
pub(crate) fn lookup_active_claim(db: &Db, id: &str) -> Option<CloudfsClaim> {
    if id.is_empty() || id == abi::sysroot::DEFAULT_SYSROOT_ID || !has_claims_table(db) {
        return None;
    }
    db.rows::<CloudfsClaim>(
        "SELECT id, org_id, namespace_id, slug, do_name, CAST(generation AS TEXT) AS generation, \
                state, created_by, CAST(created_at AS TEXT) AS created_at, deleted_at \
         FROM cloudfs_claims WHERE id = ? AND state = 'active'",
        vec![text(id)],
    )
    .pop()
}

/// Return the highest allocated monotonic generation for `id` (active or deleted), or `0` if
/// never allocated.
#[allow(dead_code)]
pub(crate) fn max_generation_for_claim(db: &Db, id: &str) -> u64 {
    if id.is_empty() || id == abi::sysroot::DEFAULT_SYSROOT_ID || !has_claims_table(db) {
        return 0;
    }
    #[derive(Deserialize)]
    struct GenRow {
        #[serde(deserialize_with = "crate::db::exact_u64")]
        generation: u64,
    }
    db.rows::<GenRow>(
        "SELECT CAST(generation AS TEXT) AS generation FROM cloudfs_claims WHERE id = ?",
        vec![text(id)],
    )
    .pop()
    .map(|r| r.generation)
    .unwrap_or(0)
}

/// Resolve the active monotonic claim generation for an already-authorized `cloudfs` sysroot.
///
/// - Rejects `DEFAULT_SYSROOT_ID` (`None`).
/// - If a `cloudfs_claims` row exists: returns `Some(generation)` strictly when `state == 'active'`
///   (and `None` when `'deleted'`).
/// - If no `cloudfs_claims` row exists yet for a pre-Phase-2 migrated ready sysroot, returns
///   `Some(1)` so pre-existing named sysroots continue to function with `X-OS-Sysroot-Generation: 1`.
pub(crate) fn active_generation_for_authorized_sysroot(db: &Db, id: &str) -> Option<u64> {
    if id.is_empty() || id == abi::sysroot::DEFAULT_SYSROOT_ID {
        return None;
    }
    if !has_claims_table(db) {
        return Some(1);
    }
    #[derive(Deserialize)]
    struct Row {
        #[serde(deserialize_with = "crate::db::exact_u64")]
        generation: u64,
        state: String,
    }
    match db
        .rows::<Row>(
            "SELECT CAST(generation AS TEXT) AS generation, state FROM cloudfs_claims WHERE id = ?",
            vec![text(id)],
        )
        .pop()
    {
        Some(row) if row.state == "active" && row.generation >= 1 => Some(row.generation),
        Some(_) => None,
        None => Some(1),
    }
}

/// Validate explicit `X-OS-Sysroot` header: reject missing/empty/malformed (`400`) and retired
/// `sr:default:default:default` (`403`).
pub(crate) fn validate_explicit_sysroot(
    raw: Option<&str>,
) -> std::result::Result<&str, (u16, &'static str, &'static str)> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((400, "EINVAL", "missing_sysroot_header"));
    };
    if value == abi::sysroot::DEFAULT_SYSROOT_ID {
        return Err((403, "EACCES", "default_sysroot_retired"));
    }
    if parse_claim_id(value).is_err() {
        return Err((400, "EINVAL", "invalid_sysroot_header"));
    }
    Ok(value)
}

/// Parse required `X-OS-Sysroot-Generation` header: canonical positive base-10 integer `>= 1`
/// fitting in SQLite signed 64-bit `INTEGER` (`<= i64::MAX`).
pub(crate) fn parse_generation_header(
    raw: Option<&str>,
) -> std::result::Result<u64, (u16, &'static str, &'static str)> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((400, "EINVAL", "missing_sysroot_generation_header"));
    };
    if !value.bytes().all(|b| b.is_ascii_digit()) || value.starts_with('0') {
        return Err((400, "EINVAL", "invalid_sysroot_generation_header"));
    }
    let parsed = value
        .parse::<u64>()
        .ok()
        .filter(|&g| g >= 1 && g <= i64::MAX as u64)
        .ok_or((400, "EINVAL", "invalid_sysroot_generation_header"))?;
    Ok(parsed)
}

/// Compare the caller's `received` claim generation against the active claim's `expected`
/// generation, producing the frozen HTTP `409` JSON body on mismatch (`#994` §2).
pub(crate) fn check_claim_generation(
    expected: Option<u64>,
    received: u64,
) -> std::result::Result<u64, Value> {
    if received >= 1 && expected == Some(received) {
        return Ok(received);
    }
    Err(json!({
        "errno": "ESTALE",
        "error": "stale_claim_generation",
        "expected": expected,
        "received": received,
    }))
}

pub(crate) fn header_error_response(
    (status, errno, error): (u16, &'static str, &'static str),
) -> worker::Result<Response> {
    Ok(Response::from_json(&json!({
        "errno": errno,
        "error": error,
    }))?
    .with_status(status))
}

/// Primary `AUTHORITY("filesystem")` handler for `POST /internal/cloud/authorize-sysroot-job`
/// (R4 H1): re-validates live org/sysroot IAM and exact claim/hex generation for an active
/// secondary `JobRunner` task so same-generation IAM downgrade or member removal takes effect.
pub(crate) async fn handle_internal_authorize_sysroot_job(
    req: &mut Request,
    state: &State,
) -> worker::Result<Response> {
    #[derive(Deserialize)]
    struct JobAuthReq {
        sysroot_id: String,
        expected_generation: u64,
        expected_hex_gen: String,
        #[serde(default)]
        cloud_uid: Option<u32>,
        #[serde(default)]
        sa_principal: Option<String>,
        #[serde(default)]
        expected_sa_uid: Option<u32>,
        #[serde(default)]
        ns: String,
        #[serde(default)]
        read_only: bool,
    }
    let raw_body = req.text().await?;
    let Ok(asked) = serde_json::from_str::<JobAuthReq>(&raw_body) else {
        return api::errno_reply(&Errno::EINVAL.into()).response();
    };
    if let Err(err) = validate_explicit_sysroot(Some(&asked.sysroot_id)) {
        return header_error_response(err);
    }
    if asked.expected_generation == 0 || asked.expected_generation > i64::MAX as u64 {
        return header_error_response((400, "EINVAL", "invalid_sysroot_generation_header"));
    }
    enum JobAuthErr {
        Errno(Errno),
        Stale(Value),
    }
    let outcome = crate::db::transact(state, move |db| {
        if db.meta("sysroot_id").is_some() {
            return (Err(JobAuthErr::Errno(Errno::EACCES)), false);
        }
        let job_auth = match crate::tenancy::authorize_sysroot_for_job(
            db,
            &asked.sysroot_id,
            asked.cloud_uid,
            asked.sa_principal.as_deref(),
            asked.expected_sa_uid,
            &asked.ns,
            asked.read_only,
        ) {
            Ok(v) => v,
            Err(e) => return (Err(JobAuthErr::Errno(e)), false),
        };
        if job_auth.generation != asked.expected_hex_gen {
            return (Err(JobAuthErr::Errno(Errno::ESTALE)), false);
        }
        let expected = active_generation_for_authorized_sysroot(db, &asked.sysroot_id);
        match check_claim_generation(expected, asked.expected_generation) {
            Ok(gen_val) => (Ok((job_auth, gen_val)), false),
            Err(body) => (Err(JobAuthErr::Stale(body)), false),
        }
    })?;
    match outcome {
        Ok((job_auth, gen_val)) => {
            let mut resp = Response::from_json(&json!({
                "read_only": job_auth.read_only,
                "claim_generation": gen_val,
                "generation": job_auth.generation,
                "uid": job_auth.uid,
                "gid": job_auth.gid,
                "groups": job_auth.groups,
                "root_squashed": job_auth.root_squashed,
            }))?;
            resp.headers_mut()
                .set(HDR_INTERNAL_CLAIM_GEN, &gen_val.to_string())?;
            Ok(resp)
        }
        Err(JobAuthErr::Stale(body)) => Ok(Response::from_json(&body)?.with_status(409)),
        Err(JobAuthErr::Errno(e)) => api::errno_reply(&e.into()).response(),
    }
}

/// Primary `AUTHORITY("filesystem")` handler for `POST /internal/cloud/authorize-sysroot`.
/// Enforces explicit non-default sysroot ID, central IAM authorization (checked before exposing
/// any generation information), and exact `expected_generation` parity (HTTP `409` on mismatch).
pub(crate) async fn handle_internal_authorize_sysroot(
    req: &mut Request,
    env: &worker::Env,
    state: &State,
) -> worker::Result<Response> {
    #[derive(Deserialize)]
    struct AuthReq {
        sysroot_id: String,
        #[serde(default)]
        credential: Option<String>,
        #[serde(default)]
        expected_generation: Option<u64>,
    }
    // Parse text directly rather than `req.json()` to preserve full 64-bit generation precision
    // above JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
    let raw_body = req.text().await?;
    let Ok(asked) = serde_json::from_str::<AuthReq>(&raw_body) else {
        return api::errno_reply(&Errno::EINVAL.into()).response();
    };
    if let Err(err) = validate_explicit_sysroot(Some(&asked.sysroot_id)) {
        return header_error_response(err);
    }
    let Some(received_gen) = asked
        .expected_generation
        .filter(|&g| g >= 1 && g <= i64::MAX as u64)
    else {
        return header_error_response((400, "EINVAL", "invalid_sysroot_generation_header"));
    };
    let key = auth::token_key(req);
    let guest = auth::guest_key(req);
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());
    let run_auth = |record_if_ready: bool| {
        let sr = asked.sysroot_id.clone();
        let cred = asked.credential.clone();
        let inst = instance_id.clone();
        let k = key.clone();
        let g = guest.clone();
        crate::db::transact(state, move |db| {
            let auth = match crate::tenancy::authorize_sysroot(
                db,
                &sr,
                cred.as_deref(),
                inst.as_deref(),
                k.as_deref(),
                g.as_deref(),
            ) {
                Ok(a) => a,
                Err(e) => return (Err(AuthOutcomeErr::Errno(e)), false),
            };
            let expected = active_generation_for_authorized_sysroot(db, &auth.sysroot_id);
            match check_claim_generation(expected, received_gen) {
                Ok(gen_val) => {
                    let pending = auth.credential.as_ref().is_some_and(|c| {
                        has_pending_fanout_for_token(db, &auth.sysroot_id, &c.token)
                    });
                    if pending {
                        return (Ok((auth, gen_val, true)), false);
                    }
                    let recorded = record_if_ready
                        && auth.credential.as_ref().is_some_and(|c| {
                            record_cred_claim_scoped(
                                db,
                                &c.token,
                                &auth.sysroot_id,
                                &auth.do_name,
                                gen_val,
                                &c.ns,
                            )
                        });
                    (Ok((auth, gen_val, false)), recorded)
                }
                Err(body) => (Err(AuthOutcomeErr::Stale(body)), false),
            }
        })
    };
    let mut outcome = run_auth(true)?;
    if let Ok((ref auth, _, true)) = outcome {
        // H12: Drain pending durable credential fan-out rows for this sysroot in FIFO order
        // before granting access, then re-verify authorization after the async await.
        let _ = crate::creds::drain_secondary_cred_fanout(env, state, Some(&auth.sysroot_id)).await;
        outcome = run_auth(true)?;
        if let Ok((_, _, true)) = outcome {
            let _ = state.storage().set_alarm(1000).await;
            return Ok(Response::from_json(&json!({
                "errno": "EAGAIN",
                "error": "cred_fanout_pending",
            }))?
            .with_status(503));
        }
    }
    match outcome {
        Ok((auth, gen_val, false)) => {
            let mut resp = Response::from_json(&auth)?;
            resp.headers_mut()
                .set(HDR_INTERNAL_CLAIM_GEN, &gen_val.to_string())?;
            Ok(resp)
        }
        Ok((_, _, true)) => Ok(Response::from_json(&json!({
            "errno": "EAGAIN",
            "error": "cred_fanout_pending",
        }))?
        .with_status(503)),
        Err(AuthOutcomeErr::Errno(e)) => api::errno_reply(&e.into()).response(),
        Err(AuthOutcomeErr::Stale(body)) => Ok(Response::from_json(&body)?.with_status(409)),
    }
}

enum AuthOutcomeErr {
    Errno(Errno),
    Stale(Value),
}

/// Extract verified internal `X-OS-Internal-Claim-Generation` header inside a secondary DO.
pub(crate) fn parse_internal_claim_generation(req: &Request) -> worker::Result<Option<u64>> {
    let raw = req.headers().get(HDR_INTERNAL_CLAIM_GEN)?;
    match raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => match parse_generation_header(Some(v)) {
            Ok(g) => Ok(Some(g)),
            Err(_) => Err(worker::Error::RustError(
                "invalid internal claim generation header".into(),
            )),
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn monotonic_generation_increments_across_delete_and_recreate() {
        let mut db = Db::test_authority();
        ensure_schema(&mut db);

        let org = "org:acme";
        let ns = "ns:acme:prod";
        let slug = "shared";
        let id = "sr:acme:prod:shared";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(id);

        assert_eq!(max_generation_for_claim(&db, id), 0);
        assert!(lookup_active_claim(&db, id).is_none());

        // Gen 1 allocation.
        let c1 = allocate_or_recreate_claim(&mut db, org, ns, slug, &do_name, 1001).unwrap();
        assert_eq!(c1.id, id);
        assert_eq!(c1.generation, 1);
        assert_eq!(c1.state, "active");
        assert_eq!(c1.deleted_at, None);
        assert_eq!(max_generation_for_claim(&db, id), 1);
        assert_eq!(lookup_active_claim(&db, id).unwrap().generation, 1);

        // Duplicate active allocation is rejected with EEXIST.
        assert_eq!(
            allocate_or_recreate_claim(&mut db, org, ns, slug, &do_name, 1001).unwrap_err(),
            Errno::EEXIST
        );

        // Retire preserves the row and keeps max_generation == 1.
        let r1 = retire_claim(&mut db, id, 1_700_000_001).unwrap().unwrap();
        assert_eq!(r1.state, "deleted");
        assert_eq!(r1.generation, 1);
        assert_eq!(r1.deleted_at, Some(1_700_000_001));
        assert!(lookup_active_claim(&db, id).is_none());
        assert_eq!(active_generation_for_authorized_sysroot(&db, id), None);
        assert_eq!(max_generation_for_claim(&db, id), 1);

        // Idempotent second retire does not overwrite deleted_at or drop the row.
        let r1_again = retire_claim(&mut db, id, 1_700_000_099).unwrap().unwrap();
        assert_eq!(r1_again.deleted_at, Some(1_700_000_001));

        // Recreate -> Gen 2.
        let c2 = allocate_or_recreate_claim(&mut db, org, ns, slug, &do_name, 1002).unwrap();
        assert_eq!(c2.generation, 2);
        assert_eq!(c2.state, "active");
        assert_eq!(c2.created_by, 1002);
        assert_eq!(c2.deleted_at, None);
        assert_eq!(max_generation_for_claim(&db, id), 2);
        assert_eq!(active_generation_for_authorized_sysroot(&db, id), Some(2));

        // Retire & Recreate -> Gen 3.
        retire_claim(&mut db, id, 1_700_000_200).unwrap().unwrap();
        let c3 = allocate_or_recreate_claim(&mut db, org, ns, slug, &do_name, 1001).unwrap();
        assert_eq!(c3.generation, 3);
        assert_eq!(max_generation_for_claim(&db, id), 3);

        // Stale gen 1 / 2 rejected with 409 payload; gen 3 accepted.
        assert_eq!(check_claim_generation(Some(c3.generation), 3), Ok(3));
        let stale = check_claim_generation(Some(c3.generation), 2).unwrap_err();
        assert_eq!(stale["error"], "stale_claim_generation");
        assert_eq!(stale["expected"], 3);
        assert_eq!(stale["received"], 2);
    }

    #[test]
    fn explicit_sysroot_and_generation_headers_reject_missing_default_and_malformed() {
        // Missing / empty X-OS-Sysroot -> 400.
        assert_eq!(validate_explicit_sysroot(None).unwrap_err().0, 400);
        assert_eq!(validate_explicit_sysroot(Some("")).unwrap_err().0, 400);
        assert_eq!(validate_explicit_sysroot(Some("   ")).unwrap_err().0, 400);
        // Retired DEFAULT_SYSROOT_ID -> 403.
        assert_eq!(
            validate_explicit_sysroot(Some(abi::sysroot::DEFAULT_SYSROOT_ID))
                .unwrap_err()
                .0,
            403
        );
        // Named sysroot -> Ok.
        assert_eq!(
            validate_explicit_sysroot(Some("sr:acme:prod:shared")),
            Ok("sr:acme:prod:shared")
        );

        // Retired DEFAULT_SYSROOT_ID cannot be allocated or retired as a claim.
        let mut db = Db::test_authority();
        assert_eq!(
            allocate_or_recreate_claim(
                &mut db,
                "org:default",
                "ns:default:default",
                "default",
                "filesystem",
                0,
            )
            .unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(
            retire_claim(&mut db, abi::sysroot::DEFAULT_SYSROOT_ID, 1).unwrap_err(),
            Errno::EACCES
        );

        // Generation header must be positive canonical base-10 integer fitting i64.
        for bad in [
            None,
            Some(""),
            Some("0"),
            Some("01"),
            Some("-1"),
            Some("+1"),
            Some("1a"),
            Some("abc"),
            Some("9223372036854775808"),
            Some("18446744073709551616"),
        ] {
            assert_eq!(parse_generation_header(bad).unwrap_err().0, 400, "bad={bad:?}");
        }
        assert_eq!(parse_generation_header(Some("1")), Ok(1));
        assert_eq!(parse_generation_header(Some("42")), Ok(42));
        assert_eq!(
            parse_generation_header(Some("9223372036854775807")),
            Ok(i64::MAX as u64)
        );
    }

    #[test]
    fn retire_legacy_claim_without_row_inserts_gen1_tombstone_and_recreate_allocates_gen2() {
        let mut db = Db::test_authority();
        ensure_schema(&mut db);
        let org = "org:legacy";
        let ns = "ns:legacy:prod";
        let slug = "share";
        let id = "sr:legacy:prod:share";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(id);

        // Pre-Phase-2 legacy sysroot has no row in `cloudfs_claims` and serves as gen 1.
        assert_eq!(max_generation_for_claim(&db, id), 0);
        assert_eq!(active_generation_for_authorized_sysroot(&db, id), Some(1));
        assert!(record_cred_claim(&mut db, "cred-hash-1", id, &do_name));
        assert!(!record_cred_claim(&mut db, "cred-hash-1", id, &do_name));
        assert_eq!(list_cred_claims(&db, "cred-hash-1").len(), 1);

        // Retiring the legacy sysroot MUST insert a `generation = 1, state = 'deleted'` tombstone
        // and clean up its credential tracking rows.
        let tomb = retire_claim(&mut db, id, 1_700_000_010).unwrap().unwrap();
        assert_eq!(tomb.id, id);
        assert_eq!(tomb.org_id, org);
        assert_eq!(tomb.namespace_id, ns);
        assert_eq!(tomb.slug, slug);
        assert_eq!(tomb.do_name, do_name);
        assert_eq!(tomb.generation, 1);
        assert_eq!(tomb.state, "deleted");
        assert_eq!(tomb.deleted_at, Some(1_700_000_010));
        assert_eq!(active_generation_for_authorized_sysroot(&db, id), None);
        assert_eq!(max_generation_for_claim(&db, id), 1);
        assert!(list_cred_claims(&db, "cred-hash-1").is_empty());

        // Idempotent second retire preserves the original tombstone.
        let tomb_again = retire_claim(&mut db, id, 1_700_000_099).unwrap().unwrap();
        assert_eq!(tomb_again.generation, 1);
        assert_eq!(tomb_again.deleted_at, Some(1_700_000_010));

        // Recreating `(namespace_id, slug)` allocates generation 2 (never reuses generation 1!).
        let recreated = allocate_or_recreate_claim(&mut db, org, ns, slug, &do_name, 1001).unwrap();
        assert_eq!(recreated.generation, 2);
        assert_eq!(recreated.state, "active");
        assert_eq!(active_generation_for_authorized_sysroot(&db, id), Some(2));
        assert!(check_claim_generation(Some(recreated.generation), 1).is_err());

        // Scope filter helper respects `cloud_fs`, `org_id`, `namespace_id`, and `sysroot_id`.
        let mut sc = abi::auth_v2::RemoteScope::full();
        assert!(scope_allows_sysroot_id(&sc, id));
        sc.sysroot_id = Some("sr:legacy:prod:other".into());
        assert!(!scope_allows_sysroot_id(&sc, id));
        sc.sysroot_id = None;
        sc.namespace_id = Some("ns:legacy:other".into());
        assert!(!scope_allows_sysroot_id(&sc, id));
        sc.namespace_id = None;
        sc.org_id = Some("org:other".into());
        assert!(!scope_allows_sysroot_id(&sc, id));
        sc.org_id = None;
        sc.cloud_fs = false;
        assert!(!scope_allows_sysroot_id(&sc, id));
        // Malformed sysroot ID fails closed in both header and scope validation.
        assert!(!scope_allows_sysroot_id(&abi::auth_v2::RemoteScope::full(), "not-a-claim"));
        assert_eq!(validate_explicit_sysroot(Some("not-a-claim")).unwrap_err().0, 400);
    }

    #[test]
    fn retire_claim_skips_spurious_tombstone_for_nonexistent_and_respects_generation() {
        let mut db = Db::test_authority();
        ensure_schema(&mut db);
        let ghost = "sr:acme:prod:ghost";
        // H3: Defensive call for a nonexistent claim MUST return Ok(None) with ZERO tombstone row!
        assert_eq!(retire_claim(&mut db, ghost, 1_700_000_001).unwrap(), None);
        assert_eq!(max_generation_for_claim(&db, ghost), 0);

        // Allocate gen 1, retire gen 1, recreate gen 2 with active cred tracking.
        let id = "sr:acme:prod:recreated";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(id);
        let c1 = allocate_or_recreate_claim(&mut db, "org:acme", "ns:acme:prod", "recreated", &do_name, 1001).unwrap();
        assert_eq!(c1.generation, 1);
        retire_claim_generation(&mut db, id, Some(1), 1_700_000_010).unwrap().unwrap();
        let c2 = allocate_or_recreate_claim(&mut db, "org:acme", "ns:acme:prod", "recreated", &do_name, 1001).unwrap();
        assert_eq!(c2.generation, 2);
        assert!(record_cred_claim_scoped(&mut db, "cred-gen2", id, &do_name, 2, "session.a"));

        // Late gen-1 retirement MUST NOT touch active gen-2 claim or wipe its credential tracking!
        assert_eq!(retire_claim_generation(&mut db, id, Some(1), 1_700_000_020).unwrap(), None);
        assert_eq!(lookup_active_claim(&db, id).unwrap().generation, 2);
        assert_eq!(list_cred_claims(&db, "cred-gen2").len(), 1);
        // Late legacy (None) retirement MUST NOT touch recreated gen-2 claim either!
        assert_eq!(retire_claim_generation(&mut db, id, None, 1_700_000_021).unwrap(), None);
        assert_eq!(lookup_active_claim(&db, id).unwrap().generation, 2);
        assert_eq!(list_cred_claims(&db, "cred-gen2").len(), 1);

        // Matching gen-2 retirement succeeds and cleans gen-2 tracking.
        let r2 = retire_claim_generation(&mut db, id, Some(2), 1_700_000_030).unwrap().unwrap();
        assert_eq!(r2.state, "deleted");
        assert_eq!(r2.generation, 2);
        assert!(list_cred_claims(&db, "cred-gen2").is_empty());

        // Proved legacy rowless delete inserts gen-1 tombstone so recreation gets gen 2.
        let legacy = "sr:acme:prod:oldshare";
        let legacy_do = os_cloud_iam::tenancy::cloudfs_do_name(legacy);
        let lt = retire_claim_generation(&mut db, legacy, None, 1_700_000_040).unwrap().unwrap();
        assert_eq!(lt.generation, 1);
        assert_eq!(lt.state, "deleted");
        let lr = allocate_or_recreate_claim(&mut db, "org:acme", "ns:acme:prod", "oldshare", &legacy_do, 1001).unwrap();
        assert_eq!(lr.generation, 2);
    }

    #[test]
    fn h6_fanout_monotonic_event_seq_and_per_do_drain_lease() {
        let mut db = Db::test_authority();
        ensure_schema(&mut db);
        let sr_a = "sr:acme:prod:alpha";
        let do_a = os_cloud_iam::tenancy::cloudfs_do_name(sr_a);
        let sr_b = "sr:acme:prod:beta";
        let do_b = os_cloud_iam::tenancy::cloudfs_do_name(sr_b);

        enqueue_fanout_inherit(&mut db, sr_a, &do_a, 1, "session.a", "p", "c1", false, 100);
        enqueue_fanout_revoke(&mut db, sr_a, &do_a, 1, "session.a", "c1", 101);
        enqueue_fanout_revoke(&mut db, sr_b, &do_b, 1, "session.b", "x", 102);

        // Drain 1 claims both events for `do_a` (strict seq 1, 2) and `do_b` (seq 1).
        let d1 = claim_pending_fanout(&mut db, Some(sr_a), 16, "drain-1", 105, 30);
        assert_eq!(d1.len(), 2);
        assert_eq!((d1[0].event_seq, d1[1].event_seq), (1, 2));

        // Enqueue a third event for `do_a` while drain-1 holds the lease -> seq 3, MUST NOT be
        // claimed by concurrent drain-2 so ordering past seq 1/2 is impossible.
        enqueue_fanout_revoke(&mut db, sr_a, &do_a, 1, "session.a", "p", 106);
        let d2_a = claim_pending_fanout(&mut db, Some(sr_a), 16, "drain-2", 110, 30);
        assert!(d2_a.is_empty(), "concurrent drain must not bypass active DO lease");

        // Unrelated `do_b` remains claimable by drain-2 immediately.
        let d2_b = claim_pending_fanout(&mut db, None, 16, "drain-2", 110, 30);
        assert_eq!(d2_b.len(), 1);
        assert_eq!(d2_b[0].do_name, do_b);
        assert_eq!(d2_b[0].event_seq, 1);

        // Complete drain-1's rows and enqueue after empty queue -> monotonic seq never resets.
        complete_pending_fanout(&mut db, d1[0].id);
        complete_pending_fanout(&mut db, d1[1].id);
        let d3 = claim_pending_fanout(&mut db, Some(sr_a), 16, "drain-3", 112, 30);
        assert_eq!(d3.len(), 1);
        assert_eq!(d3[0].event_seq, 3);
        complete_pending_fanout(&mut db, d3[0].id);
        enqueue_fanout_revoke(&mut db, sr_a, &do_a, 1, "session.a", "z", 120);
        let d4 = list_pending_fanout(&db, Some(sr_a), 16);
        assert_eq!(d4.len(), 1);
        assert_eq!(d4[0].event_seq, 4);

        // Expired lease lets another drain take over cleanly.
        let _ = claim_pending_fanout(&mut db, Some(sr_a), 16, "stalled", 120, 10);
        assert!(claim_pending_fanout(&mut db, Some(sr_a), 16, "rescue", 129, 10).is_empty());
        let rescued = claim_pending_fanout(&mut db, Some(sr_a), 16, "rescue", 130, 10);
        assert_eq!(rescued.len(), 1);
        release_fanout_lease(&mut db, "rescue", Some(&do_a));
        assert_eq!(claim_pending_fanout(&mut db, Some(sr_a), 16, "next", 131, 10).len(), 1);
    }

    #[test]
    fn r5_m1_migration_seeds_fanout_seq_from_backfilled_rows() {
        let mut db = Db::test_authority();
        ensure_schema(&mut db);
        let sr = "sr:acme:prod:migrated";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(sr);

        // Simulate a pre-migration pending row (`id = 7, event_seq = 0`) with empty seq table.
        db.run(
            "INSERT INTO cloudfs_cred_fanout_pending(\
                id, sysroot_id, do_name, claim_generation, op, ns, old_hash, new_hash, revoke_old, created_at, event_seq\
             ) VALUES(7, ?, ?, 1, 'revoke', 'session.a', 'old-h', '', 1, 100, 0)",
            vec![text(sr), text(&do_name)],
        );
        db.run(
            "DELETE FROM cloudfs_cred_fanout_seq WHERE do_name = ?",
            vec![text(&do_name)],
        );

        ensure_schema(&mut db);
        let rows = list_pending_fanout(&db, Some(sr), 16);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_seq, 7);

        // Drain the backfilled row so `pending` is empty, then enqueue a fresh row -> seq must be 8.
        complete_pending_fanout(&mut db, 7);
        enqueue_fanout_revoke(&mut db, sr, &do_name, 1, "session.a", "new-h", 101);
        let next = list_pending_fanout(&db, Some(sr), 16);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].event_seq, 8);
    }
}
