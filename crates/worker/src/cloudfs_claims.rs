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
        PRIMARY KEY(credential, do_name)\
    )",
    "CREATE INDEX IF NOT EXISTS cloudfs_cred_claims_sysroot ON cloudfs_cred_claims(sysroot_id)",
];

/// Idempotently create `cloudfs_claims` tables (matches `db::create(sql)` style).
pub(crate) fn schema(sql: &SqlStorage) -> worker::Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    Ok(())
}

/// Idempotently create `cloudfs_claims` tables inside an active `Db` transaction or unit test.
#[allow(dead_code)] // Called by `allocate_or_recreate_claim`/`retire_claim` & integration hooks.
pub(crate) fn ensure_schema(db: &mut Db) {
    for &stmt in SCHEMA {
        db.run(stmt, vec![]);
    }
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
/// `true` strictly when a new tracking row was inserted (keeping repeat calls read-only).
pub(crate) fn record_cred_claim(
    db: &mut Db,
    credential_hash: &str,
    sysroot_id: &str,
    do_name: &str,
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
            "SELECT 1 FROM cloudfs_cred_claims WHERE credential = ? AND do_name = ? LIMIT 1",
            vec![text(credential_hash), text(do_name)],
        )
        .is_empty()
    {
        return false;
    }
    db.run(
        "INSERT OR IGNORE INTO cloudfs_cred_claims(credential, sysroot_id, do_name) VALUES(?, ?, ?)",
        vec![text(credential_hash), text(sysroot_id), text(do_name)],
    );
    true
}

/// Secondary `cloudfs` DO target tracked for a service credential hash.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub(crate) struct CredClaimTarget {
    pub sysroot_id: String,
    pub do_name: String,
}

/// Return all secondary `cloudfs` DOs previously authorized for `credential_hash`.
pub(crate) fn list_cred_claims(db: &Db, credential_hash: &str) -> Vec<CredClaimTarget> {
    if credential_hash.is_empty() || !has_cred_claims_table(db) {
        return Vec::new();
    }
    db.rows::<CredClaimTarget>(
        "SELECT sysroot_id, do_name FROM cloudfs_cred_claims WHERE credential = ? ORDER BY do_name",
        vec![text(credential_hash)],
    )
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
    if let Ok((org_id, ns_id, _, _)) = parse_claim_id(sysroot_id) {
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
    }
    true
}

fn parse_claim_id(id: &str) -> std::result::Result<(String, String, String, String), Errno> {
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
/// subsequent recreation increments monotonically (`1 -> 2 -> 3`). For legacy pre-Phase-2 named
/// `cloudfs` sysroots that have no `cloudfs_claims` row yet (implicitly served at `generation = 1`),
/// inserts a retired tombstone row (`generation = 1`, `state = 'deleted'`) so recreating
/// `(namespace_id, slug)` allocates `generation = 2` and never reuses `1`. Idempotent on
/// already-retired claims.
///
/// Integration seam hooked into `tenancy.rs` sysroot deletion by `p2-integrator`.
#[allow(dead_code)]
pub(crate) fn retire_claim(
    db: &mut Db,
    id: &str,
    now: u64,
) -> std::result::Result<Option<CloudfsClaim>, Errno> {
    if id == abi::sysroot::DEFAULT_SYSROOT_ID {
        return Err(Errno::EACCES);
    }
    ensure_schema(db);
    db.run(
        "DELETE FROM cloudfs_cred_claims WHERE sysroot_id = ?",
        vec![text(id)],
    );
    let Some(existing) = db
        .rows::<CloudfsClaim>(
            "SELECT id, org_id, namespace_id, slug, do_name, CAST(generation AS TEXT) AS generation, \
                    state, created_by, CAST(created_at AS TEXT) AS created_at, deleted_at \
             FROM cloudfs_claims WHERE id = ?",
            vec![text(id)],
        )
        .pop()
    else {
        let (org_id, namespace_id, slug, do_name) = parse_claim_id(id)?;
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
    if existing.state == "deleted" {
        return Ok(Some(existing));
    }
    db.run(
        "UPDATE cloudfs_claims SET state = 'deleted', deleted_at = ? WHERE id = ?",
        vec![int(now), text(id)],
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

/// Validate explicit `X-OS-Sysroot` header: reject missing/empty (`400`) and retired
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

/// Primary `AUTHORITY("filesystem")` handler for `POST /internal/cloud/authorize-sysroot`.
/// Enforces explicit non-default sysroot ID, central IAM authorization (checked before exposing
/// any generation information), and exact `expected_generation` parity (HTTP `409` on mismatch).
pub(crate) async fn handle_internal_authorize_sysroot(
    req: &mut Request,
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
    let outcome = crate::db::transact(state, move |db| {
        let auth = match crate::tenancy::authorize_sysroot(
            db,
            &asked.sysroot_id,
            asked.credential.as_deref(),
            instance_id.as_deref(),
            key.as_deref(),
            guest.as_deref(),
        ) {
            Ok(a) => a,
            Err(e) => return (Err(AuthOutcomeErr::Errno(e)), false),
        };
        let expected = active_generation_for_authorized_sysroot(db, &auth.sysroot_id);
        match check_claim_generation(expected, received_gen) {
            Ok(gen_val) => {
                let recorded = auth.credential.as_ref().is_some_and(|cred| {
                    record_cred_claim(db, &cred.token, &auth.sysroot_id, &auth.do_name)
                });
                (Ok((auth, gen_val)), recorded)
            }
            Err(body) => (Err(AuthOutcomeErr::Stale(body)), false),
        }
    })?;
    match outcome {
        Ok((auth, gen_val)) => {
            let mut resp = Response::from_json(&auth)?;
            resp.headers_mut()
                .set(HDR_INTERNAL_CLAIM_GEN, &gen_val.to_string())?;
            Ok(resp)
        }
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
    }
}
