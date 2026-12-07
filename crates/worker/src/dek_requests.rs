//! Explicit ZK Volume DEK Access Requests (`volume_dek_requests`, Phase 2 `#133`).
//!
//! Because org membership exchanges ZERO encrypted volume DEKs, org members who have IAM access
//! to an `os-cowfs` volume explicitly apply for a wrapped DEK via:
//! - `POST /api/volumes/:vol/dek-requests`
//! - `GET  /api/volumes/:vol/dek-requests`
//! - `POST /api/volumes/:vol/dek-requests/:id/approve`
//! - `POST /api/volumes/:vol/dek-requests/:id/deny`
//!
//! Also provides browser-cookie backing for `GET /api/volumes/members-keys?volume=<vol>` so
//! unprivileged Settings UI (`AccountPortalAction::CloudApi`) sees the exact same approved-only
//! key directory as `X-Process-Token` ServiceAuth callers.

use crate::{
    auth,
    db::{Db, int, text},
    pack_gateway::filter_approved_member_keys,
    storage_do::{
        ActiveWrapHoldersReply, CallerPqcKey, fetch_active_wrap_holders,
        fetch_approved_wrap_receipt, send_install_approved_wrap,
    },
    tenancy::{self, ApiCaller, TenantService},
};
use cowtree::VolumeId;
use os_core::permissions::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{Env, Method, Request, Response, SqlStorage, State};

/// Additive SQLite DDL for `volume_dek_requests` in the primary `OsAuthority` (`"filesystem"`) DO.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS volume_dek_requests(\
        id TEXT PRIMARY KEY, \
        tenant TEXT NOT NULL, \
        volume_id TEXT NOT NULL, \
        requester_uid INTEGER NOT NULL, \
        requester_kem_kid_hex TEXT NOT NULL, \
        requested_role TEXT NOT NULL DEFAULT 'reader', \
        status TEXT NOT NULL DEFAULT 'pending', \
        created_at INTEGER NOT NULL, \
        decided_by INTEGER, \
        decided_at INTEGER, \
        attempt_seq INTEGER NOT NULL DEFAULT 0\
    )",
    "CREATE INDEX IF NOT EXISTS volume_dek_requests_vol_status \
        ON volume_dek_requests(tenant, volume_id, status)",
    "CREATE INDEX IF NOT EXISTS volume_dek_requests_requester_status \
        ON volume_dek_requests(requester_uid, status)",
    "CREATE UNIQUE INDEX IF NOT EXISTS volume_dek_requests_pending_uniq \
        ON volume_dek_requests(tenant, volume_id, requester_uid) \
        WHERE status = 'pending'",
    "CREATE UNIQUE INDEX IF NOT EXISTS volume_dek_requests_active_uniq \
        ON volume_dek_requests(tenant, volume_id, requester_uid) \
        WHERE status IN ('pending', 'approving')",
];

/// Grace window before an in-flight `approving` reservation whose DO isolate crashed without
/// recording an ambiguous result (`decided_at = 0`) becomes eligible for retry-safe recovery.
const APPROVING_STALE_SECS: u64 = 30;

/// Strict body caps enforced AFTER authentication and BEFORE deserializing untrusted JSON.
const MAX_DEK_APPROVE_BODY_BYTES: usize = 64 * 1024;
const MAX_DEK_META_BODY_BYTES: usize = 8 * 1024;

/// Idempotently create `volume_dek_requests` tables (matches `db::create(sql)` style).
pub(crate) fn schema(sql: &SqlStorage) -> worker::Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    #[derive(Deserialize)]
    struct Col {
        name: String,
    }
    let cols: Vec<Col> = sql
        .exec("PRAGMA table_info(volume_dek_requests)", None)?
        .to_array()
        .unwrap_or_default();
    if !cols.iter().any(|c| c.name == "attempt_seq") {
        let _ = sql.exec(
            "ALTER TABLE volume_dek_requests ADD COLUMN attempt_seq INTEGER NOT NULL DEFAULT 0",
            None,
        );
    }
    Ok(())
}

/// Idempotently create `volume_dek_requests` tables inside an active `Db` transaction or unit test.
pub(crate) fn ensure_schema(db: &mut Db) {
    for &stmt in SCHEMA {
        db.run(stmt, vec![]);
    }
    #[derive(Deserialize)]
    struct Col {
        name: String,
    }
    let cols = db.rows::<Col>("PRAGMA table_info(volume_dek_requests)", vec![]);
    if !cols.iter().any(|c| c.name == "attempt_seq") {
        db.run(
            "ALTER TABLE volume_dek_requests ADD COLUMN attempt_seq INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
}

fn has_requests_table(db: &Db) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='volume_dek_requests' LIMIT 1",
        vec![],
    )
    .is_empty()
}

#[derive(Clone, Debug, Deserialize)]
struct DekRequestRow {
    id: String,
    tenant: String,
    volume_id: String,
    requester_uid: u32,
    requester_kem_kid_hex: String,
    requested_role: String,
    status: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    created_at: u64,
    #[serde(default)]
    decided_by: Option<u32>,
    #[serde(default)]
    decided_at: Option<u64>,
}

/// Public API view of a `volume_dek_requests` record with hydrated `username` and
/// `requester_kem_pk_b64` (strictly matching `requester_kem_kid_hex`; `None` + `key_stale: true`
/// if the requester rotated or lost their active `ML-KEM-1024` key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DekRequestView {
    pub id: String,
    pub tenant: String,
    pub volume_id: String,
    pub requester_uid: u32,
    pub username: String,
    pub requester_kem_kid_hex: String,
    pub requester_kem_pk_b64: Option<String>,
    pub key_stale: bool,
    pub requested_role: String,
    pub status: String,
    pub created_at: u64,
    pub decided_by: Option<u32>,
    pub decided_at: Option<u64>,
}

fn hydrate_row(db: &Db, row: DekRequestRow) -> DekRequestView {
    let username = db.username(row.requester_uid);
    let active_pk = tenancy::user_active_pqc_key(db, row.requester_uid)
        .filter(|k| k.kem_kid_hex == row.requester_kem_kid_hex)
        .map(|k| k.ml_kem_1024_pk_b64);
    let key_stale = active_pk.is_none();
    let in_flight = row.status == "approving";
    DekRequestView {
        id: row.id,
        tenant: row.tenant,
        volume_id: row.volume_id,
        requester_uid: row.requester_uid,
        username,
        requester_kem_kid_hex: row.requester_kem_kid_hex,
        requester_kem_pk_b64: active_pk,
        key_stale,
        requested_role: row.requested_role,
        status: row.status,
        created_at: row.created_at,
        decided_by: if in_flight { None } else { row.decided_by },
        decided_at: if in_flight { None } else { row.decided_at },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ParsedRoute<'a> {
    Collection { vol: &'a str },
    Approve { vol: &'a str, id: &'a str },
    Deny { vol: &'a str, id: &'a str },
}

fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn parse_suffix(suffix: &str) -> Option<ParsedRoute<'_>> {
    let parts: Vec<&str> = suffix.split('/').collect();
    match parts.as_slice() {
        [vol, "dek-requests"] if !vol.is_empty() => Some(ParsedRoute::Collection { vol }),
        [vol, "dek-requests", id, "approve"] if !vol.is_empty() && !id.is_empty() => {
            Some(ParsedRoute::Approve { vol, id })
        }
        [vol, "dek-requests", id, "deny"] if !vol.is_empty() && !id.is_empty() => {
            Some(ParsedRoute::Deny { vol, id })
        }
        _ => None,
    }
}

/// True if `path` matches `/api/volumes/:vol/dek-requests` or
/// `/api/volumes/:vol/dek-requests/:id/{approve,deny}`.
pub(crate) fn matches_public_path(path: &str) -> bool {
    path.strip_prefix("/api/volumes/")
        .and_then(parse_suffix)
        .is_some()
}

fn valid_requested_role(role: &str) -> bool {
    matches!(role, "reader" | "writer" | "admin")
}

fn json_err(status: u16, error: &str, message: &str) -> worker::Result<Response> {
    Ok(Response::from_json(&json!({
        "error": error,
        "message": message,
    }))?
    .with_status(status))
}

#[derive(Clone, Debug)]
struct ResolvedVolumeCaller {
    uid: u32,
    is_sa: bool,
    tenant: String,
    can_write: bool,
    can_admin: bool,
    primary_kem_kid_hex: Option<String>,
    caller_keys: Vec<CallerPqcKey>,
    has_pending_revocations: bool,
}

fn merge_requested_tenant(
    body_tenant: Option<&str>,
    query_tenant: Option<&str>,
    header_tenant: Option<&str>,
) -> std::result::Result<Option<String>, (u16, &'static str, &'static str)> {
    let mut chosen: Option<&str> = None;
    for candidate in [body_tenant, query_tenant, header_tenant] {
        let Some(v) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(prev) = chosen
            && prev != v
        {
            return Err((
                400,
                "conflicting_tenant",
                "Conflicting tenant specified across body, query, and header",
            ));
        }
        chosen = Some(v);
    }
    Ok(chosen.map(str::to_owned))
}

fn authorize_volume_caller_db(
    db: &Db,
    caller: &ApiCaller,
    volume_id: &str,
    asked_tenant: Option<&str>,
) -> std::result::Result<ResolvedVolumeCaller, (u16, &'static str, &'static str)> {
    if !abi::auth_v2::valid_id(volume_id) {
        return Err((400, "invalid_volume_id", "Invalid volume ID"));
    }
    if let Some(t) = asked_tenant
        && !abi::cluster_state::valid_tenant_name(t)
    {
        return Err((400, "invalid_tenant", "Invalid tenant name"));
    }
    let (tenant, can_write, can_admin, primary_kem_kid_hex, caller_keys) =
        if let Some(cred) = caller.cred.as_ref() {
            let Some(mut scope) = cred.scope() else {
                return Err((403, "forbidden", "Service credential missing scope"));
            };
            if !scope.volumes {
                return Err((403, "forbidden", "Service credential lacks volumes scope"));
            }
            let sa_p = cred.sa_principal();
            let Some(tg) = tenancy::authorize_tenant(
                db,
                cred.uid,
                cred.is_node(),
                sa_p.as_deref(),
                &mut scope,
                cred.ns.strip_prefix("session."),
                asked_tenant,
                false,
                TenantService::Volume {
                    volume_id: Some(volume_id),
                },
            ) else {
                return Err((403, "forbidden", "Not authorized for this tenant or volume"));
            };
            if (!tg.volume_read && !tg.volume_write) || !scope.allows_volume(volume_id, false) {
                return Err((403, "forbidden", "Not authorized for this volume"));
            }
            let personal_owner = tg.tenant == format!("u{}", cred.uid) && sa_p.is_none();
            let effective_write =
                !tg.force_ro && tg.volume_write && scope.allows_volume(volume_id, true);
            let is_admin = effective_write && (tg.admin || personal_owner);
            let (kem_kid, _, _, keys) = tenancy::resolve_caller_pqc_keys(db, cred);
            (tg.tenant, effective_write, is_admin, kem_kid, keys)
        } else {
            let tenant = asked_tenant
                .map(str::to_owned)
                .unwrap_or_else(|| format!("u{}", caller.uid));
            let (can_write, is_admin) = if let Some(slug) = tenant.strip_prefix("org-") {
                let Some(org) = tenancy::get_org_by_slug(db, slug) else {
                    return Err((403, "forbidden", "Not authorized for this organization"));
                };
                if !caller.allows_org(db, &org.id) {
                    return Err((403, "forbidden", "Organization access policy denied"));
                }
                let sr = tenancy::get_sysroot_by_volume(db, &org.id, volume_id)
                    .map_err(|_| (400, "invalid_volume_id", "Invalid volume ID"))?;
                if sr.is_none() && volume_id.starts_with("sr_") {
                    return Err((403, "forbidden", "Unknown catalog sysroot volume"));
                }
                if !tenancy::principal_has_volume_access(
                    db,
                    &org.id,
                    slug,
                    sr.as_ref(),
                    caller.uid,
                    None,
                ) {
                    return Err((403, "forbidden", "Not authorized for this volume"));
                }
                let can_write = tenancy::principal_can_write_volume(
                    db,
                    &org.id,
                    slug,
                    sr.as_ref(),
                    caller.uid,
                    None,
                );
                let (res_id, res_kind, backing) = match sr.as_ref() {
                    Some(s) => (s.id.as_str(), Some("sysroot"), Some(s.backing.as_str())),
                    None => (org.id.as_str(), Some("org"), None),
                };
                let is_admin = can_write
                    && crate::iam::check_tenant_permission(
                        db,
                        &org.id,
                        slug,
                        res_id,
                        res_kind,
                        backing,
                        caller.uid,
                        None,
                        "volume.admin",
                    )
                    .allowed;
                (can_write, is_admin)
            } else if tenant == format!("u{}", caller.uid) {
                // Strict personal ownership — NO `uid == 0` cross-user bypass.
                (true, true)
            } else {
                return Err((403, "forbidden", "Not authorized for another user's tenant"));
            };
            let (kem_kid, keys) = match tenancy::user_active_pqc_key(db, caller.uid) {
                Some(k) => (
                    Some(k.kem_kid_hex.clone()),
                    vec![CallerPqcKey {
                        kem_kid_hex: k.kem_kid_hex,
                        dsa_kid_hex: k.dsa_kid_hex,
                        ml_dsa_87_pk_b64: k.ml_dsa_87_pk_b64,
                    }],
                ),
                None => (None, Vec::new()),
            };
            (tenant, can_write, is_admin, kem_kid, keys)
        };
    let has_pending_revocations =
        !tenancy::list_pending_volume_revocations(db, &tenant, Some(volume_id)).is_empty();
    Ok(ResolvedVolumeCaller {
        uid: caller.uid,
        is_sa: caller.sa_principal.is_some(),
        tenant,
        can_write,
        can_admin,
        primary_kem_kid_hex,
        caller_keys,
        has_pending_revocations,
    })
}

fn requester_still_has_volume_access(db: &Db, tenant: &str, volume_id: &str, uid: u32) -> bool {
    let Some((_, user)) = db.user_by_id(uid) else {
        return false;
    };
    if user.locked || os_core::permissions::is_guest_id(uid) {
        return false;
    }
    if let Some(slug) = tenant.strip_prefix("org-") {
        let Some(org) = tenancy::get_org_by_slug(db, slug) else {
            return false;
        };
        let Ok(sr) = tenancy::get_sysroot_by_volume(db, &org.id, volume_id) else {
            return false;
        };
        if sr.is_none() && volume_id.starts_with("sr_") {
            return false;
        }
        tenancy::principal_has_volume_access(db, &org.id, slug, sr.as_ref(), uid, None)
    } else {
        tenant == format!("u{uid}")
    }
}

fn caller_holds_active_wrap(
    caller: &ResolvedVolumeCaller,
    holders: &ActiveWrapHoldersReply,
) -> bool {
    caller
        .primary_kem_kid_hex
        .as_deref()
        .is_some_and(|k| holders.active_kids.iter().any(|a| a == k))
        || caller
            .caller_keys
            .iter()
            .any(|ck| holders.active_kids.iter().any(|a| a == &ck.kem_kid_hex))
}

fn caller_kem_kids(caller: &ResolvedVolumeCaller) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref k) = caller.primary_kem_kid_hex {
        out.push(k.clone());
    }
    for ck in &caller.caller_keys {
        if !out.contains(&ck.kem_kid_hex) {
            out.push(ck.kem_kid_hex.clone());
        }
    }
    out
}

/// Core synchronous DB helper: insert a new pending `volume_dek_requests` entry after checking
/// active wrap / revoked key / duplicate pending request invariants.
#[allow(clippy::too_many_arguments)]
fn create_request_db(
    db: &mut Db,
    tenant: &str,
    volume_id: &str,
    requester_uid: u32,
    requester_kem_kid_hex: &str,
    requested_role: &str,
    holders: &ActiveWrapHoldersReply,
    now: u64,
) -> std::result::Result<DekRequestView, (u16, &'static str, &'static str)> {
    ensure_schema(db);
    if !valid_requested_role(requested_role) {
        return Err((
            400,
            "invalid_requested_role",
            "requested_role must be reader, writer, or admin",
        ));
    }
    if !holders.volume_exists {
        return Err((404, "volume_not_found", "Volume does not exist"));
    }
    if !holders.is_encrypted {
        return Err((
            400,
            "volume_not_encrypted",
            "DEK requests apply only to encrypted volumes",
        ));
    }
    if holders
        .active_kids
        .iter()
        .any(|k| k == requester_kem_kid_hex)
    {
        return Err((
            409,
            "already_has_active_wrap",
            "Caller already holds an active DEK wrap for this volume",
        ));
    }
    if holders
        .revoked_kids
        .iter()
        .any(|k| k == requester_kem_kid_hex)
    {
        return Err((
            403,
            "key_revoked_rotate_identity",
            "Caller's ML-KEM-1024 key was revoked on this volume; rotate identity key first",
        ));
    }
    #[derive(Deserialize)]
    struct ExistingActive {
        id: String,
        status: String,
        requester_kem_kid_hex: String,
    }
    let existing = db.rows::<ExistingActive>(
        "SELECT id, status, requester_kem_kid_hex FROM volume_dek_requests \
         WHERE tenant = ? AND volume_id = ? AND requester_uid = ? \
           AND status IN ('pending', 'approving')",
        vec![text(tenant), text(volume_id), int(requester_uid)],
    );
    for prev in existing {
        if prev.status == "approving" {
            return Err((
                409,
                "approval_in_progress",
                "A DEK request approval is already in progress for this volume",
            ));
        }
        if prev.requester_kem_kid_hex == requester_kem_kid_hex {
            return Err((
                409,
                "pending_request_exists",
                "A pending DEK request already exists for this volume",
            ));
        }
        // Requester rotated their ML-KEM-1024 identity key (`key_stale`): supersede the stale
        // pending request atomically inside this transaction so re-submission succeeds cleanly.
        db.run(
            "UPDATE volume_dek_requests SET status = 'denied', decided_by = ?, decided_at = ? \
             WHERE id = ? AND status = 'pending'",
            vec![int(requester_uid), int(now), text(&prev.id)],
        );
    }
    let id = auth::random_token();
    db.run(
        "INSERT INTO volume_dek_requests(\
            id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
            status, created_at, decided_by, decided_at\
         ) VALUES(?, ?, ?, ?, ?, ?, 'pending', ?, NULL, NULL)",
        vec![
            text(&id),
            text(tenant),
            text(volume_id),
            int(requester_uid),
            text(requester_kem_kid_hex),
            text(requested_role),
            int(now),
        ],
    );
    let row = db
        .rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests WHERE id = ?",
            vec![text(&id)],
        )
        .pop()
        .ok_or((500, "internal_error", "Failed to create DEK request"))?;
    Ok(hydrate_row(db, row))
}

/// Core synchronous DB helper: list `volume_dek_requests` rows for `(tenant, volume_id)` scoped
/// to all rows for active keyholders / volume admins, or strictly `requester_uid == caller_uid`
/// otherwise.
fn list_requests_db(
    db: &Db,
    tenant: &str,
    volume_id: &str,
    caller_uid: u32,
    can_view_all: bool,
    status_filter: Option<&str>,
) -> std::result::Result<Vec<DekRequestView>, (u16, &'static str, &'static str)> {
    let filter = match status_filter.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") => None,
        Some(s @ ("pending" | "approving" | "approved" | "denied")) => Some(s),
        Some(_) => {
            return Err((
                400,
                "invalid_status_filter",
                "status must be pending, approving, approved, denied, or all",
            ));
        }
    };
    if !has_requests_table(db) {
        return Ok(Vec::new());
    }
    let rows = match (can_view_all, filter) {
        (true, None) => db.rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests \
             WHERE tenant = ? AND volume_id = ? \
             ORDER BY created_at DESC, id ASC",
            vec![text(tenant), text(volume_id)],
        ),
        (true, Some(st)) => db.rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests \
             WHERE tenant = ? AND volume_id = ? AND status = ? \
             ORDER BY created_at DESC, id ASC",
            vec![text(tenant), text(volume_id), text(st)],
        ),
        (false, None) => db.rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests \
             WHERE tenant = ? AND volume_id = ? AND requester_uid = ? \
             ORDER BY created_at DESC, id ASC",
            vec![text(tenant), text(volume_id), int(caller_uid)],
        ),
        (false, Some(st)) => db.rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests \
             WHERE tenant = ? AND volume_id = ? AND requester_uid = ? AND status = ? \
             ORDER BY created_at DESC, id ASC",
            vec![text(tenant), text(volume_id), int(caller_uid), text(st)],
        ),
    };
    Ok(rows.into_iter().map(|r| hydrate_row(db, r)).collect())
}

/// Durable reservation acquired before awaiting `StorageVolume` DO `send_install_approved_wrap`
/// so a concurrent `deny` immediately fails with `409` and never leaves an active wrap behind.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ApproveReservation {
    request_id: String,
    requester_kem_kid_hex: String,
    approver_uid: u32,
    reserved_at: u64,
    attempt_seq: u64,
    was_recovery: bool,
}

fn validate_approve_row_and_wrap(
    db: &Db,
    tenant: &str,
    volume_id: &str,
    row: &DekRequestRow,
    caller_keys: &[CallerPqcKey],
    wrap: &pqc_auth::DekWrapV2,
) -> std::result::Result<(), (u16, &'static str, &'static str)> {
    if !requester_still_has_volume_access(db, tenant, volume_id, row.requester_uid) {
        return Err((
            403,
            "requester_lacks_iam",
            "Requester no longer has IAM access to this volume",
        ));
    }
    let Some(req_key) = tenancy::user_active_pqc_key(db, row.requester_uid) else {
        return Err((
            409,
            "requester_key_stale",
            "Requester no longer has an active ML-KEM-1024 key",
        ));
    };
    if req_key.kem_kid_hex != row.requester_kem_kid_hex {
        return Err((
            409,
            "requester_key_stale",
            "Requester rotated their ML-KEM-1024 key; submit a new request",
        ));
    }
    if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION || wrap.key_epoch < 1 {
        return Err((
            400,
            "invalid_wrap",
            "Invalid DekWrapV2 version or key_epoch",
        ));
    }
    if wrap.recipient_kid_hex != row.requester_kem_kid_hex {
        return Err((
            400,
            "recipient_kid_mismatch",
            "wrap.recipient_kid_hex does not match request.requester_kem_kid_hex",
        ));
    }
    let Some(granter_key) = caller_keys
        .iter()
        .find(|k| k.dsa_kid_hex == wrap.granter_kid_hex)
    else {
        return Err((
            403,
            "granter_key_mismatch",
            "wrap.granter_kid_hex does not match caller's active ML-DSA-87 key",
        ));
    };
    let Ok(caller_vk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &granter_key.ml_dsa_87_pk_b64,
        "ml_dsa_87_pk_b64",
    ) else {
        return Err((403, "invalid_granter_key", "Caller ML-DSA-87 key is invalid"));
    };
    if pqc_auth::volume_key_id_hex(&caller_vk) != wrap.granter_kid_hex {
        return Err((
            403,
            "granter_key_mismatch",
            "Caller ML-DSA-87 key ID mismatch",
        ));
    }
    pqc_auth::verify_volume_dek_wrap_v2_signature(wrap, &caller_vk).map_err(|_| {
        (
            403,
            "invalid_wrap_signature",
            "DekWrapV2 ML-DSA-87 signature verification failed",
        )
    })
}

/// Core synchronous DB pre-check for approving a pending DEK request: verifies request existence,
/// pending status, live requester IAM + active matching `ML-KEM-1024` key, `DekWrapV2` recipient
/// match, and caller `ML-DSA-87` wrap signature BEFORE calling `StorageVolume` DO.
#[cfg(test)]
fn precheck_approve_db(
    db: &Db,
    tenant: &str,
    volume_id: &str,
    request_id: &str,
    caller_can_admin: bool,
    caller_keys: &[CallerPqcKey],
    wrap: &pqc_auth::DekWrapV2,
) -> std::result::Result<DekRequestRow, (u16, &'static str, &'static str)> {
    if !caller_can_admin {
        return Err((
            403,
            "forbidden",
            "Approving DEK requests requires volume admin permission",
        ));
    }
    if caller_keys.is_empty() {
        return Err((
            403,
            "caller_keyless",
            "Approver must hold active ML-KEM-1024 and ML-DSA-87 keys",
        ));
    }
    if !has_requests_table(db) {
        return Err((404, "request_not_found", "DEK request not found"));
    }
    let Some(row) = db
        .rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests WHERE id = ? AND tenant = ? AND volume_id = ?",
            vec![text(request_id), text(tenant), text(volume_id)],
        )
        .pop()
    else {
        return Err((404, "request_not_found", "DEK request not found"));
    };
    if row.status != "pending" {
        return Err((
            409,
            "request_not_pending",
            "DEK request has already been decided",
        ));
    }
    validate_approve_row_and_wrap(db, tenant, volume_id, &row, caller_keys, wrap)?;
    Ok(row)
}

/// Atomically validate and transition a `pending` DEK request to `approving` (or reclaim a prior
/// ambiguous/stale `approving` row for retry-safe recovery) BEFORE delivering the wrap to
/// `StorageVolume` DO. Concurrent `deny` calls observe `status = 'approving'` and receive `409`.
#[allow(clippy::too_many_arguments)]
fn reserve_approve_db(
    db: &mut Db,
    tenant: &str,
    volume_id: &str,
    request_id: &str,
    caller_uid: u32,
    caller_can_admin: bool,
    caller_keys: &[CallerPqcKey],
    wrap: &pqc_auth::DekWrapV2,
    now: u64,
) -> std::result::Result<ApproveReservation, (u16, &'static str, &'static str)> {
    if !caller_can_admin {
        return Err((
            403,
            "forbidden",
            "Approving DEK requests requires volume admin permission",
        ));
    }
    if caller_keys.is_empty() {
        return Err((
            403,
            "caller_keyless",
            "Approver must hold active ML-KEM-1024 and ML-DSA-87 keys",
        ));
    }
    if !has_requests_table(db) {
        return Err((404, "request_not_found", "DEK request not found"));
    }
    let Some(row) = db
        .rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests WHERE id = ? AND tenant = ? AND volume_id = ?",
            vec![text(request_id), text(tenant), text(volume_id)],
        )
        .pop()
    else {
        return Err((404, "request_not_found", "DEK request not found"));
    };
    let reserved_at = now.max(1);
    let was_recovery = match row.status.as_str() {
        "pending" => false,
        "approving" => {
            let prev_at = row.decided_at.unwrap_or(0);
            if prev_at == 0 || reserved_at >= prev_at.saturating_add(APPROVING_STALE_SECS) {
                true
            } else {
                return Err((
                    409,
                    "approval_in_progress",
                    "DEK request approval is already in progress",
                ));
            }
        }
        _ => {
            return Err((
                409,
                "request_not_pending",
                "DEK request has already been decided",
            ));
        }
    };
    validate_approve_row_and_wrap(db, tenant, volume_id, &row, caller_keys, wrap)?;
    ensure_schema(db);
    #[derive(Deserialize)]
    struct Claimed {
        #[serde(deserialize_with = "crate::db::exact_u64")]
        attempt_seq: u64,
    }
    let claimed = if !was_recovery {
        db.rows::<Claimed>(
            "UPDATE volume_dek_requests \
             SET status = 'approving', decided_by = ?, decided_at = ?, attempt_seq = attempt_seq + 1 \
             WHERE id = ? AND tenant = ? AND volume_id = ? AND status = 'pending' \
             RETURNING CAST(attempt_seq AS TEXT) AS attempt_seq",
            vec![
                int(caller_uid),
                int(reserved_at),
                text(request_id),
                text(tenant),
                text(volume_id),
            ],
        )
    } else {
        let stale_cutoff = reserved_at.saturating_sub(APPROVING_STALE_SECS);
        db.rows::<Claimed>(
            "UPDATE volume_dek_requests \
             SET status = 'approving', decided_by = ?, decided_at = ?, attempt_seq = attempt_seq + 1 \
             WHERE id = ? AND tenant = ? AND volume_id = ? AND status = 'approving' \
               AND (decided_at IS NULL OR decided_at = 0 OR decided_at <= ?) \
             RETURNING CAST(attempt_seq AS TEXT) AS attempt_seq",
            vec![
                int(caller_uid),
                int(reserved_at),
                text(request_id),
                text(tenant),
                text(volume_id),
                int(stale_cutoff),
            ],
        )
    };
    let Some(first) = claimed.into_iter().next() else {
        return Err((
            409,
            "request_not_pending",
            "DEK request is no longer pending",
        ));
    };
    Ok(ApproveReservation {
        request_id: row.id,
        requester_kem_kid_hex: row.requester_kem_kid_hex,
        approver_uid: caller_uid,
        reserved_at,
        attempt_seq: first.attempt_seq,
        was_recovery,
    })
}

/// Snapshot of raw HTTP authentication headers extracted once from `Request` so every mutating
/// transaction can re-resolve credential liveness, live IAM permissions, active keys, and
/// `X-OS-Expected-Uid` AFTER async body reads and revocation drains (H11).
#[derive(Clone, Debug)]
struct AuthInputs {
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
    expected_uid: Option<u32>,
}

impl AuthInputs {
    fn from_request(
        req: &Request,
    ) -> worker::Result<std::result::Result<Self, (u16, &'static str, &'static str)>> {
        let expected_uid = match crate::creds::parse_expected_uid_header(
            req.headers()
                .get(crate::creds::HDR_EXPECTED_UID)?
                .as_deref(),
        ) {
            Ok(v) => v,
            Err(err) => return Ok(Err(err)),
        };
        Ok(Ok(Self {
            proc_token: req
                .headers()
                .get("X-Process-Token")?
                .filter(|s| !s.is_empty()),
            instance_id: req
                .headers()
                .get("X-OS-Instance")?
                .filter(|s| !s.is_empty()),
            key: auth::token_key(req),
            guest: auth::guest_key(req),
            expected_uid,
        }))
    }
}

fn resolve_api_caller_with_expected_uid_db(
    db: &mut Db,
    inputs: &AuthInputs,
) -> std::result::Result<ApiCaller, (u16, &'static str, &'static str)> {
    let api_caller = match tenancy::resolve_api_caller(
        db,
        inputs.proc_token.as_deref(),
        inputs.instance_id.as_deref(),
        inputs.key.as_deref(),
        inputs.guest.as_deref(),
    ) {
        Ok(Some(c)) => c,
        Ok(None) => return Err((401, "unauthorized", "Authentication required")),
        Err(reply) => {
            let code = if reply.status == 401 {
                "unauthorized"
            } else {
                "forbidden"
            };
            return Err((reply.status, code, "Authentication rejected"));
        }
    };
    crate::creds::check_expected_uid_match(inputs.expected_uid, api_caller.uid)?;
    Ok(api_caller)
}

/// Re-authenticate caller, enforce `X-OS-Expected-Uid`, re-check live volume admin IAM + PQC
/// keys + pending revocations, and atomically reserve `pending -> approving` inside one SQLite
/// transaction (H11).
#[allow(clippy::too_many_arguments)]
fn reserve_approve_with_fresh_auth_db(
    db: &mut Db,
    inputs: &AuthInputs,
    volume_id: &str,
    asked_tenant: Option<&str>,
    request_id: &str,
    wrap: &pqc_auth::DekWrapV2,
    now: u64,
) -> std::result::Result<(ResolvedVolumeCaller, ApproveReservation), (u16, &'static str, &'static str)>
{
    let fresh_api = resolve_api_caller_with_expected_uid_db(db, inputs)?;
    let fresh_caller = authorize_volume_caller_db(db, &fresh_api, volume_id, asked_tenant)?;
    if fresh_caller.has_pending_revocations {
        return Err((
            503,
            "revocation_drain_failed",
            "Volume revocations changed concurrently; retry approve",
        ));
    }
    let res = reserve_approve_db(
        db,
        &fresh_caller.tenant,
        volume_id,
        request_id,
        fresh_caller.uid,
        fresh_caller.can_admin,
        &fresh_caller.caller_keys,
        wrap,
        now,
    )?;
    Ok((fresh_caller, res))
}

fn finalize_approved_db(
    db: &mut Db,
    tenant: &str,
    volume_id: &str,
    res: &ApproveReservation,
    decided_at: u64,
) -> std::result::Result<DekRequestView, (u16, &'static str, &'static str)> {
    ensure_schema(db);
    #[derive(Deserialize)]
    struct Updated {
        #[allow(dead_code)]
        id: String,
    }
    let changed = db.rows::<Updated>(
        "UPDATE volume_dek_requests SET status = 'approved', decided_by = ?, decided_at = ? \
         WHERE id = ? AND tenant = ? AND volume_id = ? \
           AND status = 'approving' AND decided_by = ? AND decided_at = ? \
         RETURNING id",
        vec![
            int(res.approver_uid),
            int(decided_at),
            text(&res.request_id),
            text(tenant),
            text(volume_id),
            int(res.approver_uid),
            int(res.reserved_at),
        ],
    );
    let Some(row) = db
        .rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests WHERE id = ? AND tenant = ? AND volume_id = ?",
            vec![text(&res.request_id), text(tenant), text(volume_id)],
        )
        .pop()
    else {
        return Err((404, "request_not_found", "DEK request not found"));
    };
    if changed.is_empty() && row.status != "approved" {
        return Err((
            409,
            "request_not_pending",
            "DEK request reservation was superseded",
        ));
    }
    Ok(hydrate_row(db, row))
}

fn revert_approving_to_pending_db(
    db: &mut Db,
    tenant: &str,
    volume_id: &str,
    res: &ApproveReservation,
) {
    if !has_requests_table(db) {
        return;
    }
    db.run(
        "UPDATE volume_dek_requests SET status = 'pending', decided_by = NULL, decided_at = NULL \
         WHERE id = ? AND tenant = ? AND volume_id = ? \
           AND status = 'approving' AND decided_by = ? AND decided_at = ?",
        vec![
            text(&res.request_id),
            text(tenant),
            text(volume_id),
            int(res.approver_uid),
            int(res.reserved_at),
        ],
    );
}

fn mark_approving_ambiguous_db(
    db: &mut Db,
    tenant: &str,
    volume_id: &str,
    res: &ApproveReservation,
) {
    if !has_requests_table(db) {
        return;
    }
    db.run(
        "UPDATE volume_dek_requests SET decided_at = 0 \
         WHERE id = ? AND tenant = ? AND volume_id = ? \
           AND status = 'approving' AND decided_by = ? AND decided_at = ?",
        vec![
            text(&res.request_id),
            text(tenant),
            text(volume_id),
            int(res.approver_uid),
            int(res.reserved_at),
        ],
    );
}

fn finalize_decision_db(
    db: &mut Db,
    tenant: &str,
    volume_id: &str,
    request_id: &str,
    new_status: &str,
    decided_by: u32,
    decided_at: u64,
) -> std::result::Result<DekRequestView, (u16, &'static str, &'static str)> {
    ensure_schema(db);
    let Some(existing) = db
        .rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests WHERE id = ? AND tenant = ? AND volume_id = ?",
            vec![text(request_id), text(tenant), text(volume_id)],
        )
        .pop()
    else {
        return Err((404, "request_not_found", "DEK request not found"));
    };
    if existing.status != "pending" {
        return Err((
            409,
            "request_not_pending",
            "DEK request has already been decided",
        ));
    }
    #[derive(Deserialize)]
    struct Updated {
        #[allow(dead_code)]
        id: String,
    }
    let changed = db.rows::<Updated>(
        "UPDATE volume_dek_requests SET status = ?, decided_by = ?, decided_at = ? \
         WHERE id = ? AND tenant = ? AND volume_id = ? AND status = 'pending' \
         RETURNING id",
        vec![
            text(new_status),
            int(decided_by),
            int(decided_at),
            text(request_id),
            text(tenant),
            text(volume_id),
        ],
    );
    if changed.is_empty() {
        return Err((
            409,
            "request_not_pending",
            "DEK request has already been decided",
        ));
    }
    let updated = db
        .rows::<DekRequestRow>(
            "SELECT id, tenant, volume_id, requester_uid, requester_kem_kid_hex, requested_role, \
                    status, CAST(created_at AS TEXT) AS created_at, decided_by, decided_at \
             FROM volume_dek_requests WHERE id = ?",
            vec![text(request_id)],
        )
        .pop()
        .ok_or((500, "internal_error", "Failed to read updated DEK request"))?;
    Ok(hydrate_row(db, updated))
}

fn requester_owns_request_db(
    db: &Db,
    tenant: &str,
    volume_id: &str,
    request_id: &str,
    caller_uid: u32,
    caller_is_sa: bool,
) -> bool {
    if caller_is_sa || !has_requests_table(db) {
        return false;
    }
    !db.rows::<Value>(
        "SELECT 1 FROM volume_dek_requests \
         WHERE id = ? AND tenant = ? AND volume_id = ? AND requester_uid = ? \
         LIMIT 1",
        vec![
            text(request_id),
            text(tenant),
            text(volume_id),
            int(caller_uid),
        ],
    )
    .is_empty()
}

/// Authenticate the caller BEFORE reading or deserializing any untrusted request body JSON,
/// also validating optional `X-OS-Expected-Uid` (`400` if malformed, `409 cloud_session_changed`
/// on UID mismatch).
fn authenticate_api_caller(
    req: &Request,
    state: &State,
) -> worker::Result<std::result::Result<(AuthInputs, ApiCaller), Response>> {
    let inputs = match AuthInputs::from_request(req)? {
        Ok(i) => i,
        Err((status, code, msg)) => return Ok(Err(json_err(status, code, msg)?)),
    };
    let inputs_tx = inputs.clone();
    let res = crate::db::transact(state, move |db| {
        (resolve_api_caller_with_expected_uid_db(db, &inputs_tx), false)
    })?;
    match res {
        Ok(c) => Ok(Ok((inputs, c))),
        Err((status, code, msg)) => Ok(Err(json_err(status, code, msg)?)),
    }
}

/// Read an HTTP request body strictly bounded to `max_bytes` UTF-8 bytes before JSON parsing.
async fn read_bounded_body(
    req: &mut Request,
    max_bytes: usize,
) -> worker::Result<std::result::Result<String, Response>> {
    use futures_util::StreamExt;
    if req
        .headers()
        .get("Content-Length")?
        .and_then(|s| s.parse::<usize>().ok())
        .is_some_and(|n| n > max_bytes)
    {
        return Ok(Err(json_err(
            413,
            "request_body_too_large",
            "Request body exceeds maximum allowed size",
        )?));
    }
    let mut buf = Vec::new();
    if let Ok(mut stream) = req.stream() {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(Err(json_err(
                    413,
                    "request_body_too_large",
                    "Request body exceeds maximum allowed size",
                )?));
            }
            buf.extend_from_slice(&chunk);
        }
    }
    match String::from_utf8(buf) {
        Ok(text) => Ok(Ok(text)),
        Err(_) => Ok(Err(json_err(
            400,
            "invalid_utf8_body",
            "Request body must be valid UTF-8",
        )?)),
    }
}

async fn authorize_fresh_caller(
    inputs: &AuthInputs,
    env: &Env,
    state: &State,
    volume_id: &str,
    asked_tenant: Option<String>,
) -> worker::Result<std::result::Result<ResolvedVolumeCaller, Response>> {
    let inputs_tx = inputs.clone();
    let vol_owned = volume_id.to_owned();
    let asked_tx = asked_tenant.clone();
    let res = crate::db::transact(state, move |db| {
        let r = resolve_api_caller_with_expected_uid_db(db, &inputs_tx).and_then(|api_caller| {
            authorize_volume_caller_db(db, &api_caller, &vol_owned, asked_tx.as_deref())
        });
        (r, false)
    })?;
    let caller = match res {
        Ok(c) => c,
        Err((status, code, msg)) => return Ok(Err(json_err(status, code, msg)?)),
    };
    if caller.has_pending_revocations {
        if let Err(err) =
            tenancy::drain_pending_volume_revocations(env, state, &caller.tenant, Some(volume_id))
                .await
        {
            worker::console_error!(
                "dek_requests failed to drain pending revocations for tenant={}: {err}",
                caller.tenant
            );
            return Ok(Err(json_err(
                503,
                "revocation_drain_failed",
                "Unable to synchronize volume revocations; retry",
            )?));
        }
        // Re-verify credential liveness, expected UID, and live IAM after async revocation drain!
        let inputs_after = inputs.clone();
        let vol_after = volume_id.to_owned();
        let res_after = crate::db::transact(state, move |db| {
            let r =
                resolve_api_caller_with_expected_uid_db(db, &inputs_after).and_then(|api_caller| {
                    authorize_volume_caller_db(db, &api_caller, &vol_after, asked_tenant.as_deref())
                });
            (r, false)
        })?;
        return match res_after {
            Ok(c) => Ok(Ok(c)),
            Err((status, code, msg)) => Ok(Err(json_err(status, code, msg)?)),
        };
    }
    Ok(Ok(caller))
}

async fn resolve_request_caller(
    req: &Request,
    env: &Env,
    state: &State,
    volume_id: &str,
    asked_tenant: Option<String>,
) -> worker::Result<std::result::Result<ResolvedVolumeCaller, Response>> {
    let (inputs, _) = match authenticate_api_caller(req, state)? {
        Ok(pair) => pair,
        Err(resp) => return Ok(Err(resp)),
    };
    authorize_fresh_caller(&inputs, env, state, volume_id, asked_tenant).await
}

/// Primary `AUTHORITY("filesystem")` internal dispatcher for `/internal/volumes/dek-requests/*`
/// and `/internal/volumes/members-keys-cookie`.
pub(crate) async fn handle_internal(
    req: &mut Request,
    env: &Env,
    state: &State,
) -> worker::Result<Response> {
    let url = req.url()?;
    let path = url.path().to_owned();
    let query_tenant = url
        .query_pairs()
        .find_map(|(k, v)| (k == "tenant" && !v.is_empty()).then(|| v.into_owned()));
    let header_tenant = req
        .headers()
        .get("X-OS-Tenant")?
        .filter(|s| !s.is_empty());

    if path == "/internal/volumes/members-keys-cookie" {
        let Some(volume) = url
            .query_pairs()
            .find_map(|(k, v)| (k == "volume" && !v.is_empty()).then(|| v.into_owned()))
        else {
            return json_err(400, "invalid_volume_id", "Missing volume query parameter");
        };
        let asked_tenant = match merge_requested_tenant(
            None,
            query_tenant.as_deref(),
            header_tenant.as_deref(),
        ) {
            Ok(t) => t,
            Err((s, c, m)) => return json_err(s, c, m),
        };
        let caller = match resolve_request_caller(req, env, state, &volume, asked_tenant).await? {
            Ok(c) => c,
            Err(resp) => return Ok(resp),
        };
        let tenant_q = caller.tenant.clone();
        let vol_q = volume.clone();
        let Some(directory) = crate::db::transact(state, move |db| {
            (tenancy::list_volume_member_keys(db, &tenant_q, &vol_q), false)
        })?
        else {
            return json_err(403, "forbidden", "Not authorized for this volume");
        };
        let holders = match fetch_active_wrap_holders(
            env,
            &caller.tenant,
            &VolumeId(volume),
            caller.primary_kem_kid_hex.as_deref(),
        )
        .await
        {
            Ok(h) => h,
            Err(abi::Errno::EACCES) => return json_err(403, "forbidden", "Access denied"),
            Err(abi::Errno::EINVAL) => return json_err(400, "invalid_volume_id", "Invalid volume"),
            Err(_) => return json_err(502, "storage_unavailable", "Storage query failed"),
        };
        let c_kids = caller_kem_kids(&caller);
        let filtered = filter_approved_member_keys(directory, &holders, &c_kids);
        return Response::from_json(&filtered);
    }

    let Some(suffix) = path.strip_prefix("/internal/volumes/dek-requests/") else {
        return json_err(404, "not_found", "Unknown endpoint");
    };
    let Some(route) = parse_suffix(suffix) else {
        return json_err(404, "not_found", "Unknown DEK request route");
    };
    let status_filter = url
        .query_pairs()
        .find_map(|(k, v)| (k == "status" && !v.is_empty()).then(|| v.into_owned()));

    match (req.method(), route) {
        (Method::Get, ParsedRoute::Collection { vol }) => {
            if !abi::auth_v2::valid_id(vol) {
                return json_err(400, "invalid_volume_id", "Invalid volume ID");
            }
            let asked_tenant = match merge_requested_tenant(
                None,
                query_tenant.as_deref(),
                header_tenant.as_deref(),
            ) {
                Ok(t) => t,
                Err((s, c, m)) => return json_err(s, c, m),
            };
            let caller = match resolve_request_caller(req, env, state, vol, asked_tenant).await? {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let holders = match fetch_active_wrap_holders(
                env,
                &caller.tenant,
                &VolumeId(vol.to_owned()),
                caller.primary_kem_kid_hex.as_deref(),
            )
            .await
            {
                Ok(h) => h,
                Err(abi::Errno::EACCES) => return json_err(403, "forbidden", "Access denied"),
                Err(abi::Errno::EINVAL) => {
                    return json_err(400, "invalid_volume_id", "Invalid volume");
                }
                Err(_) => return json_err(502, "storage_unavailable", "Storage query failed"),
            };
            let has_wrap = caller_holds_active_wrap(&caller, &holders);
            let can_view_all = has_wrap || caller.can_admin;
            let can_approve = has_wrap && caller.can_admin && !holders.rekey_required;
            let tenant_q = caller.tenant.clone();
            let vol_q = vol.to_owned();
            let uid = caller.uid;
            let list_res = crate::db::transact(state, move |db| {
                (
                    list_requests_db(
                        db,
                        &tenant_q,
                        &vol_q,
                        uid,
                        can_view_all,
                        status_filter.as_deref(),
                    ),
                    false,
                )
            })?;
            let requests = match list_res {
                Ok(r) => r,
                Err((s, c, m)) => return json_err(s, c, m),
            };
            Response::from_json(&json!({
                "tenant": caller.tenant,
                "volume_id": vol,
                "origin_lineage_id_hex": holders.origin_lineage_id_hex,
                "key_epoch": holders.key_epoch,
                "rekey_required": holders.rekey_required,
                "caller_has_active_wrap": has_wrap,
                "caller_can_approve": can_approve,
                "caller_active_wrap": holders.caller_active_wrap,
                "requests": requests,
            }))
        }
        (Method::Post, ParsedRoute::Collection { vol }) => {
            if !abi::auth_v2::valid_id(vol) {
                return json_err(400, "invalid_volume_id", "Invalid volume ID");
            }
            let (auth_inputs, _) = match authenticate_api_caller(req, state)? {
                Ok(pair) => pair,
                Err(resp) => return Ok(resp),
            };
            let raw = match read_bounded_body(req, MAX_DEK_META_BODY_BYTES).await? {
                Ok(r) => r,
                Err(resp) => return Ok(resp),
            };
            #[derive(Default, Deserialize)]
            struct CreateBody {
                #[serde(default)]
                tenant: Option<String>,
                #[serde(default)]
                requested_role: Option<String>,
            }
            let body: CreateBody = if raw.trim().is_empty() {
                CreateBody::default()
            } else {
                match serde_json::from_str(&raw) {
                    Ok(b) => b,
                    Err(_) => return json_err(400, "invalid_json", "Invalid request body JSON"),
                }
            };
            let requested_role = body.requested_role.unwrap_or_else(|| "reader".to_owned());
            if !valid_requested_role(&requested_role) {
                return json_err(
                    400,
                    "invalid_requested_role",
                    "requested_role must be reader, writer, or admin",
                );
            }
            let asked_tenant = match merge_requested_tenant(
                body.tenant.as_deref(),
                query_tenant.as_deref(),
                header_tenant.as_deref(),
            ) {
                Ok(t) => t,
                Err((s, c, m)) => return json_err(s, c, m),
            };
            let caller = match authorize_fresh_caller(
                &auth_inputs,
                env,
                state,
                vol,
                asked_tenant.clone(),
            )
            .await?
            {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            if caller.is_sa {
                return json_err(
                    403,
                    "service_account_unsupported",
                    "Service accounts cannot submit interactive user DEK requests",
                );
            }
            let Some(req_kem_kid) = caller.primary_kem_kid_hex.clone() else {
                return json_err(
                    409,
                    "caller_keyless",
                    "Caller has no active ML-KEM-1024 public key",
                );
            };
            let holders = match fetch_active_wrap_holders(
                env,
                &caller.tenant,
                &VolumeId(vol.to_owned()),
                Some(&req_kem_kid),
            )
            .await
            {
                Ok(h) => h,
                Err(abi::Errno::EACCES) => return json_err(403, "forbidden", "Access denied"),
                Err(abi::Errno::EINVAL) => {
                    return json_err(400, "invalid_volume_id", "Invalid volume");
                }
                Err(_) => return json_err(502, "storage_unavailable", "Storage query failed"),
            };
            let vol_w = vol.to_owned();
            let inputs_w = auth_inputs.clone();
            let asked_w = asked_tenant.clone();
            let expected_tenant = caller.tenant.clone();
            let now = auth::now();
            // Re-verify caller liveness, expected UID, live IAM, and current primary KEM KID
            // inside the insert transaction after async awaits (H11 / Medium #12).
            let created = crate::db::transact(state, move |db| {
                let r = resolve_api_caller_with_expected_uid_db(db, &inputs_w)
                    .and_then(|api| authorize_volume_caller_db(db, &api, &vol_w, asked_w.as_deref()))
                    .and_then(|fresh| {
                        if fresh.is_sa {
                            return Err((
                                403,
                                "service_account_unsupported",
                                "Service accounts cannot submit interactive user DEK requests",
                            ));
                        }
                        if fresh.tenant != expected_tenant
                            || fresh.primary_kem_kid_hex.as_deref() != Some(req_kem_kid.as_str())
                        {
                            return Err((
                                409,
                                "caller_key_changed",
                                "Caller identity key or tenant changed in flight; retry",
                            ));
                        }
                        create_request_db(
                            db,
                            &fresh.tenant,
                            &vol_w,
                            fresh.uid,
                            &req_kem_kid,
                            &requested_role,
                            &holders,
                            now,
                        )
                    });
                let commit = r.is_ok();
                (r, commit)
            })?;
            match created {
                Ok(view) => Ok(Response::from_json(&json!({ "request": view }))?.with_status(201)),
                Err((s, c, m)) => json_err(s, c, m),
            }
        }
        (Method::Post, ParsedRoute::Approve { vol, id }) => {
            if !abi::auth_v2::valid_id(vol) {
                return json_err(400, "invalid_volume_id", "Invalid volume ID");
            }
            if !valid_request_id(id) {
                return json_err(400, "invalid_request_id", "Invalid DEK request ID");
            }
            // Enforce caller authentication, optional `X-OS-Expected-Uid`, and bounded body size
            // BEFORE deserializing untrusted wrap JSON.
            let (auth_inputs, _) = match authenticate_api_caller(req, state)? {
                Ok(pair) => pair,
                Err(resp) => return Ok(resp),
            };
            let raw = match read_bounded_body(req, MAX_DEK_APPROVE_BODY_BYTES).await? {
                Ok(r) => r,
                Err(resp) => return Ok(resp),
            };
            #[derive(Deserialize)]
            struct ApproveBody {
                #[serde(default)]
                tenant: Option<String>,
                wrap: pqc_auth::DekWrapV2,
            }
            let body: ApproveBody = match serde_json::from_str(&raw) {
                Ok(b) => b,
                Err(_) => {
                    return json_err(
                        400,
                        "invalid_json",
                        "Expected JSON body { tenant?, wrap: DekWrapV2 }",
                    );
                }
            };
            let asked_tenant = match merge_requested_tenant(
                body.tenant.as_deref(),
                query_tenant.as_deref(),
                header_tenant.as_deref(),
            ) {
                Ok(t) => t,
                Err((s, c, m)) => return json_err(s, c, m),
            };
            // Re-authenticate after body read and drain any pending revocations BEFORE reserving.
            if let Err(resp) =
                authorize_fresh_caller(&auth_inputs, env, state, vol, asked_tenant.clone()).await?
            {
                return Ok(resp);
            }
            let inputs_c = auth_inputs.clone();
            let asked_c = asked_tenant.clone();
            let vol_c = vol.to_owned();
            let id_c = id.to_owned();
            let wrap_c = body.wrap.clone();
            let reserve_now = auth::now();
            // H11: Re-verify credential liveness, `X-OS-Expected-Uid`, live admin IAM, non-revoked
            // status, and active signing keys inside the EXACT synchronous SQLite transaction that
            // atomically reserves `pending -> approving` (never trusting pre-await cached booleans!).
            let reserved = crate::db::transact(state, move |db| {
                let r = reserve_approve_with_fresh_auth_db(
                    db,
                    &inputs_c,
                    &vol_c,
                    asked_c.as_deref(),
                    &id_c,
                    &wrap_c,
                    reserve_now,
                );
                let commit = r.is_ok();
                (r, commit)
            })?;
            let (caller, reservation) = match reserved {
                Ok(pair) => pair,
                Err((s, c, m)) => return json_err(s, c, m),
            };
            // H8: Deliver the verified wrap idempotently with `(request_id, attempt_seq)` so
            // `StorageVolume` DO records a durable receipt in `volume_dek_request_receipts`
            // atomically with the wrap and fences delayed earlier attempts!
            if let Err((status, code)) = send_install_approved_wrap(
                env,
                &caller.tenant,
                &VolumeId(vol.to_owned()),
                &body.wrap,
                &caller.caller_keys,
                &reservation.request_id,
                reservation.attempt_seq,
            )
            .await
            {
                if (400..500).contains(&status) {
                    if reservation.was_recovery {
                        // H8: Query the exact request-specific receipt in `StorageVolume` DO and
                        // atomically fence `<= reservation.attempt_seq` if absent BEFORE reverting
                        // `approving -> pending`, so a delayed in-flight install can NEVER race
                        // a subsequent `deny` or be contradicted!
                        match fetch_approved_wrap_receipt(
                            env,
                            &caller.tenant,
                            &VolumeId(vol.to_owned()),
                            &reservation.request_id,
                            Some(&reservation.requester_kem_kid_hex),
                            true,
                            reservation.attempt_seq,
                        )
                        .await
                        {
                            Ok(reply) if reply.installed => {
                                let tenant_w = caller.tenant.clone();
                                let vol_w = vol.to_owned();
                                let res_w = reservation.clone();
                                let done_at = auth::now();
                                let decided = crate::db::transact(state, move |db| {
                                    let r = finalize_approved_db(
                                        db, &tenant_w, &vol_w, &res_w, done_at,
                                    );
                                    let commit = r.is_ok();
                                    (r, commit)
                                })?;
                                return match decided {
                                    Ok(view) => Response::from_json(&json!({ "request": view })),
                                    Err((s, c, m)) => json_err(s, c, m),
                                };
                            }
                            Ok(reply) if reply.fenced => {
                                let tenant_r = caller.tenant.clone();
                                let vol_r = vol.to_owned();
                                let res_r = reservation.clone();
                                let _ = crate::db::transact(state, move |db| {
                                    revert_approving_to_pending_db(db, &tenant_r, &vol_r, &res_r);
                                    ((), true)
                                });
                            }
                            Ok(_) | Err(_) => {
                                let tenant_m = caller.tenant.clone();
                                let vol_m = vol.to_owned();
                                let res_m = reservation.clone();
                                let _ = crate::db::transact(state, move |db| {
                                    mark_approving_ambiguous_db(db, &tenant_m, &vol_m, &res_m);
                                    ((), true)
                                });
                                return json_err(
                                    502,
                                    "storage_unavailable",
                                    "Unable to verify prior approval receipt; retry approve",
                                );
                            }
                        }
                    } else {
                        let tenant_r = caller.tenant.clone();
                        let vol_r = vol.to_owned();
                        let res_r = reservation.clone();
                        let _ = crate::db::transact(state, move |db| {
                            revert_approving_to_pending_db(db, &tenant_r, &vol_r, &res_r);
                            ((), true)
                        });
                    }
                } else {
                    // Ambiguous 5xx/transport error: keep `status = 'approving'` (blocking `deny`)
                    // and mark `decided_at = 0` so an admin can immediately issue a retry-safe
                    // recovery approval.
                    let tenant_m = caller.tenant.clone();
                    let vol_m = vol.to_owned();
                    let res_m = reservation.clone();
                    let _ = crate::db::transact(state, move |db| {
                        mark_approving_ambiguous_db(db, &tenant_m, &vol_m, &res_m);
                        ((), true)
                    });
                }
                let message = if status == 412 {
                    "Rotate volume DEK before approving new wrap requests"
                } else {
                    "Storage rejected approved DEK wrap"
                };
                return json_err(status, &code, message);
            }
            let tenant_w = caller.tenant.clone();
            let vol_w = vol.to_owned();
            let now = auth::now();
            let decided = crate::db::transact(state, move |db| {
                let r = finalize_approved_db(db, &tenant_w, &vol_w, &reservation, now);
                let commit = r.is_ok();
                (r, commit)
            })?;
            match decided {
                Ok(view) => Response::from_json(&json!({ "request": view })),
                Err((s, c, m)) => json_err(s, c, m),
            }
        }
        (Method::Post, ParsedRoute::Deny { vol, id }) => {
            if !abi::auth_v2::valid_id(vol) {
                return json_err(400, "invalid_volume_id", "Invalid volume ID");
            }
            if !valid_request_id(id) {
                return json_err(400, "invalid_request_id", "Invalid DEK request ID");
            }
            let (auth_inputs, _) = match authenticate_api_caller(req, state)? {
                Ok(pair) => pair,
                Err(resp) => return Ok(resp),
            };
            let raw = match read_bounded_body(req, MAX_DEK_META_BODY_BYTES).await? {
                Ok(r) => r,
                Err(resp) => return Ok(resp),
            };
            #[derive(Default, Deserialize)]
            struct DenyBody {
                #[serde(default)]
                tenant: Option<String>,
            }
            let body: DenyBody = if raw.trim().is_empty() {
                DenyBody::default()
            } else {
                match serde_json::from_str(&raw) {
                    Ok(b) => b,
                    Err(_) => return json_err(400, "invalid_json", "Invalid request body JSON"),
                }
            };
            let asked_tenant = match merge_requested_tenant(
                body.tenant.as_deref(),
                query_tenant.as_deref(),
                header_tenant.as_deref(),
            ) {
                Ok(t) => t,
                Err((s, c, m)) => return json_err(s, c, m),
            };
            let caller = match authorize_fresh_caller(
                &auth_inputs,
                env,
                state,
                vol,
                asked_tenant.clone(),
            )
            .await?
            {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let holds_active_wrap = if caller.can_write {
                match fetch_active_wrap_holders(
                    env,
                    &caller.tenant,
                    &VolumeId(vol.to_owned()),
                    caller.primary_kem_kid_hex.as_deref(),
                )
                .await
                {
                    Ok(h) => caller_holds_active_wrap(&caller, &h),
                    Err(_) => false,
                }
            } else {
                false
            };
            let inputs_w = auth_inputs.clone();
            let asked_w = asked_tenant.clone();
            let expected_tenant = caller.tenant.clone();
            let vol_w = vol.to_owned();
            let id_w = id.to_owned();
            let now = auth::now();
            // H11: Re-verify credential liveness, `X-OS-Expected-Uid`, and live admin/writer/owner
            // permission inside the exact transaction that transitions `pending -> denied`.
            let decided = crate::db::transact(state, move |db| {
                let r = resolve_api_caller_with_expected_uid_db(db, &inputs_w)
                    .and_then(|api| authorize_volume_caller_db(db, &api, &vol_w, asked_w.as_deref()))
                    .and_then(|fresh| {
                        let keyholder_ok =
                            holds_active_wrap && fresh.can_write && fresh.tenant == expected_tenant;
                        let owns = requester_owns_request_db(
                            db,
                            &fresh.tenant,
                            &vol_w,
                            &id_w,
                            fresh.uid,
                            fresh.is_sa,
                        );
                        if !fresh.can_admin && !keyholder_ok && !owns {
                            return Err((
                                403,
                                "forbidden",
                                "Denying DEK requests requires volume admin or active writer-keyholder access",
                            ));
                        }
                        finalize_decision_db(db, &fresh.tenant, &vol_w, &id_w, "denied", fresh.uid, now)
                    });
                let commit = r.is_ok();
                (r, commit)
            })?;
            match decided {
                Ok(view) => Response::from_json(&json!({ "request": view })),
                Err((s, c, m)) => json_err(s, c, m),
            }
        }
        _ => json_err(405, "method_not_allowed", "Method not allowed"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::storage_do::{InstallWrapErr, active_wrap_holders_db, install_approved_wrap_db};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use cowtree::{LineageId, VolumeDek, lineage_id_to_hex};

    struct TestPqcUser {
        uid: u32,
        kem_pk_b64: String,
        kem_kid_hex: String,
        dsa_pk_b64: String,
        dsa_kid_hex: String,
        dsa_seed: [u8; 32],
    }

    impl TestPqcUser {
        fn enroll(db: &mut Db, uid: u32, username: &str, seed_byte: u8) -> Self {
            crate::test_sql::user(db, uid, username);
            let kem_seed = [seed_byte; 64];
            let dsa_seed = [seed_byte.wrapping_add(0x40); 32];
            let kem_ek = pqc_auth::ml_kem_1024_public_from_seed(&kem_seed);
            let dsa_vk = pqc_auth::ml_dsa_87_public_from_seed(&dsa_seed);
            let kem_pk_b64 = URL_SAFE_NO_PAD.encode(&kem_ek);
            let dsa_pk_b64 = URL_SAFE_NO_PAD.encode(&dsa_vk);
            let kem_kid_hex = pqc_auth::volume_key_id_hex(&kem_ek);
            let dsa_kid_hex = pqc_auth::volume_key_id_hex(&dsa_vk);
            db.run(
                "INSERT OR REPLACE INTO user_pqc_keys(\
                    uid, user_id, key_version, keyless, ml_dsa_87_pk_b64, ml_kem_1024_pk_b64, updated_at\
                 ) VALUES(?, ?, 1, 0, ?, ?, 100)",
                vec![
                    int(uid),
                    text(&format!("usr-{username}")),
                    text(&dsa_pk_b64),
                    text(&kem_pk_b64),
                ],
            );
            Self {
                uid,
                kem_pk_b64,
                kem_kid_hex,
                dsa_pk_b64,
                dsa_kid_hex,
                dsa_seed,
            }
        }

        fn caller_key(&self) -> CallerPqcKey {
            CallerPqcKey {
                kem_kid_hex: self.kem_kid_hex.clone(),
                dsa_kid_hex: self.dsa_kid_hex.clone(),
                ml_dsa_87_pk_b64: self.dsa_pk_b64.clone(),
            }
        }

        fn wrap_for(
            &self,
            recipient: &TestPqcUser,
            lineage: LineageId,
            epoch: u32,
            dek: &VolumeDek,
        ) -> pqc_auth::DekWrapV2 {
            let ek_bytes = URL_SAFE_NO_PAD.decode(&recipient.kem_pk_b64).unwrap();
            let ek: [u8; pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN] = ek_bytes.try_into().unwrap();
            pqc_auth::wrap_volume_dek_v2(
                &lineage.0,
                epoch,
                dek.as_bytes(),
                &ek,
                &self.dsa_seed,
            )
            .unwrap()
        }
    }

    fn seed_org_with_members(db: &mut Db, slug: &str, members: &[(u32, &str)]) -> String {
        let org_id = format!("org:{slug}");
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES(?, ?, ?, 100)",
            vec![text(&org_id), text(slug), text(slug)],
        );
        for &(uid, role) in members {
            db.run(
                "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, 100)",
                vec![text(&org_id), int(uid), text(role)],
            );
        }
        format!("org-{slug}")
    }

    #[test]
    fn route_matching_accepts_expected_dek_request_paths() {
        assert!(matches_public_path("/api/volumes/vol-1/dek-requests"));
        assert!(matches_public_path(
            "/api/volumes/vol-1/dek-requests/req_123/approve"
        ));
        assert!(matches_public_path(
            "/api/volumes/vol-1/dek-requests/req-456/deny"
        ));
        assert!(!matches_public_path("/api/volumes/members-keys"));
        assert!(!matches_public_path("/api/volumes/rpc"));
        assert!(!matches_public_path("/api/volumes/packs/abc"));
        assert!(!matches_public_path("/api/volumes/vol-1/dek-requests/id"));
        assert!(!matches_public_path(
            "/api/volumes/vol-1/dek-requests/id/other"
        ));
    }

    #[test]
    fn dek_request_lifecycle_apply_list_approve_validation_and_deny() {
        let mut auth_db = Db::test_authority();
        ensure_schema(&mut auth_db);
        let alice = TestPqcUser::enroll(&mut auth_db, 1001, "alice", 0x11);
        let bob = TestPqcUser::enroll(&mut auth_db, 1002, "bob", 0x22);
        let carol = TestPqcUser::enroll(&mut auth_db, 1003, "carol", 0x33);
        let outsider = TestPqcUser::enroll(&mut auth_db, 1004, "outsider", 0x44);
        let tenant = seed_org_with_members(
            &mut auth_db,
            "acme",
            &[
                (alice.uid, "owner"),
                (bob.uid, "member"),
                (carol.uid, "viewer"),
            ],
        );

        let vol = VolumeId("vol-shared".into());
        let mut stor_db = crate::storage_do::test_storage_db(&tenant);
        let lineage = LineageId([0x77; 16]);
        let lin_hex = lineage_id_to_hex(&lineage);
        let dek = VolumeDek::generate().unwrap();
        let wrong_dek = VolumeDek::generate().unwrap();
        let alice_wrap = alice.wrap_for(&alice, lineage, 1, &dek);
        stor_db.run(
            "INSERT INTO volume_encryption(volume_id, mode, origin_lineage_id, key_epoch, min_write_epoch, rekey_required, ancestor_lineages_json) \
             VALUES(?, 'encrypted', ?, 1, 1, 0, '[]')",
            vec![text(&vol.0), text(&lin_hex)],
        );
        stor_db.run(
            "INSERT INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
             VALUES(?, ?, 1, ?, ?, ?, 0)",
            vec![
                text(&vol.0),
                text(&lin_hex),
                text(&alice.kem_kid_hex),
                text(&alice.dsa_kid_hex),
                text(&serde_json::to_string(&alice_wrap).unwrap()),
            ],
        );

        // Outsider has no IAM access (403).
        let outsider_caller = ApiCaller {
            uid: outsider.uid,
            username: "outsider".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            authorize_volume_caller_db(&auth_db, &outsider_caller, &vol.0, Some(&tenant))
                .unwrap_err()
                .0,
            403
        );

        // Alice already holds an active wrap -> 409.
        let holders = active_wrap_holders_db(&stor_db, &vol, Some(&alice.kem_kid_hex)).unwrap();
        assert_eq!(holders.caller_active_wrap, Some(alice_wrap.clone()));
        assert_eq!(
            create_request_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                alice.uid,
                &alice.kem_kid_hex,
                "writer",
                &holders,
                1_700_000_000,
            )
            .unwrap_err()
            .0,
            409
        );

        // Bob applies -> 201 pending; duplicate pending request -> 409.
        let bob_req = create_request_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            bob.uid,
            &bob.kem_kid_hex,
            "writer",
            &holders,
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(bob_req.status, "pending");
        assert_eq!(bob_req.username, "bob");
        assert_eq!(
            bob_req.requester_kem_pk_b64.as_deref(),
            Some(bob.kem_pk_b64.as_str())
        );
        assert!(!bob_req.key_stale);
        assert_eq!(
            create_request_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                bob.uid,
                &bob.kem_kid_hex,
                "writer",
                &holders,
                1_700_000_002,
            )
            .unwrap_err()
            .0,
            409
        );

        // Carol also applies -> pending.
        let carol_req = create_request_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            carol.uid,
            &carol.kem_kid_hex,
            "reader",
            &holders,
            1_700_000_003,
        )
        .unwrap();

        // Requester sees only own request; admin/keyholder sees both with hydrated KEM PKs.
        let bob_view = list_requests_db(&auth_db, &tenant, &vol.0, bob.uid, false, None).unwrap();
        assert_eq!(bob_view.len(), 1);
        assert_eq!(bob_view[0].id, bob_req.id);
        let admin_view =
            list_requests_db(&auth_db, &tenant, &vol.0, alice.uid, true, Some("pending")).unwrap();
        assert_eq!(admin_view.len(), 2);

        // 1. Bad signature rejected (403) in both precheck and DO.
        let valid_bob_wrap = alice.wrap_for(&bob, lineage, 1, &dek);
        let mut bad_sig_wrap = valid_bob_wrap.clone();
        let mut sig_bytes = bad_sig_wrap.granter_sig_b64.into_bytes();
        sig_bytes[5] = if sig_bytes[5] == b'A' { b'B' } else { b'A' };
        bad_sig_wrap.granter_sig_b64 = String::from_utf8(sig_bytes).unwrap();
        assert_eq!(
            precheck_approve_db(
                &auth_db,
                &tenant,
                &vol.0,
                &bob_req.id,
                true,
                &[alice.caller_key()],
                &bad_sig_wrap,
            )
            .unwrap_err()
            .0,
            403
        );
        assert_eq!(
            install_approved_wrap_db(&mut stor_db, &vol, &bad_sig_wrap, &[alice.caller_key()]),
            Err(InstallWrapErr::Forbidden("invalid_wrap_signature"))
        );

        // 2. Wrong recipient rejected (400).
        let wrong_recipient = alice.wrap_for(&carol, lineage, 1, &dek);
        assert_eq!(
            precheck_approve_db(
                &auth_db,
                &tenant,
                &vol.0,
                &bob_req.id,
                true,
                &[alice.caller_key()],
                &wrong_recipient,
            )
            .unwrap_err()
            .0,
            400
        );

        // 3. Mismatched dek_commit_b64 (split-brain DEK) rejected (400) inside DO!
        let bad_commit_wrap = alice.wrap_for(&bob, lineage, 1, &wrong_dek);
        precheck_approve_db(
            &auth_db,
            &tenant,
            &vol.0,
            &bob_req.id,
            true,
            &[alice.caller_key()],
            &bad_commit_wrap,
        )
        .unwrap();
        let commit_err =
            install_approved_wrap_db(&mut stor_db, &vol, &bad_commit_wrap, &[alice.caller_key()])
                .unwrap_err();
        assert_eq!(commit_err, InstallWrapErr::InvalidWrap("dek_commit_mismatch"));
        assert_eq!(commit_err.status_and_code().0, 400);

        // 4. `rekey_required == true` rejected with HTTP 412!
        stor_db.run(
            "UPDATE volume_encryption SET rekey_required = 1, min_write_epoch = 2 WHERE volume_id = ?",
            vec![text(&vol.0)],
        );
        let rekey_err =
            install_approved_wrap_db(&mut stor_db, &vol, &valid_bob_wrap, &[alice.caller_key()])
                .unwrap_err();
        assert_eq!(rekey_err, InstallWrapErr::RekeyRequired);
        assert_eq!(rekey_err.status_and_code(), (412, "rekey_required"));

        // Clear rekey_required -> valid approval succeeds & marks request approved!
        stor_db.run(
            "UPDATE volume_encryption SET rekey_required = 0, min_write_epoch = 1 WHERE volume_id = ?",
            vec![text(&vol.0)],
        );
        install_approved_wrap_db(&mut stor_db, &vol, &valid_bob_wrap, &[alice.caller_key()])
            .unwrap();
        let approved = finalize_decision_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            &bob_req.id,
            "approved",
            alice.uid,
            1_700_000_010,
        )
        .unwrap();
        assert_eq!(approved.status, "approved");
        assert_eq!(approved.decided_by, Some(alice.uid));
        assert_eq!(approved.decided_at, Some(1_700_000_010));
        // Double-approve fails with 409.
        assert_eq!(
            finalize_decision_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                &bob_req.id,
                "approved",
                alice.uid,
                1_700_000_011,
            )
            .unwrap_err()
            .0,
            409
        );
        // Bob is now in active_wrap_holders.
        let holders_after = active_wrap_holders_db(&stor_db, &vol, None).unwrap();
        assert_eq!(holders_after.wrap_count, 2);
        assert!(holders_after.active_kids.contains(&bob.kem_kid_hex));

        // 5. Deny Carol's request -> status == 'denied', zero wrap installed.
        let denied = finalize_decision_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            &carol_req.id,
            "denied",
            alice.uid,
            1_700_000_020,
        )
        .unwrap();
        assert_eq!(denied.status, "denied");
        assert_eq!(denied.decided_by, Some(alice.uid));
        let holders_final = active_wrap_holders_db(&stor_db, &vol, None).unwrap();
        assert!(!holders_final.active_kids.contains(&carol.kem_kid_hex));
    }

    #[test]
    fn atomic_approving_blocks_concurrent_deny_supports_rollback_recovery_stale_supersede_and_service_scope()
    {
        let mut auth_db = Db::test_authority();
        ensure_schema(&mut auth_db);
        let alice = TestPqcUser::enroll(&mut auth_db, 2001, "alice2", 0x51);
        let bob = TestPqcUser::enroll(&mut auth_db, 2002, "bob2", 0x52);
        let tenant = seed_org_with_members(
            &mut auth_db,
            "beta",
            &[(alice.uid, "owner"), (bob.uid, "member")],
        );
        let vol = VolumeId("vol-beta".into());
        let mut stor_db = crate::storage_do::test_storage_db(&tenant);
        let lineage = LineageId([0x88; 16]);
        let lin_hex = lineage_id_to_hex(&lineage);
        let dek = VolumeDek::generate().unwrap();
        let alice_wrap = alice.wrap_for(&alice, lineage, 1, &dek);

        // 1. Absent volume -> 404; unencrypted volume -> 400.
        let absent_holders = active_wrap_holders_db(&stor_db, &vol, None).unwrap();
        assert_eq!(
            create_request_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                bob.uid,
                &bob.kem_kid_hex,
                "reader",
                &absent_holders,
                100,
            )
            .unwrap_err()
            .0,
            404
        );
        let zero_lin_hex = lineage_id_to_hex(&LineageId([0u8; 16]));
        stor_db.run(
            "INSERT INTO volume_encryption(volume_id, mode, origin_lineage_id, key_epoch, min_write_epoch, rekey_required, ancestor_lineages_json) \
             VALUES(?, 'public_unencrypted', ?, 0, 0, 0, '[]')",
            vec![text(&vol.0), text(&zero_lin_hex)],
        );
        let plain_holders = active_wrap_holders_db(&stor_db, &vol, None).unwrap();
        assert_eq!(
            create_request_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                bob.uid,
                &bob.kem_kid_hex,
                "reader",
                &plain_holders,
                101,
            )
            .unwrap_err()
            .0,
            400
        );

        // Initialize encrypted volume with Alice's wrap.
        stor_db.run(
            "UPDATE volume_encryption SET mode = 'encrypted', origin_lineage_id = ?, key_epoch = 1, min_write_epoch = 1, wraps_initialized = 1 WHERE volume_id = ?",
            vec![text(&lin_hex), text(&vol.0)],
        );
        stor_db.run(
            "INSERT INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
             VALUES(?, ?, 1, ?, ?, ?, 0)",
            vec![
                text(&vol.0),
                text(&lin_hex),
                text(&alice.kem_kid_hex),
                text(&alice.dsa_kid_hex),
                text(&serde_json::to_string(&alice_wrap).unwrap()),
            ],
        );
        let holders = active_wrap_holders_db(&stor_db, &vol, None).unwrap();

        // 2. Bob submits pending request -> reserve `pending -> approving`.
        let req1 = create_request_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            bob.uid,
            &bob.kem_kid_hex,
            "writer",
            &holders,
            200,
        )
        .unwrap();
        let bob_wrap = alice.wrap_for(&bob, lineage, 1, &dek);
        let res1 = reserve_approve_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            &req1.id,
            alice.uid,
            true,
            &[alice.caller_key()],
            &bob_wrap,
            210,
        )
        .unwrap();
        assert!(!res1.was_recovery);
        // Hydrated view hides internal reservation stamp while in-flight.
        let inflight = list_requests_db(
            &auth_db,
            &tenant,
            &vol.0,
            alice.uid,
            true,
            Some("approving"),
        )
        .unwrap();
        assert_eq!(inflight.len(), 1);
        assert_eq!(inflight[0].decided_by, None);
        assert_eq!(inflight[0].decided_at, None);

        // Concurrent `deny` MUST fail with 409 while `approving`!
        assert_eq!(
            finalize_decision_db(&mut auth_db, &tenant, &vol.0, &req1.id, "denied", alice.uid, 211)
                .unwrap_err()
                .0,
            409
        );
        // Concurrent second `approve` within grace window -> 409 `approval_in_progress`.
        assert_eq!(
            reserve_approve_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                &req1.id,
                alice.uid,
                true,
                &[alice.caller_key()],
                &bob_wrap,
                215,
            )
            .unwrap_err()
            .1,
            "approval_in_progress"
        );
        // Duplicate `create_request_db` while `approving` -> 409 `approval_in_progress`.
        assert_eq!(
            create_request_db(
                &mut auth_db,
                &tenant,
                &vol.0,
                bob.uid,
                &bob.kem_kid_hex,
                "writer",
                &holders,
                216,
            )
            .unwrap_err()
            .1,
            "approval_in_progress"
        );

        // Clean 4xx rollback restores `pending`.
        revert_approving_to_pending_db(&mut auth_db, &tenant, &vol.0, &res1);
        let res2 = reserve_approve_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            &req1.id,
            alice.uid,
            true,
            &[alice.caller_key()],
            &bob_wrap,
            220,
        )
        .unwrap();
        assert!(!res2.was_recovery);

        // Ambiguous 5xx keeps `status = 'approving'` (blocking `deny`!) while allowing immediate
        // retry-safe recovery approval.
        mark_approving_ambiguous_db(&mut auth_db, &tenant, &vol.0, &res2);
        assert_eq!(
            finalize_decision_db(&mut auth_db, &tenant, &vol.0, &req1.id, "denied", alice.uid, 221)
                .unwrap_err()
                .0,
            409
        );
        let res_rec = reserve_approve_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            &req1.id,
            alice.uid,
            true,
            &[alice.caller_key()],
            &bob_wrap,
            222,
        )
        .unwrap();
        assert!(res_rec.was_recovery);
        // Stale prior reservation cannot overwrite or revert the reclaimed reservation.
        revert_approving_to_pending_db(&mut auth_db, &tenant, &vol.0, &res2);
        let done = finalize_approved_db(&mut auth_db, &tenant, &vol.0, &res_rec, 225).unwrap();
        assert_eq!(done.status, "approved");
        assert_eq!(done.decided_by, Some(alice.uid));
        assert_eq!(done.decided_at, Some(225));

        // 3. Stale pending request (`key_stale` after identity rotation) can be superseded on
        //    re-submission OR withdrawn by its requester (never by SA or another user).
        let carol_old = TestPqcUser::enroll(&mut auth_db, 2003, "carol2", 0x53);
        auth_db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:beta', ?, 'viewer', 100)",
            vec![int(carol_old.uid)],
        );
        let c_req1 = create_request_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            carol_old.uid,
            &carol_old.kem_kid_hex,
            "reader",
            &holders,
            300,
        )
        .unwrap();
        assert!(requester_owns_request_db(
            &auth_db,
            &tenant,
            &vol.0,
            &c_req1.id,
            carol_old.uid,
            false
        ));
        assert!(!requester_owns_request_db(
            &auth_db,
            &tenant,
            &vol.0,
            &c_req1.id,
            carol_old.uid,
            true
        ));
        assert!(!requester_owns_request_db(
            &auth_db,
            &tenant,
            &vol.0,
            &c_req1.id,
            bob.uid,
            false
        ));
        // Rotate Carol's key; approving `c_req1` reports `requester_key_stale`.
        let carol_new_seed = [0x63u8; 64];
        let carol_new_ek = pqc_auth::ml_kem_1024_public_from_seed(&carol_new_seed);
        let carol_new_pk = URL_SAFE_NO_PAD.encode(&carol_new_ek);
        let carol_new_kid = pqc_auth::volume_key_id_hex(&carol_new_ek);
        auth_db.run(
            "UPDATE user_pqc_keys SET key_version = 2, ml_kem_1024_pk_b64 = ? WHERE uid = ?",
            vec![text(&carol_new_pk), int(carol_old.uid)],
        );
        let c_req2 = create_request_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            carol_old.uid,
            &carol_new_kid,
            "reader",
            &holders,
            310,
        )
        .unwrap();
        assert_ne!(c_req2.id, c_req1.id);
        assert_eq!(c_req2.status, "pending");
        assert_eq!(c_req2.requester_kem_kid_hex, carol_new_kid);
        assert!(!c_req2.key_stale);
        let all_carol =
            list_requests_db(&auth_db, &tenant, &vol.0, carol_old.uid, false, None).unwrap();
        let old_row = all_carol.iter().find(|r| r.id == c_req1.id).unwrap();
        assert_eq!(old_row.status, "denied");
        assert_eq!(old_row.decided_by, Some(carol_old.uid));

        // 4. Service-token `can_write` (used by `deny`) MUST enforce `force_ro` (`sysroot_ro`) and
        //    `volumes_ro` / per-volume write scope!
        let mk_sa_caller = |scope: abi::auth_v2::RemoteScope| {
            let cred: crate::creds::Credential = serde_json::from_value(json!({
                "token": "tok-hash",
                "ns": "session.alice",
                "pid": 0,
                "uid": alice.uid,
                "gid": alice.uid,
                "groups": format!("[{}]", alice.uid),
                "umask": 0o022,
                "started": 100,
                "generation": null,
                "cloud_access": 0,
                "placement": json!({
                    "kind": "browser",
                    "instance_id": "inst-1",
                    "cgroup": "/user",
                    "scope": scope,
                })
                .to_string(),
                "owner": "inst:inst-1:alice",
            }))
            .unwrap();
            ApiCaller {
                uid: alice.uid,
                username: "alice2".into(),
                sa_principal: None,
                session_key: Some("alice".into()),
                scope: cred.scope(),
                cred: Some(cred),
            }
        };
        let mut ro_sys = abi::auth_v2::RemoteScope::full();
        ro_sys.sysroot_ro = true;
        let res_ro_sys =
            authorize_volume_caller_db(&auth_db, &mk_sa_caller(ro_sys), &vol.0, Some(&tenant))
                .unwrap();
        assert!(!res_ro_sys.can_write);
        assert!(!res_ro_sys.can_admin);

        let mut ro_vol = abi::auth_v2::RemoteScope::full();
        ro_vol.volumes_ro = true;
        let res_ro_vol =
            authorize_volume_caller_db(&auth_db, &mk_sa_caller(ro_vol), &vol.0, Some(&tenant))
                .unwrap();
        assert!(!res_ro_vol.can_write);
        assert!(!res_ro_vol.can_admin);

        let rw_full = abi::auth_v2::RemoteScope::full();
        let res_rw =
            authorize_volume_caller_db(&auth_db, &mk_sa_caller(rw_full), &vol.0, Some(&tenant))
                .unwrap();
        assert!(res_rw.can_write);
        assert!(res_rw.can_admin);

        // 5. H11: `reserve_approve_with_fresh_auth_db` re-verifies live session/token,
        //    `X-OS-Expected-Uid` (`409 cloud_session_changed`), and live admin IAM right inside
        //    the reservation transaction (never trusting stale pre-await booleans!).
        let req_h11 = create_request_db(
            &mut auth_db,
            &tenant,
            &vol.0,
            bob.uid,
            &bob.kem_kid_hex,
            "reader",
            &holders,
            300,
        )
        .unwrap();
        let sess_key = "sess-alice-h11";
        let now_live = auth::now();
        auth_db.run(
            "INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, 0)",
            vec![text(sess_key), int(alice.uid), int(now_live + 3600)],
        );
        // Mismatched `X-OS-Expected-Uid` -> 409 `cloud_session_changed`, leaving request pending.
        let wrong_uid_inputs = AuthInputs {
            proc_token: None,
            instance_id: None,
            key: Some(sess_key.into()),
            guest: None,
            expected_uid: Some(bob.uid),
        };
        let mismatch = reserve_approve_with_fresh_auth_db(
            &mut auth_db,
            &wrong_uid_inputs,
            &vol.0,
            Some(&tenant),
            &req_h11.id,
            &bob_wrap,
            now_live,
        )
        .unwrap_err();
        assert_eq!(mismatch.0, 409);
        assert_eq!(mismatch.1, "cloud_session_changed");

        // Matching `X-OS-Expected-Uid` succeeds with monotonic `attempt_seq == 1`.
        let good_inputs = AuthInputs {
            proc_token: None,
            instance_id: None,
            key: Some(sess_key.into()),
            guest: None,
            expected_uid: Some(alice.uid),
        };
        let (fresh_caller, h11_res1) = reserve_approve_with_fresh_auth_db(
            &mut auth_db,
            &good_inputs,
            &vol.0,
            Some(&tenant),
            &req_h11.id,
            &bob_wrap,
            now_live,
        )
        .unwrap();
        assert_eq!(fresh_caller.uid, alice.uid);
        assert_eq!(h11_res1.attempt_seq, 1);

        // Revert to pending and demote Alice from admin/owner -> 403 `forbidden`!
        revert_approving_to_pending_db(&mut auth_db, &tenant, &vol.0, &h11_res1);
        auth_db.run(
            "UPDATE org_members SET role = 'member' WHERE org_id = ? AND uid = ?",
            vec![text("org:beta"), int(alice.uid)],
        );
        let demoted = reserve_approve_with_fresh_auth_db(
            &mut auth_db,
            &good_inputs,
            &vol.0,
            Some(&tenant),
            &req_h11.id,
            &bob_wrap,
            now_live + 1,
        )
        .unwrap_err();
        assert_eq!(demoted.0, 403);

        // Restore admin role, then revoke Alice's session (simulating logout during body read /
        // revocation drain) -> 401 `unauthorized`!
        auth_db.run(
            "UPDATE org_members SET role = 'owner' WHERE org_id = ? AND uid = ?",
            vec![text("org:beta"), int(alice.uid)],
        );
        auth_db.run("DELETE FROM sessions WHERE key = ?", vec![text(sess_key)]);
        let logged_out = reserve_approve_with_fresh_auth_db(
            &mut auth_db,
            &good_inputs,
            &vol.0,
            Some(&tenant),
            &req_h11.id,
            &bob_wrap,
            now_live + 2,
        )
        .unwrap_err();
        assert_eq!(logged_out.0, 401);

        // Re-insert session and confirm retry advances `attempt_seq` monotonically to `2`!
        auth_db.run(
            "INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, 0)",
            vec![text(sess_key), int(alice.uid), int(now_live + 3600)],
        );
        let (_, h11_res2) = reserve_approve_with_fresh_auth_db(
            &mut auth_db,
            &good_inputs,
            &vol.0,
            Some(&tenant),
            &req_h11.id,
            &bob_wrap,
            now_live + 3,
        )
        .unwrap();
        assert_eq!(h11_res2.attempt_seq, 2);
    }
}
