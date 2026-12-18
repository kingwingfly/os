//! Multi-Sysroot Cloud & Organization/Namespace tenancy control plane (`#116` Track B Phase B1).
//!
//! Stored in the primary `OsAuthority` (`"filesystem"`) Durable Object SQLite alongside
//! `users`, `sessions`, and `credentials`, using idempotent
//! `CREATE TABLE IF NOT EXISTS` statements.
#[path = "catalog.rs"]
pub(crate) mod catalog;
#[path = "org_invites.rs"]
pub(crate) mod org_invites;
#[path = "publisher_keys.rs"]
pub(crate) mod publisher_keys;

use crate::{
    api::{self, Reply},
    auth,
    creds::{self, Credential},
    db::{Db, int, text},
};
use abi::{
    Errno,
    auth_v2::RemoteScope,
    remote_volume as w,
    sysroot::{
        DEFAULT_NS_SLUG, DEFAULT_SYSROOT_ID, NamespaceRecord, OrgMemberRecord, OrgRecord, OrgRole,
        SysrootBacking, SysrootRecord, valid_slug,
    },
};
use cowtree::VolumeId;
use os_cloud_iam::{
    iam::{IamEffect, resolve_posix_identity},
    tenancy::{
        BreakGlassReq, CreateGroupReq, CreateNamespaceReq, CreateOrgReq, CreateSysrootReq,
        DEFAULT_MAX_ORGS_PER_USER, ForkSysrootReq, GroupMemberReq, MAX_DISPLAY_NAME_LEN,
        OrgGroupRecord, OrgView, PatchOrgReq, SysrootClaimView, TransferOwnerReq,
        UpdateSysrootLabelsReq, UpsertMemberReq, cloudfs_do_name, cowfs_volume_id_for,
        is_reserved_org_slug, namespace_id_for, org_id_for, org_tenant_name, personal_namespace_id,
        personal_org_id, personal_org_slug, sysroot_id_for, validate_labels,
    },
};
use os_core::permissions::{Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use worker::*;

/// Synthetic supplementary GID granted on secondary `cloudfs` sysroot DOs to Organization
/// writers (`Owner`, `Admin`, `Member`), matching `/`, `/home`, and `/workspace` (`0:2000 0775`).
pub const ORG_WRITER_GID: u32 = 2000;

/// Worker-injected internal headers for secondary `cloudfs` sysroot DO routing.
/// Any client-supplied header starting with `x-os-internal-` is stripped at the Worker edge.
pub const HDR_INTERNAL_SYSROOT: &str = "X-OS-Internal-Sysroot";
pub const HDR_INTERNAL_CALLER: &str = "X-OS-Internal-Caller";
pub const HDR_INTERNAL_RO: &str = "X-OS-Internal-Ro";

/// Verified caller context passed from the Worker edge (after consulting `AUTHORITY("filesystem")`)
/// to an isolated secondary `cloudfs` sysroot Durable Object.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorizedSysroot {
    pub sysroot_id: String,
    pub generation: String,
    pub do_name: String,
    #[serde(default = "default_read_only")]
    pub read_only: bool,
    #[serde(default)]
    pub root_squashed: bool,
    pub credential: Option<Credential>,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub ns: String,
    /// Primary control-plane user ID (`users.id`) when authorized as a human user (H1 job reauth).
    #[serde(default)]
    pub cloud_uid: Option<u32>,
    /// Canonical service account principal (`serviceAccount:<org>:<slug>`) when authorized as an SA.
    #[serde(default)]
    pub sa_principal: Option<String>,
}

fn default_read_only() -> bool {
    true
}

/// Which cloud service gateway is requesting tenant authorization (`#116` Phase B2).
#[derive(Clone, Copy, Debug)]
pub enum TenantService<'a> {
    Volume { volume_id: Option<&'a str> },
    Cluster,
    Registry,
    Network,
}

/// Authorized tenant decision for `StorageVolume`, `ClusterState`, and `Registry` gateways.
#[derive(Clone, Debug)]
pub struct TenantGrant {
    pub tenant: String,
    pub force_ro: bool,
    pub admin: bool,
    pub volume_read: bool,
    pub volume_write: bool,
    pub volume_generation: Option<String>,
    #[allow(dead_code)]
    pub is_sysroot: bool,
    pub sysroot_id: Option<String>,
    /// True strictly when `root` (`uid == 0`, human, non-SA, non-node) targets a verified,
    /// non-revoked `official_public` `catalog_ddis` volume backed by an active cold-root
    /// delegation (Phase 3 `#134`). All `private`/`org` sysroots unconditionally get `false`.
    pub allow_public_unencrypted: bool,
}

const VOLUME_GRANTER_KEY_HISTORY_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_granter_key_history(tenant TEXT NOT NULL, dsa_kid_hex TEXT NOT NULL, uid INTEGER, user_id TEXT NOT NULL, principal_kind TEXT NOT NULL, ml_dsa_87_pk_b64 TEXT NOT NULL, revoked_at INTEGER NOT NULL, PRIMARY KEY(tenant, dsa_kid_hex))";
pub(crate) const RETIRED_ORG_SLUGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS retired_org_slugs(slug TEXT PRIMARY KEY, org_id TEXT NOT NULL, retired_at INTEGER NOT NULL)";

/// Create tenancy tables idempotently (preserving `SCHEMA_VERSION = "11"`).
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS orgs(id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, created_at INTEGER NOT NULL, is_personal INTEGER NOT NULL DEFAULT 0, owner_uid INTEGER, discoverable INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'active')",
    RETIRED_ORG_SLUGS_TABLE,
    "CREATE TABLE IF NOT EXISTS namespaces(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
    "CREATE INDEX IF NOT EXISTS namespaces_org ON namespaces(org_id)",
    "CREATE TABLE IF NOT EXISTS sysroots(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, namespace_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, backing TEXT NOT NULL, tenant TEXT, volume_id TEXT, image_ref TEXT, do_name TEXT, labels_json TEXT NOT NULL DEFAULT '{}', created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'ready', fork_op TEXT UNIQUE, source_id TEXT, source_revision TEXT, generation TEXT NOT NULL DEFAULT (lower(hex(randomblob(16)))), delete_actor TEXT, source_generation TEXT, catalog_id TEXT, expected_root_sha384 TEXT, oci_pin_verified INTEGER NOT NULL DEFAULT 0, oci_pin_error TEXT, UNIQUE(namespace_id, slug), UNIQUE(tenant, volume_id))",
    "CREATE INDEX IF NOT EXISTS sysroots_org ON sysroots(org_id, namespace_id)",
    "CREATE TABLE IF NOT EXISTS org_members(org_id TEXT NOT NULL, uid INTEGER NOT NULL, role TEXT NOT NULL, joined_at INTEGER NOT NULL, PRIMARY KEY(org_id, uid))",
    "CREATE INDEX IF NOT EXISTS org_members_uid ON org_members(uid)",
    "CREATE TABLE IF NOT EXISTS org_groups(gid_seq INTEGER PRIMARY KEY AUTOINCREMENT CHECK(gid_seq >= 0 AND gid_seq < 50000), id TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
    "CREATE TABLE IF NOT EXISTS org_group_members(group_id TEXT NOT NULL, uid INTEGER NOT NULL, source_kind TEXT NOT NULL DEFAULT 'manual', provider_id TEXT NOT NULL DEFAULT '', PRIMARY KEY(group_id, uid, source_kind, provider_id))",
    "CREATE TABLE IF NOT EXISTS cloud_config(k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    VOLUME_GRANTER_KEY_HISTORY_TABLE,
    crate::db::PENDING_VOLUME_REVOCATIONS_TABLE,
    crate::db::PENDING_VOLUME_REVOCATIONS_INDEX,
];

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    Ok(())
}

fn has_column(db: &Db, table: &str, col: &str) -> bool {
    #[derive(Deserialize)]
    struct ColRow {
        name: String,
    }
    db.rows::<ColRow>(&format!("PRAGMA table_info({table})"), vec![])
        .into_iter()
        .any(|c| c.name == col)
}

fn ensure_retired_org_slugs_table(db: &mut Db) {
    db.run(RETIRED_ORG_SLUGS_TABLE, vec![]);
}

pub(crate) fn is_retired_org_slug(db: &Db, slug: &str) -> bool {
    if !has_table(db, "retired_org_slugs") {
        return false;
    }
    !db.rows::<serde_json::Value>(
        "SELECT 1 FROM retired_org_slugs WHERE slug = ? LIMIT 1",
        vec![text(slug)],
    )
    .is_empty()
}

pub(crate) fn is_org_deleting(db: &Db, org_id: &str) -> bool {
    if !has_table(db, "orgs") || !has_column(db, "orgs", "state") {
        return false;
    }
    db.rows::<ConfigVal>(
        "SELECT state AS v FROM orgs WHERE id = ? LIMIT 1",
        vec![text(org_id)],
    )
    .pop()
    .is_some_and(|r| r.v == "deleting")
}

fn sync_org_owner_uid(db: &mut Db, org_id: &str, departed_uid: u32, current_owner_uid: Option<u32>) {
    if current_owner_uid == Some(departed_uid)
        && let Some(next_owner) = active_owner_uids(db, org_id).first().copied()
    {
        db.run(
            "UPDATE orgs SET owner_uid = ? WHERE id = ?",
            vec![int(next_owner), text(org_id)],
        );
    }
}

/// Idempotently initialize global `cloud_config` defaults and safely backfill missing personal
/// workspaces for pre-upgrade non-guest accounts.
/// Phase 2 (#133): `org:default`, `ns:default:default`, and `sr:default:default:default` are
/// retired and no longer seeded; every account receives its own isolated personal workspace via
/// [`provision_personal_workspace`].
pub fn ensure_bootstrap(db: &mut Db) {
    db.run(
        "INSERT OR IGNORE INTO cloud_config(k, v) VALUES('break_glass_disabled', '0')",
        vec![],
    );
    ensure_retired_org_slugs_table(db);
    if has_table(db, "users") && has_table(db, "orgs") {
        #[derive(Deserialize)]
        struct ExistingUser {
            id: u32,
            name: String,
        }
        let users = db.rows::<ExistingUser>("SELECT id, name FROM users ORDER BY id", vec![]);
        for u in users {
            if !is_guest_id(u.id) {
                let _ = provision_personal_workspace(db, u.id, &u.name);
            }
        }
    }
}

/// Idempotently provision an isolated personal workspace (`org:personal-{uid}`,
/// `ns:personal-{uid}:default`, `is_personal = 1`, `owner_uid = uid`, role `owner`) for a
/// non-guest cloud account. Does NOT seed a default `cloudfs` sysroot or join `org:default`.
///
/// Safety on upgraded catalogs: if an `orgs` row already occupies `org:personal-{uid}` or slug
/// `personal-{uid}` with `is_personal == 0` or a different `owner_uid` (or the slug is retired),
/// returns `false` WITHOUT modifying that row or granting `uid` membership!
pub fn provision_personal_workspace(db: &mut Db, uid: u32, username: &str) -> bool {
    if is_guest_id(uid)
        || !has_table(db, "orgs")
        || !has_table(db, "org_members")
        || !has_table(db, "namespaces")
    {
        return false;
    }
    #[derive(Deserialize)]
    struct ExistingOrgRow {
        id: String,
        is_personal: u8,
        owner_uid: Option<u32>,
    }
    let slug = personal_org_slug(uid);
    let org_id = personal_org_id(uid);
    let ns_id = personal_namespace_id(uid);
    if is_retired_org_slug(db, &slug) {
        return false;
    }
    let existing = db
        .rows::<ExistingOrgRow>(
            "SELECT id, is_personal, owner_uid FROM orgs WHERE id = ? OR slug = ? LIMIT 1",
            vec![text(&org_id), text(&slug)],
        )
        .pop();
    let now = auth::now();
    match existing {
        Some(row) => {
            if row.id != org_id || row.is_personal == 0 || row.owner_uid != Some(uid) {
                return false;
            }
        }
        None => {
            let label = username.trim();
            let raw_display = if label.is_empty() {
                format!("Personal Workspace ({uid})")
            } else {
                format!("{label}'s Workspace")
            };
            let display_name: String = raw_display.chars().take(MAX_DISPLAY_NAME_LEN).collect();
            db.run(
                "INSERT OR IGNORE INTO orgs(id, slug, display_name, created_at, is_personal, owner_uid, discoverable) \
                 VALUES(?, ?, ?, ?, 1, ?, 0)",
                vec![
                    text(&org_id),
                    text(&slug),
                    text(&display_name),
                    int(now),
                    int(uid),
                ],
            );
            let verified = db
                .rows::<ExistingOrgRow>(
                    "SELECT id, is_personal, owner_uid FROM orgs WHERE id = ? LIMIT 1",
                    vec![text(&org_id)],
                )
                .pop();
            let Some(row) = verified else {
                return false;
            };
            if row.id != org_id || row.is_personal == 0 || row.owner_uid != Some(uid) {
                return false;
            }
        }
    }
    db.run(
        "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, 'owner', ?)",
        vec![text(&org_id), int(uid), int(now)],
    );
    db.run(
        "INSERT OR IGNORE INTO namespaces(id, org_id, slug, display_name, created_at) \
         VALUES(?, ?, ?, 'default', ?)",
        vec![text(&ns_id), text(&org_id), text(DEFAULT_NS_SLUG), int(now)],
    );
    true
}

/// Parse `MAX_ORGS_PER_USER` env var. Defaults to `16` when unset; **fails closed** (`None`) on
/// any unparseable/invalid value (e.g. empty string, negative, non-numeric, overflow).
pub(crate) fn parse_max_orgs_per_user(raw: Option<&str>) -> Option<usize> {
    let Some(value) = raw else {
        return Some(DEFAULT_MAX_ORGS_PER_USER);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

pub(crate) fn max_orgs_per_user_from_env(env: &Env) -> Option<usize> {
    let raw = env.var("MAX_ORGS_PER_USER").ok().map(|v| v.to_string());
    parse_max_orgs_per_user(raw.as_deref())
}

pub(crate) fn check_owner_org_quota(
    db: &Db,
    uid: u32,
    max_orgs_per_user: Option<usize>,
) -> std::result::Result<(), Reply> {
    let Some(max_orgs) = max_orgs_per_user else {
        return Err(Reply::error(
            "Organization ownership grant disabled: invalid MAX_ORGS_PER_USER configuration",
            503,
        ));
    };
    let owned = count_owned_non_personal_orgs(db, uid);
    if owned >= max_orgs {
        return Err(Reply::error(
            &format!("Organization quota exceeded (max {max_orgs} owned organizations per user)"),
            403,
        ));
    }
    Ok(())
}

fn count_owned_non_personal_orgs(db: &Db, uid: u32) -> usize {
    #[derive(Deserialize)]
    struct CountRow {
        n: u64,
    }
    db.rows::<CountRow>(
        "SELECT COUNT(*) AS n FROM org_members m \
         JOIN orgs o ON o.id = m.org_id \
         WHERE m.uid = ? AND m.role = 'owner' AND o.is_personal = 0",
        vec![int(uid)],
    )
    .pop()
    .map(|r| r.n as usize)
    .unwrap_or(0)
}

#[derive(Deserialize)]
struct ConfigVal {
    v: String,
}

pub fn break_glass_disabled(db: &Db) -> bool {
    db.rows::<ConfigVal>(
        "SELECT v FROM cloud_config WHERE k = 'break_glass_disabled'",
        vec![],
    )
    .pop()
    .is_some_and(|r| r.v == "1")
}

pub fn set_break_glass_disabled(db: &mut Db, disabled: bool) {
    db.run(
        "INSERT INTO cloud_config(k, v) VALUES('break_glass_disabled', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        vec![text(if disabled { "1" } else { "0" })],
    );
}

#[derive(Deserialize)]
struct RoleRow {
    role: String,
}

pub fn member_role(db: &Db, org_id: &str, uid: u32) -> Option<OrgRole> {
    if is_guest_id(uid) {
        return None;
    }
    db.rows::<RoleRow>(
        "SELECT role FROM org_members WHERE org_id = ? AND uid = ?",
        vec![text(org_id), int(uid)],
    )
    .pop()
    .and_then(|r| OrgRole::parse(&r.role))
}

#[derive(Deserialize)]
struct UidRow {
    uid: u32,
}

/// True when `uid` is an active, unlocked, non-guest account that can actually authenticate into
/// and administer `org_id`. Excludes `uid == 0` when `break_glass_disabled` is set and root has
/// no active OIDC account binding for an enabled OIDC provider belonging to `org_id` (otherwise
/// root is rejected by `identity::org_login_allowed`).
pub(crate) fn is_usable_org_owner_uid(db: &Db, org_id: &str, uid: u32) -> bool {
    if is_guest_id(uid) || !db.user_by_id(uid).is_some_and(|(_, u)| !u.locked) {
        return false;
    }
    if uid == 0
        && break_glass_disabled(db)
        && !crate::identity::user_has_active_org_oidc_binding(db, org_id, 0)
    {
        return false;
    }
    true
}

/// Active, unlocked, usable, non-guest user IDs currently holding the `owner` role in `org_id`.
/// Excludes `uid == 0` when `break_glass_disabled` is set and root has no active OIDC account
/// binding for an enabled OIDC provider belonging to `org_id` (otherwise root is rejected by
/// `identity::org_login_allowed` and counting it would let the last usable owner depart).
pub(crate) fn active_owner_uids(db: &Db, org_id: &str) -> Vec<u32> {
    db.rows::<UidRow>(
        "SELECT uid FROM org_members WHERE org_id = ? AND role = 'owner' ORDER BY uid",
        vec![text(org_id)],
    )
    .into_iter()
    .filter(|row| is_usable_org_owner_uid(db, org_id, row.uid))
    .map(|r| r.uid)
    .collect()
}

/// Number of active unlocked owners remaining in `org_id` if `excluding_uid` ceases to be an owner.
fn remaining_active_owners(db: &Db, org_id: &str, excluding_uid: u32) -> usize {
    active_owner_uids(db, org_id)
        .into_iter()
        .filter(|&u| u != excluding_uid)
        .count()
}

pub(crate) fn is_digest_oci_claim(sr: &SysrootRecord) -> bool {
    sr.backing == SysrootBacking::Oci
        && sr.tenant.is_none()
        && sr.volume_id.is_none()
        && sr
            .image_ref
            .as_deref()
            .and_then(catalog::split_digest_pinned_oci_ref)
            .is_some()
}

/// Phase 3 R5/R6 (R4-H12 + R5-H7): Evaluate whether `scope` admits `sr` for **read / discovery**
/// (`write == false`) or **write / mutation** (`write == true`).
///
/// The `scope.registry_pull` digest-only OCI claim repository exception applies **strictly** to
/// read / discovery paths (`write == false`, e.g. `/api/cloud/context`, `GET` listing, `authorize_tenant`
/// read-only registry grant, and read-only `require_iam(..., false)`). Mutations (`DELETE`, `PATCH`,
/// and `require_iam(..., true)`) NEVER admit a `volume_id = None` digest claim solely via
/// `registry_pull` when `scope.volume_ids` is non-empty!
pub(crate) fn scope_matches_sysroot_read(scope: &RemoteScope, sr: &SysrootRecord) -> bool {
    scope_matches_sysroot_inner(scope, sr, false, false)
}

#[cfg(test)]
pub(crate) fn scope_matches_sysroot_write(scope: &RemoteScope, sr: &SysrootRecord) -> bool {
    scope_matches_sysroot_inner(scope, sr, true, false)
}

fn scope_matches_sysroot_inner(
    scope: &RemoteScope,
    sr: &SysrootRecord,
    write: bool,
    volume_pin_restricted: bool,
) -> bool {
    let oci_pull_ok = !write
        && sr.volume_id.is_none()
        && scope.registry_pull
        && is_digest_oci_claim(sr)
        && (scope.sysroot_id.as_deref() == Some(sr.id.as_str())
            || sr
                .image_ref
                .as_deref()
                .and_then(catalog::split_digest_pinned_oci_ref)
                .is_some_and(|(_, repo, _)| scope.allows_registry(&repo, false)));
    // Phase 3 R8 (`R7-H6`): When `volume_pin_restricted` is set (derived transport child whose
    // parent `volume_ids` pin was cleared, or legacy pre-R7 credential lacking pin provenance),
    // an empty `volume_ids` list is NEVER treated as an unrestricted wildcard.
    let effective_unpinned = scope.volume_ids.is_empty() && !volume_pin_restricted;
    let volume_ok = match sr.volume_id.as_deref() {
        Some(id) => effective_unpinned || scope.volume_ids.iter().any(|pin| pin == id),
        None => effective_unpinned || (!volume_pin_restricted && scope.cloud_fs) || oci_pull_ok,
    };
    scope.org_id.as_deref().is_none_or(|id| id == sr.org_id)
        && scope
            .namespace_id
            .as_deref()
            .is_none_or(|id| id == sr.namespace_id)
        && scope.sysroot_id.as_deref().is_none_or(|id| id == sr.id)
        && volume_ok
}

/// Phase 3 R5/R6 (R4-B1 + R4-H12 + R5-H10 + R5-M7): When a boot scope (or a derived read-only
/// single-volume Stage 1 child credential whose `registry_pull` was cleared during attenuation)
/// pins `scope.org_id` + `scope.sysroot_id` to a same-org active `ready` digest-only OCI sysroot
/// (`volume_id = None`) alongside an explicit strictly read-only companion volume (Cloud ESP in
/// `scope.volume_ids`), allow read-only `TenantService::Volume` and `/api/cloud/context`
/// resolution for that explicit companion volume without requiring `scope.registry_pull == true`.
///
/// When `scope.namespace_id` is pinned (`R5-M7`), BOTH the digest-only OCI claim and the mapped
/// companion sysroot (`target_ns_id = Some(ns)`) must reside in that exact namespace.
fn is_companion_ro_volume_for_digest_oci_claim(
    db: &Db,
    scope: &RemoteScope,
    org_id: &str,
    volume_id: &str,
    target_ns_id: Option<&str>,
) -> bool {
    if !scope.volumes
        || scope.org_id.as_deref() != Some(org_id)
        || !scope.volume_ids.iter().any(|v| v == volume_id)
        || !scope.is_volume_read_only(volume_id)
    {
        return false;
    }
    let Some(claim_sr) = scope
        .sysroot_id
        .as_deref()
        .and_then(|id| get_sysroot_by_id(db, id))
    else {
        return false;
    };
    if claim_sr.org_id != org_id || !is_digest_oci_claim(&claim_sr) {
        return false;
    }
    if let Some(pinned_ns) = scope.namespace_id.as_deref() {
        if claim_sr.namespace_id != pinned_ns {
            return false;
        }
        if target_ns_id != Some(pinned_ns) {
            return false;
        }
    }
    true
}

/// Authorize a `StorageVolume`, `ClusterState`, or `Registry` tenant shard (`u<uid>` or `org-<slug>`),
/// enforcing hybrid `policy_epoch` checks and live GCP-style IAM (including per-sysroot Governed Tags
/// and Explicit Deny when `volume_id` matches a registered `cowfs` sysroot).
fn scope_matches_resource_inner(
    scope: &RemoteScope,
    org: &str,
    namespace: Option<&str>,
    sysroot: Option<&str>,
    volume: Option<&str>,
    volume_pin_restricted: bool,
) -> bool {
    let effective_unpinned = scope.volume_ids.is_empty() && !volume_pin_restricted;
    let volume_ok = match volume {
        Some(id) => effective_unpinned || scope.volume_ids.iter().any(|pin| pin == id),
        None => effective_unpinned || (!volume_pin_restricted && scope.cloud_fs),
    };
    scope.org_id.as_deref().is_none_or(|id| id == org)
        && scope
            .namespace_id
            .as_deref()
            .is_none_or(|id| Some(id) == namespace)
        && scope
            .sysroot_id
            .as_deref()
            .is_none_or(|id| Some(id) == sysroot)
        && volume_ok
}

#[allow(clippy::too_many_arguments)]
pub fn authorize_tenant(
    db: &Db,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    scope: &mut RemoteScope,
    session_key: Option<&str>,
    asked_tenant: Option<&str>,
    allow_unrestricted_other_user: bool,
    service: TenantService<'_>,
) -> Option<TenantGrant> {
    authorize_tenant_at(
        db,
        cred_uid,
        is_node,
        sa_principal,
        scope,
        session_key,
        asked_tenant,
        allow_unrestricted_other_user,
        service,
        auth::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_tenant_with_trust_pin(
    db: &Db,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    scope: &mut RemoteScope,
    session_key: Option<&str>,
    asked_tenant: Option<&str>,
    allow_unrestricted_other_user: bool,
    service: TenantService<'_>,
    pinned_trust_sha384: Option<&str>,
    require_trust_pin: bool,
    allow_companion_ro: bool,
) -> Option<TenantGrant> {
    authorize_tenant_at_with_pin_opts(
        db,
        cred_uid,
        is_node,
        sa_principal,
        scope,
        session_key,
        asked_tenant,
        allow_unrestricted_other_user,
        service,
        pinned_trust_sha384,
        require_trust_pin,
        allow_companion_ro,
        auth::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_tenant_at(
    db: &Db,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    scope: &mut RemoteScope,
    session_key: Option<&str>,
    asked_tenant: Option<&str>,
    allow_unrestricted_other_user: bool,
    service: TenantService<'_>,
    now: u64,
) -> Option<TenantGrant> {
    authorize_tenant_at_with_pin_opts(
        db,
        cred_uid,
        is_node,
        sa_principal,
        scope,
        session_key,
        asked_tenant,
        allow_unrestricted_other_user,
        service,
        None,
        false,
        true,
        now,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_tenant_at_with_pin(
    db: &Db,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    scope: &mut RemoteScope,
    session_key: Option<&str>,
    asked_tenant: Option<&str>,
    allow_unrestricted_other_user: bool,
    service: TenantService<'_>,
    pinned_trust_sha384: Option<&str>,
    require_trust_pin: bool,
    now: u64,
) -> Option<TenantGrant> {
    authorize_tenant_at_with_pin_opts(
        db,
        cred_uid,
        is_node,
        sa_principal,
        scope,
        session_key,
        asked_tenant,
        allow_unrestricted_other_user,
        service,
        pinned_trust_sha384,
        require_trust_pin,
        true,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn authorize_tenant_at_with_pin_opts(
    db: &Db,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    scope: &mut RemoteScope,
    session_key: Option<&str>,
    asked_tenant: Option<&str>,
    allow_unrestricted_other_user: bool,
    service: TenantService<'_>,
    pinned_trust_sha384: Option<&str>,
    require_trust_pin: bool,
    allow_companion_ro: bool,
    now: u64,
) -> Option<TenantGrant> {
    if is_guest_id(cred_uid) {
        return None;
    }
    if !crate::iam::check_scope_policy_epoch(db, scope) {
        return None;
    }
    let asked_tenant = match asked_tenant {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            Some(trimmed)
        }
        None => None,
    };
    let tenant = if let Some(pinned_org) = scope.org_id.as_deref() {
        let slug = pinned_org.strip_prefix("org:")?;
        if !valid_slug(slug) {
            return None;
        }
        let org = get_org_by_slug(db, slug)?;
        let pinned_tenant = org_tenant_name(&org.slug);
        if let Some(asked) = asked_tenant
            && asked != pinned_tenant
        {
            return None;
        }
        pinned_tenant
    } else {
        asked_tenant
            .map(str::to_owned)
            .unwrap_or_else(|| format!("u{cred_uid}"))
    };

    let volume = match service {
        TenantService::Volume { volume_id } => {
            let id = volume_id?;
            if !abi::auth_v2::valid_id(id) || !scope.allows_volume(id, false) {
                return None;
            }
            Some(id)
        }
        _ => None,
    };
    // Phase 2 (#133): parameter kept as a conflict-free integration seam, always treated as `false`.
    let _ = allow_unrestricted_other_user;
    let hierarchy_pinned = scope.namespace_id.is_some() || scope.sysroot_id.is_some();
    if scope
        .ro_volume_ids
        .iter()
        .any(|r| !abi::auth_v2::valid_id(r))
    {
        return None;
    }
    let vol_pinned_ro = volume.is_some_and(|v| scope.ro_volume_ids.iter().any(|r| r == v));
    // Phase 2 (#133): `uid == 0` gets ZERO implicit admin bypass on personal or cross-user shards.
    let mut admin = false;
    let mut force_ro = scope.sysroot_ro || vol_pinned_ro;
    let mut volume_read = volume.is_some();
    let mut volume_write = volume_read && !scope.volumes_ro && !scope.sysroot_ro && !vol_pinned_ro;
    let mut volume_generation = None;
    let mut is_sysroot = false;
    let mut sysroot_id: Option<String> = None;
    let mut allow_public_unencrypted = false;
    if let Some(slug) = tenant.strip_prefix("org-") {
        let org = get_org_by_slug(db, slug)?;
        if !crate::identity::org_login_allowed(
            db,
            &org.id,
            slug,
            cred_uid,
            sa_principal,
            is_node,
            session_key,
        ) {
            return None;
        }
        let sr = match volume {
            Some(id) => get_sysroot_by_volume(db, &org.id, id).ok()?,
            None if matches!(service, TenantService::Registry) => scope
                .sysroot_id
                .as_deref()
                .and_then(|id| get_sysroot_by_id(db, id))
                .filter(|s| {
                    s.org_id == org.id
                        && s.backing == SysrootBacking::Oci
                        && s.tenant.is_none()
                        && s.volume_id.is_none()
                }),
            None => None,
        };
        let companion_ro_esp = allow_companion_ro
            && matches!(service, TenantService::Volume { .. })
            && volume.is_some_and(|v| {
                is_companion_ro_volume_for_digest_oci_claim(
                    db,
                    scope,
                    &org.id,
                    v,
                    sr.as_ref().map(|s| s.namespace_id.as_str()),
                )
            });
        let used_companion_exception = if let Some(sr) = sr.as_ref() {
            if scope_matches_sysroot_read(scope, sr) {
                false
            } else if companion_ro_esp {
                true
            } else {
                return None;
            }
        } else if volume.is_some_and(|v| v.starts_with("sr_")) {
            return None;
        } else if hierarchy_pinned {
            if companion_ro_esp {
                true
            } else {
                return None;
            }
        } else {
            false
        };
        if used_companion_exception {
            // Phase 3 R7 (`R6-H4`): Always validate the pinned source digest-only OCI claim
            // (`scope.sysroot_id`) against live trust anchor (`pinned_trust_sha384` +
            // `require_trust_pin`) AND live local pin status (`oci_pin_verified == 1`, no
            // `oci_pin_error`), failing closed even if `catalog_id` is absent!
            let claim_id = scope.sysroot_id.as_deref()?;
            if !catalog::verify_oci_sysroot_claim_active_for_grant(
                db,
                claim_id,
                &org.id,
                cred_uid,
                is_node,
                sa_principal,
                session_key,
                scope.org_id.as_deref(),
                pinned_trust_sha384,
                require_trust_pin,
                now,
            ) {
                return None;
            }
            if has_column(db, "sysroots", "oci_pin_verified")
                && has_column(db, "sysroots", "oci_pin_error")
                && db
                    .rows::<serde_json::Value>(
                        "SELECT 1 FROM sysroots \
                         WHERE id = ? AND org_id = ? AND state = 'ready' \
                           AND oci_pin_verified = 1 AND oci_pin_error IS NULL LIMIT 1",
                        vec![text(claim_id), text(&org.id)],
                    )
                    .is_empty()
            {
                return None;
            }
            volume_write = false;
            force_ro = true;
        }
        let res = sr.as_ref().map_or(org.id.as_str(), |s| s.id.as_str());
        let kind = match service {
            TenantService::Volume { .. } if sr.is_some() => "sysroot",
            TenantService::Volume { .. } => "volume",
            TenantService::Cluster => "cluster",
            TenantService::Registry => "registry",
            TenantService::Network => "org",
        };
        let check = |permission| {
            crate::iam::check_tenant_permission(
                db,
                &org.id,
                slug,
                res,
                Some(kind),
                sr.as_ref().map(|s| s.backing.as_str()),
                cred_uid,
                sa_principal,
                permission,
            )
        };
        match service {
            TenantService::Volume { .. } => {
                let (read, write) = if sr.is_some() {
                    (
                        check("sysroot.roots.mount_ro").allowed
                            && check("volume.read").effect != IamEffect::Deny,
                        check("sysroot.roots.mount_rw").allowed
                            && check("volume.write").effect != IamEffect::Deny,
                    )
                } else {
                    (check("volume.read").allowed, check("volume.write").allowed)
                };
                volume_read &= read;
                volume_write &= write;
                if let Some(sr) = &sr {
                    // Phase 3 R2 H4: Re-verify source catalog DDI non-revocation, active
                    // cold-root delegation (for `official_public`), active independent consumer
                    // pin (for `private`/`org`), and cross-workspace source visibility on every
                    // mount/volume grant for `SysrootBacking::Oci` claims.
                    if sr.backing == SysrootBacking::Oci
                        && !catalog::verify_oci_sysroot_claim_active_for_grant(
                            db,
                            &sr.id,
                            &sr.org_id,
                            cred_uid,
                            is_node,
                            sa_principal,
                            session_key,
                            scope.org_id.as_deref(),
                            pinned_trust_sha384,
                            require_trust_pin,
                            now,
                        )
                    {
                        return None;
                    }
                    volume_generation = Some(sysroot_generation(db, &sr.id)?);
                    is_sysroot = matches!(sr.backing, SysrootBacking::Cowfs | SysrootBacking::Oci);
                    sysroot_id = Some(sr.id.clone());
                }
                if !volume_read && !volume_write {
                    return None;
                }
                allow_public_unencrypted = catalog::volume_allows_public_unencrypted(
                    db,
                    &tenant,
                    volume,
                    sysroot_id.as_deref(),
                    cred_uid,
                    sa_principal,
                    is_node,
                    None,
                    now,
                );
                force_ro |= !volume_write;
                admin = !is_node && check("volume.admin").allowed;
            }
            TenantService::Cluster => {
                scope.cluster_read &= check("cluster.read").allowed;
                scope.cluster_watch &= check("cluster.watch").allowed;
                scope.cluster_write &= check("cluster.write").allowed;
                scope.cluster_lease &= check("cluster.lease").allowed;
                scope.cluster_compact &= check("cluster.compact").allowed;
                admin = !is_node && check("cluster.admin").allowed;
            }
            TenantService::Registry => {
                // Phase 3 R4 H4: A registry credential explicitly pinned to a digest-only OCI
                // sysroot claim is strictly read-only and narrowed to that claim's single repo.
                if let Some(claim_sr) = sr.as_ref() {
                    let (_, claim_repo, _) = claim_sr
                        .image_ref
                        .as_deref()
                        .and_then(catalog::split_digest_pinned_oci_ref)?;
                    if !scope.allows_registry(&claim_repo, false) {
                        return None;
                    }
                    scope.registry_repos = vec![claim_repo];
                    scope.registry_push = false;
                    force_ro = true;
                }
                scope.registry_pull &= check("registry.pull").allowed;
                // Phase 3 R4 H4: Re-verify active catalog/delegation/pin/visibility state here
                // only when the credential targets a specific digest-only OCI sysroot claim
                // (`scope.sysroot_id`); unpinned credentials are filtered strictly per target
                // manifest digest / claim holder at read time so one revoked claim never blocks
                // healthy sibling claims, ordinary pulls, or unrelated repositories.
                if scope.registry_pull
                    && !catalog::verify_registry_pull_digest_claims_active(
                        db,
                        &org.id,
                        scope,
                        None,
                        None,
                        &[],
                        cred_uid,
                        is_node,
                        sa_principal,
                        session_key,
                        None,
                        false,
                        now,
                    )
                {
                    scope.registry_pull = false;
                }
                scope.registry_push &= check("registry.push").allowed;
                admin = !is_node && check("registry.admin").allowed;
            }
            TenantService::Network => {
                if !check("relay.use").allowed {
                    return None;
                }
                admin = false;
            }
        }
    } else if sa_principal.is_some() || hierarchy_pinned || tenant != format!("u{cred_uid}") {
        return None;
    }
    if force_ro {
        scope.cluster_write = false;
        scope.cluster_lease = false;
        scope.cluster_compact = false;
        scope.registry_push = false;
        scope.volumes_ro = true;
        admin = false;
    }
    if matches!(service, TenantService::Cluster) && !scope.has_cluster()
        || matches!(service, TenantService::Registry)
            && !scope.registry_pull
            && !scope.registry_push
    {
        return None;
    }
    if let Some(id) = volume {
        scope.volume_ids = vec![id.to_owned()];
        if vol_pinned_ro {
            scope.ro_volume_ids = vec![id.to_owned()];
        } else {
            scope.ro_volume_ids.clear();
        }
    }
    Some(TenantGrant {
        tenant,
        admin,
        force_ro,
        volume_read,
        volume_write,
        volume_generation,
        is_sysroot,
        sysroot_id,
        allow_public_unencrypted,
    })
}

/// Canonical validated active ML-KEM-1024 + ML-DSA-87 public key identity for a user or SA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedPqcKey {
    pub uid: u32,
    pub user_id: String,
    pub principal_kind: &'static str,
    pub key_version: u32,
    pub ml_kem_1024_pk_b64: String,
    pub kem_kid_hex: String,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub sa_kid: Option<String>,
}

fn has_table(db: &Db, name: &str) -> bool {
    !db.rows::<ConfigVal>(
        "SELECT name AS v FROM sqlite_master WHERE type='table' AND name = ?",
        vec![text(name)],
    )
    .is_empty()
}

pub(crate) fn parse_pqc_key_pair(
    ml_kem_1024_pk_b64: &str,
    ml_dsa_87_pk_b64: &str,
) -> Option<(String, String)> {
    let kem_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
        ml_kem_1024_pk_b64,
        "ml_kem_1024_pk_b64",
    )
    .ok()?;
    let dsa_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        ml_dsa_87_pk_b64,
        "ml_dsa_87_pk_b64",
    )
    .ok()?;
    Some((
        pqc_auth::volume_key_id_hex(&kem_pk),
        pqc_auth::volume_key_id_hex(&dsa_pk),
    ))
}

pub(crate) fn extract_sa_jwk_dsa_pk_b64(public_jwk_str: &str) -> Option<(String, String)> {
    let jwk: pqc_auth::SaPublicJwk = serde_json::from_str(public_jwk_str).ok()?;
    if jwk.kty != pqc_auth::SA_JWK_KTY || jwk.alg != pqc_auth::SA_JWK_ALG {
        return None;
    }
    let dsa_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &jwk.pub_b64,
        "public_jwk.pub",
    )
    .ok()?;
    Some((jwk.pub_b64, pqc_auth::volume_key_id_hex(&dsa_pk)))
}

pub(crate) fn user_active_pqc_key(db: &Db, uid: u32) -> Option<ResolvedPqcKey> {
    if is_guest_id(uid) {
        return None;
    }
    let (_, u) = db.user_by_id(uid)?;
    if u.locked {
        return None;
    }
    let k = db.user_pqc_keys(uid)?;
    if k.keyless {
        return None;
    }
    let kem_b64 = k.ml_kem_1024_pk_b64?;
    let dsa_b64 = k.ml_dsa_87_pk_b64?;
    let (kem_kid_hex, dsa_kid_hex) = parse_pqc_key_pair(&kem_b64, &dsa_b64)?;
    Some(ResolvedPqcKey {
        uid,
        user_id: k.user_id,
        principal_kind: "user",
        key_version: k.key_version,
        ml_kem_1024_pk_b64: kem_b64,
        kem_kid_hex,
        ml_dsa_87_pk_b64: dsa_b64,
        dsa_kid_hex,
        sa_kid: None,
    })
}

pub(crate) fn user_pqc_key_any_lock(db: &Db, uid: u32) -> Option<ResolvedPqcKey> {
    if is_guest_id(uid) {
        return None;
    }
    let k = db.user_pqc_keys(uid)?;
    if k.keyless {
        return None;
    }
    let kem_b64 = k.ml_kem_1024_pk_b64?;
    let dsa_b64 = k.ml_dsa_87_pk_b64?;
    let (kem_kid_hex, dsa_kid_hex) = parse_pqc_key_pair(&kem_b64, &dsa_b64)?;
    Some(ResolvedPqcKey {
        uid,
        user_id: k.user_id,
        principal_kind: "user",
        key_version: k.key_version,
        ml_kem_1024_pk_b64: kem_b64,
        kem_kid_hex,
        ml_dsa_87_pk_b64: dsa_b64,
        dsa_kid_hex,
        sa_kid: None,
    })
}

#[derive(Deserialize)]
struct SaDirRow {
    id: String,
    org_id: String,
    slug: String,
    posix_uid: u32,
    disabled: u8,
}

#[derive(Deserialize)]
struct SaKeyDirRow {
    kid: String,
    public_jwk: String,
    kem_public_key_b64: String,
    expires_at: Option<u64>,
    revoked: u8,
}

pub(crate) fn sa_pqc_keys(
    db: &Db,
    sa_id: &str,
    include_disabled: bool,
    include_revoked_or_expired: bool,
) -> Vec<ResolvedPqcKey> {
    if !has_table(db, "service_accounts") || !has_table(db, "service_account_keys") {
        return Vec::new();
    }
    let Some(sa) = db
        .rows::<SaDirRow>(
            "SELECT id, org_id, slug, posix_uid, disabled FROM service_accounts WHERE id = ?",
            vec![text(sa_id)],
        )
        .pop()
    else {
        return Vec::new();
    };
    if sa.disabled != 0 && !include_disabled {
        return Vec::new();
    }
    let Some(org_slug) = sa.org_id.strip_prefix("org:") else {
        return Vec::new();
    };
    let principal = format!("serviceAccount:{org_slug}:{}", sa.slug);
    let now = auth::now();
    let rows = db.rows::<SaKeyDirRow>(
        "SELECT kid, public_jwk, kem_public_key_b64, expires_at, revoked \
         FROM service_account_keys WHERE sa_id = ? ORDER BY created_at DESC",
        vec![text(&sa.id)],
    );
    let mut out = Vec::new();
    for r in rows {
        if !include_revoked_or_expired
            && (r.revoked != 0 || r.expires_at.is_some_and(|exp| exp <= now))
        {
            continue;
        }
        if r.kem_public_key_b64.is_empty() {
            continue;
        }
        let Some((dsa_b64, dsa_kid_hex)) = extract_sa_jwk_dsa_pk_b64(&r.public_jwk) else {
            continue;
        };
        let Ok(kem_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &r.kem_public_key_b64,
            "kem_public_key_b64",
        ) else {
            continue;
        };
        let kem_kid_hex = pqc_auth::volume_key_id_hex(&kem_pk);
        out.push(ResolvedPqcKey {
            uid: sa.posix_uid,
            user_id: principal.clone(),
            principal_kind: "service_account",
            key_version: 1,
            ml_kem_1024_pk_b64: r.kem_public_key_b64,
            kem_kid_hex,
            ml_dsa_87_pk_b64: dsa_b64,
            dsa_kid_hex,
            sa_kid: Some(r.kid),
        });
    }
    out
}

pub(crate) fn sa_pqc_key_by_kid(db: &Db, sa_id: &str, kid: &str) -> Option<ResolvedPqcKey> {
    sa_pqc_keys(db, sa_id, true, true)
        .into_iter()
        .find(|k| k.sa_kid.as_deref() == Some(kid))
}

pub(crate) fn resolve_caller_pqc_keys(
    db: &Db,
    cred: &Credential,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<crate::storage_do::CallerPqcKey>,
) {
    if cred.is_node() || cred.is_bootstrap() {
        return (None, None, None, Vec::new());
    }
    let resolved = if let Some(sa_id) = cred.sa_id() {
        sa_pqc_keys(db, &sa_id, false, false)
    } else {
        user_active_pqc_key(db, cred.uid).into_iter().collect()
    };
    let caller_keys: Vec<crate::storage_do::CallerPqcKey> = resolved
        .into_iter()
        .map(|k| crate::storage_do::CallerPqcKey {
            kem_kid_hex: k.kem_kid_hex,
            dsa_kid_hex: k.dsa_kid_hex,
            ml_dsa_87_pk_b64: k.ml_dsa_87_pk_b64,
        })
        .collect();
    if let Some(first) = caller_keys.first() {
        (
            Some(first.kem_kid_hex.clone()),
            Some(first.dsa_kid_hex.clone()),
            Some(first.ml_dsa_87_pk_b64.clone()),
            caller_keys,
        )
    } else {
        (None, None, None, Vec::new())
    }
}

pub(crate) fn record_granter_key_history(
    db: &mut Db,
    tenant: &str,
    uid: Option<u32>,
    user_id: &str,
    principal_kind: &str,
    ml_dsa_87_pk_b64: &str,
    dsa_kid_hex: &str,
) {
    db.run(VOLUME_GRANTER_KEY_HISTORY_TABLE, vec![]);
    db.run(
        "INSERT OR IGNORE INTO volume_granter_key_history(tenant, dsa_kid_hex, uid, user_id, principal_kind, ml_dsa_87_pk_b64, revoked_at) \
         VALUES(?, ?, ?, ?, ?, ?, ?)",
        vec![
            text(tenant),
            text(dsa_kid_hex),
            uid.map(i64::from).into(),
            text(user_id),
            text(principal_kind),
            text(ml_dsa_87_pk_b64),
            int(auth::now()),
        ],
    );
}

pub(crate) fn record_resolved_keys_history(db: &mut Db, tenant: &str, keys: &[ResolvedPqcKey]) {
    for k in keys {
        record_granter_key_history(
            db,
            tenant,
            Some(k.uid),
            &k.user_id,
            k.principal_kind,
            &k.ml_dsa_87_pk_b64,
            &k.dsa_kid_hex,
        );
    }
}

pub(crate) fn user_org_tenants(db: &Db, uid: u32) -> Vec<String> {
    use std::collections::BTreeSet;
    if !has_table(db, "orgs") {
        return Vec::new();
    }
    let mut slugs = BTreeSet::new();
    if has_table(db, "org_members") {
        for r in db.rows::<ConfigVal>(
            "SELECT o.slug AS v FROM orgs o JOIN org_members m ON m.org_id = o.id WHERE m.uid = ?",
            vec![int(uid)],
        ) {
            slugs.insert(r.v);
        }
    }
    if has_table(db, "org_groups") && has_table(db, "org_group_members") {
        for r in db.rows::<ConfigVal>(
            "SELECT o.slug AS v FROM orgs o \
             JOIN org_groups g ON g.org_id = o.id \
             JOIN org_group_members gm ON gm.group_id = g.id \
             WHERE gm.uid = ?",
            vec![int(uid)],
        ) {
            slugs.insert(r.v);
        }
    }
    if has_table(db, "iam_bindings") {
        let user_principal = format!("user:{}", db.username(uid));
        for r in db.rows::<ConfigVal>(
            "SELECT o.slug AS v FROM orgs o \
             JOIN iam_bindings b ON b.org_id = o.id \
             WHERE b.principal = ? OR b.principal = 'allUsers'",
            vec![text(&user_principal)],
        ) {
            slugs.insert(r.v);
        }
    }
    slugs.into_iter().map(|s| org_tenant_name(&s)).collect()
}

pub(crate) fn principal_can_write_volume(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    sr: Option<&SysrootRecord>,
    uid: u32,
    sa_principal: Option<&str>,
) -> bool {
    let res = sr.map_or(org_id, |s| s.id.as_str());
    let kind = if sr.is_some() { "sysroot" } else { "volume" };
    let check = |permission| {
        crate::iam::check_tenant_permission(
            db,
            org_id,
            org_slug,
            res,
            Some(kind),
            sr.map(|s| s.backing.as_str()),
            uid,
            sa_principal,
            permission,
        )
    };
    if sr.is_some() {
        check("sysroot.roots.mount_rw").allowed && check("volume.write").effect != IamEffect::Deny
    } else {
        check("volume.write").allowed
    }
}

pub(crate) fn principal_can_write_tenant_volume(
    db: &Db,
    tenant: &str,
    volume: &str,
    uid: u32,
    sa_principal: Option<&str>,
) -> bool {
    let Some(sa) = sa_principal else {
        return user_can_write_tenant_volume(db, uid, tenant, volume);
    };
    if !abi::auth_v2::valid_id(volume) {
        return false;
    }
    let Some(slug) = tenant.strip_prefix("org-") else {
        return false;
    };
    let Some(org) = get_org_by_slug(db, slug) else {
        return false;
    };
    let Ok(sr) = get_sysroot_by_volume(db, &org.id, volume) else {
        return false;
    };
    if sr.is_none() && volume.starts_with("sr_") {
        return false;
    }
    principal_can_write_volume(db, &org.id, slug, sr.as_ref(), uid, Some(sa))
}

pub(crate) fn user_can_write_tenant_volume(db: &Db, uid: u32, tenant: &str, volume: &str) -> bool {
    if is_guest_id(uid) || !abi::auth_v2::valid_id(volume) {
        return false;
    }
    if tenant == format!("u{uid}") {
        return true;
    }
    let Some(slug) = tenant.strip_prefix("org-") else {
        return false;
    };
    let Some(org) = get_org_by_slug(db, slug) else {
        return false;
    };
    let Ok(sr) = get_sysroot_by_volume(db, &org.id, volume) else {
        return false;
    };
    if sr.is_none() && volume.starts_with("sr_") {
        return false;
    }
    principal_can_write_volume(db, &org.id, slug, sr.as_ref(), uid, None)
}

pub(crate) fn principal_has_volume_access(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    sr: Option<&SysrootRecord>,
    uid: u32,
    sa_principal: Option<&str>,
) -> bool {
    let res = sr.map_or(org_id, |s| s.id.as_str());
    let kind = if sr.is_some() { "sysroot" } else { "volume" };
    let check = |permission| {
        crate::iam::check_tenant_permission(
            db,
            org_id,
            org_slug,
            res,
            Some(kind),
            sr.map(|s| s.backing.as_str()),
            uid,
            sa_principal,
            permission,
        )
    };
    if sr.is_some() {
        (check("sysroot.roots.mount_ro").allowed && check("volume.read").effect != IamEffect::Deny)
            || (check("sysroot.roots.mount_rw").allowed
                && check("volume.write").effect != IamEffect::Deny)
    } else {
        check("volume.read").allowed || check("volume.write").allowed
    }
}

/// Resolve a tenant's active authorized non-keyless members' PQC keys for `volume`, plus
/// signing-only (`ML-DSA-87`) historical/revoked granter keys for pre-revocation wrap verification.
pub(crate) fn list_volume_member_keys(
    db: &Db,
    tenant: &str,
    volume: &str,
) -> Option<crate::pack_gateway::VolumeMembersKeysResponse> {
    use crate::pack_gateway::{VolumeGranterKey, VolumeMemberKey, VolumeMembersKeysResponse};
    use std::collections::HashSet;

    if !abi::auth_v2::valid_id(volume) {
        return None;
    }
    let mut members = Vec::new();
    let mut granters = Vec::new();
    let mut seen_kem = HashSet::new();
    let mut seen_dsa = HashSet::new();
    let mut push_active = |k: ResolvedPqcKey| {
        if seen_dsa.insert(k.dsa_kid_hex.clone()) {
            granters.push(VolumeGranterKey {
                uid: Some(k.uid),
                user_id: k.user_id.clone(),
                principal_kind: k.principal_kind.to_owned(),
                ml_dsa_87_pk_b64: k.ml_dsa_87_pk_b64.clone(),
                dsa_kid_hex: k.dsa_kid_hex.clone(),
                active: true,
            });
        }
        if seen_kem.insert(k.kem_kid_hex.clone()) {
            members.push(VolumeMemberKey {
                uid: k.uid,
                user_id: k.user_id,
                principal_kind: k.principal_kind.to_owned(),
                key_version: k.key_version,
                ml_kem_1024_pk_b64: k.ml_kem_1024_pk_b64,
                kem_kid_hex: k.kem_kid_hex,
                ml_dsa_87_pk_b64: k.ml_dsa_87_pk_b64,
                dsa_kid_hex: k.dsa_kid_hex,
                sa_kid: k.sa_kid,
            });
        }
    };

    if let Some(slug) = tenant.strip_prefix("org-") {
        let org = get_org_by_slug(db, slug)?;
        let sr = get_sysroot_by_volume(db, &org.id, volume).ok()?;
        if sr.is_none() && volume.starts_with("sr_") {
            return None;
        }
        let mut candidate_uids = std::collections::BTreeSet::new();
        for row in db.rows::<UidRow>(
            "SELECT uid FROM org_members WHERE org_id = ? ORDER BY uid",
            vec![text(&org.id)],
        ) {
            candidate_uids.insert(row.uid);
        }
        if has_table(db, "org_groups") && has_table(db, "org_group_members") {
            for row in db.rows::<UidRow>(
                "SELECT DISTINCT gm.uid FROM org_group_members gm \
                 JOIN org_groups g ON g.id = gm.group_id WHERE g.org_id = ?",
                vec![text(&org.id)],
            ) {
                candidate_uids.insert(row.uid);
            }
        }
        if has_table(db, "iam_bindings") {
            let mut has_all_users = false;
            for row in db.rows::<ConfigVal>(
                "SELECT DISTINCT principal AS v FROM iam_bindings WHERE org_id = ?",
                vec![text(&org.id)],
            ) {
                if row.v == "allUsers" {
                    has_all_users = true;
                } else if let Some(uname) = row.v.strip_prefix("user:")
                    && let Some(u) = db.user(uname)
                {
                    candidate_uids.insert(u.id);
                }
            }
            if has_all_users && has_table(db, "user_pqc_keys") {
                for row in db.rows::<UidRow>(
                    "SELECT uid FROM user_pqc_keys WHERE keyless = 0 AND ml_kem_1024_pk_b64 IS NOT NULL",
                    vec![],
                ) {
                    candidate_uids.insert(row.uid);
                }
            }
        }
        for uid in candidate_uids {
            if principal_has_volume_access(db, &org.id, slug, sr.as_ref(), uid, None)
                && let Some(k) = user_active_pqc_key(db, uid)
            {
                push_active(k);
            }
        }
        if has_table(db, "service_accounts") && has_table(db, "service_account_keys") {
            let sas = db.rows::<SaDirRow>(
                "SELECT id, org_id, slug, posix_uid, disabled FROM service_accounts WHERE org_id = ? AND disabled = 0 ORDER BY posix_uid",
                vec![text(&org.id)],
            );
            for sa in sas {
                let principal = format!("serviceAccount:{slug}:{}", sa.slug);
                if principal_has_volume_access(
                    db,
                    &org.id,
                    slug,
                    sr.as_ref(),
                    sa.posix_uid,
                    Some(&principal),
                ) {
                    for k in sa_pqc_keys(db, &sa.id, false, false) {
                        push_active(k);
                    }
                }
            }
            #[derive(Deserialize)]
            struct InactiveSaKeyRow {
                slug: String,
                posix_uid: u32,
                public_jwk: String,
            }
            let now = auth::now();
            // Include revoked keys, disabled SA keys, AND naturally expired SA signing keys
            // (`active: false`) so remaining recipients can still verify historical `DekWrapV2`s.
            let inactive_sa_keys = db.rows::<InactiveSaKeyRow>(
                "SELECT s.slug, s.posix_uid, k.public_jwk \
                 FROM service_account_keys k JOIN service_accounts s ON s.id = k.sa_id \
                 WHERE k.org_id = ? AND (k.revoked != 0 OR s.disabled != 0 OR (k.expires_at IS NOT NULL AND k.expires_at <= ?)) \
                 ORDER BY k.created_at DESC",
                vec![text(&org.id), int(now)],
            );
            for r in inactive_sa_keys {
                if let Some((dsa_b64, dsa_kid_hex)) = extract_sa_jwk_dsa_pk_b64(&r.public_jwk)
                    && seen_dsa.insert(dsa_kid_hex.clone())
                {
                    granters.push(VolumeGranterKey {
                        uid: Some(r.posix_uid),
                        user_id: format!("serviceAccount:{slug}:{}", r.slug),
                        principal_kind: "service_account".to_owned(),
                        ml_dsa_87_pk_b64: dsa_b64,
                        dsa_kid_hex,
                        active: false,
                    });
                }
            }
        }
    } else {
        let uid_str = tenant.strip_prefix('u')?;
        let uid: u32 = uid_str.parse().ok()?;
        if let Some(k) = user_active_pqc_key(db, uid) {
            push_active(k);
        }
    }

    if has_table(db, "volume_granter_key_history") {
        #[derive(Deserialize)]
        struct HistRow {
            dsa_kid_hex: String,
            uid: Option<u32>,
            user_id: String,
            principal_kind: String,
            ml_dsa_87_pk_b64: String,
        }
        for h in db.rows::<HistRow>(
            "SELECT dsa_kid_hex, uid, user_id, principal_kind, ml_dsa_87_pk_b64 \
             FROM volume_granter_key_history WHERE tenant = ? ORDER BY revoked_at DESC",
            vec![text(tenant)],
        ) {
            if seen_dsa.insert(h.dsa_kid_hex.clone()) {
                granters.push(VolumeGranterKey {
                    uid: h.uid,
                    user_id: h.user_id,
                    principal_kind: h.principal_kind,
                    ml_dsa_87_pk_b64: h.ml_dsa_87_pk_b64,
                    dsa_kid_hex: h.dsa_kid_hex,
                    active: false,
                });
            }
        }
    }

    Some(VolumeMembersKeysResponse {
        volume: volume.to_owned(),
        tenant: tenant.to_owned(),
        members,
        granters,
    })
}

/// Resolve a canonical IAM principal (`user:<name>` or `serviceAccount:<org>:<slug>`) to its
/// `(uid, sa_principal, keys)`. Non-canonical `sa:<org>:<slug>` strings are strictly ignored.
#[cfg(test)]
pub(crate) fn principal_pqc_keys(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    principal: &str,
) -> Option<(u32, Option<String>, Vec<ResolvedPqcKey>)> {
    if let Some(uname) = principal.strip_prefix("user:") {
        let u = db.user(uname)?;
        let keys: Vec<_> = user_pqc_key_any_lock(db, u.id).into_iter().collect();
        return Some((u.id, None, keys));
    }
    if let Some(rest) = principal.strip_prefix("serviceAccount:") {
        let (p_org, p_slug) = rest.split_once(':')?;
        if p_org != org_slug || !has_table(db, "service_accounts") {
            return None;
        }
        let sa = db
            .rows::<SaDirRow>(
                "SELECT id, org_id, slug, posix_uid, disabled FROM service_accounts WHERE org_id = ? AND slug = ?",
                vec![text(org_id), text(p_slug)],
            )
            .pop()?;
        let keys = sa_pqc_keys(db, &sa.id, true, false);
        return Some((sa.posix_uid, Some(principal.to_owned()), keys));
    }
    None
}

/// One exact per-volume (or non-excluded org-wide) revocation produced when effective IAM access
/// transitions strictly from `allowed -> denied`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LostVolumeRevocation {
    pub volume_id: Option<String>,
    pub exclude_volume_ids: Vec<String>,
    pub revoked_recipient_kids: Vec<String>,
}

#[derive(Clone, Debug)]
struct CandidatePrincipal {
    uid: u32,
    sa_principal: Option<String>,
    keys: Vec<ResolvedPqcKey>,
}

#[derive(Clone, Debug)]
struct SnapshotEntry {
    cand: CandidatePrincipal,
    before_generic: bool,
    before_srs: Vec<(String, bool)>,
}

/// Pre-mutation snapshot of effective per-volume IAM access for all affected principals in an org.
#[derive(Clone, Debug)]
pub(crate) struct OrgVolumeAccessSnapshot {
    org_id: String,
    org_slug: String,
    all_sysroot_volume_ids: Vec<String>,
    scoped_sysroots: Vec<SysrootRecord>,
    check_generic: bool,
    entries: Vec<SnapshotEntry>,
}

fn expand_iam_principals_to_candidates(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    specs: &[String],
) -> Vec<CandidatePrincipal> {
    use std::collections::BTreeSet;
    let mut uids = BTreeSet::new();
    let mut sa_slugs = BTreeSet::new();
    for raw in specs {
        let spec = raw.trim();
        if let Some(uname) = spec.strip_prefix("user:") {
            if let Some(u) = db.user(uname) {
                uids.insert(u.id);
            }
        } else if let Some(rest) = spec.strip_prefix("serviceAccount:") {
            if let Some((p_org, p_slug)) = rest.split_once(':')
                && p_org == org_slug
            {
                sa_slugs.insert(p_slug.to_owned());
            }
        } else if let Some(rest) = spec.strip_prefix("group:") {
            if let Some((p_org, g_slug)) = rest.split_once(':')
                && p_org == org_slug
                && has_table(db, "org_groups")
                && has_table(db, "org_group_members")
            {
                for row in db.rows::<UidRow>(
                    "SELECT DISTINCT gm.uid FROM org_group_members gm \
                     JOIN org_groups g ON g.id = gm.group_id \
                     WHERE g.org_id = ? AND g.slug = ?",
                    vec![text(org_id), text(g_slug)],
                ) {
                    uids.insert(row.uid);
                }
            }
        } else if spec == "allOrgMembers" {
            if has_table(db, "org_members") {
                for row in db.rows::<UidRow>(
                    "SELECT DISTINCT uid FROM org_members WHERE org_id = ?",
                    vec![text(org_id)],
                ) {
                    uids.insert(row.uid);
                }
            }
        } else if spec == "allUsers" || spec == "*" {
            if has_table(db, "user_pqc_keys") {
                for row in db.rows::<UidRow>(
                    "SELECT DISTINCT uid FROM user_pqc_keys WHERE keyless = 0 AND ml_kem_1024_pk_b64 IS NOT NULL",
                    vec![],
                ) {
                    uids.insert(row.uid);
                }
            }
            if has_table(db, "service_accounts") {
                for row in db.rows::<ConfigVal>(
                    "SELECT slug AS v FROM service_accounts WHERE org_id = ?",
                    vec![text(org_id)],
                ) {
                    sa_slugs.insert(row.v);
                }
            }
        }
    }
    let mut out = Vec::new();
    for uid in uids {
        if let Some(k) = user_pqc_key_any_lock(db, uid) {
            out.push(CandidatePrincipal {
                uid,
                sa_principal: None,
                keys: vec![k],
            });
        }
    }
    if has_table(db, "service_accounts") && has_table(db, "service_account_keys") {
        for slug in sa_slugs {
            if let Some(sa) = db
                .rows::<SaDirRow>(
                    "SELECT id, org_id, slug, posix_uid, disabled FROM service_accounts WHERE org_id = ? AND slug = ?",
                    vec![text(org_id), text(&slug)],
                )
                .pop()
            {
                let keys = sa_pqc_keys(db, &sa.id, true, false);
                if !keys.is_empty() {
                    out.push(CandidatePrincipal {
                        uid: sa.posix_uid,
                        sa_principal: Some(format!("serviceAccount:{org_slug}:{}", sa.slug)),
                        keys,
                    });
                }
            }
        }
    }
    out
}

fn build_org_volume_access_snapshot(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: Option<&str>,
    candidates: Vec<CandidatePrincipal>,
) -> OrgVolumeAccessSnapshot {
    use std::collections::BTreeSet;
    let mut all_sysroots = Vec::new();
    let mut all_sr_vol_set = BTreeSet::new();
    if has_table(db, "sysroots") {
        for row in db.rows::<ConfigVal>(
            "SELECT id AS v FROM sysroots WHERE org_id = ? AND volume_id IS NOT NULL ORDER BY id",
            vec![text(org_id)],
        ) {
            if let Some(sr) = lookup_sysroot(db, &row.v, true)
                && let Some(ref vid) = sr.volume_id
            {
                all_sr_vol_set.insert(vid.clone());
                all_sysroots.push(sr);
            }
        }
    }
    let (check_generic, scoped_sysroots) = match resource_id {
        Some(res) if res.starts_with("sr:") => (
            false,
            all_sysroots.into_iter().filter(|s| s.id == res).collect(),
        ),
        Some(res) if res.starts_with("ns:") => (
            false,
            all_sysroots
                .into_iter()
                .filter(|s| s.namespace_id == res)
                .collect(),
        ),
        _ => (true, all_sysroots),
    };
    let mut entries = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let before_generic = check_generic
            && principal_has_volume_access(
                db,
                org_id,
                org_slug,
                None,
                cand.uid,
                cand.sa_principal.as_deref(),
            );
        let mut before_srs = Vec::with_capacity(scoped_sysroots.len());
        for sr in &scoped_sysroots {
            if let Some(ref vid) = sr.volume_id {
                let allowed = principal_has_volume_access(
                    db,
                    org_id,
                    org_slug,
                    Some(sr),
                    cand.uid,
                    cand.sa_principal.as_deref(),
                );
                before_srs.push((vid.clone(), allowed));
            }
        }
        entries.push(SnapshotEntry {
            cand,
            before_generic,
            before_srs,
        });
    }
    OrgVolumeAccessSnapshot {
        org_id: org_id.to_owned(),
        org_slug: org_slug.to_owned(),
        all_sysroot_volume_ids: all_sr_vol_set.into_iter().collect(),
        scoped_sysroots,
        check_generic,
        entries,
    }
}

/// Snapshot effective per-volume IAM access BEFORE an IAM mutation affecting `principal_specs`
/// (`user:*`, canonical `serviceAccount:<org>:<slug>`, `group:<org>:<slug>`, `allOrgMembers`,
/// `allUsers`, `*`).
pub(crate) fn snapshot_org_volume_access(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: Option<&str>,
    principal_specs: &[String],
) -> OrgVolumeAccessSnapshot {
    let candidates = expand_iam_principals_to_candidates(db, org_id, org_slug, principal_specs);
    build_org_volume_access_snapshot(db, org_id, org_slug, resource_id, candidates)
}

/// Snapshot effective per-volume IAM access BEFORE a single human user's org/group membership change.
pub(crate) fn snapshot_org_user_volume_access(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    uid: u32,
) -> OrgVolumeAccessSnapshot {
    let candidates = user_pqc_key_any_lock(db, uid)
        .map(|k| {
            vec![CandidatePrincipal {
                uid,
                sa_principal: None,
                keys: vec![k],
            }]
        })
        .unwrap_or_default();
    build_org_volume_access_snapshot(db, org_id, org_slug, None, candidates)
}

/// Diff effective per-volume access AFTER an IAM mutation against `snapshot`, emitting revocations
/// strictly where access transitioned `allowed -> denied` (never revoking on sysroots with a
/// retained direct grant), recording historical `ML-DSA-87` granter keys, and persisting durable
/// `pending_volume_revocations` outbox rows inside the caller's active SQLite transaction.
pub(crate) fn try_diff_and_enqueue_volume_revocations(
    db: &mut Db,
    snapshot: OrgVolumeAccessSnapshot,
) -> std::result::Result<Vec<LostVolumeRevocation>, String> {
    use std::collections::BTreeSet;
    let tenant = org_tenant_name(&snapshot.org_slug);
    let mut grouped: BTreeMap<(Option<String>, Vec<String>), BTreeSet<String>> = BTreeMap::new();
    let mut generic_lost_srs: BTreeMap<Vec<String>, BTreeSet<String>> = BTreeMap::new();
    for SnapshotEntry {
        cand,
        before_generic,
        before_srs,
    } in snapshot.entries
    {
        if cand.keys.is_empty() {
            continue;
        }
        let generic_lost = snapshot.check_generic
            && before_generic
            && !principal_has_volume_access(
                db,
                &snapshot.org_id,
                &snapshot.org_slug,
                None,
                cand.uid,
                cand.sa_principal.as_deref(),
            );
        let mut lost_srs = BTreeSet::new();
        for (sr, (vid, before_allowed)) in snapshot.scoped_sysroots.iter().zip(before_srs.iter()) {
            if *before_allowed
                && !principal_has_volume_access(
                    db,
                    &snapshot.org_id,
                    &snapshot.org_slug,
                    Some(sr),
                    cand.uid,
                    cand.sa_principal.as_deref(),
                )
            {
                lost_srs.insert(vid.clone());
            }
        }
        if !generic_lost && lost_srs.is_empty() {
            continue;
        }
        record_resolved_keys_history(db, &tenant, &cand.keys);
        if generic_lost {
            // Exclude every catalog sysroot that did NOT transition `allowed -> denied` (including
            // any sysroot where this principal retains a direct grant!).
            let exclude: Vec<String> = snapshot
                .all_sysroot_volume_ids
                .iter()
                .filter(|vid| !lost_srs.contains(*vid))
                .cloned()
                .collect();
            generic_lost_srs
                .entry(exclude.clone())
                .or_default()
                .extend(lost_srs.iter().cloned());
            let slot = grouped.entry((None, exclude)).or_default();
            for k in &cand.keys {
                slot.insert(k.kem_kid_hex.clone());
            }
        } else {
            for vid in lost_srs {
                let slot = grouped.entry((Some(vid), Vec::new())).or_default();
                for k in &cand.keys {
                    slot.insert(k.kem_kid_hex.clone());
                }
            }
        }
    }
    let out: Vec<LostVolumeRevocation> = grouped
        .into_iter()
        .map(|((volume_id, exclude_volume_ids), kids)| LostVolumeRevocation {
            volume_id,
            exclude_volume_ids,
            revoked_recipient_kids: kids.into_iter().collect(),
        })
        .collect();
    let make_cmd = |volume_id: Option<VolumeId>,
                    exclude_volume_ids: Vec<VolumeId>,
                    exclude_sysroot_prefix: bool,
                    kids: Vec<String>| crate::storage_do::RevokeMemberKeysCmd {
        tenant: tenant.clone(),
        volume_id,
        exclude_volume_ids,
        exclude_sysroot_prefix,
        revoked_recipient_kids: kids,
        reason: crate::storage_do::RevocationReason::MemberRemoved,
        replacement_recipient_kid: None,
        handoffs: Vec::new(),
        handoff_granter_dsa_pks_b64: Vec::new(),
        expected_staged_handoffs: Vec::new(),
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: false,
    };
    // Pre-plan every outbox row BEFORE inserting so an oversized non-`sr_` exclusion list aborts
    // cleanly without leaving partial rows or silently dropping a revocation.
    let mut planned: Vec<(Option<String>, Vec<String>)> = Vec::new();
    for t in &out {
        let primary = make_cmd(
            t.volume_id.as_ref().map(|v| VolumeId(v.clone())),
            t.exclude_volume_ids
                .iter()
                .map(|v| VolumeId(v.clone()))
                .collect(),
            false,
            t.revoked_recipient_kids.clone(),
        );
        match plan_pending_revoke_cmd_rows(&primary) {
            Ok(rows) => planned.push((t.volume_id.clone(), rows)),
            Err(primary_err) if t.volume_id.is_none() && t.exclude_volume_ids.iter().any(|v| v.starts_with("sr_")) => {
                // Rewrite oversized `sr_*` exclusion list into a compact `exclude_sysroot_prefix`
                // generic sweep plus explicit per-volume rows for each `sr_*` that lost access.
                let non_sr_exclude: Vec<VolumeId> = t
                    .exclude_volume_ids
                    .iter()
                    .filter(|v| !v.starts_with("sr_"))
                    .map(|v| VolumeId(v.clone()))
                    .collect();
                let generic_cmd = make_cmd(
                    None,
                    non_sr_exclude,
                    true,
                    t.revoked_recipient_kids.clone(),
                );
                let generic_rows = plan_pending_revoke_cmd_rows(&generic_cmd)
                    .map_err(|_| primary_err)?;
                planned.push((None, generic_rows));
                if let Some(lost_sr_set) = generic_lost_srs.get(&t.exclude_volume_ids) {
                    for sr_vid in lost_sr_set.iter().filter(|v| v.starts_with("sr_")) {
                        let sr_cmd = make_cmd(
                            Some(VolumeId(sr_vid.clone())),
                            Vec::new(),
                            false,
                            t.revoked_recipient_kids.clone(),
                        );
                        let sr_rows = plan_pending_revoke_cmd_rows(&sr_cmd)?;
                        planned.push((Some(sr_vid.clone()), sr_rows));
                    }
                }
            }
            Err(err) => return Err(err),
        }
    }
    for (vol_id, rows) in &planned {
        insert_planned_pending_revocation_rows(db, &tenant, vol_id.as_deref(), rows);
    }
    Ok(out)
}

/// Diff effective per-volume access AFTER an IAM mutation against `snapshot` and persist durable
/// `pending_volume_revocations` outbox rows inside the caller's active SQLite transaction.
/// Aborts the enclosing SQLite transaction via [`crate::db::abort_transaction`] if planning fails
/// so an IAM revocation can never commit silently with dropped volume revocations.
pub(crate) fn diff_and_enqueue_volume_revocations(
    db: &mut Db,
    snapshot: OrgVolumeAccessSnapshot,
) -> Vec<LostVolumeRevocation> {
    match try_diff_and_enqueue_volume_revocations(db, snapshot) {
        Ok(out) => out,
        Err(err) => {
            crate::db::abort_transaction(&err);
            Vec::new()
        }
    }
}

/// Durable transactional outbox row persisted in `OsAuthority` SQLite (`pending_volume_revocations`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub(crate) struct PendingVolumeRevocationRow {
    pub id: String,
    pub payload_json: String,
}

fn ensure_pending_revocations_table(db: &mut Db) {
    db.run(crate::db::PENDING_VOLUME_REVOCATIONS_TABLE, vec![]);
    db.run(crate::db::PENDING_VOLUME_REVOCATIONS_INDEX, vec![]);
}

/// Maximum serialized JSON byte length permitted for a single `pending_volume_revocations`
/// SQLite row (1 MiB safety budget well under Cloudflare Durable Objects SQL row limits).
pub(crate) const MAX_PENDING_REVOCATION_ROW_BYTES: usize = 1_048_576;

fn volume_writer_policy_for(
    db: &Db,
    tenant: &str,
    volume_id: &str,
    rotating_uid: u32,
    replacement_kem_kid: &str,
) -> crate::storage_do::VolumeWriterPolicy {
    use std::collections::BTreeSet;
    let caller_can_write =
        principal_can_write_tenant_volume(db, tenant, volume_id, rotating_uid, None);
    let mut kids = BTreeSet::new();
    if caller_can_write && w::is_valid_key_id_hex(replacement_kem_kid) {
        kids.insert(replacement_kem_kid.to_owned());
    }
    if let Some(dir) = list_volume_member_keys(db, tenant, volume_id) {
        for m in dir.members {
            let is_self = m.principal_kind == "user" && m.uid == rotating_uid;
            if is_self {
                continue;
            }
            let sa_principal =
                (m.principal_kind == "service_account").then_some(m.user_id.as_str());
            if principal_can_write_tenant_volume(db, tenant, volume_id, m.uid, sa_principal) {
                kids.insert(m.kem_kid_hex);
            }
        }
    }
    crate::storage_do::VolumeWriterPolicy {
        caller_can_write,
        writer_recipient_kids: kids.into_iter().collect(),
    }
}

/// Snapshot per-tenant active writer key IDs using `principal_can_write_tenant_volume` (matching
/// `assemble_rotation_volumes_response`) so `IdentityRotation` stale/missing handoff fallback
/// retains `pending_rotation_handoff = 1` whenever zero remaining active wraps belong to a writer.
pub(crate) fn compute_rotation_writer_policy(
    db: &Db,
    tenant: &str,
    rotating_uid: u32,
    personal_tenant: &str,
    replacement_kem_kid: &str,
) -> crate::storage_do::RotationWriterPolicy {
    use std::collections::{BTreeMap, BTreeSet};
    if tenant == personal_tenant {
        let mut kids = Vec::new();
        if w::is_valid_key_id_hex(replacement_kem_kid) {
            kids.push(replacement_kem_kid.to_owned());
        }
        return crate::storage_do::RotationWriterPolicy {
            default_policy: crate::storage_do::VolumeWriterPolicy {
                caller_can_write: true,
                writer_recipient_kids: kids,
            },
            default_applies_to_sysroots: true,
            per_volume: BTreeMap::new(),
        };
    }
    let Some(slug) = tenant.strip_prefix("org-") else {
        return crate::storage_do::RotationWriterPolicy::default();
    };
    let Some(org) = get_org_by_slug(db, slug) else {
        return crate::storage_do::RotationWriterPolicy::default();
    };
    let mut sr_vols = BTreeSet::new();
    if has_table(db, "sysroots") {
        for row in db.rows::<ConfigVal>(
            "SELECT volume_id AS v FROM sysroots WHERE org_id = ? AND volume_id IS NOT NULL ORDER BY volume_id",
            vec![text(&org.id)],
        ) {
            if abi::auth_v2::valid_id(&row.v) {
                sr_vols.insert(row.v);
            }
        }
    }
    let mut probe = "generic".to_owned();
    let mut suffix = 0u64;
    while sr_vols.contains(&probe) {
        suffix += 1;
        probe = format!("generic-{suffix}");
    }
    let default_policy =
        volume_writer_policy_for(db, tenant, &probe, rotating_uid, replacement_kem_kid);
    let empty_policy = crate::storage_do::VolumeWriterPolicy::default();
    let mut per_volume = BTreeMap::new();
    for vid in sr_vols {
        let p = volume_writer_policy_for(db, tenant, &vid, rotating_uid, replacement_kem_kid);
        let needs_override = if vid.starts_with("sr_") {
            p != empty_policy
        } else {
            p != default_policy
        };
        if needs_override {
            per_volume.insert(vid, p);
        }
    }
    crate::storage_do::RotationWriterPolicy {
        default_policy,
        default_applies_to_sysroots: false,
        per_volume,
    }
}

/// Plan one or more serialized `RevokeMemberKeysCmd` JSON rows, strictly bounded to
/// `<= MAX_PENDING_REVOCATION_ROW_BYTES` (1 MiB) each.
///
/// - If inline `cmd.handoffs` alone pushes the outbox row over 1 MiB, returns `Err` so
///   `POST /api/cloud-auth/rotate-identity` responds with HTTP `413` instructing the client to
///   pre-stage via `POST /api/cloud-auth/rotation-handoffs`.
/// - If `cmd.expected_staged_handoffs` causes the row to exceed 1 MiB, splits it deterministically
///   across leading `defer_tenant_sweep = true` rows followed by the final `defer_tenant_sweep = false`
///   row so sibling chunks' staged rows are preserved until the final tenant sweep.
pub(crate) fn plan_pending_revoke_cmd_rows(
    cmd: &crate::storage_do::RevokeMemberKeysCmd,
) -> std::result::Result<Vec<String>, String> {
    use std::collections::HashSet;
    let mut dedup = Vec::with_capacity(cmd.revoked_recipient_kids.len());
    let mut seen = HashSet::with_capacity(cmd.revoked_recipient_kids.len());
    for kid in &cmd.revoked_recipient_kids {
        if w::is_valid_key_id_hex(kid) && seen.insert(kid.as_str()) {
            dedup.push(kid.clone());
        }
    }
    if dedup.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut kid_start = 0usize;
    let mut idx = 0usize;
    while kid_start < dedup.len() {
        let mut kid_end = (kid_start + w::MAX_REVOKED_RECIPIENT_KIDS).min(dedup.len());
        if idx > 0 {
            let payload_json = loop {
                let tail_cmd = crate::storage_do::RevokeMemberKeysCmd {
                    tenant: cmd.tenant.clone(),
                    volume_id: cmd.volume_id.clone(),
                    exclude_volume_ids: cmd.exclude_volume_ids.clone(),
                    exclude_sysroot_prefix: cmd.exclude_sysroot_prefix,
                    revoked_recipient_kids: dedup[kid_start..kid_end].to_vec(),
                    reason: cmd.reason,
                    replacement_recipient_kid: cmd.replacement_recipient_kid.clone(),
                    handoffs: Vec::new(),
                    handoff_granter_dsa_pks_b64: Vec::new(),
                    expected_staged_handoffs: Vec::new(),
                    sole_writer_volume_ids: Vec::new(),
                    writer_policy: None,
                    defer_tenant_sweep: false,
                };
                let s = serde_json::to_string(&tail_cmd)
                    .map_err(|_| "Failed to serialize pending volume revocation".to_string())?;
                if s.len() <= MAX_PENDING_REVOCATION_ROW_BYTES {
                    break s;
                }
                let span = kid_end - kid_start;
                if span <= 1 {
                    return Err(
                        "Pending volume revocation row exceeds 1 MiB DO SQL limit".to_string(),
                    );
                }
                kid_end = kid_start + (span / 2).max(1);
            };
            out.push(payload_json);
            kid_start = kid_end;
            idx += 1;
            continue;
        }
        let (full_cmd, ready_full_json) = loop {
            let candidate = crate::storage_do::RevokeMemberKeysCmd {
                tenant: cmd.tenant.clone(),
                volume_id: cmd.volume_id.clone(),
                exclude_volume_ids: cmd.exclude_volume_ids.clone(),
                exclude_sysroot_prefix: cmd.exclude_sysroot_prefix,
                revoked_recipient_kids: dedup[kid_start..kid_end].to_vec(),
                reason: cmd.reason,
                replacement_recipient_kid: cmd.replacement_recipient_kid.clone(),
                handoffs: cmd.handoffs.clone(),
                handoff_granter_dsa_pks_b64: cmd.handoff_granter_dsa_pks_b64.clone(),
                expected_staged_handoffs: cmd.expected_staged_handoffs.clone(),
                sole_writer_volume_ids: cmd.sole_writer_volume_ids.clone(),
                writer_policy: cmd.writer_policy.clone(),
                defer_tenant_sweep: cmd.defer_tenant_sweep,
            };
            let full_json = serde_json::to_string(&candidate)
                .map_err(|_| "Failed to serialize pending volume revocation".to_string())?;
            if full_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES {
                break (candidate, Some(full_json));
            }
            let mut base = candidate.clone();
            base.expected_staged_handoffs = Vec::new();
            let base_json = serde_json::to_string(&base)
                .map_err(|_| "Failed to serialize pending volume revocation".to_string())?;
            if base_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES {
                break (candidate, None);
            }
            let span = kid_end - kid_start;
            if span <= 1 {
                if !cmd.handoffs.is_empty() {
                    return Err(
                        "Inline volume_handoffs batch exceeds 1 MiB outbox row limit; pre-stage handoffs via POST /api/cloud-auth/rotation-handoffs"
                            .to_string(),
                    );
                }
                return Err("Pending volume revocation row exceeds 1 MiB DO SQL limit".to_string());
            }
            kid_end = kid_start + (span / 2).max(1);
        };
        if let Some(full_json) = ready_full_json {
            out.push(full_json);
            kid_start = kid_end;
            idx += 1;
            continue;
        }
        let chunk = &dedup[kid_start..kid_end];
        let mut final_base = full_cmd;
        final_base.expected_staged_handoffs = Vec::new();
        let final_base_json = serde_json::to_string(&final_base)
            .map_err(|_| "Failed to serialize pending volume revocation".to_string())?;
        if cmd.expected_staged_handoffs.is_empty() {
            return Err("Pending volume revocation row exceeds 1 MiB DO SQL limit".to_string());
        }
        let shell_base = crate::storage_do::RevokeMemberKeysCmd {
            tenant: cmd.tenant.clone(),
            volume_id: cmd.volume_id.clone(),
            exclude_volume_ids: cmd.exclude_volume_ids.clone(),
            exclude_sysroot_prefix: cmd.exclude_sysroot_prefix,
            revoked_recipient_kids: chunk.to_vec(),
            reason: cmd.reason,
            replacement_recipient_kid: cmd.replacement_recipient_kid.clone(),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: cmd.handoff_granter_dsa_pks_b64.clone(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: true,
        };
        let shell_base_len = serde_json::to_string(&shell_base)
            .map_err(|_| "Failed to serialize staged revocation chunk".to_string())?
            .len();
        // `,"expected_staged_handoffs":[]` adds 30 bytes when the Vec transitions from empty.
        let staged_field_overhead = 32usize;
        let shell_overhead = shell_base_len.saturating_add(staged_field_overhead);
        let final_overhead = final_base_json.len().saturating_add(staged_field_overhead);
        if shell_overhead >= MAX_PENDING_REVOCATION_ROW_BYTES {
            return Err(
                "Pending volume revocation envelope exceeds 1 MiB DO SQL limit".to_string(),
            );
        }
        let mut item_lens = Vec::with_capacity(cmd.expected_staged_handoffs.len());
        for d in &cmd.expected_staged_handoffs {
            let len = serde_json::to_string(d)
                .map_err(|_| "Failed to serialize staged handoff digest".to_string())?
                .len();
            item_lens.push(len);
        }
        let total = cmd.expected_staged_handoffs.len();
        let mut start = 0usize;
        let mut emitted_final = false;
        while start < total {
            let rem_bytes: usize = item_lens[start..].iter().map(|l| l + 1).sum();
            if final_overhead.saturating_add(rem_bytes) <= MAX_PENDING_REVOCATION_ROW_BYTES {
                let mut tail_final = final_base.clone();
                tail_final.expected_staged_handoffs =
                    cmd.expected_staged_handoffs[start..].to_vec();
                let tail_json = serde_json::to_string(&tail_final)
                    .map_err(|_| "Failed to serialize pending volume revocation".to_string())?;
                if tail_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES {
                    out.push(tail_json);
                    emitted_final = true;
                    break;
                }
            }
            let budget = MAX_PENDING_REVOCATION_ROW_BYTES - shell_overhead;
            let mut end = start;
            let mut acc = 0usize;
            while end < total {
                let add = item_lens[end] + usize::from(end > start);
                if acc.saturating_add(add) > budget {
                    break;
                }
                acc += add;
                end += 1;
            }
            if end == start {
                end = start + 1;
            }
            loop {
                let mut part_cmd = shell_base.clone();
                part_cmd.expected_staged_handoffs =
                    cmd.expected_staged_handoffs[start..end].to_vec();
                let part_json = serde_json::to_string(&part_cmd)
                    .map_err(|_| "Failed to serialize staged revocation chunk".to_string())?;
                if part_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES {
                    out.push(part_json);
                    break;
                }
                if end - start <= 1 {
                    return Err(
                        "Single staged handoff digest exceeds 1 MiB DO SQL limit".to_string(),
                    );
                }
                end -= 1;
            }
            start = end;
        }
        if !emitted_final {
            out.push(final_base_json);
        }
        kid_start = kid_end;
        idx += 1;
    }
    Ok(out)
}

/// Insert pre-planned `<= 1 MiB` outbox rows inside the caller's active SQLite transaction with
/// deterministic lexicographic IDs (`rev-<batch>-<seq:06>`) so leading `defer_tenant_sweep = true`
/// chunks always drain strictly before the final tenant sweep row.
pub(crate) fn insert_planned_pending_revocation_rows(
    db: &mut Db,
    tenant: &str,
    volume_id: Option<&str>,
    rows: &[String],
) -> Vec<String> {
    if rows.is_empty() {
        return Vec::new();
    }
    ensure_pending_revocations_table(db);
    let now = auth::now();
    let batch_tok = auth::random_token();
    let mut ids = Vec::with_capacity(rows.len());
    for (seq, payload_json) in rows.iter().enumerate() {
        debug_assert!(payload_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES);
        if payload_json.len() > MAX_PENDING_REVOCATION_ROW_BYTES {
            continue;
        }
        let id = format!("rev-{batch_tok}-{seq:06}");
        db.run(
            "INSERT INTO pending_volume_revocations(id, tenant, volume_id, payload_json, created_at) \
             VALUES(?, ?, ?, ?, ?)",
            vec![
                text(&id),
                text(tenant),
                volume_id.into(),
                text(payload_json),
                int(now),
            ],
        );
        ids.push(id);
    }
    ids
}

/// Fallible single-command enqueue helper enforcing the 1 MiB per-row DO SQL limit.
#[cfg(test)]
pub(crate) fn try_enqueue_pending_revoke_cmd(
    db: &mut Db,
    cmd: &crate::storage_do::RevokeMemberKeysCmd,
) -> std::result::Result<Vec<String>, String> {
    let rows = plan_pending_revoke_cmd_rows(cmd)?;
    Ok(insert_planned_pending_revocation_rows(
        db,
        &cmd.tenant,
        cmd.volume_id.as_ref().map(|v| v.0.as_str()),
        &rows,
    ))
}

pub(crate) fn try_enqueue_member_removed_revocations(
    db: &mut Db,
    tenant: &str,
    targets: &[LostVolumeRevocation],
) -> std::result::Result<Vec<String>, String> {
    let mut planned: Vec<(Option<String>, Vec<String>)> = Vec::with_capacity(targets.len());
    for t in targets {
        let cmd = crate::storage_do::RevokeMemberKeysCmd {
            tenant: tenant.to_owned(),
            volume_id: t.volume_id.as_ref().map(|v| VolumeId(v.clone())),
            exclude_volume_ids: t
                .exclude_volume_ids
                .iter()
                .map(|v| VolumeId(v.clone()))
                .collect(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: t.revoked_recipient_kids.clone(),
            reason: crate::storage_do::RevocationReason::MemberRemoved,
            replacement_recipient_kid: None,
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        };
        let rows = plan_pending_revoke_cmd_rows(&cmd)?;
        planned.push((t.volume_id.clone(), rows));
    }
    let mut ids = Vec::new();
    for (vol_id, rows) in &planned {
        ids.extend(insert_planned_pending_revocation_rows(
            db,
            tenant,
            vol_id.as_deref(),
            rows,
        ));
    }
    Ok(ids)
}

pub(crate) fn enqueue_member_removed_revocations(
    db: &mut Db,
    tenant: &str,
    targets: &[LostVolumeRevocation],
) -> Vec<String> {
    match try_enqueue_member_removed_revocations(db, tenant, targets) {
        Ok(ids) => ids,
        Err(err) => {
            crate::db::abort_transaction(&err);
            Vec::new()
        }
    }
}

pub(crate) fn enqueue_tenant_member_removed_kids(
    db: &mut Db,
    tenant: &str,
    kids: &[String],
) -> Vec<String> {
    if kids.is_empty() {
        return Vec::new();
    }
    enqueue_member_removed_revocations(
        db,
        tenant,
        &[LostVolumeRevocation {
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            revoked_recipient_kids: kids.to_vec(),
        }],
    )
}

pub(crate) fn list_pending_volume_revocations(
    db: &Db,
    tenant: &str,
    volume_id: Option<&str>,
) -> Vec<PendingVolumeRevocationRow> {
    if !has_table(db, "pending_volume_revocations") {
        return Vec::new();
    }
    if let Some(vid) = volume_id {
        db.rows::<PendingVolumeRevocationRow>(
            "SELECT id, payload_json FROM pending_volume_revocations \
             WHERE tenant = ?1 AND (volume_id IS NULL OR volume_id = ?2) \
             ORDER BY created_at ASC, id ASC",
            vec![text(tenant), text(vid)],
        )
    } else {
        db.rows::<PendingVolumeRevocationRow>(
            "SELECT id, payload_json FROM pending_volume_revocations \
             WHERE tenant = ?1 \
             ORDER BY created_at ASC, id ASC",
            vec![text(tenant)],
        )
    }
}

/// Add `target_uid` as a manual member of `group_id` inside the caller's active SQLite transaction,
/// bumping `policy_epoch`, revoking stale credentials, and enqueuing durable volume key revocations
/// whenever adding the user triggers a group-scoped `deny` policy (H3).
fn add_org_group_member_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    group_id: &str,
    target_uid: u32,
) -> (u64, Option<String>) {
    let before_snap = snapshot_org_user_volume_access(db, org_id, org_slug, target_uid);
    db.run(
        "INSERT OR IGNORE INTO org_group_members(group_id, uid) VALUES(?, ?)",
        vec![text(group_id), int(target_uid)],
    );
    let epoch = crate::iam::bump_policy_epoch(db, org_id);
    let _ = crate::iam::revoke_stale_org_credentials(db, org_id, epoch, Some(target_uid));
    let lost = diff_and_enqueue_volume_revocations(db, before_snap);
    let drain_tenant = (!lost.is_empty()).then(|| org_tenant_name(org_slug));
    (epoch, drain_tenant)
}

/// Remove pending revocation outbox row helper separator comment preserved below.
pub(crate) fn delete_pending_volume_revocation(db: &mut Db, id: &str) {
    if !has_table(db, "pending_volume_revocations") {
        return;
    }
    db.run(
        "DELETE FROM pending_volume_revocations WHERE id = ?",
        vec![text(id)],
    );
}

/// Snapshot live IAM-allowed active `ML-KEM-1024` key IDs per volume in `tenant` so server-side
/// `StorageVolume` DO handoff delivery enforces `(approved − revoked) ∩ IAM-allowed`.
pub(crate) fn volume_iam_allowed_kids_map(
    db: &Db,
    tenant: &str,
    volume_ids: impl IntoIterator<Item = String>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut map = std::collections::BTreeMap::new();
    for vol in volume_ids {
        if map.contains_key(&vol) {
            continue;
        }
        let kids = list_volume_member_keys(db, tenant, &vol)
            .map(|dir| dir.members.into_iter().map(|m| m.kem_kid_hex).collect())
            .unwrap_or_default();
        map.insert(vol, kids);
    }
    map
}

/// Replay and drain every pending revocation outbox row for `(tenant, volume_id)` to the tenant's
/// `StorageVolume` DO, deleting each row **strictly** after a confirmed HTTP `200`, and returning
/// every per-volume [`crate::storage_do::SkippedRotationHandoff`] reported by the DO. Fails closed
/// on any delivery error so callers like `verify-volume` refuse to issue new grants.
pub(crate) async fn drain_pending_volume_revocations_with_outcome(
    env: &Env,
    state: &State,
    tenant: &str,
    volume_id: Option<&str>,
) -> Result<Vec<crate::storage_do::SkippedRotationHandoff>> {
    let t_owned = tenant.to_owned();
    let v_owned = volume_id.map(str::to_owned);
    let rows = crate::db::transact(state, move |db| {
        (
            list_pending_volume_revocations(db, &t_owned, v_owned.as_deref()),
            false,
        )
    })?;
    let mut skipped = Vec::new();
    for row in rows {
        let cmd: crate::storage_do::RevokeMemberKeysCmd = serde_json::from_str(&row.payload_json)
            .map_err(|e| Error::RustError(format!("corrupt pending revocation {}: {e}", row.id)))?;
        let iam_map = if cmd.reason == crate::storage_do::RevocationReason::IdentityRotation
            && (!cmd.handoffs.is_empty() || !cmd.expected_staged_handoffs.is_empty())
        {
            let tenant_for_iam = cmd.tenant.clone();
            let vols: Vec<String> = cmd
                .handoffs
                .iter()
                .map(|h| h.volume_id.0.clone())
                .chain(
                    cmd.expected_staged_handoffs
                        .iter()
                        .map(|s| s.volume_id.clone()),
                )
                .collect();
            Some(crate::db::transact(state, move |db| {
                (volume_iam_allowed_kids_map(db, &tenant_for_iam, vols), false)
            })?)
        } else {
            None
        };
        let outcome =
            crate::storage_do::deliver_revoke_member_keys_cmd(env, &cmd, iam_map.as_ref()).await?;
        skipped.extend(outcome.skipped_handoffs);
        let id_owned = row.id;
        crate::db::transact(state, move |db| {
            delete_pending_volume_revocation(db, &id_owned);
            ((), true)
        })?;
    }
    Ok(skipped)
}

/// Replay and drain every pending revocation outbox row for `(tenant, volume_id)` to the tenant's
/// `StorageVolume` DO, deleting each row **strictly** after a confirmed HTTP `200`. Fails closed
/// on any delivery error so callers like `verify-volume` refuse to issue new grants.
pub(crate) async fn drain_pending_volume_revocations(
    env: &Env,
    state: &State,
    tenant: &str,
    volume_id: Option<&str>,
) -> Result<()> {
    drain_pending_volume_revocations_with_outcome(env, state, tenant, volume_id)
        .await
        .map(|_| ())
}

/// Best-effort immediate post-commit delivery after an IAM/SA/rotation transaction commits its
/// durable outbox row(s). On any failure, logs the error and preserves the row(s) in
/// `pending_volume_revocations` so `verify-volume` drains them before issuing any new grant.
pub(crate) async fn try_deliver_pending_revocations(env: &Env, state: &State, tenant: &str) {
    if let Err(err) = drain_pending_volume_revocations(env, state, tenant, None).await {
        console_error!(
            "deferred pending volume revocation delivery for tenant={}: {err}",
            tenant
        );
    }
}

// ---------------------------------------------------------------------------
// Database row queries
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct OrgRow {
    id: String,
    slug: String,
    display_name: String,
    created_at: u64,
    #[serde(default)]
    is_personal: u8,
    #[serde(default)]
    owner_uid: Option<u32>,
    #[serde(default)]
    discoverable: u8,
}

impl From<OrgRow> for OrgRecord {
    fn from(r: OrgRow) -> Self {
        Self {
            id: r.id,
            slug: r.slug,
            display_name: r.display_name,
            created_at: r.created_at,
        }
    }
}

impl From<OrgRow> for OrgView {
    fn from(r: OrgRow) -> Self {
        Self {
            is_personal: r.is_personal != 0,
            owner_uid: r.owner_uid,
            discoverable: r.discoverable != 0,
            org: OrgRecord {
                id: r.id,
                slug: r.slug,
                display_name: r.display_name,
                created_at: r.created_at,
            },
        }
    }
}

#[derive(Deserialize)]
struct NsRow {
    id: String,
    org_id: String,
    org_slug: String,
    slug: String,
    display_name: String,
    created_at: u64,
}

impl From<NsRow> for NamespaceRecord {
    fn from(r: NsRow) -> Self {
        Self {
            id: r.id,
            org_id: r.org_id,
            org_slug: r.org_slug,
            slug: r.slug,
            display_name: r.display_name,
            created_at: r.created_at,
        }
    }
}

#[derive(Deserialize)]
struct SysrootRow {
    id: String,
    org_id: String,
    org_slug: String,
    namespace_id: String,
    namespace_slug: String,
    slug: String,
    display_name: String,
    backing: String,
    tenant: Option<String>,
    volume_id: Option<String>,
    image_ref: Option<String>,
    do_name: Option<String>,
    labels_json: String,
    created_by: u32,
    created_at: u64,
}

impl SysrootRow {
    fn into_record(self) -> Option<SysrootRecord> {
        let backing = SysrootBacking::parse(&self.backing)?;
        let labels: BTreeMap<String, String> =
            serde_json::from_str(&self.labels_json).unwrap_or_default();
        Some(SysrootRecord {
            id: self.id,
            org_id: self.org_id,
            org_slug: self.org_slug,
            namespace_id: self.namespace_id,
            namespace_slug: self.namespace_slug,
            slug: self.slug,
            display_name: self.display_name,
            backing,
            tenant: self.tenant,
            volume_id: self.volume_id,
            image_ref: self.image_ref,
            do_name: self.do_name,
            labels,
            created_by: self.created_by,
            created_at: self.created_at,
        })
    }
}

#[derive(Deserialize)]
struct MemberRow {
    org_id: String,
    uid: u32,
    role: String,
    joined_at: u64,
}

#[derive(Deserialize)]
struct GroupRow {
    id: String,
    org_id: String,
    slug: String,
    display_name: String,
    created_at: u64,
}

pub(crate) fn get_org_view_by_slug(db: &Db, slug: &str) -> Option<OrgView> {
    db.rows::<OrgRow>(
        "SELECT id, slug, display_name, created_at, is_personal, owner_uid, discoverable \
         FROM orgs WHERE slug = ?",
        vec![text(slug)],
    )
    .pop()
    .map(Into::into)
}

pub(crate) fn get_org_view_by_id(db: &Db, org_id: &str) -> Option<OrgView> {
    db.rows::<OrgRow>(
        "SELECT id, slug, display_name, created_at, is_personal, owner_uid, discoverable \
         FROM orgs WHERE id = ?",
        vec![text(org_id)],
    )
    .pop()
    .map(Into::into)
}

pub(crate) fn get_org_by_slug(db: &Db, slug: &str) -> Option<OrgRecord> {
    get_org_view_by_slug(db, slug).map(|v| v.org)
}

/// Resolve the monotonic `claim_generation` (`0` for non-cloudfs or missing active claim,
/// `>= 1` for an active `cloudfs` claim). Never synthesizes `1` on missing rows.
pub(crate) fn sysroot_claim_generation(db: &Db, sr: &SysrootRecord) -> u64 {
    if sr.backing != SysrootBacking::Cloudfs {
        return 0;
    }
    crate::cloudfs_claims::lookup_active_claim(db, &sr.id)
        .map(|c| c.generation)
        .unwrap_or(0)
}

/// Enriched Worker sysroot claim JSON view preserving flat `SysrootClaimView` / `SysrootRecord`
/// wire fields while exposing Phase 3 catalog binding (`catalog_id`, `expected_root_sha384`) and
/// catalog-specific `storage_class` (`os-cowfs-ddi-public` vs `os-cowfs-ddi-zk`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct WorkerSysrootClaimView {
    #[serde(flatten)]
    pub base: SysrootClaimView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_root_sha384: Option<String>,
}

pub(crate) fn lookup_sysroot_catalog_meta(db: &Db, sr_id: &str) -> (Option<String>, Option<String>) {
    if !has_column(db, "sysroots", "catalog_id")
        || !has_column(db, "sysroots", "expected_root_sha384")
    {
        return (None, None);
    }
    #[derive(Deserialize)]
    struct MetaRow {
        catalog_id: Option<String>,
        expected_root_sha384: Option<String>,
    }
    db.rows::<MetaRow>(
        "SELECT catalog_id, expected_root_sha384 FROM sysroots WHERE id = ? LIMIT 1",
        vec![text(sr_id)],
    )
    .pop()
    .map_or((None, None), |r| (r.catalog_id, r.expected_root_sha384))
}

pub(crate) fn sysroot_claim_view_for_caller(
    db: &Db,
    caller: &ApiCaller,
    sr: SysrootRecord,
) -> WorkerSysrootClaimView {
    sysroot_claim_view_for_caller_at(db, caller, sr, auth::now())
}

pub(crate) fn sysroot_claim_view_for_caller_at(
    db: &Db,
    caller: &ApiCaller,
    sr: SysrootRecord,
    now: u64,
) -> WorkerSysrootClaimView {
    let claim_generation = sysroot_claim_generation(db, &sr);
    let (mut catalog_id, mut expected_root_sha384) = lookup_sysroot_catalog_meta(db, &sr.id);
    let mut base = SysrootClaimView::from_record(sr, claim_generation);
    if base.sysroot.backing == SysrootBacking::Oci {
        let is_official_public = catalog_id
            .as_deref()
            .and_then(|cid| catalog::catalog_scope_for_id_at(db, cid, None, now))
            .is_some_and(|s| s == catalog::CatalogScope::OfficialPublic.as_str());
        if is_official_public {
            base.storage_class = "os-cowfs-ddi-public".to_owned();
            base.zk_encrypted = false;
        } else {
            base.storage_class = "os-cowfs-ddi-zk".to_owned();
            base.zk_encrypted = true;
        }
        // Phase 3 R2 H4: Mask cross-workspace source `catalog_id`, `expected_root_sha384`, and
        // matching source `image_ref` whenever the caller lacks visibility to the source catalog entry.
        if let Some(cid) = catalog_id.as_deref() {
            let (visible, hidden_oci_ref) = catalog::caller_catalog_visibility(db, caller, cid);
            if !visible {
                if base.sysroot.image_ref.as_deref() == Some(cid)
                    || (hidden_oci_ref.is_some() && base.sysroot.image_ref == hidden_oci_ref)
                {
                    base.sysroot.image_ref = None;
                }
                catalog_id = None;
                expected_root_sha384 = None;
            }
        }
    }
    WorkerSysrootClaimView {
        base,
        catalog_id,
        expected_root_sha384,
    }
}

pub(crate) fn get_namespace(db: &Db, org_id: &str, ns_slug: &str) -> Option<NamespaceRecord> {
    db.rows::<NsRow>(
        "SELECT n.id, n.org_id, o.slug AS org_slug, n.slug, n.display_name, n.created_at \
         FROM namespaces n JOIN orgs o ON o.id = n.org_id \
         WHERE n.org_id = ? AND n.slug = ?",
        vec![text(org_id), text(ns_slug)],
    )
    .pop()
    .map(Into::into)
}

pub fn get_sysroot_by_id(db: &Db, sysroot_id: &str) -> Option<SysrootRecord> {
    lookup_sysroot(db, sysroot_id, false)
}

fn sysroot_generation(db: &Db, id: &str) -> Option<String> {
    db.rows::<ConfigVal>(
        "SELECT generation v FROM sysroots WHERE id=?",
        vec![text(id)],
    )
    .pop()
    .map(|r| r.v)
}

fn lookup_sysroot(db: &Db, sysroot_id: &str, include_pending: bool) -> Option<SysrootRecord> {
    db.rows::<SysrootRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.namespace_id, n.slug AS namespace_slug, \
         s.slug, s.display_name, s.backing, s.tenant, s.volume_id, s.image_ref, s.do_name, \
         s.labels_json, s.created_by, s.created_at \
         FROM sysroots s \
         JOIN orgs o ON o.id = s.org_id \
         JOIN namespaces n ON n.id = s.namespace_id \
         WHERE s.id = ? AND (s.state='ready' OR ?)",
        vec![text(sysroot_id), int(u8::from(include_pending))],
    )
    .pop()
    .and_then(SysrootRow::into_record)
}

pub(crate) fn get_sysroot_by_volume(
    db: &Db,
    org_id: &str,
    volume_id: &str,
) -> std::result::Result<Option<SysrootRecord>, Errno> {
    #[derive(Deserialize)]
    struct Match {
        id: String,
        state: String,
    }
    let slug = org_id.strip_prefix("org:").ok_or(Errno::EINVAL)?;
    let rows = db.rows::<Match>(
        "SELECT id,state FROM sysroots WHERE tenant=? AND volume_id=? LIMIT 2",
        vec![text(&org_tenant_name(slug)), text(volume_id)],
    );
    match rows.as_slice() {
        [] => Ok(None),
        [one] if matches!(one.state.as_str(), "creating" | "deleting") => Err(Errno::EBUSY),
        [one] => get_sysroot_by_id(db, &one.id)
            .filter(|sr| sr.org_id == org_id)
            .map(Some)
            .ok_or(Errno::EIO),
        _ => Err(Errno::EIO),
    }
}

fn check_fork_target(
    db: &Db,
    caller: &ApiCaller,
    org_id: &str,
    org_slug: &str,
    namespace: &str,
    target: &str,
    backing: &str,
) -> bool {
    let Some(ns) = get_namespace(db, org_id, namespace) else {
        return false;
    };
    caller.includes_resource(org_id, Some(&ns.id), Some(target), None)
        && crate::iam::check_permission_actor(
            db,
            org_id,
            org_slug,
            target,
            Some("sysroot"),
            Some(backing),
            caller,
            "sysroot.roots.create",
        )
        .allowed
}

fn finish_fork(db: &mut Db, id: &str, op: &str, revision: &str) -> Option<SysrootRecord> {
    db.run("UPDATE sysroots SET state='ready' WHERE id=? AND fork_op=? AND source_revision=? AND state='creating'",
        vec![text(id), text(op), text(revision)]);
    let confirmed = db.rows::<serde_json::Value>(
        "SELECT 1 AS confirmed FROM sysroots WHERE id=? AND fork_op=? AND source_revision=? AND state='ready'",
        vec![text(id), text(op), text(revision)]);
    if confirmed.is_empty() {
        return None;
    }
    get_sysroot_by_id(db, id)
}

pub(crate) fn get_sysroot_by_slug(
    db: &Db,
    namespace_id: &str,
    slug: &str,
) -> Option<SysrootRecord> {
    db.rows::<SysrootRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.namespace_id, n.slug AS namespace_slug, \
         s.slug, s.display_name, s.backing, s.tenant, s.volume_id, s.image_ref, s.do_name, \
         s.labels_json, s.created_by, s.created_at \
         FROM sysroots s \
         JOIN orgs o ON o.id = s.org_id \
         JOIN namespaces n ON n.id = s.namespace_id \
         WHERE s.state='ready' AND s.namespace_id = ? AND s.slug = ?",
        vec![text(namespace_id), text(slug)],
    )
    .pop()
    .and_then(SysrootRow::into_record)
}

fn list_user_org_views(db: &Db, caller: &ApiCaller) -> Vec<OrgView> {
    let rows = db.rows::<OrgRow>(
        "SELECT id, slug, display_name, created_at, is_personal, owner_uid, discoverable \
         FROM orgs ORDER BY is_personal DESC, created_at, slug",
        vec![],
    );
    rows.into_iter()
        .filter(|o| caller.allows_org(db, &o.id))
        .filter(|o| crate::iam::actor_has_org_access(db, &o.id, &o.slug, caller))
        .map(Into::into)
        .collect()
}

fn list_user_orgs(db: &Db, caller: &ApiCaller) -> Vec<OrgRecord> {
    list_user_org_views(db, caller)
        .into_iter()
        .map(|v| v.org)
        .collect()
}

fn list_user_memberships(db: &Db, caller: &ApiCaller) -> Vec<OrgMemberRecord> {
    let uid = caller.uid;
    let uname = db.username(uid);
    db.rows::<MemberRow>(
        "SELECT org_id, uid, role, joined_at FROM org_members WHERE uid = ? ORDER BY org_id",
        vec![int(uid)],
    )
    .into_iter()
    .filter(|m| caller.allows_org(db, &m.org_id))
    .filter_map(|m| {
        Some(OrgMemberRecord {
            org_id: m.org_id,
            uid: m.uid,
            username: uname.clone(),
            role: OrgRole::parse(&m.role)?,
            joined_at: m.joined_at,
        })
    })
    .collect()
}

pub(crate) fn list_org_members(db: &Db, org_id: &str) -> Vec<OrgMemberRecord> {
    db.rows::<MemberRow>(
        "SELECT org_id, uid, role, joined_at FROM org_members WHERE org_id = ? ORDER BY uid",
        vec![text(org_id)],
    )
    .into_iter()
    .filter_map(|m| {
        Some(OrgMemberRecord {
            org_id: m.org_id,
            uid: m.uid,
            username: db.username(m.uid),
            role: OrgRole::parse(&m.role)?,
            joined_at: m.joined_at,
        })
    })
    .collect()
}

fn list_org_namespaces(db: &Db, org_id: &str) -> Vec<NamespaceRecord> {
    db.rows::<NsRow>(
        "SELECT n.id, n.org_id, o.slug AS org_slug, n.slug, n.display_name, n.created_at \
         FROM namespaces n JOIN orgs o ON o.id = n.org_id \
         WHERE n.org_id = ? ORDER BY n.created_at, n.slug",
        vec![text(org_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

fn list_user_namespaces(db: &Db, caller: &ApiCaller) -> Vec<NamespaceRecord> {
    let orgs = list_user_orgs(db, caller);
    let mut out = Vec::new();
    for org in orgs {
        for ns in list_org_namespaces(db, &org.id) {
            if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                continue;
            }
            if crate::iam::check_permission_actor(
                db,
                &org.id,
                &org.slug,
                &ns.id,
                Some("namespace"),
                None,
                caller,
                "namespace.list",
            )
            .allowed
            {
                out.push(ns);
            }
        }
    }
    out
}

fn list_namespace_sysroots(db: &Db, namespace_id: &str) -> Vec<SysrootRecord> {
    db.rows::<SysrootRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.namespace_id, n.slug AS namespace_slug, \
         s.slug, s.display_name, s.backing, s.tenant, s.volume_id, s.image_ref, s.do_name, \
         s.labels_json, s.created_by, s.created_at \
         FROM sysroots s \
         JOIN orgs o ON o.id = s.org_id \
         JOIN namespaces n ON n.id = s.namespace_id \
         WHERE s.state='ready' AND s.namespace_id = ? ORDER BY s.created_at, s.slug",
        vec![text(namespace_id)],
    )
    .into_iter()
    .filter_map(SysrootRow::into_record)
    .collect()
}

fn list_user_sysroots(db: &Db, caller: &ApiCaller) -> Vec<SysrootRecord> {
    let orgs = list_user_orgs(db, caller);
    let mut out = Vec::new();
    for org in orgs {
        for ns in list_org_namespaces(db, &org.id) {
            if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                continue;
            }
            for sr in list_namespace_sysroots(db, &ns.id) {
                let companion_esp = caller.allows_companion_ro()
                    && caller.scope.as_ref().is_some_and(|sc| {
                        sr.volume_id.as_deref().is_some_and(|v| {
                            is_companion_ro_volume_for_digest_oci_claim(
                                db,
                                sc,
                                &sr.org_id,
                                v,
                                Some(sr.namespace_id.as_str()),
                            )
                        })
                    });
                if !caller.includes_sysroot_read(&sr) && !companion_esp {
                    continue;
                }
                if crate::iam::check_permission_actor(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    Some("sysroot"),
                    Some(sr.backing.as_str()),
                    caller,
                    "sysroot.roots.list",
                )
                .allowed
                {
                    out.push(sr);
                }
            }
        }
    }
    out
}

pub(crate) fn list_org_groups(db: &Db, org_id: &str) -> Vec<OrgGroupRecord> {
    db.rows::<GroupRow>(
        "SELECT id, org_id, slug, display_name, created_at FROM org_groups WHERE org_id = ? ORDER BY slug",
        vec![text(org_id)],
    )
    .into_iter()
    .map(|g| {
        let member_uids = db
            .rows::<UidRow>(
                "SELECT DISTINCT uid FROM org_group_members WHERE group_id = ? ORDER BY uid",
                vec![text(&g.id)],
            )
            .into_iter()
            .map(|r| r.uid)
            .collect();
        OrgGroupRecord {
            id: g.id,
            org_id: g.org_id,
            slug: g.slug,
            display_name: g.display_name,
            member_uids,
            created_at: g.created_at,
        }
    })
    .collect()
}

// ---------------------------------------------------------------------------
// Caller resolution for `/api/cloud/*`
// ---------------------------------------------------------------------------

pub(crate) struct ApiCaller {
    pub(crate) uid: u32,
    pub(crate) username: String,
    pub(crate) sa_principal: Option<String>,
    pub(crate) session_key: Option<String>,
    pub(crate) scope: Option<RemoteScope>,
    pub(crate) cred: Option<Credential>,
}

impl ApiCaller {
    pub(crate) fn machine_credential(&self) -> bool {
        self.cred
            .as_ref()
            .is_some_and(|c| c.is_node() || c.is_bootstrap())
    }

    /// Phase 2 (#133): `root` (`uid == 0`) may only manage its own `bootstrap-root` break-glass
    /// toggle (no `org:default` dependency, never accessible to service accounts, machine
    /// credentials, org-scoped credentials, read-only credentials, or other users).
    /// Toggling via `POST /api/cloud/admin/break-glass` additionally requires active `pqcSudo`.
    pub(crate) fn can_manage_break_glass(&self, db: &Db) -> bool {
        self.uid == 0
            && self.sa_principal.is_none()
            && !self.machine_credential()
            && self.scope.is_none()
            && !self.forced_ro()
            && db.user_by_id(0).is_some_and(|(_, u)| !u.locked)
    }

    pub(crate) fn has_active_sudo(&self, db: &Db) -> bool {
        self.sa_principal.is_none()
            && !self.machine_credential()
            && self
                .session_key
                .as_deref()
                .is_some_and(|k| auth::sudo_active(db, Some(k)))
    }

    pub(crate) fn pinned_org(&self) -> Option<&str> {
        self.scope.as_ref().and_then(|s| s.org_id.as_deref())
    }
    pub(crate) fn pinned_ns(&self) -> Option<&str> {
        self.scope.as_ref().and_then(|s| s.namespace_id.as_deref())
    }
    pub(crate) fn pinned_sr(&self) -> Option<&str> {
        self.scope.as_ref().and_then(|s| s.sysroot_id.as_deref())
    }
    pub(crate) fn is_volume_pin_restricted(&self) -> bool {
        self.cred
            .as_ref()
            .is_some_and(|c| c.volume_pin_restricted())
    }
    pub(crate) fn allows_companion_ro(&self) -> bool {
        self.cred
            .as_ref()
            .is_none_or(|c| c.has_pin_provenance_v2())
    }
    pub(crate) fn includes_sysroot_read(&self, sr: &SysrootRecord) -> bool {
        let restricted = self.is_volume_pin_restricted();
        self.scope
            .as_ref()
            .is_none_or(|scope| scope_matches_sysroot_inner(scope, sr, false, restricted))
    }
    pub(crate) fn includes_sysroot_write(&self, sr: &SysrootRecord) -> bool {
        let restricted = self.is_volume_pin_restricted();
        self.scope
            .as_ref()
            .is_none_or(|scope| scope_matches_sysroot_inner(scope, sr, true, restricted))
    }
    pub(crate) fn includes_resource(
        &self,
        org: &str,
        namespace: Option<&str>,
        sysroot: Option<&str>,
        volume: Option<&str>,
    ) -> bool {
        let restricted = self.is_volume_pin_restricted();
        self.scope.as_ref().is_none_or(|scope| {
            scope_matches_resource_inner(scope, org, namespace, sysroot, volume, restricted)
        })
    }
    pub(crate) fn forced_ro(&self) -> bool {
        self.scope.as_ref().is_some_and(|s| s.sysroot_ro)
    }
    /// Phase 3 R4 H5: True when `volume_id` is forced read-only by `sysroot_ro`, `volumes_ro`, or
    /// per-volume `ro_volume_ids`.
    pub(crate) fn volume_forced_ro(&self, volume_id: &str) -> bool {
        self.scope
            .as_ref()
            .is_some_and(|s| s.sysroot_ro || s.is_volume_read_only(volume_id))
    }
    /// Phase 3 R4 H5: True when mutating or deleting `sr` is forbidden because `sysroot_ro` is
    /// set or `sr`'s `volume_id` is read-only under `scope.volumes_ro` / `scope.ro_volume_ids`.
    pub(crate) fn sysroot_forced_ro(&self, sr: &SysrootRecord) -> bool {
        self.forced_ro()
            || sr
                .volume_id
                .as_deref()
                .is_some_and(|v| self.volume_forced_ro(v))
    }
    /// True when the credential is restricted to a narrower sub-org resource (namespace, sysroot,
    /// or explicit volume list) and therefore must NOT execute org-wide account/membership mutations.
    ///
    /// Phase 3 R5 (R4-H11): Standalone `ro_volume_ids` is a write-denial list only and MUST NOT
    /// classify a credential as narrowly pinned (so catalog/context reads and control-plane calls
    /// continue working while `sysroot_forced_ro` + `require_iam` block writes to listed volumes).
    pub(crate) fn has_narrow_resource_pin(&self) -> bool {
        self.pinned_ns().is_some()
            || self.pinned_sr().is_some()
            || self
                .scope
                .as_ref()
                .is_some_and(|s| !s.volume_ids.is_empty())
            || self.is_volume_pin_restricted()
    }
    pub(crate) fn allows_org(&self, db: &Db, org_id: &str) -> bool {
        self.pinned_org().is_none_or(|p| p == org_id)
            && org_id.strip_prefix("org:").is_some_and(|slug| {
                crate::identity::check_org_sso_policy(
                    db,
                    org_id,
                    slug,
                    self,
                    self.session_key.as_deref(),
                )
                .is_ok()
            })
    }
}

pub(crate) fn resolve_api_caller(
    db: &Db,
    proc_token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
) -> std::result::Result<Option<ApiCaller>, Reply> {
    if let Some(tok) = proc_token {
        let has_cookie = key.is_some() || guest.is_some();
        let cookie_ns = Db::namespace(key, guest);
        let Some(cred) = creds::resolve_service_cred(db, tok, has_cookie, &cookie_ns) else {
            if !db
                .rows::<serde_json::Value>(
                    "SELECT 1 FROM credentials WHERE (ns='bootstrap' OR ns GLOB 'node.*') AND token=? AND expires>?",
                    vec![text(&auth::token_hash(tok)), int(auth::now())],
                )
                .is_empty()
            {
                return Err(Reply::error(
                    "Machine credentials cannot access the cloud control plane",
                    403,
                ));
            }
            return Err(Reply::error("Invalid or expired service credential", 401));
        };
        if cred.is_node()
            || cred.is_bootstrap()
            || cred.job().is_some()
            || cred.instance_id().is_none()
            || is_guest_id(cred.uid)
            || cred.check_instance(instance_id).is_err()
        {
            return Err(Reply::error("Service credential not permitted for cloud control plane", 403));
        }
        let scope = cred.scope();
        if let Some(ref sc) = scope
            && !crate::iam::check_scope_policy_epoch(db, sc)
        {
            return Err(Reply::error(
                "Service credential policy epoch is stale; re-mint credential",
                401,
            ));
        }
        if !cred.is_service_account()
            && cred.uid == 0
            && (db.controller(&cred.owner()).is_some_and(|ctrl| ctrl != 0)
                || cred
                    .ns
                    .strip_prefix("session.")
                    .and_then(|sk| db.session(sk))
                    .is_some_and(|s| s.user != 0))
        {
            return Err(Reply::error(
                "Pre-upgrade sudo credential with non-root controller is not permitted; re-authenticate",
                403,
            ));
        }
        let sa_principal = cred.sa_principal();
        let username = sa_principal
            .clone()
            .unwrap_or_else(|| db.username(cred.uid));
        return Ok(Some(ApiCaller {
            uid: cred.uid,
            username,
            sa_principal,
            session_key: key.map(str::to_owned),
            scope,
            cred: Some(cred),
        }));
    }
    if auth::signed_in(db, key) {
        let who = auth::identity(db, key);
        if !is_guest_id(who.id) {
            let username = db.username(who.id);
            return Ok(Some(ApiCaller {
                uid: who.id,
                username,
                sa_principal: None,
                session_key: key.map(str::to_owned),
                scope: None,
                cred: None,
            }));
        }
    }
    Ok(None)
}

/// Resolve the live API caller inside a transaction and atomically enforce optional
/// `X-OS-Expected-Uid` binding (`409 {"error":"cloud_session_changed"}` on mismatch).
pub(crate) fn resolve_api_caller_checked(
    db: &Db,
    proc_token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    expected_uid: Option<u32>,
) -> std::result::Result<Option<ApiCaller>, Reply> {
    let caller = resolve_api_caller(db, proc_token, instance_id, key, guest)?;
    if let Some(ref c) = caller {
        auth::check_expected_uid_value(expected_uid, c.uid)?;
    }
    Ok(caller)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly percent-decode a single URL path segment as UTF-8, rejecting malformed `%` escapes,
/// `%00` (NUL), `%2f`/`%2F` (`/`), `%5c`/`%5C` (`\`), invalid UTF-8, and `.`/`..` traversal
/// segments with HTTP `400`.
pub(crate) fn decode_path_segment(raw: &str) -> std::result::Result<String, Reply> {
    let decoded = if !raw.contains('%') {
        if raw.bytes().any(|b| b == 0 || b == b'/' || b == b'\\') {
            return Err(Reply::error("Invalid path segment", 400));
        }
        raw.to_owned()
    } else {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err(Reply::error("Invalid percent-encoding in path segment", 400));
                }
                let hi = hex_nibble(bytes[i + 1])
                    .ok_or_else(|| Reply::error("Invalid percent-encoding in path segment", 400))?;
                let lo = hex_nibble(bytes[i + 2])
                    .ok_or_else(|| Reply::error("Invalid percent-encoding in path segment", 400))?;
                let val = (hi << 4) | lo;
                if val == 0 || val == b'/' || val == b'\\' {
                    return Err(Reply::error(
                        "Forbidden percent-encoded byte in path segment",
                        400,
                    ));
                }
                out.push(val);
                i += 3;
            } else {
                let b = bytes[i];
                if b == 0 || b == b'/' || b == b'\\' {
                    return Err(Reply::error("Invalid path segment", 400));
                }
                out.push(b);
                i += 1;
            }
        }
        String::from_utf8(out).map_err(|_| Reply::error("Invalid UTF-8 in path segment", 400))?
    };
    if decoded == "." || decoded == ".." {
        return Err(Reply::error("Invalid path segment", 400));
    }
    Ok(decoded)
}

/// Split and strictly percent-decode `/api/cloud/*` path segments once at the Worker boundary.
pub(crate) fn decode_cloud_path_segments(path: &str) -> std::result::Result<Vec<String>, Reply> {
    let rest = path.strip_prefix("/api/cloud").unwrap_or("");
    rest.split('/')
        .filter(|s| !s.is_empty())
        .map(decode_path_segment)
        .collect()
}

pub(crate) fn clean_display_name(raw: &str, fallback: &str) -> std::result::Result<String, Reply> {
    let trimmed = raw.trim();
    let chosen = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    if chosen.len() > MAX_DISPLAY_NAME_LEN || chosen.chars().any(|c| c.is_control()) {
        return Err(Reply::error(
            "Display name must be at most 128 printable characters",
            400,
        ));
    }
    Ok(chosen.to_owned())
}

fn valid_snapshot_name(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')
        })
}

// ---------------------------------------------------------------------------
// Internal endpoint: authorize secondary `cloudfs` sysroot routing
// ---------------------------------------------------------------------------

pub async fn internal_authorize_sysroot(req: &mut Request, state: &State) -> Result<Reply> {
    #[derive(Deserialize)]
    struct AuthReq {
        sysroot_id: String,
        #[serde(default)]
        credential: Option<String>,
    }
    let Ok(asked) = req.json::<AuthReq>().await else {
        return Ok(api::errno_reply(&Errno::EINVAL.into()));
    };
    let key = auth::token_key(req);
    let guest = auth::guest_key(req);
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());
    api::run(state, move |db| {
        match authorize_sysroot(
            db,
            &asked.sysroot_id,
            asked.credential.as_deref(),
            instance_id.as_deref(),
            key.as_deref(),
            guest.as_deref(),
        ) {
            Ok(auth) => Reply::ok(json!(auth)),
            Err(e) => api::errno_reply(&e.into()),
        }
    })
}

pub(crate) fn authorize_sysroot(
    db: &Db,
    id: &str,
    token: Option<&str>,
    instance: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
) -> std::result::Result<AuthorizedSysroot, Errno> {
    if id == DEFAULT_SYSROOT_ID {
        return Err(Errno::EACCES);
    }
    let sr = get_sysroot_by_id(db, id).ok_or(Errno::ENOENT)?;
    if sr.backing != SysrootBacking::Cloudfs {
        return Err(Errno::EINVAL);
    }
    let do_name = sr.do_name.clone().ok_or(Errno::EIO)?;
    let caller = resolve_api_caller(db, token, instance, key, guest)
        .ok()
        .flatten()
        .ok_or(Errno::EACCES)?;
    if !caller.includes_sysroot_read(&sr)
        || !caller.allows_org(db, &sr.org_id)
        || caller.cred.as_ref().is_some_and(|c| c.cloud().is_err())
    {
        return Err(Errno::EACCES);
    }
    let check = |perm| {
        crate::iam::check_permission_actor(
            db,
            &sr.org_id,
            &sr.org_slug,
            &sr.id,
            Some("sysroot"),
            Some(sr.backing.as_str()),
            &caller,
            perm,
        )
        .allowed
    };
    let can_write = check("sysroot.roots.mount_rw");
    if !can_write && !check("sysroot.roots.mount_ro") {
        return Err(Errno::EACCES);
    }
    let read_only = !can_write || caller.forced_ro();
    let posix_root = caller.sa_principal.is_none() && check("sysroot.roots.posix_root");
    let config = crate::iam::get_sysroot_posix_config(db, &sr.id);
    let (uid, gid, groups) = if caller.sa_principal.is_some() {
        let cred = caller.cred.as_ref().ok_or(Errno::EACCES)?;
        (cred.uid, cred.gid, vec![])
    } else {
        let profile =
            crate::iam::get_or_default_oslogin_profile(db, caller.uid).ok_or(Errno::EACCES)?;
        (
            profile.posix_uid,
            profile.posix_gid,
            crate::iam::caller_org_group_gids(db, &sr.org_id, caller.uid),
        )
    };
    let posix = resolve_posix_identity(
        caller.uid,
        uid,
        gid,
        &groups,
        read_only,
        posix_root,
        config.root_squash,
        config.fs_group,
    );
    let mut credential = caller.cred;
    let ns = if let Some(c) = &mut credential {
        c.uid = posix.uid;
        c.gid = posix.gid;
        c.groups = serde_json::to_string(&posix.groups).map_err(|_| Errno::EIO)?;
        c.ns.clone()
    } else {
        Db::namespace(key, guest)
    };
    let cloud_uid = caller.sa_principal.is_none().then_some(caller.uid);
    let sa_principal = caller.sa_principal;
    Ok(AuthorizedSysroot {
        generation: sysroot_generation(db, &sr.id).ok_or(Errno::ESTALE)?,
        sysroot_id: sr.id,
        do_name,
        read_only,
        root_squashed: posix.root_squashed,
        credential,
        uid: posix.uid,
        gid: posix.gid,
        groups: posix.groups,
        ns,
        cloud_uid,
        sa_principal,
    })
}

/// Live primary IAM and POSIX authorization returned for a running secondary `JobRunner` task
/// (R4 H1 / R5 H1–H2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct JobSysrootAuth {
    pub read_only: bool,
    pub generation: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub root_squashed: bool,
}

/// Constrain a secondary `JobRunner` credential's launch-time POSIX identity by the freshly
/// revalidated primary `AuthorizedSysroot` (R5 H1–H2):
/// - Service accounts require an exact `uid` match (`EACCES` on slug delete+recreate).
/// - Revoked `posix_root` / enabled `root_squash` / removed org groups take effect immediately.
/// - Mid-run privilege grants (`posix_root` or newly added supplementary groups) never escalate a
///   non-root job beyond its launch-time credential.
pub(crate) fn constrain_job_identity(
    base: &os_core::permissions::Identity,
    ext: &AuthorizedSysroot,
) -> std::result::Result<os_core::permissions::Identity, Errno> {
    if ext.sa_principal.is_some() && base.id != ext.uid {
        return Err(Errno::EACCES);
    }
    let id = if base.id != 0 && ext.uid == 0 {
        base.id
    } else {
        ext.uid
    };
    let group = if base.group != 0 && ext.gid == 0 {
        base.group
    } else {
        ext.gid
    };
    let groups = if base.id == 0 {
        ext.groups
            .iter()
            .copied()
            .filter(|&g| id == 0 || g != 0)
            .collect()
    } else {
        base.groups
            .iter()
            .copied()
            .filter(|g| ext.groups.contains(g))
            .collect()
    };
    Ok(os_core::permissions::Identity { id, group, groups })
}

/// Re-evaluate live primary IAM and POSIX authorization for a running secondary `JobRunner` task
/// (R4 H1 / R5 H1–H2). Enforces monotonic `read_only` (`prior_read_only || !can_write`), binds
/// service-account principals to their non-reused `expected_sa_uid`, recomputes live POSIX
/// `(uid, gid, groups, root_squashed)`, and fails closed (`EACCES`) when the submitting principal
/// is absent, locked, disabled, replaced, removed from the org, blocked by SSO/deny policy, or
/// lacks both `mount_rw` and `mount_ro`.
pub(crate) fn authorize_sysroot_for_job(
    db: &Db,
    id: &str,
    cloud_uid: Option<u32>,
    sa_principal: Option<&str>,
    expected_sa_uid: Option<u32>,
    ns: &str,
    prior_read_only: bool,
) -> std::result::Result<JobSysrootAuth, Errno> {
    if id == DEFAULT_SYSROOT_ID {
        return Err(Errno::EACCES);
    }
    let sr = get_sysroot_by_id(db, id).ok_or(Errno::ENOENT)?;
    if sr.backing != SysrootBacking::Cloudfs {
        return Err(Errno::EINVAL);
    }
    let generation = sysroot_generation(db, &sr.id).ok_or(Errno::ESTALE)?;
    let caller = if let Some(sp) = sa_principal.map(str::trim).filter(|s| !s.is_empty()) {
        let exp_uid = expected_sa_uid.ok_or(Errno::EACCES)?;
        let rest = sp.strip_prefix("serviceAccount:").ok_or(Errno::EACCES)?;
        let (p_org, slug) = rest.split_once(':').ok_or(Errno::EACCES)?;
        if p_org != sr.org_slug || !has_table(db, "service_accounts") {
            return Err(Errno::EACCES);
        }
        #[derive(Deserialize)]
        struct SaRow {
            posix_uid: u32,
            disabled: i64,
        }
        let sa = db
            .rows::<SaRow>(
                "SELECT posix_uid, disabled FROM service_accounts WHERE org_id = ? AND slug = ?",
                vec![text(&sr.org_id), text(slug)],
            )
            .pop()
            .filter(|r| r.disabled == 0 && r.posix_uid == exp_uid)
            .ok_or(Errno::EACCES)?;
        ApiCaller {
            uid: sa.posix_uid,
            username: sp.to_owned(),
            sa_principal: Some(sp.to_owned()),
            session_key: None,
            scope: None,
            cred: None,
        }
    } else if let Some(uid) = cloud_uid {
        let (username, user) = db.user_by_id(uid).ok_or(Errno::EACCES)?;
        if user.locked {
            return Err(Errno::EACCES);
        }
        ApiCaller {
            uid,
            username,
            sa_principal: None,
            session_key: ns
                .strip_prefix("session.")
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            scope: None,
            cred: None,
        }
    } else {
        return Err(Errno::EACCES);
    };
    if !caller.allows_org(db, &sr.org_id) {
        return Err(Errno::EACCES);
    }
    let check = |perm| {
        crate::iam::check_permission_actor(
            db,
            &sr.org_id,
            &sr.org_slug,
            &sr.id,
            Some("sysroot"),
            Some(sr.backing.as_str()),
            &caller,
            perm,
        )
        .allowed
    };
    let can_write = check("sysroot.roots.mount_rw");
    if !can_write && !check("sysroot.roots.mount_ro") {
        return Err(Errno::EACCES);
    }
    let read_only = prior_read_only || !can_write;
    let posix_root = caller.sa_principal.is_none() && check("sysroot.roots.posix_root");
    let config = crate::iam::get_sysroot_posix_config(db, &sr.id);
    let (uid, gid, groups) = if caller.sa_principal.is_some() {
        (caller.uid, caller.uid, vec![])
    } else {
        let profile =
            crate::iam::get_or_default_oslogin_profile(db, caller.uid).ok_or(Errno::EACCES)?;
        (
            profile.posix_uid,
            profile.posix_gid,
            crate::iam::caller_org_group_gids(db, &sr.org_id, caller.uid),
        )
    };
    let posix = resolve_posix_identity(
        caller.uid,
        uid,
        gid,
        &groups,
        read_only,
        posix_root,
        config.root_squash,
        config.fs_group,
    );
    Ok(JobSysrootAuth {
        read_only,
        generation,
        uid: posix.uid,
        gid: posix.gid,
        groups: posix.groups,
        root_squashed: posix.root_squashed,
    })
}

// ---------------------------------------------------------------------------
// Public `/api/cloud/*` control plane router
// ---------------------------------------------------------------------------

async fn storage_fork(
    env: &Env,
    command: crate::storage_do::CatalogForkRequest,
) -> std::result::Result<Option<w::VolumeHead>, Errno> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(
        serde_json::to_string(&command)
            .map_err(|_| Errno::EIO)?
            .into(),
    ));
    let req = Request::new_with_init("https://storage/internal/catalog-fork", &init)
        .map_err(|_| Errno::EIO)?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{}", command.fork.tenant)))
        .map_err(|_| Errno::EIO)?
        .fetch_with_request(req)
        .await
        .map_err(|_| Errno::EIO)?;
    if resp.status_code() != 200 {
        return Err(resp
            .json::<w::VolumeError>()
            .await
            .map(|e| e.errno)
            .unwrap_or(Errno::EIO));
    }
    serde_json::from_str(&resp.text().await.map_err(|_| Errno::EIO)?).map_err(|_| Errno::EIO)
}

pub(crate) fn valid_generation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CatalogDelete {
    pub id: String,
    pub generation: String,
    pub tenant: Option<String>,
    pub volume_id: Option<String>,
    pub do_name: Option<String>,
    #[serde(default)]
    pub claim_generation: Option<u64>,
    /// Tenant DO shard (`org-<slug>`) holding `oci_claim_pins` for a digest-only OCI sysroot
    /// claim (`tenant = None, volume_id = None`, Phase 3 R3 B4/H1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_pin_tenant: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SysrootPurgeTarget {
    Authority { do_name: String },
    StorageVolume { tenant: String },
    DigestOciUnpin { tenant: String },
    Noop,
}

fn oci_pin_tenant_from_sysroot_id(id: &str) -> Option<String> {
    let rest = id.strip_prefix("sr:")?;
    let org_slug = rest.split(':').next()?;
    valid_slug(org_slug).then(|| org_tenant_name(org_slug))
}

fn classify_sysroot_purge(plan: &CatalogDelete) -> SysrootPurgeTarget {
    if let Some(name) = &plan.do_name {
        return SysrootPurgeTarget::Authority {
            do_name: name.clone(),
        };
    }
    if let (Some(tenant), Some(_)) = (&plan.tenant, &plan.volume_id) {
        return SysrootPurgeTarget::StorageVolume {
            tenant: tenant.clone(),
        };
    }
    if let Some(pin_tenant) = plan
        .oci_pin_tenant
        .clone()
        .or_else(|| plan.tenant.clone())
        .or_else(|| oci_pin_tenant_from_sysroot_id(&plan.id))
    {
        return SysrootPurgeTarget::DigestOciUnpin { tenant: pin_tenant };
    }
    SysrootPurgeTarget::Noop
}

fn clear_sysroot_policy(db: &mut Db, id: &str) {
    for table in ["iam_bindings", "iam_deny_policies", "tag_bindings"] {
        db.run(
            &format!("DELETE FROM {table} WHERE resource_id=?"),
            vec![text(id)],
        );
    }
    db.run(
        "DELETE FROM sysroot_posix_config WHERE sysroot_id=?",
        vec![text(id)],
    );
}

fn begin_sysroot_delete(
    db: &mut Db,
    sr: &SysrootRecord,
    actor: &str,
) -> std::result::Result<CatalogDelete, Reply> {
    if sr.id == DEFAULT_SYSROOT_ID {
        return Err(Reply::error("Cannot delete the default sysroot", 409));
    }
    let generation =
        sysroot_generation(db, &sr.id).ok_or_else(|| Reply::error("Sysroot not found", 404))?;
    let claim_generation = if sr.do_name.is_some() {
        let Some(cg) = crate::cloudfs_claims::lookup_active_claim(db, &sr.id)
            .map(|c| c.generation)
            .filter(|&g| g >= 1)
        else {
            return Err(Reply::error(
                "CloudFS sysroot is missing an active claim generation",
                409,
            ));
        };
        Some(cg)
    } else {
        None
    };
    let started = db.rows::<ConfigVal>("UPDATE sysroots SET state='deleting',delete_actor=? WHERE id=? AND state!='deleting' RETURNING generation AS v",
        vec![text(actor), text(&sr.id)]);
    if !started.is_empty() {
        clear_sysroot_policy(db, &sr.id);
        crate::iam::bump_policy_epoch(db, &sr.org_id);
    }
    let oci_pin_tenant = if sr.backing == SysrootBacking::Oci
        && sr.tenant.is_none()
        && sr.volume_id.is_none()
        && sr.do_name.is_none()
    {
        Some(org_tenant_name(&sr.org_slug))
    } else {
        None
    };
    Ok(CatalogDelete {
        id: sr.id.clone(),
        generation,
        tenant: sr.tenant.clone(),
        volume_id: sr.volume_id.clone(),
        do_name: sr.do_name.clone(),
        claim_generation,
        oci_pin_tenant,
    })
}

fn finish_sysroot_delete(db: &mut Db, plan: &CatalogDelete) -> std::result::Result<(), Reply> {
    let matched = db.rows::<ConfigVal>(
        "SELECT id AS v FROM sysroots WHERE id=? AND generation=? AND state='deleting'",
        vec![text(&plan.id), text(&plan.generation)],
    );
    if matched.is_empty() {
        return Ok(());
    }
    if plan.do_name.is_some() {
        let Some(cg) = plan.claim_generation.filter(|&g| g >= 1) else {
            return Err(Reply::error(
                "CloudFS sysroot delete requires an explicit claim generation",
                409,
            ));
        };
        let retired =
            crate::cloudfs_claims::retire_claim_generation(db, &plan.id, cg, auth::now())
                .map_err(|_| Reply::error("CloudFS claim retirement rejected", 409))?;
        if !retired.is_some_and(|c| c.state == "deleted" && c.generation == cg) {
            return Err(Reply::error(
                "CloudFS claim retirement failed or generation mismatched",
                409,
            ));
        }
    }
    db.run(
        "DELETE FROM sysroots WHERE id=? AND generation=? AND state='deleting'",
        vec![text(&plan.id), text(&plan.generation)],
    );
    Ok(())
}

/// Purge all catalog, IAM, identity, invite, and publisher-key rows belonging to a non-personal org
/// after its backing sysroots have been purged. Preserves deleted `cloudfs_claims` rows (marked
/// `state = 'deleted'`) so monotonic generation counters never reset on slug recreation.
pub(crate) fn delete_org_records_db(db: &mut Db, org_id: &str, org_slug: &str) {
    let tenant = org_tenant_name(org_slug);
    let now = auth::now();
    let epoch = crate::iam::bump_policy_epoch(db, org_id);
    let _ = crate::iam::revoke_stale_org_credentials(db, org_id, epoch, None);

    if has_table(db, "org_invites") {
        db.run("DELETE FROM org_invites WHERE org_id = ?", vec![text(org_id)]);
    }
    if has_table(db, "org_invite_links") {
        db.run(
            "DELETE FROM org_invite_links WHERE org_id = ?",
            vec![text(org_id)],
        );
    }
    if has_table(db, "org_join_requests") {
        db.run(
            "DELETE FROM org_join_requests WHERE org_id = ?",
            vec![text(org_id)],
        );
    }
    if has_table(db, "publisher_key_wraps") && has_table(db, "publisher_keys") {
        if has_column(db, "publisher_key_wraps", "owner_id") {
            db.run(
                "DELETE FROM publisher_key_wraps WHERE owner_id = ?",
                vec![text(org_id)],
            );
        } else {
            db.run(
                "DELETE FROM publisher_key_wraps WHERE publisher_key_id IN (SELECT id FROM publisher_keys WHERE owner_id = ?)",
                vec![text(org_id)],
            );
        }
    }
    if has_table(db, "publisher_keys") {
        db.run(
            "DELETE FROM publisher_keys WHERE owner_id = ?",
            vec![text(org_id)],
        );
    }
    if has_table(db, "pinned_publisher_keys") {
        db.run(
            "DELETE FROM pinned_publisher_keys WHERE scope_org_id = ?",
            vec![text(org_id)],
        );
    }
    if has_table(db, "cloudfs_claims") {
        db.run(
            "UPDATE cloudfs_claims SET state = 'deleted', deleted_at = ? WHERE org_id = ? AND state = 'active'",
            vec![int(now), text(org_id)],
        );
    }
    if has_table(db, "volume_dek_requests") {
        db.run(
            "DELETE FROM volume_dek_requests WHERE tenant = ?",
            vec![text(&tenant)],
        );
    }
    db.run(
        "DELETE FROM sysroot_posix_config WHERE sysroot_id IN (SELECT id FROM sysroots WHERE org_id = ?)",
        vec![text(org_id)],
    );
    for table in [
        "iam_bindings",
        "iam_deny_policies",
        "iam_custom_roles",
        "tag_bindings",
        "tag_values",
        "tag_keys",
        "org_policy_epochs",
        "service_account_keys",
        "workload_identity_bindings",
        "service_accounts",
        "org_security_policies",
        "org_oidc_providers",
        "session_auth_meta",
        "iam_audit_events",
    ] {
        if has_table(db, table) {
            db.run(
                &format!("DELETE FROM {table} WHERE org_id = ?"),
                vec![text(org_id)],
            );
        }
    }
    db.run(
        "DELETE FROM org_group_members WHERE group_id IN (SELECT id FROM org_groups WHERE org_id = ?)",
        vec![text(org_id)],
    );
    db.run("DELETE FROM org_groups WHERE org_id = ?", vec![text(org_id)]);
    db.run("DELETE FROM org_members WHERE org_id = ?", vec![text(org_id)]);
    db.run("DELETE FROM sysroots WHERE org_id = ?", vec![text(org_id)]);
    db.run("DELETE FROM namespaces WHERE org_id = ?", vec![text(org_id)]);
    db.run(
        "DELETE FROM volume_granter_key_history WHERE tenant = ?",
        vec![text(&tenant)],
    );
    db.run(
        "DELETE FROM pending_volume_revocations WHERE tenant = ?",
        vec![text(&tenant)],
    );
    catalog::soft_revoke_org_catalog_ddis(db, org_id, now);
    // Permanently tombstone the retired slug so a future org cannot inherit prior `org-<slug>`
    // Durable Objects (`ClusterState`, `Registry`, or uncataloged `StorageVolume` shards).
    ensure_retired_org_slugs_table(db);
    db.run(
        "INSERT OR IGNORE INTO retired_org_slugs(slug, org_id, retired_at) VALUES(?, ?, ?)",
        vec![text(org_slug), text(org_id), int(now)],
    );
    db.run("DELETE FROM orgs WHERE id = ?", vec![text(org_id)]);
}

pub(crate) type PreparedOrgDelete = (String, String, u64, Option<Vec<CatalogDelete>>);

pub(crate) fn prepare_org_delete_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
) -> std::result::Result<PreparedOrgDelete, Reply> {
    if caller.sa_principal.is_some() || caller.machine_credential() || is_guest_id(caller.uid) {
        return Err(Reply::error(
            "Only a signed-in human Owner may delete an organization",
            403,
        ));
    }
    let Some(org_view) = get_org_view_by_slug(db, org_slug) else {
        return Err(Reply::error("Organization not found", 404));
    };
    if org_view.is_personal {
        return Err(Reply::error("Cannot delete a personal workspace", 409));
    }
    if !caller.allows_org(db, &org_view.org.id)
        || caller.forced_ro()
        || caller.has_narrow_resource_pin()
        || caller.scope.as_ref().is_some_and(|s| s.volumes_ro)
    {
        return Err(Reply::error("Permission denied", 403));
    }
    if crate::iam::require_iam(
        db,
        &org_view.org.id,
        &org_view.org.slug,
        &org_view.org.id,
        caller,
        "org.owners.manage",
        false,
    )
    .is_err()
        || member_role(db, &org_view.org.id, caller.uid) != Some(OrgRole::Owner)
    {
        return Err(Reply::error(
            "Only an active Owner may delete an organization",
            403,
        ));
    }
    let expected_created_at = org_view.org.created_at;
    let actor = format!("user:{}", caller.uid);
    #[derive(Deserialize)]
    struct OrgSysrootPreflightRow {
        id: String,
        #[serde(default)]
        volume_id: Option<String>,
    }
    let sr_rows: Vec<OrgSysrootPreflightRow> = db.rows::<OrgSysrootPreflightRow>(
        "SELECT id, volume_id FROM sysroots WHERE org_id = ?",
        vec![text(&org_view.org.id)],
    );
    // Phase 3 R6 (R5-H6): Preflight EVERY sysroot in the org BEFORE initiating deletion on any
    // sysroot so standalone `ro_volume_ids` (which `has_narrow_resource_pin()` intentionally
    // allows through for control-plane reads/unrelated orgs) can NEVER be bypassed via org
    // deletion cascade!
    let mut sysroots = Vec::with_capacity(sr_rows.len());
    for row in sr_rows {
        if row
            .volume_id
            .as_deref()
            .is_some_and(|v| caller.volume_forced_ro(v))
        {
            return Err(Reply {
                status: 403,
                body: json!({
                    "error": "EROFS",
                    "message": "Read-only volume restriction prevents deleting this organization",
                }),
                cookie: None,
                commit: false,
            });
        }
        if let Some(sr) = lookup_sysroot(db, &row.id, true) {
            if caller.sysroot_forced_ro(&sr) {
                return Err(Reply {
                    status: 403,
                    body: json!({
                        "error": "EROFS",
                        "message": "Read-only volume restriction prevents deleting this organization",
                    }),
                    cookie: None,
                    commit: false,
                });
            }
            sysroots.push(sr);
        }
    }
    let mut plans = Vec::new();
    for sr in &sysroots {
        plans.push(begin_sysroot_delete(db, sr, &actor)?);
    }
    if plans.is_empty() {
        delete_org_records_db(db, &org_view.org.id, &org_view.org.slug);
        return Ok((org_view.org.id, org_view.org.slug, expected_created_at, None));
    }
    db.run(
        "UPDATE orgs SET state = 'deleting' WHERE id = ? AND created_at = ?",
        vec![text(&org_view.org.id), int(expected_created_at)],
    );
    Ok((
        org_view.org.id,
        org_view.org.slug,
        expected_created_at,
        Some(plans),
    ))
}

pub(crate) fn finalize_org_delete_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    expected_created_at: u64,
) -> Reply {
    #[derive(Deserialize)]
    struct OrgDeleteCheck {
        created_at: u64,
        state: String,
    }
    let Some(row) = db
        .rows::<OrgDeleteCheck>(
            "SELECT created_at, state FROM orgs WHERE id = ? LIMIT 1",
            vec![text(org_id)],
        )
        .pop()
    else {
        return Reply::error("Organization no longer exists", 404);
    };
    if row.created_at != expected_created_at || row.state != "deleting" {
        return Reply::error(
            "Organization delete aborted: target organization is no longer the deleting instance",
            409,
        );
    }
    let remaining = db.rows::<ConfigVal>(
        "SELECT id AS v FROM sysroots WHERE org_id = ? LIMIT 1",
        vec![text(org_id)],
    );
    if !remaining.is_empty() {
        return Reply::error(
            "Organization still has pending sysroot purges; retry delete",
            503,
        );
    }
    delete_org_records_db(db, org_id, org_slug);
    Reply::ok(json!({ "deleted": org_id, "slug": org_slug }))
}

// ---------------------------------------------------------------------------
// Direct DB handlers for org lifecycle, context, break-glass, and claims
// ---------------------------------------------------------------------------

pub(crate) fn cloud_context_db(db: &mut Db, caller: Option<&ApiCaller>) -> Reply {
    let bg_disabled = break_glass_disabled(db);
    let Some(c) = caller else {
        return Reply::ok(json!({
            "signed_in": false,
            "uid": os_core::permissions::GUEST,
            "username": "guest",
            "break_glass_disabled": bg_disabled,
            "can_manage_break_glass": false,
            "default_org_id": "",
            "default_namespace_id": "",
            "default_sysroot_id": "",
            "orgs": [],
            "memberships": [],
            "namespaces": [],
            "sysroots": [],
        }));
    };
    let can_manage_bg = c.can_manage_break_glass(db);
    let (default_org_id, default_namespace_id) = if c.sa_principal.is_some() {
        let org = c.pinned_org().unwrap_or("").to_owned();
        (org, String::new())
    } else {
        // Safely backfill a personal workspace for pre-upgrade human accounts lacking one,
        // without ever seizing a colliding non-personal org or another user's workspace.
        if !is_guest_id(c.uid) && db.user_by_id(c.uid).is_some() {
            let _ = provision_personal_workspace(db, c.uid, &c.username);
        }
        let p_org = personal_org_id(c.uid);
        let p_ns = personal_namespace_id(c.uid);
        let owns_personal = get_org_view_by_id(db, &p_org)
            .is_some_and(|v| v.is_personal && v.owner_uid == Some(c.uid));
        if owns_personal {
            let has_ns = get_namespace(db, &p_org, DEFAULT_NS_SLUG).is_some();
            (p_org, if has_ns { p_ns } else { String::new() })
        } else {
            (String::new(), String::new())
        }
    };
    let orgs = list_user_org_views(db, c);
    let memberships = list_user_memberships(db, c);
    let namespaces = list_user_namespaces(db, c);
    let sysroots: Vec<WorkerSysrootClaimView> = list_user_sysroots(db, c)
        .into_iter()
        .map(|sr| sysroot_claim_view_for_caller(db, c, sr))
        .collect();
    Reply::ok(json!({
        "signed_in": true,
        "uid": c.uid,
        "username": c.username,
        "break_glass_disabled": bg_disabled,
        "can_manage_break_glass": can_manage_bg,
        "default_org_id": default_org_id,
        "default_namespace_id": default_namespace_id,
        "default_sysroot_id": "",
        "orgs": orgs,
        "memberships": memberships,
        "namespaces": namespaces,
        "sysroots": sysroots,
    }))
}

pub(crate) fn break_glass_db(db: &mut Db, caller: &ApiCaller, disabled: bool) -> Reply {
    if !caller.can_manage_break_glass(db) {
        return Reply::error(
            "Only the root account may change its own bootstrap-root break-glass setting",
            403,
        );
    }
    if !caller.has_active_sudo(db) {
        return Reply::error(
            "Active step-up reauthentication (pqcSudo) is required to change break-glass policy",
            403,
        );
    }
    set_break_glass_disabled(db, disabled);
    Reply::ok(json!({
        "break_glass_disabled": disabled,
    }))
}

pub(crate) fn create_org_db(
    db: &mut Db,
    caller: &ApiCaller,
    body: CreateOrgReq,
    max_orgs_per_user: Option<usize>,
) -> Reply {
    if !valid_slug(&body.slug) {
        return Reply::error(
            "Invalid organization slug (lowercase alphanumeric and hyphens, 1-32 chars)",
            400,
        );
    }
    if is_reserved_org_slug(&body.slug) {
        return Reply::error(
            "Organization slug is reserved ('default' and 'personal-*' are disallowed)",
            400,
        );
    }
    let display_name = match clean_display_name(&body.display_name, &body.slug) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if caller.sa_principal.is_some()
        || caller.machine_credential()
        || caller.pinned_org().is_some()
        || caller.forced_ro()
    {
        return Reply::error(
            "Org-scoped, service-account, or read-only credentials cannot create organizations",
            403,
        );
    }
    let Some(max_orgs) = max_orgs_per_user else {
        return Reply::error(
            "Organization creation disabled: invalid MAX_ORGS_PER_USER configuration",
            503,
        );
    };
    let owned = count_owned_non_personal_orgs(db, caller.uid);
    if owned >= max_orgs {
        return Reply::error(
            &format!("Organization quota exceeded (max {max_orgs} owned organizations per user)"),
            403,
        );
    }
    if is_retired_org_slug(db, &body.slug) {
        return Reply::error(
            "Organization slug was previously deleted and cannot be reused",
            409,
        );
    }
    if get_org_by_slug(db, &body.slug).is_some() {
        return Reply::error("Organization already exists", 409);
    }
    let now = auth::now();
    let org_id = org_id_for(&body.slug);
    let ns_id = namespace_id_for(&body.slug, DEFAULT_NS_SLUG);
    db.run(
        "INSERT INTO orgs(id, slug, display_name, created_at, is_personal, owner_uid, discoverable) \
         VALUES(?, ?, ?, ?, 0, ?, 0)",
        vec![
            text(&org_id),
            text(&body.slug),
            text(&display_name),
            int(now),
            int(caller.uid),
        ],
    );
    db.run(
        "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, 'owner', ?)",
        vec![text(&org_id), int(caller.uid), int(now)],
    );
    db.run(
        "INSERT INTO namespaces(id, org_id, slug, display_name, created_at) VALUES(?, ?, ?, ?, ?)",
        vec![
            text(&ns_id),
            text(&org_id),
            text(DEFAULT_NS_SLUG),
            text("default"),
            int(now),
        ],
    );
    let org = OrgView {
        org: OrgRecord {
            id: org_id.clone(),
            slug: body.slug.clone(),
            display_name,
            created_at: now,
        },
        is_personal: false,
        owner_uid: Some(caller.uid),
        discoverable: false,
    };
    let namespace = NamespaceRecord {
        id: ns_id,
        org_id,
        org_slug: body.slug,
        slug: DEFAULT_NS_SLUG.into(),
        display_name: "default".into(),
        created_at: now,
    };
    let mut reply = Reply::ok(json!({ "org": org, "namespace": namespace }));
    reply.status = 201;
    reply
}

pub(crate) fn list_discoverable_orgs_db(db: &Db, caller: &ApiCaller) -> Reply {
    let rows = db.rows::<OrgRow>(
        "SELECT id, slug, display_name, created_at, is_personal, owner_uid, discoverable \
         FROM orgs WHERE discoverable = 1 AND is_personal = 0 ORDER BY display_name, slug",
        vec![],
    );
    let has_join_tbl = has_table(db, "org_join_requests");
    let orgs: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            let view: OrgView = row.into();
            let is_member = caller.sa_principal.is_none()
                && member_role(db, &view.org.id, caller.uid).is_some();
            let pending_join_request = has_join_tbl
                && caller.sa_principal.is_none()
                && !db
                    .rows::<serde_json::Value>(
                        "SELECT 1 FROM org_join_requests WHERE org_id = ? AND requester_uid = ? AND status = 'pending'",
                        vec![text(&view.org.id), int(caller.uid)],
                    )
                    .is_empty();
            json!({
                "id": view.org.id,
                "slug": view.org.slug,
                "display_name": view.org.display_name,
                "created_at": view.org.created_at,
                "is_personal": view.is_personal,
                "owner_uid": view.owner_uid,
                "discoverable": view.discoverable,
                "is_member": is_member,
                "pending_join_request": pending_join_request,
            })
        })
        .collect();
    Reply::ok(json!({ "orgs": orgs }))
}

pub(crate) fn patch_org_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: PatchOrgReq,
) -> Reply {
    let Some(mut view) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if !caller.allows_org(db, &view.org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &view.org.id,
        &view.org.slug,
        &view.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to update organization", 403);
    }
    if let Some(ref raw_name) = body.display_name {
        match clean_display_name(raw_name, &view.org.slug) {
            Ok(cleaned) => view.org.display_name = cleaned,
            Err(r) => return r,
        }
    }
    if let Some(disc) = body.discoverable {
        if view.is_personal && disc {
            return Reply::error("Personal workspaces cannot be made discoverable", 400);
        }
        view.discoverable = disc;
    }
    db.run(
        "UPDATE orgs SET display_name = ?, discoverable = ? WHERE id = ?",
        vec![
            text(&view.org.display_name),
            int(u8::from(view.discoverable)),
            text(&view.org.id),
        ],
    );
    let actor = caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username));
    crate::identity::record_audit(
        db,
        &view.org.id,
        caller.uid,
        &actor,
        "org.update",
        &view.org.id,
        "allow",
        &format!("discoverable={}", view.discoverable),
    );
    Reply::ok(json!({ "org": view }))
}

pub(crate) fn leave_org_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
) -> (Reply, Option<String>) {
    if caller.sa_principal.is_some() || caller.machine_credential() || is_guest_id(caller.uid) {
        return (
            Reply::error("Only signed-in human accounts may leave an organization", 403),
            None,
        );
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return (Reply::error("Organization not found", 404), None);
    };
    if org.is_personal {
        return (
            Reply::error("Cannot leave your personal workspace", 409),
            None,
        );
    }
    if is_org_deleting(db, &org.org.id) {
        return (Reply::error("Organization is being deleted", 409), None);
    }
    if !caller.allows_org(db, &org.org.id)
        || caller.forced_ro()
        || caller.has_narrow_resource_pin()
    {
        return (Reply::error("Permission denied", 403), None);
    }
    let Some(role) = member_role(db, &org.org.id, caller.uid) else {
        return (
            Reply::error("Account is not a member of this organization", 404),
            None,
        );
    };
    if role == OrgRole::Owner && remaining_active_owners(db, &org.org.id, caller.uid) == 0 {
        return (
            Reply::error(
                "Cannot leave organization as the last active Owner; transfer ownership or delete the organization first",
                409,
            ),
            None,
        );
    }
    let tenant = org_tenant_name(&org.org.slug);
    let before_snap = snapshot_org_user_volume_access(db, &org.org.id, &org.org.slug, caller.uid);
    db.run(
        "DELETE FROM org_members WHERE org_id = ? AND uid = ?",
        vec![text(&org.org.id), int(caller.uid)],
    );
    db.run(
        "DELETE FROM org_group_members WHERE uid = ? AND group_id IN (SELECT id FROM org_groups WHERE org_id = ?)",
        vec![int(caller.uid), text(&org.org.id)],
    );
    crate::identity::revoke_org_member_oidc_state(db, &org.org.id, caller.uid);
    if role == OrgRole::Owner {
        sync_org_owner_uid(db, &org.org.id, caller.uid, org.owner_uid);
        publisher_keys::flag_org_wrapped_keys_rotation_required(db, &org.org.id);
    }
    let epoch = crate::iam::bump_policy_epoch(db, &org.org.id);
    let _ = crate::iam::revoke_stale_org_credentials(db, &org.org.id, epoch, Some(caller.uid));
    let lost = diff_and_enqueue_volume_revocations(db, before_snap);
    let actor = format!("user:{}", caller.username);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.member.leave",
        &org.org.id,
        "allow",
        &format!("previous_role={}", role.as_str()),
    );
    let drain = (!lost.is_empty()).then_some(tenant);
    (
        Reply::ok(json!({
            "left": org.org.slug,
            "org_id": org.org.id,
            "policy_epoch": epoch,
        })),
        drain,
    )
}

#[allow(dead_code)]
pub(crate) fn transfer_owner_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: TransferOwnerReq,
) -> Reply {
    transfer_owner_db_with_limit(db, caller, org_slug, body, Some(DEFAULT_MAX_ORGS_PER_USER))
}

pub(crate) fn transfer_owner_db_with_limit(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: TransferOwnerReq,
    max_orgs_per_user: Option<usize>,
) -> Reply {
    if caller.sa_principal.is_some() || caller.machine_credential() || is_guest_id(caller.uid) {
        return Reply::error(
            "Only a signed-in human Owner may transfer organization ownership",
            403,
        );
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Cannot transfer ownership of a personal workspace", 409);
    }
    if is_org_deleting(db, &org.org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    if !caller.allows_org(db, &org.org.id)
        || caller.forced_ro()
        || caller.has_narrow_resource_pin()
    {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.owners.manage",
        false,
    )
    .is_err()
        || member_role(db, &org.org.id, caller.uid) != Some(OrgRole::Owner)
    {
        return Reply::error("Only an active Owner may transfer ownership", 403);
    }
    if body.target_uid == caller.uid {
        return Reply::error("Cannot transfer ownership to yourself", 400);
    }
    if is_guest_id(body.target_uid) {
        return Reply::error("Cannot transfer ownership to guest account", 400);
    }
    let Some((target_name, target_user)) = db.user_by_id(body.target_uid) else {
        return Reply::error("Target account not found", 404);
    };
    if target_user.locked {
        return Reply::error("Cannot transfer ownership to a locked account", 409);
    }
    if !is_usable_org_owner_uid(db, &org.org.id, body.target_uid) {
        return Reply::error(
            "Cannot transfer ownership to an account that is ineligible to sign into this organization (root break-glass is disabled without an active org OIDC binding)",
            409,
        );
    }
    let Some(target_role) = member_role(db, &org.org.id, body.target_uid) else {
        return Reply::error(
            "Target account must already be a member of this organization",
            404,
        );
    };
    if target_role != OrgRole::Owner
        && let Err(r) = check_owner_org_quota(db, body.target_uid, max_orgs_per_user)
    {
        return r;
    }
    db.run(
        "UPDATE org_members SET role = 'owner' WHERE org_id = ? AND uid = ?",
        vec![text(&org.org.id), int(body.target_uid)],
    );
    db.run(
        "UPDATE org_members SET role = 'admin' WHERE org_id = ? AND uid = ?",
        vec![text(&org.org.id), int(caller.uid)],
    );
    if active_owner_uids(db, &org.org.id).is_empty() {
        return Reply::error(
            "Cannot transfer ownership: organization must retain at least one usable active Owner",
            409,
        );
    }
    db.run(
        "UPDATE orgs SET owner_uid = ? WHERE id = ?",
        vec![int(body.target_uid), text(&org.org.id)],
    );
    // Caller stepped down from `owner` -> flag active wrapped org publisher keys for rotation.
    publisher_keys::flag_org_wrapped_keys_rotation_required(db, &org.org.id);
    let epoch = crate::iam::bump_policy_epoch(db, &org.org.id);
    let _ = crate::iam::revoke_stale_org_credentials(db, &org.org.id, epoch, Some(caller.uid));
    let _ = crate::iam::revoke_stale_org_credentials(db, &org.org.id, epoch, Some(body.target_uid));
    let actor = format!("user:{}", caller.username);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.owner.transfer",
        &org.org.id,
        "allow",
        &format!("target_uid={} target={target_name}", body.target_uid),
    );
    Reply::ok(json!({
        "ok": true,
        "org_id": org.org.id,
        "org_slug": org.org.slug,
        "new_owner_uid": body.target_uid,
        "new_owner_username": target_name,
        "previous_owner_uid": caller.uid,
        "previous_owner_role": "admin",
        "policy_epoch": epoch,
    }))
}

#[allow(dead_code)]
pub(crate) fn upsert_member_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: UpsertMemberReq,
) -> (Reply, Option<String>) {
    upsert_member_db_with_limit(db, caller, org_slug, body, Some(DEFAULT_MAX_ORGS_PER_USER))
}

pub(crate) fn upsert_member_db_with_limit(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: UpsertMemberReq,
    max_orgs_per_user: Option<usize>,
) -> (Reply, Option<String>) {
    let Some(org_view) = get_org_view_by_slug(db, org_slug) else {
        return (Reply::error("Organization not found", 404), None);
    };
    if org_view.is_personal {
        return (
            Reply::error("Personal workspaces cannot add or modify members", 403),
            None,
        );
    }
    let current_owner_uid = org_view.owner_uid;
    let org = org_view.org;
    if is_org_deleting(db, &org.id) {
        return (Reply::error("Organization is being deleted", 409), None);
    }
    if !caller.allows_org(db, &org.id)
        || caller.forced_ro()
        || caller.has_narrow_resource_pin()
    {
        return (Reply::error("Permission denied", 403), None);
    }
    if crate::iam::require_iam(
        db,
        &org.id,
        &org.slug,
        &org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return (Reply::error("Requires Owner or Admin role", 403), None);
    }
    let Some(target) = db.user(&body.username) else {
        return (Reply::error("Cloud account not found", 404), None);
    };
    if is_guest_id(target.id) {
        return (
            Reply::error("Cannot add guest account to an organization", 400),
            None,
        );
    }
    let existing_role = member_role(db, &org.id, target.id);
    if (body.role == OrgRole::Owner || existing_role == Some(OrgRole::Owner))
        && crate::iam::require_iam(
            db,
            &org.id,
            &org.slug,
            &org.id,
            caller,
            "org.owners.manage",
            false,
        )
        .is_err()
    {
        return (
            Reply::error("Only an Owner may grant or modify the Owner role", 403),
            None,
        );
    }
    if existing_role == Some(OrgRole::Owner)
        && body.role != OrgRole::Owner
        && remaining_active_owners(db, &org.id, target.id) == 0
    {
        return (
            Reply::error("Cannot demote the last active Owner of an organization", 409),
            None,
        );
    }
    if body.role == OrgRole::Owner
        && existing_role != Some(OrgRole::Owner)
        && let Err(r) = check_owner_org_quota(db, target.id, max_orgs_per_user)
    {
        return (r, None);
    }
    let before_snap = snapshot_org_user_volume_access(db, &org.id, &org.slug, target.id);
    let now = auth::now();
    db.run(
        "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?) \
         ON CONFLICT(org_id, uid) DO UPDATE SET role = excluded.role",
        vec![
            text(&org.id),
            int(target.id),
            text(body.role.as_str()),
            int(now),
        ],
    );
    if existing_role == Some(OrgRole::Owner) && body.role != OrgRole::Owner {
        sync_org_owner_uid(db, &org.id, target.id, current_owner_uid);
        publisher_keys::flag_org_wrapped_keys_rotation_required(db, &org.id);
    }
    let epoch = crate::iam::bump_policy_epoch(db, &org.id);
    let _ = crate::iam::revoke_stale_org_credentials(db, &org.id, epoch, Some(target.id));
    let lost = diff_and_enqueue_volume_revocations(db, before_snap);
    let drain = (!lost.is_empty()).then(|| org_tenant_name(&org.slug));
    let actor = caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username));
    crate::identity::record_audit(
        db,
        &org.id,
        caller.uid,
        &actor,
        "org.member.set",
        &org.id,
        "allow",
        &format!("target={} role={}", body.username, body.role.as_str()),
    );
    (
        Reply::ok(json!({
            "member": OrgMemberRecord {
                org_id: org.id,
                uid: target.id,
                username: body.username,
                role: body.role,
                joined_at: now,
            },
            "policy_epoch": epoch,
        })),
        drain,
    )
}

pub(crate) fn remove_member_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    target_name: &str,
) -> (Reply, Option<String>) {
    let Some(org_view) = get_org_view_by_slug(db, org_slug) else {
        return (Reply::error("Organization not found", 404), None);
    };
    if org_view.is_personal {
        return (
            Reply::error("Cannot remove members from a personal workspace", 409),
            None,
        );
    }
    let current_owner_uid = org_view.owner_uid;
    let org = org_view.org;
    if !caller.allows_org(db, &org.id)
        || caller.forced_ro()
        || caller.has_narrow_resource_pin()
    {
        return (Reply::error("Permission denied", 403), None);
    }
    if crate::iam::require_iam(
        db,
        &org.id,
        &org.slug,
        &org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return (Reply::error("Requires Owner or Admin role", 403), None);
    }
    let Some(target) = db.user(target_name) else {
        return (Reply::error("Cloud account not found", 404), None);
    };
    let Some(target_role) = member_role(db, &org.id, target.id) else {
        return (
            Reply::error("Account is not a member of this organization", 404),
            None,
        );
    };
    if target_role == OrgRole::Owner
        && crate::iam::require_iam(
            db,
            &org.id,
            &org.slug,
            &org.id,
            caller,
            "org.owners.manage",
            false,
        )
        .is_err()
    {
        return (
            Reply::error("Only an Owner may remove an Owner", 403),
            None,
        );
    }
    if target_role == OrgRole::Owner && remaining_active_owners(db, &org.id, target.id) == 0 {
        return (
            Reply::error("Cannot remove the last active Owner of an organization", 409),
            None,
        );
    }
    let tenant = org_tenant_name(&org.slug);
    let before_snap = snapshot_org_user_volume_access(db, &org.id, &org.slug, target.id);
    db.run(
        "DELETE FROM org_members WHERE org_id = ? AND uid = ?",
        vec![text(&org.id), int(target.id)],
    );
    db.run(
        "DELETE FROM org_group_members WHERE uid = ? AND group_id IN (SELECT id FROM org_groups WHERE org_id = ?)",
        vec![int(target.id), text(&org.id)],
    );
    crate::identity::revoke_org_member_oidc_state(db, &org.id, target.id);
    if target_role == OrgRole::Owner {
        sync_org_owner_uid(db, &org.id, target.id, current_owner_uid);
        publisher_keys::flag_org_wrapped_keys_rotation_required(db, &org.id);
    }
    let epoch = crate::iam::bump_policy_epoch(db, &org.id);
    let _ = crate::iam::revoke_stale_org_credentials(db, &org.id, epoch, Some(target.id));
    let lost = diff_and_enqueue_volume_revocations(db, before_snap);
    let actor = caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username));
    crate::identity::record_audit(
        db,
        &org.id,
        caller.uid,
        &actor,
        "org.member.remove",
        &org.id,
        "allow",
        &format!("target={target_name}"),
    );
    let plan = (!lost.is_empty()).then_some(tenant);
    (
        Reply::ok(json!({ "removed": target_name, "policy_epoch": epoch })),
        plan,
    )
}

/// Validate that an image-backed (`SysrootBacking::Oci`) source sysroot still points to an
/// active, visible, non-revoked, dual-signed v4 catalog entry pinned in `source.org_id` (H3)
/// and matching `expected_root_sha384`.
pub(crate) fn validate_oci_fork_source_db(
    db: &Db,
    caller: &ApiCaller,
    source: &SysrootRecord,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> std::result::Result<(String, String), Reply> {
    let (Some(catalog_id), Some(expected_root)) = lookup_sysroot_catalog_meta(db, &source.id) else {
        return Err(Reply::error(
            "Unverified image-backed sysroot cannot be forked without catalog_id and expected_root_sha384",
            403,
        ));
    };
    let verified = catalog::verify_catalog_entry_for_claim(
        db,
        caller,
        &catalog_id,
        &source.org_id,
        pinned_trust_sha384,
        now,
    )?;
    if expected_root != verified.root_digest_sha384 {
        return Err(Reply::error(
            "Source sysroot expected_root_sha384 does not match catalog entry",
            403,
        ));
    }
    Ok((verified.catalog_id, verified.root_digest_sha384))
}

/// Verified materialization state for a `SysrootBacking::Oci` catalog claim (Phase 3 R2 B1).
/// Prevents ever inserting a `state = 'ready'` OCI sysroot with an unmaterialized empty `volume_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OciClaimBacking {
    /// Same-tenant source volume head was verified equal to `expected_root_sha384` and forked into
    /// canonical `(org-<org_slug>, sr_<org_slug>_<ns_slug>_<slug>)`.
    /// Production HTTP handlers always fork via `materialize_oci_catalog_claim_http` (two-phase
    /// `STORAGE` DO observe + commit); this variant exists strictly for pure-SQLite unit tests.
    #[cfg(all(test, unix))]
    MaterializedVolume,
    /// Digest-pinned OCI registry manifest (`<repo>@sha256:<64hex>`) was verified and pinned in
    /// target tenant `STORAGE` DO (`tenant = None, volume_id = None`).
    /// Production HTTP handlers reserve, verify, and pin via `materialize_oci_catalog_claim_http`;
    /// this variant exists strictly for pure-SQLite unit tests.
    #[cfg(all(test, unix))]
    MaterializedDigestOci { image_ref: String },
    /// No verified backing materialization — always rejected with HTTP `409`.
    Unmaterialized,
}

fn err_catalog_backing_not_materialized(msg: &str) -> Reply {
    Reply {
        status: 409,
        body: json!({
            "error": "catalog_backing_not_materialized",
            "message": msg,
        }),
        cookie: None,
        commit: false,
    }
}

fn err_catalog_root_digest_mismatch(msg: &str) -> Reply {
    Reply {
        status: 409,
        body: json!({
            "error": "catalog_root_digest_mismatch",
            "message": msg,
        }),
        cookie: None,
        commit: false,
    }
}

fn is_unmaterialized_claim_fork_err(
    err: Errno,
    source_generation: &str,
    source_is_catalog_volume: bool,
) -> bool {
    err == Errno::ENOENT
        || (err == Errno::ESTALE && source_is_catalog_volume && source_generation.is_empty())
}

fn err_catalog_signature_referrer_required(msg: &str) -> Reply {
    Reply {
        status: 409,
        body: json!({
            "error": "catalog_signature_referrer_required",
            "message": msg,
        }),
        cookie: None,
        commit: false,
    }
}

fn err_catalog_graph_limit_exceeded(msg: &str) -> Reply {
    Reply {
        status: 409,
        body: json!({
            "error": "catalog_backing_graph_limit_exceeded",
            "message": msg,
        }),
        cookie: None,
        commit: false,
    }
}

/// Phase 3 R4 B1: Fail closed on unbacked encrypted (`private`/`org`) digest-only OCI registry
/// claims until Wave E encrypted OCI snapshot key wrapping is supported.
fn err_encrypted_registry_only_claim_unsupported() -> Reply {
    Reply {
        status: 409,
        body: json!({
            "error": "encrypted_registry_only_claim_unsupported",
            "message": "Encrypted private/org catalog entries require a materialized same-tenant volume; digest-only registry OCI claims are supported only for official_public (public_unencrypted) images",
        }),
        cookie: None,
        commit: false,
    }
}

/// Phase 3 R4 H5: Authorize and begin sysroot deletion, blocking targets whose `volume_id` is
/// read-only under `scope.volumes_ro` or `scope.ro_volume_ids` (not only `sysroot_ro`).
pub(crate) fn prepare_sysroot_delete_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    ns_slug: &str,
    sr_slug: &str,
) -> Reply {
    let Some(org) = get_org_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if !caller.allows_org(db, &org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    let Some(ns) = get_namespace(db, &org.id, ns_slug) else {
        return Reply::error("Namespace not found", 404);
    };
    if caller.pinned_ns().is_some_and(|p| p != ns.id) {
        return Reply::error("Permission denied", 403);
    }
    let id = sysroot_id_for(&org.slug, &ns.slug, sr_slug);
    let Some(sr) = lookup_sysroot(db, &id, true) else {
        return Reply::error("Sysroot not found", 404);
    };
    if !caller.includes_sysroot_write(&sr) || caller.sysroot_forced_ro(&sr) {
        return Reply::error("Permission denied", 403);
    }
    if sr.id == DEFAULT_SYSROOT_ID {
        return Reply::error("Cannot delete the seeded default cloud sysroot", 409);
    }
    let actor = format!(
        "{}:{}",
        caller.sa_principal.as_deref().unwrap_or("user"),
        caller.uid
    );
    let retry = !db
        .rows::<ConfigVal>(
            "SELECT generation v FROM sysroots WHERE id=? AND state='deleting' AND delete_actor=?",
            vec![text(&sr.id), text(&actor)],
        )
        .is_empty();
    let del_eval = crate::iam::check_permission_actor(
        db,
        &org.id,
        &org.slug,
        &sr.id,
        Some("sysroot"),
        Some(sr.backing.as_str()),
        caller,
        "sysroot.roots.delete",
    );
    let creator_allowed = del_eval.effect != IamEffect::Deny
        && sr.created_by == caller.uid
        && crate::iam::require_iam(
            db,
            &org.id,
            &org.slug,
            &sr.id,
            caller,
            "sysroot.roots.create",
            false,
        )
        .is_ok();
    if !del_eval.allowed
        && !creator_allowed
        && !(retry && del_eval.effect != IamEffect::Deny)
    {
        return Reply::error(&format!("Permission denied: {}", del_eval.reason), 403);
    }
    match begin_sysroot_delete(db, &sr, &actor) {
        Ok(plan) => Reply::ok(json!(plan)),
        Err(r) => r,
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSysrootWireReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    pub backing: SysrootBacking,
    #[serde(default)]
    pub image_ref: Option<String>,
    #[serde(default)]
    pub catalog_id: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub bootable: bool,
}

#[cfg(all(test, unix))]
pub(crate) fn create_sysroot_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    ns_slug: &str,
    body: CreateSysrootReq,
) -> Reply {
    create_sysroot_with_catalog_and_backing_db(
        db,
        caller,
        org_slug,
        ns_slug,
        body,
        None,
        None,
        auth::now(),
        OciClaimBacking::Unmaterialized,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_sysroot_with_catalog_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    ns_slug: &str,
    body: CreateSysrootReq,
    catalog_id: Option<String>,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Reply {
    create_sysroot_with_catalog_and_backing_db(
        db,
        caller,
        org_slug,
        ns_slug,
        body,
        catalog_id,
        pinned_trust_sha384,
        now,
        OciClaimBacking::Unmaterialized,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_sysroot_with_catalog_and_backing_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    ns_slug: &str,
    body: CreateSysrootReq,
    catalog_id: Option<String>,
    pinned_trust_sha384: Option<&str>,
    now: u64,
    oci_backing: OciClaimBacking,
) -> Reply {
    let verified_catalog = if body.backing == SysrootBacking::Oci {
        let Some(org) = get_org_by_slug(db, org_slug) else {
            return Reply::error("Organization not found", 404);
        };
        match catalog::resolve_and_verify_catalog_for_oci_create(
            db,
            caller,
            &org.id,
            catalog_id.as_deref(),
            body.image_ref.as_deref(),
            pinned_trust_sha384,
            now,
        ) {
            Ok(v) => Some(v),
            Err(r) => return r,
        }
    } else {
        if body.image_ref.is_some() || catalog_id.is_some() {
            return Reply::error(
                "image_ref and catalog_id are only valid for image-backed sysroots",
                400,
            );
        }
        None
    };
    create_sysroot_with_verified_catalog_and_backing_db(
        db,
        caller,
        org_slug,
        ns_slug,
        body,
        verified_catalog,
        oci_backing,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_sysroot_with_verified_catalog_and_backing_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    ns_slug: &str,
    mut body: CreateSysrootReq,
    verified_catalog: Option<catalog::VerifiedCatalogClaim>,
    oci_backing: OciClaimBacking,
    now: u64,
) -> Reply {
    if body.bootable {
        body.labels
            .insert(abi::sysroot::LABEL_OS_BOOTABLE.into(), "true".into());
        body.labels
            .entry(abi::sysroot::LABEL_OS_USR.into())
            .or_insert_with(|| abi::boot::OS_USR_IMAGE_CURRENT.into());
    }
    if !valid_slug(&body.slug) {
        return Reply::error(
            "Invalid sysroot slug (lowercase alphanumeric and hyphens, 1-32 chars)",
            400,
        );
    }
    let display_name = match clean_display_name(&body.display_name, &body.slug) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(msg) = validate_labels(&body.labels) {
        return Reply::error(msg, 400);
    }
    let Some(org) = get_org_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if is_org_deleting(db, &org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    if !caller.allows_org(db, &org.id) || caller.pinned_sr().is_some() || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    let Some(ns) = get_namespace(db, &org.id, ns_slug) else {
        return Reply::error("Namespace not found", 404);
    };
    if caller.pinned_ns().is_some_and(|p| p != ns.id) {
        return Reply::error("Permission denied", 403);
    }
    if let Err(r) = crate::identity::check_org_sso_policy(
        db,
        &org.id,
        &org.slug,
        caller,
        caller.session_key.as_deref(),
    ) {
        return r;
    }
    let sr_id = sysroot_id_for(&org.slug, &ns.slug, &body.slug);
    let target_tenant = org_tenant_name(&org.slug);
    let ((catalog_id_col, expected_root_col), (tenant, volume_id, do_name)) =
        if body.backing == SysrootBacking::Oci {
            let Some(vc) = verified_catalog else {
                return Reply::error(
                    "image-backed sysroot requires a verified dual-signed v4 catalog entry",
                    403,
                );
            };
            match oci_backing {
                #[cfg(all(test, unix))]
                OciClaimBacking::MaterializedVolume => {
                    if vc.source_tenant.as_deref() != Some(target_tenant.as_str()) {
                        return err_catalog_backing_not_materialized(
                            "Catalog source volume is missing or belongs to another tenant shard",
                        );
                    }
                    let Some(src_vol) = vc.source_volume_id.as_deref().filter(|v| !v.is_empty())
                    else {
                        return err_catalog_backing_not_materialized(
                            "Catalog source volume is missing or belongs to another tenant shard",
                        );
                    };
                    if let Err(r) = require_same_tenant_claim_fork_auth(db, &org, caller, src_vol) {
                        return r;
                    }
                    body.image_ref = Some(vc.effective_image_ref);
                    (
                        (Some(vc.catalog_id), Some(vc.root_digest_sha384)),
                        (
                            Some(target_tenant),
                            Some(cowfs_volume_id_for(&org.slug, &ns.slug, &body.slug)),
                            None,
                        ),
                    )
                }
                #[cfg(all(test, unix))]
                OciClaimBacking::MaterializedDigestOci { image_ref } => {
                    if !vc.is_public_unencrypted_artifact {
                        return err_encrypted_registry_only_claim_unsupported();
                    }
                    let Some((canonical_ref, _)) = catalog::parse_digest_pinned_oci_ref(&image_ref)
                    else {
                        return err_catalog_backing_not_materialized(
                            "OCI registry claim requires a digest-pinned <repo>@sha256:... image_ref",
                        );
                    };
                    body.image_ref = Some(canonical_ref);
                    (
                        (Some(vc.catalog_id), Some(vc.root_digest_sha384)),
                        (None, None, None),
                    )
                }
                OciClaimBacking::Unmaterialized => {
                    let _ = vc;
                    return err_catalog_backing_not_materialized(
                        "Catalog entry backing is not materialized in target workspace storage",
                    );
                }
            }
        } else {
            if body.image_ref.is_some() || verified_catalog.is_some() {
                return Reply::error(
                    "image_ref and catalog_id are only valid for image-backed sysroots",
                    400,
                );
            }
            let coords = match body.backing {
                SysrootBacking::Cowfs => (
                    Some(target_tenant),
                    Some(cowfs_volume_id_for(&org.slug, &ns.slug, &body.slug)),
                    None,
                ),
                SysrootBacking::Cloudfs => (None, None, Some(cloudfs_do_name(&sr_id))),
                SysrootBacking::Oci => unreachable!(),
            };
            ((None::<String>, None::<String>), coords)
        };
    if !caller.includes_resource(&org.id, Some(&ns.id), Some(&sr_id), volume_id.as_deref()) {
        return Reply::error(
            "Cannot create an unmapped volume with a volume-scoped credential",
            403,
        );
    }
    if volume_id
        .as_deref()
        .is_some_and(|v| caller.volume_forced_ro(v))
    {
        return Reply::error("Permission denied", 403);
    }
    if sysroot_generation(db, &sr_id).is_some() {
        return Reply::error("Sysroot already exists in this namespace", 409);
    }
    clear_sysroot_policy(db, &sr_id);
    let create_eval = crate::iam::check_permission_actor(
        db,
        &org.id,
        &org.slug,
        &sr_id,
        Some("sysroot"),
        Some(body.backing.as_str()),
        caller,
        "sysroot.roots.create",
    );
    if !create_eval.allowed {
        return Reply::error(&format!("Permission denied: {}", create_eval.reason), 403);
    }
    let labels_json = serde_json::to_string(&body.labels).unwrap_or_else(|_| "{}".into());
    if body.backing == SysrootBacking::Cloudfs {
        let Some(claim_do_name) = do_name.as_deref() else {
            return Reply::error("Missing cloudfs DO name", 500);
        };
        if let Err(errno) = crate::cloudfs_claims::allocate_or_recreate_claim(
            db,
            &org.id,
            &ns.id,
            &body.slug,
            claim_do_name,
            caller.uid,
        ) {
            let status = match errno {
                Errno::EEXIST => 409,
                Errno::EACCES => 403,
                Errno::ENOSPC => 507,
                _ => 400,
            };
            return Reply::error(
                &format!("Failed to allocate cloudfs claim: {errno:?}"),
                status,
            );
        }
    }
    let oci_pin_verified = if body.backing == SysrootBacking::Oci && volume_id.is_none() {
        1u64
    } else {
        0u64
    };
    db.run(
        "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, do_name, labels_json, created_by, created_at, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, lower(hex(randomblob(16))), ?, ?, ?)",
        vec![
            text(&sr_id),
            text(&org.id),
            text(&ns.id),
            text(&body.slug),
            text(&display_name),
            text(body.backing.as_str()),
            tenant.as_deref().into(),
            volume_id.as_deref().into(),
            body.image_ref.as_deref().into(),
            do_name.as_deref().into(),
            text(&labels_json),
            int(caller.uid),
            int(now),
            catalog_id_col.as_deref().into(),
            expected_root_col.as_deref().into(),
            int(oci_pin_verified),
        ],
    );
    let record = SysrootRecord {
        id: sr_id,
        org_id: org.id,
        org_slug: org.slug,
        namespace_id: ns.id,
        namespace_slug: ns.slug,
        slug: body.slug,
        display_name,
        backing: body.backing,
        tenant,
        volume_id,
        image_ref: body.image_ref,
        do_name,
        labels: body.labels,
        created_by: caller.uid,
        created_at: now,
    };
    let view = sysroot_claim_view_for_caller_at(db, caller, record, now);
    let mut reply = Reply::ok(json!({ "sysroot": view }));
    reply.status = 201;
    reply
}

/// Phase 3 R3 H2: Enforce explicit `sysroot.roots.fork` IAM permission and source credential
/// resource scope when cloning a same-tenant physical volume for a catalog claim or `oci` create.
fn require_same_tenant_claim_fork_auth(
    db: &Db,
    org: &OrgRecord,
    caller: &ApiCaller,
    src_vol: &str,
) -> std::result::Result<(Option<String>, String, bool), Reply> {
    match get_sysroot_by_volume(db, &org.id, src_vol) {
        Ok(Some(src_sr)) => {
            let fork_eval = crate::iam::check_permission_actor(
                db,
                &org.id,
                &org.slug,
                &src_sr.id,
                Some("sysroot"),
                Some(src_sr.backing.as_str()),
                caller,
                "sysroot.roots.fork",
            );
            if !fork_eval.allowed {
                return Err(Reply::error(
                    &format!("Permission denied: {}", fork_eval.reason),
                    403,
                ));
            }
            if caller.pinned_ns().is_some_and(|p| p != src_sr.namespace_id)
                || !caller.includes_resource(
                    &org.id,
                    Some(&src_sr.namespace_id),
                    Some(&src_sr.id),
                    Some(src_vol),
                )
            {
                return Err(Reply::error(
                    "Catalog claim exceeds credential source resource scope",
                    403,
                ));
            }
            let Some(src_gen) = sysroot_generation(db, &src_sr.id) else {
                return Err(Reply::error("Missing source volume generation", 409));
            };
            Ok((Some(src_sr.id), src_gen, false))
        }
        Ok(None) => {
            let fork_eval = crate::iam::check_permission_actor(
                db,
                &org.id,
                &org.slug,
                &org.id,
                Some("sysroot"),
                Some(SysrootBacking::Oci.as_str()),
                caller,
                "sysroot.roots.fork",
            );
            if !fork_eval.allowed {
                return Err(Reply::error(
                    &format!("Permission denied: {}", fork_eval.reason),
                    403,
                ));
            }
            if caller.scope.as_ref().is_some_and(|s| {
                !s.volume_ids.is_empty() && !s.volume_ids.iter().any(|v| v == src_vol)
            }) {
                return Err(Reply::error(
                    "Catalog claim exceeds credential source resource scope",
                    403,
                ));
            }
            Ok((None, String::new(), true))
        }
        Err(Errno::EBUSY) => Err(Reply::error(
            "Catalog source volume is currently being created or deleted",
            409,
        )),
        Err(_) => Err(Reply::error("Failed to inspect source catalog volume", 500)),
    }
}

/// Remove a `state = 'creating'` reservation cleanly when NO commit/pin mutation was sent to
/// `STORAGE` DO yet (`source_revision IS NULL`, Phase 3 R3 H4).
fn delete_uncommitted_creating_reservation(
    db: &mut Db,
    id: &str,
    op: &str,
    generation: &str,
) -> bool {
    !db.rows::<ConfigVal>(
        "DELETE FROM sysroots WHERE id=? AND fork_op=? AND generation=? \
         AND state='creating' AND source_revision IS NULL RETURNING id AS v",
        vec![text(id), text(op), text(generation)],
    )
    .is_empty()
}

fn finish_digest_oci_claim(
    db: &mut Db,
    id: &str,
    op: &str,
    generation: &str,
) -> Option<SysrootRecord> {
    let updated = !db
        .rows::<ConfigVal>(
            "UPDATE sysroots SET state='ready', oci_pin_verified=1 WHERE id=? AND fork_op=? AND generation=? \
             AND state='creating' RETURNING id AS v",
            vec![text(id), text(op), text(generation)],
        )
        .is_empty();
    updated.then(|| lookup_sysroot(db, id, false)).flatten()
}

/// Transition a `creating` reservation to `deleting` and invoke `purge_and_finish`.
/// Returns `Ok(Some(reply))` when the backing-store purge is still pending (`status != 200`)
/// so callers propagate `503` instead of silently discarding purge failures (Phase 3 R3 H4).
async fn abort_and_purge_creating(
    env: &Env,
    state: &State,
    sr_id: String,
    op: String,
    target_generation: String,
    actor: String,
) -> Result<Option<Reply>> {
    let cleanup = crate::db::transact(state, move |db| {
        let plan = abort_creating_fork(db, &sr_id, &op, &target_generation, &actor);
        let commit = plan.is_some();
        (plan, commit)
    })?;
    if let Some(plan) = cleanup {
        let reply = purge_and_finish(env, state, plan).await?;
        if reply.status != 200 {
            return Ok(Some(reply));
        }
    }
    Ok(None)
}

/// Clean up a failed claim materialization commit on ANY error (including transient `EBUSY`/`EIO`)
/// by transitioning `creating -> deleting`, attempting DO purge/fence, and propagating `503` if
/// purge remains pending so reservations are never permanently stranded in `creating` (R2-H4).
async fn claim_fork_error(
    env: &Env,
    state: &State,
    sr_id: String,
    op: String,
    target_generation: String,
    actor: String,
    error: Errno,
) -> Result<Reply> {
    if let Some(pending) =
        abort_and_purge_creating(env, state, sr_id, op, target_generation, actor).await?
    {
        return Ok(pending);
    }
    Ok(api::errno_reply(&error.into()))
}

enum OciPinOutcome {
    Pinned {
        verified_mldsa_kid: Option<String>,
        verified_slh_kid: Option<String>,
    },
    NotFound(String),
    RootMismatch(String),
    SignatureRequired(String),
    GraphLimit(String),
}

async fn storage_oci_claim_pin(
    env: &Env,
    cmd: crate::storage_do::OciClaimPinRequest,
) -> std::result::Result<OciPinOutcome, Errno> {
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/json")
        .map_err(|_| Errno::EIO)?;
    let body = serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/oci-claim-pin", &init)
        .map_err(|_| Errno::EIO)?;
    let mut resp = env
        .durable_object("STORAGE")
        .map_err(|_| Errno::EIO)?
        .get_by_name(&format!("tenant:{}", cmd.tenant))
        .map_err(|_| Errno::EIO)?
        .fetch_with_request(req)
        .await
        .map_err(|_| Errno::EIO)?;
    if resp.status_code() != 200 {
        return Err(Errno::EIO);
    }
    let parsed: crate::storage_do::OciClaimPinReply = serde_json::from_str(
        &resp.text().await.map_err(|_| Errno::EIO)?,
    )
    .map_err(|_| Errno::EIO)?;
    match parsed.status.as_str() {
        "pinned" => Ok(OciPinOutcome::Pinned {
            verified_mldsa_kid: parsed.verified_mldsa_kid,
            verified_slh_kid: parsed.verified_slh_kid,
        }),
        "not_found" => Ok(OciPinOutcome::NotFound(parsed.message.unwrap_or_else(
            || "Digest-pinned OCI manifest is not materialized in target workspace registry".into(),
        ))),
        "root_mismatch" => Ok(OciPinOutcome::RootMismatch(parsed.message.unwrap_or_else(
            || "OCI manifest snapshot config does not match signed root_digest_sha384".into(),
        ))),
        "signature_required" => Ok(OciPinOutcome::SignatureRequired(
            parsed.message.unwrap_or_else(|| {
                "Public registry-only OCI claim requires a verified release-authorized os.oci.artifact.v4 signature referrer"
                    .into()
            }),
        )),
        "graph_limit" => Ok(OciPinOutcome::GraphLimit(parsed.message.unwrap_or_else(
            || "OCI manifest graph exceeds admission limits".into(),
        ))),
        _ => Err(Errno::EIO),
    }
}

/// Phase 3 R2 B1: Atomic HTTP materialization path shared by BOTH `POST /api/cloud/catalog/:id/claim`
/// and `POST /api/cloud/orgs/:org/namespaces/:ns/sysroots` (`backing: "oci"`).
///
/// Never returns `201` with an unmaterialized empty `volume_id`:
/// - For same-tenant `os-cowfs` catalog volumes, reserves `state = 'creating'`, inspects live
///   `STORAGE` DO head, requires `head.is_some()` AND `head.root == expected_root_sha384`, commits
///   an O(1) `/internal/catalog-fork` into canonical `(org-<org>, sr_<org>_<ns>_<slug>)` (honoring
///   H6 `dst_allow_public_unencrypted` and `epoch >= 1` sealing), re-verifies live catalog +
///   delegation / consumer pin (H3), and marks `state = 'ready'`.
/// - For catalog entries without a same-tenant volume that carry a digest-pinned OCI reference
///   (`<repo>@sha256:<64hex>`), verifies the manifest exists in target tenant R2
///   (`t/{target_tenant}/manifests/{sha256}`) and stores `tenant = None, volume_id = None`.
/// - Otherwise fails closed with HTTP `409` `{ "error": "catalog_backing_not_materialized" }`
///   (or `"catalog_root_digest_mismatch"` on root mismatch).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn materialize_oci_catalog_claim_http(
    env: &Env,
    state: &State,
    org_slug: String,
    ns_slug: String,
    mut body: CreateSysrootReq,
    catalog_id: Option<String>,
    pin: Option<String>,
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
    expected_uid: Option<u32>,
) -> Result<Reply> {
    if body.bootable {
        body.labels
            .insert(abi::sysroot::LABEL_OS_BOOTABLE.into(), "true".into());
        body.labels
            .entry(abi::sysroot::LABEL_OS_USR.into())
            .or_insert_with(|| abi::boot::OS_USR_IMAGE_CURRENT.into());
    }
    if !valid_slug(&body.slug) {
        return Ok(Reply::error(
            "Invalid sysroot slug (lowercase alphanumeric and hyphens, 1-32 chars)",
            400,
        ));
    }
    let display_name = match clean_display_name(&body.display_name, &body.slug) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if let Err(msg) = validate_labels(&body.labels) {
        return Ok(Reply::error(msg, 400));
    }

    enum ClaimPlan {
        ForkVolume {
            sr_id: String,
            org_id: String,
            tenant: String,
            source: VolumeId,
            source_sr_id: Option<String>,
            source_generation: String,
            source_is_catalog_volume: bool,
            target: VolumeId,
            target_generation: String,
            fork_op: String,
            actor: String,
            catalog_id: String,
            expected_root_sha384: String,
            dst_allow_public_unencrypted: bool,
        },
        DigestOci {
            sr_id: String,
            org_id: String,
            target_tenant: String,
            repo: String,
            digest_hex: String,
            target_generation: String,
            fork_op: String,
            actor: String,
            catalog_id: String,
            expected_root_sha384: String,
            allow_public_unencrypted: bool,
            release_trust_json: Option<String>,
        },
    }

    let plan_res = crate::db::transact(state, {
        let org_slug = org_slug.clone();
        let ns_slug = ns_slug.clone();
        let body = body.clone();
        let display_name = display_name.clone();
        let catalog_id = catalog_id.clone();
        let pin = pin.clone();
        let proc_token = proc_token.clone();
        let instance_id = instance_id.clone();
        let key = key.clone();
        let guest = guest.clone();
        move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return (Err(Reply::error("Sign in to Cloud first", 401)), false),
                Err(r) => return (Err(r), false),
            };
            if is_guest_id(caller.uid) {
                return (
                    Err(Reply::error("Sign in to Cloud to claim catalog DDIs", 403)),
                    false,
                );
            }
            let Some(org) = get_org_by_slug(db, &org_slug) else {
                return (Err(Reply::error("Organization not found", 404)), false);
            };
            if is_org_deleting(db, &org.id) {
                return (
                    Err(Reply::error("Organization is being deleted", 409)),
                    false,
                );
            }
            if !caller.allows_org(db, &org.id) || caller.pinned_sr().is_some() || caller.forced_ro()
            {
                return (Err(Reply::error("Permission denied", 403)), false);
            }
            let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                return (Err(Reply::error("Namespace not found", 404)), false);
            };
            if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                return (Err(Reply::error("Permission denied", 403)), false);
            }
            if let Err(r) = crate::identity::check_org_sso_policy(
                db,
                &org.id,
                &org.slug,
                &caller,
                caller.session_key.as_deref(),
            ) {
                return (Err(r), false);
            }
            let now = auth::now();
            let verified = match catalog::resolve_and_verify_catalog_for_oci_create(
                db,
                &caller,
                &org.id,
                catalog_id.as_deref(),
                body.image_ref.as_deref(),
                pin.as_deref(),
                now,
            ) {
                Ok(v) => v,
                Err(r) => return (Err(r), false),
            };
            let sr_id = sysroot_id_for(&org.slug, &ns.slug, &body.slug);
            let target_tenant = org_tenant_name(&org.slug);
            let same_tenant_vol = verified
                .source_tenant
                .as_deref()
                .filter(|&t| t == target_tenant)
                .and(verified.source_volume_id.as_deref())
                .filter(|v| !v.is_empty())
                .map(str::to_owned);

            if let Some(src_vol) = same_tenant_vol {
                let target_vol = cowfs_volume_id_for(&org.slug, &ns.slug, &body.slug);
                if !caller.includes_resource(
                    &org.id,
                    Some(&ns.id),
                    Some(&sr_id),
                    Some(target_vol.as_str()),
                ) {
                    return (
                        Err(Reply::error(
                            "Cannot create an unmapped volume with a volume-scoped credential",
                            403,
                        )),
                        false,
                    );
                }
                if caller.volume_forced_ro(&target_vol) {
                    return (Err(Reply::error("Permission denied", 403)), false);
                }
                if sysroot_generation(db, &sr_id).is_some() {
                    return (
                        Err(Reply::error("Sysroot already exists in this namespace", 409)),
                        false,
                    );
                }
                clear_sysroot_policy(db, &sr_id);
                let create_eval = crate::iam::check_permission_actor(
                    db,
                    &org.id,
                    &org.slug,
                    &sr_id,
                    Some("sysroot"),
                    Some(SysrootBacking::Oci.as_str()),
                    &caller,
                    "sysroot.roots.create",
                );
                if !create_eval.allowed {
                    return (
                        Err(Reply::error(
                            &format!("Permission denied: {}", create_eval.reason),
                            403,
                        )),
                        false,
                    );
                }
                let (source_sr_id, source_generation, source_is_catalog_volume) =
                    match require_same_tenant_claim_fork_auth(db, &org, &caller, &src_vol) {
                        Ok(v) => v,
                        Err(r) => return (Err(r), false),
                    };
                let labels_json =
                    serde_json::to_string(&body.labels).unwrap_or_else(|_| "{}".into());
                let fork_op = auth::random_token();
                db.run(
                    "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, \
                     tenant, volume_id, image_ref, labels_json, created_by, created_at, state, \
                     source_id, fork_op, source_generation, generation, catalog_id, expected_root_sha384) \
                     VALUES(?, ?, ?, ?, ?, 'oci', ?, ?, ?, ?, ?, ?, 'creating', ?, ?, ?, \
                     lower(hex(randomblob(16))), ?, ?) ON CONFLICT(id) DO NOTHING",
                    vec![
                        text(&sr_id),
                        text(&org.id),
                        text(&ns.id),
                        text(&body.slug),
                        text(&display_name),
                        text(&target_tenant),
                        text(&target_vol),
                        text(&verified.effective_image_ref),
                        text(&labels_json),
                        int(caller.uid),
                        int(now),
                        text(&verified.catalog_id),
                        text(&fork_op),
                        text(&source_generation),
                        text(&verified.catalog_id),
                        text(&verified.root_digest_sha384),
                    ],
                );
                let Some(target_generation) = db
                    .rows::<ConfigVal>(
                        "SELECT generation v FROM sysroots WHERE id=? AND fork_op=? AND state='creating'",
                        vec![text(&sr_id), text(&fork_op)],
                    )
                    .pop()
                    .map(|r| r.v)
                else {
                    return (
                        Err(Reply::error("Sysroot already exists in this namespace", 409)),
                        false,
                    );
                };
                let actor = format!(
                    "{}:{}",
                    caller.sa_principal.as_deref().unwrap_or("user"),
                    caller.uid
                );
                return (
                    Ok(ClaimPlan::ForkVolume {
                        sr_id,
                        org_id: org.id,
                        tenant: target_tenant,
                        source: VolumeId(src_vol),
                        source_sr_id,
                        source_generation,
                        source_is_catalog_volume,
                        target: VolumeId(target_vol),
                        target_generation,
                        fork_op,
                        actor,
                        catalog_id: verified.catalog_id,
                        expected_root_sha384: verified.root_digest_sha384,
                        dst_allow_public_unencrypted: verified.allow_public_unencrypted,
                    }),
                    true,
                );
            }

            // No same-tenant volume: allow digest-pinned OCI registry backing ONLY for verified
            // `official_public` (`public_unencrypted`) catalog artifacts (Phase 3 R4 B1).
            if let Some((canonical_ref, repo, digest_hex)) = verified
                .source_oci_ref
                .as_deref()
                .and_then(catalog::split_digest_pinned_oci_ref)
            {
                if !verified.is_public_unencrypted_artifact {
                    return (Err(err_encrypted_registry_only_claim_unsupported()), false);
                }
                if !caller.includes_resource(&org.id, Some(&ns.id), Some(&sr_id), None) {
                    return (
                        Err(Reply::error(
                            "Cannot create an unmapped sysroot with a resource-scoped credential",
                            403,
                        )),
                        false,
                    );
                }
                if sysroot_generation(db, &sr_id).is_some() {
                    return (
                        Err(Reply::error("Sysroot already exists in this namespace", 409)),
                        false,
                    );
                }
                clear_sysroot_policy(db, &sr_id);
                let create_eval = crate::iam::check_permission_actor(
                    db,
                    &org.id,
                    &org.slug,
                    &sr_id,
                    Some("sysroot"),
                    Some(SysrootBacking::Oci.as_str()),
                    &caller,
                    "sysroot.roots.create",
                );
                if !create_eval.allowed {
                    return (
                        Err(Reply::error(
                            &format!("Permission denied: {}", create_eval.reason),
                            403,
                        )),
                        false,
                    );
                }
                let release_trust_json = if verified.is_public_unencrypted_artifact {
                    match catalog::active_release_trust_json_for_verify(db, pin.as_deref(), true) {
                        Ok(tj) => Some(tj),
                        Err(r) => return (Err(r), false),
                    }
                } else {
                    None
                };
                let labels_json =
                    serde_json::to_string(&body.labels).unwrap_or_else(|_| "{}".into());
                let fork_op = auth::random_token();
                db.run(
                    "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, \
                     tenant, volume_id, image_ref, labels_json, created_by, created_at, state, \
                     source_id, fork_op, source_generation, generation, catalog_id, expected_root_sha384) \
                     VALUES(?, ?, ?, ?, ?, 'oci', NULL, NULL, ?, ?, ?, ?, 'creating', ?, ?, '', \
                     lower(hex(randomblob(16))), ?, ?) ON CONFLICT(id) DO NOTHING",
                    vec![
                        text(&sr_id),
                        text(&org.id),
                        text(&ns.id),
                        text(&body.slug),
                        text(&display_name),
                        text(&canonical_ref),
                        text(&labels_json),
                        int(caller.uid),
                        int(now),
                        text(&verified.catalog_id),
                        text(&fork_op),
                        text(&verified.catalog_id),
                        text(&verified.root_digest_sha384),
                    ],
                );
                let Some(target_generation) = db
                    .rows::<ConfigVal>(
                        "SELECT generation v FROM sysroots WHERE id=? AND fork_op=? AND state='creating'",
                        vec![text(&sr_id), text(&fork_op)],
                    )
                    .pop()
                    .map(|r| r.v)
                else {
                    return (
                        Err(Reply::error("Sysroot already exists in this namespace", 409)),
                        false,
                    );
                };
                let actor = format!(
                    "{}:{}",
                    caller.sa_principal.as_deref().unwrap_or("user"),
                    caller.uid
                );
                return (
                    Ok(ClaimPlan::DigestOci {
                        sr_id,
                        org_id: org.id,
                        target_tenant,
                        repo,
                        digest_hex,
                        target_generation,
                        fork_op,
                        actor,
                        catalog_id: verified.catalog_id,
                        expected_root_sha384: verified.root_digest_sha384,
                        allow_public_unencrypted: verified.is_public_unencrypted_artifact,
                        release_trust_json,
                    }),
                    true,
                );
            }

            (
                Err(err_catalog_backing_not_materialized(
                    "Catalog entry lacks a materialized volume in target workspace or digest-pinned OCI manifest",
                )),
                false,
            )
        }
    })?;

    let plan = match plan_res {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };

    match plan {
        ClaimPlan::DigestOci {
            sr_id,
            org_id,
            target_tenant,
            repo,
            digest_hex,
            target_generation,
            fork_op,
            actor,
            catalog_id: resolved_cid,
            expected_root_sha384,
            allow_public_unencrypted,
            release_trust_json,
        } => {
            // Phase 3 R3 B4 + R5 (R4-H2): Verify exact `(repo, digest)` membership inside
            // `STORAGE` DO's `registry_manifests`, verify snapshot config & all NodePack entries
            // bind `expected_root_sha384`, verify release-authorized `os.oci.artifact.v4` dual
            // signature referrer for public claims, and acquire durable GC retention pins.
            let (verified_mldsa_kid, verified_slh_kid) = match storage_oci_claim_pin(
                env,
                crate::storage_do::OciClaimPinRequest {
                    tenant: target_tenant,
                    sysroot_id: sr_id.clone(),
                    generation: target_generation.clone(),
                    repo,
                    digest: digest_hex,
                    expected_root_sha384: Some(expected_root_sha384.clone()),
                    allow_public_unencrypted,
                    release_trust_json,
                },
            )
            .await
            {
                Ok(OciPinOutcome::Pinned {
                    verified_mldsa_kid,
                    verified_slh_kid,
                }) => (verified_mldsa_kid, verified_slh_kid),
                Ok(OciPinOutcome::NotFound(msg)) => {
                    let _ = crate::db::transact(state, move |db| {
                        let deleted = delete_uncommitted_creating_reservation(
                            db,
                            &sr_id,
                            &fork_op,
                            &target_generation,
                        );
                        (deleted, deleted)
                    })?;
                    return Ok(err_catalog_backing_not_materialized(&msg));
                }
                Ok(OciPinOutcome::RootMismatch(msg)) => {
                    let _ = crate::db::transact(state, move |db| {
                        let deleted = delete_uncommitted_creating_reservation(
                            db,
                            &sr_id,
                            &fork_op,
                            &target_generation,
                        );
                        (deleted, deleted)
                    })?;
                    return Ok(err_catalog_root_digest_mismatch(&msg));
                }
                Ok(OciPinOutcome::SignatureRequired(msg)) => {
                    let _ = crate::db::transact(state, move |db| {
                        let deleted = delete_uncommitted_creating_reservation(
                            db,
                            &sr_id,
                            &fork_op,
                            &target_generation,
                        );
                        (deleted, deleted)
                    })?;
                    return Ok(err_catalog_signature_referrer_required(&msg));
                }
                Ok(OciPinOutcome::GraphLimit(msg)) => {
                    let _ = crate::db::transact(state, move |db| {
                        let deleted = delete_uncommitted_creating_reservation(
                            db,
                            &sr_id,
                            &fork_op,
                            &target_generation,
                        );
                        (deleted, deleted)
                    })?;
                    return Ok(err_catalog_graph_limit_exceeded(&msg));
                }
                Err(_) => {
                    // Ambiguous DO failure: pin may have landed before transport error, so
                    // transition `creating -> deleting`, unpin, and propagate 503 if pending.
                    if let Some(pending) = abort_and_purge_creating(
                        env,
                        state,
                        sr_id,
                        fork_op,
                        target_generation,
                        actor,
                    )
                    .await?
                    {
                        return Ok(pending);
                    }
                    return Ok(Reply::error(
                        "Failed to verify and pin OCI manifest in storage",
                        502,
                    ));
                }
            };
            let (final_reply, abort_plan) = crate::db::transact(state, move |db| {
                let abort = |db: &mut Db, reply: Reply| {
                    let cleanup =
                        abort_creating_fork(db, &sr_id, &fork_op, &target_generation, &actor);
                    let commit = cleanup.is_some();
                    ((reply, cleanup), commit)
                };
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return abort(db, Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => return abort(db, r),
                };
                if is_org_deleting(db, &org_id) {
                    return abort(db, Reply::error("Organization is being deleted", 409));
                }
                let now = auth::now();
                let verified = match catalog::verify_catalog_entry_for_claim(
                    db,
                    &caller,
                    &resolved_cid,
                    &org_id,
                    pin.as_deref(),
                    now,
                ) {
                    Ok(v) => v,
                    Err(r) => return abort(db, r),
                };
                if !ct_eq_str(&verified.root_digest_sha384, &expected_root_sha384) {
                    return abort(
                        db,
                        err_catalog_root_digest_mismatch(
                            "Catalog root_digest_sha384 changed during claim",
                        ),
                    );
                }
                if allow_public_unencrypted {
                    if !verified.is_public_unencrypted_artifact {
                        return abort(
                            db,
                            Reply::error(
                                "PublicUnencrypted catalog authorization is no longer valid",
                                403,
                            ),
                        );
                    }
                    let (Some(dsa_kid), Some(slh_kid)) =
                        (verified_mldsa_kid.as_deref(), verified_slh_kid.as_deref())
                    else {
                        return abort(
                            db,
                            err_catalog_signature_referrer_required(
                                "Public registry-only OCI claim missing verified release signer IDs",
                            ),
                        );
                    };
                    if !catalog::release_signer_pair_active_in_trust(
                        db,
                        pin.as_deref(),
                        true,
                        dsa_kid,
                        slh_kid,
                    ) {
                        return abort(
                            db,
                            err_catalog_signature_referrer_required(
                                "OCI release signature signer pair is no longer active or was revoked during claim",
                            ),
                        );
                    }
                }
                let create_eval = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    &org_slug,
                    &sr_id,
                    Some("sysroot"),
                    Some(SysrootBacking::Oci.as_str()),
                    &caller,
                    "sysroot.roots.create",
                );
                if !create_eval.allowed {
                    return abort(
                        db,
                        Reply::error(&format!("Permission denied: {}", create_eval.reason), 403),
                    );
                }
                let Some(record) =
                    finish_digest_oci_claim(db, &sr_id, &fork_op, &target_generation)
                else {
                    return abort(db, Reply::error("Catalog claim reservation lost", 409));
                };
                let view = sysroot_claim_view_for_caller_at(db, &caller, record, now);
                let mut reply = Reply::ok(json!({ "sysroot": view }));
                reply.status = 201;
                ((reply, None), true)
            })?;
            if let Some(cleanup) = abort_plan {
                let purge_reply = purge_and_finish(env, state, cleanup).await?;
                if purge_reply.status != 200 {
                    return Ok(purge_reply);
                }
            }
            Ok(final_reply)
        }
        ClaimPlan::ForkVolume {
            sr_id,
            org_id,
            tenant,
            source,
            source_sr_id,
            source_generation,
            source_is_catalog_volume,
            target,
            target_generation,
            fork_op,
            actor,
            catalog_id: resolved_cid,
            expected_root_sha384,
            dst_allow_public_unencrypted,
        } => {
            let observed = match storage_fork(
                env,
                crate::storage_do::CatalogForkRequest {
                    fork: crate::storage_do::CatalogFork {
                        tenant: tenant.clone(),
                        source: source.clone(),
                        source_generation: source_generation.clone(),
                        commit: None,
                    },
                    source_snapshot: None,
                    dst_allow_public_unencrypted: false,
                    dst_expected_public_root_sha384: None,
                    source_is_catalog_volume,
                },
            )
            .await
            {
                Ok(Some(head)) => head,
                Ok(None) | Err(Errno::ENOENT) => {
                    let _ = crate::db::transact(state, move |db| {
                        let deleted = delete_uncommitted_creating_reservation(
                            db,
                            &sr_id,
                            &fork_op,
                            &target_generation,
                        );
                        (deleted, deleted)
                    })?;
                    return Ok(err_catalog_backing_not_materialized(
                        "Catalog source volume is not materialized in storage",
                    ));
                }
                Err(e)
                    if is_unmaterialized_claim_fork_err(
                        e,
                        &source_generation,
                        source_is_catalog_volume,
                    ) =>
                {
                    let _ = crate::db::transact(state, move |db| {
                        let deleted = delete_uncommitted_creating_reservation(
                            db,
                            &sr_id,
                            &fork_op,
                            &target_generation,
                        );
                        (deleted, deleted)
                    })?;
                    return Ok(err_catalog_backing_not_materialized(
                        "Catalog source volume generation has been retired in storage",
                    ));
                }
                Err(e) => {
                    // Pre-commit observation failed (`commit: None`): delete uncommitted
                    // reservation immediately so transient `EBUSY`/`EIO` never strands it (R2-H4).
                    let deleted = crate::db::transact(state, {
                        let sr_id = sr_id.clone();
                        let fork_op = fork_op.clone();
                        let target_generation = target_generation.clone();
                        move |db| {
                            let d = delete_uncommitted_creating_reservation(
                                db,
                                &sr_id,
                                &fork_op,
                                &target_generation,
                            );
                            (d, d)
                        }
                    })?;
                    if !deleted {
                        return claim_fork_error(
                            env,
                            state,
                            sr_id,
                            fork_op,
                            target_generation,
                            actor,
                            e,
                        )
                        .await;
                    }
                    return Ok(api::errno_reply(&e.into()));
                }
            };

            let observed_root_hex = cowtree::digest_to_hex(&observed.root);
            if !ct_eq_str(&observed_root_hex, &expected_root_sha384) {
                let _ = crate::db::transact(state, move |db| {
                    let deleted = delete_uncommitted_creating_reservation(
                        db,
                        &sr_id,
                        &fork_op,
                        &target_generation,
                    );
                    (deleted, deleted)
                })?;
                return Ok(err_catalog_root_digest_mismatch(
                    "Catalog source volume head root does not match signed root_digest_sha384",
                ));
            }

            let revision = Some(observed);
            let revision_json = serde_json::to_string(&revision)?;
            let op_save = fork_op.clone();
            let rev_save = revision_json.clone();
            let saved = crate::db::transact(state, move |db| {
                let row = db
                    .rows::<ConfigVal>(
                        "UPDATE sysroots SET source_revision=COALESCE(source_revision,?) \
                         WHERE fork_op=? AND state='creating' RETURNING source_revision v",
                        vec![text(&rev_save), text(&op_save)],
                    )
                    .pop();
                (row, true)
            })?;
            if saved.is_none() {
                if let Some(pending) = abort_and_purge_creating(
                    env,
                    state,
                    sr_id,
                    fork_op,
                    target_generation,
                    actor,
                )
                .await?
                {
                    return Ok(pending);
                }
                return Ok(Reply::error("Catalog claim reservation changed", 409));
            }

            let source_vol_for_recheck = source.0.clone();
            let commit_cmd = crate::storage_do::CatalogForkRequest {
                fork: crate::storage_do::CatalogFork {
                    tenant,
                    source,
                    source_generation: source_generation.clone(),
                    commit: Some(crate::storage_do::ForkReservation {
                        op: fork_op.clone(),
                        target,
                        target_generation: target_generation.clone(),
                        source_head: revision.clone(),
                    }),
                },
                source_snapshot: None,
                dst_allow_public_unencrypted,
                dst_expected_public_root_sha384: dst_allow_public_unencrypted
                    .then(|| expected_root_sha384.clone()),
                source_is_catalog_volume,
            };
            match storage_fork(env, commit_cmd).await {
                Ok(confirmed) if confirmed == revision => {}
                Ok(_) => {
                    if let Some(pending) = abort_and_purge_creating(
                        env,
                        state,
                        sr_id,
                        fork_op,
                        target_generation,
                        actor,
                    )
                    .await?
                    {
                        return Ok(pending);
                    }
                    return Ok(Reply::error("Storage fork revision mismatch", 502));
                }
                Err(e) => {
                    return claim_fork_error(
                        env,
                        state,
                        sr_id,
                        fork_op,
                        target_generation,
                        actor,
                        e,
                    )
                    .await;
                }
            }

            let (final_reply, abort_plan) = crate::db::transact(state, move |db| {
                let abort = |db: &mut Db, reply: Reply| {
                    let cleanup =
                        abort_creating_fork(db, &sr_id, &fork_op, &target_generation, &actor);
                    let commit = cleanup.is_some();
                    ((reply, cleanup), commit)
                };
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return abort(db, Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => return abort(db, r),
                };
                let now = auth::now();
                let verified = match catalog::verify_catalog_entry_for_claim(
                    db,
                    &caller,
                    &resolved_cid,
                    &org_id,
                    pin.as_deref(),
                    now,
                ) {
                    Ok(v) => v,
                    Err(r) => return abort(db, r),
                };
                if !ct_eq_str(&verified.root_digest_sha384, &expected_root_sha384) {
                    return abort(
                        db,
                        err_catalog_root_digest_mismatch(
                            "Catalog root_digest_sha384 changed during claim",
                        ),
                    );
                }
                if dst_allow_public_unencrypted && !verified.allow_public_unencrypted {
                    return abort(
                        db,
                        Reply::error(
                            "PublicUnencrypted catalog authorization is no longer valid",
                            403,
                        ),
                    );
                }
                let create_eval = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    &org_slug,
                    &sr_id,
                    Some("sysroot"),
                    Some(SysrootBacking::Oci.as_str()),
                    &caller,
                    "sysroot.roots.create",
                );
                if !create_eval.allowed {
                    return abort(
                        db,
                        Reply::error(&format!("Permission denied: {}", create_eval.reason), 403),
                    );
                }
                let Some(org_recheck) = get_org_by_slug(db, &org_slug) else {
                    return abort(db, Reply::error("Organization not found", 404));
                };
                if let Err(r) = require_same_tenant_claim_fork_auth(
                    db,
                    &org_recheck,
                    &caller,
                    &source_vol_for_recheck,
                ) {
                    return abort(db, r);
                }
                if let Some(ref src_sr) = source_sr_id
                    && sysroot_generation(db, src_sr).as_ref() != Some(&source_generation)
                {
                    return abort(db, Reply::error("Source volume generation changed", 409));
                }
                let Some(record) = finish_fork(db, &sr_id, &fork_op, &revision_json) else {
                    return abort(db, Reply::error("Catalog claim reservation lost", 409));
                };
                let view = sysroot_claim_view_for_caller_at(db, &caller, record, now);
                let mut reply = Reply::ok(json!({ "sysroot": view }));
                reply.status = 201;
                ((reply, None), true)
            })?;
            if let Some(cleanup) = abort_plan {
                let purge_reply = purge_and_finish(env, state, cleanup).await?;
                if purge_reply.status != 200 {
                    return Ok(purge_reply);
                }
            }
            Ok(final_reply)
        }
    }
}

async fn purge_sysroot(env: &Env, plan: &CatalogDelete) -> Result<Response> {
    let headers = Headers::new();
    let (binding, name, url, payload) = match classify_sysroot_purge(plan) {
        SysrootPurgeTarget::Authority { do_name } => {
            let Some(cg) = plan.claim_generation.filter(|&g| g >= 1) else {
                return Response::error("CloudFS purge requires explicit claim_generation >= 1", 409);
            };
            headers.set(HDR_INTERNAL_SYSROOT, &plan.id)?;
            headers.set(
                crate::cloudfs_claims::HDR_INTERNAL_CLAIM_GEN,
                &cg.to_string(),
            )?;
            (
                "AUTHORITY",
                do_name,
                "https://authority/internal/sysroot-purge",
                serde_json::to_string(plan)?,
            )
        }
        SysrootPurgeTarget::StorageVolume { tenant } => (
            "STORAGE",
            format!("tenant:{tenant}"),
            "https://storage/internal/catalog-delete",
            serde_json::to_string(plan)?,
        ),
        // Phase 3 R3 H1/B4: Digest-only OCI claims (`tenant = None, volume_id = None`) release
        // their `oci_claim_pins` without calling volume purge on a `None` tenant.
        SysrootPurgeTarget::DigestOciUnpin { tenant } => (
            "STORAGE",
            format!("tenant:{tenant}"),
            "https://storage/internal/oci-claim-unpin",
            serde_json::to_string(&crate::storage_do::OciClaimUnpinRequest {
                tenant,
                sysroot_id: plan.id.clone(),
                generation: plan.generation.clone(),
            })?,
        ),
        SysrootPurgeTarget::Noop => return Response::ok(""),
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(payload.into()));
    env.durable_object(binding)?
        .get_by_name(&name)?
        .fetch_with_request(Request::new_with_init(url, &init)?)
        .await
}

async fn purge_and_finish(env: &Env, state: &State, plan: CatalogDelete) -> Result<Reply> {
    match purge_sysroot(env, &plan).await {
        Ok(response) if response.status_code() == 200 => api::run(state, move |db| {
            match finish_sysroot_delete(db, &plan) {
                Ok(()) => Reply::ok(json!({"deleted": plan.id})),
                Err(err) => err,
            }
        }),
        _ => Ok(Reply::error("Backing store purge is pending", 503)),
    }
}

fn abort_creating_fork(
    db: &mut Db,
    id: &str,
    op: &str,
    generation: &str,
    actor: &str,
) -> Option<CatalogDelete> {
    let matched = db
        .rows::<ConfigVal>(
            "SELECT id AS v FROM sysroots WHERE id=? AND fork_op=? AND generation=? AND state='creating'",
            vec![text(id), text(op), text(generation)],
        )
        .pop()?;
    let sr = lookup_sysroot(db, &matched.v, true)?;
    begin_sysroot_delete(db, &sr, actor).ok()
}

async fn fork_error(
    env: &Env,
    state: &State,
    op: String,
    actor: String,
    error: Errno,
) -> Result<Reply> {
    if matches!(
        error,
        Errno::ESTALE | Errno::EEXIST | Errno::ENOENT | Errno::EINVAL | Errno::EACCES | Errno::EROFS
    ) {
        let cleanup = crate::db::transact(state, move |db| {
            let reserved = db
                .rows::<ConfigVal>(
                    "SELECT id AS v FROM sysroots WHERE fork_op=? AND state='creating'",
                    vec![text(&op)],
                )
                .pop();
            let cleanup = reserved
                .and_then(|row| lookup_sysroot(db, &row.v, true))
                .map(|sr| begin_sysroot_delete(db, &sr, &actor));
            let commit = matches!(cleanup, Some(Ok(_)));
            (cleanup, commit)
        })?;
        if let Some(plan) = cleanup {
            let reply = match plan {
                Ok(plan) => purge_and_finish(env, state, plan).await?,
                Err(reply) => reply,
            };
            if reply.status != 200 {
                return Ok(reply);
            }
        }
    }
    Ok(api::errno_reply(&error.into()))
}

#[cfg(test)]
pub(crate) fn cloud_pats_list_db(
    db: &Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
) -> Reply {
    crate::api::pat_list_reply(db, proc_token, auth_header, session_key)
}

#[cfg(test)]
pub(crate) fn cloud_pats_create_db(
    db: &mut Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    req: os_cloud_iam::identity::CreatePatReq,
) -> Reply {
    crate::api::pat_create_reply(db, proc_token, auth_header, session_key, req)
}

#[cfg(test)]
pub(crate) fn cloud_pats_revoke_db(
    db: &mut Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    pat_id: &str,
) -> Reply {
    crate::api::pat_revoke_reply(db, proc_token, auth_header, session_key, pat_id)
}

pub async fn handle(
    req: &mut Request,
    env: &Env,
    state: &State,
    key: Option<String>,
    guest: Option<String>,
) -> Result<Reply> {
    let expected_uid = match auth::parse_expected_uid(req) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let url = req.url()?;
    let path = url.path().to_string();
    let method = req.method();
    let proc_token = req.headers().get("X-Process-Token")?;
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());

    let decoded_segs = match decode_cloud_path_segments(&path) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let segs: Vec<&str> = decoded_segs.iter().map(String::as_str).collect();

    // Phase B3 top-level token exchange & Two-Layer OIDC routes (`/api/cloud/auth/*`, `/api/cloud/oidc/*`).
    if let Some(reply) = crate::identity::handle_top_route(
        req,
        env,
        state,
        &segs,
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase 2 top-level consent-based invite inbox & token redemption (`/api/cloud/invites*`).
    if let Some(reply) = org_invites::handle_top_route(
        req,
        env,
        state,
        &segs,
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase 2 independent pinned publisher key trust store (`/api/cloud/trust/publisher-pins*`).
    if let Some(reply) = publisher_keys::handle_top_route(
        req,
        &url,
        state,
        &segs,
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase 3 v4 dual-signed DDI catalog & cold-root delegation routes
    // (`/api/cloud/catalog*`, `/api/cloud/trust/delegations*`).
    if let Some(reply) = catalog::handle_top_route(
        req,
        &url,
        env,
        state,
        &segs,
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // GET /api/cloud/context (returns signed_in: false cleanly when signed out)
    if method == Method::Get && segs.as_slice() == ["context"] {
        return api::run(state, move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(c) => c,
                Err(r) => return r,
            };
            if caller.is_none() && expected_uid.is_some() {
                return Reply::error("cloud_session_changed", 409);
            }
            cloud_context_db(db, caller.as_ref())
        });
    }

    // GET / POST /api/cloud/pats & DELETE /api/cloud/pats/:id (Personal Access Tokens — B1:
    // MUST require an interactive browser session cookie; scoped process credentials & bearer
    // tokens are strictly rejected with HTTP 403 on create, list, and revoke).
    if segs.as_slice() == ["pats"] {
        let auth_hdr = req.headers().get("Authorization")?;
        match method {
            Method::Get => {
                return api::run(state, move |db| {
                    crate::api::pat_list_reply_checked(
                        db,
                        proc_token.as_deref(),
                        auth_hdr.as_deref(),
                        key.as_deref(),
                        expected_uid,
                    )
                });
            }
            Method::Post => {
                let raw = req.text().await;
                let parsed = match crate::api::parse_create_pat_body_result(raw) {
                    Ok(v) => v,
                    Err(r) => return Ok(r),
                };
                return api::run(state, move |db| {
                    crate::api::pat_create_reply_checked(
                        db,
                        proc_token.as_deref(),
                        auth_hdr.as_deref(),
                        key.as_deref(),
                        expected_uid,
                        parsed,
                    )
                });
            }
            _ => return Ok(Reply::error("Method not allowed", 405)),
        }
    }
    if method == Method::Delete && segs.len() == 2 && segs[0] == "pats" {
        let auth_hdr = req.headers().get("Authorization")?;
        let pat_id = segs[1].to_owned();
        return api::run(state, move |db| {
            crate::api::pat_revoke_reply_checked(
                db,
                proc_token.as_deref(),
                auth_hdr.as_deref(),
                key.as_deref(),
                expected_uid,
                &pat_id,
            )
        });
    }

    // POST /api/cloud/admin/break-glass (root-only self toggle with active pqcSudo; no org:default)
    if method == Method::Post && segs.as_slice() == ["admin", "break-glass"] {
        let Ok(body) = req.json::<BreakGlassReq>().await else {
            return Ok(Reply::error("Invalid break-glass request", 400));
        };
        return api::run(state, move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            break_glass_db(db, &caller, body.disabled)
        });
    }

    // GET / POST /api/cloud/orgs
    if segs.as_slice() == ["orgs"] {
        match method {
            Method::Get => {
                return api::run(state, move |db| {
                    let caller = match resolve_api_caller_checked(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                        expected_uid,
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                        Err(r) => return r,
                    };
                    if caller.sa_principal.is_none()
                        && !is_guest_id(caller.uid)
                        && db.user_by_id(caller.uid).is_some()
                    {
                        let _ = provision_personal_workspace(db, caller.uid, &caller.username);
                    }
                    Reply::ok(json!({ "orgs": list_user_org_views(db, &caller) }))
                });
            }
            Method::Post => {
                let Ok(body) = req.json::<CreateOrgReq>().await else {
                    return Ok(Reply::error("Invalid create organization request", 400));
                };
                let max_orgs = max_orgs_per_user_from_env(env);
                return api::run(state, move |db| {
                    let caller = match resolve_api_caller_checked(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                        expected_uid,
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                        Err(r) => return r,
                    };
                    create_org_db(db, &caller, body, max_orgs)
                });
            }
            _ => return Ok(Reply::error("Method not allowed", 405)),
        }
    }

    // GET /api/cloud/orgs/discoverable
    if method == Method::Get && segs.as_slice() == ["orgs", "discoverable"] {
        return api::run(state, move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            list_discoverable_orgs_db(db, &caller)
        });
    }

    // PATCH / DELETE /api/cloud/orgs/:org
    if segs.len() == 2 && segs[0] == "orgs" {
        let org_slug = segs[1].to_string();
        if !valid_slug(&org_slug) {
            return Ok(Reply::error("Invalid organization slug", 400));
        }
        match method {
            Method::Patch => {
                let Ok(body) = req.json::<PatchOrgReq>().await else {
                    return Ok(Reply::error("Invalid update organization request", 400));
                };
                return api::run(state, move |db| {
                    let caller = match resolve_api_caller_checked(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                        expected_uid,
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                        Err(r) => return r,
                    };
                    patch_org_db(db, &caller, &org_slug, body)
                });
            }
            Method::Delete => {
                let org_slug_prep = org_slug.clone();
                let prepared = crate::db::transact(state, move |db| {
                    let caller = match resolve_api_caller_checked(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                        expected_uid,
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => {
                            return (Err(Reply::error("Sign in to Cloud first", 401)), false);
                        }
                        Err(r) => return (Err(r), false),
                    };
                    match prepare_org_delete_db(db, &caller, &org_slug_prep) {
                        Ok(plan) => (Ok(plan), true),
                        Err(r) => (Err(r), false),
                    }
                })?;
                let (org_id, slug, expected_created_at, pending_plans) = match prepared {
                    Ok(v) => v,
                    Err(r) => return Ok(r),
                };
                if let Some(plans) = pending_plans {
                    for plan in plans {
                        let resp = purge_and_finish(env, state, plan).await?;
                        if resp.status != 200 {
                            return Ok(resp);
                        }
                    }
                    let org_id_del = org_id.clone();
                    let slug_del = slug.clone();
                    return api::run(state, move |db| {
                        finalize_org_delete_db(db, &org_id_del, &slug_del, expected_created_at)
                    });
                }
                return Ok(Reply::ok(json!({ "deleted": org_id, "slug": slug })));
            }
            _ => return Ok(Reply::error("Method not allowed", 405)),
        }
    }

    // All routes below are under `/api/cloud/orgs/:org/...`
    if segs.first().copied() != Some("orgs") || segs.len() < 3 {
        return Ok(Reply::error("Not found", 404));
    }
    let org_slug = segs[1].to_string();
    if !valid_slug(&org_slug) {
        return Ok(Reply::error("Invalid organization slug", 400));
    }

    // Phase 2 consent-based org invites, invite links, and discoverable join requests.
    if let Some(reply) = org_invites::handle_org_route(
        req,
        env,
        state,
        &org_slug,
        &segs[2..],
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase 2 dual-algorithm publisher keys (`wrapped` ZK owner custody & `offline_ci`).
    if let Some(reply) = publisher_keys::handle_org_route(
        req,
        state,
        &org_slug,
        &segs[2..],
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase 3 org-scoped DDI catalog routes (`/api/cloud/orgs/:org/catalog`).
    if let Some(reply) = catalog::handle_org_route(
        req,
        &url,
        env,
        state,
        &org_slug,
        &segs[2..],
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase B2 IAM, Governed Tags, OS Login POSIX NSS, and Sysroot POSIX config routes.
    if let Some(reply) = crate::iam::handle_org_route(
        req,
        env,
        state,
        &org_slug,
        &segs[2..],
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    // Phase B3 Service Accounts, Workload Identity, Org Security Policies, Org OIDC IdPs, and Audit Log.
    if let Some(reply) = crate::identity::handle_org_route(
        req,
        env,
        state,
        &org_slug,
        &segs[2..],
        proc_token.clone(),
        instance_id.clone(),
        key.clone(),
        guest.clone(),
    )
    .await?
    {
        return Ok(reply);
    }

    match (method.clone(), &segs[2..]) {
        // POST /api/cloud/orgs/:org/leave
        (Method::Post, ["leave"]) => {
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return ((Reply::error("Sign in to Cloud first", 401), None), false),
                    Err(r) => return ((r, None), false),
                };
                let (reply, drain) = leave_org_db(db, &caller, &org_slug);
                let commit = reply.commit;
                ((reply, drain), commit)
            })?;
            if let Some(tenant) = drain_tenant {
                try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // POST /api/cloud/orgs/:org/transfer-owner
        (Method::Post, ["transfer-owner"]) => {
            let Ok(body) = req.json::<TransferOwnerReq>().await else {
                return Ok(Reply::error("Invalid transfer-owner request", 400));
            };
            let max_orgs = max_orgs_per_user_from_env(env);
            api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                transfer_owner_db_with_limit(db, &caller, &org_slug, body, max_orgs)
            })
        }

        // GET /api/cloud/orgs/:org/members
        (Method::Get, ["members"]) => api::run(state, move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug) else {
                return Reply::error("Organization not found", 404);
            };
            if !caller.allows_org(db, &org.id)
                || !crate::iam::require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "org.members.list",
                    false,
                )
                .is_ok()
            {
                return Reply::error("Not permitted to list organization members", 403);
            }
            Reply::ok(json!({ "members": list_org_members(db, &org.id) }))
        }),

        // POST /api/cloud/orgs/:org/members
        (Method::Post, ["members"]) => {
            let Ok(body) = req.json::<UpsertMemberReq>().await else {
                return Ok(Reply::error("Invalid member request", 400));
            };
            let max_orgs = max_orgs_per_user_from_env(env);
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return ((Reply::error("Sign in to Cloud first", 401), None), false),
                    Err(r) => return ((r, None), false),
                };
                let (reply, drain) =
                    upsert_member_db_with_limit(db, &caller, &org_slug, body, max_orgs);
                let commit = reply.commit;
                ((reply, drain), commit)
            })?;
            if let Some(tenant) = drain_tenant {
                try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // DELETE /api/cloud/orgs/:org/members/:username
        (Method::Delete, ["members", target_name]) => {
            let target_name = (*target_name).to_string();
            let (reply, revoke_plan) = crate::db::transact(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return ((Reply::error("Sign in to Cloud first", 401), None), false),
                    Err(r) => return ((r, None), false),
                };
                let (reply, drain) = remove_member_db(db, &caller, &org_slug, &target_name);
                let commit = reply.commit;
                ((reply, drain), commit)
            })?;
            if let Some(tenant) = revoke_plan {
                try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // GET /api/cloud/orgs/:org/groups
        (Method::Get, ["groups"]) => api::run(state, move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug) else {
                return Reply::error("Organization not found", 404);
            };
            if !caller.allows_org(db, &org.id)
                || !crate::iam::require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "org.groups.list",
                    false,
                )
                .is_ok()
            {
                return Reply::error("Not permitted to list organization groups", 403);
            }
            Reply::ok(json!({ "groups": list_org_groups(db, &org.id) }))
        }),

        // POST /api/cloud/orgs/:org/groups
        (Method::Post, ["groups"]) => {
            let Ok(body) = req.json::<CreateGroupReq>().await else {
                return Ok(Reply::error("Invalid group request", 400));
            };
            if !valid_slug(&body.slug) {
                return Ok(Reply::error("Invalid group slug", 400));
            }
            let display_name = match clean_display_name(&body.display_name, &body.slug) {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(db, &org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                if !crate::iam::require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "org.groups.manage",
                    false,
                )
                .is_ok()
                {
                    return Reply::error("Requires Owner or Admin role", 403);
                }
                let group_id = format!("grp:{}:{}", org.slug, body.slug);
                if !db
                    .rows::<GroupRow>(
                        "SELECT id, org_id, slug, display_name, created_at FROM org_groups WHERE id = ?",
                        vec![text(&group_id)],
                    )
                    .is_empty()
                {
                    return Reply::error("Group already exists", 409);
                }
                if !db
                    .rows::<serde_json::Value>(
                        "SELECT 1 FROM sqlite_sequence WHERE name='org_groups' AND seq >= 49999",
                        vec![],
                    )
                    .is_empty()
                {
                    return Reply::error("Organization group GID range exhausted", 409);
                }
                let now = auth::now();
                db.run(
                    "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) VALUES(?, ?, ?, ?, ?)",
                    vec![
                        text(&group_id),
                        text(&org.id),
                        text(&body.slug),
                        text(&display_name),
                        int(now),
                    ],
                );
                let mut reply = Reply::ok(json!({
                    "group": OrgGroupRecord {
                        id: group_id,
                        org_id: org.id,
                        slug: body.slug,
                        display_name,
                        member_uids: Vec::new(),
                        created_at: now,
                    }
                }));
                reply.status = 201;
                reply
            })
        }

        // POST /api/cloud/orgs/:org/groups/:group/members
        (Method::Post, ["groups", group_slug, "members"]) => {
            let group_slug = (*group_slug).to_string();
            let Ok(body) = req.json::<GroupMemberReq>().await else {
                return Ok(Reply::error("Invalid group member request", 400));
            };
            let (reply, revoke_plan) = crate::db::transact(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return ((Reply::error("Sign in to Cloud first", 401), None), false),
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if !caller.allows_org(db, &org.id)
                    || caller.forced_ro()
                    || !crate::iam::require_iam(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        &caller,
                        "org.groups.manage",
                        false,
                    )
                    .is_ok()
                {
                    return ((Reply::error("Requires Owner or Admin role", 403), None), false);
                }
                let group_id = format!("grp:{}:{group_slug}", org.slug);
                if db
                    .rows::<GroupRow>(
                        "SELECT id, org_id, slug, display_name, created_at FROM org_groups WHERE id = ?",
                        vec![text(&group_id)],
                    )
                    .is_empty()
                {
                    return ((Reply::error("Group not found", 404), None), false);
                }
                let group_principal = format!("group:{}:{group_slug}", org.slug);
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &group_principal,
                    true,
                ) {
                    return ((r, None), false);
                }
                let Some(target) = db.user(&body.username) else {
                    return ((Reply::error("Cloud account not found", 404), None), false);
                };
                if member_role(db, &org.id, target.id).is_none() {
                    return (
                        (
                            Reply::error("Account must be a member of the organization first", 400),
                            None,
                        ),
                        false,
                    );
                }
                let (epoch, tenant) =
                    add_org_group_member_db(db, &org.id, &org.slug, &group_id, target.id);
                (
                    (
                        Reply::ok(json!({
                            "group_id": group_id,
                            "uid": target.id,
                            "username": body.username,
                            "policy_epoch": epoch,
                        })),
                        tenant,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = revoke_plan {
                try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // DELETE /api/cloud/orgs/:org/groups/:group/members/:username
        (Method::Delete, ["groups", group_slug, "members", target_name]) => {
            let group_slug = (*group_slug).to_string();
            let target_name = (*target_name).to_string();
            let (reply, revoke_plan) = crate::db::transact(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return ((Reply::error("Sign in to Cloud first", 401), None), false),
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if !caller.allows_org(db, &org.id)
                    || caller.forced_ro()
                    || !crate::iam::require_iam(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        &caller,
                        "org.groups.manage",
                        false,
                    )
                    .is_ok()
                {
                    return ((Reply::error("Requires Owner or Admin role", 403), None), false);
                }
                let Some(target) = db.user(&target_name) else {
                    return ((Reply::error("Cloud account not found", 404), None), false);
                };
                let group_principal = format!("group:{}:{group_slug}", org.slug);
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &group_principal,
                    true,
                ) {
                    return ((r, None), false);
                }
                let group_id = format!("grp:{}:{group_slug}", org.slug);
                let before_snap = snapshot_org_user_volume_access(db, &org.id, &org.slug, target.id);
                db.run(
                    "DELETE FROM org_group_members WHERE group_id = ? AND uid = ? AND source_kind = 'manual'",
                    vec![text(&group_id), int(target.id)],
                );
                let epoch = crate::iam::bump_policy_epoch(db, &org.id);
                let _ = crate::iam::revoke_stale_org_credentials(db, &org.id, epoch, Some(target.id));
                let lost = diff_and_enqueue_volume_revocations(db, before_snap);
                let tenant = (!lost.is_empty()).then(|| org_tenant_name(&org.slug));
                let actor = caller
                    .sa_principal
                    .clone()
                    .unwrap_or_else(|| format!("user:{}", caller.username));
                crate::identity::record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "org.group.remove_member",
                    &group_id,
                    "allow",
                    &format!("target={target_name}"),
                );
                (
                    (
                        Reply::ok(json!({ "removed": target_name, "policy_epoch": epoch })),
                        tenant,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = revoke_plan {
                try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // GET /api/cloud/orgs/:org/namespaces
        (Method::Get, ["namespaces"]) => api::run(state, move |db| {
            let caller = match resolve_api_caller_checked(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = crate::identity::check_org_sso_policy(
                db,
                &org.id,
                &org.slug,
                &caller,
                caller.session_key.as_deref(),
            ) {
                return r;
            }
            if !caller.allows_org(db, &org.id)
                || !crate::iam::actor_has_org_access(db, &org.id, &org.slug, &caller)
            {
                return Reply::error("Not a member of this organization", 403);
            }
            let namespaces: Vec<_> = list_org_namespaces(db, &org.id)
                .into_iter()
                .filter(|n| caller.pinned_ns().is_none_or(|p| p == n.id))
                .filter(|n| {
                    crate::iam::require_iam(
                        db,
                        &org.id,
                        &org.slug,
                        &n.id,
                        &caller,
                        "namespace.list",
                        false,
                    )
                    .is_ok()
                })
                .collect();
            Reply::ok(json!({ "namespaces": namespaces }))
        }),

        // POST /api/cloud/orgs/:org/namespaces
        (Method::Post, ["namespaces"]) => {
            let Ok(body) = req.json::<CreateNamespaceReq>().await else {
                return Ok(Reply::error("Invalid namespace request", 400));
            };
            if !valid_slug(&body.slug) {
                return Ok(Reply::error(
                    "Invalid namespace slug (lowercase alphanumeric and hyphens, 1-32 chars)",
                    400,
                ));
            }
            let display_name = match clean_display_name(&body.display_name, &body.slug) {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if is_org_deleting(db, &org.id) {
                    return Reply::error("Organization is being deleted", 409);
                }
                if !caller.allows_org(db, &org.id)
                    || caller.pinned_ns().is_some()
                    || caller.forced_ro()
                {
                    return Reply::error("Permission denied", 403);
                }
                if let Err(r) = crate::iam::require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "namespace.create",
                    true,
                ) {
                    return r;
                }
                if get_namespace(db, &org.id, &body.slug).is_some() {
                    return Reply::error("Namespace already exists", 409);
                }
                let now = auth::now();
                let ns_id = namespace_id_for(&org.slug, &body.slug);
                db.run(
                    "INSERT INTO namespaces(id, org_id, slug, display_name, created_at) VALUES(?, ?, ?, ?, ?)",
                    vec![
                        text(&ns_id),
                        text(&org.id),
                        text(&body.slug),
                        text(&display_name),
                        int(now),
                    ],
                );
                let mut reply = Reply::ok(json!({
                    "namespace": NamespaceRecord {
                        id: ns_id,
                        org_id: org.id,
                        org_slug: org.slug,
                        slug: body.slug,
                        display_name,
                        created_at: now,
                    }
                }));
                reply.status = 201;
                reply
            })
        }

        // GET /api/cloud/orgs/:org/namespaces/:ns/sysroots
        (Method::Get, ["namespaces", ns_slug, "sysroots"]) => {
            let ns_slug = (*ns_slug).to_string();
            api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = crate::identity::check_org_sso_policy(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    caller.session_key.as_deref(),
                ) {
                    return r;
                }
                if !caller.allows_org(db, &org.id)
                    || !crate::iam::actor_has_org_access(db, &org.id, &org.slug, &caller)
                {
                    return Reply::error("Not a member of this organization", 403);
                }
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                    return Reply::error("Permission denied", 403);
                }
                let sysroots: Vec<WorkerSysrootClaimView> = list_namespace_sysroots(db, &ns.id)
                    .into_iter()
                    .filter(|s| caller.includes_sysroot_read(s))
                    .filter(|s| {
                        crate::iam::require_iam(
                            db,
                            &org.id,
                            &org.slug,
                            &s.id,
                            &caller,
                            "sysroot.roots.list",
                            false,
                        )
                        .is_ok()
                    })
                    .map(|s| sysroot_claim_view_for_caller(db, &caller, s))
                    .collect();
                Reply::ok(json!({ "sysroots": sysroots }))
            })
        }

        // POST /api/cloud/orgs/:org/namespaces/:ns/sysroots
        (Method::Post, ["namespaces", ns_slug, "sysroots"]) => {
            let ns_slug = (*ns_slug).to_string();
            let pin = catalog::pinned_trust_sha384_from_env(env);
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let pre_auth = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => {
                        if is_guest_id(c.uid) || c.forced_ro() || c.pinned_sr().is_some() {
                            Err(Reply::error("Permission denied", 403))
                        } else {
                            Ok(())
                        }
                    }
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = pre_auth {
                return Ok(reply);
            }
            let raw = match publisher_keys::read_bounded_body_bytes(
                req,
                catalog::MAX_CREATE_SYSROOT_REQ_BYTES,
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(r),
            };
            let Ok(wire) = os_image::parse::<CreateSysrootWireReq>(&raw) else {
                return Ok(Reply::error("Invalid create sysroot request", 400));
            };
            let body = CreateSysrootReq {
                slug: wire.slug,
                display_name: wire.display_name,
                backing: wire.backing,
                image_ref: wire.image_ref,
                labels: wire.labels,
                bootable: wire.bootable,
            };
            let catalog_id = wire.catalog_id;
            if body.backing == SysrootBacking::Oci {
                return materialize_oci_catalog_claim_http(
                    env,
                    state,
                    org_slug,
                    ns_slug,
                    body,
                    catalog_id,
                    pin,
                    proc_token,
                    instance_id,
                    key,
                    guest,
                    expected_uid,
                )
                .await;
            }
            api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                create_sysroot_with_catalog_db(
                    db,
                    &caller,
                    &org_slug,
                    &ns_slug,
                    body,
                    catalog_id,
                    pin.as_deref(),
                    auth::now(),
                )
            })
        }

        // PATCH /api/cloud/orgs/:org/namespaces/:ns/sysroots/:slug
        (Method::Patch, ["namespaces", ns_slug, "sysroots", sr_slug]) => {
            let ns_slug = (*ns_slug).to_string();
            let sr_slug = (*sr_slug).to_string();
            let Ok(body) = req.json::<UpdateSysrootLabelsReq>().await else {
                return Ok(Reply::error("Invalid update sysroot labels request", 400));
            };
            if let Err(msg) = validate_labels(&body.labels) {
                return Ok(Reply::error(msg, 400));
            }
            api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(db, &org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                    return Reply::error("Permission denied", 403);
                }
                let Some(mut sr) = get_sysroot_by_slug(db, &ns.id, &sr_slug) else {
                    return Reply::error("Sysroot not found", 404);
                };
                if !caller.includes_sysroot_write(&sr) || caller.sysroot_forced_ro(&sr) {
                    return Reply::error("Permission denied", 403);
                }
                if let Err(r) = crate::identity::check_org_sso_policy(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    caller.session_key.as_deref(),
                ) {
                    return r;
                }
                let eval = crate::iam::check_permission_actor(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    Some("sysroot"),
                    Some(sr.backing.as_str()),
                    &caller,
                    "sysroot.roots.mount_rw",
                );
                if !eval.allowed {
                    return Reply::error(&format!("Permission denied: {}", eval.reason), 403);
                }
                for (k, v) in body.labels {
                    if v.is_empty() {
                        sr.labels.remove(&k);
                    } else {
                        sr.labels.insert(k, v);
                    }
                }
                if let Err(msg) = validate_labels(&sr.labels) {
                    return Reply::error(msg, 400);
                }
                let labels_json =
                    serde_json::to_string(&sr.labels).unwrap_or_else(|_| "{}".into());
                db.run(
                    "UPDATE sysroots SET labels_json = ? WHERE id = ?",
                    vec![text(&labels_json), text(&sr.id)],
                );
                Reply::ok(json!({ "sysroot": sysroot_claim_view_for_caller(db, &caller, sr) }))
            })
        }

        // DELETE /api/cloud/orgs/:org/namespaces/:ns/sysroots/:slug
        (Method::Delete, ["namespaces", ns_slug, "sysroots", sr_slug]) => {
            let ns_slug = (*ns_slug).to_string();
            let sr_slug = (*sr_slug).to_string();
            let prepared = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                prepare_sysroot_delete_db(db, &caller, &org_slug, &ns_slug, &sr_slug)
            })?;
            if prepared.status != 200 {
                return Ok(prepared);
            }
            let plan: CatalogDelete = serde_json::from_value(prepared.body)?;
            purge_and_finish(env, state, plan).await
        }

        // POST /api/cloud/orgs/:org/namespaces/:ns/sysroots/:slug/fork
        (Method::Post, ["namespaces", ns_slug, "sysroots", sr_slug, "fork"]) => {
            let ns_slug = (*ns_slug).to_string();
            let sr_slug = (*sr_slug).to_string();
            let Ok(body) = req.json::<ForkSysrootReq>().await else {
                return Ok(Reply::error("Invalid fork sysroot request", 400));
            };
            if !valid_slug(&body.target_slug) {
                return Ok(Reply::error("Invalid target sysroot slug", 400));
            }
            let target_ns_slug = body
                .target_namespace
                .clone()
                .unwrap_or_else(|| ns_slug.clone());
            if !valid_slug(&target_ns_slug) {
                return Ok(Reply::error("Invalid target namespace slug", 400));
            }
            let display_name = match clean_display_name(&body.display_name, &body.target_slug) {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            if let Err(msg) = validate_labels(&body.labels) {
                return Ok(Reply::error(msg, 400));
            }
            let source_snapshot = match body
                .source_snapshot
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(snap) => {
                    if !valid_snapshot_name(snap) {
                        return Ok(Reply::error("Invalid source_snapshot name", 400));
                    }
                    Some(snap.to_owned())
                }
                None => None,
            };

            // Phase 1: Validate permissions & look up source sysroot / target namespace.
            #[derive(Deserialize)]
            struct Reservation {
                fork_op: String,
                source_revision: Option<String>,
            }
            struct ForkPlan {
                reservation: Reservation,
                id: String,
                source: VolumeId,
                source_generation: String,
                target_generation: String,
                actor: String,
                target: VolumeId,
                tenant: String,
                dst_allow_public_unencrypted: bool,
                expected_root_sha384: Option<String>,
            }
            let display = display_name.clone();
            let requested_labels = body.labels.clone();
            let fork_pin = catalog::pinned_trust_sha384_from_env(env);
            let plan = crate::db::transact(state, {
                let org_slug = org_slug.clone();
                let ns_slug = ns_slug.clone();
                let sr_slug = sr_slug.clone();
                let target_ns_slug = target_ns_slug.clone();
                let target_slug = body.target_slug.clone();
                let proc_token = proc_token.clone();
                let instance_id = instance_id.clone();
                let key = key.clone();
                let guest = guest.clone();
                let fork_pin = fork_pin.clone();
                move |db| {
                    let caller = match resolve_api_caller_checked(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                        expected_uid,
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return (Err(Reply::error("Sign in to Cloud first", 401)), false),
                        Err(r) => return (Err(r), false),
                    };
                    let Some(org) = get_org_by_slug(db, &org_slug) else {
                        return (Err(Reply::error("Organization not found", 404)), false);
                    };
                    if !caller.allows_org(db, &org.id)
                        || caller.pinned_sr().is_some()
                        || caller.forced_ro()
                    {
                        return (Err(Reply::error("Permission denied", 403)), false);
                    }
                    let Some(src_ns) = get_namespace(db, &org.id, &ns_slug) else {
                        return (Err(Reply::error("Source namespace not found", 404)), false);
                    };
                    let Some(source) = get_sysroot_by_slug(db, &src_ns.id, &sr_slug) else {
                        return (Err(Reply::error("Source sysroot not found", 404)), false);
                    };
                    let fork_eval = crate::iam::check_permission_actor(
                        db,
                        &org.id,
                        &org.slug,
                        &source.id,
                        Some("sysroot"),
                        Some(source.backing.as_str()),
                        &caller,
                        "sysroot.roots.fork",
                    );
                    if !fork_eval.allowed {
                        return (
                            Err(Reply::error(&format!("Permission denied: {}", fork_eval.reason), 403)),
                            false,
                        );
                    }
                    if source.backing == SysrootBacking::Cloudfs {
                        return (
                            Err(Reply::error(
                                "O(1) fork is only supported for cowfs and image-backed oci sysroots",
                                400,
                            )),
                            false,
                        );
                    }
                    let now = auth::now();
                    let (fork_catalog_id, fork_expected_root, dst_allow_public_unencrypted) =
                        if source.backing == SysrootBacking::Oci {
                            match validate_oci_fork_source_db(
                                db,
                                &caller,
                                &source,
                                fork_pin.as_deref(),
                                now,
                            ) {
                                Ok((cid, root_sha)) => {
                                    // Phase 3 R2 H6: Allow `PublicUnencrypted` ONLY for unlocked
                                    // human `root` forking a verified active `official_public`
                                    // catalog entry; all `private`/`org` forks strictly `false`.
                                    let allow_pub =
                                        catalog::catalog_entry_allows_public_unencrypted_for_caller(
                                            db,
                                            &caller,
                                            &cid,
                                            fork_pin.as_deref(),
                                            now,
                                        );
                                    (Some(cid), Some(root_sha), allow_pub)
                                }
                                Err(r) => return (Err(r), false),
                            }
                        } else {
                            (None, None, false)
                        };
                    let Some(target_ns) = get_namespace(db, &org.id, &target_ns_slug) else {
                        return (Err(Reply::error("Target namespace not found", 404)), false);
                    };
                    if caller.pinned_ns().is_some_and(|p| p != target_ns.id) {
                        return (Err(Reply::error("Permission denied", 403)), false);
                    }
                    let target_sr_id = sysroot_id_for(&org.slug, &target_ns.slug, &target_slug);
                    if sysroot_generation(db, &target_sr_id).is_none() {
                        clear_sysroot_policy(db, &target_sr_id);
                    }
                    if !check_fork_target(
                        db,
                        &caller,
                        &org.id,
                        &org.slug,
                        &target_ns.slug,
                        &target_sr_id,
                        source.backing.as_str(),
                    ) {
                        return (
                            Err(Reply::error("Fork target permission denied", 403)),
                            false,
                        );
                    }
                    if get_sysroot_by_slug(db, &target_ns.id, &target_slug).is_some() {
                        return (
                            Err(Reply::error("Target sysroot already exists", 409)),
                            false,
                        );
                    }
                    let Some(src) = source.volume_id.as_ref() else {
                        return (Err(Reply::error("Missing source volume", 409)), false);
                    };
                    let tenant = org_tenant_name(&org.slug);
                    let target = cowfs_volume_id_for(&org.slug, &target_ns.slug, &target_slug);
                    if caller.pinned_ns().is_some_and(|p| p != src_ns.id)
                        || caller.volume_forced_ro(&target)
                        || !caller.includes_resource(
                            &org.id,
                            Some(&src_ns.id),
                            Some(&source.id),
                            Some(src.as_str()),
                        )
                        || !caller.includes_resource(
                            &org.id,
                            Some(&target_ns.id),
                            Some(&target_sr_id),
                            Some(target.as_str()),
                        )
                    {
                        return (
                            Err(Reply::error("Fork exceeds credential resource scope", 403)),
                            false,
                        );
                    }
                    let labels = if requested_labels.is_empty() {
                        &source.labels
                    } else {
                        &requested_labels
                    };
                    if is_org_deleting(db, &org.id) {
                        return (Err(Reply::error("Organization is being deleted", 409)), false);
                    }
                    let Some(source_generation) = sysroot_generation(db, &source.id) else {
                        return (Err(Reply::error("Missing source generation", 409)), false);
                    };
                    db.run("INSERT INTO sysroots(id,org_id,namespace_id,slug,display_name,backing,tenant,volume_id,image_ref,labels_json,created_by,created_at,state,source_id,fork_op,source_generation,generation,catalog_id,expected_root_sha384)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'creating',?,?,?,lower(hex(randomblob(16))),?,?) ON CONFLICT(id) DO NOTHING",
                        vec![text(&target_sr_id),text(&org.id),text(&target_ns.id),text(&target_slug),text(&display),text(source.backing.as_str()),text(&tenant),text(&target),
                        source.image_ref.as_deref().into(),text(&json!(labels).to_string()),int(caller.uid),int(auth::now()),text(&source.id),text(&auth::random_token()),text(&source_generation),
                        fork_catalog_id.as_deref().into(),fork_expected_root.as_deref().into()]);
                    let Some(reservation) = db.rows::<Reservation>("SELECT fork_op,source_revision FROM sysroots WHERE id=? AND source_id=? AND created_by=? AND source_generation=? AND state='creating'",
                        vec![text(&target_sr_id),text(&source.id),int(caller.uid),text(&source_generation)]).pop() else { return (Err(Reply::error("Conflicting fork reservation",409)),false); };
                    let Some(target_generation) = sysroot_generation(db, &target_sr_id) else {
                        return (Err(Reply::error("Missing target generation", 409)), false);
                    };
                    (
                        Ok(ForkPlan {
                            source_generation,
                            target_generation,
                            actor: format!(
                                "{}:{}",
                                caller.sa_principal.as_deref().unwrap_or("user"),
                                caller.uid
                            ),
                            reservation,
                            id: target_sr_id,
                            source: VolumeId(src.clone()),
                            target: VolumeId(target),
                            tenant,
                            dst_allow_public_unencrypted,
                            expected_root_sha384: fork_expected_root,
                        }),
                        true,
                    )
                }
            })?;
            let plan = match plan {
                Ok(p) => p,
                Err(r) => return Ok(r),
            };

            let revision = match plan.reservation.source_revision {
                Some(json) => serde_json::from_str::<Option<w::VolumeHead>>(&json)?,
                None => {
                    let observed = match storage_fork(
                        env,
                        crate::storage_do::CatalogForkRequest {
                            fork: crate::storage_do::CatalogFork {
                                tenant: plan.tenant.clone(),
                                source: plan.source.clone(),
                                source_generation: plan.source_generation.clone(),
                                commit: None,
                            },
                            source_snapshot: source_snapshot.clone(),
                            dst_allow_public_unencrypted: false,
                            dst_expected_public_root_sha384: None,
                            source_is_catalog_volume: false,
                        },
                    )
                    .await
                    {
                        Ok(head) => head,
                        Err(e) => {
                            return fork_error(env, state, plan.reservation.fork_op, plan.actor, e)
                                .await;
                        }
                    };
                    let op = plan.reservation.fork_op.clone();
                    let observed = serde_json::to_string(&observed)?;
                    let saved = crate::db::transact(state, move |db| {
                        let r = db.rows::<Reservation>("UPDATE sysroots SET source_revision=COALESCE(source_revision,?) WHERE fork_op=? AND state='creating' RETURNING fork_op,source_revision",
                            vec![text(&observed), text(&op)]).pop();
                        (r, true)
                    })?;
                    let Some(json) = saved.and_then(|r| r.source_revision) else {
                        return Ok(Reply::error("Fork reservation changed", 409));
                    };
                    serde_json::from_str(&json)?
                }
            };
            if let Some(ref exp_root) = plan.expected_root_sha384 {
                let Some(ref head) = revision else {
                    if let Some(pending) = abort_and_purge_creating(
                        env,
                        state,
                        plan.id,
                        plan.reservation.fork_op,
                        plan.target_generation,
                        plan.actor,
                    )
                    .await?
                    {
                        return Ok(pending);
                    }
                    return Ok(err_catalog_backing_not_materialized(
                        "Source OCI sysroot volume is empty or not materialized in storage",
                    ));
                };
                let got_hex = cowtree::digest_to_hex(&head.root);
                if !ct_eq_str(&got_hex, exp_root) {
                    if let Some(pending) = abort_and_purge_creating(
                        env,
                        state,
                        plan.id,
                        plan.reservation.fork_op,
                        plan.target_generation,
                        plan.actor,
                    )
                    .await?
                    {
                        return Ok(pending);
                    }
                    return Ok(err_catalog_root_digest_mismatch(
                        "Source OCI sysroot head root does not match signed root_digest_sha384",
                    ));
                }
            }
            let revision_json = serde_json::to_string(&revision)?;
            let op = plan.reservation.fork_op;
            let target_generation = plan.target_generation.clone();
            let dst_allow_public = plan.dst_allow_public_unencrypted;
            let command = crate::storage_do::CatalogForkRequest {
                fork: crate::storage_do::CatalogFork {
                    tenant: plan.tenant,
                    source: plan.source,
                    source_generation: plan.source_generation.clone(),
                    commit: Some(crate::storage_do::ForkReservation {
                        op: op.clone(),
                        target: plan.target,
                        target_generation: target_generation.clone(),
                        source_head: revision.clone(),
                    }),
                },
                source_snapshot: source_snapshot.clone(),
                dst_allow_public_unencrypted: dst_allow_public,
                dst_expected_public_root_sha384: dst_allow_public
                    .then(|| plan.expected_root_sha384.clone())
                    .flatten(),
                source_is_catalog_volume: false,
            };
            match storage_fork(env, command).await {
                Ok(confirmed) if confirmed == revision => (),
                Ok(_) => return Ok(Reply::error("Storage fork revision mismatch", 502)),
                Err(e) => return fork_error(env, state, op, plan.actor, e).await,
            }
            let actor = plan.actor.clone();
            let (final_reply, abort_plan) = crate::db::transact(state, move |db| {
                let abort = |db: &mut Db, reply: Reply| {
                    let cleanup =
                        abort_creating_fork(db, &plan.id, &op, &target_generation, &actor);
                    let commit = cleanup.is_some();
                    ((reply, cleanup), commit)
                };
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return abort(db, Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => return abort(db, r),
                };
                let source = sysroot_id_for(&org_slug, &ns_slug, &sr_slug);
                let org_id = org_id_for(&org_slug);
                if let Err(r) = crate::iam::require_iam(
                    db,
                    &org_id,
                    &org_slug,
                    &source,
                    &caller,
                    "sysroot.roots.fork",
                    true,
                ) {
                    return abort(db, r);
                }
                let Some(sr) = get_sysroot_by_id(db, &source) else {
                    return abort(db, Reply::error("Source sysroot disappeared", 409));
                };
                if sr.backing == SysrootBacking::Oci {
                    let now = auth::now();
                    let cid = match validate_oci_fork_source_db(
                        db,
                        &caller,
                        &sr,
                        fork_pin.as_deref(),
                        now,
                    ) {
                        Ok((cid, _)) => cid,
                        Err(r) => return abort(db, r),
                    };
                    if dst_allow_public
                        && !catalog::catalog_entry_allows_public_unencrypted_for_caller(
                            db,
                            &caller,
                            &cid,
                            fork_pin.as_deref(),
                            now,
                        )
                    {
                        return abort(
                            db,
                            Reply::error(
                                "PublicUnencrypted catalog fork authorization is no longer valid",
                                403,
                            ),
                        );
                    }
                }
                if !check_fork_target(
                    db,
                    &caller,
                    &org_id,
                    &org_slug,
                    &target_ns_slug,
                    &plan.id,
                    sr.backing.as_str(),
                ) {
                    return abort(db, Reply::error("Fork target permission denied", 403));
                }
                if sysroot_generation(db, &source).as_ref() != Some(&plan.source_generation) {
                    return abort(db, Reply::error("Source generation changed", 409));
                }
                let Some(record) = finish_fork(db, &plan.id, &op, &revision_json) else {
                    return abort(db, Reply::error("Fork reservation lost", 409));
                };
                let mut payload = json!({
                    "sysroot": sysroot_claim_view_for_caller(db, &caller, record),
                    "forked_from": source,
                    "cow_volume_forked": revision.is_some(),
                });
                if let Some(snap) = source_snapshot
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("source_snapshot".into(), json!(snap));
                }
                let mut reply = Reply::ok(payload);
                reply.status = 201;
                ((reply, None), true)
            })?;
            if let Some(cleanup) = abort_plan {
                let purge_reply = purge_and_finish(env, state, cleanup).await?;
                if purge_reply.status != 200 {
                    return Ok(purge_reply);
                }
            }
            Ok(final_reply)
        }

        _ => Ok(Reply::error("Not found", 404)),
    }
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;
    use crate::{iam, test_sql};
    use abi::sysroot::{DEFAULT_NS_ID, DEFAULT_ORG_ID, DEFAULT_ORG_SLUG};

    /// Test-only helper for legacy IAM/revocation unit tests that refer to `org:default` directly.
    /// Production `Db::test_authority()` / `ensure_bootstrap()` NEVER seeds `org:default`.
    fn seed_legacy_org_fixture(db: &mut Db, owners: &[u32], members: &[u32]) {
        db.run(
            "INSERT OR IGNORE INTO orgs(id,slug,display_name,created_at,is_personal,owner_uid,discoverable) VALUES(?,?,'Test Org',0,0,NULL,0)",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_ORG_SLUG)],
        );
        db.run(
            "INSERT OR IGNORE INTO namespaces(id,org_id,slug,display_name,created_at) VALUES(?,?,'default','default',0)",
            vec![text(DEFAULT_NS_ID), text(DEFAULT_ORG_ID)],
        );
        for &uid in owners {
            db.run(
                "INSERT OR REPLACE INTO org_members(org_id,uid,role,joined_at) VALUES(?,?,'owner',0)",
                vec![text(DEFAULT_ORG_ID), int(uid)],
            );
        }
        for &uid in members {
            db.run(
                "INSERT OR REPLACE INTO org_members(org_id,uid,role,joined_at) VALUES(?,?,'member',0)",
                vec![text(DEFAULT_ORG_ID), int(uid)],
            );
        }
    }

    #[test]
    fn enrolled_owner_cannot_act_as_a_cloud_owner() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        test_sql::enrolled_node(&mut db, 0);
        let cred = creds::resolve_service_cred(&db, "node-token", false, "").unwrap();
        assert!(cred.is_node());
        assert!(
            matches!(resolve_api_caller(&db,Some("node-token"),Some("inst"),None,None), Err(r) if r.status == 403)
        );
        assert!(matches!(
            authorize_sysroot(
                &db,
                DEFAULT_SYSROOT_ID,
                Some("node-token"),
                Some("inst"),
                None,
                None
            ),
            Err(Errno::EACCES)
        ));
        let mut caller = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: Some(cred),
        };
        assert!(!caller.can_manage_break_glass(&db));
        assert!(
            iam::require_iam(
                &db,
                DEFAULT_ORG_ID,
                "default",
                DEFAULT_ORG_ID,
                &caller,
                "org.owners.manage",
                true
            )
            .is_err()
        );
        assert!(
            !iam::check_permission_actor(
                &db,
                DEFAULT_ORG_ID,
                "default",
                DEFAULT_ORG_ID,
                None,
                None,
                &caller,
                "org.owners.manage"
            )
            .allowed
        );
        caller.cred = None;
        assert!(caller.can_manage_break_glass(&db));
        caller.sa_principal = Some("serviceAccount:default:robot".into());
        assert!(!caller.can_manage_break_glass(&db));
    }

    #[test]
    fn volume_read_deny_is_independent_of_write_on_catalog_and_ordinary_volumes() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        seed_legacy_org_fixture(&mut db, &[0], &[]);
        let id = "sr:default:default:app";
        let sr_vol = "sr_default_default_app";
        db.run("INSERT INTO sysroots(id,org_id,namespace_id,slug,display_name,backing,tenant,volume_id,created_by,created_at) VALUES(?,?,?,'app','app','cowfs','org-default',?,0,0)",
            vec![text(id),text(DEFAULT_ORG_ID),text(DEFAULT_NS_ID),text(sr_vol)]);
        let deny = json!([{"denied_principals":["allUsers"],"denied_permissions":["volume.read"]}]);
        db.run(
            "INSERT INTO iam_deny_policies VALUES('deny',?,?,'deny',?,0,0)",
            vec![
                text(DEFAULT_ORG_ID),
                text(DEFAULT_ORG_ID),
                text(&deny.to_string()),
            ],
        );
        for volume in [sr_vol, "ordinary"] {
            let mut scope = RemoteScope::full();
            scope.org_id = Some(DEFAULT_ORG_ID.into());
            iam::stamp_epoch(&db, &mut scope).unwrap();
            let grant = |scope: &mut RemoteScope| {
                authorize_tenant(
                    &db,
                    0,
                    false,
                    None,
                    scope,
                    None,
                    None,
                    false,
                    TenantService::Volume {
                        volume_id: Some(volume),
                    },
                )
            };
            let decision = grant(&mut scope).unwrap();
            assert!(!decision.volume_read && decision.volume_write);
            assert_eq!(decision.volume_generation.is_some(), volume == sr_vol);
            let mut ro = scope.clone();
            ro.volumes_ro = true;
            assert!(grant(&mut ro).is_none());
            scope.sysroot_ro = true;
            assert!(grant(&mut scope).is_none());
        }
    }

    #[test]
    fn deleting_sysroot_revokes_resource_iam_and_fences_recreation() {
        let mut db = Db::test_authority();
        seed_legacy_org_fixture(&mut db, &[0], &[]);
        let id = "sr:default:default:app";
        let create = |db: &mut Db| {
            let do_name = cloudfs_do_name(id);
            crate::cloudfs_claims::allocate_or_recreate_claim(
                db,
                DEFAULT_ORG_ID,
                DEFAULT_NS_ID,
                "app",
                &do_name,
                0,
            )
            .unwrap();
            db.run("INSERT INTO sysroots(id,org_id,namespace_id,slug,display_name,backing,do_name,created_by,created_at) VALUES(?,?,?,'app','app','cloudfs',?,0,0)",
            vec![text(id),text(DEFAULT_ORG_ID),text(DEFAULT_NS_ID),text(&do_name)])
        };
        create(&mut db);
        let sr = get_sysroot_by_id(&db, id).unwrap();
        let old = sysroot_generation(&db, id).unwrap();
        db.run(
            "INSERT INTO iam_bindings VALUES('allow',?,?, 'roles/owner','user:a',NULL,0,0)",
            vec![text(DEFAULT_ORG_ID), text(id)],
        );
        db.run(
            "INSERT INTO iam_deny_policies VALUES('deny',?,?,'deny','[]',0,0)",
            vec![text(DEFAULT_ORG_ID), text(id)],
        );
        db.run(
            "INSERT INTO tag_bindings VALUES(?,?,'k','v',0,0)",
            vec![text(id), text(DEFAULT_ORG_ID)],
        );
        db.run(
            "INSERT INTO sysroot_posix_config(sysroot_id,root_squash) VALUES(?,0)",
            vec![text(id)],
        );
        let epoch = iam::org_policy_epoch(&db, DEFAULT_ORG_ID);
        let plan = begin_sysroot_delete(&mut db, &sr, "user:0").ok().unwrap();
        assert!(get_sysroot_by_id(&db, id).is_none());
        assert_eq!(sysroot_generation(&db, id).unwrap(), old);
        begin_sysroot_delete(&mut db, &sr, "user:0").ok().unwrap();
        assert_eq!(iam::org_policy_epoch(&db, DEFAULT_ORG_ID), epoch + 1);
        for table in [
            "iam_bindings",
            "iam_deny_policies",
            "tag_bindings",
            "sysroot_posix_config",
        ] {
            assert!(
                db.rows::<serde_json::Value>(&format!("SELECT * FROM {table}"), vec![])
                    .is_empty()
            );
        }
        finish_sysroot_delete(&mut db, &plan).unwrap();
        create(&mut db);
        assert_ne!(sysroot_generation(&db, id).unwrap(), old);
        finish_sysroot_delete(&mut db, &plan).unwrap();
        assert!(get_sysroot_by_id(&db, id).is_some());
    }

    #[test]
    fn default_sysroot_is_rejected_and_named_sysroot_uses_live_pins_readonly_and_root_squash() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        let org_id = "org:acme";
        let ns_id = "ns:acme:default";
        let sr_id = "sr:acme:default:shared";
        db.run(
            "INSERT INTO orgs(id,slug,display_name,created_at,is_personal,owner_uid,discoverable) VALUES(?,'acme','Acme',0,0,0,0)",
            vec![text(org_id)],
        );
        db.run(
            "INSERT INTO org_members(org_id,uid,role,joined_at) VALUES(?,0,'owner',0)",
            vec![text(org_id)],
        );
        db.run(
            "INSERT INTO namespaces(id,org_id,slug,display_name,created_at) VALUES(?,?,'default','default',0)",
            vec![text(ns_id), text(org_id)],
        );
        db.run(
            "INSERT INTO sysroots(id,org_id,namespace_id,slug,display_name,backing,do_name,created_by,created_at) VALUES(?,?,?,'shared','Shared','cloudfs',?,0,0)",
            vec![text(sr_id), text(org_id), text(ns_id), text(&cloudfs_do_name(sr_id))],
        );
        let mut scope = RemoteScope::full();
        scope.org_id = Some(org_id.into());
        iam::stamp_epoch(&db, &mut scope).unwrap();
        scope.sysroot_ro = true;
        test_sql::browser(&mut db, 0, &scope);
        // Retired DEFAULT_SYSROOT_ID is unconditionally denied.
        assert_eq!(
            authorize_sysroot(
                &db,
                DEFAULT_SYSROOT_ID,
                Some("secret"),
                Some("inst"),
                None,
                None,
            )
            .unwrap_err(),
            Errno::EACCES
        );
        let auth = |db: &Db| {
            authorize_sysroot(db, sr_id, Some("secret"), Some("inst"), None, None)
        };
        // Remove the POSIX root permission while retaining mount rights.
        let deny = json!([{"denied_principals":["allUsers"],"exception_principals":[],"denied_permissions":["sysroot.roots.posix_root"]}]);
        db.run(
            "INSERT INTO iam_deny_policies VALUES('squash',?,?, 'squash',?,0,0)",
            vec![text(org_id), text(sr_id), text(&deny.to_string())],
        );
        let access = auth(&db).unwrap();
        assert!(access.read_only && access.root_squashed && access.uid != 0);
        let mut omitted = json!(access);
        omitted.as_object_mut().unwrap().remove("read_only");
        assert!(
            serde_json::from_value::<AuthorizedSysroot>(omitted)
                .unwrap()
                .read_only
        );
        assert!(
            authorize_sysroot(
                &db,
                sr_id,
                Some(""),
                Some("inst"),
                Some("sid"),
                None
            )
            .is_err()
        );
        scope.sysroot_id = Some("sr:acme:default:other".into());
        test_sql::browser(&mut db, 0, &scope);
        assert!(auth(&db).is_err());
        scope.sysroot_id = Some(sr_id.into());
        test_sql::browser(&mut db, 0, &scope);
        assert!(auth(&db).is_ok());
        iam::bump_policy_epoch(&mut db, org_id);
        assert!(auth(&db).is_err());
    }

    #[test]
    fn stored_volume_mapping_and_iam_match_the_complete_resource() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        seed_legacy_org_fixture(&mut db, &[0], &[]);
        let id = "sr:default:default:app";
        let volume = "sr_default_default_app";
        db.run("INSERT INTO sysroots(id,org_id,namespace_id,slug,display_name,backing,tenant,volume_id,created_by,created_at) VALUES(?,?,?,'app','app','cowfs','org-default',?,0,0)", vec![text(id),text(DEFAULT_ORG_ID),text(DEFAULT_NS_ID),text(volume)]);
        let mut scope = RemoteScope::full();
        scope.org_id = Some(DEFAULT_ORG_ID.into());
        scope.namespace_id = Some(DEFAULT_NS_ID.into());
        scope.sysroot_id = Some(id.into());
        iam::stamp_epoch(&db, &mut scope).unwrap();
        let grant = |s: &mut RemoteScope, v| {
            authorize_tenant(
                &db,
                0,
                false,
                None,
                s,
                None,
                None,
                false,
                TenantService::Volume { volume_id: Some(v) },
            )
        };
        assert!(grant(&mut scope, "unknown").is_none());
        assert!(grant(&mut scope, volume).is_some());
        assert_eq!(scope.volume_ids, [volume]);
        // Personal tenant volume-pinned credentials and org-level non-sysroot volumes work while unmapped `sr_*` fail closed.
        let mut personal = RemoteScope {
            volumes: true,
            volume_ids: vec!["pvc-personal".into()],
            ..Default::default()
        };
        assert!(
            authorize_tenant(
                &db,
                7,
                false,
                None,
                &mut personal,
                None,
                None,
                false,
                TenantService::Volume {
                    volume_id: Some("pvc-personal"),
                },
            )
            .is_some()
        );
        assert_eq!(personal.volume_ids, ["pvc-personal"]);
        assert!(
            authorize_tenant(
                &db,
                7,
                false,
                None,
                &mut personal,
                None,
                None,
                false,
                TenantService::Volume {
                    volume_id: Some("pvc-other"),
                },
            )
            .is_none()
        );
        let mut org_vol = RemoteScope {
            volumes: true,
            org_id: Some(DEFAULT_ORG_ID.into()),
            ..Default::default()
        };
        iam::stamp_epoch(&db, &mut org_vol).unwrap();
        assert!(grant(&mut org_vol.clone(), "sr_default_default_ghost").is_none());
        assert!(grant(&mut org_vol, "pvc-org").is_some());
        assert_eq!(org_vol.volume_ids, ["pvc-org"]);
        let caller = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(scope.clone()),
            cred: None,
        };
        assert!(
            iam::require_iam(
                &db,
                DEFAULT_ORG_ID,
                "default",
                id,
                &caller,
                "sysroot.roots.mount_rw",
                false
            )
            .is_ok()
        );
        assert!(
            iam::require_iam(
                &db,
                DEFAULT_ORG_ID,
                "default",
                DEFAULT_SYSROOT_ID,
                &caller,
                "sysroot.roots.mount_rw",
                false
            )
            .is_err()
        );
        db.run(
            "UPDATE sysroots SET state='creating' WHERE id=?",
            vec![text(id)],
        );
        assert!(get_sysroot_by_volume(&db, DEFAULT_ORG_ID, volume).is_err());
        assert!(get_sysroot_by_id(&db, id).is_none());
        db.run(
            "UPDATE sysroots SET fork_op='op',source_revision='null' WHERE id=?",
            vec![text(id)],
        );
        assert!(finish_fork(&mut db, id, "other", "null").is_none());
        assert!(finish_fork(&mut db, id, "op", "different").is_none());
        assert!(get_sysroot_by_id(&db, id).is_none());
        assert!(finish_fork(&mut db, id, "op", "null").is_some());
        let mut corrupt = Db::testing(&[&[
            "CREATE TABLE sysroots(id TEXT,tenant TEXT,volume_id TEXT,state TEXT)",
        ]]);
        corrupt.run("INSERT INTO sysroots VALUES('a','org-default','v','ready'),('b','org-default','v','ready')",vec![]);
        assert_eq!(
            get_sysroot_by_volume(&corrupt, DEFAULT_ORG_ID, "v").unwrap_err(),
            Errno::EIO
        );
    }

    #[test]
    fn service_account_iam_masks_each_cluster_and_registry_action() {
        let mut db = Db::test_authority();
        seed_legacy_org_fixture(&mut db, &[], &[]);
        let sa = "serviceAccount:ci@default.sa.os";
        let role = os_cloud_iam::iam::custom_role_id_for("default", "ci");
        db.run("INSERT INTO iam_custom_roles VALUES(?,?,'ci','ci','','[\"cluster.write\",\"cluster.watch\",\"registry.pull\"]',0,0)",vec![text(&role),text(DEFAULT_ORG_ID)]);
        db.run(
            "INSERT INTO iam_bindings VALUES('ci',?,?,?, ?,NULL,0,0)",
            vec![
                text(DEFAULT_ORG_ID),
                text(DEFAULT_ORG_ID),
                text(&role),
                text(sa),
            ],
        );
        for service in [TenantService::Cluster, TenantService::Registry] {
            let mut scope = RemoteScope::full();
            scope.org_id = Some(DEFAULT_ORG_ID.into());
            iam::stamp_epoch(&db, &mut scope).unwrap();
            assert!(
                authorize_tenant(
                    &db,
                    200001,
                    false,
                    Some(sa),
                    &mut scope,
                    None,
                    None,
                    false,
                    service
                )
                .is_some()
            );
            match service {
                TenantService::Cluster => {
                    assert!(scope.cluster_write && scope.cluster_watch);
                    assert!(!scope.cluster_read && !scope.cluster_compact && !scope.cluster_lease);
                }
                _ => assert!(scope.registry_pull && !scope.registry_push),
            }
        }
    }

    #[test]
    fn network_tickets_require_the_service_accounts_live_org_and_epoch() {
        let mut db = Db::test_authority();
        seed_legacy_org_fixture(&mut db, &[], &[]);
        let sa = "serviceAccount:ci@default.sa.os";
        db.run(
            "INSERT INTO iam_bindings VALUES('relay',?,?, 'roles/namespace.admin',?,NULL,0,0)",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_ORG_ID), text(sa)],
        );
        let mut scope = RemoteScope::full();
        scope.org_id = Some(DEFAULT_ORG_ID.into());
        iam::stamp_epoch(&db, &mut scope).unwrap();
        let check = |db: &Db, scope: &mut RemoteScope, tenant| {
            authorize_tenant(
                db,
                200001,
                false,
                Some(sa),
                scope,
                None,
                tenant,
                false,
                TenantService::Network,
            )
        };
        assert!(check(&db, &mut scope, Some("org-default")).is_some());
        assert!(check(&db, &mut scope, Some("org-other")).is_none());
        iam::bump_policy_epoch(&mut db, DEFAULT_ORG_ID);
        assert!(check(&db, &mut scope, None).is_none());
    }

    #[test]
    fn removed_membership_stays_removed_on_updates_and_explicit_epochs_are_untrusted() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 7, "alice");
        // Phase 2 (#133): zero `org:default` membership; personal workspace `org:personal-7` is provisioned.
        assert!(member_role(&db, DEFAULT_ORG_ID, 7).is_none());
        let personal_id = personal_org_id(7);
        assert_eq!(member_role(&db, &personal_id, 7), Some(OrgRole::Owner));
        seed_legacy_org_fixture(&mut db, &[], &[7]);
        assert!(member_role(&db, DEFAULT_ORG_ID, 7).is_some());
        db.run(
            "DELETE FROM org_members WHERE org_id=? AND uid=7",
            vec![text(DEFAULT_ORG_ID)],
        );
        test_sql::user(&mut db, 7, "alice");
        assert!(member_role(&db, DEFAULT_ORG_ID, 7).is_none());
        let mut scope = RemoteScope {
            org_id: Some(DEFAULT_ORG_ID.into()),
            policy_epoch: Some(u64::MAX),
            ..Default::default()
        };
        assert!(!iam::check_scope_policy_epoch(&db, &scope));
        iam::stamp_epoch(&db, &mut scope).unwrap();
        assert_eq!(scope.policy_epoch, Some(1));
        test_sql::browser(&mut db, 7, &scope);
        let hash = auth::token_hash("secret");
        assert!(db.credential_of(&hash, "session.sid").is_some());
        iam::bump_policy_epoch(&mut db, DEFAULT_ORG_ID);
        assert!(db.credential_of(&hash, "session.sid").is_none());
        scope.org_id = Some("org:missing".into());
        scope.policy_epoch = Some(1);
        assert!(!iam::check_scope_policy_epoch(&db, &scope));
        assert!(iam::stamp_epoch(&db, &mut scope).is_err());
        scope.org_id = None;
        iam::stamp_epoch(&db, &mut scope).unwrap();
        assert_eq!(scope.policy_epoch, None);
    }

    #[test]
    fn cloud_pats_route_requires_interactive_session_and_rejects_scoped_process_credentials() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 7, "alice");
        // Live browser session `sid` + scoped read-only process credential `secret`.
        let ro_scope = RemoteScope {
            registry_pull: true,
            registry_push: false,
            registry_repos: vec!["org/readonly".into()],
            ..Default::default()
        };
        test_sql::browser(&mut db, 7, &ro_scope);
        assert!(creds::resolve_service_cred(&db, "secret", true, "session.sid").is_some());

        // Interactive browser session (no process token, no Authorization header) succeeds.
        let created = cloud_pats_create_db(
            &mut db,
            None,
            None,
            Some("sid"),
            os_cloud_iam::identity::CreatePatReq {
                label: "interactive-pat".into(),
                ttl_secs: Some(600),
                scope: None,
            },
        );
        assert_eq!(created.status, 201);
        let pat_id = created.body["pat"]["id"].as_str().unwrap().to_owned();
        assert_eq!(cloud_pats_list_db(&db, None, None, Some("sid")).status, 200);

        // Scoped process credential (both with and without browser cookie) MUST be rejected with 403
        // on create, list, AND revoke!
        for cookie in [None, Some("sid")] {
            for proc_tok in [Some("secret"), Some("")] {
                let c = cloud_pats_create_db(
                    &mut db,
                    proc_tok,
                    None,
                    cookie,
                    os_cloud_iam::identity::CreatePatReq {
                        label: "escalated".into(),
                        ttl_secs: None,
                        scope: None,
                    },
                );
                assert_eq!(c.status, 403);
                assert_eq!(cloud_pats_list_db(&db, proc_tok, None, cookie).status, 403);
                assert_eq!(
                    cloud_pats_revoke_db(&mut db, proc_tok, None, cookie, &pat_id).status,
                    403
                );
            }
            // Authorization bearer header MUST also be rejected with 403!
            assert_eq!(
                cloud_pats_create_db(
                    &mut db,
                    None,
                    Some("Bearer os_pat_xyz"),
                    cookie,
                    os_cloud_iam::identity::CreatePatReq {
                        label: "bearer".into(),
                        ttl_secs: None,
                        scope: None,
                    },
                )
                .status,
                403
            );
            assert_eq!(
                cloud_pats_list_db(&db, None, Some("Bearer os_pat_xyz"), cookie).status,
                403
            );
            assert_eq!(
                cloud_pats_revoke_db(&mut db, None, Some("Bearer os_pat_xyz"), cookie, &pat_id)
                    .status,
                403
            );
        }

        // Unauthenticated / expired / locked user gets 401.
        assert_eq!(cloud_pats_list_db(&db, None, None, None).status, 401);
        assert_eq!(
            cloud_pats_revoke_db(&mut db, None, None, Some("sid"), &pat_id).status,
            200
        );
    }

    #[test]
    fn volume_member_keys_directory_filters_keyless_locked_revoked_and_preserves_granters() {
        let mut db = Db::test_authority();
        let now = auth::now();
        seed_legacy_org_fixture(&mut db, &[], &[]);

        // Create active enrolled user Alice (owner), active enrolled Bob (member), keyless Carol, locked Dave.
        crate::test_sql::user(&mut db, 1001, "alice");
        crate::test_sql::user(&mut db, 1002, "bob");
        crate::test_sql::user(&mut db, 1003, "carol");
        crate::test_sql::user(&mut db, 1004, "dave");
        let mut dave = db.user("dave").unwrap();
        dave.locked = true;
        db.set_user("dave", &dave);

        let kp_alice = pqc_auth::generate_sa_keypair().unwrap();
        let kp_bob = pqc_auth::generate_sa_keypair().unwrap();
        let kp_dave = pqc_auth::generate_sa_keypair().unwrap();
        let kp_old_alice = pqc_auth::generate_sa_keypair().unwrap();
        let set_pqc = |db: &mut Db, uid: u32, user_id: &str, kp: &pqc_auth::SaGeneratedKeypair| {
            db.set_user_pqc_keys(&crate::db::UserPqcKeys {
                uid,
                user_id: user_id.into(),
                key_version: 2,
                kdf_json: None,
                recovery_salt_b64: None,
                auth_pk_b64: None,
                recovery_pk_b64: None,
                ml_kem_1024_pk_b64: Some(kp.kem_public_key_b64.clone()),
                ml_dsa_87_pk_b64: Some(kp.public_jwk.pub_b64.clone()),
                pw_wrapped_at_rest: None,
                recovery_wrapped_at_rest: None,
                keyless: false,
                updated_at: now,
            });
        };
        set_pqc(&mut db, 1001, "u-alice", &kp_alice);
        set_pqc(&mut db, 1002, "u-bob", &kp_bob);
        db.init_keyless_pqc_user(1003, "u-carol", now);
        set_pqc(&mut db, 1004, "u-dave", &kp_dave);

        for (uid, role) in [(1001, "owner"), (1002, "member"), (1003, "member"), (1004, "member")] {
            db.run(
                "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?)",
                vec![text(DEFAULT_ORG_ID), int(uid), text(role), int(now)],
            );
        }

        // Add an authorized SA with one active key + one revoked key + one expired key.
        let kp_sa_ok = pqc_auth::generate_sa_keypair().unwrap();
        let kp_sa_rev = pqc_auth::generate_sa_keypair().unwrap();
        let kp_sa_exp = pqc_auth::generate_sa_keypair().unwrap();
        db.run(
            "INSERT INTO service_accounts(id, org_id, slug, display_name, posix_uid, disabled, created_by, created_at) \
             VALUES('sa-1', ?, 'ci', 'CI', 200001, 0, 1001, ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-sa', ?, ?, 'serviceAccount:default:ci', 'roles/sysroot.writer', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_ORG_ID), int(now)],
        );
        // Non-canonical `sa:<org>:<slug>` spelling MUST be ignored by directory & principal lookup!
        let kp_sa_legacy = pqc_auth::generate_sa_keypair().unwrap();
        db.run(
            "INSERT INTO service_accounts(id, org_id, slug, display_name, posix_uid, disabled, created_by, created_at) \
             VALUES('sa-legacy', ?, 'legacy', 'Legacy', 200003, 0, 1001, ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-sa-legacy', ?, ?, 'sa:default:legacy', 'roles/sysroot.writer', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, created_by, created_at, expires_at, revoked) \
             VALUES(?, 'sa-legacy', ?, 'ML-DSA-87', ?, ?, 1001, ?, NULL, 0)",
            vec![
                text(&kp_sa_legacy.kid),
                text(DEFAULT_ORG_ID),
                text(&serde_json::to_string(&kp_sa_legacy.public_jwk).unwrap()),
                text(&kp_sa_legacy.kem_public_key_b64),
                int(now),
            ],
        );
        // Human user granted access SOLELY via explicit IAM binding (explicitly NOT in org_members!) MUST appear in members!
        crate::test_sql::user(&mut db, 1005, "erin");
        db.run(
            "DELETE FROM org_members WHERE org_id = ? AND uid = 1005",
            vec![text(DEFAULT_ORG_ID)],
        );
        assert!(member_role(&db, DEFAULT_ORG_ID, 1005).is_none());
        let kp_erin = pqc_auth::generate_sa_keypair().unwrap();
        set_pqc(&mut db, 1005, "u-erin", &kp_erin);
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-erin', ?, ?, 'user:erin', 'roles/sysroot.reader', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_ORG_ID), int(now)],
        );
        // Unauthorized SA (no IAM binding) MUST be excluded from members.
        let kp_sa_unauth = pqc_auth::generate_sa_keypair().unwrap();
        db.run(
            "INSERT INTO service_accounts(id, org_id, slug, display_name, posix_uid, disabled, created_by, created_at) \
             VALUES('sa-2', ?, 'noaccess', 'No Access', 200002, 0, 1001, ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, created_by, created_at, expires_at, revoked) \
             VALUES(?, 'sa-2', ?, 'ML-DSA-87', ?, ?, 1001, ?, NULL, 0)",
            vec![
                text(&kp_sa_unauth.kid),
                text(DEFAULT_ORG_ID),
                text(&serde_json::to_string(&kp_sa_unauth.public_jwk).unwrap()),
                text(&kp_sa_unauth.kem_public_key_b64),
                int(now),
            ],
        );
        db.run(
            "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, created_by, created_at, expires_at, revoked) \
             VALUES(?, 'sa-1', ?, 'ML-DSA-87', ?, ?, 1001, ?, ?, 0)",
            vec![
                text(&kp_sa_ok.kid),
                text(DEFAULT_ORG_ID),
                text(&serde_json::to_string(&kp_sa_ok.public_jwk).unwrap()),
                text(&kp_sa_ok.kem_public_key_b64),
                int(now),
                int(now + 3600),
            ],
        );
        db.run(
            "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, created_by, created_at, expires_at, revoked) \
             VALUES(?, 'sa-1', ?, 'ML-DSA-87', ?, ?, 1001, ?, NULL, 1)",
            vec![
                text(&kp_sa_rev.kid),
                text(DEFAULT_ORG_ID),
                text(&serde_json::to_string(&kp_sa_rev.public_jwk).unwrap()),
                text(&kp_sa_rev.kem_public_key_b64),
                int(now),
            ],
        );
        db.run(
            "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, created_by, created_at, expires_at, revoked) \
             VALUES(?, 'sa-1', ?, 'ML-DSA-87', ?, ?, 1001, ?, ?, 0)",
            vec![
                text(&kp_sa_exp.kid),
                text(DEFAULT_ORG_ID),
                text(&serde_json::to_string(&kp_sa_exp.public_jwk).unwrap()),
                text(&kp_sa_exp.kem_public_key_b64),
                int(now),
                int(1),
            ],
        );

        // Record Alice's rotated previous signing key in volume_granter_key_history.
        let (_, old_alice_dsa_kid) =
            parse_pqc_key_pair(&kp_old_alice.kem_public_key_b64, &kp_old_alice.public_jwk.pub_b64)
                .unwrap();
        record_granter_key_history(
            &mut db,
            "org-default",
            Some(1001),
            "u-alice",
            "user",
            &kp_old_alice.public_jwk.pub_b64,
            &old_alice_dsa_kid,
        );

        let dir = list_volume_member_keys(&db, "org-default", "shared-vol").unwrap();
        let member_ids: Vec<&str> = dir.members.iter().map(|m| m.user_id.as_str()).collect();
        assert_eq!(
            member_ids,
            vec!["u-alice", "u-bob", "u-erin", "serviceAccount:default:ci"]
        );
        assert_eq!(dir.members[3].principal_kind, "service_account");
        assert_eq!(dir.members[3].sa_kid.as_deref(), Some(kp_sa_ok.kid.as_str()));
        assert!(dir.members.iter().all(|m| w::is_valid_key_id_hex(&m.kem_kid_hex)));
        assert!(dir.members.iter().all(|m| w::is_valid_key_id_hex(&m.dsa_kid_hex)));

        // Granters include active keys PLUS Alice's rotated key, the revoked SA signing key,
        // AND the naturally expired SA signing key (`active = false`, Medium 5)!
        let (_, rev_sa_dsa_kid) =
            parse_pqc_key_pair(&kp_sa_rev.kem_public_key_b64, &kp_sa_rev.public_jwk.pub_b64)
                .unwrap();
        let (_, exp_sa_dsa_kid) =
            parse_pqc_key_pair(&kp_sa_exp.kem_public_key_b64, &kp_sa_exp.public_jwk.pub_b64)
                .unwrap();
        assert!(dir.granters.iter().any(|g| g.dsa_kid_hex == old_alice_dsa_kid && !g.active));
        assert!(dir.granters.iter().any(|g| g.dsa_kid_hex == rev_sa_dsa_kid && !g.active));
        assert!(dir.granters.iter().any(|g| {
            g.dsa_kid_hex == exp_sa_dsa_kid
                && !g.active
                && g.user_id == "serviceAccount:default:ci"
        }));
        // Expired SA key MUST NOT appear in active encryption target `members`.
        let (exp_sa_kem_kid, _) =
            parse_pqc_key_pair(&kp_sa_exp.kem_public_key_b64, &kp_sa_exp.public_jwk.pub_b64)
                .unwrap();
        assert!(!dir.members.iter().any(|m| m.kem_kid_hex == exp_sa_kem_kid));

        // Non-canonical `sa:` principal is strictly ignored.
        assert!(principal_pqc_keys(&db, DEFAULT_ORG_ID, DEFAULT_ORG_SLUG, "sa:default:ci").is_none());

        // Filtering against StorageVolume DO `volume_revoked_kids` strips Bob from `members`
        // and demotes Bob's signing key to `active: false` in `granters`.
        let bob_kem = dir.members[1].kem_kid_hex.clone();
        let bob_dsa = dir.members[1].dsa_kid_hex.clone();
        let filtered = crate::pack_gateway::filter_revoked_member_keys(dir, &[bob_kem]);
        let filtered_ids: Vec<&str> = filtered.members.iter().map(|m| m.user_id.as_str()).collect();
        assert_eq!(
            filtered_ids,
            vec!["u-alice", "u-erin", "serviceAccount:default:ci"]
        );
        assert!(filtered.granters.iter().any(|g| g.dsa_kid_hex == bob_dsa && !g.active));

        // Personal tenant `u1001` returns only Alice; keyless `u1003` returns empty members.
        let personal = list_volume_member_keys(&db, "u1001", "home").unwrap();
        assert_eq!(personal.members.len(), 1);
        assert_eq!(personal.members[0].user_id, "u-alice");
        assert!(list_volume_member_keys(&db, "u1003", "home").unwrap().members.is_empty());

        // Account-specific canonical SA deny overrides broader `allUsers` grant (H2).
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-all', ?, ?, 'allUsers', 'roles/sysroot.reader', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_ORG_ID), int(now)],
        );
        let deny_rules = serde_json::json!([{
            "denied_principals": ["serviceAccount:default:ci"],
            "exception_principals": [],
            "denied_permissions": ["volume.read", "volume.write"],
            "condition": null
        }])
        .to_string();
        let snap_deny = snapshot_org_volume_access(
            &db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            Some(DEFAULT_ORG_ID),
            &["serviceAccount:default:ci".into()],
        );
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('deny-ci', ?, ?, 'Deny CI', ?, 1001, ?)",
            vec![
                text(DEFAULT_ORG_ID),
                text(DEFAULT_ORG_ID),
                text(&deny_rules),
                int(now),
            ],
        );
        let lost_deny = diff_and_enqueue_volume_revocations(&mut db, snap_deny);
        let (_, _, sa_keys) = principal_pqc_keys(
            &db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            "serviceAccount:default:ci",
        )
        .unwrap();
        assert_eq!(lost_deny.len(), 1);
        assert_eq!(lost_deny[0].volume_id, None);
        assert_eq!(lost_deny[0].revoked_recipient_kids, vec![sa_keys[0].kem_kid_hex.clone()]);
        let after_deny = list_volume_member_keys(&db, "org-default", "shared-vol").unwrap();
        assert!(!after_deny.members.iter().any(|m| m.user_id == "serviceAccount:default:ci"));
        // Outbox row was persisted atomically and deletes only on explicit acknowledgement.
        let pending = list_pending_volume_revocations(&db, "org-default", Some("shared-vol"));
        assert_eq!(pending.len(), 1);
        delete_pending_volume_revocation(&mut db, &pending[0].id);
        assert!(list_pending_volume_revocations(&db, "org-default", None).is_empty());

        // Remove deny & allUsers, then test binding deletion for canonical SA.
        db.run("DELETE FROM iam_deny_policies WHERE id = 'deny-ci'", vec![]);
        db.run("DELETE FROM iam_bindings WHERE id = 'b-all'", vec![]);
        let snap_del = snapshot_org_volume_access(
            &db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            Some(DEFAULT_ORG_ID),
            &["serviceAccount:default:ci".into()],
        );
        db.run("DELETE FROM iam_bindings WHERE id = 'b-sa'", vec![]);
        let lost = diff_and_enqueue_volume_revocations(&mut db, snap_del);
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].volume_id, None);
        assert_eq!(lost[0].revoked_recipient_kids, vec![sa_keys[0].kem_kid_hex.clone()]);
        let after = list_volume_member_keys(&db, "org-default", "shared-vol").unwrap();
        assert!(!after.members.iter().any(|m| m.user_id == "serviceAccount:default:ci"));
        assert!(after.granters.iter().any(|g| g.dsa_kid_hex == sa_keys[0].dsa_kid_hex && !g.active));
    }

    #[test]
    fn h3_and_h4_per_volume_revocation_handles_groups_wildcards_custom_roles_and_retained_grants() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 1001, "owner");
        crate::test_sql::user(&mut db, 1002, "alice");
        crate::test_sql::user(&mut db, 1003, "bob");
        crate::test_sql::user(&mut db, 1004, "carol");
        seed_legacy_org_fixture(&mut db, &[1001], &[1003]);

        let kp_owner = pqc_auth::generate_sa_keypair().unwrap();
        let kp_alice = pqc_auth::generate_sa_keypair().unwrap();
        let kp_bob = pqc_auth::generate_sa_keypair().unwrap();
        let kp_carol = pqc_auth::generate_sa_keypair().unwrap();
        let set_pqc = |db: &mut Db, uid: u32, user_id: &str, kp: &pqc_auth::SaGeneratedKeypair| {
            db.set_user_pqc_keys(&crate::db::UserPqcKeys {
                uid,
                user_id: user_id.into(),
                key_version: 1,
                kdf_json: None,
                recovery_salt_b64: None,
                auth_pk_b64: None,
                recovery_pk_b64: None,
                ml_kem_1024_pk_b64: Some(kp.kem_public_key_b64.clone()),
                ml_dsa_87_pk_b64: Some(kp.public_jwk.pub_b64.clone()),
                pw_wrapped_at_rest: None,
                recovery_wrapped_at_rest: None,
                keyless: false,
                updated_at: now,
            });
        };
        set_pqc(&mut db, 1001, "u-owner", &kp_owner);
        set_pqc(&mut db, 1002, "u-alice", &kp_alice);
        set_pqc(&mut db, 1003, "u-bob", &kp_bob);
        set_pqc(&mut db, 1004, "u-carol", &kp_carol);
        let alice_kem = user_pqc_key_any_lock(&db, 1002).unwrap().kem_kid_hex;
        let bob_kem = user_pqc_key_any_lock(&db, 1003).unwrap().kem_kid_hex;
        let carol_kem = user_pqc_key_any_lock(&db, 1004).unwrap().kem_kid_hex;

        // Register two cowfs catalog sysroots: sr-keep and sr-drop.
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, created_by, created_at, state) \
             VALUES('sr:default:default:keep', ?, ?, 'keep', 'Keep', 'cowfs', 'org-default', 'sr_default_default_keep', 1001, ?, 'ready')",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_NS_ID), int(now)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, created_by, created_at, state) \
             VALUES('sr:default:default:drop', ?, ?, 'drop', 'Drop', 'cowfs', 'org-default', 'sr_default_default_drop', 1001, ?, 'ready')",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_NS_ID), int(now)],
        );

        // B3 catalog flag: registered cowfs sysroot sets `is_sysroot = true`; arbitrary `public-` volume sets `is_sysroot = false`!
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES(?, 1001, 'owner', ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        let mut s_sr = RemoteScope::full();
        let tg_sr = authorize_tenant(
            &db,
            1001,
            false,
            None,
            &mut s_sr,
            None,
            Some("org-default"),
            true,
            TenantService::Volume {
                volume_id: Some("sr_default_default_keep"),
            },
        )
        .unwrap();
        assert!(tg_sr.is_sysroot);
        assert!(
            !tg_sr.allow_public_unencrypted,
            "private/org cowfs sysroots MUST NOT receive allow_public_unencrypted"
        );
        let mut s_pub = RemoteScope::full();
        let tg_pub = authorize_tenant(
            &db,
            1001,
            false,
            None,
            &mut s_pub,
            None,
            Some("org-default"),
            true,
            TenantService::Volume {
                volume_id: Some("public-not-a-sysroot"),
            },
        )
        .unwrap();
        assert!(!tg_pub.is_sysroot);

        // 1. Org-member removal with a retained direct sysroot grant on `sr:default:default:keep`:
        //    Bob loses generic org volumes & `sr-drop`, while `sr-keep` MUST be in `exclude_volume_ids`!
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES(?, 1003, 'member', ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-bob-keep', ?, 'sr:default:default:keep', 'user:bob', 'roles/sysroot.reader', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        let snap_bob = snapshot_org_user_volume_access(&db, DEFAULT_ORG_ID, DEFAULT_ORG_SLUG, 1003);
        db.run(
            "DELETE FROM org_members WHERE org_id = ? AND uid = 1003",
            vec![text(DEFAULT_ORG_ID)],
        );
        let lost_bob = diff_and_enqueue_volume_revocations(&mut db, snap_bob);
        assert_eq!(
            lost_bob,
            vec![LostVolumeRevocation {
                volume_id: None,
                exclude_volume_ids: vec!["sr_default_default_keep".into()],
                revoked_recipient_kids: vec![bob_kem.clone()],
            }]
        );
        // Verify durable outbox captured the exact exclude list.
        let outbox = list_pending_volume_revocations(&db, "org-default", None);
        assert_eq!(outbox.len(), 1);
        let parsed_cmd: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&outbox[0].payload_json).unwrap();
        assert_eq!(
            parsed_cmd.exclude_volume_ids,
            vec![VolumeId("sr_default_default_keep".into())]
        );
        delete_pending_volume_revocation(&mut db, &outbox[0].id);

        // 2. Group binding deletion expands `group:default:eng` to its members (Alice).
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) VALUES('grp:default:eng', ?, 'eng', 'Eng', ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO org_group_members(group_id, uid, source_kind, provider_id) VALUES('grp:default:eng', 1002, 'manual', '')",
            vec![],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-grp', ?, 'sr:default:default:drop', 'group:default:eng', 'roles/sysroot.reader', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        let snap_grp = snapshot_org_volume_access(
            &db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            Some("sr:default:default:drop"),
            &["group:default:eng".into()],
        );
        db.run("DELETE FROM iam_bindings WHERE id = 'b-grp'", vec![]);
        let lost_grp = diff_and_enqueue_volume_revocations(&mut db, snap_grp);
        assert_eq!(
            lost_grp,
            vec![LostVolumeRevocation {
                volume_id: Some("sr_default_default_drop".into()),
                exclude_volume_ids: vec![],
                revoked_recipient_kids: vec![alice_kem.clone()],
            }]
        );
        // Outbox volume filter returns this row for `sr_default_default_drop`, NOT `sr_default_default_keep`.
        assert_eq!(
            list_pending_volume_revocations(&db, "org-default", Some("sr_default_default_drop")).len(),
            1
        );
        assert!(
            list_pending_volume_revocations(&db, "org-default", Some("sr_default_default_keep")).is_empty()
        );
        for row in list_pending_volume_revocations(&db, "org-default", None) {
            delete_pending_volume_revocation(&mut db, &row.id);
        }

        // 3. Custom role deletion revokes bound `allUsers` / group / user principals where access drops!
        let custom_role_id = os_cloud_iam::iam::custom_role_id_for(DEFAULT_ORG_SLUG, "reader");
        db.run(
            "INSERT INTO iam_custom_roles(id, org_id, slug, title, description, permissions_json, created_by, created_at) \
             VALUES(?, ?, 'reader', 'Reader', '', '[\"sysroot.roots.mount_ro\"]', 1001, ?)",
            vec![text(&custom_role_id), text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-custom', ?, 'sr:default:default:drop', 'user:carol', ?, 1001, ?)",
            vec![text(DEFAULT_ORG_ID), text(&custom_role_id), int(now)],
        );
        let snap_role = snapshot_org_volume_access(
            &db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            None,
            &["user:carol".into()],
        );
        db.run(
            "DELETE FROM iam_bindings WHERE org_id = ? AND role = ?",
            vec![text(DEFAULT_ORG_ID), text(&custom_role_id)],
        );
        db.run(
            "DELETE FROM iam_custom_roles WHERE id = ?",
            vec![text(&custom_role_id)],
        );
        let lost_role = diff_and_enqueue_volume_revocations(&mut db, snap_role);
        assert_eq!(
            lost_role,
            vec![LostVolumeRevocation {
                volume_id: Some("sr_default_default_drop".into()),
                exclude_volume_ids: vec![],
                revoked_recipient_kids: vec![carol_kem.clone()],
            }]
        );
        for row in list_pending_volume_revocations(&db, "org-default", None) {
            delete_pending_volume_revocation(&mut db, &row.id);
        }

        // 4. Wildcard `allUsers` binding deletion revokes every user who lost access (Alice, Bob, Carol),
        //    leaving Owner (org owner) untouched and Bob untouched on `sr_default_default_keep`!
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('b-wild', ?, 'sr:default:default:drop', 'allUsers', 'roles/sysroot.reader', 1001, ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        let snap_wild = snapshot_org_volume_access(
            &db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            Some("sr:default:default:drop"),
            &["allUsers".into()],
        );
        db.run("DELETE FROM iam_bindings WHERE id = 'b-wild'", vec![]);
        let lost_wild = diff_and_enqueue_volume_revocations(&mut db, snap_wild);
        assert_eq!(lost_wild.len(), 1);
        assert_eq!(lost_wild[0].volume_id.as_deref(), Some("sr_default_default_drop"));
        let mut expected_kids = vec![alice_kem, bob_kem, carol_kem];
        expected_kids.sort();
        assert_eq!(lost_wild[0].revoked_recipient_kids, expected_kids);
    }

    #[test]
    fn h3_add_group_member_triggers_revocation_on_group_deny_policy() {
        let mut db = Db::test_authority();
        let now = auth::now();
        seed_legacy_org_fixture(&mut db, &[], &[]);
        crate::test_sql::user(&mut db, 2001, "owner_g");
        crate::test_sql::user(&mut db, 2002, "alice_g");
        let kp_alice = pqc_auth::generate_sa_keypair().unwrap();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid: 2002,
            user_id: "u-alice-g".into(),
            key_version: 1,
            kdf_json: None,
            recovery_salt_b64: None,
            auth_pk_b64: None,
            recovery_pk_b64: None,
            ml_kem_1024_pk_b64: Some(kp_alice.kem_public_key_b64.clone()),
            ml_dsa_87_pk_b64: Some(kp_alice.public_jwk.pub_b64.clone()),
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: false,
            updated_at: now,
        });
        let alice_kem = user_pqc_key_any_lock(&db, 2002).unwrap().kem_kid_hex;
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES(?, 2001, 'owner', ?), (?, 2002, 'editor', ?)",
            vec![text(DEFAULT_ORG_ID), int(now), text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) VALUES('grp:default:restricted', ?, 'restricted', 'Restricted', ?)",
            vec![text(DEFAULT_ORG_ID), int(now)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, created_by, created_at, state) \
             VALUES('sr:default:default:secret', ?, ?, 'secret', 'Secret', 'cowfs', 'org-default', 'sr_default_default_secret', 2001, ?, 'ready')",
            vec![text(DEFAULT_ORG_ID), text(DEFAULT_NS_ID), int(now)],
        );
        let rules_json = serde_json::json!([{
            "denied_principals": ["group:default:restricted"],
            "exception_principals": [],
            "denied_permissions": ["volume.read", "volume.write"],
            "condition": null
        }])
        .to_string();
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('dp-restricted', ?, 'sr:default:default:secret', 'Deny restricted', ?, 2001, ?)",
            vec![text(DEFAULT_ORG_ID), text(&rules_json), int(now)],
        );
        assert!(list_pending_volume_revocations(&db, "org-default", None).is_empty());

        // Adding Alice to `restricted` activates the group deny policy -> MUST enqueue revocation!
        let (_epoch, drain) = add_org_group_member_db(
            &mut db,
            DEFAULT_ORG_ID,
            DEFAULT_ORG_SLUG,
            "grp:default:restricted",
            2002,
        );
        assert_eq!(drain.as_deref(), Some("org-default"));
        let rows = list_pending_volume_revocations(&db, "org-default", None);
        assert_eq!(rows.len(), 1);
        let cmd: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&rows[0].payload_json).unwrap();
        assert_eq!(cmd.volume_id.as_ref().map(|v| v.0.as_str()), Some("sr_default_default_secret"));
        assert_eq!(cmd.revoked_recipient_kids, vec![alice_kem]);
    }

    #[test]
    fn wer4_outbox_1mib_limit_and_staged_digest_chunking() {
        let mut db = Db::test_authority();
        let old_kid = "a".repeat(96);
        let new_kid = "b".repeat(96);

        // 1. 8,000 staged handoff digests (~1.2 MiB) split cleanly into deterministic <= 1 MiB rows
        //    with leading `defer_tenant_sweep = true` chunks before the final sweep row.
        let expected: Vec<auth::StagedHandoffDigest> = (0..8_000usize)
            .map(|i| auth::StagedHandoffDigest {
                tenant: Some("u77".into()),
                volume_id: format!("vol-{i:05}"),
                handoff_sha384_hex: format!("{:096x}", i + 1),
            })
            .collect();
        let staged_cmd = crate::storage_do::RevokeMemberKeysCmd {
            tenant: "u77".into(),
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![old_kid.clone()],
            reason: crate::storage_do::RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(new_kid.clone()),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: vec!["pk-b64".into()],
            expected_staged_handoffs: expected.clone(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: Some(crate::storage_do::RotationWriterPolicy {
                default_policy: crate::storage_do::VolumeWriterPolicy {
                    caller_can_write: true,
                    writer_recipient_kids: vec![new_kid.clone()],
                },
                default_applies_to_sysroots: false,
                per_volume: BTreeMap::new(),
            }),
            defer_tenant_sweep: false,
        };
        let ids = try_enqueue_pending_revoke_cmd(&mut db, &staged_cmd).unwrap();
        assert!(ids.len() >= 2, "8,000 digests must span >= 2 outbox rows");
        let rows = list_pending_volume_revocations(&db, "u77", None);
        assert_eq!(rows.len(), ids.len());
        let mut reassembled = Vec::new();
        for (idx, row) in rows.iter().enumerate() {
            assert!(
                row.payload_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES,
                "row {idx} len {} exceeded 1 MiB",
                row.payload_json.len()
            );
            let parsed: crate::storage_do::RevokeMemberKeysCmd =
                serde_json::from_str(&row.payload_json).unwrap();
            let is_last = idx + 1 == rows.len();
            assert_eq!(parsed.defer_tenant_sweep, !is_last);
            assert_eq!(parsed.writer_policy.is_some(), is_last);
            reassembled.extend(parsed.expected_staged_handoffs);
        }
        assert_eq!(reassembled, expected);

        // 2. Oversized inline `volume_handoffs` (> 1 MiB) is rejected with pre-staging guidance!
        let lin = cowtree::lineage_id_from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
        let big_handoffs: Vec<crate::storage_do::VolumeHandoffCmd> = (0..10usize)
            .map(|i| crate::storage_do::VolumeHandoffCmd {
                volume_id: VolumeId(format!("big-{i}")),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 2,
                    wraps: Vec::new(),
                    sealed_keyring: vec![0x5Au8; 60_000],
                },
                raw_tenant: None,
            })
            .collect();
        let big_cmd = crate::storage_do::RevokeMemberKeysCmd {
            tenant: "u78".into(),
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![old_kid],
            reason: crate::storage_do::RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(new_kid),
            handoffs: big_handoffs,
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        };
        let err = plan_pending_revoke_cmd_rows(&big_cmd).unwrap_err();
        assert!(err.contains("/api/cloud-auth/rotation-handoffs"), "err={err}");
        assert!(try_enqueue_pending_revoke_cmd(&mut db, &big_cmd).is_err());
        assert!(list_pending_volume_revocations(&db, "u78", None).is_empty());
    }

    #[test]
    fn wer4_compute_rotation_writer_policy_excludes_ro_viewers() {
        let mut db = Db::test_authority();
        let now = auth::now();
        let seed_user = |db: &mut Db, uid: u32, name: &str| -> String {
            crate::test_sql::user(db, uid, name);
            let kp = pqc_auth::generate_sa_keypair().unwrap();
            db.set_user_pqc_keys(&crate::db::UserPqcKeys {
                uid,
                user_id: format!("u-{uid:032x}"),
                key_version: 1,
                kdf_json: None,
                recovery_salt_b64: None,
                auth_pk_b64: None,
                recovery_pk_b64: None,
                ml_kem_1024_pk_b64: Some(kp.kem_public_key_b64.clone()),
                ml_dsa_87_pk_b64: Some(kp.public_jwk.pub_b64.clone()),
                pw_wrapped_at_rest: None,
                recovery_wrapped_at_rest: None,
                keyless: false,
                updated_at: now,
            });
            user_pqc_key_any_lock(db, uid).unwrap().kem_kid_hex
        };
        let _alice_old = seed_user(&mut db, 3001, "alice_wp");
        let bob_ro = seed_user(&mut db, 3002, "bob_wp");
        let carol_rw = seed_user(&mut db, 3003, "carol_wp");
        let alice_new = "f".repeat(96);

        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES('org:acme-wp', 'acme-wp', 'Acme WP', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) \
             VALUES('org:acme-wp', 3001, 'editor', ?), ('org:acme-wp', 3002, 'viewer', ?)",
            vec![int(now), int(now)],
        );
        let pol_sole =
            compute_rotation_writer_policy(&db, "org-acme-wp", 3001, "u3001", &alice_new);
        assert!(pol_sole.default_policy.caller_can_write);
        assert_eq!(
            pol_sole.default_policy.writer_recipient_kids,
            vec![alice_new.clone()]
        );
        assert!(!pol_sole.default_policy.writer_recipient_kids.contains(&bob_ro));

        // Read-only viewer Bob rotating has `caller_can_write == false`.
        let pol_viewer =
            compute_rotation_writer_policy(&db, "org-acme-wp", 3002, "u3002", &"e".repeat(96));
        assert!(!pol_viewer.default_policy.caller_can_write);

        // Adding co-writer Carol includes Carol's key ID while still excluding viewer Bob.
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme-wp', 3003, 'editor', ?)",
            vec![int(now)],
        );
        let pol_two =
            compute_rotation_writer_policy(&db, "org-acme-wp", 3001, "u3001", &alice_new);
        assert!(pol_two.default_policy.caller_can_write);
        assert!(pol_two.default_policy.writer_recipient_kids.contains(&carol_rw));
        assert!(pol_two.default_policy.writer_recipient_kids.contains(&alice_new));
        assert!(!pol_two.default_policy.writer_recipient_kids.contains(&bob_ro));

        // Wave E Round-4b (#4): Personal tenant `u<uid>` preserves owner writer policy even for
        // personal `sr_*` volumes so sole-writer fallback still protects the owner's old wrap if a
        // read-only viewer holds a wrap.
        let pol_personal =
            compute_rotation_writer_policy(&db, "u3001", 3001, "u3001", &alice_new);
        assert!(pol_personal.default_applies_to_sysroots);
        assert!(pol_personal.for_volume("vol-home").caller_can_write);
        assert!(pol_personal.for_volume("sr_personal_root").caller_can_write);
        assert_eq!(
            pol_personal.for_volume("sr_personal_root").writer_recipient_kids,
            vec![alice_new.clone()]
        );
        // Org tenants still default uncataloged `sr_*` volumes to non-writer empty policy!
        assert!(!pol_sole.default_applies_to_sysroots);
        assert!(!pol_sole.for_volume("sr_uncataloged_org").caller_can_write);
    }

    #[test]
    fn wer4b_oversized_iam_revocation_never_silently_dropped() {
        let mut db = Db::test_authority();
        let kid = "c".repeat(96);
        let _ = crate::db::take_failed_transaction_for_test();

        // 1. Oversized `sr_*` exclusion list in `diff_and_enqueue_volume_revocations` (> 1 MiB)
        //    automatically compacts via `exclude_sysroot_prefix: true` + explicit per-volume lost
        //    `sr_*` rows, keeping every SQLite row `<= 1 MiB`.
        let many_sr: Vec<String> = (0..30_000usize)
            .map(|i| format!("sr_catalog_retained_sysroot_{i:06}"))
            .collect();
        let lost_sr_id = "sr_catalog_lost_000001".to_owned();
        let mut all_sr = many_sr;
        all_sr.push(lost_sr_id.clone());
        let snap = OrgVolumeAccessSnapshot {
            org_id: "org:big".into(),
            org_slug: "big".into(),
            all_sysroot_volume_ids: all_sr,
            scoped_sysroots: vec![SysrootRecord {
                id: "sr:lost".into(),
                org_id: "org:big".into(),
                org_slug: "big".into(),
                namespace_id: "ns:default".into(),
                namespace_slug: "default".into(),
                slug: "lost".into(),
                display_name: "Lost".into(),
                backing: abi::sysroot::SysrootBacking::Cowfs,
                tenant: Some("org-big".into()),
                volume_id: Some(lost_sr_id.clone()),
                image_ref: None,
                do_name: None,
                labels: BTreeMap::new(),
                created_by: 1,
                created_at: 0,
            }],
            check_generic: true,
            entries: vec![SnapshotEntry {
                cand: CandidatePrincipal {
                    uid: 9001,
                    sa_principal: None,
                    keys: vec![ResolvedPqcKey {
                        uid: 9001,
                        user_id: "u-9001".into(),
                        principal_kind: "user",
                        key_version: 1,
                        ml_kem_1024_pk_b64: "kem".into(),
                        ml_dsa_87_pk_b64: "dsa".into(),
                        kem_kid_hex: kid.clone(),
                        dsa_kid_hex: "d".repeat(96),
                        sa_kid: None,
                    }],
                },
                before_generic: true,
                before_srs: vec![(lost_sr_id.clone(), true)],
            }],
        };
        let lost = try_diff_and_enqueue_volume_revocations(&mut db, snap).unwrap();
        assert_eq!(lost.len(), 1);
        let rows = list_pending_volume_revocations(&db, "org-big", None);
        assert_eq!(rows.len(), 2, "must emit 1 compact generic row + 1 explicit lost sr_* row");
        assert!(rows.iter().all(|r| r.payload_json.len() <= MAX_PENDING_REVOCATION_ROW_BYTES));
        let parsed: Vec<crate::storage_do::RevokeMemberKeysCmd> = rows
            .iter()
            .map(|r| serde_json::from_str(&r.payload_json).unwrap())
            .collect();
        assert!(parsed.iter().any(|c| c.volume_id.is_none() && c.exclude_sysroot_prefix && c.exclude_volume_ids.is_empty()));
        assert!(parsed.iter().any(|c| c.volume_id.as_ref().map(|v| v.0.as_str()) == Some(lost_sr_id.as_str())));
        assert!(crate::db::take_failed_transaction_for_test().is_none());

        // 2. Irreducibly oversized non-`sr_` exclusion list (> 1 MiB) MUST fail AND mark the
        //    active SQLite transaction aborted instead of silently dropping the revocation!
        let huge_non_sr: Vec<String> = (0..30_000usize)
            .map(|i| format!("custom_non_sysroot_retained_volume_{i:06}"))
            .collect();
        let bad_target = LostVolumeRevocation {
            volume_id: None,
            exclude_volume_ids: huge_non_sr,
            revoked_recipient_kids: vec![kid.clone()],
        };
        assert!(try_enqueue_member_removed_revocations(&mut db, "org-huge", std::slice::from_ref(&bad_target)).is_err());
        let ids = enqueue_member_removed_revocations(&mut db, "org-huge", &[bad_target]);
        assert!(ids.is_empty());
        assert!(
            crate::db::take_failed_transaction_for_test().is_some(),
            "enqueue_member_removed_revocations MUST abort transaction on overflow instead of silently dropping"
        );
        assert!(list_pending_volume_revocations(&db, "org-huge", None).is_empty());

        // 3. Near-1-MiB exclusion list + multiple revoked kids adaptively chunks kids per row!
        //    25_000 * 41B ≈ 1,025,000B (< 1 MiB); + 300 * 99B ≈ 1,055,000B (> 1 MiB).
        let near_cap_exclude: Vec<VolumeId> = (0..25_000usize)
            .map(|i| VolumeId(format!("custom_retained_volume_id_entry_{i:06}")))
            .collect();
        let multi_kids: Vec<String> = (0..300usize).map(|i| format!("{i:096x}")).collect();
        let near_cmd = crate::storage_do::RevokeMemberKeysCmd {
            tenant: "org-near".into(),
            volume_id: None,
            exclude_volume_ids: near_cap_exclude,
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: multi_kids.clone(),
            reason: crate::storage_do::RevocationReason::MemberRemoved,
            replacement_recipient_kid: None,
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        };
        let chunked_rows = plan_pending_revoke_cmd_rows(&near_cmd).unwrap();
        assert!(chunked_rows.len() >= 2, "must adaptively split kids when combined payload > 1 MiB");
        assert!(chunked_rows.iter().all(|r| r.len() <= MAX_PENDING_REVOCATION_ROW_BYTES));
        let reassembled_kids: Vec<String> = chunked_rows
            .iter()
            .flat_map(|r| serde_json::from_str::<crate::storage_do::RevokeMemberKeysCmd>(r).unwrap().revoked_recipient_kids)
            .collect();
        assert_eq!(reassembled_kids, multi_kids);
    }

    #[test]
    fn phase2_personal_workspaces_root_isolation_quota_last_owner_and_oci_501() {
        let mut db = Db::test_authority();
        // org:default is retired and never seeded.
        assert!(get_org_by_slug(&db, DEFAULT_ORG_SLUG).is_none());
        assert!(get_sysroot_by_id(&db, DEFAULT_SYSROOT_ID).is_none());

        test_sql::user(&mut db, 0, "root");
        test_sql::user(&mut db, 501, "alice");
        test_sql::user(&mut db, 502, "bob");

        // Every user receives an isolated personal workspace and zero org:default membership.
        for (uid, name) in [(0u32, "root"), (501, "alice"), (502, "bob")] {
            assert!(member_role(&db, DEFAULT_ORG_ID, uid).is_none());
            let view = get_org_view_by_slug(&db, &personal_org_slug(uid)).expect("personal org");
            assert!(view.is_personal);
            assert_eq!(view.owner_uid, Some(uid));
            assert!(!view.discoverable);
            assert_eq!(member_role(&db, &view.org.id, uid), Some(OrgRole::Owner));
            assert!(get_namespace(&db, &view.org.id, DEFAULT_NS_SLUG).is_some());
            assert!(list_namespace_sysroots(&db, &personal_namespace_id(uid)).is_empty());

            let c = ApiCaller {
                uid,
                username: name.into(),
                sa_principal: None,
                session_key: None,
                scope: None,
                cred: None,
            };
            let ctx = cloud_context_db(&mut db, Some(&c));
            assert_eq!(ctx.status, 200);
            assert_eq!(ctx.body["default_org_id"], json!(personal_org_id(uid)));
            assert_eq!(
                ctx.body["default_namespace_id"],
                json!(personal_namespace_id(uid))
            );
            assert_eq!(ctx.body["default_sysroot_id"], json!(""));
        }

        // Signed-out context also has empty defaults.
        let guest_ctx = cloud_context_db(&mut db, None);
        assert_eq!(guest_ctx.body["default_org_id"], json!(""));
        assert_eq!(guest_ctx.body["default_sysroot_id"], json!(""));

        // `root` (uid == 0) cannot cross into Alice's u501 shard even with allow_other=true,
        // and `admin` is strictly false on root's own u0 shard.
        let mut root_scope = RemoteScope::full();
        assert!(
            authorize_tenant(
                &db,
                0,
                false,
                None,
                &mut root_scope,
                None,
                Some("u501"),
                true,
                TenantService::Volume {
                    volume_id: Some("vol1"),
                },
            )
            .is_none()
        );
        let own_u0 = authorize_tenant(
            &db,
            0,
            false,
            None,
            &mut RemoteScope::full(),
            None,
            Some("u0"),
            true,
            TenantService::Volume {
                volume_id: Some("vol0"),
            },
        )
        .unwrap();
        assert!(!own_u0.admin);

        // `root` cannot access Alice's personal workspace org shard.
        assert!(
            authorize_tenant(
                &db,
                0,
                false,
                None,
                &mut RemoteScope::full(),
                None,
                Some("org-personal-501"),
                true,
                TenantService::Volume {
                    volume_id: Some("vol1"),
                },
            )
            .is_none()
        );

        // `root` cannot signal another user's background job or unlink another user's device.
        let root_proc = kernel::Process {
            cred: os_core::permissions::Identity::root(),
            umask: 0o022,
        };
        db.run(
            "INSERT INTO jobs(id,owner,actor,kind,spec,state,progress,question,created) VALUES('job-501',501,501,'zip','{}','running','{}',NULL,0)",
            vec![],
        );
        let kill_err = crate::executor::call(
            &mut db,
            0,
            &root_proc,
            abi::Call::Kill {
                pid: "job-501".into(),
                signal: Some(9),
            },
        )
        .unwrap_err();
        assert_eq!(kill_err.errno, Errno::EPERM);
        db.set_node("/", &os_core::permissions::Node::directory(0, 0, 0o755));
        crate::dev::ensure(&mut db);
        db.set_device(
            &crate::db::Device {
                name: "/dev/snd/alice".into(),
                owner: 501,
                path: String::new(),
                media: None,
            },
            auth::now(),
        );
        let unlink_err = crate::dev::unlink(
            &mut db,
            &os_core::permissions::Identity::root(),
            "/dev/snd/alice",
        )
        .unwrap()
        .unwrap_err();
        assert_eq!(unlink_err.errno, Errno::EPERM);

        // Break-glass toggle is root-only AND requires active pqcSudo (no org:default dependency).
        let (_, root_tok) = auth::issue(&mut db, None, 0);
        let root_sess_key = auth::token_hash(&root_tok);
        let root_caller = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            session_key: Some(root_sess_key.clone()),
            scope: None,
            cred: None,
        };
        let alice = ApiCaller {
            uid: 501,
            username: "alice".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        let bob = ApiCaller {
            uid: 502,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(break_glass_db(&mut db, &alice, true).status, 403);
        assert_eq!(break_glass_db(&mut db, &root_caller, true).status, 403);
        let mut s = db.session(&root_sess_key).unwrap();
        s.sudo_until = auth::now() + 300;
        db.set_session(&root_sess_key, &s);
        assert_eq!(break_glass_db(&mut db, &root_caller, true).status, 200);
        assert!(break_glass_disabled(&db));
        assert_eq!(break_glass_db(&mut db, &root_caller, false).status, 200);

        // Reserved org slugs rejected (400).
        for reserved in ["default", "personal-0", "personal-501", "personal-foo"] {
            assert_eq!(
                create_org_db(
                    &mut db,
                    &alice,
                    CreateOrgReq {
                        slug: reserved.into(),
                        display_name: String::new(),
                    },
                    Some(16),
                )
                .status,
                400,
                "slug {reserved} must be reserved"
            );
        }

        // MAX_ORGS_PER_USER parsing fails closed on invalid strings & counts only is_personal=0.
        assert_eq!(parse_max_orgs_per_user(None), Some(16));
        assert_eq!(parse_max_orgs_per_user(Some(" 2 ")), Some(2));
        assert_eq!(parse_max_orgs_per_user(Some("0")), Some(0));
        for bad in ["", " ", "-1", "abc", "16x"] {
            assert_eq!(parse_max_orgs_per_user(Some(bad)), None);
        }
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "fail-closed".into(),
                    display_name: String::new(),
                },
                None,
            )
            .status,
            503
        );
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "team-a".into(),
                    display_name: "Team A".into(),
                },
                Some(2),
            )
            .status,
            201
        );
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "team-b".into(),
                    display_name: "Team B".into(),
                },
                Some(2),
            )
            .status,
            201
        );
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "team-c".into(),
                    display_name: "Team C".into(),
                },
                Some(2),
            )
            .status,
            403
        );

        // Personal workspace blocks leave, member add/remove, transfer, and discoverable=true.
        let p_alice = personal_org_slug(501);
        assert_eq!(leave_org_db(&mut db, &alice, &p_alice).0.status, 409);
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                &p_alice,
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Viewer,
                },
            )
            .0
            .status,
            403
        );
        assert_eq!(
            remove_member_db(&mut db, &alice, &p_alice, "alice").0.status,
            409
        );
        assert_eq!(
            transfer_owner_db(&mut db, &alice, &p_alice, TransferOwnerReq { target_uid: 502 })
                .status,
            409
        );
        assert_eq!(
            patch_org_db(
                &mut db,
                &alice,
                &p_alice,
                PatchOrgReq {
                    display_name: None,
                    discoverable: Some(true),
                },
            )
            .status,
            400
        );
        assert_eq!(
            patch_org_db(
                &mut db,
                &alice,
                &p_alice,
                PatchOrgReq {
                    display_name: Some("Alice Home".into()),
                    discoverable: None,
                },
            )
            .status,
            200
        );

        // Root gets 403 mutating Alice's personal workspace or private org, even with pqcSudo.
        assert_eq!(
            patch_org_db(
                &mut db,
                &root_caller,
                &p_alice,
                PatchOrgReq {
                    display_name: Some("Hacked".into()),
                    discoverable: None,
                },
            )
            .status,
            403
        );
        assert_eq!(
            patch_org_db(
                &mut db,
                &root_caller,
                "team-a",
                PatchOrgReq {
                    display_name: Some("Hacked".into()),
                    discoverable: None,
                },
            )
            .status,
            403
        );

        // Last-owner protection (including when second owner is locked!).
        assert_eq!(leave_org_db(&mut db, &alice, "team-a").0.status, 409);
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "team-a",
                UpsertMemberReq {
                    username: "alice".into(),
                    role: OrgRole::Admin,
                },
            )
            .0
            .status,
            409
        );
        assert_eq!(
            remove_member_db(&mut db, &alice, "team-a", "alice").0.status,
            409
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "team-a",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
            )
            .0
            .status,
            200
        );
        let mut bob_u = db.user("bob").unwrap();
        bob_u.locked = true;
        db.set_user("bob", &bob_u);
        assert_eq!(leave_org_db(&mut db, &alice, "team-a").0.status, 409);
        assert_eq!(remove_member_db(&mut db, &alice, "team-a", "bob").0.status, 200);

        // Unlock Bob, add as member, transfer ownership -> Alice becomes admin and can leave.
        bob_u.locked = false;
        db.set_user("bob", &bob_u);
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "team-a",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Member,
                },
            )
            .0
            .status,
            200
        );
        assert_eq!(
            transfer_owner_db(&mut db, &alice, "team-a", TransferOwnerReq { target_uid: 502 })
                .status,
            200
        );
        assert_eq!(member_role(&db, "org:team-a", 502), Some(OrgRole::Owner));
        assert_eq!(member_role(&db, "org:team-a", 501), Some(OrgRole::Admin));
        assert_eq!(leave_org_db(&mut db, &alice, "team-a").0.status, 200);
        assert_eq!(leave_org_db(&mut db, &bob, "team-a").0.status, 409);

        // Storage claims: unverified OCI rejected (400/403), verified dual-signed catalog OCI
        // succeeds (201), and cowfs & cloudfs emit storage_class/zk_encrypted/claim_generation.
        let oci_missing = create_sysroot_db(
            &mut db,
            &bob,
            "team-a",
            "default",
            CreateSysrootReq {
                slug: "img-empty".into(),
                display_name: String::new(),
                backing: SysrootBacking::Oci,
                image_ref: None,
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(oci_missing.status, 400);
        let oci_res = create_sysroot_db(
            &mut db,
            &bob,
            "team-a",
            "default",
            CreateSysrootReq {
                slug: "img".into(),
                display_name: String::new(),
                backing: SysrootBacking::Oci,
                image_ref: Some("registry/os:latest".into()),
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(oci_res.status, 403);
        {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            let bundle = pqc_auth::publisher_key::PublisherKeyBundle {
                ml_dsa_87_seed: [0x61; 32],
                slh_dsa_sk_seed: [0x62; 32],
                slh_dsa_sk_prf: [0x63; 32],
                slh_dsa_pk_seed: [0x64; 32],
            };
            let pk = bundle.public_keys();
            assert_eq!(
                publisher_keys::create_publisher_key_db(
                    &mut db,
                    &bob,
                    "team-a",
                    publisher_keys::CreatePublisherKeyReq {
                        publisher_key_id: Some("pk:team-a:rel".into()),
                        slug: "rel".into(),
                        custody_mode: "offline_ci".into(),
                        ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
                        slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
                        dsa_kid_hex: Some(pk.dsa_kid_hex),
                        slh_kid_hex: Some(pk.slh_kid_hex),
                        key_version: Some(1),
                        wraps: Vec::new(),
                    },
                )
                .status,
                201
            );
            let root_sha = "c".repeat(96);
            let pinned_ref = format!("registry/os@sha256:{}", "d".repeat(64));
            let manifest = catalog::CatalogDdiManifestV4 {
                schema_version: catalog::SCHEMA_VERSION_V4,
                publisher: "org:team-a".into(),
                scope: "org".into(),
                kind: catalog::DdiKind::Rootfs,
                slug: "os".into(),
                version: "1.0.0".into(),
                publisher_key_id: "pk:team-a:rel".into(),
                key_epoch: 1,
                root_digest_sha384: root_sha.clone(),
                encryption_mode: Some("encrypted".into()),
                oci_ref: Some(pinned_ref.clone()),
                volume_id: None,
                tenant: None,
                description: None,
                architecture: None,
                size_bytes: None,
                created_at: None,
                release_seq: None,
            };
            let manifest_json = serde_json::to_string(&manifest).unwrap();
            let transcript = catalog::catalog_ddi_v4_transcript(&manifest, manifest_json.as_bytes());
            let (ml_sig, slh_sig) = pqc_auth::publisher_key::sign_dual_with_publisher_bundle_ctx(
                &bundle,
                &transcript,
                catalog::SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
            )
            .unwrap();
            let pub_res = catalog::publish_catalog_ddi_db(
                &mut db,
                &bob,
                Some("team-a"),
                catalog::PublishCatalogDdiReq {
                    publisher: "org:team-a".into(),
                    scope: "org".into(),
                    kind: "rootfs".into(),
                    slug: "os".into(),
                    version: "1.0.0".into(),
                    publisher_key_id: "pk:team-a:rel".into(),
                    key_epoch: 1,
                    root_digest_sha384: root_sha.clone(),
                    manifest_json,
                    mldsa_sig_b64: URL_SAFE_NO_PAD.encode(&ml_sig),
                    slh_sig_b64: URL_SAFE_NO_PAD.encode(&slh_sig),
                    org: None,
                    tenant: None,
                    volume_id: None,
                    oci_ref: Some(pinned_ref.clone()),
                    delegation_id: None,
                    encryption_mode: Some("encrypted".into()),
                },
                None,
                auth::now(),
            );
            assert_eq!(pub_res.status, 201, "{:?}", pub_res.body);
            // H3: Unpinned direct OCI sysroot create fails closed (403 publisher_key_not_pinned).
            let oci_unpinned = create_sysroot_db(
                &mut db,
                &bob,
                "team-a",
                "default",
                CreateSysrootReq {
                    slug: "img".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Oci,
                    image_ref: Some(pinned_ref.clone()),
                    labels: BTreeMap::new(),
                    bootable: false,
                },
            );
            assert_eq!(oci_unpinned.status, 403, "{:?}", oci_unpinned.body);
            assert_eq!(oci_unpinned.body["error"], json!("publisher_key_not_pinned"));

            // Pin publisher key in consuming org `team-a`.
            assert_eq!(
                publisher_keys::create_pin_db(
                    &mut db,
                    &bob,
                    publisher_keys::CreatePublisherPinReq {
                        scope_org_id: None,
                        scope_org: Some("team-a".into()),
                        subject_org_id: "org:team-a".into(),
                        publisher_key_id: "pk:team-a:rel".into(),
                        label: "Team A release pin".into(),
                        ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
                        slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
                        dsa_kid_hex: None,
                        slh_kid_hex: None,
                    },
                )
                .status,
                201
            );
            // B1: Unmaterialized OCI claim MUST NOT return 201 (409 catalog_backing_not_materialized).
            let oci_unmat = create_sysroot_db(
                &mut db,
                &bob,
                "team-a",
                "default",
                CreateSysrootReq {
                    slug: "img".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Oci,
                    image_ref: Some(pinned_ref.clone()),
                    labels: BTreeMap::new(),
                    bootable: false,
                },
            );
            assert_eq!(oci_unmat.status, 409, "{:?}", oci_unmat.body);
            assert_eq!(
                oci_unmat.body["error"],
                json!("catalog_backing_not_materialized")
            );
            // Phase 3 R4 B1: Encrypted (`org`) digest-only OCI claims without a materialized
            // volume MUST fail closed with 409 `encrypted_registry_only_claim_unsupported`.
            let oci_enc_dig = create_sysroot_with_catalog_and_backing_db(
                &mut db,
                &bob,
                "team-a",
                "default",
                CreateSysrootReq {
                    slug: "img".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Oci,
                    image_ref: Some(pinned_ref.clone()),
                    labels: BTreeMap::new(),
                    bootable: false,
                },
                None,
                None,
                auth::now(),
                OciClaimBacking::MaterializedDigestOci {
                    image_ref: pinned_ref.clone(),
                },
            );
            assert_eq!(oci_enc_dig.status, 409, "{:?}", oci_enc_dig.body);
            assert_eq!(
                oci_enc_dig.body["error"],
                json!("encrypted_registry_only_claim_unsupported")
            );
            let _ = root_sha;
        }
        let cow_res = create_sysroot_db(
            &mut db,
            &bob,
            "team-a",
            "default",
            CreateSysrootReq {
                slug: "zkvol".into(),
                display_name: String::new(),
                backing: SysrootBacking::Cowfs,
                image_ref: None,
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(cow_res.status, 201);
        assert_eq!(cow_res.body["sysroot"]["storage_class"], json!("os-cowfs-zk"));
        assert_eq!(cow_res.body["sysroot"]["zk_encrypted"], json!(true));
        assert_eq!(cow_res.body["sysroot"]["claim_generation"], json!(0));

        let cfs_res = create_sysroot_db(
            &mut db,
            &bob,
            "team-a",
            "default",
            CreateSysrootReq {
                slug: "nfs".into(),
                display_name: String::new(),
                backing: SysrootBacking::Cloudfs,
                image_ref: None,
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(cfs_res.status, 201);
        assert_eq!(
            cfs_res.body["sysroot"]["storage_class"],
            json!("cloudfs-rwx-non-zk")
        );
        assert_eq!(cfs_res.body["sysroot"]["zk_encrypted"], json!(false));
        assert_eq!(cfs_res.body["sysroot"]["claim_generation"], json!(1));
        assert_eq!(
            authorize_sysroot(
                &db,
                "sr:team-a:default:nfs",
                None,
                None,
                Some(&root_sess_key),
                None,
            )
            .unwrap_err(),
            Errno::EACCES
        );

        // Deleting and recreating the same named `cloudfs` claim monotonically bumps `claim_generation` (`1 -> 2`).
        let nfs_sr = get_sysroot_by_id(&db, "sr:team-a:default:nfs").expect("nfs sysroot");
        let del_plan = begin_sysroot_delete(&mut db, &nfs_sr, "user:502")
            .expect("begin delete");
        finish_sysroot_delete(&mut db, &del_plan).unwrap();
        assert!(crate::cloudfs_claims::lookup_active_claim(&db, "sr:team-a:default:nfs").is_none());
        assert_eq!(crate::cloudfs_claims::max_generation_for_claim(&db, "sr:team-a:default:nfs"), 1);
        let cfs_recreated = create_sysroot_db(
            &mut db,
            &bob,
            "team-a",
            "default",
            CreateSysrootReq {
                slug: "nfs".into(),
                display_name: String::new(),
                backing: SysrootBacking::Cloudfs,
                image_ref: None,
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(cfs_recreated.status, 201);
        assert_eq!(cfs_recreated.body["sysroot"]["claim_generation"], json!(2));

        // `delete_org_records_db` purges org records cleanly, frees quota slot, and retires slug.
        delete_org_records_db(&mut db, "org:team-b", "team-b");
        assert!(get_org_by_slug(&db, "team-b").is_none());
        assert_eq!(count_owned_non_personal_orgs(&db, 501), 0);
        assert!(is_retired_org_slug(&db, "team-b"));
        // Blocker #1: recreating a deleted org slug MUST return 409 Conflict!
        let reuse = create_org_db(
            &mut db,
            &bob,
            CreateOrgReq {
                slug: "team-b".into(),
                display_name: "Reused Team B".into(),
            },
            Some(16),
        );
        assert_eq!(reuse.status, 409);
    }

    #[test]
    fn phase2_hardening_collision_backfill_delete_last_owner_sudo_and_quotas() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        test_sql::user(&mut db, 600, "alice");

        // High #1: Pre-existing non-personal `personal-601` org is NEVER seized on user 601 creation.
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at, is_personal, owner_uid, discoverable) \
             VALUES('org:personal-601', 'personal-601', 'Legacy Shared', 100, 0, 600, 0)",
            vec![],
        );
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:personal-601', 600, 'owner', 100)",
            vec![],
        );
        test_sql::user(&mut db, 601, "bob");
        assert!(member_role(&db, "org:personal-601", 601).is_none());
        assert_eq!(member_role(&db, "org:personal-601", 600), Some(OrgRole::Owner));
        let bob_caller = ApiCaller {
            uid: 601,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        let bob_ctx = cloud_context_db(&mut db, Some(&bob_caller));
        assert_eq!(bob_ctx.status, 200);
        assert_eq!(bob_ctx.body["default_org_id"], json!(""));
        assert_eq!(bob_ctx.body["default_namespace_id"], json!(""));
        assert!(member_role(&db, "org:personal-601", 601).is_none());

        // High #1 (retired personal slug): retired `personal-602` is also never reused.
        db.run(
            "INSERT INTO retired_org_slugs(slug, org_id, retired_at) VALUES('personal-602', 'org:personal-602', 50)",
            vec![],
        );
        test_sql::user(&mut db, 602, "carol");
        assert!(get_org_view_by_slug(&db, "personal-602").is_none());

        // High #2: Pre-upgrade user inserted without a personal workspace gets lazily provisioned on `/context`
        // and backfilled on `ensure_bootstrap`.
        db.run(
            "INSERT INTO users(id, name, gid, groups, home, locked, salt, hash) \
             VALUES(603, 'dave', 603, '[]', '/guest/dave', 0, '', '')",
            vec![],
        );
        db.run(
            "INSERT INTO users(id, name, gid, groups, home, locked, salt, hash) \
             VALUES(604, 'erin', 604, '[]', '/guest/erin', 0, '', '')",
            vec![],
        );
        assert!(get_org_view_by_slug(&db, "personal-603").is_none());
        let dave_caller = ApiCaller {
            uid: 603,
            username: "dave".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        let dave_ctx = cloud_context_db(&mut db, Some(&dave_caller));
        assert_eq!(dave_ctx.body["default_org_id"], json!("org:personal-603"));
        assert_eq!(
            dave_ctx.body["default_namespace_id"],
            json!("ns:personal-603:default")
        );
        assert!(get_org_view_by_slug(&db, "personal-603").is_some_and(|v| v.is_personal));
        assert!(get_org_view_by_slug(&db, "personal-604").is_none());
        ensure_bootstrap(&mut db);
        assert!(get_org_view_by_slug(&db, "personal-604").is_some_and(|v| v.is_personal));

        // High #3: Org delete requires BOTH `org_members.role == 'owner'` AND `org.owners.manage`.
        let alice_caller = ApiCaller {
            uid: 600,
            username: "alice".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            create_org_db(
                &mut db,
                &alice_caller,
                CreateOrgReq {
                    slug: "delguard".into(),
                    display_name: "Delete Guard".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice_caller,
                "delguard",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Admin,
                },
            )
            .0
            .status,
            200
        );
        // Grant Bob IAM `roles/owner` (which provides `org.owners.manage`) WITHOUT an owner membership row.
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at) \
             VALUES('bind-del', 'org:delguard', 'org:delguard', 'roles/owner', 'user:bob', '', 600, 1)",
            vec![],
        );
        assert_eq!(
            prepare_org_delete_db(&mut db, &bob_caller, "delguard")
                .err()
                .expect("delegated non-owner must be rejected")
                .status,
            403
        );

        // High #4: Delayed org delete verifies `created_at` and `state == 'deleting'`.
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice_caller,
                "delguard",
                "default",
                CreateSysrootReq {
                    slug: "sr1".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Cloudfs,
                    image_ref: None,
                    labels: BTreeMap::new(),
                    bootable: false,
                },
            )
            .status,
            201
        );
        let Ok((org_id, org_slug, created_at, plans)) =
            prepare_org_delete_db(&mut db, &alice_caller, "delguard")
        else {
            panic!("owner starts delete");
        };
        assert!(plans.is_some());
        assert!(is_org_deleting(&db, &org_id));
        // Creating a new sysroot while org is `deleting` returns 409.
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice_caller,
                "delguard",
                "default",
                CreateSysrootReq {
                    slug: "sr2".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Cloudfs,
                    image_ref: None,
                    labels: BTreeMap::new(),
                    bootable: false,
                },
            )
            .status,
            409
        );
        // Simulate all sysroots purged, then a mismatched `created_at` (replacement org).
        db.run("DELETE FROM sysroots WHERE org_id = ?", vec![text(&org_id)]);
        assert_eq!(
            finalize_org_delete_db(&mut db, &org_id, &org_slug, created_at + 999).status,
            409
        );
        assert!(get_org_by_slug(&db, "delguard").is_some());
        // Active (non-deleting) state is also rejected with 409.
        db.run(
            "UPDATE orgs SET state = 'active' WHERE id = ?",
            vec![text(&org_id)],
        );
        assert_eq!(
            finalize_org_delete_db(&mut db, &org_id, &org_slug, created_at).status,
            409
        );
        assert!(get_org_by_slug(&db, "delguard").is_some());
        // Restoring matching `deleting` state completes deletion and retires slug.
        db.run(
            "UPDATE orgs SET state = 'deleting' WHERE id = ?",
            vec![text(&org_id)],
        );
        assert_eq!(
            finalize_org_delete_db(&mut db, &org_id, &org_slug, created_at).status,
            200
        );
        assert!(get_org_by_slug(&db, "delguard").is_none());
        assert!(is_retired_org_slug(&db, "delguard"));

        // High #5: Last-owner guard excludes unusable `uid == 0` when `break_glass_disabled` with
        // no active org OIDC binding.
        assert_eq!(
            create_org_db(
                &mut db,
                &alice_caller,
                CreateOrgReq {
                    slug: "bgorg".into(),
                    display_name: "BG Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice_caller,
                "bgorg",
                UpsertMemberReq {
                    username: "root".into(),
                    role: OrgRole::Owner,
                },
            )
            .0
            .status,
            200
        );
        set_break_glass_disabled(&mut db, true);
        assert_eq!(active_owner_uids(&db, "org:bgorg"), vec![600]);
        assert_eq!(leave_org_db(&mut db, &alice_caller, "bgorg").0.status, 409);
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice_caller,
                "bgorg",
                UpsertMemberReq {
                    username: "alice".into(),
                    role: OrgRole::Admin,
                },
            )
            .0
            .status,
            409
        );
        // Adding an enabled org OIDC provider + linked identity for uid 0 makes root usable again.
        db.run(
            "INSERT INTO org_oidc_providers(id, org_id, slug, display_name, issuer, client_id, audience, enabled, created_by, created_at) \
             VALUES('prov-bg', 'org:bgorg', 'corp', 'Corp', 'https://idp.bg', 'cid', 'aud', 1, 600, 1)",
            vec![],
        );
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('link-root', 0, 'prov-bg', 'https://idp.bg', 'root-sub', 1)",
            vec![],
        );
        assert_eq!(active_owner_uids(&db, "org:bgorg"), vec![0, 600]);
        assert_eq!(leave_org_db(&mut db, &alice_caller, "bgorg").0.status, 200);
        // Low #1: `owner_uid` updated from departed Alice (600) to remaining owner root (0).
        assert_eq!(
            get_org_view_by_slug(&db, "bgorg").unwrap().owner_uid,
            Some(0)
        );
        set_break_glass_disabled(&mut db, false);

        // Medium #1: `MAX_ORGS_PER_USER` enforced on promote-to-owner, transfer-owner, and owner invite accept.
        assert_eq!(
            create_org_db(
                &mut db,
                &alice_caller,
                CreateOrgReq {
                    slug: "qorg1".into(),
                    display_name: "Q1".into(),
                },
                Some(2),
            )
            .status,
            201
        );
        assert_eq!(
            create_org_db(
                &mut db,
                &bob_caller,
                CreateOrgReq {
                    slug: "qorg-bob".into(),
                    display_name: "QB".into(),
                },
                Some(1),
            )
            .status,
            201
        );
        // Promoting Bob (already owning 1 non-personal org) to owner under max=1 fails 403!
        assert_eq!(
            upsert_member_db_with_limit(
                &mut db,
                &alice_caller,
                "qorg1",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
                Some(1),
            )
            .0
            .status,
            403
        );
        // Invalid quota config fails closed 503.
        assert_eq!(
            upsert_member_db_with_limit(
                &mut db,
                &alice_caller,
                "qorg1",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
                None,
            )
            .0
            .status,
            503
        );
        // Adding Bob as Admin works; transferring ownership under max=1 fails 403!
        assert_eq!(
            upsert_member_db_with_limit(
                &mut db,
                &alice_caller,
                "qorg1",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Admin,
                },
                Some(1),
            )
            .0
            .status,
            200
        );
        assert_eq!(
            transfer_owner_db_with_limit(
                &mut db,
                &alice_caller,
                "qorg1",
                TransferOwnerReq { target_uid: 601 },
                Some(1),
            )
            .status,
            403
        );
        // Accepting an Owner direct invite while already at max=1 fails 403!
        let inv = org_invites::create_invite_db(
            &mut db,
            &alice_caller,
            "qorg1",
            org_invites::CreateInviteReq {
                username: "dave".into(),
                role: OrgRole::Owner,
                ttl_secs: None,
            },
        );
        assert_eq!(inv.status, 201);
        let inv_id = inv.body["invite"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            org_invites::accept_invite_db_with_limit(&mut db, &dave_caller, &inv_id, Some(0))
                .status,
            403
        );

        // Medium #3: Narrowly scoped (namespace/sysroot/volume-pinned or read-only) credential cannot leave org.
        let mut ns_scope = RemoteScope::full();
        ns_scope.org_id = Some("org:qorg1".into());
        ns_scope.namespace_id = Some("ns:qorg1:default".into());
        let bob_ns = ApiCaller {
            uid: 601,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(ns_scope),
            cred: None,
        };
        assert_eq!(leave_org_db(&mut db, &bob_ns, "qorg1").0.status, 403);
        let mut sr_scope = RemoteScope::full();
        sr_scope.org_id = Some("org:qorg1".into());
        sr_scope.sysroot_id = Some("sr:qorg1:default:app".into());
        let bob_sr = ApiCaller {
            uid: 601,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(sr_scope),
            cred: None,
        };
        assert_eq!(leave_org_db(&mut db, &bob_sr, "qorg1").0.status, 403);
        let mut vol_scope = RemoteScope::full();
        vol_scope.org_id = Some("org:qorg1".into());
        vol_scope.volume_ids = vec!["sr_qorg1_default_app".into()];
        let bob_vol = ApiCaller {
            uid: 601,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(vol_scope),
            cred: None,
        };
        assert_eq!(leave_org_db(&mut db, &bob_vol, "qorg1").0.status, 403);
        let mut ro_scope = RemoteScope::full();
        ro_scope.org_id = Some("org:qorg1".into());
        ro_scope.sysroot_ro = true;
        let bob_ro = ApiCaller {
            uid: 601,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(ro_scope),
            cred: None,
        };
        assert_eq!(leave_org_db(&mut db, &bob_ro, "qorg1").0.status, 403);
        // Org-scoped writable credential succeeds!
        let mut org_rw_scope = RemoteScope::full();
        org_rw_scope.org_id = Some("org:qorg1".into());
        let bob_rw = ApiCaller {
            uid: 601,
            username: "bob".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(org_rw_scope),
            cred: None,
        };
        assert_eq!(leave_org_db(&mut db, &bob_rw, "qorg1").0.status, 200);

        // High #7: Pre-upgrade sudo credential with non-root controller and stored `uid == 0` is rejected.
        let (_, alice_sess_tok) = auth::issue(&mut db, None, 600);
        let alice_sess_key = auth::token_hash(&alice_sess_tok);
        let raw_tok = "legacy-sudo-tok-test";
        let tok_hash = auth::token_hash(raw_tok);
        let ns = format!("session.{alice_sess_key}");
        let now = auth::now();
        let exp = now + 3600;
        let placement = json!({
            "kind": "browser",
            "instance_id": "inst-1",
            "cgroup": "/",
            "scope": RemoteScope::full(),
        });
        db.run(
            "INSERT INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, cloud_access) \
             VALUES(?, ?, 1, 0, 0, '[0]', 18, ?, 'lin-legacy-sudo', ?, ?, 1)",
            vec![
                text(&tok_hash),
                text(&ns),
                int(now),
                int(exp),
                text(&placement.to_string()),
            ],
        );
        db.run(
            "INSERT INTO execution_owners(lineage, uid) VALUES('lin-legacy-sudo', 600)",
            vec![],
        );
        let legacy_res = resolve_api_caller(
            &db,
            Some(raw_tok),
            Some("inst-1"),
            Some(&alice_sess_key),
            None,
        );
        let legacy_status = legacy_res
            .err()
            .expect("legacy non-root-controlled uid 0 credential must be rejected")
            .status;
        assert!(
            matches!(legacy_status, 401 | 403),
            "expected 401 or 403 for legacy sudo credential, got {legacy_status}"
        );
    }

    #[test]
    fn r3_b3_h3_h4_h15_tenancy_closures() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        test_sql::user(&mut db, 701, "alice");
        test_sql::user(&mut db, 702, "bob");
        let (_, alice_tok) = auth::issue(&mut db, None, 701);
        let alice_key = auth::token_hash(&alice_tok);

        // B3: resolve_api_caller_checked atomically rejects mismatched expected_uid with 409 cloud_session_changed.
        let ok = resolve_api_caller_checked(&db, None, None, Some(&alice_key), None, Some(701))
            .expect("matching expected_uid allowed")
            .expect("caller resolved");
        assert_eq!(ok.uid, 701);
        let mismatch =
            resolve_api_caller_checked(&db, None, None, Some(&alice_key), None, Some(702))
                .err()
                .expect("mismatched expected_uid must fail");
        assert_eq!(mismatch.status, 409);
        assert_eq!(mismatch.body, json!({ "error": "cloud_session_changed" }));
        assert!(
            resolve_api_caller_checked(&db, None, None, None, None, Some(701))
                .expect("unauthenticated remains Ok(None)")
                .is_none()
        );

        // R2-1 / H15: strict single-pass percent-decoding of path segments.
        assert_eq!(
            decode_path_segment("pk%3Aorg%3Arelease").unwrap(),
            "pk:org:release"
        );
        assert_eq!(
            decode_path_segment("pk%3aorg%3arelease").unwrap(),
            "pk:org:release"
        );
        assert_eq!(
            decode_path_segment("pk%253Aorg%253Arelease").unwrap(),
            "pk%3Aorg%3Arelease",
            "must decode only once (no double-decode)"
        );
        let segs = decode_cloud_path_segments(
            "/api/cloud/orgs/acme/publisher-keys/pk%3Aorg%3Arelease/rotate",
        )
        .unwrap();
        assert_eq!(
            segs,
            vec!["orgs", "acme", "publisher-keys", "pk:org:release", "rotate"]
        );
        for bad in [
            "pk%00id",
            "pk%2fid",
            "pk%2Fid",
            "pk%5cid",
            "pk%5Cid",
            "pk%",
            "pk%3",
            "pk%ZZ",
            "pk%FF",
            ".",
            "..",
            "%2e%2e",
            "a/b",
            "a\\b",
        ] {
            let err = decode_path_segment(bad).err().unwrap_or_else(|| {
                panic!("expected decode_path_segment({bad:?}) to reject with 400")
            });
            assert_eq!(err.status, 400);
        }

        // H4: transfer-owner rejects locked targets AND unlocked uid == 0 without active org OIDC
        // binding under `break_glass_disabled`, leaving caller as Owner.
        let alice = ApiCaller {
            uid: 701,
            username: "alice".into(),
            sa_principal: None,
            session_key: Some(alice_key.clone()),
            scope: None,
            cred: None,
        };
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "h4org".into(),
                    display_name: "H4 Org".into(),
                },
                Some(DEFAULT_MAX_ORGS_PER_USER),
            )
            .status,
            201
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "h4org",
                UpsertMemberReq {
                    username: "root".into(),
                    role: OrgRole::Admin,
                }
            )
            .0
            .status,
            200
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "h4org",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Admin,
                }
            )
            .0
            .status,
            200
        );
        // Lock bob -> transfer rejected with 409.
        let mut bob_u = db.user("bob").unwrap();
        bob_u.locked = true;
        db.set_user("bob", &bob_u);
        let r_locked = transfer_owner_db(
            &mut db,
            &alice,
            "h4org",
            os_cloud_iam::tenancy::TransferOwnerReq { target_uid: 702 },
        );
        assert_eq!(r_locked.status, 409);
        assert_eq!(member_role(&db, "org:h4org", 701), Some(OrgRole::Owner));

        // Enable `break_glass_disabled` without root OIDC link -> transfer to uid 0 MUST return 409!
        db.run(
            "INSERT OR REPLACE INTO cloud_config(k, v) VALUES('break_glass_disabled', '1')",
            vec![],
        );
        let r_root_no_oidc = transfer_owner_db(
            &mut db,
            &alice,
            "h4org",
            os_cloud_iam::tenancy::TransferOwnerReq { target_uid: 0 },
        );
        assert_eq!(r_root_no_oidc.status, 409);
        assert_eq!(member_role(&db, "org:h4org", 701), Some(OrgRole::Owner));
        assert_eq!(member_role(&db, "org:h4org", 0), Some(OrgRole::Admin));

        // Add enabled org OIDC provider + link for uid 0 -> transfer succeeds!
        db.run(
            "INSERT INTO org_oidc_providers(id, org_id, slug, display_name, issuer, client_id, audience, jwks_url, enabled, created_by, created_at) \
             VALUES('prov-h4', 'org:h4org', 'idp', 'IdP', 'https://idp.example', 'cid', 'aud', 'https://idp.example/jwks', 1, 701, 1)",
            vec![],
        );
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-root-h4', 0, 'prov-h4', 'https://idp.example', 'root-sub', 1)",
            vec![],
        );
        let r_root_ok = transfer_owner_db(
            &mut db,
            &alice,
            "h4org",
            os_cloud_iam::tenancy::TransferOwnerReq { target_uid: 0 },
        );
        assert_eq!(r_root_ok.status, 200);
        assert_eq!(member_role(&db, "org:h4org", 0), Some(OrgRole::Owner));
        assert_eq!(member_role(&db, "org:h4org", 701), Some(OrgRole::Admin));

        // H3: delayed finish_sysroot_delete MUST NOT retire a recreated successor claim or drop
        // its `cloudfs_cred_claims` mappings.
        let sr_req = || CreateSysrootReq {
            slug: "shared".into(),
            display_name: "Shared".into(),
            backing: SysrootBacking::Cloudfs,
            image_ref: None,
            labels: std::collections::BTreeMap::new(),
            bootable: false,
        };
        assert_eq!(
            create_sysroot_db(&mut db, &alice, "personal-701", "default", sr_req()).status,
            201
        );
        let sr_id = "sr:personal-701:default:shared";
        let sr1 = get_sysroot_by_id(&db, sr_id).expect("sr1");
        let plan1 = begin_sysroot_delete(&mut db, &sr1, "user:alice").expect("begin delete 1");
        // Mismatched claim generation fails closed and preserves the deleting sysroots row.
        let wrong_gen_plan = CatalogDelete {
            claim_generation: Some(99),
            ..plan1.clone()
        };
        assert_eq!(
            finish_sysroot_delete(&mut db, &wrong_gen_plan).unwrap_err().status,
            409
        );
        assert!(lookup_sysroot(&db, sr_id, true).is_some());
        assert!(crate::cloudfs_claims::lookup_active_claim(&db, sr_id).is_some());
        finish_sysroot_delete(&mut db, &plan1).unwrap();
        assert!(crate::cloudfs_claims::lookup_active_claim(&db, sr_id).is_none());
        assert_eq!(crate::cloudfs_claims::max_generation_for_claim(&db, sr_id), 1);

        // Recreate same claim -> generation 2 + attach credential claim row.
        assert_eq!(
            create_sysroot_db(&mut db, &alice, "personal-701", "default", sr_req()).status,
            201
        );
        let claim2 = crate::cloudfs_claims::lookup_active_claim(&db, sr_id).expect("active gen 2");
        assert_eq!(claim2.generation, 2);
        crate::cloudfs_claims::record_cred_claim_scoped(
            &mut db,
            "tok-hash-gen2",
            sr_id,
            &claim2.do_name,
            claim2.generation,
            "session.alice",
        );

        // Replay stale delayed finalizer from generation 1 -> MUST be a complete no-op!
        finish_sysroot_delete(&mut db, &plan1).unwrap();
        let still_active =
            crate::cloudfs_claims::lookup_active_claim(&db, sr_id).expect("gen 2 still active");
        assert_eq!(still_active.generation, 2);
        assert_eq!(
            crate::cloudfs_claims::list_cred_claims(&db, "tok-hash-gen2").len(),
            1,
            "successor cloudfs_cred_claims must remain intact"
        );
        assert!(get_sysroot_by_id(&db, sr_id).is_some());

        // Rowless cloudfs sysroot MUST fail closed (no gen-1 synthesis or omitted-generation delete).
        let orphan_id = "sr:personal-701:default:orphan";
        let orphan_do = os_cloud_iam::tenancy::cloudfs_do_name(orphan_id);
        let orphan_gen = "abcdef0123456789abcdef0123456789";
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, do_name, labels_json, created_by, created_at, generation, state) \
             VALUES(?, 'org:personal-701', 'ns:personal-701:default', 'orphan', 'Orphan', 'cloudfs', ?, '{}', 701, 1, ?, 'ready')",
            vec![text(orphan_id), text(&orphan_do), text(orphan_gen)],
        );
        let orphan_sr = get_sysroot_by_id(&db, orphan_id).expect("orphan sr");
        assert_eq!(sysroot_claim_generation(&db, &orphan_sr), 0);
        assert!(begin_sysroot_delete(&mut db, &orphan_sr, "user:alice").is_err());
        db.run(
            "UPDATE sysroots SET state='deleting' WHERE id=?",
            vec![text(orphan_id)],
        );
        assert_eq!(
            finish_sysroot_delete(
                &mut db,
                &CatalogDelete {
                    id: orphan_id.into(),
                    generation: orphan_gen.into(),
                    tenant: None,
                    volume_id: None,
                    do_name: Some(orphan_do.clone()),
                    claim_generation: None,
                    oci_pin_tenant: None,
                },
            )
            .unwrap_err()
            .status,
            409
        );
        assert_eq!(
            finish_sysroot_delete(
                &mut db,
                &CatalogDelete {
                    id: orphan_id.into(),
                    generation: orphan_gen.into(),
                    tenant: None,
                    volume_id: None,
                    do_name: Some(orphan_do),
                    claim_generation: Some(1),
                    oci_pin_tenant: None,
                },
            )
            .unwrap_err()
            .status,
            409
        );
        assert!(lookup_sysroot(&db, orphan_id, true).is_some());
        assert_eq!(
            crate::cloudfs_claims::max_generation_for_claim(&db, orphan_id),
            0
        );
    }

    #[test]
    fn r5_h1_authorize_sysroot_for_job_tracks_live_iam_lock_and_sa() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 711, "alice");
        test_sql::user(&mut db, 712, "bob");
        let alice = ApiCaller {
            uid: 711,
            username: "alice".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "joborg".into(),
                    display_name: "Job Org".into(),
                },
                Some(DEFAULT_MAX_ORGS_PER_USER),
            )
            .status,
            201
        );
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice,
                "joborg",
                "default",
                CreateSysrootReq {
                    slug: "data".into(),
                    display_name: "Data".into(),
                    backing: SysrootBacking::Cloudfs,
                    image_ref: None,
                    labels: std::collections::BTreeMap::new(),
                    bootable: false,
                },
            )
            .status,
            201
        );
        let sr_id = "sr:joborg:default:data";
        let expected_hex = sysroot_generation(&db, sr_id).expect("hex gen");

        // Owner starts RW; monotonic `prior_read_only = true` stays RO even for owner.
        let a_rw = authorize_sysroot_for_job(&db, sr_id, Some(711), None, None, "", false).unwrap();
        assert!(!a_rw.read_only);
        assert_eq!(a_rw.generation, expected_hex);
        let a_ro = authorize_sysroot_for_job(&db, sr_id, Some(711), None, None, "", true).unwrap();
        assert!(a_ro.read_only);
        assert_eq!(a_ro.generation, expected_hex);

        // Missing principal fails closed.
        assert_eq!(
            authorize_sysroot_for_job(&db, sr_id, None, None, None, "", false).unwrap_err(),
            Errno::EACCES
        );

        // Bob added as Member (RW), downgraded to Viewer (RO), locked (EACCES), unlocked & removed (EACCES).
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "joborg",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Member,
                },
            )
            .0
            .status,
            200
        );
        let b_rw = authorize_sysroot_for_job(&db, sr_id, Some(712), None, None, "", false).unwrap();
        assert!(!b_rw.read_only);
        assert_eq!(b_rw.generation, expected_hex);
        // R5 H2: Live POSIX identity recomputation reflects group add/remove and `constrain_job_identity`
        // drops revoked `uid = 0` & removed groups without ever escalating a non-root job.
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at, gid_seq) \
             VALUES('grp:joborg:ops', 'org:joborg', 'ops', 'Ops', 1, 1)",
            vec![],
        );
        db.run(
            "INSERT INTO org_group_members(group_id, uid) VALUES('grp:joborg:ops', 712)",
            vec![],
        );
        let b_with_grp =
            authorize_sysroot_for_job(&db, sr_id, Some(712), None, None, "", false).unwrap();
        assert!(
            b_with_grp.groups.len() > b_rw.groups.len(),
            "org group membership must reflect in recomputed job groups"
        );
        let ops_gid = *b_with_grp
            .groups
            .iter()
            .find(|g| !b_rw.groups.contains(g))
            .expect("ops gid");
        db.run(
            "DELETE FROM org_group_members WHERE group_id = 'grp:joborg:ops' AND uid = 712",
            vec![],
        );
        let b_no_grp =
            authorize_sysroot_for_job(&db, sr_id, Some(712), None, None, "", false).unwrap();
        assert!(!b_no_grp.groups.contains(&ops_gid));

        let make_ext = |uid: u32, gid: u32, groups: Vec<u32>, sa: Option<&str>| AuthorizedSysroot {
            sysroot_id: sr_id.into(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
            generation: expected_hex.clone(),
            read_only: false,
            root_squashed: false,
            credential: None,
            uid,
            gid,
            groups,
            ns: String::new(),
            cloud_uid: sa.is_none().then_some(712),
            sa_principal: sa.map(str::to_owned),
        };
        // Launch-time root (`posix_root`) drops immediately to non-root once revoked.
        let root_base = os_core::permissions::Identity {
            id: 0,
            group: 0,
            groups: [0].into_iter().collect(),
        };
        let dropped =
            constrain_job_identity(&root_base, &make_ext(712, 712, vec![712, 3001], None)).unwrap();
        assert_eq!((dropped.id, dropped.group), (712, 712));
        assert!(!dropped.groups.contains(&0));
        assert!(dropped.groups.contains(&3001));
        // Non-root job drops removed group `ops_gid`, never escalates to newly granted `uid=0` or `9999`.
        let nonroot_base = os_core::permissions::Identity {
            id: 712,
            group: 712,
            groups: [712, ops_gid].into_iter().collect(),
        };
        let clamped =
            constrain_job_identity(&nonroot_base, &make_ext(0, 0, vec![712, 9999], None)).unwrap();
        assert_eq!((clamped.id, clamped.group), (712, 712));
        assert_eq!(clamped.groups, [712].into_iter().collect());
        // SA uid mismatch rejected with EACCES.
        assert_eq!(
            constrain_job_identity(
                &os_core::permissions::Identity {
                    id: 200001,
                    group: 200001,
                    groups: Default::default(),
                },
                &make_ext(200002, 200002, vec![], Some("serviceAccount:joborg:ci")),
            )
            .unwrap_err(),
            Errno::EACCES
        );

        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "joborg",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Viewer,
                },
            )
            .0
            .status,
            200
        );
        assert!(
            authorize_sysroot_for_job(&db, sr_id, Some(712), None, None, "", false)
                .unwrap()
                .read_only
        );
        let mut bob_u = db.user("bob").unwrap();
        bob_u.locked = true;
        db.set_user("bob", &bob_u);
        assert_eq!(
            authorize_sysroot_for_job(&db, sr_id, Some(712), None, None, "", false).unwrap_err(),
            Errno::EACCES
        );
        bob_u.locked = false;
        db.set_user("bob", &bob_u);
        db.run("DELETE FROM org_members WHERE org_id = 'org:joborg' AND uid = 712", vec![]);
        assert_eq!(
            authorize_sysroot_for_job(&db, sr_id, Some(712), None, None, "", false).unwrap_err(),
            Errno::EACCES
        );

        // R5 H1: Service account requires matching non-reused `expected_sa_uid` (rejects missing
        // UID, disabled SA, and same-slug delete+recreate with a new monotonic `posix_uid`).
        db.run(
            "INSERT INTO service_accounts(id, org_id, slug, display_name, posix_uid, disabled, created_by, created_at) \
             VALUES('sa:joborg:ci', 'org:joborg', 'ci', 'CI', 200001, 0, 711, 1)",
            vec![],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, created_by, created_at) \
             VALUES('bnd:ci', 'org:joborg', ?, ?, 'serviceAccount:joborg:ci', 711, 1)",
            vec![text(sr_id), text(os_cloud_iam::iam::ROLE_SYSROOT_WRITER)],
        );
        let sa_ok = authorize_sysroot_for_job(
            &db,
            sr_id,
            None,
            Some("serviceAccount:joborg:ci"),
            Some(200001),
            "",
            false,
        )
        .unwrap();
        assert!(!sa_ok.read_only && sa_ok.uid == 200001);
        assert_eq!(
            authorize_sysroot_for_job(
                &db,
                sr_id,
                None,
                Some("serviceAccount:joborg:ci"),
                None,
                "",
                false,
            )
            .unwrap_err(),
            Errno::EACCES
        );
        // Delete & recreate `ci` with new monotonic `posix_uid = 200002` -> old job (200001) rejected!
        db.run(
            "UPDATE service_accounts SET posix_uid = 200002 WHERE id = 'sa:joborg:ci'",
            vec![],
        );
        assert_eq!(
            authorize_sysroot_for_job(
                &db,
                sr_id,
                None,
                Some("serviceAccount:joborg:ci"),
                Some(200001),
                "",
                false,
            )
            .unwrap_err(),
            Errno::EACCES
        );
        // Disabled SA rejected even when UID matches.
        db.run(
            "UPDATE service_accounts SET disabled = 1 WHERE id = 'sa:joborg:ci'",
            vec![],
        );
        assert_eq!(
            authorize_sysroot_for_job(
                &db,
                sr_id,
                None,
                Some("serviceAccount:joborg:ci"),
                Some(200002),
                "",
                false,
            )
            .unwrap_err(),
            Errno::EACCES
        );
    }

    #[test]
    fn r3_h1_digest_only_oci_claim_delete_and_org_delete() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 601, "owner");
        let owner = ApiCaller {
            uid: 601,
            username: "owner".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            create_org_db(
                &mut db,
                &owner,
                CreateOrgReq {
                    slug: "digorg".into(),
                    display_name: "Digest Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        let sr_id = "sr:digorg:default:img1";
        let gen1 = "0123456789abcdef0123456789abcdef";
        let iref = format!("registry.internal/digorg/img@sha256:{}", "e".repeat(64));
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, do_name, labels_json, created_by, created_at, generation, state) \
             VALUES(?, 'org:digorg', 'ns:digorg:default', 'img1', 'Img 1', 'oci', NULL, NULL, ?, NULL, '{}', 601, 1, ?, 'ready')",
            vec![text(sr_id), text(&iref), text(gen1)],
        );
        let sr = get_sysroot_by_id(&db, sr_id).expect("digest-only sysroot exists");
        let plan = begin_sysroot_delete(&mut db, &sr, "user:601").expect("begin delete");
        assert!(plan.tenant.is_none());
        assert!(plan.volume_id.is_none());
        assert_eq!(plan.oci_pin_tenant.as_deref(), Some("org-digorg"));
        assert_eq!(
            classify_sysroot_purge(&plan),
            SysrootPurgeTarget::DigestOciUnpin {
                tenant: "org-digorg".into()
            }
        );
        // Legacy serialized plan without `oci_pin_tenant` still derives `org-digorg` from `id`.
        let legacy_plan = CatalogDelete {
            oci_pin_tenant: None,
            ..plan
        };
        assert_eq!(
            classify_sysroot_purge(&legacy_plan),
            SysrootPurgeTarget::DigestOciUnpin {
                tenant: "org-digorg".into()
            }
        );
        finish_sysroot_delete(&mut db, &legacy_plan).unwrap();
        assert!(get_sysroot_by_id(&db, sr_id).is_none());

        // Org deletion with a digest-only OCI claim prepares a `DigestOciUnpin` plan and completes cleanly.
        let sr2_id = "sr:digorg:default:img2";
        let gen2 = "fedcba9876543210fedcba9876543210";
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, do_name, labels_json, created_by, created_at, generation, state) \
             VALUES(?, 'org:digorg', 'ns:digorg:default', 'img2', 'Img 2', 'oci', NULL, NULL, ?, NULL, '{}', 601, 2, ?, 'ready')",
            vec![text(sr2_id), text(&iref), text(gen2)],
        );
        let (org_id, slug, created_at, pending) =
            prepare_org_delete_db(&mut db, &owner, "digorg").expect("prepare org delete");
        let plans = pending.expect("one pending digest-only plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(
            classify_sysroot_purge(&plans[0]),
            SysrootPurgeTarget::DigestOciUnpin {
                tenant: "org-digorg".into()
            }
        );
        finish_sysroot_delete(&mut db, &plans[0]).unwrap();
        let fin = finalize_org_delete_db(&mut db, &org_id, &slug, created_at);
        assert_eq!(fin.status, 200, "{:?}", fin.body);
        assert!(get_org_by_slug(&db, "digorg").is_none());
    }

    #[test]
    fn r3_h4_creating_reservation_cleanup_and_deleting_transition() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 602, "owner2");
        let owner = ApiCaller {
            uid: 602,
            username: "owner2".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            create_org_db(
                &mut db,
                &owner,
                CreateOrgReq {
                    slug: "resorg".into(),
                    display_name: "Res Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        let sr_id = "sr:resorg:default:claim1";
        let gen1 = "11111111111111111111111111111111";
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, labels_json, created_by, created_at, state, fork_op, generation) \
             VALUES(?, 'org:resorg', 'ns:resorg:default', 'claim1', 'Claim 1', 'oci', 'org-resorg', 'sr_resorg_default_claim1', '{}', 602, 1, 'creating', 'op-1', ?)",
            vec![text(sr_id), text(gen1)],
        );
        // Wrong op or generation does not remove reservation.
        assert!(!delete_uncommitted_creating_reservation(&mut db, sr_id, "op-other", gen1));
        assert!(!delete_uncommitted_creating_reservation(&mut db, sr_id, "op-1", "bad-gen"));
        // Pre-commit transient failure removes uncommitted reservation cleanly (no 409 stranding).
        assert!(delete_uncommitted_creating_reservation(&mut db, sr_id, "op-1", gen1));
        assert!(sysroot_generation(&db, sr_id).is_none());

        // Post-observation reservation (with `source_revision` set) MUST NOT be deleted blindly;
        // `abort_creating_fork` transitions `creating -> deleting` for DO fence/purge recovery.
        let gen2 = "22222222222222222222222222222222";
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, labels_json, created_by, created_at, state, fork_op, source_revision, generation) \
             VALUES(?, 'org:resorg', 'ns:resorg:default', 'claim1', 'Claim 1', 'oci', 'org-resorg', 'sr_resorg_default_claim1', '{}', 602, 2, 'creating', 'op-2', 'null', ?)",
            vec![text(sr_id), text(gen2)],
        );
        assert!(!delete_uncommitted_creating_reservation(&mut db, sr_id, "op-2", gen2));
        let plan = abort_creating_fork(&mut db, sr_id, "op-2", gen2, "user:602")
            .expect("transitions creating -> deleting");
        let state_after = db
            .rows::<ConfigVal>("SELECT state AS v FROM sysroots WHERE id=?", vec![text(sr_id)])
            .pop()
            .map(|r| r.v);
        assert_eq!(state_after.as_deref(), Some("deleting"));
        assert_eq!(
            classify_sysroot_purge(&plan),
            SysrootPurgeTarget::StorageVolume {
                tenant: "org-resorg".into()
            }
        );
        finish_sysroot_delete(&mut db, &plan).unwrap();
        assert!(sysroot_generation(&db, sr_id).is_none());
    }

    #[test]
    fn r3_h13_ro_volume_ids_pins_single_volume_ro_while_sibling_stays_rw() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 603, "h13user");
        let caller = ApiCaller {
            uid: 603,
            username: "h13user".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            create_org_db(
                &mut db,
                &caller,
                CreateOrgReq {
                    slug: "h13org".into(),
                    display_name: "H13 Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        for slug in ["root", "esp"] {
            assert_eq!(
                create_sysroot_db(
                    &mut db,
                    &caller,
                    "h13org",
                    "default",
                    CreateSysrootReq {
                        slug: slug.into(),
                        display_name: slug.into(),
                        backing: SysrootBacking::Cowfs,
                        image_ref: None,
                        labels: BTreeMap::new(),
                        bootable: false,
                    },
                )
                .status,
                201
            );
        }
        let base_scope = RemoteScope {
            volumes: true,
            volume_ids: vec!["sr_h13org_default_root".into(), "sr_h13org_default_esp".into()],
            volumes_ro: false,
            ro_volume_ids: vec!["sr_h13org_default_esp".into()],
            ..Default::default()
        };

        // ESP volume listed in `ro_volume_ids` is forced strictly read-only (`admin == false`).
        let mut esp_scope = base_scope.clone();
        let esp_grant = authorize_tenant(
            &db,
            603,
            false,
            None,
            &mut esp_scope,
            None,
            Some("org-h13org"),
            false,
            TenantService::Volume {
                volume_id: Some("sr_h13org_default_esp"),
            },
        )
        .expect("esp read grant");
        assert!(esp_grant.volume_read);
        assert!(!esp_grant.volume_write);
        assert!(esp_grant.force_ro);
        assert!(!esp_grant.admin);
        assert!(esp_scope.volumes_ro);
        assert_eq!(esp_scope.volume_ids, vec!["sr_h13org_default_esp"]);
        assert_eq!(esp_scope.ro_volume_ids, vec!["sr_h13org_default_esp"]);

        // Sibling root volume stays writable.
        let mut root_scope = base_scope.clone();
        let root_grant = authorize_tenant(
            &db,
            603,
            false,
            None,
            &mut root_scope,
            None,
            Some("org-h13org"),
            false,
            TenantService::Volume {
                volume_id: Some("sr_h13org_default_root"),
            },
        )
        .expect("root rw grant");
        assert!(root_grant.volume_read);
        assert!(root_grant.volume_write);
        assert!(!root_grant.force_ro);
        assert!(!root_scope.volumes_ro);
        assert_eq!(root_scope.volume_ids, vec!["sr_h13org_default_root"]);
        assert!(root_scope.ro_volume_ids.is_empty());

        // Wildcard or traversal entries in `ro_volume_ids` fail closed (`None`).
        for bad in ["*", "../escape", "bad/id", ""] {
            let mut bad_scope = base_scope.clone();
            bad_scope.ro_volume_ids.push(bad.into());
            assert!(
                authorize_tenant(
                    &db,
                    603,
                    false,
                    None,
                    &mut bad_scope,
                    None,
                    Some("org-h13org"),
                    false,
                    TenantService::Volume {
                        volume_id: Some("sr_h13org_default_root"),
                    },
                )
                .is_none(),
                "expected rejection for invalid ro_volume_ids entry {bad:?}"
            );
        }

        // Phase 3 R5 (R4-H11): Standalone `ro_volume_ids` (even with `volumes = false` and
        // `volume_ids = []`) does NOT count as a narrow resource pin, yet still denies writes via
        // `sysroot_forced_ro` and `require_iam(..., write = true)` (R4-H5).
        let scoped_caller = |scope: RemoteScope| ApiCaller {
            uid: 603,
            username: "h13user".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(scope),
            cred: None,
        };
        let ro_only_caller = scoped_caller(RemoteScope {
            cloud_fs: true,
            volumes: false,
            ro_volume_ids: vec!["sr_h13org_default_esp".into()],
            ..Default::default()
        });
        assert!(!ro_only_caller.has_narrow_resource_pin());
        assert_eq!(
            prepare_sysroot_delete_db(&mut db, &ro_only_caller, "h13org", "default", "esp").status,
            403,
            "standalone ro_volume_ids must still deny DELETE of listed ESP sysroot"
        );

        // Phase 3 R4 H5: Mixed-scope credential with ESP in `ro_volume_ids` (and `sysroot_ro = false`)
        // MUST be blocked with 403 from deleting or mutating the ESP sysroot, while the writable
        // sibling `root` sysroot remains deletable.
        let mixed_caller = scoped_caller(base_scope.clone());
        let esp_sr = get_sysroot_by_id(&db, "sr:h13org:default:esp").unwrap();
        let root_sr = get_sysroot_by_id(&db, "sr:h13org:default:root").unwrap();
        assert!(mixed_caller.sysroot_forced_ro(&esp_sr));
        assert!(!mixed_caller.sysroot_forced_ro(&root_sr));
        assert_eq!(
            prepare_sysroot_delete_db(&mut db, &mixed_caller, "h13org", "default", "esp").status,
            403,
            "DELETE of sysroot pinned in ro_volume_ids must return 403"
        );
        // `volumes_ro = true` also blocks deleting any volume-backed sysroot.
        let vols_ro_caller = scoped_caller(RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["sr_h13org_default_root".into()],
            ..Default::default()
        });
        assert_eq!(
            prepare_sysroot_delete_db(&mut db, &vols_ro_caller, "h13org", "default", "root").status,
            403
        );
        // Sibling writable `root` volume is still deletable by the mixed-scope credential.
        assert_eq!(
            prepare_sysroot_delete_db(&mut db, &mixed_caller, "h13org", "default", "root").status,
            200
        );
    }

    #[test]
    fn r5_m20_b1_h12_claim_fork_estale_tenant_pin_and_esp_oci_union() {
        // R4-M20: retired backing volume (`source_is_catalog_volume = true`, `source_generation = ""`)
        // maps `ESTALE` to `409 catalog_backing_not_materialized`, while explicit generation stays `412`.
        assert!(is_unmaterialized_claim_fork_err(Errno::ENOENT, "", false));
        assert!(is_unmaterialized_claim_fork_err(Errno::ENOENT, "gen-1", false));
        assert!(is_unmaterialized_claim_fork_err(Errno::ESTALE, "", true));
        assert!(!is_unmaterialized_claim_fork_err(Errno::ESTALE, "gen-1", true));
        assert!(!is_unmaterialized_claim_fork_err(Errno::ESTALE, "gen-1", false));
        assert!(!is_unmaterialized_claim_fork_err(Errno::ESTALE, "", false));
        assert!(!is_unmaterialized_claim_fork_err(Errno::EBUSY, "", true));

        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 701, "r5alice");
        crate::test_sql::user(&mut db, 702, "r5outsider");
        let mk_alice = |scope: Option<RemoteScope>| ApiCaller {
            uid: 701,
            username: "r5alice".into(),
            sa_principal: None,
            session_key: None,
            scope,
            cred: None,
        };
        let alice = mk_alice(None);
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "r5org".into(),
                    display_name: "R5 Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice,
                "r5org",
                "default",
                CreateSysrootReq {
                    slug: "esp".into(),
                    display_name: "ESP".into(),
                    backing: SysrootBacking::Cowfs,
                    image_ref: None,
                    bootable: false,
                    labels: BTreeMap::new(),
                },
            )
            .status,
            201
        );
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice,
                "r5org",
                "default",
                CreateSysrootReq {
                    slug: "other".into(),
                    display_name: "Other".into(),
                    backing: SysrootBacking::Cowfs,
                    image_ref: None,
                    bootable: false,
                    labels: BTreeMap::new(),
                },
            )
            .status,
            201
        );
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice,
                "r5org",
                "default",
                CreateSysrootReq {
                    slug: "cfs".into(),
                    display_name: "CloudFS".into(),
                    backing: SysrootBacking::Cloudfs,
                    image_ref: None,
                    bootable: false,
                    labels: BTreeMap::new(),
                },
            )
            .status,
            201
        );
        let dig = "ab".repeat(32);
        let root_hex = "cd".repeat(48);
        let oci_ref = format!("official/base@sha256:{dig}");
        let (oci_catalog_id, trust_sha384, now) =
            catalog::tests::seed_verified_official_oci_ddi(&mut db, "r5-base", &oci_ref, &root_hex);
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:r5org:default:oci-root', 'org:r5org', 'ns:r5org:default', 'oci-root', 'OCI Root', 'oci', NULL, NULL, ?, '{}', 701, ?, 'ready', 'g-oci-1', ?, ?, 1)",
            vec![text(&oci_ref), int(now), text(&oci_catalog_id), text(&root_hex)],
        );

        // R4-B1: Pinned `scope.org_id` routes omitted `asked_tenant` to `org-r5org`, accepts exact
        // `org-r5org`, and fails closed on cross-tenant / empty / outsider spoofing.
        let mut pinned_reg = RemoteScope {
            org_id: Some("org:r5org".into()),
            registry_pull: true,
            registry_repos: vec!["official/base".into()],
            ..Default::default()
        };
        crate::iam::stamp_epoch(&db, &mut pinned_reg).unwrap();
        let r5_epoch = pinned_reg.policy_epoch;
        assert!(r5_epoch.is_some());
        let mut s1 = pinned_reg.clone();
        let g1 = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut s1,
            None,
            None,
            false,
            TenantService::Registry,
            now,
        )
        .expect("pinned org_id defaults to org-r5org");
        assert_eq!(g1.tenant, "org-r5org");
        for spoof in ["org-other", "u701", "", "   "] {
            let mut s_bad = pinned_reg.clone();
            assert!(
                authorize_tenant_at(
                    &db,
                    701,
                    false,
                    None,
                    &mut s_bad,
                    None,
                    Some(spoof),
                    false,
                    TenantService::Registry,
                    now,
                )
                .is_none(),
                "spoofed tenant {spoof:?} must be denied"
            );
        }
        let mut s_out = RemoteScope {
            registry_pull: true,
            ..Default::default()
        };
        assert!(
            authorize_tenant_at(
                &db,
                702,
                false,
                None,
                &mut s_out,
                None,
                Some("org-r5org"),
                false,
                TenantService::Registry,
                now,
            )
            .is_none(),
            "non-member X-OS-Tenant spoofing must be denied"
        );

        // R4-H12 + #1187: Cloud ESP + digest-only OCI merged boot scope (`cloud_fs = false`).
        let merged_scope = RemoteScope {
            org_id: Some("org:r5org".into()),
            policy_epoch: r5_epoch,
            sysroot_id: Some("sr:r5org:default:oci-root".into()),
            cloud_fs: false,
            volumes: true,
            volume_ids: vec!["sr_r5org_default_esp".into()],
            volumes_ro: true,
            registry_pull: true,
            registry_repos: vec!["official/base".into()],
            sysroot_ro: true,
            ..Default::default()
        };
        let merged_caller = mk_alice(Some(merged_scope.clone()));
        let visible_ids: Vec<String> = list_user_sysroots(&db, &merged_caller)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert!(visible_ids.contains(&"sr:r5org:default:oci-root".to_owned()), "{visible_ids:?}");
        assert!(visible_ids.contains(&"sr:r5org:default:esp".to_owned()), "{visible_ids:?}");
        assert!(!visible_ids.contains(&"sr:r5org:default:other".to_owned()), "{visible_ids:?}");
        assert!(!visible_ids.contains(&"sr:r5org:default:cfs".to_owned()), "{visible_ids:?}");

        // Companion RO Cloud ESP volume mount succeeds strictly read-only alongside pinned OCI sysroot_id.
        let mut s_esp = merged_scope.clone();
        let g_esp = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut s_esp,
            None,
            Some("org-r5org"),
            false,
            TenantService::Volume {
                volume_id: Some("sr_r5org_default_esp"),
            },
            now,
        )
        .expect("same-org RO Cloud ESP companion must pass");
        assert!(g_esp.volume_read && !g_esp.volume_write && g_esp.force_ro);

        // Raw non-sysroot org ESP volume also passes strictly RO when explicitly listed in volume_ids.
        let mut raw_esp_scope = RemoteScope {
            volume_ids: vec!["os-esp-boot-v1".into()],
            ..merged_scope.clone()
        };
        let g_raw = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut raw_esp_scope,
            None,
            Some("org-r5org"),
            false,
            TenantService::Volume {
                volume_id: Some("os-esp-boot-v1"),
            },
            now,
        )
        .expect("raw same-org RO ESP must pass");
        assert!(g_raw.volume_read && !g_raw.volume_write && g_raw.force_ro);

        // Unregistered `sr_*` volume stays rejected, and writable companion volume is rejected.
        let mut missing_sr = RemoteScope {
            volume_ids: vec!["sr_r5org_default_missing".into()],
            ..merged_scope.clone()
        };
        assert!(
            authorize_tenant_at(
                &db,
                701,
                false,
                None,
                &mut missing_sr,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_r5org_default_missing"),
                },
                now,
            )
            .is_none()
        );
        let mut rw_companion = RemoteScope {
            volumes_ro: false,
            sysroot_ro: false,
            ..merged_scope.clone()
        };
        assert!(
            authorize_tenant_at(
                &db,
                701,
                false,
                None,
                &mut rw_companion,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_r5org_default_esp"),
                },
                now,
            )
            .is_none()
        );

        // R6-H4: Companion RO volume authorization enforces live `pinned_trust_sha384` +
        // `require_trust_pin`, rejects `catalog_id = NULL` non-catalog digest claims, rejects
        // unpinned (`oci_pin_verified = 0`) claims, and rejects wildcard/writable parent attenuation!
        let mut s_pin_ok = merged_scope.clone();
        assert!(
            authorize_tenant_at_with_pin(
                &db,
                701,
                false,
                None,
                &mut s_pin_ok,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_r5org_default_esp"),
                },
                Some(&trust_sha384),
                true,
                now,
            )
            .is_some(),
            "R6-H4: matching live pinned_trust_sha384 must pass companion RO check"
        );
        // R7-H7: Same valid trust pin & scope MUST fail companion RO when `allow_companion_ro` is
        // `false` (legacy pre-R7 credential lacking `pin_provenance_v2: true`).
        let mut s_legacy_comp = merged_scope.clone();
        assert!(
            authorize_tenant_at_with_pin_opts(
                &db,
                701,
                false,
                None,
                &mut s_legacy_comp,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_r5org_default_esp"),
                },
                Some(&trust_sha384),
                true,
                false,
                now,
            )
            .is_none(),
            "R7-H7: companion RO must fail closed when allow_companion_ro == false"
        );
        let wrong_pin = "fe".repeat(48);
        for bad_pin in [None, Some(wrong_pin.as_str())] {
            let mut s_bad_pin = merged_scope.clone();
            assert!(
                authorize_tenant_at_with_pin(
                    &db,
                    701,
                    false,
                    None,
                    &mut s_bad_pin,
                    None,
                    Some("org-r5org"),
                    false,
                    TenantService::Volume {
                        volume_id: Some("sr_r5org_default_esp"),
                    },
                    bad_pin,
                    true,
                    now,
                )
                .is_none(),
                "R6-H4: missing or mismatched trust pin must fail closed on companion RO volume"
            );
        }
        // Unpinned / quarantined digest claim fails closed on companion RO check!
        db.run(
            "UPDATE sysroots SET oci_pin_verified = 0 WHERE id = 'sr:r5org:default:oci-root'",
            vec![],
        );
        let mut s_unpinned = merged_scope.clone();
        assert!(
            authorize_tenant_at_with_pin(
                &db,
                701,
                false,
                None,
                &mut s_unpinned,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_r5org_default_esp"),
                },
                Some(&trust_sha384),
                true,
                now,
            )
            .is_none(),
            "R6-H4: oci_pin_verified=0 claim must fail closed on companion RO volume"
        );
        db.run(
            "UPDATE sysroots SET oci_pin_verified = 1 WHERE id = 'sr:r5org:default:oci-root'",
            vec![],
        );
        // Non-catalog (`catalog_id = NULL`) digest claim MUST also fail closed!
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:r5org:default:oci-nocat', 'org:r5org', 'ns:r5org:default', 'oci-nocat', 'NoCat', 'oci', NULL, NULL, ?, '{}', 701, ?, 'ready', 'g-nocat', NULL, ?, 1)",
            vec![text(&oci_ref), int(now), text(&root_hex)],
        );
        let mut s_nocat = RemoteScope {
            sysroot_id: Some("sr:r5org:default:oci-nocat".into()),
            ..merged_scope.clone()
        };
        assert!(
            authorize_tenant_at_with_pin(
                &db,
                701,
                false,
                None,
                &mut s_nocat,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_r5org_default_esp"),
                },
                Some(&trust_sha384),
                true,
                now,
            )
            .is_none(),
            "R6-H4: catalog_id=NULL digest OCI claim must fail closed on companion RO volume"
        );

        // Unpinned `sysroot_id: None` with `registry_pull` + repo match also admits OCI claim.
        let repo_caller = mk_alice(Some(RemoteScope {
            org_id: Some("org:r5org".into()),
            policy_epoch: r5_epoch,
            cloud_fs: false,
            volumes: true,
            volume_ids: vec!["sr_r5org_default_esp".into()],
            volumes_ro: true,
            registry_pull: true,
            registry_repos: vec!["official/base".into()],
            sysroot_ro: true,
            ..Default::default()
        }));
        let repo_ids: Vec<String> = list_user_sysroots(&db, &repo_caller)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert!(repo_ids.contains(&"sr:r5org:default:oci-root".to_owned()), "{repo_ids:?}");
        assert!(!repo_ids.contains(&"sr:r5org:default:cfs".to_owned()), "{repo_ids:?}");

        // Phase 3 R6 (R5-H10): Real Stage 1 derived RO single-volume child scope via
        // `RemoteScope::attenuate` (drops `registry_pull` to `false` while keeping `org_id` and
        // digest-only OCI `sysroot_id`) MUST authorize Cloud ESP reopen strictly read-only!
        use os_net_policy::RemoteScopeExt;
        let stage1_parent = RemoteScope {
            org_id: Some("org:r5org".into()),
            policy_epoch: r5_epoch,
            sysroot_id: Some("sr:r5org:default:oci-root".into()),
            cloud_fs: false,
            volumes: true,
            volume_ids: vec!["sr_r5org_default_esp".into()],
            volumes_ro: true,
            registry_pull: true,
            registry_repos: vec!["official/base".into()],
            sysroot_ro: true,
            ..Default::default()
        };
        let child_req = RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["sr_r5org_default_esp".into()],
            ..Default::default()
        };
        let mut derived_esp = stage1_parent.attenuate(&child_req);
        assert!(!derived_esp.registry_pull);
        assert_eq!(
            derived_esp.sysroot_id.as_deref(),
            Some("sr:r5org:default:oci-root")
        );
        let g_derived = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut derived_esp,
            None,
            Some("org-r5org"),
            false,
            TenantService::Volume {
                volume_id: Some("sr_r5org_default_esp"),
            },
            now,
        )
        .expect("R5-H10: Stage 1 attenuated RO single-volume ESP child scope must succeed");
        assert!(g_derived.volume_read && !g_derived.volume_write && g_derived.force_ro);

        // Same for `ro_volume_ids`-only (without `volumes_ro`) on derived child scope.
        let mut derived_ro_list = RemoteScope {
            org_id: Some("org:r5org".into()),
            policy_epoch: r5_epoch,
            sysroot_id: Some("sr:r5org:default:oci-root".into()),
            volumes: true,
            volumes_ro: false,
            volume_ids: vec!["sr_r5org_default_esp".into()],
            ro_volume_ids: vec!["sr_r5org_default_esp".into()],
            registry_pull: false,
            ..Default::default()
        };
        let g_ro_list = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut derived_ro_list,
            None,
            Some("org-r5org"),
            false,
            TenantService::Volume {
                volume_id: Some("sr_r5org_default_esp"),
            },
            now,
        )
        .expect("R5-H10: ro_volume_ids-protected child scope without registry_pull must succeed RO");
        assert!(g_ro_list.volume_read && !g_ro_list.volume_write && g_ro_list.force_ro);

        // Derived raw non-sysroot org ESP child without `registry_pull` also succeeds RO.
        let raw_parent = RemoteScope {
            volume_ids: vec!["os-esp-boot-v1".into()],
            ..stage1_parent.clone()
        };
        let mut derived_raw = raw_parent.attenuate(&RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["os-esp-boot-v1".into()],
            ..Default::default()
        });
        assert!(!derived_raw.registry_pull);
        let g_derived_raw = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut derived_raw,
            None,
            Some("org-r5org"),
            false,
            TenantService::Volume {
                volume_id: Some("os-esp-boot-v1"),
            },
            now,
        )
        .expect("R5-H10: attenuated raw same-org RO ESP child must succeed");
        assert!(g_derived_raw.volume_read && !g_derived_raw.volume_write && g_derived_raw.force_ro);

        // R5-M7: Namespace-pinned companion ESP succeeds when BOTH claim and ESP are in the pinned
        // namespace, and fails for raw org-level volumes or wrong namespace!
        let mut ns_esp = RemoteScope {
            namespace_id: Some("ns:r5org:default".into()),
            ..stage1_parent.attenuate(&child_req)
        };
        let g_ns = authorize_tenant_at(
            &db,
            701,
            false,
            None,
            &mut ns_esp,
            None,
            Some("org-r5org"),
            false,
            TenantService::Volume {
                volume_id: Some("sr_r5org_default_esp"),
            },
            now,
        )
        .expect("R5-M7: namespace-pinned companion ESP in same namespace must pass");
        assert!(g_ns.volume_read && !g_ns.volume_write && g_ns.force_ro);
        let mut ns_raw = RemoteScope {
            namespace_id: Some("ns:r5org:default".into()),
            ..raw_parent.attenuate(&RemoteScope {
                volumes: true,
                volumes_ro: true,
                volume_ids: vec!["os-esp-boot-v1".into()],
                ..Default::default()
            })
        };
        assert!(
            authorize_tenant_at(
                &db,
                701,
                false,
                None,
                &mut ns_raw,
                None,
                Some("org-r5org"),
                false,
                TenantService::Volume {
                    volume_id: Some("os-esp-boot-v1"),
                },
                now,
            )
            .is_none(),
            "R5-M7: namespace-pinned scope must not admit raw org-level volume outside namespace"
        );
        let ns_caller = mk_alice(Some(RemoteScope {
            namespace_id: Some("ns:r5org:default".into()),
            ..stage1_parent.clone()
        }));
        let ns_visible: Vec<String> = list_user_sysroots(&db, &ns_caller)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert!(ns_visible.contains(&"sr:r5org:default:esp".to_owned()), "{ns_visible:?}");
        assert!(ns_visible.contains(&"sr:r5org:default:oci-root".to_owned()), "{ns_visible:?}");

        // Phase 3 R6 (R5-H7): `registry_pull` digest-root exception is READ-ONLY — must NOT widen
        // `scope_matches_sysroot_write`, DELETE, or `require_iam(..., write = true)` when
        // `scope.volume_ids` is non-empty and `cloud_fs == false`!
        let rw_pull_scope = RemoteScope {
            org_id: Some("org:r5org".into()),
            policy_epoch: r5_epoch,
            cloud_fs: false,
            volumes: true,
            volume_ids: vec!["sr_r5org_default_esp".into()],
            volumes_ro: false,
            registry_pull: true,
            registry_repos: vec!["official/base".into()],
            sysroot_ro: false,
            ..Default::default()
        };
        let oci_sr = get_sysroot_by_id(&db, "sr:r5org:default:oci-root").unwrap();
        assert!(scope_matches_sysroot_read(&rw_pull_scope, &oci_sr));
        assert!(
            !scope_matches_sysroot_write(&rw_pull_scope, &oci_sr),
            "R5-H7: registry_pull exception must NEVER apply to write/mutation checks"
        );
        let rw_pull_caller = mk_alice(Some(rw_pull_scope));
        assert!(
            crate::iam::require_iam(
                &db,
                "org:r5org",
                "r5org",
                "sr:r5org:default:oci-root",
                &rw_pull_caller,
                "sysroot.roots.list",
                false,
            )
            .is_ok(),
            "R5-H7: read-only IAM check must still admit digest-only claim"
        );
        assert_eq!(
            crate::iam::require_iam(
                &db,
                "org:r5org",
                "r5org",
                "sr:r5org:default:oci-root",
                &rw_pull_caller,
                "sysroot.roots.mount_rw",
                true,
            )
            .unwrap_err()
            .status,
            403,
            "R5-H7: write IAM check must deny digest-only claim admitted only via registry_pull"
        );
        assert_eq!(
            prepare_sysroot_delete_db(&mut db, &rw_pull_caller, "r5org", "default", "oci-root")
                .status,
            403,
            "R5-H7: DELETE of digest-only claim must deny when volume_ids is non-empty"
        );

        // Phase 3 R6 (R5-H5 + R5-H6): Chained attenuation (`[esp, other]` -> `[other]` ->
        // `volumes: false` control-only) preserves `ro_volume_ids: ["sr_r5org_default_esp"]`,
        // AND `prepare_org_delete_db` rejects deleting `r5org` with 403 `EROFS` WITHOUT touching
        // any sysroot in the org!
        let mixed_owner = RemoteScope {
            org_id: Some("org:r5org".into()),
            cloud_fs: true,
            volumes: true,
            volume_ids: vec![
                "sr_r5org_default_esp".into(),
                "sr_r5org_default_other".into(),
            ],
            ro_volume_ids: vec!["sr_r5org_default_esp".into()],
            policy_epoch: r5_epoch,
            ..Default::default()
        };
        let narrowed_sibling = mixed_owner.attenuate(&RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["sr_r5org_default_other".into()],
            ..Default::default()
        });
        assert_eq!(
            narrowed_sibling.ro_volume_ids,
            vec!["sr_r5org_default_esp"]
        );
        let control_only = narrowed_sibling.attenuate(&RemoteScope {
            cloud_fs: true,
            ..Default::default()
        });
        assert!(!control_only.volumes);
        assert!(control_only.volume_ids.is_empty());
        assert_eq!(control_only.ro_volume_ids, vec!["sr_r5org_default_esp"]);
        let ctrl_caller = mk_alice(Some(control_only));
        assert!(!ctrl_caller.has_narrow_resource_pin());
        let org_del_err = prepare_org_delete_db(&mut db, &ctrl_caller, "r5org")
            .err()
            .expect("R5-H6: org deletion cascade must reject standalone ro_volume_ids");
        assert_eq!(org_del_err.status, 403);
        assert_eq!(org_del_err.body["error"], json!("EROFS"));
        // Verify ZERO sysroots transitioned to `deleting` during rejected org-delete preflight!
        let deleting_cnt: i64 = db
            .rows::<serde_json::Value>(
                "SELECT COUNT(*) n FROM sysroots WHERE org_id='org:r5org' AND state='deleting'",
                vec![],
            )[0]["n"]
            .as_i64()
            .unwrap();
        assert_eq!(deleting_cnt, 0, "R5-H6: rejected preflight must not mutate any sysroot");
    }
}
