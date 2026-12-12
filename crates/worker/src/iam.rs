//! GCP-Style IAM Engine, Governed Tags, Safe Conditions, Explicit Deny,
//! Hybrid Epoch Revocation, and OS Login POSIX NSS (`#116` Track B Phase B2).
//!
//! Stored in the primary `OsAuthority` (`"filesystem"`) Durable Object SQLite alongside
//! `tenancy` tables, using idempotent `CREATE TABLE IF NOT EXISTS`.
use crate::{
    api::{self, Reply},
    auth,
    creds::{self, Credential},
    db::{Db, int, text},
    tenancy::{
        ApiCaller, clean_display_name, get_namespace, get_org_by_slug, get_sysroot_by_id,
        get_sysroot_by_slug, list_org_groups, list_org_members, member_role,
        resolve_api_caller_checked,
    },
};
use abi::{
    auth_v2::RemoteScope,
    sysroot::{OrgRole, valid_slug},
};
use os_cloud_iam::{
    iam::{
        BindTagReq, CreateCustomRoleReq, CreateIamBindingReq, CreateIamDenyPolicyReq,
        CreateTagKeyReq, CreateTagValueReq, CustomRoleRecord, IamBindingRecord, IamCondition,
        IamDenyPolicyRecord, IamDenyRule, IamEvalInput, IamExplainResult, MAX_DENY_PERMISSIONS,
        MAX_DENY_PRINCIPALS, MAX_DENY_RULES_PER_POLICY, MAX_DESCRIPTION_LEN, MAX_ROLE_PERMISSIONS,
        MAX_TITLE_LEN, NssGroupEntry, NssPasswdEntry, OsLoginNssResp, OsLoginProfileRecord,
        ROLE_OWNER, RoleDescriptor, SysrootPosixConfig, TagBindingRecord, TagKeyRecord,
        TagValueRecord, TestIamReq, UnbindTagReq, UpdateCustomRoleReq, UpdateOsLoginReq,
        UpdateSysrootPosixReq, canonicalize_principal, checked_oslogin_group_gid,
        checked_oslogin_posix_uid, custom_role_id_for, deny_permission_matches, evaluate_iam,
        org_role_to_iam_role, predefined_role_permissions, predefined_roles,
        resolve_effective_tags, tag_key_id_for, tag_value_id_for, valid_deny_permission_pattern,
        valid_fs_group, valid_oslogin_posix_username, valid_permission, valid_resource_id_for_org,
        valid_role_id_for_org, valid_tag_short_name, valid_username_seg,
    },
    identity::MAX_JWKS_BYTES,
};
use os_core::permissions::{Store, is_guest_id};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use worker::*;

/// Create Phase B2 IAM, Governed Tag, Policy Epoch, and OS Login tables idempotently
/// (preserving `SCHEMA_VERSION = "11"`).
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS org_policy_epochs(org_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS tag_keys(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, short_name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, short_name))",
    "CREATE INDEX IF NOT EXISTS tag_keys_org ON tag_keys(org_id)",
    "CREATE TABLE IF NOT EXISTS tag_values(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, key_id TEXT NOT NULL, short_name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(key_id, short_name))",
    "CREATE INDEX IF NOT EXISTS tag_values_key ON tag_values(key_id)",
    "CREATE TABLE IF NOT EXISTS tag_bindings(resource_id TEXT NOT NULL, org_id TEXT NOT NULL, key_id TEXT NOT NULL, value_id TEXT NOT NULL, bound_by INTEGER NOT NULL, bound_at INTEGER NOT NULL, PRIMARY KEY(resource_id, key_id))",
    "CREATE INDEX IF NOT EXISTS tag_bindings_org ON tag_bindings(org_id)",
    "CREATE TABLE IF NOT EXISTS iam_custom_roles(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', permissions_json TEXT NOT NULL, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
    "CREATE INDEX IF NOT EXISTS iam_custom_roles_org ON iam_custom_roles(org_id)",
    "CREATE TABLE IF NOT EXISTS iam_bindings(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, resource_id TEXT NOT NULL, role TEXT NOT NULL, principal TEXT NOT NULL, condition_json TEXT, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS iam_bindings_org ON iam_bindings(org_id, resource_id)",
    "CREATE TABLE IF NOT EXISTS iam_deny_policies(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, resource_id TEXT NOT NULL, display_name TEXT NOT NULL, rules_json TEXT NOT NULL, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS iam_deny_policies_org ON iam_deny_policies(org_id, resource_id)",
    "CREATE TABLE IF NOT EXISTS os_login_profiles(uid INTEGER PRIMARY KEY, posix_uid INTEGER NOT NULL UNIQUE, posix_gid INTEGER NOT NULL, posix_username TEXT NOT NULL UNIQUE, home_dir TEXT NOT NULL, shell TEXT NOT NULL, updated_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS sysroot_posix_config(sysroot_id TEXT PRIMARY KEY, root_squash INTEGER NOT NULL DEFAULT 1, fs_group INTEGER)",
];

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Policy Epochs & Hybrid Active Revocation
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EpochRow {
    epoch: u64,
}

pub fn org_policy_epoch(db: &Db, org_id: &str) -> u64 {
    db.rows::<EpochRow>(
        "SELECT epoch FROM org_policy_epochs WHERE org_id = ?",
        vec![text(org_id)],
    )
    .pop()
    .map(|r| r.epoch)
    .unwrap_or(1)
}

pub fn bump_policy_epoch(db: &mut Db, org_id: &str) -> u64 {
    let next = org_policy_epoch(db, org_id).saturating_add(1);
    let now = auth::now();
    db.run(
        "INSERT INTO org_policy_epochs(org_id, epoch, updated_at) VALUES(?, ?, ?) \
         ON CONFLICT(org_id) DO UPDATE SET epoch = excluded.epoch, updated_at = excluded.updated_at",
        vec![text(org_id), int(next), int(now)],
    );
    next
}

fn live_epoch(db: &Db, org_id: &str) -> Option<u64> {
    db.rows::<EpochRow>(
        "SELECT COALESCE(p.epoch,1) AS epoch FROM orgs o LEFT JOIN org_policy_epochs p ON p.org_id=o.id WHERE o.id=?",
        vec![text(org_id)],
    ).pop().map(|row| row.epoch)
}

pub fn check_scope_policy_epoch(db: &Db, scope: &RemoteScope) -> bool {
    match scope.org_id.as_deref() {
        Some(org) => scope.policy_epoch.is_some() && scope.policy_epoch == live_epoch(db, org),
        None => scope.policy_epoch.is_none(),
    }
}

pub(crate) fn stamp_epoch(db: &Db, scope: &mut RemoteScope) -> std::result::Result<(), abi::Errno> {
    scope.policy_epoch = match scope.org_id.as_deref() {
        Some(org) => Some(live_epoch(db, org).ok_or(abi::Errno::EACCES)?),
        None => None,
    };
    Ok(())
}

/// Actively revoke any live `ServiceAuth v2` credentials pinned to `org_id` whose compiled
/// `policy_epoch` is strictly older than `min_epoch` (optionally filtered to a single `uid`).
pub fn revoke_stale_org_credentials(
    db: &mut Db,
    org_id: &str,
    min_epoch: u64,
    only_uid: Option<u32>,
) -> usize {
    let rows = if let Some(u) = only_uid {
        db.rows::<Credential>(
            &format!(
                "SELECT {} FROM credentials WHERE uid = ?",
                creds::columns()
            ),
            vec![int(u)],
        )
    } else {
        db.rows::<Credential>(
            &format!("SELECT {} FROM credentials", creds::columns()),
            vec![],
        )
    };
    let mut revoked = 0usize;
    for cred in rows {
        let Some(scope) = cred.scope() else {
            continue;
        };
        if scope.org_id.as_deref() != Some(org_id) {
            continue;
        }
        if scope.policy_epoch.unwrap_or(0) < min_epoch {
            db.revoke(&cred.ns, &cred.token);
            revoked += 1;
        }
    }
    revoked
}

// ---------------------------------------------------------------------------
// Database Readers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CustomRoleRow {
    id: String,
    org_id: String,
    slug: String,
    title: String,
    description: String,
    permissions_json: String,
    created_by: u32,
    created_at: u64,
}

impl From<CustomRoleRow> for CustomRoleRecord {
    fn from(r: CustomRoleRow) -> Self {
        let permissions: Vec<String> =
            serde_json::from_str(&r.permissions_json).unwrap_or_default();
        Self {
            id: r.id,
            org_id: r.org_id,
            slug: r.slug,
            title: r.title,
            description: r.description,
            permissions,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

pub fn list_custom_roles(db: &Db, org_id: &str) -> Vec<CustomRoleRecord> {
    db.rows::<CustomRoleRow>(
        "SELECT id, org_id, slug, title, description, permissions_json, created_by, created_at \
         FROM iam_custom_roles WHERE org_id = ? ORDER BY slug",
        vec![text(org_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

pub fn get_custom_role_by_slug(db: &Db, org_id: &str, slug: &str) -> Option<CustomRoleRecord> {
    db.rows::<CustomRoleRow>(
        "SELECT id, org_id, slug, title, description, permissions_json, created_by, created_at \
         FROM iam_custom_roles WHERE org_id = ? AND slug = ?",
        vec![text(org_id), text(slug)],
    )
    .pop()
    .map(Into::into)
}

#[derive(Deserialize)]
struct TagKeyRow {
    id: String,
    org_id: String,
    short_name: String,
    description: String,
    created_by: u32,
    created_at: u64,
}

#[derive(Deserialize)]
struct TagValueRow {
    id: String,
    org_id: String,
    key_id: String,
    key_short_name: String,
    short_name: String,
    description: String,
    created_by: u32,
    created_at: u64,
}

#[derive(Deserialize)]
struct TagBindingRow {
    resource_id: String,
    org_id: String,
    key_id: String,
    key_short_name: String,
    value_id: String,
    value_short_name: String,
    bound_by: u32,
    bound_at: u64,
}

pub fn list_tag_keys(db: &Db, org_id: &str) -> Vec<TagKeyRecord> {
    db.rows::<TagKeyRow>(
        "SELECT id, org_id, short_name, description, created_by, created_at \
         FROM tag_keys WHERE org_id = ? ORDER BY short_name",
        vec![text(org_id)],
    )
    .into_iter()
    .map(|r| TagKeyRecord {
        id: r.id,
        org_id: r.org_id,
        short_name: r.short_name,
        description: r.description,
        created_by: r.created_by,
        created_at: r.created_at,
    })
    .collect()
}

pub fn list_tag_values(db: &Db, org_id: &str) -> Vec<TagValueRecord> {
    db.rows::<TagValueRow>(
        "SELECT v.id, v.org_id, v.key_id, k.short_name AS key_short_name, \
         v.short_name, v.description, v.created_by, v.created_at \
         FROM tag_values v JOIN tag_keys k ON k.id = v.key_id \
         WHERE v.org_id = ? ORDER BY k.short_name, v.short_name",
        vec![text(org_id)],
    )
    .into_iter()
    .map(|r| TagValueRecord {
        id: r.id,
        org_id: r.org_id,
        key_id: r.key_id,
        key_short_name: r.key_short_name,
        short_name: r.short_name,
        description: r.description,
        created_by: r.created_by,
        created_at: r.created_at,
    })
    .collect()
}

pub fn list_org_tag_bindings(db: &Db, org_id: &str) -> Vec<TagBindingRecord> {
    db.rows::<TagBindingRow>(
        "SELECT b.resource_id, b.org_id, b.key_id, k.short_name AS key_short_name, \
         b.value_id, v.short_name AS value_short_name, b.bound_by, b.bound_at \
         FROM tag_bindings b \
         JOIN tag_keys k ON k.id = b.key_id \
         JOIN tag_values v ON v.id = b.value_id \
         WHERE b.org_id = ? ORDER BY b.resource_id, k.short_name",
        vec![text(org_id)],
    )
    .into_iter()
    .map(|r| TagBindingRecord {
        resource_id: r.resource_id,
        org_id: r.org_id,
        key_id: r.key_id,
        key_short_name: r.key_short_name,
        value_id: r.value_id,
        value_short_name: r.value_short_name,
        bound_by: r.bound_by,
        bound_at: r.bound_at,
    })
    .collect()
}

/// Delete a governed tag key (and cascading values/bindings), bumping `policy_epoch`, revoking
/// stale org credentials, and enqueuing durable volume key revocations wherever conditional volume
/// access transitioned `allowed -> denied` (H3).
fn delete_tag_key_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    key_id: &str,
) -> (u64, usize, Option<String>) {
    let before_snap = crate::tenancy::snapshot_org_volume_access(
        db,
        org_id,
        org_slug,
        None,
        &["*".to_owned()],
    );
    db.run("DELETE FROM tag_bindings WHERE key_id = ?", vec![text(key_id)]);
    db.run("DELETE FROM tag_values WHERE key_id = ?", vec![text(key_id)]);
    db.run("DELETE FROM tag_keys WHERE id = ?", vec![text(key_id)]);
    let epoch = bump_policy_epoch(db, org_id);
    let revoked = revoke_stale_org_credentials(db, org_id, epoch, None);
    let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
    let drain = (!lost.is_empty()).then(|| os_cloud_iam::tenancy::org_tenant_name(org_slug));
    (epoch, revoked, drain)
}

/// Delete a governed tag value (and cascading bindings) with atomic H3 volume revocation snapshot.
fn delete_tag_value_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    val_id: &str,
) -> (u64, usize, Option<String>) {
    let before_snap = crate::tenancy::snapshot_org_volume_access(
        db,
        org_id,
        org_slug,
        None,
        &["*".to_owned()],
    );
    db.run("DELETE FROM tag_bindings WHERE value_id = ?", vec![text(val_id)]);
    db.run("DELETE FROM tag_values WHERE id = ?", vec![text(val_id)]);
    let epoch = bump_policy_epoch(db, org_id);
    let revoked = revoke_stale_org_credentials(db, org_id, epoch, None);
    let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
    let drain = (!lost.is_empty()).then(|| os_cloud_iam::tenancy::org_tenant_name(org_slug));
    (epoch, revoked, drain)
}

/// Bind or update a governed tag value on `resource_id` with atomic H3 volume revocation snapshot
/// (covers both updating a tag away from an allow-condition value and binding a deny-condition tag).
#[allow(clippy::too_many_arguments)]
fn bind_tag_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    key_id: &str,
    val_id: &str,
    bound_by: u32,
    now: u64,
) -> (u64, usize, Option<String>) {
    let before_snap = crate::tenancy::snapshot_org_volume_access(
        db,
        org_id,
        org_slug,
        Some(resource_id),
        &["*".to_owned()],
    );
    db.run(
        "INSERT INTO tag_bindings(resource_id, org_id, key_id, value_id, bound_by, bound_at) \
         VALUES(?, ?, ?, ?, ?, ?) \
         ON CONFLICT(resource_id, key_id) DO UPDATE SET value_id = excluded.value_id, bound_by = excluded.bound_by, bound_at = excluded.bound_at",
        vec![
            text(resource_id),
            text(org_id),
            text(key_id),
            text(val_id),
            int(bound_by),
            int(now),
        ],
    );
    let epoch = bump_policy_epoch(db, org_id);
    let revoked = revoke_stale_org_credentials(db, org_id, epoch, None);
    let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
    let drain = (!lost.is_empty()).then(|| os_cloud_iam::tenancy::org_tenant_name(org_slug));
    (epoch, revoked, drain)
}

/// Unbind a governed tag key from `resource_id` with atomic H3 volume revocation snapshot.
fn unbind_tag_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    key_id: &str,
) -> (u64, usize, Option<String>) {
    let before_snap = crate::tenancy::snapshot_org_volume_access(
        db,
        org_id,
        org_slug,
        Some(resource_id),
        &["*".to_owned()],
    );
    db.run(
        "DELETE FROM tag_bindings WHERE resource_id = ? AND key_id = ?",
        vec![text(resource_id), text(key_id)],
    );
    let epoch = bump_policy_epoch(db, org_id);
    let revoked = revoke_stale_org_credentials(db, org_id, epoch, None);
    let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
    let drain = (!lost.is_empty()).then(|| os_cloud_iam::tenancy::org_tenant_name(org_slug));
    (epoch, revoked, drain)
}

#[derive(Deserialize)]
struct BindingRow {
    id: String,
    org_id: String,
    resource_id: String,
    role: String,
    principal: String,
    condition_json: Option<String>,
    created_by: u32,
    created_at: u64,
}

impl From<BindingRow> for IamBindingRecord {
    fn from(r: BindingRow) -> Self {
        // M5: Fail closed if persisted `condition_json` fails to deserialize (NEVER drop a
        // corrupt condition into an unconditional Allow!).
        let condition = r.condition_json.as_deref().map(|s| {
            serde_json::from_str::<IamCondition>(s).unwrap_or_else(|_| IamCondition {
                title: "corrupt-condition-fail-closed".into(),
                description: "persisted condition_json failed to deserialize".into(),
                expression: "false".into(),
            })
        });
        Self {
            id: r.id,
            org_id: r.org_id,
            resource_id: r.resource_id,
            role: r.role,
            principal: r.principal,
            condition,
            synthetic: false,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

pub fn list_explicit_bindings(db: &Db, org_id: &str) -> Vec<IamBindingRecord> {
    db.rows::<BindingRow>(
        "SELECT id, org_id, resource_id, role, principal, condition_json, created_by, created_at \
         FROM iam_bindings WHERE org_id = ? ORDER BY created_at, id",
        vec![text(org_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

pub fn synthetic_member_bindings(db: &Db, org_id: &str) -> Vec<IamBindingRecord> {
    list_org_members(db, org_id)
        .into_iter()
        .map(|m| IamBindingRecord {
            id: format!("member:{org_id}:{}", m.uid),
            org_id: org_id.to_owned(),
            resource_id: org_id.to_owned(),
            role: org_role_to_iam_role(m.role).to_owned(),
            principal: format!("user:{}", m.username),
            condition: None,
            synthetic: true,
            created_by: 0,
            created_at: m.joined_at,
        })
        .collect()
}

pub fn all_org_bindings(db: &Db, org_id: &str) -> Vec<IamBindingRecord> {
    let mut out = synthetic_member_bindings(db, org_id);
    out.extend(list_explicit_bindings(db, org_id));
    out
}

#[derive(Deserialize)]
struct DenyPolicyRow {
    id: String,
    org_id: String,
    resource_id: String,
    display_name: String,
    rules_json: String,
    created_by: u32,
    created_at: u64,
}

impl From<DenyPolicyRow> for IamDenyPolicyRecord {
    fn from(r: DenyPolicyRow) -> Self {
        // M5: Fail closed if persisted `rules_json` fails to deserialize (NEVER silently drop a
        // corrupt Explicit Deny policy into an empty rule set!).
        let rules: Vec<IamDenyRule> = serde_json::from_str(&r.rules_json).unwrap_or_else(|_| {
            vec![IamDenyRule {
                denied_principals: vec!["allUsers".into(), "allOrgMembers".into()],
                exception_principals: Vec::new(),
                denied_permissions: vec!["*".into()],
                condition: Some(IamCondition {
                    title: "corrupt-deny-policy-fail-closed".into(),
                    description: "persisted rules_json failed to deserialize".into(),
                    expression: "corrupt_deny_rules_json".into(),
                }),
            }]
        });
        Self {
            id: r.id,
            org_id: r.org_id,
            resource_id: r.resource_id,
            display_name: r.display_name,
            rules,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

pub fn list_deny_policies(db: &Db, org_id: &str) -> Vec<IamDenyPolicyRecord> {
    db.rows::<DenyPolicyRow>(
        "SELECT id, org_id, resource_id, display_name, rules_json, created_by, created_at \
         FROM iam_deny_policies WHERE org_id = ? ORDER BY created_at, id",
        vec![text(org_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

// ---------------------------------------------------------------------------
// Principal Resolution & Live Permission Evaluation
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct GroupSlugRow {
    slug: String,
}

#[derive(Deserialize)]
struct GroupRowIdRow {
    rowid: u64,
}

#[derive(Deserialize)]
struct GroupWithRowId {
    rowid: u64,
    id: String,
    slug: String,
}

pub fn caller_org_group_slugs(db: &Db, org_id: &str, uid: u32) -> Vec<String> {
    db.rows::<GroupSlugRow>(
        "SELECT DISTINCT g.slug FROM org_groups g \
         JOIN org_group_members gm ON gm.group_id = g.id \
         WHERE g.org_id = ? AND gm.uid = ? ORDER BY g.slug",
        vec![text(org_id), int(uid)],
    )
    .into_iter()
    .map(|r| r.slug)
    .collect()
}

pub fn caller_org_group_gids(db: &Db, org_id: &str, uid: u32) -> Vec<u32> {
    db.rows::<GroupRowIdRow>(
        "SELECT DISTINCT g.gid_seq AS rowid FROM org_groups g \
         JOIN org_group_members gm ON gm.group_id = g.id \
         WHERE g.org_id = ? AND gm.uid = ? ORDER BY g.gid_seq",
        vec![text(org_id), int(uid)],
    )
    .into_iter()
    .filter_map(|r| checked_oslogin_group_gid(r.rowid))
    .collect()
}

pub fn caller_principals_in_org(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    uid: u32,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if is_guest_id(uid) {
        return set;
    }
    let uname = db.username(uid);
    set.insert(format!("user:{uname}"));
    for gslug in caller_org_group_slugs(db, org_id, uid) {
        set.insert(format!("group:{org_slug}:{gslug}"));
    }
    if member_role(db, org_id, uid).is_some() {
        set.insert("allOrgMembers".into());
    }
    set.insert("allUsers".into());
    set
}

/// True when `uid` is either in `org_members` for `org_id` OR holds any explicit IAM binding in `org_id`.
pub fn user_has_any_org_access(db: &Db, org_id: &str, org_slug: &str, uid: u32) -> bool {
    if is_guest_id(uid) {
        return false;
    }
    if member_role(db, org_id, uid).is_some() {
        return true;
    }
    let principals = caller_principals_in_org(db, org_id, org_slug, uid);
    list_explicit_bindings(db, org_id)
        .iter()
        .any(|b| principals.contains(&b.principal))
}

pub(crate) fn actor_has_org_access(db: &Db, org_id: &str, slug: &str, caller: &ApiCaller) -> bool {
    if caller.machine_credential() {
        return false;
    }
    match caller.sa_principal.as_deref() {
        Some(sa) => list_explicit_bindings(db, org_id)
            .iter()
            .any(|b| b.principal == sa || b.principal == "allUsers"),
        None => user_has_any_org_access(db, org_id, slug, caller.uid),
    }
}

/// Evaluate live IAM authorization for `uid` on `resource_id` inside `org_id`.
#[allow(clippy::too_many_arguments)]
pub fn check_permission(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    resource_kind: Option<&str>,
    backing: Option<&str>,
    uid: u32,
    permission: &str,
) -> IamExplainResult {
    let principals = caller_principals_in_org(db, org_id, org_slug, uid);
    check_permission_for_principals(
        db,
        org_id,
        resource_id,
        resource_kind,
        backing,
        &principals,
        permission,
    )
}

/// Evaluate live IAM authorization for either a human user (`uid`) or a Service Account (`sa_principal`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_permission_actor(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    resource_kind: Option<&str>,
    backing: Option<&str>,
    caller: &ApiCaller,
    permission: &str,
) -> IamExplainResult {
    if caller.machine_credential() {
        return check_permission_for_principals(
            db,
            org_id,
            resource_id,
            resource_kind,
            backing,
            &BTreeSet::new(),
            permission,
        );
    }
    check_tenant_permission(
        db,
        org_id,
        org_slug,
        resource_id,
        resource_kind,
        backing,
        caller.uid,
        caller.sa_principal.as_deref(),
        permission,
    )
}

/// Intersect the enrolled service scope with the live IAM ceiling for a tenant gateway.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors check_permission's resource tuple plus the optional SA principal"
)]
pub(crate) fn check_tenant_permission(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    resource_kind: Option<&str>,
    backing: Option<&str>,
    uid: u32,
    sa_principal: Option<&str>,
    permission: &str,
) -> IamExplainResult {
    if let Some(sa_p) = sa_principal {
        let principals = BTreeSet::from([sa_p.to_owned(), "allUsers".to_owned()]);
        return check_permission_for_principals(
            db,
            org_id,
            resource_id,
            resource_kind,
            backing,
            &principals,
            permission,
        );
    }
    check_permission(
        db,
        org_id,
        org_slug,
        resource_id,
        resource_kind,
        backing,
        uid,
        permission,
    )
}

pub fn check_permission_for_principals(
    db: &Db,
    org_id: &str,
    resource_id: &str,
    resource_kind: Option<&str>,
    backing: Option<&str>,
    principals: &BTreeSet<String>,
    permission: &str,
) -> IamExplainResult {
    let bindings = all_org_bindings(db, org_id);
    let deny_policies = list_deny_policies(db, org_id);
    let custom_roles = list_custom_roles(db, org_id);
    let tag_bindings = list_org_tag_bindings(db, org_id);
    let policy_epoch = org_policy_epoch(db, org_id);
    evaluate_iam(&IamEvalInput {
        resource_id,
        resource_kind,
        backing,
        permission,
        policy_epoch,
        now_sec: auth::now(),
        principals,
        bindings: &bindings,
        deny_policies: &deny_policies,
        custom_roles: &custom_roles,
        tag_bindings: &tag_bindings,
    })
}

/// True when the org still has at least one unlocked non-root `Owner` or `Admin` (via `org_members`
/// or explicit IAM binding).
pub fn org_has_role_grant_for_permission(
    db: &Db,
    org_id: &str,
    role_id: &str,
    permission: &str,
) -> bool {
    if let Some(perms) = predefined_role_permissions(role_id) {
        return perms.iter().any(|p| p == permission);
    }
    list_custom_roles(db, org_id)
        .into_iter()
        .find(|r| r.id == role_id)
        .is_some_and(|r| r.permissions.iter().any(|p| p == permission))
}

/// H5: Returns `true` if `principal` (e.g. `serviceAccount:<org>:<sa>` or `group:<org>:<slug>`)
/// holds ANY explicit IAM binding in `org_id` whose role grants `permission` (predefined or
/// custom role, regardless of condition — fail-closed for privilege boundary checks).
pub fn principal_grants_permission(
    db: &Db,
    org_id: &str,
    principal: &str,
    permission: &str,
) -> bool {
    let custom_roles = list_custom_roles(db, org_id);
    list_explicit_bindings(db, org_id).into_iter().any(|b| {
        if b.principal != principal {
            return false;
        }
        if let Some(perms) = predefined_role_permissions(&b.role) {
            return perms.iter().any(|p| p == permission);
        }
        custom_roles
            .iter()
            .find(|r| r.id == b.role)
            .is_some_and(|r| r.permissions.iter().any(|p| p == permission))
    })
}

/// H5: Require caller to hold `org.owners.manage` whenever mutating/impersonating a principal
/// (Service Account or Group) that itself holds `org.owners.manage`.
pub fn require_owners_manage_for_principal(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    caller: &ApiCaller,
    target_principal: &str,
    mutating: bool,
) -> std::result::Result<(), Reply> {
    if principal_grants_permission(db, org_id, target_principal, "org.owners.manage") {
        require_iam(
            db,
            org_id,
            org_slug,
            org_id,
            caller,
            "org.owners.manage",
            mutating,
        )?;
    }
    Ok(())
}

fn rules_target_owner_or_deny_admin(rules: &[IamDenyRule]) -> bool {
    rules.iter().any(|rule| {
        rule.denied_permissions.iter().any(|pat| {
            deny_permission_matches(pat, "org.owners.manage")
                || deny_permission_matches(pat, "iam.deny.set")
        })
    })
}

/// H5: Guard Explicit Deny creation against (a) non-Owners denying `org.owners.manage` or
/// `iam.deny.set`, and (b) creating an org-wide deny policy that would lock out all active Owners.
pub(crate) fn validate_deny_policy_create_db(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    caller: &ApiCaller,
    resource_id: &str,
    clean_rules: &[IamDenyRule],
) -> std::result::Result<(), Reply> {
    if rules_target_owner_or_deny_admin(clean_rules) {
        require_iam(
            db,
            org_id,
            org_slug,
            org_id,
            caller,
            "org.owners.manage",
            true,
        )?;
    }
    if resource_id != org_id {
        return Ok(());
    }

    let bindings = all_org_bindings(db, org_id);
    let existing_denies = list_deny_policies(db, org_id);
    let custom_roles = list_custom_roles(db, org_id);
    let tag_bindings = list_org_tag_bindings(db, org_id);
    let policy_epoch = org_policy_epoch(db, org_id);
    let now_sec = auth::now();
    let break_glass_off = crate::tenancy::break_glass_disabled(db);

    let active_owners: Vec<BTreeSet<String>> = list_org_members(db, org_id)
        .into_iter()
        .filter(|m| {
            m.role == OrgRole::Owner
                && !(m.uid == 0 && break_glass_off)
                && db.user_by_id(m.uid).is_some_and(|(_, u)| !u.locked)
        })
        .map(|m| caller_principals_in_org(db, org_id, org_slug, m.uid))
        .collect();

    if active_owners.is_empty() {
        return Ok(());
    }

    let owner_can_admin = |principals: &BTreeSet<String>, denies: &[IamDenyPolicyRecord]| {
        ["org.owners.manage", "iam.deny.set"].iter().all(|perm| {
            evaluate_iam(&IamEvalInput {
                resource_id: org_id,
                resource_kind: Some("org"),
                backing: None,
                permission: perm,
                policy_epoch,
                now_sec,
                principals,
                bindings: &bindings,
                deny_policies: denies,
                custom_roles: &custom_roles,
                tag_bindings: &tag_bindings,
            })
            .allowed
        })
    };

    let before_survivors = active_owners
        .iter()
        .filter(|p| owner_can_admin(p, &existing_denies))
        .count();
    if before_survivors == 0 {
        return Ok(());
    }

    let mut simulated_denies = existing_denies;
    simulated_denies.push(IamDenyPolicyRecord {
        id: "deny-candidate".into(),
        org_id: org_id.to_owned(),
        resource_id: resource_id.to_owned(),
        display_name: "candidate".into(),
        rules: clean_rules.to_vec(),
        created_by: caller.uid,
        created_at: now_sec,
    });
    let after_survivors = active_owners
        .iter()
        .filter(|p| owner_can_admin(p, &simulated_denies))
        .count();

    if after_survivors == 0 {
        return Err(Reply::error(
            "Deny policy would lock out all active organization Owners; add an Owner exception principal",
            409,
        ));
    }
    Ok(())
}

/// H5: Guard Explicit Deny deletion so non-Owners cannot remove a deny policy targeting
/// `org.owners.manage` or `iam.deny.set`.
pub(crate) fn validate_deny_policy_delete_db(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    caller: &ApiCaller,
    existing: &IamDenyPolicyRecord,
) -> std::result::Result<(), Reply> {
    if rules_target_owner_or_deny_admin(&existing.rules) {
        require_iam(
            db,
            org_id,
            org_slug,
            org_id,
            caller,
            "org.owners.manage",
            true,
        )?;
    }
    Ok(())
}

/// H5: Guard custom role updates/deletes whenever EITHER existing or incoming permissions include
/// `org.owners.manage`.
pub(crate) fn validate_custom_role_owner_guard_db(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    caller: &ApiCaller,
    existing_perms: &[String],
    incoming_perms: Option<&[String]>,
) -> std::result::Result<(), Reply> {
    let touches_owners = existing_perms.iter().any(|p| p == "org.owners.manage")
        || incoming_perms.is_some_and(|ps| ps.iter().any(|p| p == "org.owners.manage"));
    if touches_owners {
        require_iam(
            db,
            org_id,
            org_slug,
            org_id,
            caller,
            "org.owners.manage",
            true,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OS Login POSIX Profiles & Sysroot POSIX Config
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct OsLoginRow {
    uid: u32,
    posix_uid: u32,
    posix_gid: u32,
    posix_username: String,
    home_dir: String,
    shell: String,
    updated_at: u64,
}

pub fn get_or_default_oslogin_profile(db: &Db, uid: u32) -> Option<OsLoginProfileRecord> {
    if is_guest_id(uid) {
        return None;
    }
    let (uname, user) = db.user_by_id(uid)?;
    let puid = checked_oslogin_posix_uid(uid)?;
    if let Some(row) = db
        .rows::<OsLoginRow>(
            "SELECT uid, posix_uid, posix_gid, posix_username, home_dir, shell, updated_at \
             FROM os_login_profiles WHERE uid = ?",
            vec![int(uid)],
        )
        .pop()
    {
        if row.posix_uid != puid || row.posix_gid != puid {
            return None;
        }
        return Some(OsLoginProfileRecord {
            uid: row.uid,
            username: uname,
            posix_uid: row.posix_uid,
            posix_gid: row.posix_gid,
            posix_username: row.posix_username,
            home_dir: row.home_dir,
            shell: row.shell,
            updated_at: row.updated_at,
        });
    }

    let home_dir = if !user.home.is_empty() && user.home.starts_with('/') {
        user.home
    } else {
        format!("/home/{uname}")
    };
    Some(OsLoginProfileRecord {
        uid,
        username: uname.clone(),
        posix_uid: puid,
        posix_gid: puid,
        posix_username: uname,
        home_dir,
        shell: "/bin/osh".into(),
        updated_at: 0,
    })
}

fn profile_access(db: &Db, org: &str, caller: &ApiCaller, target: u32, write: bool) -> bool {
    caller.sa_principal.is_none()
        && member_role(db, org, target).is_some()
        && db.user_by_id(target).is_some_and(|(_, u)| !u.locked)
        && (!write || target == caller.uid)
}

fn fallback_oslogin_username(base: &str, uid: u32) -> String {
    let suffix = format!("-{uid}");
    let mut prefix: String = base
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .collect();
    if prefix.is_empty()
        || !prefix.as_bytes()[0].is_ascii_lowercase()
        || prefix.starts_with("sa-")
        || prefix.starts_with("systemd-")
    {
        prefix = format!("u{prefix}");
    }
    let max_prefix = 32usize.saturating_sub(suffix.len()).max(1);
    prefix.truncate(max_prefix);
    format!("{prefix}{suffix}")
}

pub fn ensure_oslogin_profile(db: &mut Db, uid: u32) -> Option<OsLoginProfileRecord> {
    let prof = get_or_default_oslogin_profile(db, uid)?;
    if prof.updated_at == 0 {
        let now = auth::now();
        db.run(
            "INSERT OR IGNORE INTO os_login_profiles(uid, posix_uid, posix_gid, posix_username, home_dir, shell, updated_at) \
             VALUES(?, ?, ?, ?, ?, ?, ?)",
            vec![
                int(prof.uid),
                int(prof.posix_uid),
                int(prof.posix_gid),
                text(&prof.posix_username),
                text(&prof.home_dir),
                text(&prof.shell),
                int(now),
            ],
        );
        // M6: If a legacy row already occupied `UNIQUE(posix_username)`, INSERT OR IGNORE inserted
        // 0 rows and `updated_at` would remain 0; materialize with a guaranteed unique fallback!
        let inserted = get_or_default_oslogin_profile(db, uid)?;
        if inserted.updated_at == 0 {
            let fallback = fallback_oslogin_username(&prof.posix_username, uid);
            db.run(
                "INSERT OR IGNORE INTO os_login_profiles(uid, posix_uid, posix_gid, posix_username, home_dir, shell, updated_at) \
                 VALUES(?, ?, ?, ?, ?, ?, ?)",
                vec![
                    int(prof.uid),
                    int(prof.posix_uid),
                    int(prof.posix_gid),
                    text(&fallback),
                    text(&prof.home_dir),
                    text(&prof.shell),
                    int(now),
                ],
            );
            return get_or_default_oslogin_profile(db, uid);
        }
        return Some(inserted);
    }
    Some(prof)
}

/// M6: Validate and apply an OS Login profile update, rejecting reserved names (`root`, `admin`,
/// `nobody`, `sa-*`, etc.) and squatting of existing unmaterialized cloud `users.name`.
pub(crate) fn update_oslogin_profile_db(
    db: &mut Db,
    target_uid: u32,
    body: &UpdateOsLoginReq,
) -> std::result::Result<OsLoginProfileRecord, Reply> {
    if let Some(ref u) = body.posix_username
        && !valid_oslogin_posix_username(u)
    {
        return Err(Reply::error(
            "Invalid or reserved posix_username (must match [a-z][a-z0-9._-]{0,31} and not use reserved/sa-* names)",
            400,
        ));
    }
    if let Some(ref h) = body.home_dir
        && !valid_posix_path(h)
    {
        return Err(Reply::error("Invalid home_dir path", 400));
    }
    if let Some(ref sh) = body.shell
        && !valid_posix_path(sh)
    {
        return Err(Reply::error("Invalid shell path", 400));
    }
    let Some(mut prof) = ensure_oslogin_profile(db, target_uid) else {
        return Err(Reply::error("OS Login profile unavailable", 404));
    };
    if let Some(ref new_name) = body.posix_username {
        #[derive(Deserialize)]
        struct OwnerUid {
            #[serde(rename = "uid")]
            _uid: u32,
        }
        let clash_profile = db
            .rows::<OwnerUid>(
                "SELECT uid FROM os_login_profiles WHERE posix_username = ? AND uid != ?",
                vec![text(new_name), int(target_uid)],
            )
            .pop();
        if clash_profile.is_some() {
            return Err(Reply::error("POSIX username already taken", 409));
        }
        if db.user(new_name).is_some_and(|u| u.id != target_uid) {
            return Err(Reply::error("POSIX username already taken", 409));
        }
        prof.posix_username = new_name.clone();
    }
    if let Some(ref new_home) = body.home_dir {
        prof.home_dir = new_home.clone();
    }
    if let Some(ref new_shell) = body.shell {
        prof.shell = new_shell.clone();
    }
    let now = auth::now();
    prof.updated_at = now;
    db.run(
        "UPDATE os_login_profiles SET posix_username = ?, home_dir = ?, shell = ?, updated_at = ? WHERE uid = ?",
        vec![
            text(&prof.posix_username),
            text(&prof.home_dir),
            text(&prof.shell),
            int(now),
            int(target_uid),
        ],
    );
    Ok(prof)
}

/// H6: Validate and persist sysroot POSIX config (`fs_group` strictly in `1000..65534` or `0`),
/// bumping policy epoch, revoking stale org credentials, and recording an audit event.
pub(crate) fn update_sysroot_posix_db(
    db: &mut Db,
    org_id: &str,
    sr_id: &str,
    caller: &ApiCaller,
    body: &UpdateSysrootPosixReq,
) -> std::result::Result<(SysrootPosixConfig, u64, usize), Reply> {
    if let Some(fg) = body.fs_group
        && fg != 0
        && !valid_fs_group(fg)
    {
        return Err(Reply::error(
            "fs_group must be in 1000..65534 (or 0 to clear)",
            400,
        ));
    }
    let mut cfg = get_sysroot_posix_config(db, sr_id);
    if let Some(rs) = body.root_squash {
        cfg.root_squash = rs;
    }
    if let Some(fg) = body.fs_group {
        cfg.fs_group = if fg == 0 { None } else { Some(fg) };
    }
    db.run(
        "INSERT INTO sysroot_posix_config(sysroot_id, root_squash, fs_group) VALUES(?, ?, ?) \
         ON CONFLICT(sysroot_id) DO UPDATE SET root_squash = excluded.root_squash, fs_group = excluded.fs_group",
        vec![
            text(sr_id),
            int(u8::from(cfg.root_squash)),
            cfg.fs_group.map(int).unwrap_or(SqlStorageValue::Null),
        ],
    );
    let epoch = bump_policy_epoch(db, org_id);
    let revoked = revoke_stale_org_credentials(db, org_id, epoch, None);
    let actor = caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username));
    crate::identity::record_audit(
        db,
        org_id,
        caller.uid,
        &actor,
        "sysroot.posix.update",
        sr_id,
        "allow",
        &format!(
            "root_squash={} fs_group={:?} revoked={revoked}",
            cfg.root_squash, cfg.fs_group
        ),
    );
    Ok((cfg, epoch, revoked))
}

#[derive(Deserialize)]
struct SysrootPosixRow {
    root_squash: u8,
    fs_group: Option<u32>,
}

pub fn get_sysroot_posix_config(db: &Db, sysroot_id: &str) -> SysrootPosixConfig {
    let row = db
        .rows::<SysrootPosixRow>(
            "SELECT root_squash, fs_group FROM sysroot_posix_config WHERE sysroot_id = ?",
            vec![text(sysroot_id)],
        )
        .pop();
    match row {
        Some(r) => SysrootPosixConfig {
            sysroot_id: sysroot_id.to_owned(),
            root_squash: r.root_squash != 0,
            fs_group: r.fs_group.filter(|&g| valid_fs_group(g)),
        },
        None => SysrootPosixConfig {
            sysroot_id: sysroot_id.to_owned(),
            root_squash: true,
            fs_group: None,
        },
    }
}

pub fn build_org_nss(db: &Db, org_id: &str) -> OsLoginNssResp {
    let members = list_org_members(db, org_id);
    let mut member_uids: BTreeSet<u32> = members.iter().map(|m| m.uid).collect();
    // Also include users granted access via explicit IAM bindings.
    for b in list_explicit_bindings(db, org_id) {
        if let Some(uname) = b.principal.strip_prefix("user:")
            && let Some(u) = db.user(uname)
            && !is_guest_id(u.id)
        {
            member_uids.insert(u.id);
        }
    }
    let mut uid_to_posix_name: BTreeMap<u32, String> = BTreeMap::new();
    let mut passwd = Vec::new();
    let mut group = Vec::new();
    for uid in member_uids {
        if let Some(prof) = get_or_default_oslogin_profile(db, uid) {
            uid_to_posix_name.insert(uid, prof.posix_username.clone());
            passwd.push(NssPasswdEntry {
                name: prof.posix_username.clone(),
                uid: prof.posix_uid,
                gid: prof.posix_gid,
                gecos: format!("OS Login user {}", prof.username),
                home: prof.home_dir,
                shell: prof.shell,
            });
            group.push(NssGroupEntry {
                name: prof.posix_username.clone(),
                gid: prof.posix_gid,
                members: vec![prof.posix_username],
            });
        }
    }

    let raw_groups = db.rows::<GroupWithRowId>(
        "SELECT gid_seq AS rowid, id, slug FROM org_groups WHERE org_id = ? ORDER BY slug",
        vec![text(org_id)],
    );
    let full_groups = list_org_groups(db, org_id);
    let by_id: BTreeMap<String, Vec<u32>> = full_groups
        .into_iter()
        .map(|g| (g.id, g.member_uids))
        .collect();
    for g in raw_groups {
        let Some(gid) = checked_oslogin_group_gid(g.rowid) else {
            continue;
        };
        let members = by_id
            .get(&g.id)
            .map(|uids| {
                uids.iter()
                    .filter_map(|u| {
                        uid_to_posix_name
                            .get(u)
                            .cloned()
                            .or_else(|| get_or_default_oslogin_profile(db, *u).map(|p| p.posix_username))
                    })
                    .collect()
            })
            .unwrap_or_default();
        group.push(NssGroupEntry {
            name: g.slug,
            gid,
            members,
        });
    }

    // Include active organization Service Accounts (200_000+ disjoint POSIX UIDs).
    for sa in crate::identity::list_service_accounts(db, org_id) {
        if !sa.disabled {
            let sa_user = format!("sa-{}", sa.slug);
            passwd.push(NssPasswdEntry {
                name: sa_user.clone(),
                uid: sa.posix_uid,
                gid: sa.posix_uid,
                gecos: format!("Service Account {}", sa.email),
                home: "/nonexistent".into(),
                shell: "/usr/sbin/nologin".into(),
            });
            group.push(NssGroupEntry {
                name: sa_user.clone(),
                gid: sa.posix_uid,
                members: vec![sa_user],
            });
        }
    }

    OsLoginNssResp {
        org_id: org_id.to_owned(),
        policy_epoch: org_policy_epoch(db, org_id),
        passwd,
        group,
    }
}

// ---------------------------------------------------------------------------
// Validation Helpers
// ---------------------------------------------------------------------------

struct IamResource {
    kind: &'static str,
    namespace: Option<String>,
    sysroot: Option<abi::sysroot::SysrootRecord>,
}

fn resolve_resource(db: &Db, org_id: &str, org_slug: &str, id: &str) -> Option<IamResource> {
    if !valid_resource_id_for_org(org_slug, id) {
        return None;
    }
    if id == org_id {
        return Some(IamResource {
            kind: "org",
            namespace: None,
            sysroot: None,
        });
    }
    if id.starts_with("ns:") {
        let ns = get_namespace(db, org_id, id.rsplit(':').next()?)?;
        return Some(IamResource {
            kind: "namespace",
            namespace: Some(ns.id),
            sysroot: None,
        });
    }
    let sr = get_sysroot_by_id(db, id).filter(|sr| sr.org_id == org_id)?;
    Some(IamResource {
        kind: "sysroot",
        namespace: Some(sr.namespace_id.clone()),
        sysroot: Some(sr),
    })
}

fn clean_text(raw: &str, max_len: usize, field: &str) -> std::result::Result<String, Reply> {
    let s = raw.trim();
    if s.len() > max_len || s.chars().any(|c| c.is_control()) {
        return Err(Reply::error(
            &format!("{field} must be at most {max_len} printable characters"),
            400,
        ));
    }
    Ok(s.to_owned())
}

fn validate_condition(
    cond: &Option<IamCondition>,
) -> std::result::Result<Option<IamCondition>, Reply> {
    let Some(c) = cond else {
        return Ok(None);
    };
    let title = clean_text(&c.title, MAX_TITLE_LEN, "Condition title")?;
    let description = clean_text(&c.description, MAX_DESCRIPTION_LEN, "Condition description")?;
    let expression = c.expression.trim().to_owned();
    if let Err(err) = os_cloud_iam::iam::checked_condition(&expression) {
        return Err(Reply::error(&format!("Invalid IAM condition: {err}"), 400));
    }
    Ok(Some(IamCondition {
        title,
        description,
        expression,
    }))
}

fn validate_permissions_list(perms: &[String]) -> std::result::Result<Vec<String>, Reply> {
    if perms.is_empty() || perms.len() > MAX_ROLE_PERMISSIONS {
        return Err(Reply::error(
            "Role must specify between 1 and 64 permissions",
            400,
        ));
    }
    let mut dedup = BTreeSet::new();
    for p in perms {
        if !valid_permission(p) {
            return Err(Reply::error(&format!("Unknown IAM permission '{p}'"), 400));
        }
        dedup.insert(p.clone());
    }
    Ok(dedup.into_iter().collect())
}

fn valid_posix_path(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 128
        && s.starts_with('/')
        && !s.contains("..")
        && !s.chars().any(|c| c.is_control() || c == ':')
}

fn require_caller(
    db: &Db,
    proc_token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    expected_uid: Option<u32>,
) -> std::result::Result<ApiCaller, Reply> {
    match resolve_api_caller_checked(
        db,
        proc_token,
        instance_id,
        key,
        guest,
        expected_uid,
    ) {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
        Err(r) => Err(r),
    }
}

fn scoped_resource(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    caller: &ApiCaller,
    write: bool,
) -> Option<IamResource> {
    let resource = resolve_resource(db, org_id, org_slug, resource_id)?;
    let sr = resource.sysroot.as_ref();
    match sr {
        Some(s) if write => caller.includes_sysroot_write(s),
        Some(s) => caller.includes_sysroot_read(s),
        None => caller.includes_resource(org_id, resource.namespace.as_deref(), None, None),
    }
    .then_some(resource)
}

pub(crate) fn require_iam(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    caller: &ApiCaller,
    permission: &str,
    write: bool,
) -> std::result::Result<IamExplainResult, Reply> {
    if caller.machine_credential() {
        return Err(Reply::error(
            "Machine credentials cannot exercise cloud IAM",
            403,
        ));
    }
    let Some(resource) = scoped_resource(db, org_id, org_slug, resource_id, caller, write) else {
        return Err(Reply::error(
            "Credential scope cannot access this organization",
            403,
        ));
    };
    if let Some(scope) = caller.scope.as_ref()
        && !check_scope_policy_epoch(db, scope)
    {
        return Err(Reply::error(
            "Service credential policy epoch is stale; re-mint credential",
            401,
        ));
    }
    if write
        && (caller.forced_ro()
            || resource
                .sysroot
                .as_ref()
                .is_some_and(|sr| caller.sysroot_forced_ro(sr)))
    {
        return Err(Reply::error("Read-only credential cannot modify IAM state", 403));
    }
    crate::identity::check_org_sso_policy(db, org_id, org_slug, caller, caller.session_key.as_deref())?;
    let eval = check_permission_actor(
        db,
        org_id,
        org_slug,
        resource_id,
        Some(resource.kind),
        resource.sysroot.as_ref().map(|s| s.backing.as_str()),
        caller,
        permission,
    );
    if !eval.allowed {
        return Err(Reply::error(
            &format!("IAM denied '{permission}' on {resource_id}: {}", eval.reason),
            403,
        ));
    }
    Ok(eval)
}

fn query_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

// ---------------------------------------------------------------------------
// `/api/cloud/orgs/:org/{iam,tags,oslogin,...}` Control Plane Router
// ---------------------------------------------------------------------------

/// Handle Phase B2 IAM, Governed Tags, OS Login, and Sysroot POSIX config routes under
/// `/api/cloud/orgs/:org/...`. Returns `Ok(None)` if the route belongs to `tenancy.rs`.
#[allow(clippy::too_many_arguments)]
pub async fn handle_org_route(
    req: &mut Request,
    env: &Env,
    state: &State,
    org_slug: &str,
    segs: &[&str],
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
) -> Result<Option<Reply>> {
    let expected_uid = match auth::parse_expected_uid(req) {
        Ok(v) => v,
        Err(r) => return Ok(Some(r)),
    };
    let method = req.method();
    let url = req.url()?;
    let org_slug_owned = org_slug.to_owned();

    let reply = match (method, segs) {
        // -------------------------------------------------------------------
        // Roles: GET/POST /iam/roles, PUT/DELETE /iam/roles/:slug
        // -------------------------------------------------------------------
        (Method::Get, ["iam", "roles"]) => api::run(state, move |db| {
            let caller = match require_caller(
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
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_iam(db, &org.id, &org.slug, &org.id, &caller, "iam.roles.list", false)
                && require_iam(db, &org.id, &org.slug, &org.id, &caller, "org.get", false).is_err()
            {
                return r;
            }
            let custom = list_custom_roles(db, &org.id);
            let mut roles: Vec<RoleDescriptor> = predefined_roles();
            for c in &custom {
                roles.push(RoleDescriptor {
                    id: c.id.clone(),
                    title: c.title.clone(),
                    description: c.description.clone(),
                    predefined: false,
                    permissions: c.permissions.clone(),
                });
            }
            Reply::ok(json!({
                "roles": roles,
                "custom_roles": custom,
                "policy_epoch": org_policy_epoch(db, &org.id),
            }))
        }),

        (Method::Post, ["iam", "roles"]) => {
            let body = match crate::identity::read_bounded_json::<CreateCustomRoleReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid custom role request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if !valid_slug(&body.slug) {
                return Ok(Some(Reply::error("Invalid custom role slug", 400)));
            }
            let title = match clean_display_name(&body.title, &body.slug) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let description = match clean_text(&body.description, MAX_DESCRIPTION_LEN, "Description") {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let permissions = match validate_permissions_list(&body.permissions) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.roles.manage",
                    true,
                ) {
                    return r;
                }
                if permissions.iter().any(|p| p == "org.owners.manage")
                    && let Err(r) = require_iam(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        &caller,
                        "org.owners.manage",
                        true,
                    )
                {
                    return r;
                }
                if get_custom_role_by_slug(db, &org.id, &body.slug).is_some() {
                    return Reply::error("Custom role already exists", 409);
                }
                let now = auth::now();
                let role_id = custom_role_id_for(&org.slug, &body.slug);
                let perms_json = serde_json::to_string(&permissions).unwrap_or_else(|_| "[]".into());
                db.run(
                    "INSERT INTO iam_custom_roles(id, org_id, slug, title, description, permissions_json, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&role_id),
                        text(&org.id),
                        text(&body.slug),
                        text(&title),
                        text(&description),
                        text(&perms_json),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let record = CustomRoleRecord {
                    id: role_id,
                    org_id: org.id,
                    slug: body.slug,
                    title,
                    description,
                    permissions,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "role": record, "policy_epoch": epoch }));
                reply.status = 201;
                reply
            })
        }

        (Method::Put, ["iam", "roles", role_slug]) => {
            let role_slug = (*role_slug).to_owned();
            if !valid_slug(&role_slug) {
                return Ok(Some(Reply::error("Invalid custom role slug", 400)));
            }
            let body = match crate::identity::read_bounded_json::<UpdateCustomRoleReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid update custom role request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let permissions = match validate_permissions_list(&body.permissions) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let title_opt = match body.title {
                Some(ref t) => match clean_display_name(t, &role_slug) {
                    Ok(v) => Some(v),
                    Err(r) => return Ok(Some(r)),
                },
                None => None,
            };
            let desc_opt = match body.description {
                Some(ref d) => match clean_text(d, MAX_DESCRIPTION_LEN, "Description") {
                    Ok(v) => Some(v),
                    Err(r) => return Ok(Some(r)),
                },
                None => None,
            };
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.roles.manage",
                    true,
                ) {
                    return ((r, None), false);
                }
                let Some(mut existing) = get_custom_role_by_slug(db, &org.id, &role_slug) else {
                    return ((Reply::error("Custom role not found", 404), None), false);
                };
                if let Err(r) = validate_custom_role_owner_guard_db(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &existing.permissions,
                    Some(&permissions),
                ) {
                    return ((r, None), false);
                }
                let bound_principals: Vec<String> = list_explicit_bindings(db, &org.id)
                    .into_iter()
                    .filter(|b| b.role == existing.id)
                    .map(|b| b.principal)
                    .collect();
                let before_snap = crate::tenancy::snapshot_org_volume_access(
                    db,
                    &org.id,
                    &org.slug,
                    None,
                    &bound_principals,
                );
                if let Some(t) = title_opt {
                    existing.title = t;
                }
                if let Some(d) = desc_opt {
                    existing.description = d;
                }
                existing.permissions = permissions;
                let perms_json =
                    serde_json::to_string(&existing.permissions).unwrap_or_else(|_| "[]".into());
                db.run(
                    "UPDATE iam_custom_roles SET title = ?, description = ?, permissions_json = ? WHERE id = ?",
                    vec![
                        text(&existing.title),
                        text(&existing.description),
                        text(&perms_json),
                        text(&existing.id),
                    ],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let revoked = revoke_stale_org_credentials(db, &org.id, epoch, None);
                let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
                let drain = (!lost.is_empty())
                    .then(|| os_cloud_iam::tenancy::org_tenant_name(&org.slug));
                (
                    (
                        Reply::ok(json!({
                            "role": existing,
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Delete, ["iam", "roles", role_slug]) => {
            let role_slug = (*role_slug).to_owned();
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.roles.manage",
                    true,
                ) {
                    return ((r, None), false);
                }
                let Some(existing) = get_custom_role_by_slug(db, &org.id, &role_slug) else {
                    return ((Reply::error("Custom role not found", 404), None), false);
                };
                if let Err(r) = validate_custom_role_owner_guard_db(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &existing.permissions,
                    None,
                ) {
                    return ((r, None), false);
                }
                let bound_principals: Vec<String> = list_explicit_bindings(db, &org.id)
                    .into_iter()
                    .filter(|b| b.role == existing.id)
                    .map(|b| b.principal)
                    .collect();
                let before_snap = crate::tenancy::snapshot_org_volume_access(
                    db,
                    &org.id,
                    &org.slug,
                    None,
                    &bound_principals,
                );
                db.run(
                    "DELETE FROM iam_bindings WHERE org_id = ? AND role = ?",
                    vec![text(&org.id), text(&existing.id)],
                );
                db.run(
                    "DELETE FROM iam_custom_roles WHERE id = ?",
                    vec![text(&existing.id)],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let revoked = revoke_stale_org_credentials(db, &org.id, epoch, None);
                let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
                let drain = (!lost.is_empty())
                    .then(|| os_cloud_iam::tenancy::org_tenant_name(&org.slug));
                (
                    (
                        Reply::ok(json!({
                            "deleted": existing.id,
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // -------------------------------------------------------------------
        // Governed Tags: keys, values, and bindings
        // -------------------------------------------------------------------
        (Method::Get, ["tags", "keys"]) => api::run(state, move |db| {
            let caller = match require_caller(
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
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_iam(db, &org.id, &org.slug, &org.id, &caller, "iam.tags.list", false)
                && require_iam(db, &org.id, &org.slug, &org.id, &caller, "org.get", false).is_err()
            {
                return r;
            }
            Reply::ok(json!({
                "keys": list_tag_keys(db, &org.id),
                "values": list_tag_values(db, &org.id),
                "policy_epoch": org_policy_epoch(db, &org.id),
            }))
        }),

        (Method::Post, ["tags", "keys"]) => {
            let body = match crate::identity::read_bounded_json::<CreateTagKeyReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid tag key request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if !valid_tag_short_name(&body.short_name) {
                return Ok(Some(Reply::error("Invalid tag key short_name", 400)));
            }
            let description = match clean_text(&body.description, MAX_DESCRIPTION_LEN, "Description") {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.tags.manage",
                    true,
                ) {
                    return r;
                }
                let id = tag_key_id_for(&org.slug, &body.short_name);
                if list_tag_keys(db, &org.id).iter().any(|k| k.id == id) {
                    return Reply::error("Governed tag key already exists", 409);
                }
                let now = auth::now();
                db.run(
                    "INSERT INTO tag_keys(id, org_id, short_name, description, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&id),
                        text(&org.id),
                        text(&body.short_name),
                        text(&description),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let rec = TagKeyRecord {
                    id,
                    org_id: org.id,
                    short_name: body.short_name,
                    description,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "key": rec }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["tags", "keys", key_name]) => {
            let key_name = (*key_name).to_owned();
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.tags.manage",
                    true,
                ) {
                    return ((r, None), false);
                }
                let key_id = tag_key_id_for(&org.slug, &key_name);
                if !list_tag_keys(db, &org.id).iter().any(|k| k.id == key_id) {
                    return ((Reply::error("Governed tag key not found", 404), None), false);
                }
                let (epoch, revoked, drain) = delete_tag_key_db(db, &org.id, &org.slug, &key_id);
                (
                    (
                        Reply::ok(json!({
                            "deleted": key_id,
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Post, ["tags", "keys", key_name, "values"]) => {
            let key_name = (*key_name).to_owned();
            let body = match crate::identity::read_bounded_json::<CreateTagValueReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid tag value request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if !valid_tag_short_name(&body.short_name) {
                return Ok(Some(Reply::error("Invalid tag value short_name", 400)));
            }
            let description = match clean_text(&body.description, MAX_DESCRIPTION_LEN, "Description") {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.tags.manage",
                    true,
                ) {
                    return r;
                }
                let key_id = tag_key_id_for(&org.slug, &key_name);
                if !list_tag_keys(db, &org.id).iter().any(|k| k.id == key_id) {
                    return Reply::error("Governed tag key not found", 404);
                }
                let val_id = tag_value_id_for(&org.slug, &key_name, &body.short_name);
                if list_tag_values(db, &org.id).iter().any(|v| v.id == val_id) {
                    return Reply::error("Governed tag value already exists", 409);
                }
                let now = auth::now();
                db.run(
                    "INSERT INTO tag_values(id, org_id, key_id, short_name, description, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&val_id),
                        text(&org.id),
                        text(&key_id),
                        text(&body.short_name),
                        text(&description),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let rec = TagValueRecord {
                    id: val_id,
                    org_id: org.id,
                    key_id,
                    key_short_name: key_name,
                    short_name: body.short_name,
                    description,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "value": rec }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["tags", "keys", key_name, "values", val_name]) => {
            let key_name = (*key_name).to_owned();
            let val_name = (*val_name).to_owned();
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.tags.manage",
                    true,
                ) {
                    return ((r, None), false);
                }
                let val_id = tag_value_id_for(&org.slug, &key_name, &val_name);
                if !list_tag_values(db, &org.id).iter().any(|v| v.id == val_id) {
                    return (
                        (Reply::error("Governed tag value not found", 404), None),
                        false,
                    );
                }
                let (epoch, revoked, drain) = delete_tag_value_db(db, &org.id, &org.slug, &val_id);
                (
                    (
                        Reply::ok(json!({
                            "deleted": val_id,
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Get, ["tags", "bindings"]) => {
            let filter_resource = query_param(&url, "resource");
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                let target = filter_resource.as_deref().unwrap_or(&org.id);
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    target,
                    &caller,
                    "iam.tags.list",
                    false,
                ) && require_iam(db, &org.id, &org.slug, target, &caller, "org.get", false)
                    .is_err()
                {
                    return r;
                }
                let all_bindings = list_org_tag_bindings(db, &org.id);
                if let Some(res) = filter_resource {
                    if !valid_resource_id_for_org(&org.slug, &res) {
                        return Reply::error("Invalid resource_id for organization", 400);
                    }
                    let effective = resolve_effective_tags(&res, &all_bindings);
                    let direct: Vec<_> = all_bindings
                        .into_iter()
                        .filter(|b| b.resource_id == res)
                        .collect();
                    return Reply::ok(json!({
                        "resource_id": res,
                        "bindings": direct,
                        "effective": effective,
                        "policy_epoch": org_policy_epoch(db, &org.id),
                    }));
                }
                Reply::ok(json!({
                    "bindings": all_bindings,
                    "policy_epoch": org_policy_epoch(db, &org.id),
                }))
            })
        }

        (Method::Post, ["tags", "bindings"]) => {
            let body = match crate::identity::read_bounded_json::<BindTagReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid tag binding request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if resolve_resource(db, &org.id, &org.slug, &body.resource_id).is_none() {
                    return (
                        (
                            Reply::error("Target resource not found in organization", 404),
                            None,
                        ),
                        false,
                    );
                }
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &body.resource_id,
                    &caller,
                    "iam.tags.bind",
                    true,
                ) {
                    return ((r, None), false);
                }
                let key_id = tag_key_id_for(&org.slug, &body.key);
                let val_id = tag_value_id_for(&org.slug, &body.key, &body.value);
                if !list_tag_values(db, &org.id)
                    .iter()
                    .any(|v| v.id == val_id && v.key_id == key_id)
                {
                    return (
                        (
                            Reply::error("Governed tag key/value not found", 404),
                            None,
                        ),
                        false,
                    );
                }
                let now = auth::now();
                let (epoch, revoked, drain) = bind_tag_db(
                    db,
                    &org.id,
                    &org.slug,
                    &body.resource_id,
                    &key_id,
                    &val_id,
                    caller.uid,
                    now,
                );
                let binding = TagBindingRecord {
                    resource_id: body.resource_id,
                    org_id: org.id,
                    key_id,
                    key_short_name: body.key,
                    value_id: val_id,
                    value_short_name: body.value,
                    bound_by: caller.uid,
                    bound_at: now,
                };
                (
                    (
                        Reply::ok(json!({
                            "binding": binding,
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Delete, ["tags", "bindings"]) => {
            let q_res = query_param(&url, "resource");
            let q_key = query_param(&url, "key");
            let (resource_id, key_name) = match (q_res, q_key) {
                (Some(r), Some(k)) => (r, k),
                _ => match crate::identity::read_bounded_json::<UnbindTagReq>(
                    req,
                    crate::identity::MAX_AUTH_BODY_BYTES,
                    "Provide resource and key via query string or JSON body",
                )
                .await?
                {
                    Ok(b) => (b.resource_id, b.key),
                    Err(r) => return Ok(Some(r)),
                },
            };
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if !valid_resource_id_for_org(&org.slug, &resource_id) {
                    return ((Reply::error("Invalid resource_id", 400), None), false);
                }
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &resource_id,
                    &caller,
                    "iam.tags.bind",
                    true,
                ) {
                    return ((r, None), false);
                }
                let key_id = tag_key_id_for(&org.slug, &key_name);
                let (epoch, revoked, drain) =
                    unbind_tag_db(db, &org.id, &org.slug, &resource_id, &key_id);
                (
                    (
                        Reply::ok(json!({
                            "unbound": { "resource_id": resource_id, "key": key_name },
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // -------------------------------------------------------------------
        // IAM Allow Bindings: GET/POST /iam/bindings, DELETE /iam/bindings/:id
        // -------------------------------------------------------------------
        (Method::Get, ["iam", "bindings"]) => {
            let filter_resource = query_param(&url, "resource");
            let include_synthetic = query_param(&url, "include_synthetic")
                .map(|v| v != "0" && v != "false")
                .unwrap_or(true);
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                let target_res = filter_resource.as_deref().unwrap_or(&org.id);
                if !valid_resource_id_for_org(&org.slug, target_res) {
                    return Reply::error("Invalid resource_id", 400);
                }
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    target_res,
                    &caller,
                    "iam.policies.get",
                    false,
                ) && require_iam(
                    db, &org.id, &org.slug, target_res, &caller, "org.get", false,
                )
                .is_err()
                {
                    return r;
                }
                let mut bindings = if include_synthetic {
                    all_org_bindings(db, &org.id)
                } else {
                    list_explicit_bindings(db, &org.id)
                };
                if let Some(ref res) = filter_resource {
                    let ancestors: BTreeSet<String> = os_cloud_iam::iam::resource_ancestors(res)
                        .unwrap_or_default()
                        .into_iter()
                        .collect();
                    bindings.retain(|b| ancestors.contains(&b.resource_id));
                }
                Reply::ok(json!({
                    "bindings": bindings,
                    "policy_epoch": org_policy_epoch(db, &org.id),
                }))
            })
        }

        (Method::Post, ["iam", "bindings"]) => {
            let body = match crate::identity::read_bounded_json::<CreateIamBindingReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid IAM binding request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let condition = match validate_condition(&body.condition) {
                Ok(c) => c,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if resolve_resource(db, &org.id, &org.slug, &body.resource_id).is_none() {
                    return Reply::error("Target resource not found in organization", 404);
                }
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &body.resource_id,
                    &caller,
                    "iam.policies.set",
                    true,
                ) {
                    return r;
                }
                if !valid_role_id_for_org(&org.slug, &body.role) {
                    return Reply::error("Unknown or invalid IAM role for this organization", 400);
                }
                if predefined_role_permissions(&body.role).is_none()
                    && !list_custom_roles(db, &org.id)
                        .iter()
                        .any(|r| r.id == body.role)
                {
                    return Reply::error("Custom IAM role not found", 404);
                }
                // Prevent non-Owners from granting roles/owner or org.owners.manage!
                if (body.role == ROLE_OWNER
                    || org_has_role_grant_for_permission(db, &org.id, &body.role, "org.owners.manage"))
                    && let Err(r) = require_iam(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        &caller,
                        "org.owners.manage",
                        true,
                    )
                {
                    return r;
                }
                let Some(principal) = canonicalize_principal(&org.slug, &body.principal) else {
                    return Reply::error("Invalid IAM principal", 400);
                };
                // Verify referenced user or group exists so typos fail fast.
                if let Some(uname) = principal.strip_prefix("user:")
                    && db.user(uname).is_none()
                {
                    return Reply::error("Referenced cloud user not found", 404);
                }
                if let Some(rest) = principal.strip_prefix("group:")
                    && let Some((_o, gslug)) = rest.split_once(':')
                    && !list_org_groups(db, &org.id).iter().any(|g| g.slug == gslug)
                {
                    return Reply::error("Referenced organization group not found", 404);
                }
                if let Some(rest) = principal.strip_prefix("serviceAccount:")
                    && let Some((_o, sa_slug)) = rest.split_once(':')
                    && crate::identity::get_service_account(db, &org.id, sa_slug).is_none()
                {
                    return Reply::error("Referenced service account not found", 404);
                }

                let now = auth::now();
                let tok = auth::random_token();
                let id = format!("bind-{}", &tok[..16]);
                let cond_json = condition
                    .as_ref()
                    .and_then(|c| serde_json::to_string(c).ok());
                db.run(
                    "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&id),
                        text(&org.id),
                        text(&body.resource_id),
                        text(&body.role),
                        text(&principal),
                        cond_json.as_deref().into(),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let actor = caller
                    .sa_principal
                    .clone()
                    .unwrap_or_else(|| format!("user:{}", caller.username));
                crate::identity::record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "iam.binding.create",
                    &body.resource_id,
                    "allow",
                    &format!("principal={principal} role={}", body.role),
                );
                let rec = IamBindingRecord {
                    id,
                    org_id: org.id,
                    resource_id: body.resource_id,
                    role: body.role,
                    principal,
                    condition,
                    synthetic: false,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "binding": rec, "policy_epoch": epoch }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["iam", "bindings", binding_id]) => {
            let binding_id = (*binding_id).to_owned();
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                let Some(existing) = list_explicit_bindings(db, &org.id)
                    .into_iter()
                    .find(|b| b.id == binding_id)
                else {
                    return ((Reply::error("IAM binding not found", 404), None), false);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &existing.resource_id,
                    &caller,
                    "iam.policies.set",
                    true,
                ) {
                    return ((r, None), false);
                }
                if (existing.role == ROLE_OWNER
                    || org_has_role_grant_for_permission(
                        db,
                        &org.id,
                        &existing.role,
                        "org.owners.manage",
                    ))
                    && let Err(r) = require_iam(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        &caller,
                        "org.owners.manage",
                        true,
                    )
                {
                    return ((r, None), false);
                }
                let before_snap = crate::tenancy::snapshot_org_volume_access(
                    db,
                    &org.id,
                    &org.slug,
                    Some(&existing.resource_id),
                    std::slice::from_ref(&existing.principal),
                );
                db.run(
                    "DELETE FROM iam_bindings WHERE id = ? AND org_id = ?",
                    vec![text(&binding_id), text(&org.id)],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let revoked = revoke_stale_org_credentials(db, &org.id, epoch, None);
                let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
                let drain = (!lost.is_empty())
                    .then(|| os_cloud_iam::tenancy::org_tenant_name(&org.slug));
                let actor = caller
                    .sa_principal
                    .clone()
                    .unwrap_or_else(|| format!("user:{}", caller.username));
                crate::identity::record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "iam.binding.delete",
                    &existing.resource_id,
                    "allow",
                    &format!("id={binding_id} principal={} role={}", existing.principal, existing.role),
                );
                (
                    (
                        Reply::ok(json!({
                            "deleted": binding_id,
                            "policy_epoch": epoch,
                            "revoked_credentials": revoked,
                        })),
                        drain,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // -------------------------------------------------------------------
        // IAM Explicit Deny Policies: GET/POST /iam/deny, DELETE /iam/deny/:id
        // -------------------------------------------------------------------
        (Method::Get, ["iam", "deny"]) => {
            let filter_resource = query_param(&url, "resource");
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                let target_res = filter_resource.as_deref().unwrap_or(&org.id);
                if !valid_resource_id_for_org(&org.slug, target_res) {
                    return Reply::error("Invalid resource_id", 400);
                }
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    target_res,
                    &caller,
                    "iam.deny.get",
                    false,
                ) && require_iam(
                    db, &org.id, &org.slug, target_res, &caller, "org.get", false,
                )
                .is_err()
                {
                    return r;
                }
                let mut policies = list_deny_policies(db, &org.id);
                if let Some(ref res) = filter_resource {
                    let ancestors: BTreeSet<String> = os_cloud_iam::iam::resource_ancestors(res)
                        .unwrap_or_default()
                        .into_iter()
                        .collect();
                    policies.retain(|p| ancestors.contains(&p.resource_id));
                }
                Reply::ok(json!({
                    "policies": policies,
                    "policy_epoch": org_policy_epoch(db, &org.id),
                }))
            })
        }

        (Method::Post, ["iam", "deny"]) => {
            let body = match crate::identity::read_bounded_json::<CreateIamDenyPolicyReq>(
                req,
                MAX_JWKS_BYTES,
                "Invalid IAM deny policy request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if body.rules.is_empty() || body.rules.len() > MAX_DENY_RULES_PER_POLICY {
                return Ok(Some(Reply::error(
                    "Deny policy must contain between 1 and 16 rules",
                    400,
                )));
            }
            let display_name = match clean_display_name(&body.display_name, "deny-policy") {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let err_ret = |r: Reply| ((r, None), false);
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return err_ret(r),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return err_ret(Reply::error("Organization not found", 404));
                };
                if resolve_resource(db, &org.id, &org.slug, &body.resource_id).is_none() {
                    return err_ret(Reply::error(
                        "Target resource not found in organization",
                        404,
                    ));
                }
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &body.resource_id,
                    &caller,
                    "iam.deny.set",
                    true,
                ) {
                    return err_ret(r);
                }
                let mut clean_rules = Vec::with_capacity(body.rules.len());
                for rule in &body.rules {
                    if rule.denied_principals.is_empty()
                        || rule.denied_principals.len() > MAX_DENY_PRINCIPALS
                        || rule.exception_principals.len() > MAX_DENY_PRINCIPALS
                    {
                        return err_ret(Reply::error(
                            "Invalid denied/exception principals count",
                            400,
                        ));
                    }
                    if rule.denied_permissions.is_empty()
                        || rule.denied_permissions.len() > MAX_DENY_PERMISSIONS
                    {
                        return err_ret(Reply::error("Invalid denied_permissions count", 400));
                    }
                    let mut dp = Vec::with_capacity(rule.denied_principals.len());
                    for raw in &rule.denied_principals {
                        let Some(canon) = canonicalize_principal(&org.slug, raw) else {
                            return err_ret(Reply::error(
                                &format!("Invalid denied principal '{raw}'"),
                                400,
                            ));
                        };
                        dp.push(canon);
                    }
                    let mut ep = Vec::with_capacity(rule.exception_principals.len());
                    for raw in &rule.exception_principals {
                        let Some(canon) = canonicalize_principal(&org.slug, raw) else {
                            return err_ret(Reply::error(
                                &format!("Invalid exception principal '{raw}'"),
                                400,
                            ));
                        };
                        ep.push(canon);
                    }
                    let mut perms = Vec::with_capacity(rule.denied_permissions.len());
                    for p in &rule.denied_permissions {
                        if !valid_deny_permission_pattern(p) {
                            return err_ret(Reply::error(
                                &format!("Invalid denied permission pattern '{p}'"),
                                400,
                            ));
                        }
                        perms.push(p.clone());
                    }
                    let cond = match validate_condition(&rule.condition) {
                        Ok(c) => c,
                        Err(r) => return err_ret(r),
                    };
                    clean_rules.push(IamDenyRule {
                        denied_principals: dp,
                        exception_principals: ep,
                        denied_permissions: perms,
                        condition: cond,
                    });
                }
                if let Err(r) = validate_deny_policy_create_db(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &body.resource_id,
                    &clean_rules,
                ) {
                    return err_ret(r);
                }

                let denied_specs: Vec<String> = clean_rules
                    .iter()
                    .flat_map(|r| r.denied_principals.iter().cloned())
                    .collect();
                let before_snap = crate::tenancy::snapshot_org_volume_access(
                    db,
                    &org.id,
                    &org.slug,
                    Some(&body.resource_id),
                    &denied_specs,
                );
                let now = auth::now();
                let tok = auth::random_token();
                let id = format!("deny-{}", &tok[..16]);
                let rules_json = serde_json::to_string(&clean_rules).unwrap_or_else(|_| "[]".into());
                db.run(
                    "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&id),
                        text(&org.id),
                        text(&body.resource_id),
                        text(&display_name),
                        text(&rules_json),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                // Hybrid immediate revocation: invalidate stale org-pinned ServiceAuth v2 tokens!
                let revoked = revoke_stale_org_credentials(db, &org.id, epoch, None);
                let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
                let drain = (!lost.is_empty())
                    .then(|| os_cloud_iam::tenancy::org_tenant_name(&org.slug));
                let actor = caller
                    .sa_principal
                    .clone()
                    .unwrap_or_else(|| format!("user:{}", caller.username));
                crate::identity::record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "iam.deny.create",
                    &body.resource_id,
                    "allow",
                    &format!("id={id} name={display_name} revoked={revoked}"),
                );
                let rec = IamDenyPolicyRecord {
                    id,
                    org_id: org.id,
                    resource_id: body.resource_id,
                    display_name,
                    rules: clean_rules,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({
                    "policy": rec,
                    "policy_epoch": epoch,
                    "revoked_credentials": revoked,
                }));
                reply.status = 201;
                ((reply, drain), true)
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Delete, ["iam", "deny", policy_id]) => {
            let policy_id = (*policy_id).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                let Some(existing) = list_deny_policies(db, &org.id)
                    .into_iter()
                    .find(|p| p.id == policy_id)
                else {
                    return Reply::error("IAM deny policy not found", 404);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &existing.resource_id,
                    &caller,
                    "iam.deny.set",
                    true,
                ) {
                    return r;
                }
                if let Err(r) = validate_deny_policy_delete_db(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &existing,
                ) {
                    return r;
                }
                db.run(
                    "DELETE FROM iam_deny_policies WHERE id = ? AND org_id = ?",
                    vec![text(&policy_id), text(&org.id)],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let actor = caller
                    .sa_principal
                    .clone()
                    .unwrap_or_else(|| format!("user:{}", caller.username));
                crate::identity::record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "iam.deny.delete",
                    &existing.resource_id,
                    "allow",
                    &format!("id={policy_id}"),
                );
                Reply::ok(json!({
                    "deleted": policy_id,
                    "policy_epoch": epoch,
                }))
            })
        }

        // -------------------------------------------------------------------
        // IAM Explain / Test: POST /iam/test
        // -------------------------------------------------------------------
        (Method::Post, ["iam", "test"]) => {
            let body = match crate::identity::read_bounded_json::<TestIamReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid IAM test request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if !valid_permission(&body.permission) {
                return Ok(Some(Reply::error("Unknown IAM permission", 400)));
            }
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(db, &org.id) {
                    return Reply::error("Permission denied", 403);
                }
                if !valid_resource_id_for_org(&org.slug, &body.resource_id) {
                    return Reply::error("Invalid resource_id for organization", 400);
                }
                if scoped_resource(db, &org.id, &org.slug, &body.resource_id, &caller, false)
                    .is_none()
                    || !actor_has_org_access(db, &org.id, &org.slug, &caller)
                {
                    return Reply::error("Not a member of this organization", 403);
                }
                let target_principals = if let Some(ref raw_p) = body.principal {
                    // Simulating another principal requires iam.policies.test or iam.policies.get!
                    let self_p = caller
                        .sa_principal
                        .clone()
                        .unwrap_or_else(|| format!("user:{}", caller.username));
                    let canon = canonicalize_principal(&org.slug, raw_p).or_else(|| {
                        valid_username_seg(raw_p).then(|| format!("user:{raw_p}"))
                    });
                    let Some(canon) = canon else {
                        return Reply::error("Invalid principal to test", 400);
                    };
                    if canon != self_p
                        && let Err(r) = require_iam(
                            db,
                            &org.id,
                            &org.slug,
                            &body.resource_id,
                            &caller,
                            "iam.policies.test",
                            false,
                        )
                    {
                        return r;
                    }
                    if let Some(uname) = canon.strip_prefix("user:") {
                        if let Some(u) = db.user(uname) {
                            caller_principals_in_org(db, &org.id, &org.slug, u.id)
                        } else {
                            BTreeSet::from([canon, "allUsers".into()])
                        }
                    } else {
                        BTreeSet::from([canon, "allUsers".into()])
                    }
                } else if let Some(ref sa_p) = caller.sa_principal {
                    BTreeSet::from([sa_p.clone(), "allUsers".into()])
                } else {
                    caller_principals_in_org(db, &org.id, &org.slug, caller.uid)
                };

                let derived_backing = body.backing.clone().or_else(|| {
                    get_sysroot_by_id(db, &body.resource_id)
                        .map(|sr| sr.backing.as_str().to_owned())
                });
                let result = check_permission_for_principals(
                    db,
                    &org.id,
                    &body.resource_id,
                    body.resource_kind.as_deref(),
                    derived_backing.as_deref(),
                    &target_principals,
                    &body.permission,
                );
                Reply::ok(json!(result))
            })
        }

        // -------------------------------------------------------------------
        // OS Login POSIX Profiles & Dynamic NSS (`passwd` + `group`)
        // -------------------------------------------------------------------
        (Method::Get, ["oslogin", "profile"]) => {
            let target_user = query_param(&url, "username");
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(db, &org.id)
                    || !user_has_any_org_access(db, &org.id, &org.slug, caller.uid)
                {
                    return Reply::error("Not a member of this organization", 403);
                }
                let uid = if let Some(ref uname) = target_user {
                    if uname != &caller.username
                        && let Err(r) = require_iam(
                            db,
                            &org.id,
                            &org.slug,
                            &org.id,
                            &caller,
                            "iam.oslogin.get",
                            false,
                        )
                    {
                        return r;
                    }
                    let Some(u) = db.user(uname) else {
                        return Reply::error("Cloud account not found", 404);
                    };
                    u.id
                } else {
                    caller.uid
                };
                if !profile_access(db, &org.id, &caller, uid, false) {
                    return Reply::error("Active organization member required", 403);
                }
                let Some(profile) = get_or_default_oslogin_profile(db, uid) else {
                    return Reply::error("OS Login profile unavailable", 404);
                };
                let has_posix_root = check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    None,
                    None,
                    uid,
                    "sysroot.roots.posix_root",
                )
                .allowed;
                let group_gids = caller_org_group_gids(db, &org.id, uid);
                Reply::ok(json!({
                    "profile": profile,
                    "org_group_gids": group_gids,
                    "has_posix_root": has_posix_root,
                }))
            })
        }

        (Method::Put, ["oslogin", "profile"]) => {
            let target_user = query_param(&url, "username");
            let body = match crate::identity::read_bounded_json::<UpdateOsLoginReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid OS Login update request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if let Some(ref u) = body.posix_username
                && !valid_oslogin_posix_username(u)
            {
                return Ok(Some(Reply::error(
                    "Invalid or reserved posix_username (must match [a-z][a-z0-9._-]{0,31} and not use reserved/sa-* names)",
                    400,
                )));
            }
            if let Some(ref h) = body.home_dir
                && !valid_posix_path(h)
            {
                return Ok(Some(Reply::error("Invalid home_dir path", 400)));
            }
            if let Some(ref sh) = body.shell
                && !valid_posix_path(sh)
            {
                return Ok(Some(Reply::error("Invalid shell path", 400)));
            }
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(db, &org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                let target_uid = if let Some(ref uname) = target_user {
                    if uname != &caller.username
                        && let Err(r) = require_iam(
                            db,
                            &org.id,
                            &org.slug,
                            &org.id,
                            &caller,
                            "iam.oslogin.manage",
                            true,
                        )
                    {
                        return r;
                    }
                    let Some(u) = db.user(uname) else {
                        return Reply::error("Cloud account not found", 404);
                    };
                    u.id
                } else {
                    if !user_has_any_org_access(db, &org.id, &org.slug, caller.uid) {
                        return Reply::error("Not a member of this organization", 403);
                    }
                    caller.uid
                };
                if !profile_access(db, &org.id, &caller, target_uid, true) {
                    return Reply::error(
                        "Global OS Login profile update is restricted to the member themselves",
                        403,
                    );
                }
                match update_oslogin_profile_db(db, target_uid, &body) {
                    Ok(prof) => Reply::ok(json!({ "profile": prof })),
                    Err(r) => r,
                }
            })
        }

        (Method::Get, ["oslogin", "nss"]) => api::run(state, move |db| {
            let caller = match require_caller(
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
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_iam(db, &org.id, &org.slug, &org.id, &caller, "iam.oslogin.get", false)
                && require_iam(db, &org.id, &org.slug, &org.id, &caller, "org.get", false).is_err()
            {
                return r;
            }
            Reply::ok(json!(build_org_nss(db, &org.id)))
        }),

        // -------------------------------------------------------------------
        // Sysroot POSIX Config (`root_squash` & optional `fsGroup`)
        // -------------------------------------------------------------------
        (Method::Get, ["namespaces", ns_slug, "sysroots", sr_slug, "posix"]) => {
            let ns_slug = (*ns_slug).to_owned();
            let sr_slug = (*sr_slug).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                let Some(sr) = get_sysroot_by_slug(db, &ns.id, &sr_slug) else {
                    return Reply::error("Sysroot not found", 404);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    &caller,
                    "sysroot.roots.list",
                    false,
                ) {
                    return r;
                }
                Reply::ok(json!({ "posix": get_sysroot_posix_config(db, &sr.id) }))
            })
        }

        (Method::Put, ["namespaces", ns_slug, "sysroots", sr_slug, "posix"]) => {
            let ns_slug = (*ns_slug).to_owned();
            let sr_slug = (*sr_slug).to_owned();
            let body = match crate::identity::read_bounded_json::<UpdateSysrootPosixReq>(
                req,
                crate::identity::MAX_AUTH_BODY_BYTES,
                "Invalid sysroot POSIX config request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if let Some(fg) = body.fs_group
                && fg != 0
                && !valid_fs_group(fg)
            {
                return Ok(Some(Reply::error(
                    "fs_group must be in 1000..65534 (or 0 to clear)",
                    400,
                )));
            }
            api::run(state, move |db| {
                let caller = match require_caller(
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
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                let Some(sr) = get_sysroot_by_slug(db, &ns.id, &sr_slug) else {
                    return Reply::error("Sysroot not found", 404);
                };
                if let Err(r) = require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    &caller,
                    "sysroot.roots.posix_root",
                    true,
                ) && require_iam(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    &caller,
                    "iam.oslogin.manage",
                    true,
                )
                .is_err()
                {
                    return r;
                }
                match update_sysroot_posix_db(db, &org.id, &sr.id, &caller, &body) {
                    Ok((cfg, epoch, revoked)) => Reply::ok(json!({
                        "posix": cfg,
                        "policy_epoch": epoch,
                        "revoked_credentials": revoked,
                    })),
                    Err(r) => r,
                }
            })
        }

        _ => return Ok(None),
    }?;
    Ok(Some(reply))
}

#[cfg(all(test, unix))]
mod profile_tests {
    use super::*;

    #[test]
    fn global_profiles_require_org_membership_and_self_or_platform_write() {
        let mut db = Db::test_authority();
        for (uid, name) in [(0, "root"), (7, "owner"), (8, "member")] {
            crate::test_sql::user(&mut db, uid, name);
        }
        db.run(
            "INSERT INTO org_members VALUES('org:a',7,'owner',0),('org:a',8,'member',0)",
            vec![],
        );
        let caller = ApiCaller {
            uid: 7,
            username: "owner".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };
        assert!(!profile_access(&db, "org:a", &caller, 0, false));
        assert!(!profile_access(&db, "org:a", &caller, 0, true));
        assert!(profile_access(&db, "org:a", &caller, 8, false));
        assert!(!profile_access(&db, "org:a", &caller, 8, true));
        assert!(profile_access(&db, "org:a", &caller, 7, true));
        // Phase 2 (#133): `uid == 0` has NO cross-user write bypass on OS Login profiles.
        let root_caller = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };
        assert!(!profile_access(&db, "org:a", &root_caller, 8, true));
        db.run("UPDATE users SET locked=1 WHERE id=8", vec![]);
        assert!(!profile_access(&db, "org:a", &caller, 8, false));
    }

    #[test]
    fn h3_tag_unbind_update_and_delete_enqueue_volume_revocation() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 4001, "owner_t");
        crate::test_sql::user(&mut db, 4002, "alice_t");
        let kp_alice = pqc_auth::generate_sa_keypair().unwrap();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid: 4002,
            user_id: "u-alice-t".into(),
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
        let alice_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &kp_alice.kem_public_key_b64,
            "alice_kem",
        )
        .unwrap();
        let alice_kem = pqc_auth::volume_key_id_hex(&alice_pk);
        db.run(
            "INSERT OR IGNORE INTO orgs(id, slug, display_name, created_at) VALUES('org:default', 'default', 'Test Org', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT OR IGNORE INTO namespaces(id, org_id, slug, display_name, created_at) VALUES('ns:default:default', 'org:default', 'default', 'default', ?)",
            vec![int(now)],
        );
        db.run(
            "DELETE FROM org_members WHERE org_id = 'org:default' AND uid = 4002",
            vec![],
        );
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES('org:default', 4001, 'owner', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, created_by, created_at, state) \
             VALUES('sr:default:default:tagged', 'org:default', 'ns:default:default', 'tagged', 'Tagged', 'cowfs', 'org-default', 'sr_default_default_tagged', 4001, ?, 'ready')",
            vec![int(now)],
        );
        let key_id = tag_key_id_for("default", "env");
        let val_prod = tag_value_id_for("default", "env", "prod");
        let val_dev = tag_value_id_for("default", "env", "dev");
        let seed_tags = |db: &mut Db| {
            db.run(
                "INSERT OR IGNORE INTO tag_keys(id, org_id, short_name, description, created_by, created_at) VALUES(?, 'org:default', 'env', '', 4001, ?)",
                vec![text(&key_id), int(now)],
            );
            db.run(
                "INSERT OR IGNORE INTO tag_values(id, org_id, key_id, short_name, description, created_by, created_at) VALUES(?, 'org:default', ?, 'prod', '', 4001, ?), (?, 'org:default', ?, 'dev', '', 4001, ?)",
                vec![text(&val_prod), text(&key_id), int(now), text(&val_dev), text(&key_id), int(now)],
            );
        };
        seed_tags(&mut db);
        let cond_json = serde_json::json!({
            "title": "prod only",
            "expression": "resource.matchTag('env', 'prod')"
        })
        .to_string();
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, condition_json, created_by, created_at) \
             VALUES('b-tag', 'org:default', 'sr:default:default:tagged', 'user:alice_t', 'roles/sysroot.reader', ?, 4001, ?)",
            vec![text(&cond_json), int(now)],
        );
        let take_revoked = |db: &mut Db| -> Vec<(Option<String>, Vec<String>)> {
            let rows = crate::tenancy::list_pending_volume_revocations(db, "org-default", None);
            let mut out = Vec::new();
            for r in rows {
                let cmd: crate::storage_do::RevokeMemberKeysCmd =
                    serde_json::from_str(&r.payload_json).unwrap();
                out.push((cmd.volume_id.map(|v| v.0), cmd.revoked_recipient_kids));
                crate::tenancy::delete_pending_volume_revocation(db, &r.id);
            }
            out
        };

        // 1. Bind `env=prod` -> grants access (no revocation), then UNBIND -> enqueues revocation!
        let (_, _, d_grant) = bind_tag_db(
            &mut db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            &key_id,
            &val_prod,
            4001,
            now,
        );
        assert!(d_grant.is_none());
        assert!(take_revoked(&mut db).is_empty());
        let explain = check_permission(
            &db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            Some("sysroot"),
            Some("cowfs"),
            4002,
            "sysroot.roots.mount_ro",
        );
        assert!(
            explain.allowed,
            "expected alice_t allowed while env=prod bound: explain={explain:?} tags={:?} bindings={:?}",
            list_org_tag_bindings(&db, "org:default"),
            list_explicit_bindings(&db, "org:default"),
        );

        let (_, _, d_unbind) = unbind_tag_db(
            &mut db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            &key_id,
        );
        let after_unbind = check_permission(
            &db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            Some("sysroot"),
            Some("cowfs"),
            4002,
            "sysroot.roots.mount_ro",
        );
        assert!(
            !after_unbind.allowed,
            "expected alice_t denied after unbind: after={after_unbind:?} tags={:?} bindings={:?}",
            list_org_tag_bindings(&db, "org:default"),
            list_explicit_bindings(&db, "org:default"),
        );
        assert_eq!(d_unbind.as_deref(), Some("org-default"));
        assert_eq!(
            take_revoked(&mut db),
            vec![(Some("sr_default_default_tagged".into()), vec![alice_kem.clone()])]
        );

        // 2. Re-bind `env=prod`, then UPDATE to `env=dev` -> enqueues revocation!
        let _ = bind_tag_db(
            &mut db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            &key_id,
            &val_prod,
            4001,
            now,
        );
        let (_, _, d_update) = bind_tag_db(
            &mut db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            &key_id,
            &val_dev,
            4001,
            now,
        );
        assert_eq!(d_update.as_deref(), Some("org-default"));
        assert_eq!(
            take_revoked(&mut db),
            vec![(Some("sr_default_default_tagged".into()), vec![alice_kem.clone()])]
        );

        // 3. Re-bind `env=prod`, then DELETE tag value `prod` -> enqueues revocation!
        let _ = bind_tag_db(
            &mut db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            &key_id,
            &val_prod,
            4001,
            now,
        );
        let (_, _, d_val) = delete_tag_value_db(&mut db, "org:default", "default", &val_prod);
        assert_eq!(d_val.as_deref(), Some("org-default"));
        assert_eq!(
            take_revoked(&mut db),
            vec![(Some("sr_default_default_tagged".into()), vec![alice_kem.clone()])]
        );

        // 4. Re-seed & bind `env=prod`, then DELETE tag key `env` -> enqueues revocation!
        seed_tags(&mut db);
        let _ = bind_tag_db(
            &mut db,
            "org:default",
            "default",
            "sr:default:default:tagged",
            &key_id,
            &val_prod,
            4001,
            now,
        );
        let (_, _, d_key) = delete_tag_key_db(&mut db, "org:default", "default", &key_id);
        assert_eq!(d_key.as_deref(), Some("org-default"));
        assert_eq!(
            take_revoked(&mut db),
            vec![(Some("sr_default_default_tagged".into()), vec![alice_kem])]
        );
    }

    #[test]
    fn r5_h5_h11_require_iam_blocks_writes_on_ro_volume_ids_esp() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 4101, "espowner");
        let mk_owner = |scope: Option<abi::auth_v2::RemoteScope>| ApiCaller {
            uid: 4101,
            username: "espowner".into(),
            sa_principal: None,
            session_key: None,
            scope,
            cred: None,
        };
        let owner = mk_owner(None);
        assert_eq!(
            crate::tenancy::create_org_db(
                &mut db,
                &owner,
                os_cloud_iam::tenancy::CreateOrgReq {
                    slug: "h5org".into(),
                    display_name: "H5 Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        for slug in ["esp", "root"] {
            assert_eq!(
                crate::tenancy::create_sysroot_db(
                    &mut db,
                    &owner,
                    "h5org",
                    "default",
                    os_cloud_iam::tenancy::CreateSysrootReq {
                        slug: slug.into(),
                        display_name: slug.into(),
                        backing: abi::sysroot::SysrootBacking::Cowfs,
                        image_ref: None,
                        bootable: false,
                        labels: std::collections::BTreeMap::new(),
                    },
                )
                .status,
                201
            );
        }
        // Mixed-scope credential (`sysroot_ro = false`, `volumes_ro = false`, ESP in `ro_volume_ids`).
        let mixed = mk_owner(Some(abi::auth_v2::RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["sr_h5org_default_esp".into(), "sr_h5org_default_root".into()],
            ro_volume_ids: vec!["sr_h5org_default_esp".into()],
            ..Default::default()
        }));
        assert_eq!(
            require_iam(&db, "org:h5org", "h5org", "sr:h5org:default:esp", &mixed, "sysroot.roots.posix_root", true)
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            require_iam(&db, "org:h5org", "h5org", "sr:h5org:default:esp", &mixed, "iam.oslogin.manage", true)
                .unwrap_err()
                .status,
            403
        );
        assert!(
            require_iam(&db, "org:h5org", "h5org", "sr:h5org:default:esp", &mixed, "sysroot.roots.list", false)
                .is_ok()
        );
        assert!(
            require_iam(&db, "org:h5org", "h5org", "sr:h5org:default:root", &mixed, "sysroot.roots.posix_root", true)
                .is_ok()
        );
        // Standalone `ro_volume_ids` (`volumes = false`, `volume_ids = []`) also blocks POSIX writes.
        let standalone = mk_owner(Some(abi::auth_v2::RemoteScope {
            cloud_fs: true,
            volumes: false,
            ro_volume_ids: vec!["sr_h5org_default_esp".into()],
            ..Default::default()
        }));
        assert!(!standalone.has_narrow_resource_pin());
        assert_eq!(
            require_iam(&db, "org:h5org", "h5org", "sr:h5org:default:esp", &standalone, "sysroot.roots.posix_root", true)
                .unwrap_err()
                .status,
            403
        );
        assert!(
            require_iam(&db, "org:h5org", "h5org", "sr:h5org:default:root", &standalone, "sysroot.roots.posix_root", true)
                .is_ok()
        );
    }

    #[test]
    fn h5_non_owner_admin_blocked_from_owner_sa_group_role_and_owner_lockout_deny() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 5101, "owner_u");
        crate::test_sql::user(&mut db, 5102, "admin_u");
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES('org:h5sec', 'h5sec', 'H5 Sec', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:h5sec', 5101, 'owner', ?), ('org:h5sec', 5102, 'admin', ?)",
            vec![int(now), int(now)],
        );
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) VALUES('grp:h5sec:owner-grp', 'org:h5sec', 'owner-grp', 'Owner Grp', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT INTO service_accounts(id, org_id, slug, display_name, description, posix_uid, disabled, created_by, created_at) \
             VALUES('sa:h5sec:owner-sa', 'org:h5sec', 'owner-sa', 'Owner SA', '', 200501, 0, 5101, ?)",
            vec![int(now)],
        );
        // Bind `roles/owner` to both `serviceAccount:h5sec:owner-sa` and `group:h5sec:owner-grp`.
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at) \
             VALUES('b-sa', 'org:h5sec', 'org:h5sec', 'roles/owner', 'serviceAccount:h5sec:owner-sa', NULL, 5101, ?), \
                   ('b-grp', 'org:h5sec', 'org:h5sec', 'roles/owner', 'group:h5sec:owner-grp', NULL, 5101, ?)",
            vec![int(now), int(now)],
        );

        let owner = ApiCaller {
            uid: 5101,
            username: "owner_u".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };
        let admin = ApiCaller {
            uid: 5102,
            username: "admin_u".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };

        // 1. Non-Owner Admin MUST be blocked from modifying Owner-bound SAs and Groups!
        assert_eq!(
            require_owners_manage_for_principal(
                &db,
                "org:h5sec",
                "h5sec",
                &admin,
                "serviceAccount:h5sec:owner-sa",
                true,
            )
            .unwrap_err()
            .status,
            403
        );
        assert_eq!(
            require_owners_manage_for_principal(
                &db,
                "org:h5sec",
                "h5sec",
                &admin,
                "group:h5sec:owner-grp",
                true,
            )
            .unwrap_err()
            .status,
            403
        );
        assert!(
            require_owners_manage_for_principal(
                &db,
                "org:h5sec",
                "h5sec",
                &owner,
                "serviceAccount:h5sec:owner-sa",
                true,
            )
            .is_ok()
        );
        assert!(
            require_owners_manage_for_principal(
                &db,
                "org:h5sec",
                "h5sec",
                &owner,
                "group:h5sec:owner-grp",
                true,
            )
            .is_ok()
        );

        // 2. Custom role owner-guard blocks non-Owner Admin from stripping/deleting `org.owners.manage`!
        let existing_owner_perms = vec!["org.get".to_owned(), "org.owners.manage".to_owned()];
        let stripped_perms = vec!["org.get".to_owned()];
        assert_eq!(
            validate_custom_role_owner_guard_db(
                &db,
                "org:h5sec",
                "h5sec",
                &admin,
                &existing_owner_perms,
                Some(&stripped_perms),
            )
            .unwrap_err()
            .status,
            403
        );
        assert_eq!(
            validate_custom_role_owner_guard_db(
                &db,
                "org:h5sec",
                "h5sec",
                &admin,
                &existing_owner_perms,
                None,
            )
            .unwrap_err()
            .status,
            403
        );
        assert!(
            validate_custom_role_owner_guard_db(
                &db,
                "org:h5sec",
                "h5sec",
                &owner,
                &existing_owner_perms,
                Some(&stripped_perms),
            )
            .is_ok()
        );

        // 3. Explicit Deny blocks non-Owner Admin from denying `org.owners.manage`/`iam.deny.set`/`*`,
        //    and blocks even an Owner from creating an org-wide deny locking out ALL active Owners!
        let wildcard_lockout = vec![IamDenyRule {
            denied_principals: vec!["allOrgMembers".into()],
            exception_principals: vec!["user:admin_u".into()],
            denied_permissions: vec!["*".into()],
            condition: None,
        }];
        assert_eq!(
            validate_deny_policy_create_db(
                &db,
                "org:h5sec",
                "h5sec",
                &admin,
                "org:h5sec",
                &wildcard_lockout,
            )
            .unwrap_err()
            .status,
            403
        );
        assert_eq!(
            validate_deny_policy_create_db(
                &db,
                "org:h5sec",
                "h5sec",
                &owner,
                "org:h5sec",
                &wildcard_lockout,
            )
            .unwrap_err()
            .status,
            409,
            "org-wide deny without an active Owner exception must fail 409"
        );
        let safe_with_owner_ex = vec![IamDenyRule {
            denied_principals: vec!["allOrgMembers".into()],
            exception_principals: vec!["user:owner_u".into()],
            denied_permissions: vec!["*".into()],
            condition: None,
        }];
        assert!(
            validate_deny_policy_create_db(
                &db,
                "org:h5sec",
                "h5sec",
                &owner,
                "org:h5sec",
                &safe_with_owner_ex,
            )
            .is_ok()
        );
        let owner_deny_rec = IamDenyPolicyRecord {
            id: "dp-1".into(),
            org_id: "org:h5sec".into(),
            resource_id: "org:h5sec".into(),
            display_name: "Owner deny".into(),
            rules: safe_with_owner_ex,
            created_by: 5101,
            created_at: now,
        };
        assert_eq!(
            validate_deny_policy_delete_db(&db, "org:h5sec", "h5sec", &admin, &owner_deny_rec)
                .unwrap_err()
                .status,
            403
        );
        assert!(
            validate_deny_policy_delete_db(&db, "org:h5sec", "h5sec", &owner, &owner_deny_rec)
                .is_ok()
        );
    }

    #[test]
    fn h6_sysroot_posix_rejects_reserved_fs_group_and_accepts_valid_range() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 5201, "posix_owner");
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES('org:h6', 'h6', 'H6', ?)",
            vec![int(now)],
        );
        let owner = ApiCaller {
            uid: 5201,
            username: "posix_owner".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };
        for bad_gid in [1, 999, 65_534, 65_535, 100_000, 150_000, 200_000, u32::MAX] {
            let err = update_sysroot_posix_db(
                &mut db,
                "org:h6",
                "sr:h6:default:app",
                &owner,
                &UpdateSysrootPosixReq {
                    root_squash: None,
                    fs_group: Some(bad_gid),
                },
            )
            .unwrap_err();
            assert_eq!(err.status, 400, "reserved fs_group {bad_gid} must be rejected 400");
        }

        let (cfg, _epoch, _rev) = update_sysroot_posix_db(
            &mut db,
            "org:h6",
            "sr:h6:default:app",
            &owner,
            &UpdateSysrootPosixReq {
                root_squash: Some(true),
                fs_group: Some(4500),
            },
        )
        .unwrap();
        assert_eq!(cfg.fs_group, Some(4500));
        assert_eq!(get_sysroot_posix_config(&db, "sr:h6:default:app").fs_group, Some(4500));

        // Legacy/corrupt out-of-range DB row is defensively filtered to None.
        db.run(
            "UPDATE sysroot_posix_config SET fs_group = 150001 WHERE sysroot_id = 'sr:h6:default:app'",
            vec![],
        );
        assert_eq!(get_sysroot_posix_config(&db, "sr:h6:default:app").fs_group, None);

        // Clearing with `0` succeeds.
        let (cleared, _, _) = update_sysroot_posix_db(
            &mut db,
            "org:h6",
            "sr:h6:default:app",
            &owner,
            &UpdateSysrootPosixReq {
                root_squash: None,
                fs_group: Some(0),
            },
        )
        .unwrap();
        assert_eq!(cleared.fs_group, None);
    }

    #[test]
    fn m5_corrupt_binding_condition_and_corrupt_deny_rules_fail_closed() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 5301, "alice_m5");
        crate::test_sql::user(&mut db, 5302, "bob_m5");
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES('org:m5', 'm5', 'M5', ?)",
            vec![int(now)],
        );
        // 1. Corrupt `condition_json` on an Allow binding MUST fail closed (NOT unconditional Allow!).
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at) \
             VALUES('b-corrupt', 'org:m5', 'org:m5', 'roles/owner', 'user:alice_m5', '{not-valid-json', 0, ?)",
            vec![int(now)],
        );
        let alice_res = check_permission(&db, "org:m5", "m5", "org:m5", Some("org"), None, 5301, "org.get");
        assert!(
            !alice_res.allowed,
            "corrupt binding condition_json must fail closed: {alice_res:?}"
        );

        // 2. Corrupt `rules_json` on an Explicit Deny policy MUST fail closed as `IamEffect::Deny`
        //    (NOT silently dropped into an empty deny policy!).
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:m5', 5302, 'owner', ?)",
            vec![int(now)],
        );
        assert!(
            check_permission(&db, "org:m5", "m5", "org:m5", Some("org"), None, 5302, "org.get").allowed
        );
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('dp-corrupt', 'org:m5', 'org:m5', 'Corrupt Deny', '{not-valid-json', 0, ?)",
            vec![int(now)],
        );
        let bob_res = check_permission(&db, "org:m5", "m5", "org:m5", Some("org"), None, 5302, "org.get");
        assert!(!bob_res.allowed, "corrupt deny rules_json must fail closed: {bob_res:?}");
        assert_eq!(bob_res.effect, os_cloud_iam::iam::IamEffect::Deny);
    }

    #[test]
    fn m6_oslogin_profile_blocks_reserved_names_and_unmaterialized_user_squatting() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 5401, "alice_m6");
        crate::test_sql::user(&mut db, 5402, "bob_m6");
        crate::test_sql::user(&mut db, 5403, "carol_m6");

        // 1. Reserved POSIX names & `sa-*` / `systemd-*` prefixes rejected 400.
        for reserved in ["root", "admin", "nobody", "wheel", "sa-ops", "systemd-network"] {
            let err = update_oslogin_profile_db(
                &mut db,
                5401,
                &UpdateOsLoginReq {
                    posix_username: Some(reserved.into()),
                    home_dir: None,
                    shell: None,
                },
            )
            .unwrap_err();
            assert_eq!(err.status, 400, "reserved posix_username '{reserved}' must fail 400");
        }

        // 2. Squatting an existing unmaterialized cloud user (`bob_m6`) rejected 409!
        let squat_err = update_oslogin_profile_db(
            &mut db,
            5401,
            &UpdateOsLoginReq {
                posix_username: Some("bob_m6".into()),
                home_dir: None,
                shell: None,
            },
        )
        .unwrap_err();
        assert_eq!(squat_err.status, 409, "squatting existing users.name must fail 409");

        // 3. Valid non-reserved username succeeds.
        let ok = update_oslogin_profile_db(
            &mut db,
            5401,
            &UpdateOsLoginReq {
                posix_username: Some("alice.dev".into()),
                home_dir: None,
                shell: None,
            },
        )
        .unwrap();
        assert_eq!(ok.posix_username, "alice.dev");

        // 4. Legacy `os_login_profiles` collision fallback: even if another row already took
        //    `"carol_m6"`, `ensure_oslogin_profile` materializes with unique fallback instead of
        //    silently leaving 0 rows!
        db.run(
            "INSERT INTO os_login_profiles(uid, posix_uid, posix_gid, posix_username, home_dir, shell, updated_at) \
             VALUES(5499, 105499, 105499, 'carol_m6', '/home/legacy', '/bin/osh', 1)",
            vec![],
        );
        let carol_prof = ensure_oslogin_profile(&mut db, 5403).unwrap();
        assert!(carol_prof.updated_at > 0, "carol_m6 profile must be materialized");
        assert_eq!(carol_prof.posix_username, "carol_m6-5403");
    }
}
