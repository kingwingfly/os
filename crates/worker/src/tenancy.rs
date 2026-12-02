//! Multi-Sysroot Cloud & Organization/Namespace tenancy control plane (`#116` Track B Phase B1).
//!
//! Stored in the primary `OsAuthority` (`"filesystem"`) Durable Object SQLite alongside
//! `users`, `sessions`, and `credentials`, preserving `SCHEMA_VERSION = "10"` via idempotent
//! `CREATE TABLE IF NOT EXISTS` statements.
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
        CloudContextResponse, DEFAULT_NS_ID, DEFAULT_NS_SLUG, DEFAULT_ORG_ID, DEFAULT_ORG_SLUG,
        DEFAULT_SYSROOT_ID, DEFAULT_SYSROOT_SLUG, NamespaceRecord, OrgMemberRecord, OrgRecord,
        OrgRole, SysrootBacking, SysrootRecord, valid_slug,
    },
};
use cowtree::VolumeId;
use os_cloud_iam::{
    iam::{IamEffect, resolve_posix_identity},
    tenancy::{
        BreakGlassReq, CreateGroupReq, CreateNamespaceReq, CreateOrgReq, CreateSysrootReq,
        ForkSysrootReq, GroupMemberReq, MAX_DISPLAY_NAME_LEN, MAX_IMAGE_REF_LEN, OrgGroupRecord,
        OrgRolePolicy, UpdateSysrootLabelsReq, UpsertMemberReq, cloudfs_do_name,
        cowfs_volume_id_for, namespace_id_for, org_id_for, org_tenant_name, sysroot_id_for,
        validate_labels,
    },
};
use os_core::permissions::{Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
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
    pub do_name: String,
    pub read_only: bool,
    #[serde(default)]
    pub root_squashed: bool,
    pub credential: Option<Credential>,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub ns: String,
}

/// Which cloud service gateway is requesting tenant authorization (`#116` Phase B2).
#[derive(Clone, Copy, Debug)]
pub enum TenantService<'a> {
    Volume { volume_id: Option<&'a str> },
    Cluster,
    Registry,
}

/// Authorized tenant decision for `StorageVolume`, `ClusterState`, and `Registry` gateways.
#[derive(Clone, Debug)]
pub struct TenantGrant {
    pub tenant: String,
    pub force_ro: bool,
    pub admin: bool,
}

/// Create tenancy tables idempotently (preserving `SCHEMA_VERSION = "10"`).
pub fn schema(sql: &SqlStorage) -> Result<()> {
    for stmt in [
        "CREATE TABLE IF NOT EXISTS orgs(id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, created_at INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS namespaces(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
        "CREATE INDEX IF NOT EXISTS namespaces_org ON namespaces(org_id)",
        "CREATE TABLE IF NOT EXISTS sysroots(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, namespace_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, backing TEXT NOT NULL, tenant TEXT, volume_id TEXT, image_ref TEXT, do_name TEXT, labels_json TEXT NOT NULL DEFAULT '{}', created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(namespace_id, slug))",
        "CREATE INDEX IF NOT EXISTS sysroots_org ON sysroots(org_id, namespace_id)",
        "CREATE TABLE IF NOT EXISTS org_members(org_id TEXT NOT NULL, uid INTEGER NOT NULL, role TEXT NOT NULL, joined_at INTEGER NOT NULL, PRIMARY KEY(org_id, uid))",
        "CREATE INDEX IF NOT EXISTS org_members_uid ON org_members(uid)",
        "CREATE TABLE IF NOT EXISTS org_groups(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
        "CREATE TABLE IF NOT EXISTS org_group_members(group_id TEXT NOT NULL, uid INTEGER NOT NULL, PRIMARY KEY(group_id, uid))",
        "CREATE TABLE IF NOT EXISTS cloud_config(k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    ] {
        sql.exec(stmt, None)?;
    }
    Ok(())
}

/// Idempotently seed the default org, namespace, legacy `"filesystem"` sysroot, and memberships.
pub fn ensure_bootstrap(db: &mut Db) {
    let now = auth::now();
    db.run(
        "INSERT OR IGNORE INTO orgs(id, slug, display_name, created_at) VALUES(?, ?, ?, ?)",
        vec![
            text(DEFAULT_ORG_ID),
            text(DEFAULT_ORG_SLUG),
            text("Default Organization"),
            int(now),
        ],
    );
    db.run(
        "INSERT OR IGNORE INTO namespaces(id, org_id, slug, display_name, created_at) VALUES(?, ?, ?, ?, ?)",
        vec![
            text(DEFAULT_NS_ID),
            text(DEFAULT_ORG_ID),
            text(DEFAULT_NS_SLUG),
            text("default"),
            int(now),
        ],
    );
    db.run(
        "INSERT OR IGNORE INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, do_name, labels_json, created_by, created_at) VALUES(?, ?, ?, ?, ?, 'cloudfs', NULL, NULL, NULL, 'filesystem', '{}', 0, ?)",
        vec![
            text(DEFAULT_SYSROOT_ID),
            text(DEFAULT_ORG_ID),
            text(DEFAULT_NS_ID),
            text(DEFAULT_SYSROOT_SLUG),
            text("Default Cloud Sysroot"),
            int(now),
        ],
    );
    db.run(
        "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, 0, 'owner', ?)",
        vec![text(DEFAULT_ORG_ID), int(now)],
    );
    // Ensure any pre-existing non-guest accounts are members of org:default.
    for (_, user) in db.users() {
        if user.id != 0 && !is_guest_id(user.id) {
            db.run(
                "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, 'member', ?)",
                vec![text(DEFAULT_ORG_ID), int(user.id), int(now)],
            );
        }
    }
    db.run(
        "INSERT OR IGNORE INTO cloud_config(k, v) VALUES('break_glass_disabled', '0')",
        vec![],
    );
}

/// Add a newly created non-guest cloud account to `org:default` as `member`.
pub fn add_default_org_member(db: &mut Db, uid: u32) {
    if is_guest_id(uid) {
        return;
    }
    let role = if uid == 0 { "owner" } else { "member" };
    db.run(
        "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?)",
        vec![text(DEFAULT_ORG_ID), int(uid), text(role), int(auth::now())],
    );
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

/// True when at least one unlocked non-root `Owner` or `Admin` exists in `org_id`.
pub fn has_non_root_org_admin(db: &Db, org_id: &str) -> bool {
    let candidates = db.rows::<UidRow>(
        "SELECT uid FROM org_members WHERE org_id = ? AND uid != 0 AND role IN ('owner', 'admin')",
        vec![text(org_id)],
    );
    candidates.into_iter().any(|row| {
        db.user_by_id(row.uid)
            .is_some_and(|(_, u)| !u.locked && !is_guest_id(u.id))
    })
}

fn owner_count(db: &Db, org_id: &str) -> usize {
    db.rows::<UidRow>(
        "SELECT uid FROM org_members WHERE org_id = ? AND role = 'owner'",
        vec![text(org_id)],
    )
    .len()
}

/// Authorize a `StorageVolume`, `ClusterState`, or `Registry` tenant shard (`u<uid>` or `org-<slug>`),
/// enforcing hybrid `policy_epoch` checks and live GCP-style IAM (including per-sysroot Governed Tags
/// and Explicit Deny when `volume_id` matches a registered `cowfs` sysroot).
pub fn authorize_tenant(
    db: &Db,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    scope: &RemoteScope,
    asked_tenant: Option<&str>,
    allow_unrestricted_other_user: bool,
    service: TenantService<'_>,
) -> Option<TenantGrant> {
    if is_guest_id(cred_uid) {
        return None;
    }
    if !crate::iam::check_scope_policy_epoch(db, scope) {
        return None;
    }
    let tenant = if let Some(pinned_org) = scope.org_id.as_deref() {
        let slug = pinned_org.strip_prefix("org:")?;
        if !valid_slug(slug) {
            return None;
        }
        let pinned_tenant = org_tenant_name(slug);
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

    let own = format!("u{cred_uid}");
    if sa_principal.is_none() && tenant == own {
        return Some(TenantGrant {
            tenant,
            force_ro: scope.sysroot_ro,
            admin: !is_node && cred_uid == 0,
        });
    }
    if let Some(slug) = tenant.strip_prefix("org-") {
        if !valid_slug(slug) {
            return None;
        }
        let org_id = org_id_for(slug);
        if get_org_by_slug(db, slug).is_none() {
            return None;
        }
        match service {
            TenantService::Volume { volume_id } => {
                let matched_sr = volume_id
                    .and_then(|vid| get_sysroot_by_volume(db, &org_id, vid))
                    .or_else(|| {
                        scope
                            .sysroot_id
                            .as_deref()
                            .and_then(|sid| get_sysroot_by_id(db, sid))
                            .filter(|sr| sr.org_id == org_id)
                    });
                if let Some(sr) = matched_sr {
                    if scope
                        .namespace_id
                        .as_deref()
                        .is_some_and(|p| p != sr.namespace_id)
                        || scope.sysroot_id.as_deref().is_some_and(|p| p != sr.id)
                    {
                        return None;
                    }
                    let backing = Some(sr.backing.as_str());
                    let ro = crate::iam::check_permission_actor(
                        db,
                        &org_id,
                        slug,
                        &sr.id,
                        Some("sysroot"),
                        backing,
                        cred_uid,
                        sa_principal,
                        "sysroot.roots.mount_ro",
                    );
                    let rw = crate::iam::check_permission_actor(
                        db,
                        &org_id,
                        slug,
                        &sr.id,
                        Some("sysroot"),
                        backing,
                        cred_uid,
                        sa_principal,
                        "sysroot.roots.mount_rw",
                    );
                    let vol_rw = crate::iam::check_permission_actor(
                        db,
                        &org_id,
                        slug,
                        &sr.id,
                        Some("sysroot"),
                        backing,
                        cred_uid,
                        sa_principal,
                        "volume.write",
                    );
                    let adm = crate::iam::check_permission_actor(
                        db,
                        &org_id,
                        slug,
                        &sr.id,
                        Some("sysroot"),
                        backing,
                        cred_uid,
                        sa_principal,
                        "volume.admin",
                    );
                    if !ro.allowed && !rw.allowed {
                        return None;
                    }
                    let can_write = rw.allowed && vol_rw.effect != IamEffect::Deny;
                    return Some(TenantGrant {
                        tenant,
                        force_ro: !can_write || scope.sysroot_ro,
                        admin: !is_node && adm.allowed,
                    });
                }
                let res_id = scope.namespace_id.as_deref().unwrap_or(&org_id);
                let ro = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("volume"),
                    None,
                    cred_uid,
                    sa_principal,
                    "volume.read",
                );
                let rw = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("volume"),
                    None,
                    cred_uid,
                    sa_principal,
                    "volume.write",
                );
                let adm = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("volume"),
                    None,
                    cred_uid,
                    sa_principal,
                    "volume.admin",
                );
                if !ro.allowed && !rw.allowed {
                    return None;
                }
                return Some(TenantGrant {
                    tenant,
                    force_ro: !rw.allowed || scope.sysroot_ro,
                    admin: !is_node && adm.allowed,
                });
            }
            TenantService::Cluster => {
                let res_id = scope.namespace_id.as_deref().unwrap_or(&org_id);
                let rd = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("cluster"),
                    None,
                    cred_uid,
                    sa_principal,
                    "cluster.read",
                );
                let wt = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("cluster"),
                    None,
                    cred_uid,
                    sa_principal,
                    "cluster.write",
                );
                let adm = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("cluster"),
                    None,
                    cred_uid,
                    sa_principal,
                    "cluster.admin",
                );
                if !rd.allowed && !wt.allowed {
                    return None;
                }
                return Some(TenantGrant {
                    tenant,
                    force_ro: !wt.allowed || scope.sysroot_ro,
                    admin: !is_node && adm.allowed,
                });
            }
            TenantService::Registry => {
                let res_id = scope.namespace_id.as_deref().unwrap_or(&org_id);
                let pull = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("registry"),
                    None,
                    cred_uid,
                    sa_principal,
                    "registry.pull",
                );
                let push = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("registry"),
                    None,
                    cred_uid,
                    sa_principal,
                    "registry.push",
                );
                let adm = crate::iam::check_permission_actor(
                    db,
                    &org_id,
                    slug,
                    res_id,
                    Some("registry"),
                    None,
                    cred_uid,
                    sa_principal,
                    "registry.admin",
                );
                if !pull.allowed && !push.allowed {
                    return None;
                }
                return Some(TenantGrant {
                    tenant,
                    force_ro: !push.allowed || scope.sysroot_ro,
                    admin: !is_node && adm.allowed,
                });
            }
        }
    }
    if sa_principal.is_none()
        && allow_unrestricted_other_user
        && !is_node
        && cred_uid == 0
        && abi::cluster_state::valid_tenant_name(&tenant)
    {
        return Some(TenantGrant {
            tenant,
            force_ro: false,
            admin: true,
        });
    }
    None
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

pub(crate) fn get_org_by_slug(db: &Db, slug: &str) -> Option<OrgRecord> {
    db.rows::<OrgRow>(
        "SELECT id, slug, display_name, created_at FROM orgs WHERE slug = ?",
        vec![text(slug)],
    )
    .pop()
    .map(Into::into)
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
    db.rows::<SysrootRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.namespace_id, n.slug AS namespace_slug, \
         s.slug, s.display_name, s.backing, s.tenant, s.volume_id, s.image_ref, s.do_name, \
         s.labels_json, s.created_by, s.created_at \
         FROM sysroots s \
         JOIN orgs o ON o.id = s.org_id \
         JOIN namespaces n ON n.id = s.namespace_id \
         WHERE s.id = ?",
        vec![text(sysroot_id)],
    )
    .pop()
    .and_then(SysrootRow::into_record)
}

pub(crate) fn get_sysroot_by_volume(db: &Db, org_id: &str, volume_id: &str) -> Option<SysrootRecord> {
    db.rows::<SysrootRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.namespace_id, n.slug AS namespace_slug, \
         s.slug, s.display_name, s.backing, s.tenant, s.volume_id, s.image_ref, s.do_name, \
         s.labels_json, s.created_by, s.created_at \
         FROM sysroots s \
         JOIN orgs o ON o.id = s.org_id \
         JOIN namespaces n ON n.id = s.namespace_id \
         WHERE s.org_id = ? AND s.volume_id = ?",
        vec![text(org_id), text(volume_id)],
    )
    .pop()
    .and_then(SysrootRow::into_record)
}

pub(crate) fn get_sysroot_by_slug(db: &Db, namespace_id: &str, slug: &str) -> Option<SysrootRecord> {
    db.rows::<SysrootRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.namespace_id, n.slug AS namespace_slug, \
         s.slug, s.display_name, s.backing, s.tenant, s.volume_id, s.image_ref, s.do_name, \
         s.labels_json, s.created_by, s.created_at \
         FROM sysroots s \
         JOIN orgs o ON o.id = s.org_id \
         JOIN namespaces n ON n.id = s.namespace_id \
         WHERE s.namespace_id = ? AND s.slug = ?",
        vec![text(namespace_id), text(slug)],
    )
    .pop()
    .and_then(SysrootRow::into_record)
}

fn list_user_orgs(db: &Db, uid: u32, pinned_org: Option<&str>) -> Vec<OrgRecord> {
    let rows = db.rows::<OrgRow>(
        "SELECT id, slug, display_name, created_at FROM orgs ORDER BY created_at, slug",
        vec![],
    );
    rows.into_iter()
        .filter(|o| pinned_org.is_none_or(|p| p == o.id))
        .filter(|o| crate::iam::user_has_any_org_access(db, &o.id, &o.slug, uid))
        .map(Into::into)
        .collect()
}

fn list_user_memberships(db: &Db, uid: u32, pinned_org: Option<&str>) -> Vec<OrgMemberRecord> {
    let uname = db.username(uid);
    db.rows::<MemberRow>(
        "SELECT org_id, uid, role, joined_at FROM org_members WHERE uid = ? ORDER BY org_id",
        vec![int(uid)],
    )
    .into_iter()
    .filter(|m| pinned_org.is_none_or(|p| p == m.org_id))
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

fn list_user_namespaces(
    db: &Db,
    uid: u32,
    pinned_org: Option<&str>,
    pinned_ns: Option<&str>,
) -> Vec<NamespaceRecord> {
    let orgs = list_user_orgs(db, uid, pinned_org);
    let mut out = Vec::new();
    for org in orgs {
        for ns in list_org_namespaces(db, &org.id) {
            if pinned_ns.is_some_and(|p| p != ns.id) {
                continue;
            }
            if crate::iam::check_permission(
                db,
                &org.id,
                &org.slug,
                &ns.id,
                Some("namespace"),
                None,
                uid,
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
         WHERE s.namespace_id = ? ORDER BY s.created_at, s.slug",
        vec![text(namespace_id)],
    )
    .into_iter()
    .filter_map(SysrootRow::into_record)
    .collect()
}

fn list_user_sysroots(
    db: &Db,
    uid: u32,
    pinned_org: Option<&str>,
    pinned_ns: Option<&str>,
    pinned_sr: Option<&str>,
) -> Vec<SysrootRecord> {
    let orgs = list_user_orgs(db, uid, pinned_org);
    let mut out = Vec::new();
    for org in orgs {
        for ns in list_org_namespaces(db, &org.id) {
            if pinned_ns.is_some_and(|p| p != ns.id) {
                continue;
            }
            for sr in list_namespace_sysroots(db, &ns.id) {
                if pinned_sr.is_some_and(|p| p != sr.id) {
                    continue;
                }
                if crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    Some("sysroot"),
                    Some(sr.backing.as_str()),
                    uid,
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
                "SELECT uid FROM org_group_members WHERE group_id = ? ORDER BY uid",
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
    pub(crate) fn pinned_org(&self) -> Option<&str> {
        self.scope.as_ref().and_then(|s| s.org_id.as_deref())
    }
    pub(crate) fn pinned_ns(&self) -> Option<&str> {
        self.scope.as_ref().and_then(|s| s.namespace_id.as_deref())
    }
    pub(crate) fn pinned_sr(&self) -> Option<&str> {
        self.scope.as_ref().and_then(|s| s.sysroot_id.as_deref())
    }
    pub(crate) fn forced_ro(&self) -> bool {
        self.scope.as_ref().is_some_and(|s| s.sysroot_ro)
    }
    pub(crate) fn allows_org(&self, org_id: &str) -> bool {
        self.pinned_org().is_none_or(|p| p == org_id)
    }
}

pub(crate) fn resolve_api_caller(
    db: &Db,
    proc_token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
) -> std::result::Result<Option<ApiCaller>, Reply> {
    if let Some(tok) = proc_token.filter(|t| !t.is_empty()) {
        let has_cookie = key.is_some() || guest.is_some();
        let cookie_ns = Db::namespace(key, guest);
        let Some(cred) = creds::resolve_service_cred(db, tok, has_cookie, &cookie_ns) else {
            return Err(Reply::error("Invalid or expired service credential", 401));
        };
        if cred.job().is_some()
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

fn valid_image_ref(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= MAX_IMAGE_REF_LEN
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'@')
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
    let has_cookie = key.is_some() || guest.is_some();
    let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());

    api::run(state, move |db| {
        let Some(sr) = get_sysroot_by_id(db, &asked.sysroot_id) else {
            return api::errno_reply(&Errno::ENOENT.into());
        };
        if sr.backing != SysrootBacking::Cloudfs {
            return api::errno_reply(&Errno::EINVAL.into());
        }
        let Some(do_name) = sr.do_name.clone() else {
            return api::errno_reply(&Errno::EIO.into());
        };

        if let Some(tok) = asked.credential.as_deref().filter(|t| !t.is_empty()) {
            let Some(mut cred) = creds::resolve_service_cred(db, tok, has_cookie, &cookie_ns) else {
                return api::errno_reply(&Errno::EACCES.into());
            };
            if cred.job().is_some()
                || is_guest_id(cred.uid)
                || cred.check_instance(instance_id.as_deref()).is_err()
                || cred.cloud().is_err()
            {
                return api::errno_reply(&Errno::EACCES.into());
            }
            let scope = cred.scope().unwrap_or_default();
            if !crate::iam::check_scope_policy_epoch(db, &scope) {
                return api::errno_reply(&Errno::EACCES.into());
            }
            if scope.org_id.as_deref().is_some_and(|p| p != sr.org_id)
                || scope
                    .namespace_id
                    .as_deref()
                    .is_some_and(|p| p != sr.namespace_id)
                || scope.sysroot_id.as_deref().is_some_and(|p| p != sr.id)
            {
                return api::errno_reply(&Errno::EACCES.into());
            }
            let backing = Some(sr.backing.as_str());
            let sa_p = cred.sa_principal();
            let can_ro = crate::iam::check_permission_actor(
                db,
                &sr.org_id,
                &sr.org_slug,
                &sr.id,
                Some("sysroot"),
                backing,
                cred.uid,
                sa_p.as_deref(),
                "sysroot.roots.mount_ro",
            )
            .allowed;
            let can_rw = crate::iam::check_permission_actor(
                db,
                &sr.org_id,
                &sr.org_slug,
                &sr.id,
                Some("sysroot"),
                backing,
                cred.uid,
                sa_p.as_deref(),
                "sysroot.roots.mount_rw",
            )
            .allowed;
            if !can_ro && !can_rw {
                return api::errno_reply(&Errno::EACCES.into());
            }
            let read_only = !can_rw || scope.sysroot_ro;
            let has_posix_root = sa_p.is_none()
                && crate::iam::check_permission(
                    db,
                    &sr.org_id,
                    &sr.org_slug,
                    &sr.id,
                    Some("sysroot"),
                    backing,
                    cred.uid,
                    "sysroot.roots.posix_root",
                )
                .allowed;
            let posix_cfg = crate::iam::get_sysroot_posix_config(db, &sr.id);
            let (puid, pgid, org_gids) = if sa_p.is_some() {
                (cred.uid, cred.gid, Vec::new())
            } else {
                let prof = crate::iam::get_or_default_oslogin_profile(db, cred.uid);
                let pu = prof
                    .as_ref()
                    .map(|p| p.posix_uid)
                    .unwrap_or_else(|| os_cloud_iam::iam::default_oslogin_posix_uid(cred.uid));
                let pg = prof.as_ref().map(|p| p.posix_gid).unwrap_or(pu);
                (pu, pg, crate::iam::caller_org_group_gids(db, &sr.org_id, cred.uid))
            };
            let resolved = resolve_posix_identity(
                cred.uid,
                puid,
                pgid,
                &org_gids,
                read_only,
                has_posix_root,
                posix_cfg.root_squash,
                posix_cfg.fs_group,
            );
            cred.uid = resolved.uid;
            cred.gid = resolved.gid;
            let groups_set: BTreeSet<u32> = resolved.groups.iter().copied().collect();
            cred.groups = serde_json::to_string(&groups_set).unwrap_or_else(|_| "[]".into());
            let authorized = AuthorizedSysroot {
                sysroot_id: sr.id,
                do_name,
                read_only,
                root_squashed: resolved.root_squashed,
                uid: resolved.uid,
                gid: resolved.gid,
                groups: resolved.groups,
                ns: cred.ns.clone(),
                credential: Some(cred),
            };
            return Reply::ok(json!(authorized));
        }

        // Cookie-only request (e.g. direct `/api/file?path=...&sysroot=...`): never allow guests.
        if !auth::signed_in(db, key.as_deref()) {
            return api::errno_reply(&Errno::EACCES.into());
        }
        let who = auth::identity(db, key.as_deref());
        if is_guest_id(who.id) {
            return api::errno_reply(&Errno::EACCES.into());
        }
        let backing = Some(sr.backing.as_str());
        let can_ro = crate::iam::check_permission(
            db,
            &sr.org_id,
            &sr.org_slug,
            &sr.id,
            Some("sysroot"),
            backing,
            who.id,
            "sysroot.roots.mount_ro",
        )
        .allowed;
        let can_rw = crate::iam::check_permission(
            db,
            &sr.org_id,
            &sr.org_slug,
            &sr.id,
            Some("sysroot"),
            backing,
            who.id,
            "sysroot.roots.mount_rw",
        )
        .allowed;
        if !can_ro && !can_rw {
            return api::errno_reply(&Errno::EACCES.into());
        }
        let read_only = !can_rw;
        let has_posix_root = crate::iam::check_permission(
            db,
            &sr.org_id,
            &sr.org_slug,
            &sr.id,
            Some("sysroot"),
            backing,
            who.id,
            "sysroot.roots.posix_root",
        )
        .allowed;
        let posix_cfg = crate::iam::get_sysroot_posix_config(db, &sr.id);
        let prof = crate::iam::get_or_default_oslogin_profile(db, who.id);
        let puid = prof
            .as_ref()
            .map(|p| p.posix_uid)
            .unwrap_or_else(|| os_cloud_iam::iam::default_oslogin_posix_uid(who.id));
        let pgid = prof.as_ref().map(|p| p.posix_gid).unwrap_or(puid);
        let org_gids = crate::iam::caller_org_group_gids(db, &sr.org_id, who.id);
        let resolved = resolve_posix_identity(
            who.id,
            puid,
            pgid,
            &org_gids,
            read_only,
            has_posix_root,
            posix_cfg.root_squash,
            posix_cfg.fs_group,
        );
        let authorized = AuthorizedSysroot {
            sysroot_id: sr.id,
            do_name,
            read_only,
            root_squashed: resolved.root_squashed,
            credential: None,
            uid: resolved.uid,
            gid: resolved.gid,
            groups: resolved.groups,
            ns: cookie_ns,
        };
        Reply::ok(json!(authorized))
    })
}

// ---------------------------------------------------------------------------
// Public `/api/cloud/*` control plane router
// ---------------------------------------------------------------------------

pub async fn handle(
    req: &mut Request,
    env: &Env,
    state: &State,
    key: Option<String>,
    guest: Option<String>,
) -> Result<Reply> {
    let url = req.url()?;
    let path = url.path().to_string();
    let method = req.method();
    let proc_token = req.headers().get("X-Process-Token")?;
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());

    let rest = path.strip_prefix("/api/cloud").unwrap_or("");
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();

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

    // GET /api/cloud/context (returns signed_in: false cleanly when signed out)
    if method == Method::Get && segs.as_slice() == ["context"] {
        return api::run(state, move |db| {
            let caller = match resolve_api_caller(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
            ) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let bg_disabled = break_glass_disabled(db);
            let Some(c) = caller else {
                return Reply::ok(json!(CloudContextResponse {
                    signed_in: false,
                    uid: os_core::permissions::GUEST,
                    username: "guest".into(),
                    break_glass_disabled: bg_disabled,
                    can_manage_break_glass: false,
                    default_org_id: DEFAULT_ORG_ID.into(),
                    default_namespace_id: DEFAULT_NS_ID.into(),
                    default_sysroot_id: DEFAULT_SYSROOT_ID.into(),
                    orgs: Vec::new(),
                    memberships: Vec::new(),
                    namespaces: Vec::new(),
                    sysroots: Vec::new(),
                }));
            };
            let can_manage_bg = c.pinned_org().is_none_or(|p| p == DEFAULT_ORG_ID)
                && member_role(db, DEFAULT_ORG_ID, c.uid).is_some_and(OrgRole::can_manage_org);
            let resp = CloudContextResponse {
                signed_in: true,
                uid: c.uid,
                username: c.username.clone(),
                break_glass_disabled: bg_disabled,
                can_manage_break_glass: can_manage_bg,
                default_org_id: DEFAULT_ORG_ID.into(),
                default_namespace_id: DEFAULT_NS_ID.into(),
                default_sysroot_id: DEFAULT_SYSROOT_ID.into(),
                orgs: list_user_orgs(db, c.uid, c.pinned_org()),
                memberships: list_user_memberships(db, c.uid, c.pinned_org()),
                namespaces: list_user_namespaces(db, c.uid, c.pinned_org(), c.pinned_ns()),
                sysroots: list_user_sysroots(
                    db,
                    c.uid,
                    c.pinned_org(),
                    c.pinned_ns(),
                    c.pinned_sr(),
                ),
            };
            Reply::ok(json!(resp))
        });
    }

    // POST /api/cloud/admin/break-glass
    if method == Method::Post && segs.as_slice() == ["admin", "break-glass"] {
        let Ok(body) = req.json::<BreakGlassReq>().await else {
            return Ok(Reply::error("Invalid break-glass request", 400));
        };
        return api::run(state, move |db| {
            let caller = match resolve_api_caller(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            if caller.pinned_org().is_some_and(|p| p != DEFAULT_ORG_ID) || caller.forced_ro() {
                return Reply::error("Credential scope cannot manage break-glass settings", 403);
            }
            if !member_role(db, DEFAULT_ORG_ID, caller.uid).is_some_and(OrgRole::can_manage_org) {
                return Reply::error("Only an Owner or Admin of org:default may change break-glass policy", 403);
            }
            if body.disabled && !has_non_root_org_admin(db, DEFAULT_ORG_ID) {
                return Reply::error(
                    "Cannot disable break-glass root login until at least one unlocked non-root Owner or Admin exists in org:default",
                    409,
                );
            }
            set_break_glass_disabled(db, body.disabled);
            Reply::ok(json!({
                "break_glass_disabled": body.disabled,
                "has_non_root_admin": has_non_root_org_admin(db, DEFAULT_ORG_ID),
            }))
        });
    }

    // GET / POST /api/cloud/orgs
    if segs.as_slice() == ["orgs"] {
        match method {
            Method::Get => {
                return api::run(state, move |db| {
                    let caller = match resolve_api_caller(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                        Err(r) => return r,
                    };
                    Reply::ok(json!({ "orgs": list_user_orgs(db, caller.uid, caller.pinned_org()) }))
                });
            }
            Method::Post => {
                let Ok(body) = req.json::<CreateOrgReq>().await else {
                    return Ok(Reply::error("Invalid create organization request", 400));
                };
                if !valid_slug(&body.slug) {
                    return Ok(Reply::error(
                        "Invalid organization slug (lowercase alphanumeric and hyphens, 1-32 chars)",
                        400,
                    ));
                }
                let display_name = match clean_display_name(&body.display_name, &body.slug) {
                    Ok(v) => v,
                    Err(r) => return Ok(r),
                };
                return api::run(state, move |db| {
                    let caller = match resolve_api_caller(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                        Err(r) => return r,
                    };
                    if caller.pinned_org().is_some() || caller.forced_ro() {
                        return Reply::error(
                            "Org-scoped or read-only credentials cannot create organizations",
                            403,
                        );
                    }
                    if get_org_by_slug(db, &body.slug).is_some() {
                        return Reply::error("Organization already exists", 409);
                    }
                    let now = auth::now();
                    let org_id = org_id_for(&body.slug);
                    let ns_id = namespace_id_for(&body.slug, DEFAULT_NS_SLUG);
                    db.run(
                        "INSERT INTO orgs(id, slug, display_name, created_at) VALUES(?, ?, ?, ?)",
                        vec![text(&org_id), text(&body.slug), text(&display_name), int(now)],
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
                    let org = OrgRecord {
                        id: org_id.clone(),
                        slug: body.slug.clone(),
                        display_name,
                        created_at: now,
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
                });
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

    // Phase B2 IAM, Governed Tags, OS Login POSIX NSS, and Sysroot POSIX config routes.
    if let Some(reply) = crate::iam::handle_org_route(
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

    // Phase B3 Service Accounts, Workload Identity, Org Security Policies, Org OIDC IdPs, and Audit Log.
    if let Some(reply) = crate::identity::handle_org_route(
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

    match (method.clone(), &segs[2..]) {
        // GET /api/cloud/orgs/:org/members
        (Method::Get, ["members"]) => api::run(state, move |db| {
            let caller = match resolve_api_caller(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug) else {
                return Reply::error("Organization not found", 404);
            };
            if !caller.allows_org(&org.id)
                || !crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    Some("org"),
                    None,
                    caller.uid,
                    "org.members.list",
                )
                .allowed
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
            api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                if !crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    Some("org"),
                    None,
                    caller.uid,
                    "org.members.manage",
                )
                .allowed
                {
                    return Reply::error("Requires Owner or Admin role", 403);
                }
                let Some(target) = db.user(&body.username) else {
                    return Reply::error("Cloud account not found", 404);
                };
                if is_guest_id(target.id) {
                    return Reply::error("Cannot add guest account to an organization", 400);
                }
                let existing_role = member_role(db, &org.id, target.id);
                if (body.role == OrgRole::Owner || existing_role == Some(OrgRole::Owner))
                    && !crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        Some("org"),
                        None,
                        caller.uid,
                        "org.owners.manage",
                    )
                    .allowed
                {
                    return Reply::error("Only an Owner may grant or modify the Owner role", 403);
                }
                if existing_role == Some(OrgRole::Owner)
                    && body.role != OrgRole::Owner
                    && owner_count(db, &org.id) <= 1
                {
                    return Reply::error("Cannot demote the last Owner of an organization", 409);
                }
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
                let epoch = crate::iam::bump_policy_epoch(db, &org.id);
                let _ = crate::iam::revoke_stale_org_credentials(db, &org.id, epoch, Some(target.id));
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
                Reply::ok(json!({
                    "member": OrgMemberRecord {
                        org_id: org.id,
                        uid: target.id,
                        username: body.username,
                        role: body.role,
                        joined_at: now,
                    },
                    "policy_epoch": epoch,
                }))
            })
        }

        // DELETE /api/cloud/orgs/:org/members/:username
        (Method::Delete, ["members", target_name]) => {
            let target_name = (*target_name).to_string();
            api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                if !crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    Some("org"),
                    None,
                    caller.uid,
                    "org.members.manage",
                )
                .allowed
                {
                    return Reply::error("Requires Owner or Admin role", 403);
                }
                let Some(target) = db.user(&target_name) else {
                    return Reply::error("Cloud account not found", 404);
                };
                let Some(target_role) = member_role(db, &org.id, target.id) else {
                    return Reply::error("Account is not a member of this organization", 404);
                };
                if target_role == OrgRole::Owner
                    && !crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        Some("org"),
                        None,
                        caller.uid,
                        "org.owners.manage",
                    )
                    .allowed
                {
                    return Reply::error("Only an Owner may remove an Owner", 403);
                }
                if target_role == OrgRole::Owner && owner_count(db, &org.id) <= 1 {
                    return Reply::error("Cannot remove the last Owner of an organization", 409);
                }
                db.run(
                    "DELETE FROM org_members WHERE org_id = ? AND uid = ?",
                    vec![text(&org.id), int(target.id)],
                );
                db.run(
                    "DELETE FROM org_group_members WHERE uid = ? AND group_id IN (SELECT id FROM org_groups WHERE org_id = ?)",
                    vec![int(target.id), text(&org.id)],
                );
                let epoch = crate::iam::bump_policy_epoch(db, &org.id);
                let _ = crate::iam::revoke_stale_org_credentials(db, &org.id, epoch, Some(target.id));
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
                Reply::ok(json!({ "removed": target_name, "policy_epoch": epoch }))
            })
        }

        // GET /api/cloud/orgs/:org/groups
        (Method::Get, ["groups"]) => api::run(state, move |db| {
            let caller = match resolve_api_caller(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
            ) {
                Ok(Some(c)) => c,
                Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug) else {
                return Reply::error("Organization not found", 404);
            };
            if !caller.allows_org(&org.id)
                || !crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    Some("org"),
                    None,
                    caller.uid,
                    "org.groups.list",
                )
                .allowed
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
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                if !crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    Some("org"),
                    None,
                    caller.uid,
                    "org.groups.manage",
                )
                .allowed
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
            api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id)
                    || caller.forced_ro()
                    || !crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        Some("org"),
                        None,
                        caller.uid,
                        "org.groups.manage",
                    )
                    .allowed
                {
                    return Reply::error("Requires Owner or Admin role", 403);
                }
                let group_id = format!("grp:{}:{group_slug}", org.slug);
                if db
                    .rows::<GroupRow>(
                        "SELECT id, org_id, slug, display_name, created_at FROM org_groups WHERE id = ?",
                        vec![text(&group_id)],
                    )
                    .is_empty()
                {
                    return Reply::error("Group not found", 404);
                }
                let Some(target) = db.user(&body.username) else {
                    return Reply::error("Cloud account not found", 404);
                };
                if member_role(db, &org.id, target.id).is_none() {
                    return Reply::error("Account must be a member of the organization first", 400);
                }
                db.run(
                    "INSERT OR IGNORE INTO org_group_members(group_id, uid) VALUES(?, ?)",
                    vec![text(&group_id), int(target.id)],
                );
                let epoch = crate::iam::bump_policy_epoch(db, &org.id);
                Reply::ok(json!({
                    "group_id": group_id,
                    "uid": target.id,
                    "username": body.username,
                    "policy_epoch": epoch,
                }))
            })
        }

        // DELETE /api/cloud/orgs/:org/groups/:group/members/:username
        (Method::Delete, ["groups", group_slug, "members", target_name]) => {
            let group_slug = (*group_slug).to_string();
            let target_name = (*target_name).to_string();
            api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id)
                    || caller.forced_ro()
                    || !crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &org.id,
                        Some("org"),
                        None,
                        caller.uid,
                        "org.groups.manage",
                    )
                    .allowed
                {
                    return Reply::error("Requires Owner or Admin role", 403);
                }
                let Some(target) = db.user(&target_name) else {
                    return Reply::error("Cloud account not found", 404);
                };
                let group_id = format!("grp:{}:{group_slug}", org.slug);
                db.run(
                    "DELETE FROM org_group_members WHERE group_id = ? AND uid = ?",
                    vec![text(&group_id), int(target.id)],
                );
                let epoch = crate::iam::bump_policy_epoch(db, &org.id);
                let _ = crate::iam::revoke_stale_org_credentials(db, &org.id, epoch, Some(target.id));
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
                Reply::ok(json!({ "removed": target_name, "policy_epoch": epoch }))
            })
        }

        // GET /api/cloud/orgs/:org/namespaces
        (Method::Get, ["namespaces"]) => api::run(state, move |db| {
            let caller = match resolve_api_caller(
                db,
                proc_token.as_deref(),
                instance_id.as_deref(),
                key.as_deref(),
                guest.as_deref(),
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
            if !caller.allows_org(&org.id)
                || (caller.sa_principal.is_none()
                    && !crate::iam::user_has_any_org_access(db, &org.id, &org.slug, caller.uid))
            {
                return Reply::error("Not a member of this organization", 403);
            }
            let namespaces: Vec<_> = list_org_namespaces(db, &org.id)
                .into_iter()
                .filter(|n| caller.pinned_ns().is_none_or(|p| p == n.id))
                .filter(|n| {
                    crate::iam::check_permission_actor(
                        db,
                        &org.id,
                        &org.slug,
                        &n.id,
                        Some("namespace"),
                        None,
                        caller.uid,
                        caller.sa_principal.as_deref(),
                        "namespace.list",
                    )
                    .allowed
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
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id)
                    || caller.pinned_ns().is_some()
                    || caller.forced_ro()
                {
                    return Reply::error("Permission denied", 403);
                }
                if !crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    Some("org"),
                    None,
                    caller.uid,
                    "namespace.create",
                )
                .allowed
                {
                    return Reply::error("IAM denied namespace.create in this organization", 403);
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
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
                if !caller.allows_org(&org.id)
                    || (caller.sa_principal.is_none()
                        && !crate::iam::user_has_any_org_access(db, &org.id, &org.slug, caller.uid))
                {
                    return Reply::error("Not a member of this organization", 403);
                }
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                    return Reply::error("Permission denied", 403);
                }
                let sysroots: Vec<_> = list_namespace_sysroots(db, &ns.id)
                    .into_iter()
                    .filter(|s| caller.pinned_sr().is_none_or(|p| p == s.id))
                    .filter(|s| {
                        crate::iam::check_permission_actor(
                            db,
                            &org.id,
                            &org.slug,
                            &s.id,
                            Some("sysroot"),
                            Some(s.backing.as_str()),
                            caller.uid,
                            caller.sa_principal.as_deref(),
                            "sysroot.roots.list",
                        )
                        .allowed
                    })
                    .collect();
                Reply::ok(json!({ "sysroots": sysroots }))
            })
        }

        // POST /api/cloud/orgs/:org/namespaces/:ns/sysroots
        (Method::Post, ["namespaces", ns_slug, "sysroots"]) => {
            let ns_slug = (*ns_slug).to_string();
            let Ok(mut body) = req.json::<CreateSysrootReq>().await else {
                return Ok(Reply::error("Invalid create sysroot request", 400));
            };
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
            if body.backing == SysrootBacking::Oci {
                if !body
                    .image_ref
                    .as_deref()
                    .is_some_and(valid_image_ref)
                {
                    return Ok(Reply::error(
                        "OCI sysroots require a valid non-empty image_ref",
                        400,
                    ));
                }
            } else if body.image_ref.is_some() {
                return Ok(Reply::error(
                    "image_ref is only valid for oci-backed sysroots",
                    400,
                ));
            }
            api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id)
                    || caller.pinned_sr().is_some()
                    || caller.forced_ro()
                {
                    return Reply::error("Permission denied", 403);
                }
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                if caller.pinned_ns().is_some_and(|p| p != ns.id) {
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
                let sr_id = sysroot_id_for(&org.slug, &ns.slug, &body.slug);
                let create_eval = crate::iam::check_permission_actor(
                    db,
                    &org.id,
                    &org.slug,
                    &sr_id,
                    Some("sysroot"),
                    Some(body.backing.as_str()),
                    caller.uid,
                    caller.sa_principal.as_deref(),
                    "sysroot.roots.create",
                );
                if !create_eval.allowed {
                    return Reply::error(&format!("Permission denied: {}", create_eval.reason), 403);
                }
                if get_sysroot_by_slug(db, &ns.id, &body.slug).is_some() {
                    return Reply::error("Sysroot already exists in this namespace", 409);
                }
                let now = auth::now();
                let (tenant, volume_id, do_name) = match body.backing {
                    SysrootBacking::Cowfs | SysrootBacking::Oci => (
                        Some(org_tenant_name(&org.slug)),
                        Some(cowfs_volume_id_for(&org.slug, &ns.slug, &body.slug)),
                        None,
                    ),
                    SysrootBacking::Cloudfs => (None, None, Some(cloudfs_do_name(&sr_id))),
                };
                let labels_json = serde_json::to_string(&body.labels).unwrap_or_else(|_| "{}".into());
                db.run(
                    "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, do_name, labels_json, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                let mut reply = Reply::ok(json!({ "sysroot": record }));
                reply.status = 201;
                reply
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
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id) || caller.forced_ro() {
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
                if caller.pinned_sr().is_some_and(|p| p != sr.id) {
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
                    caller.uid,
                    caller.sa_principal.as_deref(),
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
                Reply::ok(json!({ "sysroot": sr }))
            })
        }

        // DELETE /api/cloud/orgs/:org/namespaces/:ns/sysroots/:slug
        (Method::Delete, ["namespaces", ns_slug, "sysroots", sr_slug]) => {
            let ns_slug = (*ns_slug).to_string();
            let sr_slug = (*sr_slug).to_string();
            api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug) else {
                    return Reply::error("Organization not found", 404);
                };
                if !caller.allows_org(&org.id) || caller.forced_ro() {
                    return Reply::error("Permission denied", 403);
                }
                let Some(ns) = get_namespace(db, &org.id, &ns_slug) else {
                    return Reply::error("Namespace not found", 404);
                };
                if caller.pinned_ns().is_some_and(|p| p != ns.id) {
                    return Reply::error("Permission denied", 403);
                }
                let Some(sr) = get_sysroot_by_slug(db, &ns.id, &sr_slug) else {
                    return Reply::error("Sysroot not found", 404);
                };
                if caller.pinned_sr().is_some_and(|p| p != sr.id) {
                    return Reply::error("Permission denied", 403);
                }
                if sr.id == DEFAULT_SYSROOT_ID {
                    return Reply::error("Cannot delete the seeded default cloud sysroot", 409);
                }
                let del_eval = crate::iam::check_permission(
                    db,
                    &org.id,
                    &org.slug,
                    &sr.id,
                    Some("sysroot"),
                    Some(sr.backing.as_str()),
                    caller.uid,
                    "sysroot.roots.delete",
                );
                let creator_allowed = del_eval.effect != IamEffect::Deny
                    && sr.created_by == caller.uid
                    && crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &sr.id,
                        Some("sysroot"),
                        Some(sr.backing.as_str()),
                        caller.uid,
                        "sysroot.roots.create",
                    )
                    .allowed;
                if !del_eval.allowed && !creator_allowed {
                    return Reply::error(&format!("Permission denied: {}", del_eval.reason), 403);
                }
                db.run("DELETE FROM sysroots WHERE id = ?", vec![text(&sr.id)]);
                db.run("DELETE FROM tag_bindings WHERE resource_id = ?", vec![text(&sr.id)]);
                db.run("DELETE FROM sysroot_posix_config WHERE sysroot_id = ?", vec![text(&sr.id)]);
                Reply::ok(json!({ "deleted": sr.id }))
            })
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

            // Phase 1: Validate permissions & look up source sysroot / target namespace.
            struct ForkPlan {
                caller_uid: u32,
                owner_tag: String,
                ns_tag: String,
                org: OrgRecord,
                target_ns: NamespaceRecord,
                source: SysrootRecord,
                target_vol: String,
                target_tenant: String,
            }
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
                move |db| {
                    let caller = match resolve_api_caller(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                    ) {
                        Ok(Some(c)) => c,
                        Ok(None) => return (Err(Reply::error("Sign in to Cloud first", 401)), false),
                        Err(r) => return (Err(r), false),
                    };
                    let Some(org) = get_org_by_slug(db, &org_slug) else {
                        return (Err(Reply::error("Organization not found", 404)), false);
                    };
                    if !caller.allows_org(&org.id)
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
                    let fork_eval = crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &source.id,
                        Some("sysroot"),
                        Some(source.backing.as_str()),
                        caller.uid,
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
                                "O(1) fork is only supported for cowfs and oci sysroots",
                                400,
                            )),
                            false,
                        );
                    }
                    let Some(target_ns) = get_namespace(db, &org.id, &target_ns_slug) else {
                        return (Err(Reply::error("Target namespace not found", 404)), false);
                    };
                    if caller.pinned_ns().is_some_and(|p| p != target_ns.id) {
                        return (Err(Reply::error("Permission denied", 403)), false);
                    }
                    let target_sr_id = sysroot_id_for(&org.slug, &target_ns.slug, &target_slug);
                    let target_create = crate::iam::check_permission(
                        db,
                        &org.id,
                        &org.slug,
                        &target_sr_id,
                        Some("sysroot"),
                        Some(source.backing.as_str()),
                        caller.uid,
                        "sysroot.roots.create",
                    );
                    if !target_create.allowed {
                        return (
                            Err(Reply::error(&format!("Permission denied: {}", target_create.reason), 403)),
                            false,
                        );
                    }
                    if get_sysroot_by_slug(db, &target_ns.id, &target_slug).is_some() {
                        return (
                            Err(Reply::error("Target sysroot already exists", 409)),
                            false,
                        );
                    }
                    let target_tenant = org_tenant_name(&org.slug);
                    let target_vol = cowfs_volume_id_for(&org.slug, &target_ns.slug, &target_slug);
                    let owner_tag = caller
                        .cred
                        .as_ref()
                        .map(|c| c.token.clone())
                        .unwrap_or_else(|| format!("cloud:u{}", caller.uid));
                    let ns_tag = caller
                        .cred
                        .as_ref()
                        .map(|c| c.ns.clone())
                        .unwrap_or_else(|| Db::namespace(key.as_deref(), guest.as_deref()));
                    (
                        Ok(ForkPlan {
                            caller_uid: caller.uid,
                            owner_tag,
                            ns_tag,
                            org,
                            target_ns,
                            source,
                            target_vol,
                            target_tenant,
                        }),
                        false,
                    )
                }
            })?;
            let plan = match plan {
                Ok(p) => p,
                Err(r) => return Ok(r),
            };

            // Phase 2: Best-effort O(1) CoW volume fork in STORAGE DO when source volume already has a head.
            let mut cow_forked = false;
            if let Some(src_vol) = plan.source.volume_id.as_deref()
                && proc_token.as_deref().is_some_and(|t| !t.is_empty())
            {
                let cookie_hdr = req.headers().get("Cookie").ok().flatten();
                let mk_headers = || -> Result<Headers> {
                    let h = Headers::new();
                    if let Some(c) = cookie_hdr.as_deref() {
                        h.set("Cookie", c)?;
                    }
                    if let Some(t) = proc_token.as_deref() {
                        h.set("X-Process-Token", t)?;
                    }
                    if let Some(inst) = instance_id.as_deref() {
                        h.set("X-OS-Instance", inst)?;
                    }
                    h.set("X-OS-Tenant", &plan.target_tenant)?;
                    h.set("X-OS-Volume", src_vol)?;
                    h.set("Content-Type", "application/json")?;
                    Ok(h)
                };
                let grant = crate::storage_do::Grant {
                    tenant: plan.target_tenant.clone(),
                    ns: plan.ns_tag.clone(),
                    owner: plan.owner_tag.clone(),
                    scope: RemoteScope {
                        volumes: true,
                        ..Default::default()
                    },
                    admin: true,
                };
                if let Ok(stub) = env
                    .durable_object("STORAGE")
                    .and_then(|ns| ns.get_by_name(&format!("tenant:{}", plan.target_tenant)))
                {
                    let get_head = crate::storage_do::Command {
                        grant: grant.clone(),
                        volume: VolumeId(src_vol.to_owned()),
                        action: crate::storage_do::Action::Rpc(w::Operation::ReadHead {}),
                    };
                    if let Ok(body_str) = serde_json::to_string(&get_head)
                        && let Ok(h_headers) = mk_headers()
                    {
                        let mut init = RequestInit::new();
                        init.with_method(Method::Post)
                            .with_headers(h_headers)
                            .with_body(Some(body_str.into()));
                        if let Ok(r) = Request::new_with_init("https://storage/internal/volume", &init)
                            && let Ok(mut resp) = stub.fetch_with_request(r).await
                            && resp.status_code() == 200
                            && let Ok(w::Response::Head(h)) = resp.json::<w::Response>().await
                        {
                            let (sec, nsec) = auth::clock();
                            let fork_cmd = crate::storage_do::Command {
                                grant,
                                volume: VolumeId(src_vol.to_owned()),
                                action: crate::storage_do::Action::Rpc(w::Operation::Fork {
                                    request: cowtree::ForkRequest {
                                        source_volume: VolumeId(src_vol.to_owned()),
                                        source_root: h.root,
                                        source_snapshot: None,
                                        new_volume: VolumeId(plan.target_vol.clone()),
                                        ephemeral_if_unmodified: false,
                                        created_at: abi::fs::Timespec { sec, nsec },
                                    },
                                }),
                            };
                            if let Ok(fork_str) = serde_json::to_string(&fork_cmd)
                                && let Ok(f_headers) = mk_headers()
                            {
                                let mut finit = RequestInit::new();
                                finit
                                    .with_method(Method::Post)
                                    .with_headers(f_headers)
                                    .with_body(Some(fork_str.into()));
                                if let Ok(fr) =
                                    Request::new_with_init("https://storage/internal/volume", &finit)
                                    && let Ok(fresp) = stub.fetch_with_request(fr).await
                                    && fresp.status_code() == 200
                                {
                                    cow_forked = true;
                                }
                            }
                        }
                    }
                }
            }

            // Phase 3: Persist the forked sysroot record.
            let target_slug = body.target_slug;
            let labels = if body.labels.is_empty() {
                plan.source.labels.clone()
            } else {
                body.labels
            };
            api::run(state, move |db| {
                if get_sysroot_by_slug(db, &plan.target_ns.id, &target_slug).is_some() {
                    return Reply::error("Target sysroot already exists", 409);
                }
                let now = auth::now();
                let sr_id = sysroot_id_for(&plan.org.slug, &plan.target_ns.slug, &target_slug);
                let labels_json = serde_json::to_string(&labels).unwrap_or_else(|_| "{}".into());
                db.run(
                    "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, do_name, labels_json, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
                    vec![
                        text(&sr_id),
                        text(&plan.org.id),
                        text(&plan.target_ns.id),
                        text(&target_slug),
                        text(&display_name),
                        text(plan.source.backing.as_str()),
                        text(&plan.target_tenant),
                        text(&plan.target_vol),
                        plan.source.image_ref.as_deref().into(),
                        text(&labels_json),
                        int(plan.caller_uid),
                        int(now),
                    ],
                );
                let record = SysrootRecord {
                    id: sr_id,
                    org_id: plan.org.id,
                    org_slug: plan.org.slug,
                    namespace_id: plan.target_ns.id,
                    namespace_slug: plan.target_ns.slug,
                    slug: target_slug,
                    display_name,
                    backing: plan.source.backing,
                    tenant: Some(plan.target_tenant),
                    volume_id: Some(plan.target_vol),
                    image_ref: plan.source.image_ref,
                    do_name: None,
                    labels,
                    created_by: plan.caller_uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({
                    "sysroot": record,
                    "forked_from": plan.source.id,
                    "cow_volume_forked": cow_forked,
                }));
                reply.status = 201;
                reply
            })
        }

        _ => Ok(Reply::error("Not found", 404)),
    }
}
