//! Consent-based Organization direct invites, revocable hashed invite links, and discoverable
//! join requests (Phase 2, `#133`).
//!
//! **Zero-DEK-on-join invariant:** accepting an invite, redeeming an invite link, or approving a
//! join request grants Organization baseline membership (`org_members`) and bumps the org's
//! IAM `policy_epoch`, exchanging **zero** encrypted volume DEKs (`volume_dek_wraps`).
//! Invitees immediately see the org and unencrypted catalog metadata without blocking on an online
//! keyholder, and request access to encrypted `os-cowfs` volumes explicitly via `dek-requests`.
use crate::{
    api::{self, Reply},
    auth,
    db::{Db, int, text},
    tenancy::{
        ApiCaller, get_org_view_by_id, get_org_view_by_slug, member_role,
        resolve_api_caller_checked,
    },
};
use abi::sysroot::OrgRole;
use os_core::permissions::{Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::*;

pub(crate) const DEFAULT_INVITE_TTL_SECS: u64 = 7 * 86_400;
pub(crate) const MIN_INVITE_TTL_SECS: u64 = 60;
pub(crate) const MAX_INVITE_TTL_SECS: u64 = 30 * 86_400;
pub(crate) const DEFAULT_LINK_MAX_USES: u32 = 1;
pub(crate) const MAX_LINK_MAX_USES: u32 = 1_000;
pub(crate) const MAX_JOIN_NOTE_LEN: usize = 500;

/// Idempotent SQLite tables for consent-based org invites, hashed invite links, and join requests
/// (preserves `SCHEMA_VERSION = "11"`).
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS org_invites(\
        id TEXT PRIMARY KEY, \
        org_id TEXT NOT NULL, \
        invitee_uid INTEGER NOT NULL, \
        role TEXT NOT NULL, \
        invited_by INTEGER NOT NULL, \
        status TEXT NOT NULL DEFAULT 'pending', \
        expires_at INTEGER NOT NULL, \
        created_at INTEGER NOT NULL, \
        decided_at INTEGER\
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS org_invites_pending_unique \
     ON org_invites(org_id, invitee_uid) WHERE status = 'pending'",
    "CREATE INDEX IF NOT EXISTS org_invites_invitee ON org_invites(invitee_uid, status)",
    "CREATE TABLE IF NOT EXISTS org_invite_links(\
        id TEXT PRIMARY KEY, \
        org_id TEXT NOT NULL, \
        token_hash TEXT NOT NULL UNIQUE, \
        role TEXT NOT NULL, \
        created_by INTEGER NOT NULL, \
        expires_at INTEGER NOT NULL, \
        max_uses INTEGER NOT NULL, \
        uses_count INTEGER NOT NULL DEFAULT 0, \
        revoked INTEGER NOT NULL DEFAULT 0, \
        created_at INTEGER NOT NULL\
    )",
    "CREATE INDEX IF NOT EXISTS org_invite_links_org ON org_invite_links(org_id)",
    "CREATE TABLE IF NOT EXISTS org_join_requests(\
        id TEXT PRIMARY KEY, \
        org_id TEXT NOT NULL, \
        requester_uid INTEGER NOT NULL, \
        requested_role TEXT NOT NULL DEFAULT 'member', \
        note TEXT NOT NULL DEFAULT '', \
        status TEXT NOT NULL DEFAULT 'pending', \
        created_at INTEGER NOT NULL, \
        decided_by INTEGER, \
        decided_at INTEGER\
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS org_join_requests_pending_unique \
     ON org_join_requests(org_id, requester_uid) WHERE status = 'pending'",
    "CREATE INDEX IF NOT EXISTS org_join_requests_org ON org_join_requests(org_id, status)",
];

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    Ok(())
}

fn default_member_role() -> OrgRole {
    OrgRole::Member
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateInviteReq {
    pub username: String,
    #[serde(default = "default_member_role")]
    pub role: OrgRole,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateInviteLinkReq {
    #[serde(default = "default_member_role")]
    pub role: OrgRole,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_uses: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedeemInviteLinkReq {
    pub token: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateJoinRequestReq {
    #[serde(default = "default_member_role")]
    pub requested_role: OrgRole,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApproveJoinRequestReq {
    #[serde(default)]
    pub role: Option<OrgRole>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct OrgInviteRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub org_display_name: String,
    pub invitee_uid: u32,
    pub invitee_username: String,
    pub role: String,
    pub invited_by: u32,
    pub invited_by_username: String,
    pub status: String,
    pub expires_at: u64,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct OrgInviteLinkRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub role: String,
    pub created_by: u32,
    pub created_by_username: String,
    pub expires_at: u64,
    pub max_uses: u32,
    pub uses_count: u32,
    pub revoked: bool,
    pub expired: bool,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct OrgJoinRequestRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub requester_uid: u32,
    pub requester_username: String,
    pub requested_role: String,
    pub note: String,
    pub status: String,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

#[derive(Deserialize)]
struct InviteRow {
    id: String,
    org_id: String,
    invitee_uid: u32,
    role: String,
    invited_by: u32,
    status: String,
    expires_at: u64,
    created_at: u64,
    decided_at: Option<u64>,
}

#[derive(Deserialize)]
struct InviteLinkRow {
    id: String,
    org_id: String,
    role: String,
    created_by: u32,
    expires_at: u64,
    max_uses: u32,
    uses_count: u32,
    revoked: u8,
    created_at: u64,
}

#[derive(Deserialize)]
struct JoinReqRow {
    id: String,
    org_id: String,
    requester_uid: u32,
    requested_role: String,
    note: String,
    status: String,
    created_at: u64,
    decided_by: Option<u32>,
    decided_at: Option<u64>,
}

fn valid_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 96
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn new_id(prefix: &str) -> String {
    let tok = auth::random_token();
    let short = &tok[..tok.len().min(24)];
    format!("{prefix}_{short}")
}

fn validate_ttl(raw: Option<u64>) -> std::result::Result<u64, Reply> {
    let ttl = raw.unwrap_or(DEFAULT_INVITE_TTL_SECS);
    if !(MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(&ttl) {
        return Err(Reply::error(
            "ttl_secs must be between 60 and 2592000 seconds (30 days)",
            400,
        ));
    }
    Ok(ttl)
}

fn validate_max_uses(raw: Option<u32>) -> std::result::Result<u32, Reply> {
    let max_uses = raw.unwrap_or(DEFAULT_LINK_MAX_USES);
    if !(1..=MAX_LINK_MAX_USES).contains(&max_uses) {
        return Err(Reply::error(
            "max_uses must be between 1 and 1000",
            400,
        ));
    }
    Ok(max_uses)
}

fn clean_join_note(raw: &str) -> std::result::Result<String, Reply> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_JOIN_NOTE_LEN
        || trimmed.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(Reply::error(
            "Join request note must be at most 500 printable characters",
            400,
        ));
    }
    Ok(trimmed.to_owned())
}

fn actor_principal(caller: &ApiCaller) -> String {
    caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username))
}

fn hydrate_invite(db: &Db, row: InviteRow) -> OrgInviteRecord {
    let (org_slug, org_display_name) = get_org_view_by_id(db, &row.org_id)
        .map(|o| (o.org.slug, o.org.display_name))
        .unwrap_or_else(|| {
            let slug = row
                .org_id
                .strip_prefix("org:")
                .unwrap_or(&row.org_id)
                .to_owned();
            (slug.clone(), slug)
        });
    let invitee_username = db.username(row.invitee_uid);
    let invited_by_username = db.username(row.invited_by);
    OrgInviteRecord {
        id: row.id,
        org_id: row.org_id,
        org_slug,
        org_display_name,
        invitee_uid: row.invitee_uid,
        invitee_username,
        role: row.role,
        invited_by: row.invited_by,
        invited_by_username,
        status: row.status,
        expires_at: row.expires_at,
        created_at: row.created_at,
        decided_at: row.decided_at,
    }
}

fn hydrate_link(db: &Db, org_slug: &str, row: InviteLinkRow, now: u64) -> OrgInviteLinkRecord {
    OrgInviteLinkRecord {
        id: row.id,
        org_id: row.org_id,
        org_slug: org_slug.to_owned(),
        role: row.role,
        created_by: row.created_by,
        created_by_username: db.username(row.created_by),
        expires_at: row.expires_at,
        max_uses: row.max_uses,
        uses_count: row.uses_count,
        revoked: row.revoked != 0,
        expired: row.expires_at <= now,
        created_at: row.created_at,
    }
}

fn hydrate_join_req(db: &Db, org_slug: &str, row: JoinReqRow) -> OrgJoinRequestRecord {
    OrgJoinRequestRecord {
        id: row.id,
        org_id: row.org_id,
        org_slug: org_slug.to_owned(),
        requester_uid: row.requester_uid,
        requester_username: db.username(row.requester_uid),
        requested_role: row.requested_role,
        note: row.note,
        status: row.status,
        created_at: row.created_at,
        decided_by: row.decided_by,
        decided_by_username: row.decided_by.map(|u| db.username(u)),
        decided_at: row.decided_at,
    }
}

fn expire_stale_invites_for_org(db: &mut Db, org_id: &str, now: u64) {
    db.run(
        "UPDATE org_invites SET status = 'expired', decided_at = ? \
         WHERE org_id = ? AND status = 'pending' AND expires_at <= ?",
        vec![int(now), text(org_id), int(now)],
    );
}

fn require_human_caller(caller: &ApiCaller) -> std::result::Result<(), Reply> {
    if caller.sa_principal.is_some() || caller.machine_credential() || is_guest_id(caller.uid) {
        return Err(Reply::error(
            "Only signed-in human cloud accounts may perform this invite action",
            403,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Direct DB handlers (shared by HTTP router and native unit tests)
// ---------------------------------------------------------------------------

pub(crate) fn create_invite_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: CreateInviteReq,
) -> Reply {
    let ttl = match validate_ttl(body.ttl_secs) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not support member invites", 403);
    }
    if !caller.allows_org(db, &org.org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to send invites", 403);
    }
    if body.role == OrgRole::Owner
        && crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.owners.manage",
            false,
        )
        .is_err()
    {
        return Reply::error("Only an Owner may invite a new Owner", 403);
    }
    let uname = body.username.trim();
    let Some(target) = db.user(uname) else {
        return Reply::error("Cloud account not found", 404);
    };
    if is_guest_id(target.id) {
        return Reply::error("Cannot invite guest account", 400);
    }
    if target.locked {
        return Reply::error("Cannot invite a locked account", 409);
    }
    if member_role(db, &org.org.id, target.id).is_some() {
        return Reply::error("Account is already a member of this organization", 409);
    }
    let now = auth::now();
    expire_stale_invites_for_org(db, &org.org.id, now);
    let dup = !db
        .rows::<serde_json::Value>(
            "SELECT 1 FROM org_invites WHERE org_id = ? AND invitee_uid = ? AND status = 'pending'",
            vec![text(&org.org.id), int(target.id)],
        )
        .is_empty();
    if dup {
        return Reply::error("A pending invite already exists for this user", 409);
    }
    let id = new_id("inv");
    let expires_at = now.saturating_add(ttl);
    db.run(
        "INSERT INTO org_invites(id, org_id, invitee_uid, role, invited_by, status, expires_at, created_at, decided_at) \
         VALUES(?, ?, ?, ?, ?, 'pending', ?, ?, NULL)",
        vec![
            text(&id),
            text(&org.org.id),
            int(target.id),
            text(body.role.as_str()),
            int(caller.uid),
            int(expires_at),
            int(now),
        ],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.invite.create",
        &org.org.id,
        "allow",
        &format!("invite={id} target={uname} role={}", body.role.as_str()),
    );
    let invite = OrgInviteRecord {
        id,
        org_id: org.org.id,
        org_slug: org.org.slug,
        org_display_name: org.org.display_name,
        invitee_uid: target.id,
        invitee_username: uname.to_owned(),
        role: body.role.as_str().to_owned(),
        invited_by: caller.uid,
        invited_by_username: caller.username.clone(),
        status: "pending".into(),
        expires_at,
        created_at: now,
        decided_at: None,
    };
    let mut reply = Reply::ok(json!({ "invite": invite, "dek_exchanged": false }));
    reply.status = 201;
    reply
}

pub(crate) fn list_org_invites_db(db: &mut Db, caller: &ApiCaller, org_slug: &str) -> Reply {
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not support member invites", 403);
    }
    if !caller.allows_org(db, &org.org.id)
        || crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.members.manage",
            false,
        )
        .is_err()
    {
        return Reply::error("Requires Owner or Admin role to list invites", 403);
    }
    let now = auth::now();
    expire_stale_invites_for_org(db, &org.org.id, now);
    let rows = db.rows::<InviteRow>(
        "SELECT id, org_id, invitee_uid, role, invited_by, status, expires_at, created_at, decided_at \
         FROM org_invites WHERE org_id = ? ORDER BY created_at DESC, id DESC",
        vec![text(&org.org.id)],
    );
    let invites: Vec<OrgInviteRecord> = rows.into_iter().map(|r| hydrate_invite(db, r)).collect();
    Reply::ok(json!({ "invites": invites }))
}

pub(crate) fn revoke_invite_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    invite_id: &str,
) -> Reply {
    if !valid_id(invite_id) {
        return Reply::error("Invalid invite id", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not support member invites", 403);
    }
    if !caller.allows_org(db, &org.org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to revoke invites", 403);
    }
    let Some(row) = db
        .rows::<InviteRow>(
            "SELECT id, org_id, invitee_uid, role, invited_by, status, expires_at, created_at, decided_at \
             FROM org_invites WHERE id = ? AND org_id = ?",
            vec![text(invite_id), text(&org.org.id)],
        )
        .pop()
    else {
        return Reply::error("Invite not found", 404);
    };
    if OrgRole::parse(&row.role) == Some(OrgRole::Owner)
        && crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.owners.manage",
            false,
        )
        .is_err()
    {
        return Reply::error("Only an Owner may revoke an Owner invite", 403);
    }
    if row.status != "pending" {
        return Reply::error("Invite is no longer pending", 409);
    }
    let now = auth::now();
    db.run(
        "UPDATE org_invites SET status = 'revoked', decided_at = ? WHERE id = ? AND status = 'pending'",
        vec![int(now), text(invite_id)],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.invite.revoke",
        &org.org.id,
        "allow",
        &format!("invite={invite_id}"),
    );
    Reply::ok(json!({ "revoked": invite_id }))
}

pub(crate) fn list_inbox_invites_db(db: &Db, caller: &ApiCaller) -> Reply {
    if let Err(r) = require_human_caller(caller) {
        return r;
    }
    let now = auth::now();
    let rows = db.rows::<InviteRow>(
        "SELECT i.id, i.org_id, i.invitee_uid, i.role, i.invited_by, i.status, i.expires_at, i.created_at, i.decided_at \
         FROM org_invites i \
         JOIN orgs o ON o.id = i.org_id \
         WHERE i.invitee_uid = ? AND i.status = 'pending' AND i.expires_at > ? AND o.is_personal = 0 \
         ORDER BY i.created_at DESC, i.id DESC",
        vec![int(caller.uid), int(now)],
    );
    let invites: Vec<OrgInviteRecord> = rows
        .into_iter()
        .filter(|r| caller.pinned_org().is_none_or(|p| p == r.org_id))
        .map(|r| hydrate_invite(db, r))
        .collect();
    Reply::ok(json!({ "invites": invites }))
}

#[allow(dead_code)]
pub(crate) fn accept_invite_db(db: &mut Db, caller: &ApiCaller, invite_id: &str) -> Reply {
    accept_invite_db_with_limit(
        db,
        caller,
        invite_id,
        Some(os_cloud_iam::tenancy::DEFAULT_MAX_ORGS_PER_USER),
    )
}

pub(crate) fn accept_invite_db_with_limit(
    db: &mut Db,
    caller: &ApiCaller,
    invite_id: &str,
    max_orgs_per_user: Option<usize>,
) -> Reply {
    if !valid_id(invite_id) {
        return Reply::error("Invalid invite id", 400);
    }
    if let Err(r) = require_human_caller(caller) {
        return r;
    }
    if caller.forced_ro() || caller.has_narrow_resource_pin() {
        return Reply::error("Read-only or narrowly scoped credentials cannot accept invites", 403);
    }
    let Some(row) = db
        .rows::<InviteRow>(
            "SELECT id, org_id, invitee_uid, role, invited_by, status, expires_at, created_at, decided_at \
             FROM org_invites WHERE id = ?",
            vec![text(invite_id)],
        )
        .pop()
    else {
        return Reply::error("Invite not found", 404);
    };
    if row.invitee_uid != caller.uid {
        return Reply::error("Invite belongs to another account", 403);
    }
    if caller.pinned_org().is_some_and(|p| p != row.org_id) {
        return Reply::error("Permission denied for credential org scope", 403);
    }
    if row.status != "pending" {
        return Reply::error("Invite is no longer pending", 409);
    }
    let now = auth::now();
    if row.expires_at <= now {
        db.run(
            "UPDATE org_invites SET status = 'expired', decided_at = ? WHERE id = ? AND status = 'pending'",
            vec![int(now), text(invite_id)],
        );
        return Reply::error("Invite has expired", 410).keep();
    }
    let Some(org) = get_org_view_by_id(db, &row.org_id) else {
        return Reply::error("Organization no longer exists", 404);
    };
    if org.is_personal {
        return Reply::error("Cannot join a personal workspace", 403);
    }
    if crate::tenancy::is_org_deleting(db, &org.org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    let Some(role) = OrgRole::parse(&row.role) else {
        return Reply::error("Stored invite role is invalid", 500);
    };
    if member_role(db, &org.org.id, caller.uid).is_some() {
        db.run(
            "UPDATE org_invites SET status = 'accepted', decided_at = ? WHERE id = ? AND status = 'pending'",
            vec![int(now), text(invite_id)],
        );
        return Reply::error("Already a member of this organization", 409).keep();
    }
    if role == OrgRole::Owner
        && let Err(r) = crate::tenancy::check_owner_org_quota(db, caller.uid, max_orgs_per_user)
    {
        return r;
    }
    // Zero DEKs exchanged on join: only insert org_members baseline role + bump policy_epoch.
    db.run(
        "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?)",
        vec![
            text(&org.org.id),
            int(caller.uid),
            text(role.as_str()),
            int(now),
        ],
    );
    db.run(
        "UPDATE org_invites SET status = 'accepted', decided_at = ? WHERE id = ? AND status = 'pending'",
        vec![int(now), text(invite_id)],
    );
    db.run(
        "UPDATE org_join_requests SET status = 'approved', decided_by = ?, decided_at = ? \
         WHERE org_id = ? AND requester_uid = ? AND status = 'pending'",
        vec![int(row.invited_by), int(now), text(&org.org.id), int(caller.uid)],
    );
    let epoch = crate::iam::bump_policy_epoch(db, &org.org.id);
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.invite.accept",
        &org.org.id,
        "allow",
        &format!("invite={invite_id} role={} dek_exchanged=false", role.as_str()),
    );
    Reply::ok(json!({
        "accepted": invite_id,
        "org_id": org.org.id,
        "org_slug": org.org.slug,
        "role": role.as_str(),
        "dek_exchanged": false,
        "policy_epoch": epoch,
    }))
}

pub(crate) fn decline_invite_db(db: &mut Db, caller: &ApiCaller, invite_id: &str) -> Reply {
    if !valid_id(invite_id) {
        return Reply::error("Invalid invite id", 400);
    }
    if let Err(r) = require_human_caller(caller) {
        return r;
    }
    if caller.forced_ro() || caller.has_narrow_resource_pin() {
        return Reply::error("Scoped or read-only credentials cannot decline invites", 403);
    }
    let Some(row) = db
        .rows::<InviteRow>(
            "SELECT id, org_id, invitee_uid, role, invited_by, status, expires_at, created_at, decided_at \
             FROM org_invites WHERE id = ?",
            vec![text(invite_id)],
        )
        .pop()
    else {
        return Reply::error("Invite not found", 404);
    };
    if row.invitee_uid != caller.uid {
        return Reply::error("Invite belongs to another account", 403);
    }
    if caller.pinned_org().is_some_and(|p| p != row.org_id) {
        return Reply::error("Permission denied for credential org scope", 403);
    }
    if row.status != "pending" {
        return Reply::error("Invite is no longer pending", 409);
    }
    let now = auth::now();
    db.run(
        "UPDATE org_invites SET status = 'declined', decided_at = ? WHERE id = ? AND status = 'pending'",
        vec![int(now), text(invite_id)],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &row.org_id,
        caller.uid,
        &actor,
        "org.invite.decline",
        &row.org_id,
        "allow",
        &format!("invite={invite_id}"),
    );
    Reply::ok(json!({ "declined": invite_id }))
}

// ---------------------------------------------------------------------------
// Revocable Invite Links (SHA-384 token_hash stored only; raw token returned once)
// ---------------------------------------------------------------------------

pub(crate) fn create_invite_link_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: CreateInviteLinkReq,
) -> Reply {
    let ttl = match validate_ttl(body.ttl_secs) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let max_uses = match validate_max_uses(body.max_uses) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if body.role == OrgRole::Owner {
        return Reply::error(
            "Invite links cannot grant the owner role; use a direct invite or ownership transfer",
            400,
        );
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not support invite links", 403);
    }
    if !caller.allows_org(db, &org.org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to create invite links", 403);
    }
    let id = new_id("invl");
    let raw_token = format!("osinv_{}", auth::random_token());
    let token_hash = auth::token_hash(&raw_token);
    let now = auth::now();
    let expires_at = now.saturating_add(ttl);
    db.run(
        "INSERT INTO org_invite_links(id, org_id, token_hash, role, created_by, expires_at, max_uses, uses_count, revoked, created_at) \
         VALUES(?, ?, ?, ?, ?, ?, ?, 0, 0, ?)",
        vec![
            text(&id),
            text(&org.org.id),
            text(&token_hash),
            text(body.role.as_str()),
            int(caller.uid),
            int(expires_at),
            int(max_uses),
            int(now),
        ],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.invite_link.create",
        &org.org.id,
        "allow",
        &format!("link={id} role={} max_uses={max_uses}", body.role.as_str()),
    );
    let record = OrgInviteLinkRecord {
        id,
        org_id: org.org.id,
        org_slug: org.org.slug,
        role: body.role.as_str().to_owned(),
        created_by: caller.uid,
        created_by_username: caller.username.clone(),
        expires_at,
        max_uses,
        uses_count: 0,
        revoked: false,
        expired: false,
        created_at: now,
    };
    let mut reply = Reply::ok(json!({ "invite_link": record, "token": raw_token }));
    reply.status = 201;
    reply
}

pub(crate) fn list_invite_links_db(db: &Db, caller: &ApiCaller, org_slug: &str) -> Reply {
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not support invite links", 403);
    }
    if !caller.allows_org(db, &org.org.id)
        || crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.members.manage",
            false,
        )
        .is_err()
    {
        return Reply::error("Requires Owner or Admin role to list invite links", 403);
    }
    let now = auth::now();
    let rows = db.rows::<InviteLinkRow>(
        "SELECT id, org_id, role, created_by, expires_at, max_uses, uses_count, revoked, created_at \
         FROM org_invite_links WHERE org_id = ? ORDER BY created_at DESC, id DESC",
        vec![text(&org.org.id)],
    );
    let invite_links: Vec<OrgInviteLinkRecord> = rows
        .into_iter()
        .map(|r| hydrate_link(db, &org.org.slug, r, now))
        .collect();
    Reply::ok(json!({ "invite_links": invite_links }))
}

pub(crate) fn revoke_invite_link_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    link_id: &str,
) -> Reply {
    if !valid_id(link_id) {
        return Reply::error("Invalid invite link id", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not support invite links", 403);
    }
    if !caller.allows_org(db, &org.org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to revoke invite links", 403);
    }
    #[derive(Deserialize)]
    struct Updated {
        #[serde(rename = "id")]
        _id: String,
    }
    let updated = db.rows::<Updated>(
        "UPDATE org_invite_links SET revoked = 1 WHERE id = ? AND org_id = ? AND revoked = 0 RETURNING id",
        vec![text(link_id), text(&org.org.id)],
    );
    if updated.is_empty() {
        return Reply::error("Active invite link not found", 404);
    }
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.invite_link.revoke",
        &org.org.id,
        "allow",
        &format!("link={link_id}"),
    );
    Reply::ok(json!({ "revoked": link_id }))
}

pub(crate) fn redeem_invite_link_db(
    db: &mut Db,
    caller: &ApiCaller,
    body: RedeemInviteLinkReq,
) -> Reply {
    if let Err(r) = require_human_caller(caller) {
        return r;
    }
    if caller.forced_ro() {
        return Reply::error("Read-only credentials cannot redeem invite links", 403);
    }
    let raw_token = body.token.trim();
    if raw_token.is_empty() || raw_token.len() > 256 {
        return Reply::error("Invalid invite token", 400);
    }
    let token_hash = auth::token_hash(raw_token);
    let Some(link) = db
        .rows::<InviteLinkRow>(
            "SELECT id, org_id, role, created_by, expires_at, max_uses, uses_count, revoked, created_at \
             FROM org_invite_links WHERE token_hash = ?",
            vec![text(&token_hash)],
        )
        .pop()
    else {
        return Reply::error("Invite link not found", 404);
    };
    if caller.pinned_org().is_some_and(|p| p != link.org_id) || caller.has_narrow_resource_pin() {
        return Reply::error("Permission denied for credential org scope", 403);
    }
    let Some(org) = get_org_view_by_id(db, &link.org_id) else {
        return Reply::error("Organization no longer exists", 404);
    };
    if org.is_personal {
        return Reply::error("Cannot join a personal workspace", 403);
    }
    let now = auth::now();
    if link.revoked != 0 {
        return Reply::error("Invite link has been revoked", 410);
    }
    if link.expires_at <= now {
        return Reply::error("Invite link has expired", 410);
    }
    if link.uses_count >= link.max_uses {
        return Reply::error("Invite link has reached its maximum uses", 409);
    }
    let Some(role) = OrgRole::parse(&link.role) else {
        return Reply::error("Stored invite link role is invalid", 500);
    };
    if role == OrgRole::Owner {
        return Reply::error("Invite links cannot grant owner role", 403);
    }
    if member_role(db, &org.org.id, caller.uid).is_some() {
        return Reply::error("Already a member of this organization", 409);
    }
    if crate::tenancy::is_org_deleting(db, &org.org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    #[derive(Deserialize)]
    struct UseRow {
        uses_count: u32,
    }
    let Some(used) = db
        .rows::<UseRow>(
            "UPDATE org_invite_links SET uses_count = uses_count + 1 \
             WHERE id = ? AND revoked = 0 AND expires_at > ? AND uses_count < max_uses \
             RETURNING uses_count",
            vec![text(&link.id), int(now)],
        )
        .pop()
    else {
        return Reply::error("Invite link is no longer redeemable", 409);
    };
    // Zero DEKs exchanged on join.
    db.run(
        "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?)",
        vec![
            text(&org.org.id),
            int(caller.uid),
            text(role.as_str()),
            int(now),
        ],
    );
    db.run(
        "UPDATE org_invites SET status = 'expired', decided_at = ? \
         WHERE org_id = ? AND invitee_uid = ? AND status = 'pending' AND expires_at <= ?",
        vec![int(now), text(&org.org.id), int(caller.uid), int(now)],
    );
    db.run(
        "UPDATE org_invites SET status = 'revoked', decided_at = ? \
         WHERE org_id = ? AND invitee_uid = ? AND status = 'pending' AND expires_at > ?",
        vec![int(now), text(&org.org.id), int(caller.uid), int(now)],
    );
    db.run(
        "UPDATE org_join_requests SET status = 'denied', decided_by = ?, decided_at = ? \
         WHERE org_id = ? AND requester_uid = ? AND status = 'pending'",
        vec![int(caller.uid), int(now), text(&org.org.id), int(caller.uid)],
    );
    let epoch = crate::iam::bump_policy_epoch(db, &org.org.id);
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.invite_link.redeem",
        &org.org.id,
        "allow",
        &format!(
            "link={} role={} uses={}/{} dek_exchanged=false",
            link.id,
            role.as_str(),
            used.uses_count,
            link.max_uses
        ),
    );
    Reply::ok(json!({
        "redeemed": link.id,
        "org_id": org.org.id,
        "org_slug": org.org.slug,
        "role": role.as_str(),
        "uses_count": used.uses_count,
        "max_uses": link.max_uses,
        "dek_exchanged": false,
        "policy_epoch": epoch,
    }))
}

// ---------------------------------------------------------------------------
// Discoverable Join Requests
// ---------------------------------------------------------------------------

pub(crate) fn create_join_request_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: CreateJoinRequestReq,
) -> Reply {
    if let Err(r) = require_human_caller(caller) {
        return r;
    }
    if caller.forced_ro() {
        return Reply::error("Read-only credentials cannot submit join requests", 403);
    }
    if !matches!(body.requested_role, OrgRole::Member | OrgRole::Viewer) {
        return Reply::error(
            "Join requests may only request 'member' or 'viewer' role",
            400,
        );
    }
    let note = match clean_join_note(&body.note) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if caller.pinned_org().is_some_and(|p| p != org.org.id) || caller.has_narrow_resource_pin() {
        return Reply::error("Permission denied for credential org scope", 403);
    }
    if org.is_personal {
        return Reply::error("Personal workspaces do not accept join requests", 403);
    }
    if !org.discoverable {
        return Reply::error("Organization is not discoverable or accepting join requests", 403);
    }
    if member_role(db, &org.org.id, caller.uid).is_some() {
        return Reply::error("Already a member of this organization", 409);
    }
    if crate::tenancy::is_org_deleting(db, &org.org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    let dup = !db
        .rows::<serde_json::Value>(
            "SELECT 1 FROM org_join_requests WHERE org_id = ? AND requester_uid = ? AND status = 'pending'",
            vec![text(&org.org.id), int(caller.uid)],
        )
        .is_empty();
    if dup {
        return Reply::error("A pending join request already exists for this organization", 409);
    }
    let id = new_id("jreq");
    let now = auth::now();
    db.run(
        "INSERT INTO org_join_requests(id, org_id, requester_uid, requested_role, note, status, created_at, decided_by, decided_at) \
         VALUES(?, ?, ?, ?, ?, 'pending', ?, NULL, NULL)",
        vec![
            text(&id),
            text(&org.org.id),
            int(caller.uid),
            text(body.requested_role.as_str()),
            text(&note),
            int(now),
        ],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.join_request.create",
        &org.org.id,
        "allow",
        &format!("request={id} requested_role={}", body.requested_role.as_str()),
    );
    let record = OrgJoinRequestRecord {
        id,
        org_id: org.org.id,
        org_slug: org.org.slug,
        requester_uid: caller.uid,
        requester_username: caller.username.clone(),
        requested_role: body.requested_role.as_str().to_owned(),
        note,
        status: "pending".into(),
        created_at: now,
        decided_by: None,
        decided_by_username: None,
        decided_at: None,
    };
    let mut reply = Reply::ok(json!({ "join_request": record }));
    reply.status = 201;
    reply
}

pub(crate) fn list_join_requests_db(db: &Db, caller: &ApiCaller, org_slug: &str) -> Reply {
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not accept join requests", 403);
    }
    let can_manage = caller.allows_org(db, &org.org.id)
        && crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.members.manage",
            false,
        )
        .is_ok();
    let rows = if can_manage {
        db.rows::<JoinReqRow>(
            "SELECT id, org_id, requester_uid, requested_role, note, status, created_at, decided_by, decided_at \
             FROM org_join_requests WHERE org_id = ? ORDER BY created_at DESC, id DESC",
            vec![text(&org.org.id)],
        )
    } else if caller.sa_principal.is_none()
        && !caller.machine_credential()
        && caller.pinned_org().is_none_or(|p| p == org.org.id)
    {
        let own = db.rows::<JoinReqRow>(
            "SELECT id, org_id, requester_uid, requested_role, note, status, created_at, decided_by, decided_at \
             FROM org_join_requests WHERE org_id = ? AND requester_uid = ? ORDER BY created_at DESC, id DESC",
            vec![text(&org.org.id), int(caller.uid)],
        );
        if own.is_empty() && !org.discoverable {
            return Reply::error("Permission denied", 403);
        }
        own
    } else {
        return Reply::error("Permission denied", 403);
    };
    let join_requests: Vec<OrgJoinRequestRecord> = rows
        .into_iter()
        .map(|r| hydrate_join_req(db, &org.org.slug, r))
        .collect();
    Reply::ok(json!({ "join_requests": join_requests }))
}

#[cfg(test)]
pub(crate) fn approve_join_request_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    request_id: &str,
    body: ApproveJoinRequestReq,
) -> Reply {
    approve_join_request_db_with_limit(
        db,
        caller,
        org_slug,
        request_id,
        body,
        Some(os_cloud_iam::tenancy::DEFAULT_MAX_ORGS_PER_USER),
    )
}

pub(crate) fn approve_join_request_db_with_limit(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    request_id: &str,
    body: ApproveJoinRequestReq,
    max_orgs_per_user: Option<usize>,
) -> Reply {
    if !valid_id(request_id) {
        return Reply::error("Invalid join request id", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not accept join requests", 403);
    }
    if !caller.allows_org(db, &org.org.id) || caller.forced_ro() || caller.has_narrow_resource_pin() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to approve join requests", 403);
    }
    let Some(row) = db
        .rows::<JoinReqRow>(
            "SELECT id, org_id, requester_uid, requested_role, note, status, created_at, decided_by, decided_at \
             FROM org_join_requests WHERE id = ? AND org_id = ?",
            vec![text(request_id), text(&org.org.id)],
        )
        .pop()
    else {
        return Reply::error("Join request not found", 404);
    };
    if row.status != "pending" {
        return Reply::error("Join request is no longer pending", 409);
    }
    let granted_role = match body.role.or_else(|| OrgRole::parse(&row.requested_role)) {
        Some(r) => r,
        None => return Reply::error("Stored requested_role is invalid", 500),
    };
    if granted_role == OrgRole::Owner
        && crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.owners.manage",
            false,
        )
        .is_err()
    {
        return Reply::error("Only an Owner may approve a join request with Owner role", 403);
    }
    let Some((target_name, target_user)) = db.user_by_id(row.requester_uid) else {
        return Reply::error("Requesting account no longer exists", 404);
    };
    if target_user.locked || is_guest_id(target_user.id) {
        return Reply::error("Requesting account is locked or unavailable", 409);
    }
    let now = auth::now();
    if member_role(db, &org.org.id, row.requester_uid).is_some() {
        db.run(
            "UPDATE org_join_requests SET status = 'approved', decided_by = ?, decided_at = ? \
             WHERE id = ? AND status = 'pending'",
            vec![int(caller.uid), int(now), text(request_id)],
        );
        return Reply::error("Account is already a member of this organization", 409).keep();
    }
    if granted_role == OrgRole::Owner
        && let Err(r) =
            crate::tenancy::check_owner_org_quota(db, row.requester_uid, max_orgs_per_user)
    {
        return r;
    }
    // Zero DEKs exchanged on join.
    db.run(
        "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?)",
        vec![
            text(&org.org.id),
            int(row.requester_uid),
            text(granted_role.as_str()),
            int(now),
        ],
    );
    db.run(
        "UPDATE org_join_requests SET status = 'approved', decided_by = ?, decided_at = ? \
         WHERE id = ? AND status = 'pending'",
        vec![int(caller.uid), int(now), text(request_id)],
    );
    db.run(
        "UPDATE org_invites SET status = 'accepted', decided_at = ? \
         WHERE org_id = ? AND invitee_uid = ? AND status = 'pending'",
        vec![int(now), text(&org.org.id), int(row.requester_uid)],
    );
    let epoch = crate::iam::bump_policy_epoch(db, &org.org.id);
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.join_request.approve",
        &org.org.id,
        "allow",
        &format!(
            "request={request_id} target={target_name} role={} dek_exchanged=false",
            granted_role.as_str()
        ),
    );
    Reply::ok(json!({
        "approved": request_id,
        "org_id": org.org.id,
        "org_slug": org.org.slug,
        "uid": row.requester_uid,
        "username": target_name,
        "role": granted_role.as_str(),
        "dek_exchanged": false,
        "policy_epoch": epoch,
    }))
}

pub(crate) fn deny_join_request_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    request_id: &str,
) -> Reply {
    if !valid_id(request_id) {
        return Reply::error("Invalid join request id", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if org.is_personal {
        return Reply::error("Personal workspaces do not accept join requests", 403);
    }
    if !caller.allows_org(db, &org.org.id) || caller.forced_ro() {
        return Reply::error("Permission denied", 403);
    }
    if crate::iam::require_iam(
        db,
        &org.org.id,
        &org.org.slug,
        &org.org.id,
        caller,
        "org.members.manage",
        false,
    )
    .is_err()
    {
        return Reply::error("Requires Owner or Admin role to deny join requests", 403);
    }
    let Some(row) = db
        .rows::<JoinReqRow>(
            "SELECT id, org_id, requester_uid, requested_role, note, status, created_at, decided_by, decided_at \
             FROM org_join_requests WHERE id = ? AND org_id = ?",
            vec![text(request_id), text(&org.org.id)],
        )
        .pop()
    else {
        return Reply::error("Join request not found", 404);
    };
    if row.status != "pending" {
        return Reply::error("Join request is no longer pending", 409);
    }
    let now = auth::now();
    db.run(
        "UPDATE org_join_requests SET status = 'denied', decided_by = ?, decided_at = ? \
         WHERE id = ? AND status = 'pending'",
        vec![int(caller.uid), int(now), text(request_id)],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "org.join_request.deny",
        &org.org.id,
        "allow",
        &format!("request={request_id}"),
    );
    Reply::ok(json!({ "denied": request_id }))
}

// ---------------------------------------------------------------------------
// HTTP Route Dispatchers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_top_route(
    req: &mut Request,
    env: &Env,
    state: &State,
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
    match (method, segs) {
        // GET /api/cloud/invites
        (Method::Get, ["invites"]) => {
            let reply = api::run(state, move |db| {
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
                list_inbox_invites_db(db, &caller)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/invites/redeem
        (Method::Post, ["invites", "redeem"]) => {
            let Ok(body) = req.json::<RedeemInviteLinkReq>().await else {
                return Ok(Some(Reply::error("Invalid redeem invite request", 400)));
            };
            let reply = api::run(state, move |db| {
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
                redeem_invite_link_db(db, &caller, body)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/invites/:id/accept
        (Method::Post, ["invites", invite_id, "accept"]) => {
            let invite_id = (*invite_id).to_owned();
            let max_orgs = crate::tenancy::max_orgs_per_user_from_env(env);
            let reply = api::run(state, move |db| {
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
                accept_invite_db_with_limit(db, &caller, &invite_id, max_orgs)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/invites/:id/decline
        (Method::Post, ["invites", invite_id, "decline"]) => {
            let invite_id = (*invite_id).to_owned();
            let reply = api::run(state, move |db| {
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
                decline_invite_db(db, &caller, &invite_id)
            })?;
            Ok(Some(reply))
        }
        _ => Ok(None),
    }
}


#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_org_route(
    req: &mut Request,
    env: &Env,
    state: &State,
    org_slug: &str,
    sub: &[&str],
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
    let org_slug_owned = org_slug.to_owned();
    match (method, sub) {
        // GET /api/cloud/orgs/:org/invites
        (Method::Get, ["invites"]) => {
            let reply = api::run(state, move |db| {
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
                list_org_invites_db(db, &caller, &org_slug_owned)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/invites
        (Method::Post, ["invites"]) => {
            let Ok(body) = req.json::<CreateInviteReq>().await else {
                return Ok(Some(Reply::error("Invalid invite request", 400)));
            };
            let reply = api::run(state, move |db| {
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
                create_invite_db(db, &caller, &org_slug_owned, body)
            })?;
            Ok(Some(reply))
        }
        // DELETE /api/cloud/orgs/:org/invites/:id
        (Method::Delete, ["invites", invite_id]) => {
            let invite_id = (*invite_id).to_owned();
            let reply = api::run(state, move |db| {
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
                revoke_invite_db(db, &caller, &org_slug_owned, &invite_id)
            })?;
            Ok(Some(reply))
        }
        // GET /api/cloud/orgs/:org/invite-links
        (Method::Get, ["invite-links"]) => {
            let reply = api::run(state, move |db| {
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
                list_invite_links_db(db, &caller, &org_slug_owned)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/invite-links
        (Method::Post, ["invite-links"]) => {
            let Ok(raw) = req.text().await else {
                return Ok(Some(Reply::error("Failed to read invite link request body", 400)));
            };
            let body: CreateInviteLinkReq = if raw.trim().is_empty() {
                CreateInviteLinkReq {
                    role: OrgRole::Member,
                    ttl_secs: None,
                    max_uses: None,
                }
            } else {
                match serde_json::from_str(&raw) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(Some(Reply::error("Invalid invite link request", 400)));
                    }
                }
            };
            let reply = api::run(state, move |db| {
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
                create_invite_link_db(db, &caller, &org_slug_owned, body)
            })?;
            Ok(Some(reply))
        }
        // DELETE /api/cloud/orgs/:org/invite-links/:id
        (Method::Delete, ["invite-links", link_id]) => {
            let link_id = (*link_id).to_owned();
            let reply = api::run(state, move |db| {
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
                revoke_invite_link_db(db, &caller, &org_slug_owned, &link_id)
            })?;
            Ok(Some(reply))
        }
        // GET /api/cloud/orgs/:org/join-requests
        (Method::Get, ["join-requests"]) => {
            let reply = api::run(state, move |db| {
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
                list_join_requests_db(db, &caller, &org_slug_owned)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/join-requests
        (Method::Post, ["join-requests"]) => {
            let Ok(raw) = req.text().await else {
                return Ok(Some(Reply::error("Failed to read join request body", 400)));
            };
            let body: CreateJoinRequestReq = if raw.trim().is_empty() {
                CreateJoinRequestReq {
                    requested_role: OrgRole::Member,
                    note: String::new(),
                }
            } else {
                match serde_json::from_str(&raw) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(Some(Reply::error("Invalid join request payload", 400)));
                    }
                }
            };
            let reply = api::run(state, move |db| {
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
                create_join_request_db(db, &caller, &org_slug_owned, body)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/join-requests/:id/approve
        (Method::Post, ["join-requests", req_id, "approve"]) => {
            let req_id = (*req_id).to_owned();
            let Ok(raw) = req.text().await else {
                return Ok(Some(Reply::error("Failed to read approve request body", 400)));
            };
            let body: ApproveJoinRequestReq = if raw.trim().is_empty() {
                ApproveJoinRequestReq::default()
            } else {
                match serde_json::from_str(&raw) {
                    Ok(v) => v,
                    Err(_) => {
                        return Ok(Some(Reply::error("Invalid approve request payload", 400)));
                    }
                }
            };
            let max_orgs = crate::tenancy::max_orgs_per_user_from_env(env);
            let reply = api::run(state, move |db| {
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
                approve_join_request_db_with_limit(
                    db,
                    &caller,
                    &org_slug_owned,
                    &req_id,
                    body,
                    max_orgs,
                )
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/join-requests/:id/deny
        (Method::Post, ["join-requests", req_id, "deny"]) => {
            let req_id = (*req_id).to_owned();
            let reply = api::run(state, move |db| {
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
                deny_join_request_db(db, &caller, &org_slug_owned, &req_id)
            })?;
            Ok(Some(reply))
        }
        _ => Ok(None),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::tenancy::{create_org_db, patch_org_db, list_discoverable_orgs_db};
    use crate::test_sql;
    use os_cloud_iam::tenancy::{CreateOrgReq, PatchOrgReq, personal_org_slug};

    fn caller(uid: u32, name: &str) -> ApiCaller {
        ApiCaller {
            uid,
            username: name.into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        }
    }

    #[test]
    fn direct_invites_links_and_join_requests_exchange_zero_deks_and_enforce_bounds() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        test_sql::user(&mut db, 101, "alice");
        test_sql::user(&mut db, 102, "bob");
        test_sql::user(&mut db, 103, "carol");
        test_sql::user(&mut db, 104, "dave");

        let root = caller(0, "root");
        let alice = caller(101, "alice");
        let bob = caller(102, "bob");
        let carol = caller(103, "carol");
        let dave = caller(104, "dave");

        let mk = create_org_db(
            &mut db,
            &alice,
            CreateOrgReq {
                slug: "acme".into(),
                display_name: "Acme Corp".into(),
            },
            Some(16),
        );
        assert_eq!(mk.status, 201);

        // Personal workspaces reject direct invites, links, and join requests.
        let personal = personal_org_slug(101);
        assert_eq!(
            create_invite_db(
                &mut db,
                &alice,
                &personal,
                CreateInviteReq {
                    username: "bob".into(),
                    role: OrgRole::Member,
                    ttl_secs: None,
                },
            )
            .status,
            403
        );
        assert_eq!(
            create_invite_link_db(
                &mut db,
                &alice,
                &personal,
                CreateInviteLinkReq {
                    role: OrgRole::Member,
                    ttl_secs: None,
                    max_uses: Some(1),
                },
            )
            .status,
            403
        );
        assert_eq!(
            create_join_request_db(
                &mut db,
                &bob,
                &personal,
                CreateJoinRequestReq {
                    requested_role: OrgRole::Member,
                    note: "hi".into(),
                },
            )
            .status,
            403
        );

        // Cross-tenant root (uid == 0) cannot send or list invites on Alice's org.
        assert_eq!(
            create_invite_db(
                &mut db,
                &root,
                "acme",
                CreateInviteReq {
                    username: "root".into(),
                    role: OrgRole::Owner,
                    ttl_secs: None,
                },
            )
            .status,
            403
        );
        assert_eq!(list_org_invites_db(&mut db, &root, "acme").status, 403);

        // Direct invite lifecycle: send -> duplicate 409 -> wrong user 403 -> decline -> re-invite -> revoke.
        let inv1 = create_invite_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteReq {
                username: "bob".into(),
                role: OrgRole::Admin,
                ttl_secs: Some(3600),
            },
        );
        assert_eq!(inv1.status, 201);
        assert_eq!(inv1.body["dek_exchanged"], json!(false));
        let inv1_id = inv1.body["invite"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            create_invite_db(
                &mut db,
                &alice,
                "acme",
                CreateInviteReq {
                    username: "bob".into(),
                    role: OrgRole::Member,
                    ttl_secs: None,
                },
            )
            .status,
            409
        );
        assert_eq!(
            list_inbox_invites_db(&db, &bob).body["invites"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Carol and root cannot accept Bob's invite!
        assert_eq!(accept_invite_db(&mut db, &carol, &inv1_id).status, 403);
        assert_eq!(accept_invite_db(&mut db, &root, &inv1_id).status, 403);
        assert_eq!(decline_invite_db(&mut db, &bob, &inv1_id).status, 200);
        assert!(member_role(&db, "org:acme", 102).is_none());

        // Expired invite fails 410 and commits status='expired'.
        let inv_exp = create_invite_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteReq {
                username: "bob".into(),
                role: OrgRole::Member,
                ttl_secs: Some(60),
            },
        );
        let inv_exp_id = inv_exp.body["invite"]["id"].as_str().unwrap().to_owned();
        db.run(
            "UPDATE org_invites SET expires_at = 1 WHERE id = ?",
            vec![text(&inv_exp_id)],
        );
        let exp_res = accept_invite_db(&mut db, &bob, &inv_exp_id);
        assert_eq!(exp_res.status, 410);
        assert!(exp_res.commit);

        // Revoked invite cannot be accepted.
        let inv_rev = create_invite_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteReq {
                username: "bob".into(),
                role: OrgRole::Member,
                ttl_secs: Some(3600),
            },
        );
        let inv_rev_id = inv_rev.body["invite"]["id"].as_str().unwrap().to_owned();
        assert_eq!(revoke_invite_db(&mut db, &alice, "acme", &inv_rev_id).status, 200);
        assert_eq!(accept_invite_db(&mut db, &bob, &inv_rev_id).status, 409);

        // Valid accept grants Admin membership with zero DEKs exchanged.
        let inv_ok = create_invite_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteReq {
                username: "bob".into(),
                role: OrgRole::Admin,
                ttl_secs: Some(3600),
            },
        );
        let inv_ok_id = inv_ok.body["invite"]["id"].as_str().unwrap().to_owned();
        let acc = accept_invite_db(&mut db, &bob, &inv_ok_id);
        assert_eq!(acc.status, 200);
        assert_eq!(acc.body["dek_exchanged"], json!(false));
        assert_eq!(member_role(&db, "org:acme", 102), Some(OrgRole::Admin));

        // Admin Bob cannot invite an Owner (403).
        assert_eq!(
            create_invite_db(
                &mut db,
                &bob,
                "acme",
                CreateInviteReq {
                    username: "carol".into(),
                    role: OrgRole::Owner,
                    ttl_secs: None,
                },
            )
            .status,
            403
        );

        // Invite links: owner role disallowed (400); SHA-384 hashed token only; max_uses & revoke.
        assert_eq!(
            create_invite_link_db(
                &mut db,
                &alice,
                "acme",
                CreateInviteLinkReq {
                    role: OrgRole::Owner,
                    ttl_secs: None,
                    max_uses: Some(1),
                },
            )
            .status,
            400
        );
        let link = create_invite_link_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteLinkReq {
                role: OrgRole::Viewer,
                ttl_secs: Some(3600),
                max_uses: Some(1),
            },
        );
        assert_eq!(link.status, 201);
        let raw_tok = link.body["token"].as_str().unwrap().to_owned();
        let link_id = link.body["invite_link"]["id"].as_str().unwrap().to_owned();
        #[derive(Deserialize)]
        struct HashRow {
            token_hash: String,
        }
        let stored_hash = db
            .rows::<HashRow>(
                "SELECT token_hash FROM org_invite_links WHERE id = ?",
                vec![text(&link_id)],
            )
            .pop()
            .unwrap()
            .token_hash;
        assert_ne!(stored_hash, raw_tok);
        assert_eq!(stored_hash, auth::token_hash(&raw_tok));
        let listed = list_invite_links_db(&db, &alice, "acme");
        assert!(listed.body["invite_links"][0].get("token").is_none());
        assert!(listed.body["invite_links"][0].get("token_hash").is_none());

        // Existing member Bob cannot redeem or consume a use (409).
        assert_eq!(
            redeem_invite_link_db(
                &mut db,
                &bob,
                RedeemInviteLinkReq {
                    token: raw_tok.clone(),
                },
            )
            .status,
            409
        );
        // Carol redeems the single use (200, dek_exchanged = false).
        let redeemed = redeem_invite_link_db(
            &mut db,
            &carol,
            RedeemInviteLinkReq {
                token: raw_tok.clone(),
            },
        );
        assert_eq!(redeemed.status, 200);
        assert_eq!(redeemed.body["dek_exchanged"], json!(false));
        assert_eq!(member_role(&db, "org:acme", 103), Some(OrgRole::Viewer));
        // Dave hits max_uses limit (409).
        assert_eq!(
            redeem_invite_link_db(
                &mut db,
                &dave,
                RedeemInviteLinkReq { token: raw_tok },
            )
            .status,
            409
        );

        // Revoked & expired links return 410.
        let link2 = create_invite_link_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteLinkReq {
                role: OrgRole::Member,
                ttl_secs: Some(600),
                max_uses: Some(5),
            },
        );
        let tok2 = link2.body["token"].as_str().unwrap().to_owned();
        let id2 = link2.body["invite_link"]["id"].as_str().unwrap().to_owned();
        assert_eq!(revoke_invite_link_db(&mut db, &alice, "acme", &id2).status, 200);
        assert_eq!(
            redeem_invite_link_db(&mut db, &dave, RedeemInviteLinkReq { token: tok2 }).status,
            410
        );
        let link3 = create_invite_link_db(
            &mut db,
            &alice,
            "acme",
            CreateInviteLinkReq {
                role: OrgRole::Member,
                ttl_secs: Some(60),
                max_uses: Some(5),
            },
        );
        let tok3 = link3.body["token"].as_str().unwrap().to_owned();
        let id3 = link3.body["invite_link"]["id"].as_str().unwrap().to_owned();
        db.run(
            "UPDATE org_invite_links SET expires_at = 1 WHERE id = ?",
            vec![text(&id3)],
        );
        assert_eq!(
            redeem_invite_link_db(&mut db, &dave, RedeemInviteLinkReq { token: tok3 }).status,
            410
        );

        // Discoverable join requests: blocked when discoverable=false, works once enabled.
        assert!(
            list_discoverable_orgs_db(&db, &dave).body["orgs"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            create_join_request_db(
                &mut db,
                &dave,
                "acme",
                CreateJoinRequestReq {
                    requested_role: OrgRole::Member,
                    note: "please".into(),
                },
            )
            .status,
            403
        );
        assert_eq!(
            patch_org_db(
                &mut db,
                &alice,
                "acme",
                PatchOrgReq {
                    display_name: None,
                    discoverable: Some(true),
                },
            )
            .status,
            200
        );
        let disc = list_discoverable_orgs_db(&db, &dave);
        assert_eq!(disc.body["orgs"].as_array().unwrap().len(), 1);
        assert_eq!(disc.body["orgs"][0]["pending_join_request"], json!(false));

        // Disallow requesting admin/owner role directly.
        assert_eq!(
            create_join_request_db(
                &mut db,
                &dave,
                "acme",
                CreateJoinRequestReq {
                    requested_role: OrgRole::Admin,
                    note: String::new(),
                },
            )
            .status,
            400
        );
        let jr = create_join_request_db(
            &mut db,
            &dave,
            "acme",
            CreateJoinRequestReq {
                requested_role: OrgRole::Member,
                note: "joining team".into(),
            },
        );
        assert_eq!(jr.status, 201);
        let jr_id = jr.body["join_request"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            list_discoverable_orgs_db(&db, &dave).body["orgs"][0]["pending_join_request"],
            json!(true)
        );
        // Cross-tenant root cannot approve Dave's join request.
        assert_eq!(
            approve_join_request_db(
                &mut db,
                &root,
                "acme",
                &jr_id,
                ApproveJoinRequestReq::default(),
            )
            .status,
            403
        );
        // Deny then re-submit and approve.
        assert_eq!(deny_join_request_db(&mut db, &bob, "acme", &jr_id).status, 200);
        let jr2 = create_join_request_db(
            &mut db,
            &dave,
            "acme",
            CreateJoinRequestReq {
                requested_role: OrgRole::Member,
                note: "round 2".into(),
            },
        );
        let jr2_id = jr2.body["join_request"]["id"].as_str().unwrap().to_owned();
        let app = approve_join_request_db(
            &mut db,
            &bob,
            "acme",
            &jr2_id,
            ApproveJoinRequestReq {
                role: Some(OrgRole::Viewer),
            },
        );
        assert_eq!(app.status, 200);
        assert_eq!(app.body["dek_exchanged"], json!(false));
        assert_eq!(member_role(&db, "org:acme", 104), Some(OrgRole::Viewer));

        // Medium #2: join-request approval overriding role to Owner enforces MAX_ORGS_PER_USER,
        // and narrow resource-pinned credentials are rejected on join/decline/approve mutations.
        crate::test_sql::user(&mut db, 105, "erin");
        let erin = caller(105, "erin");
        let mut pinned_erin = caller(105, "erin");
        pinned_erin.scope = Some(abi::auth_v2::RemoteScope {
            org_id: Some("org:acme".into()),
            namespace_id: Some("ns:acme:default".into()),
            ..abi::auth_v2::RemoteScope::full()
        });
        assert_eq!(
            create_join_request_db(
                &mut db,
                &pinned_erin,
                "acme",
                CreateJoinRequestReq {
                    requested_role: OrgRole::Member,
                    note: "narrow".into(),
                },
            )
            .status,
            403
        );
        let jr3 = create_join_request_db(
            &mut db,
            &erin,
            "acme",
            CreateJoinRequestReq {
                requested_role: OrgRole::Member,
                note: "owner quota".into(),
            },
        );
        assert_eq!(jr3.status, 201);
        let jr3_id = jr3.body["join_request"]["id"].as_str().unwrap().to_owned();
        let owner_cap = approve_join_request_db_with_limit(
            &mut db,
            &alice,
            "acme",
            &jr3_id,
            ApproveJoinRequestReq {
                role: Some(OrgRole::Owner),
            },
            Some(0),
        );
        assert_eq!(owner_cap.status, 403);
        assert_eq!(member_role(&db, "org:acme", 105), None);
    }
}
