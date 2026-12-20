//! Remote service credentials stored in `OsAuthority` (`credentials` table, `SCHEMA_VERSION = "11"`).
//!
//! Under `#54` (`L3a`), processes live locally in each instance's `LocalProcessTable`.
//! `OsAuthority` stores ONLY explicit remote service credentials minted/derived/renewed/revoked
//! through `ServiceAuth v2` (`Machine` DO -> `/internal/service-auth/{mint,derive,renew}` and
//! `/internal/revoke`), plus server-hosted container job credentials (`JOBS`).
#[allow(unused_imports)]
use os_net_policy::{RemoteScopeExt, NetScopeExt};
use crate::api::Reply;
use crate::auth;
use crate::db::{Db, int, text, transact};
use abi::auth_v2::RemoteScope;
use abi::{Errno, Error};
use os_core::permissions::{Identity, Store};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use worker::*;

/// Hard absolute maximum lifetime for any browser `ServiceAuth v2` credential lineage (24h).
/// Repeated renewals or derivations can NEVER extend a credential past `started + MAX_CREDENTIAL_LIFETIME`.
pub const MAX_CREDENTIAL_LIFETIME: u64 = 24 * 3600;

/// Hard absolute maximum lifetime for an enrolled worker-node (`node.*`) credential lineage (30d).
pub const MAX_NODE_CREDENTIAL_LIFETIME: u64 = 30 * 24 * 3600;

/// Isolated namespace for single-use worker bootstrap tokens (`osbt_<64hex>`).
/// Refused by every resource verifier (`verify-cluster`, `verify-registry`, `verify-volume`,
/// `/api/fs`, `/api/sys`); only `/internal/service-auth/exchange-bootstrap` consumes rows here.
pub const BOOTSTRAP_NS: &str = "bootstrap";

/// A remote service credential (or remote container job credential).
#[derive(Clone, Debug, serde::Serialize, Deserialize)]
pub struct Credential {
    /// The SHA-384 hash (64-char base64url) of the token carried in requests.
    pub token: String,
    pub ns: String,
    /// Legacy/job numeric pid field (0 for ServiceAuth v2 instance-scoped credentials).
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub groups: String,
    pub umask: u16,
    #[serde(default)]
    pub started: u64,
    pub generation: Option<String>,
    pub cloud_access: u8,
    /// JSON metadata holding `instance_id`, `cgroup`, and `scope` (`RemoteScope`) without
    /// altering `OsAuthority`'s `SCHEMA_VERSION = "11"`.
    pub placement: String,
    /// Descriptor lineage owner key.
    #[serde(rename = "owner")]
    lineage: String,
}

pub(crate) fn columns() -> &'static str {
    "token, ns, pid, uid, gid, groups, umask, started, generation, cloud_access, placement, owner"
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PlacementMeta {
    Browser {
        instance_id: String,
        cgroup: String,
        scope: RemoteScope,
        #[serde(default)]
        hard_expires: Option<u64>,
        #[serde(default)]
        volume_pin_restricted: bool,
        #[serde(default)]
        pin_provenance_v2: bool,
    },
    Node {
        instance_id: String,
        enrollment_id: String,
        node_id: String,
        cluster: String,
        cgroup: String,
        scope: RemoteScope,
        #[serde(default)]
        hard_expires: Option<u64>,
        #[serde(default)]
        volume_pin_restricted: bool,
        #[serde(default)]
        pin_provenance_v2: bool,
    },
    ServiceAccount {
        instance_id: String,
        sa_id: String,
        sa_principal: String,
        org_id: String,
        cgroup: String,
        scope: RemoteScope,
        #[serde(default)]
        io_rbps: Option<u64>,
        #[serde(default)]
        io_wbps: Option<u64>,
        #[serde(default)]
        volume_pin_restricted: bool,
        #[serde(default)]
        pin_provenance_v2: bool,
    },
    Bootstrap {
        node_id: String,
        cluster: String,
        scope: RemoteScope,
    },
}

impl Credential {
    fn placement_meta(&self) -> Option<PlacementMeta> {
        use abi::auth_v2::valid_id;
        let m = serde_json::from_str(&self.placement).ok()?;
        let valid = match &m {
            PlacementMeta::Browser {
                instance_id,
                cgroup,
                hard_expires,
                ..
            } => {
                (self.ns.starts_with("session.")
                    || self.ns.starts_with("guest.")
                    || self.ns == ANONYMOUS)
                    && valid_id(instance_id)
                    && cgroup.starts_with('/')
                    && hard_expires.is_none_or(|h| h > 0)
            }
            PlacementMeta::Node {
                instance_id,
                enrollment_id,
                node_id,
                cluster,
                cgroup,
                scope,
                hard_expires,
                ..
            } => {
                self.ns.strip_prefix("node.") == Some(enrollment_id)
                    && valid_id(instance_id)
                    && valid_id(enrollment_id)
                    && abi::auth_v2::valid_cluster_record_id(node_id)
                    && os_cluster_state::valid_cluster_name(cluster)
                    && scope.cluster_node_id.as_deref() == Some(node_id)
                    && cgroup.starts_with('/')
                    && hard_expires.is_none_or(|h| h > 0)
            }
            PlacementMeta::ServiceAccount {
                instance_id,
                sa_id,
                sa_principal,
                org_id,
                cgroup,
                scope,
                ..
            } => {
                self.ns.strip_prefix("sa.").is_some_and(|slug| {
                    abi::sysroot::valid_slug(slug) && *org_id == format!("org:{slug}")
                }) && scope.org_id.as_ref() == Some(org_id)
                    && valid_id(instance_id)
                    && !sa_id.is_empty()
                    && !sa_principal.is_empty()
                    && cgroup == "/services/sa"
            }
            PlacementMeta::Bootstrap {
                node_id, cluster, ..
            } => {
                self.ns == BOOTSTRAP_NS
                    && abi::auth_v2::valid_cluster_record_id(node_id)
                    && os_cluster_state::valid_cluster_name(cluster)
            }
        };
        valid.then_some(m)
    }

    pub fn is_node(&self) -> bool {
        matches!(self.placement_meta(), Some(PlacementMeta::Node { .. }))
    }
    /// Phase 3 R8 (`R7-H7`): True when this credential carries v2 pin and companion-RO provenance
    /// (`pin_provenance_v2: true`). Pre-R7 credentials lacking this marker fail closed: treated as
    /// `volume_pin_restricted()`, denied companion-RO elevation, rejected for derivation / `actAs`,
    /// and revoked on renewal so surviving pre-R7 derived children are never grandfathered.
    pub fn has_pin_provenance_v2(&self) -> bool {
        matches!(
            self.placement_meta(),
            Some(
                PlacementMeta::Browser {
                    pin_provenance_v2: true,
                    ..
                } | PlacementMeta::Node {
                    pin_provenance_v2: true,
                    ..
                } | PlacementMeta::ServiceAccount {
                    pin_provenance_v2: true,
                    ..
                }
            )
        )
    }
    /// Monotonic server-side flag (`R6-H12` + `R7-H7`) stamped whenever a credential is derived
    /// from a parent carrying a non-empty positive `volume_ids` pin and drops `volume_ids` (e.g. a
    /// single-repo `oci_bridge::derive()` transport token or `net`/`overlay` token), keeping
    /// `ApiCaller::has_narrow_resource_pin()` and per-sysroot/resource scope checks enforced.
    /// Also fails closed (`true`) for pre-R7 credentials missing `pin_provenance_v2: true`.
    pub fn volume_pin_restricted(&self) -> bool {
        matches!(
            self.placement_meta(),
            Some(
                PlacementMeta::Browser {
                    volume_pin_restricted: true,
                    ..
                } | PlacementMeta::Browser {
                    pin_provenance_v2: false,
                    ..
                } | PlacementMeta::Node {
                    volume_pin_restricted: true,
                    ..
                } | PlacementMeta::Node {
                    pin_provenance_v2: false,
                    ..
                } | PlacementMeta::ServiceAccount {
                    volume_pin_restricted: true,
                    ..
                } | PlacementMeta::ServiceAccount {
                    pin_provenance_v2: false,
                    ..
                }
            )
        )
    }
    pub fn is_service_account(&self) -> bool {
        matches!(
            self.placement_meta(),
            Some(PlacementMeta::ServiceAccount { .. })
        )
    }
    pub fn sa_id(&self) -> Option<String> {
        if let PlacementMeta::ServiceAccount { sa_id, .. } = self.placement_meta()? {
            Some(sa_id)
        } else {
            None
        }
    }
    pub fn sa_principal(&self) -> Option<String> {
        if let PlacementMeta::ServiceAccount { sa_principal, .. } = self.placement_meta()? {
            Some(sa_principal)
        } else {
            None
        }
    }
    pub fn sa_io_limits(&self) -> (Option<u64>, Option<u64>) {
        if let Some(PlacementMeta::ServiceAccount {
            io_rbps, io_wbps, ..
        }) = self.placement_meta()
        {
            (io_rbps, io_wbps)
        } else {
            (None, None)
        }
    }
    pub fn is_bootstrap(&self) -> bool {
        self.ns == BOOTSTRAP_NS
    }
    pub fn node_id(&self) -> Option<String> {
        match self.placement_meta()? {
            PlacementMeta::Node { node_id, .. } | PlacementMeta::Bootstrap { node_id, .. } => {
                Some(node_id)
            }
            _ => None,
        }
    }
    pub fn cluster(&self) -> Option<String> {
        if let PlacementMeta::Node { cluster, .. } = self.placement_meta()? {
            Some(cluster)
        } else {
            None
        }
    }
    pub fn enrollment_id(&self) -> Option<String> {
        if let PlacementMeta::Node { enrollment_id, .. } = self.placement_meta()? {
            Some(enrollment_id)
        } else {
            None
        }
    }
    pub fn instance_id(&self) -> Option<String> {
        match self.placement_meta()? {
            PlacementMeta::Browser { instance_id, .. }
            | PlacementMeta::Node { instance_id, .. }
            | PlacementMeta::ServiceAccount { instance_id, .. } => Some(instance_id),
            _ => None,
        }
    }
    pub fn scope(&self) -> Option<RemoteScope> {
        match self.placement_meta()? {
            PlacementMeta::Browser { scope, .. }
            | PlacementMeta::Node { scope, .. }
            | PlacementMeta::ServiceAccount { scope, .. } => Some(scope),
            _ => None,
        }
    }

    /// Reject requests missing or presenting a mismatched `X-OS-Instance` header against this
    /// credential's bound `instance_id` (`EACCES`).
    pub fn check_instance(&self, presented: Option<&str>) -> std::result::Result<(), Error> {
        if self.ns != JOBS {
            let bound = self.instance_id().ok_or(Errno::EACCES)?;
            match presented.filter(|s| !s.is_empty()) {
                Some(got) if got == bound => {}
                _ => {
                    return Err(Error::because(
                        Errno::EACCES,
                        "missing or mismatched instance_id for service credential",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Enforce explicit `RemoteScope` device attachment authorization (`archive`, `media`,
    /// `present`, `snd`).
    pub fn check_device(&self, driver: &str) -> std::result::Result<(), Error> {
        if let Some(scope) = self.scope() {
            if !scope.allows_device(driver) {
                return Err(Error::because(
                    Errno::EACCES,
                    format!(
                        "remote device driver '{driver}' is not granted to this service credential"
                    ),
                ));
            }
            return Ok(());
        }
        if self.job().is_some() {
            self.cloud()
        } else {
            Err(Errno::EACCES.into())
        }
    }

    /// Map a remote device path to its driver name (`archive`, `media`, `snd`).
    pub fn remote_device_driver(path: &str) -> Option<&'static str> {
        if path == abi::accelerator::ARCHIVE {
            Some("archive")
        } else if path == abi::accelerator::MEDIA {
            Some("media")
        } else if path == crate::dev::SOUND || path.starts_with(&format!("{}/", crate::dev::SOUND))
        {
            Some("snd")
        } else {
            None
        }
    }

    pub fn cloud(&self) -> std::result::Result<(), abi::Error> {
        if self.cloud_access == 0
            || (self.job().is_none() && self.scope().is_none_or(|s| !s.cloud_fs))
        {
            Err(abi::Error::because(
                Errno::EACCES,
                "cloud filesystem access was not delegated to this process",
            ))
        } else {
            Ok(())
        }
    }

    /// Enforce `RemoteScope.containers` for server-hosted container jobs (`Call::Kill { Job }`,
    /// `Call::Wait { Job }`, and accelerator job submission/control ioctls).
    pub fn check_containers(&self) -> std::result::Result<(), Error> {
        if let Some(scope) = self.scope() {
            if !scope.containers {
                return Err(Error::because(
                    Errno::EACCES,
                    "remote container job access is not granted to this service credential",
                ));
            }
            return Ok(());
        }
        if self.job().is_some() {
            self.cloud()
        } else {
            Err(Errno::EACCES.into())
        }
    }

    /// Enforce `RemoteScope.relay` for shared-mount relay operations.
    pub fn check_relay(&self) -> std::result::Result<(), Error> {
        if self.instance_id().is_some() && self.scope().is_some_and(|s| s.relay) {
            Ok(())
        } else {
            Err(Error::because(
                Errno::EACCES,
                "credential has no relay grant",
            ))
        }
    }

    pub fn hard_expires(&self) -> Option<u64> {
        match self.placement_meta()? {
            PlacementMeta::Browser { hard_expires, .. }
            | PlacementMeta::Node { hard_expires, .. } => hard_expires,
            _ => None,
        }
    }

    /// Absolute hard expiration ceiling for this credential lineage (`started + 24h` for browser
    /// sessions, or `started + 30d` for enrolled worker nodes), further bounded by any per-token
    /// `hard_expires` ceiling requested at derivation (`BOOT-R2-P1-16`).
    pub fn max_expires(&self) -> Option<u64> {
        let cap = if self.is_node() {
            MAX_NODE_CREDENTIAL_LIFETIME
        } else {
            MAX_CREDENTIAL_LIFETIME
        };
        let lineage_cap = (self.started > 0).then(|| self.started.saturating_add(cap));
        match (lineage_cap, self.hard_expires()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn identity(&self) -> Identity {
        let mut groups: BTreeSet<u32> = serde_json::from_str(&self.groups)
            .unwrap_or_else(|_| BTreeSet::from([self.gid]));
        if !os_core::permissions::is_guest_id(self.uid) {
            groups.insert(crate::store::USERS_GID);
        }
        Identity {
            id: self.uid,
            group: self.gid,
            groups,
        }
    }

    pub fn owner(&self) -> String {
        self.lineage.clone()
    }

    pub fn image(&self) -> String {
        owner(&self.ns, self.pid, &self.token)
    }
}

pub const JOBS: &str = "jobs";
const ANONYMOUS: &str = "anonymous";

pub fn job_owner(id: &str) -> String {
    format!("job {id}")
}

impl Credential {
    pub fn session(&self) -> String {
        session_of(&self.ns, &self.lineage)
    }

    pub fn job(&self) -> Option<String> {
        (self.ns == JOBS)
            .then(|| self.lineage.strip_prefix("job ").map(str::to_string))
            .flatten()
    }
}

pub fn sid_of(
    db: &Db,
    key: Option<&str>,
    guest: Option<&str>,
    caller: Option<&Credential>,
) -> Option<String> {
    caller
        .map(Credential::session)
        .or_else(|| auth::sid(db, key, guest))
}

fn session_of(ns: &str, lineage: &str) -> String {
    if ns == JOBS {
        lineage.to_string()
    } else {
        format!("proc {lineage}")
    }
}

fn owner(ns: &str, pid: u32, token: &str) -> String {
    format!("{ns} {pid} {}", token.get(..16).unwrap_or(token))
}

impl Db {
    pub fn credential(&self, token: &str, ns: &str) -> Option<Credential> {
        let hash = auth::token_hash(token);
        self.credential_of(&hash, ns)
            .or_else(|| (ns == ANONYMOUS).then(|| self.credential_of(&hash, JOBS))?)
    }

    pub fn job_credential(&mut self, id: &str, hash: &str, cred: &Identity, umask: u16, now: u64) {
        let expires = self.provider_deadline(id).unwrap_or(now + 7 * 24 * 3600);
        let placement = crate::placement::container(cred.id, id);
        self.run(
            "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) VALUES(?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
            vec![
                text(hash), text(JOBS), int(cred.id), int(cred.group), text(&json!(cred.groups).to_string()),
                int(umask & 0o777), int(now), text(&job_owner(id)), int(expires),
                text(&json!(placement).to_string()), self.image.as_ref().map(|v| v.id.as_str()).into(),
            ],
        );
        self.set_expiry("credential", hash, expires);
    }

    pub fn revoke_job(&mut self, id: &str) {
        let now = auth::now();
        for row in self.rows::<Credential>(
            &format!(
                "SELECT {} FROM credentials WHERE ns = ? AND owner = ?",
                columns()
            ),
            vec![text(JOBS), text(&job_owner(id))],
        ) {
            self.revoke_cloud_opens(&row.token);
            let targets = crate::cloudfs_claims::list_cred_claims_for_ns(self, &row.token, JOBS);
            for target in targets {
                crate::cloudfs_claims::enqueue_fanout_revoke(
                    self,
                    &target.sysroot_id,
                    &target.do_name,
                    target.claim_generation,
                    JOBS,
                    &row.token,
                    now,
                );
            }
            crate::cloudfs_claims::delete_cred_claims_for_ns(self, &row.token, JOBS);
            self.clear_expiry("credential", &row.token);
        }
        self.run(
            "DELETE FROM credentials WHERE ns = ? AND owner = ?",
            vec![text(JOBS), text(&job_owner(id))],
        );
        self.end_line(JOBS, &job_owner(id));
    }

    fn end_line(&mut self, ns: &str, lineage: &str) {
        self.close_proc_fds(lineage);
        let session = session_of(ns, lineage);
        for fd in self.fds_of(&session) {
            crate::fds::release(self, &session, fd.fd);
        }
        self.forget_fd_numbers(&session);
        self.forget_controller(lineage);
    }

    pub fn renew_lines(&mut self, ns: &str, now: u64) {
        #[derive(Deserialize)]
        struct Line {
            owner: String,
        }
        let lines = self.rows::<Line>(
            "SELECT DISTINCT owner FROM credentials WHERE ns = ?",
            vec![text(ns)],
        );
        for line in lines {
            crate::fds::renew(self, &session_of(ns, &line.owner), now);
        }
    }

    pub(crate) fn credential_of(&self, hash: &str, ns: &str) -> Option<Credential> {
        let cred = self
            .rows::<Credential>(
                &format!(
                    "SELECT {} FROM credentials WHERE token = ? AND ns = ? AND expires > ?",
                    columns()
                ),
                vec![text(hash), text(ns), int(auth::now())],
            )
            .into_iter()
            .next()?;
        // Single-use bootstrap tokens are NEVER accepted as usable resource credentials.
        if cred.is_bootstrap() {
            return None;
        }
        // Fail closed immediately if a non-guest, non-job account (or the controlling account
        // that minted a sudo-elevated credential) was locked/deleted, or if the lineage exceeded
        // its absolute hard lifetime cap (`started + MAX_CREDENTIAL_LIFETIME`).
        if cred.ns == JOBS {
            let placement: abi::Placement = serde_json::from_str(&cred.placement).ok()?;
            if placement.executor != format!("container:{}", cred.job()?) {
                return None;
            }
        } else {
            if cred.started == 0
                || cred.lineage.is_empty()
                || serde_json::from_str::<Vec<u32>>(&cred.groups).is_err()
                || !crate::iam::check_scope_policy_epoch(self, &cred.scope()?)
            {
                return None;
            }
            if cred.max_expires().is_some_and(|cap| auth::now() >= cap) {
                return None;
            }
            if cred.is_service_account() {
                let sa_id = cred.sa_id()?;
                let sa = crate::identity::get_service_account_by_id(self, &sa_id)?;
                if sa.disabled
                    || !(os_cloud_iam::iam::OSLOGIN_SA_UID_BASE..1_000_000).contains(&sa.posix_uid)
                    || sa.posix_uid != cred.uid
                    || sa.posix_uid != cred.gid
                    || cred.sa_principal().as_deref() != Some(&sa.principal)
                    || cred.ns != format!("sa.{}", sa.org_slug)
                {
                    return None;
                }
            } else if !os_core::permissions::is_guest_id(cred.uid) {
                let (_, user) = self.user_by_id(cred.uid)?;
                if user.locked {
                    return None;
                }
            }
            if let Some(ctrl_uid) = self.controller(&cred.owner())
                && ctrl_uid != cred.uid
            {
                // Phase 2 (#133): cross-account sudo elevation to cloud UID 0 is retired; fail
                // closed on any pre-upgrade credential whose non-root controller holds stored
                // `uid == 0`.
                if cred.uid == 0 {
                    return None;
                }
                if !os_core::permissions::is_guest_id(ctrl_uid) {
                    let (_, ctrl) = self.user_by_id(ctrl_uid)?;
                    if ctrl.locked {
                        return None;
                    }
                }
            }
        }
        Some(cred)
    }

    pub fn expire_credential(&mut self, hash: &str, now: u64) -> bool {
        let expired = self.rows::<Credential>(
            &format!(
                "SELECT {} FROM credentials WHERE token = ? AND expires <= ?",
                columns()
            ),
            vec![text(hash), int(now)],
        );
        let any = !expired.is_empty();
        for row in expired {
            self.revoke(&row.ns, hash);
        }
        self.clear_expiry("credential", hash);
        any
    }

    pub fn revoke(&mut self, ns: &str, hash: &str) {
        let now = auth::now();
        let found = self.rows::<Credential>(
            &format!(
                "DELETE FROM credentials WHERE token = ? AND ns = ? RETURNING {}",
                columns()
            ),
            vec![text(hash), text(ns)],
        );
        for credential in found {
            self.revoke_cloud_opens(hash);
            let targets = crate::cloudfs_claims::list_cred_claims_for_ns(self, hash, ns);
            for target in targets {
                crate::cloudfs_claims::enqueue_fanout_revoke(
                    self,
                    &target.sysroot_id,
                    &target.do_name,
                    target.claim_generation,
                    ns,
                    hash,
                    now,
                );
            }
            crate::cloudfs_claims::delete_cred_claims_for_ns(self, hash, ns);
            self.clear_expiry("credential", hash);
            self.close_exec_fds(&credential.image());
            let held = !self
                .rows::<Credential>(
                    &format!(
                        "SELECT {} FROM credentials WHERE ns = ? AND owner = ? LIMIT 1",
                        columns()
                    ),
                    vec![text(ns), text(&credential.owner())],
                )
                .is_empty();
            if !held {
                self.end_line(ns, &credential.owner());
            }
        }
    }
}

/// Shared liveness check for `session.*` and `node.*` credential namespaces.
/// Explicitly rejects `bootstrap`, `guest.*`, `anonymous`, `jobs`, and malformed namespaces.
pub(crate) fn cred_ns_alive(db: &Db, ns: &str, now: u64) -> bool {
    if let Some(sess_key) = ns.strip_prefix("session.") {
        // Codex Additional High 4: Validate through `db.session(sess_key)` (which enforces
        // `oidc_session_revoked`) instead of reading the raw `sessions` table, so process
        // credentials derived from an orphaned/revoked OIDC session fail closed too!
        db.session(sess_key).is_some_and(|s| s.expires > now)
    } else if let Some(enroll_id) = ns.strip_prefix("node.") {
        abi::auth_v2::valid_id(enroll_id)
    } else if let Some(sa_org) = ns.strip_prefix("sa.") {
        abi::sysroot::valid_slug(sa_org)
    } else {
        false
    }
}

pub(crate) fn valid_gateway_namespace(ns: &str) -> bool {
    ns.strip_prefix("session.")
        .is_some_and(abi::auth_v2::valid_id)
        || ns.strip_prefix("node.").is_some_and(abi::auth_v2::valid_id)
        || ns.strip_prefix("sa.").is_some_and(abi::sysroot::valid_slug)
}

/// Resolve a live `session.*`, `node.*`, or `sa.*` service credential from `X-Process-Token`
/// (with optional cookie namespace binding). Never accepts `bootstrap`, `guest.*`,
/// `anonymous`, or `jobs` credentials.
pub(crate) fn resolve_service_cred(
    db: &Db,
    token: &str,
    has_cookie: bool,
    cookie_ns: &str,
) -> Option<Credential> {
    #[derive(Deserialize)]
    struct CredNs {
        ns: String,
    }
    if token.is_empty() {
        return None;
    }
    let now = auth::now();
    let hash = auth::token_hash(token);
    let cred = if has_cookie {
        cred_ns_alive(db, cookie_ns, now)
            .then(|| db.credential_of(&hash, cookie_ns))
            .flatten()?
    } else {
        let row = db
            .rows::<CredNs>(
                "SELECT ns FROM credentials WHERE token = ?",
                vec![text(&hash)],
            )
            .into_iter()
            .next()?;
        if !cred_ns_alive(db, &row.ns, now) {
            return None;
        }
        db.credential_of(&hash, &row.ns)?
    };
    if cred.ns.starts_with("node.") && !cred.is_node() {
        return None;
    }
    if cred.ns.starts_with("sa.") && !cred.is_service_account() {
        return None;
    }
    Some(cred)
}

pub(crate) fn verify_relay(
    db: &Db,
    token: &str,
    instance: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
) -> Option<Credential> {
    let ns = Db::namespace(key, guest);
    let c = resolve_service_cred(db, token, key.is_some() || guest.is_some(), &ns)?;
    relay_allowed(db, &c, instance).then_some(c)
}

pub(crate) fn relay_allowed(db: &Db, c: &Credential, instance: Option<&str>) -> bool {
    if c.is_node()
        || c.is_bootstrap()
        || c.is_service_account()
        || !c.ns.starts_with("session.")
        || os_core::permissions::is_guest_id(c.uid)
        || c.check_instance(instance).is_err()
        || c.check_relay().is_err()
    {
        return false;
    }
    let Some(scope) = c.scope() else {
        return false;
    };
    if scope.namespace_id.is_some() || scope.sysroot_id.is_some() {
        return false;
    }
    if let Some(oid) = scope.org_id {
        let Some(slug) = oid.strip_prefix("org:") else {
            return false;
        };
        let sa = c.sa_principal();
        if !crate::identity::org_login_allowed(
            db,
            &oid,
            slug,
            c.uid,
            sa.as_deref(),
            c.is_node(),
            c.ns.strip_prefix("session."),
        ) || !crate::iam::check_tenant_permission(
            db,
            &oid,
            slug,
            &oid,
            Some("org"),
            None,
            c.uid,
            sa.as_deref(),
            "relay.use",
        )
        .allowed
        {
            return false;
        }
    }
    true
}

/// Internal credential endpoints for trusted service bindings. The volume/registry gateways also
/// verify the returned grant against the live Machine instance before use.
pub async fn internal(
    req: &mut Request,
    env: &Env,
    state: &State,
    endpoint: &str,
) -> Result<Option<Reply>> {
    let key = auth::token_key(req);
    let guest = auth::guest_key(req);
    Ok(Some(match endpoint {
        "/internal/service-auth/sa-io" => {
            #[derive(Deserialize)]
            struct Asked {
                ns: String,
                token_hash: String,
            }
            let ask: Asked = req.json().await?;
            crate::api::run(state, move |db| {
                let Some(c) = db
                    .credential_of(&ask.token_hash, &ask.ns)
                    .filter(Credential::is_service_account)
                else {
                    return crate::api::errno_reply(&Errno::EACCES.into());
                };
                #[derive(Deserialize)]
                struct Deadline {
                    expires: u64,
                }
                let Some(deadline) = db
                    .rows::<Deadline>(
                        "SELECT expires FROM credentials WHERE token=? AND ns=?",
                        vec![text(&c.token), text(&c.ns)],
                    )
                    .pop()
                else {
                    return crate::api::errno_reply(&Errno::EACCES.into());
                };
                let (io_rbps, io_wbps) = c.sa_io_limits();
                Reply::ok(
                    json!({"token_hash": c.token, "ns": c.ns, "instance_id": c.instance_id(), "uid": c.uid, "gid": c.gid,
                    "lineage": c.owner(), "cgroup": "/services/sa", "scope": c.scope().map(|s| json!(s).to_string()),
                    "cloud_access": c.cloud_access, "expires": deadline.expires,
                    "io_rbps": io_rbps, "io_wbps": io_wbps}),
                )
            })?
        }
        "/internal/service-auth/verify-registry" => {
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            let asked_tenant = req.headers().get("X-OS-Tenant")?;
            let has_cookie = key.is_some() || guest.is_some();
            let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());
            let pinned_trust_sha384 = crate::tenancy::catalog::pinned_trust_sha384_from_env(env);
            crate::api::run(state, move |db| {
                let Some(cred) = resolve_service_cred(db, &token, has_cookie, &cookie_ns) else {
                    return Reply::error("unauthorized", 401);
                };
                let grant = (|| {
                    let mut scope = cred.scope()?;
                    if (!scope.registry_pull && !scope.registry_push)
                        || cred.job().is_some()
                        || cred.instance_id().is_none()
                        || os_core::permissions::is_guest_id(cred.uid)
                        || cred.check_instance(instance.as_deref()).is_err()
                    {
                        return None;
                    }
                    let sa_p = cred.sa_principal();
                    let tg = crate::tenancy::authorize_tenant(
                        db,
                        cred.uid,
                        cred.is_node(),
                        sa_p.as_deref(),
                        &mut scope,
                        cred.ns.strip_prefix("session."),
                        asked_tenant.as_deref(),
                        false,
                        crate::tenancy::TenantService::Registry,
                    )?;
                    if scope.registry_pull
                        && !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                            db,
                            &tg.tenant,
                            &scope,
                            None,
                            None,
                            &[],
                            cred.uid,
                            cred.is_node(),
                            sa_p.as_deref(),
                            cred.ns.strip_prefix("session."),
                            pinned_trust_sha384.as_deref(),
                            auth::now(),
                        )
                    {
                        scope.registry_pull = false;
                    }
                    if tg.force_ro {
                        scope.registry_push = false;
                    }
                    if !scope.registry_pull && !scope.registry_push {
                        return None;
                    }
                    Some(json!({
                        "tenant": tg.tenant,
                        "ns": cred.ns,
                        "uid": cred.uid,
                        "cred_hash": cred.token,
                        "scope": scope,
                        "admin": tg.admin,
                    }))
                })();
                match grant {
                    Some(g) => Reply::ok(g),
                    None => crate::api::errno_reply(&Errno::EACCES.into()),
                }
            })?
        }
        "/internal/service-auth/verify-registry-basic" => {
            #[derive(Deserialize)]
            struct BasicAsked {
                username: String,
                password: String,
                #[serde(default)]
                tenant: Option<String>,
            }
            let Ok(asked) = req.json::<BasicAsked>().await else {
                return Ok(Some(Reply::error("Invalid basic auth request", 400)));
            };
            let username = asked.username;
            let secret = asked.password;
            let asked_tenant = asked.tenant;
            let pinned_trust_sha384 = crate::tenancy::catalog::pinned_trust_sha384_from_env(env);
            transact(state, move |db| {
                (
                    verify_registry_basic_db_with_pin(
                        db,
                        &username,
                        &secret,
                        asked_tenant.as_deref(),
                        pinned_trust_sha384.as_deref(),
                    ),
                    false,
                )
            })?
        }
        "/internal/service-auth/verify-registry-bearer" => {
            #[derive(Deserialize)]
            struct BearerAsked {
                uid: u32,
                tenant: String,
                #[serde(default)]
                ns: Option<String>,
                #[serde(default)]
                cred_hash: Option<String>,
                #[serde(default)]
                repo: Option<String>,
                #[serde(default)]
                push: bool,
                #[serde(default)]
                from_repo: Option<String>,
                #[serde(default)]
                digest: Option<String>,
                #[serde(default)]
                claim_holders: Vec<crate::storage_do::ClaimPinHolder>,
                #[serde(default)]
                require_pinned_membership: bool,
                #[serde(default)]
                used_by_unpinned: bool,
                #[serde(default)]
                backfill_mode: Option<String>,
                #[serde(default)]
                after: Option<String>,
                #[serde(default)]
                limit: Option<usize>,
                #[serde(default)]
                include_verified: bool,
                #[serde(default)]
                mark_pinned: Vec<(String, String)>,
                #[serde(default)]
                mark_pinned_with_signers: Vec<(String, String, Option<String>, Option<String>)>,
                #[serde(default)]
                mark_unresolved: Vec<(String, String, String)>,
                #[serde(default)]
                orphan_candidates: Vec<(String, String)>,
            }
            let Ok(asked) = req.json::<BearerAsked>().await else {
                return Ok(Some(Reply::error("Invalid bearer verify request", 400)));
            };
            let pinned_trust_sha384 = crate::tenancy::catalog::pinned_trust_sha384_from_env(env);
            match asked.backfill_mode.as_deref() {
                Some("list") => transact(state, move |db| {
                    let limit = asked.limit.unwrap_or(32).clamp(1, 128);
                    let (claims, has_more, next_cursor) =
                        crate::tenancy::catalog::list_digest_claims_for_backfill_batch(
                            db,
                            &asked.tenant,
                            asked.after.as_deref(),
                            limit,
                            asked.include_verified,
                        );
                    let release_trust_json = if claims.iter().any(|c| c.allow_public_unencrypted) {
                        crate::tenancy::catalog::active_release_trust_json_for_verify(
                            db,
                            pinned_trust_sha384.as_deref(),
                            true,
                        )
                        .ok()
                    } else {
                        None
                    };
                    (
                        Reply::ok(json!({
                            "backfill": claims,
                            "has_more": has_more,
                            "next_cursor": next_cursor,
                            "release_trust_json": release_trust_json,
                        })),
                        false,
                    )
                })?,
                Some("mark_pinned") => transact(state, move |db| {
                    let mut combined: Vec<(String, String, Option<String>, Option<String>)> =
                        asked.mark_pinned_with_signers;
                    for (sr_id, gen_id) in asked.mark_pinned {
                        if !combined.iter().any(|(s, g, _, _)| s == &sr_id && g == &gen_id) {
                            combined.push((sr_id, gen_id, None, None));
                        }
                    }
                    let rejected_signers = if !combined.is_empty() {
                        crate::tenancy::catalog::mark_digest_claims_pinned_with_signers_for_tenant(
                            db,
                            &asked.tenant,
                            &combined,
                            pinned_trust_sha384.as_deref(),
                            true,
                        )
                    } else {
                        Vec::new()
                    };
                    if !asked.mark_unresolved.is_empty() {
                        crate::tenancy::catalog::mark_digest_claims_unresolved_for_tenant(
                            db,
                            &asked.tenant,
                            &asked.mark_unresolved,
                        );
                    }
                    (
                        Reply::ok(json!({ "ok": true, "rejected_signers": rejected_signers })),
                        true,
                    )
                })?,
                Some("confirm_orphans") => transact(state, move |db| {
                    let orphans =
                        crate::tenancy::catalog::confirm_orphan_digest_claim_generations_for_tenant(
                            db,
                            &asked.tenant,
                            &asked.orphan_candidates,
                        );
                    (Reply::ok(json!({ "ok": true, "orphans": orphans })), false)
                })?,
                Some("check_digest") => transact(state, move |db| {
                    (
                        check_registry_bearer_digest_db_with_pin(
                            db,
                            asked.uid,
                            &asked.tenant,
                            asked.ns.as_deref(),
                            asked.cred_hash.as_deref(),
                            asked.repo.as_deref(),
                            asked.digest.as_deref(),
                            &asked.claim_holders,
                            asked.require_pinned_membership,
                            asked.used_by_unpinned,
                            pinned_trust_sha384.as_deref(),
                        ),
                        false,
                    )
                })?,
                _ => transact(state, move |db| {
                    (
                        verify_registry_bearer_db_with_pin(
                            db,
                            asked.uid,
                            &asked.tenant,
                            asked.ns.as_deref(),
                            asked.cred_hash.as_deref(),
                            asked.repo.as_deref(),
                            asked.push,
                            asked.from_repo.as_deref(),
                            pinned_trust_sha384.as_deref(),
                        ),
                        false,
                    )
                })?,
            }
        }
        "/internal/service-auth/verify-volume" => {
            let expected_uid = match parse_expected_uid_header(
                req.headers().get(HDR_EXPECTED_UID)?.as_deref(),
            ) {
                Ok(v) => v,
                Err((status, code, msg)) => {
                    return Ok(Some(Reply {
                        status,
                        body: json!({ "error": code, "message": msg }),
                        cookie: None,
                        commit: false,
                    }));
                }
            };
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            let asked_tenant = req.headers().get("X-OS-Tenant")?;
            let asked_volume = req
                .headers()
                .get("X-OS-Volume")?
                .filter(|s| !s.is_empty());
            let no_drain = req
                .headers()
                .get("X-OS-Storage-Revalidate")?
                .as_deref()
                == Some("1");
            let include_iam_kids = req
                .headers()
                .get("X-OS-Include-Iam-Kids")?
                .as_deref()
                == Some("1");
            let has_cookie = key.is_some() || guest.is_some();
            let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());
            let asked_volume_for_drain = asked_volume.clone();
            let token_recheck = token.clone();
            let instance_recheck = instance.clone();
            let asked_tenant_recheck = asked_tenant.clone();
            let asked_volume_recheck = asked_volume.clone();
            let cookie_ns_recheck = cookie_ns.clone();
            let pinned_trust_sha384 =
                crate::tenancy::catalog::pinned_trust_sha384_from_env(env);
            let pinned_trust_recheck = pinned_trust_sha384.clone();
            let outcome = transact(state, move |db| {
                (
                    resolve_verified_volume_grant_db(
                        db,
                        &token,
                        has_cookie,
                        &cookie_ns,
                        expected_uid,
                        instance.as_deref(),
                        asked_tenant.as_deref(),
                        asked_volume.as_deref(),
                        include_iam_kids,
                        pinned_trust_sha384.as_deref(),
                    ),
                    false,
                )
            })?;
            match outcome {
                Err(VerifyVolumeErr::Forbidden) => crate::api::errno_reply(&Errno::EACCES.into()),
                Err(VerifyVolumeErr::SessionChanged) => Reply {
                    status: 409,
                    body: json!({
                        "error": "cloud_session_changed",
                        "message": "Signed-in cloud account changed",
                    }),
                    cookie: None,
                    commit: false,
                },
                Ok((grant, false)) => Reply::ok(json!(grant)),
                Ok((_, true)) if no_drain => Reply {
                    status: 503,
                    body: json!({ "drain_required": true }),
                    cookie: None,
                    commit: false,
                },
                Ok((grant, true)) => {
                    if let Err(err) = crate::tenancy::drain_pending_volume_revocations(
                        env,
                        state,
                        &grant.grant.tenant,
                        asked_volume_for_drain.as_deref(),
                    )
                    .await
                    {
                        worker::console_error!(
                            "verify-volume failed to drain pending revocations for tenant={}: {err}",
                            grant.grant.tenant
                        );
                        crate::api::errno_reply(&Errno::EIO.into())
                    } else {
                        // Phase 3 R8 (`R7-H8`): Rebuild and return a FRESH `VerifiedVolumeGrant`
                        // from live post-drain DB state (`can_write`, `volume_generation`, keys,
                        // `iam_allowed_kids`, `expected_public_root_sha384`,
                        // `public_staging_revision`) instead of returning the stale pre-drain grant.
                        let expected_tenant = grant.grant.tenant;
                        let refreshed = transact(state, move |db| {
                            (
                                resolve_verified_volume_grant_post_drain_db(
                                    db,
                                    &expected_tenant,
                                    &token_recheck,
                                    has_cookie,
                                    &cookie_ns_recheck,
                                    expected_uid,
                                    instance_recheck.as_deref(),
                                    asked_tenant_recheck.as_deref(),
                                    asked_volume_recheck.as_deref(),
                                    include_iam_kids,
                                    pinned_trust_recheck.as_deref(),
                                ),
                                false,
                            )
                        })?;
                        match refreshed {
                            Ok(fresh_grant) => Reply::ok(json!(fresh_grant)),
                            Err(VerifyVolumeErr::Forbidden) => {
                                crate::api::errno_reply(&Errno::EACCES.into())
                            }
                            Err(VerifyVolumeErr::SessionChanged) => Reply {
                                status: 409,
                                body: json!({
                                    "error": "cloud_session_changed",
                                    "message": "Signed-in cloud account changed",
                                }),
                                cookie: None,
                                commit: false,
                            },
                        }
                    }
                }
            }
        }
        "/internal/service-auth/volume-members-keys" => {
            let expected_uid = match parse_expected_uid_header(
                req.headers().get(HDR_EXPECTED_UID)?.as_deref(),
            ) {
                Ok(v) => v,
                Err((status, code, msg)) => {
                    return Ok(Some(Reply {
                        status,
                        body: json!({ "error": code, "message": msg }),
                        cookie: None,
                        commit: false,
                    }));
                }
            };
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            let asked_tenant = req.headers().get("X-OS-Tenant")?;
            let asked_volume = req
                .headers()
                .get("X-OS-Volume")?
                .filter(|s| !s.is_empty());
            let has_cookie = key.is_some() || guest.is_some();
            let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());
            let Some(vol_id) = asked_volume.as_deref() else {
                return Ok(Some(crate::api::errno_reply(&Errno::EINVAL.into())));
            };
            if !abi::auth_v2::valid_id(vol_id) {
                return Ok(Some(crate::api::errno_reply(&Errno::EINVAL.into())));
            }
            let vol_owned = vol_id.to_owned();
            let vol_recheck = vol_owned.clone();
            let token_recheck = token.clone();
            let instance_recheck = instance.clone();
            let asked_tenant_recheck = asked_tenant.clone();
            let cookie_ns_recheck = cookie_ns.clone();
            let pinned_trust_members =
                crate::tenancy::catalog::pinned_trust_sha384_from_env(env);
            let pinned_trust_members_recheck = pinned_trust_members.clone();
            let outcome = transact(state, move |db| {
                (
                    resolve_volume_member_keys_db(
                        db,
                        &token,
                        has_cookie,
                        &cookie_ns,
                        expected_uid,
                        instance.as_deref(),
                        asked_tenant.as_deref(),
                        &vol_owned,
                        pinned_trust_members.as_deref(),
                    ),
                    false,
                )
            })?;
            match outcome {
                Err(VerifyVolumeErr::SessionChanged) => Reply {
                    status: 409,
                    body: json!({
                        "error": "cloud_session_changed",
                        "message": "Signed-in cloud account changed",
                    }),
                    cookie: None,
                    commit: false,
                },
                Err(VerifyVolumeErr::Forbidden) => crate::api::errno_reply(&Errno::EACCES.into()),
                Ok((dir, false)) => Reply::ok(json!(dir)),
                Ok((dir, true)) => {
                    if let Err(err) = crate::tenancy::drain_pending_volume_revocations(
                        env,
                        state,
                        &dir.tenant,
                        Some(vol_id),
                    )
                    .await
                    {
                        worker::console_error!(
                            "volume-members-keys failed to drain pending revocations for tenant={}: {err}",
                            dir.tenant
                        );
                        crate::api::errno_reply(&Errno::EIO.into())
                    } else {
                        // Phase 3 R8 (`R7-H8`): Re-authorize and re-read member keys after async
                        // revocation drain instead of returning the stale pre-drain directory.
                        let expected_tenant = dir.tenant;
                        let refreshed = transact(state, move |db| {
                            (
                                resolve_volume_member_keys_post_drain_db(
                                    db,
                                    &expected_tenant,
                                    &token_recheck,
                                    has_cookie,
                                    &cookie_ns_recheck,
                                    expected_uid,
                                    instance_recheck.as_deref(),
                                    asked_tenant_recheck.as_deref(),
                                    &vol_recheck,
                                    pinned_trust_members_recheck.as_deref(),
                                ),
                                false,
                            )
                        })?;
                        match refreshed {
                            Ok(fresh_dir) => Reply::ok(json!(fresh_dir)),
                            Err(VerifyVolumeErr::Forbidden) => {
                                crate::api::errno_reply(&Errno::EACCES.into())
                            }
                            Err(VerifyVolumeErr::SessionChanged) => Reply {
                                status: 409,
                                body: json!({
                                    "error": "cloud_session_changed",
                                    "message": "Signed-in cloud account changed",
                                }),
                                cookie: None,
                                commit: false,
                            },
                        }
                    }
                }
            }
        }
        "/internal/service-auth/verify-cluster" => {
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            let asked_tenant = req.headers().get("X-OS-Tenant")?;
            let has_cookie = key.is_some() || guest.is_some();
            let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());
            crate::api::run(state, move |db| {
                let resolved_cred = resolve_service_cred(db, &token, has_cookie, &cookie_ns);
                let grant = resolved_cred.and_then(|cred| {
                    let mut scope = cred.scope()?;
                    let inst = cred.instance_id()?;
                    if !scope.has_cluster()
                        || cred.job().is_some()
                        || os_core::permissions::is_guest_id(cred.uid)
                        || cred.check_instance(instance.as_deref()).is_err()
                        || scope.cluster_prefixes.len()
                            > os_cluster_state::CLUSTER_MAX_PREFIX_GRANTS
                        || scope
                            .cluster_prefixes
                            .iter()
                            .any(|p| !abi::auth_v2::valid_cluster_prefix_pattern(p))
                        || scope
                            .cluster_node_id
                            .as_deref()
                            .is_some_and(|id| !abi::auth_v2::valid_cluster_record_id(id))
                    {
                        return None;
                    }
                    let sa_p = cred.sa_principal();
                    let tg = crate::tenancy::authorize_tenant(
                        db,
                        cred.uid,
                        cred.is_node(),
                        sa_p.as_deref(),
                        &mut scope,
                        cred.ns.strip_prefix("session."),
                        asked_tenant.as_deref(),
                        false,
                        crate::tenancy::TenantService::Cluster,
                    )?;
                    if tg.force_ro {
                        scope.cluster_write = false;
                        scope.cluster_lease = false;
                        scope.cluster_compact = false;
                        if !scope.has_cluster() {
                            return None;
                        }
                    }
                    Some(json!({
                        "enrolled_cluster": cred.cluster(),
                        "grant": {
                            "tenant": tg.tenant,
                            "owner": cred.token,
                            "admin": tg.admin,
                            "scope": scope,
                        },
                        "ns": cred.ns,
                        "cred_hash": cred.token,
                        "instance_id": inst,
                    }))
                });
                match grant {
                    Some(g) => Reply::ok(g),
                    None => crate::api::errno_reply(&Errno::EACCES.into()),
                }
            })?
        }
        "/internal/service-auth/verify-cluster-batch" => {
            #[derive(Deserialize)]
            struct BatchItem {
                conn_id: String,
                tenant: String,
                ns: String,
                cred_hash: String,
                instance_id: String,
            }
            #[derive(Deserialize)]
            struct BatchAsked {
                items: Vec<BatchItem>,
            }
            let Ok(asked) = req.json::<BatchAsked>().await else {
                return Ok(Some(Reply::error(
                    "Invalid cluster batch verify request",
                    400,
                )));
            };
            if asked.items.len() > os_cluster_state::CLUSTER_WATCH_MAX_SOCKETS * 2 {
                return Ok(Some(Reply::error("Batch too large", 413)));
            }
            transact(state, move |db| {
                let now = auth::now();
                let mut revoked = Vec::new();
                for item in asked.items {
                    let ns_ok = cred_ns_alive(db, &item.ns, now);
                    let ok = ns_ok
                        && db
                            .credential_of(&item.cred_hash, &item.ns)
                            .and_then(|cred| {
                                if cred.ns.starts_with("node.") && !cred.is_node() {
                                    return None;
                                }
                                let mut scope = cred.scope()?;
                                let inst = cred.instance_id()?;
                                if !scope.cluster_watch
                                    || cred.job().is_some()
                                    || os_core::permissions::is_guest_id(cred.uid)
                                    || inst != item.instance_id
                                    || scope.cluster_prefixes.len()
                                        > os_cluster_state::CLUSTER_MAX_PREFIX_GRANTS
                                    || scope
                                        .cluster_prefixes
                                        .iter()
                                        .any(|p| !abi::auth_v2::valid_cluster_prefix_pattern(p))
                                    || scope.cluster_node_id.as_deref().is_some_and(|id| {
                                        !abi::auth_v2::valid_cluster_record_id(id)
                                    })
                                {
                                    return None;
                                }
                                let sa_p = cred.sa_principal();
                                crate::tenancy::authorize_tenant(
                                    db,
                                    cred.uid,
                                    cred.is_node(),
                                    sa_p.as_deref(),
                                    &mut scope,
                                    cred.ns.strip_prefix("session."),
                                    Some(&item.tenant),
                                    false,
                                    crate::tenancy::TenantService::Cluster,
                                )?;
                                scope.cluster_watch.then_some(())
                            })
                            .is_some();
                    if !ok {
                        revoked.push(item.conn_id);
                    }
                }
                (Reply::ok(json!({ "revoked": revoked })), false)
            })?
        }
        "/internal/service-auth/verify-net" => {
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            let asked_tenant = req.headers().get("X-OS-Tenant")?;
            let has_cookie = key.is_some() || guest.is_some();
            let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());
            crate::api::run(state, move |db| {
                let resolved_cred = resolve_service_cred(db, &token, has_cookie, &cookie_ns);
                let grant = resolved_cred.and_then(|cred| {
                    let mut scope = cred.scope()?;
                    let tg = crate::tenancy::authorize_tenant(
                        db,
                        cred.uid,
                        cred.is_node(),
                        cred.sa_principal().as_deref(),
                        &mut scope,
                        cred.ns.strip_prefix("session."),
                        asked_tenant.as_deref(),
                        false,
                        crate::tenancy::TenantService::Network,
                    )?;
                    let net = scope.net.clone()?;
                    let inst = cred.instance_id()?;
                    if net.is_empty()
                        || net.validate().is_err()
                        || cred.is_bootstrap()
                        || cred.job().is_some()
                        || os_core::permissions::is_guest_id(cred.uid)
                        || cred.check_instance(instance.as_deref()).is_err()
                    {
                        return None;
                    }
                    Some(json!({
                        "ns": cred.ns,
                        "cred_hash": cred.token,
                        "instance_id": inst,
                        "uid": cred.uid,
                        "tenant": tg.tenant,
                        "net": net,
                    }))
                });
                match grant {
                    Some(g) => Reply::ok(g),
                    None => crate::api::errno_reply(&Errno::EACCES.into()),
                }
            })?
        }
        "/internal/service-auth/verify-overlay" => {
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            let asked_tenant = req.headers().get("X-OS-Tenant")?;
            let has_cookie = key.is_some() || guest.is_some();
            let cookie_ns = Db::namespace(key.as_deref(), guest.as_deref());
            let sess_key = key.clone();
            crate::api::run(state, move |db| {
                let resolved_cred = resolve_service_cred(db, &token, has_cookie, &cookie_ns);
                let grant = resolved_cred.and_then(|cred| {
                    // Strict `session.*` vs `node.*` cookie separation (Phase 10b #87):
                    // `session.*` credentials MUST present matching `os_session` cookie;
                    // `node.*` credentials MUST reject any browser cookie.
                    if cred.ns.starts_with("session.") {
                        if !sess_key
                            .as_deref()
                            .is_some_and(|sk| cred.ns == format!("session.{sk}"))
                        {
                            return None;
                        }
                    } else if cred.is_node() || cred.is_service_account() {
                        if has_cookie {
                            return None;
                        }
                    } else {
                        return None;
                    }
                    let mut scope = cred.scope()?;
                    let tg = crate::tenancy::authorize_tenant(
                        db,
                        cred.uid,
                        cred.is_node(),
                        cred.sa_principal().as_deref(),
                        &mut scope,
                        cred.ns.strip_prefix("session."),
                        asked_tenant.as_deref(),
                        false,
                        crate::tenancy::TenantService::Network,
                    )?;
                    let overlay = scope.overlay.as_ref()?.clamped().ok()?;
                    let inst = cred.instance_id()?;
                    if overlay.is_empty()
                        || cred.is_bootstrap()
                        || cred.job().is_some()
                        || os_core::permissions::is_guest_id(cred.uid)
                        || cred.check_instance(instance.as_deref()).is_err()
                    {
                        return None;
                    }
                    let tenant = tg.tenant;
                    Some(json!({
                        "tenant": tenant,
                        "ns": cred.ns,
                        "cred_hash": cred.token,
                        "instance_id": inst,
                        "uid": cred.uid,
                        "node_id": cred.node_id(),
                        "enrolled_cluster": cred.cluster(),
                        "overlay": overlay,
                    }))
                });
                match grant {
                    Some(g) => Reply::ok(g),
                    None => crate::api::errno_reply(&Errno::EACCES.into()),
                }
            })?
        }
        "/internal/service-auth/verify-overlay-batch" => {
            #[derive(Deserialize)]
            struct BatchItem {
                endpoint_id: String,
                tenant: String,
                ns: String,
                cred_hash: String,
                instance_id: String,
            }
            #[derive(Deserialize)]
            struct BatchAsked {
                items: Vec<BatchItem>,
            }
            let Ok(asked) = req.json::<BatchAsked>().await else {
                return Ok(Some(Reply::error(
                    "Invalid overlay batch verify request",
                    400,
                )));
            };
            if asked.items.len() > abi::overlay::OVERLAY_MAX_SOCKETS_PER_DO * 2 {
                return Ok(Some(Reply::error("Batch too large", 413)));
            }
            transact(state, move |db| {
                let now = auth::now();
                let mut revoked = Vec::new();
                for item in asked.items {
                    let ns_ok = cred_ns_alive(db, &item.ns, now);
                    let ok = ns_ok
                        && db
                            .credential_of(&item.cred_hash, &item.ns)
                            .and_then(|cred| {
                                if cred.ns.starts_with("node.") && !cred.is_node() {
                                    return None;
                                }
                                let mut scope = cred.scope()?;
                                crate::tenancy::authorize_tenant(
                                    db,
                                    cred.uid,
                                    cred.is_node(),
                                    cred.sa_principal().as_deref(),
                                    &mut scope,
                                    cred.ns.strip_prefix("session."),
                                    Some(&item.tenant),
                                    false,
                                    crate::tenancy::TenantService::Network,
                                )?;
                                let overlay = scope.overlay.as_ref()?.clamped().ok()?;
                                let inst = cred.instance_id()?;
                                if overlay.is_empty()
                                    || cred.is_bootstrap()
                                    || cred.job().is_some()
                                    || os_core::permissions::is_guest_id(cred.uid)
                                    || inst != item.instance_id
                                {
                                    return None;
                                }
                                Some(())
                            })
                            .is_some();
                    if !ok {
                        revoked.push(item.endpoint_id);
                    }
                }
                (Reply::ok(json!({ "revoked": revoked })), false)
            })?
        }
        "/internal/relay-identity" => {
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let instance = req.headers().get("X-OS-Instance")?;
            crate::api::run(state, move |db| {
                match verify_relay(
                    db,
                    &token,
                    instance.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Some(c) if c.ns.starts_with("session.") => {
                        #[derive(Deserialize)]
                        struct Deadline {
                            expires: u64,
                        }
                        let Some(cred_exp) = db
                            .rows::<Deadline>(
                                "SELECT expires FROM credentials WHERE token=? AND ns=?",
                                vec![text(&c.token), text(&c.ns)],
                            )
                            .pop()
                            .map(|d| d.expires)
                        else {
                            return crate::api::errno_reply(&Errno::EACCES.into());
                        };
                        let sess_exp = c
                            .ns
                            .strip_prefix("session.")
                            .and_then(|sk| {
                                db.rows::<Deadline>(
                                    "SELECT expires FROM sessions WHERE key=?",
                                    vec![text(sk)],
                                )
                                .pop()
                                .map(|d| d.expires)
                            })
                            .unwrap_or(0);
                        let expires_at = cred_exp.min(sess_exp);
                        if expires_at <= auth::now() {
                            return crate::api::errno_reply(&Errno::EACCES.into());
                        }
                        let k = format!("relay_principal:{}", c.uid);
                        let principal = db.meta(&k).unwrap_or_else(|| {
                            let principal = auth::random_token();
                            db.set_meta(&k, &principal);
                            principal
                        });
                        Reply::ok(json!({
                            "uid": c.uid,
                            "principal_id": principal,
                            "ns": c.ns,
                            "cred_hash": c.token,
                            "instance_id": c.instance_id(),
                            "expires_at": expires_at,
                            "read_only": c.scope().is_none_or(|s| s.sysroot_ro)
                        }))
                    }
                    _ => crate::api::errno_reply(&Errno::EACCES.into()),
                }
            })?
        }
        "/internal/relay-check" => {
            let Ok(asked) = req.json::<RelayCheckReq>().await else {
                return Ok(Some(Reply::error("Invalid relay check request", 400)));
            };
            if asked.items.len() > 64 {
                return Ok(Some(Reply::error("Relay check batch too large", 413)));
            }
            let now = auth::now();
            transact(state, move |db| relay_check_in_db(db, &asked.items, now))?
        }
        "/internal/service-auth/mint" => {
            #[derive(Deserialize)]
            struct MintAsked {
                ns: String,
                instance_id: String,
                token_hash: String,
                #[serde(default)]
                scope: RemoteScope,
                #[serde(default = "default_true")]
                cloud_access: bool,
                #[serde(default = "default_umask")]
                umask: u16,
                #[serde(default)]
                cgroup: Option<String>,
                #[serde(default)]
                generation: Option<String>,
                #[serde(default)]
                sudo: bool,
            }
            let header_release = req.headers().get("X-OS-Release").ok().flatten();
            let Ok(mut asked) = req.json::<MintAsked>().await else {
                return Ok(Some(Reply::error("Invalid mint request", 400)));
            };
            if !valid_scope_ro_volume_ids(&asked.scope) {
                return Ok(Some(Reply::error("Invalid ro_volume_ids in scope", 400)));
            }
            if let Some(ref ov) = asked.scope.overlay {
                match ov.clamped() {
                    Ok(clamped) => asked.scope.overlay = Some(clamped),
                    Err(e) => return Ok(Some(crate::api::errno_reply(&e))),
                }
            }
            let now = auth::now();
            transact(state, move |db| {
                let cred =
                    match crate::sys::caller(db, key.as_deref(), guest.as_deref(), asked.sudo) {
                        Ok(c) => c,
                        Err(e) => return (crate::api::errno_reply(&e), false),
                    };
                let generation = asked.generation.or(header_release);
                if let Err(e) = crate::system::select(db, generation.as_deref()) {
                    return (crate::api::errno_reply(&e), false);
                }
                // Bind the credential to an authority-mounted filesystem generation only when one
                // is actually active in `db.image`; a verified staged-ASSETS boot pin leaves
                // `db.image == None` and runs against the built-in `/usr`.
                let bound_generation = db.image.as_ref().map(|m| m.id.clone());
                let effective_cloud = asked.cloud_access && asked.scope.cloud_fs;
                if let Err(e) = crate::iam::stamp_epoch(db, &mut asked.scope) {
                    return (crate::api::errno_reply(&e.into()), false);
                }
                let expires = now.saturating_add(abi::PROCESS_TOKEN_TTL);
                let lineage = format!(
                    "inst:{}:{}",
                    asked.instance_id,
                    asked.token_hash.get(..16).unwrap_or(&asked.token_hash)
                );
                let controller = auth::identity_of(db, key.as_deref(), guest.as_deref()).id;
                db.set_controller(&lineage, controller);
                let groups_vec: Vec<u32> = cred.groups.iter().copied().collect();
                let placement = json!({
                    "kind": "browser",
                    "instance_id": asked.instance_id,
                    "cgroup": asked.cgroup.as_deref().unwrap_or("/user"),
                    "scope": asked.scope,
                    "pin_provenance_v2": true,
                });
                db.run(
                    "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) VALUES(?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&asked.token_hash),
                        text(&asked.ns),
                        int(cred.id),
                        int(cred.group),
                        text(&serde_json::to_string(&cred.groups).unwrap_or_default()),
                        int(asked.umask & 0o777),
                        int(now),
                        text(&lineage),
                        int(expires),
                        text(&placement.to_string()),
                        bound_generation.as_deref().into(),
                        int(u8::from(effective_cloud)),
                    ],
                );
                db.set_expiry("credential", &asked.token_hash, expires);
                (
                    Reply::ok(json!({
                        "uid": cred.id,
                        "gid": cred.group,
                        "groups": groups_vec,
                        "umask": asked.umask & 0o777,
                        "cloud_access": effective_cloud,
                        "scope": asked.scope,
                        "expires": expires,
                        "lineage": lineage,
                    })),
                    true,
                )
            })?
        }
        "/internal/service-auth/derive" => {
            let Ok(asked) = req.json::<DeriveAsked>().await else {
                return Ok(Some(Reply::error("Invalid derive request", 400)));
            };
            let now = auth::now();
            if asked.requested_expires.is_some_and(|exp| exp <= now) {
                return Ok(Some(crate::api::errno_reply(&Error::because(
                    Errno::EINVAL,
                    "requested_expires must be in the future",
                ))));
            }
            let (reply, has_pending) = transact(state, move |db| {
                let (reply, commit, enqueued) = derive_service_cred_in_db_with_sync(db, asked, now);
                ((reply, enqueued), commit)
            })?;
            if has_pending {
                let _ = drain_secondary_cred_fanout(env, state, None).await;
            }
            reply
        }
        "/internal/service-auth/renew" => {
            #[derive(Deserialize)]
            struct RenewAsked {
                ns: String,
                hashes: Vec<String>,
            }
            let Ok(asked) = req.json::<RenewAsked>().await else {
                return Ok(Some(Reply::error("Invalid renew request", 400)));
            };
            let now = auth::now();
            let (reply, has_pending) = transact(state, move |db| {
                let (reply, commit) =
                    renew_service_creds_in_db(db, &asked.ns, &asked.hashes, now);
                // `Db::revoke` inside `renew_service_creds_in_db` already enqueues durable
                // secondary DO revocations exclusively for credentials actually deleted (never for
                // surviving nonrenewable service-account credentials).
                let pending = commit && crate::cloudfs_claims::has_pending_fanout(db, None);
                ((reply, pending), commit)
            })?;
            if has_pending {
                let _ = drain_secondary_cred_fanout(env, state, None).await;
            }
            reply
        }
        "/internal/service-auth/mint-bootstrap" => {
            #[derive(Deserialize)]
            struct MintBootstrapAsked {
                token_hash: String,
                node_id: String,
                cluster: String,
                ttl_secs: u64,
                #[serde(default = "RemoteScope::full")]
                scope: RemoteScope,
                #[serde(default)]
                sudo: bool,
            }
            let Ok(asked) = req.json::<MintBootstrapAsked>().await else {
                return Ok(Some(Reply::error("Invalid mint-bootstrap request", 400)));
            };
            let now = auth::now();
            transact(state, move |db| {
                if !auth::signed_in(db, key.as_deref()) {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "authenticated cloud session required",
                        )),
                        false,
                    );
                }
                let cred = match crate::sys::caller(db, key.as_deref(), None, asked.sudo) {
                    Ok(c) => c,
                    Err(e) => return (crate::api::errno_reply(&e), false),
                };
                if os_core::permissions::is_guest_id(cred.id) {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "guest accounts cannot mint node bootstrap tokens",
                        )),
                        false,
                    );
                }
                if !abi::auth_v2::valid_cluster_record_id(&asked.node_id)
                    || !os_cluster_state::valid_cluster_name(&asked.cluster)
                    || !(abi::auth_v2::BOOTSTRAP_TTL_MIN_SECS
                        ..=abi::auth_v2::BOOTSTRAP_TTL_MAX_SECS)
                        .contains(&asked.ttl_secs)
                {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EINVAL,
                            "invalid node_id, cluster, or bootstrap ttl_secs",
                        )),
                        false,
                    );
                }
                let mut effective_scope =
                    RemoteScope::node_ceiling(&asked.node_id).attenuate(&asked.scope);
                if let Err(e) = crate::iam::stamp_epoch(db, &mut effective_scope) {
                    return (crate::api::errno_reply(&e.into()), false);
                }
                if effective_scope.is_empty() || !effective_scope.has_cluster() {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EINVAL,
                            "bootstrap scope must grant at least one cluster capability within node ceiling",
                        )),
                        false,
                    );
                }
                let expires = now.saturating_add(asked.ttl_secs);
                let lineage = format!(
                    "bootstrap:{}:{}",
                    asked.node_id,
                    asked.token_hash.get(..16).unwrap_or(&asked.token_hash)
                );
                let controller = auth::identity(db, key.as_deref()).id;
                db.set_controller(&lineage, controller);
                let placement = json!({
                    "kind": "bootstrap",
                    "cluster": asked.cluster,
                    "node_id": asked.node_id,
                    "scope": effective_scope,
                });
                db.run(
                    "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) VALUES(?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)",
                    vec![
                        text(&asked.token_hash),
                        text(BOOTSTRAP_NS),
                        int(cred.id),
                        int(cred.group),
                        text(&serde_json::to_string(&cred.groups).unwrap_or_default()),
                        int(0o022),
                        int(now),
                        text(&lineage),
                        int(expires),
                        text(&placement.to_string()),
                    ],
                );
                db.set_expiry("credential", &asked.token_hash, expires);
                (
                    Reply::ok(json!({
                        "node_id": asked.node_id,
                        "cluster": asked.cluster,
                        "tenant": format!("u{}", cred.id),
                        "expires": expires,
                        "scope": effective_scope,
                    })),
                    true,
                )
            })?
        }
        "/internal/service-auth/exchange-bootstrap" => {
            #[derive(Deserialize)]
            struct ExchangeAsked {
                bootstrap_hash: String,
                new_token_hash: String,
                enrollment_id: String,
                instance_id: String,
            }
            let Ok(asked) = req.json::<ExchangeAsked>().await else {
                return Ok(Some(Reply::error(
                    "Invalid exchange-bootstrap request",
                    400,
                )));
            };
            let now = auth::now();
            transact(state, move |db| {
                if !abi::auth_v2::valid_id(&asked.enrollment_id)
                    || !abi::auth_v2::valid_id(&asked.instance_id)
                {
                    return (crate::api::errno_reply(&Errno::EINVAL.into()), false);
                }
                // Atomic single-use consumption of bootstrap token.
                let consumed = db
                    .rows::<Credential>(
                        &format!(
                            "DELETE FROM credentials WHERE token = ? AND ns = ? AND expires > ? RETURNING {}",
                            columns()
                        ),
                        vec![text(&asked.bootstrap_hash), text(BOOTSTRAP_NS), int(now)],
                    )
                    .into_iter()
                    .next();
                let Some(row) = consumed else {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "invalid, expired, or already used bootstrap token",
                        )),
                        false,
                    );
                };
                db.clear_expiry("credential", &asked.bootstrap_hash);
                let ctrl_uid = db.controller(&row.owner());
                db.forget_controller(&row.owner());

                // Fail closed if account or controlling user was locked/deleted since minting.
                if os_core::permissions::is_guest_id(row.uid) {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "guest bootstrap token refused",
                        )),
                        true,
                    );
                }
                let Some((_, user)) = db.user_by_id(row.uid) else {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "account no longer exists",
                        )),
                        true,
                    );
                };
                if user.locked {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "account is locked",
                        )),
                        true,
                    );
                }
                if let Some(cuid) = ctrl_uid
                    && cuid != row.uid
                {
                    if row.uid == 0 {
                        return (
                            crate::api::errno_reply(&Error::because(
                                Errno::EACCES,
                                "pre-upgrade root-elevated bootstrap token refused",
                            )),
                            true,
                        );
                    }
                    if !os_core::permissions::is_guest_id(cuid) {
                        let ctrl_ok = db.user_by_id(cuid).is_some_and(|(_, c)| !c.locked);
                        if !ctrl_ok {
                            return (
                                crate::api::errno_reply(&Error::because(
                                    Errno::EACCES,
                                    "issuing account is locked",
                                )),
                                true,
                            );
                        }
                    }
                }

                let Some(PlacementMeta::Bootstrap {
                    node_id,
                    cluster,
                    scope: bt_scope,
                }) = row.placement_meta()
                else {
                    return (crate::api::errno_reply(&Errno::EACCES.into()), true);
                };
                if !crate::iam::check_scope_policy_epoch(db, &bt_scope) {
                    return (crate::api::errno_reply(&Errno::EACCES.into()), true);
                }
                let effective_scope = RemoteScope::node_ceiling(&node_id).attenuate(&bt_scope);
                if effective_scope.is_empty() || !effective_scope.has_cluster() {
                    return (
                        crate::api::errno_reply(&Error::because(
                            Errno::EACCES,
                            "bootstrap scope collapsed to empty",
                        )),
                        true,
                    );
                }

                let node_ns = format!("node.{}", asked.enrollment_id);
                let lineage = format!("node:{}:{}", asked.enrollment_id, node_id);
                let expires = now.saturating_add(abi::PROCESS_TOKEN_TTL);
                if let Some(cuid) = ctrl_uid {
                    db.set_controller(&lineage, cuid);
                }
                let placement = json!({
                    "kind": "node",
                    "instance_id": asked.instance_id,
                    "node_id": node_id,
                    "cluster": cluster,
                    "enrollment_id": asked.enrollment_id,
                    "cgroup": "/services/kubelet",
                    "scope": effective_scope,
                    "pin_provenance_v2": true,
                });
                db.run(
                    "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) VALUES(?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)",
                    vec![
                        text(&asked.new_token_hash),
                        text(&node_ns),
                        int(row.uid),
                        int(row.gid),
                        text(&row.groups),
                        int(0o022),
                        int(now),
                        text(&lineage),
                        int(expires),
                        text(&placement.to_string()),
                    ],
                );
                db.set_expiry("credential", &asked.new_token_hash, expires);
                (
                    Reply::ok(json!({
                        "enrollment_id": asked.enrollment_id,
                        "ns": node_ns,
                        "node_id": node_id,
                        "cluster": cluster,
                        "tenant": format!("u{}", row.uid),
                        "uid": row.uid,
                        "gid": row.gid,
                        "lineage": lineage,
                        "scope": effective_scope,
                        "expires": expires,
                    })),
                    true,
                )
            })?
        }
        "/internal/service-auth/revoke-node" => {
            #[derive(Deserialize)]
            struct RevokeNodeAsked {
                node_id: String,
                #[serde(default)]
                enrollment_id: Option<String>,
            }
            let Ok(asked) = req.json::<RevokeNodeAsked>().await else {
                return Ok(Some(Reply::error("Invalid revoke-node request", 400)));
            };
            let (reply, revoked_targets) = transact(state, move |db| {
                if !auth::signed_in(db, key.as_deref()) {
                    return (
                        (
                            crate::api::errno_reply(&Error::because(
                                Errno::EACCES,
                                "authenticated cloud session required",
                            )),
                            false,
                        ),
                        false,
                    );
                }
                let caller = match crate::sys::caller(db, key.as_deref(), None, false) {
                    Ok(c) => c,
                    Err(e) => return ((crate::api::errno_reply(&e), false), false),
                };
                if os_core::permissions::is_guest_id(caller.id) {
                    return (
                        (
                            crate::api::errno_reply(&Error::because(
                                Errno::EACCES,
                                "guest accounts cannot revoke nodes",
                            )),
                            false,
                        ),
                        false,
                    );
                }
                if !abi::auth_v2::valid_cluster_record_id(&asked.node_id)
                    || asked
                        .enrollment_id
                        .as_deref()
                        .is_some_and(|e| !abi::auth_v2::valid_id(e))
                {
                    return (
                        (crate::api::errno_reply(&Errno::EINVAL.into()), false),
                        false,
                    );
                }

                let rows = if let Some(ref enroll_id) = asked.enrollment_id {
                    db.rows::<Credential>(
                        &format!("SELECT {} FROM credentials WHERE ns = ?", columns()),
                        vec![text(&format!("node.{enroll_id}"))],
                    )
                } else {
                    db.rows::<Credential>(
                        &format!(
                            "SELECT {} FROM credentials WHERE ns LIKE 'node.%' OR ns = ?",
                            columns()
                        ),
                        vec![text(BOOTSTRAP_NS)],
                    )
                };
                let mut revoked = 0usize;
                let mut namespaces: BTreeSet<String> = BTreeSet::new();
                let mut clusters: BTreeSet<String> = BTreeSet::new();
                for row in rows {
                    if !can_revoke_node_cred(db, caller.id, key.as_deref(), &row) {
                        continue;
                    }
                    if row.node_id().as_deref() != Some(asked.node_id.as_str()) {
                        continue;
                    }
                    if row.ns.starts_with("node.") {
                        if !row.is_node() {
                            continue;
                        }
                        if let Some(ref enr) = asked.enrollment_id
                            && row.enrollment_id().as_deref() != Some(enr.as_str())
                        {
                            continue;
                        }
                        namespaces.insert(row.ns.clone());
                        if let Some(cl) = row.cluster() {
                            clusters.insert(cl);
                        }
                        db.revoke(&row.ns, &row.token);
                        revoked += 1;
                    } else if row.ns == BOOTSTRAP_NS && asked.enrollment_id.is_none() {
                        db.revoke(BOOTSTRAP_NS, &row.token);
                        revoked += 1;
                    }
                }
                let has_pending = crate::cloudfs_claims::has_pending_fanout(db, None);
                (
                    (
                        Reply::ok(json!({
                            "revoked": revoked,
                            "namespaces": namespaces.into_iter().collect::<Vec<_>>(),
                            "clusters": clusters.into_iter().collect::<Vec<_>>(),
                        })),
                        has_pending,
                    ),
                    true,
                )
            })?;
            if revoked_targets {
                let _ = drain_secondary_cred_fanout(env, state, None).await;
            }
            reply
        }
        "/internal/identity" => {
            #[derive(Deserialize)]
            struct Asked {
                #[serde(default)]
                sudo: bool,
            }
            let sudo = req
                .json::<Asked>()
                .await
                .map(|asked| asked.sudo)
                .unwrap_or(false);
            transact(state, move |db| {
                let reply = match crate::sys::caller(db, key.as_deref(), guest.as_deref(), sudo) {
                    Ok(cred) => Reply::ok(json!(cred)),
                    Err(error) => crate::api::errno_reply(&error),
                };
                (reply, true)
            })?
        }
        "/internal/revoke" => {
            #[derive(Deserialize)]
            struct Asked {
                ns: String,
                tokens: Vec<String>,
                #[serde(default)]
                renew: Vec<String>,
            }
            let Ok(asked) = req.json::<Asked>().await else {
                return Ok(Some(Reply::error("Invalid revocation", 400)));
            };
            let (reply, revoked_targets) = transact(state, move |db| {
                for hash in &asked.renew {
                    if let Some(cred) = db.credential_of(hash, &asked.ns)
                        && !cred.is_service_account()
                    {
                        let deadline = (auth::now() + abi::PROCESS_TOKEN_TTL)
                            .min(cred.max_expires().unwrap_or(u64::MAX));
                        db.run(
                            "UPDATE credentials SET expires = ? WHERE ns = ? AND token = ?",
                            vec![int(deadline), text(&asked.ns), text(hash)],
                        );
                        db.set_expiry("credential", hash, deadline);
                    }
                }
                for hash in &asked.tokens {
                    db.revoke(&asked.ns, hash);
                }
                let has_pending = crate::cloudfs_claims::has_pending_fanout(db, None);
                ((Reply::ok(Value::Null), has_pending), true)
            })?;
            if revoked_targets {
                let _ = drain_secondary_cred_fanout(env, state, None).await;
            }
            reply
        }
        "/internal/tell" => {
            #[derive(Deserialize)]
            struct Asked {
                ns: String,
                value: Value,
            }
            let Ok(asked) = req.json::<Asked>().await else {
                return Ok(Some(Reply::error("Invalid message", 400)));
            };
            transact(state, move |db| {
                db.tell(crate::db::Told::Namespace(asked.ns), asked.value);
                (Reply::ok(Value::Null), true)
            })?
        }
        _ => return Ok(None),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeriveAsked {
    ns: String,
    instance_id: String,
    parent_hash: String,
    new_hash: String,
    #[serde(default)]
    scope: RemoteScope,
    #[serde(default = "default_true")]
    cloud_access: bool,
    #[serde(default)]
    umask: Option<u16>,
    #[serde(default)]
    cgroup: Option<String>,
    #[serde(default)]
    revoke_parent: bool,
    #[serde(default)]
    requested_expires: Option<u64>,
}

/// Strictly clamp a derived credential's expiry to
/// `min(parent_expires, lineage_max_expires, now + max_ttl, requested_expires)`,
/// rejecting `requested_expires <= now` with `Errno::EINVAL` (HTTP 400).
pub(crate) fn clamp_derived_expires(
    now: u64,
    parent_expires: u64,
    lineage_max_expires: u64,
    max_ttl: u64,
    requested_expires: Option<u64>,
) -> std::result::Result<u64, Error> {
    if let Some(req_exp) = requested_expires
        && req_exp <= now
    {
        return Err(Error::because(
            Errno::EINVAL,
            "requested_expires must be in the future",
        ));
    }
    let mut expires = parent_expires
        .min(lineage_max_expires)
        .min(now.saturating_add(max_ttl));
    if let Some(req_exp) = requested_expires {
        expires = expires.min(req_exp);
    }
    if expires <= now {
        return Err(Error::because(
            Errno::EACCES,
            "parent service credential expired",
        ));
    }
    Ok(expires)
}

/// Request header binding a mutation or authenticated read to an expected account UID (`B3`/`H11`).
pub(crate) use crate::auth::HDR_EXPECTED_UID;

/// Parse optional `X-OS-Expected-Uid` header: canonical base-10 `u32` (`"0"` or no leading zeros),
/// rejecting present empty or malformed values with HTTP `400`.
pub(crate) fn parse_expected_uid_header(
    raw: Option<&str>,
) -> std::result::Result<Option<u32>, (u16, &'static str, &'static str)> {
    let Some(value) = raw else {
        return Ok(None);
    };
    crate::auth::parse_canonical_uid(value).map(Some).ok_or((
        400,
        "invalid_expected_uid",
        "Invalid X-OS-Expected-Uid header",
    ))
}

/// Reject with HTTP `409 cloud_session_changed` when `expected` is `Some(uid)` and `uid != actual`.
pub(crate) fn check_expected_uid_match(
    expected: Option<u32>,
    actual: u32,
) -> std::result::Result<(), (u16, &'static str, &'static str)> {
    if expected.is_some_and(|exp| exp != actual) {
        return Err((
            409,
            "cloud_session_changed",
            "Signed-in cloud account changed",
        ));
    }
    Ok(())
}

async fn post_secondary_cred_sync(
    env: &Env,
    do_name: &str,
    path: &str,
    body: &Value,
) -> std::result::Result<(), String> {
    let ns = env
        .durable_object("AUTHORITY")
        .map_err(|e| format!("binding error: {e}"))?;
    let id = ns
        .id_from_name(do_name)
        .map_err(|e| format!("id_from_name error: {e}"))?;
    let stub = id
        .get_stub()
        .map_err(|e| format!("get_stub error: {e}"))?;
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| format!("header error: {e}"))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body.to_string())));
    let req = Request::new_with_init(&format!("https://authority{path}"), &init)
        .map_err(|e| format!("request build error: {e}"))?;
    let resp = stub
        .fetch_with_request(req)
        .await
        .map_err(|e| format!("fetch error: {e}"))?;
    let status = resp.status_code();
    if !(200..300).contains(&status) {
        return Err(format!("http {status}"));
    }
    Ok(())
}

/// Drain durable secondary DO credential fan-out rows from `cloudfs_cred_fanout_pending` in strict
/// per-DO FIFO order (H12). Dequeues a row strictly on HTTP `2xx`; on any transport/setup/non-2xx
/// failure increments `attempts`, stores `last_error`, arms the DO alarm retry, and stops draining
/// that `do_name` so subsequent ops never reorder past a failed predecessor.
///
/// Returns `Ok(true)` if all inspected rows succeeded, `Ok(false)` if any row failed or remained.
pub(crate) async fn drain_secondary_cred_fanout(
    env: &Env,
    state: &State,
    sysroot_id: Option<&str>,
) -> worker::Result<bool> {
    const MAX_BATCH: usize = 64;
    const FANOUT_LEASE_SECS: u64 = 30;
    let lease_owner = auth::random_token();
    let claim_now = auth::now();
    let sr_owned = sysroot_id.map(str::to_owned);
    let owner_claim = lease_owner.clone();
    let (rows, has_any_pending) = transact(state, move |db| {
        let claimed = crate::cloudfs_claims::claim_pending_fanout(
            db,
            sr_owned.as_deref(),
            MAX_BATCH,
            &owner_claim,
            claim_now,
            FANOUT_LEASE_SECS,
        );
        let commit = !claimed.is_empty();
        let pending = commit || crate::cloudfs_claims::has_pending_fanout(db, sr_owned.as_deref());
        ((claimed, pending), commit)
    })?;
    if rows.is_empty() {
        if has_any_pending {
            let _ = state.storage().set_alarm(5_000).await;
            return Ok(false);
        }
        return Ok(true);
    }
    let mut failed_dos: BTreeSet<String> = BTreeSet::new();
    let mut all_ok = true;
    for row in rows {
        if failed_dos.contains(&row.do_name) {
            all_ok = false;
            continue;
        }
        let (path, body) = if row.op == "inherit" {
            (
                "/internal/fs/inherit-opens",
                json!({
                    "sysroot_id": row.sysroot_id,
                    "ns": row.ns,
                    "old_hash": row.old_hash,
                    "new_hash": row.new_hash,
                    "revoke_old": row.revoke_old != 0,
                    "claim_generation": row.claim_generation,
                    "event_seq": row.event_seq,
                }),
            )
        } else {
            (
                "/internal/fs/revoke-token",
                json!({
                    "sysroot_id": row.sysroot_id,
                    "hashes": [row.old_hash],
                    "ns": row.ns,
                    "claim_generation": row.claim_generation,
                    "event_seq": row.event_seq,
                }),
            )
        };
        match post_secondary_cred_sync(env, &row.do_name, path, &body).await {
            Ok(()) => {
                let id = row.id;
                transact(state, move |db| {
                    crate::cloudfs_claims::complete_pending_fanout(db, id);
                    ((), true)
                })?;
            }
            Err(err) => {
                worker::console_error!(
                    "secondary cloudfs sync {path} -> {} (id={}, seq={}) failed: {err}",
                    row.do_name,
                    row.id,
                    row.event_seq
                );
                let id = row.id;
                let now = auth::now();
                let owner_fail = lease_owner.clone();
                let do_fail = row.do_name.clone();
                transact(state, move |db| {
                    crate::cloudfs_claims::record_fanout_failure(db, id, &err, now);
                    crate::cloudfs_claims::release_fanout_lease(db, &owner_fail, Some(&do_fail));
                    ((), true)
                })?;
                failed_dos.insert(row.do_name);
                all_ok = false;
            }
        }
    }
    let sr_check = sysroot_id.map(str::to_owned);
    let owner_release = lease_owner;
    let more_remaining = transact(state, move |db| {
        crate::cloudfs_claims::release_fanout_lease(db, &owner_release, None);
        (
            crate::cloudfs_claims::has_pending_fanout(db, sr_check.as_deref()),
            true,
        )
    })?;
    if !all_ok || more_remaining {
        let _ = state.storage().set_alarm(5_000).await;
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
fn derive_service_cred_in_db(db: &mut Db, asked: DeriveAsked, now: u64) -> (Reply, bool) {
    let (reply, commit, _) = derive_service_cred_in_db_with_sync(db, asked, now);
    (reply, commit)
}

fn derive_service_cred_in_db_with_sync(
    db: &mut Db,
    asked: DeriveAsked,
    now: u64,
) -> (Reply, bool, bool) {
    let (reply, commit) = derive_service_cred_core(db, &asked, now);
    if !commit {
        return (reply, false, false);
    }
    let new_cloud = reply.body["cloud_access"].as_bool().unwrap_or(false);
    let new_scope: RemoteScope =
        serde_json::from_value(reply.body["scope"].clone()).unwrap_or_default();
    let parent_targets =
        crate::cloudfs_claims::list_cred_claims_for_ns(db, &asked.parent_hash, &asked.ns);
    let mut enqueued = false;
    for target in parent_targets {
        if new_cloud && crate::cloudfs_claims::scope_allows_sysroot_id(&new_scope, &target.sysroot_id)
        {
            crate::cloudfs_claims::record_cred_claim_scoped(
                db,
                &asked.new_hash,
                &target.sysroot_id,
                &target.do_name,
                target.claim_generation,
                &asked.ns,
            );
            crate::cloudfs_claims::enqueue_fanout_inherit(
                db,
                &target.sysroot_id,
                &target.do_name,
                target.claim_generation,
                &asked.ns,
                &asked.parent_hash,
                &asked.new_hash,
                asked.revoke_parent,
                now,
            );
            enqueued = true;
        } else if asked.revoke_parent {
            crate::cloudfs_claims::enqueue_fanout_revoke(
                db,
                &target.sysroot_id,
                &target.do_name,
                target.claim_generation,
                &asked.ns,
                &asked.parent_hash,
                now,
            );
            enqueued = true;
        }
    }
    if asked.revoke_parent {
        // Tracking rows for `asked.ns` have already been enqueued above (`inherit` with
        // `revoke_old = true`, or `revoke` for attenuated-out sysroots), so clear them before
        // `db.revoke` to avoid duplicate outbox rows.
        crate::cloudfs_claims::delete_cred_claims_for_ns(db, &asked.parent_hash, &asked.ns);
        db.revoke(&asked.ns, &asked.parent_hash);
    }
    (reply, true, enqueued)
}

/// Maximum volume IDs permitted in `RemoteScope.ro_volume_ids`.
const MAX_SCOPE_RO_VOLUME_IDS: usize = 64;

/// Phase 3 R5/R6 (R4-H11 + R5-H5 + R5-M26): Validate `RemoteScope.ro_volume_ids` as a monotonic
/// write-denial list bounded to `MAX_SCOPE_RO_VOLUME_IDS` (64) valid IDs. Inherited write denials
/// MAY name volumes outside a narrowed positive `volume_ids` allowlist (or standalone when
/// `volumes == false && volume_ids.is_empty()`), while non-empty `volume_ids` with `volumes == false`
/// remains invalid.
pub(crate) fn valid_scope_ro_volume_ids(scope: &RemoteScope) -> bool {
    scope.ro_volume_ids.len() <= MAX_SCOPE_RO_VOLUME_IDS
        && scope.ro_volume_ids.iter().all(|r| abi::auth_v2::valid_id(r))
        && (scope.ro_volume_ids.is_empty() || scope.volumes || scope.volume_ids.is_empty())
}

/// Reject silent collapse to `RemoteScope::default()` when `attenuate()` encounters conflicting
/// or syntactically invalid tenant pins (`org_id`, `namespace_id`, `sysroot_id`, `policy_epoch`),
/// which would otherwise erase parent `org_id` and `ro_volume_ids` on control-plane routes.
pub(crate) fn attenuated_preserves_pins(
    parent: &RemoteScope,
    requested: &RemoteScope,
    effective: &RemoteScope,
) -> bool {
    let pin_ok = |p: &Option<String>, r: &Option<String>, e: &Option<String>| {
        p.as_ref().is_none_or(|pv| e.as_ref() == Some(pv))
            && r.as_ref().is_none_or(|rv| e.as_ref() == Some(rv))
    };
    let epoch_ok = parent
        .policy_epoch
        .is_none_or(|pe| effective.policy_epoch == Some(pe))
        && requested
            .policy_epoch
            .is_none_or(|re| effective.policy_epoch == Some(re));
    pin_ok(&parent.org_id, &requested.org_id, &effective.org_id)
        && pin_ok(
            &parent.namespace_id,
            &requested.namespace_id,
            &effective.namespace_id,
        )
        && pin_ok(
            &parent.sysroot_id,
            &requested.sysroot_id,
            &effective.sysroot_id,
        )
        && epoch_ok
        && parent.preserves_volume_pin_for_control(requested, effective)
}

/// Phase 3 R7 (`R6-H4`): Disallow a wildcard (`volume_ids: []`) or writable parent credential
/// pinned to `sysroot_id: Some(digest_oci_claim)` from attenuating into a child with explicit
/// companion `volume_ids: [vol_x]` that the parent itself could not read. Any companion RO volume
/// must already be explicitly listed AND read-only in the parent's `volume_ids` at issuance.
pub(crate) fn derived_companion_volumes_allowed(
    db: &Db,
    parent: &RemoteScope,
    effective: &RemoteScope,
) -> bool {
    let Some(sr_id) = parent.sysroot_id.as_deref() else {
        return true;
    };
    if effective.volume_ids.is_empty() {
        return true;
    }
    let sr = crate::tenancy::get_sysroot_by_id(db, sr_id);
    let is_digest_or_volumeless = sr
        .as_ref()
        .is_none_or(|s| s.volume_id.is_none() || crate::tenancy::is_digest_oci_claim(s));
    if is_digest_or_volumeless {
        return parent.volumes
            && effective.volume_ids.iter().all(|v| {
                parent.volume_ids.iter().any(|pv| pv == v) && parent.is_volume_read_only(v)
            });
    }
    true
}

fn derive_service_cred_core(db: &mut Db, asked: &DeriveAsked, now: u64) -> (Reply, bool) {
    if !valid_scope_ro_volume_ids(&asked.scope) {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EINVAL,
                "invalid ro_volume_ids in scope",
            )),
            false,
        );
    }
    if asked.requested_expires.is_some_and(|exp| exp <= now) {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EINVAL,
                "requested_expires must be in the future",
            )),
            false,
        );
    }
    let Some(parent) = db.credential_of(&asked.parent_hash, &asked.ns) else {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "parent service credential expired or revoked",
            )),
            false,
        );
    };
    if parent.instance_id().as_deref() != Some(asked.instance_id.as_str()) {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "parent credential belongs to another instance",
            )),
            false,
        );
    }
    #[derive(Deserialize)]
    struct Deadline {
        expires: u64,
    }
    let Some(parent_expires) = db
        .rows::<Deadline>(
            "SELECT expires FROM credentials WHERE token = ? AND ns = ?",
            vec![text(&parent.token), text(&parent.ns)],
        )
        .pop()
        .map(|d| d.expires)
    else {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "parent service credential expired or revoked",
            )),
            false,
        );
    };
    let origin_started = if parent.started > 0 {
        parent.started
    } else {
        now
    };
    let lifetime_cap = if parent.is_node() {
        MAX_NODE_CREDENTIAL_LIFETIME
    } else {
        MAX_CREDENTIAL_LIFETIME
    };
    let lineage_cap = origin_started.saturating_add(lifetime_cap);
    let max_exp = parent
        .hard_expires()
        .map_or(lineage_cap, |hard| lineage_cap.min(hard));
    if now >= max_exp {
        db.revoke(&asked.ns, &asked.parent_hash);
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "service credential exceeded maximum lifetime",
            )),
            true,
        );
    }
    if !parent.has_pin_provenance_v2() {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "legacy credential lacks pin provenance; re-authenticate to derive",
            )),
            false,
        );
    }
    let Some(parent_scope) = parent.scope() else {
        return (crate::api::errno_reply(&Errno::EACCES.into()), false);
    };
    if !crate::iam::check_scope_policy_epoch(db, &parent_scope) {
        db.revoke(&asked.ns, &asked.parent_hash);
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "parent service credential policy epoch is stale",
            )),
            true,
        );
    }
    let mut new_scope = parent_scope.attenuate(&asked.scope);
    if !attenuated_preserves_pins(&parent_scope, &asked.scope, &new_scope) {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "derived scope conflicts with parent tenant or volume pin",
            )),
            false,
        );
    }
    if !derived_companion_volumes_allowed(db, &parent_scope, &new_scope) {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "companion RO volume must already be explicitly listed read-only in parent scope",
            )),
            false,
        );
    }
    if !valid_scope_ro_volume_ids(&new_scope) {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EINVAL,
                "effective ro_volume_ids exceeds maximum allowed entries",
            )),
            false,
        );
    }
    if let Err(e) = crate::iam::stamp_epoch(db, &mut new_scope) {
        return (crate::api::errno_reply(&e.into()), false);
    }
    let new_cloud = (parent.cloud_access != 0) && asked.cloud_access && new_scope.cloud_fs;
    if !parent_scope.volume_ids.is_empty() && new_scope.volume_ids.is_empty() && new_cloud {
        return (
            crate::api::errno_reply(&Error::because(
                Errno::EACCES,
                "cannot strip parent volume_ids pin while retaining cloud access",
            )),
            false,
        );
    }
    let volume_pin_restricted = parent.volume_pin_restricted()
        || (!parent_scope.volume_ids.is_empty() && new_scope.volume_ids.is_empty());
    let umask = asked.umask.unwrap_or(parent.umask) & 0o777;
    let expires = match clamp_derived_expires(
        now,
        parent_expires,
        max_exp,
        abi::PROCESS_TOKEN_TTL,
        asked.requested_expires,
    ) {
        Ok(exp) => exp,
        Err(e) => return (crate::api::errno_reply(&e), false),
    };
    let hard_expires = if asked.requested_expires.is_some() || parent.hard_expires().is_some() {
        Some(expires)
    } else {
        None
    };
    let lineage = parent.owner();
    let mut placement = if parent.is_node() {
        json!({
            "kind": "node",
            "instance_id": asked.instance_id,
            "node_id": parent.node_id(),
            "cluster": parent.cluster(),
            "enrollment_id": parent.enrollment_id(),
            "cgroup": asked.cgroup.as_deref().unwrap_or("/services/kubelet"),
            "scope": new_scope,
            "pin_provenance_v2": true,
        })
    } else {
        json!({
            "kind": "browser",
            "instance_id": asked.instance_id,
            "cgroup": asked.cgroup.as_deref().unwrap_or("/user"),
            "scope": new_scope,
            "pin_provenance_v2": true,
        })
    };
    if let Some(hard) = hard_expires
        && let Some(obj) = placement.as_object_mut()
    {
        obj.insert("hard_expires".into(), json!(hard));
    }
    if volume_pin_restricted
        && let Some(obj) = placement.as_object_mut()
    {
        obj.insert("volume_pin_restricted".into(), json!(true));
    }
    db.run(
        "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) VALUES(?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            text(&asked.new_hash),
            text(&asked.ns),
            int(parent.uid),
            int(parent.gid),
            text(&parent.groups),
            int(umask),
            int(origin_started),
            text(&lineage),
            int(expires),
            text(&placement.to_string()),
            parent.generation.as_deref().into(),
            int(u8::from(new_cloud)),
        ],
    );
    db.set_expiry("credential", &asked.new_hash, expires);
    if new_cloud {
        db.inherit_cloud_opens(&asked.ns, &asked.parent_hash, &asked.new_hash);
    }
    let groups_vec: Vec<u32> = parent.identity().groups.into_iter().collect();
    (
        Reply::ok(json!({
            "uid": parent.uid,
            "gid": parent.gid,
            "groups": groups_vec,
            "umask": umask,
            "cloud_access": new_cloud,
            "scope": new_scope,
            "expires": expires,
            "lineage": lineage,
        })),
        true,
    )
}

#[derive(Deserialize)]
struct RelayCheckItem {
    ns: String,
    cred_hash: String,
    instance_id: String,
}

#[derive(Deserialize)]
struct RelayCheckReq {
    items: Vec<RelayCheckItem>,
}

fn relay_check_in_db(db: &Db, items: &[RelayCheckItem], now: u64) -> (Reply, bool) {
    let mut revoked = Vec::new();
    for item in items {
        let ok = item.ns.starts_with("session.")
            && cred_ns_alive(db, &item.ns, now)
            && db
                .credential_of(&item.cred_hash, &item.ns)
                .is_some_and(|c| relay_allowed(db, &c, Some(item.instance_id.as_str())));
        if !ok {
            revoked.push(item.cred_hash.clone());
        }
    }
    (Reply::ok(json!({ "revoked": revoked })), false)
}

fn renew_service_creds_in_db(db: &mut Db, ns: &str, hashes: &[String], now: u64) -> (Reply, bool) {
    let mut revoked = Vec::new();
    let mut deadlines = serde_json::Map::new();
    for hash in hashes {
        if let Some(cred) = db.credential_of(hash, ns) {
            if let Some(sc) = cred.scope()
                && !crate::iam::check_scope_policy_epoch(db, &sc)
            {
                db.revoke(ns, hash);
                revoked.push(hash.clone());
                continue;
            }
            if cred.is_service_account() {
                revoked.push(hash.clone());
                continue;
            }
            if !cred.has_pin_provenance_v2() {
                db.revoke(ns, hash);
                revoked.push(hash.clone());
                continue;
            }
            let max_exp = cred.max_expires().unwrap_or(u64::MAX);
            if now >= max_exp {
                db.revoke(ns, hash);
                revoked.push(hash.clone());
                continue;
            }
            let deadline = now.saturating_add(abi::PROCESS_TOKEN_TTL).min(max_exp);
            db.run(
                "UPDATE credentials SET expires = ? WHERE ns = ? AND token = ?",
                vec![int(deadline), text(ns), text(hash)],
            );
            db.set_expiry("credential", hash, deadline);
            crate::fds::renew(self_db_ref(db), &cred.session(), now);
            deadlines.insert(hash.clone(), json!(deadline));
        } else {
            revoked.push(hash.clone());
        }
    }
    (
        Reply::ok(json!({ "revoked": revoked, "deadlines": deadlines })),
        true,
    )
}

fn self_db_ref(db: &mut Db) -> &mut Db {
    db
}

fn default_true() -> bool {
    true
}

fn default_umask() -> u16 {
    0o022
}

#[cfg(test)]
pub(crate) fn verify_registry_basic_db(
    db: &Db,
    username: &str,
    secret: &str,
    asked_tenant: Option<&str>,
) -> Reply {
    verify_registry_basic_db_with_pin(db, username, secret, asked_tenant, None)
}

pub(crate) fn verify_registry_basic_db_with_pin(
    db: &Db,
    username: &str,
    secret: &str,
    asked_tenant: Option<&str>,
    pinned_trust_sha384: Option<&str>,
) -> Reply {
    let now = auth::now();
    if secret.starts_with("os_pat_") {
        let pat_hash = auth::token_hash(secret);
        let Some(pat) = db.pat_by_hash(&pat_hash) else {
            return Reply::error("unauthorized", 401);
        };
        if pat.revoked || pat.expires_at.is_some_and(|e| e <= now) {
            return Reply::error("unauthorized", 401);
        }
        let Some((uname, u)) = db.user_by_id(pat.uid) else {
            return Reply::error("unauthorized", 401);
        };
        if u.locked
            || (u.id == 0 && crate::tenancy::break_glass_disabled(db))
            || os_core::permissions::is_guest_id(u.id)
        {
            return Reply::error("unauthorized", 401);
        }
        if username != uname && username != "_token" {
            return Reply::error("unauthorized", 401);
        }
        let Ok(mut scope) = serde_json::from_str::<RemoteScope>(&pat.scope_json) else {
            return Reply::error("unauthorized", 401);
        };
        if !scope.registry_pull && !scope.registry_push {
            return Reply::error("denied", 403);
        }
        let Some(tg) = crate::tenancy::authorize_tenant(
            db,
            u.id,
            false,
            None,
            &mut scope,
            None,
            asked_tenant,
            false,
            crate::tenancy::TenantService::Registry,
        ) else {
            return Reply::error("denied", 403);
        };
        if scope.registry_pull
            && !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                db,
                &tg.tenant,
                &scope,
                None,
                None,
                &[],
                u.id,
                false,
                None,
                None,
                pinned_trust_sha384,
                now,
            )
        {
            scope.registry_pull = false;
        }
        if tg.force_ro {
            scope.registry_push = false;
        }
        if !scope.registry_pull && !scope.registry_push {
            return Reply::error("denied", 403);
        }
        return Reply::ok(json!({
            "tenant": tg.tenant,
            "ns": "pat",
            "uid": u.id,
            "cred_hash": pat.token_hash,
            "scope": scope,
            "admin": tg.admin,
        }));
    }

    if secret.starts_with("ossa_") {
        let Some(cred) = resolve_service_cred(db, secret, false, "") else {
            return Reply::error("unauthorized", 401);
        };
        if !cred.is_service_account()
            || cred.job().is_some()
            || cred.instance_id().is_none()
            || os_core::permissions::is_guest_id(cred.uid)
        {
            return Reply::error("unauthorized", 401);
        }
        let sa_id = cred.sa_id().unwrap_or_default();
        let sa_principal = cred.sa_principal();
        let sa_rec = crate::identity::get_service_account_by_id(db, &sa_id);
        let user_ok = matches!(username, "" | "_token" | "sa" | "serviceaccount")
            || username == sa_id
            || sa_principal.as_deref() == Some(username)
            || sa_rec
                .as_ref()
                .is_some_and(|sa| sa.email == username || sa.slug == username);
        if !user_ok {
            return Reply::error("unauthorized", 401);
        }
        let Some(mut scope) = cred.scope() else {
            return Reply::error("unauthorized", 401);
        };
        if !scope.registry_pull && !scope.registry_push {
            return Reply::error("denied", 403);
        }
        let Some(tg) = crate::tenancy::authorize_tenant(
            db,
            cred.uid,
            false,
            sa_principal.as_deref(),
            &mut scope,
            None,
            asked_tenant,
            false,
            crate::tenancy::TenantService::Registry,
        ) else {
            return Reply::error("denied", 403);
        };
        if scope.registry_pull
            && !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                db,
                &tg.tenant,
                &scope,
                None,
                None,
                &[],
                cred.uid,
                false,
                sa_principal.as_deref(),
                None,
                pinned_trust_sha384,
                now,
            )
        {
            scope.registry_pull = false;
        }
        if tg.force_ro {
            scope.registry_push = false;
        }
        if !scope.registry_pull && !scope.registry_push {
            return Reply::error("denied", 403);
        }
        return Reply::ok(json!({
            "tenant": tg.tenant,
            "ns": cred.ns,
            "uid": cred.uid,
            "cred_hash": cred.token,
            "scope": scope,
            "admin": tg.admin,
        }));
    }

    Reply::error(
        "Registry Basic authentication requires a Personal Access Token (os_pat_*) or Service Account token (ossa_*)",
        401,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_registry_bearer_db(
    db: &Db,
    uid: u32,
    tenant: &str,
    ns: Option<&str>,
    cred_hash: Option<&str>,
    repo: Option<&str>,
    push: bool,
    from_repo: Option<&str>,
) -> Reply {
    verify_registry_bearer_db_with_pin(db, uid, tenant, ns, cred_hash, repo, push, from_repo, None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_registry_bearer_db_with_pin(
    db: &Db,
    uid: u32,
    tenant: &str,
    ns: Option<&str>,
    cred_hash: Option<&str>,
    repo: Option<&str>,
    push: bool,
    from_repo: Option<&str>,
    pinned_trust_sha384: Option<&str>,
) -> Reply {
    let now = auth::now();
    match (ns, cred_hash) {
        (Some("pat"), Some(pat_hash)) => {
            let Some(pat) = db.pat_by_hash(pat_hash) else {
                return Reply::error("unauthorized", 401);
            };
            if pat.revoked || pat.expires_at.is_some_and(|e| e <= now) || pat.uid != uid {
                return Reply::error("unauthorized", 401);
            }
            let Some((_, u)) = db.user_by_id(uid) else {
                return Reply::error("unauthorized", 401);
            };
            if u.locked
                || (u.id == 0 && crate::tenancy::break_glass_disabled(db))
                || os_core::permissions::is_guest_id(u.id)
            {
                return Reply::error("unauthorized", 401);
            }
            let Ok(mut scope) = serde_json::from_str::<RemoteScope>(&pat.scope_json) else {
                return Reply::error("unauthorized", 401);
            };
            let Some(tg) = crate::tenancy::authorize_tenant(
                db,
                u.id,
                false,
                None,
                &mut scope,
                None,
                Some(tenant),
                false,
                crate::tenancy::TenantService::Registry,
            ) else {
                return Reply::error("denied", 403);
            };
            if tg.force_ro {
                scope.registry_push = false;
            }
            let allowed = match repo {
                Some(r) => scope.allows_registry(r, push),
                None if push => scope.registry_push,
                None => scope.registry_pull || scope.registry_push,
            };
            if !allowed {
                return Reply::error("denied", 403);
            }
            // Phase 3 R3 H2: Enforce live catalog revocation, active delegation, consumer pin,
            // and source visibility on registry pulls (including cross-repo mounts) covering
            // digest-only OCI sysroot claims.
            if !push
                && !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                    db,
                    &tg.tenant,
                    &scope,
                    repo,
                    None,
                    &[],
                    u.id,
                    false,
                    None,
                    None,
                    pinned_trust_sha384,
                    now,
                )
            {
                return Reply::error("denied", 403);
            }
            if let Some(src_repo) = from_repo
                && (!scope.allows_registry(src_repo, false)
                    || !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                        db,
                        &tg.tenant,
                        &scope,
                        Some(src_repo),
                        None,
                        &[],
                        u.id,
                        false,
                        None,
                        None,
                        pinned_trust_sha384,
                        now,
                    ))
            {
                return Reply::error("denied", 403);
            }
            Reply::ok(json!(crate::storage_do::Grant {
                tenant_admin: false,
                can_read: tg.volume_read,
                can_write: tg.volume_write,
                volume_generation: tg.volume_generation,
                fork_destination: None,
                fork_generation: None,
                tenant: tg.tenant,
                ns: "pat".into(),
                owner: format!("pat:{}", pat.id),
                scope,
                admin: tg.admin,
                kem_kid_hex: None,
                dsa_kid_hex: None,
                ml_dsa_87_pk_b64: None,
                caller_keys: Vec::new(),
                allow_public_unencrypted: false,
                expected_public_root_sha384: None,
                public_staging_revision: None,
            }))
        }
        (Some(ns), Some(cred_hash)) => {
            if !cred_ns_alive(db, ns, now) {
                return Reply::error("unauthorized", 401);
            }
            let Some(cred) = db.credential_of(cred_hash, ns) else {
                return Reply::error("unauthorized", 401);
            };
            if (cred.ns.starts_with("node.") && !cred.is_node())
                || cred.uid != uid
                || cred.job().is_some()
                || cred.instance_id().is_none()
                || os_core::permissions::is_guest_id(cred.uid)
            {
                return Reply::error("unauthorized", 401);
            }
            let Some(mut scope) = cred.scope() else {
                return Reply::error("unauthorized", 401);
            };
            let sa_p = cred.sa_principal();
            let Some(tg) = crate::tenancy::authorize_tenant(
                db,
                cred.uid,
                cred.is_node(),
                sa_p.as_deref(),
                &mut scope,
                cred.ns.strip_prefix("session."),
                Some(tenant),
                false,
                crate::tenancy::TenantService::Registry,
            ) else {
                return Reply::error("denied", 403);
            };
            if tg.force_ro {
                scope.registry_push = false;
            }
            let allowed = match repo {
                Some(r) => scope.allows_registry(r, push),
                None if push => scope.registry_push,
                None => scope.registry_pull || scope.registry_push,
            };
            if !allowed {
                return Reply::error("denied", 403);
            }
            if !push
                && !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                    db,
                    &tg.tenant,
                    &scope,
                    repo,
                    None,
                    &[],
                    cred.uid,
                    cred.is_node(),
                    sa_p.as_deref(),
                    cred.ns.strip_prefix("session."),
                    pinned_trust_sha384,
                    now,
                )
            {
                return Reply::error("denied", 403);
            }
            if let Some(src_repo) = from_repo
                && (!scope.allows_registry(src_repo, false)
                    || !crate::tenancy::catalog::verify_registry_pull_digest_claims_for_tenant(
                        db,
                        &tg.tenant,
                        &scope,
                        Some(src_repo),
                        None,
                        &[],
                        cred.uid,
                        cred.is_node(),
                        sa_p.as_deref(),
                        cred.ns.strip_prefix("session."),
                        pinned_trust_sha384,
                        now,
                    ))
            {
                return Reply::error("denied", 403);
            }
            Reply::ok(json!(crate::storage_do::Grant {
                tenant_admin: false,
                can_read: tg.volume_read,
                can_write: tg.volume_write,
                volume_generation: tg.volume_generation,
                fork_destination: None,
                fork_generation: None,
                tenant: tg.tenant,
                ns: cred.ns,
                owner: cred.token,
                scope,
                admin: tg.admin,
                kem_kid_hex: None,
                dsa_kid_hex: None,
                ml_dsa_87_pk_b64: None,
                caller_keys: Vec::new(),
                allow_public_unencrypted: false,
                expected_public_root_sha384: None,
                public_staging_revision: None,
            }))
        }
        _ => Reply::error("unauthorized", 401),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum VerifyVolumeErr {
    Forbidden,
    SessionChanged,
}

#[allow(clippy::too_many_arguments)]
fn resolve_verified_volume_grant_db(
    db: &Db,
    token: &str,
    has_cookie: bool,
    cookie_ns: &str,
    expected_uid: Option<u32>,
    instance: Option<&str>,
    asked_tenant: Option<&str>,
    asked_volume: Option<&str>,
    include_iam_kids: bool,
    pinned_trust_sha384: Option<&str>,
) -> std::result::Result<(crate::storage_do::VerifiedVolumeGrant, bool), VerifyVolumeErr> {
    let Some(cred) = resolve_service_cred(db, token, has_cookie, cookie_ns) else {
        return Err(VerifyVolumeErr::Forbidden);
    };
    if expected_uid.is_some_and(|exp| cred.uid != exp) {
        return Err(VerifyVolumeErr::SessionChanged);
    }
    let resolved = (|| {
        let mut scope = cred.scope()?;
        if !scope.volumes
            || cred.job().is_some()
            || cred.instance_id().is_none()
            || os_core::permissions::is_guest_id(cred.uid)
            || cred.check_instance(instance).is_err()
        {
            return None;
        }
        let unrestricted_volume_scope = !scope.volumes_ro
            && scope.volume_ids.is_empty()
            && scope.ro_volume_ids.is_empty();
        let sa_p = cred.sa_principal();
        let tg = crate::tenancy::authorize_tenant_with_trust_pin(
            db,
            cred.uid,
            cred.is_node(),
            sa_p.as_deref(),
            &mut scope,
            cred.ns.strip_prefix("session."),
            asked_tenant,
            false,
            crate::tenancy::TenantService::Volume {
                volume_id: asked_volume,
            },
            pinned_trust_sha384,
            true,
            cred.has_pin_provenance_v2(),
        )?;
        if tg.force_ro {
            scope.volumes_ro = true;
        }
        let tenant_admin = unrestricted_volume_scope
            && !scope.sysroot_ro
            && scope.namespace_id.is_none()
            && scope.sysroot_id.is_none()
            && tg.admin
            && tg.tenant.strip_prefix("org-").is_none_or(|slug| {
                let org = format!("org:{slug}");
                crate::iam::check_tenant_permission(
                    db,
                    &org,
                    slug,
                    &org,
                    Some("org"),
                    None,
                    cred.uid,
                    sa_p.as_deref(),
                    "volume.admin",
                )
                .allowed
            });
        let (kem_kid_hex, dsa_kid_hex, ml_dsa_87_pk_b64, caller_keys) =
            crate::tenancy::resolve_caller_pqc_keys(db, &cred);
        let iam_allowed_kids = if include_iam_kids && tg.volume_write {
            asked_volume.map(|vol| {
                crate::tenancy::list_volume_member_keys(db, &tg.tenant, vol)
                    .map(|dir| {
                        dir.members
                            .into_iter()
                            .map(|m| m.kem_kid_hex)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            })
        } else {
            None
        };
        let now = auth::now();
        // Phase 3 R2 H4: Re-verify source catalog DDI non-revocation, active cold-root delegation
        // (against `OS_IMAGE_TRUST_SHA384` + rotated trust), active independent consumer pin, and
        // cross-workspace visibility at volume-grant time for all `SysrootBacking::Oci` claims.
        if !crate::tenancy::catalog::verify_volume_grant_catalog_claim_if_oci(
            db,
            &tg.tenant,
            tg.sysroot_id.as_deref(),
            cred.uid,
            cred.is_node(),
            sa_p.as_deref(),
            cred.ns.strip_prefix("session."),
            scope.org_id.as_deref(),
            pinned_trust_sha384,
            now,
        ) {
            return None;
        }
        // Phase 3 R7 (`R6-H4`): Also verify `scope.sysroot_id` against live trust pin when it
        // differs from `tg.sysroot_id` (companion RO ESP volume grant).
        if scope.sysroot_id.as_deref().is_some()
            && scope.sysroot_id.as_deref() != tg.sysroot_id.as_deref()
            && !crate::tenancy::catalog::verify_volume_grant_catalog_claim_if_oci(
                db,
                &tg.tenant,
                scope.sysroot_id.as_deref(),
                cred.uid,
                cred.is_node(),
                sa_p.as_deref(),
                cred.ns.strip_prefix("session."),
                scope.org_id.as_deref(),
                pinned_trust_sha384,
                now,
            )
        {
            return None;
        }
        // Phase 3 (#134, `R6-H5` + `R6-H7`): grant `PublicUnencrypted` ONLY when unlocked human
        // `root` targets a verified, non-revoked `official_public` `catalog_ddis` volume (or
        // dual-signed `sig_version = 4` staging row) anchored to `OS_IMAGE_TRUST_SHA384`, carrying
        // the signed root digest and staging revision into STORAGE's grant for epoch-0 -> epoch-1
        // seal check.
        let public_policy = if tg.allow_public_unencrypted {
            pinned_trust_sha384.and_then(|pin| {
                crate::tenancy::catalog::volume_public_unencrypted_policy(
                    db,
                    &tg.tenant,
                    asked_volume,
                    tg.sysroot_id.as_deref(),
                    cred.uid,
                    sa_p.as_deref(),
                    cred.is_node(),
                    Some(pin),
                    now,
                )
            })
        } else {
            None
        };
        let allow_public_unencrypted = public_policy.is_some();
        let expected_public_root_sha384 = public_policy
            .as_ref()
            .map(|p| p.expected_root_sha384.clone());
        let public_staging_revision = public_policy.as_ref().and_then(|p| p.staging_revision);
        let has_pending = !crate::tenancy::list_pending_volume_revocations(
            db,
            &tg.tenant,
            asked_volume,
        )
        .is_empty();
        let grant = crate::storage_do::VerifiedVolumeGrant {
            grant: crate::storage_do::Grant {
                tenant_admin,
                can_read: tg.volume_read,
                can_write: tg.volume_write,
                volume_generation: tg.volume_generation,
                fork_generation: None,
                fork_destination: None,
                tenant: tg.tenant,
                ns: cred.ns,
                owner: cred.token,
                scope,
                admin: tg.admin,
                kem_kid_hex,
                dsa_kid_hex,
                ml_dsa_87_pk_b64,
                caller_keys,
                allow_public_unencrypted,
                expected_public_root_sha384,
                public_staging_revision,
            },
            iam_allowed_kids,
        };
        Some((grant, has_pending))
    })();
    resolved.ok_or(VerifyVolumeErr::Forbidden)
}

#[allow(clippy::too_many_arguments)]
fn resolve_verified_volume_grant_post_drain_db(
    db: &Db,
    expected_tenant: &str,
    token: &str,
    has_cookie: bool,
    cookie_ns: &str,
    expected_uid: Option<u32>,
    instance: Option<&str>,
    asked_tenant: Option<&str>,
    asked_volume: Option<&str>,
    include_iam_kids: bool,
    pinned_trust_sha384: Option<&str>,
) -> std::result::Result<crate::storage_do::VerifiedVolumeGrant, VerifyVolumeErr> {
    let (fresh, _) = resolve_verified_volume_grant_db(
        db,
        token,
        has_cookie,
        cookie_ns,
        expected_uid,
        instance,
        asked_tenant,
        asked_volume,
        include_iam_kids,
        pinned_trust_sha384,
    )?;
    if fresh.grant.tenant != expected_tenant {
        return Err(VerifyVolumeErr::Forbidden);
    }
    Ok(fresh)
}

#[allow(clippy::too_many_arguments)]
fn resolve_volume_member_keys_db(
    db: &Db,
    token: &str,
    has_cookie: bool,
    cookie_ns: &str,
    expected_uid: Option<u32>,
    instance: Option<&str>,
    asked_tenant: Option<&str>,
    vol_id: &str,
    pinned_trust_sha384: Option<&str>,
) -> std::result::Result<(crate::pack_gateway::VolumeMembersKeysResponse, bool), VerifyVolumeErr> {
    let Some(cred) = resolve_service_cred(db, token, has_cookie, cookie_ns) else {
        return Err(VerifyVolumeErr::Forbidden);
    };
    if expected_uid.is_some_and(|exp| cred.uid != exp) {
        return Err(VerifyVolumeErr::SessionChanged);
    }
    let resolved = (|| {
        let mut scope = cred.scope()?;
        if !scope.volumes
            || cred.job().is_some()
            || cred.instance_id().is_none()
            || os_core::permissions::is_guest_id(cred.uid)
            || cred.check_instance(instance).is_err()
        {
            return None;
        }
        let sa_p = cred.sa_principal();
        let tg = crate::tenancy::authorize_tenant_with_trust_pin(
            db,
            cred.uid,
            cred.is_node(),
            sa_p.as_deref(),
            &mut scope,
            cred.ns.strip_prefix("session."),
            asked_tenant,
            false,
            crate::tenancy::TenantService::Volume {
                volume_id: Some(vol_id),
            },
            pinned_trust_sha384,
            true,
            cred.has_pin_provenance_v2(),
        )?;
        if !tg.volume_read && !tg.volume_write {
            return None;
        }
        let now = auth::now();
        if !crate::tenancy::catalog::verify_volume_grant_catalog_claim_if_oci(
            db,
            &tg.tenant,
            tg.sysroot_id.as_deref(),
            cred.uid,
            cred.is_node(),
            sa_p.as_deref(),
            cred.ns.strip_prefix("session."),
            scope.org_id.as_deref(),
            pinned_trust_sha384,
            now,
        ) {
            return None;
        }
        if scope.sysroot_id.as_deref().is_some()
            && scope.sysroot_id.as_deref() != tg.sysroot_id.as_deref()
            && !crate::tenancy::catalog::verify_volume_grant_catalog_claim_if_oci(
                db,
                &tg.tenant,
                scope.sysroot_id.as_deref(),
                cred.uid,
                cred.is_node(),
                sa_p.as_deref(),
                cred.ns.strip_prefix("session."),
                scope.org_id.as_deref(),
                pinned_trust_sha384,
                now,
            )
        {
            return None;
        }
        let has_pending = !crate::tenancy::list_pending_volume_revocations(
            db,
            &tg.tenant,
            Some(vol_id),
        )
        .is_empty();
        let dir = crate::tenancy::list_volume_member_keys(db, &tg.tenant, vol_id)?;
        Some((dir, has_pending))
    })();
    resolved.ok_or(VerifyVolumeErr::Forbidden)
}

#[allow(clippy::too_many_arguments)]
fn resolve_volume_member_keys_post_drain_db(
    db: &Db,
    expected_tenant: &str,
    token: &str,
    has_cookie: bool,
    cookie_ns: &str,
    expected_uid: Option<u32>,
    instance: Option<&str>,
    asked_tenant: Option<&str>,
    vol_id: &str,
    pinned_trust_sha384: Option<&str>,
) -> std::result::Result<crate::pack_gateway::VolumeMembersKeysResponse, VerifyVolumeErr> {
    let (fresh, _) = resolve_volume_member_keys_db(
        db,
        token,
        has_cookie,
        cookie_ns,
        expected_uid,
        instance,
        asked_tenant,
        vol_id,
        pinned_trust_sha384,
    )?;
    if fresh.tenant != expected_tenant {
        return Err(VerifyVolumeErr::Forbidden);
    }
    Ok(fresh)
}

/// Phase 3 R4 H4 + H3: Digest- and claim-holder-scoped live check for `StorageVolume` registry
/// pull reads (`backfill_mode = "check_digest"`), returning `{ allowed, backfill }`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_registry_bearer_digest_db_with_pin(
    db: &Db,
    uid: u32,
    tenant: &str,
    ns: Option<&str>,
    cred_hash: Option<&str>,
    repo: Option<&str>,
    digest: Option<&str>,
    claim_holders: &[crate::storage_do::ClaimPinHolder],
    require_pinned_membership: bool,
    used_by_unpinned: bool,
    pinned_trust_sha384: Option<&str>,
) -> Reply {
    let now = auth::now();
    match (ns, cred_hash) {
        (Some("pat"), Some(pat_hash)) => {
            let Some(pat) = db.pat_by_hash(pat_hash) else {
                return Reply::error("unauthorized", 401);
            };
            if pat.revoked || pat.expires_at.is_some_and(|e| e <= now) || pat.uid != uid {
                return Reply::error("unauthorized", 401);
            }
            let Some((_, u)) = db.user_by_id(uid) else {
                return Reply::error("unauthorized", 401);
            };
            if u.locked
                || (u.id == 0 && crate::tenancy::break_glass_disabled(db))
                || os_core::permissions::is_guest_id(u.id)
            {
                return Reply::error("unauthorized", 401);
            }
            let Ok(mut scope) = serde_json::from_str::<RemoteScope>(&pat.scope_json) else {
                return Reply::error("unauthorized", 401);
            };
            let Some(tg) = crate::tenancy::authorize_tenant(
                db,
                u.id,
                false,
                None,
                &mut scope,
                None,
                Some(tenant),
                false,
                crate::tenancy::TenantService::Registry,
            ) else {
                return Reply::error("denied", 403);
            };
            let allowed_repo = repo.map_or(scope.registry_pull, |r| scope.allows_registry(r, false));
            if !allowed_repo {
                return Reply::error("denied", 403);
            }
            let (allowed, backfill) =
                crate::tenancy::catalog::check_registry_pull_digest_claims_for_tenant_with_backfill(
                    db,
                    &tg.tenant,
                    &scope,
                    repo,
                    digest,
                    claim_holders,
                    require_pinned_membership,
                    used_by_unpinned,
                    u.id,
                    false,
                    None,
                    None,
                    pinned_trust_sha384,
                    now,
                );
            let release_trust_json = if backfill.iter().any(|c| c.allow_public_unencrypted) {
                crate::tenancy::catalog::active_release_trust_json_for_verify(
                    db,
                    pinned_trust_sha384,
                    true,
                )
                .ok()
            } else {
                None
            };
            let claim_generation = if allowed {
                scope.sysroot_id.as_deref().and_then(|sr_id| {
                    crate::tenancy::catalog::active_digest_oci_claim_generation_for_tenant(
                        db,
                        &tg.tenant,
                        sr_id,
                    )
                })
            } else {
                None
            };
            Reply::ok(json!({
                "allowed": allowed,
                "holder_readability_checked": true,
                "backfill": backfill,
                "release_trust_json": release_trust_json,
                "claim_generation": claim_generation,
            }))
        }
        (Some(ns), Some(cred_hash)) => {
            if !cred_ns_alive(db, ns, now) {
                return Reply::error("unauthorized", 401);
            }
            let Some(cred) = db.credential_of(cred_hash, ns) else {
                return Reply::error("unauthorized", 401);
            };
            if (cred.ns.starts_with("node.") && !cred.is_node())
                || cred.uid != uid
                || cred.job().is_some()
                || cred.instance_id().is_none()
                || os_core::permissions::is_guest_id(cred.uid)
            {
                return Reply::error("unauthorized", 401);
            }
            let Some(mut scope) = cred.scope() else {
                return Reply::error("unauthorized", 401);
            };
            let sa_p = cred.sa_principal();
            let Some(tg) = crate::tenancy::authorize_tenant(
                db,
                cred.uid,
                cred.is_node(),
                sa_p.as_deref(),
                &mut scope,
                cred.ns.strip_prefix("session."),
                Some(tenant),
                false,
                crate::tenancy::TenantService::Registry,
            ) else {
                return Reply::error("denied", 403);
            };
            let allowed_repo = repo.map_or(scope.registry_pull, |r| scope.allows_registry(r, false));
            if !allowed_repo {
                return Reply::error("denied", 403);
            }
            let (allowed, backfill) =
                crate::tenancy::catalog::check_registry_pull_digest_claims_for_tenant_with_backfill(
                    db,
                    &tg.tenant,
                    &scope,
                    repo,
                    digest,
                    claim_holders,
                    require_pinned_membership,
                    used_by_unpinned,
                    cred.uid,
                    cred.is_node(),
                    sa_p.as_deref(),
                    cred.ns.strip_prefix("session."),
                    pinned_trust_sha384,
                    now,
                );
            let release_trust_json = if backfill.iter().any(|c| c.allow_public_unencrypted) {
                crate::tenancy::catalog::active_release_trust_json_for_verify(
                    db,
                    pinned_trust_sha384,
                    true,
                )
                .ok()
            } else {
                None
            };
            let claim_generation = if allowed {
                scope.sysroot_id.as_deref().and_then(|sr_id| {
                    crate::tenancy::catalog::active_digest_oci_claim_generation_for_tenant(
                        db,
                        &tg.tenant,
                        sr_id,
                    )
                })
            } else {
                None
            };
            Reply::ok(json!({
                "allowed": allowed,
                "holder_readability_checked": true,
                "backfill": backfill,
                "release_trust_json": release_trust_json,
                "claim_generation": claim_generation,
            }))
        }
        _ => Reply::error("unauthorized", 401),
    }
}

/// Phase 2 (#133): authorize `revoke-node` strictly for the credential owner, its controller, or
/// an explicit org `cluster.admin` IAM grant (honoring the org's SSO/session policy) when the node
/// credential is scoped to an org. No implicit `uid == 0` cross-user bypass.
fn can_revoke_node_cred(
    db: &Db,
    caller_uid: u32,
    session_key: Option<&str>,
    row: &Credential,
) -> bool {
    if row.uid == caller_uid || db.controller(&row.owner()) == Some(caller_uid) {
        return true;
    }
    if let Some(org_id) = row.scope().and_then(|s| s.org_id)
        && let Some(slug) = org_id.strip_prefix("org:")
    {
        if !crate::identity::org_login_allowed(
            db,
            &org_id,
            slug,
            caller_uid,
            None,
            false,
            session_key,
        ) {
            return false;
        }
        return crate::iam::check_tenant_permission(
            db,
            &org_id,
            slug,
            &org_id,
            Some("org"),
            None,
            caller_uid,
            None,
            "cluster.admin",
        )
        .allowed;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn cred_with_scope(scope: RemoteScope, cloud_access: u8, started: u64) -> Credential {
        Credential {
            token: "hash-1".into(),
            ns: "guest.abc".into(),
            pid: 0,
            uid: 1000,
            gid: 1000,
            groups: "[1000]".into(),
            umask: 0o022,
            started,
            generation: None,
            cloud_access,
            placement: json!({
                "kind": "browser",
                "instance_id": "inst-1",
                "cgroup": "/user",
                "scope": scope,
            })
            .to_string(),
            lineage: "inst:inst-1:hash".into(),
        }
    }

    #[test]
    fn remote_scope_enforces_containers_relay_devices_and_max_lifetime() {
        let cloud_only = cred_with_scope(RemoteScope::cloud_only(), 1, 1000);
        assert!(cloud_only.cloud().is_ok());
        assert_eq!(
            cloud_only.check_containers().unwrap_err().errno,
            Errno::EACCES
        );
        assert_eq!(cloud_only.check_relay().unwrap_err().errno, Errno::EACCES);
        assert_eq!(
            cloud_only.check_device("archive").unwrap_err().errno,
            Errno::EACCES
        );
        assert_eq!(
            cloud_only.max_expires(),
            Some(1000 + MAX_CREDENTIAL_LIFETIME)
        );

        let full = cred_with_scope(RemoteScope::full(), 1, 2000);
        assert!(full.cloud().is_ok());
        assert!(full.check_containers().is_ok());
        assert!(full.check_relay().is_ok());
        assert!(full.check_device("archive").is_ok());
        assert!(full.check_device("snd").is_ok());

        let containers_only = cred_with_scope(
            RemoteScope {
                cloud_fs: false,
                devices: vec!["archive".into()],
                containers: true,
                relay: false,
                ..Default::default()
            },
            0,
            3000,
        );
        assert_eq!(containers_only.cloud().unwrap_err().errno, Errno::EACCES);
        assert!(containers_only.check_containers().is_ok());
        assert!(containers_only.check_device("archive").is_ok());
        assert_eq!(
            containers_only.check_device("media").unwrap_err().errno,
            Errno::EACCES
        );
        assert_eq!(
            containers_only.check_relay().unwrap_err().errno,
            Errno::EACCES
        );
    }

    #[test]
    fn clamp_derived_expires_strictly_bounds_and_rejects_non_future() {
        let now = 1_700_000_000;
        let max_ttl = abi::PROCESS_TOKEN_TTL; // 3600

        // Rejects requested_expires <= now with EINVAL (HTTP 400).
        for bad in [0, now - 1, now] {
            let err = clamp_derived_expires(now, now + 600, now + 86_400, max_ttl, Some(bad))
                .unwrap_err();
            assert_eq!(err.errno, Errno::EINVAL);
        }

        // Shorter requested_expires is honored strictly.
        assert_eq!(
            clamp_derived_expires(now, now + 600, now + 86_400, max_ttl, Some(now + 120)).unwrap(),
            now + 120
        );

        // Longer requested_expires is clamped to parent_expires.
        assert_eq!(
            clamp_derived_expires(now, now + 600, now + 86_400, max_ttl, Some(now + 1800)).unwrap(),
            now + 600
        );

        // Even when parent_expires is far in the future, clamps to now + max_ttl.
        assert_eq!(
            clamp_derived_expires(
                now,
                now + max_ttl * 4,
                now + 86_400,
                max_ttl,
                Some(now + max_ttl * 2)
            )
            .unwrap(),
            now + max_ttl
        );

        // Lineage max_expires ceiling is also respected.
        assert_eq!(
            clamp_derived_expires(now, now + 600, now + 300, max_ttl, Some(now + 500)).unwrap(),
            now + 300
        );

        // None requested_expires clamps to min(parent_expires, now + max_ttl, lineage_max_expires).
        assert_eq!(
            clamp_derived_expires(now, now + 450, now + 86_400, max_ttl, None).unwrap(),
            now + 450
        );
        assert_eq!(
            clamp_derived_expires(now, now + max_ttl * 2, now + 86_400, max_ttl, None).unwrap(),
            now + max_ttl
        );

        // Already-expired parent fails closed with EACCES.
        assert_eq!(
            clamp_derived_expires(now, now, now + 86_400, max_ttl, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
    }
}

#[cfg(all(test, unix))]
mod persisted_tests {
    use super::*;
    #[test]
    fn descriptor_queries_and_last_credential_revocation_use_live_sqlite_schema() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 7, "human");
        crate::test_sql::browser(&mut db, 7, &RemoteScope::full());
        let cred = resolve_service_cred(&db, "secret", false, "").unwrap();
        let sid = cred.session();
        let fd = db.add_fd(
            &sid,
            Some("contents"),
            "/example",
            abi::O_WRONLY,
            true,
            auth::now(),
        );
        assert!(db.fd(&sid, fd).unwrap().writes());
        assert_eq!(db.fds_of(&sid)[0].fd, fd);
        assert_eq!(db.writer("contents").unwrap().fd, fd);
        db.revoke(&cred.ns, &cred.token);
        assert!(
            db.fd(&sid, fd).is_none()
                && db.fds_of(&sid).is_empty()
                && db.writer("contents").is_none()
        );
    }

    #[test]
    fn malformed_v2_placement_never_recovers_broad_cloud_access() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 7, "user");
        crate::test_sql::browser(&mut db, 7, &RemoteScope::full());
        for invalid in [
            "not-json",
            "{}",
            r#"{"kind":"browser","instance_id":"inst","cgroup":"/"}"#,
            r#"{"kind":"browser","instance_id":"inst","cgroup":"/","scope":{},"sa_principal":"sa"}"#,
        ] {
            db.run("UPDATE credentials SET placement=?", vec![text(invalid)]);
            assert!(resolve_service_cred(&db, "secret", false, "").is_none());
        }
        assert!(valid_gateway_namespace("sa.default"));
        assert!(!valid_gateway_namespace("sa."));
        assert!(!valid_gateway_namespace("guest.alice"));
    }

    #[test]
    fn derive_service_cred_enforces_requested_expires_in_sqlite_authority() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 7, "operator");
        crate::test_sql::enrolled_node(&mut db, 7);
        let now = auth::now();
        let parent_hash = auth::token_hash("node-token");
        let parent_exp = now + 600;
        db.run(
            "UPDATE credentials SET expires = ? WHERE token = ? AND ns = 'node.enrolled'",
            vec![int(parent_exp), text(&parent_hash)],
        );

        let storage_scope = RemoteScope {
            registry_pull: true,
            registry_repos: vec!["tasks/img".into()],
            ..Default::default()
        };

        // 1. requested_expires <= now is rejected with HTTP 400 (EINVAL) and writes no row.
        for bad_exp in [0, now - 5, now] {
            let (reply, commit) = derive_service_cred_in_db(
                &mut db,
                DeriveAsked {
                    ns: "node.enrolled".into(),
                    instance_id: "inst".into(),
                    parent_hash: parent_hash.clone(),
                    new_hash: auth::token_hash("bad-child"),
                    scope: storage_scope.clone(),
                    cloud_access: false,
                    umask: None,
                    cgroup: Some("/services/kubelet/wl-1/attempt-1".into()),
                    revoke_parent: false,
                    requested_expires: Some(bad_exp),
                },
                now,
            );
            assert_eq!(reply.status, 400);
            assert!(!commit);
            assert!(
                db.credential_of(&auth::token_hash("bad-child"), "node.enrolled")
                    .is_none()
            );
        }

        // 2. Tighter requested_expires (now + 90) is enforced in both reply and SQLite + hard_expires.
        let short_hash = auth::token_hash("short-attempt");
        let (reply, commit) = derive_service_cred_in_db(
            &mut db,
            DeriveAsked {
                ns: "node.enrolled".into(),
                instance_id: "inst".into(),
                parent_hash: parent_hash.clone(),
                new_hash: short_hash.clone(),
                scope: storage_scope.clone(),
                cloud_access: false,
                umask: None,
                cgroup: Some("/services/kubelet/wl-1/attempt-1".into()),
                revoke_parent: false,
                requested_expires: Some(now + 90),
            },
            now,
        );
        assert_eq!(reply.status, 200);
        assert!(commit);
        assert_eq!(reply.body["expires"].as_u64(), Some(now + 90));
        let short_cred = db.credential_of(&short_hash, "node.enrolled").unwrap();
        assert_eq!(short_cred.hard_expires(), Some(now + 90));
        assert_eq!(short_cred.max_expires(), Some(now + 90));

        // 3. Re-deriving a grandchild from the short-lived attempt token CANNOT extend past now + 90!
        let grandchild_hash = auth::token_hash("grandchild");
        let (gc_reply, gc_commit) = derive_service_cred_in_db(
            &mut db,
            DeriveAsked {
                ns: "node.enrolled".into(),
                instance_id: "inst".into(),
                parent_hash: short_hash.clone(),
                new_hash: grandchild_hash.clone(),
                scope: storage_scope.clone(),
                cloud_access: false,
                umask: None,
                cgroup: None,
                revoke_parent: false,
                requested_expires: Some(now + 500),
            },
            now,
        );
        assert_eq!(gc_reply.status, 200);
        assert!(gc_commit);
        assert_eq!(gc_reply.body["expires"].as_u64(), Some(now + 90));
        let gc_cred = db.credential_of(&grandchild_hash, "node.enrolled").unwrap();
        assert_eq!(gc_cred.hard_expires(), Some(now + 90));

        // 4. requested_expires larger than parent_expires clamps strictly to parent_expires (now + 600).
        let clamped_parent_hash = auth::token_hash("clamped-parent");
        let (cp_reply, _) = derive_service_cred_in_db(
            &mut db,
            DeriveAsked {
                ns: "node.enrolled".into(),
                instance_id: "inst".into(),
                parent_hash: parent_hash.clone(),
                new_hash: clamped_parent_hash,
                scope: storage_scope.clone(),
                cloud_access: false,
                umask: None,
                cgroup: None,
                revoke_parent: false,
                requested_expires: Some(now + 2400),
            },
            now,
        );
        assert_eq!(cp_reply.status, 200);
        assert_eq!(cp_reply.body["expires"].as_u64(), Some(parent_exp));

        // 5. Even if parent_expires > now + PROCESS_TOKEN_TTL, clamps strictly to now + PROCESS_TOKEN_TTL.
        db.run(
            "UPDATE credentials SET expires = ? WHERE token = ? AND ns = 'node.enrolled'",
            vec![int(now + abi::PROCESS_TOKEN_TTL * 3), text(&parent_hash)],
        );
        let (ttl_reply, _) = derive_service_cred_in_db(
            &mut db,
            DeriveAsked {
                ns: "node.enrolled".into(),
                instance_id: "inst".into(),
                parent_hash,
                new_hash: auth::token_hash("clamped-ttl"),
                scope: storage_scope,
                cloud_access: false,
                umask: None,
                cgroup: None,
                revoke_parent: false,
                requested_expires: Some(now + abi::PROCESS_TOKEN_TTL * 2),
            },
            now,
        );
        assert_eq!(ttl_reply.status, 200);
        assert_eq!(
            ttl_reply.body["expires"].as_u64(),
            Some(now + abi::PROCESS_TOKEN_TTL)
        );
    }

    #[test]
    fn service_auth_renew_preserves_hard_expires_in_machine_and_fails_closed_on_missing_deadlines() {
        let mut auth_db = Db::test_authority();
        crate::test_sql::user(&mut auth_db, 7, "operator");
        crate::test_sql::enrolled_node(&mut auth_db, 7);
        let now = auth::now();
        let ns = "node.enrolled";
        let parent_hash = auth::token_hash("node-token");
        auth_db.run(
            "UPDATE credentials SET expires = ? WHERE token = ? AND ns = ?",
            vec![int(now + abi::PROCESS_TOKEN_TTL), text(&parent_hash), text(ns)],
        );

        let short_raw = "short-attempt-token";
        let short_hash = auth::token_hash(short_raw);
        let (reply, commit) = derive_service_cred_in_db(
            &mut auth_db,
            DeriveAsked {
                ns: ns.into(),
                instance_id: "inst".into(),
                parent_hash: parent_hash.clone(),
                new_hash: short_hash.clone(),
                scope: RemoteScope::full(),
                cloud_access: false,
                umask: None,
                cgroup: Some("/services/kubelet/wl-1/attempt-1".into()),
                revoke_parent: false,
                requested_expires: Some(now + 90),
            },
            now,
        );
        assert_eq!(reply.status, 200);
        assert!(commit);
        assert_eq!(reply.body["expires"].as_u64(), Some(now + 90));

        // Second token near MAX_NODE_CREDENTIAL_LIFETIME ceiling (120s left).
        let cap_raw = "lineage-cap-token";
        let cap_hash = auth::token_hash(cap_raw);
        let (cap_reply, _) = derive_service_cred_in_db(
            &mut auth_db,
            DeriveAsked {
                ns: ns.into(),
                instance_id: "inst".into(),
                parent_hash: parent_hash.clone(),
                new_hash: cap_hash.clone(),
                scope: RemoteScope::full(),
                cloud_access: false,
                umask: None,
                cgroup: Some("/services/kubelet/wl-2".into()),
                revoke_parent: false,
                requested_expires: None,
            },
            now,
        );
        assert_eq!(cap_reply.status, 200);
        let cap_started = now.saturating_sub(MAX_NODE_CREDENTIAL_LIFETIME - 120);
        auth_db.run(
            "UPDATE credentials SET started = ?, expires = ? WHERE token = ? AND ns = ?",
            vec![int(cap_started), int(now + 120), text(&cap_hash), text(ns)],
        );

        // Set up Machine DO with attached instance and both tokens + active net stream.
        let mut machine_db = Db::testing(&[]);
        crate::procs::create(&mut machine_db).unwrap();
        let proof = "host-proof-secret-1234";
        machine_db
            .attach_instance(ns, "inst", "node-1", proof, now)
            .unwrap();
        let scope_json = serde_json::to_string(&RemoteScope::full()).unwrap();
        machine_db.run(
            "INSERT INTO service_tokens VALUES(?, ?, 'inst', 7, 7, 'lin-1', '/services/kubelet/wl-1/attempt-1', ?, 0, ?)",
            vec![text(&short_hash), text(ns), text(&scope_json), int(now + 90)],
        );
        machine_db.run(
            "INSERT INTO service_tokens VALUES(?, ?, 'inst', 7, 7, 'lin-2', '/services/kubelet/wl-2', ?, 0, ?)",
            vec![text(&cap_hash), text(ns), text(&scope_json), int(now + 120)],
        );

        // Renew through OsAuthority -> Machine DO.
        let owned = machine_db
            .collect_owned_tokens(
                ns,
                "inst",
                proof,
                &[short_raw.to_string(), cap_raw.to_string()],
                now,
            )
            .unwrap();
        assert_eq!(owned.len(), 2);
        let hashes: Vec<String> = owned.iter().map(|(_, h)| h.clone()).collect();
        let (renew_reply, renew_commit) = renew_service_creds_in_db(&mut auth_db, ns, &hashes, now);
        assert_eq!(renew_reply.status, 200);
        assert!(renew_commit);
        assert_eq!(renew_reply.body["deadlines"][&short_hash].as_u64(), Some(now + 90));
        assert_eq!(renew_reply.body["deadlines"][&cap_hash].as_u64(), Some(now + 120));

        let (live_deadlines, dead_hashes, revoked_raw) =
            crate::machine::resolve_renewal_deadlines(&owned, &renew_reply.body, now);
        assert!(dead_hashes.is_empty());
        assert!(revoked_raw.is_empty());
        machine_db
            .commit_instance_renewal(ns, "inst", proof, &live_deadlines, &dead_hashes, now)
            .unwrap();

        // Machine DO MUST preserve exact deadlines (NEVER extend to now + PROCESS_TOKEN_TTL).
        assert_eq!(
            machine_db.service_token_by_hash(ns, &short_hash, now).unwrap().expires,
            now + 90
        );
        assert_eq!(
            machine_db.service_token_by_hash(ns, &cap_hash, now).unwrap().expires,
            now + 120
        );

        // Pre-issued net stream cannot continue past hard_expires (now + 90), well before +3600s.
        let quota = abi::net_ctl::NetQuota::default();
        machine_db
            .reserve_net_ticket(
                ns,
                "inst",
                &short_hash,
                7,
                "ticket-1",
                "stream-1",
                "example.com",
                443,
                "tls",
                &quota,
                &scope_json,
                now,
            )
            .unwrap();
        machine_db
            .consume_net_ticket(ns, "ticket-1", now + 10)
            .unwrap();
        assert!(
            machine_db
                .charge_net_stream(ns, "stream-1", &short_hash, 128, 0, now + 89, (now + 89) * 1000)
                .is_ok()
        );
        assert_eq!(
            machine_db
                .charge_net_stream(ns, "stream-1", &short_hash, 128, 0, now + 90, (now + 90) * 1000)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert!(machine_db.service_token_by_hash(ns, &short_hash, now + 90).is_none());

        // Missing hash from authority `deadlines` MUST fail closed and drop the token in Machine.
        let partial_reply = json!({
            "revoked": [],
            "deadlines": {
                &cap_hash: now + 120,
            }
        });
        let (live2, dead2, rev2) =
            crate::machine::resolve_renewal_deadlines(&owned, &partial_reply, now);
        assert_eq!(live2, vec![(cap_hash.clone(), now + 120)]);
        assert_eq!(dead2, vec![short_hash.clone()]);
        assert_eq!(rev2, vec![short_raw.to_string()]);
        machine_db
            .commit_instance_renewal(ns, "inst", proof, &live2, &dead2, now)
            .unwrap();
        assert!(machine_db.service_token_by_hash(ns, &short_hash, now).is_none());
        assert_eq!(
            machine_db.service_token_by_hash(ns, &cap_hash, now).unwrap().expires,
            now + 120
        );
    }

    #[test]
    fn relay_check_delegates_to_relay_allowed_for_parity() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 7, "human");
        // Browser credential with namespace_id set is rejected by relay_allowed.
        let mut scoped = RemoteScope::full();
        scoped.namespace_id = Some("ns:default:prod".into());
        crate::test_sql::browser(&mut db, 7, &scoped);
        let cred = resolve_service_cred(&db, "secret", false, "").unwrap();
        let (reply, commit) = relay_check_in_db(
            &db,
            &[RelayCheckItem {
                ns: cred.ns.clone(),
                cred_hash: cred.token.clone(),
                instance_id: "inst".into(),
            }],
            auth::now(),
        );
        assert_eq!(reply.status, 200);
        assert!(!commit);
        let revoked: Vec<String> = serde_json::from_value(reply.body["revoked"].clone()).unwrap();
        assert_eq!(revoked, vec![cred.token]);
    }

    #[test]
    fn registry_basic_accepts_pat_and_rejects_raw_password_and_revoked_pat() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        let pat_resp = crate::api::create_pat_db(
            &mut db,
            0,
            os_cloud_iam::identity::CreatePatReq {
                label: "oci-push".into(),
                ttl_secs: Some(3600),
                scope: None,
            },
        );
        assert_eq!(pat_resp.status, 201);
        let raw_pat = pat_resp.body["token"].as_str().unwrap().to_owned();
        let pat_id = pat_resp.body["pat"]["id"].as_str().unwrap().to_owned();

        // Raw user password is ALWAYS rejected with 401.
        let raw_pw = verify_registry_basic_db(&db, "root", "correct-horse-battery-staple", None);
        assert_eq!(raw_pw.status, 401);

        // Wrong username with valid PAT is rejected.
        let wrong_user = verify_registry_basic_db(&db, "alice", &raw_pat, None);
        assert_eq!(wrong_user.status, 401);

        // Matching username & `_token` both succeed and return ns="pat" + cred_hash.
        let ok_user = verify_registry_basic_db(&db, "root", &raw_pat, None);
        assert_eq!(ok_user.status, 200);
        assert_eq!(ok_user.body["ns"], json!("pat"));
        let cred_hash = ok_user.body["cred_hash"].as_str().unwrap().to_owned();
        let tenant = ok_user.body["tenant"].as_str().unwrap().to_owned();

        let ok_token_user = verify_registry_basic_db(&db, "_token", &raw_pat, None);
        assert_eq!(ok_token_user.status, 200);

        // Live bearer verification succeeds while PAT is active.
        let bearer_ok = verify_registry_bearer_db(
            &db,
            0,
            &tenant,
            Some("pat"),
            Some(&cred_hash),
            Some("app/demo"),
            true,
            None,
        );
        assert_eq!(bearer_ok.status, 200);

        // Bare (None, None) password-backed bearer is rejected with 401.
        let bare = verify_registry_bearer_db(&db, 0, &tenant, None, None, None, false, None);
        assert_eq!(bare.status, 401);

        // Revoking the PAT immediately invalidates both Basic and live Bearer verification!
        let rev = crate::api::revoke_pat_db(&mut db, 0, &pat_id);
        assert_eq!(rev.status, 200);
        assert_eq!(verify_registry_basic_db(&db, "root", &raw_pat, None).status, 401);
        assert_eq!(
            verify_registry_bearer_db(
                &db,
                0,
                &tenant,
                Some("pat"),
                Some(&cred_hash),
                Some("app/demo"),
                true,
                None,
            )
            .status,
            401
        );
    }

    #[test]
    fn revoke_node_blocks_uid0_cross_user_without_explicit_org_iam() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 1001, "alice");
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES('org:acme', 'acme', 'Acme', 100)",
            vec![],
        );
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme', 1001, 'owner', 100)",
            vec![],
        );
        // Personal node credential owned by alice (no org scope).
        let mut personal_cred = super::tests::cred_with_scope(RemoteScope::full(), 0, 100);
        personal_cred.uid = 1001;
        assert!(can_revoke_node_cred(&db, 1001, None, &personal_cred));
        assert!(!can_revoke_node_cred(&db, 0, None, &personal_cred));

        // Org-scoped node credential owned by alice: root is denied without org membership/IAM.
        let mut org_scope = RemoteScope::full();
        org_scope.org_id = Some("org:acme".into());
        let mut org_cred = super::tests::cred_with_scope(org_scope, 0, 100);
        org_cred.uid = 1001;
        assert!(!can_revoke_node_cred(&db, 0, None, &org_cred));

        // Granting explicit org admin role to root allows revoking the org-scoped node (not personal!).
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme', 0, 'admin', 100)",
            vec![],
        );
        assert!(can_revoke_node_cred(&db, 0, None, &org_cred));
        assert!(!can_revoke_node_cred(&db, 0, None, &personal_cred));

        // Org SSO policy: delegated `cluster.admin` revoke MUST honor `org_security_policies.sso_only`!
        crate::test_sql::user(&mut db, 1002, "bob_admin");
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme', 1002, 'admin', 100)",
            vec![],
        );
        db.run(
            "INSERT INTO org_security_policies(org_id, disable_sa_key_creation, sso_only, updated_at) \
             VALUES('org:acme', 0, 1, 100)",
            vec![],
        );
        db.run(
            "INSERT INTO org_oidc_providers(id, org_id, slug, display_name, issuer, client_id, audience, enabled, created_by, created_at) \
             VALUES('idp-1', 'org:acme', 'okta', 'Okta', 'https://idp.example', 'cid', 'aud', 1, 1001, 100)",
            vec![],
        );
        // Non-SSO session (or no session key) is denied delegated `cluster.admin` revoke.
        assert!(!can_revoke_node_cred(&db, 1002, None, &org_cred));
        assert!(!can_revoke_node_cred(
            &db,
            1002,
            Some("sess-pw"),
            &org_cred
        ));
        // Owner can still revoke their own node credential.
        assert!(can_revoke_node_cred(
            &db,
            1001,
            Some("sess-pw"),
            &org_cred
        ));
        // Verified OIDC SSO session for the org IS permitted delegated `cluster.admin` revoke.
        db.run(
            "INSERT INTO session_auth_meta(session_key, auth_method, provider, org_id, created_at) \
             VALUES('sess-oidc', 'oidc', 'idp-1', 'org:acme', 100)",
            vec![],
        );
        assert!(can_revoke_node_cred(
            &db,
            1002,
            Some("sess-oidc"),
            &org_cred
        ));
    }

    #[test]
    fn rejects_pre_upgrade_sudo_credential_with_non_root_controller_and_uid_zero() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 1001, "alice");
        let now = auth::now();
        let exp = now + 3600;
        let placement = json!({
            "kind": "browser",
            "instance_id": "inst-1",
            "cgroup": "/user",
            "scope": RemoteScope::full(),
        })
        .to_string();

        // Pre-upgrade sudo credential: non-root controller 1001, stored uid == 0 (both unlocked).
        db.set_controller("inst:inst-1:sudo", 1001);
        db.run(
            "INSERT INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
             VALUES('tok-sudo-legacy', 'session.a', 0, 0, 0, '[0]', 18, ?, 'inst:inst-1:sudo', ?, ?, NULL, 1)",
            vec![int(now), int(exp), text(&placement)],
        );
        assert!(
            db.credential_of("tok-sudo-legacy", "session.a").is_none(),
            "pre-upgrade non-root-controlled uid 0 credential must be rejected"
        );

        // Native root credential (controller == 0, uid == 0) remains valid.
        db.set_controller("inst:inst-1:root", 0);
        db.run(
            "INSERT INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
             VALUES('tok-native-root', 'session.r', 0, 0, 0, '[0]', 18, ?, 'inst:inst-1:root', ?, ?, NULL, 1)",
            vec![int(now), int(exp), text(&placement)],
        );
        assert_eq!(
            db.credential_of("tok-native-root", "session.r")
                .map(|c| c.uid),
            Some(0)
        );
    }

    #[test]
    fn derive_service_cred_plans_secondary_cloudfs_inherit_and_revoke_sync() {
        let mut db = Db::test_authority();
        crate::cloudfs_claims::ensure_schema(&mut db);
        crate::test_sql::user(&mut db, 1001, "alice");
        let now = auth::now();
        let exp = now + 3600;
        let placement = json!({
            "kind": "browser",
            "instance_id": "inst-1",
            "cgroup": "/user",
            "scope": RemoteScope::full(),
            "pin_provenance_v2": true,
        })
        .to_string();
        let sr1 = "sr:acme:prod:one";
        let sr2 = "sr:acme:prod:two";
        let do1 = os_cloud_iam::tenancy::cloudfs_do_name(sr1);
        let do2 = os_cloud_iam::tenancy::cloudfs_do_name(sr2);

        db.set_controller("inst:inst-1:p1", 1001);
        db.run(
            "INSERT INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
             VALUES('h-parent', 'session.s', 0, 1001, 1001, '[1001]', 18, ?, 'inst:inst-1:p1', ?, ?, NULL, 1)",
            vec![int(now), int(exp), text(&placement)],
        );
        crate::cloudfs_claims::record_cred_claim_scoped(&mut db, "h-parent", sr1, &do1, 1, "session.s");
        crate::cloudfs_claims::record_cred_claim_scoped(&mut db, "h-parent", sr2, &do2, 1, "session.s");

        // Narrowing `sysroot_id` to `sr1` with `revoke_parent: true`: `sr1` inherits + revokes old,
        // while `sr2` is revoke-only!
        let mut narrowed = RemoteScope::full();
        narrowed.sysroot_id = Some(sr1.into());
        let (reply, commit, sync) = derive_service_cred_in_db_with_sync(
            &mut db,
            DeriveAsked {
                ns: "session.s".into(),
                instance_id: "inst-1".into(),
                parent_hash: "h-parent".into(),
                new_hash: "h-child".into(),
                scope: narrowed,
                cloud_access: true,
                umask: None,
                cgroup: None,
                revoke_parent: true,
                requested_expires: None,
            },
            now,
        );
        assert!(commit && reply.status == 200);
        assert!(sync, "expected secondary outbox rows enqueued");
        let queued = crate::cloudfs_claims::list_pending_fanout(&db, None, 16);
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].sysroot_id, sr1);
        assert_eq!(queued[0].op, "inherit");
        assert_eq!(queued[0].old_hash, "h-parent");
        assert_eq!(queued[0].new_hash, "h-child");
        assert_eq!(queued[0].revoke_old, 1);
        assert_eq!(queued[1].sysroot_id, sr2);
        assert_eq!(queued[1].op, "revoke");
        assert_eq!(queued[1].old_hash, "h-parent");
        assert!(crate::cloudfs_claims::has_pending_fanout_for_token(
            &db, sr1, "h-child"
        ));
        for row in &queued {
            crate::cloudfs_claims::complete_pending_fanout(&mut db, row.id);
        }
        assert!(!crate::cloudfs_claims::has_pending_fanout(&db, None));
        assert!(crate::cloudfs_claims::list_cred_claims(&db, "h-parent").is_empty());
        assert_eq!(
            crate::cloudfs_claims::list_cred_claims(&db, "h-child")
                .iter()
                .map(|t| t.sysroot_id.as_str())
                .collect::<Vec<_>>(),
            vec![sr1]
        );

        // Attenuating `cloud_access: false` with `revoke_parent: true`: `sr1` is revoke-only!
        let (reply2, commit2, sync2) = derive_service_cred_in_db_with_sync(
            &mut db,
            DeriveAsked {
                ns: "session.s".into(),
                instance_id: "inst-1".into(),
                parent_hash: "h-child".into(),
                new_hash: "h-att".into(),
                scope: RemoteScope::default(),
                cloud_access: false,
                umask: None,
                cgroup: None,
                revoke_parent: true,
                requested_expires: None,
            },
            now,
        );
        assert!(commit2 && reply2.status == 200);
        assert!(sync2, "expected revoke-only outbox row enqueued");
        let queued2 = crate::cloudfs_claims::list_pending_fanout(&db, None, 16);
        assert_eq!(queued2.len(), 1);
        assert_eq!(queued2[0].sysroot_id, sr1);
        assert_eq!(queued2[0].op, "revoke");
        assert_eq!(queued2[0].old_hash, "h-child");
        assert!(crate::cloudfs_claims::list_cred_claims(&db, "h-child").is_empty());
        assert!(crate::cloudfs_claims::list_cred_claims(&db, "h-att").is_empty());
        // Simulating failed delivery retains the row and increments attempts.
        crate::cloudfs_claims::record_fanout_failure(&mut db, queued2[0].id, "http 503", now);
        let after_fail = crate::cloudfs_claims::list_pending_fanout(&db, Some(sr1), 16);
        assert_eq!(after_fail.len(), 1);
        assert_eq!(after_fail[0].attempts, 1);
        crate::cloudfs_claims::complete_pending_fanout(&mut db, queued2[0].id);
        assert!(!crate::cloudfs_claims::has_pending_fanout(&db, None));
    }

    #[test]
    fn db_revoke_atomically_enqueues_durable_secondary_fanout_scoped_to_namespace() {
        let mut db = Db::test_authority();
        let now = auth::now();
        let exp = now + 3600;
        let sr = "sr:acme:prod:shared";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(sr);
        let placement = json!({
            "kind": "instance",
            "instance_id": "inst-2",
            "scope": RemoteScope::full(),
            "max_expires": exp,
        })
        .to_string();
        db.run(
            "INSERT INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
             VALUES('h-live', 'session.a', 0, 1001, 1001, '[1001]', 18, ?, 'inst:inst-2:p1', ?, ?, NULL, 1)",
            vec![int(now), int(exp), text(&placement)],
        );
        crate::cloudfs_claims::record_cred_claim_scoped(
            &mut db,
            "h-live",
            sr,
            &do_name,
            3,
            "session.a",
        );

        // Wrong namespace delete matches 0 rows -> zero outbox rows and tracking preserved.
        db.revoke("session.other", "h-live");
        assert!(!crate::cloudfs_claims::has_pending_fanout(&db, None));
        assert_eq!(crate::cloudfs_claims::list_cred_claims(&db, "h-live").len(), 1);

        // Matching namespace delete (like `Db::delete_sessions` / IAM policy revoke) atomically
        // enqueues generation-bound revoke row and clears tracking.
        db.revoke("session.a", "h-live");
        assert!(crate::cloudfs_claims::list_cred_claims(&db, "h-live").is_empty());
        let pending = crate::cloudfs_claims::list_pending_fanout(&db, Some(sr), 16);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].op, "revoke");
        assert_eq!(pending[0].old_hash, "h-live");
        assert_eq!(pending[0].ns, "session.a");
        assert_eq!(pending[0].claim_generation, 3);
    }

    #[test]
    fn expected_uid_header_parser_and_matcher_enforce_canonical_u32() {
        assert_eq!(parse_expected_uid_header(None), Ok(None));
        assert_eq!(parse_expected_uid_header(Some("0")), Ok(Some(0)));
        assert_eq!(parse_expected_uid_header(Some("1001")), Ok(Some(1001)));
        for bad in ["", " ", "01", "-1", "+1", "1001 ", "abc", "4294967296"] {
            assert_eq!(parse_expected_uid_header(Some(bad)).unwrap_err().0, 400);
        }
        assert_eq!(check_expected_uid_match(None, 1001), Ok(()));
        assert_eq!(check_expected_uid_match(Some(1001), 1001), Ok(()));
        let err = check_expected_uid_match(Some(1001), 1002).unwrap_err();
        assert_eq!(err.0, 409);
        assert_eq!(err.1, "cloud_session_changed");
    }

    #[test]
    fn r5_h11_valid_scope_ro_volume_ids_allows_standalone_and_enforces_subset() {
        // Standalone write-denial list when `volumes == false && volume_ids.is_empty()`.
        assert!(valid_scope_ro_volume_ids(&RemoteScope {
            cloud_fs: true,
            volumes: false,
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        }));
        // Global `volumes == true` with empty `volume_ids`.
        assert!(valid_scope_ro_volume_ids(&RemoteScope {
            volumes: true,
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        }));
        // Subset of explicit `volume_ids` passes.
        assert!(valid_scope_ro_volume_ids(&RemoteScope {
            volumes: true,
            volume_ids: vec!["sr_acme_default_root".into(), "sr_acme_default_esp".into()],
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        }));
        // Phase 3 R6 (R5-H5): Inherited write denials outside a narrowed `volume_ids` allowlist
        // MUST be accepted so chained attenuation never strips or rejects inherited ESP denials.
        assert!(valid_scope_ro_volume_ids(&RemoteScope {
            volumes: true,
            volume_ids: vec!["sr_acme_default_root".into()],
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        }));
        // Phase 3 R6 (R5-M26): Post-attenuation union > 64 entries rejected without dropping denials.
        let parent_half = RemoteScope {
            volumes: true,
            ro_volume_ids: (0..40).map(|i| format!("vol_a_{i}")).collect(),
            ..Default::default()
        };
        let child_half = RemoteScope {
            volumes: true,
            ro_volume_ids: (0..30).map(|i| format!("vol_b_{i}")).collect(),
            ..Default::default()
        };
        assert!(valid_scope_ro_volume_ids(&parent_half));
        assert!(valid_scope_ro_volume_ids(&child_half));
        let unioned = parent_half.attenuate(&child_half);
        assert_eq!(unioned.ro_volume_ids.len(), 70);
        assert!(!valid_scope_ro_volume_ids(&unioned));
        // Conflicting tenant pins detected (never silently collapse to unpinned default scope).
        let pinned_parent = RemoteScope {
            org_id: Some("org:acme".into()),
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            cloud_fs: true,
            ..Default::default()
        };
        let bad_org = RemoteScope {
            org_id: Some("org:other".into()),
            cloud_fs: true,
            ..Default::default()
        };
        let collapsed = pinned_parent.attenuate(&bad_org);
        assert!(!attenuated_preserves_pins(&pinned_parent, &bad_org, &collapsed));
        // Non-empty `volume_ids` with `volumes == false` rejected.
        assert!(!valid_scope_ro_volume_ids(&RemoteScope {
            volumes: false,
            volume_ids: vec!["sr_acme_default_esp".into()],
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        }));
        // Invalid syntax and over-limit rejected.
        assert!(!valid_scope_ro_volume_ids(&RemoteScope {
            ro_volume_ids: vec!["../escape".into()],
            ..Default::default()
        }));
        assert!(!valid_scope_ro_volume_ids(&RemoteScope {
            ro_volume_ids: (0..=MAX_SCOPE_RO_VOLUME_IDS)
                .map(|i| format!("vol_{i}"))
                .collect(),
            ..Default::default()
        }));
    }

    #[test]
    fn r7_worker_r6_h4_and_r6_h12_derive_pin_closures() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 801, "r7user");
        let caller = crate::tenancy::ApiCaller {
            uid: 801,
            username: "r7user".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            crate::tenancy::create_org_db(
                &mut db,
                &caller,
                os_cloud_iam::tenancy::CreateOrgReq {
                    slug: "r7org".into(),
                    display_name: "R7 Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        let dig = "ab".repeat(32);
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:r7org:default:oci-root', 'org:r7org', 'ns:r7org:default', 'oci-root', 'OCI', 'oci', NULL, NULL, ?, '{}', 801, ?, 'ready', 'g1', NULL, ?, 1)",
            vec![
                text(&format!("official/base@sha256:{dig}")),
                int(now),
                text(&"cd".repeat(48)),
            ],
        );
        let seed_parent = |db: &mut Db, hash: &str, scope: &RemoteScope| {
            let mut stamped = scope.clone();
            crate::iam::stamp_epoch(db, &mut stamped).unwrap();
            let placement = json!({
                "kind": "browser",
                "instance_id": "inst-r7",
                "cgroup": "/user",
                "scope": stamped,
                "pin_provenance_v2": true,
            });
            db.run(
                "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
                 VALUES(?, 'session.r7', 0, 801, 801, '[801]', 18, ?, 'owner-r7', ?, ?, NULL, 1)",
                vec![
                    text(hash),
                    int(now),
                    int(now + 3600),
                    text(&placement.to_string()),
                ],
            );
        };
        let derive_req = |parent_hash: &str, new_hash: &str, scope: RemoteScope, cloud_access: bool| {
            DeriveAsked {
                ns: "session.r7".into(),
                instance_id: "inst-r7".into(),
                parent_hash: parent_hash.into(),
                new_hash: new_hash.into(),
                scope,
                cloud_access,
                umask: None,
                cgroup: None,
                revoke_parent: false,
                requested_expires: None,
            }
        };

        // R6-H4: Wildcard parent (`volume_ids: []`) pinned to digest OCI claim MUST NOT attenuate
        // into an explicit companion RO volume child (`volume_ids: ["sr_r7org_default_esp"]`)!
        let wildcard_oci = RemoteScope {
            org_id: Some("org:r7org".into()),
            sysroot_id: Some("sr:r7org:default:oci-root".into()),
            volumes: true,
            volumes_ro: true,
            volume_ids: Vec::new(),
            registry_pull: true,
            ..Default::default()
        };
        seed_parent(&mut db, "p-wild-oci", &wildcard_oci);
        let esp_child = RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["sr_r7org_default_esp".into()],
            ..Default::default()
        };
        let (r_wild, _) = derive_service_cred_core(
            &mut db,
            &derive_req("p-wild-oci", "c-wild-oci", esp_child.clone(), false),
            now,
        );
        assert_eq!(r_wild.status, 403, "R6-H4: wildcard OCI parent cannot mint companion RO volume");

        // R6-H4: Writable explicit parent (`volumes_ro: false, ro_volume_ids: []`) also rejected!
        let rw_oci = RemoteScope {
            volumes_ro: false,
            volume_ids: vec!["sr_r7org_default_esp".into()],
            ..wildcard_oci.clone()
        };
        seed_parent(&mut db, "p-rw-oci", &rw_oci);
        let (r_rw, _) = derive_service_cred_core(
            &mut db,
            &derive_req("p-rw-oci", "c-rw-oci", esp_child.clone(), false),
            now,
        );
        assert_eq!(r_rw.status, 403, "R6-H4: writable OCI parent cannot self-promote to companion RO");

        // R6-H4: Explicitly listed RO companion ESP parent succeeds!
        let ro_oci = RemoteScope {
            volumes_ro: true,
            volume_ids: vec!["sr_r7org_default_esp".into()],
            ..wildcard_oci
        };
        seed_parent(&mut db, "p-ro-oci", &ro_oci);
        let (r_ok, commit_ok) = derive_service_cred_core(
            &mut db,
            &derive_req("p-ro-oci", "c-ro-oci", esp_child, false),
            now,
        );
        assert!(commit_ok && r_ok.status == 200, "explicit RO parent companion attenuation must pass");

        // R6-H12: Volume-pinned bearer cannot strip `volume_ids` while keeping `cloud_fs`,
        // disjoint `volume_ids`, or wildcard/glob `registry_*`!
        let vol_pinned = RemoteScope {
            org_id: Some("org:r7org".into()),
            volumes: true,
            volume_ids: vec!["v1".into()],
            cloud_fs: true,
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["r7org/*".into()],
            ..Default::default()
        };
        seed_parent(&mut db, "p-vol-pin", &vol_pinned);
        for (tag, bad_scope, ca) in [
            (
                "drop-vol-keep-cfs",
                RemoteScope {
                    volumes: false,
                    cloud_fs: true,
                    ..Default::default()
                },
                true,
            ),
            (
                "disjoint-vol-keep-cfs",
                RemoteScope {
                    volumes: true,
                    volume_ids: vec!["v2".into()],
                    cloud_fs: true,
                    ..Default::default()
                },
                true,
            ),
            (
                "drop-vol-wildcard-reg",
                RemoteScope {
                    volumes: false,
                    registry_pull: true,
                    registry_repos: Vec::new(),
                    ..Default::default()
                },
                false,
            ),
            (
                "drop-vol-glob-reg",
                RemoteScope {
                    volumes: false,
                    registry_push: true,
                    registry_repos: vec!["r7org/*".into()],
                    ..Default::default()
                },
                false,
            ),
        ] {
            let (resp, _) = derive_service_cred_core(
                &mut db,
                &derive_req("p-vol-pin", &format!("c-{tag}"), bad_scope, ca),
                now,
            );
            assert_eq!(resp.status, 403, "R6-H12: case {tag} must be rejected with 403");
        }
        // Single exact-repo `oci_bridge::derive()` transport scope succeeds with `volume_ids: []`,
        // AND stamps monotonic server-side `volume_pin_restricted = true` so
        // `ApiCaller::has_narrow_resource_pin()` stays `true` even across chained derivation!
        let single_repo = RemoteScope {
            volumes: false,
            registry_pull: true,
            registry_repos: vec!["r7org/app".into()],
            ..Default::default()
        };
        let (r_oci, c_oci) = derive_service_cred_core(
            &mut db,
            &derive_req("p-vol-pin", "c-oci-bridge", single_repo.clone(), false),
            now,
        );
        assert!(c_oci && r_oci.status == 200, "oci_bridge single-repo derive must stay allowed");
        let child_cred = db.credential_of("c-oci-bridge", "session.r7").unwrap();
        assert!(child_cred.scope().unwrap().volume_ids.is_empty());
        assert!(child_cred.volume_pin_restricted());
        let child_caller = crate::tenancy::ApiCaller {
            uid: 801,
            username: "r7user".into(),
            sa_principal: None,
            session_key: None,
            scope: child_cred.scope(),
            cred: Some(child_cred),
        };
        assert!(
            child_caller.has_narrow_resource_pin(),
            "R6-H12: derived single-repo OCI token must still satisfy has_narrow_resource_pin()"
        );
        // Chained derivation preserves `volume_pin_restricted = true` monotonically!
        let (r_oci2, c_oci2) = derive_service_cred_core(
            &mut db,
            &derive_req("c-oci-bridge", "c-oci-bridge-2", single_repo, false),
            now,
        );
        assert!(c_oci2 && r_oci2.status == 200);
        assert!(
            db.credential_of("c-oci-bridge-2", "session.r7")
                .unwrap()
                .volume_pin_restricted()
        );
    }

    #[test]
    fn r8_worker_r7_h4_h6_h7_h8_closures() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 802, "r8user");
        db.run(
            "INSERT INTO sessions(key, uid, expires, sudo_until) VALUES('r8', 802, ?, 0)",
            vec![int(now + 3600)],
        );
        let owner = crate::tenancy::ApiCaller {
            uid: 802,
            username: "r8user".into(),
            sa_principal: None,
            session_key: Some("r8".into()),
            scope: None,
            cred: None,
        };
        assert_eq!(
            crate::tenancy::create_org_db(
                &mut db,
                &owner,
                os_cloud_iam::tenancy::CreateOrgReq {
                    slug: "r8org".into(),
                    display_name: "R8 Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        let mk_sr = |db: &mut Db, slug: &str, vol: Option<&str>, backing: &str, img: Option<&str>| {
            let id = format!("sr:r8org:default:{slug}");
            let tenant = vol.map(|_| "org-r8org");
            db.run(
                "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
                 VALUES(?, 'org:r8org', 'ns:r8org:default', ?, ?, ?, ?, ?, ?, '{}', 802, ?, 'ready', 'gen-1', NULL, ?, 1)",
                vec![
                    text(&id),
                    text(slug),
                    text(slug),
                    text(backing),
                    tenant.into(),
                    vol.into(),
                    img.into(),
                    int(now),
                    text(&"cd".repeat(48)),
                ],
            );
            crate::tenancy::get_sysroot_by_id(db, &id).unwrap()
        };
        let _sr_v1 = mk_sr(&mut db, "v1", Some("sr_r8org_default_v1"), "cowfs", None);
        let sr_v2 = mk_sr(&mut db, "v2", Some("sr_r8org_default_v2"), "cowfs", None);
        let sr_esp = mk_sr(&mut db, "esp", Some("sr_r8org_default_esp"), "cowfs", None);
        let dig = "aa".repeat(32);
        let sr_oci = mk_sr(
            &mut db,
            "oci-root",
            None,
            "oci",
            Some(&format!("r8org/app@sha256:{dig}")),
        );

        let seed_cred = |db: &mut Db, raw_tok: &str, scope: &RemoteScope, provenance_v2: bool| {
            let hash = auth::token_hash(raw_tok);
            let mut stamped = scope.clone();
            crate::iam::stamp_epoch(db, &mut stamped).unwrap();
            let mut placement = json!({
                "kind": "browser",
                "instance_id": "inst-r8",
                "cgroup": "/user",
                "scope": stamped,
            });
            if provenance_v2 {
                placement["pin_provenance_v2"] = json!(true);
            }
            db.run(
                "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
                 VALUES(?, 'session.r8', 0, 802, 802, '[802]', 18, ?, 'owner-r8', ?, ?, NULL, 1)",
                vec![
                    text(&hash),
                    int(now),
                    int(now + 3600),
                    text(&placement.to_string()),
                ],
            );
            hash
        };

        // 1. R7-H4 (AUTHORITY): pull-check HTTP 200 responses include `holder_readability_checked: true`
        // for both PAT and session bearer credentials.
        let mut pat_scope = RemoteScope {
            org_id: Some("org:r8org".into()),
            registry_pull: true,
            registry_repos: vec!["r8org/other".into()],
            ..Default::default()
        };
        crate::iam::stamp_epoch(&db, &mut pat_scope).unwrap();
        let pat_resp = crate::api::create_pat_db(
            &mut db,
            802,
            os_cloud_iam::identity::CreatePatReq {
                label: "r8-pull".into(),
                ttl_secs: Some(3600),
                scope: Some(pat_scope),
            },
        );
        assert_eq!(pat_resp.status, 201);
        let pat_hash = auth::token_hash(pat_resp.body["token"].as_str().unwrap());
        let pat_chk = check_registry_bearer_digest_db_with_pin(
            &db,
            802,
            "org-r8org",
            Some("pat"),
            Some(&pat_hash),
            Some("r8org/other"),
            Some(&dig),
            &[],
            false,
            false,
            None,
        );
        assert_eq!(pat_chk.status, 200);
        assert_eq!(pat_chk.body["holder_readability_checked"], json!(true));

        let sess_pull_hash = seed_cred(
            &mut db,
            "tok-sess-pull",
            &RemoteScope {
                org_id: Some("org:r8org".into()),
                registry_pull: true,
                registry_repos: vec!["r8org/other".into()],
                ..Default::default()
            },
            true,
        );
        let sess_chk = check_registry_bearer_digest_db_with_pin(
            &db,
            802,
            "org-r8org",
            Some("session.r8"),
            Some(&sess_pull_hash),
            Some("r8org/other"),
            Some(&dig),
            &[],
            false,
            false,
            None,
        );
        assert_eq!(sess_chk.status, 200);
        assert_eq!(sess_chk.body["holder_readability_checked"], json!(true));

        // 2. R7-H6: Derived single-repo or transport-only (`net`/`overlay`) child with
        // `volume_pin_restricted == true` MUST NOT read/write/patch/delete sibling sysroots!
        let parent_hash = seed_cred(
            &mut db,
            "tok-parent-v1",
            &RemoteScope {
                org_id: Some("org:r8org".into()),
                volumes: true,
                volume_ids: vec!["sr_r8org_default_v1".into()],
                cloud_fs: true,
                registry_pull: true,
                registry_repos: vec!["r8org/*".into()],
                ..Default::default()
            },
            true,
        );
        let (r_drv, committed) = derive_service_cred_core(
            &mut db,
            &DeriveAsked {
                ns: "session.r8".into(),
                instance_id: "inst-r8".into(),
                parent_hash: parent_hash.clone(),
                new_hash: "c-r8-reg".into(),
                scope: RemoteScope {
                    volumes: false,
                    registry_pull: true,
                    registry_repos: vec!["r8org/app".into()],
                    ..Default::default()
                },
                cloud_access: false,
                umask: None,
                cgroup: None,
                revoke_parent: false,
                requested_expires: None,
            },
            now,
        );
        assert!(committed && r_drv.status == 200);
        let reg_child = db.credential_of("c-r8-reg", "session.r8").unwrap();
        assert!(reg_child.has_pin_provenance_v2());
        assert!(reg_child.volume_pin_restricted());
        let reg_caller = crate::tenancy::ApiCaller {
            uid: 802,
            username: "r8user".into(),
            sa_principal: None,
            session_key: None,
            scope: reg_child.scope(),
            cred: Some(reg_child),
        };
        assert!(!reg_caller.includes_sysroot_read(&sr_v2));
        assert!(!reg_caller.includes_sysroot_write(&sr_v2));
        assert!(!reg_caller.includes_sysroot_write(&sr_oci));
        assert!(
            reg_caller.includes_sysroot_read(&sr_oci),
            "exact-repo digest OCI claim read discovery must stay allowed for oci_bridge"
        );
        assert_eq!(
            crate::tenancy::prepare_sysroot_delete_db(&mut db, &reg_caller, "r8org", "default", "v2")
                .status,
            403
        );
        assert_eq!(
            crate::tenancy::prepare_sysroot_delete_db(
                &mut db, &reg_caller, "r8org", "default", "oci-root"
            )
            .status,
            403
        );
        assert_eq!(
            crate::iam::require_iam(
                &db,
                "org:r8org",
                "r8org",
                &sr_v2.id,
                &reg_caller,
                "sysroot.roots.mount_rw",
                true
            )
            .unwrap_err()
            .status,
            403
        );
        assert!(!reg_caller.includes_resource(
            "org:r8org",
            Some("ns:r8org:default"),
            Some(&sr_v2.id),
            Some("sr_r8org_default_v2")
        ));

        // 3. R7-H7: Legacy pre-R7 credential lacking `pin_provenance_v2` fails closed:
        // `volume_pin_restricted() == true`, companion-RO denied, derive rejected, renewal revokes.
        let companion_scope = RemoteScope {
            org_id: Some("org:r8org".into()),
            sysroot_id: Some(sr_oci.id.clone()),
            volumes: true,
            volumes_ro: true,
            volume_ids: vec![sr_esp.volume_id.clone().unwrap()],
            ..Default::default()
        };
        let legacy_hash = seed_cred(&mut db, "tok-legacy-comp", &companion_scope, false);
        let v2_comp_tok = "tok-v2-comp";
        let _v2_hash = seed_cred(&mut db, v2_comp_tok, &companion_scope, true);
        let legacy_cred = db.credential_of(&legacy_hash, "session.r8").unwrap();
        let v2_cred = db.credential_of(&_v2_hash, "session.r8").unwrap();
        assert!(!legacy_cred.has_pin_provenance_v2());
        assert!(legacy_cred.volume_pin_restricted());
        assert!(v2_cred.has_pin_provenance_v2());
        assert!(!v2_cred.volume_pin_restricted());
        let legacy_caller = crate::tenancy::ApiCaller {
            uid: 802,
            username: "r8user".into(),
            sa_principal: None,
            session_key: None,
            scope: legacy_cred.scope(),
            cred: Some(legacy_cred),
        };
        let v2_caller = crate::tenancy::ApiCaller {
            uid: 802,
            username: "r8user".into(),
            sa_principal: None,
            session_key: None,
            scope: v2_cred.scope(),
            cred: Some(v2_cred),
        };
        assert!(!legacy_caller.allows_companion_ro());
        assert!(legacy_caller.has_narrow_resource_pin());
        assert!(!legacy_caller.includes_sysroot_write(&sr_v2));
        assert!(v2_caller.allows_companion_ro());
        // Legacy pre-R7 browser cred with erased empty `volume_ids: []` and `cloud_fs: true`
        // is also forced `volume_pin_restricted() == true` and blocked from sibling sysroots!
        let legacy_erased_hash = seed_cred(
            &mut db,
            "tok-legacy-erased",
            &RemoteScope {
                org_id: Some("org:r8org".into()),
                cloud_fs: true,
                volumes: false,
                ..Default::default()
            },
            false,
        );
        let legacy_erased = db.credential_of(&legacy_erased_hash, "session.r8").unwrap();
        assert!(legacy_erased.volume_pin_restricted());
        let legacy_erased_caller = crate::tenancy::ApiCaller {
            uid: 802,
            username: "r8user".into(),
            sa_principal: None,
            session_key: None,
            scope: legacy_erased.scope(),
            cred: Some(legacy_erased),
        };
        assert!(legacy_erased_caller.has_narrow_resource_pin());
        assert!(!legacy_erased_caller.includes_sysroot_read(&sr_v2));
        assert!(!legacy_erased_caller.includes_sysroot_write(&sr_v2));
        assert_eq!(
            crate::tenancy::prepare_sysroot_delete_db(
                &mut db,
                &legacy_erased_caller,
                "r8org",
                "default",
                "v2",
            )
            .status,
            403
        );
        assert_eq!(
            resolve_verified_volume_grant_db(
                &db,
                "tok-legacy-comp",
                false,
                "",
                Some(802),
                Some("inst-r8"),
                Some("org-r8org"),
                Some("sr_r8org_default_esp"),
                false,
                None,
            )
            .unwrap_err(),
            VerifyVolumeErr::Forbidden,
            "R7-H7: legacy cred without pin_provenance_v2 must be denied companion-RO elevation"
        );
        let (leg_drv, _) = derive_service_cred_core(
            &mut db,
            &DeriveAsked {
                ns: "session.r8".into(),
                instance_id: "inst-r8".into(),
                parent_hash: legacy_hash.clone(),
                new_hash: "c-laundered".into(),
                scope: companion_scope,
                cloud_access: false,
                umask: None,
                cgroup: None,
                revoke_parent: false,
                requested_expires: None,
            },
            now,
        );
        assert_eq!(leg_drv.status, 403, "R7-H7: legacy cred cannot derive new v2 child");
        let (renew_reply, _) =
            renew_service_creds_in_db(&mut db, "session.r8", std::slice::from_ref(&legacy_hash), now);
        assert_eq!(renew_reply.body["revoked"], json!([legacy_hash]));
        assert!(db.credential_of(&legacy_hash, "session.r8").is_none());
        let (renew_v2, _) =
            renew_service_creds_in_db(&mut db, "session.r8", std::slice::from_ref(&_v2_hash), now);
        assert_eq!(renew_v2.body["revoked"], json!([]));
        assert!(db.credential_of(&_v2_hash, "session.r8").is_some());
        let _ = v2_comp_tok;

        // 4. R7-H8: Post-drain `verify-volume` & `volume-members-keys` rebuild fresh grants from
        // live post-drain DB state (downgraded `can_write`, rotated `volume_generation`, tenant check).
        let (pre_grant, _) = resolve_verified_volume_grant_db(
            &db,
            "tok-parent-v1",
            false,
            "",
            Some(802),
            Some("inst-r8"),
            Some("org-r8org"),
            Some("sr_r8org_default_v1"),
            true,
            None,
        )
        .unwrap();
        assert!(pre_grant.grant.can_write);
        assert_eq!(pre_grant.grant.volume_generation.as_deref(), Some("gen-1"));
        assert!(pre_grant.iam_allowed_kids.is_some());
        // Simulate concurrent write downgrade (viewer role) + volume generation bump during drain.
        db.run(
            "UPDATE org_members SET role = 'viewer' WHERE org_id = 'org:r8org' AND uid = 802",
            vec![],
        );
        db.run(
            "UPDATE sysroots SET generation = 'gen-2' WHERE id = 'sr:r8org:default:v1'",
            vec![],
        );
        let post_grant = resolve_verified_volume_grant_post_drain_db(
            &db,
            "org-r8org",
            "tok-parent-v1",
            false,
            "",
            Some(802),
            Some("inst-r8"),
            Some("org-r8org"),
            Some("sr_r8org_default_v1"),
            true,
            None,
        )
        .unwrap();
        assert!(post_grant.grant.can_read);
        assert!(
            !post_grant.grant.can_write,
            "R7-H8: post-drain grant must reflect write downgrade"
        );
        assert!(post_grant.grant.scope.volumes_ro);
        assert!(post_grant.iam_allowed_kids.is_none());
        assert_eq!(
            post_grant.grant.volume_generation.as_deref(),
            Some("gen-2"),
            "R7-H8: post-drain grant must reflect fresh volume_generation"
        );
        assert_eq!(
            resolve_verified_volume_grant_post_drain_db(
                &db,
                "org-other",
                "tok-parent-v1",
                false,
                "",
                Some(802),
                Some("inst-r8"),
                Some("org-r8org"),
                Some("sr_r8org_default_v1"),
                false,
                None,
            )
            .unwrap_err(),
            VerifyVolumeErr::Forbidden
        );
        let post_dir = resolve_volume_member_keys_post_drain_db(
            &db,
            "org-r8org",
            "tok-parent-v1",
            false,
            "",
            Some(802),
            Some("inst-r8"),
            Some("org-r8org"),
            "sr_r8org_default_v1",
            None,
        )
        .unwrap();
        assert_eq!(post_dir.tenant, "org-r8org");
        // Removing membership during drain denies post-drain `volume-members-keys`!
        db.run(
            "DELETE FROM org_members WHERE org_id = 'org:r8org' AND uid = 802",
            vec![],
        );
        assert_eq!(
            resolve_volume_member_keys_post_drain_db(
                &db,
                "org-r8org",
                "tok-parent-v1",
                false,
                "",
                Some(802),
                Some("inst-r8"),
                Some("org-r8org"),
                "sr_r8org_default_v1",
                None,
            )
            .unwrap_err(),
            VerifyVolumeErr::Forbidden
        );
    }
}
