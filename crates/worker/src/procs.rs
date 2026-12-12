//! Narrowed `Machine` Durable Object SQLite store (`MACHINE_SCHEMA_VERSION = 5`).
//!
//! Holds ONLY:
//! - `instances`: active remote-attached instance leases and host-proof fences (one live host per `instance_id`)
//! - `service_tokens`: active remote service credentials bound to `(ns, instance_id)`
//! - `pending_revocations`: durable revocation queue flushed to `OsAuthority` `/internal/revoke`
//! - `io_quotas`: server-side per-credential remote `io.max` accounting & pacing state
//! - `net_tickets` & `net_streams`: single-use outbound stream tickets and active stream quotas (`#86`)
//!
//! Retired process, PID-lending, signal, seat, terminal, init-owner, login-session, and
//! process-memory tables have been removed cleanly (Contract §2.12 — no legacy `ALTER TABLE`
//! migrations).
use crate::auth;
use crate::db::{Db, int, text};
use abi::auth_v2::{INSTANCE_LEASE_SECONDS, RemoteScope};
use abi::{Errno, Error};
use serde::Deserialize;
use worker::SqlStorageValue;

/// Independent schema version for `Machine` DO (decoupled from `OsAuthority` `SCHEMA_VERSION = "11"`).
pub const MACHINE_SCHEMA_VERSION: u32 = 5;

/// Server-side hard remote I/O ceiling per cgroup bucket (128 MiB/s) that clients can never
/// exceed or clear to unlimited. Client-requested `io.max` rates below this floor are respected.
pub const SERVER_IO_CEILING_BPS: u64 = 128 * 1024 * 1024;

/// Clamp a client-supplied optional rate against the server ceiling floor.
pub fn effective_server_io_rate(client_min_rate: Option<u64>) -> u64 {
    match client_min_rate {
        Some(r) => r.min(SERVER_IO_CEILING_BPS),
        None => SERVER_IO_CEILING_BPS,
    }
}

fn min_opt_rate(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

impl crate::db::Db {
    /// Process/credential namespace for a browser session or guest cookie.
    /// When a signed-in `os_session` cookie is present, prefer `session.<key>` over any
    /// residual `os_guest` cookie so authenticated service credentials consistently live
    /// under a session-bound namespace (`cred_ns_alive` verified against `sessions`).
    pub fn namespace(key: Option<&str>, guest: Option<&str>) -> String {
        key.map(|key| format!("session.{key}"))
            .or_else(|| guest.map(str::to_string))
            .unwrap_or_else(|| "anonymous".into())
    }
}

/// Maximum attached instances per namespace.
pub const INSTANCES_MAX: usize = 64;

/// Maximum active remote service tokens per namespace.
pub const SERVICE_TOKENS_MAX: usize = 512;

const SCHEMA: &[&str] = &[
    "CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    "CREATE TABLE instances(instance_id TEXT PRIMARY KEY, ns TEXT NOT NULL, host TEXT NOT NULL, host_proof_hash TEXT NOT NULL, host_epoch INTEGER NOT NULL, expires INTEGER NOT NULL, updated INTEGER NOT NULL)",
    "CREATE INDEX instances_ns ON instances(ns, expires)",
    "CREATE TABLE service_tokens(token_hash TEXT PRIMARY KEY, ns TEXT NOT NULL, instance_id TEXT NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, lineage TEXT NOT NULL, cgroup TEXT NOT NULL, scope TEXT NOT NULL, cloud_access INTEGER NOT NULL, expires INTEGER NOT NULL)",
    "CREATE INDEX service_tokens_instance ON service_tokens(ns, instance_id)",
    "CREATE TABLE pending_revocations(token_hash TEXT PRIMARY KEY, ns TEXT NOT NULL, created INTEGER NOT NULL)",
    "CREATE TABLE io_receipts(token_hash TEXT NOT NULL,batch_id TEXT NOT NULL,direction INTEGER NOT NULL,bytes INTEGER NOT NULL,deadline INTEGER NOT NULL,PRIMARY KEY(token_hash,batch_id))",
    "CREATE TRIGGER forget_io_receipts AFTER DELETE ON service_tokens BEGIN DELETE FROM io_receipts WHERE token_hash=OLD.token_hash; END",
    "CREATE TABLE io_quotas(token_hash TEXT PRIMARY KEY, ns TEXT NOT NULL, instance_id TEXT NOT NULL, cgroup TEXT NOT NULL, rbps INTEGER, wbps INTEGER)",
    "CREATE INDEX io_quotas_bucket ON io_quotas(ns, instance_id, cgroup)",
    "CREATE TABLE io_buckets(ns TEXT NOT NULL, instance_id TEXT NOT NULL, cgroup TEXT NOT NULL, read_end INTEGER NOT NULL DEFAULT 0, write_end INTEGER NOT NULL DEFAULT 0, read_bytes INTEGER NOT NULL DEFAULT 0, write_bytes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ns, instance_id, cgroup))",
    "CREATE TABLE net_tickets(ticket_hash TEXT PRIMARY KEY, stream_id TEXT NOT NULL, ns TEXT NOT NULL, instance_id TEXT NOT NULL, token_hash TEXT NOT NULL, uid INTEGER NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, tls TEXT NOT NULL, quota_json TEXT NOT NULL, scope_json TEXT NOT NULL, expires INTEGER NOT NULL)",
    "CREATE INDEX net_tickets_owner ON net_tickets(ns, instance_id, token_hash)",
    "CREATE TABLE net_streams(stream_id TEXT PRIMARY KEY, ns TEXT NOT NULL, instance_id TEXT NOT NULL, token_hash TEXT NOT NULL, uid INTEGER NOT NULL, bytes_sent INTEGER NOT NULL DEFAULT 0, bytes_received INTEGER NOT NULL DEFAULT 0, max_bytes INTEGER NOT NULL, expires INTEGER NOT NULL)",
    "CREATE INDEX net_streams_owner ON net_streams(ns, instance_id, token_hash)",
];

/// Initialize a new Machine. An incompatible store must remain available for recovery.
pub fn create(db: &mut Db) -> Result<(), Error> {
    #[derive(Deserialize)]
    struct Name {
        name: String,
    }
    let objects = db.rows::<Name>("SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB '__miniflare_*'", vec![]);
    let expected = MACHINE_SCHEMA_VERSION.to_string();
    if objects.is_empty() {
        for &stmt in SCHEMA {
            db.run(stmt, vec![]);
        }
        db.set_meta("machine_schema", &expected);
        return Ok(());
    }
    if objects.iter().any(|o| o.name == "meta") {
        let cols = db.rows::<Name>(
            "SELECT name FROM pragma_table_info('meta') WHERE name IN ('k','v')",
            vec![],
        );
        if cols.len() == 2 && db.meta("machine_schema").as_deref() == Some(expected.as_str()) {
            return Ok(());
        }
    }
    Err(Error::because(
        Errno::EPROTONOSUPPORT,
        "incompatible Machine schema",
    ))
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub struct InstanceRow {
    pub instance_id: String,
    pub ns: String,
    pub host: String,
    pub host_proof_hash: String,
    pub host_epoch: u64,
    pub expires: u64,
    pub updated: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub struct ServiceTokenRow {
    pub token_hash: String,
    pub ns: String,
    pub instance_id: String,
    pub uid: u32,
    pub gid: u32,
    pub lineage: String,
    pub cgroup: String,
    pub scope: String,
    pub cloud_access: u8,
    pub expires: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PendingRevocation {
    pub token_hash: String,
    pub ns: String,
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub struct IoQuotaRow {
    pub token_hash: String,
    pub ns: String,
    pub instance_id: String,
    pub cgroup: String,
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub struct IoBucketRow {
    pub ns: String,
    pub instance_id: String,
    pub cgroup: String,
    pub read_end: u64,
    pub write_end: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Identity of one remote I/O pacing bucket: `(ns, instance_id, cgroup)`.
#[derive(Clone, Copy, Debug)]
struct IoBucketKey<'a> {
    ns: &'a str,
    instance_id: &'a str,
    cgroup: &'a str,
}

#[derive(Deserialize)]
struct MinRatesRow {
    min_rbps: Option<u64>,
    min_wbps: Option<u64>,
}

#[derive(Deserialize)]
struct CountRow {
    n: usize,
}

#[derive(Deserialize)]
struct MinRow {
    min_exp: Option<u64>,
}

impl Db {
    /// Attach or renew an instance lease with strict single-host `host_proof` fencing.
    /// Presenting a mismatched or stale `host_proof` for a live `instance_id` fails closed
    /// with `ESTALE` (same namespace) or `EACCES` (cross-namespace).
    pub fn attach_instance(
        &mut self,
        ns: &str,
        instance_id: &str,
        host: &str,
        host_proof: &str,
        now: u64,
    ) -> Result<InstanceRow, Error> {
        let proof_hash = auth::token_hash(host_proof);
        let expires = now.saturating_add(INSTANCE_LEASE_SECONDS);
        if let Some(existing) = self
            .rows::<InstanceRow>(
                "SELECT * FROM instances WHERE instance_id = ?",
                vec![text(instance_id)],
            )
            .pop()
        {
            if existing.expires > now {
                if existing.ns != ns {
                    return Err(Error::because(
                        Errno::EACCES,
                        "instance_id is bound to another session",
                    ));
                }
                if existing.host_proof_hash != proof_hash {
                    return Err(Error::because(
                        Errno::ESTALE,
                        "instance_id is fenced to another live host",
                    ));
                }
                self.run(
                    "UPDATE instances SET host = ?, expires = ?, updated = ? WHERE instance_id = ?",
                    vec![text(host), int(expires), int(now), text(instance_id)],
                );
                return Ok(InstanceRow {
                    host: host.to_string(),
                    expires,
                    updated: now,
                    ..existing
                });
            }
            // Expired previous host: queue all of its tokens for revocation before taking over.
            self.queue_instance_revocations(&existing.ns, instance_id, now);
            let next_epoch = existing.host_epoch.saturating_add(1);
            self.run(
                "UPDATE instances SET ns = ?, host = ?, host_proof_hash = ?, host_epoch = ?, expires = ?, updated = ? WHERE instance_id = ?",
                vec![
                    text(ns),
                    text(host),
                    text(&proof_hash),
                    int(next_epoch),
                    int(expires),
                    int(now),
                    text(instance_id),
                ],
            );
            return Ok(InstanceRow {
                instance_id: instance_id.to_string(),
                ns: ns.to_string(),
                host: host.to_string(),
                host_proof_hash: proof_hash,
                host_epoch: next_epoch,
                expires,
                updated: now,
            });
        }

        let count = self
            .rows::<CountRow>(
                "SELECT COUNT(*) AS n FROM instances WHERE ns = ? AND expires > ?",
                vec![text(ns), int(now)],
            )
            .pop()
            .map_or(0, |r| r.n);
        if count >= INSTANCES_MAX {
            return Err(Errno::ENOSPC.into());
        }
        self.run(
            "INSERT INTO instances(instance_id, ns, host, host_proof_hash, host_epoch, expires, updated) VALUES(?, ?, ?, ?, 1, ?, ?)",
            vec![
                text(instance_id),
                text(ns),
                text(host),
                text(&proof_hash),
                int(expires),
                int(now),
            ],
        );
        Ok(InstanceRow {
            instance_id: instance_id.to_string(),
            ns: ns.to_string(),
            host: host.to_string(),
            host_proof_hash: proof_hash,
            host_epoch: 1,
            expires,
            updated: now,
        })
    }

    /// Verify that `(ns, instance_id, host_proof)` names a currently live, fenced host.
    pub fn verify_instance(
        &self,
        ns: &str,
        instance_id: &str,
        host_proof: &str,
        now: u64,
    ) -> Result<InstanceRow, Error> {
        let row = self
            .rows::<InstanceRow>(
                "SELECT * FROM instances WHERE instance_id = ?",
                vec![text(instance_id)],
            )
            .pop()
            .ok_or_else(|| Error::because(Errno::EACCES, "unknown or detached instance"))?;
        if row.ns != ns {
            return Err(Error::because(
                Errno::EACCES,
                "instance_id does not belong to this session",
            ));
        }
        if row.expires <= now {
            return Err(Error::because(Errno::ESTALE, "instance lease expired"));
        }
        if row.host_proof_hash != auth::token_hash(host_proof) {
            return Err(Error::because(
                Errno::EACCES,
                "forged or stale host_proof for instance",
            ));
        }
        Ok(row)
    }

    pub fn active_service_token_count(&self, ns: &str, now: u64) -> usize {
        self.rows::<CountRow>(
            "SELECT COUNT(*) AS n FROM service_tokens WHERE ns = ? AND expires > ?",
            vec![text(ns), int(now)],
        )
        .pop()
        .map_or(0, |r| r.n)
    }

    pub fn queue_orphan_revocation(&mut self, ns: &str, token_hash: &str, now: u64) {
        self.run(
            "INSERT OR IGNORE INTO pending_revocations(token_hash, ns, created) VALUES(?, ?, ?)",
            vec![text(token_hash), text(ns), int(now)],
        );
    }

    /// Record a freshly minted or derived remote service credential bound to `(ns, instance_id)`
    /// and atomically initialize its `io_quotas` entry & cgroup pacing bucket (zero unthrottled window).
    #[allow(clippy::too_many_arguments)]
    pub fn record_service_token(
        &mut self,
        ns: &str,
        instance_id: &str,
        raw_token: &str,
        uid: u32,
        gid: u32,
        lineage: &str,
        cgroup: &str,
        scope: &RemoteScope,
        cloud_access: bool,
        expires: u64,
        rbps: Option<u64>,
        wbps: Option<u64>,
        now: u64,
    ) -> Result<String, Error> {
        if self.active_service_token_count(ns, now) >= SERVICE_TOKENS_MAX {
            return Err(Errno::ENOSPC.into());
        }
        let hash = auth::token_hash(raw_token);
        let scope_json = serde_json::to_string(scope).map_err(|_| Errno::EIO)?;
        self.run(
            "INSERT OR REPLACE INTO service_tokens(token_hash, ns, instance_id, uid, gid, lineage, cgroup, scope, cloud_access, expires) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                text(&hash),
                text(ns),
                text(instance_id),
                int(uid),
                int(gid),
                text(lineage),
                text(cgroup),
                text(&scope_json),
                int(u8::from(cloud_access)),
                int(expires),
            ],
        );
        let rbps_val = rbps.map_or(SqlStorageValue::Null, int);
        let wbps_val = wbps.map_or(SqlStorageValue::Null, int);
        self.run(
            "INSERT INTO io_quotas(token_hash, ns, instance_id, cgroup, rbps, wbps) VALUES(?, ?, ?, ?, ?, ?) \
             ON CONFLICT(token_hash) DO UPDATE SET cgroup = excluded.cgroup, rbps = excluded.rbps, wbps = excluded.wbps",
            vec![
                text(&hash),
                text(ns),
                text(instance_id),
                text(cgroup),
                rbps_val,
                wbps_val,
            ],
        );
        self.run(
            "INSERT OR IGNORE INTO io_buckets(ns, instance_id, cgroup) VALUES(?, ?, ?)",
            vec![text(ns), text(instance_id), text(cgroup)],
        );
        Ok(hash)
    }

    pub fn service_token_for_instance(
        &self,
        ns: &str,
        instance_id: &str,
        raw_token: &str,
        now: u64,
    ) -> Option<ServiceTokenRow> {
        let hash = auth::token_hash(raw_token);
        self.rows::<ServiceTokenRow>(
            "SELECT * FROM service_tokens WHERE token_hash = ? AND ns = ? AND instance_id = ? AND expires > ?",
            vec![text(&hash), text(ns), text(instance_id), int(now)],
        )
        .pop()
    }

    pub fn service_token_by_raw(
        &self,
        ns: &str,
        raw_token: &str,
        now: u64,
    ) -> Option<ServiceTokenRow> {
        let hash = auth::token_hash(raw_token);
        self.service_token_by_hash(ns, &hash, now)
    }

    pub fn service_token_by_hash(&self, ns: &str, hash: &str, now: u64) -> Option<ServiceTokenRow> {
        self.rows::<ServiceTokenRow>(
            "SELECT * FROM service_tokens WHERE token_hash = ? AND ns = ? AND expires > ?",
            vec![text(hash), text(ns), int(now)],
        )
        .pop()
    }

    /// Verify `(ns, instance_id, host_proof)` and collect `(raw, hash)` pairs for tokens currently
    /// owned by this instance WITHOUT extending any expiry before `OsAuthority` confirms renewal.
    pub fn collect_owned_tokens(
        &self,
        ns: &str,
        instance_id: &str,
        host_proof: &str,
        active_tokens: &[String],
        now: u64,
    ) -> Result<Vec<(String, String)>, Error> {
        self.verify_instance(ns, instance_id, host_proof, now)?;
        let mut owned = Vec::new();
        for raw in active_tokens {
            let hash = auth::token_hash(raw);
            let exists = !self
                .rows::<ServiceTokenRow>(
                    "SELECT * FROM service_tokens WHERE token_hash = ? AND ns = ? AND instance_id = ? AND expires > ?",
                    vec![text(&hash), text(ns), text(instance_id), int(now)],
                )
                .is_empty();
            if exists {
                owned.push((raw.clone(), hash));
            }
        }
        Ok(owned)
    }

    /// Commit an instance lease & token renewal ONLY AFTER `OsAuthority` confirmed live tokens
    /// and their clamped expiration deadlines.
    pub fn commit_instance_renewal(
        &mut self,
        ns: &str,
        instance_id: &str,
        host_proof: &str,
        live_deadlines: &[(String, u64)],
        dead_hashes: &[String],
        now: u64,
    ) -> Result<(), Error> {
        self.verify_instance(ns, instance_id, host_proof, now)?;
        let inst_expires = now.saturating_add(INSTANCE_LEASE_SECONDS);
        let max_tok_expires = now.saturating_add(abi::PROCESS_TOKEN_TTL);
        self.run(
            "UPDATE instances SET expires = ?, updated = ? WHERE instance_id = ? AND ns = ?",
            vec![int(inst_expires), int(now), text(instance_id), text(ns)],
        );
        for (hash, deadline) in live_deadlines {
            let clamped = (*deadline).min(max_tok_expires);
            if clamped <= now {
                self.drop_service_token_hash(ns, hash);
            } else {
                self.run(
                    "UPDATE service_tokens SET expires = ? WHERE token_hash = ? AND ns = ? AND instance_id = ?",
                    vec![int(clamped), text(hash), text(ns), text(instance_id)],
                );
            }
        }
        for hash in dead_hashes {
            self.drop_service_token_hash(ns, hash);
        }
        Ok(())
    }

    pub fn drop_service_token_hash(&mut self, ns: &str, token_hash: &str) {
        self.run(
            "DELETE FROM service_tokens WHERE token_hash = ? AND ns = ?",
            vec![text(token_hash), text(ns)],
        );
        self.run(
            "DELETE FROM io_quotas WHERE token_hash = ? AND ns = ?",
            vec![text(token_hash), text(ns)],
        );
        self.run(
            "DELETE FROM net_tickets WHERE token_hash = ? AND ns = ?",
            vec![text(token_hash), text(ns)],
        );
        self.run(
            "DELETE FROM net_streams WHERE token_hash = ? AND ns = ?",
            vec![text(token_hash), text(ns)],
        );
    }

    /// Queue explicit token revocations owned by `(ns, instance_id)` into `pending_revocations`.
    pub fn queue_token_revocations(
        &mut self,
        ns: &str,
        instance_id: &str,
        raw_tokens: &[String],
        now: u64,
    ) -> usize {
        let mut count = 0usize;
        for raw in raw_tokens {
            let hash = auth::token_hash(raw);
            let deleted = self.rows::<ServiceTokenRow>(
                "DELETE FROM service_tokens WHERE token_hash = ? AND ns = ? AND instance_id = ? RETURNING *",
                vec![text(&hash), text(ns), text(instance_id)],
            );
            if !deleted.is_empty() {
                count += 1;
                self.run(
                    "DELETE FROM io_quotas WHERE token_hash = ? AND ns = ?",
                    vec![text(&hash), text(ns)],
                );
                self.run(
                    "DELETE FROM net_tickets WHERE token_hash = ? AND ns = ?",
                    vec![text(&hash), text(ns)],
                );
                self.run(
                    "DELETE FROM net_streams WHERE token_hash = ? AND ns = ?",
                    vec![text(&hash), text(ns)],
                );
                self.run(
                    "INSERT OR IGNORE INTO pending_revocations(token_hash, ns, created) VALUES(?, ?, ?)",
                    vec![text(&hash), text(ns), int(now)],
                );
            }
        }
        count
    }

    /// Queue revocation of EVERY token belonging to `(ns, instance_id)` (used on detach & host-loss expiry).
    pub fn queue_instance_revocations(&mut self, ns: &str, instance_id: &str, now: u64) -> usize {
        let rows = self.rows::<ServiceTokenRow>(
            "DELETE FROM service_tokens WHERE ns = ? AND instance_id = ? RETURNING *",
            vec![text(ns), text(instance_id)],
        );
        let count = rows.len();
        for row in rows {
            self.run(
                "INSERT OR IGNORE INTO pending_revocations(token_hash, ns, created) VALUES(?, ?, ?)",
                vec![text(&row.token_hash), text(&row.ns), int(now)],
            );
        }
        self.run(
            "DELETE FROM io_quotas WHERE ns = ? AND instance_id = ?",
            vec![text(ns), text(instance_id)],
        );
        self.run(
            "DELETE FROM io_buckets WHERE ns = ? AND instance_id = ?",
            vec![text(ns), text(instance_id)],
        );
        self.run(
            "DELETE FROM net_tickets WHERE ns = ? AND instance_id = ?",
            vec![text(ns), text(instance_id)],
        );
        self.run(
            "DELETE FROM net_streams WHERE ns = ? AND instance_id = ?",
            vec![text(ns), text(instance_id)],
        );
        count
    }

    pub fn detach_instance(
        &mut self,
        ns: &str,
        instance_id: &str,
        host_proof: &str,
        now: u64,
    ) -> Result<usize, Error> {
        self.verify_instance(ns, instance_id, host_proof, now)?;
        let revoked = self.queue_instance_revocations(ns, instance_id, now);
        self.run(
            "DELETE FROM instances WHERE instance_id = ? AND ns = ?",
            vec![text(instance_id), text(ns)],
        );
        Ok(revoked)
    }

    /// Immediately purge an entire `node.<enrollment_id>` namespace (instances, tokens,
    /// quotas, and pacing buckets) upon explicit `RevokeNode`.
    pub fn revoke_node_namespace(&mut self, ns: &str) -> usize {
        let rows = self.rows::<ServiceTokenRow>(
            "DELETE FROM service_tokens WHERE ns = ? RETURNING *",
            vec![text(ns)],
        );
        let count = rows.len();
        self.run("DELETE FROM instances WHERE ns = ?", vec![text(ns)]);
        self.run("DELETE FROM io_quotas WHERE ns = ?", vec![text(ns)]);
        self.run("DELETE FROM io_buckets WHERE ns = ?", vec![text(ns)]);
        self.run("DELETE FROM net_tickets WHERE ns = ?", vec![text(ns)]);
        self.run("DELETE FROM net_streams WHERE ns = ?", vec![text(ns)]);
        self.run(
            "DELETE FROM pending_revocations WHERE ns = ?",
            vec![text(ns)],
        );
        count
    }

    /// Expire lost hosts & stale tokens, queueing their tokens into `pending_revocations`.
    pub fn expire_machine_leases(&mut self, now: u64) -> usize {
        let expired_instances = self.rows::<InstanceRow>(
            "DELETE FROM instances WHERE expires <= ? RETURNING *",
            vec![int(now)],
        );
        let mut count = 0usize;
        for inst in expired_instances {
            count += self.queue_instance_revocations(&inst.ns, &inst.instance_id, now);
        }
        let expired_tokens = self.rows::<ServiceTokenRow>(
            "DELETE FROM service_tokens WHERE expires <= ? RETURNING *",
            vec![int(now)],
        );
        for tok in expired_tokens {
            count += 1;
            self.run(
                "DELETE FROM io_quotas WHERE token_hash = ? AND ns = ?",
                vec![text(&tok.token_hash), text(&tok.ns)],
            );
            self.run(
                "DELETE FROM net_tickets WHERE token_hash = ? AND ns = ?",
                vec![text(&tok.token_hash), text(&tok.ns)],
            );
            self.run(
                "DELETE FROM net_streams WHERE token_hash = ? AND ns = ?",
                vec![text(&tok.token_hash), text(&tok.ns)],
            );
            self.run(
                "INSERT OR IGNORE INTO pending_revocations(token_hash, ns, created) VALUES(?, ?, ?)",
                vec![text(&tok.token_hash), text(&tok.ns), int(now)],
            );
        }
        self.run("DELETE FROM net_tickets WHERE expires <= ?", vec![int(now)]);
        self.run("DELETE FROM net_streams WHERE expires <= ?", vec![int(now)]);
        count
    }

    fn carry_bucket_debt(
        &mut self,
        ns: &str,
        instance_id: &str,
        from_cgroup: &str,
        to_cgroup: &str,
    ) {
        self.run(
            "INSERT OR IGNORE INTO io_buckets(ns, instance_id, cgroup) VALUES(?, ?, ?)",
            vec![text(ns), text(instance_id), text(to_cgroup)],
        );
        if from_cgroup == to_cgroup {
            return;
        }
        if let Some(src) = self
            .rows::<IoBucketRow>(
                "SELECT * FROM io_buckets WHERE ns = ? AND instance_id = ? AND cgroup = ?",
                vec![text(ns), text(instance_id), text(from_cgroup)],
            )
            .pop()
        {
            self.run(
                "UPDATE io_buckets SET read_end = MAX(read_end, ?), write_end = MAX(write_end, ?) WHERE ns = ? AND instance_id = ? AND cgroup = ?",
                vec![
                    int(src.read_end),
                    int(src.write_end),
                    text(ns),
                    text(instance_id),
                    text(to_cgroup),
                ],
            );
        }
    }

    /// Configure or clear server-side remote `io.max` policy for a live token owned by `(ns, instance_id)`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_remote_io_quota(
        &mut self,
        ns: &str,
        instance_id: &str,
        host_proof: &str,
        raw_token: &str,
        cgroup: &str,
        rbps: Option<u64>,
        wbps: Option<u64>,
        now: u64,
    ) -> Result<(), Error> {
        self.verify_instance(ns, instance_id, host_proof, now)?;
        let tok = self
            .service_token_for_instance(ns, instance_id, raw_token, now)
            .ok_or_else(|| Error::because(Errno::EACCES, "unknown service token for instance"))?;
        let prev_cg = self
            .rows::<IoQuotaRow>(
                "SELECT * FROM io_quotas WHERE token_hash = ? AND ns = ?",
                vec![text(&tok.token_hash), text(ns)],
            )
            .pop()
            .map(|r| r.cgroup);
        let rbps_val = rbps.map_or(SqlStorageValue::Null, int);
        let wbps_val = wbps.map_or(SqlStorageValue::Null, int);
        self.run(
            "INSERT INTO io_quotas(token_hash, ns, instance_id, cgroup, rbps, wbps) VALUES(?, ?, ?, ?, ?, ?) \
             ON CONFLICT(token_hash) DO UPDATE SET cgroup = excluded.cgroup, rbps = excluded.rbps, wbps = excluded.wbps",
            vec![
                text(&tok.token_hash),
                text(ns),
                text(instance_id),
                text(cgroup),
                rbps_val,
                wbps_val,
            ],
        );
        self.carry_bucket_debt(
            ns,
            instance_id,
            prev_cg.as_deref().unwrap_or(&tok.cgroup),
            cgroup,
        );
        Ok(())
    }

    pub fn io_quota_of(&self, ns: &str, token_hash: &str) -> Option<IoQuotaRow> {
        self.rows::<IoQuotaRow>(
            "SELECT * FROM io_quotas WHERE token_hash = ? AND ns = ?",
            vec![text(token_hash), text(ns)],
        )
        .pop()
    }

    /// Atomically inherit any existing `io_quotas` policy and cgroup pacing debt from `parent_row`
    /// onto a derived token so `reexec` / `DeriveServiceCred` can never escape server-side `io.max`
    /// or reset pacing debt (even when `revoke_parent` already dropped the parent's row).
    #[allow(clippy::too_many_arguments)]
    pub fn inherit_remote_io_quota_from(
        &mut self,
        ns: &str,
        instance_id: &str,
        parent_row: Option<&IoQuotaRow>,
        new_raw: &str,
        cgroup: &str,
        override_rbps: Option<u64>,
        override_wbps: Option<u64>,
    ) {
        let new_hash = auth::token_hash(new_raw);
        let (parent_cg, eff_rbps, eff_wbps) = match parent_row {
            Some(p) => (
                p.cgroup.as_str(),
                min_opt_rate(p.rbps, override_rbps),
                min_opt_rate(p.wbps, override_wbps),
            ),
            None => (cgroup, override_rbps, override_wbps),
        };
        let rbps_val = eff_rbps.map_or(SqlStorageValue::Null, int);
        let wbps_val = eff_wbps.map_or(SqlStorageValue::Null, int);
        self.run(
            "INSERT INTO io_quotas(token_hash, ns, instance_id, cgroup, rbps, wbps) VALUES(?, ?, ?, ?, ?, ?) \
             ON CONFLICT(token_hash) DO UPDATE SET cgroup = excluded.cgroup, rbps = excluded.rbps, wbps = excluded.wbps",
            vec![
                text(&new_hash),
                text(ns),
                text(instance_id),
                text(cgroup),
                rbps_val,
                wbps_val,
            ],
        );
        self.carry_bucket_debt(ns, instance_id, parent_cg, cgroup);
    }

    fn charge_bucket(
        &mut self,
        IoBucketKey {
            ns,
            instance_id,
            cgroup,
        }: IoBucketKey<'_>,
        write: bool,
        bytes: u64,
        rate: u64,
        now_ms: u64,
    ) -> Result<u64, Error> {
        self.run(
            "INSERT OR IGNORE INTO io_buckets(ns, instance_id, cgroup) VALUES(?, ?, ?)",
            vec![text(ns), text(instance_id), text(cgroup)],
        );
        let bucket = self
            .rows::<IoBucketRow>(
                "SELECT * FROM io_buckets WHERE ns = ? AND instance_id = ? AND cgroup = ?",
                vec![text(ns), text(instance_id), text(cgroup)],
            )
            .pop()
            .ok_or(Errno::EIO)?;
        let prev = if write {
            bucket.write_end
        } else {
            bucket.read_end
        };
        let end = kernel::resource::io_deadline(now_ms, prev, Some(rate), bytes)?;
        let (col_end, col_bytes) = if write {
            ("write_end", "write_bytes")
        } else {
            ("read_end", "read_bytes")
        };
        self.run(
            &format!(
                "UPDATE io_buckets SET {col_end} = ?, {col_bytes} = {col_bytes} + ? WHERE ns = ? AND instance_id = ? AND cgroup = ?"
            ),
            vec![
                int(end),
                int(bytes),
                text(ns),
                text(instance_id),
                text(cgroup),
            ],
        );
        Ok(end)
    }

    /// Enforce server-side remote `io.max` pacing/rate limits bucketed by `(ns, instance_id, cgroup)`
    /// against the strictest limit in the bucket and the server-side ceiling floor.
    /// For `sa.*` credentials, ALSO charges a shared immutable SA billing bucket (`sa-uid:<uid>`)
    /// so minting tokens across fresh `instance_id`s can never multiply bandwidth N×.
    #[allow(clippy::too_many_arguments)]
    pub fn charge_remote_io(
        &mut self,
        ns: &str,
        token: &str,
        token_is_hash: bool,
        write: bool,
        bytes: u64,
        batch_id: Option<&str>,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<u64, Error> {
        let tok = if token_is_hash {
            self.service_token_by_hash(ns, token, now_secs)
        } else {
            self.service_token_by_raw(ns, token, now_secs)
        }
        .ok_or_else(|| Error::because(Errno::EPERM, "service token not registered or expired"))?;
        // Verify owning instance is still attached & live (host-loss enforcement!).
        let live_inst = ns.starts_with("sa.")
            || !self
                .rows::<InstanceRow>(
                    "SELECT * FROM instances WHERE instance_id = ? AND ns = ? AND expires > ?",
                    vec![text(&tok.instance_id), text(ns), int(now_secs)],
                )
                .is_empty();
        if !live_inst {
            return Err(Error::because(
                Errno::EACCES,
                "owning instance lease has expired",
            ));
        }
        if let Some(id) = batch_id {
            #[derive(Deserialize)]
            struct Receipt {
                direction: u8,
                bytes: u64,
                deadline: u64,
            }
            if !abi::auth_v2::valid_id(id) {
                return Err(Errno::EINVAL.into());
            }
            if let Some(r) = self.rows::<Receipt>("SELECT direction,bytes,deadline FROM io_receipts WHERE token_hash=? AND batch_id=?",
                vec![text(&tok.token_hash), text(id)]).pop() {
                if r.direction != u8::from(write) || r.bytes != bytes { return Err(Errno::EINVAL.into()); }
                return Ok(r.deadline.saturating_sub(now_ms));
            }
        }
        if bytes == 0 {
            return Ok(0);
        }
        let quota_cg = self
            .rows::<IoQuotaRow>(
                "SELECT * FROM io_quotas WHERE token_hash = ? AND ns = ?",
                vec![text(&tok.token_hash), text(ns)],
            )
            .pop()
            .map_or(tok.cgroup.clone(), |q| q.cgroup);
        // Aggregate the strictest client rate across ALL tokens sharing `(ns, instance_id, cgroup)`,
        // clamped by `SERVER_IO_CEILING_BPS` so clients can never bypass or multiply bandwidth N×.
        let min_rates = self
            .rows::<MinRatesRow>(
                "SELECT MIN(rbps) AS min_rbps, MIN(wbps) AS min_wbps FROM io_quotas WHERE ns = ? AND instance_id = ? AND cgroup = ?",
                vec![text(ns), text(&tok.instance_id), text(&quota_cg)],
            )
            .pop();
        let client_rate = min_rates.and_then(|r| if write { r.min_wbps } else { r.min_rbps });
        let inst_rate = effective_server_io_rate(client_rate);

        // For Service Accounts (`sa.*`), enforce a shared immutable per-SA billing ceiling bucket
        // (`sa-uid:<uid>`) across ALL tokens/instances of that SA, taking the strictest SA quota.
        let mut end = if ns.starts_with("sa.") {
            let sa_key = format!("sa-uid:{}", tok.uid);
            let sa_min_rates = self
                .rows::<MinRatesRow>(
                    "SELECT MIN(q.rbps) AS min_rbps, MIN(q.wbps) AS min_wbps \
                     FROM io_quotas q JOIN service_tokens t ON t.token_hash = q.token_hash \
                     WHERE t.ns = ? AND t.uid = ?",
                    vec![text(ns), int(tok.uid)],
                )
                .pop();
            let sa_client_rate =
                sa_min_rates.and_then(|r| if write { r.min_wbps } else { r.min_rbps });
            let sa_rate = effective_server_io_rate(min_opt_rate(sa_client_rate, client_rate));
            let sa_end = self.charge_bucket(
                IoBucketKey {
                    ns,
                    instance_id: &sa_key,
                    cgroup: "/services/sa",
                },
                write,
                bytes,
                sa_rate,
                now_ms,
            )?;
            if tok.instance_id != sa_key {
                let inst_end = self.charge_bucket(
                    IoBucketKey {
                        ns,
                        instance_id: &tok.instance_id,
                        cgroup: &quota_cg,
                    },
                    write,
                    bytes,
                    inst_rate,
                    now_ms,
                )?;
                sa_end.max(inst_end)
            } else {
                sa_end
            }
        } else {
            self.charge_bucket(
                IoBucketKey {
                    ns,
                    instance_id: &tok.instance_id,
                    cgroup: &quota_cg,
                },
                write,
                bytes,
                inst_rate,
                now_ms,
            )?
        };
        if end < now_ms {
            end = now_ms;
        }
        if let Some(id) = batch_id {
            self.run("INSERT INTO io_receipts(token_hash,batch_id,direction,bytes,deadline) VALUES(?,?,?,?,?)",
                vec![text(&tok.token_hash), text(id), int(u8::from(write)), int(bytes), int(end)]);
        }
        Ok(end.saturating_sub(now_ms))
    }

    /// Durably and idempotently settle bytes that were already admitted and delivered (e.g.
    /// overlay relay traffic flushed during teardown or retry after credential/lease expiry).
    #[allow(clippy::too_many_arguments)]
    pub fn settle_admitted_io(
        &mut self,
        ns: &str,
        token: &str,
        token_is_hash: bool,
        fallback_instance_id: Option<&str>,
        write: bool,
        bytes: u64,
        batch_id: &str,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<u64, Error> {
        if !abi::auth_v2::valid_id(batch_id) {
            return Err(Errno::EINVAL.into());
        }
        let token_hash = if token_is_hash {
            token.to_owned()
        } else {
            auth::token_hash(token)
        };
        #[derive(Deserialize)]
        struct Receipt {
            direction: u8,
            bytes: u64,
            deadline: u64,
        }
        if let Some(r) = self
            .rows::<Receipt>(
                "SELECT direction,bytes,deadline FROM io_receipts WHERE token_hash=? AND batch_id=?",
                vec![text(&token_hash), text(batch_id)],
            )
            .pop()
        {
            if r.direction != u8::from(write) || r.bytes != bytes {
                return Err(Errno::EINVAL.into());
            }
            return Ok(r.deadline.saturating_sub(now_ms));
        }
        // Fast path: credential and instance are still live — charge normally.
        match self.charge_remote_io(
            ns,
            token,
            token_is_hash,
            write,
            bytes,
            Some(batch_id),
            now_secs,
            now_ms,
        ) {
            Ok(delay) => return Ok(delay),
            Err(e) if !matches!(e.errno, Errno::EPERM | Errno::EACCES | Errno::ESTALE) => {
                return Err(e);
            }
            Err(_) => {}
        }
        // Credential or instance expired AFTER bytes were already admitted/delivered: settle
        // durably into the namespace/instance billing bucket and record the idempotent receipt.
        let inst = fallback_instance_id
            .filter(|s| !s.is_empty())
            .unwrap_or("settled");
        let end = if bytes == 0 {
            now_ms
        } else {
            self.charge_bucket(
                IoBucketKey {
                    ns,
                    instance_id: inst,
                    cgroup: "/overlay",
                },
                write,
                bytes,
                SERVER_IO_CEILING_BPS,
                now_ms,
            )?
        };
        self.run(
            "INSERT INTO io_receipts(token_hash,batch_id,direction,bytes,deadline) VALUES(?,?,?,?,?)",
            vec![
                text(&token_hash),
                text(batch_id),
                int(u8::from(write)),
                int(bytes),
                int(end),
            ],
        );
        Ok(end.saturating_sub(now_ms))
    }

    pub fn pending_revocations(&self) -> Vec<PendingRevocation> {
        self.rows(
            "SELECT token_hash, ns FROM pending_revocations ORDER BY created LIMIT 256",
            vec![],
        )
    }

    pub fn clear_revocations(&mut self, ns: &str, hashes: &[String]) {
        for hash in hashes {
            self.run(
                "DELETE FROM pending_revocations WHERE token_hash = ? AND ns = ?",
                vec![text(hash), text(ns)],
            );
        }
    }

    pub fn next_machine_expiry(&self) -> Option<u64> {
        let vals = [
            "SELECT MIN(expires) AS min_exp FROM instances",
            "SELECT MIN(expires) AS min_exp FROM service_tokens",
            "SELECT MIN(expires) AS min_exp FROM net_tickets",
            "SELECT MIN(expires) AS min_exp FROM net_streams",
        ];
        vals.into_iter()
            .filter_map(|q| self.rows::<MinRow>(q, vec![]).pop().and_then(|r| r.min_exp))
            .min()
    }

    // ---- Phase 10a (`#86`): Outbound stream tickets, concurrency slots, & byte accounting ----

    /// Atomically reserve a single-use outbound stream ticket after verifying the credential &
    /// instance lease are live and within both per-token and per-instance concurrency limits.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_net_ticket(
        &mut self,
        ns: &str,
        instance_id: &str,
        token_hash: &str,
        uid: u32,
        ticket_hash: &str,
        stream_id: &str,
        host: &str,
        port: u16,
        tls: &str,
        quota: &abi::net_ctl::NetQuota,
        scope_json: &str,
        now_secs: u64,
    ) -> Result<(), Error> {
        let clamped = quota.clamped()?;
        let live_tok = self
            .service_token_by_hash(ns, token_hash, now_secs)
            .filter(|t| t.instance_id == instance_id);
        if live_tok.is_none() {
            return Err(Error::because(
                Errno::EACCES,
                "service credential is expired or revoked",
            ));
        }
        let live_inst = ns.starts_with("sa.")
            || !self
                .rows::<InstanceRow>(
                    "SELECT * FROM instances WHERE instance_id = ? AND ns = ? AND expires > ?",
                    vec![text(instance_id), text(ns), int(now_secs)],
                )
                .is_empty();
        if !live_inst {
            return Err(Error::because(
                Errno::EACCES,
                "owning instance lease has expired",
            ));
        }
        // Prune stale tickets & streams first.
        self.run(
            "DELETE FROM net_tickets WHERE expires <= ?",
            vec![int(now_secs)],
        );
        self.run(
            "DELETE FROM net_streams WHERE expires <= ?",
            vec![int(now_secs)],
        );
        let tok_tickets = self
            .rows::<CountRow>(
                "SELECT COUNT(*) AS n FROM net_tickets WHERE ns = ? AND token_hash = ? AND expires > ?",
                vec![text(ns), text(token_hash), int(now_secs)],
            )
            .pop()
            .map_or(0, |r| r.n);
        let tok_streams = self
            .rows::<CountRow>(
                "SELECT COUNT(*) AS n FROM net_streams WHERE ns = ? AND token_hash = ? AND expires > ?",
                vec![text(ns), text(token_hash), int(now_secs)],
            )
            .pop()
            .map_or(0, |r| r.n);
        if tok_tickets.saturating_add(tok_streams) >= clamped.max_concurrent_streams as usize {
            return Err(Error::because(
                Errno::EDQUOT,
                "max_concurrent_streams exceeded for credential",
            ));
        }
        let inst_tickets = self
            .rows::<CountRow>(
                "SELECT COUNT(*) AS n FROM net_tickets WHERE ns = ? AND instance_id = ? AND expires > ?",
                vec![text(ns), text(instance_id), int(now_secs)],
            )
            .pop()
            .map_or(0, |r| r.n);
        let inst_streams = self
            .rows::<CountRow>(
                "SELECT COUNT(*) AS n FROM net_streams WHERE ns = ? AND instance_id = ? AND expires > ?",
                vec![text(ns), text(instance_id), int(now_secs)],
            )
            .pop()
            .map_or(0, |r| r.n);
        if inst_tickets.saturating_add(inst_streams)
            >= abi::net_ctl::MAX_CONCURRENT_STREAMS_CEILING as usize
        {
            return Err(Error::because(
                Errno::EDQUOT,
                "instance concurrent stream ceiling exceeded",
            ));
        }
        let quota_json = serde_json::to_string(&clamped).map_err(|_| Errno::EIO)?;
        let ticket_expires = now_secs.saturating_add(30);
        self.run(
            "INSERT INTO net_tickets(ticket_hash, stream_id, ns, instance_id, token_hash, uid, host, port, tls, quota_json, scope_json, expires) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                text(ticket_hash),
                text(stream_id),
                text(ns),
                text(instance_id),
                text(token_hash),
                int(uid),
                text(host),
                int(u64::from(port)),
                text(tls),
                text(&quota_json),
                text(scope_json),
                int(ticket_expires),
            ],
        );
        Ok(())
    }

    /// Atomically consume a single-use stream ticket (`DELETE ... RETURNING *`), re-verify
    /// credential + instance liveness, and promote the reservation to an active `net_streams` row.
    pub fn consume_net_ticket(
        &mut self,
        ns: &str,
        ticket_hash: &str,
        now_secs: u64,
    ) -> Result<NetTicketRow, Error> {
        let Some(row) = self
            .rows::<NetTicketRow>(
                "DELETE FROM net_tickets WHERE ticket_hash = ? AND ns = ? AND expires > ? RETURNING *",
                vec![text(ticket_hash), text(ns), int(now_secs)],
            )
            .pop()
        else {
            return Err(Error::because(
                Errno::EACCES,
                "invalid, expired, or already-used stream ticket",
            ));
        };
        let live_tok = self
            .service_token_by_hash(ns, &row.token_hash, now_secs)
            .filter(|t| t.instance_id == row.instance_id);
        let live_inst = ns.starts_with("sa.")
            || !self
                .rows::<InstanceRow>(
                    "SELECT * FROM instances WHERE instance_id = ? AND ns = ? AND expires > ?",
                    vec![text(&row.instance_id), text(ns), int(now_secs)],
                )
                .is_empty();
        if live_tok.is_none() || !live_inst {
            return Err(Error::because(
                Errno::EACCES,
                "credential or instance revoked before stream upgrade",
            ));
        }
        let quota: abi::net_ctl::NetQuota =
            serde_json::from_str(&row.quota_json).map_err(|_| Errno::EIO)?;
        let clamped = quota.clamped()?;
        let life_secs = clamped.max_stream_lifetime_ms.div_ceil(1000).max(5);
        let stream_expires = now_secs.saturating_add(life_secs).saturating_add(5);
        self.run(
            "INSERT INTO net_streams(stream_id, ns, instance_id, token_hash, uid, bytes_sent, bytes_received, max_bytes, expires) VALUES(?, ?, ?, ?, ?, 0, 0, ?, ?)",
            vec![
                text(&row.stream_id),
                text(&row.ns),
                text(&row.instance_id),
                text(&row.token_hash),
                int(row.uid),
                int(clamped.max_bytes_per_stream),
                int(stream_expires),
            ],
        );
        Ok(row)
    }

    /// Re-verify live stream + credential + instance lease, enforce `max_bytes_per_stream`, and
    /// charge remote `io.max` pacing budget.
    #[allow(clippy::too_many_arguments)]
    pub fn charge_net_stream(
        &mut self,
        ns: &str,
        stream_id: &str,
        token_hash: &str,
        sent_delta: u64,
        recv_delta: u64,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<u64, Error> {
        let Some(row) = self
            .rows::<NetStreamRow>(
                "SELECT * FROM net_streams WHERE stream_id = ? AND ns = ? AND token_hash = ?",
                vec![text(stream_id), text(ns), text(token_hash)],
            )
            .pop()
        else {
            return Err(Error::because(
                Errno::EACCES,
                "stream revoked or no longer active",
            ));
        };
        if row.expires <= now_secs {
            self.release_net_stream(ns, stream_id);
            return Err(Error::because(
                Errno::ETIMEDOUT,
                "stream max lifetime exceeded",
            ));
        }
        let next_sent = row.bytes_sent.saturating_add(sent_delta);
        let next_recv = row.bytes_received.saturating_add(recv_delta);
        if next_sent.saturating_add(next_recv) > row.max_bytes {
            self.release_net_stream(ns, stream_id);
            return Err(Error::because(
                Errno::EDQUOT,
                "max_bytes_per_stream exceeded",
            ));
        }
        // Charge TX (`write = true`) and RX (`write = false`) separately so RX bytes cannot bypass
        // `rbps` pacing when TX bytes are present in the same batch; still check liveness on 0/0.
        let mut delay_ms = 0u64;
        if sent_delta == 0 && recv_delta == 0 {
            delay_ms = match self
                .charge_remote_io(ns, token_hash, true, false, 0, None, now_secs, now_ms)
            {
                Ok(d) => d,
                Err(e) => {
                    if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
                        self.release_net_stream(ns, stream_id);
                    }
                    return Err(e);
                }
            };
        } else {
            if sent_delta > 0 {
                let d = match self.charge_remote_io(
                    ns, token_hash, true, true, sent_delta, None, now_secs, now_ms,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
                            self.release_net_stream(ns, stream_id);
                        }
                        return Err(e);
                    }
                };
                delay_ms = delay_ms.max(d);
            }
            if recv_delta > 0 {
                let d = match self.charge_remote_io(
                    ns, token_hash, true, false, recv_delta, None, now_secs, now_ms,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        if matches!(e.errno, Errno::EACCES | Errno::EPERM) {
                            self.release_net_stream(ns, stream_id);
                        }
                        return Err(e);
                    }
                };
                delay_ms = delay_ms.max(d);
            }
        }
        self.run(
            "UPDATE net_streams SET bytes_sent = ?, bytes_received = ? WHERE stream_id = ? AND ns = ?",
            vec![int(next_sent), int(next_recv), text(stream_id), text(ns)],
        );
        Ok(delay_ms)
    }

    pub fn release_net_stream(&mut self, ns: &str, stream_id: &str) {
        self.run(
            "DELETE FROM net_streams WHERE stream_id = ? AND ns = ?",
            vec![text(stream_id), text(ns)],
        );
    }
}

#[derive(Clone, Debug, serde::Serialize, Deserialize)]
pub struct NetTicketRow {
    pub ticket_hash: String,
    pub stream_id: String,
    pub ns: String,
    pub instance_id: String,
    pub token_hash: String,
    pub uid: u32,
    pub host: String,
    pub port: u16,
    pub tls: String,
    pub quota_json: String,
    pub scope_json: String,
    pub expires: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
struct NetStreamRow {
    stream_id: String,
    ns: String,
    instance_id: String,
    token_hash: String,
    uid: u32,
    bytes_sent: u64,
    bytes_received: u64,
    max_bytes: u64,
    expires: u64,
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;

    #[test]
    fn incompatible_machine_is_never_reinitialized() {
        let mut db = Db::testing(&[]);
        db.run("CREATE TABLE payload(value TEXT)", vec![]);
        db.run("INSERT INTO payload VALUES('preserve')", vec![]);
        assert_eq!(create(&mut db).unwrap_err().errno, Errno::EPROTONOSUPPORT);
        assert_eq!(
            db.rows::<serde_json::Value>("SELECT value FROM payload", vec![])[0]["value"],
            "preserve"
        );
        let mut fresh = Db::testing(&[]);
        create(&mut fresh).unwrap();
        create(&mut fresh).unwrap();
        fresh.set_meta("machine_schema", "older");
        assert_eq!(
            create(&mut fresh).unwrap_err().errno,
            Errno::EPROTONOSUPPORT
        );
        assert_eq!(fresh.meta("machine_schema").as_deref(), Some("older"));
    }

    #[test]
    fn registered_sa_needs_no_host_and_meter_retries_do_not_bill_twice() {
        let mut db = Db::testing(&[]);
        create(&mut db).unwrap();
        db.run("INSERT INTO service_tokens VALUES('hash','sa.test','inst',200001,200001,'lineage','/services/sa','{}',1,500)",vec![]);
        let bill = |db: &mut Db, id, bytes| {
            db.charge_remote_io("sa.test", "hash", true, true, bytes, Some(id), 100, 100000)
        };
        let first = bill(&mut db, "conn-tx-1", 100).unwrap();
        assert_eq!(bill(&mut db, "conn-tx-1", 100).unwrap(), first);
        assert_eq!(
            bill(&mut db, "conn-tx-1", 200).unwrap_err().errno,
            Errno::EINVAL
        );
        bill(&mut db, "conn-tx-2", 30).unwrap();
        assert_eq!(
            db.rows::<serde_json::Value>("SELECT write_bytes FROM io_buckets", vec![])[0]["write_bytes"],
            130
        );
        assert!(
            db.charge_remote_io("sa.test", "hash", true, true, 1, None, 500, 500000)
                .is_err()
        );
        db.run(
            "UPDATE service_tokens SET expires=1000 WHERE token_hash='hash'",
            vec![],
        );
        db.expire_machine_leases(501);
        db.charge_remote_io(
            "sa.test",
            "hash",
            true,
            true,
            30,
            Some("conn-tx-2"),
            501,
            501000,
        )
        .unwrap();
        assert_eq!(
            db.rows::<serde_json::Value>("SELECT write_bytes FROM io_buckets", vec![])[0]["write_bytes"],
            130
        );
        db.drop_service_token_hash("sa.test", "hash");
        assert!(
            db.rows::<serde_json::Value>("SELECT * FROM io_receipts", vec![])
                .is_empty()
        );
        assert!(bill(&mut db, "conn-tx-2", 30).is_err());

        // Admitted bytes settle durably and idempotently even after token deletion/expiry.
        db.settle_admitted_io(
            "sa.test",
            "hash",
            true,
            Some("inst"),
            true,
            50,
            "conn-tx-3",
            600,
            600_000,
        )
        .unwrap();
        // Retrying the same settled batch_id is a no-op (idempotent).
        db.settle_admitted_io(
            "sa.test",
            "hash",
            true,
            Some("inst"),
            true,
            50,
            "conn-tx-3",
            601,
            601_000,
        )
        .unwrap();
        assert_eq!(
            db.rows::<serde_json::Value>(
                "SELECT write_bytes FROM io_buckets WHERE instance_id='inst' AND cgroup='/overlay'",
                vec![]
            )[0]["write_bytes"],
            50
        );
    }

    #[test]
    fn sa_tokens_across_multiple_instances_share_immutable_sa_pacing_ceiling() {
        let mut db = Db::testing(&[]);
        create(&mut db).unwrap();
        db.run("INSERT INTO service_tokens VALUES('h1','sa.org','inst-1',200005,200005,'sa:sa:org:ci:1','/services/sa','{}',1,500)", vec![]);
        db.run("INSERT INTO service_tokens VALUES('h2','sa.org','inst-2',200005,200005,'sa:sa:org:ci:2','/services/sa','{}',1,500)", vec![]);
        // Impose 1000 B/s write limit on token h1 (e.g. inherited via actAs).
        db.run("INSERT INTO io_quotas(token_hash, ns, instance_id, cgroup, rbps, wbps) VALUES('h1','sa.org','inst-1','/services/sa',NULL,1000)", vec![]);
        let d1 = db
            .charge_remote_io("sa.org", "h1", true, true, 1000, None, 100, 100_000)
            .unwrap();
        assert!(d1 >= 1000);
        // Second token with a fresh instance_id for the SAME SA shares the same SA ceiling bucket & debt!
        let d2 = db
            .charge_remote_io("sa.org", "h2", true, true, 1000, None, 100, 100_000)
            .unwrap();
        assert!(d2 >= 2000, "expected cumulative SA pacing delay >= 2000ms, got {d2}");
    }
}
