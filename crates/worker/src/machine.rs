//! Narrowed `Machine` Durable Object (`ServiceAuth v2` + per-credential remote `io.max` +
//! bounded host-loss lease cleanup & durable token revocation).
//!
//! Retired process, PID, signal, seat, init-owner, and login-session tables & routes have been
//! removed cleanly (`docs/architecture/contract.md` §2.1, §2.3, §2.10, §2.12).
#[allow(unused_imports)]
use os_net_policy::{RemoteScopeExt, NetScopeExt};
use crate::db::{Db, transact};
use crate::{auth, procs};
use abi::auth_v2::{
    self, AttachResult, INSTANCE_LEASE_SECONDS, RenewResult, Request as AuthRequest,
    Response as AuthResponse, ServiceCredIssued, TOKENS_MAX, VERSION, negotiate_hello, valid_id,
};
use abi::{Errno, Error, Return};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::BTreeMap;
use worker::*;

/// Retry interval (ms) when flushing durable revocations to `OsAuthority` fails transiently.
const REVOKE_RETRY_MS: i64 = 10_000;

#[durable_object]
pub struct Machine {
    state: State,
    env: Env,
    ready: Cell<bool>,
}

impl DurableObject for Machine {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            ready: Cell::new(false),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        if let Err(e) = self.ensure_schema()? {
            return auth_error_response(&e);
        }
        let now = auth::now();
        transact(&self.state, move |db| {
            db.expire_machine_leases(now);
            ((), true)
        })?;
        let path = req.path();
        let response = match (req.method(), path.as_str()) {
            (Method::Post, "/api/service-auth") => self.handle_service_auth(&mut req).await?,
            (Method::Post, "/internal/io") => self.handle_internal_io(&mut req).await?,
            (Method::Post, "/internal/io-quota") => self.handle_internal_io_quota(&mut req).await?,
            (Method::Post, "/internal/node-enroll") => self.handle_node_enroll(&mut req).await?,
            (Method::Post, "/internal/node-revoke") => self.handle_node_revoke(&mut req).await?,
            (Method::Post, "/internal/verify-session-instance") => {
                self.handle_verify_session_instance(&mut req).await?
            }
            (Method::Post, "/internal/net/reserve") => self.handle_net_reserve(&mut req).await?,
            (Method::Post, "/internal/net/consume-ticket") => {
                self.handle_net_consume_ticket(&mut req).await?
            }
            (Method::Post, "/internal/net/charge") => self.handle_net_charge(&mut req).await?,
            (Method::Post, "/internal/net/release") => self.handle_net_release(&mut req).await?,
            // All retired server process registry routes fail closed.
            (Method::Post, "/api/sys" | "/internal/sys") => {
                return auth_error_response(&Error::because(
                    Errno::ENOSYS,
                    "server process registry has been removed; processes are instance-local",
                ));
            }
            _ => return Response::error("Not found", 404),
        };
        self.settle().await;
        Ok(response)
    }

    async fn alarm(&self) -> Result<Response> {
        if let Err(e) = self.ensure_schema()? {
            return auth_error_response(&e);
        }
        let now = auth::now();
        transact(&self.state, move |db| {
            db.expire_machine_leases(now);
            ((), true)
        })?;
        self.settle().await;
        Response::ok("")
    }
}

impl Machine {
    fn ensure_schema(&self) -> Result<std::result::Result<(), Error>> {
        if self.ready.get() {
            return Ok(Ok(()));
        }
        let result = transact(&self.state, |db| {
            let result = procs::create(db);
            let commit = result.is_ok();
            (result, commit)
        })?;
        self.ready.set(result.is_ok());
        Ok(result)
    }

    async fn sync_sa_token(&self, ns: &str, hash: &str) -> std::result::Result<(), Error> {
        if !ns.starts_with("sa.") {
            return Ok(());
        }
        let verified = self
            .call_authority(
                "/internal/service-auth/sa-io",
                None,
                None,
                json!({"ns": ns, "token_hash": hash}),
            )
            .await;
        #[derive(serde::Deserialize)]
        struct SaIoToken {
            #[serde(flatten)]
            row: procs::ServiceTokenRow,
            #[serde(default)]
            io_rbps: Option<u64>,
            #[serde(default)]
            io_wbps: Option<u64>,
        }
        let synced = match verified {
            Ok(v) => serde_json::from_value::<SaIoToken>(v).map_err(|_| Errno::EIO)?,
            Err(e) => {
                if e.errno == Errno::EACCES {
                    let ns = ns.to_owned();
                    let hash = hash.to_owned();
                    transact(&self.state, move |db| {
                        db.drop_service_token_hash(&ns, &hash);
                        ((), true)
                    })
                    .map_err(|_| Errno::EIO)?;
                }
                return Err(e);
            }
        };
        let token = synced.row;
        let io_rbps = synced.io_rbps;
        let io_wbps = synced.io_wbps;
        if token.ns != ns || token.token_hash != hash || token.expires <= auth::now() {
            return Err(Errno::EACCES.into());
        }
        transact(&self.state, move |db| {
            db.run("INSERT INTO service_tokens(token_hash,ns,instance_id,uid,gid,lineage,cgroup,scope,cloud_access,expires) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(token_hash) DO NOTHING",
                vec![crate::db::text(&token.token_hash), crate::db::text(&token.ns), crate::db::text(&token.instance_id), crate::db::int(token.uid), crate::db::int(token.gid),
                     crate::db::text(&token.lineage), crate::db::text(&token.cgroup), crate::db::text(&token.scope), crate::db::int(token.cloud_access), crate::db::int(token.expires)]);
            if io_rbps.is_some() || io_wbps.is_some() {
                db.run(
                    "INSERT INTO io_quotas(token_hash, ns, instance_id, cgroup, rbps, wbps) VALUES(?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(token_hash) DO UPDATE SET rbps = CASE WHEN io_quotas.rbps IS NULL THEN excluded.rbps WHEN excluded.rbps IS NULL THEN io_quotas.rbps ELSE MIN(io_quotas.rbps, excluded.rbps) END, \
                     wbps = CASE WHEN io_quotas.wbps IS NULL THEN excluded.wbps WHEN excluded.wbps IS NULL THEN io_quotas.wbps ELSE MIN(io_quotas.wbps, excluded.wbps) END",
                    vec![
                        crate::db::text(&token.token_hash),
                        crate::db::text(&token.ns),
                        crate::db::text(&token.instance_id),
                        crate::db::text(&token.cgroup),
                        io_rbps.map_or(SqlStorageValue::Null, crate::db::int),
                        io_wbps.map_or(SqlStorageValue::Null, crate::db::int),
                    ],
                );
            }
            ((), true)
        }).map_err(|_| Errno::EIO.into())
    }

    async fn handle_internal_io_quota(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct QuotaReq {
            ns: String,
            token_hash: String,
        }
        let Ok(ask) = req.json::<QuotaReq>().await else {
            return Response::from_json(&json!({ "rbps": null, "wbps": null }));
        };
        let row = transact(&self.state, move |db| {
            (db.io_quota_of(&ask.ns, &ask.token_hash), false)
        })?;
        Response::from_json(&json!({
            "rbps": row.as_ref().and_then(|r| r.rbps),
            "wbps": row.as_ref().and_then(|r| r.wbps),
        }))
    }

    async fn handle_internal_io(&self, req: &mut Request) -> Result<Response> {
        let ask: crate::resources::IoRequest = match req.json().await {
            Ok(ask) => ask,
            Err(_) => {
                return Response::from_json(&Return::Err(Error::new(Errno::EINVAL)));
            }
        };
        if ask.ns.starts_with("sa.") {
            let hash = if ask.token_is_hash {
                ask.token.clone()
            } else {
                auth::token_hash(&ask.token)
            };
            if let Err(e) = self.sync_sa_token(&ask.ns, &hash).await
                && !(ask.settle_admitted && ask.batch_id.is_some())
            {
                return Response::from_json(&Return::Err(e));
            }
        }
        let now_secs = auth::now();
        let now_ms = js_sys::Date::now() as u64;
        let result = transact(&self.state, move |db| {
            let res = if ask.settle_admitted && ask.batch_id.is_some() {
                db.settle_admitted_io(
                    &ask.ns,
                    &ask.token,
                    ask.token_is_hash,
                    ask.instance_id.as_deref(),
                    ask.write,
                    ask.bytes,
                    ask.batch_id.as_deref().unwrap_or(""),
                    now_secs,
                    now_ms,
                )
            } else {
                db.charge_remote_io(
                    &ask.ns,
                    &ask.token,
                    ask.token_is_hash,
                    ask.write,
                    ask.bytes,
                    ask.batch_id.as_deref(),
                    now_secs,
                    now_ms,
                )
            }
            .map(|delay_ms| json!({ "delay_ms": delay_ms }));
            let commit = res.is_ok();
            (res, commit)
        })?;
        Response::from_json(&match result {
            Ok(v) => Return::Ok(v),
            Err(e) => Return::Err(e),
        })
    }

    async fn handle_node_enroll(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct NodeEnrollAsked {
            ns: String,
            instance: abi::contract::InstanceIdentity,
            host_proof: String,
            raw_token: String,
            uid: u32,
            gid: u32,
            lineage: String,
            cgroup: String,
            scope: auth_v2::RemoteScope,
            expires: u64,
        }
        let Ok(ask) = req.json::<NodeEnrollAsked>().await else {
            return auth_error_response(&Errno::EINVAL.into());
        };
        if !ask.ns.starts_with("node.")
            || !valid_id(&ask.instance.instance)
            || !valid_id(&ask.instance.host)
            || !valid_id(&ask.host_proof)
            || ask.raw_token.is_empty()
        {
            return auth_error_response(&Errno::EINVAL.into());
        }
        let now = auth::now();
        let res = transact(&self.state, move |db| {
            let r = db
                .attach_instance(
                    &ask.ns,
                    &ask.instance.instance,
                    &ask.instance.host,
                    &ask.host_proof,
                    now,
                )
                .and_then(|row| {
                    db.record_service_token(
                        &ask.ns,
                        &ask.instance.instance,
                        &ask.raw_token,
                        ask.uid,
                        ask.gid,
                        &ask.lineage,
                        &ask.cgroup,
                        &ask.scope,
                        false,
                        ask.expires,
                        None,
                        None,
                        now,
                    )?;
                    Ok(row)
                });
            let commit = r.is_ok();
            (r, commit)
        })?;
        match res {
            Ok(row) => Response::from_json(&json!({
                "host_epoch": row.host_epoch,
                "lease_seconds": INSTANCE_LEASE_SECONDS,
            })),
            Err(err) => auth_error_response(&err),
        }
    }

    async fn handle_node_revoke(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct NodeRevokeAsked {
            ns: String,
        }
        let Ok(ask) = req.json::<NodeRevokeAsked>().await else {
            return auth_error_response(&Errno::EINVAL.into());
        };
        if !ask.ns.starts_with("node.") {
            return auth_error_response(&Errno::EACCES.into());
        }
        let revoked = transact(&self.state, move |db| {
            (db.revoke_node_namespace(&ask.ns), true)
        })?;
        Response::from_json(&json!({ "revoked": revoked }))
    }

    async fn handle_verify_session_instance(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct VerifyAsked {
            ns: String,
            instance_id: String,
            host_proof: String,
        }
        let Ok(ask) = req.json::<VerifyAsked>().await else {
            return auth_error_response(&Errno::EINVAL.into());
        };
        if !ask.ns.starts_with("session.")
            || !valid_id(&ask.instance_id)
            || !valid_id(&ask.host_proof)
        {
            return auth_error_response(&Errno::EACCES.into());
        }
        let now = auth::now();
        let res = transact(&self.state, move |db| {
            (
                db.verify_instance(&ask.ns, &ask.instance_id, &ask.host_proof, now)
                    .map(|_| ()),
                false,
            )
        })?;
        match res {
            Ok(()) => Response::from_json(&json!({ "ok": true })),
            Err(err) => auth_error_response(&err),
        }
    }

    async fn handle_net_reserve(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct ReserveAsked {
            ns: String,
            instance_id: String,
            token_hash: String,
            uid: u32,
            ticket_hash: String,
            stream_id: String,
            host: String,
            port: u16,
            tls: String,
            quota: abi::net_ctl::NetQuota,
            scope_json: String,
        }
        let Ok(ask) = req.json::<ReserveAsked>().await else {
            return Response::from_json(&Return::Err(Error::new(Errno::EINVAL)));
        };
        if let Err(e) = self.sync_sa_token(&ask.ns, &ask.token_hash).await {
            return Response::from_json(&Return::Err(e));
        }
        let now = auth::now();
        let res = transact(&self.state, move |db| {
            let r = db.reserve_net_ticket(
                &ask.ns,
                &ask.instance_id,
                &ask.token_hash,
                ask.uid,
                &ask.ticket_hash,
                &ask.stream_id,
                &ask.host,
                ask.port,
                &ask.tls,
                &ask.quota,
                &ask.scope_json,
                now,
            );
            let commit = r.is_ok();
            (r, commit)
        })?;
        Response::from_json(&match res {
            Ok(()) => Return::Ok(json!({ "reserved": true })),
            Err(e) => Return::Err(e),
        })
    }

    async fn handle_net_consume_ticket(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct ConsumeAsked {
            ns: String,
            ticket_hash: String,
        }
        let Ok(ask) = req.json::<ConsumeAsked>().await else {
            return Response::from_json(&Return::Err(Error::new(Errno::EINVAL)));
        };
        if ask.ns.starts_with("sa.") {
            let ns = ask.ns.clone();
            let ticket = ask.ticket_hash.clone();
            let hash = transact(&self.state, move |db| {
                (
                    db.rows::<Value>(
                        "SELECT token_hash FROM net_tickets WHERE ns=? AND ticket_hash=?",
                        vec![crate::db::text(&ns), crate::db::text(&ticket)],
                    )
                    .pop()
                    .and_then(|v| v["token_hash"].as_str().map(str::to_owned)),
                    false,
                )
            })?;
            let Some(hash) = hash else {
                return Response::from_json(&Return::Err(Errno::EACCES.into()));
            };
            if let Err(e) = self.sync_sa_token(&ask.ns, &hash).await {
                return Response::from_json(&Return::Err(e));
            }
        }
        let now = auth::now();
        let res = transact(&self.state, move |db| {
            let r = db.consume_net_ticket(&ask.ns, &ask.ticket_hash, now);
            // Always commit ticket deletion even if downstream liveness check failed.
            (r, true)
        })?;
        Response::from_json(&match res {
            Ok(row) => Return::Ok(json!(row)),
            Err(e) => Return::Err(e),
        })
    }

    async fn handle_net_charge(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct ChargeAsked {
            ns: String,
            stream_id: String,
            token_hash: String,
            sent_delta: u64,
            recv_delta: u64,
        }
        let Ok(ask) = req.json::<ChargeAsked>().await else {
            return Response::from_json(&Return::Err(Error::new(Errno::EINVAL)));
        };
        if let Err(e) = self.sync_sa_token(&ask.ns, &ask.token_hash).await {
            return Response::from_json(&Return::Err(e));
        }
        let now_secs = auth::now();
        let now_ms = js_sys::Date::now() as u64;
        let res = transact(&self.state, move |db| {
            let r = db
                .charge_net_stream(
                    &ask.ns,
                    &ask.stream_id,
                    &ask.token_hash,
                    ask.sent_delta,
                    ask.recv_delta,
                    now_secs,
                    now_ms,
                )
                .map(|delay_ms| json!({ "delay_ms": delay_ms }));
            (r, true)
        })?;
        Response::from_json(&match res {
            Ok(v) => Return::Ok(v),
            Err(e) => Return::Err(e),
        })
    }

    async fn handle_net_release(&self, req: &mut Request) -> Result<Response> {
        #[derive(serde::Deserialize)]
        struct ReleaseAsked {
            ns: String,
            stream_id: String,
        }
        let Ok(ask) = req.json::<ReleaseAsked>().await else {
            return Response::from_json(&Return::Err(Error::new(Errno::EINVAL)));
        };
        transact(&self.state, move |db| {
            db.release_net_stream(&ask.ns, &ask.stream_id);
            ((), true)
        })?;
        Response::from_json(&Return::Ok(json!({ "released": true })))
    }

    async fn handle_service_auth(&self, req: &mut Request) -> Result<Response> {
        if req
            .headers()
            .get("Content-Length")?
            .and_then(|v| v.parse::<u64>().ok())
            .is_none_or(|len| len > abi::BATCH_BYTES)
        {
            return auth_error_response(&Errno::E2BIG.into());
        }
        let body = req.text().await?;
        let Ok(raw_val) = serde_json::from_str::<Value>(&body) else {
            return auth_error_response(&Error::because(Errno::EINVAL, "invalid ServiceAuth JSON"));
        };
        // Check explicit top-level `version` field if present on non-hello messages.
        if let Some(ver) = raw_val.get("version").and_then(Value::as_u64)
            && ver != u64::from(VERSION)
        {
            return auth_error_response(&Error::because(
                Errno::EPROTONOSUPPORT,
                format!("ServiceAuth v{VERSION} required"),
            ));
        }
        let Ok(parsed) = serde_json::from_value::<AuthRequest>(raw_val) else {
            return auth_error_response(&Error::because(
                Errno::EINVAL,
                "invalid ServiceAuth v2 request",
            ));
        };
        let internal_node_ns = req
            .headers()
            .get("X-OS-Internal-Node-Ns")?
            .filter(|s| s.starts_with("node."));
        let is_node_ns = internal_node_ns.is_some();
        let ns = internal_node_ns.unwrap_or_else(|| {
            Db::namespace(
                auth::token_key(req).as_deref(),
                auth::guest_key(req).as_deref(),
            )
        });
        let cookie = if is_node_ns {
            None
        } else {
            req.headers().get("Cookie")?
        };
        let release = req.headers().get("X-OS-Release")?;
        let now = auth::now();

        if is_node_ns
            && matches!(
                parsed,
                AuthRequest::AttachInstance(_)
                    | AuthRequest::MintServiceCred(_)
                    | AuthRequest::MintBootstrapToken(_)
                    | AuthRequest::ExchangeBootstrapToken(_)
                    | AuthRequest::RevokeNode(_)
            )
        {
            return auth_error_response(&Error::because(
                Errno::EACCES,
                "operation not permitted on a node enrollment namespace",
            ));
        }

        match parsed {
            AuthRequest::Hello(hello) => match negotiate_hello(&hello) {
                Ok(welcome) => Response::from_json(&AuthResponse::Welcome(welcome)),
                Err(err) => auth_error_response(&err),
            },
            AuthRequest::AttachInstance(attach) => {
                if !valid_id(&attach.instance.instance)
                    || !valid_id(&attach.instance.host)
                    || !valid_id(&attach.host_proof)
                {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let ns_c = ns.clone();
                let res = transact(&self.state, move |db| {
                    let r = db.attach_instance(
                        &ns_c,
                        &attach.instance.instance,
                        &attach.instance.host,
                        &attach.host_proof,
                        now,
                    );
                    let commit = r.is_ok();
                    (r, commit)
                })?;
                match res {
                    Ok(row) => Response::from_json(&AuthResponse::Attached(AttachResult {
                        version: VERSION,
                        instance_id: row.instance_id,
                        lease_seconds: INSTANCE_LEASE_SECONDS,
                        host_epoch: row.host_epoch,
                    })),
                    Err(err) => auth_error_response(&err),
                }
            }
            AuthRequest::MintServiceCred(mint) => {
                if !valid_id(&mint.instance_id) || !valid_id(&mint.host_proof) {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let ns_v = ns.clone();
                let inst_v = mint.instance_id.clone();
                let proof_v = mint.host_proof.clone();
                let verified = transact(&self.state, move |db| {
                    let r = db
                        .verify_instance(&ns_v, &inst_v, &proof_v, now)
                        .and_then(|_| {
                            if db.active_service_token_count(&ns_v, now)
                                >= procs::SERVICE_TOKENS_MAX
                            {
                                Err(Errno::ENOSPC.into())
                            } else {
                                Ok(())
                            }
                        });
                    (r, false)
                })?;
                if let Err(err) = verified {
                    return auth_error_response(&err);
                }
                let raw_token = auth::random_token();
                let token_hash = auth::token_hash(&raw_token);
                let cgroup = mint.cgroup.clone().unwrap_or_else(|| "/user".into());
                let generation = mint.generation.clone().or_else(|| release.clone());
                let mut requested = mint.scope;
                requested.policy_epoch = None;
                let authority_body = json!({
                    "ns": ns,
                    "instance_id": mint.instance_id,
                    "token_hash": token_hash,
                    "scope": requested,
                    "cloud_access": mint.cloud_access,
                    "umask": mint.umask & 0o777,
                    "cgroup": cgroup,
                    "generation": generation,
                    "sudo": mint.sudo,
                });
                let auth_resp = self
                    .call_authority(
                        "/internal/service-auth/mint",
                        cookie.as_deref(),
                        release.as_deref(),
                        authority_body,
                    )
                    .await;
                let minted = match auth_resp {
                    Ok(val) => val,
                    Err(err) => return auth_error_response(&err),
                };
                let uid = minted["uid"].as_u64().unwrap_or(65534) as u32;
                let gid = minted["gid"].as_u64().unwrap_or(65534) as u32;
                let groups: Vec<u32> =
                    serde_json::from_value(minted["groups"].clone()).unwrap_or_else(|_| vec![gid]);
                let umask = minted["umask"].as_u64().unwrap_or(0o022) as u16;
                let cloud_access = minted["cloud_access"].as_bool().unwrap_or(false);
                let Ok(scope) = serde_json::from_value(minted["scope"].clone()) else {
                    return auth_error_response(&Errno::EIO.into());
                };
                let scope: auth_v2::RemoteScope = scope;
                let expires = minted["expires"]
                    .as_u64()
                    .unwrap_or_else(|| now.saturating_add(abi::PROCESS_TOKEN_TTL));
                let lineage = minted["lineage"].as_str().unwrap_or_default().to_string();

                let ns_r = ns.clone();
                let inst_r = mint.instance_id.clone();
                let proof_r = mint.host_proof.clone();
                let tok_r = raw_token.clone();
                let hash_r = token_hash.clone();
                let lin_r = lineage.clone();
                let cg_r = cgroup.clone();
                let scope_r = scope.clone();
                let rbps = mint.rbps;
                let wbps = mint.wbps;
                let post_now = auth::now();
                let rec = transact(&self.state, move |db| {
                    let r = db
                        .verify_instance(&ns_r, &inst_r, &proof_r, post_now)
                        .and_then(|_| {
                            db.record_service_token(
                                &ns_r,
                                &inst_r,
                                &tok_r,
                                uid,
                                gid,
                                &lin_r,
                                &cg_r,
                                &scope_r,
                                cloud_access,
                                expires,
                                rbps,
                                wbps,
                                post_now,
                            )
                        });
                    if r.is_err() {
                        // Queue orphan authority credential for immediate revocation in `settle()`.
                        db.queue_orphan_revocation(&ns_r, &hash_r, post_now);
                    }
                    (r, true)
                })?;
                if let Err(err) = rec {
                    return auth_error_response(&err);
                }
                Response::from_json(&AuthResponse::Cred(ServiceCredIssued {
                    version: VERSION,
                    token: raw_token,
                    uid,
                    gid,
                    groups,
                    umask,
                    cloud_access,
                    scope,
                    expires,
                    instance_id: mint.instance_id,
                    lineage,
                }))
            }
            AuthRequest::DeriveServiceCred(derive) => {
                if !valid_id(&derive.instance_id)
                    || !valid_id(&derive.host_proof)
                    || derive.parent_token.is_empty()
                {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                if derive.requested_expires.is_some_and(|exp| exp <= now) {
                    return auth_error_response(&Error::because(
                        Errno::EINVAL,
                        "requested_expires must be in the future",
                    ));
                }
                let ns_v = ns.clone();
                let inst_v = derive.instance_id.clone();
                let proof_v = derive.host_proof.clone();
                let ptok_v = derive.parent_token.clone();
                let revoke_parent_v = derive.revoke_parent;
                let parent_row = transact(&self.state, move |db| {
                    let r = db
                        .verify_instance(&ns_v, &inst_v, &proof_v, now)
                        .and_then(|_| {
                            let count = db.active_service_token_count(&ns_v, now);
                            if !revoke_parent_v && count >= procs::SERVICE_TOKENS_MAX {
                                return Err(Errno::ENOSPC.into());
                            }
                            db.service_token_for_instance(&ns_v, &inst_v, &ptok_v, now)
                                .ok_or_else(|| {
                                    Error::because(
                                        Errno::EACCES,
                                        "parent token not owned by instance",
                                    )
                                })
                        });
                    (r, false)
                })?;
                let parent_row = match parent_row {
                    Ok(r) => r,
                    Err(err) => return auth_error_response(&err),
                };
                let Ok(parent_scope) = serde_json::from_str(&parent_row.scope) else {
                    return auth_error_response(&Errno::EIO.into());
                };
                let parent_scope: auth_v2::RemoteScope = parent_scope;
                if !crate::creds::valid_scope_ro_volume_ids(&derive.scope) {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let requested_scope = parent_scope.attenuate(&derive.scope);
                if !crate::creds::attenuated_preserves_pins(
                    &parent_scope,
                    &derive.scope,
                    &requested_scope,
                ) {
                    return auth_error_response(&Errno::EACCES.into());
                }
                if !crate::creds::valid_scope_ro_volume_ids(&requested_scope) {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let requested_cloud = (parent_row.cloud_access != 0)
                    && derive.cloud_access
                    && requested_scope.cloud_fs;
                let new_raw = auth::random_token();
                let new_hash = auth::token_hash(&new_raw);
                let cgroup = derive.cgroup.clone().unwrap_or(parent_row.cgroup.clone());
                let body = json!({
                    "ns": ns,
                    "instance_id": derive.instance_id,
                    "parent_hash": parent_row.token_hash,
                    "new_hash": new_hash,
                    "scope": requested_scope,
                    "cloud_access": requested_cloud,
                    "umask": derive.umask.map(|m| m & 0o777),
                    "cgroup": cgroup,
                    "revoke_parent": derive.revoke_parent,
                    "requested_expires": derive.requested_expires,
                });
                let derived = match self
                    .call_authority(
                        "/internal/service-auth/derive",
                        cookie.as_deref(),
                        release.as_deref(),
                        body,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(err) => return auth_error_response(&err),
                };
                let uid = derived["uid"].as_u64().unwrap_or(u64::from(parent_row.uid)) as u32;
                let gid = derived["gid"].as_u64().unwrap_or(u64::from(parent_row.gid)) as u32;
                let groups: Vec<u32> =
                    serde_json::from_value(derived["groups"].clone()).unwrap_or_else(|_| vec![gid]);
                let umask = derived["umask"].as_u64().unwrap_or(0o022) as u16;
                let Ok(auth_scope) = serde_json::from_value(derived["scope"].clone()) else {
                    return auth_error_response(&Errno::EIO.into());
                };
                let auth_scope: auth_v2::RemoteScope = auth_scope;
                let auth_cloud =
                    derived["cloud_access"].as_bool().unwrap_or(false) && auth_scope.cloud_fs;
                let Some(expires) = derived["expires"].as_u64() else {
                    return auth_error_response(&Errno::EIO.into());
                };
                let lineage = derived["lineage"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or(parent_row.lineage);
                let ns_r = ns.clone();
                let inst_r = derive.instance_id.clone();
                let proof_r = derive.host_proof.clone();
                let ptok_r = derive.parent_token.clone();
                let raw_r = new_raw.clone();
                let new_hash_r = new_hash.clone();
                let lin_r = lineage.clone();
                let cg_r = cgroup.clone();
                let sc_r = auth_scope.clone();
                let ph_r = parent_row.token_hash.clone();
                let revoke_parent = derive.revoke_parent;
                let rbps = derive.rbps;
                let wbps = derive.wbps;
                let post_now = auth::now();
                let rec = transact(&self.state, move |db| {
                    let r = db
                        .verify_instance(&ns_r, &inst_r, &proof_r, post_now)
                        .and_then(|_| {
                            if db
                                .service_token_for_instance(&ns_r, &inst_r, &ptok_r, post_now)
                                .is_none()
                            {
                                return Err(Error::because(
                                    Errno::ESTALE,
                                    "parent token was revoked concurrently",
                                ));
                            }
                            let parent_quota = db.io_quota_of(&ns_r, &ph_r);
                            if revoke_parent {
                                db.drop_service_token_hash(&ns_r, &ph_r);
                            }
                            let res = db.record_service_token(
                                &ns_r, &inst_r, &raw_r, uid, gid, &lin_r, &cg_r, &sc_r, auth_cloud,
                                expires, rbps, wbps, post_now,
                            );
                            if res.is_ok() {
                                db.inherit_remote_io_quota_from(
                                    &ns_r,
                                    &inst_r,
                                    parent_quota.as_ref(),
                                    &raw_r,
                                    &cg_r,
                                    rbps,
                                    wbps,
                                );
                            }
                            res
                        });
                    if r.is_err() {
                        db.queue_orphan_revocation(&ns_r, &new_hash_r, post_now);
                    }
                    (r, true)
                })?;
                if let Err(err) = rec {
                    return auth_error_response(&err);
                }
                Response::from_json(&AuthResponse::Cred(ServiceCredIssued {
                    version: VERSION,
                    token: new_raw,
                    uid,
                    gid,
                    groups,
                    umask,
                    cloud_access: auth_cloud,
                    scope: auth_scope,
                    expires,
                    instance_id: derive.instance_id,
                    lineage,
                }))
            }
            AuthRequest::RenewInstance(renew) => {
                if !valid_id(&renew.instance_id)
                    || !valid_id(&renew.host_proof)
                    || renew.active_tokens.len() > TOKENS_MAX
                {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let ns_r = ns.clone();
                let inst_r = renew.instance_id.clone();
                let proof_r = renew.host_proof.clone();
                let active_r = renew.active_tokens.clone();
                let owned = transact(&self.state, move |db| {
                    let r = db.collect_owned_tokens(&ns_r, &inst_r, &proof_r, &active_r, now);
                    (r, false)
                })?;
                let owned = match owned {
                    Ok(v) => v,
                    Err(err) => return auth_error_response(&err),
                };
                let mut revoked_raw = Vec::new();
                // Any active token NOT owned by this instance is reported revoked immediately.
                for raw in &renew.active_tokens {
                    if !owned.iter().any(|(r, _)| r == raw) {
                        revoked_raw.push(raw.clone());
                    }
                }
                let mut dead_hashes = Vec::new();
                let mut live_deadlines = Vec::new();
                let post_now = if !owned.is_empty() {
                    let hashes: Vec<String> = owned.iter().map(|(_, h)| h.clone()).collect();
                    let val = match self
                        .call_authority(
                            "/internal/service-auth/renew",
                            cookie.as_deref(),
                            release.as_deref(),
                            json!({ "ns": ns, "hashes": hashes }),
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(err) => return auth_error_response(&err),
                    };
                    let post_now = auth::now();
                    let (live, dead, extra_revoked) =
                        resolve_renewal_deadlines(&owned, &val, post_now);
                    live_deadlines = live;
                    dead_hashes = dead;
                    revoked_raw.extend(extra_revoked);
                    post_now
                } else {
                    auth::now()
                };
                let ns_c = ns.clone();
                let inst_c = renew.instance_id.clone();
                let proof_c = renew.host_proof.clone();
                let commit_res = transact(&self.state, move |db| {
                    let r = db.commit_instance_renewal(
                        &ns_c,
                        &inst_c,
                        &proof_c,
                        &live_deadlines,
                        &dead_hashes,
                        post_now,
                    );
                    let commit = r.is_ok();
                    (r, commit)
                })?;
                if let Err(err) = commit_res {
                    return auth_error_response(&err);
                }
                Response::from_json(&AuthResponse::Renewed(RenewResult {
                    version: VERSION,
                    lease_seconds: INSTANCE_LEASE_SECONDS,
                    revoked: revoked_raw,
                }))
            }
            AuthRequest::RevokeTokens(rev) => {
                if !valid_id(&rev.instance_id)
                    || !valid_id(&rev.host_proof)
                    || rev.tokens.len() > TOKENS_MAX
                {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let ns_r = ns.clone();
                let inst_r = rev.instance_id.clone();
                let proof_r = rev.host_proof.clone();
                let toks_r = rev.tokens.clone();
                let res = transact(&self.state, move |db| {
                    let r = db
                        .verify_instance(&ns_r, &inst_r, &proof_r, now)
                        .map(|_| db.queue_token_revocations(&ns_r, &inst_r, &toks_r, now));
                    let commit = r.is_ok();
                    (r, commit)
                })?;
                match res {
                    Ok(count) => Response::from_json(&AuthResponse::Revoked { count }),
                    Err(err) => auth_error_response(&err),
                }
            }
            AuthRequest::DetachInstance(det) => {
                if !valid_id(&det.instance_id) || !valid_id(&det.host_proof) {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let ns_d = ns.clone();
                let inst_d = det.instance_id.clone();
                let proof_d = det.host_proof.clone();
                let res = transact(&self.state, move |db| {
                    let r = db.detach_instance(&ns_d, &inst_d, &proof_d, now);
                    let commit = r.is_ok();
                    (r, commit)
                })?;
                match res {
                    Ok(revoked) => Response::from_json(&AuthResponse::Detached { revoked }),
                    Err(err) => auth_error_response(&err),
                }
            }
            AuthRequest::SetRemoteIoQuota(quota) => {
                if !valid_id(&quota.instance_id)
                    || !valid_id(&quota.host_proof)
                    || quota.token.is_empty()
                    || quota.cgroup.is_empty()
                    || quota.cgroup.len() > 256
                {
                    return auth_error_response(&Errno::EINVAL.into());
                }
                let ns_q = ns.clone();
                let res = transact(&self.state, move |db| {
                    let r = db.set_remote_io_quota(
                        &ns_q,
                        &quota.instance_id,
                        &quota.host_proof,
                        &quota.token,
                        &quota.cgroup,
                        quota.rbps,
                        quota.wbps,
                        now,
                    );
                    let commit = r.is_ok();
                    (r, commit)
                })?;
                match res {
                    Ok(()) => Response::from_json(&AuthResponse::QuotaSet),
                    Err(err) => auth_error_response(&err),
                }
            }
            AuthRequest::MintBootstrapToken(_)
            | AuthRequest::ExchangeBootstrapToken(_)
            | AuthRequest::RevokeNode(_) => auth_error_response(&Error::because(
                Errno::EACCES,
                "node bootstrap/revocation requests must route through edge ServiceAuth gateway",
            )),
        }
    }

    async fn call_authority(
        &self,
        endpoint: &str,
        cookie: Option<&str>,
        release: Option<&str>,
        body: Value,
    ) -> std::result::Result<Value, Error> {
        let map = |e: worker::Error| Error::because(Errno::EIO, e.to_string());
        let headers = Headers::new();
        headers
            .set("Content-Type", "application/json")
            .map_err(map)?;
        if let Some(cookie) = cookie {
            headers.set("Cookie", cookie).map_err(map)?;
        }
        if let Some(release) = release {
            headers.set("X-OS-Release", release).map_err(map)?;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(body.to_string().into()));
        let req =
            Request::new_with_init(&format!("https://authority{endpoint}"), &init).map_err(map)?;
        let mut resp = self
            .env
            .durable_object("AUTHORITY")
            .map_err(map)?
            .id_from_name("filesystem")
            .map_err(map)?
            .get_stub()
            .map_err(map)?
            .fetch_with_request(req)
            .await
            .map_err(map)?;
        let status = resp.status_code();
        let val: Value = resp.json().await.map_err(map)?;
        if status >= 400 {
            let errno = val
                .get("errno")
                .and_then(|v| serde_json::from_value::<Errno>(v.clone()).ok())
                .unwrap_or(match status {
                    401 | 403 => Errno::EACCES,
                    404 => Errno::ENOENT,
                    409 => Errno::EBUSY,
                    412 => Errno::ESTALE,
                    _ => Errno::EIO,
                });
            let detail = val["error"]
                .as_str()
                .unwrap_or_else(|| errno.text())
                .to_string();
            return Err(Error::because(errno, detail));
        }
        Ok(val)
    }

    /// Flush all queued token revocations to `OsAuthority` `/internal/revoke` and schedule the
    /// next DO alarm for host-loss expiration or durable revocation retry.
    async fn settle(&self) {
        let pending = match transact(&self.state, |db| (db.pending_revocations(), false)) {
            Ok(list) => list,
            Err(_) => return,
        };
        let mut by_ns: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for item in pending {
            by_ns.entry(item.ns).or_default().push(item.token_hash);
        }
        let mut retry_needed = false;
        for (ns, hashes) in by_ns {
            let body = json!({ "ns": ns, "tokens": hashes, "renew": [] });
            match self
                .call_authority("/internal/revoke", None, None, body)
                .await
            {
                Ok(_) => {
                    let ns_c = ns.clone();
                    let hashes_c = hashes.clone();
                    let _ = transact(&self.state, move |db| {
                        db.clear_revocations(&ns_c, &hashes_c);
                        ((), true)
                    });
                }
                Err(_) => {
                    retry_needed = true;
                }
            }
        }
        let next_exp = transact(&self.state, |db| (db.next_machine_expiry(), false))
            .ok()
            .flatten();
        let now_ms = js_sys::Date::now() as i64;
        let next_ms = match (retry_needed, next_exp) {
            (true, Some(exp)) => Some((now_ms + REVOKE_RETRY_MS).min((exp as i64) * 1000)),
            (true, None) => Some(now_ms + REVOKE_RETRY_MS),
            (false, Some(exp)) => Some(((exp as i64) * 1000).max(now_ms + 1000)),
            (false, None) => None,
        };
        if let Some(at) = next_ms {
            let _ = self.state.storage().set_alarm(at).await;
        }
    }
}

/// Parse `OsAuthority`'s `/internal/service-auth/renew` reply into `(live_deadlines, dead_hashes,
/// revoked_raw)`. Fails closed on any owned token that is marked revoked, absent from `deadlines`,
/// has a non-future deadline (`<= post_now`), or if the reply payload is malformed.
pub(crate) fn resolve_renewal_deadlines(
    owned: &[(String, String)],
    reply: &Value,
    post_now: u64,
) -> (Vec<(String, u64)>, Vec<String>, Vec<String>) {
    let Ok(mut dead_hashes) = serde_json::from_value::<Vec<String>>(reply["revoked"].clone()) else {
        let dead = owned.iter().map(|(_, h)| h.clone()).collect();
        let rev = owned.iter().map(|(r, _)| r.clone()).collect();
        return (Vec::new(), dead, rev);
    };
    let Ok(deadlines) =
        serde_json::from_value::<BTreeMap<String, u64>>(reply["deadlines"].clone())
    else {
        for (_, hash) in owned {
            if !dead_hashes.contains(hash) {
                dead_hashes.push(hash.clone());
            }
        }
        let rev = owned.iter().map(|(r, _)| r.clone()).collect();
        return (Vec::new(), dead_hashes, rev);
    };
    let mut live_deadlines = Vec::new();
    let mut revoked_raw = Vec::new();
    for (raw, hash) in owned {
        if dead_hashes.contains(hash) {
            revoked_raw.push(raw.clone());
        } else if let Some(&deadline) = deadlines.get(hash)
            && deadline > post_now
        {
            live_deadlines.push((hash.clone(), deadline));
        } else {
            if !dead_hashes.contains(hash) {
                dead_hashes.push(hash.clone());
            }
            revoked_raw.push(raw.clone());
        }
    }
    (live_deadlines, dead_hashes, revoked_raw)
}

fn auth_error_response(err: &Error) -> Result<Response> {
    let status = match err.errno {
        Errno::EACCES | Errno::EPERM => 403,
        Errno::ENOENT => 404,
        Errno::EBUSY | Errno::EEXIST => 409,
        Errno::ESTALE => 412,
        Errno::E2BIG => 413,
        Errno::EAGAIN => 429,
        Errno::ENOSYS => 501,
        _ => 400,
    };
    Ok(Response::from_json(&json!({
        "errno": err.errno,
        "error": err.to_string(),
    }))?
    .with_status(status))
}
