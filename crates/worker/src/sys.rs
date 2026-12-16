//! The system-call entry (owner's design, 2026-10-29): `POST /api/sys` takes a batch of calls
//! (abi::Batch) from user space, the page, and runs each as its session's account (root under
//! sudo), in order, in a transaction of its own, as separate system calls are: one that fails
//! changes nothing and stops nothing. What the calls do is the kernel's (crates/kernel), over
//! the authority's SQLite.
use crate::api::Reply;
use crate::auth;
use crate::creds::Credential;
use crate::db::{Db, transact};
use abi::{BATCH_MAX, Batch, Call, Creds, Data, Errno, Error, FdRef, INLINE_MAX, Results, Return};
use kernel::Process;
use os_core::permissions::*;
use serde_json::json;
use std::rc::Rc;
use worker::*;

pub async fn handle(
    req: &mut Request,
    env: &Env,
    state: &State,
    key: Option<String>,
) -> Result<Reply> {
    let content = req.headers().get("Content-Length")?;
    if content
        .and_then(|length| length.parse::<u64>().ok())
        .is_none_or(|length| length > abi::BATCH_BYTES)
    {
        return Ok(Reply::error(
            "A batch says its length, and is at most 4 MB",
            400,
        ));
    }
    let Ok(batch) = req.json::<Batch>().await else {
        return Ok(Reply::error("Invalid system call batch", 400));
    };
    if batch.calls.len() > BATCH_MAX {
        return Ok(Reply::error(
            &format!("A batch takes at most {BATCH_MAX} calls"),
            400,
        ));
    }
    let cookie = req.headers().get("Cookie")?;
    let guest = auth::guest_key(req);
    let header_token = req
        .headers()
        .get("X-Process-Token")?
        .filter(|t| !t.is_empty());
    let batch_token = batch.process.clone().filter(|t| !t.is_empty());
    if let (Some(a), Some(b)) = (&header_token, &batch_token)
        && a != b
    {
        return Ok(Reply::ok(json!(Results {
            results: vec![
                Return::Err(Error::because(Errno::EPERM, "not this process's token"));
                batch.calls.len()
            ],
        })));
    }
    let token = batch_token.or(header_token);
    let fs_session = req.headers().get("X-Fs-Session")?.filter(|s| !s.is_empty());
    let fs_secret = req.headers().get("X-Fs-Secret")?.filter(|s| !s.is_empty());
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());
    // As whom each call is made: the page's session, or the process the batch names.
    let page_target = match req
        .headers()
        .get("X-Fs-Target")?
        .map(|v| serde_json::from_str(&v))
        .transpose()
    {
        Ok(target) => target,
        Err(_) => return Ok(Reply::error("Invalid filesystem target", 400)),
    };
    let sysroot_id = req
        .headers()
        .get("X-OS-Sysroot")?
        .filter(|s| !s.is_empty());
    let mut ext_auth = crate::cloudfs::parse_external_auth(req)?;
    let internal_ro = req
        .headers()
        .get(crate::tenancy::HDR_INTERNAL_RO)?
        .as_deref()
        == Some("1");
    if let Some(ref mut ext) = ext_auth
        && internal_ro
    {
        ext.read_only = true;
    }
    let claim_generation = crate::cloudfs_claims::parse_internal_claim_generation(req)?;
    let mut session = Rc::new(Session {
        page_target,
        sysroot_id,
        ext_auth,
        claim_generation,
        fd_epoch: req.headers().get("X-Fd-Epoch")?.or_else(|| {
            req.url()
                .ok()?
                .query_pairs()
                .find(|(key, _)| key == "fd_epoch")
                .map(|(_, value)| value.into_owned())
        }),
        key: key.clone(),
        guest: guest.clone(),
        sudo: batch.sudo,
        umask: batch.umask.map(|mask| mask & 0o777),
        pid: batch.pid,
        token,
        instance_id,
        release: req.headers().get("X-OS-Release")?,
        fs_session,
        fs_secret,
    });
    // The session was heard from: its descriptors are kept (a process's, its line's), and a
    // page's keeps those of the processes its tabs run, whatever account they run as.
    let renewing = session.clone();
    let count = batch.calls.len() as u64;
    transact(state, move |db| {
        db.observe("syscalls", count);
        let Ok(acting) = renewing.of(db) else {
            return ((), false);
        };
        let browser_sid = if renewing.ext_auth.is_some() {
            None
        } else {
            auth::sid(db, renewing.key.as_deref(), renewing.guest.as_deref())
        };
        let now = auth::now();
        let mut renewed = false;
        if let Some(sid) = acting.sid.as_deref().filter(|sid| heard(sid)) {
            crate::fds::renew(db, sid, now);
            renewed = true;
            if acting.credential.is_none() && renewing.ext_auth.is_none() {
                db.renew_lines(&renewing.namespace(), now);
            }
        }
        if let Some(wsid) = browser_sid
            .as_deref()
            .filter(|wsid| acting.sid.as_deref() != Some(*wsid) && heard(wsid))
        {
            db.set_expiry("watches", wsid, now + crate::fds::IDLE);
            renewed = true;
        }
        ((), renewed)
    })?;
    let mut results = Vec::with_capacity(batch.calls.len());
    let mut awaited = false;
    for mut call in batch.calls {
        // Under #54 (L3a), all process/cgroup registry calls are instance-local in
        // `LocalProcessTable`; the server fails closed with `ENOSYS`.
        if call.is_registry() {
            results.push(Return::Err(Error::because(
                Errno::ENOSYS,
                "process and cgroup calls are instance-local",
            )));
            continue;
        }
        // Under #57 (L3d, Contract v2 §2.1 & §2.12), OS accounts live 100% locally in
        // browser `os-cowfs` `/etc/{passwd,group,shadow,sudoers}`; retired local account calls
        // over `/api/sys` fail closed with `ENOSYS`.
        if is_retired_local_account_call(&call) {
            results.push(Return::Err(Error::because(
                Errno::ENOSYS,
                "OS accounts are local; use /api/cloud-auth for cloud sign-in",
            )));
            continue;
        }
        if let Err(error) = resolve(&mut call, &results) {
            results.push(Return::Err(error));
            continue;
        }
        // After any `.await` in a multi-call batch on a secondary DO, refresh the primary grant
        // so subsequent calls cannot resume with stale generation, revoked access, or `read_only`.
        if awaited && session.ext_auth.is_some() {
            match reauthorize_secondary_grant(env, &session, cookie.as_deref(), internal_ro).await {
                Ok(refreshed) => {
                    session = refreshed;
                    awaited = false;
                }
                Err(error) => {
                    results.push(Return::Err(error));
                    continue;
                }
            }
        }
        // Service credentials carry explicit cloud / remote-device / container scopes. Keep this
        // gate before byte transfers and asynchronous device routes as well as ordinary calls.
        if session.token.is_some() && !matches!(call, Call::Getcreds | Call::Close { .. }) {
            let checking = session.clone();
            let probe = device_probe(&call);
            let is_container_call = matches!(call, Call::Kill { .. } | Call::Wait { .. });
            let is_container_ioctl = matches!(
                call,
                Call::Ioctl { request, .. }
                    if matches!(
                        request,
                        abi::accelerator::SUBMIT
                            | abi::accelerator::ATTACH
                            | abi::accelerator::POLL
                            | abi::accelerator::ANSWER
                            | abi::accelerator::CANCEL
                            | abi::accelerator::DETACH
                    )
            );
            let allowed = transact(state, move |db| {
                (
                    checking.of(db).and_then(|acting| {
                        let Some(cred) = acting.credential.as_ref() else {
                            return Ok(());
                        };
                        if is_container_call {
                            cred.check_containers()
                        } else if let Some(driver) = probe.driver(db, acting.sid.as_deref()) {
                            cred.check_device(driver)?;
                            if is_container_ioctl && matches!(driver, "archive" | "media") {
                                cred.check_containers()?;
                            }
                            Ok(())
                        } else {
                            cred.cloud()
                        }
                    }),
                    false,
                )
            })?;
            if let Err(error) = allowed {
                results.push(Return::Err(error));
                continue;
            }
        }
        // Enforce `acting.read_only` and `session.page_target` STRICTLY BEFORE dispatching
        // out-of-transaction byte transfers (`Pread`/`Pwrite`) or async `Ioctl` routes (H2).
        if matches!(call, Call::Pread { .. } | Call::Pwrite { .. })
            || matches!(
                &call,
                Call::Ioctl { request, arg, .. }
                    if (*request == crate::system::CONTROL && arg["op"] == "stage")
                        || crate::dev::networked(*request)
            )
        {
            if let Call::Ioctl { request, arg, .. } = &call
                && *request == crate::system::CONTROL
                && arg["op"] == "stage"
                && session.ext_auth.is_some()
            {
                results.push(Return::Err(Errno::EACCES.into()));
                continue;
            }
            let checking = session.clone();
            let probe = lightweight_call_probe(&call);
            let gate = transact(state, move |db| {
                let res = checking
                    .of(db)
                    .and_then(|acting| check_access_and_page_target(db, &checking, &acting, &probe));
                (res, false)
            })?;
            if let Err(error) = gate {
                results.push(Return::Err(error));
                continue;
            }
        }
        // Bytes that go with the call move to or from R2 outside a transaction.
        if matches!(call, Call::Pread { .. } | Call::Pwrite { .. }) {
            let outcome = bytes(
                env,
                state,
                session.clone(),
                cookie.as_deref(),
                internal_ro,
                call,
            )
            .await;
            awaited = true;
            results.push(match outcome {
                Ok(value) => Return::Ok(value),
                Err(error) => Return::Err(error),
            });
            continue;
        }
        if let Call::Ioctl { fd, request, arg } = &call
            && *request == crate::system::CONTROL
            && arg["op"] == "stage"
        {
            let outcome =
                crate::system::stage(env, state, session.clone(), fd.number(), arg.clone()).await;
            awaited = true;
            results.push(match outcome {
                Ok(value) => Return::Ok(value),
                Err(error) => Return::Err(error),
            });
            continue;
        }
        // A driver's request that asks Realtime waits for the network outside a transaction.
        if let Call::Ioctl { fd, request, arg } = &call
            && crate::dev::networked(*request)
        {
            let asked = Asked {
                session: session.clone(),
                fd: fd.number(),
                op: *request,
                arg: arg.clone(),
            };
            let outcome = networked(req, env, state, asked).await;
            awaited = true;
            results.push(match outcome {
                Ok(value) => Return::Ok(value),
                Err(error) => Return::Err(error),
            });
            continue;
        }
        // R5 H5: Stream-verify concatenated SHA-384 over R2 chunks before finalizing any fixed-size
        // digest-bound upload (`size: Some, sha256: Some`) on `close(2)`.
        let mut verified_fixed_digest: Option<crate::fds::VerifiedFixedDigest> = None;
        if let Call::Close { fd } = &call {
            let fd_num = fd.number();
            let checking = session.clone();
            let plan = transact(state, move |db| {
                let p = checking
                    .of(db)
                    .ok()
                    .and_then(|acting| {
                        let probe = Call::Close {
                            fd: abi::FdRef::Fd(fd_num),
                        };
                        check_access_and_page_target(db, &checking, &acting, &probe).ok()?;
                        let sid = acting.sid.as_deref()?;
                        let ro = is_read_only(&checking, &acting);
                        crate::fds::fixed_digest_close_plan(
                            db,
                            sid,
                            &acting.process.cred,
                            fd_num,
                            acting.owner().as_deref(),
                            ro,
                        )
                    });
                (p, false)
            })?;
            if let Some(plan) = plan {
                let verify_res = verify_fixed_digest_r2(env, &plan).await;
                awaited = true;
                if session.ext_auth.is_some() {
                    match reauthorize_secondary_grant(env, &session, cookie.as_deref(), internal_ro)
                        .await
                    {
                        Ok(refreshed) => {
                            session = refreshed;
                            awaited = false;
                        }
                        Err(error) => {
                            results.push(Return::Err(error));
                            continue;
                        }
                    }
                }
                if let Ok(matched) = verify_res {
                    verified_fixed_digest = Some(crate::fds::VerifiedFixedDigest {
                        file_id: plan.file_id,
                        expected_sha: plan.expected_sha,
                        chunks: plan.chunks.into_iter().map(|(i, k, _)| (i, k)).collect(),
                        matched,
                    });
                }
            }
        }
        // A remote task signalled: its runner wakes. A numeric pid is a registry process's,
        // which has no runner.
        let wakes = match &call {
            Call::Kill { pid, .. } if matches!(abi::Target::of(pid), abi::Target::Job(_)) => {
                Some(pid.clone())
            }
            _ => None,
        };
        let asking = session.clone();
        let result = transact(state, move |db| {
            // A descriptor call stands as it ends, failed or not: a close that fails closes.
            let descriptors = matches!(
                call,
                Call::Open { .. } | Call::Close { .. } | Call::Discard { .. } | Call::Ioctl { .. }
            );
            let result = asking.of(db).and_then(|acting| {
                if let (Call::Close { fd }, Some(proof)) = (&call, verified_fixed_digest.as_ref()) {
                    let sid = acting.sid.as_deref().ok_or(Errno::EBADF)?;
                    check_access_and_page_target(db, &asking, &acting, &call)?;
                    if let Some(credential) = &acting.credential {
                        crate::executor::authorize(db, credential, &acting.process.cred, &call)?;
                        authorize_process_v1(db, Some(sid), credential, &call)?;
                    }
                    let closed = crate::fds::close_with_verified_digest(
                        db,
                        sid,
                        &acting.process.cred,
                        fd.number(),
                        acting.owner().as_deref(),
                        is_read_only(&asking, &acting),
                        Some(proof),
                    )?;
                    serde_json::to_value(closed).map_err(|e| Error::because(Errno::EIO, e.to_string()))
                } else {
                    run(db, &asking, &acting, call)
                }
            });
            let commit = result.is_ok() || descriptors;
            let result = match result {
                Ok(value) => Return::Ok(value),
                Err(error) => Return::Err(error),
            };
            (result, commit)
        })?;
        let mut result = result;
        // A driver's private executor envelope never crosses the public syscall boundary.
        if let Return::Ok(value) = &mut result
            && let Some(mut launch) = value
                .as_object_mut()
                .and_then(|value| value.remove("_launch"))
        {
            let spawned = launch["token"].as_str().is_some();
            if let Some(ext) = session.ext_auth.as_ref()
                && let Some(obj) = launch.as_object_mut()
            {
                obj.insert("authority_do".into(), json!(ext.do_name));
                obj.insert("sysroot_id".into(), json!(ext.sysroot_id));
                if let Some(cg) = session.claim_generation {
                    obj.insert("claim_generation".into(), json!(cg));
                }
                let mut job_caller = ext.clone();
                job_caller.credential = None;
                if let Ok(raw) = serde_json::to_string(&job_caller) {
                    obj.insert("internal_caller".into(), json!(raw));
                }
            }
            let kicked = crate::api::kick(env, &launch).await;
            awaited = true;
            if !kicked && spawned {
                let id = launch["job"].as_str().unwrap_or_default().to_string();
                let checking = session.clone();
                transact(state, move |db| {
                    if checking.ext_auth.is_some()
                        && crate::store::current_generation_with_claim(
                            db,
                            checking.ext_auth.as_ref(),
                            checking.claim_generation,
                        )
                        .is_err()
                    {
                        return ((), false);
                    }
                    db.add_lines(&id, &[(true, "The executor could not be started".into())]);
                    crate::executor::finish(db, &id, "failed");
                    ((), true)
                })?;
            }
        }
        if let (Some(pid), Return::Ok(value)) = (wakes, &mut result) {
            let pid = value["pid"].as_str().map(str::to_string).unwrap_or(pid);
            crate::api::kick(env, &json!({ "job": pid })).await;
            awaited = true;
        }
        results.push(result);
    }
    Ok(Reply::ok(json!(Results { results })))
}

thread_local! {
    /// When each session's descriptors were last kept, by this instance.
    static HEARD: std::cell::RefCell<std::collections::HashMap<String, u64>> = Default::default();
}
/// Whether the session `sid`'s descriptors are to be kept now: at most every few seconds, as a
/// page that holds some says something every few.
fn heard(sid: &str) -> bool {
    const EVERY: u64 = 5;
    let now = auth::now();
    HEARD.with(|heard| {
        let mut heard = heard.borrow_mut();
        if heard.get(sid).is_some_and(|at| now < at + EVERY) {
            return false;
        }
        if heard.len() > 4096 {
            heard.retain(|_, at| now < *at + EVERY);
        }
        heard.insert(sid.to_string(), now);
        true
    })
}

/// Make the descriptors `call` names by reference (`{"ref": i}`) those the calls before it
/// opened: a reference to one that failed fails as it did.
fn resolve(call: &mut Call, results: &[Return]) -> std::result::Result<(), Error> {
    let fd = match call {
        Call::Close { fd }
        | Call::Discard { fd }
        | Call::Fchmod { fd, .. }
        | Call::Ioctl { fd, .. }
        | Call::Pwrite { fd, .. }
        | Call::Pread { fd: Some(fd), .. } => fd,
        _ => return Ok(()),
    };
    if let FdRef::Ref { call: index } = *fd {
        let opened = match results.get(index) {
            Some(Return::Ok(value)) => value["fd"]
                .as_u64()
                .and_then(|fd| u32::try_from(fd).ok())
                .ok_or(Errno::EBADF)?,
            Some(Return::Err(error)) => return Err(error.clone()),
            None => {
                return Err(Error::because(
                    Errno::EINVAL,
                    "a call refers only to those before it",
                ));
            }
        };
        *fd = FdRef::Fd(opened);
    }
    Ok(())
}

/// The process a batch runs as, before a transaction finds its account.
#[derive(Clone)]
pub struct Session {
    page_target: Option<os_vfs::cloud_http::PageTarget>,
    pub sysroot_id: Option<String>,
    pub(crate) ext_auth: Option<crate::tenancy::AuthorizedSysroot>,
    pub(crate) claim_generation: Option<u64>,
    fd_epoch: Option<String>,
    pub key: Option<String>,
    pub guest: Option<String>,
    pub sudo: bool,
    pub umask: Option<u16>,
    pub pid: Option<u32>,
    pub token: Option<String>,
    pub instance_id: Option<String>,
    pub release: Option<String>,
    pub fs_session: Option<String>,
    pub fs_secret: Option<String>,
}

enum DeviceProbe {
    Path(String),
    Fd(u32),
    None,
}

impl DeviceProbe {
    fn driver(&self, db: &Db, sid: Option<&str>) -> Option<&'static str> {
        match self {
            Self::Path(path) => Credential::remote_device_driver(path),
            Self::Fd(fd) => sid.and_then(|s| db.fd(s, *fd)).and_then(|f| {
                f.device
                    .as_deref()
                    .and_then(Credential::remote_device_driver)
            }),
            Self::None => None,
        }
    }
}

fn device_probe(call: &Call) -> DeviceProbe {
    match call {
        Call::Open { path, .. }
        | Call::Stat { path }
        | Call::Lstat { path }
        | Call::Mknod { path, .. }
        | Call::Pread {
            fd: None,
            path: Some(path),
            ..
        } => DeviceProbe::Path(path.clone()),
        Call::Ioctl { fd, .. } | Call::Pread { fd: Some(fd), .. } | Call::Pwrite { fd, .. } => {
            DeviceProbe::Fd(fd.number())
        }
        _ => DeviceProbe::None,
    }
}

/// As whom a call acts, once a transaction found it: its process (credentials and umask), the
/// session its descriptors are in, and, a process calling, its exec's credentials.
pub struct Acting {
    pub process: Process,
    pub sid: Option<String>,
    pub credential: Option<Credential>,
    pub read_only: bool,
}
impl Acting {
    /// The key a process's own descriptors answer to (fds::owned): its line's; none for a page.
    pub fn owner(&self) -> Option<String> {
        self.credential.as_ref().map(Credential::owner)
    }
}

impl Session {
    /// The browser's process namespace (or edge-authorized namespace on a secondary DO).
    pub fn namespace(&self) -> String {
        if let Some(ext) = self.ext_auth.as_ref() {
            return ext.ns.clone();
        }
        Db::namespace(self.key.as_deref(), self.guest.as_deref())
    }
    /// Optional authenticated `/api/fs` v2 session `(id, secret)` attached via HTTP headers.
    pub fn fs_auth(&self) -> Option<(&str, &str)> {
        Some((self.fs_session.as_deref()?, self.fs_secret.as_deref()?))
    }
    /// As whom its calls act, as the store `db` knows it: a process token runs as the
    /// process's snapshot, never as the page signed in later; a page's batch as the session's
    /// account (root under sudo, if it may). A token that names no process is EPERM, never
    /// taken for the page's.
    pub(crate) fn of(&self, db: &mut Db) -> std::result::Result<Acting, Error> {
        if let Some(ext) = self.ext_auth.as_ref() {
            if ext.sysroot_id.is_empty()
                || ext.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
                || ext.ns.starts_with(crate::ws_channels::PRESENT_DECK_NS_PREFIX)
                || db.meta("sysroot_id").as_deref() != Some(ext.sysroot_id.as_str())
                || self
                    .sysroot_id
                    .as_deref()
                    .is_some_and(|s| s != ext.sysroot_id)
            {
                return Err(Errno::EACCES.into());
            }
            crate::store::current_generation_with_claim(db, Some(ext), self.claim_generation)?;
            let (process, credential) = match self.token.as_deref() {
                Some(token) => {
                    if let Some(cred) = ext.credential.clone() {
                        cred.check_instance(self.instance_id.as_deref())?;
                        (
                            Process {
                                cred: Identity {
                                    id: ext.uid,
                                    group: ext.gid,
                                    groups: ext.groups.iter().copied().collect(),
                                },
                                umask: self.umask.unwrap_or(cred.umask),
                            },
                            Some(cred),
                        )
                    } else if let Some(job_cred) = db
                        .credential(token, crate::creds::JOBS)
                        .filter(|c| c.job().is_some())
                    {
                        job_cred.check_instance(self.instance_id.as_deref())?;
                        let cred = crate::tenancy::constrain_job_identity(&job_cred.identity(), ext)?;
                        (
                            Process {
                                cred,
                                umask: self.umask.unwrap_or(job_cred.umask),
                            },
                            Some(job_cred),
                        )
                    } else {
                        return Err(Error::because(Errno::EPERM, "not this process's token"));
                    }
                }
                None => {
                    if ext.credential.is_some() {
                        return Err(Error::because(Errno::EPERM, "not this process's token"));
                    }
                    // Never allow `self.sudo` to escalate on a secondary DO; POSIX identity and
                    // `root_squash`/`posix_root` come strictly from the edge-authorized grant.
                    (
                        Process {
                            cred: Identity {
                                id: ext.uid,
                                group: ext.gid,
                                groups: ext.groups.iter().copied().collect(),
                            },
                            umask: self.umask.unwrap_or(0o022),
                        },
                        None,
                    )
                }
            };
            let release = credential
                .as_ref()
                .map(|c| c.generation.as_deref())
                .unwrap_or(self.release.as_deref());
            crate::system::select(db, release)?;
            let sid = credential
                .as_ref()
                .map(Credential::session)
                .or_else(|| crate::api::external_auth_sid(ext));
            if let Some(epoch) = &self.fd_epoch {
                crate::fds::check_epoch_for_db(db, sid.as_deref(), epoch)?;
            }
            return Ok(Acting {
                process,
                sid,
                credential,
                read_only: ext.read_only,
            });
        }
        // Fail closed (H1): never execute an un-authorized request inside a secondary DO, and
        // never execute a named `X-OS-Sysroot` claim or delegated `X-Fs-Target` page batch
        // against the primary `filesystem` DO — the edge must authorize and route those to the
        // target `sysroot:{id}` DO with `X-OS-Internal-Caller`.
        if db.meta("sysroot_id").is_some()
            || self.sysroot_id.is_some()
            || self.page_target.is_some()
        {
            return Err(Errno::EACCES.into());
        }
        let (process, credential, read_only) = match self.token.as_deref() {
            Some(token) => {
                let credential = db
                    .credential(token, &self.namespace())
                    .ok_or_else(|| Error::because(Errno::EPERM, "not this process's token"))?;
                credential.check_instance(self.instance_id.as_deref())?;
                (
                    Process {
                        cred: credential.identity(),
                        // The runtime owns its mutable creation mask. Identity still comes
                        // only from the authenticated credential snapshot. Omitted masks
                        // retain that snapshot (including archive runner requests).
                        umask: self.umask.unwrap_or(credential.umask),
                    },
                    Some(credential),
                    false,
                )
            }
            None => {
                let proc = process(
                    db,
                    self.key.as_deref(),
                    self.guest.as_deref(),
                    self.sudo,
                    self.umask.unwrap_or(0o022),
                )?;
                (proc, None, false)
            }
        };
        let release = credential
            .as_ref()
            .map(|c| c.generation.as_deref())
            .unwrap_or(self.release.as_deref());
        crate::system::select(db, release)?;
        let sid = crate::creds::sid_of(
            db,
            self.key.as_deref(),
            self.guest.as_deref(),
            credential.as_ref(),
        );
        if let Some(epoch) = &self.fd_epoch {
            crate::fds::check_epoch_for_db(db, sid.as_deref(), epoch)?;
        }
        Ok(Acting {
            process,
            sid,
            credential,
            read_only,
        })
    }
}

/// pread and pwrite of bytes a batch carries: decided in a transaction, moved to or from R2
/// outside one, and, written, recorded in another.
/// `length` bytes of the build's asset `asset` from `offset` (a binary of /usr), as the assets
/// give them: the range, or all of it, cut to the range.
async fn asset_range(env: &Env, asset: &str, offset: u64, length: u64) -> Sys<Vec<u8>> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let io = |e: worker::Error| Error::because(Errno::EIO, e.to_string());
    let headers = Headers::new();
    headers
        .set("Range", &format!("bytes={offset}-{}", offset + length - 1))
        .map_err(io)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);
    let request = Request::new_with_init(&format!("https://assets{asset}"), &init).map_err(io)?;
    let mut response = if asset.starts_with("/boot/blobs/") {
        crate::system::checked_asset(request, env)
            .await
            .map_err(io)?
    } else {
        env.assets("ASSETS")
            .map_err(io)?
            .fetch_request(request)
            .await
            .map_err(io)?
    };
    if !matches!(response.status_code(), 200 | 206) {
        return Err(Errno::EIO.into());
    }
    let body = response.bytes().await.map_err(io)?;
    if response.status_code() == 206 {
        return Ok(body);
    }
    let start = usize::try_from(offset).map_or(body.len(), |offset| offset.min(body.len()));
    let end = start
        .saturating_add(usize::try_from(length).unwrap_or(usize::MAX))
        .min(body.len());
    Ok(body[start..end].to_vec())
}

fn apply_refreshed_secondary_grant(
    prev: &crate::tenancy::AuthorizedSysroot,
    prev_claim_gen: u64,
    mut fresh: crate::tenancy::AuthorizedSysroot,
    fresh_claim_gen: u64,
    internal_ro: bool,
) -> Sys<crate::tenancy::AuthorizedSysroot> {
    if fresh.sysroot_id != prev.sysroot_id
        || fresh.do_name != prev.do_name
        || fresh.generation != prev.generation
        || fresh_claim_gen != prev_claim_gen
    {
        return Err(Errno::ESTALE.into());
    }
    if fresh.ns.starts_with(crate::ws_channels::PRESENT_DECK_NS_PREFIX)
        || fresh.uid != prev.uid
        || fresh.ns != prev.ns
    {
        return Err(Errno::EACCES.into());
    }
    if fresh.credential.as_ref().map(|c| c.token.as_str())
        != prev.credential.as_ref().map(|c| c.token.as_str())
    {
        return Err(Error::because(Errno::EPERM, "not this process's token"));
    }
    if prev.read_only || internal_ro {
        fresh.read_only = true;
    }
    Ok(fresh)
}

fn secondary_reauth_error(status: u16, body: Option<&str>) -> Error {
    if let Some(code) = body
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|val| val["errno"].as_str().map(str::to_owned))
    {
        let errno = match code.as_str() {
            "ESTALE" => Some(Errno::ESTALE),
            "EROFS" => Some(Errno::EROFS),
            "EPERM" => Some(Errno::EPERM),
            "ENOENT" => Some(Errno::ENOENT),
            "EACCES" => Some(Errno::EACCES),
            "EIO" => Some(Errno::EIO),
            _ => None,
        };
        if let Some(errno) = errno {
            return errno.into();
        }
    }
    match status {
        409 | 412 => Errno::ESTALE.into(),
        401 => Errno::EPERM.into(),
        404 => Errno::ENOENT.into(),
        500..=599 => Errno::EIO.into(),
        _ => Errno::EACCES.into(),
    }
}

async fn reauthorize_secondary_grant(
    env: &Env,
    session: &Rc<Session>,
    cookie: Option<&str>,
    internal_ro: bool,
) -> Sys<Rc<Session>> {
    let Some(ext) = session.ext_auth.as_ref() else {
        return Ok(session.clone());
    };
    let expected_cg = session.claim_generation.ok_or(Errno::ESTALE)?;
    let io = |e: worker::Error| Error::because(Errno::EIO, e.to_string());
    // R4 H1: Secondary `JobRunner` tokens live in the secondary DO's local `JOBS` table;
    // revalidate live org/sysroot IAM against primary so same-generation downgrade/removal
    // applies monotonically across awaits and post-R2-PUT commits.
    if session.token.is_some() && ext.credential.is_none() {
        return match crate::authorize_sysroot_job_edge(env, ext, expected_cg, internal_ro)
            .await
            .map_err(io)?
        {
            Ok(merged) => {
                let mut next = (**session).clone();
                next.ext_auth = Some(merged);
                Ok(Rc::new(next))
            }
            Err(mut resp) => {
                let status = resp.status_code();
                let body = resp.text().await.ok();
                Err(secondary_reauth_error(status, body.as_deref()))
            }
        };
    }
    match crate::authorize_sysroot_edge_parts(
        env,
        cookie,
        session.instance_id.as_deref(),
        &ext.sysroot_id,
        expected_cg,
        session.token.as_deref(),
    )
    .await
    .map_err(io)?
    {
        Ok((fresh_auth, _, fresh_gen)) => {
            let merged = apply_refreshed_secondary_grant(
                ext,
                expected_cg,
                fresh_auth,
                fresh_gen,
                internal_ro,
            )?;
            let mut next = (**session).clone();
            next.ext_auth = Some(merged);
            Ok(Rc::new(next))
        }
        Err(mut resp) => {
            let status = resp.status_code();
            let body = resp.text().await.ok();
            Err(secondary_reauth_error(status, body.as_deref()))
        }
    }
}

/// Stream-hash every committed R2 chunk `0..chunk_count` sequentially in bounded memory and
/// verify total byte length + concatenated SHA-384 hex against `plan.expected_sha` (R5 H5).
async fn verify_fixed_digest_r2(
    env: &Env,
    plan: &crate::fds::FixedDigestPlan,
) -> std::result::Result<bool, Error> {
    use futures_util::StreamExt as _;
    use sha2::{Digest as _, Sha384};

    let io = |e: worker::Error| Error::because(Errno::EIO, e.to_string());
    let bucket = env.bucket("FILES").map_err(io)?;
    let mut hasher = Sha384::new();
    let mut total = 0u64;
    for (_, key, expected_len) in &plan.chunks {
        let Some(obj) = bucket.get(key).execute().await.map_err(io)? else {
            return Ok(false);
        };
        if obj.size() != *expected_len {
            return Ok(false);
        }
        let mut chunk_read = 0u64;
        if *expected_len > 0 {
            let Some(body) = obj.body() else {
                return Ok(false);
            };
            let mut stream = body.stream().map_err(io)?;
            while let Some(piece) = stream.next().await {
                let piece = piece.map_err(io)?;
                chunk_read = chunk_read.saturating_add(piece.len() as u64);
                if chunk_read > *expected_len {
                    return Ok(false);
                }
                hasher.update(&piece);
            }
        }
        if chunk_read != *expected_len {
            return Ok(false);
        }
        total = total.saturating_add(chunk_read);
    }
    if total != plan.expected_size {
        return Ok(false);
    }
    let actual = os_image::hex(&hasher.finalize());
    Ok(actual.eq_ignore_ascii_case(&plan.expected_sha))
}

async fn discard_uploaded_chunk(env: &Env, state: &State, object: &str) {
    if let Ok(bucket) = env.bucket("FILES")
        && bucket.delete(object).await.is_ok()
    {
        return;
    }
    let key = object.to_owned();
    let _ = transact(state, move |db| {
        db.discard(&key);
        ((), true)
    });
}

async fn bytes(
    env: &Env,
    state: &State,
    session: Rc<Session>,
    cookie: Option<&str>,
    internal_ro: bool,
    call: Call,
) -> Sys<serde_json::Value> {
    let io = |e: worker::Error| Error::because(Errno::EIO, e.to_string());
    let too_many = || {
        Error::because(
            Errno::EINVAL,
            format!("a batch carries at most {INLINE_MAX} bytes a call"),
        )
    };
    let requested = match &call {
        Call::Pread { count, .. } => ("read_bytes_requested", *count),
        Call::Pwrite { data, .. } => ("write_base64_bytes_requested", data.len() as u64),
        _ => ("bytes", 0),
    };
    transact(state, move |db| {
        db.observe(requested.0, requested.1);
        ((), true)
    })
    .map_err(io)?;
    match call {
        Call::Pread {
            fd,
            path,
            offset,
            count,
        } => {
            if count > INLINE_MAX {
                return Err(too_many());
            }
            let (asking, path_arg) = (session.clone(), path.clone());
            let read = transact(state, move |db| {
                let read = asking.of(db).and_then(|acting| {
                    if acting.credential.as_ref().and_then(|c| c.job()).is_some() {
                        return Err(Errno::EPERM.into());
                    }
                    let probe = Call::Pread {
                        fd,
                        path: path_arg.clone(),
                        offset,
                        count,
                    };
                    check_access_and_page_target(db, &asking, &acting, &probe)?;
                    if let Some(credential) = &acting.credential {
                        authorize_process_v1(db, acting.sid.as_deref(), credential, &probe)?;
                    }
                    crate::fds::pread(
                        db,
                        acting.sid.as_deref(),
                        &acting.process,
                        fd.map(FdRef::number),
                        path_arg.as_deref(),
                        offset,
                        count,
                        acting.owner().as_deref(),
                    )
                });
                (read, false)
            })
            .map_err(io)??;
            let (data, size) = match read {
                crate::fds::Read::Bytes(data, size) => (data, size),
                crate::fds::Read::Chunks(parts, size) => {
                    crate::resources::session_io(
                        env,
                        state,
                        session.clone(),
                        false,
                        parts.iter().map(|(_, _, length)| *length).sum(),
                    )
                    .await?;
                    let bucket = env.bucket("FILES").map_err(io)?;
                    let mut data = Vec::new();
                    for (key, offset, length) in parts {
                        let Some(key) = key else {
                            data.resize(data.len() + length as usize, 0);
                            continue;
                        };
                        if let Some(asset) = crate::system::asset(&key) {
                            data.extend(asset_range(env, &asset, offset, length).await?);
                            continue;
                        }
                        let object = bucket
                            .get(&key)
                            .range(Range::OffsetWithLength { offset, length })
                            .execute()
                            .await
                            .map_err(io)?
                            .ok_or(Errno::EIO)?;
                        let body = object.body().ok_or(Errno::EIO)?;
                        data.extend(body.bytes().await.map_err(io)?);
                    }
                    (data, size)
                }
                crate::fds::Read::Asset(asset, offset, length, size) => {
                    crate::resources::session_io(env, state, session.clone(), false, length)
                        .await?;
                    (asset_range(env, &asset, offset, length).await?, size)
                }
            };
            Ok(json!(Data {
                data: data.into(),
                size
            }))
        }
        Call::Pwrite { fd, index, data } => {
            let length = data.len() as u64;
            if length > INLINE_MAX {
                return Err(too_many());
            }
            let fd_ref = fd;
            let fd = fd.number();
            let asking = session.clone();
            let target = transact(state, move |db| {
                let target = asking.of(db).and_then(|acting| {
                    let probe = Call::Pwrite {
                        fd: fd_ref,
                        index,
                        data: Vec::new().into(),
                    };
                    check_access_and_page_target(db, &asking, &acting, &probe)?;
                    if let Some(credential) = &acting.credential {
                        authorize_process_v1(db, acting.sid.as_deref(), credential, &probe)?;
                    }
                    let sid = acting.sid.as_deref().ok_or(Errno::EBADF)?;
                    crate::fds::pwrite(
                        db,
                        sid,
                        &acting.process.cred,
                        fd,
                        index,
                        length,
                        acting.owner().as_deref(),
                    )
                });
                let commit = target.is_ok();
                (target, commit)
            })
            .map_err(io)??;
            let Some((object, mime)) = target else {
                return Ok(json!({ "written": length }));
            };
            crate::resources::session_io(env, state, session.clone(), true, length).await?;
            env.bucket("FILES")
                .map_err(io)?
                .put(&object, data.0)
                .http_metadata(HttpMetadata {
                    content_type: Some(mime),
                    ..Default::default()
                })
                .execute()
                .await
                .map_err(io)?;
            let commit_session = if session.ext_auth.is_some() {
                match reauthorize_secondary_grant(env, &session, cookie, internal_ro).await {
                    Ok(refreshed) if refreshed.ext_auth.as_ref().is_some_and(|e| e.read_only) => {
                        discard_uploaded_chunk(env, state, &object).await;
                        return Err(Errno::EROFS.into());
                    }
                    Ok(refreshed) => refreshed,
                    Err(error) => {
                        discard_uploaded_chunk(env, state, &object).await;
                        return Err(error);
                    }
                }
            } else {
                session
            };
            transact(state, move |db| {
                let probe = Call::Pwrite {
                    fd: fd_ref,
                    index,
                    data: Vec::new().into(),
                };
                let written = commit_session.of(db).and_then(|acting| {
                    check_access_and_page_target(db, &commit_session, &acting, &probe)?;
                    if let Some(credential) = &acting.credential {
                        authorize_process_v1(db, acting.sid.as_deref(), credential, &probe)?;
                    }
                    let sid = acting.sid.clone().ok_or(Errno::EBADF)?;
                    crate::fds::written(
                        db,
                        &sid,
                        &acting.process.cred,
                        fd,
                        index,
                        &object,
                        None,
                        length,
                        acting.owner().as_deref(),
                    )
                });
                if written.is_err() {
                    db.discard(&object);
                }
                (written, true)
            })
            .map_err(io)?
        }
        _ => Err(Errno::ENOSYS.into()),
    }
}

/// Local OS account calls retired from server `/api/sys` (`#57` L3d, Contract v2 §2.1 & §2.12).
fn is_retired_local_account_call(call: &Call) -> bool {
    matches!(
        call,
        Call::Login { .. }
            | Call::Logout
            | Call::Sudo { .. }
            | Call::Passwd { .. }
            | Call::Useradd { .. }
            | Call::Usermod { .. }
            | Call::Userdel { .. }
            | Call::Groupadd { .. }
            | Call::Groupmod { .. }
            | Call::Groupdel { .. }
    )
}

/// The process a page's session runs as: its account, root under sudo if it may. A signed-out
/// browser is its own guest account.
fn process(
    db: &mut Db,
    key: Option<&str>,
    guest: Option<&str>,
    sudo: bool,
    umask: u16,
) -> std::result::Result<Process, Error> {
    Ok(Process {
        cred: caller(db, key, guest, sudo)?,
        umask,
    })
}

/// A page's session's account, root under sudo if it may: as whom its batch acts, and whose
/// credentials an execve snapshots (creds.rs).
pub fn caller(
    db: &mut Db,
    key: Option<&str>,
    guest: Option<&str>,
    sudo: bool,
) -> std::result::Result<Identity, Error> {
    auth::elevated_of(db, key, guest, sudo).map_err(|why| {
        // Not a wheel member: never. One that has not authenticated lately: not yet. (A guest
        // is never a wheel member, so the session's own account is enough to tell.)
        let errno = if db.can_sudo(&auth::identity(db, key)) {
            Errno::EACCES
        } else {
            Errno::EPERM
        };
        Error::because(errno, why)
    })
}

/// Whose a job is: the calling process's snapshot, or the page's account without sudo (its own
/// guest account, signed out), as the tab that follows the job asks without sudo.
fn owner(
    db: &mut Db,
    key: Option<&str>,
    guest: Option<&str>,
    by_process: bool,
    process: &Process,
) -> u32 {
    if by_process {
        process.cred.id
    } else {
        auth::identity_of(db, key, guest).id
    }
}

fn canonical_subpath(path: &str, prefix: &str) -> bool {
    path == prefix
        || (path.starts_with(&format!("{prefix}/"))
            && !path.contains('\0')
            && !path[prefix.len() + 1..]
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".."))
}

fn allowed_proc_path(path: &str) -> bool {
    canonical_subpath(path, "/proc")
        && path != "/proc/self/fd"
        && !path.starts_with("/proc/self/fd/")
        && path != "/proc/self/fdinfo"
        && !path.starts_with("/proc/self/fdinfo/")
}

fn allowed_dev_path_pure(path: &str, persisted_is_device: Option<bool>) -> bool {
    canonical_subpath(path, "/dev")
        && (matches!(path, "/dev/archive" | "/dev/media" | "/dev/system")
            || os_core::parent(path) == "/dev/snd")
        && persisted_is_device.unwrap_or(true)
}

fn allowed_dev_open_with(
    path: &str,
    flags: u32,
    mut is_device: impl FnMut(&str) -> Option<bool>,
) -> bool {
    flags & abi::O_CREAT == 0 && allowed_dev_path_pure(path, is_device(path))
}

/// Ordinary OS process tokens (`credential.job().is_none()`) resolve all filesystem paths via
/// the client kernel's VFS and `/api/fs` v2 handles; direct v1 `/api/sys` filesystem path calls
/// are refused at the server boundary so a chrooted or namespaced process cannot escape.
fn authorize_process_v1_with(
    credential: &Credential,
    call: &Call,
    mut is_device: impl FnMut(&str) -> Option<bool>,
    mut fd_info: impl FnMut(u32) -> Option<(bool, String)>,
) -> std::result::Result<(), Error> {
    if credential.job().is_some() {
        return Ok(());
    }
    match call {
        call if call.is_registry() || is_retired_local_account_call(call) => {
            Err(Errno::ENOSYS.into())
        }
        Call::Getcreds | Call::Kill { .. } | Call::Wait { .. } => Ok(()),
        Call::InotifyAddWatch {
            handle: Some(_), ..
        }
        | Call::InotifyRmWatch { .. } => Ok(()),
        Call::Close { .. } | Call::Ioctl { .. } => Ok(()),
        Call::Open { path, flags, .. } if allowed_dev_open_with(path, *flags, &mut is_device) => {
            Ok(())
        }
        Call::Open { path, flags, .. }
            if allowed_proc_path(path)
                && flags & abi::O_ACCMODE == abi::O_RDONLY
                && flags & (abi::O_CREAT | abi::O_TRUNC) == 0 =>
        {
            Ok(())
        }
        Call::Open {
            path,
            flags,
            size: None,
            sha256: None,
            version: None,
            ..
        } if canonical_subpath(path, "/usr")
            && (*flags & abi::O_PATH) != 0
            && (*flags & !(abi::O_PATH | abi::O_DIRECTORY | abi::O_NOFOLLOW)) == 0 =>
        {
            Ok(())
        }
        Call::Mknod {
            path,
            rdev: Some(_),
            ..
        } if canonical_subpath(path, "/dev") && os_core::parent(path) == "/dev/snd" => Ok(()),
        Call::Stat { path } | Call::Lstat { path }
            if allowed_dev_path_pure(path, is_device(path)) =>
        {
            Ok(())
        }
        Call::Stat { path }
        | Call::Lstat { path }
        | Call::Getdents { path, .. }
        | Call::Access { path, .. }
        | Call::Readlink { path }
            if allowed_proc_path(path) =>
        {
            Ok(())
        }
        Call::Pread {
            fd: None,
            path: Some(path),
            ..
        } if allowed_proc_path(path) => Ok(()),
        Call::Pread {
            fd: Some(fd),
            path: None,
            ..
        } if fd_info(fd.number()).is_none_or(|(is_dev, p)| is_dev || allowed_proc_path(&p)) => {
            Ok(())
        }
        Call::Pwrite { fd, .. } if fd_info(fd.number()).is_none_or(|(is_dev, _)| is_dev) => Ok(()),
        _ => Err(Errno::EPERM.into()),
    }
}

fn authorize_process_v1(
    db: &Db,
    sid: Option<&str>,
    credential: &Credential,
    call: &Call,
) -> std::result::Result<(), Error> {
    authorize_process_v1_with(
        credential,
        call,
        |path| db.persisted_node(path).map(|n| n.is_device()),
        |fd_num| {
            sid.and_then(|s| db.fd(s, fd_num))
                .map(|f| (f.device.is_some(), f.path))
        },
    )
}

/// Session identifier under which `/api/events` looks up inotify watches (`Line.sid`).
///
/// Browser WebSockets always attach `auth::sid(db, key, guest)`, whereas process-token `/api/sys`
/// calls use `acting.sid = "proc <lineage>"` to isolate per-process descriptors. Prefer the browser
/// session `sid` so watches registered by GUI processes (such as `/usr/bin/files`) deliver
/// `{"inotify": ...}` events on the tab's `/api/events` socket, falling back to `acting_sid` when
/// no browser cookie session is present.
fn watch_sid<'a>(browser_sid: Option<&'a str>, acting_sid: Option<&'a str>) -> Option<&'a str> {
    browser_sid.or(acting_sid)
}

fn lightweight_call_probe(call: &Call) -> Call {
    match call {
        Call::Pwrite { fd, index, .. } => Call::Pwrite {
            fd: *fd,
            index: *index,
            data: Vec::new().into(),
        },
        Call::Pread {
            fd,
            path,
            offset,
            count,
        } => Call::Pread {
            fd: *fd,
            path: path.clone(),
            offset: *offset,
            count: *count,
        },
        Call::Ioctl { fd, request, .. } => Call::Ioctl {
            fd: *fd,
            request: *request,
            arg: serde_json::Value::Null,
        },
        other => other.clone(),
    }
}

fn is_read_only(session: &Session, acting: &Acting) -> bool {
    acting.read_only || session.ext_auth.as_ref().is_some_and(|ext| ext.read_only)
}

/// Enforce `acting.read_only` / `ext.read_only` (`EROFS`) and optional `session.page_target`
/// inode/parent verification (`EINVAL` for disallowed call kinds including `Pread`/`Pwrite`/`Ioctl`,
/// `ESTALE` on mismatch). Shared across `run()`, pre-dispatch byte/async gates, and `bytes()`
/// pre-/post-I/O transactions.
fn check_access_and_page_target(
    db: &mut Db,
    session: &Session,
    acting: &Acting,
    call: &Call,
) -> std::result::Result<(), Error> {
    if is_read_only(session, acting) && changes(call) {
        return Err(Errno::EROFS.into());
    }
    let Some(expected) = session.page_target else {
        return Ok(());
    };
    use os_vfs::cloud_http::PageTarget;
    let path = match call {
        Call::Open { path, .. }
        | Call::Lstat { path }
        | Call::Unlink { path }
        | Call::Chmod { path, .. }
        | Call::Access { path, .. } => path,
        _ => return Err(Errno::EINVAL.into()),
    };
    let name = kernel::namei(db, &acting.process.cred, path, false)?;
    if name.path != *path
        || !match expected {
            PageTarget::Inode(ino) => name
                .node
                .as_ref()
                .is_some_and(|n| n.ino == ino && n.link.is_none()),
            PageTarget::MissingIn(ino) => {
                name.node.is_none() && db.node(os_core::parent(path)).is_some_and(|n| n.ino == ino)
            }
        }
    {
        return Err(Errno::ESTALE.into());
    }
    Ok(())
}

/// The call `call`, as `acting` found it: a process's own snapshot, or the session's account
/// (signed in or not, under sudo if it asked).
fn run(
    db: &mut Db,
    session: &Session,
    acting: &Acting,
    call: Call,
) -> std::result::Result<serde_json::Value, Error> {
    let (key, guest) = (session.key.as_deref(), session.guest.as_deref());
    let (process, sid, caller) = (&acting.process, acting.sid.as_deref(), &acting.credential);
    if let Some(credential) = caller {
        crate::executor::authorize(db, credential, &process.cred, &call)?;
        authorize_process_v1(db, sid, credential, &call)?;
        if let Some(driver) = device_probe(&call).driver(db, sid) {
            credential.check_device(driver)?;
        }
    }
    if is_retired_local_account_call(&call) {
        return Err(Error::because(
            Errno::ENOSYS,
            "OS accounts are local; use /api/cloud-auth for cloud sign-in",
        ));
    }
    // Compare inside the same authority transaction as the open, before it creates or truncates.
    check_access_and_page_target(db, session, acting, &call)?;
    if session.page_target.is_some()
        && let Call::Lstat { ref path } = call
    {
        let name = kernel::namei(db, &process.cred, path, false)?;
        let mut value = json!(kernel::stat(db, &process.cred, path, false)?);
        value["version"] = json!(
            name.node
                .and_then(|n| n.file)
                .as_deref()
                .map(crate::db::etag)
        );
        return Ok(value);
    }
    // /proc/self/fd/N names what the descriptor has open; /proc is procfs's.
    let mut call = call;
    let mut proc = false;
    let writing_image = changes(&call);
    let original_view = db.image.clone();
    for (path, follow) in paths(&mut call) {
        db.image = original_view.clone();
        *path = crate::procfs::follow(db, sid, path, follow)?;
        proc |= crate::procfs::is(path);
        if writing_image
            && let Ok(name) = kernel::namei(db, &process.cred, path, follow)
            && crate::system::owns(db, &name.path)
        {
            return Err(Errno::EROFS.into());
        }
    }
    if proc {
        let opening = matches!(call, Call::Open { .. });
        let value = crate::procfs::call(db, sid, &process.cred, call)?;
        // A process's open of /proc is its own descriptor, as any open of its is (fds.rs).
        if opening
            && let (Some(sid), Some(credential), Some(fd)) = (sid, &caller, value["fd"].as_u64())
        {
            db.set_fd_proc(sid, fd as u32, &credential.owner());
        }
        return Ok(value);
    }
    match call {
        Call::Statfs { path } => {
            kernel::stat(db, &process.cred, &path, true)?;
            let real = kernel::namei(db, &process.cred, &path, true)?.path;
            if crate::system::owns(db, &real) {
                return Ok(json!(crate::usr::statfs()));
            }
            Ok(json!(statfs(db)))
        }
        Call::InotifyAddWatch { path, mask, handle } => {
            let browser_sid = if session.ext_auth.is_some() {
                None
            } else {
                auth::sid(db, key, guest)
            };
            let sid = watch_sid(browser_sid.as_deref(), sid).ok_or(Errno::EBADF)?;
            let real = if let Some(handle) = handle {
                let node = crate::cloudfs::verify_handle(
                    db,
                    &session.namespace(),
                    caller.as_ref(),
                    session.fs_auth(),
                    &handle,
                )?;
                if !node.directory {
                    return Err(Error::because(
                        Errno::ENOTDIR,
                        "only a directory's changes are told",
                    ));
                }
                os_core::inode::require(&process.cred, &node, READ | EXEC)?;
                db.name_of(node.ino).ok_or(Errno::ESTALE)?
            } else {
                let stat = kernel::stat(db, &process.cred, &path, true)?;
                if !stat.is_dir() {
                    return Err(Error::because(
                        Errno::ENOTDIR,
                        "only a directory's changes are told",
                    ));
                }
                kernel::access(db, &process.cred, &path, abi::R_OK | abi::X_OK)?;
                // The directory itself, wherever links on the way led.
                kernel::namei(db, &process.cred, &path, true)?.path
            };
            let wd = db
                .add_watch(sid, &real, mask)
                .ok_or_else(|| Error::from(Errno::ENOSPC))?;
            db.set_expiry("watches", sid, auth::now() + crate::fds::IDLE);
            Ok(json!(wd))
        }
        Call::InotifyRmWatch { wd } => {
            let browser_sid = if session.ext_auth.is_some() {
                None
            } else {
                auth::sid(db, key, guest)
            };
            let sid = watch_sid(browser_sid.as_deref(), sid).ok_or(Errno::EBADF)?;
            if db.rm_watch(sid, wd) {
                Ok(serde_json::Value::Null)
            } else {
                Err(Errno::EINVAL.into())
            }
        }
        Call::Mknod {
            path,
            mode,
            rdev: Some(rdev),
        } => crate::dev::mknod(db, process, &path, mode, &rdev).map(|()| serde_json::Value::Null),
        Call::Getcreds => Ok(json!(creds(db, key, &process.cred))),
        call @ (Call::Kill { .. } | Call::Wait { .. }) => {
            // A job is its account's, not root's under sudo: the tab follows it, answers it and
            // cancels it without sudo, and `~` is the account's home.
            let owner = owner(
                db,
                key,
                guest,
                caller.is_some() || session.ext_auth.is_some(),
                process,
            );
            crate::executor::call(db, owner, process, call)
        }
        call @ (Call::Open { .. }
        | Call::Close { .. }
        | Call::Discard { .. }
        | Call::Fchmod { .. }
        | Call::Ioctl { .. }) => {
            let fchmod_target = match &call {
                Call::Fchmod { fd, .. } => sid.and_then(|s| db.fd(s, fd.number())).map(|f| {
                    let path = f
                        .device
                        .clone()
                        .or_else(|| (!f.path.is_empty()).then(|| f.path.clone()));
                    (f.ino, path)
                }),
                _ => None,
            };
            let chmod_fd = match &call {
                Call::Fchmod { fd, .. } if session.fd_epoch.is_some() => Some(fd.number()),
                _ => None,
            };
            let opened_path = match &call {
                Call::Open { path, .. } if session.page_target.is_some() => Some(path.clone()),
                _ => None,
            };
            if is_read_only(session, acting)
                && let Call::Close { fd } = &call
                && let Some(sid) = sid
            {
                let fd_num = fd.number();
                if let Some(found) = db.fd(sid, fd_num) {
                    crate::fds::yours(db, sid, fd_num, acting.owner().as_deref())?;
                    if found.writes()
                        && let Some(file_id) = found.file.as_deref()
                        && crate::system::asset(file_id).is_none()
                        && db.file(file_id).is_some_and(|f| !f.complete())
                    {
                        // Release the descriptor without publishing staged, growing, or recording content.
                        crate::fds::release(db, sid, fd_num);
                        return Err(Errno::EROFS.into());
                    }
                }
            }
            let mut value = crate::fds::call_in_namespace_with_access(
                db,
                sid,
                &session.namespace(),
                process,
                acting.owner().as_deref(),
                caller.as_ref(),
                session.fs_auth(),
                is_read_only(session, acting),
                call,
            )?;
            if let Some((ino, path)) = fchmod_target {
                crate::dev::snd::notify_acl_changed_for_target(db, ino, path.as_deref());
            }
            if let Some(fd) = chmod_fd {
                let ino = db
                    .fd(sid.ok_or(Errno::EBADF)?, fd)
                    .and_then(|f| f.ino)
                    .ok_or(Errno::EBADF)?;
                return Ok(json!(kernel::stat_of(
                    db,
                    &db.inode(ino).ok_or(Errno::ESTALE)?
                )));
            }
            if let Some(path) = opened_path {
                let stat = kernel::stat(db, &process.cred, &path, false)?;
                if let (Some(sid), Some(fd)) = (sid, value["fd"].as_u64())
                    && let Some(desc) = db.fd(sid, fd as u32)
                    && desc.writes()
                    && let Some(file) = desc.file
                {
                    db.bind_upload_target(&file, stat.ino);
                }
                value["stat"] = json!(stat);
                value["fd_epoch"] = json!(crate::fds::compute_epoch_for_db(
                    db,
                    sid.ok_or(Errno::EBADF)?,
                ));
            }
            Ok(value)
        }
        call => {
            let is_rename = matches!(&call, Call::Rename { .. });
            let acl_target = match &call {
                Call::Chmod { path, .. } => Some((path.clone(), true)),
                Call::Chown { path, nofollow, .. }
                | Call::Setxattr { path, nofollow, .. }
                | Call::Removexattr { path, nofollow, .. } => Some((path.clone(), !*nofollow)),
                _ => None,
            }
            .map(|(path, follow)| {
                let resolved = kernel::namei(db, &process.cred, &path, follow).ok();
                let ino = resolved
                    .as_ref()
                    .and_then(|name| name.node.as_ref().map(|n| n.ino))
                    .or_else(|| db.node(&path).map(|n| n.ino));
                let canonical = resolved.map(|name| name.path).unwrap_or(path);
                (ino, canonical)
            });
            let out = kernel::call(db, process, call)?;
            if let Some((ino, canonical)) = acl_target {
                crate::dev::snd::notify_acl_changed_for_target(db, ino, Some(&canonical));
            } else if is_rename {
                crate::dev::snd::reconcile_acl_fingerprints(db);
            }
            Ok(out)
        }
    }
}

/// Whether `call` would change what it names.
fn changes(call: &Call) -> bool {
    match call {
        Call::Open { flags, .. } => {
            flags & abi::O_PATH == 0
                && (flags & abi::O_ACCMODE != abi::O_RDONLY
                    || flags & (abi::O_CREAT | abi::O_TRUNC) != 0)
        }
        Call::Pwrite { .. }
        | Call::Ioctl {
            request: abi::FICLONE,
            ..
        }
        | Call::Discard { .. }
        | Call::Fchmod { .. }
        | Call::Mkdir { .. }
        | Call::Mknod { .. }
        | Call::Rmdir { .. }
        | Call::Unlink { .. }
        | Call::Rename { .. }
        | Call::Link { .. }
        | Call::Symlink { .. }
        | Call::Chmod { .. }
        | Call::Chown { .. }
        | Call::Utimens { .. }
        | Call::Setxattr { .. }
        | Call::Removexattr { .. } => true,
        _ => false,
    }
}

/// The paths `call` names, each with whether it follows a link at its end.
fn paths(call: &mut Call) -> Vec<(&mut String, bool)> {
    match call {
        Call::Stat { path }
        | Call::Getdents { path, .. }
        | Call::Access { path, .. }
        | Call::Chmod { path, .. }
        | Call::Open { path, .. }
        | Call::Statfs { path }
        | Call::Pread {
            path: Some(path), ..
        } => vec![(path, true)],
        Call::Lstat { path }
        | Call::Readlink { path }
        | Call::Mkdir { path, .. }
        | Call::Mknod { path, .. }
        | Call::Rmdir { path }
        | Call::Unlink { path }
        | Call::Symlink { path, .. } => vec![(path, false)],
        Call::Rename { from, to, .. } => vec![(from, false), (to, false)],
        Call::Link { from, to, follow } => {
            let follow = *follow;
            vec![(from, follow), (to, false)]
        }
        Call::Chown { path, nofollow, .. }
        | Call::Utimens { path, nofollow, .. }
        | Call::Getxattr { path, nofollow, .. }
        | Call::Setxattr { path, nofollow, .. }
        | Call::Listxattr { path, nofollow }
        | Call::Removexattr { path, nofollow, .. } => {
            let follow = !*nofollow;
            vec![(path, follow)]
        }
        _ => Vec::new(),
    }
}

/// What statfs(2) tells of the store: blocks of 4 KiB, as many used as its files take, and, as
/// R2 holds as much as it is given, a petabyte free.
fn statfs(db: &Db) -> abi::StatFs {
    const BLOCK: u64 = 4096;
    const FREE: u64 = (1 << 50) / BLOCK;
    let (used, inodes) = db.usage();
    abi::StatFs {
        bsize: BLOCK,
        blocks: used.div_ceil(BLOCK) + FREE,
        bfree: FREE,
        bavail: FREE,
        files: inodes + FREE,
        ffree: FREE,
        namelen: abi::NAME_MAX as u64,
        ..abi::StatFs::default()
    }
}

/// The files the kernel writes as they are read, as /proc's are: /etc/passwd and /etc/group,
/// what libc's getpwnam and getgrnam read, which user space's programs do to name accounts.
pub fn generated(db: &Db, path: &str) -> Option<String> {
    // Every read of a path asks this: the accounts are looked up only for the two files made
    // of them, and the guests for /etc/passwd alone.
    if !matches!(path, "/etc/passwd" | "/etc/group") {
        return None;
    }
    let mut users = db.users();
    users.sort_by_key(|(_, user)| user.id);
    match path {
        "/etc/passwd" => {
            let mut text: String = users
                .iter()
                .map(|(name, user)| {
                    format!(
                        "{name}:x:{}:{}::{}:/bin/sh\n",
                        user.id, user.group, user.home
                    )
                })
                .collect();
            for guest in db.guests() {
                text.push_str(&format!(
                    "{}:x:{}:{}::/guest:/bin/sh\n",
                    guest.name(),
                    guest.uid,
                    guest.gid
                ));
            }
            Some(text)
        }
        "/etc/group" => {
            let mut groups = db.groups();
            groups.sort_by_key(|(_, id)| *id);
            Some(
                groups
                    .iter()
                    .map(|(name, id)| {
                        let members: Vec<&str> = users
                            .iter()
                            .filter(|(_, user)| user.groups.contains(id))
                            .map(|(name, _)| name.as_str())
                            .collect();
                        format!("{name}:x:{id}:{}\n", members.join(","))
                    })
                    .collect(),
            )
        }
        _ => None,
    }
}

/// Make /etc and the files the kernel writes in it, root's, where they are not; /proc, where
/// procfs answers; and all root mountpoints and merged-/usr symlinks so CloudFs v2 sees them.
pub fn ensure(db: &mut Db) {
    for (path, mode) in [
        ("/", 0o755),
        ("/usr", 0o755),
        ("/sys", 0o555),
        ("/proc", 0o555),
        ("/dev", 0o755),
        ("/dev/pts", 0o755),
        ("/dev/snd", 0o755),
        ("/etc", 0o755),
        ("/boot", 0o755),
        ("/mnt", 0o755),
        ("/mnt/local", 0o755),
        ("/mnt/shared", 0o755),
        ("/opt", 0o755),
        ("/opt/private", 0o755),
        ("/run", 0o755),
        ("/srv", 0o755),
        ("/tmp", 0o1777),
        ("/var", 0o755),
    ] {
        if db.persisted_node(path).is_none() {
            db.set_node(path, &Node::directory(0, 0, mode));
        }
    }
    for (path, target) in [
        ("/bin", "usr/bin"),
        ("/sbin", "usr/bin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib"),
    ] {
        if db.persisted_node(path).is_none() {
            db.set_node(path, &Node::symlink(0, 0, target));
        }
    }
    for path in ["/etc/passwd", "/etc/group"] {
        if db.persisted_node(path).is_none() {
            let file = kernel::Fs::empty(db, 0, path);
            db.set_node(path, &Node::file(0, 0, 0o644, file, 0));
        }
    }
}

/// Who the process is.
fn creds(db: &Db, key: Option<&str>, cred: &Identity) -> Creds {
    let view = auth::session_view(db, key);
    let home = db
        .user_by_id(cred.id)
        .map(|(_, user)| user.home)
        .unwrap_or_else(|| "/".into());
    Creds {
        uid: cred.id,
        gid: cred.group,
        groups: cred.groups.iter().copied().collect(),
        user: db.username(cred.id),
        group: db.groupname(cred.group),
        group_names: cred.groups.iter().map(|id| db.groupname(*id)).collect(),
        home,
        signed_in: auth::signed_in(db, key),
        can_sudo: db.can_sudo(cred),
        sudo_active: view["sudo_active"].as_bool().unwrap_or(false),
    }
}

/// A driver's request that asks Realtime, as the session asks it.
struct Asked {
    /// Who asks: a page's session, or a process by its token, which acts as its snapshot.
    session: Rc<Session>,
    fd: u32,
    op: u32,
    arg: serde_json::Value,
}

/// What a networked request was decided to be, before Realtime is asked.
enum Plan {
    /// Send the sound a descriptor writes, with mandatory RFC 9605 SFrame `0x0005` metadata.
    Publish {
        sframe: crate::dev::snd::SFrameMeta,
    },
    /// Hear a sound: its speaker's session, track, pinned SFrame metadata, and what it is.
    Listen {
        speaker: String,
        track: String,
        version: String,
        sframe: crate::dev::snd::SFrameMeta,
        /// The session listening, which alone answers.
        sid: String,
    },
    Answer {
        session: String,
    },
}

type Sys<T> = std::result::Result<T, Error>;

/// A page's session description, from `arg`: what it offers or answers, within bounds.
fn sdp(arg: &serde_json::Value) -> Sys<String> {
    arg["sdp"]
        .as_str()
        .filter(|sdp| !sdp.is_empty() && sdp.len() <= crate::dev::realtime::SDP_MAX)
        .map(str::to_string)
        .ok_or_else(|| Error::because(Errno::EINVAL, "a session description is needed"))
}

/// A driver's request that asks Realtime (dev::networked): decided in one transaction, asked
/// outside any, and recorded in another, as what it makes may not wait on the network inside
/// one. Rate-limited, as each makes a Realtime session.
async fn networked(
    req: &Request,
    env: &Env,
    state: &State,
    asked: Asked,
) -> Sys<serde_json::Value> {
    use crate::dev::{self, realtime};
    let io = |e: worker::Error| Error::because(Errno::EIO, e.to_string());
    let cookie = req.headers().get("Cookie").map_err(io)?;
    let internal_ro = req
        .headers()
        .get(crate::tenancy::HDR_INTERNAL_RO)
        .map_err(io)?
        .as_deref()
        == Some("1");
    realtime::app(env).map_err(|why| Error::because(Errno::ENODEV, why))?;
    let limited = match asked.op {
        abi::SND_LISTEN => auth::limited_by(req, env, "LISTEN_LIMIT", "listen").await,
        abi::SND_ANSWER => Ok(false),
        _ => auth::limited(req, env, "speak").await,
    };
    if limited.map_err(io)? {
        return Err(Error::because(
            Errno::EAGAIN,
            "Too many attempts; please try again later",
        ));
    }
    let Asked {
        session: asker,
        fd,
        op,
        arg,
    } = asked;
    let decided = {
        let (asker, arg) = (asker.clone(), arg.clone());
        transact(state, move |db| {
            let plan = (|| {
                let acting = asker.of(db)?;
                let _process = &acting.process;
                let sid = acting.sid.clone().ok_or(Errno::EBADF)?;
                crate::fds::yours(db, &sid, fd, acting.owner().as_deref())?;
                let request = dev::request(db, &sid, fd)?.ok_or(Errno::ENOTTY)?;
                let rdev = request.node.rdev.clone().unwrap_or_default();
                if let Some(cred) = &acting.credential
                    && rdev == "snd"
                {
                    cred.check_device(&rdev)?;
                }
                Ok(match (op, rdev.as_str()) {
                    (abi::SND_PUBLISH, "snd") => {
                        if is_read_only(&asker, &acting) {
                            return Err(Errno::EROFS.into());
                        }
                        dev::snd::may_publish(&request)?;
                        let sframe = dev::snd::parse_sframe_meta(&arg, &request.device.name)?;
                        Plan::Publish { sframe }
                    }
                    (abi::SND_LISTEN, "snd") => {
                        if request.flags & abi::O_ACCMODE == abi::O_WRONLY {
                            return Err(Errno::EBADF.into());
                        }
                        let (speaker, track, sframe) = dev::snd::heard(&request.device)?;
                        Plan::Listen {
                            speaker,
                            track,
                            version: dev::version(&request.device),
                            sframe,
                            sid: sid.clone(),
                        }
                    }
                    // Only the session that listened answers its pull.
                    (abi::SND_ANSWER, "snd") => {
                        let session = arg["session"].as_str().unwrap_or_default().to_string();
                        let listener = realtime::listener(&sid, &session);
                        let fresh = db
                            .expiry(realtime::LISTENER, &listener)
                            .is_some_and(|due| auth::now() <= due);
                        db.clear_expiry(realtime::LISTENER, &listener);
                        if !fresh {
                            return Err(Error::because(
                                Errno::ENOENT,
                                "No such sound session; listen again",
                            ));
                        }
                        Plan::Answer { session }
                    }
                    _ => return Err(dev::not_for(op)),
                })
            })();
            let commit = plan.is_ok();
            (plan, commit)
        })
        .map_err(io)?
    }?;
    let unreached = |why: String| Error::because(Errno::EIO, why);
    match decided {
        Plan::Publish { sframe } => {
            let mid = arg["mid"].as_str().unwrap_or_default().to_string();
            let (session, answer) = realtime::publish(env, &sdp(&arg)?, &mid)
                .await
                .map_err(unreached)?;
            // R4 H2: Reauthorize secondary grants after external Realtime I/O and reject RO downgrade.
            let asker = reauthorize_secondary_grant(env, &asker, cookie.as_deref(), internal_ro)
                .await?;
            let made = transact(state, move |db| {
                let made = (|| {
                    let acting = asker.of(db)?;
                    if is_read_only(&asker, &acting) {
                        return Err(Errno::EROFS.into());
                    }
                    let sid = acting.sid.clone().ok_or(Errno::EBADF)?;
                    let mut request = dev::request(db, &sid, fd)?.ok_or(Errno::ENOTTY)?;
                    request.ns = asker.namespace();
                    dev::snd::published(db, &request, acting.process.cred.id, &session, sframe)
                })();
                let commit = made.is_ok();
                (made, commit)
            })
            .map_err(io)??;
            let mut made = made;
            made["sdp"] = json!(answer);
            Ok(made)
        }
        Plan::Listen {
            speaker,
            track,
            version,
            sframe,
            sid,
        } => {
            let (session, offer) = realtime::pull(env, &speaker, &track)
                .await
                .map_err(unreached)?;
            // R4 H2: Reauthorize secondary grant + verify `asker.of(db)` and descriptor liveness
            // before persisting listener expiry or returning the SDP offer.
            let asker = reauthorize_secondary_grant(env, &asker, cookie.as_deref(), internal_ro)
                .await?;
            let kept = realtime::listener(&sid, &session);
            transact(state, move |db| {
                let verified: std::result::Result<(), Error> = (|| {
                    let acting = asker.of(db)?;
                    let cur_sid = acting.sid.as_deref().ok_or(Errno::EBADF)?;
                    if cur_sid != sid {
                        return Err(Errno::EBADF.into());
                    }
                    let request = dev::request(db, cur_sid, fd)?.ok_or(Errno::ENOTTY)?;
                    if request.flags & abi::O_ACCMODE == abi::O_WRONLY {
                        return Err(Errno::EBADF.into());
                    }
                    db.set_expiry(
                        realtime::LISTENER,
                        &kept,
                        auth::now() + realtime::ANSWER_TTL,
                    );
                    Ok(())
                })();
                let commit = verified.is_ok();
                (verified, commit)
            })
            .map_err(io)??;
            Ok(json!({
                "session": session,
                "sdp": offer,
                "version": version,
                "sframe": sframe,
            }))
        }
        Plan::Answer { session } => {
            realtime::answer(env, &session, &sdp(&arg)?)
                .await
                .map_err(unreached)?;
            Ok(json!({ "session": session }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_local_account_calls_fail_closed_with_enosys() {
        let cred = proc_credential();
        let retired = [
            Call::Login {
                username: "root".into(),
                password: "pw".into(),
                force: false,
            },
            Call::Logout,
            Call::Sudo {
                password: "pw".into(),
                revoke: false,
            },
            Call::Passwd {
                username: None,
                password: "newpassword123".into(),
                current_password: None,
                force: false,
            },
            Call::Useradd {
                name: "alice".into(),
                create_home: true,
                home: None,
                group: None,
                groups: None,
                password: None,
                short_password: false,
            },
            Call::Usermod {
                name: "alice".into(),
                append: false,
                groups: None,
                group: None,
                home: None,
                move_home: false,
                rename: None,
                lock: false,
                unlock: false,
            },
            Call::Userdel {
                name: "alice".into(),
                remove: false,
                password: None,
            },
            Call::Groupadd {
                name: "devs".into(),
            },
            Call::Groupmod {
                name: "devs".into(),
                new_name: "eng".into(),
            },
            Call::Groupdel { name: "eng".into() },
        ];
        for call in &retired {
            assert!(
                is_retired_local_account_call(call),
                "expected retired: {call:?}"
            );
            assert_eq!(
                authorize_process_v1_with(&cred, call, |_| None, |_| None)
                    .unwrap_err()
                    .errno,
                Errno::ENOSYS,
                "expected ENOSYS for {call:?}"
            );
        }
        assert!(!is_retired_local_account_call(&Call::Getcreds));
    }

    fn proc_credential() -> Credential {
        serde_json::from_value(json!({
            "token": "tok-hash",
            "ns": "user:1001",
            "pid": 42,
            "uid": 1001,
            "gid": 1001,
            "groups": "[1001]",
            "umask": 0o022,
            "generation": null,
            "cloud_access": 1,
            "placement": json!({"kind":"browser","instance_id":"test","cgroup":"/","scope": abi::auth_v2::RemoteScope::full()}).to_string(),
            "owner": "user:1001 42 tok-hash"
        }))
        .unwrap()
    }

    #[test]
    fn authorize_process_v1_permits_dev_stat_and_lstat_while_blocking_escapes() {
        let cred = proc_credential();
        let is_dev = |path: &str| match path {
            "/dev/snd/mic" | "/dev/archive" | "/dev/media" | "/dev/system" => Some(true),
            "/dev/not_a_device" | "/dev/snd/not_a_device" => Some(false),
            _ => None,
        };

        for path in [
            "/dev/snd/mic",
            "/dev/snd/missing",
            "/dev/archive",
            "/dev/media",
            "/dev/system",
        ] {
            assert!(
                authorize_process_v1_with(
                    &cred,
                    &Call::Lstat {
                        path: path.to_string(),
                    },
                    is_dev,
                    |_| None,
                )
                .is_ok(),
                "expected Lstat Ok for {path}"
            );
            assert!(
                authorize_process_v1_with(
                    &cred,
                    &Call::Stat {
                        path: path.to_string(),
                    },
                    is_dev,
                    |_| None,
                )
                .is_ok(),
                "expected Stat Ok for {path}"
            );
        }

        for denied in [
            "/dev",
            "/dev/present",
            "/dev/present/deck",
            "/dev/unknown",
            "/dev/snd",
            "/dev/snd/not_a_device",
            "/dev/snd/a/b",
            "/dev/pts",
            "/dev/pts/0",
            "/dev/../etc/passwd",
            "/dev/snd/../pts/0",
            "/dev/not_a_device",
            "/etc/passwd",
            "/proc/self/fd/0",
        ] {
            assert_eq!(
                authorize_process_v1_with(
                    &cred,
                    &Call::Lstat {
                        path: denied.to_string(),
                    },
                    is_dev,
                    |_| None,
                )
                .unwrap_err()
                .errno,
                Errno::EPERM,
                "expected EPERM for {denied}"
            );
        }

        // Session::fs_auth requires both non-empty X-Fs-Session and X-Fs-Secret.
        let mut s = Session {
            key: None,
            guest: None,
            sudo: false,
            umask: None,
            pid: Some(42),
            token: Some("tok".into()),
            instance_id: None,
            release: None,
            fs_session: Some("fs-sid".into()),
            fs_secret: None,
            page_target: None,
            sysroot_id: None,
            ext_auth: None,
            claim_generation: None,
            fd_epoch: None,
        };
        assert_eq!(s.fs_auth(), None);
        s.fs_secret = Some("fs-sec".into());
        assert_eq!(s.fs_auth(), Some(("fs-sid", "fs-sec")));

        // `/usr` `O_PATH` opens are permitted for accelerator directory handles, while
        // non-`O_PATH`, mutating, or non-canonical `/usr` opens are rejected with `EPERM`.
        assert!(
            authorize_process_v1_with(
                &cred,
                &Call::Open {
                    path: "/usr/bin".to_string(),
                    flags: abi::O_PATH | abi::O_DIRECTORY,
                    mode: 0,
                    size: None,
                    sha256: None,
                    version: None,
                },
                is_dev,
                |_| None,
            )
            .is_ok()
        );
        for (bad_path, bad_flags, bad_size) in [
            ("/usr/bin/utilities", abi::O_RDONLY, None),
            ("/usr/bin", abi::O_PATH | abi::O_WRONLY, None),
            ("/usr/bin", abi::O_PATH | abi::O_CREAT, None),
            ("/usr/../etc", abi::O_PATH | abi::O_DIRECTORY, None),
            ("/usr/bin", abi::O_PATH | abi::O_DIRECTORY, Some(4)),
        ] {
            assert_eq!(
                authorize_process_v1_with(
                    &cred,
                    &Call::Open {
                        path: bad_path.to_string(),
                        flags: bad_flags,
                        mode: 0,
                        size: bad_size,
                        sha256: None,
                        version: None,
                    },
                    is_dev,
                    |_| None,
                )
                .unwrap_err()
                .errno,
                Errno::EPERM,
                "expected EPERM for {bad_path} flags={bad_flags:#o}"
            );
        }
    }

    #[test]
    fn watch_sid_prefers_browser_session_over_process_fd_namespace() {
        assert_eq!(
            watch_sid(Some("session-cookie-hash"), Some("proc lineage-1")),
            Some("session-cookie-hash")
        );
        assert_eq!(
            watch_sid(Some("guest.cookie-hash"), Some("proc lineage-2")),
            Some("guest.cookie-hash")
        );
        assert_eq!(watch_sid(None, Some("proc lineage-3")), Some("proc lineage-3"));
        assert_eq!(watch_sid(None, None), None);
    }

    #[test]
    fn page_target_session_resolves_oslogin_posix_uid_for_delegated_cloud_writes() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 1077, "voiceuser");
        let profile = crate::iam::ensure_oslogin_profile(&mut db, 1077).expect("oslogin profile");
        assert_eq!(profile.posix_uid, 101_077);
        db.set_node("/", &Node::directory(0, 0, 0o755));
        db.set_node("/guest", &Node::directory(0, 0, 0o755));
        db.set_node(
            "/guest/voiceuser",
            &Node::directory(profile.posix_uid, profile.posix_gid, 0o700),
        );
        let (_, token) = auth::issue(&mut db, None, 1077);
        let sr_id = "sr:personal-1077:default:voice";
        let do_name = os_cloud_iam::tenancy::cloudfs_do_name(sr_id);
        crate::cloudfs_claims::allocate_or_recreate_claim(
            &mut db,
            "org:personal-1077",
            "ns:personal-1077:default",
            "voice",
            &do_name,
            1077,
        )
        .expect("allocate named cloudfs claim");
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, do_name, labels_json, created_by, created_at, generation, state) \
             VALUES(?, 'org:personal-1077', 'ns:personal-1077:default', 'voice', 'Voice', 'cloudfs', ?, '{}', 1077, 1, '0123456789abcdef0123456789abcdef', 'ready')",
            vec![crate::db::text(sr_id), crate::db::text(&do_name)],
        );
        let home_ino = db.node("/guest/voiceuser").expect("home dir").ino;
        // Missing or retired default `X-OS-Sysroot` must fail closed (`EACCES`).
        for bad_sr in [None, Some(abi::sysroot::DEFAULT_SYSROOT_ID.to_owned())] {
            let denied = Session {
                page_target: Some(os_vfs::cloud_http::PageTarget::MissingIn(home_ino)),
                sysroot_id: bad_sr,
                ext_auth: None,
                claim_generation: None,
                fd_epoch: None,
                key: Some(auth::token_hash(&token)),
                guest: None,
                sudo: false,
                umask: Some(0o022),
                pid: None,
                token: None,
                instance_id: None,
                release: None,
                fs_session: None,
                fs_secret: None,
            };
            assert_eq!(denied.of(&mut db).err().map(|e| e.errno), Some(Errno::EACCES));
        }
        let sess_key = auth::token_hash(&token);
        // H1: Even a valid named `X-OS-Sysroot` MUST NOT execute against primary `filesystem` DO
        // without edge-authorized `ext_auth` routed to the target secondary DO.
        let primary_named = Session {
            page_target: Some(os_vfs::cloud_http::PageTarget::MissingIn(home_ino)),
            sysroot_id: Some(sr_id.into()),
            ext_auth: None,
            claim_generation: None,
            fd_epoch: None,
            key: Some(sess_key.clone()),
            guest: None,
            sudo: false,
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        assert_eq!(
            primary_named.of(&mut db).err().map(|e| e.errno),
            Some(Errno::EACCES)
        );
        // Authorize on primary, then execute on an isolated secondary DO DB.
        let grant = crate::tenancy::authorize_sysroot(
            &db,
            sr_id,
            None,
            None,
            Some(&sess_key),
            None,
        )
        .expect("primary authorizes named cloudfs claim");
        let mut sec_db = Db::test_authority();
        sec_db.set_meta("sysroot_id", sr_id);
        sec_db.set_meta("sysroot_generation", &grant.generation);
        sec_db.set_meta("sysroot_claim_generation", "1");
        sec_db.set_node("/", &Node::directory(0, 0, 0o755));
        sec_db.set_node("/guest", &Node::directory(0, 0, 0o755));
        sec_db.set_node(
            "/guest/voiceuser",
            &Node::directory(profile.posix_uid, profile.posix_gid, 0o700),
        );
        let sec_home_ino = sec_db.node("/guest/voiceuser").expect("sec home dir").ino;
        let session = Session {
            page_target: Some(os_vfs::cloud_http::PageTarget::MissingIn(sec_home_ino)),
            sysroot_id: Some(sr_id.into()),
            ext_auth: Some(grant.clone()),
            claim_generation: Some(1),
            fd_epoch: None,
            key: Some(sess_key.clone()),
            guest: None,
            sudo: false,
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        // Reject when `ext_auth` targets a different DO (`primary` has no `sysroot_id` meta).
        assert_eq!(
            session.of(&mut db).err().map(|e| e.errno),
            Some(Errno::EACCES)
        );
        let acting = session
            .of(&mut sec_db)
            .expect("authorized secondary page_target session");
        assert_eq!(acting.process.cred.id, profile.posix_uid);
        assert_eq!(acting.process.cred.group, profile.posix_gid);
        assert_eq!(acting.sid.as_deref(), Some(sess_key.as_str()));
        assert!(!acting.read_only);
        // Delegated streaming open (e.g. `stream talk.weba`) succeeds against 0700 OS Login home
        // on the secondary DO (and never touches primary DB).
        let opened = run(
            &mut sec_db,
            &session,
            &acting,
            Call::Open {
                path: "/guest/voiceuser/talk.weba".into(),
                flags: abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_APPEND,
                mode: 0o666,
                size: None,
                sha256: None,
                version: None,
            },
        )
        .expect("delegated recording open in OS Login home");
        assert!(opened["fd"].as_u64().is_some());
        assert!(db.node("/guest/voiceuser/talk.weba").is_none());
        // Secondary `JobRunner` local `JOBS` token authenticates cleanly when `ext.credential` is None.
        let mut job_grant = grant;
        job_grant.credential = None;
        let job_tok = "job-secret-token";
        sec_db.job_credential(
            "job-1",
            &auth::token_hash(job_tok),
            &Identity {
                id: profile.posix_uid,
                group: profile.posix_gid,
                groups: [profile.posix_gid].into(),
            },
            0o022,
            auth::now(),
        );
        let job_session = Session {
            page_target: None,
            sysroot_id: Some(sr_id.into()),
            ext_auth: Some(job_grant),
            claim_generation: Some(1),
            fd_epoch: None,
            key: None,
            guest: None,
            sudo: false,
            umask: None,
            pid: None,
            token: Some(job_tok.into()),
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        let job_acting = job_session
            .of(&mut sec_db)
            .expect("secondary job credential resolves");
        assert_eq!(
            job_acting.credential.as_ref().and_then(|c| c.job()).as_deref(),
            Some("job-1")
        );
        // Arbitrary non-job token with `ext.credential == None` fails closed with EPERM.
        let mut bad_job_session = job_session;
        bad_job_session.token = Some("not-a-job-token".into());
        assert_eq!(
            bad_job_session.of(&mut sec_db).err().map(|e| e.errno),
            Some(Errno::EPERM)
        );
    }

    #[test]
    fn b2_sys_run_permission_hooks_catch_symlinks_parent_dirs_and_fchmod() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o755));
        db.set_node("/dev", &Node::directory(0, 0, 0o755));
        db.set_node("/dev/snd", &Node::directory(0, 0, 0o755));
        db.set_node("/tmp", &Node::directory(0, 0, 0o1777));
        db.set_node("/tmp/unrelated", &Node::file(1001, 1001, 0o644, String::new(), 0));
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 1001, "alice");
        crate::test_sql::user(&mut db, 1002, "bob");

        let mut snd_node = Node::file(1001, 1001, 0o666, String::new(), 0);
        snd_node.file = None;
        snd_node.rdev = Some("snd".into());
        db.set_node("/dev/snd/alice", &snd_node);
        let dev = crate::db::Device {
            name: "/dev/snd/alice".into(),
            owner: 1001,
            path: String::new(),
            media: None,
        };
        db.set_device(&dev, 100);
        let meta = crate::dev::snd::SFrameMeta {
            stream_id: "/dev/snd/alice#s1".into(),
            ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(vec![0x22; crate::dev::snd::ML_DSA_87_PK_LEN]),
            key_epoch: 0,
            required_key_epoch: 0,
            sframe_suite: crate::dev::snd::SFRAME_SUITE_AES_256_GCM_SHA512_128.into(),
        };
        let (_, alice_tok) = auth::issue(&mut db, None, 1001);
        let (_, bob_tok) = auth::issue(&mut db, None, 1002);
        let (_, root_tok) = auth::issue(&mut db, None, 0);
        let mk_session = |tok: &str| Session {
            page_target: None,
            sysroot_id: None,
            ext_auth: None,
            claim_generation: None,
            fd_epoch: None,
            key: Some(auth::token_hash(tok)),
            guest: None,
            sudo: false,
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        let alice_sess = mk_session(&alice_tok);
        let bob_sess = mk_session(&bob_tok);
        let root_sess = mk_session(&root_tok);
        let alice_act = alice_sess.of(&mut db).unwrap();
        let bob_act = bob_sess.of(&mut db).unwrap();
        let root_act = root_sess.of(&mut db).unwrap();

        let pub_req = crate::dev::Request {
            device: dev,
            node: db.node("/dev/snd/alice").unwrap(),
            sid: alice_act.sid.clone().unwrap(),
            fd: 3,
            flags: abi::O_WRONLY,
            ns: alice_sess.namespace(),
            credential: None,
            fs_auth: None,
        };
        crate::dev::snd::published(&mut db, &pub_req, 1001, "cf-1", meta).unwrap();
        let _ = crate::db::take_told();

        // Symlink alias to `/dev/snd/alice` and `/dev/snd`.
        db.set_node("/tmp/alias-alice", &Node::symlink(1001, 1001, "/dev/snd/alice"));
        db.set_node("/tmp/alias-snd", &Node::symlink(0, 0, "/dev/snd"));

        let req_epoch = |db: &Db| {
            crate::dev::snd::sframe_meta(&db.device("/dev/snd/alice").unwrap())
                .unwrap()
                .required_key_epoch
        };

        // Unrelated chmod does not bump required_key_epoch.
        run(
            &mut db,
            &alice_sess,
            &alice_act,
            Call::Chmod { path: "/tmp/unrelated".into(), mode: 0o600 },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 0);

        // Unauthorized chmod (bob on alice's sound via symlink) fails and does NOT bump.
        assert!(
            run(
                &mut db,
                &bob_sess,
                &bob_act,
                Call::Chmod { path: "/tmp/alias-alice".into(), mode: 0o600 },
            )
            .is_err()
        );
        assert_eq!(req_epoch(&db), 0);

        // Chmod through symlink alias bumps required_key_epoch -> 1 (reflected in sframe_sync & read)!
        run(
            &mut db,
            &alice_sess,
            &alice_act,
            Call::Chmod { path: "/tmp/alias-alice".into(), mode: 0o640 },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 1);
        let sync = crate::dev::snd::sync_streams_for_socket(
            &db,
            Some(1001),
            alice_act.sid.as_deref(),
            Some(&alice_sess.namespace()),
        );
        assert_eq!(sync.len(), 1);
        assert_eq!(sync[0]["required_key_epoch"], 1);

        // Setxattr & Removexattr (POSIX ACL) through symlink alias bump required_key_epoch -> 2 -> 3.
        let acl_json = serde_json::to_vec(&json!({
            "user": 6,
            "group": 0,
            "other": 0,
            "mask": 4,
            "users": { "1002": 4 },
            "groups": {},
        }))
        .unwrap();
        run(
            &mut db,
            &alice_sess,
            &alice_act,
            Call::Setxattr {
                path: "/tmp/alias-alice".into(),
                name: "system.posix_acl_access".into(),
                value: acl_json.into(),
                flags: 0,
                nofollow: false,
            },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 2);
        run(
            &mut db,
            &alice_sess,
            &alice_act,
            Call::Removexattr {
                path: "/tmp/alias-alice".into(),
                name: "system.posix_acl_access".into(),
                nofollow: false,
            },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 3);

        // lchown (nofollow: true) on the symlink itself does NOT touch the device inode -> stays 3.
        run(
            &mut db,
            &root_sess,
            &root_act,
            Call::Chown { path: "/tmp/alias-alice".into(), uid: Some(1001), gid: None, nofollow: true },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 3);

        // chown (nofollow: false) through the symlink DOES bump -> 4.
        run(
            &mut db,
            &root_sess,
            &root_act,
            Call::Chown { path: "/tmp/alias-alice".into(), uid: Some(1001), gid: Some(1001), nofollow: false },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 4);

        // Tightening parent dir `/dev/snd` via symlink bumps -> 5; `/dev` -> 6; `/` -> 7.
        for (dir_path, expected) in [("/tmp/alias-snd", 5), ("/dev", 6), ("/", 7)] {
            run(
                &mut db,
                &root_sess,
                &root_act,
                Call::Chmod { path: dir_path.into(), mode: 0o711 },
            )
            .unwrap();
            assert_eq!(req_epoch(&db), expected, "parent chmod on {dir_path}");
        }

        // Restore `/`, `/dev`, `/dev/snd` search bits for opening fd tests (8, 9, 10).
        for dir_path in ["/", "/dev", "/dev/snd"] {
            run(
                &mut db,
                &root_sess,
                &root_act,
                Call::Chmod { path: dir_path.into(), mode: 0o755 },
            )
            .unwrap();
        }
        assert_eq!(req_epoch(&db), 10);

        // fchmod on open device fd bumps -> 11.
        let dev_open = run(
            &mut db,
            &alice_sess,
            &alice_act,
            Call::Open {
                path: "/dev/snd/alice".into(),
                flags: abi::O_RDONLY,
                mode: 0,
                size: None,
                sha256: None,
                version: None,
            },
        )
        .unwrap();
        let dev_fd = dev_open["fd"].as_u64().unwrap() as u32;
        run(
            &mut db,
            &alice_sess,
            &alice_act,
            Call::Fchmod { fd: abi::FdRef::from(dev_fd), mode: 0o600 },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 11);

        // fchmod on open parent directory `/dev/snd` fd bumps -> 12.
        let dir_open = run(
            &mut db,
            &root_sess,
            &root_act,
            Call::Open {
                path: "/dev/snd".into(),
                flags: abi::O_RDONLY | abi::O_DIRECTORY,
                mode: 0,
                size: None,
                sha256: None,
                version: None,
            },
        )
        .unwrap();
        let dir_fd = dir_open["fd"].as_u64().unwrap() as u32;
        run(
            &mut db,
            &root_sess,
            &root_act,
            Call::Fchmod { fd: abi::FdRef::from(dir_fd), mode: 0o700 },
        )
        .unwrap();
        assert_eq!(req_epoch(&db), 12);
        // No pending fingerprint drift after sys.rs updated acl_fingerprint in-place.
        assert!(crate::dev::snd::reconcile_acl_fingerprints(&mut db).is_empty());
    }

    #[test]
    fn stepped_up_page_target_batch_still_enforces_authorize_sysroot() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 801, "alice");
        let (_, root_tok) = auth::issue(&mut db, None, 0);
        let root_key = auth::token_hash(&root_tok);
        let mut root_s = db.session(&root_key).unwrap();
        root_s.sudo_until = auth::now() + 300;
        db.set_session(&root_key, &root_s);

        let alice_caller = crate::tenancy::ApiCaller {
            uid: 801,
            username: "alice".into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        };
        assert_eq!(
            crate::tenancy::create_sysroot_db(
                &mut db,
                &alice_caller,
                "personal-801",
                "default",
                os_cloud_iam::tenancy::CreateSysrootReq {
                    slug: "data".into(),
                    display_name: String::new(),
                    backing: abi::sysroot::SysrootBacking::Cloudfs,
                    image_ref: None,
                    labels: std::collections::BTreeMap::new(),
                    bootable: false,
                },
            )
            .status,
            201
        );

        let stepped_page = Session {
            page_target: Some(os_vfs::cloud_http::PageTarget::Inode(1)),
            sysroot_id: Some("sr:personal-801:default:data".into()),
            ext_auth: None,
            claim_generation: None,
            fd_epoch: None,
            key: Some(root_key.clone()),
            guest: None,
            sudo: true,
            umask: None,
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        assert_eq!(
            stepped_page
                .of(&mut db)
                .err()
                .expect("stepped-up root page batch must NOT bypass authorize_sysroot")
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            crate::tenancy::authorize_sysroot(
                &db,
                "sr:personal-801:default:data",
                None,
                None,
                Some(&root_key),
                None,
            )
            .err(),
            Some(Errno::EACCES)
        );

        // Missing sysroot_id on stepped-up page batch is also EACCES.
        let mut missing_sr = stepped_page;
        missing_sr.sysroot_id = None;
        assert_eq!(missing_sr.of(&mut db).err().unwrap().errno, Errno::EACCES);
    }

    #[test]
    fn h2_pread_and_pwrite_enforce_read_only_and_page_target() {
        let mut sec_db = Db::test_authority();
        let sr_id = "sr:personal-1001:default:data";
        sec_db.set_meta("sysroot_id", sr_id);
        sec_db.set_meta("sysroot_generation", "0123456789abcdef0123456789abcdef");
        sec_db.set_meta("sysroot_claim_generation", "1");
        sec_db.set_node("/", &Node::directory(0, 0, 0o755));
        sec_db.set_node(
            "/file.txt",
            &Node::file(101_001, 101_001, 0o644, "f1".to_string(), 5),
        );
        let file_ino = sec_db.node("/file.txt").unwrap().ino;

        let ro_grant = crate::tenancy::AuthorizedSysroot {
            sysroot_id: sr_id.into(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
            generation: "0123456789abcdef0123456789abcdef".into(),
            read_only: true,
            root_squashed: false,
            credential: None,
            uid: 101_001,
            gid: 101_001,
            groups: vec![101_001],
            ns: "session.test-sess".into(),
            cloud_uid: Some(1001),
            sa_principal: None,
        };
        let ro_session = Session {
            page_target: None,
            sysroot_id: Some(sr_id.into()),
            ext_auth: Some(ro_grant.clone()),
            claim_generation: Some(1),
            fd_epoch: None,
            key: Some("test-sess".into()),
            guest: None,
            sudo: true, // Must NOT escalate on secondary DO!
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        let ro_acting = ro_session.of(&mut sec_db).expect("ro secondary acting");
        assert!(ro_acting.read_only);
        assert_eq!(ro_acting.process.cred.id, 101_001);

        // Read-only Pwrite MUST return EROFS even with an existing writable fd.
        let pwrite = Call::Pwrite {
            fd: FdRef::Fd(3),
            index: 0,
            data: b"abc".to_vec().into(),
        };
        assert_eq!(
            check_access_and_page_target(&mut sec_db, &ro_session, &ro_acting, &pwrite)
                .err()
                .map(|e| e.errno),
            Some(Errno::EROFS)
        );
        // Read-only O_RDONLY | O_TRUNC also returns EROFS, whereas O_PATH | O_TRUNC does not mutate.
        let trunc_open = Call::Open {
            path: "/file.txt".into(),
            flags: abi::O_RDONLY | abi::O_TRUNC,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        };
        assert_eq!(
            check_access_and_page_target(&mut sec_db, &ro_session, &ro_acting, &trunc_open)
                .err()
                .map(|e| e.errno),
            Some(Errno::EROFS)
        );
        let path_open = Call::Open {
            path: "/file.txt".into(),
            flags: abi::O_PATH | abi::O_TRUNC,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        };
        assert!(check_access_and_page_target(&mut sec_db, &ro_session, &ro_acting, &path_open).is_ok());

        // Read-only Pread without page_target is allowed by the gate.
        let pread_path = Call::Pread {
            fd: None,
            path: Some("/file.txt".into()),
            offset: 0,
            count: 5,
        };
        assert!(check_access_and_page_target(&mut sec_db, &ro_session, &ro_acting, &pread_path).is_ok());

        // With `page_target` set, path-based Pread and fd-based Pwrite are rejected (`EINVAL` / `EROFS`).
        let mut rw_grant = ro_grant;
        rw_grant.read_only = false;
        let pt_session = Session {
            page_target: Some(os_vfs::cloud_http::PageTarget::Inode(file_ino)),
            sysroot_id: Some(sr_id.into()),
            ext_auth: Some(rw_grant),
            claim_generation: Some(1),
            fd_epoch: None,
            key: Some("test-sess".into()),
            guest: None,
            sudo: false,
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        let pt_acting = pt_session.of(&mut sec_db).expect("rw secondary acting");
        assert_eq!(
            check_access_and_page_target(&mut sec_db, &pt_session, &pt_acting, &pread_path)
                .err()
                .map(|e| e.errno),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            check_access_and_page_target(&mut sec_db, &pt_session, &pt_acting, &pwrite)
                .err()
                .map(|e| e.errno),
            Some(Errno::EINVAL)
        );
        // Matching Lstat passes; wrong inode returns ESTALE.
        let lstat = Call::Lstat {
            path: "/file.txt".into(),
        };
        assert!(check_access_and_page_target(&mut sec_db, &pt_session, &pt_acting, &lstat).is_ok());
        let mut stale_session = pt_session;
        stale_session.page_target = Some(os_vfs::cloud_http::PageTarget::Inode(file_ino + 99));
        assert_eq!(
            check_access_and_page_target(&mut sec_db, &stale_session, &pt_acting, &lstat)
                .err()
                .map(|e| e.errno),
            Some(Errno::ESTALE)
        );
    }

    #[test]
    fn h1_secondary_session_checks_generation_and_refreshed_read_only() {
        let mut sec_db = Db::test_authority();
        let sr_id = "sr:personal-1001:default:recreate";
        let gen1 = "0123456789abcdef0123456789abcdef";
        sec_db.set_meta("sysroot_id", sr_id);
        sec_db.set_meta("sysroot_generation", gen1);
        sec_db.set_meta("sysroot_claim_generation", "1");

        let grant = crate::tenancy::AuthorizedSysroot {
            sysroot_id: sr_id.into(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
            generation: gen1.into(),
            read_only: false,
            root_squashed: false,
            credential: None,
            uid: 101_001,
            gid: 101_001,
            groups: vec![101_001],
            ns: "session.test-h1".into(),
            cloud_uid: Some(1001),
            sa_principal: None,
        };
        let mut session = Session {
            page_target: None,
            sysroot_id: Some(sr_id.into()),
            ext_auth: Some(grant.clone()),
            claim_generation: Some(1),
            fd_epoch: None,
            key: Some("test-h1".into()),
            guest: None,
            sudo: false,
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        assert!(session.of(&mut sec_db).is_ok());

        // Missing or mismatched numeric `sysroot_claim_generation` returns ESTALE.
        session.claim_generation = None;
        assert_eq!(session.of(&mut sec_db).err().map(|e| e.errno), Some(Errno::ESTALE));
        session.claim_generation = Some(1);
        sec_db.set_meta("sysroot_claim_generation", "2");
        assert_eq!(session.of(&mut sec_db).err().map(|e| e.errno), Some(Errno::ESTALE));

        // Bumped random `sysroot_generation` also returns ESTALE even if numeric matches.
        sec_db.set_meta("sysroot_claim_generation", "1");
        sec_db.set_meta("sysroot_generation", "fedcba9876543210fedcba9876543210");
        assert_eq!(session.of(&mut sec_db).err().map(|e| e.errno), Some(Errno::ESTALE));

        // `present-deck:` grants are never accepted on `/api/sys`.
        sec_db.set_meta("sysroot_generation", gen1);
        let mut deck_sess = session.clone();
        deck_sess.ext_auth.as_mut().unwrap().ns = "present-deck:room".into();
        assert_eq!(deck_sess.of(&mut sec_db).err().map(|e| e.errno), Some(Errno::EACCES));

        // Post-await grant refresh enforces generation parity, identity parity, and RO downgrade.
        let mut downgraded = grant.clone();
        downgraded.read_only = true;
        let merged = apply_refreshed_secondary_grant(&grant, 1, downgraded, 1, false).unwrap();
        assert!(merged.read_only, "mid-flight downgrade to read-only must take effect");

        let mut ro_prev = grant.clone();
        ro_prev.read_only = true;
        let stayed_ro = apply_refreshed_secondary_grant(&ro_prev, 1, grant.clone(), 1, false).unwrap();
        assert!(stayed_ro.read_only, "read-only batch must never widen mid-flight");

        let mut stale_gen = grant.clone();
        stale_gen.generation = "fedcba9876543210fedcba9876543210".into();
        assert_eq!(
            apply_refreshed_secondary_grant(&grant, 1, stale_gen, 1, false)
                .err()
                .map(|e| e.errno),
            Some(Errno::ESTALE)
        );
        assert_eq!(
            apply_refreshed_secondary_grant(&grant, 1, grant.clone(), 2, false)
                .err()
                .map(|e| e.errno),
            Some(Errno::ESTALE)
        );
        let mut switched_user = grant.clone();
        switched_user.uid = 102_002;
        assert_eq!(
            apply_refreshed_secondary_grant(&grant, 1, switched_user, 1, false)
                .err()
                .map(|e| e.errno),
            Some(Errno::EACCES)
        );
        assert_eq!(
            secondary_reauth_error(409, Some(r#"{"errno":"ESTALE"}"#)).errno,
            Errno::ESTALE
        );
        assert_eq!(secondary_reauth_error(403, None).errno, Errno::EACCES);
    }

    #[test]
    fn h2_read_only_blocks_ficlone_and_unpublished_close_without_mutating() {
        let mut sec_db = Db::test_authority();
        let sr_id = "sr:personal-1001:default:roguard";
        let sr_gen = "0123456789abcdef0123456789abcdef";
        sec_db.set_meta("sysroot_id", sr_id);
        sec_db.set_meta("sysroot_generation", sr_gen);
        sec_db.set_meta("sysroot_claim_generation", "1");
        let uid = 101_001;
        let sid = "test-h2-sid";
        sec_db.set_node("/", &Node::directory(uid, uid, 0o755));

        let base_file = kernel::Fs::empty(&mut sec_db, uid, "/target.txt");
        sec_db.set_node("/target.txt", &Node::file(uid, uid, 0o644, base_file.clone(), 0));
        let src_file = kernel::Fs::empty(&mut sec_db, uid, "/src.txt");
        sec_db.set_node("/src.txt", &Node::file(uid, uid, 0o644, src_file.clone(), 0));

        let rw_grant = crate::tenancy::AuthorizedSysroot {
            sysroot_id: sr_id.into(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
            generation: sr_gen.into(),
            read_only: false,
            root_squashed: false,
            credential: None,
            uid,
            gid: uid,
            groups: vec![uid],
            ns: format!("session.{sid}"),
            cloud_uid: Some(1001),
            sa_principal: None,
        };
        let rw_session = Session {
            page_target: None,
            sysroot_id: Some(sr_id.into()),
            ext_auth: Some(rw_grant.clone()),
            claim_generation: Some(1),
            fd_epoch: None,
            key: Some(sid.into()),
            guest: None,
            sudo: false,
            umask: Some(0o022),
            pid: None,
            token: None,
            instance_id: None,
            release: None,
            fs_session: None,
            fs_secret: None,
        };
        let rw_acting = rw_session.of(&mut sec_db).unwrap();

        let mut ro_grant = rw_grant;
        ro_grant.read_only = true;
        let mut ro_session = rw_session.clone();
        ro_session.ext_auth = Some(ro_grant);
        let ro_acting = ro_session.of(&mut sec_db).unwrap();

        // Open source (RO) and staged replacement (RW) while caller still has write access.
        let src_fd = run(
            &mut sec_db,
            &rw_session,
            &rw_acting,
            Call::Open {
                path: "/src.txt".into(),
                flags: abi::O_RDONLY,
                mode: 0,
                size: None,
                sha256: None,
                version: None,
            },
        )
        .unwrap()["fd"]
            .as_u64()
            .unwrap() as u32;
        let staged_fd = run(
            &mut sec_db,
            &rw_session,
            &rw_acting,
            Call::Open {
                path: "/target.txt".into(),
                flags: abi::O_WRONLY | abi::O_TRUNC,
                mode: 0o644,
                size: Some(0),
                sha256: None,
                version: None,
            },
        )
        .unwrap()["fd"]
            .as_u64()
            .unwrap() as u32;
        let staged_file_id = sec_db.fd(sid, staged_fd).unwrap().file.unwrap();
        assert_ne!(staged_file_id, base_file);
        assert_eq!(
            sec_db.node("/target.txt").unwrap().file.as_deref(),
            Some(base_file.as_str())
        );

        // After downgrade to read-only, FICLONE into existing writable fd returns EROFS.
        assert!(changes(&Call::Ioctl {
            fd: FdRef::Fd(staged_fd),
            request: abi::FICLONE,
            arg: json!(src_fd),
        }));
        assert_eq!(
            run(
                &mut sec_db,
                &ro_session,
                &ro_acting,
                Call::Ioctl {
                    fd: FdRef::Fd(staged_fd),
                    request: abi::FICLONE,
                    arg: json!(src_fd),
                },
            )
            .err()
            .map(|e| e.errno),
            Some(Errno::EROFS)
        );
        assert_eq!(
            sec_db.node("/target.txt").unwrap().file.as_deref(),
            Some(base_file.as_str()),
            "FICLONE must not replace inode under read-only grant"
        );

        // Closing the completed-size staged replacement under read-only releases fd, returns EROFS,
        // and does NOT publish replacement over `/target.txt`.
        assert_eq!(
            run(
                &mut sec_db,
                &ro_session,
                &ro_acting,
                Call::Close {
                    fd: FdRef::Fd(staged_fd),
                },
            )
            .err()
            .map(|e| e.errno),
            Some(Errno::EROFS)
        );
        assert!(sec_db.fd(sid, staged_fd).is_none(), "staged fd should be released");
        assert_eq!(
            sec_db.node("/target.txt").unwrap().file.as_deref(),
            Some(base_file.as_str()),
            "RO close must not publish staged replacement"
        );
        assert!(!sec_db.file(&staged_file_id).unwrap().complete());

        // Growing (size: None) file opened under RW: RO close releases fd, returns EROFS, keeps incomplete.
        let grow_fd = run(
            &mut sec_db,
            &rw_session,
            &rw_acting,
            Call::Open {
                path: "/grow.bin".into(),
                flags: abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL,
                mode: 0o644,
                size: None,
                sha256: None,
                version: None,
            },
        )
        .unwrap()["fd"]
            .as_u64()
            .unwrap() as u32;
        let grow_file_id = sec_db.fd(sid, grow_fd).unwrap().file.unwrap();
        assert_eq!(
            run(
                &mut sec_db,
                &ro_session,
                &ro_acting,
                Call::Close {
                    fd: FdRef::Fd(grow_fd),
                },
            )
            .err()
            .map(|e| e.errno),
            Some(Errno::EROFS)
        );
        assert!(sec_db.fd(sid, grow_fd).is_none());
        assert!(!sec_db.file(&grow_file_id).unwrap().complete());

        // Recording (O_APPEND) file opened under RW: RO close releases fd, returns EROFS,
        // and neither finishes nor unlinks the recording.
        let rec_fd = run(
            &mut sec_db,
            &rw_session,
            &rw_acting,
            Call::Open {
                path: "/rec.weba".into(),
                flags: abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_APPEND,
                mode: 0o644,
                size: None,
                sha256: None,
                version: None,
            },
        )
        .unwrap()["fd"]
            .as_u64()
            .unwrap() as u32;
        let rec_file_id = sec_db.fd(sid, rec_fd).unwrap().file.unwrap();
        assert_eq!(
            run(
                &mut sec_db,
                &ro_session,
                &ro_acting,
                Call::Close {
                    fd: FdRef::Fd(rec_fd),
                },
            )
            .err()
            .map(|e| e.errno),
            Some(Errno::EROFS)
        );
        assert!(sec_db.fd(sid, rec_fd).is_none());
        assert!(sec_db.node("/rec.weba").is_some(), "RO close must not unlink empty recording");
        assert!(!sec_db.file(&rec_file_id).unwrap().complete());

        // Closing a read-only descriptor still succeeds under a read-only grant.
        assert!(
            run(
                &mut sec_db,
                &ro_session,
                &ro_acting,
                Call::Close {
                    fd: FdRef::Fd(src_fd),
                },
            )
            .is_ok()
        );
    }
}
