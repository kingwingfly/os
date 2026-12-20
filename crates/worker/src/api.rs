//! The authority's requests: each decides and writes in one synchronous transaction, after any
//! awaiting (reading the body, hashing a password) is done. It never touches file bytes; the
//! Worker asks it whether it may, and tells it what it wrote.
use base64::Engine;
use crate::db::{Db, File, transact};
use crate::{auth, commands, jobs};
use os_core::{mime, permissions::*, resolve};
use serde::Deserialize;
use serde_json::{Value, json};
use worker::*;

/// How long an upload may go without a new chunk before it is cancelled, in seconds.
pub const UPLOAD_TTL: u64 = 24 * 60 * 60;
/// The chunks of a recording (`stream`): small, as each is sent once it is whole, and lost if
/// its page goes first (about half a minute of speech at 64 kbit/s); not too small, as reading a
/// file takes an R2 request a chunk, of the Worker's subrequests (1000 a request).
pub const RECORDING_CHUNK: u64 = 256 * 1024;
/// The most a recording may be: as many chunks as one read can take, with room for what else it
/// asks (240 MiB, about eight hours at 64 kbit/s).
pub const RECORDING_MAX: u64 = RECORDING_CHUNK * 960;
/// How long a recording's page may go unheard (chunks, its lease) before the recording is
/// completed with what arrived, in seconds.
pub const RECORDING_IDLE: u64 = 10 * 60;

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub cookie: Option<String>,
    /// Whether the transaction's writes stand: by default, only when the reply is a success.
    pub commit: bool,
}
impl Reply {
    pub fn ok(body: Value) -> Self {
        Self {
            status: 200,
            body,
            cookie: None,
            commit: true,
        }
    }
    pub fn error(message: &str, status: u16) -> Self {
        Self {
            status,
            body: json!({"error":message}),
            cookie: None,
            commit: false,
        }
    }
    fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
    pub fn cookie(mut self, cookie: String) -> Self {
        self.cookie = Some(cookie);
        self
    }
    /// Keep the writes of an error reply, such as a cleanup.
    pub(crate) fn keep(mut self) -> Self {
        self.commit = true;
        self
    }
    pub fn response(self) -> Result<Response> {
        let mut response = Response::from_json(&self.body)?.with_status(self.status);
        if let Some(cookie) = self.cookie {
            response.headers_mut().set("Set-Cookie", &cookie)?;
        }
        Ok(response)
    }
}

/// An error reply whose status follows the message: guests are asked to sign in.
/// A failed system call as HTTP: its errno and words, with a status that says as much.
pub fn errno_reply(error: &abi::Error) -> Reply {
    use abi::Errno::*;
    let status = match error.errno {
        EACCES | EPERM => 403,
        ENOENT => 404,
        EBADF | EBUSY | EEXIST => 409,
        ESTALE => 412,
        EFBIG => 413,
        _ => 400,
    };
    let mut reply = Reply::error(&error.to_string(), status);
    reply.body["errno"] = json!(error.errno);
    reply
}

/// The credentials a request's `X-Process-Token` carries, in the request's own namespace. A
/// token that does not resolve (or is another browser's process's) is refused, never treated
/// as no header: a process request must act as its snapshot, not as the page signed in later.
fn process_caller(
    db: &mut Db,
    token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    release: Option<&str>,
    device_driver: Option<&str>,
) -> std::result::Result<Option<crate::creds::Credential>, abi::Error> {
    let Some(token) = token else {
        crate::system::select(db, release)?;
        return Ok(None);
    };
    let ns = Db::namespace(key, guest);
    let credential = db
        .credential(token, &ns)
        .ok_or_else(|| abi::Error::because(abi::Errno::EPERM, "not this browser's process"))?;
    select_process(db, credential, instance_id, device_driver)
}

fn select_process(
    db: &mut Db,
    credential: crate::creds::Credential,
    instance_id: Option<&str>,
    device_driver: Option<&str>,
) -> std::result::Result<Option<crate::creds::Credential>, abi::Error> {
    credential.check_instance(instance_id)?;
    crate::system::select(db, credential.generation.as_deref())?;
    if let Some(driver) = device_driver {
        credential.check_device(driver)?;
    } else {
        credential.cloud()?;
    }
    Ok(Some(credential))
}
pub fn denied(message: &str, who: &Identity) -> Reply {
    access_error(message, is_guest_id(who.id))
}

fn access_error(message: &str, guest: bool) -> Reply {
    let status = if commands::is_permission_error(message) {
        if guest { 401 } else { 403 }
    } else if message.contains("does not exist") {
        404
    } else if message.contains("already exists")
        || message.contains("with this name")
        || message.contains("This is a directory")
        || message.contains("File exists")
        || message.contains("Device or resource busy")
    {
        409
    } else {
        400
    };
    Reply::error(message, status)
}

pub fn run(state: &State, work: impl FnOnce(&mut Db) -> Reply + 'static) -> Result<Reply> {
    transact(state, move |db| {
        let reply = work(db);
        let commit = reply.commit;
        (reply, commit)
    })
}

macro_rules! acl {
    ($result:expr, $who:expr) => {
        match $result {
            Ok(value) => value,
            Err(message) => return denied(&message, $who),
        }
    };
}
/// `path` physically for `who`, a link at its end followed if `follow`, or the error reply.
macro_rules! real {
    ($db:expr, $who:expr, $path:expr, $follow:expr) => {
        acl!($db.physical($who, $path, $follow), $who)
    };
}

/// Maximum streaming request body size for `/api/cloud-auth/rotation-handoffs` and
/// `/api/cloud-auth/rotate-identity` (matches `abi::BATCH_BYTES` and `MAX_PUBLISHER_KEY_REQ_BYTES`;
/// client chunks at 768 KiB).
pub(crate) const MAX_ROTATION_REQ_BYTES: usize = 4 * 1024 * 1024;
/// Maximum cumulative wrap entries verified across all handoffs in a single rotation request.
pub(crate) const MAX_ROTATION_TOTAL_WRAPS: usize = 512;

/// Derive descriptor session ID (`sid`) on a secondary `cloudfs` DO (which has no `sessions`
/// table) from the primary-issued `AuthorizedSysroot` grant.
pub(crate) fn external_auth_sid(ext: &crate::tenancy::AuthorizedSysroot) -> Option<String> {
    if let Some(cred) = ext.credential.as_ref() {
        return Some(cred.session());
    }
    if let Some(sk) = ext.ns.strip_prefix("session.") {
        return (!sk.is_empty()).then(|| sk.to_owned());
    }
    (ext.ns != "anonymous" && !ext.ns.is_empty()).then(|| ext.ns.clone())
}

/// Resolve caller `(credential, identity, sid)` for `/internal/pwrite` and `/internal/pwrite/commit`
/// on either a secondary DO (`ext_auth == Some`) or the primary DO (`ext_auth == None`).
/// Rejects read-only secondary grants with `EROFS` and cross-DO / un-authorized secondary requests
/// with `EACCES`.
#[allow(clippy::too_many_arguments)]
fn resolve_pwrite_caller(
    db: &mut Db,
    ext_auth: Option<crate::tenancy::AuthorizedSysroot>,
    claim_generation: Option<u64>,
    proc_token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    release: Option<&str>,
) -> std::result::Result<(Option<crate::creds::Credential>, Identity, String), abi::Error> {
    if let Some(ext) = ext_auth {
        if ext.sysroot_id.is_empty()
            || ext.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
            || db.meta("sysroot_id").as_deref() != Some(ext.sysroot_id.as_str())
        {
            return Err(abi::Errno::EACCES.into());
        }
        if ext.ns.starts_with(crate::ws_channels::PRESENT_DECK_NS_PREFIX) {
            return Err(abi::Errno::EACCES.into());
        }
        crate::store::current_generation_with_claim(db, Some(&ext), claim_generation)?;
        if ext.read_only {
            return Err(abi::Errno::EROFS.into());
        }
        let (row, who) = match proc_token {
            Some(tok) => {
                if let Some(cred) = ext.credential.clone() {
                    cred.check_instance(instance_id)?;
                    let who = Identity {
                        id: ext.uid,
                        group: ext.gid,
                        groups: ext.groups.iter().copied().collect(),
                    };
                    (Some(cred), who)
                } else if let Some(job_cred) = db
                    .credential(tok, crate::creds::JOBS)
                    .filter(|c| c.job().is_some())
                {
                    job_cred.check_instance(instance_id)?;
                    let who = crate::tenancy::constrain_job_identity(&job_cred.identity(), &ext)?;
                    (Some(job_cred), who)
                } else {
                    return Err(abi::Error::because(
                        abi::Errno::EPERM,
                        "not this browser's process",
                    ));
                }
            }
            None => {
                if ext.credential.is_some() {
                    return Err(abi::Error::because(
                        abi::Errno::EPERM,
                        "not this browser's process",
                    ));
                }
                let who = Identity {
                    id: ext.uid,
                    group: ext.gid,
                    groups: ext.groups.iter().copied().collect(),
                };
                (None, who)
            }
        };
        let selected = row
            .as_ref()
            .map_or(release, |c| c.generation.as_deref());
        crate::system::select(db, selected)?;
        let sid = row
            .as_ref()
            .map(crate::creds::Credential::session)
            .or_else(|| external_auth_sid(&ext))
            .unwrap_or_default();
        return Ok((row, who, sid));
    }
    if db.meta("sysroot_id").is_some() {
        return Err(abi::Errno::EACCES.into());
    }
    let row = process_caller(db, proc_token, instance_id, key, guest, release, None)?;
    let who = row
        .as_ref()
        .map_or_else(|| auth::identity_of(db, key, guest), |r| r.identity());
    let sid = crate::creds::sid_of(db, key, guest, row.as_ref()).unwrap_or_default();
    Ok((row, who, sid))
}

fn in_srv(path: &str) -> bool {
    path == "/srv" || path.starts_with("/srv/")
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn read_path(
    db: &mut Db,
    path: &str,
    sysroot_id: Option<&str>,
    token: Option<&str>,
    instance: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    release: Option<&str>,
) -> Reply {
    read_path_with_auth(
        db,
        path,
        sysroot_id,
        None,
        None,
        token,
        instance,
        key,
        guest,
        release,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_path_with_auth(
    db: &mut Db,
    path: &str,
    sysroot_id: Option<&str>,
    external_auth: Option<crate::tenancy::AuthorizedSysroot>,
    claim_generation: Option<u64>,
    token: Option<&str>,
    instance: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    release: Option<&str>,
) -> Reply {
    let is_external = external_auth.is_some();
    let present_deck_room = external_auth.as_ref().and_then(|ext| {
        ext.ns
            .strip_prefix(crate::ws_channels::PRESENT_DECK_NS_PREFIX)
            .map(str::to_owned)
    });
    if let Some(ref room) = present_deck_room {
        let valid_ext = external_auth
            .as_ref()
            .is_some_and(|e| e.read_only && e.credential.is_none());
        let matches_room = matches!(
            crate::ws_channels::parse_present_deck_path(path),
            Some((r, Some(_))) if r == room
        );
        if !valid_ext || !matches_room {
            return errno_reply(&abi::Errno::EACCES.into());
        }
    }
    let public = !is_external && in_srv(path);
    let device = if is_external {
        None
    } else {
        token.and_then(|_| crate::creds::Credential::remote_device_driver(path))
    };
    let (row, who, ext_sid) = if public || device.is_some() {
        let resolved = if let Some(raw) = token
            && key.is_none()
            && guest.is_none()
            && let Some(c) = crate::creds::resolve_service_cred(db, raw, false, "")
        {
            select_process(db, c, instance, device)
        } else {
            process_caller(db, token, instance, key, guest, release, device)
        };
        let row = match resolved {
            Ok(c) => c,
            Err(e) => return errno_reply(&e),
        };
        if row.as_ref().is_some_and(|c| c.job().is_some()) {
            return errno_reply(&abi::Errno::EPERM.into());
        }
        let who = row
            .as_ref()
            .map_or_else(|| auth::identity_of(db, key, guest), |c| c.identity());
        (row, who, None)
    } else {
        let Some(explicit_sr) = sysroot_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != abi::sysroot::DEFAULT_SYSROOT_ID)
        else {
            return errno_reply(&abi::Errno::EACCES.into());
        };
        let (grant, derived_sid) = if let Some(ext) = external_auth {
            if ext.sysroot_id != explicit_sr
                || db.meta("sysroot_id").as_deref() != Some(explicit_sr)
            {
                return errno_reply(&abi::Errno::EACCES.into());
            }
            if let Err(e) =
                crate::store::current_generation_with_claim(db, Some(&ext), claim_generation)
            {
                return errno_reply(&e.into());
            }
            let s = external_auth_sid(&ext);
            (ext, s)
        } else {
            match crate::tenancy::authorize_sysroot(
                db,
                explicit_sr,
                token,
                instance,
                key,
                guest,
            ) {
                Ok(g) => (g, None),
                Err(e) => return errno_reply(&e.into()),
            }
        };
        let selected = grant
            .credential
            .as_ref()
            .map_or(release, |c| c.generation.as_deref());
        if let Err(e) = crate::system::select(db, selected) {
            return errno_reply(&e);
        }
        let who = Identity {
            id: grant.uid,
            group: grant.gid,
            groups: grant.groups.into_iter().collect(),
        };
        (grant.credential, who, derived_sid)
    };
    // /proc's files are written as they are read; /proc/self/fd/N names what the
    // descriptor has open.
    let sid = ext_sid.or_else(|| crate::creds::sid_of(db, key, guest, row.as_ref()));
    let path = match crate::procfs::follow(db, sid.as_deref(), path, true) {
        Ok(path) => path,
        Err(error) => return errno_reply(&error),
    };
    if crate::procfs::is(&path) {
        if let Some(cred) = &row
            && let Err(error) = cred.cloud()
        {
            return errno_reply(&error).keep();
        }
        return match crate::procfs::read(db, sid.as_deref(), &who, &path) {
            Ok(text) => Reply::ok(json!({ "generated": text })),
            Err(error) => errno_reply(&error),
        };
    }
    let guest_access = (public || device.is_some() || present_deck_room.is_some()) && is_guest_id(who.id);
    let real = match db.physical(&who, &path, true) {
        Ok(real) => real,
        Err(message) => return access_error(&message, guest_access),
    };
    if public && !in_srv(&real) {
        return errno_reply(&abi::Errno::EACCES.into());
    }
    if let Some(ref room) = present_deck_room
        && !matches!(
            crate::ws_channels::parse_present_deck_path(&real),
            Some((r, Some(_))) if r == room
        )
    {
        return errno_reply(&abi::Errno::EACCES.into());
    }
    if device.is_some() && crate::creds::Credential::remote_device_driver(&real) != device {
        return errno_reply(&abi::Errno::EACCES.into());
    }
    if let Some(cred) = &row {
        if let Some(driver) = crate::creds::Credential::remote_device_driver(&real) {
            if let Err(error) = cred.check_device(driver) {
                return errno_reply(&error).keep();
            }
        } else if let Err(error) = cred.cloud() {
            return errno_reply(&error).keep();
        }
    }
    let node = match db.access(&who, &real, READ) {
        Ok(node) => node,
        Err(message) => return access_error(&message, guest_access),
    };
    if ((public || present_deck_room.is_some()) && (node.is_device() || node.link.is_some()))
        || (device.is_some() && !node.is_device())
    {
        return errno_reply(&abi::Errno::EACCES.into());
    }
    // /etc/passwd and /etc/group are the kernel's to write as they are read; a device's
    // content is its driver's state.
    if let Some(text) = crate::sys::generated(db, &real) {
        return Reply::ok(json!({ "generated": text }));
    }
    if node.is_device() {
        if let Some(device) = crate::dev::bytes(db, &real) {
            return Reply::ok(json!({ "byte_device": device.name() }));
        }
        return match crate::dev::read(db, &who, sid.as_deref(), &real) {
            Some(state) => Reply::ok(json!({ "device": state })),
            None => Reply::error("No such device or address", 404),
        };
    }
    let Some(id) = node.file else {
        return Reply::error("This is a directory", 400);
    };
    // /usr's binaries are the build's, in the Worker's assets.
    if let Some(asset) = crate::system::asset(&id) {
        return Reply::ok(json!({ "asset": asset, "size": node.size }));
    }
    let Some(file) = db.file(&id) else {
        return Reply::error("File content does not exist", 404);
    };
    // R4 H6 & R5 M5: Never expose unchecked prefix chunks for digest-verified unfinished creates.
    let digest_pending = !file.complete() && file.sha256.is_some();
    if digest_pending && (file.growing() || file.recording()) {
        return errno_reply(&abi::Errno::EBUSY.into());
    }
    let chunks: Vec<_> = if digest_pending {
        Vec::new()
    } else {
        db.chunks(&id)
            .into_iter()
            .map(|c| json!([c.idx, c.key]))
            .collect()
    };
    Reply::ok(json!({
        "file": id, "size": file.size, "chunk_size": file.chunk_size,
        "state": file.state, "etag": file.etag(), "mime": mime(&real), "chunks": chunks,
        "readable": db.readable(&file), "extents": db.extents(&id),
        "digest_pending": digest_pending,
    }))
}

pub async fn handle(req: &mut Request, env: &Env, state: &State) -> Result<Reply> {
    if matches!(
        req.path().as_str(),
        "/api/fs"
            | "/internal/fs/data"
            | "/internal/fs/commit"
            | "/internal/fs/read-done"
            | "/internal/fs/abandon"
    ) {
        return crate::cloudfs::handle(req, state, env).await;
    }
    if req.path() == "/internal/cloud/authorize-sysroot" {
        return crate::tenancy::internal_authorize_sysroot(req, state).await;
    }
    if req.path() == "/api/cloud" || req.path().starts_with("/api/cloud/") {
        let key = auth::token_key(req);
        let guest = auth::guest_key(req);
        return crate::tenancy::handle(req, env, state, key, guest).await;
    }
    let url = req.url()?;
    let endpoint = url.path().to_string();
    let method = req.method();
    let expected_uid = if endpoint == "/api/cloud-auth" || endpoint.starts_with("/api/cloud-auth/")
    {
        match auth::parse_expected_uid(req) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        }
    } else {
        None
    };
    let key = auth::token_key(req);
    let release = req.headers().get("X-OS-Release")?;
    let raw_path = url
        .query_pairs()
        .find(|(k, _)| k == "path")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| "/".into());
    let path = match resolve("/", &raw_path) {
        Ok(p) => p,
        Err(e) => return Ok(Reply::error(&e, 400)),
    };
    let param = |name: &str| {
        url.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    match (method.clone(), endpoint.as_str()) {
        (_, "/internal/boot" | "/internal/system-prepared") => {
            crate::system::internal(req, env, state).await
        }
        // System calls (sys.rs): what user space, the page, asks of the kernel.
        (Method::Post, "/api/sys") => crate::sys::handle(req, env, state, key).await,
        // Read-only metadata view of `/srv` (stat / readdir) for `/mnt/public`, governed by
        // standard CloudFS POSIX modes and ACLs for both signed-in users and guests.
        (Method::Get, "/api/srv") => {
            let op = param("op");
            let req_path = if path.is_empty() {
                "/srv".to_owned()
            } else {
                path.clone()
            };
            let valid_srv = (req_path == "/srv" || req_path.starts_with("/srv/"))
                && !req_path.contains("..")
                && !req_path.contains('\\')
                && !req_path.chars().any(|c| c.is_control());
            if !valid_srv {
                return Ok(errno_reply(&abi::Errno::EINVAL.into()));
            }
            let guest = auth::guest_key(req);
            let proc_token = req.headers().get("X-Process-Token")?;
            let instance_id = req.headers().get("X-OS-Instance")?;
            let mut ext_auth = crate::cloudfs::parse_external_auth(req)?;
            let claim_generation = crate::cloudfs_claims::parse_internal_claim_generation(req)?;
            if let Some(ref mut ext) = ext_auth
                && req
                    .headers()
                    .get(crate::tenancy::HDR_INTERNAL_RO)?
                    .as_deref()
                    == Some("1")
            {
                ext.read_only = true;
            }
            run(state, move |db| {
                use kernel::Fs;
                let (who, present_room) = if let Some(ext) = ext_auth {
                    let Some(room) = ext
                        .ns
                        .strip_prefix(crate::ws_channels::PRESENT_DECK_NS_PREFIX)
                        .map(str::to_owned)
                    else {
                        return errno_reply(&abi::Errno::EACCES.into());
                    };
                    if !ext.read_only
                        || ext.credential.is_some()
                        || ext.sysroot_id.is_empty()
                        || ext.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
                        || db.meta("sysroot_id").as_deref() != Some(ext.sysroot_id.as_str())
                        || !matches!(
                            crate::ws_channels::parse_present_deck_path(&req_path),
                            Some((r, _)) if r == room
                        )
                    {
                        return errno_reply(&abi::Errno::EACCES.into());
                    }
                    if let Err(e) = crate::store::current_generation_with_claim(
                        db,
                        Some(&ext),
                        claim_generation,
                    ) {
                        return errno_reply(&e.into());
                    }
                    if let Err(e) = crate::system::select(db, release.as_deref()) {
                        return errno_reply(&e);
                    }
                    (
                        Identity {
                            id: ext.uid,
                            group: ext.gid,
                            groups: ext.groups.into_iter().collect(),
                        },
                        Some(room),
                    )
                } else {
                    if db.meta("sysroot_id").is_some() {
                        return errno_reply(&abi::Errno::EACCES.into());
                    }
                    let row = match process_caller(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                        release.as_deref(),
                        None,
                    ) {
                        Ok(row) => row,
                        Err(error) => return errno_reply(&error).keep(),
                    };
                    if row.as_ref().and_then(|c| c.job()).is_some() {
                        return errno_reply(&abi::Errno::EPERM.into());
                    }
                    let who = row.as_ref().map_or_else(
                        || auth::identity_of(db, key.as_deref(), guest.as_deref()),
                        |row| row.identity(),
                    );
                    (who, None)
                };
                let real = real!(db, &who, &req_path, true);
                if real != "/srv" && !real.starts_with("/srv/") {
                    return errno_reply(&abi::Errno::EACCES.into());
                }
                if let Some(ref room) = present_room
                    && !matches!(
                        crate::ws_channels::parse_present_deck_path(&real),
                        Some((r, _)) if r == room
                    )
                {
                    return errno_reply(&abi::Errno::EACCES.into());
                }
                match op.as_str() {
                    "" | "stat" => {
                        let node = acl!(db.access(&who, &real, 0), &who);
                        if node.is_device() || node.link.is_some() {
                            return errno_reply(&abi::Errno::EACCES.into());
                        }
                        let times = db.times(node.ino);
                        Reply::ok(json!({
                            "ino": node.ino,
                            "file_type": if node.directory { "dir" } else { "file" },
                            "mode": node.mode,
                            "uid": node.owner,
                            "gid": node.group,
                            "size": node.size,
                            "mtime_sec": times.mtime.0,
                            "mtime_nsec": times.mtime.1,
                        }))
                    }
                    "readdir" => {
                        let node = acl!(db.access(&who, &real, READ | EXEC), &who);
                        if !node.directory {
                            return errno_reply(&abi::Errno::ENOTDIR.into());
                        }
                        let prefix = if real == "/" {
                            "/".to_owned()
                        } else {
                            format!("{real}/")
                        };
                        let entries: Vec<Value> = db
                            .children(&real)
                            .into_iter()
                            .filter_map(|(child_path, child)| {
                                if child.is_device() || child.link.is_some() {
                                    return None;
                                }
                                let name = child_path.strip_prefix(&prefix)?;
                                if name.is_empty() || name.contains('/') {
                                    return None;
                                }
                                if present_room.is_some()
                                    && !matches!(name, "deck.pdf" | "deck.slides.md")
                                {
                                    return None;
                                }
                                Some(json!({
                                    "name": name,
                                    "ino": child.ino,
                                    "file_type": if child.directory { "dir" } else { "file" },
                                }))
                            })
                            .collect();
                        Reply::ok(json!({ "entries": entries }))
                    }
                    _ => errno_reply(&abi::Errno::EINVAL.into()),
                }
            })
        }
        // Explicit Cloud / Cluster Sign-In & PQC Key Custody endpoints (Wave C, CNSA 2.0).
        // Zero raw passwords on the wire — all authentication uses ML-DSA-87 challenges.
        (Method::Post, "/api/cloud-auth/challenge") => {
            if auth::limited(req, env, "challenge").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid cloud challenge request", 400));
            };
            let fake_secret = auth::fake_salt_secret_from_env(env)?;
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_challenge_db(db, key.as_deref(), &origin, &fake_secret, body)
            })
        }
        (Method::Post, "/api/cloud-auth/login") => {
            if expected_uid.is_some() {
                let key_c = key.clone();
                if let Err(r) = transact(state, move |db| {
                    (
                        auth::check_expected_uid_session(db, key_c.as_deref(), expected_uid, false),
                        false,
                    )
                })? {
                    return Ok(r);
                }
            }
            let https = auth::is_https_request(req, &url)?;
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid cloud login request", 400));
            };
            login(req, env, state, key, https, &origin, body).await
        }
        (Method::Post, "/api/cloud-auth/logout") => {
            let https = auth::is_https_request(req, &url)?;
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, true)
                {
                    return r;
                }
                if let Some(k) = key.as_deref() {
                    db.delete_session(k);
                }
                Reply::ok(json!({ "signed_in": false, "cloud_user": Value::Null }))
                    .cookie(auth::cookie(https, "", 0))
            })
        }
        (Method::Get, "/api/cloud-auth/status") => {
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            let registration_mode = registration_mode_from_env(env);
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, true)
                {
                    return r;
                }
                cloud_auth_status_db(db, key.as_deref(), &session_secret, registration_mode)
            })
        }
        (Method::Post, "/api/cloud-auth/register") => {
            if expected_uid.is_some() {
                let key_c = key.clone();
                if let Err(r) = transact(state, move |db| {
                    (
                        auth::check_expected_uid_session(db, key_c.as_deref(), expected_uid, false),
                        false,
                    )
                })? {
                    return Ok(r);
                }
            }
            if let Err(reply) = registration_mode_from_env(env).check_register() {
                return Ok(reply);
            }
            let https = auth::is_https_request(req, &url)?;
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid cloud registration request", 400));
            };
            register(req, env, state, key, https, body).await
        }
        (Method::Post, "/api/cloud-auth/bootstrap-root") => {
            if auth::limited(req, env, "bootstrap-root").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let https = auth::is_https_request(req, &url)?;
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid root bootstrap request", 400));
            };
            let admin_password = env.secret("ADMIN_PASSWORD")?.to_string();
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_bootstrap_root_db(
                    db,
                    key.as_deref(),
                    &admin_password,
                    &session_secret,
                    https,
                    body,
                )
            })
        }
        (Method::Post, "/api/cloud-auth/enroll-vault") => {
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid vault enrollment request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_enroll_vault_db(db, key.as_deref(), &session_secret, body)
            })
        }
        (Method::Get, "/api/cloud-auth/unlock-share") => {
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_unlock_share_get_db(db, key.as_deref(), &session_secret)
            })
        }
        (Method::Post, "/api/cloud-auth/unlock-share") => {
            let raw = req.text().await;
            let opts = match parse_unlock_share_body_result(raw) {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_unlock_share_post_opts_db(
                    db,
                    key.as_deref(),
                    &session_secret,
                    opts.create,
                    opts.clear_strict_volatile,
                    opts.expected_strict_ver,
                )
            })
        }
        (Method::Delete, "/api/cloud-auth/unlock-share") => {
            let query_strict = url
                .query_pairs()
                .find(|(k, _)| k == "strict")
                .map(|(_, v)| v.into_owned());
            let raw = req.text().await;
            let delete_opts = match parse_unlock_share_delete_opts_result(query_strict.as_deref(), raw) {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_unlock_share_delete_opts_db(
                    db,
                    key.as_deref(),
                    delete_opts.strict_volatile,
                    delete_opts.expected_strict_ver,
                )
            })
        }
        (Method::Post, "/api/cloud-auth/recover/unlock") => {
            if auth::limited(req, env, "recover").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid recovery unlock request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_recover_unlock_db(db, &origin, &session_secret, body)
            })
        }
        (Method::Post, "/api/cloud-auth/recover/commit") => {
            if auth::limited(req, env, "recover").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid recovery commit request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_recover_commit_db(db, &origin, &session_secret, body)
            })
        }
        (Method::Post, "/api/cloud-auth/password") => {
            if auth::limited(req, env, "password").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let https = auth::is_https_request(req, &url)?;
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid password change request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_password_db(db, key.as_deref(), &origin, &session_secret, https, body)
            })
        }
        (Method::Get, "/api/cloud-auth/rotation-volumes") => {
            let prior_ver_raw = url
                .query_pairs()
                .find(|(k, _)| k == "key_version")
                .map(|(_, v)| v.into_owned());
            let prior_ver = match prior_ver_raw {
                None => None,
                Some(raw) => match parse_canonical_key_version(&raw) {
                    Some(v) => Some(v),
                    None => return Ok(Reply::error("Invalid key_version parameter", 400)),
                },
            };
            let key_pre = key.clone();
            let query = transact(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key_pre.as_deref(), expected_uid, false)
                {
                    return (Err(r), false);
                }
                (
                    prepare_rotation_volumes_query_for_version(db, key_pre.as_deref(), prior_ver),
                    false,
                )
            })?;
            let (uid, personal_tenant, kem_kid_hex, tenants) = match query {
                Err(reply) => return Ok(reply),
                Ok(None) => {
                    return Ok(Reply::ok(json!({
                        "ok": true,
                        "volumes": [],
                        "publisher_keys": [],
                    })));
                }
                Ok(Some(q)) => q,
            };
            let mut fetched = Vec::new();
            for tenant in tenants {
                if let Err(err) =
                    crate::tenancy::drain_pending_volume_revocations(env, state, &tenant, None)
                        .await
                {
                    worker::console_error!(
                        "rotation-volumes failed to drain pending revocations for tenant={}: {err}",
                        tenant
                    );
                    return Ok(Reply::error(
                        "Unable to verify pending volume revocations; retry identity rotation",
                        503,
                    ));
                }
                match crate::storage_do::fetch_rotation_volumes(env, &tenant, &kem_kid_hex).await {
                    Ok(vols) => {
                        if !vols.is_empty() {
                            fetched.push((tenant, vols));
                        }
                    }
                    Err(err) => {
                        worker::console_error!(
                            "rotation-volumes failed to query tenant={}: {err}",
                            tenant
                        );
                        return Ok(Reply::error(
                            "Unable to inspect encrypted volumes; retry identity rotation",
                            503,
                        ));
                    }
                }
            }
            // Re-verify live session + expected UID after remote Storage/outbox awaits (H6, B3).
            let reply = transact(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return (r, false);
                }
                let Some(sess_key) = key.as_deref().filter(|k| auth::signed_in(db, Some(k))) else {
                    return (Reply::error("Sign in to Cloud first", 401), false);
                };
                let live_who = auth::identity(db, Some(sess_key));
                if is_guest_id(live_who.id) || live_who.id != uid {
                    return (Reply::error("cloud_session_changed", 409), false);
                }
                (
                    assemble_rotation_volumes_response_with_session(
                        db,
                        uid,
                        Some(sess_key),
                        &personal_tenant,
                        &kem_kid_hex,
                        fetched,
                    ),
                    false,
                )
            })?;
            Ok(reply)
        }
        (Method::Get, "/api/cloud-auth/prior-keys") => {
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            let reply = transact(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return (r, false);
                }
                (
                    cloud_auth_prior_keys_list_db(db, key.as_deref(), &session_secret),
                    false,
                )
            })?;
            Ok(reply)
        }
        (Method::Delete, ep) if ep.starts_with("/api/cloud-auth/prior-keys/") => {
            if let Err(r) = request_origin(req, &url)? {
                return Ok(r);
            }
            let raw_ver = &ep["/api/cloud-auth/prior-keys/".len()..];
            let Some(key_version) = parse_canonical_key_version(raw_ver) else {
                return Ok(Reply::error("Invalid prior key version", 400));
            };
            let force = url
                .query_pairs()
                .any(|(k, v)| k == "force" && v == "1");
            let key_pre = key.clone();
            let prepared = transact(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key_pre.as_deref(), expected_uid, false)
                {
                    return (Err(r), false);
                }
                (
                    prepare_prior_key_delete_db(db, key_pre.as_deref(), key_version),
                    false,
                )
            })?;
            let (uid, kem_kid_hex, tenants) = match prepared {
                Ok(v) => v,
                Err(reply) => return Ok(reply),
            };
            let mut pending_volumes = Vec::new();
            if !force {
                for tenant in &tenants {
                    if let Err(err) =
                        crate::tenancy::drain_pending_volume_revocations(env, state, tenant, None)
                            .await
                    {
                        worker::console_error!(
                            "delete prior-key failed to drain pending revocations for tenant={}: {err}",
                            tenant
                        );
                        return Ok(Reply::error(
                            "Unable to verify pending volume revocations; retry or pass ?force=1",
                            503,
                        ));
                    }
                    match crate::storage_do::fetch_pending_rotation_handoffs(
                        env,
                        tenant,
                        &kem_kid_hex,
                    )
                    .await
                    {
                        Ok(vols) => {
                            for vid in vols {
                                pending_volumes.push(json!({
                                    "tenant": tenant,
                                    "volume_id": vid,
                                }));
                            }
                        }
                        Err(err) => {
                            worker::console_error!(
                                "delete prior-key failed to inspect pending handoffs for tenant={}: {err}",
                                tenant
                            );
                            return Ok(Reply::error(
                                "Unable to verify pending rotation handoffs; retry or pass ?force=1",
                                503,
                            ));
                        }
                    }
                }
            }
            // Atomically re-verify live session, expected UID, and raw non-revoked publisher wrap
            // dependencies (failing closed on malformed wrap JSON) inside the deletion tx (H5, B3).
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                let Some(sess_key) = key.as_deref().filter(|k| auth::signed_in(db, Some(k))) else {
                    return Reply::error("Sign in to Cloud first", 401);
                };
                let live_who = auth::identity(db, Some(sess_key));
                if is_guest_id(live_who.id) || live_who.id != uid {
                    return Reply::error("cloud_session_changed", 409);
                }
                finalize_prior_key_delete_with_pending_db(
                    db,
                    uid,
                    key_version,
                    force,
                    pending_volumes,
                )
            })
        }
        (Method::Post, "/api/cloud-auth/rotation-handoffs") => {
            if let Err(r) = request_origin(req, &url)? {
                return Ok(r);
            }
            // Authenticate live session + expected UID BEFORE buffering/parsing body bytes (H7, B3).
            let key_pre = key.clone();
            let auth_check = transact(state, move |db| {
                let res = auth::check_expected_uid_session(
                    db,
                    key_pre.as_deref(),
                    expected_uid,
                    false,
                )
                .and_then(|()| {
                    let Some(sk) = key_pre.as_deref().filter(|k| auth::signed_in(db, Some(k)))
                    else {
                        return Err(Reply::error("Sign in to Cloud first", 401));
                    };
                    if is_guest_id(auth::identity(db, Some(sk)).id) {
                        return Err(Reply::error("Sign in to Cloud first", 401));
                    }
                    Ok(())
                });
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(reply);
            }
            let raw = match crate::tenancy::publisher_keys::read_bounded_body_bytes(
                req,
                MAX_ROTATION_REQ_BYTES,
            )
            .await?
            {
                Ok(b) => b,
                Err(reply) => return Ok(reply),
            };
            let Ok(body) = serde_json::from_slice::<Value>(&raw) else {
                return Ok(Reply::error("Invalid rotation handoffs request", 400));
            };
            let prepared = transact(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return (Err(r), false);
                }
                match prepare_rotation_handoffs_db(db, key.as_deref(), body) {
                    Ok(mut plan) => {
                        let pub_rewrapped = if !plan.publisher_key_rewraps.is_empty() {
                            let items = std::mem::take(&mut plan.publisher_key_rewraps);
                            crate::tenancy::publisher_keys::apply_publisher_key_rewraps(
                                db,
                                plan.uid,
                                &plan.caller_username,
                                items,
                            )
                        } else {
                            0
                        };
                        (Ok((plan, pub_rewrapped)), pub_rewrapped > 0)
                    }
                    Err(reply) => (Err(reply), false),
                }
            })?;
            let (plan, pub_rewrapped) = match prepared {
                Ok(p) => p,
                Err(reply) => return Ok(reply),
            };
            if plan.commands.is_empty() && pub_rewrapped == 0 {
                let retained = plan.had_prior_keys;
                return Ok(Reply::ok(json!({
                    "ok": true,
                    "mode": "apply",
                    "applied": 0usize,
                    "already_done": 0usize,
                    "staged": [],
                    "staged_count": 0usize,
                    "skipped_handoffs": [],
                    "publisher_keys_rewrapped": 0usize,
                    "prior_key_retained": retained,
                    "pruned_prior_key_versions": [],
                })));
            }
            let mode_str = match plan.mode {
                crate::storage_do::RotationHandoffsMode::Stage => "stage",
                crate::storage_do::RotationHandoffsMode::Apply => "apply",
            };
            let mut applied = 0usize;
            let mut already_done = 0usize;
            let mut staged_count = 0usize;
            let mut staged_items: Vec<auth::StagedHandoffDigest> = Vec::new();
            let mut skipped_handoffs: Vec<Value> = Vec::new();
            for cmd in &plan.commands {
                if plan.mode == crate::storage_do::RotationHandoffsMode::Apply
                    && let Err(err) = crate::tenancy::drain_pending_volume_revocations(
                        env,
                        state,
                        &cmd.tenant,
                        None,
                    )
                    .await
                {
                    worker::console_error!(
                        "rotation-handoffs failed to drain pending revocations for tenant={}: {err}",
                        cmd.tenant
                    );
                    return Ok(Reply::error(
                        "Unable to drain pending volume revocations; retry rotation handoffs",
                        503,
                    ));
                }
                let tenant_for_iam = cmd.tenant.clone();
                let vols_for_iam: Vec<String> =
                    cmd.handoffs.iter().map(|h| h.volume_id.0.clone()).collect();
                let iam_map = transact(state, move |db| {
                    (
                        crate::tenancy::volume_iam_allowed_kids_map(
                            db,
                            &tenant_for_iam,
                            vols_for_iam,
                        ),
                        false,
                    )
                })?;
                match crate::storage_do::deliver_rotation_handoffs_cmd(env, cmd, Some(&iam_map))
                    .await
                {
                    Ok(outcome) => {
                        applied += outcome.applied;
                        already_done += outcome.already_done;
                        staged_count += outcome.staged;
                        staged_items.extend(outcome.staged_items);
                        for s in outcome.skipped_handoffs {
                            skipped_handoffs.push(json!({
                                "tenant": cmd.tenant,
                                "volume_id": s.volume_id,
                                "errno": s.errno,
                            }));
                        }
                    }
                    Err((status, msg)) => {
                        return Ok(Reply::error(&msg, status));
                    }
                }
            }
            let mut pruned_versions: Vec<u32> = Vec::new();
            if plan.mode == crate::storage_do::RotationHandoffsMode::Apply
                && skipped_handoffs.is_empty()
            {
                for (kv, old_kem_kid) in &plan.prior_keys_to_check {
                    let mut any_pending = false;
                    for tenant in &plan.all_user_tenants {
                        match crate::storage_do::fetch_pending_rotation_handoffs(
                            env,
                            tenant,
                            old_kem_kid,
                        )
                        .await
                        {
                            Ok(vols) if vols.is_empty() => {}
                            Ok(_) => {
                                any_pending = true;
                                break;
                            }
                            Err(err) => {
                                worker::console_error!(
                                    "rotation-handoffs pending check failed for tenant={}: {err}",
                                    tenant
                                );
                                any_pending = true;
                                break;
                            }
                        }
                    }
                    if !any_pending {
                        let uid = plan.uid;
                        let kv_val = *kv;
                        let tenants_clone = plan.all_user_tenants.clone();
                        let retained = transact(state, move |db| {
                            let retained = reconcile_prior_key_retention_db(
                                db,
                                uid,
                                kv_val,
                                &tenants_clone,
                                true,
                                true,
                                false,
                            );
                            (retained, !retained)
                        })?;
                        if !retained {
                            pruned_versions.push(kv_val);
                        }
                    }
                }
            }
            let uid = plan.uid;
            let prior_key_retained = transact(state, move |db| {
                (!crate::store::list_user_pqc_prior_keys(db, uid).is_empty(), false)
            })?;
            Ok(Reply::ok(json!({
                "ok": true,
                "mode": mode_str,
                "applied": applied,
                "already_done": already_done,
                "staged": staged_items,
                "staged_count": staged_count,
                "skipped_handoffs": skipped_handoffs,
                "publisher_keys_rewrapped": pub_rewrapped,
                "prior_key_retained": prior_key_retained,
                "pruned_prior_key_versions": pruned_versions,
            })))
        }
        (Method::Post, "/api/cloud-auth/rotate-identity") => {
            if auth::limited(req, env, "rotate-identity").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let https = auth::is_https_request(req, &url)?;
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            // Authenticate live session + expected UID BEFORE buffering/parsing body bytes (H7, B3).
            let key_pre = key.clone();
            let auth_check = transact(state, move |db| {
                let res = auth::check_expected_uid_session(
                    db,
                    key_pre.as_deref(),
                    expected_uid,
                    false,
                )
                .and_then(|()| {
                    let Some(sk) = key_pre.as_deref().filter(|k| auth::signed_in(db, Some(k)))
                    else {
                        return Err(Reply::error("Sign in to Cloud first", 401));
                    };
                    if is_guest_id(auth::identity(db, Some(sk)).id) {
                        return Err(Reply::error("Sign in to Cloud first", 401));
                    }
                    Ok(())
                });
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(reply);
            }
            let raw = match crate::tenancy::publisher_keys::read_bounded_body_bytes(
                req,
                MAX_ROTATION_REQ_BYTES,
            )
            .await?
            {
                Ok(b) => b,
                Err(reply) => return Ok(reply),
            };
            let Ok(body) = serde_json::from_slice::<Value>(&raw) else {
                return Ok(Reply::error("Invalid identity rotation request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            let (mut reply, plan_opt) = transact(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return ((r, None), false);
                }
                let (reply, plan_opt) = cloud_auth_rotate_identity_db_with_outbox(
                    db,
                    key.as_deref(),
                    &origin,
                    &session_secret,
                    https,
                    body,
                );
                let commit = reply.commit;
                ((reply, plan_opt), commit)
            })?;
            if let Some(plan) = plan_opt {
                let mut all_delivered_cleanly = true;
                let mut skipped_handoffs: Vec<Value> = Vec::new();
                let mut any_pending_handoffs = false;
                for tenant in &plan.tenants {
                    match crate::tenancy::drain_pending_volume_revocations_with_outcome(
                        env, state, tenant, None,
                    )
                    .await
                    {
                        Ok(skipped) => {
                            for s in skipped {
                                skipped_handoffs.push(json!({
                                    "tenant": tenant,
                                    "volume_id": s.volume_id,
                                    "errno": s.errno,
                                }));
                            }
                        }
                        Err(err) => {
                            worker::console_error!(
                                "deferred pending volume revocation delivery for tenant={}: {err}",
                                tenant
                            );
                            all_delivered_cleanly = false;
                        }
                    }
                    if let Some((_, ref old_kem_kid)) = plan.archived_prior {
                        match crate::storage_do::fetch_pending_rotation_handoffs(
                            env,
                            tenant,
                            old_kem_kid,
                        )
                        .await
                        {
                            Ok(vols) if vols.is_empty() => {}
                            Ok(_) => any_pending_handoffs = true,
                            Err(err) => {
                                worker::console_error!(
                                    "rotate-identity pending-handoffs check failed for tenant={}: {err}",
                                    tenant
                                );
                                any_pending_handoffs = true;
                            }
                        }
                    }
                }
                let no_skipped = skipped_handoffs.is_empty();
                let prior_key_retained = if let Some((old_kv, _)) = plan.archived_prior {
                    let uid = plan.uid;
                    let tenants_clone = plan.tenants.clone();
                    transact(state, move |db| {
                        let retained = reconcile_prior_key_retention_db(
                            db,
                            uid,
                            old_kv,
                            &tenants_clone,
                            all_delivered_cleanly,
                            no_skipped,
                            any_pending_handoffs,
                        );
                        (retained, !retained)
                    })?
                } else {
                    false
                };
                if let Some(obj) = reply.body.as_object_mut() {
                    obj.insert("prior_key_retained".into(), json!(prior_key_retained));
                    obj.insert("skipped_handoffs".into(), json!(skipped_handoffs));
                }
            }
            Ok(reply)
        }
        (Method::Post, "/api/cloud-auth/sudo") => {
            if auth::limited(req, env, "sudo").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid sudo request", 400));
            };
            run(state, move |db| {
                if let Err(r) =
                    auth::check_expected_uid_session(db, key.as_deref(), expected_uid, false)
                {
                    return r;
                }
                cloud_auth_sudo_db(db, key.as_deref(), &origin, body)
            })
        }
        (Method::Get, "/api/cloud-auth/pats") => {
            let proc_token = req.headers().get("X-Process-Token")?;
            let auth_hdr = req.headers().get("Authorization")?;
            run(state, move |db| {
                pat_list_reply_checked(
                    db,
                    proc_token.as_deref(),
                    auth_hdr.as_deref(),
                    key.as_deref(),
                    expected_uid,
                )
            })
        }
        (Method::Post, "/api/cloud-auth/pats") => {
            let proc_token = req.headers().get("X-Process-Token")?;
            let auth_hdr = req.headers().get("Authorization")?;
            let raw = req.text().await;
            let req_body = match parse_create_pat_body_result(raw) {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            run(state, move |db| {
                pat_create_reply_checked(
                    db,
                    proc_token.as_deref(),
                    auth_hdr.as_deref(),
                    key.as_deref(),
                    expected_uid,
                    req_body,
                )
            })
        }
        (Method::Delete, ep) if ep.starts_with("/api/cloud-auth/pats/") => {
            let proc_token = req.headers().get("X-Process-Token")?;
            let auth_hdr = req.headers().get("Authorization")?;
            let pat_id = match crate::tenancy::decode_path_segment(
                &ep["/api/cloud-auth/pats/".len()..],
            ) {
                Ok(id) => id,
                Err(r) => return Ok(r),
            };
            run(state, move |db| {
                pat_revoke_reply_checked(
                    db,
                    proc_token.as_deref(),
                    auth_hdr.as_deref(),
                    key.as_deref(),
                    expected_uid,
                    &pat_id,
                )
            })
        }
        // What `Machine` DO asks of `OsAuthority` (creds.rs): never routed from a browser.
        (
            Method::Post,
            "/internal/service-auth/mint"
            | "/internal/service-auth/derive"
            | "/internal/service-auth/renew"
            | "/internal/service-auth/mint-bootstrap"
            | "/internal/service-auth/exchange-bootstrap"
            | "/internal/service-auth/revoke-node"
            | "/internal/service-auth/verify-volume"
            | "/internal/service-auth/volume-members-keys"
            | "/internal/service-auth/verify-cluster"
            | "/internal/service-auth/verify-cluster-batch"
            | "/internal/service-auth/verify-net"
            | "/internal/service-auth/verify-overlay"
            | "/internal/service-auth/verify-overlay-batch"
            | "/internal/service-auth/verify-registry"
            | "/internal/service-auth/verify-registry-basic"
            | "/internal/service-auth/verify-registry-bearer"
            | "/internal/relay-identity"
            | "/internal/relay-check"
            | "/internal/identity"
            | "/internal/revoke"
            | "/internal/tell",
        ) => Ok(crate::creds::internal(req, env, state, &endpoint)
            .await?
            .unwrap_or_else(|| Reply::error("Not found", 404))),
        (Method::Get, "/internal/read") => {
            let guest = auth::guest_key(req);
            let proc_token = req.headers().get("X-Process-Token")?;
            let instance_id = req.headers().get("X-OS-Instance")?;
            let sysroot_id = req.headers().get("X-OS-Sysroot")?;
            let mut external_auth = crate::cloudfs::parse_external_auth(req)?;
            let claim_generation = crate::cloudfs_claims::parse_internal_claim_generation(req)?;
            if let Some(ref mut ext) = external_auth
                && req
                    .headers()
                    .get(crate::tenancy::HDR_INTERNAL_RO)?
                    .as_deref()
                    == Some("1")
            {
                ext.read_only = true;
            }
            run(state, move |db| {
                read_path_with_auth(
                    db,
                    &path,
                    sysroot_id.as_deref(),
                    external_auth,
                    claim_generation,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    release.as_deref(),
                )
            })
        }
        // A read token (fds.rs by_token): what the Worker reads it by, the kernel asked again.
        (Method::Get, "/internal/token") => {
            let token = param("token");
            let guest = auth::guest_key(req);
            let proc_token = req.headers().get("X-Process-Token")?;
            let instance_id = req.headers().get("X-OS-Instance")?;
            run(state, move |db| {
                let row = match process_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    release.as_deref(),
                    None,
                ) {
                    Ok(row) => row,
                    Err(error) => return errno_reply(&error).keep(),
                };
                let who = row.as_ref().map_or_else(
                    || auth::identity_of(db, key.as_deref(), guest.as_deref()),
                    |row| row.identity(),
                );
                let sid = crate::creds::sid_of(db, key.as_deref(), guest.as_deref(), row.as_ref());
                match crate::fds::by_token(db, sid.as_deref(), &who, &token, row.as_ref()) {
                    Ok((file, exec)) => {
                        let chunks: Vec<_> = db
                            .chunks(&file.id)
                            .into_iter()
                            .map(|c| json!([c.idx, c.key]))
                            .collect();
                        let path = db.showing(&file.id).pop().unwrap_or(file.target.clone());
                        let content_type = if exec {
                            "application/wasm"
                        } else {
                            mime(&path)
                        };
                        Reply::ok(json!({
                            "file": file.id, "size": file.size, "chunk_size": file.chunk_size,
                            "state": file.state, "etag": file.etag(), "mime": content_type, "chunks": chunks,
                            "readable": file.size, "exec": exec, "extents": db.extents(&file.id),
                        }))
                    }
                    Err(error) => errno_reply(&error).keep(),
                }
            })
        }
        // pwrite(2) through a descriptor, as the Worker streams its bytes to R2 (files.rs):
        // where the chunk goes, then that it is there.
        (Method::Get, "/internal/pwrite") => {
            let epoch = req
                .url()?
                .query_pairs()
                .find(|(k, _)| k == "epoch")
                .map(|(_, v)| v.into_owned());
            let fd = param("fd").parse::<u32>().unwrap_or(u32::MAX);
            let index = param("index").parse::<u64>().unwrap_or(u64::MAX);
            let length = param("length").parse::<u64>().unwrap_or(0);
            let guest = auth::guest_key(req);
            let proc_token = req.headers().get("X-Process-Token")?.filter(|s| !s.is_empty());
            let instance_id = req.headers().get("X-OS-Instance")?.filter(|s| !s.is_empty());
            let mut ext_auth = crate::cloudfs::parse_external_auth(req)?;
            let claim_generation = crate::cloudfs_claims::parse_internal_claim_generation(req)?;
            if let Some(ref mut ext) = ext_auth
                && req
                    .headers()
                    .get(crate::tenancy::HDR_INTERNAL_RO)?
                    .as_deref()
                    == Some("1")
            {
                ext.read_only = true;
            }
            // R4 H1: Revalidate live primary IAM for secondary `JobRunner` binary writes.
            if let Some(ref ext) = ext_auth
                && proc_token.is_some()
                && ext.credential.is_none()
            {
                let Some(cg) = claim_generation else {
                    return Ok(errno_reply(&abi::Errno::ESTALE.into()));
                };
                match crate::authorize_sysroot_job_edge(env, ext, cg, ext.read_only).await? {
                    Ok(fresh) => ext_auth = Some(fresh),
                    Err(resp) => {
                        let status = resp.status_code();
                        let errno = match status {
                            409 | 412 => abi::Errno::ESTALE,
                            404 => abi::Errno::ENOENT,
                            500..=599 => abi::Errno::EIO,
                            _ => abi::Errno::EACCES,
                        };
                        return Ok(errno_reply(&errno.into()));
                    }
                }
            }
            run(state, move |db| {
                let (row, who, sid) = match resolve_pwrite_caller(
                    db,
                    ext_auth,
                    claim_generation,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    release.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(error) => return errno_reply(&error).keep(),
                };
                if let Some(epoch) = &epoch
                    && let Err(error) = crate::fds::check_epoch_for_db(db, Some(&sid), epoch)
                {
                    return errno_reply(&error).keep();
                }
                let caller = row.map(|row| row.owner());
                match crate::fds::pwrite(db, &sid, &who, fd, index, length, caller.as_deref()) {
                    Ok(Some((key, mime))) => Reply::ok(json!({"key": key, "mime": mime})),
                    Ok(None) => Reply::ok(json!({"discard": true})),
                    Err(error) => errno_reply(&error).keep(),
                }
            })
        }
        (Method::Post, "/internal/pwrite/commit") => {
            #[derive(Deserialize)]
            struct Written {
                fd: u32,
                index: u64,
                key: String,
                sha256: Option<String>,
                length: u64,
                epoch: Option<String>,
            }
            let Ok(chunk) = req.json::<Written>().await else {
                return Ok(Reply::error("Invalid write", 400));
            };
            let guest = auth::guest_key(req);
            let proc_token = req.headers().get("X-Process-Token")?.filter(|s| !s.is_empty());
            let instance_id = req.headers().get("X-OS-Instance")?.filter(|s| !s.is_empty());
            let mut ext_auth = crate::cloudfs::parse_external_auth(req)?;
            let claim_generation = crate::cloudfs_claims::parse_internal_claim_generation(req)?;
            if let Some(ref mut ext) = ext_auth
                && req
                    .headers()
                    .get(crate::tenancy::HDR_INTERNAL_RO)?
                    .as_deref()
                    == Some("1")
            {
                ext.read_only = true;
            }
            // R4 H1: Revalidate live primary IAM post-R2-PUT before committing a secondary job chunk.
            if let Some(ref ext) = ext_auth
                && proc_token.is_some()
                && ext.credential.is_none()
            {
                let Some(cg) = claim_generation else {
                    return Ok(errno_reply(&abi::Errno::ESTALE.into()));
                };
                match crate::authorize_sysroot_job_edge(env, ext, cg, ext.read_only).await? {
                    Ok(fresh) => ext_auth = Some(fresh),
                    Err(resp) => {
                        let status = resp.status_code();
                        let errno = match status {
                            409 | 412 => abi::Errno::ESTALE,
                            404 => abi::Errno::ENOENT,
                            500..=599 => abi::Errno::EIO,
                            _ => abi::Errno::EACCES,
                        };
                        return Ok(errno_reply(&errno.into()));
                    }
                }
            }
            run(state, move |db| {
                let (row, who, sid) = match resolve_pwrite_caller(
                    db,
                    ext_auth,
                    claim_generation,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    release.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(error) => return errno_reply(&error).keep(),
                };
                if let Some(epoch) = &chunk.epoch
                    && let Err(error) = crate::fds::check_epoch_for_db(db, Some(&sid), epoch)
                {
                    return errno_reply(&error).keep();
                }
                let caller = row.map(|row| row.owner());
                let written = crate::fds::written(
                    db,
                    &sid,
                    &who,
                    chunk.fd,
                    chunk.index,
                    &chunk.key,
                    chunk.sha256.as_deref(),
                    chunk.length,
                    caller.as_deref(),
                );
                match written {
                    Ok(value) => Reply::ok(value),
                    Err(error) => errno_reply(&error).keep(),
                }
            })
        }
        (_, endpoint) if endpoint.starts_with("/internal/job") => {
            let token = req.headers().get("X-Process-Token")?.unwrap_or_default();
            let body: Value = if matches!(method, Method::Post) {
                req.json().await.unwrap_or_default()
            } else {
                Value::Null
            };
            run(state, {
                let endpoint = endpoint.to_string();
                let method = method.clone();
                let file = param("file");
                move |db| job_reply(db, &method, &endpoint, &token, &file, body)
            })
        }
        _ => Ok(Reply::error(
            "Unknown endpoint or unsupported request method",
            404,
        )),
    }
}

/// What a job's runner asks of the job itself, by the job's token (its credentials, creds.rs):
/// the job, its output and progress, its end, and the contents it pinned as it started (the
/// archive it reads, the files it archives), as exec hands a process its image. Its file calls
/// are the system calls, made with the same token, checked as any process's are.
fn job_reply(
    db: &mut Db,
    method: &Method,
    endpoint: &str,
    token: &str,
    file: &str,
    body: Value,
) -> Reply {
    use crate::db::JobColumn;
    let Some(id) = db
        .credential(token, crate::creds::JOBS)
        .and_then(|credential| credential.job())
    else {
        return Reply::error("not a job's token, or its job has ended", 403);
    };
    let id = id.as_str();
    let Some(job) = db.job(id) else {
        return Reply::error("Job does not exist", 404);
    };
    match (method, endpoint) {
        (Method::Get, "/internal/job") => Reply::ok(json!(job)),
        (Method::Post, "/internal/job/update") => {
            if let Some(lines) = body["lines"].as_array() {
                let lines: Vec<(bool, String)> = lines
                    .iter()
                    .filter_map(|l| Some((l[0].as_bool()?, l[1].as_str()?.to_string())))
                    .collect();
                if !db.output_fits(id, &lines) {
                    db.add_lines(
                        id,
                        &[(true, "Accelerator output exceeded its bounded spool".into())],
                    );
                    let mut progress: Value =
                        serde_json::from_str(&job.progress).unwrap_or_else(|_| json!({}));
                    progress["errno"] = json!("E2BIG");
                    db.set_job(id, JobColumn::Progress, Some(&progress.to_string()));
                    crate::executor::finish(db, id, "failed");
                    return Reply::error("Accelerator output exceeds the completion budget", 413)
                        .keep();
                }
                db.add_lines(id, &lines);
            }
            if let Some(progress) = body.get("progress") {
                db.set_job(id, JobColumn::Progress, Some(&progress.to_string()));
            }
            if let Some(question) = body.get("question") {
                db.set_job(
                    id,
                    JobColumn::Question,
                    (!question.is_null())
                        .then(|| question.to_string())
                        .as_deref(),
                );
            }
            // A job being cancelled stays so; the runner finishes it.
            if let Some(state) = body["state"].as_str()
                && !job.finished()
                && job.state != "cancelling"
            {
                db.set_job(id, JobColumn::State, Some(state));
                if state == "question" {
                    db.set_expiry("job", id, auth::now() + jobs::UNANSWERED);
                }
            }
            Reply::ok(json!({"state": db.job(id).map(|j| j.state)}))
        }
        (Method::Post, "/internal/job/finish") => {
            let state = body["state"].as_str().unwrap_or("done");
            crate::executor::finish(
                db,
                id,
                if job.state == "cancelling" {
                    "cancelled"
                } else {
                    state
                },
            );
            Reply::ok(json!({"finished": true}))
        }
        (Method::Get, "/internal/job/file") => {
            if !db.pinned(id, file) {
                return Reply::error("The job does not read that file", 403);
            }
            // A binary of /usr (or a copy sharing it) is the build's: the Worker's asset.
            if let Some(asset) = crate::system::asset(file) {
                return Reply::ok(json!({"asset": asset, "size": crate::system::size(file)}));
            }
            let Some(f) = db.file(file) else {
                return Reply::error("File content does not exist", 404);
            };
            let chunks: Vec<Value> = db
                .chunks(file)
                .into_iter()
                .map(|c| json!([c.idx, c.key]))
                .collect();
            Reply::ok(
                json!({"size": f.size, "chunk_size": f.chunk_size, "chunks": chunks, "extents": db.extents(file)}),
            )
        }
        _ => Reply::error("Unknown endpoint or unsupported request method", 404),
    }
}

/// Run one command as the session `key`, elevated if it asks for sudo.
/// Wake the runner of the job a reply started or changed, if any.
/// Whether the runner heard.
pub async fn kick(env: &Env, reply: &Value) -> bool {
    let Some(job) = reply["job"].as_str() else {
        return false;
    };
    // A job just spawned hands its runner its token, which the runner keeps; one woken again
    // (an answer, a signal) has it already.
    let woken = async {
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        let mut payload = json!({"job": job, "token": reply["token"]});
        if let Some(obj) = payload.as_object_mut() {
            for field in ["authority_do", "sysroot_id", "claim_generation", "internal_caller"] {
                if let Some(val) = reply.get(field)
                    && !val.is_null()
                {
                    obj.insert(field.into(), val.clone());
                }
            }
        }
        init.with_body(Some(payload.to_string().into()));
        env.durable_object("JOBS")?
            .id_from_name(job)?
            .get_stub()?
            .fetch_with_request(Request::new_with_init("https://runner/start", &init)?)
            .await
    }
    .await;
    match woken {
        Ok(response) if response.status_code() < 400 => true,
        Ok(response) => {
            console_error!(
                "the runner of job {} refused to start: {}",
                job,
                response.status_code()
            );
            false
        }
        Err(e) => {
            console_error!("cannot start the runner of job {}: {}", job, e);
            false
        }
    }
}

/// A new R2 object for chunk `index` of `file`. Each write has its own, so a chunk sent again,
/// or late, never overwrites one already committed, which readers and copies may be reading.
pub fn chunk_key(file: &str, index: u64) -> String {
    format!("chunks/{file}/{index}-{}", &auth::random_token()[..16])
}
/// Whether `key` is an object `chunk_key` named for chunk `index` of `file`.
pub fn chunk_of(key: &str, file: &str, index: u64) -> bool {
    key.strip_prefix(&format!("chunks/{file}/{index}-"))
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A recording whose page went away: it is complete with what arrived, in order; one with
/// nothing is abandoned. Its live sound ends.
pub fn finish_recording(db: &mut Db, file: &File) {
    if let Some(path) = db.showing(&file.id).pop() {
        end_live(db, file, &path);
    }
    // A recording takes only its next chunk, so what arrived is all there, in order.
    // R4 H6: Never silently publish an unverified digest-bound recording.
    if file.size == 0 || file.sha256.is_some() {
        return cancel(db, file);
    }
    db.finish_file(&file.id);
}

/// End the live sound of the recording `file`, which shows at `path`: a recording that ended is
/// live no more.
fn end_live(db: &mut Db, file: &File, path: &str) {
    for device in db.presenting(file.uploader, path) {
        crate::dev::hangup(db, &device.name, true);
    }
}

/// Abandon an upload: a new file disappears, an overwritten one keeps its old content.
pub fn cancel(db: &mut Db, file: &File) {
    if file.base.is_none() {
        for path in db.showing(&file.id) {
            db.delete_node(&path);
        }
        db.detach_abandoned_upload(&file.id);
    }
    // Deleting the last node showing it may have freed it already.
    if db.file(&file.id).is_some() {
        db.drop_file(&file.id);
    }
}

fn request_origin(req: &Request, url: &Url) -> Result<std::result::Result<String, Reply>> {
    if !auth::optional_origin_matches_request(req, url)? {
        return Ok(Err(Reply::error(
            "Request Origin does not match target origin",
            403,
        )));
    }
    let (effective_origin, _) = auth::effective_request_origin(req, url)?;
    Ok(Ok(effective_origin))
}

fn reject_raw_password_field(body: &Value) -> std::result::Result<(), Reply> {
    if body.get("password").is_some() {
        return Err(Reply::error(
            "Raw password authentication has been removed; use ML-DSA-87 challenge-response",
            400,
        ));
    }
    Ok(())
}

fn valid_reauth_action(action: &str) -> bool {
    !action.is_empty()
        && action.len() <= 64
        && action
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

struct SealedEnrollment {
    kdf_json: String,
    recovery_salt_b64: String,
    pw_wrapped_at_rest: String,
    recovery_wrapped_at_rest: String,
}

/// Enforce canonical server default Argon2id work factors so real login challenges NEVER disclose
/// account existence or state via non-default KDF costs compared to `synthetic_challenge_params` (M8).
fn validate_canonical_kdf_params(kdf: &pqc_auth::KdfParams) -> std::result::Result<(), Reply> {
    pqc_auth::validate_kdf_params(kdf).map_err(|e| Reply::error(&e, 400))?;
    if kdf.m_kib != pqc_auth::DEFAULT_M_KIB
        || kdf.t != pqc_auth::DEFAULT_T
        || kdf.p != pqc_auth::DEFAULT_P
    {
        return Err(Reply::error(
            "KDF work factors must match server canonical defaults",
            400,
        ));
    }
    Ok(())
}

/// Explicitly attribute non-OIDC PQC browser sessions in `session_auth_meta` so OIDC provider
/// revocation can fail closed on unattributed legacy cookies without ever affecting valid PQC
/// sessions (Additional High 4).
fn record_pqc_session_meta(db: &mut Db, raw_token: &str) {
    let sess_key = auth::token_hash(raw_token);
    crate::identity::record_session_auth_meta(db, &sess_key, "pqc", None, None);
}

#[allow(clippy::too_many_arguments)]
fn validate_and_seal_enrollment(
    session_secret: &str,
    user_id: &str,
    expected_key_version: u32,
    kdf: &pqc_auth::KdfParams,
    recovery_salt_b64: Option<&str>,
    auth_pk_b64: &str,
    recovery_pk_b64: &str,
    ml_kem_1024_pk_b64: &str,
    ml_dsa_87_pk_b64: &str,
    pw_wrapped_keys: &pqc_auth::WrappedKeySlot,
    recovery_wrapped_keys: &pqc_auth::WrappedKeySlot,
) -> std::result::Result<SealedEnrollment, Reply> {
    validate_canonical_kdf_params(kdf)?;
    let Some(raw_recovery_salt) = recovery_salt_b64 else {
        return Err(Reply::error("recovery_salt_b64 is required", 400));
    };
    let decoded = auth::decode_b64url_exact::<{ pqc_auth::KDF_SALT_LEN }>(
        raw_recovery_salt,
        "recovery_salt_b64",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    if base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(decoded) != raw_recovery_salt {
        return Err(Reply::error(
            "recovery_salt_b64 must be canonical unpadded base64url",
            400,
        ));
    }
    if raw_recovery_salt == kdf.salt_b64 {
        return Err(Reply::error(
            "recovery_salt_b64 must differ from kdf.salt_b64",
            400,
        ));
    }
    let recovery_salt_b64 = raw_recovery_salt.to_owned();
    auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(auth_pk_b64, "auth_pk")
        .map_err(|e| Reply::error(&e, 400))?;
    auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        recovery_pk_b64,
        "recovery_pk",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
        ml_kem_1024_pk_b64,
        "ml_kem_1024_pk",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        ml_dsa_87_pk_b64,
        "ml_dsa_87_pk",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    if auth_pk_b64 == recovery_pk_b64 {
        return Err(Reply::error(
            "auth_pk_b64 and recovery_pk_b64 must be distinct keys",
            400,
        ));
    }
    pqc_auth::validate_wrapped_key_slot(pw_wrapped_keys).map_err(|e| Reply::error(&e, 400))?;
    pqc_auth::validate_wrapped_key_slot(recovery_wrapped_keys)
        .map_err(|e| Reply::error(&e, 400))?;
    if pw_wrapped_keys.key_version != expected_key_version
        || recovery_wrapped_keys.key_version != expected_key_version
    {
        return Err(Reply::error(
            "wrapped key slot key_version does not match expected key_version",
            400,
        ));
    }
    let kdf_json = serde_json::to_string(kdf)
        .map_err(|_| Reply::error("Failed to serialize KDF parameters", 500))?;
    let pw_json = serde_json::to_vec(pw_wrapped_keys)
        .map_err(|_| Reply::error("Failed to serialize password key slot", 500))?;
    let rec_json = serde_json::to_vec(recovery_wrapped_keys)
        .map_err(|_| Reply::error("Failed to serialize recovery key slot", 500))?;
    let pw_wrapped_at_rest =
        pqc_auth::seal_at_rest(session_secret.as_bytes(), user_id, pqc_auth::SLOT_PASSWORD, &pw_json)
            .map_err(|e| Reply::error(&e, 500))?;
    let recovery_wrapped_at_rest = pqc_auth::seal_at_rest(
        session_secret.as_bytes(),
        user_id,
        pqc_auth::SLOT_RECOVERY,
        &rec_json,
    )
    .map_err(|e| Reply::error(&e, 500))?;
    Ok(SealedEnrollment {
        kdf_json,
        recovery_salt_b64,
        pw_wrapped_at_rest,
        recovery_wrapped_at_rest,
    })
}

const AUTH_LOGIN_FAILED_MSG: &str = "Invalid credentials or expired challenge";
const AUTH_RECOVER_UNLOCK_FAILED_MSG: &str = "Invalid or expired recovery challenge";
const AUTH_RECOVER_COMMIT_FAILED_MSG: &str = "Invalid or expired recovery commit challenge";

fn storage_integrity_error(detail: &str) -> Reply {
    Reply {
        status: 500,
        body: json!({
            "error": format!("Vault storage integrity check failed: {detail}"),
            "code": "vault_storage_integrity_error",
        }),
        cookie: None,
        commit: false,
    }
}

/// Consume a recognized `challenge_id` from a raw request JSON body when rejecting a malformed
/// request so single-use challenges cannot be probed or replayed across malformed attempts.
fn consume_challenge_on_error(db: &mut Db, body: &Value, err: Reply) -> Reply {
    let now = auth::now();
    if let Some(ch_id) = body
        .get("challenge_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 96)
        && db.consume_auth_challenge(ch_id, now).is_some()
    {
        return err.keep();
    }
    err
}

/// Ensure every non-guest user has a persisted `user_pqc_keys` row with a stable immutable
/// `user_id` (`ROOT_USER_ID` for uid 0, `u-<32hex>` otherwise) before reporting status or enrolling.
pub(crate) fn ensure_user_pqc_row(db: &mut Db, uid: u32) -> crate::db::UserPqcKeys {
    if let Some(existing) = db.user_pqc_keys(uid) {
        return existing;
    }
    let user_id = if uid == 0 {
        auth::ROOT_USER_ID.to_owned()
    } else {
        auth::new_user_id()
    };
    db.init_keyless_pqc_user(uid, &user_id, auth::now());
    db.user_pqc_keys(uid)
        .expect("newly initialized keyless user_pqc_keys row must exist")
}

/// Persisted recovery salt for an enrolled user (returns `None` for keyless accounts or
/// when no explicit `recovery_salt_b64` is persisted — NEVER falls back to password KDF salt, H2).
pub(crate) fn effective_recovery_salt_b64(pqc: &crate::db::UserPqcKeys) -> Option<String> {
    if pqc.keyless {
        return None;
    }
    pqc.recovery_salt_b64.clone().filter(|s| !s.is_empty())
}

fn open_wrapped_slot(
    session_secret: &str,
    user_id: &str,
    slot: &str,
    sealed: Option<&str>,
) -> std::result::Result<pqc_auth::WrappedKeySlot, Reply> {
    let sealed = sealed.ok_or_else(|| storage_integrity_error("missing sealed user key slot"))?;
    let plaintext = pqc_auth::open_at_rest(session_secret.as_bytes(), user_id, slot, sealed)
        .map_err(|_| storage_integrity_error("unable to unseal stored key slot"))?;
    let wrapped: pqc_auth::WrappedKeySlot = serde_json::from_slice(&plaintext)
        .map_err(|_| storage_integrity_error("corrupt stored key slot JSON"))?;
    pqc_auth::validate_wrapped_key_slot(&wrapped)
        .map_err(|_| storage_integrity_error("corrupt stored key slot structure"))?;
    Ok(wrapped)
}

/// Server-side self-registration policy parsed from Worker `REGISTRATION_MODE`.
///
/// Defaults to [`RegistrationMode::Closed`] when unset and fails closed to `Closed`
/// on any unrecognized value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistrationMode {
    Open,
    Invite,
    Closed,
}

impl RegistrationMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Invite => "invite",
            Self::Closed => "closed",
        }
    }

    pub(crate) const fn enabled(self) -> bool {
        matches!(self, Self::Open)
    }

    pub(crate) fn check_register(self) -> std::result::Result<(), Reply> {
        match self {
            Self::Open => Ok(()),
            Self::Invite => Err(Reply::error(
                "Account registration requires an invitation",
                403,
            )),
            Self::Closed => Err(Reply::error(
                "Account registration is currently disabled",
                403,
            )),
        }
    }
}

/// Parse `REGISTRATION_MODE` (`open` | `invite` | `closed`), trimmed and case-insensitive.
/// Defaults to `Closed` when unset and fails closed to `Closed` on any unrecognized value.
pub(crate) fn parse_registration_mode(raw: Option<&str>) -> RegistrationMode {
    let Some(value) = raw else {
        return RegistrationMode::Closed;
    };
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("open") {
        RegistrationMode::Open
    } else if trimmed.eq_ignore_ascii_case("invite") {
        RegistrationMode::Invite
    } else {
        RegistrationMode::Closed
    }
}

fn registration_mode_from_env(env: &Env) -> RegistrationMode {
    let raw = env.var("REGISTRATION_MODE").ok().map(|v| v.to_string());
    parse_registration_mode(raw.as_deref())
}

const RESERVED_CLOUD_USERNAMES: &[&str] = &[
    "root",
    "admin",
    "administrator",
    "system",
    "sysadmin",
    "operator",
    "official",
    "support",
    "security",
    "guest",
    "nobody",
];

/// Returns `true` if `name` (trimmed, case-insensitive) is reserved and cannot be self-registered.
pub fn is_reserved_cloud_username(name: &str) -> bool {
    let normalized = name.trim().to_ascii_lowercase();
    RESERVED_CLOUD_USERNAMES.contains(&normalized.as_str()) || normalized.starts_with("root-")
}

pub(crate) fn cloud_auth_status_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    registration_mode: RegistrationMode,
) -> Reply {
    let who = auth::identity(db, key);
    let signed_in = auth::signed_in(db, key) && !is_guest_id(who.id);
    let cloud_user = signed_in.then(|| db.username(who.id));
    let home = db
        .user_by_id(who.id)
        .map(|(_, u)| u.home)
        .unwrap_or_else(|| "/".into());
    let root_bootstrapped = db.is_root_bootstrapped();
    // Provision and persist a stable immutable `user_id` for every signed-in non-guest account
    // before reporting status so keyless accounts never see `user_id: null, keyless: false` (H3).
    let pqc = signed_in.then(|| ensure_user_pqc_row(db, who.id));
    let (
        user_id,
        key_version,
        keyless,
        ml_kem_1024_pk_b64,
        ml_dsa_87_pk_b64,
        pw_wrapped_keys,
        recovery_salt_b64,
        recovery_pk_b64,
    ) = if let Some(ref k) = pqc {
        if !k.keyless {
            // Surface at-rest AEAD failures explicitly rather than suppressing them (L1).
            let pw_slot = match open_wrapped_slot(
                session_secret,
                &k.user_id,
                pqc_auth::SLOT_PASSWORD,
                k.pw_wrapped_at_rest.as_deref(),
            ) {
                Ok(slot) => slot,
                Err(r) => return r,
            };
            if let Err(r) = open_wrapped_slot(
                session_secret,
                &k.user_id,
                pqc_auth::SLOT_RECOVERY,
                k.recovery_wrapped_at_rest.as_deref(),
            ) {
                return r;
            }
            let Some(rec_salt) = effective_recovery_salt_b64(k) else {
                return storage_integrity_error("missing persisted recovery_salt_b64");
            };
            (
                Some(k.user_id.clone()),
                Some(k.key_version),
                false,
                k.ml_kem_1024_pk_b64.clone(),
                k.ml_dsa_87_pk_b64.clone(),
                Some(pw_slot),
                Some(rec_salt),
                k.recovery_pk_b64.clone(),
            )
        } else {
            (
                Some(k.user_id.clone()),
                Some(k.key_version),
                true,
                None,
                None,
                None,
                None,
                None,
            )
        }
    } else {
        (None, None, false, None, None, None, None, None)
    };
    let (strict_volatile, strict_volatile_ver) = key
        .filter(|_| signed_in)
        .map(|k| db.session_strict_volatile_state(k))
        .unwrap_or((false, 0));
    Reply::ok(json!({
        "signed_in": signed_in,
        "cloud_user": cloud_user,
        "uid": who.id,
        "gid": who.group,
        "groups": who.groups,
        "home": home,
        "root_bootstrapped": root_bootstrapped,
        "registration_mode": registration_mode.as_str(),
        "registration_enabled": registration_mode.enabled(),
        "user_id": user_id,
        "key_version": key_version,
        "keyless": keyless,
        "ml_kem_1024_pk_b64": ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": ml_dsa_87_pk_b64,
        "pw_wrapped_keys": pw_wrapped_keys,
        "recovery_salt_b64": recovery_salt_b64,
        "recovery_pk_b64": recovery_pk_b64,
        "strict_volatile": strict_volatile,
        "strict_volatile_ver": strict_volatile_ver,
    }))
}

pub(crate) fn cloud_auth_challenge_db(
    db: &mut Db,
    key: Option<&str>,
    origin: &str,
    fake_salt_secret: &[u8; 32],
    body: Value,
) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ChallengeReq {
        #[serde(default)]
        username: String,
        #[serde(default = "default_login_purpose")]
        purpose: String,
        #[serde(default)]
        action: String,
    }
    fn default_login_purpose() -> String {
        "login".into()
    }
    let Ok(req) = serde_json::from_value::<ChallengeReq>(body) else {
        return Reply::error("Invalid challenge request", 400);
    };
    if !matches!(req.purpose.as_str(), "login" | "reauth" | "recovery") {
        return Reply::error(
            "Invalid challenge purpose (expected login, reauth, or recovery)",
            400,
        );
    }
    let now = auth::now();
    let expires_at = now.saturating_add(auth::AUTH_CHALLENGE_TTL_SECS);
    let challenge_id = auth::new_challenge_id();
    let nonce_b64 = auth::random_b64url_32();

    if req.purpose == "reauth" {
        let who = auth::identity(db, key);
        if is_guest_id(who.id) {
            return Reply::error("Sign in to Cloud first", 401);
        }
        let caller_name = db.username(who.id);
        if !req.username.is_empty() && req.username != caller_name {
            return Reply::error("Reauth challenge username must match signed-in account", 403);
        }
        if !valid_reauth_action(&req.action) {
            return Reply::error("Invalid or missing reauth action", 400);
        }
        let Some(pqc) = db.user_pqc_keys(who.id) else {
            return Reply::error("Account has no enrolled PQC vault keys", 409);
        };
        if pqc.keyless || pqc.auth_pk_b64.is_none() || pqc.kdf_json.is_none() {
            return Reply::error("Account is keyless; enroll vault keys first", 409);
        }
        let Ok(kdf) = serde_json::from_str::<pqc_auth::KdfParams>(
            pqc.kdf_json.as_deref().unwrap_or_default(),
        ) else {
            return Reply::error("Stored KDF parameters are corrupt", 500);
        };
        db.create_auth_challenge(
            &crate::db::AuthChallenge {
                challenge_id: challenge_id.clone(),
                username: caller_name,
                user_id: pqc.user_id.clone(),
                purpose: "reauth".into(),
                action: req.action,
                origin: origin.to_owned(),
                nonce_b64: nonce_b64.clone(),
                expires_at,
            },
            now,
        );
        return Reply::ok(json!({
            "user_id": pqc.user_id,
            "key_version": pqc.key_version,
            "kdf": kdf,
            "recovery_salt_b64": effective_recovery_salt_b64(&pqc),
            "challenge_id": challenge_id,
            "nonce_b64": nonce_b64,
            "expires_at": expires_at,
            "keyless": false,
        }));
    }

    // `login` or `recovery` — strictly anti-enumerating!
    let username = req.username.trim().to_owned();
    if username.is_empty() || username.len() > 64 {
        return Reply::error("Username is required", 400);
    }
    let stored_action = if req.purpose == "recovery" {
        "recover_unlock"
    } else {
        ""
    };
    if let Some(u) = db.user(&username)
        && !u.locked
        && let Some(pqc) = db.user_pqc_keys(u.id)
        && !pqc.keyless
        && pqc.auth_pk_b64.is_some()
        && let Some(ref kdf_raw) = pqc.kdf_json
        && let Ok(mut kdf) = serde_json::from_str::<pqc_auth::KdfParams>(kdf_raw)
        && (req.purpose != "recovery"
            || (pqc.recovery_pk_b64.is_some() && effective_recovery_salt_b64(&pqc).is_some()))
    {
        if req.purpose == "recovery"
            && let Some(rec_salt) = effective_recovery_salt_b64(&pqc)
        {
            kdf.salt_b64 = rec_salt;
            // Recovery uses HKDF-SHA-384 (never Argon2id), so normalize work factors to defaults
            // just like synthetic challenges (M8).
            kdf.m_kib = pqc_auth::DEFAULT_M_KIB;
            kdf.t = pqc_auth::DEFAULT_T;
            kdf.p = pqc_auth::DEFAULT_P;
        }
        db.create_auth_challenge(
            &crate::db::AuthChallenge {
                challenge_id: challenge_id.clone(),
                username,
                user_id: pqc.user_id.clone(),
                purpose: req.purpose,
                action: stored_action.to_owned(),
                origin: origin.to_owned(),
                nonce_b64: nonce_b64.clone(),
                expires_at,
            },
            now,
        );
        // Omit account-specific `key_version` from unauthenticated challenges (M8).
        return Reply::ok(json!({
            "user_id": pqc.user_id,
            "kdf": kdf,
            "challenge_id": challenge_id,
            "nonce_b64": nonce_b64,
            "expires_at": expires_at,
            "keyless": false,
        }));
    }

    // Anti-enumeration synthetic challenge for unknown, locked, or keyless accounts.
    // Prune expired rows without inserting synthetic rows into `auth_challenges`.
    db.prune_expired_challenges(now);
    let (user_id, kdf) = auth::synthetic_challenge_params(fake_salt_secret, &username, &req.purpose);
    Reply::ok(json!({
        "user_id": user_id,
        "kdf": kdf,
        "challenge_id": challenge_id,
        "nonce_b64": nonce_b64,
        "expires_at": expires_at,
        "keyless": false,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cloud_auth_login_db(
    db: &mut Db,
    key: Option<&str>,
    existing_token: Option<&str>,
    origin: &str,
    session_secret: &str,
    https: bool,
    body: Value,
) -> Reply {
    if let Err(r) = reject_raw_password_field(&body) {
        return consume_challenge_on_error(db, &body, r);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Login {
        #[serde(default = "root_user")]
        username: String,
        #[serde(default)]
        challenge_id: Option<String>,
        #[serde(default)]
        signature_b64: Option<String>,
        #[serde(default)]
        switch: bool,
        #[serde(default)]
        sudo: bool,
    }
    fn root_user() -> String {
        "root".into()
    }
    let Ok(login) = serde_json::from_value::<Login>(body.clone()) else {
        return consume_challenge_on_error(db, &body, Reply::error("Invalid login request", 400));
    };
    let now = auth::now();

    // Phase 2 (#133): cross-account `login.sudo` and `login.switch` are disabled. All cloud
    // accounts are equal peers; switching to a different account requires a normal direct login
    // (`switch: false`) verifying that target account's own single-use PQC ML-DSA-87 challenge.
    if login.sudo {
        return consume_challenge_on_error(
            db,
            &body,
            Reply::error(
                "Cross-account sudo login is disabled; use POST /api/cloud-auth/sudo for self step-up reauthentication",
                403,
            ),
        );
    }
    if login.switch {
        let same_account = key
            .filter(|k| auth::signed_in(db, Some(k)))
            .map(|k| auth::identity(db, Some(k)))
            .filter(|who| !is_guest_id(who.id))
            .is_some_and(|who| db.username(who.id) == login.username);
        if !same_account {
            return consume_challenge_on_error(
                db,
                &body,
                Reply::error(
                    "Cross-account switch login is disabled; sign in directly with switch: false",
                    403,
                ),
            );
        }
    }

    let Some(ch_id) = login.challenge_id.as_deref().filter(|s| !s.is_empty()) else {
        return Reply::error("challenge_id is required", 400);
    };
    let Some(sig_b64) = login.signature_b64.as_deref().filter(|s| !s.is_empty()) else {
        return consume_challenge_on_error(db, &body, Reply::error("signature_b64 is required", 400));
    };
    // Atomically consume single-use challenge FIRST; always `.keep()` after consuming
    // so failed signature / origin / lock checks cannot allow challenge replay.
    // Normalize ALL unauthenticated verification failures to identical 401 message (M8).
    let Some(ch) = db.consume_auth_challenge(ch_id, now) else {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    if ch.expires_at <= now
        || ch.username != login.username
        || ch.purpose != "login"
        || ch.origin != origin
    {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    }
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(sig_b64) else {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    let Some(user) = db.user(&login.username) else {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    if user.locked {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    }
    let Some(pqc) = db.user_pqc_keys(user.id) else {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    }
    let Some(auth_pk_b64) = pqc.auth_pk_b64.as_deref() else {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    let Ok(auth_pk) =
        auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(auth_pk_b64, "auth_pk")
    else {
        // Never distinguish corrupt stored verification key before proof succeeds (M8).
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    };
    if !pqc_auth::verify_login_challenge(
        &auth_pk,
        origin,
        &pqc.user_id,
        &ch.challenge_id,
        &nonce_bytes,
        &sig_bytes,
    ) {
        return Reply::error(AUTH_LOGIN_FAILED_MSG, 401).keep();
    }
    if user.id == 0 && crate::tenancy::break_glass_disabled(db) {
        return Reply::error(
            "Break-glass root cloud sign-in is disabled; sign in with an organization account",
            403,
        )
        .keep();
    }
    let pw_wrapped_keys = match open_wrapped_slot(
        session_secret,
        &pqc.user_id,
        pqc_auth::SLOT_PASSWORD,
        pqc.pw_wrapped_at_rest.as_deref(),
    ) {
        Ok(w) => w,
        Err(r) => return r.keep(),
    };
    let Some(recovery_salt_b64) = effective_recovery_salt_b64(&pqc) else {
        return storage_integrity_error("missing persisted recovery_salt_b64").keep();
    };
    // NEVER reuse an OIDC or unattributed legacy session cookie on PQC password login:
    // always revoke it and mint a brand-new PQC session so OIDC bearers cannot be relabeled
    // as PQC to survive provider revocation! Report `session_preserved` accurately.
    let can_reuse_pqc = key.is_some_and(|k| db.session_is_pqc_reusable(k));
    let (mut reply_body, token, session_preserved) = if can_reuse_pqc {
        let (body, tok) = auth::renew_or_issue(db, existing_token, key, user.id);
        let preserved = existing_token.is_some_and(|prev| prev == tok);
        (body, tok, preserved)
    } else {
        let (body, tok) = auth::issue(db, key, user.id);
        (body, tok, false)
    };
    record_pqc_session_meta(db, &token);
    // Do NOT auto-mint a server unlock_share during login (H6).
    if let Some(obj) = reply_body.as_object_mut() {
        obj.insert("signed_in".into(), json!(true));
        obj.insert("session_preserved".into(), json!(session_preserved));
        obj.insert("cloud_user".into(), json!(login.username));
        obj.insert("user_id".into(), json!(pqc.user_id));
        obj.insert("key_version".into(), json!(pqc.key_version));
        obj.insert("keyless".into(), json!(false));
        obj.insert("ml_kem_1024_pk_b64".into(), json!(pqc.ml_kem_1024_pk_b64));
        obj.insert("ml_dsa_87_pk_b64".into(), json!(pqc.ml_dsa_87_pk_b64));
        obj.insert("pw_wrapped_keys".into(), json!(pw_wrapped_keys));
        obj.insert("recovery_salt_b64".into(), json!(recovery_salt_b64));
    }
    Reply::ok(reply_body).cookie(auth::cookie(https, &token, auth::TTL))
}

pub async fn login(
    req: &Request,
    env: &Env,
    state: &State,
    key: Option<String>,
    https: bool,
    origin: &str,
    body: Value,
) -> Result<Reply> {
    if auth::limited(req, env, "login").await? {
        return Ok(Reply::error(
            "Too many attempts; please try again later",
            429,
        ));
    }
    let existing_token = auth::cookie_token(req, auth::COOKIE);
    let session_secret = env.secret("SESSION_SECRET")?.to_string();
    let origin = origin.to_owned();
    run(state, move |db| {
        cloud_auth_login_db(
            db,
            key.as_deref(),
            existing_token.as_deref(),
            &origin,
            &session_secret,
            https,
            body,
        )
    })
}

/// The most cloud accounts guests may self-register, all told.
const REGISTERED_MAX: usize = 1000;

/// Enforce `REGISTRATION_MODE` before delegating to direct DB account registration.
pub(crate) fn cloud_auth_register_db_with_mode(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    https: bool,
    registration_mode: RegistrationMode,
    body: Value,
) -> Reply {
    if let Err(reply) = registration_mode.check_register() {
        return reply;
    }
    cloud_auth_register_db(db, key, session_secret, https, body)
}

/// Direct DB cloud account registration. Callers handling HTTP requests MUST enforce
/// `RegistrationMode::Open` via [`register`] or [`cloud_auth_register_db_with_mode`].
pub(crate) fn cloud_auth_register_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    https: bool,
    body: Value,
) -> Reply {
    if let Err(r) = reject_raw_password_field(&body) {
        return r;
    }
    if !is_guest_id(auth::identity(db, key).id) {
        return Reply::error(
            "Registration requires a signed-out guest session",
            409,
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Register {
        username: String,
        user_id: String,
        kdf: pqc_auth::KdfParams,
        #[serde(default)]
        recovery_salt_b64: Option<String>,
        auth_pk_b64: String,
        recovery_pk_b64: String,
        ml_kem_1024_pk_b64: String,
        ml_dsa_87_pk_b64: String,
        pw_wrapped_keys: pqc_auth::WrappedKeySlot,
        recovery_wrapped_keys: pqc_auth::WrappedKeySlot,
        #[serde(default)]
        create_home: bool,
    }
    let Ok(wanted) = serde_json::from_value::<Register>(body) else {
        return Reply::error("Invalid account registration request", 400);
    };
    let name = wanted.username;
    // `os_core::permissions::valid_name` also rejects literal `"guest"` and `"guest-*"` prefixes;
    // return HTTP 403 `"Username is reserved"` for exact `"guest"` while keeping HTTP 400 for
    // syntactic failures (uppercase, whitespace, invalid characters) and `"guest-*"`.
    if !valid_name(&name) {
        if name == "guest" {
            return Reply::error("Username is reserved", 403);
        }
        return Reply::error(
            "Username is invalid (start with a lowercase letter; up to 32 lowercase letters, digits, underscores, or hyphens)",
            400,
        );
    }
    if is_reserved_cloud_username(&name) {
        return Reply::error("Username is reserved", 403);
    }
    if !auth::valid_standard_user_id(&wanted.user_id) {
        return Reply::error(
            "Invalid user_id format (expected u-<32 lowercase hex>)",
            400,
        );
    }
    let sealed = match validate_and_seal_enrollment(
        session_secret,
        &wanted.user_id,
        1,
        &wanted.kdf,
        wanted.recovery_salt_b64.as_deref(),
        &wanted.auth_pk_b64,
        &wanted.recovery_pk_b64,
        &wanted.ml_kem_1024_pk_b64,
        &wanted.ml_dsa_87_pk_b64,
        &wanted.pw_wrapped_keys,
        &wanted.recovery_wrapped_keys,
    ) {
        Ok(s) => s,
        Err(r) => return r,
    };

    if db.user(&name).is_some() || db.group(&name).is_some() {
        return Reply::error("Username already exists", 409);
    }
    if db.user_pqc_keys_by_user_id(&wanted.user_id).is_some() {
        return Reply::error("user_id is already registered", 409);
    }
    if db.node(GUEST_HOME).is_none_or(|n| !n.directory) {
        return Reply::error(
            "There is no /guest for homes; ask root to make it",
            503,
        );
    }
    if db
        .users()
        .iter()
        .filter(|(_, u)| u.home.starts_with(&format!("{GUEST_HOME}/")))
        .count()
        >= REGISTERED_MAX
    {
        return Reply::error("Guests have made as many accounts as they may", 503);
    }
    if db.node(&format!("{GUEST_HOME}/{name}")).is_some() {
        return Reply::error("Something with that name is already in /guest", 409);
    }

    let now = auth::now();
    let home = format!("{GUEST_HOME}/{name}");
    let gid = db.next_id(Id::Group);
    db.set_group(&name, gid);
    let uid = db.next_id(Id::User);
    db.set_user(
        &name,
        &User {
            id: uid,
            group: gid,
            groups: [GUEST].into(),
            home: home.clone(),
            locked: false,
            salt: String::new(),
            hash: String::new(),
        },
    );
    let recovery_salt_b64 = sealed.recovery_salt_b64.clone();
    db.set_user_pqc_keys(&crate::db::UserPqcKeys {
        uid,
        user_id: wanted.user_id.clone(),
        key_version: 1,
        kdf_json: Some(sealed.kdf_json),
        recovery_salt_b64: Some(sealed.recovery_salt_b64),
        auth_pk_b64: Some(wanted.auth_pk_b64),
        recovery_pk_b64: Some(wanted.recovery_pk_b64),
        ml_kem_1024_pk_b64: Some(wanted.ml_kem_1024_pk_b64.clone()),
        ml_dsa_87_pk_b64: Some(wanted.ml_dsa_87_pk_b64.clone()),
        pw_wrapped_at_rest: Some(sealed.pw_wrapped_at_rest),
        recovery_wrapped_at_rest: Some(sealed.recovery_wrapped_at_rest),
        keyless: false,
        updated_at: now,
    });
    let profile = crate::iam::ensure_oslogin_profile(db, uid);
    let (home_uid, home_gid) = profile
        .as_ref()
        .map(|p| (p.posix_uid, p.posix_gid))
        .unwrap_or((uid, gid));
    if wanted.create_home {
        db.set_node(&home, &Node::directory(home_uid, home_gid, 0o700));
    }
    // Do NOT auto-mint a server unlock_share during registration (H6).
    let (mut reply_body, token) = auth::issue(db, key, uid);
    record_pqc_session_meta(db, &token);
    if let Some(obj) = reply_body.as_object_mut() {
        obj.insert("signed_in".into(), json!(true));
        obj.insert("cloud_user".into(), json!(name));
        obj.insert("home".into(), json!(home));
        obj.insert("created_home".into(), json!(wanted.create_home));
        obj.insert("user_id".into(), json!(wanted.user_id));
        obj.insert("key_version".into(), json!(1u32));
        obj.insert("keyless".into(), json!(false));
        obj.insert("ml_kem_1024_pk_b64".into(), json!(wanted.ml_kem_1024_pk_b64));
        obj.insert("ml_dsa_87_pk_b64".into(), json!(wanted.ml_dsa_87_pk_b64));
        obj.insert("pw_wrapped_keys".into(), json!(wanted.pw_wrapped_keys));
        obj.insert("recovery_salt_b64".into(), json!(recovery_salt_b64));
    }
    Reply::ok(reply_body)
        .status(201)
        .cookie(auth::cookie(https, &token, auth::TTL))
}

/// Cloud account self-registration (`/api/cloud-auth/register`).
pub async fn register(
    req: &Request,
    env: &Env,
    state: &State,
    key: Option<String>,
    https: bool,
    body: Value,
) -> Result<Reply> {
    let registration_mode = registration_mode_from_env(env);
    if let Err(reply) = registration_mode.check_register() {
        return Ok(reply);
    }
    if auth::limited(req, env, "register").await? {
        return Ok(Reply::error(
            "Too many attempts; please try again later",
            429,
        ));
    }
    let session_secret = env.secret("SESSION_SECRET")?.to_string();
    run(state, move |db| {
        cloud_auth_register_db_with_mode(
            db,
            key.as_deref(),
            &session_secret,
            https,
            registration_mode,
            body,
        )
    })
}

pub(crate) fn cloud_auth_bootstrap_root_db(
    db: &mut Db,
    key: Option<&str>,
    admin_password: &str,
    session_secret: &str,
    https: bool,
    body: Value,
) -> Reply {
    if let Err(r) = reject_raw_password_field(&body) {
        return r;
    }
    if db.is_root_bootstrapped() {
        return Reply::error("Root account is already bootstrapped", 409);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BootstrapRootReq {
        bootstrap_secret: String,
        user_id: String,
        kdf: pqc_auth::KdfParams,
        #[serde(default)]
        recovery_salt_b64: Option<String>,
        auth_pk_b64: String,
        recovery_pk_b64: String,
        ml_kem_1024_pk_b64: String,
        ml_dsa_87_pk_b64: String,
        pw_wrapped_keys: pqc_auth::WrappedKeySlot,
        recovery_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<BootstrapRootReq>(body) else {
        return Reply::error("Invalid root bootstrap request", 400);
    };
    if admin_password.is_empty()
        || !auth::ct_eq_secret(req.bootstrap_secret.as_bytes(), admin_password.as_bytes())
    {
        return Reply::error("Invalid bootstrap_secret", 401);
    }
    if req.user_id != auth::ROOT_USER_ID {
        return Reply::error(
            "Root bootstrap requires user_id = u-root-0000000000000000000000000000",
            400,
        );
    }
    let Some(root_user) = db.user("root") else {
        return Reply::error("Root account is missing", 500);
    };
    if root_user.id != 0 || root_user.locked {
        return Reply::error("Root account is locked or unavailable", 403);
    }
    // Enforce identical break-glass policy as ordinary root login BEFORE committing enrollment
    // or issuing a root session (H9).
    if crate::tenancy::break_glass_disabled(db) {
        return Reply::error(
            "Break-glass root cloud sign-in is disabled; sign in with an organization account",
            403,
        );
    }
    let sealed = match validate_and_seal_enrollment(
        session_secret,
        auth::ROOT_USER_ID,
        1,
        &req.kdf,
        req.recovery_salt_b64.as_deref(),
        &req.auth_pk_b64,
        &req.recovery_pk_b64,
        &req.ml_kem_1024_pk_b64,
        &req.ml_dsa_87_pk_b64,
        &req.pw_wrapped_keys,
        &req.recovery_wrapped_keys,
    ) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let now = auth::now();
    let recovery_salt_b64 = sealed.recovery_salt_b64.clone();
    db.set_user_pqc_keys(&crate::db::UserPqcKeys {
        uid: 0,
        user_id: auth::ROOT_USER_ID.to_owned(),
        key_version: 1,
        kdf_json: Some(sealed.kdf_json),
        recovery_salt_b64: Some(sealed.recovery_salt_b64),
        auth_pk_b64: Some(req.auth_pk_b64),
        recovery_pk_b64: Some(req.recovery_pk_b64),
        ml_kem_1024_pk_b64: Some(req.ml_kem_1024_pk_b64.clone()),
        ml_dsa_87_pk_b64: Some(req.ml_dsa_87_pk_b64.clone()),
        pw_wrapped_at_rest: Some(sealed.pw_wrapped_at_rest),
        recovery_wrapped_at_rest: Some(sealed.recovery_wrapped_at_rest),
        keyless: false,
        updated_at: now,
    });
    // Do NOT auto-mint a server unlock_share during bootstrap (H6).
    let (mut reply_body, token) = auth::issue(db, key, 0);
    record_pqc_session_meta(db, &token);
    if let Some(obj) = reply_body.as_object_mut() {
        obj.insert("signed_in".into(), json!(true));
        obj.insert("cloud_user".into(), json!("root"));
        obj.insert("root_bootstrapped".into(), json!(true));
        obj.insert("user_id".into(), json!(auth::ROOT_USER_ID));
        obj.insert("key_version".into(), json!(1u32));
        obj.insert("keyless".into(), json!(false));
        obj.insert("ml_kem_1024_pk_b64".into(), json!(req.ml_kem_1024_pk_b64));
        obj.insert("ml_dsa_87_pk_b64".into(), json!(req.ml_dsa_87_pk_b64));
        obj.insert("pw_wrapped_keys".into(), json!(req.pw_wrapped_keys));
        obj.insert("recovery_salt_b64".into(), json!(recovery_salt_b64));
    }
    Reply::ok(reply_body).cookie(auth::cookie(https, &token, auth::TTL))
}

pub(crate) fn cloud_auth_enroll_vault_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    body: Value,
) -> Reply {
    if let Err(r) = reject_raw_password_field(&body) {
        return r;
    }
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    let now = auth::now();
    let existing = ensure_user_pqc_row(db, who.id);
    if !existing.keyless {
        return Reply::error("Vault keys are already enrolled for this account", 409);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EnrollVaultReq {
        user_id: String,
        kdf: pqc_auth::KdfParams,
        #[serde(default)]
        recovery_salt_b64: Option<String>,
        auth_pk_b64: String,
        recovery_pk_b64: String,
        ml_kem_1024_pk_b64: String,
        ml_dsa_87_pk_b64: String,
        pw_wrapped_keys: pqc_auth::WrappedKeySlot,
        recovery_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<EnrollVaultReq>(body) else {
        return Reply::error("Invalid vault enrollment request (user_id is required)", 400).keep();
    };
    let assigned_user_id = existing.user_id;
    if req.user_id != assigned_user_id {
        return Reply::error(
            "user_id does not match authenticated account's immutable user_id",
            409,
        )
        .keep();
    }
    let sealed = match validate_and_seal_enrollment(
        session_secret,
        &assigned_user_id,
        1,
        &req.kdf,
        req.recovery_salt_b64.as_deref(),
        &req.auth_pk_b64,
        &req.recovery_pk_b64,
        &req.ml_kem_1024_pk_b64,
        &req.ml_dsa_87_pk_b64,
        &req.pw_wrapped_keys,
        &req.recovery_wrapped_keys,
    ) {
        Ok(s) => s,
        Err(r) => return r.keep(),
    };
    let recovery_salt_b64 = sealed.recovery_salt_b64.clone();
    db.set_user_pqc_keys(&crate::db::UserPqcKeys {
        uid: who.id,
        user_id: assigned_user_id.clone(),
        key_version: 1,
        kdf_json: Some(sealed.kdf_json),
        recovery_salt_b64: Some(sealed.recovery_salt_b64),
        auth_pk_b64: Some(req.auth_pk_b64),
        recovery_pk_b64: Some(req.recovery_pk_b64),
        ml_kem_1024_pk_b64: Some(req.ml_kem_1024_pk_b64.clone()),
        ml_dsa_87_pk_b64: Some(req.ml_dsa_87_pk_b64.clone()),
        pw_wrapped_at_rest: Some(sealed.pw_wrapped_at_rest),
        recovery_wrapped_at_rest: Some(sealed.recovery_wrapped_at_rest),
        keyless: false,
        updated_at: now,
    });
    // Do NOT auto-mint a server unlock_share during enrollment (H6).
    Reply::ok(json!({
        "ok": true,
        "user_id": assigned_user_id,
        "key_version": 1u32,
        "keyless": false,
        "ml_kem_1024_pk_b64": req.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": req.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": req.pw_wrapped_keys,
        "recovery_salt_b64": recovery_salt_b64,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnlockSharePostOpts {
    pub(crate) create: bool,
    pub(crate) clear_strict_volatile: bool,
    pub(crate) expected_strict_ver: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnlockShareDeleteOpts {
    pub(crate) strict_volatile: Option<bool>,
    pub(crate) expected_strict_ver: Option<u64>,
}

pub(crate) fn parse_unlock_share_body_result<E>(
    raw: std::result::Result<String, E>,
) -> std::result::Result<UnlockSharePostOpts, Reply> {
    let Ok(body) = raw else {
        return Err(Reply::error(
            "Failed to read unlock-share request body",
            400,
        ));
    };
    parse_unlock_share_post_req(body.as_bytes())
}

pub(crate) fn parse_unlock_share_post_req(
    raw: &[u8],
) -> std::result::Result<UnlockSharePostOpts, Reply> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct UnlockShareReq {
        create: bool,
        #[serde(default)]
        clear_strict_volatile: bool,
        #[serde(default)]
        expected_strict_ver: Option<u64>,
    }
    let parsed = serde_json::from_slice::<UnlockShareReq>(raw).map_err(|_| {
        Reply::error(
            "Invalid unlock-share request (expected JSON {\"create\": true})",
            400,
        )
    })?;
    if !parsed.create {
        return Err(Reply::error(
            "Unlock-share POST requires explicit {\"create\": true}",
            400,
        ));
    }
    if parsed.clear_strict_volatile && parsed.expected_strict_ver.is_none() {
        return Err(Reply::error(
            "clear_strict_volatile requires explicit expected_strict_ver",
            400,
        ));
    }
    Ok(UnlockSharePostOpts {
        create: true,
        clear_strict_volatile: parsed.clear_strict_volatile,
        expected_strict_ver: parsed.expected_strict_ver,
    })
}

pub(crate) fn parse_unlock_share_delete_opts_result<E>(
    query_strict: Option<&str>,
    raw: std::result::Result<String, E>,
) -> std::result::Result<UnlockShareDeleteOpts, Reply> {
    let Ok(body) = raw else {
        return Err(Reply::error(
            "Failed to read unlock-share delete body",
            400,
        ));
    };
    parse_unlock_share_delete_opts(query_strict, body.as_bytes())
}

pub(crate) fn parse_unlock_share_delete_opts(
    query_strict: Option<&str>,
    raw: &[u8],
) -> std::result::Result<UnlockShareDeleteOpts, Reply> {
    let from_query = match query_strict {
        Some("1") | Some("true") => Some(true),
        Some("0") | Some("false") => Some(false),
        Some(_) => {
            return Err(Reply::error(
                "Invalid strict query parameter (expected 0, 1, true, or false)",
                400,
            ));
        }
        None => None,
    };
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|start| &raw[start..]);
    let (from_body, expected_strict_ver) = if let Some(slice) = trimmed {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DeleteUnlockShareReq {
            #[serde(default)]
            strict_volatile: Option<bool>,
            #[serde(default)]
            expected_strict_ver: Option<u64>,
        }
        let parsed = serde_json::from_slice::<DeleteUnlockShareReq>(slice).map_err(|_| {
            Reply::error(
                "Invalid unlock-share delete request (expected optional {\"strict_volatile\": bool})",
                400,
            )
        })?;
        (parsed.strict_volatile, parsed.expected_strict_ver)
    } else {
        (None, None)
    };
    if let (Some(q), Some(b)) = (from_query, from_body)
        && q != b
    {
        return Err(Reply::error(
            "Conflicting strict_volatile values in query and body",
            400,
        ));
    }
    let strict_volatile = from_body.or(from_query);
    if strict_volatile == Some(false) && expected_strict_ver.is_none() {
        return Err(Reply::error(
            "strict_volatile=false requires explicit expected_strict_ver",
            400,
        ));
    }
    Ok(UnlockShareDeleteOpts {
        strict_volatile,
        expected_strict_ver,
    })
}

pub(crate) fn cloud_auth_unlock_share_get_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
) -> Reply {
    // Strictly read-only: NEVER mints a share on GET (H6).
    cloud_auth_unlock_share_post_opts_db(db, key, session_secret, false, false, None)
}

#[cfg(test)]
pub(crate) fn cloud_auth_unlock_share_post_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    create: bool,
) -> Reply {
    cloud_auth_unlock_share_post_opts_db(db, key, session_secret, create, false, None)
}

pub(crate) fn cloud_auth_unlock_share_post_opts_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    create: bool,
    clear_strict_volatile: bool,
    expected_strict_ver: Option<u64>,
) -> Reply {
    let now = auth::now();
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    let Some(pqc) = db.user_pqc_keys(who.id) else {
        return Reply::error("Account has no enrolled PQC vault keys", 409);
    };
    if pqc.keyless {
        return Reply::error("Account is keyless; enroll vault keys first", 409);
    }
    // Codex H6 + Additional High 1: Server-side session-level `strict_volatile` fence with
    // monotonic `strict_volatile_ver`! A delayed retry of an older opt-out can NEVER clear a
    // newer strict-mode enable because `expected_strict_ver` must match the live `strict_ver`.
    // The 409 response also echoes authoritative `(user_id, key_version, ml_kem_1024_pk_b64,
    // ml_dsa_87_pk_b64)` so the Worker verifies identity before accepting strict mode!
    let (strict_on, mut strict_ver) = db.session_strict_volatile_state(sess_key);
    if create && strict_on {
        if clear_strict_volatile && expected_strict_ver == Some(strict_ver) {
            strict_ver = db.set_session_strict_volatile(sess_key, false);
        } else {
            return Reply::ok(json!({
                "error": "Strict volatile-only mode is enabled for this session",
                "code": "strict_volatile_enabled",
                "strict_volatile": true,
                "strict_volatile_ver": strict_ver,
                "user_id": pqc.user_id,
                "key_version": pqc.key_version,
                "ml_kem_1024_pk_b64": pqc.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": pqc.ml_dsa_87_pk_b64,
            }))
            .status(409);
        }
    }
    let unlock_share_b64 = match db.session_unlock_share(sess_key, now) {
        Some(share) => share,
        None if create => {
            let Some(fresh) = db.ensure_session_unlock_share(sess_key, now) else {
                return Reply::error("Sign in to Cloud first", 401);
            };
            fresh
        }
        None => {
            return Reply::error("Unlock share not found for this session", 404);
        }
    };
    let pw_wrapped_keys = match open_wrapped_slot(
        session_secret,
        &pqc.user_id,
        pqc_auth::SLOT_PASSWORD,
        pqc.pw_wrapped_at_rest.as_deref(),
    ) {
        Ok(w) => w,
        Err(r) => return r,
    };
    Reply::ok(json!({
        "unlock_share_b64": unlock_share_b64,
        "session_id": sess_key,
        "user_id": pqc.user_id,
        "key_version": pqc.key_version,
        "ml_kem_1024_pk_b64": pqc.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": pqc.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": pw_wrapped_keys,
        "strict_volatile_ver": strict_ver,
    }))
}

#[cfg(test)]
pub(crate) fn cloud_auth_unlock_share_delete_db(db: &mut Db, key: Option<&str>) -> Reply {
    cloud_auth_unlock_share_delete_opts_db(db, key, None, None)
}

pub(crate) fn cloud_auth_unlock_share_delete_opts_db(
    db: &mut Db,
    key: Option<&str>,
    strict_volatile: Option<bool>,
    expected_strict_ver: Option<u64>,
) -> Reply {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    match strict_volatile {
        Some(true) => {
            db.set_session_unlock_share(sess_key, None);
            let ver = db.set_session_strict_volatile(sess_key, true);
            Reply::ok(json!({
                "ok": true,
                "cleared": true,
                "strict_volatile": true,
                "strict_volatile_ver": ver,
            }))
        }
        Some(false) => {
            let Some(exp) = expected_strict_ver else {
                return Reply::error(
                    "strict_volatile=false requires explicit expected_strict_ver",
                    400,
                );
            };
            let (cur_strict, cur_ver) = db.session_strict_volatile_state(sess_key);
            if exp != cur_ver {
                return Reply::ok(json!({
                    "error": "Strict volatile version mismatch (a newer toggle already applied)",
                    "code": "strict_volatile_version_mismatch",
                    "strict_volatile": cur_strict,
                    "strict_volatile_ver": cur_ver,
                }))
                .status(409);
            }
            let ver = db.set_session_strict_volatile(sess_key, false);
            Reply::ok(json!({
                "ok": true,
                "cleared": false,
                "strict_volatile": false,
                "strict_volatile_ver": ver,
            }))
        }
        None => {
            db.set_session_unlock_share(sess_key, None);
            let (cur_strict, cur_ver) = db.session_strict_volatile_state(sess_key);
            Reply::ok(json!({
                "ok": true,
                "cleared": true,
                "strict_volatile": cur_strict,
                "strict_volatile_ver": cur_ver,
            }))
        }
    }
}

pub(crate) fn cloud_auth_recover_unlock_db(
    db: &mut Db,
    origin: &str,
    session_secret: &str,
    body: Value,
) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoverUnlockReq {
        username: String,
        challenge_id: String,
        signature_b64: String,
    }
    let Ok(req) = serde_json::from_value::<RecoverUnlockReq>(body.clone()) else {
        return consume_challenge_on_error(
            db,
            &body,
            Reply::error("Invalid recovery unlock request", 400),
        );
    };
    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    if ch.expires_at <= now
        || ch.username != req.username
        || ch.purpose != "recovery"
        || ch.action != "recover_unlock"
        || ch.origin != origin
    {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    }
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    let Some(user) = db.user(&req.username) else {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    if user.locked {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    }
    let Some(pqc) = db.user_pqc_keys(user.id) else {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    }
    let Some(rec_pk_b64) = pqc.recovery_pk_b64.as_deref() else {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    let Ok(rec_pk) =
        auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(rec_pk_b64, "recovery_pk")
    else {
        // Never distinguish corrupt stored verification key before proof succeeds (M8).
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    };
    let empty_hash = pqc_auth::sha384(b"");
    if !pqc_auth::verify_reauth_challenge(
        &rec_pk,
        origin,
        &pqc.user_id,
        "recover_unlock",
        &ch.challenge_id,
        &nonce_bytes,
        &empty_hash,
        &sig_bytes,
    ) {
        return Reply::error(AUTH_RECOVER_UNLOCK_FAILED_MSG, 401).keep();
    }
    let recovery_wrapped_keys = match open_wrapped_slot(
        session_secret,
        &pqc.user_id,
        pqc_auth::SLOT_RECOVERY,
        pqc.recovery_wrapped_at_rest.as_deref(),
    ) {
        Ok(w) => w,
        Err(r) => return r.keep(),
    };
    let next_challenge_id = auth::new_challenge_id();
    let next_nonce_b64 = auth::random_b64url_32();
    let expires_at = now.saturating_add(auth::AUTH_CHALLENGE_TTL_SECS);
    db.create_auth_challenge(
        &crate::db::AuthChallenge {
            challenge_id: next_challenge_id.clone(),
            username: req.username,
            user_id: pqc.user_id,
            purpose: "recovery_commit".into(),
            action: "recover_commit".into(),
            origin: origin.to_owned(),
            nonce_b64: next_nonce_b64.clone(),
            expires_at,
        },
        now,
    );
    Reply::ok(json!({
        "recovery_wrapped_keys": recovery_wrapped_keys,
        "ml_kem_1024_pk_b64": pqc.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": pqc.ml_dsa_87_pk_b64,
        "key_version": pqc.key_version,
        "next_challenge_id": next_challenge_id,
        "next_nonce_b64": next_nonce_b64,
        "expires_at": expires_at,
    }))
}

pub(crate) fn cloud_auth_recover_commit_db(
    db: &mut Db,
    origin: &str,
    session_secret: &str,
    body: Value,
) -> Reply {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoverCommitReq {
        username: String,
        challenge_id: String,
        signature_b64: String,
        new_kdf: pqc_auth::KdfParams,
        new_auth_pk_b64: String,
        new_pw_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<RecoverCommitReq>(body.clone()) else {
        return consume_challenge_on_error(
            db,
            &body,
            Reply::error("Invalid recovery commit request", 400),
        );
    };
    // Consume single-use challenge FIRST before validating payload fields so malformed attempts
    // burn the challenge persistently (M1).
    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    if ch.expires_at <= now
        || ch.username != req.username
        || ch.purpose != "recovery_commit"
        || ch.action != "recover_commit"
        || ch.origin != origin
    {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    }
    if let Err(r) = validate_canonical_kdf_params(&req.new_kdf) {
        return r.keep();
    }
    let new_kdf_sha384 = match pqc_auth::hash_kdf_params(&req.new_kdf) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let new_auth_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &req.new_auth_pk_b64,
        "new_auth_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let new_auth_pk_sha384 = match pqc_auth::hash_auth_pk(&new_auth_pk) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let new_pw_wrapped_sha384 = match pqc_auth::hash_wrapped_key_slot(&req.new_pw_wrapped_keys) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    let Some(user) = db.user(&req.username) else {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    if user.locked {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    }
    let Some(mut pqc) = db.user_pqc_keys(user.id) else {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    }
    if req.new_pw_wrapped_keys.key_version != pqc.key_version {
        return Reply::error("new_pw_wrapped_keys.key_version mismatch", 400).keep();
    }
    if pqc.recovery_pk_b64.as_deref() == Some(req.new_auth_pk_b64.as_str()) {
        return Reply::error("new_auth_pk_b64 must differ from recovery_pk_b64", 400).keep();
    }
    let Some(rec_pk_b64) = pqc.recovery_pk_b64.as_deref() else {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    let Ok(rec_pk) =
        auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(rec_pk_b64, "recovery_pk")
    else {
        // Never distinguish corrupt stored verification key before proof succeeds (M8).
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    };
    if !pqc_auth::verify_recovery_challenge(
        &rec_pk,
        origin,
        &pqc.user_id,
        &ch.challenge_id,
        &nonce_bytes,
        &new_auth_pk_sha384,
        &new_pw_wrapped_sha384,
        &new_kdf_sha384,
        &sig_bytes,
    ) {
        return Reply::error(AUTH_RECOVER_COMMIT_FAILED_MSG, 401).keep();
    }
    // Require explicit persisted `recovery_salt_b64` — NEVER infer from `kdf_json` (H2).
    if effective_recovery_salt_b64(&pqc).is_none() {
        return storage_integrity_error("missing persisted recovery_salt_b64").keep();
    }
    let Ok(new_kdf_json) = serde_json::to_string(&req.new_kdf) else {
        return Reply::error("Failed to serialize KDF params", 500).keep();
    };
    let Ok(new_pw_json) = serde_json::to_vec(&req.new_pw_wrapped_keys) else {
        return Reply::error("Failed to serialize wrapped slot", 500).keep();
    };
    let Ok(new_pw_sealed) = pqc_auth::seal_at_rest(
        session_secret.as_bytes(),
        &pqc.user_id,
        pqc_auth::SLOT_PASSWORD,
        &new_pw_json,
    ) else {
        return Reply::error("Failed to seal new password key slot", 500).keep();
    };
    pqc.kdf_json = Some(new_kdf_json);
    pqc.auth_pk_b64 = Some(req.new_auth_pk_b64);
    pqc.pw_wrapped_at_rest = Some(new_pw_sealed);
    pqc.updated_at = now;
    db.set_user_pqc_keys(&pqc);
    // Invalidate ALL sessions, unlock shares, and active credentials for this user!
    db.delete_sessions(user.id);
    Reply::ok(json!({ "ok": true }))
}

pub(crate) fn cloud_auth_password_db(
    db: &mut Db,
    key: Option<&str>,
    origin: &str,
    session_secret: &str,
    https: bool,
    body: Value,
) -> Reply {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    if let Err(r) = reject_raw_password_field(&body) {
        return consume_challenge_on_error(db, &body, r);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ChangePasswordReq {
        challenge_id: String,
        signature_b64: String,
        new_kdf: pqc_auth::KdfParams,
        new_auth_pk_b64: String,
        new_pw_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<ChangePasswordReq>(body.clone()) else {
        return consume_challenge_on_error(
            db,
            &body,
            Reply::error("Invalid password change request", 400),
        );
    };
    // Consume single-use challenge FIRST so malformed KDF/PK/slot requests cannot preserve it (M1).
    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error("Invalid or expired reauth challenge", 401).keep();
    };
    let caller_name = db.username(who.id);
    if ch.expires_at <= now
        || ch.username != caller_name
        || ch.purpose != "reauth"
        || ch.action != "change_password"
        || ch.origin != origin
    {
        return Reply::error("Invalid or expired reauth challenge", 401).keep();
    }
    if let Err(r) = validate_canonical_kdf_params(&req.new_kdf) {
        return r.keep();
    }
    let new_auth_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &req.new_auth_pk_b64,
        "new_auth_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let payload_sha384 = match auth::password_change_payload_sha384(
        &new_auth_pk,
        &req.new_kdf,
        &req.new_pw_wrapped_keys,
    ) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error("Invalid reauth signature", 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error("Invalid reauth nonce", 401).keep();
    };
    let Some(mut pqc) = db.user_pqc_keys(who.id) else {
        return Reply::error("Account has no enrolled PQC vault keys", 409).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error("Account has no enrolled PQC vault keys", 409).keep();
    }
    if req.new_pw_wrapped_keys.key_version != pqc.key_version {
        return Reply::error("new_pw_wrapped_keys.key_version mismatch", 400).keep();
    }
    if pqc.recovery_pk_b64.as_deref() == Some(req.new_auth_pk_b64.as_str()) {
        return Reply::error("new_auth_pk_b64 must differ from recovery_pk_b64", 400).keep();
    }
    let Some(cur_auth_pk_b64) = pqc.auth_pk_b64.as_deref() else {
        return Reply::error("Account has no enrolled auth key", 409).keep();
    };
    let Ok(cur_auth_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        cur_auth_pk_b64,
        "auth_pk",
    ) else {
        return Reply::error("Stored auth public key is corrupt", 500).keep();
    };
    if !pqc_auth::verify_reauth_challenge(
        &cur_auth_pk,
        origin,
        &pqc.user_id,
        "change_password",
        &ch.challenge_id,
        &nonce_bytes,
        &payload_sha384,
        &sig_bytes,
    ) {
        return Reply::error("Invalid reauth signature", 401).keep();
    }
    // Require explicit persisted `recovery_salt_b64` — NEVER infer from `kdf_json` (H2).
    let Some(recovery_salt_b64) = effective_recovery_salt_b64(&pqc) else {
        return storage_integrity_error("missing persisted recovery_salt_b64").keep();
    };
    let Ok(new_kdf_json) = serde_json::to_string(&req.new_kdf) else {
        return Reply::error("Failed to serialize KDF params", 500).keep();
    };
    let Ok(new_pw_json) = serde_json::to_vec(&req.new_pw_wrapped_keys) else {
        return Reply::error("Failed to serialize wrapped slot", 500).keep();
    };
    let Ok(new_pw_sealed) = pqc_auth::seal_at_rest(
        session_secret.as_bytes(),
        &pqc.user_id,
        pqc_auth::SLOT_PASSWORD,
        &new_pw_json,
    ) else {
        return Reply::error("Failed to seal password key slot", 500).keep();
    };
    pqc.kdf_json = Some(new_kdf_json);
    pqc.auth_pk_b64 = Some(req.new_auth_pk_b64);
    pqc.pw_wrapped_at_rest = Some(new_pw_sealed);
    pqc.updated_at = now;
    db.set_user_pqc_keys(&pqc);
    // Revoke all previous sessions & unlock shares, and issue a fresh rotated session for caller.
    // Do NOT auto-mint a server unlock_share during password change (H6).
    db.delete_sessions(who.id);
    let (_, token) = auth::issue(db, None, who.id);
    record_pqc_session_meta(db, &token);
    Reply::ok(json!({
        "ok": true,
        "user_id": pqc.user_id,
        "key_version": pqc.key_version,
        "ml_kem_1024_pk_b64": pqc.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": pqc.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": req.new_pw_wrapped_keys,
        "recovery_salt_b64": recovery_salt_b64,
    }))
    .cookie(auth::cookie(https, &token, auth::TTL))
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateVolumeHandoffReq {
    #[serde(default)]
    tenant: Option<String>,
    volume_id: String,
    update: abi::remote_volume::KeyEpochUpdate,
}

fn parse_canonical_key_version(raw: &str) -> Option<u32> {
    let ver = raw.parse::<u32>().ok()?;
    (ver >= 1 && ver.to_string() == raw).then_some(ver)
}

fn resolve_handoff_tenant(
    raw_tenant: Option<&str>,
    personal_tenant: &str,
) -> Option<String> {
    match raw_tenant {
        None | Some("") => Some(personal_tenant.to_owned()),
        Some(t) if abi::cluster_state::valid_tenant_name(t) => Some(t.to_owned()),
        Some(_) => None,
    }
}

pub(crate) fn cloud_auth_rotate_identity_db(
    db: &mut Db,
    key: Option<&str>,
    origin: &str,
    session_secret: &str,
    https: bool,
    body: Value,
) -> Reply {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RotateIdentityReq {
        challenge_id: String,
        signature_b64: String,
        recovery_sig_b64: String,
        new_key_version: u32,
        ml_kem_1024_pk_b64: String,
        ml_dsa_87_pk_b64: String,
        pw_wrapped_keys: pqc_auth::WrappedKeySlot,
        recovery_wrapped_keys: pqc_auth::WrappedKeySlot,
        #[serde(default)]
        volume_handoffs: Vec<RotateVolumeHandoffReq>,
        #[serde(default)]
        staged_handoff_digests: Vec<auth::StagedHandoffDigest>,
        #[serde(default)]
        publisher_key_rewraps: Vec<crate::tenancy::publisher_keys::PublisherKeyRewrapItem>,
    }
    let raw_challenge_id = body
        .get("challenge_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 96)
        .map(str::to_owned);
    let Ok(req) = serde_json::from_value::<RotateIdentityReq>(body) else {
        let err = Reply::error(
            "Invalid identity rotation request (recovery_sig_b64 is required)",
            400,
        );
        if let Some(ch_id) = raw_challenge_id.as_deref()
            && db.consume_auth_challenge(ch_id, auth::now()).is_some()
        {
            return err.keep();
        }
        return err;
    };
    // Consume single-use challenge FIRST before payload validation (M1).
    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error("Invalid or expired reauth challenge", 401).keep();
    };
    let caller_name = db.username(who.id);
    if ch.expires_at <= now
        || ch.username != caller_name
        || ch.purpose != "reauth"
        || ch.action != "rotate_identity"
        || ch.origin != origin
    {
        return Reply::error("Invalid or expired reauth challenge", 401).keep();
    }
    if req.volume_handoffs.len() > 256 {
        return Reply::error("Too many volume_handoffs in identity rotation request", 400).keep();
    }
    if req
        .volume_handoffs
        .iter()
        .try_fold(0usize, |acc, h| {
            acc.checked_add(h.update.wraps.len())
                .filter(|&sum| sum <= MAX_ROTATION_TOTAL_WRAPS)
        })
        .is_none()
    {
        return Reply::error(
            "Too many total wraps across volume_handoffs (maximum 512 per request)",
            400,
        )
        .keep();
    }
    let personal_tenant = format!("u{}", who.id);
    let mut resolved_handoff_tenants = Vec::with_capacity(req.volume_handoffs.len());
    let mut seen_handoff_vols = std::collections::BTreeSet::new();
    for h in &req.volume_handoffs {
        let Some(resolved_tenant) = resolve_handoff_tenant(h.tenant.as_deref(), &personal_tenant)
        else {
            return Reply::error("Invalid or duplicate volume_handoffs target", 400).keep();
        };
        if !abi::auth_v2::valid_id(&h.volume_id)
            || !seen_handoff_vols.insert((resolved_tenant.clone(), h.volume_id.clone()))
        {
            return Reply::error("Invalid or duplicate volume_handoffs target", 400).keep();
        }
        resolved_handoff_tenants.push(resolved_tenant);
    }
    let mut resolved_staged_tenants = Vec::with_capacity(req.staged_handoff_digests.len());
    for d in &req.staged_handoff_digests {
        let Some(resolved_tenant) = resolve_handoff_tenant(d.tenant.as_deref(), &personal_tenant)
        else {
            return Reply::error("Invalid or duplicate staged_handoff_digests target", 400).keep();
        };
        if !abi::auth_v2::valid_id(&d.volume_id)
            || !auth::is_valid_sha384_hex(&d.handoff_sha384_hex)
            || !seen_handoff_vols.insert((resolved_tenant.clone(), d.volume_id.clone()))
        {
            return Reply::error("Invalid or duplicate staged_handoff_digests target", 400).keep();
        }
        resolved_staged_tenants.push(resolved_tenant);
    }
    let new_kem_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
        &req.ml_kem_1024_pk_b64,
        "ml_kem_1024_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let new_dsa_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &req.ml_dsa_87_pk_b64,
        "ml_dsa_87_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    if let Err(e) = pqc_auth::validate_wrapped_key_slot(&req.pw_wrapped_keys) {
        return Reply::error(&e, 400).keep();
    }
    if let Err(e) = pqc_auth::validate_wrapped_key_slot(&req.recovery_wrapped_keys) {
        return Reply::error(&e, 400).keep();
    }
    let base_payload_sha384 = match auth::rotate_identity_payload_sha384(
        req.new_key_version,
        &new_kem_pk,
        &new_dsa_pk,
        &req.pw_wrapped_keys,
        &req.recovery_wrapped_keys,
    ) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let digest_items: Vec<auth::RotateHandoffDigestItem<'_>> = req
        .volume_handoffs
        .iter()
        .map(|h| auth::RotateHandoffDigestItem {
            tenant: h.tenant.as_deref(),
            volume_id: &h.volume_id,
            update: &h.update,
        })
        .collect();
    let handoffs_sha384 = match auth::rotate_identity_handoffs_sha384(&digest_items) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400).keep(),
    };
    let staged_digests_sha384 =
        match auth::rotate_identity_staged_digests_sha384(&req.staged_handoff_digests) {
            Ok(h) => h,
            Err(e) => return Reply::error(&e, 400).keep(),
        };
    let payload_sha384 = auth::bind_rotate_identity_payload_sha384(
        &base_payload_sha384,
        &handoffs_sha384,
        &staged_digests_sha384,
    );
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error("Invalid reauth signature", 401).keep();
    };
    let Ok(recovery_sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.recovery_sig_b64) else {
        return Reply::error("Invalid recovery proof signature", 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error("Invalid reauth nonce", 401).keep();
    };
    let Some(mut pqc) = db.user_pqc_keys(who.id) else {
        return Reply::error("Account has no enrolled PQC vault keys", 409).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error("Account has no enrolled PQC vault keys", 409).keep();
    }
    let Some(expected_next_ver) = pqc.key_version.checked_add(1) else {
        return Reply::error("key_version overflow", 409).keep();
    };
    if req.new_key_version != expected_next_ver
        || req.pw_wrapped_keys.key_version != expected_next_ver
        || req.recovery_wrapped_keys.key_version != expected_next_ver
    {
        return Reply::error(
            "new_key_version and wrapped slots must increment current key_version by 1",
            409,
        )
        .keep();
    }
    let Some(cur_auth_pk_b64) = pqc.auth_pk_b64.as_deref() else {
        return Reply::error("Account has no enrolled auth key", 409).keep();
    };
    let Ok(cur_auth_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        cur_auth_pk_b64,
        "auth_pk",
    ) else {
        return Reply::error("Stored auth public key is corrupt", 500).keep();
    };
    if !pqc_auth::verify_reauth_challenge(
        &cur_auth_pk,
        origin,
        &pqc.user_id,
        "rotate_identity",
        &ch.challenge_id,
        &nonce_bytes,
        &payload_sha384,
        &sig_bytes,
    ) {
        return Reply::error("Invalid reauth signature", 401).keep();
    }
    // Verify proof-of-possession of the enrolled recovery key BEFORE mutating any slots (H2).
    let Some(cur_rec_pk_b64) = pqc.recovery_pk_b64.as_deref() else {
        return Reply::error("Account has no enrolled recovery key", 409).keep();
    };
    let Ok(cur_rec_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        cur_rec_pk_b64,
        "recovery_pk",
    ) else {
        return Reply::error("Stored recovery public key is corrupt", 500).keep();
    };
    if !pqc_auth::verify_rotate_identity_recovery_proof(
        &cur_rec_pk,
        origin,
        &pqc.user_id,
        &ch.challenge_id,
        &nonce_bytes,
        &payload_sha384,
        &recovery_sig_bytes,
    ) {
        return Reply::error("Invalid recovery proof signature", 401).keep();
    }
    // Require explicit persisted `recovery_salt_b64` — fail closed and NEVER infer from `kdf_json` (H2).
    let Some(recovery_salt_b64) = effective_recovery_salt_b64(&pqc) else {
        return storage_integrity_error("missing persisted recovery_salt_b64").keep();
    };
    let Ok(pw_json) = serde_json::to_vec(&req.pw_wrapped_keys) else {
        return Reply::error("Failed to serialize password slot", 500).keep();
    };
    let Ok(rec_json) = serde_json::to_vec(&req.recovery_wrapped_keys) else {
        return Reply::error("Failed to serialize recovery slot", 500).keep();
    };
    let Ok(pw_sealed) = pqc_auth::seal_at_rest(
        session_secret.as_bytes(),
        &pqc.user_id,
        pqc_auth::SLOT_PASSWORD,
        &pw_json,
    ) else {
        return Reply::error("Failed to seal password key slot", 500).keep();
    };
    let Ok(rec_sealed) = pqc_auth::seal_at_rest(
        session_secret.as_bytes(),
        &pqc.user_id,
        pqc_auth::SLOT_RECOVERY,
        &rec_json,
    ) else {
        return Reply::error("Failed to seal recovery key slot", 500).keep();
    };
    // Validate optional pre-signed `volume_handoffs` targeting the replacement `ml_kem_1024_pk`
    // BEFORE mutating `user_pqc_keys` so invalid/unauthorized handoffs fail closed cleanly.
    let new_kem_kid = pqc_auth::volume_key_id_hex(&new_kem_pk);
    let new_dsa_kid = pqc_auth::volume_key_id_hex(&new_dsa_pk);
    let old_key_pair = match (
        pqc.ml_kem_1024_pk_b64.as_deref(),
        pqc.ml_dsa_87_pk_b64.as_deref(),
    ) {
        (Some(old_kem_b64), Some(old_dsa_b64)) => {
            crate::tenancy::parse_pqc_key_pair(old_kem_b64, old_dsa_b64).map(|(ok, od)| {
                (ok, od, old_dsa_b64.to_owned())
            })
        }
        _ => None,
    };
    let mut allowed_handoff_vks = vec![(new_dsa_kid.clone(), new_dsa_pk, req.ml_dsa_87_pk_b64.clone())];
    if let Some((_, ref old_dsa_kid, ref old_dsa_b64)) = old_key_pair
        && old_dsa_kid != &new_dsa_kid
        && let Ok(old_dsa_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
            old_dsa_b64,
            "old_ml_dsa_87_pk",
        )
    {
        allowed_handoff_vks.push((old_dsa_kid.clone(), old_dsa_pk, old_dsa_b64.clone()));
    }
    let mut handoffs_by_tenant: std::collections::BTreeMap<
        String,
        Vec<crate::storage_do::VolumeHandoffCmd>,
    > = std::collections::BTreeMap::new();
    for (h, resolved_tenant) in req
        .volume_handoffs
        .iter()
        .zip(resolved_handoff_tenants)
    {
        if !crate::tenancy::user_can_write_tenant_volume(db, who.id, &resolved_tenant, &h.volume_id)
        {
            return Reply::error("Not permitted to rotate keys for volume_handoffs target", 403)
                .keep();
        }
        if h.update.validate().is_err()
            || crate::storage_do::validate_sealed_keyring_bytes(&h.update.sealed_keyring).is_err()
        {
            return Reply::error("Invalid volume_handoffs KeyEpochUpdate", 400).keep();
        }
        let expected_lineage_hex = cowtree::lineage_id_to_hex(&h.update.origin_lineage_id);
        let mut expected_commit: Option<String> = None;
        let mut expected_granter: Option<String> = None;
        let mut targets_new_kem = false;
        let old_kem_ref = old_key_pair.as_ref().map(|(ok, _, _)| ok.as_str());
        for stored in &h.update.wraps {
            if old_kem_ref.is_some_and(|ok| ok != new_kem_kid.as_str() && stored.recipient_kid_hex == ok) {
                return Reply::error(
                    "volume_handoffs must not wrap replacement epoch to rotated-out ML-KEM key",
                    400,
                )
                .keep();
            }
            if stored.recipient_kid_hex == new_kem_kid {
                targets_new_kem = true;
            }
            let Ok(wrap) = serde_json::from_str::<pqc_auth::DekWrapV2>(&stored.wrap_json) else {
                return Reply::error("Invalid DekWrapV2 JSON in volume_handoffs", 400).keep();
            };
            if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
                || wrap.origin_lineage_id_hex != expected_lineage_hex
                || wrap.key_epoch != stored.key_epoch
                || wrap.recipient_kid_hex != stored.recipient_kid_hex
                || wrap.granter_kid_hex != stored.granter_kid_hex
            {
                return Reply::error("Mismatched DekWrapV2 metadata in volume_handoffs", 400)
                    .keep();
            }
            match &expected_granter {
                None => expected_granter = Some(wrap.granter_kid_hex.clone()),
                Some(g) if g != &wrap.granter_kid_hex => {
                    return Reply::error("Mixed granter keys in volume_handoffs update", 400)
                        .keep();
                }
                Some(_) => {}
            }
            let Some((_, vk, _)) = allowed_handoff_vks
                .iter()
                .find(|(kid, _, _)| kid == &wrap.granter_kid_hex)
            else {
                return Reply::error("Unauthorized granter signature key in volume_handoffs", 403)
                    .keep();
            };
            if pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, vk).is_err() {
                return Reply::error("Invalid DekWrapV2 signature in volume_handoffs", 400).keep();
            }
            match &expected_commit {
                None => expected_commit = Some(wrap.dek_commit_b64.clone()),
                Some(c) if c != &wrap.dek_commit_b64 => {
                    return Reply::error("Inconsistent dek_commit_b64 in volume_handoffs", 400)
                        .keep();
                }
                Some(_) => {}
            }
        }
        if !targets_new_kem {
            return Reply::error(
                "volume_handoffs update must include a wrap targeting replacement ml_kem_1024_pk",
                400,
            )
            .keep();
        }
        handoffs_by_tenant
            .entry(resolved_tenant)
            .or_default()
            .push(crate::storage_do::VolumeHandoffCmd {
                volume_id: cowtree::VolumeId(h.volume_id.clone()),
                update: h.update.clone(),
                raw_tenant: None,
            });
    }
    let mut staged_by_tenant: std::collections::BTreeMap<String, Vec<auth::StagedHandoffDigest>> =
        std::collections::BTreeMap::new();
    for (d, resolved_tenant) in req
        .staged_handoff_digests
        .iter()
        .zip(resolved_staged_tenants)
    {
        if !crate::tenancy::user_can_write_tenant_volume(db, who.id, &resolved_tenant, &d.volume_id)
        {
            return Reply::error(
                "Not permitted to rotate keys for staged_handoff_digests target",
                403,
            )
            .keep();
        }
        staged_by_tenant
            .entry(resolved_tenant)
            .or_default()
            .push(d.clone());
    }

    // Validate optional `publisher_key_rewraps` targeting the replacement `ml_kem_1024_pk`
    // BEFORE mutating `user_pqc_keys` so invalid/incomplete wraps fail closed cleanly.
    // Note: `PublisherKeyWrapV1.granter_dsa_kid_hex` uses `pqc_verify::key_id_hex("ml-dsa-87", vk)`
    // (accepting either caller's outgoing or incoming ML-DSA-87 key, uniform within each item).
    let prepared_pub_rewraps = if req.publisher_key_rewraps.is_empty() {
        Vec::new()
    } else {
        let mut pub_granter_vks = vec![(
            pqc_verify::key_id_hex("ml-dsa-87", &new_dsa_pk),
            new_dsa_pk,
        )];
        if let Some((_, _, ref old_dsa_b64)) = old_key_pair
            && let Ok(old_dsa_pk) =
                auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
                    old_dsa_b64,
                    "old_ml_dsa_87_pk",
                )
        {
            let old_pub_kid = pqc_verify::key_id_hex("ml-dsa-87", &old_dsa_pk);
            if !pub_granter_vks.iter().any(|(k, _)| k == &old_pub_kid) {
                pub_granter_vks.push((old_pub_kid, old_dsa_pk));
            }
        }
        let old_kem_kids: Vec<String> = old_key_pair
            .as_ref()
            .map(|(ok, _, _)| vec![ok.clone()])
            .unwrap_or_default();
        match crate::tenancy::publisher_keys::validate_publisher_key_rewraps(
            db,
            who.id,
            Some(sess_key),
            &old_kem_kids,
            &new_kem_kid,
            &pub_granter_vks,
            &req.publisher_key_rewraps,
        ) {
            Ok(p) => p,
            Err(r) => return r.keep(),
        }
    };

    let mut tenants_set = std::collections::BTreeSet::new();
    tenants_set.insert(personal_tenant.clone());
    tenants_set.extend(crate::tenancy::user_org_tenants(db, who.id));
    tenants_set.extend(handoffs_by_tenant.keys().cloned());
    tenants_set.extend(staged_by_tenant.keys().cloned());

    // Pre-plan durable outbox rows (enforcing <= 1 MiB per `pending_volume_revocations` row and
    // chunking large `expected_staged_handoffs`) BEFORE mutating `user_pqc_keys` so oversized
    // inline batches cleanly fail closed with HTTP 413 without rotating the account!
    let mut planned_outbox_rows: Vec<(String, Vec<String>)> = Vec::new();
    if let Some((ref old_kem_kid, _, _)) = old_key_pair
        && old_kem_kid != &new_kem_kid
    {
        let granter_pks: Vec<String> = allowed_handoff_vks
            .into_iter()
            .map(|(_, _, b64)| b64)
            .collect();
        for tenant in &tenants_set {
            let tenant_handoffs = handoffs_by_tenant.remove(tenant).unwrap_or_default();
            let tenant_staged = staged_by_tenant.remove(tenant).unwrap_or_default();
            let writer_policy = crate::tenancy::compute_rotation_writer_policy(
                db,
                tenant,
                who.id,
                &personal_tenant,
                &new_kem_kid,
            );
            let cmd = crate::storage_do::RevokeMemberKeysCmd {
                tenant: tenant.clone(),
                volume_id: None,
                exclude_volume_ids: Vec::new(),
                exclude_sysroot_prefix: false,
                revoked_recipient_kids: vec![old_kem_kid.clone()],
                reason: crate::storage_do::RevocationReason::IdentityRotation,
                replacement_recipient_kid: Some(new_kem_kid.clone()),
                handoffs: tenant_handoffs,
                handoff_granter_dsa_pks_b64: granter_pks.clone(),
                expected_staged_handoffs: tenant_staged,
                sole_writer_volume_ids: Vec::new(),
                writer_policy: Some(writer_policy),
                defer_tenant_sweep: false,
            };
            let rows = match crate::tenancy::plan_pending_revoke_cmd_rows(&cmd) {
                Ok(r) => r,
                Err(msg) => return Reply::error(&msg, 413).keep(),
            };
            if !rows.is_empty() {
                planned_outbox_rows.push((tenant.clone(), rows));
            }
        }
    }

    if let Some((_, ref old_dsa_kid, ref old_dsa_b64)) = old_key_pair
        && old_dsa_b64 != &req.ml_dsa_87_pk_b64
    {
        for tenant in &tenants_set {
            crate::tenancy::record_granter_key_history(
                db,
                tenant,
                Some(who.id),
                &pqc.user_id,
                "user",
                old_dsa_b64,
                old_dsa_kid,
            );
        }
    }
    // B2: Archive the outgoing server-at-rest-sealed encrypted key backup slots inside this exact
    // same transaction BEFORE overwriting `pw_wrapped_at_rest` and `recovery_wrapped_at_rest`
    // (zero plaintext stored on server!). Only pruned once post-commit delivery confirms zero
    // `skipped_handoffs` and zero remaining `volume_pending_rotation_handoffs` for `old_kem_kid`.
    let prior_key_archived = if let Some((ref old_kem_kid, ref old_dsa_kid, ref old_dsa_b64)) =
        old_key_pair
        && old_kem_kid != &new_kem_kid
        && let Some(old_kem_b64) = pqc.ml_kem_1024_pk_b64.as_deref()
    {
        crate::store::archive_user_pqc_prior_key(
            db,
            &crate::store::UserPqcPriorKey {
                uid: who.id,
                key_version: pqc.key_version,
                ml_kem_1024_pk_b64: old_kem_b64.to_owned(),
                ml_dsa_87_pk_b64: old_dsa_b64.clone(),
                pw_wrapped_at_rest: pqc.pw_wrapped_at_rest.clone(),
                recovery_wrapped_at_rest: pqc.recovery_wrapped_at_rest.clone(),
                kem_kid_hex: old_kem_kid.clone(),
                dsa_kid_hex: old_dsa_kid.clone(),
                rotated_at: now,
            },
        );
        true
    } else {
        false
    };
    pqc.key_version = expected_next_ver;
    pqc.ml_kem_1024_pk_b64 = Some(req.ml_kem_1024_pk_b64.clone());
    pqc.ml_dsa_87_pk_b64 = Some(req.ml_dsa_87_pk_b64.clone());
    pqc.pw_wrapped_at_rest = Some(pw_sealed);
    pqc.recovery_wrapped_at_rest = Some(rec_sealed);
    pqc.updated_at = now;
    db.set_user_pqc_keys(&pqc);
    // Atomically install validated publisher-key re-wraps in this exact same transaction without
    // clearing `rotation_required` if already flagged.
    let publisher_keys_rewrapped = if prepared_pub_rewraps.is_empty() {
        0
    } else {
        crate::tenancy::publisher_keys::apply_publisher_key_rewraps(
            db,
            who.id,
            &caller_name,
            prepared_pub_rewraps,
        )
    };
    // Persist durable `<= 1 MiB` `pending_volume_revocations` outbox rows inside this exact same
    // transaction using `reason = identity_rotation` so sole-owner/sole-writer populated volumes
    // never drop their last writer wrap before a replacement wrap for `new_kem_kid` is stored!
    for (tenant, rows) in &planned_outbox_rows {
        crate::tenancy::insert_planned_pending_revocation_rows(db, tenant, None, rows);
    }
    // Revoke previous sessions & unlock shares; do NOT auto-mint a server unlock_share (H6).
    db.delete_sessions(who.id);
    let (_, token) = auth::issue(db, None, who.id);
    record_pqc_session_meta(db, &token);
    Reply::ok(json!({
        "ok": true,
        "user_id": pqc.user_id,
        "key_version": expected_next_ver,
        "ml_kem_1024_pk_b64": req.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": req.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": req.pw_wrapped_keys,
        "recovery_salt_b64": recovery_salt_b64,
        "prior_key_retained": prior_key_archived,
        "skipped_handoffs": [],
        "publisher_keys_rewrapped": publisher_keys_rewrapped,
    }))
    .cookie(auth::cookie(https, &token, auth::TTL))
}

type RotationVolumesQuery = (u32, String, String, Vec<String>);

#[cfg(test)]
fn prepare_rotation_volumes_query(
    db: &Db,
    key: Option<&str>,
) -> std::result::Result<Option<RotationVolumesQuery>, Reply> {
    prepare_rotation_volumes_query_for_version(db, key, None)
}

fn prepare_rotation_volumes_query_for_version(
    db: &Db,
    key: Option<&str>,
    prior_key_version: Option<u32>,
) -> std::result::Result<Option<RotationVolumesQuery>, Reply> {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Err(Reply::error("Sign in to Cloud first", 401));
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Err(Reply::error("Sign in to Cloud first", 401));
    }
    let Some(pqc) = db.user_pqc_keys(who.id) else {
        return if prior_key_version.is_some() {
            Err(Reply::error("Prior key version not found", 404))
        } else {
            Ok(None)
        };
    };
    if pqc.keyless {
        return if prior_key_version.is_some() {
            Err(Reply::error("Prior key version not found", 404))
        } else {
            Ok(None)
        };
    }
    let kem_kid_hex = if let Some(ver) = prior_key_version {
        let Some(prior) = crate::store::get_user_pqc_prior_key(db, who.id, ver) else {
            return Err(Reply::error("Prior key version not found", 404));
        };
        prior.kem_kid_hex
    } else {
        let Some(kem_b64) = pqc.ml_kem_1024_pk_b64.as_deref() else {
            return Ok(None);
        };
        let Ok(kem_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            kem_b64,
            "ml_kem_1024_pk",
        ) else {
            return Err(storage_integrity_error("corrupt stored ml_kem_1024_pk_b64"));
        };
        pqc_auth::volume_key_id_hex(&kem_pk)
    };
    let personal_tenant = format!("u{}", who.id);
    let mut tenants_set = std::collections::BTreeSet::new();
    tenants_set.insert(personal_tenant.clone());
    tenants_set.extend(crate::tenancy::user_org_tenants(db, who.id));
    Ok(Some((
        who.id,
        personal_tenant,
        kem_kid_hex,
        tenants_set.into_iter().collect(),
    )))
}

#[cfg(test)]
fn assemble_rotation_volumes_response(
    db: &Db,
    uid: u32,
    personal_tenant: &str,
    kem_kid_hex: &str,
    fetched: Vec<(String, Vec<crate::storage_do::RotationVolumeDoInfo>)>,
) -> Reply {
    assemble_rotation_volumes_response_with_session(
        db,
        uid,
        None,
        personal_tenant,
        kem_kid_hex,
        fetched,
    )
}

fn assemble_rotation_volumes_response_with_session(
    db: &Db,
    uid: u32,
    session_key: Option<&str>,
    personal_tenant: &str,
    kem_kid_hex: &str,
    fetched: Vec<(String, Vec<crate::storage_do::RotationVolumeDoInfo>)>,
) -> Reply {
    use std::collections::HashSet;
    let mut out = Vec::new();
    for (tenant, vols) in fetched {
        let is_personal = tenant == personal_tenant;
        for vol in vols {
            if !is_personal
                && !crate::tenancy::user_can_write_tenant_volume(db, uid, &tenant, &vol.volume_id)
            {
                continue;
            }
            let Some(dir) = crate::tenancy::list_volume_member_keys(db, &tenant, &vol.volume_id)
            else {
                continue;
            };
            // Reuse canonical member/granter filtering helper so revoked granters are NEVER
            // labeled `active: true`.
            let mut filtered =
                crate::pack_gateway::filter_revoked_member_keys(dir, &vol.revoked_kids);
            let revoked_set: HashSet<&str> =
                vol.revoked_kids.iter().map(String::as_str).collect();
            let other_wrap_kids: HashSet<&str> = vol
                .other_active_wrap_kids
                .iter()
                .map(String::as_str)
                .filter(|k| !revoked_set.contains(*k))
                .collect();
            // Phase 2 (#133): approved-only rotation recipients. Never emit IAM-allowed org
            // members who do not already hold a current-epoch active non-revoked wrap.
            filtered.members.retain(|m| {
                (m.principal_kind == "user" && m.uid == uid)
                    || other_wrap_kids.contains(m.kem_kid_hex.as_str())
            });
            let approved_other_wrap_kids: Vec<String> = vol
                .other_active_wrap_kids
                .iter()
                .filter(|kid| {
                    !revoked_set.contains(kid.as_str())
                        && filtered.members.iter().any(|m| {
                            !(m.principal_kind == "user" && m.uid == uid)
                                && m.kem_kid_hex == **kid
                        })
                })
                .cloned()
                .collect();
            if !is_personal && !vol.sole_owner {
                let has_other_active_writer = filtered.members.iter().any(|m| {
                    let is_self = m.principal_kind == "user" && m.uid == uid;
                    if is_self || !other_wrap_kids.contains(m.kem_kid_hex.as_str()) {
                        return false;
                    }
                    let sa_principal = (m.principal_kind == "service_account")
                        .then_some(m.user_id.as_str());
                    crate::tenancy::principal_can_write_tenant_volume(
                        db,
                        &tenant,
                        &vol.volume_id,
                        m.uid,
                        sa_principal,
                    )
                });
                if has_other_active_writer {
                    continue;
                }
            }
            out.push(json!({
                "tenant": tenant,
                "volume_id": vol.volume_id,
                "head_epoch": vol.head_epoch,
                "populated": vol.populated,
                "sole_owner": vol.sole_owner,
                "meta": vol.meta,
                "wraps": vol.wraps,
                "sealed_keyring_b64": vol.sealed_keyring_b64,
                "other_active_wrap_kids": approved_other_wrap_kids,
                "members": filtered.members,
                "granters": filtered.granters,
            }));
        }
    }
    let publisher_keys = crate::tenancy::publisher_keys::list_rotation_publisher_keys(
        db,
        uid,
        kem_kid_hex,
        session_key,
    );
    Reply::ok(json!({
        "ok": true,
        "volumes": out,
        "publisher_keys": publisher_keys,
    }))
}

struct RotateIdentityOutboxPlan {
    uid: u32,
    archived_prior: Option<(u32, String)>,
    tenants: Vec<String>,
}

/// Auto-prune an archived `user_pqc_prior_keys` row ONLY when post-commit outbox drain delivered
/// cleanly across every affected tenant with zero `skipped_handoffs`, zero remaining
/// `volume_pending_rotation_handoffs`, and zero queued `pending_volume_revocations` rows.
/// Returns `true` if the prior key row remains retained, `false` if it was pruned (or absent).
fn reconcile_prior_key_retention_db(
    db: &mut Db,
    uid: u32,
    key_version: u32,
    tenants: &[String],
    all_delivered_cleanly: bool,
    no_skipped_handoffs: bool,
    any_pending_handoffs: bool,
) -> bool {
    let any_outbox_remaining = tenants
        .iter()
        .any(|t| !crate::tenancy::list_pending_volume_revocations(db, t, None).is_empty());
    let any_pending_pub_wraps = crate::store::get_user_pqc_prior_key(db, uid, key_version)
        .is_some_and(|pk| {
            crate::tenancy::publisher_keys::has_pending_publisher_key_wraps(
                db,
                uid,
                &pk.kem_kid_hex,
            )
        });
    if all_delivered_cleanly
        && no_skipped_handoffs
        && !any_pending_handoffs
        && !any_outbox_remaining
        && !any_pending_pub_wraps
    {
        crate::store::delete_user_pqc_prior_key(db, uid, key_version);
        false
    } else {
        crate::store::get_user_pqc_prior_key(db, uid, key_version).is_some()
    }
}

fn cloud_auth_prior_keys_list_db(db: &Db, key: Option<&str>, session_secret: &str) -> Reply {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    let Some(pqc) = db.user_pqc_keys(who.id) else {
        return Reply::ok(json!({ "ok": true, "prior_keys": [] }));
    };
    if pqc.keyless {
        return Reply::ok(json!({ "ok": true, "prior_keys": [] }));
    }
    let rows = crate::store::list_user_pqc_prior_keys(db, who.id);
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let pw_wrapped_keys = match open_wrapped_slot(
            session_secret,
            &pqc.user_id,
            pqc_auth::SLOT_PASSWORD,
            row.pw_wrapped_at_rest.as_deref(),
        ) {
            Ok(slot) => slot,
            Err(reply) => return reply,
        };
        let recovery_wrapped_keys = match open_wrapped_slot(
            session_secret,
            &pqc.user_id,
            pqc_auth::SLOT_RECOVERY,
            row.recovery_wrapped_at_rest.as_deref(),
        ) {
            Ok(slot) => slot,
            Err(reply) => return reply,
        };
        items.push(json!({
            "key_version": row.key_version,
            "ml_kem_1024_pk_b64": row.ml_kem_1024_pk_b64,
            "ml_dsa_87_pk_b64": row.ml_dsa_87_pk_b64,
            "kem_kid_hex": row.kem_kid_hex,
            "dsa_kid_hex": row.dsa_kid_hex,
            "pw_wrapped_keys": pw_wrapped_keys,
            "recovery_wrapped_keys": recovery_wrapped_keys,
            "rotated_at": row.rotated_at,
        }));
    }
    Reply::ok(json!({ "ok": true, "prior_keys": items }))
}

fn prepare_prior_key_delete_db(
    db: &Db,
    key: Option<&str>,
    key_version: u32,
) -> std::result::Result<(u32, String, Vec<String>), Reply> {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Err(Reply::error("Sign in to Cloud first", 401));
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Err(Reply::error("Sign in to Cloud first", 401));
    }
    let Some(prior) = crate::store::get_user_pqc_prior_key(db, who.id, key_version) else {
        return Err(Reply::error("Prior key version not found", 404));
    };
    let mut tenants_set = std::collections::BTreeSet::new();
    tenants_set.insert(format!("u{}", who.id));
    tenants_set.extend(crate::tenancy::user_org_tenants(db, who.id));
    Ok((
        who.id,
        prior.kem_kid_hex,
        tenants_set.into_iter().collect(),
    ))
}

#[cfg(test)]
fn finalize_prior_key_delete_db(db: &mut Db, uid: u32, key_version: u32, force: bool) -> Reply {
    finalize_prior_key_delete_with_pending_db(db, uid, key_version, force, Vec::new())
}

fn finalize_prior_key_delete_with_pending_db(
    db: &mut Db,
    uid: u32,
    key_version: u32,
    force: bool,
    pending_volumes: Vec<Value>,
) -> Reply {
    let Some(prior) = crate::store::get_user_pqc_prior_key(db, uid, key_version) else {
        return Reply::error("Prior key version not found", 404);
    };
    if !force {
        let pending_pub_keys =
            crate::tenancy::publisher_keys::list_pending_publisher_key_wrap_ids(
                db,
                uid,
                &prior.kem_kid_hex,
            );
        if !pending_volumes.is_empty() || !pending_pub_keys.is_empty() {
            return Reply {
                status: 409,
                body: json!({
                    "ok": false,
                    "error": "Prior key still has pending rotation handoffs; complete them via POST /api/cloud-auth/rotation-handoffs or pass ?force=1",
                    "pending_volumes": pending_volumes,
                    "pending_publisher_keys": pending_pub_keys,
                }),
                cookie: None,
                commit: false,
            };
        }
    }
    if !crate::store::delete_user_pqc_prior_key(db, uid, key_version) {
        return Reply::error("Prior key version not found", 404);
    }
    Reply::ok(json!({
        "ok": true,
        "deleted": true,
        "key_version": key_version,
        "forced": force,
    }))
}

struct PreparedRotationHandoffs {
    uid: u32,
    caller_username: String,
    mode: crate::storage_do::RotationHandoffsMode,
    commands: Vec<crate::storage_do::RotationHandoffsCmd>,
    publisher_key_rewraps: Vec<crate::tenancy::publisher_keys::PreparedPublisherKeyRewrap>,
    all_user_tenants: Vec<String>,
    prior_keys_to_check: Vec<(u32, String)>,
    had_prior_keys: bool,
}

fn prepare_rotation_handoffs_db(
    db: &Db,
    key: Option<&str>,
    body: Value,
) -> std::result::Result<PreparedRotationHandoffs, Reply> {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Err(Reply::error("Sign in to Cloud first", 401));
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Err(Reply::error("Sign in to Cloud first", 401));
    }
    let caller_username = db.username(who.id);
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RotationHandoffsReq {
        #[serde(default)]
        handoffs: Vec<RotateVolumeHandoffReq>,
        #[serde(default)]
        prior_key_version: Option<u32>,
        #[serde(default)]
        publisher_key_rewraps: Vec<crate::tenancy::publisher_keys::PublisherKeyRewrapItem>,
    }
    let Ok(req) = serde_json::from_value::<RotationHandoffsReq>(body) else {
        return Err(Reply::error("Invalid rotation handoffs request", 400));
    };
    if req.handoffs.len() > 256 {
        return Err(Reply::error(
            "Too many handoffs in batch (maximum 256 per request)",
            400,
        ));
    }
    if req
        .handoffs
        .iter()
        .try_fold(0usize, |acc, h| {
            acc.checked_add(h.update.wraps.len())
                .filter(|&sum| sum <= MAX_ROTATION_TOTAL_WRAPS)
        })
        .is_none()
    {
        return Err(Reply::error(
            "Too many total wraps across handoffs (maximum 512 per request)",
            400,
        ));
    }
    let Some(pqc) = db.user_pqc_keys(who.id) else {
        return Err(Reply::error("Account has no enrolled PQC vault keys", 409));
    };
    if pqc.keyless {
        return Err(Reply::error("Account has no enrolled PQC vault keys", 409));
    }
    let (Some(cur_kem_b64), Some(cur_dsa_b64)) = (
        pqc.ml_kem_1024_pk_b64.as_deref(),
        pqc.ml_dsa_87_pk_b64.as_deref(),
    ) else {
        return Err(Reply::error("Account has no enrolled PQC vault keys", 409));
    };
    let Some((current_kem_kid, current_dsa_kid)) =
        crate::tenancy::parse_pqc_key_pair(cur_kem_b64, cur_dsa_b64)
    else {
        return Err(storage_integrity_error("corrupt stored PQC public keys"));
    };
    let Ok(current_dsa_pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        cur_dsa_b64,
        "ml_dsa_87_pk",
    ) else {
        return Err(storage_integrity_error("corrupt stored ml_dsa_87_pk_b64"));
    };
    let prior_keys = crate::store::list_user_pqc_prior_keys(db, who.id);
    if let Some(want_ver) = req.prior_key_version
        && !prior_keys.iter().any(|p| p.key_version == want_ver)
    {
        return Err(Reply::error("Prior key version not found", 404));
    }
    let personal_tenant = format!("u{}", who.id);
    let prepared_pub_rewraps = if req.publisher_key_rewraps.is_empty() {
        Vec::new()
    } else {
        if prior_keys.is_empty() {
            return Err(Reply::error(
                "No archived prior PQC key available for publisher key rotation recovery",
                409,
            ));
        }
        let mut pub_old_kems = Vec::new();
        let mut pub_granter_vks = vec![(
            pqc_verify::key_id_hex("ml-dsa-87", &current_dsa_pk),
            current_dsa_pk,
        )];
        for pk_row in &prior_keys {
            if let Some(want_ver) = req.prior_key_version
                && pk_row.key_version != want_ver
            {
                continue;
            }
            if pk_row.kem_kid_hex != current_kem_kid
                && !pub_old_kems.contains(&pk_row.kem_kid_hex)
            {
                pub_old_kems.push(pk_row.kem_kid_hex.clone());
            }
            if let Ok(vk) = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
                &pk_row.ml_dsa_87_pk_b64,
                "prior_ml_dsa_87_pk",
            ) {
                let pub_kid = pqc_verify::key_id_hex("ml-dsa-87", &vk);
                if !pub_granter_vks.iter().any(|(k, _)| k == &pub_kid) {
                    pub_granter_vks.push((pub_kid, vk));
                }
            }
        }
        if pub_old_kems.is_empty() {
            return Err(Reply::error(
                "No archived prior PQC key available for publisher key rotation recovery",
                409,
            ));
        }
        crate::tenancy::publisher_keys::validate_publisher_key_rewraps(
            db,
            who.id,
            Some(sess_key),
            &pub_old_kems,
            &current_kem_kid,
            &pub_granter_vks,
            &req.publisher_key_rewraps,
        )?
    };
    if req.handoffs.is_empty() {
        let mut all_tenants_set = std::collections::BTreeSet::new();
        all_tenants_set.insert(personal_tenant);
        all_tenants_set.extend(crate::tenancy::user_org_tenants(db, who.id));
        let prior_keys_to_check = if prepared_pub_rewraps.is_empty() {
            Vec::new()
        } else {
            prior_keys
                .iter()
                .filter(|r| {
                    r.kem_kid_hex != current_kem_kid
                        && req
                            .prior_key_version
                            .is_none_or(|want| r.key_version == want)
                })
                .map(|r| (r.key_version, r.kem_kid_hex.clone()))
                .collect()
        };
        return Ok(PreparedRotationHandoffs {
            uid: who.id,
            caller_username,
            mode: crate::storage_do::RotationHandoffsMode::Apply,
            commands: Vec::new(),
            publisher_key_rewraps: prepared_pub_rewraps,
            all_user_tenants: all_tenants_set.into_iter().collect(),
            prior_keys_to_check,
            had_prior_keys: !prior_keys.is_empty(),
        });
    }
    let mut allowed_vks = vec![(
        current_dsa_kid.clone(),
        current_dsa_pk,
        cur_dsa_b64.to_owned(),
    )];
    let mut prior_kem_kids = std::collections::HashSet::new();
    for pk_row in &prior_keys {
        if pk_row.kem_kid_hex != current_kem_kid {
            prior_kem_kids.insert(pk_row.kem_kid_hex.clone());
        }
        if !allowed_vks.iter().any(|(kid, _, _)| kid == &pk_row.dsa_kid_hex)
            && let Ok(vk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
                &pk_row.ml_dsa_87_pk_b64,
                "prior_ml_dsa_87_pk",
            )
            && pqc_auth::volume_key_id_hex(&vk) == pk_row.dsa_kid_hex
        {
            allowed_vks.push((
                pk_row.dsa_kid_hex.clone(),
                vk,
                pk_row.ml_dsa_87_pk_b64.clone(),
            ));
        }
    }
    let mut inferred_mode: Option<crate::storage_do::RotationHandoffsMode> = None;
    let mut signed_by_current = false;
    let mut signed_by_prior_dsa_kids = std::collections::BTreeSet::new();
    let mut seen_vols = std::collections::BTreeSet::new();
    let mut by_tenant: std::collections::BTreeMap<String, Vec<crate::storage_do::VolumeHandoffCmd>> =
        std::collections::BTreeMap::new();
    for h in &req.handoffs {
        let Some(resolved_tenant) = resolve_handoff_tenant(h.tenant.as_deref(), &personal_tenant)
        else {
            return Err(Reply::error("Invalid or duplicate rotation handoff target", 400));
        };
        if !abi::auth_v2::valid_id(&h.volume_id)
            || !seen_vols.insert((resolved_tenant.clone(), h.volume_id.clone()))
        {
            return Err(Reply::error("Invalid or duplicate rotation handoff target", 400));
        }
        if !crate::tenancy::user_can_write_tenant_volume(db, who.id, &resolved_tenant, &h.volume_id)
        {
            return Err(Reply::error(
                "Not permitted to rotate keys for handoff target",
                403,
            ));
        }
        if h.update.validate().is_err()
            || crate::storage_do::validate_sealed_keyring_bytes(&h.update.sealed_keyring).is_err()
        {
            return Err(Reply::error("Invalid rotation handoff KeyEpochUpdate", 400));
        }
        let expected_lineage_hex = cowtree::lineage_id_to_hex(&h.update.origin_lineage_id);
        let mut expected_commit: Option<String> = None;
        let mut expected_granter: Option<String> = None;
        let mut targets_current_kem = false;
        for stored in &h.update.wraps {
            if prior_kem_kids.contains(&stored.recipient_kid_hex) {
                return Err(Reply::error(
                    "rotation handoffs must not wrap replacement epoch to rotated-out prior ML-KEM key",
                    400,
                ));
            }
            if stored.recipient_kid_hex == current_kem_kid {
                targets_current_kem = true;
            }
            let Ok(wrap) = serde_json::from_str::<pqc_auth::DekWrapV2>(&stored.wrap_json) else {
                return Err(Reply::error("Invalid DekWrapV2 JSON in rotation handoff", 400));
            };
            if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
                || wrap.origin_lineage_id_hex != expected_lineage_hex
                || wrap.key_epoch != stored.key_epoch
                || wrap.recipient_kid_hex != stored.recipient_kid_hex
                || wrap.granter_kid_hex != stored.granter_kid_hex
            {
                return Err(Reply::error(
                    "Mismatched DekWrapV2 metadata in rotation handoff",
                    400,
                ));
            }
            match &expected_granter {
                None => expected_granter = Some(wrap.granter_kid_hex.clone()),
                Some(g) if g != &wrap.granter_kid_hex => {
                    return Err(Reply::error("Mixed granter keys in rotation handoff", 400));
                }
                Some(_) => {}
            }
            let Some((_, vk, _)) = allowed_vks
                .iter()
                .find(|(kid, _, _)| kid == &wrap.granter_kid_hex)
            else {
                return Err(Reply::error(
                    "Unauthorized granter signature key in rotation handoff",
                    403,
                ));
            };
            if pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, vk).is_err() {
                return Err(Reply::error(
                    "Invalid DekWrapV2 signature in rotation handoff",
                    400,
                ));
            }
            match &expected_commit {
                None => expected_commit = Some(wrap.dek_commit_b64.clone()),
                Some(c) if c != &wrap.dek_commit_b64 => {
                    return Err(Reply::error(
                        "Inconsistent dek_commit_b64 in rotation handoff",
                        400,
                    ));
                }
                Some(_) => {}
            }
        }
        if let Some(gk) = expected_granter {
            if gk == current_dsa_kid {
                signed_by_current = true;
            } else {
                signed_by_prior_dsa_kids.insert(gk);
            }
        }
        let item_mode = if targets_current_kem {
            crate::storage_do::RotationHandoffsMode::Apply
        } else {
            crate::storage_do::RotationHandoffsMode::Stage
        };
        match inferred_mode {
            None => inferred_mode = Some(item_mode),
            Some(prev) if prev != item_mode => {
                return Err(Reply::error(
                    "Cannot mix pre-rotation staged handoffs and post-rotation apply handoffs in one batch",
                    400,
                ));
            }
            Some(_) => {}
        }
        by_tenant
            .entry(resolved_tenant)
            .or_default()
            .push(crate::storage_do::VolumeHandoffCmd {
                volume_id: cowtree::VolumeId(h.volume_id.clone()),
                update: h.update.clone(),
                raw_tenant: h.tenant.clone().filter(|t| !t.is_empty()),
            });
    }
    let mode = inferred_mode.unwrap_or(crate::storage_do::RotationHandoffsMode::Apply);
    if mode == crate::storage_do::RotationHandoffsMode::Stage && !prepared_pub_rewraps.is_empty() {
        return Err(Reply::error(
            "Cannot combine pre-rotation staged volume handoffs with post-rotation publisher_key_rewraps; submit publisher_key_rewraps inline with POST /api/cloud-auth/rotate-identity",
            400,
        ));
    }
    let (old_recipient_kids, replacement_recipient_kid, prior_keys_to_check) = match mode {
        crate::storage_do::RotationHandoffsMode::Stage => {
            if req.prior_key_version.is_some() {
                return Err(Reply::error(
                    "prior_key_version is only valid when completing post-rotation handoffs targeting current key",
                    400,
                ));
            }
            if !signed_by_prior_dsa_kids.is_empty() {
                return Err(Reply::error(
                    "Pre-rotation staged handoffs must be signed by the active ML-DSA-87 key",
                    403,
                ));
            }
            (vec![current_kem_kid], None, Vec::new())
        }
        crate::storage_do::RotationHandoffsMode::Apply => {
            // B2: Require an archived `user_pqc_prior_keys` row for recovery `Apply` so a writer
            // with no archived prior key cannot submit lease-free epoch updates.
            if prior_keys.is_empty() {
                return Err(Reply::error(
                    "No archived prior PQC key available for rotation recovery",
                    409,
                ));
            }
            let mut to_check = Vec::new();
            let mut old_kids = std::collections::BTreeSet::new();
            if let Some(want_ver) = req.prior_key_version {
                let Some(row) = prior_keys.iter().find(|r| r.key_version == want_ver) else {
                    return Err(Reply::error("Prior key version not found", 404));
                };
                if signed_by_prior_dsa_kids
                    .iter()
                    .any(|gk| gk != &row.dsa_kid_hex)
                {
                    return Err(Reply::error(
                        "Rotation recovery handoff signature does not match requested prior_key_version",
                        403,
                    ));
                }
                if row.kem_kid_hex != current_kem_kid {
                    old_kids.insert(row.kem_kid_hex.clone());
                    to_check.push((row.key_version, row.kem_kid_hex.clone()));
                }
            } else {
                for row in &prior_keys {
                    if row.kem_kid_hex == current_kem_kid {
                        continue;
                    }
                    if signed_by_current || signed_by_prior_dsa_kids.contains(&row.dsa_kid_hex) {
                        old_kids.insert(row.kem_kid_hex.clone());
                        to_check.push((row.key_version, row.kem_kid_hex.clone()));
                    }
                }
            }
            if old_kids.is_empty() {
                return Err(Reply::error(
                    "No archived prior PQC key available for rotation recovery",
                    409,
                ));
            }
            (
                old_kids.into_iter().collect(),
                Some(current_kem_kid),
                to_check,
            )
        }
    };
    let granter_pks: Vec<String> = allowed_vks.into_iter().map(|(_, _, b64)| b64).collect();
    let mut all_tenants_set = std::collections::BTreeSet::new();
    all_tenants_set.insert(personal_tenant);
    all_tenants_set.extend(crate::tenancy::user_org_tenants(db, who.id));
    all_tenants_set.extend(by_tenant.keys().cloned());
    let commands = by_tenant
        .into_iter()
        .map(|(tenant, handoffs)| crate::storage_do::RotationHandoffsCmd {
            tenant,
            mode,
            old_recipient_kids: old_recipient_kids.clone(),
            replacement_recipient_kid: replacement_recipient_kid.clone(),
            handoffs,
            handoff_granter_dsa_pks_b64: granter_pks.clone(),
        })
        .collect();
    Ok(PreparedRotationHandoffs {
        uid: who.id,
        caller_username,
        mode,
        commands,
        publisher_key_rewraps: prepared_pub_rewraps,
        all_user_tenants: all_tenants_set.into_iter().collect(),
        prior_keys_to_check,
        had_prior_keys: !prior_keys.is_empty(),
    })
}

fn cloud_auth_rotate_identity_db_with_outbox(
    db: &mut Db,
    key: Option<&str>,
    origin: &str,
    session_secret: &str,
    https: bool,
    body: Value,
) -> (Reply, Option<RotateIdentityOutboxPlan>) {
    let uid_opt = key
        .filter(|k| auth::signed_in(db, Some(k)))
        .map(|k| auth::identity(db, Some(k)).id)
        .filter(|uid| !is_guest_id(*uid));
    let prev_key_ver = uid_opt
        .and_then(|uid| db.user_pqc_keys(uid))
        .filter(|p| !p.keyless)
        .map(|p| p.key_version);
    let mut extra_tenants: Vec<String> = Vec::new();
    for field in ["volume_handoffs", "staged_handoff_digests"] {
        if let Some(arr) = body.get(field).and_then(Value::as_array) {
            extra_tenants.extend(arr.iter().filter_map(|v| {
                v.get("tenant")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty() && abi::cluster_state::valid_tenant_name(t))
                    .map(str::to_owned)
            }));
        }
    }
    let reply = cloud_auth_rotate_identity_db(db, key, origin, session_secret, https, body);
    let plan = if reply.status == 200
        && let Some(uid) = uid_opt
    {
        let archived_prior = prev_key_ver
            .and_then(|kv| crate::store::get_user_pqc_prior_key(db, uid, kv))
            .map(|row| (row.key_version, row.kem_kid_hex));
        let mut set = std::collections::BTreeSet::new();
        set.insert(format!("u{uid}"));
        set.extend(crate::tenancy::user_org_tenants(db, uid));
        set.extend(extra_tenants);
        let tenants: Vec<String> = if archived_prior.is_some() {
            set.into_iter().collect()
        } else {
            set.into_iter()
                .filter(|t| !crate::tenancy::list_pending_volume_revocations(db, t, None).is_empty())
                .collect()
        };
        Some(RotateIdentityOutboxPlan {
            uid,
            archived_prior,
            tenants,
        })
    } else {
        None
    };
    (reply, plan)
}

pub(crate) fn cloud_auth_sudo_db(
    db: &mut Db,
    key: Option<&str>,
    origin: &str,
    body: Value,
) -> Reply {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    if let Err(r) = reject_raw_password_field(&body) {
        return consume_challenge_on_error(db, &body, r);
    }
    // Phase 2 (#133): `pqcSudo` is self step-up reauthentication for ANY authenticated,
    // unlocked, non-guest PQC cloud user (sets own `sessions.sudo_until`; no wheel/root elevation).
    if db.user_by_id(who.id).is_none_or(|(_, u)| u.locked) {
        return consume_challenge_on_error(
            db,
            &body,
            Reply::error("Account is locked or unavailable", 403),
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SudoReq {
        challenge_id: String,
        signature_b64: String,
    }
    let Ok(req) = serde_json::from_value::<SudoReq>(body.clone()) else {
        return consume_challenge_on_error(
            db,
            &body,
            Reply::error("Invalid sudo reauthentication request", 400),
        );
    };
    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error("Invalid or expired sudo challenge", 401).keep();
    };
    let caller_name = db.username(who.id);
    if ch.expires_at <= now
        || ch.username != caller_name
        || ch.purpose != "reauth"
        || ch.action != "sudo"
        || ch.origin != origin
    {
        return Reply::error("Invalid or expired sudo challenge", 401).keep();
    }
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error("Invalid sudo signature", 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error("Invalid sudo nonce", 401).keep();
    };
    let Some(pqc) = db.user_pqc_keys(who.id) else {
        return Reply::error("Account has no enrolled PQC vault keys", 409).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error("Account has no enrolled PQC vault keys", 409).keep();
    }
    let Some(auth_pk_b64) = pqc.auth_pk_b64.as_deref() else {
        return Reply::error("Account has no enrolled auth key", 409).keep();
    };
    let Ok(auth_pk) =
        auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(auth_pk_b64, "auth_pk")
    else {
        return Reply::error("Stored auth public key is corrupt", 500).keep();
    };
    let empty_hash = pqc_auth::sha384(b"");
    if !pqc_auth::verify_reauth_challenge(
        &auth_pk,
        origin,
        &pqc.user_id,
        "sudo",
        &ch.challenge_id,
        &nonce_bytes,
        &empty_hash,
        &sig_bytes,
    ) {
        return Reply::error("Invalid sudo signature", 401).keep();
    }
    let Some(mut sess) = db.session(sess_key) else {
        return Reply::error("Session expired", 401).keep();
    };
    sess.sudo_until = now.saturating_add(auth::SUDO_TTL_SECS);
    db.set_session(sess_key, &sess);
    Reply::ok(json!({
        "ok": true,
        "sudo_active": true,
        "sudo_until": sess.sudo_until,
    }))
}

/// PAT management (`create`, `list`, `revoke`) MUST require an interactive user session cookie
/// and strictly reject scoped process credentials (`X-Process-Token`) or bearer tokens (`Authorization`)
/// with HTTP `403` on both `/api/cloud/pats` and `/api/cloud-auth/pats` (B1).
pub(crate) fn interactive_pat_uid(
    db: &Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
) -> std::result::Result<u32, Reply> {
    if proc_token.is_some() || auth_header.is_some() {
        return Err(Reply::error(
            "PAT management requires an interactive browser session (process credentials and bearer tokens are forbidden)",
            403,
        ));
    }
    let who = auth::identity(db, session_key);
    if is_guest_id(who.id) {
        return Err(Reply::error("Sign in to Cloud first", 401));
    }
    Ok(who.id)
}

#[cfg(test)]
pub(crate) fn pat_list_reply(
    db: &Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
) -> Reply {
    pat_list_reply_checked(db, proc_token, auth_header, session_key, None)
}

pub(crate) fn pat_list_reply_checked(
    db: &Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    expected_uid: Option<u32>,
) -> Reply {
    match interactive_pat_uid(db, proc_token, auth_header, session_key)
        .and_then(|uid| auth::check_expected_uid_value(expected_uid, uid).map(|()| uid))
    {
        Ok(uid) => list_pats_db(db, uid),
        Err(r) => r,
    }
}

#[cfg(test)]
pub(crate) fn pat_create_reply(
    db: &mut Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    req: os_cloud_iam::identity::CreatePatReq,
) -> Reply {
    pat_create_reply_checked(db, proc_token, auth_header, session_key, None, req)
}

pub(crate) fn pat_create_reply_checked(
    db: &mut Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    expected_uid: Option<u32>,
    req: os_cloud_iam::identity::CreatePatReq,
) -> Reply {
    match interactive_pat_uid(db, proc_token, auth_header, session_key)
        .and_then(|uid| auth::check_expected_uid_value(expected_uid, uid).map(|()| uid))
    {
        Ok(uid) => create_pat_db(db, uid, req),
        Err(r) => r,
    }
}

#[cfg(test)]
pub(crate) fn pat_revoke_reply(
    db: &mut Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    pat_id: &str,
) -> Reply {
    pat_revoke_reply_checked(db, proc_token, auth_header, session_key, None, pat_id)
}

pub(crate) fn pat_revoke_reply_checked(
    db: &mut Db,
    proc_token: Option<&str>,
    auth_header: Option<&str>,
    session_key: Option<&str>,
    expected_uid: Option<u32>,
    pat_id: &str,
) -> Reply {
    match interactive_pat_uid(db, proc_token, auth_header, session_key)
        .and_then(|uid| auth::check_expected_uid_value(expected_uid, uid).map(|()| uid))
    {
        Ok(uid) => revoke_pat_db(db, uid, pat_id),
        Err(r) => r,
    }
}

pub(crate) fn parse_create_pat_body_result<E>(
    raw: std::result::Result<String, E>,
) -> std::result::Result<os_cloud_iam::identity::CreatePatReq, Reply> {
    let Ok(body) = raw else {
        return Err(Reply::error(
            "Failed to read personal access token request body",
            400,
        ));
    };
    parse_create_pat_req(body.as_bytes())
}

pub(crate) fn parse_create_pat_req(
    bytes: &[u8],
) -> std::result::Result<os_cloud_iam::identity::CreatePatReq, Reply> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(Reply::error(
            "Invalid personal access token request (JSON body required)",
            400,
        ));
    }
    serde_json::from_slice::<os_cloud_iam::identity::CreatePatReq>(bytes)
        .map_err(|_| Reply::error("Invalid personal access token request", 400))
}

pub(crate) fn list_pats_db(db: &Db, uid: u32) -> Reply {
    let pats: Vec<os_cloud_iam::identity::PersonalAccessTokenRecord> = db
        .list_pats(uid)
        .into_iter()
        .map(|row| os_cloud_iam::identity::PersonalAccessTokenRecord {
            id: row.id,
            label: row.label,
            scope: serde_json::from_str(&row.scope_json).unwrap_or_default(),
            created_at: row.created_at,
            expires_at: row.expires_at,
            revoked: row.revoked,
        })
        .collect();
    Reply::ok(json!({ "pats": pats }))
}

pub(crate) fn create_pat_db(
    db: &mut Db,
    uid: u32,
    req: os_cloud_iam::identity::CreatePatReq,
) -> Reply {
    if is_guest_id(uid) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    let label = req.label.trim().to_owned();
    if label.len() > os_cloud_iam::identity::MAX_SA_KEY_LABEL_LEN
        || label.chars().any(|c| c.is_control())
    {
        return Reply::error("Invalid PAT label", 400);
    }
    let scope = req.scope.unwrap_or_else(|| abi::auth_v2::RemoteScope {
        registry_pull: true,
        registry_push: true,
        ..Default::default()
    });
    let Ok(scope_json) = serde_json::to_string(&scope) else {
        return Reply::error("Invalid PAT scope", 400);
    };
    let now = auth::now();
    let expires_at = req
        .ttl_secs
        .map(|t| now.saturating_add(t.clamp(60, 365 * 86_400)));
    let id = format!("pat-{}", &auth::random_token()[..16]);
    let raw_token = format!("os_pat_{}", auth::random_token());
    let hash = auth::token_hash(&raw_token);
    db.create_pat(&id, &hash, uid, &label, &scope_json, now, expires_at);
    let rec = os_cloud_iam::identity::PersonalAccessTokenRecord {
        id,
        label,
        scope,
        created_at: now,
        expires_at,
        revoked: false,
    };
    Reply::ok(json!({
        "pat": rec,
        "token": raw_token,
    }))
    .status(201)
}

pub(crate) fn revoke_pat_db(db: &mut Db, uid: u32, pat_id: &str) -> Reply {
    if pat_id.is_empty() || pat_id.len() > 64 {
        return Reply::error("Invalid PAT id", 400);
    }
    if !db.revoke_pat(pat_id, uid) {
        return Reply::error("Personal access token not found", 404);
    }
    Reply::ok(json!({ "revoked": pat_id }))
}

#[cfg(all(test, unix))]
mod path_read_tests {
    use super::*;
    use crate::{db::text, test_sql};
    use abi::sysroot::{DEFAULT_ORG_ID, DEFAULT_SYSROOT_ID};

    #[test]
    fn private_download_applies_explicit_mount_iam_sso_pins_and_posix_access() {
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
            vec![
                text(sr_id),
                text(org_id),
                text(ns_id),
                text(&os_cloud_iam::tenancy::cloudfs_do_name(sr_id)),
            ],
        );
        let mut scope = abi::auth_v2::RemoteScope::full();
        test_sql::browser(&mut db, 0, &scope);
        db.set_node("/", &Node::directory(0, 0, 0o755));
        let file = db.create_file(1, 1, None, 0, "/private", None, auth::now());
        db.set_node("/private", &Node::file(0, 0, 0o600, file.clone(), 1));
        // Missing sysroot header and retired DEFAULT_SYSROOT_ID must both fail closed (403).
        assert_eq!(
            read_path(
                &mut db,
                "/private",
                None,
                Some("secret"),
                Some("inst"),
                Some("sid"),
                None,
                None,
            )
            .status,
            403
        );
        assert_eq!(
            read_path(
                &mut db,
                "/private",
                Some(DEFAULT_SYSROOT_ID),
                Some("secret"),
                Some("inst"),
                Some("sid"),
                None,
                None,
            )
            .status,
            403
        );
        let read = |db: &mut Db| {
            read_path(
                db,
                "/private",
                Some(sr_id),
                Some("secret"),
                Some("inst"),
                Some("sid"),
                None,
                None,
            )
            .status
        };
        assert_eq!(read(&mut db), 200);
        crate::tenancy::set_break_glass_disabled(&mut db, true);
        assert_eq!(read(&mut db), 403);
        crate::tenancy::set_break_glass_disabled(&mut db, false);
        scope.org_id = Some(org_id.into());
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        test_sql::browser(&mut db, 0, &scope);
        crate::iam::bump_policy_epoch(&mut db, org_id);
        assert_eq!(read(&mut db), 403);
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        test_sql::browser(&mut db, 0, &scope);
        let deny = |db: &mut Db, permissions: &[&str]| {
            let rules =
                json!([{"denied_principals":["allUsers"],"denied_permissions":permissions}]);
            db.run(
                "INSERT OR REPLACE INTO iam_deny_policies VALUES('deny',?,?,'deny',?,0,0)",
                vec![text(org_id), text(sr_id), text(&rules.to_string())],
            );
        };
        deny(
            &mut db,
            &["sysroot.roots.mount_ro", "sysroot.roots.mount_rw"],
        );
        assert_eq!(read(&mut db), 403);
        deny(&mut db, &["sysroot.roots.posix_root"]);
        assert_eq!(read(&mut db), 403);
        db.run("DELETE FROM iam_deny_policies", vec![]);
        scope.sysroot_id = Some("sr:acme:default:elsewhere".into());
        test_sql::browser(&mut db, 0, &scope);
        assert_eq!(read(&mut db), 403);
        scope.sysroot_id = None;
        test_sql::browser(&mut db, 0, &scope);
        db.run("UPDATE credentials SET cloud_access=0", vec![]);
        assert_eq!(read(&mut db), 403);
        test_sql::user(&mut db, 7, "reader");
        db.run(
            "INSERT INTO org_members(org_id,uid,role,joined_at) VALUES(?,7,'member',0)",
            vec![text(org_id)],
        );
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        test_sql::browser(&mut db, 7, &scope);
        db.set_node("/private", &Node::file(100007, 100007, 0o600, file, 1));
        assert_eq!(read(&mut db), 200);
        db.run(
            "INSERT INTO org_security_policies(org_id,sso_only,updated_at) VALUES(?,1,0)",
            vec![text(org_id)],
        );
        assert_eq!(read(&mut db), 403);
    }

    #[test]
    fn delegated_device_reads_use_the_driver_scope() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 7, "reader");
        db.set_node("/", &Node::directory(0, 0, 0o755));
        crate::dev::ensure(&mut db);
        let mut scope = abi::auth_v2::RemoteScope::full();
        scope.cloud_fs = false;
        scope.devices = vec!["archive".into()];
        test_sql::browser(&mut db, 7, &scope);
        for cookie in [None, Some("sid")] {
            let read = |db: &mut Db, path| {
                read_path(db, path, None, Some("secret"), Some("inst"), cookie, None, None).status
            };
            assert_eq!(read(&mut db, abi::accelerator::ARCHIVE), 200);
            assert_eq!(read(&mut db, abi::accelerator::MEDIA), 403);
            assert_eq!(read(&mut db, "/private"), 403);
        }
    }

    #[test]
    fn public_staging_serves_guests_and_signed_in_users_and_confines_links_and_devices() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 7, "reader");
        test_sql::browser(&mut db, 7, &abi::auth_v2::RemoteScope::full());
        for path in ["/", "/srv"] {
            db.set_node(path, &Node::directory(0, 0, 0o755));
        }
        let file = db.create_file(1, 1, None, 0, "/srv/slides", None, auth::now());
        for path in ["/srv/slides", "/private"] {
            db.set_node(path, &Node::file(0, 0, 0o644, file.clone(), 1));
        }
        db.set_node("/srv/out", &Node::symlink(0, 0, "/private"));
        db.set_node("/srv/device", &Node::device(0, 0, 0o644, "archive"));
        db.run(
            "INSERT INTO org_security_policies(org_id,sso_only,updated_at) VALUES(?,1,0)",
            vec![text(DEFAULT_ORG_ID)],
        );
        for cookie in [None, Some("sid")] {
            assert_eq!(
                read_path(&mut db, "/srv/slides", None, None, None, cookie, None, None).status,
                200
            );
            for denied in ["/srv/out", "/srv/device", "/private"] {
                assert_eq!(
                    read_path(&mut db, denied, None, None, None, cookie, None, None).status,
                    403
                );
            }
        }
    }
}

#[cfg(all(test, unix))]
mod cloud_auth_pqc_tests {
    use super::*;
    use crate::test_sql;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    const ORIGIN: &str = "https://os.example.test";
    const SESSION_SECRET: &str = "test-session-secret-wave-c1-0123456789abcdef";
    const ADMIN_PASSWORD: &str = "bootstrap-admin-secret-0123456789";

    fn test_kdf(salt: [u8; pqc_auth::KDF_SALT_LEN]) -> pqc_auth::KdfParams {
        pqc_auth::default_kdf_params(salt)
    }

    fn cookie_key_from_reply(reply: &Reply) -> String {
        let cookie = reply.cookie.as_deref().expect("Set-Cookie header");
        let after = cookie
            .strip_prefix(&format!("{}=", auth::COOKIE))
            .expect("os_session cookie prefix");
        let raw_token = after.split(';').next().expect("cookie value");
        auth::token_hash(raw_token)
    }

    fn setup_db() -> Db {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        db.set_node("/", &Node::directory(0, 0, 0o755));
        db.set_node(GUEST_HOME, &Node::directory(0, 0, 0o755));
        db.init_keyless_pqc_user(0, auth::ROOT_USER_ID, auth::now());
        db
    }

    #[test]
    fn bootstrap_root_one_time_lock_and_status() {
        let mut db = setup_db();
        let st0 = cloud_auth_status_db(&mut db, None, SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st0.status, 200);
        assert_eq!(st0.body["root_bootstrapped"], json!(false));

        let enroll = pqc_auth::generate_enrollment_with_params(
            auth::ROOT_USER_ID,
            "root-passphrase-1",
            test_kdf([0x11; 32]),
        )
        .unwrap();

        let body = json!({
            "bootstrap_secret": "wrong-secret",
            "user_id": auth::ROOT_USER_ID,
            "kdf": enroll.kdf_params,
            "auth_pk_b64": enroll.auth_pk_b64,
            "recovery_pk_b64": enroll.recovery_pk_b64,
            "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
            "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
            "pw_wrapped_keys": enroll.pw_wrapped_keys,
            "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
        });
        assert_eq!(
            cloud_auth_bootstrap_root_db(&mut db, None, ADMIN_PASSWORD, SESSION_SECRET, true, body)
                .status,
            401
        );

        let good_body = json!({
            "bootstrap_secret": ADMIN_PASSWORD,
            "user_id": auth::ROOT_USER_ID,
            "kdf": enroll.kdf_params,
            "recovery_salt_b64": enroll.recovery_salt_b64,
            "auth_pk_b64": enroll.auth_pk_b64,
            "recovery_pk_b64": enroll.recovery_pk_b64,
            "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
            "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
            "pw_wrapped_keys": enroll.pw_wrapped_keys,
            "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
        });
        assert_ne!(
            enroll.recovery_salt_b64, enroll.kdf_params.salt_b64,
            "M8: fresh enrollment must draw a distinct recovery_salt_b64"
        );
        let ok = cloud_auth_bootstrap_root_db(
            &mut db,
            None,
            ADMIN_PASSWORD,
            SESSION_SECRET,
            true,
            good_body.clone(),
        );
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body["root_bootstrapped"], json!(true));
        assert_eq!(ok.body["user_id"], json!(auth::ROOT_USER_ID));
        assert_eq!(ok.body["key_version"], json!(1u32));
        assert_eq!(ok.body["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));
        assert_eq!(ok.body["ml_kem_1024_pk_b64"], json!(enroll.ml_kem_1024_pk_b64));
        assert_eq!(ok.body["ml_dsa_87_pk_b64"], json!(enroll.ml_dsa_87_pk_b64));
        assert_eq!(ok.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));

        // Second attempt must fail with 409 Conflict (one-time lock).
        let second = cloud_auth_bootstrap_root_db(
            &mut db,
            None,
            ADMIN_PASSWORD,
            SESSION_SECRET,
            true,
            good_body,
        );
        assert_eq!(second.status, 409);

        // Status returns root_bootstrapped=true, recovery_salt_b64, and unsealed pw_wrapped_keys for signed-in root.
        let sess_key = cookie_key_from_reply(&ok);
        // H6: bootstrap MUST NOT pre-mint a server unlock_share!
        assert!(db.session_unlock_share(&sess_key, auth::now()).is_none());
        let st1 = cloud_auth_status_db(&mut db, Some(&sess_key), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st1.status, 200);
        assert_eq!(st1.body["root_bootstrapped"], json!(true));
        assert_eq!(st1.body["signed_in"], json!(true));
        assert_eq!(st1.body["keyless"], json!(false));
        assert_eq!(st1.body["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));
        assert_eq!(st1.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));

        // Verify at-rest AEAD envelope in SQLite does NOT store raw wrapped slot JSON in plaintext.
        let stored = db.user_pqc_keys(0).unwrap();
        let at_rest = stored.pw_wrapped_at_rest.as_deref().unwrap();
        assert!(!at_rest.contains(&enroll.pw_wrapped_keys.ct_b64));
    }

    #[test]
    fn register_login_anti_enumeration_replay_origin_and_unlock_share() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);

        // Anti-enumeration: unknown user gets deterministic synthetic user_id and salt_b64.
        let syn1 = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "ghost-user" }),
        );
        let syn2 = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "ghost-user" }),
        );
        assert_eq!(syn1.status, 200);
        assert_eq!(syn1.body["user_id"], syn2.body["user_id"]);
        assert_eq!(syn1.body["kdf"]["salt_b64"], syn2.body["kdf"]["salt_b64"]);
        assert_eq!(syn1.body["kdf"]["m_kib"], json!(pqc_auth::DEFAULT_M_KIB));
        assert!(syn1.body.get("key_version").is_none());
        assert_ne!(syn1.body["challenge_id"], syn2.body["challenge_id"]);

        // Raw password field is strictly rejected with 400.
        let raw_pw = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "alice", "password": "secret" }),
        );
        assert_eq!(raw_pw.status, 400);

        let user_id = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &user_id,
            "alice-pw-1",
            test_kdf([0x22; 32]),
        )
        .unwrap();

        // KDF downgrade below 48 MiB floor must be rejected with 400.
        let mut weak_kdf = enroll.kdf_params.clone();
        weak_kdf.m_kib = 16 * 1024;
        let weak_reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "alice",
                "user_id": user_id,
                "kdf": weak_kdf,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(weak_reg.status, 400);

        // Malformed recovery_salt_b64 must be rejected with 400 (M8).
        for bad_rec_salt in ["", "not-32-bytes", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="] {
            let bad_reg = cloud_auth_register_db(
                &mut db,
                None,
                SESSION_SECRET,
                true,
                json!({
                    "username": "alice",
                    "user_id": user_id,
                    "kdf": enroll.kdf_params,
                    "recovery_salt_b64": bad_rec_salt,
                    "auth_pk_b64": enroll.auth_pk_b64,
                    "recovery_pk_b64": enroll.recovery_pk_b64,
                    "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                    "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                    "pw_wrapped_keys": enroll.pw_wrapped_keys,
                    "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
                }),
            );
            assert_eq!(bad_reg.status, 400, "bad recovery_salt_b64 {bad_rec_salt:?} must fail 400");
        }

        // Register valid account with distinct recovery_salt_b64.
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "alice",
                "user_id": user_id,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        assert_eq!(reg.body["user_id"], json!(user_id));
        assert_eq!(reg.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
        assert_ne!(reg.body["recovery_salt_b64"], json!(enroll.kdf_params.salt_b64));
        // H6: registration MUST NOT pre-mint a server unlock_share.
        assert!(db.session_unlock_share(&cookie_key_from_reply(&reg), auth::now()).is_none());

        // Login challenge -> sign -> login. Unauthenticated challenge omits key_version (M8).
        let ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "alice" }),
        );
        assert_eq!(ch.status, 200);
        assert_eq!(ch.body["user_id"], json!(user_id));
        assert!(ch.body.get("key_version").is_none());
        let ch_id = ch.body["challenge_id"].as_str().unwrap().to_owned();
        let nonce_b64 = ch.body["nonce_b64"].as_str().unwrap();
        let nonce = URL_SAFE_NO_PAD.decode(nonce_b64).unwrap();
        let kdf: pqc_auth::KdfParams = serde_json::from_value(ch.body["kdf"].clone()).unwrap();
        let pw_keys = pqc_auth::derive_password_keys("alice-pw-1", &user_id, &kdf).unwrap();
        let sig = pqc_auth::sign_login_challenge(
            &pw_keys.auth_sign_seed,
            ORIGIN,
            &user_id,
            &ch_id,
            &nonce,
        )
        .unwrap();
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);

        // Origin mismatch must fail AND burn the single-use challenge (commit=true).
        let bad_origin = cloud_auth_login_db(
            &mut db,
            None,
            None,
            "https://evil.example",
            SESSION_SECRET,
            true,
            json!({ "username": "alice", "challenge_id": ch_id, "signature_b64": sig_b64 }),
        );
        assert_eq!(bad_origin.status, 401);
        assert!(bad_origin.commit);

        // Replaying the burned challenge on the right origin must also fail.
        let replay_burned = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "alice", "challenge_id": ch_id, "signature_b64": sig_b64 }),
        );
        assert_eq!(replay_burned.status, 401);

        // Fresh challenge succeeds and returns unsealed pw_wrapped_keys.
        let ch2 = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "alice" }),
        );
        let ch2_id = ch2.body["challenge_id"].as_str().unwrap().to_owned();
        let nonce2 = URL_SAFE_NO_PAD
            .decode(ch2.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let sig2 = pqc_auth::sign_login_challenge(
            &pw_keys.auth_sign_seed,
            ORIGIN,
            &user_id,
            &ch2_id,
            &nonce2,
        )
        .unwrap();
        let sig2_b64 = URL_SAFE_NO_PAD.encode(&sig2);
        let login = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "alice", "challenge_id": ch2_id, "signature_b64": sig2_b64 }),
        );
        assert_eq!(login.status, 200);
        assert_eq!(login.body["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));
        assert_eq!(login.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));

        // Replaying a successful challenge must fail.
        let replay = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "alice", "challenge_id": ch2_id, "signature_b64": sig2_b64 }),
        );
        assert_eq!(replay.status, 401);

        // H6 Unlock share: NOT pre-minted on login; GET is strictly read-only (404 when absent);
        // POST explicitly mints; GET then reads same share; DELETE clears -> GET returns 404 again.
        let sess_key = cookie_key_from_reply(&login);
        let us_before = cloud_auth_unlock_share_get_db(&mut db, Some(&sess_key), SESSION_SECRET);
        assert_eq!(us_before.status, 404);
        assert!(db.session_unlock_share(&sess_key, auth::now()).is_none());

        assert!(matches!(parse_unlock_share_post_req(b""), Err(r) if r.status == 400));
        assert!(matches!(parse_unlock_share_post_req(b"{}"), Err(r) if r.status == 400));
        assert!(matches!(parse_unlock_share_post_req(br#"{"create":false}"#), Err(r) if r.status == 400));
        assert_eq!(
            parse_unlock_share_post_req(br#"{"create":true}"#).ok(),
            Some(UnlockSharePostOpts {
                create: true,
                clear_strict_volatile: false,
                expected_strict_ver: None,
            })
        );
        assert!(matches!(
            parse_unlock_share_post_req(br#"{"create":true,"clear_strict_volatile":true}"#),
            Err(r) if r.status == 400
        ));
        assert_eq!(
            parse_unlock_share_post_req(
                br#"{"create":true,"clear_strict_volatile":true,"expected_strict_ver":1}"#
            )
            .ok(),
            Some(UnlockSharePostOpts {
                create: true,
                clear_strict_volatile: true,
                expected_strict_ver: Some(1),
            })
        );
        assert!(matches!(parse_unlock_share_post_req(br#"{"bogus":1}"#), Err(r) if r.status == 400));
        assert!(matches!(
            parse_unlock_share_body_result::<&str>(Err("stream read error")),
            Err(r) if r.status == 400
        ));
        assert!(matches!(
            parse_create_pat_body_result::<&str>(Err("stream read error")),
            Err(r) if r.status == 400
        ));
        assert!(matches!(
            parse_create_pat_body_result::<&str>(Ok(String::new())),
            Err(r) if r.status == 400
        ));
        assert!(parse_create_pat_body_result::<&str>(Ok(r#"{"label":"ci"}"#.into())).is_ok());

        let us1 = cloud_auth_unlock_share_post_db(&mut db, Some(&sess_key), SESSION_SECRET, true);
        assert_eq!(us1.status, 200);
        let share1 = us1.body["unlock_share_b64"].as_str().unwrap().to_owned();
        assert!(!share1.is_empty());
        assert_eq!(us1.body["session_id"], json!(sess_key));
        assert_eq!(us1.body["user_id"], json!(user_id));
        assert_eq!(us1.body["key_version"], json!(1u32));
        assert_eq!(us1.body["ml_kem_1024_pk_b64"], json!(enroll.ml_kem_1024_pk_b64));
        assert_eq!(us1.body["ml_dsa_87_pk_b64"], json!(enroll.ml_dsa_87_pk_b64));

        // Read-only GET returns the exact same minted share.
        let us_get = cloud_auth_unlock_share_get_db(&mut db, Some(&sess_key), SESSION_SECRET);
        assert_eq!(us_get.status, 200);
        assert_eq!(us_get.body["unlock_share_b64"], json!(share1));

        let del = cloud_auth_unlock_share_delete_db(&mut db, Some(&sess_key));
        assert_eq!(del.status, 200);
        let us_cleared = cloud_auth_unlock_share_get_db(&mut db, Some(&sess_key), SESSION_SECRET);
        assert_eq!(us_cleared.status, 404);
        let us_recreated =
            cloud_auth_unlock_share_post_db(&mut db, Some(&sess_key), SESSION_SECRET, true);
        assert_eq!(us_recreated.status, 200);
        assert_ne!(
            us_recreated.body["unlock_share_b64"].as_str().unwrap(),
            share1
        );
    }

    #[test]
    fn password_change_recovery_rotate_identity_sudo_enroll_vault_and_pats() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);

        // Keyless OIDC-like user -> enroll-vault -> 409 on second enroll.
        test_sql::user(&mut db, 10, "oidcuser");
        let oidc_uid_str = auth::new_user_id();
        db.init_keyless_pqc_user(10, &oidc_uid_str, auth::now());
        // Add user to wheel group to test sudo reauth too.
        db.set_group("wheel", 27);
        let mut u10 = db.user("oidcuser").unwrap();
        u10.groups.insert(27);
        db.set_user("oidcuser", &u10);
        let (_, raw_tok) = auth::issue(&mut db, None, 10);
        let sess_key = auth::token_hash(&raw_tok);

        let enroll = pqc_auth::generate_enrollment_with_params(
            &oidc_uid_str,
            "initial-pw",
            test_kdf([0x33; 32]),
        )
        .unwrap();
        let ev = cloud_auth_enroll_vault_db(
            &mut db,
            Some(&sess_key),
            SESSION_SECRET,
            json!({
                "user_id": oidc_uid_str,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(ev.status, 200);
        assert_eq!(ev.body["keyless"], json!(false));
        assert_eq!(ev.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
        assert_ne!(ev.body["recovery_salt_b64"], json!(enroll.kdf_params.salt_b64));
        // H6: enrollment MUST NOT pre-mint a server unlock_share.
        assert!(db.session_unlock_share(&sess_key, auth::now()).is_none());

        // Second enroll_vault fails with 409.
        let ev2 = cloud_auth_enroll_vault_db(
            &mut db,
            Some(&sess_key),
            SESSION_SECRET,
            json!({
                "user_id": oidc_uid_str,
                "kdf": enroll.kdf_params,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(ev2.status, 409);

        // Sudo via CTX_REAUTH ("sudo").
        let pw1 = pqc_auth::derive_password_keys("initial-pw", &oidc_uid_str, &enroll.kdf_params)
            .unwrap();
        let sudo_ch = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "sudo" }),
        );
        assert_eq!(sudo_ch.status, 200);
        let sudo_ch_id = sudo_ch.body["challenge_id"].as_str().unwrap();
        let sudo_nonce = URL_SAFE_NO_PAD
            .decode(sudo_ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let sudo_sig = pqc_auth::sign_reauth_challenge(
            &pw1.auth_sign_seed,
            ORIGIN,
            &oidc_uid_str,
            "sudo",
            sudo_ch_id,
            &sudo_nonce,
            &pqc_auth::sha384(b""),
        )
        .unwrap();
        let sudo_ok = cloud_auth_sudo_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            json!({ "challenge_id": sudo_ch_id, "signature_b64": URL_SAFE_NO_PAD.encode(&sudo_sig) }),
        );
        assert_eq!(sudo_ok.status, 200);
        assert_eq!(sudo_ok.body["sudo_active"], json!(true));

        // Password change via CTX_REAUTH ("change_password").
        let bundle = pqc_auth::unwrap_and_verify_user_bundle(
            &pw1.key_wrap_key,
            &oidc_uid_str,
            pqc_auth::SLOT_PASSWORD,
            1,
            &enroll.pw_wrapped_keys,
            &enroll.ml_kem_1024_pk_b64,
            &enroll.ml_dsa_87_pk_b64,
        )
        .unwrap();
        let pw_change_kdf = test_kdf([0x44; 32]);
        let rewrapped = pqc_auth::rewrap_bundle_for_new_password(
            &oidc_uid_str,
            1,
            &bundle,
            "second-pw",
            pw_change_kdf,
        )
        .unwrap();
        let new_auth_pk = URL_SAFE_NO_PAD.decode(&rewrapped.new_auth_pk_b64).unwrap();
        let payload_hash = auth::password_change_payload_sha384(
            &new_auth_pk,
            &rewrapped.new_kdf_params,
            &rewrapped.new_pw_wrapped_keys,
        )
        .unwrap();
        let cp_ch = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "change_password" }),
        );
        let cp_ch_id = cp_ch.body["challenge_id"].as_str().unwrap();
        let cp_nonce = URL_SAFE_NO_PAD
            .decode(cp_ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let cp_sig = pqc_auth::sign_reauth_challenge(
            &pw1.auth_sign_seed,
            ORIGIN,
            &oidc_uid_str,
            "change_password",
            cp_ch_id,
            &cp_nonce,
            &payload_hash,
        )
        .unwrap();
        let cp_ok = cloud_auth_password_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cp_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&cp_sig),
                "new_kdf": rewrapped.new_kdf_params,
                "new_auth_pk_b64": rewrapped.new_auth_pk_b64,
                "new_pw_wrapped_keys": rewrapped.new_pw_wrapped_keys,
            }),
        );
        assert_eq!(cp_ok.status, 200);
        assert_eq!(cp_ok.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
        assert_eq!(cp_ok.body["ml_kem_1024_pk_b64"], json!(enroll.ml_kem_1024_pk_b64));
        assert_eq!(cp_ok.body["ml_dsa_87_pk_b64"], json!(enroll.ml_dsa_87_pk_b64));
        // Old session revoked, new session issued, NO unlock_share pre-minted (H6).
        assert!(!auth::signed_in(&db, Some(&sess_key)));
        let sess_key2 = cookie_key_from_reply(&cp_ok);
        assert!(db.session_unlock_share(&sess_key2, auth::now()).is_none());

        // GET /status and reauth challenge both return persisted recovery_salt_b64 (NOT new password salt!) (H2).
        let st_after_pw = cloud_auth_status_db(&mut db, Some(&sess_key2), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st_after_pw.status, 200);
        assert_eq!(st_after_pw.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
        assert_ne!(st_after_pw.body["recovery_salt_b64"], json!(rewrapped.new_kdf_params.salt_b64));

        // Rotate identity (key_version 1 -> 2) with H2 recovery-key proof-of-possession.
        let pw2 = pqc_auth::derive_password_keys(
            "second-pw",
            &oidc_uid_str,
            &rewrapped.new_kdf_params,
        )
        .unwrap();
        let bundle2 = pqc_auth::UserSecretBundle::generate().unwrap();
        let new_kem_pk = bundle2.ml_kem_1024_public_key();
        let new_dsa_pk = bundle2.ml_dsa_87_public_key();
        let rot_pw_slot = pqc_auth::wrap_user_bundle(
            &pw2.key_wrap_key,
            &oidc_uid_str,
            pqc_auth::SLOT_PASSWORD,
            2,
            &bundle2,
        )
        .unwrap();
        let rec_key = pqc_auth::parse_recovery_key(&enroll.recovery_key_display).unwrap();
        let enroll_rec_salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&enroll.recovery_salt_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let (_, rot_rec_slot) = pqc_auth::rewrap_recovery_slot(
            &rec_key,
            &oidc_uid_str,
            &enroll_rec_salt,
            2,
            &bundle2,
        )
        .unwrap();
        let rot_base_hash = auth::rotate_identity_payload_sha384(
            2,
            &new_kem_pk,
            &new_dsa_pk,
            &rot_pw_slot,
            &rot_rec_slot,
        )
        .unwrap();
        // B2: invalid `volume_handoffs` (unauthorized tenant -> 403, missing new_kem_kid -> 400)
        // MUST fail closed BEFORE mutating `user_pqc_keys`!
        let old_pqc_before = crate::tenancy::user_pqc_key_any_lock(&db, 10).unwrap();
        let old_pqc_row_before = db.user_pqc_keys(10).unwrap();
        let new_kem_kid = pqc_auth::volume_key_id_hex(&new_kem_pk);
        let new_dsa_kid = pqc_auth::volume_key_id_hex(&new_dsa_pk);
        let handoff_lin = cowtree::generate_lineage_id().unwrap();
        let handoff_dek = cowtree::VolumeDek::generate().unwrap();
        let old_kem_pk_bytes = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &old_pqc_before.ml_kem_1024_pk_b64,
            "old_kem_pk",
        )
        .unwrap();
        let wrap_to_old = pqc_auth::wrap_volume_dek_v2(
            handoff_lin.as_bytes(),
            2,
            handoff_dek.as_bytes(),
            &old_kem_pk_bytes,
            &bundle2.ml_dsa_87_seed,
        )
        .unwrap();
        let bad_wrap_old = abi::remote_volume::StoredDekWrap {
            recipient_kid_hex: old_pqc_before.kem_kid_hex.clone(),
            granter_kid_hex: new_dsa_kid.clone(),
            origin_lineage_id: handoff_lin,
            key_epoch: 2,
            wrap_json: serde_json::to_string(&wrap_to_old).unwrap(),
        };
        let wrap_to_new = pqc_auth::wrap_volume_dek_v2(
            handoff_lin.as_bytes(),
            2,
            handoff_dek.as_bytes(),
            &new_kem_pk,
            &bundle2.ml_dsa_87_seed,
        )
        .unwrap();
        let good_wrap_new = abi::remote_volume::StoredDekWrap {
            recipient_kid_hex: new_kem_kid.clone(),
            granter_kid_hex: new_dsa_kid,
            origin_lineage_id: handoff_lin,
            key_epoch: 2,
            wrap_json: serde_json::to_string(&wrap_to_new).unwrap(),
        };
        let good_update = abi::remote_volume::KeyEpochUpdate {
            origin_lineage_id: handoff_lin,
            new_key_epoch: 2,
            wraps: vec![good_wrap_new.clone()],
            sealed_keyring: vec![],
        };
        let bad_update_old = abi::remote_volume::KeyEpochUpdate {
            origin_lineage_id: handoff_lin,
            new_key_epoch: 2,
            wraps: vec![bad_wrap_old.clone()],
            sealed_keyring: vec![],
        };
        let sign_rot = |db: &mut Db, items: &[auth::RotateHandoffDigestItem<'_>]| {
            let h_sha = auth::rotate_identity_handoffs_sha384(items).unwrap();
            let s_sha = auth::rotate_identity_staged_digests_sha384(&[]).unwrap();
            let bound = auth::bind_rotate_identity_payload_sha384(&rot_base_hash, &h_sha, &s_sha);
            let ch = cloud_auth_challenge_db(
                db,
                Some(&sess_key2),
                ORIGIN,
                &fake_secret,
                json!({ "purpose": "reauth", "action": "rotate_identity" }),
            );
            assert_eq!(ch.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
            let cid = ch.body["challenge_id"].as_str().unwrap().to_owned();
            let nonce = URL_SAFE_NO_PAD
                .decode(ch.body["nonce_b64"].as_str().unwrap())
                .unwrap();
            let sig = pqc_auth::sign_reauth_challenge(
                &pw2.auth_sign_seed,
                ORIGIN,
                &oidc_uid_str,
                "rotate_identity",
                &cid,
                &nonce,
                &bound,
            )
            .unwrap();
            let rsig = pqc_auth::sign_rotate_identity_recovery_proof(
                &enroll.recovery_key_display,
                &oidc_uid_str,
                &enroll.recovery_salt_b64,
                ORIGIN,
                &cid,
                &nonce,
                &bound,
            )
            .unwrap();
            (cid, URL_SAFE_NO_PAD.encode(&sig), URL_SAFE_NO_PAD.encode(&rsig))
        };
        // Reject cross-tenant handoff (403) without rotating keys.
        let (c_bad_t, s_bad_t, rs_bad_t) = sign_rot(
            &mut db,
            &[auth::RotateHandoffDigestItem {
                tenant: Some("u9999"),
                volume_id: "home",
                update: &good_update,
            }],
        );
        let bad_tenant_res = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key2),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": c_bad_t,
                "signature_b64": s_bad_t,
                "recovery_sig_b64": rs_bad_t,
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
                "volume_handoffs": [{
                    "tenant": "u9999",
                    "volume_id": "home",
                    "update": good_update,
                }]
            }),
        );
        assert_eq!(bad_tenant_res.status, 403);
        assert_eq!(db.user_pqc_keys(10).unwrap().key_version, 1);

        // Reject handoff wrapping to rotated-out old_kem_kid (400) without rotating keys.
        let (c_bad_w, s_bad_w, rs_bad_w) = sign_rot(
            &mut db,
            &[auth::RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &bad_update_old,
            }],
        );
        let bad_wrap_res = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key2),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": c_bad_w,
                "signature_b64": s_bad_w,
                "recovery_sig_b64": rs_bad_w,
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
                "volume_handoffs": [{
                    "tenant": "u10",
                    "volume_id": "home",
                    "update": bad_update_old,
                }]
            }),
        );
        assert_eq!(bad_wrap_res.status, 400);
        assert_eq!(db.user_pqc_keys(10).unwrap().key_version, 1);

        let (rot_ch_id, rot_sig_b64, rot_rec_sig_b64) = sign_rot(
            &mut db,
            &[auth::RotateHandoffDigestItem {
                tenant: Some("u10"),
                volume_id: "home",
                update: &good_update,
            }],
        );
        let rot_ok = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key2),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": rot_ch_id,
                "signature_b64": rot_sig_b64,
                "recovery_sig_b64": rot_rec_sig_b64,
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
                "volume_handoffs": [{
                    "tenant": "u10",
                    "volume_id": "home",
                    "update": good_update,
                }]
            }),
        );
        assert_eq!(rot_ok.status, 200);
        assert_eq!(rot_ok.body["key_version"], json!(2u32));
        assert_eq!(rot_ok.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
        assert_eq!(rot_ok.body["prior_key_retained"], json!(true));
        assert_eq!(rot_ok.body["skipped_handoffs"], json!([]));
        // Prior encrypted backup slot was archived atomically BEFORE overwriting user_pqc_keys.
        let archived_v1 = crate::store::get_user_pqc_prior_key(&db, 10, 1)
            .expect("v1 prior key must be archived in same transaction");
        assert_eq!(archived_v1.kem_kid_hex, old_pqc_before.kem_kid_hex);
        assert_eq!(archived_v1.pw_wrapped_at_rest, old_pqc_row_before.pw_wrapped_at_rest);
        assert_eq!(
            archived_v1.recovery_wrapped_at_rest,
            old_pqc_row_before.recovery_wrapped_at_rest
        );
        // Durable `pending_volume_revocations` outbox row was enqueued atomically with `identity_rotation` + handoff!
        let outbox = crate::tenancy::list_pending_volume_revocations(&db, "u10", None);
        assert_eq!(outbox.len(), 1);
        let cmd: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&outbox[0].payload_json).unwrap();
        assert_eq!(cmd.reason, crate::storage_do::RevocationReason::IdentityRotation);
        assert_eq!(cmd.revoked_recipient_kids, vec![old_pqc_before.kem_kid_hex]);
        assert_eq!(cmd.replacement_recipient_kid.as_deref(), Some(new_kem_kid.as_str()));
        assert_eq!(cmd.handoffs.len(), 1);
        assert_eq!(cmd.handoffs[0].volume_id.0, "home");
        assert!(!cmd.handoff_granter_dsa_pks_b64.is_empty());
        let sess_key3 = cookie_key_from_reply(&rot_ok);
        assert!(db.session_unlock_share(&sess_key3, auth::now()).is_none());

        // 2-step signed recovery AFTER password change & key rotation (verifies recovery_salt_b64 preserved!).
        let rec_ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "oidcuser", "purpose": "recovery" }),
        );
        assert_eq!(rec_ch.status, 200);
        assert_eq!(
            rec_ch.body["kdf"]["salt_b64"],
            json!(enroll.recovery_salt_b64)
        );
        assert_eq!(rec_ch.body["kdf"]["m_kib"], json!(pqc_auth::DEFAULT_M_KIB));
        assert_eq!(rec_ch.body["kdf"]["t"], json!(pqc_auth::DEFAULT_T));
        assert_eq!(rec_ch.body["kdf"]["p"], json!(pqc_auth::DEFAULT_P));
        let rec_salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(rec_ch.body["kdf"]["salt_b64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let rk_keys = pqc_auth::derive_recovery_keys(&rec_key, &oidc_uid_str, &rec_salt);
        let rec_ch_id = rec_ch.body["challenge_id"].as_str().unwrap();
        let rec_nonce = URL_SAFE_NO_PAD
            .decode(rec_ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let rec_unlock_sig = pqc_auth::sign_reauth_challenge(
            &rk_keys.recovery_sign_seed,
            ORIGIN,
            &oidc_uid_str,
            "recover_unlock",
            rec_ch_id,
            &rec_nonce,
            &pqc_auth::sha384(b""),
        )
        .unwrap();
        let unlocked = cloud_auth_recover_unlock_db(
            &mut db,
            ORIGIN,
            SESSION_SECRET,
            json!({
                "username": "oidcuser",
                "challenge_id": rec_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&rec_unlock_sig),
            }),
        );
        assert_eq!(unlocked.status, 200);
        assert_eq!(unlocked.body["key_version"], json!(2u32));
        let recovered_slot: pqc_auth::WrappedKeySlot =
            serde_json::from_value(unlocked.body["recovery_wrapped_keys"].clone()).unwrap();
        let new_kem_pk_b64 = URL_SAFE_NO_PAD.encode(&new_kem_pk);
        let new_dsa_pk_b64 = URL_SAFE_NO_PAD.encode(&new_dsa_pk);
        let recovered_bundle = pqc_auth::unwrap_and_verify_user_bundle(
            &rk_keys.rk_wrap_key,
            &oidc_uid_str,
            pqc_auth::SLOT_RECOVERY,
            2,
            &recovered_slot,
            &new_kem_pk_b64,
            &new_dsa_pk_b64,
        )
        .unwrap();

        let rec_rewrap = pqc_auth::rewrap_bundle_for_new_password(
            &oidc_uid_str,
            2,
            &recovered_bundle,
            "recovered-pw-3",
            test_kdf([0x55; 32]),
        )
        .unwrap();
        let next_ch_id = unlocked.body["next_challenge_id"].as_str().unwrap();
        let next_nonce = URL_SAFE_NO_PAD
            .decode(unlocked.body["next_nonce_b64"].as_str().unwrap())
            .unwrap();
        let new_pk_hash =
            pqc_auth::hash_auth_pk(&URL_SAFE_NO_PAD.decode(&rec_rewrap.new_auth_pk_b64).unwrap())
                .unwrap();
        let new_slot_hash =
            pqc_auth::hash_wrapped_key_slot(&rec_rewrap.new_pw_wrapped_keys).unwrap();
        let new_kdf_hash = pqc_auth::hash_kdf_params(&rec_rewrap.new_kdf_params).unwrap();
        let commit_sig = pqc_auth::sign_recovery_challenge(
            &rk_keys.recovery_sign_seed,
            ORIGIN,
            &oidc_uid_str,
            next_ch_id,
            &next_nonce,
            &new_pk_hash,
            &new_slot_hash,
            &new_kdf_hash,
        )
        .unwrap();
        let committed = cloud_auth_recover_commit_db(
            &mut db,
            ORIGIN,
            SESSION_SECRET,
            json!({
                "username": "oidcuser",
                "challenge_id": next_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&commit_sig),
                "new_kdf": rec_rewrap.new_kdf_params,
                "new_auth_pk_b64": rec_rewrap.new_auth_pk_b64,
                "new_pw_wrapped_keys": rec_rewrap.new_pw_wrapped_keys,
            }),
        );
        assert_eq!(committed.status, 200);
        // Recovery commit must invalidate ALL active sessions & unlock shares!
        assert!(!auth::signed_in(&db, Some(&sess_key3)));
        assert!(db.session_unlock_share(&sess_key3, auth::now()).is_none());

        // PAT lifecycle: create, list, revoke.
        let pat_created = create_pat_db(
            &mut db,
            10,
            os_cloud_iam::identity::CreatePatReq {
                label: "ci-registry".into(),
                ttl_secs: Some(3600),
                scope: None,
            },
        );
        assert_eq!(pat_created.status, 201);
        let raw_pat = pat_created.body["token"].as_str().unwrap();
        let pat_id = pat_created.body["pat"]["id"].as_str().unwrap().to_owned();
        assert!(raw_pat.starts_with("os_pat_"));
        let listed = list_pats_db(&db, 10);
        assert_eq!(listed.status, 200);
        assert_eq!(listed.body["pats"].as_array().unwrap().len(), 1);
        let revoked = revoke_pat_db(&mut db, 10, &pat_id);
        assert_eq!(revoked.status, 200);
        assert!(db.pat_by_hash(&auth::token_hash(raw_pat)).unwrap().revoked);
    }

    #[test]
    fn b1_cloud_auth_pats_alias_rejects_scoped_process_credentials_and_bearer_tokens() {
        let mut db = setup_db();
        test_sql::user(&mut db, 12, "patowner");
        let ro_scope = abi::auth_v2::RemoteScope {
            registry_pull: true,
            registry_push: false,
            registry_repos: vec!["org/ro".into()],
            ..Default::default()
        };
        test_sql::browser(&mut db, 12, &ro_scope);

        // Interactive browser session works on create, list, revoke.
        let created = pat_create_reply(
            &mut db,
            None,
            None,
            Some("sid"),
            os_cloud_iam::identity::CreatePatReq {
                label: "web-pat".into(),
                ttl_secs: Some(300),
                scope: None,
            },
        );
        assert_eq!(created.status, 201);
        let pat_id = created.body["pat"]["id"].as_str().unwrap().to_owned();
        assert_eq!(pat_list_reply(&db, None, None, Some("sid")).status, 200);

        // Scoped process token & Authorization bearer header MUST return 403 on create, list, revoke!
        for cookie in [None, Some("sid")] {
            for proc_tok in [Some("secret"), Some("")] {
                assert_eq!(
                    pat_create_reply(
                        &mut db,
                        proc_tok,
                        None,
                        cookie,
                        os_cloud_iam::identity::CreatePatReq {
                            label: "bad".into(),
                            ttl_secs: None,
                            scope: None,
                        },
                    )
                    .status,
                    403
                );
                assert_eq!(pat_list_reply(&db, proc_tok, None, cookie).status, 403);
                assert_eq!(pat_revoke_reply(&mut db, proc_tok, None, cookie, &pat_id).status, 403);
            }
            assert_eq!(
                pat_create_reply(
                    &mut db,
                    None,
                    Some("Bearer some-token"),
                    cookie,
                    os_cloud_iam::identity::CreatePatReq {
                        label: "bad".into(),
                        ttl_secs: None,
                        scope: None,
                    },
                )
                .status,
                403
            );
            assert_eq!(
                pat_list_reply(&db, None, Some("Bearer some-token"), cookie).status,
                403
            );
            assert_eq!(
                pat_revoke_reply(&mut db, None, Some("Bearer some-token"), cookie, &pat_id).status,
                403
            );
        }

        // Signed-out / locked gets 401.
        assert_eq!(pat_list_reply(&db, None, None, None).status, 401);
        assert_eq!(pat_revoke_reply(&mut db, None, None, Some("sid"), &pat_id).status, 200);
    }

    #[test]
    fn h2_rotate_identity_requires_valid_recovery_proof_before_mutating_slots() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);
        let user_id = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &user_id,
            "rot-pw-1",
            test_kdf([0x71; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "rotator",
                "user_id": user_id,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let sess_key = cookie_key_from_reply(&reg);
        let uid = reg.body["uid"].as_u64().unwrap() as u32;
        let orig_pqc = db.user_pqc_keys(uid).unwrap();

        let pw1 = pqc_auth::derive_password_keys("rot-pw-1", &user_id, &enroll.kdf_params).unwrap();
        let bundle2 = pqc_auth::UserSecretBundle::generate().unwrap();
        let new_kem_pk = bundle2.ml_kem_1024_public_key();
        let new_dsa_pk = bundle2.ml_dsa_87_public_key();
        let rot_pw_slot = pqc_auth::wrap_user_bundle(
            &pw1.key_wrap_key,
            &user_id,
            pqc_auth::SLOT_PASSWORD,
            2,
            &bundle2,
        )
        .unwrap();
        let wrong_rk = [0x99u8; pqc_auth::RECOVERY_KEY_LEN];
        let wrong_rk_display = pqc_auth::format_recovery_key(&wrong_rk);
        let (_, rot_rec_slot) =
            pqc_auth::rewrap_recovery_slot(&wrong_rk, &user_id, &[0x71; 32], 2, &bundle2).unwrap();
        let rot_base_hash = auth::rotate_identity_payload_sha384(
            2,
            &new_kem_pk,
            &new_dsa_pk,
            &rot_pw_slot,
            &rot_rec_slot,
        )
        .unwrap();
        let empty_handoffs_hash = auth::rotate_identity_handoffs_sha384(&[]).unwrap();
        let empty_staged_hash = auth::rotate_identity_staged_digests_sha384(&[]).unwrap();
        let rot_hash = auth::bind_rotate_identity_payload_sha384(
            &rot_base_hash,
            &empty_handoffs_hash,
            &empty_staged_hash,
        );

        // 1. Missing `recovery_sig_b64` -> 400 AND burns challenge (commit=true) AND leaves slots untouched!
        let ch1 = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "rotate_identity" }),
        );
        let ch1_id = ch1.body["challenge_id"].as_str().unwrap().to_owned();
        let n1 = URL_SAFE_NO_PAD.decode(ch1.body["nonce_b64"].as_str().unwrap()).unwrap();
        let s1 = pqc_auth::sign_reauth_challenge(
            &pw1.auth_sign_seed,
            ORIGIN,
            &user_id,
            "rotate_identity",
            &ch1_id,
            &n1,
            &rot_hash,
        )
        .unwrap();
        let missing_rec_sig = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": ch1_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&s1),
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
            }),
        );
        assert_eq!(missing_rec_sig.status, 400);
        assert!(missing_rec_sig.commit);
        assert_eq!(db.user_pqc_keys(uid).unwrap().key_version, orig_pqc.key_version);
        assert_eq!(
            db.user_pqc_keys(uid).unwrap().recovery_wrapped_at_rest,
            orig_pqc.recovery_wrapped_at_rest
        );
        // Replaying burned ch1 even with a real recovery sig must fail with 401.
        let real_rec_sig_for_ch1 = pqc_auth::sign_rotate_identity_recovery_proof(
            &enroll.recovery_key_display,
            &user_id,
            &enroll.recovery_salt_b64,
            ORIGIN,
            &ch1_id,
            &n1,
            &rot_hash,
        )
        .unwrap();
        let replay_ch1 = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": ch1_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&s1),
                "recovery_sig_b64": URL_SAFE_NO_PAD.encode(&real_rec_sig_for_ch1),
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
            }),
        );
        assert_eq!(replay_ch1.status, 401);

        // 2. Wrong recovery key proof-of-possession -> 401 AND leaves stored slots untouched!
        let ch2 = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "rotate_identity" }),
        );
        let ch2_id = ch2.body["challenge_id"].as_str().unwrap().to_owned();
        let n2 = URL_SAFE_NO_PAD.decode(ch2.body["nonce_b64"].as_str().unwrap()).unwrap();
        let s2 = pqc_auth::sign_reauth_challenge(
            &pw1.auth_sign_seed,
            ORIGIN,
            &user_id,
            "rotate_identity",
            &ch2_id,
            &n2,
            &rot_hash,
        )
        .unwrap();
        let wrong_rec_sig = pqc_auth::sign_rotate_identity_recovery_proof(
            &wrong_rk_display,
            &user_id,
            &enroll.recovery_salt_b64,
            ORIGIN,
            &ch2_id,
            &n2,
            &rot_hash,
        )
        .unwrap();
        let bad_rec = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": ch2_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&s2),
                "recovery_sig_b64": URL_SAFE_NO_PAD.encode(&wrong_rec_sig),
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
            }),
        );
        assert_eq!(bad_rec.status, 401);
        assert!(bad_rec.commit);
        assert_eq!(db.user_pqc_keys(uid).unwrap().key_version, 1);
        assert_eq!(
            db.user_pqc_keys(uid).unwrap().recovery_wrapped_at_rest,
            orig_pqc.recovery_wrapped_at_rest
        );
    }

    #[test]
    fn h3_keyless_status_provisions_stable_user_id_and_enroll_vault_binds_user_id() {
        let mut db = setup_db();
        // Pre-existing user with NO `user_pqc_keys` row at all (e.g. legacy / linked OIDC user).
        test_sql::user(&mut db, 21, "legacyoidc");
        assert!(db.user_pqc_keys(21).is_none());
        let (_, tok) = auth::issue(&mut db, None, 21);
        let sess_key = auth::token_hash(&tok);

        // First /status call MUST provision and persist a stable user_id and report keyless=true!
        let st1 = cloud_auth_status_db(&mut db, Some(&sess_key), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st1.status, 200);
        assert!(st1.commit);
        assert_eq!(st1.body["keyless"], json!(true));
        let provisioned_uid = st1.body["user_id"].as_str().expect("stable user_id").to_owned();
        assert!(auth::valid_standard_user_id(&provisioned_uid));
        assert_eq!(st1.body["recovery_salt_b64"], Value::Null);

        // Second /status call returns the EXACT same persisted user_id!
        let st2 = cloud_auth_status_db(&mut db, Some(&sess_key), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st2.status, 200);
        assert_eq!(st2.body["user_id"], json!(provisioned_uid));
        assert_eq!(st2.body["keyless"], json!(true));

        let enroll = pqc_auth::generate_enrollment_with_params(
            &provisioned_uid,
            "enroll-pw",
            test_kdf([0x81; 32]),
        )
        .unwrap();

        // Missing user_id in enroll-vault body -> 400!
        let no_uid = cloud_auth_enroll_vault_db(
            &mut db,
            Some(&sess_key),
            SESSION_SECRET,
            json!({
                "kdf": enroll.kdf_params,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(no_uid.status, 400);
        assert!(db.user_pqc_keys(21).unwrap().keyless);

        // Mismatched user_id (e.g. cookie swapped to another account) -> 409 without mutating slots!
        let wrong_uid = auth::new_user_id();
        let wrong_enroll = cloud_auth_enroll_vault_db(
            &mut db,
            Some(&sess_key),
            SESSION_SECRET,
            json!({
                "user_id": wrong_uid,
                "kdf": enroll.kdf_params,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(wrong_enroll.status, 409);
        assert!(db.user_pqc_keys(21).unwrap().keyless);

        // Matching user_id succeeds and echoes authoritative metadata including recovery_salt_b64!
        let ok = cloud_auth_enroll_vault_db(
            &mut db,
            Some(&sess_key),
            SESSION_SECRET,
            json!({
                "user_id": provisioned_uid,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body["user_id"], json!(provisioned_uid));
        assert_eq!(ok.body["key_version"], json!(1u32));
        assert_eq!(ok.body["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));
        assert_eq!(ok.body["ml_kem_1024_pk_b64"], json!(enroll.ml_kem_1024_pk_b64));
        assert_eq!(ok.body["ml_dsa_87_pk_b64"], json!(enroll.ml_dsa_87_pk_b64));
        assert_eq!(ok.body["recovery_salt_b64"], json!(enroll.recovery_salt_b64));
    }

    #[test]
    fn h9_bootstrap_root_rejects_when_break_glass_is_disabled() {
        let mut db = setup_db();
        crate::tenancy::set_break_glass_disabled(&mut db, true);

        let enroll = pqc_auth::generate_enrollment_with_params(
            auth::ROOT_USER_ID,
            "independent-root-pw",
            test_kdf([0x12; 32]),
        )
        .unwrap();
        let resp = cloud_auth_bootstrap_root_db(
            &mut db,
            None,
            ADMIN_PASSWORD,
            SESSION_SECRET,
            true,
            json!({
                "bootstrap_secret": ADMIN_PASSWORD,
                "user_id": auth::ROOT_USER_ID,
                "kdf": enroll.kdf_params,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(resp.status, 403);
        assert!(!resp.commit);
        assert!(resp.cookie.is_none());
        assert!(!db.is_root_bootstrapped());
    }

    #[test]
    fn m1_m2_single_use_challenge_consumption_recover_action_and_new_kdf_binding() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);
        let user_id = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &user_id,
            "m1-pw-1",
            test_kdf([0x61; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "wheeluser",
                "user_id": user_id,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let sess_key = cookie_key_from_reply(&reg);
        db.set_group("wheel", 27);
        let mut wu = db.user("wheeluser").unwrap();
        wu.groups.insert(27);
        db.set_user("wheeluser", &wu);

        // Locked target account for sudo switch test.
        test_sql::user(&mut db, 33, "lockedtarget");
        let mut lt = db.user("lockedtarget").unwrap();
        lt.locked = true;
        db.set_user("lockedtarget", &lt);

        let pw1 = pqc_auth::derive_password_keys("m1-pw-1", &user_id, &enroll.kdf_params).unwrap();

        // 1. Phase 2 (#133) + M1: cross-account `login.sudo` is disabled (403 for all targets)
        //    and MUST keep any submitted challenge consumed (`commit=true`) without bumping `sudo_until`!
        for target in ["no-such-user", "lockedtarget", "wheeluser"] {
            let ch = cloud_auth_challenge_db(
                &mut db,
                Some(&sess_key),
                ORIGIN,
                &fake_secret,
                json!({ "purpose": "reauth", "action": "sudo" }),
            );
            let ch_id = ch.body["challenge_id"].as_str().unwrap().to_owned();
            let nonce = URL_SAFE_NO_PAD.decode(ch.body["nonce_b64"].as_str().unwrap()).unwrap();
            let sig = pqc_auth::sign_reauth_challenge(
                &pw1.auth_sign_seed,
                ORIGIN,
                &user_id,
                "sudo",
                &ch_id,
                &nonce,
                &pqc_auth::sha384(b""),
            )
            .unwrap();
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
            let fail = cloud_auth_login_db(
                &mut db,
                Some(&sess_key),
                None,
                ORIGIN,
                SESSION_SECRET,
                true,
                json!({
                    "username": target,
                    "sudo": true,
                    "challenge_id": ch_id,
                    "signature_b64": sig_b64,
                }),
            );
            assert_eq!(fail.status, 403);
            assert!(fail.commit, "consumed sudo challenge must be persisted on {target}");
            assert_eq!(db.session(&sess_key).unwrap().sudo_until, 0);

            // Replaying the consumed sudo challenge must fail with 401!
            let replay = cloud_auth_sudo_db(
                &mut db,
                Some(&sess_key),
                ORIGIN,
                json!({ "challenge_id": ch_id, "signature_b64": sig_b64 }),
            );
            assert_eq!(replay.status, 401);
        }

        // 2. M1: Malformed password-change request with recognized challenge_id burns the challenge!
        let bad_pw_ch = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "change_password" }),
        );
        let bad_pw_ch_id = bad_pw_ch.body["challenge_id"].as_str().unwrap().to_owned();
        let malformed_pw = cloud_auth_password_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "challenge_id": bad_pw_ch_id, "signature_b64": "short" }),
        );
        assert_eq!(malformed_pw.status, 400);
        assert!(malformed_pw.commit);
        assert!(db.consume_auth_challenge(&bad_pw_ch_id, auth::now()).is_none());

        // 3. M2: Mutating `new_kdf.m_kib` or `new_kdf.salt_b64` after signing MUST fail password change (401)!
        let bundle = pqc_auth::unwrap_and_verify_user_bundle(
            &pw1.key_wrap_key,
            &user_id,
            pqc_auth::SLOT_PASSWORD,
            1,
            &enroll.pw_wrapped_keys,
            &enroll.ml_kem_1024_pk_b64,
            &enroll.ml_dsa_87_pk_b64,
        )
        .unwrap();
        let rewrapped = pqc_auth::rewrap_bundle_for_new_password(
            &user_id,
            1,
            &bundle,
            "m1-pw-2",
            test_kdf([0x62; 32]),
        )
        .unwrap();
        let new_auth_pk = URL_SAFE_NO_PAD.decode(&rewrapped.new_auth_pk_b64).unwrap();
        let payload_hash = auth::password_change_payload_sha384(
            &new_auth_pk,
            &rewrapped.new_kdf_params,
            &rewrapped.new_pw_wrapped_keys,
        )
        .unwrap();
        for mutate_salt in [false, true] {
            let ch = cloud_auth_challenge_db(
                &mut db,
                Some(&sess_key),
                ORIGIN,
                &fake_secret,
                json!({ "purpose": "reauth", "action": "change_password" }),
            );
            let ch_id = ch.body["challenge_id"].as_str().unwrap().to_owned();
            let nonce = URL_SAFE_NO_PAD.decode(ch.body["nonce_b64"].as_str().unwrap()).unwrap();
            let sig = pqc_auth::sign_reauth_challenge(
                &pw1.auth_sign_seed,
                ORIGIN,
                &user_id,
                "change_password",
                &ch_id,
                &nonce,
                &payload_hash,
            )
            .unwrap();
            let mut tampered_kdf = rewrapped.new_kdf_params.clone();
            if mutate_salt {
                tampered_kdf.salt_b64 = URL_SAFE_NO_PAD.encode([0x63u8; 32]);
            } else {
                tampered_kdf.m_kib += 1024;
            }
            let res = cloud_auth_password_db(
                &mut db,
                Some(&sess_key),
                ORIGIN,
                SESSION_SECRET,
                true,
                json!({
                    "challenge_id": ch_id,
                    "signature_b64": URL_SAFE_NO_PAD.encode(&sig),
                    "new_kdf": tampered_kdf,
                    "new_auth_pk_b64": rewrapped.new_auth_pk_b64,
                    "new_pw_wrapped_keys": rewrapped.new_pw_wrapped_keys,
                }),
            );
            let expected_status = if mutate_salt { 401 } else { 400 };
            assert_eq!(
                res.status, expected_status,
                "mutated KDF (mutate_salt={mutate_salt}) must fail with {expected_status}"
            );
            assert!(res.commit);
        }

        // 4. M1 + M2: Recovery commit explicitly checks stored `action == "recover_commit"` AND rejects mutated `new_kdf`!
        let rec_key = pqc_auth::parse_recovery_key(&enroll.recovery_key_display).unwrap();
        let enroll_rec_salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&enroll.recovery_salt_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let rk_keys = pqc_auth::derive_recovery_keys(&rec_key, &user_id, &enroll_rec_salt);
        let new_pk_hash = pqc_auth::hash_auth_pk(&new_auth_pk).unwrap();
        let new_slot_hash =
            pqc_auth::hash_wrapped_key_slot(&rewrapped.new_pw_wrapped_keys).unwrap();
        let new_kdf_hash = pqc_auth::hash_kdf_params(&rewrapped.new_kdf_params).unwrap();

        // Wrong stored action on recovery_commit challenge MUST be rejected!
        let wrong_act_ch_id = auth::new_challenge_id();
        let wrong_act_nonce_b64 = auth::random_b64url_32();
        let wrong_act_nonce = URL_SAFE_NO_PAD.decode(&wrong_act_nonce_b64).unwrap();
        db.create_auth_challenge(
            &crate::db::AuthChallenge {
                challenge_id: wrong_act_ch_id.clone(),
                username: "wheeluser".into(),
                user_id: user_id.clone(),
                purpose: "recovery_commit".into(),
                action: "unexpected_action".into(),
                origin: ORIGIN.into(),
                nonce_b64: wrong_act_nonce_b64,
                expires_at: auth::now() + 120,
            },
            auth::now(),
        );
        let wrong_act_sig = pqc_auth::sign_recovery_challenge(
            &rk_keys.recovery_sign_seed,
            ORIGIN,
            &user_id,
            &wrong_act_ch_id,
            &wrong_act_nonce,
            &new_pk_hash,
            &new_slot_hash,
            &new_kdf_hash,
        )
        .unwrap();
        let wrong_act_res = cloud_auth_recover_commit_db(
            &mut db,
            ORIGIN,
            SESSION_SECRET,
            json!({
                "username": "wheeluser",
                "challenge_id": wrong_act_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&wrong_act_sig),
                "new_kdf": rewrapped.new_kdf_params,
                "new_auth_pk_b64": rewrapped.new_auth_pk_b64,
                "new_pw_wrapped_keys": rewrapped.new_pw_wrapped_keys,
            }),
        );
        assert_eq!(wrong_act_res.status, 401);
        assert!(wrong_act_res.commit);

        // Mutated m_kib / salt_b64 after signing recovery_commit MUST fail with 401!
        for mutate_salt in [false, true] {
            let ch_id = auth::new_challenge_id();
            let nonce_b64 = auth::random_b64url_32();
            let nonce = URL_SAFE_NO_PAD.decode(&nonce_b64).unwrap();
            db.create_auth_challenge(
                &crate::db::AuthChallenge {
                    challenge_id: ch_id.clone(),
                    username: "wheeluser".into(),
                    user_id: user_id.clone(),
                    purpose: "recovery_commit".into(),
                    action: "recover_commit".into(),
                    origin: ORIGIN.into(),
                    nonce_b64,
                    expires_at: auth::now() + 120,
                },
                auth::now(),
            );
            let sig = pqc_auth::sign_recovery_challenge(
                &rk_keys.recovery_sign_seed,
                ORIGIN,
                &user_id,
                &ch_id,
                &nonce,
                &new_pk_hash,
                &new_slot_hash,
                &new_kdf_hash,
            )
            .unwrap();
            let mut tampered_kdf = rewrapped.new_kdf_params.clone();
            if mutate_salt {
                tampered_kdf.salt_b64 = URL_SAFE_NO_PAD.encode([0x64u8; 32]);
            } else {
                tampered_kdf.m_kib += 1024;
            }
            let res = cloud_auth_recover_commit_db(
                &mut db,
                ORIGIN,
                SESSION_SECRET,
                json!({
                    "username": "wheeluser",
                    "challenge_id": ch_id,
                    "signature_b64": URL_SAFE_NO_PAD.encode(&sig),
                    "new_kdf": tampered_kdf,
                    "new_auth_pk_b64": rewrapped.new_auth_pk_b64,
                    "new_pw_wrapped_keys": rewrapped.new_pw_wrapped_keys,
                }),
            );
            let expected_status = if mutate_salt { 401 } else { 400 };
            assert_eq!(
                res.status, expected_status,
                "recovery commit mutated KDF (mutate_salt={mutate_salt}) must fail with {expected_status}"
            );
            assert!(res.commit);
        }
    }

    #[test]
    fn m8_anti_enumeration_and_l1_status_surfaces_at_rest_aead_corruption() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);

        // Create enrolled user, keyless user, and locked user.
        let enrolled_uid = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &enrolled_uid,
            "good-pw",
            test_kdf([0x91; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "enrolled",
                "user_id": enrolled_uid,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let sess_key = cookie_key_from_reply(&reg);
        let enrolled_posix_uid = reg.body["uid"].as_u64().unwrap() as u32;

        // Bump key_version to 3 to ensure unauthenticated challenge NEVER leaks rotation version!
        let mut pqc_row = db.user_pqc_keys(enrolled_posix_uid).unwrap();
        pqc_row.key_version = 3;
        db.set_user_pqc_keys(&pqc_row);

        test_sql::user(&mut db, 40, "keylessacc");
        db.init_keyless_pqc_user(40, &auth::new_user_id(), auth::now());

        test_sql::user(&mut db, 41, "lockedacc");
        let mut lu = db.user("lockedacc").unwrap();
        lu.locked = true;
        db.set_user("lockedacc", &lu);

        // M8: Unauthenticated login vs recovery challenges MUST have distinct salts for ALL
        // accounts (both synthetic AND freshly enrolled real accounts)!
        for uname in ["ghost-unknown", "keylessacc", "lockedacc", "enrolled"] {
            let lch = cloud_auth_challenge_db(
                &mut db,
                None,
                ORIGIN,
                &fake_secret,
                json!({ "username": uname }),
            );
            let rch = cloud_auth_challenge_db(
                &mut db,
                None,
                ORIGIN,
                &fake_secret,
                json!({ "username": uname, "purpose": "recovery" }),
            );
            assert_eq!(lch.status, 200);
            assert_eq!(rch.status, 200);
            assert_ne!(
                lch.body["kdf"]["salt_b64"], rch.body["kdf"]["salt_b64"],
                "login and recovery challenge salts must be distinct for {uname}"
            );
        }

        // M8: Unauthenticated login challenge MUST omit `key_version` for ALL account states,
        // and login failure MUST return the EXACT same 401 status & body for unknown, keyless,
        // locked, and wrong-signature enrolled accounts!
        let dummy_sig = URL_SAFE_NO_PAD.encode(vec![0xABu8; pqc_auth::ML_DSA_87_SIGNATURE_LEN]);
        let mut bodies = Vec::new();
        for uname in ["ghost-unknown", "keylessacc", "lockedacc", "enrolled"] {
            let ch = cloud_auth_challenge_db(
                &mut db,
                None,
                ORIGIN,
                &fake_secret,
                json!({ "username": uname }),
            );
            assert_eq!(ch.status, 200);
            assert!(
                ch.body.get("key_version").is_none(),
                "unauthenticated challenge must omit key_version for {uname}"
            );
            let ch_id = ch.body["challenge_id"].as_str().unwrap();
            let res = cloud_auth_login_db(
                &mut db,
                None,
                None,
                ORIGIN,
                SESSION_SECRET,
                true,
                json!({
                    "username": uname,
                    "challenge_id": ch_id,
                    "signature_b64": dummy_sig,
                }),
            );
            assert_eq!(res.status, 401);
            bodies.push(res.body);
        }
        assert!(bodies.windows(2).all(|w| w[0] == w[1]), "login errors diverged: {bodies:?}");

        // Same anti-enumeration check on unauthenticated `recover/unlock`!
        let mut rec_bodies = Vec::new();
        for uname in ["ghost-unknown", "keylessacc", "lockedacc", "enrolled"] {
            let ch = cloud_auth_challenge_db(
                &mut db,
                None,
                ORIGIN,
                &fake_secret,
                json!({ "username": uname, "purpose": "recovery" }),
            );
            assert_eq!(ch.status, 200);
            assert!(ch.body.get("key_version").is_none());
            let ch_id = ch.body["challenge_id"].as_str().unwrap();
            let res = cloud_auth_recover_unlock_db(
                &mut db,
                ORIGIN,
                SESSION_SECRET,
                json!({
                    "username": uname,
                    "challenge_id": ch_id,
                    "signature_b64": dummy_sig,
                }),
            );
            assert_eq!(res.status, 401);
            rec_bodies.push(res.body);
        }
        assert!(
            rec_bodies.windows(2).all(|w| w[0] == w[1]),
            "recovery unlock errors diverged: {rec_bodies:?}"
        );

        // L1: Corrupting at-rest AEAD envelope on password slot OR recovery slot MUST surface
        // explicit HTTP 500 storage-integrity error on `/status` (never masquerade as 200/keyless)!
        let orig = db.user_pqc_keys(enrolled_posix_uid).unwrap();
        let mut corrupt_pw = orig.clone();
        corrupt_pw.pw_wrapped_at_rest = Some("corrupted-aead-ciphertext".into());
        db.set_user_pqc_keys(&corrupt_pw);
        let st_bad_pw = cloud_auth_status_db(&mut db, Some(&sess_key), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st_bad_pw.status, 500);
        assert_eq!(st_bad_pw.body["code"], json!("vault_storage_integrity_error"));

        let mut corrupt_rec = orig.clone();
        corrupt_rec.recovery_wrapped_at_rest = Some("corrupted-recovery-aead".into());
        db.set_user_pqc_keys(&corrupt_rec);
        let st_bad_rec = cloud_auth_status_db(&mut db, Some(&sess_key), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st_bad_rec.status, 500);
        assert_eq!(st_bad_rec.body["code"], json!("vault_storage_integrity_error"));

        // Wrong session secret (at-rest AEAD tag mismatch) ALSO surfaces HTTP 500!
        db.set_user_pqc_keys(&orig);
        let st_wrong_secret = cloud_auth_status_db(&mut db, Some(&sess_key), "wrong-server-secret", RegistrationMode::Closed);
        assert_eq!(st_wrong_secret.status, 500);
        assert_eq!(st_wrong_secret.body["code"], json!("vault_storage_integrity_error"));
    }

    #[test]
    fn h2_m1_m8_rereview_strict_recovery_salt_root_switch_burn_and_uniform_corrupt_key_401() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);

        // 1. H2: register & bootstrap-root MUST persist explicit non-empty `recovery_salt_b64` in SQLite.
        let root_enroll = pqc_auth::generate_enrollment_with_params(
            auth::ROOT_USER_ID,
            "root-pass-h2",
            test_kdf([0xA1; 32]),
        )
        .unwrap();
        let boot = cloud_auth_bootstrap_root_db(
            &mut db,
            None,
            ADMIN_PASSWORD,
            SESSION_SECRET,
            true,
            json!({
                "bootstrap_secret": ADMIN_PASSWORD,
                "user_id": auth::ROOT_USER_ID,
                "kdf": root_enroll.kdf_params,
                "recovery_salt_b64": root_enroll.recovery_salt_b64,
                "auth_pk_b64": root_enroll.auth_pk_b64,
                "recovery_pk_b64": root_enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": root_enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": root_enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": root_enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": root_enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(boot.status, 200);
        let root_sess = cookie_key_from_reply(&boot);
        assert_eq!(
            db.user_pqc_keys(0).unwrap().recovery_salt_b64.as_deref(),
            Some(root_enroll.recovery_salt_b64.as_str())
        );
        assert_ne!(
            root_enroll.recovery_salt_b64,
            root_enroll.kdf_params.salt_b64
        );

        let alice_uid = auth::new_user_id();
        let alice_enroll = pqc_auth::generate_enrollment_with_params(
            &alice_uid,
            "alice-pass-h2",
            test_kdf([0xA2; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "user_id": alice_uid,
                "kdf": alice_enroll.kdf_params,
                "recovery_salt_b64": alice_enroll.recovery_salt_b64,
                "auth_pk_b64": alice_enroll.auth_pk_b64,
                "recovery_pk_b64": alice_enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": alice_enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": alice_enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": alice_enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": alice_enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let alice_sess = cookie_key_from_reply(&reg);
        let alice_posix = reg.body["uid"].as_u64().unwrap() as u32;
        assert_eq!(
            db.user_pqc_keys(alice_posix).unwrap().recovery_salt_b64.as_deref(),
            Some(alice_enroll.recovery_salt_b64.as_str())
        );

        // 2. H2: Strip `recovery_salt_b64` from SQLite -> `effective_recovery_salt_b64` MUST return
        //    `None` (never fall back to `kdf.salt_b64`), `/status` MUST fail closed with 500, and
        //    `rotate-identity` MUST fail closed with 500 without writing an inferred salt back!
        let orig_alice_pqc = db.user_pqc_keys(alice_posix).unwrap();
        let mut missing_salt_pqc = orig_alice_pqc.clone();
        missing_salt_pqc.recovery_salt_b64 = None;
        db.set_user_pqc_keys(&missing_salt_pqc);
        assert!(effective_recovery_salt_b64(&missing_salt_pqc).is_none());

        let st_missing = cloud_auth_status_db(&mut db, Some(&alice_sess), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st_missing.status, 500);
        assert_eq!(st_missing.body["code"], json!("vault_storage_integrity_error"));

        let rot_ch = cloud_auth_challenge_db(
            &mut db,
            Some(&alice_sess),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "rotate_identity" }),
        );
        assert_eq!(rot_ch.status, 200);
        assert_eq!(rot_ch.body["recovery_salt_b64"], Value::Null);
        let rot_ch_id = rot_ch.body["challenge_id"].as_str().unwrap().to_owned();
        let rot_nonce = URL_SAFE_NO_PAD
            .decode(rot_ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let rotated = pqc_auth::generate_rotated_identity(
            &alice_uid,
            "alice-pass-h2",
            &alice_enroll.recovery_key_display,
            &alice_enroll.kdf_params,
            &alice_enroll.recovery_salt_b64,
            2,
        )
        .unwrap();
        let base_payload_sha384: [u8; pqc_auth::SHA384_LEN] = URL_SAFE_NO_PAD
            .decode(&rotated.payload_sha384_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let empty_handoffs_sha384 = auth::rotate_identity_handoffs_sha384(&[]).unwrap();
        let empty_staged_sha384 = auth::rotate_identity_staged_digests_sha384(&[]).unwrap();
        let payload_sha384 = auth::bind_rotate_identity_payload_sha384(
            &base_payload_sha384,
            &empty_handoffs_sha384,
            &empty_staged_sha384,
        );
        let alice_pw =
            pqc_auth::derive_password_keys("alice-pass-h2", &alice_uid, &alice_enroll.kdf_params)
                .unwrap();
        let auth_sig = pqc_auth::sign_reauth_challenge(
            &alice_pw.auth_sign_seed,
            ORIGIN,
            &alice_uid,
            "rotate_identity",
            &rot_ch_id,
            &rot_nonce,
            &payload_sha384,
        )
        .unwrap();
        let rec_sig = pqc_auth::sign_rotate_identity_recovery_proof(
            &alice_enroll.recovery_key_display,
            &alice_uid,
            &alice_enroll.recovery_salt_b64,
            ORIGIN,
            &rot_ch_id,
            &rot_nonce,
            &payload_sha384,
        )
        .unwrap();
        let rot_fail = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&alice_sess),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": rot_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&auth_sig),
                "recovery_sig_b64": URL_SAFE_NO_PAD.encode(&rec_sig),
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": rotated.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": rotated.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": rotated.pw_wrapped_keys,
                "recovery_wrapped_keys": rotated.recovery_wrapped_keys,
            }),
        );
        assert_eq!(rot_fail.status, 500);
        assert_eq!(rot_fail.body["code"], json!("vault_storage_integrity_error"));
        assert!(rot_fail.commit, "consumed rotation challenge must stay burned");
        let after_rot_pqc = db.user_pqc_keys(alice_posix).unwrap();
        assert_eq!(after_rot_pqc.key_version, 1, "failed rotation must not mutate key_version");
        assert!(
            after_rot_pqc.recovery_salt_b64.is_none(),
            "failed rotation must NEVER write an inferred recovery_salt_b64 back to SQLite"
        );
        db.set_user_pqc_keys(&orig_alice_pqc);

        // 3. M1: Privileged root switch path MUST ALWAYS burn any submitted `challenge_id`
        //    persistently (both on successful switch AND on failed target switch)!
        let ch_ok = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "aliceh2" }),
        );
        let ch_ok_id = ch_ok.body["challenge_id"].as_str().unwrap().to_owned();
        let ch_ok_nonce = URL_SAFE_NO_PAD
            .decode(ch_ok.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let ch_ok_sig = pqc_auth::sign_login_challenge(
            &alice_pw.auth_sign_seed,
            ORIGIN,
            &alice_uid,
            &ch_ok_id,
            &ch_ok_nonce,
        )
        .unwrap();
        let ch_ok_sig_b64 = URL_SAFE_NO_PAD.encode(&ch_ok_sig);
        // Phase 2 (#133, RC-3): cross-account `switch: true` MUST be rejected with 403 even when
        // valid target PQC credentials are attached, burning the submitted challenge!
        let sw_rejected = cloud_auth_login_db(
            &mut db,
            Some(&root_sess),
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "switch": true,
                "challenge_id": ch_ok_id,
                "signature_b64": ch_ok_sig_b64,
            }),
        );
        assert_eq!(sw_rejected.status, 403);
        assert!(sw_rejected.commit, "burned challenge on rejected cross-account switch must commit");
        // Replaying the burned challenge after rejected switch MUST fail 401!
        let replay_after_sw = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "challenge_id": ch_ok_id,
                "signature_b64": ch_ok_sig_b64,
            }),
        );
        assert_eq!(replay_after_sw.status, 401);
        // Normal direct sign-in (`switch: false`) with fresh valid PQC proof MUST succeed (200)!
        let ch_direct = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "aliceh2" }),
        );
        let ch_direct_id = ch_direct.body["challenge_id"].as_str().unwrap().to_owned();
        let ch_direct_nonce = URL_SAFE_NO_PAD
            .decode(ch_direct.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let ch_direct_sig = pqc_auth::sign_login_challenge(
            &alice_pw.auth_sign_seed,
            ORIGIN,
            &alice_uid,
            &ch_direct_id,
            &ch_direct_nonce,
        )
        .unwrap();
        let ch_direct_sig_b64 = URL_SAFE_NO_PAD.encode(&ch_direct_sig);
        let direct_ok = cloud_auth_login_db(
            &mut db,
            Some(&root_sess),
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "switch": false,
                "challenge_id": ch_direct_id,
                "signature_b64": ch_direct_sig_b64,
            }),
        );
        assert_eq!(direct_ok.status, 200);
        assert!(direct_ok.commit);
        // Replaying the submitted login challenge after normal sign-in MUST fail 401!
        let replay_after_direct = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "challenge_id": ch_direct_id,
                "signature_b64": ch_direct_sig_b64,
            }),
        );
        assert_eq!(replay_after_direct.status, 401);

        // Failed root switch (without target's PQC signature) is rejected with 403 (Phase 2:
        // no `uid == 0` impersonation bypass) and STILL burns any submitted `challenge_id` persistently!
        let (_, fresh_root_tok) = auth::issue(&mut db, None, 0);
        let fresh_root_sess = auth::token_hash(&fresh_root_tok);
        let ch_fail = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "aliceh2" }),
        );
        let ch_fail_id = ch_fail.body["challenge_id"].as_str().unwrap().to_owned();
        let sw_fail = cloud_auth_login_db(
            &mut db,
            Some(&fresh_root_sess),
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "switch": true,
                "challenge_id": ch_fail_id,
            }),
        );
        assert_eq!(sw_fail.status, 403);
        assert!(sw_fail.commit, "burned challenge on failed root switch must commit");
        assert!(db.consume_auth_challenge(&ch_fail_id, auth::now()).is_none());
        // Root switch with neither challenge_id nor signature_b64 is also 403.
        let sw_no_ch = cloud_auth_login_db(
            &mut db,
            Some(&fresh_root_sess),
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "aliceh2", "switch": true }),
        );
        assert_eq!(sw_no_ch.status, 403);

        // 4. M8: Synthetic login vs recovery challenges use distinct salts, and corrupt stored
        //    `auth_pk_b64` / `recovery_pk_b64` returns uniform 401 (NEVER 500) pre-proof!
        let synth_login = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "nonexistent-m8", "purpose": "login" }),
        );
        let synth_rec = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "nonexistent-m8", "purpose": "recovery" }),
        );
        assert_eq!(synth_login.body["user_id"], synth_rec.body["user_id"]);
        assert_ne!(
            synth_login.body["kdf"]["salt_b64"],
            synth_rec.body["kdf"]["salt_b64"],
            "synthetic login and recovery challenges must use distinct salts"
        );

        let mut corrupt_keys_pqc = orig_alice_pqc.clone();
        corrupt_keys_pqc.auth_pk_b64 = Some("corrupt-not-2592-bytes".into());
        corrupt_keys_pqc.recovery_pk_b64 = Some("corrupt-not-2592-bytes".into());
        db.set_user_pqc_keys(&corrupt_keys_pqc);

        let dummy_sig = URL_SAFE_NO_PAD.encode(vec![0xCDu8; pqc_auth::ML_DSA_87_SIGNATURE_LEN]);
        let ch_corrupt_login = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "aliceh2", "purpose": "login" }),
        );
        let corrupt_login_res = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "aliceh2",
                "challenge_id": ch_corrupt_login.body["challenge_id"],
                "signature_b64": dummy_sig,
            }),
        );
        let unknown_login_res = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "username": "nonexistent-m8",
                "challenge_id": synth_login.body["challenge_id"],
                "signature_b64": dummy_sig,
            }),
        );
        assert_eq!(corrupt_login_res.status, 401);
        assert_eq!(corrupt_login_res.body, unknown_login_res.body);

        let ch_corrupt_rec = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "aliceh2", "purpose": "recovery" }),
        );
        let corrupt_rec_res = cloud_auth_recover_unlock_db(
            &mut db,
            ORIGIN,
            SESSION_SECRET,
            json!({
                "username": "aliceh2",
                "challenge_id": ch_corrupt_rec.body["challenge_id"],
                "signature_b64": dummy_sig,
            }),
        );
        let unknown_rec_res = cloud_auth_recover_unlock_db(
            &mut db,
            ORIGIN,
            SESSION_SECRET,
            json!({
                "username": "nonexistent-m8",
                "challenge_id": synth_rec.body["challenge_id"],
                "signature_b64": dummy_sig,
            }),
        );
        assert_eq!(corrupt_rec_res.status, 401);
        assert_eq!(corrupt_rec_res.body, unknown_rec_res.body);
    }

    #[test]
    fn m8_r4_require_distinct_recovery_salt_and_canonical_kdf_work_factors() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);
        let enroll = pqc_auth::generate_enrollment_with_params(
            auth::ROOT_USER_ID,
            "Root-M8-Pass-1!",
            test_kdf([0xC1; 32]),
        )
        .unwrap();

        // 1. Omitted `recovery_salt_b64` MUST be rejected with 400 on bootstrap-root and register!
        let boot_no_salt = cloud_auth_bootstrap_root_db(
            &mut db,
            None,
            ADMIN_PASSWORD,
            SESSION_SECRET,
            true,
            json!({
                "bootstrap_secret": ADMIN_PASSWORD,
                "user_id": auth::ROOT_USER_ID,
                "kdf": enroll.kdf_params,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(boot_no_salt.status, 400, "M8: bootstrap-root omitting recovery_salt_b64 must fail 400");

        // 2. Reusing `kdf.salt_b64` as `recovery_salt_b64` MUST be rejected with 400!
        let boot_same_salt = cloud_auth_bootstrap_root_db(
            &mut db,
            None,
            ADMIN_PASSWORD,
            SESSION_SECRET,
            true,
            json!({
                "bootstrap_secret": ADMIN_PASSWORD,
                "user_id": auth::ROOT_USER_ID,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.kdf_params.salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(boot_same_salt.status, 400, "M8: recovery_salt_b64 equal to kdf.salt_b64 must fail 400");

        // 3. Non-default KDF work factors (even within pqc-auth valid range!) MUST be rejected 400!
        let mut nondefault_m = enroll.kdf_params.clone();
        nondefault_m.m_kib = pqc_auth::MIN_M_KIB; // 49152 != DEFAULT_M_KIB (65536)
        let mut nondefault_t = enroll.kdf_params.clone();
        nondefault_t.t = pqc_auth::DEFAULT_T + 1;
        let mut nondefault_p = enroll.kdf_params.clone();
        nondefault_p.p = pqc_auth::DEFAULT_P + 1;
        for (label, bad_kdf) in [
            ("nondefault_m_kib", nondefault_m),
            ("nondefault_t", nondefault_t),
            ("nondefault_p", nondefault_p),
        ] {
            let uid = auth::new_user_id();
            let bad_reg = cloud_auth_register_db(
                &mut db,
                None,
                SESSION_SECRET,
                true,
                json!({
                    "username": "m8bad",
                    "user_id": uid,
                    "kdf": bad_kdf,
                    "recovery_salt_b64": enroll.recovery_salt_b64,
                    "auth_pk_b64": enroll.auth_pk_b64,
                    "recovery_pk_b64": enroll.recovery_pk_b64,
                    "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                    "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                    "pw_wrapped_keys": enroll.pw_wrapped_keys,
                    "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
                }),
            );
            assert_eq!(bad_reg.status, 400, "M8: register with {label} must fail 400");
        }

        // 4. Valid registration with canonical defaults + distinct recovery_salt_b64 succeeds,
        //    records `auth_method = 'pqc'`, and login challenge work factors match synthetic exactly!
        let uid = auth::new_user_id();
        let good_enroll = pqc_auth::generate_enrollment_with_params(
            &uid,
            "M8-Good-Pass-1!",
            test_kdf([0xC2; 32]),
        )
        .unwrap();
        let good_reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "m8good",
                "user_id": uid,
                "kdf": good_enroll.kdf_params,
                "recovery_salt_b64": good_enroll.recovery_salt_b64,
                "auth_pk_b64": good_enroll.auth_pk_b64,
                "recovery_pk_b64": good_enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": good_enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": good_enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": good_enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": good_enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(good_reg.status, 201);
        let reg_sess_key = cookie_key_from_reply(&good_reg);
        #[derive(Deserialize)]
        struct MethodRow {
            auth_method: String,
        }
        let meta = db
            .rows::<MethodRow>(
                "SELECT auth_method FROM session_auth_meta WHERE session_key = ?",
                vec![crate::db::text(&reg_sess_key)],
            )
            .pop()
            .expect("PQC register must record session_auth_meta");
        assert_eq!(meta.auth_method, "pqc");

        let real_ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "m8good", "purpose": "login" }),
        );
        let synth_ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "m8nonexistent", "purpose": "login" }),
        );
        assert_eq!(real_ch.body["kdf"]["alg"], synth_ch.body["kdf"]["alg"]);
        assert_eq!(real_ch.body["kdf"]["m_kib"], synth_ch.body["kdf"]["m_kib"]);
        assert_eq!(real_ch.body["kdf"]["t"], synth_ch.body["kdf"]["t"]);
        assert_eq!(real_ch.body["kdf"]["p"], synth_ch.body["kdf"]["p"]);

        // 5. Round-6 M8: An existing enrolled DB row (even with legacy non-default `m_kib`) MUST
        //    still receive its REAL stored login challenge (matching `user_id` with recovery so it
        //    is never locked out!), while all new enrollments / password changes enforce defaults!
        let m8_uid = db.user("m8good").unwrap().id;
        let orig_pqc = db.user_pqc_keys(m8_uid).unwrap();
        let mut legacy_nondefault = orig_pqc.clone();
        let mut legacy_kdf = good_enroll.kdf_params.clone();
        legacy_kdf.m_kib = pqc_auth::MIN_M_KIB;
        legacy_nondefault.kdf_json = Some(serde_json::to_string(&legacy_kdf).unwrap());
        db.set_user_pqc_keys(&legacy_nondefault);
        let legacy_login_ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "m8good", "purpose": "login" }),
        );
        let legacy_rec_ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "m8good", "purpose": "recovery" }),
        );
        assert_eq!(legacy_login_ch.body["user_id"], json!(orig_pqc.user_id));
        assert_eq!(legacy_login_ch.body["user_id"], legacy_rec_ch.body["user_id"]);
        assert!(
            db.consume_auth_challenge(
                legacy_login_ch.body["challenge_id"].as_str().unwrap(),
                auth::now()
            )
            .is_some(),
            "M8: enrolled row must receive a real stored login challenge"
        );
        assert_eq!(legacy_rec_ch.body["kdf"]["salt_b64"], json!(good_enroll.recovery_salt_b64));
        assert_eq!(legacy_rec_ch.body["kdf"]["m_kib"], json!(pqc_auth::DEFAULT_M_KIB));
        db.set_user_pqc_keys(&orig_pqc);
    }

    #[test]
    fn r5_oidc_bearer_not_reused_on_pqc_login_session_preserved_accuracy_and_server_strict_volatile() {
        let mut db = setup_db();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);
        let uid_str = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &uid_str,
            "R5-Alice-Pass-1!",
            test_kdf([0xD1; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "r5alice",
                "user_id": uid_str,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let alice_uid = db.user("r5alice").unwrap().id;
        let pqc_cookie = reg
            .cookie
            .as_deref()
            .unwrap()
            .strip_prefix(&format!("{}=", auth::COOKIE))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let pqc_key = auth::token_hash(&pqc_cookie);

        let sign_login = |db: &mut Db| -> (String, String) {
            let ch = cloud_auth_challenge_db(
                db,
                None,
                ORIGIN,
                &fake_secret,
                json!({ "username": "r5alice", "purpose": "login" }),
            );
            let cid = ch.body["challenge_id"].as_str().unwrap().to_owned();
            let nonce = URL_SAFE_NO_PAD
                .decode(ch.body["nonce_b64"].as_str().unwrap())
                .unwrap();
            let pw = pqc_auth::derive_password_keys("R5-Alice-Pass-1!", &uid_str, &enroll.kdf_params)
                .unwrap();
            let sig = pqc_auth::sign_login_challenge(&pw.auth_sign_seed, ORIGIN, &uid_str, &cid, &nonce)
                .unwrap();
            (cid, URL_SAFE_NO_PAD.encode(sig))
        };

        // 1. Same-user PQC login carrying an active PQC cookie preserves the cookie (`session_preserved: true`)!
        let (cid1, sig1) = sign_login(&mut db);
        let login_same_pqc = cloud_auth_login_db(
            &mut db,
            Some(&pqc_key),
            Some(&pqc_cookie),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "r5alice", "challenge_id": cid1, "signature_b64": sig1 }),
        );
        assert_eq!(login_same_pqc.status, 200);
        assert_eq!(login_same_pqc.body["session_preserved"], json!(true));
        assert_eq!(cookie_key_from_reply(&login_same_pqc), pqc_key);

        // 2. Same-user PQC login with NO / expired cookie mints a fresh session (`session_preserved: false`)!
        let (cid2, sig2) = sign_login(&mut db);
        let login_fresh = cloud_auth_login_db(
            &mut db,
            None,
            None,
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "r5alice", "challenge_id": cid2, "signature_b64": sig2 }),
        );
        assert_eq!(login_fresh.status, 200);
        assert_eq!(login_fresh.body["session_preserved"], json!(false));
        let fresh_key = cookie_key_from_reply(&login_fresh);
        assert_ne!(fresh_key, pqc_key);

        // 3. Same-user PQC login carrying an OIDC session cookie MUST NEVER reuse the OIDC bearer:
        //    it MUST revoke the old OIDC session, mint a brand-new PQC cookie, and report `session_preserved: false`!
        let (_, oidc_tok) = auth::issue(&mut db, None, alice_uid);
        let oidc_key = auth::token_hash(&oidc_tok);
        crate::identity::record_session_auth_meta(
            &mut db,
            &oidc_key,
            "oidc",
            Some("instance:corp"),
            None,
        );
        assert!(!db.session_is_pqc_reusable(&oidc_key));
        let (cid3, sig3) = sign_login(&mut db);
        let login_over_oidc = cloud_auth_login_db(
            &mut db,
            Some(&oidc_key),
            Some(&oidc_tok),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({ "username": "r5alice", "challenge_id": cid3, "signature_b64": sig3 }),
        );
        assert_eq!(login_over_oidc.status, 200);
        assert_eq!(
            login_over_oidc.body["session_preserved"],
            json!(false),
            "PQC login over an OIDC cookie MUST NOT preserve the OIDC bearer"
        );
        let rotated_pqc_key = cookie_key_from_reply(&login_over_oidc);
        assert_ne!(rotated_pqc_key, oidc_key, "must mint a brand-new session token");
        assert!(
            db.session(&oidc_key).is_none(),
            "old OIDC session bearer must be revoked immediately"
        );

        // 4. H6 + Add. High 1: Server-side strict_volatile enforcement with monotonic
        //    `strict_volatile_ver` AND authoritative identity echoed on 409!
        let minted = cloud_auth_unlock_share_post_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            SESSION_SECRET,
            true,
            false,
            None,
        );
        assert_eq!(minted.status, 200);
        assert_eq!(minted.body["strict_volatile_ver"], json!(0));
        assert!(db.session_unlock_share(&rotated_pqc_key, auth::now()).is_some());

        let strict_on = cloud_auth_unlock_share_delete_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            Some(true),
            None,
        );
        assert_eq!(strict_on.status, 200);
        assert_eq!(strict_on.body["strict_volatile"], json!(true));
        let ver1 = strict_on.body["strict_volatile_ver"].as_u64().unwrap();
        assert_eq!(ver1, 1);
        assert!(db.session_strict_volatile(&rotated_pqc_key));
        assert!(db.session_unlock_share(&rotated_pqc_key, auth::now()).is_none());

        // Sibling in-flight `POST { create: true }` MUST be rejected 409 WITHOUT minting a share,
        // AND MUST include `{ strict_volatile_ver, user_id, key_version, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64 }`!
        let sibling_post = cloud_auth_unlock_share_post_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            SESSION_SECRET,
            true,
            false,
            None,
        );
        assert_eq!(sibling_post.status, 409);
        assert_eq!(sibling_post.body["code"], json!("strict_volatile_enabled"));
        assert_eq!(sibling_post.body["strict_volatile_ver"], json!(ver1));
        assert_eq!(sibling_post.body["user_id"], json!(uid_str));
        assert_eq!(sibling_post.body["key_version"], json!(1));
        assert_eq!(sibling_post.body["ml_kem_1024_pk_b64"], json!(enroll.ml_kem_1024_pk_b64));
        assert_eq!(sibling_post.body["ml_dsa_87_pk_b64"], json!(enroll.ml_dsa_87_pk_b64));
        assert!(
            db.session_unlock_share(&rotated_pqc_key, auth::now()).is_none(),
            "H6: rejected sibling POST must NEVER mint a server unlock share"
        );

        // Unversioned `DELETE ?strict=0` MUST be rejected with 400 (H6 strict-mode opt-out CAS)!
        let unversioned_del_optout = cloud_auth_unlock_share_delete_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            Some(false),
            None,
        );
        assert_eq!(unversioned_del_optout.status, 400);
        assert!(db.session_strict_volatile(&rotated_pqc_key));
        // Status endpoint exposes `strict_volatile` and `strict_volatile_ver` for fresh-tab CAS.
        let st_strict = cloud_auth_status_db(&mut db, Some(&rotated_pqc_key), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(st_strict.status, 200);
        assert_eq!(st_strict.body["strict_volatile"], json!(true));
        assert_eq!(st_strict.body["strict_volatile_ver"], json!(ver1));

        // Stale delayed opt-out retry (`expected_strict_ver != ver1`) MUST ALSO be rejected 409!
        let stale_clear_post = cloud_auth_unlock_share_post_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            SESSION_SECRET,
            true,
            true,
            Some(0),
        );
        assert_eq!(stale_clear_post.status, 409);
        assert!(db.session_strict_volatile(&rotated_pqc_key));
        assert!(db.session_unlock_share(&rotated_pqc_key, auth::now()).is_none());
        let stale_del_optout = cloud_auth_unlock_share_delete_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            Some(false),
            Some(0),
        );
        assert_eq!(stale_del_optout.status, 409);
        assert!(db.session_strict_volatile(&rotated_pqc_key));

        // Matching `expected_strict_ver == Some(ver1)` clears strict mode, bumps version, and mints!
        let clear_post = cloud_auth_unlock_share_post_opts_db(
            &mut db,
            Some(&rotated_pqc_key),
            SESSION_SECRET,
            true,
            true,
            Some(ver1),
        );
        assert_eq!(clear_post.status, 200);
        assert_eq!(clear_post.body["strict_volatile_ver"], json!(ver1 + 1));
        assert!(!db.session_strict_volatile(&rotated_pqc_key));
        assert!(db.session_unlock_share(&rotated_pqc_key, auth::now()).is_some());

        // Also test `DELETE` query/body parser!
        assert_eq!(
            parse_unlock_share_delete_opts(None, b"").ok(),
            Some(UnlockShareDeleteOpts {
                strict_volatile: None,
                expected_strict_ver: None,
            })
        );
        assert_eq!(
            parse_unlock_share_delete_opts(Some("1"), b"").ok(),
            Some(UnlockShareDeleteOpts {
                strict_volatile: Some(true),
                expected_strict_ver: None,
            })
        );
        assert_eq!(
            parse_unlock_share_delete_opts(Some("1"), br#"{"strict_volatile":true}"#).ok(),
            Some(UnlockShareDeleteOpts {
                strict_volatile: Some(true),
                expected_strict_ver: None,
            })
        );
        assert!(matches!(
            parse_unlock_share_delete_opts(Some("0"), b""),
            Err(r) if r.status == 400
        ));
        assert!(matches!(
            parse_unlock_share_delete_opts(Some("0"), br#"{"strict_volatile":false}"#),
            Err(r) if r.status == 400
        ));
        assert_eq!(
            parse_unlock_share_delete_opts(
                Some("0"),
                br#"{"strict_volatile":false,"expected_strict_ver":3}"#
            )
            .ok(),
            Some(UnlockShareDeleteOpts {
                strict_volatile: Some(false),
                expected_strict_ver: Some(3),
            })
        );
        assert!(matches!(
            parse_unlock_share_delete_opts(Some("1"), br#"{"strict_volatile":false}"#),
            Err(r) if r.status == 400
        ));
    }

    #[test]
    fn rotation_volumes_query_and_assembly_filters_org_and_revoked_members() {
        let mut db = Db::test_authority();
        let now = auth::now();
        crate::test_sql::user(&mut db, 10, "alice");
        crate::test_sql::user(&mut db, 11, "bob");
        crate::test_sql::user(&mut db, 12, "carol");

        // Unauthenticated returns 401.
        assert!(matches!(
            prepare_rotation_volumes_query(&db, None),
            Err(r) if r.status == 401
        ));

        let (_, tok) = auth::issue(&mut db, None, 10);
        let sess_key = auth::token_hash(&tok);
        // Keyless user returns Ok(None) -> empty volumes list.
        db.init_keyless_pqc_user(10, "u-alice", now);
        assert!(matches!(
            prepare_rotation_volumes_query(&db, Some(&sess_key)),
            Ok(None)
        ));

        let kp_alice = pqc_auth::generate_sa_keypair().unwrap();
        let kp_bob = pqc_auth::generate_sa_keypair().unwrap();
        let kp_carol = pqc_auth::generate_sa_keypair().unwrap();
        for (uid, id, kp) in [
            (10u32, "u-alice", &kp_alice),
            (11, "u-bob", &kp_bob),
            (12, "u-carol", &kp_carol),
        ] {
            db.set_user_pqc_keys(&crate::db::UserPqcKeys {
                uid,
                user_id: id.into(),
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
        }
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at, is_personal, owner_uid, discoverable) VALUES('org:acme', 'acme', 'Acme', ?, 0, 10, 0)",
            vec![crate::db::int(now)],
        );
        db.run(
            "INSERT INTO namespaces(id, org_id, slug, display_name, created_at) VALUES('ns:acme:default', 'org:acme', 'default', 'default', ?)",
            vec![crate::db::int(now)],
        );
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme', 10, 'owner', ?), ('org:acme', 11, 'editor', ?), ('org:acme', 12, 'viewer', ?)",
            vec![crate::db::int(now), crate::db::int(now), crate::db::int(now)],
        );
        let Ok(Some((uid, personal, kem_kid, tenants))) =
            prepare_rotation_volumes_query(&db, Some(&sess_key))
        else {
            panic!("expected enrolled user query");
        };
        assert_eq!(uid, 10);
        assert_eq!(personal, "u10");
        assert!(tenants.contains(&"u10".to_string()));
        assert!(tenants.contains(&"org-personal-10".to_string()));
        assert!(tenants.contains(&"org-acme".to_string()));
        assert!(!tenants.contains(&"org-default".to_string()));
        assert!(!kem_kid.is_empty());

        let bob_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &kp_bob.kem_public_key_b64,
            "bob_kem",
        )
        .unwrap();
        let bob_kid = pqc_auth::volume_key_id_hex(&bob_pk);
        let bob_dsa_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
            &kp_bob.public_jwk.pub_b64,
            "bob_dsa",
        )
        .unwrap();
        let bob_dsa_kid = pqc_auth::volume_key_id_hex(&bob_dsa_pk);
        let carol_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &kp_carol.kem_public_key_b64,
            "carol_kem",
        )
        .unwrap();
        let carol_kid = pqc_auth::volume_key_id_hex(&carol_pk);
        let lin = cowtree::generate_lineage_id().unwrap();
        let meta = cowtree::VolumeEncryptionMeta::encrypted(lin, 1).unwrap();
        let mk_info = |vid: &str,
                       sole_owner: bool,
                       revoked_kids: Vec<String>,
                       other_active_wrap_kids: Vec<String>| {
            crate::storage_do::RotationVolumeDoInfo {
                volume_id: vid.into(),
                head_epoch: 0,
                populated: true,
                sole_owner,
                meta: meta.clone(),
                wraps: vec![],
                sealed_keyring_b64: Some("Q09XSw".into()),
                revoked_kids,
                other_active_wrap_kids,
            }
        };
        let reply = assemble_rotation_volumes_response(
            &db,
            10,
            "u10",
            &kem_kid,
            vec![
                ("u10".into(), vec![mk_info("home", true, vec![], vec![])]),
                (
                    "org-acme".into(),
                    vec![
                        mk_info("org-solo", true, vec![bob_kid.clone()], vec![]),
                        // Shared with active editor Bob -> omitted (Bob can recover).
                        mk_info("org-shared", false, vec![], vec![bob_kid.clone()]),
                        // Shared ONLY with read-only viewer Carol -> INCLUDED (Alice is sole writer!).
                        mk_info("org-viewer-only", false, vec![], vec![carol_kid.clone()]),
                    ],
                ),
            ],
        );
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body["ok"], json!(true));
        let vols = reply.body["volumes"].as_array().unwrap();
        assert_eq!(
            vols.len(),
            3,
            "home, org-solo, and sole-writer org-viewer-only must be returned; multi-writer org-shared omitted"
        );
        assert_eq!(vols[0]["tenant"], json!("u10"));
        assert_eq!(vols[0]["volume_id"], json!("home"));
        assert_eq!(vols[0]["sealed_keyring_b64"], json!("Q09XSw"));
        assert_eq!(vols[1]["tenant"], json!("org-acme"));
        assert_eq!(vols[1]["volume_id"], json!("org-solo"));
        let org_members = vols[1]["members"].as_array().unwrap();
        assert_eq!(
            org_members.len(),
            1,
            "approved-only filter must exclude both revoked Bob and unapproved org member Carol"
        );
        assert_eq!(org_members[0]["uid"], json!(10));
        let org_granters = vols[1]["granters"].as_array().unwrap();
        let bob_granter = org_granters
            .iter()
            .find(|g| g["dsa_kid_hex"].as_str() == Some(bob_dsa_kid.as_str()))
            .expect("revoked member Bob must remain as inactive granter for wrap verification");
        assert_eq!(
            bob_granter["active"],
            json!(false),
            "revoked granter Bob must NEVER be labeled active: true"
        );
        assert_eq!(vols[2]["tenant"], json!("org-acme"));
        assert_eq!(vols[2]["volume_id"], json!("org-viewer-only"));
        let vo_members = vols[2]["members"].as_array().unwrap();
        let vo_uids: Vec<u64> = vo_members
            .iter()
            .filter_map(|m| m["uid"].as_u64())
            .collect();
        assert_eq!(
            vo_uids,
            vec![10, 12],
            "approved-only rotation MUST include self (Alice) + approved holder Carol, never unapproved editor Bob"
        );
        assert_eq!(vols[2]["other_active_wrap_kids"], json!([carol_kid]));

        // Viewer Carol cannot write org volumes, so org-viewer-only is excluded for Carol.
        let carol_reply = assemble_rotation_volumes_response(
            &db,
            12,
            "u12",
            &carol_kid,
            vec![(
                "org-acme".into(),
                vec![mk_info("org-viewer-only", true, vec![], vec![])],
            )],
        );
        assert!(carol_reply.body["volumes"].as_array().unwrap().is_empty());

        // `api.rs:4053`: `assemble_rotation_volumes_response` MUST NOT re-admit a non-caller
        // member present only in `vol.wraps`, and MUST strip revoked/non-IAM kids from emitted
        // `other_active_wrap_kids`.
        let mut stale_vol = mk_info(
            "org-stale-filter",
            false,
            vec![bob_kid.clone()],
            vec![bob_kid.clone(), carol_kid.clone(), "f".repeat(96)],
        );
        stale_vol.wraps.push(abi::remote_volume::StoredDekWrap {
            recipient_kid_hex: bob_kid.clone(),
            granter_kid_hex: bob_dsa_kid.clone(),
            origin_lineage_id: lin,
            key_epoch: 1,
            wrap_json: "{}".into(),
        });
        let filtered_reply = assemble_rotation_volumes_response(
            &db,
            10,
            "u10",
            &kem_kid,
            vec![("org-acme".into(), vec![stale_vol])],
        );
        let fv = &filtered_reply.body["volumes"][0];
        let fv_uids: Vec<u64> = fv["members"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["uid"].as_u64())
            .collect();
        assert_eq!(fv_uids, vec![10, 12]);
        assert_eq!(fv["other_active_wrap_kids"], json!([carol_kid]));
    }

    #[test]
    fn b2_prior_keys_archive_reconcile_endpoints_and_handoff_pop_binding() {
        let mut db = Db::test_authority();
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);
        let uid = 25u32;
        let other_uid = 26u32;
        crate::test_sql::user(&mut db, uid, "rotalice");
        crate::test_sql::user(&mut db, other_uid, "rotbob");
        let enroll = pqc_auth::generate_enrollment("u-rotalice-00000000000000000001", "pw-1").unwrap();
        let pw_sealed = pqc_auth::seal_at_rest(
            SESSION_SECRET.as_bytes(),
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            &serde_json::to_vec(&enroll.pw_wrapped_keys).unwrap(),
        )
        .unwrap();
        let rec_sealed = pqc_auth::seal_at_rest(
            SESSION_SECRET.as_bytes(),
            &enroll.user_id,
            pqc_auth::SLOT_RECOVERY,
            &serde_json::to_vec(&enroll.recovery_wrapped_keys).unwrap(),
        )
        .unwrap();
        let now = auth::now();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid,
            user_id: enroll.user_id.clone(),
            key_version: 1,
            kdf_json: Some(serde_json::to_string(&enroll.kdf_params).unwrap()),
            recovery_salt_b64: Some(enroll.recovery_salt_b64.clone()),
            auth_pk_b64: Some(enroll.auth_pk_b64.clone()),
            recovery_pk_b64: Some(enroll.recovery_pk_b64.clone()),
            ml_kem_1024_pk_b64: Some(enroll.ml_kem_1024_pk_b64.clone()),
            ml_dsa_87_pk_b64: Some(enroll.ml_dsa_87_pk_b64.clone()),
            pw_wrapped_at_rest: Some(pw_sealed.clone()),
            recovery_wrapped_at_rest: Some(rec_sealed.clone()),
            keyless: false,
            updated_at: now,
        });
        db.init_keyless_pqc_user(other_uid, "u-rotbob-0000000000000000000002", now);

        let (_, tok) = auth::issue(&mut db, None, uid);
        let sess_key = auth::token_hash(&tok);
        let (_, other_tok) = auth::issue(&mut db, None, other_uid);
        let other_sess = auth::token_hash(&other_tok);

        // Unauthenticated prior-keys rejected with 401; fresh user gets empty list.
        assert_eq!(cloud_auth_prior_keys_list_db(&db, None, SESSION_SECRET).status, 401);
        let init_list = cloud_auth_prior_keys_list_db(&db, Some(&sess_key), SESSION_SECRET);
        assert_eq!(init_list.status, 200);
        assert_eq!(init_list.body["prior_keys"], json!([]));

        // Recover v1 secret bundle to sign retry handoffs later with archived v1 ML-DSA-87 key.
        let pw1 = pqc_auth::derive_password_keys("pw-1", &enroll.user_id, &enroll.kdf_params).unwrap();
        let v1_bundle = pqc_auth::unwrap_and_verify_user_bundle(
            &pw1.key_wrap_key,
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            1,
            &enroll.pw_wrapped_keys,
            &enroll.ml_kem_1024_pk_b64,
            &enroll.ml_dsa_87_pk_b64,
        )
        .unwrap();
        let v1_kem_pk = v1_bundle.ml_kem_1024_public_key();
        let v1_kem_kid = pqc_auth::volume_key_id_hex(&v1_kem_pk);

        let v2_bundle = pqc_auth::UserSecretBundle::generate().unwrap();
        let v2_kem_pk = v2_bundle.ml_kem_1024_public_key();
        let v2_dsa_pk = v2_bundle.ml_dsa_87_public_key();
        let v2_kem_kid = pqc_auth::volume_key_id_hex(&v2_kem_pk);
        let v2_dsa_kid = pqc_auth::volume_key_id_hex(&v2_dsa_pk);
        let v2_pw_slot = pqc_auth::wrap_user_bundle(
            &pw1.key_wrap_key,
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            2,
            &v2_bundle,
        )
        .unwrap();
        let rec_key = pqc_auth::parse_recovery_key(&enroll.recovery_key_display).unwrap();
        let rec_salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&enroll.recovery_salt_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let (_, v2_rec_slot) =
            pqc_auth::rewrap_recovery_slot(&rec_key, &enroll.user_id, &rec_salt, 2, &v2_bundle)
                .unwrap();
        let base_hash = auth::rotate_identity_payload_sha384(
            2,
            &v2_kem_pk,
            &v2_dsa_pk,
            &v2_pw_slot,
            &v2_rec_slot,
        )
        .unwrap();

        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let w_v2 = pqc_auth::wrap_volume_dek_v2(
            lin.as_bytes(),
            2,
            dek.as_bytes(),
            &v2_kem_pk,
            &v1_bundle.ml_dsa_87_seed,
        )
        .unwrap();
        let v1_dsa_kid = pqc_auth::volume_key_id_hex(&v1_bundle.ml_dsa_87_public_key());
        let upd = abi::remote_volume::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: vec![abi::remote_volume::StoredDekWrap {
                recipient_kid_hex: v2_kem_kid.clone(),
                granter_kid_hex: v1_dsa_kid.clone(),
                origin_lineage_id: lin,
                key_epoch: 2,
                wrap_json: serde_json::to_string(&w_v2).unwrap(),
            }],
            sealed_keyring: vec![],
        };

        let sign_bound = |db: &mut Db, items: &[auth::RotateHandoffDigestItem<'_>]| {
            let h_sha = auth::rotate_identity_handoffs_sha384(items).unwrap();
            let s_sha = auth::rotate_identity_staged_digests_sha384(&[]).unwrap();
            let bound = auth::bind_rotate_identity_payload_sha384(&base_hash, &h_sha, &s_sha);
            let ch = cloud_auth_challenge_db(
                db,
                Some(&sess_key),
                ORIGIN,
                &fake_secret,
                json!({ "purpose": "reauth", "action": "rotate_identity" }),
            );
            let cid = ch.body["challenge_id"].as_str().unwrap().to_owned();
            let nonce = URL_SAFE_NO_PAD
                .decode(ch.body["nonce_b64"].as_str().unwrap())
                .unwrap();
            let sig = pqc_auth::sign_reauth_challenge(
                &pw1.auth_sign_seed,
                ORIGIN,
                &enroll.user_id,
                "rotate_identity",
                &cid,
                &nonce,
                &bound,
            )
            .unwrap();
            let rsig = pqc_auth::sign_rotate_identity_recovery_proof(
                &enroll.recovery_key_display,
                &enroll.user_id,
                &enroll.recovery_salt_b64,
                ORIGIN,
                &cid,
                &nonce,
                &bound,
            )
            .unwrap();
            (cid, URL_SAFE_NO_PAD.encode(&sig), URL_SAFE_NO_PAD.encode(&rsig))
        };

        // 1. Duplicate (resolved_tenant, volume_id) — omitted tenant colliding with "u25" -> 400!
        let (c_dup, s_dup, rs_dup) = sign_bound(&mut db, &[]);
        let dup_res = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": c_dup,
                "signature_b64": s_dup,
                "recovery_sig_b64": rs_dup,
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "volume_handoffs": [
                    { "volume_id": "home", "update": upd },
                    { "tenant": "u25", "volume_id": "home", "update": upd },
                ],
            }),
        );
        assert_eq!(dup_res.status, 400);
        assert!(crate::store::list_user_pqc_prior_keys(&db, uid).is_empty());

        // 2. Tampering/dropping volume_handoffs after signing -> 401!
        let (c_tamper, s_tamper, rs_tamper) = sign_bound(
            &mut db,
            &[auth::RotateHandoffDigestItem {
                tenant: None,
                volume_id: "home",
                update: &upd,
            }],
        );
        let tamper_res = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": c_tamper,
                "signature_b64": s_tamper,
                "recovery_sig_b64": rs_tamper,
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "volume_handoffs": [],
            }),
        );
        assert_eq!(tamper_res.status, 401);
        assert_eq!(db.user_pqc_keys(uid).unwrap().key_version, 1);

        // 3. Valid rotation with omitted tenant (resolved to "u25") succeeds & archives v1!
        let (c_ok, s_ok, rs_ok) = sign_bound(
            &mut db,
            &[auth::RotateHandoffDigestItem {
                tenant: None,
                volume_id: "home",
                update: &upd,
            }],
        );
        let (rot_res, plan_opt) = cloud_auth_rotate_identity_db_with_outbox(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": c_ok,
                "signature_b64": s_ok,
                "recovery_sig_b64": rs_ok,
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "volume_handoffs": [{ "volume_id": "home", "update": upd }],
            }),
        );
        assert_eq!(rot_res.status, 200);
        let plan = plan_opt.expect("outbox plan expected");
        assert_eq!(plan.archived_prior, Some((1, v1_kem_kid.clone())));
        let sess_v2 = cookie_key_from_reply(&rot_res);

        // 4. GET /prior-keys unseals ONLY own session back to WrappedKeySlot (zero plaintext seeds!).
        let other_list = cloud_auth_prior_keys_list_db(&db, Some(&other_sess), SESSION_SECRET);
        assert_eq!(other_list.body["prior_keys"], json!([]));
        let own_list = cloud_auth_prior_keys_list_db(&db, Some(&sess_v2), SESSION_SECRET);
        assert_eq!(own_list.status, 200);
        let pks = own_list.body["prior_keys"].as_array().unwrap();
        assert_eq!(pks.len(), 1);
        assert_eq!(pks[0]["key_version"], json!(1));
        assert_eq!(pks[0]["kem_kid_hex"], json!(v1_kem_kid));
        assert_eq!(pks[0]["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));
        assert_eq!(pks[0]["recovery_wrapped_keys"], json!(enroll.recovery_wrapped_keys));

        // Optional ?key_version=1 on rotation-volumes resolves archived v1 kem_kid strictly for owner.
        let Ok(Some(q_v1)) = prepare_rotation_volumes_query_for_version(&db, Some(&sess_v2), Some(1))
        else {
            panic!("expected prior key rotation query");
        };
        assert_eq!(q_v1.2, v1_kem_kid);
        assert_eq!(
            prepare_rotation_volumes_query_for_version(&db, Some(&other_sess), Some(1))
                .err()
                .unwrap()
                .status,
            404
        );

        // 5. POST /rotation-handoffs: validates bounds (>256 -> 400), cross-tenant (403),
        //    wrapping to archived v1 key (400), archived v1 DSA retry signature (Apply),
        //    and pre-staging for v3 (Stage)!
        let too_many: Vec<Value> = (0..257)
            .map(|i| json!({ "volume_id": format!("v{i}"), "update": upd }))
            .collect();
        assert_eq!(
            prepare_rotation_handoffs_db(&db, Some(&sess_v2), json!({ "handoffs": too_many }))
                .err()
                .unwrap()
                .status,
            400
        );
        assert_eq!(
            prepare_rotation_handoffs_db(
                &db,
                Some(&sess_v2),
                json!({ "handoffs": [{ "tenant": "u9999", "volume_id": "home", "update": upd }] })
            )
            .err()
            .unwrap()
            .status,
            403
        );
        let Ok(prep_apply_v1_sig) = prepare_rotation_handoffs_db(
            &db,
            Some(&sess_v2),
            json!({ "handoffs": [{ "volume_id": "home", "update": upd }] }),
        ) else {
            panic!("retry handoff signed by archived v1 ML-DSA-87 key must be accepted");
        };
        assert_eq!(prep_apply_v1_sig.mode, crate::storage_do::RotationHandoffsMode::Apply);
        assert_eq!(prep_apply_v1_sig.commands.len(), 1);
        assert_eq!(prep_apply_v1_sig.commands[0].old_recipient_kids, vec![v1_kem_kid.clone()]);
        assert_eq!(
            prep_apply_v1_sig.commands[0].replacement_recipient_kid.as_deref(),
            Some(v2_kem_kid.as_str())
        );

        let v3_bundle = pqc_auth::UserSecretBundle::generate().unwrap();
        let v3_kem_pk = v3_bundle.ml_kem_1024_public_key();
        let v3_kem_kid = pqc_auth::volume_key_id_hex(&v3_kem_pk);
        let w_v3 = pqc_auth::wrap_volume_dek_v2(
            lin.as_bytes(),
            3,
            dek.as_bytes(),
            &v3_kem_pk,
            &v2_bundle.ml_dsa_87_seed,
        )
        .unwrap();
        let upd_v3 = abi::remote_volume::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 3,
            wraps: vec![abi::remote_volume::StoredDekWrap {
                recipient_kid_hex: v3_kem_kid,
                granter_kid_hex: v2_dsa_kid.clone(),
                origin_lineage_id: lin,
                key_epoch: 3,
                wrap_json: serde_json::to_string(&w_v3).unwrap(),
            }],
            sealed_keyring: vec![],
        };
        let Ok(prep_stage) = prepare_rotation_handoffs_db(
            &db,
            Some(&sess_v2),
            json!({ "handoffs": [{ "volume_id": "home", "update": upd_v3 }] }),
        ) else {
            panic!("pre-stage batch targeting staged v3 key must be accepted");
        };
        assert_eq!(prep_stage.mode, crate::storage_do::RotationHandoffsMode::Stage);
        assert_eq!(prep_stage.commands[0].old_recipient_kids, vec![v2_kem_kid.clone()]);
        assert_eq!(prep_stage.commands[0].replacement_recipient_kid, None);

        // Mixing Stage + Apply in a single batch rejected with 400.
        assert_eq!(
            prepare_rotation_handoffs_db(
                &db,
                Some(&sess_v2),
                json!({ "handoffs": [
                    { "volume_id": "home", "update": upd },
                    { "volume_id": "work", "update": upd_v3 },
                ] })
            )
            .err()
            .unwrap()
            .status,
            400
        );

        // Wrapping back to rotated-out v1 ML-KEM key rejected with 400.
        let w_back_v1 = pqc_auth::wrap_volume_dek_v2(
            lin.as_bytes(),
            3,
            dek.as_bytes(),
            &v1_kem_pk,
            &v2_bundle.ml_dsa_87_seed,
        )
        .unwrap();
        let upd_back_v1 = abi::remote_volume::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 3,
            wraps: vec![abi::remote_volume::StoredDekWrap {
                recipient_kid_hex: v1_kem_kid.clone(),
                granter_kid_hex: v2_dsa_kid,
                origin_lineage_id: lin,
                key_epoch: 3,
                wrap_json: serde_json::to_string(&w_back_v1).unwrap(),
            }],
            sealed_keyring: vec![],
        };
        assert_eq!(
            prepare_rotation_handoffs_db(
                &db,
                Some(&sess_v2),
                json!({ "handoffs": [{ "volume_id": "home", "update": upd_back_v1 }] })
            )
            .err()
            .unwrap()
            .status,
            400
        );

        // 6. reconcile_prior_key_retention_db retains v1 until ALL conditions clear!
        assert!(reconcile_prior_key_retention_db(&mut db, uid, 1, &plan.tenants, true, true, false), "outbox still has pending row");
        for t in &plan.tenants {
            for row in crate::tenancy::list_pending_volume_revocations(&db, t, None) {
                crate::tenancy::delete_pending_volume_revocation(&mut db, &row.id);
            }
        }
        assert!(reconcile_prior_key_retention_db(&mut db, uid, 1, &plan.tenants, false, true, false));
        assert!(reconcile_prior_key_retention_db(&mut db, uid, 1, &plan.tenants, true, false, false));
        assert!(reconcile_prior_key_retention_db(&mut db, uid, 1, &plan.tenants, true, true, true));
        assert!(crate::store::get_user_pqc_prior_key(&db, uid, 1).is_some());
        assert!(!reconcile_prior_key_retention_db(&mut db, uid, 1, &plan.tenants, true, true, false));
        assert!(crate::store::get_user_pqc_prior_key(&db, uid, 1).is_none());

        // 7. parse_canonical_key_version & DELETE /prior-keys/:key_version helpers.
        assert_eq!(parse_canonical_key_version("0"), None);
        assert_eq!(parse_canonical_key_version("01"), None);
        assert_eq!(parse_canonical_key_version("abc"), None);
        assert_eq!(parse_canonical_key_version("2"), Some(2));
        crate::store::archive_user_pqc_prior_key(
            &mut db,
            &crate::store::UserPqcPriorKey {
                uid,
                key_version: 1,
                ml_kem_1024_pk_b64: enroll.ml_kem_1024_pk_b64.clone(),
                ml_dsa_87_pk_b64: enroll.ml_dsa_87_pk_b64.clone(),
                pw_wrapped_at_rest: Some(pw_sealed),
                recovery_wrapped_at_rest: Some(rec_sealed),
                kem_kid_hex: v1_kem_kid,
                dsa_kid_hex: v1_dsa_kid,
                rotated_at: now,
            },
        );
        assert_eq!(
            prepare_prior_key_delete_db(&db, Some(&other_sess), 1)
                .err()
                .unwrap()
                .status,
            404
        );
        assert!(prepare_prior_key_delete_db(&db, Some(&sess_v2), 1).is_ok());
        let del_ok = finalize_prior_key_delete_db(&mut db, uid, 1, true);
        assert_eq!(del_ok.status, 200);
        assert_eq!(del_ok.body["forced"], json!(true));
        assert_eq!(finalize_prior_key_delete_db(&mut db, uid, 1, false).status, 404);
    }

    #[test]
    fn wer4_b2_apply_guard_staged_pop_binding_and_413_outbox_limit() {
        let mut db = Db::test_authority();
        let now = auth::now();
        let uid = 2201u32;
        crate::test_sql::user(&mut db, uid, "wer4_alice");
        let enroll =
            pqc_auth::generate_enrollment("u-wer4a-000000000000000000000001", "pw-wer4-1").unwrap();
        let pw_sealed = pqc_auth::seal_at_rest(
            SESSION_SECRET.as_bytes(),
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            &serde_json::to_vec(&enroll.pw_wrapped_keys).unwrap(),
        )
        .unwrap();
        let rec_sealed = pqc_auth::seal_at_rest(
            SESSION_SECRET.as_bytes(),
            &enroll.user_id,
            pqc_auth::SLOT_RECOVERY,
            &serde_json::to_vec(&enroll.recovery_wrapped_keys).unwrap(),
        )
        .unwrap();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid,
            user_id: enroll.user_id.clone(),
            key_version: 1,
            kdf_json: Some(serde_json::to_string(&enroll.kdf_params).unwrap()),
            recovery_salt_b64: Some(enroll.recovery_salt_b64.clone()),
            auth_pk_b64: Some(enroll.auth_pk_b64.clone()),
            recovery_pk_b64: Some(enroll.recovery_pk_b64.clone()),
            ml_kem_1024_pk_b64: Some(enroll.ml_kem_1024_pk_b64.clone()),
            ml_dsa_87_pk_b64: Some(enroll.ml_dsa_87_pk_b64.clone()),
            pw_wrapped_at_rest: Some(pw_sealed),
            recovery_wrapped_at_rest: Some(rec_sealed),
            keyless: false,
            updated_at: now,
        });
        let (_, tok1) = auth::issue(&mut db, None, uid);
        let sess1 = auth::token_hash(&tok1);
        let fake_secret = auth::derive_fake_salt_secret(None, SESSION_SECRET);
        let pw1 =
            pqc_auth::derive_password_keys("pw-wer4-1", &enroll.user_id, &enroll.kdf_params)
                .unwrap();
        let v1_bundle = pqc_auth::unwrap_and_verify_user_bundle(
            &pw1.key_wrap_key,
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            1,
            &enroll.pw_wrapped_keys,
            &enroll.ml_kem_1024_pk_b64,
            &enroll.ml_dsa_87_pk_b64,
        )
        .unwrap();
        let v1_kem_pk = v1_bundle.ml_kem_1024_public_key();
        let v1_kem_kid = pqc_auth::volume_key_id_hex(&v1_kem_pk);
        let v1_dsa_kid = pqc_auth::volume_key_id_hex(&v1_bundle.ml_dsa_87_public_key());

        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let mk_upd = |target_kem: &[u8],
                      signer: &pqc_auth::UserSecretBundle,
                      epoch: u32,
                      kr: Vec<u8>| {
            let wrap = pqc_auth::wrap_volume_dek_v2(
                lin.as_bytes(),
                epoch,
                dek.as_bytes(),
                target_kem,
                &signer.ml_dsa_87_seed,
            )
            .unwrap();
            abi::remote_volume::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: epoch,
                wraps: vec![abi::remote_volume::StoredDekWrap {
                    recipient_kid_hex: pqc_auth::volume_key_id_hex(target_kem),
                    granter_kid_hex: pqc_auth::volume_key_id_hex(&signer.ml_dsa_87_public_key()),
                    origin_lineage_id: lin,
                    key_epoch: epoch,
                    wrap_json: serde_json::to_string(&wrap).unwrap(),
                }],
                sealed_keyring: kr,
            }
        };

        // 1. B2 guard: user with NO archived `user_pqc_prior_keys` row MUST be rejected (409) in Apply mode!
        let self_apply_upd = mk_upd(&v1_kem_pk, &v1_bundle, 2, vec![]);
        let err_no_prior = prepare_rotation_handoffs_db(
            &db,
            Some(&sess1),
            json!({ "handoffs": [{ "volume_id": "home", "update": self_apply_upd }] }),
        )
        .err()
        .expect("Apply without archived prior key must fail");
        assert_eq!(err_no_prior.status, 409);

        // Prepare v2 identity rotation payload.
        let v2_bundle = pqc_auth::UserSecretBundle::generate().unwrap();
        let v2_kem_pk = v2_bundle.ml_kem_1024_public_key();
        let v2_dsa_pk = v2_bundle.ml_dsa_87_public_key();
        let v2_kem_kid = pqc_auth::volume_key_id_hex(&v2_kem_pk);
        let v2_pw_slot = pqc_auth::wrap_user_bundle(
            &pw1.key_wrap_key,
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            2,
            &v2_bundle,
        )
        .unwrap();
        let rec_key = pqc_auth::parse_recovery_key(&enroll.recovery_key_display).unwrap();
        let rec_salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&enroll.recovery_salt_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let (_, v2_rec_slot) =
            pqc_auth::rewrap_recovery_slot(&rec_key, &enroll.user_id, &rec_salt, 2, &v2_bundle)
                .unwrap();
        let base_v2 = auth::rotate_identity_payload_sha384(
            2,
            &v2_kem_pk,
            &v2_dsa_pk,
            &v2_pw_slot,
            &v2_rec_slot,
        )
        .unwrap();
        let sign_v2 = |db: &mut Db,
                       sess: &str,
                       base: &[u8; 48],
                       inline: &[auth::RotateHandoffDigestItem<'_>],
                       staged: &[auth::StagedHandoffDigest]| {
            let h_sha = auth::rotate_identity_handoffs_sha384(inline).unwrap();
            let s_sha = auth::rotate_identity_staged_digests_sha384(staged).unwrap();
            let bound = auth::bind_rotate_identity_payload_sha384(base, &h_sha, &s_sha);
            let ch = cloud_auth_challenge_db(
                db,
                Some(sess),
                ORIGIN,
                &fake_secret,
                json!({ "purpose": "reauth", "action": "rotate_identity" }),
            );
            let cid = ch.body["challenge_id"].as_str().unwrap().to_owned();
            let nonce = URL_SAFE_NO_PAD
                .decode(ch.body["nonce_b64"].as_str().unwrap())
                .unwrap();
            let sig = pqc_auth::sign_reauth_challenge(
                &pw1.auth_sign_seed,
                ORIGIN,
                &enroll.user_id,
                "rotate_identity",
                &cid,
                &nonce,
                &bound,
            )
            .unwrap();
            let rsig = pqc_auth::sign_rotate_identity_recovery_proof(
                &enroll.recovery_key_display,
                &enroll.user_id,
                &enroll.recovery_salt_b64,
                ORIGIN,
                &cid,
                &nonce,
                &bound,
            )
            .unwrap();
            (
                cid,
                URL_SAFE_NO_PAD.encode(sig),
                URL_SAFE_NO_PAD.encode(rsig),
            )
        };

        let upd_v2_staged = mk_upd(&v2_kem_pk, &v1_bundle, 2, vec![]);
        let staged_hex = auth::rotate_identity_handoff_item_sha384_hex(
            &auth::RotateHandoffDigestItem {
                tenant: None,
                volume_id: "vol-s1",
                update: &upd_v2_staged,
            },
        )
        .unwrap();
        let staged_dig = auth::StagedHandoffDigest {
            tenant: None,
            volume_id: "vol-s1".into(),
            handoff_sha384_hex: staged_hex.clone(),
        };

        // 2. Duplicate (resolved_tenant, volume_id) across inline + staged (None vs "u2201") -> 400!
        let (cid_dup, sig_dup, rsig_dup) = sign_v2(&mut db, &sess1, &base_v2, &[], &[]);
        let r_dup = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess1),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cid_dup,
                "signature_b64": sig_dup,
                "recovery_sig_b64": rsig_dup,
                "new_key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "volume_handoffs": [{ "tenant": format!("u{uid}"), "volume_id": "vol-s1", "update": upd_v2_staged }],
                "staged_handoff_digests": [staged_dig],
            }),
        );
        assert_eq!(r_dup.status, 400);

        // 3. Uppercase handoff_sha384_hex -> 400!
        let (cid_up, sig_up, rsig_up) = sign_v2(&mut db, &sess1, &base_v2, &[], &[]);
        let r_up = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess1),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cid_up,
                "signature_b64": sig_up,
                "recovery_sig_b64": rsig_up,
                "new_key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "staged_handoff_digests": [{
                    "volume_id": "vol-s1",
                    "handoff_sha384_hex": staged_hex.to_uppercase(),
                }],
            }),
        );
        assert_eq!(r_up.status, 400);

        // 4. Tampering/adding `staged_handoff_digests` without re-signing -> 401!
        let (cid_tamp, sig_tamp, rsig_tamp) = sign_v2(&mut db, &sess1, &base_v2, &[], &[]);
        let r_tamp = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess1),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cid_tamp,
                "signature_b64": sig_tamp,
                "recovery_sig_b64": rsig_tamp,
                "new_key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "staged_handoff_digests": [staged_dig],
            }),
        );
        assert_eq!(r_tamp.status, 401);

        // 5. Oversized inline `volume_handoffs` (> 1 MiB outbox row) -> 413 WITHOUT rotating account!
        let mut big_kr_map = cowtree::LineageKeyring::new();
        for ep in 1..=200u32 {
            let d = cowtree::VolumeDek::generate().unwrap();
            big_kr_map.insert(lin, ep, d).unwrap();
        }
        let big_kr = big_kr_map.seal_keyring(lin, 2, &dek).unwrap();
        let big_upd = mk_upd(&v2_kem_pk, &v1_bundle, 2, big_kr);
        let big_count = 35usize;
        let big_ids: Vec<String> = (0..big_count).map(|i| format!("hv-{i}")).collect();
        let big_items: Vec<auth::RotateHandoffDigestItem<'_>> = big_ids
            .iter()
            .map(|vid| auth::RotateHandoffDigestItem {
                tenant: None,
                volume_id: vid,
                update: &big_upd,
            })
            .collect();
        let big_json: Vec<Value> = big_ids
            .iter()
            .map(|vid| json!({ "volume_id": vid, "update": big_upd }))
            .collect();
        let (cid_413, sig_413, rsig_413) = sign_v2(&mut db, &sess1, &base_v2, &big_items, &[]);
        let r_413 = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess1),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cid_413,
                "signature_b64": sig_413,
                "recovery_sig_b64": rsig_413,
                "new_key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "volume_handoffs": big_json,
            }),
        );
        assert_eq!(r_413.status, 413, "body={}", r_413.body);
        assert_eq!(
            db.user_pqc_keys(uid).unwrap().key_version,
            1,
            "413 must NOT mutate user_pqc_keys"
        );

        // 6. Valid PoP-bound `staged_handoff_digests` rotates v1 -> v2 and carries
        //    `expected_staged_handoffs` + `writer_policy` on the outbox command.
        let (cid_ok, sig_ok, rsig_ok) =
            sign_v2(&mut db, &sess1, &base_v2, &[], std::slice::from_ref(&staged_dig));
        let (r_ok, plan_opt) = cloud_auth_rotate_identity_db_with_outbox(
            &mut db,
            Some(&sess1),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cid_ok,
                "signature_b64": sig_ok,
                "recovery_sig_b64": rsig_ok,
                "new_key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v2_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v2_dsa_pk),
                "pw_wrapped_keys": v2_pw_slot,
                "recovery_wrapped_keys": v2_rec_slot,
                "staged_handoff_digests": [staged_dig],
            }),
        );
        assert_eq!(r_ok.status, 200, "body={}", r_ok.body);
        assert!(plan_opt.is_some());
        let rows = crate::tenancy::list_pending_volume_revocations(&db, &format!("u{uid}"), None);
        assert_eq!(rows.len(), 1);
        let outbox_cmd: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&rows[0].payload_json).unwrap();
        assert_eq!(outbox_cmd.expected_staged_handoffs, vec![staged_dig]);
        let wp = outbox_cmd.writer_policy.expect("writer_policy populated");
        assert!(wp.default_policy.caller_can_write);
        assert_eq!(wp.default_policy.writer_recipient_kids, vec![v2_kem_kid.clone()]);

        // 7. Rotate v2 -> v3 so BOTH v1 and v2 are archived, then check prior-key matching:
        let (_, tok2) = auth::issue(&mut db, None, uid);
        let sess2 = auth::token_hash(&tok2);
        let v3_bundle = pqc_auth::UserSecretBundle::generate().unwrap();
        let v3_kem_pk = v3_bundle.ml_kem_1024_public_key();
        let v3_dsa_pk = v3_bundle.ml_dsa_87_public_key();
        let v3_pw_slot = pqc_auth::wrap_user_bundle(
            &pw1.key_wrap_key,
            &enroll.user_id,
            pqc_auth::SLOT_PASSWORD,
            3,
            &v3_bundle,
        )
        .unwrap();
        let (_, v3_rec_slot) =
            pqc_auth::rewrap_recovery_slot(&rec_key, &enroll.user_id, &rec_salt, 3, &v3_bundle)
                .unwrap();
        let base_v3 = auth::rotate_identity_payload_sha384(
            3,
            &v3_kem_pk,
            &v3_dsa_pk,
            &v3_pw_slot,
            &v3_rec_slot,
        )
        .unwrap();
        let (cid_v3, sig_v3, rsig_v3) = sign_v2(&mut db, &sess2, &base_v3, &[], &[]);
        let r_v3 = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess2),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": cid_v3,
                "signature_b64": sig_v3,
                "recovery_sig_b64": rsig_v3,
                "new_key_version": 3,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v3_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v3_dsa_pk),
                "pw_wrapped_keys": v3_pw_slot,
                "recovery_wrapped_keys": v3_rec_slot,
            }),
        );
        assert_eq!(r_v3.status, 200);
        let (_, tok3) = auth::issue(&mut db, None, uid);
        let sess3 = auth::token_hash(&tok3);

        // Apply signed by v1 DSA with prior_key_version=None resolves ONLY v1_kem_kid (not v2).
        let upd_v3_from_v1 = mk_upd(&v3_kem_pk, &v1_bundle, 2, vec![]);
        let Ok(prep_v1) = prepare_rotation_handoffs_db(
            &db,
            Some(&sess3),
            json!({ "handoffs": [{ "volume_id": "home", "update": upd_v3_from_v1 }] }),
        ) else {
            panic!("Apply signed by v1 DSA key must succeed");
        };
        assert_eq!(prep_v1.commands[0].old_recipient_kids, vec![v1_kem_kid]);
        assert_ne!(v1_dsa_kid, pqc_auth::volume_key_id_hex(&v2_dsa_pk));

        // Apply signed by v1 DSA with mismatched prior_key_version=2 -> 403!
        let err_mismatch_ver = prepare_rotation_handoffs_db(
            &db,
            Some(&sess3),
            json!({
                "prior_key_version": 2,
                "handoffs": [{ "volume_id": "home", "update": upd_v3_from_v1 }],
            }),
        )
        .err()
        .unwrap();
        assert_eq!(err_mismatch_ver.status, 403);

        // Pre-staging signed by archived rotated-out v1 DSA key -> 403!
        let v4_bundle = pqc_auth::UserSecretBundle::generate().unwrap();
        let upd_v4_bad_signer = mk_upd(&v4_bundle.ml_kem_1024_public_key(), &v1_bundle, 2, vec![]);
        let err_stage_old = prepare_rotation_handoffs_db(
            &db,
            Some(&sess3),
            json!({ "handoffs": [{ "volume_id": "home", "update": upd_v4_bad_signer }] }),
        )
        .err()
        .unwrap();
        assert_eq!(err_stage_old.status, 403);
    }

    #[test]
    fn registration_mode_parsing_fails_closed() {
        assert_eq!(parse_registration_mode(None), RegistrationMode::Closed);
        assert_eq!(parse_registration_mode(Some("")), RegistrationMode::Closed);
        assert_eq!(parse_registration_mode(Some("   \t\n")), RegistrationMode::Closed);
        assert_eq!(parse_registration_mode(Some("open")), RegistrationMode::Open);
        assert_eq!(parse_registration_mode(Some("OPEN ")), RegistrationMode::Open);
        assert_eq!(parse_registration_mode(Some("  OpEn\t")), RegistrationMode::Open);
        assert_eq!(parse_registration_mode(Some("invite")), RegistrationMode::Invite);
        assert_eq!(parse_registration_mode(Some(" INVITE\n")), RegistrationMode::Invite);
        assert_eq!(parse_registration_mode(Some("closed")), RegistrationMode::Closed);
        assert_eq!(parse_registration_mode(Some(" CLOSED ")), RegistrationMode::Closed);
        for invalid in ["garbage", "true", "1", "enabled", "open-beta", "invites", "off"] {
            assert_eq!(
                parse_registration_mode(Some(invalid)),
                RegistrationMode::Closed,
                "unrecognized REGISTRATION_MODE {invalid:?} must fail closed"
            );
        }

        assert_eq!(RegistrationMode::Open.as_str(), "open");
        assert!(RegistrationMode::Open.enabled());
        assert_eq!(RegistrationMode::Invite.as_str(), "invite");
        assert!(!RegistrationMode::Invite.enabled());
        assert_eq!(RegistrationMode::Closed.as_str(), "closed");
        assert!(!RegistrationMode::Closed.enabled());
    }

    #[test]
    fn cloud_auth_status_exposes_registration_mode_signed_out_and_signed_in() {
        let mut db = setup_db();
        let (_, root_token) = auth::issue(&mut db, None, 0);
        let root_sess = auth::token_hash(&root_token);

        for (mode, expected_mode, expected_enabled) in [
            (RegistrationMode::Closed, "closed", false),
            (RegistrationMode::Invite, "invite", false),
            (RegistrationMode::Open, "open", true),
        ] {
            let signed_out = cloud_auth_status_db(&mut db, None, SESSION_SECRET, mode);
            assert_eq!(signed_out.status, 200);
            assert_eq!(signed_out.body["signed_in"], json!(false));
            assert_eq!(signed_out.body["registration_mode"], json!(expected_mode));
            assert_eq!(signed_out.body["registration_enabled"], json!(expected_enabled));

            let signed_in = cloud_auth_status_db(&mut db, Some(&root_sess), SESSION_SECRET, mode);
            assert_eq!(signed_in.status, 200);
            assert_eq!(signed_in.body["signed_in"], json!(true));
            assert_eq!(signed_in.body["cloud_user"], json!("root"));
            assert_eq!(signed_in.body["registration_mode"], json!(expected_mode));
            assert_eq!(signed_in.body["registration_enabled"], json!(expected_enabled));
        }
    }

    #[test]
    fn cloud_auth_status_exposes_recovery_pk_only_when_enrolled() {
        let mut db = setup_db();

        // 1. Signed-out session: recovery_pk_b64 is null.
        let signed_out = cloud_auth_status_db(&mut db, None, SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(signed_out.status, 200);
        assert_eq!(signed_out.body["signed_in"], json!(false));
        assert!(signed_out.body["recovery_pk_b64"].is_null());

        // 2. Signed-in keyless account (unbootstrapped root): recovery_pk_b64 is null.
        let (_, root_token) = auth::issue(&mut db, None, 0);
        let root_sess = auth::token_hash(&root_token);
        let keyless = cloud_auth_status_db(&mut db, Some(&root_sess), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(keyless.status, 200);
        assert_eq!(keyless.body["signed_in"], json!(true));
        assert_eq!(keyless.body["keyless"], json!(true));
        assert!(keyless.body["recovery_pk_b64"].is_null());

        // 3. Signed-in PQC-enrolled account: recovery_pk_b64 matches enrolled ML-DSA-87 key.
        let user_id = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &user_id,
            "rec-pk-test-pw",
            test_kdf([0xE3; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Open,
            json!({
                "username": "recpkuser",
                "user_id": user_id,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let uid = db.user("recpkuser").expect("registered user exists").id;
        let (_, user_token) = auth::issue(&mut db, None, uid);
        let user_sess = auth::token_hash(&user_token);
        let enrolled_status = cloud_auth_status_db(&mut db, Some(&user_sess), SESSION_SECRET, RegistrationMode::Closed);
        assert_eq!(enrolled_status.status, 200);
        assert_eq!(enrolled_status.body["signed_in"], json!(true));
        assert_eq!(enrolled_status.body["keyless"], json!(false));
        assert_eq!(enrolled_status.body["recovery_pk_b64"], json!(enroll.recovery_pk_b64));
    }

    #[test]
    fn cloud_auth_register_enforces_registration_mode() {
        let mut db = setup_db();
        let user_id = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &user_id,
            "gate-pw-1",
            test_kdf([0xD1; 32]),
        )
        .unwrap();
        let payload = json!({
            "username": "gateuser",
            "user_id": user_id,
            "kdf": enroll.kdf_params,
            "recovery_salt_b64": enroll.recovery_salt_b64,
            "auth_pk_b64": enroll.auth_pk_b64,
            "recovery_pk_b64": enroll.recovery_pk_b64,
            "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
            "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
            "pw_wrapped_keys": enroll.pw_wrapped_keys,
            "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
        });

        let closed = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Closed,
            payload.clone(),
        );
        assert_eq!(closed.status, 403);
        assert!(!closed.commit);
        assert_eq!(
            closed.body["error"],
            json!("Account registration is currently disabled")
        );
        assert!(db.user("gateuser").is_none());

        let closed_empty = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Closed,
            json!({}),
        );
        assert_eq!(closed_empty.status, 403);
        assert_eq!(
            closed_empty.body["error"],
            json!("Account registration is currently disabled")
        );

        let invite = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Invite,
            payload.clone(),
        );
        assert_eq!(invite.status, 403);
        assert!(!invite.commit);
        assert_eq!(
            invite.body["error"],
            json!("Account registration requires an invitation")
        );
        assert!(db.user("gateuser").is_none());

        let open = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Open,
            payload,
        );
        assert_eq!(open.status, 201);
        assert!(open.commit);
        assert_eq!(open.body["cloud_user"], json!("gateuser"));
        assert!(db.user("gateuser").is_some());
    }

    #[test]
    fn cloud_auth_register_blocks_reserved_usernames() {
        let mut db = setup_db();
        let reserved_exact = [
            "root",
            "admin",
            "administrator",
            "system",
            "sysadmin",
            "operator",
            "official",
            "support",
            "security",
            "guest",
            "nobody",
        ];
        let reserved_prefix = ["root-ops", "root-1", "root-test"];

        for name in reserved_exact.iter().chain(reserved_prefix.iter()) {
            assert!(
                is_reserved_cloud_username(name),
                "{name:?} must be classified as reserved"
            );
            assert!(
                is_reserved_cloud_username(&format!("  {} \t", name.to_ascii_uppercase())),
                "trimmed case-insensitive variant of {name:?} must be classified as reserved"
            );
        }
        assert!(is_reserved_cloud_username("root-"));
        for allowed in ["alice", "rooter", "admin1", "my-root", "guests", "root_ops"] {
            assert!(
                !is_reserved_cloud_username(allowed),
                "{allowed:?} must NOT be classified as reserved"
            );
        }

        let probe_uid = auth::new_user_id();
        let probe_enroll = pqc_auth::generate_enrollment_with_params(
            &probe_uid,
            "reserved-probe-pw",
            test_kdf([0xD2; 32]),
        )
        .unwrap();
        let make_body = |username: &str, uid: &str, enroll: &pqc_auth::EnrollmentOutput| {
            json!({
                "username": username,
                "user_id": uid,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            })
        };

        // Format validation runs before reserved check (uppercase / padded names return 400).
        for malformed in ["Admin", " admin ", "ROOT-ops"] {
            let r = cloud_auth_register_db(
                &mut db,
                None,
                SESSION_SECRET,
                true,
                make_body(malformed, &probe_uid, &probe_enroll),
            );
            assert_eq!(r.status, 400, "malformed name {malformed:?} must fail 400");
        }

        // Every reserved exact name and `root-*` name is rejected with 403 even when Open.
        for name in reserved_exact.iter().chain(reserved_prefix.iter()) {
            let r = cloud_auth_register_db_with_mode(
                &mut db,
                None,
                SESSION_SECRET,
                true,
                RegistrationMode::Open,
                make_body(name, &probe_uid, &probe_enroll),
            );
            assert_eq!(r.status, 403, "reserved username {name:?} must fail 403");
            assert!(!r.commit);
            assert_eq!(r.body["error"], json!("Username is reserved"));
            if *name != "root" && *name != "guest" {
                assert!(
                    db.user(name).is_none(),
                    "reserved username {name:?} must not be persisted"
                );
            }
        }

        // Non-reserved similar names (`alice`, `rooter`, `admin1`) succeed when Open.
        for (idx, allowed) in ["alice", "rooter", "admin1"].iter().enumerate() {
            let uid = auth::new_user_id();
            let enroll = pqc_auth::generate_enrollment_with_params(
                &uid,
                &format!("allowed-pw-{idx}"),
                test_kdf([0xD3 + idx as u8; 32]),
            )
            .unwrap();
            let r = cloud_auth_register_db_with_mode(
                &mut db,
                None,
                SESSION_SECRET,
                true,
                RegistrationMode::Open,
                make_body(allowed, &uid, &enroll),
            );
            assert_eq!(
                r.status, 201,
                "allowed username {allowed:?} must succeed: {:?}",
                r.body
            );
            assert_eq!(r.body["cloud_user"], json!(allowed));
            assert!(db.user(allowed).is_some());
        }
    }

    #[test]
    fn non_wheel_user_self_registration_personal_workspace_and_pqc_sudo_step_up() {
        let mut db = setup_db();
        let uid_str = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &uid_str,
            "peer-password-1",
            test_kdf([0xE1; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Open,
            json!({
                "username": "peeruser",
                "user_id": uid_str,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let user = db.user("peeruser").unwrap();
        // Zero org:default membership; isolated personal workspace only.
        assert!(crate::tenancy::member_role(&db, abi::sysroot::DEFAULT_ORG_ID, user.id).is_none());
        let personal_id = os_cloud_iam::tenancy::personal_org_id(user.id);
        assert_eq!(
            crate::tenancy::member_role(&db, &personal_id, user.id),
            Some(abi::sysroot::OrgRole::Owner)
        );
        let (_, tok) = auth::issue(&mut db, None, user.id);
        let sess_key = auth::token_hash(&tok);
        let fake_secret = [0x55u8; 32];
        let ch = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "sudo" }),
        );
        assert_eq!(ch.status, 200);
        let ch_id = ch.body["challenge_id"].as_str().unwrap().to_owned();
        let nonce = URL_SAFE_NO_PAD
            .decode(ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let pw = pqc_auth::derive_password_keys("peer-password-1", &uid_str, &enroll.kdf_params)
            .unwrap();
        let sig = pqc_auth::sign_reauth_challenge(
            &pw.auth_sign_seed,
            ORIGIN,
            &uid_str,
            "sudo",
            &ch_id,
            &nonce,
            &pqc_auth::sha384(b""),
        )
        .unwrap();
        let sudo = cloud_auth_sudo_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            json!({
                "challenge_id": ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(sig),
            }),
        );
        assert_eq!(sudo.status, 200, "any non-wheel PQC user may step-up reauth");
        assert_eq!(sudo.body["sudo_active"], json!(true));
        let elevated_id = auth::elevated(&db, Some(&sess_key), true).unwrap();
        assert_eq!(
            elevated_id.id, user.id,
            "self step-up reauth must NOT escalate to root (uid 0)"
        );
    }

    #[test]
    fn phase2_sole_owner_identity_rotation_publisher_key_handoff_and_approved_kids() {
        let mut db = setup_db();
        let fake_secret = [0x66u8; 32];
        let uid_str = auth::new_user_id();
        let (enroll, old_bundle) = pqc_auth::generate_enrollment_with_params_and_bundle(
            &uid_str,
            "pw-initial-1",
            test_kdf([0xE2; 32]),
        )
        .unwrap();
        let reg = cloud_auth_register_db_with_mode(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            RegistrationMode::Open,
            json!({
                "username": "pubowner",
                "user_id": uid_str,
                "kdf": enroll.kdf_params,
                "recovery_salt_b64": enroll.recovery_salt_b64,
                "auth_pk_b64": enroll.auth_pk_b64,
                "recovery_pk_b64": enroll.recovery_pk_b64,
                "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
                "pw_wrapped_keys": enroll.pw_wrapped_keys,
                "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
            }),
        );
        assert_eq!(reg.status, 201);
        let user = db.user("pubowner").unwrap();
        let pw_keys =
            pqc_auth::derive_password_keys("pw-initial-1", &uid_str, &enroll.kdf_params).unwrap();
        let rec_key = pqc_auth::parse_recovery_key(&enroll.recovery_key_display).unwrap();
        let rec_salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&enroll.recovery_salt_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let (_, sess_tok) = auth::issue(&mut db, None, user.id);
        let sess_key = auth::token_hash(&sess_tok);

        let old_kem_pk = old_bundle.ml_kem_1024_public_key();
        let old_kem_kid = pqc_auth::volume_key_id_hex(&old_kem_pk);
        let caller = crate::tenancy::ApiCaller {
            uid: user.id,
            username: "pubowner".into(),
            sa_principal: None,
            session_key: Some(sess_key.clone()),
            scope: None,
            cred: None,
        };
        assert_eq!(
            crate::tenancy::create_org_db(
                &mut db,
                &caller,
                os_cloud_iam::tenancy::CreateOrgReq {
                    slug: "solopub".into(),
                    display_name: "Solo Pub".into(),
                },
                Some(16),
            )
            .status,
            201
        );

        let pub_bundle = pqc_auth::publisher_key::PublisherKeyBundle {
            ml_dsa_87_seed: [0x61; 32],
            slh_dsa_sk_seed: [0x62; 32],
            slh_dsa_sk_prf: [0x63; 32],
            slh_dsa_pk_seed: [0x64; 32],
        };
        let pub_pks = pub_bundle.public_keys();
        let pk_id = "pk:solopub:rel";
        let w1_raw = pqc_auth::publisher_key::wrap_publisher_key_v1(
            pk_id,
            "org:solopub",
            1,
            &pub_bundle,
            &old_kem_pk,
            &old_bundle.ml_dsa_87_seed,
        )
        .unwrap();
        let w1: crate::tenancy::publisher_keys::PublisherKeyWrapV1 =
            serde_json::from_str(&serde_json::to_string(&w1_raw).unwrap()).unwrap();
        assert_eq!(
            crate::tenancy::publisher_keys::create_publisher_key_db(
                &mut db,
                &caller,
                "solopub",
                crate::tenancy::publisher_keys::CreatePublisherKeyReq {
                    publisher_key_id: Some(pk_id.into()),
                    slug: "rel".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&pub_pks.ml_dsa_87_pk),
                    slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&pub_pks.slh_dsa_sha2_256s_pk),
                    dsa_kid_hex: Some(pub_pks.dsa_kid_hex.clone()),
                    slh_kid_hex: Some(pub_pks.slh_kid_hex.clone()),
                    key_version: Some(1),
                    wraps: vec![w1],
                },
            )
            .status,
            201
        );
        // Simulate prior owner departure flagging `rotation_required = 1`!
        crate::tenancy::publisher_keys::flag_org_wrapped_keys_rotation_required(
            &mut db,
            "org:solopub",
        );

        // `assemble_rotation_volumes_response` includes `publisher_keys[]` with `my_wrap`, `owners`, `granters`.
        let rot_inv = assemble_rotation_volumes_response(
            &db,
            user.id,
            &format!("u{}", user.id),
            &old_kem_kid,
            vec![],
        );
        assert_eq!(rot_inv.status, 200);
        let pks = rot_inv.body["publisher_keys"].as_array().unwrap();
        assert_eq!(pks.len(), 1);
        assert_eq!(pks[0]["id"], json!(pk_id));
        assert_eq!(pks[0]["owner_id"], json!("org:solopub"));
        assert_eq!(pks[0]["key_version"], json!(1));
        assert_eq!(pks[0]["rotation_required"], json!(true));
        assert!(pks[0]["my_wrap"].is_object());
        assert_eq!(pks[0]["owners"].as_array().unwrap().len(), 1);
        assert!(!pks[0]["granters"].as_array().unwrap().is_empty());

        // Rotate sole owner's identity v1 -> v2 with inline `publisher_key_rewraps` signed by outgoing key.
        let new_bundle = pqc_auth::UserSecretBundle {
            ml_kem_1024_seed: [0x71; 64],
            ml_dsa_87_seed: [0x72; 32],
        };
        let new_kem_pk = new_bundle.ml_kem_1024_public_key();
        let new_dsa_pk = new_bundle.ml_dsa_87_public_key();
        let new_kem_kid = pqc_auth::volume_key_id_hex(&new_kem_pk);
        let pw_slot = pqc_auth::wrap_user_bundle(
            &pw_keys.key_wrap_key,
            &uid_str,
            pqc_auth::SLOT_PASSWORD,
            2,
            &new_bundle,
        )
        .unwrap();
        let (_, rec_slot) =
            pqc_auth::rewrap_recovery_slot(&rec_key, &uid_str, &rec_salt, 2, &new_bundle).unwrap();
        let base_h = auth::rotate_identity_payload_sha384(
            2,
            &new_kem_pk,
            &new_dsa_pk,
            &pw_slot,
            &rec_slot,
        )
        .unwrap();
        let empty_h = auth::rotate_identity_handoffs_sha384(&[]).unwrap();
        let empty_s = auth::rotate_identity_staged_digests_sha384(&[]).unwrap();
        let bound_h = auth::bind_rotate_identity_payload_sha384(&base_h, &empty_h, &empty_s);

        let ch = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "rotate_identity" }),
        );
        let ch_id = ch.body["challenge_id"].as_str().unwrap().to_owned();
        let ch_nonce = URL_SAFE_NO_PAD
            .decode(ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let reauth_sig = pqc_auth::sign_reauth_challenge(
            &pw_keys.auth_sign_seed,
            ORIGIN,
            &uid_str,
            "rotate_identity",
            &ch_id,
            &ch_nonce,
            &bound_h,
        )
        .unwrap();
        let rec_sig = pqc_auth::sign_rotate_identity_recovery_proof(
            &enroll.recovery_key_display,
            &uid_str,
            &enroll.recovery_salt_b64,
            ORIGIN,
            &ch_id,
            &ch_nonce,
            &bound_h,
        )
        .unwrap();
        let w2_raw = pqc_auth::publisher_key::wrap_publisher_key_v1(
            pk_id,
            "org:solopub",
            2,
            &pub_bundle,
            &new_kem_pk,
            &old_bundle.ml_dsa_87_seed,
        )
        .unwrap();
        let rot_reply = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(reauth_sig),
                "recovery_sig_b64": URL_SAFE_NO_PAD.encode(rec_sig),
                "new_key_version": 2,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": pw_slot,
                "recovery_wrapped_keys": rec_slot,
                "publisher_key_rewraps": [{
                    "publisher_key_id": pk_id,
                    "key_version": 1,
                    "new_key_version": 2,
                    "wraps": [w2_raw],
                }],
            }),
        );
        assert_eq!(rot_reply.status, 200, "rotate failed: {:?}", rot_reply.body);
        assert_eq!(rot_reply.body["publisher_keys_rewrapped"], json!(1));

        // Publisher key bumped to v2 with new-KEM wrap AND preserved `rotation_required == true`!
        let listed = crate::tenancy::publisher_keys::list_publisher_keys_db(&db, &caller, "solopub");
        let pk_after = &listed.body["publisher_keys"][0];
        assert_eq!(pk_after["key_version"], json!(2));
        assert_eq!(
            pk_after["rotation_required"],
            json!(true),
            "identity-rotation rewrap must NEVER clear rotation_required"
        );
        assert_eq!(
            pk_after["my_wrap"]["recipient_kem_kid_hex"],
            json!(new_kem_kid)
        );
        assert!(pk_after.get("my_wrap_stale").is_none());

        // Now rotate v2 -> v3 WITHOUT inline rewrap: old wrap is stale (`my_wrap` omitted,
        // `my_wrap_stale: true`), archived prior key v2 is retained, and `rotation-handoffs` recovers it!
        let (_, sess2_tok) = auth::issue(&mut db, None, user.id);
        let sess2_key = auth::token_hash(&sess2_tok);
        let v3_bundle = pqc_auth::UserSecretBundle {
            ml_kem_1024_seed: [0x81; 64],
            ml_dsa_87_seed: [0x82; 32],
        };
        let v3_kem_pk = v3_bundle.ml_kem_1024_public_key();
        let v3_dsa_pk = v3_bundle.ml_dsa_87_public_key();
        let v3_kem_kid = pqc_auth::volume_key_id_hex(&v3_kem_pk);
        let pw_slot3 = pqc_auth::wrap_user_bundle(
            &pw_keys.key_wrap_key,
            &uid_str,
            pqc_auth::SLOT_PASSWORD,
            3,
            &v3_bundle,
        )
        .unwrap();
        let (_, rec_slot3) =
            pqc_auth::rewrap_recovery_slot(&rec_key, &uid_str, &rec_salt, 3, &v3_bundle).unwrap();
        let base_h3 = auth::rotate_identity_payload_sha384(
            3,
            &v3_kem_pk,
            &v3_dsa_pk,
            &pw_slot3,
            &rec_slot3,
        )
        .unwrap();
        let bound_h3 = auth::bind_rotate_identity_payload_sha384(&base_h3, &empty_h, &empty_s);
        let ch3 = cloud_auth_challenge_db(
            &mut db,
            Some(&sess2_key),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "rotate_identity" }),
        );
        let ch3_id = ch3.body["challenge_id"].as_str().unwrap().to_owned();
        let ch3_nonce = URL_SAFE_NO_PAD
            .decode(ch3.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let reauth_sig3 = pqc_auth::sign_reauth_challenge(
            &pw_keys.auth_sign_seed,
            ORIGIN,
            &uid_str,
            "rotate_identity",
            &ch3_id,
            &ch3_nonce,
            &bound_h3,
        )
        .unwrap();
        let rec_sig3 = pqc_auth::sign_rotate_identity_recovery_proof(
            &enroll.recovery_key_display,
            &uid_str,
            &enroll.recovery_salt_b64,
            ORIGIN,
            &ch3_id,
            &ch3_nonce,
            &bound_h3,
        )
        .unwrap();
        assert_eq!(
            cloud_auth_rotate_identity_db(
                &mut db,
                Some(&sess2_key),
                ORIGIN,
                SESSION_SECRET,
                true,
                json!({
                    "challenge_id": ch3_id,
                    "signature_b64": URL_SAFE_NO_PAD.encode(reauth_sig3),
                    "recovery_sig_b64": URL_SAFE_NO_PAD.encode(rec_sig3),
                    "new_key_version": 3,
                    "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&v3_kem_pk),
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&v3_dsa_pk),
                    "pw_wrapped_keys": pw_slot3,
                    "recovery_wrapped_keys": rec_slot3,
                }),
            )
            .status,
            200
        );
        let listed_stale =
            crate::tenancy::publisher_keys::list_publisher_keys_db(&db, &caller, "solopub");
        let pk_stale = &listed_stale.body["publisher_keys"][0];
        assert!(pk_stale.get("my_wrap").is_none());
        assert_eq!(pk_stale["my_wrap_stale"], json!(true));
        // Prior key v2 MUST stay retained while active publisher key wrap targets v2 KEM!
        assert!(reconcile_prior_key_retention_db(
            &mut db,
            user.id,
            2,
            &[],
            true,
            true,
            false
        ));
        // Recover via `prepare_rotation_handoffs_db` signed with incoming v3 ML-DSA-87 key.
        let (_, sess3_tok) = auth::issue(&mut db, None, user.id);
        let sess3_key = auth::token_hash(&sess3_tok);
        let w3_raw = pqc_auth::publisher_key::wrap_publisher_key_v1(
            pk_id,
            "org:solopub",
            3,
            &pub_bundle,
            &v3_kem_pk,
            &v3_bundle.ml_dsa_87_seed,
        )
        .unwrap();
        let Ok(prep) = prepare_rotation_handoffs_db(
            &db,
            Some(&sess3_key),
            json!({
                "prior_key_version": 2,
                "publisher_key_rewraps": [{
                    "publisher_key_id": pk_id,
                    "key_version": 2,
                    "new_key_version": 3,
                    "wraps": [w3_raw],
                }],
            }),
        ) else {
            panic!("recovery handoff must validate");
        };
        assert_eq!(
            crate::tenancy::publisher_keys::apply_publisher_key_rewraps(
                &mut db,
                prep.uid,
                &prep.caller_username,
                prep.publisher_key_rewraps,
            ),
            1
        );
        let listed_rec =
            crate::tenancy::publisher_keys::list_publisher_keys_db(&db, &caller, "solopub");
        assert_eq!(
            listed_rec.body["publisher_keys"][0]["my_wrap"]["recipient_kem_kid_hex"],
            json!(v3_kem_kid)
        );
        assert_eq!(
            listed_rec.body["publisher_keys"][0]["rotation_required"],
            json!(true)
        );
        // Once rewrapped, prior key v2 can be cleanly pruned!
        assert!(!reconcile_prior_key_retention_db(
            &mut db,
            user.id,
            2,
            &[],
            true,
            true,
            false
        ));
    }

    #[test]
    fn r3_h5_manual_prior_key_delete_fails_closed_on_malformed_wrap_and_secondary_pwrite_caller() {
        let mut db = Db::test_authority();
        let uid = 2901u32;
        crate::test_sql::user(&mut db, uid, "r3_user");
        let now = auth::now();
        let old_kem_kid = "a".repeat(96);
        crate::store::archive_user_pqc_prior_key(
            &mut db,
            &crate::store::UserPqcPriorKey {
                uid,
                key_version: 1,
                ml_kem_1024_pk_b64: "kem".into(),
                ml_dsa_87_pk_b64: "dsa".into(),
                pw_wrapped_at_rest: None,
                recovery_wrapped_at_rest: None,
                kem_kid_hex: old_kem_kid.clone(),
                dsa_kid_hex: "b".repeat(96),
                rotated_at: now,
            },
        );
        db.run(
            "INSERT INTO publisher_keys(id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, created_by, created_at) \
             VALUES('pk:r3org:rel', 'org', 'org:r3org', 'rel', 'wrapped', 'd', ?, 's', ?, 1, 'active', 0, ?, ?)",
            vec![
                crate::db::text(&"c".repeat(96)),
                crate::db::text(&"d".repeat(96)),
                crate::db::int(uid),
                crate::db::int(now),
            ],
        );
        db.run(
            "INSERT INTO publisher_key_wraps(owner_id, publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json, created_at) \
             VALUES('org:r3org', 'pk:r3org:rel', 1, ?, ?, ?, '{malformed-json', ?)",
            vec![
                crate::db::int(uid),
                crate::db::text(&old_kem_kid),
                crate::db::text(&"e".repeat(96)),
                crate::db::int(now),
            ],
        );
        // H5: Manual non-force delete MUST fail closed with 409 and keep the prior key on malformed wrap JSON.
        let blocked = finalize_prior_key_delete_db(&mut db, uid, 1, false);
        assert_eq!(blocked.status, 409);
        assert_eq!(blocked.body["pending_publisher_keys"], json!(["pk:r3org:rel"]));
        assert!(crate::store::get_user_pqc_prior_key(&db, uid, 1).is_some());
        // Explicit ?force=1 still allows operator override.
        assert_eq!(finalize_prior_key_delete_db(&mut db, uid, 1, true).status, 200);
        assert!(crate::store::get_user_pqc_prior_key(&db, uid, 1).is_none());

        // B3: PAT checked helper rejects mismatched expected_uid with 409 cloud_session_changed
        // while keeping 403 precedence for X-Process-Token.
        let (_, tok) = auth::issue(&mut db, None, uid);
        let sk = auth::token_hash(&tok);
        let pat_mismatch = pat_list_reply_checked(&db, None, None, Some(&sk), Some(uid + 1));
        assert_eq!(pat_mismatch.status, 409);
        assert_eq!(pat_mismatch.body, json!({ "error": "cloud_session_changed" }));
        assert_eq!(
            pat_list_reply_checked(&db, Some("proc-tok"), None, Some(&sk), Some(uid + 1)).status,
            403
        );
        assert_eq!(
            pat_list_reply_checked(&db, None, None, Some(&sk), Some(uid)).status,
            200
        );

        // H7: Malformed rotate-identity consumes challenge_id cleanly without cloning body.
        db.run(
            "INSERT INTO auth_challenges(challenge_id, username, user_id, purpose, action, origin, nonce_b64, expires_at) \
             VALUES('ch-r3-1', 'r3_user', 'u-r3', 'reauth', 'rotate_identity', 'https://os.test', 'nonce', ?)",
            vec![crate::db::int(now + 120)],
        );
        let bad_rot = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sk),
            "https://os.test",
            "secret",
            true,
            json!({ "challenge_id": "ch-r3-1", "invalid": true }),
        );
        assert_eq!(bad_rot.status, 400);
        assert!(bad_rot.commit, "consumed challenge must commit");
        assert!(db.consume_auth_challenge("ch-r3-1", now).is_none());

        // R2-2 / H1: resolve_pwrite_caller works on secondary DO, rejects RO with EROFS,
        // rejects cross-DO / un-authorized secondary calls with EACCES, rejects stale
        // `sysroot_generation` / `sysroot_claim_generation` with ESTALE, and accepts local JOBS token.
        let mut sec_db = Db::test_authority();
        let sr_id = "sr:personal-2901:default:uploads";
        let sec_gen = "0123456789abcdef0123456789abcdef";
        sec_db.set_meta("sysroot_id", sr_id);
        sec_db.set_meta("sysroot_generation", sec_gen);
        sec_db.set_meta("sysroot_claim_generation", "1");
        let rw_grant = crate::tenancy::AuthorizedSysroot {
            sysroot_id: sr_id.into(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
            generation: sec_gen.into(),
            read_only: false,
            root_squashed: false,
            credential: None,
            uid: 102_901,
            gid: 102_901,
            groups: vec![102_901],
            ns: format!("session.{sk}"),
            cloud_uid: Some(2901),
            sa_principal: None,
        };
        assert_eq!(
            resolve_pwrite_caller(&mut sec_db, None, None, None, None, Some(&sk), None, None)
                .err()
                .map(|e| e.errno),
            Some(abi::Errno::EACCES)
        );
        assert_eq!(
            resolve_pwrite_caller(
                &mut db,
                Some(rw_grant.clone()),
                Some(1),
                None,
                None,
                Some(&sk),
                None,
                None
            )
            .err()
            .map(|e| e.errno),
            Some(abi::Errno::EACCES)
        );
        // Stale or missing claim_generation / sysroot_generation must return ESTALE.
        assert_eq!(
            resolve_pwrite_caller(
                &mut sec_db,
                Some(rw_grant.clone()),
                None,
                None,
                None,
                Some(&sk),
                None,
                None
            )
            .err()
            .map(|e| e.errno),
            Some(abi::Errno::ESTALE)
        );
        assert_eq!(
            resolve_pwrite_caller(
                &mut sec_db,
                Some(rw_grant.clone()),
                Some(2),
                None,
                None,
                Some(&sk),
                None,
                None
            )
            .err()
            .map(|e| e.errno),
            Some(abi::Errno::ESTALE)
        );
        let mut stale_gen_grant = rw_grant.clone();
        stale_gen_grant.generation = "fedcba9876543210fedcba9876543210".into();
        assert_eq!(
            resolve_pwrite_caller(
                &mut sec_db,
                Some(stale_gen_grant),
                Some(1),
                None,
                None,
                Some(&sk),
                None,
                None
            )
            .err()
            .map(|e| e.errno),
            Some(abi::Errno::ESTALE)
        );
        let mut ro_grant = rw_grant.clone();
        ro_grant.read_only = true;
        assert_eq!(
            resolve_pwrite_caller(
                &mut sec_db,
                Some(ro_grant),
                Some(1),
                None,
                None,
                Some(&sk),
                None,
                None
            )
            .err()
            .map(|e| e.errno),
            Some(abi::Errno::EROFS)
        );
        let (_, who, sid) = resolve_pwrite_caller(
            &mut sec_db,
            Some(rw_grant.clone()),
            Some(1),
            None,
            None,
            Some(&sk),
            None,
            None,
        )
        .expect("secondary rw cookie caller");
        assert_eq!(who.id, 102_901);
        assert_eq!(sid, sk);
        let job_tok = "r3-job-token";
        sec_db.job_credential(
            "job-r3",
            &auth::token_hash(job_tok),
            &who,
            0o022,
            now,
        );
        let (job_row, _, _) = resolve_pwrite_caller(
            &mut sec_db,
            Some(rw_grant.clone()),
            Some(1),
            Some(job_tok),
            None,
            None,
            None,
            None,
        )
        .expect("secondary job caller");
        assert_eq!(job_row.and_then(|c| c.job()).as_deref(), Some("job-r3"));
        // Post-await claim recreation bumps `sysroot_claim_generation` -> ESTALE.
        sec_db.set_meta("sysroot_claim_generation", "2");
        assert_eq!(
            resolve_pwrite_caller(
                &mut sec_db,
                Some(rw_grant.clone()),
                Some(1),
                None,
                None,
                Some(&sk),
                None,
                None
            )
            .err()
            .map(|e| e.errno),
            Some(abi::Errno::ESTALE)
        );
        // `read_path_with_auth` also rejects stale claim_generation on secondary DO.
        let stale_read = read_path_with_auth(
            &mut sec_db,
            "/file.txt",
            Some(sr_id),
            Some(rw_grant),
            Some(1),
            None,
            None,
            Some(&sk),
            None,
            None,
        );
        assert_eq!(stale_read.body["errno"], "ESTALE");
    }
}
