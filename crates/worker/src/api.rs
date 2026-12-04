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
    fn keep(mut self) -> Self {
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

fn in_srv(path: &str) -> bool {
    path == "/srv" || path.starts_with("/srv/")
}

fn read_path(
    db: &mut Db,
    path: &str,
    token: Option<&str>,
    instance: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    release: Option<&str>,
) -> Reply {
    let public = in_srv(path);
    let device = token.and_then(|_| crate::creds::Credential::remote_device_driver(path));
    let (row, who) = if public || device.is_some() {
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
        (row, who)
    } else {
        let grant = match crate::tenancy::authorize_sysroot(
            db,
            abi::sysroot::DEFAULT_SYSROOT_ID,
            token,
            instance,
            key,
            guest,
        ) {
            Ok(g) => g,
            Err(e) => return errno_reply(&e.into()),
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
        (grant.credential, who)
    };
    // /proc's files are written as they are read; /proc/self/fd/N names what the
    // descriptor has open.
    let sid = crate::creds::sid_of(db, key, guest, row.as_ref());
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
    let guest_access = (public || device.is_some()) && is_guest_id(who.id);
    let real = match db.physical(&who, &path, true) {
        Ok(real) => real,
        Err(message) => return access_error(&message, guest_access),
    };
    if public && !in_srv(&real) {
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
    if (public && (node.is_device() || node.link.is_some()))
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
    let chunks: Vec<_> = db
        .chunks(&id)
        .into_iter()
        .map(|c| json!([c.idx, c.key]))
        .collect();
    Reply::ok(json!({
        "file": id, "size": file.size, "chunk_size": file.chunk_size,
        "state": file.state, "etag": file.etag(), "mime": mime(&real), "chunks": chunks,
        "readable": db.readable(&file), "extents": db.extents(&id),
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
            crate::system::internal(req, state).await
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
            run(state, move |db| {
                use kernel::Fs;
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
                let real = real!(db, &who, &req_path, true);
                if real != "/srv" && !real.starts_with("/srv/") {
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
                cloud_auth_challenge_db(db, key.as_deref(), &origin, &fake_secret, body)
            })
        }
        (Method::Post, "/api/cloud-auth/login") => {
            let https = url.scheme() == "https";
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
            let https = url.scheme() == "https";
            run(state, move |db| {
                if let Some(k) = key.as_deref() {
                    db.delete_session(k);
                }
                Reply::ok(json!({ "signed_in": false, "cloud_user": Value::Null }))
                    .cookie(auth::cookie(https, "", 0))
            })
        }
        (Method::Get, "/api/cloud-auth/status") => {
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                cloud_auth_status_db(db, key.as_deref(), &session_secret)
            })
        }
        (Method::Post, "/api/cloud-auth/register") => {
            let https = url.scheme() == "https";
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
            let https = url.scheme() == "https";
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid root bootstrap request", 400));
            };
            let admin_password = env.secret("ADMIN_PASSWORD")?.to_string();
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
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
                cloud_auth_enroll_vault_db(db, key.as_deref(), &session_secret, body)
            })
        }
        (Method::Post, "/api/cloud-auth/unlock-share") => {
            let raw = req.bytes().await.unwrap_or_default();
            let create = if raw.iter().all(u8::is_ascii_whitespace) {
                false
            } else {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct UnlockShareReq {
                    #[serde(default)]
                    create: bool,
                }
                match serde_json::from_slice::<UnlockShareReq>(&raw) {
                    Ok(r) => r.create,
                    Err(_) => return Ok(Reply::error("Invalid unlock-share request", 400)),
                }
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                cloud_auth_unlock_share_post_db(db, key.as_deref(), &session_secret, create)
            })
        }
        (Method::Delete, "/api/cloud-auth/unlock-share") => {
            run(state, move |db| cloud_auth_unlock_share_delete_db(db, key.as_deref()))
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
            let https = url.scheme() == "https";
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid password change request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                cloud_auth_password_db(db, key.as_deref(), &origin, &session_secret, https, body)
            })
        }
        (Method::Post, "/api/cloud-auth/rotate-identity") => {
            if auth::limited(req, env, "rotate-identity").await? {
                return Ok(Reply::error(
                    "Too many attempts; please try again later",
                    429,
                ));
            }
            let https = url.scheme() == "https";
            let origin = match request_origin(req, &url)? {
                Ok(o) => o,
                Err(r) => return Ok(r),
            };
            let Ok(body) = req.json::<Value>().await else {
                return Ok(Reply::error("Invalid identity rotation request", 400));
            };
            let session_secret = env.secret("SESSION_SECRET")?.to_string();
            run(state, move |db| {
                cloud_auth_rotate_identity_db(
                    db,
                    key.as_deref(),
                    &origin,
                    &session_secret,
                    https,
                    body,
                )
            })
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
                cloud_auth_sudo_db(db, key.as_deref(), &origin, body)
            })
        }
        (Method::Get, "/api/cloud-auth/pats") => run(state, move |db| {
            let who = auth::identity(db, key.as_deref());
            if is_guest_id(who.id) {
                return Reply::error("Sign in to Cloud first", 401);
            }
            list_pats_db(db, who.id)
        }),
        (Method::Post, "/api/cloud-auth/pats") => {
            let raw = req.bytes().await.unwrap_or_default();
            let req_body = match parse_create_pat_req(&raw) {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            run(state, move |db| {
                let who = auth::identity(db, key.as_deref());
                if is_guest_id(who.id) {
                    return Reply::error("Sign in to Cloud first", 401);
                }
                create_pat_db(db, who.id, req_body)
            })
        }
        (Method::Delete, ep) if ep.starts_with("/api/cloud-auth/pats/") => {
            let pat_id = ep["/api/cloud-auth/pats/".len()..].to_owned();
            run(state, move |db| {
                let who = auth::identity(db, key.as_deref());
                if is_guest_id(who.id) {
                    return Reply::error("Sign in to Cloud first", 401);
                }
                revoke_pat_db(db, who.id, &pat_id)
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
            run(state, move |db| {
                read_path(
                    db,
                    &path,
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
                let sid = crate::creds::sid_of(db, key.as_deref(), guest.as_deref(), row.as_ref())
                    .unwrap_or_default();
                if let Some(epoch) = &epoch
                    && let Err(error) = crate::fds::check_epoch(Some(&sid), epoch)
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
                let sid = crate::creds::sid_of(db, key.as_deref(), guest.as_deref(), row.as_ref())
                    .unwrap_or_default();
                if let Some(epoch) = &chunk.epoch
                    && let Err(error) = crate::fds::check_epoch(Some(&sid), epoch)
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
        init.with_body(Some(
            json!({"job": job, "token": reply["token"]})
                .to_string()
                .into(),
        ));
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
    if file.size == 0 {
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
    let url_origin = url.origin().ascii_serialization();
    if let Some(hdr) = req.headers().get("Origin")?
        && hdr != url_origin
    {
        return Ok(Err(Reply::error(
            "Request Origin does not match target origin",
            403,
        )));
    }
    Ok(Ok(url_origin))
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

#[allow(clippy::too_many_arguments)]
fn validate_and_seal_enrollment(
    session_secret: &str,
    user_id: &str,
    expected_key_version: u32,
    kdf: &pqc_auth::KdfParams,
    auth_pk_b64: &str,
    recovery_pk_b64: &str,
    ml_kem_1024_pk_b64: &str,
    ml_dsa_87_pk_b64: &str,
    pw_wrapped_keys: &pqc_auth::WrappedKeySlot,
    recovery_wrapped_keys: &pqc_auth::WrappedKeySlot,
) -> std::result::Result<SealedEnrollment, Reply> {
    pqc_auth::validate_kdf_params(kdf).map_err(|e| Reply::error(&e, 400))?;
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
        recovery_salt_b64: kdf.salt_b64.clone(),
        pw_wrapped_at_rest,
        recovery_wrapped_at_rest,
    })
}

fn open_wrapped_slot(
    session_secret: &str,
    user_id: &str,
    slot: &str,
    sealed: Option<&str>,
) -> std::result::Result<pqc_auth::WrappedKeySlot, Reply> {
    let sealed = sealed.ok_or_else(|| Reply::error("Missing sealed user key slot", 500))?;
    let plaintext = pqc_auth::open_at_rest(session_secret.as_bytes(), user_id, slot, sealed)
        .map_err(|_| Reply::error("Failed to unseal stored key slot", 500))?;
    let wrapped: pqc_auth::WrappedKeySlot = serde_json::from_slice(&plaintext)
        .map_err(|_| Reply::error("Corrupt stored key slot JSON", 500))?;
    pqc_auth::validate_wrapped_key_slot(&wrapped)
        .map_err(|_| Reply::error("Corrupt stored key slot structure", 500))?;
    Ok(wrapped)
}

pub(crate) fn cloud_auth_status_db(db: &Db, key: Option<&str>, session_secret: &str) -> Reply {
    let signed_in = auth::signed_in(db, key);
    let who = auth::identity(db, key);
    let cloud_user = signed_in.then(|| db.username(who.id));
    let home = db
        .user_by_id(who.id)
        .map(|(_, u)| u.home)
        .unwrap_or_else(|| "/".into());
    let root_bootstrapped = db.is_root_bootstrapped();
    let pqc = signed_in.then(|| db.user_pqc_keys(who.id)).flatten();
    let (user_id, key_version, keyless, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64, pw_wrapped_keys) =
        if let Some(ref k) = pqc {
            let pw_slot = if !k.keyless {
                open_wrapped_slot(
                    session_secret,
                    &k.user_id,
                    pqc_auth::SLOT_PASSWORD,
                    k.pw_wrapped_at_rest.as_deref(),
                )
                .ok()
            } else {
                None
            };
            (
                Some(k.user_id.clone()),
                Some(k.key_version),
                k.keyless,
                k.ml_kem_1024_pk_b64.clone(),
                k.ml_dsa_87_pk_b64.clone(),
                pw_slot,
            )
        } else {
            (None, None, false, None, None, None)
        };
    Reply::ok(json!({
        "signed_in": signed_in,
        "cloud_user": cloud_user,
        "uid": who.id,
        "gid": who.group,
        "groups": who.groups,
        "home": home,
        "root_bootstrapped": root_bootstrapped,
        "user_id": user_id,
        "key_version": key_version,
        "keyless": keyless,
        "ml_kem_1024_pk_b64": ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": ml_dsa_87_pk_b64,
        "pw_wrapped_keys": pw_wrapped_keys,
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
    {
        if req.purpose == "recovery"
            && let Some(ref rec_salt) = pqc.recovery_salt_b64
            && !rec_salt.is_empty()
        {
            kdf.salt_b64 = rec_salt.clone();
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
        return Reply::ok(json!({
            "user_id": pqc.user_id,
            "key_version": pqc.key_version,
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
    let (user_id, kdf) = auth::synthetic_challenge_params(fake_salt_secret, &username);
    Reply::ok(json!({
        "user_id": user_id,
        "key_version": 1u32,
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
        return r;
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
    let Ok(login) = serde_json::from_value::<Login>(body) else {
        return Reply::error("Invalid login request", 400);
    };
    let now = auth::now();
    let who = auth::identity(db, key);

    if login.sudo {
        if let (Some(ch_id), Some(sig_b64)) =
            (login.challenge_id.as_deref(), login.signature_b64.as_deref())
        {
            let sudo_res = cloud_auth_sudo_db(
                db,
                key,
                origin,
                json!({ "challenge_id": ch_id, "signature_b64": sig_b64 }),
            );
            if sudo_res.status != 200 {
                return sudo_res;
            }
        } else if let Err(message) = auth::elevated(db, key, true) {
            return denied(&message, &who);
        }
    }

    let bypass_challenge = login.sudo || (login.switch && who.id == 0);
    if !bypass_challenge {
        let Some(ch_id) = login.challenge_id.as_deref().filter(|s| !s.is_empty()) else {
            return Reply::error("challenge_id is required", 400);
        };
        let Some(sig_b64) = login.signature_b64.as_deref().filter(|s| !s.is_empty()) else {
            return Reply::error("signature_b64 is required", 400);
        };
        // Atomically consume single-use challenge FIRST; always `.keep()` after consuming
        // so failed signature / origin / lock checks cannot allow challenge replay.
        let Some(ch) = db.consume_auth_challenge(ch_id, now) else {
            return Reply::error("Invalid credentials or expired challenge", 401).keep();
        };
        if ch.expires_at <= now
            || ch.username != login.username
            || ch.purpose != "login"
            || ch.origin != origin
        {
            return Reply::error("Invalid credentials or expired challenge", 401).keep();
        }
        let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(sig_b64) else {
            return Reply::error("Invalid credentials or expired challenge", 401).keep();
        };
        let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
        else {
            return Reply::error("Invalid credentials or expired challenge", 401).keep();
        };
        let Some(user) = db.user(&login.username) else {
            return Reply::error("Invalid credentials or account is locked", 401).keep();
        };
        if user.locked {
            return Reply::error("Invalid credentials or account is locked", 401).keep();
        }
        let Some(pqc) = db.user_pqc_keys(user.id) else {
            return Reply::error("Invalid credentials or account is locked", 401).keep();
        };
        if pqc.keyless || pqc.user_id != ch.user_id {
            return Reply::error("Invalid credentials or account is locked", 401).keep();
        }
        let Some(auth_pk_b64) = pqc.auth_pk_b64.as_deref() else {
            return Reply::error("Invalid credentials or account is locked", 401).keep();
        };
        let Ok(auth_pk) =
            auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(auth_pk_b64, "auth_pk")
        else {
            return Reply::error("Stored auth public key is corrupt", 500).keep();
        };
        if !pqc_auth::verify_login_challenge(
            &auth_pk,
            origin,
            &pqc.user_id,
            &ch.challenge_id,
            &nonce_bytes,
            &sig_bytes,
        ) {
            return Reply::error("Invalid credentials or account is locked", 401).keep();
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
        let (mut reply_body, token) = auth::renew_or_issue(db, existing_token, key, user.id);
        let sess_key = auth::token_hash(&token);
        let _ = db.ensure_session_unlock_share(&sess_key, now);
        if let Some(obj) = reply_body.as_object_mut() {
            obj.insert("signed_in".into(), json!(true));
            obj.insert("cloud_user".into(), json!(login.username));
            obj.insert("user_id".into(), json!(pqc.user_id));
            obj.insert("key_version".into(), json!(pqc.key_version));
            obj.insert("keyless".into(), json!(false));
            obj.insert("ml_kem_1024_pk_b64".into(), json!(pqc.ml_kem_1024_pk_b64));
            obj.insert("ml_dsa_87_pk_b64".into(), json!(pqc.ml_dsa_87_pk_b64));
            obj.insert("pw_wrapped_keys".into(), json!(pw_wrapped_keys));
        }
        return Reply::ok(reply_body).cookie(auth::cookie(https, &token, auth::TTL));
    }

    // Elevated sudo or root switch path.
    let Some(user) = db.user(&login.username) else {
        return Reply::error("Account does not exist", 404);
    };
    if user.locked {
        return Reply::error(
            "Account is locked; use usermod -U to unlock it first",
            403,
        );
    }
    if user.id == 0 && !login.sudo && crate::tenancy::break_glass_disabled(db) {
        return Reply::error(
            "Break-glass root cloud sign-in is disabled; sign in with an organization account",
            403,
        );
    }
    let (mut reply_body, token) = auth::renew_or_issue(db, existing_token, key, user.id);
    let sess_key = auth::token_hash(&token);
    let _ = db.ensure_session_unlock_share(&sess_key, now);
    let pqc = db.user_pqc_keys(user.id);
    if let Some(obj) = reply_body.as_object_mut() {
        obj.insert("signed_in".into(), json!(true));
        obj.insert("cloud_user".into(), json!(login.username));
        if let Some(k) = pqc {
            obj.insert("user_id".into(), json!(k.user_id));
            obj.insert("key_version".into(), json!(k.key_version));
            obj.insert("keyless".into(), json!(k.keyless));
            obj.insert("ml_kem_1024_pk_b64".into(), json!(k.ml_kem_1024_pk_b64));
            obj.insert("ml_dsa_87_pk_b64".into(), json!(k.ml_dsa_87_pk_b64));
        }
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
    if !valid_name(&name) {
        return Reply::error(
            "Username is invalid (start with a lowercase letter; up to 32 lowercase letters, digits, underscores, or hyphens)",
            400,
        );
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
    let (mut reply_body, token) = auth::issue(db, key, uid);
    let sess_key = auth::token_hash(&token);
    let _ = db.ensure_session_unlock_share(&sess_key, now);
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
    if auth::limited(req, env, "register").await? {
        return Ok(Reply::error(
            "Too many attempts; please try again later",
            429,
        ));
    }
    let session_secret = env.secret("SESSION_SECRET")?.to_string();
    run(state, move |db| {
        cloud_auth_register_db(db, key.as_deref(), &session_secret, https, body)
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
    let sealed = match validate_and_seal_enrollment(
        session_secret,
        auth::ROOT_USER_ID,
        1,
        &req.kdf,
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
    let (mut reply_body, token) = auth::issue(db, key, 0);
    let sess_key = auth::token_hash(&token);
    let _ = db.ensure_session_unlock_share(&sess_key, now);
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
    let existing = db.user_pqc_keys(who.id);
    if existing.as_ref().is_some_and(|k| !k.keyless) {
        return Reply::error("Vault keys are already enrolled for this account", 409);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EnrollVaultReq {
        #[serde(default)]
        user_id: Option<String>,
        kdf: pqc_auth::KdfParams,
        auth_pk_b64: String,
        recovery_pk_b64: String,
        ml_kem_1024_pk_b64: String,
        ml_dsa_87_pk_b64: String,
        pw_wrapped_keys: pqc_auth::WrappedKeySlot,
        recovery_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<EnrollVaultReq>(body) else {
        return Reply::error("Invalid vault enrollment request", 400);
    };
    let assigned_user_id = existing
        .map(|k| k.user_id)
        .unwrap_or_else(|| {
            if who.id == 0 {
                auth::ROOT_USER_ID.to_owned()
            } else {
                auth::new_user_id()
            }
        });
    if let Some(ref sent_uid) = req.user_id
        && sent_uid != &assigned_user_id
    {
        return Reply::error("user_id does not match assigned immutable user_id", 400);
    }
    let sealed = match validate_and_seal_enrollment(
        session_secret,
        &assigned_user_id,
        1,
        &req.kdf,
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
    let _ = db.ensure_session_unlock_share(sess_key, now);
    Reply::ok(json!({
        "ok": true,
        "user_id": assigned_user_id,
        "key_version": 1u32,
        "keyless": false,
        "ml_kem_1024_pk_b64": req.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": req.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": req.pw_wrapped_keys,
    }))
}

pub(crate) fn cloud_auth_unlock_share_post_db(
    db: &mut Db,
    key: Option<&str>,
    session_secret: &str,
    create: bool,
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
    let unlock_share_b64 = match db.session_unlock_share(sess_key, now) {
        Some(share) => share,
        None if create => {
            let fresh = auth::random_b64url_32();
            db.set_session_unlock_share(sess_key, Some(&fresh));
            fresh
        }
        None => {
            return Reply::error("Unlock share cleared for this session", 404);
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
    }))
}

pub(crate) fn cloud_auth_unlock_share_delete_db(db: &mut Db, key: Option<&str>) -> Reply {
    let Some(sess_key) = key.filter(|k| auth::signed_in(db, Some(k))) else {
        return Reply::error("Sign in to Cloud first", 401);
    };
    let who = auth::identity(db, Some(sess_key));
    if is_guest_id(who.id) {
        return Reply::error("Sign in to Cloud first", 401);
    }
    db.set_session_unlock_share(sess_key, None);
    Reply::ok(json!({ "ok": true, "cleared": true }))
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
    let Ok(req) = serde_json::from_value::<RecoverUnlockReq>(body) else {
        return Reply::error("Invalid recovery unlock request", 400);
    };
    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error("Invalid or expired recovery challenge", 401).keep();
    };
    if ch.expires_at <= now
        || ch.username != req.username
        || ch.purpose != "recovery"
        || ch.action != "recover_unlock"
        || ch.origin != origin
    {
        return Reply::error("Invalid or expired recovery challenge", 401).keep();
    }
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error("Invalid recovery signature", 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error("Invalid recovery challenge nonce", 401).keep();
    };
    let Some(user) = db.user(&req.username) else {
        return Reply::error("Invalid or expired recovery challenge", 401).keep();
    };
    if user.locked {
        return Reply::error("Account is locked", 403).keep();
    }
    let Some(pqc) = db.user_pqc_keys(user.id) else {
        return Reply::error("Invalid or expired recovery challenge", 401).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error("Invalid or expired recovery challenge", 401).keep();
    }
    let Some(rec_pk_b64) = pqc.recovery_pk_b64.as_deref() else {
        return Reply::error("Invalid or expired recovery challenge", 401).keep();
    };
    let Ok(rec_pk) =
        auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(rec_pk_b64, "recovery_pk")
    else {
        return Reply::error("Stored recovery public key is corrupt", 500).keep();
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
        return Reply::error("Invalid recovery signature", 401).keep();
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
    let Ok(req) = serde_json::from_value::<RecoverCommitReq>(body) else {
        return Reply::error("Invalid recovery commit request", 400);
    };
    let new_kdf_sha384 = match pqc_auth::hash_kdf_params(&req.new_kdf) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400),
    };
    let new_auth_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &req.new_auth_pk_b64,
        "new_auth_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400),
    };
    let new_auth_pk_sha384 = match pqc_auth::hash_auth_pk(&new_auth_pk) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400),
    };
    let new_pw_wrapped_sha384 = match pqc_auth::hash_wrapped_key_slot(&req.new_pw_wrapped_keys) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400),
    };

    let now = auth::now();
    let Some(ch) = db.consume_auth_challenge(&req.challenge_id, now) else {
        return Reply::error("Invalid or expired recovery commit challenge", 401).keep();
    };
    if ch.expires_at <= now
        || ch.username != req.username
        || ch.purpose != "recovery_commit"
        || ch.origin != origin
    {
        return Reply::error("Invalid or expired recovery commit challenge", 401).keep();
    }
    let Ok(sig_bytes) = auth::decode_ml_dsa_sig_b64(&req.signature_b64) else {
        return Reply::error("Invalid recovery commit signature", 401).keep();
    };
    let Ok(nonce_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&ch.nonce_b64)
    else {
        return Reply::error("Invalid recovery commit nonce", 401).keep();
    };
    let Some(user) = db.user(&req.username) else {
        return Reply::error("Invalid or expired recovery commit challenge", 401).keep();
    };
    if user.locked {
        return Reply::error("Account is locked", 403).keep();
    }
    let Some(mut pqc) = db.user_pqc_keys(user.id) else {
        return Reply::error("Invalid or expired recovery commit challenge", 401).keep();
    };
    if pqc.keyless || pqc.user_id != ch.user_id {
        return Reply::error("Invalid or expired recovery commit challenge", 401).keep();
    }
    if req.new_pw_wrapped_keys.key_version != pqc.key_version {
        return Reply::error("new_pw_wrapped_keys.key_version mismatch", 400).keep();
    }
    if pqc.recovery_pk_b64.as_deref() == Some(req.new_auth_pk_b64.as_str()) {
        return Reply::error("new_auth_pk_b64 must differ from recovery_pk_b64", 400).keep();
    }
    let Some(rec_pk_b64) = pqc.recovery_pk_b64.as_deref() else {
        return Reply::error("Invalid or expired recovery commit challenge", 401).keep();
    };
    let Ok(rec_pk) =
        auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(rec_pk_b64, "recovery_pk")
    else {
        return Reply::error("Stored recovery public key is corrupt", 500).keep();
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
        return Reply::error("Invalid recovery commit signature", 401).keep();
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
    // Preserve `recovery_salt_b64` so the user's recovery key continues working across resets!
    if pqc.recovery_salt_b64.is_none() {
        pqc.recovery_salt_b64 = pqc
            .kdf_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<pqc_auth::KdfParams>(s).ok())
            .map(|k| k.salt_b64);
    }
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
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ChangePasswordReq {
        challenge_id: String,
        signature_b64: String,
        new_kdf: pqc_auth::KdfParams,
        new_auth_pk_b64: String,
        new_pw_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<ChangePasswordReq>(body) else {
        return Reply::error("Invalid password change request", 400);
    };
    if let Err(e) = pqc_auth::validate_kdf_params(&req.new_kdf) {
        return Reply::error(&e, 400);
    }
    let new_auth_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &req.new_auth_pk_b64,
        "new_auth_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400),
    };
    let payload_sha384 =
        match auth::password_change_payload_sha384(&new_auth_pk, &req.new_kdf, &req.new_pw_wrapped_keys) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400),
    };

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
    if pqc.recovery_salt_b64.is_none() {
        pqc.recovery_salt_b64 = pqc
            .kdf_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<pqc_auth::KdfParams>(s).ok())
            .map(|k| k.salt_b64);
    }
    pqc.kdf_json = Some(new_kdf_json);
    pqc.auth_pk_b64 = Some(req.new_auth_pk_b64);
    pqc.pw_wrapped_at_rest = Some(new_pw_sealed);
    pqc.updated_at = now;
    db.set_user_pqc_keys(&pqc);
    // Revoke all previous sessions & unlock shares, and issue a fresh rotated session for caller.
    db.delete_sessions(who.id);
    let (_, token) = auth::issue(db, None, who.id);
    let new_key = auth::token_hash(&token);
    let _ = db.ensure_session_unlock_share(&new_key, now);
    Reply::ok(json!({
        "ok": true,
        "user_id": pqc.user_id,
        "key_version": pqc.key_version,
        "pw_wrapped_keys": req.new_pw_wrapped_keys,
    }))
    .cookie(auth::cookie(https, &token, auth::TTL))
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
        new_key_version: u32,
        ml_kem_1024_pk_b64: String,
        ml_dsa_87_pk_b64: String,
        pw_wrapped_keys: pqc_auth::WrappedKeySlot,
        recovery_wrapped_keys: pqc_auth::WrappedKeySlot,
    }
    let Ok(req) = serde_json::from_value::<RotateIdentityReq>(body) else {
        return Reply::error("Invalid identity rotation request", 400);
    };
    let new_kem_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
        &req.ml_kem_1024_pk_b64,
        "ml_kem_1024_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400),
    };
    let new_dsa_pk = match auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &req.ml_dsa_87_pk_b64,
        "ml_dsa_87_pk",
    ) {
        Ok(pk) => pk,
        Err(e) => return Reply::error(&e, 400),
    };
    if let Err(e) = pqc_auth::validate_wrapped_key_slot(&req.pw_wrapped_keys) {
        return Reply::error(&e, 400);
    }
    if let Err(e) = pqc_auth::validate_wrapped_key_slot(&req.recovery_wrapped_keys) {
        return Reply::error(&e, 400);
    }
    let payload_sha384 = match auth::rotate_identity_payload_sha384(
        req.new_key_version,
        &new_kem_pk,
        &new_dsa_pk,
        &req.pw_wrapped_keys,
        &req.recovery_wrapped_keys,
    ) {
        Ok(h) => h,
        Err(e) => return Reply::error(&e, 400),
    };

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
    pqc.key_version = expected_next_ver;
    pqc.ml_kem_1024_pk_b64 = Some(req.ml_kem_1024_pk_b64.clone());
    pqc.ml_dsa_87_pk_b64 = Some(req.ml_dsa_87_pk_b64.clone());
    pqc.pw_wrapped_at_rest = Some(pw_sealed);
    pqc.recovery_wrapped_at_rest = Some(rec_sealed);
    pqc.updated_at = now;
    db.set_user_pqc_keys(&pqc);
    db.delete_sessions(who.id);
    let (_, token) = auth::issue(db, None, who.id);
    let new_key = auth::token_hash(&token);
    let _ = db.ensure_session_unlock_share(&new_key, now);
    Reply::ok(json!({
        "ok": true,
        "user_id": pqc.user_id,
        "key_version": expected_next_ver,
        "ml_kem_1024_pk_b64": req.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": req.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": req.pw_wrapped_keys,
    }))
    .cookie(auth::cookie(https, &token, auth::TTL))
}

pub(crate) fn cloud_auth_sudo_db(
    db: &mut Db,
    key: Option<&str>,
    origin: &str,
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
    if !db.can_sudo(&who) {
        return Reply::error("Current account is not in the wheel group", 403);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SudoReq {
        challenge_id: String,
        signature_b64: String,
    }
    let Ok(req) = serde_json::from_value::<SudoReq>(body) else {
        return Reply::error("Invalid sudo reauthentication request", 400);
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

pub(crate) fn parse_create_pat_req(
    bytes: &[u8],
) -> std::result::Result<os_cloud_iam::identity::CreatePatReq, Reply> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(os_cloud_iam::identity::CreatePatReq {
            label: String::new(),
            ttl_secs: None,
            scope: None,
        });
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
    fn private_download_applies_default_mount_iam_sso_pins_and_posix_access() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        let mut scope = abi::auth_v2::RemoteScope::full();
        test_sql::browser(&mut db, 0, &scope);
        db.set_node("/", &Node::directory(0, 0, 0o755));
        let file = db.create_file(1, 1, None, 0, "/private", None, auth::now());
        db.set_node("/private", &Node::file(0, 0, 0o600, file.clone(), 1));
        let read = |db: &mut Db| {
            read_path(
                db,
                "/private",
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
        scope.org_id = Some(DEFAULT_ORG_ID.into());
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        test_sql::browser(&mut db, 0, &scope);
        crate::iam::bump_policy_epoch(&mut db, DEFAULT_ORG_ID);
        assert_eq!(read(&mut db), 403);
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        test_sql::browser(&mut db, 0, &scope);
        let deny = |db: &mut Db, permissions: &[&str]| {
            let rules =
                json!([{"denied_principals":["allUsers"],"denied_permissions":permissions}]);
            db.run(
                "INSERT OR REPLACE INTO iam_deny_policies VALUES('deny',?,?,'deny',?,0,0)",
                vec![
                    text(DEFAULT_ORG_ID),
                    text(DEFAULT_SYSROOT_ID),
                    text(&rules.to_string()),
                ],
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
        scope.sysroot_id = Some("sr:default:default:elsewhere".into());
        test_sql::browser(&mut db, 0, &scope);
        assert_eq!(read(&mut db), 403);
        scope.sysroot_id = None;
        test_sql::browser(&mut db, 0, &scope);
        db.run("UPDATE credentials SET cloud_access=0", vec![]);
        assert_eq!(read(&mut db), 403);
        test_sql::user(&mut db, 7, "reader");
        test_sql::browser(&mut db, 7, &scope);
        db.set_node("/private", &Node::file(100007, 100007, 0o600, file, 1));
        assert_eq!(read(&mut db), 200);
        db.run(
            "INSERT INTO org_security_policies(org_id,sso_only,updated_at) VALUES(?,1,0)",
            vec![text(DEFAULT_ORG_ID)],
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
                read_path(db, path, Some("secret"), Some("inst"), cookie, None, None).status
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
                read_path(&mut db, "/srv/slides", None, None, cookie, None, None).status,
                200
            );
            for denied in ["/srv/out", "/srv/device", "/private"] {
                assert_eq!(
                    read_path(&mut db, denied, None, None, cookie, None, None).status,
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
        pqc_auth::KdfParams {
            alg: pqc_auth::KDF_ALG_ARGON2ID.to_string(),
            m_kib: pqc_auth::MIN_M_KIB,
            t: pqc_auth::MIN_T,
            p: pqc_auth::MIN_P,
            salt_b64: URL_SAFE_NO_PAD.encode(salt),
        }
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
        let st0 = cloud_auth_status_db(&db, None, SESSION_SECRET);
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
            "auth_pk_b64": enroll.auth_pk_b64,
            "recovery_pk_b64": enroll.recovery_pk_b64,
            "ml_kem_1024_pk_b64": enroll.ml_kem_1024_pk_b64,
            "ml_dsa_87_pk_b64": enroll.ml_dsa_87_pk_b64,
            "pw_wrapped_keys": enroll.pw_wrapped_keys,
            "recovery_wrapped_keys": enroll.recovery_wrapped_keys,
        });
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
        assert_eq!(ok.body["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));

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

        // Status returns root_bootstrapped=true and unsealed pw_wrapped_keys for signed-in root.
        let sess_key = cookie_key_from_reply(&ok);
        let st1 = cloud_auth_status_db(&db, Some(&sess_key), SESSION_SECRET);
        assert_eq!(st1.status, 200);
        assert_eq!(st1.body["root_bootstrapped"], json!(true));
        assert_eq!(st1.body["signed_in"], json!(true));
        assert_eq!(st1.body["keyless"], json!(false));
        assert_eq!(st1.body["pw_wrapped_keys"], json!(enroll.pw_wrapped_keys));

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

        // Register valid account.
        let reg = cloud_auth_register_db(
            &mut db,
            None,
            SESSION_SECRET,
            true,
            json!({
                "username": "alice",
                "user_id": user_id,
                "kdf": enroll.kdf_params,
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

        // Login challenge -> sign -> login.
        let ch = cloud_auth_challenge_db(
            &mut db,
            None,
            ORIGIN,
            &fake_secret,
            json!({ "username": "alice" }),
        );
        assert_eq!(ch.status, 200);
        assert_eq!(ch.body["user_id"], json!(user_id));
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

        // Unlock share: pre-minted on login, deleted on DELETE, 404 when create=false, re-minted when create=true.
        let sess_key = cookie_key_from_reply(&login);
        let us1 = cloud_auth_unlock_share_post_db(&mut db, Some(&sess_key), SESSION_SECRET, false);
        assert_eq!(us1.status, 200);
        let share1 = us1.body["unlock_share_b64"].as_str().unwrap().to_owned();
        assert!(!share1.is_empty());

        let del = cloud_auth_unlock_share_delete_db(&mut db, Some(&sess_key));
        assert_eq!(del.status, 200);
        let us_cleared =
            cloud_auth_unlock_share_post_db(&mut db, Some(&sess_key), SESSION_SECRET, false);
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

        // Second enroll_vault fails with 409.
        let ev2 = cloud_auth_enroll_vault_db(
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
        // Old session revoked, new session issued.
        assert!(!auth::signed_in(&db, Some(&sess_key)));
        let sess_key2 = cookie_key_from_reply(&cp_ok);

        // Rotate identity (key_version 1 -> 2).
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
        let (_, rot_rec_slot) =
            pqc_auth::rewrap_recovery_slot(&rec_key, &oidc_uid_str, &[0x33; 32], 2, &bundle2)
                .unwrap();
        let rot_hash = auth::rotate_identity_payload_sha384(
            2,
            &new_kem_pk,
            &new_dsa_pk,
            &rot_pw_slot,
            &rot_rec_slot,
        )
        .unwrap();
        let rot_ch = cloud_auth_challenge_db(
            &mut db,
            Some(&sess_key2),
            ORIGIN,
            &fake_secret,
            json!({ "purpose": "reauth", "action": "rotate_identity" }),
        );
        let rot_ch_id = rot_ch.body["challenge_id"].as_str().unwrap();
        let rot_nonce = URL_SAFE_NO_PAD
            .decode(rot_ch.body["nonce_b64"].as_str().unwrap())
            .unwrap();
        let rot_sig = pqc_auth::sign_reauth_challenge(
            &pw2.auth_sign_seed,
            ORIGIN,
            &oidc_uid_str,
            "rotate_identity",
            rot_ch_id,
            &rot_nonce,
            &rot_hash,
        )
        .unwrap();
        let rot_ok = cloud_auth_rotate_identity_db(
            &mut db,
            Some(&sess_key2),
            ORIGIN,
            SESSION_SECRET,
            true,
            json!({
                "challenge_id": rot_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&rot_sig),
                "new_key_version": 2u32,
                "ml_kem_1024_pk_b64": URL_SAFE_NO_PAD.encode(&new_kem_pk),
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&new_dsa_pk),
                "pw_wrapped_keys": rot_pw_slot,
                "recovery_wrapped_keys": rot_rec_slot,
            }),
        );
        assert_eq!(rot_ok.status, 200);
        assert_eq!(rot_ok.body["key_version"], json!(2u32));
        let sess_key3 = cookie_key_from_reply(&rot_ok);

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
            json!(enroll.kdf_params.salt_b64)
        );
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
}
