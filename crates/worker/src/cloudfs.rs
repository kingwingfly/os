//! Handle protocol authority. All functions below the HTTP adapter run synchronously in
//! one SQLite transaction. Sessions, open descriptions and lock waits survive hibernation.
use crate::{
    api::{self, Reply},
    auth,
    creds::Credential,
    db::{Db, int, text},
};
use abi::{
    Errno,
    fs::*,
    remote_fs::{self as wire, Call},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use kernel::Fs;
use os_core::{
    inode,
    permissions::{self, EXEC, Node, READ, Store, WRITE},
    xattr,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha384;
use worker::{Env, Method, Request, SqlStorage, State};
type Result<T> = std::result::Result<T, Errno>;

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS sysroot_tombstones(generation TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS sysroot_generation_fence(singleton INTEGER PRIMARY KEY CHECK(singleton = 1), max_retired_generation INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS vfs_sessions(id TEXT PRIMARY KEY, secret TEXT NOT NULL, ns TEXT NOT NULL, expires INTEGER NOT NULL, claim_generation INTEGER NOT NULL DEFAULT 1)",
    "CREATE TABLE IF NOT EXISTS vfs_opens(id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, ino INTEGER NOT NULL, access TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, claim_generation INTEGER NOT NULL DEFAULT 1)",
    "CREATE INDEX IF NOT EXISTS vfs_opens_inode ON vfs_opens(ino, revoked)",
    "CREATE INDEX IF NOT EXISTS vfs_opens_session ON vfs_opens(session)",
    "CREATE TABLE IF NOT EXISTS vfs_open_grants(open INTEGER NOT NULL, credential TEXT NOT NULL, PRIMARY KEY(open, credential))",
    "CREATE INDEX IF NOT EXISTS vfs_open_grants_credential ON vfs_open_grants(credential)",
    "CREATE TABLE IF NOT EXISTS vfs_revoked_tokens(credential TEXT NOT NULL, ns TEXT NOT NULL DEFAULT '', claim_generation INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL, PRIMARY KEY(credential, ns, claim_generation))",
    "CREATE TABLE IF NOT EXISTS vfs_cred_sync_seq(claim_generation INTEGER PRIMARY KEY, max_event_seq INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS vfs_calls(session TEXT NOT NULL, ticket TEXT NOT NULL, credential TEXT, request TEXT, result TEXT, open INTEGER, cancelled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(session,ticket))",
    "CREATE TABLE IF NOT EXISTS vfs_locks(ino INTEGER PRIMARY KEY, state TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS vfs_lock_cancels(open INTEGER NOT NULL, ticket TEXT NOT NULL, PRIMARY KEY(open, ticket))",
    "CREATE TABLE IF NOT EXISTS vfs_extents(file TEXT NOT NULL, start INTEGER NOT NULL, length INTEGER NOT NULL, key TEXT NOT NULL, offset INTEGER NOT NULL, source TEXT, PRIMARY KEY(file, start))",
    "CREATE INDEX IF NOT EXISTS vfs_extents_key ON vfs_extents(key)",
    "CREATE INDEX IF NOT EXISTS vfs_extents_source ON vfs_extents(source)",
    "CREATE TABLE IF NOT EXISTS vfs_uploads(id TEXT PRIMARY KEY, session TEXT NOT NULL, open INTEGER NOT NULL, credential TEXT NOT NULL, operation TEXT NOT NULL, expires INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS vfs_reads(id TEXT PRIMARY KEY, file TEXT NOT NULL, session TEXT NOT NULL)",
];

pub fn schema(sql: &SqlStorage) -> worker::Result<()> {
    for &statement in SCHEMA {
        sql.exec(statement, None)?;
    }
    crate::db::ensure_column(
        sql,
        "vfs_sessions",
        "claim_generation",
        "INTEGER NOT NULL DEFAULT 1",
    )?;
    crate::db::ensure_column(
        sql,
        "vfs_opens",
        "claim_generation",
        "INTEGER NOT NULL DEFAULT 1",
    )?;
    // The filesystem's identity exists before any call reports it: v1 stat's `dev` and the
    // v2 handles' `fs` must agree from the first request.
    sql.exec(
        &format!(
            "INSERT OR IGNORE INTO meta(k, v) VALUES('{FS_ID_KEY}', lower(hex(randomblob(32))))"
        ),
        None,
    )?;
    Ok(())
}
/// The `meta` key of the cloud tree's filesystem id (contract §2.5).
pub const FS_ID_KEY: &str = "vfs_id";
const HANDLE_KEY_META: &str = "vfs_handle_key_v2";

fn default_claim_generation() -> u64 {
    1
}
#[derive(Deserialize)]
struct SessionRow {
    id: String,
    secret: String,
    ns: String,
    expires: u64,
    #[serde(default = "default_claim_generation")]
    claim_generation: u64,
}
#[derive(Deserialize)]
struct OpenRow {
    id: u64,
    session: String,
    ino: u64,
    access: String,
    revoked: u8,
    #[serde(default = "default_claim_generation")]
    claim_generation: u64,
}
pub(super) struct Caller {
    session: SessionRow,
    credential: Credential,
    fs: FsId,
    key: [u8; 48],
    claim_generation: u64,
}

pub(crate) fn parse_external_auth(
    req: &Request,
) -> worker::Result<Option<crate::tenancy::AuthorizedSysroot>> {
    match req.headers().get(crate::tenancy::HDR_INTERNAL_CALLER)? {
        Some(raw) if !raw.is_empty() => {
            serde_json::from_str::<crate::tenancy::AuthorizedSysroot>(&raw)
                .map(Some)
                .map_err(|_| worker::Error::RustError("invalid internal caller header".into()))
        }
        _ => Ok(None),
    }
}

pub async fn handle(req: &mut Request, state: &State, env: &Env) -> worker::Result<Reply> {
    if req.path() == "/api/fs"
        && req
            .headers()
            .get("Content-Length")?
            .and_then(|v| v.parse::<u64>().ok())
            .is_none_or(|len| len > abi::BATCH_BYTES)
    {
        return Ok(api::errno_reply(&Errno::E2BIG.into()));
    }
    if req.method() != Method::Post {
        return Ok(api::errno_reply(&Errno::EINVAL.into()));
    }
    if req.path() != "/api/fs" {
        return crate::cloud_data::authority(req, state, env).await;
    }
    // Request::json passes through JS Number; parse text to keep off_t exact.
    let body = req.text().await?;
    let Ok(body) = serde_json::from_str::<Value>(&body) else {
        return Ok(api::errno_reply(&Errno::EINVAL.into()));
    };
    if body.get("version").and_then(Value::as_u64) != Some(u64::from(wire::VERSION)) {
        return Ok(api::errno_reply(&Errno::EPROTONOSUPPORT.into()));
    }
    let Ok(request) = serde_json::from_value::<wire::Request>(body) else {
        return Ok(api::errno_reply(&Errno::EINVAL.into()));
    };
    let ns = Db::namespace(
        auth::token_key(req).as_deref(),
        auth::guest_key(req).as_deref(),
    );
    let instance_id = req
        .headers()
        .get("X-OS-Instance")?
        .filter(|s| !s.is_empty());
    let ext_auth = parse_external_auth(req)?;
    let claim_gen = crate::cloudfs_claims::parse_internal_claim_generation(req)?;
    // Expiry cleanup has its own committed transaction, including when the ensuing call fails.
    crate::db::transact(state, |db| {
        db.sweep_cloud();
        ((), true)
    })?;
    api::run(state, move |db| {
        let mut detail = None;
        let result = dispatch_with_claim_gen(
            db,
            &request,
            &ns,
            instance_id.as_deref(),
            ext_auth.as_ref(),
            claim_gen,
            &mut detail,
        );
        let conversion = matches!(
            (&request.call, &result),
            (
                Call::TryLock {
                    family: LockFamily::Flock,
                    ..
                },
                Err(Errno::EAGAIN),
            ) | (
                Call::Lock {
                    family: LockFamily::Flock,
                    ..
                },
                Err(Errno::ENOSPC),
            )
        );
        let mut reply = match result {
            Ok(value) => Reply::ok(value),
            Err(errno) => api::errno_reply(&abi::Error { errno, detail }),
        };
        if conversion {
            reply.commit = true;
        }
        reply
    })
}
pub(super) fn reply(result: Result<Value>) -> Reply {
    match result {
        Ok(value) => Reply::ok(value),
        Err(errno) => api::errno_reply(&errno.into()),
    }
}
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
fn decode_key_48(hex: &str) -> Option<[u8; 48]> {
    if hex.len() != 96 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 48];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}
fn random_handle_key() -> [u8; 48] {
    let mut key = [0u8; 48];
    getrandom::fill(&mut key).expect("system random source unavailable");
    key
}
fn stored_identity(db: &Db) -> Option<(FsId, [u8; 48])> {
    Some((
        FsId(db.meta(FS_ID_KEY)?),
        decode_key_48(&db.meta(HANDLE_KEY_META)?)?,
    ))
}
fn identity(db: &mut Db) -> (FsId, [u8; 48]) {
    let fs = FsId(db.meta(FS_ID_KEY).unwrap_or_else(|| {
        let value = auth::random_token();
        db.set_meta(FS_ID_KEY, &value);
        value
    }));
    let key = db
        .meta(HANDLE_KEY_META)
        .and_then(|raw| decode_key_48(&raw))
        .unwrap_or_else(|| {
            let key = random_handle_key();
            db.set_meta(HANDLE_KEY_META, &encode_hex(&key));
            key
        });
    (fs, key)
}
fn proof_mac(
    key: &[u8; 48],
    fs: &FsId,
    claim_generation: u64,
    session_id: &str,
    node: NodeId,
) -> Hmac<Sha384> {
    let mut mac = Hmac::<Sha384>::new_from_slice(key).expect("HMAC-SHA384 accepts a 48-byte key");
    mac.update(
        &serde_json::to_vec(&(fs, claim_generation, session_id, node))
            .expect("serializable handle"),
    );
    mac
}
fn check_fs_session_row(
    session: Option<SessionRow>,
    ns: &str,
    fs_auth: Option<(&str, &str)>,
    expected_claim_gen: u64,
    now: u64,
) -> Result<SessionRow> {
    let Some((_, fs_sec)) = fs_auth else {
        return Err(Errno::EACCES);
    };
    let session = session.ok_or(Errno::ENOTCONN)?;
    if session.ns != ns || session.secret != auth::token_hash(fs_sec) {
        return Err(Errno::EACCES);
    }
    if session.claim_generation != expected_claim_gen {
        return Err(Errno::ESTALE);
    }
    if session.expires <= now {
        return Err(Errno::ENOTCONN);
    }
    Ok(session)
}

fn authenticate_fs_session(
    db: &Db,
    ns: &str,
    fs_auth: Option<(&str, &str)>,
    expected_claim_gen: u64,
) -> Result<SessionRow> {
    let Some((fs_sid, _)) = fs_auth else {
        return Err(Errno::EACCES);
    };
    let row = db
        .rows::<SessionRow>(
            "SELECT id, secret, ns, expires, claim_generation FROM vfs_sessions WHERE id = ?",
            vec![text(fs_sid)],
        )
        .pop();
    check_fs_session_row(row, ns, fs_auth, expected_claim_gen, auth::now())
}

fn verify_handle_proof_for_session(
    key: &[u8; 48],
    fs: &FsId,
    expected_claim_gen: u64,
    session_id: &str,
    handle: &Handle,
) -> Result<()> {
    let tag = URL_SAFE_NO_PAD
        .decode(&handle.proof)
        .map_err(|_| Errno::EACCES)?;
    if tag.len() != 48 {
        return Err(Errno::EACCES);
    }
    if handle.node.generation != expected_claim_gen {
        return Err(Errno::ESTALE);
    }
    if &handle.fs != fs
        || proof_mac(key, fs, expected_claim_gen, session_id, handle.node)
            .verify_slice(&tag)
            .is_err()
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

fn check_open_row_for_session(
    fs: &FsId,
    expected_claim_gen: u64,
    session_id: &str,
    open_row: &OpenRow,
    open: &OpenRef,
) -> Result<()> {
    if open_row.claim_generation != expected_claim_gen
        || open.node.generation != expected_claim_gen
    {
        return Err(Errno::ESTALE);
    }
    if open_row.session != session_id
        || &open.fs != fs
        || open_row.ino != open.node.ino
        || open_row.access != serde_json::to_string(&open.access).map_err(|_| Errno::EIO)?
        || open_row.revoked != 0
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

pub(crate) fn opened_in_namespace(
    db: &Db,
    ns: &str,
    credential: Option<&Credential>,
    fs_auth: Option<(&str, &str)>,
    open: &OpenRef,
) -> Result<Node> {
    if let Some(cred) = credential {
        authorize(cred)?;
        if cred.ns != ns {
            return Err(Errno::EACCES);
        }
    }
    let claim_generation = crate::store::active_claim_generation(db);
    let session = authenticate_fs_session(db, ns, fs_auth, claim_generation)?;
    if open.node.generation != claim_generation {
        return Err(Errno::ESTALE);
    }
    let open_row = db
        .rows::<OpenRow>("SELECT * FROM vfs_opens WHERE id = ?", vec![int(open.id)])
        .pop()
        .ok_or(Errno::EBADF)?;
    let (fs, key) = stored_identity(db).ok_or(Errno::EACCES)?;
    if let Some(cred) = credential {
        let caller = Caller {
            session,
            credential: cred.clone(),
            fs,
            key,
            claim_generation,
        };
        return caller.opened(db, open);
    }
    check_open_row_for_session(&fs, claim_generation, &session.id, &open_row, open)?;
    if !db.cloud_granted(open.id, &session.ns) {
        return Err(Errno::EACCES);
    }
    db.inode(open_row.ino).ok_or(Errno::ESTALE)
}
pub(crate) fn verify_handle(
    db: &Db,
    ns: &str,
    credential: Option<&Credential>,
    fs_auth: Option<(&str, &str)>,
    handle: &Handle,
) -> Result<Node> {
    if let Some(cred) = credential {
        authorize(cred)?;
        if cred.ns != ns {
            return Err(Errno::EACCES);
        }
    }
    let claim_generation = crate::store::active_claim_generation(db);
    let session = authenticate_fs_session(db, ns, fs_auth, claim_generation)?;
    let (fs, key) = stored_identity(db).ok_or(Errno::EACCES)?;
    verify_handle_proof_for_session(&key, &fs, claim_generation, &session.id, handle)?;
    db.inode(handle.node.ino).ok_or(Errno::ESTALE)
}
fn authorize(credential: &Credential) -> Result<()> {
    credential.cloud().map_err(|_| Errno::EACCES)?;
    // Jobs have recorded path grants enforced by executor::authorize. Until the handle
    // protocol can enforce those same restrictions, they must use the scoped job API.
    if credential.job().is_some() {
        return Err(Errno::EACCES);
    }
    Ok(())
}
pub(super) fn caller(
    db: &mut Db,
    session: &wire::Session,
    token: &str,
    instance_id: Option<&str>,
    ext_auth: Option<&crate::tenancy::AuthorizedSysroot>,
) -> Result<Caller> {
    let claim_generation = crate::store::active_claim_generation(db);
    let row = db
        .rows::<SessionRow>(
            "SELECT id, secret, ns, expires, claim_generation FROM vfs_sessions WHERE id = ?",
            vec![text(&session.id)],
        )
        .pop()
        .ok_or(Errno::ENOTCONN)?;
    if row.secret != auth::token_hash(&session.secret) {
        return Err(Errno::EACCES);
    }
    if row.claim_generation != claim_generation {
        return Err(Errno::ESTALE);
    }
    if row.expires <= auth::now() {
        return Err(Errno::ENOTCONN);
    }
    let credential = if let Some(ext) = ext_auth {
        let cred = ext.credential.clone().ok_or(Errno::EACCES)?;
        if cred.ns != row.ns || cred.token != auth::token_hash(token) {
            return Err(Errno::EACCES);
        }
        cred
    } else {
        return Err(Errno::EACCES);
    };
    credential
        .check_instance(instance_id)
        .map_err(|e| e.errno)?;
    authorize(&credential)?;
    if db.is_cloud_token_revoked(&credential.token, &credential.ns, claim_generation) {
        return Err(Errno::EACCES);
    }
    // Secondary sysroot DOs serve pure POSIX trees without the Worker's built-in /usr overlay.
    if db.meta("sysroot_id").is_none() {
        crate::system::select(db, credential.generation.as_deref()).map_err(|e| e.errno)?;
    }
    let (fs, key) = identity(db);
    Ok(Caller {
        session: row,
        credential,
        fs,
        key,
        claim_generation,
    })
}
impl Caller {
    /// The presenting credential decides metadata effects of an authorized operation.
    pub(super) fn actor(&self) -> &Credential {
        &self.credential
    }
    pub(super) fn io(
        &self,
        token: &str,
        pid: Option<u32>,
        write: bool,
        bytes: u64,
    ) -> Result<crate::resources::IoRequest> {
        Ok(crate::resources::IoRequest {
            batch_id: None,
            ns: self.credential.ns.clone(),
            token: token.into(),
            pid,
            write,
            bytes,
            token_is_hash: false,
            settle_admitted: false,
            instance_id: None,
        })
    }
    fn proof(&self, node: NodeId) -> Hmac<Sha384> {
        proof_mac(&self.key, &self.fs, self.claim_generation, &self.session.id, node)
    }
    fn handle(&self, ino: u64) -> Handle {
        let node = NodeId {
            ino,
            generation: self.claim_generation,
        };
        Handle {
            fs: self.fs.clone(),
            node,
            proof: URL_SAFE_NO_PAD.encode(self.proof(node).finalize().into_bytes()),
        }
    }
    fn node(&self, db: &Db, handle: &Handle) -> Result<Node> {
        verify_handle_proof_for_session(
            &self.key,
            &self.fs,
            self.claim_generation,
            &self.session.id,
            handle,
        )?;
        db.inode(handle.node.ino).ok_or(Errno::ESTALE)
    }
    fn dir(&self, db: &Db, handle: &Handle, mask: u16) -> Result<(Node, String)> {
        let node = self.node(db, handle)?;
        if !node.directory {
            return Err(Errno::ENOTDIR);
        }
        // Permission before removal, as MemFs and Linux order them (EACCES, then ENOENT).
        inode::require(&self.credential.identity(), &node, mask)?;
        let path = db.names(node.ino).pop().ok_or(Errno::ENOENT)?;
        Ok((node, path))
    }
    fn child(&self, db: &Db, dir: &Handle, name: &str) -> Result<(Node, String)> {
        check_component(name)?;
        let (_, path) = self.dir(db, dir, EXEC)?;
        let path = join(&path, name);
        let node = if db.image.is_some() {
            db.node(&path)
        } else {
            db.persisted_node(&path)
        };
        Ok((node.ok_or(Errno::ENOENT)?, path))
    }
    fn entry(&self, db: &Db, node: &Node) -> Entry {
        Entry {
            handle: self.handle(node.ino),
            metadata: metadata(db, node),
        }
    }
    fn open(
        &self,
        db: &mut Db,
        mut node: Node,
        options: &OpenOptions,
        created: bool,
    ) -> Result<OpenRef> {
        // H6: Reject in-flight opens on tokens already retired/revoked on this secondary DO
        // before performing truncation or inserting into `vfs_opens` / `vfs_open_grants`.
        if db.is_cloud_token_revoked(
            &self.credential.token,
            &self.credential.ns,
            self.claim_generation,
        ) {
            return Err(Errno::EACCES);
        }
        if let Some(rdev) = node.rdev.as_deref()
            && matches!(rdev, "archive" | "media" | "snd")
        {
            self.credential.check_device(rdev).map_err(|e| e.errno)?;
        }
        let access = options.access()?;
        if !created && access != Access::Path {
            let mut mask = access.mask();
            if options.is_truncate() {
                mask |= WRITE;
            }
            inode::may_open(&self.credential.identity(), &node, mask)?;
            if access.writes() || options.is_truncate() {
                unchanged_names(db, node.ino)?;
            }
            if node.file.as_deref().is_some_and(|id| db.uploading(id)) {
                return Err(Errno::EBUSY);
            }
            if options.is_truncate() && node.is_file() {
                db.cloud_truncate(&mut node, 0, &self.credential)?;
            }
        }
        #[derive(Deserialize)]
        struct Id {
            id: u64,
        }
        let id = db
            .rows::<Id>(
                "INSERT INTO vfs_opens(session, ino, access, claim_generation) VALUES(?, ?, ?, ?) RETURNING id",
                vec![
                    text(&self.session.id),
                    int(node.ino),
                    text(&serde_json::to_string(&access).map_err(|_| Errno::EIO)?),
                    int(self.claim_generation),
                ],
            )
            .pop()
            .ok_or(Errno::EIO)?
            .id;
        db.run(
            "INSERT INTO vfs_open_grants(open, credential) VALUES(?, ?)",
            vec![int(id), text(&self.credential.token)],
        );
        Ok(OpenRef {
            fs: self.fs.clone(),
            id,
            node: NodeId {
                ino: node.ino,
                generation: self.claim_generation,
            },
            access,
        })
    }
    fn open_row(&self, db: &Db, open: &OpenRef) -> Result<OpenRow> {
        if open.node.generation != self.claim_generation {
            return Err(Errno::ESTALE);
        }
        let row = db
            .rows::<OpenRow>("SELECT * FROM vfs_opens WHERE id = ?", vec![int(open.id)])
            .pop()
            .ok_or(Errno::EBADF)?;
        if row.claim_generation != self.claim_generation {
            return Err(Errno::ESTALE);
        }
        if row.session != self.session.id || open.fs != self.fs {
            return Err(Errno::EACCES);
        }
        if row.ino != open.node.ino
            || row.access != serde_json::to_string(&open.access).map_err(|_| Errno::EIO)?
        {
            return Err(Errno::EACCES);
        }
        Ok(row)
    }
    pub(super) fn opened(&self, db: &Db, open: &OpenRef) -> Result<Node> {
        let row = self.open_row(db, open)?;
        if row.revoked != 0 || !db.cloud_caller_granted(open.id, &self.credential.token) {
            return Err(Errno::EACCES);
        }
        db.inode(row.ino).ok_or(Errno::ESTALE)
    }
}
fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}
/// Paths the path API refuses to change (`EROFS`): the caller's system image's, /proc's, and
/// the kernel-generated account projections (/etc/passwd, /etc/group). Their persisted
/// placeholders are not writable content, and names made under an image path would block
/// later activations (`system::validate_mount`).
fn read_only(db: &Db, path: &str) -> bool {
    if db.meta("sysroot_id").is_some() {
        return false;
    }
    crate::system::owns(db, path)
        || os_image::below(path, "/usr")
        || os_image::below(path, "/sys")
        || crate::procfs::is(path)
        || matches!(
            path,
            "/bin" | "/sbin" | "/lib" | "/lib64" | "/etc/passwd" | "/etc/group"
        )
}
fn read_only_descendant(db: &Db, path: &str) -> bool {
    if db.meta("sysroot_id").is_some() {
        return false;
    }
    let prefix = format!("{}/", path.trim_end_matches('/'));
    crate::system::owns_descendant(db, path)
        || [
            "/usr",
            "/sys",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/proc",
            "/etc/passwd",
            "/etc/group",
        ]
        .iter()
        .any(|ro| ro.starts_with(&prefix))
}
/// `EROFS` if any name of `ino` is read-only.
pub(super) fn unchanged_names(db: &Db, ino: u64) -> Result<()> {
    if db.names(ino).iter().any(|path| read_only(db, path)) {
        return Err(Errno::EROFS);
    }
    Ok(())
}
/// The longest request ticket; a longer or empty one never named a request.
const TICKET_MAX: usize = 128;
fn ticket_valid(ticket: &str) -> bool {
    !ticket.is_empty() && ticket.len() <= TICKET_MAX
}
fn metadata_rdev(node: &Node, writing: Option<(u64, bool)>) -> Option<String> {
    if node.is_file() {
        writing
            .map(|(received, recording)| format!("os.writing:{received}:{}", u8::from(recording)))
    } else {
        node.rdev.clone()
    }
}
fn metadata(db: &Db, node: &Node) -> Metadata {
    let times = db.times(node.ino);
    let nlink = if node.directory && node.links != 0 {
        2 + db.names(node.ino).first().map_or(0, |path| {
            if db.image.is_some() {
                db.children(path)
                    .into_iter()
                    .filter(|(_, child)| child.directory)
                    .count() as u32
            } else {
                db.persisted_subdirs(path)
            }
        })
    } else {
        node.links
    };
    let size = if node.is_file() && db.meta("sysroot_id").is_none() {
        db.names(node.ino)
            .iter()
            .find_map(|path| crate::sys::generated(db, path))
            .map_or(node.size, |text| text.len() as u64)
    } else {
        node.size
    };
    let rdev = metadata_rdev(node, node.file.as_deref().and_then(|id| db.writing(id)));
    Metadata {
        file_type: file_type(node),
        mode: node.mode,
        nlink,
        uid: node.owner,
        gid: node.group,
        size,
        atime: times.atime.into(),
        mtime: times.mtime.into(),
        ctime: times.ctime.into(),
        rdev,
        acl: node.acl.is_some(),
    }
}
fn file_type(node: &Node) -> FileType {
    if node.directory {
        FileType::Dir
    } else if node.is_link() {
        FileType::Symlink
    } else if node.rdev.is_some() {
        FileType::CharDevice
    } else {
        FileType::File
    }
}
fn check_home(db: &Db, uid: u32, path: &str, detail: &mut Option<String>) -> Result<()> {
    // Phase 2 (#133): an absent home belongs strictly to its account (raw UID or mapped OS Login
    // POSIX UID); no implicit `uid == 0` cross-account home bypass.
    if db.home_of(path).is_some_and(|owner| {
        owner != uid && os_cloud_iam::iam::checked_oslogin_posix_uid(owner) != Some(uid)
    }) {
        *detail = Some(format!("{path} is another account's home"));
        return Err(Errno::EACCES);
    }
    Ok(())
}
fn new_name(
    db: &Db,
    c: &Caller,
    dir: &Handle,
    name: &str,
    detail: &mut Option<String>,
) -> Result<(Node, String)> {
    check_component(name)?;
    let (parent, path) = c.dir(db, dir, EXEC)?;
    let path = join(&path, name);
    if read_only(db, &path) {
        return Err(Errno::EROFS);
    }
    if db.persisted_node(&path).is_some() {
        return Err(Errno::EEXIST);
    }
    inode::may_create(&c.credential.identity(), &parent, false)?;
    check_home(db, c.credential.uid, &path, detail)?;
    Ok((parent, path))
}
fn make(
    db: &mut Db,
    c: &Caller,
    dir: &Handle,
    name: &str,
    detail: &mut Option<String>,
    node: impl FnOnce(&Node) -> Node,
) -> Result<Node> {
    let (parent, path) = new_name(db, c, dir, name, detail)?;
    db.set_node(&path, &node(&parent));
    db.persisted_node(&path).ok_or(Errno::EIO)
}
fn call_mutates(call: &Call) -> Result<bool> {
    use Call::*;
    Ok(match call {
        Create { .. }
        | Mkdir { .. }
        | Mknod { .. }
        | Symlink { .. }
        | Link { .. }
        | Unlink { .. }
        | Rmdir { .. }
        | Rename { .. }
        | Setxattr { .. }
        | Removexattr { .. }
        | SetLen { .. }
        | wire::Call::Clone { .. } => true,
        Setattr { attr, .. } => *attr != SetAttr::default(),
        Open { options, .. } => {
            let access = options.access()?;
            access != Access::Path && (access.writes() || options.is_truncate())
        }
        _ => false,
    })
}

fn dispatch_with_claim_gen(
    db: &mut Db,
    request: &wire::Request,
    _ns: &str,
    instance_id: Option<&str>,
    ext_auth: Option<&crate::tenancy::AuthorizedSysroot>,
    expected_claim_gen: Option<u64>,
    detail: &mut Option<String>,
) -> Result<Value> {
    if db.meta("sysroot_id").is_none()
        || ext_auth.is_some_and(|e| e.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID)
    {
        return Err(Errno::EACCES);
    }
    crate::store::current_generation_with_claim(db, ext_auth, expected_claim_gen)?;
    if request.version != wire::VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let claim_generation = crate::store::active_claim_generation(db);
    if matches!(request.call, Call::Connect) {
        if request.session.is_some() {
            return Err(Errno::EINVAL);
        }
        let credential = if let Some(ext) = ext_auth {
            let cred = ext.credential.clone().ok_or(Errno::EACCES)?;
            if cred.token != auth::token_hash(&request.credential) {
                return Err(Errno::EACCES);
            }
            cred
        } else {
            return Err(Errno::EACCES);
        };
        credential
            .check_instance(instance_id)
            .map_err(|e| e.errno)?;
        authorize(&credential)?;
        if db.is_cloud_token_revoked(&credential.token, &credential.ns, claim_generation) {
            return Err(Errno::EACCES);
        }
        let session = wire::Session {
            id: auth::random_token(),
            secret: auth::random_token(),
        };
        let expires = auth::now() + wire::LEASE_SECONDS;
        db.run(
            "INSERT INTO vfs_sessions(id, secret, ns, expires, claim_generation) VALUES(?, ?, ?, ?, ?)",
            vec![
                text(&session.id),
                text(&auth::token_hash(&session.secret)),
                text(&credential.ns),
                int(expires),
                int(claim_generation),
            ],
        );
        db.set_expiry("vfs_session", &session.id, expires);
        let c = caller(db, &session, &request.credential, instance_id, ext_auth)?;
        let root = db.persisted_node("/").ok_or(Errno::EIO)?;
        return Ok(json!(wire::Connected {
            version: wire::VERSION,
            session,
            root: c.handle(root.ino),
            capabilities: os_vfs::profiles::CLOUD,
            lease_seconds: wire::LEASE_SECONDS
        }));
    }
    let c = caller(
        db,
        request.session.as_ref().ok_or(Errno::EACCES)?,
        &request.credential,
        instance_id,
        ext_auth,
    )?;
    if ext_auth.is_none_or(|e| e.read_only) && call_mutates(&request.call)? {
        return Err(Errno::EROFS);
    }
    let who = c.credential.identity();
    use Call::*;
    let ticket = match &request.call {
        Create { ticket, .. } | Open { ticket, .. } => Some(ticket),
        _ => None,
    };
    if let Some(ticket) = ticket {
        if !ticket_valid(ticket) {
            return Err(Errno::EINVAL);
        }
        #[derive(Deserialize)]
        struct Prior {
            request: Option<String>,
            result: Option<String>,
            cancelled: u8,
        }
        if let Some(prior) = db
            .rows::<Prior>(
                "SELECT request,result,cancelled FROM vfs_calls WHERE session = ? AND ticket = ?",
                vec![text(&c.session.id), text(ticket)],
            )
            .pop()
        {
            if prior.cancelled != 0 {
                return Err(Errno::ECANCELED);
            }
            let expected = serde_json::to_string(&request.call).map_err(|_| Errno::EIO)?;
            if prior.request.as_deref() != Some(expected.as_str()) {
                return Err(Errno::EINVAL);
            }
            let value: Value =
                serde_json::from_str(&prior.result.ok_or(Errno::EIO)?).map_err(|_| Errno::EIO)?;
            let open: OpenRef = serde_json::from_value(if value.is_array() {
                value[1].clone()
            } else {
                value.clone()
            })
            .map_err(|_| Errno::EIO)?;
            if !db.cloud_caller_granted(open.id, &c.credential.token) {
                return Err(Errno::EACCES);
            }
            c.opened(db, &open)?;
            return Ok(value);
        }
    }
    let result = match &request.call {
        Connect => unreachable!(),
        Renew => {
            let expires = auth::now() + wire::LEASE_SECONDS;
            db.run(
                "UPDATE vfs_sessions SET expires = ? WHERE id = ?",
                vec![int(expires), text(&c.session.id)],
            );
            db.set_expiry("vfs_session", &c.session.id, expires);
            db.run("UPDATE expiries SET due = ? WHERE kind = 'vfs_read' AND id IN (SELECT id FROM vfs_reads WHERE session = ?)",vec![int(expires),text(&c.session.id)]);
            db.run(
                "UPDATE vfs_uploads SET expires = ? WHERE session = ?",
                vec![int(expires), text(&c.session.id)],
            );
            db.run("UPDATE expiries SET due = ? WHERE kind = 'vfs_upload' AND id IN (SELECT id FROM vfs_uploads WHERE session = ?)",vec![int(expires),text(&c.session.id)]);
            json!(wire::LEASE_SECONDS)
        }
        Disconnect => {
            db.end_cloud_session(&c.session.id);
            Value::Null
        }
        Lookup { dir, name } => {
            let (node, _) = c.child(db, dir, name)?;
            json!(c.entry(db, &node))
        }
        Walk { dir, names } => {
            if names.len() > 1024 {
                return Err(Errno::E2BIG);
            }
            for name in names {
                check_component(name)?;
            }
            c.node(db, dir)?;
            let mut at = dir.clone();
            let mut out = Walked {
                entries: Vec::new(),
                stop: None,
            };
            for (index, name) in names.iter().enumerate() {
                let node = match c.child(db, &at, name) {
                    Ok((node, _)) => node,
                    Err(Errno::ENOENT) => {
                        out.stop = Some(Stop::Missing(index));
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let entry = c.entry(db, &node);
                at = entry.handle.clone();
                out.entries.push(entry);
                if index + 1 < names.len() {
                    if node.is_link() {
                        out.stop = Some(Stop::Symlink(index));
                        break;
                    }
                    if !node.directory {
                        out.stop = Some(Stop::NotDirectory(index));
                        break;
                    }
                }
            }
            json!(out)
        }
        Parent { dir } => {
            let (_, path) = c.dir(db, dir, 0)?;
            if path == "/" {
                Value::Null
            } else {
                let (parent, name) = path.rsplit_once('/').ok_or(Errno::EIO)?;
                let parent = if parent.is_empty() {
                    db.persisted_node("/")
                } else if db.image.is_some() {
                    db.node(parent)
                } else {
                    db.persisted_node(parent)
                }
                .ok_or(Errno::ENOENT)?;
                json!((c.entry(db, &parent), name))
            }
        }
        Metadata { handle } => json!(metadata(db, &c.node(db, handle)?)),
        OpenMetadata { open } => json!(metadata(db, &c.opened(db, open)?)),
        ReadDir { dir } => {
            let (_, path) = c.dir(db, dir, READ)?;
            let entries: Vec<_> = if db.image.is_some() {
                db.children(&path)
                    .into_iter()
                    .map(|(child_path, node)| DirEntry {
                        name: child_path.rsplit('/').next().unwrap_or("").into(),
                        node: NodeId {
                            ino: node.ino,
                            generation: c.claim_generation,
                        },
                        file_type: file_type(&node),
                    })
                    .collect()
            } else {
                #[derive(Deserialize)]
                struct Child {
                    path: String,
                    ino: u64,
                    file_type: FileType,
                }
                // Only names, identities and types are needed: avoid loading descendants or
                // computing their metadata/link counts inside this synchronous transaction.
                db.rows::<Child>(
                    "SELECT n.path,i.id AS ino,CASE WHEN i.directory = 1 THEN 'dir' WHEN i.link IS NOT NULL THEN 'symlink' WHEN i.rdev IS NOT NULL THEN 'char-device' ELSE 'file' END AS file_type FROM nodes n JOIN inodes i ON i.id = n.ino WHERE n.parent = ? AND n.path != ? ORDER BY n.path",
                    vec![text(&path), text(&path)],
                )
                .into_iter()
                .map(|child| DirEntry {
                    name: child.path.rsplit('/').next().unwrap_or("").into(),
                    node: NodeId {
                        ino: child.ino,
                        generation: c.claim_generation,
                    },
                    file_type: child.file_type,
                })
                .collect()
            };
            db.cloud_accessed(dir.node.ino);
            json!(entries)
        }
        ReadLink { handle } => {
            let node = c.node(db, handle)?;
            let target = node.link.ok_or(Errno::EINVAL)?;
            db.cloud_accessed(node.ino);
            json!(target)
        }
        Create {
            dir,
            name,
            mode,
            umask,
            options,
            ..
        } => {
            if matches!(options.access()?, Access::Exec | Access::Path) {
                return Err(Errno::EINVAL);
            }
            let node = match c.child(db, dir, name) {
                Ok((node, path)) => {
                    if (options.access()?.writes() || options.is_truncate()) && read_only(db, &path)
                    {
                        return Err(Errno::EROFS);
                    }
                    if options.is_create_new() {
                        return Err(Errno::EEXIST);
                    }
                    if node.directory {
                        return Err(Errno::EISDIR);
                    }
                    let open = c.open(db, node.clone(), options, false)?;
                    return remember(
                        db,
                        &c,
                        ticket,
                        &request.call,
                        json!((c.entry(db, &db.inode(node.ino).ok_or(Errno::EIO)?), open)),
                    );
                }
                Err(Errno::ENOENT) => make(db, &c, dir, name, detail, |p| {
                    permissions::created(&who, p, *mode, false, *umask)
                })?,
                Err(e) => return Err(e),
            };
            let mut node = node;
            node.file = Some(db.empty(c.credential.uid, ""));
            db.update_inode(&node);
            let open = c.open(db, node.clone(), options, true)?;
            json!((c.entry(db, &node), open))
        }
        Mkdir {
            dir,
            name,
            mode,
            umask,
        } => {
            let node = make(db, &c, dir, name, detail, |p| {
                permissions::created(&who, p, *mode, true, *umask)
            })?;
            json!(c.entry(db, &node))
        }
        Mknod {
            dir,
            name,
            mode,
            umask,
            rdev,
        } => {
            check_component(name)?;
            let (_, dir_path) = c.dir(db, dir, EXEC)?;
            let rdev = if (rdev.is_empty() || rdev == "0")
                && u32::from(*mode) & abi::S_IFMT == abi::S_IFCHR
            {
                crate::dev::driver(&dir_path).ok_or(Errno::EINVAL)?
            } else {
                rdev.as_str()
            };
            if rdev.is_empty() || rdev.len() > 255 {
                return Err(Errno::EINVAL);
            }
            if rdev != "snd" {
                return Err(Errno::EOPNOTSUPP);
            }
            c.credential.check_device(rdev).map_err(|e| e.errno)?;
            let path = join(&dir_path, name);
            if read_only(db, &path) {
                return Err(Errno::EROFS);
            }
            if crate::dev::driver(&dir_path) != Some(rdev) {
                return Err(Errno::EPERM);
            }
            if permissions::is_guest_id(who.id) {
                return Err(Errno::EPERM);
            }
            if db.persisted_node(&path).is_some() {
                return Err(Errno::EEXIST);
            }
            // The driver creates its inode, live state and expiry together. Unlike the
            // path driver's replace operation, VFS mknod requires an unused name.
            crate::dev::mknod(
                db,
                &kernel::Process {
                    cred: who.clone(),
                    umask: *umask,
                },
                &path,
                *mode,
                rdev,
            )
            .map_err(|error| {
                *detail = error.detail;
                error.errno
            })?;
            let node = db.persisted_node(&path).ok_or(Errno::EIO)?;
            json!(c.entry(db, &node))
        }
        Symlink { dir, name, target } => {
            inode::check_link_target(target)?;
            let node = make(db, &c, dir, name, detail, |p| {
                inode::new_symlink(&who, p, target)
            })?;
            json!(c.entry(db, &node))
        }
        Link { target, dir, name } => {
            let node = c.node(db, target)?;
            c.node(db, dir)?;
            check_component(name)?;
            let (parent, parent_path) = c.dir(db, dir, EXEC)?;
            let path = join(&parent_path, name);
            if read_only(db, &path) {
                return Err(Errno::EROFS);
            }
            if db.persisted_node(&path).is_some() {
                return Err(Errno::EEXIST);
            }
            // These drivers identify devices by pathname and cannot serve an alias.
            if node.is_device() {
                return Err(Errno::EPERM);
            }
            inode::may_link(&who, &node)?;
            unchanged_names(db, node.ino)?;
            if node.file.as_deref().is_some_and(|id| db.uploading(id)) {
                return Err(Errno::EBUSY);
            }
            inode::may_create(&who, &parent, false)?;
            check_home(db, c.credential.uid, &path, detail)?;
            if node.links == 0 {
                return Err(Errno::ENOENT);
            }
            db.set_node(&path, &node);
            let node = db.persisted_node(&path).ok_or(Errno::EIO)?;
            json!(c.entry(db, &node))
        }
        Unlink { dir, name } | Rmdir { dir, name } => {
            let (node, path) = c.child(db, dir, name)?;
            if read_only(db, &path) {
                return Err(Errno::EROFS);
            }
            // Device drivers own removal permissions and teardown, including their open
            // descriptors, voices, pending requests and disappearance notifications.
            if matches!(&request.call, Unlink { .. })
                && let Some(done) = db.unlink_device(&who, &path)
            {
                return done.map(|()| Value::Null).map_err(|error| {
                    *detail = error.detail;
                    error.errno
                });
            }
            let (parent, _) = c.dir(db, dir, 0)?;
            inode::may_delete(&who, &parent, &node)?;
            let directory = matches!(&request.call, Rmdir { .. });
            if node.directory != directory {
                return Err(if directory {
                    Errno::ENOTDIR
                } else {
                    Errno::EISDIR
                });
            }
            if node.is_device() {
                return Err(Errno::EPERM);
            }
            if directory && matches!(path.as_str(), "/dev" | "/dev/pts" | "/dev/snd") {
                return Err(Errno::EBUSY);
            }
            if directory && db.persisted_descendant(&path) {
                return Err(Errno::ENOTEMPTY);
            }
            db.set_times(node.ino, None, None);
            db.delete_node(&path);
            Value::Null
        }
        Rename {
            from_dir,
            from,
            to_dir,
            to,
            flags,
        } => {
            rename(db, &c, from_dir, from, to_dir, to, *flags, detail)?;
            Value::Null
        }
        Setattr { handle, attr } => {
            let original = c.node(db, handle)?;
            if *attr == SetAttr::default() {
                return Ok(json!(metadata(db, &original)));
            }
            let mut node = original.clone();
            if let Some(mode) = attr.mode {
                inode::chmod(&who, &mut node, mode)?;
            }
            inode::chown(&who, &mut node, attr.uid, attr.gid)?;
            inode::may_set_times(&who, &original, attr.atime, attr.mtime)?;
            if let Some(size) = attr.size {
                if original.directory {
                    return Err(Errno::EISDIR);
                }
                if !original.is_file() {
                    return Err(Errno::EINVAL);
                }
                inode::require(&who, &original, WRITE)?;
                if size > FILE_MAX {
                    return Err(Errno::EFBIG);
                }
            }
            unchanged_names(db, original.ino)?;
            let now = auth::clock();
            if let Some(size) = attr.size {
                db.cloud_truncate_at(&mut node, size, &c.credential, now)?;
            } else {
                db.update_inode_at(&node, now);
            }
            if attr.atime != abi::Time::Omit || attr.mtime != abi::Time::Omit {
                db.set_times_at(
                    node.ino,
                    inode::time(attr.atime, now),
                    inode::time(attr.mtime, now),
                    now,
                );
            }
            json!(metadata(db, &node))
        }
        Getxattr { handle, name } => {
            let node = c.node(db, handle)?;
            let space = xattr::space(name)?;
            xattr::readable(&who, &node, space)?;
            let value = if matches!(space, xattr::Space::Access | xattr::Space::Default) {
                serde_json::to_vec(&xattr::acl(&node, space)?).map_err(|_| Errno::EIO)?
            } else {
                db.xattrs(node.ino).remove(name).ok_or(Errno::ENODATA)?
            };
            json!(value)
        }
        Listxattr { handle } => {
            let node = c.node(db, handle)?;
            json!(xattr::listed(&who, &node, db.xattrs(node.ino).keys()))
        }
        Setxattr {
            handle,
            name,
            value,
            flags,
        } => {
            let mut node = c.node(db, handle)?;
            unchanged_names(db, node.ino)?;
            let space = xattr::space(name)?;
            xattr::settable(&who, &node, space)?;
            if matches!(space, xattr::Space::Access | xattr::Space::Default) {
                xattr::check_flags(flags.bits(), xattr::has_acl(&node, space))?;
                let entries = serde_json::from_slice(value).map_err(|_| Errno::EINVAL)?;
                xattr::set_acl(&who, &mut node, space, entries)?;
                db.update_inode(&node);
            } else {
                let mut attrs = db.xattrs(node.ino);
                xattr::check_flags(flags.bits(), attrs.contains_key(name))?;
                xattr::store(&mut attrs, name, value)?;
                db.set_xattrs(node.ino, &attrs);
                db.update_inode(&node);
            }
            Value::Null
        }
        Removexattr { handle, name } => {
            let mut node = c.node(db, handle)?;
            unchanged_names(db, node.ino)?;
            let space = xattr::space(name)?;
            xattr::settable(&who, &node, space)?;
            if matches!(space, xattr::Space::Access | xattr::Space::Default) {
                xattr::remove_acl(&mut node, space)?;
            } else {
                let mut attrs = db.xattrs(node.ino);
                attrs.remove(name).ok_or(Errno::ENODATA)?;
                db.set_xattrs(node.ino, &attrs);
            }
            db.update_inode(&node);
            Value::Null
        }
        Statfs => {
            const FREE: u64 = (1 << 50) / 4096;
            let (bytes, files) = db.usage();
            let used = bytes.div_ceil(4096);
            json!(StatFs {
                block_size: 4096,
                blocks: used + FREE,
                blocks_free: FREE,
                files: files + FREE,
                files_free: FREE,
                name_max: abi::NAME_MAX as u64,
            })
        }
        Open {
            handle, options, ..
        } => {
            let node = c.node(db, handle)?;
            json!(c.open(db, node, options, false)?)
        }
        CancelOpen { ticket } => {
            // No create/open accepted such a ticket: there is nothing to cancel or record.
            if !ticket_valid(ticket) {
                return Ok(Value::Null);
            }
            #[derive(Deserialize)]
            struct Id {
                open: Option<u64>,
            }
            if let Some(id) = db
                .rows::<Id>(
                    "SELECT open FROM vfs_calls WHERE session = ? AND ticket = ?",
                    vec![text(&c.session.id), text(ticket)],
                )
                .pop()
                .and_then(|r| r.open)
            {
                // Phase 2 (#133): strictly require caller's own open grant (or ungranted orphan);
                // no implicit `uid == 0` cross-caller FD release bypass.
                let allowed = db.cloud_caller_granted(id, &c.credential.token)
                    || !db.cloud_granted(id, &c.session.ns);
                if !allowed {
                    return Err(Errno::EACCES);
                }
                db.release_cloud_open(id, false);
            }
            db.run("INSERT INTO vfs_calls(session,ticket,cancelled) VALUES(?,?,1) ON CONFLICT(session,ticket) DO UPDATE SET cancelled=1, credential=NULL, request=NULL, result=NULL, open=NULL",vec![text(&c.session.id),text(ticket)]);
            Value::Null
        }
        SetLen { open, size } => {
            let mut node = c.opened(db, open)?;
            if open.access == Access::Path {
                return Err(Errno::EBADF);
            }
            if !open.access.writes() || !node.is_file() {
                return Err(Errno::EINVAL);
            }
            unchanged_names(db, node.ino)?;
            db.cloud_truncate(&mut node, *size, c.actor())?;
            Value::Null
        }
        Sync { open, .. } => {
            c.opened(db, open)?;
            if open.access == Access::Path {
                return Err(Errno::EBADF);
            }
            Value::Null
        }
        Release { open } => {
            // Cleanup can retire a revoked tombstone; it never renews the open's grant.
            c.open_row(db, open)?;
            db.release_cloud_open(open.id, false);
            Value::Null
        }
        wire::Call::Clone { source, target } => {
            let src_node = c.opened(db, source)?;
            let mut dst_node = c.opened(db, target)?;
            if !matches!(source.access, Access::Read | Access::ReadWrite) || !target.access.writes()
            {
                return Err(Errno::EBADF);
            }
            if src_node.directory || dst_node.directory {
                return Err(Errno::EISDIR);
            }
            if !src_node.is_file() || !dst_node.is_file() || src_node.ino == dst_node.ino {
                return Err(Errno::EINVAL);
            }
            if db
                .names(src_node.ino)
                .iter()
                .any(|path| crate::sys::generated(db, path).is_some())
            {
                return Err(Errno::EOPNOTSUPP);
            }
            unchanged_names(db, dst_node.ino)?;
            if src_node.file.as_deref().is_some_and(|id| db.uploading(id))
                || dst_node.file.as_deref().is_some_and(|id| db.uploading(id))
            {
                return Err(Errno::EBUSY);
            }
            db.cloud_clone(&src_node, &mut dst_node, c.actor())?;
            db.cloud_accessed(src_node.ino);
            Value::Null
        }
        TryLock { .. }
        | Lock { .. }
        | AckLock { .. }
        | CancelLock { .. }
        | Unlock { .. }
        | TestLock { .. } => locks(db, &c, &request.call)?,
    };
    remember(db, &c, ticket, &request.call, result)
}
fn remember(
    db: &mut Db,
    c: &Caller,
    ticket: Option<&String>,
    call: &Call,
    result: Value,
) -> Result<Value> {
    if let Some(ticket) = ticket {
        let open = if result.is_array() {
            result[1]["id"].as_u64()
        } else {
            result["id"].as_u64()
        }
        .ok_or(Errno::EIO)?;
        let request = serde_json::to_string(call).map_err(|_| Errno::EIO)?;
        db.run(
            "INSERT INTO vfs_calls(session,ticket,credential,request,result,open) VALUES(?,?,?,?,?,?)",
            vec![
                text(&c.session.id),
                text(ticket),
                text(&c.credential.token),
                text(&request),
                text(&result.to_string()),
                int(open),
            ],
        );
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn rename(
    db: &mut Db,
    c: &Caller,
    from_dir: &Handle,
    from: &str,
    to_dir: &Handle,
    to: &str,
    flags: RenameFlags,
    detail: &mut Option<String>,
) -> Result<()> {
    if flags.bits() & !RenameFlags::NOREPLACE.bits() != 0 {
        return Err(Errno::EINVAL);
    }
    c.node(db, from_dir)?;
    c.node(db, to_dir)?;
    let (source, old) = c.child(db, from_dir, from)?;
    check_component(to)?;
    let (dest_parent, dest) = c.dir(db, to_dir, EXEC)?;
    let new = join(&dest, to);
    let existing = if db.image.is_some() {
        db.node(&new)
    } else {
        db.persisted_node(&new)
    };
    if existing.is_some() && flags.contains(RenameFlags::NOREPLACE) {
        return Err(Errno::EEXIST);
    }
    if existing.as_ref().is_some_and(|t| t.ino == source.ino) {
        return Ok(());
    }
    if source.directory && (dest == old || dest.starts_with(&format!("{old}/"))) {
        return Err(Errno::EINVAL);
    }
    // A driver knows its device by name; rename cannot move or replace it without teardown.
    if source.is_device() || existing.as_ref().is_some_and(Node::is_device) {
        return Err(Errno::EPERM);
    }
    if read_only(db, &old)
        || read_only(db, &new)
        || (source.directory && read_only_descendant(db, &old))
        || read_only_descendant(db, &new)
    {
        return Err(Errno::EROFS);
    }
    let (parent, _) = c.dir(db, from_dir, 0)?;
    let who = c.credential.identity();
    inode::may_delete(&who, &parent, &source)?;
    match &existing {
        Some(target) => {
            inode::may_delete(&who, &dest_parent, target)?;
            if source.directory != target.directory {
                return Err(if source.directory {
                    Errno::ENOTDIR
                } else {
                    Errno::EISDIR
                });
            }
        }
        None => {
            inode::may_create(&who, &dest_parent, false)?;
            check_home(db, c.credential.uid, &new, detail)?;
        }
    }
    if source.directory && parent.ino != dest_parent.ino {
        inode::require(&who, &source, WRITE)?;
    }
    if let Some(target) = &existing
        && target.directory
        && db.persisted_descendant(&new)
    {
        return Err(Errno::ENOTEMPTY);
    }
    if source.directory
        && (matches!(old.as_str(), "/dev" | "/dev/pts" | "/dev/snd")
            || !db
            .rows::<Value>(
                "SELECT 1 FROM nodes n JOIN inodes i ON i.id = n.ino WHERE (n.path = ? OR instr(n.path, ?) = 1) AND i.rdev IS NOT NULL LIMIT 1",
                vec![text(&old), text(&format!("{old}/"))],
            )
            .is_empty())
    {
        return Err(Errno::EPERM);
    }
    // Only usermod moves a registered home and updates the account's path. Match a whole
    // path component, including homes not created yet.
    if source.directory
        && !db
            .rows::<Value>(
                "SELECT 1 FROM users WHERE home = ? OR instr(home, ?) = 1 LIMIT 1",
                vec![text(&old), text(&format!("{old}/"))],
            )
            .is_empty()
    {
        return Err(Errno::EBUSY);
    }
    if let Some(target) = &existing {
        db.set_times(target.ino, None, None);
    }
    db.move_names(&old, &new);
    db.set_times(source.ino, None, None);
    Ok(())
}

impl Db {
    fn has_revoked_tokens_table(&self) -> bool {
        !self
            .rows::<Value>(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vfs_revoked_tokens' LIMIT 1",
                vec![],
            )
            .is_empty()
    }
    fn ensure_revoked_tokens_table(&mut self) {
        self.run(
            "CREATE TABLE IF NOT EXISTS vfs_revoked_tokens(\
                credential TEXT NOT NULL, \
                ns TEXT NOT NULL DEFAULT '', \
                claim_generation INTEGER NOT NULL DEFAULT 0, \
                revoked_at INTEGER NOT NULL, \
                PRIMARY KEY(credential, ns, claim_generation)\
             )",
            vec![],
        );
    }
    /// Record a durable tombstone for a revoked/rotated credential token hash on a secondary DO
    /// so delayed duplicate `inherit` events and pre-rotation in-flight opens can NEVER resurrect
    /// or insert a grant for it (H6).
    pub(crate) fn record_revoked_cloud_token(
        &mut self,
        credential: &str,
        ns: &str,
        claim_generation: u64,
        now: u64,
    ) {
        if credential.is_empty() {
            return;
        }
        self.ensure_revoked_tokens_table();
        self.run(
            "INSERT OR IGNORE INTO vfs_revoked_tokens(credential, ns, claim_generation, revoked_at) \
             VALUES(?, ?, ?, ?)",
            vec![text(credential), text(ns), int(claim_generation), int(now)],
        );
    }
    /// Return `true` if `credential` has a durable revocation tombstone on this secondary DO
    /// matching `(ns, claim_generation)` (treating `""` / `0` as wildcards).
    pub(crate) fn is_cloud_token_revoked(
        &self,
        credential: &str,
        ns: &str,
        claim_generation: u64,
    ) -> bool {
        if self.meta("sysroot_id").is_none()
            || credential.is_empty()
            || !self.has_revoked_tokens_table()
        {
            return false;
        }
        !self
            .rows::<Value>(
                "SELECT 1 FROM vfs_revoked_tokens \
                 WHERE credential = ?1 \
                   AND (ns = '' OR ?2 = '' OR ns = ?2) \
                   AND (claim_generation = 0 OR ?3 = 0 OR claim_generation = ?3) \
                 LIMIT 1",
                vec![text(credential), text(ns), int(claim_generation)],
            )
            .is_empty()
    }
    fn cloud_caller_granted(&self, open: u64, credential: &str) -> bool {
        if self.meta("sysroot_id").is_some() {
            // Secondary sysroot DOs rely on Worker-verified credentials from primary AUTHORITY;
            // the local `credentials` table is empty on secondary DOs.
            if self.has_revoked_tokens_table() {
                return !self
                    .rows::<Value>(
                        "SELECT 1 FROM vfs_open_grants g \
                         JOIN vfs_opens o ON o.id = g.open \
                         JOIN vfs_sessions s ON s.id = o.session \
                         WHERE g.open = ?1 AND g.credential = ?2 \
                           AND NOT EXISTS (\
                               SELECT 1 FROM vfs_revoked_tokens r \
                               WHERE r.credential = g.credential \
                                 AND (r.ns = '' OR r.ns = s.ns) \
                                 AND (r.claim_generation = 0 OR r.claim_generation = o.claim_generation)\
                           ) \
                         LIMIT 1",
                        vec![int(open), text(credential)],
                    )
                    .is_empty();
            }
            return !self
                .rows::<Value>(
                    "SELECT 1 FROM vfs_open_grants WHERE open = ? AND credential = ? LIMIT 1",
                    vec![int(open), text(credential)],
                )
                .is_empty();
        }
        !self
            .rows::<Value>(
                "SELECT 1 FROM vfs_open_grants g JOIN credentials c ON c.token = g.credential WHERE g.open = ? AND g.credential = ? AND c.expires > ? AND c.cloud_access != 0 LIMIT 1",
                vec![int(open), text(credential), int(auth::now())],
            )
            .is_empty()
    }
    fn cloud_granted(&self, open: u64, ns: &str) -> bool {
        if self.meta("sysroot_id").is_some() {
            if self.has_revoked_tokens_table() {
                let active_gen = crate::store::active_claim_generation(self);
                return !self
                    .rows::<Value>(
                        "SELECT 1 FROM vfs_open_grants g \
                         WHERE g.open = ?1 \
                           AND NOT EXISTS (\
                               SELECT 1 FROM vfs_revoked_tokens r \
                               WHERE r.credential = g.credential \
                                 AND (r.ns = '' OR ?2 = '' OR r.ns = ?2) \
                                 AND (r.claim_generation = 0 OR r.claim_generation = ?3)\
                           ) \
                         LIMIT 1",
                        vec![int(open), text(ns), int(active_gen)],
                    )
                    .is_empty();
            }
            return !self
                .rows::<Value>(
                    "SELECT 1 FROM vfs_open_grants WHERE open = ? LIMIT 1",
                    vec![int(open)],
                )
                .is_empty();
        }
        !self.rows::<Value>(
            "SELECT 1 FROM vfs_open_grants g JOIN credentials c ON c.token = g.credential WHERE g.open = ? AND c.ns = ? AND c.expires > ? AND c.cloud_access != 0 LIMIT 1",
            vec![int(open), text(ns), int(auth::now())],
        ).is_empty()
    }
    /// Exec inherits existing grants without transferring them away from a fork still
    /// holding the old token. A revoked/expired token cannot acquire a successor grant.
    pub(crate) fn inherit_cloud_opens(&mut self, ns: &str, old: &str, new: &str) {
        self.run(
            "INSERT OR IGNORE INTO vfs_open_grants(open, credential) SELECT g.open, successor.token FROM vfs_open_grants g JOIN vfs_opens o ON o.id = g.open JOIN credentials prior ON prior.token = g.credential JOIN credentials successor ON successor.token = ? WHERE g.credential = ? AND o.revoked = 0 AND prior.ns = ? AND successor.ns = prior.ns AND successor.owner = prior.owner AND prior.expires > ? AND successor.expires > ? AND prior.cloud_access != 0 AND successor.cloud_access != 0",
            vec![text(new), text(old), text(ns), int(auth::now()), int(auth::now())],
        );
    }
    /// Secondary `cloudfs` DO equivalent of [`Self::inherit_cloud_opens`]: called strictly from
    /// the primary `AUTHORITY("filesystem")` DO after verifying credential lineage, expiry,
    /// `cloud_access`, and sysroot scope (secondary DOs do not hold a local `credentials` table).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn inherit_cloud_opens_secondary(&mut self, ns: &str, old: &str, new: &str) {
        self.inherit_cloud_opens_secondary_for_gen(ns, old, new, 0);
    }
    /// Generation-scoped secondary `cloudfs` DO grant inheritance (`claim_generation == 0`
    /// matches legacy untracked rows).
    pub(crate) fn inherit_cloud_opens_secondary_for_gen(
        &mut self,
        ns: &str,
        old: &str,
        new: &str,
        claim_generation: u64,
    ) {
        if self.meta("sysroot_id").is_none() || old.is_empty() || new.is_empty() {
            return;
        }
        // H6: Never inherit into or from a token already tombstoned on this secondary DO.
        if self.is_cloud_token_revoked(new, ns, claim_generation)
            || self.is_cloud_token_revoked(old, ns, claim_generation)
        {
            return;
        }
        if claim_generation > 0 {
            self.run(
                "INSERT OR IGNORE INTO vfs_open_grants(open, credential) \
                 SELECT g.open, ? \
                 FROM vfs_open_grants g \
                 JOIN vfs_opens o ON o.id = g.open \
                 JOIN vfs_sessions s ON s.id = o.session \
                 WHERE g.credential = ? AND o.revoked = 0 AND s.ns = ? AND o.claim_generation = ?",
                vec![text(new), text(old), text(ns), int(claim_generation)],
            );
        } else {
            self.run(
                "INSERT OR IGNORE INTO vfs_open_grants(open, credential) \
                 SELECT g.open, ? \
                 FROM vfs_open_grants g \
                 JOIN vfs_opens o ON o.id = g.open \
                 JOIN vfs_sessions s ON s.id = o.session \
                 WHERE g.credential = ? AND o.revoked = 0 AND s.ns = ?",
                vec![text(new), text(old), text(ns)],
            );
        }
    }
    pub(crate) fn cloud_accessed(&mut self, ino: u64) {
        if crate::system::immutable_inode(ino) {
            return;
        }
        let times = self.times(ino);
        let now = auth::clock();
        if times.atime <= times.mtime
            || times.atime <= times.ctime
            || now.0.saturating_sub(times.atime.0) >= 86400
        {
            self.run(
                "UPDATE inodes SET atime = ?, atime_ns = ? WHERE id = ?",
                vec![int(now.0), int(now.1), int(ino)],
            );
        }
    }
    pub(crate) fn release_cloud_open(&mut self, id: u64, revoked: bool) {
        #[derive(Deserialize)]
        struct UploadId {
            id: String,
        }
        for upload in
            self.rows::<UploadId>("SELECT id FROM vfs_uploads WHERE open = ?", vec![int(id)])
        {
            self.expire_cloud_upload(&upload.id);
        }
        let rows = self.rows::<OpenRow>("SELECT * FROM vfs_opens WHERE id = ?", vec![int(id)]);
        for row in rows {
            self.run(
                "DELETE FROM vfs_open_grants WHERE open = ?",
                vec![int(row.id)],
            );
            if revoked {
                self.run(
                    "UPDATE vfs_opens SET revoked = 1 WHERE id = ?",
                    vec![int(id)],
                );
            } else {
                self.run("DELETE FROM vfs_opens WHERE id = ?", vec![int(id)]);
            }
            self.cloud_unlock_owner(row.ino, id);
            self.forget(row.ino);
        }
    }
    pub(crate) fn revoke_cloud_opens(&mut self, hash: &str) {
        self.revoke_cloud_opens_scoped(hash, "", 0);
    }
    /// Namespace- and generation-scoped secondary `cloudfs` grant revocation (`ns == ""` and
    /// `claim_generation == 0` act as wildcards for legacy callers).
    pub(crate) fn revoke_cloud_opens_scoped(
        &mut self,
        hash: &str,
        ns_filter: &str,
        claim_generation: u64,
    ) {
        if self.meta("sysroot_id").is_some() && !hash.is_empty() {
            self.record_revoked_cloud_token(hash, ns_filter, claim_generation, auth::now());
        }
        let rows = if !ns_filter.is_empty() && claim_generation > 0 {
            let rows = self.rows::<OpenRow>(
                "SELECT o.* FROM vfs_opens o \
                 JOIN vfs_open_grants g ON g.open = o.id \
                 JOIN vfs_sessions s ON s.id = o.session \
                 WHERE g.credential = ? AND o.revoked = 0 AND s.ns = ? AND o.claim_generation = ?",
                vec![text(hash), text(ns_filter), int(claim_generation)],
            );
            self.run(
                "DELETE FROM vfs_open_grants \
                 WHERE credential = ? AND open IN (\
                     SELECT o.id FROM vfs_opens o JOIN vfs_sessions s ON s.id = o.session \
                     WHERE s.ns = ? AND o.claim_generation = ?\
                 )",
                vec![text(hash), text(ns_filter), int(claim_generation)],
            );
            rows
        } else if !ns_filter.is_empty() {
            let rows = self.rows::<OpenRow>(
                "SELECT o.* FROM vfs_opens o \
                 JOIN vfs_open_grants g ON g.open = o.id \
                 JOIN vfs_sessions s ON s.id = o.session \
                 WHERE g.credential = ? AND o.revoked = 0 AND s.ns = ?",
                vec![text(hash), text(ns_filter)],
            );
            self.run(
                "DELETE FROM vfs_open_grants \
                 WHERE credential = ? AND open IN (\
                     SELECT o.id FROM vfs_opens o JOIN vfs_sessions s ON s.id = o.session \
                     WHERE s.ns = ?\
                 )",
                vec![text(hash), text(ns_filter)],
            );
            rows
        } else if claim_generation > 0 {
            let rows = self.rows::<OpenRow>(
                "SELECT o.* FROM vfs_opens o \
                 JOIN vfs_open_grants g ON g.open = o.id \
                 WHERE g.credential = ? AND o.revoked = 0 AND o.claim_generation = ?",
                vec![text(hash), int(claim_generation)],
            );
            self.run(
                "DELETE FROM vfs_open_grants \
                 WHERE credential = ? AND open IN (\
                     SELECT id FROM vfs_opens WHERE claim_generation = ?\
                 )",
                vec![text(hash), int(claim_generation)],
            );
            rows
        } else {
            let rows = self.rows::<OpenRow>(
                "SELECT o.* FROM vfs_opens o JOIN vfs_open_grants g ON g.open = o.id WHERE g.credential = ? AND o.revoked = 0",
                vec![text(hash)],
            );
            self.run(
                "DELETE FROM vfs_open_grants WHERE credential = ?",
                vec![text(hash)],
            );
            rows
        };
        for row in rows {
            let ns = self
                .rows::<SessionRow>(
                    "SELECT * FROM vfs_sessions WHERE id = ?",
                    vec![text(&row.session)],
                )
                .pop();
            if ns.is_none_or(|s| !self.cloud_granted(row.id, &s.ns)) {
                self.release_cloud_open(row.id, true);
            }
        }
    }
    pub(crate) fn end_cloud_session(&mut self, id: &str) {
        #[derive(Deserialize)]
        struct RowId {
            id: String,
        }
        for read in self.rows::<RowId>("SELECT id FROM vfs_reads WHERE session = ?", vec![text(id)])
        {
            self.end_cloud_read(&read.id);
        }
        for upload in self.rows::<RowId>(
            "SELECT id FROM vfs_uploads WHERE session = ?",
            vec![text(id)],
        ) {
            self.expire_cloud_upload(&upload.id);
        }
        let rows =
            self.rows::<OpenRow>("SELECT * FROM vfs_opens WHERE session = ?", vec![text(id)]);
        for row in rows {
            self.release_cloud_open(row.id, false);
        }
        self.run("DELETE FROM vfs_calls WHERE session = ?", vec![text(id)]);
        self.run("DELETE FROM vfs_sessions WHERE id = ?", vec![text(id)]);
        self.clear_expiry("vfs_session", id);
    }
    pub(crate) fn sweep_cloud(&mut self) {
        let rows = self.rows::<SessionRow>(
            "SELECT * FROM vfs_sessions WHERE expires <= ?",
            vec![int(auth::now())],
        );
        for row in rows {
            self.end_cloud_session(&row.id);
        }
        if self.meta("sysroot_id").is_none() {
            self.run("DELETE FROM vfs_open_grants WHERE credential NOT IN (SELECT token FROM credentials WHERE expires > ? AND cloud_access != 0)", vec![int(auth::now())]);
            let rows = self.rows::<OpenRow>("SELECT o.* FROM vfs_opens o WHERE o.revoked = 0 AND NOT EXISTS (SELECT 1 FROM vfs_open_grants g WHERE g.open = o.id)", vec![]);
            for row in rows {
                self.release_cloud_open(row.id, true);
            }
        }
    }
}

use os_vfs::locks::{self as advisory, Held, Locks};
fn locks(db: &mut Db, c: &Caller, call: &Call) -> Result<Value> {
    use Call::*;
    let (open, family, range, kind) = match call {
        TryLock {
            open,
            family,
            range,
            kind,
        }
        | Lock {
            open,
            family,
            range,
            kind,
            ..
        } => (open, *family, *range, Some(*kind)),
        Unlock {
            open,
            family,
            range,
        } => (open, *family, *range, None),
        TestLock { open, range, .. } => (open, LockFamily::Posix, *range, None),
        AckLock { open, .. } | CancelLock { open, .. } => {
            (open, LockFamily::Posix, LockRange::WHOLE, None)
        }
        _ => return Err(Errno::EINVAL),
    };
    // A ticket no lock request could carry named nothing to cancel.
    if let CancelLock { ticket, .. } = call
        && !ticket_valid(ticket)
    {
        return Ok(Value::Null);
    }
    if matches!(call, CancelLock { .. }) && c.open_row(db, open)?.revoked != 0 {
        return Ok(Value::Null);
    }
    let node = c.opened(db, open)?;
    advisory::validate(open.access, family, kind, range)?;
    let mut state = db.cloud_locks(node.ino);
    let out = match call {
        TryLock { kind, .. } | Lock { kind, .. } => {
            let ticket = if let Lock { ticket, .. } = call {
                Some(ticket.as_str())
            } else {
                None
            };
            if let Some(t) = ticket
                && ticket_valid(t)
                && db.cloud_lock_cancelled(open.id, t)
            {
                return Err(Errno::ECANCELED);
            }
            // Only a new blocking POSIX request can queue and so close a wait cycle; polling
            // an existing wait, try-locks and flock never look at other inodes. This inode's
            // own table is `state`, not its stored copy.
            let polling = ticket.is_some_and(|t| {
                state
                    .waits
                    .iter()
                    .any(|w| w.lock.owner == open.id && w.ticket == t)
            });
            let all = if ticket.is_some() && family == LockFamily::Posix && !polling {
                db.rows::<LockRow>(
                    "SELECT state FROM vfs_locks WHERE ino != ?",
                    vec![int(node.ino)],
                )
                .into_iter()
                .map(|r| serde_json::from_str(&r.state).map_err(|_| Errno::EIO))
                .collect::<Result<Vec<Locks>>>()?
            } else {
                Vec::new()
            };
            let acquired = state.acquire(
                Held {
                    owner: open.id,
                    family,
                    kind: *kind,
                    range,
                    ticket: None,
                },
                ticket,
                &all,
            );
            let granted = match acquired {
                Ok(granted) => granted,
                Err(e) => {
                    db.save_cloud_locks(node.ino, &mut state);
                    return Err(e);
                }
            };
            if ticket.is_some() {
                json!(granted)
            } else {
                Value::Null
            }
        }
        Unlock { .. } => {
            state.carve(open.id, family, range);
            state.wake();
            Value::Null
        }
        AckLock { ticket, .. } => {
            state.acknowledge(open.id, ticket);
            Value::Null
        }
        CancelLock { ticket, .. } => {
            state.cancel(open.id, ticket);
            Value::Null
        }
        TestLock { kind, .. } => json!(state.conflict(&Held {
            owner: open.id,
            family,
            kind: *kind,
            range,
            ticket: None
        })),
        _ => return Err(Errno::EINVAL),
    };
    db.save_cloud_locks(node.ino, &mut state);
    Ok(out)
}
#[derive(Deserialize)]
struct LockRow {
    state: String,
}
impl Db {
    fn cloud_lock_cancelled(&self, open: u64, ticket: &str) -> bool {
        !self
            .rows::<Value>(
                "SELECT 1 FROM vfs_lock_cancels WHERE open = ? AND ticket = ? LIMIT 1",
                vec![int(open), text(ticket)],
            )
            .is_empty()
    }
    fn cloud_locks(&self, ino: u64) -> Locks {
        self.rows::<LockRow>("SELECT state FROM vfs_locks WHERE ino = ?", vec![int(ino)])
            .pop()
            .map(|r| serde_json::from_str(&r.state).expect("stored locks"))
            .unwrap_or_default()
    }
    fn save_cloud_locks(&mut self, ino: u64, state: &mut Locks) {
        for (owner, ticket) in std::mem::take(&mut state.cancelled) {
            self.run(
                "INSERT OR IGNORE INTO vfs_lock_cancels(open, ticket) VALUES(?, ?)",
                vec![int(owner), text(&ticket)],
            );
        }
        if state.held.is_empty() && state.waits.is_empty() && state.displaced.is_empty() {
            self.run("DELETE FROM vfs_locks WHERE ino = ?", vec![int(ino)]);
        } else {
            self.run("INSERT INTO vfs_locks(ino,state) VALUES(?,?) ON CONFLICT(ino) DO UPDATE SET state=excluded.state",vec![int(ino),text(&json!(state).to_string())]);
        }
    }
    fn cloud_unlock_owner(&mut self, ino: u64, owner: u64) {
        self.run(
            "DELETE FROM vfs_lock_cancels WHERE open = ?",
            vec![int(owner)],
        );
        let mut state = self.cloud_locks(ino);
        state.release(owner);
        self.save_cloud_locks(ino, &mut state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_session_row(
        id: &str,
        raw_secret: &str,
        ns: &str,
        expires: u64,
        claim_generation: u64,
    ) -> SessionRow {
        SessionRow {
            id: id.to_string(),
            secret: auth::token_hash(raw_secret),
            ns: ns.to_string(),
            expires,
            claim_generation,
        }
    }

    fn make_handle(
        key: &[u8; 48],
        fs: &FsId,
        claim_generation: u64,
        session_id: &str,
        ino: u64,
        generation: u64,
    ) -> Handle {
        let node = NodeId { ino, generation };
        Handle {
            fs: fs.clone(),
            node,
            proof: URL_SAFE_NO_PAD.encode(
                proof_mac(key, fs, claim_generation, session_id, node)
                    .finalize()
                    .into_bytes(),
            ),
        }
    }

    #[test]
    fn check_fs_session_row_enforces_secret_namespace_and_expiry() {
        let now = 1_700_000_000;
        let row = make_session_row("sess-a", "sec-a", "user:1001", now + 3600, 1);

        // Missing X-Fs-Session / X-Fs-Secret -> EACCES.
        assert_eq!(
            check_fs_session_row(Some(row), "user:1001", None, 1, now).err(),
            Some(Errno::EACCES)
        );

        // Non-existent session row -> ENOTCONN.
        assert_eq!(
            check_fs_session_row(None, "user:1001", Some(("sess-a", "sec-a")), 1, now).err(),
            Some(Errno::ENOTCONN)
        );

        // Wrong secret -> EACCES.
        let row = make_session_row("sess-a", "sec-a", "user:1001", now + 3600, 1);
        assert_eq!(
            check_fs_session_row(Some(row), "user:1001", Some(("sess-a", "wrong")), 1, now).err(),
            Some(Errno::EACCES)
        );

        // Cross-namespace session -> EACCES.
        let row = make_session_row("sess-a", "sec-a", "user:1002", now + 3600, 1);
        assert_eq!(
            check_fs_session_row(Some(row), "user:1001", Some(("sess-a", "sec-a")), 1, now).err(),
            Some(Errno::EACCES)
        );

        // Stale claim_generation -> ESTALE!
        let stale_gen = make_session_row("sess-a", "sec-a", "user:1001", now + 3600, 1);
        assert_eq!(
            check_fs_session_row(Some(stale_gen), "user:1001", Some(("sess-a", "sec-a")), 2, now)
                .err(),
            Some(Errno::ESTALE)
        );

        // Expired session (`expires <= now`) -> ENOTCONN.
        let expired = make_session_row("sess-a", "sec-a", "user:1001", now, 1);
        assert_eq!(
            check_fs_session_row(Some(expired), "user:1001", Some(("sess-a", "sec-a")), 1, now)
                .err(),
            Some(Errno::ENOTCONN)
        );

        // Matching session, namespace, secret, generation, and future expiry -> Ok.
        let valid = make_session_row("sess-a", "sec-a", "user:1001", now + 60, 3);
        let checked =
            check_fs_session_row(Some(valid), "user:1001", Some(("sess-a", "sec-a")), 3, now)
                .unwrap();
        assert_eq!(checked.id, "sess-a");
        assert_eq!(checked.claim_generation, 3);
    }

    #[test]
    fn verify_handle_proof_and_open_row_reject_cross_session_capabilities() {
        let key = [0x5au8; 48];
        let fs = FsId("cloud:test".to_string());

        let handle_a = make_handle(&key, &fs, 1, "sess-a", 42, 1);
        // HMAC-SHA384 produces a 48-byte tag -> 64-char unpadded base64url string.
        assert_eq!(handle_a.proof.len(), 64);
        assert_eq!(URL_SAFE_NO_PAD.decode(&handle_a.proof).unwrap().len(), 48);
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 1, "sess-a", &handle_a),
            Ok(())
        );
        // Non-1 monotonic generation (e.g. gen 3 after delete+recreate) works when bound properly!
        let handle_gen3 = make_handle(&key, &fs, 3, "sess-a", 42, 3);
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 3, "sess-a", &handle_gen3),
            Ok(())
        );
        // Handle with tampered proof computed under gen 1 but node.generation=3 -> EACCES.
        let mismatched_mac = make_handle(&key, &fs, 1, "sess-a", 42, 3);
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 3, "sess-a", &mismatched_mac),
            Err(Errno::EACCES)
        );
        // Truncated 32-byte legacy HMAC-SHA256-sized tag is rejected.
        let mut short_handle = handle_a.clone();
        short_handle.proof = URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 1, "sess-a", &short_handle),
            Err(Errno::EACCES)
        );
        // Handle minted for `sess-a` rejected when presented under `sess-b` in the same namespace!
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 1, "sess-b", &handle_a),
            Err(Errno::EACCES)
        );
        // Wrong FsId -> EACCES.
        assert_eq!(
            verify_handle_proof_for_session(
                &key,
                &FsId("cloud:other".into()),
                1,
                "sess-a",
                &handle_a
            ),
            Err(Errno::EACCES)
        );
        // Stale generation -> ESTALE!
        let stale_handle = make_handle(&key, &fs, 2, "sess-a", 42, 2);
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 1, "sess-a", &stale_handle),
            Err(Errno::ESTALE)
        );
        assert_eq!(
            verify_handle_proof_for_session(&key, &fs, 3, "sess-a", &stale_handle),
            Err(Errno::ESTALE)
        );

        // OpenRef bound to `sess-a` and generation 2 succeeds for gen 2, fails ESTALE on gen 3,
        // and fails `EACCES` for `sess-b` or revoked.
        let open = OpenRef {
            fs: fs.clone(),
            id: 7,
            node: NodeId {
                ino: 42,
                generation: 2,
            },
            access: Access::Path,
        };
        let open_row = OpenRow {
            id: 7,
            session: "sess-a".to_string(),
            ino: 42,
            access: serde_json::to_string(&Access::Path).unwrap(),
            revoked: 0,
            claim_generation: 2,
        };
        assert_eq!(open_row.id, 7);
        assert_eq!(
            check_open_row_for_session(&fs, 2, "sess-a", &open_row, &open),
            Ok(())
        );
        assert_eq!(
            check_open_row_for_session(&fs, 3, "sess-a", &open_row, &open),
            Err(Errno::ESTALE)
        );
        let stale_open_ref = OpenRef {
            node: NodeId {
                ino: 42,
                generation: 1,
            },
            ..open.clone()
        };
        assert_eq!(
            check_open_row_for_session(&fs, 2, "sess-a", &open_row, &stale_open_ref),
            Err(Errno::ESTALE)
        );
        assert_eq!(
            check_open_row_for_session(&fs, 2, "sess-b", &open_row, &open),
            Err(Errno::EACCES)
        );
        let revoked_row = OpenRow {
            revoked: 1,
            ..open_row
        };
        assert_eq!(
            check_open_row_for_session(&fs, 2, "sess-a", &revoked_row, &open),
            Err(Errno::EACCES)
        );
    }

    #[cfg(unix)]
    #[test]
    fn phase2_strips_uid0_home_and_cancel_open_bypasses_and_enforces_claim_gen() {
        let mut db = Db::test_authority();
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 1001, "alice");

        // check_home rejects uid == 0 creating inside another account's home.
        let mut detail = None;
        assert_eq!(
            check_home(&db, 0, "/home/alice", &mut detail),
            Err(Errno::EACCES)
        );
        assert!(detail.as_deref().is_some_and(|d| d.contains("another account's home")));
        // Owner can still create own home.
        let mut own_detail = None;
        assert_eq!(check_home(&db, 1001, "/home/alice", &mut own_detail), Ok(()));

        // Secondary DO bound to claim generation 2 rejects primary/default/stale generations.
        let sr_id = "sr:acme:prod:shared";
        let gen_hex = "a".repeat(32);
        db.set_meta("sysroot_id", sr_id);
        db.set_meta("sysroot_generation", &gen_hex);
        db.set_meta("sysroot_claim_generation", "2");
        db.set_node("/", &Node::directory(0, crate::tenancy::ORG_WRITER_GID, 0o775));
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at) VALUES('org:acme', 'acme', 'Acme', 100)",
            vec![],
        );
        let mut scope = abi::auth_v2::RemoteScope::full();
        scope.org_id = Some("org:acme".into());
        crate::iam::stamp_epoch(&db, &mut scope).unwrap();
        crate::test_sql::browser(&mut db, 1001, &scope);
        let mut alice_cred = db
            .credential_of(&auth::token_hash("secret"), "session.sid")
            .unwrap();
        alice_cred.groups = format!("[{}]", crate::tenancy::ORG_WRITER_GID);
        let alice_auth = crate::tenancy::AuthorizedSysroot {
            sysroot_id: sr_id.into(),
            generation: gen_hex.clone(),
            do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
            read_only: false,
            root_squashed: false,
            credential: Some(alice_cred.clone()),
            uid: 1001,
            gid: 1001,
            groups: vec![crate::tenancy::ORG_WRITER_GID],
            ns: alice_cred.ns.clone(),
            cloud_uid: Some(1001),
            sa_principal: None,
        };
        let connect_req = wire::Request {
            version: wire::VERSION,
            credential: "secret".into(),
            session: None,
            call: Call::Connect,
        };
        // Stale claim generation 1 -> ESTALE on Connect!
        let mut d = None;
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &connect_req,
                &alice_cred.ns,
                Some("inst"),
                Some(&alice_auth),
                Some(1),
                &mut d,
            ),
            Err(Errno::ESTALE)
        );
        // Matching claim generation 2 -> Connected with root handle generation == 2!
        let connected: wire::Connected = serde_json::from_value(
            dispatch_with_claim_gen(
                &mut db,
                &connect_req,
                &alice_cred.ns,
                Some("inst"),
                Some(&alice_auth),
                Some(2),
                &mut d,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(connected.root.node.generation, 2);

        // Alice creates & opens a file under ticket "t1".
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        let create_req = wire::Request {
            version: wire::VERSION,
            credential: "secret".into(),
            session: Some(connected.session.clone()),
            call: Call::Create {
                dir: connected.root.clone(),
                name: "hello.txt".into(),
                mode: 0o644,
                umask: 0o022,
                options: opts,
                ticket: "t1".into(),
            },
        };
        let created_val = dispatch_with_claim_gen(
            &mut db,
            &create_req,
            &alice_cred.ns,
            Some("inst"),
            Some(&alice_auth),
            Some(2),
            &mut d,
        )
        .unwrap();
        let open_ref: OpenRef = serde_json::from_value(created_val[1].clone()).unwrap();
        assert_eq!(open_ref.node.generation, 2);

        // Call::CancelOpen presented by uid == 0 with a DIFFERENT credential token MUST fail EACCES!
        let mut root_cred = alice_cred.clone();
        root_cred.uid = 0;
        root_cred.token = auth::token_hash("root-other-secret");
        let root_auth = crate::tenancy::AuthorizedSysroot {
            uid: 0,
            credential: Some(root_cred),
            ..alice_auth.clone()
        };
        let cancel_req = wire::Request {
            version: wire::VERSION,
            credential: "root-other-secret".into(),
            session: Some(connected.session.clone()),
            call: Call::CancelOpen {
                ticket: "t1".into(),
            },
        };
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &cancel_req,
                &alice_cred.ns,
                Some("inst"),
                Some(&root_auth),
                Some(2),
                &mut d,
            ),
            Err(Errno::EACCES)
        );

        // Advancing DO claim generation to 3 causes stale session, handle, and open to fail ESTALE!
        db.set_meta("sysroot_claim_generation", "3");
        let meta_req = wire::Request {
            version: wire::VERSION,
            credential: "secret".into(),
            session: Some(connected.session.clone()),
            call: Call::Metadata {
                handle: connected.root.clone(),
            },
        };
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &meta_req,
                &alice_cred.ns,
                Some("inst"),
                Some(&alice_auth),
                Some(3),
                &mut d,
            ),
            Err(Errno::ESTALE)
        );
    }

    #[test]
    fn metadata_rdev_encodes_incomplete_upload_writing_tag_only_for_regular_files() {
        let reg = Node::file(1001, 1001, 0o644, "file-1".into(), 1024);
        assert_eq!(metadata_rdev(&reg, None), None);
        assert_eq!(
            metadata_rdev(&reg, Some((512, false))).as_deref(),
            Some("os.writing:512:0")
        );
        assert_eq!(
            metadata_rdev(&reg, Some((4096, true))).as_deref(),
            Some("os.writing:4096:1")
        );

        let mut dev = Node::file(0, 0, 0o666, String::new(), 0);
        dev.file = None;
        dev.rdev = Some("null".into());
        assert_eq!(
            metadata_rdev(&dev, Some((128, false))).as_deref(),
            Some("null")
        );

        let dir = Node::directory(0, 0, 0o755);
        assert_eq!(metadata_rdev(&dir, Some((128, false))), None);
    }

    #[test]
    fn secondary_inherit_and_revoke_cloud_opens_preserves_then_releases_unlinked_flock() {
        let mut db = Db::test_authority();
        let sr_id = "sr:acme:prod:iso";
        let gen_tok = "1".repeat(32);
        db.set_meta("sysroot_id", sr_id);
        db.set_meta("sysroot_generation", &gen_tok);
        db.set_meta("sysroot_claim_generation", "1");
        db.set_node("/", &Node::directory(0, 0, 0o777));

        let mk_auth = |raw_tok: &str, ns: &str| {
            let hash = auth::token_hash(raw_tok);
            let cred: Credential = serde_json::from_value(serde_json::json!({
                "token": hash,
                "ns": ns,
                "pid": 0,
                "uid": 1001,
                "gid": 1001,
                "groups": "[1001]",
                "umask": 0o022,
                "started": 100,
                "generation": null,
                "cloud_access": 1,
                "placement": serde_json::json!({
                    "kind": "browser",
                    "instance_id": "inst-1",
                    "cgroup": "/user",
                    "scope": abi::auth_v2::RemoteScope::full(),
                })
                .to_string(),
                "owner": "inst:inst-1:root",
            }))
            .unwrap();
            let ext = crate::tenancy::AuthorizedSysroot {
                sysroot_id: sr_id.into(),
                do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
                generation: gen_tok.clone(),
                read_only: false,
                root_squashed: false,
                credential: Some(cred),
                uid: 1001,
                gid: 1001,
                groups: vec![1001],
                ns: ns.into(),
                cloud_uid: Some(1001),
                sa_principal: None,
            };
            (hash, ext)
        };
        let ns = "session.abc";
        let (p_hash, p_auth) = mk_auth("tok-p", ns);
        let (rot_hash, rot_auth) = mk_auth("tok-rot", ns);
        let (_, obs_auth) = mk_auth("tok-obs", ns);
        let (other_hash, _) = mk_auth("tok-other", "session.other");

        let mut d = None;
        let conn_v = dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-p".into(),
                session: None,
                call: Call::Connect,
            },
            ns,
            Some("inst-1"),
            Some(&p_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        let conn: wire::Connected = serde_json::from_value(conn_v).unwrap();

        let mut opts_rw = OpenOptions::new();
        opts_rw.read(true).write(true).create(true).truncate(true);
        let mut opts_ro = OpenOptions::new();
        opts_ro.read(true);
        let created_v = dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-p".into(),
                session: Some(conn.session.clone()),
                call: Call::Create {
                    ticket: "t-rot".into(),
                    dir: conn.root.clone(),
                    name: "rotfile".into(),
                    mode: 0o600,
                    umask: 0o022,
                    options: opts_rw,
                },
            },
            ns,
            Some("inst-1"),
            Some(&p_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        let (entry, rot_open): (Entry, OpenRef) = serde_json::from_value(created_v).unwrap();
        let peer_v = dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-obs".into(),
                session: Some(conn.session.clone()),
                call: Call::Open {
                    ticket: "t-obs".into(),
                    handle: entry.handle.clone(),
                    options: opts_ro,
                },
            },
            ns,
            Some("inst-1"),
            Some(&obs_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        let peer_open: OpenRef = serde_json::from_value(peer_v).unwrap();

        let range: abi::fs::LockRange =
            serde_json::from_value(serde_json::json!({ "start": 0, "end": null })).unwrap();
        dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-p".into(),
                session: Some(conn.session.clone()),
                call: Call::TryLock {
                    open: rot_open.clone(),
                    family: LockFamily::Flock,
                    kind: abi::fs::LockKind::Exclusive,
                    range,
                },
            },
            ns,
            Some("inst-1"),
            Some(&p_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-p".into(),
                session: Some(conn.session.clone()),
                call: Call::Unlink {
                    dir: conn.root.clone(),
                    name: "rotfile".into(),
                },
            },
            ns,
            Some("inst-1"),
            Some(&p_auth),
            Some(1),
            &mut d,
        )
        .unwrap();

        // Cross-namespace inheritance is ignored.
        db.inherit_cloud_opens_secondary("session.other", &p_hash, &other_hash);
        assert!(!db.cloud_caller_granted(rot_open.id, &other_hash));

        // Same-namespace rotation (`inherit` + `revoke_old`): old token fails EACCES, new token
        // retains the unlinked open & exclusive flock (observer still sees EAGAIN)!
        db.inherit_cloud_opens_secondary(ns, &p_hash, &rot_hash);
        db.revoke_cloud_opens(&p_hash);
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &wire::Request {
                    version: wire::VERSION,
                    credential: "tok-p".into(),
                    session: Some(conn.session.clone()),
                    call: Call::Sync {
                        open: rot_open.clone(),
                        data_only: false,
                    },
                },
                ns,
                Some("inst-1"),
                Some(&p_auth),
                Some(1),
                &mut d,
            ),
            Err(Errno::EACCES)
        );
        dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-rot".into(),
                session: Some(conn.session.clone()),
                call: Call::Sync {
                    open: rot_open.clone(),
                    data_only: false,
                },
            },
            ns,
            Some("inst-1"),
            Some(&rot_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &wire::Request {
                    version: wire::VERSION,
                    credential: "tok-obs".into(),
                    session: Some(conn.session.clone()),
                    call: Call::TryLock {
                        open: peer_open.clone(),
                        family: LockFamily::Flock,
                        kind: abi::fs::LockKind::Exclusive,
                        range,
                    },
                },
                ns,
                Some("inst-1"),
                Some(&obs_auth),
                Some(1),
                &mut d,
            ),
            Err(Errno::EAGAIN)
        );

        // Revoking `rot_hash` immediately releases open & flock; observer acquires lock and
        // releasing leaves unlinked handle ESTALE.
        db.revoke_cloud_opens(&rot_hash);
        dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-obs".into(),
                session: Some(conn.session.clone()),
                call: Call::TryLock {
                    open: peer_open.clone(),
                    family: LockFamily::Flock,
                    kind: abi::fs::LockKind::Exclusive,
                    range,
                },
            },
            ns,
            Some("inst-1"),
            Some(&obs_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-obs".into(),
                session: Some(conn.session.clone()),
                call: Call::Release { open: peer_open },
            },
            ns,
            Some("inst-1"),
            Some(&obs_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &wire::Request {
                    version: wire::VERSION,
                    credential: "tok-obs".into(),
                    session: Some(conn.session.clone()),
                    call: Call::Metadata {
                        handle: entry.handle,
                    },
                },
                ns,
                Some("inst-1"),
                Some(&obs_auth),
                Some(1),
                &mut d,
            ),
            Err(Errno::ESTALE)
        );
    }

    #[test]
    fn r4_h6_out_of_order_inherit_cannot_resurrect_revoked_and_inflight_open_rejected() {
        let mut db = Db::test_authority();
        let sr_id = "sr:acme:prod:h6";
        let gen_tok = "2".repeat(32);
        db.set_meta("sysroot_id", sr_id);
        db.set_meta("sysroot_generation", &gen_tok);
        db.set_meta("sysroot_claim_generation", "1");
        db.set_node("/", &Node::directory(0, 0, 0o777));

        let mk_auth = |raw_tok: &str, ns: &str| {
            let hash = auth::token_hash(raw_tok);
            let cred: Credential = serde_json::from_value(serde_json::json!({
                "token": hash,
                "ns": ns,
                "pid": 0,
                "uid": 1001,
                "gid": 1001,
                "groups": "[1001]",
                "umask": 0o022,
                "started": 100,
                "generation": null,
                "cloud_access": 1,
                "placement": serde_json::json!({
                    "kind": "browser",
                    "instance_id": "inst-1",
                    "cgroup": "/user",
                    "scope": abi::auth_v2::RemoteScope::full(),
                })
                .to_string(),
                "owner": "inst:inst-1:root",
            }))
            .unwrap();
            let ext = crate::tenancy::AuthorizedSysroot {
                sysroot_id: sr_id.into(),
                do_name: os_cloud_iam::tenancy::cloudfs_do_name(sr_id),
                generation: gen_tok.clone(),
                read_only: false,
                root_squashed: false,
                credential: Some(cred),
                uid: 1001,
                gid: 1001,
                groups: vec![1001],
                ns: ns.into(),
                cloud_uid: Some(1001),
                sa_principal: None,
            };
            (hash, ext)
        };
        let ns = "session.h6";
        let (parent_hash, parent_auth) = mk_auth("tok-parent", ns);
        let (child_hash, child_auth) = mk_auth("tok-child", ns);
        let (late_rev_hash, late_rev_auth) = mk_auth("tok-late", ns);

        let mut d = None;
        let conn: wire::Connected = serde_json::from_value(
            dispatch_with_claim_gen(
                &mut db,
                &wire::Request {
                    version: wire::VERSION,
                    credential: "tok-parent".into(),
                    session: None,
                    call: Call::Connect,
                },
                ns,
                Some("inst-1"),
                Some(&parent_auth),
                Some(1),
                &mut d,
            )
            .unwrap(),
        )
        .unwrap();
        let mut opts_rw = OpenOptions::new();
        opts_rw.read(true).write(true).create(true).truncate(true);
        let created_v = dispatch_with_claim_gen(
            &mut db,
            &wire::Request {
                version: wire::VERSION,
                credential: "tok-parent".into(),
                session: Some(conn.session.clone()),
                call: Call::Create {
                    dir: conn.root.clone(),
                    name: "shared.txt".into(),
                    mode: 0o644,
                    umask: 0o022,
                    options: opts_rw,
                    ticket: "t-create-1".into(),
                },
            },
            ns,
            Some("inst-1"),
            Some(&parent_auth),
            Some(1),
            &mut d,
        )
        .unwrap();
        let entry: Entry = serde_json::from_value(created_v[0].clone()).unwrap();
        let open_ref: OpenRef = serde_json::from_value(created_v[1].clone()).unwrap();

        // 1. `revoke(child, seq=2)` arrives BEFORE delayed duplicate `inherit(parent -> child, seq=1)`.
        assert!(crate::store::apply_secondary_cred_revoke(
            &mut db,
            sr_id,
            std::slice::from_ref(&child_hash),
            ns,
            1,
            2,
        ));
        assert!(db.is_cloud_token_revoked(&child_hash, ns, 1));
        assert!(!crate::store::apply_secondary_cred_inherit(
            &mut db,
            sr_id,
            ns,
            &parent_hash,
            &child_hash,
            false,
            1,
            1,
        ));
        assert!(!db.cloud_caller_granted(open_ref.id, &child_hash));

        // 2. Even a legacy `event_seq = 0` duplicate `inherit(parent -> child)` is blocked by
        //    the durable `vfs_revoked_tokens` tombstone!
        crate::store::apply_secondary_cred_inherit(
            &mut db,
            sr_id,
            ns,
            &parent_hash,
            &child_hash,
            false,
            1,
            0,
        );
        assert!(!db.cloud_caller_granted(open_ref.id, &child_hash));

        // 3. Delayed `revoke(late_rev, seq=1)` arriving AFTER `seq=3` inherit STILL revokes!
        assert!(crate::store::apply_secondary_cred_inherit(
            &mut db,
            sr_id,
            ns,
            &parent_hash,
            &late_rev_hash,
            false,
            1,
            3,
        ));
        assert!(db.cloud_caller_granted(open_ref.id, &late_rev_hash));
        assert!(crate::store::apply_secondary_cred_revoke(
            &mut db,
            sr_id,
            std::slice::from_ref(&late_rev_hash),
            ns,
            1,
            1,
        ));
        assert!(!db.cloud_caller_granted(open_ref.id, &late_rev_hash));

        // 4. Pre-rotation in-flight `Open` & `Connect` on retired tokens are rejected (`EACCES`)
        //    and NEVER insert rows into `vfs_opens` or `vfs_open_grants`.
        let opens_before = db.rows::<Value>("SELECT id FROM vfs_opens", vec![]).len();
        let grants_before = db
            .rows::<Value>("SELECT open FROM vfs_open_grants", vec![])
            .len();
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &wire::Request {
                    version: wire::VERSION,
                    credential: "tok-child".into(),
                    session: Some(conn.session.clone()),
                    call: Call::Open {
                        handle: entry.handle.clone(),
                        options: opts_rw,
                        ticket: "t-open-revoked".into(),
                    },
                },
                ns,
                Some("inst-1"),
                Some(&child_auth),
                Some(1),
                &mut d,
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            dispatch_with_claim_gen(
                &mut db,
                &wire::Request {
                    version: wire::VERSION,
                    credential: "tok-late".into(),
                    session: None,
                    call: Call::Connect,
                },
                ns,
                Some("inst-1"),
                Some(&late_rev_auth),
                Some(1),
                &mut d,
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(db.rows::<Value>("SELECT id FROM vfs_opens", vec![]).len(), opens_before);
        assert_eq!(
            db.rows::<Value>("SELECT open FROM vfs_open_grants", vec![])
                .len(),
            grants_before
        );
        // Live parent retains its grant uninterrupted.
        assert!(db.cloud_caller_granted(open_ref.id, &parent_hash));
    }
}
