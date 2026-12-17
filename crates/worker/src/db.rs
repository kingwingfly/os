//! The filesystem's metadata as tables in the Durable Object's SQLite, and the transactions that
//! change them. File bytes are not here: chunks of files are R2 objects, which these tables name.
use os_core::permissions::{GUEST, Id, Identity, Node, Session, Store, User};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use worker::{Error, Result, SqlStorage, SqlStorageValue, State};

#[wasm_bindgen(inline_js = "
export function transactionSync(storage, run) {
  let failure;
  try {
    storage.transactionSync(() => { failure = run(); if (failure !== undefined) throw new Error(failure); });
  } catch (error) {
    if (failure !== undefined) return failure;
    throw error;
  }
}
")]
extern "C" {
    #[wasm_bindgen(catch, js_name = transactionSync)]
    fn transaction_sync(
        storage: &JsValue,
        run: &js_sys::Function,
    ) -> std::result::Result<JsValue, JsValue>;
}

/// The rollback a transaction asks for when its reply is an error, which is not a failure.
const ROLLBACK: &str = "rollback";

/// The version of the tables below, which local state made by an older one does not have.
pub const SCHEMA_VERSION: &str = "11";

/// Durable transactional outbox for IAM / SA / identity-rotation volume key revocations
/// delivered from `OsAuthority` to per-tenant `StorageVolume` Durable Objects.
pub(crate) const PENDING_VOLUME_REVOCATIONS_TABLE: &str = "CREATE TABLE IF NOT EXISTS pending_volume_revocations(id TEXT PRIMARY KEY, tenant TEXT NOT NULL, volume_id TEXT, payload_json TEXT NOT NULL, created_at INTEGER NOT NULL)";
pub(crate) const PENDING_VOLUME_REVOCATIONS_INDEX: &str = "CREATE INDEX IF NOT EXISTS pending_volume_revocations_tenant ON pending_volume_revocations(tenant, created_at)";

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS execution_owners(lineage TEXT PRIMARY KEY, uid INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS device_tasks(id TEXT PRIMARY KEY, lineage TEXT NOT NULL, request TEXT NOT NULL, device TEXT NOT NULL, digest TEXT NOT NULL, sid TEXT NOT NULL, fd INTEGER NOT NULL, owner INTEGER NOT NULL, detached INTEGER NOT NULL DEFAULT 0, grants TEXT NOT NULL, UNIQUE(lineage, request))",
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS observations(name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, gid INTEGER NOT NULL, groups TEXT NOT NULL, home TEXT NOT NULL, locked INTEGER NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS user_pqc_keys(uid INTEGER PRIMARY KEY, user_id TEXT NOT NULL UNIQUE, key_version INTEGER NOT NULL DEFAULT 1, kdf_json TEXT, recovery_salt_b64 TEXT, auth_pk_b64 TEXT, recovery_pk_b64 TEXT, ml_kem_1024_pk_b64 TEXT, ml_dsa_87_pk_b64 TEXT, pw_wrapped_at_rest TEXT, recovery_wrapped_at_rest TEXT, keyless INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS auth_challenges(challenge_id TEXT PRIMARY KEY, username TEXT NOT NULL, user_id TEXT NOT NULL, purpose TEXT NOT NULL, action TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL, nonce_b64 TEXT NOT NULL, expires_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS auth_challenges_exp ON auth_challenges(expires_at)",
    "CREATE TABLE IF NOT EXISTS personal_access_tokens(id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, uid INTEGER NOT NULL, label TEXT NOT NULL DEFAULT '', scope_json TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS pat_uid ON personal_access_tokens(uid)",
    "CREATE TABLE IF NOT EXISTS unix_groups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE)",
    "CREATE TABLE IF NOT EXISTS sessions(key TEXT PRIMARY KEY, uid INTEGER NOT NULL, expires INTEGER NOT NULL, sudo_until INTEGER NOT NULL, unlock_share TEXT, oidc_provider_id TEXT, strict_volatile INTEGER NOT NULL DEFAULT 0, strict_volatile_ver INTEGER NOT NULL DEFAULT 0)",
    // Names, and the inodes they name: hard links are names of one inode. The root's parent is
    // the empty string, so that it is nobody's child.
    "CREATE TABLE IF NOT EXISTS nodes(path TEXT PRIMARY KEY, parent TEXT NOT NULL, ino INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS nodes_parent ON nodes(parent)",
    "CREATE INDEX IF NOT EXISTS nodes_ino ON nodes(ino)",
    // An inode: a directory, a file showing content, or a symbolic link to `link`; its ACLs as
    // JSON (crate::acl); when its content (a directory's entries) last changed, when it did at
    // all, and its access time (relatime for v2 reads; unchanged by path reads), each in seconds
    // and the nanoseconds past them.
    "CREATE TABLE IF NOT EXISTS inodes(id INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL, grp INTEGER NOT NULL, mode INTEGER NOT NULL, directory INTEGER NOT NULL, file TEXT, size INTEGER NOT NULL, link TEXT, acl TEXT, default_acl TEXT, mtime INTEGER NOT NULL DEFAULT 0, ctime INTEGER NOT NULL DEFAULT 0, rdev TEXT, mtime_ns INTEGER NOT NULL DEFAULT 0, ctime_ns INTEGER NOT NULL DEFAULT 0, atime INTEGER NOT NULL DEFAULT 0, atime_ns INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS inodes_file ON inodes(file)",
    // Extended attributes, their values in hexadecimal.
    "CREATE TABLE IF NOT EXISTS xattrs(ino INTEGER NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(ino, name))",
    // A file's content: `size` bytes in chunks of `chunk_size`, chunk i at i × chunk_size, the
    // last one short. An upload names its target path, and the file it replaces there, if any.
    "CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, size INTEGER NOT NULL, chunk_size INTEGER NOT NULL, state TEXT NOT NULL, sha256 TEXT, uploader INTEGER NOT NULL, target TEXT NOT NULL, base TEXT, touched INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS upload_targets(file TEXT PRIMARY KEY, ino INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS chunks(file TEXT NOT NULL, idx INTEGER NOT NULL, key TEXT NOT NULL, sha256 TEXT, PRIMARY KEY(file, idx))",
    // File descriptors (fds.rs): a session's (each browser is one), by number; the content it
    // reads or writes (none once another writer took it over), where, its open(2) flags,
    // whether it made the file, and when it was last kept (its lease).
    "CREATE TABLE IF NOT EXISTS fds(sid TEXT NOT NULL, fd INTEGER NOT NULL, file TEXT, device TEXT, path TEXT NOT NULL, flags INTEGER NOT NULL, created INTEGER NOT NULL, leased INTEGER NOT NULL, token TEXT, proc TEXT, exec INTEGER NOT NULL DEFAULT 0, cred TEXT, ino INTEGER, generation TEXT, PRIMARY KEY(sid, fd))",
    // The next descriptor number of each session: numbers are not given again, as a session's
    // pages share its descriptors, and one may go on using a number another closed.
    "CREATE TABLE IF NOT EXISTS fd_numbers(sid TEXT PRIMARY KEY, next INTEGER NOT NULL)",
    // A read descriptor's token: what the Worker reads its file by without asking each time.
    "CREATE INDEX IF NOT EXISTS fds_token ON fds(token)",
    "CREATE INDEX IF NOT EXISTS fds_device ON fds(device)",
    "CREATE INDEX IF NOT EXISTS fds_file ON fds(file)",
    "CREATE INDEX IF NOT EXISTS fds_ino ON fds(ino)",
    "CREATE INDEX IF NOT EXISTS fds_proc ON fds(proc)",
    // Directories a session watches (inotify), by its watch numbers: what changes in them is
    // told on its lines of the events socket.
    "CREATE TABLE IF NOT EXISTS watches(sid TEXT NOT NULL, wd INTEGER NOT NULL, path TEXT NOT NULL, mask INTEGER NOT NULL, PRIMARY KEY(sid, wd))",
    "CREATE INDEX IF NOT EXISTS watches_path ON watches(path)",
    // R2 objects nothing refers to any more, which the alarm deletes.
    "CREATE TABLE IF NOT EXISTS garbage(key TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS expiries(kind TEXT NOT NULL, id TEXT NOT NULL, due INTEGER NOT NULL, PRIMARY KEY(kind, id))",
    "CREATE INDEX IF NOT EXISTS expiries_due ON expiries(due)",
    // Archive jobs: who started them and as whom they act (0 under sudo), what they do, and
    // how far they are; their output, line by line; and the files they read, which stay
    // until they finish, whatever happens to the paths.
    "CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, owner INTEGER NOT NULL, actor INTEGER NOT NULL, kind TEXT NOT NULL, spec TEXT NOT NULL, state TEXT NOT NULL, progress TEXT NOT NULL, question TEXT, created INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS job_lines(job TEXT NOT NULL, seq INTEGER NOT NULL, err INTEGER NOT NULL, text TEXT NOT NULL, PRIMARY KEY(job, seq))",
    "CREATE TABLE IF NOT EXISTS job_files(job TEXT NOT NULL, file TEXT NOT NULL, PRIMARY KEY(job, file))",
    "CREATE INDEX IF NOT EXISTS job_files_file ON job_files(file)",
    // Where each account last showed a deck or a presented PDF (store.rs relay), which its
    // pages open at, on any device. Tables of their own, made where they are missing.
    "CREATE TABLE IF NOT EXISTS places(uid INTEGER NOT NULL, path TEXT NOT NULL, col INTEGER NOT NULL, row INTEGER NOT NULL, PRIMARY KEY(uid, path))",
    // What /dev holds (devices.rs): presentations others follow, whose they are, and the file
    // presented; `media`, what a live sound has to be heard by.
    "CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY, owner INTEGER NOT NULL, path TEXT NOT NULL, media TEXT, started INTEGER NOT NULL)",
    // Listeners asking to speak in a presentation (dev/present.rs): a session at a time, by
    // the id its presenter answers, as whom.
    "CREATE TABLE IF NOT EXISTS asks(device TEXT NOT NULL, sid TEXT NOT NULL, id TEXT NOT NULL, uid INTEGER NOT NULL, name TEXT NOT NULL, PRIMARY KEY(device, sid))",
    // A signed-out browser's identity, by its guest cookie's key: the uuid it shows, and the
    // uid it owns files as, from the anonymous range. No home is made for it.
    "CREATE TABLE IF NOT EXISTS guests(key TEXT PRIMARY KEY, uuid TEXT NOT NULL UNIQUE, uid INTEGER NOT NULL UNIQUE, gid INTEGER NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL)",
    // Each exec's credentials (creds.rs), by the hash of the token its process's calls carry:
    // its browser's namespace, the process that executed, as whom it acts, and the key its
    // process's descriptors are owned by (that of the image it replaced, which it keeps). The
    // process table is each browser's own Durable Object's (machine.rs).
    "CREATE TABLE IF NOT EXISTS credentials(token TEXT PRIMARY KEY, ns TEXT NOT NULL, pid INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, groups TEXT NOT NULL, umask INTEGER NOT NULL, started INTEGER NOT NULL, owner TEXT NOT NULL, expires INTEGER NOT NULL, placement TEXT NOT NULL, generation TEXT, cloud_access INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS credentials_ns ON credentials(ns, pid)",
    PENDING_VOLUME_REVOCATIONS_TABLE,
    PENDING_VOLUME_REVOCATIONS_INDEX,
];

thread_local! {
    /// The first query of this transaction that failed; reads only borrow the store.
    static FAILED: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Whether a transaction left R2 objects to delete or a deadline to keep, for the alarm.
    static ALARM: Cell<bool> = const { Cell::new(false) };
    /// The directories whose listings the running transaction changed, ...
    static CHANGING: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    /// ... and those committed transactions changed, for the pages that show them.
    static CHANGED: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
    /// Whether a transaction ended sessions, which the pages holding them hear of.
    static ENDED: Cell<bool> = const { Cell::new(false) };
    /// The devices the running transaction removed, or replaced with one of the same name that
    /// shows something else, ...
    static REMOVING: RefCell<Vec<Removed>> = const { RefCell::new(Vec::new()) };
    /// ... and those committed transactions removed or replaced, which the pages following them,
    /// and their account's, hear of.
    static REMOVED: RefCell<Vec<Removed>> = const { RefCell::new(Vec::new()) };
    /// The live sounds the running transaction started, ...
    static STARTING: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// ... and those committed transactions started, which the pages following a presentation
    /// of their account hear of, to hear them (owner's request, 2026-10-28).
    static STARTED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// What the running transaction has for some pages to hear (a driver's news: an ask to
    /// speak, its answer), ...
    static TELLING: RefCell<Vec<(Told, serde_json::Value)>> = const { RefCell::new(Vec::new()) };
    /// ... and what committed transactions had, which store.rs sends.
    static TOLD: RefCell<Vec<(Told, serde_json::Value)>> = const { RefCell::new(Vec::new()) };
}

/// Whose pages hear something: a browser's process namespace's (`Db::namespace`), whose tabs
/// host its processes.
#[derive(Clone, Debug, PartialEq)]
pub enum Told {
    Namespace(String),
}

/// What committed transactions had for pages to hear since this was last asked.
pub fn take_told() -> Vec<(Told, serde_json::Value)> {
    TOLD.take()
}

/// A device removed, or replaced (`replaced`), as it was: whose, and which (devices::version).
#[derive(Clone, Debug)]
pub struct Removed {
    pub name: String,
    pub replaced: bool,
    pub owner: u32,
    pub version: String,
}

/// The directories whose listings committed transactions changed since this was last asked.
pub fn take_changes() -> BTreeSet<String> {
    CHANGED.take()
}

/// Whether sessions ended since this was last asked: signed out, renewed, revoked or expired.
pub fn take_ended() -> bool {
    ENDED.replace(false)
}

/// The devices committed transactions removed, or replaced, since this was last asked.
pub fn take_removed() -> Vec<Removed> {
    REMOVED.take()
}

/// The live sounds committed transactions started since this was last asked.
pub fn take_started() -> Vec<String> {
    STARTED.take()
}

/// Whether the alarm should run soon, clearing the request.
pub fn take_alarm() -> bool {
    ALARM.replace(false)
}
fn fail(error: Error) {
    FAILED.with(|f| {
        f.borrow_mut().get_or_insert_with(|| error.to_string());
    });
}

/// Mark the active SQLite transaction failed so `transact` rolls back all writes and returns an
/// error instead of committing partially (used when a mandatory durable outbox row cannot fit).
pub(crate) fn abort_transaction(message: &str) {
    fail(Error::RustError(message.to_owned()));
}

#[cfg(test)]
pub(crate) fn take_failed_transaction_for_test() -> Option<String> {
    FAILED.with(|f| f.borrow_mut().take())
}

/// Idempotently add `column` (`decl`) to `table` if it does not already exist.
pub(crate) fn ensure_column(sql: &SqlStorage, table: &str, column: &str, decl: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct Col {
        name: String,
    }
    let cols: Vec<Col> = sql
        .exec(&format!("PRAGMA table_info({table})"), None)?
        .to_array()?;
    if !cols.iter().any(|c| c.name == column) {
        sql.exec(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"), None)?;
    }
    Ok(())
}

/// Create the tables, if they do not exist yet; refuse tables an older version made, which
/// nothing migrates, as nothing is deployed.
pub fn create(sql: &SqlStorage) -> Result<()> {
    #[derive(Deserialize)]
    struct Name {
        name: String,
    }
    let tables: Vec<Name> = sql
        .exec(
            "SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB '__miniflare_*'",
            None,
        )?
        .to_array()?;
    if !tables.is_empty() {
        let version: Vec<Value> = if tables.iter().any(|t| t.name == "meta") {
            sql.exec("SELECT v FROM meta WHERE k = 'schema'", None)?
                .to_array()?
        } else {
            Vec::new()
        };
        if version.first().map(|v| v.v.as_str()) != Some(SCHEMA_VERSION) {
            return Err(Error::RustError(
                "This storage was made by an older version of the terminal, whose tables are not migrated; delete the local state (.wrangler/state) and start again".into(),
            ));
        }
    }
    for &statement in SCHEMA {
        sql.exec(statement, None)?;
    }
    ensure_column(sql, "sessions", "unlock_share", "TEXT")?;
    ensure_column(sql, "sessions", "oidc_provider_id", "TEXT")?;
    ensure_column(sql, "sessions", "strict_volatile", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(sql, "sessions", "strict_volatile_ver", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(sql, "user_pqc_keys", "recovery_salt_b64", "TEXT")?;
    crate::provider_policy::create(sql)?;
    crate::cloudfs::schema(sql)?;
    crate::system::schema(sql)?;
    crate::tenancy::schema(sql)?;
    crate::tenancy::org_invites::schema(sql)?;
    crate::tenancy::publisher_keys::schema(sql)?;
    crate::tenancy::catalog::schema(sql)?;
    crate::cloudfs_claims::schema(sql)?;
    crate::dek_requests::schema(sql)?;
    crate::iam::schema(sql)?;
    crate::identity::schema(sql)?;
    crate::ws_channels::schema(sql)?;
    // Tables made just now are this version's, said at once: initialization may fail (a
    // missing ADMIN_PASSWORD), and the next start must not take them for an older version's.
    if tables.is_empty() {
        sql.exec(
            "INSERT INTO meta(k,v) VALUES('bootstrap_pending','1')",
            None,
        )?;
        sql.exec(
            &format!("INSERT OR REPLACE INTO meta(k, v) VALUES('schema', '{SCHEMA_VERSION}')"),
            None,
        )?;
    }
    Ok(())
}

/// Run `work` in one SQLite transaction, with no await inside it: either all its writes commit,
/// or none do. It commits when `work` says so, alongside its value; a failed query rolls back
/// and is an error, as the value may come from a failed read.
pub fn transact<T: 'static>(
    state: &State,
    work: impl FnOnce(&mut Db) -> (T, bool) + 'static,
) -> Result<T> {
    let storage = state.storage();
    let sql = storage.sql();
    let out = Rc::new(RefCell::new(None));
    let slot = out.clone();
    let mut work = Some(work);
    let run = Closure::<dyn FnMut() -> JsValue>::new(move || {
        let Some(work) = work.take() else {
            return JsValue::from_str("transaction ran twice");
        };
        FAILED.with(|f| f.borrow_mut().take());
        CHANGING.take();
        REMOVING.take();
        STARTING.take();
        TELLING.take();
        let mut db = Db {
            sql: Backend::Worker(sql.clone()),
            image: None,
        };
        let (value, commit) = work(&mut db);
        *slot.borrow_mut() = Some(value);
        let changing = CHANGING.take();
        let removing = REMOVING.take();
        let starting = STARTING.take();
        let telling = TELLING.take();
        match FAILED.with(|f| f.borrow_mut().take()) {
            Some(error) => JsValue::from_str(&error),
            None if !commit => JsValue::from_str(ROLLBACK),
            None => {
                CHANGED.with(|changed| changed.borrow_mut().extend(changing));
                REMOVED.with(|removed| removed.borrow_mut().extend(removing));
                STARTED.with(|started| started.borrow_mut().extend(starting));
                TOLD.with(|told| told.borrow_mut().extend(telling));
                JsValue::UNDEFINED
            }
        }
    });
    let storage: &JsValue = storage.as_raw().as_ref();
    let result = transaction_sync(storage, run.as_ref().unchecked_ref()).map_err(Error::from)?;
    if let Some(error) = result.as_string()
        && error != ROLLBACK
    {
        return Err(Error::RustError(format!(
            "storage transaction failed: {error}"
        )));
    }
    out.take()
        .ok_or_else(|| Error::RustError("storage transaction did not run".into()))
}

#[derive(Deserialize)]
struct NodeRow {
    path: String,
    ino: u64,
    owner: u32,
    grp: u32,
    mode: u16,
    directory: u8,
    file: Option<String>,
    #[serde(deserialize_with = "exact_u64")]
    size: u64,
    link: Option<String>,
    rdev: Option<String>,
    acl: Option<String>,
    default_acl: Option<String>,
    links: u32,
}
impl NodeRow {
    fn pair(self) -> (String, Node) {
        (
            self.path,
            Node {
                ino: self.ino,
                owner: self.owner,
                group: self.grp,
                mode: self.mode,
                directory: self.directory != 0,
                file: self.file,
                size: self.size,
                link: self.link,
                rdev: self.rdev,
                links: self.links,
                acl: self.acl.and_then(|a| serde_json::from_str(&a).ok()),
                default_acl: self.default_acl.and_then(|a| serde_json::from_str(&a).ok()),
            },
        )
    }
}
#[derive(Deserialize)]
struct UserRow {
    id: u32,
    name: String,
    gid: u32,
    groups: String,
    home: String,
    locked: u8,
    salt: String,
    hash: String,
}
impl UserRow {
    fn pair(self) -> (String, User) {
        (
            self.name,
            User {
                id: self.id,
                group: self.gid,
                groups: serde_json::from_str(&self.groups).unwrap_or_default(),
                home: self.home,
                locked: self.locked != 0,
                salt: self.salt,
                hash: self.hash,
            },
        )
    }
}
#[derive(Deserialize)]
struct GroupRow {
    id: u32,
    name: String,
}
#[derive(Deserialize)]
struct SessionRow {
    uid: u32,
    expires: u64,
    sudo_until: u64,
    #[serde(default)]
    oidc_provider_id: Option<String>,
}
#[derive(Deserialize)]
struct Value {
    v: String,
}
#[derive(Deserialize)]
struct Key {
    key: String,
}
#[derive(Deserialize)]
struct Ino {
    ino: u64,
}

/// A file's content, and the upload that is writing it.
#[derive(Clone, Debug, Deserialize)]
pub struct File {
    pub id: String,
    #[serde(deserialize_with = "exact_u64")]
    pub size: u64,
    pub chunk_size: u64,
    pub state: String,
    pub sha256: Option<String>,
    pub uploader: u32,
    /// The path the upload writes ...
    pub target: String,
    /// ... and the file it replaces there, if it overwrites one.
    pub base: Option<String>,
    /// Resolved inode for a page upload delegated by the client VFS.
    pub target_ino: Option<u64>,
}
impl File {
    pub fn complete(&self) -> bool {
        self.state == "complete"
    }
    /// Whether it is a recording still being made (`stream`): it has as many bytes as have
    /// arrived, in order, and grows by a chunk at a time until it completes.
    pub fn recording(&self) -> bool {
        self.state == "recording"
    }
    /// Whether it is written in order by a writer that did not say its size (a program's
    /// output): it has what was written, readable as it grows, and is whole once closed.
    pub fn growing(&self) -> bool {
        self.state == "growing"
    }
    /// Whether its chunks come in order, each the next: a recording's, or a growing file's.
    pub fn sequential(&self) -> bool {
        self.recording() || self.growing()
    }
    /// How many chunks the whole file has.
    pub fn chunk_count(&self) -> u64 {
        self.size.div_ceil(self.chunk_size.max(1))
    }
    /// The size of chunk `index`: the chunk size, except for the last chunk.
    pub fn chunk_len(&self, index: u64) -> u64 {
        self.chunk_size
            .min(self.size.saturating_sub(index * self.chunk_size))
    }
    pub fn etag(&self) -> String {
        etag(&self.id)
    }
}
pub fn etag(file: &str) -> String {
    format!("\"{file}\"")
}
/// A file descriptor (fds.rs).
#[derive(Clone, Debug, Deserialize)]
pub struct Fd {
    pub fd: u32,
    /// What it reads or writes; none once another writer took the file over.
    pub file: Option<String>,
    /// The device it opens, if it is one (dev/).
    pub device: Option<String>,
    pub path: String,
    pub flags: u32,
    #[serde(deserialize_with = "flag")]
    pub created: bool,
    /// The credentials it was opened with (JSON): what it reads and writes later, it does as
    /// its opener, as a Linux file keeps f_cred, whoever uses it then.
    #[serde(default)]
    pub cred: Option<String>,
    /// The process it belongs to ("ns pid"), or none: the browser session's. A process's
    /// descriptor answers its process alone.
    #[serde(default)]
    pub proc: Option<String>,
    /// Whether it is an exec image: its read token revalidates with the X rule, not R, so an
    /// x-only file runs.
    #[serde(deserialize_with = "flag", default)]
    pub exec: bool,
    /// The inode it opened, whatever its names become: what fchmod changes, as Linux's file
    /// keeps its inode.
    #[serde(default)]
    pub ino: Option<u64>,
    pub generation: Option<String>,
}
impl Fd {
    pub fn writes(&self) -> bool {
        self.flags & abi::O_ACCMODE != abi::O_RDONLY
    }
}
fn flag<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    Ok(u8::deserialize(d)? != 0)
}
/// How the alarm names a descriptor's expiry.
pub fn fd_key(sid: &str, fd: u32) -> String {
    format!("{sid} {fd}")
}
/// A device of /dev: its path there, whose it is, the file it presents, and what its live sound
/// is heard by, if it has one.
#[derive(Clone, Debug, Deserialize)]
pub struct Device {
    pub name: String,
    pub owner: u32,
    pub path: String,
    pub media: Option<String>,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Chunk {
    pub idx: u64,
    pub key: String,
}

pub(crate) fn exact_u64<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Number {
        Text(String),
        Integer(u64),
    }
    match Number::deserialize(d)? {
        Number::Text(v) => v.parse().map_err(serde::de::Error::custom),
        Number::Integer(v) => Ok(v),
    }
}
pub(crate) fn int(value: impl TryInto<i64>) -> SqlStorageValue {
    let value = value.try_into().unwrap_or(i64::MAX);
    // worker-rs transports Integer through a JS Number. SQLite INTEGER affinity parses a
    // decimal string exactly, retaining signed 64-bit offsets beyond Number.MAX_SAFE_INTEGER.
    if !(-(1i64 << 53) + 1..=(1i64 << 53) - 1).contains(&value) {
        text(&value.to_string())
    } else {
        SqlStorageValue::Integer(value)
    }
}
pub(crate) fn text(value: &str) -> SqlStorageValue {
    value.into()
}
/// Note that the listing of the directory holding `path` changes.
fn changes(path: &str) {
    if path != "/" {
        CHANGING.with(|changing| {
            changing
                .borrow_mut()
                .insert(os_core::parent(path).to_string())
        });
    }
}
fn parent_of(path: &str) -> &str {
    if path == "/" {
        ""
    } else {
        os_core::parent(path)
    }
}

/// The tables, read and written within one [`transact`]. A failed query reads as nothing, and
/// fails the transaction.
enum Backend {
    Worker(SqlStorage),
    #[cfg(all(test, unix))]
    Native(crate::test_sql::Connection),
}

pub struct Db {
    sql: Backend,
    pub(crate) image: Option<Rc<crate::system::Mounted>>,
}
impl Db {
    pub(crate) fn rows<T: DeserializeOwned>(
        &self,
        query: &str,
        args: Vec<SqlStorageValue>,
    ) -> Vec<T> {
        match &self.sql {
            Backend::Worker(sql) => sql
                .exec(query, args)
                .and_then(|c| c.to_array())
                .unwrap_or_else(|error| {
                    fail(error);
                    Vec::new()
                }),
            #[cfg(all(test, unix))]
            Backend::Native(sql) => sql
                .query(query, &args)
                .into_iter()
                .map(|row| serde_json::from_value(row).expect("SQLite row type mismatch"))
                .collect(),
        }
    }

    pub(crate) fn run(&mut self, query: &str, args: Vec<SqlStorageValue>) {
        match &self.sql {
            Backend::Worker(sql) => {
                if let Err(error) = sql
                    .exec(query, args)
                    .and_then(|c| c.to_array::<IgnoredAny>())
                {
                    fail(error);
                }
            }
            #[cfg(all(test, unix))]
            Backend::Native(sql) => {
                sql.query(query, &args);
            }
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn testing(schemas: &[&[&str]]) -> Self {
        let mut db = Self {
            sql: Backend::Native(crate::test_sql::Connection::new()),
            image: None,
        };
        for &schema in schemas {
            for &stmt in schema {
                db.run(stmt, vec![]);
            }
        }
        db
    }

    #[cfg(all(test, unix))]
    pub(crate) fn test_authority() -> Self {
        let mut db = Self::testing(&[
            SCHEMA,
            crate::cloudfs::SCHEMA,
            crate::tenancy::SCHEMA,
            crate::tenancy::org_invites::SCHEMA,
            crate::tenancy::publisher_keys::SCHEMA,
            crate::tenancy::catalog::SCHEMA,
            crate::cloudfs_claims::SCHEMA,
            crate::dek_requests::SCHEMA,
            crate::iam::SCHEMA,
            crate::identity::SCHEMA,
        ]);
        crate::tenancy::ensure_bootstrap(&mut db);
        db
    }

    /// Counter hook shared by the authority and each Machine; never records paths or tokens.
    pub fn observe(&mut self, name: &str, count: u64) {
        self.run("INSERT INTO observations(name, value) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET value = value + excluded.value", vec![text(name), int(count)]);
    }
    #[allow(dead_code)]
    pub fn observations(&self) -> std::collections::BTreeMap<String, u64> {
        #[derive(Deserialize)]
        struct Counter {
            name: String,
            value: u64,
        }
        self.rows::<Counter>("SELECT name, value FROM observations", vec![])
            .into_iter()
            .map(|row| (row.name, row.value))
            .collect()
    }
    /// Read an inode even after its last name was removed. Numbers are never recycled.
    pub(crate) fn inode(&self, ino: u64) -> Option<Node> {
        if crate::system::immutable_inode(ino) {
            return self.image.as_ref().and_then(|v| v.by_ino(ino));
        }
        self.rows::<NodeRow>(
            "SELECT '' AS path, i.id AS ino, i.owner, i.grp, i.mode, i.directory, i.file, CAST(i.size AS TEXT) AS size, i.link, i.rdev, i.acl, i.default_acl, (SELECT COUNT(*) FROM nodes WHERE ino = i.id) AS links FROM inodes i WHERE i.id = ?",
            vec![int(ino)],
        ).pop().map(|r| r.pair().1)
    }
    /// Change an inode without adding a name (including an unlinked open inode).
    pub(crate) fn update_inode(&mut self, node: &Node) {
        self.update_inode_at(node, crate::auth::clock());
    }
    pub(crate) fn update_inode_at(&mut self, node: &Node, (sec, ns): (u64, u32)) {
        let before = self.inode(node.ino).and_then(|n| n.file);
        self.run("UPDATE inodes SET owner = ?, grp = ?, mode = ?, file = ?, size = ?, acl = ?, default_acl = ?, ctime = ?, ctime_ns = ? WHERE id = ?",
            vec![int(node.owner), int(node.group), int(node.mode), node.file.as_deref().into(), int(node.size), node.acl.as_ref().map(|v| serde_json::json!(v).to_string()).into(), node.default_acl.as_ref().map(|v| serde_json::json!(v).to_string()).into(), int(sec), int(ns), int(node.ino)]);
        for name in self.names(node.ino) {
            changes(&name);
        }
        if before != node.file {
            self.release(before);
        }
    }
    pub(crate) fn set_times_at(
        &mut self,
        ino: u64,
        atime: Option<(u64, u32)>,
        mtime: Option<(u64, u32)>,
        (now, nanos): (u64, u32),
    ) {
        let given = |time: Option<(u64, u32)>| match time {
            Some((sec, nsec)) => [int(sec), int(nsec)],
            None => [SqlStorageValue::Null, SqlStorageValue::Null],
        };
        let mut values = given(atime).to_vec();
        values.extend(given(mtime));
        values.extend([int(now), int(nanos), int(ino)]);
        self.run(
            "UPDATE inodes SET atime = COALESCE(?1, atime), atime_ns = COALESCE(?2, atime_ns), mtime = COALESCE(?3, mtime), mtime_ns = COALESCE(?4, mtime_ns), ctime = ?5, ctime_ns = ?6 WHERE id = ?7",
            values,
        );
        for name in self.names(ino) {
            changes(&name);
        }
    }
    /// Clear `file` from any unlinked inode still pinned by CloudFS when an incomplete upload is cancelled.
    pub(crate) fn detach_abandoned_upload(&mut self, file: &str) {
        let (sec, ns) = crate::auth::clock();
        self.run(
            "UPDATE inodes SET file = NULL, size = 0, mtime = ?, mtime_ns = ?, ctime = ?, ctime_ns = ? WHERE file = ?",
            vec![int(sec), int(ns), int(sec), int(ns), text(file)],
        );
    }
    /// Move directory entries without rewriting descendant inode metadata. The transaction
    /// has already checked the replacement and cycles; no intermediate path is observable.
    pub(crate) fn move_names(&mut self, from: &str, to: &str) {
        let tree = self.subtree(from);
        self.delete_node(to);
        for (path, _) in tree {
            let next = format!("{to}{}", &path[from.len()..]);
            self.run(
                "UPDATE nodes SET path = ?, parent = ? WHERE path = ?",
                vec![text(&next), text(parent_of(&next)), text(&path)],
            );
            changes(&path);
            changes(&next);
        }
        self.entries_changed(from);
        self.entries_changed(to);
    }
    pub(crate) fn persisted_node(&self, path: &str) -> Option<Node> {
        self.rows::<NodeRow>(&format!("{NODE} WHERE n.path = ?"), vec![text(path)])
            .pop()
            .map(|r| r.pair().1)
    }
    pub(crate) fn persisted_descendant(&self, path: &str) -> bool {
        !self
            .rows::<Key>(
                "SELECT path AS key FROM nodes WHERE path >= ? AND path < ? LIMIT 1",
                vec![text(&format!("{path}/")), text(&format!("{path}0"))],
            )
            .is_empty()
    }
    pub(crate) fn persisted_subdirs(&self, path: &str) -> u32 {
        #[derive(Deserialize)]
        struct Count {
            n: u32,
        }
        self.rows::<Count>(
            "SELECT COUNT(*) AS n FROM nodes n JOIN inodes i ON i.id = n.ino WHERE n.parent = ? AND i.directory = 1",
            vec![text(path)],
        )
        .pop()
        .map_or(0, |c| c.n)
    }
    pub fn meta(&self, key: &str) -> Option<String> {
        self.rows::<Value>("SELECT v FROM meta WHERE k = ?", vec![text(key)])
            .pop()
            .map(|r| r.v)
    }
    pub fn set_meta(&mut self, key: &str, value: &str) {
        self.run(
            "INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            vec![text(key), text(value)],
        );
    }
    /// Whether no account exists yet, as before the first start.
    pub fn is_empty(&self) -> bool {
        self.rows::<Key>("SELECT name AS key FROM users LIMIT 1", vec![])
            .is_empty()
    }

    /// A new file of `size` bytes, being uploaded to `target` by `uploader`, with the SHA-256
    /// its uploader declares, if any.
    #[allow(clippy::too_many_arguments)]
    pub fn create_file(
        &mut self,
        size: u64,
        chunk_size: u64,
        sha256: Option<&str>,
        uploader: u32,
        target: &str,
        base: Option<&str>,
        now: u64,
    ) -> String {
        let id = crate::auth::random_token();
        self.run(
            "INSERT INTO files(id, size, chunk_size, state, sha256, uploader, target, base, touched) VALUES(?, ?, ?, 'uploading', ?, ?, ?, ?, ?)",
            vec![
                text(&id),
                int(size),
                int(chunk_size.max(1)),
                sha256.into(),
                int(uploader),
                text(target),
                base.into(),
                int(now),
            ],
        );
        id
    }
    /// How many bytes of `file` can be read from its start: its committed chunks, up to the
    /// first one missing.
    pub fn readable(&self, file: &File) -> u64 {
        if file.complete() {
            return file.size;
        }
        // R4 H6: Never expose unchecked prefix bytes of a digest-verified file before `close`.
        if file.sha256.is_some() {
            return 0;
        }
        let mut next = 0;
        for chunk in self.chunks(&file.id) {
            if chunk.idx != next {
                break;
            }
            next += 1;
        }
        (next * file.chunk_size).min(file.size)
    }
    /// How many bytes of `file` have arrived: its committed chunks, wherever they are, as an
    /// upload's progress counts them.
    pub fn received(&self, file: &File) -> u64 {
        if file.complete() {
            return file.size;
        }
        self.chunks(&file.id)
            .iter()
            .map(|chunk| file.chunk_len(chunk.idx))
            .sum()
    }
    /// What the store holds: the bytes of its complete files, and its inodes.
    pub fn usage(&self) -> (u64, u64) {
        #[derive(Deserialize)]
        struct Count {
            n: u64,
        }
        let count = |query: &str| self.rows::<Count>(query, vec![]).pop().map_or(0, |c| c.n);
        (
            count(
                "SELECT COALESCE(SUM(CASE WHEN chunk_size = 0 THEN (SELECT COALESCE(SUM(length),0) FROM vfs_extents WHERE file = files.id) ELSE size END), 0) AS n FROM files WHERE state = 'complete'",
            ),
            count("SELECT COUNT(*) AS n FROM inodes"),
        )
    }
    /// The descriptor `fd` of the session `sid`.
    pub fn fd(&self, sid: &str, fd: u32) -> Option<Fd> {
        self.rows(
            "SELECT fd, file, device, path, flags, created, leased, proc, exec, cred, ino, generation FROM fds WHERE sid = ? AND fd = ?",
            vec![text(sid), int(fd)],
        )
        .pop()
    }
    /// The descriptors of the session `sid`.
    pub fn fds_of(&self, sid: &str) -> Vec<Fd> {
        self.rows(
            "SELECT fd, file, device, path, flags, created, leased, proc, exec, cred, ino, generation FROM fds WHERE sid = ? ORDER BY fd",
            vec![text(sid)],
        )
    }
    /// The descriptor writing `file`, if one is.
    pub fn writer(&self, file: &str) -> Option<Fd> {
        self.rows(
            "SELECT fd, file, device, path, flags, created, leased, proc, exec, cred, ino, generation FROM fds WHERE file = ? AND flags & 3 != 0",
            vec![text(file)],
        )
        .pop()
    }
    /// The session that writes `file`, if one does, and when it was last heard from.
    pub fn writing_session(&self, file: &str) -> Option<(String, u64)> {
        #[derive(Deserialize)]
        struct Writer {
            sid: String,
            leased: u64,
        }
        self.rows::<Writer>(
            "SELECT sid, leased FROM fds WHERE file = ? AND flags & 3 != 0",
            vec![text(file)],
        )
        .pop()
        .map(|writer| (writer.sid, writer.leased))
    }
    /// The watch of the session `sid` on `path`, made if it has none: its number, or None if it
    /// has as many as it may.
    pub fn add_watch(&mut self, sid: &str, path: &str, mask: u32) -> Option<u32> {
        #[derive(Deserialize)]
        struct Wd {
            wd: u32,
        }
        if let Some(found) = self
            .rows::<Wd>(
                "SELECT wd FROM watches WHERE sid = ? AND path = ?",
                vec![text(sid), text(path)],
            )
            .pop()
        {
            self.run(
                "UPDATE watches SET mask = ? WHERE sid = ? AND wd = ?",
                vec![int(mask), text(sid), int(found.wd)],
            );
            return Some(found.wd);
        }
        let watches = self.watches_of(sid);
        if watches.len() >= abi::WATCHES_MAX {
            return None;
        }
        let wd = watches.iter().map(|(wd, _)| *wd).max().unwrap_or(0) + 1;
        self.run(
            "INSERT INTO watches(sid, wd, path, mask) VALUES(?, ?, ?, ?)",
            vec![text(sid), int(wd), text(path), int(mask)],
        );
        Some(wd)
    }
    /// Remove the watch `wd` of `sid`: whether it had one.
    pub fn rm_watch(&mut self, sid: &str, wd: u32) -> bool {
        let had = self
            .watches_of(sid)
            .iter()
            .any(|(watched, _)| *watched == wd);
        self.run(
            "DELETE FROM watches WHERE sid = ? AND wd = ?",
            vec![text(sid), int(wd)],
        );
        had
    }
    /// The watches of `sid`: each one's number and directory.
    pub fn watches_of(&self, sid: &str) -> Vec<(u32, String)> {
        #[derive(Deserialize)]
        struct Watch {
            wd: u32,
            path: String,
        }
        self.rows::<Watch>(
            "SELECT wd, path FROM watches WHERE sid = ? ORDER BY wd",
            vec![text(sid)],
        )
        .into_iter()
        .map(|watch| (watch.wd, watch.path))
        .collect()
    }
    /// Forget every watch of `sid`, a session not heard from for long.
    /// Forget what the session `sid` watches, and when it would have: it is not heard from.
    pub fn drop_watches(&mut self, sid: &str) {
        self.run("DELETE FROM watches WHERE sid = ?", vec![text(sid)]);
        self.clear_expiry("watches", sid);
    }
    /// Forget the next descriptor number of the session `sid`, once it has none open.
    pub fn forget_fd_numbers(&mut self, sid: &str) {
        self.run(
            "DELETE FROM fd_numbers WHERE sid = ?1 AND NOT EXISTS (SELECT 1 FROM fds WHERE sid = ?1)",
            vec![text(sid)],
        );
    }
    /// Keep every descriptor of the session `sid`, as of `now`.
    pub fn lease_fds(&mut self, sid: &str, now: u64) {
        self.run(
            "UPDATE fds SET leased = ? WHERE sid = ?",
            vec![int(now), text(sid)],
        );
    }
    /// A new descriptor of the session `sid`, numbered from 3 on, each number given once: a
    /// session's pages share its descriptors, so a page may still use a number another page
    /// closed, which must then name nothing rather than another file. It has the inode `path`
    /// names now, if any, and is kept from `now` (closed if not kept for `fds::IDLE`).
    pub fn add_fd(
        &mut self,
        sid: &str,
        file: Option<&str>,
        path: &str,
        flags: u32,
        created: bool,
        now: u64,
    ) -> u32 {
        let fd = self.next_fd(sid);
        let ino = self.node(path).map(|node| node.ino).filter(|ino| *ino != 0);
        self.run(
            "INSERT INTO fds(sid, fd, file, path, flags, created, leased, ino, generation) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                text(sid),
                int(fd),
                file.into(),
                text(path),
                int(flags),
                int(created as u8),
                int(now),
                ino.map_or(SqlStorageValue::Null, int),
                self.image.as_ref().map(|v| v.id.as_str()).into(),
            ],
        );
        self.set_expiry("fd", &fd_key(sid, fd), now + crate::fds::IDLE);
        fd
    }
    fn next_fd(&mut self, sid: &str) -> u32 {
        #[derive(Deserialize)]
        struct Next {
            next: u32,
        }
        let taken: BTreeSet<u32> = self.fds_of(sid).into_iter().map(|fd| fd.fd).collect();
        let next = self
            .rows::<Next>("SELECT next FROM fd_numbers WHERE sid = ?", vec![text(sid)])
            .pop()
            .map_or(3, |n| n.next);
        let fd = (next.max(3)..).find(|n| !taken.contains(n)).unwrap_or(next);
        self.run(
            "INSERT INTO fd_numbers(sid, next) VALUES(?, ?) ON CONFLICT(sid) DO UPDATE SET next = excluded.next",
            vec![text(sid), int(fd.saturating_add(1))],
        );
        fd
    }
    /// A new descriptor of the process `proc` ("ns pid"), open for reading the executable `file`
    /// execve(2) found (fds::open_exec): its read token, stored hashed, revalidates with the X
    /// rule, so an x-only file runs; the page cannot name it.
    #[allow(dead_code)]
    pub fn add_exec_fd(
        &mut self,
        sid: &str,
        file: &str,
        path: &str,
        proc: &str,
        token_hash: &str,
        now: u64,
    ) -> u32 {
        let fd = self.next_fd(sid);
        self.run(
            "INSERT INTO fds(sid, fd, file, path, flags, created, leased, token, proc, exec) VALUES(?, ?, ?, ?, ?, 0, ?, ?, ?, 1)",
            vec![
                text(sid),
                int(fd),
                text(file),
                text(path),
                int(abi::O_RDONLY),
                int(now),
                text(token_hash),
                text(proc),
            ],
        );
        self.set_expiry("fd", &fd_key(sid, fd), now + crate::fds::IDLE);
        fd
    }
    /// Keep the credentials `cred` the descriptor `fd` of `sid` was opened with.
    pub fn set_fd_cred(&mut self, sid: &str, fd: u32, cred: &Identity) {
        self.run(
            "UPDATE fds SET cred = ? WHERE sid = ? AND fd = ?",
            vec![
                text(&serde_json::to_string(cred).unwrap_or_default()),
                text(sid),
                int(fd),
            ],
        );
    }
    /// A name of the inode `ino`, if it has one left.
    pub fn name_of(&self, ino: u64) -> Option<String> {
        self.names(ino).into_iter().next()
    }
    /// Make the descriptor `fd` of `sid` the process `proc`'s ("ns pid"): it answers that
    /// process alone, and closes as it ends.
    pub fn set_fd_proc(&mut self, sid: &str, fd: u32, proc: &str) {
        self.run(
            "UPDATE fds SET proc = ? WHERE sid = ? AND fd = ?",
            vec![text(proc), text(sid), int(fd)],
        );
    }
    /// Give the read descriptor `fd` of `sid` the token `token`.
    pub fn set_fd_token(&mut self, sid: &str, fd: u32, token: &str) {
        self.run(
            "UPDATE fds SET token = ? WHERE sid = ? AND fd = ?",
            vec![text(token), text(sid), int(fd)],
        );
    }
    /// The descriptor whose token is `token`, and its session: a read token, stored as given,
    /// or an exec token, stored hashed as a capability.
    pub fn fd_by_token(&self, token: &str) -> Option<(String, Fd)> {
        #[derive(Deserialize)]
        struct Of {
            sid: String,
            fd: u32,
        }
        let of = self
            .rows::<Of>(
                "SELECT sid, fd FROM fds WHERE token = ? OR token = ?",
                vec![text(token), text(&crate::auth::token_hash(token))],
            )
            .pop()?;
        let found = self.fd(&of.sid, of.fd)?;
        Some((of.sid, found))
    }
    /// Keep the descriptor `fd` of `sid`, from `now`.
    pub fn lease_fd(&mut self, sid: &str, fd: u32, now: u64) {
        self.run(
            "UPDATE fds SET leased = ? WHERE sid = ? AND fd = ?",
            vec![int(now), text(sid), int(fd)],
        );
    }
    /// The descriptor `fd` of `sid` now reads or writes `file`.
    pub fn set_fd_file(&mut self, sid: &str, fd: u32, file: &str) {
        self.run(
            "UPDATE fds SET file = ? WHERE sid = ? AND fd = ?",
            vec![text(file), text(sid), int(fd)],
        );
    }
    /// The descriptors writing `file` write it no more: another took it over.
    pub fn revoke_writers(&mut self, file: &str) {
        self.run(
            "UPDATE fds SET file = NULL WHERE file = ? AND flags & 3 != 0",
            vec![text(file)],
        );
    }
    /// Close the descriptor `fd` of `sid`: what it read goes, if nothing else keeps it. What a
    /// writer leaves unfinished waits for another to go on with it, until it expires.
    pub fn close_fd(&mut self, sid: &str, fd: u32) {
        #[derive(Deserialize)]
        struct Closed {
            file: Option<String>,
            flags: u32,
            ino: Option<u64>,
        }
        let closed = self.rows::<Closed>(
            "DELETE FROM fds WHERE sid = ? AND fd = ? RETURNING file, flags, ino",
            vec![text(sid), int(fd)],
        );
        self.clear_expiry("fd", &fd_key(sid, fd));
        for closed in closed {
            if closed.flags & abi::O_ACCMODE == abi::O_RDONLY {
                self.release(closed.file);
            }
            if let Some(ino) = closed.ino {
                self.forget(ino);
            }
        }
    }
    /// Close every descriptor the process credentials `owner` hold (creds.rs `owner`): the
    /// process ended, and its loader already has what it read.
    pub fn close_proc_fds(&mut self, owner: &str) {
        self.close_owned_fds(owner, false);
    }
    /// Replacing an image revokes only its loader descriptors. The first image's owner key
    /// also identifies its descriptor lineage, which the replacement still holds.
    pub fn close_exec_fds(&mut self, owner: &str) {
        self.close_owned_fds(owner, true);
    }
    fn close_owned_fds(&mut self, owner: &str, exec_only: bool) {
        #[derive(Deserialize)]
        struct Owned {
            sid: String,
            fd: u32,
        }
        let owned = self.rows::<Owned>(
            "SELECT sid, fd FROM fds WHERE proc = ? AND (? = 0 OR exec = 1)",
            vec![text(owner), int(exec_only as u8)],
        );
        for owned in owned {
            self.close_fd(&owned.sid, owned.fd);
        }
    }
    /// Delete the sessions `condition` selects, and their expiries; the pages holding them hear
    /// that they ended, if any did.
    fn end_sessions(&mut self, condition: &str, args: Vec<SqlStorageValue>) {
        #[derive(Deserialize)]
        struct Ended {
            key: String,
        }
        let ended = self.rows::<Ended>(
            &format!("DELETE FROM sessions WHERE {condition} RETURNING key"),
            args,
        );
        for session in &ended {
            self.run(
                "DELETE FROM session_auth_meta WHERE session_key = ?",
                vec![text(&session.key)],
            );
            self.clear_expiry("session", &session.key);
            for fd in self.fds_of(&session.key) {
                self.close_fd(&session.key, fd.fd);
            }
            self.forget_fd_numbers(&session.key);
        }
        if !ended.is_empty() {
            ENDED.set(true);
        }
    }
    pub fn bind_upload_target(&mut self, file: &str, ino: u64) {
        self.run(
            "INSERT OR IGNORE INTO upload_targets(file, ino) VALUES(?, ?)",
            vec![text(file), int(ino)],
        );
    }

    pub fn file(&self, id: &str) -> Option<File> {
        self.rows(
            "SELECT id, CAST(size AS TEXT) AS size, chunk_size, state, sha256, uploader, target, base, (SELECT ino FROM upload_targets WHERE file = files.id) AS target_ino FROM files WHERE id = ?",
            vec![text(id)],
        )
        .pop()
    }
    pub fn chunks(&self, file: &str) -> Vec<Chunk> {
        self.rows(
            "SELECT idx, key FROM chunks WHERE file = ? ORDER BY idx",
            vec![text(file)],
        )
    }
    pub fn add_chunk(&mut self, file: &str, index: u64, key: &str, sha256: Option<&str>, now: u64) {
        // How much of it can be read shows where it is listed.
        for path in self.showing(file) {
            changes(&path);
        }
        self.run(
            "INSERT INTO chunks(file, idx, key, sha256) VALUES(?, ?, ?, ?)",
            vec![text(file), int(index), text(key), sha256.into()],
        );
        self.run(
            "UPDATE files SET touched = ? WHERE id = ?",
            vec![int(now), text(file)],
        );
    }
    /// Make the new upload `file` a recording, which grows as it is heard.
    pub fn record_file(&mut self, file: &str) {
        self.run(
            "UPDATE files SET state = 'recording' WHERE id = ?",
            vec![text(file)],
        );
    }
    /// Make `file` one written in order, as it grows (File::growing).
    pub fn grow_in_order(&mut self, file: &str) {
        self.run(
            "UPDATE files SET state = 'growing' WHERE id = ?",
            vec![text(file)],
        );
    }
    /// Set the size of the recording `file`, and of the nodes showing it, as it grows; and its
    /// SHA-256 once it is whole, if known.
    pub fn grow_file(&mut self, file: &str, size: u64, sha256: Option<&str>) {
        self.run(
            "UPDATE files SET size = ?, sha256 = COALESCE(?, sha256) WHERE id = ?",
            vec![
                int(size),
                sha256.map_or(SqlStorageValue::Null, text),
                text(file),
            ],
        );
        for path in self.showing(file) {
            if let Some(node) = self.node(&path) {
                self.set_node(&path, &Node { size, ..node });
            }
        }
    }
    fn close_file_fds(&mut self, file: &str, writers_only: bool) {
        #[derive(Deserialize)]
        struct Closed {
            sid: String,
            fd: u32,
            ino: Option<u64>,
        }
        let closed = self.rows::<Closed>(
            "DELETE FROM fds WHERE file = ? AND (? = 0 OR flags & 3 != 0) RETURNING sid, fd, ino",
            vec![text(file), int(u8::from(writers_only))],
        );
        for fd in closed {
            self.clear_expiry("fd", &fd_key(&fd.sid, fd.fd));
            if let Some(ino) = fd.ino {
                self.forget(ino);
            }
        }
    }
    pub fn finish_file(&mut self, file: &str) {
        self.run(
            "DELETE FROM upload_targets WHERE file = ?",
            vec![text(file)],
        );
        for path in self.showing(file) {
            changes(&path);
        }
        self.run(
            "UPDATE files SET state = 'complete' WHERE id = ?",
            vec![text(file)],
        );
        // Its writers are done: one closing it, or one whose page went (a recording).
        self.close_file_fds(file, true);
        self.clear_expiry("upload", file);
    }
    /// Delete `file` and send its chunks to the garbage, whatever refers to it: every object
    /// under its prefix, also those written but never committed.
    pub fn drop_file(&mut self, file: &str) {
        self.run(
            "DELETE FROM upload_targets WHERE file = ?",
            vec![text(file)],
        );
        self.drop_extents(file);
        self.discard(&format!("chunks/{file}/"));
        self.discard(&crate::compiler::prefix(file));
        self.run("DELETE FROM chunks WHERE file = ?", vec![text(file)]);
        self.run("DELETE FROM files WHERE id = ?", vec![text(file)]);
        self.close_file_fds(file, false);
        self.clear_expiry("upload", file);
        ALARM.set(true);
    }
    /// An R2 object written for nothing, such as a chunk of a cancelled upload, or, ending in
    /// `/`, every object under that prefix.
    pub fn discard(&mut self, key: &str) {
        self.run(
            "INSERT OR IGNORE INTO garbage(key) VALUES(?)",
            vec![text(key)],
        );
        ALARM.set(true);
    }
    pub(crate) fn release(&mut self, file: Option<String>) {
        let Some(file) = file else { return };
        // Immutable build/image assets belong to the release, never to ordinary-file GC.
        if crate::system::asset(&file).is_some() {
            return;
        }
        // A job still reading it keeps it too, and so does a descriptor.
        let referenced = !self
            .rows::<Key>(
                "SELECT CAST(id AS TEXT) AS key FROM inodes WHERE file = ?1 UNION ALL SELECT job AS key FROM job_files WHERE file = ?1 UNION ALL SELECT sid AS key FROM fds WHERE file = ?1 UNION ALL SELECT file AS key FROM vfs_extents WHERE source = ?1 UNION ALL SELECT id AS key FROM vfs_reads WHERE file = ?1 LIMIT 1",
                vec![text(&file)],
            )
            .is_empty();
        if !referenced {
            self.drop_file(&file);
        }
    }
    /// The names of the inode `ino`.
    pub(crate) fn names(&self, ino: u64) -> Vec<String> {
        if crate::system::immutable_inode(ino) {
            return self
                .image
                .as_ref()
                .and_then(|v| v.path_of(ino))
                .into_iter()
                .collect();
        }
        self.rows::<Key>(
            "SELECT path AS key FROM nodes WHERE ino = ?",
            vec![int(ino)],
        )
        .into_iter()
        .map(|k| k.key)
        .collect()
    }
    /// Collect an inode and its content after the last name and open reference are gone.
    pub(crate) fn forget(&mut self, ino: u64) {
        if crate::system::immutable_inode(ino) {
            return;
        }
        let held = self.rows::<serde_json::Value>(
            "SELECT 1 FROM nodes WHERE ino = ?1 UNION ALL SELECT 1 FROM vfs_opens WHERE ino = ?1 AND revoked = 0 UNION ALL SELECT 1 FROM fds WHERE ino = ?1 LIMIT 1",
            vec![int(ino)],
        );
        if !held.is_empty() {
            return;
        }
        #[derive(Deserialize)]
        struct Shown {
            file: Option<String>,
        }
        let file = self
            .rows::<Shown>("SELECT file FROM inodes WHERE id = ?", vec![int(ino)])
            .pop()
            .and_then(|s| s.file);
        self.run("DELETE FROM inodes WHERE id = ?", vec![int(ino)]);
        self.run("DELETE FROM xattrs WHERE ino = ?", vec![int(ino)]);
        self.release(file);
    }

    pub fn create_job(
        &mut self,
        owner: u32,
        actor: u32,
        kind: &str,
        spec: &serde_json::Value,
        now: u64,
    ) -> String {
        let id = crate::auth::random_token()[..32].to_string();
        self.run(
            "INSERT INTO jobs(id, owner, actor, kind, spec, state, progress, question, created) VALUES(?, ?, ?, ?, ?, 'queued', '{}', NULL, ?)",
            vec![text(&id), int(owner), int(actor), text(kind), text(&spec.to_string()), int(now)],
        );
        id
    }
    pub fn job(&self, id: &str) -> Option<Job> {
        self.rows(&format!("{JOB} WHERE id = ?"), vec![text(id)])
            .pop()
    }
    /// The jobs `owner` started, newest first.
    pub fn jobs_of(&self, owner: u32, limit: u32) -> Vec<Job> {
        self.rows(
            &format!("{JOB} WHERE owner = ? ORDER BY created DESC LIMIT ?"),
            vec![int(owner), int(limit)],
        )
    }
    pub fn set_job(&mut self, id: &str, column: JobColumn, value: Option<&str>) {
        let column = match column {
            JobColumn::State => "state",
            JobColumn::Progress => "progress",
            JobColumn::Question => "question",
            JobColumn::Spec => "spec",
        };
        self.run(
            &format!("UPDATE jobs SET {column} = ? WHERE id = ?"),
            vec![value.into(), text(id)],
        );
    }
    /// Add lines to a job's output: `err` for what goes to standard error.
    pub fn add_lines(&mut self, id: &str, lines: &[(bool, String)]) {
        #[derive(Deserialize)]
        struct Last {
            seq: Option<u64>,
        }
        let mut seq = self
            .rows::<Last>(
                "SELECT MAX(seq) AS seq FROM job_lines WHERE job = ?",
                vec![text(id)],
            )
            .pop()
            .and_then(|l| l.seq)
            .unwrap_or(0);
        for (err, line) in lines {
            seq += 1;
            self.run(
                "INSERT INTO job_lines(job, seq, err, text) VALUES(?, ?, ?, ?)",
                vec![text(id), int(seq), int(*err as u8), text(line)],
            );
        }
    }
    pub fn output_fits(&self, id: &str, lines: &[(bool, String)]) -> bool {
        #[derive(Deserialize)]
        struct Size {
            bytes: usize,
        }
        let bytes = self.rows::<Size>("SELECT COALESCE(SUM(LENGTH(CAST(text AS BLOB))),0) AS bytes FROM job_lines WHERE job = ?", vec![text(id)])
            .pop().map_or(0, |s| s.bytes);
        lines
            .iter()
            .all(|(_, line)| line.len() <= abi::accelerator::MAX_REQUEST_BYTES / 8)
            && bytes.saturating_add(lines.iter().map(|(_, line)| line.len()).sum())
                <= abi::accelerator::MAX_OUTPUT_BYTES
    }
    pub fn expire_device_task(&mut self, id: &str) {
        crate::executor::finish(self, id, "cancelled");
        self.run("DELETE FROM job_lines WHERE job = ?", vec![text(id)]);
        self.run("DELETE FROM jobs WHERE id = ?", vec![text(id)]);
        // Retain a small retry tombstone: expiry never permits an old write to run again.
        self.run(
            "UPDATE device_tasks SET grants = '[]', detached = 1 WHERE id = ?",
            vec![text(id)],
        );
    }
    /// A job's lines after `since`, as (seq, err, text).
    pub fn lines(&self, id: &str, since: u64, limit: u32) -> Vec<(u64, bool, String)> {
        #[derive(Deserialize)]
        struct Line {
            seq: u64,
            err: u8,
            text: String,
        }
        self.rows::<Line>(
            "SELECT seq, err, text FROM job_lines WHERE job = ? AND seq > ? ORDER BY seq LIMIT ?",
            vec![text(id), int(since), int(limit)],
        )
        .into_iter()
        .map(|l| (l.seq, l.err != 0, l.text))
        .collect()
    }
    /// Keep `file` while `job` reads it.
    pub fn pin(&mut self, job: &str, file: &str) {
        self.run(
            "INSERT OR IGNORE INTO job_files(job, file) VALUES(?, ?)",
            vec![text(job), text(file)],
        );
    }
    pub fn pinned(&self, job: &str, file: &str) -> bool {
        !self
            .rows::<Key>(
                "SELECT file AS key FROM job_files WHERE job = ? AND file = ?",
                vec![text(job), text(file)],
            )
            .is_empty()
    }
    /// Let go of the files `job` read, freeing those nothing else shows.
    pub fn unpin(&mut self, job: &str) {
        let files: Vec<String> = self
            .rows::<Key>(
                "SELECT file AS key FROM job_files WHERE job = ?",
                vec![text(job)],
            )
            .into_iter()
            .map(|k| k.key)
            .collect();
        self.run("DELETE FROM job_files WHERE job = ?", vec![text(job)]);
        for file in files {
            self.release(Some(file));
        }
    }
    /// The SHA-256 chunk `index` of `file` was committed with, or `None` if it is not committed.
    pub fn committed_hash(&self, file: &str, index: u64) -> Option<Option<String>> {
        #[derive(Deserialize)]
        struct Hash {
            sha256: Option<String>,
        }
        self.rows::<Hash>(
            "SELECT sha256 FROM chunks WHERE file = ? AND idx = ?",
            vec![text(file), int(index)],
        )
        .pop()
        .map(|h| h.sha256)
    }

    /// The paths of the nodes showing `file`.
    pub fn showing(&self, file: &str) -> Vec<String> {
        self.rows::<Key>(
            "SELECT n.path AS key FROM nodes n JOIN inodes i ON i.id = n.ino WHERE i.file = ?",
            vec![text(file)],
        )
        .into_iter()
        .map(|k| k.key)
        .collect()
    }
    pub fn garbage(&self, limit: u32) -> Vec<String> {
        self.rows::<Key>("SELECT key FROM garbage LIMIT ?", vec![int(limit)])
            .into_iter()
            .map(|k| k.key)
            .collect()
    }
    pub fn forget_garbage(&mut self, keys: &[String]) {
        for key in keys {
            self.run("DELETE FROM garbage WHERE key = ?", vec![text(key)]);
        }
    }
    pub fn device(&self, name: &str) -> Option<Device> {
        self.rows::<Device>(
            "SELECT name, owner, path, media FROM devices WHERE name = ?",
            vec![text(name)],
        )
        .pop()
    }
    /// The devices of `owner` presenting the file at `path`, or sending it live; not the voices
    /// of listeners speaking in its presentations, which link to it too.
    pub fn presenting(&self, owner: u32, path: &str) -> Vec<Device> {
        self.rows::<Device>(
            "SELECT name, owner, path, media FROM devices WHERE owner = ? AND path = ? AND json_extract(media, '$.for') IS NULL",
            vec![int(owner), text(path)],
        )
    }
    /// The names of `owner`'s live sounds, not the voices of listeners it let speak.
    pub fn sounds_of(&self, owner: u32) -> Vec<String> {
        self.sounds_by(owner)
            .into_iter()
            .map(|device| device.name)
            .collect()
    }
    /// `owner`'s live sounds, not the voices of listeners it let speak, the latest first.
    pub fn sounds_by(&self, owner: u32) -> Vec<Device> {
        self.rows::<Device>(
            "SELECT name, owner, path, media FROM devices WHERE owner = ? AND media IS NOT NULL AND json_extract(media, '$.for') IS NULL ORDER BY started DESC, name",
            vec![int(owner)],
        )
    }
    /// The devices in the directory `directory` (/dev/snd).
    pub fn devices_in(&self, directory: &str) -> Vec<Device> {
        self.rows::<Device>(
            "SELECT name, owner, path, media FROM devices WHERE name LIKE ? ORDER BY name",
            vec![text(&format!("{directory}/%"))],
        )
    }
    /// Remove the device `name` with no word to its followers: one of the same name replaces it,
    /// which they hear of (`replaced_device`).
    pub fn forget_device(&mut self, name: &str) {
        self.run("DELETE FROM devices WHERE name = ?", vec![text(name)]);
    }
    pub fn set_device(&mut self, device: &Device, started: u64) {
        self.run(
            "INSERT OR REPLACE INTO devices(name, owner, path, media, started) VALUES(?, ?, ?, ?, ?)",
            vec![
                text(&device.name),
                int(device.owner),
                text(&device.path),
                device.media.as_deref().map_or(SqlStorageValue::Null, text),
                int(started),
            ],
        );
    }
    /// Remove the device `name`, whose followers hear so once this commits.
    pub fn delete_device(&mut self, name: &str) {
        self.removing(name, false);
        self.run("DELETE FROM devices WHERE name = ?", vec![text(name)]);
    }
    /// Note that the device `name` now shows something else, which its followers hear once this
    /// commits, to follow it again, if they still may.
    pub fn replaced_device(&mut self, name: &str) {
        self.removing(name, true);
    }
    fn removing(&self, name: &str, replaced: bool) {
        let Some(device) = self.device(name) else {
            return;
        };
        let removed = Removed {
            name: name.to_string(),
            replaced,
            owner: device.owner,
            version: crate::dev::version(&device),
        };
        REMOVING.with(|removing| removing.borrow_mut().push(removed));
    }
    /// Note that the live sound `name` started.
    pub fn started_sound(&mut self, name: &str) {
        STARTING.with(|starting| starting.borrow_mut().push(name.to_string()));
    }
    /// A new descriptor of the session `sid` that opens the device `device` at `path`: the
    /// lowest number free from 3.
    pub fn add_device_fd(&mut self, sid: &str, device: &str, flags: u32, now: u64) -> u32 {
        let fd = self.add_fd(sid, None, device, flags, false, now);
        self.run(
            "UPDATE fds SET device = ? WHERE sid = ? AND fd = ?",
            vec![text(device), text(sid), int(fd)],
        );
        fd
    }
    /// The descriptors of the device `device`, which went, open nothing any more (EBADF).
    pub fn revoke_device(&mut self, device: &str) {
        self.run(
            "UPDATE fds SET device = NULL WHERE device = ?",
            vec![text(device)],
        );
    }
    /// Have the pages of `whom` hear `message`, once this commits.
    pub fn tell(&mut self, whom: Told, message: serde_json::Value) {
        TELLING.with(|telling| telling.borrow_mut().push((whom, message)));
    }
    pub fn set_expiry(&mut self, kind: &str, id: &str, due: u64) {
        self.run(
            "INSERT INTO expiries(kind, id, due) VALUES(?, ?, ?) ON CONFLICT(kind, id) DO UPDATE SET due = excluded.due",
            vec![text(kind), text(id), int(due)],
        );
        ALARM.set(true);
    }
    /// When the deadline of `kind` `id` falls, if it has one.
    pub fn expiry(&self, kind: &str, id: &str) -> Option<u64> {
        #[derive(Deserialize)]
        struct Due {
            due: u64,
        }
        self.rows::<Due>(
            "SELECT due FROM expiries WHERE kind = ? AND id = ?",
            vec![text(kind), text(id)],
        )
        .pop()
        .map(|d| d.due)
    }
    pub fn clear_expiry(&mut self, kind: &str, id: &str) {
        self.run(
            "DELETE FROM expiries WHERE kind = ? AND id = ?",
            vec![text(kind), text(id)],
        );
    }
    /// The deadlines that have passed, as (kind, id).
    pub fn due(&self, now: u64) -> Vec<(String, String)> {
        #[derive(Deserialize)]
        struct Due {
            kind: String,
            id: String,
        }
        self.rows::<Due>(
            "SELECT kind, id FROM expiries WHERE due <= ? ORDER BY due LIMIT 100",
            vec![int(now)],
        )
        .into_iter()
        .map(|d| (d.kind, d.id))
        .collect()
    }
    /// The next deadline, in seconds.
    pub fn next_due(&self) -> Option<u64> {
        #[derive(Deserialize)]
        struct Next {
            due: u64,
        }
        self.rows::<Next>("SELECT due FROM expiries ORDER BY due LIMIT 1", vec![])
            .pop()
            .map(|n| n.due)
    }
}

/// Names and their inodes, with how many names each has: a directory, 2 and one for each
/// directory in it.
const NODE: &str = "SELECT n.path, i.id AS ino, i.owner, i.grp, i.mode, i.directory, i.file, CAST(i.size AS TEXT) AS size, i.link, i.rdev, i.acl, i.default_acl, CASE WHEN i.directory = 1 THEN 2 + (SELECT COUNT(*) FROM nodes c JOIN inodes ci ON ci.id = c.ino WHERE c.parent = n.path AND ci.directory = 1) ELSE (SELECT COUNT(*) FROM nodes m WHERE m.ino = i.id) END AS links FROM nodes n JOIN inodes i ON i.id = n.ino";
const JOB: &str =
    "SELECT id, owner, actor, kind, spec, state, progress, question, created FROM jobs";

/// An archive job, as the authority keeps it.
#[derive(Clone, Debug, Deserialize, serde::Serialize)]
pub struct Job {
    pub id: String,
    pub owner: u32,
    pub actor: u32,
    pub kind: String,
    /// What it does, as JSON: see crate::jobs::Spec.
    pub spec: String,
    /// queued, running, question, cancelling, done, failed or cancelled.
    pub state: String,
    pub progress: String,
    pub question: Option<String>,
    pub created: u64,
}
impl Job {
    pub fn finished(&self) -> bool {
        matches!(self.state.as_str(), "done" | "failed" | "cancelled")
    }
}
/// The columns of a job that change.
pub enum JobColumn {
    State,
    Progress,
    Question,
    Spec,
}
const USER: &str = "SELECT id, name, gid, groups, home, locked, salt, hash FROM users";

impl Db {
    /// The entries of the directory holding `path` changed: its times are now.
    fn entries_changed(&mut self, path: &str) {
        if path == "/" {
            return;
        }
        let (now, nanos) = crate::auth::clock();
        self.run(
            "UPDATE inodes SET mtime = ?1, mtime_ns = ?2, ctime = ?1, ctime_ns = ?2 WHERE id = (SELECT ino FROM nodes WHERE path = ?3)",
            vec![int(now), int(nanos), text(os_core::parent(path))],
        );
    }
}

/// What the kernel's file system keeps beyond names: the time, inodes' times, empty content,
/// and what has arrived of content still being written.
impl kernel::Fs for Db {
    /// The cloud tree's identity: the same `FsId` the v2 protocol names (`cloudfs`), minted
    /// with the schema.
    fn dev(&self) -> u64 {
        self.meta(crate::cloudfs::FS_ID_KEY)
            .map_or(0, |id| abi::fs::FsId(id).dev())
    }
    fn now(&self) -> (u64, u32) {
        crate::auth::clock()
    }
    fn times(&self, ino: u64) -> kernel::Times {
        if crate::system::immutable_inode(ino) {
            return kernel::Times::default();
        }
        #[derive(Deserialize)]
        struct Times {
            atime: u64,
            atime_ns: u32,
            mtime: u64,
            mtime_ns: u32,
            ctime: u64,
            ctime_ns: u32,
        }
        self.rows::<Times>(
            "SELECT atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns FROM inodes WHERE id = ?",
            vec![int(ino)],
        )
        .pop()
        .map_or_else(kernel::Times::default, |t| kernel::Times {
            atime: (t.atime, t.atime_ns),
            mtime: (t.mtime, t.mtime_ns),
            ctime: (t.ctime, t.ctime_ns),
        })
    }
    fn set_times(&mut self, ino: u64, atime: Option<(u64, u32)>, mtime: Option<(u64, u32)>) {
        self.set_times_at(ino, atime, mtime, crate::auth::clock());
    }
    fn empty(&mut self, owner: u32, path: &str) -> String {
        let file = self.create_file(0, 1, None, owner, path, None, crate::auth::now());
        self.finish_file(&file);
        file
    }
    fn writing(&self, file: &str) -> Option<(u64, bool)> {
        let file = self.file(file).filter(|file| !file.complete())?;
        Some((self.received(&file), file.recording()))
    }
    fn unlink_device(
        &mut self,
        cred: &Identity,
        path: &str,
    ) -> Option<std::result::Result<(), abi::Error>> {
        crate::dev::unlink(self, cred, path)
    }
}

impl Store for Db {
    fn node(&self, path: &str) -> Option<Node> {
        if let Some(image) = &self.image {
            if let Some(node) = image.node(path) {
                return Some(node);
            }
            if image.owns(path) {
                return None;
            }
        }
        self.rows::<NodeRow>(&format!("{NODE} WHERE n.path = ?"), vec![text(path)])
            .pop()
            .map(|r| r.pair().1)
    }
    fn children(&self, path: &str) -> Vec<(String, Node)> {
        let image = self.image.as_ref().map(|image| image.children(path));
        if !matches!(path, "/" | "/etc" | "/opt")
            && crate::system::owns(self, path)
            && let Some(image) = image
        {
            return image;
        }
        let mut children: Vec<(String, Node)> = self
            .rows::<NodeRow>(
                &format!("{NODE} WHERE n.parent = ? ORDER BY n.path"),
                vec![text(path)],
            )
            .into_iter()
            .map(NodeRow::pair)
            .filter(|(child, _)| {
                !crate::system::owns(self, child)
                    && !self.image.as_ref().is_some_and(|v| v.node(child).is_some())
            })
            .collect();
        if let Some(image) = image {
            children.extend(image);
            children.sort_by(|a, b| a.0.cmp(&b.0));
        }
        children
    }
    fn subtree(&self, path: &str) -> Vec<(String, Node)> {
        let rows = if path == "/" {
            self.rows::<NodeRow>(&format!("{NODE} ORDER BY n.path"), vec![])
        } else {
            // Every path starting with `path/`: '0' is the character after '/'.
            self.rows::<NodeRow>(
                &format!("{NODE} WHERE n.path = ? OR (n.path >= ? AND n.path < ?) ORDER BY n.path"),
                vec![
                    text(path),
                    text(&format!("{path}/")),
                    text(&format!("{path}0")),
                ],
            )
        };
        rows.into_iter().map(NodeRow::pair).collect()
    }
    fn set_node(&mut self, path: &str, node: &Node) {
        #[derive(Deserialize)]
        struct Id {
            id: u64,
        }
        #[derive(Deserialize)]
        struct Shown {
            file: Option<String>,
            mtime: u64,
            mtime_ns: u32,
        }
        changes(path);
        let (now, nanos) = crate::auth::clock();
        let json = |value: Option<String>| -> SqlStorageValue { value.into() };
        let values = vec![
            int(node.owner),
            int(node.group),
            int(node.mode),
            int(node.directory as u8),
            node.file.as_deref().into(),
            int(node.size),
            node.link.as_deref().into(),
            node.rdev.as_deref().into(),
            json(node.acl.as_ref().map(|a| serde_json::json!(a).to_string())),
            json(
                node.default_acl
                    .as_ref()
                    .map(|a| serde_json::json!(a).to_string()),
            ),
        ];
        let ino = if node.ino == 0 {
            let mut values = values;
            values.extend([int(now), int(nanos)]);
            self.rows::<Id>(
                "INSERT INTO inodes(owner, grp, mode, directory, file, size, link, rdev, acl, default_acl, mtime, mtime_ns, ctime, ctime_ns, atime, atime_ns) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?11, ?12, ?11, ?12, ?11, ?12) RETURNING id",
                values,
            )
            .pop()
            .map_or(0, |i| i.id)
        } else {
            let shown = self
                .rows::<Shown>(
                    "SELECT file, mtime, mtime_ns FROM inodes WHERE id = ?",
                    vec![int(node.ino)],
                )
                .pop();
            let (before, mtime) = shown.map_or((None, (0, 0)), |s| (s.file, (s.mtime, s.mtime_ns)));
            // Its content changed (an upload completed over it): its mtime too; anything, its
            // ctime.
            let mtime = if before != node.file {
                (now, nanos)
            } else {
                mtime
            };
            let mut values = values;
            values.extend([
                int(mtime.0),
                int(mtime.1),
                int(now),
                int(nanos),
                int(node.ino),
            ]);
            self.run(
                "UPDATE inodes SET owner = ?, grp = ?, mode = ?, directory = ?, file = ?, size = ?, link = ?, rdev = ?, acl = ?, default_acl = ?, mtime = ?, mtime_ns = ?, ctime = ?, ctime_ns = ? WHERE id = ?",
                values,
            );
            // Every name of it shows the change.
            for name in self.names(node.ino) {
                changes(&name);
            }
            if before.is_some() && before != node.file {
                self.release(before);
            }
            node.ino
        };
        let old = self
            .rows::<Ino>("SELECT ino FROM nodes WHERE path = ?", vec![text(path)])
            .pop()
            .map(|r| r.ino);
        self.run(
            "INSERT INTO nodes(path, parent, ino) VALUES(?, ?, ?) ON CONFLICT(path) DO UPDATE SET ino = excluded.ino",
            vec![text(path), text(parent_of(path)), int(ino)],
        );
        if old != Some(ino) {
            self.entries_changed(path);
        }
        if let Some(old) = old
            && old != ino
        {
            self.forget(old);
        }
    }
    fn delete_node(&mut self, path: &str) {
        changes(path);
        let old = self
            .rows::<Ino>("SELECT ino FROM nodes WHERE path = ?", vec![text(path)])
            .pop()
            .map(|r| r.ino);
        self.run("DELETE FROM nodes WHERE path = ?", vec![text(path)]);
        self.entries_changed(path);
        if let Some(old) = old {
            self.forget(old);
        }
    }
    fn xattrs(&self, ino: u64) -> BTreeMap<String, Vec<u8>> {
        #[derive(Deserialize)]
        struct Attr {
            name: String,
            value: String,
        }
        self.rows::<Attr>(
            "SELECT name, value FROM xattrs WHERE ino = ? ORDER BY name",
            vec![int(ino)],
        )
        .into_iter()
        .filter_map(|a| Some((a.name, crate::files::decode_hex(&a.value)?)))
        .collect()
    }
    fn set_xattrs(&mut self, ino: u64, attrs: &BTreeMap<String, Vec<u8>>) {
        self.run("DELETE FROM xattrs WHERE ino = ?", vec![int(ino)]);
        for (name, value) in attrs {
            let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
            self.run(
                "INSERT INTO xattrs(ino, name, value) VALUES(?, ?, ?)",
                vec![int(ino), text(name), text(&hex)],
            );
        }
        for name in self.names(ino) {
            changes(&name);
        }
    }

    fn user(&self, name: &str) -> Option<User> {
        self.rows::<UserRow>(&format!("{USER} WHERE name = ?"), vec![text(name)])
            .pop()
            .map(|r| r.pair().1)
    }
    fn user_by_id(&self, id: u32) -> Option<(String, User)> {
        self.rows::<UserRow>(&format!("{USER} WHERE id = ?"), vec![int(id)])
            .pop()
            .map(UserRow::pair)
            .or_else(|| {
                // Only a uid of the guests' range is a guest's: no query for the rest.
                os_core::permissions::is_guest_id(id)
                    .then(|| self.guest_by_uid(id))
                    .flatten()
                    .map(|guest| (guest.name(), guest.user()))
            })
    }
    fn username(&self, id: u32) -> String {
        if os_core::permissions::is_guest_id(id)
            && let Some(guest) = self.guest_by_uid(id)
        {
            return guest.name();
        }
        if id == GUEST {
            "guest".into()
        } else {
            self.rows::<UserRow>(&format!("{USER} WHERE id = ?"), vec![int(id)])
                .pop()
                .map_or_else(|| id.to_string(), |row| row.name)
        }
    }
    fn home_of(&self, path: &str) -> Option<u32> {
        #[derive(Deserialize)]
        struct Id {
            id: u32,
        }
        self.rows::<Id>("SELECT id FROM users WHERE home = ?", vec![text(path)])
            .pop()
            .map(|user| user.id)
    }
    fn users(&self) -> Vec<(String, User)> {
        self.rows::<UserRow>(&format!("{USER} ORDER BY name"), vec![])
            .into_iter()
            .map(UserRow::pair)
            .collect()
    }
    fn set_user(&mut self, name: &str, user: &User) {
        let groups: BTreeSet<u32> = user.groups.clone();
        self.run(
            "INSERT INTO users(id, name, gid, groups, home, locked, salt, hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, gid = excluded.gid, groups = excluded.groups, home = excluded.home, locked = excluded.locked, salt = excluded.salt, hash = excluded.hash",
            vec![
                int(user.id),
                text(name),
                int(user.group),
                text(&serde_json::to_string(&groups).unwrap_or_else(|_| "[]".into())),
                text(&user.home),
                int(user.locked as u8),
                text(&user.salt),
                text(&user.hash),
            ],
        );
        if !os_core::permissions::is_guest_id(user.id) {
            let _ = crate::tenancy::provision_personal_workspace(self, user.id, name);
        }
    }
    fn delete_user(&mut self, name: &str) {
        self.run(
            "DELETE FROM meta WHERE k=(SELECT 'relay_principal:' || id FROM users WHERE name=?)",
            vec![text(name)],
        );
        self.run(
            "DELETE FROM user_pqc_keys WHERE uid=(SELECT id FROM users WHERE name=?)",
            vec![text(name)],
        );
        self.run(
            "DELETE FROM personal_access_tokens WHERE uid=(SELECT id FROM users WHERE name=?)",
            vec![text(name)],
        );
        self.run("DELETE FROM users WHERE name = ?", vec![text(name)]);
    }

    fn group(&self, name: &str) -> Option<u32> {
        self.rows::<GroupRow>(
            "SELECT id, name FROM unix_groups WHERE name = ?",
            vec![text(name)],
        )
        .pop()
        .map(|g| g.id)
    }
    fn group_name(&self, id: u32) -> Option<String> {
        self.rows::<GroupRow>(
            "SELECT id, name FROM unix_groups WHERE id = ?",
            vec![int(id)],
        )
        .pop()
        .map(|g| g.name)
    }
    fn groups(&self) -> Vec<(String, u32)> {
        self.rows::<GroupRow>("SELECT id, name FROM unix_groups ORDER BY name", vec![])
            .into_iter()
            .map(|g| (g.name, g.id))
            .collect()
    }
    fn set_group(&mut self, name: &str, id: u32) {
        self.run(
            "INSERT INTO unix_groups(id, name) VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name",
            vec![int(id), text(name)],
        );
    }
    fn delete_group(&mut self, name: &str) {
        self.run("DELETE FROM unix_groups WHERE name = ?", vec![text(name)]);
    }

    fn session(&self, key: &str) -> Option<Session> {
        let s = self
            .rows::<SessionRow>(
                "SELECT uid, expires, sudo_until, oidc_provider_id FROM sessions WHERE key = ?",
                vec![text(key)],
            )
            .pop()?;
        if self.oidc_session_revoked(key, s.uid, s.oidc_provider_id.as_deref()) {
            return None;
        }
        Some(Session {
            user: s.uid,
            expires: s.expires,
            sudo_until: s.sudo_until,
        })
    }
    fn set_session(&mut self, key: &str, session: &Session) {
        self.run(
            "INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET uid = excluded.uid, expires = excluded.expires, sudo_until = excluded.sudo_until",
            vec![
                text(key),
                int(session.user),
                int(session.expires),
                int(session.sudo_until),
            ],
        );
        self.set_expiry("session", key, session.expires);
    }
    fn delete_session(&mut self, key: &str) {
        self.end_sessions("key = ?", vec![text(key)]);
    }
    fn delete_sessions(&mut self, user: u32) {
        let mut credentials = self.rows::<crate::creds::Credential>(
            &delete_sessions_credentials_sql(),
            vec![int(user), text(crate::creds::JOBS)],
        );
        credentials.extend(self.rows::<crate::creds::Credential>(
            &delete_sessions_controlled_credentials_sql(),
            vec![text(crate::creds::JOBS), int(user)],
        ));
        let mut seen = std::collections::HashSet::new();
        for cred in credentials {
            if cred.ns != crate::creds::JOBS && seen.insert(cred.token.clone()) {
                self.revoke(&cred.ns, &cred.token);
            }
        }
        self.end_sessions("uid = ?", vec![int(user)]);
    }
    fn delete_expired_sessions(&mut self, now: u64) {
        self.end_sessions("expires <= ?", vec![int(now)]);
    }

    fn uploading(&self, file: &str) -> bool {
        self.file(file).is_some_and(|f| !f.complete())
    }
    fn next_id(&mut self, kind: Id) -> u32 {
        let key = match kind {
            Id::User => "next_user",
            Id::Group => "next_group",
        };
        let next = self
            .meta(key)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1000);
        self.set_meta(key, &(next + 1).to_string());
        next
    }
}

/// Per-user post-quantum authentication & zero-knowledge key-vault custody record.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct UserPqcKeys {
    pub uid: u32,
    pub user_id: String,
    pub key_version: u32,
    pub kdf_json: Option<String>,
    pub recovery_salt_b64: Option<String>,
    pub auth_pk_b64: Option<String>,
    pub recovery_pk_b64: Option<String>,
    pub ml_kem_1024_pk_b64: Option<String>,
    pub ml_dsa_87_pk_b64: Option<String>,
    pub pw_wrapped_at_rest: Option<String>,
    pub recovery_wrapped_at_rest: Option<String>,
    #[serde(deserialize_with = "flag")]
    pub keyless: bool,
    pub updated_at: u64,
}

/// Single-use ML-DSA-87 authentication / reauth / recovery challenge stored in SQLite.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AuthChallenge {
    pub challenge_id: String,
    pub username: String,
    pub user_id: String,
    pub purpose: String,
    pub action: String,
    pub origin: String,
    pub nonce_b64: String,
    pub expires_at: u64,
}

/// Personal Access Token (`os_pat_*`) row stored hashed by SHA-384 in SQLite.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PatRow {
    pub id: String,
    pub token_hash: String,
    pub uid: u32,
    pub label: String,
    pub scope_json: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    #[serde(deserialize_with = "flag")]
    pub revoked: bool,
}

const USER_PQC_COLS: &str = "uid, user_id, key_version, kdf_json, recovery_salt_b64, auth_pk_b64, recovery_pk_b64, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64, pw_wrapped_at_rest, recovery_wrapped_at_rest, keyless, updated_at";

impl Db {
    pub fn user_pqc_keys(&self, uid: u32) -> Option<UserPqcKeys> {
        self.rows::<UserPqcKeys>(
            &format!("SELECT {USER_PQC_COLS} FROM user_pqc_keys WHERE uid = ?"),
            vec![int(uid)],
        )
        .pop()
    }

    pub fn user_pqc_keys_by_user_id(&self, user_id: &str) -> Option<UserPqcKeys> {
        self.rows::<UserPqcKeys>(
            &format!("SELECT {USER_PQC_COLS} FROM user_pqc_keys WHERE user_id = ?"),
            vec![text(user_id)],
        )
        .pop()
    }

    pub fn set_user_pqc_keys(&mut self, k: &UserPqcKeys) {
        self.run(
            "INSERT INTO user_pqc_keys(uid, user_id, key_version, kdf_json, recovery_salt_b64, auth_pk_b64, recovery_pk_b64, ml_kem_1024_pk_b64, ml_dsa_87_pk_b64, pw_wrapped_at_rest, recovery_wrapped_at_rest, keyless, updated_at) \
             VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(uid) DO UPDATE SET \
               user_id = excluded.user_id, \
               key_version = excluded.key_version, \
               kdf_json = excluded.kdf_json, \
               recovery_salt_b64 = excluded.recovery_salt_b64, \
               auth_pk_b64 = excluded.auth_pk_b64, \
               recovery_pk_b64 = excluded.recovery_pk_b64, \
               ml_kem_1024_pk_b64 = excluded.ml_kem_1024_pk_b64, \
               ml_dsa_87_pk_b64 = excluded.ml_dsa_87_pk_b64, \
               pw_wrapped_at_rest = excluded.pw_wrapped_at_rest, \
               recovery_wrapped_at_rest = excluded.recovery_wrapped_at_rest, \
               keyless = excluded.keyless, \
               updated_at = excluded.updated_at",
            vec![
                int(k.uid),
                text(&k.user_id),
                int(k.key_version),
                k.kdf_json.as_deref().into(),
                k.recovery_salt_b64.as_deref().into(),
                k.auth_pk_b64.as_deref().into(),
                k.recovery_pk_b64.as_deref().into(),
                k.ml_kem_1024_pk_b64.as_deref().into(),
                k.ml_dsa_87_pk_b64.as_deref().into(),
                k.pw_wrapped_at_rest.as_deref().into(),
                k.recovery_wrapped_at_rest.as_deref().into(),
                int(u8::from(k.keyless)),
                int(k.updated_at),
            ],
        );
    }

    pub fn init_keyless_pqc_user(&mut self, uid: u32, user_id: &str, now: u64) {
        self.set_user_pqc_keys(&UserPqcKeys {
            uid,
            user_id: user_id.to_owned(),
            key_version: 1,
            kdf_json: None,
            recovery_salt_b64: None,
            auth_pk_b64: None,
            recovery_pk_b64: None,
            ml_kem_1024_pk_b64: None,
            ml_dsa_87_pk_b64: None,
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: true,
            updated_at: now,
        });
    }

    pub fn is_root_bootstrapped(&self) -> bool {
        self.user_pqc_keys(0).is_some_and(|k| {
            !k.keyless
                && k.auth_pk_b64
                    .as_deref()
                    .is_some_and(|pk| !pk.is_empty())
        })
    }

    pub fn prune_expired_challenges(&mut self, now: u64) {
        self.run(
            "DELETE FROM auth_challenges WHERE expires_at <= ?",
            vec![int(now)],
        );
    }

    pub fn create_auth_challenge(&mut self, ch: &AuthChallenge, now: u64) {
        self.prune_expired_challenges(now);
        self.run(
            "INSERT INTO auth_challenges(challenge_id, username, user_id, purpose, action, origin, nonce_b64, expires_at) \
             VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                text(&ch.challenge_id),
                text(&ch.username),
                text(&ch.user_id),
                text(&ch.purpose),
                text(&ch.action),
                text(&ch.origin),
                text(&ch.nonce_b64),
                int(ch.expires_at),
            ],
        );
    }

    /// Atomically prune expired challenges and consume `challenge_id` (single-use).
    pub fn consume_auth_challenge(&mut self, challenge_id: &str, now: u64) -> Option<AuthChallenge> {
        self.prune_expired_challenges(now);
        self.rows::<AuthChallenge>(
            "DELETE FROM auth_challenges WHERE challenge_id = ? \
             RETURNING challenge_id, username, user_id, purpose, action, origin, nonce_b64, expires_at",
            vec![text(challenge_id)],
        )
        .pop()
    }

    fn org_oidc_provider_enabled(&self, provider_id: &str) -> bool {
        #[derive(Deserialize)]
        struct One {
            #[allow(dead_code)]
            one: u8,
        }
        !self
            .rows::<One>(
                "SELECT 1 AS one FROM org_oidc_providers WHERE id = ? AND enabled = 1 LIMIT 1",
                vec![text(provider_id)],
            )
            .is_empty()
    }

    /// Fail closed on any OIDC browser session whose org provider was disabled, rotated, or
    /// deleted — including legacy/existing stores where an earlier revocation removed
    /// `session_auth_meta` (or both `session_auth_meta` and `user_oidc_links`) while leaving an
    /// unattributed `sessions` row (`oidc_provider_id IS NULL`, no `session_auth_meta`) for EITHER
    /// a vault-enrolled user OR a keyless user with another enabled OIDC link (Additional High 4).
    ///
    /// Current sessions always carry explicit `session_auth_meta` (`"pqc"` for password/challenge
    /// logins, `"oidc"` + `provider` for OIDC exchanges) and `sessions.oidc_provider_id`, so valid
    /// non-OIDC sessions and live sessions from other enabled providers are never falsely revoked.
    fn oidc_session_revoked(&self, key: &str, uid: u32, oidc_provider_id: Option<&str>) -> bool {
        #[derive(Deserialize)]
        struct AuthMetaRow {
            auth_method: String,
            provider: Option<String>,
        }
        #[derive(Deserialize)]
        struct KeylessRow {
            keyless: u8,
        }
        #[derive(Deserialize)]
        struct One {
            #[allow(dead_code)]
            one: u8,
        }

        if let Some(prov) = oidc_provider_id
            && !prov.starts_with("instance:")
            && !self.org_oidc_provider_enabled(prov)
        {
            return true;
        }

        if let Some(meta) = self
            .rows::<AuthMetaRow>(
                "SELECT auth_method, provider FROM session_auth_meta WHERE session_key = ?",
                vec![text(key)],
            )
            .pop()
        {
            if meta.auth_method == "oidc" {
                let Some(prov) = meta.provider.as_deref() else {
                    return true;
                };
                if !prov.starts_with("instance:") && !self.org_oidc_provider_enabled(prov) {
                    return true;
                }
            }
            return false;
        }

        // Explicitly attributed to a still-enabled OIDC provider (verified above) even if
        // `session_auth_meta` was absent.
        if oidc_provider_id.is_some() {
            return false;
        }

        // Unattributed legacy session (`oidc_provider_id IS NULL` AND no `session_auth_meta`):
        // 1. Fail closed for BOTH vault-enrolled and keyless users if `uid` has ANY link to a
        //    disabled or missing org OIDC provider — even if `uid` ALSO has another enabled link!
        let has_revoked_user_link = !self
            .rows::<One>(
                "SELECT 1 AS one FROM user_oidc_links l \
                 WHERE l.uid = ? \
                   AND l.provider_scope NOT LIKE 'instance:%' \
                   AND NOT EXISTS ( \
                     SELECT 1 FROM org_oidc_providers p \
                     WHERE p.id = l.provider_scope AND p.enabled = 1 \
                   ) \
                 LIMIT 1",
                vec![int(uid)],
            )
            .is_empty();
        if has_revoked_user_link {
            return true;
        }

        // 2. Fail closed on unattributed legacy cookies whenever ANY org OIDC provider has been
        //    disabled, rotated, or deleted in this store (covers vault-enrolled and multi-provider
        //    users even after provider deletion/rotation removed `user_oidc_links`!). Current
        //    PQC sessions carry `auth_method = 'pqc'` and current OIDC sessions carry `provider`,
        //    so neither reaches this legacy fallback.
        let has_oidc_revocation_history = !self
            .rows::<One>(
                "SELECT 1 AS one FROM org_oidc_providers WHERE enabled = 0 LIMIT 1",
                vec![],
            )
            .is_empty()
            || !self
                .rows::<One>(
                    "SELECT 1 AS one FROM iam_audit_events \
                     WHERE action LIKE 'oidc.provider.%' LIMIT 1",
                    vec![],
                )
                .is_empty();
        if has_oidc_revocation_history {
            return true;
        }

        // 3. Keyless fallback when a provider row was deleted without an audit record.
        let pqc_row = self
            .rows::<KeylessRow>(
                "SELECT keyless FROM user_pqc_keys WHERE uid = ?",
                vec![int(uid)],
            )
            .pop();
        if pqc_row.is_some_and(|r| r.keyless != 0) {
            let has_enabled_link = !self
                .rows::<One>(
                    "SELECT 1 AS one FROM user_oidc_links l \
                     JOIN org_oidc_providers p ON p.id = l.provider_scope \
                     WHERE l.uid = ? AND p.enabled = 1 LIMIT 1",
                    vec![int(uid)],
                )
                .is_empty()
                || !self
                    .rows::<One>(
                        "SELECT 1 AS one FROM user_oidc_links \
                         WHERE uid = ? AND provider_scope LIKE 'instance:%' LIMIT 1",
                        vec![int(uid)],
                    )
                    .is_empty();
            let has_any_org_provider = !self
                .rows::<One>("SELECT 1 AS one FROM org_oidc_providers LIMIT 1", vec![])
                .is_empty();
            if !has_enabled_link && has_any_org_provider {
                return true;
            }
        }
        false
    }

    pub fn set_session_oidc_provider(&mut self, key: &str, provider_id: Option<&str>) {
        self.run(
            "UPDATE sessions SET oidc_provider_id = ? WHERE key = ?",
            vec![provider_id.into(), text(key)],
        );
    }

    /// Whether an existing session row was explicitly issued via non-OIDC PQC authentication
    /// (`sessions.oidc_provider_id IS NULL` and `session_auth_meta.auth_method == "pqc"`).
    /// OIDC and unattributed legacy sessions MUST NEVER be reused on PQC password login so an
    /// OIDC bearer can never be relabeled as PQC and survive provider revocation.
    pub fn session_is_pqc_reusable(&self, key: &str) -> bool {
        #[derive(Deserialize)]
        struct One {
            #[allow(dead_code)]
            one: u8,
        }
        !self
            .rows::<One>(
                "SELECT 1 AS one \
                 FROM sessions s \
                 JOIN session_auth_meta m ON m.session_key = s.key \
                 WHERE s.key = ? \
                   AND s.oidc_provider_id IS NULL \
                   AND m.auth_method = 'pqc' \
                   AND m.provider IS NULL \
                 LIMIT 1",
                vec![text(key)],
            )
            .is_empty()
    }

    pub fn session_strict_volatile_state(&self, key: &str) -> (bool, u64) {
        #[derive(Deserialize)]
        struct FlagRow {
            strict_volatile: u8,
            strict_volatile_ver: u64,
        }
        self.rows::<FlagRow>(
            "SELECT strict_volatile, strict_volatile_ver FROM sessions WHERE key = ?",
            vec![text(key)],
        )
        .pop()
        .map(|r| (r.strict_volatile != 0, r.strict_volatile_ver))
        .unwrap_or((false, 0))
    }

    #[cfg(test)]
    pub fn session_strict_volatile(&self, key: &str) -> bool {
        self.session_strict_volatile_state(key).0
    }

    pub fn set_session_strict_volatile(&mut self, key: &str, strict: bool) -> u64 {
        self.run(
            "UPDATE sessions SET strict_volatile = ?, strict_volatile_ver = strict_volatile_ver + 1 WHERE key = ?",
            vec![int(u8::from(strict)), text(key)],
        );
        self.session_strict_volatile_state(key).1
    }

    pub fn session_unlock_share(&self, key: &str, now: u64) -> Option<String> {
        if self.session(key).is_none_or(|s| s.expires <= now) {
            return None;
        }
        #[derive(Deserialize)]
        struct ShareRow {
            unlock_share: Option<String>,
        }
        self.rows::<ShareRow>(
            "SELECT unlock_share FROM sessions WHERE key = ? AND expires > ?",
            vec![text(key), int(now)],
        )
        .pop()
        .and_then(|r| r.unlock_share)
        .filter(|s| !s.is_empty())
    }

    pub fn set_session_unlock_share(&mut self, key: &str, share: Option<&str>) {
        self.run(
            "UPDATE sessions SET unlock_share = ? WHERE key = ?",
            vec![share.into(), text(key)],
        );
    }

    pub fn ensure_session_unlock_share(&mut self, key: &str, now: u64) -> Option<String> {
        if self.session(key).is_none_or(|s| s.expires <= now) {
            return None;
        }
        if let Some(existing) = self.session_unlock_share(key, now) {
            return Some(existing);
        }
        let fresh = crate::auth::random_b64url_32();
        self.set_session_unlock_share(key, Some(&fresh));
        Some(fresh)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_pat(
        &mut self,
        id: &str,
        token_hash: &str,
        uid: u32,
        label: &str,
        scope_json: &str,
        created_at: u64,
        expires_at: Option<u64>,
    ) {
        self.run(
            "INSERT INTO personal_access_tokens(id, token_hash, uid, label, scope_json, created_at, expires_at, revoked) \
             VALUES(?, ?, ?, ?, ?, ?, ?, 0)",
            vec![
                text(id),
                text(token_hash),
                int(uid),
                text(label),
                text(scope_json),
                int(created_at),
                expires_at.map(int).unwrap_or(SqlStorageValue::Null),
            ],
        );
    }

    pub fn list_pats(&self, uid: u32) -> Vec<PatRow> {
        self.rows::<PatRow>(
            "SELECT id, token_hash, uid, label, scope_json, created_at, expires_at, revoked \
             FROM personal_access_tokens WHERE uid = ? ORDER BY created_at DESC",
            vec![int(uid)],
        )
    }

    pub fn pat_by_hash(&self, token_hash: &str) -> Option<PatRow> {
        self.rows::<PatRow>(
            "SELECT id, token_hash, uid, label, scope_json, created_at, expires_at, revoked \
             FROM personal_access_tokens WHERE token_hash = ?",
            vec![text(token_hash)],
        )
        .pop()
    }

    pub fn revoke_pat(&mut self, id: &str, uid: u32) -> bool {
        #[derive(Deserialize)]
        struct Rev {
            #[allow(dead_code)]
            id: String,
        }
        !self
            .rows::<Rev>(
                "UPDATE personal_access_tokens SET revoked = 1 WHERE id = ? AND uid = ? RETURNING id",
                vec![text(id), int(uid)],
            )
            .is_empty()
    }
}

/// Control ownership is separate from the immutable execution credential snapshot.
#[derive(Clone, Debug, Deserialize)]
pub struct DeviceTask {
    pub id: String,
    pub lineage: String,
    pub request: String,
    pub device: String,
    pub digest: String,
    pub sid: String,
    pub fd: u32,
    pub owner: u32,
    pub detached: u8,
    pub grants: String,
}
impl Db {
    pub fn set_controller(&mut self, lineage: &str, uid: u32) {
        self.run(
            "INSERT OR IGNORE INTO execution_owners(lineage,uid) VALUES(?,?)",
            vec![text(lineage), int(uid)],
        );
    }
    pub fn controller(&self, lineage: &str) -> Option<u32> {
        #[derive(Deserialize)]
        struct Owner {
            uid: u32,
        }
        self.rows::<Owner>(
            "SELECT uid FROM execution_owners WHERE lineage = ?",
            vec![text(lineage)],
        )
        .pop()
        .map(|row| row.uid)
    }
    pub fn forget_controller(&mut self, lineage: &str) {
        self.run(
            "DELETE FROM execution_owners WHERE lineage = ?",
            vec![text(lineage)],
        );
    }
    pub fn device_task(&self, id: &str) -> Option<DeviceTask> {
        self.rows("SELECT * FROM device_tasks WHERE id = ?", vec![text(id)])
            .pop()
    }
    pub fn device_retry(&self, lineage: &str, request: &str) -> Option<DeviceTask> {
        self.rows(
            "SELECT * FROM device_tasks WHERE lineage = ? AND request = ?",
            vec![text(lineage), text(request)],
        )
        .pop()
    }
    pub fn bind_device_task(&mut self, task: &DeviceTask) {
        self.run("INSERT INTO device_tasks(id,lineage,request,device,digest,sid,fd,owner,detached,grants) VALUES(?,?,?,?,?,?,?,?,?,?)",
            vec![text(&task.id),text(&task.lineage),text(&task.request),text(&task.device),text(&task.digest),text(&task.sid),int(task.fd),int(task.owner),int(task.detached),text(&task.grants)]);
    }
    pub fn attach_device_task(&mut self, id: &str, sid: &str, fd: u32, detached: bool) {
        self.run(
            "UPDATE device_tasks SET sid = ?, fd = ?, detached = ? WHERE id = ?",
            vec![text(sid), int(fd), int(detached as u8), text(id)],
        );
    }
    pub fn tasks_on(&self, sid: &str, fd: u32) -> Vec<DeviceTask> {
        self.rows(
            "SELECT * FROM device_tasks WHERE sid = ? AND fd = ? AND detached = 0",
            vec![text(sid), int(fd)],
        )
    }
    pub fn active_tasks(&self, owner: u32) -> usize {
        #[derive(Deserialize)]
        struct Count {
            n: usize,
        }
        self.rows::<Count>("SELECT COUNT(*) AS n FROM device_tasks JOIN jobs USING(id) WHERE device_tasks.owner = ? AND jobs.state NOT IN ('done','failed','cancelled')", vec![int(owner)]).pop().map_or(0, |n| n.n)
    }
}

fn delete_sessions_credentials_sql() -> String {
    format!(
        "SELECT {} FROM credentials WHERE uid = ? AND ns != ?",
        crate::creds::columns()
    )
}

fn delete_sessions_controlled_credentials_sql() -> String {
    format!(
        "SELECT {} FROM credentials WHERE ns != ? AND owner IN (SELECT lineage FROM execution_owners WHERE uid = ?)",
        crate::creds::columns()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_sessions_query_excludes_job_credentials() {
        let sql = delete_sessions_credentials_sql();
        assert!(sql.contains("WHERE uid = ? AND ns != ?"), "sql: {sql}");
        assert_eq!(crate::creds::JOBS, "jobs");
    }

    #[test]
    fn delete_sessions_controlled_query_covers_sudo_owners_excluding_jobs() {
        let sql = delete_sessions_controlled_credentials_sql();
        assert!(sql.contains("WHERE ns != ?"), "sql: {sql}");
        assert!(
            sql.contains("SELECT lineage FROM execution_owners WHERE uid = ?"),
            "sql: {sql}"
        );
    }

    #[test]
    fn schema_version_matches_os_image_schema() {
        assert_eq!(SCHEMA_VERSION, os_image::SCHEMA.to_string());
    }
}
