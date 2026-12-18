//! Native SQLite (`WAL` + `synchronous=FULL`) [`HeadStore`], atomic `fsync(2)` + `pread(2)`
//! [`PackStore`], and OS `flock(2)` writer/GC exclusion (`contract.md` §2.15, #77).
//!
//! Uses direct FFI against system `libsqlite3` (`#[link(name = "sqlite3")]`) with zero extra
//! third-party Cargo dependencies.

use abi::Errno;
use abi::fs::Timespec;
use cowtree::pack::{
    PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer, decode_pack_trailer_bytes,
};
use cowtree::{
    BlockLoc, COWFS_FORMAT_VERSION, CommitRequest, Digest, ERRNO_REKEY_REQUIRED, ForkRequest,
    GcLockGuard, GcRoot, HeadStore, KEY_EPOCH_INITIAL, KeyEpoch, KeyEpochUpdate, LineageId,
    MAX_ANCESTOR_LINEAGES, PACK_MAX_BYTES, PackId, PackMeta, PackStore, PackTrailer,
    ReceiveCommitRequest, RoPinGuard, SnapshotRecord, VolumeEncryptionMeta, VolumeEncryptionMode,
    VolumeHead, VolumeId, WriterLease, WriterLockGuard, WriterMode, digest_to_hex,
    generate_lineage_id, inspect_outer_envelope_verified, is_encrypted_envelope, sha384,
};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use vfs::{BoxFuture, Result};

// -----------------------------------------------------------------------------
// Minimal libsqlite3 C ABI bindings
// -----------------------------------------------------------------------------

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_FULL: c_int = 13;
const SQLITE_BUSY: c_int = 5;
const SQLITE_LOCKED: c_int = 6;
const SQLITE_CONSTRAINT: c_int = 19;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_NULL: c_int = 5;

const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

// SQLITE_TRANSIENT = (void(*)(void*))-1
const SQLITE_TRANSIENT: isize = -1;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut Sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut Sqlite3, ms: c_int) -> c_int;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut Sqlite3Stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut Sqlite3Stmt,
        idx: c_int,
        val: *const c_char,
        n: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_blob(
        stmt: *mut Sqlite3Stmt,
        idx: c_int,
        val: *const c_void,
        n: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_null(stmt: *mut Sqlite3Stmt, idx: c_int) -> c_int;
    fn sqlite3_column_type(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, col: c_int) -> i64;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, col: c_int) -> *const u8;
    fn sqlite3_column_blob(stmt: *mut Sqlite3Stmt, col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
}

fn map_sqlite_rc(rc: c_int) -> Errno {
    match rc & 0xff {
        SQLITE_FULL => Errno::ENOSPC,
        SQLITE_BUSY | SQLITE_LOCKED => Errno::EBUSY,
        SQLITE_CONSTRAINT => Errno::EEXIST,
        _ => Errno::EIO,
    }
}

struct Db {
    raw: *mut Sqlite3,
}

impl Drop for Db {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                sqlite3_close_v2(self.raw);
            }
        }
    }
}

struct Stmt {
    raw: *mut Sqlite3Stmt,
}

impl Drop for Stmt {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                sqlite3_finalize(self.raw);
            }
        }
    }
}

impl Db {
    fn open(path: &Path, flags: c_int) -> Result<Self> {
        let c_path = CString::new(path.to_string_lossy().as_bytes()).map_err(|_| Errno::EINVAL)?;
        let mut raw: *mut Sqlite3 = ptr::null_mut();
        let rc = unsafe { sqlite3_open_v2(c_path.as_ptr(), &mut raw, flags, ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            if !raw.is_null() {
                unsafe {
                    sqlite3_close_v2(raw);
                }
            }
            return Err(map_sqlite_rc(rc));
        }
        let db = Self { raw };
        unsafe {
            sqlite3_busy_timeout(db.raw, 5000);
        }
        Ok(db)
    }

    fn read_stored_format_version(&self) -> Result<Option<u32>> {
        let stmt = self.prepare("SELECT value FROM meta WHERE key = 'format_version'")?;
        if !stmt.step_row()? {
            return Ok(None);
        }
        let s = stmt.col_str(0)?;
        s.parse::<u32>().map(Some).map_err(|_| Errno::EIO)
    }

    fn validate_schema_version(&self) -> Result<()> {
        // A fresh schema may have no version until mkfs. Only an empty database
        // or one with our metadata table can be initialized here.
        let schema = self.prepare("SELECT type, name FROM sqlite_master")?;
        let mut any = false;
        let mut meta = false;
        let mut heads = false;
        while schema.step_row()? {
            any = true;
            match (schema.col_str(0)?.as_str(), schema.col_str(1)?.as_str()) {
                ("table", "meta") => meta = true,
                ("table", "heads") => heads = true,
                _ => {}
            }
        }
        drop(schema);
        if !any {
            return Ok(());
        }
        if !meta {
            return Err(Errno::EPROTONOSUPPORT);
        }
        match self.read_stored_format_version()? {
            Some(COWFS_FORMAT_VERSION) => Ok(()),
            None if heads && !self.prepare("SELECT 1 FROM heads LIMIT 1")?.step_row()? => Ok(()),
            _ => Err(Errno::EPROTONOSUPPORT),
        }
    }

    fn exec(&self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql).map_err(|_| Errno::EINVAL)?;
        let mut err_msg: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            sqlite3_exec(
                self.raw,
                c_sql.as_ptr(),
                None,
                ptr::null_mut(),
                &mut err_msg,
            )
        };
        if !err_msg.is_null() {
            unsafe {
                sqlite3_free(err_msg.cast());
            }
        }
        if rc != SQLITE_OK {
            return Err(map_sqlite_rc(rc));
        }
        Ok(())
    }

    fn prepare(&self, sql: &str) -> Result<Stmt> {
        let mut raw: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.raw,
                sql.as_ptr().cast(),
                sql.len() as c_int,
                &mut raw,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || raw.is_null() {
            return Err(map_sqlite_rc(rc));
        }
        Ok(Stmt { raw })
    }
}

impl Stmt {
    fn bind_i64(&self, idx: c_int, val: i64) -> Result<()> {
        let rc = unsafe { sqlite3_bind_int64(self.raw, idx, val) };
        if rc != SQLITE_OK {
            return Err(map_sqlite_rc(rc));
        }
        Ok(())
    }

    fn bind_u64(&self, idx: c_int, val: u64) -> Result<()> {
        self.bind_i64(idx, val as i64)
    }

    fn bind_str(&self, idx: c_int, val: &str) -> Result<()> {
        let rc = unsafe {
            sqlite3_bind_text(
                self.raw,
                idx,
                val.as_ptr().cast(),
                val.len() as c_int,
                SQLITE_TRANSIENT,
            )
        };
        if rc != SQLITE_OK {
            return Err(map_sqlite_rc(rc));
        }
        Ok(())
    }

    fn bind_pack_id(&self, idx: c_int, id: &PackId) -> Result<()> {
        id.validate()?;
        self.bind_str(idx, &id.0)
    }

    fn bind_opt_str(&self, idx: c_int, val: Option<&str>) -> Result<()> {
        match val {
            Some(s) => self.bind_str(idx, s),
            None => {
                let rc = unsafe { sqlite3_bind_null(self.raw, idx) };
                if rc != SQLITE_OK {
                    return Err(map_sqlite_rc(rc));
                }
                Ok(())
            }
        }
    }

    fn bind_blob(&self, idx: c_int, bytes: impl AsRef<[u8]>) -> Result<()> {
        let bytes = bytes.as_ref();
        let ptr = if bytes.is_empty() {
            ptr::null()
        } else {
            bytes.as_ptr().cast()
        };
        let rc = unsafe {
            sqlite3_bind_blob(self.raw, idx, ptr, bytes.len() as c_int, SQLITE_TRANSIENT)
        };
        if rc != SQLITE_OK {
            return Err(map_sqlite_rc(rc));
        }
        Ok(())
    }

    fn step_row(&self) -> Result<bool> {
        let rc = unsafe { sqlite3_step(self.raw) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            _ => Err(map_sqlite_rc(rc)),
        }
    }

    fn step_done(&self) -> Result<()> {
        let rc = unsafe { sqlite3_step(self.raw) };
        if rc == SQLITE_DONE || rc == SQLITE_ROW {
            Ok(())
        } else {
            Err(map_sqlite_rc(rc))
        }
    }

    fn col_u64(&self, col: c_int) -> u64 {
        unsafe { sqlite3_column_int64(self.raw, col) as u64 }
    }

    fn col_u32(&self, col: c_int) -> u32 {
        unsafe { sqlite3_column_int64(self.raw, col) as u32 }
    }

    fn col_str(&self, col: c_int) -> Result<String> {
        let ptr = unsafe { sqlite3_column_text(self.raw, col) };
        if ptr.is_null() {
            return Ok(String::new());
        }
        let len = unsafe { sqlite3_column_bytes(self.raw, col) as usize };
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| Errno::EIO)
    }

    fn col_pack_id(&self, col: c_int) -> Result<PackId> {
        PackId::parse(self.col_str(col)?).map_err(|_| Errno::EIO)
    }

    fn col_opt_str(&self, col: c_int) -> Result<Option<String>> {
        if unsafe { sqlite3_column_type(self.raw, col) } == SQLITE_NULL {
            return Ok(None);
        }
        self.col_str(col).map(Some)
    }

    fn col_blob(&self, col: c_int) -> Vec<u8> {
        let len = unsafe { sqlite3_column_bytes(self.raw, col) as usize };
        if len == 0 {
            return Vec::new();
        }
        let ptr = unsafe { sqlite3_column_blob(self.raw, col) as *const u8 };
        if ptr.is_null() {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
    }

    fn col_digest(&self, col: c_int) -> Result<Digest> {
        let blob = self.col_blob(col);
        cowtree::CasDigest::from_slice(&blob).map_err(|_| Errno::EIO)
    }
}

// -----------------------------------------------------------------------------
// Native flock guards & CSPRNG helpers
// -----------------------------------------------------------------------------

fn ts_expired(created_at: Timespec, now: Timespec, grace_window_secs: u64) -> bool {
    let exp_sec = created_at.sec.saturating_add(grace_window_secs);
    exp_sec < now.sec || (exp_sec == now.sec && created_at.nsec <= now.nsec)
}

fn random_hex_16() -> Result<String> {
    let mut bytes = [0u8; 16];
    let remaining = bytes.as_mut_slice();
    #[cfg(target_os = "linux")]
    let mut remaining = remaining;
    #[cfg(target_os = "linux")]
    while !remaining.is_empty() {
        // SAFETY: getrandom writes at most remaining.len() bytes into this slice.
        let n = unsafe { libc::getrandom(remaining.as_mut_ptr().cast(), remaining.len(), 0) };
        if n > 0 {
            remaining = &mut remaining[n as usize..];
        } else if n == -1 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOSYS) => break,
                _ => return Err(Errno::EIO),
            }
        } else {
            return Err(Errno::EIO);
        }
    }
    if !remaining.is_empty() {
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(remaining))
            .map_err(|_| Errno::EIO)?;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

struct FlockWriterGuard {
    _file: File,
}

impl WriterLockGuard for FlockWriterGuard {}

struct FlockGcGuard {
    _file: File,
}

impl GcLockGuard for FlockGcGuard {}

struct FlockRoPinGuard {
    db: Rc<Db>,
    pin_id: String,
    lock_path: PathBuf,
    _file: File,
}

impl RoPinGuard for FlockRoPinGuard {}

impl Drop for FlockRoPinGuard {
    fn drop(&mut self) {
        if let Ok(stmt) = self.db.prepare("DELETE FROM ro_pins WHERE pin_id = ?1") {
            let _ = stmt.bind_str(1, &self.pin_id);
            let _ = stmt.step_done();
        }
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn sanitize_name(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                b as char
            } else {
                '_'
            }
        })
        .collect()
}

fn try_flock_exclusive(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(map_io_err)?;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(Errno::EBUSY);
        }
        return Err(map_io_err(err));
    }
}

fn acquire_flock_gc(path: &Path, exclusive: bool) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(map_io_err)?;
    // Writers (`exclusive == false`) block on `LOCK_SH` while GC finishes instead of aborting
    // live commits with `EBUSY`; GC (`exclusive == true`) stays non-blocking (`LOCK_EX | LOCK_NB`).
    let op = if exclusive {
        libc::LOCK_EX | libc::LOCK_NB
    } else {
        libc::LOCK_SH
    };
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(Errno::EBUSY);
        }
        return Err(map_io_err(err));
    }
}

fn map_io_err(err: std::io::Error) -> Errno {
    match err.raw_os_error() {
        Some(libc::ENOENT) => Errno::ENOENT,
        Some(libc::EACCES) => Errno::EACCES,
        Some(libc::EPERM) => Errno::EPERM,
        Some(libc::ENOSPC) => Errno::ENOSPC,
        Some(libc::EDQUOT) => Errno::EDQUOT,
        Some(libc::EEXIST) => Errno::EEXIST,
        Some(libc::EBUSY | libc::EWOULDBLOCK) => Errno::EBUSY,
        Some(libc::EROFS) => Errno::EROFS,
        _ => Errno::EIO,
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir).map_err(map_io_err)?;
    f.sync_all().map_err(map_io_err)
}

// -----------------------------------------------------------------------------
// NativeSqliteHeadStore
// -----------------------------------------------------------------------------


/// Native SQLite (`WAL` + `synchronous=FULL`) + `flock` implementation of [`HeadStore`].
pub struct NativeSqliteHeadStore {
    state_dir: PathBuf,
    locks_dir: PathBuf,
    db: Rc<Db>,
    fail_next_commit: Cell<Option<Errno>>,
    grace_window_secs: Cell<u64>,
}

const INIT_SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heads (
    volume TEXT PRIMARY KEY,
    format_version INTEGER NOT NULL,
    incarnation INTEGER NOT NULL,
    fence INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    root BLOB NOT NULL,
    parent_volume TEXT,
    ephemeral_if_unmodified INTEGER NOT NULL,
    modified INTEGER NOT NULL,
    updated_sec INTEGER NOT NULL,
    updated_nsec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    digest BLOB PRIMARY KEY,
    data BLOB NOT NULL,
    created_sec INTEGER NOT NULL,
    created_nsec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS packs (
    pack_id TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    entry_count INTEGER NOT NULL,
    created_sec INTEGER NOT NULL,
    created_nsec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blocks (
    digest BLOB PRIMARY KEY,
    pack_id TEXT NOT NULL,
    offset INTEGER NOT NULL,
    len INTEGER NOT NULL,
    raw_len INTEGER NOT NULL,
    flags INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    volume TEXT NOT NULL,
    name TEXT NOT NULL,
    root BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    created_sec INTEGER NOT NULL,
    created_nsec INTEGER NOT NULL,
    PRIMARY KEY (volume, name)
);

CREATE TABLE IF NOT EXISTS receipts (
    op_id BLOB PRIMARY KEY,
    volume TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    root BLOB NOT NULL,
    head_json TEXT NOT NULL,
    created_sec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS grace_pins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    volume TEXT NOT NULL,
    root BLOB NOT NULL,
    pinned_until_sec INTEGER NOT NULL,
    pinned_until_nsec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ro_pins (
    pin_id TEXT PRIMARY KEY,
    volume TEXT NOT NULL,
    root BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS volume_encryption (
    volume TEXT PRIMARY KEY,
    meta_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS volume_nodes (
    volume TEXT NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (volume, digest)
);

CREATE TABLE IF NOT EXISTS indexed_volumes (
    volume TEXT PRIMARY KEY
);
"#;

impl NativeSqliteHeadStore {
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        let state_dir = state_dir.as_ref().to_path_buf();
        let locks_dir = state_dir.join("locks");
        fs::create_dir_all(&state_dir).map_err(map_io_err)?;
        let db_path = state_dir.join("cowfs.sqlite");
        if db_path.try_exists().map_err(map_io_err)? {
            Db::open(&db_path, SQLITE_OPEN_READONLY)?.validate_schema_version()?;
        }
        let db = Rc::new(Db::open(
            &db_path,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
        )?);
        // Recheck the actual writable connection if another opener raced initialization.
        db.validate_schema_version()?;
        let store = Self {
            state_dir,
            locks_dir,
            db,
            fail_next_commit: Cell::new(None),
            grace_window_secs: Cell::new(600),
        };
        fs::create_dir_all(&store.locks_dir).map_err(map_io_err)?;
        store.db.exec(INIT_SCHEMA_SQL)?;
        Ok(store)
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn set_grace_window_secs(&self, secs: u64) {
        self.grace_window_secs.set(secs);
    }

    /// Inject a one-shot error on the next `commit_head` (for crash / `ENOSPC` fault tests).
    pub fn fail_next_commit(&self, err: Errno) {
        self.fail_next_commit.set(Some(err));
    }

    /// Overwrite stored `format_version` metadata (for version-mismatch refusal tests).
    pub fn set_stored_format_version(&self, version: u32) -> Result<()> {
        let stmt = self
            .db
            .prepare("INSERT OR REPLACE INTO meta (key, value) VALUES ('format_version', ?1)")?;
        stmt.bind_str(1, &version.to_string())?;
        stmt.step_done()
    }

    /// Bit-flip one byte in a stored B+tree node inside SQLite (for corruption `EIO` tests).
    pub fn corrupt_node_byte(&self, digest: &Digest, offset: usize) -> Result<bool> {
        let sel = self
            .db
            .prepare("SELECT data FROM nodes WHERE digest = ?1")?;
        sel.bind_blob(1, digest)?;
        if !sel.step_row()? {
            return Ok(false);
        }
        let mut data = sel.col_blob(0);
        drop(sel);
        if offset >= data.len() {
            return Ok(false);
        }
        data[offset] ^= 0x01;
        let upd = self
            .db
            .prepare("UPDATE nodes SET data = ?1 WHERE digest = ?2")?;
        upd.bind_blob(1, &data)?;
        upd.bind_blob(2, digest)?;
        upd.step_done()?;
        Ok(true)
    }

    fn ensure_format_compatible(&self) -> Result<()> {
        if let Some(v) = self.db.read_stored_format_version()?
            && v != COWFS_FORMAT_VERSION
        {
            return Err(Errno::EPROTONOSUPPORT);
        }
        Ok(())
    }

    fn lock_path(&self, volume: &VolumeId, incarnation: u64, fence: u64) -> PathBuf {
        let vol_hash = digest_to_hex(&sha384(volume.0.as_bytes()));
        self.locks_dir.join(format!(
            "vol-{}-{}-i{incarnation}-f{fence}.lock",
            sanitize_name(&volume.0),
            &vol_hash[..12],
        ))
    }

    fn ro_pin_lock_path(&self, pin_id: &str) -> PathBuf {
        self.locks_dir.join(format!("ro-{pin_id}.lock"))
    }

    fn gc_lock_path(&self) -> PathBuf {
        self.locks_dir.join("gc.lock")
    }

    fn acquire_current_volume_lock(&self, volume: &VolumeId) -> Result<(VolumeHead, File)> {
        for _ in 0..16 {
            let cur = self.read_head_sync(volume)?;
            if cur.format_version != COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT);
            }
            let file = try_flock_exclusive(&self.lock_path(volume, cur.incarnation, cur.fence))?;
            let latest = self.read_head_sync(volume)?;
            if latest.incarnation == cur.incarnation && latest.fence == cur.fence {
                return Ok((latest, file));
            }
            // Fence or incarnation rotated while acquiring the old lock; drop & retry on new lock.
            drop(file);
        }
        Err(Errno::EBUSY)
    }

    fn delete_volume_rows_in_txn(&self, volume: &VolumeId) -> Result<()> {
        let d_snap = self.db.prepare("DELETE FROM snapshots WHERE volume = ?1")?;
        d_snap.bind_str(1, &volume.0)?;
        d_snap.step_done()?;

        let d_rec = self.db.prepare("DELETE FROM receipts WHERE volume = ?1")?;
        d_rec.bind_str(1, &volume.0)?;
        d_rec.step_done()?;

        let d_enc = self
            .db
            .prepare("DELETE FROM volume_encryption WHERE volume = ?1")?;
        d_enc.bind_str(1, &volume.0)?;
        d_enc.step_done()?;

        self.invalidate_volume_node_index_in_txn(volume)?;

        let d_head = self.db.prepare("DELETE FROM heads WHERE volume = ?1")?;
        d_head.bind_str(1, &volume.0)?;
        d_head.step_done()?;
        Ok(())
    }

    fn read_volume_encryption_sync(
        &self,
        volume: &VolumeId,
    ) -> Result<Option<VolumeEncryptionMeta>> {
        let stmt = self
            .db
            .prepare("SELECT meta_json FROM volume_encryption WHERE volume = ?1")?;
        stmt.bind_str(1, &volume.0)?;
        if !stmt.step_row()? {
            return Ok(None);
        }
        let json = stmt.col_str(0)?;
        let meta: VolumeEncryptionMeta = serde_json::from_str(&json).map_err(|_| Errno::EIO)?;
        meta.validate()?;
        Ok(Some(meta))
    }

    fn write_volume_encryption_in_txn(
        &self,
        volume: &VolumeId,
        meta: Option<&VolumeEncryptionMeta>,
    ) -> Result<()> {
        match meta {
            Some(m) => {
                m.validate()?;
                let json = serde_json::to_string(m).map_err(|_| Errno::EIO)?;
                let stmt = self.db.prepare(
                    "INSERT OR REPLACE INTO volume_encryption (volume, meta_json) VALUES (?1, ?2)",
                )?;
                stmt.bind_str(1, &volume.0)?;
                stmt.bind_str(2, &json)?;
                stmt.step_done()
            }
            None => {
                let stmt = self
                    .db
                    .prepare("DELETE FROM volume_encryption WHERE volume = ?1")?;
                stmt.bind_str(1, &volume.0)?;
                stmt.step_done()
            }
        }
    }

    fn find_root_bytes_in_txn(
        &self,
        root: &Digest,
        staged_nodes: &[(Digest, Vec<u8>)],
    ) -> Result<Option<Vec<u8>>> {
        if let Some((_, bytes)) = staged_nodes.iter().find(|(d, _)| d == root) {
            return Ok(Some(bytes.clone()));
        }
        let stmt = self
            .db
            .prepare("SELECT data FROM nodes WHERE digest = ?1")?;
        stmt.bind_blob(1, root)?;
        if stmt.step_row()? {
            Ok(Some(stmt.col_blob(0)))
        } else {
            Ok(None)
        }
    }

    fn validate_explicit_head_encryption(
        &self,
        root: &Digest,
        staged_nodes: &[(Digest, Vec<u8>)],
        encryption: Option<&VolumeEncryptionMeta>,
    ) -> Result<()> {
        let Some(meta) = encryption else {
            return Ok(());
        };
        meta.validate()?;
        if let Some(raw_root) = self.find_root_bytes_in_txn(root, staged_nodes)? {
            let root_is_cowe = is_encrypted_envelope(&raw_root);
            match (meta.mode, root_is_cowe) {
                (VolumeEncryptionMode::Encrypted, false) => return Err(Errno::EACCES),
                (VolumeEncryptionMode::PublicUnencrypted, true) => return Err(Errno::EINVAL),
                _ => {}
            }
        }
        Ok(())
    }

    fn resolve_next_encryption_in_txn(
        &self,
        cur: Option<VolumeEncryptionMeta>,
        new_root: &Digest,
        staged_nodes: &[(Digest, Vec<u8>)],
        allow_public_upgrade: bool,
    ) -> Result<Option<VolumeEncryptionMeta>> {
        let Some(raw_root) = self.find_root_bytes_in_txn(new_root, staged_nodes)? else {
            return Ok(cur);
        };
        if is_encrypted_envelope(&raw_root) {
            let env = inspect_outer_envelope_verified(new_root, &raw_root)?;
            match cur {
                Some(mut m) if m.mode == VolumeEncryptionMode::Encrypted => {
                    if env.origin_lineage_id == m.origin_lineage_id {
                        if env.key_epoch < m.min_write_epoch {
                            return Err(ERRNO_REKEY_REQUIRED);
                        }
                        if env.key_epoch > m.key_epoch {
                            m.key_epoch = env.key_epoch;
                            m.min_write_epoch = m.min_write_epoch.max(env.key_epoch);
                            m.rekey_required = false;
                        }
                        Ok(Some(m))
                    } else if m.ancestor_lineages.contains(&env.origin_lineage_id)
                        || !allow_public_upgrade
                    {
                        // Never allow committing a new root under an ancestor/parent lineage DEK
                        // (Wave E H5), nor receiving an unrelated lineage onto an existing volume.
                        Err(Errno::EACCES)
                    } else {
                        // Full volume re-encryption (`cowfs re-encrypt`) transitions to a brand-new
                        // lineage rewriting every node and block.
                        Ok(Some(VolumeEncryptionMeta::encrypted(
                            env.origin_lineage_id,
                            env.key_epoch,
                        )?))
                    }
                }
                Some(m) if m.mode == VolumeEncryptionMode::PublicUnencrypted => {
                    if !allow_public_upgrade {
                        return Err(Errno::EINVAL);
                    }
                    Ok(Some(VolumeEncryptionMeta::encrypted(
                        env.origin_lineage_id,
                        env.key_epoch,
                    )?))
                }
                _ => Ok(Some(VolumeEncryptionMeta::encrypted(
                    env.origin_lineage_id,
                    env.key_epoch,
                )?)),
            }
        } else {
            if cur
                .as_ref()
                .is_some_and(|m| m.mode == VolumeEncryptionMode::Encrypted)
            {
                return Err(Errno::EACCES);
            }
            Ok(cur)
        }
    }

    fn invalidate_volume_node_index_in_txn(&self, volume: &VolumeId) -> Result<()> {
        let d_vn = self
            .db
            .prepare("DELETE FROM volume_nodes WHERE volume = ?1")?;
        d_vn.bind_str(1, &volume.0)?;
        d_vn.step_done()?;

        let d_iv = self
            .db
            .prepare("DELETE FROM indexed_volumes WHERE volume = ?1")?;
        d_iv.bind_str(1, &volume.0)?;
        d_iv.step_done()
    }

    fn lookup_node_bytes_in_txn(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        let s = self
            .db
            .prepare("SELECT data FROM nodes WHERE digest = ?1")?;
        s.bind_blob(1, digest)?;
        if s.step_row()? {
            Ok(Some(s.col_blob(0)))
        } else {
            Ok(None)
        }
    }

    fn is_volume_node_in_txn(&self, volume: &VolumeId, digest: &Digest) -> Result<bool> {
        let s = self
            .db
            .prepare("SELECT 1 FROM volume_nodes WHERE volume = ?1 AND digest = ?2")?;
        s.bind_str(1, &volume.0)?;
        s.bind_blob(2, digest)?;
        s.step_row()
    }

    fn record_volume_nodes_in_txn(&self, volume: &VolumeId, digests: &[Digest]) -> Result<()> {
        for digest in digests {
            let s = self
                .db
                .prepare("INSERT OR IGNORE INTO volume_nodes (volume, digest) VALUES (?1, ?2)")?;
            s.bind_str(1, &volume.0)?;
            s.bind_blob(2, digest)?;
            s.step_done()?;
        }
        Ok(())
    }

    /// Lazily materialize `volume_nodes` strictly from `volume`'s committed roots (`heads`,
    /// `snapshots`, and `ro_pins`). Uncommitted rows inserted into `nodes` via `stage_objects`
    /// and nodes belonging only to sibling/other volumes are NEVER included.
    fn ensure_volume_nodes_indexed_in_txn(&self, volume: &VolumeId) -> Result<()> {
        let check = self
            .db
            .prepare("SELECT 1 FROM indexed_volumes WHERE volume = ?1")?;
        check.bind_str(1, &volume.0)?;
        if check.step_row()? {
            return Ok(());
        }
        drop(check);

        let mut stack: Vec<Digest> = Vec::new();
        for sql in [
            "SELECT root FROM heads WHERE volume = ?1",
            "SELECT root FROM snapshots WHERE volume = ?1",
            "SELECT root FROM ro_pins WHERE volume = ?1",
        ] {
            let s = self.db.prepare(sql)?;
            s.bind_str(1, &volume.0)?;
            while s.step_row()? {
                stack.push(s.col_digest(0)?);
            }
        }

        let mut visited: HashSet<Digest> = HashSet::new();
        while let Some(digest) = stack.pop() {
            if !visited.insert(digest) {
                continue;
            }
            let data = self
                .lookup_node_bytes_in_txn(&digest)?
                .ok_or(Errno::EIO)?;
            let ins = self
                .db
                .prepare("INSERT OR IGNORE INTO volume_nodes (volume, digest) VALUES (?1, ?2)")?;
            ins.bind_str(1, &volume.0)?;
            ins.bind_blob(2, digest)?;
            ins.step_done()?;
            if is_encrypted_envelope(&data) {
                let env = inspect_outer_envelope_verified(&digest, &data)?;
                for &(child, _) in &env.outer_edges {
                    stack.push(child);
                }
            }
        }

        let mark = self
            .db
            .prepare("INSERT OR IGNORE INTO indexed_volumes (volume) VALUES (?1)")?;
        mark.bind_str(1, &volume.0)?;
        mark.step_done()
    }

    /// Wave E H5-native: on ordinary (non-restore) encrypted commits, validate that:
    /// - Only nodes already committed / inherited inside `volume`'s own `volume_nodes` scope
    ///   (NEVER globally uncommitted `stage_objects` nodes or sibling-volume nodes) may carry an
    ///   allowed ancestor lineage (`meta.allows_lineage`).
    /// - Every node not already in `volume_nodes` (whether supplied in `put_nodes` or staged prior
    ///   to `commit_head`) carries exact `origin_lineage_id == meta.origin_lineage_id` and
    ///   `key_epoch >= meta.min_write_epoch`, and has all of its `outer_edges` recursively checked.
    /// - Any missing root or child digest referenced by `outer_edges` is rejected with `EINVAL`.
    ///
    /// Returns the newly validated digests reachable from `new_root` so `commit_head` can record
    /// them into `volume_nodes` after advancing the head.
    fn validate_commit_nodes_in_txn(
        &self,
        volume: &VolumeId,
        new_root: &Digest,
        next_enc: Option<&VolumeEncryptionMeta>,
        put_nodes: &[(Digest, Vec<u8>)],
    ) -> Result<Vec<Digest>> {
        let Some(meta) = next_enc else {
            return Ok(Vec::new());
        };
        meta.validate()?;
        match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                self.ensure_volume_nodes_indexed_in_txn(volume)?;
                let mut supplied: HashMap<Digest, &[u8]> = HashMap::with_capacity(put_nodes.len());
                for (digest, bytes) in put_nodes {
                    if let Some(prev) = supplied.insert(*digest, bytes.as_slice())
                        && prev != bytes.as_slice()
                    {
                        return Err(Errno::EINVAL);
                    }
                }
                let mut visited: HashSet<Digest> = HashSet::new();
                let mut reachable_new: Vec<Digest> = Vec::new();
                let validate_pass = |seeds: Vec<Digest>,
                                     record_reachable: bool,
                                     visited: &mut HashSet<Digest>,
                                     reachable_new: &mut Vec<Digest>|
                 -> Result<()> {
                    let mut stack = seeds;
                    while let Some(digest) = stack.pop() {
                        if !visited.insert(digest) {
                            continue;
                        }
                        if self.is_volume_node_in_txn(volume, &digest)? {
                            let existing = self
                                .lookup_node_bytes_in_txn(&digest)?
                                .ok_or(Errno::EINVAL)?;
                            if let Some(&sup) = supplied.get(&digest)
                                && sup != existing.as_slice()
                            {
                                return Err(Errno::EINVAL);
                            }
                            if !is_encrypted_envelope(&existing) {
                                return Err(Errno::EINVAL);
                            }
                            let existing_env =
                                inspect_outer_envelope_verified(&digest, &existing)?;
                            if !meta.allows_lineage(&existing_env.origin_lineage_id) {
                                return Err(Errno::EINVAL);
                            }
                            continue;
                        }
                        let sup = supplied.get(&digest).copied();
                        let stored = self.lookup_node_bytes_in_txn(&digest)?;
                        let bytes: &[u8] = match (sup, stored.as_deref()) {
                            (Some(s), Some(e)) => {
                                if s != e {
                                    return Err(Errno::EINVAL);
                                }
                                s
                            }
                            (Some(s), None) => s,
                            (None, Some(e)) => e,
                            (None, None) => return Err(Errno::EINVAL),
                        };
                        if !is_encrypted_envelope(bytes) {
                            return Err(Errno::EINVAL);
                        }
                        let env = inspect_outer_envelope_verified(&digest, bytes)?;
                        if env.origin_lineage_id.is_zero()
                            || env.origin_lineage_id != meta.origin_lineage_id
                        {
                            return Err(Errno::EINVAL);
                        }
                        if env.key_epoch < meta.min_write_epoch {
                            return Err(ERRNO_REKEY_REQUIRED);
                        }
                        if record_reachable {
                            reachable_new.push(digest);
                        }
                        for &(child, _) in &env.outer_edges {
                            stack.push(child);
                        }
                    }
                    Ok(())
                };
                // Walk reachable graph from `new_root` first so only actually committed nodes are
                // recorded in `volume_nodes`, then strictly validate any extra nodes in `put_nodes`.
                validate_pass(vec![*new_root], true, &mut visited, &mut reachable_new)?;
                let extra_seeds: Vec<Digest> = put_nodes.iter().map(|(d, _)| *d).collect();
                validate_pass(extra_seeds, false, &mut visited, &mut reachable_new)?;
                Ok(reachable_new)
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                for (_, bytes) in put_nodes {
                    if is_encrypted_envelope(bytes) {
                        return Err(Errno::EINVAL);
                    }
                }
                Ok(Vec::new())
            }
        }
    }

    fn put_received_objects(
        &self,
        nodes: &[(Digest, Vec<u8>)],
        packs: &[PackMeta],
        blocks: &[(Digest, BlockLoc)],
        now: Timespec,
    ) -> Result<()> {
        for (digest, bytes) in nodes {
            let s = self.db.prepare(
                "INSERT OR REPLACE INTO nodes (digest, data, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4)",
            )?;
            s.bind_blob(1, digest)?;
            s.bind_blob(2, bytes)?;
            s.bind_u64(3, now.sec)?;
            s.bind_u64(4, u64::from(now.nsec))?;
            s.step_done()?;
        }
        for pm in packs {
            let s = self.db.prepare(
                        "INSERT OR IGNORE INTO packs (pack_id, size, entry_count, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
            s.bind_pack_id(1, &pm.pack_id)?;
            s.bind_u64(2, u64::from(pm.size))?;
            s.bind_u64(3, u64::from(pm.entry_count))?;
            s.bind_u64(4, now.sec)?;
            s.bind_u64(5, u64::from(now.nsec))?;
            s.step_done()?;
        }
        for (digest, loc) in blocks {
            let s = self.db.prepare(
                "INSERT OR IGNORE INTO blocks (digest, pack_id, offset, len, raw_len, flags) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            s.bind_blob(1, digest)?;
            s.bind_pack_id(2, &loc.pack_id)?;
            s.bind_u64(3, u64::from(loc.offset))?;
            s.bind_u64(4, u64::from(loc.len))?;
            s.bind_u64(5, u64::from(loc.raw_len))?;
            s.bind_u64(6, u64::from(loc.flags))?;
            s.step_done()?;
        }

        Ok(())
    }

    fn has_retained_roots(&self, volume: &VolumeId) -> Result<bool> {
        let query = self.db.prepare("SELECT 1 FROM snapshots WHERE volume = ?1 UNION ALL SELECT 1 FROM ro_pins WHERE volume = ?1 LIMIT 1")?;
        query.bind_str(1, &volume.0)?;
        query.step_row()
    }

    fn check_readers_in_txn(&self, volume: &VolumeId) -> Result<()> {
        let mut stale_pins = Vec::new();
        {
            let s_pin = self
                .db
                .prepare("SELECT pin_id FROM ro_pins WHERE volume = ?1")?;
            s_pin.bind_str(1, &volume.0)?;
            while s_pin.step_row()? {
                let pin_id = s_pin.col_str(0)?;
                let lpath = self.ro_pin_lock_path(&pin_id);
                match try_flock_exclusive(&lpath) {
                    Err(Errno::EBUSY) => return Err(Errno::EBUSY),
                    Ok(f) => {
                        drop(f);
                        let _ = fs::remove_file(&lpath);
                        stale_pins.push(pin_id);
                    }
                    Err(_) => return Err(Errno::EBUSY),
                }
            }
        }
        for pin_id in stale_pins {
            let d_pin = self.db.prepare("DELETE FROM ro_pins WHERE pin_id = ?1")?;
            d_pin.bind_str(1, &pin_id)?;
            d_pin.step_done()?;
        }
        Ok(())
    }

    /// Atomically advance a local `Encrypted` volume's persisted `key_epoch` (requiring
    /// `new_key_epoch >= max(cur.key_epoch + 1, cur.min_write_epoch)` and matching
    /// `expected_lineage`), clearing `rekey_required` while preserving `ancestor_lineages`.
    pub fn complete_local_key_rotation(
        &self,
        volume: &VolumeId,
        expected_lineage: LineageId,
        new_key_epoch: KeyEpoch,
    ) -> Result<VolumeEncryptionMeta> {
        self.ensure_format_compatible()?;
        self.with_txn(|| {
            let mut meta = self
                .read_volume_encryption_sync(volume)?
                .ok_or(Errno::ENOENT)?;
            meta.validate()?;
            if meta.mode != VolumeEncryptionMode::Encrypted
                || meta.origin_lineage_id != expected_lineage
            {
                return Err(Errno::EACCES);
            }
            let min_next = meta
                .key_epoch
                .checked_add(1)
                .ok_or(Errno::EFBIG)?
                .max(meta.min_write_epoch);
            if new_key_epoch < min_next {
                return Err(Errno::EINVAL);
            }
            meta.key_epoch = new_key_epoch;
            meta.min_write_epoch = new_key_epoch;
            meta.rekey_required = false;
            meta.validate()?;
            self.write_volume_encryption_in_txn(volume, Some(&meta))?;
            Ok(meta)
        })
    }

    fn read_head_sync(&self, volume: &VolumeId) -> Result<VolumeHead> {
        self.ensure_format_compatible()?;
        let stmt = self.db.prepare(
            "SELECT format_version, incarnation, fence, epoch, root, parent_volume, \
             ephemeral_if_unmodified, modified, updated_sec, updated_nsec \
             FROM heads WHERE volume = ?1",
        )?;
        stmt.bind_str(1, &volume.0)?;
        if !stmt.step_row()? {
            return Err(Errno::ENOENT);
        }
        Ok(VolumeHead {
            format_version: stmt.col_u32(0),
            volume: volume.clone(),
            incarnation: stmt.col_u64(1),
            fence: stmt.col_u64(2),
            epoch: stmt.col_u64(3),
            root: stmt.col_digest(4)?,
            parent_volume: stmt.col_opt_str(5)?.map(VolumeId),
            ephemeral_if_unmodified: stmt.col_u64(6) != 0,
            modified: stmt.col_u64(7) != 0,
            updated_at: Timespec {
                sec: stmt.col_u64(8),
                nsec: stmt.col_u32(9),
            },
            encryption: self.read_volume_encryption_sync(volume)?,
        })
    }

    fn with_txn<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.db.exec("BEGIN IMMEDIATE")?;
        struct Transaction<'a> {
            db: &'a Db,
            committed: bool,
        }
        impl Drop for Transaction<'_> {
            fn drop(&mut self) {
                if !self.committed {
                    let _ = self.db.exec("ROLLBACK");
                }
            }
        }
        let mut txn = Transaction {
            db: &self.db,
            committed: false,
        };
        let value = f()?;
        txn.db.exec("COMMIT")?;
        txn.committed = true;
        Ok(value)
    }
}

fn derive_fork_encryption_meta(
    src_meta: Option<VolumeEncryptionMeta>,
    src_root: &Digest,
    src_root_bytes: &[u8],
) -> Result<Option<VolumeEncryptionMeta>> {
    let resolved = match src_meta {
        Some(m) => m,
        None if is_encrypted_envelope(src_root_bytes) => {
            let env = inspect_outer_envelope_verified(src_root, src_root_bytes)?;
            VolumeEncryptionMeta::encrypted(env.origin_lineage_id, env.key_epoch)?
        }
        None => return Ok(None),
    };
    resolved.validate()?;
    match resolved.mode {
        VolumeEncryptionMode::PublicUnencrypted => Ok(Some(resolved)),
        VolumeEncryptionMode::Encrypted => {
            let mut ancestor_lineages = Vec::with_capacity(resolved.ancestor_lineages.len() + 1);
            ancestor_lineages.push(resolved.origin_lineage_id);
            for &anc in &resolved.ancestor_lineages {
                if !ancestor_lineages.contains(&anc) {
                    ancestor_lineages.push(anc);
                }
            }
            if ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES {
                return Err(Errno::ENOSPC);
            }
            let mut child_lineage = generate_lineage_id()?;
            while child_lineage == resolved.origin_lineage_id
                || ancestor_lineages.contains(&child_lineage)
            {
                child_lineage = generate_lineage_id()?;
            }
            let child = VolumeEncryptionMeta {
                mode: VolumeEncryptionMode::Encrypted,
                origin_lineage_id: child_lineage,
                key_epoch: KEY_EPOCH_INITIAL,
                min_write_epoch: KEY_EPOCH_INITIAL + 1,
                rekey_required: true,
                ancestor_lineages,
            };
            child.validate()?;
            Ok(Some(child))
        }
    }
}

impl HeadStore for NativeSqliteHeadStore {
    fn adopt_receive_initial_epoch<'a>(
        &'a self,
        volume: &'a VolumeId,
        update: &'a KeyEpochUpdate,
    ) -> BoxFuture<'a, VolumeEncryptionMeta> {
        Box::pin(async move {
            update.validate()?;
            self.ensure_format_compatible()?;
            self.with_txn(|| {
                if self.read_head_sync(volume).is_ok() {
                    return Err(Errno::EEXIST);
                }
                if let Some(existing) = self.read_volume_encryption_sync(volume)? {
                    if existing.mode == VolumeEncryptionMode::PublicUnencrypted {
                        return Err(Errno::EINVAL);
                    }
                    if !existing.allows_lineage(&update.origin_lineage_id)
                        || existing.key_epoch < update.new_key_epoch
                    {
                        return Err(Errno::EACCES);
                    }
                    return Ok(existing);
                }
                VolumeEncryptionMeta::encrypted(update.origin_lineage_id, update.new_key_epoch)
            })
        })
    }

    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async move { self.db.read_stored_format_version() })
    }

    fn grace_window_secs(&self) -> u64 {
        self.grace_window_secs.get()
    }

    fn create_volume<'a>(
        &'a self,
        head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            self.ensure_format_compatible()?;
            self.with_txn(|| {
                let meta_stmt = self.db.prepare(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('format_version', ?1)",
                )?;
                meta_stmt.bind_str(1, &COWFS_FORMAT_VERSION.to_string())?;
                meta_stmt.step_done()?;

                for (digest, bytes) in initial_nodes {
                    let s = self.db.prepare(
                        "INSERT OR IGNORE INTO nodes (digest, data, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    s.bind_blob(1, digest)?;
                    s.bind_blob(2, bytes)?;
                    s.bind_u64(3, head.updated_at.sec)?;
                    s.bind_u64(4, u64::from(head.updated_at.nsec))?;
                    s.step_done()?;
                }

                self.validate_explicit_head_encryption(
                    &head.root,
                    initial_nodes,
                    head.encryption.as_ref(),
                )?;
                let ins = self.db.prepare(
                    "INSERT INTO heads (volume, format_version, incarnation, fence, epoch, root, \
                     parent_volume, ephemeral_if_unmodified, modified, updated_sec, updated_nsec) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?;
                ins.bind_str(1, &head.volume.0)?;
                ins.bind_u64(2, u64::from(head.format_version))?;
                ins.bind_u64(3, head.incarnation)?;
                ins.bind_u64(4, head.fence)?;
                ins.bind_u64(5, head.epoch)?;
                ins.bind_blob(6, head.root)?;
                ins.bind_opt_str(7, head.parent_volume.as_ref().map(|v| v.0.as_str()))?;
                ins.bind_i64(8, i64::from(head.ephemeral_if_unmodified))?;
                ins.bind_i64(9, i64::from(head.modified))?;
                ins.bind_u64(10, head.updated_at.sec)?;
                ins.bind_u64(11, u64::from(head.updated_at.nsec))?;
                ins.step_done()?;
                self.write_volume_encryption_in_txn(&head.volume, head.encryption.as_ref())?;
                Ok(head.clone())
            })
        })
    }

    fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move { self.read_head_sync(volume) })
    }

    fn list_volumes(&self) -> BoxFuture<'_, Vec<VolumeHead>> {
        Box::pin(async move {
            self.ensure_format_compatible()?;
            let stmt = self.db.prepare(
                "SELECT volume, format_version, incarnation, fence, epoch, root, parent_volume, \
                 ephemeral_if_unmodified, modified, updated_sec, updated_nsec \
                 FROM heads ORDER BY volume ASC",
            )?;
            let mut out = Vec::new();
            while stmt.step_row()? {
                let vol = VolumeId(stmt.col_str(0)?);
                let encryption = self.read_volume_encryption_sync(&vol)?;
                out.push(VolumeHead {
                    volume: vol,
                    format_version: stmt.col_u32(1),
                    incarnation: stmt.col_u64(2),
                    fence: stmt.col_u64(3),
                    epoch: stmt.col_u64(4),
                    root: stmt.col_digest(5)?,
                    parent_volume: stmt.col_opt_str(6)?.map(VolumeId),
                    ephemeral_if_unmodified: stmt.col_u64(7) != 0,
                    modified: stmt.col_u64(8) != 0,
                    updated_at: Timespec {
                        sec: stmt.col_u64(9),
                        nsec: stmt.col_u32(10),
                    },
                    encryption,
                });
            }
            Ok(out)
        })
    }

    fn stage_objects<'a>(
        &'a self,
        nodes: &'a [(Digest, Vec<u8>)],
        packs: &'a [PackMeta],
        blocks: &'a [(Digest, BlockLoc)],
        now: Timespec,
    ) -> BoxFuture<'a, ()> {
        Box::pin(
            async move { self.with_txn(|| self.put_received_objects(nodes, packs, blocks, now)) },
        )
    }

    fn check_no_readers<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.with_txn(|| self.check_readers_in_txn(volume)) })
    }

    fn commit_received_root<'a>(
        &'a self,
        req: &'a ReceiveCommitRequest,
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if let Some(ref snap) = req.snapshot_name
                && (snap.is_empty() || snap.contains(['/', '\0']))
            {
                return Err(Errno::EINVAL);
            }
            self.ensure_format_compatible()?;
            self.with_txn(|| {
                let meta_stmt = self.db.prepare(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('format_version', ?1)",
                )?;
                meta_stmt.bind_str(1, &COWFS_FORMAT_VERSION.to_string())?;
                meta_stmt.step_done()?;

                let rec = self
                    .db
                    .prepare("SELECT root, head_json FROM receipts WHERE op_id = ?1")?;
                rec.bind_blob(1, req.op_id)?;
                if rec.step_row()? {
                    let rec_root = rec.col_digest(0)?;
                    if rec_root != req.new_root {
                        return Err(Errno::EINVAL);
                    }
                    let json = rec.col_str(1)?;
                    let head: VolumeHead =
                        serde_json::from_str(&json).map_err(|_| Errno::EIO)?;
                    return Ok(head);
                }
                drop(rec);

                let next_head = match req.expected_lease {
                    Some((exp_inc, exp_fence, exp_epoch)) => {
                        let cur = self.read_head_sync(&req.volume)?;
                        if cur.incarnation != exp_inc
                            || cur.fence != exp_fence
                            || cur.epoch != exp_epoch
                        {
                            return Err(Errno::ESTALE);
                        }
                        if let Some(ref snap) = req.snapshot_name {
                            let check = self.db.prepare(
                                "SELECT 1 FROM snapshots WHERE volume = ?1 AND name = ?2",
                            )?;
                            check.bind_str(1, &req.volume.0)?;
                            check.bind_str(2, snap)?;
                            if check.step_row()? {
                                return Err(Errno::EEXIST);
                            }
                        }
                        let grace = self.grace_window_secs.get();
                        if grace > 0 {
                            let pin = self.db.prepare(
                                "INSERT INTO grace_pins (volume, root, pinned_until_sec, pinned_until_nsec) \
                                 VALUES (?1, ?2, ?3, ?4)",
                            )?;
                            pin.bind_str(1, &req.volume.0)?;
                            pin.bind_blob(2, cur.root)?;
                            pin.bind_u64(3, req.committed_at.sec.saturating_add(grace))?;
                            pin.bind_u64(4, u64::from(req.committed_at.nsec))?;
                            pin.step_done()?;
                        }
                        let next_enc = self.resolve_next_encryption_in_txn(
                            cur.encryption,
                            &req.new_root,
                            &req.put_nodes,
                            false,
                        )?;
                        VolumeHead {
                            format_version: COWFS_FORMAT_VERSION,
                            volume: req.volume.clone(),
                            incarnation: cur.incarnation,
                            fence: cur.fence,
                            epoch: cur.epoch.saturating_add(1),
                            root: req.new_root,
                            parent_volume: cur.parent_volume,
                            ephemeral_if_unmodified: cur.ephemeral_if_unmodified,
                            modified: true,
                            updated_at: req.committed_at,
                            encryption: next_enc,
                        }
                    }
                    None => {
                        if self.read_head_sync(&req.volume).is_ok() {
                            return Err(Errno::EEXIST);
                        }
                        let next_enc = self.resolve_next_encryption_in_txn(
                            None,
                            &req.new_root,
                            &req.put_nodes,
                            false,
                        )?;
                        VolumeHead {
                            format_version: COWFS_FORMAT_VERSION,
                            volume: req.volume.clone(),
                            incarnation: 1,
                            fence: 1,
                            epoch: 0,
                            root: req.new_root,
                            parent_volume: None,
                            ephemeral_if_unmodified: false,
                            modified: true,
                            updated_at: req.committed_at,
                            encryption: next_enc,
                        }
                    }
                };

                self.put_received_objects(&req.put_nodes, &req.put_packs, &req.put_blocks, req.committed_at)?;
                if req.expected_lease.is_some() {
                    let upd = self.db.prepare(
                        "UPDATE heads SET epoch = ?1, root = ?2, modified = 1, \
                         updated_sec = ?3, updated_nsec = ?4 WHERE volume = ?5",
                    )?;
                    upd.bind_u64(1, next_head.epoch)?;
                    upd.bind_blob(2, next_head.root)?;
                    upd.bind_u64(3, next_head.updated_at.sec)?;
                    upd.bind_u64(4, u64::from(next_head.updated_at.nsec))?;
                    upd.bind_str(5, &req.volume.0)?;
                    upd.step_done()?;
                } else {
                    let ins = self.db.prepare(
                        "INSERT INTO heads (volume, format_version, incarnation, fence, epoch, root, \
                         parent_volume, ephemeral_if_unmodified, modified, updated_sec, updated_nsec) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 0, 1, ?7, ?8)",
                    )?;
                    ins.bind_str(1, &next_head.volume.0)?;
                    ins.bind_u64(2, u64::from(next_head.format_version))?;
                    ins.bind_u64(3, next_head.incarnation)?;
                    ins.bind_u64(4, next_head.fence)?;
                    ins.bind_u64(5, next_head.epoch)?;
                    ins.bind_blob(6, next_head.root)?;
                    ins.bind_u64(7, next_head.updated_at.sec)?;
                    ins.bind_u64(8, u64::from(next_head.updated_at.nsec))?;
                    ins.step_done()?;
                }
                self.write_volume_encryption_in_txn(
                    &next_head.volume,
                    next_head.encryption.as_ref(),
                )?;
                self.invalidate_volume_node_index_in_txn(&next_head.volume)?;

                if let Some(ref snap) = req.snapshot_name {
                    let s = self.db.prepare(
                        "INSERT INTO snapshots (volume, name, root, epoch, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?;
                    s.bind_str(1, &req.volume.0)?;
                    s.bind_str(2, snap)?;
                    s.bind_blob(3, next_head.root)?;
                    s.bind_u64(4, next_head.epoch)?;
                    s.bind_u64(5, req.committed_at.sec)?;
                    s.bind_u64(6, u64::from(req.committed_at.nsec))?;
                    s.step_done()?;
                }

                let head_json = serde_json::to_string(&next_head).map_err(|_| Errno::EIO)?;
                let rec_ins = self.db.prepare(
                    "INSERT INTO receipts (op_id, volume, epoch, root, head_json, created_sec) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                rec_ins.bind_blob(1, req.op_id)?;
                rec_ins.bind_str(2, &req.volume.0)?;
                rec_ins.bind_u64(3, next_head.epoch)?;
                rec_ins.bind_blob(4, next_head.root)?;
                rec_ins.bind_str(5, &head_json)?;
                rec_ins.bind_u64(6, req.committed_at.sec)?;
                rec_ins.step_done()?;

                Ok(next_head)
            })
        })
    }

    fn pin_ro_root<'a>(
        &'a self,
        volume: &'a VolumeId,
        snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async move {
            self.ensure_format_compatible()?;
            let _gc = acquire_flock_gc(&self.gc_lock_path(), false)?;
            let pin_id = random_hex_16()?;
            let lock_path = self.ro_pin_lock_path(&pin_id);
            let pin_lock = try_flock_exclusive(&lock_path)?;
            let pinned_head = self.with_txn(|| {
                let mut head = self.read_head_sync(volume)?;
                if head.format_version != COWFS_FORMAT_VERSION {
                    return Err(Errno::EPROTONOSUPPORT);
                }
                if let Some(snap_name) = snapshot {
                    let s = self.db.prepare(
                        "SELECT root, epoch, created_sec, created_nsec FROM snapshots \
                         WHERE volume = ?1 AND name = ?2",
                    )?;
                    s.bind_str(1, &volume.0)?;
                    s.bind_str(2, snap_name)?;
                    if !s.step_row()? {
                        return Err(Errno::ENOENT);
                    }
                    head.root = s.col_digest(0)?;
                    head.epoch = s.col_u64(1);
                    head.updated_at = Timespec {
                        sec: s.col_u64(2),
                        nsec: s.col_u32(3),
                    };
                }
                let check = self.db.prepare("SELECT 1 FROM nodes WHERE digest = ?1")?;
                check.bind_blob(1, head.root)?;
                if !check.step_row()? {
                    return Err(Errno::ENOENT);
                }
                drop(check);
                let ins = self
                    .db
                    .prepare("INSERT INTO ro_pins (pin_id, volume, root) VALUES (?1, ?2, ?3)")?;
                ins.bind_str(1, &pin_id)?;
                ins.bind_str(2, &volume.0)?;
                ins.bind_blob(3, head.root)?;
                ins.step_done()?;
                Ok(head)
            });
            match pinned_head {
                Ok(head) => Ok((
                    head,
                    Box::new(FlockRoPinGuard {
                        db: Rc::clone(&self.db),
                        pin_id,
                        lock_path,
                        _file: pin_lock,
                    }) as Box<dyn RoPinGuard>,
                )),
                Err(e) => {
                    drop(pin_lock);
                    let _ = fs::remove_file(&lock_path);
                    Err(e)
                }
            }
        })
    }

    fn unpin_ro_root<'a>(&'a self, pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            drop(pin);
            Ok(())
        })
    }

    fn acquire_writer<'a>(
        &'a self,
        volume: &'a VolumeId,
        mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async move {
            self.ensure_format_compatible()?;
            let head = self.read_head_sync(volume)?;
            if head.format_version != COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT);
            }
            match mode {
                WriterMode::Exclusive => {
                    let (latest, file) = self.acquire_current_volume_lock(volume)?;
                    Ok(WriterLease {
                        volume: volume.clone(),
                        incarnation: latest.incarnation,
                        fence: latest.fence,
                        epoch: latest.epoch,
                        head: latest,
                        forked_from: None,
                        expires_at: None,
                        guard: Rc::new(FlockWriterGuard { _file: file }),
                    })
                }
                WriterMode::ForkOnBusy => match self.acquire_current_volume_lock(volume) {
                    Ok((latest, file)) => Ok(WriterLease {
                        volume: volume.clone(),
                        incarnation: latest.incarnation,
                        fence: latest.fence,
                        epoch: latest.epoch,
                        head: latest,
                        forked_from: None,
                        expires_at: None,
                        guard: Rc::new(FlockWriterGuard { _file: file }),
                    }),
                    Err(Errno::EBUSY) => {
                        // Hold shared GC lock from root selection through fork head publication.
                        let _gc = acquire_flock_gc(&self.gc_lock_path(), false)?;
                        for _ in 0..16 {
                            let fork_vol =
                                VolumeId(format!("{}-fork-{}", volume.0, random_hex_16()?));
                            let fork_lock =
                                match try_flock_exclusive(&self.lock_path(&fork_vol, 1, 1)) {
                                    Ok(f) => f,
                                    Err(Errno::EBUSY) => continue,
                                    Err(e) => return Err(e),
                                };
                            let inserted = self.with_txn(|| {
                                let latest = self.read_head_sync(volume)?;
                                let check =
                                    self.db.prepare("SELECT data FROM nodes WHERE digest = ?1")?;
                                check.bind_blob(1, latest.root)?;
                                if !check.step_row()? {
                                    return Err(Errno::ENOENT);
                                }
                                let src_root_bytes = check.col_blob(0);
                                drop(check);
                                let child_enc = derive_fork_encryption_meta(
                                    latest.encryption.clone(),
                                    &latest.root,
                                    &src_root_bytes,
                                )?;
                                let fh = VolumeHead {
                                    format_version: COWFS_FORMAT_VERSION,
                                    volume: fork_vol.clone(),
                                    incarnation: 1,
                                    fence: 1,
                                    epoch: 0,
                                    root: latest.root,
                                    parent_volume: Some(volume.clone()),
                                    ephemeral_if_unmodified: true,
                                    modified: false,
                                    updated_at: latest.updated_at,
                                    encryption: child_enc,
                                };
                                let ins = self.db.prepare(
                                    "INSERT INTO heads (volume, format_version, incarnation, fence, epoch, \
                                     root, parent_volume, ephemeral_if_unmodified, modified, updated_sec, updated_nsec) \
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 0, ?8, ?9)",
                                )?;
                                ins.bind_str(1, &fh.volume.0)?;
                                ins.bind_u64(2, u64::from(fh.format_version))?;
                                ins.bind_u64(3, fh.incarnation)?;
                                ins.bind_u64(4, fh.fence)?;
                                ins.bind_u64(5, fh.epoch)?;
                                ins.bind_blob(6, fh.root)?;
                                ins.bind_str(7, &volume.0)?;
                                ins.bind_u64(8, fh.updated_at.sec)?;
                                ins.bind_u64(9, u64::from(fh.updated_at.nsec))?;
                                ins.step_done()?;
                                self.write_volume_encryption_in_txn(
                                    &fh.volume,
                                    fh.encryption.as_ref(),
                                )?;
                                Ok(fh)
                            });
                            match inserted {
                                Ok(fork_head) => {
                                    return Ok(WriterLease {
                                        volume: fork_vol,
                                        incarnation: fork_head.incarnation,
                                        fence: fork_head.fence,
                                        epoch: fork_head.epoch,
                                        head: fork_head,
                                        forked_from: Some(volume.clone()),
                                        expires_at: None,
                                        guard: Rc::new(FlockWriterGuard { _file: fork_lock }),
                                    });
                                }
                                Err(Errno::EEXIST) => {
                                    drop(fork_lock);
                                    continue;
                                }
                                Err(e) => {
                                    drop(fork_lock);
                                    return Err(e);
                                }
                            }
                        }
                        Err(Errno::EEXIST)
                    }
                    Err(e) => Err(e),
                },
                WriterMode::ForceTakeover => {
                    // Atomically allocate `next_fence` and acquire its exclusive OS `flock`
                    // BEFORE committing the fence bump, so a takeover writer ALWAYS holds an
                    // enforceable OS exclusion lock even after the prior holder exits.
                    let (taken, file) = self.with_txn(|| {
                        let cur = self.read_head_sync(volume)?;
                        let next_fence = cur.fence.saturating_add(1);
                        let lock_file = self.lock_path(volume, cur.incarnation, next_fence);
                        let file = try_flock_exclusive(&lock_file)?;
                        let upd = self
                            .db
                            .prepare("UPDATE heads SET fence = ?1 WHERE volume = ?2")?;
                        upd.bind_u64(1, next_fence)?;
                        upd.bind_str(2, &volume.0)?;
                        upd.step_done()?;
                        Ok((
                            VolumeHead {
                                fence: next_fence,
                                ..cur
                            },
                            file,
                        ))
                    })?;
                    Ok(WriterLease {
                        volume: volume.clone(),
                        incarnation: taken.incarnation,
                        fence: taken.fence,
                        epoch: taken.epoch,
                        head: taken,
                        forked_from: None,
                        expires_at: None,
                        guard: Rc::new(FlockWriterGuard { _file: file }),
                    })
                }
            }
        })
    }

    fn renew_writer<'a>(&'a self, lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let head = self.read_head_sync(&lease.volume)?;
            if head.incarnation != lease.incarnation || head.fence != lease.fence {
                return Err(Errno::ESTALE);
            }
            Ok(())
        })
    }

    fn release_writer<'a>(&'a self, lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            drop(lease);
            Ok(())
        })
    }

    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let stmt = self
                .db
                .prepare("SELECT data FROM nodes WHERE digest = ?1")?;
            stmt.bind_blob(1, digest)?;
            if !stmt.step_row()? {
                return Err(Errno::ENOENT);
            }
            Ok(stmt.col_blob(0))
        })
    }

    fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move {
            let stmt = self.db.prepare(
                "SELECT pack_id, offset, len, raw_len, flags FROM blocks WHERE digest = ?1",
            )?;
            stmt.bind_blob(1, digest)?;
            if !stmt.step_row()? {
                return Ok(None);
            }
            Ok(Some(BlockLoc {
                pack_id: stmt.col_pack_id(0)?,
                offset: stmt.col_u32(1),
                len: stmt.col_u32(2),
                raw_len: stmt.col_u32(3),
                flags: stmt.col_u32(4) as u16,
            }))
        })
    }

    fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if let Some(err) = self.fail_next_commit.take() {
                return Err(err);
            }
            self.ensure_format_compatible()?;
            self.with_txn(|| {
                // 1. Check idempotency receipt.
                let rec = self
                    .db
                    .prepare("SELECT root, head_json FROM receipts WHERE op_id = ?1")?;
                rec.bind_blob(1, req.op_id)?;
                if rec.step_row()? {
                    let rec_root = rec.col_digest(0)?;
                    if rec_root != req.new_root {
                        return Err(Errno::EINVAL);
                    }
                    let json = rec.col_str(1)?;
                    let head: VolumeHead =
                        serde_json::from_str(&json).map_err(|_| Errno::EIO)?;
                    return Ok(head);
                }
                drop(rec);

                // 2. Verify (incarnation, fence, epoch) match.
                let cur = self.read_head_sync(&req.volume)?;
                if cur.incarnation != req.expected_incarnation
                    || cur.fence != req.expected_fence
                    || cur.epoch != req.expected_epoch
                {
                    return Err(Errno::ESTALE);
                }

                // 3. Resolve & enforce Wave E encryption policy BEFORE inserting any supplied
                //    nodes/packs/blocks so rejected commits never admit unchecked child nodes.
                let prev_lineage = cur.encryption.as_ref().map(|m| m.origin_lineage_id);
                let next_enc = self.resolve_next_encryption_in_txn(
                    cur.encryption,
                    &req.new_root,
                    &req.put_nodes,
                    true,
                )?;
                let lineage_changed =
                    prev_lineage != next_enc.as_ref().map(|m| m.origin_lineage_id);
                let newly_committed_nodes = self.validate_commit_nodes_in_txn(
                    &req.volume,
                    &req.new_root,
                    next_enc.as_ref(),
                    &req.put_nodes,
                )?;

                // 4. Insert put_nodes, put_packs, put_blocks.
                for (digest, bytes) in &req.put_nodes {
                    let s = self.db.prepare(
                        "INSERT OR IGNORE INTO nodes (digest, data, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    s.bind_blob(1, digest)?;
                    s.bind_blob(2, bytes)?;
                    s.bind_u64(3, req.committed_at.sec)?;
                    s.bind_u64(4, u64::from(req.committed_at.nsec))?;
                    s.step_done()?;
                }
                for pm in &req.put_packs {
                    let s = self.db.prepare(
                        "INSERT OR IGNORE INTO packs (pack_id, size, entry_count, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    s.bind_pack_id(1, &pm.pack_id)?;
                    s.bind_u64(2, u64::from(pm.size))?;
                    s.bind_u64(3, u64::from(pm.entry_count))?;
                    s.bind_u64(4, req.committed_at.sec)?;
                    s.bind_u64(5, u64::from(req.committed_at.nsec))?;
                    s.step_done()?;
                }
                for (digest, loc) in &req.put_blocks {
                    let s = self.db.prepare(
                        "INSERT OR IGNORE INTO blocks (digest, pack_id, offset, len, raw_len, flags) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )?;
                    s.bind_blob(1, digest)?;
                    s.bind_pack_id(2, &loc.pack_id)?;
                    s.bind_u64(3, u64::from(loc.offset))?;
                    s.bind_u64(4, u64::from(loc.len))?;
                    s.bind_u64(5, u64::from(loc.raw_len))?;
                    s.bind_u64(6, u64::from(loc.flags))?;
                    s.step_done()?;
                }

                // Record superseded root in grace_pins.
                let grace = self.grace_window_secs.get();
                if grace > 0 {
                    let pin = self.db.prepare(
                        "INSERT INTO grace_pins (volume, root, pinned_until_sec, pinned_until_nsec) \
                         VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    pin.bind_str(1, &req.volume.0)?;
                    pin.bind_blob(2, cur.root)?;
                    pin.bind_u64(3, req.committed_at.sec.saturating_add(grace))?;
                    pin.bind_u64(4, u64::from(req.committed_at.nsec))?;
                    pin.step_done()?;
                }

                // 5. Advance head atomically (preserving/upgrading Wave E encryption metadata).
                let next_head = VolumeHead {
                    format_version: COWFS_FORMAT_VERSION,
                    volume: req.volume.clone(),
                    incarnation: cur.incarnation,
                    fence: cur.fence,
                    epoch: cur.epoch.saturating_add(1),
                    root: req.new_root,
                    parent_volume: cur.parent_volume,
                    ephemeral_if_unmodified: cur.ephemeral_if_unmodified,
                    modified: true,
                    updated_at: req.committed_at,
                    encryption: next_enc,
                };
                let upd = self.db.prepare(
                    "UPDATE heads SET epoch = ?1, root = ?2, modified = 1, \
                     updated_sec = ?3, updated_nsec = ?4 WHERE volume = ?5",
                )?;
                upd.bind_u64(1, next_head.epoch)?;
                upd.bind_blob(2, next_head.root)?;
                upd.bind_u64(3, next_head.updated_at.sec)?;
                upd.bind_u64(4, u64::from(next_head.updated_at.nsec))?;
                upd.bind_str(5, &req.volume.0)?;
                upd.step_done()?;
                self.write_volume_encryption_in_txn(
                    &next_head.volume,
                    next_head.encryption.as_ref(),
                )?;
                if lineage_changed {
                    self.invalidate_volume_node_index_in_txn(&next_head.volume)?;
                } else if !newly_committed_nodes.is_empty() {
                    self.record_volume_nodes_in_txn(&next_head.volume, &newly_committed_nodes)?;
                }

                let head_json = serde_json::to_string(&next_head).map_err(|_| Errno::EIO)?;
                let rec_ins = self.db.prepare(
                    "INSERT INTO receipts (op_id, volume, epoch, root, head_json, created_sec) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                rec_ins.bind_blob(1, req.op_id)?;
                rec_ins.bind_str(2, &req.volume.0)?;
                rec_ins.bind_u64(3, next_head.epoch)?;
                rec_ins.bind_blob(4, next_head.root)?;
                rec_ins.bind_str(5, &head_json)?;
                rec_ins.bind_u64(6, req.committed_at.sec)?;
                rec_ins.step_done()?;

                Ok(next_head)
            })
        })
    }

    fn create_snapshot<'a>(
        &'a self,
        volume: &'a VolumeId,
        name: &'a str,
        head: &'a VolumeHead,
        now: Timespec,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            if name.is_empty() || name.contains(['/', '\0']) {
                return Err(Errno::EINVAL);
            }
            self.with_txn(|| {
                if self.read_head_sync(volume)? != *head {
                    return Err(Errno::ESTALE);
                }
                let s = self.db.prepare(
                    "INSERT INTO snapshots (volume, name, root, epoch, created_sec, created_nsec) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                s.bind_str(1, &volume.0)?;
                s.bind_str(2, name)?;
                s.bind_blob(3, head.root)?;
                s.bind_u64(4, head.epoch)?;
                s.bind_u64(5, now.sec)?;
                s.bind_u64(6, u64::from(now.nsec))?;
                s.step_done()?;
                Ok(SnapshotRecord {
                    volume: volume.clone(),
                    name: name.to_string(),
                    root: head.root,
                    epoch: head.epoch,
                    created_at: now,
                })
            })
        })
    }

    fn get_snapshot<'a>(
        &'a self,
        volume: &'a VolumeId,
        name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            let s = self.db.prepare(
                "SELECT root, epoch, created_sec, created_nsec FROM snapshots \
                 WHERE volume = ?1 AND name = ?2",
            )?;
            s.bind_str(1, &volume.0)?;
            s.bind_str(2, name)?;
            if !s.step_row()? {
                return Err(Errno::ENOENT);
            }
            Ok(SnapshotRecord {
                volume: volume.clone(),
                name: name.to_string(),
                root: s.col_digest(0)?,
                epoch: s.col_u64(1),
                created_at: Timespec {
                    sec: s.col_u64(2),
                    nsec: s.col_u32(3),
                },
            })
        })
    }

    fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            let s = self.db.prepare(
                "SELECT name, root, epoch, created_sec, created_nsec FROM snapshots \
                 WHERE volume = ?1 ORDER BY name ASC",
            )?;
            s.bind_str(1, &volume.0)?;
            let mut out = Vec::new();
            while s.step_row()? {
                out.push(SnapshotRecord {
                    volume: volume.clone(),
                    name: s.col_str(0)?,
                    root: s.col_digest(1)?,
                    epoch: s.col_u64(2),
                    created_at: Timespec {
                        sec: s.col_u64(3),
                        nsec: s.col_u32(4),
                    },
                });
            }
            Ok(out)
        })
    }

    fn delete_snapshot<'a>(&'a self, volume: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let head = self.read_head_sync(volume)?;
            self.delete_snapshot_checked(&head, name).await
        })
    }

    fn delete_snapshot_checked<'a>(
        &'a self,
        head: &'a VolumeHead,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let volume = &head.volume;
            self.with_txn(|| {
                let cur = self.read_head_sync(volume)?;
                if (cur.incarnation, cur.fence) != (head.incarnation, head.fence) {
                    return Err(Errno::ESTALE);
                }
                let check = self
                    .db
                    .prepare("SELECT 1 FROM snapshots WHERE volume = ?1 AND name = ?2")?;
                check.bind_str(1, &volume.0)?;
                check.bind_str(2, name)?;
                if !check.step_row()? {
                    return Err(Errno::ENOENT);
                }
                drop(check);
                let del = self
                    .db
                    .prepare("DELETE FROM snapshots WHERE volume = ?1 AND name = ?2")?;
                del.bind_str(1, &volume.0)?;
                del.bind_str(2, name)?;
                del.step_done()?;
                self.invalidate_volume_node_index_in_txn(volume)
            })
        })
    }

    fn fork_volume<'a>(&'a self, req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            self.ensure_format_compatible()?;
            self.with_txn(|| {
                // Wave E Round-4b (#6): Only allow forking a committed root belonging to
                // `req.source_volume` (`snapshots` when `source_snapshot` is set; otherwise
                // `heads`, `snapshots`, or `ro_pins`). Never allow selecting a globally
                // uncommitted staged root from `nodes` or another volume's root.
                let root_authorized = if let Some(ref snap) = req.source_snapshot {
                    let s = self.db.prepare(
                        "SELECT 1 FROM snapshots WHERE volume = ?1 AND name = ?2 AND root = ?3",
                    )?;
                    s.bind_str(1, &req.source_volume.0)?;
                    s.bind_str(2, snap)?;
                    s.bind_blob(3, req.source_root)?;
                    s.step_row()?
                } else {
                    let s = self.db.prepare(
                        "SELECT 1 FROM heads WHERE volume = ?1 AND root = ?2 \
                         UNION ALL \
                         SELECT 1 FROM snapshots WHERE volume = ?1 AND root = ?2 \
                         UNION ALL \
                         SELECT 1 FROM ro_pins WHERE volume = ?1 AND root = ?2 \
                         LIMIT 1",
                    )?;
                    s.bind_str(1, &req.source_volume.0)?;
                    s.bind_blob(2, req.source_root)?;
                    s.step_row()?
                };
                if !root_authorized {
                    return Err(Errno::ENOENT);
                }
                let check = self.db.prepare("SELECT data FROM nodes WHERE digest = ?1")?;
                check.bind_blob(1, req.source_root)?;
                if !check.step_row()? {
                    return Err(Errno::ENOENT);
                }
                let src_root_bytes = check.col_blob(0);
                drop(check);
                let inherited_enc = derive_fork_encryption_meta(
                    self.read_volume_encryption_sync(&req.source_volume)?,
                    &req.source_root,
                    &src_root_bytes,
                )?;
                let head = VolumeHead {
                    format_version: COWFS_FORMAT_VERSION,
                    volume: req.new_volume.clone(),
                    incarnation: 1,
                    fence: 1,
                    epoch: 0,
                    root: req.source_root,
                    parent_volume: Some(req.source_volume.clone()),
                    ephemeral_if_unmodified: req.ephemeral_if_unmodified,
                    modified: false,
                    updated_at: req.created_at,
                    encryption: inherited_enc,
                };
                let ins = self.db.prepare(
                    "INSERT INTO heads (volume, format_version, incarnation, fence, epoch, root, \
                     parent_volume, ephemeral_if_unmodified, modified, updated_sec, updated_nsec) \
                     VALUES (?1, ?2, 1, 1, 0, ?3, ?4, ?5, 0, ?6, ?7)",
                )?;
                ins.bind_str(1, &head.volume.0)?;
                ins.bind_u64(2, u64::from(head.format_version))?;
                ins.bind_blob(3, head.root)?;
                ins.bind_str(4, &req.source_volume.0)?;
                ins.bind_i64(5, i64::from(head.ephemeral_if_unmodified))?;
                ins.bind_u64(6, head.updated_at.sec)?;
                ins.bind_u64(7, u64::from(head.updated_at.nsec))?;
                ins.step_done()?;
                self.write_volume_encryption_in_txn(&head.volume, head.encryption.as_ref())?;
                self.invalidate_volume_node_index_in_txn(&head.volume)?;
                Ok(head)
            })
        })
    }

    fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (locked_head, _lock) = self.acquire_current_volume_lock(volume)?;
            self.with_txn(|| {
                let cur = self.read_head_sync(volume)?;
                if cur.incarnation != locked_head.incarnation || cur.fence != locked_head.fence {
                    return Err(Errno::EBUSY);
                }
                self.delete_volume_rows_in_txn(volume)
            })
        })
    }

    fn delete_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let res = self.with_txn(|| {
                let cur = self.read_head_sync(&lease.volume)?;
                if cur.incarnation != lease.incarnation
                    || cur.fence != lease.fence
                    || cur.epoch != lease.epoch
                {
                    return Err(Errno::ESTALE);
                }
                if only_if_unmodified_ephemeral
                    && (!cur.ephemeral_if_unmodified
                        || cur.modified
                        || self.has_retained_roots(&lease.volume)?)
                {
                    return Ok(false);
                }
                self.delete_volume_rows_in_txn(&lease.volume)?;
                Ok(true)
            });
            drop(lease);
            res
        })
    }

    fn reformat_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        new_head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            self.ensure_format_compatible()?;
            let res = self.with_txn(|| {
                let cur = self.read_head_sync(&lease.volume)?;
                if cur.incarnation != lease.incarnation
                    || cur.fence != lease.fence
                    || cur.epoch != lease.epoch
                {
                    return Err(Errno::ESTALE);
                }
                self.check_readers_in_txn(&lease.volume)?;
                let d_snap = self.db.prepare("DELETE FROM snapshots WHERE volume = ?1")?;
                d_snap.bind_str(1, &lease.volume.0)?;
                d_snap.step_done()?;

                let d_rec = self.db.prepare("DELETE FROM receipts WHERE volume = ?1")?;
                d_rec.bind_str(1, &lease.volume.0)?;
                d_rec.step_done()?;

                for (digest, bytes) in initial_nodes {
                    let s = self.db.prepare(
                        "INSERT OR IGNORE INTO nodes (digest, data, created_sec, created_nsec) \
                         VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    s.bind_blob(1, digest)?;
                    s.bind_blob(2, bytes)?;
                    s.bind_u64(3, new_head.updated_at.sec)?;
                    s.bind_u64(4, u64::from(new_head.updated_at.nsec))?;
                    s.step_done()?;
                }

                self.validate_explicit_head_encryption(
                    &new_head.root,
                    initial_nodes,
                    new_head.encryption.as_ref(),
                )?;
                let next_incarnation = cur.incarnation.saturating_add(1);
                let replaced = VolumeHead {
                    format_version: COWFS_FORMAT_VERSION,
                    volume: lease.volume.clone(),
                    incarnation: next_incarnation,
                    fence: 1,
                    epoch: 0,
                    root: new_head.root,
                    parent_volume: None,
                    ephemeral_if_unmodified: false,
                    modified: false,
                    updated_at: new_head.updated_at,
                    encryption: new_head.encryption.clone(),
                };
                let upd = self.db.prepare(
                    "UPDATE heads SET format_version = ?1, incarnation = ?2, fence = 1, \
                     epoch = 0, root = ?3, parent_volume = NULL, ephemeral_if_unmodified = 0, \
                     modified = 0, updated_sec = ?4, updated_nsec = ?5 WHERE volume = ?6",
                )?;
                upd.bind_u64(1, u64::from(replaced.format_version))?;
                upd.bind_u64(2, replaced.incarnation)?;
                upd.bind_blob(3, replaced.root)?;
                upd.bind_u64(4, replaced.updated_at.sec)?;
                upd.bind_u64(5, u64::from(replaced.updated_at.nsec))?;
                upd.bind_str(6, &replaced.volume.0)?;
                upd.step_done()?;
                self.write_volume_encryption_in_txn(
                    &replaced.volume,
                    replaced.encryption.as_ref(),
                )?;
                self.invalidate_volume_node_index_in_txn(&replaced.volume)?;
                Ok(replaced)
            });
            drop(lease);
            res
        })
    }

    fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async move {
            let file = acquire_flock_gc(&self.gc_lock_path(), exclusive)?;
            Ok(Box::new(FlockGcGuard { _file: file }) as Box<dyn GcLockGuard>)
        })
    }

    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async move {
            let mut out = Vec::new();
            let s1 = self.db.prepare("SELECT volume, root FROM heads")?;
            while s1.step_row()? {
                out.push(GcRoot {
                    volume: VolumeId(s1.col_str(0)?),
                    root: s1.col_digest(1)?,
                    pinned_until: None,
                });
            }
            let s2 = self.db.prepare("SELECT volume, root FROM snapshots")?;
            while s2.step_row()? {
                out.push(GcRoot {
                    volume: VolumeId(s2.col_str(0)?),
                    root: s2.col_digest(1)?,
                    pinned_until: None,
                });
            }
            let s3 = self.db.prepare(
                "SELECT volume, root, pinned_until_sec, pinned_until_nsec FROM grace_pins",
            )?;
            while s3.step_row()? {
                out.push(GcRoot {
                    volume: VolumeId(s3.col_str(0)?),
                    root: s3.col_digest(1)?,
                    pinned_until: Some(Timespec {
                        sec: s3.col_u64(2),
                        nsec: s3.col_u32(3),
                    }),
                });
            }
            let mut stale_ro_pins = Vec::new();
            let s4 = self
                .db
                .prepare("SELECT pin_id, volume, root FROM ro_pins")?;
            while s4.step_row()? {
                let pin_id = s4.col_str(0)?;
                let vol = VolumeId(s4.col_str(1)?);
                let root = s4.col_digest(2)?;
                let lpath = self.ro_pin_lock_path(&pin_id);
                match try_flock_exclusive(&lpath) {
                    Err(Errno::EBUSY) => {
                        // Reader process is alive and holding its RO pin lock.
                        out.push(GcRoot {
                            volume: vol,
                            root,
                            pinned_until: None,
                        });
                    }
                    Ok(f) => {
                        drop(f);
                        stale_ro_pins.push((pin_id, lpath));
                    }
                    Err(_) => {
                        // Fail safe: preserve root if lock check returned a transient error.
                        out.push(GcRoot {
                            volume: vol,
                            root,
                            pinned_until: None,
                        });
                    }
                }
            }
            drop(s4);
            for (pin_id, lpath) in stale_ro_pins {
                if let Ok(del) = self.db.prepare("DELETE FROM ro_pins WHERE pin_id = ?1") {
                    let _ = del.bind_str(1, &pin_id);
                    let _ = del.step_done();
                }
                let _ = fs::remove_file(&lpath);
            }
            Ok(out)
        })
    }

    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move {
            let mut out = HashSet::new();
            let s1 = self.db.prepare("SELECT pack_id FROM packs")?;
            while s1.step_row()? {
                out.insert(s1.col_pack_id(0)?);
            }
            let s2 = self.db.prepare("SELECT DISTINCT pack_id FROM blocks")?;
            while s2.step_row()? {
                out.insert(s2.col_pack_id(0)?);
            }
            Ok(out)
        })
    }

    fn prune_abandoned_ephemeral_forks(
        &self,
        now: Timespec,
        grace_window_secs: u64,
    ) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            let mut candidates = Vec::new();
            let s = self.db.prepare(
                "SELECT volume, incarnation, fence, updated_sec, updated_nsec FROM heads \
                 WHERE ephemeral_if_unmodified = 1 AND modified = 0",
            )?;
            while s.step_row()? {
                let vol = VolumeId(s.col_str(0)?);
                let inc = s.col_u64(1);
                let fence = s.col_u64(2);
                let updated = Timespec {
                    sec: s.col_u64(3),
                    nsec: s.col_u32(4),
                };
                if ts_expired(updated, now, grace_window_secs) {
                    candidates.push((vol, inc, fence));
                }
            }
            drop(s);

            let mut pruned = 0usize;
            for (vol, inc, fence) in candidates {
                let Ok(_lock) = try_flock_exclusive(&self.lock_path(&vol, inc, fence)) else {
                    continue;
                };
                let deleted = self.with_txn(|| {
                    let cur = match self.read_head_sync(&vol) {
                        Ok(h) => h,
                        Err(Errno::ENOENT) => return Ok(false),
                        Err(e) => return Err(e),
                    };
                    if cur.ephemeral_if_unmodified
                        && !cur.modified
                        && cur.incarnation == inc
                        && cur.fence == fence
                        && ts_expired(cur.updated_at, now, grace_window_secs)
                        && !self.has_retained_roots(&vol)?
                    {
                        self.delete_volume_rows_in_txn(&vol)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })?;
                if deleted {
                    pruned += 1;
                }
            }
            Ok(pruned)
        })
    }

    fn sweep_metadata<'a>(
        &'a self,
        keep_nodes: &'a HashSet<Digest>,
        keep_packs: &'a HashSet<PackId>,
        now: Timespec,
        grace_window_secs: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async move {
            self.with_txn(|| {
                // Expire grace pins when `pinned_until <= now`.
                let del_pins = self.db.prepare(
                    "DELETE FROM grace_pins WHERE pinned_until_sec < ?1 \
                     OR (pinned_until_sec = ?1 AND pinned_until_nsec <= ?2)",
                )?;
                del_pins.bind_u64(1, now.sec)?;
                del_pins.bind_u64(2, u64::from(now.nsec))?;
                del_pins.step_done()?;

                let mut dead_nodes = Vec::new();
                let sn = self
                    .db
                    .prepare("SELECT digest, created_sec, created_nsec FROM nodes")?;
                while sn.step_row()? {
                    let d = sn.col_digest(0)?;
                    let ts = Timespec {
                        sec: sn.col_u64(1),
                        nsec: sn.col_u32(2),
                    };
                    if !keep_nodes.contains(&d) && ts_expired(ts, now, grace_window_secs) {
                        dead_nodes.push(d);
                    }
                }
                drop(sn);
                for d in &dead_nodes {
                    let del_vn = self
                        .db
                        .prepare("DELETE FROM volume_nodes WHERE digest = ?1")?;
                    del_vn.bind_blob(1, d)?;
                    del_vn.step_done()?;
                    let del = self.db.prepare("DELETE FROM nodes WHERE digest = ?1")?;
                    del.bind_blob(1, d)?;
                    del.step_done()?;
                }

                let mut dead_packs = Vec::new();
                let sp = self
                    .db
                    .prepare("SELECT pack_id, created_sec, created_nsec FROM packs")?;
                while sp.step_row()? {
                    let pid = sp.col_pack_id(0)?;
                    let ts = Timespec {
                        sec: sp.col_u64(1),
                        nsec: sp.col_u32(2),
                    };
                    if !keep_packs.contains(&pid) && ts_expired(ts, now, grace_window_secs) {
                        dead_packs.push(pid);
                    }
                }
                drop(sp);
                for pid in &dead_packs {
                    let db1 = self.db.prepare("DELETE FROM blocks WHERE pack_id = ?1")?;
                    db1.bind_str(1, &pid.0)?;
                    db1.step_done()?;
                    let dp = self.db.prepare("DELETE FROM packs WHERE pack_id = ?1")?;
                    dp.bind_str(1, &pid.0)?;
                    dp.step_done()?;
                }

                // Prune aged receipts whose epoch is no longer a live head's current epoch.
                let mut live_epochs: HashMap<String, u64> = HashMap::new();
                let sh = self.db.prepare("SELECT volume, epoch FROM heads")?;
                while sh.step_row()? {
                    live_epochs.insert(sh.col_str(0)?, sh.col_u64(1));
                }
                drop(sh);
                let mut dead_receipts: Vec<Vec<u8>> = Vec::new();
                let sr = self
                    .db
                    .prepare("SELECT op_id, volume, epoch, created_sec FROM receipts")?;
                while sr.step_row()? {
                    let op_id = sr.col_blob(0);
                    let vol = sr.col_str(1)?;
                    let ep = sr.col_u64(2);
                    let created = Timespec {
                        sec: sr.col_u64(3),
                        nsec: 0,
                    };
                    if live_epochs.get(&vol) != Some(&ep)
                        && ts_expired(created, now, grace_window_secs)
                    {
                        dead_receipts.push(op_id);
                    }
                }
                drop(sr);
                for op_id in &dead_receipts {
                    let dr = self.db.prepare("DELETE FROM receipts WHERE op_id = ?1")?;
                    dr.bind_blob(1, op_id)?;
                    dr.step_done()?;
                }

                Ok(dead_packs)
            })
        })
    }
}

// -----------------------------------------------------------------------------
// NativePackStore
// -----------------------------------------------------------------------------

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Native immutable pack-file [`PackStore`] (`$STATE/packs/<pack_id>.pack`).
/// Writes via temp file + `sync_all()` + atomic `rename` + directory `fsync`; reads via lock-free
/// `pread(2)`.
pub struct NativePackStore {
    packs_dir: PathBuf,
    bytes_written: Cell<u64>,
    pack_writes: Cell<u64>,
    sync_dir_calls: Cell<u64>,
    quota_bytes: Cell<Option<u64>>,
    fail_next_write: Cell<Option<Errno>>,
    fail_next_sync_dir: Cell<Option<Errno>>,
}

impl NativePackStore {
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        let packs_dir = state_dir.as_ref().join("packs");
        fs::create_dir_all(&packs_dir).map_err(map_io_err)?;
        Ok(Self {
            packs_dir,
            bytes_written: Cell::new(0),
            pack_writes: Cell::new(0),
            sync_dir_calls: Cell::new(0),
            quota_bytes: Cell::new(None),
            fail_next_write: Cell::new(None),
            fail_next_sync_dir: Cell::new(None),
        })
    }

    pub fn packs_dir(&self) -> &Path {
        &self.packs_dir
    }

    pub fn pack_path(&self, pack_id: &PackId) -> Result<PathBuf> {
        pack_id.validate().map_err(|_| Errno::EIO)?;
        Ok(self.packs_dir.join(format!("{}.pack", pack_id.0)))
    }

    pub fn set_quota_bytes(&self, quota: Option<u64>) {
        self.quota_bytes.set(quota);
    }

    pub fn fail_next_write(&self, err: Errno) {
        self.fail_next_write.set(Some(err));
    }

    pub fn fail_next_sync_dir(&self, err: Errno) {
        self.fail_next_sync_dir.set(Some(err));
    }

    pub fn sync_dir_calls(&self) -> u64 {
        self.sync_dir_calls.get()
    }

    fn sync_packs_dir(&self) -> Result<()> {
        if let Some(err) = self.fail_next_sync_dir.take() {
            return Err(err);
        }
        sync_dir(&self.packs_dir)?;
        self.sync_dir_calls.set(self.sync_dir_calls.get() + 1);
        Ok(())
    }

    pub fn reset_counters(&self) {
        self.bytes_written.set(0);
        self.pack_writes.set(0);
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.get()
    }

    pub fn pack_writes(&self) -> u64 {
        self.pack_writes.get()
    }

    /// Bit-flip one byte on disk in a pack file (for corruption `EIO` tests).
    pub fn corrupt_pack_byte(&self, pack_id: &PackId, offset: u64) -> Result<bool> {
        let path = self.pack_path(pack_id)?;
        let mut data = fs::read(&path).map_err(map_io_err)?;
        let idx = offset as usize;
        if idx >= data.len() {
            return Ok(false);
        }
        data[idx] ^= 0x01;
        fs::write(&path, &data).map_err(map_io_err)?;
        Ok(true)
    }

    fn total_stored_bytes(&self) -> Result<u64> {
        let mut total = 0u64;
        for entry in fs::read_dir(&self.packs_dir).map_err(map_io_err)? {
            let entry = entry.map_err(map_io_err)?;
            let name = entry.file_name();
            if name.to_string_lossy().ends_with(".pack")
                && let Ok(meta) = entry.metadata()
            {
                total = total.saturating_add(meta.len());
            }
        }
        Ok(total)
    }
}

impl PackStore for NativePackStore {
    fn write_pack<'a>(&'a self, pack_id: &'a PackId, bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async move {
            if bytes.len() > PACK_MAX_BYTES {
                return Err(Errno::EFBIG);
            }
            if let Some(err) = self.fail_next_write.take() {
                return Err(err);
            }
            if digest_to_hex(&sha384(bytes)) != pack_id.0 {
                return Err(Errno::EINVAL);
            }
            let trailer = decode_pack_trailer(bytes)?;
            let final_path = self.pack_path(pack_id)?;
            let meta = PackMeta {
                pack_id: pack_id.clone(),
                size: bytes.len() as u32,
                entry_count: trailer.entries.len() as u32,
                created_at: Timespec { sec: 0, nsec: 0 },
            };
            // Verify full length + SHA-384 before reusing an existing file on disk so a corrupt or
            // truncated file is atomically replaced rather than indexed. Always complete the
            // pack-directory durability barrier on reuse so a retry after a post-rename `sync_dir`
            // failure cannot acknowledge an unsynced directory entry (`KERNEL2-P2-12`).
            if let Ok(existing) = fs::read(&final_path)
                && existing.len() == bytes.len()
                && digest_to_hex(&sha384(&existing)) == pack_id.0
            {
                self.sync_packs_dir()?;
                return Ok(meta);
            }
            if let Some(quota) = self.quota_bytes.get()
                && self.total_stored_bytes()? + bytes.len() as u64 > quota
            {
                return Err(Errno::ENOSPC);
            }
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self.packs_dir.join(format!(
                ".{}.{}.{seq}.tmp",
                sanitize_name(&pack_id.0),
                std::process::id()
            ));
            let write_res = (|| -> Result<()> {
                let mut f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&tmp_path)
                    .map_err(map_io_err)?;
                f.write_all(bytes).map_err(map_io_err)?;
                f.sync_all().map_err(map_io_err)?;
                drop(f);
                fs::rename(&tmp_path, &final_path).map_err(map_io_err)?;
                self.sync_packs_dir()?;
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            self.bytes_written
                .set(self.bytes_written.get() + bytes.len() as u64);
            self.pack_writes.set(self.pack_writes.get() + 1);
            Ok(meta)
        })
    }

    fn read_pack_range<'a>(
        &'a self,
        pack_id: &'a PackId,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let end = u64::from(offset) + u64::from(len);
            if end > PACK_MAX_BYTES as u64 {
                return Err(Errno::EIO);
            }
            let file = File::open(self.pack_path(pack_id)?).map_err(map_io_err)?;
            if end > file.metadata().map_err(map_io_err)?.len() {
                return Err(Errno::EIO);
            }
            let mut buf = vec![0u8; len as usize];
            let mut done = 0usize;
            while done < buf.len() {
                let n = file
                    .read_at(&mut buf[done..], u64::from(offset) + done as u64)
                    .map_err(map_io_err)?;
                if n == 0 {
                    return Err(Errno::EIO);
                }
                done += n;
            }
            Ok(buf)
        })
    }

    fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let file = File::open(self.pack_path(pack_id)?).map_err(map_io_err)?;
            let file_len = file.metadata().map_err(map_io_err)?.len();
            if file_len < PACK_FOOTER_BYTES as u64 || file_len > PACK_MAX_BYTES as u64 {
                return Err(Errno::EIO);
            }
            let mut footer = [0u8; PACK_FOOTER_BYTES];
            file.read_exact_at(&mut footer, file_len - PACK_FOOTER_BYTES as u64)
                .map_err(map_io_err)?;
            let (trailer_len, trailer_sha) = decode_pack_footer(&footer)?;
            let trailer_start = file_len
                .checked_sub(PACK_FOOTER_BYTES as u64 + u64::from(trailer_len))
                .ok_or(Errno::EIO)?;
            let mut trailer_bytes = vec![0u8; trailer_len as usize];
            file.read_exact_at(&mut trailer_bytes, trailer_start)
                .map_err(map_io_err)?;
            decode_pack_trailer_bytes(&trailer_bytes, trailer_sha, trailer_start as u32)
        })
    }

    fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move {
            match fs::metadata(self.pack_path(pack_id)?) {
                Ok(m) => Ok(Some(m.len())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(map_io_err(e)),
            }
        })
    }

    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for entry in fs::read_dir(&self.packs_dir).map_err(map_io_err)? {
                let entry = entry.map_err(map_io_err)?;
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if let Some(stem) = s.strip_suffix(".pack")
                    && !stem.starts_with('.')
                {
                    out.push(PackId::parse(stem.to_string()).map_err(|_| Errno::EIO)?);
                }
            }
            out.sort();
            Ok(out)
        })
    }

    fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            match fs::remove_file(self.pack_path(pack_id)?) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(map_io_err(e)),
            }
        })
    }
}

#[allow(dead_code)]
fn _cstr_unused(_: &CStr) {}

#[cfg(test)]
mod tests {
    use super::*;

    struct StateDir(PathBuf);
    impl StateDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("cowfs-sqlite-{}", random_hex_16().unwrap()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for StateDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn incompatible_database_is_unchanged_before_wal_or_schema_initialization() {
        let tmp = StateDir::new();
        let path = tmp.0.join("cowfs.sqlite");
        {
            let db = Db::open(&path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE).unwrap();
            db.exec(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                     INSERT INTO meta VALUES ('format_version', '999');",
            )
            .unwrap();
        }
        let before = fs::read(&path).unwrap();
        assert_eq!(
            NativeSqliteHeadStore::open(&tmp.0).err(),
            Some(Errno::EPROTONOSUPPORT)
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1);
    }

    #[test]
    fn failed_deferred_commit_and_unwind_both_roll_back() {
        let tmp = StateDir::new();
        let hs = NativeSqliteHeadStore::open(&tmp.0).unwrap();
        hs.db
            .exec(
                "CREATE TABLE parent (id INTEGER PRIMARY KEY);
            CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);",
            )
            .unwrap();
        assert!(
            hs.with_txn(|| hs.db.exec("INSERT INTO child VALUES (1)"))
                .is_err()
        );
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<()> = hs.with_txn(|| {
                hs.db.exec("INSERT INTO parent VALUES (1)")?;
                panic!("abort before commit")
            });
        }));
        assert!(panic.is_err());
        hs.with_txn(|| hs.db.exec("INSERT INTO parent VALUES (1)"))
            .unwrap();
        let rows = hs.db.prepare("SELECT count(*) FROM child").unwrap();
        assert!(rows.step_row().unwrap());
        assert_eq!(rows.col_u64(0), 0);
    }

    #[test]
    fn pack_paths_and_stored_pack_ids_reject_malformed_text() {
        let tmp = StateDir::new();
        let hs = NativeSqliteHeadStore::open(&tmp.0).unwrap();
        let ps = NativePackStore::open(&tmp.0).unwrap();
        for invalid in ["../escape", "a/b", "a\0b", &"AA".repeat(48), &"aa".repeat(32)] {
            assert_eq!(ps.pack_path(&PackId(invalid.to_owned())), Err(Errno::EIO));
            hs.db.exec("DELETE FROM blocks; DELETE FROM packs").unwrap();
            for sql in [
                "INSERT INTO blocks VALUES(zeroblob(48),CAST(?1 AS TEXT),0,1,1,0)",
                "INSERT INTO packs VALUES(CAST(?1 AS TEXT),1,1,0,0)",
            ] {
                let stmt = hs.db.prepare(sql).unwrap();
                stmt.bind_blob(1, invalid.as_bytes()).unwrap();
                stmt.step_done().unwrap();
            }
            assert_eq!(
                vfs::now_or_never(hs.lookup_block(&cowtree::CasDigest::ZERO)).unwrap(),
                Err(Errno::EIO)
            );
            assert_eq!(
                vfs::now_or_never(hs.list_indexed_packs()).unwrap(),
                Err(Errno::EIO)
            );
        }
    }

    #[test]
    fn write_pack_retry_completes_sync_dir_after_post_rename_sync_failure() {
        let tmp = StateDir::new();
        let ps = NativePackStore::open(&tmp.0).unwrap();
        let mut builder = cowtree::PackBuilder::new();
        builder
            .push(cowtree::sha384(b"durable-retry-payload"), b"durable-retry-payload")
            .unwrap();
        let pack = builder.finish().unwrap().pop().unwrap();

        // Fail the directory fsync AFTER atomic rename leaves the final pack file on disk.
        ps.fail_next_sync_dir(Errno::EIO);
        assert_eq!(
            vfs::now_or_never(ps.write_pack(&pack.pack_id, &pack.bytes)).unwrap(),
            Err(Errno::EIO)
        );
        assert!(ps.pack_path(&pack.pack_id).unwrap().exists());
        assert_eq!(ps.sync_dir_calls(), 0);

        // Retry hits the verified-existing-file path and MUST execute `sync_dir` before Ok!
        ps.fail_next_sync_dir(Errno::EIO);
        assert_eq!(
            vfs::now_or_never(ps.write_pack(&pack.pack_id, &pack.bytes)).unwrap(),
            Err(Errno::EIO)
        );
        assert_eq!(ps.sync_dir_calls(), 0);

        // Once directory sync succeeds, retry returns Ok and increments sync_dir_calls.
        let meta = vfs::now_or_never(ps.write_pack(&pack.pack_id, &pack.bytes))
            .unwrap()
            .unwrap();
        assert_eq!(meta.pack_id, pack.pack_id);
        assert_eq!(ps.sync_dir_calls(), 1);
    }

    #[test]
    fn sqlite_persists_volume_encryption_meta_across_reopen_fork_and_reformat() {
        vfs::now_or_never(async {
            let tmp = StateDir::new();
            let hs = NativeSqliteHeadStore::open(&tmp.0).unwrap();
            let ps = NativePackStore::open(&tmp.0).unwrap();
            let now = Timespec { sec: 100, nsec: 0 };

            let lin1 = cowtree::generate_lineage_id().unwrap();
            let dek1 = cowtree::VolumeDek::generate().unwrap();
            let mut kr1 = cowtree::LineageKeyring::new();
            kr1.insert(lin1, 1, dek1).unwrap();
            let enc1 = cowtree::VolumeCryptoContext::encrypted_rw(lin1, 1, std::sync::Arc::new(kr1))
                .unwrap();

            let vol = VolumeId("enc-sqlite".into());
            let created = crate::CowFs::format_volume_with_crypto(
                &hs,
                &ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&enc1),
            )
            .await
            .unwrap();
            assert_eq!(
                created.encryption.as_ref().map(|m| (m.mode, m.origin_lineage_id, m.key_epoch)),
                Some((VolumeEncryptionMode::Encrypted, lin1, 1))
            );
            drop(hs);

            // Reopen SQLite store: `read_head` and `list_volumes` return persisted encryption meta!
            let hs = NativeSqliteHeadStore::open(&tmp.0).unwrap();
            let reread = hs.read_head(&vol).await.unwrap();
            assert_eq!(reread.encryption, created.encryption);
            let listed = hs.list_volumes().await.unwrap();
            assert_eq!(listed[0].encryption, created.encryption);

            // Fork of an Encrypted volume mints a fresh CSPRNG lineage, moves parent into
            // `ancestor_lineages`, and enforces `key_epoch = 1, min_write_epoch = 2, rekey_required = true`
            // (Wave E H5-native, matching `storage_do.rs`).
            let forked_id = VolumeId("enc-sqlite-fork".into());
            let forked = hs
                .fork_volume(&ForkRequest {
                    source_volume: vol.clone(),
                    source_snapshot: None,
                    source_root: reread.root,
                    new_volume: forked_id.clone(),
                    ephemeral_if_unmodified: false,
                    created_at: now,
                })
                .await
                .unwrap();
            let fork_meta = forked.encryption.clone().expect("forked encrypted meta");
            assert_eq!(fork_meta.mode, VolumeEncryptionMode::Encrypted);
            assert_ne!(fork_meta.origin_lineage_id, lin1);
            assert!(!fork_meta.origin_lineage_id.is_zero());
            assert_eq!(fork_meta.key_epoch, KEY_EPOCH_INITIAL);
            assert_eq!(fork_meta.min_write_epoch, KEY_EPOCH_INITIAL + 1);
            assert!(fork_meta.rekey_required);
            assert_eq!(fork_meta.ancestor_lineages, vec![lin1]);
            assert_eq!(
                hs.read_head(&forked_id).await.unwrap().encryption,
                Some(fork_meta.clone())
            );

            // Grandchild fork chains ancestor lineages `[fork_lin, lin1]` with another fresh lineage.
            let grand_id = VolumeId("enc-sqlite-grandfork".into());
            let grand = hs
                .fork_volume(&ForkRequest {
                    source_volume: forked_id.clone(),
                    source_snapshot: None,
                    source_root: forked.root,
                    new_volume: grand_id.clone(),
                    ephemeral_if_unmodified: false,
                    created_at: now,
                })
                .await
                .unwrap();
            let grand_meta = grand.encryption.expect("grandchild encrypted meta");
            assert_ne!(grand_meta.origin_lineage_id, lin1);
            assert_ne!(grand_meta.origin_lineage_id, fork_meta.origin_lineage_id);
            assert_eq!(
                grand_meta.ancestor_lineages,
                vec![fork_meta.origin_lineage_id, lin1]
            );
            assert_eq!(grand_meta.key_epoch, 1);
            assert_eq!(grand_meta.min_write_epoch, 2);
            assert!(grand_meta.rekey_required);

            // Forked child refuses commits under parent lineage DEK (EACCES) and under child epoch 1
            // before rekey (ERRNO_REKEY_REQUIRED / ESTALE).
            let fork_lease = hs
                .acquire_writer(&forked_id, WriterMode::Exclusive)
                .await
                .unwrap();
            let (parent_root_head, parent_root_nodes) =
                crate::CowFs::<NativeSqliteHeadStore, NativePackStore>::build_initial_volume_nodes_with_crypto(
                    forked_id.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    None,
                    Some(&enc1),
                )
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x51; 16],
                    volume: forked_id.clone(),
                    expected_incarnation: fork_lease.incarnation,
                    expected_fence: fork_lease.fence,
                    expected_epoch: fork_lease.epoch,
                    new_root: parent_root_head.root,
                    put_nodes: parent_root_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            let child_dek1 = cowtree::VolumeDek::generate().unwrap();
            let mut ckr1 = cowtree::LineageKeyring::new();
            ckr1.insert(fork_meta.origin_lineage_id, 1, child_dek1).unwrap();
            let child_enc1 = cowtree::VolumeCryptoContext::encrypted_rw(
                fork_meta.origin_lineage_id,
                1,
                std::sync::Arc::new(ckr1),
            )
            .unwrap();
            let (ce1_head, ce1_nodes) =
                crate::CowFs::<NativeSqliteHeadStore, NativePackStore>::build_initial_volume_nodes_with_crypto(
                    forked_id.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    None,
                    Some(&child_enc1),
                )
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x52; 16],
                    volume: forked_id.clone(),
                    expected_incarnation: fork_lease.incarnation,
                    expected_fence: fork_lease.fence,
                    expected_epoch: fork_lease.epoch,
                    new_root: ce1_head.root,
                    put_nodes: ce1_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                ERRNO_REKEY_REQUIRED
            );
            // Completing local key rotation to epoch 2 clears `rekey_required` while keeping parent ancestor.
            let rotated = hs
                .complete_local_key_rotation(&forked_id, fork_meta.origin_lineage_id, 2)
                .unwrap();
            assert_eq!(rotated.key_epoch, 2);
            assert_eq!(rotated.min_write_epoch, 2);
            assert!(!rotated.rekey_required);
            assert_eq!(rotated.ancestor_lineages, vec![lin1]);
            hs.release_writer(fork_lease).await.unwrap();

            // `WriterMode::ForkOnBusy` also isolates the ephemeral fork with a fresh lineage + rekey_required.
            let busy_holder = hs
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let busy_fork = hs
                .acquire_writer(&vol, WriterMode::ForkOnBusy)
                .await
                .unwrap();
            let busy_meta = busy_fork.head.encryption.clone().expect("busy fork meta");
            assert_ne!(busy_meta.origin_lineage_id, lin1);
            assert_eq!(busy_meta.ancestor_lineages, vec![lin1]);
            assert_eq!(busy_meta.key_epoch, 1);
            assert_eq!(busy_meta.min_write_epoch, 2);
            assert!(busy_meta.rekey_required);
            hs.release_writer(busy_fork).await.unwrap();
            hs.release_writer(busy_holder).await.unwrap();

            // Ancestor lineage list capped at MAX_ANCESTOR_LINEAGES (`ENOSPC`).
            let capped_meta = VolumeEncryptionMeta {
                mode: VolumeEncryptionMode::Encrypted,
                origin_lineage_id: LineageId([0xaa; 16]),
                key_epoch: 1,
                min_write_epoch: 1,
                rekey_required: false,
                ancestor_lineages: (1..=MAX_ANCESTOR_LINEAGES)
                    .map(|i| {
                        let mut b = [0u8; 16];
                        b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                        LineageId(b)
                    })
                    .collect(),
            };
            assert_eq!(
                derive_fork_encryption_meta(Some(capped_meta), &reread.root, &[]).unwrap_err(),
                Errno::ENOSPC
            );

            // Plaintext commit onto an Encrypted volume is rejected with EACCES.
            let lease = hs
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let (plain_head, plain_nodes) =
                crate::CowFs::<NativeSqliteHeadStore, NativePackStore>::build_initial_volume_nodes(
                    vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                )
                .unwrap();
            let bad_commit = CommitRequest {
                op_id: [0x55; 16],
                volume: vol.clone(),
                expected_incarnation: lease.incarnation,
                expected_fence: lease.fence,
                expected_epoch: lease.epoch,
                new_root: plain_head.root,
                put_nodes: plain_nodes,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now,
            };
            assert_eq!(hs.commit_head(&bad_commit).await.unwrap_err(), Errno::EACCES);

            // Reformat updates persisted encryption metadata atomically.
            let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
            let (pub_head, pub_nodes) =
                crate::CowFs::<NativeSqliteHeadStore, NativePackStore>::build_initial_volume_nodes_with_crypto(
                    vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    None,
                    Some(&pub_ctx),
                )
                .unwrap();
            let reformatted = hs
                .reformat_volume_with_lease(lease, &pub_head, &pub_nodes)
                .await
                .unwrap();
            assert_eq!(
                reformatted.encryption.as_ref().map(|m| m.mode),
                Some(VolumeEncryptionMode::PublicUnencrypted)
            );
            assert_eq!(
                hs.read_head(&vol).await.unwrap().encryption.as_ref().map(|m| m.mode),
                Some(VolumeEncryptionMode::PublicUnencrypted)
            );
        })
        .unwrap();
    }

    #[test]
    fn h5_native_commit_enforces_child_node_lineage_after_fork() {
        vfs::now_or_never(async {
            let tmp = StateDir::new();
            let hs = NativeSqliteHeadStore::open(&tmp.0).unwrap();
            let now = Timespec { sec: 500, nsec: 0 };

            let parent_lin = generate_lineage_id().unwrap();
            let parent_dek = cowtree::VolumeDek::generate().unwrap();
            let mut pkr = cowtree::LineageKeyring::new();
            pkr.insert(parent_lin, 1, parent_dek.clone()).unwrap();
            let parent_enc = cowtree::VolumeCryptoContext::encrypted_rw(
                parent_lin,
                1,
                std::sync::Arc::new(pkr),
            )
            .unwrap();

            let parent_vol = VolumeId("h5-parent".into());
            let (parent_head, parent_nodes) =
                crate::CowFs::<NativeSqliteHeadStore, NativePackStore>::build_initial_volume_nodes_with_crypto(
                    parent_vol.clone(),
                    0,
                    0,
                    0o755,
                    now,
                    None,
                    Some(&parent_enc),
                )
                .unwrap();
            let inherited_leaf_digest = parent_nodes
                .iter()
                .find(|(d, _)| *d != parent_head.root)
                .map(|(d, _)| *d)
                .expect("parent subvol leaf node");
            hs.create_volume(&parent_head, &parent_nodes).await.unwrap();

            // Fork parent -> child and rotate child to its fresh lineage at epoch 2.
            let child_vol = VolumeId("h5-child".into());
            let forked = hs
                .fork_volume(&ForkRequest {
                    source_volume: parent_vol.clone(),
                    source_snapshot: None,
                    source_root: parent_head.root,
                    new_volume: child_vol.clone(),
                    ephemeral_if_unmodified: false,
                    created_at: now,
                })
                .await
                .unwrap();
            let child_lin = forked.encryption.as_ref().unwrap().origin_lineage_id;
            assert_ne!(child_lin, parent_lin);
            hs.complete_local_key_rotation(&child_vol, child_lin, 2)
                .unwrap();

            let child_dek = cowtree::VolumeDek::generate().unwrap();
            let mut ckr = cowtree::LineageKeyring::new();
            ckr.insert(parent_lin, 1, parent_dek.clone()).unwrap();
            ckr.insert(child_lin, 2, child_dek).unwrap();
            let child_enc = cowtree::VolumeCryptoContext::encrypted_rw(
                child_lin,
                2,
                std::sync::Arc::new(ckr),
            )
            .unwrap();

            // (a) Referencing the ALREADY-STORED inherited ancestor leaf node via `outer_edges`
            //     from a new child root (`child_lin`, epoch 2) MUST succeed.
            let mk_root = |leaf: Digest, next_ino: u64, generation: u64| {
                let mut subvols = std::collections::BTreeMap::new();
                subvols.insert("@".to_string(), leaf);
                cowtree::RootObject {
                    format_version: COWFS_FORMAT_VERSION,
                    features: 0,
                    volume_uuid: child_vol.0.clone(),
                    subvols,
                    next_ino,
                    generation,
                    parent_root: None,
                    allocated_bytes: 0,
                    inode_count: 1,
                    subvol_catalog: None,
                }
            };
            let mut subvol_levels = std::collections::BTreeMap::new();
            subvol_levels.insert("@".to_string(), 0u8);
            let reuse_root_obj = mk_root(inherited_leaf_digest, 2, 1);
            let (reuse_root_digest, reuse_root_bytes) = child_enc
                .encode_root_with_levels(&reuse_root_obj, &subvol_levels)
                .unwrap();
            let lease = hs
                .acquire_writer(&child_vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let committed = hs
                .commit_head(&CommitRequest {
                    op_id: [0x61; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: lease.epoch,
                    new_root: reuse_root_digest,
                    put_nodes: vec![(reuse_root_digest, reuse_root_bytes)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap();
            assert_eq!(committed.root, reuse_root_digest);
            assert_eq!(committed.epoch, 1);

            // (b) Uploading a BRAND-NEW child node carrying the ancestor's `origin_lineage_id`
            //     (`parent_lin`) alongside a valid `child_lin` epoch-2 root MUST fail with EINVAL
            //     and MUST NOT persist the smuggled node in `nodes`.
            let (forged_anc_digest, forged_anc_bytes) = parent_enc
                .encode_node(&cowtree::Node::empty_leaf())
                .unwrap();
            assert!(hs.get_node(&forged_anc_digest).await.is_err());
            let bad_root_obj = mk_root(forged_anc_digest, 3, 2);
            let (bad_root_digest, bad_root_bytes) = child_enc
                .encode_root_with_levels(&bad_root_obj, &subvol_levels)
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x62; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: bad_root_digest,
                    put_nodes: vec![
                        (forged_anc_digest, forged_anc_bytes),
                        (bad_root_digest, bad_root_bytes.clone()),
                    ],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(
                hs.get_node(&forged_anc_digest).await.unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(hs.read_head(&child_vol).await.unwrap().root, reuse_root_digest);

            // (c) Uploading a BRAND-NEW child node carrying a foreign unrelated lineage also fails
            //     with EINVAL, even at epoch 2.
            let foreign_lin = generate_lineage_id().unwrap();
            let foreign_dek = cowtree::VolumeDek::generate().unwrap();
            let mut fkr = cowtree::LineageKeyring::new();
            fkr.insert(foreign_lin, 2, foreign_dek).unwrap();
            let foreign_enc = cowtree::VolumeCryptoContext::encrypted_rw(
                foreign_lin,
                2,
                std::sync::Arc::new(fkr),
            )
            .unwrap();
            let (foreign_digest, foreign_bytes) = foreign_enc
                .encode_node(&cowtree::Node::empty_leaf())
                .unwrap();
            let (froot_digest, froot_bytes) = child_enc
                .encode_root_with_levels(&mk_root(foreign_digest, 4, 2), &subvol_levels)
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x63; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: froot_digest,
                    put_nodes: vec![
                        (foreign_digest, foreign_bytes),
                        (froot_digest, froot_bytes),
                    ],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(hs.get_node(&foreign_digest).await.unwrap_err(), Errno::ENOENT);

            // (d) Uploading a BRAND-NEW plaintext child node under an encrypted root fails EINVAL.
            let (plain_digest, plain_bytes) = cowtree::Node::empty_leaf().encode().unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x64; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: bad_root_digest,
                    put_nodes: vec![
                        (plain_digest, plain_bytes),
                        (bad_root_digest, bad_root_bytes),
                    ],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(hs.get_node(&plain_digest).await.unwrap_err(), Errno::ENOENT);

            // (e) H5-native Round 4: globally uncommitted ancestor node staged via `stage_objects`
            //     (e.g., from a sibling volume's in-flight write) MUST NOT count as an inherited
            //     ancestor node — rejected with EINVAL both when referenced solely via `outer_edges`
            //     and when re-supplied in `put_nodes`.
            let (staged_anc_digest, staged_anc_bytes) = parent_enc
                .encode_node(&cowtree::Node::Leaf {
                    entries: vec![cowtree::LeafEntry {
                        key: cowtree::TreeKey::inode_item(99),
                        value: b"sibling-staged-ancestor".to_vec(),
                    }],
                })
                .unwrap();
            hs.stage_objects(
                &[(staged_anc_digest, staged_anc_bytes.clone())],
                &[],
                &[],
                now,
            )
            .await
            .unwrap();
            let (sroot_digest, sroot_bytes) = child_enc
                .encode_root_with_levels(&mk_root(staged_anc_digest, 5, 2), &subvol_levels)
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x65; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: sroot_digest,
                    put_nodes: vec![(sroot_digest, sroot_bytes.clone())],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x66; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: sroot_digest,
                    put_nodes: vec![
                        (staged_anc_digest, staged_anc_bytes.clone()),
                        (sroot_digest, sroot_bytes.clone()),
                    ],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(hs.get_node(&sroot_digest).await.unwrap_err(), Errno::ENOENT);

            // (f) Even a node committed on `parent_vol` AFTER `child_vol` forked is outside
            //     `child_vol`'s inherited scope and MUST be rejected with EINVAL.
            let parent_lease = hs
                .acquire_writer(&parent_vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let mut p_subvols = std::collections::BTreeMap::new();
            p_subvols.insert("@".to_string(), staged_anc_digest);
            let p_next_root = cowtree::RootObject {
                format_version: COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: parent_vol.0.clone(),
                subvols: p_subvols,
                next_ino: 100,
                generation: 2,
                parent_root: None,
                allocated_bytes: 0,
                inode_count: 2,
                subvol_catalog: None,
            };
            let (p_next_digest, p_next_bytes) = parent_enc
                .encode_root_with_levels(&p_next_root, &subvol_levels)
                .unwrap();
            hs.commit_head(&CommitRequest {
                op_id: [0x67; 16],
                volume: parent_vol.clone(),
                expected_incarnation: parent_lease.incarnation,
                expected_fence: parent_lease.fence,
                expected_epoch: parent_lease.epoch,
                new_root: p_next_digest,
                put_nodes: vec![(p_next_digest, p_next_bytes)],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now,
            })
            .await
            .unwrap();
            hs.release_writer(parent_lease).await.unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x68; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: sroot_digest,
                    put_nodes: vec![(sroot_digest, sroot_bytes)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );

            // (g) Missing child digest referenced by `outer_edges` (neither in `put_nodes` nor in
            //     committed `volume_nodes`) MUST be rejected with EINVAL.
            let missing_child = Digest::from_slice(&[0xee; 48]).unwrap();
            assert_eq!(hs.get_node(&missing_child).await.unwrap_err(), Errno::ENOENT);
            let (mroot_digest, mroot_bytes) = child_enc
                .encode_root_with_levels(&mk_root(missing_child, 6, 2), &subvol_levels)
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x69; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: mroot_digest,
                    put_nodes: vec![(mroot_digest, mroot_bytes)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            assert_eq!(hs.get_node(&mroot_digest).await.unwrap_err(), Errno::ENOENT);

            // (h) Multi-hop staged write (streaming `stage_objects` pattern): a staged `child_lin`
            //     epoch-2 internal node referencing a staged `parent_lin` leaf is rejected with
            //     EINVAL, while one referencing the truly inherited committed `parent_lin` leaf
            //     succeeds.
            let mut int_levels = std::collections::BTreeMap::new();
            int_levels.insert("@".to_string(), 1u8);
            let (bad_int_dig, bad_int_bytes) = child_enc
                .encode_node(&cowtree::Node::Internal {
                    level: 1,
                    entries: vec![cowtree::InternalEntry {
                        key: cowtree::TreeKey::inode_item(1),
                        child: staged_anc_digest,
                    }],
                })
                .unwrap();
            hs.stage_objects(&[(bad_int_dig, bad_int_bytes)], &[], &[], now)
                .await
                .unwrap();
            let (bi_root_dig, bi_root_bytes) = child_enc
                .encode_root_with_levels(&mk_root(bad_int_dig, 7, 2), &int_levels)
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x6a; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: bi_root_dig,
                    put_nodes: vec![(bi_root_dig, bi_root_bytes)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EINVAL
            );
            let (ok_int_dig, ok_int_bytes) = child_enc
                .encode_node(&cowtree::Node::Internal {
                    level: 1,
                    entries: vec![cowtree::InternalEntry {
                        key: cowtree::TreeKey::inode_item(1),
                        child: inherited_leaf_digest,
                    }],
                })
                .unwrap();
            hs.stage_objects(&[(ok_int_dig, ok_int_bytes)], &[], &[], now)
                .await
                .unwrap();
            let (oi_root_dig, oi_root_bytes) = child_enc
                .encode_root_with_levels(&mk_root(ok_int_dig, 8, 2), &int_levels)
                .unwrap();
            let committed2 = hs
                .commit_head(&CommitRequest {
                    op_id: [0x6b; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease.incarnation,
                    expected_fence: lease.fence,
                    expected_epoch: committed.epoch,
                    new_root: oi_root_dig,
                    put_nodes: vec![(oi_root_dig, oi_root_bytes)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap();
            assert_eq!(committed2.root, oi_root_dig);

            hs.release_writer(lease).await.unwrap();

            // Wave E Round-4b (#6a): `fork_volume` MUST reject selecting a globally uncommitted
            // staged root sitting in `nodes` (and also reject a root belonging to a sibling volume
            // or a mismatched `source_snapshot` name).
            let (staged_only_dig, staged_only_bytes) = child_enc
                .encode_root_with_levels(&mk_root(ok_int_dig, 9, 2), &int_levels)
                .unwrap();
            hs.stage_objects(&[(staged_only_dig, staged_only_bytes)], &[], &[], now)
                .await
                .unwrap();
            assert_eq!(
                hs.fork_volume(&ForkRequest {
                    source_volume: child_vol.clone(),
                    source_snapshot: None,
                    source_root: staged_only_dig,
                    new_volume: VolumeId("h5-bad-staged-fork".into()),
                    ephemeral_if_unmodified: false,
                    created_at: now,
                })
                .await
                .unwrap_err(),
                Errno::ENOENT,
                "fork_volume must reject uncommitted staged root"
            );
            assert_eq!(
                hs.fork_volume(&ForkRequest {
                    source_volume: parent_vol.clone(),
                    source_snapshot: None,
                    source_root: committed2.root,
                    new_volume: VolumeId("h5-bad-sibling-fork".into()),
                    ephemeral_if_unmodified: false,
                    created_at: now,
                })
                .await
                .unwrap_err(),
                Errno::ENOENT,
                "fork_volume must reject root owned only by a different volume"
            );
            assert_eq!(
                hs.fork_volume(&ForkRequest {
                    source_volume: child_vol.clone(),
                    source_snapshot: Some("nonexistent-snap".into()),
                    source_root: committed2.root,
                    new_volume: VolumeId("h5-bad-snap-fork".into()),
                    ephemeral_if_unmodified: false,
                    created_at: now,
                })
                .await
                .unwrap_err(),
                Errno::ENOENT
            );

            // Wave E Round-4b (#6b): `ensure_volume_nodes_indexed_in_txn` MUST fail closed with
            // `Errno::EIO` (without marking `indexed_volumes`) if a committed descendant is missing!
            hs.with_txn(|| {
                hs.invalidate_volume_node_index_in_txn(&child_vol)?;
                let del = hs.db.prepare("DELETE FROM nodes WHERE digest = ?1")?;
                del.bind_blob(1, inherited_leaf_digest)?;
                del.step_done()
            })
            .unwrap();
            let lease2 = hs
                .acquire_writer(&child_vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let (next_root_dig, next_root_bytes) = child_enc
                .encode_root_with_levels(&mk_root(ok_int_dig, 10, 2), &int_levels)
                .unwrap();
            assert_eq!(
                hs.commit_head(&CommitRequest {
                    op_id: [0x6c; 16],
                    volume: child_vol.clone(),
                    expected_incarnation: lease2.incarnation,
                    expected_fence: lease2.fence,
                    expected_epoch: committed2.epoch,
                    new_root: next_root_dig,
                    put_nodes: vec![(next_root_dig, next_root_bytes)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err(),
                Errno::EIO,
                "missing descendant during volume_nodes indexing must fail closed with EIO"
            );
            let is_indexed = hs
                .with_txn(|| {
                    let s = hs
                        .db
                        .prepare("SELECT 1 FROM indexed_volumes WHERE volume = ?1")?;
                    s.bind_str(1, &child_vol.0)?;
                    s.step_row()
                })
                .unwrap();
            assert!(
                !is_indexed,
                "failed indexing must roll back and NOT mark volume indexed"
            );
        })
        .unwrap();
    }
}
