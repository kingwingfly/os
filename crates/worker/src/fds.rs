//! File descriptors (owner's design, 2026-10-29): what open(2) gives a session, each browser
//! being one, all of whose pages may use it, as threads share a process's. A descriptor reads,
//! or writes a file in chunks (`pwrite` on the Worker, files.rs), which shows once complete
//! (`close`); a recording (`O_APPEND`) grows from its end, readable as it grows. Uploads,
//! saves, recordings and copies all go through them.
//!
//! A session keeps its descriptors by being heard from: each batch it sends renews them all
//! (`renew`), and a page holding one says something every few seconds. A writer whose session
//! was not heard from for `LEASE` may be taken over: the same account opening the same
//! unfinished file, of the same content, goes on with it, from any page, and the old
//! descriptor writes no more (EBADF); its own session may always go on with it. One not kept
//! for `IDLE` is closed.
use crate::api::{
    RECORDING_CHUNK, RECORDING_IDLE, RECORDING_MAX, UPLOAD_TTL, chunk_key, chunk_of,
    finish_recording,
};
use crate::auth;
use crate::db::{Db, File, fd_key};
use abi::{Call, Closed, Errno, Error, FICLONE, O_ACCMODE, O_APPEND, O_RDONLY, O_TRUNC, Opened};
use kernel::{Fs, Opening, Process};
use os_core::permissions::{Identity, Node, Store, WRITE};
use os_core::{CHUNK_SIZE, MAX_FILE, mime};
use serde_json::{Value, json};

/// How long a writer's file stays its own after it last kept its descriptor: every few seconds
/// while its page is there (web/upload.mjs).
pub const LEASE: u64 = 20;
/// How long a descriptor not kept stays open.
pub const IDLE: u64 = 60 * 60;
/// Why a descriptor writes no more: another took its file over.
const ELSEWHERE: &str = "the upload goes on from another tab or device";

type Result<T> = std::result::Result<T, Error>;

/// Compute an authority-scoped public cookie-epoch precondition (R4 H7), domain-separated by
/// `(sysroot_id, sysroot_claim_generation)` so a secondary claim's `fd_epoch` can NEVER validate
/// on primary `AUTHORITY("filesystem")`, another claim, or a recreated generation.
pub(crate) fn compute_epoch(
    sid: &str,
    sysroot_id: Option<&str>,
    claim_generation: Option<u64>,
) -> String {
    match (
        sysroot_id.filter(|s| !s.is_empty()),
        claim_generation.filter(|&g| g >= 1),
    ) {
        (Some(sr), Some(cg)) => os_image::digest(format!("sysroot:{sr}@{cg}:{sid}").as_bytes()),
        (Some(sr), None) => os_image::digest(format!("sysroot:{sr}:{sid}").as_bytes()),
        _ => os_image::digest(format!("primary:{sid}").as_bytes()),
    }
}

pub(crate) fn compute_epoch_for_db(db: &Db, sid: &str) -> String {
    let sr = db.meta("sysroot_id");
    let cg = db
        .meta("sysroot_claim_generation")
        .and_then(|s| s.parse::<u64>().ok());
    compute_epoch(sid, sr.as_deref(), cg)
}

/// Verify an open reply's authority-scoped cookie-epoch precondition against `db`.
pub(crate) fn check_epoch_for_db(db: &Db, sid: Option<&str>, expected: &str) -> Result<()> {
    if sid.is_some_and(|s| compute_epoch_for_db(db, s) == expected) {
        Ok(())
    } else {
        Err(Errno::EBADF.into())
    }
}

/// The descriptor calls of the session `sid`, as `process`. `caller` is the calling process's
/// key ("ns pid"), or none for a page's batch: a process's own descriptor answers it alone.
pub fn call(
    db: &mut Db,
    sid: Option<&str>,
    process: &Process,
    caller: Option<&str>,
    call: Call,
) -> Result<Value> {
    call_in_namespace(db, sid, "", process, caller, None, None, call)
}

/// The descriptor calls of the session `sid`, as `process`, carrying the caller's namespace,
/// credential, and authenticated v2 filesystem session so typed device ioctls can validate v2
/// `OpenRef` directory capabilities strictly against the caller's instance session.
#[allow(clippy::too_many_arguments)]
pub fn call_in_namespace(
    db: &mut Db,
    sid: Option<&str>,
    ns: &str,
    process: &Process,
    caller: Option<&str>,
    credential: Option<&crate::creds::Credential>,
    fs_auth: Option<(&str, &str)>,
    call: Call,
) -> Result<Value> {
    call_in_namespace_with_access(db, sid, ns, process, caller, credential, fs_auth, false, call)
}

/// Variant of [`call_in_namespace`] carrying an explicit `read_only` grant flag (H2) so read-only
/// sessions/claims reject `FICLONE` and mutating descriptor calls with `EROFS` and release
/// unfinished writable descriptors on `Close` without publishing staged/growing/recording files.
#[allow(clippy::too_many_arguments)]
pub fn call_in_namespace_with_access(
    db: &mut Db,
    sid: Option<&str>,
    ns: &str,
    process: &Process,
    caller: Option<&str>,
    credential: Option<&crate::creds::Credential>,
    fs_auth: Option<(&str, &str)>,
    read_only: bool,
    call: Call,
) -> Result<Value> {
    let sid = sid.ok_or_else(|| Error::because(Errno::EBADF, "no session to keep descriptors"))?;
    let read_only = read_only || credential.is_some_and(|c| c.scope().is_some_and(|s| s.sysroot_ro));
    match call {
        Call::Open {
            path,
            flags,
            mode,
            size,
            sha256,
            version,
        } => {
            let opened = open(
                db, sid, process, &path, flags, mode, size, sha256, version, read_only,
            )?;
            // What it reads and writes later, apart from this call (the Worker's streams), it
            // does as it was opened: with its opener's credentials (root under sudo).
            db.set_fd_cred(sid, opened.fd, &process.cred);
            // A process's open is its own descriptor, as on Linux: it answers that process
            // alone (`owned`), and closes as the process ends.
            if let Some(caller) = caller {
                db.set_fd_proc(sid, opened.fd, caller);
            }
            Ok(json!(opened))
        }
        Call::Close { fd } => {
            close_with_access(db, sid, &process.cred, fd.number(), caller, read_only)
                .map(|c| json!(c))
        }
        Call::Discard { fd } => {
            if read_only {
                return Err(Errno::EROFS.into());
            }
            discard(db, sid, &process.cred, fd.number(), caller)
        }
        Call::Fchmod { fd, mode } => {
            if read_only {
                return Err(Errno::EROFS.into());
            }
            let found = db.fd(sid, fd.number()).ok_or(Errno::EBADF)?;
            owned(&found, caller)?;
            if found.flags & abi::O_PATH != 0 {
                return Err(Errno::EBADF.into());
            }
            // The image is read-only, as its names are (sys.rs).
            if found.ino.is_some_and(crate::system::immutable_inode)
                || crate::system::owns(db, &found.path)
            {
                return Err(Errno::EROFS.into());
            }
            let mut node = found
                .ino
                .and_then(|ino| db.inode(ino))
                .ok_or(Errno::EBADF)?;
            os_core::inode::chmod(&process.cred, &mut node, mode)?;
            db.update_inode(&node);
            Ok(Value::Null)
        }
        Call::Ioctl { fd, request, arg } => {
            yours(db, sid, fd.number(), caller)?;
            if db
                .fd(sid, fd.number())
                .is_some_and(|f| f.flags & abi::O_PATH != 0)
            {
                return Err(Errno::EBADF.into());
            }
            let mut device = crate::dev::request(db, sid, fd.number())?;
            if let Some(dev) = &mut device {
                dev.ns = ns.to_string();
                dev.credential = credential.cloned();
                dev.fs_auth = fs_auth.map(|(id, sec)| (id.to_string(), sec.to_string()));
            }
            ioctl(
                db,
                sid,
                process,
                caller,
                credential,
                fd.number(),
                device,
                request,
                arg,
                read_only,
            )
        }
        _ => Err(Errno::ENOSYS.into()),
    }
}

/// ioctl(2) on the descriptor `fd`: its device's driver's, or FICLONE on a file.
#[allow(clippy::too_many_arguments)]
fn ioctl(
    db: &mut Db,
    sid: &str,
    process: &Process,
    caller: Option<&str>,
    credential: Option<&crate::creds::Credential>,
    fd: u32,
    device: Option<crate::dev::Request>,
    request: u32,
    arg: Value,
    read_only: bool,
) -> Result<Value> {
    match device {
        Some(device) => crate::dev::ioctl(db, process, device, request, arg),
        None if request == FICLONE => {
            if read_only {
                return Err(Errno::EROFS.into());
            }
            if credential.is_some_and(|c| c.job().is_none()) {
                return Err(Errno::EPERM.into());
            }
            clone(
                db,
                sid,
                &process.cred,
                fd,
                arg.as_u64().unwrap_or(u64::MAX),
                caller,
                read_only,
            )
            .map(|()| Value::Null)
        }
        None => Err(Errno::ENOTTY.into()),
    }
}

/// A process's descriptor answers its process alone, and a page's its pages alone: a page, or
/// another process, naming one gets EBADF, as if it were not open. A process does not reach the
/// page's descriptors, those it opened as root under sudo included, as a process has only the
/// descriptors it opened or was given.
fn owned(found: &crate::db::Fd, caller: Option<&str>) -> Result<()> {
    match (&found.proc, caller) {
        (Some(owner), Some(caller)) if owner == caller => Ok(()),
        (None, None) => Ok(()),
        _ => Err(Errno::EBADF.into()),
    }
}

/// Whether the descriptor `fd` of `sid` is `caller`'s to use (`owned`), if it is open: a device's
/// requests ask it before their driver does.
pub fn yours(db: &Db, sid: &str, fd: u32, caller: Option<&str>) -> Result<()> {
    match db.fd(sid, fd) {
        Some(found) => owned(&found, caller),
        None => Ok(()),
    }
}

/// A descriptor retains its opener's identity on the primary DO (preserving `sudo` browser
/// uploads whose subsequent `PUT /api/pwrite` arrives with the non-sudo session cookie).
fn acting(found: &crate::db::Fd) -> Result<Identity> {
    found
        .cred
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .ok_or(Errno::EBADF.into())
}

/// R6 H1 (R5 H2): On secondary `cloudfs` DOs (where local `sudo` never applies), constrain the
/// opener's saved descriptor identity by the live primary-revalidated caller `live`, so revoking
/// `posix_root`, enabling `root_squash`, or removing an org group immediately takes effect on
/// already-open job/process descriptors during `pwrite`, `written`, and `close` without ever
/// escalating a non-root descriptor mid-flight.
fn effective_acting(db: &Db, found: &crate::db::Fd, live: &Identity) -> Result<Identity> {
    let opened = acting(found)?;
    if db.meta("sysroot_id").is_none() {
        return Ok(opened);
    }
    let id = if opened.id != 0 && live.id == 0 {
        opened.id
    } else {
        live.id
    };
    let group = if opened.group != 0 && live.group == 0 {
        opened.group
    } else {
        live.group
    };
    let groups = if opened.id == 0 {
        live.groups
            .iter()
            .copied()
            .filter(|&g| id == 0 || g != 0)
            .collect()
    } else {
        opened
            .groups
            .iter()
            .copied()
            .filter(|g| live.groups.contains(g))
            .collect()
    };
    Ok(Identity { id, group, groups })
}

/// The descriptor `fd` of `sid`, and the file it still reads or writes. A process's own
/// descriptor answers its process alone.
fn descriptor(
    db: &Db,
    sid: &str,
    fd: u32,
    caller: Option<&str>,
) -> Result<(crate::db::Fd, String)> {
    let found = db.fd(sid, fd).ok_or(Errno::EBADF)?;
    owned(&found, caller)?;
    let file = found
        .file
        .clone()
        .ok_or_else(|| Error::because(Errno::EBADF, ELSEWHERE))?;
    Ok((found, file))
}

/// The file a writer writes, which must still be unfinished: one cancelled, removed or done is
/// written no more.
fn unfinished(db: &Db, file: &str) -> Result<File> {
    db.file(file)
        .filter(|file| !file.complete())
        .ok_or_else(|| {
            Error::because(
                Errno::EBADF,
                "the file was removed, or its writing ended, elsewhere",
            )
        })
}

fn validate_sha384_hex(sha256: Option<&str>) -> Result<()> {
    if sha256.is_some_and(|h| h.len() != 96 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(Error::because(
            Errno::EINVAL,
            "a file digest must be 96 hexadecimal digits (SHA-384)",
        ));
    }
    Ok(())
}

fn cancel_scoped(db: &mut Db, file: &File) {
    if let Some(prefix) = secondary_chunk_prefix(db) {
        db.discard(&format!("{prefix}chunks/{}/", file.id));
    }
    crate::api::cancel(db, file);
}

/// Verify a digest-only (`size: None`, `sha256: Some`) growing upload against its expected
/// whole-file SHA-384 before publishing (H12). Accepts 0-byte empties matching SHA-384("") and
/// single-chunk uploads whose R2-verified `chunks.sha256` matches; fails closed (`EIO`) on
/// mismatch, missing chunk digest, or unverified multi-chunk growing payloads.
fn verify_growing_digest(db: &Db, file: &File, expected_hex: &str) -> Result<()> {
    let chunks = db.chunks(&file.id);
    if file.size == 0 && chunks.is_empty() {
        if expected_hex.eq_ignore_ascii_case(&os_image::digest(b"")) {
            return Ok(());
        }
        return Err(Error::because(
            Errno::EIO,
            "file digest does not match expected SHA-384",
        ));
    }
    if chunks.len() == 1
        && chunks[0].idx == 0
        && file.size > 0
        && let Some(Some(actual)) = db.committed_hash(&file.id, 0)
        && actual.eq_ignore_ascii_case(expected_hex)
    {
        return Ok(());
    }
    Err(Error::because(
        Errno::EIO,
        "file digest does not match expected SHA-384",
    ))
}

#[allow(clippy::too_many_arguments)]
fn open(
    db: &mut Db,
    sid: &str,
    process: &Process,
    path: &str,
    flags: u32,
    mode: u16,
    size: Option<u64>,
    sha256: Option<String>,
    version: Option<String>,
    read_only: bool,
) -> Result<Opened> {
    let cred = &process.cred;
    let now = auth::now();
    let opening = kernel::open(db, process, path, flags, mode)?;
    // A device is its driver's to open.
    if let Opening::Existing { path, node } = &opening
        && node.is_device()
    {
        return crate::dev::open(db, sid, path, flags);
    }
    if read_only
        && flags & abi::O_PATH == 0
        && (flags & O_ACCMODE != O_RDONLY || flags & (abi::O_CREAT | O_TRUNC) != 0)
    {
        return Err(Errno::EROFS.into());
    }
    // A directory opens to be read with getdents, or named from (/proc/self/fd/N/NAME).
    if let Opening::Existing { path, node } = &opening
        && node.directory
    {
        let fd = db.add_fd(sid, None, path, flags, false, now);
        return Ok(Opened {
            fd,
            ..Opened::default()
        });
    }
    if flags & O_ACCMODE == O_RDONLY {
        let truncates = flags & abi::O_PATH == 0 && flags & O_TRUNC != 0;
        let (path, node) = if truncates {
            // H12: `O_RDONLY | O_TRUNC` must verify write permission, version, size, and SHA-384
            // against the 0-byte truncated result BEFORE mutating the existing file.
            validate_sha384_hex(sha256.as_deref())?;
            match &opening {
                Opening::New { .. } if version.is_some() => return Err(Errno::ESTALE.into()),
                Opening::Existing { node, .. } => {
                    if !kernel::permission(cred, node, WRITE) {
                        return Err(Errno::EACCES.into());
                    }
                    if version.as_deref().is_some_and(|v| {
                        Some(v) != node.file.as_deref().map(crate::db::etag).as_deref()
                    }) {
                        return Err(Errno::ESTALE.into());
                    }
                }
                Opening::New { .. } => {}
            }
            if size.is_some_and(|s| s != 0) {
                return Err(Error::because(
                    Errno::EIO,
                    "truncated read-only open does not match expected size",
                ));
            }
            if sha256
                .as_deref()
                .is_some_and(|h| !h.eq_ignore_ascii_case(&os_image::digest(b"")))
            {
                return Err(Error::because(
                    Errno::EIO,
                    "truncated read-only open does not match expected SHA-384",
                ));
            }
            let (path, mut node) = match opening {
                Opening::Existing { path, node } | Opening::New { path, node } => (path, node),
            };
            node.file = Some(db.empty(cred.id, &path));
            node.size = 0;
            db.set_node(&path, &node);
            (path, node)
        } else {
            match opening {
                Opening::Existing { path, node } => (path, node),
                // O_CREAT for reading makes an empty file, as on Linux.
                // R6 M2: Enforce declared `size` / `sha256` / `version` constraints against the
                // empty 0-byte file BEFORE creating the node.
                Opening::New { path, mut node } => {
                    validate_sha384_hex(sha256.as_deref())?;
                    if version.is_some() {
                        return Err(Errno::ESTALE.into());
                    }
                    if size.is_some_and(|s| s != 0) {
                        return Err(Error::because(
                            Errno::EIO,
                            "created read-only open does not match expected size",
                        ));
                    }
                    if sha256
                        .as_deref()
                        .is_some_and(|h| !h.eq_ignore_ascii_case(&os_image::digest(b"")))
                    {
                        return Err(Error::because(
                            Errno::EIO,
                            "created read-only open does not match expected SHA-384",
                        ));
                    }
                    node.file = Some(db.empty(cred.id, &path));
                    db.set_node(&path, &node);
                    (path, node)
                }
            }
        };
        let file = match node.file {
            Some(file) => file,
            None => db.empty(cred.id, &path),
        };
        let fd = db.add_fd(sid, Some(&file), &path, flags, false, now);
        // A file whole is read by its token too, without asking each time.
        let token = db
            .file(&file)
            .filter(File::complete)
            .map(|_| auth::random_token());
        if let Some(token) = &token {
            db.set_fd_token(sid, fd, token);
        }
        return Ok(Opened {
            fd,
            size: node.size,
            token,
            ..Opened::default()
        });
    }
    let append = flags & O_APPEND != 0;
    // R4 H6: Streaming `O_APPEND` recordings cannot uphold fixed size or whole-file digest
    // preconditions across incremental append/alarm finalization; fail closed with EINVAL.
    if append && (sha256.is_some() || size.is_some()) {
        return Err(Error::because(
            Errno::EINVAL,
            "O_APPEND recordings do not accept size or digest preconditions",
        ));
    }
    // A writer that does not say the size writes in order, and the file grows as it does.
    let growing = size.is_none() && !append;
    let size = size.unwrap_or(0);
    if size > MAX_FILE {
        return Err(Errno::EFBIG.into());
    }
    validate_sha384_hex(sha256.as_deref())?;
    let (path, node, base) = match opening {
        Opening::New { .. } if version.is_some() => return Err(Errno::ESTALE.into()),
        Opening::New { path, node } => (path, node, None),
        Opening::Existing { path, node } => {
            if version
                .as_deref()
                .is_some_and(|v| Some(v) != node.file.as_deref().map(crate::db::etag).as_deref())
            {
                return Err(Errno::ESTALE.into());
            }
            let current = node.file.as_deref().and_then(|id| db.file(id));
            if let Some(file) = current.filter(|file| !file.complete()) {
                // The same unfinished file, by the same account, to the same place: go on with
                // it, from this page or another, unless one writes it now.
                if !append
                    && !growing
                    && sha256.is_some()
                    && !file.sequential()
                    && file.uploader == cred.id
                    && file.size == size
                    && file.sha256 == sha256
                {
                    return resume(db, sid, &path, flags, &file, now);
                }
                if flags & O_TRUNC == 0 {
                    return Err(Error::because(
                        Errno::EBUSY,
                        "a file of this name is still being written",
                    ));
                }
            }
            // Content is written whole: what is there is replaced, or not written.
            if append || flags & O_TRUNC == 0 {
                return Err(Errno::EEXIST.into());
            }
            // Truncated as it opens, as O_TRUNC does on Linux: its new content shows as it is
            // written, at every name of it. When a digest (`sha256`) is supplied (H12), keep the
            // prior content intact and stage the growing replacement until `close` verifies it.
            if growing && sha256.is_none() {
                let id = db.create_file(0, CHUNK_SIZE, None, cred.id, &path, None, now);
                db.grow_in_order(&id);
                db.set_node(
                    &path,
                    &Node {
                        file: Some(id.clone()),
                        size: 0,
                        ..node
                    },
                );
                db.set_expiry("upload", &id, now + RECORDING_IDLE);
                let fd = db.add_fd(sid, Some(&id), &path, flags, false, now);
                return Ok(Opened {
                    fd,
                    chunk_size: CHUNK_SIZE,
                    ..Opened::default()
                });
            }
            let base = if node.file.is_some() {
                node.file.clone()
            } else {
                let empty = db.empty(cred.id, &path);
                db.set_node(
                    &path,
                    &Node {
                        file: Some(empty.clone()),
                        ..node.clone()
                    },
                );
                Some(empty)
            };
            (path, node, Some(base))
        }
    };
    let chunk_size = if append { RECORDING_CHUNK } else { CHUNK_SIZE };
    let id = db.create_file(
        size,
        chunk_size,
        sha256.as_deref(),
        cred.id,
        &path,
        base.clone().flatten().as_deref(),
        now,
    );
    let created = base.is_none();
    // A new file is there at once, with its mode, as it arrives; one replaced shows what it
    // had until the new content is whole.
    if created {
        db.set_node(
            &path,
            &Node {
                file: Some(id.clone()),
                size,
                ..node
            },
        );
    }
    if append {
        db.record_file(&id);
        db.set_expiry("upload", &id, now + RECORDING_IDLE);
    } else if growing {
        db.grow_in_order(&id);
        db.set_expiry("upload", &id, now + RECORDING_IDLE);
    } else {
        db.set_expiry("upload", &id, now + UPLOAD_TTL);
    }
    let fd = db.add_fd(sid, Some(&id), &path, flags, created, now);
    Ok(Opened {
        fd,
        size,
        chunk_size,
        created,
        ..Opened::default()
    })
}

/// Go on with the unfinished `file`: unless its writer kept it lately, this session's new
/// descriptor writes it, and that one no more.
fn resume(db: &mut Db, sid: &str, path: &str, flags: u32, file: &File, now: u64) -> Result<Opened> {
    // Its own session may go on with it, as a process with its own file; another, once that
    // one has not been heard from for a while.
    if db
        .writing_session(&file.id)
        .is_some_and(|(of, leased)| of != sid && now < leased + LEASE)
    {
        return Err(Error::because(
            Errno::EBUSY,
            format!(
                "{path} is being uploaded from another tab or device; wait for it to finish, or stop it there"
            ),
        ));
    }
    db.revoke_writers(&file.id);
    let created = file.base.is_none();
    let fd = db.add_fd(sid, Some(&file.id), path, flags, created, now);
    db.set_expiry("upload", &file.id, now + UPLOAD_TTL);
    Ok(Opened {
        fd,
        size: file.size,
        chunk_size: file.chunk_size,
        committed: db.chunks(&file.id).into_iter().map(|c| c.idx).collect(),
        created,
        resumed: true,
        token: None,
        device: None,
    })
}

/// Where the unfinished `file` is written, and the node there, if `who` may still write it:
/// every chunk and the close ask again, as permissions may have changed since it was opened. A
/// new file is written at its node, wherever it was moved, while `who` may reach it and owns
/// it, as one who made a file goes on writing it, or may write it. A file replaced is written
/// while `who` may write it at its path, and it is still the one replaced; once it is not, the
/// new content can never show, and goes.
pub fn writable(db: &mut Db, who: &Identity, file: &File) -> Result<(String, Node)> {
    let path = match &file.base {
        Some(_) => file.target.clone(),
        None => db.showing(&file.id).pop().ok_or(Errno::EBADF)?,
    };
    // A name `who` may not reach is not told of.
    kernel::namei(db, who, &path, false)?;
    let node = db.node(&path);
    if file
        .target_ino
        .is_some_and(|ino| node.as_ref().is_none_or(|n| n.ino != ino))
    {
        return Err(Errno::ESTALE.into());
    }
    match (&file.base, node) {
        (Some(base), Some(node)) if node.file.as_ref() == Some(base) => {
            if !kernel::permission(who, &node, WRITE) {
                return Err(Errno::EACCES.into());
            }
            Ok((path, node))
        }
        (Some(_), _) => {
            db.drop_file(&file.id);
            Err(Errno::ESTALE.into())
        }
        (None, Some(node)) if node.owner == who.id || kernel::permission(who, &node, WRITE) => {
            Ok((path, node))
        }
        (None, _) => Err(Errno::EACCES.into()),
    }
}

/// close(2) of `fd`, and, if it wrote a file still unfinished, that file with it (`Discard`): a
/// new one disappears, an overwrite's replacement is dropped, the old content kept.
fn secondary_chunk_prefix(db: &Db) -> Option<String> {
    let sr = db.meta("sysroot_id")?;
    let sr_gen = db.meta("sysroot_generation")?;
    if sr.is_empty() || sr == abi::sysroot::DEFAULT_SYSROOT_ID || sr_gen.is_empty() {
        return None;
    }
    Some(format!("vfs/{sr}/{sr_gen}/"))
}

fn scoped_chunk_key(db: &Db, file: &str, index: u64) -> String {
    let base = chunk_key(file, index);
    match secondary_chunk_prefix(db) {
        Some(prefix) => format!("{prefix}{base}"),
        None => base,
    }
}

fn scoped_chunk_of(db: &Db, key: &str, file: &str, index: u64) -> bool {
    match secondary_chunk_prefix(db) {
        Some(prefix) => key
            .strip_prefix(&prefix)
            .is_some_and(|rest| chunk_of(rest, file, index)),
        None => chunk_of(key, file, index),
    }
}

fn discard(db: &mut Db, sid: &str, who: &Identity, fd: u32, caller: Option<&str>) -> Result<Value> {
    let found = db.fd(sid, fd).ok_or(Errno::EBADF)?;
    owned(&found, caller)?;
    let unfinished = found
        .file
        .as_deref()
        .and_then(|file| db.file(file))
        .filter(|file| found.writes() && !file.complete());
    let Some(file) = unfinished else {
        return close(db, sid, who, fd, caller).map(|closed| json!(closed));
    };
    release(db, sid, fd);
    cancel_scoped(db, &file);
    Ok(json!({ "path": found.path, "discarded": true }))
}

/// Whole-file SHA-384 verification plan for a completed-chunks fixed-size upload (`size: Some`,
/// `sha256: Some`) executed over R2 outside the SQLite transaction before `close()` commits
/// `state = 'complete'` (R5 H5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedDigestPlan {
    pub file_id: String,
    pub expected_sha: String,
    pub expected_size: u64,
    /// Contiguous `(chunk_idx, r2_key, expected_byte_len)` ordered by `chunk_idx = 0..chunk_count`.
    pub chunks: Vec<(u64, String, u64)>,
}

/// Result of verifying a `FixedDigestPlan` against R2 object bytes, bound to the exact `(idx, key)`
/// chunk list hashed so concurrent replacement between verify and commit fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFixedDigest {
    pub file_id: String,
    pub expected_sha: String,
    pub chunks: Vec<(u64, String)>,
    pub matched: bool,
}

/// Inspect `fd` before `close()` to determine whether async whole-file SHA-384 verification over
/// R2 is required. Returns `None` when chunks are still missing (preserving resumable `EIO`), when
/// `read_only` is set, when the file is already complete/growing/recording, or when `sha256` is
/// absent.
pub fn fixed_digest_close_plan(
    db: &mut Db,
    sid: &str,
    who: &Identity,
    fd: u32,
    caller: Option<&str>,
    read_only: bool,
) -> Option<FixedDigestPlan> {
    if read_only {
        return None;
    }
    let found = db.fd(sid, fd)?;
    owned(&found, caller).ok()?;
    if !found.writes() {
        return None;
    }
    let file_id = found.file.as_deref()?;
    let file = db.file(file_id)?;
    if file.complete() || file.growing() || file.recording() {
        return None;
    }
    let expected_sha = file.sha256.clone()?;
    let actor = effective_acting(db, &found, who).ok()?;
    writable(db, &actor, &file).ok()?;
    let count = file.chunk_count();
    let mut rows = db.chunks(&file.id);
    if rows.len() as u64 != count {
        return None;
    }
    rows.sort_by_key(|c| c.idx);
    let mut chunks = Vec::with_capacity(rows.len());
    for (pos, row) in rows.into_iter().enumerate() {
        let idx = pos as u64;
        if row.idx != idx {
            return None;
        }
        let expected_len = if idx + 1 == count {
            file.size.saturating_sub(idx.saturating_mul(file.chunk_size))
        } else {
            file.chunk_size
        };
        chunks.push((idx, row.key, expected_len));
    }
    Some(FixedDigestPlan {
        file_id: file.id,
        expected_sha,
        expected_size: file.size,
        chunks,
    })
}

/// close(2) after async whole-file SHA-384 verification of a fixed-size digest-bound upload.
pub fn close_with_verified_digest(
    db: &mut Db,
    sid: &str,
    who: &Identity,
    fd: u32,
    caller: Option<&str>,
    read_only: bool,
    verified: Option<&VerifiedFixedDigest>,
) -> Result<Closed> {
    close_inner(db, sid, who, fd, caller, read_only, verified)
}

/// close(2). A writer's file is complete once every chunk is there; if one is missing, the
/// descriptor goes all the same, with EIO, and the file waits for a writer to go on with it. A
/// recording is complete with what arrived.
fn close(db: &mut Db, sid: &str, who: &Identity, fd: u32, caller: Option<&str>) -> Result<Closed> {
    close_with_access(db, sid, who, fd, caller, false)
}

fn close_with_access(
    db: &mut Db,
    sid: &str,
    who: &Identity,
    fd: u32,
    caller: Option<&str>,
    read_only: bool,
) -> Result<Closed> {
    close_inner(db, sid, who, fd, caller, read_only, None)
}

fn close_inner(
    db: &mut Db,
    sid: &str,
    who: &Identity,
    fd: u32,
    caller: Option<&str>,
    read_only: bool,
    verified: Option<&VerifiedFixedDigest>,
) -> Result<Closed> {
    let found = db.fd(sid, fd).ok_or(Errno::EBADF)?;
    owned(&found, caller)?;
    if found.file.is_none() {
        release(db, sid, fd);
        return match found.device {
            Some(device) => Ok(Closed {
                path: device,
                ..Closed::default()
            }),
            None if found.path.starts_with("/dev/") => {
                Err(Error::because(Errno::EBADF, "the device was hung up"))
            }
            // A directory's, a file of /proc's, or a process's standard input.
            None if !found.writes() || crate::procfs::is(&found.path) => Ok(Closed {
                path: found.path,
                ..Closed::default()
            }),
            None => Err(Error::because(Errno::EBADF, ELSEWHERE)),
        };
    }
    // Resolve the close result while the descriptor still pins its immutable content.
    // Releasing an unlinked file's last descriptor may collect that content immediately.
    let closed = closing(db, &effective_acting(db, &found, who)?, &found, read_only, verified);
    release(db, sid, fd);
    // A new file removed while it was written goes with its last descriptor, as an unlinked
    // file does on Linux. Under a read-only grant (H2), skip mutating/dropping file rows.
    if !read_only
        && let Some(file) = found.file.as_deref().and_then(|id| db.file(id))
        && found.writes()
        && !file.complete()
        && file.base.is_none()
        && db.showing(&file.id).is_empty()
        && db.writer(&file.id).is_none()
    {
        db.drop_file(&file.id);
    }
    closed
}
/// Close the descriptor `fd` of `sid`, however it ends (close, its lease out): a device's
/// driver hears so.
pub fn release(db: &mut Db, sid: &str, fd: u32) {
    if let Some(device) = db.fd(sid, fd).and_then(|found| found.device) {
        crate::dev::closed(db, sid, fd, &device);
    }
    db.close_fd(sid, fd);
}
fn closing(
    db: &mut Db,
    who: &Identity,
    found: &crate::db::Fd,
    read_only: bool,
    verified: Option<&VerifiedFixedDigest>,
) -> Result<Closed> {
    let file = found
        .file
        .clone()
        .ok_or_else(|| Error::because(Errno::EBADF, ELSEWHERE))?;
    // A binary of /usr, or a copy sharing it: the build's, complete.
    if crate::system::asset(&file).is_some() {
        return Ok(Closed {
            path: found.path.clone(),
            size: crate::system::size(&file),
            version: file,
            created: found.created,
        });
    }
    let Some(file) = db.file(&file) else {
        return Err(Error::because(
            Errno::EBADF,
            "the file was removed, or its writing ended, elsewhere",
        ));
    };
    let closed = |path: String, file: &File| Closed {
        path,
        size: file.size,
        version: file.etag(),
        created: found.created,
    };
    if !found.writes() || file.complete() {
        return Ok(closed(found.path.clone(), &file));
    }
    // H2: Under a read-only grant, NEVER publish or finalize staged, growing, or recording files;
    // the caller releases the descriptor safely without altering committed data.
    if read_only {
        return Err(Errno::EROFS.into());
    }
    if file.growing() {
        if file.sha256.is_some() || file.base.is_some() {
            let (path, node) = writable(db, who, &file)?;
            if let Some(expected) = file.sha256.as_deref()
                && let Err(err) = verify_growing_digest(db, &file, expected)
            {
                cancel_scoped(db, &file);
                return Err(err);
            }
            if file.base.is_some() {
                db.set_node(
                    &path,
                    &Node {
                        file: Some(file.id.clone()),
                        size: file.size,
                        ..node
                    },
                );
            }
            db.finish_file(&file.id);
            return Ok(closed(path, &file));
        }
        let path = db.showing(&file.id).pop().unwrap_or(found.path.clone());
        db.finish_file(&file.id);
        return Ok(closed(path, &file));
    }
    if file.recording() {
        if file.sha256.is_some() {
            cancel_scoped(db, &file);
            return Err(Error::because(
                Errno::EIO,
                "digest-bound recording cannot be finalized without verification",
            ));
        }
        let path = db.showing(&file.id).pop().unwrap_or(found.path.clone());
        finish_recording(db, &file);
        let size = db.file(&file.id).map_or(0, |f| f.size);
        return Ok(Closed {
            size,
            ..closed(path, &file)
        });
    }
    let (path, node) = writable(db, who, &file)?;
    let count = file.chunk_count();
    let mut rows = db.chunks(&file.id);
    if rows.len() as u64 != count {
        return Err(Error::because(
            Errno::EIO,
            "chunks are missing; open the file again to go on with it",
        ));
    }
    // R5 H5: Require whole-file SHA-384 verification across all committed (including resumed)
    // chunks before publishing a fixed-size digest-bound upload as `complete`.
    if let Some(expected) = file.sha256.as_deref() {
        rows.sort_by_key(|c| c.idx);
        let contiguous = rows
            .iter()
            .enumerate()
            .all(|(pos, c)| c.idx == pos as u64);
        if !contiguous {
            cancel_scoped(db, &file);
            return Err(Error::because(
                Errno::EIO,
                "uploaded chunk indices are non-contiguous",
            ));
        }
        let actual_chunks: Vec<(u64, String)> = rows.into_iter().map(|c| (c.idx, c.key)).collect();
        if file.size == 0 && actual_chunks.is_empty() {
            if !expected.eq_ignore_ascii_case(&os_image::digest(b"")) {
                cancel_scoped(db, &file);
                return Err(Error::because(
                    Errno::EIO,
                    "uploaded content does not match declared sha256 digest",
                ));
            }
        } else {
            let Some(proof) = verified.filter(|v| {
                v.file_id == file.id
                    && v.expected_sha.eq_ignore_ascii_case(expected)
                    && v.chunks == actual_chunks
            }) else {
                return Err(Error::because(
                    Errno::EIO,
                    "whole-file digest verification required before finalizing upload",
                ));
            };
            if !proof.matched {
                cancel_scoped(db, &file);
                return Err(Error::because(
                    Errno::EIO,
                    "uploaded content does not match declared sha256 digest",
                ));
            }
        }
    }
    if file.base.is_some() {
        db.set_node(
            &path,
            &Node {
                file: Some(file.id.clone()),
                size: file.size,
                ..node
            },
        );
    }
    db.finish_file(&file.id);
    Ok(closed(path, &file))
}

/// Keep every descriptor of the session `sid`, as it was heard from `now`: a recording, and a
/// file growing as it is written, last while their pages are there; a device hears so.
pub fn renew(db: &mut Db, sid: &str, now: u64) {
    for found in db.fds_of(sid) {
        if let Some(device) = &found.device {
            crate::dev::leased(db, sid, found.fd, device);
        }
        if found.writes()
            && let Some(file) = found.file.as_deref().and_then(|file| db.file(file))
            && file.sequential()
        {
            db.set_expiry("upload", &file.id, now + RECORDING_IDLE);
        }
        db.set_expiry("fd", &fd_key(sid, found.fd), now + IDLE);
    }
    db.lease_fds(sid, now);
    // Its watches last while it is heard from.
    db.set_expiry("watches", sid, now + IDLE);
}

/// ioctl(fd, FICLONE, source): the file `fd` writes, nothing of it written yet, takes the
/// content `source` reads, shared, at once, as a reflink copy does.
fn clone(
    db: &mut Db,
    sid: &str,
    _who: &Identity,
    fd: u32,
    source: u64,
    caller: Option<&str>,
    read_only: bool,
) -> Result<()> {
    if read_only {
        return Err(Errno::EROFS.into());
    }
    let source = u32::try_from(source).map_err(|_| Errno::EBADF)?;
    // What the kernel makes as it is read (/etc/passwd, /proc, a device's state) has no content
    // to share: a copy reads it, as cp does where it cannot clone.
    let reading = db.fd(sid, source).ok_or(Errno::EBADF)?;
    owned(&reading, caller)?;
    if reading.device.is_some()
        || crate::procfs::is(&reading.path)
        || crate::sys::generated(db, &reading.path).is_some()
    {
        return Err(Error::because(
            Errno::EOPNOTSUPP,
            "its content is made as it is read",
        ));
    }
    let (writer, target) = descriptor(db, sid, fd, caller)?;
    let (reader, content) = descriptor(db, sid, source, caller)?;
    if !writer.writes() || reader.flags & O_ACCMODE == abi::O_WRONLY {
        return Err(Errno::EBADF.into());
    }
    let who = &acting(&writer)?;
    // A binary of /usr is the build's content, shared as any is.
    let (content, size) = match crate::system::asset(&content) {
        Some(_) => (content.clone(), crate::system::size(&content)),
        None => {
            let content = db.file(&content).ok_or(Errno::EBADF)?;
            if !content.complete() {
                return Err(Error::because(
                    Errno::EBUSY,
                    format!(
                        "{} is still uploading; copy it once it completes",
                        reader.path
                    ),
                ));
            }
            (content.id, content.size)
        }
    };
    let target = unfinished(db, &target)?;
    if target.recording() || target.sha256.is_some() || !db.chunks(&target.id).is_empty() {
        return Err(Errno::EINVAL.into());
    }
    let (path, node) = writable(db, who, &target)?;
    db.set_fd_file(sid, fd, &content);
    db.set_node(
        &path,
        &Node {
            file: Some(content.clone()),
            size,
            ..node
        },
    );
    // What it was writing, which nothing shows any more, if replacing took it with it.
    if db.file(&target.id).is_some() {
        db.drop_file(&target.id);
    }
    Ok(())
}

/// What pread(2) reads: bytes the kernel has (a file it writes as it is read, a device's state),
/// or those of R2 objects, each (key, offset, length), with no key for sparse holes; and the
/// file's size, what may be read of it now.
pub enum Read {
    Bytes(Vec<u8>, u64),
    Chunks(Vec<(Option<String>, u64, u64)>, u64),
    /// Of a binary of /usr: the Worker's asset, from an offset, so many bytes; and its size.
    Asset(String, u64, u64, u64),
}

/// pread(2) of `count` bytes from `offset`, through the descriptor `fd` of `sid`, or of the file
/// at `path`, which `process` must be able to open for reading. A process's own descriptor
/// (`caller`) answers its process alone.
#[allow(clippy::too_many_arguments)]
pub fn pread(
    db: &mut Db,
    sid: Option<&str>,
    process: &Process,
    fd: Option<u32>,
    path: Option<&str>,
    offset: u64,
    count: u64,
    caller: Option<&str>,
) -> Result<Read> {
    let state = |value: Option<Value>| {
        let bytes = value.ok_or(Errno::ENXIO)?.to_string().into_bytes();
        Ok(made(bytes, offset, count))
    };
    let content = match (fd, path) {
        (Some(fd), None) => {
            let sid = sid.ok_or(Errno::EBADF)?;
            let found = db.fd(sid, fd).ok_or(Errno::EBADF)?;
            owned(&found, caller)?;
            crate::system::select(db, found.generation.as_deref())?;
            if found.flags & O_ACCMODE == abi::O_WRONLY || found.flags & abi::O_PATH != 0 {
                return Err(Errno::EBADF.into());
            }
            if found.device.is_some() {
                if let Some(device) = crate::dev::bytes(db, &found.path) {
                    return Ok(Read::Bytes(device.read(count)?, 0));
                }
                return state(crate::dev::read(db, &process.cred, Some(sid), &found.path));
            }
            if let Some(text) = crate::sys::generated(db, &found.path) {
                return Ok(made(text.into_bytes(), offset, count));
            }
            if found.file.is_none() && crate::procfs::is(&found.path) {
                return proc(db, Some(sid), process, &found.path, offset, count);
            }
            if found.file.is_none() && !found.writes() {
                return Err(Errno::EISDIR.into());
            }
            found
                .file
                .ok_or_else(|| Error::because(Errno::EBADF, ELSEWHERE))?
        }
        (None, Some(path)) => {
            let path = &crate::procfs::follow(db, sid, path, true)?;
            if crate::procfs::is(path) {
                return proc(db, sid, process, path, offset, count);
            }
            let Opening::Existing { path, node } = kernel::open(db, process, path, O_RDONLY, 0)?
            else {
                return Err(Errno::ENOENT.into());
            };
            if let Some(text) = crate::sys::generated(db, &path) {
                return Ok(made(text.into_bytes(), offset, count));
            }
            if node.is_device() {
                if let Some(device) = crate::dev::bytes(db, &path) {
                    return Ok(Read::Bytes(device.read(count)?, 0));
                }
                return state(crate::dev::read(db, &process.cred, sid, &path));
            }
            node.file.ok_or(Errno::EISDIR)?
        }
        _ => {
            return Err(Error::because(
                Errno::EINVAL,
                "pread reads a descriptor or a path",
            ));
        }
    };
    if let Some(asset) = crate::system::asset(&content) {
        let size = crate::system::size(&content);
        let length = size.saturating_sub(offset).min(count);
        return Ok(Read::Asset(asset.to_string(), offset, length, size));
    }
    let file = db.file(&content).ok_or(Errno::EBADF)?;
    let size = db.readable(&file);
    let end = size.min(offset.saturating_add(count));
    if file.chunk_size == 0 {
        return Ok(Read::Chunks(
            crate::cloud_data::extent_parts(
                db.extents(&file.id),
                offset,
                end.saturating_sub(offset),
            ),
            size,
        ));
    }
    let mut parts = Vec::new();
    if offset < end {
        let keys: std::collections::HashMap<u64, String> = db
            .chunks(&file.id)
            .into_iter()
            .map(|chunk| (chunk.idx, chunk.key))
            .collect();
        for index in offset / file.chunk_size..=(end - 1) / file.chunk_size {
            let start = index * file.chunk_size;
            let from = offset.max(start) - start;
            let to = end.min(start + file.chunk_size) - start;
            let key = keys.get(&index).ok_or(Errno::EIO)?;
            parts.push((Some(key.clone()), from, to - from));
        }
    }
    Ok(Read::Chunks(parts, size))
}
fn proc(
    db: &Db,
    sid: Option<&str>,
    process: &Process,
    path: &str,
    offset: u64,
    count: u64,
) -> Result<Read> {
    let text = crate::procfs::read(db, sid, &process.cred, path)?;
    Ok(made(text.into_bytes(), offset, count))
}
/// pread(2) of what the kernel makes as it is read: `count` bytes of `bytes` from `offset`, and
/// its size.
fn made(bytes: Vec<u8>, offset: u64, count: u64) -> Read {
    let size = bytes.len() as u64;
    Read::Bytes(window(bytes, offset, count), size)
}
/// `count` bytes of `bytes` from `offset`, or fewer at its end.
fn window(bytes: Vec<u8>, offset: u64, count: u64) -> Vec<u8> {
    // Offsets and counts past what usize holds (wasm32's 32 bits) are past the end.
    let start = usize::try_from(offset).map_or(bytes.len(), |offset| offset.min(bytes.len()));
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let end = start.saturating_add(count).min(bytes.len());
    bytes[start..end].to_vec()
}

/// What the Worker reads by the token `token`, for the session `sid` reading it now: the
/// file's content, if the descriptor is still open, its session `sid`'s, and its account may
/// still read the file at a name it shows at; the descriptor is kept, as it is used.
/// A process's own descriptor answers its process alone (`caller`, from the request's process
/// token), with the process's snapshot credentials; an exec image is revalidated with the X
/// rule, not R: an x-only file runs, as Linux exec reveals the image.
pub fn by_token(
    db: &mut Db,
    sid: Option<&str>,
    _who: &Identity,
    token: &str,
    caller: Option<&crate::creds::Credential>,
) -> Result<(File, bool)> {
    let (of, found) = db.fd_by_token(token).ok_or(Errno::EBADF)?;
    if sid != Some(of.as_str()) {
        return Err(Errno::EBADF.into());
    }
    let (who, mask) = match &found.proc {
        Some(owner) => {
            // Its process's (and its line's), or its image's alone.
            let row = caller
                .filter(|credential| credential.owner() == *owner || credential.image() == *owner)
                .ok_or(Errno::EBADF)?;
            let mask = if found.exec {
                os_core::permissions::EXEC
            } else {
                os_core::permissions::READ
            };
            (row.identity(), mask)
        }
        // A page's descriptor is its pages' alone, as `owned` has it: not a process's.
        None if caller.is_some() => return Err(Errno::EBADF.into()),
        None => (acting(&found)?, os_core::permissions::READ),
    };
    let file = found
        .file
        .as_deref()
        .and_then(|file| db.file(file))
        .filter(File::complete)
        .ok_or(Errno::EBADF)?;
    let permitted = {
        let paths = db.showing(&file.id);
        if mask == os_core::permissions::EXEC {
            // The kernel's X rule, not Identity::allows: root too needs an x bit, so a chmod
            // from 0755 to 0644 revokes the image for root as it does for anyone else.
            paths.iter().any(|path| {
                kernel::namei(db, &who, path, true)
                    .ok()
                    .and_then(|name| name.node)
                    .is_some_and(|node| kernel::permission(&who, &node, mask))
            })
        } else {
            paths.iter().any(|path| db.access(&who, path, mask).is_ok())
        }
    };
    if !permitted {
        return Err(Errno::EACCES.into());
    }
    let now = auth::now();
    db.lease_fd(&of, found.fd, now);
    db.set_expiry("fd", &fd_key(&of, found.fd), now + IDLE);
    Ok((file, found.exec))
}

/// The most a file written in order may grow to.
fn most(file: &File) -> u64 {
    if file.recording() {
        RECORDING_MAX
    } else {
        MAX_FILE
    }
}

/// What pwrite(2) of chunk `index`, `length` bytes, through the descriptor `fd` of `sid`, is
/// written to: the R2 object for it, and the file's type. A file written whole takes each
/// chunk at its index, of its length; a recording, its next, whole or, last, short.
/// None means an authorized byte-device write: discard bytes without allocating an R2 object.
pub fn pwrite(
    db: &mut Db,
    sid: &str,
    who: &Identity,
    fd: u32,
    index: u64,
    length: u64,
    caller: Option<&str>,
) -> Result<Option<(String, String)>> {
    let found = db.fd(sid, fd).ok_or(Errno::EBADF)?;
    owned(&found, caller)?;
    if !found.writes() || found.flags & abi::O_PATH != 0 {
        return Err(Errno::EBADF.into());
    }
    if found.device.is_some()
        && let Some(device) = crate::dev::bytes(db, &found.path)
    {
        device.write()?;
        db.lease_fd(sid, fd, auth::now());
        return Ok(None);
    }
    let file = found
        .file
        .clone()
        .ok_or_else(|| Error::because(Errno::EBADF, ELSEWHERE))?;
    let who = &effective_acting(db, &found, who)?;
    let file = unfinished(db, &file)?;
    if file.sequential() {
        if index != file.chunk_count() || !file.size.is_multiple_of(file.chunk_size) {
            return Err(Error::because(
                Errno::EINVAL,
                "a file written in order takes its next chunk",
            ));
        }
        if length == 0 || length > file.chunk_size {
            return Err(Error::because(
                Errno::EINVAL,
                format!("a chunk is at most {} bytes", file.chunk_size),
            ));
        }
        if file.size + length > most(&file) {
            return Err(Errno::EFBIG.into());
        }
    } else {
        if index >= file.chunk_count() {
            return Err(Error::because(Errno::EINVAL, "chunk index is out of range"));
        }
        if length != file.chunk_len(index) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("chunk {index} must be {} bytes", file.chunk_len(index)),
            ));
        }
    }
    let (path, _) = writable(db, who, &file)?;
    db.lease_fd(sid, fd, auth::now());
    Ok(Some((scoped_chunk_key(db, &file.id, index), mime(&path).to_string())))
}

/// Record chunk `index`, written to the R2 object `key`, as part of the file `fd` writes. A
/// chunk is committed once: what readers have seen of it never changes, and an object written
/// for nothing goes to the garbage.
#[allow(clippy::too_many_arguments)]
pub fn written(
    db: &mut Db,
    sid: &str,
    who: &Identity,
    fd: u32,
    index: u64,
    key: &str,
    sha256: Option<&str>,
    length: u64,
    caller: Option<&str>,
) -> Result<Value> {
    let refused = |db: &mut Db, error: Error| {
        db.discard(key);
        Err(error)
    };
    let (found, file) = match descriptor(db, sid, fd, caller) {
        Ok(found) => found,
        Err(error) => return refused(db, error),
    };
    if !scoped_chunk_of(db, key, &file, index) || !found.writes() {
        return refused(db, Errno::EINVAL.into());
    }
    let who = match effective_acting(db, &found, who) {
        Ok(id) => id,
        Err(error) => return refused(db, error),
    };
    let file = match unfinished(db, &file) {
        Ok(file) => file,
        Err(error) => return refused(db, error),
    };
    if let Err(error) = writable(db, &who, &file) {
        return refused(db, error);
    }
    let now = auth::now();
    if file.sequential() {
        if index != file.chunk_count() || file.size + length > most(&file) {
            return refused(db, Errno::EINVAL.into());
        }
        db.add_chunk(&file.id, index, key, sha256, now);
        db.grow_file(&file.id, index * file.chunk_size + length, None);
        db.set_expiry("upload", &file.id, now + RECORDING_IDLE);
        return Ok(json!({ "committed": index }));
    }
    match db.committed_hash(&file.id, index) {
        // Sent again: the chunk committed first stays.
        Some(hash) if hash.is_none() || sha256.is_none() || hash.as_deref() == sha256 => {
            db.discard(key);
            Ok(json!({ "committed": index }))
        }
        Some(_) => refused(
            db,
            Error::because(
                Errno::EEXIST,
                format!("chunk {index} was already written with other content"),
            ),
        ),
        None => {
            db.add_chunk(&file.id, index, key, sha256, now);
            db.set_expiry("upload", &file.id, now + UPLOAD_TTL);
            Ok(json!({ "committed": index }))
        }
    }
}

#[cfg(all(test, unix))]
mod chunk_scope_tests {
    use super::*;

    #[test]
    fn secondary_sysroot_prefixes_chunk_keys_under_generation_subtree() {
        let mut db = Db::test_authority();
        let primary_key = scoped_chunk_key(&db, "file-1", 3);
        assert!(primary_key.starts_with("chunks/file-1/"));
        assert!(scoped_chunk_of(&db, &primary_key, "file-1", 3));

        let sr = "sr:acme:prod:uploads";
        let sr_gen = "a".repeat(32);
        db.set_meta("sysroot_id", sr);
        db.set_meta("sysroot_generation", &sr_gen);
        let sec_key = scoped_chunk_key(&db, "file-1", 3);
        assert!(sec_key.starts_with(&format!("vfs/{sr}/{sr_gen}/chunks/file-1/")));
        assert!(scoped_chunk_of(&db, &sec_key, "file-1", 3));
        assert!(!scoped_chunk_of(&db, &primary_key, "file-1", 3));
    }

    fn test_process(uid: u32) -> Process {
        Process {
            cred: Identity {
                id: uid,
                group: uid,
                groups: [uid].into_iter().collect(),
            },
            umask: 0o022,
        }
    }

    fn seed_complete_file(db: &mut Db, path: &str, uid: u32, mode: u16, size: u64) -> String {
        let now = auth::now();
        let fid = db.create_file(size, CHUNK_SIZE, None, uid, path, None, now);
        if size > 0 {
            let key = scoped_chunk_key(db, &fid, 0);
            db.add_chunk(&fid, 0, &key, Some(&os_image::digest(b"prior")), now);
        }
        db.finish_file(&fid);
        let node = Node::file(uid, uid, mode, fid.clone(), size);
        db.set_node(path, &node);
        fid
    }

    #[test]
    fn h2_read_only_grant_blocks_ficlone_and_close_publish_while_releasing_fd() {
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o777));
        let proc = test_process(1001);
        let sid = "sess-h2";
        let prior = seed_complete_file(&mut db, "/doc.txt", 1001, 0o644, 5);
        let src_id = seed_complete_file(&mut db, "/src.txt", 1001, 0o644, 5);

        // 1. Staged overwrite (`file.base.is_some()`, all chunks present): RO Close returns EROFS,
        //    releases descriptor, and keeps prior committed content intact.
        let opened: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/doc.txt".into(),
                    flags: abi::O_WRONLY | O_TRUNC,
                    mode: 0o644,
                    size: Some(4),
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let staged_file = db.fd(sid, opened.fd).unwrap().file.unwrap();
        let (key, _) = pwrite(&mut db, sid, &proc.cred, opened.fd, 0, 4, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, opened.fd, 0, &key, None, 4, None).unwrap();

        let err = call_in_namespace_with_access(
            &mut db,
            Some(sid),
            "",
            &proc,
            None,
            None,
            None,
            true,
            Call::Close {
                fd: abi::FdRef::Fd(opened.fd),
            },
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EROFS);
        assert!(db.fd(sid, opened.fd).is_none(), "RO close must release fd");
        assert_eq!(db.node("/doc.txt").unwrap().file.as_deref(), Some(prior.as_str()));
        assert!(!db.file(&staged_file).unwrap().complete());

        // 2. Growing file: RO Close returns EROFS, releases fd, and does NOT finalize.
        let growing: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/grow.txt".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: None,
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let grow_id = db.fd(sid, growing.fd).unwrap().file.unwrap();
        let err = call_in_namespace_with_access(
            &mut db,
            Some(sid),
            "",
            &proc,
            None,
            None,
            None,
            true,
            Call::Close {
                fd: abi::FdRef::Fd(growing.fd),
            },
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EROFS);
        assert!(db.fd(sid, growing.fd).is_none());
        assert!(!db.file(&grow_id).unwrap().complete());

        // 3. Recording file (`O_APPEND`): RO Close returns EROFS, releases fd, does NOT finalize.
        let rec: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/rec.webm".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT | O_APPEND,
                    mode: 0o644,
                    size: None,
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let rec_id = db.fd(sid, rec.fd).unwrap().file.unwrap();
        let err = call_in_namespace_with_access(
            &mut db,
            Some(sid),
            "",
            &proc,
            None,
            None,
            None,
            true,
            Call::Close {
                fd: abi::FdRef::Fd(rec.fd),
            },
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EROFS);
        assert!(db.fd(sid, rec.fd).is_none());
        assert!(db.file(&rec_id).unwrap().recording());

        // 4. `FICLONE` rejected with EROFS under read-only grant; prior destination unchanged.
        let rd: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/src.txt".into(),
                    flags: O_RDONLY,
                    mode: 0,
                    size: None,
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let dst: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/clone.txt".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: Some(5),
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let err = call_in_namespace_with_access(
            &mut db,
            Some(sid),
            "",
            &proc,
            None,
            None,
            None,
            true,
            Call::Ioctl {
                fd: abi::FdRef::Fd(dst.fd),
                request: FICLONE,
                arg: json!(rd.fd),
            },
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EROFS);
        assert_ne!(db.node("/clone.txt").unwrap().file.as_deref(), Some(src_id.as_str()));

        // 5. Read-only Close on a plain read descriptor succeeds cleanly.
        call_in_namespace_with_access(
            &mut db,
            Some(sid),
            "",
            &proc,
            None,
            None,
            None,
            true,
            Call::Close {
                fd: abi::FdRef::Fd(rd.fd),
            },
        )
        .unwrap();
        assert!(db.fd(sid, rd.fd).is_none());
    }

    #[test]
    fn h12_digest_only_growing_and_rdonly_trunc_preserve_prior_on_mismatch() {
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o777));
        let proc = test_process(1001);
        let reader = test_process(2002);
        let sid = "sess-h12";
        let prior = seed_complete_file(&mut db, "/cfg.json", 1001, 0o644, 12);
        let good_digest = os_image::digest(b"new-payload");
        let wrong_digest = os_image::digest(b"wrong-bytes");
        let empty_digest = os_image::digest(b"");

        // 1. Digest-only writer (`size: None`, `sha256: Some`) MUST NOT truncate immediately on open.
        let opened: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/cfg.json".into(),
                    flags: abi::O_WRONLY | O_TRUNC,
                    mode: 0o644,
                    size: None,
                    sha256: Some(good_digest.clone()),
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let node_mid = db.node("/cfg.json").unwrap();
        assert_eq!(node_mid.file.as_deref(), Some(prior.as_str()));
        assert_eq!(node_mid.size, 12);
        let staged_id = db.fd(sid, opened.fd).unwrap().file.unwrap();
        assert_eq!(
            db.file(&staged_id).unwrap().sha256.as_deref(),
            Some(good_digest.as_str())
        );

        // Write mismatched chunk -> live node still shows prior; Close rejects with EIO & keeps prior.
        let (key_bad, _) = pwrite(&mut db, sid, &proc.cred, opened.fd, 0, 11, None)
            .unwrap()
            .unwrap();
        written(
            &mut db,
            sid,
            &proc.cred,
            opened.fd,
            0,
            &key_bad,
            Some(&wrong_digest),
            11,
            None,
        )
        .unwrap();
        assert_eq!(db.node("/cfg.json").unwrap().file.as_deref(), Some(prior.as_str()));
        assert_eq!(db.node("/cfg.json").unwrap().size, 12);
        let err = call(
            &mut db,
            Some(sid),
            &proc,
            None,
            Call::Close {
                fd: abi::FdRef::Fd(opened.fd),
            },
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EIO);
        assert_eq!(db.node("/cfg.json").unwrap().file.as_deref(), Some(prior.as_str()));
        assert_eq!(db.node("/cfg.json").unwrap().size, 12);
        assert!(db.file(&staged_id).is_none(), "failed staged upload must be dropped");

        // 2. Unhashed chunk (`sha256: None`) on digest-only open also fails closed with EIO.
        let unhashed: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/cfg.json".into(),
                    flags: abi::O_WRONLY | O_TRUNC,
                    mode: 0o644,
                    size: None,
                    sha256: Some(good_digest.clone()),
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let (key_none, _) = pwrite(&mut db, sid, &proc.cred, unhashed.fd, 0, 11, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, unhashed.fd, 0, &key_none, None, 11, None).unwrap();
        let err = call(
            &mut db,
            Some(sid),
            &proc,
            None,
            Call::Close {
                fd: abi::FdRef::Fd(unhashed.fd),
            },
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::EIO);
        assert_eq!(db.node("/cfg.json").unwrap().file.as_deref(), Some(prior.as_str()));

        // 3. Matching chunk digest commits atomically on Close.
        let ok_open: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/cfg.json".into(),
                    flags: abi::O_WRONLY | O_TRUNC,
                    mode: 0o644,
                    size: None,
                    sha256: Some(good_digest.clone()),
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let ok_id = db.fd(sid, ok_open.fd).unwrap().file.unwrap();
        let (key_ok, _) = pwrite(&mut db, sid, &proc.cred, ok_open.fd, 0, 11, None)
            .unwrap()
            .unwrap();
        written(
            &mut db,
            sid,
            &proc.cred,
            ok_open.fd,
            0,
            &key_ok,
            Some(&good_digest),
            11,
            None,
        )
        .unwrap();
        let closed: Closed = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Close {
                    fd: abi::FdRef::Fd(ok_open.fd),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(closed.size, 11);
        assert_eq!(db.node("/cfg.json").unwrap().file.as_deref(), Some(ok_id.as_str()));
        assert_eq!(db.node("/cfg.json").unwrap().size, 11);

        // 4. `O_RDONLY | O_TRUNC`: enforces WRITE perm, version, size=0, and SHA-384("").
        assert_eq!(
            call(
                &mut db,
                Some(sid),
                &reader,
                None,
                Call::Open {
                    path: "/cfg.json".into(),
                    flags: O_RDONLY | O_TRUNC,
                    mode: 0,
                    size: None,
                    sha256: None,
                    version: None,
                },
            )
            .unwrap_err()
            .errno,
            Errno::EACCES
        );
        assert_eq!(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/cfg.json".into(),
                    flags: O_RDONLY | O_TRUNC,
                    mode: 0,
                    size: None,
                    sha256: Some(good_digest),
                    version: None,
                },
            )
            .unwrap_err()
            .errno,
            Errno::EIO
        );
        assert_eq!(db.node("/cfg.json").unwrap().file.as_deref(), Some(ok_id.as_str()));
        let ro_trunc: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/cfg.json".into(),
                    flags: O_RDONLY | O_TRUNC,
                    mode: 0,
                    size: Some(0),
                    sha256: Some(empty_digest),
                    version: Some(crate::db::etag(&ok_id)),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ro_trunc.size, 0);
        assert_eq!(db.node("/cfg.json").unwrap().size, 0);
        assert!(!db.fd(sid, ro_trunc.fd).unwrap().writes());
    }

    #[test]
    fn r5_h6_h7_digest_append_prefix_and_scoped_fd_epoch() {
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o777));
        let proc = test_process(1001);
        let sid = "sess-r5";
        let expected_sha = os_image::digest(b"hello-world");

        // H6a: `O_APPEND` combined with `sha256` or `size` is rejected with EINVAL.
        for (size, sha256) in [
            (None, Some(expected_sha.clone())),
            (Some(11), None),
            (Some(11), Some(expected_sha.clone())),
        ] {
            let err = call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/rec.bin".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT | abi::O_APPEND,
                    mode: 0o644,
                    size,
                    sha256,
                    version: None,
                },
            )
            .unwrap_err();
            assert_eq!(err.errno, Errno::EINVAL);
        }

        // H6b: Incomplete digest-verified create withholds unverified prefix via `db.readable()`.
        let opened: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/new.bin".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: None,
                    sha256: Some(expected_sha.clone()),
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let fid = db.fd(sid, opened.fd).unwrap().file.unwrap();
        let (key, _) = pwrite(&mut db, sid, &proc.cred, opened.fd, 0, 11, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, opened.fd, 0, &key, Some(&expected_sha), 11, None).unwrap();
        let mid_file = db.file(&fid).unwrap();
        assert!(!mid_file.complete());
        assert_eq!(db.readable(&mid_file), 0, "unverified prefix must stay withheld before close");

        // H6c: Legacy pre-existing digest-bound recording is cancelled on `finish_recording` & `close`.
        db.run(
            "UPDATE files SET state = 'recording' WHERE id = ?",
            vec![crate::db::text(&fid)],
        );
        let rec_file = db.file(&fid).unwrap();
        assert!(rec_file.recording() && rec_file.sha256.is_some());
        let close_err = call(
            &mut db,
            Some(sid),
            &proc,
            None,
            Call::Close {
                fd: abi::FdRef::Fd(opened.fd),
            },
        )
        .unwrap_err();
        assert_eq!(close_err.errno, Errno::EIO);
        assert!(db.file(&fid).is_none(), "digest-bound recording must be cancelled on close");
        assert!(db.node("/new.bin").is_none());

        // `api::finish_recording` also refuses to publish any digest-bound recording.
        let opened2: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &proc,
                None,
                Call::Open {
                    path: "/rec2.bin".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: None,
                    sha256: Some(expected_sha),
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let fid2 = db.fd(sid, opened2.fd).unwrap().file.unwrap();
        db.run(
            "UPDATE files SET state = 'recording', size = 5 WHERE id = ?",
            vec![crate::db::text(&fid2)],
        );
        let f2 = db.file(&fid2).unwrap();
        crate::api::finish_recording(&mut db, &f2);
        assert!(db.file(&fid2).is_none());

        // H7: `fd_epoch` is strictly domain-separated by `(sysroot_id, sysroot_claim_generation, sid)`.
        let ep_primary = compute_epoch_for_db(&db, sid);
        let ep_sr_a1 = compute_epoch(sid, Some("sr:a:default:x"), Some(1));
        let ep_sr_a2 = compute_epoch(sid, Some("sr:a:default:x"), Some(2));
        let ep_sr_b1 = compute_epoch(sid, Some("sr:b:default:y"), Some(1));
        assert_ne!(ep_primary, ep_sr_a1);
        assert_ne!(ep_sr_a1, ep_sr_a2);
        assert_ne!(ep_sr_a1, ep_sr_b1);
        assert!(check_epoch_for_db(&db, Some(sid), &ep_primary).is_ok());
        assert_eq!(
            check_epoch_for_db(&db, Some(sid), &ep_sr_a1).unwrap_err().errno,
            Errno::EBADF
        );
        db.set_meta("sysroot_id", "sr:a:default:x");
        db.set_meta("sysroot_claim_generation", "2");
        assert_eq!(compute_epoch_for_db(&db, sid), ep_sr_a2);
        assert!(check_epoch_for_db(&db, Some(sid), &ep_sr_a2).is_ok());
        assert_eq!(
            check_epoch_for_db(&db, Some(sid), &ep_sr_a1).unwrap_err().errno,
            Errno::EBADF
        );
        assert_eq!(
            check_epoch_for_db(&db, Some(sid), &ep_primary).unwrap_err().errno,
            Errno::EBADF
        );
    }

    #[test]
    fn r6_h5_fixed_size_digest_close_requires_whole_file_verification() {
        let mut db = Db::test_authority();
        db.set_node("/", &Node::directory(0, 0, 0o777));
        let proc = test_process(1001);
        let sid = "sess-r6-h5";
        let expected_sha = os_image::digest(b"whole-file-payload");
        let chunk_sz = CHUNK_SIZE;
        let total_size = chunk_sz + 12;

        // 1. Open fixed-size 2-chunk digest upload; commit only chunk 0 -> plan is None (resumable EIO).
        let open_fixed = |db: &mut Db, path: &str, flags: u32| -> Opened {
            serde_json::from_value(
                call(
                    db,
                    Some(sid),
                    &proc,
                    None,
                    Call::Open {
                        path: path.into(),
                        flags,
                        mode: 0o644,
                        size: Some(total_size),
                        sha256: Some(expected_sha.clone()),
                        version: None,
                    },
                )
                .unwrap(),
            )
            .unwrap()
        };
        let o1 = open_fixed(&mut db, "/big.bin", abi::O_WRONLY | abi::O_CREAT);
        let fid = db.fd(sid, o1.fd).unwrap().file.unwrap();
        let (k0, _) = pwrite(&mut db, sid, &proc.cred, o1.fd, 0, chunk_sz, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, o1.fd, 0, &k0, None, chunk_sz, None).unwrap();
        assert!(fixed_digest_close_plan(&mut db, sid, &proc.cred, o1.fd, None, false).is_none());
        assert_eq!(
            close_with_verified_digest(&mut db, sid, &proc.cred, o1.fd, None, false, None)
                .unwrap_err()
                .errno,
            Errno::EIO
        );
        // Partial upload remains resumable with chunk 0 intact.
        let o2 = open_fixed(&mut db, "/big.bin", abi::O_WRONLY | abi::O_CREAT);
        assert!(o2.resumed);
        let (k1, _) = pwrite(&mut db, sid, &proc.cred, o2.fd, 1, 12, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, o2.fd, 1, &k1, None, 12, None).unwrap();

        let plan =
            fixed_digest_close_plan(&mut db, sid, &proc.cred, o2.fd, None, false).expect("plan ready");
        assert_eq!(plan.file_id, fid);
        assert_eq!(plan.expected_size, total_size);
        assert_eq!(
            plan.chunks,
            vec![(0, k0.clone(), chunk_sz), (1, k1.clone(), 12)]
        );
        // Read-only grant yields None.
        assert!(fixed_digest_close_plan(&mut db, sid, &proc.cred, o2.fd, None, true).is_none());

        // Closing WITHOUT R2 verification proof fails closed (EIO) and does NOT mark complete.
        assert_eq!(
            close_with_verified_digest(&mut db, sid, &proc.cred, o2.fd, None, false, None)
                .unwrap_err()
                .errno,
            Errno::EIO
        );
        assert!(!db.file(&fid).unwrap().complete());

        // Stale proof (different chunk key) fails closed without marking complete.
        let o3 = open_fixed(&mut db, "/big.bin", abi::O_WRONLY | abi::O_CREAT);
        let stale_proof = VerifiedFixedDigest {
            file_id: fid.clone(),
            expected_sha: expected_sha.clone(),
            chunks: vec![(0, "wrong-key".into()), (1, k1.clone())],
            matched: true,
        };
        assert_eq!(
            close_with_verified_digest(
                &mut db,
                sid,
                &proc.cred,
                o3.fd,
                None,
                false,
                Some(&stale_proof),
            )
            .unwrap_err()
            .errno,
            Errno::EIO
        );
        assert!(!db.file(&fid).unwrap().complete());

        // Mismatched whole-file digest (`matched: false`) cancels file + unlinks node -> EIO.
        let o4 = open_fixed(&mut db, "/big.bin", abi::O_WRONLY | abi::O_CREAT);
        let bad_proof = VerifiedFixedDigest {
            file_id: fid.clone(),
            expected_sha: expected_sha.clone(),
            chunks: vec![(0, k0.clone()), (1, k1.clone())],
            matched: false,
        };
        assert_eq!(
            close_with_verified_digest(
                &mut db,
                sid,
                &proc.cred,
                o4.fd,
                None,
                false,
                Some(&bad_proof),
            )
            .unwrap_err()
            .errno,
            Errno::EIO
        );
        assert!(db.file(&fid).is_none());
        assert!(db.node("/big.bin").is_none());

        // Overwrite (`O_TRUNC` with `file.base`) failing verification preserves prior live file;
        // passing verification (`matched: true`) publishes complete file.
        let prior = seed_complete_file(&mut db, "/live.bin", 1001, 0o644, 7);
        let rep_bad = open_fixed(&mut db, "/live.bin", abi::O_WRONLY | O_TRUNC);
        let rep_bad_fid = db.fd(sid, rep_bad.fd).unwrap().file.unwrap();
        let (rk0, _) = pwrite(&mut db, sid, &proc.cred, rep_bad.fd, 0, chunk_sz, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, rep_bad.fd, 0, &rk0, None, chunk_sz, None).unwrap();
        let (rk1, _) = pwrite(&mut db, sid, &proc.cred, rep_bad.fd, 1, 12, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, rep_bad.fd, 1, &rk1, None, 12, None).unwrap();
        let rep_bad_proof = VerifiedFixedDigest {
            file_id: rep_bad_fid.clone(),
            expected_sha: expected_sha.clone(),
            chunks: vec![(0, rk0), (1, rk1)],
            matched: false,
        };
        assert_eq!(
            close_with_verified_digest(
                &mut db,
                sid,
                &proc.cred,
                rep_bad.fd,
                None,
                false,
                Some(&rep_bad_proof),
            )
            .unwrap_err()
            .errno,
            Errno::EIO
        );
        assert_eq!(db.node("/live.bin").unwrap().file.as_deref(), Some(prior.as_str()));

        let rep_ok = open_fixed(&mut db, "/live.bin", abi::O_WRONLY | O_TRUNC);
        let rep_ok_fid = db.fd(sid, rep_ok.fd).unwrap().file.unwrap();
        let (ok0, _) = pwrite(&mut db, sid, &proc.cred, rep_ok.fd, 0, chunk_sz, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, rep_ok.fd, 0, &ok0, None, chunk_sz, None).unwrap();
        let (ok1, _) = pwrite(&mut db, sid, &proc.cred, rep_ok.fd, 1, 12, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &proc.cred, rep_ok.fd, 1, &ok1, None, 12, None).unwrap();
        let ok_proof = VerifiedFixedDigest {
            file_id: rep_ok_fid.clone(),
            expected_sha,
            chunks: vec![(0, ok0), (1, ok1)],
            matched: true,
        };
        let done = close_with_verified_digest(
            &mut db,
            sid,
            &proc.cred,
            rep_ok.fd,
            None,
            false,
            Some(&ok_proof),
        )
        .unwrap();
        assert_eq!(done.size, total_size);
        assert!(db.file(&rep_ok_fid).unwrap().complete());
        assert_eq!(db.node("/live.bin").unwrap().file.as_deref(), Some(rep_ok_fid.as_str()));
    }

    #[test]
    fn r7_h1_m2_secondary_open_fd_uses_live_who_and_rdonly_creat_checks_constraints() {
        let mut db = Db::test_authority();
        db.set_meta("sysroot_id", "sr:acme:prod:shared");
        db.set_meta("sysroot_generation", "abcdef0123456789abcdef0123456789");
        db.set_node("/", &Node::directory(0, 0, 0o755));
        db.set_node("/root-only", &Node::directory(0, 0, 0o700));
        db.set_node("/ops-only", &Node::directory(0, 3001, 0o770));
        db.set_node("/pub", &Node::directory(0, 0, 0o777));
        let sid = "sess-r7";

        // 1. Secondary fd opened as `uid=0` (`posix_root`) loses write/commit/close once downgraded
        //    to `uid=1001` or squashed to `uid=65534`.
        let root_proc = test_process(0);
        let dropped_cred = Identity {
            id: 1001,
            group: 1001,
            groups: [1001].into_iter().collect(),
        };
        let squashed_cred = Identity {
            id: 65534,
            group: 65534,
            groups: [65534].into_iter().collect(),
        };
        let r_open: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &root_proc,
                None,
                Call::Open {
                    path: "/root-only/out.bin".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT,
                    mode: 0o600,
                    size: Some(10),
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let (rk0, _) = pwrite(&mut db, sid, &root_proc.cred, r_open.fd, 0, 10, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            pwrite(&mut db, sid, &dropped_cred, r_open.fd, 0, 10, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            pwrite(&mut db, sid, &squashed_cred, r_open.fd, 0, 10, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            written(&mut db, sid, &dropped_cred, r_open.fd, 0, &rk0, None, 10, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            close_with_verified_digest(&mut db, sid, &dropped_cred, r_open.fd, None, false, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // 2. Secondary fd opened with org group `3001` loses pwrite/written/close once `3001` is removed.
        let ops_proc = Process {
            cred: Identity {
                id: 1001,
                group: 1001,
                groups: [1001, 3001].into_iter().collect(),
            },
            umask: 0o022,
        };
        let g_open: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &ops_proc,
                None,
                Call::Open {
                    path: "/ops-only/part.bin".into(),
                    flags: abi::O_WRONLY | abi::O_CREAT,
                    mode: 0o660,
                    size: Some(CHUNK_SIZE + 5),
                    sha256: None,
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        let (gk0, _) = pwrite(&mut db, sid, &ops_proc.cred, g_open.fd, 0, CHUNK_SIZE, None)
            .unwrap()
            .unwrap();
        written(&mut db, sid, &ops_proc.cred, g_open.fd, 0, &gk0, None, CHUNK_SIZE, None).unwrap();
        let (gk1, _) = pwrite(&mut db, sid, &ops_proc.cred, g_open.fd, 1, 5, None)
            .unwrap()
            .unwrap();
        // Group 3001 revoked -> pwrite, written, and close all fail with EACCES.
        assert_eq!(
            pwrite(&mut db, sid, &dropped_cred, g_open.fd, 1, 5, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            written(&mut db, sid, &dropped_cred, g_open.fd, 1, &gk1, None, 5, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // Non-root descriptor must NOT escalate even if live `who` later becomes `uid=0`.
        let g_fd = db.fd(sid, g_open.fd).unwrap();
        let eff_no_esc = effective_acting(&db, &g_fd, &root_proc.cred).unwrap();
        assert_eq!(eff_no_esc.id, 1001);
        assert_eq!(
            close_with_verified_digest(&mut db, sid, &dropped_cred, g_open.fd, None, false, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // 3. M2: `O_RDONLY | O_CREAT` enforces size=0, SHA-384(""), and version=None before creating node.
        let user_proc = test_process(1001);
        let bad_sha = os_image::digest(b"non-empty");
        let empty_sha = os_image::digest(b"");
        assert_eq!(
            call(
                &mut db,
                Some(sid),
                &user_proc,
                None,
                Call::Open {
                    path: "/pub/ro-bad-sz".into(),
                    flags: O_RDONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: Some(5),
                    sha256: None,
                    version: None,
                },
            )
            .unwrap_err()
            .errno,
            Errno::EIO
        );
        assert!(db.node("/pub/ro-bad-sz").is_none());
        assert_eq!(
            call(
                &mut db,
                Some(sid),
                &user_proc,
                None,
                Call::Open {
                    path: "/pub/ro-bad-sha".into(),
                    flags: O_RDONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: None,
                    sha256: Some(bad_sha),
                    version: None,
                },
            )
            .unwrap_err()
            .errno,
            Errno::EIO
        );
        assert!(db.node("/pub/ro-bad-sha").is_none());
        assert_eq!(
            call(
                &mut db,
                Some(sid),
                &user_proc,
                None,
                Call::Open {
                    path: "/pub/ro-bad-ver".into(),
                    flags: O_RDONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: Some(0),
                    sha256: Some(empty_sha.clone()),
                    version: Some("v1".into()),
                },
            )
            .unwrap_err()
            .errno,
            Errno::ESTALE
        );
        assert!(db.node("/pub/ro-bad-ver").is_none());
        let ro_ok: Opened = serde_json::from_value(
            call(
                &mut db,
                Some(sid),
                &user_proc,
                None,
                Call::Open {
                    path: "/pub/ro-ok".into(),
                    flags: O_RDONLY | abi::O_CREAT,
                    mode: 0o644,
                    size: Some(0),
                    sha256: Some(empty_sha),
                    version: None,
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ro_ok.size, 0);
        assert_eq!(db.node("/pub/ro-ok").unwrap().size, 0);
    }
}
