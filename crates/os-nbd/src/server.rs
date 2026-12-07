//! Bounded NBD Fixed Newstyle Unix-socket server backed by a `LocalSet` `RawBlockVolume` actor.

use crate::proto::{
    DEFAULT_HANDSHAKE_TIMEOUT, MAX_HANDSHAKE_OPTIONS, MAX_NBD_IO_BYTES, MAX_OPTION_LEN,
    NBD_CMD_DISC, NBD_CMD_FLAG_FUA, NBD_CMD_FLAG_NO_HOLE, NBD_CMD_FLUSH, NBD_CMD_READ,
    NBD_CMD_TRIM, NBD_CMD_WRITE, NBD_CMD_WRITE_ZEROES, NBD_EINVAL, NBD_EIO, NBD_ENOSPC,
    NBD_EOVERFLOW, NBD_EPERM, NBD_FLAG_C_FIXED_NEWSTYLE, NBD_FLAG_C_NO_ZEROES,
    NBD_FLAG_FIXED_NEWSTYLE, NBD_FLAG_HAS_FLAGS, NBD_FLAG_NO_ZEROES, NBD_FLAG_READ_ONLY,
    NBD_FLAG_SEND_FLUSH, NBD_FLAG_SEND_FUA, NBD_FLAG_SEND_TRIM, NBD_FLAG_SEND_WRITE_ZEROES,
    NBD_OK, NBD_OPT_ABORT, NBD_OPT_EXPORT_NAME, NBD_OPT_GO, NBD_OPT_INFO, NBD_OPT_LIST,
    NBD_REP_ACK, NBD_REP_ERR_INVALID, NBD_REP_ERR_UNKNOWN, NBD_REP_ERR_UNSUP, NBD_REP_INFO,
    NBD_REP_SERVER, encode_info_block_size, encode_info_export, encode_info_name,
    errno_to_nbd_error, read_client_option, read_request_with_header_timeout,
    write_newstyle_greeting, write_option_reply,
};
use abi::Errno;
use abi::fs::Timespec;
use cowtree::{HeadStore, PackStore, VolumeId};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::raw_lba::{RawBlockConfig, RawBlockOpenMode, RawBlockVolume};
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot, watch};

/// Configuration for an NBD export.
#[derive(Clone, Debug)]
pub struct NbdExportConfig {
    pub export_name: String,
    pub handshake_timeout: Duration,
    pub max_io_bytes: u32,
    /// Wave E encryption policy enforced before opening the underlying raw block volume.
    pub encryption_policy: crate::volume_crypto::VolumeMountEncryptionPolicy,
}

impl NbdExportConfig {
    pub fn new(export_name: impl Into<String>) -> Self {
        Self {
            export_name: export_name.into(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_io_bytes: MAX_NBD_IO_BYTES,
            encryption_policy: crate::volume_crypto::VolumeMountEncryptionPolicy::default(),
        }
    }

    pub fn with_encryption_policy(
        mut self,
        policy: crate::volume_crypto::VolumeMountEncryptionPolicy,
    ) -> Self {
        self.encryption_policy = policy;
        self
    }

    pub fn with_public_unencrypted_ro(mut self, allow: bool) -> Self {
        self.encryption_policy.allow_public_unencrypted_ro = allow;
        self
    }
}

/// Validate a Unix socket bind path: reject `..`, reject symlinked parent directories, and reject
/// replacing an existing non-socket or symlink path.
pub fn validate_safe_unix_socket_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty NBD socket path",
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NBD socket path must not contain '..'",
            ));
        }
    }
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "NBD socket path has no parent")
    })?;
    if !parent.as_os_str().is_empty() {
        let mut cur = PathBuf::new();
        for comp in parent.components() {
            cur.push(comp);
            if matches!(comp, Component::RootDir) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink parent component {}", cur.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("parent component is not a directory: {}", cur.display()),
                ));
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_socket())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to unlink existing non-socket or symlink path",
        ));
    }
    Ok(())
}

/// Ensure a private `0o700` runtime directory under `/tmp` owned by the current effective UID.
pub fn ensure_private_runtime_dir(prefix: &str) -> io::Result<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    let dir = PathBuf::from("/tmp").join(format!("{prefix}-{uid}"));
    let cdir = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in runtime dir"))?;
    let rc = unsafe { libc::mkdir(cdir.as_ptr(), 0o700) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    let meta = std::fs::symlink_metadata(&dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-directory runtime dir {}", dir.display()),
        ));
    }
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("runtime dir {} not owned by current uid", dir.display()),
        ));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn socket_identity(path: &Path) -> io::Result<Option<(u64, u64)>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => Ok(Some((m.dev(), m.ino()))),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected socket",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub struct SocketOwner {
    path: PathBuf,
    _lock: std::fs::File,
    identity: Option<(u64, u64)>,
}

impl SocketOwner {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        validate_safe_unix_socket_path(path)?;
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        // Leave the sidecar in place so every generation locks the same inode.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(lock_path)?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid socket lock file",
            ));
        }
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::AddrInUse, "socket already owned")
            }
            std::fs::TryLockError::Error(e) => e,
        })?;
        Ok(Self {
            path: path.into(),
            _lock: lock,
            identity: socket_identity(path)?,
        })
    }

    pub fn remove_if_owned(&mut self) -> io::Result<()> {
        if self.identity.is_some() {
            match socket_identity(&self.path)? {
                None => {}
                current if current == self.identity => std::fs::remove_file(&self.path)?,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "socket inode changed",
                    ));
                }
            }
            self.identity = None;
        }
        Ok(())
    }
}

pub struct OwnedUnixListener {
    listener: UnixListener,
    owner: SocketOwner,
}

impl std::ops::Deref for OwnedUnixListener {
    type Target = UnixListener;
    fn deref(&self) -> &UnixListener {
        &self.listener
    }
}

impl Drop for OwnedUnixListener {
    fn drop(&mut self) {
        let _ = self.owner.remove_if_owned();
    }
}

pub fn bind_unix_socket_0600(path: &Path) -> io::Result<OwnedUnixListener> {
    static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut owner = SocketOwner::acquire(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent.join(format!(".n{}-{seq}", std::process::id()));
    let stage_sock = stage_dir.join("s");
    let listener = if stage_sock.as_os_str().len() < 104 {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
        let bind = (|| -> io::Result<UnixListener> {
            let listener = UnixListener::bind(&stage_sock)?;
            std::fs::set_permissions(&stage_sock, std::fs::Permissions::from_mode(0o600))?;
            let identity = socket_identity(&stage_sock)?;
            owner.remove_if_owned()?;
            std::fs::hard_link(&stage_sock, path)?;
            owner.identity = identity;
            Ok(listener)
        })();
        let _ = std::fs::remove_file(stage_sock);
        let _ = std::fs::remove_dir(stage_dir);
        bind?
    } else {
        let m = std::fs::symlink_metadata(parent)?;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "long socket path requires private parent",
            ));
        }
        owner.remove_if_owned()?;
        let listener = UnixListener::bind(path)?;
        owner.identity = socket_identity(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        listener
    };
    Ok(OwnedUnixListener { listener, owner })
}

const MAX_CONNECTIONS: usize = 16;
const MAX_QUEUED_BYTES: usize = 2 * MAX_NBD_IO_BYTES as usize;
const QUEUE_DEPTH: usize = 8;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

async fn io_deadline<T>(
    duration: Duration,
    io: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(duration, io)
        .await
        .map_err(io::Error::from)?
}

async fn write_simple_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    error: u32,
    handle: u64,
    data: Option<&[u8]>,
) -> io::Result<()> {
    io_deadline(
        IO_TIMEOUT,
        crate::proto::write_simple_reply(stream, error, handle, data),
    )
    .await
}

enum ActorCmd {
    Read {
        offset: u64,
        len: usize,
        reply: oneshot::Sender<Result<Vec<u8>, Errno>>,
    },
    Write {
        offset: u64,
        data: Vec<u8>,
        _budget: tokio::sync::OwnedSemaphorePermit,
        fua: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Flush {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Trim {
        offset: u64,
        len: u64,
        fua: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    WriteZeroes {
        offset: u64,
        len: u64,
        fua: bool,
        no_hole: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    MarkFenced,
    Shutdown {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
}

/// Thread-safe handle communicating with the `LocalSet` [`RawBlockVolume`] actor.
#[derive(Clone)]
pub struct NbdVolumeActorHandle {
    tx: mpsc::Sender<ActorCmd>,
    write_budget: Arc<tokio::sync::Semaphore>,
    size_bytes: u64,
    block_size: u32,
    read_only: bool,
    fenced: Arc<AtomicBool>,
}

impl NbdVolumeActorHandle {
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::SeqCst)
    }

    pub fn mark_fenced(&self) {
        self.fenced.store(true, Ordering::SeqCst);
        let _ = self.tx.try_send(ActorCmd::MarkFenced);
    }

    pub async fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
        if len > MAX_NBD_IO_BYTES as usize {
            return Err(Errno::E2BIG);
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::Read { offset, len, reply })
            .await
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    pub async fn write(&self, offset: u64, data: Vec<u8>, fua: bool) -> Result<(), Errno> {
        if data.len() > MAX_NBD_IO_BYTES as usize {
            return Err(Errno::E2BIG);
        }
        let budget = self
            .write_budget
            .clone()
            .acquire_many_owned(data.len() as u32)
            .await
            .map_err(|_| Errno::EIO)?;
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::Write {
                offset,
                data,
                _budget: budget,
                fua,
                reply,
            })
            .await
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    pub async fn flush(&self) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::Flush { reply })
            .await
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    pub async fn trim(&self, offset: u64, len: u64, fua: bool) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::Trim {
                offset,
                len,
                fua,
                reply,
            })
            .await
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    pub async fn write_zeroes(&self, offset: u64, len: u64, fua: bool) -> Result<(), Errno> {
        self.write_zeroes_with_flags(offset, len, fua, false).await
    }

    pub async fn write_zeroes_with_flags(
        &self,
        offset: u64,
        len: u64,
        fua: bool,
        no_hole: bool,
    ) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::WriteZeroes {
                offset,
                len,
                fua,
                no_hole,
                reply,
            })
            .await
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    pub async fn shutdown(&self) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(ActorCmd::Shutdown { reply }).await.is_err() {
            return Err(Errno::EIO);
        }
        rx.await.unwrap_or(Err(Errno::EIO))
    }
}

/// Optional callback fired whenever the NBD raw-block actor detects fencing (`ESTALE`).
pub type OnFencedCallback = Arc<dyn Fn() + Send + Sync>;

/// Optional thread-safe lease/fence validator checked before every mutating NBD operation.
pub type FenceValidator = Arc<dyn Fn() -> Result<(), Errno> + Send + Sync>;

/// Spawn a `!Send` [`RawBlockVolume`] actor onto the active `tokio::task::LocalSet`.
pub fn spawn_raw_volume_actor_on_local<H: HeadStore + 'static, P: PackStore + 'static>(
    vol: Rc<RawBlockVolume<H, P>>,
) -> NbdVolumeActorHandle {
    spawn_raw_volume_actor_on_local_with_validator(vol, None, None, None)
}

/// Spawn a `!Send` [`RawBlockVolume`] actor onto the active `tokio::task::LocalSet`, propagating
/// CAS/validator `ESTALE` fencing back to `external_fence_flag` and `on_fenced`.
pub fn spawn_raw_volume_actor_on_local_with_fence<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    vol: Rc<RawBlockVolume<H, P>>,
    external_fence_flag: Option<Arc<AtomicBool>>,
    on_fenced: Option<OnFencedCallback>,
) -> NbdVolumeActorHandle {
    spawn_raw_volume_actor_on_local_with_validator(vol, external_fence_flag, on_fenced, None)
}

/// Spawn a `!Send` [`RawBlockVolume`] actor onto the active `tokio::task::LocalSet`, enforcing an
/// authoritative `fence_validator` (e.g. monotonic lease deadline) prior to every mutation.
pub fn spawn_raw_volume_actor_on_local_with_validator<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    vol: Rc<RawBlockVolume<H, P>>,
    external_fence_flag: Option<Arc<AtomicBool>>,
    on_fenced: Option<OnFencedCallback>,
    fence_validator: Option<FenceValidator>,
) -> NbdVolumeActorHandle {
    let info = vol.info();
    let fenced = Arc::new(AtomicBool::new(info.fenced));
    let fenced_actor = Arc::clone(&fenced);
    let (tx, mut rx) = mpsc::channel::<ActorCmd>(QUEUE_DEPTH);

    tokio::task::spawn_local(async move {
        let trip_fence = || {
            fenced_actor.store(true, Ordering::SeqCst);
            if let Some(ref ext) = external_fence_flag {
                ext.store(true, Ordering::SeqCst);
            }
            if let Some(ref cb) = on_fenced {
                cb();
            }
        };
        let check_write_fence = || -> Result<(), Errno> {
            if fenced_actor.load(Ordering::SeqCst)
                || external_fence_flag
                    .as_ref()
                    .is_some_and(|ext| ext.load(Ordering::SeqCst))
            {
                vol.mark_fenced();
                trip_fence();
                return Err(Errno::ESTALE);
            }
            if let Some(ref validator) = fence_validator
                && let Err(e) = validator()
            {
                if e == Errno::ESTALE {
                    vol.mark_fenced();
                    trip_fence();
                }
                return Err(e);
            }
            Ok(())
        };
        while let Some(cmd) = rx.recv().await {
            if fenced_actor.load(Ordering::SeqCst) {
                vol.mark_fenced();
            }
            match cmd {
                ActorCmd::Read { offset, len, reply } => {
                    let mut buf = vec![0u8; len];
                    let res = vol.read_at(offset, &mut buf).await.map(|n| {
                        buf.truncate(n);
                        buf
                    });
                    let _ = reply.send(res);
                }
                ActorCmd::Write {
                    offset,
                    data,
                    _budget,
                    fua,
                    reply,
                } => {
                    let mut res = check_write_fence();
                    if res.is_ok() {
                        res = vol.write_at(offset, &data).await.map(|_| ());
                    }
                    if res.is_ok() && fua {
                        res = check_write_fence();
                        if res.is_ok() {
                            res = vol.flush().await.map(|_| ());
                        }
                    }
                    if res == Err(Errno::ESTALE) || vol.fencing_state().fenced {
                        trip_fence();
                    }
                    let _ = reply.send(res);
                }
                ActorCmd::Flush { reply } => {
                    let res = match check_write_fence() {
                        Ok(()) => vol.flush().await.map(|_| ()),
                        Err(e) => Err(e),
                    };
                    if res == Err(Errno::ESTALE) || vol.fencing_state().fenced {
                        trip_fence();
                    }
                    let _ = reply.send(res);
                }
                ActorCmd::Trim {
                    offset,
                    len,
                    fua,
                    reply,
                } => {
                    let mut res = check_write_fence();
                    if res.is_ok() {
                        res = vol.trim(offset, len).await;
                    }
                    if res.is_ok() && fua {
                        res = check_write_fence();
                        if res.is_ok() {
                            res = vol.flush().await.map(|_| ());
                        }
                    }
                    if res == Err(Errno::ESTALE) || vol.fencing_state().fenced {
                        trip_fence();
                    }
                    let _ = reply.send(res);
                }
                ActorCmd::WriteZeroes {
                    offset,
                    len,
                    fua,
                    no_hole,
                    reply,
                } => {
                    let mut res = check_write_fence();
                    if res.is_ok() {
                        if no_hole {
                            // Full provisioning requested (`NBD_CMD_FLAG_NO_HOLE`): write explicit
                            // allocated zero bytes instead of punching sparse holes.
                            const ZERO_CHUNK: usize = 64 * 1024;
                            let zeros = vec![0u8; ZERO_CHUNK.min(len as usize)];
                            let mut cur = offset;
                            let mut remaining = len;
                            while remaining > 0 {
                                let step = (remaining as usize).min(zeros.len());
                                res = check_write_fence();
                                if res.is_err() {
                                    break;
                                }
                                res = vol.write_at(cur, &zeros[..step]).await.map(|_| ());
                                if res.is_err() {
                                    break;
                                }
                                cur = cur.saturating_add(step as u64);
                                remaining -= step as u64;
                            }
                        } else {
                            res = vol.write_zeroes(offset, len).await;
                        }
                    }
                    if res.is_ok() && fua {
                        res = check_write_fence();
                        if res.is_ok() {
                            res = vol.flush().await.map(|_| ());
                        }
                    }
                    if res == Err(Errno::ESTALE) || vol.fencing_state().fenced {
                        trip_fence();
                    }
                    let _ = reply.send(res);
                }
                ActorCmd::MarkFenced => {
                    vol.mark_fenced();
                    trip_fence();
                }
                ActorCmd::Shutdown { reply } => {
                    let res = vol.close_clean().await;
                    if res == Err(Errno::ESTALE) || vol.fencing_state().fenced {
                        trip_fence();
                    }
                    let _ = reply.send(res);
                    return;
                }
            }
        }
        let res = vol.close_clean().await;
        if res == Err(Errno::ESTALE) || vol.fencing_state().fenced {
            trip_fence();
        }
    });

    NbdVolumeActorHandle {
        tx,
        write_budget: Arc::new(tokio::sync::Semaphore::new(MAX_QUEUED_BYTES)),
        size_bytes: info.size_bytes,
        block_size: info.block_size,
        read_only: info.read_only,
        fenced,
    }
}

/// Live NBD Unix-socket server handle; automatically signals shutdown and unlinks the socket on drop.
pub struct NbdServerHandle {
    socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    actor: NbdVolumeActorHandle,
    thread: Option<std::thread::JoinHandle<()>>,
    stopped: AtomicBool,
    closed: Option<oneshot::Receiver<Result<(), Errno>>>,
}

impl NbdServerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn actor(&self) -> &NbdVolumeActorHandle {
        &self.actor
    }

    pub fn is_fenced(&self) -> bool {
        self.actor.is_fenced()
    }

    pub fn mark_fenced(&self) {
        self.actor.mark_fenced();
    }

    /// Start an NBD Unix-socket server on a dedicated OS thread with its own single-threaded Tokio
    /// `LocalSet` owning a native SQLite+packs [`RawBlockVolume`].
    pub fn start_unix_native(
        socket_path: PathBuf,
        store_dir: PathBuf,
        volume_id: VolumeId,
        config: NbdExportConfig,
        mode: RawBlockOpenMode,
        external_fence_flag: Option<Arc<AtomicBool>>,
    ) -> io::Result<Self> {
        Self::start_unix_native_with_on_fenced(
            socket_path,
            store_dir,
            volume_id,
            config,
            mode,
            external_fence_flag,
            None,
        )
    }

    /// Start an NBD Unix-socket server with an optional `on_fenced` callback fired whenever the
    /// underlying [`RawBlockVolume`] trips sticky `ESTALE` fencing.
    pub fn start_unix_native_with_on_fenced(
        socket_path: PathBuf,
        store_dir: PathBuf,
        volume_id: VolumeId,
        config: NbdExportConfig,
        mode: RawBlockOpenMode,
        external_fence_flag: Option<Arc<AtomicBool>>,
        on_fenced: Option<OnFencedCallback>,
    ) -> io::Result<Self> {
        Self::start_unix_native_with_fence_validator(
            socket_path,
            store_dir,
            volume_id,
            config,
            mode,
            external_fence_flag,
            on_fenced,
            None,
        )
    }

    /// Start an NBD Unix-socket server with an optional `fence_validator` enforced before every
    /// mutating operation (e.g. monotonic CSI lease deadline check).
    #[allow(clippy::too_many_arguments)]
    pub fn start_unix_native_with_fence_validator(
        socket_path: PathBuf,
        store_dir: PathBuf,
        volume_id: VolumeId,
        config: NbdExportConfig,
        mode: RawBlockOpenMode,
        external_fence_flag: Option<Arc<AtomicBool>>,
        on_fenced: Option<OnFencedCallback>,
        fence_validator: Option<FenceValidator>,
    ) -> io::Result<Self> {
        validate_safe_unix_socket_path(&socket_path)?;
        let (ready_tx, ready_rx) =
            std::sync::mpsc::channel::<io::Result<(watch::Sender<bool>, NbdVolumeActorHandle)>>();
        let sock_for_thread = socket_path.clone();
        let (closed_tx, closed) = oneshot::channel();

        let thread = std::thread::Builder::new()
            .name(format!("os-nbd-{}", config.export_name))
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let setup: io::Result<(
                        OwnedUnixListener,
                        watch::Sender<bool>,
                        watch::Receiver<bool>,
                        NbdVolumeActorHandle,
                    )> = async {
                        let listener = bind_unix_socket_0600(&sock_for_thread)?;
                        let hs =
                            Rc::new(NativeSqliteHeadStore::open(&store_dir).map_err(|e| {
                                io::Error::other(format!("open head store: {e:?}"))
                            })?);
                        let ps =
                            Rc::new(NativePackStore::open(&store_dir).map_err(|e| {
                                io::Error::other(format!("open pack store: {e:?}"))
                            })?);
                        // Wave E fail-closed encryption policy check BEFORE opening raw volume.
                        let is_ro = matches!(
                            mode,
                            RawBlockOpenMode::ReadOnly | RawBlockOpenMode::Snapshot(_)
                        );
                        let head = hs.read_head(&volume_id).await.map_err(|e| match e {
                            Errno::ENOENT => {
                                io::Error::new(io::ErrorKind::NotFound, "raw volume not found")
                            }
                            other => io::Error::other(format!("read raw volume head: {other:?}")),
                        })?;
                        let raw_root = hs.get_node(&head.root).await.map_err(|e| {
                            io::Error::other(format!("read raw volume root: {e:?}"))
                        })?;
                        let resolved_crypto = crate::volume_crypto::enforce_local_head_policy(
                            &head,
                            &raw_root,
                            is_ro,
                            &config.encryption_policy,
                        )
                        .map_err(|e| match e {
                            Errno::EACCES | Errno::EPERM => io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("raw volume encryption policy denied ({e:?})"),
                            ),
                            Errno::ESTALE => io::Error::other(
                                "ESTALE: raw volume requires key-epoch rotation (rekey_required)",
                            ),
                            Errno::EINVAL => io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "inconsistent raw volume encryption metadata",
                            ),
                            other => io::Error::other(format!("raw volume crypto error: {other:?}")),
                        })?;
                        if resolved_crypto
                            .as_ref()
                            .is_some_and(cowtree::VolumeCryptoContext::is_encrypted)
                            || cowtree::is_encrypted_envelope(&raw_root)
                        {
                            // `RawBlockVolume` lacks an Option 2 decryption layer; fail closed
                            // with EACCES rather than exposing ciphertext or falling back.
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "EACCES: encrypted raw block volume requires authenticated RawBlockVolume decryption",
                            ));
                        }
                        let clock: os_cowfs::CowFsClock = Rc::new(|| {
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| Timespec {
                                    sec: d.as_secs(),
                                    nsec: d.subsec_nanos(),
                                })
                                .unwrap_or(Timespec {
                                    sec: 1_700_000_000,
                                    nsec: 0,
                                })
                        });
                        let mut raw_cfg = RawBlockConfig::remote_fenced(clock);
                        if external_fence_flag.is_some() || fence_validator.is_some() {
                            let flag_c = external_fence_flag.clone();
                            let val_c = fence_validator.clone();
                            raw_cfg = raw_cfg.with_fence_validator(Rc::new(move || {
                                if flag_c.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
                                    return Err(Errno::ESTALE);
                                }
                                if let Some(ref v) = val_c {
                                    v()?;
                                }
                                Ok(())
                            }));
                        }
                        let vol = Rc::new(
                            RawBlockVolume::open(hs, ps, volume_id, mode, raw_cfg)
                                .await
                                .map_err(|e| io::Error::other(format!("open raw volume: {e:?}")))?,
                        );
                        let actor = spawn_raw_volume_actor_on_local_with_validator(
                            vol,
                            external_fence_flag,
                            on_fenced,
                            fence_validator,
                        );
                        let (shutdown_tx, shutdown_rx) = watch::channel(false);
                        Ok((listener, shutdown_tx, shutdown_rx, actor))
                    }
                    .await;

                    let (listener, shutdown_tx, shutdown_rx, actor) = match setup {
                        Ok(t) => t,
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok((shutdown_tx, actor.clone())));
                    run_accept_loop(listener, actor.clone(), config, shutdown_rx).await;
                    let _ = closed_tx.send(actor.shutdown().await);
                });
            })?;

        let (shutdown_tx, actor) = ready_rx
            .recv()
            .map_err(|_| io::Error::other("os-nbd server thread terminated before ready"))??;

        Ok(Self {
            socket_path,
            shutdown_tx,
            actor,
            thread: Some(thread),
            stopped: AtomicBool::new(false),
            closed: Some(closed),
        })
    }

    pub async fn shutdown(&mut self) -> Result<(), Errno> {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.shutdown_tx.send(true);
        let res = self
            .closed
            .take()
            .ok_or(Errno::EIO)?
            .await
            .map_err(|_| Errno::EIO)?;
        if let Some(th) = self.thread.take() {
            th.join().map_err(|_| Errno::EIO)?;
        }
        res
    }

    pub fn shutdown_blocking(&mut self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
    }
}

impl Drop for NbdServerHandle {
    fn drop(&mut self) {
        self.shutdown_blocking();
    }
}

/// Spawn an NBD Fixed Newstyle Unix-socket server inside the caller's active `LocalSet`.
pub fn serve_unix_on_local_set<H: HeadStore + 'static, P: PackStore + 'static>(
    socket_path: PathBuf,
    config: NbdExportConfig,
    vol: Rc<RawBlockVolume<H, P>>,
) -> io::Result<NbdServerHandle> {
    let listener = bind_unix_socket_0600(&socket_path)?;
    let actor = spawn_raw_volume_actor_on_local(vol);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let actor_loop = actor.clone();
    let (closed_tx, closed) = oneshot::channel();
    tokio::task::spawn_local(async move {
        run_accept_loop(listener, actor_loop.clone(), config, shutdown_rx).await;
        let _ = closed_tx.send(actor_loop.shutdown().await);
    });
    Ok(NbdServerHandle {
        socket_path,
        shutdown_tx,
        actor,
        thread: None,
        stopped: AtomicBool::new(false),
        closed: Some(closed),
    })
}

async fn run_accept_loop(
    listener: OwnedUnixListener,
    actor: NbdVolumeActorHandle,
    config: NbdExportConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = connections.clone().try_acquire_owned() else { continue };
                        let conn_actor = actor.clone();
                        let conn_cfg = config.clone();
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::task::spawn_local(async move {
                            let _permit = permit;
                            let _ = handle_connection(stream, conn_actor, conn_cfg, conn_shutdown).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

fn transmission_flags(read_only: bool) -> u16 {
    let mut flags = NBD_FLAG_HAS_FLAGS
        | NBD_FLAG_SEND_FLUSH
        | NBD_FLAG_SEND_FUA
        | NBD_FLAG_SEND_TRIM
        | NBD_FLAG_SEND_WRITE_ZEROES;
    if read_only {
        flags |= NBD_FLAG_READ_ONLY;
    }
    flags
}

fn parse_info_or_go_export_name(data: &[u8]) -> Option<String> {
    if data.len() < 4 {
        return None;
    }
    let name_len = u32::from_be_bytes(data[0..4].try_into().unwrap()) as usize;
    let name_end = 4usize.checked_add(name_len)?;
    if data.len() < name_end + 2 {
        return None;
    }
    let name = std::str::from_utf8(&data[4..name_end]).ok()?.to_string();
    let req_count = u16::from_be_bytes([data[name_end], data[name_end + 1]]) as usize;
    let expected_end = name_end + 2 + req_count.checked_mul(2)?;
    if data.len() != expected_end {
        return None;
    }
    Some(name)
}

async fn run_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    actor: &NbdVolumeActorHandle,
    config: &NbdExportConfig,
) -> io::Result<bool> {
    write_newstyle_greeting(stream, NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES).await?;
    let mut cflags_buf = [0u8; 4];
    stream.read_exact(&mut cflags_buf).await?;
    let client_flags = u32::from_be_bytes(cflags_buf);
    if (client_flags & NBD_FLAG_C_FIXED_NEWSTYLE) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client did not set NBD_FLAG_C_FIXED_NEWSTYLE",
        ));
    }

    let tflags = transmission_flags(actor.is_read_only());
    for _ in 0..MAX_HANDSHAKE_OPTIONS {
        let (opt, len) = read_client_option(stream).await?;
        if len > MAX_OPTION_LEN {
            write_option_reply(stream, opt, NBD_REP_ERR_INVALID, b"option too large").await?;
            return Ok(false);
        }
        let mut data = vec![0u8; len as usize];
        if !data.is_empty() {
            stream.read_exact(&mut data).await?;
        }

        match opt {
            NBD_OPT_ABORT => {
                write_option_reply(stream, opt, NBD_REP_ACK, &[]).await?;
                return Ok(false);
            }
            NBD_OPT_LIST => {
                if !data.is_empty() {
                    write_option_reply(stream, opt, NBD_REP_ERR_INVALID, &[]).await?;
                    continue;
                }
                let name_bytes = config.export_name.as_bytes();
                let mut payload = Vec::with_capacity(4 + name_bytes.len());
                payload.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
                payload.extend_from_slice(name_bytes);
                write_option_reply(stream, opt, NBD_REP_SERVER, &payload).await?;
                write_option_reply(stream, opt, NBD_REP_ACK, &[]).await?;
            }
            NBD_OPT_INFO | NBD_OPT_GO => {
                let Some(name) = parse_info_or_go_export_name(&data) else {
                    write_option_reply(stream, opt, NBD_REP_ERR_INVALID, &[]).await?;
                    continue;
                };
                if !name.is_empty() && name != config.export_name {
                    write_option_reply(stream, opt, NBD_REP_ERR_UNKNOWN, &[]).await?;
                    continue;
                }
                let exp_info = encode_info_export(actor.size_bytes(), tflags);
                write_option_reply(stream, opt, NBD_REP_INFO, &exp_info).await?;
                let name_info = encode_info_name(&config.export_name);
                write_option_reply(stream, opt, NBD_REP_INFO, &name_info).await?;
                let bs = actor.block_size();
                let blk_info = encode_info_block_size(
                    bs,
                    bs.max(4096),
                    config.max_io_bytes.min(MAX_NBD_IO_BYTES),
                );
                write_option_reply(stream, opt, NBD_REP_INFO, &blk_info).await?;
                write_option_reply(stream, opt, NBD_REP_ACK, &[]).await?;
                if opt == NBD_OPT_GO {
                    return Ok(true);
                }
            }
            NBD_OPT_EXPORT_NAME => {
                let Ok(name) = std::str::from_utf8(&data) else {
                    return Ok(false);
                };
                if !name.is_empty() && name != config.export_name {
                    return Ok(false);
                }
                let mut hdr = [0u8; 10];
                hdr[0..8].copy_from_slice(&actor.size_bytes().to_be_bytes());
                hdr[8..10].copy_from_slice(&tflags.to_be_bytes());
                stream.write_all(&hdr).await?;
                if (client_flags & NBD_FLAG_C_NO_ZEROES) == 0 {
                    stream.write_all(&[0u8; 124]).await?;
                }
                stream.flush().await?;
                return Ok(true);
            }
            _ => {
                write_option_reply(stream, opt, NBD_REP_ERR_UNSUP, &[]).await?;
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "exceeded maximum NBD handshake option count",
    ))
}

/// Serve one NBD Fixed Newstyle connection (handshake + transmission phase).
pub async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    actor: NbdVolumeActorHandle,
    config: NbdExportConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let entered = tokio::time::timeout(
        config.handshake_timeout,
        run_handshake(&mut stream, &actor, &config),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "NBD handshake timed out"))??;
    if !entered {
        return Ok(());
    }

    let size_bytes = actor.size_bytes();
    let max_io = config.max_io_bytes.min(MAX_NBD_IO_BYTES);

    loop {
        let req = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            r = read_request_with_header_timeout(&mut stream, IO_TIMEOUT) => {
                match r? {
                    Some(req) => req,
                    None => break,
                }
            }
        };

        let fua = (req.flags & NBD_CMD_FLAG_FUA) != 0;
        let no_hole = (req.flags & NBD_CMD_FLAG_NO_HOLE) != 0;
        if matches!(req.cmd, NBD_CMD_TRIM | NBD_CMD_WRITE_ZEROES) && req.length > max_io {
            write_simple_reply(&mut stream, NBD_EOVERFLOW, req.handle, None).await?;
            continue;
        }
        match req.cmd {
            NBD_CMD_DISC => break,
            NBD_CMD_READ => {
                if req.flags != 0 {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                if req.length > max_io {
                    write_simple_reply(&mut stream, NBD_EOVERFLOW, req.handle, None).await?;
                    continue;
                }
                if req
                    .offset
                    .checked_add(u64::from(req.length))
                    .is_none_or(|e| e > size_bytes)
                {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                match actor.read(req.offset, req.length as usize).await {
                    Ok(bytes) => {
                        if bytes.len() != req.length as usize {
                            write_simple_reply(&mut stream, NBD_EIO, req.handle, None).await?;
                        } else {
                            write_simple_reply(&mut stream, NBD_OK, req.handle, Some(&bytes))
                                .await?;
                        }
                    }
                    Err(e) => {
                        write_simple_reply(&mut stream, errno_to_nbd_error(e), req.handle, None)
                            .await?;
                    }
                }
            }
            NBD_CMD_WRITE => {
                if req.length > max_io {
                    // Reject oversize write without allocating or buffering unbounded payloads.
                    write_simple_reply(&mut stream, NBD_EOVERFLOW, req.handle, None).await?;
                    break;
                }
                let mut payload = vec![0u8; req.length as usize];
                if !payload.is_empty() {
                    io_deadline(IO_TIMEOUT, stream.read_exact(&mut payload)).await?;
                }
                if (req.flags & !NBD_CMD_FLAG_FUA) != 0 {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                if actor.is_read_only() {
                    write_simple_reply(&mut stream, NBD_EPERM, req.handle, None).await?;
                    continue;
                }
                if req
                    .offset
                    .checked_add(u64::from(req.length))
                    .is_none_or(|e| e > size_bytes)
                {
                    write_simple_reply(&mut stream, NBD_ENOSPC, req.handle, None).await?;
                    continue;
                }
                match actor.write(req.offset, payload, fua).await {
                    Ok(()) => {
                        write_simple_reply(&mut stream, NBD_OK, req.handle, None).await?;
                    }
                    Err(e) => {
                        write_simple_reply(&mut stream, errno_to_nbd_error(e), req.handle, None)
                            .await?;
                    }
                }
            }
            NBD_CMD_FLUSH => {
                if req.flags != 0 || req.offset != 0 || req.length != 0 {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                if actor.is_read_only() {
                    write_simple_reply(&mut stream, NBD_OK, req.handle, None).await?;
                    continue;
                }
                match actor.flush().await {
                    Ok(()) => {
                        write_simple_reply(&mut stream, NBD_OK, req.handle, None).await?;
                    }
                    Err(e) => {
                        write_simple_reply(&mut stream, errno_to_nbd_error(e), req.handle, None)
                            .await?;
                    }
                }
            }
            NBD_CMD_TRIM => {
                if (req.flags & !NBD_CMD_FLAG_FUA) != 0 {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                if actor.is_read_only() {
                    write_simple_reply(&mut stream, NBD_EPERM, req.handle, None).await?;
                    continue;
                }
                if req
                    .offset
                    .checked_add(u64::from(req.length))
                    .is_none_or(|e| e > size_bytes)
                {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                match actor.trim(req.offset, u64::from(req.length), fua).await {
                    Ok(()) => {
                        write_simple_reply(&mut stream, NBD_OK, req.handle, None).await?;
                    }
                    Err(e) => {
                        write_simple_reply(&mut stream, errno_to_nbd_error(e), req.handle, None)
                            .await?;
                    }
                }
            }
            NBD_CMD_WRITE_ZEROES => {
                if (req.flags & !(NBD_CMD_FLAG_FUA | NBD_CMD_FLAG_NO_HOLE)) != 0 {
                    write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
                    continue;
                }
                if actor.is_read_only() {
                    write_simple_reply(&mut stream, NBD_EPERM, req.handle, None).await?;
                    continue;
                }
                if req
                    .offset
                    .checked_add(u64::from(req.length))
                    .is_none_or(|e| e > size_bytes)
                {
                    write_simple_reply(&mut stream, NBD_ENOSPC, req.handle, None).await?;
                    continue;
                }
                match actor
                    .write_zeroes_with_flags(req.offset, u64::from(req.length), fua, no_hole)
                    .await
                {
                    Ok(()) => {
                        write_simple_reply(&mut stream, NBD_OK, req.handle, None).await?;
                    }
                    Err(e) => {
                        write_simple_reply(&mut stream, errno_to_nbd_error(e), req.handle, None)
                            .await?;
                    }
                }
            }
            _ => {
                write_simple_reply(&mut stream, NBD_EINVAL, req.handle, None).await?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    #[tokio::test]
    async fn oversized_requests_do_not_enter_actor_queue_and_stalled_io_times_out() {
        let (tx, mut commands) = mpsc::channel(QUEUE_DEPTH);
        let actor = NbdVolumeActorHandle {
            tx,
            write_budget: Arc::new(tokio::sync::Semaphore::new(MAX_QUEUED_BYTES)),
            size_bytes: u64::MAX,
            block_size: 512,
            read_only: false,
            fenced: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(actor.read(0, usize::MAX).await.unwrap_err(), Errno::E2BIG);
        let (client, server) = tokio::io::duplex(4096);
        let (_shutdown, rx) = watch::channel(false);
        let mut config = NbdExportConfig::new("v");
        config.max_io_bytes = u32::MAX;
        let serve = handle_connection(server, actor, config, rx);
        let check = async {
            let mut c = crate::NbdClient::from_stream(client).await.unwrap();
            c.go("v").await.unwrap();
            assert_eq!(
                c.send_raw_header_and_read_reply(NBD_CMD_READ, 0, 0, u32::MAX)
                    .await
                    .unwrap(),
                NBD_EOVERFLOW
            );
            assert_eq!(
                c.send_raw_header_and_read_reply(NBD_CMD_WRITE, 0, 0, u32::MAX)
                    .await
                    .unwrap(),
                NBD_EOVERFLOW
            );
        };
        let (serve, ()) = tokio::join!(serve, check);
        serve.unwrap();
        assert!(commands.try_recv().is_err());
        let (mut a, _b) = tokio::io::duplex(1);
        assert_eq!(
            io_deadline(Duration::from_millis(1), a.read_u8())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            io_deadline(Duration::from_millis(1), a.write_all(b"xx"))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn idle_wait_has_no_timeout_while_partial_request_header_times_out() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        // Idle stream with zero bytes sent stays pending past the short partial-header timeout.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(40),
                read_request_with_header_timeout(&mut reader, Duration::from_millis(10)),
            )
            .await
            .is_err()
        );
        // Once the first byte arrives without the rest of the 28-byte header, timeout fires!
        writer.write_all(&[0x25]).await.unwrap();
        let err = read_request_with_header_timeout(&mut reader, Duration::from_millis(15))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn live_lock_prevents_takeover_before_bind() {
        let dir = ensure_private_runtime_dir("nbd-lock-only").unwrap();
        let path = dir.join(format!("{}.sock", std::process::id()));
        let owner = SocketOwner::acquire(&path).unwrap();
        assert!(matches!(SocketOwner::acquire(&path),Err(e) if e.kind()==io::ErrorKind::AddrInUse));
        drop(owner);
        SocketOwner::acquire(&path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replaced_stale_socket_inode_is_never_unlinked() {
        let dir = ensure_private_runtime_dir("nbd-stale-inodes")
            .unwrap()
            .join(std::process::id().to_string());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("old");
        let replacement = dir.join("new");
        for name in [&path, &replacement] {
            let bytes = CString::new(name.as_os_str().as_bytes()).unwrap();
            // A filesystem socket inode without a listener represents an abandoned bind.
            assert_eq!(
                unsafe { libc::mknod(bytes.as_ptr(), libc::S_IFSOCK | 0o600, 0) },
                0
            );
        }
        let mut owner = SocketOwner::acquire(&path).unwrap();
        let newer = socket_identity(&replacement).unwrap();
        std::fs::rename(replacement, &path).unwrap();
        assert_eq!(
            owner.remove_if_owned().unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(socket_identity(&path).unwrap(), newer);
        drop(owner);
        SocketOwner::acquire(&path)
            .unwrap()
            .remove_if_owned()
            .unwrap();
        assert!(!path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn queued_writes_hold_their_byte_budget_until_consumed() {
        let (tx, mut queue) = mpsc::channel(QUEUE_DEPTH);
        let actor = NbdVolumeActorHandle {
            tx,
            write_budget: Arc::new(tokio::sync::Semaphore::new(4)),
            size_bytes: 8192,
            block_size: 512,
            read_only: false,
            fenced: Arc::new(AtomicBool::new(false)),
        };
        let consume = async {
            for _ in 0..2 {
                let ActorCmd::Write { _budget, reply, .. } = queue.recv().await.unwrap() else {
                    panic!("expected a write")
                };
                assert_eq!(actor.write_budget.available_permits(), 0);
                assert!(queue.try_recv().is_err());
                drop(_budget);
                reply.send(Ok(())).unwrap();
            }
        };
        let (first, second, ()) = tokio::join!(
            actor.write(0, vec![0; 4], false),
            actor.write(4, vec![1; 4], false),
            consume
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(actor.write_budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn live_owner_and_replacement_inode_survive() {
        let dir = ensure_private_runtime_dir("nbd-test-lock").unwrap();
        let path = dir.join(format!("{}.sock", std::process::id()));
        let listener = bind_unix_socket_0600(&path).unwrap();
        assert!(
            matches!(bind_unix_socket_0600(&path), Err(e) if e.kind() == io::ErrorKind::AddrInUse)
        );
        std::fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(listener);
        assert!(path.exists());
        drop(replacement);
        let stale = bind_unix_socket_0600(&path).unwrap();
        drop(stale);
        assert!(!path.exists());
    }

    #[test]
    fn nbd_server_enforces_wave_e_encryption_policy_fail_closed() {
        let base = ensure_private_runtime_dir("nbd-wave-e").unwrap();
        let dir = base.join(format!("run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store_dir = dir.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let hs = NativeSqliteHeadStore::open(&store_dir).unwrap();
        let ps = NativePackStore::open(&store_dir).unwrap();
        let vol_enc = VolumeId("raw-enc-vol".into());
        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 1, dek).unwrap();
        let enc_ctx = cowtree::VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr)).unwrap();
        let now = Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        };
        vfs::now_or_never(os_cowfs::CowFs::format_volume_with_crypto(
            &hs,
            &ps,
            vol_enc.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&enc_ctx),
        ))
        .unwrap()
        .unwrap();
        drop(hs);
        drop(ps);

        let sock = dir.join("enc.sock");
        // Encrypted volume MUST fail closed with PermissionDenied (no plaintext fallback!).
        let err = NbdServerHandle::start_unix_native_with_fence_validator(
            sock.clone(),
            store_dir.clone(),
            vol_enc,
            NbdExportConfig::new("raw-enc-vol"),
            RawBlockOpenMode::ReadOnly,
            None,
            None,
            None,
        )
        .err()
        .expect("encrypted volume must fail closed on NBD");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // PublicUnencrypted volume without RO opt-in AND with RW opt-in MUST fail closed!
        let vol_pub = VolumeId("raw-pub-vol".into());
        let hs2 = NativeSqliteHeadStore::open(&store_dir).unwrap();
        let ps2 = NativePackStore::open(&store_dir).unwrap();
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        vfs::now_or_never(os_cowfs::CowFs::format_volume_with_crypto(
            &hs2,
            &ps2,
            vol_pub.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&pub_ctx),
        ))
        .unwrap()
        .unwrap();
        drop(hs2);
        drop(ps2);
        // In strict encryption mode (matching remote StorageVolume DO where `head.encryption` is
        // always persisted), an unencrypted volume without RO opt-in fails closed with
        // PermissionDenied (`NativeSqliteHeadStore` does not persist `VolumeHead.encryption`).
        let strict_policy = crate::volume_crypto::VolumeMountEncryptionPolicy {
            strict_mode: true,
            ..Default::default()
        };
        let err_no_opt = NbdServerHandle::start_unix_native_with_fence_validator(
            sock.clone(),
            store_dir.clone(),
            vol_pub.clone(),
            NbdExportConfig::new("raw-pub-vol").with_encryption_policy(strict_policy),
            RawBlockOpenMode::ReadOnly,
            None,
            None,
            None,
        )
        .err()
        .expect("RO public_unencrypted without opt-in must fail closed");
        assert_eq!(err_no_opt.kind(), io::ErrorKind::PermissionDenied);
        // Also directly test `enforce_local_head_policy` when `head.encryption` is explicitly
        // `Some(PublicUnencrypted)` (e.g. remote volume head): RO without opt-in -> EACCES,
        // RW even with opt-in -> EACCES, RO with opt-in -> Ok.
        let mut pub_head = vfs::now_or_never(
            NativeSqliteHeadStore::open(&store_dir)
                .unwrap()
                .read_head(&vol_pub),
        )
        .unwrap()
        .unwrap();
        let pub_raw_root = vfs::now_or_never(
            NativeSqliteHeadStore::open(&store_dir)
                .unwrap()
                .get_node(&pub_head.root),
        )
        .unwrap()
        .unwrap();
        pub_head.encryption = Some(cowtree::VolumeEncryptionMeta::public_unencrypted());
        assert_eq!(
            crate::volume_crypto::enforce_local_head_policy(
                &pub_head,
                &pub_raw_root,
                true,
                &crate::volume_crypto::VolumeMountEncryptionPolicy::default(),
            )
            .unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(
            crate::volume_crypto::enforce_local_head_policy(
                &pub_head,
                &pub_raw_root,
                false,
                &crate::volume_crypto::VolumeMountEncryptionPolicy {
                    allow_public_unencrypted_ro: true,
                    ..Default::default()
                },
            )
            .unwrap_err(),
            Errno::EACCES
        );
        assert!(
            crate::volume_crypto::enforce_local_head_policy(
                &pub_head,
                &pub_raw_root,
                true,
                &crate::volume_crypto::VolumeMountEncryptionPolicy {
                    allow_public_unencrypted_ro: true,
                    ..Default::default()
                },
            )
            .is_ok()
        );
        let err_rw = NbdServerHandle::start_unix_native_with_fence_validator(
            sock,
            store_dir,
            vol_pub,
            NbdExportConfig::new("raw-pub-vol").with_public_unencrypted_ro(true),
            RawBlockOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
            None,
            None,
            None,
        )
        .err()
        .expect("RW public_unencrypted must fail closed");
        assert_eq!(err_rw.kind(), io::ErrorKind::PermissionDenied);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
