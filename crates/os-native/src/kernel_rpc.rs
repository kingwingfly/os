//! `Send`-safe typed RPC protocol between Wasm guest OS threads and the single-threaded
//! `!Send` Kernel Actor (`tokio::LocalSet`).

use crate::pipes::PipeHandle;
use crate::pty::{PtyMasterHandle, PtySlaveHandle, PtyTable};
use crate::signals::{SignalControl, SignalSnapshot};
use abi::io_uring::IoUringSqe;
use abi::socket::PeerCred;
use abi::{Call, Creds, Errno, Error, Stat, StatFs, Time};
use os_kernel::futex::FutexTable;
use os_kernel::io_uring::CompletedRingEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// Global monotonic notification counter + Condvar used to wake threads blocked in
/// `poll_oneoff`, `sock_accept`, `sock_recvmsg`, `waitpid`, etc.
#[derive(Default)]
pub struct WakeBus {
    seq: Mutex<u64>,
    cv: Condvar,
}

impl WakeBus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn notify(&self) {
        let mut g = self.seq.lock().unwrap();
        *g = g.wrapping_add(1);
        self.cv.notify_all();
    }

    pub fn current(&self) -> u64 {
        *self.seq.lock().unwrap()
    }

    pub fn wait_since(&self, seen: u64, timeout: Duration) {
        let g = self.seq.lock().unwrap();
        if *g != seen {
            return;
        }
        let _ = self.cv.wait_timeout(g, timeout);
    }
}

/// Guest descriptor kind passed across `fork`/`spawn`/`exec` and `SCM_RIGHTS`.
#[derive(Clone)]
pub enum GuestFdKind {
    /// Kernel VFS descriptor (`os_vfs::Fd` number in `pid`'s `Vfs` `FdTable`).
    Kfd {
        kfd: u32,
        is_dir: bool,
        path_only: bool,
        readable: bool,
        writable: bool,
        append: bool,
        nonblock: bool,
        device: Option<String>,
    },
    /// Kernel `UnixSockTable` socket id.
    UnixSock {
        sock_id: u64,
        sock_type: u32,
        nonblock: bool,
    },
    /// Unconnected WASIX `AF_INET`/`AF_INET6` outbound stream descriptor (Phase 10a `#86`),
    /// promoted to `UnixSock` connected to `/run/netd.sock` on `wasix_32v1::sock_connect`.
    InetSock {
        af: u8,
        sock_type: u8,
        nonblock: bool,
    },
    /// Pure-Rust POSIX pipe end (`fd_pipe`).
    Pipe { handle: PipeHandle, nonblock: bool },
    /// PTY master end (`/dev/ptmx`).
    PtyMaster {
        pty: PtyMasterHandle,
        nonblock: bool,
    },
    /// PTY slave end (`/dev/pts/<N>` or `/dev/tty`).
    PtySlave {
        pty: PtySlaveHandle,
        readable: bool,
        writable: bool,
        nonblock: bool,
    },
    /// Preopen root `/` sentinel (guest fd 3 when no explicit kfd).
    Preopen,
    /// Non-TTY `/dev/null`-like empty stdin (or fixed buffer).
    NullIn,
    /// Fallback host stdout/stderr logger sink (used before console PTY attaches or for PID 1).
    HostLog { fd: u32 },
}

#[derive(Clone)]
pub struct GuestFdEntry {
    pub kind: GuestFdKind,
    pub cloexec: bool,
}

/// Ancillary descriptor sent/received over `AF_UNIX` `SCM_RIGHTS`.
#[derive(Clone)]
pub enum RightsFd {
    Kfd {
        kfd: u32,
        is_dir: bool,
        path_only: bool,
        readable: bool,
        writable: bool,
        append: bool,
        nonblock: bool,
        device: Option<String>,
    },
    UnixSock {
        sock_id: u64,
        sock_type: u32,
    },
    Pipe {
        handle: PipeHandle,
    },
    PtyMaster {
        pty: PtyMasterHandle,
    },
    PtySlave {
        pty: PtySlaveHandle,
        readable: bool,
        writable: bool,
    },
}

/// Anchor passed to `*at` VFS operations (`OS_FD_ROOT`, `OS_FD_CWD`, or kernel `kfd`).
#[derive(Clone, Copy, Debug)]
pub enum KAnchor {
    Root,
    Cwd,
    Kfd(u32),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceBindSpec {
    pub source: String,
    pub target: String,
    #[serde(rename = "readOnly", default)]
    pub read_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceGrantSpec {
    #[serde(rename = "mountNamespace", default)]
    pub mount_namespace: String,
    #[serde(rename = "exportImpersonate", default)]
    pub export_impersonate: bool,
    #[serde(rename = "bindMounts", default)]
    pub bind_mounts: Vec<ServiceBindSpec>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub devices: Vec<String>,
}

/// Request from a parent process (`posix_spawn`) or host (`run`/`exec`) to launch a new process.
#[derive(Clone)]
pub struct SpawnProcessReq {
    pub parent_pid: u32,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub pgroup: Option<u32>,
    pub cgroup: Option<String>,
    pub service_grant: Option<ServiceGrantSpec>,
    pub umask: u16,
    /// Inherited guest fds (already filtered for `cloexec` & `dup2`).
    pub fds: BTreeMap<u32, GuestFdEntry>,
    /// Parent kernel fds that were `dup2`-copied from another slot (`(new_guest_fd, parent_kfd)`).
    pub dup_kfds: Vec<(u32, u32, bool)>,
    /// Inherited signal snapshot (if any).
    /// Kernel fds overwritten by `dup2` / stdio redirection that must be closed in the child.
    pub close_kfds: Vec<u32>,
    /// Existing child kernel fds whose `cloexec` flag must be explicitly cleared (e.g. `dup2(fd, fd)`).
    pub clear_cloexec_kfds: Vec<u32>,
    pub signals: Option<SignalSnapshot>,
    /// Optional explicit PTY number to attach as controlling terminal.
    pub ctty: Option<u32>,
    /// If true, child becomes a new session leader (`setsid`).
    pub setsid: bool,
    /// If true, run as host-owned console/exec child (`WaitOwner::Host`).
    pub host_owned: bool,
    /// Optional explicit uid override for host-owned spawn (validated by host seat auth).
    pub host_uid: Option<u32>,
}

/// Loaded Wasm executable image + resolved argv returned by the Kernel Actor.
#[derive(Clone, Debug)]
pub struct LoadedImage {
    pub resolved_path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub raw_sha384: String,
    pub wasm_bytes: Vec<u8>,
    pub is_rv1: bool,
    pub memory_limit_bytes: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct OpenFileReply {
    pub kfd: u32,
    pub is_dir: bool,
    pub path_only: bool,
    pub device: Option<String>,
    pub stat: Stat,
}

#[derive(Clone, Debug)]
pub struct ReaddirEntry {
    pub name: String,
    pub ino: u64,
    pub filetype: u8,
}

#[derive(Clone, Debug)]
pub struct WaitResult {
    pub pid: u32,
    pub status: i32,
    pub signal: Option<u8>,
    pub stopped: bool,
    pub continued: bool,
    pub nothing: bool,
}

#[derive(Clone, Debug)]
pub struct SockPollReply {
    pub ready: bool,
    pub nbytes: usize,
    pub hangup: bool,
}

pub struct SockRecvReply {
    pub data: Vec<u8>,
    pub reported_len: usize,
    pub fds: Vec<RightsFd>,
    pub peer_cred: PeerCred,
    pub out_flags: u32,
}

/// Snapshot of running OS host status for `os-native inspect` and tests.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostInspect {
    pub instance_id: String,
    pub release_id: String,
    pub stage: String,
    pub boot_healthy: bool,
    pub root_volume: Option<String>,
    pub root_epoch: u64,
    pub pids: Vec<u32>,
    pub pty_numbers: Vec<u32>,
    pub shutdown_clean: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_qualified_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_wasm_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_wasm_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_release_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_fallback_used: Option<bool>,
}

/// Every operation a guest Wasm process (or host/seat task) can ask of the Kernel Actor.
/// Prepared fork child state returned by `KernelCmd::PrepareFork`.
pub type PreparedFork = (u32, Arc<SignalControl>, BTreeMap<u32, GuestFdEntry>);
/// Prepared spawn child state returned by `KernelCmd::PrepareSpawn`.
pub type PreparedSpawn = (
    u32,
    Arc<SignalControl>,
    BTreeMap<u32, GuestFdEntry>,
    LoadedImage,
);

/// `(uid, gid, controlling_tty)` tuple returned by `KernelCmd::GetProcCredAndCtty`.
pub type ProcCredAndCtty = (u32, u32, Option<u32>);

/// Prepared thread metadata returned by `KernelCmd::SpawnThread`.
#[derive(Clone)]
pub struct PreparedThread {
    pub tgid: u32,
    pub tid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub sig_ctrl: Arc<SignalControl>,
    pub frozen: bool,
    pub freeze_gen: u64,
}

/// Reply returned by `KernelCmd::ThreadExited`.
#[derive(Clone, Debug)]
pub struct ThreadExitedReply {
    pub was_last_thread: bool,
    pub clear_child_tid: Option<u32>,
    pub group_exit_code: i32,
    pub group_exit_signal: Option<u8>,
}

/// Pre-resolved kernel descriptor target for one `io_uring` SQE.
#[derive(Clone)]
pub enum NativeUringTarget {
    None,
    Kfd(u32),
    UnixSock(u64),
    Pipe(PipeHandle),
}

/// Snapshotted SQE submission payload transferred from guest linear memory to the Kernel Actor.
#[derive(Clone)]
pub struct NativeUringOp {
    pub sqe: IoUringSqe,
    pub target: NativeUringTarget,
    /// Pre-snapshotted write/send payload (bounded by `MAX_RING_RW_BYTES`).
    pub write_data: Vec<u8>,
    /// Pre-snapshotted read/recv/readv guest destinations `(guest_ptr, max_len)`.
    pub read_segments: Vec<(u32, usize)>,
    /// Parsed `TIMEOUT` duration when `opcode == Timeout`.
    pub timeout: Option<Duration>,
}

/// Live ring layout metadata returned by `KernelCmd::UringGetRingMeta`.
#[derive(Clone, Debug)]
pub struct NativeUringMeta {
    pub ring_id: u64,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub ring_addr: u32,
    pub ring_bytes: u32,
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub sq_ring_off: u32,
    pub cq_ring_off: u32,
    pub sq_head: u32,
    pub cq_tail: u32,
    pub fixed_files: Vec<Option<u32>>,
}

/// Result returned by `KernelCmd::UringEnter`.
#[derive(Clone, Debug)]
pub struct NativeUringEnterReply {
    pub submitted: u32,
    pub completed: Vec<CompletedRingEntry>,
    /// `(completed_index, sock_id, sock_type, nonblock)` for successful `IORING_OP_ACCEPT` ops.
    pub accepted_socks: Vec<(usize, u64, u32, bool)>,
    pub sq_head: u32,
    pub cq_tail: u32,
    pub cq_overflow: u32,
    pub dropped: u32,
}

pub enum KernelCmd {
    // ---- VFS Operations ----
    OpenAt {
        pid: u32,
        anchor: KAnchor,
        path: String,
        flags: u32,
        mode: u16,
        cloexec: bool,
        reply: oneshot::Sender<Result<OpenFileReply, Errno>>,
    },
    CloseKfd {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    DupKfd {
        pid: u32,
        kfd: u32,
        cloexec: bool,
        reply: oneshot::Sender<Result<u32, Errno>>,
    },
    SetKfdCloexec {
        pid: u32,
        kfd: u32,
        cloexec: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GetKfdCloexec {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<bool, Errno>>,
    },
    SetKfdAppend {
        pid: u32,
        kfd: u32,
        append: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    IsKfdAppend {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<bool, Errno>>,
    },
    PaceKfdIo {
        pid: u32,
        kfd: u32,
        is_write: bool,
        bytes: u64,
        reply: oneshot::Sender<Result<u64, Errno>>,
    },
    ReadKfd {
        pid: u32,
        kfd: u32,
        offset: Option<u64>,
        len: usize,
        already_paced: bool,
        reply: oneshot::Sender<Result<Vec<u8>, Errno>>,
    },
    WriteKfd {
        pid: u32,
        kfd: u32,
        offset: Option<u64>,
        data: Vec<u8>,
        already_paced: bool,
        reply: oneshot::Sender<Result<usize, Errno>>,
    },
    SeekKfd {
        pid: u32,
        kfd: u32,
        offset: i64,
        whence: u8,
        reply: oneshot::Sender<Result<u64, Errno>>,
    },
    FtruncateKfd {
        pid: u32,
        kfd: u32,
        size: u64,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    FsyncKfd {
        pid: u32,
        kfd: u32,
        data_only: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    FstatKfd {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<Stat, Errno>>,
    },
    FutimensKfd {
        pid: u32,
        kfd: u32,
        atime: Time,
        mtime: Time,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    ReaddirKfd {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<Vec<ReaddirEntry>, Errno>>,
    },
    StatAt {
        pid: u32,
        anchor: KAnchor,
        path: String,
        follow: bool,
        reply: oneshot::Sender<Result<Stat, Errno>>,
    },
    MkdirAt {
        pid: u32,
        anchor: KAnchor,
        path: String,
        mode: u16,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    UnlinkAt {
        pid: u32,
        anchor: KAnchor,
        path: String,
        rmdir: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    RenameAt {
        pid: u32,
        from_anchor: KAnchor,
        from: String,
        to_anchor: KAnchor,
        to: String,
        noreplace: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    LinkAt {
        pid: u32,
        from_anchor: KAnchor,
        from: String,
        to_anchor: KAnchor,
        to: String,
        follow: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SymlinkAt {
        pid: u32,
        target: String,
        anchor: KAnchor,
        path: String,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    ReadlinkAt {
        pid: u32,
        anchor: KAnchor,
        path: String,
        reply: oneshot::Sender<Result<String, Errno>>,
    },
    UtimensAt {
        pid: u32,
        anchor: KAnchor,
        path: String,
        atime: Time,
        mtime: Time,
        follow: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Chdir {
        pid: u32,
        path: String,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Fchdir {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Getcwd {
        pid: u32,
        reply: oneshot::Sender<Result<String, Errno>>,
    },
    Chroot {
        pid: u32,
        path: String,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Mount {
        pid: u32,
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        flags: u64,
        data: Option<String>,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Umount2 {
        pid: u32,
        target: String,
        flags: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Statfs {
        pid: u32,
        anchor: KAnchor,
        path: String,
        reply: oneshot::Sender<Result<StatFs, Errno>>,
    },
    Fstatfs {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<StatFs, Errno>>,
    },
    Unshare {
        pid: u32,
        flags: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Setns {
        pid: u32,
        kfd: u32,
        nstype: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SetUmask {
        pid: u32,
        umask: u16,
        reply: oneshot::Sender<u16>,
    },
    GuiPoll {
        pid: u32,
        kfd: u32,
        writing: bool,
        reply: oneshot::Sender<Result<usize, Errno>>,
    },
    GuiInjectInput {
        event: os_gui_proto::InputEvent,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiInjectDisplay {
        pid: u32,
        event: os_gui_proto::DisplayEvent,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiSurfaceBinding {
        surface_id: u64,
        reply: oneshot::Sender<Result<crate::gui_host::NativeSurfaceBindingInfo, Errno>>,
    },
    GuiReadPinnedAsset {
        pin_id: u64,
        surface_id: u64,
        offset: u64,
        length: u32,
        reply: oneshot::Sender<Result<Vec<u8>, Errno>>,
    },
    GuiPixelOp {
        pid: u32,
        op: crate::gui_host::NativePixelOp,
    },
    GuiPixelSubmit {
        pid: u32,
        surface_id: u64,
        generation: u32,
        frame_id: u32,
        frame: os_gui_proto::PixelSceneFrame,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiLocalGreeterStatus {
        active_uid: u32,
        reply: oneshot::Sender<Result<crate::gui_host::NativeGreeterStatus, Errno>>,
    },
    GuiLocalUnlockVerify {
        uid: u32,
        password: String,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiLocalSwitchAuth {
        username: String,
        password: String,
        reply: oneshot::Sender<Result<crate::gui_host::NativeLocalAccountSummary, Errno>>,
    },
    GuiUnpinAsset {
        pin_id: u64,
        reply: oneshot::Sender<()>,
    },
    GuiStagePickedFile {
        request_id: u64,
        index: u32,
        total: u32,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiCleanupPickedFiles {
        request_id: u64,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiRegisterHostFolder {
        host_path: std::path::PathBuf,
        writable: bool,
        execute: bool,
        owner_uid: u32,
        reply: oneshot::Sender<Result<(String, String, bool), Errno>>,
    },
    GuiRenewHostFolder {
        source_id: String,
        writable: bool,
        owner_uid: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    GuiLocalIdentity {
        active_uid: u32,
        reply: oneshot::Sender<Result<os_gui_proto::LocalIdentitySummary, Errno>>,
    },
    GuiReadUserSettings {
        uid: u32,
        reply: oneshot::Sender<Result<Option<String>, Errno>>,
    },
    GuiWriteUserSettings {
        uid: u32,
        theme: String,
        dock_autohide: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    TunPoll {
        pid: u32,
        kfd: u32,
        writing: bool,
        reply: oneshot::Sender<Result<SockPollReply, Errno>>,
    },

    // ---- AF_UNIX Sockets ----
    SockCreate {
        pid: u32,
        sock_type: u32,
        nonblock: bool,
        reply: oneshot::Sender<Result<u64, Errno>>,
    },
    SockPair {
        pid: u32,
        sock_type: u32,
        nonblock: bool,
        reply: oneshot::Sender<Result<(u64, u64), Errno>>,
    },
    SockSetNonblock {
        pid: u32,
        sock_id: u64,
        nonblock: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SockBind {
        pid: u32,
        sock_id: u64,
        path: String,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SockListen {
        pid: u32,
        sock_id: u64,
        backlog: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SockAccept {
        pid: u32,
        sock_id: u64,
        nonblock_new: bool,
        reply: oneshot::Sender<Result<Option<(u64, PeerCred)>, Errno>>,
    },
    SockConnect {
        pid: u32,
        sock_id: u64,
        path: String,
        reply: oneshot::Sender<Result<PeerCred, Errno>>,
    },
    SockShutdown {
        pid: u32,
        sock_id: u64,
        how: u32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SockSendMsg {
        pid: u32,
        sock_id: u64,
        data: Vec<u8>,
        fds: Vec<RightsFd>,
        addr: Option<String>,
        flags: u32,
        reply: oneshot::Sender<Result<usize, Errno>>,
    },
    SockRecvMsg {
        pid: u32,
        sock_id: u64,
        max_bytes: usize,
        max_fds: usize,
        flags: u32,
        reply: oneshot::Sender<Result<SockRecvReply, Errno>>,
    },
    SockPeerCred {
        pid: u32,
        sock_id: u64,
        reply: oneshot::Sender<Result<PeerCred, Errno>>,
    },
    SockGetsockname {
        pid: u32,
        sock_id: u64,
        reply: oneshot::Sender<Result<String, Errno>>,
    },
    SockGetpeername {
        pid: u32,
        sock_id: u64,
        reply: oneshot::Sender<Result<String, Errno>>,
    },
    SockGetsockopt {
        pid: u32,
        sock_id: u64,
        level: u32,
        optname: u32,
        reply: oneshot::Sender<Result<i32, Errno>>,
    },
    SockSetsockopt {
        pid: u32,
        sock_id: u64,
        level: u32,
        optname: u32,
        val: i32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SockPoll {
        pid: u32,
        sock_id: u64,
        writing: bool,
        reply: oneshot::Sender<Result<SockPollReply, Errno>>,
    },
    SockHold {
        pid: u32,
        sock_id: u64,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SockClose {
        pid: u32,
        sock_id: u64,
        reply: oneshot::Sender<Result<(), Errno>>,
    },

    // ---- Process / Signals / Credentials / Batch ----
    SysBatch {
        pid: u32,
        umask: u16,
        calls: Vec<Call>,
        /// Mapping from guest fd -> kernel fd / sock / pty for `Call::Ioctl`, `Close`, `Fchmod`, etc.
        guest_fds: BTreeMap<u32, GuestFdKind>,
        /// Returns `(results, deferred_io_sleep_ms)` so any local `io.max` pacing delay runs on
        /// the guest OS thread rather than stalling the single-threaded `KernelActor`.
        reply: oneshot::Sender<(Vec<abi::Return>, u64)>,
    },
    GetCreds {
        pid: u32,
        reply: oneshot::Sender<Result<Creds, Error>>,
    },
    GetProcParent {
        pid: u32,
        target: u32,
        reply: oneshot::Sender<Result<u32, Errno>>,
    },
    GetPgid {
        pid: u32,
        target: i32,
        reply: oneshot::Sender<Result<u32, Errno>>,
    },
    GetSid {
        pid: u32,
        target: i32,
        reply: oneshot::Sender<Result<u32, Errno>>,
    },
    SetPgid {
        pid: u32,
        target: i32,
        pgid: i32,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    SetSid {
        pid: u32,
        reply: oneshot::Sender<Result<u32, Errno>>,
    },
    Kill {
        pid: u32,
        target: String,
        signal: u8,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    KillPgrp {
        pgrp: u32,
        signal: u8,
    },
    ReportStopped {
        pid: u32,
        signal: u8,
    },
    AckFreeze {
        pid: u32,
        freeze_gen: u64,
        parked: bool,
    },
    Waitpid {
        pid: u32,
        target: i32,
        options: u32,
        host_reap: bool,
        reply: oneshot::Sender<Result<WaitResult, Errno>>,
    },
    ReserveMemory {
        pid: u32,
        bytes: u64,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    PrepareFork {
        parent_pid: u32,
        fds: BTreeMap<u32, GuestFdEntry>,
        reply: oneshot::Sender<Result<PreparedFork, Errno>>,
    },
    PrepareExec {
        pid: u32,
        file: String,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
        reply: oneshot::Sender<Result<LoadedImage, Errno>>,
    },
    PrepareSpawn {
        req: Box<SpawnProcessReq>,
        deadline: Option<Instant>,
        cancel: Option<Arc<AtomicBool>>,
        reply: oneshot::Sender<Result<PreparedSpawn, Errno>>,
    },
    ProcessExited {
        pid: u32,
        code: i32,
        signal: Option<u8>,
        reply: oneshot::Sender<()>,
    },
    /// Admit a new worker thread in thread group `tgid` (enforcing `pids.max` per task/thread).
    SpawnThread {
        tgid: u32,
        clear_child_tid: Option<u32>,
        tls_base: u32,
        stack_ptr: u32,
        initial_mask: u32,
        reply: oneshot::Sender<Result<PreparedThread, Errno>>,
    },
    /// Notify the kernel that one worker or leader thread exited.
    ThreadExited {
        tgid: u32,
        tid: u32,
        code: i32,
        reply: oneshot::Sender<ThreadExitedReply>,
    },
    /// Initiate process-wide `exit_group`: blocks new thread spawns and kills/interrupts siblings.
    ExitGroup {
        tgid: u32,
        caller_tid: u32,
        code: i32,
        signal: Option<u8>,
        reply: oneshot::Sender<Result<Vec<u32>, Errno>>,
    },
    /// Send a thread-directed signal (`tgkill(tgid, tid, signal)`).
    Tgkill {
        caller_tgid: u32,
        target_tgid: u32,
        target_tid: u32,
        signal: u8,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    /// Query `(addr_space_id, addr_space_gen)` for process `pid`.
    GetAddrSpace {
        pid: u32,
        reply: oneshot::Sender<Option<(u64, u64)>>,
    },
    /// Query live layout & fixed-file bindings for an `anon_inode:[io_uring]` kernel fd.
    UringGetRingMeta {
        tgid: u32,
        ring_kfd: u32,
        reply: oneshot::Sender<Result<NativeUringMeta, Errno>>,
    },
    /// Submit snapshotted `io_uring` SQEs onto the nonblocking `LocalSet` reactor and collect CQEs.
    UringEnter {
        tgid: u32,
        tid: u32,
        addr_space_gen: u64,
        ring_kfd: u32,
        expected_ring_id: u64,
        expected_sq_head: Option<u32>,
        guest_cq_head: u32,
        ops: Vec<NativeUringOp>,
        min_complete: u32,
        flags: u32,
        reply: oneshot::Sender<Result<NativeUringEnterReply, Errno>>,
    },
    /// Poll readiness on an `anon_inodefs` descriptor (e.g. `eventfd`, `timerfd`, `io_uring`).
    AnonPoll {
        pid: u32,
        kfd: u32,
        reply: oneshot::Sender<Result<u32, Errno>>,
    },
    SetTty {
        pid: u32,
        tty: Option<u32>,
        tty_fds: Vec<u32>,
        reply: oneshot::Sender<()>,
    },
    GetProcTtyInfo {
        pid: u32,
        reply: oneshot::Sender<(u32, u32, Option<u32>)>, // (pgid, sid, ctty)
    },
    PtyHangup {
        number: u32,
        pgrp: u32,
        sid: u32,
    },
    /// Allocate a PTY owned by `pid`'s uid/gid and register `/dev/pts/<N>` in `DevPtsFs`.
    AllocPty {
        pid: u32,
        locked: bool,
        reply: oneshot::Sender<Result<PtyMasterHandle, Errno>>,
    },
    /// Register (or update owner of) `/dev/pts/<number>` in `DevPtsFs` (e.g. console/seat PTY).
    RegisterPty {
        number: u32,
        uid: u32,
        gid: u32,
        mode: u16,
        reply: oneshot::Sender<()>,
    },
    /// Check caller's uid/gid/ctty for opening `/dev/tty` or `/dev/pts/<N>`.
    GetProcCredAndCtty {
        pid: u32,
        reply: oneshot::Sender<Result<ProcCredAndCtty, Errno>>,
    },

    // ---- Host Control & Inspection ----
    CommitCowfsNow {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Inspect {
        reply: oneshot::Sender<HostInspect>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<bool, String>>,
    },
}

/// Cloneable `Send + Sync` handle used by guest threads, seat servers, and CLI tests
/// to communicate with the Kernel Actor.
#[derive(Clone)]
pub struct KernelClient {
    pub tx: mpsc::UnboundedSender<KernelCmd>,
    pub wake: Arc<WakeBus>,
    pub ptys: Arc<PtyTable>,
    pub futexes: Arc<FutexTable>,
}

impl KernelClient {
    /// Blocking RPC helper for synchronous Wasmtime host functions.
    pub fn call_sync<R>(&self, make: impl FnOnce(oneshot::Sender<R>) -> KernelCmd) -> R {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(make(tx));
        rx.blocking_recv().expect("kernel actor shut down")
    }

    /// Non-panicking blocking RPC helper for teardown/cleanup paths after shutdown.
    pub fn try_call_sync<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<R>) -> KernelCmd,
    ) -> Option<R> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(make(tx)).ok()?;
        rx.blocking_recv().ok()
    }

    /// Deadline-bounded blocking RPC helper that returns `Err(Errno::ETIMEDOUT)` if `deadline`
    /// expires before the Kernel Actor replies, or `Err(Errno::EIO)` if the actor channel closed.
    pub fn try_call_sync_deadline<R>(
        &self,
        deadline: Instant,
        make: impl FnOnce(oneshot::Sender<R>) -> KernelCmd,
    ) -> Result<R, Errno> {
        if Instant::now() >= deadline {
            return Err(Errno::ETIMEDOUT);
        }
        let (tx, mut rx) = oneshot::channel();
        self.tx.send(make(tx)).map_err(|_| Errno::EIO)?;
        let mut spins = 0u32;
        loop {
            match rx.try_recv() {
                Ok(val) => return Ok(val),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => return Err(Errno::EIO),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(Errno::ETIMEDOUT);
                    }
                    if spins < 8 {
                        spins += 1;
                        std::thread::yield_now();
                    } else {
                        let remain = deadline.saturating_duration_since(now);
                        std::thread::sleep(remain.min(Duration::from_millis(1)));
                    }
                }
            }
        }
    }

    /// Async RPC helper for Tokio tasks (seat server, CLI, tests).
    pub async fn call_async<R>(&self, make: impl FnOnce(oneshot::Sender<R>) -> KernelCmd) -> R {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(make(tx));
        rx.await.expect("kernel actor shut down")
    }

    pub fn send_fire_and_forget(&self, cmd: KernelCmd) {
        let _ = self.tx.send(cmd);
    }
}

/// Helper to build a JSON `abi::Return::Ok`.
pub fn ret_ok<T: Serialize>(val: T) -> abi::Return {
    abi::Return::Ok(serde_json::to_value(val).unwrap_or(Value::Null))
}

/// Helper to build a JSON `abi::Return::Err`.
pub fn ret_err(err: impl Into<Error>) -> abi::Return {
    abi::Return::Err(err.into())
}
