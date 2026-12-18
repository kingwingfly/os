//! Complete POSIX [`vfs::Filesystem`] driver (`CowFs`) layered over `os-cowtree` single-map
//! Merkle CoW B+trees and pluggable [`HeadStore`] / [`PackStore`] backends (`contract.md` §2.5,
//! §2.15, §3, §5; #77).

use crate::inode::{DirIndexValue, DirItemValue, ExtentDataValue, InodeItem};
use crate::orphan;
use abi::Errno;
use abi::contract::FsCapabilities;
use abi::fs::{
    Access, Conflict, DirEntry, DirPage, Entry, FILE_MAX, FileType, FsId, Handle, LockFamily,
    LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags, SetAttr, StatFs,
    Stop, Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
};
use abi::volume::{CowfsInfoResp, CowfsSubvolEntry};
use cowtree::store::CommitOutcome;
use cowtree::{
    Arena, ArenaConfig, ArenaStats, BLOCK_SIZE, COWFS_FORMAT_VERSION, CommitRequest, CowTree,
    Digest, ENVELOPE_ROOT_NODE_LEVEL, EnvelopeKind, ForkRequest, HeadStore, INLINE_MAX_BYTES,
    KIND_DIR_INDEX, KIND_DIR_ITEM, KIND_EXTENT_DATA, KIND_INODE_ITEM, KIND_INODE_REF,
    KIND_XATTR_ITEM, Node, PACK_FLAG_ENC_AES256GCM, PackBuilder, PackMeta, PackStore, PackWriter,
    ROOT_FEATURE_ACCOUNTING, ROOT_FEATURE_RAW_BLOCK, ROOT_FEATURE_SUBVOL_CATALOG, RoPinGuard,
    RootObject, SUBVOL_FIRST_ID, SUBVOL_FLAG_READ_ONLY, SUBVOL_TOP_LEVEL_ID, SnapshotRecord,
    SubvolCatalog, SubvolCatalogEntry, TreeKey, TreeOverlay, VolumeCryptoContext,
    VolumeEncryptionMeta, VolumeHead, VolumeId, WriterLease, WriterMode, digest_to_hex,
    inspect_outer_envelope, inspect_outer_envelope_verified, is_encrypted_envelope, sha384,
    verify_block_digest,
};
use os_core::acl::Entries;
use os_core::inode;
use os_core::permissions::{EXEC, Identity, Node as PermNode, READ, WRITE, created};
use os_core::xattr::{self, Space};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use vfs::{BoxFuture, Cred, DIR_PAGE_MAX, Filesystem, Result, profiles};

/// Root directory inode number inside every `os-cowfs` subvolume.
pub const ROOT_INO: u64 = 1;
/// Default primary subvolume name (`contract.md` §2.15).
pub const DEFAULT_SUBVOL: &str = "@";
/// Maximum dirty transaction-group commit deadline while dirty (`contract.md` §2.15: 5 seconds).
pub const DIRTY_COMMIT_DEADLINE_SECS: u64 = 5;
/// Root-inode xattr recording an optional volume label.
pub const XATTR_COWFS_LABEL: &str = "trusted.cowfs.label";
/// Root-inode xattr recording the Discoverable Partition Specification (DPS) volume role
/// (`esp`, `root`, `usr`, `var`, or `home`).
pub const XATTR_COWFS_ROLE: &str = abi::volume::XATTR_COWFS_ROLE;
/// Root-inode xattr recording the root layout version (e.g. `"amutable-v1"`).
pub const XATTR_COWFS_LAYOUT_VERSION: &str = abi::volume::XATTR_COWFS_LAYOUT_VERSION;
/// Root-inode xattr recording the 96-hex SHA-384 digest of the immutable base `/etc` manifest.
pub const XATTR_COWFS_ETC_SHA384: &str = abi::volume::XATTR_COWFS_ETC_SHA384;
/// Canonical Phase 4 amutable root layout version stamped on fresh roots.
pub const AMUTABLE_LAYOUT_VERSION: &str = abi::volume::AMUTABLE_LAYOUT_V1;
/// Root-inode xattr recording whether `systemd-repart` marked this volume for factory reset
/// (`"yes"` or `"no"`).
pub const XATTR_REPART_FACTORY_RESET: &str = "trusted.repart.factory_reset";
/// Root-inode xattr recording the logical target size in bytes managed by `systemd-repart`.
pub const XATTR_REPART_SIZE_BYTES: &str = "trusted.repart.size_bytes";
/// Root-inode xattr recording the `systemd-repart` partition type
/// (`esp|root|usr|var|home|swap|linux-generic`).
pub const XATTR_REPART_TYPE: &str = "trusted.repart.type";
/// Root-inode xattr recording the canonical lowercase RFC 4122 UUID assigned by `systemd-repart`.
pub const XATTR_REPART_UUID: &str = "trusted.repart.uuid";
/// Allowed values for [`XATTR_COWFS_ROLE`] (`trusted.cowfs.role`).
pub const VALID_COWFS_ROLES: [&str; 5] = ["esp", "root", "usr", "var", "home"];
/// Allowed values for [`XATTR_REPART_TYPE`] (`trusted.repart.type`).
pub const VALID_REPART_TYPES: [&str; 7] = [
    "esp",
    "root",
    "usr",
    "var",
    "home",
    "swap",
    "linux-generic",
];

/// Returns `true` if `role` is one of the five DPS volume roles (`esp|root|usr|var|home`).
pub fn is_valid_cowfs_role(role: &str) -> bool {
    VALID_COWFS_ROLES.contains(&role)
}

/// Returns `true` if `part_type` is a valid `systemd-repart` partition type.
pub fn is_valid_repart_type(part_type: &str) -> bool {
    VALID_REPART_TYPES.contains(&part_type)
}

/// Returns `true` if `hex` is a canonical 96-character lowercase hexadecimal SHA-384 digest.
pub fn is_valid_sha384_hex(hex: &str) -> bool {
    hex.len() == 96
        && hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
/// Max single read/write byte count (Linux `MAX_RW_COUNT`).
const RW_MAX: usize = 0x7fff_f000;

/// Monotonic global open-ref counter so an `OpenRef` from an earlier mount can never collide with
/// a fresh mount (`EBADF`).
static NEXT_OPEN_ID: AtomicU64 = AtomicU64::new(1);

/// Clock returning `(sec, nsec)` since Unix epoch.
pub type CowFsClock = Rc<dyn Fn() -> Timespec>;

pub fn zero_clock() -> CowFsClock {
    Rc::new(|| Timespec { sec: 0, nsec: 0 })
}

/// Mount mode for opening an `os-cowfs` volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CowFsOpenMode {
    ReadWrite(WriterMode),
    ReadOnly,
    Snapshot(String),
    Pinned {
        head: VolumeHead,
        snapshot: Option<String>,
    },
}

/// Configuration for opening a [`CowFs`] instance.
#[derive(Clone)]
pub struct CowFsConfig {
    pub subvol: String,
    /// `true` when the caller explicitly requested `subvol=<name>` (overriding persisted default).
    pub subvol_explicit: bool,
    /// Optional numeric subvolume ID (`subvolid=5` for top-level admin view, or `>= 256`).
    pub subvolid: Option<u64>,
    pub capabilities: FsCapabilities,
    pub arena: ArenaConfig,
    pub clock: CowFsClock,
    /// Optional logical capacity ceiling (bytes) reported in `statfs` and enforced on write.
    pub capacity_bytes: Option<u64>,
    /// Optional callback invoked (outside `RefCell` borrows) whenever the mount transitions from
    /// clean to dirty (`first_dirty_at: None -> Some`) or rolls back a failed commit to dirty,
    /// allowing hosts to arm the 5-second dirty commit deadline timer (`contract.md` §2.15).
    pub on_dirty: Option<Rc<dyn Fn()>>,
    /// When `true`, `CowFs::open` skips automatic orphan reaping so callers (e.g., Stage 1 boot)
    /// can run `verify_head` on the exact acquired/forked head before any mutation, then call
    /// [`CowFs::reap_orphans`] once verification succeeds.
    pub defer_orphan_reap: bool,
    /// Optional Wave E symmetric Option 2 encryption context (`mode`, active write
    /// `(LineageId, KeyEpoch)`, and shared `Arc<LineageKeyring>`).
    ///
    /// When `None`, `CowFs` operates in unencrypted mode and refuses `COWE` v2 encrypted roots /
    /// `PACK_FLAG_ENC_AES256GCM` blocks with `Errno::EACCES`. When `Some` with `Encrypted`,
    /// `CowFs` fails closed against plaintext nodes or blocks (`Errno::EIO`).
    pub crypto: Option<VolumeCryptoContext>,
}

impl CowFsConfig {
    pub fn local_native(clock: CowFsClock) -> Self {
        Self {
            subvol: DEFAULT_SUBVOL.to_string(),
            subvol_explicit: false,
            subvolid: None,
            capabilities: profiles::COWFS_LOCAL_NATIVE,
            arena: ArenaConfig::platform_default(),
            clock,
            capacity_bytes: None,
            on_dirty: None,
            defer_orphan_reap: false,
            crypto: None,
        }
    }

    pub fn remote(clock: CowFsClock) -> Self {
        Self {
            capabilities: profiles::COWFS_REMOTE,
            ..Self::local_native(clock)
        }
    }

    pub fn local_browser(clock: CowFsClock) -> Self {
        Self {
            subvol: DEFAULT_SUBVOL.to_string(),
            subvol_explicit: false,
            subvolid: None,
            capabilities: profiles::COWFS_LOCAL_BROWSER,
            arena: ArenaConfig::fixed_32mib(),
            clock,
            capacity_bytes: None,
            on_dirty: None,
            defer_orphan_reap: false,
            crypto: None,
        }
    }

    pub fn with_arena(mut self, arena: ArenaConfig) -> Self {
        self.arena = arena;
        self
    }

    pub fn with_subvol(mut self, subvol: impl Into<String>) -> Self {
        self.subvol = subvol.into();
        self.subvol_explicit = true;
        self
    }

    pub fn with_subvolid(mut self, id: u64) -> Self {
        self.subvolid = Some(id);
        self
    }

    pub fn with_capacity(mut self, bytes: u64) -> Self {
        self.capacity_bytes = Some(bytes);
        self
    }

    pub fn with_on_dirty(mut self, cb: Rc<dyn Fn()>) -> Self {
        self.on_dirty = Some(cb);
        self
    }

    pub fn with_defer_orphan_reap(mut self, defer: bool) -> Self {
        self.defer_orphan_reap = defer;
        self
    }

    /// Attach a Wave E [`VolumeCryptoContext`] for Option 2 encrypted (or explicitly
    /// `PublicUnencrypted`) mounts.
    pub fn with_crypto(mut self, crypto: VolumeCryptoContext) -> Self {
        self.crypto = Some(crypto);
        self
    }
}

#[derive(Clone, Copy)]
struct SubvolCtx<'a> {
    subvol: &'a str,
    fs_id: &'a FsId,
}

type SubvolIno = (String, u64);
type SubvolOverlayOps = (String, Vec<(TreeKey, Option<Vec<u8>>)>);

struct OpenRecord {
    subvol: String,
    ino: u64,
    generation: u64,
    access: Access,
    cred: Identity,
}

#[derive(Clone, Copy)]
struct Lock {
    owner: u64,
    family: LockFamily,
    kind: LockKind,
    range: LockRange,
}

impl Lock {
    fn conflicts(self, other: Lock) -> bool {
        self.owner != other.owner
            && self.family == other.family
            && self.range.overlaps(other.range)
            && (self.kind == LockKind::Exclusive || other.kind == LockKind::Exclusive)
    }
}

struct Waiter {
    subvol: String,
    ino: u64,
    lock: Lock,
    waker: Waker,
}

fn carve(locks: &mut Vec<Lock>, owner: u64, family: LockFamily, range: LockRange) {
    let mut pieces = Vec::new();
    locks.retain(|lock| {
        let cut = lock.owner == owner && lock.family == family && lock.range.overlaps(range);
        if cut {
            pieces.extend(
                lock.range
                    .minus(range)
                    .into_iter()
                    .flatten()
                    .map(|rest| Lock {
                        range: rest,
                        ..*lock
                    }),
            );
        }
        !cut
    });
    locks.extend(pieces);
}

#[derive(Default)]
pub(crate) struct AsyncMutex {
    held: Cell<bool>,
    next_id: Cell<u64>,
    notified: Cell<Option<u64>>,
    waiters: RefCell<BTreeMap<u64, Waker>>,
}

pub(crate) struct AsyncMutexGuard<'a>(&'a AsyncMutex);
struct AsyncMutexWait<'a> {
    lock: &'a AsyncMutex,
    id: u64,
}

impl Drop for AsyncMutexWait<'_> {
    fn drop(&mut self) {
        self.lock.waiters.borrow_mut().remove(&self.id);
        if self.lock.notified.get() == Some(self.id) {
            self.lock.notified.set(None);
            if !self.lock.held.get() {
                self.lock.wake_next();
            }
        }
    }
}

impl Drop for AsyncMutexGuard<'_> {
    fn drop(&mut self) {
        self.0.held.set(false);
        self.0.wake_next();
    }
}

impl AsyncMutex {
    fn wake_next(&self) {
        if let Some((next_id, waker)) = self.waiters.borrow_mut().pop_first() {
            self.notified.set(Some(next_id));
            waker.wake();
        } else {
            self.notified.set(None);
        }
    }

    pub(crate) async fn lock(&self) -> AsyncMutexGuard<'_> {
        let id = self.next_id.get();
        self.next_id.set(id.wrapping_add(1));
        let _wait = AsyncMutexWait { lock: self, id };
        poll_fn(|cx| {
            if !self.held.replace(true) {
                self.waiters.borrow_mut().remove(&id);
                if self.notified.get() == Some(id) {
                    self.notified.set(None);
                }
                Poll::Ready(AsyncMutexGuard(self))
            } else {
                self.waiters.borrow_mut().insert(id, cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

struct PendingCommit {
    commit_req: Rc<CommitRequest>,
    /// Decoded next root object for fast retirement while unlocked; scrubbed to `None` on
    /// `lock_and_purge_plaintext_caches()` so zero decoded metadata remains while locked and
    /// re-decoded from the committed ciphertext root node upon reconciliation after unlock.
    next_root_obj: Option<RootObject>,
}

#[derive(Clone)]
enum ViewPublication {
    Commit(CommitRequest),
    Receive(
        cowtree::ReceiveCommitRequest,
        Digest,
        abi::volume::CowfsReceiveResp,
    ),
}

struct DecodedPendingView {
    root: RootObject,
    generations: BTreeMap<String, u64>,
    allocated: u64,
    inodes: u64,
}

struct PendingView {
    publication: ViewPublication,
    /// Scrubbed to `None` on `lock_and_purge_plaintext_caches()` while retaining the non-secret
    /// dispatched `publication` (`op_id` + encrypted envelopes) for receipt reconciliation.
    decoded: Option<DecodedPendingView>,
}

struct CommittingGroup {
    first_dirty_at: Option<Timespec>,
    overlays: BTreeMap<String, TreeOverlay>,
    dirty_blocks: HashMap<Digest, (Rc<Vec<u8>>, usize)>,
    dirty_block_bytes: usize,
    /// Retained across an ambiguous `EIO` from `commit_head` so retry replays the exact same
    /// `op_id` + payload and resolves its receipt instead of self-fencing (`ESTALE`).
    pending: Option<PendingCommit>,
}

struct CowFsState {
    head: VolumeHead,
    root_obj: RootObject,
    /// Cached `ROOT_INO` generation per subvolume so `open_subvol_view` works synchronously.
    subvol_root_generations: BTreeMap<String, u64>,
    /// Live mounted secondary subvolume views (`open_subvol_view` increments, `Drop` decrements).
    active_subvol_views: HashMap<String, usize>,
    lease: Option<WriterLease>,
    ro_pin: Option<Box<dyn RoPinGuard>>,
    recovery_root: Option<Digest>,
    forked_from: Option<VolumeId>,
    fenced: bool,
    /// The fenced overlay remains readable here after a durable recovery fork.
    overlay_saved_to_fork: bool,
    closed: bool,
    /// True once an explicit user mutation (not an internal `relatime` update) has been staged.
    user_modified: bool,
    /// Timestamp when the live overlay first became dirty (drives the 5s dirty commit deadline).
    first_dirty_at: Option<Timespec>,
    /// Nesting counter suppressing automatic backpressure/deadline commits during multi-file
    /// atomic transactions (e.g., ESP default kernel+initramfs upgrades).
    defer_auto_commit: u32,
    /// Live uncommitted B+tree mutations keyed by subvolume name (e.g., `"@"`, `"@home"`).
    overlays: BTreeMap<String, TreeOverlay>,
    /// Uncommitted data blocks keyed by SHA-256 digest: `(bytes, refcount)`.
    dirty_blocks: HashMap<Digest, (Rc<Vec<u8>>, usize)>,
    dirty_block_bytes: usize,
    /// Frozen transaction group currently committing to storage (or awaiting EIO reconciliation).
    committing: Option<CommittingGroup>,
    pending_view: Option<Rc<PendingView>>,
    /// Set when a scrubbed dispatched commit/view settled (`Committed`) while the vault was locked
    /// so `root_obj` could not yet be decoded; reloaded on first unlocked read/commit.
    root_obj_needs_reload: bool,
    /// Open-file reference tracking (per-mount instance, isolated per `(subvol, ino)`).
    opens: HashMap<u64, OpenRecord>,
    open_counts: HashMap<SubvolIno, u32>,
    locks: HashMap<SubvolIno, Vec<Lock>>,
    waiters: HashMap<u64, Waiter>,
    next_waiter: u64,
    /// Persisted allocated out-of-line extent bytes (for `statfs` & optional capacity checks).
    allocated_bytes: u64,
    inode_count: u64,
}

impl CowFsState {
    fn subvol_root(&self, subvol: &str) -> Result<Digest> {
        self.root_obj
            .subvols
            .get(subvol)
            .copied()
            .ok_or(Errno::ENOENT)
    }

    fn overlay_mut(&mut self, subvol: &str) -> &mut TreeOverlay {
        if !self.overlays.contains_key(subvol) {
            self.overlays.insert(subvol.to_string(), TreeOverlay::new());
        }
        self.overlays.get_mut(subvol).unwrap()
    }

    /// Record the earliest dirty transition timestamp, returning `true` iff `first_dirty_at`
    /// transitioned from `None` to `Some(now)`.
    fn mark_dirty(&mut self, now: Timespec) -> bool {
        if self.first_dirty_at.is_none() {
            self.first_dirty_at = Some(now);
            true
        } else {
            false
        }
    }

    fn oldest_dirty_at(&self) -> Option<Timespec> {
        let committing_at = self.committing.as_ref().and_then(|c| c.first_dirty_at);
        match (self.first_dirty_at, committing_at) {
            (Some(a), Some(b)) => {
                if (a.sec, a.nsec) <= (b.sec, b.nsec) {
                    Some(a)
                } else {
                    Some(b)
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn stage_dirty_block(&mut self, digest: Digest, bytes: Rc<Vec<u8>>) {
        if let Some((_, count)) = self.dirty_blocks.get_mut(&digest) {
            *count += 1;
        } else {
            let sz = bytes.len();
            self.dirty_blocks.insert(digest, (bytes, 1));
            self.dirty_block_bytes += sz;
        }
    }

    fn unstage_dirty_block(&mut self, digest: &Digest) {
        let remove = if let Some((_, count)) = self.dirty_blocks.get_mut(digest) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove && let Some((bytes, _)) = self.dirty_blocks.remove(digest) {
            self.dirty_block_bytes = self.dirty_block_bytes.saturating_sub(bytes.len());
        }
    }

    fn total_dirty_bytes(&self) -> usize {
        let live_ov: usize = self.overlays.values().map(TreeOverlay::dirty_bytes).sum();
        let committing_bytes = self.committing.as_ref().map_or(0, |c| {
            c.overlays
                .values()
                .map(TreeOverlay::dirty_bytes)
                .sum::<usize>()
                + c.dirty_block_bytes
        });
        live_ov + self.dirty_block_bytes + committing_bytes
    }

    fn is_live_dirty(&self) -> bool {
        self.overlays.values().any(|o| !o.is_empty()) || !self.dirty_blocks.is_empty()
    }

    fn is_dirty(&self) -> bool {
        self.is_live_dirty() || self.committing.is_some() || self.pending_view.is_some()
    }

    fn combined_read_overlay(&self, subvol: &str) -> TreeOverlay {
        let live = self.overlays.get(subvol);
        let committing = self
            .committing
            .as_ref()
            .and_then(|c| c.overlays.get(subvol));
        match (committing, live) {
            (Some(c), Some(l)) => c.merged_with(l),
            (Some(c), None) => c.clone(),
            (None, Some(l)) => l.clone(),
            (None, None) => TreeOverlay::new(),
        }
    }

    fn dirty_block_bytes(&self, digest: &Digest) -> Option<Rc<Vec<u8>>> {
        if let Some((bytes, _)) = self.dirty_blocks.get(digest) {
            return Some(Rc::clone(bytes));
        }
        if let Some(c) = &self.committing
            && let Some((bytes, _)) = c.dirty_blocks.get(digest)
        {
            return Some(Rc::clone(bytes));
        }
        None
    }

    fn rollback_committing(&mut self) -> bool {
        let Some(c) = self.committing.take() else {
            return false;
        };
        let was_none = self.first_dirty_at.is_none();
        for (sv, ov) in c.overlays {
            self.overlays.entry(sv).or_default().merge_under(ov);
        }
        for (digest, (bytes, count)) in c.dirty_blocks {
            if let Some((_, live_cnt)) = self.dirty_blocks.get_mut(&digest) {
                *live_cnt = live_cnt.saturating_add(count);
            } else {
                let sz = bytes.len();
                self.dirty_blocks.insert(digest, (bytes, count));
                self.dirty_block_bytes = self.dirty_block_bytes.saturating_add(sz);
            }
        }
        if let Some(prev) = c.first_dirty_at {
            self.first_dirty_at = Some(match self.first_dirty_at {
                Some(cur) if (cur.sec, cur.nsec) < (prev.sec, prev.nsec) => cur,
                _ => prev,
            });
        }
        was_none && self.first_dirty_at.is_some()
    }

    fn deadlocks(&self, subvol: &str, ino: u64, wanted: Lock) -> bool {
        let mut pending = vec![(subvol.to_string(), ino, wanted)];
        let mut visited = HashSet::new();
        while let Some((sv, ino, wanted_lock)) = pending.pop() {
            for held in self.locks.get(&(sv, ino)).into_iter().flatten() {
                if !held.conflicts(wanted_lock) {
                    continue;
                }
                if held.owner == wanted.owner {
                    return true;
                }
                if visited.insert(held.owner) {
                    pending.extend(
                        self.waiters
                            .values()
                            .filter(|waiter| {
                                waiter.lock.owner == held.owner
                                    && waiter.lock.family == wanted.family
                            })
                            .map(|waiter| (waiter.subvol.clone(), waiter.ino, waiter.lock)),
                    );
                }
            }
        }
        false
    }
}

struct CommitRollbackGuard<'a, H: HeadStore + 'static, P: PackStore + 'static> {
    fs: &'a CowFs<H, P>,
    armed: bool,
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Drop for CommitRollbackGuard<'_, H, P> {
    fn drop(&mut self) {
        if self.armed {
            if self.fs.crypto_is_locked() {
                self.fs.purge_plaintext_caches_and_overlays();
                return;
            }
            let restored_dirty = {
                let mut st = self.fs.state.borrow_mut();
                st.rollback_committing()
            };
            self.fs.sync_arena_dirty();
            if restored_dirty {
                self.fs.notify_dirty();
            }
        }
    }
}

/// RAII guard that suppresses automatic backpressure and dirty-deadline commits while held.
pub struct DeferredAutoCommitGuard<'a, H: HeadStore + 'static, P: PackStore + 'static> {
    fs: &'a CowFs<H, P>,
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Drop for DeferredAutoCommitGuard<'_, H, P> {
    fn drop(&mut self) {
        let resumed = {
            let mut st = self.fs.state.borrow_mut();
            st.defer_auto_commit = st.defer_auto_commit.saturating_sub(1);
            st.defer_auto_commit == 0
        };
        if resumed {
            self.fs.notify_dirty();
        }
    }
}

/// MIT pure-Rust POSIX Copy-on-Write filesystem driver (`FsType::Cowfs`).
pub struct CowFs<H: HeadStore + 'static, P: PackStore + 'static> {
    fs_id: FsId,
    volume_id: VolumeId,
    subvol: String,
    read_only: bool,
    /// Set when mounted via `CowFsOpenMode::Snapshot(name)`; pins the mount immutably to that snapshot.
    pinned_snapshot: Option<String>,
    capabilities: FsCapabilities,
    capacity_bytes: Option<u64>,
    root_generation: u64,
    clock: CowFsClock,
    on_dirty: Option<Rc<dyn Fn()>>,
    head_store: Rc<H>,
    pack_store: Rc<P>,
    crypto: RefCell<Option<VolumeCryptoContext>>,
    crypto_lock_epoch: Cell<u64>,
    arena: RefCell<Arena>,
    state: RefCell<CowFsState>,
    /// Serializes mutating read-modify-stage windows (lock hierarchy: ALWAYS `op_lock` -> `commit_lock`).
    op_lock: AsyncMutex,
    view_change: AsyncMutex,
    commit_lock: AsyncMutex,
    renewal_lock: AsyncMutex,
    publication_attempt: Cell<u64>,
}

/// Serialized `(digest, bytes)` node list created when formatting or reformatting a volume.
pub type InitialVolumeNodes = Vec<(Digest, Vec<u8>)>;

struct EncodedAcls {
    access: Option<Vec<u8>>,
    default: Option<Vec<u8>>,
}

impl<H: HeadStore + 'static, P: PackStore + 'static> CowFs<H, P> {
    /// Return a cheap clone of this mount's active Wave E [`VolumeCryptoContext`], if configured.
    pub fn crypto(&self) -> Option<VolumeCryptoContext> {
        self.crypto.borrow().clone()
    }

    /// Update this mount's Wave E [`VolumeCryptoContext`] (e.g. after rotating to `key_epoch + 1`
    /// via `RotateKeyEpoch` or merging newly unwrapped historical/parent lineage keys).
    ///
    /// If `crypto.is_locked()`, also immediately purges and zeroizes all decoded plaintext caches
    /// and dirty uncommitted overlays/buffers via [`Self::lock_and_purge_plaintext_caches`].
    pub fn set_crypto(&self, crypto: VolumeCryptoContext) {
        if crypto.is_locked() {
            self.crypto_lock_epoch
                .set(self.crypto_lock_epoch.get().wrapping_add(1));
            let prev = self
                .crypto
                .borrow_mut()
                .replace(VolumeCryptoContext::locked_encrypted());
            drop(prev);
            self.purge_plaintext_caches_and_overlays();
        } else {
            *self.crypto.borrow_mut() = Some(crypto);
        }
    }

    /// Returns `true` when this mount's encrypted Wave E context is locked (`mode == Encrypted`
    /// with `keyring == None`).
    pub fn crypto_is_locked(&self) -> bool {
        self.crypto
            .borrow()
            .as_ref()
            .is_some_and(VolumeCryptoContext::is_locked)
    }

    #[inline]
    fn check_crypto_unlocked(&self) -> Result<()> {
        if self.crypto_is_locked() {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    #[inline]
    fn check_crypto_epoch(&self, start_epoch: u64) -> Result<()> {
        if self.crypto_is_locked() || self.crypto_lock_epoch.get() != start_epoch {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    #[inline]
    fn cow_tree(&self) -> CowTree<'_, H> {
        CowTree::with_live_crypto(
            &*self.head_store,
            &self.arena,
            &self.crypto,
            Some(&self.crypto_lock_epoch),
        )
    }

    /// Returns the non-secret idempotency `op_id` of an already-dispatched commit or view
    /// publication awaiting receipt reconciliation (preserved across
    /// [`Self::lock_and_purge_plaintext_caches`] so uncertain commits can reconcile after unlock).
    pub fn pending_commit_op_id(&self) -> Option<[u8; 16]> {
        let st = self.state.borrow();
        if let Some(op_id) = st
            .committing
            .as_ref()
            .and_then(|c| c.pending.as_ref())
            .map(|p| p.commit_req.op_id)
        {
            return Some(op_id);
        }
        st.pending_view.as_ref().map(|pv| match &pv.publication {
            ViewPublication::Commit(r) => r.op_id,
            ViewPublication::Receive(r, ..) => r.op_id,
        })
    }

    fn scrub_unencrypted_nodes(nodes: &mut Vec<(Digest, Vec<u8>)>) {
        nodes.retain_mut(|(_, raw)| {
            if is_encrypted_envelope(raw) {
                true
            } else {
                cowtree::zeroize_bytes(raw);
                false
            }
        });
    }

    async fn decode_committed_root_obj(
        &self,
        root_digest: &Digest,
        put_nodes: &[(Digest, Vec<u8>)],
    ) -> Result<RootObject> {
        let start_lock_epoch = self.crypto_lock_epoch.get();
        self.check_crypto_unlocked()?;
        let raw = if let Some((_, bytes)) = put_nodes.iter().find(|(d, _)| d == root_digest) {
            bytes.clone()
        } else {
            self.head_store.get_node(root_digest).await?
        };
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            return Err(Errno::EACCES);
        }
        let guard = self.crypto.borrow();
        Self::decode_root_bytes(guard.as_ref(), root_digest, &raw)
    }

    async fn ensure_root_obj_loaded(&self) -> Result<()> {
        let root_digest = {
            let st = self.state.borrow();
            if !st.root_obj_needs_reload {
                return Ok(());
            }
            st.head.root
        };
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let root_obj = self.decode_committed_root_obj(&root_digest, &[]).await?;
        let gens = self.root_generations(&self.cow_tree(), &root_obj).await?;
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            return Err(Errno::EACCES);
        }
        let mut st = self.state.borrow_mut();
        if st.root_obj_needs_reload && st.head.root == root_digest {
            st.allocated_bytes = root_obj.allocated_bytes;
            st.inode_count = root_obj.inode_count;
            st.root_obj = root_obj;
            st.subvol_root_generations = gens;
            st.root_obj_needs_reload = false;
        }
        Ok(())
    }

    fn purge_plaintext_caches_and_overlays(&self) {
        self.arena.borrow_mut().purge_and_zeroize_clean_caches();
        {
            let mut st = self.state.borrow_mut();
            for (_, mut ov) in std::mem::take(&mut st.overlays) {
                ov.clear_and_zeroize();
            }
            for (_, (mut bytes, _)) in std::mem::take(&mut st.dirty_blocks) {
                if let Some(buf) = Rc::get_mut(&mut bytes) {
                    cowtree::zeroize_bytes(buf);
                }
            }
            st.dirty_block_bytes = 0;
            st.first_dirty_at = None;
            if let Some(mut committing) = st.committing.take() {
                for (_, mut ov) in std::mem::take(&mut committing.overlays) {
                    ov.clear_and_zeroize();
                }
                for (_, (mut bytes, _)) in std::mem::take(&mut committing.dirty_blocks) {
                    if let Some(buf) = Rc::get_mut(&mut bytes) {
                        cowtree::zeroize_bytes(buf);
                    }
                }
                committing.dirty_block_bytes = 0;
                committing.first_dirty_at = None;
                // Preserve strictly non-secret reconciliation state (`op_id` + encrypted `COWE`
                // envelopes) for an already-dispatched commit so an uncertain reply can still
                // reconcile its receipt after unlock without self-fencing (`ESTALE`).
                if let Some(mut pending) = committing.pending.take() {
                    pending.next_root_obj = None;
                    Self::scrub_unencrypted_nodes(&mut Rc::make_mut(&mut pending.commit_req).put_nodes);
                    committing.pending = Some(pending);
                    st.committing = Some(committing);
                }
            }
            if let Some(pv) = st.pending_view.take() {
                let mut publication = pv.publication.clone();
                match &mut publication {
                    ViewPublication::Commit(r) => Self::scrub_unencrypted_nodes(&mut r.put_nodes),
                    ViewPublication::Receive(r, ..) => {
                        Self::scrub_unencrypted_nodes(&mut r.put_nodes)
                    }
                }
                st.pending_view = Some(Rc::new(PendingView {
                    publication,
                    decoded: None,
                }));
            }
        }
        self.arena.borrow_mut().set_dirty_bytes(0);
    }

    /// Lock an encrypted mount fail-closed (`VolumeCryptoContext::locked_encrypted()`), drop its
    /// `Arc<LineageKeyring>` so `ZeroizeOnDrop` scrubs every DEK, and immediately purge & zeroize
    /// all cached decoded B+tree nodes, cached plaintext data blocks, and dirty uncommitted
    /// plaintext write overlays/buffers (both live and committing).
    ///
    /// No-op on unencrypted (`None` or `PublicUnencrypted`) mounts.
    pub fn lock_and_purge_plaintext_caches(&self) {
        let is_encrypted = self
            .crypto
            .borrow()
            .as_ref()
            .is_some_and(VolumeCryptoContext::is_encrypted);
        if !is_encrypted {
            return;
        }
        self.crypto_lock_epoch
            .set(self.crypto_lock_epoch.get().wrapping_add(1));
        let prev = self
            .crypto
            .borrow_mut()
            .replace(VolumeCryptoContext::locked_encrypted());
        drop(prev);
        self.purge_plaintext_caches_and_overlays();
    }

    fn decode_root_bytes(
        crypto: Option<&VolumeCryptoContext>,
        digest: &Digest,
        raw: &[u8],
    ) -> Result<RootObject> {
        match crypto {
            Some(ctx) => ctx.decode_root(digest, raw),
            None => {
                if is_encrypted_envelope(raw) {
                    return Err(Errno::EACCES);
                }
                RootObject::decode_verified(digest, raw)
            }
        }
    }

    fn encode_root_bytes_with_levels(
        crypto: Option<&VolumeCryptoContext>,
        root: &RootObject,
        subvol_levels: &BTreeMap<String, u8>,
    ) -> Result<(Digest, Vec<u8>)> {
        match crypto {
            Some(ctx) => ctx.encode_root_with_levels(root, subvol_levels),
            None => root.encode(),
        }
    }

    async fn resolve_subvol_levels(
        &self,
        is_encrypted: bool,
        root: &RootObject,
        pending_nodes: &[(Digest, Vec<u8>)],
    ) -> Result<BTreeMap<String, u8>> {
        let mut levels = BTreeMap::new();
        if !is_encrypted {
            return Ok(levels);
        }
        let pending_map: HashMap<Digest, &[u8]> = pending_nodes
            .iter()
            .map(|(d, b)| (*d, b.as_slice()))
            .collect();
        for (name, digest) in &root.subvols {
            self.check_crypto_unlocked()?;
            let level = if let Some(&raw) = pending_map.get(digest) {
                if !is_encrypted_envelope(raw) {
                    return Err(Errno::EIO);
                }
                let meta = inspect_outer_envelope(raw)?;
                if meta.kind != EnvelopeKind::Node || meta.node_level == ENVELOPE_ROOT_NODE_LEVEL {
                    return Err(Errno::EIO);
                }
                meta.node_level
            } else if let Some(cached) = self.arena.borrow_mut().get_node(digest) {
                let lvl = cached.level();
                if lvl == ENVELOPE_ROOT_NODE_LEVEL {
                    return Err(Errno::EIO);
                }
                lvl
            } else {
                let raw = self.head_store.get_node(digest).await?;
                self.check_crypto_unlocked()?;
                if !is_encrypted_envelope(&raw) {
                    return Err(Errno::EIO);
                }
                let meta = inspect_outer_envelope_verified(digest, &raw)?;
                if meta.kind != EnvelopeKind::Node || meta.node_level == ENVELOPE_ROOT_NODE_LEVEL {
                    return Err(Errno::EIO);
                }
                meta.node_level
            };
            levels.insert(name.clone(), level);
        }
        Ok(levels)
    }

    fn encode_node_bytes(
        crypto: Option<&VolumeCryptoContext>,
        node: &Node,
    ) -> Result<(Digest, Vec<u8>)> {
        match crypto {
            Some(ctx) => ctx.encode_node(node),
            None => node.encode(),
        }
    }

    /// Build initial empty-volume metadata nodes (`RootObject` + root directory leaf) with an
    /// optional volume label xattr (`trusted.cowfs.label`), optional DPS role xattr
    /// (`trusted.cowfs.role`), and optional Wave E [`VolumeCryptoContext`].
    #[allow(clippy::too_many_arguments)]
    pub fn build_initial_volume_nodes_with_meta(
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
        role: Option<&str>,
        crypto: Option<&VolumeCryptoContext>,
    ) -> Result<(VolumeHead, InitialVolumeNodes)> {
        if let Some(lbl) = label
            && (lbl.contains('\0') || lbl.len() > 64)
        {
            return Err(Errno::EINVAL);
        }
        if let Some(r) = role
            && !is_valid_cowfs_role(r)
        {
            return Err(Errno::EINVAL);
        }
        let encryption = match crypto {
            None => None,
            Some(ctx) if !ctx.is_encrypted() => Some(VolumeEncryptionMeta::public_unencrypted()),
            Some(ctx) => {
                let pctx = ctx.active_pack_ctx()?.ok_or(Errno::EACCES)?;
                Some(VolumeEncryptionMeta::encrypted(
                    pctx.origin_lineage_id,
                    pctx.key_epoch,
                )?)
            }
        };
        let root_inode = InodeItem {
            file_type: FileType::Dir,
            mode: root_mode & 0o7777,
            nlink: 2,
            uid: root_uid,
            gid: root_gid,
            size: 0,
            generation: 1,
            atime: now,
            mtime: now,
            ctime: now,
            rdev: None,
            symlink_target: None,
            next_dir_index: 1,
            acl_present: false,
            default_acl_present: false,
        };
        let mut entries = vec![cowtree::LeafEntry {
            key: TreeKey::inode_item(ROOT_INO),
            value: root_inode.encode(),
        }];
        if let Some(lbl) = label
            && !lbl.is_empty()
        {
            entries.push(cowtree::LeafEntry {
                key: TreeKey::xattr_item(ROOT_INO, XATTR_COWFS_LABEL),
                value: lbl.as_bytes().to_vec(),
            });
        }
        if let Some(r) = role {
            entries.push(cowtree::LeafEntry {
                key: TreeKey::xattr_item(ROOT_INO, XATTR_COWFS_ROLE),
                value: r.as_bytes().to_vec(),
            });
        }
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        let leaf = Node::Leaf { entries };
        let (leaf_digest, leaf_bytes) = Self::encode_node_bytes(crypto, &leaf)?;

        let mut subvols = BTreeMap::new();
        subvols.insert(DEFAULT_SUBVOL.to_string(), leaf_digest);
        let root_obj = RootObject {
            format_version: COWFS_FORMAT_VERSION,
            features: ROOT_FEATURE_ACCOUNTING,
            volume_uuid: volume.0.clone(),
            subvols,
            next_ino: ROOT_INO + 1,
            generation: 1,
            parent_root: None,
            allocated_bytes: 0,
            inode_count: 1,
            subvol_catalog: None,
        };
        let mut subvol_levels = BTreeMap::new();
        subvol_levels.insert(DEFAULT_SUBVOL.to_string(), leaf.level());
        let (root_digest, root_bytes) =
            Self::encode_root_bytes_with_levels(crypto, &root_obj, &subvol_levels)?;

        let head = VolumeHead {
            format_version: COWFS_FORMAT_VERSION,
            volume,
            incarnation: 1,
            fence: 1,
            epoch: 0,
            root: root_digest,
            parent_volume: None,
            ephemeral_if_unmodified: false,
            modified: false,
            updated_at: now,
            encryption,
        };
        Ok((
            head,
            vec![(leaf_digest, leaf_bytes), (root_digest, root_bytes)],
        ))
    }

    /// Build initial empty-volume metadata nodes (`RootObject` + root directory leaf) with an
    /// optional volume label xattr (`trusted.cowfs.label`) and optional Wave E
    /// [`VolumeCryptoContext`].
    pub fn build_initial_volume_nodes_with_crypto(
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
        crypto: Option<&VolumeCryptoContext>,
    ) -> Result<(VolumeHead, InitialVolumeNodes)> {
        Self::build_initial_volume_nodes_with_meta(
            volume, root_uid, root_gid, root_mode, now, label, None, crypto,
        )
    }

    /// Build initial empty-volume metadata nodes with optional label (`trusted.cowfs.label`) and
    /// optional DPS role (`trusted.cowfs.role`).
    pub fn build_initial_volume_nodes_with_role(
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
        role: Option<&str>,
    ) -> Result<(VolumeHead, InitialVolumeNodes)> {
        Self::build_initial_volume_nodes_with_meta(
            volume, root_uid, root_gid, root_mode, now, label, role, None,
        )
    }

    /// Build initial empty-volume metadata nodes (`RootObject` + root directory leaf) for
    /// `format_volume` and `mkfs --force` reformatting, with an optional volume label xattr
    /// (`trusted.cowfs.label`).
    pub fn build_initial_volume_nodes_with_label(
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
    ) -> Result<(VolumeHead, InitialVolumeNodes)> {
        Self::build_initial_volume_nodes_with_crypto(
            volume, root_uid, root_gid, root_mode, now, label, None,
        )
    }

    /// Build initial empty-volume metadata nodes (`RootObject` + root directory leaf) for
    /// `format_volume` and `mkfs --force` reformatting.
    pub fn build_initial_volume_nodes(
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
    ) -> Result<(VolumeHead, InitialVolumeNodes)> {
        Self::build_initial_volume_nodes_with_label(
            volume, root_uid, root_gid, root_mode, now, None,
        )
    }

    /// Initialize a brand-new `os-cowfs` volume with optional label and Wave E
    /// [`VolumeCryptoContext`].
    #[allow(clippy::too_many_arguments)]
    pub async fn format_volume_with_crypto(
        head_store: &H,
        _pack_store: &P,
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
        crypto: Option<&VolumeCryptoContext>,
    ) -> Result<VolumeHead> {
        if let Some(v) = head_store.format_version().await?
            && v != COWFS_FORMAT_VERSION
        {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let (head, nodes) = Self::build_initial_volume_nodes_with_crypto(
            volume, root_uid, root_gid, root_mode, now, label, crypto,
        )?;
        head_store.create_volume(&head, &nodes).await
    }

    /// Initialize a brand-new `os-cowfs` volume (`mkfs.cowfs`) with optional label and optional
    /// DPS role (`trusted.cowfs.role` in `esp|root|usr|var|home`).
    #[allow(clippy::too_many_arguments)]
    pub async fn format_volume_with_role(
        head_store: &H,
        _pack_store: &P,
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
        role: Option<&str>,
    ) -> Result<VolumeHead> {
        if let Some(v) = head_store.format_version().await?
            && v != COWFS_FORMAT_VERSION
        {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let (head, nodes) = Self::build_initial_volume_nodes_with_role(
            volume, root_uid, root_gid, root_mode, now, label, role,
        )?;
        head_store.create_volume(&head, &nodes).await
    }

    /// Initialize a brand-new `os-cowfs` volume (`mkfs.cowfs`) with optional label and root dir inode `1`.
    #[allow(clippy::too_many_arguments)]
    pub async fn format_volume_with_label(
        head_store: &H,
        pack_store: &P,
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
        label: Option<&str>,
    ) -> Result<VolumeHead> {
        Self::format_volume_with_crypto(
            head_store, pack_store, volume, root_uid, root_gid, root_mode, now, label, None,
        )
        .await
    }

    /// Initialize a brand-new `os-cowfs` volume (`mkfs.cowfs`) with root directory inode `1`.
    pub async fn format_volume(
        head_store: &H,
        pack_store: &P,
        volume: VolumeId,
        root_uid: u32,
        root_gid: u32,
        root_mode: u16,
        now: Timespec,
    ) -> Result<VolumeHead> {
        Self::format_volume_with_label(
            head_store, pack_store, volume, root_uid, root_gid, root_mode, now, None,
        )
        .await
    }

    async fn release_open_handles(
        head_store: &H,
        lease: Option<WriterLease>,
        ro_pin: Option<Box<dyn RoPinGuard>>,
    ) {
        if let Some(pin) = ro_pin {
            let _ = head_store.unpin_ro_root(pin).await;
        }
        if let Some(l) = lease {
            if l.head.ephemeral_if_unmodified && !l.head.modified {
                let _ = head_store.delete_volume_with_lease(l, true).await;
            } else {
                let _ = head_store.release_writer(l).await;
            }
        }
    }

    async fn scan_subvol_accounting(
        tree: &CowTree<'_, H>,
        subvol_root: &Digest,
    ) -> Result<(u64, u64)> {
        let mut allocated_bytes = 0u64;
        let mut inode_count = 0u64;
        let mut start = TreeKey::new(0, 0, Vec::new());
        let end = TreeKey::new(u64::MAX, u8::MAX, Vec::new());
        loop {
            let batch = tree.scan_range(subvol_root, &start, &end, 512).await?;
            if batch.is_empty() {
                break;
            }
            let last = batch.last().unwrap().0.clone();
            let full = batch.len() == 512;
            for (k, raw) in batch {
                if k.kind == KIND_INODE_ITEM {
                    InodeItem::decode(&raw)?;
                    inode_count = inode_count.checked_add(1).ok_or(Errno::EIO)?;
                } else if k.kind == KIND_EXTENT_DATA
                    && let ExtentDataValue::Extent { len, .. } = ExtentDataValue::decode(&raw)?
                {
                    allocated_bytes = allocated_bytes
                        .checked_add(u64::from(len))
                        .ok_or(Errno::EIO)?;
                }
            }
            if !full {
                break;
            }
            let mut next_tail = last.tail;
            next_tail.push(0);
            start = TreeKey::new(last.ino, last.kind, next_tail);
        }
        Ok((allocated_bytes, inode_count.max(1)))
    }

    /// Recompute exact deduplicated `(allocated_bytes, inode_count)` across all remaining
    /// subvolumes after deleting a snapshot or snapshot source that may have diverged.
    async fn scan_remaining_subvols_accounting(
        tree: &CowTree<'_, H>,
        subvols: &BTreeMap<String, Digest>,
    ) -> Result<(u64, u64)> {
        let mut seen_roots: HashSet<Digest> = HashSet::new();
        let mut seen_extents: HashSet<(Digest, u32, u32)> = HashSet::new();
        let mut seen_inodes: HashSet<(u64, Digest)> = HashSet::new();
        let mut allocated_bytes = 0u64;
        let mut inode_count = 0u64;
        for &subvol_root in subvols.values() {
            if !seen_roots.insert(subvol_root) {
                continue;
            }
            let mut start = TreeKey::new(0, 0, Vec::new());
            let end = TreeKey::new(u64::MAX, u8::MAX, Vec::new());
            loop {
                let batch = tree.scan_range(&subvol_root, &start, &end, 512).await?;
                if batch.is_empty() {
                    break;
                }
                let last = batch.last().unwrap().0.clone();
                let full = batch.len() == 512;
                for (k, raw) in batch {
                    if k.kind == KIND_INODE_ITEM {
                        InodeItem::decode(&raw)?;
                        let item_digest = cowtree::sha384(&raw);
                        if seen_inodes.insert((k.ino, item_digest)) {
                            inode_count = inode_count.checked_add(1).ok_or(Errno::EIO)?;
                        }
                    } else if k.kind == KIND_EXTENT_DATA
                        && let ExtentDataValue::Extent {
                            digest,
                            block_offset,
                            len,
                        } = ExtentDataValue::decode(&raw)?
                    {
                        if seen_extents.insert((digest, block_offset, len)) {
                            allocated_bytes = allocated_bytes
                                .checked_add(u64::from(len))
                                .ok_or(Errno::EIO)?;
                        }
                    }
                }
                if !full {
                    break;
                }
                let mut next_tail = last.tail;
                next_tail.push(0);
                start = TreeKey::new(last.ino, last.kind, next_tail);
            }
        }
        Ok((allocated_bytes, inode_count.max(1)))
    }

    /// Open a `cowfs` volume in read-write, read-only, or pinned-snapshot mode.
    pub async fn open(
        head_store: Rc<H>,
        pack_store: Rc<P>,
        volume: VolumeId,
        mode: CowFsOpenMode,
        config: CowFsConfig,
    ) -> Result<Self> {
        if let Some(v) = head_store.format_version().await?
            && v != COWFS_FORMAT_VERSION
        {
            return Err(Errno::EPROTONOSUPPORT);
        }

        let (
            head,
            root_digest,
            lease,
            ro_pin,
            forked_from,
            read_only,
            pinned_snapshot,
            capabilities,
            fs_id,
        ) = match mode {
            CowFsOpenMode::ReadWrite(writer_mode) => {
                let lease = head_store.acquire_writer(&volume, writer_mode).await?;
                if lease.head.format_version != COWFS_FORMAT_VERSION {
                    Self::release_open_handles(&*head_store, Some(lease), None).await;
                    return Err(Errno::EPROTONOSUPPORT);
                }
                let head = lease.head.clone();
                let root_digest = head.root;
                let forked_from = lease.forked_from.clone();
                let fs_id = FsId(head_store.filesystem_identity(&head.volume));
                (
                    head,
                    root_digest,
                    Some(lease),
                    None,
                    forked_from,
                    false,
                    None,
                    config.capabilities,
                    fs_id,
                )
            }
            ro_mode => {
                let (head, pin, snapshot) = match ro_mode {
                    CowFsOpenMode::Pinned { head, snapshot } => {
                        if head.volume != volume {
                            return Err(Errno::EINVAL);
                        }
                        let pin = head_store.repin_root(&head).await?;
                        (head, pin, snapshot)
                    }
                    mode => {
                        let snapshot = if let CowFsOpenMode::Snapshot(name) = mode {
                            Some(name)
                        } else {
                            None
                        };
                        let (head, pin) =
                            head_store.pin_ro_root(&volume, snapshot.as_deref()).await?;
                        (head, pin, snapshot)
                    }
                };
                if head.format_version != COWFS_FORMAT_VERSION {
                    let _ = head_store.unpin_ro_root(pin).await;
                    return Err(Errno::EPROTONOSUPPORT);
                }
                let root_digest = head.root;
                let fs_id = FsId(format!(
                    "{}@{}",
                    head_store.filesystem_identity(&volume),
                    digest_to_hex(&root_digest)
                ));
                let mut caps = profiles::COWFS_SNAPSHOT;
                caps.durability = config.capabilities.durability;
                (
                    head,
                    root_digest,
                    None,
                    Some(pin),
                    None,
                    true,
                    snapshot,
                    caps,
                    fs_id,
                )
            }
        };

        let _opening = if let Some(writer) = &lease {
            match head_store.clone().opening_writer_guard(writer) {
                Ok(guard) => guard,
                Err(e) => {
                    Self::release_open_handles(&*head_store, lease, ro_pin).await;
                    return Err(e);
                }
            }
        } else {
            None
        };
        let raw_root = match head_store.get_node(&root_digest).await {
            Ok(bytes) => bytes,
            Err(e) => {
                Self::release_open_handles(&*head_store, lease, ro_pin).await;
                return Err(e);
            }
        };
        let root_obj = match Self::decode_root_bytes(config.crypto.as_ref(), &root_digest, &raw_root) {
            Ok(r) => r,
            Err(e) => {
                Self::release_open_handles(&*head_store, lease, ro_pin).await;
                return Err(e);
            }
        };
        if (root_obj.features & ROOT_FEATURE_RAW_BLOCK) != 0 {
            Self::release_open_handles(&*head_store, lease, ro_pin).await;
            return Err(Errno::EINVAL);
        }
        // Resolve effective subvolume: explicit `subvol=` overrides persisted default;
        // `subvolid=5` maps to top-level admin root (`@`); `subvolid>=256` resolves by catalog ID;
        // omitted `subvol=` resolves the volume's persisted default subvolume.
        let resolved_subvol = if config.subvol_explicit {
            config.subvol.clone()
        } else if let Some(svid) = config.subvolid {
            if svid == SUBVOL_TOP_LEVEL_ID {
                DEFAULT_SUBVOL.to_string()
            } else {
                match Self::resolve_subvol_name_by_id(&root_obj, svid) {
                    Some(name) => name,
                    None => {
                        Self::release_open_handles(&*head_store, lease, ro_pin).await;
                        return Err(Errno::ENOENT);
                    }
                }
            }
        } else {
            Self::resolve_default_subvol_from_root(&root_obj).0
        };
        let Some(&subvol_root) = root_obj.subvols.get(&resolved_subvol) else {
            Self::release_open_handles(&*head_store, lease, ro_pin).await;
            return Err(Errno::ENOENT);
        };
        let read_only = read_only || Self::is_subvol_ro_in_root(&root_obj, &resolved_subvol);
        let config_subvol = resolved_subvol;

        let arena = RefCell::new(Arena::new(config.arena));
        let tree = CowTree::with_crypto(&*head_store, &arena, config.crypto.as_ref());
        let root_raw = match tree.get(&subvol_root, &TreeKey::inode_item(ROOT_INO)).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                Self::release_open_handles(&*head_store, lease, ro_pin).await;
                return Err(Errno::EIO);
            }
            Err(e) => {
                Self::release_open_handles(&*head_store, lease, ro_pin).await;
                return Err(e);
            }
        };
        let root_inode = match InodeItem::decode(&root_raw) {
            Ok(i) => i,
            Err(e) => {
                Self::release_open_handles(&*head_store, lease, ro_pin).await;
                return Err(e);
            }
        };

        let mut subvol_root_generations = BTreeMap::new();
        subvol_root_generations.insert(config_subvol.clone(), root_inode.generation);
        for (sv_name, sv_root) in &root_obj.subvols {
            if sv_name == &config_subvol {
                continue;
            }
            if let Ok(Some(raw)) = tree.get(sv_root, &TreeKey::inode_item(ROOT_INO)).await
                && let Ok(item) = InodeItem::decode(&raw)
            {
                subvol_root_generations.insert(sv_name.clone(), item.generation);
            }
        }

        let (allocated_bytes, inode_count) = if (root_obj.features & ROOT_FEATURE_ACCOUNTING) != 0 {
            (root_obj.allocated_bytes, root_obj.inode_count.max(1))
        } else {
            let mut total_alloc = 0u64;
            let mut total_inodes = 0u64;
            for sv_root in root_obj.subvols.values() {
                match Self::scan_subvol_accounting(&tree, sv_root).await {
                    Ok((a, i)) => {
                        total_alloc = total_alloc.saturating_add(a);
                        total_inodes = total_inodes.saturating_add(i);
                    }
                    Err(e) => {
                        Self::release_open_handles(&*head_store, lease, ro_pin).await;
                        return Err(e);
                    }
                }
            }
            (total_alloc, total_inodes.max(1))
        };

        let actual_volume = head.volume.clone();
        let initial_modified = head.modified;
        let defer_orphan_reap = config.defer_orphan_reap;
        let fs = Self {
            fs_id,
            volume_id: actual_volume,
            subvol: config_subvol,
            read_only,
            pinned_snapshot,
            capabilities,
            capacity_bytes: config.capacity_bytes,
            root_generation: root_inode.generation,
            clock: config.clock,
            on_dirty: config.on_dirty,
            head_store,
            pack_store,
            crypto: RefCell::new(config.crypto),
            crypto_lock_epoch: Cell::new(0),
            arena,
            state: RefCell::new(CowFsState {
                head,
                root_obj,
                subvol_root_generations,
                active_subvol_views: HashMap::new(),
                lease,
                ro_pin,
                recovery_root: None,
                forked_from,
                fenced: false,
                overlay_saved_to_fork: false,
                closed: false,
                user_modified: initial_modified,
                first_dirty_at: None,
                defer_auto_commit: 0,
                overlays: BTreeMap::new(),
                dirty_blocks: HashMap::new(),
                dirty_block_bytes: 0,
                committing: None,
                pending_view: None,
                root_obj_needs_reload: false,
                opens: HashMap::new(),
                open_counts: HashMap::new(),
                locks: HashMap::new(),
                waiters: HashMap::new(),
                next_waiter: 1,
                allocated_bytes,
                inode_count,
            }),
            op_lock: AsyncMutex::default(),
            view_change: AsyncMutex::default(),
            commit_lock: AsyncMutex::default(),
            renewal_lock: Default::default(),
            publication_attempt: Cell::new(0),
        };

        // On RW mount (unless deferred for post-open `verify_head`, or on an untouched ephemeral
        // fork which must stay unmodified so `close_clean` can still auto-prune it, `KERNEL2-P2-14`),
        // reap any persisted `ORPHAN_ITEM`s left behind by an earlier crash while unlinked files
        // were still open (contract §2.15, §3).
        let (untouched_ephemeral, pending_rekey) = {
            let st = fs.state.borrow();
            let active_ep = fs
                .crypto
                .borrow()
                .as_ref()
                .and_then(|c| c.active_write.map(|(_, ep)| ep));
            let untouched =
                st.head.ephemeral_if_unmodified && !st.head.modified && !st.user_modified;
            let needs_rekey = st.head.encryption.as_ref().is_some_and(|m| {
                m.mode.is_encrypted()
                    && (m.rekey_required
                        || active_ep.is_some_and(|ep| m.min_write_epoch > ep || m.key_epoch > ep))
            });
            (untouched, needs_rekey)
        };
        if !read_only && !defer_orphan_reap && !untouched_ephemeral && !pending_rekey {
            let reap_res = async {
                let reaped = fs.reap_orphans_on_mount(false).await?;
                if reaped > 0 {
                    fs.commit_tx_group().await?;
                }
                Ok::<(), Errno>(())
            }
            .await;
            if let Err(e) = reap_res {
                let (lease, ro_pin) = {
                    let mut st = fs.state.borrow_mut();
                    st.closed = true;
                    (st.lease.take(), st.ro_pin.take())
                };
                Self::release_open_handles(&*fs.head_store, lease, ro_pin).await;
                return Err(e);
            }
        }
        Ok(fs)
    }

    /// Reap any persisted `ORPHAN_ITEM`s on an open RW mount and commit if any were reclaimed.
    /// Intended for callers that opened with `CowFsConfig::with_defer_orphan_reap(true)` so they
    /// could verify the exact mounted head via `fsck::verify_head` before mutating it.
    pub async fn reap_orphans(&self) -> Result<usize> {
        self.check_crypto_unlocked()?;
        let _op = self.op_lock.lock().await;
        self.check_crypto_unlocked()?;
        if self.read_only {
            return Ok(0);
        }
        self.check_rw()?;
        // Reap against a coherent head, including any preceding unlink or last close.
        self.commit_tx_group_with_lock_mode(true).await?;
        let reaped = self.reap_orphans_on_mount(true).await?;
        if reaped > 0 {
            self.commit_tx_group_with_lock_mode(true).await?;
        }
        Ok(reaped)
    }

    /// Run deferred crash-recovery orphan reclamation immediately after opening an RW mount (e.g.,
    /// after performing pending Wave E `rekey_required` rotation). Mirrors `CowFs::open`'s
    /// mount-time orphan reap semantics (`mark_user_modified = false`, skipping untouched ephemeral
    /// forks), and retries committing any staged orphan deletions rolled back by a prior
    /// `rekey_required` retry.
    pub async fn reap_orphans_after_open(&self) -> Result<usize> {
        self.check_crypto_unlocked()?;
        let _op = self.op_lock.lock().await;
        self.check_crypto_unlocked()?;
        if self.read_only {
            return Ok(0);
        }
        let untouched_ephemeral = {
            let st = self.state.borrow();
            st.head.ephemeral_if_unmodified && !st.head.modified && !st.user_modified
        };
        if untouched_ephemeral {
            return Ok(0);
        }
        self.check_rw()?;
        let reaped = self.reap_orphans_on_mount(false).await?;
        let has_staged_reap = self.state.borrow().is_dirty();
        if reaped > 0 || has_staged_reap {
            self.commit_tx_group_with_lock_mode(true).await?;
        }
        Ok(reaped)
    }

    pub(crate) fn pinned_snapshot(&self) -> Option<&str> {
        self.pinned_snapshot.as_deref()
    }

    pub fn volume_id(&self) -> &VolumeId {
        &self.volume_id
    }

    /// Mounted subvolume name (e.g., `"@"`, `"@home"`).
    pub fn subvol(&self) -> &str {
        &self.subvol
    }
    fn clone_volume_identity(&self) -> String {
        if self.capabilities.durability == abi::contract::Durability::FencedCommit {
            self.head_store.filesystem_identity(&self.volume_id)
        } else {
            self.volume_id.0.clone()
        }
    }

    /// Synthesize or normalize the persistent [`SubvolCatalog`] for a [`RootObject`].
    pub(crate) fn normalized_subvol_catalog(ro: &RootObject) -> SubvolCatalog {
        let mut cat = ro.subvol_catalog.clone().unwrap_or_default();
        // Remove stale entries not present in `ro.subvols`.
        cat.entries.retain(|k, _| ro.subvols.contains_key(k));
        let mut max_id = cat
            .entries
            .values()
            .map(|e| e.id)
            .max()
            .unwrap_or(SUBVOL_FIRST_ID.saturating_sub(1));
        if cat.next_subvol_id <= max_id {
            cat.next_subvol_id = max_id.saturating_add(1).max(SUBVOL_FIRST_ID);
        }
        if cat.next_subvol_id < SUBVOL_FIRST_ID {
            cat.next_subvol_id = SUBVOL_FIRST_ID;
        }
        // Assign `"@"` first so it stably receives `SUBVOL_FIRST_ID` (256).
        if ro.subvols.contains_key(DEFAULT_SUBVOL) && !cat.entries.contains_key(DEFAULT_SUBVOL) {
            let id = if !cat.entries.values().any(|e| e.id == SUBVOL_FIRST_ID) {
                SUBVOL_FIRST_ID
            } else {
                let id = cat.next_subvol_id;
                cat.next_subvol_id = cat.next_subvol_id.saturating_add(1);
                id
            };
            max_id = max_id.max(id);
            if cat.next_subvol_id <= max_id {
                cat.next_subvol_id = max_id.saturating_add(1);
            }
            cat.entries.insert(
                DEFAULT_SUBVOL.to_string(),
                SubvolCatalogEntry {
                    id,
                    parent_id: SUBVOL_TOP_LEVEL_ID,
                    created_gen: 1,
                    flags: 0,
                    snapshot_of: None,
                },
            );
        }
        for name in ro.subvols.keys() {
            if !cat.entries.contains_key(name) {
                let id = cat.next_subvol_id.max(SUBVOL_FIRST_ID);
                cat.next_subvol_id = id.saturating_add(1);
                cat.entries.insert(
                    name.clone(),
                    SubvolCatalogEntry {
                        id,
                        parent_id: SUBVOL_TOP_LEVEL_ID,
                        created_gen: ro.generation.max(1),
                        flags: 0,
                        snapshot_of: None,
                    },
                );
            }
        }
        if cat.default_subvol_id == 0
            || !cat
                .entries
                .values()
                .any(|e| e.id == cat.default_subvol_id)
        {
            cat.default_subvol_id = cat
                .entries
                .get(DEFAULT_SUBVOL)
                .map(|e| e.id)
                .or_else(|| cat.entries.values().next().map(|e| e.id))
                .unwrap_or(0);
        }
        cat
    }

    /// Resolve the persisted default subvolume `(name, id)` from a [`RootObject`].
    pub fn resolve_default_subvol_from_root(ro: &RootObject) -> (String, u64) {
        let cat = Self::normalized_subvol_catalog(ro);
        if cat.default_subvol_id != 0
            && let Some((name, entry)) = cat
                .entries
                .iter()
                .find(|(_, e)| e.id == cat.default_subvol_id)
        {
            return (name.clone(), entry.id);
        }
        if let Some(entry) = cat.entries.get(DEFAULT_SUBVOL) {
            return (DEFAULT_SUBVOL.to_string(), entry.id);
        }
        cat.entries
            .into_iter()
            .next()
            .map(|(n, e)| (n, e.id))
            .unwrap_or_else(|| (DEFAULT_SUBVOL.to_string(), SUBVOL_FIRST_ID))
    }

    /// Resolve a subvolume name by its numeric btrfs-compatible subvolume ID.
    pub fn resolve_subvol_name_by_id(ro: &RootObject, id: u64) -> Option<String> {
        if id == SUBVOL_TOP_LEVEL_ID {
            return Some(DEFAULT_SUBVOL.to_string());
        }
        let cat = Self::normalized_subvol_catalog(ro);
        cat.entries
            .into_iter()
            .find(|(_, e)| e.id == id)
            .map(|(n, _)| n)
    }

    /// Returns `true` if `name` is marked read-only (`SUBVOL_FLAG_READ_ONLY`) in `ro`.
    pub fn is_subvol_ro_in_root(ro: &RootObject, name: &str) -> bool {
        ro.subvol_catalog
            .as_ref()
            .and_then(|c| c.entries.get(name))
            .is_some_and(SubvolCatalogEntry::is_read_only)
    }

    /// Build rich `CowfsSubvolEntry` list directly from a [`RootObject`].
    pub fn subvol_entries_from_root(ro: &RootObject) -> (Vec<CowfsSubvolEntry>, String, u64) {
        let cat = Self::normalized_subvol_catalog(ro);
        let (def_name, def_id) = Self::resolve_default_subvol_from_root(ro);
        let entries = ro
            .subvols
            .iter()
            .map(|(name, digest)| {
                let meta = cat.entries.get(name);
                let id = meta.map(|m| m.id).unwrap_or(SUBVOL_FIRST_ID);
                CowfsSubvolEntry {
                    name: name.clone(),
                    root: digest_to_hex(digest),
                    id,
                    parent_id: meta.map(|m| m.parent_id).unwrap_or(SUBVOL_TOP_LEVEL_ID),
                    generation: meta.map(|m| m.created_gen).unwrap_or(1),
                    read_only: meta.is_some_and(SubvolCatalogEntry::is_read_only),
                    snapshot_of: meta.and_then(|m| m.snapshot_of.clone()),
                    is_default: id == def_id && name == &def_name,
                }
            })
            .collect();
        (entries, def_name, def_id)
    }

    /// Returns `true` if `name` (e.g., `"@"`, `"@home"`) exists in this volume's `RootObject`.
    pub fn has_subvol(&self, name: &str) -> bool {
        self.state.borrow().root_obj.subvols.contains_key(name)
    }

    /// Enumerate all subvolumes `(name, root_digest)` in canonical sorted order.
    pub fn list_subvols(&self) -> Vec<(String, Digest)> {
        self.state
            .borrow()
            .root_obj
            .subvols
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }

    /// Enumerate all subvolumes with btrfs-compatible IDs, generations, RO flags, snapshot
    /// lineage, and default marker.
    pub fn list_subvols_detailed(&self) -> (Vec<CowfsSubvolEntry>, String, u64) {
        Self::subvol_entries_from_root(&self.state.borrow().root_obj)
    }

    /// Return the persisted default subvolume `(name, id)`.
    pub fn default_subvol(&self) -> (String, u64) {
        Self::resolve_default_subvol_from_root(&self.state.borrow().root_obj)
    }

    /// Resolve a subvolume name by numeric ID (`5` = top-level `@`, or `>= 256`).
    pub fn resolve_subvol_id(&self, id: u64) -> Option<String> {
        Self::resolve_subvol_name_by_id(&self.state.borrow().root_obj, id)
    }

    /// Returns `true` if `name` is marked read-only in this volume's subvolume catalog.
    pub fn is_subvol_read_only(&self, name: &str) -> bool {
        Self::is_subvol_ro_in_root(&self.state.borrow().root_obj, name)
    }

    /// Delete subvolume `name` atomically from this open RW volume.
    /// Strictly refuses deleting `"@"`, the active persisted default subvolume, this mount's
    /// active subvolume, or any subvolume with active open handles (`Errno::EBUSY`).
    pub async fn delete_subvol(&self, name: &str) -> Result<()> {
        if name.is_empty() || name.contains(['/', '\0']) {
            return Err(Errno::EINVAL);
        }
        if name == DEFAULT_SUBVOL || name == self.subvol {
            return Err(Errno::EBUSY);
        }
        let _op = self.op_lock.lock().await;
        if self.state.borrow().pending_view.is_some() {
            let changed = self.has_subvol(name);
            self.commit_tx_group_with_lock_mode(true).await?;
            if changed && !self.has_subvol(name) {
                return Ok(());
            }
        }
        self.check_rw()?;
        {
            let st = self.state.borrow();
            if !st.root_obj.subvols.contains_key(name) {
                return Err(Errno::ENOENT);
            }
            let (def_name, _) = Self::resolve_default_subvol_from_root(&st.root_obj);
            if name == def_name {
                return Err(Errno::EBUSY);
            }
            if st.opens.values().any(|o| o.subvol == name)
                || st.active_subvol_views.get(name).copied().unwrap_or(0) > 0
            {
                return Err(Errno::EBUSY);
            }
        }
        self.commit_tx_group_with_lock_mode(true).await?;
        let _commit = self.commit_lock.lock().await;
        self.check_rw()?;

        let _views = self.view_change.lock().await;
        let (head_snap, mut next_root_obj, removed_root, shared_root, removed_had_lineage) = {
            let st = self.state.borrow();
            if st.opens.values().any(|o| o.subvol == name)
                || st.active_subvol_views.get(name).copied().unwrap_or(0) > 0
            {
                return Err(Errno::EBUSY);
            }
            let (def_name, _) = Self::resolve_default_subvol_from_root(&st.root_obj);
            if name == def_name {
                return Err(Errno::EBUSY);
            }
            let Some(&rem_root) = st.root_obj.subvols.get(name) else {
                return Err(Errno::ENOENT);
            };
            let mut ro = st.root_obj.clone();
            let mut cat = Self::normalized_subvol_catalog(&ro);
            let removed_had_lineage = cat
                .entries
                .get(name)
                .is_some_and(|e| e.snapshot_of.is_some())
                || cat
                    .entries
                    .values()
                    .any(|e| e.snapshot_of.as_deref() == Some(name));
            ro.subvols.remove(name);
            cat.entries.remove(name);
            let shared = ro.subvols.values().any(|&d| d == rem_root);
            if ro.subvol_catalog.is_some() || (ro.features & ROOT_FEATURE_SUBVOL_CATALOG) != 0 {
                ro.features |= ROOT_FEATURE_SUBVOL_CATALOG;
                ro.subvol_catalog = Some(cat);
            }
            ro.features |= ROOT_FEATURE_ACCOUNTING;
            ro.allocated_bytes = st.allocated_bytes;
            ro.inode_count = st.inode_count;
            (st.head.clone(), ro, rem_root, shared, removed_had_lineage)
        };

        if removed_had_lineage {
            // Snapshot deletion after divergence cannot blindly subtract the snapshot's entire
            // tree because unchanged extents are still referenced by the source or sibling
            // snapshots. Recompute exact deduplicated accounting across remaining subvolumes.
            let tree = self.cow_tree();
            let (total_bytes, total_inodes) =
                Self::scan_remaining_subvols_accounting(&tree, &next_root_obj.subvols).await?;
            next_root_obj.allocated_bytes = total_bytes;
            next_root_obj.inode_count = total_inodes.max(1);
        } else if !shared_root {
            let tree = self.cow_tree();
            let (freed_bytes, freed_inodes) =
                Self::scan_subvol_accounting(&tree, &removed_root).await?;
            next_root_obj.allocated_bytes = next_root_obj
                .allocated_bytes
                .saturating_sub(freed_bytes);
            next_root_obj.inode_count = next_root_obj
                .inode_count
                .saturating_sub(freed_inodes)
                .max(1);
        }
        let _gc = self.head_store.acquire_gc_lock(false).await?;
        let mut generations = self.state.borrow().subvol_root_generations.clone();
        generations.remove(name);
        self.publish_tree_change(&head_snap, next_root_obj, vec![], generations)
            .await
    }

    /// Create an O(1) Copy-on-Write subvolume snapshot `dest` from existing subvolume `source`
    /// inside this open RW volume (optionally read-only when `read_only == true`).
    pub async fn snapshot_subvol(
        &self,
        source: &str,
        dest: &str,
        read_only: bool,
    ) -> Result<CowfsSubvolEntry> {
        if source.is_empty()
            || source.contains(['/', '\0'])
            || dest.is_empty()
            || dest.contains(['/', '\0'])
        {
            return Err(Errno::EINVAL);
        }
        let _op = self.op_lock.lock().await;
        if self.state.borrow().pending_view.is_some() {
            self.commit_tx_group_with_lock_mode(true).await?;
        }
        self.check_rw()?;
        {
            let st = self.state.borrow();
            if !st.root_obj.subvols.contains_key(source) {
                return Err(Errno::ENOENT);
            }
            if st.root_obj.subvols.contains_key(dest) {
                return Err(Errno::EEXIST);
            }
        }
        self.commit_tx_group_with_lock_mode(true).await?;
        let _commit = self.commit_lock.lock().await;
        self.check_rw()?;

        let (head_snap, next_root_obj, generations, entry) = {
            let st = self.state.borrow();
            let Some(&src_root) = st.root_obj.subvols.get(source) else {
                return Err(Errno::ENOENT);
            };
            if st.root_obj.subvols.contains_key(dest) {
                return Err(Errno::EEXIST);
            }
            let mut ro = st.root_obj.clone();
            let mut cat = Self::normalized_subvol_catalog(&ro);
            let parent_id = cat
                .entries
                .get(source)
                .map(|e| e.id)
                .unwrap_or(SUBVOL_TOP_LEVEL_ID);
            let id = cat.next_subvol_id.max(SUBVOL_FIRST_ID);
            cat.next_subvol_id = id.saturating_add(1);
            let created_gen = ro.generation.saturating_add(1);
            let flags = if read_only { SUBVOL_FLAG_READ_ONLY } else { 0 };
            ro.subvols.insert(dest.to_string(), src_root);
            cat.entries.insert(
                dest.to_string(),
                SubvolCatalogEntry {
                    id,
                    parent_id,
                    created_gen,
                    flags,
                    snapshot_of: Some(source.to_string()),
                },
            );
            ro.features |= ROOT_FEATURE_ACCOUNTING | ROOT_FEATURE_SUBVOL_CATALOG;
            ro.allocated_bytes = st.allocated_bytes;
            ro.inode_count = st.inode_count;
            ro.subvol_catalog = Some(cat);

            let mut generations = st.subvol_root_generations.clone();
            let src_gen = generations.get(source).copied().unwrap_or(ro.generation);
            generations.insert(dest.to_string(), src_gen);

            let entry = CowfsSubvolEntry {
                name: dest.to_string(),
                root: digest_to_hex(&src_root),
                id,
                parent_id,
                generation: created_gen,
                read_only,
                snapshot_of: Some(source.to_string()),
                is_default: false,
            };
            (st.head.clone(), ro, generations, entry)
        };

        let _gc = self.head_store.acquire_gc_lock(false).await?;
        self.publish_tree_change(&head_snap, next_root_obj, vec![], generations)
            .await?;
        Ok(entry)
    }

    /// Persist the default subvolume (by `name` and/or numeric `id`) into `RootObject`.
    /// Passing `id = Some(5)` (`SUBVOL_TOP_LEVEL_ID`) resets the default back to `"@"`.
    pub async fn set_default_subvol(
        &self,
        name: Option<&str>,
        id: Option<u64>,
    ) -> Result<(String, u64)> {
        if name.is_none() && id.is_none() {
            return Err(Errno::EINVAL);
        }
        let _op = self.op_lock.lock().await;
        if self.state.borrow().pending_view.is_some() {
            self.commit_tx_group_with_lock_mode(true).await?;
        }
        self.check_rw()?;
        self.commit_tx_group_with_lock_mode(true).await?;
        let _commit = self.commit_lock.lock().await;
        self.check_rw()?;

        let (head_snap, next_root_obj, generations, target_name, target_id) = {
            let st = self.state.borrow();
            let mut ro = st.root_obj.clone();
            let mut cat = Self::normalized_subvol_catalog(&ro);
            let (resolved_name, resolved_id) = match (name, id) {
                (Some(n), Some(i)) => {
                    let want_name = if i == SUBVOL_TOP_LEVEL_ID {
                        DEFAULT_SUBVOL
                    } else {
                        n
                    };
                    let entry = cat.entries.get(want_name).ok_or(Errno::ENOENT)?;
                    if i != SUBVOL_TOP_LEVEL_ID && entry.id != i {
                        return Err(Errno::EINVAL);
                    }
                    (want_name.to_string(), entry.id)
                }
                (Some(n), None) => {
                    let entry = cat.entries.get(n).ok_or(Errno::ENOENT)?;
                    (n.to_string(), entry.id)
                }
                (None, Some(i)) => {
                    if i == SUBVOL_TOP_LEVEL_ID {
                        let entry = cat.entries.get(DEFAULT_SUBVOL).ok_or(Errno::ENOENT)?;
                        (DEFAULT_SUBVOL.to_string(), entry.id)
                    } else {
                        let (n, entry) = cat
                            .entries
                            .iter()
                            .find(|(_, e)| e.id == i)
                            .ok_or(Errno::ENOENT)?;
                        (n.clone(), entry.id)
                    }
                }
                (None, None) => return Err(Errno::EINVAL),
            };
            cat.default_subvol_id = resolved_id;
            ro.features |= ROOT_FEATURE_ACCOUNTING | ROOT_FEATURE_SUBVOL_CATALOG;
            ro.allocated_bytes = st.allocated_bytes;
            ro.inode_count = st.inode_count;
            ro.subvol_catalog = Some(cat);
            (
                st.head.clone(),
                ro,
                st.subvol_root_generations.clone(),
                resolved_name,
                resolved_id,
            )
        };

        let _gc = self.head_store.acquire_gc_lock(false).await?;
        self.publish_tree_change(&head_snap, next_root_obj, vec![], generations)
            .await?;
        Ok((target_name, target_id))
    }

    /// Caller owns the operation lock, commit lock and a shared GC guard.
    async fn publish_tree_change(
        &self,
        head_snap: &VolumeHead,
        mut next_root_obj: RootObject,
        mut nodes: InitialVolumeNodes,
        generations: BTreeMap<String, u64>,
    ) -> Result<()> {
        let now = (self.clock)();
        next_root_obj.parent_root = Some(head_snap.root);
        let start_lock_epoch = self.crypto_lock_epoch.get();
        self.check_crypto_unlocked()?;
        let is_encrypted = self
            .crypto
            .borrow()
            .as_ref()
            .is_some_and(VolumeCryptoContext::is_encrypted);
        let subvol_levels = self
            .resolve_subvol_levels(is_encrypted, &next_root_obj, &nodes)
            .await?;
        self.check_crypto_epoch(start_lock_epoch)?;
        let (new_root_digest, root_bytes) = {
            let guard = self.crypto.borrow();
            Self::encode_root_bytes_with_levels(guard.as_ref(), &next_root_obj, &subvol_levels)?
        };

        let mut op_seed = Vec::with_capacity(16 + self.volume_id.0.len() + 64);
        op_seed.extend_from_slice(b"os-cowfs-op-v1\0");
        op_seed.extend_from_slice(&(self.volume_id.0.len() as u32).to_be_bytes());
        op_seed.extend_from_slice(self.volume_id.0.as_bytes());
        op_seed.extend_from_slice(&head_snap.incarnation.to_be_bytes());
        op_seed.extend_from_slice(&head_snap.fence.to_be_bytes());
        op_seed.extend_from_slice(&head_snap.epoch.to_be_bytes());
        op_seed.extend_from_slice(new_root_digest.as_slice());
        let op_id = self.next_publication_id(op_seed)?;

        nodes.push((new_root_digest, root_bytes));
        let mut commit_req = CommitRequest {
            op_id,
            volume: self.volume_id.clone(),
            expected_incarnation: head_snap.incarnation,
            expected_fence: head_snap.fence,
            expected_epoch: head_snap.epoch,
            new_root: new_root_digest,
            put_nodes: nodes,
            put_packs: Vec::new(),
            put_blocks: Vec::new(),
            committed_at: now,
        };

        self.head_store.prepare_publication(&mut commit_req).await?;
        self.check_crypto_unlocked()?;
        self.state.borrow_mut().pending_view = Some(Rc::new(PendingView {
            publication: ViewPublication::Commit(commit_req),
            decoded: Some(DecodedPendingView {
                allocated: next_root_obj.allocated_bytes,
                inodes: next_root_obj.inode_count,
                root: next_root_obj,
                generations,
            }),
        }));
        self.settle_view(false).await.map(|_| ())
    }

    // Called with both operation and commit locks. Keep the exact payload and the validated
    // replacement view across lost replies, failed status queries and cancelled futures.
    async fn settle_view(&self, retry: bool) -> Result<VolumeHead> {
        self.check_crypto_unlocked()?;
        let pending = self.state.borrow().pending_view.clone().ok_or(Errno::EIO)?;
        let outcome = match &pending.publication {
            ViewPublication::Commit(r) => self.head_store.publish_commit(r, retry).await,
            ViewPublication::Receive(r, ..) => self.head_store.publish_receive(r, retry).await,
        };
        if self.crypto_is_locked() {
            self.purge_plaintext_caches_and_overlays();
            return match outcome {
                CommitOutcome::Committed(head) => {
                    let mut st = self.state.borrow_mut();
                    st.pending_view.take();
                    st.head = head.clone();
                    if let Some(dec) = pending.decoded.as_ref() {
                        st.root_obj = dec.root.clone();
                        st.subvol_root_generations = dec.generations.clone();
                        st.allocated_bytes = dec.allocated;
                        st.inode_count = dec.inodes;
                        st.root_obj_needs_reload = false;
                    } else {
                        st.root_obj_needs_reload = true;
                    }
                    if let Some(lease) = st.lease.as_mut() {
                        lease.epoch = head.epoch;
                        lease.head = head.clone();
                    }
                    Ok(head)
                }
                CommitOutcome::Uncertain => Err(Errno::EIO),
                CommitOutcome::Aborted(e) => {
                    let mut st = self.state.borrow_mut();
                    st.pending_view.take();
                    if e == Errno::ESTALE && !self.head_store.last_rekey_required() {
                        st.fenced = true;
                    }
                    Err(e)
                }
            };
        }
        match outcome {
            CommitOutcome::Uncertain => {
                self.notify_dirty();
                Err(Errno::EIO)
            }
            CommitOutcome::Aborted(e) => {
                self.state.borrow_mut().pending_view.take();
                self.abort_publication(e).await;
                Err(e)
            }
            CommitOutcome::Committed(head) => {
                let (root, generations, allocated, inodes) =
                    if let Some(dec) = pending.decoded.as_ref() {
                        (
                            dec.root.clone(),
                            dec.generations.clone(),
                            dec.allocated,
                            dec.inodes,
                        )
                    } else {
                        let put_nodes = match &pending.publication {
                            ViewPublication::Commit(r) => r.put_nodes.as_slice(),
                            ViewPublication::Receive(r, ..) => r.put_nodes.as_slice(),
                        };
                        let start_lock_epoch = self.crypto_lock_epoch.get();
                        let root_obj = self
                            .decode_committed_root_obj(&head.root, put_nodes)
                            .await?;
                        let gens = self.root_generations(&self.cow_tree(), &root_obj).await?;
                        if self.check_crypto_epoch(start_lock_epoch).is_err() {
                            if self.crypto_is_locked() {
                                self.purge_plaintext_caches_and_overlays();
                            }
                            return Err(Errno::EACCES);
                        }
                        let alloc = root_obj.allocated_bytes;
                        let ino_cnt = root_obj.inode_count;
                        (root_obj, gens, alloc, ino_cnt)
                    };
                let mut st = self.state.borrow_mut();
                st.pending_view.take();
                st.head = head.clone();
                st.root_obj = root;
                st.subvol_root_generations = generations;
                st.allocated_bytes = allocated;
                st.inode_count = inodes;
                st.root_obj_needs_reload = false;
                st.user_modified = true;
                if let Some(lease) = st.lease.as_mut() {
                    lease.epoch = head.epoch;
                    lease.head = head.clone();
                }
                self.arena.borrow_mut().clear_clean_caches();
                Ok(head)
            }
        }
    }

    /// Read the DPS volume role (`trusted.cowfs.role`) stored on `ROOT_INO`.
    /// Returns `Ok(None)` when unset, or `Err(Errno::EIO)` if the stored value is not one of
    /// `esp|root|usr|var|home`.
    pub async fn volume_role(&self) -> Result<Option<String>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(self.default_ctx(), &Cred::root(), &root_handle, XATTR_COWFS_ROLE)
            .await
        {
            Ok(bytes) => {
                let role = String::from_utf8(bytes).map_err(|_| Errno::EIO)?;
                if !is_valid_cowfs_role(&role) {
                    return Err(Errno::EIO);
                }
                Ok(Some(role))
            }
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp the DPS volume role (`trusted.cowfs.role`) on `ROOT_INO`.
    /// Accepts strictly `esp`, `root`, `usr`, `var`, or `home` (`EINVAL` otherwise, `EROFS` on RO mounts).
    pub async fn set_volume_role(&self, role: &str) -> Result<()> {
        if !is_valid_cowfs_role(role) {
            return Err(Errno::EINVAL);
        }
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_COWFS_ROLE,
            role.as_bytes(),
            XattrFlags::empty(),
        )
        .await
    }

    /// Read the root layout version (`trusted.cowfs.layout_version`) stored on `ROOT_INO`.
    /// Returns `Ok(None)` when unset (e.g. legacy pre-Phase-4 roots).
    pub async fn layout_version(&self) -> Result<Option<String>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(
                self.default_ctx(),
                &Cred::root(),
                &root_handle,
                XATTR_COWFS_LAYOUT_VERSION,
            )
            .await
        {
            Ok(bytes) => {
                let ver = String::from_utf8(bytes).map_err(|_| Errno::EIO)?;
                if ver.is_empty()
                    || ver.len() > 64
                    || ver.bytes().any(|b| b == 0 || b.is_ascii_control())
                {
                    return Err(Errno::EIO);
                }
                Ok(Some(ver))
            }
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp the root layout version (`trusted.cowfs.layout_version`, e.g. `"amutable-v1"`) on
    /// `ROOT_INO`. Rejects empty, control-char, NUL, or `> 64`-byte strings with `EINVAL`.
    pub async fn set_layout_version(&self, version: &str) -> Result<()> {
        if version.is_empty()
            || version.len() > 64
            || version.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(Errno::EINVAL);
        }
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_COWFS_LAYOUT_VERSION,
            version.as_bytes(),
            XattrFlags::empty(),
        )
        .await
    }

    /// Read the pinned base `/etc` SHA-384 hex digest (`trusted.cowfs.etc_sha384`) on `ROOT_INO`.
    /// Returns `Ok(None)` when unset, or `Err(Errno::EIO)` if malformed.
    pub async fn etc_sha384(&self) -> Result<Option<String>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(
                self.default_ctx(),
                &Cred::root(),
                &root_handle,
                XATTR_COWFS_ETC_SHA384,
            )
            .await
        {
            Ok(bytes) => {
                let hex = String::from_utf8(bytes).map_err(|_| Errno::EIO)?;
                if !is_valid_sha384_hex(&hex) {
                    return Err(Errno::EIO);
                }
                Ok(Some(hex))
            }
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp the 96-char lowercase hex SHA-384 digest (`trusted.cowfs.etc_sha384`) on `ROOT_INO`.
    pub async fn set_etc_sha384(&self, hex: &str) -> Result<()> {
        if !is_valid_sha384_hex(hex) {
            return Err(Errno::EINVAL);
        }
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_COWFS_ETC_SHA384,
            hex.as_bytes(),
            XattrFlags::empty(),
        )
        .await
    }

    /// Read the `systemd-repart` factory-reset flag (`trusted.repart.factory_reset`: `"yes"`/`"no"`)
    /// stored on `ROOT_INO`. Returns `Ok(None)` when unset, or `Err(Errno::EIO)` if malformed.
    pub async fn repart_factory_reset(&self) -> Result<Option<bool>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(
                self.default_ctx(),
                &Cred::root(),
                &root_handle,
                XATTR_REPART_FACTORY_RESET,
            )
            .await
        {
            Ok(bytes) => match bytes.as_slice() {
                b"yes" => Ok(Some(true)),
                b"no" => Ok(Some(false)),
                _ => Err(Errno::EIO),
            },
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp `trusted.repart.factory_reset` (`"yes"` or `"no"`) on `ROOT_INO`.
    pub async fn set_repart_factory_reset(&self, factory_reset: bool) -> Result<()> {
        let val: &[u8] = if factory_reset { b"yes" } else { b"no" };
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_REPART_FACTORY_RESET,
            val,
            XattrFlags::empty(),
        )
        .await
    }

    /// Read the `systemd-repart` logical size (`trusted.repart.size_bytes`) stored on `ROOT_INO`.
    /// Returns `Ok(None)` when unset, or `Err(Errno::EIO)` if not a canonical base-10 `u64`.
    pub async fn repart_size_bytes(&self) -> Result<Option<u64>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(
                self.default_ctx(),
                &Cred::root(),
                &root_handle,
                XATTR_REPART_SIZE_BYTES,
            )
            .await
        {
            Ok(bytes) => {
                let raw = String::from_utf8(bytes).map_err(|_| Errno::EIO)?;
                let parsed = raw.parse::<u64>().map_err(|_| Errno::EIO)?;
                if parsed.to_string() != raw {
                    return Err(Errno::EIO);
                }
                Ok(Some(parsed))
            }
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp `trusted.repart.size_bytes` on `ROOT_INO` as a canonical base-10 integer.
    pub async fn set_repart_size_bytes(&self, size_bytes: u64) -> Result<()> {
        let encoded = size_bytes.to_string();
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_REPART_SIZE_BYTES,
            encoded.as_bytes(),
            XattrFlags::empty(),
        )
        .await
    }

    /// Read the `systemd-repart` partition type (`trusted.repart.type`) stored on `ROOT_INO`.
    /// Returns `Ok(None)` when unset, or `Err(Errno::EIO)` if invalid.
    pub async fn repart_type(&self) -> Result<Option<String>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(
                self.default_ctx(),
                &Cred::root(),
                &root_handle,
                XATTR_REPART_TYPE,
            )
            .await
        {
            Ok(bytes) => {
                let raw = String::from_utf8(bytes).map_err(|_| Errno::EIO)?;
                if !is_valid_repart_type(&raw) {
                    return Err(Errno::EIO);
                }
                Ok(Some(raw))
            }
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp `trusted.repart.type` (`esp|root|usr|var|home|swap|linux-generic`) on `ROOT_INO`.
    pub async fn set_repart_type(&self, part_type: &str) -> Result<()> {
        if !is_valid_repart_type(part_type) {
            return Err(Errno::EINVAL);
        }
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_REPART_TYPE,
            part_type.as_bytes(),
            XattrFlags::empty(),
        )
        .await
    }

    /// Read the `systemd-repart` partition UUID (`trusted.repart.uuid`) stored on `ROOT_INO`.
    /// Returns `Ok(None)` when unset, or `Err(Errno::EIO)` if not a canonical lowercase RFC 4122 UUID.
    pub async fn repart_uuid(&self) -> Result<Option<String>> {
        let root_handle = Filesystem::root(self);
        match self
            .fs_getxattr(
                self.default_ctx(),
                &Cred::root(),
                &root_handle,
                XATTR_REPART_UUID,
            )
            .await
        {
            Ok(bytes) => {
                let raw = String::from_utf8(bytes).map_err(|_| Errno::EIO)?;
                let parsed = crate::gpt::GptGuid::parse(&raw).map_err(|_| Errno::EIO)?;
                if parsed.is_zero() || parsed.to_uuid_string() != raw {
                    return Err(Errno::EIO);
                }
                Ok(Some(raw))
            }
            Err(Errno::ENODATA) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stamp canonical lowercase RFC 4122 UUID (`trusted.repart.uuid`) on `ROOT_INO`.
    pub async fn set_repart_uuid(&self, uuid: &str) -> Result<()> {
        let parsed = crate::gpt::GptGuid::parse(uuid)?;
        if parsed.is_zero() || parsed.to_uuid_string() != uuid {
            return Err(Errno::EINVAL);
        }
        let root_handle = Filesystem::root(self);
        self.fs_setxattr(
            self.default_ctx(),
            &Cred::root(),
            &root_handle,
            XATTR_REPART_UUID,
            uuid.as_bytes(),
            XattrFlags::empty(),
        )
        .await
    }

    /// List all named snapshots for this volume.
    pub async fn list_snapshots(&self) -> Result<Vec<SnapshotRecord>> {
        self.check_crypto_unlocked()?;
        if self.state.borrow().closed {
            return Err(Errno::EBADF);
        }
        self.head_store.list_snapshots(&self.volume_id).await
    }

    /// Delete a named snapshot for this RW volume.
    pub async fn delete_snapshot(&self, name: &str) -> Result<()> {
        if name.is_empty() || name.contains(['/', '\0']) {
            return Err(Errno::EINVAL);
        }
        let _op = self.op_lock.lock().await;
        self.check_rw()?;
        let head = self.current_head();
        self.head_store.delete_snapshot_checked(&head, name).await
    }

    async fn root_generations(
        &self,
        tree: &CowTree<'_, H>,
        root_obj: &RootObject,
    ) -> Result<BTreeMap<String, u64>> {
        let mut new_gens = BTreeMap::new();
        for (sv_name, sv_root) in &root_obj.subvols {
            let raw = tree
                .get(sv_root, &TreeKey::inode_item(ROOT_INO))
                .await?
                .ok_or(Errno::EIO)?;
            new_gens.insert(sv_name.clone(), InodeItem::decode(&raw)?.generation);
        }
        Ok(new_gens)
    }

    fn can_replace_trees(
        &self,
        st: &CowFsState,
        root_obj: &RootObject,
        new_gens: &BTreeMap<String, u64>,
    ) -> bool {
        !(new_gens.get(&self.subvol) != Some(&self.root_generation)
            || st
                .active_subvol_views
                .keys()
                .any(|sv| st.root_obj.subvols.get(sv) != root_obj.subvols.get(sv))
            || st.opens.values().any(|o| {
                st.root_obj.subvols.get(&o.subvol) != root_obj.subvols.get(&o.subvol)
                    && (o.ino != ROOT_INO || new_gens.get(&o.subvol) != Some(&o.generation))
            }))
    }

    /// Receive an `OSCOWS1\0` Merkle delta stream directly into this mounted RW volume,
    /// verifying full integrity before atomically advancing the live volume head and optional
    /// named snapshot.
    pub async fn receive_into_mounted<S: crate::send_recv::StreamSource + ?Sized>(
        &self,
        snapshot_name: Option<&str>,
        source: &mut S,
    ) -> Result<abi::volume::CowfsReceiveResp> {
        if self.state.borrow().pending_view.is_some() {
            let replay = {
                let _op = self.op_lock.lock().await;
                let pending = self.state.borrow().pending_view.clone();
                if let Some(pending) = pending {
                    let head = self.commit_tx_group_with_lock_mode(true).await?;
                    match &pending.publication {
                        ViewPublication::Receive(r, hash, response)
                            if r.snapshot_name.as_deref() == snapshot_name =>
                        {
                            let mut response = response.clone();
                            response.epoch = head.epoch;
                            Some((*hash, response))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            };
            if let Some((hash, response)) = replay {
                crate::send_recv::verify_replayed_stream(source, hash).await?;
                return Ok(response);
            }
        }
        self.check_rw()?;
        let head_snap = self.current_head();
        let mut prepared = crate::send_recv::prepare_receive(
            &*self.head_store,
            &*self.pack_store,
            &self.volume_id,
            Some((head_snap.incarnation, head_snap.fence, head_snap.epoch)),
            snapshot_name,
            (self.clock)(),
            source,
        )
        .await?;
        let digest = prepared.request.new_root;
        let start_lock_epoch = self.crypto_lock_epoch.get();
        self.check_crypto_unlocked()?;
        let raw_root = self.head_store.get_node(&digest).await?;
        self.check_crypto_epoch(start_lock_epoch)?;
        let root_obj = {
            let guard = self.crypto.borrow();
            Self::decode_root_bytes(guard.as_ref(), &digest, &raw_root)?
        };
        let tree = self.cow_tree();
        let new_gens = self.root_generations(&tree, &root_obj).await?;
        let (allocated_bytes, inode_count) = if (root_obj.features & ROOT_FEATURE_ACCOUNTING) != 0 {
            (root_obj.allocated_bytes, root_obj.inode_count.max(1))
        } else {
            let mut total_alloc = 0u64;
            let mut total_inodes = 0u64;
            for sv_root in root_obj.subvols.values() {
                let (a, i) = Self::scan_subvol_accounting(&tree, sv_root).await?;
                total_alloc = total_alloc.saturating_add(a);
                total_inodes = total_inodes.saturating_add(i);
            }
            (total_alloc, total_inodes.max(1))
        };

        let _op = self.op_lock.lock().await;
        let _commit = self.commit_lock.lock().await;
        let _views = self.view_change.lock().await;
        self.check_rw()?;
        {
            let st = self.state.borrow();
            if st.head != head_snap
                || st.is_dirty()
                || !self.can_replace_trees(&st, &root_obj, &new_gens)
            {
                return Err(Errno::EBUSY);
            }
        }
        // A definitively aborted attempt may already have a receipt for this stream.
        prepared.request.op_id = self.next_publication_id(prepared.request.op_id.to_vec())?;
        let mut resp = prepared.response;
        self.state.borrow_mut().pending_view = Some(Rc::new(PendingView {
            publication: ViewPublication::Receive(
                prepared.request,
                prepared.stream_hash,
                resp.clone(),
            ),
            decoded: Some(DecodedPendingView {
                root: root_obj,
                generations: new_gens,
                allocated: allocated_bytes,
                inodes: inode_count,
            }),
        }));
        resp.epoch = self.settle_view(false).await?.epoch;
        Ok(resp)
    }

    /// Open a secondary [`Filesystem`] view onto subvolume `name` (e.g., `"@home"`) sharing this
    /// `CowFs` instance's live writer lease, `VolumeHead`, arena, dirty timer callback, and atomic
    /// `commit_tx_group` without acquiring a second writer lock.
    pub fn open_subvol_view(self: &Rc<Self>, name: &str) -> Result<Rc<dyn Filesystem>> {
        if name.is_empty() || name.contains(['/', '\0']) {
            return Err(Errno::EINVAL);
        }
        if self.view_change.held.get() || self.state.borrow().pending_view.is_some() {
            return Err(Errno::EBUSY);
        }
        let mut st = self.state.borrow_mut();
        if st.closed {
            return Err(Errno::EBADF);
        }
        if name == self.subvol {
            return Ok(Rc::clone(self) as Rc<dyn Filesystem>);
        }
        if !st.root_obj.subvols.contains_key(name) {
            return Err(Errno::ENOENT);
        }
        let &root_generation = st.subvol_root_generations.get(name).ok_or(Errno::EIO)?;
        *st.active_subvol_views.entry(name.to_string()).or_insert(0) += 1;
        drop(st);
        let fs_id = FsId(format!("{}#{name}", self.fs_id.0));
        Ok(Rc::new(CowFsSubvolView {
            fs: Rc::clone(self),
            subvol: name.to_string(),
            fs_id,
            root_generation,
        }) as Rc<dyn Filesystem>)
    }

    /// Create a brand-new empty subvolume `name` (e.g., `"@home"`) with root directory inode `1`
    /// inside this open RW volume, committing atomically so [`Self::has_subvol`] and
    /// [`Self::open_subvol_view`] immediately succeed.
    pub async fn create_subvol(&self, name: &str, mode: u16) -> Result<()> {
        if name.is_empty() || name.contains(['/', '\0']) {
            return Err(Errno::EINVAL);
        }
        let _op = self.op_lock.lock().await;
        if self.state.borrow().pending_view.is_some() {
            let changed = !self.has_subvol(name);
            self.commit_tx_group_with_lock_mode(true).await?;
            if changed && self.has_subvol(name) {
                return Ok(());
            }
        }
        self.check_rw()?;
        if self.state.borrow().root_obj.subvols.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        // Flush any dirty state first so the new subvolume commits cleanly on top of latest head.
        self.commit_tx_group_with_lock_mode(true).await?;
        let _commit = self.commit_lock.lock().await;
        self.check_rw()?;

        let (head_snap, mut next_root_obj, root_gen) = {
            let st = self.state.borrow();
            if st.root_obj.subvols.contains_key(name) {
                return Err(Errno::EEXIST);
            }
            let mut ro = st.root_obj.clone();
            ro.features |= ROOT_FEATURE_ACCOUNTING;
            ro.allocated_bytes = st.allocated_bytes;
            ro.inode_count = st.inode_count.saturating_add(1);
            let next_gen = ro.generation;
            (st.head.clone(), ro, next_gen)
        };

        let now = (self.clock)();
        let root_inode = InodeItem {
            file_type: FileType::Dir,
            mode: mode & 0o7777,
            nlink: 2,
            uid: 0,
            gid: 0,
            size: 0,
            generation: root_gen,
            atime: now,
            mtime: now,
            ctime: now,
            rdev: None,
            symlink_target: None,
            next_dir_index: 1,
            acl_present: false,
            default_acl_present: false,
        };
        let leaf = Node::Leaf {
            entries: vec![cowtree::LeafEntry {
                key: TreeKey::inode_item(ROOT_INO),
                value: root_inode.encode(),
            }],
        };
        let (leaf_digest, leaf_bytes) = {
            let guard = self.crypto.borrow();
            Self::encode_node_bytes(guard.as_ref(), &leaf)?
        };

        next_root_obj.subvols.insert(name.to_string(), leaf_digest);
        let mut cat = Self::normalized_subvol_catalog(&next_root_obj);
        if !cat.entries.contains_key(name) {
            let id = cat.next_subvol_id.max(SUBVOL_FIRST_ID);
            cat.next_subvol_id = id.saturating_add(1);
            cat.entries.insert(
                name.to_string(),
                SubvolCatalogEntry {
                    id,
                    parent_id: SUBVOL_TOP_LEVEL_ID,
                    created_gen: next_root_obj.generation.saturating_add(1),
                    flags: 0,
                    snapshot_of: None,
                },
            );
        }
        next_root_obj.features |= ROOT_FEATURE_SUBVOL_CATALOG;
        next_root_obj.subvol_catalog = Some(cat);
        let mut generations = self.state.borrow().subvol_root_generations.clone();
        generations.insert(name.to_owned(), root_gen);
        let _gc = self.head_store.acquire_gc_lock(false).await?;
        self.publish_tree_change(
            &head_snap,
            next_root_obj,
            vec![(leaf_digest, leaf_bytes)],
            generations,
        )
        .await
    }

    fn default_ctx(&self) -> SubvolCtx<'_> {
        SubvolCtx {
            subvol: &self.subvol,
            fs_id: &self.fs_id,
        }
    }

    pub fn forked_from(&self) -> Option<VolumeId> {
        self.state.borrow().forked_from.clone()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub(crate) fn is_fenced_remote(&self) -> bool {
        self.capabilities.writer_model == abi::contract::WriterModel::Fenced
            || self.capabilities.durability == abi::contract::Durability::FencedCommit
    }

    pub fn is_closed(&self) -> bool {
        self.state.borrow().closed
    }

    /// Returns `true` when this RW mount has dirty uncommitted mutations whose 5-second commit
    /// deadline (`DIRTY_COMMIT_DEADLINE_SECS`) has elapsed (or an ambiguous `EIO` commit awaits
    /// idempotent retry).
    pub fn dirty_deadline_elapsed(&self) -> bool {
        if self.read_only || self.crypto_is_locked() {
            return false;
        }
        let st = self.state.borrow();
        if st.closed || st.fenced || st.lease.is_none() || !st.is_dirty() {
            return false;
        }
        let ephemeral_atime_only = st.pending_view.is_none()
            && st.head.ephemeral_if_unmodified
            && !st.head.modified
            && !st.user_modified;
        if ephemeral_atime_only {
            return false;
        }
        if st.pending_view.is_some()
            || (!self.commit_lock.held.get()
                && st.committing.as_ref().is_some_and(|c| c.pending.is_some()))
        {
            return true;
        }
        let Some(since) = st.oldest_dirty_at() else {
            return false;
        };
        let now = (self.clock)();
        let elapsed_ns = (i128::from(now.sec) - i128::from(since.sec)) * 1_000_000_000
            + (i128::from(now.nsec) - i128::from(since.nsec));
        elapsed_ns >= i128::from(DIRTY_COMMIT_DEADLINE_SECS) * 1_000_000_000
    }

    /// True when this handle has uncommitted live writes, an in-flight commit, or a pending
    /// post-commit view (`#134` R6-H8).
    pub fn has_dirty_overlay(&self) -> bool {
        self.state.borrow().is_dirty()
    }

    /// Milliseconds remaining until the 5-second dirty commit deadline fires, or `None` if clean /
    /// read-only / closed / unmodified ephemeral fork.
    pub fn ms_until_dirty_deadline(&self) -> Option<u64> {
        if self.read_only || self.crypto_is_locked() {
            return None;
        }
        let st = self.state.borrow();
        if st.closed || st.fenced || st.lease.is_none() || !st.is_dirty() {
            return None;
        }
        let ephemeral_atime_only = st.pending_view.is_none()
            && st.head.ephemeral_if_unmodified
            && !st.head.modified
            && !st.user_modified;
        if ephemeral_atime_only {
            return None;
        }
        if st.pending_view.is_some()
            || (!self.commit_lock.held.get()
                && st.committing.as_ref().is_some_and(|c| c.pending.is_some()))
        {
            return Some(500);
        }
        let since = st.oldest_dirty_at()?;
        let now = (self.clock)();
        let deadline_ns = i128::from(DIRTY_COMMIT_DEADLINE_SECS) * 1_000_000_000;
        let elapsed_ns = (i128::from(now.sec) - i128::from(since.sec)) * 1_000_000_000
            + (i128::from(now.nsec) - i128::from(since.nsec));
        if elapsed_ns <= 0 {
            return Some(DIRTY_COMMIT_DEADLINE_SECS * 1000);
        }
        if elapsed_ns >= deadline_ns {
            return Some(0);
        }
        let remaining_ns = deadline_ns - elapsed_ns;
        Some(((remaining_ns + 999_999) / 1_000_000) as u64)
    }

    /// Commit dirty state if the 5-second dirty commit deadline has elapsed.
    pub async fn flush_if_dirty_deadline_elapsed(&self) -> Result<bool> {
        if self.state.borrow().defer_auto_commit > 0 || !self.dirty_deadline_elapsed() {
            return Ok(false);
        }
        self.commit_tx_group().await?;
        Ok(true)
    }

    /// Suppress automatic backpressure and 5-second dirty-deadline commits until the returned
    /// guard drops, so callers can stage multiple file writes/renames and publish them atomically
    /// with a single explicit [`Self::commit_tx_group`] call.
    pub fn defer_auto_commit(&self) -> DeferredAutoCommitGuard<'_, H, P> {
        let mut st = self.state.borrow_mut();
        st.defer_auto_commit = st.defer_auto_commit.saturating_add(1);
        DeferredAutoCommitGuard { fs: self }
    }

    pub fn head_store_rc(&self) -> Rc<H> {
        Rc::clone(&self.head_store)
    }

    pub fn pack_store_rc(&self) -> Rc<P> {
        Rc::clone(&self.pack_store)
    }

    pub fn clock_rc(&self) -> CowFsClock {
        Rc::clone(&self.clock)
    }

    pub fn current_head(&self) -> VolumeHead {
        self.state.borrow().head.clone()
    }

    pub fn arena_stats(&self) -> ArenaStats {
        self.arena.borrow().stats()
    }

    /// Clear clean caches (tree LRU + clean data cache) — useful for cold-read benchmarks/tests.
    pub fn drop_clean_caches(&self) {
        self.arena.borrow_mut().clear_clean_caches();
    }

    pub fn volume_info(&self) -> CowfsInfoResp {
        let st = self.state.borrow();
        CowfsInfoResp {
            snapshot: self.pinned_snapshot.clone(),
            format_version: st.head.format_version,
            volume: st.head.volume.0.clone(),
            root: digest_to_hex(&st.head.root),
            incarnation: st.head.incarnation,
            fence: st.head.fence,
            epoch: st.head.epoch,
            writer_model: self.capabilities.writer_model,
            durability: self.capabilities.durability,
            read_only: self.read_only,
            parent_volume: st.head.parent_volume.as_ref().map(|v| v.0.clone()),
        }
    }

    /// Hold the acknowledged base while its fenced writer's dirty overlay awaits recovery.
    /// A partition can outlast the server's grace period before the first pin succeeds.
    async fn retain_fenced_base(&self) {
        if self.capabilities.writer_model != abi::contract::WriterModel::Fenced {
            return;
        }
        let (head, pin) = {
            let st = self.state.borrow();
            (
                st.head.clone(),
                st.ro_pin
                    .as_ref()
                    .and_then(|p| p.pin_id())
                    .map(str::to_owned),
            )
        };
        if let Some(id) = pin
            && self.state.borrow().recovery_root == Some(head.root)
            && self
                .head_store
                .renew_ro_pin(&head.volume, &id)
                .await
                .is_ok()
        {
            return;
        }
        if let Ok(pin) = self.head_store.repin_root(&head).await {
            let mut st = self.state.borrow_mut();
            if !st.closed && st.head.root == head.root {
                st.ro_pin = Some(pin);
                st.recovery_root = Some(head.root);
            }
        }
    }

    /// Renew a mounted writer without holding a RefCell borrow across transport I/O.
    pub async fn renew_lease(&self) -> Result<()> {
        let _renewal = self.renewal_lock.lock().await;
        if self.state.borrow().closed {
            return Err(Errno::EBADF);
        }
        if self.state.borrow().fenced {
            self.retain_fenced_base().await;
            return Err(Errno::ESTALE);
        }
        let mut lease = self.state.borrow().lease.clone().ok_or(Errno::ESTALE)?;
        let result = self.head_store.renew_writer(&mut lease).await;
        {
            let mut st = self.state.borrow_mut();
            if let Some(current) = st.lease.as_mut()
                && current.volume == lease.volume
                && (current.incarnation, current.fence) == (lease.incarnation, lease.fence)
            {
                if result.is_ok() {
                    current.expires_at = lease.expires_at;
                }
                if result == Err(Errno::ESTALE) {
                    st.fenced = true;
                }
            }
        }
        if result == Err(Errno::ESTALE) {
            self.retain_fenced_base().await;
        }
        result
    }

    pub async fn renew_ro_pin(&self) -> Result<()> {
        let _renewal = self.renewal_lock.lock().await;
        let (head, id) = {
            let st = self.state.borrow();
            if st.closed {
                return Err(Errno::EBADF);
            }
            (
                st.head.clone(),
                st.ro_pin
                    .as_ref()
                    .and_then(|p| p.pin_id())
                    .map(str::to_owned),
            )
        };
        if let Some(id) = id {
            match self.head_store.renew_ro_pin(&self.volume_id, &id).await {
                Err(Errno::ESTALE) => self.state.borrow_mut().fenced = true,
                other => return other,
            }
        }
        if !self.state.borrow().fenced {
            return Ok(());
        }
        let pin = self
            .head_store
            .repin_root(&head)
            .await
            .map_err(|e| if e == Errno::ENOENT { Errno::ESTALE } else { e })?;
        let mut st = self.state.borrow_mut();
        st.ro_pin = Some(pin);
        st.fenced = false;
        Ok(())
    }

    pub fn lease_status(&self) -> abi::volume::BlkLeaseResp {
        let st = self.state.borrow();
        let (valid, lease_expires_at) = if self.read_only {
            st.ro_pin.as_ref().map_or((false, None), |p| {
                p.pin_id()
                    .map_or((true, None), |id| self.head_store.pin_status(id))
            })
        } else {
            (
                st.lease.is_some() && self.head_store.check_writer_deadline().is_ok(),
                st.lease.as_ref().and_then(|l| l.expires_at.map(|t| t.sec)),
            )
        };
        let expired = if self.read_only {
            lease_expires_at.is_some() && !valid
        } else {
            self.head_store.writer_expired()
        };
        abi::volume::BlkLeaseResp {
            volume: st.head.volume.0.clone(),
            incarnation: st.head.incarnation,
            fence: st.head.fence,
            epoch: st.head.epoch,
            read_only: self.read_only,
            held: valid && !st.closed && !st.fenced,
            fenced: st.fenced || (!self.read_only && st.lease.is_some() && !valid),
            expired,
            lease_expires_at,
        }
    }

    /// Refresh an RO view to the volume's latest committed head (`-o remount,refresh`).
    /// Named snapshot mounts are pinned immutably and reject refresh (`EINVAL`).
    pub async fn refresh_ro(&self) -> Result<VolumeHead> {
        if !self.read_only || self.pinned_snapshot.is_some() {
            return Err(Errno::EINVAL);
        }
        let _op = self.op_lock.lock().await;
        let _views = self.view_change.lock().await;
        let _renewal = self.renewal_lock.lock().await;
        let start_lock_epoch = self.crypto_lock_epoch.get();
        self.check_crypto_unlocked()?;
        if self.state.borrow().closed {
            return Err(Errno::EBADF);
        }
        let (latest, new_pin) = self.head_store.pin_ro_root(&self.volume_id, None).await?;
        let prepared = async {
            self.check_crypto_epoch(start_lock_epoch)?;
            if latest.format_version != COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT);
            }
            // Wave E H1: Fetch raw root bytes with NO cloned `VolumeCryptoContext` /
            // `Arc<LineageKeyring>` held across `.await`, then re-check lock epoch before
            // decoding or walking the tree into `self.arena`.
            let raw_root = self.head_store.get_node(&latest.root).await?;
            self.check_crypto_epoch(start_lock_epoch)?;
            let root = {
                let guard = self.crypto.borrow();
                Self::decode_root_bytes(guard.as_ref(), &latest.root, &raw_root)?
            };
            if !root.subvols.contains_key(&self.subvol) {
                return Err(Errno::ENOENT);
            }
            let tree = self.cow_tree();
            let gens = self.root_generations(&tree, &root).await?;
            self.check_crypto_epoch(start_lock_epoch)?;
            if !self.can_replace_trees(&self.state.borrow(), &root, &gens) {
                return Err(Errno::EBUSY);
            }
            Ok((root, gens))
        }
        .await;
        let (root, gens) = match prepared {
            Ok(v) => v,
            Err(err) => {
                if self.crypto_is_locked() {
                    self.purge_plaintext_caches_and_overlays();
                    let _ = self.head_store.unpin_ro_root(new_pin).await;
                    return Err(Errno::EACCES);
                }
                self.head_store.unpin_ro_root(new_pin).await?;
                return Err(err);
            }
        };
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            let _ = self.head_store.unpin_ro_root(new_pin).await;
            return Err(Errno::EACCES);
        }
        let old_pin = {
            let mut st = self.state.borrow_mut();
            if root.features & ROOT_FEATURE_ACCOUNTING != 0 {
                st.allocated_bytes = root.allocated_bytes;
                st.inode_count = root.inode_count.max(1);
            }
            st.head = latest.clone();
            st.root_obj = root;
            st.subvol_root_generations = gens;
            st.fenced = false;
            st.ro_pin.replace(new_pin)
        };
        if let Some(old) = old_pin {
            let _ = self.head_store.unpin_ro_root(old).await;
        }
        Ok(latest)
    }

    /// Create an O(1) named snapshot (`name -> root_digest`), committing any dirty state first.
    pub async fn create_snapshot(&self, name: &str) -> Result<SnapshotRecord> {
        let _op = self.op_lock.lock().await;
        self.check_rw()?;
        self.commit_tx_group_with_lock_mode(true).await?;
        let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
        let head = self.state.borrow().head.clone();
        let now = (self.clock)();
        self.head_store
            .create_snapshot(&self.volume_id, name, &head, now)
            .await
    }

    /// Create an O(1) persistent fork volume seeded from `snapshot` (or current committed head).
    /// Zero data bytes are copied.
    pub async fn fork_volume(
        &self,
        snapshot: Option<&str>,
        new_volume: VolumeId,
        ephemeral_if_unmodified: bool,
    ) -> Result<VolumeHead> {
        let _op = self.op_lock.lock().await;
        if self.state.borrow().closed {
            return Err(Errno::EBADF);
        }
        let mut recover = false;
        if !self.read_only && snapshot.is_none() {
            // A lost acknowledgement can still be reconciled by receipt after a takeover.
            let outcome = self.commit_tx_group_with_lock_mode(true).await;
            match outcome {
                Err(Errno::ESTALE)
                    if self.capabilities.writer_model == abi::contract::WriterModel::Fenced =>
                {
                    self.retain_fenced_base().await;
                    recover = true
                }
                result => {
                    result?;
                }
            }
        }
        // Hold shared GC lock across root selection + fork publication so GC cannot sweep the
        // selected root concurrently.
        let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
        let source_root = match snapshot {
            Some(snap_name) => {
                self.head_store
                    .get_snapshot(&self.volume_id, snap_name)
                    .await?
                    .root
            }
            None => self.state.borrow().head.root,
        };
        let req = ForkRequest {
            source_volume: self.volume_id.clone(),
            source_snapshot: snapshot.map(str::to_owned),
            source_root,
            new_volume,
            ephemeral_if_unmodified,
            created_at: (self.clock)(),
        };
        let fork = self.head_store.fork_volume(&req).await?;
        if !recover || !self.state.borrow().is_live_dirty() {
            return Ok(fork);
        }
        let (head, packs) = self
            .head_store
            .scoped_stores(&fork.volume)
            .ok_or(Errno::EOPNOTSUPP)?;
        let dest = CowFs::open(
            head,
            Rc::new(packs),
            fork.volume.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::remote(self.clock.clone()).with_subvol(&self.subvol),
        )
        .await?;
        {
            let src = self.state.borrow();
            let mut dst = dest.state.borrow_mut();
            dst.overlays = src.overlays.clone();
            dst.dirty_blocks = src.dirty_blocks.clone();
            dst.dirty_block_bytes = src.dirty_block_bytes;
            dst.root_obj.next_ino = src.root_obj.next_ino;
            dst.allocated_bytes = src.allocated_bytes;
            dst.inode_count = src.inode_count;
            dst.user_modified = src.user_modified;
            dst.first_dirty_at = src.first_dirty_at;
        }
        dest.close_clean().await?;
        let mut src = self.state.borrow_mut();
        src.fenced = true;
        src.overlay_saved_to_fork = true;
        Ok(dest.current_head())
    }

    /// Durably flush any dirty transaction group for bfcache / page suspension WITHOUT closing
    /// this mount, releasing its writer lease, invalidating open handles, or pruning an unmodified
    /// `ForkOnBusy` fork.
    ///
    /// If clean (or an unmodified ephemeral fork with only internal atime updates), returns
    /// `Ok(self.current_head())` without advancing the epoch.
    pub async fn flush_for_suspend(&self) -> Result<VolumeHead> {
        let _op = self.op_lock.lock().await;
        let (should_commit, head) = {
            let st = self.state.borrow();
            if st.closed {
                return Err(Errno::EBADF);
            }
            if self.read_only {
                return Ok(st.head.clone());
            }
            if (st.fenced || st.lease.is_none())
                && st.pending_view.is_none()
                && !st.committing.as_ref().is_some_and(|g| g.pending.is_some())
            {
                return Err(Errno::ESTALE);
            }
            let ephemeral_atime_only = st.head.ephemeral_if_unmodified
                && !st.head.modified
                && !st.user_modified
                && st.pending_view.is_none();
            let should_commit = st.is_dirty() && !ephemeral_atime_only;
            (should_commit, st.head.clone())
        };
        if should_commit {
            self.commit_tx_group_with_lock_mode(true).await
        } else {
            Ok(head)
        }
    }

    /// Commit any dirty transaction group, release the writer lease or RO pin, and auto-prune an
    /// unmodified ephemeral tab fork ONLY when this mount is its live, unfenced RW lease holder.
    pub async fn close_clean(&self) -> Result<()> {
        let _op = self.op_lock.lock().await;
        if self.state.borrow().closed {
            return Ok(());
        }
        let (should_commit, can_prune) = {
            let st = self.state.borrow();
            let can_prune = !self.read_only
                && !st.fenced
                && st.lease.is_some()
                && st.head.ephemeral_if_unmodified
                && !st.head.modified
                && !st.user_modified
                && st.pending_view.is_none();
            let should_commit =
                !self.read_only && !can_prune && !st.overlay_saved_to_fork && st.is_dirty();
            (should_commit, can_prune)
        };
        if should_commit {
            self.commit_tx_group_with_lock_mode(true).await?;
        }
        let _commit = self.commit_lock.lock().await;
        let _renewal = self.renewal_lock.lock().await;
        let (lease, pin) = {
            let mut st = self.state.borrow_mut();
            let pin = st
                .ro_pin
                .as_ref()
                .and_then(|p| p.retry_guard())
                .or_else(|| st.ro_pin.take());
            (st.lease.clone(), pin)
        };
        if let Some(pin) = pin
            && let Err(e) = self.head_store.unpin_ro_root(pin).await
            && !(e == Errno::EACCES
                && self.capabilities.durability == abi::contract::Durability::FencedCommit)
        {
            return Err(e);
        }
        if let Some(l) = lease {
            let result = if can_prune {
                self.head_store
                    .delete_volume_with_lease(l, true)
                    .await
                    .map(|_| ())
            } else {
                self.head_store.release_writer(l).await
            };
            // An expired/fenced grant is already detached. Dirty data was reconciled above.
            if let Err(e) = result
                && !matches!(e, Errno::ESTALE | Errno::ENOENT)
                && !(e == Errno::EACCES
                    && self.capabilities.durability == abi::contract::Durability::FencedCommit)
            {
                return Err(e);
            }
        }
        let mut st = self.state.borrow_mut();
        st.closed = true;
        st.lease.take();
        st.ro_pin.take();
        st.first_dirty_at = None;
        Ok(())
    }

    /// Discard any uncommitted dirty overlay state and release the writer lease or RO pin WITHOUT
    /// committing dirty mutations to the head store. Used to roll back aborted staging imports.
    pub async fn abort_close(&self) -> Result<()> {
        let _op = self.op_lock.lock().await;
        if self.state.borrow().closed {
            return Ok(());
        }
        let _commit = self.commit_lock.lock().await;
        let _renewal = self.renewal_lock.lock().await;
        let (lease, pin) = {
            let mut st = self.state.borrow_mut();
            st.overlays.clear();
            st.dirty_blocks.clear();
            st.dirty_block_bytes = 0;
            st.committing = None;
            st.pending_view = None;
            st.first_dirty_at = None;
            st.user_modified = false;
            self.arena.borrow_mut().set_dirty_bytes(0);
            let pin = st
                .ro_pin
                .as_ref()
                .and_then(|p| p.retry_guard())
                .or_else(|| st.ro_pin.take());
            (st.lease.clone(), pin)
        };
        if let Some(pin) = pin
            && let Err(e) = self.head_store.unpin_ro_root(pin).await
            && !(e == Errno::EACCES
                && self.capabilities.durability == abi::contract::Durability::FencedCommit)
        {
            return Err(e);
        }
        if let Some(l) = lease {
            let result = self.head_store.release_writer(l).await;
            if let Err(e) = result
                && !matches!(e, Errno::ESTALE | Errno::ENOENT)
                && !(e == Errno::EACCES
                    && self.capabilities.durability == abi::contract::Durability::FencedCommit)
            {
                return Err(e);
            }
        }
        let mut st = self.state.borrow_mut();
        st.closed = true;
        st.lease.take();
        st.ro_pin.take();
        Ok(())
    }

    /// Atomically adopt a verified `new_root` (whose nodes and blocks are already persisted in
    /// `head_store`/`pack_store`, e.g. from a staging volume) into this live RW mounted `CowFs`.
    pub async fn adopt_verified_root(
        &self,
        base: &VolumeHead,
        new_root: Digest,
        snapshot_name: Option<&str>,
    ) -> Result<VolumeHead> {
        self.check_rw()?;
        // R7-H21 (#134): Never eagerly flush pending/concurrent writes before verifying that this
        // mount is still clean at `base`; flushing would advance the target root/epoch and then
        // immediately reject with `ESTALE`.
        let head_snap = {
            let st = self.state.borrow();
            if !base.same_revision(&st.head) || st.is_dirty() {
                return Err(Errno::ESTALE);
            }
            st.head.clone()
        };
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let raw_root = self.head_store.get_node(&new_root).await?;
        self.check_crypto_epoch(start_lock_epoch)?;
        let root_obj = {
            let guard = self.crypto.borrow();
            Self::decode_root_bytes(guard.as_ref(), &new_root, &raw_root)?
        };
        let tree = self.cow_tree();
        let new_gens = self.root_generations(&tree, &root_obj).await?;
        let (allocated_bytes, inode_count) = if (root_obj.features & ROOT_FEATURE_ACCOUNTING) != 0 {
            (root_obj.allocated_bytes, root_obj.inode_count.max(1))
        } else {
            let mut total_alloc = 0u64;
            let mut total_inodes = 0u64;
            for sv_root in root_obj.subvols.values() {
                let (a, i) = Self::scan_subvol_accounting(&tree, sv_root).await?;
                total_alloc = total_alloc.saturating_add(a);
                total_inodes = total_inodes.saturating_add(i);
            }
            (total_alloc, total_inodes.max(1))
        };

        let _op = self.op_lock.lock().await;
        let _commit = self.commit_lock.lock().await;
        let _views = self.view_change.lock().await;
        self.check_rw()?;
        {
            let st = self.state.borrow();
            if !base.same_revision(&st.head) || st.head != head_snap || st.is_dirty() {
                return Err(Errno::ESTALE);
            }
            if !self.can_replace_trees(&st, &root_obj, &new_gens) {
                return Err(Errno::EBUSY);
            }
        }
        let op_id = self.next_publication_id(new_root.to_vec())?;
        let now = (self.clock)();
        let req = cowtree::ReceiveCommitRequest {
            op_id,
            volume: self.volume_id.clone(),
            expected_lease: Some((head_snap.incarnation, head_snap.fence, head_snap.epoch)),
            new_root,
            put_nodes: Vec::new(),
            put_packs: Vec::new(),
            put_blocks: Vec::new(),
            snapshot_name: snapshot_name.map(str::to_owned),
            committed_at: now,
        };
        let resp = abi::volume::CowfsReceiveResp {
            volume: self.volume_id.0.clone(),
            root: cowtree::digest_to_hex(&new_root),
            epoch: head_snap.epoch,
            snapshot: snapshot_name.map(str::to_owned),
            nodes_received: 0,
            blocks_received: 0,
            bytes_read: 0,
        };
        self.state.borrow_mut().pending_view = Some(Rc::new(PendingView {
            publication: ViewPublication::Receive(req, new_root, resp),
            decoded: Some(DecodedPendingView {
                root: root_obj,
                generations: new_gens,
                allocated: allocated_bytes,
                inodes: inode_count,
            }),
        }));
        self.settle_view(false).await
    }

    /// Commit the current dirty transaction group atomically (`PackStore::write_pack` ->
    /// CoW B+tree node generation -> `HeadStore::commit_head` CAS).
    pub async fn commit_tx_group(&self) -> Result<VolumeHead> {
        self.check_crypto_unlocked()?;
        if self.read_only {
            let st = self.state.borrow();
            if st.closed {
                return Err(Errno::EBADF);
            }
            return Ok(st.head.clone());
        }
        self.commit_tx_group_with_lock_mode(false).await
    }

    fn retire_committing_success(&self, committed_head: VolumeHead, next_root_obj: RootObject) {
        let locked = self.crypto_is_locked();
        let mut st = self.state.borrow_mut();
        st.head = committed_head.clone();
        st.root_obj.format_version = next_root_obj.format_version;
        st.root_obj.features = next_root_obj.features;
        st.root_obj.subvols = next_root_obj.subvols;
        st.root_obj.parent_root = next_root_obj.parent_root;
        st.root_obj.generation = next_root_obj.generation;
        // Preserve any concurrent `alloc_ino()` / live mutations staged while committing!
        st.root_obj.next_ino = st.root_obj.next_ino.max(next_root_obj.next_ino);
        st.root_obj.allocated_bytes = st.allocated_bytes;
        st.root_obj.inode_count = st.inode_count;
        if let Some(lease) = st.lease.as_mut() {
            lease.epoch = committed_head.epoch;
            lease.head = committed_head;
        }
        let finished = st.committing.take();
        let remaining_dirty = st.total_dirty_bytes();
        let mut arena = self.arena.borrow_mut();
        arena.set_dirty_bytes(remaining_dirty);
        if let Some(c) = finished {
            for (d, (mut bytes, _)) in c.dirty_blocks {
                if locked {
                    if let Some(buf) = Rc::get_mut(&mut bytes) {
                        cowtree::zeroize_bytes(buf);
                    }
                } else {
                    arena.put_data(d, bytes);
                }
            }
        }
    }

    fn next_publication_id(&self, mut seed: Vec<u8>) -> Result<[u8; 16]> {
        let attempt = self
            .publication_attempt
            .get()
            .checked_add(1)
            .ok_or(Errno::ENOSPC)?;
        self.publication_attempt.set(attempt);
        seed.extend_from_slice(&attempt.to_be_bytes());
        let mut id = [0; 16];
        id.copy_from_slice(&sha384(&seed)[..16]);
        Ok(id)
    }

    async fn build_commit_request(
        &self,
        head_snap: &VolumeHead,
        mut next_root_obj: RootObject,
        dirty_blocks_snap: &[(Digest, Rc<Vec<u8>>)],
        subvol_ops: &[SubvolOverlayOps],
    ) -> Result<PendingCommit> {
        self.check_crypto_unlocked()?;
        let pack_ctx = {
            let crypto = self.crypto();
            crypto
                .as_ref()
                .map(VolumeCryptoContext::active_pack_ctx)
                .transpose()?
                .flatten()
        };

        // 1. Pack & flush any new dirty data blocks.
        //    - Unencrypted: deduplicate by plaintext SHA-384 via `lookup_block`.
        //    - Encrypted (Wave E): true IND-CPA encryption with per-pack random 256-bit
        //      `pack_salt`, sequential `block_ordinal`, `raw_len == 0`, rewriting staged extent
        //      digests to stored ciphertext SHA-384 digests while preserving CoW pointer reuse for
        //      previously committed extents.
        let mut rewritten_subvol_ops: Option<Vec<SubvolOverlayOps>> = None;
        let mut warm_cache: Vec<(Digest, Rc<Vec<u8>>)> = Vec::new();
        let built_packs = if let Some(pctx) = pack_ctx.as_ref() {
            let dirty_map: HashMap<Digest, Rc<Vec<u8>>> = dirty_blocks_snap
                .iter()
                .map(|(d, b)| (*d, Rc::clone(b)))
                .collect();
            let mut writer = PackWriter::new(Some(pctx))?;
            let mut split_remap: HashMap<Digest, Digest> = HashMap::new();
            let mut next_ops = Vec::with_capacity(subvol_ops.len());
            for (sv_name, sorted_ops) in subvol_ops {
                let mut sv_rewritten = Vec::with_capacity(sorted_ops.len());
                for (key, opt_val) in sorted_ops {
                    let new_val = if let Some(val) = opt_val
                        && key.kind == KIND_EXTENT_DATA
                    {
                        match ExtentDataValue::decode(val)? {
                            ExtentDataValue::Extent {
                                len,
                                digest,
                                block_offset,
                            } if dirty_map.contains_key(&digest) => {
                                let pt = &dirty_map[&digest];
                                let ct_digest = if block_offset == 0 && len as usize == pt.len() {
                                    let d = writer.push_block(pt)?;
                                    warm_cache.push((d, Rc::clone(pt)));
                                    d
                                } else if let Some(&mapped) = split_remap.get(&digest) {
                                    mapped
                                } else {
                                    let d = writer.push_block(pt)?;
                                    split_remap.insert(digest, d);
                                    warm_cache.push((d, Rc::clone(pt)));
                                    d
                                };
                                Some(
                                    ExtentDataValue::Extent {
                                        len,
                                        digest: ct_digest,
                                        block_offset,
                                    }
                                    .encode()?,
                                )
                            }
                            _ => Some(val.clone()),
                        }
                    } else {
                        opt_val.clone()
                    };
                    sv_rewritten.push((key.clone(), new_val));
                }
                next_ops.push((sv_name.clone(), sv_rewritten));
            }
            rewritten_subvol_ops = Some(next_ops);
            writer.finish()?
        } else {
            let mut builder = PackBuilder::new();
            for (digest, bytes) in dirty_blocks_snap {
                if self.head_store.lookup_block(digest).await?.is_none() {
                    builder.push(*digest, bytes)?;
                }
            }
            builder.finish()?
        };
        // Drop `PackEncryptionCtx` (and its DEK) BEFORE any async pack upload `.await`.
        drop(pack_ctx);
        let now = (self.clock)();
        let mut put_packs: Vec<PackMeta> = Vec::with_capacity(built_packs.len());
        let mut put_blocks = Vec::new();
        for built in &built_packs {
            if self.crypto_is_locked() {
                for (_, mut pt) in warm_cache {
                    if let Some(buf) = Rc::get_mut(&mut pt) {
                        cowtree::zeroize_bytes(buf);
                    }
                }
                return Err(Errno::EACCES);
            }
            let mut meta = self
                .pack_store
                .write_pack(&built.pack_id, &built.bytes)
                .await?;
            if self.crypto_is_locked() {
                for (_, mut pt) in warm_cache {
                    if let Some(buf) = Rc::get_mut(&mut pt) {
                        cowtree::zeroize_bytes(buf);
                    }
                }
                return Err(Errno::EACCES);
            }
            meta.created_at = now;
            put_packs.push(meta);
            put_blocks.extend(built.locations.iter().cloned());
        }
        if !warm_cache.is_empty() {
            if self.crypto_is_locked() {
                for (_, mut pt) in warm_cache {
                    if let Some(buf) = Rc::get_mut(&mut pt) {
                        cowtree::zeroize_bytes(buf);
                    }
                }
                return Err(Errno::EACCES);
            }
            let mut arena = self.arena.borrow_mut();
            for (ct_digest, pt) in warm_cache {
                arena.put_data(ct_digest, pt);
            }
        }

        // 2. Apply sorted mutations per dirty subvolume to their CoW B+trees in one atomic root.
        //    Re-read crypto after pack upload so a vault lock during `write_pack` aborts immediately.
        let start_lock_epoch = self.crypto_lock_epoch.get();
        self.check_crypto_unlocked()?;
        let effective_ops = rewritten_subvol_ops.as_deref().unwrap_or(subvol_ops);
        let is_encrypted = self
            .crypto
            .borrow()
            .as_ref()
            .is_some_and(VolumeCryptoContext::is_encrypted);
        let mut put_nodes = Vec::new();
        {
            let tree = self.cow_tree();
            for (sv_name, sorted_ops) in effective_ops {
                if sorted_ops.is_empty() {
                    continue;
                }
                self.check_crypto_epoch(start_lock_epoch)?;
                let base_root = *next_root_obj.subvols.get(sv_name).ok_or(Errno::ENOENT)?;
                let (new_sv_root, sv_nodes) = tree.apply_batch(&base_root, sorted_ops).await?;
                if self.check_crypto_epoch(start_lock_epoch).is_err() {
                    if self.crypto_is_locked() {
                        self.purge_plaintext_caches_and_overlays();
                    }
                    return Err(Errno::EACCES);
                }
                put_nodes.extend(sv_nodes);
                next_root_obj.subvols.insert(sv_name.clone(), new_sv_root);
            }
        }

        next_root_obj.parent_root = Some(head_snap.root);
        let subvol_levels = self
            .resolve_subvol_levels(is_encrypted, &next_root_obj, &put_nodes)
            .await?;
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            return Err(Errno::EACCES);
        }
        let (new_root_digest, root_bytes) = {
            let guard = self.crypto.borrow();
            Self::encode_root_bytes_with_levels(guard.as_ref(), &next_root_obj, &subvol_levels)?
        };
        put_nodes.push((new_root_digest, root_bytes));

        // 3. Derive a globally collision-free idempotency key from
        // `(volume, incarnation, fence, epoch, new_root_digest)`.
        let mut op_seed = Vec::with_capacity(16 + self.volume_id.0.len() + 64);
        op_seed.extend_from_slice(b"os-cowfs-op-v1\0");
        op_seed.extend_from_slice(&(self.volume_id.0.len() as u32).to_be_bytes());
        op_seed.extend_from_slice(self.volume_id.0.as_bytes());
        op_seed.extend_from_slice(&head_snap.incarnation.to_be_bytes());
        op_seed.extend_from_slice(&head_snap.fence.to_be_bytes());
        op_seed.extend_from_slice(&head_snap.epoch.to_be_bytes());
        op_seed.extend_from_slice(new_root_digest.as_slice());
        let op_id = self.next_publication_id(op_seed)?;

        let mut commit_req = CommitRequest {
            op_id,
            volume: self.volume_id.clone(),
            expected_incarnation: head_snap.incarnation,
            expected_fence: head_snap.fence,
            expected_epoch: head_snap.epoch,
            new_root: new_root_digest,
            put_nodes,
            put_packs,
            put_blocks,
            committed_at: now,
        };
        self.check_crypto_unlocked()?;
        self.head_store.prepare_publication(&mut commit_req).await?;
        self.check_crypto_unlocked()?;
        Ok(PendingCommit {
            commit_req: Rc::new(commit_req),
            next_root_obj: Some(next_root_obj),
        })
    }

    async fn commit_tx_group_with_lock_mode(&self, op_lock_held: bool) -> Result<VolumeHead> {
        loop {
            // Strict lock hierarchy: ALWAYS `op_lock` -> `commit_lock`.
            let mut op_guard = if op_lock_held {
                None
            } else {
                Some(self.op_lock.lock().await)
            };
            let commit_guard = self.commit_lock.lock().await;

            self.check_crypto_unlocked()?;
            {
                let st = self.state.borrow();
                if st.closed {
                    return Err(Errno::EBADF);
                }
            }
            self.ensure_root_obj_loaded().await?;

            if self.state.borrow().pending_view.is_some() {
                let _gc = self.head_store.acquire_gc_lock(false).await?;
                return self.settle_view(true).await;
            }

            // Phase A: If a previous `commit_head` returned an ambiguous error (e.g., `EIO`),
            // replay its exact `CommitRequest` (`op_id`) to reconcile via receipt before freezing
            // any new live mutations.
            let pending_replay = {
                let st = self.state.borrow();
                st.committing.as_ref().and_then(|c| {
                    c.pending
                        .as_ref()
                        .map(|p| (Rc::clone(&p.commit_req), p.next_root_obj.clone()))
                })
            };
            if let Some((commit_req, next_root_obj)) = pending_replay {
                drop(op_guard.take());
                let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
                self.check_crypto_unlocked()?;
                let outcome = self.head_store.publish_commit(&commit_req, true).await;
                if self.crypto_is_locked() {
                    self.purge_plaintext_caches_and_overlays();
                    return match outcome {
                        CommitOutcome::Committed(committed_head) => {
                            let mut st = self.state.borrow_mut();
                            st.committing.take();
                            st.head = committed_head.clone();
                            if let Some(root) = next_root_obj {
                                st.root_obj = root;
                                st.root_obj_needs_reload = false;
                            } else {
                                st.root_obj_needs_reload = true;
                            }
                            if let Some(lease) = st.lease.as_mut() {
                                lease.epoch = committed_head.epoch;
                                lease.head = committed_head.clone();
                            }
                            Ok(committed_head)
                        }
                        CommitOutcome::Uncertain => Err(Errno::EIO),
                        CommitOutcome::Aborted(e) => {
                            let mut st = self.state.borrow_mut();
                            st.committing.take();
                            if e == Errno::ESTALE && !self.head_store.last_rekey_required() {
                                st.fenced = true;
                            }
                            Err(e)
                        }
                    };
                }
                match outcome {
                    CommitOutcome::Committed(committed_head) => {
                        let was_scrubbed = next_root_obj.is_none();
                        let resolved_root = match next_root_obj {
                            Some(root) => root,
                            None => {
                                self.decode_committed_root_obj(
                                    &committed_head.root,
                                    &commit_req.put_nodes,
                                )
                                .await?
                            }
                        };
                        if was_scrubbed {
                            let mut st = self.state.borrow_mut();
                            if !st.is_live_dirty() {
                                st.allocated_bytes = resolved_root.allocated_bytes;
                                st.inode_count = resolved_root.inode_count;
                            }
                            st.root_obj_needs_reload = false;
                        }
                        self.retire_committing_success(committed_head.clone(), resolved_root);
                        let still_dirty = {
                            let st = self.state.borrow();
                            let ephemeral_atime_only = st.head.ephemeral_if_unmodified
                                && !st.head.modified
                                && !st.user_modified;
                            st.is_live_dirty() && !ephemeral_atime_only
                        };
                        if !still_dirty {
                            return Ok(committed_head);
                        }
                        // Loop to re-acquire `op_lock` -> `commit_lock` cleanly and flush live state.
                        drop(commit_guard);
                        continue;
                    }
                    CommitOutcome::Uncertain => return Err(Errno::EIO),
                    CommitOutcome::Aborted(e) => {
                        self.abort_publication(e).await;
                        return Err(e);
                    }
                }
            }
            self.check_rw()?;

            // Phase B: Freeze the live dirty transaction group into `st.committing` while holding
            // `op_lock`, then release `op_lock` BEFORE async storage I/O so concurrent VFS
            // mutations stage safely into fresh `st.overlays` / `st.dirty_blocks`.
            let (skip_commit, head_snap, root_obj_snap, dirty_blocks_snap, subvol_ops) = {
                let mut st = self.state.borrow_mut();
                let ephemeral_atime_only =
                    st.head.ephemeral_if_unmodified && !st.head.modified && !st.user_modified;
                if !st.is_live_dirty() || ephemeral_atime_only {
                    (
                        true,
                        st.head.clone(),
                        st.root_obj.clone(),
                        Vec::new(),
                        Vec::new(),
                    )
                } else {
                    let head_snap = st.head.clone();
                    let mut root_obj_snap = st.root_obj.clone();
                    root_obj_snap.features |= ROOT_FEATURE_ACCOUNTING;
                    root_obj_snap.allocated_bytes = st.allocated_bytes;
                    root_obj_snap.inode_count = st.inode_count;
                    let first_dirty_at = st.first_dirty_at.take();
                    let live_overlays = std::mem::take(&mut st.overlays);
                    let live_blocks = std::mem::take(&mut st.dirty_blocks);
                    let live_block_bytes = std::mem::take(&mut st.dirty_block_bytes);

                    let blocks_vec: Vec<(Digest, Rc<Vec<u8>>)> = live_blocks
                        .iter()
                        .map(|(d, (b, _))| (*d, Rc::clone(b)))
                        .collect();
                    let subvol_ops: Vec<SubvolOverlayOps> = live_overlays
                        .iter()
                        .filter(|(_, ov)| !ov.is_empty())
                        .map(|(sv, ov)| (sv.clone(), ov.clone_sorted_ops()))
                        .collect();
                    st.committing = Some(CommittingGroup {
                        first_dirty_at,
                        overlays: live_overlays,
                        dirty_blocks: live_blocks,
                        dirty_block_bytes: live_block_bytes,
                        pending: None,
                    });
                    (false, head_snap, root_obj_snap, blocks_vec, subvol_ops)
                }
            };

            drop(op_guard.take());

            if skip_commit {
                self.head_store.check_writer_deadline()?;
                // Even when clean, verify our writer fence hasn't been stolen (`ESTALE`).
                let latest = self.head_store.read_head(&self.volume_id).await?;
                if latest.incarnation != head_snap.incarnation || latest.fence != head_snap.fence {
                    self.state.borrow_mut().fenced = true;
                    self.retain_fenced_base().await;
                    return Err(Errno::ESTALE);
                }
                return Ok(head_snap);
            }

            let mut rollback = CommitRollbackGuard {
                fs: self,
                armed: true,
            };

            // Acquire shared GC lock across pack write + head CAS so GC never sweeps in-flight packs.
            let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
            self.check_crypto_unlocked()?;
            let prepared = self
                .build_commit_request(&head_snap, root_obj_snap, &dirty_blocks_snap, &subvol_ops)
                .await;
            if self.crypto_is_locked() {
                rollback.armed = false;
                self.purge_plaintext_caches_and_overlays();
                return Err(Errno::EACCES);
            }
            if matches!(prepared, Err(Errno::ESTALE)) && !self.head_store.last_rekey_required() {
                self.state.borrow_mut().fenced = true;
                self.retain_fenced_base().await;
            }
            let pending = prepared?;

            // From dispatch onwards even cancellation (or a vault lock mid-flight) must leave the
            // exact non-secret `op_id` + ciphertext payload available for receipt reconciliation.
            self.check_crypto_unlocked()?;
            let request = Rc::clone(&pending.commit_req);
            let next_root = pending.next_root_obj.clone();
            {
                let mut st = self.state.borrow_mut();
                let Some(committing) = st.committing.as_mut() else {
                    rollback.armed = false;
                    return Err(Errno::EACCES);
                };
                committing.pending = Some(pending);
            }
            rollback.armed = false;
            let outcome = self.head_store.publish_commit(&request, false).await;
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
                return match outcome {
                    CommitOutcome::Committed(head) => {
                        let mut st = self.state.borrow_mut();
                        st.committing.take();
                        st.head = head.clone();
                        if let Some(root) = next_root {
                            st.root_obj = root;
                            st.root_obj_needs_reload = false;
                        } else {
                            st.root_obj_needs_reload = true;
                        }
                        if let Some(lease) = st.lease.as_mut() {
                            lease.epoch = head.epoch;
                            lease.head = head.clone();
                        }
                        Ok(head)
                    }
                    CommitOutcome::Uncertain => Err(Errno::EIO),
                    CommitOutcome::Aborted(e) => {
                        let mut st = self.state.borrow_mut();
                        st.committing.take();
                        if e == Errno::ESTALE && !self.head_store.last_rekey_required() {
                            st.fenced = true;
                        }
                        Err(e)
                    }
                };
            }
            match outcome {
                CommitOutcome::Committed(head) => {
                    let resolved_root = match next_root {
                        Some(root) => root,
                        None => {
                            self.decode_committed_root_obj(&head.root, &request.put_nodes)
                                .await?
                        }
                    };
                    self.retire_committing_success(head.clone(), resolved_root);
                    return Ok(head);
                }
                CommitOutcome::Uncertain => {
                    drop(commit_guard);
                    self.notify_dirty();
                    return Err(Errno::EIO);
                }
                CommitOutcome::Aborted(e) => {
                    self.abort_publication(e).await;
                    return Err(e);
                }
            }
        }
    }

    async fn abort_publication(&self, error: Errno) {
        if self.crypto_is_locked() {
            self.purge_plaintext_caches_and_overlays();
            return;
        }
        let rekey_required = self.head_store.last_rekey_required();
        self.state.borrow_mut().rollback_committing();
        if error == Errno::ESTALE && !rekey_required {
            self.state.borrow_mut().fenced = true;
        }
        if error == Errno::EAGAIN
            && let Ok(latest) = self.head_store.read_head(&self.volume_id).await
        {
            let mut st = self.state.borrow_mut();
            if latest.root == st.head.root
                && latest.incarnation == st.head.incarnation
                && latest.fence == st.head.fence
            {
                st.head = latest.clone();
                if let Some(l) = &mut st.lease {
                    l.epoch = latest.epoch;
                    l.head = latest;
                }
            } else {
                // Rebasing inode-level edits onto an independently changed tree could overwrite it.
                // Preserve the acknowledged base and overlay for an explicit recovery fork.
                st.fenced = true;
            }
        }
        self.sync_arena_dirty();
        self.notify_dirty();
        if self.state.borrow().fenced {
            self.retain_fenced_base().await;
        }
    }

    fn sync_arena_dirty(&self) {
        let bytes = self.state.borrow().total_dirty_bytes();
        self.arena.borrow_mut().set_dirty_bytes(bytes);
    }

    /// Invoke the optional `on_dirty` callback strictly outside any `RefCell` borrow so callbacks
    /// may safely query `ms_until_dirty_deadline()` / `dirty_deadline_elapsed()`.
    fn notify_dirty(&self) {
        let Some(cb) = self.on_dirty.as_ref() else {
            return;
        };
        let should_notify = {
            let st = self.state.borrow();
            !self.read_only
                && st.defer_auto_commit == 0
                && !st.closed
                && !st.fenced
                && st.lease.is_some()
                && st.is_dirty()
                && !(st.pending_view.is_none()
                    && st.head.ephemeral_if_unmodified
                    && !st.head.modified
                    && !st.user_modified)
        };
        if should_notify {
            cb();
        }
    }

    /// Flush when arena dirty budget is approached OR when the 5-second dirty commit deadline has
    /// elapsed. Caller MUST already hold `op_lock`.
    async fn maybe_backpressure_flush(&self, incoming_bytes: usize) -> Result<()> {
        if self.read_only || self.state.borrow().defer_auto_commit > 0 {
            return Ok(());
        }
        let bp = self.arena.borrow().needs_backpressure_flush(incoming_bytes);
        if bp || self.dirty_deadline_elapsed() {
            self.commit_tx_group_with_lock_mode(true).await?;
            if bp {
                self.arena.borrow_mut().record_backpressure_flush();
            }
        }
        Ok(())
    }

    async fn reap_orphans_on_mount(&self, mark_user_modified: bool) -> Result<usize> {
        let subvols: Vec<(String, Digest)> = self
            .state
            .borrow()
            .root_obj
            .subvols
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let tree = self.cow_tree();
        let mut total_reaped = 0usize;
        let mut became_dirty = false;
        for (sv_name, sv_root) in subvols {
            let mut overlay = TreeOverlay::new();
            let (reaped, freed_bytes) =
                orphan::reap_all_orphans(&tree, &sv_root, &mut overlay, |ino| {
                    self.state
                        .borrow()
                        .open_counts
                        .get(&(sv_name.clone(), ino))
                        .copied()
                        .unwrap_or(0)
                        != 0
                })
                .await?;
            if reaped > 0 {
                let now = (self.clock)();
                let transitioned = {
                    let mut st = self.state.borrow_mut();
                    if mark_user_modified {
                        st.user_modified = true;
                    }
                    let t = st.mark_dirty(now);
                    let sv_ov = st.overlay_mut(&sv_name);
                    for (k, v) in overlay.take_sorted_ops() {
                        match v {
                            Some(val) => sv_ov.put(k, val),
                            None => sv_ov.delete(k),
                        }
                    }
                    st.allocated_bytes = st.allocated_bytes.saturating_sub(freed_bytes);
                    st.inode_count = st.inode_count.saturating_sub(reaped as u64).max(1);
                    let dirty = st.total_dirty_bytes();
                    self.arena.borrow_mut().set_dirty_bytes(dirty);
                    t
                };
                total_reaped += reaped;
                became_dirty |= transitioned;
            }
        }
        if became_dirty {
            self.notify_dirty();
        }
        Ok(total_reaped)
    }

    // -------------------------------------------------------------------------
    // Tree & inode helpers (never hold RefCell borrows across `.await`)
    // -------------------------------------------------------------------------

    async fn tree_get(&self, subvol: &str, key: &TreeKey) -> Result<Option<Vec<u8>>> {
        self.check_crypto_unlocked()?;
        self.ensure_root_obj_loaded().await?;
        let base_root = {
            let st = self.state.borrow();
            if let Some(ov) = st.overlays.get(subvol)
                && let Some(opt) = ov.get(key)
            {
                return Ok(opt.map(|v| v.to_vec()));
            }
            if let Some(c) = &st.committing
                && let Some(ov) = c.overlays.get(subvol)
                && let Some(opt) = ov.get(key)
            {
                return Ok(opt.map(|v| v.to_vec()));
            }
            st.subvol_root(subvol)?
        };
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let res = self.cow_tree().get(&base_root, key).await;
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            return Err(Errno::EACCES);
        }
        res
    }

    async fn tree_scan(
        &self,
        subvol: &str,
        start: &TreeKey,
        end: &TreeKey,
        limit: usize,
    ) -> Result<Vec<(TreeKey, Vec<u8>)>> {
        self.check_crypto_unlocked()?;
        self.ensure_root_obj_loaded().await?;
        let (base_root, staged) = {
            let st = self.state.borrow();
            let base_root = st.subvol_root(subvol)?;
            let live = st.overlays.get(subvol);
            let committing = st
                .committing
                .as_ref()
                .and_then(|c| c.overlays.get(subvol));
            let staged = TreeOverlay::collect_merged_range(committing, live, start, end);
            (base_root, staged)
        };
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let res = self
            .cow_tree()
            .scan_range_with_staged(&base_root, staged, start, end, limit)
            .await;
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            return Err(Errno::EACCES);
        }
        res
    }

    async fn tree_find_le(
        &self,
        subvol: &str,
        min_key: &TreeKey,
        max_key: &TreeKey,
    ) -> Result<Option<(TreeKey, Vec<u8>)>> {
        self.check_crypto_unlocked()?;
        self.ensure_root_obj_loaded().await?;
        let (base_root, staged_live, tombstones) = {
            let st = self.state.borrow();
            let base_root = st.subvol_root(subvol)?;
            let live = st.overlays.get(subvol);
            let committing = st
                .committing
                .as_ref()
                .and_then(|c| c.overlays.get(subvol));
            let staged_live = TreeOverlay::find_merged_live_le(committing, live, min_key, max_key);
            if let Some((sk, _)) = &staged_live
                && sk == max_key
            {
                return Ok(staged_live);
            }
            let tombstones = TreeOverlay::collect_merged_tombstones(
                committing,
                live,
                min_key,
                staged_live.as_ref().map(|(k, _)| k),
                max_key,
            );
            (base_root, staged_live, tombstones)
        };
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let res = self
            .cow_tree()
            .find_le_with_staged(&base_root, staged_live, &tombstones, min_key, max_key)
            .await;
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            if self.crypto_is_locked() {
                self.purge_plaintext_caches_and_overlays();
            }
            return Err(Errno::EACCES);
        }
        res
    }

    async fn load_inode(&self, subvol: &str, ino: u64) -> Result<Option<InodeItem>> {
        let Some(raw) = self.tree_get(subvol, &TreeKey::inode_item(ino)).await? else {
            return Ok(None);
        };
        InodeItem::decode(&raw).map(Some)
    }

    async fn load_perm_node(&self, subvol: &str, ino: u64, item: &InodeItem) -> Result<PermNode> {
        let acl_entries = if item.acl_present {
            match self
                .tree_get(subvol, &TreeKey::xattr_item(ino, abi::ACL_ACCESS))
                .await?
            {
                Some(raw) => Some(serde_json::from_slice::<Entries>(&raw).map_err(|_| Errno::EIO)?),
                None => None,
            }
        } else {
            None
        };
        let default_acl = if item.default_acl_present {
            match self
                .tree_get(subvol, &TreeKey::xattr_item(ino, abi::ACL_DEFAULT))
                .await?
            {
                Some(raw) => Some(serde_json::from_slice::<Entries>(&raw).map_err(|_| Errno::EIO)?),
                None => None,
            }
        } else {
            None
        };
        Ok(item.to_perm_node(ino, acl_entries, default_acl))
    }

    /// Serialize & validate POSIX ACLs against `xattr::VALUE_MAX` BEFORE mutating overlay state.
    fn encode_perm_acls(node: &PermNode) -> Result<EncodedAcls> {
        let access = if node.acl.is_some() {
            let raw = serde_json::to_vec(&node.entries()).map_err(|_| Errno::EIO)?;
            if raw.len() > xattr::VALUE_MAX {
                return Err(Errno::E2BIG);
            }
            Some(raw)
        } else {
            None
        };
        let default = if let Some(ref def) = node.default_acl {
            let raw = serde_json::to_vec(def).map_err(|_| Errno::EIO)?;
            if raw.len() > xattr::VALUE_MAX {
                return Err(Errno::E2BIG);
            }
            Some(raw)
        } else {
            None
        };
        Ok(EncodedAcls { access, default })
    }

    fn stage_encoded_acls(&self, subvol: &str, ino: u64, acls: EncodedAcls) {
        let now = (self.clock)();
        let became_dirty = {
            let mut st = self.state.borrow_mut();
            st.user_modified = true;
            let transitioned = st.mark_dirty(now);
            let ov = st.overlay_mut(subvol);
            match acls.access {
                Some(raw) => ov.put(TreeKey::xattr_item(ino, abi::ACL_ACCESS), raw),
                None => ov.delete(TreeKey::xattr_item(ino, abi::ACL_ACCESS)),
            }
            match acls.default {
                Some(raw) => ov.put(TreeKey::xattr_item(ino, abi::ACL_DEFAULT), raw),
                None => ov.delete(TreeKey::xattr_item(ino, abi::ACL_DEFAULT)),
            }
            transitioned
        };
        self.sync_arena_dirty();
        if became_dirty {
            self.notify_dirty();
        }
    }

    fn stage_inode(&self, subvol: &str, ino: u64, item: &InodeItem) {
        let now = (self.clock)();
        let became_dirty = {
            let mut st = self.state.borrow_mut();
            st.user_modified = true;
            let transitioned = st.mark_dirty(now);
            st.overlay_mut(subvol)
                .put(TreeKey::inode_item(ino), item.encode());
            transitioned
        };
        self.sync_arena_dirty();
        if became_dirty {
            self.notify_dirty();
        }
    }

    fn stage_inode_atime(&self, subvol: &str, ino: u64, item: &InodeItem) {
        let now = (self.clock)();
        let became_dirty = {
            let mut st = self.state.borrow_mut();
            let ephemeral_unmodified =
                st.head.ephemeral_if_unmodified && !st.head.modified && !st.user_modified;
            let transitioned = if !ephemeral_unmodified {
                st.mark_dirty(now)
            } else {
                false
            };
            st.overlay_mut(subvol)
                .put(TreeKey::inode_item(ino), item.encode());
            transitioned
        };
        self.sync_arena_dirty();
        if became_dirty {
            self.notify_dirty();
        }
    }

    fn handle_for(ctx: SubvolCtx<'_>, ino: u64, generation: u64) -> Handle {
        Handle {
            fs: ctx.fs_id.clone(),
            node: NodeId { ino, generation },
            proof: String::new(),
        }
    }

    fn entry_for(ctx: SubvolCtx<'_>, ino: u64, item: &InodeItem) -> Entry {
        Entry {
            handle: Self::handle_for(ctx, ino, item.generation),
            metadata: item.to_metadata(),
        }
    }

    async fn check_handle(&self, ctx: SubvolCtx<'_>, handle: &Handle) -> Result<(u64, InodeItem)> {
        self.check_crypto_unlocked()?;
        if self.state.borrow().closed {
            return Err(Errno::EBADF);
        }
        if self.read_only && !self.lease_status().held {
            return Err(Errno::ESTALE);
        }
        if self.state.borrow().pending_view.is_some() {
            return Err(Errno::EBUSY);
        }
        if handle.fs != *ctx.fs_id || !handle.proof.is_empty() {
            return Err(Errno::EACCES);
        }
        let Some(item) = self.load_inode(ctx.subvol, handle.node.ino).await? else {
            return Err(Errno::ESTALE);
        };
        if item.generation != handle.node.generation {
            return Err(Errno::ESTALE);
        }
        Ok((handle.node.ino, item))
    }

    fn open_record_clone(
        &self,
        ctx: SubvolCtx<'_>,
        open: &OpenRef,
    ) -> Result<(u64, u64, Access, Identity)> {
        self.check_crypto_unlocked()?;
        if open.fs != *ctx.fs_id {
            return Err(Errno::EBADF);
        }
        let st = self.state.borrow();
        if st.closed {
            return Err(Errno::EBADF);
        }
        if self.read_only && !self.lease_status().held {
            return Err(Errno::ESTALE);
        }
        let rec = st.opens.get(&open.id).ok_or(Errno::EBADF)?;
        if rec.subvol != ctx.subvol
            || rec.ino != open.node.ino
            || rec.generation != open.node.generation
        {
            return Err(Errno::EBADF);
        }
        Ok((rec.ino, rec.generation, rec.access, rec.cred.clone()))
    }

    fn new_open(
        &self,
        ctx: SubvolCtx<'_>,
        cred: &Cred,
        ino: u64,
        generation: u64,
        access: Access,
    ) -> OpenRef {
        let id = NEXT_OPEN_ID.fetch_add(1, Ordering::Relaxed);
        let mut st = self.state.borrow_mut();
        st.opens.insert(
            id,
            OpenRecord {
                subvol: ctx.subvol.to_string(),
                ino,
                generation,
                access,
                cred: cred.identity.clone(),
            },
        );
        *st.open_counts
            .entry((ctx.subvol.to_string(), ino))
            .or_insert(0) += 1;
        OpenRef {
            fs: ctx.fs_id.clone(),
            id,
            node: NodeId { ino, generation },
            access,
        }
    }

    fn check_rw(&self) -> Result<()> {
        self.check_crypto_unlocked()?;
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let st = self.state.borrow();
        if st.closed {
            return Err(Errno::EBADF);
        }
        if st.pending_view.is_some() {
            return Err(Errno::EBUSY);
        }
        if st.fenced || st.lease.is_none() {
            return Err(Errno::ESTALE);
        }
        self.head_store.check_writer_deadline()
    }

    fn check_subvol_rw(&self, subvol: &str) -> Result<()> {
        self.check_rw()?;
        if self.is_subvol_read_only(subvol) {
            return Err(Errno::EROFS);
        }
        Ok(())
    }

    fn should_update_atime(item: &InodeItem, is_dir: bool, now: Timespec) -> bool {
        let atime = (item.atime.sec, item.atime.nsec);
        let mtime = (item.mtime.sec, item.mtime.nsec);
        let ctime = (item.ctime.sec, item.ctime.nsec);
        let now_t = (now.sec, now.nsec);
        match vfs::mount::active_mount_flags() {
            Some(flags) => flags.should_update_atime(is_dir, atime, mtime, ctime, now_t),
            None => {
                atime <= mtime
                    || atime <= ctime
                    || now.sec.saturating_sub(item.atime.sec) >= 24 * 60 * 60
            }
        }
    }

    async fn update_atime_if_needed(
        &self,
        subvol: &str,
        ino: u64,
        expected_gen: u64,
        item: &InodeItem,
        is_dir: bool,
    ) {
        if self.read_only {
            return;
        }
        let now = (self.clock)();
        if !Self::should_update_atime(item, is_dir, now) {
            return;
        }
        let _op = self.op_lock.lock().await;
        if self.check_rw().is_err() {
            return;
        }
        if let Ok(Some(mut cur)) = self.load_inode(subvol, ino).await
            && cur.generation == expected_gen
            && cur.nlink > 0
        {
            let now = (self.clock)();
            if Self::should_update_atime(&cur, is_dir, now) {
                cur.atime = now;
                self.stage_inode_atime(subvol, ino, &cur);
            }
        }
    }

    async fn searchable(
        &self,
        subvol: &str,
        cred: &Cred,
        dir_ino: u64,
        dir_item: &InodeItem,
    ) -> Result<PermNode> {
        if dir_item.file_type != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        let perm = self.load_perm_node(subvol, dir_ino, dir_item).await?;
        inode::require(&cred.identity, &perm, EXEC)?;
        Ok(perm)
    }

    async fn lookup_dir_item(
        &self,
        subvol: &str,
        dir_ino: u64,
        name: &str,
    ) -> Result<Option<DirItemValue>> {
        let Some(raw) = self
            .tree_get(subvol, &TreeKey::dir_item(dir_ino, name))
            .await?
        else {
            return Ok(None);
        };
        DirItemValue::decode(&raw).map(Some)
    }

    async fn dir_is_empty(&self, subvol: &str, dir_ino: u64) -> Result<bool> {
        let items = self
            .tree_scan(
                subvol,
                &TreeKey::kind_start(dir_ino, KIND_DIR_ITEM),
                &TreeKey::kind_end(dir_ino, KIND_DIR_ITEM),
                1,
            )
            .await?;
        Ok(items.is_empty())
    }

    async fn is_ancestor(&self, subvol: &str, ancestor: u64, mut ino: u64) -> Result<bool> {
        loop {
            if ino == ancestor {
                return Ok(true);
            }
            if ino == ROOT_INO {
                return Ok(false);
            }
            let refs = self
                .tree_scan(
                    subvol,
                    &TreeKey::kind_start(ino, KIND_INODE_REF),
                    &TreeKey::kind_end(ino, KIND_INODE_REF),
                    1,
                )
                .await?;
            let Some((key, _)) = refs.first() else {
                return Ok(false);
            };
            let Some((parent, _)) = key.tail_inode_ref() else {
                return Ok(false);
            };
            if parent == ino {
                return Ok(false);
            }
            ino = parent;
        }
    }

    fn alloc_ino(&self) -> Result<(u64, u64)> {
        let mut st = self.state.borrow_mut();
        let ino = st.root_obj.next_ino;
        st.root_obj.next_ino = ino.checked_add(1).ok_or(Errno::ENOSPC)?;
        let generation = st.root_obj.generation;
        st.inode_count = st.inode_count.saturating_add(1);
        Ok((ino, generation))
    }

    /// Reclaim all items belonging to an unlinked inode when its open count reaches zero.
    /// Caller MUST hold `op_lock`. Never takes `st.overlays` across `.await`.
    async fn reclaim_if_dead_locked(&self, subvol: &str, ino: u64, item: &InodeItem) -> Result<()> {
        if item.nlink != 0 {
            return Ok(());
        }
        let sv_key = (subvol.to_string(), ino);
        let opens = self
            .state
            .borrow()
            .open_counts
            .get(&sv_key)
            .copied()
            .unwrap_or(0);
        if opens == 0 {
            let (base_root, read_overlay) = {
                let st = self.state.borrow();
                (st.subvol_root(subvol)?, st.combined_read_overlay(subvol))
            };
            let tree = self.cow_tree();
            let plan =
                orphan::collect_inode_reclaim_plan(&tree, &base_root, &read_overlay, ino).await?;
            let now = (self.clock)();
            let became_dirty = {
                let mut st = self.state.borrow_mut();
                if st.open_counts.get(&sv_key).copied().unwrap_or(0) > 0 {
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    orphan::stage_orphan(st.overlay_mut(subvol), ino);
                    transitioned
                } else {
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    {
                        let ov = st.overlay_mut(subvol);
                        for k in plan.delete_keys {
                            ov.delete(k);
                        }
                        orphan::clear_orphan(ov, ino);
                    }
                    for d in &plan.dropped_digests {
                        st.unstage_dirty_block(d);
                    }
                    st.locks.remove(&sv_key);
                    st.allocated_bytes = st.allocated_bytes.saturating_sub(plan.freed_extent_bytes);
                    st.inode_count = st.inode_count.saturating_sub(1).max(1);
                    transitioned
                }
            };
            self.sync_arena_dirty();
            if became_dirty {
                self.notify_dirty();
            }
        } else {
            // Still open after last link gone -> persist ORPHAN_ITEM for crash recovery!
            let now = (self.clock)();
            let became_dirty = {
                let mut st = self.state.borrow_mut();
                st.user_modified = true;
                let transitioned = st.mark_dirty(now);
                orphan::stage_orphan(st.overlay_mut(subvol), ino);
                transitioned
            };
            self.sync_arena_dirty();
            if became_dirty {
                self.notify_dirty();
            }
        }
        Ok(())
    }

    async fn read_verified_block(&self, digest: &Digest) -> Result<Rc<Vec<u8>>> {
        self.check_crypto_unlocked()?;
        // 1. Check live & committing dirty uncommitted blocks.
        if let Some(bytes) = self.state.borrow().dirty_block_bytes(digest) {
            return Ok(bytes);
        }
        // 2. Check clean data LRU cache in Arena.
        if let Some(hit) = self.arena.borrow_mut().get_data(digest) {
            return Ok(hit);
        }
        // 3. Fetch from PackStore, verify SHA-384, and decrypt when encrypted BEFORE caching.
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let loc = self
            .head_store
            .lookup_block(digest)
            .await?
            .ok_or(Errno::EIO)?;
        self.check_crypto_epoch(start_lock_epoch)?;
        let stored = self
            .pack_store
            .read_pack_range(&loc.pack_id, loc.offset, loc.len)
            .await?;
        self.check_crypto_epoch(start_lock_epoch)?;
        let bytes = {
            let guard = self.crypto.borrow();
            match guard.as_ref() {
                Some(ctx) => ctx.open_block(digest, &loc, &stored, None)?,
                None => {
                    if loc.flags & PACK_FLAG_ENC_AES256GCM != 0 {
                        return Err(Errno::EACCES);
                    }
                    verify_block_digest(digest, &stored)?;
                    stored
                }
            }
        };
        if self.check_crypto_epoch(start_lock_epoch).is_err() {
            let mut scrubbed = bytes;
            cowtree::zeroize_bytes(&mut scrubbed);
            return Err(Errno::EACCES);
        }
        let rc = Rc::new(bytes);
        self.arena.borrow_mut().put_data(*digest, Rc::clone(&rc));
        Ok(rc)
    }

    /// Read up to `buf.len()` bytes of `ino` starting at `offset` (clamped by `inode.size`).
    async fn read_file_bytes(
        &self,
        subvol: &str,
        ino: u64,
        file_size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.check_crypto_unlocked()?;
        if offset >= file_size || buf.is_empty() {
            return Ok(0);
        }
        let target_len =
            usize::try_from(file_size - offset).map_or(buf.len(), |left| left.min(buf.len()));
        let end_off = offset.saturating_add(target_len as u64);
        let min_k = TreeKey::kind_start(ino, KIND_EXTENT_DATA);
        let max_k = TreeKey::extent_data(ino, offset);

        let mut extents: Vec<(u64, ExtentDataValue)> = Vec::new();
        if let Some((ext_key, ext_raw)) = self.tree_find_le(subvol, &min_k, &max_k).await?
            && let Some(ext_start) = ext_key.tail_u64()
        {
            let ext = ExtentDataValue::decode(&ext_raw)?;
            let ext_end = ext_start.saturating_add(ext.byte_len());
            if offset < ext_end {
                extents.push((ext_start, ext));
            }
        }

        // Only scan additional extents when the initial covering extent does not satisfy the full
        // read range (eliminating per-chunk root-to-leaf tree_find_le traversals on large reads).
        let covered_end = extents
            .first()
            .map_or(offset, |(s, e)| s.saturating_add(e.byte_len()));
        if covered_end < end_off {
            let mut scan_start = TreeKey::extent_data(ino, offset.saturating_add(1));
            let scan_end = if end_off == u64::MAX {
                TreeKey::kind_end(ino, KIND_EXTENT_DATA)
            } else {
                TreeKey::extent_data(ino, end_off)
            };
            if scan_start < scan_end {
                loop {
                    let batch = self.tree_scan(subvol, &scan_start, &scan_end, 128).await?;
                    if batch.is_empty() {
                        break;
                    }
                    let full = batch.len() == 128;
                    let mut last_off = 0u64;
                    for (k, raw) in batch {
                        if let Some(ext_start) = k.tail_u64() {
                            last_off = ext_start;
                            extents.push((ext_start, ExtentDataValue::decode(&raw)?));
                        }
                    }
                    if !full || last_off == u64::MAX {
                        break;
                    }
                    scan_start = TreeKey::extent_data(ino, last_off.saturating_add(1));
                    if scan_start >= scan_end {
                        break;
                    }
                }
            }
        }

        let mut done = 0usize;
        for (ext_start, ext) in extents {
            if done >= target_len {
                break;
            }
            let at = offset + done as u64;
            if ext_start > at {
                let hole_len = usize::try_from(ext_start - at)
                    .unwrap_or(usize::MAX)
                    .min(target_len - done);
                buf[done..done + hole_len].fill(0);
                done += hole_len;
                if done >= target_len {
                    break;
                }
            }
            let at = offset + done as u64;
            match ext {
                ExtentDataValue::Inline(data) => {
                    let ext_end = ext_start.saturating_add(data.len() as u64);
                    if at < ext_end {
                        let within = (at - ext_start) as usize;
                        let avail = data.len() - within;
                        let take = avail.min(target_len - done);
                        buf[done..done + take].copy_from_slice(&data[within..within + take]);
                        done += take;
                    }
                }
                ExtentDataValue::Extent {
                    len: ext_len,
                    digest,
                    block_offset,
                } => {
                    let ext_end = ext_start.saturating_add(u64::from(ext_len));
                    if at < ext_end {
                        let block = self.read_verified_block(&digest).await?;
                        let rel = (at - ext_start) as usize;
                        let start_in_blk =
                            (block_offset as usize).checked_add(rel).ok_or(Errno::EIO)?;
                        let avail_in_ext = (ext_len as usize) - rel;
                        let take = avail_in_ext.min(target_len - done);
                        let end_in_blk = start_in_blk.checked_add(take).ok_or(Errno::EIO)?;
                        if end_in_blk > block.len() {
                            return Err(Errno::EIO);
                        }
                        buf[done..done + take].copy_from_slice(&block[start_in_blk..end_in_blk]);
                        done += take;
                    }
                }
            }
        }
        if done < target_len {
            buf[done..target_len].fill(0);
        }
        Ok(target_len)
    }

    /// Shrink file extents past `new_size`, performing all async reads and verification BEFORE
    /// mutating the live overlay so an I/O error leaves the file completely unchanged.
    /// Caller MUST hold `op_lock`.
    async fn resize_file_extents(
        &self,
        subvol: &str,
        ino: u64,
        old_size: u64,
        new_size: u64,
        now: Timespec,
    ) -> Result<()> {
        if new_size >= old_size {
            return Ok(());
        }

        // 1. Collect all extents starting at >= new_size without mutating `st.overlays` yet.
        let mut delete_extents: Vec<(TreeKey, Option<Digest>, u64)> = Vec::new();
        let mut start = TreeKey::extent_data(ino, new_size);
        let end = TreeKey::kind_end(ino, KIND_EXTENT_DATA);
        loop {
            let batch = self.tree_scan(subvol, &start, &end, 256).await?;
            if batch.is_empty() {
                break;
            }
            let last = batch.last().unwrap().0.clone();
            let full = batch.len() == 256;
            for (k, raw) in batch {
                let (dig, len) = match ExtentDataValue::decode(&raw)? {
                    ExtentDataValue::Extent { len, digest, .. } => (Some(digest), u64::from(len)),
                    ExtentDataValue::Inline(_) => (None, 0),
                };
                delete_extents.push((k, dig, len));
            }
            if !full {
                break;
            }
            let mut tail = last.tail;
            tail.push(0);
            start = TreeKey::new(last.ino, last.kind, tail);
        }

        // 2. Inspect any extent starting strictly before `new_size` that straddles `new_size`,
        // reading its verified backing block BEFORE staging any mutation.
        struct TailBlockPlan {
            key: TreeKey,
            digest: Digest,
            block: Rc<Vec<u8>>,
            encoded: Vec<u8>,
        }

        #[allow(clippy::large_enum_variant)]
        enum StraddlePlan {
            None,
            InlineReplace {
                key: TreeKey,
                encoded: Vec<u8>,
            },
            ExtentSplit {
                old_key: TreeKey,
                old_digest: Digest,
                old_len: u32,
                old_bytes: Rc<Vec<u8>>,
                prefix: Option<(TreeKey, Vec<u8>, u32)>,
                tail: Option<TailBlockPlan>,
            },
        }

        let mut straddle = StraddlePlan::None;
        if new_size > 0 {
            let min_k = TreeKey::kind_start(ino, KIND_EXTENT_DATA);
            let max_k = TreeKey::extent_data(ino, new_size - 1);
            if let Some((ext_key, ext_raw)) = self.tree_find_le(subvol, &min_k, &max_k).await?
                && let Some(ext_start) = ext_key.tail_u64()
            {
                match ExtentDataValue::decode(&ext_raw)? {
                    ExtentDataValue::Inline(mut data) => {
                        // Compare in `u64` BEFORE narrowing to `usize` so >= 4 GiB truncates on
                        // 32-bit `wasm32` never wrap `(new_size - ext_start) as usize` to 0!
                        let keep_u64 = new_size - ext_start;
                        if keep_u64 < data.len() as u64 {
                            data.truncate(keep_u64 as usize);
                            let encoded = ExtentDataValue::Inline(data).encode()?;
                            straddle = StraddlePlan::InlineReplace {
                                key: ext_key,
                                encoded,
                            };
                        }
                    }
                    ExtentDataValue::Extent {
                        len: ext_len,
                        digest,
                        block_offset,
                    } => {
                        let ext_end = ext_start.saturating_add(u64::from(ext_len));
                        if new_size < ext_end {
                            let blk_size = u64::from(BLOCK_SIZE);
                            let tail_blk_start = (new_size / blk_size) * blk_size;
                            let block_bytes = self.read_verified_block(&digest).await?;

                            let prefix = if tail_blk_start > ext_start {
                                let prefix_len = (tail_blk_start - ext_start) as u32;
                                let prefix_val = ExtentDataValue::Extent {
                                    len: prefix_len,
                                    digest,
                                    block_offset,
                                }
                                .encode()?;
                                Some((TreeKey::extent_data(ino, ext_start), prefix_val, prefix_len))
                            } else {
                                None
                            };

                            let keep_in_blk = (new_size - tail_blk_start) as usize;
                            let tail = if keep_in_blk > 0 {
                                let mut new_blk = vec![0u8; BLOCK_SIZE as usize];
                                let src_off =
                                    (block_offset as usize) + (tail_blk_start - ext_start) as usize;
                                let avail = block_bytes.len().saturating_sub(src_off);
                                let copy_len = keep_in_blk.min(avail);
                                new_blk[..copy_len]
                                    .copy_from_slice(&block_bytes[src_off..src_off + copy_len]);
                                let new_dig = sha384(&new_blk);
                                let val = ExtentDataValue::Extent {
                                    len: BLOCK_SIZE,
                                    digest: new_dig,
                                    block_offset: 0,
                                }
                                .encode()?;
                                Some(TailBlockPlan {
                                    key: TreeKey::extent_data(ino, tail_blk_start),
                                    digest: new_dig,
                                    block: Rc::new(new_blk),
                                    encoded: val,
                                })
                            } else {
                                None
                            };

                            straddle = StraddlePlan::ExtentSplit {
                                old_key: ext_key,
                                old_digest: digest,
                                old_len: ext_len,
                                old_bytes: block_bytes,
                                prefix,
                                tail,
                            };
                        }
                    }
                }
            }
        }

        // 3. Apply the verified resize plan atomically in one synchronous borrow.
        let became_dirty = {
            let mut st = self.state.borrow_mut();
            let transitioned =
                if !delete_extents.is_empty() || !matches!(straddle, StraddlePlan::None) {
                    st.user_modified = true;
                    st.mark_dirty(now)
                } else {
                    false
                };
            for (k, dig, len) in delete_extents {
                if let Some(d) = dig {
                    st.unstage_dirty_block(&d);
                }
                st.allocated_bytes = st.allocated_bytes.saturating_sub(len);
                st.overlay_mut(subvol).delete(k);
            }
            match straddle {
                StraddlePlan::None => {}
                StraddlePlan::InlineReplace { key, encoded } => {
                    st.overlay_mut(subvol).put(key, encoded);
                }
                StraddlePlan::ExtentSplit {
                    old_key,
                    old_digest,
                    old_len,
                    old_bytes,
                    prefix,
                    tail,
                } => {
                    let was_dirty = st.dirty_block_bytes(&old_digest).is_some();
                    st.unstage_dirty_block(&old_digest);
                    st.overlay_mut(subvol).delete(old_key);
                    st.allocated_bytes = st.allocated_bytes.saturating_sub(u64::from(old_len));
                    if let Some((pre_key, pre_val, pre_len)) = prefix {
                        if was_dirty {
                            st.stage_dirty_block(old_digest, Rc::clone(&old_bytes));
                        }
                        st.overlay_mut(subvol).put(pre_key, pre_val);
                        st.allocated_bytes = st.allocated_bytes.saturating_add(u64::from(pre_len));
                    }
                    if let Some(TailBlockPlan {
                        key: tail_key,
                        digest: tail_dig,
                        block: tail_blk,
                        encoded: tail_val,
                    }) = tail
                    {
                        st.stage_dirty_block(tail_dig, tail_blk);
                        st.overlay_mut(subvol).put(tail_key, tail_val);
                        st.allocated_bytes =
                            st.allocated_bytes.saturating_add(u64::from(BLOCK_SIZE));
                    }
                }
            }
            transitioned
        };
        self.sync_arena_dirty();
        if became_dirty {
            self.notify_dirty();
        }
        Ok(())
    }

    /// Resize regular file `ino` to `new_size`, freeing extents past `new_size`, zeroing any
    /// partial tail block, stripping setuid/setgid privileges, and staging the updated inode.
    /// Caller MUST hold `op_lock`.
    #[allow(clippy::too_many_arguments)]
    async fn resize_file(
        &self,
        subvol: &str,
        ino: u64,
        inode_item: &mut InodeItem,
        new_size: u64,
        by: &Identity,
        now: Timespec,
    ) -> Result<()> {
        let mut perm = self.load_perm_node(subvol, ino, inode_item).await?;
        self.resize_file_extents(subvol, ino, inode_item.size, new_size, now)
            .await?;
        inode::remove_privs(by, &mut perm);
        inode_item.apply_perm_node(&perm);
        inode_item.size = new_size;
        inode_item.mtime = now;
        inode_item.ctime = now;
        self.stage_inode(subvol, ino, inode_item);
        Ok(())
    }

    /// Promote an inline extent at offset 0 (if present) into a 64 KiB block so larger/offset
    /// writes operate uniformly on 64 KiB aligned blocks. Caller MUST hold `op_lock`.
    async fn promote_inline_if_present(&self, subvol: &str, ino: u64, now: Timespec) -> Result<()> {
        let key0 = TreeKey::extent_data(ino, 0);
        let Some(raw) = self.tree_get(subvol, &key0).await? else {
            return Ok(());
        };
        let ExtentDataValue::Inline(inline_bytes) = ExtentDataValue::decode(&raw)? else {
            return Ok(());
        };
        if let Some(cap) = self.capacity_bytes
            && self
                .state
                .borrow()
                .allocated_bytes
                .saturating_add(u64::from(BLOCK_SIZE))
                > cap
        {
            return Err(Errno::ENOSPC);
        }
        self.maybe_backpressure_flush(BLOCK_SIZE as usize).await?;
        let mut blk = vec![0u8; BLOCK_SIZE as usize];
        blk[..inline_bytes.len()].copy_from_slice(&inline_bytes);
        let digest = sha384(&blk);
        let enc = ExtentDataValue::Extent {
            len: BLOCK_SIZE,
            digest,
            block_offset: 0,
        }
        .encode()?;
        let became_dirty = {
            let mut st = self.state.borrow_mut();
            st.user_modified = true;
            let transitioned = st.mark_dirty(now);
            st.allocated_bytes = st.allocated_bytes.saturating_add(u64::from(BLOCK_SIZE));
            st.stage_dirty_block(digest, Rc::new(blk));
            st.overlay_mut(subvol).put(key0, enc);
            transitioned
        };
        self.sync_arena_dirty();
        if became_dirty {
            self.notify_dirty();
        }
        Ok(())
    }

    /// Write `data` to regular file `ino` starting at `offset`, using `<= 2 KiB` inline storage
    /// for tiny files and `64 KiB` CoW aligned blocks with `Arena` dirty backpressure for larger
    /// or sparse files. Caller MUST hold `op_lock`.
    #[allow(clippy::too_many_arguments)]
    async fn write_file_bytes(
        &self,
        subvol: &str,
        ino: u64,
        inode_item: &mut InodeItem,
        offset: u64,
        data: &[u8],
        stripped_mode: u16,
        now: Timespec,
    ) -> Result<usize> {
        let end = offset.saturating_add(data.len() as u64);

        // Fast path: keep tiny files (`<= 2 KiB`) inline inside the B+tree leaf!
        if inode_item.size <= INLINE_MAX_BYTES as u64 && end <= INLINE_MAX_BYTES as u64 {
            let key0 = TreeKey::extent_data(ino, 0);
            let existing = self.tree_get(subvol, &key0).await?;
            let can_inline = match existing.as_deref() {
                None => true,
                Some(raw) => matches!(ExtentDataValue::decode(raw)?, ExtentDataValue::Inline(_)),
            };
            if can_inline {
                let mut buf = match existing.as_deref() {
                    Some(raw) => match ExtentDataValue::decode(raw)? {
                        ExtentDataValue::Inline(v) => v,
                        _ => unreachable!(),
                    },
                    None => Vec::new(),
                };
                if buf.len() < end as usize {
                    buf.resize(end as usize, 0);
                }
                buf[offset as usize..end as usize].copy_from_slice(data);
                let enc = ExtentDataValue::Inline(buf).encode()?;
                self.maybe_backpressure_flush(enc.len() + 64).await?;
                let became_dirty = {
                    let mut st = self.state.borrow_mut();
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    st.overlay_mut(subvol).put(key0, enc);
                    transitioned
                };
                inode_item.size = inode_item.size.max(end);
                self.sync_arena_dirty();
                if became_dirty {
                    self.notify_dirty();
                }
                return Ok(data.len());
            }
        }

        // Promote any existing inline data into block 0 before 64 KiB block writes.
        self.promote_inline_if_present(subvol, ino, now).await?;

        let blk_size = u64::from(BLOCK_SIZE);
        let mut done = 0usize;

        while done < data.len() {
            let at = offset + done as u64;
            let blk_start = (at / blk_size) * blk_size;
            let within = (at % blk_size) as usize;
            let chunk = (BLOCK_SIZE as usize - within).min(data.len() - done);

            // Check optional logical capacity ceiling before allocating a brand-new block.
            let existing_cover = self
                .tree_find_le(
                    subvol,
                    &TreeKey::kind_start(ino, KIND_EXTENT_DATA),
                    &TreeKey::extent_data(ino, blk_start),
                )
                .await?;
            let covering = match existing_cover {
                Some((k, raw)) => {
                    let ext_start = k.tail_u64().ok_or(Errno::EIO)?;
                    match ExtentDataValue::decode(&raw)? {
                        ExtentDataValue::Extent {
                            len,
                            digest,
                            block_offset,
                        } if blk_start < ext_start.saturating_add(u64::from(len)) => {
                            Some((k, ext_start, len, digest, block_offset))
                        }
                        _ => None,
                    }
                }
                None => None,
            };

            if covering.is_none()
                && let Some(cap) = self.capacity_bytes
            {
                let cur = self.state.borrow().allocated_bytes;
                if cur.saturating_add(blk_size) > cap {
                    if done > 0 {
                        return Ok(done);
                    }
                    return Err(Errno::ENOSPC);
                }
            }

            // Enforce Arena 8 MiB dirty slab backpressure (or 5s dirty deadline) BEFORE allocating
            // another dirty block. When `done > 0`, strip S_ISUID/S_ISGID and stage the consistent
            // intermediate inode BEFORE committing so a crash never leaves setuid on modified data.
            let bp = self
                .arena
                .borrow()
                .needs_backpressure_flush(BLOCK_SIZE as usize + 256);
            if self.state.borrow().defer_auto_commit == 0 && (bp || self.dirty_deadline_elapsed()) {
                if done > 0 {
                    inode_item.mode = stripped_mode;
                    inode_item.mtime = now;
                    inode_item.ctime = now;
                    self.stage_inode(subvol, ino, inode_item);
                }
                if let Err(e) = self.commit_tx_group_with_lock_mode(true).await {
                    if done > 0 && matches!(e, Errno::ENOSPC | Errno::EDQUOT) {
                        return Ok(done);
                    }
                    return Err(e);
                }
                if bp {
                    self.arena.borrow_mut().record_backpressure_flush();
                }
            }

            // Build the new 64 KiB block content (copy-on-write). Skip 64 KiB zero-fill on full
            // aligned block writes.
            let full_block_write = within == 0 && chunk == BLOCK_SIZE as usize;
            let mut blk = if full_block_write {
                data[done..done + chunk].to_vec()
            } else {
                vec![0u8; BLOCK_SIZE as usize]
            };
            if let Some((old_key, ext_start, ext_len, old_digest, old_blk_off)) = covering {
                let need_read = !full_block_write || ext_len > BLOCK_SIZE;
                let old_bytes = if need_read {
                    Some(self.read_verified_block(&old_digest).await?)
                } else {
                    None
                };
                if !full_block_write
                    && let Some(ref bytes) = old_bytes
                {
                    let src_off = (old_blk_off as usize) + (blk_start - ext_start) as usize;
                    let avail = bytes.len().saturating_sub(src_off);
                    let copy_len = (BLOCK_SIZE as usize).min(avail);
                    blk[..copy_len].copy_from_slice(&bytes[src_off..src_off + copy_len]);
                }

                // Remove old extent and split untouched prefix/suffix if it spanned > 64 KiB.
                let ext_end = ext_start.saturating_add(u64::from(ext_len));
                let blk_end = blk_start.saturating_add(blk_size);
                {
                    let mut st = self.state.borrow_mut();
                    let was_dirty = st.dirty_block_bytes(&old_digest).is_some();
                    st.unstage_dirty_block(&old_digest);
                    st.overlay_mut(subvol).delete(old_key);
                    let mut retained_len = blk_size;

                    if blk_start > ext_start {
                        let pre_len = (blk_start - ext_start) as u32;
                        retained_len = retained_len.saturating_add(u64::from(pre_len));
                        let pre_enc = ExtentDataValue::Extent {
                            len: pre_len,
                            digest: old_digest,
                            block_offset: old_blk_off,
                        }
                        .encode()?;
                        if was_dirty && let Some(ref bytes) = old_bytes {
                            st.stage_dirty_block(old_digest, Rc::clone(bytes));
                        }
                        st.overlay_mut(subvol)
                            .put(TreeKey::extent_data(ino, ext_start), pre_enc);
                    }
                    if ext_end > blk_end {
                        let suf_len = (ext_end - blk_end) as u32;
                        retained_len = retained_len.saturating_add(u64::from(suf_len));
                        let suf_off = old_blk_off + (blk_end - ext_start) as u32;
                        let suf_enc = ExtentDataValue::Extent {
                            len: suf_len,
                            digest: old_digest,
                            block_offset: suf_off,
                        }
                        .encode()?;
                        if was_dirty && let Some(ref bytes) = old_bytes {
                            st.stage_dirty_block(old_digest, Rc::clone(bytes));
                        }
                        st.overlay_mut(subvol)
                            .put(TreeKey::extent_data(ino, blk_end), suf_enc);
                    }
                    st.allocated_bytes = st
                        .allocated_bytes
                        .saturating_sub(u64::from(ext_len))
                        .saturating_add(retained_len);
                }
            } else {
                let mut st = self.state.borrow_mut();
                st.allocated_bytes = st.allocated_bytes.saturating_add(blk_size);
            }

            if !full_block_write {
                blk[within..within + chunk].copy_from_slice(&data[done..done + chunk]);
            }
            let new_digest = sha384(&blk);
            let enc = ExtentDataValue::Extent {
                len: BLOCK_SIZE,
                digest: new_digest,
                block_offset: 0,
            }
            .encode()?;
            let became_dirty = {
                let mut st = self.state.borrow_mut();
                st.user_modified = true;
                let transitioned = st.mark_dirty(now);
                st.stage_dirty_block(new_digest, Rc::new(blk));
                st.overlay_mut(subvol)
                    .put(TreeKey::extent_data(ino, blk_start), enc);
                transitioned
            };
            done += chunk;
            inode_item.size = inode_item.size.max(offset + done as u64);
            self.sync_arena_dirty();
            if became_dirty {
                self.notify_dirty();
            }
        }
        Ok(done)
    }

    // -------------------------------------------------------------------------
    // Lock helpers (identical semantics to MemFs, plus RO ENOLCK for exclusive locks)
    // -------------------------------------------------------------------------

    fn lockable(
        &self,
        ctx: SubvolCtx<'_>,
        open: &OpenRef,
        family: LockFamily,
        kind: Option<LockKind>,
        range: LockRange,
    ) -> Result<u64> {
        let (ino, _gen, access, _) = self.open_record_clone(ctx, open)?;
        let allowed = match (family, kind) {
            _ if access == Access::Path => false,
            (LockFamily::Flock, _) | (LockFamily::Posix, None) => true,
            (LockFamily::Posix, Some(LockKind::Shared)) => access.reads(),
            (LockFamily::Posix, Some(LockKind::Exclusive)) => access.writes(),
        };
        if !allowed {
            return Err(Errno::EBADF);
        }
        if family == LockFamily::Flock && range != LockRange::WHOLE {
            return Err(Errno::EINVAL);
        }
        // Contract §3: on RO / snapshot mounts, shared locks are instance-local; exclusive locks
        // return `ENOLCK` (no cross-instance lock keeper).
        if self.read_only && kind == Some(LockKind::Exclusive) {
            return Err(Errno::ENOLCK);
        }
        Ok(ino)
    }

    fn conflict(
        st: &CowFsState,
        subvol: &str,
        ino: u64,
        owner: u64,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Option<Conflict> {
        st.locks
            .get(&(subvol.to_string(), ino))?
            .iter()
            .find_map(|lock| {
                (lock.owner != owner
                    && lock.family == family
                    && lock.range.overlaps(range)
                    && (kind == LockKind::Exclusive || lock.kind == LockKind::Exclusive))
                    .then_some(Conflict {
                        kind: lock.kind,
                        range: lock.range,
                        owner: lock.owner,
                    })
            })
    }

    fn wake_lock_waiters(&self, subvol: &str, ino: u64) {
        let wakers: Vec<Waker> = self
            .state
            .borrow()
            .waiters
            .values()
            .filter(|w| w.subvol == subvol && w.ino == ino)
            .map(|w| w.waker.clone())
            .collect();
        for w in wakers {
            w.wake();
        }
    }

    fn acquire_lock(
        &self,
        ctx: SubvolCtx<'_>,
        open: &OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
        waker: Option<&Waker>,
    ) -> Result<Option<u64>> {
        let ino = self.lockable(ctx, open, family, Some(kind), range)?;
        let owner = vfs::locks::resolve_lock_owner(open, family);
        let sv_key = (ctx.subvol.to_string(), ino);

        // flock conversion drops the old lock before waiting, matching Linux.
        let need_wake = {
            let mut st = self.state.borrow_mut();
            if family == LockFamily::Flock
                && let Some(locks) = st.locks.get_mut(&sv_key)
                && locks
                    .iter()
                    .any(|l| l.owner == owner && l.family == family && l.kind != kind)
            {
                carve(locks, owner, family, range);
                true
            } else {
                false
            }
        };
        if need_wake {
            self.wake_lock_waiters(ctx.subvol, ino);
            self.lockable(ctx, open, family, Some(kind), range)?;
        }

        let wanted = Lock {
            owner,
            family,
            kind,
            range,
        };
        let mut st = self.state.borrow_mut();
        if Self::conflict(&st, ctx.subvol, ino, owner, family, kind, range).is_some() {
            let Some(waker) = waker else {
                return Err(Errno::EAGAIN);
            };
            if family == LockFamily::Posix && st.deadlocks(ctx.subvol, ino, wanted) {
                return Err(Errno::EDEADLK);
            }
            let id = st.next_waiter;
            st.next_waiter += 1;
            st.waiters.insert(
                id,
                Waiter {
                    subvol: ctx.subvol.to_string(),
                    ino,
                    lock: wanted,
                    waker: waker.clone(),
                },
            );
            return Ok(Some(id));
        }

        let locks = st.locks.entry(sv_key).or_default();
        carve(locks, owner, family, range);
        let mut merged = range;
        locks.retain(|l| {
            let joins =
                l.owner == owner && l.family == family && l.kind == kind && l.range.touches(merged);
            if joins {
                merged = merged.union(l.range);
            }
            !joins
        });
        locks.push(Lock {
            owner,
            family,
            kind,
            range: merged,
        });
        drop(st);
        self.wake_lock_waiters(ctx.subvol, ino);
        Ok(None)
    }

    async fn add_node_in_dir(
        &self,
        subvol: &str,
        dir_ino: u64,
        dir_item: &mut InodeItem,
        name: &str,
        node: PermNode,
    ) -> Result<(u64, InodeItem)> {
        let file_type = if node.directory {
            FileType::Dir
        } else if node.link.is_some() {
            FileType::Symlink
        } else if node.rdev.is_some() {
            FileType::CharDevice
        } else {
            FileType::File
        };
        self.add_node_in_dir_with_type(subvol, dir_ino, dir_item, name, node, file_type)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_node_in_dir_with_type(
        &self,
        subvol: &str,
        dir_ino: u64,
        dir_item: &mut InodeItem,
        name: &str,
        node: PermNode,
        file_type: FileType,
    ) -> Result<(u64, InodeItem)> {
        let acls = Self::encode_perm_acls(&node)?;
        self.maybe_backpressure_flush(1024).await?;
        let (ino, generation) = self.alloc_ino()?;
        let now = (self.clock)();
        let nlink = if file_type == FileType::Dir { 2 } else { 1 };
        let item = InodeItem {
            file_type,
            mode: node.mode & 0o7777,
            nlink,
            uid: node.owner,
            gid: node.group,
            size: 0,
            generation,
            atime: now,
            mtime: now,
            ctime: now,
            rdev: node.rdev.clone(),
            symlink_target: node.link.clone(),
            next_dir_index: 1,
            acl_present: node.acl.is_some(),
            default_acl_present: node.default_acl.is_some(),
        };

        let dir_index = dir_item.next_dir_index;
        dir_item.next_dir_index = dir_item.next_dir_index.saturating_add(1);
        if file_type == FileType::Dir {
            dir_item.nlink = dir_item.nlink.saturating_add(1);
        }
        dir_item.mtime = now;
        dir_item.ctime = now;

        let di = DirItemValue {
            child_ino: ino,
            child_gen: generation,
            file_type,
            dir_index,
        };
        let didx = DirIndexValue {
            child_ino: ino,
            child_gen: generation,
            file_type,
            name: name.to_string(),
        };

        let became_dirty = {
            let mut st = self.state.borrow_mut();
            st.user_modified = true;
            let transitioned = st.mark_dirty(now);
            let ov = st.overlay_mut(subvol);
            ov.put(TreeKey::inode_item(ino), item.encode());
            ov.put(TreeKey::inode_ref(ino, dir_ino, name), Vec::new());
            ov.put(TreeKey::dir_item(dir_ino, name), di.encode());
            ov.put(TreeKey::dir_index(dir_ino, dir_index), didx.encode());
            ov.put(TreeKey::inode_item(dir_ino), dir_item.encode());
            transitioned
        };
        if acls.access.is_some() || acls.default.is_some() {
            self.stage_encoded_acls(subvol, ino, acls);
        } else {
            self.sync_arena_dirty();
        }
        if became_dirty {
            self.notify_dirty();
        }
        Ok((ino, item))
    }

    async fn load_user_trusted_xattrs(
        &self,
        subvol: &str,
        ino: u64,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        let mut start = TreeKey::kind_start(ino, KIND_XATTR_ITEM);
        let end = TreeKey::kind_end(ino, KIND_XATTR_ITEM);
        loop {
            let batch = self.tree_scan(subvol, &start, &end, 128).await?;
            if batch.is_empty() {
                break;
            }
            let last = batch.last().unwrap().0.clone();
            let full = batch.len() == 128;
            for (k, v) in batch {
                let name = String::from_utf8(k.tail).map_err(|_| Errno::EIO)?;
                if name != abi::ACL_ACCESS && name != abi::ACL_DEFAULT {
                    out.insert(name, v);
                }
            }
            if !full {
                break;
            }
            let mut tail = last.tail;
            tail.push(0);
            start = TreeKey::new(last.ino, last.kind, tail);
        }
        Ok(out)
    }

    async fn openable(
        &self,
        subvol: &str,
        cred: &Cred,
        ino: u64,
        item: &InodeItem,
        options: &OpenOptions,
    ) -> Result<Access> {
        let access = options.access()?;
        if access == Access::Path {
            return Ok(access);
        }
        if access.writes() || options.is_truncate() {
            self.check_subvol_rw(subvol)?;
        }
        let mut mask = access.mask();
        if options.is_truncate() {
            mask |= WRITE;
        }
        let perm = self.load_perm_node(subvol, ino, item).await?;
        inode::may_open(&cred.identity, &perm, mask)?;
        Ok(access)
    }
}

struct CowLockWait<'a, H: HeadStore + 'static, P: PackStore + 'static> {
    fs: &'a CowFs<H, P>,
    ctx: SubvolCtx<'a>,
    open: &'a OpenRef,
    family: LockFamily,
    kind: LockKind,
    range: LockRange,
    waiting: Option<u64>,
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Future for CowLockWait<'_, H, P> {
    type Output = Result<()>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        if let Some(id) = self.waiting.take() {
            self.fs.state.borrow_mut().waiters.remove(&id);
        }
        let (family, kind, range) = (self.family, self.kind, self.range);
        match self
            .fs
            .acquire_lock(self.ctx, self.open, family, kind, range, Some(cx.waker()))
        {
            Ok(Some(id)) => {
                self.waiting = Some(id);
                Poll::Pending
            }
            Ok(None) => Poll::Ready(Ok(())),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Drop for CowLockWait<'_, H, P> {
    fn drop(&mut self) {
        if let Some(id) = self.waiting {
            self.fs.state.borrow_mut().waiters.remove(&id);
        }
    }
}

impl<H: HeadStore + 'static, P: PackStore + 'static> CowFs<H, P> {
    fn fs_lookup<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let (dir_ino, dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            self.searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            let di = self
                .lookup_dir_item(ctx.subvol, dir_ino, name)
                .await?
                .ok_or(Errno::ENOENT)?;
            let child = self
                .load_inode(ctx.subvol, di.child_ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            Ok(Self::entry_for(ctx, di.child_ino, &child))
        })
    }

    fn fs_walk<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let (mut cur_ino, mut cur_item) = self.check_handle(ctx, dir).await?;
            for name in names {
                check_component(name)?;
            }
            let mut entries = Vec::new();
            for (index, name) in names.iter().enumerate() {
                if index > 0 {
                    let stop = match cur_item.file_type {
                        FileType::Dir => None,
                        FileType::Symlink => Some(Stop::Symlink(index - 1)),
                        _ => Some(Stop::NotDirectory(index - 1)),
                    };
                    if stop.is_some() {
                        return Ok(Walked { entries, stop });
                    }
                }
                self.searchable(ctx.subvol, cred, cur_ino, &cur_item)
                    .await?;
                match self.lookup_dir_item(ctx.subvol, cur_ino, name).await? {
                    Some(di) => {
                        let child = self
                            .load_inode(ctx.subvol, di.child_ino)
                            .await?
                            .ok_or(Errno::ESTALE)?;
                        entries.push(Self::entry_for(ctx, di.child_ino, &child));
                        cur_ino = di.child_ino;
                        cur_item = child;
                    }
                    None => {
                        return Ok(Walked {
                            entries,
                            stop: Some(Stop::Missing(index)),
                        });
                    }
                }
            }
            Ok(Walked {
                entries,
                stop: None,
            })
        })
    }

    fn fs_parent<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            let (dir_ino, dir_item) = self.check_handle(ctx, dir).await?;
            if dir_item.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            if dir_ino == ROOT_INO {
                return Ok(None);
            }
            if dir_item.nlink == 0 {
                return Err(Errno::ENOENT);
            }
            let refs = self
                .tree_scan(
                    ctx.subvol,
                    &TreeKey::kind_start(dir_ino, KIND_INODE_REF),
                    &TreeKey::kind_end(dir_ino, KIND_INODE_REF),
                    1,
                )
                .await?;
            let Some((key, _)) = refs.first() else {
                return Err(Errno::ENOENT);
            };
            let Some((parent_ino, name)) = key.tail_inode_ref() else {
                return Err(Errno::EIO);
            };
            let Some(parent_item) = self.load_inode(ctx.subvol, parent_ino).await? else {
                return Err(Errno::ENOENT);
            };
            Ok(Some((
                Self::entry_for(ctx, parent_ino, &parent_item),
                name.to_string(),
            )))
        })
    }

    fn fs_metadata<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        _cred: &'a Cred,
        handle: &'a Handle,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let (_, item) = self.check_handle(ctx, handle).await?;
            Ok(item.to_metadata())
        })
    }

    fn fs_setattr<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let (ino, mut item) = self.check_handle(ctx, handle).await?;
            if *attr == SetAttr::default() {
                return Ok(item.to_metadata());
            }
            let who = &cred.identity;
            let orig_perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
            let mut perm = orig_perm.clone();
            if let Some(mode) = attr.mode {
                inode::chmod(who, &mut perm, mode)?;
            }
            inode::chown(who, &mut perm, attr.uid, attr.gid)?;
            inode::may_set_times(who, &orig_perm, attr.atime, attr.mtime)?;
            if let Some(size) = attr.size {
                match item.file_type {
                    FileType::Dir => return Err(Errno::EISDIR),
                    FileType::File => {}
                    _ => return Err(Errno::EINVAL),
                }
                inode::require(who, &orig_perm, WRITE)?;
                if size > FILE_MAX {
                    return Err(Errno::EFBIG);
                }
                inode::remove_privs(who, &mut perm);
            }
            // Validate & encode ACLs BEFORE mutating overlay or resizing extents.
            let acls = Self::encode_perm_acls(&perm)?;
            let now = (self.clock)();
            if let Some(size) = attr.size {
                self.resize_file_extents(ctx.subvol, ino, item.size, size, now)
                    .await?;
                item.size = size;
                item.mtime = now;
            }
            item.apply_perm_node(&perm);
            self.stage_encoded_acls(ctx.subvol, ino, acls);
            if let Some((sec, nsec)) = inode::time(attr.atime, (now.sec, now.nsec)) {
                item.atime = Timespec { sec, nsec };
            }
            if let Some((sec, nsec)) = inode::time(attr.mtime, (now.sec, now.nsec)) {
                item.mtime = Timespec { sec, nsec };
            }
            item.ctime = now;
            self.stage_inode(ctx.subvol, ino, &item);
            Ok(item.to_metadata())
        })
    }

    fn fs_read_dir<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let (dir_ino, dir_item) = self.check_handle(ctx, dir).await?;
            if dir_item.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            let perm = self.load_perm_node(ctx.subvol, dir_ino, &dir_item).await?;
            inode::require(&cred.identity, &perm, READ)?;
            if dir_item.nlink == 0 {
                return Err(Errno::ENOENT);
            }
            let mut out = Vec::new();
            let mut start = TreeKey::kind_start(dir_ino, KIND_DIR_ITEM);
            let end = TreeKey::kind_end(dir_ino, KIND_DIR_ITEM);
            loop {
                let batch = self.tree_scan(ctx.subvol, &start, &end, 512).await?;
                if batch.is_empty() {
                    break;
                }
                let last = batch.last().unwrap().0.clone();
                let full = batch.len() == 512;
                for (k, v) in batch {
                    let di = DirItemValue::decode(&v)?;
                    let name = String::from_utf8(k.tail).map_err(|_| Errno::EIO)?;
                    out.push(DirEntry {
                        name,
                        node: NodeId {
                            ino: di.child_ino,
                            generation: di.child_gen,
                        },
                        file_type: di.file_type,
                    });
                }
                if !full {
                    break;
                }
                let mut tail = last.tail;
                tail.push(0);
                start = TreeKey::new(last.ino, last.kind, tail);
            }
            self.update_atime_if_needed(ctx.subvol, dir_ino, dir_item.generation, &dir_item, true)
                .await;
            Ok(out)
        })
    }

    /// Native O(log N + page) paged enumeration directly over `0x21` `DIR_INDEX` keys!
    /// Never loads the full directory into memory — enumerates 100k+ entries cleanly inside the
    /// `32 MiB` wasm32 slab arena.
    fn fs_read_dir_page<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        cookie: u64,
        max_entries: usize,
    ) -> BoxFuture<'a, DirPage> {
        Box::pin(async move {
            let (dir_ino, dir_item) = self.check_handle(ctx, dir).await?;
            if dir_item.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            let perm = self.load_perm_node(ctx.subvol, dir_ino, &dir_item).await?;
            inode::require(&cred.identity, &perm, READ)?;
            if dir_item.nlink == 0 {
                return Err(Errno::ENOENT);
            }

            let start = TreeKey::dir_index(dir_ino, cookie);
            let end = TreeKey::kind_end(dir_ino, KIND_DIR_INDEX);

            if max_entries == 0 {
                let peek = self.tree_scan(ctx.subvol, &start, &end, 1).await?;
                let next_cookie = peek.first().and_then(|(k, _)| k.tail_u64());
                self.update_atime_if_needed(
                    ctx.subvol,
                    dir_ino,
                    dir_item.generation,
                    &dir_item,
                    true,
                )
                .await;
                return Ok(DirPage {
                    entries: Vec::new(),
                    next_cookie,
                });
            }

            let limit = max_entries.min(DIR_PAGE_MAX);
            let batch = self.tree_scan(ctx.subvol, &start, &end, limit + 1).await?;
            let has_more = batch.len() > limit;
            let next_cookie = if has_more {
                batch[limit].0.tail_u64()
            } else {
                None
            };
            let mut entries = Vec::with_capacity(batch.len().min(limit));
            for (_, raw) in batch.into_iter().take(limit) {
                let dv = DirIndexValue::decode(&raw)?;
                entries.push(DirEntry {
                    name: dv.name,
                    node: NodeId {
                        ino: dv.child_ino,
                        generation: dv.child_gen,
                    },
                    file_type: dv.file_type,
                });
            }
            self.update_atime_if_needed(ctx.subvol, dir_ino, dir_item.generation, &dir_item, true)
                .await;
            Ok(DirPage {
                entries,
                next_cookie,
            })
        })
    }

    fn fs_read_link<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        _cred: &'a Cred,
        link: &'a Handle,
    ) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let (ino, item) = self.check_handle(ctx, link).await?;
            let target = item.symlink_target.clone().ok_or(Errno::EINVAL)?;
            self.update_atime_if_needed(ctx.subvol, ino, item.generation, &item, false)
                .await;
            Ok(target)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fs_create<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let access = options.access()?;
            if matches!(access, Access::Exec | Access::Path) {
                return Err(Errno::EINVAL);
            }
            let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            let parent_perm = self
                .searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            if let Some(di) = self.lookup_dir_item(ctx.subvol, dir_ino, name).await? {
                if options.is_create_new() {
                    return Err(Errno::EEXIST);
                }
                let mut existing = self
                    .load_inode(ctx.subvol, di.child_ino)
                    .await?
                    .ok_or(Errno::ESTALE)?;
                if existing.file_type == FileType::Dir {
                    return Err(Errno::EISDIR);
                }
                if existing.file_type == FileType::Socket {
                    return Err(Errno::ENXIO);
                }
                self.openable(ctx.subvol, cred, di.child_ino, &existing, options)
                    .await?;
                if options.is_truncate() && existing.file_type == FileType::File {
                    let now = (self.clock)();
                    self.resize_file(
                        ctx.subvol,
                        di.child_ino,
                        &mut existing,
                        0,
                        &cred.identity,
                        now,
                    )
                    .await?;
                }
                let open = self.new_open(ctx, cred, di.child_ino, existing.generation, access);
                return Ok((Self::entry_for(ctx, di.child_ino, &existing), open));
            }

            inode::may_create(&cred.identity, &parent_perm, dir_item.nlink == 0)?;
            let node = created(&cred.identity, &parent_perm, mode, false, cred.umask);
            let (ino, item) = self
                .add_node_in_dir(ctx.subvol, dir_ino, &mut dir_item, name, node)
                .await?;
            let open = self.new_open(ctx, cred, ino, item.generation, access);
            Ok((Self::entry_for(ctx, ino, &item), open))
        })
    }

    fn fs_mkdir<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            let parent_perm = self
                .searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            if self
                .lookup_dir_item(ctx.subvol, dir_ino, name)
                .await?
                .is_some()
            {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &parent_perm, dir_item.nlink == 0)?;
            let node = created(&cred.identity, &parent_perm, mode, true, cred.umask);
            let (ino, item) = self
                .add_node_in_dir(ctx.subvol, dir_ino, &mut dir_item, name, node)
                .await?;
            Ok(Self::entry_for(ctx, ino, &item))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fs_mknod<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            if !rdev.is_empty() && cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            let parent_perm = self
                .searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            if self
                .lookup_dir_item(ctx.subvol, dir_ino, name)
                .await?
                .is_some()
            {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &parent_perm, dir_item.nlink == 0)?;
            let mut node = created(&cred.identity, &parent_perm, mode, false, cred.umask);
            if !rdev.is_empty() {
                node.rdev = Some(rdev.to_string());
            }
            let (ino, item) = self
                .add_node_in_dir(ctx.subvol, dir_ino, &mut dir_item, name, node)
                .await?;
            Ok(Self::entry_for(ctx, ino, &item))
        })
    }

    fn fs_mksock<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            let parent_perm = self
                .searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            if self
                .lookup_dir_item(ctx.subvol, dir_ino, name)
                .await?
                .is_some()
            {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &parent_perm, dir_item.nlink == 0)?;
            let node = created(&cred.identity, &parent_perm, mode, false, cred.umask);
            let (ino, item) = self
                .add_node_in_dir_with_type(
                    ctx.subvol,
                    dir_ino,
                    &mut dir_item,
                    name,
                    node,
                    FileType::Socket,
                )
                .await?;
            Ok(Self::entry_for(ctx, ino, &item))
        })
    }

    fn fs_symlink<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            inode::check_link_target(target)?;
            let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            let parent_perm = self
                .searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            if self
                .lookup_dir_item(ctx.subvol, dir_ino, name)
                .await?
                .is_some()
            {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &parent_perm, dir_item.nlink == 0)?;
            let node = inode::new_symlink(&cred.identity, &parent_perm, target);
            let (ino, item) = self
                .add_node_in_dir(ctx.subvol, dir_ino, &mut dir_item, name, node)
                .await?;
            Ok(Self::entry_for(ctx, ino, &item))
        })
    }

    fn fs_link<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let (target_ino, mut target_item) = self.check_handle(ctx, target).await?;
            let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
            check_component(name)?;
            let parent_perm = self
                .searchable(ctx.subvol, cred, dir_ino, &dir_item)
                .await?;
            if self
                .lookup_dir_item(ctx.subvol, dir_ino, name)
                .await?
                .is_some()
            {
                return Err(Errno::EEXIST);
            }
            let target_perm = self
                .load_perm_node(ctx.subvol, target_ino, &target_item)
                .await?;
            inode::may_link(&cred.identity, &target_perm)?;
            inode::may_create(&cred.identity, &parent_perm, dir_item.nlink == 0)?;
            if target_item.nlink == 0 {
                return Err(Errno::ENOENT);
            }
            self.maybe_backpressure_flush(512).await?;
            let now = (self.clock)();
            let dir_index = dir_item.next_dir_index;
            dir_item.next_dir_index = dir_item.next_dir_index.saturating_add(1);
            dir_item.mtime = now;
            dir_item.ctime = now;
            target_item.nlink = target_item.nlink.saturating_add(1);
            target_item.ctime = now;

            let di = DirItemValue {
                child_ino: target_ino,
                child_gen: target_item.generation,
                file_type: target_item.file_type,
                dir_index,
            };
            let didx = DirIndexValue {
                child_ino: target_ino,
                child_gen: target_item.generation,
                file_type: target_item.file_type,
                name: name.to_string(),
            };
            let became_dirty = {
                let mut st = self.state.borrow_mut();
                st.user_modified = true;
                let transitioned = st.mark_dirty(now);
                let ov = st.overlay_mut(ctx.subvol);
                ov.put(TreeKey::dir_item(dir_ino, name), di.encode());
                ov.put(TreeKey::dir_index(dir_ino, dir_index), didx.encode());
                ov.put(TreeKey::inode_ref(target_ino, dir_ino, name), Vec::new());
                ov.put(TreeKey::inode_item(dir_ino), dir_item.encode());
                ov.put(TreeKey::inode_item(target_ino), target_item.encode());
                transitioned
            };
            self.sync_arena_dirty();
            if became_dirty {
                self.notify_dirty();
            }
            Ok(Self::entry_for(ctx, target_ino, &target_item))
        })
    }

    fn fs_unlink<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.do_remove(ctx, cred, dir, name, false, None).await })
    }

    fn fs_unlink_if<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        node: NodeId,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.do_remove(ctx, cred, dir, name, false, Some(node))
                .await
        })
    }

    fn fs_rmdir<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.do_remove(ctx, cred, dir, name, true, None).await })
    }

    #[allow(clippy::too_many_arguments)]
    fn fs_rename<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let who = &cred.identity;
            let (from_dir_ino, mut from_dir_item) = self.check_handle(ctx, from_dir).await?;
            let (to_dir_ino, mut to_dir_item) = self.check_handle(ctx, to_dir).await?;
            check_component(from)?;
            check_component(to)?;
            let from_perm = self
                .searchable(ctx.subvol, cred, from_dir_ino, &from_dir_item)
                .await?;
            let to_perm = self
                .searchable(ctx.subvol, cred, to_dir_ino, &to_dir_item)
                .await?;

            let src_di = self
                .lookup_dir_item(ctx.subvol, from_dir_ino, from)
                .await?
                .ok_or(Errno::ENOENT)?;
            let dst_di = self.lookup_dir_item(ctx.subvol, to_dir_ino, to).await?;
            if dst_di.is_some() && flags.contains(RenameFlags::NOREPLACE) {
                return Err(Errno::EEXIST);
            }
            if dst_di.is_some_and(|d| d.child_ino == src_di.child_ino) {
                return Ok(());
            }

            let mut src_item = self
                .load_inode(ctx.subvol, src_di.child_ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            let moving_dir = src_item.file_type == FileType::Dir;
            if moving_dir
                && self
                    .is_ancestor(ctx.subvol, src_di.child_ino, to_dir_ino)
                    .await?
            {
                return Err(Errno::EINVAL);
            }
            let src_perm = self
                .load_perm_node(ctx.subvol, src_di.child_ino, &src_item)
                .await?;
            inode::may_delete(who, &from_perm, &src_perm)?;

            let mut target_opt = None;
            match dst_di {
                Some(tdi) => {
                    let target_item = self
                        .load_inode(ctx.subvol, tdi.child_ino)
                        .await?
                        .ok_or(Errno::ESTALE)?;
                    let target_perm = self
                        .load_perm_node(ctx.subvol, tdi.child_ino, &target_item)
                        .await?;
                    inode::may_delete(who, &to_perm, &target_perm)?;
                    match (moving_dir, target_item.file_type == FileType::Dir) {
                        (true, false) => return Err(Errno::ENOTDIR),
                        (false, true) => return Err(Errno::EISDIR),
                        _ => {}
                    }
                    if target_item.file_type == FileType::Dir
                        && !self.dir_is_empty(ctx.subvol, tdi.child_ino).await?
                    {
                        return Err(Errno::ENOTEMPTY);
                    }
                    target_opt = Some((tdi, target_item));
                }
                None => {
                    inode::may_create(who, &to_perm, to_dir_item.nlink == 0)?;
                }
            }
            if moving_dir && from_dir_ino != to_dir_ino {
                inode::require(who, &src_perm, WRITE)?;
            }

            self.maybe_backpressure_flush(1024).await?;
            let now = (self.clock)();

            // Handle replaced target (if any).
            if let Some((tdi, mut target_item)) = target_opt {
                let became_dirty = {
                    let mut st = self.state.borrow_mut();
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    let ov = st.overlay_mut(ctx.subvol);
                    ov.delete(TreeKey::dir_item(to_dir_ino, to));
                    ov.delete(TreeKey::dir_index(to_dir_ino, tdi.dir_index));
                    ov.delete(TreeKey::inode_ref(tdi.child_ino, to_dir_ino, to));
                    transitioned
                };
                if became_dirty {
                    self.notify_dirty();
                }
                if moving_dir {
                    to_dir_item.nlink = to_dir_item.nlink.saturating_sub(1);
                    target_item.nlink = 0;
                } else {
                    target_item.nlink = target_item.nlink.saturating_sub(1);
                }
                target_item.ctime = now;
                self.stage_inode(ctx.subvol, tdi.child_ino, &target_item);
                self.reclaim_if_dead_locked(ctx.subvol, tdi.child_ino, &target_item)
                    .await?;
            }

            // Reload `from_dir_item` / `to_dir_item` cleanly if they are the same directory.
            let same_dir = from_dir_ino == to_dir_ino;
            if same_dir {
                from_dir_item.nlink = to_dir_item.nlink;
            }
            let new_dir_index = if same_dir {
                let idx = from_dir_item.next_dir_index;
                from_dir_item.next_dir_index = idx.saturating_add(1);
                idx
            } else {
                let idx = to_dir_item.next_dir_index;
                to_dir_item.next_dir_index = idx.saturating_add(1);
                idx
            };

            if moving_dir && !same_dir {
                from_dir_item.nlink = from_dir_item.nlink.saturating_sub(1);
                to_dir_item.nlink = to_dir_item.nlink.saturating_add(1);
            }
            from_dir_item.mtime = now;
            from_dir_item.ctime = now;
            to_dir_item.mtime = now;
            to_dir_item.ctime = now;
            src_item.ctime = now;

            let new_di = DirItemValue {
                child_ino: src_di.child_ino,
                child_gen: src_item.generation,
                file_type: src_item.file_type,
                dir_index: new_dir_index,
            };
            let new_didx = DirIndexValue {
                child_ino: src_di.child_ino,
                child_gen: src_item.generation,
                file_type: src_item.file_type,
                name: to.to_string(),
            };
            let became_dirty = {
                let mut st = self.state.borrow_mut();
                st.user_modified = true;
                let transitioned = st.mark_dirty(now);
                let ov = st.overlay_mut(ctx.subvol);
                ov.delete(TreeKey::dir_item(from_dir_ino, from));
                ov.delete(TreeKey::dir_index(from_dir_ino, src_di.dir_index));
                ov.delete(TreeKey::inode_ref(src_di.child_ino, from_dir_ino, from));

                ov.put(TreeKey::dir_item(to_dir_ino, to), new_di.encode());
                ov.put(
                    TreeKey::dir_index(to_dir_ino, new_dir_index),
                    new_didx.encode(),
                );
                ov.put(
                    TreeKey::inode_ref(src_di.child_ino, to_dir_ino, to),
                    Vec::new(),
                );

                ov.put(TreeKey::inode_item(from_dir_ino), from_dir_item.encode());
                if !same_dir {
                    ov.put(TreeKey::inode_item(to_dir_ino), to_dir_item.encode());
                }
                ov.put(TreeKey::inode_item(src_di.child_ino), src_item.encode());
                transitioned
            };
            self.sync_arena_dirty();
            if became_dirty {
                self.notify_dirty();
            }
            Ok(())
        })
    }

    fn fs_getxattr<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let space = xattr::space(name)?;
            let (ino, item) = self.check_handle(ctx, handle).await?;
            let perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
            xattr::readable(&cred.identity, &perm, space)?;
            match space {
                Space::Access | Space::Default => {
                    let entries = xattr::acl(&perm, space)?;
                    Ok(serde_json::to_vec(&entries).unwrap_or_default())
                }
                Space::User | Space::Trusted => self
                    .tree_get(ctx.subvol, &TreeKey::xattr_item(ino, name))
                    .await?
                    .ok_or(Errno::ENODATA),
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fs_setxattr<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let space = xattr::space(name)?;
            let (ino, mut item) = self.check_handle(ctx, handle).await?;
            let mut perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
            xattr::settable(&cred.identity, &perm, space)?;
            match space {
                Space::Access | Space::Default => {
                    xattr::check_flags(flags.bits(), xattr::has_acl(&perm, space))?;
                    if value.len() > xattr::VALUE_MAX * 4 {
                        return Err(Errno::E2BIG);
                    }
                    let entries: Entries =
                        serde_json::from_slice(value).map_err(|_| Errno::EINVAL)?;
                    xattr::set_acl(&cred.identity, &mut perm, space, entries)?;
                    // Enforce `xattr::VALUE_MAX` BEFORE mutating `item` or `st.overlays`!
                    let acls = Self::encode_perm_acls(&perm)?;
                    let est = acls.access.as_ref().map_or(0, Vec::len)
                        + acls.default.as_ref().map_or(0, Vec::len)
                        + 128;
                    self.maybe_backpressure_flush(est).await?;
                    item.apply_perm_node(&perm);
                    self.stage_encoded_acls(ctx.subvol, ino, acls);
                }
                Space::User | Space::Trusted => {
                    let mut attrs = self.load_user_trusted_xattrs(ctx.subvol, ino).await?;
                    xattr::check_flags(flags.bits(), attrs.contains_key(name))?;
                    xattr::store(&mut attrs, name, value)?;
                    self.maybe_backpressure_flush(name.len() + value.len() + 64)
                        .await?;
                    let now = (self.clock)();
                    let became_dirty = {
                        let mut st = self.state.borrow_mut();
                        st.user_modified = true;
                        let transitioned = st.mark_dirty(now);
                        st.overlay_mut(ctx.subvol)
                            .put(TreeKey::xattr_item(ino, name), value.to_vec());
                        transitioned
                    };
                    if became_dirty {
                        self.notify_dirty();
                    }
                }
            }
            item.ctime = (self.clock)();
            self.stage_inode(ctx.subvol, ino, &item);
            Ok(())
        })
    }

    fn fs_listxattr<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        handle: &'a Handle,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let (ino, item) = self.check_handle(ctx, handle).await?;
            let perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
            let attrs = self.load_user_trusted_xattrs(ctx.subvol, ino).await?;
            Ok(xattr::listed(&cred.identity, &perm, attrs.keys()))
        })
    }

    fn fs_removexattr<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let space = xattr::space(name)?;
            let (ino, mut item) = self.check_handle(ctx, handle).await?;
            let mut perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
            xattr::settable(&cred.identity, &perm, space)?;
            match space {
                Space::Access | Space::Default => {
                    xattr::remove_acl(&mut perm, space)?;
                    let acls = Self::encode_perm_acls(&perm)?;
                    item.apply_perm_node(&perm);
                    self.stage_encoded_acls(ctx.subvol, ino, acls);
                }
                Space::User | Space::Trusted => {
                    if self
                        .tree_get(ctx.subvol, &TreeKey::xattr_item(ino, name))
                        .await?
                        .is_none()
                    {
                        return Err(Errno::ENODATA);
                    }
                    let now = (self.clock)();
                    let became_dirty = {
                        let mut st = self.state.borrow_mut();
                        st.user_modified = true;
                        let transitioned = st.mark_dirty(now);
                        st.overlay_mut(ctx.subvol)
                            .delete(TreeKey::xattr_item(ino, name));
                        transitioned
                    };
                    if became_dirty {
                        self.notify_dirty();
                    }
                }
            }
            item.ctime = (self.clock)();
            self.stage_inode(ctx.subvol, ino, &item);
            Ok(())
        })
    }

    fn fs_statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            self.check_crypto_unlocked()?;
            let st = self.state.borrow();
            if st.closed {
                return Err(Errno::EBADF);
            }
            let blk_size = u64::from(BLOCK_SIZE);
            let total_bytes = self.capacity_bytes.unwrap_or(1024 * 1024 * 1024);
            let blocks = total_bytes.div_ceil(blk_size);
            let used_blocks = st.allocated_bytes.div_ceil(blk_size);
            Ok(StatFs {
                block_size: blk_size,
                blocks,
                blocks_free: blocks.saturating_sub(used_blocks),
                files: st.inode_count,
                files_free: u64::MAX.saturating_sub(st.root_obj.next_ino),
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn fs_open<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let (ino, mut item) = self.check_handle(ctx, handle).await?;
            let access = self.openable(ctx.subvol, cred, ino, &item, options).await?;
            if access != Access::Path && item.file_type == FileType::Socket {
                return Err(Errno::ENXIO);
            }
            if access != Access::Path && options.is_truncate() && item.file_type == FileType::File {
                let now = (self.clock)();
                self.resize_file(ctx.subvol, ino, &mut item, 0, &cred.identity, now)
                    .await?;
            }
            Ok(self.new_open(ctx, cred, ino, item.generation, access))
        })
    }

    fn fs_open_metadata<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let (ino, generation, _, _) = self.open_record_clone(ctx, open)?;
            let item = self
                .load_inode(ctx.subvol, ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            if item.generation != generation {
                return Err(Errno::ESTALE);
            }
            Ok(item.to_metadata())
        })
    }

    fn fs_read_at<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let (ino, generation, access, _) = self.open_record_clone(ctx, open)?;
            if !access.reads() {
                return Err(Errno::EBADF);
            }
            let item = self
                .load_inode(ctx.subvol, ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            if item.generation != generation {
                return Err(Errno::ESTALE);
            }
            match item.file_type {
                FileType::File => {}
                FileType::Dir => return Err(Errno::EISDIR),
                _ => return Err(Errno::ENXIO),
            }
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            let len = buf.len().min(RW_MAX);
            let n = self
                .read_file_bytes(ctx.subvol, ino, item.size, offset, &mut buf[..len])
                .await?;
            self.update_atime_if_needed(ctx.subvol, ino, generation, &item, false)
                .await;
            Ok(n)
        })
    }

    fn fs_write_at<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let (ino, generation, access, writer) = self.open_record_clone(ctx, open)?;
            if !access.writes() {
                return Err(Errno::EBADF);
            }
            let mut item = self
                .load_inode(ctx.subvol, ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            if item.generation != generation {
                return Err(Errno::ESTALE);
            }
            match item.file_type {
                FileType::File => {}
                FileType::Dir => return Err(Errno::EISDIR),
                _ => return Err(Errno::ENXIO),
            }
            let offset = match at {
                WriteAt::Offset(off) => off,
                WriteAt::End => item.size,
            };
            if buf.is_empty() {
                return Ok(Written { offset, len: 0 });
            }
            if offset >= FILE_MAX {
                return Err(Errno::EFBIG);
            }
            let room = usize::try_from(FILE_MAX - offset).unwrap_or(usize::MAX);
            let len = buf.len().min(room).min(RW_MAX);

            // Compute privilege-stripped mode BEFORE `write_file_bytes` so any intermediate
            // backpressure commit strips `S_ISUID`/`S_ISGID` before persisting modified blocks.
            let mut perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
            inode::remove_privs(&writer, &mut perm);
            let mut stripped_item = item.clone();
            stripped_item.apply_perm_node(&perm);
            let stripped_mode = stripped_item.mode;
            let now = (self.clock)();

            let written = self
                .write_file_bytes(
                    ctx.subvol,
                    ino,
                    &mut item,
                    offset,
                    &buf[..len],
                    stripped_mode,
                    now,
                )
                .await?;
            if written > 0 {
                item.mode = stripped_mode;
                let finish_now = (self.clock)();
                item.mtime = finish_now;
                item.ctime = finish_now;
                self.stage_inode(ctx.subvol, ino, &item);
            }
            Ok(Written {
                offset,
                len: written,
            })
        })
    }

    fn fs_set_len<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        size: u64,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let (ino, generation, access, writer) = self.open_record_clone(ctx, open)?;
            if access == Access::Path {
                return Err(Errno::EBADF);
            }
            self.check_subvol_rw(ctx.subvol)?;
            let mut item = self
                .load_inode(ctx.subvol, ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            if item.generation != generation {
                return Err(Errno::ESTALE);
            }
            if !access.writes() || item.file_type != FileType::File {
                return Err(Errno::EINVAL);
            }
            if size > FILE_MAX {
                return Err(Errno::EFBIG);
            }
            let now = (self.clock)();
            self.resize_file(ctx.subvol, ino, &mut item, size, &writer, now)
                .await
        })
    }

    fn fs_sync_all<'a>(&'a self, ctx: SubvolCtx<'a>, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (_, _, access, _) = self.open_record_clone(ctx, open)?;
            if access == Access::Path {
                return Err(Errno::EBADF);
            }
            if self.read_only {
                return Ok(());
            }
            self.commit_tx_group().await.map(|_| ())
        })
    }

    fn fs_sync_fs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.check_crypto_unlocked()?;
            if self.read_only {
                if self.state.borrow().closed {
                    return Err(Errno::EBADF);
                }
                return Ok(());
            }
            self.commit_tx_group().await.map(|_| ())
        })
    }

    /// Intra-volume O(extents) extent clone (`FICLONE`, contract §5, Blueprint §3.2): copies
    /// `EXTENT_DATA` B+tree references with ZERO data bytes written to `PackStore`.
    /// Read-verifies all `src` and `dst` extents BEFORE mutating `dst`, using a single overlay
    /// snapshot (no O(N²) overlay cloning) and arena backpressure for very large files.
    async fn fs_clone_source(
        &self,
        ctx: SubvolCtx<'_>,
        open: &OpenRef,
    ) -> Result<vfs::CloneSource> {
        let _op = self.op_lock.lock().await;
        let (ino, generation, access, _) = self.open_record_clone(ctx, open)?;
        if !access.reads() {
            return Err(Errno::EBADF);
        }
        let item = self
            .load_inode(ctx.subvol, ino)
            .await?
            .ok_or(Errno::ESTALE)?;
        if item.generation != generation {
            return Err(Errno::ESTALE);
        }
        if item.file_type != FileType::File {
            return Err(Errno::EINVAL);
        }
        if !self.read_only {
            self.commit_tx_group_with_lock_mode(true).await?;
        }
        let pin = self.head_store.acquire_gc_lock(false).await?;
        Ok(vfs::CloneSource {
            volume: self.clone_volume_identity(),
            tree: self.state.borrow().subvol_root(ctx.subvol)?,
            ino,
            size: item.size,
            pin: Box::new(pin),
        })
    }

    async fn clone_extents(
        &self,
        root: &Digest,
        ino: u64,
        start: u64,
        end: u64,
    ) -> Result<Vec<(u64, ExtentDataValue)>> {
        let tree = self.cow_tree();
        let mut result = Vec::new();
        let mut low = TreeKey::extent_data(ino, start);
        if let Some((key, value)) = tree
            .find_lt(root, &TreeKey::kind_start(ino, KIND_EXTENT_DATA), &low)
            .await?
        {
            let offset = key.tail_u64().ok_or(Errno::EIO)?;
            let extent = ExtentDataValue::decode(&value)?;
            if offset.checked_add(extent.byte_len()).ok_or(Errno::EIO)? > start {
                result.push((offset, extent));
            }
        }
        let high = TreeKey::extent_data(ino, end);
        loop {
            let page = tree.scan_range(root, &low, &high, 128).await?;
            let last_page = page.len() < 128;
            for (key, value) in page {
                let off = key.tail_u64().ok_or(Errno::EIO)?;
                result.push((off, ExtentDataValue::decode(&value)?));
                low = TreeKey::extent_data(ino, off + 1);
            }
            if last_page {
                break;
            }
        }
        Ok(result)
    }

    async fn copy_extent_bytes(
        &self,
        extents: &[(u64, ExtentDataValue)],
        start: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let end = start + buf.len() as u64;
        let first = extents.partition_point(|(off, e)| off.saturating_add(e.byte_len()) <= start);
        for (off, e) in &extents[first..] {
            if *off >= end {
                break;
            }
            let a = start.max(*off);
            let b = end.min(off.checked_add(e.byte_len()).ok_or(Errno::EIO)?);
            let dest = &mut buf[(a - start) as usize..(b - start) as usize];
            let p = (a - off) as usize;
            match e {
                ExtentDataValue::Inline(v) => dest.copy_from_slice(&v[p..p + dest.len()]),
                ExtentDataValue::Extent {
                    digest,
                    block_offset,
                    ..
                } => {
                    let v = self.read_verified_block(digest).await?;
                    let p = p + *block_offset as usize;
                    dest.copy_from_slice(v.get(p..p + dest.len()).ok_or(Errno::EIO)?);
                }
            }
        }
        Ok(())
    }

    async fn fs_reflink_range(
        &self,
        ctx: SubvolCtx<'_>,
        src: &vfs::CloneSource,
        open: &OpenRef,
        range: abi::volume::FileCloneRangeReq,
    ) -> Result<()> {
        use std::collections::BTreeSet;
        if src.volume != self.clone_volume_identity() {
            return Err(Errno::EXDEV);
        }
        let _op = self.op_lock.lock().await;
        self.check_subvol_rw(ctx.subvol)?;
        let (ino, generation, access, writer) = self.open_record_clone(ctx, open)?;
        if !access.writes() {
            return Err(Errno::EBADF);
        }
        let mut item = self
            .load_inode(ctx.subvol, ino)
            .await?
            .ok_or(Errno::ESTALE)?;
        if item.generation != generation {
            return Err(Errno::ESTALE);
        }
        if item.file_type != FileType::File {
            return Err(Errno::EINVAL);
        }
        let start = range.src_offset;
        let dest = range.dest_offset;
        let available = src.size.checked_sub(start).ok_or(Errno::EINVAL)?;
        let len = if range.src_length == 0 {
            available
        } else {
            range.src_length
        };
        if len > available {
            return Err(Errno::EINVAL);
        }
        let end = dest
            .checked_add(len)
            .filter(|n| *n <= FILE_MAX)
            .ok_or(Errno::EFBIG)?;
        if len == 0 {
            return Ok(());
        }
        self.commit_tx_group_with_lock_mode(true).await?;
        let _commit = self.commit_lock.lock().await;
        let head = self.current_head();
        let mut root = self.state.borrow().root_obj.clone();
        let original = root.subvols[ctx.subvol];
        if src.tree == original && ino == src.ino && start < end && dest < start + len {
            return Err(Errno::EINVAL);
        }
        let mut perm = self.load_perm_node(ctx.subvol, ino, &item).await?;
        inode::remove_privs(&writer, &mut perm);
        let block = u64::from(BLOCK_SIZE);
        let low = dest / block * block;
        let high = end.div_ceil(block) * block;
        let input = self
            .clone_extents(&src.tree, src.ino, start, start + len)
            .await?;
        let output = self.clone_extents(&original, ino, low, high).await?;
        let mut ops = TreeOverlay::new();
        let mut touched = BTreeSet::new();
        let mut allocated = self.state.borrow().allocated_bytes;
        for (off, e) in &output {
            ops.delete(TreeKey::extent_data(ino, *off));
            if let ExtentDataValue::Extent {
                len,
                digest,
                block_offset,
            } = e
            {
                let stop = off + u64::from(*len);
                allocated = allocated.checked_sub(u64::from(*len)).ok_or(Errno::EIO)?;
                for (a, b) in [(*off, low.min(stop)), (high.max(*off), stop)] {
                    if b > a {
                        let slice = ExtentDataValue::Extent {
                            len: (b - a) as u32,
                            digest: *digest,
                            block_offset: block_offset
                                .checked_add((a - off) as u32)
                                .ok_or(Errno::EIO)?,
                        };
                        ops.put(TreeKey::extent_data(ino, a), slice.encode()?);
                        allocated += b - a;
                    }
                }
            }
            if dest > low && *off < dest {
                touched.insert(low);
            }
            if end < high && off + e.byte_len() > end {
                touched.insert(high - block);
            }
        }
        for (off, e) in &input {
            let a = dest + (start.max(*off) - start);
            let b = dest + ((off + e.byte_len()).min(start + len) - start);
            for blk in a / block..b.div_ceil(block) {
                touched.insert(blk * block);
            }
        }
        let now = (self.clock)();
        let start_lock_epoch = self.crypto_lock_epoch.get();
        let pack_ctx = {
            let guard = self.crypto.borrow();
            guard
                .as_ref()
                .map(VolumeCryptoContext::active_pack_ctx)
                .transpose()?
                .flatten()
        };
        let mut packs = PackWriter::streaming(pack_ctx.as_ref())?;
        for blk in touched {
            let a = dest.max(blk);
            let b = end.min(blk + block);
            let src_pos = start + (a - dest);
            let prev = input
                .partition_point(|(off, _)| *off <= src_pos)
                .checked_sub(1)
                .and_then(|i| input.get(i));
            let extent = if b - a == block
                && let Some((
                    off,
                    ExtentDataValue::Extent {
                        len,
                        digest,
                        block_offset,
                    },
                )) = prev
                && src_pos + block <= off + u64::from(*len)
            {
                ExtentDataValue::Extent {
                    len: BLOCK_SIZE,
                    digest: *digest,
                    block_offset: block_offset
                        .checked_add((src_pos - off) as u32)
                        .ok_or(Errno::EIO)?,
                }
            } else {
                let mut bytes = vec![0; BLOCK_SIZE as usize];
                if a > blk {
                    self.copy_extent_bytes(&output, blk, &mut bytes[..(a - blk) as usize])
                        .await?;
                }
                if b < blk + block && b < item.size {
                    self.copy_extent_bytes(&output, b, &mut bytes[(b - blk) as usize..])
                        .await?;
                }
                self.copy_extent_bytes(
                    &input,
                    src_pos,
                    &mut bytes[(a - blk) as usize..(b - blk) as usize],
                )
                .await?;
                if bytes.iter().all(|v| *v == 0) {
                    continue;
                }
                if blk == 0 && item.size.max(end) <= INLINE_MAX_BYTES as u64 {
                    bytes.truncate(item.size.max(end) as usize);
                    ExtentDataValue::Inline(bytes)
                } else {
                    let digest = if packs.is_encrypted() {
                        let d = packs.push_block(&bytes)?;
                        for built in packs.drain_finished() {
                            crate::send_recv::stage_pack(
                                &*self.head_store,
                                &*self.pack_store,
                                built,
                                now,
                            )
                            .await?;
                        }
                        d
                    } else {
                        let d = sha384(&bytes);
                        if self.head_store.lookup_block(&d).await?.is_none() {
                            let _ = packs.push_block(&bytes)?;
                            for built in packs.drain_finished() {
                                crate::send_recv::stage_pack(
                                    &*self.head_store,
                                    &*self.pack_store,
                                    built,
                                    now,
                                )
                                .await?;
                            }
                        }
                        d
                    };
                    ExtentDataValue::Extent {
                        len: BLOCK_SIZE,
                        digest,
                        block_offset: 0,
                    }
                }
            };
            if matches!(extent, ExtentDataValue::Extent { .. }) {
                allocated = allocated.checked_add(block).ok_or(Errno::EFBIG)?;
            }
            ops.put(TreeKey::extent_data(ino, blk), extent.encode()?);
        }
        if self.capacity_bytes.is_some_and(|cap| allocated > cap) {
            return Err(Errno::ENOSPC);
        }
        for built in packs.finish()? {
            self.check_crypto_epoch(start_lock_epoch)?;
            crate::send_recv::stage_pack(&*self.head_store, &*self.pack_store, built, now).await?;
        }
        drop(pack_ctx);
        self.check_crypto_epoch(start_lock_epoch)?;
        item.size = item.size.max(end);
        item.ctime = now;
        item.mtime = now;
        item.apply_perm_node(&perm);
        ops.put(TreeKey::inode_item(ino), item.encode());
        let tree = self.cow_tree();
        let mut next = original;
        for page in ops.take_sorted_ops().chunks(128) {
            let (digest, nodes) = tree.apply_batch(&next, page).await?;
            self.head_store.stage_objects(&nodes, &[], &[], now).await?;
            next = digest;
        }
        root.subvols.insert(ctx.subvol.to_owned(), next);
        root.features |= ROOT_FEATURE_ACCOUNTING;
        root.allocated_bytes = allocated;
        root.inode_count = self.state.borrow().inode_count;
        let generations = self.state.borrow().subvol_root_generations.clone();
        self.publish_tree_change(&head, root, vec![], generations)
            .await
    }

    fn fs_reflink<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        _cred: &'a Cred,
        src_open: &'a OpenRef,
        dst_open: &'a OpenRef,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if src_open.fs != *ctx.fs_id || dst_open.fs != *ctx.fs_id {
                return Err(Errno::EXDEV);
            }
            let _op = self.op_lock.lock().await;
            self.check_subvol_rw(ctx.subvol)?;
            let (src_ino, src_gen, src_acc, _) = self.open_record_clone(ctx, src_open)?;
            let (dst_ino, dst_gen, dst_acc, writer) = self.open_record_clone(ctx, dst_open)?;
            if !src_acc.reads() || !dst_acc.writes() {
                return Err(Errno::EBADF);
            }
            let src_item = self
                .load_inode(ctx.subvol, src_ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            let mut dst_item = self
                .load_inode(ctx.subvol, dst_ino)
                .await?
                .ok_or(Errno::ESTALE)?;
            if src_item.generation != src_gen || dst_item.generation != dst_gen {
                return Err(Errno::ESTALE);
            }
            if src_item.file_type == FileType::Dir || dst_item.file_type == FileType::Dir {
                return Err(Errno::EISDIR);
            }
            if src_item.file_type != FileType::File || dst_item.file_type != FileType::File {
                return Err(Errno::EINVAL);
            }
            if src_ino == dst_ino {
                return Ok(());
            }

            let mut dst_perm = self.load_perm_node(ctx.subvol, dst_ino, &dst_item).await?;
            inode::remove_privs(&writer, &mut dst_perm);

            // Take ONE read-only `(base_root, read_overlay)` snapshot for the verification pass.
            let (base_root, read_overlay) = {
                let st = self.state.borrow();
                (
                    st.subvol_root(ctx.subvol)?,
                    st.combined_read_overlay(ctx.subvol),
                )
            };
            let tree = self.cow_tree();

            let mut streaming = false;
            let mut src_extent_bytes = 0u64;
            let mut dst_extent_bytes = 0u64;
            let mut estimated_overlay_bytes = 0usize;
            let mut src_entries: Vec<(TreeKey, Vec<u8>, Option<Digest>)> = Vec::new();
            let mut dst_deletes: Vec<(TreeKey, Option<Digest>)> = Vec::new();

            // 1. Read-only verification pass over ALL `src` extents BEFORE touching `dst`.
            let mut s_start = TreeKey::kind_start(src_ino, KIND_EXTENT_DATA);
            let s_end = TreeKey::kind_end(src_ino, KIND_EXTENT_DATA);
            loop {
                let batch = tree
                    .scan_range_with_overlay(&base_root, &read_overlay, &s_start, &s_end, 256)
                    .await?;
                if batch.is_empty() {
                    break;
                }
                let last = batch.last().unwrap().0.clone();
                let full = batch.len() == 256;
                for (k, raw) in batch {
                    let dig = match ExtentDataValue::decode(&raw)? {
                        ExtentDataValue::Extent { len, digest, .. } => {
                            src_extent_bytes = src_extent_bytes.saturating_add(u64::from(len));
                            Some(digest)
                        }
                        ExtentDataValue::Inline(_) => None,
                    };
                    estimated_overlay_bytes =
                        estimated_overlay_bytes.saturating_add(k.tail.len() + 11 + raw.len() + 32);
                    if !streaming {
                        if self
                            .arena
                            .borrow()
                            .needs_backpressure_flush(estimated_overlay_bytes.saturating_mul(2))
                        {
                            streaming = true;
                            src_entries.clear();
                        } else {
                            src_entries.push((k, raw, dig));
                        }
                    }
                }
                if !full {
                    break;
                }
                let mut tail = last.tail;
                tail.push(0);
                s_start = TreeKey::new(last.ino, last.kind, tail);
            }

            // 2. Read-only verification pass over ALL `dst` extents BEFORE touching `dst`.
            let mut d_start = TreeKey::kind_start(dst_ino, KIND_EXTENT_DATA);
            let d_end = TreeKey::kind_end(dst_ino, KIND_EXTENT_DATA);
            loop {
                let batch = tree
                    .scan_range_with_overlay(&base_root, &read_overlay, &d_start, &d_end, 256)
                    .await?;
                if batch.is_empty() {
                    break;
                }
                let last = batch.last().unwrap().0.clone();
                let full = batch.len() == 256;
                for (k, raw) in batch {
                    let dig = match ExtentDataValue::decode(&raw)? {
                        ExtentDataValue::Extent { len, digest, .. } => {
                            dst_extent_bytes = dst_extent_bytes.saturating_add(u64::from(len));
                            Some(digest)
                        }
                        ExtentDataValue::Inline(_) => None,
                    };
                    estimated_overlay_bytes =
                        estimated_overlay_bytes.saturating_add(k.tail.len() + 11 + 32);
                    if !streaming {
                        if self
                            .arena
                            .borrow()
                            .needs_backpressure_flush(estimated_overlay_bytes.saturating_mul(2))
                        {
                            streaming = true;
                            src_entries.clear();
                            dst_deletes.clear();
                        } else {
                            dst_deletes.push((k, dig));
                        }
                    }
                }
                if !full {
                    break;
                }
                let mut tail = last.tail;
                tail.push(0);
                d_start = TreeKey::new(last.ino, last.kind, tail);
            }
            drop(read_overlay);

            if let Some(cap) = self.capacity_bytes {
                let cur = self.state.borrow().allocated_bytes;
                let projected = cur
                    .saturating_sub(dst_extent_bytes)
                    .saturating_add(src_extent_bytes);
                if projected > cap {
                    return Err(Errno::ENOSPC);
                }
            }

            let now = (self.clock)();
            if !streaming {
                // Fast atomic path: flush pre-existing dirty state if needed, then apply all
                // `dst` deletes + `src` clones + `dst_item` in one synchronous block.
                self.maybe_backpressure_flush(estimated_overlay_bytes.saturating_add(512))
                    .await?;
                dst_item.apply_perm_node(&dst_perm);
                dst_item.size = src_item.size;
                dst_item.mtime = now;
                dst_item.ctime = now;
                let became_dirty = {
                    let mut st = self.state.borrow_mut();
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    for (k, dig) in dst_deletes {
                        if let Some(d) = dig {
                            st.unstage_dirty_block(&d);
                        }
                        st.overlay_mut(ctx.subvol).delete(k);
                    }
                    for (k, raw, dig) in src_entries {
                        if let Some(d) = dig
                            && let Some(bytes) = st.dirty_block_bytes(&d)
                        {
                            st.stage_dirty_block(d, bytes);
                        }
                        let dst_key = TreeKey::new(dst_ino, KIND_EXTENT_DATA, k.tail);
                        st.overlay_mut(ctx.subvol).put(dst_key, raw);
                    }
                    st.allocated_bytes = st
                        .allocated_bytes
                        .saturating_sub(dst_extent_bytes)
                        .saturating_add(src_extent_bytes);
                    st.overlay_mut(ctx.subvol)
                        .put(TreeKey::inode_item(dst_ino), dst_item.encode());
                    transitioned
                };
                self.sync_arena_dirty();
                if became_dirty {
                    self.notify_dirty();
                }
                return Ok(());
            }

            // Streaming path for huge files whose extent metadata exceeds half the dirty slab
            // budget: commit any pre-existing dirty state so both `src` and `dst` live cleanly
            // in the committed subvol root (zero overlay cloning!), then stream deletes & clones
            // with arena backpressure flushes.
            self.commit_tx_group_with_lock_mode(true).await?;

            // Delete existing `dst` extents in bounded batches directly from committed root.
            let mut cur_root = self.state.borrow().subvol_root(ctx.subvol)?;
            let mut d_start = TreeKey::kind_start(dst_ino, KIND_EXTENT_DATA);
            loop {
                let batch = tree.scan_range(&cur_root, &d_start, &d_end, 256).await?;
                if batch.is_empty() {
                    break;
                }
                let last = batch.last().unwrap().0.clone();
                let full = batch.len() == 256;
                let batch_bytes: usize = batch.iter().map(|(k, _)| k.tail.len() + 11 + 32).sum();
                self.maybe_backpressure_flush(batch_bytes).await?;
                let became_dirty = {
                    let mut st = self.state.borrow_mut();
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    for (k, raw) in batch {
                        if let Ok(ExtentDataValue::Extent { len, digest, .. }) =
                            ExtentDataValue::decode(&raw)
                        {
                            st.unstage_dirty_block(&digest);
                            st.allocated_bytes = st.allocated_bytes.saturating_sub(u64::from(len));
                        }
                        st.overlay_mut(ctx.subvol).delete(k);
                    }
                    transitioned
                };
                self.sync_arena_dirty();
                if became_dirty {
                    self.notify_dirty();
                }
                if !full {
                    break;
                }
                let mut tail = last.tail;
                tail.push(0);
                d_start = TreeKey::new(last.ino, last.kind, tail);
                cur_root = self.state.borrow().subvol_root(ctx.subvol)?;
            }

            // Clone `src` extents in bounded batches directly from committed subvol root
            // (`src_ino` is untouched, so every committed `cur_root` contains identical `src` extents).
            cur_root = self.state.borrow().subvol_root(ctx.subvol)?;
            let mut s_start = TreeKey::kind_start(src_ino, KIND_EXTENT_DATA);
            loop {
                let batch = tree.scan_range(&cur_root, &s_start, &s_end, 256).await?;
                if batch.is_empty() {
                    break;
                }
                let last = batch.last().unwrap().0.clone();
                let full = batch.len() == 256;
                let batch_bytes: usize = batch
                    .iter()
                    .map(|(k, v)| k.tail.len() + 11 + v.len() + 32)
                    .sum();
                self.maybe_backpressure_flush(batch_bytes).await?;
                let became_dirty = {
                    let mut st = self.state.borrow_mut();
                    st.user_modified = true;
                    let transitioned = st.mark_dirty(now);
                    for (k, raw) in batch {
                        if let Ok(ExtentDataValue::Extent { len, .. }) =
                            ExtentDataValue::decode(&raw)
                        {
                            st.allocated_bytes = st.allocated_bytes.saturating_add(u64::from(len));
                        }
                        let dst_key = TreeKey::new(dst_ino, KIND_EXTENT_DATA, k.tail);
                        st.overlay_mut(ctx.subvol).put(dst_key, raw);
                    }
                    transitioned
                };
                self.sync_arena_dirty();
                if became_dirty {
                    self.notify_dirty();
                }
                if !full {
                    break;
                }
                let mut tail = last.tail;
                tail.push(0);
                s_start = TreeKey::new(last.ino, last.kind, tail);
                cur_root = self.state.borrow().subvol_root(ctx.subvol)?;
            }

            dst_item.apply_perm_node(&dst_perm);
            dst_item.size = src_item.size;
            let finish_now = (self.clock)();
            dst_item.mtime = finish_now;
            dst_item.ctime = finish_now;
            self.stage_inode(ctx.subvol, dst_ino, &dst_item);
            Ok(())
        })
    }

    fn fs_lock<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(CowLockWait {
            fs: self,
            ctx,
            open,
            family,
            kind,
            range,
            waiting: None,
        })
    }

    fn fs_try_lock<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.acquire_lock(ctx, open, family, kind, range, None)
                .map(|_| ())
        })
    }

    fn fs_unlock<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let ino = self.lockable(ctx, open, family, None, range)?;
            let owner = vfs::locks::resolve_lock_owner(open, family);
            let sv_key = (ctx.subvol.to_string(), ino);
            {
                let mut st = self.state.borrow_mut();
                if let Some(locks) = st.locks.get_mut(&sv_key) {
                    carve(locks, owner, family, range);
                }
            }
            self.wake_lock_waiters(ctx.subvol, ino);
            Ok(())
        })
    }

    fn fs_test_lock<'a>(
        &'a self,
        ctx: SubvolCtx<'a>,
        open: &'a OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async move {
            let ino = self.lockable(ctx, open, LockFamily::Posix, None, range)?;
            let owner = vfs::locks::resolve_lock_owner(open, LockFamily::Posix);
            let st = self.state.borrow();
            Ok(Self::conflict(
                &st,
                ctx.subvol,
                ino,
                owner,
                LockFamily::Posix,
                kind,
                range,
            ))
        })
    }

    fn fs_release<'a>(&'a self, ctx: SubvolCtx<'a>, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = if !self.read_only {
                Some(self.op_lock.lock().await)
            } else {
                None
            };
            if open.fs != *ctx.fs_id {
                return Err(Errno::EBADF);
            }
            let (ino, should_reclaim) = {
                let mut st = self.state.borrow_mut();
                let rec = st.opens.get(&open.id).ok_or(Errno::EBADF)?;
                if rec.subvol != ctx.subvol
                    || rec.ino != open.node.ino
                    || rec.generation != open.node.generation
                {
                    return Err(Errno::EBADF);
                }
                let ino = rec.ino;
                let sv_key = (ctx.subvol.to_string(), ino);
                st.opens.remove(&open.id);
                if let Some(locks) = st.locks.get_mut(&sv_key) {
                    locks.retain(|l| l.owner != open.id);
                }
                let mut remaining = 0u32;
                if let Some(cnt) = st.open_counts.get_mut(&sv_key) {
                    *cnt = cnt.saturating_sub(1);
                    remaining = *cnt;
                    if *cnt == 0 {
                        st.open_counts.remove(&sv_key);
                    }
                }
                let can_reclaim = !self.read_only
                    && !self.crypto_is_locked()
                    && !st.closed
                    && !st.fenced
                    && st.lease.is_some()
                    && self.head_store.check_writer_deadline().is_ok()
                    && remaining == 0;
                (ino, can_reclaim)
            };
            self.wake_lock_waiters(ctx.subvol, ino);
            if should_reclaim
                && let Some(item) = self.load_inode(ctx.subvol, ino).await?
                && item.nlink == 0
            {
                if self.state.borrow().pending_view.is_some() {
                    self.commit_tx_group_with_lock_mode(true).await?;
                }
                self.reclaim_if_dead_locked(ctx.subvol, ino, &item).await?;
            }
            Ok(())
        })
    }

    async fn do_remove(
        &self,
        ctx: SubvolCtx<'_>,
        cred: &Cred,
        dir: &Handle,
        name: &str,
        directory: bool,
        expected: Option<NodeId>,
    ) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.check_subvol_rw(ctx.subvol)?;
        let (dir_ino, mut dir_item) = self.check_handle(ctx, dir).await?;
        check_component(name)?;
        let dir_perm = self
            .searchable(ctx.subvol, cred, dir_ino, &dir_item)
            .await?;
        let di = self
            .lookup_dir_item(ctx.subvol, dir_ino, name)
            .await?
            .ok_or(Errno::ENOENT)?;
        if expected.is_some_and(|node| node.ino != di.child_ino || node.generation != di.child_gen)
        {
            return Err(Errno::ESTALE);
        }
        let mut victim = self
            .load_inode(ctx.subvol, di.child_ino)
            .await?
            .ok_or(Errno::ESTALE)?;
        let victim_perm = self
            .load_perm_node(ctx.subvol, di.child_ino, &victim)
            .await?;
        inode::may_delete(&cred.identity, &dir_perm, &victim_perm)?;

        match (directory, victim.file_type == FileType::Dir) {
            (false, true) => return Err(Errno::EISDIR),
            (true, false) => return Err(Errno::ENOTDIR),
            (true, true) if !self.dir_is_empty(ctx.subvol, di.child_ino).await? => {
                return Err(Errno::ENOTEMPTY);
            }
            _ => {}
        }

        self.maybe_backpressure_flush(512).await?;
        let now = (self.clock)();
        if directory {
            dir_item.nlink = dir_item.nlink.saturating_sub(1);
            victim.nlink = 0;
        } else {
            victim.nlink = victim.nlink.saturating_sub(1);
        }
        dir_item.mtime = now;
        dir_item.ctime = now;
        victim.ctime = now;

        let became_dirty = {
            let mut st = self.state.borrow_mut();
            st.user_modified = true;
            let transitioned = st.mark_dirty(now);
            let ov = st.overlay_mut(ctx.subvol);
            ov.delete(TreeKey::dir_item(dir_ino, name));
            ov.delete(TreeKey::dir_index(dir_ino, di.dir_index));
            ov.delete(TreeKey::inode_ref(di.child_ino, dir_ino, name));
            ov.put(TreeKey::inode_item(dir_ino), dir_item.encode());
            ov.put(TreeKey::inode_item(di.child_ino), victim.encode());
            transitioned
        };
        self.sync_arena_dirty();
        if became_dirty {
            self.notify_dirty();
        }
        self.reclaim_if_dead_locked(ctx.subvol, di.child_ino, &victim)
            .await?;
        Ok(())
    }
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Filesystem for CowFs<H, P> {
    fn id(&self) -> &FsId {
        &self.fs_id
    }

    fn capabilities(&self) -> FsCapabilities {
        self.capabilities
    }

    fn root(&self) -> Handle {
        Self::handle_for(self.default_ctx(), ROOT_INO, self.root_generation)
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs_lookup(self.default_ctx(), cred, dir, name)
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        self.fs_walk(self.default_ctx(), cred, dir, names)
    }

    fn parent<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        self.fs_parent(self.default_ctx(), cred, dir)
    }

    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        self.fs_metadata(self.default_ctx(), cred, handle)
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        self.fs_setattr(self.default_ctx(), cred, handle, attr)
    }

    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        self.fs_read_dir(self.default_ctx(), cred, dir)
    }

    fn read_dir_page<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        cookie: u64,
        max_entries: usize,
    ) -> BoxFuture<'a, DirPage> {
        self.fs_read_dir_page(self.default_ctx(), cred, dir, cookie, max_entries)
    }

    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        self.fs_read_link(self.default_ctx(), cred, link)
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        self.fs_create(self.default_ctx(), cred, dir, name, mode, options)
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.fs_mkdir(self.default_ctx(), cred, dir, name, mode)
    }

    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs_mknod(self.default_ctx(), cred, dir, name, mode, rdev)
    }

    fn mksock<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.fs_mksock(self.default_ctx(), cred, dir, name, mode)
    }

    fn symlink<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs_symlink(self.default_ctx(), cred, dir, name, target)
    }

    fn link<'a>(
        &'a self,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs_link(self.default_ctx(), cred, target, dir, name)
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.fs_unlink(self.default_ctx(), cred, dir, name)
    }

    fn unlink_if<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        node: NodeId,
    ) -> BoxFuture<'a, ()> {
        self.fs_unlink_if(self.default_ctx(), cred, dir, name, node)
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.fs_rmdir(self.default_ctx(), cred, dir, name)
    }

    fn rename<'a>(
        &'a self,
        cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        self.fs_rename(self.default_ctx(), cred, from_dir, from, to_dir, to, flags)
    }

    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        self.fs_getxattr(self.default_ctx(), cred, handle, name)
    }

    fn setxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        self.fs_setxattr(self.default_ctx(), cred, handle, name, value, flags)
    }

    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        self.fs_listxattr(self.default_ctx(), cred, handle)
    }

    fn removexattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        self.fs_removexattr(self.default_ctx(), cred, handle, name)
    }

    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        self.fs_statfs(cred)
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        self.fs_open(self.default_ctx(), cred, handle, options)
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        self.fs_open_metadata(self.default_ctx(), open)
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        self.fs_read_at(self.default_ctx(), open, buf, offset)
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        self.fs_write_at(self.default_ctx(), open, buf, at)
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        self.fs_set_len(self.default_ctx(), open, size)
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.fs_sync_all(self.default_ctx(), open)
    }

    fn sync_fs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, ()> {
        self.fs_sync_fs(cred)
    }

    fn clone_source<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, vfs::CloneSource> {
        Box::pin(self.fs_clone_source(self.default_ctx(), open))
    }
    fn reflink_range<'a>(
        &'a self,
        src: &'a vfs::CloneSource,
        dst: &'a OpenRef,
        range: abi::volume::FileCloneRangeReq,
    ) -> BoxFuture<'a, ()> {
        Box::pin(self.fs_reflink_range(self.default_ctx(), src, dst, range))
    }
    fn reflink<'a>(
        &'a self,
        cred: &'a Cred,
        src_open: &'a OpenRef,
        dst_open: &'a OpenRef,
    ) -> BoxFuture<'a, ()> {
        self.fs_reflink(self.default_ctx(), cred, src_open, dst_open)
    }

    fn lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs_lock(self.default_ctx(), open, family, kind, range)
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs_try_lock(self.default_ctx(), open, family, kind, range)
    }

    fn unlock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs_unlock(self.default_ctx(), open, family, range)
    }

    fn test_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        self.fs_test_lock(self.default_ctx(), open, kind, range)
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.fs_release(self.default_ctx(), open)
    }
}

/// Secondary [`Filesystem`] view onto another subvolume (e.g., `"@home"`) backed by the same open
/// [`CowFs`] writer lease, `VolumeHead`, arena, dirty callback, and atomic `commit_tx_group`.
struct CowFsSubvolView<H: HeadStore + 'static, P: PackStore + 'static> {
    fs: Rc<CowFs<H, P>>,
    subvol: String,
    fs_id: FsId,
    root_generation: u64,
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Drop for CowFsSubvolView<H, P> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.fs.state.try_borrow_mut()
            && let Some(cnt) = st.active_subvol_views.get_mut(&self.subvol)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                st.active_subvol_views.remove(&self.subvol);
            }
        }
    }
}

impl<H: HeadStore + 'static, P: PackStore + 'static> CowFsSubvolView<H, P> {
    fn ctx(&self) -> SubvolCtx<'_> {
        SubvolCtx {
            subvol: &self.subvol,
            fs_id: &self.fs_id,
        }
    }
}

impl<H: HeadStore + 'static, P: PackStore + 'static> Filesystem for CowFsSubvolView<H, P> {
    fn id(&self) -> &FsId {
        &self.fs_id
    }

    fn capabilities(&self) -> FsCapabilities {
        self.fs.capabilities
    }

    fn root(&self) -> Handle {
        CowFs::<H, P>::handle_for(self.ctx(), ROOT_INO, self.root_generation)
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.fs_lookup(self.ctx(), cred, dir, name)
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        self.fs.fs_walk(self.ctx(), cred, dir, names)
    }

    fn parent<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        self.fs.fs_parent(self.ctx(), cred, dir)
    }

    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        self.fs.fs_metadata(self.ctx(), cred, handle)
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        self.fs.fs_setattr(self.ctx(), cred, handle, attr)
    }

    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        self.fs.fs_read_dir(self.ctx(), cred, dir)
    }

    fn read_dir_page<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        cookie: u64,
        max_entries: usize,
    ) -> BoxFuture<'a, DirPage> {
        self.fs
            .fs_read_dir_page(self.ctx(), cred, dir, cookie, max_entries)
    }

    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        self.fs.fs_read_link(self.ctx(), cred, link)
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        self.fs
            .fs_create(self.ctx(), cred, dir, name, mode, options)
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.fs.fs_mkdir(self.ctx(), cred, dir, name, mode)
    }

    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.fs_mknod(self.ctx(), cred, dir, name, mode, rdev)
    }

    fn mksock<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.fs.fs_mksock(self.ctx(), cred, dir, name, mode)
    }

    fn symlink<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.fs_symlink(self.ctx(), cred, dir, name, target)
    }

    fn link<'a>(
        &'a self,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        self.fs.fs_link(self.ctx(), cred, target, dir, name)
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.fs.fs_unlink(self.ctx(), cred, dir, name)
    }

    fn unlink_if<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        node: NodeId,
    ) -> BoxFuture<'a, ()> {
        self.fs.fs_unlink_if(self.ctx(), cred, dir, name, node)
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.fs.fs_rmdir(self.ctx(), cred, dir, name)
    }

    fn rename<'a>(
        &'a self,
        cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        self.fs
            .fs_rename(self.ctx(), cred, from_dir, from, to_dir, to, flags)
    }

    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        self.fs.fs_getxattr(self.ctx(), cred, handle, name)
    }

    fn setxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        self.fs
            .fs_setxattr(self.ctx(), cred, handle, name, value, flags)
    }

    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        self.fs.fs_listxattr(self.ctx(), cred, handle)
    }

    fn removexattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        self.fs.fs_removexattr(self.ctx(), cred, handle, name)
    }

    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        self.fs.fs_statfs(cred)
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        self.fs.fs_open(self.ctx(), cred, handle, options)
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        self.fs.fs_open_metadata(self.ctx(), open)
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        self.fs.fs_read_at(self.ctx(), open, buf, offset)
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        self.fs.fs_write_at(self.ctx(), open, buf, at)
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        self.fs.fs_set_len(self.ctx(), open, size)
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.fs.fs_sync_all(self.ctx(), open)
    }

    fn sync_fs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, ()> {
        self.fs.fs_sync_fs(cred)
    }

    fn clone_source<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, vfs::CloneSource> {
        Box::pin(self.fs.fs_clone_source(self.ctx(), open))
    }
    fn reflink_range<'a>(
        &'a self,
        src: &'a vfs::CloneSource,
        dst: &'a OpenRef,
        range: abi::volume::FileCloneRangeReq,
    ) -> BoxFuture<'a, ()> {
        Box::pin(self.fs.fs_reflink_range(self.ctx(), src, dst, range))
    }
    fn reflink<'a>(
        &'a self,
        cred: &'a Cred,
        src_open: &'a OpenRef,
        dst_open: &'a OpenRef,
    ) -> BoxFuture<'a, ()> {
        self.fs.fs_reflink(self.ctx(), cred, src_open, dst_open)
    }

    fn lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs.fs_lock(self.ctx(), open, family, kind, range)
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs.fs_try_lock(self.ctx(), open, family, kind, range)
    }

    fn unlock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.fs.fs_unlock(self.ctx(), open, family, range)
    }

    fn test_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        self.fs.fs_test_lock(self.ctx(), open, kind, range)
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.fs.fs_release(self.ctx(), open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_volume;
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};

    fn block_on<F: Future>(fut: F) -> F::Output {
        vfs::now_or_never(fut).expect("memory cowfs future ready")
    }

    #[test]
    fn orphan_reaping_rejects_root_and_linked_inodes_without_deleting_items() {
        for (mark_root, clear_link_count) in [(true, false), (false, false), (false, true)] {
            block_on(async {
                let hs = Rc::new(MemoryHeadStore::new());
                let ps = Rc::new(MemoryPackStore::new());
                let volume = VolumeId("bogus-orphan".into());
                let now = Timespec { sec: 1, nsec: 0 };
                CowFs::format_volume(&*hs, &*ps, volume.clone(), 0, 0, 0o755, now)
                    .await
                    .unwrap();
                let fs = CowFs::open(
                    hs.clone(),
                    ps.clone(),
                    volume.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(Rc::new(move || now)),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let mut opts = OpenOptions::new();
                opts.read(true).write(true).create(true);
                let (entry, fd) = fs
                    .create(&cred, &fs.root(), "linked", 0o644, &opts)
                    .await
                    .unwrap();
                fs.write_at(&fd, b"keep", WriteAt::Offset(0)).await.unwrap();
                fs.release(&fd).await.unwrap();
                let ino = if mark_root {
                    ROOT_INO
                } else {
                    entry.handle.node.ino
                };
                if clear_link_count {
                    let mut item = fs.load_inode(DEFAULT_SUBVOL, ino).await.unwrap().unwrap();
                    item.nlink = 0;
                    fs.state
                        .borrow_mut()
                        .overlay_mut(DEFAULT_SUBVOL)
                        .put(TreeKey::inode_item(ino), item.encode());
                }
                {
                    let mut state = fs.state.borrow_mut();
                    state.mark_dirty(now);
                    orphan::stage_orphan(state.overlay_mut(DEFAULT_SUBVOL), ino);
                }
                let before = fs.commit_tx_group().await.unwrap();
                assert_eq!(fs.reap_orphans().await, Err(Errno::EIO));
                assert_eq!(hs.read_head(&volume).await.unwrap(), before);
                assert!(fs.metadata(&cred, &fs.root()).await.unwrap().nlink > 0);
                assert_eq!(
                    fs.lookup(&cred, &fs.root(), "linked").await.unwrap().handle,
                    entry.handle
                );
                assert!(!verify_volume(&*hs, &*ps, &volume).await.unwrap().ok);
            });
        }
    }

    #[test]
    fn uncommitted_multiblock_extent_split_preserves_dirty_block_on_write_and_truncate() {
        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-multiblk-split".into());
        let now = Timespec { sec: 1000, nsec: 0 };
        block_on(CowFs::format_volume(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
        ))
        .unwrap();
        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        let admin = Cred::root();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);

        // (a) Stage a single 192 KiB (3 * 64 KiB) uncommitted multi-block extent with refcount 1,
        // then overwrite its middle 64 KiB block -> splits into prefix [0, 64K), new [64K, 128K),
        // and suffix [128K, 192K). Both prefix and suffix must keep the dirty block staged!
        let (e_write, o_write) =
            block_on(fs.create(&admin, &fs.root(), "split_write.bin", 0o644, &opts)).unwrap();
        let ino_w = e_write.handle.node.ino;
        let mut multi_w = vec![0u8; 3 * BLOCK_SIZE as usize];
        multi_w[0..BLOCK_SIZE as usize].fill(0x11);
        multi_w[BLOCK_SIZE as usize..2 * BLOCK_SIZE as usize].fill(0x22);
        multi_w[2 * BLOCK_SIZE as usize..3 * BLOCK_SIZE as usize].fill(0x33);
        let dig_w = sha384(&multi_w);
        let ext_w = ExtentDataValue::Extent {
            len: 3 * BLOCK_SIZE,
            digest: dig_w,
            block_offset: 0,
        }
        .encode()
        .unwrap();
        {
            let mut item = block_on(fs.load_inode(DEFAULT_SUBVOL, ino_w))
                .unwrap()
                .unwrap();
            item.size = (3 * BLOCK_SIZE) as u64;
            let mut st = fs.state.borrow_mut();
            st.stage_dirty_block(dig_w, Rc::new(multi_w));
            st.overlay_mut(DEFAULT_SUBVOL)
                .put(TreeKey::extent_data(ino_w, 0), ext_w);
            st.overlay_mut(DEFAULT_SUBVOL)
                .put(TreeKey::inode_item(ino_w), item.encode());
            st.user_modified = true;
        }
        // Overwrite 4 bytes inside the middle 64 KiB block [64K, 128K).
        block_on(fs.write_at(
            &o_write,
            b"MID!",
            WriteAt::Offset(u64::from(BLOCK_SIZE) + 8),
        ))
        .unwrap();

        // (b) Stage a single 192 KiB uncommitted multi-block extent with refcount 1, then truncate
        // to `128 KiB + 17` -> splits into untouched prefix [0, 128K) + zero-padded tail [128K, 192K).
        let (e_trunc, o_trunc) =
            block_on(fs.create(&admin, &fs.root(), "split_trunc.bin", 0o644, &opts)).unwrap();
        let ino_t = e_trunc.handle.node.ino;
        let mut multi_t = vec![0u8; 3 * BLOCK_SIZE as usize];
        multi_t[0..BLOCK_SIZE as usize].fill(0x44);
        multi_t[BLOCK_SIZE as usize..2 * BLOCK_SIZE as usize].fill(0x55);
        multi_t[2 * BLOCK_SIZE as usize..3 * BLOCK_SIZE as usize].fill(0x66);
        let dig_t = sha384(&multi_t);
        let ext_t = ExtentDataValue::Extent {
            len: 3 * BLOCK_SIZE,
            digest: dig_t,
            block_offset: 0,
        }
        .encode()
        .unwrap();
        {
            let mut item = block_on(fs.load_inode(DEFAULT_SUBVOL, ino_t))
                .unwrap()
                .unwrap();
            item.size = (3 * BLOCK_SIZE) as u64;
            let mut st = fs.state.borrow_mut();
            st.stage_dirty_block(dig_t, Rc::new(multi_t));
            st.overlay_mut(DEFAULT_SUBVOL)
                .put(TreeKey::extent_data(ino_t, 0), ext_t);
            st.overlay_mut(DEFAULT_SUBVOL)
                .put(TreeKey::inode_item(ino_t), item.encode());
            st.user_modified = true;
        }
        let trunc_len = 2 * u64::from(BLOCK_SIZE) + 17;
        block_on(fs.set_len(&o_trunc, trunc_len)).unwrap();

        // Commit, drop caches, and verify BOTH split files read back intact from PackStore!
        block_on(fs.commit_tx_group()).unwrap();
        block_on(fs.release(&o_write)).unwrap();
        block_on(fs.release(&o_trunc)).unwrap();
        block_on(fs.close_clean()).unwrap();

        let report = block_on(verify_volume(&*hs, &*ps, &vol)).unwrap();
        assert!(report.ok, "fsck errors: {:?}", report.errors);

        let ro = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        let mut ro_opt = OpenOptions::new();
        ro_opt.read(true);

        let w_ent = block_on(ro.lookup(&admin, &ro.root(), "split_write.bin")).unwrap();
        let w_fd = block_on(ro.open(&admin, &w_ent.handle, &ro_opt)).unwrap();
        let mut buf = vec![0u8; 3 * BLOCK_SIZE as usize];
        let mut off = 0;
        while off < buf.len() {
            let n = block_on(ro.read_at(&w_fd, &mut buf[off..], off as u64)).unwrap();
            assert!(n > 0);
            off += n;
        }
        assert!(buf[0..BLOCK_SIZE as usize].iter().all(|&b| b == 0x11));
        assert_eq!(
            &buf[BLOCK_SIZE as usize + 8..BLOCK_SIZE as usize + 12],
            b"MID!"
        );
        assert_eq!(buf[BLOCK_SIZE as usize], 0x22);
        assert!(buf[2 * BLOCK_SIZE as usize..].iter().all(|&b| b == 0x33));
        block_on(ro.release(&w_fd)).unwrap();

        let t_ent = block_on(ro.lookup(&admin, &ro.root(), "split_trunc.bin")).unwrap();
        assert_eq!(t_ent.metadata.size, trunc_len);
        let t_fd = block_on(ro.open(&admin, &t_ent.handle, &ro_opt)).unwrap();
        let mut tbuf = vec![0u8; trunc_len as usize];
        let mut toff = 0;
        while toff < tbuf.len() {
            let n = block_on(ro.read_at(&t_fd, &mut tbuf[toff..], toff as u64)).unwrap();
            assert!(n > 0);
            toff += n;
        }
        assert!(tbuf[0..BLOCK_SIZE as usize].iter().all(|&b| b == 0x44));
        assert!(
            tbuf[BLOCK_SIZE as usize..2 * BLOCK_SIZE as usize]
                .iter()
                .all(|&b| b == 0x55)
        );
        assert!(tbuf[2 * BLOCK_SIZE as usize..].iter().all(|&b| b == 0x66));
        block_on(ro.release(&t_fd)).unwrap();
    }

    #[test]
    fn codex_14_on_dirty_fires_on_first_dirty_transition_and_after_commit() {
        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-codex-14-cb".into());
        let clock_sec = Rc::new(Cell::new(10_000u64));
        let clock_ref = Rc::clone(&clock_sec);
        let clock: CowFsClock = Rc::new(move || Timespec {
            sec: clock_ref.get(),
            nsec: 0,
        });

        block_on(CowFs::format_volume(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            clock(),
        ))
        .unwrap();

        type WeakMemCowFs = std::rc::Weak<CowFs<MemoryHeadStore, MemoryPackStore>>;
        let fires = Rc::new(Cell::new(0u32));
        let observed_ms: Rc<RefCell<Vec<Option<u64>>>> = Rc::new(RefCell::new(Vec::new()));
        let fs_slot: Rc<RefCell<Option<WeakMemCowFs>>> = Rc::new(RefCell::new(None));

        let fires_cb = Rc::clone(&fires);
        let observed_cb = Rc::clone(&observed_ms);
        let slot_cb = Rc::clone(&fs_slot);
        let config = CowFsConfig::local_browser(clock).with_on_dirty(Rc::new(move || {
            fires_cb.set(fires_cb.get() + 1);
            // Re-entrantly query `ms_until_dirty_deadline()` to prove `RefCell` borrow was dropped!
            let ms = slot_cb
                .borrow()
                .as_ref()
                .and_then(std::rc::Weak::upgrade)
                .and_then(|fs| fs.ms_until_dirty_deadline());
            observed_cb.borrow_mut().push(ms);
        }));

        let fs = Rc::new(
            block_on(CowFs::open(
                hs.clone(),
                ps.clone(),
                vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                config,
            ))
            .unwrap(),
        );
        *fs_slot.borrow_mut() = Some(Rc::downgrade(&fs));
        assert_eq!(fires.get(), 0);

        let admin = Cred::root();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);

        // First write transitions clean -> dirty: callback fires exactly once and observes ~5000ms.
        let (_, fd1) = block_on(fs.create(&admin, &fs.root(), "a.txt", 0o644, &opts)).unwrap();
        block_on(fs.write_at(&fd1, b"hello", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fd1)).unwrap();
        assert_eq!(fires.get(), 1);
        assert_eq!(*observed_ms.borrow(), vec![Some(5_000)]);

        // Additional writes while already dirty MUST NOT re-fire `on_dirty`.
        clock_sec.set(10_002);
        let (_, fd2) = block_on(fs.create(&admin, &fs.root(), "b.txt", 0o644, &opts)).unwrap();
        block_on(fs.write_at(&fd2, b"world", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fd2)).unwrap();
        assert_eq!(fires.get(), 1);

        // Commit resets dirty state; next write MUST fire `on_dirty` again!
        block_on(fs.commit_tx_group()).unwrap();
        assert_eq!(fs.ms_until_dirty_deadline(), None);

        clock_sec.set(10_010);
        let (_, fd3) = block_on(fs.create(&admin, &fs.root(), "c.txt", 0o644, &opts)).unwrap();
        block_on(fs.write_at(&fd3, b"again", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fd3)).unwrap();
        assert_eq!(fires.get(), 2);
        assert_eq!(*observed_ms.borrow(), vec![Some(5_000), Some(5_000)]);

        block_on(fs.close_clean()).unwrap();
    }

    struct FaultyCommitHeadStore {
        inner: Rc<MemoryHeadStore>,
        fail_next_commit: Cell<Option<Errno>>,
    }

    impl HeadStore for FaultyCommitHeadStore {
        fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
            self.inner.format_version()
        }
        fn create_volume<'a>(
            &'a self,
            head: &'a VolumeHead,
            initial_nodes: &'a [(Digest, Vec<u8>)],
        ) -> BoxFuture<'a, VolumeHead> {
            self.inner.create_volume(head, initial_nodes)
        }
        fn grace_window_secs(&self) -> u64 {
            self.inner.grace_window_secs()
        }
        fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
            self.inner.read_head(volume)
        }
        fn pin_ro_root<'a>(
            &'a self,
            volume: &'a VolumeId,
            snapshot: Option<&'a str>,
        ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
            self.inner.pin_ro_root(volume, snapshot)
        }
        fn unpin_ro_root<'a>(&'a self, pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
            self.inner.unpin_ro_root(pin)
        }
        fn acquire_writer<'a>(
            &'a self,
            volume: &'a VolumeId,
            mode: WriterMode,
        ) -> BoxFuture<'a, WriterLease> {
            self.inner.acquire_writer(volume, mode)
        }
        fn renew_writer<'a>(&'a self, lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
            self.inner.renew_writer(lease)
        }
        fn release_writer<'a>(&'a self, lease: WriterLease) -> BoxFuture<'a, ()> {
            self.inner.release_writer(lease)
        }
        fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
            self.inner.get_node(digest)
        }
        fn lookup_block<'a>(
            &'a self,
            digest: &'a Digest,
        ) -> BoxFuture<'a, Option<cowtree::BlockLoc>> {
            self.inner.lookup_block(digest)
        }
        fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
            if let Some(err) = self.fail_next_commit.take() {
                return Box::pin(async move { Err(err) });
            }
            self.inner.commit_head(req)
        }
        fn create_snapshot<'a>(
            &'a self,
            volume: &'a VolumeId,
            name: &'a str,
            head: &'a VolumeHead,
            now: Timespec,
        ) -> BoxFuture<'a, SnapshotRecord> {
            self.inner.create_snapshot(volume, name, head, now)
        }
        fn get_snapshot<'a>(
            &'a self,
            volume: &'a VolumeId,
            name: &'a str,
        ) -> BoxFuture<'a, SnapshotRecord> {
            self.inner.get_snapshot(volume, name)
        }
        fn list_snapshots<'a>(
            &'a self,
            volume: &'a VolumeId,
        ) -> BoxFuture<'a, Vec<SnapshotRecord>> {
            self.inner.list_snapshots(volume)
        }
        fn delete_snapshot<'a>(&'a self, volume: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
            self.inner.delete_snapshot(volume, name)
        }
        fn fork_volume<'a>(&'a self, req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
            self.inner.fork_volume(req)
        }
        fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
            self.inner.delete_volume(volume)
        }
        fn delete_volume_with_lease<'a>(
            &'a self,
            lease: WriterLease,
            only_if_unmodified_ephemeral: bool,
        ) -> BoxFuture<'a, bool> {
            self.inner
                .delete_volume_with_lease(lease, only_if_unmodified_ephemeral)
        }
        fn reformat_volume_with_lease<'a>(
            &'a self,
            lease: WriterLease,
            new_head: &'a VolumeHead,
            initial_nodes: &'a [(Digest, Vec<u8>)],
        ) -> BoxFuture<'a, VolumeHead> {
            self.inner
                .reformat_volume_with_lease(lease, new_head, initial_nodes)
        }
        fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn cowtree::GcLockGuard>> {
            self.inner.acquire_gc_lock(exclusive)
        }
        fn list_all_roots(&self) -> BoxFuture<'_, Vec<cowtree::GcRoot>> {
            self.inner.list_all_roots()
        }
        fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<cowtree::PackId>> {
            self.inner.list_indexed_packs()
        }
        fn prune_abandoned_ephemeral_forks(
            &self,
            now: Timespec,
            grace_window_secs: u64,
        ) -> BoxFuture<'_, usize> {
            self.inner
                .prune_abandoned_ephemeral_forks(now, grace_window_secs)
        }
        fn sweep_metadata<'a>(
            &'a self,
            keep_nodes: &'a HashSet<Digest>,
            keep_packs: &'a HashSet<cowtree::PackId>,
            now: Timespec,
            grace_window_secs: u64,
        ) -> BoxFuture<'a, Vec<cowtree::PackId>> {
            self.inner
                .sweep_metadata(keep_nodes, keep_packs, now, grace_window_secs)
        }
    }

    #[test]
    fn codex_14_failed_commit_preserves_dirty_deadline_for_retry() {
        let mem = Rc::new(MemoryHeadStore::new());
        let hs = Rc::new(FaultyCommitHeadStore {
            inner: Rc::clone(&mem),
            fail_next_commit: Cell::new(None),
        });
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-codex-14-retry".into());
        let clock_sec = Rc::new(Cell::new(30_000u64));
        let clock_ref = Rc::clone(&clock_sec);
        let clock: CowFsClock = Rc::new(move || Timespec {
            sec: clock_ref.get(),
            nsec: 0,
        });
        block_on(CowFs::format_volume(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            clock(),
        ))
        .unwrap();

        let fires = Rc::new(Cell::new(0u32));
        let fires_cb = Rc::clone(&fires);
        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(clock)
                .with_on_dirty(Rc::new(move || fires_cb.set(fires_cb.get() + 1))),
        ))
        .unwrap();

        let admin = Cred::root();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);

        // 1. Transient `ENOSPC` during `flush_if_dirty_deadline_elapsed()` MUST preserve
        //    `first_dirty_at` and re-notify `on_dirty` so retry succeeds!
        let (_, fd1) = block_on(fs.create(&admin, &fs.root(), "retry1.txt", 0o644, &opts)).unwrap();
        block_on(fs.write_at(&fd1, b"first", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fd1)).unwrap();
        assert_eq!(fires.get(), 1);

        clock_sec.set(30_005);
        hs.fail_next_commit.set(Some(Errno::ENOSPC));
        assert_eq!(
            block_on(fs.flush_if_dirty_deadline_elapsed()),
            Err(Errno::ENOSPC)
        );
        assert!(
            fs.dirty_deadline_elapsed(),
            "ENOSPC must preserve dirty deadline"
        );
        assert_eq!(fs.ms_until_dirty_deadline(), Some(0));
        assert!(fires.get() >= 2, "rollback should re-notify on_dirty");
        assert_eq!(block_on(mem.read_head(&vol)).unwrap().epoch, 0);

        // Subsequent retry succeeds cleanly and advances epoch to 1.
        assert_eq!(block_on(fs.flush_if_dirty_deadline_elapsed()), Ok(true));
        assert_eq!(block_on(mem.read_head(&vol)).unwrap().epoch, 1);
        assert!(!fs.dirty_deadline_elapsed());
        assert_eq!(fs.ms_until_dirty_deadline(), None);

        // 2. Ambiguous `EIO` during `flush_if_dirty_deadline_elapsed()` MUST retain pending commit
        //    and keep `dirty_deadline_elapsed() == true` for idempotent retry!
        clock_sec.set(30_010);
        let fires_before_eio = fires.get();
        let (_, fd2) = block_on(fs.create(&admin, &fs.root(), "retry2.txt", 0o644, &opts)).unwrap();
        block_on(fs.write_at(&fd2, b"second", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fd2)).unwrap();
        assert_eq!(fires.get(), fires_before_eio + 1);

        clock_sec.set(30_015);
        hs.fail_next_commit.set(Some(Errno::EIO));
        assert_eq!(
            block_on(fs.flush_if_dirty_deadline_elapsed()),
            Err(Errno::EIO)
        );
        assert!(
            fs.dirty_deadline_elapsed(),
            "EIO must keep dirty deadline active"
        );
        assert_eq!(fs.ms_until_dirty_deadline(), Some(500));
        assert!(fires.get() >= fires_before_eio + 2);

        assert_eq!(block_on(fs.flush_if_dirty_deadline_elapsed()), Ok(true));
        assert_eq!(block_on(mem.read_head(&vol)).unwrap().epoch, 2);
        assert_eq!(fs.ms_until_dirty_deadline(), None);

        block_on(fs.close_clean()).unwrap();
    }

    #[test]
    fn async_mutex_wakes_single_waiter_fifo_and_passes_baton_on_cancel() {
        use std::future::Future;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Wake, Waker};

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mutex = AsyncMutex::default();
        let g0 = block_on(mutex.lock());

        let c1 = Arc::new(CountWake(AtomicUsize::new(0)));
        let c2 = Arc::new(CountWake(AtomicUsize::new(0)));
        let c3 = Arc::new(CountWake(AtomicUsize::new(0)));
        let w1 = Waker::from(Arc::clone(&c1));
        let w2 = Waker::from(Arc::clone(&c2));
        let w3 = Waker::from(Arc::clone(&c3));
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        let mut cx3 = Context::from_waker(&w3);

        let mut f1 = Box::pin(mutex.lock());
        let mut f2 = Box::pin(mutex.lock());
        let mut f3 = Box::pin(mutex.lock());
        assert!(f1.as_mut().poll(&mut cx1).is_pending());
        assert!(f2.as_mut().poll(&mut cx2).is_pending());
        assert!(f3.as_mut().poll(&mut cx3).is_pending());

        // Dropping g0 must wake ONLY waiter 1 (not 2 or 3!).
        drop(g0);
        assert_eq!(c1.0.load(Ordering::SeqCst), 1);
        assert_eq!(c2.0.load(Ordering::SeqCst), 0);
        assert_eq!(c3.0.load(Ordering::SeqCst), 0);

        // Cancel waiter 1 before it polls -> baton must immediately pass to waiter 2 ONLY!
        drop(f1);
        assert_eq!(c2.0.load(Ordering::SeqCst), 1);
        assert_eq!(c3.0.load(Ordering::SeqCst), 0);

        let Poll::Ready(g2) = f2.as_mut().poll(&mut cx2) else {
            panic!("waiter 2 must acquire after waiter 1 cancellation");
        };
        assert!(f3.as_mut().poll(&mut cx3).is_pending());
        drop(g2);
        assert_eq!(c3.0.load(Ordering::SeqCst), 1);
        assert!(matches!(f3.as_mut().poll(&mut cx3), Poll::Ready(_)));
    }

    #[test]
    fn untouched_ephemeral_fork_with_inherited_orphan_prunes_cleanly() {
        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let base_vol = VolumeId("base-with-orphan".into());
        let now = Timespec { sec: 500, nsec: 0 };
        let clock: CowFsClock = Rc::new(move || now);
        block_on(CowFs::format_volume(
            &*hs,
            &*ps,
            base_vol.clone(),
            0,
            0,
            0o755,
            now,
        ))
        .unwrap();

        // Create and unlink an open file, then commit while it is still open so an ORPHAN_ITEM
        // is persisted in the base volume root.
        let base = block_on(CowFs::open(
            Rc::clone(&hs),
            Rc::clone(&ps),
            base_vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(Rc::clone(&clock)),
        ))
        .unwrap();
        let root_cred = Cred::root();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        let (_, open) = block_on(base.create(&root_cred, &base.root(), "orphan.bin", 0o600, &opts))
            .unwrap();
        block_on(base.write_at(&open, b"orphan-data", WriteAt::Offset(0))).unwrap();
        block_on(base.unlink(&root_cred, &base.root(), "orphan.bin")).unwrap();
        block_on(base.commit_tx_group()).unwrap();
        let base_root = block_on(hs.read_head(&base_vol)).unwrap().root;

        // Fork an ephemeral copy (`ephemeral_if_unmodified = true`) from the root with the orphan.
        let fork_vol = VolumeId("ephemeral-fork".into());
        block_on(hs.fork_volume(&ForkRequest {
            source_volume: base_vol.clone(),
            source_snapshot: None,
            source_root: base_root,
            new_volume: fork_vol.clone(),
            ephemeral_if_unmodified: true,
            created_at: now,
        }))
        .unwrap();
        block_on(base.release(&open)).unwrap();
        block_on(base.close_clean()).unwrap();

        // Open the ephemeral fork RW without writing anything: mount MUST NOT flip it modified!
        let fork = block_on(CowFs::open(
            Rc::clone(&hs),
            Rc::clone(&ps),
            fork_vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(Rc::clone(&clock)),
        ))
        .unwrap();
        let head_after_mount = block_on(hs.read_head(&fork_vol)).unwrap();
        assert!(!head_after_mount.modified);
        assert_eq!(head_after_mount.epoch, 0);

        // Clean close MUST auto-prune the untouched ephemeral fork!
        block_on(fork.close_clean()).unwrap();
        assert_eq!(block_on(hs.read_head(&fork_vol)), Err(Errno::ENOENT));
    }

    #[test]
    fn posix_locks_are_process_keyed_and_released_on_any_fd_close_while_flock_stays_ofd() {
        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-posix-lock-owner".into());
        let now = Timespec { sec: 1000, nsec: 0 };
        let clock: CowFsClock = Rc::new(move || now);
        block_on(CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, now)).unwrap();
        let fs = Rc::new(
            block_on(CowFs::open(
                hs,
                ps,
                vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(clock),
            ))
            .unwrap(),
        );
        let fs_dyn: Rc<dyn Filesystem> = fs.clone();
        let root_cred = Cred::root();
        let releases = vfs::ReleaseQueue::new();
        let mut rw = OpenOptions::new();
        rw.read(true).write(true).create(true);
        let (entry, o1) = block_on(fs.create(&root_cred, &fs.root(), "lock.dat", 0o666, &rw)).unwrap();
        let o2 = block_on(fs.open(&root_cred, &entry.handle, &rw)).unwrap();
        let o3 = block_on(fs.open(&root_cred, &entry.handle, &rw)).unwrap();

        let mut proc1 = vfs::FdTable::new();
        let mut proc2 = vfs::FdTable::new();
        let fd1 = proc1
            .insert(
                vfs::FileRef::new(fs_dyn.clone(), o1, entry.handle.clone(), root_cred.clone(), &rw, &releases),
                false,
            )
            .unwrap();
        let fd2 = proc1
            .insert(
                vfs::FileRef::new(fs_dyn.clone(), o2, entry.handle.clone(), root_cred.clone(), &rw, &releases),
                false,
            )
            .unwrap();
        let p2_fd = proc2
            .insert(
                vfs::FileRef::new(fs_dyn.clone(), o3, entry.handle.clone(), root_cred.clone(), &rw, &releases),
                false,
            )
            .unwrap();

        let r0 = LockRange::new(0, Some(64)).unwrap();
        let r1 = LockRange::new(32, Some(96)).unwrap();

        // Independent opens in proc1 share POSIX lock ownership (no self-conflict) while Flock conflicts!
        block_on(proc1.get(fd1).unwrap().try_lock(LockFamily::Posix, LockKind::Exclusive, r0)).unwrap();
        block_on(proc1.get(fd2).unwrap().try_lock(LockFamily::Posix, LockKind::Exclusive, r1)).unwrap();
        assert_eq!(
            block_on(proc1.get(fd2).unwrap().test_lock(LockKind::Exclusive, r0)).unwrap(),
            None
        );
        block_on(proc1.get(fd1).unwrap().try_lock(LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE))
            .unwrap();
        assert_eq!(
            block_on(proc1.get(fd2).unwrap().try_lock(LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EAGAIN)
        );

        // proc2 sees the merged POSIX lock [0, 96) owned by proc1.
        let conflict = block_on(proc2.get(p2_fd).unwrap().test_lock(LockKind::Shared, r0))
            .unwrap()
            .unwrap();
        assert_eq!(conflict.owner, proc1.posix_owner());
        assert_eq!(conflict.range, LockRange::new(0, Some(96)).unwrap());
        assert_eq!(
            block_on(proc2.get(p2_fd).unwrap().try_lock(LockFamily::Posix, LockKind::Exclusive, r0)),
            Err(Errno::EAGAIN)
        );

        // Closing `fd2` in proc1 releases ALL of proc1's POSIX locks on the inode, keeping `fd1`'s Flock!
        block_on(proc1.close(fd2)).unwrap();
        block_on(proc2.get(p2_fd).unwrap().try_lock(LockFamily::Posix, LockKind::Exclusive, r0)).unwrap();
        assert_eq!(
            block_on(proc2.get(p2_fd).unwrap().try_lock(LockFamily::Flock, LockKind::Shared, LockRange::WHOLE)),
            Err(Errno::EAGAIN)
        );

        block_on(proc1.close_all());
        block_on(proc2.get(p2_fd).unwrap().try_lock(LockFamily::Flock, LockKind::Exclusive, LockRange::WHOLE))
            .unwrap();
        block_on(proc2.close_all());
        block_on(fs.close_clean()).unwrap();
    }

    #[test]
    fn encrypted_root_envelopes_emit_exact_subvolume_levels_not_wildcard() {
        use cowtree::{
            ENVELOPE_EDGE_LEVEL_ANY, LineageId, LineageKeyring, VolumeDek,
            inspect_outer_envelope_verified,
        };
        use std::sync::Arc;

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("enc-levels-vol".into());
        let now = Timespec { sec: 10, nsec: 0 };
        let lineage = LineageId([0x71; 16]);
        let dek = VolumeDek::from_bytes([0x82; 32]);
        let mut kr = LineageKeyring::new();
        kr.insert(lineage, 1, dek).unwrap();
        let crypto = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr)).unwrap();

        let init_head = block_on(CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&crypto),
        ))
        .unwrap();
        let init_raw = block_on(hs.get_node(&init_head.root)).unwrap();
        let init_meta = inspect_outer_envelope_verified(&init_head.root, &init_raw).unwrap();
        assert_eq!(init_meta.outer_edges.len(), 1);
        assert_eq!(init_meta.outer_edges[0].1, 0);
        assert_ne!(init_meta.outer_edges[0].1, ENVELOPE_EDGE_LEVEL_ANY);

        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)).with_crypto(crypto),
        ))
        .unwrap();

        // Populate enough inline files in "@" so the B+tree splits beyond leaf level 0 (>= 1).
        let cred = Cred::root();
        let root_h = fs.root();
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).create(true);
        let payload = vec![0x5au8; 512];
        for i in 0..80u32 {
            let (_, open) = block_on(fs.create(
                &cred,
                &root_h,
                &format!("file_{i:03}_padding_to_split_cowe_leaf.bin"),
                0o644,
                &open_opts,
            ))
            .unwrap();
            block_on(fs.write_at(&open, &payload, WriteAt::Offset(0))).unwrap();
            block_on(fs.release(&open)).unwrap();
        }
        let split_head = block_on(fs.commit_tx_group()).unwrap();
        let split_raw = block_on(hs.get_node(&split_head.root)).unwrap();
        let split_meta = inspect_outer_envelope_verified(&split_head.root, &split_raw).unwrap();
        assert_eq!(split_meta.outer_edges.len(), 1);
        let (sv_digest, sv_lvl) = split_meta.outer_edges[0];
        assert!(sv_lvl >= 1, "expected split tree level >= 1, got {sv_lvl}");
        assert_ne!(sv_lvl, ENVELOPE_EDGE_LEVEL_ANY);
        let sv_raw = block_on(hs.get_node(&sv_digest)).unwrap();
        let sv_meta = inspect_outer_envelope_verified(&sv_digest, &sv_raw).unwrap();
        assert_eq!(sv_lvl, sv_meta.node_level);

        // Creating a second empty subvolume (`@home`, level 0) must keep exact levels for both!
        block_on(fs.create_subvol("@home", 0o755)).unwrap();
        let multi_head = fs.current_head();
        let multi_raw = block_on(hs.get_node(&multi_head.root)).unwrap();
        let multi_meta = inspect_outer_envelope_verified(&multi_head.root, &multi_raw).unwrap();
        assert_eq!(multi_meta.outer_edges.len(), 2);
        for (edge_digest, edge_lvl) in &multi_meta.outer_edges {
            assert_ne!(*edge_lvl, ENVELOPE_EDGE_LEVEL_ANY);
            let child_raw = block_on(hs.get_node(edge_digest)).unwrap();
            let child_meta = inspect_outer_envelope_verified(edge_digest, &child_raw).unwrap();
            assert_eq!(*edge_lvl, child_meta.node_level);
        }

        block_on(fs.close_clean()).unwrap();
    }

    #[test]
    fn lock_and_purge_blocks_cached_open_handle_and_dirty_reads() {
        use cowtree::{LineageId, LineageKeyring, VolumeDek};
        use std::sync::Arc;

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("enc-lock-vol".into());
        let now = Timespec { sec: 20, nsec: 0 };
        let lineage = LineageId([0x91; 16]);
        let dek = VolumeDek::from_bytes([0xa2; 32]);
        let mut kr = LineageKeyring::new();
        kr.insert(lineage, 1, dek).unwrap();
        let keyring_arc = Arc::new(kr);
        let weak_kr = Arc::downgrade(&keyring_arc);
        let crypto = VolumeCryptoContext::encrypted_rw(lineage, 1, keyring_arc).unwrap();

        block_on(CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&crypto),
        ))
        .unwrap();
        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)).with_crypto(crypto),
        ))
        .unwrap();

        let cred = Cred::root();
        let root_h = fs.root();
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(true).create(true);

        // 1. Committed outline file (cached in clean_data + tree_lru after read).
        let committed_data = vec![0x33u8; 70 * 1024];
        let (committed_entry, committed_open) =
            block_on(fs.create(&cred, &root_h, "committed.bin", 0o600, &open_opts)).unwrap();
        block_on(fs.write_at(&committed_open, &committed_data, WriteAt::Offset(0))).unwrap();
        block_on(fs.commit_tx_group()).unwrap();
        let mut buf = vec![0u8; 64];
        assert_eq!(
            block_on(fs.read_at(&committed_open, &mut buf, 0)).unwrap(),
            64
        );
        assert_eq!(&buf[..], &[0x33u8; 64]);

        // 2. Dirty uncommitted inline + outline file kept open across lock.
        let dirty_data = vec![0x77u8; 68 * 1024];
        let (dirty_entry, dirty_open) =
            block_on(fs.create(&cred, &root_h, "dirty.bin", 0o600, &open_opts)).unwrap();
        block_on(fs.write_at(&dirty_open, &dirty_data, WriteAt::Offset(0))).unwrap();
        assert!(fs.arena_stats().dirty_bytes > 0);

        // Lock & purge plaintext caches + dirty overlays + DEKs.
        fs.lock_and_purge_plaintext_caches();
        assert!(fs.crypto_is_locked());
        assert_eq!(weak_kr.strong_count(), 0);
        let stats = fs.arena_stats();
        assert_eq!(stats.tree_lru_bytes, 0);
        assert_eq!(stats.clean_data_bytes, 0);
        assert_eq!(stats.dirty_bytes, 0);

        // (a) Lookup/stat/readdir/getxattr/statfs on cached paths return EACCES.
        assert_eq!(
            block_on(fs.lookup(&cred, &root_h, "committed.bin")),
            Err(Errno::EACCES)
        );
        assert_eq!(
            block_on(fs.metadata(&cred, &committed_entry.handle)),
            Err(Errno::EACCES)
        );
        assert_eq!(block_on(fs.read_dir(&cred, &root_h)), Err(Errno::EACCES));
        assert_eq!(
            block_on(fs.getxattr(&cred, &committed_entry.handle, "user.secret")),
            Err(Errno::EACCES)
        );
        assert_eq!(block_on(fs.statfs(&cred)), Err(Errno::EACCES));

        // (b) Existing open handle reads & metadata fail closed with EACCES.
        assert_eq!(
            block_on(fs.read_at(&committed_open, &mut buf, 0)),
            Err(Errno::EACCES)
        );
        assert_eq!(
            block_on(fs.open_metadata(&committed_open)),
            Err(Errno::EACCES)
        );

        // (c) Dirty uncommitted write handle & lookup fail closed with EACCES.
        assert_eq!(
            block_on(fs.read_at(&dirty_open, &mut buf, 0)),
            Err(Errno::EACCES)
        );
        assert_eq!(
            block_on(fs.metadata(&cred, &dirty_entry.handle)),
            Err(Errno::EACCES)
        );
        assert_eq!(
            block_on(fs.write_at(&dirty_open, b"more", WriteAt::Offset(0))),
            Err(Errno::EACCES)
        );
        assert_eq!(block_on(fs.commit_tx_group()), Err(Errno::EACCES));

        // Releasing handles and closing mount cleanly still works without leaking or panicking.
        block_on(fs.release(&committed_open)).unwrap();
        block_on(fs.release(&dirty_open)).unwrap();
        block_on(fs.close_clean()).unwrap();
    }

    #[test]
    fn refresh_ro_locked_mid_await_drops_keyring_and_never_repopulates_arena() {
        use cowtree::{
            BlockLoc, GcLockGuard, GcRoot, LineageId, LineageKeyring, PackId, RoPinGuard,
            VolumeDek,
        };
        use std::collections::HashSet;
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::task::{Context, Poll, Waker};

        struct GatedHeadStore {
            inner: Rc<MemoryHeadStore>,
            gate: Rc<Cell<bool>>,
            gate_get_node: Rc<Cell<bool>>,
            gate_on_digest: Rc<RefCell<Option<Digest>>>,
        }
        struct WaitBytes {
            gate: Rc<Cell<bool>>,
            bytes: Vec<u8>,
        }
        impl Future for WaitBytes {
            type Output = Result<Vec<u8>>;
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                if self.gate.get() {
                    Poll::Ready(Ok(self.bytes.clone()))
                } else {
                    Poll::Pending
                }
            }
        }
        impl HeadStore for GatedHeadStore {
            fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
                self.inner.format_version()
            }
            fn grace_window_secs(&self) -> u64 {
                self.inner.grace_window_secs()
            }
            fn read_head<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
                self.inner.read_head(v)
            }
            fn create_volume<'a>(
                &'a self,
                h: &'a VolumeHead,
                n: &'a [(Digest, Vec<u8>)],
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner.create_volume(h, n)
            }
            fn acquire_writer<'a>(
                &'a self,
                v: &'a VolumeId,
                m: WriterMode,
            ) -> BoxFuture<'a, WriterLease> {
                self.inner.acquire_writer(v, m)
            }
            fn renew_writer<'a>(&'a self, l: &'a mut WriterLease) -> BoxFuture<'a, ()> {
                self.inner.renew_writer(l)
            }
            fn release_writer<'a>(&'a self, l: WriterLease) -> BoxFuture<'a, ()> {
                self.inner.release_writer(l)
            }
            fn commit_head<'a>(&'a self, r: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
                self.inner.commit_head(r)
            }
            fn get_node<'a>(&'a self, d: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
                let bytes = block_on(self.inner.get_node(d)).unwrap();
                let should_gate = self.gate_get_node.get()
                    && self
                        .gate_on_digest
                        .borrow()
                        .is_none_or(|target| target == *d);
                if should_gate {
                    let gate = Rc::clone(&self.gate);
                    Box::pin(WaitBytes { gate, bytes })
                } else {
                    Box::pin(async move { Ok(bytes) })
                }
            }
            fn lookup_block<'a>(&'a self, d: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
                self.inner.lookup_block(d)
            }
            fn pin_ro_root<'a>(
                &'a self,
                v: &'a VolumeId,
                s: Option<&'a str>,
            ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
                self.inner.pin_ro_root(v, s)
            }
            fn unpin_ro_root<'a>(&'a self, p: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
                self.inner.unpin_ro_root(p)
            }
            fn create_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
                h: &'a VolumeHead,
                t: Timespec,
            ) -> BoxFuture<'a, SnapshotRecord> {
                self.inner.create_snapshot(v, n, h, t)
            }
            fn get_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
            ) -> BoxFuture<'a, SnapshotRecord> {
                self.inner.get_snapshot(v, n)
            }
            fn list_snapshots<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
                self.inner.list_snapshots(v)
            }
            fn delete_snapshot<'a>(&'a self, v: &'a VolumeId, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.delete_snapshot(v, n)
            }
            fn fork_volume<'a>(&'a self, r: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
                self.inner.fork_volume(r)
            }
            fn delete_volume<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, ()> {
                self.inner.delete_volume(v)
            }
            fn delete_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                only_if_unmodified_ephemeral: bool,
            ) -> BoxFuture<'a, bool> {
                self.inner
                    .delete_volume_with_lease(lease, only_if_unmodified_ephemeral)
            }
            fn reformat_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                new_head: &'a VolumeHead,
                initial_nodes: &'a [(Digest, Vec<u8>)],
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner
                    .reformat_volume_with_lease(lease, new_head, initial_nodes)
            }
            fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
                self.inner.acquire_gc_lock(exclusive)
            }
            fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
                self.inner.list_all_roots()
            }
            fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
                self.inner.list_indexed_packs()
            }
            fn prune_abandoned_ephemeral_forks(
                &self,
                now: Timespec,
                grace_window_secs: u64,
            ) -> BoxFuture<'_, usize> {
                self.inner
                    .prune_abandoned_ephemeral_forks(now, grace_window_secs)
            }
            fn sweep_metadata<'a>(
                &'a self,
                keep_nodes: &'a HashSet<Digest>,
                keep_packs: &'a HashSet<PackId>,
                now: Timespec,
                grace_window_secs: u64,
            ) -> BoxFuture<'a, Vec<PackId>> {
                self.inner
                    .sweep_metadata(keep_nodes, keep_packs, now, grace_window_secs)
            }
        }

        let inner_hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("enc-ro-refresh-lock".into());
        let now = Timespec { sec: 30, nsec: 0 };
        let lineage = LineageId([0x81; 16]);
        let dek = VolumeDek::from_bytes([0x82; 32]);
        let mut kr_rw = LineageKeyring::new();
        kr_rw.insert(lineage, 1, dek.clone()).unwrap();
        let crypto_rw = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr_rw)).unwrap();

        block_on(CowFs::format_volume_with_crypto(
            &*inner_hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&crypto_rw),
        ))
        .unwrap();

        let gate = Rc::new(Cell::new(true));
        let gate_get_node = Rc::new(Cell::new(false));
        let gate_on_digest = Rc::new(RefCell::new(None));
        let ro_hs = Rc::new(GatedHeadStore {
            inner: Rc::clone(&inner_hs),
            gate: Rc::clone(&gate),
            gate_get_node: Rc::clone(&gate_get_node),
            gate_on_digest: Rc::clone(&gate_on_digest),
        });

        // Open RO mount with its own tracked `Arc<LineageKeyring>`.
        let mut kr_ro = LineageKeyring::new();
        kr_ro.insert(lineage, 1, dek).unwrap();
        let ro_kr_arc = Arc::new(kr_ro);
        let weak_ro_kr = Arc::downgrade(&ro_kr_arc);
        let crypto_ro = VolumeCryptoContext::encrypted_ro(ro_kr_arc);
        let ro_fs = block_on(CowFs::open(
            ro_hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::new(move || now)).with_crypto(crypto_ro),
        ))
        .unwrap();
        let initial_epoch = ro_fs.current_head().epoch;

        // Commit a new version via a separate RW mount so `refresh_ro` must fetch new nodes.
        let rw_fs = block_on(CowFs::open(
            inner_hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)).with_crypto(crypto_rw),
        ))
        .unwrap();
        let cred = Cred::root();
        let mut wopts = OpenOptions::new();
        wopts.write(true).create(true);
        let (_, fh) = block_on(rw_fs.create(&cred, &rw_fs.root(), "new.txt", 0o600, &wopts)).unwrap();
        block_on(rw_fs.write_at(&fh, b"top-secret-refresh", WriteAt::Offset(0))).unwrap();
        block_on(rw_fs.release(&fh)).unwrap();
        let new_head = block_on(rw_fs.commit_tx_group()).unwrap();
        let new_sv_root = *rw_fs.state.borrow().root_obj.subvols.get("@").unwrap();
        block_on(rw_fs.close_clean()).unwrap();
        assert_ne!(new_head.epoch, initial_epoch);

        // Suspend `refresh_ro` specifically during the subvolume tree node fetch inside `root_generations`!
        gate.set(false);
        gate_get_node.set(true);
        *gate_on_digest.borrow_mut() = Some(new_sv_root);

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = Box::pin(ro_fs.refresh_ro());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

        // Lock mid-refresh: NO cloned `Arc<LineageKeyring>` may remain alive across `.await`!
        ro_fs.lock_and_purge_plaintext_caches();
        assert!(ro_fs.crypto_is_locked());
        assert_eq!(weak_ro_kr.strong_count(), 0);

        // Resume `refresh_ro`: MUST fail closed with EACCES and leave `arena` completely empty!
        gate.set(true);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(Errno::EACCES)));
        assert_eq!(ro_fs.arena_stats().tree_lru_bytes, 0);
        assert_eq!(ro_fs.arena_stats().clean_data_bytes, 0);
        assert_eq!(ro_fs.current_head().epoch, initial_epoch);
    }

    #[test]
    fn lock_during_uncertain_commit_zeroizes_plaintext_and_preserves_op_id_for_reconciliation() {
        use cowtree::store::{CommitOutcome, Publication};
        use cowtree::{
            BlockLoc, GcLockGuard, GcRoot, LineageId, LineageKeyring, PackId, RoPinGuard,
            VolumeDek,
        };
        use std::collections::HashSet;
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::task::{Context, Poll, Waker};

        /// Shared log of `(op_id, retry)` pairs, one per `publish_commit` call.
        type PublishCallLog = Rc<RefCell<Vec<([u8; 16], bool)>>>;

        struct UncertainHeadStore {
            inner: Rc<MemoryHeadStore>,
            gate: Rc<Cell<bool>>,
            /// `(op_id, retry)` for every `publish_commit` call.
            calls: PublishCallLog,
            /// Next mode: `0` = apply on server then return Uncertain, `1` = return receipt on matching op_id, `2` = return Aborted(EAGAIN).
            mode: Rc<Cell<u8>>,
            committed_receipts: Rc<RefCell<HashMap<[u8; 16], VolumeHead>>>,
        }
        struct WaitOutcome {
            gate: Rc<Cell<bool>>,
            outcome: Option<CommitOutcome>,
        }
        impl Future for WaitOutcome {
            type Output = CommitOutcome;
            fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                if self.gate.get() {
                    Poll::Ready(self.outcome.take().unwrap())
                } else {
                    Poll::Pending
                }
            }
        }
        impl HeadStore for UncertainHeadStore {
            fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
                self.inner.format_version()
            }
            fn grace_window_secs(&self) -> u64 {
                self.inner.grace_window_secs()
            }
            fn create_volume<'a>(
                &'a self,
                h: &'a VolumeHead,
                n: &'a [(Digest, Vec<u8>)],
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner.create_volume(h, n)
            }
            fn read_head<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
                self.inner.read_head(v)
            }
            fn commit_head<'a>(&'a self, r: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
                self.inner.commit_head(r)
            }
            fn publish_commit<'a>(&'a self, r: &'a CommitRequest, retry: bool) -> Publication<'a> {
                self.calls.borrow_mut().push((r.op_id, retry));
                let mode = self.mode.get();
                let gate = self.gate.clone();
                let inner = self.inner.clone();
                let receipts = self.committed_receipts.clone();
                let req = r.clone();
                Box::pin(async move {
                    if mode == 2 {
                        return WaitOutcome {
                            gate,
                            outcome: Some(CommitOutcome::Aborted(Errno::EAGAIN)),
                        }
                        .await;
                    }
                    // Clone the receipt out first so the `RefCell` borrow ends before `.await`.
                    let prior_receipt = if retry {
                        receipts.borrow().get(&req.op_id).cloned()
                    } else {
                        None
                    };
                    if let Some(prev) = prior_receipt {
                        return WaitOutcome {
                            gate,
                            outcome: Some(CommitOutcome::Committed(prev)),
                        }
                        .await;
                    }
                    let applied = inner.commit_head(&req).await;
                    let outcome = match applied {
                        Ok(head) => {
                            receipts.borrow_mut().insert(req.op_id, head.clone());
                            if mode == 0 {
                                CommitOutcome::Uncertain
                            } else {
                                CommitOutcome::Committed(head)
                            }
                        }
                        Err(e) => CommitOutcome::Aborted(e),
                    };
                    WaitOutcome {
                        gate,
                        outcome: Some(outcome),
                    }
                    .await
                })
            }
            fn acquire_writer<'a>(
                &'a self,
                v: &'a VolumeId,
                m: WriterMode,
            ) -> BoxFuture<'a, WriterLease> {
                self.inner.acquire_writer(v, m)
            }
            fn renew_writer<'a>(&'a self, l: &'a mut WriterLease) -> BoxFuture<'a, ()> {
                self.inner.renew_writer(l)
            }
            fn release_writer<'a>(&'a self, l: WriterLease) -> BoxFuture<'a, ()> {
                self.inner.release_writer(l)
            }
            fn get_node<'a>(&'a self, d: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
                self.inner.get_node(d)
            }
            fn lookup_block<'a>(&'a self, d: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
                self.inner.lookup_block(d)
            }
            fn pin_ro_root<'a>(
                &'a self,
                v: &'a VolumeId,
                s: Option<&'a str>,
            ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
                self.inner.pin_ro_root(v, s)
            }
            fn unpin_ro_root<'a>(&'a self, p: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
                self.inner.unpin_ro_root(p)
            }
            fn create_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
                h: &'a VolumeHead,
                t: Timespec,
            ) -> BoxFuture<'a, SnapshotRecord> {
                self.inner.create_snapshot(v, n, h, t)
            }
            fn get_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
            ) -> BoxFuture<'a, SnapshotRecord> {
                self.inner.get_snapshot(v, n)
            }
            fn list_snapshots<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
                self.inner.list_snapshots(v)
            }
            fn delete_snapshot<'a>(&'a self, v: &'a VolumeId, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.delete_snapshot(v, n)
            }
            fn fork_volume<'a>(&'a self, r: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
                self.inner.fork_volume(r)
            }
            fn delete_volume<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, ()> {
                self.inner.delete_volume(v)
            }
            fn delete_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                only_if_unmodified_ephemeral: bool,
            ) -> BoxFuture<'a, bool> {
                self.inner
                    .delete_volume_with_lease(lease, only_if_unmodified_ephemeral)
            }
            fn reformat_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                new_head: &'a VolumeHead,
                initial_nodes: &'a [(Digest, Vec<u8>)],
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner
                    .reformat_volume_with_lease(lease, new_head, initial_nodes)
            }
            fn acquire_gc_lock(&self, ex: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
                self.inner.acquire_gc_lock(ex)
            }
            fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
                self.inner.list_all_roots()
            }
            fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
                self.inner.list_indexed_packs()
            }
            fn prune_abandoned_ephemeral_forks(
                &self,
                now: Timespec,
                grace_window_secs: u64,
            ) -> BoxFuture<'_, usize> {
                self.inner
                    .prune_abandoned_ephemeral_forks(now, grace_window_secs)
            }
            fn sweep_metadata<'a>(
                &'a self,
                keep_nodes: &'a HashSet<Digest>,
                keep_packs: &'a HashSet<PackId>,
                now: Timespec,
                grace_window_secs: u64,
            ) -> BoxFuture<'a, Vec<PackId>> {
                self.inner
                    .sweep_metadata(keep_nodes, keep_packs, now, grace_window_secs)
            }
        }

        let inner_hs = Rc::new(MemoryHeadStore::new());
        let gate = Rc::new(Cell::new(true));
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mode = Rc::new(Cell::new(0u8));
        let hs = Rc::new(UncertainHeadStore {
            inner: inner_hs,
            gate: gate.clone(),
            calls: calls.clone(),
            mode: mode.clone(),
            committed_receipts: Rc::new(RefCell::new(HashMap::new())),
        });
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("h1-uncertain-reconcile".into());
        let now = Timespec { sec: 500, nsec: 0 };
        let lineage = LineageId([0x44; 16]);
        let dek = VolumeDek::from_bytes([0x55; 32]);
        let make_ctx = || {
            let mut kr = LineageKeyring::new();
            kr.insert(lineage, 1, dek.clone()).unwrap();
            let arc = Arc::new(kr);
            let weak = Arc::downgrade(&arc);
            let ctx = VolumeCryptoContext::encrypted_rw(lineage, 1, arc).unwrap();
            (ctx, weak)
        };
        let (ctx1, weak_kr1) = make_ctx();
        block_on(CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&ctx1),
        ))
        .unwrap();
        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)).with_crypto(ctx1),
        ))
        .unwrap();

        let cred = Cred::root();
        let mut wopts = OpenOptions::new();
        wopts.read(true).write(true).create(true);
        let secret = b"TOP-SECRET-UNCERTAIN-COMMIT-PAYLOAD-9876543210";
        let (ent, fh) = block_on(fs.create(&cred, &fs.root(), "receipt.txt", 0o600, &wopts)).unwrap();
        block_on(fs.write_at(&fh, secret, WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fh)).unwrap();

        // Suspend `publish_commit` while in flight (server applies commit, reply will be Uncertain).
        gate.set(false);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = Box::pin(fs.commit_tx_group());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(calls.borrow().len(), 1);
        let (dispatched_op_id, first_retry) = calls.borrow()[0];
        assert!(!first_retry);

        // Lock mid-await: DEKs and ALL plaintext caches/overlays MUST be dropped & zeroized,
        // while the non-secret `op_id` reconciliation state is preserved!
        fs.lock_and_purge_plaintext_caches();
        assert!(fs.crypto_is_locked());
        assert_eq!(weak_kr1.strong_count(), 0);
        assert_eq!(fs.arena_stats().tree_lru_bytes, 0);
        assert_eq!(fs.arena_stats().clean_data_bytes, 0);
        assert_eq!(fs.arena_stats().dirty_bytes, 0);
        assert_eq!(fs.pending_commit_op_id(), Some(dispatched_op_id));
        assert!(!fs.dirty_deadline_elapsed());
        assert_eq!(fs.ms_until_dirty_deadline(), None);

        // Resume `publish_commit` -> Uncertain (`EIO`): `op_id` remains preserved, zero plaintext retained.
        gate.set(true);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(Errno::EIO)));
        drop(fut);
        assert_eq!(fs.pending_commit_op_id(), Some(dispatched_op_id));
        {
            let st = fs.state.borrow();
            let c = st.committing.as_ref().expect("pending reconciliation must survive lock");
            assert!(c.overlays.is_empty());
            assert!(c.dirty_blocks.is_empty());
            let p = c.pending.as_ref().unwrap();
            assert!(p.next_root_obj.is_none(), "decoded next_root_obj must be scrubbed while locked");
            for (_, raw) in &p.commit_req.put_nodes {
                assert!(is_encrypted_envelope(raw));
                assert!(!raw.windows(secret.len()).any(|w| w == secret));
                assert!(!raw.windows(b"receipt.txt".len()).any(|w| w == b"receipt.txt"));
            }
        }

        // Calling commit while still locked returns EACCES without dropping the pending `op_id`.
        assert_eq!(block_on(fs.commit_tx_group()), Err(Errno::EACCES));
        assert_eq!(fs.pending_commit_op_id(), Some(dispatched_op_id));

        // Unlock vault and reconcile: MUST replay the exact same `op_id` with `retry = true`!
        let (ctx2, _weak_kr2) = make_ctx();
        fs.set_crypto(ctx2);
        mode.set(1);
        let reconciled = block_on(fs.commit_tx_group()).expect("uncertain commit must reconcile cleanly via preserved op_id");
        assert_eq!(reconciled.epoch, 1);
        assert_eq!(calls.borrow().len(), 2);
        assert_eq!(calls.borrow()[1], (dispatched_op_id, true));
        assert_eq!(fs.pending_commit_op_id(), None);
        assert!(!fs.state.borrow().fenced);

        // Verify committed file is readable after re-decoding root_obj from ciphertext!
        let mut ropts = OpenOptions::new();
        ropts.read(true);
        let rfh = block_on(fs.open(&cred, &ent.handle, &ropts)).unwrap();
        let mut buf = vec![0u8; 64];
        let n = block_on(fs.read_at(&rfh, &mut buf, 0)).unwrap();
        assert_eq!(&buf[..n], secret);
        block_on(fs.release(&rfh)).unwrap();

        // A definitively aborted commit while locked MUST clear `pending_commit_op_id()`.
        let (_, fh2) = block_on(fs.create(&cred, &fs.root(), "abort.txt", 0o600, &wopts)).unwrap();
        block_on(fs.write_at(&fh2, b"aborted-secret", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fh2)).unwrap();
        mode.set(2);
        gate.set(false);
        let mut fut2 = Box::pin(fs.commit_tx_group());
        assert!(matches!(fut2.as_mut().poll(&mut cx), Poll::Pending));
        fs.lock_and_purge_plaintext_caches();
        assert!(fs.pending_commit_op_id().is_some());
        gate.set(true);
        assert_eq!(fut2.as_mut().poll(&mut cx), Poll::Ready(Err(Errno::EAGAIN)));
        assert_eq!(fs.pending_commit_op_id(), None);
        block_on(fs.close_clean()).unwrap();
    }

    #[test]
    fn volume_role_layout_version_and_etc_sha384_root_xattr_helpers() {
        use cowtree::memory::{MemoryHeadStore, MemoryPackStore};

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let now = Timespec {
            sec: 1_765_000_000,
            nsec: 0,
        };
        let vol = VolumeId("dps-root-vol".into());

        // Reject invalid role on format_volume_with_role before creating volume.
        assert_eq!(
            block_on(CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                Some("sysroot"),
                Some("invalid-role"),
            )),
            Err(Errno::EINVAL)
        );

        block_on(CowFs::format_volume_with_role(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            Some("sysroot"),
            Some("root"),
        ))
        .unwrap();

        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();

        assert_eq!(block_on(fs.volume_role()).unwrap().as_deref(), Some("root"));
        assert_eq!(block_on(fs.layout_version()).unwrap(), None);
        assert_eq!(block_on(fs.etc_sha384()).unwrap(), None);

        // Verify all 5 valid DPS roles succeed and invalid ones fail EINVAL.
        for role in ["esp", "root", "usr", "var", "home"] {
            block_on(fs.set_volume_role(role)).unwrap();
            assert_eq!(block_on(fs.volume_role()).unwrap().as_deref(), Some(role));
        }
        for bad in ["", "ROOT", "boot", "tmp", "swap", "root\0"] {
            assert_eq!(block_on(fs.set_volume_role(bad)), Err(Errno::EINVAL));
        }

        // Layout version stamping + validation.
        block_on(fs.set_layout_version(AMUTABLE_LAYOUT_VERSION)).unwrap();
        assert_eq!(
            block_on(fs.layout_version()).unwrap().as_deref(),
            Some("amutable-v1")
        );
        assert_eq!(block_on(fs.set_layout_version("")), Err(Errno::EINVAL));
        assert_eq!(block_on(fs.set_layout_version("bad\nver")), Err(Errno::EINVAL));
        assert_eq!(
            block_on(fs.set_layout_version(&"x".repeat(65))),
            Err(Errno::EINVAL)
        );

        // etc_sha384 strict 96-hex lowercase validation.
        let digest_hex = "0123456789abcdef".repeat(6);
        block_on(fs.set_etc_sha384(&digest_hex)).unwrap();
        assert_eq!(
            block_on(fs.etc_sha384()).unwrap().as_deref(),
            Some(digest_hex.as_str())
        );
        assert_eq!(block_on(fs.set_etc_sha384("abcd")), Err(Errno::EINVAL));
        assert_eq!(
            block_on(fs.set_etc_sha384(&digest_hex.to_uppercase())),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            block_on(fs.set_etc_sha384(&"g".repeat(96))),
            Err(Errno::EINVAL)
        );

        // Persist across commit & RO reopen; verify setters fail with EROFS on RO mount.
        block_on(fs.set_volume_role("var")).unwrap();
        block_on(fs.commit_tx_group()).unwrap();
        block_on(fs.close_clean()).unwrap();

        let ro_fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        assert_eq!(block_on(ro_fs.volume_role()).unwrap().as_deref(), Some("var"));
        assert_eq!(
            block_on(ro_fs.layout_version()).unwrap().as_deref(),
            Some("amutable-v1")
        );
        assert_eq!(
            block_on(ro_fs.etc_sha384()).unwrap().as_deref(),
            Some(digest_hex.as_str())
        );
        assert_eq!(block_on(ro_fs.set_volume_role("home")), Err(Errno::EROFS));
        assert_eq!(
            block_on(ro_fs.set_layout_version("amutable-v2")),
            Err(Errno::EROFS)
        );
        assert_eq!(block_on(ro_fs.set_etc_sha384(&digest_hex)), Err(Errno::EROFS));
        drop(ro_fs);

        // Corrupted on-disk xattr values fail closed with EIO on read.
        let rw_fs = block_on(CowFs::open(
            hs,
            ps,
            vol,
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        let root_h = rw_fs.root();
        block_on(rw_fs.setxattr(
            &Cred::root(),
            &root_h,
            XATTR_COWFS_ROLE,
            b"bogus",
            XattrFlags::empty(),
        ))
        .unwrap();
        assert_eq!(block_on(rw_fs.volume_role()), Err(Errno::EIO));
        block_on(rw_fs.setxattr(
            &Cred::root(),
            &root_h,
            XATTR_COWFS_ETC_SHA384,
            b"not-hex",
            XattrFlags::empty(),
        ))
        .unwrap();
        assert_eq!(block_on(rw_fs.etc_sha384()), Err(Errno::EIO));
        block_on(rw_fs.close_clean()).unwrap();
    }

    #[test]
    fn repart_root_xattr_helpers_round_trip_and_validate() {
        use cowtree::memory::{MemoryHeadStore, MemoryPackStore};

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-repart-xattrs".into());
        let now = Timespec { sec: 500, nsec: 0 };
        block_on(CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, now)).unwrap();

        let fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();

        // Unset by default.
        assert_eq!(block_on(fs.repart_factory_reset()).unwrap(), None);
        assert_eq!(block_on(fs.repart_size_bytes()).unwrap(), None);
        assert_eq!(block_on(fs.repart_type()).unwrap(), None);
        assert_eq!(block_on(fs.repart_uuid()).unwrap(), None);

        // Set & read factory_reset ("yes"/"no") and size_bytes.
        block_on(fs.set_repart_factory_reset(true)).unwrap();
        assert_eq!(block_on(fs.repart_factory_reset()).unwrap(), Some(true));
        let root_h = fs.root();
        assert_eq!(
            block_on(fs.getxattr(&Cred::root(), &root_h, XATTR_REPART_FACTORY_RESET)).unwrap(),
            b"yes"
        );
        block_on(fs.set_repart_factory_reset(false)).unwrap();
        assert_eq!(block_on(fs.repart_factory_reset()).unwrap(), Some(false));
        assert_eq!(
            block_on(fs.getxattr(&Cred::root(), &root_h, XATTR_REPART_FACTORY_RESET)).unwrap(),
            b"no"
        );

        block_on(fs.set_repart_size_bytes(64 * 1024 * 1024)).unwrap();
        assert_eq!(
            block_on(fs.repart_size_bytes()).unwrap(),
            Some(64 * 1024 * 1024)
        );
        assert_eq!(
            block_on(fs.getxattr(&Cred::root(), &root_h, XATTR_REPART_SIZE_BYTES)).unwrap(),
            b"67108864"
        );

        for ty in VALID_REPART_TYPES {
            block_on(fs.set_repart_type(ty)).unwrap();
            assert_eq!(block_on(fs.repart_type()).unwrap().as_deref(), Some(ty));
        }
        assert_eq!(block_on(fs.set_repart_type("bogus")), Err(Errno::EINVAL));

        let uuid = "4d21b016-b534-45c2-a9fb-5c16e091fd2d";
        block_on(fs.set_repart_uuid(uuid)).unwrap();
        assert_eq!(block_on(fs.repart_uuid()).unwrap().as_deref(), Some(uuid));
        assert_eq!(
            block_on(fs.set_repart_uuid(&uuid.to_uppercase())),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            block_on(fs.set_repart_uuid("00000000-0000-0000-0000-000000000000")),
            Err(Errno::EINVAL)
        );
        assert_eq!(block_on(fs.set_repart_uuid("not-a-uuid")), Err(Errno::EINVAL));

        block_on(fs.set_repart_factory_reset(true)).unwrap();
        block_on(fs.commit_tx_group()).unwrap();
        block_on(fs.close_clean()).unwrap();

        // Read-only mount reads cleanly and rejects mutations with EROFS.
        let ro_fs = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        assert_eq!(block_on(ro_fs.repart_factory_reset()).unwrap(), Some(true));
        assert_eq!(
            block_on(ro_fs.repart_size_bytes()).unwrap(),
            Some(64 * 1024 * 1024)
        );
        assert_eq!(
            block_on(ro_fs.repart_type()).unwrap().as_deref(),
            Some("linux-generic")
        );
        assert_eq!(
            block_on(ro_fs.repart_uuid()).unwrap().as_deref(),
            Some(uuid)
        );
        assert_eq!(
            block_on(ro_fs.set_repart_factory_reset(false)),
            Err(Errno::EROFS)
        );
        assert_eq!(
            block_on(ro_fs.set_repart_size_bytes(1024)),
            Err(Errno::EROFS)
        );
        drop(ro_fs);

        // Corrupted xattrs fail closed with EIO.
        let rw_fs = block_on(CowFs::open(
            hs,
            ps,
            vol,
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        let root_h = rw_fs.root();
        block_on(rw_fs.setxattr(
            &Cred::root(),
            &root_h,
            XATTR_REPART_FACTORY_RESET,
            b"maybe",
            XattrFlags::empty(),
        ))
        .unwrap();
        assert_eq!(block_on(rw_fs.repart_factory_reset()), Err(Errno::EIO));

        block_on(rw_fs.setxattr(
            &Cred::root(),
            &root_h,
            XATTR_REPART_SIZE_BYTES,
            b"+123",
            XattrFlags::empty(),
        ))
        .unwrap();
        assert_eq!(block_on(rw_fs.repart_size_bytes()), Err(Errno::EIO));

        block_on(rw_fs.setxattr(
            &Cred::root(),
            &root_h,
            XATTR_REPART_TYPE,
            b"invalid",
            XattrFlags::empty(),
        ))
        .unwrap();
        assert_eq!(block_on(rw_fs.repart_type()), Err(Errno::EIO));

        block_on(rw_fs.setxattr(
            &Cred::root(),
            &root_h,
            XATTR_REPART_UUID,
            b"not-a-uuid",
            XattrFlags::empty(),
        ))
        .unwrap();
        assert_eq!(block_on(rw_fs.repart_uuid()), Err(Errno::EIO));
        block_on(rw_fs.close_clean()).unwrap();
    }

    #[test]
    fn btrfs_subvol_catalog_snapshots_ro_default_and_reopen() {
        use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
        use cowtree::{SUBVOL_FIRST_ID, SUBVOL_TOP_LEVEL_ID};

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-btrfs-subvol".into());
        let now = Timespec { sec: 1_700_000_000, nsec: 0 };
        block_on(CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, now)).unwrap();

        let fs = Rc::new(
            block_on(CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_browser(Rc::new(move || now)),
            ))
            .unwrap(),
        );

        // Initial default is `@` (id 256; `subvolid=5` maps to top-level `@`).
        assert_eq!(fs.default_subvol(), ("@".to_string(), SUBVOL_FIRST_ID));

        // Create @home and @var; verify monotonic subvolume IDs.
        block_on(fs.create_subvol("@home", 0o755)).unwrap();
        block_on(fs.create_subvol("@var", 0o755)).unwrap();
        let (initial_entries, _, _) = fs.list_subvols_detailed();
        let home_id = initial_entries.iter().find(|e| e.name == "@home").unwrap().id;
        let var_id = initial_entries.iter().find(|e| e.name == "@var").unwrap().id;
        assert_eq!(home_id, SUBVOL_FIRST_ID + 1);
        assert_eq!(var_id, SUBVOL_FIRST_ID + 2);
        assert_eq!(fs.resolve_subvol_id(home_id).as_deref(), Some("@home"));
        assert_eq!(fs.resolve_subvol_id(SUBVOL_TOP_LEVEL_ID).as_deref(), Some("@"));

        // Write a file inside `@` before taking a read-only snapshot.
        let cred = Cred::root();
        let mut wopts = OpenOptions::new();
        wopts.write(true).read(true).create(true);
        let mut ropts = OpenOptions::new();
        ropts.read(true);
        let mut rwopts = OpenOptions::new();
        rwopts.read(true).write(true);

        let root_h = fs.root();
        let (_, fh) = block_on(fs.create(&cred, &root_h, "marker.txt", 0o644, &wopts)).unwrap();
        block_on(fs.write_at(&fh, b"hello-v1", WriteAt::Offset(0))).unwrap();

        // Take a read-only snapshot `@snap-ro` and a writable snapshot `@snap-rw`.
        let ro_entry = block_on(fs.snapshot_subvol("@", "@snap-ro", true)).unwrap();
        assert!(ro_entry.read_only);
        assert_eq!(ro_entry.snapshot_of.as_deref(), Some("@"));
        assert_eq!(ro_entry.id, SUBVOL_FIRST_ID + 3);

        let rw_entry = block_on(fs.snapshot_subvol("@", "@snap-rw", false)).unwrap();
        assert!(!rw_entry.read_only);
        assert_eq!(rw_entry.snapshot_of.as_deref(), Some("@"));
        assert_eq!(rw_entry.id, SUBVOL_FIRST_ID + 4);

        // Mutate `@` after snapshot — snapshots must stay isolated on v1.
        block_on(fs.write_at(&fh, b"hello-v2", WriteAt::Offset(0))).unwrap();
        block_on(fs.release(&fh)).unwrap();

        let ro_view = fs.open_subvol_view("@snap-ro").unwrap();
        let ro_file = block_on(ro_view.lookup(&cred, &ro_view.root(), "marker.txt")).unwrap();
        let ro_open = block_on(ro_view.open(&cred, &ro_file.handle, &ropts)).unwrap();
        let mut buf = [0u8; 8];
        let n = block_on(ro_view.read_at(&ro_open, &mut buf, 0)).unwrap();
        assert_eq!(&buf[..n], b"hello-v1");
        block_on(ro_view.release(&ro_open)).unwrap();

        // Opening for write or mutating a read-only snapshot view MUST fail with EROFS.
        assert_eq!(
            block_on(ro_view.open(&cred, &ro_file.handle, &rwopts)),
            Err(Errno::EROFS)
        );
        assert_eq!(
            block_on(ro_view.mkdir(&cred, &ro_view.root(), "blocked", 0o755)),
            Err(Errno::EROFS)
        );
        drop(ro_view);

        // Writable snapshot view accepts writes without affecting `@` or `@snap-ro`.
        let rw_view = fs.open_subvol_view("@snap-rw").unwrap();
        let rw_file = block_on(rw_view.lookup(&cred, &rw_view.root(), "marker.txt")).unwrap();
        let rw_open = block_on(rw_view.open(&cred, &rw_file.handle, &rwopts)).unwrap();
        block_on(rw_view.write_at(&rw_open, b"hello-rw", WriteAt::Offset(0))).unwrap();
        block_on(rw_view.release(&rw_open)).unwrap();
        drop(rw_view);

        // Set default subvolume to `@home` and persist.
        block_on(fs.set_default_subvol(Some("@home"), None)).unwrap();
        assert_eq!(fs.default_subvol(), ("@home".to_string(), home_id));

        // Cannot delete `@` or the active default `@home`.
        assert_eq!(block_on(fs.delete_subvol("@")), Err(Errno::EBUSY));
        assert_eq!(block_on(fs.delete_subvol("@home")), Err(Errno::EBUSY));

        // Write a file inside `@home` so we can verify default open sees it.
        let home_view = fs.open_subvol_view("@home").unwrap();
        let (_, hf) =
            block_on(home_view.create(&cred, &home_view.root(), "home.txt", 0o644, &wopts))
                .unwrap();
        block_on(home_view.write_at(&hf, b"in-home", WriteAt::Offset(0))).unwrap();
        block_on(home_view.release(&hf)).unwrap();
        drop(home_view);

        // Delete `@snap-ro` cleanly even though its root digest may be shared.
        block_on(fs.delete_subvol("@snap-ro")).unwrap();
        assert!(!fs.has_subvol("@snap-ro"));

        block_on(fs.close_clean()).unwrap();

        // Reopen WITHOUT explicit subvol= -> must automatically open persisted default (`@home`).
        let reopened_default = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(Rc::new(move || now)),
        ))
        .unwrap();
        assert_eq!(reopened_default.subvol(), "@home");
        assert_eq!(reopened_default.default_subvol(), ("@home".to_string(), home_id));
        let h_lookup =
            block_on(reopened_default.lookup(&cred, &reopened_default.root(), "home.txt")).unwrap();
        let h_open = block_on(reopened_default.open(&cred, &h_lookup.handle, &ropts)).unwrap();
        let mut hbuf = [0u8; 7];
        let hn = block_on(reopened_default.read_at(&h_open, &mut hbuf, 0)).unwrap();
        assert_eq!(&hbuf[..hn], b"in-home");
        block_on(reopened_default.release(&h_open)).unwrap();
        let (entries, def_name, def_id) = reopened_default.list_subvols_detailed();
        assert_eq!((def_name.as_str(), def_id), ("@home", home_id));
        assert!(entries.iter().any(|e| e.name == "@home" && e.is_default && e.id == home_id));
        assert!(entries.iter().any(|e| e.name == "@var" && e.id == var_id));
        assert!(entries.iter().any(|e| e.name == "@snap-rw" && e.snapshot_of.as_deref() == Some("@")));
        block_on(reopened_default.close_clean()).unwrap();

        // Reopen with explicit `subvolid=5` -> must open top-level `@` despite `@home` being default.
        let reopened_top = block_on(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::new(move || now)).with_subvolid(SUBVOL_TOP_LEVEL_ID),
        ))
        .unwrap();
        assert_eq!(reopened_top.subvol(), "@");
        let top_file =
            block_on(reopened_top.lookup(&cred, &reopened_top.root(), "marker.txt")).unwrap();
        let top_open = block_on(reopened_top.open(&cred, &top_file.handle, &ropts)).unwrap();
        let mut tbuf = [0u8; 8];
        let tn = block_on(reopened_top.read_at(&top_open, &mut tbuf, 0)).unwrap();
        assert_eq!(&tbuf[..tn], b"hello-v2");
        block_on(reopened_top.release(&top_open)).unwrap();
        drop(reopened_top);

        // Reopen with explicit `subvolid=<snap-rw id>` -> must open `@snap-rw`.
        let reopened_by_id = block_on(CowFs::open(
            hs,
            ps,
            vol,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::new(move || now)).with_subvolid(rw_entry.id),
        ))
        .unwrap();
        assert_eq!(reopened_by_id.subvol(), "@snap-rw");
        let s_file =
            block_on(reopened_by_id.lookup(&cred, &reopened_by_id.root(), "marker.txt")).unwrap();
        let s_open = block_on(reopened_by_id.open(&cred, &s_file.handle, &ropts)).unwrap();
        let mut sbuf = [0u8; 8];
        let sn = block_on(reopened_by_id.read_at(&s_open, &mut sbuf, 0)).unwrap();
        assert_eq!(&sbuf[..sn], b"hello-rw");
        block_on(reopened_by_id.release(&s_open)).unwrap();
    }
}
