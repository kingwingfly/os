//! POSIX union/overlay filesystem driver (`OverlayFs`, Phase 4 / #135).
//!
//! Combines one or more ordered read-only lower layers (`lowers[0]` highest priority,
//! `lowers[len - 1]` immutable base layer) with an optional ephemeral volatile upper layer
//! (`upperdir` + `workdir`) supporting atomic copy-up.
//!
//! # Security invariants
//! - **Strict RO ceiling:** [`OverlayFs::new_ro`] reports [`WriterModel::Immutable`], forcing
//!   `ceiling_rdonly = true` (locked `MS_RDONLY`) on mount, and refuses every mutating operation
//!   with `EROFS` before any lookup-for-write.
//! - **Ordered precedence:** `upper` (when present) > `lowers[0]` > ... > `lowers[len - 1]`.
//! - **Dual whiteout & opaque encoding:** recognizes both native `CharDevice("0:0")` /
//!   `trusted.overlay.opaque = b"y"` (`MemFs`/`CowFs`) and OCI/DDI `.wh.<name>` / `.wh..wh..opq`
//!   (`ImageFs`). All whiteout devices, `.wh.*` names, and `trusted.overlay.*` xattrs are strictly
//!   hidden from external callers, and creating/renaming/linking `.wh.*` or `rdev = "0:0"` is
//!   rejected.
//! - **No-symlink escape:** resolves strictly single components (`check_component`), never follows
//!   symlinks inside any layer during parent-chain creation or copy-up, and copies up symlinks via
//!   `read_link` + `symlink` without dereferencing.
//! - **Atomic copy-up via `workdir`:** stages regular files (in bounded 64 KiB chunks), symlinks,
//!   special files, and opaque directories inside `work_root`, preserves `uid`/`gid`/`mode`/`atime`/
//!   `mtime` and non-`trusted.overlay.*` xattrs, atomically renames into `upper_root`, and cleans up
//!   `work_root` on any error.
//! - **Open-fd coherence:** never exposes writable lower-only [`OpenRef`]s; after copying up an
//!   inode, eagerly redirects existing lower open references on that inode to the upper inode while
//!   preserving their original read/path access and synthetic `NodeId`.
//! - **Locked base paths:** canonical paths configured in [`OverlayConfig::locked_base_paths`] (and
//!   their descendants) always resolve directly from `lowers.last()`, ignoring higher layers,
//!   whiteouts, and opaque markers, and reject all mutations (including replacing ancestor
//!   directories with symlinks/whiteouts) with `EROFS`.
//! - **Stack depth & layer caps:** caps lower layers at [`MAX_OVERLAY_LOWERS`] (`64`) and overlay
//!   stacking depth at [`MAX_OVERLAY_STACK_DEPTH`] (`2`), returning `EINVAL` when exceeded.
//! - **Stable JS-safe inode numbers:** allocates monotonic synthetic `NodeId.ino` values in
//!   `1..=JS_SAFE` (root = `1`, never `0`).

use crate::{
    Access, BoxFuture, Conflict, Cred, DIR_PAGE_MAX, DirEntry, DirPage, Entry, FILE_MAX, FileType,
    Filesystem, FsId, Handle, JS_SAFE, LockFamily, LockKind, LockRange, Metadata, NodeId,
    OpenOptions, OpenRef, RenameFlags, Result, SetAttr, StatFs, Stop, Time, Walked, WriteAt,
    Written, XattrFlags, check_component, now_or_never, profiles,
};
use abi::Errno;
use abi::contract::{FsCapabilities, WriterModel};
use os_core::acl::Entries as AclEntries;
use os_core::inode;
use os_core::permissions::{EXEC, Node as PermNode, READ, WRITE, created as make_created_node};
use os_core::xattr;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

/// Hard maximum number of lower layers in a single [`OverlayFs`] stack.
pub const MAX_OVERLAY_LOWERS: usize = 64;

/// Hard maximum overlay stacking depth (matches Linux `FILESYSTEM_MAX_STACK_DEPTH = 2`).
pub const MAX_OVERLAY_STACK_DEPTH: usize = 2;

/// OCI / AUFS whiteout filename prefix hidden and rejected on creation.
pub const OVERLAY_WH_PREFIX: &str = ".wh.";

/// OCI / AUFS opaque directory marker file.
pub const OVERLAY_WH_OPAQUE: &str = ".wh..wh..opq";

/// Native overlay opaque directory extended attribute (`b"y"`).
pub const OVERLAY_OPAQUE_XATTR: &str = "trusted.overlay.opaque";

/// Extended attribute prefix reserved for overlayfs internals and hidden from callers.
pub const OVERLAY_XATTR_PREFIX: &str = "trusted.overlay.";

/// Native character device `rdev` encoding a whiteout entry (`MemFs` / `CowFs`).
const WHITEOUT_RDEV: &str = "0:0";

/// Bounded chunk size for copy-up I/O so large files never exhaust the 32 MiB wasm32 arena.
const COPY_UP_CHUNK_SIZE: usize = 64 * 1024;

/// Synthetic root inode number (never 0, strictly `<= JS_SAFE`).
const ROOT_INO: u64 = 1;

/// Maximum `parent()` hops during ancestor overlap detection to guard against buggy drivers.
const MAX_ANCESTOR_HOPS: usize = 4096;

static NEXT_OVERLAY_FS_ID: AtomicU64 = AtomicU64::new(1);

fn alloc_overlay_fs_id() -> FsId {
    let seq = NEXT_OVERLAY_FS_ID.fetch_add(1, Ordering::Relaxed);
    FsId(format!("overlay:{seq}"))
}

fn root_cred_raw() -> Cred {
    let mut c = Cred::root();
    c.umask = 0;
    c
}

/// One read-only lower layer in an [`OverlayFs`] stack.
#[derive(Clone)]
pub struct OverlayLayer {
    pub fs: Rc<dyn Filesystem>,
    pub root: Handle,
    pub label: String,
}

/// Mutable upper layer plus same-filesystem staging workdir for atomic copy-up.
#[derive(Clone)]
pub struct OverlayUpper {
    pub fs: Rc<dyn Filesystem>,
    pub upper_root: Handle,
    pub work_root: Handle,
}

/// Policy and limits controlling an [`OverlayFs`] instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayConfig {
    /// Canonical absolute overlay-relative paths (e.g. `["/os-release"]` when mounted at `/etc`, or
    /// `["/etc/os-release", "/usr/lib/os-release"]` when mounted at `/`) that always resolve
    /// directly from the bottom-most base layer (`lowers.last()`) and refuse every mutation.
    pub locked_base_paths: Vec<String>,
    /// Maximum allowed lower layers (clamped to [`MAX_OVERLAY_LOWERS`], must be `>= 1`).
    pub max_lowers: usize,
    /// Must be `true` when constructing a writable overlay with [`OverlayFs::new_rw`].
    pub allow_volatile_upper: bool,
}

impl Default for OverlayConfig {
    fn default() -> Self {
        Self {
            locked_base_paths: Vec::new(),
            max_lowers: MAX_OVERLAY_LOWERS,
            allow_volatile_upper: false,
        }
    }
}

/// Parsed `-t overlay -o ...` mount option string.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayMountOpts {
    pub lowerdirs: Vec<String>,
    pub upperdir: Option<String>,
    pub workdir: Option<String>,
    pub locked_base_paths: Vec<String>,
}

/// Default immutable base paths enforced for well-known system mount targets (Phase 4 / #135).
pub fn default_locked_base_paths_for_target(target: &str) -> Vec<String> {
    let normalized = normalize_target_path(target);
    match normalized.as_str() {
        "/" | "/sysroot" => vec![
            "/etc/os-release".into(),
            "/usr/lib/os-release".into(),
            "/etc/initrd-release".into(),
            "/usr/lib/initrd-release".into(),
            "/etc/os-trust".into(),
            "/etc/os/homed-keys".into(),
        ],
        "/etc" | "/sysroot/etc" => vec![
            "/os-release".into(),
            "/initrd-release".into(),
            "/os-trust".into(),
            "/os/homed-keys".into(),
        ],
        "/etc/os" | "/sysroot/etc/os" => vec!["/homed-keys".into()],
        "/usr" | "/sysroot/usr" => vec!["/lib/os-release".into(), "/lib/initrd-release".into()],
        "/usr/lib" | "/sysroot/usr/lib" => vec!["/os-release".into(), "/initrd-release".into()],
        _ => Vec::new(),
    }
}

/// Returns `true` when `target` normalizes to (or beneath) an immutable system base path that
/// must never be directly overmounted (`R2-B5`).
pub fn is_locked_base_mount_target(target: &str) -> bool {
    let normalized = normalize_target_path(target);
    const LOCKED_TARGETS: &[&str] = &[
        "/etc/os-release",
        "/etc/initrd-release",
        "/etc/os-trust",
        "/etc/os/homed-keys",
        "/usr/lib/os-release",
        "/usr/lib/initrd-release",
        "/sysroot/etc/os-release",
        "/sysroot/etc/initrd-release",
        "/sysroot/etc/os-trust",
        "/sysroot/etc/os/homed-keys",
        "/sysroot/usr/lib/os-release",
        "/sysroot/usr/lib/initrd-release",
    ];
    LOCKED_TARGETS.iter().any(|locked| {
        normalized == *locked
            || normalized
                .strip_prefix(locked)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Returns `true` when mounting a non-overlay filesystem onto `target` would either directly
/// replace or shadow any immutable system base path (`R2-B5`).
pub fn target_shadows_locked_base_path(target: &str) -> bool {
    is_locked_base_mount_target(target) || !default_locked_base_paths_for_target(target).is_empty()
}

fn normalize_target_path(target: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if target.starts_with('/') {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_opt_abs_path(path: &str) -> Result<String> {
    if path.is_empty() || path.len() > abi::PATH_MAX || has_control_char(path) {
        return Err(Errno::EINVAL);
    }
    if !path.starts_with('/') {
        return Err(Errno::EINVAL);
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    for comp in path[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(Errno::EINVAL);
        }
        check_component(comp)?;
    }
    Ok(path.to_string())
}

fn parse_locked_base_path(raw: &str) -> Result<Vec<String>> {
    let path = validate_opt_abs_path(raw)?;
    if path == "/" {
        return Err(Errno::EINVAL);
    }
    let comps: Vec<String> = path[1..].split('/').map(str::to_string).collect();
    if comps.is_empty() || comps.iter().any(|c| is_whiteout_name(c)) {
        return Err(Errno::EINVAL);
    }
    Ok(comps)
}

/// Parse Linux-style overlay mount options (`lowerdir=a:b[,upperdir=u,workdir=w]`).
///
/// Rejects unknown keys, duplicate keys, empty or `> MAX_OVERLAY_LOWERS` lowers, unpaired
/// `upperdir`/`workdir`, identical `upperdir == workdir`, relative paths, `.`/`..` components,
/// empty path segments, and ASCII control characters (`< 0x20` or `0x7f`).
pub fn parse_overlay_mount_options(data: &str) -> Result<OverlayMountOpts> {
    if data.is_empty() || has_control_char(data) {
        return Err(Errno::EINVAL);
    }
    let mut lowerdirs: Option<Vec<String>> = None;
    let mut upperdir: Option<String> = None;
    let mut workdir: Option<String> = None;

    for item in data.split(',') {
        if item.is_empty() {
            return Err(Errno::EINVAL);
        }
        let Some((key, val)) = item.split_once('=') else {
            return Err(Errno::EINVAL);
        };
        if val.is_empty() {
            return Err(Errno::EINVAL);
        }
        match key {
            "lowerdir" => {
                if lowerdirs.is_some() {
                    return Err(Errno::EINVAL);
                }
                let mut parts = Vec::new();
                for raw_dir in val.split(':') {
                    parts.push(validate_opt_abs_path(raw_dir)?);
                }
                if parts.is_empty() || parts.len() > MAX_OVERLAY_LOWERS {
                    return Err(Errno::EINVAL);
                }
                lowerdirs = Some(parts);
            }
            "upperdir" => {
                if upperdir.is_some() {
                    return Err(Errno::EINVAL);
                }
                upperdir = Some(validate_opt_abs_path(val)?);
            }
            "workdir" => {
                if workdir.is_some() {
                    return Err(Errno::EINVAL);
                }
                workdir = Some(validate_opt_abs_path(val)?);
            }
            _ => return Err(Errno::EINVAL),
        }
    }

    let lowerdirs = lowerdirs.ok_or(Errno::EINVAL)?;
    match (&upperdir, &workdir) {
        (Some(u), Some(w)) => {
            if u == w || path_is_ancestor(u, w) || path_is_ancestor(w, u) {
                return Err(Errno::EINVAL);
            }
        }
        (None, None) => {}
        _ => return Err(Errno::EINVAL),
    }

    Ok(OverlayMountOpts {
        lowerdirs,
        upperdir,
        workdir,
        locked_base_paths: Vec::new(),
    })
}

fn path_is_ancestor(ancestor: &str, candidate: &str) -> bool {
    if ancestor == "/" {
        return true;
    }
    candidate
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Check asynchronously whether two directory handles on the same [`Filesystem`] are equal or
/// have an ancestor/descendant relationship.
pub async fn handles_overlap(fs: &Rc<dyn Filesystem>, a: &Handle, b: &Handle) -> Result<bool> {
    if a.fs != b.fs {
        return Ok(false);
    }
    if a.node == b.node {
        return Ok(true);
    }
    let root = root_cred_raw();
    if is_handle_ancestor_async(fs, &root, a, b).await? {
        return Ok(true);
    }
    is_handle_ancestor_async(fs, &root, b, a).await
}

async fn is_handle_ancestor_async(
    fs: &Rc<dyn Filesystem>,
    cred: &Cred,
    ancestor: &Handle,
    start: &Handle,
) -> Result<bool> {
    let mut cur = start.clone();
    let mut seen = HashSet::new();
    for _ in 0..MAX_ANCESTOR_HOPS {
        if !seen.insert(cur.node) {
            return Err(Errno::ELOOP);
        }
        match fs.parent(cred, &cur).await {
            Ok(Some((parent_entry, _))) => {
                if parent_entry.handle.node == ancestor.node {
                    return Ok(true);
                }
                cur = parent_entry.handle;
            }
            Ok(None) => return Ok(false),
            Err(Errno::ENOENT | Errno::ENOTDIR | Errno::EOPNOTSUPP) => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Err(Errno::ELOOP)
}

fn handles_overlap_sync_checked(fs: &Rc<dyn Filesystem>, a: &Handle, b: &Handle) -> Result<bool> {
    if a.fs != b.fs {
        return Ok(false);
    }
    if a.node == b.node {
        return Ok(true);
    }
    match now_or_never(handles_overlap(fs, a, b)) {
        Some(res) => res,
        // Fail closed when an async backing driver cannot prove disjointness synchronously.
        None => Err(Errno::EINVAL),
    }
}

fn is_whiteout_name(name: &str) -> bool {
    name.starts_with(OVERLAY_WH_PREFIX)
}

fn whiteout_marker_name(name: &str) -> Option<String> {
    if name.len().saturating_add(OVERLAY_WH_PREFIX.len()) > abi::NAME_MAX {
        return None;
    }
    Some(format!("{OVERLAY_WH_PREFIX}{name}"))
}

fn is_char_whiteout(meta: &Metadata) -> bool {
    meta.file_type == FileType::CharDevice && meta.rdev.as_deref() == Some(WHITEOUT_RDEV)
}

fn is_hidden_xattr(name: &str) -> bool {
    name.starts_with(OVERLAY_XATTR_PREFIX)
}

fn meta_to_perm_node(meta: &Metadata) -> PermNode {
    match meta.file_type {
        FileType::Dir => PermNode::directory(meta.uid, meta.gid, meta.mode),
        FileType::Symlink => PermNode::symlink(meta.uid, meta.gid, ""),
        FileType::CharDevice => {
            PermNode::device(meta.uid, meta.gid, meta.mode, meta.rdev.as_deref().unwrap_or(""))
        }
        FileType::File => PermNode::file(meta.uid, meta.gid, meta.mode, String::new(), meta.size),
        FileType::Socket | FileType::Fifo => PermNode {
            directory: false,
            rdev: Some(String::new()),
            ..PermNode::directory(meta.uid, meta.gid, meta.mode)
        },
    }
}

async fn perm_node_of(
    fs: &Rc<dyn Filesystem>,
    handle: &Handle,
    meta: &Metadata,
    include_default_acl: bool,
) -> PermNode {
    let mut node = meta_to_perm_node(meta);
    let root = root_cred_raw();
    if meta.acl
        && let Ok(bytes) = fs.getxattr(&root, handle, abi::ACL_ACCESS).await
        && let Ok(entries) = serde_json::from_slice::<AclEntries>(&bytes)
    {
        node.set_entries(&entries);
    }
    if include_default_acl
        && meta.is_dir()
        && let Ok(bytes) = fs.getxattr(&root, handle, abi::ACL_DEFAULT).await
        && let Ok(entries) = serde_json::from_slice::<AclEntries>(&bytes)
    {
        node.default_acl = Some(entries);
    }
    node
}

async fn apply_created_acls(
    fs: &Rc<dyn Filesystem>,
    handle: &Handle,
    new_meta: &PermNode,
) -> Result<()> {
    let root = root_cred_raw();
    if new_meta.acl.is_some() {
        let bytes = serde_json::to_vec(&new_meta.entries()).map_err(|_| Errno::EINVAL)?;
        match fs
            .setxattr(&root, handle, abi::ACL_ACCESS, &bytes, XattrFlags::empty())
            .await
        {
            Ok(()) | Err(Errno::EOPNOTSUPP | Errno::ENOSYS) => {}
            Err(e) => return Err(e),
        }
    }
    if let Some(ref def) = new_meta.default_acl {
        let bytes = serde_json::to_vec(def).map_err(|_| Errno::EINVAL)?;
        match fs
            .setxattr(&root, handle, abi::ACL_DEFAULT, &bytes, XattrFlags::empty())
            .await
        {
            Ok(()) | Err(Errno::EOPNOTSUPP | Errno::ENOSYS) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
enum LayerProbe {
    Entry(Entry),
    Whiteout,
    Missing,
}

async fn is_layer_dir_opaque(fs: &Rc<dyn Filesystem>, dir_handle: &Handle) -> Result<bool> {
    let root = root_cred_raw();
    match fs.getxattr(&root, dir_handle, OVERLAY_OPAQUE_XATTR).await {
        Ok(val) if val == b"y" => return Ok(true),
        Ok(_)
        | Err(Errno::ENODATA | Errno::EOPNOTSUPP | Errno::ENOSYS | Errno::EACCES | Errno::EPERM) => {
        }
        Err(e) => return Err(e),
    }
    match fs.lookup(&root, dir_handle, OVERLAY_WH_OPAQUE).await {
        Ok(_) => Ok(true),
        Err(Errno::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

async fn probe_layer_child(
    fs: &Rc<dyn Filesystem>,
    dir_handle: &Handle,
    name: &str,
) -> Result<LayerProbe> {
    let root = root_cred_raw();
    if let Some(wh) = whiteout_marker_name(name) {
        match fs.lookup(&root, dir_handle, &wh).await {
            Ok(_) => return Ok(LayerProbe::Whiteout),
            Err(Errno::ENOENT) => {}
            Err(e) => return Err(e),
        }
    }
    match fs.lookup(&root, dir_handle, name).await {
        Ok(entry) if is_char_whiteout(&entry.metadata) => Ok(LayerProbe::Whiteout),
        Ok(entry) => Ok(LayerProbe::Entry(entry)),
        Err(Errno::ENOENT) => Ok(LayerProbe::Missing),
        Err(e) => Err(e),
    }
}

async fn copy_non_overlay_xattrs(
    src_fs: &Rc<dyn Filesystem>,
    src_handle: &Handle,
    dst_fs: &Rc<dyn Filesystem>,
    dst_handle: &Handle,
) -> Result<()> {
    let root = root_cred_raw();
    let names = match src_fs.listxattr(&root, src_handle).await {
        Ok(list) => list,
        Err(Errno::EOPNOTSUPP | Errno::ENOSYS | Errno::ENODATA) => return Ok(()),
        Err(e) => return Err(e),
    };
    for name in names {
        if is_hidden_xattr(&name) {
            continue;
        }
        let val = match src_fs.getxattr(&root, src_handle, &name).await {
            Ok(v) => v,
            Err(Errno::ENODATA | Errno::EOPNOTSUPP | Errno::ENOSYS) => continue,
            Err(e) => return Err(e),
        };
        match dst_fs
            .setxattr(&root, dst_handle, &name, &val, XattrFlags::empty())
            .await
        {
            Ok(()) | Err(Errno::EOPNOTSUPP | Errno::ENOSYS) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn apply_preserved_attrs(
    fs: &Rc<dyn Filesystem>,
    handle: &Handle,
    meta: &Metadata,
) -> Result<()> {
    let root = root_cred_raw();
    // Apply uid/gid first so chown's setuid/setgid clearing never strips preserved special bits.
    let owner_attr = SetAttr {
        uid: Some(meta.uid),
        gid: Some(meta.gid),
        ..SetAttr::default()
    };
    fs.setattr(&root, handle, &owner_attr).await?;
    let mode_and_times = SetAttr {
        mode: if meta.is_symlink() {
            None
        } else {
            Some(meta.mode & 0o7777)
        },
        atime: Time::At {
            sec: meta.atime.sec,
            nsec: meta.atime.nsec,
        },
        mtime: Time::At {
            sec: meta.mtime.sec,
            nsec: meta.mtime.nsec,
        },
        ..SetAttr::default()
    };
    fs.setattr(&root, handle, &mode_and_times).await?;
    Ok(())
}

#[derive(Clone, Debug)]
struct OverlayNode {
    ino: u64,
    generation: u64,
    file_type: FileType,
    path: Vec<String>,
    parent_ino: Option<u64>,
    name: String,
    upper: Option<Handle>,
    lowers: Vec<(usize, Handle)>,
    upper_opaque: bool,
    locked: bool,
    locked_ancestor: bool,
    unlinked: bool,
    opens: usize,
}

impl OverlayNode {
    fn node_id(&self) -> NodeId {
        NodeId {
            ino: self.ino,
            generation: self.generation,
        }
    }
}

#[derive(Clone, Debug)]
enum BackendOpen {
    Upper(OpenRef),
    Lower { layer_idx: usize, open: OpenRef },
}

#[derive(Clone, Debug)]
struct LowerAlias {
    origin_ino: u64,
    origin_generation: u64,
    current_ino: u64,
    path: Vec<String>,
    parent_ino: u64,
    name: String,
    unlinked: bool,
}

#[derive(Clone, Debug)]
struct OverlayOpen {
    ino: u64,
    generation: u64,
    /// Active advisory-lock and open-refcount target inode (`new_ino` after a diverged
    /// lower-hardlink copy-up; otherwise equal to `ino`, `R3-M14`).
    lock_ino: u64,
    access: Access,
    alias_id: Option<u64>,
    posix_owners: HashSet<u64>,
    backend: BackendOpen,
}

#[derive(Clone, Copy, Debug)]
struct LockEntry {
    owner: u64,
    family: LockFamily,
    kind: LockKind,
    range: LockRange,
}

impl LockEntry {
    fn conflicts(&self, other: &Self) -> bool {
        self.owner != other.owner
            && self.family == other.family
            && self.range.overlaps(other.range)
            && (self.kind == LockKind::Exclusive || other.kind == LockKind::Exclusive)
    }
}

struct LockWaiter {
    ino: u64,
    lock: LockEntry,
    waker: Waker,
}

fn carve_locks(locks: &mut Vec<LockEntry>, owner: u64, family: LockFamily, range: LockRange) {
    let old = std::mem::take(locks);
    for entry in old {
        if entry.owner == owner && entry.family == family {
            for piece in entry.range.minus(range).into_iter().flatten() {
                locks.push(LockEntry {
                    range: piece,
                    ..entry
                });
            }
        } else {
            locks.push(entry);
        }
    }
}

struct OverlayState {
    next_ino: u64,
    next_open: u64,
    next_work_seq: u64,
    next_waiter: u64,
    next_alias_id: u64,
    nodes: HashMap<u64, OverlayNode>,
    path_to_ino: HashMap<Vec<String>, u64>,
    /// Per-path alias records for lower-only non-directory handles so lower hardlinks preserve
    /// shared `st_ino` / lock domain / same-file `rename` no-op BEFORE copy-up while copying up
    /// strictly at the specific alias path when one link diverges (`R2-H12`).
    aliases: HashMap<u64, LowerAlias>,
    path_to_alias: HashMap<Vec<String>, u64>,
    /// Maps `(layer_id, backend_node)` (`None` = upper, `Some(idx)` = lower) to overlay `ino` for
    /// non-directory, non-locked nodes so both upper and lower hardlinks preserve `st_ino`.
    by_origin: HashMap<(Option<usize>, NodeId), u64>,
    opens: HashMap<u64, OverlayOpen>,
    locks: HashMap<u64, Vec<LockEntry>>,
    waiters: HashMap<u64, LockWaiter>,
}

impl OverlayState {
    fn alloc_ino(&mut self) -> Result<u64> {
        if self.next_ino > JS_SAFE {
            return Err(Errno::ENOSPC);
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        Ok(ino)
    }

    fn alloc_work_name(&mut self) -> String {
        let seq = self.next_work_seq;
        self.next_work_seq += 1;
        format!(".ovl-work-{seq}")
    }

    fn remove_origin_for_ino(&mut self, ino: u64) {
        self.by_origin.retain(|_, v| *v != ino);
    }

    fn deadlocks(&self, ino: u64, wanted: LockEntry) -> bool {
        let mut stack = Vec::new();
        let mut visited = HashSet::new();
        if let Some(held) = self.locks.get(&ino) {
            for lock in held {
                if lock.conflicts(&wanted) && visited.insert(lock.owner) {
                    stack.push(lock.owner);
                }
            }
        }
        while let Some(holder) = stack.pop() {
            if holder == wanted.owner {
                return true;
            }
            for waiter in self.waiters.values() {
                if waiter.lock.family == LockFamily::Posix
                    && waiter.lock.owner == holder
                    && let Some(held) = self.locks.get(&waiter.ino)
                {
                    for lock in held {
                        if lock.conflicts(&waiter.lock) && visited.insert(lock.owner) {
                            stack.push(lock.owner);
                        }
                    }
                }
            }
        }
        false
    }

    fn conflict(
        &self,
        ino: u64,
        owner: u64,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Option<Conflict> {
        let wanted = LockEntry {
            owner,
            family,
            kind,
            range,
        };
        let held = self.locks.get(&ino)?;
        held.iter().find(|l| l.conflicts(&wanted)).map(|l| Conflict {
            kind: l.kind,
            range: l.range,
            owner: l.owner,
        })
    }

    fn unlink_path(&mut self, path: &[String]) {
        if let Some(aid) = self.path_to_alias.remove(path)
            && let Some(alias) = self.aliases.get_mut(&aid)
        {
            alias.unlinked = true;
        }
        let Some(ino) = self.path_to_ino.remove(path) else {
            return;
        };
        let remaining_path = self
            .path_to_ino
            .iter()
            .find_map(|(p, &i)| (i == ino).then(|| p.clone()));
        if let Some(new_path) = remaining_path {
            let parent_ino = if new_path.len() <= 1 {
                Some(ROOT_INO)
            } else {
                self.path_to_ino.get(&new_path[..new_path.len() - 1]).copied()
            };
            let new_name = new_path.last().cloned().unwrap_or_default();
            if let Some(node) = self.nodes.get_mut(&ino) {
                node.path = new_path;
                node.parent_ino = parent_ino;
                node.name = new_name;
            }
            return;
        }
        self.remove_origin_for_ino(ino);
        let should_drop = if let Some(node) = self.nodes.get_mut(&ino) {
            node.unlinked = true;
            node.opens == 0
        } else {
            false
        };
        if should_drop {
            self.nodes.remove(&ino);
            self.locks.remove(&ino);
            self.aliases
                .retain(|_, a| !(a.unlinked && (a.current_ino == ino || a.origin_ino == ino)));
        }
    }

    fn reclaim_if_unused(&mut self, ino: u64) {
        let drop_it = self
            .nodes
            .get(&ino)
            .is_some_and(|n| n.unlinked && n.opens == 0);
        if drop_it {
            self.nodes.remove(&ino);
            self.locks.remove(&ino);
            self.remove_origin_for_ino(ino);
            self.aliases
                .retain(|_, a| !(a.unlinked && (a.current_ino == ino || a.origin_ino == ino)));
        }
    }

    fn invalidate_cached_subtree(&mut self, prefix: &[String]) {
        let paths: Vec<Vec<String>> = self
            .path_to_ino
            .keys()
            .filter(|p| p.starts_with(prefix))
            .cloned()
            .collect();
        for p in paths {
            self.unlink_path(&p);
        }
        let alias_paths: Vec<Vec<String>> = self
            .path_to_alias
            .keys()
            .filter(|p| p.starts_with(prefix))
            .cloned()
            .collect();
        for p in alias_paths {
            if let Some(aid) = self.path_to_alias.remove(&p)
                && let Some(alias) = self.aliases.get_mut(&aid)
            {
                alias.unlinked = true;
            }
        }
    }
}

#[derive(Clone, Debug)]
struct ResolvedChild {
    file_type: FileType,
    upper: Option<Handle>,
    lowers: Vec<(usize, Handle)>,
    upper_opaque: bool,
    locked: bool,
    locked_ancestor: bool,
    metadata: Metadata,
}

#[derive(Clone, Debug)]
enum ChildLookup {
    Found(ResolvedChild),
    Missing { saw_whiteout: bool },
}

/// POSIX union/overlay [`Filesystem`] combining ordered read-only lower layers with an optional
/// ephemeral volatile upper layer (`upperdir` + `workdir`).
pub struct OverlayFs {
    id: FsId,
    lowers: Vec<OverlayLayer>,
    upper: Option<OverlayUpper>,
    locked_paths: Vec<Vec<String>>,
    depth: usize,
    capabilities: FsCapabilities,
    state: RefCell<OverlayState>,
}

impl OverlayFs {
    /// Construct a strictly read-only overlay (`ceiling_rdonly = true` via
    /// [`WriterModel::Immutable`]). Every mutating operation fails with `EROFS`.
    pub fn new_ro(lowers: Vec<OverlayLayer>, config: OverlayConfig) -> Result<Self> {
        Self::new_inner(lowers, None, config)
    }

    /// Construct a read-write overlay backed by an ephemeral upper layer and same-filesystem
    /// `workdir`. Requires `config.allow_volatile_upper == true`.
    pub fn new_rw(
        lowers: Vec<OverlayLayer>,
        upper: OverlayUpper,
        config: OverlayConfig,
    ) -> Result<Self> {
        if !config.allow_volatile_upper {
            return Err(Errno::EINVAL);
        }
        Self::new_inner(lowers, Some(upper), config)
    }

    /// Override the filesystem identifier before any handles are handed out.
    pub fn with_id(mut self, id: FsId) -> Self {
        self.id = id;
        self
    }

    /// True if this overlay has no upper layer and enforces immutable read-only semantics.
    pub fn is_read_only(&self) -> bool {
        self.upper.is_none()
    }

    /// Ordered lower layers (`[0]` highest precedence, `[len - 1]` base layer).
    pub fn lowers(&self) -> &[OverlayLayer] {
        &self.lowers
    }

    fn new_inner(
        lowers: Vec<OverlayLayer>,
        upper: Option<OverlayUpper>,
        config: OverlayConfig,
    ) -> Result<Self> {
        if config.max_lowers == 0 {
            return Err(Errno::EINVAL);
        }
        let effective_cap = config.max_lowers.min(MAX_OVERLAY_LOWERS);
        if lowers.is_empty() || lowers.len() > effective_cap {
            return Err(Errno::EINVAL);
        }

        let mut max_child_depth = 0usize;
        for (i, layer) in lowers.iter().enumerate() {
            if layer.root.fs != *layer.fs.id() {
                return Err(Errno::EINVAL);
            }
            max_child_depth = max_child_depth.max(layer.fs.stack_depth());
            for prev in &lowers[..i] {
                if handles_overlap_sync_checked(&layer.fs, &prev.root, &layer.root)? {
                    return Err(Errno::EINVAL);
                }
            }
        }

        if let Some(ref u) = upper {
            if u.upper_root.fs != *u.fs.id() || u.work_root.fs != *u.fs.id() {
                return Err(Errno::EINVAL);
            }
            if u.fs.capabilities().writer_model == WriterModel::Immutable {
                return Err(Errno::EROFS);
            }
            if handles_overlap_sync_checked(&u.fs, &u.upper_root, &u.work_root)? {
                return Err(Errno::EINVAL);
            }
            for layer in &lowers {
                if handles_overlap_sync_checked(&u.fs, &layer.root, &u.upper_root)?
                    || handles_overlap_sync_checked(&u.fs, &layer.root, &u.work_root)?
                {
                    return Err(Errno::EINVAL);
                }
            }
            max_child_depth = max_child_depth.max(u.fs.stack_depth());
        }

        let depth = max_child_depth.saturating_add(1);
        if depth > MAX_OVERLAY_STACK_DEPTH {
            return Err(Errno::EINVAL);
        }

        let mut locked_paths = Vec::with_capacity(config.locked_base_paths.len());
        for raw in &config.locked_base_paths {
            let comps = parse_locked_base_path(raw)?;
            if !locked_paths.contains(&comps) {
                locked_paths.push(comps);
            }
        }

        let capabilities = match &upper {
            Some(u) => FsCapabilities {
                durability: u.fs.capabilities().durability,
                ..profiles::OVERLAY_RW
            },
            None => profiles::OVERLAY_RO,
        };

        let root_node = OverlayNode {
            ino: ROOT_INO,
            generation: 1,
            file_type: FileType::Dir,
            path: Vec::new(),
            parent_ino: None,
            name: String::new(),
            upper: upper.as_ref().map(|u| u.upper_root.clone()),
            lowers: lowers
                .iter()
                .enumerate()
                .map(|(idx, l)| (idx, l.root.clone()))
                .collect(),
            upper_opaque: false,
            locked: false,
            locked_ancestor: !locked_paths.is_empty(),
            unlinked: false,
            opens: 0,
        };

        let mut nodes = HashMap::new();
        nodes.insert(ROOT_INO, root_node);
        let mut path_to_ino = HashMap::new();
        path_to_ino.insert(Vec::new(), ROOT_INO);

        Ok(Self {
            id: alloc_overlay_fs_id(),
            lowers,
            upper,
            locked_paths,
            depth,
            capabilities,
            state: RefCell::new(OverlayState {
                next_ino: ROOT_INO + 1,
                next_open: 1,
                next_work_seq: 1,
                next_waiter: 1,
                next_alias_id: 1,
                nodes,
                path_to_ino,
                aliases: HashMap::new(),
                path_to_alias: HashMap::new(),
                by_origin: HashMap::new(),
                opens: HashMap::new(),
                locks: HashMap::new(),
                waiters: HashMap::new(),
            }),
        })
    }

    fn require_rw(&self) -> Result<&OverlayUpper> {
        self.upper.as_ref().ok_or(Errno::EROFS)
    }

    fn make_handle(&self, node: NodeId) -> Handle {
        Handle {
            fs: self.id.clone(),
            node,
            proof: String::new(),
        }
    }

    fn make_handle_with_alias(&self, node: NodeId, alias_id: Option<u64>) -> Handle {
        Handle {
            fs: self.id.clone(),
            node,
            proof: alias_id.map_or_else(String::new, |id| format!("p{id}")),
        }
    }

    fn resolve_handle_snapshot(
        &self,
        handle: &Handle,
    ) -> Result<(OverlayNode, Option<(u64, LowerAlias)>)> {
        if handle.fs != self.id {
            return Err(Errno::EACCES);
        }
        let state = self.state.borrow();
        if handle.proof.is_empty() {
            let node = state
                .nodes
                .get(&handle.node.ino)
                .filter(|n| n.generation == handle.node.generation)
                .ok_or(Errno::ESTALE)?;
            return Ok((node.clone(), None));
        }
        let alias_id = handle
            .proof
            .strip_prefix('p')
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(Errno::EACCES)?;
        let alias = state.aliases.get(&alias_id).ok_or(Errno::EACCES)?;
        if alias.origin_ino != handle.node.ino || alias.origin_generation != handle.node.generation
        {
            return Err(Errno::EACCES);
        }
        let node = state
            .nodes
            .get(&alias.current_ino)
            .ok_or(Errno::ESTALE)?;
        Ok((node.clone(), Some((alias_id, alias.clone()))))
    }

    fn check_handle_snapshot(&self, handle: &Handle) -> Result<OverlayNode> {
        self.resolve_handle_snapshot(handle).map(|(node, _)| node)
    }

    fn check_live_dir(&self, dir: &Handle) -> Result<OverlayNode> {
        let node = self.check_handle_snapshot(dir)?;
        if node.unlinked {
            return Err(Errno::ENOENT);
        }
        if node.file_type != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        Ok(node)
    }

    fn check_open_snapshot(&self, open: &OpenRef) -> Result<OverlayOpen> {
        if open.fs != self.id {
            return Err(Errno::EBADF);
        }
        let state = self.state.borrow();
        let rec = state
            .opens
            .get(&open.id)
            .filter(|r| {
                r.ino == open.node.ino
                    && r.generation == open.node.generation
                    && r.access == open.access
            })
            .ok_or(Errno::EBADF)?;
        Ok(rec.clone())
    }

    fn base_layer_idx(&self) -> usize {
        self.lowers.len() - 1
    }

    fn is_locked_path(&self, rel: &[String]) -> bool {
        !rel.is_empty() && self.locked_paths.iter().any(|lp| rel.starts_with(lp))
    }

    fn is_locked_ancestor(&self, rel: &[String]) -> bool {
        self.locked_paths
            .iter()
            .any(|lp| lp.len() > rel.len() && lp.starts_with(rel))
    }

    fn locked_direct_children(&self, dir_path: &[String]) -> Vec<(String, bool)> {
        let mut seen = BTreeMap::new();
        for lp in &self.locked_paths {
            if lp.len() > dir_path.len() && lp.starts_with(dir_path) {
                let child = &lp[dir_path.len()];
                let is_exact_locked = lp.len() == dir_path.len() + 1;
                seen.entry(child.clone())
                    .and_modify(|exact: &mut bool| *exact |= is_exact_locked)
                    .or_insert(is_exact_locked);
            }
        }
        seen.into_iter().collect()
    }

    fn authoritative_backend(&self, node: &OverlayNode) -> Result<(&Rc<dyn Filesystem>, Handle)> {
        if !node.locked
            && let (Some(u), Some(h)) = (&self.upper, &node.upper)
        {
            return Ok((&u.fs, h.clone()));
        }
        let (idx, h) = node.lowers.first().ok_or(Errno::ESTALE)?;
        Ok((&self.lowers[*idx].fs, h.clone()))
    }

    async fn node_metadata(&self, node: &OverlayNode) -> Result<Metadata> {
        let (fs, handle) = self.authoritative_backend(node)?;
        fs.metadata(&root_cred_raw(), &handle).await
    }

    async fn node_perm(&self, node: &OverlayNode) -> Result<(Metadata, PermNode)> {
        let (fs, handle) = self.authoritative_backend(node)?;
        let meta = fs.metadata(&root_cred_raw(), &handle).await?;
        let pnode = perm_node_of(fs, &handle, &meta, false).await;
        Ok((meta, pnode))
    }

    async fn node_perm_with_meta(&self, node: &OverlayNode, meta: &Metadata) -> Result<PermNode> {
        let (fs, handle) = self.authoritative_backend(node)?;
        Ok(perm_node_of(fs, &handle, meta, false).await)
    }

    async fn node_perm_for_create(&self, node: &OverlayNode) -> Result<(Metadata, PermNode)> {
        let (fs, handle) = self.authoritative_backend(node)?;
        let meta = fs.metadata(&root_cred_raw(), &handle).await?;
        let pnode = perm_node_of(fs, &handle, &meta, true).await;
        Ok((meta, pnode))
    }

    /// Resolve a path strictly inside the bottom-most base layer without following symlinks.
    async fn resolve_in_base(&self, rel: &[String]) -> Result<Option<Entry>> {
        let base = &self.lowers[self.base_layer_idx()];
        let root = root_cred_raw();
        let mut cur = base.root.clone();
        if rel.is_empty() {
            let meta = base.fs.metadata(&root, &cur).await?;
            return Ok(Some(Entry {
                handle: cur,
                metadata: meta,
            }));
        }
        for (idx, comp) in rel.iter().enumerate() {
            check_component(comp)?;
            if is_whiteout_name(comp) {
                return Ok(None);
            }
            match probe_layer_child(&base.fs, &cur, comp).await? {
                LayerProbe::Entry(entry) => {
                    if idx + 1 == rel.len() {
                        return Ok(Some(entry));
                    }
                    if !entry.metadata.is_dir() {
                        return Ok(None);
                    }
                    cur = entry.handle;
                }
                LayerProbe::Whiteout | LayerProbe::Missing => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Check whether `name` has an un-whited-out entry in `dir`'s active lower stack.
    async fn exists_in_lowers(&self, dir: &OverlayNode, name: &str) -> Result<bool> {
        if dir.upper_opaque {
            return Ok(false);
        }
        if let (Some(u), Some(u_dir)) = (&self.upper, &dir.upper)
            && is_layer_dir_opaque(&u.fs, u_dir).await?
        {
            return Ok(false);
        }
        for (idx, l_dir) in &dir.lowers {
            let l_fs = &self.lowers[*idx].fs;
            match probe_layer_child(l_fs, l_dir, name).await? {
                LayerProbe::Entry(_) => return Ok(true),
                LayerProbe::Whiteout => return Ok(false),
                LayerProbe::Missing => {}
            }
            if is_layer_dir_opaque(l_fs, l_dir).await? {
                break;
            }
        }
        Ok(false)
    }

    async fn upper_has_whiteout(&self, upper_dir: &Handle, name: &str) -> Result<(bool, bool)> {
        let Some(ref u) = self.upper else {
            return Ok((false, false));
        };
        let root = root_cred_raw();
        let has_wh_file = if let Some(wh) = whiteout_marker_name(name) {
            match u.fs.lookup(&root, upper_dir, &wh).await {
                Ok(_) => true,
                Err(Errno::ENOENT) => false,
                Err(e) => return Err(e),
            }
        } else {
            false
        };
        let has_chr_wh = match u.fs.lookup(&root, upper_dir, name).await {
            Ok(entry) => is_char_whiteout(&entry.metadata),
            Err(Errno::ENOENT) => false,
            Err(e) => return Err(e),
        };
        Ok((has_chr_wh, has_wh_file))
    }

    async fn clear_upper_wh_file(&self, upper_dir: &Handle, name: &str) -> Result<()> {
        let Some(ref u) = self.upper else {
            return Ok(());
        };
        if let Some(wh) = whiteout_marker_name(name) {
            match u.fs.unlink(&root_cred_raw(), upper_dir, &wh).await {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn resolve_child(&self, dir: &OverlayNode, name: &str) -> Result<ChildLookup> {
        check_component(name)?;
        if is_whiteout_name(name) {
            return Ok(ChildLookup::Missing {
                saw_whiteout: false,
            });
        }

        let mut child_path = dir.path.clone();
        child_path.push(name.to_string());

        // Locked base paths ALWAYS resolve directly from the bottom-most base layer.
        if self.is_locked_path(&child_path) {
            let base_idx = self.base_layer_idx();
            return match self.resolve_in_base(&child_path).await? {
                Some(entry) => Ok(ChildLookup::Found(ResolvedChild {
                    file_type: entry.metadata.file_type,
                    upper: None,
                    lowers: vec![(base_idx, entry.handle)],
                    upper_opaque: false,
                    locked: true,
                    locked_ancestor: false,
                    metadata: entry.metadata,
                })),
                None => Ok(ChildLookup::Missing {
                    saw_whiteout: false,
                }),
            };
        }

        // Strict ancestors of locked base paths resist whiteouts and non-directory shadowing.
        if self.is_locked_ancestor(&child_path) {
            return self.resolve_locked_ancestor(dir, name, &child_path).await;
        }

        let mut upper_dir_handle: Option<Handle> = None;
        let mut upper_opaque = false;
        let mut lower_handles: Vec<(usize, Handle)> = Vec::new();
        let mut first_meta: Option<Metadata> = None;
        let mut parent_upper_opaque = dir.upper_opaque;

        if let (Some(u), Some(u_dir)) = (&self.upper, &dir.upper) {
            parent_upper_opaque = is_layer_dir_opaque(&u.fs, u_dir).await?;
            match probe_layer_child(&u.fs, u_dir, name).await? {
                LayerProbe::Whiteout => {
                    return Ok(ChildLookup::Missing { saw_whiteout: true });
                }
                LayerProbe::Entry(entry) => {
                    if !entry.metadata.is_dir() {
                        return Ok(ChildLookup::Found(ResolvedChild {
                            file_type: entry.metadata.file_type,
                            upper: Some(entry.handle),
                            lowers: Vec::new(),
                            upper_opaque: false,
                            locked: false,
                            locked_ancestor: false,
                            metadata: entry.metadata,
                        }));
                    }
                    upper_opaque = is_layer_dir_opaque(&u.fs, &entry.handle).await?;
                    upper_dir_handle = Some(entry.handle);
                    first_meta = Some(entry.metadata);
                    if upper_opaque {
                        return Ok(ChildLookup::Found(ResolvedChild {
                            file_type: FileType::Dir,
                            upper: upper_dir_handle,
                            lowers: Vec::new(),
                            upper_opaque: true,
                            locked: false,
                            locked_ancestor: false,
                            metadata: first_meta.expect("set above"),
                        }));
                    }
                }
                LayerProbe::Missing => {}
            }
        }

        if !parent_upper_opaque {
            for (idx, l_dir) in &dir.lowers {
                let l_fs = &self.lowers[*idx].fs;
                match probe_layer_child(l_fs, l_dir, name).await? {
                    LayerProbe::Whiteout => {
                        if first_meta.is_some() {
                            break;
                        }
                        return Ok(ChildLookup::Missing { saw_whiteout: true });
                    }
                    LayerProbe::Entry(entry) => {
                        if first_meta.is_some() {
                            if !entry.metadata.is_dir() {
                                break;
                            }
                            let opaque = is_layer_dir_opaque(l_fs, &entry.handle).await?;
                            lower_handles.push((*idx, entry.handle));
                            if opaque {
                                break;
                            }
                        } else if !entry.metadata.is_dir() {
                            return Ok(ChildLookup::Found(ResolvedChild {
                                file_type: entry.metadata.file_type,
                                upper: None,
                                lowers: vec![(*idx, entry.handle)],
                                upper_opaque: false,
                                locked: false,
                                locked_ancestor: false,
                                metadata: entry.metadata,
                            }));
                        } else {
                            let opaque = is_layer_dir_opaque(l_fs, &entry.handle).await?;
                            lower_handles.push((*idx, entry.handle));
                            first_meta = Some(entry.metadata);
                            if opaque {
                                break;
                            }
                        }
                    }
                    LayerProbe::Missing => {}
                }
                if *idx != self.base_layer_idx() && is_layer_dir_opaque(l_fs, l_dir).await? {
                    break;
                }
            }
        }

        match first_meta {
            Some(metadata) => Ok(ChildLookup::Found(ResolvedChild {
                file_type: FileType::Dir,
                upper: upper_dir_handle,
                lowers: lower_handles,
                upper_opaque,
                locked: false,
                locked_ancestor: false,
                metadata,
            })),
            None => Ok(ChildLookup::Missing {
                saw_whiteout: false,
            }),
        }
    }

    async fn resolve_locked_ancestor(
        &self,
        dir: &OverlayNode,
        name: &str,
        child_path: &[String],
    ) -> Result<ChildLookup> {
        let mut upper_dir_handle: Option<Handle> = None;
        let mut upper_opaque = false;
        let mut lower_handles: Vec<(usize, Handle)> = Vec::new();
        let mut first_meta: Option<Metadata> = None;
        let mut stop_lowers = false;

        if let (Some(u), Some(u_dir)) = (&self.upper, &dir.upper) {
            let parent_opaque = is_layer_dir_opaque(&u.fs, u_dir).await?;
            if let LayerProbe::Entry(entry) = probe_layer_child(&u.fs, u_dir, name).await?
                && entry.metadata.is_dir()
            {
                upper_opaque = is_layer_dir_opaque(&u.fs, &entry.handle).await?;
                upper_dir_handle = Some(entry.handle);
                first_meta = Some(entry.metadata);
                if upper_opaque {
                    stop_lowers = true;
                }
            }
            if parent_opaque {
                stop_lowers = true;
            }
        }

        if !stop_lowers {
            for (idx, l_dir) in &dir.lowers {
                let l_fs = &self.lowers[*idx].fs;
                if let LayerProbe::Entry(entry) = probe_layer_child(l_fs, l_dir, name).await?
                    && entry.metadata.is_dir()
                {
                    let opaque = is_layer_dir_opaque(l_fs, &entry.handle).await?;
                    if first_meta.is_none() {
                        first_meta = Some(entry.metadata);
                    }
                    lower_handles.push((*idx, entry.handle));
                    if opaque {
                        break;
                    }
                }
                if *idx != self.base_layer_idx() && is_layer_dir_opaque(l_fs, l_dir).await? {
                    break;
                }
            }
        }

        if first_meta.is_none()
            && let Some(base_entry) = self.resolve_in_base(child_path).await?
            && base_entry.metadata.is_dir()
        {
            let base_idx = self.base_layer_idx();
            // Do not merge non-locked base contents if a parent layer was opaque; locked children
            // bypass `lowers` via `resolve_in_base`.
            if !stop_lowers {
                lower_handles.push((base_idx, base_entry.handle));
            } else {
                // Keep base handle only for metadata; mark upper_opaque so non-locked lower entries
                // remain hidden while locked descendants still resolve from base.
                lower_handles.push((base_idx, base_entry.handle));
                upper_opaque = true;
            }
            first_meta = Some(base_entry.metadata);
        }

        match first_meta {
            Some(metadata) => Ok(ChildLookup::Found(ResolvedChild {
                file_type: FileType::Dir,
                upper: upper_dir_handle,
                lowers: lower_handles,
                upper_opaque,
                locked: false,
                locked_ancestor: true,
                metadata,
            })),
            None => Ok(ChildLookup::Missing {
                saw_whiteout: false,
            }),
        }
    }

    fn register_resolved(
        &self,
        parent_ino: u64,
        parent_path: &[String],
        name: &str,
        resolved: &ResolvedChild,
    ) -> Result<(NodeId, Option<u64>)> {
        let mut child_path = parent_path.to_vec();
        child_path.push(name.to_string());
        let mut state = self.state.borrow_mut();

        // Coalesce non-directory, non-locked hardlinks via `by_origin` for BOTH upper-backed and
        // lower-only entries (`R2-H12`) so lower hardlinks preserve shared `st_ino`, shared
        // advisory lock domain, and POSIX same-file `rename("a", "b")` no-op BEFORE copy-up.
        // Lower-only handles also carry a per-path `LowerAlias` proof so copy-up/mutation of one
        // alias diverges cleanly at its own path without mutating or breaking sibling aliases.
        let is_lower_non_dir =
            !resolved.locked && resolved.file_type != FileType::Dir && resolved.upper.is_none();
        let origin_key = if !resolved.locked && resolved.file_type != FileType::Dir {
            if let Some(u) = &resolved.upper {
                Some((None, u.node))
            } else {
                resolved.lowers.first().map(|(idx, h)| (Some(*idx), h.node))
            }
        } else {
            None
        };

        let ensure_lower_alias = |state: &mut OverlayState, node_id: NodeId| -> Option<u64> {
            if !is_lower_non_dir {
                return None;
            }
            if let Some(&existing_aid) = state.path_to_alias.get(&child_path)
                && let Some(alias) = state.aliases.get_mut(&existing_aid)
                && !alias.unlinked
                && alias.origin_ino == node_id.ino
                && alias.origin_generation == node_id.generation
                && alias.current_ino == node_id.ino
            {
                alias.parent_ino = parent_ino;
                alias.name = name.to_string();
                return Some(existing_aid);
            }
            let aid = state.next_alias_id;
            state.next_alias_id += 1;
            state.aliases.insert(
                aid,
                LowerAlias {
                    origin_ino: node_id.ino,
                    origin_generation: node_id.generation,
                    current_ino: node_id.ino,
                    path: child_path.clone(),
                    parent_ino,
                    name: name.to_string(),
                    unlinked: false,
                },
            );
            state.path_to_alias.insert(child_path.clone(), aid);
            Some(aid)
        };

        // 1. Check hard-link / post-copy-up origin table for non-directory, non-locked entries.
        if let Some(key) = origin_key
            && let Some(&existing_ino) = state.by_origin.get(&key)
            && let Some(existing) = state.nodes.get_mut(&existing_ino)
            && !existing.unlinked
            && !existing.locked
            && existing.file_type == resolved.file_type
            && (resolved.upper.is_some() || existing.upper.is_none())
        {
            if resolved.upper.is_some() {
                existing.upper = resolved.upper.clone();
            }
            let node_id = existing.node_id();
            state.path_to_ino.insert(child_path.clone(), existing_ino);
            let alias_id = ensure_lower_alias(&mut state, node_id);
            return Ok((node_id, alias_id));
        }

        // 2. Check existing path entry.
        if let Some(&existing_ino) = state.path_to_ino.get(&child_path) {
            let matches = state.nodes.get(&existing_ino).is_some_and(|n| {
                !n.unlinked
                    && n.file_type == resolved.file_type
                    && n.locked == resolved.locked
                    && (n.file_type == FileType::Dir
                        || n.locked
                        || (resolved.upper.is_some()
                            && n.upper.as_ref().map(|h| h.node)
                                == resolved.upper.as_ref().map(|h| h.node))
                        || (resolved.upper.is_none()
                            && n.upper.is_none()
                            && n.lowers.first().map(|(i, h)| (*i, h.node))
                                == resolved.lowers.first().map(|(i, h)| (*i, h.node))))
            });
            if matches {
                let node = state.nodes.get_mut(&existing_ino).expect("checked");
                node.parent_ino = Some(parent_ino);
                node.name = name.to_string();
                node.upper = resolved.upper.clone();
                node.lowers = resolved.lowers.clone();
                node.upper_opaque = resolved.upper_opaque;
                node.locked_ancestor = resolved.locked_ancestor;
                let node_id = node.node_id();
                if let Some(key) = origin_key {
                    state.by_origin.insert(key, existing_ino);
                }
                let alias_id = ensure_lower_alias(&mut state, node_id);
                return Ok((node_id, alias_id));
            }
            // Path was externally replaced; retire old path mapping.
            state.unlink_path(&child_path);
        }

        // 3. Allocate fresh stable JS-safe inode number.
        let ino = state.alloc_ino()?;
        let node = OverlayNode {
            ino,
            generation: 1,
            file_type: resolved.file_type,
            path: child_path.clone(),
            parent_ino: Some(parent_ino),
            name: name.to_string(),
            upper: resolved.upper.clone(),
            lowers: resolved.lowers.clone(),
            upper_opaque: resolved.upper_opaque,
            locked: resolved.locked,
            locked_ancestor: resolved.locked_ancestor,
            unlinked: false,
            opens: 0,
        };
        let node_id = node.node_id();
        state.nodes.insert(ino, node);
        state.path_to_ino.insert(child_path.clone(), ino);
        if let Some(key) = origin_key {
            state.by_origin.insert(key, ino);
        }
        let alias_id = ensure_lower_alias(&mut state, node_id);
        Ok((node_id, alias_id))
    }

    fn register_new_upper(
        &self,
        parent_ino: u64,
        parent_path: &[String],
        name: &str,
        upper_handle: Handle,
        file_type: FileType,
        upper_opaque: bool,
    ) -> Result<NodeId> {
        let mut child_path = parent_path.to_vec();
        child_path.push(name.to_string());
        let mut state = self.state.borrow_mut();
        if state.path_to_ino.contains_key(&child_path) {
            state.unlink_path(&child_path);
        }
        let ino = state.alloc_ino()?;
        let locked_ancestor = self.is_locked_ancestor(&child_path);
        let node = OverlayNode {
            ino,
            generation: 1,
            file_type,
            path: child_path.clone(),
            parent_ino: Some(parent_ino),
            name: name.to_string(),
            upper: Some(upper_handle.clone()),
            lowers: Vec::new(),
            upper_opaque,
            locked: false,
            locked_ancestor,
            unlinked: false,
            opens: 0,
        };
        let node_id = node.node_id();
        state.nodes.insert(ino, node);
        state.path_to_ino.insert(child_path, ino);
        if file_type != FileType::Dir {
            state.by_origin.insert((None, upper_handle.node), ino);
        }
        Ok(node_id)
    }

    /// Find the highest-precedence lower directory handle for `rel` without following symlinks.
    async fn find_winning_lower_dir(&self, rel: &[String]) -> Result<(usize, Handle, Metadata)> {
        let root = root_cred_raw();
        for (idx, layer) in self.lowers.iter().enumerate() {
            let mut cur = layer.root.clone();
            let mut ok = true;
            for comp in rel {
                check_component(comp)?;
                if is_whiteout_name(comp) {
                    ok = false;
                    break;
                }
                match probe_layer_child(&layer.fs, &cur, comp).await? {
                    LayerProbe::Entry(e) if e.metadata.is_dir() => cur = e.handle,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let meta = layer.fs.metadata(&root, &cur).await?;
                if meta.is_dir() {
                    return Ok((idx, cur, meta));
                }
            }
        }
        Err(Errno::ENOENT)
    }

    /// Ensure the directory `dir_ino` exists in `upper`, creating missing ancestor directories
    /// strictly single-component via `work_root` staging without following any symlinks.
    async fn ensure_upper_dir(&self, dir_ino: u64) -> Result<Handle> {
        let upper = self.require_rw()?;
        let snapshot = {
            let state = self.state.borrow();
            state.nodes.get(&dir_ino).cloned().ok_or(Errno::ESTALE)?
        };
        if snapshot.unlinked {
            return Err(Errno::ENOENT);
        }
        if snapshot.file_type != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        if snapshot.locked {
            return Err(Errno::EROFS);
        }
        if let Some(u) = snapshot.upper {
            return Ok(u);
        }
        if dir_ino == ROOT_INO {
            return Ok(upper.upper_root.clone());
        }

        let root = root_cred_raw();
        let mut cur_upper = upper.upper_root.clone();
        for i in 0..snapshot.path.len() {
            let comp = &snapshot.path[i];
            let prefix = &snapshot.path[..=i];
            check_component(comp)?;
            if is_whiteout_name(comp) {
                return Err(Errno::EINVAL);
            }
            match upper.fs.lookup(&root, &cur_upper, comp).await {
                Ok(entry) => {
                    if !entry.metadata.is_dir() {
                        // Never follow symlinks or traverse non-directories inside upper.
                        return Err(Errno::ENOTDIR);
                    }
                    cur_upper = entry.handle;
                }
                Err(Errno::ENOENT) => {
                    let (l_idx, l_handle, l_meta) = self.find_winning_lower_dir(prefix).await?;
                    let l_fs = &self.lowers[l_idx].fs;
                    // R2-M6: Persist `trusted.overlay.opaque = b"y"` whenever materializing a
                    // locked ancestor synthesized as opaque in memory OR any child of an opaque
                    // upper directory so previously hidden unlocked lower entries stay hidden.
                    let cached_opaque = {
                        let state = self.state.borrow();
                        state
                            .path_to_ino
                            .get(prefix)
                            .and_then(|ino| state.nodes.get(ino))
                            .is_some_and(|n| n.upper_opaque)
                    };
                    let need_opaque =
                        cached_opaque || is_layer_dir_opaque(&upper.fs, &cur_upper).await?;
                    let tmp_name = self.state.borrow_mut().alloc_work_name();
                    let tmp_entry = upper
                        .fs
                        .mkdir(&root, &upper.work_root, &tmp_name, 0o700)
                        .await?;
                    let stage_res: Result<()> = async {
                        copy_non_overlay_xattrs(l_fs, &l_handle, &upper.fs, &tmp_entry.handle)
                            .await?;
                        if need_opaque {
                            upper
                                .fs
                                .setxattr(
                                    &root,
                                    &tmp_entry.handle,
                                    OVERLAY_OPAQUE_XATTR,
                                    b"y",
                                    XattrFlags::empty(),
                                )
                                .await?;
                        }
                        apply_preserved_attrs(&upper.fs, &tmp_entry.handle, &l_meta).await?;
                        upper
                            .fs
                            .rename(
                                &root,
                                &upper.work_root,
                                &tmp_name,
                                &cur_upper,
                                comp,
                                RenameFlags::NOREPLACE,
                            )
                            .await
                    }
                    .await;
                    if let Err(err) = stage_res {
                        let _ = upper.fs.rmdir(&root, &upper.work_root, &tmp_name).await;
                        if err == Errno::EEXIST {
                            let raced = upper.fs.lookup(&root, &cur_upper, comp).await?;
                            if !raced.metadata.is_dir() {
                                return Err(Errno::ENOTDIR);
                            }
                            cur_upper = raced.handle;
                        } else {
                            return Err(err);
                        }
                    } else {
                        cur_upper = tmp_entry.handle;
                        if need_opaque {
                            let mut state = self.state.borrow_mut();
                            if let Some(&cached_ino) = state.path_to_ino.get(prefix)
                                && let Some(cached_node) = state.nodes.get_mut(&cached_ino)
                                && cached_node.file_type == FileType::Dir
                                && !cached_node.locked
                            {
                                cached_node.upper_opaque = true;
                            }
                        }
                    }
                }
                Err(e) => return Err(e),
            }

            let mut state = self.state.borrow_mut();
            if let Some(&cached_ino) = state.path_to_ino.get(prefix)
                && let Some(cached_node) = state.nodes.get_mut(&cached_ino)
                && cached_node.file_type == FileType::Dir
                && !cached_node.locked
            {
                cached_node.upper = Some(cur_upper.clone());
            }
        }

        let mut state = self.state.borrow_mut();
        if let Some(node) = state.nodes.get_mut(&dir_ino) {
            node.upper = Some(cur_upper.clone());
        }
        Ok(cur_upper)
    }

    /// Atomically copy up `node_ino` into `upper` via `work_root`, preserving `uid`/`gid`/`mode`/
    /// `atime`/`mtime` and non-`trusted.overlay.*` xattrs, diverging cleanly to a fresh upper
    /// inode if sibling lower hardlinks still reference `node_ino` (`R2-H12`), and eagerly
    /// redirecting active lower open references for this path to the new upper handle.
    async fn copy_up_node_with_alias(
        &self,
        node_ino: u64,
        alias_opt: Option<&(u64, LowerAlias)>,
        skip_data: bool,
    ) -> Result<(u64, Handle)> {
        if let Some((aid, alias)) = alias_opt {
            if alias.unlinked {
                return Err(Errno::ENOENT);
            }
            self.copy_up_node_at(
                node_ino,
                Some((alias.parent_ino, &alias.name, alias.path.clone(), Some(*aid))),
                skip_data,
            )
            .await
        } else {
            self.copy_up_node_at(node_ino, None, skip_data).await
        }
    }

    async fn copy_up_node_at(
        &self,
        node_ino: u64,
        target_loc: Option<(u64, &str, Vec<String>, Option<u64>)>,
        skip_data: bool,
    ) -> Result<(u64, Handle)> {
        let upper = self.require_rw()?;
        let snapshot = {
            let state = self.state.borrow();
            state.nodes.get(&node_ino).cloned().ok_or(Errno::ESTALE)?
        };
        if snapshot.locked || self.is_locked_path(&snapshot.path) {
            return Err(Errno::EROFS);
        }
        if snapshot.unlinked {
            return Err(Errno::ENOENT);
        }
        if let Some(u) = snapshot.upper {
            return Ok((node_ino, u));
        }
        if snapshot.file_type == FileType::Dir {
            let u = self.ensure_upper_dir(node_ino).await?;
            return Ok((node_ino, u));
        }

        let (lower_idx, lower_handle) = snapshot.lowers.first().cloned().ok_or(Errno::ESTALE)?;
        let (parent_ino, name, target_path, alias_id) = match target_loc {
            Some((p_ino, n, t_path, aid)) => (p_ino, n.to_string(), t_path, aid),
            None => (
                snapshot.parent_ino.ok_or(Errno::EINVAL)?,
                snapshot.name.clone(),
                snapshot.path.clone(),
                None,
            ),
        };
        if self.is_locked_path(&target_path) {
            return Err(Errno::EROFS);
        }
        check_component(&name)?;
        if is_whiteout_name(&name) {
            return Err(Errno::EINVAL);
        }

        let upper_parent = self.ensure_upper_dir(parent_ino).await?;

        // Re-check if a concurrent task finished copying up THIS path while we awaited parent creation.
        {
            let state = self.state.borrow();
            if let Some(&cur_path_ino) = state.path_to_ino.get(&target_path)
                && let Some(u) = state
                    .nodes
                    .get(&cur_path_ino)
                    .and_then(|n| n.upper.clone())
            {
                return Ok((cur_path_ino, u));
            }
        }

        let l_fs = &self.lowers[lower_idx].fs;
        let root = root_cred_raw();
        let l_meta = l_fs.metadata(&root, &lower_handle).await?;
        if is_char_whiteout(&l_meta) {
            return Err(Errno::ENOENT);
        }

        let tmp_name = self.state.borrow_mut().alloc_work_name();
        let staged_handle: Result<Handle> = async {
            let tmp_handle = match l_meta.file_type {
                FileType::File => {
                    let mut r_opts = OpenOptions::new();
                    r_opts.read(true);
                    let l_open = l_fs.open(&root, &lower_handle, &r_opts).await?;

                    let mut w_opts = OpenOptions::new();
                    w_opts.write(true).create_new(true);
                    let (tmp_entry, u_open) = match upper
                        .fs
                        .create(&root, &upper.work_root, &tmp_name, 0o600, &w_opts)
                        .await
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            let _ = l_fs.release(&l_open).await;
                            return Err(e);
                        }
                    };

                    let copy_res: Result<()> = if skip_data {
                        Ok(())
                    } else {
                        async {
                            let mut buf = vec![0u8; COPY_UP_CHUNK_SIZE];
                            let mut offset = 0u64;
                            loop {
                                let n = l_fs.read_at(&l_open, &mut buf, offset).await?;
                                if n == 0 {
                                    break;
                                }
                                let mut written_total = 0usize;
                                while written_total < n {
                                    let w = upper
                                        .fs
                                        .write_at(
                                            &u_open,
                                            &buf[written_total..n],
                                            WriteAt::Offset(offset + written_total as u64),
                                        )
                                        .await?;
                                    if w.len == 0 {
                                        return Err(Errno::EIO);
                                    }
                                    written_total += w.len;
                                }
                                offset = offset.checked_add(n as u64).ok_or(Errno::EFBIG)?;
                            }
                            Ok(())
                        }
                        .await
                    };

                    let l_rel = l_fs.release(&l_open).await;
                    let u_rel = upper.fs.release(&u_open).await;
                    copy_res?;
                    l_rel?;
                    u_rel?;
                    tmp_entry.handle
                }
                FileType::Symlink => {
                    // Strictly preserve symlink inode without dereferencing its target.
                    let target = l_fs.read_link(&root, &lower_handle).await?;
                    upper
                        .fs
                        .symlink(&root, &upper.work_root, &tmp_name, &target)
                        .await?
                        .handle
                }
                FileType::Socket => {
                    upper
                        .fs
                        .mksock(&root, &upper.work_root, &tmp_name, 0o600)
                        .await?
                        .handle
                }
                FileType::CharDevice => {
                    let rdev = l_meta.rdev.as_deref().unwrap_or("");
                    if rdev == WHITEOUT_RDEV {
                        return Err(Errno::ENOENT);
                    }
                    upper
                        .fs
                        .mknod(&root, &upper.work_root, &tmp_name, 0o600, rdev)
                        .await?
                        .handle
                }
                FileType::Fifo => {
                    upper
                        .fs
                        .mknod(&root, &upper.work_root, &tmp_name, 0o600, "")
                        .await?
                        .handle
                }
                FileType::Dir => return Err(Errno::EISDIR),
            };

            copy_non_overlay_xattrs(l_fs, &lower_handle, &upper.fs, &tmp_handle).await?;
            apply_preserved_attrs(&upper.fs, &tmp_handle, &l_meta).await?;
            upper
                .fs
                .rename(
                    &root,
                    &upper.work_root,
                    &tmp_name,
                    &upper_parent,
                    &name,
                    RenameFlags::NOREPLACE,
                )
                .await?;
            Ok(tmp_handle)
        }
        .await;

        let upper_handle = match staged_handle {
            Ok(h) => h,
            Err(e) => {
                let _ = upper.fs.unlink(&root, &upper.work_root, &tmp_name).await;
                if e == Errno::EEXIST {
                    {
                        let state = self.state.borrow();
                        if let Some(&cur_path_ino) = state.path_to_ino.get(&target_path)
                            && let Some(raced_upper) = state
                                .nodes
                                .get(&cur_path_ino)
                                .and_then(|n| n.upper.clone())
                        {
                            return Ok((cur_path_ino, raced_upper));
                        }
                    }
                    // R2-M4: Check the backing upper directory in case a concurrent task's rename
                    // became visible on an async driver before publishing `node.upper`.
                    if let Ok(raced_entry) = upper.fs.lookup(&root, &upper_parent, &name).await
                        && !is_char_whiteout(&raced_entry.metadata)
                        && raced_entry.metadata.file_type == l_meta.file_type
                    {
                        raced_entry.handle
                    } else {
                        return Err(e);
                    }
                } else {
                    return Err(e);
                }
            }
        };

        let (effective_ino, diverged, diverged_aliases, wake_old_lock_waiters) = {
            let mut state = self.state.borrow_mut();
            let sibling_path = state
                .path_to_ino
                .iter()
                .find_map(|(p, &i)| (i == node_ino && p != &target_path).then(|| p.clone()));

            if let Some(other_path) = sibling_path {
                // R2-H12 / R3-M14: Sibling lower hardlink(s) still share `node_ino`; fork a fresh
                // upper inode for `target_path` while leaving `node_ino` and its sibling lower
                // aliases intact, and migrate existing open FDs (and their advisory locks +
                // refcounts) on `target_path`'s alias(es) to `new_ino` so lock domains stay unified!
                let new_ino = state.alloc_ino()?;
                let new_node = OverlayNode {
                    ino: new_ino,
                    generation: 1,
                    file_type: snapshot.file_type,
                    path: target_path.clone(),
                    parent_ino: Some(parent_ino),
                    name: name.clone(),
                    upper: Some(upper_handle.clone()),
                    lowers: snapshot.lowers.clone(),
                    upper_opaque: false,
                    locked: false,
                    locked_ancestor: false,
                    unlinked: false,
                    opens: 0,
                };
                state.nodes.insert(new_ino, new_node);
                state.path_to_ino.insert(target_path.clone(), new_ino);
                state.by_origin.insert((None, upper_handle.node), new_ino);
                let mut diverged_aliases: HashSet<u64> = HashSet::new();
                for (&aid, alias) in state.aliases.iter_mut() {
                    if !alias.unlinked
                        && (alias_id == Some(aid) || alias.path == target_path)
                    {
                        alias.current_ino = new_ino;
                        diverged_aliases.insert(aid);
                    }
                }
                let mut migrated_open_ids: Vec<u64> = Vec::new();
                let mut migrated_posix_owners: HashSet<u64> = HashSet::new();
                for (&oid, rec) in state.opens.iter_mut() {
                    if rec.lock_ino == node_ino
                        && rec
                            .alias_id
                            .is_some_and(|aid| diverged_aliases.contains(&aid))
                    {
                        rec.lock_ino = new_ino;
                        migrated_open_ids.push(oid);
                        migrated_posix_owners.extend(rec.posix_owners.iter().copied());
                    }
                }
                if !migrated_open_ids.is_empty() {
                    let moved_count = migrated_open_ids.len();
                    if let Some(orig) = state.nodes.get_mut(&node_ino) {
                        orig.opens = orig.opens.saturating_sub(moved_count);
                    }
                    if let Some(nn) = state.nodes.get_mut(&new_ino) {
                        nn.opens = nn.opens.saturating_add(moved_count);
                    }
                    let still_on_orig_posix: HashSet<u64> = state
                        .opens
                        .values()
                        .filter(|rec| rec.lock_ino == node_ino)
                        .flat_map(|rec| rec.posix_owners.iter().copied())
                        .collect();
                    let migrated_open_set: HashSet<u64> =
                        migrated_open_ids.iter().copied().collect();
                    if let Some(orig_locks) = state.locks.get_mut(&node_ino) {
                        let mut moved_to_new = Vec::new();
                        let mut kept_on_orig = Vec::with_capacity(orig_locks.len());
                        for entry in orig_locks.drain(..) {
                            match entry.family {
                                LockFamily::Flock if migrated_open_set.contains(&entry.owner) => {
                                    moved_to_new.push(entry);
                                }
                                LockFamily::Posix
                                    if migrated_open_set.contains(&entry.owner)
                                        || migrated_posix_owners.contains(&entry.owner) =>
                                {
                                    moved_to_new.push(entry);
                                    if still_on_orig_posix.contains(&entry.owner) {
                                        kept_on_orig.push(entry);
                                    }
                                }
                                _ => kept_on_orig.push(entry),
                            }
                        }
                        *orig_locks = kept_on_orig;
                        if orig_locks.is_empty() {
                            state.locks.remove(&node_ino);
                        }
                        if !moved_to_new.is_empty() {
                            state.locks.entry(new_ino).or_default().extend(moved_to_new);
                        }
                    }
                }
                // Ensure the remaining lower node's primary path points to a surviving lower sibling.
                let other_parent = if other_path.len() <= 1 {
                    Some(ROOT_INO)
                } else {
                    state
                        .path_to_ino
                        .get(&other_path[..other_path.len() - 1])
                        .copied()
                };
                let other_name = other_path.last().cloned().unwrap_or_default();
                if let Some(orig) = state.nodes.get_mut(&node_ino)
                    && orig.path == target_path
                {
                    orig.path = other_path;
                    orig.parent_ino = other_parent;
                    orig.name = other_name;
                }
                (
                    new_ino,
                    true,
                    diverged_aliases,
                    !migrated_open_ids.is_empty(),
                )
            } else {
                // Sole cached path for `node_ino`: promote in place, and detach the lower origin
                // key so any unseen lower hardlink looked up later gets a clean lower node.
                if state.by_origin.get(&(Some(lower_idx), lower_handle.node)) == Some(&node_ino) {
                    state.by_origin.remove(&(Some(lower_idx), lower_handle.node));
                }
                if let Some(node) = state.nodes.get_mut(&node_ino) {
                    node.upper = Some(upper_handle.clone());
                    node.path = target_path;
                    node.parent_ino = Some(parent_ino);
                    node.name = name;
                }
                state.by_origin.insert((None, upper_handle.node), node_ino);
                (node_ino, false, HashSet::new(), false)
            }
        };

        if wake_old_lock_waiters {
            self.wake_lock_waiters(node_ino);
        }

        // Eagerly redirect active lower open references for this path to the new upper handle.
        self.redirect_lower_opens(node_ino, &diverged_aliases, diverged, &upper_handle)
            .await;

        Ok((effective_ino, upper_handle))
    }

    async fn redirect_lower_opens(
        &self,
        node_ino: u64,
        diverged_aliases: &HashSet<u64>,
        diverged: bool,
        upper_handle: &Handle,
    ) {
        let Some(ref upper) = self.upper else {
            return;
        };
        if diverged && diverged_aliases.is_empty() {
            return;
        }
        let to_redirect: Vec<(u64, Access)> = {
            let state = self.state.borrow();
            state
                .opens
                .iter()
                .filter_map(|(&id, rec)| {
                    if rec.ino == node_ino
                        && matches!(rec.backend, BackendOpen::Lower { .. })
                        && (!diverged
                            || rec
                                .alias_id
                                .is_some_and(|aid| diverged_aliases.contains(&aid)))
                    {
                        Some((id, rec.access))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let root = root_cred_raw();
        for (open_id, access) in to_redirect {
            let mut opts = OpenOptions::new();
            match access {
                Access::Read => {
                    opts.read(true);
                }
                Access::Exec => {
                    opts.exec(true);
                }
                Access::Path => {
                    opts.path(true);
                }
                // Lower-only opens are never writable; skip defensively.
                Access::Write | Access::ReadWrite => continue,
            }
            let Ok(new_open) = upper.fs.open(&root, upper_handle, &opts).await else {
                continue;
            };
            let old_backend = {
                let mut state = self.state.borrow_mut();
                if let Some(rec) = state.opens.get_mut(&open_id) {
                    if matches!(rec.backend, BackendOpen::Lower { .. }) {
                        Some(std::mem::replace(
                            &mut rec.backend,
                            BackendOpen::Upper(new_open.clone()),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            match old_backend {
                Some(BackendOpen::Lower { layer_idx, open }) => {
                    let _ = self.lowers[layer_idx].fs.release(&open).await;
                }
                _ => {
                    let _ = upper.fs.release(&new_open).await;
                }
            }
        }
    }

    /// Stage an atomic `0:0` whiteout replacement when `name` already exists in `upper_dir`, or
    /// create the `0:0` whiteout directly when `name` is absent in `upper_dir`.
    async fn place_whiteout(&self, upper_dir: &Handle, name: &str, replace_existing: bool) -> Result<()> {
        let upper = self.require_rw()?;
        let root = root_cred_raw();
        if replace_existing {
            let tmp_wh = self.state.borrow_mut().alloc_work_name();
            upper
                .fs
                .mknod(&root, &upper.work_root, &tmp_wh, 0, WHITEOUT_RDEV)
                .await?;
            if let Err(e) = upper
                .fs
                .rename(
                    &root,
                    &upper.work_root,
                    &tmp_wh,
                    upper_dir,
                    name,
                    RenameFlags::empty(),
                )
                .await
            {
                let _ = upper.fs.unlink(&root, &upper.work_root, &tmp_wh).await;
                return Err(e);
            }
            Ok(())
        } else {
            upper
                .fs
                .mknod(&root, upper_dir, name, 0, WHITEOUT_RDEV)
                .await
                .map(|_| ())
        }
    }

    /// Remove all residual whiteout/opaque markers inside an already-emptied upper directory moved
    /// into `work_root`, then remove the directory itself.
    async fn cleanup_work_dir_entry(&self, dir_handle: &Handle, tmp_name: &str) {
        let Some(ref upper) = self.upper else {
            return;
        };
        let root = root_cred_raw();
        if let Ok(entries) = upper.fs.read_dir(&root, dir_handle).await {
            for entry in entries {
                if entry.file_type == FileType::Dir {
                    let _ = upper.fs.rmdir(&root, dir_handle, &entry.name).await;
                } else {
                    let _ = upper.fs.unlink(&root, dir_handle, &entry.name).await;
                }
            }
        }
        let _ = upper.fs.rmdir(&root, &upper.work_root, tmp_name).await;
    }

    /// Collect merged, deduplicated, deterministically sorted visible directory entries for `dir`.
    async fn list_merged_entries(&self, dir: &OverlayNode) -> Result<Vec<DirEntry>> {
        struct LayerDirListing {
            layer_opt: Option<usize>,
            handle: Handle,
            entries: Vec<DirEntry>,
            by_name: HashMap<String, usize>,
            whiteouts: HashSet<String>,
        }

        let root = root_cred_raw();
        let base_idx = self.base_layer_idx();
        let mut hidden: HashSet<String> = HashSet::new();
        let mut out: BTreeMap<String, DirEntry> = BTreeMap::new();

        // Build ordered layer dirs to inspect (skipping opaque checks on the bottom-most base).
        let mut layer_dirs: Vec<(Option<usize>, Handle)> = Vec::new();
        if !dir.locked
            && let (Some(u), Some(u_dir)) = (&self.upper, &dir.upper)
        {
            layer_dirs.push((None, u_dir.clone()));
            if !dir.lowers.is_empty() && !is_layer_dir_opaque(&u.fs, u_dir).await? {
                for (idx, l_dir) in &dir.lowers {
                    layer_dirs.push((Some(*idx), l_dir.clone()));
                    if *idx != base_idx && is_layer_dir_opaque(&self.lowers[*idx].fs, l_dir).await? {
                        break;
                    }
                }
            }
        } else if !dir.upper_opaque || dir.locked {
            for (idx, l_dir) in &dir.lowers {
                layer_dirs.push((Some(*idx), l_dir.clone()));
                if !dir.locked
                    && *idx != base_idx
                    && is_layer_dir_opaque(&self.lowers[*idx].fs, l_dir).await?
                {
                    break;
                }
            }
        }

        // Pass 1: read each layer directory once and collect per-layer whiteouts and lookup maps.
        let mut listings: Vec<LayerDirListing> = Vec::with_capacity(layer_dirs.len());
        for (layer_opt, handle) in layer_dirs {
            let fs = match layer_opt {
                None => &self.upper.as_ref().expect("upper").fs,
                Some(idx) => &self.lowers[idx].fs,
            };
            let entries = fs.read_dir(&root, &handle).await?;
            let mut whiteouts: HashSet<String> = HashSet::new();
            for e in &entries {
                if let Some(target) = e.name.strip_prefix(OVERLAY_WH_PREFIX) {
                    if !target.is_empty() && !target.starts_with(OVERLAY_WH_PREFIX) {
                        whiteouts.insert(target.to_string());
                    }
                    continue;
                }
                if e.file_type == FileType::CharDevice
                    && let Ok(looked) = fs.lookup(&root, &handle, &e.name).await
                    && is_char_whiteout(&looked.metadata)
                {
                    whiteouts.insert(e.name.clone());
                }
            }
            let mut by_name = HashMap::with_capacity(entries.len());
            for (idx, e) in entries.iter().enumerate() {
                if !is_whiteout_name(&e.name) && !whiteouts.contains(&e.name) {
                    by_name.insert(e.name.clone(), idx);
                }
            }
            listings.push(LayerDirListing {
                layer_opt,
                handle,
                entries,
                by_name,
                whiteouts,
            });
        }

        // Pass 2: resolve visible non-hidden entries without re-probing all layers via
        // `resolve_child` (eliminates 4L+2 backend RPCs per entry).
        let mut child_path = dir.path.clone();
        for layer_pos in 0..listings.len() {
            let layer_opt = listings[layer_pos].layer_opt;
            let dir_handle = listings[layer_pos].handle.clone();
            let fs = match layer_opt {
                None => &self.upper.as_ref().expect("upper").fs,
                Some(idx) => &self.lowers[idx].fs,
            };

            for entry_idx in 0..listings[layer_pos].entries.len() {
                let e = &listings[layer_pos].entries[entry_idx];
                if is_whiteout_name(&e.name) || listings[layer_pos].whiteouts.contains(&e.name) {
                    continue;
                }
                if hidden.contains(&e.name) || out.contains_key(&e.name) {
                    continue;
                }
                child_path.push(e.name.clone());
                let skip_locked = !dir.locked && self.is_locked_path(&child_path);
                let is_anc = !dir.locked && !skip_locked && self.is_locked_ancestor(&child_path);
                child_path.pop();

                if skip_locked {
                    continue;
                }
                if is_anc && e.file_type != FileType::Dir {
                    continue;
                }

                if is_anc || dir.locked {
                    if let ChildLookup::Found(resolved) = self.resolve_child(dir, &e.name).await? {
                        let (node_id, _) =
                            self.register_resolved(dir.ino, &dir.path, &e.name, &resolved)?;
                        out.insert(
                            e.name.clone(),
                            DirEntry {
                                name: e.name.clone(),
                                node: node_id,
                                file_type: resolved.file_type,
                            },
                        );
                    }
                    continue;
                }

                if e.file_type != FileType::Dir {
                    // O(1) warm cache fast path via `by_origin` (0 backend RPCs).
                    let cached_handle: Option<Handle> = {
                        let state = self.state.borrow();
                        state
                            .by_origin
                            .get(&(layer_opt, e.node))
                            .and_then(|&ino| state.nodes.get(&ino))
                            .filter(|n| {
                                !n.unlinked
                                    && !n.locked
                                    && n.file_type == e.file_type
                                    && (layer_opt.is_none() == n.upper.is_some())
                            })
                            .and_then(|n| match layer_opt {
                                None => n.upper.clone(),
                                Some(idx) => n
                                    .lowers
                                    .first()
                                    .filter(|(i, _)| *i == idx)
                                    .map(|(_, h)| h.clone()),
                            })
                    };
                    let resolved = if let Some(handle) = cached_handle {
                        let (upper, lowers) = match layer_opt {
                            None => (Some(handle), Vec::new()),
                            Some(idx) => (None, vec![(idx, handle)]),
                        };
                        ResolvedChild {
                            file_type: e.file_type,
                            upper,
                            lowers,
                            upper_opaque: false,
                            locked: false,
                            locked_ancestor: false,
                            metadata: Metadata {
                                file_type: e.file_type,
                                mode: 0,
                                nlink: 1,
                                uid: 0,
                                gid: 0,
                                size: 0,
                                atime: crate::Timespec::default(),
                                mtime: crate::Timespec::default(),
                                ctime: crate::Timespec::default(),
                                rdev: None,
                                acl: false,
                            },
                        }
                    } else {
                        let looked = match fs.lookup(&root, &dir_handle, &e.name).await {
                            Ok(entry) => entry,
                            Err(Errno::ENOENT) => continue,
                            Err(err) => return Err(err),
                        };
                        if looked.metadata.is_dir() {
                            if let ChildLookup::Found(resolved) =
                                self.resolve_child(dir, &e.name).await?
                            {
                                let (node_id, _) =
                                    self.register_resolved(dir.ino, &dir.path, &e.name, &resolved)?;
                                out.insert(
                                    e.name.clone(),
                                    DirEntry {
                                        name: e.name.clone(),
                                        node: node_id,
                                        file_type: resolved.file_type,
                                    },
                                );
                            }
                            continue;
                        }
                        let (upper, lowers) = match layer_opt {
                            None => (Some(looked.handle), Vec::new()),
                            Some(idx) => (None, vec![(idx, looked.handle)]),
                        };
                        ResolvedChild {
                            file_type: looked.metadata.file_type,
                            upper,
                            lowers,
                            upper_opaque: false,
                            locked: false,
                            locked_ancestor: false,
                            metadata: looked.metadata,
                        }
                    };
                    let (node_id, _) =
                        self.register_resolved(dir.ino, &dir.path, &e.name, &resolved)?;
                    out.insert(
                        e.name.clone(),
                        DirEntry {
                            name: e.name.clone(),
                            node: node_id,
                            file_type: resolved.file_type,
                        },
                    );
                    continue;
                }

                // Directory entry: look up only in layers that actually contain `e.name` in the
                // already-fetched `listings`.
                let looked = match fs.lookup(&root, &dir_handle, &e.name).await {
                    Ok(entry) => entry,
                    Err(Errno::ENOENT) => continue,
                    Err(err) => return Err(err),
                };
                if !looked.metadata.is_dir() {
                    if let ChildLookup::Found(resolved) = self.resolve_child(dir, &e.name).await? {
                        let (node_id, _) =
                            self.register_resolved(dir.ino, &dir.path, &e.name, &resolved)?;
                        out.insert(
                            e.name.clone(),
                            DirEntry {
                                name: e.name.clone(),
                                node: node_id,
                                file_type: resolved.file_type,
                            },
                        );
                    }
                    continue;
                }

                let has_lower_dir = |after_pos: usize, name: &str| -> bool {
                    for l in &listings[after_pos + 1..] {
                        if l.whiteouts.contains(name) {
                            return false;
                        }
                        if let Some(&idx) = l.by_name.get(name) {
                            return l.entries[idx].file_type == FileType::Dir;
                        }
                    }
                    false
                };

                let mut upper_dir_handle: Option<Handle> = None;
                let mut upper_opaque = false;
                let mut lower_handles: Vec<(usize, Handle)> = Vec::new();
                let mut stop_merging = false;

                match layer_opt {
                    None => {
                        upper_opaque = is_layer_dir_opaque(fs, &looked.handle).await?;
                        upper_dir_handle = Some(looked.handle);
                        stop_merging = upper_opaque;
                    }
                    Some(idx) => {
                        let should_check_opaque = has_lower_dir(layer_pos, &e.name);
                        if should_check_opaque
                            && is_layer_dir_opaque(fs, &looked.handle).await?
                        {
                            stop_merging = true;
                        }
                        lower_handles.push((idx, looked.handle));
                    }
                }

                if !stop_merging {
                    for (next_pos, next_listing) in listings.iter().enumerate().skip(layer_pos + 1)
                    {
                        if next_listing.whiteouts.contains(&e.name) {
                            break;
                        }
                        let Some(&next_idx) = next_listing.by_name.get(&e.name) else {
                            continue;
                        };
                        if next_listing.entries[next_idx].file_type != FileType::Dir {
                            break;
                        }
                        let Some(l_idx) = next_listing.layer_opt else {
                            break;
                        };
                        let l_fs = &self.lowers[l_idx].fs;
                        let l_looked = match l_fs
                            .lookup(&root, &next_listing.handle, &e.name)
                            .await
                        {
                            Ok(entry) => entry,
                            Err(Errno::ENOENT) => continue,
                            Err(err) => return Err(err),
                        };
                        if !l_looked.metadata.is_dir() {
                            break;
                        }
                        let should_check_opaque = has_lower_dir(next_pos, &e.name);
                        let opaque = if should_check_opaque {
                            is_layer_dir_opaque(l_fs, &l_looked.handle).await?
                        } else {
                            false
                        };
                        lower_handles.push((l_idx, l_looked.handle));
                        if opaque {
                            break;
                        }
                    }
                }

                let resolved = ResolvedChild {
                    file_type: FileType::Dir,
                    upper: upper_dir_handle,
                    lowers: lower_handles,
                    upper_opaque,
                    locked: false,
                    locked_ancestor: false,
                    metadata: looked.metadata,
                };
                let (node_id, _) =
                    self.register_resolved(dir.ino, &dir.path, &e.name, &resolved)?;
                out.insert(
                    e.name.clone(),
                    DirEntry {
                        name: e.name.clone(),
                        node: node_id,
                        file_type: FileType::Dir,
                    },
                );
            }

            // Propagate whiteouts to lower layers (except for locked ancestors/paths handled below).
            for wh_target in &listings[layer_pos].whiteouts {
                child_path.push(wh_target.clone());
                let protect =
                    self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path);
                child_path.pop();
                if !protect {
                    hidden.insert(wh_target.clone());
                }
            }
        }

        // Always inject visible locked base paths and locked ancestor dirs from `lowers.last()`.
        for (name, is_exact_locked) in self.locked_direct_children(&dir.path) {
            if !is_exact_locked && out.contains_key(&name) {
                continue;
            }
            if let ChildLookup::Found(resolved) = self.resolve_child(dir, &name).await? {
                if !is_exact_locked && resolved.file_type != FileType::Dir {
                    continue;
                }
                let (node_id, _) = self.register_resolved(dir.ino, &dir.path, &name, &resolved)?;
                out.insert(
                    name.clone(),
                    DirEntry {
                        name,
                        node: node_id,
                        file_type: resolved.file_type,
                    },
                );
            }
        }

        Ok(out.into_values().collect())
    }

    async fn open_existing_node(
        &self,
        cred: &Cred,
        node_ino: u64,
        alias_opt: Option<(u64, LowerAlias)>,
        options: &OpenOptions,
    ) -> Result<OpenRef> {
        let access = options.access()?;
        // R2-M5: `O_PATH` (`Access::Path`) ignores `O_TRUNC` / `O_CREAT` and never copies up.
        let effective_truncate = access != Access::Path && options.is_truncate();
        let wants_write =
            access.writes() || effective_truncate || (access != Access::Path && options.is_create());
        if wants_write && self.upper.is_none() {
            return Err(Errno::EROFS);
        }

        let node = {
            let state = self.state.borrow();
            state.nodes.get(&node_ino).cloned().ok_or(Errno::ESTALE)?
        };
        if wants_write && node.locked {
            return Err(Errno::EROFS);
        }

        let (meta, pnode) = self.node_perm(&node).await?;
        if access != Access::Path {
            // R2-M5: Reject sockets (`ENXIO`), symlinks (`ELOOP`), and write/truncate on dirs
            // (`EISDIR`) strictly BEFORE triggering copy-up.
            if meta.file_type == FileType::Socket {
                return Err(Errno::ENXIO);
            }
            if meta.is_symlink() {
                return Err(Errno::ELOOP);
            }
            if meta.is_dir() && (access.writes() || effective_truncate) {
                return Err(Errno::EISDIR);
            }
            let mut mask = access.mask();
            if effective_truncate {
                mask |= WRITE;
            }
            inode::may_open(&cred.identity, &pnode, mask)?;
        }

        let mut backend_opts = *options;
        // Strip creation flags before opening an already-resolved handle; strip truncate on O_PATH.
        backend_opts.create(false).create_new(false);
        if access == Access::Path {
            backend_opts.truncate(false);
        }

        let alias_id = alias_opt.as_ref().map(|(aid, _)| *aid);
        let (open_ino, open_gen, backend) = if access.writes() || effective_truncate {
            let upper = self.require_rw()?;
            let skip_data = effective_truncate && meta.is_file();
            let (effective_ino, u_handle) = self
                .copy_up_node_with_alias(node_ino, alias_opt.as_ref(), skip_data)
                .await?;
            let u_open = upper.fs.open(cred, &u_handle, &backend_opts).await?;
            let eff_gen = self
                .state
                .borrow()
                .nodes
                .get(&effective_ino)
                .map_or(node.generation, |n| n.generation);
            (effective_ino, eff_gen, BackendOpen::Upper(u_open))
        } else {
            let refreshed = {
                let state = self.state.borrow();
                state.nodes.get(&node_ino).cloned().ok_or(Errno::ESTALE)?
            };
            if !refreshed.locked
                && let (Some(u), Some(u_handle)) = (&self.upper, &refreshed.upper)
            {
                let u_open = u.fs.open(cred, u_handle, &backend_opts).await?;
                (refreshed.ino, refreshed.generation, BackendOpen::Upper(u_open))
            } else {
                let (l_idx, l_handle) = refreshed.lowers.first().cloned().ok_or(Errno::ESTALE)?;
                let l_open = self.lowers[l_idx]
                    .fs
                    .open(cred, &l_handle, &backend_opts)
                    .await?;
                (
                    refreshed.ino,
                    refreshed.generation,
                    BackendOpen::Lower {
                        layer_idx: l_idx,
                        open: l_open,
                    },
                )
            }
        };

        Ok(self.record_open(open_ino, open_gen, access, alias_id, backend))
    }

    fn record_open(
        &self,
        ino: u64,
        generation: u64,
        access: Access,
        alias_id: Option<u64>,
        backend: BackendOpen,
    ) -> OpenRef {
        let mut state = self.state.borrow_mut();
        let id = state.next_open;
        state.next_open += 1;
        state.opens.insert(
            id,
            OverlayOpen {
                ino,
                generation,
                lock_ino: ino,
                access,
                alias_id,
                posix_owners: HashSet::new(),
                backend,
            },
        );
        if let Some(node) = state.nodes.get_mut(&ino) {
            node.opens += 1;
        }
        OpenRef {
            fs: self.id.clone(),
            id,
            node: NodeId { ino, generation },
            access,
        }
    }

    /// Rename a directory's cached path and all cached descendant paths in `OverlayState`.
    fn relocate_subtree_paths(
        &self,
        dir_ino: u64,
        old_prefix: &[String],
        new_prefix: &[String],
        new_parent_ino: u64,
        new_name: &str,
    ) {
        let mut state = self.state.borrow_mut();
        let affected: Vec<(Vec<String>, u64)> = state
            .path_to_ino
            .iter()
            .filter(|(p, _)| p.starts_with(old_prefix))
            .map(|(p, &ino)| (p.clone(), ino))
            .collect();
        for (old_p, _) in &affected {
            state.path_to_ino.remove(old_p);
        }
        for (old_p, ino) in affected {
            let mut new_p = new_prefix.to_vec();
            new_p.extend_from_slice(&old_p[old_prefix.len()..]);
            if let Some(node) = state.nodes.get_mut(&ino) {
                node.path = new_p.clone();
                if ino == dir_ino {
                    node.parent_ino = Some(new_parent_ino);
                    node.name = new_name.to_string();
                }
            }
            state.path_to_ino.insert(new_p, ino);
        }
    }

    fn lockable(
        &self,
        state: &OverlayState,
        open: &OpenRef,
        family: LockFamily,
        kind: Option<LockKind>,
        range: LockRange,
    ) -> Result<u64> {
        if open.fs != self.id {
            return Err(Errno::EBADF);
        }
        let rec = state
            .opens
            .get(&open.id)
            .filter(|r| {
                r.ino == open.node.ino
                    && r.generation == open.node.generation
                    && r.access == open.access
            })
            .ok_or(Errno::EBADF)?;
        let allowed = match (family, kind) {
            _ if rec.access == Access::Path => false,
            (LockFamily::Flock, _) | (LockFamily::Posix, None) => true,
            (LockFamily::Posix, Some(LockKind::Shared)) => rec.access.reads(),
            (LockFamily::Posix, Some(LockKind::Exclusive)) => rec.access.writes(),
        };
        if !allowed {
            return Err(Errno::EBADF);
        }
        if family == LockFamily::Flock && range != LockRange::WHOLE {
            return Err(Errno::EINVAL);
        }
        Ok(rec.lock_ino)
    }

    fn wake_lock_waiters(&self, ino: u64) {
        let wakers: Vec<Waker> = self
            .state
            .borrow()
            .waiters
            .values()
            .filter(|w| w.ino == ino)
            .map(|w| w.waker.clone())
            .collect();
        for waker in wakers {
            waker.wake();
        }
    }

    fn acquire_lock(
        &self,
        open: &OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
        waker: Option<&Waker>,
    ) -> Result<Option<u64>> {
        let mut state = self.state.borrow_mut();
        let mut ino = self.lockable(&state, open, family, Some(kind), range)?;
        let owner = crate::locks::resolve_lock_owner(open, family);
        if family == LockFamily::Flock
            && let Some(locks) = state.locks.get_mut(&ino)
            && locks
                .iter()
                .any(|l| l.owner == owner && l.family == family && l.kind != kind)
        {
            carve_locks(locks, owner, family, range);
            drop(state);
            self.wake_lock_waiters(ino);
            state = self.state.borrow_mut();
            ino = self.lockable(&state, open, family, Some(kind), range)?;
        }
        let wanted = LockEntry {
            owner,
            family,
            kind,
            range,
        };
        if state.conflict(ino, owner, family, kind, range).is_some() {
            let Some(waker) = waker else {
                return Err(Errno::EAGAIN);
            };
            if family == LockFamily::Posix && state.deadlocks(ino, wanted) {
                return Err(Errno::EDEADLK);
            }
            let id = state.next_waiter;
            state.next_waiter += 1;
            state.waiters.insert(
                id,
                LockWaiter {
                    ino,
                    lock: wanted,
                    waker: waker.clone(),
                },
            );
            return Ok(Some(id));
        }
        let locks = state.locks.entry(ino).or_default();
        carve_locks(locks, owner, family, range);
        let mut merged = range;
        locks.retain(|l| {
            let joins = l.owner == owner
                && l.family == family
                && l.kind == kind
                && l.range.touches(merged);
            if joins {
                merged = merged.union(l.range);
            }
            !joins
        });
        locks.push(LockEntry {
            owner,
            family,
            kind,
            range: merged,
        });
        if family == LockFamily::Posix
            && let Some(rec) = state.opens.get_mut(&open.id)
        {
            rec.posix_owners.insert(owner);
        }
        drop(state);
        self.wake_lock_waiters(ino);
        Ok(None)
    }

    async fn precheck_setattr(
        &self,
        cred: &Cred,
        node: &OverlayNode,
        attr: &SetAttr,
        open_writes: Option<bool>,
    ) -> Result<()> {
        let (_, pnode) = self.node_perm(node).await?;
        let mut check_node = pnode.clone();
        if let Some(mode) = attr.mode {
            inode::chmod(&cred.identity, &mut check_node, mode)?;
        }
        if attr.uid.is_some() || attr.gid.is_some() {
            inode::chown(&cred.identity, &mut check_node, attr.uid, attr.gid)?;
        }
        if let Some(size) = attr.size {
            if node.file_type == FileType::Dir {
                return Err(Errno::EISDIR);
            }
            if node.file_type != FileType::File {
                return Err(Errno::EINVAL);
            }
            if size > FILE_MAX {
                return Err(Errno::EFBIG);
            }
            match open_writes {
                Some(true) => {}
                Some(false) => return Err(Errno::EINVAL),
                None => inode::require(&cred.identity, &pnode, WRITE)?,
            }
        }
        inode::may_set_times(&cred.identity, &pnode, attr.atime, attr.mtime)?;
        Ok(())
    }

    async fn do_unlink_common(
        &self,
        cred: &Cred,
        dir: &Handle,
        name: &str,
        expected: Option<NodeId>,
    ) -> Result<()> {
        let upper = self.require_rw()?;
        check_component(name)?;
        if is_whiteout_name(name) {
            return Err(Errno::ENOENT);
        }
        let dir_node = self.check_live_dir(dir)?;
        let (_, dir_perm) = self.node_perm(&dir_node).await?;
        inode::require(&cred.identity, &dir_perm, EXEC)?;

        let mut child_path = dir_node.path.clone();
        child_path.push(name.to_string());
        if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
            return Err(Errno::EROFS);
        }

        let ChildLookup::Found(resolved) = self.resolve_child(&dir_node, name).await? else {
            return Err(Errno::ENOENT);
        };
        let (victim_node_id, _) =
            self.register_resolved(dir_node.ino, &dir_node.path, name, &resolved)?;
        if expected.is_some_and(|exp| exp != victim_node_id) {
            return Err(Errno::ESTALE);
        }

        let victim_node = {
            let state = self.state.borrow();
            state
                .nodes
                .get(&victim_node_id.ino)
                .cloned()
                .ok_or(Errno::ESTALE)?
        };
        let (_, victim_perm) = self.node_perm(&victim_node).await?;
        inode::may_delete(&cred.identity, &dir_perm, &victim_perm)?;
        if victim_node.file_type == FileType::Dir {
            return Err(Errno::EISDIR);
        }

        let need_whiteout = self.exists_in_lowers(&dir_node, name).await?;
        let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
        let in_upper = resolved.upper.is_some();

        if need_whiteout {
            self.place_whiteout(&upper_dir, name, in_upper).await?;
        } else if in_upper {
            upper.fs.unlink(&root_cred_raw(), &upper_dir, name).await?;
        }
        self.state.borrow_mut().unlink_path(&child_path);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_special_over_whiteout<F>(
        &self,
        upper_dir: &Handle,
        name: &str,
        has_chr_wh: bool,
        has_wh_file: bool,
        dir_perm: &PermNode,
        cred: &Cred,
        mode: u16,
        create_tmp: F,
    ) -> Result<Entry>
    where
        F: AsyncFnOnce(&Rc<dyn Filesystem>, &Handle, &str) -> Result<Entry>,
    {
        let upper = self.require_rw()?;
        let root = root_cred_raw();
        let new_meta = make_created_node(&cred.identity, dir_perm, mode, false, cred.umask);
        let tmp_name = self.state.borrow_mut().alloc_work_name();
        let tmp_entry = create_tmp(&upper.fs, &upper.work_root, &tmp_name).await?;
        let mut renamed = false;
        let stage_res: Result<()> = async {
            let owner_attr = SetAttr {
                uid: Some(new_meta.owner),
                gid: Some(new_meta.group),
                ..SetAttr::default()
            };
            upper.fs.setattr(&root, &tmp_entry.handle, &owner_attr).await?;
            if !tmp_entry.metadata.is_symlink() {
                let mode_attr = SetAttr {
                    mode: Some(new_meta.mode & 0o7777),
                    ..SetAttr::default()
                };
                upper.fs.setattr(&root, &tmp_entry.handle, &mode_attr).await?;
                apply_created_acls(&upper.fs, &tmp_entry.handle, &new_meta).await?;
            }
            let rename_flags = if has_chr_wh {
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            };
            upper
                .fs
                .rename(
                    &root,
                    &upper.work_root,
                    &tmp_name,
                    upper_dir,
                    name,
                    rename_flags,
                )
                .await?;
            renamed = true;
            if has_wh_file {
                self.clear_upper_wh_file(upper_dir, name).await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = stage_res {
            if renamed {
                let _ = upper.fs.unlink(&root, upper_dir, name).await;
            } else {
                let _ = upper.fs.unlink(&root, &upper.work_root, &tmp_name).await;
            }
            return Err(e);
        }
        let fresh_meta = upper.fs.metadata(&root, &tmp_entry.handle).await?;
        Ok(Entry {
            handle: tmp_entry.handle,
            metadata: fresh_meta,
        })
    }
}

struct OverlayLockWait<'a> {
    fs: &'a OverlayFs,
    open: &'a OpenRef,
    family: LockFamily,
    kind: LockKind,
    range: LockRange,
    waiting: Option<u64>,
}

impl Future for OverlayLockWait<'_> {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(id) = self.waiting.take() {
            self.fs.state.borrow_mut().waiters.remove(&id);
        }
        match self
            .fs
            .acquire_lock(self.open, self.family, self.kind, self.range, Some(cx.waker()))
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

impl Drop for OverlayLockWait<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiting {
            self.fs.state.borrow_mut().waiters.remove(&id);
        }
    }
}

impl Filesystem for OverlayFs {
    fn id(&self) -> &FsId {
        &self.id
    }

    fn capabilities(&self) -> FsCapabilities {
        self.capabilities
    }

    fn stack_depth(&self) -> usize {
        self.depth
    }

    fn is_locked_base_handle(&self, handle: &Handle) -> bool {
        let Ok(node) = self.check_handle_snapshot(handle) else {
            return false;
        };
        node.locked || self.is_locked_path(&node.path)
    }

    fn locked_base_paths_under(&self, handle: &Handle) -> Vec<String> {
        let Ok(node) = self.check_handle_snapshot(handle) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for lp in &self.locked_paths {
            if lp.len() > node.path.len() && lp.starts_with(&node.path) {
                out.push(format!("/{}", lp[node.path.len()..].join("/")));
            }
        }
        out
    }

    fn underlying_lower_origin(&self, node: NodeId) -> Option<(FsId, NodeId)> {
        let (lower_idx, lower_node) = {
            let state = self.state.borrow();
            let ovl_node = state
                .nodes
                .get(&node.ino)
                .filter(|n| n.generation == node.generation)?;
            if ovl_node.upper.is_some() || ovl_node.upper_opaque {
                return None;
            }
            let (idx, lower_handle) = ovl_node.lowers.first()?;
            (*idx, lower_handle.node)
        };
        let lower_fs = &self.lowers[lower_idx].fs;
        if let Some(origin) = lower_fs.underlying_lower_origin(lower_node) {
            return Some(origin);
        }
        if lower_fs.stack_depth() > 0 {
            return None;
        }
        Some((lower_fs.id().clone(), lower_node))
    }

    fn root(&self) -> Handle {
        self.make_handle(NodeId {
            ino: ROOT_INO,
            generation: 1,
        })
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            check_component(name)?;
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;
            match self.resolve_child(&dir_node, name).await? {
                ChildLookup::Found(resolved) => {
                    let (node_id, alias_id) =
                        self.register_resolved(dir_node.ino, &dir_node.path, name, &resolved)?;
                    Ok(Entry {
                        handle: self.make_handle_with_alias(node_id, alias_id),
                        metadata: resolved.metadata,
                    })
                }
                ChildLookup::Missing { .. } => {
                    let mut child_path = dir_node.path.clone();
                    child_path.push(name.to_string());
                    self.state.borrow_mut().unlink_path(&child_path);
                    Err(Errno::ENOENT)
                }
            }
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let mut cur_node = self.check_handle_snapshot(dir)?;
            for name in names {
                check_component(name)?;
            }
            let mut entries = Vec::new();
            let mut prev_meta: Option<Metadata> = None;
            for (index, name) in names.iter().enumerate() {
                if index > 0 {
                    let stop = match cur_node.file_type {
                        FileType::Dir => None,
                        FileType::Symlink => Some(Stop::Symlink(index - 1)),
                        _ => Some(Stop::NotDirectory(index - 1)),
                    };
                    if stop.is_some() {
                        return Ok(Walked { entries, stop });
                    }
                } else {
                    if cur_node.unlinked {
                        return Err(Errno::ENOENT);
                    }
                    if cur_node.file_type != FileType::Dir {
                        return Err(Errno::ENOTDIR);
                    }
                }
                let dir_perm = match prev_meta.as_ref() {
                    Some(meta) => self.node_perm_with_meta(&cur_node, meta).await?,
                    None => self.node_perm(&cur_node).await?.1,
                };
                inode::require(&cred.identity, &dir_perm, EXEC)?;
                match self.resolve_child(&cur_node, name).await? {
                    ChildLookup::Found(resolved) => {
                        let (node_id, alias_id) =
                            self.register_resolved(cur_node.ino, &cur_node.path, name, &resolved)?;
                        prev_meta = Some(resolved.metadata.clone());
                        let entry = Entry {
                            handle: self.make_handle_with_alias(node_id, alias_id),
                            metadata: resolved.metadata,
                        };
                        cur_node = self
                            .state
                            .borrow()
                            .nodes
                            .get(&node_id.ino)
                            .cloned()
                            .ok_or(Errno::ESTALE)?;
                        entries.push(entry);
                    }
                    ChildLookup::Missing { .. } => {
                        let mut child_path = cur_node.path.clone();
                        child_path.push(name.to_string());
                        self.state.borrow_mut().unlink_path(&child_path);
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

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            let node = self.check_handle_snapshot(dir)?;
            if node.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            if node.unlinked {
                return Err(Errno::ENOENT);
            }
            if node.ino == ROOT_INO {
                return Ok(None);
            }
            let parent_ino = node.parent_ino.ok_or(Errno::ENOENT)?;
            let parent_node = self
                .state
                .borrow()
                .nodes
                .get(&parent_ino)
                .cloned()
                .ok_or(Errno::ENOENT)?;
            if parent_node.unlinked {
                return Err(Errno::ENOENT);
            }
            let meta = self.node_metadata(&parent_node).await?;
            Ok(Some((
                Entry {
                    handle: self.make_handle(parent_node.node_id()),
                    metadata: meta,
                },
                node.name,
            )))
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let node = self.check_handle_snapshot(handle)?;
            self.node_metadata(&node).await
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let (node, alias_opt) = self.resolve_handle_snapshot(handle)?;
            if node.locked || self.is_locked_path(&node.path) {
                return Err(Errno::EROFS);
            }
            self.precheck_setattr(cred, &node, attr, None).await?;
            let skip_data = attr.size == Some(0) && node.file_type == FileType::File;
            let (_, u_handle) = self
                .copy_up_node_with_alias(node.ino, alias_opt.as_ref(), skip_data)
                .await?;
            upper.fs.setattr(cred, &u_handle, attr).await
        })
    }

    fn setattr_open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        open: &'a OpenRef,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let (node, alias_opt) = self.resolve_handle_snapshot(handle)?;
            let rec = self.check_open_snapshot(open)?;
            let same_node = (rec.ino == node.ino && rec.generation == node.generation)
                || rec.lock_ino == node.ino
                || alias_opt.as_ref().is_some_and(|(aid, a)| {
                    rec.alias_id == Some(*aid)
                        && rec.ino == a.origin_ino
                        && rec.generation == a.origin_generation
                });
            if !same_node {
                return Err(Errno::EBADF);
            }
            if node.locked || self.is_locked_path(&node.path) {
                return Err(Errno::EROFS);
            }
            self.precheck_setattr(cred, &node, attr, Some(rec.access.writes()))
                .await?;
            let skip_data = attr.size == Some(0) && node.file_type == FileType::File;
            let (_, u_handle) = self
                .copy_up_node_with_alias(node.ino, alias_opt.as_ref(), skip_data)
                .await?;
            let refreshed = self.check_open_snapshot(open)?;
            match refreshed.backend {
                BackendOpen::Upper(ref u_open) => {
                    upper.fs.setattr_open(cred, &u_handle, u_open, attr).await
                }
                BackendOpen::Lower { .. } => upper.fs.setattr(cred, &u_handle, attr).await,
            }
        })
    }

    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, READ)?;
            self.list_merged_entries(&dir_node).await
        })
    }

    fn read_dir_page<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        cookie: u64,
        max_entries: usize,
    ) -> BoxFuture<'a, DirPage> {
        Box::pin(async move {
            let all = self.read_dir(cred, dir).await?;
            let start = usize::try_from(cookie).unwrap_or(all.len()).min(all.len());
            if max_entries == 0 {
                let next_cookie = (start < all.len()).then_some(start as u64);
                return Ok(DirPage {
                    entries: Vec::new(),
                    next_cookie,
                });
            }
            let limit = max_entries.min(DIR_PAGE_MAX);
            let end = start.saturating_add(limit).min(all.len());
            let next_cookie = (end < all.len()).then_some(end as u64);
            Ok(DirPage {
                entries: all[start..end].to_vec(),
                next_cookie,
            })
        })
    }

    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let node = self.check_handle_snapshot(link)?;
            if node.file_type != FileType::Symlink {
                return Err(Errno::EINVAL);
            }
            let (fs, handle) = self.authoritative_backend(&node)?;
            fs.read_link(cred, &handle).await
        })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let access = options.access()?;
            // R2-M5: `create` rejects `Access::Path | Access::Exec`, matching MemFs/Linux.
            if matches!(access, Access::Path | Access::Exec) {
                return Err(Errno::EINVAL);
            }
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::EINVAL);
            }
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm_for_create(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }

            match self.resolve_child(&dir_node, name).await? {
                ChildLookup::Found(resolved) => {
                    if options.is_create_new() {
                        return Err(Errno::EEXIST);
                    }
                    if resolved.file_type == FileType::Dir {
                        return Err(Errno::EISDIR);
                    }
                    if resolved.file_type == FileType::Symlink {
                        return Err(Errno::ELOOP);
                    }
                    let (node_id, alias_id) =
                        self.register_resolved(dir_node.ino, &dir_node.path, name, &resolved)?;
                    let alias_opt = alias_id.and_then(|aid| {
                        self.state
                            .borrow()
                            .aliases
                            .get(&aid)
                            .cloned()
                            .map(|a| (aid, a))
                    });
                    let open_ref = self
                        .open_existing_node(cred, node_id.ino, alias_opt, options)
                        .await?;
                    let eff_id = open_ref.node;
                    let fresh_node = self
                        .state
                        .borrow()
                        .nodes
                        .get(&eff_id.ino)
                        .cloned()
                        .ok_or(Errno::ESTALE)?;
                    let meta = self.node_metadata(&fresh_node).await?;
                    let handle_alias = if eff_id == node_id { alias_id } else { None };
                    Ok((
                        Entry {
                            handle: self.make_handle_with_alias(eff_id, handle_alias),
                            metadata: meta,
                        },
                        open_ref,
                    ))
                }
                ChildLookup::Missing { .. } => {
                    inode::may_create(&cred.identity, &dir_perm, false)?;
                    let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
                    let (has_chr_wh, has_wh_file) =
                        self.upper_has_whiteout(&upper_dir, name).await?;

                    let (u_entry, u_open) = if has_chr_wh || has_wh_file {
                        // Stage inside work_root, preserve creator open access even for read-only
                        // `mode`, atomically move into `upper_dir`, and clear `.wh.<name>` ONLY
                        // AFTER the replacement entry is in place (H14) so creation failures never
                        // resurrect a deleted lower file.
                        let root = root_cred_raw();
                        let new_meta = make_created_node(
                            &cred.identity,
                            &dir_perm,
                            mode,
                            false,
                            cred.umask,
                        );
                        let tmp_name = self.state.borrow_mut().alloc_work_name();
                        let mut stage_opts = *options;
                        stage_opts.create(true).create_new(true);
                        let (tmp_entry, tmp_open) = upper
                            .fs
                            .create(&root, &upper.work_root, &tmp_name, 0o600, &stage_opts)
                            .await?;
                        let mut renamed = false;
                        let stage_res: Result<()> = async {
                            upper
                                .fs
                                .setattr(
                                    &root,
                                    &tmp_entry.handle,
                                    &SetAttr {
                                        uid: Some(new_meta.owner),
                                        gid: Some(new_meta.group),
                                        ..SetAttr::default()
                                    },
                                )
                                .await?;
                            upper
                                .fs
                                .setattr(
                                    &root,
                                    &tmp_entry.handle,
                                    &SetAttr {
                                        mode: Some(new_meta.mode & 0o7777),
                                        ..SetAttr::default()
                                    },
                                )
                                .await?;
                            apply_created_acls(&upper.fs, &tmp_entry.handle, &new_meta).await?;
                            let rename_flags = if has_chr_wh {
                                RenameFlags::empty()
                            } else {
                                RenameFlags::NOREPLACE
                            };
                            upper
                                .fs
                                .rename(
                                    &root,
                                    &upper.work_root,
                                    &tmp_name,
                                    &upper_dir,
                                    name,
                                    rename_flags,
                                )
                                .await?;
                            renamed = true;
                            if has_wh_file {
                                self.clear_upper_wh_file(&upper_dir, name).await?;
                            }
                            Ok(())
                        }
                        .await;
                        if let Err(e) = stage_res {
                            let _ = upper.fs.release(&tmp_open).await;
                            if renamed {
                                let _ = upper.fs.unlink(&root, &upper_dir, name).await;
                            } else {
                                let _ = upper.fs.unlink(&root, &upper.work_root, &tmp_name).await;
                            }
                            return Err(e);
                        }
                        let fresh_meta = upper.fs.metadata(&root, &tmp_entry.handle).await?;
                        (
                            Entry {
                                handle: tmp_entry.handle,
                                metadata: fresh_meta,
                            },
                            tmp_open,
                        )
                    } else {
                        upper.fs.create(cred, &upper_dir, name, mode, options).await?
                    };

                    let node_id = self.register_new_upper(
                        dir_node.ino,
                        &dir_node.path,
                        name,
                        u_entry.handle,
                        FileType::File,
                        false,
                    )?;
                    let open_ref = self.record_open(
                        node_id.ino,
                        node_id.generation,
                        access,
                        None,
                        BackendOpen::Upper(u_open),
                    );
                    Ok((
                        Entry {
                            handle: self.make_handle(node_id),
                            metadata: u_entry.metadata,
                        },
                        open_ref,
                    ))
                }
            }
        })
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::EINVAL);
            }
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm_for_create(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) {
                return Err(Errno::EROFS);
            }

            let saw_whiteout = match self.resolve_child(&dir_node, name).await? {
                ChildLookup::Found(_) => return Err(Errno::EEXIST),
                ChildLookup::Missing { saw_whiteout, .. } => saw_whiteout,
            };
            if self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }
            inode::may_create(&cred.identity, &dir_perm, false)?;
            let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
            let (has_chr_wh, has_wh_file) = self.upper_has_whiteout(&upper_dir, name).await?;
            let need_opaque = saw_whiteout || has_chr_wh || has_wh_file;

            let u_entry = if need_opaque {
                // Stage directory + `trusted.overlay.opaque = b"y"` inside `work_root` before
                // exposing it in `upper_dir` so old lower children are never transiently visible.
                let root = root_cred_raw();
                let new_meta =
                    make_created_node(&cred.identity, &dir_perm, mode, true, cred.umask);
                let tmp_name = self.state.borrow_mut().alloc_work_name();
                let tmp_entry = upper
                    .fs
                    .mkdir(&root, &upper.work_root, &tmp_name, 0o700)
                    .await?;
                let stage_res: Result<()> = async {
                    upper
                        .fs
                        .setxattr(
                            &root,
                            &tmp_entry.handle,
                            OVERLAY_OPAQUE_XATTR,
                            b"y",
                            XattrFlags::empty(),
                        )
                        .await?;
                    upper
                        .fs
                        .setattr(
                            &root,
                            &tmp_entry.handle,
                            &SetAttr {
                                uid: Some(new_meta.owner),
                                gid: Some(new_meta.group),
                                ..SetAttr::default()
                            },
                        )
                        .await?;
                    upper
                        .fs
                        .setattr(
                            &root,
                            &tmp_entry.handle,
                            &SetAttr {
                                mode: Some(new_meta.mode & 0o7777),
                                ..SetAttr::default()
                            },
                        )
                        .await?;
                    apply_created_acls(&upper.fs, &tmp_entry.handle, &new_meta).await?;
                    if has_chr_wh {
                        match upper
                            .fs
                            .rename(
                                &root,
                                &upper.work_root,
                                &tmp_name,
                                &upper_dir,
                                name,
                                RenameFlags::empty(),
                            )
                            .await
                        {
                            Ok(()) => {}
                            Err(Errno::ENOTDIR) => {
                                // POSIX rename(2) rejects renaming a directory over a char device;
                                // unlink the `0:0` whiteout and move the already-opaque dir in,
                                // restoring the whiteout if the rename fails.
                                upper.fs.unlink(&root, &upper_dir, name).await?;
                                if let Err(e) = upper
                                    .fs
                                    .rename(
                                        &root,
                                        &upper.work_root,
                                        &tmp_name,
                                        &upper_dir,
                                        name,
                                        RenameFlags::NOREPLACE,
                                    )
                                    .await
                                {
                                    let _ = upper
                                        .fs
                                        .mknod(&root, &upper_dir, name, 0, WHITEOUT_RDEV)
                                        .await;
                                    return Err(e);
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        upper
                            .fs
                            .rename(
                                &root,
                                &upper.work_root,
                                &tmp_name,
                                &upper_dir,
                                name,
                                RenameFlags::NOREPLACE,
                            )
                            .await?;
                    }
                    if has_wh_file {
                        self.clear_upper_wh_file(&upper_dir, name).await?;
                    }
                    Ok(())
                }
                .await;
                if let Err(e) = stage_res {
                    let _ = upper.fs.rmdir(&root, &upper.work_root, &tmp_name).await;
                    return Err(e);
                }
                let fresh_meta = upper.fs.metadata(&root, &tmp_entry.handle).await?;
                Entry {
                    handle: tmp_entry.handle,
                    metadata: fresh_meta,
                }
            } else {
                upper.fs.mkdir(cred, &upper_dir, name, mode).await?
            };

            let node_id = self.register_new_upper(
                dir_node.ino,
                &dir_node.path,
                name,
                u_entry.handle,
                FileType::Dir,
                need_opaque,
            )?;
            Ok(Entry {
                handle: self.make_handle(node_id),
                metadata: u_entry.metadata,
            })
        })
    }

    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::EINVAL);
            }
            // Refuse forging native `0:0` whiteout char devices through the overlay.
            if rdev == WHITEOUT_RDEV {
                return Err(Errno::EPERM);
            }
            if !rdev.is_empty() && cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm_for_create(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }
            if matches!(self.resolve_child(&dir_node, name).await?, ChildLookup::Found(_)) {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &dir_perm, false)?;
            let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
            let (has_chr_wh, has_wh_file) = self.upper_has_whiteout(&upper_dir, name).await?;

            let u_entry = if has_chr_wh || has_wh_file {
                let rdev_owned = rdev.to_string();
                self.stage_special_over_whiteout(
                    &upper_dir,
                    name,
                    has_chr_wh,
                    has_wh_file,
                    &dir_perm,
                    cred,
                    mode,
                    async move |fs, work_root, tmp_name| {
                        fs.mknod(&root_cred_raw(), work_root, tmp_name, 0o600, &rdev_owned)
                            .await
                    },
                )
                .await?
            } else {
                upper.fs.mknod(cred, &upper_dir, name, mode, rdev).await?
            };

            let node_id = self.register_new_upper(
                dir_node.ino,
                &dir_node.path,
                name,
                u_entry.handle,
                u_entry.metadata.file_type,
                false,
            )?;
            Ok(Entry {
                handle: self.make_handle(node_id),
                metadata: u_entry.metadata,
            })
        })
    }

    fn mksock<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::EINVAL);
            }
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm_for_create(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }
            if matches!(self.resolve_child(&dir_node, name).await?, ChildLookup::Found(_)) {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &dir_perm, false)?;
            let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
            let (has_chr_wh, has_wh_file) = self.upper_has_whiteout(&upper_dir, name).await?;

            let u_entry = if has_chr_wh || has_wh_file {
                self.stage_special_over_whiteout(
                    &upper_dir,
                    name,
                    has_chr_wh,
                    has_wh_file,
                    &dir_perm,
                    cred,
                    mode,
                    async move |fs, work_root, tmp_name| {
                        fs.mksock(&root_cred_raw(), work_root, tmp_name, 0o600).await
                    },
                )
                .await?
            } else {
                upper.fs.mksock(cred, &upper_dir, name, mode).await?
            };

            let node_id = self.register_new_upper(
                dir_node.ino,
                &dir_node.path,
                name,
                u_entry.handle,
                u_entry.metadata.file_type,
                false,
            )?;
            Ok(Entry {
                handle: self.make_handle(node_id),
                metadata: u_entry.metadata,
            })
        })
    }

    fn symlink<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::EINVAL);
            }
            inode::check_link_target(target)?;
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }
            if matches!(self.resolve_child(&dir_node, name).await?, ChildLookup::Found(_)) {
                return Err(Errno::EEXIST);
            }
            inode::may_create(&cred.identity, &dir_perm, false)?;
            let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
            let (has_chr_wh, has_wh_file) = self.upper_has_whiteout(&upper_dir, name).await?;

            let u_entry = if has_chr_wh || has_wh_file {
                let target_owned = target.to_string();
                self.stage_special_over_whiteout(
                    &upper_dir,
                    name,
                    has_chr_wh,
                    has_wh_file,
                    &dir_perm,
                    cred,
                    0o777,
                    async move |fs, work_root, tmp_name| {
                        fs.symlink(&root_cred_raw(), work_root, tmp_name, &target_owned)
                            .await
                    },
                )
                .await?
            } else {
                upper.fs.symlink(cred, &upper_dir, name, target).await?
            };

            let node_id = self.register_new_upper(
                dir_node.ino,
                &dir_node.path,
                name,
                u_entry.handle,
                FileType::Symlink,
                false,
            )?;
            Ok(Entry {
                handle: self.make_handle(node_id),
                metadata: u_entry.metadata,
            })
        })
    }

    fn link<'a>(
        &'a self,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::EINVAL);
            }
            let (target_node, target_alias) = self.resolve_handle_snapshot(target)?;
            if target_node.unlinked {
                return Err(Errno::ENOENT);
            }
            if target_node.locked || self.is_locked_path(&target_node.path) {
                return Err(Errno::EROFS);
            }
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }
            if matches!(self.resolve_child(&dir_node, name).await?, ChildLookup::Found(_)) {
                return Err(Errno::EEXIST);
            }
            let (_, target_perm) = self.node_perm(&target_node).await?;
            inode::may_link(&cred.identity, &target_perm)?;
            inode::may_create(&cred.identity, &dir_perm, false)?;

            let (effective_ino, u_target) = self
                .copy_up_node_with_alias(target_node.ino, target_alias.as_ref(), false)
                .await?;
            let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
            let (has_chr_wh, has_wh_file) = self.upper_has_whiteout(&upper_dir, name).await?;
            let root = root_cred_raw();

            if has_chr_wh {
                let tmp_name = self.state.borrow_mut().alloc_work_name();
                upper
                    .fs
                    .link(&root, &u_target, &upper.work_root, &tmp_name)
                    .await?;
                if let Err(e) = upper
                    .fs
                    .rename(
                        &root,
                        &upper.work_root,
                        &tmp_name,
                        &upper_dir,
                        name,
                        RenameFlags::empty(),
                    )
                    .await
                {
                    let _ = upper.fs.unlink(&root, &upper.work_root, &tmp_name).await;
                    return Err(e);
                }
            } else {
                upper.fs.link(&root, &u_target, &upper_dir, name).await?;
            }
            if has_wh_file {
                self.clear_upper_wh_file(&upper_dir, name).await?;
            }

            let linked_node_id = {
                let mut state = self.state.borrow_mut();
                state.path_to_ino.insert(child_path, effective_ino);
                state
                    .by_origin
                    .insert((None, u_target.node), effective_ino);
                state
                    .nodes
                    .get(&effective_ino)
                    .map_or(target_node.node_id(), OverlayNode::node_id)
            };
            let fresh_meta = upper.fs.metadata(&root, &u_target).await?;
            Ok(Entry {
                handle: self.make_handle(linked_node_id),
                metadata: fresh_meta,
            })
        })
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.do_unlink_common(cred, dir, name, None).await })
    }

    fn unlink_if<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        node: NodeId,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.do_unlink_common(cred, dir, name, Some(node)).await })
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(name)?;
            if is_whiteout_name(name) {
                return Err(Errno::ENOENT);
            }
            let dir_node = self.check_live_dir(dir)?;
            let (_, dir_perm) = self.node_perm(&dir_node).await?;
            inode::require(&cred.identity, &dir_perm, EXEC)?;

            let mut child_path = dir_node.path.clone();
            child_path.push(name.to_string());
            if self.is_locked_path(&child_path) || self.is_locked_ancestor(&child_path) {
                return Err(Errno::EROFS);
            }

            let ChildLookup::Found(resolved) = self.resolve_child(&dir_node, name).await? else {
                return Err(Errno::ENOENT);
            };
            let (victim_id, _) =
                self.register_resolved(dir_node.ino, &dir_node.path, name, &resolved)?;
            let victim_node = self
                .state
                .borrow()
                .nodes
                .get(&victim_id.ino)
                .cloned()
                .ok_or(Errno::ESTALE)?;
            let (_, victim_perm) = self.node_perm(&victim_node).await?;
            inode::may_delete(&cred.identity, &dir_perm, &victim_perm)?;
            if victim_node.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            if !self.list_merged_entries(&victim_node).await?.is_empty() {
                return Err(Errno::ENOTEMPTY);
            }

            let need_whiteout = self.exists_in_lowers(&dir_node, name).await?;
            let upper_dir = self.ensure_upper_dir(dir_node.ino).await?;
            let root = root_cred_raw();

            if let Some(u_child) = resolved.upper {
                let tmp_rm = self.state.borrow_mut().alloc_work_name();
                upper
                    .fs
                    .rename(
                        &root,
                        &upper_dir,
                        name,
                        &upper.work_root,
                        &tmp_rm,
                        RenameFlags::NOREPLACE,
                    )
                    .await?;
                if need_whiteout
                    && let Err(e) = upper
                        .fs
                        .mknod(&root, &upper_dir, name, 0, WHITEOUT_RDEV)
                        .await
                {
                    let _ = upper
                        .fs
                        .rename(
                            &root,
                            &upper.work_root,
                            &tmp_rm,
                            &upper_dir,
                            name,
                            RenameFlags::NOREPLACE,
                        )
                        .await;
                    return Err(e);
                }
                self.cleanup_work_dir_entry(&u_child, &tmp_rm).await;
            } else if need_whiteout {
                upper
                    .fs
                    .mknod(&root, &upper_dir, name, 0, WHITEOUT_RDEV)
                    .await?;
            }

            self.state.borrow_mut().unlink_path(&child_path);
            Ok(())
        })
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
        Box::pin(async move {
            let upper = self.require_rw()?;
            check_component(from)?;
            check_component(to)?;
            if is_whiteout_name(from) {
                return Err(Errno::ENOENT);
            }
            if is_whiteout_name(to) {
                return Err(Errno::EINVAL);
            }

            let from_node = self.check_live_dir(from_dir)?;
            let to_node = self.check_live_dir(to_dir)?;
            let (_, from_perm) = self.node_perm(&from_node).await?;
            let (_, to_perm) = self.node_perm(&to_node).await?;
            inode::require(&cred.identity, &from_perm, EXEC)?;
            inode::require(&cred.identity, &to_perm, EXEC)?;

            let mut from_path = from_node.path.clone();
            from_path.push(from.to_string());
            let mut to_path = to_node.path.clone();
            to_path.push(to.to_string());
            if self.is_locked_path(&from_path)
                || self.is_locked_ancestor(&from_path)
                || self.is_locked_path(&to_path)
                || self.is_locked_ancestor(&to_path)
            {
                return Err(Errno::EROFS);
            }

            let ChildLookup::Found(src_res) = self.resolve_child(&from_node, from).await? else {
                return Err(Errno::ENOENT);
            };
            let (src_id, src_alias_id) =
                self.register_resolved(from_node.ino, &from_node.path, from, &src_res)?;
            let src_node = self
                .state
                .borrow()
                .nodes
                .get(&src_id.ino)
                .cloned()
                .ok_or(Errno::ESTALE)?;

            let (dst_opt, dst_saw_whiteout) = match self.resolve_child(&to_node, to).await? {
                ChildLookup::Found(dst_res) => {
                    if flags.contains(RenameFlags::NOREPLACE) {
                        return Err(Errno::EEXIST);
                    }
                    let (dst_id, _) =
                        self.register_resolved(to_node.ino, &to_node.path, to, &dst_res)?;
                    let dst_node = self
                        .state
                        .borrow()
                        .nodes
                        .get(&dst_id.ino)
                        .cloned()
                        .ok_or(Errno::ESTALE)?;
                    (Some((dst_res, dst_node)), false)
                }
                ChildLookup::Missing { saw_whiteout, .. } => (None, saw_whiteout),
            };

            if dst_opt.as_ref().is_some_and(|(_, d)| d.ino == src_node.ino) {
                return Ok(());
            }

            if src_node.file_type == FileType::Dir && to_node.path.starts_with(&from_path) {
                return Err(Errno::EINVAL);
            }

            let (_, src_perm) = self.node_perm(&src_node).await?;
            inode::may_delete(&cred.identity, &from_perm, &src_perm)?;

            match &dst_opt {
                Some((_, d_node)) => {
                    let (_, d_perm) = self.node_perm(d_node).await?;
                    inode::may_delete(&cred.identity, &to_perm, &d_perm)?;
                    match (
                        src_node.file_type == FileType::Dir,
                        d_node.file_type == FileType::Dir,
                    ) {
                        (true, false) => return Err(Errno::ENOTDIR),
                        (false, true) => return Err(Errno::EISDIR),
                        _ => {}
                    }
                }
                None => {
                    inode::may_create(&cred.identity, &to_perm, false)?;
                }
            }

            let root = root_cred_raw();

            if src_node.file_type == FileType::Dir {
                if from_node.ino != to_node.ino {
                    inode::require(&cred.identity, &src_perm, WRITE)?;
                }
                // Standard Linux overlayfs `redirect_dir=off`: refuse renaming lower or merged
                // multi-layer directories with `EXDEV`.
                let is_pure_upper = src_res.upper.is_some()
                    && (src_res.lowers.is_empty() || src_res.upper_opaque);
                if !is_pure_upper {
                    return Err(Errno::EXDEV);
                }
                let src_upper = src_res.upper.expect("checked");
                if let Some((_, ref d_node)) = dst_opt
                    && !self.list_merged_entries(d_node).await?.is_empty()
                {
                    return Err(Errno::ENOTEMPTY);
                }

                let upper_from = self.ensure_upper_dir(from_node.ino).await?;
                let upper_to = self.ensure_upper_dir(to_node.ino).await?;
                let from_need_wh = self.exists_in_lowers(&from_node, from).await?;
                let to_in_lowers = self.exists_in_lowers(&to_node, to).await?;
                let (to_chr_wh, to_wh_file) = self.upper_has_whiteout(&upper_to, to).await?;
                let make_src_opaque = to_in_lowers || dst_saw_whiteout || to_chr_wh || to_wh_file;

                let had_opaque = src_res.upper_opaque;
                if make_src_opaque && !had_opaque {
                    upper
                        .fs
                        .setxattr(
                            &root,
                            &src_upper,
                            OVERLAY_OPAQUE_XATTR,
                            b"y",
                            XattrFlags::empty(),
                        )
                        .await?;
                }

                // Clear any existing upper destination directory (which may hold hidden whiteouts)
                // or `0:0` whiteout by staging it into `work_root` first.
                let mut parked_dst: Option<(Handle, String)> = None;
                let mut unlinked_chr_wh = false;
                if let Some((ref d_res, _)) = dst_opt {
                    if let Some(ref d_upper) = d_res.upper {
                        let tmp_rm = self.state.borrow_mut().alloc_work_name();
                        if let Err(e) = upper
                            .fs
                            .rename(
                                &root,
                                &upper_to,
                                to,
                                &upper.work_root,
                                &tmp_rm,
                                RenameFlags::NOREPLACE,
                            )
                            .await
                        {
                            if make_src_opaque && !had_opaque {
                                let _ = upper
                                    .fs
                                    .removexattr(&root, &src_upper, OVERLAY_OPAQUE_XATTR)
                                    .await;
                            }
                            return Err(e);
                        }
                        parked_dst = Some((d_upper.clone(), tmp_rm));
                    }
                } else if to_chr_wh {
                    upper.fs.unlink(&root, &upper_to, to).await?;
                    unlinked_chr_wh = true;
                }

                if let Err(e) = upper
                    .fs
                    .rename(
                        &root,
                        &upper_from,
                        from,
                        &upper_to,
                        to,
                        RenameFlags::NOREPLACE,
                    )
                    .await
                {
                    let mut rollback_failed = false;
                    if let Some((_, tmp_rm)) = parked_dst {
                        if upper
                            .fs
                            .rename(
                                &root,
                                &upper.work_root,
                                &tmp_rm,
                                &upper_to,
                                to,
                                RenameFlags::NOREPLACE,
                            )
                            .await
                            .is_err()
                        {
                            rollback_failed = true;
                            // R4-M10: Preserve `parked_dst` in `work_root` instead of destroying
                            // the last copy of an upper-only destination on double-fault failure.
                            self.state.borrow_mut().invalidate_cached_subtree(&to_path);
                        }
                    } else if unlinked_chr_wh
                        && upper
                            .fs
                            .mknod(&root, &upper_to, to, 0, WHITEOUT_RDEV)
                            .await
                            .is_err()
                    {
                        rollback_failed = true;
                        self.state.borrow_mut().invalidate_cached_subtree(&to_path);
                    }
                    if make_src_opaque
                        && !had_opaque
                        && upper
                            .fs
                            .removexattr(&root, &src_upper, OVERLAY_OPAQUE_XATTR)
                            .await
                            .is_err()
                    {
                        rollback_failed = true;
                        if let Some(n) = self.state.borrow_mut().nodes.get_mut(&src_node.ino) {
                            n.upper_opaque = true;
                            n.lowers.clear();
                        }
                    }
                    return Err(if rollback_failed { Errno::EIO } else { e });
                }

                // R2-H13 / R3-M15 / R4-M10: Roll back the moved source directory AND restore
                // `parked_dst` / `unlinked_chr_wh` / `OVERLAY_OPAQUE_XATTR` if source whiteout
                // creation fails (e.g. `ENOSPC`). On double-fault rollback failure, preserve
                // `parked_dst` in `work_root` (never destroy the last copy of an upper-only
                // destination), reconcile/invalidate cached `OverlayState`, and return `EIO`.
                if from_need_wh
                    && let Err(e) = upper
                        .fs
                        .mknod(&root, &upper_from, from, 0, WHITEOUT_RDEV)
                        .await
                {
                    let mut rollback_failed = false;
                    let moved_back = upper
                        .fs
                        .rename(
                            &root,
                            &upper_to,
                            to,
                            &upper_from,
                            from,
                            RenameFlags::NOREPLACE,
                        )
                        .await
                        .is_ok();
                    if moved_back {
                        if let Some((_, tmp_rm)) = parked_dst {
                            if upper
                                .fs
                                .rename(
                                    &root,
                                    &upper.work_root,
                                    &tmp_rm,
                                    &upper_to,
                                    to,
                                    RenameFlags::NOREPLACE,
                                )
                                .await
                                .is_err()
                            {
                                rollback_failed = true;
                                // R4-M10: Preserve `parked_dst` in `work_root` instead of
                                // destroying the last copy of an upper-only destination.
                                self.state.borrow_mut().invalidate_cached_subtree(&to_path);
                            }
                        } else if unlinked_chr_wh
                            && upper
                                .fs
                                .mknod(&root, &upper_to, to, 0, WHITEOUT_RDEV)
                                .await
                                .is_err()
                        {
                            rollback_failed = true;
                            self.state.borrow_mut().invalidate_cached_subtree(&to_path);
                        }
                        if make_src_opaque
                            && !had_opaque
                            && upper
                                .fs
                                .removexattr(&root, &src_upper, OVERLAY_OPAQUE_XATTR)
                                .await
                                .is_err()
                        {
                            rollback_failed = true;
                            if let Some(n) = self.state.borrow_mut().nodes.get_mut(&src_node.ino) {
                                n.upper_opaque = true;
                                n.lowers.clear();
                            }
                        }
                    } else {
                        rollback_failed = true;
                        // R4-M10: Preserve `parked_dst` in `work_root` rather than destroying it
                        // when rolling back the moved source directory fails.
                        if upper.fs.lookup(&root, &upper_to, to).await.is_ok() {
                            self.state.borrow_mut().invalidate_cached_subtree(&to_path);
                            self.relocate_subtree_paths(
                                src_node.ino,
                                &from_path,
                                &to_path,
                                to_node.ino,
                                to,
                            );
                            if make_src_opaque
                                && let Some(n) =
                                    self.state.borrow_mut().nodes.get_mut(&src_node.ino)
                            {
                                n.upper_opaque = true;
                                n.lowers.clear();
                            }
                        } else {
                            let mut st = self.state.borrow_mut();
                            st.invalidate_cached_subtree(&from_path);
                            st.invalidate_cached_subtree(&to_path);
                        }
                    }
                    return Err(if rollback_failed { Errno::EIO } else { e });
                }
                if to_wh_file {
                    let _ = self.clear_upper_wh_file(&upper_to, to).await;
                }
                if let Some((d_upper, tmp_rm)) = parked_dst {
                    self.cleanup_work_dir_entry(&d_upper, &tmp_rm).await;
                }

                if dst_opt.is_some() {
                    self.state.borrow_mut().unlink_path(&to_path);
                }
                self.relocate_subtree_paths(src_node.ino, &from_path, &to_path, to_node.ino, to);
                if make_src_opaque
                    && let Some(n) = self.state.borrow_mut().nodes.get_mut(&src_node.ino)
                {
                    n.upper_opaque = true;
                    n.lowers.clear();
                }
                return Ok(());
            }

            // Non-directory rename: copy up lower source explicitly at `(from_node.ino, from)`
            // if needed (diverging cleanly from sibling lower hardlinks, `R2-H12`), park any
            // existing upper destination or `0:0` whiteout into `work_root` so whiteout failure
            // (`ENOSPC`) rolls back BOTH source and destination cleanly (`R2-H13`).
            let effective_src_ino = if src_res.upper.is_none() {
                let (eff_ino, _) = self
                    .copy_up_node_at(
                        src_node.ino,
                        Some((from_node.ino, from, from_path.clone(), src_alias_id)),
                        false,
                    )
                    .await?;
                eff_ino
            } else {
                src_node.ino
            };
            let upper_from = self.ensure_upper_dir(from_node.ino).await?;
            let upper_to = self.ensure_upper_dir(to_node.ino).await?;
            let from_need_wh = self.exists_in_lowers(&from_node, from).await?;
            let (to_chr_wh, to_wh_file) = self.upper_has_whiteout(&upper_to, to).await?;
            let dst_has_upper = dst_opt
                .as_ref()
                .is_some_and(|(d_res, _)| d_res.upper.is_some());

            let mut parked_dst: Option<String> = None;
            if dst_has_upper || to_chr_wh {
                let tmp_rm = self.state.borrow_mut().alloc_work_name();
                upper
                    .fs
                    .rename(
                        &root,
                        &upper_to,
                        to,
                        &upper.work_root,
                        &tmp_rm,
                        RenameFlags::NOREPLACE,
                    )
                    .await?;
                parked_dst = Some(tmp_rm);
            }

            if let Err(e) = upper
                .fs
                .rename(
                    &root,
                    &upper_from,
                    from,
                    &upper_to,
                    to,
                    RenameFlags::NOREPLACE,
                )
                .await
            {
                let mut rollback_failed = false;
                if let Some(tmp_rm) = parked_dst
                    && upper
                        .fs
                        .rename(
                            &root,
                            &upper.work_root,
                            &tmp_rm,
                            &upper_to,
                            to,
                            RenameFlags::NOREPLACE,
                        )
                        .await
                        .is_err()
                {
                    rollback_failed = true;
                    // R4-M10: Preserve `parked_dst` in `work_root` instead of unlinking so the
                    // last copy of an upper-only destination is never destroyed on double-fault.
                    self.state.borrow_mut().unlink_path(&to_path);
                }
                return Err(if rollback_failed { Errno::EIO } else { e });
            }

            if from_need_wh
                && let Err(e) = upper
                    .fs
                    .mknod(&root, &upper_from, from, 0, WHITEOUT_RDEV)
                    .await
            {
                let mut rollback_failed = false;
                let moved_back = upper
                    .fs
                    .rename(
                        &root,
                        &upper_to,
                        to,
                        &upper_from,
                        from,
                        RenameFlags::NOREPLACE,
                    )
                    .await
                    .is_ok();
                if moved_back {
                    if let Some(tmp_rm) = parked_dst
                        && upper
                            .fs
                            .rename(
                                &root,
                                &upper.work_root,
                                &tmp_rm,
                                &upper_to,
                                to,
                                RenameFlags::NOREPLACE,
                            )
                            .await
                            .is_err()
                    {
                        rollback_failed = true;
                        // R4-M10: Preserve `parked_dst` in `work_root` instead of unlinking so
                        // the last copy of an upper-only destination is never destroyed.
                        self.state.borrow_mut().unlink_path(&to_path);
                    }
                } else {
                    rollback_failed = true;
                    // R4-M10: Preserve `parked_dst` in `work_root` rather than unlinking it when
                    // rolling back the moved source file fails.
                    if upper.fs.lookup(&root, &upper_to, to).await.is_ok() {
                        let mut state = self.state.borrow_mut();
                        state.path_to_ino.remove(&from_path);
                        let moved_alias = state.path_to_alias.remove(&from_path);
                        if dst_opt.is_some() {
                            state.unlink_path(&to_path);
                        }
                        state.path_to_ino.insert(to_path.clone(), effective_src_ino);
                        if let Some(aid) = moved_alias {
                            if let Some(alias) = state.aliases.get_mut(&aid) {
                                alias.current_ino = effective_src_ino;
                                alias.path = to_path.clone();
                                alias.parent_ino = to_node.ino;
                                alias.name = to.to_string();
                            }
                            state.path_to_alias.insert(to_path.clone(), aid);
                        }
                        if let Some(n) = state.nodes.get_mut(&effective_src_ino) {
                            if n.path == from_path {
                                n.path = to_path;
                                n.parent_ino = Some(to_node.ino);
                                n.name = to.to_string();
                            }
                            n.lowers.clear();
                        }
                    } else {
                        let mut state = self.state.borrow_mut();
                        state.unlink_path(&from_path);
                        state.unlink_path(&to_path);
                    }
                }
                return Err(if rollback_failed { Errno::EIO } else { e });
            }

            if let Some(tmp_rm) = parked_dst {
                let _ = upper.fs.unlink(&root, &upper.work_root, &tmp_rm).await;
            }
            if to_wh_file {
                let _ = self.clear_upper_wh_file(&upper_to, to).await;
            }

            let mut state = self.state.borrow_mut();
            state.path_to_ino.remove(&from_path);
            let moved_alias = state.path_to_alias.remove(&from_path);
            if dst_opt.is_some() {
                state.unlink_path(&to_path);
            }
            state.path_to_ino.insert(to_path.clone(), effective_src_ino);
            if let Some(aid) = moved_alias {
                if let Some(alias) = state.aliases.get_mut(&aid) {
                    alias.current_ino = effective_src_ino;
                    alias.path = to_path.clone();
                    alias.parent_ino = to_node.ino;
                    alias.name = to.to_string();
                }
                state.path_to_alias.insert(to_path.clone(), aid);
            }
            if let Some(n) = state.nodes.get_mut(&effective_src_ino) {
                if n.path == from_path {
                    n.path = to_path;
                    n.parent_ino = Some(to_node.ino);
                    n.name = to.to_string();
                }
                n.lowers.clear();
            }
            Ok(())
        })
    }

    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let node = self.check_handle_snapshot(handle)?;
            if is_hidden_xattr(name) {
                return Err(Errno::ENODATA);
            }
            let (fs, h) = self.authoritative_backend(&node)?;
            fs.getxattr(cred, &h, name).await
        })
    }

    fn setxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let (node, alias_opt) = self.resolve_handle_snapshot(handle)?;
            if node.locked || self.is_locked_path(&node.path) {
                return Err(Errno::EROFS);
            }
            if is_hidden_xattr(name) {
                return Err(Errno::EPERM);
            }
            let sp = xattr::space(name)?;
            let (_, pnode) = self.node_perm(&node).await?;
            xattr::settable(&cred.identity, &pnode, sp)?;
            if node.upper.is_none()
                && flags.intersects(XattrFlags::CREATE | XattrFlags::REPLACE)
            {
                // Pre-check XATTR_CREATE / XATTR_REPLACE against the authoritative lower layer
                // BEFORE copying up so failing EEXIST/ENODATA never triggers a spurious copy-up.
                let (fs, h) = self.authoritative_backend(&node)?;
                let exists = match fs.getxattr(&root_cred_raw(), &h, name).await {
                    Ok(_) => true,
                    Err(Errno::ENODATA) => false,
                    Err(e) => return Err(e),
                };
                xattr::check_flags(flags.bits(), exists)?;
            }
            let (_, u_handle) = self
                .copy_up_node_with_alias(node.ino, alias_opt.as_ref(), false)
                .await?;
            upper.fs.setxattr(cred, &u_handle, name, value, flags).await
        })
    }

    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let node = self.check_handle_snapshot(handle)?;
            let (fs, h) = self.authoritative_backend(&node)?;
            let mut names = fs.listxattr(cred, &h).await?;
            names.retain(|n| !is_hidden_xattr(n));
            Ok(names)
        })
    }

    fn removexattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let (node, alias_opt) = self.resolve_handle_snapshot(handle)?;
            if node.locked || self.is_locked_path(&node.path) {
                return Err(Errno::EROFS);
            }
            if is_hidden_xattr(name) {
                return Err(Errno::EPERM);
            }
            let sp = xattr::space(name)?;
            let (_, pnode) = self.node_perm(&node).await?;
            xattr::settable(&cred.identity, &pnode, sp)?;
            if node.upper.is_none() {
                // Verify attribute exists before triggering copy-up.
                let (fs, h) = self.authoritative_backend(&node)?;
                fs.getxattr(&root_cred_raw(), &h, name).await?;
            }
            let (_, u_handle) = self
                .copy_up_node_with_alias(node.ino, alias_opt.as_ref(), false)
                .await?;
            upper.fs.removexattr(cred, &u_handle, name).await
        })
    }

    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            let mut st = if let Some(ref u) = self.upper {
                u.fs.statfs(cred).await?
            } else {
                let mut base = self.lowers[self.base_layer_idx()].fs.statfs(cred).await?;
                base.blocks_free = 0;
                base.files_free = 0;
                base
            };
            if st.name_max == 0 {
                st.name_max = abi::NAME_MAX as u64;
            }
            Ok(st)
        })
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let access = options.access();
            let is_path = matches!(access, Ok(Access::Path));
            let writes = matches!(access, Ok(a) if a.writes());
            if self.upper.is_none()
                && !is_path
                && (writes || options.is_truncate() || options.is_create())
            {
                return Err(Errno::EROFS);
            }
            let _ = access?;
            let (node, alias_opt) = self.resolve_handle_snapshot(handle)?;
            self.open_existing_node(cred, node.ino, alias_opt, options)
                .await
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let rec = self.check_open_snapshot(open)?;
            match rec.backend {
                BackendOpen::Upper(ref u_open) => {
                    self.upper
                        .as_ref()
                        .ok_or(Errno::EBADF)?
                        .fs
                        .open_metadata(u_open)
                        .await
                }
                BackendOpen::Lower {
                    layer_idx,
                    ref open,
                } => self.lowers[layer_idx].fs.open_metadata(open).await,
            }
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let rec = self.check_open_snapshot(open)?;
            if !rec.access.reads() {
                return Err(Errno::EBADF);
            }
            match rec.backend {
                BackendOpen::Upper(ref u_open) => {
                    self.upper
                        .as_ref()
                        .ok_or(Errno::EBADF)?
                        .fs
                        .read_at(u_open, buf, offset)
                        .await
                }
                BackendOpen::Lower {
                    layer_idx,
                    ref open,
                } => self.lowers[layer_idx].fs.read_at(open, buf, offset).await,
            }
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let rec = self.check_open_snapshot(open)?;
            if !rec.access.writes() {
                return Err(Errno::EBADF);
            }
            match rec.backend {
                BackendOpen::Upper(ref u_open) => upper.fs.write_at(u_open, buf, at).await,
                // Invariant: writable opens are always backed by upper.
                BackendOpen::Lower { .. } => Err(Errno::EROFS),
            }
        })
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let upper = self.require_rw()?;
            let rec = self.check_open_snapshot(open)?;
            if !rec.access.writes() {
                return Err(Errno::EINVAL);
            }
            match rec.backend {
                BackendOpen::Upper(ref u_open) => upper.fs.set_len(u_open, size).await,
                BackendOpen::Lower { .. } => Err(Errno::EROFS),
            }
        })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let rec = self.check_open_snapshot(open)?;
            match rec.backend {
                BackendOpen::Upper(ref u_open) => {
                    self.upper
                        .as_ref()
                        .ok_or(Errno::EBADF)?
                        .fs
                        .sync_all(u_open)
                        .await
                }
                BackendOpen::Lower {
                    layer_idx,
                    ref open,
                } => match self.lowers[layer_idx].fs.sync_all(open).await {
                    Ok(()) | Err(Errno::EROFS | Errno::EOPNOTSUPP) => Ok(()),
                    Err(e) => Err(e),
                },
            }
        })
    }

    fn sync_data<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let rec = self.check_open_snapshot(open)?;
            match rec.backend {
                BackendOpen::Upper(ref u_open) => {
                    self.upper
                        .as_ref()
                        .ok_or(Errno::EBADF)?
                        .fs
                        .sync_data(u_open)
                        .await
                }
                BackendOpen::Lower {
                    layer_idx,
                    ref open,
                } => match self.lowers[layer_idx].fs.sync_data(open).await {
                    Ok(()) | Err(Errno::EROFS | Errno::EOPNOTSUPP) => Ok(()),
                    Err(e) => Err(e),
                },
            }
        })
    }

    fn sync_fs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Some(ref u) = self.upper {
                u.fs.sync_fs(cred).await
            } else {
                Ok(())
            }
        })
    }

    fn lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(OverlayLockWait {
            fs: self,
            open,
            family,
            kind,
            range,
            waiting: None,
        })
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.acquire_lock(open, family, kind, range, None)?;
            Ok(())
        })
    }

    fn unlock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let ino = {
                let mut state = self.state.borrow_mut();
                let ino = self.lockable(&state, open, family, None, range)?;
                let owner = crate::locks::resolve_lock_owner(open, family);
                if let Some(locks) = state.locks.get_mut(&ino) {
                    carve_locks(locks, owner, family, range);
                }
                ino
            };
            self.wake_lock_waiters(ino);
            Ok(())
        })
    }

    fn test_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async move {
            let state = self.state.borrow();
            let ino = self.lockable(&state, open, LockFamily::Posix, None, range)?;
            let owner = crate::locks::resolve_lock_owner(open, LockFamily::Posix);
            Ok(state.conflict(ino, owner, LockFamily::Posix, kind, range))
        })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let rec = {
                if open.fs != self.id {
                    return Err(Errno::EBADF);
                }
                let mut state = self.state.borrow_mut();
                let valid = state.opens.get(&open.id).is_some_and(|r| {
                    r.ino == open.node.ino
                        && r.generation == open.node.generation
                        && r.access == open.access
                });
                if !valid {
                    return Err(Errno::EBADF);
                }
                let rec = state.opens.remove(&open.id).expect("checked");
                let lock_ino = rec.lock_ino;
                if let Some(locks) = state.locks.get_mut(&lock_ino) {
                    locks.retain(|l| l.owner != open.id);
                }
                if let Some(node) = state.nodes.get_mut(&lock_ino) {
                    node.opens = node.opens.saturating_sub(1);
                }
                state.reclaim_if_unused(lock_ino);
                rec
            };
            self.wake_lock_waiters(rec.lock_ino);
            match rec.backend {
                BackendOpen::Upper(u_open) => {
                    self.upper
                        .as_ref()
                        .ok_or(Errno::EBADF)?
                        .fs
                        .release(&u_open)
                        .await
                }
                BackendOpen::Lower { layer_idx, open } => {
                    self.lowers[layer_idx].fs.release(&open).await
                }
            }
        })
    }
}
