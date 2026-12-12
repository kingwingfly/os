//! Read-only content-addressed image filesystem driver (`image` fstype, contract §2.7, §3, §5).
//! Backs system `/usr` (`sysext`/`confext` bind mounts), unsigned local build-asset `/usr`, and
//! user private extensions at `/opt/private/<name>`.

use crate::{
    Access, BoxFuture, Conflict, Cred, DIR_PAGE_MAX, DirEntry, DirPage, Entry, FILE_MAX, FileType,
    Filesystem, FsId, Handle, LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions,
    OpenRef, RenameFlags, Result, SetAttr, StatFs, Stop, Timespec, Walked, WriteAt, Written,
    XattrFlags, check_component, profiles,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use os_core::inode;
use os_core::permissions::{EXEC, Node, READ};
use os_core::xattr::{self, Space};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

const ROOT_INO: u64 = 1;
const GENERATION: u64 = 1;
const BLOCK_SIZE: u64 = 4096;
const CHUNK_SIZE_MIN: u32 = 64 * 1024;
const CHUNK_SIZE_MAX: u32 = 1024 * 1024;
const MANIFEST_MAX: usize = 4 * 1024 * 1024;
const ENTRIES_MAX: usize = 16_384;
const EMPTY_SHA384: &str = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b";
/// Unified immutable OS identity file seeded into unsigned dev-mode `/usr/lib/os-release`
/// (byte-identical to `xtask/src/package.rs` `OS_RELEASE_BYTES` and `RootTemplate`) so mounting
/// dev-mode `/usr` never shadows `/usr/lib/os-release`.
const DEV_OS_RELEASE_BYTES: &[u8] =
    b"NAME=\"OS\"\nID=\"os\"\nVERSION_ID=\"3\"\nPRETTY_NAME=\"OS Release v3\"\n";

/// Per-file chunk verification manifest carried by Release v3 [`ImageFs`] nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkManifest {
    pub sha384: String,
    pub size: u64,
    pub chunk_size: u32,
    pub chunks: Vec<String>,
}

fn is_lower_hex_sha384(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

use os_gui_proto::sha384_hex;

fn validate_chunk_manifest(
    blob_id: &str,
    size: u64,
    chunk_size: Option<u32>,
    chunks: &[String],
) -> Result<Option<ChunkManifest>> {
    match chunk_size {
        None => {
            if !chunks.is_empty() {
                return Err(Errno::EINVAL);
            }
            Ok(None)
        }
        Some(cs) => {
            if !(CHUNK_SIZE_MIN..=CHUNK_SIZE_MAX).contains(&cs) || !cs.is_power_of_two() {
                return Err(Errno::EINVAL);
            }
            let expected = if size == 0 {
                0usize
            } else {
                usize::try_from(size.div_ceil(u64::from(cs))).map_err(|_| Errno::EINVAL)?
            };
            if chunks.len() != expected || !chunks.iter().all(|c| is_lower_hex_sha384(c)) {
                return Err(Errno::EINVAL);
            }
            let sha = blob_id.strip_prefix("sha384:").unwrap_or(blob_id);
            if !is_lower_hex_sha384(sha) {
                return Err(Errno::EINVAL);
            }
            if size == 0 && (sha != EMPTY_SHA384 || !chunks.is_empty()) {
                return Err(Errno::EINVAL);
            }
            if chunks.len() == 1 && chunks[0] != sha {
                return Err(Errno::EINVAL);
            }
            Ok(Some(ChunkManifest {
                sha384: sha.to_string(),
                size,
                chunk_size: cs,
                chunks: chunks.to_vec(),
            }))
        }
    }
}

/// Content-addressed or URL-addressed byte store backing [`ImageFs`] regular files.
pub trait BlobStore {
    fn read_at<'a>(
        &'a self,
        blob_id: &'a str,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, usize>;

    /// Chunk-verified range read: fetches aligned covering chunks via [`BlobStore::read_at`],
    /// verifies every chunk's SHA-256 digest against `manifest.chunks` before exposing any byte,
    /// and slices only the requested range into `buf`. Fails closed (`EIO`) if `manifest` is absent.
    fn read_verified_at<'a>(
        &'a self,
        blob_id: &'a str,
        manifest: Option<&'a ChunkManifest>,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, usize> {
        let Some(manifest) = manifest else {
            return Box::pin(async { Err(Errno::EIO) });
        };
        Box::pin(async move {
            if buf.is_empty() || offset >= manifest.size {
                return Ok(0);
            }
            let cs = u64::from(manifest.chunk_size);
            if cs == 0
                || !manifest.chunk_size.is_power_of_two()
                || !(CHUNK_SIZE_MIN..=CHUNK_SIZE_MAX).contains(&manifest.chunk_size)
            {
                return Err(Errno::EINVAL);
            }
            let total_want =
                usize::try_from(manifest.size - offset).map_or(buf.len(), |rem| rem.min(buf.len()));
            let end_off = offset.checked_add(total_want as u64).ok_or(Errno::EINVAL)?;
            let first_chunk = usize::try_from(offset / cs).map_err(|_| Errno::EINVAL)?;
            let last_chunk = usize::try_from((end_off - 1) / cs).map_err(|_| Errno::EINVAL)?;
            if last_chunk >= manifest.chunks.len() {
                return Err(Errno::EINVAL);
            }
            let mut chunk_buf = Vec::new();
            let mut dst = 0usize;
            for idx in first_chunk..=last_chunk {
                let c_start = (idx as u64).checked_mul(cs).ok_or(Errno::EINVAL)?;
                let expected_len = usize::try_from(manifest.size.saturating_sub(c_start).min(cs))
                    .map_err(|_| Errno::EINVAL)?;
                chunk_buf.resize(expected_len, 0);
                let mut filled = 0usize;
                while filled < expected_len {
                    let n = match self
                        .read_at(blob_id, c_start + filled as u64, &mut chunk_buf[filled..])
                        .await
                    {
                        Ok(n) => n,
                        Err(err) => {
                            buf[..dst].fill(0);
                            return Err(err);
                        }
                    };
                    if n == 0 {
                        buf[..dst].fill(0);
                        return Err(Errno::EIO);
                    }
                    filled = filled.checked_add(n).ok_or(Errno::EIO)?;
                    if filled > expected_len {
                        buf[..dst].fill(0);
                        return Err(Errno::EIO);
                    }
                }
                let expected_digest = manifest.chunks.get(idx).ok_or(Errno::EINVAL)?;
                if sha384_hex(&chunk_buf) != *expected_digest {
                    buf[..dst].fill(0);
                    return Err(Errno::EIO);
                }
                let copy_start = offset.saturating_sub(c_start) as usize;
                let copy_end = (end_off - c_start).min(expected_len as u64) as usize;
                let take = copy_end - copy_start;
                buf[dst..dst + take].copy_from_slice(&chunk_buf[copy_start..copy_end]);
                dst += take;
            }
            Ok(dst)
        })
    }
}

/// In-memory [`BlobStore`] keyed by `blob_id` (`sha256` digest or asset path).
#[derive(Clone, Debug, Default)]
pub struct MemoryBlobStore {
    blobs: BTreeMap<String, Vec<u8>>,
}

impl MemoryBlobStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, blob_id: impl Into<String>, bytes: Vec<u8>) {
        self.blobs.insert(blob_id.into(), bytes);
    }
}

impl BlobStore for MemoryBlobStore {
    fn read_at<'a>(
        &'a self,
        blob_id: &'a str,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let Some(bytes) = self.blobs.get(blob_id) else {
                return Err(Errno::EIO);
            };
            if offset >= bytes.len() as u64 {
                return Ok(0);
            }
            let start = offset as usize;
            let len = (bytes.len() - start).min(buf.len());
            buf[..len].copy_from_slice(&bytes[start..start + len]);
            Ok(len)
        })
    }
}

/// Manifest entry consumed by [`ImageFs`] (compatible with `os_image::Entry` JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageEntry {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub node: ImageNodeKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ImageNodeKind {
    Directory,
    File {
        #[serde(alias = "sha384")]
        blob_id: String,
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chunk_size: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        chunks: Vec<String>,
    },
    Symlink {
        target: String,
    },
}

/// Build-asset Wasm binary sizes for unsigned local development `/usr` mounts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildAssetSizes {
    pub coreutils: u64,
    pub utilities: u64,
    pub dash: u64,
    pub supervise: u64,
    pub init: u64,
    #[serde(default)]
    pub mountd: u64,
    #[serde(default)]
    pub exportd: u64,
    #[serde(default)]
    pub kubelet: u64,
    #[serde(default)]
    pub netd: u64,
}

struct ImageNode {
    ino: u64,
    meta: Node,
    nlink: u32,
    size: u64,
    blob_id: Option<String>,
    inline_bytes: Option<&'static [u8]>,
    chunk_manifest: Option<ChunkManifest>,
    parent: u64,
    name: String,
    children: BTreeMap<String, u64>,
}

impl ImageNode {
    fn file_type(&self) -> FileType {
        if self.meta.directory {
            FileType::Dir
        } else if self.meta.link.is_some() {
            FileType::Symlink
        } else {
            FileType::File
        }
    }
}

struct OpenRecord {
    ino: u64,
    access: Access,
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
    ino: u64,
    lock: Lock,
    waker: Waker,
}

/// Bounded LRU cache of verified immutable Release v3 chunks inside [`ImageFs`].
/// Eliminates 8x-256x blob fetch + SHA-384 re-verification on sequential small `/usr` reads
/// (e.g. `execve` header sniff + binary load, 4 KiB WASI stdio read loops).
const VERIFIED_CHUNK_CACHE_MAX_CHUNKS: usize = 32;
const VERIFIED_CHUNK_CACHE_MAX_BYTES: usize = 2 * 1024 * 1024;

type VerifiedChunkKey = (u64, usize);
type VerifiedChunkEntry = (VerifiedChunkKey, Rc<[u8]>);

#[derive(Default)]
struct VerifiedChunkCache {
    /// MRU-ordered entries (most recently used at back): `((ino, chunk_idx), Rc<[u8]>)`.
    entries: Vec<VerifiedChunkEntry>,
    bytes: usize,
}

impl VerifiedChunkCache {
    fn contains(&self, key: (u64, usize)) -> bool {
        self.entries.iter().any(|(k, _)| *k == key)
    }

    fn get(&mut self, key: (u64, usize)) -> Option<Rc<[u8]>> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        let entry = self.entries.remove(pos);
        let rc = Rc::clone(&entry.1);
        self.entries.push(entry);
        Some(rc)
    }

    fn insert(&mut self, key: (u64, usize), data: Rc<[u8]>) {
        let len = data.len();
        if len == 0 || len > VERIFIED_CHUNK_CACHE_MAX_BYTES {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            let removed = self.entries.remove(pos);
            self.bytes = self.bytes.saturating_sub(removed.1.len());
        }
        while self.entries.len() >= VERIFIED_CHUNK_CACHE_MAX_CHUNKS
            || self.bytes.saturating_add(len) > VERIFIED_CHUNK_CACHE_MAX_BYTES
        {
            if let Some((_, evicted)) = self.entries.first() {
                self.bytes = self.bytes.saturating_sub(evicted.len());
                self.entries.remove(0);
            } else {
                break;
            }
        }
        self.bytes += len;
        self.entries.push((key, data));
    }
}

#[derive(Default)]
struct RuntimeState {
    next_open: u64,
    opens: HashMap<u64, OpenRecord>,
    locks: HashMap<u64, Vec<Lock>>,
    waiters: HashMap<u64, Waiter>,
    next_waiter: u64,
    chunk_cache: VerifiedChunkCache,
}

pub struct ImageFs<B> {
    fs_id: FsId,
    global_identity: bool,
    allow_unverified_assets: bool,
    nodes: HashMap<u64, ImageNode>,
    path_index: BTreeMap<String, u64>,
    total_bytes: u64,
    mounted_at: Timespec,
    blobs: B,
    state: RefCell<RuntimeState>,
}

fn clean_image_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= abi::PATH_MAX
        && !path.contains('\0')
        && (path == "/"
            || (!path.ends_with('/')
                && path[1..]
                    .split('/')
                    .all(|p| !p.is_empty() && p != "." && p != ".." && p.len() <= abi::NAME_MAX)))
}

fn parent_and_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((parent, name)) => (parent, name),
        None => ("/", ""),
    }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCompositionJson {
    entries: BTreeMap<String, StrictCompositionEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCompositionEntry {
    path: String,
    uid: u32,
    gid: u32,
    mode: u16,
    node: StrictCompositionNode,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum StrictCompositionNode {
    Directory,
    File {
        sha384: String,
        size: u64,
        chunk_size: u32,
        chunks: Vec<String>,
    },
    Symlink {
        target: String,
    },
}

fn validate_composition_symlinks(by_path: &BTreeMap<String, ImageEntry>) -> Result<()> {
    for (entry_path, entry) in by_path {
        if !matches!(entry.node, ImageNodeKind::Symlink { .. }) {
            continue;
        }
        let mut stack: Vec<String> = Vec::new();
        let mut pending: Vec<String> = entry_path[1..]
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        pending.reverse();
        let mut hops = 0usize;
        while let Some(part) = pending.pop() {
            match part.as_str() {
                "" | "." => continue,
                ".." => {
                    stack.pop();
                    continue;
                }
                _ => stack.push(part),
            }
            let current = if stack.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", stack.join("/"))
            };
            let target_entry = by_path.get(&current).ok_or(Errno::EINVAL)?;
            if let ImageNodeKind::Symlink { target } = &target_entry.node {
                hops += 1;
                if hops > 40 {
                    return Err(Errno::ELOOP);
                }
                if target.starts_with('/') {
                    stack.clear();
                } else {
                    stack.pop();
                }
                let mut rel: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                rel.reverse();
                pending.extend(rel);
            }
        }
    }
    Ok(())
}

impl<B: BlobStore> ImageFs<B> {
    pub fn new(
        fs_id: FsId,
        global_identity: bool,
        mounted_at: Timespec,
        entries: impl IntoIterator<Item = ImageEntry>,
        blobs: B,
    ) -> Result<Self> {
        Self::build_tree(
            fs_id,
            global_identity,
            mounted_at,
            entries,
            blobs,
            true,
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tree(
        fs_id: FsId,
        global_identity: bool,
        mounted_at: Timespec,
        entries: impl IntoIterator<Item = ImageEntry>,
        blobs: B,
        synthesize_ancestors: bool,
        require_verified_files: bool,
        allow_unverified_assets: bool,
    ) -> Result<Self> {
        let mut by_path: BTreeMap<String, ImageEntry> = BTreeMap::new();
        for entry in entries {
            if !clean_image_path(&entry.path) || entry.mode > 0o1777 {
                return Err(Errno::EINVAL);
            }
            if let ImageNodeKind::Symlink { target } = &entry.node {
                inode::check_link_target(target)?;
            }
            if let ImageNodeKind::File {
                size, chunk_size, ..
            } = &entry.node
            {
                if *size > FILE_MAX {
                    return Err(Errno::EFBIG);
                }
                if require_verified_files && chunk_size.is_none() {
                    return Err(Errno::EINVAL);
                }
            }
            if by_path.insert(entry.path.clone(), entry).is_some() {
                return Err(Errno::EINVAL);
            }
            if by_path.len() > ENTRIES_MAX {
                return Err(Errno::EINVAL);
            }
        }

        if synthesize_ancestors {
            // Synthesize missing ancestor directories (0o755 root:root) for partial synthetic trees
            // while rejecting non-directory ancestors.
            by_path.entry("/".to_string()).or_insert(ImageEntry {
                path: "/".to_string(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            });
        }
        if !by_path
            .get("/")
            .is_some_and(|root| matches!(root.node, ImageNodeKind::Directory))
        {
            return Err(Errno::EINVAL);
        }

        let all_paths: Vec<String> = by_path.keys().cloned().collect();
        for path in all_paths {
            let mut cur = path.as_str();
            while cur != "/" {
                let (par, _) = parent_and_name(cur);
                match by_path.get(par) {
                    Some(existing) => {
                        if !matches!(existing.node, ImageNodeKind::Directory) {
                            return Err(Errno::EINVAL);
                        }
                    }
                    None if synthesize_ancestors => {
                        by_path.insert(
                            par.to_string(),
                            ImageEntry {
                                path: par.to_string(),
                                uid: 0,
                                gid: 0,
                                mode: 0o755,
                                node: ImageNodeKind::Directory,
                            },
                        );
                    }
                    None => return Err(Errno::EINVAL),
                }
                cur = par;
            }
        }
        if !synthesize_ancestors {
            validate_composition_symlinks(&by_path)?;
        }

        let mut path_index: BTreeMap<String, u64> = BTreeMap::new();
        let mut nodes: HashMap<u64, ImageNode> = HashMap::new();
        let mut total_bytes = 0u64;

        for (ino, path) in (ROOT_INO..).zip(by_path.keys()) {
            path_index.insert(path.clone(), ino);
        }

        for (path, entry) in &by_path {
            let ino = path_index[path];
            let (parent_ino, name) = if path == "/" {
                (ROOT_INO, String::new())
            } else {
                let (par, nm) = parent_and_name(path);
                (path_index[par], nm.to_string())
            };
            let (mut meta, size, blob_id, chunk_manifest, nlink) = match &entry.node {
                ImageNodeKind::Directory => (
                    Node::directory(entry.uid, entry.gid, entry.mode),
                    BLOCK_SIZE,
                    None,
                    None,
                    2u32,
                ),
                ImageNodeKind::File {
                    blob_id,
                    size,
                    chunk_size,
                    chunks,
                } => {
                    let manifest = validate_chunk_manifest(blob_id, *size, *chunk_size, chunks)?;
                    total_bytes = total_bytes.checked_add(*size).ok_or(Errno::EFBIG)?;
                    (
                        Node::file(entry.uid, entry.gid, entry.mode, blob_id.clone(), *size),
                        *size,
                        Some(blob_id.clone()),
                        manifest,
                        1u32,
                    )
                }
                ImageNodeKind::Symlink { target } => {
                    let mut n = Node::symlink(entry.uid, entry.gid, target);
                    n.mode = entry.mode;
                    (n, target.len() as u64, None, None, 1u32)
                }
            };
            meta.ino = ino;
            nodes.insert(
                ino,
                ImageNode {
                    ino,
                    meta,
                    nlink,
                    size,
                    blob_id,
                    inline_bytes: None,
                    chunk_manifest,
                    parent: parent_ino,
                    name,
                    children: BTreeMap::new(),
                },
            );
        }

        // Wire directory `children` and subdirectory `nlink` counts.
        let child_links: Vec<(u64, String, u64, bool)> = nodes
            .values()
            .filter(|n| n.ino != ROOT_INO)
            .map(|n| (n.parent, n.name.clone(), n.ino, n.meta.directory))
            .collect();
        for (parent_ino, name, child_ino, is_dir) in child_links {
            let parent = nodes.get_mut(&parent_ino).expect("validated parent");
            parent.children.insert(name, child_ino);
            if is_dir {
                parent.nlink = parent.nlink.saturating_add(1);
            }
        }

        Ok(Self {
            fs_id,
            global_identity,
            allow_unverified_assets,
            nodes,
            path_index,
            total_bytes,
            mounted_at,
            blobs,
            state: RefCell::new(RuntimeState {
                next_open: 1,
                next_waiter: 1,
                ..RuntimeState::default()
            }),
        })
    }

    /// Construct [`ImageFs`] from canonical `os_image::Composition` JSON (`{"entries": {...}}`)
    /// enforcing strict schema, chunk manifests, explicit ancestors, and in-tree symlinks.
    pub fn from_composition_json(
        fs_id: FsId,
        global_identity: bool,
        mounted_at: Timespec,
        json_text: &str,
        blobs: B,
    ) -> Result<Self> {
        if json_text.len() > MANIFEST_MAX {
            return Err(Errno::EINVAL);
        }
        let parsed: StrictCompositionJson =
            serde_json::from_str(json_text).map_err(|_| Errno::EINVAL)?;
        if parsed.entries.len() > ENTRIES_MAX {
            return Err(Errno::EINVAL);
        }
        let mut entries = Vec::with_capacity(parsed.entries.len());
        for (map_key, entry) in parsed.entries {
            if map_key != entry.path {
                return Err(Errno::EINVAL);
            }
            let node = match entry.node {
                StrictCompositionNode::Directory => ImageNodeKind::Directory,
                StrictCompositionNode::File {
                    sha384,
                    size,
                    chunk_size,
                    chunks,
                } => {
                    if !is_lower_hex_sha384(&sha384) {
                        return Err(Errno::EINVAL);
                    }
                    ImageNodeKind::File {
                        blob_id: sha384,
                        size,
                        chunk_size: Some(chunk_size),
                        chunks,
                    }
                }
                StrictCompositionNode::Symlink { target } => ImageNodeKind::Symlink { target },
            };
            entries.push(ImageEntry {
                path: entry.path,
                uid: entry.uid,
                gid: entry.gid,
                mode: entry.mode,
                node,
            });
        }
        Self::build_tree(
            fs_id,
            global_identity,
            mounted_at,
            entries,
            blobs,
            false,
            true,
            false,
        )
    }

    /// Construct [`ImageFs`] from unsigned local build assets matching the merged-`/usr` tree.
    pub fn from_build_assets(
        fs_id: FsId,
        sizes: BuildAssetSizes,
        mounted_at: Timespec,
        blobs: B,
    ) -> Self {
        Self::from_build_assets_with_gui(fs_id, sizes, mounted_at, blobs, None)
    }
    pub fn from_build_assets_with_gui(
        fs_id: FsId,
        sizes: BuildAssetSizes,
        mounted_at: Timespec,
        blobs: B,
        gui: Option<&BTreeMap<String, u64>>,
    ) -> Self {
        let mut entries = vec![
            ImageEntry {
                path: "/".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/bin".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "usr/bin".into(),
                },
            },
            ImageEntry {
                path: "/lib".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "usr/lib".into(),
                },
            },
            ImageEntry {
                path: "/lib64".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "usr/lib".into(),
                },
            },
            ImageEntry {
                path: "/sbin".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "usr/bin".into(),
                },
            },
            ImageEntry {
                path: "/sys".into(),
                uid: 0,
                gid: 0,
                mode: 0o555,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/bin".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/include".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/lib".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/lib/os-release".into(),
                uid: 0,
                gid: 0,
                mode: 0o444,
                node: ImageNodeKind::File {
                    blob_id: "/usr/lib/os-release".into(),
                    size: DEV_OS_RELEASE_BYTES.len() as u64,
                    chunk_size: None,
                    chunks: Vec::new(),
                },
            },
            ImageEntry {
                path: "/usr/lib64".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "lib".into(),
                },
            },
            ImageEntry {
                path: "/usr/libexec".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/local".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/sbin".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "bin".into(),
                },
            },
            ImageEntry {
                path: "/usr/share".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/src".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::Directory,
            },
            ImageEntry {
                path: "/usr/bin/dash".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::File {
                    blob_id: "/usr/bin/dash.wasm".into(),
                    size: sizes.dash,
                    chunk_size: None,
                    chunks: Vec::new(),
                },
            },
            ImageEntry {
                path: "/usr/bin/sh".into(),
                uid: 0,
                gid: 0,
                mode: 0o777,
                node: ImageNodeKind::Symlink {
                    target: "dash".into(),
                },
            },
            ImageEntry {
                path: "/usr/bin/coreutils".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::File {
                    blob_id: "/usr/bin/coreutils.wasm".into(),
                    size: sizes.coreutils,
                    chunk_size: None,
                    chunks: Vec::new(),
                },
            },
            ImageEntry {
                path: "/usr/bin/utilities".into(),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::File {
                    blob_id: "/usr/bin/utilities.wasm".into(),
                    size: sizes.utilities,
                    chunk_size: None,
                    chunks: Vec::new(),
                },
            },
        ];

        for (name, size) in [
            ("init", sizes.init),
            ("supervise", sizes.supervise),
            ("mountd", sizes.mountd),
            ("exportd", sizes.exportd),
            ("kubelet", sizes.kubelet),
            ("netd", sizes.netd),
        ] {
            entries.push(ImageEntry {
                path: format!("/usr/bin/{name}"),
                uid: 0,
                gid: 0,
                mode: 0o755,
                node: ImageNodeKind::File {
                    blob_id: format!("/usr/bin/{name}.wasm"),
                    size,
                    chunk_size: None,
                    chunks: vec![],
                },
            });
        }

        if let Some(gui) = gui {
            for path in [
                "/usr/share/desktop",
                "/usr/share/os",
                "/usr/share/gui",
                "/usr/share/gui/samples",
                "/usr/share/gui/terminal",
                "/usr/share/gui/files",
                "/usr/share/gui/mounts",
                "/usr/share/gui/settings",
                "/usr/share/gui/editor",
                "/usr/share/gui/preview",
                "/usr/share/gui/present",
                "/usr/share/gui/sysmon",
            ] {
                entries.push(ImageEntry {
                    path: path.into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: ImageNodeKind::Directory,
                });
            }
            for path in [
                "/usr/bin/compositor",
                "/usr/bin/desktop-shell",
                "/usr/bin/greeter",
                "/usr/bin/gui-sample-doc",
                "/usr/bin/gui-sample-pixel",
                "/usr/bin/osh",
                "/usr/bin/terminal",
                "/usr/bin/files",
                "/usr/bin/mounts",
                "/usr/bin/settings",
                "/usr/bin/editor",
                "/usr/bin/preview",
                "/usr/bin/present-app",
                "/usr/bin/sysmon",
                os_gui_proto::SAMPLE_BUNDLE,
                os_gui_proto::TERMINAL_BUNDLE,
                os_gui_proto::FILES_BUNDLE,
                os_gui_proto::MOUNTS_BUNDLE,
                os_gui_proto::SETTINGS_BUNDLE,
                os_gui_proto::EDITOR_BUNDLE,
                os_gui_proto::PREVIEW_BUNDLE,
                os_gui_proto::PRESENT_BUNDLE,
                "/usr/share/gui/sysmon/sysmon.json",
                "/usr/share/desktop/associations.json",
                "/usr/share/os/config.json",
            ] {
                let exe = path.starts_with("/usr/bin/");
                let asset = if exe {
                    format!("{path}.wasm")
                } else {
                    path.to_owned()
                };
                if let Some(&size) = gui.get(&asset) {
                    entries.push(ImageEntry {
                        path: path.into(),
                        uid: 0,
                        gid: 0,
                        mode: if exe { 0o755 } else { 0o444 },
                        node: ImageNodeKind::File {
                            blob_id: asset,
                            size,
                            chunk_size: None,
                            chunks: vec![],
                        },
                    });
                }
            }
        }
        for (names, target) in [
            (os_core::bin::PROGRAMS, "coreutils"),
            (os_core::bin::UTILITIES, "utilities"),
        ] {
            for &name in names {
                entries.push(ImageEntry {
                    path: format!("/usr/bin/{name}"),
                    uid: 0,
                    gid: 0,
                    mode: 0o777,
                    node: ImageNodeKind::Symlink {
                        target: target.into(),
                    },
                });
            }
        }

        let mut fs = Self::build_tree(
            fs_id, true, mounted_at, entries, blobs, true, false, true,
        )
        .expect("built-in system image tree is valid");
        if let Some(&ino) = fs.path_index.get("/usr/lib/os-release")
            && let Some(node) = fs.nodes.get_mut(&ino)
        {
            node.inline_bytes = Some(DEV_OS_RELEASE_BYTES);
        }
        fs
    }

    pub fn handle_at(&self, path: &str) -> Option<Handle> {
        self.path_index.get(path).map(|&ino| self.handle(ino))
    }

    pub fn entry_at(&self, path: &str) -> Option<Entry> {
        self.path_index.get(path).map(|&ino| self.entry(ino))
    }

    pub fn chunk_manifest_at(&self, path: &str) -> Option<&ChunkManifest> {
        self.path_index
            .get(path)
            .and_then(|ino| self.nodes.get(ino))
            .and_then(|node| node.chunk_manifest.as_ref())
    }

    pub fn blobs(&self) -> &B {
        &self.blobs
    }

    fn handle(&self, ino: u64) -> Handle {
        Handle {
            fs: self.fs_id.clone(),
            node: NodeId {
                ino,
                generation: GENERATION,
            },
            proof: String::new(),
        }
    }

    fn check_handle(&self, handle: &Handle) -> Result<&ImageNode> {
        if handle.fs != self.fs_id || !handle.proof.is_empty() {
            return Err(Errno::EACCES);
        }
        if handle.node.generation != GENERATION {
            return Err(Errno::ESTALE);
        }
        self.nodes.get(&handle.node.ino).ok_or(Errno::ESTALE)
    }

    fn metadata_of(&self, node: &ImageNode) -> Metadata {
        Metadata {
            file_type: node.file_type(),
            mode: node.meta.mode & 0o7777,
            nlink: node.nlink,
            uid: node.meta.owner,
            gid: node.meta.group,
            size: node.size,
            atime: self.mounted_at,
            mtime: self.mounted_at,
            ctime: self.mounted_at,
            rdev: None,
            acl: false,
        }
    }

    fn entry(&self, ino: u64) -> Entry {
        let node = &self.nodes[&ino];
        Entry {
            handle: self.handle(ino),
            metadata: self.metadata_of(node),
        }
    }

    fn searchable(&self, cred: &Cred, dir: &ImageNode) -> Result<()> {
        if !dir.meta.directory {
            return Err(Errno::ENOTDIR);
        }
        inode::require(&cred.identity, &dir.meta, EXEC)
    }

    fn check_open<'s>(&self, state: &'s RuntimeState, open: &OpenRef) -> Result<&'s OpenRecord> {
        if open.fs != self.fs_id || open.node.generation != GENERATION {
            return Err(Errno::EBADF);
        }
        state
            .opens
            .get(&open.id)
            .filter(|rec| rec.ino == open.node.ino)
            .ok_or(Errno::EBADF)
    }

    fn deadlocks(state: &RuntimeState, ino: u64, wanted: Lock) -> bool {
        let mut pending = vec![(ino, wanted)];
        let mut visited = HashSet::new();
        while let Some((cur_ino, wanted_lock)) = pending.pop() {
            for held in state.locks.get(&cur_ino).into_iter().flatten() {
                if !held.conflicts(wanted_lock) {
                    continue;
                }
                if held.owner == wanted.owner {
                    return true;
                }
                if visited.insert(held.owner) {
                    pending.extend(state.waiters.values().filter_map(|w| {
                        (w.lock.owner == held.owner && w.lock.family == wanted.family)
                            .then_some((w.ino, w.lock))
                    }));
                }
            }
        }
        false
    }

    fn acquire_lock(
        &self,
        open: &OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
        wait: Option<(u64, Waker)>,
    ) -> Result<bool> {
        let mut state = self.state.borrow_mut();
        let rec = self.check_open(&state, open)?;
        let access = rec.access;
        let ino = rec.ino;
        match (family, kind) {
            (LockFamily::Flock, _) if access == Access::Path => return Err(Errno::EBADF),
            (LockFamily::Flock, _) => {}
            (LockFamily::Posix, LockKind::Shared) if access.reads() => {}
            (LockFamily::Posix, LockKind::Exclusive) if access.writes() => {}
            (LockFamily::Posix, _) => return Err(Errno::EBADF),
        }
        let owner = crate::locks::resolve_lock_owner(open, family);
        let wanted = Lock {
            owner,
            family,
            kind,
            range,
        };
        if family == LockFamily::Flock {
            let had_other = state
                .locks
                .get(&ino)
                .into_iter()
                .flatten()
                .any(|l| l.owner == owner && l.family == LockFamily::Flock && l.kind != kind);
            if had_other {
                if let Some(list) = state.locks.get_mut(&ino) {
                    carve(list, owner, LockFamily::Flock, LockRange::WHOLE);
                }
                Self::wake_waiters(&mut state, ino);
            }
        }
        let blocked = state
            .locks
            .get(&ino)
            .into_iter()
            .flatten()
            .any(|held| held.conflicts(wanted));
        if !blocked {
            if let Some((wid, _)) = &wait {
                state.waiters.remove(wid);
            }
            let list = state.locks.entry(ino).or_default();
            carve(list, owner, family, range);
            list.push(wanted);
            return Ok(true);
        }
        let Some((wid, waker)) = wait else {
            return Err(Errno::EAGAIN);
        };
        if family == LockFamily::Posix && Self::deadlocks(&state, ino, wanted) {
            state.waiters.remove(&wid);
            return Err(Errno::EDEADLK);
        }
        state.waiters.insert(
            wid,
            Waiter {
                ino,
                lock: wanted,
                waker,
            },
        );
        Ok(false)
    }

    fn wake_waiters(state: &mut RuntimeState, ino: u64) {
        let wakers: Vec<Waker> = state
            .waiters
            .values()
            .filter(|w| w.ino == ino)
            .map(|w| w.waker.clone())
            .collect();
        for waker in wakers {
            waker.wake();
        }
    }
}

struct ImageLockFuture<'a, B: BlobStore> {
    fs: &'a ImageFs<B>,
    open: &'a OpenRef,
    family: LockFamily,
    kind: LockKind,
    range: LockRange,
    waiter_id: Option<u64>,
}

impl<B: BlobStore> Drop for ImageLockFuture<'_, B> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.fs.state.borrow_mut().waiters.remove(&id);
        }
    }
}

impl<B: BlobStore> Future for ImageLockFuture<'_, B> {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let fs = self.fs;
        let wid = *self.waiter_id.get_or_insert_with(|| {
            let mut s = fs.state.borrow_mut();
            let id = s.next_waiter;
            s.next_waiter += 1;
            id
        });
        match self.fs.acquire_lock(
            self.open,
            self.family,
            self.kind,
            self.range,
            Some((wid, cx.waker().clone())),
        ) {
            Ok(true) => {
                self.waiter_id = None;
                Poll::Ready(Ok(()))
            }
            Ok(false) => Poll::Pending,
            Err(e) => {
                self.waiter_id = None;
                Poll::Ready(Err(e))
            }
        }
    }
}

impl<B: BlobStore> Filesystem for ImageFs<B> {
    fn id(&self) -> &FsId {
        &self.fs_id
    }

    fn capabilities(&self) -> FsCapabilities {
        if self.global_identity {
            profiles::IMAGE_GLOBAL
        } else {
            profiles::IMAGE_PRIVATE
        }
    }

    fn root(&self) -> Handle {
        self.handle(ROOT_INO)
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            let &child_ino = dir_node.children.get(name).ok_or(Errno::ENOENT)?;
            Ok(self.entry(child_ino))
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let mut cur = self.check_handle(dir)?;
            for name in names {
                check_component(name)?;
            }
            let mut entries = Vec::new();
            for (idx, name) in names.iter().enumerate() {
                if idx > 0 {
                    let stop = match cur.file_type() {
                        FileType::Dir => None,
                        FileType::Symlink => Some(Stop::Symlink(idx - 1)),
                        _ => Some(Stop::NotDirectory(idx - 1)),
                    };
                    if stop.is_some() {
                        return Ok(Walked { entries, stop });
                    }
                }
                self.searchable(cred, cur)?;
                match cur.children.get(name) {
                    Some(&child_ino) => {
                        cur = &self.nodes[&child_ino];
                        entries.push(self.entry(child_ino));
                    }
                    None => {
                        return Ok(Walked {
                            entries,
                            stop: Some(Stop::Missing(idx)),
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
            let node = self.check_handle(dir)?;
            if !node.meta.directory {
                return Err(Errno::ENOTDIR);
            }
            if node.ino == ROOT_INO {
                return Ok(None);
            }
            Ok(Some((self.entry(node.parent), node.name.clone())))
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let node = self.check_handle(handle)?;
            Ok(self.metadata_of(node))
        })
    }

    fn setattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let node = self.check_handle(handle)?;
            if *attr == SetAttr::default() {
                return Ok(self.metadata_of(node));
            }
            Err(Errno::EROFS)
        })
    }

    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let node = self.check_handle(dir)?;
            if !node.meta.directory {
                return Err(Errno::ENOTDIR);
            }
            inode::require(&cred.identity, &node.meta, READ)?;
            let out = node
                .children
                .iter()
                .map(|(name, &child_ino)| {
                    let child = &self.nodes[&child_ino];
                    DirEntry {
                        name: name.clone(),
                        node: NodeId {
                            ino: child_ino,
                            generation: GENERATION,
                        },
                        file_type: child.file_type(),
                    }
                })
                .collect();
            Ok(out)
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
            let node = self.check_handle(dir)?;
            if !node.meta.directory {
                return Err(Errno::ENOTDIR);
            }
            inode::require(&cred.identity, &node.meta, READ)?;
            let total = node.children.len();
            let start = usize::try_from(cookie).unwrap_or(total).min(total);
            if max_entries == 0 {
                let next_cookie = (start < total).then_some(start as u64);
                return Ok(DirPage {
                    entries: Vec::new(),
                    next_cookie,
                });
            }
            let limit = max_entries.min(DIR_PAGE_MAX);
            let entries: Vec<DirEntry> = node
                .children
                .iter()
                .skip(start)
                .take(limit)
                .map(|(name, &child_ino)| {
                    let child = &self.nodes[&child_ino];
                    DirEntry {
                        name: name.clone(),
                        node: NodeId {
                            ino: child_ino,
                            generation: GENERATION,
                        },
                        file_type: child.file_type(),
                    }
                })
                .collect();
            let end = start.saturating_add(entries.len());
            let next_cookie = (end < total).then_some(end as u64);
            Ok(DirPage {
                entries,
                next_cookie,
            })
        })
    }

    fn read_link<'a>(&'a self, _cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let node = self.check_handle(link)?;
            node.meta.link.clone().ok_or(Errno::EINVAL)
        })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            if let Some(&child_ino) = dir_node.children.get(name) {
                if options.is_create_new() {
                    return Err(Errno::EEXIST);
                }
                let child_entry = self.entry(child_ino);
                if child_entry.metadata.is_dir() {
                    return Err(Errno::EISDIR);
                }
                let open_ref = self.open(cred, &child_entry.handle, options).await?;
                return Ok((child_entry, open_ref));
            }
            Err(Errno::EROFS)
        })
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            if dir_node.children.contains_key(name) {
                return Err(Errno::EEXIST);
            }
            Err(Errno::EROFS)
        })
    }

    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            if dir_node.children.contains_key(name) {
                return Err(Errno::EEXIST);
            }
            Err(Errno::EROFS)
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
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            inode::check_link_target(target)?;
            self.searchable(cred, dir_node)?;
            if dir_node.children.contains_key(name) {
                return Err(Errno::EEXIST);
            }
            Err(Errno::EROFS)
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
            let _ = self.check_handle(target)?;
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            Err(Errno::EROFS)
        })
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            if !dir_node.children.contains_key(name) {
                return Err(Errno::ENOENT);
            }
            Err(Errno::EROFS)
        })
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let dir_node = self.check_handle(dir)?;
            check_component(name)?;
            self.searchable(cred, dir_node)?;
            if !dir_node.children.contains_key(name) {
                return Err(Errno::ENOENT);
            }
            Err(Errno::EROFS)
        })
    }

    fn rename<'a>(
        &'a self,
        cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        _flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let from_node = self.check_handle(from_dir)?;
            let to_node = self.check_handle(to_dir)?;
            check_component(from)?;
            check_component(to)?;
            self.searchable(cred, from_node)?;
            self.searchable(cred, to_node)?;
            if !from_node.children.contains_key(from) {
                return Err(Errno::ENOENT);
            }
            Err(Errno::EROFS)
        })
    }

    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            match xattr::space(name)? {
                Space::Trusted if cred.identity.id != 0 => Err(Errno::ENODATA),
                _ => Err(Errno::ENODATA),
            }
        })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            let _ = xattr::space(name)?;
            Err(Errno::EROFS)
        })
    }

    fn listxattr<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Ok(Vec::new())
        })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            let _ = xattr::space(name)?;
            Err(Errno::EROFS)
        })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            Ok(StatFs {
                block_size: BLOCK_SIZE,
                blocks: self.total_bytes.div_ceil(BLOCK_SIZE),
                blocks_free: 0,
                files: self.nodes.len() as u64,
                files_free: 0,
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let node = self.check_handle(handle)?;
            let access = options.access()?;
            if access != Access::Path {
                if node.meta.is_link() {
                    return Err(Errno::ELOOP);
                }
                if node.meta.directory && (access.writes() || options.is_truncate()) {
                    return Err(Errno::EISDIR);
                }
                if access.writes() || options.is_truncate() {
                    return Err(Errno::EROFS);
                }
                inode::may_open(&cred.identity, &node.meta, access.mask())?;
            }
            let mut state = self.state.borrow_mut();
            let id = state.next_open;
            state.next_open += 1;
            state.opens.insert(
                id,
                OpenRecord {
                    ino: node.ino,
                    access,
                },
            );
            Ok(OpenRef {
                fs: self.fs_id.clone(),
                id,
                node: NodeId {
                    ino: node.ino,
                    generation: GENERATION,
                },
                access,
            })
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let ino = {
                let state = self.state.borrow();
                self.check_open(&state, open)?.ino
            };
            Ok(self.metadata_of(&self.nodes[&ino]))
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let (ino, access) = {
                let state = self.state.borrow();
                let rec = self.check_open(&state, open)?;
                (rec.ino, rec.access)
            };
            if !access.reads() {
                return Err(Errno::EBADF);
            }
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            let node = &self.nodes[&ino];
            if node.meta.directory {
                return Err(Errno::EISDIR);
            }
            if let Some(inline) = node.inline_bytes {
                if offset >= inline.len() as u64 || buf.is_empty() {
                    return Ok(0);
                }
                let start = offset as usize;
                let len = (inline.len() - start).min(buf.len());
                buf[..len].copy_from_slice(&inline[start..start + len]);
                return Ok(len);
            }
            let Some(blob_id) = node.blob_id.as_deref() else {
                return Err(Errno::EINVAL);
            };
            if offset >= node.size || buf.is_empty() {
                return Ok(0);
            }
            let max_len =
                usize::try_from(node.size - offset).map_or(buf.len(), |r| r.min(buf.len()));
            if node.chunk_manifest.is_none() && self.allow_unverified_assets {
                self.blobs.read_at(blob_id, offset, &mut buf[..max_len]).await
            } else if let Some(manifest) = node.chunk_manifest.as_ref() {
                if max_len == 0 {
                    return Ok(0);
                }
                let cs = u64::from(manifest.chunk_size);
                if cs == 0
                    || !manifest.chunk_size.is_power_of_two()
                    || !(CHUNK_SIZE_MIN..=CHUNK_SIZE_MAX).contains(&manifest.chunk_size)
                {
                    return Err(Errno::EINVAL);
                }
                let end_off = offset
                    .checked_add(max_len as u64)
                    .ok_or(Errno::EINVAL)?
                    .min(manifest.size);
                if offset >= end_off {
                    return Ok(0);
                }
                let first_chunk = usize::try_from(offset / cs).map_err(|_| Errno::EINVAL)?;
                let last_chunk = usize::try_from((end_off - 1) / cs).map_err(|_| Errno::EINVAL)?;
                if last_chunk >= manifest.chunks.len() {
                    return Err(Errno::EINVAL);
                }
                let mut dst = 0usize;
                let mut idx = first_chunk;
                while idx <= last_chunk {
                    let c_start = (idx as u64).checked_mul(cs).ok_or(Errno::EINVAL)?;
                    let expected_len =
                        usize::try_from(manifest.size.saturating_sub(c_start).min(cs))
                            .map_err(|_| Errno::EINVAL)?;
                    if let Some(hit) = self.state.borrow_mut().chunk_cache.get((ino, idx))
                        && hit.len() == expected_len
                    {
                        let copy_start = offset.saturating_sub(c_start) as usize;
                        let copy_end = (end_off - c_start).min(expected_len as u64) as usize;
                        let take = copy_end - copy_start;
                        buf[dst..dst + take].copy_from_slice(&hit[copy_start..copy_end]);
                        dst += take;
                        idx += 1;
                        continue;
                    }

                    // Coalesce consecutive cache-missed chunks into a single `read_verified_at`
                    // call so multi-chunk misses do 1 backend round-trip while populating the LRU.
                    let run_first = idx;
                    let mut run_last = idx;
                    let mut run_bytes = expected_len;
                    {
                        let state = self.state.borrow();
                        while run_last < last_chunk {
                            let next_idx = run_last + 1;
                            if state.chunk_cache.contains((ino, next_idx)) {
                                break;
                            }
                            let next_start =
                                (next_idx as u64).checked_mul(cs).ok_or(Errno::EINVAL)?;
                            let next_len =
                                usize::try_from(manifest.size.saturating_sub(next_start).min(cs))
                                    .map_err(|_| Errno::EINVAL)?;
                            run_bytes = run_bytes.saturating_add(next_len);
                            run_last = next_idx;
                        }
                    }

                    let run_start = (run_first as u64).checked_mul(cs).ok_or(Errno::EINVAL)?;
                    let run_end_chunk_off = ((run_last as u64)
                        .checked_add(1)
                        .and_then(|n| n.checked_mul(cs))
                        .ok_or(Errno::EINVAL)?)
                    .min(manifest.size);

                    if run_bytes <= VERIFIED_CHUNK_CACHE_MAX_BYTES {
                        let mut run_buf = vec![0u8; run_bytes];
                        let mut filled = 0usize;
                        while filled < run_bytes {
                            let n = match self
                                .blobs
                                .read_verified_at(
                                    blob_id,
                                    Some(manifest),
                                    run_start + filled as u64,
                                    &mut run_buf[filled..],
                                )
                                .await
                            {
                                Ok(n) => n,
                                Err(err) => {
                                    buf[..max_len].fill(0);
                                    return Err(err);
                                }
                            };
                            if n == 0 {
                                buf[..max_len].fill(0);
                                return Err(Errno::EIO);
                            }
                            filled = filled.checked_add(n).ok_or(Errno::EIO)?;
                            if filled > run_bytes {
                                buf[..max_len].fill(0);
                                return Err(Errno::EIO);
                            }
                        }
                        let mut pos = 0usize;
                        let mut state = self.state.borrow_mut();
                        for c_idx in run_first..=run_last {
                            let cs_off = (c_idx as u64).checked_mul(cs).ok_or(Errno::EINVAL)?;
                            let c_len =
                                usize::try_from(manifest.size.saturating_sub(cs_off).min(cs))
                                    .map_err(|_| Errno::EINVAL)?;
                            let slice = &run_buf[pos..pos + c_len];
                            let rc: Rc<[u8]> = Rc::from(slice);
                            state.chunk_cache.insert((ino, c_idx), rc);
                            let copy_start = offset.saturating_sub(cs_off) as usize;
                            let copy_end = (end_off - cs_off).min(c_len as u64) as usize;
                            let take = copy_end - copy_start;
                            buf[dst..dst + take].copy_from_slice(&slice[copy_start..copy_end]);
                            dst += take;
                            pos += c_len;
                        }
                    } else {
                        // Oversized multi-chunk miss (> cache cap): stream directly into `buf`
                        // without thrashing the verified-chunk cache.
                        let seg_start = offset.max(run_start);
                        let seg_end = end_off.min(run_end_chunk_off);
                        let seg_len = usize::try_from(seg_end - seg_start)
                            .map_err(|_| Errno::EINVAL)?;
                        let mut filled = 0usize;
                        while filled < seg_len {
                            let n = match self
                                .blobs
                                .read_verified_at(
                                    blob_id,
                                    Some(manifest),
                                    seg_start + filled as u64,
                                    &mut buf[dst + filled..dst + seg_len],
                                )
                                .await
                            {
                                Ok(n) => n,
                                Err(err) => {
                                    buf[..max_len].fill(0);
                                    return Err(err);
                                }
                            };
                            if n == 0 {
                                buf[..max_len].fill(0);
                                return Err(Errno::EIO);
                            }
                            filled = filled.checked_add(n).ok_or(Errno::EIO)?;
                            if filled > seg_len {
                                buf[..max_len].fill(0);
                                return Err(Errno::EIO);
                            }
                        }
                        dst += seg_len;
                    }
                    idx = run_last + 1;
                }
                Ok(dst)
            } else {
                self.blobs
                    .read_verified_at(blob_id, None, offset, &mut buf[..max_len])
                    .await
            }
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        _buf: &'a [u8],
        _at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_open(&state, open)?;
            Err(Errno::EBADF)
        })
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, _size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_open(&state, open)?;
            Err(Errno::EINVAL)
        })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let rec = self.check_open(&state, open)?;
            if rec.access == Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(ImageLockFuture {
            fs: self,
            open,
            family,
            kind,
            range,
            waiter_id: None,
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
            self.acquire_lock(open, family, kind, range, None)
                .map(|_| ())
        })
    }

    fn unlock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.borrow_mut();
            let rec = self.check_open(&state, open)?;
            if rec.access == Access::Path {
                return Err(Errno::EBADF);
            }
            let ino = rec.ino;
            let owner = crate::locks::resolve_lock_owner(open, family);
            if let Some(list) = state.locks.get_mut(&ino) {
                carve(list, owner, family, range);
                if list.is_empty() {
                    state.locks.remove(&ino);
                }
            }
            Self::wake_waiters(&mut state, ino);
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
            let rec = self.check_open(&state, open)?;
            if rec.access == Access::Path {
                return Err(Errno::EBADF);
            }
            let wanted = Lock {
                owner: crate::locks::resolve_lock_owner(open, LockFamily::Posix),
                family: LockFamily::Posix,
                kind,
                range,
            };
            Ok(state
                .locks
                .get(&rec.ino)
                .into_iter()
                .flatten()
                .find(|held| held.conflicts(wanted))
                .map(|held| Conflict {
                    kind: held.kind,
                    range: held.range,
                    owner: held.owner,
                }))
        })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.borrow_mut();
            let rec = self.check_open(&state, open)?;
            let ino = rec.ino;
            state.opens.remove(&open.id);
            state.waiters.retain(|_, w| w.lock.owner != open.id);
            if let Some(list) = state.locks.get_mut(&ino) {
                list.retain(|l| l.owner != open.id);
                if list.is_empty() {
                    state.locks.remove(&ino);
                }
            }
            Self::wake_waiters(&mut state, ino);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use std::cell::Cell;

    #[derive(Default)]
    struct SpyBlobStore {
        blobs: BTreeMap<String, Vec<u8>>,
        verified_calls: Cell<usize>,
        last_manifest: RefCell<Option<ChunkManifest>>,
    }

    impl BlobStore for SpyBlobStore {
        fn read_at<'a>(
            &'a self,
            blob_id: &'a str,
            offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, usize> {
            Box::pin(async move {
                let bytes = self.blobs.get(blob_id).ok_or(Errno::EIO)?;
                if offset >= bytes.len() as u64 {
                    return Ok(0);
                }
                let start = offset as usize;
                let n = (bytes.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&bytes[start..start + n]);
                Ok(n)
            })
        }

        fn read_verified_at<'a>(
            &'a self,
            blob_id: &'a str,
            manifest: Option<&'a ChunkManifest>,
            offset: u64,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, usize> {
            self.verified_calls.set(self.verified_calls.get() + 1);
            *self.last_manifest.borrow_mut() = manifest.cloned();
            self.read_at(blob_id, offset, buf)
        }
    }

    #[test]
    fn imagefs_parses_chunk_manifest_and_dispatches_read_verified_at() {
        let sha = "a".repeat(96);
        let c0 = "b".repeat(96);
        let c1 = "c".repeat(96);
        let size = (64 * 1024 + 17) as u64;
        let json = serde_json::json!({
            "entries": {
                "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } },
                "/blob": {
                    "path": "/blob",
                    "uid": 0,
                    "gid": 0,
                    "mode": 0o644,
                    "node": {
                        "type": "file",
                        "sha384": sha,
                        "size": size,
                        "chunk_size": 65536,
                        "chunks": [c0, c1]
                    }
                }
            }
        })
        .to_string();

        let mut store = SpyBlobStore::default();
        store.blobs.insert(sha.clone(), vec![0x42u8; size as usize]);
        let fs = ImageFs::from_composition_json(
            FsId("image:v3".into()),
            true,
            Timespec::default(),
            &json,
            store,
        )
        .unwrap();

        let manifest = fs.chunk_manifest_at("/blob").unwrap().clone();
        assert_eq!(manifest.sha384, sha);
        assert_eq!(manifest.chunk_size, 65536);
        assert_eq!(manifest.chunks, vec![c0, c1]);

        let cred = Cred::root();
        let entry = now_or_never(fs.lookup(&cred, &fs.root(), "blob"))
            .unwrap()
            .unwrap();
        let mut read_opts = OpenOptions::new();
        read_opts.read(true);
        let open = now_or_never(fs.open(&cred, &entry.handle, &read_opts))
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 32];
        let n = now_or_never(fs.read_at(&open, &mut buf, 65530))
            .unwrap()
            .unwrap();
        assert_eq!(n, 23);
        assert!(buf[..23].iter().all(|&b| b == 0x42));
        assert_eq!(fs.blobs().verified_calls.get(), 1);
        assert_eq!(fs.blobs().last_manifest.borrow().as_ref(), Some(&manifest));
    }

    #[test]
    fn imagefs_rejects_invalid_chunk_manifests() {
        let sha = "a".repeat(96);
        let bad_cases = [
            // Non-power-of-two chunk_size
            (10u64, Some(96 * 1024u32), vec![sha.clone()]),
            // Below 64 KiB
            (10, Some(32 * 1024), vec![sha.clone()]),
            // Above 1 MiB
            (10, Some(2 * 1024 * 1024), vec![sha.clone()]),
            // Wrong chunk count
            (64 * 1024 + 1, Some(64 * 1024), vec![sha.clone()]),
            // Chunks without chunk_size
            (10, None, vec![sha.clone()]),
            // Single-chunk digest mismatch
            (10, Some(64 * 1024), vec!["b".repeat(96)]),
            // Legacy 64-hex SHA-256 rejected
            (10, Some(64 * 1024), vec!["a".repeat(64)]),
        ];
        for (size, chunk_size, chunks) in bad_cases {
            let res = ImageFs::new(
                FsId("image:bad".into()),
                true,
                Timespec::default(),
                [ImageEntry {
                    path: "/f".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    node: ImageNodeKind::File {
                        blob_id: sha.clone(),
                        size,
                        chunk_size,
                        chunks,
                    },
                }],
                MemoryBlobStore::new(),
            );
            assert_eq!(res.err(), Some(Errno::EINVAL));
        }
    }

    #[test]
    fn default_read_verified_at_verifies_chunks_and_rejects_corruption() {
        let mut data = vec![0u8; 65536 + 512];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 29 + 7) & 0xff) as u8;
        }
        let sha = sha384_hex(&data);
        let c0 = sha384_hex(&data[..65536]);
        let c1 = sha384_hex(&data[65536..]);

        let make_fs = |blob_bytes: Vec<u8>| {
            let mut store = MemoryBlobStore::new();
            store.insert(sha.clone(), blob_bytes);
            ImageFs::new(
                FsId("image:verified".into()),
                true,
                Timespec::default(),
                [ImageEntry {
                    path: "/blob".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    node: ImageNodeKind::File {
                        blob_id: sha.clone(),
                        size: data.len() as u64,
                        chunk_size: Some(65536),
                        chunks: vec![c0.clone(), c1.clone()],
                    },
                }],
                store,
            )
            .unwrap()
        };

        let cred = Cred::root();
        let mut opts = OpenOptions::new();
        opts.read(true);

        // Valid multi-chunk sub-chunk and cross-chunk reads succeed.
        let fs = make_fs(data.clone());
        let entry = now_or_never(fs.lookup(&cred, &fs.root(), "blob"))
            .unwrap()
            .unwrap();
        let open = now_or_never(fs.open(&cred, &entry.handle, &opts))
            .unwrap()
            .unwrap();
        let mut sub = [0u8; 16];
        assert_eq!(
            now_or_never(fs.read_at(&open, &mut sub, 0))
                .unwrap()
                .unwrap(),
            16
        );
        assert_eq!(&sub, &data[..16]);

        let mut cross = [0u8; 32];
        assert_eq!(
            now_or_never(fs.read_at(&open, &mut cross, 65520))
                .unwrap()
                .unwrap(),
            32
        );
        assert_eq!(&cross, &data[65520..65552]);

        // Corrupted tail byte in chunk 0 causes even an 8-byte read at offset 0 to fail EIO.
        let mut tampered0 = data.clone();
        tampered0[65535] ^= 0x01;
        let fs_bad0 = make_fs(tampered0);
        let e0 = now_or_never(fs_bad0.lookup(&cred, &fs_bad0.root(), "blob"))
            .unwrap()
            .unwrap();
        let o0 = now_or_never(fs_bad0.open(&cred, &e0.handle, &opts))
            .unwrap()
            .unwrap();
        let mut out0 = [0xAAu8; 8];
        assert_eq!(
            now_or_never(fs_bad0.read_at(&o0, &mut out0, 0)).unwrap(),
            Err(Errno::EIO)
        );

        // Corrupted chunk 1 fails a cross-chunk read and zeroes already-copied prefix bytes.
        let mut tampered1 = data.clone();
        tampered1[65540] ^= 0x80;
        let fs_bad1 = make_fs(tampered1);
        let e1 = now_or_never(fs_bad1.lookup(&cred, &fs_bad1.root(), "blob"))
            .unwrap()
            .unwrap();
        let o1 = now_or_never(fs_bad1.open(&cred, &e1.handle, &opts))
            .unwrap()
            .unwrap();
        let mut out1 = [0xAAu8; 32];
        assert_eq!(
            now_or_never(fs_bad1.read_at(&o1, &mut out1, 65520)).unwrap(),
            Err(Errno::EIO)
        );
        assert!(out1[..16].iter().all(|&b| b == 0));

        // Truncated backing blob returns EIO instead of premature Ok(0).
        let fs_short = make_fs(data[..1024].to_vec());
        let es = now_or_never(fs_short.lookup(&cred, &fs_short.root(), "blob"))
            .unwrap()
            .unwrap();
        let os = now_or_never(fs_short.open(&cred, &es.handle, &opts))
            .unwrap()
            .unwrap();
        let mut outs = [0u8; 16];
        assert_eq!(
            now_or_never(fs_short.read_at(&os, &mut outs, 0)).unwrap(),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn imagefs_rejects_setuid_and_setgid_modes() {
        for bad_mode in [0o4755u16, 0o2755, 0o6755, 0o7777] {
            let res = ImageFs::new(
                FsId("image:bad-mode".into()),
                true,
                Timespec::default(),
                [ImageEntry {
                    path: "/bin".into(),
                    uid: 0,
                    gid: 0,
                    mode: bad_mode,
                    node: ImageNodeKind::Directory,
                }],
                MemoryBlobStore::new(),
            );
            assert_eq!(res.err(), Some(Errno::EINVAL), "mode {bad_mode:#o}");
        }
        // Sticky bit (0o1777) remains permitted.
        let ok = ImageFs::new(
            FsId("image:sticky".into()),
            true,
            Timespec::default(),
            [ImageEntry {
                path: "/tmp".into(),
                uid: 0,
                gid: 0,
                mode: 0o1777,
                node: ImageNodeKind::Directory,
            }],
            MemoryBlobStore::new(),
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn from_composition_json_validates_strictly_and_read_verified_at_fails_closed() {
        let payload = b"verified-composition-file";
        let sha = sha384_hex(payload);

        // Rejects non-canonical bare array, bare map, unknown fields, mismatched key,
        // missing chunk manifest, missing ancestor directory, and dangling symlink.
        let invalid_cases = [
            // Bare array (retired legacy form)
            serde_json::json!([
                { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } }
            ])
            .to_string(),
            // Bare map without "entries" wrapper
            serde_json::json!({
                "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } }
            })
            .to_string(),
            // Unknown top-level field
            serde_json::json!({
                "entries": {
                    "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } }
                },
                "extra": true
            })
            .to_string(),
            // Map key != entry.path
            serde_json::json!({
                "entries": {
                    "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } },
                    "/a": { "path": "/b", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } }
                }
            })
            .to_string(),
            // File missing chunk_size/chunks
            serde_json::json!({
                "entries": {
                    "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } },
                    "/f": { "path": "/f", "uid": 0, "gid": 0, "mode": 0o644, "node": { "type": "file", "sha384": sha, "size": payload.len() } }
                }
            })
            .to_string(),
            // Missing explicit ancestor directory "/sub"
            serde_json::json!({
                "entries": {
                    "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } },
                    "/sub/f": { "path": "/sub/f", "uid": 0, "gid": 0, "mode": 0o644, "node": { "type": "file", "sha384": sha, "size": payload.len(), "chunk_size": 65536, "chunks": [sha] } }
                }
            })
            .to_string(),
            // Dangling symlink outside composition
            serde_json::json!({
                "entries": {
                    "/": { "path": "/", "uid": 0, "gid": 0, "mode": 0o755, "node": { "type": "directory" } },
                    "/link": { "path": "/link", "uid": 0, "gid": 0, "mode": 0o777, "node": { "type": "symlink", "target": "/nonexistent" } }
                }
            })
            .to_string(),
        ];
        for (i, bad_json) in invalid_cases.iter().enumerate() {
            let res = ImageFs::from_composition_json(
                FsId("image:strict".into()),
                true,
                Timespec::default(),
                bad_json,
                MemoryBlobStore::new(),
            );
            assert!(res.is_err(), "case {i} unexpectedly succeeded");
        }

        // Default BlobStore::read_verified_at MUST fail closed (EIO) when manifest is None.
        let mut store = MemoryBlobStore::new();
        store.insert("raw-blob", b"secret-unverified".to_vec());
        let mut buf = [0u8; 16];
        assert_eq!(
            now_or_never(store.read_verified_at("raw-blob", None, 0, &mut buf)).unwrap(),
            Err(Errno::EIO)
        );

        // Even an ImageFs::new entry constructed without a ChunkManifest fails closed on read_at.
        let fs = ImageFs::new(
            FsId("image:nomanifest".into()),
            true,
            Timespec::default(),
            [ImageEntry {
                path: "/unverified".into(),
                uid: 0,
                gid: 0,
                mode: 0o644,
                node: ImageNodeKind::File {
                    blob_id: "raw-blob".into(),
                    size: 17,
                    chunk_size: None,
                    chunks: Vec::new(),
                },
            }],
            store,
        )
        .unwrap();
        let cred = Cred::root();
        let e = now_or_never(fs.lookup(&cred, &fs.root(), "unverified"))
            .unwrap()
            .unwrap();
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = now_or_never(fs.open(&cred, &e.handle, &ro)).unwrap().unwrap();
        assert_eq!(
            now_or_never(fs.read_at(&open, &mut buf, 0)).unwrap(),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn from_build_assets_seeds_immutable_usr_lib_os_release() {
        let fs = ImageFs::from_build_assets(
            FsId("image:dev-usr".into()),
            BuildAssetSizes::default(),
            Timespec::default(),
            MemoryBlobStore::new(),
        );
        let cred = Cred::root();
        let usr = now_or_never(fs.lookup(&cred, &fs.root(), "usr"))
            .unwrap()
            .unwrap();
        let lib = now_or_never(fs.lookup(&cred, &usr.handle, "lib"))
            .unwrap()
            .unwrap();
        let os_rel = now_or_never(fs.lookup(&cred, &lib.handle, "os-release"))
            .unwrap()
            .unwrap();
        assert_eq!(os_rel.metadata.file_type, FileType::File);
        assert_eq!(os_rel.metadata.uid, 0);
        assert_eq!(os_rel.metadata.gid, 0);
        assert_eq!(os_rel.metadata.mode & 0o7777, 0o444);
        assert_eq!(os_rel.metadata.size, DEV_OS_RELEASE_BYTES.len() as u64);

        // Read-only: write open fails EROFS, read succeeds directly without external blobs.
        let mut rw = OpenOptions::new();
        rw.write(true);
        assert_eq!(
            now_or_never(fs.open(&cred, &os_rel.handle, &rw)).unwrap(),
            Err(Errno::EROFS)
        );
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = now_or_never(fs.open(&cred, &os_rel.handle, &ro))
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = now_or_never(fs.read_at(&open, &mut buf, 0))
            .unwrap()
            .unwrap();
        buf.truncate(n);
        assert_eq!(buf, DEV_OS_RELEASE_BYTES);
        let text = std::str::from_utf8(&buf).unwrap();
        let fields = abi::ext_ctl::parse_os_release_fields(text).unwrap();
        assert_eq!(fields.get("ID").map(String::as_str), Some("os"));
        assert_eq!(fields.get("NAME").map(String::as_str), Some("OS"));
        assert_eq!(fields.get("VERSION_ID").map(String::as_str), Some("3"));
        assert_eq!(
            fields.get("PRETTY_NAME").map(String::as_str),
            Some("OS Release v3")
        );
        let parsed = abi::ext_ctl::OsRelease::parse_bytes(&buf).unwrap();
        assert_eq!(parsed.id, "os");
        assert_eq!(parsed.version_id.as_deref(), Some("3"));
    }
}
