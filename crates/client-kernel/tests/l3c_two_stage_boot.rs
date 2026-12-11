//! Native Rust integration test suite for Issue `#56` (`L3c` — Two-Stage Standalone Offline Boot,
//! Blueprint §3.2 `B-01..08`, `docs/architecture/contract.md` §5).
//!
//! Exercises the real `TwoStageBoot` + `os_vfs::Vfs` + `os_cowfs::CowFs` + `os_cowtree` +
//! `LocalProcessTable` end-to-end with zero network and zero cloud drivers.

mod common;

use abi::Errno;
use abi::contract::fs_magic;
use cowtree::pack::decode_pack_trailer;
use cowtree::{
    BlockLoc, COWFS_FORMAT_VERSION, CommitRequest, Digest, ForkRequest, GcLockGuard, GcRoot,
    HeadStore, PackId, PackMeta, PackStore, PackTrailer, RoPinGuard, SnapshotRecord, VolumeHead,
    VolumeId, WriterLease, WriterLockGuard, WriterMode,
};
use image::{CHUNK_SIZE_DEFAULT, Entry, Image, Kind, Node, chunk_digests, digest};
use os_client_kernel::boot_stage::{
    BOOT_PROFILE_PATH, BOOT_PROFILE_VERSION, BootProfile, BootStage, BootWriterMode,
    COWFSCK_REPORT_PATH, DEFAULT_STAGE2_INIT, MOUNTED_ROOT_INFO_PATH, MountedRootInfo,
    RecoveryReason, ReleaseImages, RootSpec, TwoStageBoot,
};
use os_client_kernel::stamp_amutable_root_layout;
use vfs::Filesystem;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use vfs::imagefs::MemoryBlobStore;
use vfs::{BoxFuture, Timespec};

const WASM_STUB: &[u8] = b"\0asm\x01\x00\x00\x00";

// -----------------------------------------------------------------------------
// Self-contained test-only in-memory `HeadStore` + `PackStore` with fault hooks
// -----------------------------------------------------------------------------

struct TestWriterGuard {
    state: Rc<RefCell<TestHeadState>>,
    volume: VolumeId,
    token: u64,
}
impl WriterLockGuard for TestWriterGuard {}
impl Drop for TestWriterGuard {
    fn drop(&mut self) {
        let mut st = self.state.borrow_mut();
        if st.active_locks.get(&self.volume) == Some(&self.token) {
            st.active_locks.remove(&self.volume);
        }
    }
}

struct TestGcGuard;
impl GcLockGuard for TestGcGuard {}

struct TestRoPinGuard;
impl RoPinGuard for TestRoPinGuard {}

#[derive(Default)]
struct TestHeadState {
    format_version: Option<u32>,
    heads: HashMap<VolumeId, VolumeHead>,
    nodes: HashMap<Digest, Vec<u8>>,
    packs: HashMap<PackId, PackMeta>,
    blocks: HashMap<Digest, BlockLoc>,
    snapshots: HashMap<(VolumeId, String), SnapshotRecord>,
    active_locks: HashMap<VolumeId, u64>,
    next_lock_token: u64,
    next_fork_seq: u64,
}

#[derive(Clone, Default)]
struct TestHeadStore {
    state: Rc<RefCell<TestHeadState>>,
}

impl TestHeadStore {
    fn new() -> Self {
        Self::default()
    }

    fn set_format_version(&self, version: Option<u32>) {
        self.state.borrow_mut().format_version = version;
    }

    fn corrupt_node_byte(&self, digest: &Digest, offset: usize) -> bool {
        let mut st = self.state.borrow_mut();
        if let Some(bytes) = st.nodes.get_mut(digest)
            && offset < bytes.len()
        {
            bytes[offset] ^= 0x01;
            return true;
        }
        false
    }
}

impl HeadStore for TestHeadStore {
    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async move { Ok(self.state.borrow().format_version) })
    }

    fn grace_window_secs(&self) -> u64 {
        600
    }

    fn create_volume<'a>(
        &'a self,
        head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.state.borrow_mut();
            if let Some(ver) = st.format_version
                && ver != COWFS_FORMAT_VERSION
            {
                return Err(Errno::EPROTONOSUPPORT);
            }
            if st.heads.contains_key(&head.volume) {
                return Err(Errno::EEXIST);
            }
            st.format_version = Some(COWFS_FORMAT_VERSION);
            for (d, b) in initial_nodes {
                st.nodes.insert(*d, b.clone());
            }
            st.heads.insert(head.volume.clone(), head.clone());
            Ok(head.clone())
        })
    }

    fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let st = self.state.borrow();
            st.heads.get(volume).cloned().ok_or(Errno::ENOENT)
        })
    }

    fn pin_ro_root<'a>(
        &'a self,
        volume: &'a VolumeId,
        snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async move {
            let st = self.state.borrow();
            let mut head = st.heads.get(volume).cloned().ok_or(Errno::ENOENT)?;
            if let Some(snap_name) = snapshot {
                let snap = st
                    .snapshots
                    .get(&(volume.clone(), snap_name.to_string()))
                    .ok_or(Errno::ENOENT)?;
                head.root = snap.root;
                head.epoch = snap.epoch;
            }
            Ok((head, Box::new(TestRoPinGuard) as Box<dyn RoPinGuard>))
        })
    }

    fn unpin_ro_root<'a>(&'a self, _pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn acquire_writer<'a>(
        &'a self,
        volume: &'a VolumeId,
        mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async move {
            let mut st = self.state.borrow_mut();
            if let Some(ver) = st.format_version
                && ver != COWFS_FORMAT_VERSION
            {
                return Err(Errno::EPROTONOSUPPORT);
            }
            let busy = st.active_locks.contains_key(volume);
            if busy {
                match mode {
                    WriterMode::Exclusive => return Err(Errno::EBUSY),
                    WriterMode::ForkOnBusy => {
                        let parent = st.heads.get(volume).cloned().ok_or(Errno::ENOENT)?;
                        st.next_fork_seq += 1;
                        let fork_id = VolumeId(format!("{}-fork-{}", volume.0, st.next_fork_seq));
                        let fork_head = VolumeHead {
                            format_version: COWFS_FORMAT_VERSION,
                            volume: fork_id.clone(),
                            incarnation: 1,
                            fence: 1,
                            epoch: parent.epoch,
                            root: parent.root,
                            parent_volume: Some(volume.clone()),
                            ephemeral_if_unmodified: true,
                            modified: false,
                            updated_at: parent.updated_at,
                            encryption: None,
                        };
                        st.heads.insert(fork_id.clone(), fork_head.clone());
                        st.next_lock_token += 1;
                        let token = st.next_lock_token;
                        st.active_locks.insert(fork_id.clone(), token);
                        return Ok(WriterLease {
                            volume: fork_id.clone(),
                            incarnation: fork_head.incarnation,
                            fence: fork_head.fence,
                            epoch: fork_head.epoch,
                            head: fork_head,
                            forked_from: Some(volume.clone()),
                            expires_at: None,
                            guard: Rc::new(TestWriterGuard {
                                state: Rc::clone(&self.state),
                                volume: fork_id,
                                token,
                            }),
                        });
                    }
                    WriterMode::ForceTakeover => {}
                }
            }
            let head = st.heads.get_mut(volume).ok_or(Errno::ENOENT)?;
            head.fence += 1;
            let updated = head.clone();
            st.next_lock_token += 1;
            let token = st.next_lock_token;
            st.active_locks.insert(volume.clone(), token);
            Ok(WriterLease {
                volume: volume.clone(),
                incarnation: updated.incarnation,
                fence: updated.fence,
                epoch: updated.epoch,
                head: updated,
                forked_from: None,
                expires_at: None,
                guard: Rc::new(TestWriterGuard {
                    state: Rc::clone(&self.state),
                    volume: volume.clone(),
                    token,
                }),
            })
        })
    }

    fn renew_writer<'a>(&'a self, _lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn release_writer<'a>(&'a self, lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            drop(lease);
            Ok(())
        })
    }

    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            self.state
                .borrow()
                .nodes
                .get(digest)
                .cloned()
                .ok_or(Errno::ENOENT)
        })
    }

    fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move { Ok(self.state.borrow().blocks.get(digest).cloned()) })
    }

    fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.state.borrow_mut();
            let cur = st.heads.get(&req.volume).cloned().ok_or(Errno::ENOENT)?;
            if cur.incarnation != req.expected_incarnation
                || cur.fence != req.expected_fence
                || cur.epoch != req.expected_epoch
            {
                return Err(Errno::ESTALE);
            }
            for (d, b) in &req.put_nodes {
                st.nodes.insert(*d, b.clone());
            }
            for pm in &req.put_packs {
                st.packs.insert(pm.pack_id.clone(), pm.clone());
            }
            for (d, loc) in &req.put_blocks {
                st.blocks.insert(*d, loc.clone());
            }
            let next = VolumeHead {
                epoch: cur.epoch + 1,
                root: req.new_root,
                modified: true,
                ephemeral_if_unmodified: false,
                updated_at: req.committed_at,
                ..cur
            };
            st.heads.insert(req.volume.clone(), next.clone());
            Ok(next)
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
            let mut st = self.state.borrow_mut();
            let key = (volume.clone(), name.to_string());
            if st.snapshots.contains_key(&key) {
                return Err(Errno::EEXIST);
            }
            let rec = SnapshotRecord {
                volume: volume.clone(),
                name: name.to_string(),
                root: head.root,
                epoch: head.epoch,
                created_at: now,
            };
            st.snapshots.insert(key, rec.clone());
            Ok(rec)
        })
    }

    fn get_snapshot<'a>(
        &'a self,
        volume: &'a VolumeId,
        name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            self.state
                .borrow()
                .snapshots
                .get(&(volume.clone(), name.to_string()))
                .cloned()
                .ok_or(Errno::ENOENT)
        })
    }

    fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            let st = self.state.borrow();
            let mut out: Vec<_> = st
                .snapshots
                .iter()
                .filter(|((v, _), _)| v == volume)
                .map(|(_, s)| s.clone())
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }

    fn delete_snapshot<'a>(&'a self, volume: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .borrow_mut()
                .snapshots
                .remove(&(volume.clone(), name.to_string()))
                .map(|_| ())
                .ok_or(Errno::ENOENT)
        })
    }

    fn fork_volume<'a>(&'a self, req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut st = self.state.borrow_mut();
            if st.heads.contains_key(&req.new_volume) {
                return Err(Errno::EEXIST);
            }
            let epoch = if let Some(snap_name) = &req.source_snapshot {
                st.snapshots
                    .get(&(req.source_volume.clone(), snap_name.clone()))
                    .map(|s| s.epoch)
                    .ok_or(Errno::ENOENT)?
            } else {
                st.heads
                    .get(&req.source_volume)
                    .map(|h| h.epoch)
                    .ok_or(Errno::ENOENT)?
            };
            let head = VolumeHead {
                format_version: COWFS_FORMAT_VERSION,
                volume: req.new_volume.clone(),
                incarnation: 1,
                fence: 0,
                epoch,
                root: req.source_root,
                parent_volume: Some(req.source_volume.clone()),
                ephemeral_if_unmodified: req.ephemeral_if_unmodified,
                modified: false,
                updated_at: req.created_at,
                encryption: None,
            };
            st.heads.insert(req.new_volume.clone(), head.clone());
            Ok(head)
        })
    }

    fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.borrow_mut();
            if st.active_locks.contains_key(volume) {
                return Err(Errno::EBUSY);
            }
            st.heads.remove(volume).ok_or(Errno::ENOENT)?;
            st.snapshots.retain(|(v, _), _| v != volume);
            Ok(())
        })
    }

    fn delete_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let deleted = {
                let mut st = self.state.borrow_mut();
                let cur = st.heads.get(&lease.volume).cloned().ok_or(Errno::ENOENT)?;
                if cur.incarnation != lease.incarnation
                    || cur.fence != lease.fence
                    || cur.epoch != lease.epoch
                {
                    return Err(Errno::ESTALE);
                }
                if only_if_unmodified_ephemeral && (!cur.ephemeral_if_unmodified || cur.modified) {
                    false
                } else {
                    st.heads.remove(&lease.volume);
                    st.snapshots.retain(|(v, _), _| v != &lease.volume);
                    true
                }
            };
            drop(lease);
            Ok(deleted)
        })
    }

    fn reformat_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        new_head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let next = {
                let mut st = self.state.borrow_mut();
                let cur = st.heads.get(&lease.volume).cloned().ok_or(Errno::ENOENT)?;
                for (d, b) in initial_nodes {
                    st.nodes.insert(*d, b.clone());
                }
                let updated = VolumeHead {
                    incarnation: cur.incarnation + 1,
                    fence: 1,
                    epoch: 0,
                    ..new_head.clone()
                };
                st.heads.insert(lease.volume.clone(), updated.clone());
                st.snapshots.retain(|(v, _), _| v != &lease.volume);
                updated
            };
            drop(lease);
            Ok(next)
        })
    }

    fn acquire_gc_lock(&self, _exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async { Ok(Box::new(TestGcGuard) as Box<dyn GcLockGuard>) })
    }

    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async move {
            let st = self.state.borrow();
            Ok(st
                .heads
                .values()
                .map(|h| GcRoot {
                    volume: h.volume.clone(),
                    root: h.root,
                    pinned_until: None,
                })
                .collect())
        })
    }

    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move { Ok(self.state.borrow().packs.keys().cloned().collect()) })
    }

    fn prune_abandoned_ephemeral_forks(
        &self,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'_, usize> {
        Box::pin(async { Ok(0) })
    }

    fn sweep_metadata<'a>(
        &'a self,
        _keep_nodes: &'a HashSet<Digest>,
        _keep_packs: &'a HashSet<PackId>,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[derive(Clone, Default)]
struct TestPackStore {
    packs: Rc<RefCell<HashMap<PackId, Vec<u8>>>>,
}

impl TestPackStore {
    fn new() -> Self {
        Self::default()
    }
}

impl PackStore for TestPackStore {
    fn write_pack<'a>(&'a self, pack_id: &'a PackId, bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async move {
            let trailer = decode_pack_trailer(bytes)?;
            self.packs
                .borrow_mut()
                .insert(pack_id.clone(), bytes.to_vec());
            Ok(PackMeta {
                pack_id: pack_id.clone(),
                size: bytes.len() as u32,
                entry_count: trailer.entries.len() as u32,
                created_at: Timespec { sec: 0, nsec: 0 },
            })
        })
    }

    fn read_pack_range<'a>(
        &'a self,
        pack_id: &'a PackId,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let map = self.packs.borrow();
            let bytes = map.get(pack_id).ok_or(Errno::ENOENT)?;
            let start = offset as usize;
            let end = start.checked_add(len as usize).ok_or(Errno::EINVAL)?;
            if end > bytes.len() {
                return Err(Errno::EIO);
            }
            Ok(bytes[start..end].to_vec())
        })
    }

    fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let map = self.packs.borrow();
            let bytes = map.get(pack_id).ok_or(Errno::ENOENT)?;
            decode_pack_trailer(bytes)
        })
    }

    fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move { Ok(self.packs.borrow().get(pack_id).map(|b| b.len() as u64)) })
    }

    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move { Ok(self.packs.borrow().keys().cloned().collect()) })
    }

    fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.packs.borrow_mut().remove(pack_id);
            Ok(())
        })
    }
}

// -----------------------------------------------------------------------------
// Synthetic Release v2 image builders
// -----------------------------------------------------------------------------

fn add_file(
    entries: &mut Vec<Entry>,
    blobs: &mut HashMap<String, Vec<u8>>,
    path: &str,
    uid: u32,
    gid: u32,
    mode: u16,
    bytes: &[u8],
) {
    let sha = digest(bytes);
    let chunks = chunk_digests(bytes, CHUNK_SIZE_DEFAULT).unwrap();
    blobs.insert(sha.clone(), bytes.to_vec());
    entries.push(Entry {
        path: path.to_string(),
        uid,
        gid,
        mode,
        node: Node::File {
            sha384: sha,
            size: bytes.len() as u64,
            chunk_size: CHUNK_SIZE_DEFAULT,
            chunks,
        },
    });
}

fn add_dir(entries: &mut Vec<Entry>, path: &str, uid: u32, gid: u32, mode: u16) {
    entries.push(Entry {
        path: path.to_string(),
        uid,
        gid,
        mode,
        node: Node::Directory,
    });
}

fn add_symlink(entries: &mut Vec<Entry>, path: &str, target: &str) {
    entries.push(Entry {
        path: path.to_string(),
        uid: 0,
        gid: 0,
        mode: 0o777,
        node: Node::Symlink {
            target: target.to_string(),
        },
    });
}

async fn cowfs_put_file<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &cowfs::CowFs<H, P>,
    path: &str,
    bytes: &[u8],
    mode: u16,
) -> vfs::Result<()> {
    let root_cred = vfs::Cred::root();
    let trimmed = path.trim_start_matches('/');
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    assert!(!parts.is_empty(), "empty path in cowfs_put_file");
    let mut cur = fs.root();
    for dir in &parts[..parts.len() - 1] {
        cur = match fs.lookup(&root_cred, &cur, dir).await {
            Ok(e) => e.handle,
            Err(Errno::ENOENT) => fs.mkdir(&root_cred, &cur, dir, 0o755).await?.handle,
            Err(e) => return Err(e),
        };
    }
    let leaf = parts[parts.len() - 1];
    let _ = fs.unlink(&root_cred, &cur, leaf).await;
    let mut opts = abi::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let (created, open) = fs.create(&root_cred, &cur, leaf, mode, &opts).await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let w = fs
            .write_at(&open, &bytes[off as usize..], abi::fs::WriteAt::Offset(off))
            .await?;
        if w.len == 0 {
            let _ = fs.release(&open).await;
            return Err(Errno::EIO);
        }
        off += w.len as u64;
    }
    fs.release(&open).await?;
    fs.setattr(
        &root_cred,
        &created.handle,
        &abi::fs::SetAttr {
            mode: Some(mode),
            uid: Some(0),
            gid: Some(0),
            ..abi::fs::SetAttr::default()
        },
    )
    .await?;
    Ok(())
}

fn finalize_image(kind: Kind, name: &str, mut entries: Vec<Entry>) -> Image {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let img = Image {
        format: "os.image".to_string(),
        version: image::IMAGE_VERSION,
        abi: image::ABI,
        level: image::LEVEL,
        kind,
        name: name.to_string(),
        revision: "test-rev-1".to_string(),
        features: Vec::new(),
        provenance: BTreeMap::new(),
        entries,
    };
    img.validate().expect("synthetic release image valid");
    img
}

fn synthetic_release() -> (ReleaseImages, MemoryBlobStore) {
    let mut blob_map = HashMap::new();

    // 1. Stage 1 `Kind::Initramfs`
    let mut initramfs_entries = Vec::new();
    for d in [
        "/", "/dev", "/etc", "/proc", "/run", "/sysroot", "/tmp", "/usr", "/usr/bin", "/usr/lib",
    ] {
        add_dir(
            &mut initramfs_entries,
            d,
            0,
            0,
            if d == "/tmp" { 0o1777 } else { 0o755 },
        );
    }
    add_symlink(&mut initramfs_entries, "/bin", "usr/bin");
    add_symlink(&mut initramfs_entries, "/sbin", "usr/bin");
    add_symlink(&mut initramfs_entries, "/lib", "usr/lib");
    add_symlink(&mut initramfs_entries, "/lib64", "usr/lib");
    add_file(
        &mut initramfs_entries,
        &mut blob_map,
        "/init",
        0,
        0,
        0o755,
        WASM_STUB,
    );
    add_file(
        &mut initramfs_entries,
        &mut blob_map,
        "/usr/bin/utilities",
        0,
        0,
        0o755,
        WASM_STUB,
    );
    add_file(
        &mut initramfs_entries,
        &mut blob_map,
        "/usr/bin/dash",
        0,
        0,
        0o755,
        WASM_STUB,
    );
    add_symlink(&mut initramfs_entries, "/usr/bin/mount", "utilities");
    add_symlink(&mut initramfs_entries, "/usr/bin/switch_root", "utilities");
    add_symlink(&mut initramfs_entries, "/usr/bin/cowfsck", "utilities");
    add_symlink(&mut initramfs_entries, "/usr/bin/sh", "dash");
    let initramfs = finalize_image(Kind::Initramfs, "initramfs", initramfs_entries);

    // 2. `Kind::RootTemplate` (Phase 4 root-only bootstrap: passwordless root, no pre-created `user:1000`!)
    let mut tpl_entries = Vec::new();
    for (d, uid, gid, mode) in [
        ("/", 0, 0, 0o755),
        ("/boot", 0, 0, 0o755),
        ("/dev", 0, 0, 0o755),
        ("/etc", 0, 0, 0o755),
        ("/home", 0, 0, 0o755),
        ("/mnt", 0, 0, 0o755),
        ("/mnt/local", 0, 0, 0o755),
        ("/mnt/shared", 0, 0, 0o755),
        ("/opt", 0, 0, 0o755),
        ("/proc", 0, 0, 0o755),
        ("/root", 0, 0, 0o700),
        ("/run", 0, 0, 0o755),
        ("/sys", 0, 0, 0o555),
        ("/tmp", 0, 0, 0o1777),
        ("/usr", 0, 0, 0o755),
        ("/var", 0, 0, 0o755),
        ("/var/log", 0, 0, 0o755),
        ("/var/tmp", 0, 0, 0o1777),
    ] {
        add_dir(&mut tpl_entries, d, uid, gid, mode);
    }
    add_file(
        &mut tpl_entries,
        &mut blob_map,
        "/etc/passwd",
        0,
        0,
        0o644,
        b"root:x:0:0:root:/root:/bin/sh\nexportd:x:998:998:exportd:/nonexistent:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
    );
    add_file(
        &mut tpl_entries,
        &mut blob_map,
        "/etc/group",
        0,
        0,
        0o644,
        b"root:x:0:\nwheel:x:10:root\nexportd:x:998:\nnogroup:x:65534:\n",
    );
    add_file(
        &mut tpl_entries,
        &mut blob_map,
        "/etc/shadow",
        0,
        0,
        0o600,
        b"root::0:0:99999:7:::\nexportd:*:0:0:99999:7:::\nnobody:*:0:0:99999:7:::\n",
    );
    add_file(
        &mut tpl_entries,
        &mut blob_map,
        "/etc/sudoers",
        0,
        0,
        0o440,
        b"root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n",
    );
    let root_template = finalize_image(Kind::RootTemplate, "root-template", tpl_entries);

    // 3. Stage 2 `Kind::Base`
    let mut base_entries = Vec::new();
    for d in ["/", "/usr", "/usr/bin", "/usr/lib", "/sys"] {
        add_dir(&mut base_entries, d, 0, 0, 0o755);
    }
    add_symlink(&mut base_entries, "/bin", "usr/bin");
    add_symlink(&mut base_entries, "/sbin", "usr/bin");
    add_symlink(&mut base_entries, "/lib", "usr/lib");
    add_symlink(&mut base_entries, "/lib64", "usr/lib");
    add_file(
        &mut base_entries,
        &mut blob_map,
        "/usr/bin/init",
        0,
        0,
        0o755,
        WASM_STUB,
    );
    add_file(
        &mut base_entries,
        &mut blob_map,
        "/usr/bin/supervise",
        0,
        0,
        0o755,
        WASM_STUB,
    );
    add_file(
        &mut base_entries,
        &mut blob_map,
        "/usr/bin/dash",
        0,
        0,
        0o755,
        WASM_STUB,
    );
    add_symlink(&mut base_entries, "/usr/bin/sh", "dash");
    let base = finalize_image(Kind::Base, "base", base_entries);

    let mut store = MemoryBlobStore::default();
    for (id, bytes) in blob_map {
        store.insert(id, bytes);
    }
    let initramfs_raw = serde_json::to_vec(&initramfs).unwrap();
    (
        ReleaseImages {
            initramfs,
            initramfs_raw: Some(initramfs_raw),
            root_template,
            base,
            extensions: Vec::new(),
            trust: None,
            kernel_descriptor_raw: None,
            kernel_signature_raw: None,
            initramfs_descriptor_raw: None,
            initramfs_signature_raw: None,
            release_binding: None,
            allow_unsigned_kernel: true,
        },
        store,
    )
}

fn fixed_clock(sec: u64) -> (Rc<Cell<u64>>, Rc<dyn Fn() -> Timespec>) {
    let cell = Rc::new(Cell::new(sec));
    let c = Rc::clone(&cell);
    let clk: Rc<dyn Fn() -> Timespec> = Rc::new(move || Timespec {
        sec: c.get(),
        nsec: 0,
    });
    (cell, clk)
}

// -----------------------------------------------------------------------------
// B-02..08 Integration Tests
// -----------------------------------------------------------------------------

#[test]
fn b02_first_boot_seeds_root_template_and_persists_across_cold_reboot() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_000_000);

    // 1. First boot (`volume_uuid: None`): provisions volume + atomically seeds RootTemplate.
    let mut boot1 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-1",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-primary-0001".to_string(),
    ))
    .unwrap()
    .unwrap();

    assert_eq!(boot1.stage(), BootStage::Stage2);
    let root_info = boot1.mounted_root().unwrap().clone();
    assert_eq!(root_info.volume_uuid, "vol-primary-0001");
    assert!(root_info.first_boot_seeded);
    assert!(root_info.base_epoch >= 1);

    // Exact account file modes (`shadow` 0600, `sudoers` 0440, `/root` 0700) and NO pre-seeded `/home/user`.
    let shadow_st = vfs::now_or_never(boot1.stat("/etc/shadow", false))
        .unwrap()
        .unwrap();
    assert_eq!(shadow_st.mode & 0o7777, 0o600);
    assert_eq!((shadow_st.uid, shadow_st.gid), (0, 0));

    // Phase 4 (#135): Clean root-only bootstrap spawns separate non-PID-1 console login process (`uid 0`, `root`)
    // on a local PTY (`/dev/pts/0`), NOT PID 1, and enforces strict RO `/`, `/usr`, `/opt`, and `/etc` (`EROFS`)!
    let console_proc = boot1
        .console_proc_snapshot()
        .expect("Stage 2 must spawn separate non-PID-1 console login process");
    assert_ne!(console_proc.pid, 1);
    assert_eq!(console_proc.ppid, 1);
    assert_eq!(console_proc.uid, 0);
    assert_eq!(console_proc.gid, 0);
    assert_eq!(console_proc.user, "root");
    assert_eq!(console_proc.tty.as_deref(), Some("/dev/pts/0"));
    assert_eq!(
        vfs::now_or_never(boot1.stat("/home/user", false)).unwrap(),
        Err(Errno::ENOENT)
    );
    // Strict Amutable RO layout: direct writes to `/`, `/usr`, `/opt`, and `/etc` MUST fail `EROFS`!
    for ro_target in ["/ro-probe", "/usr/ro-probe", "/opt/ro-probe", "/etc/motd"] {
        assert_eq!(
            vfs::now_or_never(boot1.write_file(ro_target, b"denied\n", 0o644)).unwrap(),
            Err(Errno::EROFS),
            "expected EROFS writing to {ro_target}"
        );
    }

    // Unified `os-release` present at BOTH `/etc/os-release` and `/usr/lib/os-release` (baked in root).
    let etc_os_rel = String::from_utf8(
        vfs::now_or_never(boot1.read_file("/etc/os-release"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(etc_os_rel.contains("ID=\"os\""), "os-release: {etc_os_rel}");
    assert!(etc_os_rel.contains("VERSION_ID=\"3\""), "os-release: {etc_os_rel}");

    let sudoers_st = vfs::now_or_never(boot1.stat("/etc/sudoers", false))
        .unwrap()
        .unwrap();
    assert_eq!(sudoers_st.mode & 0o7777, 0o440);
    assert_eq!((sudoers_st.uid, sudoers_st.gid), (0, 0));
    let sudoers_body = String::from_utf8(
        vfs::now_or_never(boot1.read_file_sudo("/etc/sudoers"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(sudoers_body.contains("%wheel ALL=(ALL:ALL) NOPASSWD: ALL"));

    let root_home_st = vfs::now_or_never(boot1.stat("/root", false))
        .unwrap()
        .unwrap();
    assert_eq!(root_home_st.mode & 0o7777, 0o700);

    // `statfs("/") == OS_COWFS_MAGIC`; `/proc/mounts` shows `/` = cowfs ro,nodev, `/usr` = image ro,nodev,
    // `/etc` = overlay ro, `/var` & `/home` & `/root` = cowfs rw, `/tmp` = tmpfs.
    let sf_root = vfs::now_or_never(boot1.statfs("/")).unwrap().unwrap();
    assert_eq!(sf_root.f_type, fs_magic::OS_COWFS_MAGIC);

    let mounts = String::from_utf8(
        vfs::now_or_never(boot1.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(mounts.contains(" / cowfs ro,nodev"), "mounts: {mounts}");
    assert!(mounts.contains(" /usr image ro,nodev"), "mounts: {mounts}");
    assert!(mounts.contains(" /etc overlay ro,"), "mounts: {mounts}");
    assert!(mounts.contains(" /var cowfs rw,"), "mounts: {mounts}");
    assert!(mounts.contains(" /home cowfs rw,"), "mounts: {mounts}");
    assert!(mounts.contains(" /root cowfs rw,"), "mounts: {mounts}");
    assert!(mounts.contains(" /tmp tmpfs "), "mounts: {mounts}");
    assert!(mounts.contains(" /proc proc "), "mounts: {mounts}");
    assert!(mounts.contains(" /dev devtmpfs "), "mounts: {mounts}");
    assert!(mounts.contains(" /dev/pts devpts "), "mounts: {mounts}");
    assert!(mounts.contains(" /run tmpfs "), "mounts: {mounts}");

    // Zero remote devices seeded in `/dev`.
    let dev_entries = vfs::now_or_never(boot1.readdir("/dev")).unwrap().unwrap();
    for remote in ["archive", "media", "snd"] {
        assert!(
            !dev_entries.iter().any(|e| e == remote),
            "/dev must not seed remote device {remote}"
        );
    }
    assert!(dev_entries.iter().any(|e| e == "vd0"));
    assert!(dev_entries.iter().any(|e| e == "null"));

    // Write persistent state to RW `/var`, `/home`, and `/root`, sync, and cleanly shut down.
    vfs::now_or_never(boot1.write_file("/var/lib/state.txt", b"welcome offline\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot1.write_file("/home/notes.txt", b"persisted note\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot1.write_file("/root/bootstrap.conf", b"root-ok\n", 0o600))
        .unwrap()
        .unwrap();
    let synced_head = vfs::now_or_never(boot1.sync_fs()).unwrap().unwrap();
    assert!(synced_head.epoch > root_info.base_epoch);
    let close_res = vfs::now_or_never(boot1.close_clean_with_prune())
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(close_res.retained);
    assert!(!close_res.pruned);
    drop(boot1);

    // 2. Cold reboot with persisted `BootProfile` pointing to `vol-primary-0001`.
    let reboot_profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-primary-0001".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        },
        default_user: "root".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };
    let mut boot2 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-2",
        reboot_profile,
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("reboot must not format a new volume"),
    ))
    .unwrap()
    .unwrap();

    assert_eq!(boot2.stage(), BootStage::Stage2);
    assert!(!boot2.mounted_root().unwrap().first_boot_seeded);
    assert_eq!(
        vfs::now_or_never(boot2.read_file("/var/lib/state.txt"))
            .unwrap()
            .unwrap(),
        b"welcome offline\n"
    );
    assert_eq!(
        vfs::now_or_never(boot2.read_file("/home/notes.txt"))
            .unwrap()
            .unwrap(),
        b"persisted note\n"
    );
    assert_eq!(
        vfs::now_or_never(boot2.read_file("/root/bootstrap.conf"))
            .unwrap()
            .unwrap(),
        b"root-ok\n"
    );
    let _ = vfs::now_or_never(boot2.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn b03_switch_root_preserves_pid1_reclaims_stage1_tmpfs_and_detaches_stage1_usr() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (clock_sec, clk) = fixed_clock(1_735_001_000);

    let mut boot = vfs::now_or_never(TwoStageBoot::boot_stage1(
        "inst-b03",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        Rc::clone(&clk),
    ))
    .unwrap()
    .unwrap();

    let pid1_before = boot.pid1_snapshot();
    assert_eq!(pid1_before.pid, 1);
    assert_eq!(pid1_before.path, "/init");
    assert_eq!(pid1_before.started, 1_735_001_000);

    vfs::now_or_never(boot.write_file("/initramfs_marker", b"ephemeral-stage1", 0o644))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(boot.statfs("/")).unwrap().unwrap().f_type,
        fs_magic::TMPFS_MAGIC
    );

    // Advance wall clock by 5 seconds BEFORE switch_root to prove PID 1 `started` stays original boot_ns!
    clock_sec.set(1_735_001_005);

    let stage = vfs::now_or_never(boot.prepare_cowfs_root(|| "vol-b03".to_string()))
        .unwrap()
        .unwrap();
    assert_eq!(stage, BootStage::Stage1);

    let args = vec![DEFAULT_STAGE2_INIT.to_string()];
    vfs::now_or_never(boot.switch_root(1, "/sysroot", DEFAULT_STAGE2_INIT, &args))
        .unwrap()
        .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);

    // 1. PID 1 preserved verbatim (`pid == 1`, exact original `started` and `started_ticks`).
    let pid1_after = boot.pid1_snapshot();
    assert_eq!(pid1_after.pid, 1);
    assert_eq!(pid1_after.path, DEFAULT_STAGE2_INIT);
    assert_eq!(pid1_after.started, pid1_before.started);
    assert_eq!(pid1_after.started_ticks, pid1_before.started_ticks);

    // 2. Stage 1 `/initramfs_marker` is completely unreachable & Stage 1 tmpfs was unlinked and dropped.
    assert_eq!(
        vfs::now_or_never(boot.stat("/initramfs_marker", false)).unwrap(),
        Err(Errno::ENOENT)
    );
    assert!(boot.stage1_reclaimed_entries() > 0);
    assert!(
        boot.stage1_tmpfs_dropped(),
        "Stage 1 tmpfs must have zero remaining refs"
    );

    // 3. `/run/os/boot-profile.json` and `/run/os/root` survived `MS_MOVE /run -> /sysroot/run`!
    let moved_profile = vfs::now_or_never(boot.read_file(BOOT_PROFILE_PATH))
        .unwrap()
        .unwrap();
    let parsed_profile: BootProfile = serde_json::from_slice(&moved_profile).unwrap();
    assert_eq!(
        parsed_profile.root,
        RootSpec::CowFs {
            volume_uuid: Some("vol-b03".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        }
    );
    let moved_root = vfs::now_or_never(boot.read_file(MOUNTED_ROOT_INFO_PATH))
        .unwrap()
        .unwrap();
    let parsed_root: MountedRootInfo = serde_json::from_slice(&moved_root).unwrap();
    assert_eq!(parsed_root.fstype, "cowfs");
    assert_eq!(parsed_root.volume_uuid, "vol-b03");

    // 4. `/proc/self/mountinfo` has no leftover Stage 1 `initramfs-usr` mount!
    let mountinfo = String::from_utf8(
        vfs::now_or_never(boot.read_file("/proc/self/mountinfo"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        !mountinfo.contains("initramfs-usr"),
        "Stage 1 /usr leaked: {mountinfo}"
    );
    // 4b. Unified Linux pseudo-filesystems (`/sys`, `/sys/fs/cgroup`, `/sys/kernel/security`,
    //     `/sys/kernel/debug`, `/dev/mqueue`, `/proc/filesystems`) survived `switch_root` intact!
    assert!(mountinfo.contains(" /sys "), "missing /sys: {mountinfo}");
    assert!(
        mountinfo.contains(" /sys/fs/cgroup "),
        "missing /sys/fs/cgroup: {mountinfo}"
    );
    assert!(
        mountinfo.contains(" /sys/kernel/security "),
        "missing /sys/kernel/security: {mountinfo}"
    );
    assert!(
        mountinfo.contains(" /sys/kernel/debug "),
        "missing /sys/kernel/debug: {mountinfo}"
    );
    assert!(
        mountinfo.contains(" /dev/mqueue "),
        "missing /dev/mqueue: {mountinfo}"
    );
    let filesystems = String::from_utf8(
        vfs::now_or_never(boot.read_file("/proc/filesystems"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        filesystems.contains("nodev\tsysfs\n")
            && filesystems.contains("nodev\tcgroup2\n")
            && filesystems.contains("nodev\tpipefs\n")
            && filesystems.contains("nodev\tsockfs\n"),
        "unexpected /proc/filesystems: {filesystems}"
    );
    assert!(mountinfo.contains(" / ") && mountinfo.contains(" - cowfs "));
    assert!(mountinfo.contains(" /usr ") && mountinfo.contains(" - image usr"));

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn b04_and_b05_fork_on_busy_prunes_unmodified_and_retains_modified_isolated_fork() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_002_000);

    // Tab 1 boots primary volume and writes `/home/tab1.txt`.
    let mut tab1 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "tab-1",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-shared-main".to_string(),
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(tab1.write_file("/home/tab1.txt", b"from-tab-1\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(tab1.sync_fs()).unwrap().unwrap();

    let tab2_profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-shared-main".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        },
        default_user: "root".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };

    // B-04: Tab 2 opens while Tab 1 holds the writer lock -> O(1) persistent fork (`ephemeral_if_unmodified = true`).
    let mut tab2_ro_session = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "tab-2-unmod",
        tab2_profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("existing volume must fork rather than format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(tab2_ro_session.stage(), BootStage::Stage2);
    let fork1_info = tab2_ro_session.mounted_root().unwrap().clone();
    assert_ne!(fork1_info.volume_uuid, "vol-shared-main");
    assert_eq!(fork1_info.forked_from.as_deref(), Some("vol-shared-main"));
    assert!(fork1_info.ephemeral_if_unmodified);
    assert!(!tab2_ro_session.banners().is_empty());
    assert_eq!(
        vfs::now_or_never(tab2_ro_session.read_file("/home/tab1.txt"))
            .unwrap()
            .unwrap(),
        b"from-tab-1\n"
    );

    // Clean exit WITHOUT any writes -> fork MUST be pruned automatically!
    let prune_outcome = vfs::now_or_never(tab2_ro_session.close_clean_with_prune())
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        prune_outcome.pruned,
        "unmodified fork must be pruned: {prune_outcome:?}"
    );
    assert!(!prune_outcome.retained);
    assert_eq!(
        vfs::now_or_never(head.read_head(&VolumeId(fork1_info.volume_uuid.clone()))).unwrap(),
        Err(Errno::ENOENT)
    );

    // B-05: Tab 2 opens again on fork, writes `/home/fork-only.txt`, syncs, and exits cleanly -> RETAINED!
    let mut tab2_rw_session = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "tab-2-mod",
        tab2_profile,
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("existing volume must fork rather than format"),
    ))
    .unwrap()
    .unwrap();
    let fork2_uuid = tab2_rw_session.mounted_root().unwrap().volume_uuid.clone();
    vfs::now_or_never(tab2_rw_session.write_file(
        "/home/fork-only.txt",
        b"isolated-fork-write\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(tab2_rw_session.sync_fs())
        .unwrap()
        .unwrap();

    // Primary Tab 1 MUST NOT see Tab 2's fork write!
    assert_eq!(
        vfs::now_or_never(tab1.stat("/home/fork-only.txt", false)).unwrap(),
        Err(Errno::ENOENT)
    );

    let retain_outcome = vfs::now_or_never(tab2_rw_session.close_clean_with_prune())
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        retain_outcome.retained,
        "modified fork must be retained: {retain_outcome:?}"
    );
    assert!(!retain_outcome.pruned);

    // Rebooting directly into the retained fork sees `/home/fork-only.txt`!
    let mut tab3_reopen_fork = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "tab-3-fork",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some(fork2_uuid),
                writer_mode: BootWriterMode::Exclusive,
            },
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("fork must exist"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(tab3_reopen_fork.read_file("/home/fork-only.txt"))
            .unwrap()
            .unwrap(),
        b"isolated-fork-write\n"
    );

    let _ = vfs::now_or_never(tab3_reopen_fork.close_clean_with_prune())
        .unwrap()
        .unwrap();
    let _ = vfs::now_or_never(tab1.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn b06_incompatible_format_version_fails_eprotonosupport_and_never_wipes_user_data() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_003_000);

    // 1. Seed a real volume with precious user data.
    let mut boot1 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-b06-seed",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-precious".to_string(),
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot1.write_file("/home/precious.txt", b"do-not-wipe\n", 0o644))
        .unwrap()
        .unwrap();
    let head_before = vfs::now_or_never(boot1.sync_fs()).unwrap().unwrap();
    let _ = vfs::now_or_never(boot1.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot1);

    // 2. Bump store format version to incompatible `99`.
    head.set_format_version(Some(99));

    let profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-precious".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        },
        default_user: "root".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };

    // 3. Boot -> MUST enter Stage1Recovery with `IncompatibleFormat { found_version: Some(99) }`
    //    and MUST NOT format, wipe, or modify the volume head!
    let boot_bad = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-b06-bad",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must NEVER format on version mismatch"),
    ))
    .unwrap()
    .unwrap();

    assert_eq!(boot_bad.stage(), BootStage::Stage1Recovery);
    assert!(boot_bad.mounted_root().is_none());
    let rec = boot_bad.recovery().expect("recovery state must be set");
    assert_eq!(
        rec.reason,
        RecoveryReason::IncompatibleFormat {
            found_version: Some(99),
            expected_version: COWFS_FORMAT_VERSION,
        }
    );

    // Verify stored volume head is byte-for-byte untouched!
    let head_after_mismatch =
        vfs::now_or_never(head.read_head(&VolumeId("vol-precious".to_string())))
            .unwrap()
            .unwrap();
    assert_eq!(head_after_mismatch.root, head_before.root);
    assert_eq!(head_after_mismatch.epoch, head_before.epoch);

    // 4. Restore format version `1` -> user data still boots intact!
    head.set_format_version(Some(COWFS_FORMAT_VERSION));
    let mut boot_ok = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-b06-ok",
        profile,
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("existing volume must mount"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot_ok.stage(), BootStage::Stage2);
    assert_eq!(
        vfs::now_or_never(boot_ok.read_file("/home/precious.txt"))
            .unwrap()
            .unwrap(),
        b"do-not-wipe\n"
    );
    let _ = vfs::now_or_never(boot_ok.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn b07_corrupt_cowfsck_enters_recovery_with_rollback_and_exclusive_busy_fails_ebusy() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_004_000);

    // 1. Seed volume, write baseline file, snapshot `"good"`, then write another file into a new pack.
    let mut boot1 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-b07-seed",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-b07".to_string(),
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot1.write_file("/home/good.txt", b"safe-snapshot-data\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot1.sync_fs()).unwrap().unwrap();
    vfs::now_or_never(boot1.create_snapshot("good"))
        .unwrap()
        .unwrap();

    // Test Exclusive `EBUSY` while `boot1` still holds the writer lock!
    let exclusive_profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-b07".to_string()),
            writer_mode: BootWriterMode::Exclusive,
        },
        default_user: "root".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };
    let mut boot_busy = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-b07-busy",
        exclusive_profile,
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot_busy.stage(), BootStage::Stage1Recovery);
    assert_eq!(
        boot_busy.recovery().unwrap().reason,
        RecoveryReason::VolumeBusy {
            volume_uuid: "vol-b07".to_string()
        }
    );
    // Recovery action `fork_from_recovery` recovers into Stage 2 on a fork!
    let recovered_stage = vfs::now_or_never(boot_busy.fork_from_recovery())
        .unwrap()
        .unwrap();
    assert_eq!(recovered_stage, BootStage::Stage2);
    assert_eq!(
        boot_busy.mounted_root().unwrap().forked_from.as_deref(),
        Some("vol-b07")
    );
    let _ = vfs::now_or_never(boot_busy.close_clean_with_prune())
        .unwrap()
        .unwrap();

    // Now write post-snapshot data and corrupt the head's root node in `head_store`!
    vfs::now_or_never(boot1.write_file("/home/later.txt", b"after-snap\n", 0o644))
        .unwrap()
        .unwrap();
    let corrupted_head = vfs::now_or_never(boot1.sync_fs()).unwrap().unwrap();
    let _ = vfs::now_or_never(boot1.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot1);

    // Corrupt a byte in the current root B+tree node (snapshot `"good"` points to its own intact root!).
    assert!(head.corrupt_node_byte(&corrupted_head.root, 0));

    let mut boot_corrupt = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-b07-corrupt",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-b07".to_string()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not format corrupt volume"),
    ))
    .unwrap()
    .unwrap();

    assert_eq!(boot_corrupt.stage(), BootStage::Stage1Recovery);
    assert!(boot_corrupt.mounted_root().is_none());
    let rec = boot_corrupt.recovery().unwrap();
    match &rec.reason {
        RecoveryReason::CorruptVolume { snapshots, .. } => {
            assert!(
                snapshots.contains(&"good".to_string()),
                "snapshots: {snapshots:?}"
            );
        }
        other => panic!("expected CorruptVolume recovery, got {other:?}"),
    }
    // `/run/os/cowfsck.json` was written in Stage 1 tmpfs `/run`!
    assert!(
        vfs::now_or_never(boot_corrupt.stat(COWFSCK_REPORT_PATH, false))
            .unwrap()
            .is_ok()
    );

    // Roll back to snapshot `"good"` -> mounts cleanly and reaches Stage 2!
    let rb_stage = vfs::now_or_never(
        boot_corrupt.rollback_to_snapshot("good", || "vol-b07-rolled".to_string()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(rb_stage, BootStage::Stage2);
    assert_eq!(
        boot_corrupt.mounted_root().unwrap().volume_uuid,
        "vol-b07-rolled"
    );
    assert_eq!(
        vfs::now_or_never(boot_corrupt.read_file("/home/good.txt"))
            .unwrap()
            .unwrap(),
        b"safe-snapshot-data\n"
    );
    assert_eq!(
        vfs::now_or_never(boot_corrupt.stat("/home/later.txt", false)).unwrap(),
        Err(Errno::ENOENT)
    );
    let _ = vfs::now_or_never(boot_corrupt.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn b08_switch_root_refuses_misuse_before_moving_mounts_and_respects_st_dev() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_005_000);

    let mut boot = vfs::now_or_never(TwoStageBoot::boot_stage1(
        "inst-b08",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot.prepare_cowfs_root(|| "vol-b08".to_string()))
        .unwrap()
        .unwrap();

    // 1. Non-PID-1 caller -> EPERM!
    assert_eq!(
        vfs::now_or_never(boot.switch_root(42, "/sysroot", DEFAULT_STAGE2_INIT, &[])).unwrap(),
        Err(Errno::EPERM)
    );

    // 2. Non-mountpoint target (same `st_dev` as `/`) -> EINVAL!
    vfs::now_or_never(boot.mkdir("/not_a_mount", 0o755))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(boot.switch_root(1, "/not_a_mount", DEFAULT_STAGE2_INIT, &[])).unwrap(),
        Err(Errno::EINVAL)
    );

    // 3. Missing `<newroot><init>` -> ENOENT BEFORE moving `/proc`, `/dev`, `/run`!
    assert_eq!(
        vfs::now_or_never(boot.switch_root(1, "/sysroot", "/usr/bin/does-not-exist", &[])).unwrap(),
        Err(Errno::ENOENT)
    );
    // Verify `/proc`, `/dev`, `/run` are STILL mounted at Stage 1 locations!
    assert!(
        vfs::now_or_never(boot.read_file("/proc/mounts"))
            .unwrap()
            .is_ok()
    );
    assert!(
        vfs::now_or_never(boot.stat("/dev/null", false))
            .unwrap()
            .is_ok()
    );
    assert!(
        vfs::now_or_never(boot.stat(BOOT_PROFILE_PATH, false))
            .unwrap()
            .is_ok()
    );

    // 4. `/sysroot` is strictly RO (`EROFS`), and non-executable `<newroot><init>` (e.g. under RW `/sysroot/var`)
    //    -> EACCES BEFORE moving any mounts!
    assert_eq!(
        vfs::now_or_never(boot.write_file("/sysroot/nonexec_init", b"not-exec", 0o644)).unwrap(),
        Err(Errno::EROFS)
    );
    vfs::now_or_never(boot.write_file("/sysroot/var/nonexec_init", b"not-exec", 0o644))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(boot.switch_root(1, "/sysroot", "/var/nonexec_init", &[])).unwrap(),
        Err(Errno::EACCES)
    );
    assert!(
        vfs::now_or_never(boot.read_file("/proc/mounts"))
            .unwrap()
            .is_ok()
    );
    assert!(
        vfs::now_or_never(boot.stat(BOOT_PROFILE_PATH, false))
            .unwrap()
            .is_ok()
    );

    // 5. Complete valid `switch_root` -> Stage 2 (`/` is now `os-cowfs`, NOT `tmpfs`).
    let args = vec![DEFAULT_STAGE2_INIT.to_string()];
    vfs::now_or_never(boot.switch_root(1, "/sysroot", DEFAULT_STAGE2_INIT, &args))
        .unwrap()
        .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    // Verify `<newroot>` file `/var/nonexec_init` survived `st_dev`-bounded recursive unlink!
    assert_eq!(
        vfs::now_or_never(boot.read_file("/var/nonexec_init"))
            .unwrap()
            .unwrap(),
        b"not-exec"
    );

    // 6. Calling `switch_root` again when `/` is `os-cowfs` (not `tmpfs`) -> EINVAL!
    assert_eq!(
        vfs::now_or_never(boot.switch_root(1, "/sysroot", DEFAULT_STAGE2_INIT, &args)).unwrap(),
        Err(Errno::EINVAL)
    );

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn codex_24_and_32_ephemeral_snapshot_roots_and_missing_default_user_fail_closed() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_006_000);

    // 1. Codex #32: `RootSpec::Ephemeral` boots tmpfs root populated from `RootTemplate` with 0 CowFS volumes.
    let mut eph = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-eph",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::Ephemeral,
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("ephemeral root must not allocate a cowfs volume"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(eph.stage(), BootStage::Stage2);
    assert_eq!(eph.mounted_root().unwrap().fstype, "tmpfs");
    assert_eq!(
        vfs::now_or_never(eph.statfs("/")).unwrap().unwrap().f_type,
        fs_magic::TMPFS_MAGIC
    );
    assert_eq!(
        vfs::now_or_never(eph.write_file("/etc/motd", b"denied\n", 0o644)).unwrap(),
        Err(Errno::EROFS)
    );
    let _ = vfs::now_or_never(eph.close_clean_with_prune())
        .unwrap()
        .unwrap();

    // 2. Codex #32 & #16: Seed a volume, flush_for_suspend keeps root open & writable,
    //    take snapshot `"ro-snap"`, then boot `RootSpec::Snapshot` read-only!
    let mut base_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-snap-seed",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-snap-base".to_string(),
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(base_boot.write_file("/home/from-snap.txt", b"snap-ok\n", 0o644))
        .unwrap()
        .unwrap();
    // Codex #16: `flush_for_suspend` commits dirty writes WITHOUT closing the root!
    let flushed = vfs::now_or_never(base_boot.flush_for_suspend())
        .unwrap()
        .unwrap()
        .expect("dirty root must flush on suspend");
    assert!(flushed.epoch > 1);
    // Subsequent write MUST still succeed (NOT EBADF)!
    vfs::now_or_never(base_boot.write_file("/home/after-suspend.txt", b"still-open\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(base_boot.sync_fs()).unwrap().unwrap();
    vfs::now_or_never(base_boot.create_snapshot("ro-snap"))
        .unwrap()
        .unwrap();
    let _ = vfs::now_or_never(base_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(base_boot);

    // Codex #24: Requesting a non-existent `default_user` ("missinguser") MUST enter
    // `Stage1Recovery(AccountResolutionFailed)` instead of synthesizing UID 1000 `wheel`!
    let missing_user_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-missing-user",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-snap-base".to_string()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: "missinguser".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(missing_user_boot.stage(), BootStage::Stage1Recovery);
    match &missing_user_boot.recovery().unwrap().reason {
        RecoveryReason::AccountResolutionFailed { default_user, .. } => {
            assert_eq!(default_user, "missinguser");
        }
        other => panic!("expected AccountResolutionFailed, got {other:?}"),
    }

    // Booting `"ro-snap"` via `RootSpec::Snapshot` succeeds RO (`EROFS` on `/home` too)!
    let mut snap_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-ro-snap",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::Snapshot {
                volume_uuid: "vol-snap-base".to_string(),
                snapshot: "ro-snap".to_string(),
            },
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("snapshot root must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(snap_boot.stage(), BootStage::Stage2);
    assert_eq!(
        vfs::now_or_never(snap_boot.read_file("/home/from-snap.txt"))
            .unwrap()
            .unwrap(),
        b"snap-ok\n"
    );
    assert_eq!(
        vfs::now_or_never(snap_boot.write_file("/home/denied.txt", b"x", 0o644)).unwrap(),
        Err(Errno::EROFS)
    );
    let _ = vfs::now_or_never(snap_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn codex_32_rw_home_subvol_mounts_at_home_and_persists_separately() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_007_000);

    // 1. Phase 4 (#135): First boot creates `@home` automatically and mounts it RW (`nosuid,nodev`)
    //    at `/home` while `@` stays strictly RO!
    let mut boot1 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-subvol-1",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-rw-home".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot1.stage(), BootStage::Stage2);
    let mounts = String::from_utf8(
        vfs::now_or_never(boot1.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        mounts.contains("cowfs:vol-rw-home:@home /home cowfs rw"),
        "expected RW @home mounted at /home in /proc/mounts, got:\n{mounts}"
    );
    vfs::now_or_never(boot1.mkdir_sudo("/home/alice", 0o755))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot1.write_file_sudo(
        "/home/alice/from-at-home.txt",
        b"subvol-home-persisted\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot1.sync_fs()).unwrap().unwrap();
    let _ = vfs::now_or_never(boot1.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot1);

    // 2. Cold reboot confirms `@home` mounts RW and persists cleanly!
    let profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-rw-home".to_string()),
            writer_mode: BootWriterMode::Exclusive,
        },
        default_user: "root".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };
    let mut boot2 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-subvol-2",
        profile,
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must open existing volume"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot2.stage(), BootStage::Stage2);
    assert_eq!(
        vfs::now_or_never(boot2.read_file("/home/alice/from-at-home.txt"))
            .unwrap()
            .unwrap(),
        b"subvol-home-persisted\n"
    );
    let _ = vfs::now_or_never(boot2.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn boot_r3_p1_03_two_stage_boot_uses_independent_esp_bls_and_fails_closed_on_ro_oneshot() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_008_000);

    // 1. Seed primary volume and alternate self-contained volume with custom `/sbin/custom-init`.
    let mut primary = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-esp-primary",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-esp-primary".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(primary.stage(), BootStage::Stage2);
    // Independent ESP MUST be mounted at `/boot` on a distinct device from `/`.
    let root_st = vfs::now_or_never(primary.stat("/", false))
        .unwrap()
        .unwrap();
    let boot_st = vfs::now_or_never(primary.stat("/boot", false))
        .unwrap()
        .unwrap();
    assert_ne!(
        root_st.dev, boot_st.dev,
        "/boot must be mounted from independent ESP os-esp-boot-v1"
    );
    let mounts = String::from_utf8(
        vfs::now_or_never(primary.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        mounts.contains("cowfs:os-esp-boot-v1 /boot cowfs"),
        "expected independent ESP mounted at /boot in /proc/mounts, got:\n{mounts}"
    );
    let _ = vfs::now_or_never(primary.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(primary);

    // Seed an alternate self-contained volume with its own baked `/opt/custom-init` WASM binary
    // and `/etc/alt-marker` committed directly into its immutable root volume before re-stamping
    // `amutable-v1` (Phase 4 strict RO `/` + `/opt` + `/etc`).
    let mut alt = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-esp-alt",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-esp-alt".to_string(),
    ))
    .unwrap()
    .unwrap();
    {
        let alt_fs = alt.cowfs().expect("alt cowfs");
        vfs::now_or_never(cowfs_put_file(
            alt_fs,
            "/opt/custom-init",
            b"\0asm\x01\x00\x00\x00",
            0o755,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(
            alt_fs,
            "/etc/alt-marker",
            b"alt-root\n",
            0o644,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(stamp_amutable_root_layout(alt_fs))
            .unwrap()
            .unwrap();
    }
    vfs::now_or_never(alt.sync_fs()).unwrap().unwrap();
    // Write a custom BLS entry on the independent `/boot` ESP selecting `vol-esp-alt` RO,
    // `os.usr=none`, and `init=/opt/custom-init`, plus set `/boot/loader/oneshot`.
    let custom_entry = concat!(
        "title Alt Self-Contained Root\n",
        "version 2.0.0-os\n",
        "linux /boot/vmlinuz-os-wasm\n",
        "options root=cowfs:UUID=vol-esp-alt ro os.usr=none init=/opt/custom-init quiet\n",
    );
    vfs::now_or_never(alt.write_file_sudo(
        "/boot/loader/entries/alt-custom.conf",
        custom_entry.as_bytes(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(alt.write_file_sudo(
        "/boot/loader/oneshot",
        b"alt-custom.conf\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(alt.esp_cowfs().unwrap().commit_tx_group())
        .unwrap()
        .unwrap();

    // 2. While `alt` holds the exclusive ESP lock, a concurrent boot sees RO ESP and MUST FAIL
    //    CLOSED (`Stage1Recovery` with `EROFS`) instead of booting with an unconsumed oneshot!
    let ro_oneshot_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-ro-oneshot",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-esp-primary".to_string()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format on RO oneshot failure"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(ro_oneshot_boot.stage(), BootStage::Stage1Recovery);
    match &ro_oneshot_boot.recovery().unwrap().reason {
        RecoveryReason::IoError { errno, .. } => assert_eq!(errno, "EROFS"),
        other => panic!("expected IoError(EROFS) on RO oneshot consumption, got {other:?}"),
    }
    drop(ro_oneshot_boot);

    // Release the exclusive ESP lock from `alt`.
    let _ = vfs::now_or_never(alt.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(alt);

    // 3. Now rebooting with `BootProfile` still pointing at `vol-esp-primary` MUST honor the ESP
    //    oneshot entry `alt-custom.conf`: boots `vol-esp-alt` RO, skips `/usr` DDI (`os.usr=none`),
    //    execs `/opt/custom-init` as PID 1, and consumes `/boot/loader/oneshot`!
    let mut custom_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-custom-oneshot",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-esp-primary".to_string()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: "root".to_string(),
            generation: None,
            recovery: false,
            pending_provision: false,
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(custom_boot.stage(), BootStage::Stage2);
    assert_eq!(custom_boot.pid1_snapshot().path, "/opt/custom-init");
    assert_eq!(
        custom_boot.active_boot_entry().unwrap().entry_id,
        "alt-custom.conf"
    );
    assert!(custom_boot.active_boot_entry().unwrap().oneshot_used);
    assert_eq!(
        vfs::now_or_never(custom_boot.read_file("/etc/alt-marker"))
            .unwrap()
            .unwrap(),
        b"alt-root\n"
    );
    assert_eq!(
        vfs::now_or_never(custom_boot.write_file("/etc/ro-deny", b"x", 0o644)).unwrap(),
        Err(Errno::EROFS)
    );
    let custom_mounts = String::from_utf8(
        vfs::now_or_never(custom_boot.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        !custom_mounts.contains(" /usr image "),
        "os.usr=none must skip mounting Release v2 /usr DDI, got:\n{custom_mounts}"
    );
    assert_eq!(
        vfs::now_or_never(custom_boot.stat("/boot/loader/oneshot", false)).unwrap(),
        Err(Errno::ENOENT)
    );
    let _ = vfs::now_or_never(custom_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn b2_unsigned_boot_without_trust_fails_closed_into_recovery() {
    let (mut release, blobs) = synthetic_release();
    release.allow_unsigned_kernel = false;
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_000_000);

    let boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-unsigned-denied",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || "vol-unsigned-denied".to_string(),
    ))
    .unwrap()
    .unwrap();

    assert_eq!(boot.stage(), BootStage::Stage1Recovery);
    match &boot.status().recovery.as_ref().unwrap().reason {
        RecoveryReason::IoError { errno, .. } => assert_eq!(errno, "EACCES"),
        other => panic!("expected EACCES recovery without trust, got {other:?}"),
    }
}

const L3C_TEST_SLH_SK_HEX: &str = "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970ba60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b";

fn l3c_dual_trust(seed: &[u8; 32], min_release_seq: u64) -> (image::Trust, [u8; 128]) {
    let slh_sk = image::unhex::<128>(L3C_TEST_SLH_SK_HEX).unwrap();
    let pk = image::mldsa87_public_key_from_seed(seed);
    let slh_pk = image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
    let mut trust = image::Trust {
        epoch: 1,
        min_release_seq,
        ..image::Trust::default()
    };
    trust.add_release_key(&pk).unwrap();
    trust.add_release_slh_key(&slh_pk).unwrap();
    (trust, slh_sk)
}

#[test]
fn b2_signed_kernel_descriptor_enforces_c2_binding_and_rejects_unsigned_alt_entry() {
    let (mut release, blobs) = synthetic_release();
    let release_seed = [0x77u8; 32];
    let (trust, slh_sk) = l3c_dual_trust(&release_seed, 0);
    let kernel_wasm_sha = image::digest(b"signed-client-kernel-wasm-v4");
    let initramfs_raw = release.initramfs_raw.clone().unwrap();
    let initramfs_sha = image::digest(&initramfs_raw);
    let desc =
        abi::boot::default_kernel_descriptor_with_digests("4.0.0", &kernel_wasm_sha, &initramfs_sha);
    let kernel_raw = serde_json::to_vec(&desc).unwrap();
    let kernel_desc_sha = image::digest(&kernel_raw);
    let kernel_sig = serde_json::to_vec(
        &image::sign_dual_v4(
            image::SIGNING_DOMAIN_KERNEL_V4,
            &kernel_raw,
            &release_seed,
            &slh_sk,
        )
        .unwrap(),
    )
    .unwrap();
    let initramfs_desc = abi::boot::default_initramfs_descriptor_with_digest("4.0.0", &initramfs_sha);
    let initramfs_desc_raw = serde_json::to_vec(&initramfs_desc).unwrap();
    let initramfs_desc_sha = image::digest(&initramfs_desc_raw);
    let initramfs_sig = serde_json::to_vec(
        &image::sign_dual_v4(
            image::SIGNING_DOMAIN_KERNEL_V4,
            &initramfs_desc_raw,
            &release_seed,
            &slh_sk,
        )
        .unwrap(),
    )
    .unwrap();
    let release_json = serde_json::json!({
        "format": "os.release",
        "version": image::RELEASE_VERSION,
        "release_seq": 1,
        "initramfs": initramfs_sha,
        "kernel_descriptor_sha384": kernel_desc_sha,
        "initramfs_descriptor_sha384": initramfs_desc_sha,
        "loader": { "client_kernel_sha384": kernel_wasm_sha },
    });
    let release_bytes = serde_json::to_vec(&release_json).unwrap();
    let release_sig = serde_json::to_vec(
        &image::sign_dual_v4(
            image::SIGNING_DOMAIN_RELEASE_V4,
            &release_bytes,
            &release_seed,
            &slh_sk,
        )
        .unwrap(),
    )
    .unwrap();
    let binding = os_client_kernel::linux_boot::ReleaseKernelBinding::verify_authenticated_release(
        &release_bytes,
        &release_sig,
        &trust,
    )
    .unwrap();

    release.trust = Some(trust);
    release.kernel_descriptor_raw = Some(kernel_raw.clone());
    release.kernel_signature_raw = Some(kernel_sig.clone());
    release.initramfs_descriptor_raw = Some(initramfs_desc_raw);
    release.initramfs_signature_raw = Some(initramfs_sig);
    release.release_binding = Some(binding.clone());
    release.allow_unsigned_kernel = false;

    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_000_000);

    // 1. Valid signed descriptor + C2 release binding boots cleanly to Stage 2 and seeds .sig + initramfs digest.
    let mut boot1 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-signed-1",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-signed-0001".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot1.stage(), BootStage::Stage2);
    assert!(
        vfs::now_or_never(boot1.stat("/boot/vmlinuz-os-wasm.sig", false))
            .unwrap()
            .is_ok()
    );
    let initrd_bytes = vfs::now_or_never(boot1.read_file("/boot/initramfs-os.img"))
        .unwrap()
        .unwrap();
    let initrd_desc = abi::boot::parse_kernel_descriptor(&initrd_bytes).unwrap();
    assert_eq!(initrd_desc.sha384, initramfs_sha);
    assert_ne!(initrd_desc.sha384, abi::boot::EMPTY_SHA384);

    // 2. Stage an alternate BLS entry pointing at an UNSIGNED copy (no .sig!) + oneshot, reboot -> Stage1Recovery (EACCES).
    vfs::now_or_never(boot1.write_file_sudo("/boot/vmlinuz-unsigned", &kernel_raw, 0o644))
        .unwrap()
        .unwrap();
    let unsigned_entry =
        "title Unsigned Custom\nlinux /vmlinuz-unsigned\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=vol-signed-0001 rw\n";
    vfs::now_or_never(boot1.write_file_sudo(
        "/boot/loader/entries/os-unsigned.conf",
        unsigned_entry.as_bytes(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot1.write_file_sudo(
        "/boot/loader/oneshot",
        b"os-unsigned.conf\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot1.close_clean_with_prune())
        .unwrap()
        .unwrap();

    let profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-signed-0001".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        },
        ..BootProfile::default()
    };
    let rejected = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-signed-reject-unsigned",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(rejected.stage(), BootStage::Stage1Recovery);
    match &rejected.status().recovery.as_ref().unwrap().reason {
        RecoveryReason::IoError { errno, .. } => assert_eq!(errno, "EACCES"),
        other => panic!("expected EACCES for missing .sig, got {other:?}"),
    }

    // 3. Re-add matching .sig for the alternate kernel + boot -> Stage 2 succeeds on os-unsigned.conf!
    // (Wait: oneshot was NOT consumed when verification failed, so adding .sig directly allows the oneshot to boot.)
    {
        use vfs::Filesystem as _;
        let esp = vfs::now_or_never(os_client_kernel::linux_boot::open_or_create_esp(
            Rc::clone(&head),
            Rc::clone(&pack),
            Some("vol-signed-0001"),
            "3.0.0",
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        let cred = vfs::Cred::root();
        let mut opts = vfs::OpenOptions::new();
        opts.write(true).create(true);
        let (_, open) = vfs::now_or_never(esp.fs.create(
            &cred,
            &esp.fs.root(),
            "vmlinuz-unsigned.sig",
            0o644,
            &opts,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(esp.fs.write_at(&open, &kernel_sig, vfs::WriteAt::Offset(0)))
            .unwrap()
            .unwrap();
        vfs::now_or_never(esp.fs.release(&open)).unwrap().unwrap();
        vfs::now_or_never(esp.fs.commit_tx_group()).unwrap().unwrap();
        vfs::now_or_never(esp.fs.close_clean()).unwrap().unwrap();
    }

    let mut boot_alt = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-signed-alt-ok",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot_alt.stage(), BootStage::Stage2);
    assert_eq!(
        boot_alt.active_boot_entry().unwrap().entry_id,
        "os-unsigned.conf"
    );
    vfs::now_or_never(boot_alt.close_clean_with_prune())
        .unwrap()
        .unwrap();

    // 4. C2 binding mismatch (valid ML-DSA-87 signature, wrong release kernel_descriptor_sha384) fails closed!
    let mut wrong_binding_release = release;
    let mut bad_binding = binding;
    bad_binding.kernel_descriptor_sha384 = image::digest(b"different-release-kernel-json");
    wrong_binding_release.release_binding = Some(bad_binding);
    let rejected_c2 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-signed-c2-mismatch",
        profile,
        wrong_binding_release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(rejected_c2.stage(), BootStage::Stage1Recovery);
    match &rejected_c2.status().recovery.as_ref().unwrap().reason {
        RecoveryReason::IoError { errno, .. } => assert_eq!(errno, "EACCES"),
        other => panic!("expected EACCES for C2 mismatch, got {other:?}"),
    }
}

#[test]
fn f3_release_upgrade_with_new_kernel_and_initramfs_updates_esp_and_preserves_custom_entry() {
    let (base_release, blobs) = synthetic_release();
    let release_seed = [0x88u8; 32];
    let (trust, slh_sk) = l3c_dual_trust(&release_seed, 1);

    let build_signed = |mut rel: ReleaseImages, ver: &str, seq: u64, rev: &str, k_tag: &[u8]| {
        rel.initramfs.revision = rev.to_string();
        let init_raw = serde_json::to_vec(&rel.initramfs).unwrap();
        let init_sha = image::digest(&init_raw);
        let k_sha = image::digest(k_tag);
        let k_desc = abi::boot::default_kernel_descriptor_with_digests(ver, &k_sha, &init_sha);
        let k_raw = serde_json::to_vec(&k_desc).unwrap();
        let k_sig = serde_json::to_vec(
            &image::sign_dual_v4(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &k_raw,
                &release_seed,
                &slh_sk,
            )
            .unwrap(),
        )
        .unwrap();
        let i_desc = abi::boot::default_initramfs_descriptor_with_digest(ver, &init_sha);
        let i_raw = serde_json::to_vec(&i_desc).unwrap();
        let i_sig = serde_json::to_vec(
            &image::sign_dual_v4(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &i_raw,
                &release_seed,
                &slh_sk,
            )
            .unwrap(),
        )
        .unwrap();
        let rel_bytes = serde_json::to_vec(&serde_json::json!({
            "format": "os.release",
            "version": image::RELEASE_VERSION,
            "release_seq": seq,
            "initramfs": init_sha,
            "kernel_descriptor_sha384": image::digest(&k_raw),
            "initramfs_descriptor_sha384": image::digest(&i_raw),
            "loader": { "client_kernel_sha384": k_sha },
        }))
        .unwrap();
        let rel_sig = serde_json::to_vec(
            &image::sign_dual_v4(
                image::SIGNING_DOMAIN_RELEASE_V4,
                &rel_bytes,
                &release_seed,
                &slh_sk,
            )
            .unwrap(),
        )
        .unwrap();
        let binding = os_client_kernel::linux_boot::ReleaseKernelBinding::verify_authenticated_release(
            &rel_bytes,
            &rel_sig,
            &trust,
        )
        .unwrap();
        rel.initramfs_raw = Some(init_raw);
        rel.trust = Some(trust.clone());
        rel.kernel_descriptor_raw = Some(k_raw);
        rel.kernel_signature_raw = Some(k_sig);
        rel.initramfs_descriptor_raw = Some(i_raw);
        rel.initramfs_signature_raw = Some(i_sig);
        rel.release_binding = Some(binding);
        rel.allow_unsigned_kernel = false;
        rel
    };

    let rel_a = build_signed(base_release.clone(), "3.0.0-a", 1, "rev-a", b"kernel-a-wasm");
    let rel_b = build_signed(base_release, "3.0.0-b", 2, "rev-b", b"kernel-b-wasm");
    assert_ne!(rel_a.kernel_descriptor_raw, rel_b.kernel_descriptor_raw);
    assert_ne!(rel_a.initramfs_descriptor_raw, rel_b.initramfs_descriptor_raw);
    assert_ne!(rel_a.initramfs_raw, rel_b.initramfs_raw);

    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_100_000);

    // 1. Boot Release A -> seeds shared ESP, add user custom BLS entry & custom kernel file.
    let mut boot_a = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-upg-a",
        BootProfile::default(),
        rel_a.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-upg-0001".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot_a.stage(), BootStage::Stage2);
    let custom_bls = "title Custom User Entry\nlinux /vmlinuz-user-keep\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=vol-upg-0001 rw user_keep=1\n";
    vfs::now_or_never(boot_a.write_file_sudo(
        "/boot/loader/entries/os-user-keep.conf",
        custom_bls.as_bytes(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot_a.write_file_sudo("/boot/vmlinuz-user-keep", b"user-custom-bytes", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot_a.close_clean_with_prune())
        .unwrap()
        .unwrap();

    // 2. H2 negative check: booting Release B with Release A's mounted initramfs_raw MUST fail closed EACCES!
    let mut mismatched_initramfs = rel_b.clone();
    mismatched_initramfs.initramfs_raw = rel_a.initramfs_raw.clone();
    let profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-upg-0001".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        },
        ..BootProfile::default()
    };
    assert_eq!(
        vfs::now_or_never(TwoStageBoot::new_cowfs_root(
            "inst-upg-bad-initramfs",
            profile.clone(),
            mismatched_initramfs,
            Rc::clone(&head),
            Rc::clone(&pack),
            blobs.clone(),
            Rc::clone(&clk),
            || panic!("must not format"),
        ))
        .unwrap()
        .err(),
        Some(Errno::EACCES)
    );

    // 3. F3 upgrade: Release B (DIFFERENT kernel + DIFFERENT initramfs) boots cleanly to Stage 2
    //    against Release A's existing ESP while preserving user custom BLS entry & custom files!
    let mut boot_b = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-upg-b",
        profile,
        rel_b.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot_b.stage(), BootStage::Stage2);
    assert_eq!(
        vfs::now_or_never(boot_b.read_file("/boot/vmlinuz-os-wasm"))
            .unwrap()
            .unwrap(),
        rel_b.kernel_descriptor_raw.unwrap()
    );
    assert_eq!(
        vfs::now_or_never(boot_b.read_file("/boot/vmlinuz-os-wasm.sig"))
            .unwrap()
            .unwrap(),
        rel_b.kernel_signature_raw.unwrap()
    );
    assert_eq!(
        vfs::now_or_never(boot_b.read_file("/boot/initramfs-os.img"))
            .unwrap()
            .unwrap(),
        rel_b.initramfs_descriptor_raw.unwrap()
    );
    assert_eq!(
        vfs::now_or_never(boot_b.read_file("/boot/initramfs-os.img.sig"))
            .unwrap()
            .unwrap(),
        rel_b.initramfs_signature_raw.unwrap()
    );
    assert_eq!(
        vfs::now_or_never(boot_b.read_file("/boot/loader/entries/os-user-keep.conf"))
            .unwrap()
            .unwrap(),
        custom_bls.as_bytes()
    );
    assert_eq!(
        vfs::now_or_never(boot_b.read_file("/boot/vmlinuz-user-keep"))
            .unwrap()
            .unwrap(),
        b"user-custom-bytes"
    );
    vfs::now_or_never(boot_b.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn r5_h11_offline_boot_enforces_signed_uki_cowfs_root_pin() {
    use cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
    use cowtree::{HeadStore, VolumeId, WriterMode};
    use vfs::Filesystem;

    let (base_release, blobs) = synthetic_release();
    let release_seed = [0x99u8; 32];
    let (trust, slh_sk) = l3c_dual_trust(&release_seed, 1);

    let build_pinned_release = |ver: &str, seq: u64, pin_hex: &str, cmdline: Option<&str>| {
        let mut rel = base_release.clone();
        let init_raw = serde_json::to_vec(&rel.initramfs).unwrap();
        let init_sha = image::digest(&init_raw);
        let k_sha = image::digest(b"r5-h11-kernel-wasm");
        let mut k_desc = abi::boot::default_kernel_descriptor_with_digests(ver, &k_sha, &init_sha);
        k_desc.expected_root_sha384 = Some(pin_hex.to_string());
        k_desc.expected_root_kind = Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT.to_string());
        let _ = cmdline;
        let k_raw = serde_json::to_vec(&k_desc).unwrap();
        let k_sig = serde_json::to_vec(
            &image::sign_dual_v4(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &k_raw,
                &release_seed,
                &slh_sk,
            )
            .unwrap(),
        )
        .unwrap();
        let i_desc = abi::boot::default_initramfs_descriptor_with_digest(ver, &init_sha);
        let i_raw = serde_json::to_vec(&i_desc).unwrap();
        let i_sig = serde_json::to_vec(
            &image::sign_dual_v4(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &i_raw,
                &release_seed,
                &slh_sk,
            )
            .unwrap(),
        )
        .unwrap();
        let rel_bytes = serde_json::to_vec(&serde_json::json!({
            "format": "os.release",
            "version": image::RELEASE_VERSION,
            "release_seq": seq,
            "initramfs": init_sha,
            "kernel_descriptor_sha384": image::digest(&k_raw),
            "initramfs_descriptor_sha384": image::digest(&i_raw),
            "loader": { "client_kernel_sha384": k_sha },
        }))
        .unwrap();
        let rel_sig = serde_json::to_vec(
            &image::sign_dual_v4(
                image::SIGNING_DOMAIN_RELEASE_V4,
                &rel_bytes,
                &release_seed,
                &slh_sk,
            )
            .unwrap(),
        )
        .unwrap();
        let binding =
            os_client_kernel::linux_boot::ReleaseKernelBinding::verify_authenticated_release(
                &rel_bytes,
                &rel_sig,
                &trust,
            )
            .unwrap();
        rel.initramfs_raw = Some(init_raw);
        rel.trust = Some(trust.clone());
        rel.kernel_descriptor_raw = Some(k_raw);
        rel.kernel_signature_raw = Some(k_sig);
        rel.initramfs_descriptor_raw = Some(i_raw);
        rel.initramfs_signature_raw = Some(i_sig);
        rel.release_binding = Some(binding);
        rel.allow_unsigned_kernel = false;
        rel
    };

    let (_now_cell, clk) = fixed_clock(1_700_000_000);
    let wrong_pin_hex = "5a".repeat(48);

    let wrong_rel = build_pinned_release("3.0.1-wrong", 2, &wrong_pin_hex, None);

    // 1. Pinned `RootSpec::Ephemeral` MUST fail closed with EACCES into Stage1Recovery.
    {
        let head = Rc::new(TestHeadStore::new());
        let pack = Rc::new(TestPackStore::new());
        let profile = BootProfile {
            root: RootSpec::Ephemeral,
            ..BootProfile::default()
        };
        let boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
            "inst-r5-h11-eph",
            profile,
            wrong_rel.clone(),
            Rc::clone(&head),
            Rc::clone(&pack),
            blobs.clone(),
            Rc::clone(&clk),
            || panic!("must not provision ephemeral root"),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(boot.stage(), BootStage::Stage1Recovery);
        match &boot.recovery().expect("recovery reason").reason {
            RecoveryReason::IoError { errno, detail } => {
                assert_eq!(errno, "EACCES");
                assert!(
                    detail.contains("os.cowfs.root.sha384"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected EACCES IoError, got {other:?}"),
        }
    }

    // Seed a valid CowFS root volume, snapshot it, and persist a crash orphan without reaping.
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let vol_uuid = "vol-r5-h11-0001".to_string();
    let seed_profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: None,
            writer_mode: BootWriterMode::Exclusive,
        },
        ..BootProfile::default()
    };
    let mut seed_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r5-h11-seed",
        seed_profile,
        base_release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || vol_uuid.clone(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(seed_boot.stage(), BootStage::Stage2);
    vfs::now_or_never(seed_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();

    let vol_id = VolumeId(vol_uuid.clone());
    let snap_head = vfs::now_or_never(head.read_head(&vol_id)).unwrap().unwrap();
    vfs::now_or_never(head.create_snapshot(&vol_id, "snap-pre-orphan", &snap_head, (clk)()))
        .unwrap()
        .unwrap();

    // Persist an unlinked-while-open file (simulated crash) so `reap_orphans()` changes head.
    let fs = vfs::now_or_never(CowFs::open(
        Rc::clone(&head),
        Rc::clone(&pack),
        vol_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::local_browser(Rc::clone(&clk)),
    ))
    .unwrap()
    .unwrap();
    let admin = vfs::Cred::root();
    let mut open_opts = abi::fs::OpenOptions::new();
    open_opts.read(true).write(true).create(true);
    let (_, open_fd) = vfs::now_or_never(fs.create(&admin, &fs.root(), "orphan.tmp", 0o644, &open_opts))
        .unwrap()
        .unwrap();
    vfs::now_or_never(fs.write_at(&open_fd, b"unreaped-orphan", abi::fs::WriteAt::Offset(0)))
        .unwrap()
        .unwrap();
    vfs::now_or_never(fs.unlink(&admin, &fs.root(), "orphan.tmp"))
        .unwrap()
        .unwrap();
    vfs::now_or_never(fs.commit_tx_group()).unwrap().unwrap();
    let pre_reap_head = fs.current_head();
    let _ = vfs::now_or_never(fs.abort_close()).unwrap();
    drop(open_fd);

    // 2. Pinned `RootSpec::CowFs` with mismatching head MUST fail closed with EACCES
    //    (`HeadPinMismatch`) BEFORE `reap_orphans()` mutates the head!
    let cowfs_profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some(vol_uuid.clone()),
            writer_mode: BootWriterMode::Exclusive,
        },
        ..BootProfile::default()
    };
    let bad_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r5-h11-bad-cowfs",
        cowfs_profile.clone(),
        wrong_rel.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(bad_boot.stage(), BootStage::Stage1Recovery);
    match &bad_boot.recovery().expect("recovery reason").reason {
        RecoveryReason::IoError { errno, detail } => {
            assert_eq!(errno, "EACCES");
            assert!(
                detail.contains("head pin mismatch"),
                "expected HeadPinMismatch recovery detail, got: {detail}"
            );
        }
        other => panic!("expected EACCES IoError, got {other:?}"),
    }
    let after_bad_head = vfs::now_or_never(head.read_head(&vol_id)).unwrap().unwrap();
    assert_eq!(
        after_bad_head.epoch, pre_reap_head.epoch,
        "mismatching pin must NOT advance head epoch via reap_orphans()"
    );
    assert_eq!(
        after_bad_head.root, pre_reap_head.root,
        "mismatching pin must leave volume head root untouched"
    );

    // 3. Pinned `RootSpec::Snapshot` with mismatching head MUST also fail closed with EACCES.
    let snap_profile = BootProfile {
        root: RootSpec::Snapshot {
            volume_uuid: vol_uuid.clone(),
            snapshot: "snap-pre-orphan".to_string(),
        },
        ..BootProfile::default()
    };
    let bad_snap = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r5-h11-bad-snap",
        snap_profile,
        wrong_rel,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(bad_snap.stage(), BootStage::Stage1Recovery);
    match &bad_snap.recovery().expect("recovery reason").reason {
        RecoveryReason::IoError { errno, detail } => {
            assert_eq!(errno, "EACCES");
            assert!(
                detail.contains("os.cowfs.root.sha384"),
                "unexpected snapshot pin mismatch detail: {detail}"
            );
        }
        other => panic!("expected EACCES IoError, got {other:?}"),
    }

    // 4. Pinned `RootSpec::CowFs` with the exact pre-reap head digest succeeds and reaches Stage 2,
    //    and `reap_orphans()` advances the head strictly AFTER the pin check passes.
    let good_pin_hex = pre_reap_head.root.to_hex();
    let good_rel = build_pinned_release("3.0.3-good", 3, &good_pin_hex, None);
    let mut good_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r5-h11-good-cowfs",
        cowfs_profile,
        good_rel,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(good_boot.stage(), BootStage::Stage2);
    vfs::now_or_never(good_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    let after_good_head = vfs::now_or_never(head.read_head(&vol_id)).unwrap().unwrap();
    assert!(
        after_good_head.epoch > pre_reap_head.epoch,
        "matching pin must proceed to reap_orphans() and advance epoch"
    );
}

// =============================================================================
// Phase 4 (#135) Integration Tests: Strict Amutable RO Layout, Greenfield Cutover,
// DPS Auto-Discovery, `<entry>.extra.d/` Early Confext, `vpick` Sysext/Confext,
// and `systemd-homed` LUKS2 Activation & Security Rejections
// =============================================================================

#[test]
fn phase4_strict_ro_layout_and_volatile_etc_roundtrip() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_020_000);

    // 1. Fresh boot provisions root-only layout with strict RO `/`, `/usr`, `/opt`, `/etc`
    //    and unified `/etc/os-release` == `/usr/lib/os-release` (`ID="os"`, `VERSION_ID="3"`).
    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-ro",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-p4-ro".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    // R2-B5: Non-volatile boot keeps `Vfs::volatile_overlay_allowed() == false`.
    assert!(
        !boot.vfs().volatile_overlay_allowed(),
        "R2-B5: non-volatile boot must keep Vfs::volatile_overlay_allowed == false"
    );
    let vol_uuid = boot.mounted_root().unwrap().volume_uuid.clone();

    let etc_os = String::from_utf8(
        vfs::now_or_never(boot.read_file("/etc/os-release"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    // Verify `seed_root_template_fs` also seeded unified `/usr/lib/os-release` identically on the
    // underlying CowFS root (note: on base `72faeaf` `Kind::Base` overlay does not yet carry
    // `/usr/lib/os-release` until Stage B5 merges).
    let usr_os = {
        let fs = boot.cowfs().unwrap();
        let cred = vfs::Cred::root();
        let usr_h = vfs::now_or_never(fs.lookup(&cred, &fs.root(), "usr"))
            .unwrap()
            .unwrap()
            .handle;
        let lib_h = vfs::now_or_never(fs.lookup(&cred, &usr_h, "lib"))
            .unwrap()
            .unwrap()
            .handle;
        let os_h = vfs::now_or_never(fs.lookup(&cred, &lib_h, "os-release"))
            .unwrap()
            .unwrap()
            .handle;
        let mut opts = abi::fs::OpenOptions::new();
        opts.read(true);
        let open = vfs::now_or_never(fs.open(&cred, &os_h, &opts))
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = vfs::now_or_never(fs.read_at(&open, &mut buf, 0))
            .unwrap()
            .unwrap();
        let _ = vfs::now_or_never(fs.release(&open)).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    };
    assert_eq!(etc_os, usr_os);
    assert!(etc_os.contains("ID=\"os\""));
    assert!(etc_os.contains("VERSION_ID=\"3\""));

    let passwd = String::from_utf8(
        vfs::now_or_never(boot.read_file("/etc/passwd"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(passwd.contains("root:x:0:0:"));
    assert!(!passwd.contains("\nuser:"));
    assert_eq!(
        vfs::now_or_never(boot.stat("/home/user", false))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT
    );

    // Every immutable hierarchy (`/`, `/usr`, `/opt`, `/etc`) MUST reject writes with EROFS.
    for ro_path in [
        "/root-immutable-probe",
        "/usr/usr-immutable-probe",
        "/opt/opt-immutable-probe",
        "/etc/etc-immutable-probe",
    ] {
        assert_eq!(
            vfs::now_or_never(boot.write_file_sudo(ro_path, b"nope\n", 0o644))
                .unwrap()
                .unwrap_err(),
            Errno::EROFS,
            "expected EROFS writing to {ro_path}"
        );
    }

    // Writable persistent hierarchies (`/var`, `/home`, `/root`) succeed.
    for rw_path in [
        "/var/rw-ok",
        "/home/rw-ok",
        "/root/rw-ok",
    ] {
        vfs::now_or_never(boot.write_file_sudo(rw_path, b"ok\n", 0o644))
            .unwrap()
            .unwrap();
        assert_eq!(
            vfs::now_or_never(boot.read_file_sudo(rw_path))
                .unwrap()
                .unwrap(),
            b"ok\n"
        );
    }

    // Write a volatile BLS oneshot entry (`systemd.volatile=yes`) to `/boot`.
    let volatile_entry = format!(
        "title Volatile Test\nversion 3.0.0-os\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID={vol_uuid} ro systemd.volatile=yes quiet\n"
    );
    vfs::now_or_never(boot.write_file_sudo(
        "/boot/loader/entries/volatile-test.conf",
        volatile_entry.as_bytes(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot.write_file_sudo(
        "/boot/loader/oneshot",
        b"volatile-test.conf\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot.esp_cowfs().unwrap().commit_tx_group())
        .unwrap()
        .unwrap();
    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot);

    // 2. Reboot with `systemd.volatile=yes`: `/etc` gets an ephemeral `tmpfs` OverlayFs upperdir,
    //    while locked base `/etc/os-release` remains protected!
    let profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some(vol_uuid.clone()),
            writer_mode: BootWriterMode::Exclusive,
        },
        ..BootProfile::default()
    };
    let mut vol_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-volatile",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(vol_boot.stage(), BootStage::Stage2);
    assert!(
        vol_boot.vfs().volatile_overlay_allowed(),
        "R2-B5: volatile boot must set Vfs::volatile_overlay_allowed == true"
    );
    assert!(vol_boot.locked_boot_policy().unwrap().volatile_mode);

    vfs::now_or_never(vol_boot.write_file_sudo(
        "/etc/volatile-ephemeral.conf",
        b"ram-only=1\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(vol_boot.read_file("/etc/volatile-ephemeral.conf"))
            .unwrap()
            .unwrap(),
        b"ram-only=1\n"
    );
    // Locked base `/etc/os-release` cannot be overwritten even in volatile mode.
    assert!(
        vfs::now_or_never(vol_boot.write_file_sudo(
            "/etc/os-release",
            b"ID=spoof\n",
            0o644,
        ))
        .unwrap()
        .is_err(),
        "locked base /etc/os-release must stay protected even in volatile mode"
    );
    let _ = vfs::now_or_never(vol_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(vol_boot);

    // 3. Reboot non-volatile: `/etc/volatile-ephemeral.conf` vanished and `/etc` is strictly EROFS again.
    let mut clean_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-after-vol",
        profile,
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(clean_boot.stage(), BootStage::Stage2);
    assert!(!clean_boot.locked_boot_policy().unwrap().volatile_mode);
    assert_eq!(
        vfs::now_or_never(clean_boot.read_file("/etc/volatile-ephemeral.conf"))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT
    );
    assert_eq!(
        vfs::now_or_never(clean_boot.write_file_sudo("/etc/after-vol", b"no\n", 0o644))
            .unwrap()
            .unwrap_err(),
        Errno::EROFS
    );
    let _ = vfs::now_or_never(clean_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_greenfield_legacy_etc_rejected_and_reset_recovers() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_021_000);

    // 1. Fresh root is stamped with `trusted.cowfs.layout_version = "amutable-v1"` & `etc_sha384`.
    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-greenfield",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-p4-legacy".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    // R2-B5: Non-volatile boot keeps `Vfs::volatile_overlay_allowed() == false`.
    assert!(
        !boot.vfs().volatile_overlay_allowed(),
        "R2-B5: non-volatile boot must keep Vfs::volatile_overlay_allowed == false"
    );
    let vol_uuid = boot.mounted_root().unwrap().volume_uuid.clone();
    vfs::now_or_never(boot.write_file_sudo("/var/precious-user-data", b"do-not-wipe\n", 0o644))
        .unwrap()
        .unwrap();

    let root_cred = vfs::Cred::root();
    {
        let fs = boot.cowfs().unwrap();
        let layout = vfs::now_or_never(fs.getxattr(
            &root_cred,
            &fs.root(),
            abi::volume::XATTR_COWFS_LAYOUT_VERSION,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(layout, abi::volume::AMUTABLE_LAYOUT_V1.as_bytes());
        let etc_digest = vfs::now_or_never(fs.getxattr(
            &root_cred,
            &fs.root(),
            abi::volume::XATTR_COWFS_ETC_SHA384,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(etc_digest.len(), 96);

        // Simulate legacy mutable `/etc` root by removing `trusted.cowfs.layout_version`.
        vfs::now_or_never(fs.removexattr(
            &root_cred,
            &fs.root(),
            abi::volume::XATTR_COWFS_LAYOUT_VERSION,
        ))
        .unwrap()
        .unwrap();
    }
    vfs::now_or_never(boot.sync_fs()).unwrap().unwrap();
    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot);

    // 2. Booting the legacy root MUST fail closed into `Stage1Recovery(AmutableLegacyEtcResetRequired)`
    //    without silently wiping the volume!
    let profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some(vol_uuid.clone()),
            writer_mode: BootWriterMode::Exclusive,
        },
        ..BootProfile::default()
    };
    let legacy_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-legacy-reject",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision automatically on legacy root"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(legacy_boot.stage(), BootStage::Stage1Recovery);
    let rec = legacy_boot.recovery().expect("recovery state");
    assert!(
        rec.message
            .contains(os_client_kernel::AMUTABLE_LEGACY_ETC_CODE),
        "expected typed legacy code in recovery message, got: {}",
        rec.message
    );
    match &rec.reason {
        RecoveryReason::AmutableLegacyEtcResetRequired {
            found_layout,
            expected_layout,
        } => {
            assert_eq!(found_layout, &None);
            assert_eq!(expected_layout, abi::volume::AMUTABLE_LAYOUT_V1);
        }
        other => panic!("expected AmutableLegacyEtcResetRequired, got {other:?}"),
    }
    // Volume head must still exist untouched until explicit operator reset.
    assert!(
        vfs::now_or_never(head.read_head(&VolumeId(vol_uuid.clone())))
            .unwrap()
            .is_ok()
    );
    drop(legacy_boot);

    // 3. Tampered `/etc` with `"amutable-v1"` present but mismatched `etc_sha384` MUST also fail closed!
    {
        let fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(vol_uuid.clone()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(fs.setxattr(
            &root_cred,
            &fs.root(),
            abi::volume::XATTR_COWFS_LAYOUT_VERSION,
            abi::volume::AMUTABLE_LAYOUT_V1.as_bytes(),
            abi::fs::XattrFlags::empty(),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(&fs, "/etc/tampered-unsealed", b"evil\n", 0o644))
            .unwrap()
            .unwrap();
        vfs::now_or_never(fs.close_clean()).unwrap().unwrap();
    }
    let mut tampered_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-tampered-etc",
        profile,
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision automatically on tampered etc"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(tampered_boot.stage(), BootStage::Stage1Recovery);
    assert!(matches!(
        tampered_boot.recovery().unwrap().reason,
        RecoveryReason::AmutableLegacyEtcResetRequired { .. }
    ));

    // 4. Explicit recovery reset removes legacy root cleanly so a fresh `"amutable-v1"` root boots!
    vfs::now_or_never(tampered_boot.recovery_reset_legacy_root(&vol_uuid))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(head.read_head(&VolumeId(vol_uuid)))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT
    );
    drop(tampered_boot);

    let mut fresh = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-fresh-after-reset",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || "vol-p4-fresh".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(fresh.stage(), BootStage::Stage2);
    let _ = vfs::now_or_never(fresh.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_dps_role_auto_discovery_fstab_override_and_duplicate_rejection() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_022_000);
    let now = clk();

    // Helper to create a standalone CowFs volume with an optional DPS `trusted.cowfs.role` and file.
    let create_role_vol = |vol_id: &str, role: Option<&str>, file: &str, content: &[u8]| {
        vfs::now_or_never(cowfs::CowFs::format_volume_with_role(
            head.as_ref(),
            pack.as_ref(),
            VolumeId(vol_id.to_string()),
            0,
            0,
            0o755,
            now,
            None,
            role,
        ))
        .unwrap()
        .unwrap();
        let fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(vol_id.to_string()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(&fs, file, content, 0o644))
            .unwrap()
            .unwrap();
        vfs::now_or_never(fs.close_clean()).unwrap().unwrap();
    };

    // 1. Pre-seed DPS `var` and `home` volumes; boot must auto-discover & mount both RW `nosuid,nodev`!
    create_role_vol("vol-dps-var", Some("var"), "/sentinel-var", b"dps-var\n");
    create_role_vol("vol-dps-home", Some("home"), "/sentinel-home", b"dps-home\n");

    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-dps-1",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-p4-dps-root".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    // R2-B5: Non-volatile boot keeps `Vfs::volatile_overlay_allowed() == false`.
    assert!(
        !boot.vfs().volatile_overlay_allowed(),
        "R2-B5: non-volatile boot must keep Vfs::volatile_overlay_allowed == false"
    );
    let vol_uuid = boot.mounted_root().unwrap().volume_uuid.clone();

    assert_eq!(
        vfs::now_or_never(boot.read_file("/var/sentinel-var"))
            .unwrap()
            .unwrap(),
        b"dps-var\n"
    );
    assert_eq!(
        vfs::now_or_never(boot.read_file("/home/sentinel-home"))
            .unwrap()
            .unwrap(),
        b"dps-home\n"
    );
    let mounts = String::from_utf8(
        vfs::now_or_never(boot.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(mounts.contains("cowfs:vol-dps-var /var cowfs"));
    assert!(mounts.contains("cowfs:vol-dps-home /home cowfs"));

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot);

    // 2. Duplicate DPS `var` role volume MUST fail closed into `Stage1Recovery`!
    create_role_vol("vol-dps-var-dup", Some("var"), "/dup", b"dup\n");
    let profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some(vol_uuid.clone()),
            writer_mode: BootWriterMode::Exclusive,
        },
        ..BootProfile::default()
    };
    let dup_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-dps-dup",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision on duplicate DPS role"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(dup_boot.stage(), BootStage::Stage1Recovery);
    drop(dup_boot);

    // Remove the duplicate `var` volume.
    vfs::now_or_never(head.delete_volume(&VolumeId("vol-dps-var-dup".to_string())))
        .unwrap()
        .unwrap();

    // 3. Explicit `/etc/fstab` `/var` entry ALWAYS wins over DPS auto-discovery!
    create_role_vol(
        "vol-explicit-var",
        None,
        "/explicit-var-marker",
        b"from-fstab\n",
    );
    {
        let root_fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(vol_uuid.clone()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(
            &root_fs,
            "/etc/fstab",
            b"UUID=vol-explicit-var /var cowfs rw,nosuid,nodev 0 0\n",
            0o644,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(stamp_amutable_root_layout(&root_fs))
            .unwrap()
            .unwrap();
        vfs::now_or_never(root_fs.close_clean()).unwrap().unwrap();
    }
    let mut override_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-dps-override",
        profile,
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(override_boot.stage(), BootStage::Stage2);
    assert_eq!(
        vfs::now_or_never(override_boot.read_file("/var/explicit-var-marker"))
            .unwrap()
            .unwrap(),
        b"from-fstab\n"
    );
    assert_eq!(
        vfs::now_or_never(override_boot.read_file("/var/sentinel-var"))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT,
        "explicit /etc/fstab /var must supersede DPS auto-discovery"
    );
    // Meanwhile `/home` was NOT in `/etc/fstab`, so DPS `vol-dps-home` still auto-mounted!
    assert_eq!(
        vfs::now_or_never(override_boot.read_file("/home/sentinel-home"))
            .unwrap()
            .unwrap(),
        b"dps-home\n"
    );
    let _ = vfs::now_or_never(override_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_extra_d_early_confext_unlocks_var_and_vpick_ext_lifecycle() {
    use abi::ext_ctl::{ExtensionClass, ExtensionScope};
    use cowfs::archive_pack::{
        CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
    };
    use image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};
    use os_client_kernel::ext_bridge::{
        merge_or_refresh_extensions_core, unmerge_extensions_core, validate_extension_tree,
    };

    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_023_000);
    let now_u64 = 1_735_023_000u64;

    // 1. One shared dual-PQC (ML-DSA-87 + SLH-DSA-SHA2-256s) publisher keypair pinned on ESP.
    let mldsa_seed = [0x31u8; image::ML_DSA_87_SEED_LEN];
    let slh_sk: [u8; image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = image::unhex::<128>(
        "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
         61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
         6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
         a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
    )
    .expect("valid test SLH-DSA-SHA2-256s secret key");
    let mldsa_pk = image::mldsa87_public_key_from_seed(&mldsa_seed);
    let slh_pk = image::slh_dsa_public_key_from_secret(&slh_sk).expect("slh pk");
    let pub_key_id = "test-pub-k1".to_string();
    let pin = PublisherPin {
        key_id: pub_key_id.clone(),
        mldsa_87_pk_b64: image::b64url_encode(&mldsa_pk),
        slh_dsa_sha2_256s_pk_b64: image::b64url_encode(&slh_pk),
        scope: CatalogScope::Private,
        publisher: "test-pub".into(),
        revoked: false,
    };
    let pins_json = serde_json::to_vec(&vec![pin]).unwrap();

    // Helper to pack & dual-sign a CowPack `.raw` + `.manifest.json` + `.sig.json` triad.
    let build_signed_ddi = |kind: DdiKind, slug: &str, version: &str, entries: &[CowPackEntry]| {
        let (raw, res) = pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
        let manifest = CatalogDdiManifestV4 {
            schema_version: image::CATALOG_DDI_VERSION,
            publisher: "test-pub".into(),
            scope: CatalogScope::Private,
            kind,
            slug: slug.into(),
            version: version.into(),
            publisher_key_id: pub_key_id.clone(),
            key_epoch: 1,
            root_digest_sha384: res.root_digest.to_hex(),
            encryption_mode: None,
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw.len() as u64),
            created_at: Some(now_u64),
            release_seq: None,
        };
        let manifest_json = serde_json::to_vec(&manifest).unwrap();
        let sig = image::sign_catalog_ddi_v4(&manifest_json, &mldsa_seed, &slh_sk).unwrap();
        let sig_json = serde_json::to_vec(&sig).unwrap();
        (raw, manifest_json, sig_json)
    };
    let mk_file = |path: &str, mode: u16, data: &[u8]| CowPackEntry {
        path: path.into(),
        kind: CowPackEntryKind::File(data.to_vec()),
        mode,
        uid: 0,
        gid: 0,
        mtime: Timespec { sec: 0, nsec: 0 },
        xattrs: BTreeMap::new(),
    };

    // 2. First boot to provision root + ESP, then stage:
    //    - `/boot/publisher-pins.json`
    //    - `/boot/var-vault.img`: real LUKS2 image wrapping a formatted RW `OSCOWB1\0` CowFs BlockStore!
    //    - `/boot/loader/entries/os-local.conf.extra.d/10-crypt.{confext.raw,manifest.json,sig.json}`
    let mut seed_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-ext-seed",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-p4-ext-root".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(seed_boot.stage(), BootStage::Stage2);
    let vol_uuid = seed_boot.mounted_root().unwrap().volume_uuid.clone();

    // Build a real 2 MiB LUKS2 image containing a formatted RW CowFs BlockStore with `/early-var-unlocked`.
    let var_pass = b"early-confext-var-passphrase-123";
    let vault_bytes: Vec<u8> = {
        let image_len: u64 = 2 * 1024 * 1024;
        let opts = os_luks2::FormatOptions {
            label: "var-vault".into(),
            uuid: Some("33333333-4444-5555-6666-777777777777".into()),
            cipher: "aes-xts-plain64".into(),
            key_bits: 512,
            sector_size: 4096,
            hdr_size: Some(65_536),
            device_size: Some(image_len),
            ..Default::default()
        };
        let (_, data_offset) = opts.validate().unwrap();
        let mut buf = vec![0u8; image_len as usize];
        let unlocked = {
            let mut cur = std::io::Cursor::new(&mut buf[..data_offset as usize]);
            os_luks2::format_to_writer(&mut cur, var_pass, &opts).unwrap()
        };
        // Mount backing in-memory via VFS file + DmCryptDevice so CowFs formats & writes the sentinel!
        vfs::now_or_never(seed_boot.write_file_sudo("/boot/var-vault.img", &buf, 0o600))
            .unwrap()
            .unwrap();
        let vfs = seed_boot.vfs();
        let fd = vfs::now_or_never(vfs.openat(
            1,
            vfs::StartAnchor::Root,
            "/boot/var-vault.img",
            abi::O_RDWR,
            0,
        ))
        .unwrap()
        .unwrap();
        let fref = vfs.process_fds(1).unwrap().borrow().get(fd).unwrap();
        vfs::now_or_never(vfs.close(1, fd)).unwrap().unwrap();
        vfs::now_or_never(seed_boot.dm_reg().create_mapping_from_unlocked(
            &vfs::Cred::root(),
            fref.clone(),
            "seed-var-vault".into(),
            "/boot/var-vault.img".into(),
            unlocked,
            false,
        ))
        .unwrap()
        .unwrap();
        let dev = seed_boot.dm_reg().get_device("seed-var-vault").unwrap();
        let backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(dev));
        let store = Rc::new(
            vfs::now_or_never(cowfs::block_store::format_block_store(
                backing,
                VolumeId("vol-enc-var".into()),
            ))
            .unwrap()
            .unwrap(),
        );
        vfs::now_or_never(cowfs::CowFs::format_volume_with_role(
            store.as_ref(),
            store.as_ref(),
            store.volume_id(),
            0,
            0,
            0o755,
            clk(),
            None,
            Some("var"),
        ))
        .unwrap()
        .unwrap();
        let enc_fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            store.volume_id(),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(
            &enc_fs,
            "/early-var-unlocked",
            b"from-early-confext-luks2\n",
            0o644,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(enc_fs.close_clean()).unwrap().unwrap();
        drop(enc_fs);
        drop(store);
        vfs::now_or_never(
            seed_boot
                .dm_reg()
                .remove_mapping(&vfs::Cred::root(), "seed-var-vault"),
        )
        .unwrap()
        .unwrap();
        vfs::now_or_never(fref.close()).unwrap().unwrap();
        vfs::now_or_never(seed_boot.read_file_sudo("/boot/var-vault.img"))
            .unwrap()
            .unwrap()
    };
    assert_eq!(vault_bytes.len(), 2 * 1024 * 1024);

    // Build early Stage 1 `confext` providing `/etc/crypttab`, `/etc/cryptsetup-keys.d/var.key`, and `/etc/fstab`!
    let (early_raw, early_man, early_sig) = build_signed_ddi(
        DdiKind::Confext,
        "10-crypt",
        "1.0.0",
        &[
            mk_file(
                "etc/extension-release.d/extension-release.10-crypt",
                0o644,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\nCONFEXT_SCOPE=\"initrd system\"\n",
            ),
            mk_file(
                "etc/crypttab",
                0o600,
                b"cryptvar /boot/var-vault.img /etc/cryptsetup-keys.d/var.key luks\n",
            ),
            CowPackEntry {
                path: "etc/cryptsetup-keys.d".into(),
                kind: CowPackEntryKind::Directory,
                mode: 0o700,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            },
            mk_file("etc/cryptsetup-keys.d/var.key", 0o400, var_pass),
            mk_file(
                "etc/fstab",
                0o644,
                b"/dev/mapper/cryptvar /var cowfs rw,nosuid,nodev 0 0\n",
            ),
        ],
    );

    vfs::now_or_never(seed_boot.write_file_sudo("/boot/publisher-pins.json", &pins_json, 0o644))
        .unwrap()
        .unwrap();
    let extra_dir = "/boot/loader/entries/os-local.conf.extra.d";
    vfs::now_or_never(seed_boot.mkdir_sudo(extra_dir, 0o755))
        .unwrap()
        .unwrap();
    vfs::now_or_never(seed_boot.write_file_sudo(
        &format!("{extra_dir}/10-crypt.confext.raw"),
        &early_raw,
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(seed_boot.write_file_sudo(
        &format!("{extra_dir}/10-crypt.manifest.json"),
        &early_man,
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(seed_boot.write_file_sudo(
        &format!("{extra_dir}/10-crypt.sig.json"),
        &early_sig,
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(seed_boot.esp_cowfs().unwrap().commit_tx_group())
        .unwrap()
        .unwrap();
    let _ = vfs::now_or_never(seed_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(seed_boot);

    // 3. Reboot! Stage 1 MUST stage `<entry>.extra.d/` into RO `/.extra/`, dual-verify `10-crypt`,
    //    mount `/sysroot/etc` BEFORE `crypttab`, unlock `/dev/mapper/cryptvar`, and mount encrypted RW `/var`!
    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-ext-live",
        BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some(vol_uuid),
                writer_mode: BootWriterMode::Exclusive,
            },
            ..BootProfile::default()
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        Rc::clone(&clk),
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);

    // `/.extra` is strictly read-only.
    assert_eq!(
        vfs::now_or_never(boot.write_file_sudo("/.extra/confext/tamper", b"no", 0o644))
            .unwrap()
            .unwrap_err(),
        Errno::EROFS
    );
    // Early confext unlocked `/dev/mapper/cryptvar` and mounted encrypted RW `/var`!
    let fstab_live = vfs::now_or_never(boot.read_file("/etc/fstab")).unwrap();
    let crypt_live = vfs::now_or_never(boot.read_file("/run/crypttab/status.json")).unwrap();
    let mounts_live = String::from_utf8(
        vfs::now_or_never(boot.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let active_confexts: Vec<String> = boot
        .ext_state()
        .borrow()
        .active_for(ExtensionClass::Confext)
        .iter()
        .map(|l| format!("{}:{}", l.info.name, l.info.version))
        .collect();
    assert_eq!(
        vfs::now_or_never(boot.read_file("/var/early-var-unlocked"))
            .unwrap()
            .unwrap_or_else(|e| panic!(
                "missing /var/early-var-unlocked ({e:?}); banners={:?}; active_confexts={active_confexts:?}; fstab={:?}; crypt_status={:?}; mounts:\n{mounts_live}",
                boot.banners(),
                fstab_live.map(|b| String::from_utf8_lossy(&b).into_owned()),
                crypt_live.map(|b| String::from_utf8_lossy(&b).into_owned()),
            )),
        b"from-early-confext-luks2\n"
    );
    vfs::now_or_never(boot.write_file_sudo("/var/rw-dmcrypt-probe", b"rw-ok\n", 0o644))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(boot.read_file("/var/rw-dmcrypt-probe"))
            .unwrap()
            .unwrap(),
        b"rw-ok\n"
    );

    // Verify `verify_and_stage_extra_sidecars` fails closed on tampered `.extra.d/` SHA-384!
    {
        let policy = boot.locked_boot_policy().unwrap().clone();
        let mut tampered_sidecars = vec![os_client_kernel::linux_boot::DiscoveredEspSidecar {
            entry: policy.extra_sidecars[0].clone(),
            bytes: b"tampered-bytes".to_vec(),
        }];
        for e in &policy.extra_sidecars[1..] {
            tampered_sidecars.push(os_client_kernel::linux_boot::DiscoveredEspSidecar {
                entry: e.clone(),
                bytes: Vec::new(),
            });
        }
        let err = match vfs::now_or_never(
            os_client_kernel::linux_boot::verify_and_stage_extra_sidecars(
                &policy,
                &tampered_sidecars,
                Box::new(move || (now_u64, 0)),
            ),
        )
        .unwrap()
        {
            Ok(_) => panic!("expected EACCES on tampered .extra.d sidecar bytes"),
            Err(e) => e,
        };
        assert_eq!(err.errno, Errno::EACCES);
    }

    // 4. Stage 2 `vpick` `confext` (v1 -> v2) & `sysext` live merge / selector / refresh / unmerge
    //    plus negative security rejections!
    let (cfg_v1_raw, cfg_v1_man, cfg_v1_sig) = build_signed_ddi(
        DdiKind::Confext,
        "20-cfg",
        "1.0.0",
        &[
            mk_file(
                "etc/extension-release.d/extension-release.20-cfg",
                0o644,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
            ),
            mk_file("etc/app-vpick.conf", 0o644, b"v1\n"),
        ],
    );
    let (cfg_v2_raw, cfg_v2_man, cfg_v2_sig) = build_signed_ddi(
        DdiKind::Confext,
        "20-cfg",
        "2.0.0",
        &[
            mk_file(
                "etc/extension-release.d/extension-release.20-cfg",
                0o644,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
            ),
            mk_file("etc/app-vpick.conf", 0o644, b"v2\n"),
        ],
    );
    let (sys_raw, sys_man, sys_sig) = build_signed_ddi(
        DdiKind::Sysext,
        "30-tools",
        "1.0.0",
        &[
            mk_file(
                "usr/lib/extension-release.d/extension-release.30-tools",
                0o644,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
            ),
            mk_file("usr/bin/ext-tool", 0o755, WASM_STUB),
            mk_file("opt/ext-app/data", 0o644, b"sysext-opt\n"),
        ],
    );
    let (badver_raw, badver_man, badver_sig) = build_signed_ddi(
        DdiKind::Confext,
        "99-badver",
        "1.0.0",
        &[
            mk_file(
                "etc/extension-release.d/extension-release.99-badver",
                0o644,
                b"ID=os\nVERSION_ID=99\nARCHITECTURE=wasm32\n",
            ),
            mk_file("etc/badver.conf", 0o644, b"bad\n"),
        ],
    );

    // Stage versioned `vpick` directory `/var/lib/confexts/20-cfg.v/` and `/var/lib/extensions/30-tools.v/`.
    for dir in [
        "/var/lib",
        "/var/lib/confexts",
        "/var/lib/confexts/20-cfg.v",
        "/var/lib/extensions",
        "/var/lib/extensions/30-tools.v",
    ] {
        let _ = vfs::now_or_never(boot.mkdir_sudo(dir, 0o755)).unwrap();
    }
    let bad_single_sig = br#"{"format":"os.signature-v4"}"#.to_vec();
    let tampered_raw = {
        let mut t = cfg_v1_raw.clone();
        t[0] ^= 0xff;
        t
    };
    for (p, b) in [
        ("/var/lib/confexts/20-cfg.v/20-cfg_1.0.0.raw", &cfg_v1_raw),
        ("/var/lib/confexts/20-cfg.v/20-cfg_1.0.0.manifest.json", &cfg_v1_man),
        ("/var/lib/confexts/20-cfg.v/20-cfg_1.0.0.sig.json", &cfg_v1_sig),
        ("/var/lib/confexts/20-cfg.v/20-cfg_2.0.0.raw", &cfg_v2_raw),
        ("/var/lib/confexts/20-cfg.v/20-cfg_2.0.0.manifest.json", &cfg_v2_man),
        ("/var/lib/confexts/20-cfg.v/20-cfg_2.0.0.sig.json", &cfg_v2_sig),
        // Bad VERSION_ID candidate (must be rejected cleanly without breaking valid extensions!).
        ("/var/lib/confexts/99-badver.raw", &badver_raw),
        ("/var/lib/confexts/99-badver.manifest.json", &badver_man),
        ("/var/lib/confexts/99-badver.sig.json", &badver_sig),
        // Single-signature (missing SLH-DSA) candidate.
        ("/var/lib/confexts/98-singlesig.raw", &cfg_v1_raw),
        ("/var/lib/confexts/98-singlesig.manifest.json", &cfg_v1_man),
        ("/var/lib/confexts/98-singlesig.sig.json", &bad_single_sig),
        // Tampered `.raw` bytes candidate.
        ("/var/lib/confexts/97-tampered.raw", &tampered_raw),
        ("/var/lib/confexts/97-tampered.manifest.json", &cfg_v1_man),
        ("/var/lib/confexts/97-tampered.sig.json", &cfg_v1_sig),
        // Valid sysext.
        ("/var/lib/extensions/30-tools.v/30-tools_1.0.0.raw", &sys_raw),
        ("/var/lib/extensions/30-tools.v/30-tools_1.0.0.manifest.json", &sys_man),
        ("/var/lib/extensions/30-tools.v/30-tools_1.0.0.sig.json", &sys_sig),
    ] {
        vfs::now_or_never(boot.write_file_sudo(p, b, 0o644))
            .unwrap()
            .unwrap();
    }

    // Refresh `confext`: `vpick` picks `20-cfg_2.0.0`, while `99-badver`, `98-singlesig`, `97-tampered` are rejected!
    let (active_c, rejected_c, _) = vfs::now_or_never(merge_or_refresh_extensions_core(
        boot.vfs(),
        boot.ext_state(),
        ExtensionClass::Confext,
        ExtensionScope::System,
        None,
        true,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    assert!(active_c.iter().any(|a| a.name == "20-cfg" && a.version == "2.0.0"));
    assert!(rejected_c.iter().any(|r| r.name == "99-badver"));
    assert!(rejected_c.iter().any(|r| r.name == "98-singlesig"));
    assert!(rejected_c.iter().any(|r| r.name == "97-tampered"));
    assert_eq!(
        vfs::now_or_never(boot.read_file("/etc/app-vpick.conf"))
            .unwrap()
            .unwrap(),
        b"v2\n"
    );
    assert_eq!(
        vfs::now_or_never(boot.read_file("/etc/badver.conf"))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT
    );

    // Explicit `vpick` version pin `20-cfg@1.0.0` atomically swaps `/etc/app-vpick.conf` to `"v1\n"`!
    let (pinned_c, _, _) = vfs::now_or_never(merge_or_refresh_extensions_core(
        boot.vfs(),
        boot.ext_state(),
        ExtensionClass::Confext,
        ExtensionScope::System,
        Some(vec!["20-cfg@1.0.0".into()]),
        true,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(pinned_c.len(), 1);
    assert_eq!(pinned_c[0].version, "1.0.0");
    assert_eq!(
        vfs::now_or_never(boot.read_file("/etc/app-vpick.conf"))
            .unwrap()
            .unwrap(),
        b"v1\n"
    );

    // Explicit missing version `20-cfg@9.9.9` fails closed AND leaves existing `"v1\n"` overlay intact!
    assert!(
        vfs::now_or_never(merge_or_refresh_extensions_core(
            boot.vfs(),
            boot.ext_state(),
            ExtensionClass::Confext,
            ExtensionScope::System,
            Some(vec!["20-cfg@9.9.9".into()]),
            true,
            None,
            now_u64,
        ))
        .unwrap()
        .is_err()
    );
    assert_eq!(
        vfs::now_or_never(boot.read_file("/etc/app-vpick.conf"))
            .unwrap()
            .unwrap(),
        b"v1\n"
    );

    // Merge & unmerge `sysext` (`/usr/bin/ext-tool` + `/opt/ext-app/data`, strictly RO!).
    let (active_s, _, _) = vfs::now_or_never(merge_or_refresh_extensions_core(
        boot.vfs(),
        boot.ext_state(),
        ExtensionClass::Sysext,
        ExtensionScope::System,
        None,
        true,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(active_s.len(), 1);
    assert_eq!(active_s[0].name, "30-tools");
    assert_eq!(
        vfs::now_or_never(boot.read_file("/opt/ext-app/data"))
            .unwrap()
            .unwrap(),
        b"sysext-opt\n"
    );
    assert_eq!(
        vfs::now_or_never(boot.write_file_sudo("/opt/ext-app/write", b"no", 0o644))
            .unwrap()
            .unwrap_err(),
        Errno::EROFS
    );
    let unmerged = vfs::now_or_never(unmerge_extensions_core(
        boot.vfs(),
        boot.ext_state(),
        ExtensionClass::Sysext,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(unmerged.unmerged, vec!["30-tools".to_string()]);
    assert_eq!(
        vfs::now_or_never(boot.read_file("/opt/ext-app/data"))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT
    );

    // Forbidden extension tree entries (`/etc/os-release` override & whiteout targeting `/etc/passwd`)
    // MUST be rejected fail-closed by `validate_extension_tree`!
    struct VecReader(Vec<u8>);
    impl cowtree::archive::ArchiveReader for VecReader {
        fn size(&self) -> BoxFuture<'_, u64> {
            let n = self.0.len() as u64;
            Box::pin(async move { Ok(n) })
        }
        fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
            Box::pin(async move {
                let s = offset as usize;
                Ok(self.0[s..s + len].to_vec())
            })
        }
    }
    for bad_entries in [
        vec![mk_file("etc/os-release", 0o644, b"ID=spoof\n")],
        vec![CowPackEntry {
            path: "etc/passwd".into(),
            kind: CowPackEntryKind::Whiteout,
            mode: 0,
            uid: 0,
            gid: 0,
            mtime: Timespec { sec: 0, nsec: 0 },
            xattrs: BTreeMap::new(),
        }],
        vec![CowPackEntry {
            path: "etc/escape".into(),
            kind: CowPackEntryKind::Symlink("../../root/.ssh".into()),
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: Timespec { sec: 0, nsec: 0 },
            xattrs: BTreeMap::new(),
        }],
    ] {
        let (bad_raw, _) = pack_entries_to_cowpack_vec(&bad_entries, &CowPackOptions::default()).unwrap();
        let bad_fs = vfs::now_or_never(cowfs::archive_pack::open_archive_cowfs(
            Rc::new(VecReader(bad_raw)),
            "bad-ext-test".into(),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        assert!(
            vfs::now_or_never(validate_extension_tree(&bad_fs, ExtensionClass::Confext))
                .unwrap()
                .is_err(),
            "forbidden extension tree entry must be rejected"
        );
    }

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_homed_luks2_activation_userdb_and_security_rejections() {
    use abi::homed::{
        HOMED_LUKS_CIPHER, HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_RECORD_FORMAT, HOMED_RECORD_VERSION,
        HOMED_SIG_ALG_ML_DSA_87, HOMED_USERDB_GROUP, HOMED_USERDB_PASSWD, HomedPrivileged,
        HomedRecord, HomedSignature, HomedSignerKey, HomedStorage, SignedHomedRecord,
        encode_homed_privileged,
    };
    use os_client_kernel::homed_bridge::{
        activate_homed_user_local, create_homed_user_local, deactivate_homed_user_core,
        enroll_homed_signer_core,
    };

    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_024_000);

    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-homed",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || "vol-p4-homed".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);

    // 1. Enroll trusted FIPS 204 ML-DSA-87 signer to `/boot/homed-keys/<key_id>.json` (`0600 root:root`).
    let trusted_seed = [0x11u8; image::ML_DSA_87_SEED_LEN];
    let untrusted_seed = [0x22u8; image::ML_DSA_87_SEED_LEN];
    let trusted_pk = image::mldsa87_public_key_from_seed(&trusted_seed);
    let untrusted_pk = image::mldsa87_public_key_from_seed(&untrusted_seed);
    let trusted_kid = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &trusted_pk);
    let untrusted_kid = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &untrusted_pk);

    let signer_key = HomedSignerKey {
        key_id: trusted_kid.clone(),
        alg: HOMED_SIG_ALG_ML_DSA_87.into(),
        public_key_b64: image::b64url_encode(&trusted_pk),
        label: Some("local-homed-admin".into()),
        revoked: false,
    };
    let enrolled = vfs::now_or_never(enroll_homed_signer_core(
        boot.vfs(),
        boot.homed_state(),
        &signer_key,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(enrolled.key_id, trusted_kid);
    let key_st = vfs::now_or_never(boot.stat_sudo(&enrolled.path, false))
        .unwrap()
        .unwrap();
    assert_eq!(key_st.uid, 0);
    assert_eq!(key_st.gid, 0);
    assert_eq!(key_st.mode & 0o7777, 0o600);

    // Construct real deterministic records matching `common::homed_vectors` FIPS 204 ML-DSA-87 sigs!
    let pass = b"alice-luks2-passphrase-123";
    let pw_hash = kernel::accounts::hash_password("alice-luks2-passphrase-123", [0xAAu8; 16]);
    let priv_rec = HomedPrivileged {
        hashed_password: vec![pw_hash],
    };
    let priv_sha = image::digest(&encode_homed_privileged(&priv_rec).unwrap());
    let alice_r1_rec = HomedRecord {
        format: HOMED_RECORD_FORMAT.into(),
        version: HOMED_RECORD_VERSION,
        user_name: "alice".into(),
        uid: 60_001,
        gid: 60_001,
        real_name: "Alice Homed".into(),
        home_directory: "/home/alice".into(),
        shell: "/bin/sh".into(),
        member_of: vec!["wheel".into()],
        environment: Vec::new(),
        quota_bytes: None,
        storage: HomedStorage::Luks2 {
            image_path: "/home/alice.home".into(),
            luks_uuid: "11111111-2222-3333-4444-555555555555".into(),
            luks_cipher: HOMED_LUKS_CIPHER.into(),
            luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
        },
        pqc_pubkey_b64: None,
        revision: 1,
        last_change_usec: 1_735_000_000_000_000,
        privileged_hash_sha384: priv_sha.clone(),
    };
    let alice_r1 = SignedHomedRecord {
        record: alice_r1_rec.clone(),
        signature: HomedSignature {
            alg: HOMED_SIG_ALG_ML_DSA_87.into(),
            signer_key_id: trusted_kid.clone(),
            sig_b64: common::homed_vectors::ALICE_REV1_SIG_B64.into(),
        },
        privileged: Some(priv_rec.clone()),
    };

    // 2. Negative: untrusted signer MUST fail closed with EACCES!
    let alice_untrusted = SignedHomedRecord {
        record: alice_r1_rec.clone(),
        signature: HomedSignature {
            alg: HOMED_SIG_ALG_ML_DSA_87.into(),
            signer_key_id: untrusted_kid,
            sig_b64: common::homed_vectors::ALICE_UNTRUSTED_SIG_B64.into(),
        },
        privileged: Some(priv_rec.clone()),
    };
    assert_eq!(
        vfs::now_or_never(create_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &alice_untrusted,
            pass,
            Some(4 * 1024 * 1024),
            true,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );

    // 3. Negative: reserved username (`root`) & out-of-range UID (`1000`) fail closed with EINVAL!
    let mut bad_uid = alice_r1.clone();
    bad_uid.record.uid = 1000;
    assert_eq!(
        vfs::now_or_never(create_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &bad_uid,
            pass,
            Some(4 * 1024 * 1024),
            true,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EINVAL
    );

    // 4. Create & activate `alice` (4 MiB LUKS2 `/home/alice.home` -> RW CowFS at `/home/alice`).
    let created = vfs::now_or_never(create_homed_user_local(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        &alice_r1,
        pass,
        Some(4 * 1024 * 1024),
        true,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(created.user_name, "alice");
    assert_eq!(created.uid, 60_001);
    assert_eq!(created.state, abi::homed::HomedUserState::Active);

    // Verify `~/.identity` (`0600 root:root`) and secret-free `/run/systemd/userdb/{passwd,group}` (`0644`).
    let id_st = vfs::now_or_never(boot.stat_sudo("/home/alice/.identity", false))
        .unwrap()
        .unwrap();
    assert_eq!(id_st.uid, 0);
    assert_eq!(id_st.gid, 0);
    assert_eq!(id_st.mode & 0o7777, 0o600);
    let userdb_pw = String::from_utf8(
        vfs::now_or_never(boot.read_file(HOMED_USERDB_PASSWD))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let userdb_gr = String::from_utf8(
        vfs::now_or_never(boot.read_file(HOMED_USERDB_GROUP))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(userdb_pw.contains("alice:x:60001:60001:Alice Homed:/home/alice:/bin/sh"));
    assert!(!userdb_pw.contains("$argon2id$"));
    assert!(userdb_gr.contains("alice:x:60001:"));

    // Write encrypted user file inside `/home/alice`.
    vfs::now_or_never(boot.write_file_sudo("/home/alice/secret.txt", b"encrypted-home-data\n", 0o600))
        .unwrap()
        .unwrap();

    // 5. Negative: UID collision (`bob` with `uid 60001` colliding with active `alice`) fails with EEXIST!
    let bob_collide = SignedHomedRecord {
        record: HomedRecord {
            format: HOMED_RECORD_FORMAT.into(),
            version: HOMED_RECORD_VERSION,
            user_name: "bob".into(),
            uid: 60_001,
            gid: 60_001,
            real_name: "Bob Collision".into(),
            home_directory: "/home/bob".into(),
            shell: "/bin/sh".into(),
            member_of: Vec::new(),
            environment: Vec::new(),
            quota_bytes: None,
            storage: HomedStorage::Luks2 {
                image_path: "/home/bob.home".into(),
                luks_uuid: "22222222-3333-4444-5555-666666666666".into(),
                luks_cipher: HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            revision: 1,
            last_change_usec: 1_735_000_000_000_000,
            privileged_hash_sha384: priv_sha,
        },
        signature: HomedSignature {
            alg: HOMED_SIG_ALG_ML_DSA_87.into(),
            signer_key_id: trusted_kid.clone(),
            sig_b64: common::homed_vectors::BOB_COLLIDE_UID_SIG_B64.into(),
        },
        privileged: Some(priv_rec),
    };
    assert_eq!(
        vfs::now_or_never(create_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &bob_collide,
            pass,
            Some(4 * 1024 * 1024),
            true,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EEXIST
    );

    // 6. Deactivate fails with EBUSY while an open file descriptor or live process exists!
    let open_fd = vfs::now_or_never(boot.vfs().openat(
        1,
        vfs::StartAnchor::Root,
        "/home/alice/secret.txt",
        abi::O_RDONLY,
        0,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(deactivate_homed_user_core(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            "alice",
            false,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EBUSY
    );
    assert_eq!(
        vfs::now_or_never(deactivate_homed_user_core(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            "alice",
            true,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EBUSY
    );
    vfs::now_or_never(boot.vfs().close(1, open_fd))
        .unwrap()
        .unwrap();

    // Closing fd lets deactivate commit CowFS tx group, unmount `/home/alice`, detach mapper, and clear userdb!
    let (deact_uid, _) = vfs::now_or_never(deactivate_homed_user_core(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(deact_uid, 60_001);
    assert!(boot.dm_reg().get_device("home-alice").is_none());
    let userdb_after = String::from_utf8(
        vfs::now_or_never(boot.read_file(HOMED_USERDB_PASSWD))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(!userdb_after.contains("alice:"));

    // 7. Wrong passphrase fails EACCES with full rollback (no mapper, no active registry entry).
    assert_eq!(
        vfs::now_or_never(activate_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            "alice",
            Some(b"wrong-passphrase"),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    assert!(boot.dm_reg().get_device("home-alice").is_none());
    assert!(boot.homed_state().borrow().registry().get_by_name("alice").is_none());

    // 8. Reactivation with correct passphrase restores `/home/alice/secret.txt` intact!
    vfs::now_or_never(activate_homed_user_local(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        Some(pass),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(boot.read_file_sudo("/home/alice/secret.txt"))
            .unwrap()
            .unwrap(),
        b"encrypted-home-data\n"
    );
    vfs::now_or_never(deactivate_homed_user_core(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();

    // 9. Anti-rollback: update ONLY the LUKS2 header token on `/home/alice.home` to signed `revision: 2`
    //    while encrypted `~/.identity` stays at `revision: 1` -> activate MUST fail EACCES & roll back!
    let mut alice_r2_rec = alice_r1_rec;
    alice_r2_rec.revision = 2;
    alice_r2_rec.last_change_usec = 1_735_000_001_000_000;
    let alice_r2_tok = SignedHomedRecord {
        record: alice_r2_rec,
        signature: HomedSignature {
            alg: HOMED_SIG_ALG_ML_DSA_87.into(),
            signer_key_id: trusted_kid,
            sig_b64: common::homed_vectors::ALICE_REV2_SIG_B64.into(),
        },
        privileged: None,
    };
    {
        let mut img_bytes = vfs::now_or_never(boot.read_file_sudo("/home/alice.home"))
            .unwrap()
            .unwrap();
        let info = {
            let mut cur = std::io::Cursor::new(&img_bytes);
            os_luks2::inspect_from_reader(&mut cur).unwrap()
        };
        let data_off = info.data_offset as usize;
        let tok_val = serde_json::json!({
            "type": abi::homed::HOMED_RECORD_FORMAT,
            "keyslots": [],
            "record": alice_r2_tok.record,
            "signature": alice_r2_tok.signature,
        });
        let mut cur = std::io::Cursor::new(&mut img_bytes[..data_off]);
        os_luks2::write_token(&mut cur, "0", tok_val).unwrap();
        vfs::now_or_never(boot.write_file_sudo("/home/alice.home", &img_bytes, 0o600))
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        vfs::now_or_never(activate_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            "alice",
            Some(pass),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES,
        "identity.revision (1) < token.revision (2) must fail closed with EACCES"
    );
    assert!(
        boot.dm_reg().get_device("home-alice").is_none(),
        "rollback rejection must detach dm-crypt mapper"
    );
    assert!(
        boot.homed_state().borrow().registry().get_by_name("alice").is_none(),
        "rollback rejection must leave HomedRegistry clean"
    );

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_r2_mnt_writable_tmpfs_on_ro_root_and_b9_h9_legacy_cutover() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_025_000);

    // 1. Live `#1338` #2: Stage 2 on strictly RO `/` MUST mount writable `tmpfs` (`0755 root:root`,
    //    `nosuid,nodev`) at `/mnt` with pre-created `local`, `shared`, `public`, `sysroots` so
    //    `sysrootctl attach` creating `/mnt/sysroots/<org>/<ns>/<slug>` succeeds while `/` is EROFS!
    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-mnt",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-p4-r2-legacy".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    let legacy_vol = boot.mounted_root().unwrap().volume_uuid.clone();
    assert_eq!(legacy_vol, "vol-p4-r2-legacy");

    let mnt_sfs = vfs::now_or_never(boot.vfs().statfs(1, vfs::StartAnchor::Root, "/mnt"))
        .unwrap()
        .unwrap();
    assert_eq!(
        mnt_sfs.f_type,
        vfs::FsType::TmpFs.magic(),
        "/mnt must be mounted on a writable tmpfs"
    );
    let mnt_st = vfs::now_or_never(boot.stat_sudo("/mnt", false))
        .unwrap()
        .unwrap();
    assert_eq!(mnt_st.uid, 0);
    assert_eq!(mnt_st.gid, 0);
    assert_eq!(mnt_st.mode & 0o7777, 0o755);
    for sub in ["/mnt/local", "/mnt/shared", "/mnt/public", "/mnt/sysroots"] {
        let st = vfs::now_or_never(boot.stat_sudo(sub, false))
            .unwrap()
            .unwrap();
        assert_eq!(st.kind(), abi::S_IFDIR, "missing {sub} in /mnt tmpfs");
    }
    for dir in [
        "/mnt/sysroots/acme",
        "/mnt/sysroots/acme/prod",
        "/mnt/sysroots/acme/prod/app",
    ] {
        vfs::now_or_never(boot.mkdir_sudo(dir, 0o755))
            .unwrap()
            .unwrap();
    }
    // `/` itself MUST remain strictly read-only (`EROFS`).
    assert_eq!(
        vfs::now_or_never(boot.write_file_sudo("/ro-root-probe", b"nope", 0o644))
            .unwrap()
            .unwrap_err(),
        Errno::EROFS
    );
    // `B9`: In `Stage2`, `recovery_reset_legacy_root` MUST be rejected (`EPERM`).
    assert_eq!(
        vfs::now_or_never(boot.recovery_reset_legacy_root(&legacy_vol))
            .unwrap()
            .unwrap_err(),
        Errno::EPERM
    );

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot);

    // 2. Seed an unrelated persistent volume AND downgrade `legacy_vol` by clearing its
    //    `trusted.cowfs.layout` xattr so it triggers `AmutableLegacyEtcResetRequired`.
    let unrelated_vol = VolumeId("vol-unrelated-keep".into());
    vfs::now_or_never(cowfs::CowFs::format_volume(
        head.as_ref(),
        pack.as_ref(),
        unrelated_vol.clone(),
        0,
        0,
        0o755,
        clk(),
    ))
    .unwrap()
    .unwrap();
    {
        let root_fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(legacy_vol.clone()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(root_fs.removexattr(
            &vfs::Cred::root(),
            &root_fs.root(),
            abi::volume::XATTR_COWFS_LAYOUT_VERSION,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(root_fs.close_clean()).unwrap().unwrap();
    }

    let legacy_profile = BootProfile {
        root: RootSpec::CowFs {
            volume_uuid: Some(legacy_vol.clone()),
            writer_mode: BootWriterMode::Exclusive,
        },
        default_user: "user".into(),
        ..BootProfile::default()
    };
    let mut rec_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-cutover",
        legacy_profile,
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not auto-provision while in legacy recovery"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(rec_boot.stage(), BootStage::Stage1Recovery);
    assert!(matches!(
        rec_boot.recovery().unwrap().reason,
        RecoveryReason::AmutableLegacyEtcResetRequired { .. }
    ));

    // 3. `B9`: Reject arbitrary volume deletion (`EPERM`) and ESP deletion (`EINVAL`)!
    assert_eq!(
        vfs::now_or_never(rec_boot.recovery_reset_legacy_root("vol-unrelated-keep"))
            .unwrap()
            .unwrap_err(),
        Errno::EPERM,
        "must reject deleting unrelated volume in legacy recovery"
    );
    assert!(
        vfs::now_or_never(head.read_head(&unrelated_vol))
            .unwrap()
            .is_ok(),
        "unrelated volume must remain untouched"
    );
    assert_eq!(
        vfs::now_or_never(rec_boot.recovery_reset_legacy_root(abi::boot::ESP_VOLUME_ID))
            .unwrap()
            .unwrap_err(),
        Errno::EINVAL,
        "must reject deleting ESP volume"
    );

    // 4. `B9` + `H9`: Reset exact failing legacy volume -> deletes `legacy_vol`, resets
    //    `boot_profile.default_user == "root"` and `volume_uuid == None`, resets ESP `os-local.conf`
    //    to `UUID=auto`, and immediately re-boots into Stage 2 (matching `OfflineBootRuntime::reset_legacy_root_volume`)!
    vfs::now_or_never(rec_boot.recovery_reset_legacy_root(&legacy_vol))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(head.read_head(&VolumeId(legacy_vol.clone())))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT
    );
    assert!(
        vfs::now_or_never(head.read_head(&unrelated_vol))
            .unwrap()
            .is_ok()
    );
    assert_eq!(rec_boot.boot_profile().default_user, "root");
    assert_eq!(
        rec_boot.boot_profile().root,
        RootSpec::CowFs {
            volume_uuid: None,
            writer_mode: BootWriterMode::Exclusive,
        }
    );
    // Exact `OfflineBootRuntime::reset_legacy_root_volume` continuation on the SAME runtime!
    let next_stage = vfs::now_or_never(
        rec_boot.prepare_cowfs_root(|| "vol-p4-r2-fresh-root".to_string()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(next_stage, BootStage::Stage1);
    vfs::now_or_never(rec_boot.switch_root(
        1,
        "/sysroot",
        "/sbin/init",
        &["/sbin/init".to_string()],
    ))
    .unwrap()
    .unwrap();
    assert_eq!(rec_boot.stage(), BootStage::Stage2);
    assert_eq!(
        rec_boot.mounted_root().unwrap().volume_uuid,
        "vol-p4-r2-fresh-root"
    );
    // ESP `os-local.conf` was reset to `root=cowfs:UUID=auto` (never stuck on `legacy_vol`).
    let loader_entry = String::from_utf8(
        vfs::now_or_never(rec_boot.read_file("/boot/loader/entries/os-local.conf"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(!loader_entry.contains(&legacy_vol));
    assert!(loader_entry.contains("root=cowfs:UUID=auto"));

    let _ = vfs::now_or_never(rec_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_r2_b2_b4_h1_h2_h6_homed_atomic_lifecycle_and_ns_propagation() {
    use abi::homed::{
        HOMED_LUKS_CIPHER, HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_RECORD_FORMAT, HOMED_RECORD_VERSION,
        HOMED_SIG_ALG_ML_DSA_87, HOMED_USERDB_PASSWD, HomedExportReq, HomedImportReq,
        HomedPasswdReq, HomedPrivileged, HomedRecord, HomedSignature, HomedSignerKey,
        HomedStorage, HomedUpdateReq, SignedHomedRecord, encode_homed_privileged,
    };
    use os_client_kernel::homed_bridge::{
        activate_homed_user_in_namespaces, activate_homed_user_local, create_homed_user_local,
        deactivate_homed_user_core, deactivate_homed_user_with_namespaces,
        enroll_homed_signer_core, export_homed_user_core, import_homed_user_local,
        passwd_homed_user_core, update_homed_user_core,
    };

    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_026_000);

    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-homed",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || "vol-p4-r2-homed".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);

    // Enroll trusted ML-DSA-87 signer (`seed = [0x11; 32]`).
    let trusted_seed = [0x11u8; image::ML_DSA_87_SEED_LEN];
    let trusted_pk = image::mldsa87_public_key_from_seed(&trusted_seed);
    let trusted_kid = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &trusted_pk);
    let signer_key = HomedSignerKey {
        key_id: trusted_kid.clone(),
        alg: HOMED_SIG_ALG_ML_DSA_87.into(),
        public_key_b64: image::b64url_encode(&trusted_pk),
        label: Some("r2-homed-admin".into()),
        revoked: false,
    };
    vfs::now_or_never(enroll_homed_signer_core(
        boot.vfs(),
        boot.homed_state(),
        &signer_key,
    ))
    .unwrap()
    .unwrap();

    let old_pass = "alice-luks2-passphrase-123";
    let new_pass = "alice-rotated-passphrase-456";
    let old_priv = HomedPrivileged {
        hashed_password: vec![kernel::accounts::hash_password(old_pass, [0xAAu8; 16])],
    };
    let new_priv = HomedPrivileged {
        hashed_password: vec![kernel::accounts::hash_password(new_pass, [0xBBu8; 16])],
    };
    let old_sha = image::digest(&encode_homed_privileged(&old_priv).unwrap());
    let new_sha = image::digest(&encode_homed_privileged(&new_priv).unwrap());

    let mk_alice_rec = |rev: u64, ts: u64, real_name: &str, member_of: Vec<&str>, sha: &str| {
        HomedRecord {
            format: HOMED_RECORD_FORMAT.into(),
            version: HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid: 60_001,
            gid: 60_001,
            real_name: real_name.into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: member_of.into_iter().map(str::to_string).collect(),
            environment: Vec::new(),
            quota_bytes: None,
            storage: HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "11111111-2222-3333-4444-555555555555".into(),
                luks_cipher: HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            revision: rev,
            last_change_usec: ts,
            privileged_hash_sha384: sha.into(),
        }
    };
    let mk_signed = |record: HomedRecord, sig_b64: &str, priv_opt: Option<HomedPrivileged>| {
        SignedHomedRecord {
            record,
            signature: HomedSignature {
                alg: HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: trusted_kid.clone(),
                sig_b64: sig_b64.into(),
            },
            privileged: priv_opt,
        }
    };

    let alice_r1 = mk_signed(
        mk_alice_rec(1, 1_735_000_000_000_000, "Alice Homed", vec!["wheel"], &old_sha),
        common::homed_vectors::ALICE_REV1_SIG_B64,
        Some(old_priv.clone()),
    );
    let alice_r2_newpw = mk_signed(
        mk_alice_rec(2, 1_735_000_002_000_000, "Alice Homed", vec!["wheel"], &new_sha),
        common::homed_vectors::ALICE_REV2_NEWPW_SIG_B64,
        Some(new_priv.clone()),
    );
    let alice_r2_meta = mk_signed(
        mk_alice_rec(
            2,
            1_735_000_002_000_000,
            "Alice Mutated",
            vec!["wheel", "adm"],
            &new_sha,
        ),
        common::homed_vectors::ALICE_REV2_MUTATED_META_SIG_B64,
        Some(new_priv.clone()),
    );
    let alice_r3_name = mk_signed(
        mk_alice_rec(3, 1_735_000_003_000_000, "Alice Updated", vec!["wheel"], &new_sha),
        common::homed_vectors::ALICE_REV3_UPDATED_NAME_SIG_B64,
        None,
    );
    let alice_r4_inactive = mk_signed(
        mk_alice_rec(4, 1_735_000_004_000_000, "Alice Inactive", vec!["wheel"], &new_sha),
        common::homed_vectors::ALICE_REV4_INACTIVE_SIG_B64,
        None,
    );

    // Create `alice`, write a sentinel file inside `/home/alice`, and deactivate so we can test
    // multi-namespace activation/deactivation propagation (`H1`).
    vfs::now_or_never(create_homed_user_local(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        &alice_r1,
        old_pass.as_bytes(),
        Some(4 * 1024 * 1024),
        true,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot.write_file_sudo(
        "/home/alice/secret.txt",
        b"encrypted-home-data\n",
        0o600,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(deactivate_homed_user_core(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();

    // 1a. `R2-H6`: If mounting `/home/alice` onto a live session namespace fails (here `broken_ns`
    //     has an empty tmpfs over `/home` lacking `/home/alice`), activation MUST propagate the
    //     error AND atomically roll back `sys_ns`, `dm_reg`, and `registry`!
    let (broken_ns, _) = boot.vfs().clone_namespace(&boot.vfs().system_namespace());
    let empty_home_mem = Rc::new(vfs::memfs::MemFs::new(
        abi::fs::FsId("empty-home-r2-h6".into()),
        901,
        0,
        0,
        0o755,
        Box::new(|| (1, 0)),
    ));
    let mut root_cred_h6 = vfs::Cred::root();
    root_cred_h6.umask = 0;
    vfs::now_or_never(boot.vfs().mount_on_namespace(
        &broken_ns,
        &root_cred_h6,
        Rc::new(vfs::MountBacking::new(empty_home_mem, vfs::FsType::TmpFs)),
        None,
        "tmpfs",
        "/home",
        vfs::MountFlags::default(),
        0,
        None,
    ))
    .unwrap()
    .unwrap();
    let act_fail = vfs::now_or_never(activate_homed_user_in_namespaces(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        &[Rc::clone(&broken_ns)],
        "alice",
        Some(old_pass.as_bytes()),
    ))
    .unwrap()
    .expect_err("R2-H6: failed session namespace mount must fail activation");
    assert_eq!(act_fail.errno, Errno::ENOENT);
    assert!(
        boot.dm_reg().get_device("home-alice").is_none(),
        "R2-H6: activation rollback must tear down dm-crypt mapping"
    );
    assert!(
        boot.homed_state().borrow().registry().get_by_name("alice").is_none(),
        "R2-H6: activation rollback must leave registry clean"
    );
    assert_eq!(
        vfs::now_or_never(boot.read_file_sudo("/home/alice/secret.txt"))
            .unwrap()
            .unwrap_err(),
        Errno::ENOENT,
        "R2-H6: activation rollback must detach /home/alice from sys_ns"
    );

    // 1. `H1`: Clone a separate session mount namespace (`sess_pid = 42`), propagate `/home/alice`
    //    activation into BOTH `sys_ns` and `sess_ns`, verify `EBUSY` when ONLY `sess_pid` holds an
    //    open FD in `sess_ns`, and verify clean unmount from BOTH namespaces once closed!
    let sess_pid = 42u32;
    boot.vfs()
        .fork_process(1, sess_pid, abi::contract::unshare_flags::CLONE_NEWNS)
        .unwrap();
    let sess_ns = boot.vfs().process_namespace(sess_pid).unwrap();
    vfs::now_or_never(activate_homed_user_in_namespaces(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        &[Rc::clone(&sess_ns)],
        "alice",
        Some(old_pass.as_bytes()),
    ))
    .unwrap()
    .unwrap();

    let sess_fd = vfs::now_or_never(boot.vfs().openat(
        sess_pid,
        vfs::StartAnchor::Root,
        "/home/alice/secret.txt",
        abi::O_RDONLY,
        0,
    ))
    .unwrap()
    .unwrap();
    let mut sess_buf = [0u8; 64];
    let n = vfs::now_or_never(boot.vfs().pread(sess_pid, sess_fd, &mut sess_buf, 0))
        .unwrap()
        .unwrap();
    assert_eq!(&sess_buf[..n], b"encrypted-home-data\n");

    // Deactivation MUST fail `EBUSY` while `sess_pid` holds open FD in cloned `sess_ns`,
    // leaving `/home/alice` mounted in BOTH namespaces and `dm_reg` intact!
    assert_eq!(
        vfs::now_or_never(deactivate_homed_user_with_namespaces(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &[Rc::clone(&sess_ns)],
            "alice",
            false,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EBUSY
    );
    assert!(boot.dm_reg().get_device("home-alice").is_some());
    assert_eq!(
        vfs::now_or_never(boot.read_file_sudo("/home/alice/secret.txt"))
            .unwrap()
            .unwrap(),
        b"encrypted-home-data\n"
    );

    vfs::now_or_never(boot.vfs().close(sess_pid, sess_fd))
        .unwrap()
        .unwrap();
    vfs::now_or_never(deactivate_homed_user_with_namespaces(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        &[Rc::clone(&sess_ns)],
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();
    assert!(boot.dm_reg().get_device("home-alice").is_none());
    assert_eq!(
        vfs::now_or_never(boot.vfs().openat(
            sess_pid,
            vfs::StartAnchor::Root,
            "/home/alice/secret.txt",
            abi::O_RDONLY,
            0,
        ))
        .unwrap()
        .unwrap_err(),
        Errno::ENOENT
    );

    // 2. `B4` + `B2` (`passwd_homed_user_core`): authorization, non-password metadata lock,
    //    old-pw check, monotonic revision, LUKS2 failure rollback, and self-service rotation!
    vfs::now_or_never(activate_homed_user_local(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        Some(old_pass.as_bytes()),
    ))
    .unwrap()
    .unwrap();

    // R2-H2: Non-root callers (even matching active UID `60001`!) MUST be rejected with `EPERM`!
    assert_eq!(
        vfs::now_or_never(passwd_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            60_002,
            HomedPasswdReq {
                user_name: "alice".into(),
                old_passphrase: old_pass.into(),
                new_passphrase: new_pass.into(),
                signed_record: alice_r2_newpw.clone(),
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EPERM
    );
    assert_eq!(
        vfs::now_or_never(passwd_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            60_001,
            HomedPasswdReq {
                user_name: "alice".into(),
                old_passphrase: old_pass.into(),
                new_passphrase: new_pass.into(),
                signed_record: alice_r2_meta,
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EPERM
    );
    assert_eq!(
        vfs::now_or_never(passwd_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            60_001,
            HomedPasswdReq {
                user_name: "alice".into(),
                old_passphrase: old_pass.into(),
                new_passphrase: new_pass.into(),
                signed_record: alice_r2_newpw.clone(),
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EPERM
    );
    // Wrong old passphrase (as root) -> `EACCES`!
    assert_eq!(
        vfs::now_or_never(passwd_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            0,
            HomedPasswdReq {
                user_name: "alice".into(),
                old_passphrase: "wrong-old-passphrase".into(),
                new_passphrase: new_pass.into(),
                signed_record: alice_r2_newpw.clone(),
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    // Non-monotonic revision (`revision == 1 <= 1`, as root) -> `EACCES`!
    assert_eq!(
        vfs::now_or_never(passwd_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            0,
            HomedPasswdReq {
                user_name: "alice".into(),
                old_passphrase: old_pass.into(),
                new_passphrase: old_pass.into(),
                signed_record: alice_r1.clone(),
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    // Simulated Phase 1 LUKS2 failure -> fails BEFORE Phase 2 `~/.identity` write so `revision == 1` stays intact!
    vfs::now_or_never(boot.vfs().renameat(
        1,
        vfs::StartAnchor::Root,
        "/home/alice.home",
        vfs::StartAnchor::Root,
        "/home/alice.home.tmp-hide",
        vfs::RenameFlags::empty(),
    ))
    .unwrap()
    .unwrap();
    let failed_pw = vfs::now_or_never(passwd_homed_user_core(
        boot.vfs(),
        boot.homed_state(),
        0,
        HomedPasswdReq {
            user_name: "alice".into(),
            old_passphrase: old_pass.into(),
            new_passphrase: new_pass.into(),
            signed_record: alice_r2_newpw.clone(),
        },
    ))
    .unwrap();
    assert!(failed_pw.is_err());
    vfs::now_or_never(boot.vfs().renameat(
        1,
        vfs::StartAnchor::Root,
        "/home/alice.home.tmp-hide",
        vfs::StartAnchor::Root,
        "/home/alice.home",
        vfs::RenameFlags::empty(),
    ))
    .unwrap()
    .unwrap();
    let rolled_back_id: SignedHomedRecord = serde_json::from_slice(
        &vfs::now_or_never(boot.read_file_sudo("/home/alice/.identity"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        rolled_back_id.record.revision, 1,
        "Phase 1 LUKS2 failure must leave ~/.identity untouched at revision 1"
    );

    // R2-B2: `HOMED_IOC_UPDATE` MUST reject a signed record with a changed `privileged_hash_sha384`
    // or non-matching `privileged.hashed_password` (`Errno::EPERM`) so LUKS2 cannot be locked out!
    assert_eq!(
        vfs::now_or_never(update_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            HomedUpdateReq {
                signed_record: alice_r2_newpw.clone(),
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EPERM
    );

    // Admin (`caller_uid == 0`) 3-phase crash-safe rotation `rev 1 -> 2` cleanly!
    let (rot_uid, rot_resp) = vfs::now_or_never(passwd_homed_user_core(
        boot.vfs(),
        boot.homed_state(),
        0,
        HomedPasswdReq {
            user_name: "alice".into(),
            old_passphrase: old_pass.into(),
            new_passphrase: new_pass.into(),
            signed_record: alice_r2_newpw,
        },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(rot_uid, 60_001);
    assert_eq!(rot_resp.revision, 2);

    // R2-B2: Verify Phase 3 left exactly 1 live keyslot (old keyslot wiped!) AND the updated
    // `os.homed` token carries `"keyslots": []` in the LUKS2 dual header!
    let img_bytes = vfs::now_or_never(boot.read_file_sudo("/home/alice.home"))
        .unwrap()
        .unwrap();
    let luks_info = os_luks2::inspect_from_reader(&mut std::io::Cursor::new(&img_bytes)).unwrap();
    let luks_tokens = os_luks2::read_tokens(&mut std::io::Cursor::new(&img_bytes)).unwrap();
    assert_eq!(
        luks_info.keyslots.len(),
        1,
        "R2-B2: Phase 3 must wipe the old LUKS2 keyslot leaving only the new keyslot"
    );
    assert_ne!(
        luks_info.keyslots[0].id, "0",
        "R2-B2: surviving keyslot should be the freshly added Phase 1 slot (not killed slot 0)"
    );
    let homed_tok = luks_tokens
        .get("0")
        .expect("os.homed token '0' must exist after Phase 3");
    assert_eq!(
        homed_tok.get("keyslots"),
        Some(&serde_json::json!([])),
        "R2-B2: updated os.homed token must have keyslots: []"
    );

    // Deactivate: old passphrase MUST now fail `EACCES`, new passphrase MUST activate cleanly!
    vfs::now_or_never(deactivate_homed_user_core(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(activate_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            "alice",
            Some(old_pass.as_bytes()),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    vfs::now_or_never(activate_homed_user_local(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        Some(new_pass.as_bytes()),
    ))
    .unwrap()
    .unwrap();

    // 3. `B2` (`update_homed_user_core`): active rollback on LUKS2 error, active success `rev 2 -> 3`,
    //    and inactive LUKS2 user rejected with `EBUSY`!
    vfs::now_or_never(boot.vfs().renameat(
        1,
        vfs::StartAnchor::Root,
        "/home/alice.home",
        vfs::StartAnchor::Root,
        "/home/alice.home.tmp-hide",
        vfs::RenameFlags::empty(),
    ))
    .unwrap()
    .unwrap();
    assert!(
        vfs::now_or_never(update_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            HomedUpdateReq {
                signed_record: alice_r3_name.clone(),
            },
        ))
        .unwrap()
        .is_err()
    );
    vfs::now_or_never(boot.vfs().renameat(
        1,
        vfs::StartAnchor::Root,
        "/home/alice.home.tmp-hide",
        vfs::StartAnchor::Root,
        "/home/alice.home",
        vfs::RenameFlags::empty(),
    ))
    .unwrap()
    .unwrap();
    let rolled_back_id2: SignedHomedRecord = serde_json::from_slice(
        &vfs::now_or_never(boot.read_file_sudo("/home/alice/.identity"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rolled_back_id2.record.revision, 2);

    let upd = vfs::now_or_never(update_homed_user_core(
        boot.vfs(),
        boot.homed_state(),
        HomedUpdateReq {
            signed_record: alice_r3_name,
        },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(upd.user.revision, 3);
    let userdb_after_upd = String::from_utf8(
        vfs::now_or_never(boot.read_file(HOMED_USERDB_PASSWD))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(userdb_after_upd.contains("Alice Updated"));

    vfs::now_or_never(deactivate_homed_user_core(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();
    // Inactive LUKS2 user `HOMED_IOC_UPDATE` MUST fail closed with `EBUSY`!
    assert_eq!(
        vfs::now_or_never(update_homed_user_core(
            boot.vfs(),
            boot.homed_state(),
            HomedUpdateReq {
                signed_record: alice_r4_inactive,
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EBUSY
    );

    // 4. `H6` (`export_homed_user_core` & `import_homed_user_local`): atomic temp+fsync+rename export,
    //    and TOCTOU-free copy-first validation on import (alignment, symlink, LUKS2 UUID mismatch,
    //    NOREPLACE collision, and successful import+activate)!
    let exp = vfs::now_or_never(export_homed_user_core(
        boot.vfs(),
        boot.homed_state(),
        HomedExportReq {
            user_name: "alice".into(),
            dest_path: "/var/alice-export.home".into(),
        },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(exp.bytes_written, 4 * 1024 * 1024);
    let exp_bytes = vfs::now_or_never(boot.read_file_sudo("/var/alice-export.home"))
        .unwrap()
        .unwrap();
    assert_eq!(exp.sha384, image::digest(&exp_bytes));

    // Reject out-of-bounds source (`4097` B -> `EFBIG`) AND in-bounds non-4096-aligned source
    // (`2 MiB + 1` B -> `EINVAL`), leaving zero leftover temp files in `/home`.
    vfs::now_or_never(boot.write_file_sudo("/var/too-small.home", &vec![0u8; 4097], 0o600))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(import_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &[],
            HomedImportReq {
                src_path: "/var/too-small.home".into(),
                overwrite: false,
                activate: false,
                passphrase: None,
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EFBIG
    );
    vfs::now_or_never(boot.write_file_sudo(
        "/var/unaligned.home",
        &vec![0u8; 2 * 1024 * 1024 + 1],
        0o600,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(import_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &[],
            HomedImportReq {
                src_path: "/var/unaligned.home".into(),
                overwrite: false,
                activate: false,
                passphrase: None,
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EINVAL
    );
    let home_entries = vfs::now_or_never(boot.vfs().readdir(1, vfs::StartAnchor::Root, "/home"))
        .unwrap()
        .unwrap();
    assert!(
        !home_entries.iter().any(|e| e.name.starts_with(".import.")),
        "failed import must unlink temp file"
    );

    // Reject symlink source with `ELOOP`.
    vfs::now_or_never(boot.vfs().symlinkat(
        1,
        "/var/alice-export.home",
        vfs::StartAnchor::Root,
        "/var/alice-link.home",
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(import_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &[],
            HomedImportReq {
                src_path: "/var/alice-link.home".into(),
                overwrite: false,
                activate: false,
                passphrase: None,
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::ELOOP
    );

    // Reject LUKS2 header `luks_uuid` mismatch against signed token (`EACCES`)!
    {
        let mut mismatch_img = exp_bytes.clone();
        let info = {
            let mut cur = std::io::Cursor::new(&mismatch_img);
            os_luks2::inspect_from_reader(&mut cur).unwrap()
        };
        let data_off = info.data_offset as usize;
        let charlie_rec = HomedRecord {
            format: HOMED_RECORD_FORMAT.into(),
            version: HOMED_RECORD_VERSION,
            user_name: "charlie".into(),
            uid: 60_003,
            gid: 60_003,
            real_name: "Charlie Mismatch".into(),
            home_directory: "/home/charlie".into(),
            shell: "/bin/sh".into(),
            member_of: Vec::new(),
            environment: Vec::new(),
            quota_bytes: None,
            storage: HomedStorage::Luks2 {
                image_path: "/home/charlie.home".into(),
                luks_uuid: "99999999-8888-7777-6666-555555555555".into(),
                luks_cipher: HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            revision: 1,
            last_change_usec: 1_735_000_000_000_000,
            privileged_hash_sha384: old_sha,
        };
        let tok_val = serde_json::json!({
            "type": HOMED_RECORD_FORMAT,
            "keyslots": [],
            "record": charlie_rec,
            "signature": HomedSignature {
                alg: HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: trusted_kid,
                sig_b64: common::homed_vectors::CHARLIE_WRONG_UUID_SIG_B64.into(),
            },
        });
        let mut cur = std::io::Cursor::new(&mut mismatch_img[..data_off]);
        os_luks2::write_token(&mut cur, "0", tok_val).unwrap();
        vfs::now_or_never(boot.write_file_sudo("/var/charlie-mismatch.home", &mismatch_img, 0o600))
            .unwrap()
            .unwrap();
        assert_eq!(
            vfs::now_or_never(import_homed_user_local(
                boot.vfs(),
                boot.dm_reg(),
                boot.homed_state(),
                &[],
                HomedImportReq {
                    src_path: "/var/charlie-mismatch.home".into(),
                    overwrite: false,
                    activate: false,
                    passphrase: None,
                },
            ))
            .unwrap()
            .unwrap_err()
            .errno,
            Errno::EACCES
        );
    }

    // Reject colliding `/home/alice.home` when `overwrite == false` (`EEXIST`).
    assert_eq!(
        vfs::now_or_never(import_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            &[],
            HomedImportReq {
                src_path: "/var/alice-export.home".into(),
                overwrite: false,
                activate: false,
                passphrase: None,
            },
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EEXIST
    );

    // Unlink `/home/alice.home`, import + activate cleanly -> restores `/home/alice/secret.txt`!
    vfs::now_or_never(boot.vfs().unlinkat(
        1,
        vfs::StartAnchor::Root,
        "/home/alice.home",
        false,
    ))
    .unwrap()
    .unwrap();
    let imp = vfs::now_or_never(import_homed_user_local(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        &[],
        HomedImportReq {
            src_path: "/var/alice-export.home".into(),
            overwrite: false,
            activate: true,
            passphrase: Some(new_pass.into()),
        },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(imp.user.user_name, "alice");
    assert_eq!(imp.user.revision, 3);
    assert_eq!(
        vfs::now_or_never(boot.read_file_sudo("/home/alice/secret.txt"))
            .unwrap()
            .unwrap(),
        b"encrypted-home-data\n"
    );

    // 5. `H2`: Tamper `~/.identity` mode to `0o644` inside encrypted `CowFs`, commit & deactivate ->
    //    pre-mount verification MUST fail closed (`EACCES`) BEFORE mounting `/home/alice` into VFS!
    {
        let id_fd = vfs::now_or_never(boot.vfs().openat(
            1,
            vfs::StartAnchor::Root,
            "/home/alice/.identity",
            abi::O_RDWR | abi::O_NOFOLLOW,
            0,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(boot.vfs().fsetattr(
            1,
            id_fd,
            &vfs::SetAttr {
                mode: Some(0o644),
                ..vfs::SetAttr::default()
            },
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(boot.vfs().close(1, id_fd))
            .unwrap()
            .unwrap();
    }
    vfs::now_or_never(deactivate_homed_user_core(
        boot.vfs(),
        boot.dm_reg(),
        boot.homed_state(),
        "alice",
        false,
    ))
    .unwrap()
    .unwrap();
    let home_dir_dev = vfs::now_or_never(boot.stat_sudo("/home", false))
        .unwrap()
        .unwrap()
        .dev;
    assert_eq!(
        vfs::now_or_never(activate_homed_user_local(
            boot.vfs(),
            boot.dm_reg(),
            boot.homed_state(),
            "alice",
            Some(new_pass.as_bytes()),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    assert!(boot.dm_reg().get_device("home-alice").is_none());
    if let Ok(alice_st) = vfs::now_or_never(boot.stat_sudo("/home/alice", false)).unwrap() {
        assert_eq!(
            alice_st.dev, home_dir_dev,
            "failed pre-mount verification must never attach a mount at /home/alice"
        );
    }

    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
}

#[test]
fn phase4_r2_h1_h3_h4_h5_h7_h8_extensions_volatile_and_trust_anchors() {
    use abi::ext_ctl::{ExtensionClass, ExtensionScope};
    use abi::homed::{HOMED_SIG_ALG_ML_DSA_87, HomedSignerKey};
    use cowfs::archive_pack::{
        CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
    };
    use image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};
    use os_client_kernel::ext_bridge::{
        build_hierarchy_overlay, list_extensions_core, load_effective_publisher_pins,
        merge_or_refresh_extensions_in_namespaces, unmerge_extensions_in_namespaces,
        validate_extension_tree,
    };
    use os_client_kernel::homed_bridge::{
        enroll_homed_signer_core, enroll_homed_signer_volatile_checked,
    };

    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_027_000);
    let now_u64 = 1_735_027_000u64;

    // 1. `H8`: `validate_extension_tree` rejects SUID/SGID, non-0:0 char device, FIFO, socket,
    //    and `/opt/private` whiteout; `build_hierarchy_overlay("/usr"|"/opt")` enforces `MS_NOSUID`!
    struct VecReader(Vec<u8>);
    impl cowtree::archive::ArchiveReader for VecReader {
        fn size(&self) -> BoxFuture<'_, u64> {
            let n = self.0.len() as u64;
            Box::pin(async move { Ok(n) })
        }
        fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
            Box::pin(async move {
                let s = offset as usize;
                Ok(self.0[s..s + len].to_vec())
            })
        }
    }
    let mk_file = |path: &str, mode: u16, data: &[u8]| CowPackEntry {
        path: path.into(),
        kind: CowPackEntryKind::File(data.to_vec()),
        mode,
        uid: 0,
        gid: 0,
        mtime: Timespec { sec: 0, nsec: 0 },
        xattrs: BTreeMap::new(),
    };
    let mut bad_cases: Vec<(&str, ExtensionClass, Vec<CowPackEntry>)> = vec![
        (
            "suid",
            ExtensionClass::Sysext,
            vec![mk_file("usr/bin/suid-tool", 0o4755, WASM_STUB)],
        ),
        (
            "sgid",
            ExtensionClass::Sysext,
            vec![mk_file("usr/bin/sgid-tool", 0o2755, WASM_STUB)],
        ),
        (
            "opt-private-whiteout",
            ExtensionClass::Sysext,
            vec![CowPackEntry {
                path: "opt/private".into(),
                kind: CowPackEntryKind::Whiteout,
                mode: 0,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            }],
        ),
        (
            "opt-private-child-whiteout",
            ExtensionClass::Sysext,
            vec![CowPackEntry {
                path: "opt/private/wipe".into(),
                kind: CowPackEntryKind::Whiteout,
                mode: 0,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            }],
        ),
        // R2-H14: Chained multi-hop symlink escaping `/etc` into `/var/evil`.
        (
            "chained-symlink-escape",
            ExtensionClass::Confext,
            vec![
                CowPackEntry {
                    path: "etc/a/b/c/l1".into(),
                    kind: CowPackEntryKind::Symlink("/etc/x".into()),
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime: Timespec { sec: 0, nsec: 0 },
                    xattrs: BTreeMap::new(),
                },
                CowPackEntry {
                    path: "etc/a/b/c/l2".into(),
                    kind: CowPackEntryKind::Symlink("l1/../../var/evil".into()),
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime: Timespec { sec: 0, nsec: 0 },
                    xattrs: BTreeMap::new(),
                },
            ],
        ),
        // R2-H14: Chained multi-hop symlink targeting protected `/etc/os/homed-keys`.
        (
            "chained-symlink-protected",
            ExtensionClass::Confext,
            vec![
                CowPackEntry {
                    path: "etc/l1".into(),
                    kind: CowPackEntryKind::Symlink("/etc/os/sub".into()),
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime: Timespec { sec: 0, nsec: 0 },
                    xattrs: BTreeMap::new(),
                },
                CowPackEntry {
                    path: "etc/l2".into(),
                    kind: CowPackEntryKind::Symlink("/etc/l1/../homed-keys".into()),
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime: Timespec { sec: 0, nsec: 0 },
                    xattrs: BTreeMap::new(),
                },
            ],
        ),
    ];
    let bad_pack_opts = CowPackOptions {
        allow_setid_bits: true,
        ..CowPackOptions::default()
    };
    for (label, cls, entries) in bad_cases.drain(..) {
        let (raw, _) = pack_entries_to_cowpack_vec(&entries, &bad_pack_opts).unwrap();
        let fs = vfs::now_or_never(cowfs::archive_pack::open_archive_cowfs(
            Rc::new(VecReader(raw)),
            "h8-bad-ext".into(),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        assert!(
            vfs::now_or_never(validate_extension_tree(&fs, cls))
                .unwrap()
                .is_err(),
            "H8: forbidden extension entry '{label}' must fail validation"
        );
    }
    // Also verify non-`0:0` CharDevice and Socket nodes are rejected by `validate_extension_tree`.
    {
        let mut rc = vfs::Cred::root();
        rc.umask = 0;
        let chr_fs = vfs::fs::memfs::MemFs::new(
            vfs::FsId("h8-chr".into()),
            1,
            0,
            0,
            0o755,
            Box::new(move || (now_u64, 0)),
        );
        let usr_e = vfs::now_or_never(chr_fs.mkdir(&rc, &chr_fs.root(), "usr", 0o755))
            .unwrap()
            .unwrap();
        vfs::now_or_never(chr_fs.mknod(&rc, &usr_e.handle, "bad-chr", 0o600, "1:3"))
            .unwrap()
            .unwrap();
        assert!(
            vfs::now_or_never(validate_extension_tree(&chr_fs, ExtensionClass::Sysext))
                .unwrap()
                .is_err(),
            "H8: non-0:0 char device must be rejected"
        );

        let sock_fs = vfs::fs::memfs::MemFs::new(
            vfs::FsId("h8-sock".into()),
            1,
            0,
            0,
            0o755,
            Box::new(move || (now_u64, 0)),
        );
        let usr_s = vfs::now_or_never(sock_fs.mkdir(&rc, &sock_fs.root(), "usr", 0o755))
            .unwrap()
            .unwrap();
        vfs::now_or_never(sock_fs.mksock(&rc, &usr_s.handle, "bad-sock", 0o644))
            .unwrap()
            .unwrap();
        assert!(
            vfs::now_or_never(validate_extension_tree(&sock_fs, ExtensionClass::Sysext))
                .unwrap()
                .is_err(),
            "H8: socket entry must be rejected"
        );
    }
    let dummy_mem = Rc::new(vfs::fs::memfs::MemFs::new(
        vfs::FsId("h8-dummy".into()),
        1,
        0,
        0,
        0o755,
        Box::new(move || (now_u64, 0)),
    ));
    let dummy_layer = vfs::OverlayLayer {
        fs: dummy_mem.clone() as Rc<dyn vfs::Filesystem>,
        root: dummy_mem.root(),
        label: "h8-dummy".into(),
    };
    for target in ["/usr", "/opt", "/etc"] {
        let (_backing, flags, locked) =
            build_hierarchy_overlay(target, vec![dummy_layer.clone()], None).unwrap();
        assert!(flags.nosuid, "{target} overlay must set MS_NOSUID");
        assert!(
            (locked & abi::contract::mount_flags::MS_NOSUID) != 0,
            "{target} overlay must lock MS_NOSUID"
        );
    }

    // Dual-PQC publisher keypair pinned on ESP for `H1`, `H5`, `H7`.
    let mldsa_seed = [0x41u8; image::ML_DSA_87_SEED_LEN];
    let slh_sk: [u8; image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = image::unhex::<128>(
        "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
         61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
         6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
         a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
    )
    .unwrap();
    let mldsa_pk = image::mldsa87_public_key_from_seed(&mldsa_seed);
    let slh_pk = image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
    let pub_key_id = "r2-pub-k1".to_string();
    let pin = PublisherPin {
        key_id: pub_key_id.clone(),
        mldsa_87_pk_b64: image::b64url_encode(&mldsa_pk),
        slh_dsa_sha2_256s_pk_b64: image::b64url_encode(&slh_pk),
        scope: CatalogScope::Private,
        publisher: "r2-pub".into(),
        revoked: false,
    };
    let pins_json = serde_json::to_vec(&vec![pin]).unwrap();

    let build_signed_ddi = |kind: DdiKind, slug: &str, version: &str, entries: &[CowPackEntry]| {
        let (raw, res) = pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
        let manifest = CatalogDdiManifestV4 {
            schema_version: image::CATALOG_DDI_VERSION,
            publisher: "r2-pub".into(),
            scope: CatalogScope::Private,
            kind,
            slug: slug.into(),
            version: version.into(),
            publisher_key_id: pub_key_id.clone(),
            key_epoch: 1,
            root_digest_sha384: res.root_digest.to_hex(),
            encryption_mode: None,
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw.len() as u64),
            created_at: Some(now_u64),
            release_seq: None,
        };
        let man_bytes = serde_json::to_vec(&manifest).unwrap();
        let sig = image::sign_catalog_ddi_v4(&man_bytes, &mldsa_seed, &slh_sk).unwrap();
        let sig_bytes = serde_json::to_vec(&sig).unwrap();
        (raw, man_bytes, sig_bytes)
    };

    let (cfg_raw, cfg_man, cfg_sig) = build_signed_ddi(
        DdiKind::Confext,
        "10-r2cfg",
        "1.0.0",
        &[
            mk_file(
                "etc/extension-release.d/extension-release.10-r2cfg",
                0o644,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
            ),
            mk_file("etc/r2-ext.conf", 0o644, b"from-r2-confext\n"),
        ],
    );
    let (sys_raw, sys_man, sys_sig) = build_signed_ddi(
        DdiKind::Sysext,
        "20-r2sys",
        "1.0.0",
        &[
            mk_file(
                "usr/lib/extension-release.d/extension-release.20-r2sys",
                0o644,
                b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n",
            ),
            mk_file("usr/bin/r2-tool", 0o755, WASM_STUB),
            mk_file("opt/r2-app/data", 0o644, b"from-r2-sysext\n"),
        ],
    );

    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-ext",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || "vol-p4-r2-ext".to_string(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    // R2-B5: Non-volatile boot keeps `Vfs::volatile_overlay_allowed() == false`.
    assert!(
        !boot.vfs().volatile_overlay_allowed(),
        "R2-B5: non-volatile boot must keep Vfs::volatile_overlay_allowed == false"
    );
    let vol_uuid = boot.mounted_root().unwrap().volume_uuid.clone();

    vfs::now_or_never(boot.write_file_sudo("/boot/publisher-pins.json", &pins_json, 0o644))
        .unwrap()
        .unwrap();
    // R2-H3: Because Stage 0 recorded `EspPinBootState::Absent`, writing `/boot/publisher-pins.json`
    // post-boot MUST be rejected with `EACCES`!
    assert_eq!(
        vfs::now_or_never(list_extensions_core(
            boot.vfs(),
            boot.ext_state(),
            ExtensionClass::Confext,
            0,
            None,
            now_u64,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES,
        "R2-H3: post-boot /boot/publisher-pins.json creation when Stage 0 saw Absent must fail closed"
    );
    let pins_sha384_bytes: [u8; 48] = {
        use sha2::{Digest as _, Sha384};
        Sha384::digest(&pins_json).into()
    };
    boot.ext_state()
        .borrow_mut()
        .set_esp_publisher_pins_state(os_client_kernel::ext_bridge::EspPinBootState::Present(
            pins_sha384_bytes,
        ));
    for dir in ["/var/lib", "/var/lib/confexts", "/var/lib/extensions"] {
        let _ = vfs::now_or_never(boot.mkdir_sudo(dir, 0o755)).unwrap();
    }
    for (p, b) in [
        ("/var/lib/confexts/10-r2cfg.raw", &cfg_raw),
        ("/var/lib/confexts/10-r2cfg.manifest.json", &cfg_man),
        ("/var/lib/confexts/10-r2cfg.sig.json", &cfg_sig),
        ("/var/lib/extensions/20-r2sys.raw", &sys_raw),
        ("/var/lib/extensions/20-r2sys.manifest.json", &sys_man),
        ("/var/lib/extensions/20-r2sys.sig.json", &sys_sig),
    ] {
        vfs::now_or_never(boot.write_file_sudo(p, b, 0o644))
            .unwrap()
            .unwrap();
    }

    // 2. `H7`: Offline `list_extensions_core` (with `boot_trust: None`, `fallback_trust: None`)
    //    verifies publisher-pinned extensions using `empty_v4_trust()`!
    let list_root = vfs::now_or_never(list_extensions_core(
        boot.vfs(),
        boot.ext_state(),
        ExtensionClass::Confext,
        0,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    assert!(
        list_root
            .candidates
            .iter()
            .any(|c| c.name == "10-r2cfg" && c.verified && c.selected),
        "H7: offline publisher-pinned extension must verify under empty_v4_trust"
    );

    // Unprivileged `list_extensions_core` caps candidate scan budget at `32`.
    for i in 0..35 {
        let dummy_path = format!("/var/lib/confexts/zz-dummy-{i:02}.raw");
        vfs::now_or_never(boot.write_file_sudo(&dummy_path, b"not-a-cowpack", 0o644))
            .unwrap()
            .unwrap();
    }
    let list_unpriv = vfs::now_or_never(list_extensions_core(
        boot.vfs(),
        boot.ext_state(),
        ExtensionClass::Confext,
        60_001,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    let budget_rejected = list_unpriv
        .candidates
        .iter()
        .filter(|c| {
            c.rejection_reason
                .as_deref()
                .is_some_and(|r| r.contains("budget exceeded (32 candidates)"))
        })
        .count();
    assert!(
        budget_rejected >= 1,
        "H7/R2-M13: unprivileged EXT_IOC_LIST must stop past the 32-candidate budget"
    );
    assert!(
        list_unpriv.candidates.len() <= 34,
        "R2-M13: unprivileged EXT_IOC_LIST must bound rejection record allocations (got {})",
        list_unpriv.candidates.len()
    );
    for i in 0..35 {
        let dummy_path = format!("/var/lib/confexts/zz-dummy-{i:02}.raw");
        let _ = vfs::now_or_never(boot.vfs().unlinkat(
            1,
            vfs::StartAnchor::Root,
            &dummy_path,
            false,
        ))
        .unwrap();
    }

    // 3. `H1` [ext]: Fork a cloned session namespace (`sess_pid = 55`) with its own private
    //    `/opt/private` tmpfs mount; merge & unmerge confext/sysext and verify propagation into
    //    `sess_ns` WHILE preserving `/opt/private/session-marker`!
    let sess_pid = 55u32;
    boot.vfs()
        .fork_process(1, sess_pid, abi::contract::unshare_flags::CLONE_NEWNS)
        .unwrap();
    let sess_ns = boot.vfs().process_namespace(sess_pid).unwrap();
    {
        let priv_fs = Rc::new(vfs::fs::memfs::MemFs::new(
            vfs::FsId("sess-opt-priv".into()),
            1,
            0,
            0,
            0o755,
            Box::new(move || (now_u64, 0)),
        ));
        let mut root_cred = vfs::Cred::root();
        root_cred.umask = 0;
        let priv_backing = Rc::new(vfs::MountBacking::new(
            priv_fs as Rc<dyn vfs::Filesystem>,
            vfs::FsType::TmpFs,
        ));
        vfs::now_or_never(boot.vfs().mount_on_namespace(
            &sess_ns,
            &root_cred,
            priv_backing,
            None,
            "tmpfs-opt-priv",
            "/opt/private",
            vfs::MountFlags {
                nosuid: true,
                nodev: true,
                ..vfs::MountFlags::default()
            },
            0,
            None,
        ))
        .unwrap()
        .unwrap();
        let mfd = vfs::now_or_never(boot.vfs().openat(
            sess_pid,
            vfs::StartAnchor::Root,
            "/opt/private/session-marker",
            abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
            0o644,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(boot.vfs().pwrite(sess_pid, mfd, b"keep-me\n", 0))
            .unwrap()
            .unwrap();
        vfs::now_or_never(boot.vfs().close(sess_pid, mfd))
            .unwrap()
            .unwrap();
    }

    let read_as = |pid: u32, path: &str| -> Result<Vec<u8>, Errno> {
        let fd = vfs::now_or_never(boot.vfs().openat(
            pid,
            vfs::StartAnchor::Root,
            path,
            abi::O_RDONLY,
            0,
        ))
        .unwrap()?;
        let mut out = vec![0u8; 128];
        let n = vfs::now_or_never(boot.vfs().pread(pid, fd, &mut out, 0)).unwrap()?;
        let _ = vfs::now_or_never(boot.vfs().close(pid, fd)).unwrap();
        out.truncate(n);
        Ok(out)
    };

    vfs::now_or_never(merge_or_refresh_extensions_in_namespaces(
        boot.vfs(),
        boot.ext_state(),
        &[Rc::clone(&sess_ns)],
        ExtensionClass::Confext,
        ExtensionScope::System,
        None,
        true,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(read_as(sess_pid, "/etc/r2-ext.conf").unwrap(), b"from-r2-confext\n");

    vfs::now_or_never(merge_or_refresh_extensions_in_namespaces(
        boot.vfs(),
        boot.ext_state(),
        &[Rc::clone(&sess_ns)],
        ExtensionClass::Sysext,
        ExtensionScope::System,
        None,
        true,
        None,
        now_u64,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(read_as(sess_pid, "/opt/r2-app/data").unwrap(), b"from-r2-sysext\n");
    assert_eq!(
        read_as(sess_pid, "/opt/private/session-marker").unwrap(),
        b"keep-me\n",
        "H1: session /opt/private mount must survive sysext overlay swap"
    );

    vfs::now_or_never(unmerge_extensions_in_namespaces(
        boot.vfs(),
        boot.ext_state(),
        &[Rc::clone(&sess_ns)],
        ExtensionClass::Sysext,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(read_as(sess_pid, "/opt/r2-app/data").unwrap_err(), Errno::ENOENT);
    assert_eq!(
        read_as(sess_pid, "/opt/private/session-marker").unwrap(),
        b"keep-me\n",
        "H1: session /opt/private mount must survive sysext unmerge"
    );

    // 4. `H5` + `R2-H3`: `load_effective_publisher_pins` enforces `EspPinBootState` (both
    //    `Absent` and `Present([u8; 48])`), non-group/world-writable mode, and `O_NOFOLLOW`!
    assert_eq!(
        vfs::now_or_never(load_effective_publisher_pins(
            boot.vfs(),
            &[],
            os_client_kernel::ext_bridge::EspPinBootState::Present(pins_sha384_bytes),
        ))
        .unwrap()
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        vfs::now_or_never(load_effective_publisher_pins(
            boot.vfs(),
            &[],
            os_client_kernel::ext_bridge::EspPinBootState::Present([0u8; 48]),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    // Pinning `Absent` rejects any file created post-boot at `/boot/publisher-pins.json`!
    assert_eq!(
        vfs::now_or_never(load_effective_publisher_pins(
            boot.vfs(),
            &[],
            os_client_kernel::ext_bridge::EspPinBootState::Absent,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    {
        let pfd = vfs::now_or_never(boot.vfs().openat(
            1,
            vfs::StartAnchor::Root,
            "/boot/publisher-pins.json",
            abi::O_RDWR | abi::O_NOFOLLOW,
            0,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(boot.vfs().fsetattr(
            1,
            pfd,
            &vfs::SetAttr {
                mode: Some(0o666),
                ..vfs::SetAttr::default()
            },
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(boot.vfs().close(1, pfd))
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        vfs::now_or_never(load_effective_publisher_pins(
            boot.vfs(),
            &[],
            os_client_kernel::ext_bridge::EspPinBootState::Present(pins_sha384_bytes),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    vfs::now_or_never(boot.vfs().unlinkat(
        1,
        vfs::StartAnchor::Root,
        "/boot/publisher-pins.json",
        false,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot.vfs().symlinkat(
        1,
        "/var/lib/confexts/10-r2cfg.manifest.json",
        vfs::StartAnchor::Root,
        "/boot/publisher-pins.json",
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vfs::now_or_never(load_effective_publisher_pins(
            boot.vfs(),
            &[],
            os_client_kernel::ext_bridge::EspPinBootState::Present(pins_sha384_bytes),
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::ELOOP
    );
    vfs::now_or_never(boot.vfs().unlinkat(
        1,
        vfs::StartAnchor::Root,
        "/boot/publisher-pins.json",
        false,
    ))
    .unwrap()
    .unwrap();

    // 5. `H4` + `M6`: `MAX_HOMED_SIGNER_PINS` (32) fails closed (`EFBIG`) BEFORE mutating in-memory
    //    `signers`!
    let _ = vfs::now_or_never(boot.mkdir_sudo("/boot/homed-keys", 0o755)).unwrap();
    for i in 0..abi::boot::MAX_HOMED_SIGNER_PINS {
        let dummy = format!("/boot/homed-keys/dummy-{i:02}.json");
        vfs::now_or_never(boot.write_file_sudo(&dummy, b"{}", 0o600))
            .unwrap()
            .unwrap();
    }
    let extra_seed = [0x55u8; image::ML_DSA_87_SEED_LEN];
    let extra_pk = image::mldsa87_public_key_from_seed(&extra_seed);
    let extra_kid = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &extra_pk);
    let extra_signer = HomedSignerKey {
        key_id: extra_kid.clone(),
        alg: HOMED_SIG_ALG_ML_DSA_87.into(),
        public_key_b64: image::b64url_encode(&extra_pk),
        label: Some("overflow-signer".into()),
        revoked: false,
    };
    assert_eq!(
        vfs::now_or_never(enroll_homed_signer_core(
            boot.vfs(),
            boot.homed_state(),
            &extra_signer,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EFBIG
    );
    assert!(
        !boot.homed_state().borrow().signers().is_trusted(&extra_kid),
        "failed signer enrollment must not mutate in-memory signers"
    );
    for i in 0..abi::boot::MAX_HOMED_SIGNER_PINS {
        let dummy = format!("/boot/homed-keys/dummy-{i:02}.json");
        let _ = vfs::now_or_never(boot.vfs().unlinkat(1, vfs::StartAnchor::Root, &dummy, false))
            .unwrap();
    }

    // 6. `H3`: Mandatory `os.sysext=missing-required-ext` oneshot entry MUST fail closed at Stage 2
    //    `switch_root` (`Err(Errno::ENOENT)`) instead of swallowing `auto_merge_stage2_extensions`!
    let h3_entry = format!(
        "title H3 Mandatory Ext\nversion 3.0.0-os\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID={vol_uuid} ro os.sysext=missing-required-ext quiet\n"
    );
    vfs::now_or_never(boot.write_file_sudo(
        "/boot/loader/entries/h3-fail.conf",
        h3_entry.as_bytes(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot.write_file_sudo("/boot/loader/oneshot", b"h3-fail.conf\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot.esp_cowfs().unwrap().commit_tx_group())
        .unwrap()
        .unwrap();
    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot);

    let h3_res = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-h3",
        BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some(vol_uuid.clone()),
                writer_mode: BootWriterMode::Exclusive,
            },
            ..BootProfile::default()
        },
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision"),
    ))
    .unwrap();
    assert_eq!(
        h3_res.err(),
        Some(Errno::ENOENT),
        "H3: missing mandatory os.sysext selector must fail closed instead of being swallowed"
    );

    // 7. `H4`: Under `systemd.volatile=yes`:
    //    (a) `root=cowfs:UUID=auto` with NO profile volume refuses to provision/write persistent storage (`Stage1Recovery`),
    //    (b) `root=cowfs:UUID=auto` with existing profile `vol_uuid` opens the backing CowFs strictly RO,
    //        mounts `/boot` ESP RO (`EROFS`), mounts `/home` as ephemeral `tmpfs`, and rejects
    //        `enroll_homed_signer_volatile_checked(..., true)` (`EROFS`) without mutating in-memory `signers`!
    let arm_h4_oneshot = || {
        let esp_fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(abi::boot::ESP_VOLUME_ID.into()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(
            &esp_fs,
            "/loader/entries/h4-volatile.conf",
            b"title H4 Volatile\nversion 3.0.0-os\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID=auto ro systemd.volatile=yes quiet\n",
            0o644,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(cowfs_put_file(&esp_fs, "/loader/oneshot", b"h4-volatile.conf\n", 0o644))
            .unwrap()
            .unwrap();
        vfs::now_or_never(esp_fs.close_clean()).unwrap().unwrap();
    };
    arm_h4_oneshot();
    let vol_unprovisioned = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-h4-noprovision",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("H4: systemd.volatile=yes must never provision a new persistent CowFs volume"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        vol_unprovisioned.stage(),
        BootStage::Stage1Recovery,
        "H4: UUID=auto with no existing volume must refuse persistent provisioning under systemd.volatile=yes"
    );
    drop(vol_unprovisioned);

    arm_h4_oneshot();
    let mut vol_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-h4",
        BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some(vol_uuid.clone()),
                writer_mode: BootWriterMode::Exclusive,
            },
            ..BootProfile::default()
        },
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision when existing volume is opened RO under systemd.volatile=yes"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(vol_boot.stage(), BootStage::Stage2);
    assert!(
        vol_boot.vfs().volatile_overlay_allowed(),
        "R2-B5: volatile boot must set Vfs::volatile_overlay_allowed == true"
    );
    assert!(vol_boot.locked_boot_policy().unwrap().volatile_mode);
    assert!(
        vol_boot.cowfs().unwrap().is_read_only(),
        "H4: backing root CowFs must be opened strictly ReadOnly under systemd.volatile=yes"
    );
    assert_eq!(
        vfs::now_or_never(vol_boot.write_file_sudo("/boot/volatile-probe", b"no", 0o644))
            .unwrap()
            .unwrap_err(),
        Errno::EROFS,
        "H4: /boot ESP must be mounted RO under systemd.volatile=yes"
    );
    let home_sfs = vfs::now_or_never(vol_boot.vfs().statfs(1, vfs::StartAnchor::Root, "/home"))
        .unwrap()
        .unwrap();
    assert_eq!(
        home_sfs.f_type,
        vfs::FsType::TmpFs.magic(),
        "H4: /home must be ephemeral tmpfs under systemd.volatile=yes"
    );
    assert_eq!(
        vfs::now_or_never(enroll_homed_signer_volatile_checked(
            vol_boot.vfs(),
            vol_boot.homed_state(),
            &extra_signer,
            true,
        ))
        .unwrap()
        .unwrap_err()
        .errno,
        Errno::EROFS
    );
    assert!(!vol_boot.homed_state().borrow().signers().is_trusted(&extra_kid));
    let _ = vfs::now_or_never(vol_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(vol_boot);

    // 8. `H5`: Corrupt `/etc/os/homed-keys/corrupt.json` (unreadable symlink) on base root MUST
    //    fail closed into `Stage1Recovery` instead of silently dropping key revocations!
    {
        let root_fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(vol_uuid.clone()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        let rc = vfs::Cred::root();
        let etc_h = vfs::now_or_never(root_fs.lookup(&rc, &root_fs.root(), "etc"))
            .unwrap()
            .unwrap()
            .handle;
        let os_h = match vfs::now_or_never(root_fs.lookup(&rc, &etc_h, "os")).unwrap() {
            Ok(e) => e.handle,
            Err(_) => vfs::now_or_never(root_fs.mkdir(&rc, &etc_h, "os", 0o755))
                .unwrap()
                .unwrap()
                .handle,
        };
        let hk_h = match vfs::now_or_never(root_fs.lookup(&rc, &os_h, "homed-keys")).unwrap() {
            Ok(e) => e.handle,
            Err(_) => vfs::now_or_never(root_fs.mkdir(&rc, &os_h, "homed-keys", 0o755))
                .unwrap()
                .unwrap()
                .handle,
        };
        vfs::now_or_never(root_fs.symlink(&rc, &hk_h, "bad-revocation.json", "/etc/passwd"))
            .unwrap()
            .unwrap();
        vfs::now_or_never(root_fs.close_clean()).unwrap().unwrap();
    }
    let bad_hk_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p4-r2-h5-hk",
        BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some(vol_uuid),
                writer_mode: BootWriterMode::Exclusive,
            },
            ..BootProfile::default()
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        bad_hk_boot.stage(),
        BootStage::Stage1Recovery,
        "H5: unreadable/symlink /etc/os/homed-keys entry must fail closed into Stage1Recovery"
    );
}

#[test]
fn phase4_r3_b4_legacy_snapshot_cannot_delete_healthy_live_parent_root() {
    use os_client_kernel::boot_stage::{BootProfile, BootStage, RecoveryReason, RootSpec, TwoStageBoot};

    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_040_000);
    let vol_uuid = "vol-r3-b4-snap-parent".to_string();

    // 1. Seed a root first, temporarily strip `amutable-v1` to create a legacy snapshot
    //    `legacy-snap`, then restore `amutable-v1` on the live parent root!
    let mut boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r3-b4-seed",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || vol_uuid.clone(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot.stage(), BootStage::Stage2);
    let _ = vfs::now_or_never(boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot);

    {
        let fs = vfs::now_or_never(cowfs::CowFs::open(
            Rc::clone(&head),
            Rc::clone(&pack),
            VolumeId(vol_uuid.clone()),
            cowfs::CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cowfs::CowFsConfig::local_browser(Rc::clone(&clk)),
        ))
        .unwrap()
        .unwrap();
        let rc = vfs::Cred::root();
        let saved_etc_sha = vfs::now_or_never(fs.etc_sha384()).unwrap().unwrap().unwrap();
        vfs::now_or_never(fs.removexattr(
            &rc,
            &fs.root(),
            abi::volume::XATTR_COWFS_LAYOUT_VERSION,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(fs.commit_tx_group()).unwrap().unwrap();
        vfs::now_or_never(fs.create_snapshot("legacy-snap"))
            .unwrap()
            .unwrap();
        // Restore live parent volume to valid `amutable-v1`.
        vfs::now_or_never(fs.setxattr(
            &rc,
            &fs.root(),
            abi::volume::XATTR_COWFS_LAYOUT_VERSION,
            abi::volume::AMUTABLE_LAYOUT_V1.as_bytes(),
            vfs::XattrFlags::empty(),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(fs.setxattr(
            &rc,
            &fs.root(),
            abi::volume::XATTR_COWFS_ETC_SHA384,
            saved_etc_sha.as_bytes(),
            vfs::XattrFlags::empty(),
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(fs.close_clean()).unwrap().unwrap();
    }

    // 2. Boot the legacy snapshot: MUST fail closed non-destructively (NEVER entering
    //    `RecoveryReason::AmutableLegacyEtcResetRequired`!), and `recovery_reset_legacy_root`
    //    MUST refuse with `Errno::EPERM`!
    let mut snap_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r3-b4-snap",
        BootProfile {
            root: RootSpec::Snapshot {
                volume_uuid: vol_uuid.clone(),
                snapshot: "legacy-snap".to_string(),
            },
            ..BootProfile::default()
        },
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(snap_boot.stage(), BootStage::Stage1Recovery);
    let rec = snap_boot.recovery().expect("recovery state present");
    assert!(
        !matches!(rec.reason, RecoveryReason::AmutableLegacyEtcResetRequired { .. }),
        "R2-B4: legacy snapshot boot must NEVER enter AmutableLegacyEtcResetRequired (got {:?})",
        rec.reason
    );
    assert_eq!(
        vfs::now_or_never(snap_boot.recovery_reset_legacy_root(&vol_uuid)).unwrap(),
        Err(Errno::EPERM),
        "R2-B4: legacy snapshot recovery must NOT authorize live parent root deletion"
    );
    drop(snap_boot);

    // 3. The healthy live parent root volume MUST still exist and boot cleanly to Stage 2!
    let live_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-r3-b4-live",
        BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some(vol_uuid),
                writer_mode: BootWriterMode::Exclusive,
            },
            ..BootProfile::default()
        },
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not provision"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(live_boot.stage(), BootStage::Stage2);
}

#[test]
fn r5_h1_two_stage_boot_switch_root_aborts_before_pivot_on_mandatory_ext_and_fstab_failure() {
    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (_tick, clk) = fixed_clock(1_735_020_000);

    let mut boot = vfs::now_or_never(TwoStageBoot::boot_stage1(
        "inst-r5-h1-boot-stage",
        BootProfile::default(),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
    ))
    .unwrap()
    .unwrap();
    let stage = vfs::now_or_never(boot.prepare_cowfs_root(|| "vol-r5-h1".to_string()))
        .unwrap()
        .unwrap();
    assert_eq!(stage, BootStage::Stage1);

    // 1. Configure a mandatory Stage 2 extension selector that is missing on `/var`:
    //    `TwoStageBoot::switch_root` MUST run Stage 2 merge INSIDE `before_promotion`, aborting
    //    BEFORE `/` pivots and BEFORE Stage 1 tmpfs is reclaimed!
    boot.ext_state().borrow_mut().configure_boot(
        None,
        false,
        vec!["missing-mandatory-r5-h1".to_string()],
        Vec::new(),
        None,
        Vec::new(),
    );
    let init_path = boot.selected_init_path().to_string();
    let init_args = vec![init_path.clone()];
    let ext_err = vfs::now_or_never(boot.switch_root(1, "/sysroot", &init_path, &init_args))
        .unwrap()
        .expect_err("R4-H1: failed mandatory Stage 2 extension must abort switch_root before pivot");
    assert_ne!(ext_err, Errno::ENOSYS);
    assert!(
        !boot.vfs().system_namespace().borrow().is_root_switched(),
        "R4-H1: / must NOT be pivoted when mandatory Stage 2 extension merge fails"
    );
    assert_eq!(
        boot.stage1_reclaimed_entries(),
        0,
        "R4-H1: Stage 1 tmpfs must NOT be reclaimed when before_promotion fails"
    );
    // Stage 1 root must still be tmpfs and `/proc` still restored!
    assert_eq!(
        vfs::now_or_never(boot.vfs().statfs(1, vfs::StartAnchor::Root, "/"))
            .unwrap()
            .unwrap()
            .f_type,
        abi::contract::fs_magic::TMPFS_MAGIC
    );

    // 2. Clear the mandatory extension selector and inject an invalid mandatory `/etc/fstab`
    //    entry (no `nofail`) directly on the backing `cowfs` lower layer: `switch_root` MUST
    //    propagate the mandatory fstab error instead of swallowing it into a banner, and still
    //    abort BEFORE `/` pivots!
    boot.ext_state().borrow_mut().configure_boot(
        None,
        false,
        Vec::new(),
        Vec::new(),
        None,
        Vec::new(),
    );
    let root_cowfs = Rc::clone(boot.cowfs().expect("mounted root cowfs"));
    let orig_fstab = vfs::now_or_never(boot.read_file("/sysroot/etc/fstab"))
        .unwrap()
        .unwrap_or_default();
    vfs::now_or_never(cowfs_put_file(
        &root_cowfs,
        "/etc/fstab",
        b"none /mnt/bad bogusfs defaults 0 0\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    let fstab_err = vfs::now_or_never(boot.switch_root(1, "/sysroot", &init_path, &init_args))
        .unwrap()
        .expect_err("R4-H1: mandatory fstab mount error must NOT be swallowed into a banner");
    assert_ne!(fstab_err, Errno::ENOSYS);
    assert!(
        !boot.vfs().system_namespace().borrow().is_root_switched(),
        "R4-H1: / must NOT be pivoted when mandatory fstab mount fails"
    );
    assert_eq!(boot.stage1_reclaimed_entries(), 0);

    // 3. Restore original `/etc/fstab` -> retrying `switch_root` now pivots cleanly to Stage 2!
    vfs::now_or_never(cowfs_put_file(&root_cowfs, "/etc/fstab", &orig_fstab, 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot.switch_root(1, "/sysroot", &init_path, &init_args))
        .unwrap()
        .expect("R4-H1: retry switch_root after fixing pre-pivot failure must succeed");
    assert!(boot.vfs().system_namespace().borrow().is_root_switched());
    assert!(boot.stage1_reclaimed_entries() > 0);
}

#[test]
fn phase5_boot_counting_ro_esp_3x_crash_auto_fallback_respects_min_release_seq() {
    use abi::boot::BlsEntrySource;
    use abi::boot_ctl::{
        ActiveBootAttempt, BOOT_ATTEMPT_RUNTIME_PATH, BOOT_STATE_ESP_PATH, BootAttemptStatus,
        BootBlessAction, BootEntryAttemptRecord, BootStateStore, SECURITY_STATE_ESP_PATH,
        SECURITY_STATE_RUNTIME_PATH, SecurityStateRecord,
    };

    let (release, blobs) = synthetic_release();
    let head = Rc::new(TestHeadStore::new());
    let pack = Rc::new(TestPackStore::new());
    let (tick, clk) = fixed_clock(1_736_000_000);

    let vol_uuid = "vol-p5-boot-count".to_string();
    let make_profile = |mode: BootWriterMode| BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some(vol_uuid.clone()),
            writer_mode: mode,
        },
        default_user: "root".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };

    // 1. First boot seeds root volume + local shared ESP.
    let mut seed_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p5-seed",
        BootProfile::default(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || vol_uuid.clone(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(seed_boot.stage(), BootStage::Stage2);

    // Populate 3 BLS entries (`os-v1.conf` seq 1, `os-v2.conf` seq 2, `os-v3.conf` seq 3 default)
    // plus out-of-`/var` `security_state` (`min_release_seq = 2`) and initial `boot_state`.
    let default_linux = abi::boot::BOOT_DEFAULT_KERNEL_PATH;
    for (fname, title, ver) in [
        ("os-v1.conf", "OS Release 1 (Below Floor)", "1.0.0"),
        ("os-v2.conf", "OS Release 2 (Known Good)", "2.0.0"),
        ("os-v3.conf", "OS Release 3 (Unblessed New)", "3.0.0"),
    ] {
        let bls = format!(
            "title {title}\nversion {ver}\nlinux {default_linux}\noptions root=cowfs:UUID={vol_uuid} rw\n"
        );
        vfs::now_or_never(seed_boot.write_file_sudo(
            &format!("/boot/loader/entries/{fname}"),
            bls.as_bytes(),
            0o644,
        ))
        .unwrap()
        .unwrap();
    }
    vfs::now_or_never(seed_boot.write_file_sudo(
        "/boot/loader/loader.conf",
        b"default os-v3.conf\ntimeout 0\n",
        0o644,
    ))
    .unwrap()
    .unwrap();

    let mut initial_boot_state = BootStateStore {
        next_attempt_id: 10,
        ..Default::default()
    };
    initial_boot_state.entries.insert(
        "local:os-v1.conf".into(),
        BootEntryAttemptRecord {
            qualified_id: "local:os-v1.conf".into(),
            tries_left: 0,
            tries_done: 1,
            status: BootAttemptStatus::Good,
            release_seq: Some(1),
            last_attempt_id: 1,
            last_blessed_attempt_id: Some(1),
            updated_at_sec: 1_736_000_000,
        },
    );
    initial_boot_state.entries.insert(
        "local:os-v2.conf".into(),
        BootEntryAttemptRecord {
            qualified_id: "local:os-v2.conf".into(),
            tries_left: 0,
            tries_done: 1,
            status: BootAttemptStatus::Good,
            release_seq: Some(2),
            last_attempt_id: 2,
            last_blessed_attempt_id: Some(2),
            updated_at_sec: 1_736_000_000,
        },
    );
    initial_boot_state.entries.insert(
        "local:os-v3.conf".into(),
        BootEntryAttemptRecord {
            qualified_id: "local:os-v3.conf".into(),
            tries_left: 3,
            tries_done: 0,
            status: BootAttemptStatus::Unblessed,
            release_seq: Some(3),
            last_attempt_id: 0,
            last_blessed_attempt_id: None,
            updated_at_sec: 1_736_000_000,
        },
    );
    let initial_sec_state = SecurityStateRecord {
        min_release_seq: 2,
        ..SecurityStateRecord::default()
    };
    vfs::now_or_never(seed_boot.write_file_sudo(
        BOOT_STATE_ESP_PATH,
        &serde_json::to_vec_pretty(&initial_boot_state).unwrap(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(seed_boot.write_file_sudo(
        SECURITY_STATE_ESP_PATH,
        &serde_json::to_vec_pretty(&initial_sec_state).unwrap(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(seed_boot.esp_cowfs().unwrap().commit_tx_group())
        .unwrap()
        .unwrap();

    // 2. Read-only ESP non-fatal safety: while `seed_boot` still holds the exclusive ESP lock,
    //    a concurrent boot sees RO ESP (`EBUSY` -> RO fallback). Best-effort ESP write-through of
    //    `boot-state.json` MUST be non-fatal and Stage 2 MUST boot cleanly with `/run/os/*`!
    tick.set(1_736_000_050);
    let ro_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p5-ro-esp",
        make_profile(BootWriterMode::ForkOnBusy),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(ro_boot.stage(), BootStage::Stage2);
    assert_eq!(
        ro_boot.active_boot_entry().unwrap().qualified_id,
        "local:os-v3.conf"
    );
    assert_eq!(
        ro_boot.boot_ctl().boot_state.entries["local:os-v3.conf"].tries_left,
        2
    );
    let ro_attempt_bytes = vfs::now_or_never(ro_boot.read_file(BOOT_ATTEMPT_RUNTIME_PATH))
        .unwrap()
        .expect("/run/os/boot-attempt.json present on RO ESP boot");
    let ro_attempt: ActiveBootAttempt = serde_json::from_slice(&ro_attempt_bytes).unwrap();
    assert_eq!(ro_attempt.qualified_id, "local:os-v3.conf");
    assert_eq!(ro_attempt.source, BlsEntrySource::Local);
    assert_eq!(
        ro_boot.locked_boot_policy().and_then(|p| p.attempt_id()),
        Some(ro_attempt.attempt_id)
    );
    drop(ro_boot);

    // Release `seed_boot` cleanly WITHOUT auto-blessing `os-local.conf` over our staged ESP state.
    seed_boot.set_auto_bless_on_clean_stage2_close(false);
    vfs::now_or_never(seed_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(seed_boot);

    // 3. Simulate 3 consecutive unblessed crashes on `os-v3.conf` (tries 3 -> 2 -> 1 -> 0).
    let mut prev_attempt_id = 0u64;
    for (crash_idx, expected_tries_left) in [(1u32, 2u32), (2, 1), (3, 0)] {
        tick.set(1_736_000_100 + u64::from(crash_idx) * 10);
        let mut crash_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
            &format!("inst-p5-crash-{crash_idx}"),
            make_profile(BootWriterMode::Exclusive),
            release.clone(),
            Rc::clone(&head),
            Rc::clone(&pack),
            blobs.clone(),
            Rc::clone(&clk),
            || panic!("must not format"),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(crash_boot.stage(), BootStage::Stage2);
        assert_eq!(
            crash_boot.active_boot_entry().unwrap().qualified_id,
            "local:os-v3.conf"
        );
        assert!(!crash_boot.active_boot_entry().unwrap().fallback_used);
        let attempt_id = crash_boot
            .locked_boot_policy()
            .and_then(|p| p.attempt_id())
            .expect("attempt_id bound into LockedBootPolicy");
        assert!(attempt_id > prev_attempt_id, "attempt_id must be strictly monotonic");
        prev_attempt_id = attempt_id;
        assert_eq!(
            crash_boot.boot_ctl().boot_state.entries["local:os-v3.conf"].tries_left,
            expected_tries_left
        );
        // Simulate crash before `boot-complete.target`: disable harness auto-bless!
        crash_boot.set_auto_bless_on_clean_stage2_close(false);
        vfs::now_or_never(crash_boot.close_clean_with_prune())
            .unwrap()
            .unwrap();
    }

    // 4. 4th boot: `os-v3.conf` has `tries_left == 0 && status != Good` -> marked `Bad` and
    //    auto-falls back to `local:os-v2.conf` (`Good`, seq 2 >= floor 2), skipping `os-v1.conf`!
    tick.set(1_736_000_200);
    let mut fb_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p5-fallback",
        make_profile(BootWriterMode::Exclusive),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(fb_boot.stage(), BootStage::Stage2);
    let active = fb_boot.active_boot_entry().unwrap();
    assert_eq!(active.qualified_id, "local:os-v2.conf");
    assert!(active.fallback_used);
    assert_eq!(
        fb_boot.boot_ctl().boot_state.entries["local:os-v3.conf"].status,
        BootAttemptStatus::Bad
    );
    let fb_attempt_id = fb_boot
        .locked_boot_policy()
        .and_then(|p| p.attempt_id())
        .unwrap();
    assert!(fb_attempt_id > prev_attempt_id);

    // Verify `/run/os/boot-attempt.json` and `/run/os/security-state.json` projections.
    let fb_attempt_raw = vfs::now_or_never(fb_boot.read_file(BOOT_ATTEMPT_RUNTIME_PATH))
        .unwrap()
        .unwrap();
    let fb_attempt: ActiveBootAttempt = serde_json::from_slice(&fb_attempt_raw).unwrap();
    assert_eq!(fb_attempt.attempt_id, fb_attempt_id);
    assert_eq!(fb_attempt.qualified_id, "local:os-v2.conf");
    assert!(fb_attempt.fallback_used);

    let fb_sec_raw = vfs::now_or_never(fb_boot.read_file(SECURITY_STATE_RUNTIME_PATH))
        .unwrap()
        .unwrap();
    let fb_sec: SecurityStateRecord = serde_json::from_slice(&fb_sec_raw).unwrap();
    assert_eq!(fb_sec.min_release_seq, 2);

    // Stale `attempt_id` -> `ESTALE`; exact live `attempt_id` -> succeeds!
    assert_eq!(
        vfs::now_or_never(fb_boot.bless_boot_attempt(BootBlessAction::Good, Some(prev_attempt_id)))
            .unwrap()
            .unwrap_err()
            .errno,
        Errno::ESTALE
    );
    let blessed = vfs::now_or_never(
        fb_boot.bless_boot_attempt(BootBlessAction::Good, Some(fb_attempt_id)),
    )
    .unwrap()
    .expect("blessing exact live attempt_id must succeed");
    assert_eq!(blessed.attempt.status, BootAttemptStatus::Good);

    // 5. Raise out-of-`/var` `min_release_seq` to 5 (above ALL eligible `Good` entries) and
    //    remove `os-local.conf` so NO eligible entry satisfies the floor -> MUST fail cleanly
    //    into `Stage1Recovery` with `BootFallbackExhausted`!
    let strict_sec = SecurityStateRecord {
        min_release_seq: 5,
        ..SecurityStateRecord::default()
    };
    vfs::now_or_never(fb_boot.write_file_sudo(
        SECURITY_STATE_ESP_PATH,
        &serde_json::to_vec_pretty(&strict_sec).unwrap(),
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(fb_boot.esp_cowfs().unwrap().commit_tx_group())
        .unwrap()
        .unwrap();
    fb_boot.set_auto_bless_on_clean_stage2_close(false);
    vfs::now_or_never(fb_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(fb_boot);

    tick.set(1_736_000_300);
    let exhausted_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-p5-exhausted",
        make_profile(BootWriterMode::Exclusive),
        release,
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs,
        clk,
        || panic!("must not format"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        exhausted_boot.stage(),
        BootStage::Stage1Recovery,
        "when all entries are Bad or below min_release_seq, boot MUST fail closed into Stage1Recovery"
    );
    match &exhausted_boot.recovery().unwrap().reason {
        RecoveryReason::IoError { detail, .. } => {
            assert!(
                detail.contains("fallback") || detail.contains("exhausted") || detail.contains("min_release_seq"),
                "expected BootFallbackExhausted detail, got: {detail}"
            );
        }
        other => panic!("expected BootFallbackExhausted recovery reason, got {other:?}"),
    }
}
