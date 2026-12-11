//! Native Rust integration test suite for Issue `#56` (`L3c` — Two-Stage Standalone Offline Boot,
//! Blueprint §3.2 `B-01..08`, `docs/architecture/contract.md` §5).
//!
//! Exercises the real `TwoStageBoot` + `os_vfs::Vfs` + `os_cowfs::CowFs` + `os_cowtree` +
//! `LocalProcessTable` end-to-end with zero network and zero cloud drivers.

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

    // 2. `Kind::RootTemplate` (matching exact Contract §2.10 / §5 modes!)
    let mut tpl_entries = Vec::new();
    for (d, uid, gid, mode) in [
        ("/", 0, 0, 0o755),
        ("/dev", 0, 0, 0o755),
        ("/etc", 0, 0, 0o755),
        ("/home", 0, 0, 0o755),
        ("/home/user", 1000, 1000, 0o750),
        ("/mnt", 0, 0, 0o755),
        ("/mnt/local", 0, 0, 0o755),
        ("/mnt/shared", 0, 0, 0o755),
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
        b"root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000:user:/home/user:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
    );
    add_file(
        &mut tpl_entries,
        &mut blob_map,
        "/etc/group",
        0,
        0,
        0o644,
        b"root:x:0:\nwheel:x:10:user\nuser:x:1000:\nnobody:x:65534:\n",
    );
    add_file(
        &mut tpl_entries,
        &mut blob_map,
        "/etc/shadow",
        0,
        0,
        0o600,
        b"root:!:0:0:99999:7:::\nuser:!:0:0:99999:7:::\n",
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
    assert_eq!(root_info.base_epoch, 1);

    // Exact account file modes (`shadow` 0600, `sudoers` 0440, `/home/user` 0750, `/root` 0700).
    let shadow_st = vfs::now_or_never(boot1.stat("/etc/shadow", false))
        .unwrap()
        .unwrap();
    assert_eq!(shadow_st.mode & 0o7777, 0o600);
    assert_eq!((shadow_st.uid, shadow_st.gid), (0, 0));

    // Codex Finding #2: Stage 2 console runs as a separate non-PID-1 login process (`uid 1000`)
    // on a local PTY (`/dev/pts/0`), NOT PID 1! Root-only reads/writes MUST fail `EACCES` without sudo.
    let console_proc = boot1
        .console_proc_snapshot()
        .expect("Stage 2 must spawn separate non-PID-1 console login process");
    assert_ne!(console_proc.pid, 1);
    assert_eq!(console_proc.ppid, 1);
    assert_eq!(console_proc.uid, 1000);
    assert_eq!(console_proc.gid, 1000);
    assert_eq!(console_proc.user, "user");
    assert_eq!(console_proc.tty.as_deref(), Some("/dev/pts/0"));
    assert_eq!(
        vfs::now_or_never(boot1.read_file("/etc/shadow")).unwrap(),
        Err(Errno::EACCES)
    );
    assert_eq!(
        vfs::now_or_never(boot1.read_file("/etc/sudoers")).unwrap(),
        Err(Errno::EACCES)
    );
    assert_eq!(
        vfs::now_or_never(boot1.write_file("/etc/motd", b"denied\n", 0o644)).unwrap(),
        Err(Errno::EACCES)
    );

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

    let home_st = vfs::now_or_never(boot1.stat("/home/user", false))
        .unwrap()
        .unwrap();
    assert_eq!(home_st.mode & 0o7777, 0o750);
    assert_eq!((home_st.uid, home_st.gid), (1000, 1000));

    let root_home_st = vfs::now_or_never(boot1.stat("/root", false))
        .unwrap()
        .unwrap();
    assert_eq!(root_home_st.mode & 0o7777, 0o700);

    // `statfs("/") == OS_COWFS_MAGIC`; `/proc/mounts` shows `/` = cowfs, `/usr` = image ro,nodev, `/tmp` = tmpfs.
    let sf_root = vfs::now_or_never(boot1.statfs("/")).unwrap().unwrap();
    assert_eq!(sf_root.f_type, fs_magic::OS_COWFS_MAGIC);

    let mounts = String::from_utf8(
        vfs::now_or_never(boot1.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(mounts.contains(" / cowfs "), "mounts: {mounts}");
    assert!(mounts.contains(" /usr image ro,nodev"), "mounts: {mounts}");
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

    // Write user & config files (sudo for root-owned `/etc/motd`), sync, and cleanly shut down.
    vfs::now_or_never(boot1.write_file_sudo("/etc/motd", b"welcome offline\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot1.write_file("/home/user/notes.txt", b"persisted note\n", 0o644))
        .unwrap()
        .unwrap();
    let synced_head = vfs::now_or_never(boot1.sync_fs()).unwrap().unwrap();
    assert!(synced_head.epoch > 1);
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
        default_user: "user".to_string(),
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
        vfs::now_or_never(boot2.read_file("/etc/motd"))
            .unwrap()
            .unwrap(),
        b"welcome offline\n"
    );
    assert_eq!(
        vfs::now_or_never(boot2.read_file("/home/user/notes.txt"))
            .unwrap()
            .unwrap(),
        b"persisted note\n"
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

    // Tab 1 boots primary volume and writes `/home/user/tab1.txt`.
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
    vfs::now_or_never(tab1.write_file("/home/user/tab1.txt", b"from-tab-1\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(tab1.sync_fs()).unwrap().unwrap();

    let tab2_profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-shared-main".to_string()),
            writer_mode: BootWriterMode::ForkOnBusy,
        },
        default_user: "user".to_string(),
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
        vfs::now_or_never(tab2_ro_session.read_file("/home/user/tab1.txt"))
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

    // B-05: Tab 2 opens again on fork, writes `/home/user/fork-only.txt`, syncs, and exits cleanly -> RETAINED!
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
        "/home/user/fork-only.txt",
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
        vfs::now_or_never(tab1.stat("/home/user/fork-only.txt", false)).unwrap(),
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

    // Rebooting directly into the retained fork sees `/home/user/fork-only.txt`!
    let mut tab3_reopen_fork = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "tab-3-fork",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some(fork2_uuid),
                writer_mode: BootWriterMode::Exclusive,
            },
            default_user: "user".to_string(),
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
        vfs::now_or_never(tab3_reopen_fork.read_file("/home/user/fork-only.txt"))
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
    vfs::now_or_never(boot1.write_file("/home/user/precious.txt", b"do-not-wipe\n", 0o644))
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
        default_user: "user".to_string(),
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
        vfs::now_or_never(boot_ok.read_file("/home/user/precious.txt"))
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
    vfs::now_or_never(boot1.write_file("/home/user/good.txt", b"safe-snapshot-data\n", 0o644))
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
        default_user: "user".to_string(),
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
    vfs::now_or_never(boot1.write_file("/home/user/later.txt", b"after-snap\n", 0o644))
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
            default_user: "user".to_string(),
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
        vfs::now_or_never(boot_corrupt.read_file("/home/user/good.txt"))
            .unwrap()
            .unwrap(),
        b"safe-snapshot-data\n"
    );
    assert_eq!(
        vfs::now_or_never(boot_corrupt.stat("/home/user/later.txt", false)).unwrap(),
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

    // 4. Non-executable `<newroot><init>` -> EACCES BEFORE moving any mounts!
    vfs::now_or_never(boot.write_file("/sysroot/nonexec_init", b"not-exec", 0o644))
        .unwrap()
        .unwrap();
    assert_eq!(
        vfs::now_or_never(boot.switch_root(1, "/sysroot", "/nonexec_init", &[])).unwrap(),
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
    // Verify `<newroot>` file `/nonexec_init` survived `st_dev`-bounded recursive unlink!
    assert_eq!(
        vfs::now_or_never(boot.read_file("/nonexec_init"))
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
            default_user: "user".to_string(),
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
        vfs::now_or_never(eph.read_file("/etc/shadow")).unwrap(),
        Err(Errno::EACCES)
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
    vfs::now_or_never(base_boot.write_file("/home/user/from-snap.txt", b"snap-ok\n", 0o644))
        .unwrap()
        .unwrap();
    // Codex #16: `flush_for_suspend` commits dirty writes WITHOUT closing the root!
    let flushed = vfs::now_or_never(base_boot.flush_for_suspend())
        .unwrap()
        .unwrap()
        .expect("dirty root must flush on suspend");
    assert!(flushed.epoch > 1);
    // Subsequent write MUST still succeed (NOT EBADF)!
    vfs::now_or_never(base_boot.write_file("/home/user/after-suspend.txt", b"still-open\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(base_boot.sync_fs()).unwrap().unwrap();
    vfs::now_or_never(base_boot.create_snapshot("ro-snap"))
        .unwrap()
        .unwrap();

    // Codex #24: Delete `user` from `/etc/passwd` on the volume, sync, and reboot ->
    // MUST enter `Stage1Recovery(AccountResolutionFailed)` instead of synthesizing UID 1000 `wheel`!
    vfs::now_or_never(base_boot.write_file_sudo(
        "/etc/passwd",
        b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(base_boot.sync_fs()).unwrap().unwrap();
    let _ = vfs::now_or_never(base_boot.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(base_boot);

    let missing_user_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-missing-user",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-snap-base".to_string()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: "user".to_string(),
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
            assert_eq!(default_user, "user");
        }
        other => panic!("expected AccountResolutionFailed, got {other:?}"),
    }

    // Booting `"ro-snap"` (taken BEFORE `user` was deleted) via `RootSpec::Snapshot` succeeds RO!
    let mut snap_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-ro-snap",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::Snapshot {
                volume_uuid: "vol-snap-base".to_string(),
                snapshot: "ro-snap".to_string(),
            },
            default_user: "user".to_string(),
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
        vfs::now_or_never(snap_boot.read_file("/home/user/from-snap.txt"))
            .unwrap()
            .unwrap(),
        b"snap-ok\n"
    );
    assert_eq!(
        vfs::now_or_never(snap_boot.write_file("/home/user/denied.txt", b"x", 0o644)).unwrap(),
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

    // 1. Seed a normal volume, create `@home` subvolume on the live open `CowFs`, and reboot!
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
    // Write a marker inside `@`'s `/home/user/in-root-subvol.txt`, then create `@home`.
    vfs::now_or_never(boot1.write_file("/home/user/in-root-subvol.txt", b"root-at\n", 0o644))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot1.cowfs().unwrap().create_subvol("@home", 0o755))
        .unwrap()
        .unwrap();
    let _ = vfs::now_or_never(boot1.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot1);

    // 2. Reboot: Stage 1 discovers `@home`, mounts it RW at `/sysroot/home`, pivots to Stage 2!
    let profile = BootProfile {
        version: BOOT_PROFILE_VERSION,
        root: RootSpec::CowFs {
            volume_uuid: Some("vol-rw-home".to_string()),
            writer_mode: BootWriterMode::Exclusive,
        },
        default_user: "user".to_string(),
        generation: None,
        recovery: false,
        pending_provision: false,
    };
    let mut boot2 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-subvol-2",
        profile.clone(),
        release.clone(),
        Rc::clone(&head),
        Rc::clone(&pack),
        blobs.clone(),
        Rc::clone(&clk),
        || panic!("must open existing volume"),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(boot2.stage(), BootStage::Stage2);
    let mounts = String::from_utf8(
        vfs::now_or_never(boot2.read_file("/proc/mounts"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        mounts.contains("cowfs:vol-rw-home:@home /home cowfs rw"),
        "expected RW @home mounted at /home in /proc/mounts, got:\n{mounts}"
    );
    // `@`'s `/home/user/in-root-subvol.txt` is shadowed by the fresh `@home` subvolume!
    assert_eq!(
        vfs::now_or_never(boot2.stat("/home/user/in-root-subvol.txt", false)).unwrap(),
        Err(Errno::ENOENT)
    );
    // Create `/home/user` (0750 owned by uid 1000 via sudo) and write inside `@home`!
    vfs::now_or_never(boot2.mkdir_sudo("/home/user", 0o755))
        .unwrap()
        .unwrap();
    vfs::now_or_never(boot2.write_file_sudo(
        "/home/user/from-at-home.txt",
        b"subvol-home-persisted\n",
        0o644,
    ))
    .unwrap()
    .unwrap();
    vfs::now_or_never(boot2.sync_fs()).unwrap().unwrap();
    let _ = vfs::now_or_never(boot2.close_clean_with_prune())
        .unwrap()
        .unwrap();
    drop(boot2);

    // 3. Third cold boot confirms writes into `@home` persisted cleanly!
    let mut boot3 = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-subvol-3",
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
    assert_eq!(
        vfs::now_or_never(boot3.read_file("/home/user/from-at-home.txt"))
            .unwrap()
            .unwrap(),
        b"subvol-home-persisted\n"
    );
    let _ = vfs::now_or_never(boot3.close_clean_with_prune())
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

    // Seed an alternate self-contained volume with its own `/opt/custom-init` WASM binary.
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
    vfs::now_or_never(alt.mkdir_sudo("/opt", 0o755))
        .unwrap()
        .unwrap();
    vfs::now_or_never(alt.write_file_sudo("/opt/custom-init", b"\0asm\x01\x00\x00\x00", 0o755))
        .unwrap()
        .unwrap();
    vfs::now_or_never(alt.write_file_sudo("/etc/alt-marker", b"alt-root\n", 0o644))
        .unwrap()
        .unwrap();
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
            default_user: "user".to_string(),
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
    //    execs `/sbin/custom-init` as PID 1, and consumes `/boot/loader/oneshot`!
    let mut custom_boot = vfs::now_or_never(TwoStageBoot::new_cowfs_root(
        "inst-custom-oneshot",
        BootProfile {
            version: BOOT_PROFILE_VERSION,
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-esp-primary".to_string()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: "user".to_string(),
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
        vfs::now_or_never(custom_boot.write_file("/home/user/ro-deny", b"x", 0o644)).unwrap(),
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
