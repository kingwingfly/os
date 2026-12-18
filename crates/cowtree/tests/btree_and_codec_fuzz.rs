//! Deterministic adversarial & property-testing suites for `os-cowtree`:
//! 1. Plaintext + Wave E encrypted B+tree split/merge/delete structural invariant differential model.
//! 2. Exact `NODE_MAX_BYTES` / `KEY_TAIL_MAX_BYTES` bounds & >1100-tombstone overlay cursor differential.
//! 3. Malicious `OSCOWA2` archive header/footer/index attacks + multi-page `PagedArchiveIndex` tamper.
//! 4. Deterministic mutation fuzzer over Node, RootObject, ExtentDataValue, RawVolumeMeta, Pack,
//!    OSCOWS2 StreamDecoder (1B/3B/7B/PRNG chunking), COWE envelopes, and COWK keyrings.
//! 5. Tight-budget `Arena` LRU eviction, dirty backpressure, and `purge_and_zeroize_clean_caches`.

use abi::Errno;
use abi::fs::Timespec;
use os_cowtree::archive::{
    ARCHIVE_FOOTER_BYTES, ARCHIVE_FOOTER_MAGIC, ARCHIVE_HEADER_BYTES, ARCHIVE_MAX_INDEX_BYTES,
    ARCHIVE_VERSION, ArchiveReader, ArchiveWriter, decode_archive_footer, decode_archive_header,
    decode_archive_index, open_archive_index, probe_archive_footer,
};
use os_cowtree::node::{NODE_HEADER_BYTES, RawVolumeMeta};
use os_cowtree::pack::decode_pack_trailer;
use os_cowtree::{
    Arena, ArenaConfig, BlockLoc, COWFS_FORMAT_VERSION, CasDigest, CommitRequest, CowTree, Digest,
    ENVELOPE_LEAF_ENTRY_MAX_DELTA, ENVELOPE_NODE_SPLIT_HEADER_BYTES, EXTENT_MAX_BYTES,
    EncryptedNodeEnvelope, EncryptedRootEnvelope, ExtentDataValue, FRAME_BLOCK, FRAME_END,
    FRAME_NODE, ForkRequest, GcLockGuard, GcRoot, HeadStore, InternalEntry, KEY_EPOCH_INITIAL,
    KEY_EPOCH_UNENCRYPTED, KEY_TAIL_MAX_BYTES, KIND_DIR_ITEM, KIND_EXTENT_DATA, KIND_INODE_ITEM,
    KIND_XATTR_ITEM, LeafEntry, LineageId, LineageKeyring, NODE_MAX_BYTES, Node,
    PACK_ENC_FRAMING_BYTES, PACK_FLAG_COMPRESSED, PACK_FLAG_ENC_AES256GCM, PACK_MAX_BYTES,
    PackBuilder, PackEncryptionCtx, PackId, PackIndexEntry, PackReader, RAW_VOLUME_META_VERSION, ROOT_FEATURE_ACCOUNTING, RoPinGuard, RootObject,
    STREAM_FLAG_INCREMENTAL, STREAM_MAGIC, STREAM_VERSION, SnapshotRecord, StreamDecoder,
    StreamEncoder, StreamEvent, StreamHeader, TreeKey, TreeOverlay, VolumeCryptoContext, VolumeDek,
    VolumeHead, VolumeId, WriterLease, WriterMode, encode_encrypted_pack, encode_pack,
    inspect_outer_envelope, inspect_outer_envelope_verified, open_encrypted_pack_block,
    open_encrypted_pack_block_with_keyring, seal_encrypted_pack_block, sha384,
    validate_v2_pack_entry,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use vfs::BoxFuture;

// ---------------------------------------------------------------------------
// Self-contained zero-dependency SplitMix64 deterministic PRNG & mutator
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn gen_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    fn mutate_bytes(&mut self, seed_corpus: &[u8]) -> Vec<u8> {
        const INTERESTING_U32: [u32; 8] = [
            0,
            1,
            0x7f,
            0xff,
            0xffff,
            0x7fff_ffff,
            0xffff_fffe,
            u32::MAX,
        ];
        let mut buf = seed_corpus.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] ^= 1u8 << self.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] = self.next_u8();
                }
                2 if buf.len() >= 4 => {
                    let i = self.next_usize(buf.len() - 3);
                    let v = INTERESTING_U32[self.next_usize(INTERESTING_U32.len())];
                    let bytes = if self.next_usize(2) == 0 {
                        v.to_be_bytes()
                    } else {
                        v.to_le_bytes()
                    };
                    buf[i..i + 4].copy_from_slice(&bytes);
                }
                3 if !buf.is_empty() => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                4 => {
                    let extra = 1 + self.next_usize(32);
                    let start = buf.len();
                    buf.resize(start + extra, 0);
                    self.fill_bytes(&mut buf[start..]);
                }
                _ if buf.len() >= 2 => {
                    let a = self.next_usize(buf.len());
                    let b = self.next_usize(buf.len());
                    buf.swap(a, b);
                }
                _ => {}
            }
        }
        buf
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(fut);
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("in-memory cowtree future yielded Pending"),
    }
}

// ---------------------------------------------------------------------------
// Minimal inline HeadStore (works under default features without test-store)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct InlineHeadStore {
    nodes: RefCell<HashMap<Digest, Vec<u8>>>,
}

impl InlineHeadStore {
    fn put_nodes(&self, items: Vec<(Digest, Vec<u8>)>) {
        let mut map = self.nodes.borrow_mut();
        for (d, bytes) in items {
            map.insert(d, bytes);
        }
    }

    fn get_raw(&self, d: &Digest) -> Option<Vec<u8>> {
        self.nodes.borrow().get(d).cloned()
    }
}

impl HeadStore for InlineHeadStore {
    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async { Ok(Some(COWFS_FORMAT_VERSION)) })
    }
    fn create_volume<'a>(
        &'a self,
        _head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn grace_window_secs(&self) -> u64 {
        600
    }
    fn read_head<'a>(&'a self, _volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn pin_ro_root<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn unpin_ro_root<'a>(&'a self, _pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn acquire_writer<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn renew_writer<'a>(&'a self, _lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn release_writer<'a>(&'a self, _lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        let res = self
            .nodes
            .borrow()
            .get(digest)
            .cloned()
            .ok_or(Errno::ENOENT);
        Box::pin(async move { res })
    }
    fn lookup_block<'a>(&'a self, _digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async { Ok(None) })
    }
    fn commit_head<'a>(&'a self, _req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn create_snapshot<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _name: &'a str,
        _head: &'a VolumeHead,
        _now: Timespec,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn get_snapshot<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn list_snapshots<'a>(&'a self, _volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn delete_snapshot<'a>(&'a self, _volume: &'a VolumeId, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn fork_volume<'a>(&'a self, _req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn delete_volume<'a>(&'a self, _volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn delete_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn reformat_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _new_head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn acquire_gc_lock(&self, _exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async { Ok(HashSet::new()) })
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

struct MutVecArchiveReader {
    data: RefCell<Vec<u8>>,
}

impl MutVecArchiveReader {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            data: RefCell::new(bytes),
        }
    }

    fn flip_bit(&self, byte_off: usize) {
        self.data.borrow_mut()[byte_off] ^= 0x01;
    }
}

impl ArchiveReader for MutVecArchiveReader {
    fn size(&self) -> BoxFuture<'_, u64> {
        let len = self.data.borrow().len() as u64;
        Box::pin(async move { Ok(len) })
    }

    fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
        let res = {
            let guard = self.data.borrow();
            let start = usize::try_from(offset).map_err(|_| Errno::EIO);
            start.and_then(|s| {
                let end = s.checked_add(len).ok_or(Errno::EIO)?;
                if end > guard.len() {
                    return Err(Errno::EIO);
                }
                Ok(guard[s..end].to_vec())
            })
        };
        Box::pin(async move { res })
    }
}

// ---------------------------------------------------------------------------
// Structural B+tree invariant verifier
// ---------------------------------------------------------------------------

fn verify_tree_structure(
    store: &InlineHeadStore,
    decoded_cache: &mut HashMap<Digest, Rc<Node>>,
    root: &Digest,
    crypto: Option<&VolumeCryptoContext>,
    expected: &BTreeMap<TreeKey, Vec<u8>>,
    ctx_msg: &str,
) -> u8 {
    #[allow(clippy::too_many_arguments)]
    fn walk<'a>(
        store: &InlineHeadStore,
        decoded_cache: &mut HashMap<Digest, Rc<Node>>,
        digest: &Digest,
        crypto: Option<&VolumeCryptoContext>,
        is_root: bool,
        expected_level: Option<u8>,
        exp_iter: &mut std::collections::btree_map::Iter<'a, TreeKey, Vec<u8>>,
        seen_count: &mut usize,
        ctx_msg: &str,
    ) -> (u8, Option<TreeKey>) {
        let node = if let Some(cached) = decoded_cache.get(digest) {
            Rc::clone(cached)
        } else {
            let raw = store
                .get_raw(digest)
                .unwrap_or_else(|| panic!("{ctx_msg}: missing node {digest:?}"));
            assert!(
                raw.len() <= NODE_MAX_BYTES,
                "{ctx_msg}: serialized node {} > NODE_MAX_BYTES",
                raw.len()
            );
            let decoded = match crypto {
                Some(c) => c
                    .decode_node(digest, &raw)
                    .unwrap_or_else(|e| panic!("{ctx_msg}: decode_node encrypted failed: {e:?}")),
                None => Node::decode_verified(digest, &raw)
                    .unwrap_or_else(|e| panic!("{ctx_msg}: decode_verified failed: {e:?}")),
            };
            let rc = Rc::new(decoded);
            decoded_cache.insert(*digest, Rc::clone(&rc));
            rc
        };
        let level = node.level();
        if let Some(exp) = expected_level {
            assert_eq!(level, exp, "{ctx_msg}: non-uniform node level");
        }
        match &*node {
            Node::Leaf { entries } => {
                assert_eq!(level, 0, "{ctx_msg}: leaf must have level 0");
                if !is_root {
                    assert!(!entries.is_empty(), "{ctx_msg}: empty non-root leaf");
                }
                for w in entries.windows(2) {
                    assert!(
                        w[0].key < w[1].key,
                        "{ctx_msg}: leaf keys not strictly ascending"
                    );
                }
                let min_key = entries.first().map(|e| e.key.clone());
                for e in entries {
                    let (mk, mv) = exp_iter
                        .next()
                        .unwrap_or_else(|| panic!("{ctx_msg}: tree has extra entry {:?}", e.key));
                    assert_eq!(&e.key, mk, "{ctx_msg}: key mismatch at idx={seen_count}");
                    assert_eq!(&e.value, mv, "{ctx_msg}: value mismatch at idx={seen_count}");
                    *seen_count += 1;
                }
                (0, min_key)
            }
            Node::Internal { level, entries } => {
                assert!(*level >= 1, "{ctx_msg}: internal node level must be >= 1");
                assert!(!entries.is_empty(), "{ctx_msg}: 0-entry internal node");
                if is_root {
                    assert!(
                        entries.len() >= 2,
                        "{ctx_msg}: 1-entry root internal node did not collapse"
                    );
                }
                for w in entries.windows(2) {
                    assert!(
                        w[0].key < w[1].key,
                        "{ctx_msg}: internal keys not strictly ascending"
                    );
                }
                let mut first_min = None;
                for (i, e) in entries.iter().enumerate() {
                    let (_, child_min) = walk(
                        store,
                        decoded_cache,
                        &e.child,
                        crypto,
                        false,
                        Some(*level - 1),
                        exp_iter,
                        seen_count,
                        ctx_msg,
                    );
                    let child_min = child_min
                        .unwrap_or_else(|| panic!("{ctx_msg}: child subtree {i} is empty"));
                    assert_eq!(
                        e.key, child_min,
                        "{ctx_msg}: separator mismatch at level={level} idx={i}"
                    );
                    if i == 0 {
                        first_min = Some(child_min);
                    }
                }
                (*level, first_min)
            }
        }
    }

    let mut exp_iter = expected.iter();
    let mut seen_count = 0usize;
    let (height, _) = walk(
        store,
        decoded_cache,
        root,
        crypto,
        true,
        None,
        &mut exp_iter,
        &mut seen_count,
        ctx_msg,
    );
    assert_eq!(
        seen_count,
        expected.len(),
        "{ctx_msg}: entry count mismatch (tree={seen_count} model={})",
        expected.len()
    );
    assert!(exp_iter.next().is_none(), "{ctx_msg}: missing entries in tree");
    height
}

fn make_test_crypto(seed: u64) -> VolumeCryptoContext {
    let mut rng = Rng::new(seed);
    let mut lin_bytes = [0u8; 16];
    rng.fill_bytes(&mut lin_bytes);
    lin_bytes[0] |= 1;
    let lineage = LineageId(lin_bytes);
    let mut dek_bytes = [0u8; 32];
    rng.fill_bytes(&mut dek_bytes);
    let dek = VolumeDek::from_bytes(dek_bytes);
    let mut keyring = LineageKeyring::new();
    keyring.insert(lineage, KEY_EPOCH_INITIAL, dek).unwrap();
    VolumeCryptoContext::encrypted_rw(lineage, KEY_EPOCH_INITIAL, Arc::new(keyring)).unwrap()
}

fn gen_key_and_value(rng: &mut Rng, ino_pool: u64) -> (TreeKey, Vec<u8>) {
    let ino = 1 + (rng.next_u64() % ino_pool);
    let size_bucket = match rng.next_usize(5) {
        0 => 0usize,
        1 => 16,
        2 => 256,
        3 => 1024,
        _ => 3072,
    };
    match rng.next_usize(4) {
        0 => {
            let mut v = vec![0u8; size_bucket];
            rng.fill_bytes(&mut v);
            (TreeKey::inode_item(ino), v)
        }
        1 => {
            // 640-byte tails force internal nodes to split into height >= 2 quickly (~24 children/internal).
            let name = format!(
                "dir-entry-{:06x}-{}",
                rng.next_u64() & 0xff_ffff,
                "p".repeat(620)
            );
            let mut v = vec![0u8; size_bucket];
            rng.fill_bytes(&mut v);
            (TreeKey::dir_item(ino, &name), v)
        }
        2 => {
            let off = (rng.next_u64() % 256) * 4096;
            let v = if rng.next_usize(2) == 0 {
                let len = size_bucket.min(2048);
                let mut inline = vec![0u8; len];
                rng.fill_bytes(&mut inline);
                ExtentDataValue::Inline(inline).encode().unwrap()
            } else {
                let mut raw = [0u8; 32];
                rng.fill_bytes(&mut raw);
                ExtentDataValue::Extent {
                    len: 65_536,
                    digest: sha384(&raw),
                    block_offset: 0,
                }
                .encode()
                .unwrap()
            };
            (TreeKey::extent_data(ino, off), v)
        }
        _ => {
            let attr = format!(
                "user.xattr-{:04x}-{}",
                rng.next_u64() & 0xffff,
                "x".repeat(620)
            );
            let mut v = vec![0u8; size_bucket];
            rng.fill_bytes(&mut v);
            (TreeKey::xattr_item(ino, &attr), v)
        }
    }
}

fn run_btree_workload(seed: u64, crypto: Option<&VolumeCryptoContext>) {
    let mode = if crypto.is_some() {
        "encrypted"
    } else {
        "plaintext"
    };
    let mut rng = Rng::new(seed);
    let store = InlineHeadStore::default();
    let arena = RefCell::new(Arena::new(ArenaConfig::fixed_32mib()));
    let (mut root, init_bytes) = match crypto {
        Some(c) => c.encode_node(&Node::empty_leaf()).unwrap(),
        None => Node::empty_leaf().encode().unwrap(),
    };
    store.put_nodes(vec![(root, init_bytes)]);

    let mut model: BTreeMap<TreeKey, Vec<u8>> = BTreeMap::new();
    let mut decoded_cache: HashMap<Digest, Rc<Node>> = HashMap::new();
    let mut max_height = 0u8;

    // Phase A: grow tree to height >= 2 with varied keys and value sizes.
    for batch_idx in 0..25usize {
        let mut ov = TreeOverlay::new();
        let count = 14 + rng.next_usize(14);
        for _ in 0..count {
            let (k, v) = gen_key_and_value(&mut rng, 400);
            model.insert(k.clone(), v.clone());
            ov.put(k, v);
        }
        let ops = ov.take_sorted_ops();
        let tree = CowTree::with_crypto(&store, &arena, crypto);
        let (new_root, new_nodes) = block_on(tree.apply_batch(&root, &ops))
            .unwrap_or_else(|e| panic!("seed={seed:#x} mode={mode} phaseA iter={batch_idx}: {e:?}"));
        store.put_nodes(new_nodes);
        root = new_root;

        let height = verify_tree_structure(
            &store,
            &mut decoded_cache,
            &root,
            crypto,
            &model,
            &format!("seed={seed:#x} mode={mode} phaseA iter={batch_idx}"),
        );
        max_height = max_height.max(height);
    }
    assert!(
        max_height >= 2,
        "seed={seed:#x} mode={mode}: expected tree height >= 2, got {max_height}"
    );

    // Phase B: 30 mixed batches (40% overwrite, 30% insert, 30% delete + contiguous range wipes).
    for batch_idx in 0..30usize {
        let mut ov = TreeOverlay::new();
        let existing_keys: Vec<TreeKey> = model.keys().cloned().collect();
        if batch_idx % 8 == 3 && existing_keys.len() > 25 {
            let start = rng.next_usize(existing_keys.len() - 20);
            let wipe_len = (15 + rng.next_usize(50)).min(existing_keys.len() - start);
            for k in &existing_keys[start..start + wipe_len] {
                model.remove(k);
                ov.delete(k.clone());
            }
        } else {
            let count = 4 + rng.next_usize(18);
            for _ in 0..count {
                let roll = rng.next_usize(10);
                if roll < 4 && !existing_keys.is_empty() {
                    let k = existing_keys[rng.next_usize(existing_keys.len())].clone();
                    let v = if k.kind == KIND_EXTENT_DATA {
                        let mut inline = vec![0u8; rng.next_usize(256)];
                        rng.fill_bytes(&mut inline);
                        ExtentDataValue::Inline(inline).encode().unwrap()
                    } else {
                        rng.gen_vec(512)
                    };
                    model.insert(k.clone(), v.clone());
                    ov.put(k, v);
                } else if roll < 7 {
                    let (k, v) = gen_key_and_value(&mut rng, 400);
                    model.insert(k.clone(), v.clone());
                    ov.put(k, v);
                } else if !existing_keys.is_empty() {
                    let k = existing_keys[rng.next_usize(existing_keys.len())].clone();
                    model.remove(&k);
                    ov.delete(k);
                }
            }
        }
        let ops = ov.take_sorted_ops();
        let tree = CowTree::with_crypto(&store, &arena, crypto);
        let (new_root, new_nodes) = block_on(tree.apply_batch(&root, &ops))
            .unwrap_or_else(|e| panic!("seed={seed:#x} mode={mode} phaseB iter={batch_idx}: {e:?}"));
        store.put_nodes(new_nodes);
        root = new_root;

        let _ = verify_tree_structure(
            &store,
            &mut decoded_cache,
            &root,
            crypto,
            &model,
            &format!("seed={seed:#x} mode={mode} phaseB iter={batch_idx}"),
        );

        // Spot-check point `get`, `find_le`, and `find_lt`.
        if !model.is_empty() {
            let pick = rng.next_usize(model.len());
            let (pk, pv) = model.iter().nth(pick).unwrap();
            let got = block_on(tree.get(&root, pk)).unwrap();
            assert_eq!(
                got.as_ref(),
                Some(pv),
                "seed={seed:#x} mode={mode} phaseB iter={batch_idx}: get mismatch"
            );
            let min_k = TreeKey::new(0, 0, Vec::new());
            let got_le = block_on(tree.find_le(&root, &min_k, pk)).unwrap();
            assert_eq!(
                got_le,
                Some((pk.clone(), pv.clone())),
                "seed={seed:#x} mode={mode} phaseB iter={batch_idx}: find_le mismatch"
            );
            let got_lt = block_on(tree.find_lt(&root, &min_k, pk)).unwrap();
            let expected_lt = if pick == 0 {
                None
            } else {
                let (lk, lv) = model.iter().nth(pick - 1).unwrap();
                Some((lk.clone(), lv.clone()))
            };
            assert_eq!(
                got_lt, expected_lt,
                "seed={seed:#x} mode={mode} phaseB iter={batch_idx}: find_lt mismatch"
            );
        }
    }

    // Phase C: drain to completely empty in randomized, reverse-sorted, and alternating-stride orders.
    let drain_patterns = ["random", "reverse", "alternating"];
    for (pat_idx, pat) in drain_patterns.iter().enumerate() {
        if model.is_empty() {
            let mut ov = TreeOverlay::new();
            for _ in 0..140 {
                let (k, v) = gen_key_and_value(&mut rng, 300);
                model.insert(k.clone(), v.clone());
                ov.put(k, v);
            }
            let ops = ov.take_sorted_ops();
            let tree = CowTree::with_crypto(&store, &arena, crypto);
            let (new_root, new_nodes) = block_on(tree.apply_batch(&root, &ops)).unwrap();
            store.put_nodes(new_nodes);
            root = new_root;
        }
        let mut keys: Vec<TreeKey> = model.keys().cloned().collect();
        match pat_idx {
            0 => {
                for i in (1..keys.len()).rev() {
                    let j = rng.next_usize(i + 1);
                    keys.swap(i, j);
                }
            }
            1 => keys.reverse(),
            _ => {
                let mut reordered = Vec::with_capacity(keys.len());
                for step in 0..2 {
                    for (idx, k) in keys.iter().enumerate() {
                        if idx % 2 == step {
                            reordered.push(k.clone());
                        }
                    }
                }
                keys = reordered;
            }
        }
        for (chunk_idx, chunk) in keys.chunks(64).enumerate() {
            let mut ov = TreeOverlay::new();
            for k in chunk {
                model.remove(k);
                ov.delete(k.clone());
            }
            let ops = ov.take_sorted_ops();
            let tree = CowTree::with_crypto(&store, &arena, crypto);
            let (new_root, new_nodes) = block_on(tree.apply_batch(&root, &ops)).unwrap();
            store.put_nodes(new_nodes);
            root = new_root;
            let _ = verify_tree_structure(
                &store,
                &mut decoded_cache,
                &root,
                crypto,
                &model,
                &format!("seed={seed:#x} mode={mode} drain={pat} iter={chunk_idx}"),
            );
        }
        assert!(model.is_empty());
        let final_height = verify_tree_structure(
            &store,
            &mut decoded_cache,
            &root,
            crypto,
            &model,
            &format!("seed={seed:#x} mode={mode} drain={pat} final"),
        );
        assert_eq!(
            final_height, 0,
            "seed={seed:#x} mode={mode} drain={pat}: empty tree must collapse to height 0"
        );
    }
}

// ---------------------------------------------------------------------------
// Suite 1: Plaintext + Encrypted B+tree split/merge/delete invariants
// ---------------------------------------------------------------------------

#[test]
fn btree_split_merge_delete_invariant_model_plaintext_and_encrypted() {
    run_btree_workload(0xC077_0001, None);
    let crypto = make_test_crypto(0xC077_E001);
    run_btree_workload(0xC077_0002, Some(&crypto));
}

// ---------------------------------------------------------------------------
// Suite 2: Oversized entry bounds & cursor/overlay differential (>1100 tombstones)
// ---------------------------------------------------------------------------

#[test]
fn btree_oversized_entry_and_cursor_overlay_differential() {
    let store = InlineHeadStore::default();
    let arena = RefCell::new(Arena::new(ArenaConfig::fixed_32mib()));
    let (plain_empty, plain_bytes) = Node::empty_leaf().encode().unwrap();
    store.put_nodes(vec![(plain_empty, plain_bytes)]);

    // 1. Exact max leaf entry fit vs +1 byte -> Errno::E2BIG (plaintext).
    let key = TreeKey::new(1, KIND_INODE_ITEM, b"k".to_vec());
    let overhead = NODE_HEADER_BYTES + Node::leaf_entry_encoded_size(&key, 0);
    let max_val_plain = NODE_MAX_BYTES - overhead;
    let tree_plain = CowTree::new(&store, &arena);
    assert!(
        block_on(tree_plain.apply_batch(&plain_empty, &[(key.clone(), Some(vec![0x11; max_val_plain]))])).is_ok(),
        "exact NODE_MAX_BYTES plaintext leaf entry must fit"
    );
    assert_eq!(
        block_on(
            tree_plain.apply_batch(&plain_empty, &[(key.clone(), Some(vec![0x11; max_val_plain + 1]))])
        ),
        Err(Errno::E2BIG),
        "NODE_MAX_BYTES + 1 plaintext leaf entry must fail E2BIG"
    );

    // 2. Exact max leaf entry fit vs +1 byte -> Errno::E2BIG (encrypted).
    let crypto = make_test_crypto(0xE2B1_0001);
    let (enc_empty, enc_bytes) = crypto.encode_node(&Node::empty_leaf()).unwrap();
    store.put_nodes(vec![(enc_empty, enc_bytes)]);
    let enc_overhead =
        ENVELOPE_NODE_SPLIT_HEADER_BYTES + Node::leaf_entry_encoded_size(&key, 0) + ENVELOPE_LEAF_ENTRY_MAX_DELTA;
    let max_val_enc = NODE_MAX_BYTES - enc_overhead;
    let tree_enc = CowTree::with_crypto(&store, &arena, Some(&crypto));
    assert!(
        block_on(tree_enc.apply_batch(&enc_empty, &[(key.clone(), Some(vec![0x22; max_val_enc]))])).is_ok(),
        "exact encrypted leaf budget entry must fit"
    );
    assert_eq!(
        block_on(
            tree_enc.apply_batch(&enc_empty, &[(key.clone(), Some(vec![0x22; max_val_enc + 1]))])
        ),
        Err(Errno::E2BIG),
        "encrypted leaf budget + 1 must fail E2BIG"
    );

    // 3. Exact KEY_TAIL_MAX_BYTES (4096 ok vs 4097 rejected).
    let ok_tail_key = TreeKey::new(2, KIND_XATTR_ITEM, vec![b'a'; KEY_TAIL_MAX_BYTES]);
    let bad_tail_key = TreeKey::new(2, KIND_XATTR_ITEM, vec![b'a'; KEY_TAIL_MAX_BYTES + 1]);
    let ok_node = Node::Leaf {
        entries: vec![LeafEntry {
            key: ok_tail_key.clone(),
            value: vec![1, 2, 3],
        }],
    };
    let (ok_d, ok_raw) = ok_node.encode().expect("4096-byte key tail must encode");
    assert_eq!(Node::decode_verified(&ok_d, &ok_raw).unwrap(), ok_node);
    let bad_node = Node::Leaf {
        entries: vec![LeafEntry {
            key: bad_tail_key.clone(),
            value: vec![1],
        }],
    };
    assert_eq!(bad_node.encode(), Err(Errno::E2BIG));
    assert_eq!(
        block_on(tree_plain.apply_batch(&plain_empty, &[(bad_tail_key, Some(vec![1]))])),
        Err(Errno::E2BIG)
    );

    // 4. Multi-leaf `find_lt` stepping back into preceding sibling subtrees, variable-length tails
    //    with consecutive overlay tombstones, and >1100 consecutive tombstones in scan_range_with_overlay.
    let mut base_ops: Vec<(TreeKey, Option<Vec<u8>>)> = Vec::new();
    let mut model: BTreeMap<TreeKey, Vec<u8>> = BTreeMap::new();
    // Commit 1,300 keys across many leaves so multi-level internal nodes exist.
    for i in 0u64..1300 {
        let tail = format!("k{:05}", i).into_bytes();
        let k = TreeKey::new(10, KIND_DIR_ITEM, tail);
        let v = vec![(i & 0xff) as u8; 48];
        model.insert(k.clone(), v.clone());
        base_ops.push((k, Some(v)));
    }
    // Add tricky variable-length tails on ino=20.
    let tricky_tails: &[&[u8]] = &[b"", b"a", b"a\0", b"a\0\0", b"aa", b"ab", b"b", b"\xff"];
    for (idx, t) in tricky_tails.iter().enumerate() {
        let k = TreeKey::new(20, KIND_DIR_ITEM, t.to_vec());
        let v = vec![idx as u8; 8];
        model.insert(k.clone(), v.clone());
        base_ops.push((k, Some(v)));
    }
    base_ops.sort_by(|a, b| a.0.cmp(&b.0));
    let (root, nodes) = block_on(tree_plain.apply_batch(&plain_empty, &base_ops)).unwrap();
    store.put_nodes(nodes);

    // Differential `find_lt` over every committed key + synthetic keys strictly between leaves.
    let min_k = TreeKey::new(0, 0, Vec::new());
    let committed_keys: Vec<TreeKey> = model.keys().cloned().collect();
    for (i, k) in committed_keys.iter().enumerate().step_by(7) {
        let got = block_on(tree_plain.find_lt(&root, &min_k, k)).unwrap();
        let exp = if i == 0 {
            None
        } else {
            let pk = &committed_keys[i - 1];
            Some((pk.clone(), model[pk].clone()))
        };
        assert_eq!(got, exp, "find_lt mismatch at committed key idx={i}");
    }

    // Tombstone 1,150 consecutive keys in `ino=10` (`k00050..k01200`) and several tricky tails.
    let mut overlay = TreeOverlay::new();
    let mut expected_merged = model.clone();
    for i in 50u64..1200 {
        let k = TreeKey::new(10, KIND_DIR_ITEM, format!("k{:05}", i).into_bytes());
        overlay.delete(k.clone());
        expected_merged.remove(&k);
    }
    // Insert a few live staged keys inside the tombstoned gap.
    for i in [500u64, 900u64] {
        let k = TreeKey::new(10, KIND_DIR_ITEM, format!("k{:05}_live", i).into_bytes());
        let v = vec![0xee; 12];
        overlay.put(k.clone(), v.clone());
        expected_merged.insert(k, v);
    }
    // Tombstone tricky tails `a\0`, `a\0\0`, `aa`, `ab`.
    for t in &[b"a\0".as_slice(), b"a\0\0", b"aa", b"ab"] {
        let k = TreeKey::new(20, KIND_DIR_ITEM, t.to_vec());
        overlay.delete(k.clone());
        expected_merged.remove(&k);
    }

    // Verify `scan_range_with_overlay` skips all 1,150 tombstones cleanly without stalling.
    let scan_start = TreeKey::kind_start(10, KIND_DIR_ITEM);
    let scan_end = TreeKey::kind_end(10, KIND_DIR_ITEM);
    let scanned =
        block_on(tree_plain.scan_range_with_overlay(&root, &overlay, &scan_start, &scan_end, 500))
            .unwrap();
    let exp_scan: Vec<(TreeKey, Vec<u8>)> = expected_merged
        .range(scan_start..scan_end)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(
        scanned, exp_scan,
        "scan_range_with_overlay >1100 tombstones mismatch"
    );

    // Verify `find_le_with_overlay` on all tricky variable-length tails.
    let min_20 = TreeKey::kind_start(20, KIND_DIR_ITEM);
    for probe in &[
        b"".as_slice(),
        b"a",
        b"a\0",
        b"a\0\0",
        b"a\0\0\0",
        b"aa",
        b"ab",
        b"ac",
        b"b",
        b"c",
        b"\xff",
    ] {
        let max_k = TreeKey::new(20, KIND_DIR_ITEM, probe.to_vec());
        let got =
            block_on(tree_plain.find_le_with_overlay(&root, &overlay, &min_20, &max_k)).unwrap();
        let exp = expected_merged
            .range(min_20.clone()..=max_k.clone())
            .next_back()
            .map(|(k, v)| (k.clone(), v.clone()));
        assert_eq!(got, exp, "find_le_with_overlay mismatch for probe={probe:?}");
    }

    // 5. `TreeOverlay::merge_under`, `merged_with`, `find_merged_live_le`, `collect_merged_range`,
    //    and `clear_and_zeroize` precedence.
    let k1 = TreeKey::inode_item(1);
    let k2 = TreeKey::inode_item(2);
    let k3 = TreeKey::inode_item(3);
    let k4 = TreeKey::inode_item(4);
    let mut lower = TreeOverlay::new();
    lower.put(k1.clone(), b"lower1".to_vec());
    lower.put(k2.clone(), b"lower2".to_vec());
    lower.delete(k3.clone());
    lower.put(k4.clone(), b"lower4".to_vec());

    let mut upper = TreeOverlay::new();
    upper.put(k1.clone(), b"upper1".to_vec()); // overrides lower put
    upper.delete(k2.clone()); // tombstones lower put
    upper.put(k3.clone(), b"upper3".to_vec()); // resurrects lower tombstone

    let combined = lower.merged_with(&upper);
    assert_eq!(combined.get(&k1), Some(Some(b"upper1".as_slice())));
    assert_eq!(combined.get(&k2), Some(None));
    assert_eq!(combined.get(&k3), Some(Some(b"upper3".as_slice())));
    assert_eq!(combined.get(&k4), Some(Some(b"lower4".as_slice())));

    // Check `find_merged_live_le` matches `combined` even when upper tombstones lower's max.
    assert_eq!(
        TreeOverlay::find_merged_live_le(Some(&lower), Some(&upper), &k1, &k2),
        Some((k1.clone(), b"upper1".to_vec()))
    );
    assert_eq!(
        TreeOverlay::find_merged_live_le(Some(&lower), Some(&upper), &k1, &k4),
        Some((k4.clone(), b"lower4".to_vec()))
    );
    let range_merged = TreeOverlay::collect_merged_range(
        Some(&lower),
        Some(&upper),
        &k1,
        &TreeKey::inode_item(5),
    );
    assert_eq!(range_merged, combined.clone_sorted_ops());

    let mut target = upper.clone();
    target.merge_under(lower);
    assert_eq!(target.clone_sorted_ops(), combined.clone_sorted_ops());
    target.clear_and_zeroize();
    assert!(target.is_empty());
    assert_eq!(target.dirty_bytes(), 0);
}

// ---------------------------------------------------------------------------
// Suite 3: Malicious OSCOWA2 archive + multi-page PagedArchiveIndex tamper
// ---------------------------------------------------------------------------

fn resign_archive_footer(archive: &mut [u8], index_offset: u64, index_len: u64, root: Digest) {
    let f_start = archive.len() - ARCHIVE_FOOTER_BYTES;
    let idx_slice = &archive[index_offset as usize..(index_offset + index_len) as usize];
    let idx_sha = sha384(idx_slice);
    archive[f_start..f_start + 8].copy_from_slice(&ARCHIVE_FOOTER_MAGIC);
    archive[f_start + 8..f_start + 10].copy_from_slice(&ARCHIVE_VERSION.to_be_bytes());
    archive[f_start + 10..f_start + 12].copy_from_slice(&0u16.to_be_bytes());
    archive[f_start + 12..f_start + 16].copy_from_slice(&[0u8; 4]);
    archive[f_start + 16..f_start + 24].copy_from_slice(&index_offset.to_be_bytes());
    archive[f_start + 24..f_start + 32].copy_from_slice(&index_len.to_be_bytes());
    archive[f_start + 32..f_start + 80].copy_from_slice(root.as_slice());
    archive[f_start + 80..f_start + 128].copy_from_slice(idx_sha.as_slice());
}

fn build_valid_archive(
    num_packs: usize,
    blocks_per_pack: usize,
    extra_nodes: usize,
) -> (Vec<u8>, Digest, Vec<Digest>, Vec<Digest>, Vec<Digest>) {
    let mut writer = ArchiveWriter::new();
    let mut out = Vec::new();
    out.extend_from_slice(&writer.header_bytes());

    let mut pack_digests = Vec::new();
    let mut block_digests = Vec::new();
    let mut node_digests = Vec::new();

    for p in 0..num_packs {
        let mut blks = Vec::with_capacity(blocks_per_pack);
        for b in 0..blocks_per_pack {
            let payload = format!("pack-{p}-blk-{b}-payload").into_bytes();
            let d = sha384(&payload);
            block_digests.push(d);
            blks.push((d, payload));
        }
        let built = encode_pack(&blks).unwrap();
        let pd = sha384(&built.bytes);
        if writer.record_pack(&built).unwrap() {
            out.extend_from_slice(&built.bytes);
            pack_digests.push(pd);
        }
    }

    for n in 0..extra_nodes {
        let node = Node::Leaf {
            entries: vec![LeafEntry {
                key: TreeKey::inode_item(n as u64 + 1),
                value: format!("node-val-{n}").into_bytes(),
            }],
        };
        let (nd, nb) = node.encode().unwrap();
        if let Some(prefix) = writer.record_node(nd, &nb).unwrap() {
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&nb);
            node_digests.push(nd);
        }
    }

    let root_obj = RootObject {
        format_version: COWFS_FORMAT_VERSION,
        features: ROOT_FEATURE_ACCOUNTING,
        volume_uuid: "00000000-0000-4000-8000-000000000001".into(),
        next_ino: 100,
        generation: 1,
        parent_root: None,
        subvols: BTreeMap::from([("@".into(), node_digests[0])]),
        allocated_bytes: 0,
        inode_count: 1,
        subvol_catalog: None,
    };
    let (root_dig, root_bytes) = root_obj.encode().unwrap();
    if let Some(prefix) = writer.record_node(root_dig, &root_bytes).unwrap() {
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&root_bytes);
        node_digests.push(root_dig);
    }

    for chunk in writer.finish_chunks(root_dig).unwrap() {
        out.extend_from_slice(&chunk);
    }
    (out, root_dig, pack_digests, block_digests, node_digests)
}

#[test]
fn oscowa2_malicious_archive_and_paged_index_tamper() {
    let (valid_bytes, root_dig, _, _, _) = build_valid_archive(2, 2, 3);
    let reader = MutVecArchiveReader::new(valid_bytes.clone());
    let (footer, _) = block_on(open_archive_index(&reader)).expect("valid archive must open");

    // 1. Header checks.
    assert_eq!(decode_archive_header(&[0u8; 15]), Err(Errno::EIO));
    let mut bad_hdr = valid_bytes[..ARCHIVE_HEADER_BYTES].to_vec();
    bad_hdr[0] ^= 0xff;
    assert_eq!(decode_archive_header(&bad_hdr), Err(Errno::EIO));

    let mut wrong_ver = valid_bytes[..ARCHIVE_HEADER_BYTES].to_vec();
    wrong_ver[8..10].copy_from_slice(&(ARCHIVE_VERSION + 1).to_be_bytes());
    assert_eq!(decode_archive_header(&wrong_ver), Err(Errno::EPROTONOSUPPORT));

    let mut bad_flags = valid_bytes[..ARCHIVE_HEADER_BYTES].to_vec();
    bad_flags[10..12].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(decode_archive_header(&bad_flags), Err(Errno::EPROTONOSUPPORT));

    let mut bad_res = valid_bytes[..ARCHIVE_HEADER_BYTES].to_vec();
    bad_res[15] = 1;
    assert_eq!(decode_archive_header(&bad_res), Err(Errno::EIO));

    // 2. Footer checks.
    let valid_footer_bytes = &valid_bytes[valid_bytes.len() - ARCHIVE_FOOTER_BYTES..];
    let file_size = valid_bytes.len() as u64;
    assert_eq!(
        decode_archive_footer(&valid_footer_bytes[..127], file_size),
        Err(Errno::EIO)
    );
    let mut f = valid_footer_bytes.to_vec();
    f[0] ^= 1;
    assert_eq!(decode_archive_footer(&f, file_size), Err(Errno::EIO));

    let mut f = valid_footer_bytes.to_vec();
    f[8..10].copy_from_slice(&(ARCHIVE_VERSION + 1).to_be_bytes());
    assert_eq!(
        decode_archive_footer(&f, file_size),
        Err(Errno::EPROTONOSUPPORT)
    );

    let mut f = valid_footer_bytes.to_vec();
    f[10..12].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        decode_archive_footer(&f, file_size),
        Err(Errno::EPROTONOSUPPORT)
    );

    let mut f = valid_footer_bytes.to_vec();
    f[12] = 1; // reserved != 0
    assert_eq!(decode_archive_footer(&f, file_size), Err(Errno::EIO));

    let mut f = valid_footer_bytes.to_vec();
    f[16..24].copy_from_slice(&15u64.to_be_bytes()); // index_offset < 16
    assert_eq!(decode_archive_footer(&f, file_size), Err(Errno::EIO));

    let mut f = valid_footer_bytes.to_vec();
    f[24..32].copy_from_slice(&(ARCHIVE_MAX_INDEX_BYTES + 1).to_be_bytes());
    assert_eq!(
        decode_archive_footer(&f, ARCHIVE_MAX_INDEX_BYTES + 1024),
        Err(Errno::EIO)
    );

    let mut f = valid_footer_bytes.to_vec();
    f[16..24].copy_from_slice(&(u64::MAX - 8).to_be_bytes()); // overflow
    f[24..32].copy_from_slice(&16u64.to_be_bytes());
    assert_eq!(decode_archive_footer(&f, u64::MAX), Err(Errno::EIO));

    let mut f = valid_footer_bytes.to_vec();
    f[16..24].copy_from_slice(&(footer.index_offset + 1).to_be_bytes()); // != file_size - 128
    assert_eq!(decode_archive_footer(&f, file_size), Err(Errno::EIO));

    // Wrong index_sha384 fails open_archive_index & decode_archive_index.
    let mut bad_sha = valid_bytes.clone();
    let last = bad_sha.len() - 1;
    bad_sha[last] ^= 0x80;
    assert_eq!(
        block_on(open_archive_index(&MutVecArchiveReader::new(bad_sha))).err(),
        Some(Errno::EIO)
    );

    // 3. Index semantic attacks WITH valid recomputed `index_sha384`!
    let idx_off = footer.index_offset as usize;
    let idx_len = footer.index_len as usize;
    let base_idx = valid_bytes[idx_off..idx_off + idx_len].to_vec();
    let parsed_idx = decode_archive_index(&base_idx, &footer).unwrap();
    assert_eq!(parsed_idx.packs.len(), 2);
    assert_eq!(parsed_idx.blocks.len(), 4);
    assert_eq!(parsed_idx.nodes.len(), 4);

    let test_mutated_index = |label: &str, mutate: &dyn Fn(&mut Vec<u8>)| {
        let mut arch = valid_bytes.clone();
        let mut idx = base_idx.clone();
        mutate(&mut idx);
        let new_len = idx.len() as u64;
        arch.truncate(idx_off);
        arch.extend_from_slice(&idx);
        arch.resize(arch.len() + ARCHIVE_FOOTER_BYTES, 0);
        resign_archive_footer(&mut arch, idx_off as u64, new_len, root_dig);
        let r = MutVecArchiveReader::new(arch);
        assert_eq!(
            block_on(open_archive_index(&r)).err(),
            Some(Errno::EIO),
            "malicious index '{label}' must be rejected with EIO"
        );
    };

    let pack0_off = 4usize;
    let pack1_off = 4 + 60;
    let blocks_hdr_off = 4 + 2 * 60;
    let block0_off = blocks_hdr_off + 4;
    let block1_off = block0_off + 60;
    let nodes_hdr_off = block0_off + 4 * 60;
    let node0_off = nodes_hdr_off + 4;
    let node1_off = node0_off + 60;

    // Unsorted packs (swap pack0 and pack1).
    test_mutated_index("unsorted packs", &|idx| {
        let a = idx[pack0_off..pack0_off + 60].to_vec();
        let b = idx[pack1_off..pack1_off + 60].to_vec();
        idx[pack0_off..pack0_off + 60].copy_from_slice(&b);
        idx[pack1_off..pack1_off + 60].copy_from_slice(&a);
    });
    // Duplicate pack digest.
    test_mutated_index("duplicate pack digest", &|idx| {
        let d = idx[pack0_off..pack0_off + 48].to_vec();
        idx[pack1_off..pack1_off + 48].copy_from_slice(&d);
    });
    // Unsorted blocks.
    test_mutated_index("unsorted blocks", &|idx| {
        let a = idx[block0_off..block0_off + 60].to_vec();
        let b = idx[block1_off..block1_off + 60].to_vec();
        idx[block0_off..block0_off + 60].copy_from_slice(&b);
        idx[block1_off..block1_off + 60].copy_from_slice(&a);
    });
    // Duplicate block digest.
    test_mutated_index("duplicate block digest", &|idx| {
        let d = idx[block0_off..block0_off + 48].to_vec();
        idx[block1_off..block1_off + 48].copy_from_slice(&d);
    });
    // pack_idx >= packs.len().
    test_mutated_index("oob pack_idx", &|idx| {
        idx[block0_off + 48..block0_off + 52].copy_from_slice(&99u32.to_be_bytes());
    });
    // pack_off + block_len overflow.
    test_mutated_index("pack_off overflow", &|idx| {
        idx[block0_off + 52..block0_off + 56].copy_from_slice(&u32::MAX.to_be_bytes());
        idx[block0_off + 56..block0_off + 60].copy_from_slice(&16u32.to_be_bytes());
    });
    // pack_off + block_len > pack.len.
    test_mutated_index("block past pack end", &|idx| {
        let p_len = parsed_idx.packs[parsed_idx.blocks[0].pack_idx as usize].len;
        idx[block0_off + 52..block0_off + 56].copy_from_slice(&(p_len - 1).to_be_bytes());
        idx[block0_off + 56..block0_off + 60].copy_from_slice(&8u32.to_be_bytes());
    });
    // block_len > EXTENT_MAX_BYTES.
    test_mutated_index("block_len > EXTENT_MAX_BYTES", &|idx| {
        idx[block0_off + 56..block0_off + 60]
            .copy_from_slice(&(EXTENT_MAX_BYTES + 1).to_be_bytes());
    });
    // Unsorted nodes.
    test_mutated_index("unsorted nodes", &|idx| {
        let a = idx[node0_off..node0_off + 60].to_vec();
        let b = idx[node1_off..node1_off + 60].to_vec();
        idx[node0_off..node0_off + 60].copy_from_slice(&b);
        idx[node1_off..node1_off + 60].copy_from_slice(&a);
    });
    // Duplicate node digest.
    test_mutated_index("duplicate node digest", &|idx| {
        let d = idx[node0_off..node0_off + 48].to_vec();
        idx[node1_off..node1_off + 48].copy_from_slice(&d);
    });
    // node.offset < 4 underflow.
    test_mutated_index("node offset < 4", &|idx| {
        idx[node0_off + 48..node0_off + 56].copy_from_slice(&2u64.to_be_bytes());
    });
    // Gapped pack section.
    test_mutated_index("gapped pack section", &|idx| {
        let cur_len = u32::from_be_bytes(idx[pack0_off + 56..pack0_off + 60].try_into().unwrap());
        idx[pack0_off + 56..pack0_off + 60].copy_from_slice(&(cur_len - 1).to_be_bytes());
    });
    // Trailing bytes after index section.
    test_mutated_index("trailing bytes after index", &|idx| {
        idx.extend_from_slice(&[0u8; 4]);
    });
    // Missing root_digest in node index (valid SHA-384 footer pointing to absent digest).
    {
        let mut arch = valid_bytes.clone();
        resign_archive_footer(&mut arch, idx_off as u64, idx_len as u64, sha384(b"missing"));
        assert_eq!(
            block_on(open_archive_index(&MutVecArchiveReader::new(arch))).err(),
            Some(Errno::EIO)
        );
    }

    // 4. Multi-page `PagedArchiveIndex` stress (>2,300 entries => >138 KiB index => >4 pages of 32 KiB)
    //    plus evicted backing page 1-bit tamper detection!
    let (big_arch, big_root, _, _, big_nodes) = build_valid_archive(1, 2, 2_320);
    let big_reader = MutVecArchiveReader::new(big_arch);
    let (big_footer, paged) = block_on(open_archive_index(&big_reader))
        .expect("large multi-page archive must open cleanly");
    assert!(
        big_footer.index_len > 4 * 32 * 1024,
        "index_len {} must span > 4 pages of 32 KiB",
        big_footer.index_len
    );
    assert_eq!(paged.nodes.len(), big_nodes.len());

    // Sort big_nodes to probe first, middle, straddling page boundaries (around index 546, 1092, 1638),
    // last, and missing keys.
    let mut sorted_nodes = big_nodes.clone();
    sorted_nodes.sort();
    for probe_idx in [
        0usize,
        1,
        545,
        546,
        547,
        1091,
        1092,
        1093,
        1637,
        1638,
        1639,
        sorted_nodes.len() - 1,
    ] {
        let dig = &sorted_nodes[probe_idx];
        let found = block_on(paged.find_node(&big_reader, dig))
            .unwrap()
            .unwrap_or_else(|| panic!("node at sorted idx {probe_idx} must be found"));
        assert_eq!(found.digest, *dig);
    }
    assert!(
        block_on(paged.find_node(&big_reader, &big_root))
            .unwrap()
            .is_some()
    );
    assert!(
        block_on(paged.find_node(&big_reader, &sha384(b"definitely-absent")))
            .unwrap()
            .is_none()
    );

    // Touch pages 1, 2, 3, 4 so page 0 is evicted from the 4-page cache, then flip 1 bit in page 0
    // and verify looking up a page-0 key fails `Errno::EIO` via `self.hashes[0]` verification!
    for idx in [600usize, 1200, 1800, 2300] {
        let _ = block_on(paged.node_at(&big_reader, idx)).unwrap();
    }
    big_reader.flip_bit(big_footer.index_offset as usize + 64);
    assert_eq!(
        block_on(paged.node_at(&big_reader, 0)).err(),
        Some(Errno::EIO),
        "tampering evicted index page 0 must fail EIO on reload"
    );

    // 5. 500-iter deterministic PRNG byte-mutation fuzz over `open_archive_index` & `probe_archive_footer`.
    let seed = 0xA2C4_17E5u64;
    let mut rng = Rng::new(seed);
    for iter in 0..500usize {
        let mutated = rng.mutate_bytes(&valid_bytes);
        let r = MutVecArchiveReader::new(mutated);
        let _ = block_on(probe_archive_footer(&r));
        let _ = block_on(open_archive_index(&r));
        if iter % 50 == 0 {
            let random_blob = rng.gen_vec(256);
            let rr = MutVecArchiveReader::new(random_blob);
            let _ = block_on(open_archive_index(&rr));
        }
    }
}

// ---------------------------------------------------------------------------
// Suite 4: Node, RootObject, ExtentDataValue, RawVolumeMeta, Pack, Stream,
//          COWE Envelope, and COWK Keyring codec fuzz + adversarial checks
// ---------------------------------------------------------------------------

#[test]
fn cowtree_node_pack_stream_crypto_codec_fuzz() {
    let seed = 0xC0DE_F022u64;
    let mut rng = Rng::new(seed);

    // Build real corpus seeds for every wire codec.
    let leaf = Node::Leaf {
        entries: vec![
            LeafEntry {
                key: TreeKey::inode_item(1),
                value: b"inode-bytes".to_vec(),
            },
            LeafEntry {
                key: TreeKey::extent_data(1, 0),
                value: ExtentDataValue::Inline(b"inline-hello".to_vec())
                    .encode()
                    .unwrap(),
            },
        ],
    };
    let (leaf_dig, leaf_raw) = leaf.encode().unwrap();

    let internal = Node::Internal {
        level: 1,
        entries: vec![
            InternalEntry {
                key: TreeKey::inode_item(1),
                child: leaf_dig,
            },
            InternalEntry {
                key: TreeKey::inode_item(2),
                child: sha384(b"sibling"),
            },
        ],
    };
    let (int_dig, int_raw) = internal.encode().unwrap();

    let root_obj = RootObject {
        format_version: COWFS_FORMAT_VERSION,
        features: ROOT_FEATURE_ACCOUNTING,
        volume_uuid: "12345678-1234-4123-8123-123456789abc".into(),
        next_ino: 42,
        generation: 7,
        parent_root: Some(sha384(b"parent")),
        subvols: BTreeMap::from([("@".into(), int_dig)]),
        allocated_bytes: 65536,
        inode_count: 3,
        subvol_catalog: None,
    };
    let (root_dig, root_raw) = root_obj.encode().unwrap();

    let ext_raw = ExtentDataValue::Extent {
        len: 4096,
        digest: sha384(b"blk"),
        block_offset: 0,
    }
    .encode()
    .unwrap();
    let raw_meta = RawVolumeMeta {
        version: RAW_VOLUME_META_VERSION,
        block_size: 4096,
        size_bytes: 1024 * 1024,
        flags: 0,
        created_at: Timespec { sec: 100, nsec: 0 },
        modified_at: Timespec { sec: 200, nsec: 0 },
    };
    let raw_meta_bytes = raw_meta.encode().unwrap();

    // Plaintext & encrypted COWP v2 packs.
    let blk_a = b"plaintext-block-alpha".to_vec();
    let blk_b = b"plaintext-block-beta".to_vec();
    let plain_pack = encode_pack(&[(sha384(&blk_a), blk_a.clone()), (sha384(&blk_b), blk_b.clone())])
        .unwrap();

    let lineage = LineageId([0x11; 16]);
    let dek = VolumeDek::from_bytes([0x22; 32]);
    let enc_ctx = PackEncryptionCtx::new(lineage, KEY_EPOCH_INITIAL, dek.clone()).unwrap();
    let enc_pack = encode_encrypted_pack(&enc_ctx, &[b"secret-alpha", b"secret-beta"]).unwrap();
    let mut keyring = LineageKeyring::new();
    keyring.insert(lineage, KEY_EPOCH_INITIAL, dek.clone()).unwrap();

    let (_, cowe_node_raw) =
        EncryptedNodeEnvelope::seal_node(&leaf, lineage, KEY_EPOCH_INITIAL, &dek).unwrap();
    let (_, cowe_root_raw) =
        EncryptedRootEnvelope::seal_root(&root_obj, lineage, KEY_EPOCH_INITIAL, &dek).unwrap();
    let cowk_raw = keyring.seal_keyring(lineage, KEY_EPOCH_INITIAL, &dek).unwrap();
    let (enc_blk_dig, enc_blk_stored, enc_blk_flags) =
        seal_encrypted_pack_block(&enc_ctx, &[0x33; 32], 0, 0, b"enc-block-body").unwrap();

    // Build a valid OSCOWS2 stream.
    let mut enc_stream = StreamEncoder::new();
    let mut valid_stream = Vec::new();
    let stream_hdr = StreamHeader::full("vol-fuzz", root_dig);
    valid_stream.extend_from_slice(&enc_stream.encode_header(&stream_hdr).unwrap());
    valid_stream.extend_from_slice(&enc_stream.encode_block(&sha384(&blk_a), &blk_a).unwrap());
    valid_stream.extend_from_slice(&enc_stream.encode_node(&leaf_dig, &leaf_raw).unwrap());
    valid_stream.extend_from_slice(&enc_stream.encode_node(&root_dig, &root_raw).unwrap());
    valid_stream.extend_from_slice(&enc_stream.encode_end().unwrap());

    // 1. 400-iter deterministic PRNG mutation fuzz over every decoder (zero panics!).
    for iter in 0..400usize {
        let m_leaf = rng.mutate_bytes(&leaf_raw);
        let _ = Node::decode_unverified(&m_leaf);
        let _ = Node::decode_verified(&sha384(&m_leaf), &m_leaf);

        let m_int = rng.mutate_bytes(&int_raw);
        let _ = Node::decode_unverified(&m_int);

        let m_root = rng.mutate_bytes(&root_raw);
        let _ = RootObject::decode_verified(&sha384(&m_root), &m_root);

        let m_ext = rng.mutate_bytes(&ext_raw);
        let _ = ExtentDataValue::decode(&m_ext);

        let m_meta = rng.mutate_bytes(&raw_meta_bytes);
        let _ = RawVolumeMeta::decode(&m_meta);

        let m_ppack = rng.mutate_bytes(&plain_pack.bytes);
        let _ = decode_pack_trailer(&m_ppack);
        let _ = PackReader::from_bytes(&m_ppack);

        let m_epack = rng.mutate_bytes(&enc_pack.bytes);
        let _ = decode_pack_trailer(&m_epack);
        let _ = PackReader::from_bytes(&m_epack);

        let m_eblk = rng.mutate_bytes(&enc_blk_stored);
        let _ = open_encrypted_pack_block(&enc_ctx, 0, enc_blk_flags, 0, &m_eblk);
        let _ = open_encrypted_pack_block_with_keyring(
            &keyring,
            Some((lineage, KEY_EPOCH_INITIAL)),
            Some(KEY_EPOCH_INITIAL),
            &sha384(&m_eblk),
            None,
            enc_blk_flags,
            0,
            &m_eblk,
        );

        let m_cowe_n = rng.mutate_bytes(&cowe_node_raw);
        let _ = inspect_outer_envelope(&m_cowe_n);
        let _ = inspect_outer_envelope_verified(&sha384(&m_cowe_n), &m_cowe_n);
        let _ = EncryptedNodeEnvelope::open_node_with_keyring(&sha384(&m_cowe_n), &m_cowe_n, &keyring);

        let m_cowe_r = rng.mutate_bytes(&cowe_root_raw);
        let _ = EncryptedRootEnvelope::open_root_with_keyring(&sha384(&m_cowe_r), &m_cowe_r, &keyring);

        let m_cowk = rng.mutate_bytes(&cowk_raw);
        let _ = LineageKeyring::open_keyring(&m_cowk, lineage, KEY_EPOCH_INITIAL, &dek);

        let m_stream = rng.mutate_bytes(&valid_stream);
        let mut dec = StreamDecoder::new();
        let _ = dec.feed(&m_stream);
        if iter % 40 == 0 {
            let garbage = rng.gen_vec(128);
            let _ = Node::decode_unverified(&garbage);
            let _ = RootObject::decode_verified(&sha384(&garbage), &garbage);
            let _ = inspect_outer_envelope(&garbage);
            let _ = decode_pack_trailer(&garbage);
            let _ = LineageKeyring::open_keyring(&garbage, lineage, KEY_EPOCH_INITIAL, &dek);
        }
    }

    // Verify clean encrypted block still opens under keyring after fuzzing.
    assert_eq!(
        open_encrypted_pack_block_with_keyring(
            &keyring,
            Some((lineage, KEY_EPOCH_INITIAL)),
            Some(KEY_EPOCH_INITIAL),
            &enc_blk_dig,
            Some(0),
            enc_blk_flags,
            0,
            &enc_blk_stored,
        )
        .unwrap(),
        b"enc-block-body"
    );

    // 2. `StreamDecoder` adversarial chunking (1B, 3B, 7B, and PRNG-sized chunks).
    let decode_in_chunks = |data: &[u8], chunk_sizes: &[usize]| -> Vec<StreamEvent> {
        let mut dec = StreamDecoder::new();
        let mut events = Vec::new();
        let mut off = 0usize;
        let mut idx = 0usize;
        while off < data.len() {
            let sz = chunk_sizes[idx % chunk_sizes.len()].max(1);
            let end = (off + sz).min(data.len());
            dec.feed(&data[off..end]).unwrap();
            while let Some(ev) = dec.next_event() {
                events.push(ev);
            }
            off = end;
            idx += 1;
        }
        dec.finish().unwrap();
        assert!(dec.is_ended());
        events
    };
    let baseline = decode_in_chunks(&valid_stream, &[valid_stream.len()]);
    assert_eq!(decode_in_chunks(&valid_stream, &[1]), baseline);
    assert_eq!(decode_in_chunks(&valid_stream, &[3]), baseline);
    assert_eq!(decode_in_chunks(&valid_stream, &[7]), baseline);
    let prng_chunks: Vec<usize> = (0..64).map(|_| 1 + rng.next_usize(19)).collect();
    assert_eq!(decode_in_chunks(&valid_stream, &prng_chunks), baseline);

    // 3. `StreamDecoder` targeted header/frame rejections.
    // Bad magic
    let mut s = valid_stream.clone();
    s[0] ^= 1;
    assert_eq!(StreamDecoder::new().feed(&s), Err(Errno::EPROTONOSUPPORT));
    // Bad version
    let mut s = valid_stream.clone();
    s[8..10].copy_from_slice(&(STREAM_VERSION + 1).to_be_bytes());
    assert_eq!(StreamDecoder::new().feed(&s), Err(Errno::EPROTONOSUPPORT));
    // Unknown flags
    let mut s = valid_stream.clone();
    s[10..12].copy_from_slice(&0x0002u16.to_be_bytes());
    assert_eq!(StreamDecoder::new().feed(&s), Err(Errno::EPROTONOSUPPORT));
    // vol_len > 256
    let mut s = Vec::new();
    s.extend_from_slice(&STREAM_MAGIC);
    s.extend_from_slice(&STREAM_VERSION.to_be_bytes());
    s.extend_from_slice(&0u16.to_be_bytes());
    s.extend_from_slice(&257u16.to_be_bytes());
    s.extend_from_slice(&vec![b'x'; 257 + 96]);
    assert_eq!(StreamDecoder::new().feed(&s), Err(Errno::EIO));
    // Invalid UTF-8 volume id
    let mut s = Vec::new();
    s.extend_from_slice(&STREAM_MAGIC);
    s.extend_from_slice(&STREAM_VERSION.to_be_bytes());
    s.extend_from_slice(&0u16.to_be_bytes());
    s.extend_from_slice(&2u16.to_be_bytes());
    s.extend_from_slice(&[0xff, 0xfe]);
    s.extend_from_slice(&[0u8; 96]);
    assert_eq!(StreamDecoder::new().feed(&s), Err(Errno::EIO));
    // Incremental flag with zero parent_root
    let mut s = Vec::new();
    s.extend_from_slice(&STREAM_MAGIC);
    s.extend_from_slice(&STREAM_VERSION.to_be_bytes());
    s.extend_from_slice(&STREAM_FLAG_INCREMENTAL.to_be_bytes());
    s.extend_from_slice(&1u16.to_be_bytes());
    s.push(b'v');
    s.extend_from_slice(&[0u8; 48]);
    s.extend_from_slice(root_dig.as_slice());
    assert_eq!(StreamDecoder::new().feed(&s), Err(Errno::EIO));
    // Node body_len == 0 or > NODE_MAX_BYTES + 48, Block body_len > EXTENT_MAX_BYTES + 48.
    let hdr_bytes = StreamHeader::full("v", root_dig).encode().unwrap();
    for (ftype, bad_len) in [
        (FRAME_NODE, 0u32),
        (FRAME_NODE, (NODE_MAX_BYTES + CasDigest::LEN + 1) as u32),
        (FRAME_BLOCK, (EXTENT_MAX_BYTES as usize + CasDigest::LEN + 1) as u32),
        (FRAME_END, 63u32),
    ] {
        let mut s = hdr_bytes.clone();
        s.push(ftype);
        s.extend_from_slice(&bad_len.to_be_bytes());
        s.extend_from_slice(&[0u8; 64]);
        assert!(
            StreamDecoder::new().feed(&s).is_err(),
            "bad frame type={ftype:#x} len={bad_len} must fail"
        );
    }
    // END node/block count mismatch.
    let mut bad_end = valid_stream.clone();
    let end_len = bad_end.len();
    bad_end[end_len - 1] ^= 1; // flip block_count LSB
    assert_eq!(StreamDecoder::new().feed(&bad_end), Err(Errno::EIO));
    // Trailing bytes after END.
    let mut trailing = valid_stream.clone();
    trailing.push(0x00);
    assert_eq!(StreamDecoder::new().feed(&trailing), Err(Errno::EIO));

    // 4. `PackReader` / `decode_pack_trailer` / `validate_v2_pack_entry` boundary checks.
    assert_eq!(
        validate_v2_pack_entry(
            &PackIndexEntry {
                digest: sha384(b"x"),
                offset: 0,
                len: 10,
                raw_len: 10,
                flags: 0x0004, // unknown flag
            },
            KEY_EPOCH_UNENCRYPTED,
            Errno::EFBIG,
            Errno::EINVAL,
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        validate_v2_pack_entry(
            &PackIndexEntry {
                digest: sha384(b"x"),
                offset: 0,
                len: 10,
                raw_len: 10,
                flags: PACK_FLAG_COMPRESSED,
            },
            KEY_EPOCH_UNENCRYPTED,
            Errno::EFBIG,
            Errno::EINVAL,
        ),
        Err(Errno::EINVAL)
    );
    // Encrypted flag with len <= PACK_ENC_FRAMING_BYTES rejected.
    assert_eq!(
        validate_v2_pack_entry(
            &PackIndexEntry {
                digest: sha384(b"x"),
                offset: 0,
                len: PACK_ENC_FRAMING_BYTES,
                raw_len: 0,
                flags: PACK_FLAG_ENC_AES256GCM,
            },
            KEY_EPOCH_INITIAL,
            Errno::EFBIG,
            Errno::EINVAL,
        ),
        Err(Errno::EINVAL)
    );
    // Truncated trailer, trailing garbage, and > PACK_MAX_BYTES rejected.
    assert_eq!(decode_pack_trailer(&plain_pack.bytes[..plain_pack.bytes.len() - 1]), Err(Errno::EIO));
    let mut with_garbage = plain_pack.bytes.clone();
    with_garbage.push(0x55);
    assert_eq!(decode_pack_trailer(&with_garbage), Err(Errno::EIO));
    let mut oversized = vec![0u8; PACK_MAX_BYTES + 1];
    oversized[..plain_pack.bytes.len()].copy_from_slice(&plain_pack.bytes);
    assert_eq!(decode_pack_trailer(&oversized), Err(Errno::EIO));
    let mut bad_blk_pack = plain_pack.bytes.clone();
    bad_blk_pack[0] ^= 0x40;
    let pr = PackReader::from_bytes(&bad_blk_pack).unwrap();
    assert_eq!(pr.read_entry(0, None), Err(Errno::EIO));

    // PackBuilder splits cleanly at PACK_MAX_BYTES without failing on normal blocks.
    let mut pb = PackBuilder::with_encryption(Some(&enc_ctx)).unwrap();
    let d1 = pb.push_block(b"cached-pack-cipher-1").unwrap();
    let d2 = pb.push_block(b"cached-pack-cipher-2").unwrap();
    assert_ne!(d1, d2);
    let built = pb.finish().unwrap();
    assert_eq!(built.len(), 1);
    let pr_enc = PackReader::from_bytes(&built[0].bytes).unwrap();
    assert_eq!(pr_enc.read_entry(0, Some(&enc_ctx)).unwrap(), b"cached-pack-cipher-1");
    assert_eq!(pr_enc.read_entry(1, Some(&enc_ctx)).unwrap(), b"cached-pack-cipher-2");
}

// ---------------------------------------------------------------------------
// Suite 5: Arena LRU eviction order, dirty backpressure, and zeroize safety
// ---------------------------------------------------------------------------

#[test]
fn arena_lru_eviction_and_zeroize_invariants() {
    let cfg = ArenaConfig {
        tree_lru_bytes: 512,
        clean_data_bytes: 512,
        dirty_bytes: 256,
    };
    let mut arena = Arena::new(cfg);

    // 1. Clean data LRU order: insert 3 × 200B blocks (total 600 > 512 => evicts oldest).
    let d1 = sha384(b"blk-1");
    let d2 = sha384(b"blk-2");
    let d3 = sha384(b"blk-3");
    let v1 = Rc::new(vec![0x11u8; 200]);
    let v2 = Rc::new(vec![0x22u8; 200]);
    let v3 = Rc::new(vec![0x33u8; 200]);
    arena.put_data(d1, Rc::clone(&v1));
    arena.put_data(d2, Rc::clone(&v2));
    assert!(arena.get_data(&d1).is_some()); // touch d1 so d2 becomes LRU!
    arena.put_data(d3, Rc::clone(&v3));
    assert!(arena.get_data(&d2).is_none(), "LRU d2 must be evicted first");
    assert!(arena.get_data(&d1).is_some(), "touched d1 must survive");
    assert!(arena.get_data(&d3).is_some(), "newest d3 must survive");
    assert!(arena.stats().clean_data_bytes <= 512);
    assert!(arena.stats().evictions >= 1);

    // Oversized item (> clean_data_bytes) is silently not cached without panicking.
    let d_huge = sha384(b"huge");
    arena.put_data(d_huge, Rc::new(vec![0x99u8; 600]));
    assert!(arena.get_data(&d_huge).is_none());

    // 2. Dirty budget backpressure boundary.
    assert!(!arena.needs_backpressure_flush(256)); // dirty_bytes == 0 never triggers flush
    arena.set_dirty_bytes(200);
    assert!(!arena.needs_backpressure_flush(56)); // 200 + 56 == 256 fits
    assert!(arena.needs_backpressure_flush(57)); // 200 + 57 == 257 triggers flush
    assert_eq!(arena.dirty_bytes(), 200);
    assert_eq!(arena.dirty_budget(), 256);

    // 3. `purge_and_zeroize_clean_caches`: zeroizes uniquely-owned Rc buffers and never panics
    //    when an external strong Rc reference is still held.
    let d_sole = sha384(b"sole");
    let d_shared = sha384(b"shared");
    let sole_rc = Rc::new(vec![0xAAu8; 64]);
    let sole_weak = Rc::downgrade(&sole_rc);
    let shared_rc = Rc::new(vec![0xBBu8; 64]);
    let external_hold = Rc::clone(&shared_rc);

    arena.clear_clean_caches();
    arena.put_data(d_sole, sole_rc);
    arena.put_data(d_shared, shared_rc);
    // Also populate tree_lru with both solely-owned and shared nodes.
    let n_sole = Rc::new(Node::Leaf {
        entries: vec![LeafEntry {
            key: TreeKey::inode_item(7),
            value: b"secret-leaf".to_vec(),
        }],
    });
    let n_shared = Rc::new(Node::empty_leaf());
    let external_node = Rc::clone(&n_shared);
    arena.put_node(sha384(b"n-sole"), 64, n_sole);
    arena.put_node(sha384(b"n-shared"), 32, n_shared);

    arena.purge_and_zeroize_clean_caches();
    assert!(sole_weak.upgrade().is_none(), "solely-owned buffer must be dropped & zeroized");
    assert_eq!(
        &*external_hold,
        &vec![0xBBu8; 64],
        "externally-referenced Rc must stay intact without panic"
    );
    assert_eq!(*external_node, Node::empty_leaf());
    assert_eq!(arena.stats().clean_data_bytes, 0);
    assert_eq!(arena.stats().tree_lru_bytes, 0);
}
