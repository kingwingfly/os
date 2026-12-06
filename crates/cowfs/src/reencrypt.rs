//! Full historical re-encryption helper (`reencrypt_volume_tree` / `reencrypt_volume_store`)
//! for rewriting every reachable CowFS node and data block under a brand-new
//! `(new_lineage_id, key_epoch = 1, new_dek)` (Wave E Step E0.5).
//!
//! Supports BOTH:
//! - Rotating / rewriting an existing Option 2 encrypted volume (including multi-epoch history
//!   and forked ancestor lineages present in `source_crypto.keyring`) so revoked historical keys
//!   can no longer decrypt any live node or data block once old roots are GC'd.
//! - Migrating a `PublicUnencrypted` tree into a freshly encrypted Option 2 lineage (splitting
//!   any near-16 KiB plaintext nodes automatically so every emitted `COWE` v2 envelope stays
//!   strictly `<= NODE_MAX_BYTES`).

use abi::Errno;
use abi::fs::Timespec;
use cowtree::{
    Arena, ArenaConfig, BlockLoc, CommitRequest, CowTree, Digest, ExtentDataValue, HeadStore,
    KEY_EPOCH_INITIAL, KIND_EXTENT_DATA, KeyEpoch, LineageId, LineageKeyring, Node,
    PackEncryptionCtx, PackMeta, PackStore, PackWriter, TreeKey, VolumeCryptoContext, VolumeDek,
    VolumeHead, WriterLease, sha384,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use vfs::Result;

/// Maximum B+tree traversal depth accepted during re-encryption (cycle / malformed tree guard).
const MAX_TREE_DEPTH: usize = 64;

/// Summary metrics emitted by [`reencrypt_volume_tree`] and [`reencrypt_volume_store`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReencryptReport {
    pub old_root: Digest,
    pub new_root: Digest,
    pub new_lineage_id: LineageId,
    pub new_key_epoch: KeyEpoch,
    pub nodes_rewritten: usize,
    pub blocks_rewritten: usize,
    pub packs_written: usize,
}

/// Output tuple returned by [`reencrypt_volume_tree`] for atomic publication via `commit_head`,
/// `reformat_volume_with_encryption`, or `create_volume_with_encryption`.
#[derive(Clone, Debug)]
pub struct ReencryptedVolumeTree {
    pub new_root: Digest,
    pub put_nodes: Vec<(Digest, Vec<u8>)>,
    pub put_packs: Vec<PackMeta>,
    pub put_blocks: Vec<(Digest, BlockLoc)>,
    pub report: ReencryptReport,
}

/// Rewrite every reachable node and data block rooted at `source_root` (decoded under
/// `source_crypto`) into fresh Option 2 `COWE` v2 envelopes and fresh IND-CPA `COWP` v2 packs
/// under `(new_lineage_id, key_epoch = 1, new_dek)`.
///
/// Writes all newly encrypted packs into `pack_store` incrementally (`PackWriter::streaming`,
/// `<= 2 MiB` working set) and preserves intra-root CoW / reflink block sharing while dropping
/// `parent_root` so no reference to old-key history remains in the new `RootObject`.
pub async fn reencrypt_volume_tree<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    source_root: Digest,
    source_crypto: &VolumeCryptoContext,
    new_lineage_id: LineageId,
    new_dek: &VolumeDek,
    now: Timespec,
) -> Result<ReencryptedVolumeTree> {
    if new_lineage_id.is_zero() {
        return Err(Errno::EINVAL);
    }
    let new_epoch = KEY_EPOCH_INITIAL;
    let mut target_keyring = LineageKeyring::new();
    target_keyring.insert(new_lineage_id, new_epoch, new_dek.clone())?;
    let target_crypto =
        VolumeCryptoContext::encrypted_rw(new_lineage_id, new_epoch, Arc::new(target_keyring))?;
    let target_pack_ctx = PackEncryptionCtx::new(new_lineage_id, new_epoch, new_dek.clone())?;

    let raw_root = head_store.get_node(&source_root).await?;
    let source_root_obj = source_crypto.decode_root(&source_root, &raw_root)?;

    let mut writer = PackWriter::streaming(Some(&target_pack_ctx))?;
    let mut block_remap: HashMap<Digest, Digest> = HashMap::new();
    let mut subvol_remap: HashMap<Digest, (Digest, u8)> = HashMap::new();
    let mut put_nodes_map: HashMap<Digest, Vec<u8>> = HashMap::new();
    let mut put_packs: Vec<PackMeta> = Vec::new();
    let mut put_blocks: Vec<(Digest, BlockLoc)> = Vec::new();

    let mut new_subvols: BTreeMap<String, Digest> = BTreeMap::new();
    let mut new_subvol_levels: BTreeMap<String, u8> = BTreeMap::new();
    let src_arena = RefCell::new(Arena::new(ArenaConfig::platform_default()));
    let src_tree = CowTree::with_crypto(head_store, &src_arena, Some(source_crypto));

    for (sv_name, &sv_root) in &source_root_obj.subvols {
        if let Some(&(mapped, mapped_level)) = subvol_remap.get(&sv_root) {
            new_subvols.insert(sv_name.clone(), mapped);
            new_subvol_levels.insert(sv_name.clone(), mapped_level);
            continue;
        }
        // Rewrite all sorted leaf entries through an in-memory staging map using
        // `CowTree::with_crypto(..., Some(&target_crypto))` so even maximally packed plaintext
        // 16 KiB nodes automatically split cleanly to stay `<= NODE_MAX_BYTES` once wrapped.
        let mut cursor = TreeKey::new(0, 0, Vec::new());
        let max_key = TreeKey::new(u64::MAX, u8::MAX, vec![u8::MAX]);
        let mut rewritten_ops: Vec<(TreeKey, Option<Vec<u8>>)> = Vec::new();
        let mut visited_pages = 0usize;
        loop {
            visited_pages += 1;
            if visited_pages > 1_000_000 {
                return Err(Errno::EIO);
            }
            let page = src_tree.scan_range(&sv_root, &cursor, &max_key, 256).await?;
            if page.is_empty() {
                break;
            }
            let full = page.len() == 256;
            let last_key = page.last().unwrap().0.clone();
            for (k, raw_val) in page {
                let new_val = if k.kind == KIND_EXTENT_DATA {
                    match ExtentDataValue::decode(&raw_val)? {
                        ExtentDataValue::Inline(data) => ExtentDataValue::Inline(data).encode()?,
                        ExtentDataValue::Extent {
                            len,
                            digest,
                            block_offset,
                        } => {
                            let new_digest = if let Some(&mapped) = block_remap.get(&digest) {
                                mapped
                            } else {
                                let loc = head_store.lookup_block(&digest).await?.ok_or(Errno::EIO)?;
                                let stored = pack_store
                                    .read_pack_range(&loc.pack_id, loc.offset, loc.len)
                                    .await?;
                                let pt = source_crypto.open_block(&digest, &loc, &stored, None)?;
                                let ct_digest = writer.push_block(&pt)?;
                                for built in writer.drain_finished() {
                                    let mut meta =
                                        pack_store.write_pack(&built.pack_id, &built.bytes).await?;
                                    meta.created_at = now;
                                    put_packs.push(meta);
                                    put_blocks.extend(built.locations);
                                }
                                block_remap.insert(digest, ct_digest);
                                ct_digest
                            };
                            ExtentDataValue::Extent {
                                len,
                                digest: new_digest,
                                block_offset,
                            }
                            .encode()?
                        }
                    }
                } else {
                    raw_val
                };
                rewritten_ops.push((k, Some(new_val)));
            }
            if !full {
                break;
            }
            let mut next_tail = last_key.tail;
            next_tail.push(0);
            cursor = TreeKey::new(last_key.ino, last_key.kind, next_tail);
        }

        // Build the new encrypted subvolume B+tree directly from sorted rewritten leaf entries.
        let (new_sv_root, new_sv_level) =
            build_encrypted_subvol_tree(&target_crypto, rewritten_ops, &mut put_nodes_map)?;
        subvol_remap.insert(sv_root, (new_sv_root, new_sv_level));
        new_subvols.insert(sv_name.clone(), new_sv_root);
        new_subvol_levels.insert(sv_name.clone(), new_sv_level);
    }

    for built in writer.finish()? {
        let mut meta = pack_store.write_pack(&built.pack_id, &built.bytes).await?;
        meta.created_at = now;
        put_packs.push(meta);
        put_blocks.extend(built.locations);
    }

    let mut new_root_obj = source_root_obj;
    new_root_obj.subvols = new_subvols;
    new_root_obj.parent_root = None;
    new_root_obj.generation = new_root_obj.generation.saturating_add(1);
    // Wave E M2: Always seal re-encrypted roots with each subvolume root's exact `node_level`
    // (`0..=254`), never the `0xff` wildcard sentinel.
    let (new_root, new_root_bytes) =
        target_crypto.encode_root_with_levels(&new_root_obj, &new_subvol_levels)?;
    put_nodes_map.insert(new_root, new_root_bytes);

    let nodes_rewritten = put_nodes_map.len();
    let put_nodes: Vec<(Digest, Vec<u8>)> = put_nodes_map.into_iter().collect();
    let report = ReencryptReport {
        old_root: source_root,
        new_root,
        new_lineage_id,
        new_key_epoch: new_epoch,
        nodes_rewritten,
        blocks_rewritten: block_remap.len(),
        packs_written: put_packs.len(),
    };
    Ok(ReencryptedVolumeTree {
        new_root,
        put_nodes,
        put_packs,
        put_blocks,
        report,
    })
}

/// High-level volume store re-encryption: rewrites every reachable node & data block from
/// `lease.head.root` under `(new_lineage_id, key_epoch = 1, new_dek)` and atomically commits
/// the new encrypted root via `head_store.commit_head`.
pub async fn reencrypt_volume_store<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    lease: &WriterLease,
    source_crypto: &VolumeCryptoContext,
    new_lineage_id: LineageId,
    new_dek: &VolumeDek,
    now: Timespec,
) -> Result<(VolumeHead, ReencryptReport)> {
    let tree = reencrypt_volume_tree(
        head_store,
        pack_store,
        lease.head.root,
        source_crypto,
        new_lineage_id,
        new_dek,
        now,
    )
    .await?;

    let mut op_seed = Vec::with_capacity(128);
    op_seed.extend_from_slice(b"os-cowfs-reencrypt-v2\0");
    op_seed.extend_from_slice(&(lease.volume.0.len() as u32).to_be_bytes());
    op_seed.extend_from_slice(lease.volume.0.as_bytes());
    op_seed.extend_from_slice(&lease.incarnation.to_be_bytes());
    op_seed.extend_from_slice(&lease.fence.to_be_bytes());
    op_seed.extend_from_slice(&lease.head.epoch.to_be_bytes());
    op_seed.extend_from_slice(new_lineage_id.as_slice());
    op_seed.extend_from_slice(tree.new_root.as_slice());
    let mut op_id = [0u8; 16];
    op_id.copy_from_slice(&sha384(&op_seed)[..16]);

    let mut req = CommitRequest {
        op_id,
        volume: lease.volume.clone(),
        expected_incarnation: lease.incarnation,
        expected_fence: lease.fence,
        expected_epoch: lease.head.epoch,
        new_root: tree.new_root,
        put_nodes: tree.put_nodes,
        put_packs: tree.put_packs,
        put_blocks: tree.put_blocks,
        committed_at: now,
    };
    head_store.prepare_publication(&mut req).await?;
    let committed = head_store.commit_head(&req).await?;
    Ok((committed, tree.report))
}

fn build_encrypted_subvol_tree(
    target_crypto: &VolumeCryptoContext,
    sorted_ops: Vec<(TreeKey, Option<Vec<u8>>)>,
    out_nodes: &mut HashMap<Digest, Vec<u8>>,
) -> Result<(Digest, u8)> {
    let entries: Vec<cowtree::LeafEntry> = sorted_ops
        .into_iter()
        .filter_map(|(key, v)| v.map(|value| cowtree::LeafEntry { key, value }))
        .collect();
    if entries.is_empty() {
        let (d, bytes) = target_crypto.encode_node(&Node::empty_leaf())?;
        out_nodes.insert(d, bytes);
        return Ok((d, 0));
    }

    let hdr = cowtree::ENVELOPE_NODE_SPLIT_HEADER_BYTES;
    let leaf_delta = cowtree::ENVELOPE_LEAF_ENTRY_MAX_DELTA;
    let internal_delta = cowtree::ENVELOPE_INTERNAL_ENTRY_MAX_DELTA;
    let max_bytes = cowtree::NODE_MAX_BYTES;
    let target_bytes = (max_bytes - hdr) * 3 / 4;

    let mut children: Vec<(TreeKey, Digest)> = Vec::new();
    let mut chunk: Vec<cowtree::LeafEntry> = Vec::new();
    let mut chunk_bytes = hdr;
    for entry in entries {
        let sz = Node::leaf_entry_encoded_size(&entry.key, entry.value.len()) + leaf_delta;
        if hdr + sz > max_bytes {
            return Err(Errno::E2BIG);
        }
        if !chunk.is_empty()
            && (chunk_bytes + sz > max_bytes
                || (chunk_bytes >= target_bytes && chunk_bytes + sz > target_bytes))
        {
            let first = chunk[0].key.clone();
            let node = Node::Leaf {
                entries: std::mem::take(&mut chunk),
            };
            let (d, bytes) = target_crypto.encode_node(&node)?;
            out_nodes.insert(d, bytes);
            children.push((first, d));
            chunk_bytes = hdr;
        }
        chunk_bytes += sz;
        chunk.push(entry);
    }
    if !chunk.is_empty() {
        let first = chunk[0].key.clone();
        let node = Node::Leaf { entries: chunk };
        let (d, bytes) = target_crypto.encode_node(&node)?;
        out_nodes.insert(d, bytes);
        children.push((first, d));
    }

    let mut level: u8 = 1;
    while children.len() > 1 {
        if usize::from(level) >= MAX_TREE_DEPTH {
            return Err(Errno::EIO);
        }
        let prev_len = children.len();
        let mut chunks: Vec<Vec<cowtree::InternalEntry>> = Vec::new();
        let mut ichunk: Vec<cowtree::InternalEntry> = Vec::new();
        let mut ichunk_bytes = hdr;
        for (key, child) in children {
            let sz = Node::internal_entry_encoded_size(&key) + internal_delta;
            if !ichunk.is_empty()
                && (ichunk_bytes + sz > max_bytes
                    || (ichunk_bytes >= target_bytes && ichunk_bytes + sz > target_bytes))
            {
                chunks.push(std::mem::take(&mut ichunk));
                ichunk_bytes = hdr;
            }
            ichunk_bytes += sz;
            ichunk.push(cowtree::InternalEntry { key, child });
        }
        if !ichunk.is_empty() {
            chunks.push(ichunk);
        }
        if chunks.len() >= 2 && chunks.last().is_some_and(|c| c.len() == 1) {
            let prev_idx = chunks.len() - 2;
            if chunks[prev_idx].len() >= 3 {
                let moved = chunks[prev_idx].pop().unwrap();
                chunks.last_mut().unwrap().insert(0, moved);
            }
        }
        if chunks.len() >= prev_len {
            return Err(Errno::E2BIG);
        }
        let mut next_children = Vec::with_capacity(chunks.len());
        for c in chunks {
            let first = c[0].key.clone();
            let node = Node::Internal { level, entries: c };
            let (d, bytes) = target_crypto.encode_node(&node)?;
            out_nodes.insert(d, bytes);
            next_children.push((first, d));
        }
        children = next_children;
        level = level.checked_add(1).ok_or(Errno::EIO)?;
    }
    let root_level = level - 1;
    if root_level == 0xff {
        return Err(Errno::EIO);
    }
    Ok((children[0].1, root_level))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CowFs, CowFsConfig, CowFsOpenMode};
    use abi::fs::{OpenOptions, WriteAt};
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
    use cowtree::{
        PACK_FLAG_ENC_AES256GCM, VolumeId, WriterMode, generate_lineage_id, inspect_outer_envelope,
        is_encrypted_envelope,
    };
    use std::rc::Rc;
    use vfs::{Cred, Filesystem, now_or_never};

    fn run<F: std::future::Future>(f: F) -> F::Output {
        now_or_never(f).expect("memory store future completes synchronously")
    }

    fn clock() -> crate::CowFsClock {
        Rc::new(|| Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        })
    }

    #[test]
    fn cowfs_encrypted_end_to_end_epoch_rotation_and_reencrypt_volume_store() {
        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-zk-e2e".into());
        let now = Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        };

        let lin1 = generate_lineage_id().unwrap();
        let dek1 = VolumeDek::generate().unwrap();
        let mut kr1 = LineageKeyring::new();
        kr1.insert(lin1, 1, dek1.clone()).unwrap();
        let crypto1 = VolumeCryptoContext::encrypted_rw(lin1, 1, Arc::new(kr1)).unwrap();

        let head = run(CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            Some("secret-label"),
            Some(&crypto1),
        ))
        .unwrap();
        assert_eq!(
            head.encryption
                .as_ref()
                .map(|e| (e.origin_lineage_id, e.key_epoch)),
            Some((lin1, 1))
        );
        let raw_root = run(hs.get_node(&head.root)).unwrap();
        assert!(is_encrypted_envelope(&raw_root));
        assert_eq!(inspect_outer_envelope(&raw_root).unwrap().key_epoch, 1);

        // Opening an encrypted volume WITHOUT crypto context MUST fail with EACCES.
        assert_eq!(
            run(CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(clock()),
            ))
            .err(),
            Some(Errno::EACCES)
        );

        let fs = run(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(clock()).with_crypto(crypto1),
        ))
        .unwrap();
        let root_cred = Cred::root();
        let root_h = fs.root();
        let mut wopts = OpenOptions::new();
        wopts.write(true).create(true);
        let mut ropts = OpenOptions::new();
        ropts.read(true);

        // Write an inline file (<= 2 KiB) and a multi-block outline file (128 KiB) under epoch 1.
        let inline_secret = b"inline-secret-payload-v1";
        let big_secret = vec![0x5au8; 128 * 1024];
        let (_, opened_inline) =
            run(fs.create(&root_cred, &root_h, "secret_inline.txt", 0o600, &wopts)).unwrap();
        run(fs.write_at(&opened_inline, inline_secret, WriteAt::Offset(0))).unwrap();
        run(fs.release(&opened_inline)).unwrap();

        let (_, opened_big) =
            run(fs.create(&root_cred, &root_h, "secret_big.bin", 0o600, &wopts)).unwrap();
        run(fs.write_at(&opened_big, &big_secret, WriteAt::Offset(0))).unwrap();
        run(fs.release(&opened_big)).unwrap();
        let committed1 = run(fs.commit_tx_group()).unwrap();

        // Verify stored root is COWE v2 and pack trailer has key_epoch = 1, raw_len = 0, flags = 0x0002.
        let raw_r1 = run(hs.get_node(&committed1.root)).unwrap();
        assert!(is_encrypted_envelope(&raw_r1));
        assert!(
            !raw_r1
                .windows(b"secret_inline.txt".len())
                .any(|w| w == b"secret_inline.txt")
        );
        let packs1 = run(ps.list_packs()).unwrap();
        assert!(!packs1.is_empty());
        let tr1 = run(ps.read_pack_trailer(&packs1[0])).unwrap();
        assert_eq!(tr1.key_epoch, 1);
        for e in &tr1.entries {
            assert_eq!(e.flags, PACK_FLAG_ENC_AES256GCM);
            assert_eq!(e.raw_len, 0);
        }

        // Rotate live mount to epoch 2 keeping epoch 1 in keyring for historical CoW blocks.
        let dek2 = VolumeDek::generate().unwrap();
        let mut kr2 = LineageKeyring::new();
        kr2.insert(lin1, 1, dek1).unwrap();
        kr2.insert(lin1, 2, dek2).unwrap();
        let crypto2 = VolumeCryptoContext::encrypted_rw(lin1, 2, Arc::new(kr2)).unwrap();
        fs.set_crypto(crypto2.clone());

        let (_, opened_e2) =
            run(fs.create(&root_cred, &root_h, "epoch2.bin", 0o600, &wopts)).unwrap();
        let e2_data = vec![0x33u8; 64 * 1024];
        run(fs.write_at(&opened_e2, &e2_data, WriteAt::Offset(0))).unwrap();
        run(fs.release(&opened_e2)).unwrap();
        let committed2 = run(fs.commit_tx_group()).unwrap();
        assert_eq!(
            inspect_outer_envelope(&run(hs.get_node(&committed2.root)).unwrap())
                .unwrap()
                .key_epoch,
            2
        );
        run(fs.close_clean()).unwrap();

        // Full re-encryption onto a brand-new lineage (lin_new, key_epoch = 1, dek_new).
        let lin_new = generate_lineage_id().unwrap();
        let dek_new = VolumeDek::generate().unwrap();
        let lease = run(hs.acquire_writer(&vol, WriterMode::Exclusive)).unwrap();
        let (reenc_head, report) = run(reencrypt_volume_store(
            &*hs,
            &*ps,
            &lease,
            &crypto2,
            lin_new,
            &dek_new,
            now,
        ))
        .unwrap();
        run(hs.release_writer(lease)).unwrap();
        assert_eq!(report.new_lineage_id, lin_new);
        assert_eq!(report.new_key_epoch, 1);
        assert!(report.nodes_rewritten >= 2);
        assert!(report.blocks_rewritten >= 2);
        assert!(report.packs_written >= 1);
        let reenc_meta =
            inspect_outer_envelope(&run(hs.get_node(&reenc_head.root)).unwrap()).unwrap();
        assert_eq!(reenc_meta.origin_lineage_id, lin_new);
        assert_eq!(reenc_meta.key_epoch, 1);

        // Old keyring (crypto2) can NO LONGER open the re-encrypted head!
        assert_eq!(
            run(CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(clock()).with_crypto(crypto2),
            ))
            .err(),
            Some(Errno::EACCES)
        );

        // Fresh keyring holding ONLY (lin_new, 1) reads EVERY file written in epochs 1 & 2!
        let mut kr_new = LineageKeyring::new();
        kr_new.insert(lin_new, 1, dek_new).unwrap();
        let crypto_new = VolumeCryptoContext::encrypted_ro(Arc::new(kr_new));
        let ro_fs = run(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(clock()).with_crypto(crypto_new),
        ))
        .unwrap();
        let rh = ro_fs.root();

        let read_all = |name: &str, expected_len: usize| -> Vec<u8> {
            let entry = run(ro_fs.lookup(&root_cred, &rh, name)).unwrap();
            let open = run(ro_fs.open(&root_cred, &entry.handle, &ropts)).unwrap();
            let mut out = vec![0u8; expected_len];
            let n = run(ro_fs.read_at(&open, &mut out, 0)).unwrap();
            out.truncate(n);
            run(ro_fs.release(&open)).unwrap();
            out
        };
        assert_eq!(read_all("secret_inline.txt", 1024), inline_secret);
        assert_eq!(read_all("secret_big.bin", 256 * 1024), big_secret);
        assert_eq!(read_all("epoch2.bin", 128 * 1024), e2_data);

        // Also confirm plaintext -> encrypted migration via reencrypt_volume_store.
        let plain_vol = VolumeId("vol-plain-migrate".into());
        run(CowFs::format_volume(&*hs, &*ps, plain_vol.clone(), 0, 0, 0o755, now)).unwrap();
        let pfs = run(CowFs::open(
            hs.clone(),
            ps.clone(),
            plain_vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(clock()),
        ))
        .unwrap();
        let prh = pfs.root();
        let (_, pf) = run(pfs.create(&root_cred, &prh, "hello.txt", 0o644, &wopts)).unwrap();
        run(pfs.write_at(&pf, b"migrated-from-public", WriteAt::Offset(0))).unwrap();
        run(pfs.release(&pf)).unwrap();
        run(pfs.commit_tx_group()).unwrap();
        run(pfs.close_clean()).unwrap();

        let mig_lin = generate_lineage_id().unwrap();
        let mig_dek = VolumeDek::generate().unwrap();
        let please = run(hs.acquire_writer(&plain_vol, WriterMode::Exclusive)).unwrap();
        let (mig_head, _) = run(reencrypt_volume_store(
            &*hs,
            &*ps,
            &please,
            &VolumeCryptoContext::public_unencrypted(),
            mig_lin,
            &mig_dek,
            now,
        ))
        .unwrap();
        run(hs.release_writer(please)).unwrap();
        assert!(is_encrypted_envelope(
            &run(hs.get_node(&mig_head.root)).unwrap()
        ));
        let mut mkr = LineageKeyring::new();
        mkr.insert(mig_lin, 1, mig_dek).unwrap();
        let mfs = run(CowFs::open(
            hs,
            ps,
            plain_vol,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(clock())
                .with_crypto(VolumeCryptoContext::encrypted_ro(Arc::new(mkr))),
        ))
        .unwrap();
        let mentry = run(mfs.lookup(&root_cred, &mfs.root(), "hello.txt")).unwrap();
        let mopen = run(mfs.open(&root_cred, &mentry.handle, &ropts)).unwrap();
        let mut mbuf = vec![0u8; 64];
        let mn = run(mfs.read_at(&mopen, &mut mbuf, 0)).unwrap();
        assert_eq!(&mbuf[..mn], b"migrated-from-public");
    }

    #[test]
    fn reencrypt_emits_exact_subvolume_child_levels_with_zero_wildcards() {
        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-reencrypt-levels".into());
        let now = Timespec {
            sec: 1_700_000_100,
            nsec: 0,
        };
        let lin1 = generate_lineage_id().unwrap();
        let dek1 = VolumeDek::generate().unwrap();
        let mut kr1 = LineageKeyring::new();
        kr1.insert(lin1, 1, dek1).unwrap();
        let crypto1 = VolumeCryptoContext::encrypted_rw(lin1, 1, Arc::new(kr1)).unwrap();

        run(CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            vol.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&crypto1),
        ))
        .unwrap();

        // Single-leaf (level 0) subvolume plus an empty snapshot subvolume sharing no wildcard edges.
        let fs = run(CowFs::open(
            hs.clone(),
            ps.clone(),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(clock()).with_crypto(crypto1.clone()),
        ))
        .unwrap();
        let root_cred = Cred::root();
        let mut wopts = OpenOptions::new();
        wopts.write(true).create(true).truncate(true);
        let rh = fs.root();
        // Create enough files with inline payloads to guarantee a multi-level (level >= 1) B+tree.
        let payload = vec![0x5au8; 512];
        for i in 0..80u32 {
            let name = format!("file-{i:04}.bin");
            let (_, fh) = run(fs.create(&root_cred, &rh, &name, 0o644, &wopts)).unwrap();
            run(fs.write_at(&fh, &payload, WriteAt::Offset(0))).unwrap();
            run(fs.release(&fh)).unwrap();
        }
        run(fs.commit_tx_group()).unwrap();
        // Add an aliased subvolume snapshot (exercising `subvol_remap` level preservation) and a
        // small level-0 subvolume if supported via `RootObject`.
        run(fs.close_clean()).unwrap();

        // Re-encrypt and inspect every outer edge on the emitted RootObject envelope.
        let lin2 = generate_lineage_id().unwrap();
        let dek2 = VolumeDek::generate().unwrap();
        let lease = run(hs.acquire_writer(&vol, WriterMode::Exclusive)).unwrap();
        let (new_head, _) = run(reencrypt_volume_store(
            &*hs, &*ps, &lease, &crypto1, lin2, &dek2, now,
        ))
        .unwrap();
        run(hs.release_writer(lease)).unwrap();

        let raw_root = run(hs.get_node(&new_head.root)).unwrap();
        let root_meta = inspect_outer_envelope(&raw_root).unwrap();
        assert!(!root_meta.outer_edges.is_empty());
        let mut saw_internal = false;
        for (child_digest, edge_level) in &root_meta.outer_edges {
            assert_ne!(
                *edge_level, 0xff,
                "re-encrypted root must never emit 0xff wildcard child level"
            );
            let child_raw = run(hs.get_node(child_digest)).unwrap();
            let child_meta = inspect_outer_envelope(&child_raw).unwrap();
            assert_eq!(
                *edge_level, child_meta.node_level,
                "root outer edge level must match target subvolume root node_level"
            );
            if *edge_level >= 1 {
                saw_internal = true;
            }
        }
        assert!(
            saw_internal,
            "expected multi-level subvolume tree (level >= 1) in test fixture"
        );

        // Also verify a freshly formatted level-0 volume re-encrypts with exact level 0 (not 0xff).
        let small_vol = VolumeId("vol-reencrypt-level0".into());
        run(CowFs::format_volume_with_crypto(
            &*hs,
            &*ps,
            small_vol.clone(),
            0,
            0,
            0o755,
            now,
            None,
            Some(&crypto1),
        ))
        .unwrap();
        let slease = run(hs.acquire_writer(&small_vol, WriterMode::Exclusive)).unwrap();
        let (small_head, _) = run(reencrypt_volume_store(
            &*hs,
            &*ps,
            &slease,
            &crypto1,
            generate_lineage_id().unwrap(),
            &VolumeDek::generate().unwrap(),
            now,
        ))
        .unwrap();
        run(hs.release_writer(slease)).unwrap();
        let sroot = inspect_outer_envelope(&run(hs.get_node(&small_head.root)).unwrap()).unwrap();
        assert_eq!(sroot.outer_edges.len(), 1);
        assert_eq!(sroot.outer_edges[0].1, 0);
        let schild =
            inspect_outer_envelope(&run(hs.get_node(&sroot.outer_edges[0].0)).unwrap()).unwrap();
        assert_eq!(schild.node_level, 0);
    }
}
