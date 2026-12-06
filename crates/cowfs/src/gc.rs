//! Reachability garbage collector for `os-cowfs` (`contract.md` §2.15, Blueprint §3.2).
//!
//! Takes the exclusive GC lock (`acquire_gc_lock(true)` — serialized against writers' shared GC
//! locks), marks all CoW B+tree nodes and content-addressed data packs reachable from every live
//! volume head, named snapshot, and active grace-window pin, sweeps expired metadata rows via
//! `HeadStore::sweep_metadata`, and unlinks unreachable packs (including orphan packs left by
//! crashes between `PackStore::write_pack` and `HeadStore::commit_head`) from `PackStore`.

use crate::inode::ExtentDataValue;
use abi::Errno;
use abi::fs::Timespec;
use cowtree::{
    Digest, ENVELOPE_EDGE_LEVEL_ANY, EnvelopeKind, HeadStore, KIND_EXTENT_DATA, Node, PackId,
    PackStore, RootObject, inspect_outer_envelope_verified, is_encrypted_envelope,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use vfs::Result;

/// Summary returned by [`collect_garbage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub live_roots: usize,
    pub live_nodes: usize,
    pub live_blocks: usize,
    pub live_packs: usize,
    pub swept_packs: Vec<PackId>,
}

/// Run one full mark-and-sweep garbage-collection pass at wall-clock timestamp `now`, honoring the
/// store's configured `grace_window_secs`.
pub async fn collect_garbage<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    now: Timespec,
) -> Result<GcReport> {
    let grace_window_secs = head_store.grace_window_secs();
    collect_garbage_with_grace(head_store, pack_store, now, grace_window_secs).await
}

/// Run one full mark-and-sweep garbage-collection pass with an explicit `now` timestamp and
/// `grace_window_secs` duration:
/// - `grace_pins` expire when `pinned_until <= now`
/// - unreachable `nodes` / `packs` / abandoned unmodified ephemeral forks sweep when
///   `created_at + grace_window_secs <= now`.
pub async fn collect_garbage_with_grace<H: HeadStore, P: PackStore>(
    head_store: &H,
    pack_store: &P,
    now: Timespec,
    grace_window_secs: u64,
) -> Result<GcReport> {
    if let Some(report) = head_store.run_server_gc().await? {
        return Ok(GcReport {
            live_roots: report.live_roots,
            live_nodes: report.live_nodes,
            live_blocks: report.live_blocks,
            live_packs: report.live_packs,
            swept_packs: report
                .swept_packs
                .into_iter()
                .map(PackId::parse)
                .collect::<Result<_>>()
                .map_err(|_| Errno::EIO)?,
        });
    }
    let _gc_guard = head_store.acquire_gc_lock(true).await?;

    // Reap abandoned unmodified ephemeral forks older than grace whose writer lock is not held.
    let _ = head_store
        .prune_abandoned_ephemeral_forks(now, grace_window_secs)
        .await?;

    let all_roots = head_store.list_all_roots().await?;

    let mut keep_nodes: HashSet<Digest> = HashSet::new();
    let mut keep_enc_levels: HashMap<Digest, u8> = HashMap::new();
    let mut keep_blocks: HashSet<Digest> = HashSet::new();
    let mut keep_packs: HashSet<PackId> = HashSet::new();
    let mut live_roots = 0usize;

    for gc_root in &all_roots {
        // Expire grace pins when `pinned_until <= now`; live heads/snapshots/RO pins have `None`.
        if let Some(until) = gc_root.pinned_until
            && until <= now
        {
            continue;
        }
        live_roots += 1;
        if !keep_nodes.insert(gc_root.root) {
            continue;
        }
        let raw_root = head_store.get_node(&gc_root.root).await?;
        if is_encrypted_envelope(&raw_root) {
            let meta = inspect_outer_envelope_verified(&gc_root.root, &raw_root)?;
            if meta.kind != EnvelopeKind::RootObject {
                return Err(Errno::EIO);
            }
            for (subvol_root, expected_level) in meta.outer_edges {
                mark_encrypted_tree(
                    head_store,
                    subvol_root,
                    expected_level,
                    &mut keep_nodes,
                    &mut keep_enc_levels,
                    &mut keep_blocks,
                    &mut keep_packs,
                )
                .await?;
            }
        } else {
            let root_obj = RootObject::decode_verified(&gc_root.root, &raw_root)?;
            for subvol_root in root_obj.subvols.values() {
                mark_tree(
                    head_store,
                    *subvol_root,
                    &mut keep_nodes,
                    &mut keep_blocks,
                    &mut keep_packs,
                )
                .await?;
            }
        }
    }

    // Release `keep_blocks`, `keep_enc_levels`, and `all_roots` immediately after mark traversal
    // so sweep/pack listing does not overlap with the full live block digest set in wasm32 memory.
    let live_blocks = keep_blocks.len();
    drop(keep_blocks);
    drop(keep_enc_levels);
    drop(all_roots);

    let mut swept_set: HashSet<PackId> = head_store
        .sweep_metadata(&keep_nodes, &keep_packs, now, grace_window_secs)
        .await?
        .into_iter()
        .collect();
    let live_nodes = keep_nodes.len();
    drop(keep_nodes);

    // Unlink any genuine unindexed crash-orphan packs in `PackStore` (packs written just before
    // a crash prior to `commit_head`). Confirm orphan status authoritatively against `HeadStore`'s
    // `packs` and `blocks` indexes instead of guessing from pack trailer reads, so transient I/O
    // errors or grace-protected packs can never be deleted while still indexed.
    let indexed_packs = head_store.list_indexed_packs().await?;
    let all_packs = pack_store.list_packs().await?;
    for pack_id in all_packs {
        if keep_packs.contains(&pack_id)
            || swept_set.contains(&pack_id)
            || indexed_packs.contains(&pack_id)
        {
            continue;
        }
        swept_set.insert(pack_id);
    }

    let mut swept_packs: Vec<PackId> = swept_set.into_iter().collect();
    for id in &swept_packs {
        id.validate().map_err(|_| Errno::EIO)?;
    }
    swept_packs.sort();
    for pack_id in &swept_packs {
        pack_store.delete_pack(pack_id).await?;
    }

    Ok(GcReport {
        live_roots,
        live_nodes,
        live_blocks,
        live_packs: keep_packs.len(),
        swept_packs,
    })
}

async fn mark_tree<H: HeadStore>(
    head_store: &H,
    tree_root: Digest,
    keep_nodes: &mut HashSet<Digest>,
    keep_blocks: &mut HashSet<Digest>,
    keep_packs: &mut HashSet<PackId>,
) -> Result<()> {
    let mut stack = vec![tree_root];
    while let Some(digest) = stack.pop() {
        if !keep_nodes.insert(digest) {
            continue;
        }
        let raw = head_store.get_node(&digest).await?;
        let node = Node::decode_verified(&digest, &raw)?;
        match node {
            Node::Internal { entries, .. } => {
                for entry in entries {
                    if !keep_nodes.contains(&entry.child) {
                        stack.push(entry.child);
                    }
                }
            }
            Node::Leaf { entries } => {
                for entry in entries {
                    if entry.key.kind == KIND_EXTENT_DATA {
                        match ExtentDataValue::decode(&entry.value)? {
                            ExtentDataValue::Inline(_) => {}
                            ExtentDataValue::Extent { digest: bdig, .. } => {
                                if keep_blocks.insert(bdig) {
                                    // Abort destructive sweep if any live extent references a
                                    // block digest missing from the HeadStore block index.
                                    let loc =
                                        head_store.lookup_block(&bdig).await?.ok_or(Errno::EIO)?;
                                    keep_packs.insert(loc.pack_id);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Zero-knowledge mark traversal over Option 2 `COWE` v2 encrypted envelopes using only the
/// verified plaintext outer graph (`outer_edges` and `outer_blocks`) without touching any DEK.
async fn mark_encrypted_tree<H: HeadStore>(
    head_store: &H,
    tree_root: Digest,
    root_expected_level: u8,
    keep_nodes: &mut HashSet<Digest>,
    keep_enc_levels: &mut HashMap<Digest, u8>,
    keep_blocks: &mut HashSet<Digest>,
    keep_packs: &mut HashSet<PackId>,
) -> Result<()> {
    let mut stack = vec![(tree_root, root_expected_level)];
    while let Some((digest, expected_level)) = stack.pop() {
        if let Some(&seen_level) = keep_enc_levels.get(&digest) {
            if expected_level != ENVELOPE_EDGE_LEVEL_ANY && seen_level != expected_level {
                return Err(Errno::EIO);
            }
            continue;
        }
        if !keep_nodes.insert(digest) {
            // Already marked as a plaintext node or root object; reject mixed-mode graph.
            return Err(Errno::EIO);
        }
        let raw = head_store.get_node(&digest).await?;
        if !is_encrypted_envelope(&raw) {
            return Err(Errno::EIO);
        }
        let meta = inspect_outer_envelope_verified(&digest, &raw)?;
        if meta.kind != EnvelopeKind::Node {
            return Err(Errno::EIO);
        }
        if expected_level != ENVELOPE_EDGE_LEVEL_ANY && meta.node_level != expected_level {
            return Err(Errno::EIO);
        }
        keep_enc_levels.insert(digest, meta.node_level);
        for (child, child_level) in meta.outer_edges {
            if let Some(&seen_level) = keep_enc_levels.get(&child) {
                if child_level != ENVELOPE_EDGE_LEVEL_ANY && seen_level != child_level {
                    return Err(Errno::EIO);
                }
            } else {
                stack.push((child, child_level));
            }
        }
        for bdig in meta.outer_blocks {
            if keep_blocks.insert(bdig) {
                // Abort destructive sweep if any live envelope references a missing block.
                let loc = head_store.lookup_block(&bdig).await?.ok_or(Errno::EIO)?;
                keep_packs.insert(loc.pack_id);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};

    #[test]
    fn sweep_rejects_invalid_pack_ids_before_deleting_any_files() {
        vfs::now_or_never(async {
            let now = Timespec { sec: 5, nsec: 0 };
            for invalid in ["../escape", "a/b", "a\0b", &"AB".repeat(32)] {
                let hs = MemoryHeadStore::new();
                let ps = MemoryPackStore::new();
                let mut pack = cowtree::PackBuilder::new();
                pack.push(cowtree::sha384(b"data"), b"data").unwrap();
                let valid = pack.finish().unwrap().pop().unwrap();
                ps.write_pack(&valid.pack_id, &valid.bytes).await.unwrap();
                let malformed = cowtree::PackMeta {
                    pack_id: PackId(invalid.to_owned()),
                    size: 1,
                    entry_count: 1,
                    created_at: now,
                };
                hs.stage_objects(&[], &[malformed], &[], now).await.unwrap();
                assert_eq!(
                    collect_garbage_with_grace(&hs, &ps, now, 0).await,
                    Err(Errno::EIO)
                );
                assert!(ps.stat_pack(&valid.pack_id).await.unwrap().is_some());
            }
        })
        .unwrap();
    }

    #[test]
    fn zero_knowledge_gc_marks_cowe_v2_and_reclaims_obsolete_plaintext_packs() {
        use crate::{CowFs, CowFsConfig, CowFsOpenMode, reencrypt_volume_store};
        use abi::fs::{OpenOptions, WriteAt};
        use cowtree::{LineageId, LineageKeyring, VolumeCryptoContext, VolumeDek, VolumeId, WriterMode};
        use std::rc::Rc;
        use std::sync::Arc;
        use vfs::{Cred, Filesystem};

        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("gc-reenc-vol".into());
            let t0 = Timespec { sec: 100, nsec: 0 };

            // 1. Format plaintext volume and commit an outline file (> 2 KiB) + inline file.
            CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, t0)
                .await
                .unwrap();
            let fs = CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_browser(Rc::new(move || t0)),
            )
            .await
            .unwrap();
            let cred = Cred::root();
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            let outline_data = vec![0xabu8; 96 * 1024];
            let (_, fh) = fs
                .create(&cred, &fs.root(), "payload.bin", 0o644, &opts)
                .await
                .unwrap();
            fs.write_at(&fh, &outline_data, WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fh).await.unwrap();
            let (_, fh_in) = fs
                .create(&cred, &fs.root(), "note.txt", 0o644, &opts)
                .await
                .unwrap();
            fs.write_at(&fh_in, b"inline-secret", WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fh_in).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();

            let plaintext_packs: HashSet<PackId> = ps.list_packs().await.unwrap().into_iter().collect();
            assert!(!plaintext_packs.is_empty());

            // 2. Re-encrypt volume into COWE v2 + COWP v2 encrypted packs.
            let t1 = Timespec { sec: 200, nsec: 0 };
            let lineage = LineageId([0x3c; 16]);
            let dek = VolumeDek::from_bytes([0x5d; 32]);
            let lease = hs
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let (enc_head, reenc_report) = reencrypt_volume_store(
                &*hs,
                &*ps,
                &lease,
                &VolumeCryptoContext::public_unencrypted(),
                lineage,
                &dek,
                t1,
            )
            .await
            .unwrap();
            assert!(reenc_report.packs_written >= 1);
            hs.release_writer(lease).await.unwrap();
            let raw_root = hs.get_node(&enc_head.root).await.unwrap();
            assert!(is_encrypted_envelope(&raw_root));

            // 3. Run zero-knowledge native GC (no DEK!) past grace window -> marks COWE v2 tree
            //    and sweeps every obsolete plaintext pack!
            let t2 = Timespec { sec: 1000, nsec: 0 };
            let report = collect_garbage_with_grace(&*hs, &*ps, t2, 0).await.unwrap();
            assert_eq!(report.live_roots, 1);
            assert!(report.live_nodes >= 2);
            assert!(report.live_blocks >= 2);
            assert_eq!(report.live_packs, reenc_report.packs_written);
            let swept_set: HashSet<PackId> = report.swept_packs.iter().cloned().collect();
            for old_pack in &plaintext_packs {
                assert!(
                    swept_set.contains(old_pack),
                    "expected obsolete plaintext pack {old_pack:?} to be swept"
                );
                assert!(ps.stat_pack(old_pack).await.unwrap().is_none());
            }
            let remaining = ps.list_packs().await.unwrap();
            assert_eq!(remaining.len(), reenc_report.packs_written);

            // 4. Verify live encrypted volume data remains completely intact after GC sweep.
            let mut kr = LineageKeyring::new();
            kr.insert(lineage, 1, dek).unwrap();
            let ro_ctx = VolumeCryptoContext::encrypted_ro(Arc::new(kr));
            let ro_fs = CowFs::open(
                hs.clone(),
                ps.clone(),
                vol.clone(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_browser(Rc::new(move || t2)).with_crypto(ro_ctx),
            )
            .await
            .unwrap();
            let entry = ro_fs.lookup(&cred, &ro_fs.root(), "payload.bin").await.unwrap();
            let mut ro_opts = OpenOptions::new();
            ro_opts.read(true);
            let open = ro_fs.open(&cred, &entry.handle, &ro_opts).await.unwrap();
            let mut read_back = vec![0u8; outline_data.len()];
            let n = ro_fs.read_at(&open, &mut read_back, 0).await.unwrap();
            assert_eq!(n, outline_data.len());
            assert_eq!(read_back, outline_data);
            ro_fs.release(&open).await.unwrap();
            ro_fs.close_clean().await.unwrap();
        })
        .unwrap();
    }
}
