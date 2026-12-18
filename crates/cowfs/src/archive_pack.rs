//! Self-verifying read-only `.cowpack` (`OSCOWA2\0`) archive [`HeadStore`], [`PackStore`],
//! streaming exporter, production-safe deterministic tree packer, and zero-copy random-access
//! readers (`docs/architecture/contract.md` §2.15, §2.16; #79 `L2.5c`).

use crate::fs::{CowFs, CowFsConfig, CowFsOpenMode, DEFAULT_SUBVOL, ROOT_INO};
use crate::inode::{DirIndexValue, DirItemValue, ExtentDataValue, InodeItem};
use crate::send_recv::{StreamSink, VecSink, write_all_chunked};
use abi::Errno;
use abi::fs::{FileType, Handle, OpenOptions, Timespec, check_component};
use abi::volume::CowfsSendResp;
use cowtree::archive::{
    ArchiveFooter, ArchiveReader, ArchiveWriter, PagedArchiveIndex, open_archive_index,
};
use cowtree::node::NODE_HEADER_BYTES;
use cowtree::pack::{
    PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer_bytes, verify_block_digest,
};
use cowtree::{
    BLOCK_SIZE, BlockLoc, COWFS_FORMAT_VERSION, CasDigest, CommitRequest, Digest,
    ENVELOPE_ROOT_NODE_LEVEL, ForkRequest, GcLockGuard, GcRoot, HeadStore, INLINE_MAX_BYTES,
    InternalEntry, KIND_EXTENT_DATA, LeafEntry, NODE_MAX_BYTES, Node, PACK_FLAG_ENC_AES256GCM,
    PACK_MAX_BYTES, PackBuilder, PackId, PackMeta, PackStore, PackTrailer, ROOT_FEATURE_ACCOUNTING,
    ReceiveCommitRequest, RoPinGuard, RootObject, SnapshotRecord, TreeKey, VolumeCryptoContext,
    VolumeHead, VolumeId, WriterLease, WriterMode, digest_to_hex, sha384,
};
use os_core::xattr::{self, Space};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use vfs::{BoxFuture, Cred, FileRef, Filesystem, Result, now_or_never};

/// Zero-copy [`ArchiveReader`] backed by a pinned [`vfs::FileRef`] using `pread` (`read_at`).
pub struct FileRefArchiveReader(pub FileRef);

impl ArchiveReader for FileRefArchiveReader {
    fn size(&self) -> BoxFuture<'_, u64> {
        Box::pin(async move { Ok(self.0.metadata().await?.size) })
    }

    fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if len == 0 {
                return Ok(Vec::new());
            }
            let mut buf = vec![0u8; len];
            let mut done = 0usize;
            while done < len {
                let n = self
                    .0
                    .read_at(&mut buf[done..], offset.saturating_add(done as u64))
                    .await?;
                if n == 0 {
                    buf.truncate(done);
                    break;
                }
                done += n;
            }
            Ok(buf)
        })
    }
}

/// In-memory [`ArchiveReader`] backed by an `Rc<Vec<u8>>` slice (for tests and buffers).
#[derive(Clone)]
pub struct SliceArchiveReader(pub Rc<Vec<u8>>);

impl ArchiveReader for SliceArchiveReader {
    fn size(&self) -> BoxFuture<'_, u64> {
        Box::pin(async move { Ok(self.0.len() as u64) })
    }

    fn read_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let start = usize::try_from(offset).map_err(|_| Errno::EIO)?;
            let end = start.checked_add(len).ok_or(Errno::EIO)?;
            if end > self.0.len() {
                return Err(Errno::EIO);
            }
            Ok(self.0[start..end].to_vec())
        })
    }
}

struct ArchiveRoPin;
impl RoPinGuard for ArchiveRoPin {}

struct ArchiveGcGuard;
impl GcLockGuard for ArchiveGcGuard {}

/// Read-only [`PackStore`] reading pack ranges and trailers directly from a `.cowpack` archive
/// via zero-copy [`ArchiveReader::read_at`]. Every write/delete returns `Errno::EROFS`.
pub struct ArchivePackStore<R: ArchiveReader + 'static> {
    reader: Rc<R>,
    index: Rc<PagedArchiveIndex>,
}

impl<R: ArchiveReader + 'static> PackStore for ArchivePackStore<R> {
    fn write_pack<'a>(&'a self, _pack_id: &'a PackId, _bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn read_pack_range<'a>(
        &'a self,
        pack_id: &'a PackId,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let entry = self
                .index
                .find_pack(&*self.reader, &cowtree::digest_from_hex(&pack_id.0)?)
                .await?
                .ok_or(Errno::ENOENT)?;
            let end = offset.checked_add(len).ok_or(Errno::EIO)?;
            if end > entry.len {
                return Err(Errno::EIO);
            }
            let file_off = entry
                .offset
                .checked_add(u64::from(offset))
                .ok_or(Errno::EIO)?;
            self.reader.read_at(file_off, len as usize).await
        })
    }

    fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let entry = self
                .index
                .find_pack(&*self.reader, &cowtree::digest_from_hex(&pack_id.0)?)
                .await?
                .ok_or(Errno::ENOENT)?;
            let pack_len = entry.len as usize;
            if !(PACK_FOOTER_BYTES..=PACK_MAX_BYTES).contains(&pack_len) {
                return Err(Errno::EIO);
            }
            let footer_off = entry
                .offset
                .checked_add((pack_len - PACK_FOOTER_BYTES) as u64)
                .ok_or(Errno::EIO)?;
            let footer = self.reader.read_at(footer_off, PACK_FOOTER_BYTES).await?;
            let (trailer_len, trailer_sha) = decode_pack_footer(&footer)?;
            let trailer_start_in_pack = entry
                .len
                .checked_sub(PACK_FOOTER_BYTES as u32 + trailer_len)
                .ok_or(Errno::EIO)?;
            let trailer_off = entry
                .offset
                .checked_add(u64::from(trailer_start_in_pack))
                .ok_or(Errno::EIO)?;
            let trailer_bytes = self
                .reader
                .read_at(trailer_off, trailer_len as usize)
                .await?;
            decode_pack_trailer_bytes(&trailer_bytes, trailer_sha, trailer_start_in_pack)
        })
    }

    fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move {
            Ok(self
                .index
                .find_pack(&*self.reader, &cowtree::digest_from_hex(&pack_id.0)?)
                .await?
                .map(|e| u64::from(e.len)))
        })
    }

    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move {
            let mut ids = Vec::new();
            for i in 0..self.index.packs.len() {
                ids.push(PackId(digest_to_hex(
                    &self.index.pack_at(&*self.reader, i).await?.digest,
                )));
            }
            Ok(ids)
        })
    }

    fn delete_pack<'a>(&'a self, _pack_id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }
}

/// Read-only [`HeadStore`] backed by a verified `.cowpack` (`OSCOWA2\0`) archive.
/// Verifies every node SHA-384 on read (`Errno::EIO` on bit-flip); every mutating operation
/// returns `Errno::EROFS`.
pub struct ArchiveHeadStore<R: ArchiveReader + 'static> {
    reader: Rc<R>,
    footer: ArchiveFooter,
    index: Rc<PagedArchiveIndex>,
    volume: VolumeId,
}

impl<R: ArchiveReader + 'static> ArchiveHeadStore<R> {
    /// Open and verify header, 128-byte `OSCOWA2F` footer, sorted binary index (`index_sha384`),
    /// and root object of a `.cowpack` archive without copying the backing file into RAM.
    pub async fn open(reader: Rc<R>, volume_name: String) -> Result<(Self, ArchivePackStore<R>)> {
        let (footer, index) = open_archive_index(&*reader).await?;
        let index = Rc::new(index);

        let head_store = Self {
            reader: Rc::clone(&reader),
            footer,
            index: Rc::clone(&index),
            volume: VolumeId(volume_name),
        };
        let pack_store = ArchivePackStore { reader, index };

        // Verify the RootObject immediately so incompatible versions (`EPROTONOSUPPORT`) or
        // corrupt roots (`EIO`) fail fast on open/mount.
        let root_raw = head_store.get_node(&head_store.footer.root_digest).await?;
        let _root = RootObject::decode_verified(&head_store.footer.root_digest, &root_raw)?;

        Ok((head_store, pack_store))
    }

    pub fn footer(&self) -> &ArchiveFooter {
        &self.footer
    }

    pub fn index(&self) -> &PagedArchiveIndex {
        &self.index
    }

    pub fn reader(&self) -> &Rc<R> {
        &self.reader
    }

    pub fn volume(&self) -> &VolumeId {
        &self.volume
    }

    pub fn synthetic_head(&self) -> VolumeHead {
        VolumeHead {
            format_version: COWFS_FORMAT_VERSION,
            volume: self.volume.clone(),
            incarnation: 1,
            fence: 1,
            epoch: 0,
            root: self.footer.root_digest,
            parent_volume: None,
            ephemeral_if_unmodified: false,
            modified: false,
            updated_at: Timespec { sec: 0, nsec: 0 },
            encryption: None,
        }
    }
}

impl<R: ArchiveReader + 'static> HeadStore for ArchiveHeadStore<R> {
    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async { Ok(Some(COWFS_FORMAT_VERSION)) })
    }

    fn create_volume<'a>(
        &'a self,
        _head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn grace_window_secs(&self) -> u64 {
        0
    }

    fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if volume == &self.volume {
                Ok(self.synthetic_head())
            } else {
                Err(Errno::ENOENT)
            }
        })
    }

    fn list_volumes(&self) -> BoxFuture<'_, Vec<VolumeHead>> {
        Box::pin(async move { Ok(vec![self.synthetic_head()]) })
    }

    fn commit_received_root<'a>(
        &'a self,
        _req: &'a ReceiveCommitRequest,
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn pin_ro_root<'a>(
        &'a self,
        volume: &'a VolumeId,
        snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async move {
            if volume != &self.volume || snapshot.is_some() {
                return Err(Errno::ENOENT);
            }
            Ok((
                self.synthetic_head(),
                Box::new(ArchiveRoPin) as Box<dyn RoPinGuard>,
            ))
        })
    }

    fn unpin_ro_root<'a>(&'a self, _pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn acquire_writer<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn renew_writer<'a>(&'a self, _lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn release_writer<'a>(&'a self, _lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let entry = self
                .index
                .find_node(&*self.reader, digest)
                .await?
                .ok_or(Errno::ENOENT)?;
            if self.reader.read_at(entry.offset - 4, 4).await? != entry.len.to_be_bytes() {
                return Err(Errno::EIO);
            }
            let bytes = self
                .reader
                .read_at(entry.offset, entry.len as usize)
                .await?;
            if sha384(&bytes) != *digest {
                return Err(Errno::EIO);
            }
            Ok(bytes)
        })
    }

    fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move {
            let Some(b) = self.index.find_block(&*self.reader, digest).await? else {
                return Ok(None);
            };
            let pack = self
                .index
                .pack_at(&*self.reader, b.pack_idx as usize)
                .await?;
            let pack_id = PackId(digest_to_hex(&pack.digest));
            Ok(Some(BlockLoc {
                pack_id,
                offset: b.pack_off,
                len: b.block_len,
                raw_len: b.block_len,
                flags: 0,
            }))
        })
    }

    fn commit_head<'a>(&'a self, _req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn create_snapshot<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _name: &'a str,
        _head: &'a VolumeHead,
        _now: Timespec,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn get_snapshot<'a>(
        &'a self,
        _volume: &'a VolumeId,
        _name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async { Err(Errno::ENOENT) })
    }

    fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            if volume == &self.volume {
                Ok(Vec::new())
            } else {
                Err(Errno::ENOENT)
            }
        })
    }

    fn delete_snapshot<'a>(&'a self, _volume: &'a VolumeId, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn fork_volume<'a>(&'a self, _req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn delete_volume<'a>(&'a self, _volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn delete_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn reformat_volume_with_lease<'a>(
        &'a self,
        _lease: WriterLease,
        _new_head: &'a VolumeHead,
        _initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async move {
            if exclusive {
                Err(Errno::EROFS)
            } else {
                Ok(Box::new(ArchiveGcGuard) as Box<dyn GcLockGuard>)
            }
        })
    }

    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async move {
            Ok(vec![GcRoot {
                volume: self.volume.clone(),
                root: self.footer.root_digest,
                pinned_until: None,
            }])
        })
    }

    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move {
            let mut ids = HashSet::new();
            for i in 0..self.index.packs.len() {
                ids.insert(PackId(digest_to_hex(
                    &self.index.pack_at(&*self.reader, i).await?.digest,
                )));
            }
            Ok(ids)
        })
    }

    fn prune_abandoned_ephemeral_forks(
        &self,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'_, usize> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn sweep_metadata<'a>(
        &'a self,
        _keep_nodes: &'a HashSet<Digest>,
        _keep_packs: &'a HashSet<PackId>,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async { Err(Errno::EROFS) })
    }
}

/// Mount a `.cowpack` (`OSCOWA2\0`) archive as a zero-copy read-only [`CowFs`] filesystem.
pub async fn open_archive_cowfs<R: ArchiveReader + 'static>(
    reader: Rc<R>,
    volume_name: String,
    config: CowFsConfig,
) -> Result<CowFs<ArchiveHeadStore<R>, ArchivePackStore<R>>> {
    let (hs, ps) = ArchiveHeadStore::open(reader, volume_name.clone()).await?;
    CowFs::open(
        Rc::new(hs),
        Rc::new(ps),
        VolumeId(volume_name),
        CowFsOpenMode::ReadOnly,
        config,
    )
    .await
}

/// Stream a complete, self-verifying read-only `.cowpack` (`OSCOWA2\0`) archive for `root_digest`
/// into `sink`, bounding peak RAM via `<= 8 MiB` `PackBuilder` flushes and `<= 64 KiB` write chunks.
pub async fn export_archive_pack<H: HeadStore, P: PackStore, S: StreamSink + ?Sized>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    snapshot_label: &str,
    root_digest: Digest,
    sink: &mut S,
) -> Result<CowfsSendResp> {
    export_archive_pack_with_crypto(
        head_store,
        pack_store,
        volume,
        snapshot_label,
        root_digest,
        None,
        sink,
    )
    .await
}

/// Like [`export_archive_pack`], additionally supporting Wave E encrypted volumes when `crypto` is
/// `Some(ctx)` with `ctx.is_encrypted()`.
///
/// For encrypted volumes, verifies and decrypts every reachable `COWE` v2 envelope and `COWP` v2
/// encrypted block via `crypto`, streams the decrypted plaintext blocks and bottom-up re-encoded
/// plaintext B+tree nodes into a self-verifying `OSCOWA2\0` archive whose footer carries the
/// plaintext `RootObject` digest, and returns `CowfsSendResp.root = digest_to_hex(&root_digest)`
/// (the authenticated source `COWE` root digest). When `crypto` is `None`, behavior is identical
/// to [`export_archive_pack`].
#[allow(clippy::too_many_arguments)]
pub async fn export_archive_pack_with_crypto<H: HeadStore, P: PackStore, S: StreamSink + ?Sized>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    snapshot_label: &str,
    root_digest: Digest,
    crypto: Option<&VolumeCryptoContext>,
    sink: &mut S,
) -> Result<CowfsSendResp> {
    if let Some(ctx) = crypto {
        if ctx.is_locked() {
            return Err(Errno::EACCES);
        }
        if ctx.is_encrypted() {
            return export_encrypted_archive_pack(
                head_store,
                pack_store,
                volume,
                snapshot_label,
                root_digest,
                ctx,
                sink,
            )
            .await;
        }
    }

    let raw_root = head_store.get_node(&root_digest).await?;
    let root_obj = RootObject::decode_verified(&root_digest, &raw_root)?;

    let mut writer = ArchiveWriter::new();
    let mut bytes_written = write_all_chunked(sink, &writer.header_bytes()).await?;
    let mut blocks_sent = 0u64;
    let mut nodes_sent = 0u64;

    // Pass 1: Walk reachable leaves in canonical subvol order and stream verified data blocks
    // through `PackBuilder`, flushing each sealed `<= 8 MiB` pack immediately to `sink`.
    let mut pack_builder = PackBuilder::streaming();
    let mut visited_nodes: HashSet<Digest> = HashSet::new();

    for sv_root in root_obj.subvols.values() {
        let mut stack = vec![*sv_root];
        while let Some(digest) = stack.pop() {
            if visited_nodes.len() == 4096 {
                visited_nodes.clear();
            }
            if !visited_nodes.insert(digest) {
                continue;
            }
            let raw = head_store.get_node(&digest).await?;
            let node = Node::decode_verified(&digest, &raw)?;
            match node {
                Node::Internal { entries, .. } => {
                    for entry in entries.into_iter().rev() {
                        if !visited_nodes.contains(&entry.child) {
                            stack.push(entry.child);
                        }
                    }
                }
                Node::Leaf { entries } => {
                    for entry in entries {
                        if entry.key.kind != KIND_EXTENT_DATA {
                            continue;
                        }
                        if let ExtentDataValue::Extent { digest: bdig, .. } =
                            ExtentDataValue::decode(&entry.value)?
                            && !writer.has_block(&bdig)
                            && !pack_builder.contains(&bdig)
                        {
                            let loc = head_store.lookup_block(&bdig).await?.ok_or(Errno::EIO)?;
                            loc.validate()?;
                            if crypto.is_some() && (loc.flags & PACK_FLAG_ENC_AES256GCM != 0) {
                                return Err(Errno::EIO);
                            }
                            let block_bytes = pack_store
                                .read_pack_range(&loc.pack_id, loc.offset, loc.len)
                                .await?;
                            verify_block_digest(&bdig, &block_bytes)?;
                            pack_builder.push(bdig, &block_bytes)?;
                            blocks_sent = blocks_sent.saturating_add(1);
                            for built in pack_builder.drain_finished() {
                                if writer.record_pack(&built)? {
                                    bytes_written = bytes_written.saturating_add(
                                        write_all_chunked(sink, &built.bytes).await?,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for built in pack_builder.finish()? {
        if writer.record_pack(&built)? {
            bytes_written =
                bytes_written.saturating_add(write_all_chunked(sink, &built.bytes).await?);
        }
    }

    // Pass 2: Stream all reachable CoW B+tree nodes in canonical post-order, followed by `RootObject`.
    drop(visited_nodes);
    enum WalkFrame {
        Enter(Digest),
        Emit(Digest, Vec<u8>),
    }
    for sv_root in root_obj.subvols.values() {
        let mut stack = vec![WalkFrame::Enter(*sv_root)];
        while let Some(frame) = stack.pop() {
            match frame {
                WalkFrame::Enter(digest) => {
                    if writer.has_node(&digest) {
                        continue;
                    }
                    let raw = head_store.get_node(&digest).await?;
                    let node = Node::decode_verified(&digest, &raw)?;
                    match node {
                        Node::Internal { entries, .. } => {
                            stack.push(WalkFrame::Emit(digest, raw));
                            for entry in entries.into_iter().rev() {
                                if !writer.has_node(&entry.child) {
                                    stack.push(WalkFrame::Enter(entry.child));
                                }
                            }
                        }
                        Node::Leaf { .. } => {
                            if let Some(len_be) = writer.record_node(digest, &raw)? {
                                bytes_written = bytes_written
                                    .saturating_add(write_all_chunked(sink, &len_be).await?);
                                bytes_written = bytes_written
                                    .saturating_add(write_all_chunked(sink, &raw).await?);
                                nodes_sent = nodes_sent.saturating_add(1);
                            }
                        }
                    }
                }
                WalkFrame::Emit(digest, raw) => {
                    if let Some(len_be) = writer.record_node(digest, &raw)? {
                        bytes_written =
                            bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
                        bytes_written =
                            bytes_written.saturating_add(write_all_chunked(sink, &raw).await?);
                        nodes_sent = nodes_sent.saturating_add(1);
                    }
                }
            }
        }
    }

    if let Some(len_be) = writer.record_node(root_digest, &raw_root)? {
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &raw_root).await?);
        nodes_sent = nodes_sent.saturating_add(1);
    }

    // Pass 3: Sorted binary index + 128-byte `OSCOWA2F` footer.
    for chunk in writer.finish_chunks(root_digest)? {
        bytes_written += write_all_chunked(sink, &chunk).await?;
    }

    Ok(CowfsSendResp {
        volume: volume.0.clone(),
        snapshot: snapshot_label.to_string(),
        root: digest_to_hex(&root_digest),
        parent_root: None,
        bytes_written,
        nodes_sent,
        blocks_sent,
        subtrees_skipped: 0,
    })
}

async fn emit_plain_node<S: StreamSink + ?Sized>(
    node: &Node,
    writer: &mut ArchiveWriter,
    sink: &mut S,
    bytes_written: &mut u64,
    nodes_sent: &mut u64,
) -> Result<Digest> {
    let (dig, raw) = node.encode()?;
    if let Some(len_be) = writer.record_node(dig, &raw)? {
        *bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
        *bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &raw).await?);
        *nodes_sent = nodes_sent.saturating_add(1);
    }
    Ok(dig)
}

fn rewrite_leaf_entries(
    entries: Vec<LeafEntry>,
    block_remap: &HashMap<Digest, (Digest, u32)>,
) -> Result<Vec<LeafEntry>> {
    let mut rewritten = Vec::with_capacity(entries.len());
    for mut entry in entries {
        if entry.key.kind == KIND_EXTENT_DATA {
            match ExtentDataValue::decode(&entry.value)? {
                ExtentDataValue::Inline(_) => {}
                ExtentDataValue::Extent {
                    len,
                    digest: ct_digest,
                    block_offset,
                } => {
                    let &(pt_digest, pt_len) = block_remap.get(&ct_digest).ok_or(Errno::EIO)?;
                    if block_offset.checked_add(len).is_none_or(|end| end > pt_len) {
                        return Err(Errno::EIO);
                    }
                    entry.value = ExtentDataValue::Extent {
                        len,
                        digest: pt_digest,
                        block_offset,
                    }
                    .encode()?;
                }
            }
        }
        rewritten.push(entry);
    }
    Ok(rewritten)
}

async fn emit_plain_leaf_entries<S: StreamSink + ?Sized>(
    entries: Vec<LeafEntry>,
    writer: &mut ArchiveWriter,
    sink: &mut S,
    bytes_written: &mut u64,
    nodes_sent: &mut u64,
) -> Result<Vec<(TreeKey, Digest)>> {
    if entries.is_empty() {
        return Err(Errno::EIO);
    }
    let total_size = NODE_HEADER_BYTES
        + entries
            .iter()
            .map(|e| Node::leaf_entry_encoded_size(&e.key, e.value.len()))
            .sum::<usize>();
    if total_size <= NODE_MAX_BYTES {
        let first_key = entries[0].key.clone();
        let dig = emit_plain_node(
            &Node::Leaf { entries },
            writer,
            sink,
            bytes_written,
            nodes_sent,
        )
        .await?;
        return Ok(vec![(first_key, dig)]);
    }

    // Fallback when COWE v2 outer_blocks deduplication packed >16 KiB of plaintext leaf entries
    // into one encrypted leaf: split deterministically into valid `<= NODE_MAX_BYTES` leaves.
    let mut out = Vec::new();
    let mut cur: Vec<LeafEntry> = Vec::new();
    let mut cur_bytes = NODE_HEADER_BYTES;
    for entry in entries {
        let esz = Node::leaf_entry_encoded_size(&entry.key, entry.value.len());
        if NODE_HEADER_BYTES + esz > NODE_MAX_BYTES {
            return Err(Errno::E2BIG);
        }
        if !cur.is_empty() && cur_bytes + esz > PACK_SPLIT_TARGET_BYTES {
            let first_key = cur[0].key.clone();
            let node = Node::Leaf {
                entries: std::mem::take(&mut cur),
            };
            let dig = emit_plain_node(&node, writer, sink, bytes_written, nodes_sent).await?;
            out.push((first_key, dig));
            cur_bytes = NODE_HEADER_BYTES;
        }
        cur_bytes += esz;
        cur.push(entry);
    }
    if !cur.is_empty() {
        let first_key = cur[0].key.clone();
        let node = Node::Leaf { entries: cur };
        let dig = emit_plain_node(&node, writer, sink, bytes_written, nodes_sent).await?;
        out.push((first_key, dig));
    }
    Ok(out)
}

async fn emit_plain_internal_entries<S: StreamSink + ?Sized>(
    level: u8,
    entries: Vec<InternalEntry>,
    writer: &mut ArchiveWriter,
    sink: &mut S,
    bytes_written: &mut u64,
    nodes_sent: &mut u64,
) -> Result<Vec<(TreeKey, Digest)>> {
    if level == 0 || entries.is_empty() {
        return Err(Errno::EIO);
    }
    let total_size = NODE_HEADER_BYTES
        + entries
            .iter()
            .map(|e| Node::internal_entry_encoded_size(&e.key))
            .sum::<usize>();
    if total_size <= NODE_MAX_BYTES {
        let first_key = entries[0].key.clone();
        let dig = emit_plain_node(
            &Node::Internal { level, entries },
            writer,
            sink,
            bytes_written,
            nodes_sent,
        )
        .await?;
        return Ok(vec![(first_key, dig)]);
    }

    let mut out = Vec::new();
    let mut cur: Vec<InternalEntry> = Vec::new();
    let mut cur_bytes = NODE_HEADER_BYTES;
    for entry in entries {
        let esz = Node::internal_entry_encoded_size(&entry.key);
        if NODE_HEADER_BYTES + esz > NODE_MAX_BYTES {
            return Err(Errno::E2BIG);
        }
        if !cur.is_empty() && cur_bytes + esz > PACK_SPLIT_TARGET_BYTES {
            let first_key = cur[0].key.clone();
            let node = Node::Internal {
                level,
                entries: std::mem::take(&mut cur),
            };
            let dig = emit_plain_node(&node, writer, sink, bytes_written, nodes_sent).await?;
            out.push((first_key, dig));
            cur_bytes = NODE_HEADER_BYTES;
        }
        cur_bytes += esz;
        cur.push(entry);
    }
    if !cur.is_empty() {
        let first_key = cur[0].key.clone();
        let node = Node::Internal {
            level,
            entries: cur,
        };
        let dig = emit_plain_node(&node, writer, sink, bytes_written, nodes_sent).await?;
        out.push((first_key, dig));
    }
    Ok(out)
}

async fn collapse_plain_root_children<S: StreamSink + ?Sized>(
    mut level_children: Vec<(TreeKey, Digest)>,
    base_level: u8,
    writer: &mut ArchiveWriter,
    sink: &mut S,
    bytes_written: &mut u64,
    nodes_sent: &mut u64,
) -> Result<Digest> {
    if level_children.is_empty() {
        return Err(Errno::EIO);
    }
    let mut level = base_level;
    while level_children.len() > 1 {
        level = level.checked_add(1).ok_or(Errno::EIO)?;
        if level == ENVELOPE_ROOT_NODE_LEVEL {
            return Err(Errno::EIO);
        }
        let prev_count = level_children.len();
        let entries = level_children
            .into_iter()
            .map(|(key, child)| InternalEntry { key, child })
            .collect();
        let next =
            emit_plain_internal_entries(level, entries, writer, sink, bytes_written, nodes_sent)
                .await?;
        if next.len() >= prev_count {
            return Err(Errno::E2BIG);
        }
        level_children = next;
    }
    Ok(level_children[0].1)
}

struct PendingEncryptedInternal {
    enc_digest: Digest,
    level: u8,
    children: Vec<InternalEntry>,
    next_idx: usize,
    upper_bound: Option<TreeKey>,
    last_key: Option<TreeKey>,
    rewritten: Vec<InternalEntry>,
}

struct CachedRewrittenNode {
    level: u8,
    pairs: Vec<(TreeKey, Digest)>,
    last_key: TreeKey,
}

#[allow(clippy::too_many_arguments)]
async fn export_encrypted_archive_pack<H: HeadStore, P: PackStore, S: StreamSink + ?Sized>(
    head_store: &H,
    pack_store: &P,
    volume: &VolumeId,
    snapshot_label: &str,
    source_root_digest: Digest,
    crypto: &VolumeCryptoContext,
    sink: &mut S,
) -> Result<CowfsSendResp> {
    if crypto.is_locked() {
        return Err(Errno::EACCES);
    }
    let raw_root = head_store.get_node(&source_root_digest).await?;
    let source_root_obj = crypto.decode_root(&source_root_digest, &raw_root)?;

    let mut writer = ArchiveWriter::new();
    let mut bytes_written = write_all_chunked(sink, &writer.header_bytes()).await?;
    let mut blocks_sent = 0u64;
    let mut nodes_sent = 0u64;

    // Pass 1: Walk reachable encrypted leaves in canonical subvol order, verify and decrypt every
    // referenced `COWP` v2 block via `crypto.open_block`, stream plaintext blocks through
    // `PackBuilder` (flushing `<= 8 MiB` packs immediately), and record `ct_digest -> (pt_digest, pt_len)`.
    let mut pack_builder = PackBuilder::streaming();
    let mut block_remap: HashMap<Digest, (Digest, u32)> = HashMap::new();
    let mut visited_nodes: HashSet<Digest> = HashSet::new();

    for sv_root in source_root_obj.subvols.values() {
        let mut stack: Vec<(Digest, Option<u8>)> = vec![(*sv_root, None)];
        while let Some((digest, expected_level)) = stack.pop() {
            if visited_nodes.len() == 4096 {
                visited_nodes.clear();
            }
            if !visited_nodes.insert(digest) {
                continue;
            }
            let raw = head_store.get_node(&digest).await?;
            let node = crypto.decode_node(&digest, &raw)?;
            if expected_level.is_some_and(|exp| exp != node.level()) {
                return Err(Errno::EIO);
            }
            match node {
                Node::Internal { level, entries } => {
                    if entries.is_empty() || level == 0 {
                        return Err(Errno::EIO);
                    }
                    let child_level = level - 1;
                    for entry in entries.into_iter().rev() {
                        if !visited_nodes.contains(&entry.child) {
                            stack.push((entry.child, Some(child_level)));
                        }
                    }
                }
                Node::Leaf { entries } => {
                    for entry in entries {
                        if entry.key.kind != KIND_EXTENT_DATA {
                            continue;
                        }
                        if let ExtentDataValue::Extent {
                            len,
                            digest: ct_digest,
                            block_offset,
                        } = ExtentDataValue::decode(&entry.value)?
                        {
                            let (_, pt_len) = if let Some(&mapped) = block_remap.get(&ct_digest) {
                                mapped
                            } else {
                                let loc = head_store
                                    .lookup_block(&ct_digest)
                                    .await?
                                    .ok_or(Errno::EIO)?;
                                loc.validate()?;
                                let stored = pack_store
                                    .read_pack_range(&loc.pack_id, loc.offset, loc.len)
                                    .await?;
                                let pt = crypto.open_block(&ct_digest, &loc, &stored, None)?;
                                let pt_len = u32::try_from(pt.len()).map_err(|_| Errno::EIO)?;
                                let pt_digest = sha384(&pt);
                                if !writer.has_block(&pt_digest)
                                    && !pack_builder.contains(&pt_digest)
                                {
                                    pack_builder.push(pt_digest, &pt)?;
                                    blocks_sent = blocks_sent.saturating_add(1);
                                    for built in pack_builder.drain_finished() {
                                        if writer.record_pack(&built)? {
                                            bytes_written = bytes_written.saturating_add(
                                                write_all_chunked(sink, &built.bytes).await?,
                                            );
                                        }
                                    }
                                }
                                block_remap.insert(ct_digest, (pt_digest, pt_len));
                                (pt_digest, pt_len)
                            };
                            if block_offset.checked_add(len).is_none_or(|end| end > pt_len) {
                                return Err(Errno::EIO);
                            }
                        }
                    }
                }
            }
        }
    }
    for built in pack_builder.finish()? {
        if writer.record_pack(&built)? {
            bytes_written =
                bytes_written.saturating_add(write_all_chunked(sink, &built.bytes).await?);
        }
    }
    drop(visited_nodes);

    // Pass 2: Walk each subvolume in post-order, decrypting `COWE` v2 nodes, rewriting leaf
    // `ExtentDataValue::Extent` digests to plaintext block digests, re-encoding plaintext B+tree
    // nodes bottom-up, and streaming them immediately to `sink`.
    let mut subvol_remap: HashMap<Digest, Digest> = HashMap::new();
    let cache_shared_nodes = source_root_obj.subvols.len() > 1;
    let mut node_remap: HashMap<Digest, CachedRewrittenNode> = HashMap::new();
    let mut plain_subvols: BTreeMap<String, Digest> = BTreeMap::new();

    for (sv_name, &sv_root) in &source_root_obj.subvols {
        if let Some(&mapped) = subvol_remap.get(&sv_root) {
            plain_subvols.insert(sv_name.clone(), mapped);
            continue;
        }
        let sv_raw = head_store.get_node(&sv_root).await?;
        let sv_node = crypto.decode_node(&sv_root, &sv_raw)?;
        let plain_sv_root = match sv_node {
            Node::Leaf { entries } => {
                if entries.is_empty() {
                    emit_plain_node(
                        &Node::empty_leaf(),
                        &mut writer,
                        sink,
                        &mut bytes_written,
                        &mut nodes_sent,
                    )
                    .await?
                } else {
                    if entries.last().is_some_and(|e| e.key.ino == u64::MAX) {
                        return Err(Errno::EIO);
                    }
                    let rewritten = rewrite_leaf_entries(entries, &block_remap)?;
                    let pairs = emit_plain_leaf_entries(
                        rewritten,
                        &mut writer,
                        sink,
                        &mut bytes_written,
                        &mut nodes_sent,
                    )
                    .await?;
                    collapse_plain_root_children(
                        pairs,
                        0,
                        &mut writer,
                        sink,
                        &mut bytes_written,
                        &mut nodes_sent,
                    )
                    .await?
                }
            }
            Node::Internal { level, entries } => {
                if level == 0 || entries.is_empty() {
                    return Err(Errno::EIO);
                }
                if entries.last().is_some_and(|e| e.key.ino == u64::MAX) {
                    return Err(Errno::EIO);
                }
                let mut stack = vec![PendingEncryptedInternal {
                    enc_digest: sv_root,
                    level,
                    children: entries,
                    next_idx: 0,
                    upper_bound: None,
                    last_key: None,
                    rewritten: Vec::new(),
                }];
                let mut root_out: Option<Digest> = None;

                while !stack.is_empty() {
                    let next_child = {
                        let top = stack.last_mut().ok_or(Errno::EIO)?;
                        if top.next_idx < top.children.len() {
                            let idx = top.next_idx;
                            top.next_idx += 1;
                            let expected_child_level = top.level - 1;
                            let child_key = top.children[idx].key.clone();
                            let child_digest = top.children[idx].child;
                            let child_hi = top
                                .children
                                .get(idx + 1)
                                .map(|e| e.key.clone())
                                .or_else(|| top.upper_bound.clone());
                            Some((expected_child_level, child_key, child_digest, child_hi))
                        } else {
                            None
                        }
                    };

                    if let Some((expected_child_level, child_key, child_digest, child_hi)) =
                        next_child
                    {
                        if cache_shared_nodes
                            && let Some(cached) = node_remap.get(&child_digest)
                        {
                            if cached.level != expected_child_level
                                || cached.pairs.first().map(|(k, _)| k) != Some(&child_key)
                                || child_hi.as_ref().is_some_and(|hi| &cached.last_key >= hi)
                            {
                                return Err(Errno::EIO);
                            }
                            let top = stack.last_mut().ok_or(Errno::EIO)?;
                            for (key, child) in &cached.pairs {
                                if let Some(prev) = top.rewritten.last()
                                    && key <= &prev.key
                                {
                                    return Err(Errno::EIO);
                                }
                                top.rewritten.push(InternalEntry {
                                    key: key.clone(),
                                    child: *child,
                                });
                            }
                            top.last_key = Some(cached.last_key.clone());
                            continue;
                        }

                        let child_raw = head_store.get_node(&child_digest).await?;
                        let child_node = crypto.decode_node(&child_digest, &child_raw)?;
                        if child_node.level() != expected_child_level {
                            return Err(Errno::EIO);
                        }
                        match child_node {
                            Node::Leaf {
                                entries: leaf_entries,
                            } => {
                                let Some(first_key) = leaf_entries.first().map(|e| &e.key) else {
                                    return Err(Errno::EIO);
                                };
                                let last_key =
                                    leaf_entries.last().ok_or(Errno::EIO)?.key.clone();
                                if first_key != &child_key
                                    || last_key.ino == u64::MAX
                                    || child_hi.as_ref().is_some_and(|hi| &last_key >= hi)
                                {
                                    return Err(Errno::EIO);
                                }
                                let rewritten = rewrite_leaf_entries(leaf_entries, &block_remap)?;
                                let pairs = emit_plain_leaf_entries(
                                    rewritten,
                                    &mut writer,
                                    sink,
                                    &mut bytes_written,
                                    &mut nodes_sent,
                                )
                                .await?;
                                {
                                    let top = stack.last_mut().ok_or(Errno::EIO)?;
                                    for (key, child) in &pairs {
                                        if let Some(prev) = top.rewritten.last()
                                            && key <= &prev.key
                                        {
                                            return Err(Errno::EIO);
                                        }
                                        top.rewritten.push(InternalEntry {
                                            key: key.clone(),
                                            child: *child,
                                        });
                                    }
                                    top.last_key = Some(last_key.clone());
                                }
                                if cache_shared_nodes {
                                    if node_remap.len() == 4096 {
                                        node_remap.clear();
                                    }
                                    node_remap.insert(
                                        child_digest,
                                        CachedRewrittenNode {
                                            level: 0,
                                            pairs,
                                            last_key,
                                        },
                                    );
                                }
                            }
                            Node::Internal {
                                level: c_level,
                                entries: c_entries,
                            } => {
                                let Some(first_key) = c_entries.first().map(|e| &e.key) else {
                                    return Err(Errno::EIO);
                                };
                                let last_sep = &c_entries.last().ok_or(Errno::EIO)?.key;
                                if first_key != &child_key
                                    || last_sep.ino == u64::MAX
                                    || child_hi.as_ref().is_some_and(|hi| last_sep >= hi)
                                {
                                    return Err(Errno::EIO);
                                }
                                stack.push(PendingEncryptedInternal {
                                    enc_digest: child_digest,
                                    level: c_level,
                                    children: c_entries,
                                    next_idx: 0,
                                    upper_bound: child_hi,
                                    last_key: None,
                                    rewritten: Vec::new(),
                                });
                            }
                        }
                    } else {
                        let done = stack.pop().ok_or(Errno::EIO)?;
                        let done_last = done.last_key.ok_or(Errno::EIO)?;
                        if done.upper_bound.as_ref().is_some_and(|hi| &done_last >= hi) {
                            return Err(Errno::EIO);
                        }
                        let pairs = emit_plain_internal_entries(
                            done.level,
                            done.rewritten,
                            &mut writer,
                            sink,
                            &mut bytes_written,
                            &mut nodes_sent,
                        )
                        .await?;
                        if cache_shared_nodes {
                            if node_remap.len() == 4096 {
                                node_remap.clear();
                            }
                            node_remap.insert(
                                done.enc_digest,
                                CachedRewrittenNode {
                                    level: done.level,
                                    pairs: pairs.clone(),
                                    last_key: done_last.clone(),
                                },
                            );
                        }
                        if let Some(parent) = stack.last_mut() {
                            for (key, child) in pairs {
                                if let Some(prev) = parent.rewritten.last()
                                    && key <= prev.key
                                {
                                    return Err(Errno::EIO);
                                }
                                parent.rewritten.push(InternalEntry { key, child });
                            }
                            parent.last_key = Some(done_last);
                        } else {
                            root_out = Some(
                                collapse_plain_root_children(
                                    pairs,
                                    done.level,
                                    &mut writer,
                                    sink,
                                    &mut bytes_written,
                                    &mut nodes_sent,
                                )
                                .await?,
                            );
                        }
                    }
                }
                root_out.ok_or(Errno::EIO)?
            }
        };

        subvol_remap.insert(sv_root, plain_sv_root);
        plain_subvols.insert(sv_name.clone(), plain_sv_root);
    }

    let mut plain_root_obj = source_root_obj;
    plain_root_obj.subvols = plain_subvols;
    plain_root_obj.parent_root = None;
    let (plain_root_digest, raw_plain_root) = plain_root_obj.encode()?;
    if let Some(len_be) = writer.record_node(plain_root_digest, &raw_plain_root)? {
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
        bytes_written =
            bytes_written.saturating_add(write_all_chunked(sink, &raw_plain_root).await?);
        nodes_sent = nodes_sent.saturating_add(1);
    }

    // Pass 3: Sorted binary index + 128-byte `OSCOWA2F` footer pinned to `plain_root_digest`.
    for chunk in writer.finish_chunks(plain_root_digest)? {
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &chunk).await?);
    }

    Ok(CowfsSendResp {
        volume: volume.0.clone(),
        snapshot: snapshot_label.to_string(),
        root: digest_to_hex(&source_root_digest),
        parent_root: None,
        bytes_written,
        nodes_sent,
        blocks_sent,
        subtrees_skipped: 0,
    })
}

// ============================================================================
// Production-safe deterministic `OSCOWA2\0` `.raw` archive packer (no test-store)
// ============================================================================

/// Target B+tree node fill size matching `os-cowtree`'s split policy (`<= 16 KiB` serialized).
const PACK_SPLIT_TARGET_BYTES: usize = (NODE_MAX_BYTES - NODE_HEADER_BYTES) * 3 / 4;
/// Maximum symlink target byte length (`PATH_MAX`).
const PACK_MAX_SYMLINK_BYTES: usize = 4096;

/// Resource limits enforced while packing a deterministic `.cowpack` (`OSCOWA2\0`) archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CowPackLimits {
    /// Maximum total inodes including the root directory (`default: 65_536`).
    pub max_inodes: u64,
    /// Maximum cumulative payload bytes across files, symlink targets, and xattrs (`default: 256 MiB`).
    pub max_total_bytes: u64,
    /// Maximum size of a single regular file (`default: 64 MiB`).
    pub max_file_bytes: u64,
    /// Maximum directory nesting depth below root (`default: 64`).
    pub max_depth: usize,
    /// Maximum extended attributes on a single inode (`default: 64`).
    pub max_xattrs_per_inode: usize,
    /// Maximum value length of a single extended attribute (`default: os_core::xattr::VALUE_MAX`).
    pub max_xattr_value_bytes: usize,
}

impl Default for CowPackLimits {
    fn default() -> Self {
        Self {
            max_inodes: 65_536,
            max_total_bytes: 256 * 1024 * 1024,
            max_file_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_xattrs_per_inode: 64,
            max_xattr_value_bytes: xattr::VALUE_MAX,
        }
    }
}

/// Entry payload kind supported by [`pack_entries_to_cowpack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CowPackEntryKind {
    /// Directory inode.
    Directory,
    /// Regular file inode with raw byte contents.
    File(Vec<u8>),
    /// Symbolic link inode storing its literal target (never dereferenced).
    Symlink(String),
    /// OverlayFS whiteout (`FileType::CharDevice`, `rdev = "0:0"`).
    Whiteout,
}

/// One filesystem entry passed to [`pack_entries_to_cowpack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CowPackEntry {
    /// Non-root path (e.g. `"etc/demo.conf"` or `"/etc/demo.conf"`). Rejects `.` / `..` / NUL / `//`.
    pub path: String,
    pub kind: CowPackEntryKind,
    /// POSIX permission & special bits (`mode & 0o7777`).
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: Timespec,
    /// `user.*` and `trusted.*` extended attributes (including `trusted.overlay.opaque`).
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

/// Deterministic formatting and safety options for [`pack_entries_to_cowpack`] and
/// [`pack_dir_tree_to_cowpack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CowPackOptions {
    /// Volume UUID recorded inside `RootObject` (must be non-empty, NUL-free, `<= 255` bytes).
    pub volume_uuid: String,
    pub limits: CowPackLimits,
    /// Root directory mode (`default: 0o755`).
    pub root_mode: u16,
    /// Root directory owner UID (`default: 0`).
    pub root_uid: u32,
    /// Root directory group GID (`default: 0`).
    pub root_gid: u32,
    /// Root directory timestamp (`default: 0.0` for reproducible digests).
    pub root_mtime: Timespec,
    /// Optional `user.*` / `trusted.*` xattrs applied to `ROOT_INO`.
    pub root_xattrs: BTreeMap<String, Vec<u8>>,
    /// Whether to preserve `0o6000` setuid/setgid mode bits on packed entries (`default: false`,
    /// stripping `0o6000` to `mode & 0o1777` per `R2-M9`).
    pub allow_setid_bits: bool,
}

impl Default for CowPackOptions {
    fn default() -> Self {
        Self {
            volume_uuid: "cowpack".to_string(),
            limits: CowPackLimits::default(),
            root_mode: 0o755,
            root_uid: 0,
            root_gid: 0,
            root_mtime: Timespec { sec: 0, nsec: 0 },
            root_xattrs: BTreeMap::new(),
            allow_setid_bits: false,
        }
    }
}

/// Summary returned after packing a `.cowpack` (`OSCOWA2\0`) archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CowPackResult {
    /// Authentic 48-byte SHA-384 `RootObject` Merkle root digest matching `open_archive_cowfs`.
    pub root_digest: CasDigest,
    /// Total `.cowpack` archive bytes emitted to `sink`.
    pub bytes_written: u64,
    /// Total inodes stored (including `ROOT_INO`).
    pub inode_count: u64,
    /// Total regular-file payload bytes recorded in `RootObject::allocated_bytes`.
    pub allocated_bytes: u64,
    /// Number of B+tree nodes (plus `RootObject`) emitted.
    pub nodes_written: u64,
    /// Number of unique out-of-line data blocks emitted inside `COWP` v2 packs.
    pub blocks_written: u64,
}

#[derive(Clone, Copy)]
enum PackPayload<'a> {
    Directory,
    File(&'a [u8]),
    Symlink(&'a str),
    Whiteout,
}

struct PackEntryRef<'a> {
    path: &'a str,
    kind: PackPayload<'a>,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: Timespec,
    xattrs: &'a BTreeMap<String, Vec<u8>>,
    /// Optional shared source inode identity for regular-file hardlinks discovered during a
    /// directory tree walk (`(ino, generation)`). Entries sharing `Some(key)` emit a single
    /// shared inode with `nlink = count` and zero duplicate payload storage.
    hardlink_key: Option<(u64, u64)>,
}

struct StagedNode<'a> {
    kind: PackPayload<'a>,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: Timespec,
    xattrs: Option<&'a BTreeMap<String, Vec<u8>>>,
    explicit: bool,
    hardlink_key: Option<(u64, u64)>,
}

fn normalize_pack_path(raw: &str, max_depth: usize) -> Result<Vec<String>> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with("//") || raw.ends_with('/') {
        return Err(Errno::EINVAL);
    }
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    if trimmed.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Errno::EINVAL);
        }
        check_component(seg)?;
        parts.push(seg.to_string());
        if parts.len() > max_depth {
            return Err(Errno::ELOOP);
        }
    }
    Ok(parts)
}

fn validate_xattrs(
    xattrs: &BTreeMap<String, Vec<u8>>,
    limits: &CowPackLimits,
    total_bytes: &mut u64,
) -> Result<()> {
    if xattrs.len() > limits.max_xattrs_per_inode {
        return Err(Errno::ENOSPC);
    }
    let mut inode_xattr_total = 0usize;
    for (name, val) in xattrs {
        if name.is_empty() || name.contains('\0') {
            return Err(Errno::EINVAL);
        }
        match xattr::space(name)? {
            Space::User | Space::Trusted => {}
            Space::Access | Space::Default => return Err(Errno::EOPNOTSUPP),
        }
        if val.len() > limits.max_xattr_value_bytes || val.len() > xattr::VALUE_MAX {
            return Err(Errno::E2BIG);
        }
        inode_xattr_total = inode_xattr_total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(val.len()))
            .ok_or(Errno::E2BIG)?;
        if inode_xattr_total > xattr::TOTAL_MAX {
            return Err(Errno::ENOSPC);
        }
        let probe_key = TreeKey::xattr_item(ROOT_INO, name);
        if NODE_HEADER_BYTES + Node::leaf_entry_encoded_size(&probe_key, val.len()) > NODE_MAX_BYTES
        {
            return Err(Errno::E2BIG);
        }
        let entry_bytes = (name.len() as u64)
            .checked_add(val.len() as u64)
            .ok_or(Errno::ENOSPC)?;
        *total_bytes = total_bytes
            .checked_add(entry_bytes)
            .ok_or(Errno::ENOSPC)?;
        if *total_bytes > limits.max_total_bytes {
            return Err(Errno::ENOSPC);
        }
    }
    Ok(())
}

/// Emit a deterministic, self-verifying read-only `.cowpack` (`OSCOWA2\0`) `.raw` archive into
/// `sink` directly via [`ArchiveWriter`] (no `cowtree/test-store` feature required).
///
/// Input ordering does not affect the output archive or [`CowPackResult::root_digest`]: paths are
/// canonicalized and sorted, missing ancestor directories are synthesized deterministically
/// (`0o755`, `0:0`, `opts.root_mtime`), duplicate paths return `EEXIST`, escaping paths (`.`/`..`/
/// NUL/`//`/trailing `/`) return `EINVAL`, child entries under non-directories return `ENOTDIR`,
/// and exceeding inode or byte limits returns `ENOSPC` / `EFBIG`.
pub async fn pack_entries_to_cowpack<S: StreamSink + ?Sized>(
    entries: &[CowPackEntry],
    opts: &CowPackOptions,
    sink: &mut S,
) -> Result<CowPackResult> {
    let refs: Vec<PackEntryRef<'_>> = entries
        .iter()
        .map(|entry| {
            let kind = match &entry.kind {
                CowPackEntryKind::Directory => PackPayload::Directory,
                CowPackEntryKind::File(data) => PackPayload::File(data.as_slice()),
                CowPackEntryKind::Symlink(target) => PackPayload::Symlink(target.as_str()),
                CowPackEntryKind::Whiteout => PackPayload::Whiteout,
            };
            PackEntryRef {
                path: entry.path.as_str(),
                kind,
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
                mtime: entry.mtime,
                xattrs: &entry.xattrs,
                hardlink_key: None,
            }
        })
        .collect();
    pack_entry_refs_to_cowpack(&refs, opts, sink).await
}

async fn pack_entry_refs_to_cowpack<S: StreamSink + ?Sized>(
    entries: &[PackEntryRef<'_>],
    opts: &CowPackOptions,
    sink: &mut S,
) -> Result<CowPackResult> {
    if opts.volume_uuid.is_empty()
        || opts.volume_uuid.len() > 255
        || opts.volume_uuid.contains('\0')
    {
        return Err(Errno::EINVAL);
    }
    if opts.limits.max_inodes == 0 {
        return Err(Errno::ENOSPC);
    }

    let mode_mask: u16 = if opts.allow_setid_bits { 0o7777 } else { 0o1777 };
    let mut total_bytes = 0u64;
    validate_xattrs(&opts.root_xattrs, &opts.limits, &mut total_bytes)?;

    let mut tree: BTreeMap<Vec<String>, StagedNode<'_>> = BTreeMap::new();
    let mut accounted_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut distinct_inodes: u64 = 1; // ROOT_INO
    let max_dirents = opts
        .limits
        .max_inodes
        .saturating_mul(16)
        .max(opts.limits.max_inodes);
    for entry in entries {
        let parts = normalize_pack_path(entry.path, opts.limits.max_depth)?;
        let is_duplicate_hardlink = entry
            .hardlink_key
            .is_some_and(|k| !accounted_hardlinks.insert(k));
        match entry.kind {
            PackPayload::Directory | PackPayload::Whiteout => {}
            PackPayload::File(data) => {
                if data.len() as u64 > opts.limits.max_file_bytes {
                    return Err(Errno::EFBIG);
                }
                if !is_duplicate_hardlink {
                    total_bytes = total_bytes
                        .checked_add(data.len() as u64)
                        .ok_or(Errno::ENOSPC)?;
                    if total_bytes > opts.limits.max_total_bytes {
                        return Err(Errno::ENOSPC);
                    }
                }
            }
            PackPayload::Symlink(target) => {
                if target.is_empty() || target.contains('\0') {
                    return Err(Errno::EINVAL);
                }
                if target.len() > PACK_MAX_SYMLINK_BYTES {
                    return Err(Errno::ENAMETOOLONG);
                }
                if !is_duplicate_hardlink {
                    total_bytes = total_bytes
                        .checked_add(target.len() as u64)
                        .ok_or(Errno::ENOSPC)?;
                    if total_bytes > opts.limits.max_total_bytes {
                        return Err(Errno::ENOSPC);
                    }
                }
            }
        }
        if !is_duplicate_hardlink {
            validate_xattrs(entry.xattrs, &opts.limits, &mut total_bytes)?;
        }

        // Ensure every ancestor prefix exists as a directory (synthesizing missing parents).
        for depth in 1..parts.len() {
            let prefix = parts[..depth].to_vec();
            match tree.get(&prefix) {
                Some(existing) if matches!(existing.kind, PackPayload::Directory) => {}
                Some(_) => return Err(Errno::ENOTDIR),
                None => {
                    distinct_inodes = distinct_inodes.checked_add(1).ok_or(Errno::ENOSPC)?;
                    if distinct_inodes > opts.limits.max_inodes
                        || (tree.len() as u64) >= max_dirents
                    {
                        return Err(Errno::ENOSPC);
                    }
                    tree.insert(
                        prefix,
                        StagedNode {
                            kind: PackPayload::Directory,
                            mode: 0o755,
                            uid: 0,
                            gid: 0,
                            mtime: opts.root_mtime,
                            xattrs: None,
                            explicit: false,
                            hardlink_key: None,
                        },
                    );
                }
            }
        }

        match tree.get_mut(&parts) {
            Some(existing) if existing.explicit => return Err(Errno::EEXIST),
            Some(existing) => {
                // Only implicit synthesized directories can exist here.
                if !matches!(entry.kind, PackPayload::Directory) {
                    return Err(Errno::ENOTDIR);
                }
                existing.mode = entry.mode & mode_mask;
                existing.uid = entry.uid;
                existing.gid = entry.gid;
                existing.mtime = entry.mtime;
                existing.xattrs = Some(entry.xattrs);
                existing.explicit = true;
            }
            None => {
                if !is_duplicate_hardlink {
                    distinct_inodes = distinct_inodes.checked_add(1).ok_or(Errno::ENOSPC)?;
                    if distinct_inodes > opts.limits.max_inodes {
                        return Err(Errno::ENOSPC);
                    }
                }
                if (tree.len() as u64) >= max_dirents {
                    return Err(Errno::ENOSPC);
                }
                tree.insert(
                    parts,
                    StagedNode {
                        kind: entry.kind,
                        mode: entry.mode & mode_mask,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime: entry.mtime,
                        xattrs: Some(entry.xattrs),
                        explicit: true,
                        hardlink_key: entry.hardlink_key,
                    },
                );
            }
        }
    }

    // Assign deterministic monotonic inode numbers in sorted canonical path order, sharing a
    // single inode across hardlink aliases with the same `hardlink_key`.
    let mut path_to_ino: BTreeMap<Vec<String>, u64> = BTreeMap::new();
    let mut hardlink_to_ino: HashMap<(u64, u64), u64> = HashMap::new();
    let mut ino_nlink: BTreeMap<u64, u32> = BTreeMap::new();
    path_to_ino.insert(Vec::new(), ROOT_INO);
    let mut next_ino = ROOT_INO + 1;
    for (path, node) in &tree {
        let ino = if let Some(hl_key) = node.hardlink_key {
            if let Some(&existing_ino) = hardlink_to_ino.get(&hl_key) {
                let n = ino_nlink.entry(existing_ino).or_insert(0);
                *n = n.checked_add(1).ok_or(Errno::EMLINK)?;
                existing_ino
            } else {
                let allocated = next_ino;
                next_ino = next_ino.checked_add(1).ok_or(Errno::ENOSPC)?;
                hardlink_to_ino.insert(hl_key, allocated);
                ino_nlink.insert(allocated, 1);
                allocated
            }
        } else {
            let allocated = next_ino;
            next_ino = next_ino.checked_add(1).ok_or(Errno::ENOSPC)?;
            ino_nlink.insert(allocated, 1);
            allocated
        };
        path_to_ino.insert(path.clone(), ino);
    }
    let inode_count = next_ino.checked_sub(ROOT_INO).ok_or(Errno::EIO)?;
    if inode_count > opts.limits.max_inodes {
        return Err(Errno::ENOSPC);
    }

    // Build sorted child tables per directory inode so dir_index and nlink are deterministic.
    let mut dir_children: BTreeMap<u64, BTreeMap<String, (u64, FileType)>> = BTreeMap::new();
    dir_children.insert(ROOT_INO, BTreeMap::new());
    for (path, node) in &tree {
        let ino = path_to_ino[path];
        let parent_path = &path[..path.len() - 1];
        let parent_ino = path_to_ino[parent_path];
        let name = path[path.len() - 1].clone();
        let ft = match node.kind {
            PackPayload::Directory => {
                dir_children.entry(ino).or_default();
                FileType::Dir
            }
            PackPayload::File(_) => FileType::File,
            PackPayload::Symlink(_) => FileType::Symlink,
            PackPayload::Whiteout => FileType::CharDevice,
        };
        dir_children
            .entry(parent_ino)
            .or_default()
            .insert(name, (ino, ft));
    }

    let mut writer = ArchiveWriter::new();
    let mut bytes_written = write_all_chunked(sink, &writer.header_bytes()).await?;
    let mut pack_builder = PackBuilder::streaming();
    let mut blocks_written = 0u64;
    let mut allocated_bytes = 0u64;
    let mut leaf_entries: Vec<LeafEntry> = Vec::new();

    // Emit root inode (ROOT_INO = 1), its xattrs, and its directory entries.
    let root_kids = dir_children.get(&ROOT_INO);
    let root_subdir_count = root_kids
        .map(|m| m.values().filter(|(_, ft)| *ft == FileType::Dir).count() as u32)
        .unwrap_or(0);
    let root_kid_count = root_kids.map_or(0, |m| m.len() as u64);
    let root_item = InodeItem {
        file_type: FileType::Dir,
        mode: opts.root_mode & mode_mask,
        nlink: 2u32.saturating_add(root_subdir_count),
        uid: opts.root_uid,
        gid: opts.root_gid,
        size: 0,
        generation: 1,
        atime: opts.root_mtime,
        mtime: opts.root_mtime,
        ctime: opts.root_mtime,
        rdev: None,
        symlink_target: None,
        next_dir_index: root_kid_count.saturating_add(1),
        acl_present: false,
        default_acl_present: false,
    };
    leaf_entries.push(LeafEntry {
        key: TreeKey::inode_item(ROOT_INO),
        value: root_item.encode(),
    });
    if let Some(kids) = root_kids {
        for (idx, (name, &(child_ino, ft))) in kids.iter().enumerate() {
            let dir_index = (idx as u64) + 1;
            leaf_entries.push(LeafEntry {
                key: TreeKey::dir_item(ROOT_INO, name),
                value: DirItemValue {
                    child_ino,
                    child_gen: 1,
                    file_type: ft,
                    dir_index,
                }
                .encode(),
            });
            leaf_entries.push(LeafEntry {
                key: TreeKey::dir_index(ROOT_INO, dir_index),
                value: DirIndexValue {
                    child_ino,
                    child_gen: 1,
                    file_type: ft,
                    name: name.clone(),
                }
                .encode(),
            });
        }
    }
    for (k, v) in &opts.root_xattrs {
        leaf_entries.push(LeafEntry {
            key: TreeKey::xattr_item(ROOT_INO, k),
            value: v.clone(),
        });
    }

    // Pass 1: Stream out-of-line data packs (64 KiB chunks) and collect B+tree leaf items.
    let mut emitted_inodes: HashSet<u64> = HashSet::new();
    for (path, node) in &tree {
        let ino = path_to_ino[path];
        let parent_ino = path_to_ino[&path[..path.len() - 1]];
        let name = &path[path.len() - 1];

        leaf_entries.push(LeafEntry {
            key: TreeKey::inode_ref(ino, parent_ino, name),
            value: Vec::new(),
        });

        // Hardlink aliases share a single inode_item, extents, and xattrs.
        if !emitted_inodes.insert(ino) {
            continue;
        }

        let item = match node.kind {
            PackPayload::Directory => {
                let kids = dir_children.get(&ino);
                let subdirs = kids
                    .map(|m| m.values().filter(|(_, ft)| *ft == FileType::Dir).count() as u32)
                    .unwrap_or(0);
                let kid_count = kids.map_or(0, |m| m.len() as u64);
                if let Some(kids) = kids {
                    for (idx, (cname, &(child_ino, ft))) in kids.iter().enumerate() {
                        let dir_index = (idx as u64) + 1;
                        leaf_entries.push(LeafEntry {
                            key: TreeKey::dir_item(ino, cname),
                            value: DirItemValue {
                                child_ino,
                                child_gen: 1,
                                file_type: ft,
                                dir_index,
                            }
                            .encode(),
                        });
                        leaf_entries.push(LeafEntry {
                            key: TreeKey::dir_index(ino, dir_index),
                            value: DirIndexValue {
                                child_ino,
                                child_gen: 1,
                                file_type: ft,
                                name: cname.clone(),
                            }
                            .encode(),
                        });
                    }
                }
                InodeItem {
                    file_type: FileType::Dir,
                    mode: node.mode & mode_mask,
                    nlink: 2u32.saturating_add(subdirs),
                    uid: node.uid,
                    gid: node.gid,
                    size: 0,
                    generation: 1,
                    atime: node.mtime,
                    mtime: node.mtime,
                    ctime: node.mtime,
                    rdev: None,
                    symlink_target: None,
                    next_dir_index: kid_count.saturating_add(1),
                    acl_present: false,
                    default_acl_present: false,
                }
            }
            PackPayload::File(data) => {
                allocated_bytes = allocated_bytes
                    .checked_add(data.len() as u64)
                    .ok_or(Errno::ENOSPC)?;
                if !data.is_empty() {
                    if data.len() <= INLINE_MAX_BYTES {
                        leaf_entries.push(LeafEntry {
                            key: TreeKey::extent_data(ino, 0),
                            value: ExtentDataValue::Inline(data.to_vec()).encode()?,
                        });
                    } else {
                        let chunk_sz = BLOCK_SIZE as usize;
                        for (ci, chunk) in data.chunks(chunk_sz).enumerate() {
                            let file_off = (ci as u64)
                                .checked_mul(u64::from(BLOCK_SIZE))
                                .ok_or(Errno::EFBIG)?;
                            let bdig = sha384(chunk);
                            if !writer.has_block(&bdig) && !pack_builder.contains(&bdig) {
                                pack_builder.push(bdig, chunk)?;
                                blocks_written = blocks_written.saturating_add(1);
                                for built in pack_builder.drain_finished() {
                                    if writer.record_pack(&built)? {
                                        bytes_written = bytes_written.saturating_add(
                                            write_all_chunked(sink, &built.bytes).await?,
                                        );
                                    }
                                }
                            }
                            leaf_entries.push(LeafEntry {
                                key: TreeKey::extent_data(ino, file_off),
                                value: ExtentDataValue::Extent {
                                    len: chunk.len() as u32,
                                    digest: bdig,
                                    block_offset: 0,
                                }
                                .encode()?,
                            });
                        }
                    }
                }
                InodeItem {
                    file_type: FileType::File,
                    mode: node.mode & mode_mask,
                    nlink: ino_nlink.get(&ino).copied().unwrap_or(1),
                    uid: node.uid,
                    gid: node.gid,
                    size: data.len() as u64,
                    generation: 1,
                    atime: node.mtime,
                    mtime: node.mtime,
                    ctime: node.mtime,
                    rdev: None,
                    symlink_target: None,
                    next_dir_index: 1,
                    acl_present: false,
                    default_acl_present: false,
                }
            }
            PackPayload::Symlink(target) => InodeItem {
                file_type: FileType::Symlink,
                mode: node.mode & mode_mask,
                nlink: ino_nlink.get(&ino).copied().unwrap_or(1),
                uid: node.uid,
                gid: node.gid,
                size: 0,
                generation: 1,
                atime: node.mtime,
                mtime: node.mtime,
                ctime: node.mtime,
                rdev: None,
                symlink_target: Some(target.to_string()),
                next_dir_index: 1,
                acl_present: false,
                default_acl_present: false,
            },
            PackPayload::Whiteout => InodeItem {
                file_type: FileType::CharDevice,
                mode: node.mode & mode_mask,
                nlink: 1,
                uid: node.uid,
                gid: node.gid,
                size: 0,
                generation: 1,
                atime: node.mtime,
                mtime: node.mtime,
                ctime: node.mtime,
                rdev: Some("0:0".to_string()),
                symlink_target: None,
                next_dir_index: 1,
                acl_present: false,
                default_acl_present: false,
            },
        };

        leaf_entries.push(LeafEntry {
            key: TreeKey::inode_item(ino),
            value: item.encode(),
        });
        if let Some(xattrs) = node.xattrs {
            for (xk, xv) in xattrs {
                leaf_entries.push(LeafEntry {
                    key: TreeKey::xattr_item(ino, xk),
                    value: xv.clone(),
                });
            }
        }
    }

    for built in pack_builder.finish()? {
        if writer.record_pack(&built)? {
            bytes_written =
                bytes_written.saturating_add(write_all_chunked(sink, &built.bytes).await?);
        }
    }

    // Pass 2: Build strictly sorted CoW B+tree bottom-up and stream nodes in post-order.
    leaf_entries.sort_by(|a, b| a.key.cmp(&b.key));
    for pair in leaf_entries.windows(2) {
        if pair[0].key >= pair[1].key {
            return Err(Errno::EIO);
        }
    }

    let mut nodes_written = 0u64;
    let mut level_children: Vec<(TreeKey, Digest)> = Vec::new();
    let mut cur_leaf: Vec<LeafEntry> = Vec::new();
    let mut cur_size = NODE_HEADER_BYTES;

    for entry in leaf_entries {
        let esz = Node::leaf_entry_encoded_size(&entry.key, entry.value.len());
        if NODE_HEADER_BYTES + esz > NODE_MAX_BYTES {
            return Err(Errno::E2BIG);
        }
        if !cur_leaf.is_empty() && cur_size + esz > PACK_SPLIT_TARGET_BYTES {
            let first_key = cur_leaf[0].key.clone();
            let node = Node::Leaf {
                entries: std::mem::take(&mut cur_leaf),
            };
            let (dig, raw) = node.encode()?;
            if let Some(len_be) = writer.record_node(dig, &raw)? {
                bytes_written =
                    bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
                bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &raw).await?);
                nodes_written = nodes_written.saturating_add(1);
            }
            level_children.push((first_key, dig));
            cur_size = NODE_HEADER_BYTES;
        }
        cur_size += esz;
        cur_leaf.push(entry);
    }
    if !cur_leaf.is_empty() {
        let first_key = cur_leaf[0].key.clone();
        let node = Node::Leaf { entries: cur_leaf };
        let (dig, raw) = node.encode()?;
        if let Some(len_be) = writer.record_node(dig, &raw)? {
            bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
            bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &raw).await?);
            nodes_written = nodes_written.saturating_add(1);
        }
        level_children.push((first_key, dig));
    }

    let mut level = 1u8;
    while level_children.len() > 1 {
        let prev_count = level_children.len();
        let mut next_level: Vec<(TreeKey, Digest)> = Vec::new();
        let mut cur_entries: Vec<InternalEntry> = Vec::new();
        let mut cur_bytes = NODE_HEADER_BYTES;
        for (key, child) in level_children {
            let esz = Node::internal_entry_encoded_size(&key);
            if NODE_HEADER_BYTES + esz > NODE_MAX_BYTES {
                return Err(Errno::E2BIG);
            }
            if !cur_entries.is_empty() && cur_bytes + esz > PACK_SPLIT_TARGET_BYTES {
                let first_key = cur_entries[0].key.clone();
                let node = Node::Internal {
                    level,
                    entries: std::mem::take(&mut cur_entries),
                };
                let (dig, raw) = node.encode()?;
                if let Some(len_be) = writer.record_node(dig, &raw)? {
                    bytes_written =
                        bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
                    bytes_written =
                        bytes_written.saturating_add(write_all_chunked(sink, &raw).await?);
                    nodes_written = nodes_written.saturating_add(1);
                }
                next_level.push((first_key, dig));
                cur_bytes = NODE_HEADER_BYTES;
            }
            cur_bytes += esz;
            cur_entries.push(InternalEntry { key, child });
        }
        if !cur_entries.is_empty() {
            let first_key = cur_entries[0].key.clone();
            let node = Node::Internal {
                level,
                entries: cur_entries,
            };
            let (dig, raw) = node.encode()?;
            if let Some(len_be) = writer.record_node(dig, &raw)? {
                bytes_written =
                    bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
                bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &raw).await?);
                nodes_written = nodes_written.saturating_add(1);
            }
            next_level.push((first_key, dig));
        }
        if next_level.len() >= prev_count {
            return Err(Errno::E2BIG);
        }
        level_children = next_level;
        level = level.checked_add(1).ok_or(Errno::EIO)?;
    }

    let subvol_root = level_children.pop().ok_or(Errno::EIO)?.1;
    let mut subvols = BTreeMap::new();
    subvols.insert(DEFAULT_SUBVOL.to_string(), subvol_root);
    let root_obj = RootObject {
        format_version: COWFS_FORMAT_VERSION,
        features: ROOT_FEATURE_ACCOUNTING,
        volume_uuid: opts.volume_uuid.clone(),
        subvols,
        next_ino,
        generation: 1,
        parent_root: None,
        allocated_bytes,
        inode_count,
        subvol_catalog: None,
    };
    let (root_digest, raw_root) = root_obj.encode()?;
    if let Some(len_be) = writer.record_node(root_digest, &raw_root)? {
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &len_be).await?);
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &raw_root).await?);
        nodes_written = nodes_written.saturating_add(1);
    }

    // Pass 3: Sorted binary index + 128-byte `OSCOWA2F` footer.
    for chunk in writer.finish_chunks(root_digest)? {
        bytes_written = bytes_written.saturating_add(write_all_chunked(sink, &chunk).await?);
    }

    Ok(CowPackResult {
        root_digest,
        bytes_written,
        inode_count,
        allocated_bytes,
        nodes_written,
        blocks_written,
    })
}

/// Synchronous convenience wrapper around [`pack_entries_to_cowpack`] writing into a `Vec<u8>`.
pub fn pack_entries_to_cowpack_vec(
    entries: &[CowPackEntry],
    opts: &CowPackOptions,
) -> Result<(Vec<u8>, CowPackResult)> {
    let mut sink = VecSink::default();
    let res = now_or_never(pack_entries_to_cowpack(entries, opts, &mut sink))
        .ok_or(Errno::EIO)??;
    Ok((sink.0, res))
}

async fn read_node_xattrs<F: Filesystem + ?Sized>(
    fs: &F,
    cred: &Cred,
    handle: &Handle,
    limits: &CowPackLimits,
    total_bytes: &mut u64,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let names = match fs.listxattr(cred, handle).await {
        Ok(names) => names,
        Err(Errno::EOPNOTSUPP | Errno::ENOSYS) => return Ok(BTreeMap::new()),
        Err(e) => return Err(e),
    };
    if names.len() > limits.max_xattrs_per_inode {
        return Err(Errno::ENOSPC);
    }
    let mut out = BTreeMap::new();
    let mut inode_xattr_total = 0usize;
    for name in names {
        if name.is_empty() || name.contains('\0') {
            return Err(Errno::EINVAL);
        }
        match xattr::space(&name) {
            Ok(Space::User | Space::Trusted) => {}
            _ => continue,
        }
        let val = fs.getxattr(cred, handle, &name).await?;
        if val.len() > limits.max_xattr_value_bytes || val.len() > xattr::VALUE_MAX {
            return Err(Errno::E2BIG);
        }
        inode_xattr_total = inode_xattr_total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(val.len()))
            .ok_or(Errno::E2BIG)?;
        if inode_xattr_total > xattr::TOTAL_MAX {
            return Err(Errno::ENOSPC);
        }
        let probe_key = TreeKey::xattr_item(ROOT_INO, &name);
        if NODE_HEADER_BYTES + Node::leaf_entry_encoded_size(&probe_key, val.len()) > NODE_MAX_BYTES
        {
            return Err(Errno::E2BIG);
        }
        let entry_bytes = (name.len() as u64)
            .checked_add(val.len() as u64)
            .ok_or(Errno::ENOSPC)?;
        *total_bytes = total_bytes
            .checked_add(entry_bytes)
            .ok_or(Errno::ENOSPC)?;
        if *total_bytes > limits.max_total_bytes {
            return Err(Errno::ENOSPC);
        }
        out.insert(name, val);
    }
    Ok(out)
}

enum WalkedKind {
    Directory,
    File { blob_idx: usize },
    Symlink(String),
    Whiteout,
}

struct WalkedEntry {
    path: String,
    kind: WalkedKind,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: Timespec,
    xattr_idx: usize,
    hardlink_key: Option<(u64, u64)>,
}

/// Walk a [`vfs::Filesystem`] directory tree starting at `root_dir` (without following symlinks)
/// and emit a deterministic, self-verifying `.cowpack` (`OSCOWA2\0`) `.raw` archive into `sink`.
///
/// Preserves regular files (deduplicating hardlinked regular files without re-reading or cloning
/// payloads), directories, symlinks, POSIX modes, `uid`/`gid`, `mtime`, `user.*` and `trusted.*`
/// xattrs (including `trusted.overlay.opaque`), and `0:0` char-device whiteouts.
/// Rejects escaping entry names (`.`/`..`), directory cycles (`ELOOP`), unsupported special files
/// (`EINVAL`), and exceeding `opts.limits` byte/inode/depth caps (`ENOSPC`/`EFBIG`/`ELOOP`).
pub async fn pack_dir_tree_to_cowpack<F: Filesystem + ?Sized, S: StreamSink + ?Sized>(
    fs: &F,
    cred: &Cred,
    root_dir: &Handle,
    opts: &CowPackOptions,
    sink: &mut S,
) -> Result<CowPackResult> {
    let root_meta = fs.metadata(cred, root_dir).await?;
    if root_meta.file_type != FileType::Dir {
        return Err(Errno::ENOTDIR);
    }
    if opts.limits.max_inodes == 0 {
        return Err(Errno::ENOSPC);
    }

    let mut total_bytes = 0u64;
    let mut effective_opts = opts.clone();
    effective_opts.root_mode = root_meta.mode & 0o7777;
    effective_opts.root_uid = root_meta.uid;
    effective_opts.root_gid = root_meta.gid;
    effective_opts.root_mtime = root_meta.mtime;
    let mut root_xattrs =
        read_node_xattrs(fs, cred, root_dir, &opts.limits, &mut total_bytes).await?;
    if !opts.root_xattrs.is_empty() {
        for (k, v) in &opts.root_xattrs {
            root_xattrs.insert(k.clone(), v.clone());
        }
        total_bytes = 0;
        validate_xattrs(&root_xattrs, &opts.limits, &mut total_bytes)?;
    }
    effective_opts.root_xattrs = root_xattrs;

    let mut visited_dir_inos: HashSet<u64> = HashSet::new();
    visited_dir_inos.insert(root_dir.node.ino);
    let mut file_blobs: Vec<Vec<u8>> = Vec::new();
    let mut xattr_maps: Vec<BTreeMap<String, Vec<u8>>> = Vec::new();
    let mut seen_hardlinks: HashMap<(u64, u64), (usize, usize)> = HashMap::new();
    let mut walked: Vec<WalkedEntry> = Vec::new();
    let mut distinct_inodes: u64 = 1; // ROOT_INO
    let max_dirents = opts
        .limits
        .max_inodes
        .saturating_mul(16)
        .max(opts.limits.max_inodes);
    let mode_mask: u16 = if opts.allow_setid_bits { 0o7777 } else { 0o1777 };
    let mut stack: Vec<(Handle, String, usize)> = vec![(root_dir.clone(), String::new(), 0)];

    while let Some((dir_handle, prefix, depth)) = stack.pop() {
        let mut dirents = fs.read_dir(cred, &dir_handle).await?;
        dirents.sort_by(|a, b| a.name.cmp(&b.name));

        let mut child_dirs: Vec<(Handle, String, usize)> = Vec::new();
        for de in dirents {
            if de.name == "." || de.name == ".." {
                continue;
            }
            check_component(&de.name)?;
            let child_depth = depth.checked_add(1).ok_or(Errno::ELOOP)?;
            if child_depth > opts.limits.max_depth {
                return Err(Errno::ELOOP);
            }
            if (walked.len() as u64) >= max_dirents {
                return Err(Errno::ENOSPC);
            }
            let child_path = if prefix.is_empty() {
                de.name.clone()
            } else {
                format!("{prefix}/{}", de.name)
            };
            let child = fs.lookup(cred, &dir_handle, &de.name).await?;
            let meta = child.metadata;

            if meta.file_type == FileType::File && meta.nlink > 1 {
                let hl_key = (child.handle.node.ino, child.handle.node.generation);
                if let Some(&(blob_idx, xattr_idx)) = seen_hardlinks.get(&hl_key) {
                    walked.push(WalkedEntry {
                        path: child_path,
                        kind: WalkedKind::File { blob_idx },
                        mode: meta.mode & mode_mask,
                        uid: meta.uid,
                        gid: meta.gid,
                        mtime: meta.mtime,
                        xattr_idx,
                        hardlink_key: Some(hl_key),
                    });
                    continue;
                }
            }

            distinct_inodes = distinct_inodes.checked_add(1).ok_or(Errno::ENOSPC)?;
            if distinct_inodes > opts.limits.max_inodes {
                return Err(Errno::ENOSPC);
            }

            let xattrs =
                read_node_xattrs(fs, cred, &child.handle, &opts.limits, &mut total_bytes).await?;
            let xattr_idx = xattr_maps.len();
            xattr_maps.push(xattrs);

            let (kind, hardlink_key) = match meta.file_type {
                FileType::Dir => {
                    if !visited_dir_inos.insert(child.handle.node.ino) {
                        return Err(Errno::ELOOP);
                    }
                    child_dirs.push((child.handle.clone(), child_path.clone(), child_depth));
                    (WalkedKind::Directory, None)
                }
                FileType::File => {
                    if meta.size > opts.limits.max_file_bytes {
                        return Err(Errno::EFBIG);
                    }
                    let mut ro = OpenOptions::new();
                    ro.read(true);
                    let oref = fs.open(cred, &child.handle, &ro).await?;
                    let mut data = Vec::new();
                    let mut off = 0u64;
                    let mut chunk = vec![0u8; 64 * 1024];
                    let read_res: Result<()> = async {
                        loop {
                            let n = fs.read_at(&oref, &mut chunk, off).await?;
                            if n == 0 {
                                break;
                            }
                            let new_len = (data.len() as u64)
                                .checked_add(n as u64)
                                .ok_or(Errno::EFBIG)?;
                            if new_len > opts.limits.max_file_bytes {
                                return Err(Errno::EFBIG);
                            }
                            total_bytes = total_bytes
                                .checked_add(n as u64)
                                .ok_or(Errno::ENOSPC)?;
                            if total_bytes > opts.limits.max_total_bytes {
                                return Err(Errno::ENOSPC);
                            }
                            data.extend_from_slice(&chunk[..n]);
                            off = off.checked_add(n as u64).ok_or(Errno::EFBIG)?;
                        }
                        Ok(())
                    }
                    .await;
                    let _ = fs.release(&oref).await;
                    read_res?;
                    let blob_idx = file_blobs.len();
                    file_blobs.push(data);
                    let hl_key = if meta.nlink > 1 {
                        let key = (child.handle.node.ino, child.handle.node.generation);
                        seen_hardlinks.insert(key, (blob_idx, xattr_idx));
                        Some(key)
                    } else {
                        None
                    };
                    (WalkedKind::File { blob_idx }, hl_key)
                }
                FileType::Symlink => {
                    let target = fs.read_link(cred, &child.handle).await?;
                    if target.is_empty() || target.contains('\0') {
                        return Err(Errno::EINVAL);
                    }
                    if target.len() > PACK_MAX_SYMLINK_BYTES {
                        return Err(Errno::ENAMETOOLONG);
                    }
                    total_bytes = total_bytes
                        .checked_add(target.len() as u64)
                        .ok_or(Errno::ENOSPC)?;
                    if total_bytes > opts.limits.max_total_bytes {
                        return Err(Errno::ENOSPC);
                    }
                    (WalkedKind::Symlink(target), None)
                }
                FileType::CharDevice if meta.rdev.as_deref() == Some("0:0") => {
                    (WalkedKind::Whiteout, None)
                }
                _ => return Err(Errno::EINVAL),
            };

            walked.push(WalkedEntry {
                path: child_path,
                kind,
                mode: meta.mode & mode_mask,
                uid: meta.uid,
                gid: meta.gid,
                mtime: meta.mtime,
                xattr_idx,
                hardlink_key,
            });
        }
        for d in child_dirs.into_iter().rev() {
            stack.push(d);
        }
    }

    let refs: Vec<PackEntryRef<'_>> = walked
        .iter()
        .map(|w| {
            let kind = match &w.kind {
                WalkedKind::Directory => PackPayload::Directory,
                WalkedKind::File { blob_idx } => PackPayload::File(file_blobs[*blob_idx].as_slice()),
                WalkedKind::Symlink(target) => PackPayload::Symlink(target.as_str()),
                WalkedKind::Whiteout => PackPayload::Whiteout,
            };
            PackEntryRef {
                path: w.path.as_str(),
                kind,
                mode: w.mode,
                uid: w.uid,
                gid: w.gid,
                mtime: w.mtime,
                xattrs: &xattr_maps[w.xattr_idx],
                hardlink_key: w.hardlink_key,
            }
        })
        .collect();

    pack_entry_refs_to_cowpack(&refs, &effective_opts, sink).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsck::verify_archive_file;
    use abi::contract::FsCapabilities;
    use abi::fs::{
        Conflict, DirEntry, Entry, FsId, LockFamily, LockKind, LockRange, Metadata, NodeId,
        OpenRef, RenameFlags, SetAttr, Walked, WriteAt, Written, XattrFlags,
    };
    use cowtree::ARCHIVE_HEADER_MAGIC;
    use vfs::memfs::MemFs;

    #[test]
    fn pack_confext_etc_tree_matches_open_archive_cowfs_and_fsck() {
        now_or_never(async {
            let mem = MemFs::new(
                FsId("mem-pack-test".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            );
            let root = Cred::root();
            let etc = mem.mkdir(&root, &mem.root(), "etc", 0o755).await.unwrap();
            let erd = mem
                .mkdir(&root, &etc.handle, "extension-release.d", 0o755)
                .await
                .unwrap();
            mem.setxattr(
                &root,
                &erd.handle,
                "trusted.overlay.opaque",
                b"y",
                XattrFlags::empty(),
            )
            .await
            .unwrap();

            let mut rw = OpenOptions::new();
            rw.read(true).write(true);

            let (_rel, rel_fd) = mem
                .create(&root, &erd.handle, "extension-release.demo", 0o644, &rw)
                .await
                .unwrap();
            let rel_body = b"ID=os\nVERSION_ID=3\nARCHITECTURE=wasm32\n";
            mem.write_at(&rel_fd, rel_body, WriteAt::Offset(0))
                .await
                .unwrap();
            mem.release(&rel_fd).await.unwrap();

            // Include a > 64 KiB file so out-of-line COWP v2 pack streaming is exercised too!
            let (cfg_file, cfg_fd) = mem
                .create(&root, &etc.handle, "demo.conf", 0o640, &rw)
                .await
                .unwrap();
            let mut cfg_body = b"mode=strict\n".to_vec();
            cfg_body.resize(70_000, b'#');
            mem.write_at(&cfg_fd, &cfg_body, WriteAt::Offset(0))
                .await
                .unwrap();
            mem.release(&cfg_fd).await.unwrap();
            mem.setxattr(
                &root,
                &cfg_file.handle,
                "user.confext",
                b"demo",
                XattrFlags::empty(),
            )
            .await
            .unwrap();

            mem.symlink(&root, &etc.handle, "demo-link.conf", "demo.conf")
                .await
                .unwrap();
            mem.mknod(&root, &etc.handle, "obsolete.conf", 0o000, "0:0")
                .await
                .unwrap();

            let opts = CowPackOptions {
                volume_uuid: "confext-demo-v1".into(),
                ..Default::default()
            };
            let mut sink = VecSink::default();
            let packed = pack_dir_tree_to_cowpack(&mem, &root, &mem.root(), &opts, &mut sink)
                .await
                .unwrap();
            assert_eq!(&sink.0[..8], &ARCHIVE_HEADER_MAGIC);
            assert_eq!(packed.bytes_written, sink.0.len() as u64);
            assert_eq!(packed.inode_count, 7); // root + etc + erd + rel + demo.conf + link + whiteout
            assert!(packed.blocks_written >= 2);

            // Second pack produces byte-for-byte identical archive & root_digest (deterministic!).
            let mut sink2 = VecSink::default();
            let packed2 = pack_dir_tree_to_cowpack(&mem, &root, &mem.root(), &opts, &mut sink2)
                .await
                .unwrap();
            assert_eq!(packed2.root_digest, packed.root_digest);
            assert_eq!(sink2.0, sink.0);

            let reader = Rc::new(SliceArchiveReader(Rc::new(sink.0)));
            let fsck_resp = verify_archive_file(reader.clone(), "confext-demo")
                .await
                .unwrap();
            assert!(fsck_resp.ok, "fsck errors: {:?}", fsck_resp.errors);

            let (hs, _ps) = ArchiveHeadStore::open(reader.clone(), "confext-demo".into())
                .await
                .unwrap();
            assert_eq!(hs.footer().root_digest, packed.root_digest);
            drop(hs);

            let now = Timespec { sec: 0, nsec: 0 };
            let afs = open_archive_cowfs(
                reader,
                "confext-demo".into(),
                CowFsConfig::local_browser(Rc::new(move || now)),
            )
            .await
            .unwrap();
            assert_eq!(afs.current_head().root, packed.root_digest);

            let a_etc = afs.lookup(&root, &afs.root(), "etc").await.unwrap();
            let a_erd = afs
                .lookup(&root, &a_etc.handle, "extension-release.d")
                .await
                .unwrap();
            assert_eq!(
                afs.getxattr(&root, &a_erd.handle, "trusted.overlay.opaque")
                    .await
                    .unwrap(),
                b"y"
            );

            let a_rel = afs
                .lookup(&root, &a_erd.handle, "extension-release.demo")
                .await
                .unwrap();
            let mut ro = OpenOptions::new();
            ro.read(true);
            let rfd = afs.open(&root, &a_rel.handle, &ro).await.unwrap();
            let mut got_rel = vec![0u8; 128];
            let n = afs.read_at(&rfd, &mut got_rel, 0).await.unwrap();
            assert_eq!(&got_rel[..n], rel_body);
            afs.release(&rfd).await.unwrap();

            let a_cfg = afs.lookup(&root, &a_etc.handle, "demo.conf").await.unwrap();
            assert_eq!(a_cfg.metadata.mode, 0o640);
            assert_eq!(
                afs.getxattr(&root, &a_cfg.handle, "user.confext")
                    .await
                    .unwrap(),
                b"demo"
            );
            let cfd = afs.open(&root, &a_cfg.handle, &ro).await.unwrap();
            let mut got_cfg = vec![0u8; cfg_body.len()];
            let cn = afs.read_at(&cfd, &mut got_cfg, 0).await.unwrap();
            assert_eq!(cn, cfg_body.len());
            assert_eq!(got_cfg, cfg_body);
            afs.release(&cfd).await.unwrap();

            let a_link = afs
                .lookup(&root, &a_etc.handle, "demo-link.conf")
                .await
                .unwrap();
            assert_eq!(a_link.metadata.file_type, FileType::Symlink);
            assert_eq!(afs.read_link(&root, &a_link.handle).await.unwrap(), "demo.conf");

            let a_wh = afs
                .lookup(&root, &a_etc.handle, "obsolete.conf")
                .await
                .unwrap();
            assert_eq!(a_wh.metadata.file_type, FileType::CharDevice);
            assert_eq!(a_wh.metadata.rdev.as_deref(), Some("0:0"));
        })
        .unwrap();
    }

    #[test]
    fn pack_entries_order_independent_and_rejects_escaping_paths_caps_and_cycles() {
        let mk_file = |p: &str, data: &[u8]| CowPackEntry {
            path: p.into(),
            kind: CowPackEntryKind::File(data.to_vec()),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: Timespec { sec: 0, nsec: 0 },
            xattrs: BTreeMap::new(),
        };
        let opts = CowPackOptions::default();

        // Order independence + leading-slash normalization.
        let (a_bytes, a_res) = pack_entries_to_cowpack_vec(
            &[mk_file("etc/b.conf", b"b"), mk_file("/etc/a.conf", b"a")],
            &opts,
        )
        .unwrap();
        let (b_bytes, b_res) = pack_entries_to_cowpack_vec(
            &[mk_file("etc/a.conf", b"a"), mk_file("etc/b.conf", b"b")],
            &opts,
        )
        .unwrap();
        assert_eq!(a_res.root_digest, b_res.root_digest);
        assert_eq!(a_bytes, b_bytes);

        // Escaping / malformed paths rejected with EINVAL.
        for bad in ["", "/", "etc/../passwd", "../escape", "./rel", "//etc/a", "etc//a", "etc/", "a\0b"] {
            assert_eq!(
                pack_entries_to_cowpack_vec(&[mk_file(bad, b"x")], &opts).err(),
                Some(Errno::EINVAL),
                "path '{bad}' must be rejected"
            );
        }

        // Duplicate normalized path rejected with EEXIST.
        assert_eq!(
            pack_entries_to_cowpack_vec(
                &[mk_file("etc/a", b"1"), mk_file("/etc/a", b"2")],
                &opts,
            )
            .err(),
            Some(Errno::EEXIST)
        );

        // Child under non-directory rejected with ENOTDIR.
        assert_eq!(
            pack_entries_to_cowpack_vec(
                &[mk_file("etc", b"file"), mk_file("etc/child", b"x")],
                &opts,
            )
            .err(),
            Some(Errno::ENOTDIR)
        );

        // Byte and inode caps enforced.
        let tiny_bytes = CowPackOptions {
            limits: CowPackLimits {
                max_total_bytes: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            pack_entries_to_cowpack_vec(&[mk_file("etc/big", &[0u8; 16])], &tiny_bytes).err(),
            Some(Errno::ENOSPC)
        );

        let tiny_inodes = CowPackOptions {
            limits: CowPackLimits {
                max_inodes: 2,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            pack_entries_to_cowpack_vec(&[mk_file("etc/a", b"x")], &tiny_inodes).err(),
            Some(Errno::ENOSPC)
        );

        // Directory hardlink cycle rejected with ELOOP by `pack_dir_tree_to_cowpack`.
        struct CycleFs {
            inner: MemFs,
        }
        impl Filesystem for CycleFs {
            fn id(&self) -> &FsId {
                self.inner.id()
            }
            fn capabilities(&self) -> FsCapabilities {
                self.inner.capabilities()
            }
            fn root(&self) -> Handle {
                self.inner.root()
            }
            fn lookup<'a>(
                &'a self,
                _c: &'a Cred,
                _d: &'a Handle,
                name: &'a str,
            ) -> BoxFuture<'a, Entry> {
                let root = self.inner.root();
                let name = name.to_string();
                Box::pin(async move {
                    if name == "loop" {
                        Ok(Entry {
                            handle: root,
                            metadata: Metadata {
                                file_type: FileType::Dir,
                                mode: 0o755,
                                nlink: 2,
                                uid: 0,
                                gid: 0,
                                size: 0,
                                atime: Timespec { sec: 0, nsec: 0 },
                                mtime: Timespec { sec: 0, nsec: 0 },
                                ctime: Timespec { sec: 0, nsec: 0 },
                                rdev: None,
                                acl: false,
                            },
                        })
                    } else {
                        Err(Errno::ENOENT)
                    }
                })
            }
            fn walk<'a>(&'a self, c: &'a Cred, d: &'a Handle, p: &'a [String]) -> BoxFuture<'a, Walked> {
                self.inner.walk(c, d, p)
            }
            fn parent<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
                self.inner.parent(c, h)
            }
            fn metadata<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Metadata> {
                self.inner.metadata(c, h)
            }
            fn setattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, a: &'a SetAttr) -> BoxFuture<'a, Metadata> {
                self.inner.setattr(c, h, a)
            }
            fn read_dir<'a>(&'a self, _c: &'a Cred, _d: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
                let ino = self.inner.root().node.ino;
                Box::pin(async move {
                    Ok(vec![DirEntry {
                        name: "loop".into(),
                        node: NodeId { ino, generation: 1 },
                        file_type: FileType::Dir,
                    }])
                })
            }
            fn read_link<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, String> {
                self.inner.read_link(c, h)
            }
            fn create<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, o: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
                self.inner.create(c, d, n, m, o)
            }
            fn mkdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
                self.inner.mkdir(c, d, n, m)
            }
            fn mknod<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, r: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.mknod(c, d, n, m, r)
            }
            fn symlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, t: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.symlink(c, d, n, t)
            }
            fn link<'a>(&'a self, c: &'a Cred, d: &'a Handle, t: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.link(c, d, t, n)
            }
            fn unlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.unlink(c, d, n)
            }
            fn rmdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.rmdir(c, d, n)
            }
            fn rename<'a>(&'a self, c: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
                self.inner.rename(c, fd, f, td, t, fl)
            }
            fn getxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, Vec<u8>> {
                self.inner.getxattr(c, h, n)
            }
            fn setxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str, v: &'a [u8], f: XattrFlags) -> BoxFuture<'a, ()> {
                self.inner.setxattr(c, h, n, v, f)
            }
            fn listxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Vec<String>> {
                self.inner.listxattr(c, h)
            }
            fn removexattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.removexattr(c, h, n)
            }
            fn statfs<'a>(&'a self, c: &'a Cred) -> BoxFuture<'a, abi::fs::StatFs> {
                self.inner.statfs(c)
            }
            fn open<'a>(&'a self, c: &'a Cred, h: &'a Handle, o: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
                self.inner.open(c, h, o)
            }
            fn open_metadata<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, Metadata> {
                self.inner.open_metadata(o)
            }
            fn read_at<'a>(&'a self, o: &'a OpenRef, b: &'a mut [u8], off: u64) -> BoxFuture<'a, usize> {
                self.inner.read_at(o, b, off)
            }
            fn write_at<'a>(&'a self, o: &'a OpenRef, b: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
                self.inner.write_at(o, b, at)
            }
            fn set_len<'a>(&'a self, o: &'a OpenRef, l: u64) -> BoxFuture<'a, ()> {
                self.inner.set_len(o, l)
            }
            fn sync_all<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
                self.inner.sync_all(o)
            }
            fn release<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
                self.inner.release(o)
            }
            fn lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
                self.inner.lock(o, f, k, r)
            }
            fn try_lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
                self.inner.try_lock(o, f, k, r)
            }
            fn unlock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, r: LockRange) -> BoxFuture<'a, ()> {
                self.inner.unlock(o, f, r)
            }
            fn test_lock<'a>(&'a self, o: &'a OpenRef, k: LockKind, r: LockRange) -> BoxFuture<'a, Option<Conflict>> {
                self.inner.test_lock(o, k, r)
            }
        }
        let cfs = CycleFs {
            inner: MemFs::new(
                FsId("mem-cycle-test".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ),
        };
        let mut csink = VecSink::default();
        let err = now_or_never(pack_dir_tree_to_cowpack(
            &cfs,
            &Cred::root(),
            &cfs.root(),
            &opts,
            &mut csink,
        ))
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Errno::ELOOP);
    }

    #[test]
    fn pack_dir_tree_charges_xattr_bytes_against_max_total_bytes_and_deduplicates_hardlinks() {
        use std::cell::Cell;

        struct CountingFs {
            inner: MemFs,
            open_count: Cell<usize>,
            xattr_get_count: Cell<usize>,
        }

        impl Filesystem for CountingFs {
            fn id(&self) -> &FsId { self.inner.id() }
            fn capabilities(&self) -> FsCapabilities { self.inner.capabilities() }
            fn root(&self) -> Handle { self.inner.root() }
            fn lookup<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.lookup(c, d, n)
            }
            fn walk<'a>(&'a self, c: &'a Cred, d: &'a Handle, ns: &'a [String]) -> BoxFuture<'a, Walked> {
                self.inner.walk(c, d, ns)
            }
            fn parent<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
                self.inner.parent(c, h)
            }
            fn metadata<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Metadata> {
                self.inner.metadata(c, h)
            }
            fn setattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, s: &'a SetAttr) -> BoxFuture<'a, Metadata> {
                self.inner.setattr(c, h, s)
            }
            fn read_dir<'a>(&'a self, c: &'a Cred, d: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
                self.inner.read_dir(c, d)
            }
            fn read_link<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, String> {
                self.inner.read_link(c, h)
            }
            fn create<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, o: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
                self.inner.create(c, d, n, m, o)
            }
            fn mkdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
                self.inner.mkdir(c, d, n, m)
            }
            fn mknod<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16, r: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.mknod(c, d, n, m, r)
            }
            fn mksock<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, m: u16) -> BoxFuture<'a, Entry> {
                self.inner.mksock(c, d, n, m)
            }
            fn symlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str, t: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.symlink(c, d, n, t)
            }
            fn link<'a>(&'a self, c: &'a Cred, t: &'a Handle, d: &'a Handle, n: &'a str) -> BoxFuture<'a, Entry> {
                self.inner.link(c, t, d, n)
            }
            fn unlink<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.unlink(c, d, n)
            }
            fn rmdir<'a>(&'a self, c: &'a Cred, d: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.rmdir(c, d, n)
            }
            fn rename<'a>(&'a self, c: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
                self.inner.rename(c, fd, f, td, t, fl)
            }
            fn getxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, Vec<u8>> {
                self.xattr_get_count.set(self.xattr_get_count.get() + 1);
                self.inner.getxattr(c, h, n)
            }
            fn setxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str, v: &'a [u8], f: XattrFlags) -> BoxFuture<'a, ()> {
                self.inner.setxattr(c, h, n, v, f)
            }
            fn listxattr<'a>(&'a self, c: &'a Cred, h: &'a Handle) -> BoxFuture<'a, Vec<String>> {
                self.inner.listxattr(c, h)
            }
            fn removexattr<'a>(&'a self, c: &'a Cred, h: &'a Handle, n: &'a str) -> BoxFuture<'a, ()> {
                self.inner.removexattr(c, h, n)
            }
            fn statfs<'a>(&'a self, c: &'a Cred) -> BoxFuture<'a, abi::fs::StatFs> {
                self.inner.statfs(c)
            }
            fn open<'a>(&'a self, c: &'a Cred, h: &'a Handle, o: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
                self.open_count.set(self.open_count.get() + 1);
                self.inner.open(c, h, o)
            }
            fn open_metadata<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, Metadata> {
                self.inner.open_metadata(o)
            }
            fn read_at<'a>(&'a self, o: &'a OpenRef, b: &'a mut [u8], off: u64) -> BoxFuture<'a, usize> {
                self.inner.read_at(o, b, off)
            }
            fn write_at<'a>(&'a self, o: &'a OpenRef, b: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
                self.inner.write_at(o, b, at)
            }
            fn set_len<'a>(&'a self, o: &'a OpenRef, l: u64) -> BoxFuture<'a, ()> {
                self.inner.set_len(o, l)
            }
            fn sync_all<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
                self.inner.sync_all(o)
            }
            fn release<'a>(&'a self, o: &'a OpenRef) -> BoxFuture<'a, ()> {
                self.inner.release(o)
            }
            fn lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
                self.inner.lock(o, f, k, r)
            }
            fn try_lock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, k: LockKind, r: LockRange) -> BoxFuture<'a, ()> {
                self.inner.try_lock(o, f, k, r)
            }
            fn unlock<'a>(&'a self, o: &'a OpenRef, f: LockFamily, r: LockRange) -> BoxFuture<'a, ()> {
                self.inner.unlock(o, f, r)
            }
            fn test_lock<'a>(&'a self, o: &'a OpenRef, k: LockKind, r: LockRange) -> BoxFuture<'a, Option<Conflict>> {
                self.inner.test_lock(o, k, r)
            }
        }

        now_or_never(async {
            let root = Cred::root();

            // 1. Xattr key+value bytes are eagerly charged against `max_total_bytes` during walk.
            let xfs = CountingFs {
                inner: MemFs::new(FsId("mem-xattr-cap".into()), 1, 0, 0, 0o755, Box::new(|| (0, 0))),
                open_count: Cell::new(0),
                xattr_get_count: Cell::new(0),
            };
            let mut rw = OpenOptions::new();
            rw.read(true).write(true);
            for i in 0..10 {
                let (e, fd) = xfs
                    .create(&root, &xfs.root(), &format!("f{i}"), 0o644, &rw)
                    .await
                    .unwrap();
                xfs.release(&fd).await.unwrap();
                xfs.setxattr(&root, &e.handle, "user.blob", &vec![b'x'; 512], XattrFlags::empty())
                    .await
                    .unwrap();
            }
            let mut tight_opts = CowPackOptions::default();
            tight_opts.limits.max_total_bytes = 1024;
            let mut sink = VecSink::default();
            assert_eq!(
                pack_dir_tree_to_cowpack(&xfs, &root, &xfs.root(), &tight_opts, &mut sink)
                    .await
                    .err(),
                Some(Errno::ENOSPC)
            );
            // Eager enforcement stops reading xattrs as soon as budget is exceeded (well before 10 files).
            assert!(xfs.xattr_get_count.get() <= 3, "got {} getxattr calls", xfs.xattr_get_count.get());

            // 2. Hardlinked regular files are read ONCE, deduplicated in the archive, and pass fsck!
            let hlfs = CountingFs {
                inner: MemFs::new(FsId("mem-hl-pack".into()), 1, 0, 0, 0o755, Box::new(|| (0, 0))),
                open_count: Cell::new(0),
                xattr_get_count: Cell::new(0),
            };
            let sub = hlfs.mkdir(&root, &hlfs.root(), "sub", 0o755).await.unwrap();
            let (orig, fd) = hlfs
                .create(&root, &hlfs.root(), "orig.bin", 0o644, &rw)
                .await
                .unwrap();
            let payload = vec![0xab; 4096];
            hlfs.write_at(&fd, &payload, WriteAt::Offset(0)).await.unwrap();
            hlfs.release(&fd).await.unwrap();
            hlfs.setxattr(&root, &orig.handle, "user.tag", b"shared", XattrFlags::empty())
                .await
                .unwrap();
            hlfs.link(&root, &orig.handle, &hlfs.root(), "alias1.bin")
                .await
                .unwrap();
            hlfs.link(&root, &orig.handle, &sub.handle, "alias2.bin")
                .await
                .unwrap();

            // `max_total_bytes` fits 1 copy (4096 + xattr), NOT 3 copies (12288)!
            let mut hl_opts = CowPackOptions::default();
            hl_opts.limits.max_total_bytes = 5000;
            let mut hl_sink = VecSink::default();
            let res = pack_dir_tree_to_cowpack(&hlfs, &root, &hlfs.root(), &hl_opts, &mut hl_sink)
                .await
                .unwrap();
            assert_eq!(hlfs.open_count.get(), 1, "hardlinked file must only be opened/read once");
            assert_eq!(hlfs.xattr_get_count.get(), 1, "hardlinked file xattrs must only be read once");
            assert_eq!(res.allocated_bytes, 4096);
            // Unique inodes: root (1) + sub (2) + shared file (3) = 3.
            assert_eq!(res.inode_count, 3);

            // Verify archive passes fsck and all 3 paths share one inode with nlink == 3.
            let reader = Rc::new(SliceArchiveReader(Rc::new(hl_sink.0)));
            let report = verify_archive_file(reader.clone(), "hl-pack").await.unwrap();
            assert!(report.ok, "hardlink archive failed fsck: {:?}", report.errors);

            let now = Timespec { sec: 0, nsec: 0 };
            let archive_fs = open_archive_cowfs(
                reader,
                "hl-pack".into(),
                CowFsConfig::local_browser(Rc::new(move || now)),
            )
            .await
            .unwrap();
            let a = archive_fs.lookup(&root, &archive_fs.root(), "orig.bin").await.unwrap();
            let b = archive_fs.lookup(&root, &archive_fs.root(), "alias1.bin").await.unwrap();
            let s = archive_fs.lookup(&root, &archive_fs.root(), "sub").await.unwrap();
            let c = archive_fs.lookup(&root, &s.handle, "alias2.bin").await.unwrap();
            assert_eq!(a.handle.node, b.handle.node);
            assert_eq!(a.handle.node, c.handle.node);
            assert_eq!(a.metadata.nlink, 3);
            assert_eq!(archive_fs.getxattr(&root, &c.handle, "user.tag").await.unwrap(), b"shared");

            // R2-L7: max_inodes counts unique inodes (not directory entries): root + 1 file with
            // 2 hardlink names needs only 2 inodes and MUST succeed with `max_inodes = 2`.
            let hl_tight_fs = MemFs::new(FsId("mem-hl-tight".into()), 1, 0, 0, 0o755, Box::new(|| (0, 0)));
            let (f1, fd1) = hl_tight_fs
                .create(&root, &hl_tight_fs.root(), "a.bin", 0o4755, &rw)
                .await
                .unwrap();
            hl_tight_fs.write_at(&fd1, b"hi", WriteAt::Offset(0)).await.unwrap();
            hl_tight_fs.release(&fd1).await.unwrap();
            hl_tight_fs
                .link(&root, &f1.handle, &hl_tight_fs.root(), "b.bin")
                .await
                .unwrap();
            let mut exact_opts = CowPackOptions::default();
            exact_opts.limits.max_inodes = 2;
            let mut exact_sink = VecSink::default();
            let exact_res = pack_dir_tree_to_cowpack(
                &hl_tight_fs,
                &root,
                &hl_tight_fs.root(),
                &exact_opts,
                &mut exact_sink,
            )
            .await
            .unwrap();
            assert_eq!(exact_res.inode_count, 2);

            // R2-M9: default `CowPackOptions` strips `0o6000` setuid/setgid while preserving `0o1777`.
            let exact_reader = Rc::new(SliceArchiveReader(Rc::new(exact_sink.0)));
            let exact_archive = open_archive_cowfs(
                exact_reader,
                "hl-tight".into(),
                CowFsConfig::local_browser(Rc::new(move || now)),
            )
            .await
            .unwrap();
            let packed_a = exact_archive
                .lookup(&root, &exact_archive.root(), "a.bin")
                .await
                .unwrap();
            assert_eq!(packed_a.metadata.mode & 0o7777, 0o755);

            // Explicit opt-in `allow_setid_bits: true` preserves setuid/setgid when requested.
            let mut setid_opts = exact_opts.clone();
            setid_opts.allow_setid_bits = true;
            let mut setid_sink = VecSink::default();
            pack_dir_tree_to_cowpack(
                &hl_tight_fs,
                &root,
                &hl_tight_fs.root(),
                &setid_opts,
                &mut setid_sink,
            )
            .await
            .unwrap();
            let setid_archive = open_archive_cowfs(
                Rc::new(SliceArchiveReader(Rc::new(setid_sink.0))),
                "hl-setid".into(),
                CowFsConfig::local_browser(Rc::new(move || now)),
            )
            .await
            .unwrap();
            let packed_setid = setid_archive
                .lookup(&root, &setid_archive.root(), "a.bin")
                .await
                .unwrap();
            assert_eq!(packed_setid.metadata.mode & 0o7777, 0o4755);

            // Adding a second distinct file exceeds `max_inodes = 2` -> ENOSPC.
            let (_f2, fd2) = hl_tight_fs
                .create(&root, &hl_tight_fs.root(), "c.bin", 0o644, &rw)
                .await
                .unwrap();
            hl_tight_fs.release(&fd2).await.unwrap();
            let mut over_sink = VecSink::default();
            assert_eq!(
                pack_dir_tree_to_cowpack(
                    &hl_tight_fs,
                    &root,
                    &hl_tight_fs.root(),
                    &exact_opts,
                    &mut over_sink,
                )
                .await
                .err(),
                Some(Errno::ENOSPC)
            );
        })
        .unwrap();
    }

    #[test]
    fn export_encrypted_archive_pack_splits_deduped_cowe_leaf_and_handles_multi_subvol() {
        use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
        use cowtree::{
            LineageKeyring, PackEncryptionCtx, PackWriter, VolumeCryptoContext, VolumeDek,
            VolumeEncryptionMeta, generate_lineage_id, inspect_outer_envelope,
        };
        use std::sync::Arc;

        now_or_never(async {
            let hs = MemoryHeadStore::new();
            let ps = MemoryPackStore::new();
            let vol = VolumeId("vol-dedup-leaf-split".into());
            let now = Timespec {
                sec: 1_700_000_200,
                nsec: 0,
            };

            let lin = generate_lineage_id().unwrap();
            let dek = VolumeDek::generate().unwrap();
            let mut kr = LineageKeyring::new();
            kr.insert(lin, 1, dek.clone()).unwrap();
            let crypto = VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr)).unwrap();
            let pack_ctx = PackEncryptionCtx::new(lin, 1, dek).unwrap();

            // Write ONE encrypted 64 KiB block referenced 300 times in a single COWE v2 leaf.
            // Because COWE v2 deduplicates `outer_blocks` to 1 entry and uses u16 indices inside
            // `enc_payload`, all 300 extent entries fit in one <=16 KiB encrypted leaf, while the
            // plaintext `COWN` representation exceeds `NODE_MAX_BYTES` (>21 KiB) and MUST split.
            let block_pt = vec![0x42u8; BLOCK_SIZE as usize];
            let mut pw = PackWriter::streaming(Some(&pack_ctx)).unwrap();
            let ct_block_digest = pw.push_block(&block_pt).unwrap();
            let built_packs = pw.finish().unwrap();
            assert_eq!(built_packs.len(), 1);
            let built = &built_packs[0];
            let mut meta = ps.write_pack(&built.pack_id, &built.bytes).await.unwrap();
            meta.created_at = now;
            hs.stage_objects(&[], &[meta], &built.locations, now)
                .await
                .unwrap();

            let extent_count: u64 = 300;
            let file_size = extent_count * u64::from(BLOCK_SIZE);
            let file_ino = ROOT_INO + 1;
            let mut entries = vec![
                LeafEntry {
                    key: TreeKey::inode_item(ROOT_INO),
                    value: InodeItem {
                        file_type: FileType::Dir,
                        mode: 0o755,
                        nlink: 2,
                        uid: 0,
                        gid: 0,
                        size: 0,
                        generation: 1,
                        atime: now,
                        mtime: now,
                        ctime: now,
                        rdev: None,
                        symlink_target: None,
                        next_dir_index: 2,
                        acl_present: false,
                        default_acl_present: false,
                    }
                    .encode(),
                },
                LeafEntry {
                    key: TreeKey::dir_item(ROOT_INO, "repeated.bin"),
                    value: DirItemValue {
                        child_ino: file_ino,
                        child_gen: 1,
                        file_type: FileType::File,
                        dir_index: 1,
                    }
                    .encode(),
                },
                LeafEntry {
                    key: TreeKey::dir_index(ROOT_INO, 1),
                    value: DirIndexValue {
                        child_ino: file_ino,
                        child_gen: 1,
                        file_type: FileType::File,
                        name: "repeated.bin".into(),
                    }
                    .encode(),
                },
                LeafEntry {
                    key: TreeKey::inode_item(file_ino),
                    value: InodeItem {
                        file_type: FileType::File,
                        mode: 0o644,
                        nlink: 1,
                        uid: 0,
                        gid: 0,
                        size: file_size,
                        generation: 1,
                        atime: now,
                        mtime: now,
                        ctime: now,
                        rdev: None,
                        symlink_target: None,
                        next_dir_index: 1,
                        acl_present: false,
                        default_acl_present: false,
                    }
                    .encode(),
                },
                LeafEntry {
                    key: TreeKey::inode_ref(file_ino, ROOT_INO, "repeated.bin"),
                    value: Vec::new(),
                },
            ];
            for i in 0..extent_count {
                entries.push(LeafEntry {
                    key: TreeKey::extent_data(file_ino, i * u64::from(BLOCK_SIZE)),
                    value: ExtentDataValue::Extent {
                        len: BLOCK_SIZE,
                        digest: ct_block_digest,
                        block_offset: 0,
                    }
                    .encode()
                    .unwrap(),
                });
            }
            entries.sort_by(|a, b| a.key.cmp(&b.key));
            let single_leaf = Node::Leaf { entries };
            assert!(
                single_leaf.encoded_size() > NODE_MAX_BYTES,
                "fixture must exceed plaintext NODE_MAX_BYTES to exercise overflow split"
            );
            let (enc_leaf_digest, enc_leaf_bytes) = crypto.encode_node(&single_leaf).unwrap();
            assert!(enc_leaf_bytes.len() <= NODE_MAX_BYTES);
            assert_eq!(inspect_outer_envelope(&enc_leaf_bytes).unwrap().node_level, 0);

            let mut subvols = BTreeMap::new();
            subvols.insert(DEFAULT_SUBVOL.to_string(), enc_leaf_digest);
            subvols.insert("@mirror".to_string(), enc_leaf_digest);
            let mut subvol_levels = BTreeMap::new();
            subvol_levels.insert(DEFAULT_SUBVOL.to_string(), 0u8);
            subvol_levels.insert("@mirror".to_string(), 0u8);
            let root_obj = RootObject {
                format_version: COWFS_FORMAT_VERSION,
                features: ROOT_FEATURE_ACCOUNTING,
                volume_uuid: vol.0.clone(),
                subvols,
                next_ino: file_ino + 1,
                generation: 1,
                parent_root: None,
                allocated_bytes: file_size,
                inode_count: 2,
                subvol_catalog: None,
            };
            let (enc_root_digest, enc_root_bytes) = crypto
                .encode_root_with_levels(&root_obj, &subvol_levels)
                .unwrap();
            let head = VolumeHead {
                format_version: COWFS_FORMAT_VERSION,
                volume: vol.clone(),
                incarnation: 1,
                fence: 1,
                epoch: 0,
                root: enc_root_digest,
                parent_volume: None,
                ephemeral_if_unmodified: false,
                modified: false,
                updated_at: now,
                encryption: Some(VolumeEncryptionMeta::encrypted(lin, 1).unwrap()),
            };
            hs.create_volume(
                &head,
                &[
                    (enc_leaf_digest, enc_leaf_bytes),
                    (enc_root_digest, enc_root_bytes),
                ],
            )
            .await
            .unwrap();

            let mut sink = VecSink::default();
            let resp = export_archive_pack_with_crypto(
                &hs,
                &ps,
                &vol,
                "@",
                enc_root_digest,
                Some(&crypto),
                &mut sink,
            )
            .await
            .unwrap();
            assert_eq!(resp.root, digest_to_hex(&enc_root_digest));
            assert_eq!(resp.blocks_sent, 1, "deduped block emitted once");
            assert!(
                resp.nodes_sent >= 4,
                "split leaf must emit >=2 leaves + internal root + RootObject, got {}",
                resp.nodes_sent
            );

            let reader = Rc::new(SliceArchiveReader(Rc::new(sink.0)));
            let report = verify_archive_file(Rc::clone(&reader), "dedup-split")
                .await
                .unwrap();
            assert!(
                report.ok && report.errors.is_empty(),
                "split archive failed verify_archive_file: {:?}",
                report.errors
            );
            let archive_fs = open_archive_cowfs(
                reader,
                "dedup-split".into(),
                CowFsConfig::local_browser(Rc::new(move || now)),
            )
            .await
            .unwrap();
            let root_cred = Cred::root();
            let fe = archive_fs
                .lookup(&root_cred, &archive_fs.root(), "repeated.bin")
                .await
                .unwrap();
            assert_eq!(fe.metadata.size, file_size);
            let mut ropts = OpenOptions::new();
            ropts.read(true);
            let fh = archive_fs.open(&root_cred, &fe.handle, &ropts).await.unwrap();
            let mut tail_buf = vec![0u8; 4096];
            let tail_off = file_size - 4096;
            let n = archive_fs.read_at(&fh, &mut tail_buf, tail_off).await.unwrap();
            assert_eq!(n, 4096);
            assert_eq!(tail_buf, vec![0x42u8; 4096]);
            archive_fs.release(&fh).await.unwrap();
        })
        .unwrap();
    }
}
