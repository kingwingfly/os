//! Crash-safe read-write block-backed [`HeadStore`] and [`PackStore`] (`OSCOWB1\0`).
//!
//! Designed to run over any sector-aligned (`512` B or `4096` B) random-access block device or
//! file image — in particular `dm-crypt` 512-bit `aes-xts-plain64` mappings
//! ([`DmCryptBlockBacking`]) for portable per-user `systemd-homed` `.home` containers — on both
//! native hosts and `wasm32-unknown-unknown`.
//!
//! ## On-disk layout (all integers big-endian)
//! ```text
//! [0..4096]       Superblock slot 0 (4 KiB, SHA-384 over [0..4048])
//! [4096..8192]    Superblock slot 1 (4 KiB, SHA-384 over [0..4048])
//! [8192..total]   Append-only sector-aligned content-addressed record arena:
//!                   magic[4] ("OWBR") | kind[1] (1=Node, 2=Pack, 3=Index) | flags[3] (0)
//!                   | digest[48] | len[8] | payload[len] | sha384(payload)[48]
//! ```
//!
//! Every commit writes new records starting at a sector-aligned `log_tail`, executes an explicit
//! [`BlockBacking::flush`] durability barrier, writes the **alternating** inactive 4 KiB
//! superblock with `seqno + 1`, and executes a second [`BlockBacking::flush`]. A power cut at any
//! point leaves at least one intact checksum-verified superblock pointing solely at already
//! flushed records.

use abi::Errno;
use abi::fs::Timespec;
use cowtree::pack::{
    PACK_FOOTER_BYTES, PACK_TRAILER_HEADER_BYTES, decode_pack_footer, decode_pack_trailer,
    decode_pack_trailer_bytes,
};
use cowtree::{
    BlockLoc, COWFS_FORMAT_VERSION, CasDigest, CommitRequest, Digest, ForkRequest, GcLockGuard,
    GcRoot, HeadStore, NODE_MAX_BYTES, PACK_MAX_BYTES, PackId, PackMeta, PackStore, PackTrailer,
    ReceiveCommitRequest, RoPinGuard, SnapshotRecord, VolumeHead, VolumeId, WriterLease,
    WriterLockGuard, WriterMode, digest_from_hex, digest_to_hex, sha384,
};
use std::cell::{Ref, RefCell, RefMut};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::poll_fn;
use std::io::{Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use vfs::drivers::dmcrypt::DmCryptDevice;
use vfs::{BoxFuture, Result};

/// Superblock magic (`"OSCOWB1\0"`).
pub const BLOCK_STORE_MAGIC: [u8; 8] = *b"OSCOWB1\0";
/// On-disk block store format version (`1`).
pub const BLOCK_STORE_VERSION: u32 = 1;
/// Size of each alternating superblock slot (`4 KiB`).
pub const SUPERBLOCK_SIZE: usize = 4096;
/// Byte offset of superblock slot `0`.
pub const SUPERBLOCK_SLOT_0_OFFSET: u64 = 0;
/// Byte offset of superblock slot `1`.
pub const SUPERBLOCK_SLOT_1_OFFSET: u64 = SUPERBLOCK_SIZE as u64;
/// Byte offset where the append-only content-addressed record arena begins (`8 KiB`).
pub const ARENA_START_OFFSET: u64 = (SUPERBLOCK_SIZE * 2) as u64;
/// Minimum supported backing capacity (`12 KiB`: two 4 KiB superblocks + 4 KiB arena).
pub const BLOCK_STORE_MIN_BYTES: u64 = ARENA_START_OFFSET + 4096;
/// Default sector alignment (`4096` bytes).
pub const BLOCK_STORE_DEFAULT_SECTOR_SIZE: u32 = 4096;

/// Arena record magic (`"OWBR"`).
pub const RECORD_MAGIC: [u8; 4] = *b"OWBR";
/// Arena record kind: CoW B+tree node or `RootObject`.
pub const RECORD_KIND_NODE: u8 = 1;
/// Arena record kind: immutable `COWP` v2 data pack.
pub const RECORD_KIND_PACK: u8 = 2;
/// Arena record kind: serialized block-store metadata index.
pub const RECORD_KIND_INDEX: u8 = 3;
/// Fixed arena record header length: `magic(4) + kind(1) + flags(3) + digest(48) + len(8) = 64`.
pub const RECORD_HEADER_BYTES: usize = 64;
/// Fixed arena record trailer length: `sha384(payload)(48)`.
pub const RECORD_TRAILER_BYTES: usize = 48;
/// Total per-record framing overhead (`112` bytes).
pub const RECORD_OVERHEAD_BYTES: usize = RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES;
/// Maximum serialized index payload length (`8 MiB`, OOM guard on untrusted images).
pub const MAX_INDEX_BYTES: usize = 8 * 1024 * 1024;

const SUPERBLOCK_FIXED_HEADER_BYTES: usize = 112;
const SUPERBLOCK_CSUM_OFFSET: usize = SUPERBLOCK_SIZE - CasDigest::LEN;
const MAX_VOLUME_ID_BYTES: usize = 255;
const MAX_SNAPSHOT_NAME_BYTES: usize = 255;
const MAX_RECEIPTS: usize = 64;
const INDEX_MAGIC: [u8; 4] = *b"OWBI";
const INDEX_VERSION: u32 = 1;
const IO_CHUNK_BYTES: usize = 256 * 1024;

/// Sector-aligned random-access block backing trait (`512` B or `4096` B sectors).
///
/// [`BlockStore`] guarantees that every [`Self::read_at`] and [`Self::write_at`] call issued to
/// the backing uses both a sector-aligned `offset` and a sector-aligned slice length.
pub trait BlockBacking {
    /// Total logical byte capacity of the device/image (must be sector-aligned).
    fn byte_len(&self) -> u64;

    /// Sector alignment in bytes (`512` or `4096`; defaults to `4096`).
    fn sector_size(&self) -> u32 {
        BLOCK_STORE_DEFAULT_SECTOR_SIZE
    }

    /// Returns `true` when the underlying device/image is opened read-only.
    fn is_read_only(&self) -> bool {
        false
    }

    /// Read bytes starting at sector-aligned `offset` into sector-aligned `dst`.
    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize>;

    /// Write bytes from sector-aligned `src` starting at sector-aligned `offset`.
    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize>;

    /// Flush all prior writes durably to stable storage.
    fn flush(&self) -> BoxFuture<'_, ()>;
}

/// [`BlockBacking`] adapter over a kernel [`DmCryptDevice`] (512-bit AES-256-XTS).
#[derive(Clone)]
pub struct DmCryptBlockBacking(pub Arc<DmCryptDevice>);

impl BlockBacking for DmCryptBlockBacking {
    fn byte_len(&self) -> u64 {
        self.0.data_size()
    }

    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }

    fn is_read_only(&self) -> bool {
        self.0.read_only()
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move { self.0.read_at(offset, dst).await })
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move { self.0.write_at(offset, src).await })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.0.sync_all().await })
    }
}

/// Synchronous `Read + Write + Seek` adapter implementing [`BlockBacking`].
pub struct SyncBlockBacking<T> {
    inner: RefCell<T>,
    byte_len: std::cell::Cell<u64>,
    sector_size: u32,
    read_only: bool,
}

impl<T: Read + Write + Seek> SyncBlockBacking<T> {
    /// Wrap a synchronous random-access stream with fixed `byte_len` and `sector_size` (`512` or `4096`).
    pub fn new(inner: T, byte_len: u64, sector_size: u32, read_only: bool) -> Result<Self> {
        validate_geometry(byte_len, sector_size)?;
        Ok(Self {
            inner: RefCell::new(inner),
            byte_len: std::cell::Cell::new(byte_len),
            sector_size,
            read_only,
        })
    }

    /// Update the advertised backing capacity after growing the underlying stream/file.
    /// Rejects shrinking, unaligned sizes, or read-only mode.
    pub fn grow_len(&self, new_byte_len: u64) -> Result<()> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        if new_byte_len < self.byte_len.get() {
            return Err(Errno::EINVAL);
        }
        validate_geometry(new_byte_len, self.sector_size)?;
        self.byte_len.set(new_byte_len);
        Ok(())
    }

    /// Consume the adapter and return the wrapped stream.
    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: Read + Write + Seek> BlockBacking for SyncBlockBacking<T> {
    fn byte_len(&self) -> u64 {
        self.byte_len.get()
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let byte_len = self.byte_len.get();
            check_sector_io(offset, dst.len(), byte_len, self.sector_size)?;
            if dst.is_empty() || offset >= byte_len {
                return Ok(0);
            }
            let want = dst
                .len()
                .min(usize::try_from(byte_len - offset).unwrap_or(usize::MAX));
            let mut inner = self.inner.borrow_mut();
            inner.seek(SeekFrom::Start(offset)).map_err(|_| Errno::EIO)?;
            let mut done = 0usize;
            while done < want {
                match inner.read(&mut dst[done..want]) {
                    Ok(0) => return Err(Errno::EIO),
                    Ok(n) => done += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(Errno::EIO),
                }
            }
            Ok(done)
        })
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            let byte_len = self.byte_len.get();
            check_sector_io(offset, src.len(), byte_len, self.sector_size)?;
            if src.is_empty() {
                return Ok(0);
            }
            if offset >= byte_len
                || offset
                    .checked_add(src.len() as u64)
                    .is_none_or(|end| end > byte_len)
            {
                return Err(Errno::ENOSPC);
            }
            let mut inner = self.inner.borrow_mut();
            inner.seek(SeekFrom::Start(offset)).map_err(|_| Errno::EIO)?;
            let mut done = 0usize;
            while done < src.len() {
                match inner.write(&src[done..]) {
                    Ok(0) => return Err(Errno::EIO),
                    Ok(n) => done += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(Errno::EIO),
                }
            }
            Ok(done)
        })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.read_only {
                return Ok(());
            }
            self.inner.borrow_mut().flush().map_err(|_| Errno::EIO)
        })
    }
}

/// In-memory sector-aligned [`BlockBacking`] buffer (strictly verifies alignment on every call).
pub struct MemBlockBacking {
    data: RefCell<Vec<u8>>,
    sector_size: u32,
    read_only: std::cell::Cell<bool>,
    flush_count: std::cell::Cell<u64>,
}

impl MemBlockBacking {
    /// Allocate a zero-filled in-memory block image of `size_bytes` with `sector_size` (`512` or `4096`).
    pub fn new(size_bytes: usize, sector_size: u32) -> Result<Self> {
        validate_geometry(size_bytes as u64, sector_size)?;
        Ok(Self {
            data: RefCell::new(vec![0u8; size_bytes]),
            sector_size,
            read_only: std::cell::Cell::new(false),
            flush_count: std::cell::Cell::new(0),
        })
    }

    /// Wrap an existing byte vector as a block image.
    pub fn from_vec(bytes: Vec<u8>, sector_size: u32) -> Result<Self> {
        validate_geometry(bytes.len() as u64, sector_size)?;
        Ok(Self {
            data: RefCell::new(bytes),
            sector_size,
            read_only: std::cell::Cell::new(false),
            flush_count: std::cell::Cell::new(0),
        })
    }

    /// Toggle read-only mode (useful for remounting images RO).
    pub fn set_read_only(&self, ro: bool) {
        self.read_only.set(ro);
    }

    /// Grow the in-memory block buffer to `new_size_bytes` (zero-filled), rejecting shrink,
    /// unaligned sizes, or read-only mode.
    pub fn grow(&self, new_size_bytes: usize) -> Result<()> {
        if self.read_only.get() {
            return Err(Errno::EROFS);
        }
        let mut data = self.data.borrow_mut();
        if new_size_bytes < data.len() {
            return Err(Errno::EINVAL);
        }
        validate_geometry(new_size_bytes as u64, self.sector_size)?;
        data.resize(new_size_bytes, 0);
        Ok(())
    }

    /// Number of [`BlockBacking::flush`] barriers completed so far.
    pub fn flush_count(&self) -> u64 {
        self.flush_count.get()
    }

    /// Borrow the raw backing bytes immutably.
    pub fn borrow_bytes(&self) -> Ref<'_, [u8]> {
        Ref::map(self.data.borrow(), Vec::as_slice)
    }

    /// Borrow the raw backing bytes mutably.
    pub fn borrow_bytes_mut(&self) -> RefMut<'_, [u8]> {
        RefMut::map(self.data.borrow_mut(), Vec::as_mut_slice)
    }

    /// Consume and return the underlying byte buffer.
    pub fn into_bytes(self) -> Vec<u8> {
        self.data.into_inner()
    }
}

impl BlockBacking for MemBlockBacking {
    fn byte_len(&self) -> u64 {
        self.data.borrow().len() as u64
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only.get()
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let data = self.data.borrow();
            let total = data.len() as u64;
            check_sector_io(offset, dst.len(), total, self.sector_size)?;
            if dst.is_empty() || offset >= total {
                return Ok(0);
            }
            let start = usize::try_from(offset).map_err(|_| Errno::EIO)?;
            let take = dst.len().min(data.len() - start);
            dst[..take].copy_from_slice(&data[start..start + take]);
            Ok(take)
        })
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.read_only.get() {
                return Err(Errno::EROFS);
            }
            let mut data = self.data.borrow_mut();
            let total = data.len() as u64;
            check_sector_io(offset, src.len(), total, self.sector_size)?;
            if src.is_empty() {
                return Ok(0);
            }
            let start = usize::try_from(offset).map_err(|_| Errno::EIO)?;
            let end = start.checked_add(src.len()).ok_or(Errno::ENOSPC)?;
            if end > data.len() {
                return Err(Errno::ENOSPC);
            }
            data[start..end].copy_from_slice(src);
            Ok(src.len())
        })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.flush_count.set(self.flush_count.get().saturating_add(1));
            Ok(())
        })
    }
}

fn validate_geometry(total_bytes: u64, sector_size: u32) -> Result<()> {
    if !matches!(sector_size, 512 | 4096) {
        return Err(Errno::EINVAL);
    }
    if total_bytes < BLOCK_STORE_MIN_BYTES {
        return Err(Errno::ENOSPC);
    }
    if !total_bytes.is_multiple_of(u64::from(sector_size)) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn validate_volume_id(volume_id: &VolumeId) -> Result<()> {
    if volume_id.0.is_empty()
        || volume_id.0.len() > MAX_VOLUME_ID_BYTES
        || volume_id.0.as_bytes().contains(&0)
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_SNAPSHOT_NAME_BYTES || name.contains(['/', '\0']) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn check_sector_io(offset: u64, len: usize, total_bytes: u64, sector_size: u32) -> Result<()> {
    let sec = u64::from(sector_size);
    if !offset.is_multiple_of(sec) || !(len as u64).is_multiple_of(sec) {
        return Err(Errno::EINVAL);
    }
    if offset > total_bytes {
        return Err(Errno::EIO);
    }
    Ok(())
}

fn round_up_u64(val: u64, align: u64) -> Result<u64> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem).ok_or(Errno::ENOSPC)
    }
}

fn round_up_usize(val: usize, align: usize) -> Result<usize> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem).ok_or(Errno::ENOSPC)
    }
}

#[derive(Clone, Debug)]
struct Superblock {
    sector_size: u32,
    seqno: u64,
    total_bytes: u64,
    log_tail: u64,
    index_offset: u64,
    index_len: u64,
    index_digest: Digest,
    format_version: u32,
    volume_id: VolumeId,
    head: Option<VolumeHead>,
}

enum DecodedSuperblock {
    Supported(Box<Superblock>),
    /// Checksum-valid superblock carrying an unsupported `BLOCK_STORE_VERSION`,
    /// along with its `version` and `seqno` bytes (`8..12`, `16..24`).
    UnsupportedVersion { version: u32, seqno: u64 },
}

impl Superblock {
    fn encode(&self) -> Result<[u8; SUPERBLOCK_SIZE]> {
        validate_geometry(self.total_bytes, self.sector_size)?;
        validate_volume_id(&self.volume_id)?;
        if self.seqno == 0
            || self.log_tail < ARENA_START_OFFSET
            || self.log_tail > self.total_bytes
            || !self.log_tail.is_multiple_of(u64::from(self.sector_size))
        {
            return Err(Errno::EIO);
        }
        let vol_bytes = self.volume_id.0.as_bytes();
        let head_bytes = match &self.head {
            Some(h) => serde_json::to_vec(h).map_err(|_| Errno::EINVAL)?,
            None => Vec::new(),
        };
        let payload_end = SUPERBLOCK_FIXED_HEADER_BYTES
            .checked_add(vol_bytes.len())
            .and_then(|n| n.checked_add(head_bytes.len()))
            .ok_or(Errno::ENOSPC)?;
        if payload_end > SUPERBLOCK_CSUM_OFFSET {
            return Err(Errno::ENOSPC);
        }

        let mut buf = [0u8; SUPERBLOCK_SIZE];
        buf[0..8].copy_from_slice(&BLOCK_STORE_MAGIC);
        buf[8..12].copy_from_slice(&BLOCK_STORE_VERSION.to_be_bytes());
        buf[12..16].copy_from_slice(&self.sector_size.to_be_bytes());
        buf[16..24].copy_from_slice(&self.seqno.to_be_bytes());
        buf[24..32].copy_from_slice(&self.total_bytes.to_be_bytes());
        buf[32..40].copy_from_slice(&self.log_tail.to_be_bytes());
        buf[40..48].copy_from_slice(&self.index_offset.to_be_bytes());
        buf[48..56].copy_from_slice(&self.index_len.to_be_bytes());
        buf[56..104].copy_from_slice(self.index_digest.as_slice());
        buf[104..108].copy_from_slice(&self.format_version.to_be_bytes());
        buf[108..110].copy_from_slice(&(vol_bytes.len() as u16).to_be_bytes());
        buf[110..112].copy_from_slice(&(head_bytes.len() as u16).to_be_bytes());
        buf[112..112 + vol_bytes.len()].copy_from_slice(vol_bytes);
        buf[112 + vol_bytes.len()..payload_end].copy_from_slice(&head_bytes);

        let csum = sha384(&buf[..SUPERBLOCK_CSUM_OFFSET]);
        buf[SUPERBLOCK_CSUM_OFFSET..].copy_from_slice(csum.as_slice());
        Ok(buf)
    }

    fn decode_slot(
        buf: &[u8; SUPERBLOCK_SIZE],
        backing_len: u64,
        backing_sector_size: u32,
    ) -> Result<DecodedSuperblock> {
        if buf[0..8] != BLOCK_STORE_MAGIC {
            return Err(Errno::EIO);
        }
        let expected_csum =
            CasDigest::from_slice(&buf[SUPERBLOCK_CSUM_OFFSET..]).map_err(|_| Errno::EIO)?;
        if sha384(&buf[..SUPERBLOCK_CSUM_OFFSET]) != expected_csum {
            return Err(Errno::EIO);
        }
        let version = u32::from_be_bytes(buf[8..12].try_into().map_err(|_| Errno::EIO)?);
        let seqno = u64::from_be_bytes(buf[16..24].try_into().map_err(|_| Errno::EIO)?);
        if version != BLOCK_STORE_VERSION {
            return Ok(DecodedSuperblock::UnsupportedVersion { version, seqno });
        }
        let sector_size = u32::from_be_bytes(buf[12..16].try_into().map_err(|_| Errno::EIO)?);
        if !matches!(sector_size, 512 | 4096) || sector_size != backing_sector_size {
            return Err(Errno::EIO);
        }
        if seqno == 0 {
            return Err(Errno::EIO);
        }
        let total_bytes = u64::from_be_bytes(buf[24..32].try_into().map_err(|_| Errno::EIO)?);
        if total_bytes < BLOCK_STORE_MIN_BYTES
            || total_bytes > backing_len
            || !total_bytes.is_multiple_of(u64::from(sector_size))
        {
            return Err(Errno::EIO);
        }
        let log_tail = u64::from_be_bytes(buf[32..40].try_into().map_err(|_| Errno::EIO)?);
        if log_tail < ARENA_START_OFFSET
            || log_tail > total_bytes
            || !log_tail.is_multiple_of(u64::from(sector_size))
        {
            return Err(Errno::EIO);
        }
        let index_offset = u64::from_be_bytes(buf[40..48].try_into().map_err(|_| Errno::EIO)?);
        let index_len = u64::from_be_bytes(buf[48..56].try_into().map_err(|_| Errno::EIO)?);
        let index_digest = CasDigest::from_slice(&buf[56..104]).map_err(|_| Errno::EIO)?;
        if index_len == 0 {
            if index_offset != 0 || index_digest != CasDigest::ZERO {
                return Err(Errno::EIO);
            }
        } else {
            if index_len > MAX_INDEX_BYTES as u64 || index_offset < ARENA_START_OFFSET {
                return Err(Errno::EIO);
            }
            let rec_end = index_offset
                .checked_add(RECORD_OVERHEAD_BYTES as u64)
                .and_then(|n| n.checked_add(index_len))
                .ok_or(Errno::EIO)?;
            if rec_end > log_tail {
                return Err(Errno::EIO);
            }
        }
        let format_version = u32::from_be_bytes(buf[104..108].try_into().map_err(|_| Errno::EIO)?);
        let vol_len = u16::from_be_bytes(buf[108..110].try_into().map_err(|_| Errno::EIO)?) as usize;
        let head_len =
            u16::from_be_bytes(buf[110..112].try_into().map_err(|_| Errno::EIO)?) as usize;
        if vol_len == 0 || vol_len > MAX_VOLUME_ID_BYTES {
            return Err(Errno::EIO);
        }
        let payload_end = SUPERBLOCK_FIXED_HEADER_BYTES
            .checked_add(vol_len)
            .and_then(|n| n.checked_add(head_len))
            .ok_or(Errno::EIO)?;
        if payload_end > SUPERBLOCK_CSUM_OFFSET {
            return Err(Errno::EIO);
        }
        if buf[payload_end..SUPERBLOCK_CSUM_OFFSET]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(Errno::EIO);
        }
        let vol_str = std::str::from_utf8(&buf[112..112 + vol_len])
            .map_err(|_| Errno::EIO)?
            .to_string();
        let volume_id = VolumeId(vol_str);
        validate_volume_id(&volume_id).map_err(|_| Errno::EIO)?;

        let head = if head_len == 0 {
            None
        } else {
            let h: VolumeHead = serde_json::from_slice(&buf[112 + vol_len..payload_end])
                .map_err(|_| Errno::EIO)?;
            if h.volume != volume_id {
                return Err(Errno::EIO);
            }
            Some(h)
        };

        Ok(DecodedSuperblock::Supported(Box::new(Self {
            sector_size,
            seqno,
            total_bytes,
            log_tail,
            index_offset,
            index_len,
            index_digest,
            format_version,
            volume_id,
            head,
        })))
    }
}

#[derive(Clone, Copy, Debug)]
struct NodeLoc {
    offset: u64,
    len: u32,
}

#[derive(Clone, Copy, Debug)]
struct PackLoc {
    offset: u64,
    size: u32,
    entry_count: u32,
    created_at: Timespec,
}

#[derive(Clone, Debug)]
struct ReceiptEntry {
    op_id: [u8; 16],
    root: Digest,
    head: VolumeHead,
}

#[derive(Clone, Debug, Default)]
struct BlockStoreIndex {
    nodes: BTreeMap<Digest, NodeLoc>,
    packs: BTreeMap<Digest, PackLoc>,
    blocks: BTreeMap<Digest, BlockLoc>,
    snapshots: BTreeMap<String, SnapshotRecord>,
    receipts: Vec<ReceiptEntry>,
}

impl BlockStoreIndex {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            28 + self.nodes.len() * 60 + self.packs.len() * 76 + self.blocks.len() * 110,
        );
        out.extend_from_slice(&INDEX_MAGIC);
        out.extend_from_slice(&INDEX_VERSION.to_be_bytes());
        let nc = u32::try_from(self.nodes.len()).map_err(|_| Errno::ENOSPC)?;
        let pc = u32::try_from(self.packs.len()).map_err(|_| Errno::ENOSPC)?;
        let bc = u32::try_from(self.blocks.len()).map_err(|_| Errno::ENOSPC)?;
        let sc = u32::try_from(self.snapshots.len()).map_err(|_| Errno::ENOSPC)?;
        let rc = u32::try_from(self.receipts.len()).map_err(|_| Errno::ENOSPC)?;
        out.extend_from_slice(&nc.to_be_bytes());
        out.extend_from_slice(&pc.to_be_bytes());
        out.extend_from_slice(&bc.to_be_bytes());
        out.extend_from_slice(&sc.to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());

        for (dig, loc) in &self.nodes {
            out.extend_from_slice(dig.as_slice());
            out.extend_from_slice(&loc.offset.to_be_bytes());
            out.extend_from_slice(&loc.len.to_be_bytes());
        }
        for (dig, loc) in &self.packs {
            out.extend_from_slice(dig.as_slice());
            out.extend_from_slice(&loc.offset.to_be_bytes());
            out.extend_from_slice(&loc.size.to_be_bytes());
            out.extend_from_slice(&loc.entry_count.to_be_bytes());
            out.extend_from_slice(&loc.created_at.sec.to_be_bytes());
            out.extend_from_slice(&loc.created_at.nsec.to_be_bytes());
        }
        for (dig, loc) in &self.blocks {
            let p_dig = digest_from_hex(&loc.pack_id.0)?;
            out.extend_from_slice(dig.as_slice());
            out.extend_from_slice(p_dig.as_slice());
            out.extend_from_slice(&loc.offset.to_be_bytes());
            out.extend_from_slice(&loc.len.to_be_bytes());
            out.extend_from_slice(&loc.raw_len.to_be_bytes());
            out.extend_from_slice(&loc.flags.to_be_bytes());
        }
        for (name, snap) in &self.snapshots {
            let nb = name.as_bytes();
            let nlen = u16::try_from(nb.len()).map_err(|_| Errno::EINVAL)?;
            out.extend_from_slice(&nlen.to_be_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(snap.root.as_slice());
            out.extend_from_slice(&snap.epoch.to_be_bytes());
            out.extend_from_slice(&snap.created_at.sec.to_be_bytes());
            out.extend_from_slice(&snap.created_at.nsec.to_be_bytes());
        }
        for rec in &self.receipts {
            let hb = serde_json::to_vec(&rec.head).map_err(|_| Errno::EIO)?;
            let hlen = u16::try_from(hb.len()).map_err(|_| Errno::EIO)?;
            out.extend_from_slice(&rec.op_id);
            out.extend_from_slice(rec.root.as_slice());
            out.extend_from_slice(&hlen.to_be_bytes());
            out.extend_from_slice(&hb);
        }
        if out.len() > MAX_INDEX_BYTES {
            return Err(Errno::ENOSPC);
        }
        Ok(out)
    }

    fn decode(bytes: &[u8], volume_id: &VolumeId, log_tail: u64) -> Result<Self> {
        if bytes.len() > MAX_INDEX_BYTES {
            return Err(Errno::EIO);
        }
        let mut c = 0usize;
        if read_slice(bytes, &mut c, 4)? != INDEX_MAGIC {
            return Err(Errno::EIO);
        }
        if read_u32(bytes, &mut c)? != INDEX_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let nc = read_u32(bytes, &mut c)? as usize;
        let pc = read_u32(bytes, &mut c)? as usize;
        let bc = read_u32(bytes, &mut c)? as usize;
        let sc = read_u32(bytes, &mut c)? as usize;
        let rc = read_u32(bytes, &mut c)? as usize;
        if rc > MAX_RECEIPTS {
            return Err(Errno::EIO);
        }
        // Pre-validate minimum byte bounds before allocating collections.
        let min_bytes = nc
            .checked_mul(60)
            .and_then(|n| n.checked_add(pc.checked_mul(76)?))
            .and_then(|n| n.checked_add(bc.checked_mul(110)?))
            .and_then(|n| n.checked_add(sc.checked_mul(70)?))
            .and_then(|n| n.checked_add(rc.checked_mul(66)?))
            .ok_or(Errno::EIO)?;
        if bytes.len().saturating_sub(c) < min_bytes {
            return Err(Errno::EIO);
        }

        let mut nodes = BTreeMap::new();
        for _ in 0..nc {
            let dig = read_digest(bytes, &mut c)?;
            let offset = read_u64(bytes, &mut c)?;
            let len = read_u32(bytes, &mut c)?;
            if (len as usize) > NODE_MAX_BYTES {
                return Err(Errno::EIO);
            }
            check_record_bounds(offset, u64::from(len), log_tail)?;
            if nodes.insert(dig, NodeLoc { offset, len }).is_some() {
                return Err(Errno::EIO);
            }
        }
        let mut packs = BTreeMap::new();
        for _ in 0..pc {
            let dig = read_digest(bytes, &mut c)?;
            let offset = read_u64(bytes, &mut c)?;
            let size = read_u32(bytes, &mut c)?;
            let entry_count = read_u32(bytes, &mut c)?;
            let created_at = Timespec {
                sec: read_u64(bytes, &mut c)?,
                nsec: read_u32(bytes, &mut c)?,
            };
            if (size as usize) > PACK_MAX_BYTES {
                return Err(Errno::EIO);
            }
            check_record_bounds(offset, u64::from(size), log_tail)?;
            if packs
                .insert(
                    dig,
                    PackLoc {
                        offset,
                        size,
                        entry_count,
                        created_at,
                    },
                )
                .is_some()
            {
                return Err(Errno::EIO);
            }
        }
        let mut blocks = BTreeMap::new();
        for _ in 0..bc {
            let dig = read_digest(bytes, &mut c)?;
            let p_dig = read_digest(bytes, &mut c)?;
            let offset = read_u32(bytes, &mut c)?;
            let len = read_u32(bytes, &mut c)?;
            let raw_len = read_u32(bytes, &mut c)?;
            let flags = read_u16(bytes, &mut c)?;
            let loc = BlockLoc {
                pack_id: PackId(digest_to_hex(&p_dig)),
                offset,
                len,
                raw_len,
                flags,
            };
            loc.validate()?;
            if blocks.insert(dig, loc).is_some() {
                return Err(Errno::EIO);
            }
        }
        let mut snapshots = BTreeMap::new();
        for _ in 0..sc {
            let nlen = read_u16(bytes, &mut c)? as usize;
            let name = std::str::from_utf8(read_slice(bytes, &mut c, nlen)?)
                .map_err(|_| Errno::EIO)?
                .to_string();
            validate_snapshot_name(&name).map_err(|_| Errno::EIO)?;
            let root = read_digest(bytes, &mut c)?;
            let epoch = read_u64(bytes, &mut c)?;
            let created_at = Timespec {
                sec: read_u64(bytes, &mut c)?,
                nsec: read_u32(bytes, &mut c)?,
            };
            let rec = SnapshotRecord {
                volume: volume_id.clone(),
                name: name.clone(),
                root,
                epoch,
                created_at,
            };
            if snapshots.insert(name, rec).is_some() {
                return Err(Errno::EIO);
            }
        }
        let mut receipts = Vec::with_capacity(rc);
        for _ in 0..rc {
            let op_id: [u8; 16] = read_slice(bytes, &mut c, 16)?
                .try_into()
                .map_err(|_| Errno::EIO)?;
            let root = read_digest(bytes, &mut c)?;
            let hlen = read_u16(bytes, &mut c)? as usize;
            let head: VolumeHead =
                serde_json::from_slice(read_slice(bytes, &mut c, hlen)?).map_err(|_| Errno::EIO)?;
            if head.volume != *volume_id {
                return Err(Errno::EIO);
            }
            receipts.push(ReceiptEntry { op_id, root, head });
        }
        if c != bytes.len() {
            return Err(Errno::EIO);
        }
        Ok(Self {
            nodes,
            packs,
            blocks,
            snapshots,
            receipts,
        })
    }

    fn find_receipt(&self, op_id: &[u8; 16]) -> Option<&ReceiptEntry> {
        self.receipts.iter().find(|r| &r.op_id == op_id)
    }

    fn push_receipt(&mut self, entry: ReceiptEntry) {
        if let Some(pos) = self.receipts.iter().position(|r| r.op_id == entry.op_id) {
            self.receipts.remove(pos);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            let drop_n = self.receipts.len() - MAX_RECEIPTS + 1;
            self.receipts.drain(..drop_n);
        }
        self.receipts.push(entry);
    }
}

fn estimate_reformat_batch_padded_len(
    new_nodes: &[(Digest, Vec<u8>)],
    sector_size: u32,
) -> Result<u64> {
    let mut raw_len: u64 = 0;
    let mut idx = BlockStoreIndex::default();
    for (dig, bytes) in new_nodes {
        if bytes.len() > NODE_MAX_BYTES {
            return Err(Errno::E2BIG);
        }
        if sha384(bytes) != *dig {
            return Err(Errno::EIO);
        }
        if idx.nodes.contains_key(dig) {
            continue;
        }
        let rec_len = (RECORD_OVERHEAD_BYTES as u64)
            .checked_add(bytes.len() as u64)
            .ok_or(Errno::ENOSPC)?;
        raw_len = raw_len.checked_add(rec_len).ok_or(Errno::ENOSPC)?;
        idx.nodes.insert(
            *dig,
            NodeLoc {
                offset: 0,
                len: bytes.len() as u32,
            },
        );
    }
    if !idx.nodes.is_empty() {
        let idx_bytes = idx.encode()?;
        let rec_len = (RECORD_OVERHEAD_BYTES as u64)
            .checked_add(idx_bytes.len() as u64)
            .ok_or(Errno::ENOSPC)?;
        raw_len = raw_len.checked_add(rec_len).ok_or(Errno::ENOSPC)?;
    }
    round_up_u64(raw_len, u64::from(sector_size))
}

fn check_record_bounds(offset: u64, payload_len: u64, tail: u64) -> Result<()> {
    if offset < ARENA_START_OFFSET {
        return Err(Errno::EIO);
    }
    let end = offset
        .checked_add(RECORD_OVERHEAD_BYTES as u64)
        .and_then(|n| n.checked_add(payload_len))
        .ok_or(Errno::EIO)?;
    if end > tail {
        return Err(Errno::EIO);
    }
    Ok(())
}

fn append_record(buf: &mut Vec<u8>, kind: u8, digest: &Digest, payload: &[u8]) {
    buf.extend_from_slice(&RECORD_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&[0u8; 3]); // flags = 0
    buf.extend_from_slice(digest.as_slice());
    buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload);
    buf.extend_from_slice(digest.as_slice()); // sha384(payload) trailer
}

async fn read_exact_aligned<B: BlockBacking>(
    backing: &B,
    total_bytes: u64,
    sector_size: u32,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let end = offset.checked_add(len as u64).ok_or(Errno::EIO)?;
    if end > total_bytes {
        return Err(Errno::EIO);
    }
    let sec = u64::from(sector_size);
    let aligned_start = offset - (offset % sec);
    let aligned_end = round_up_u64(end, sec).map_err(|_| Errno::EIO)?;
    if aligned_end > total_bytes {
        return Err(Errno::EIO);
    }
    let aligned_len = usize::try_from(aligned_end - aligned_start).map_err(|_| Errno::EIO)?;
    let mut raw = vec![0u8; aligned_len];
    let mut done = 0usize;
    while done < aligned_len {
        let take = (aligned_len - done).min(IO_CHUNK_BYTES);
        let n = backing
            .read_at(aligned_start + done as u64, &mut raw[done..done + take])
            .await?;
        if n == 0 || n > take {
            return Err(Errno::EIO);
        }
        done += n;
    }
    let in_start = (offset - aligned_start) as usize;
    if in_start == 0 {
        raw.truncate(len);
        return Ok(raw);
    }
    raw.copy_within(in_start..in_start + len, 0);
    raw.truncate(len);
    Ok(raw)
}

async fn write_all_aligned<B: BlockBacking>(
    backing: &B,
    total_bytes: u64,
    sector_size: u32,
    offset: u64,
    data: &[u8],
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let sec = u64::from(sector_size);
    if !offset.is_multiple_of(sec) || !(data.len() as u64).is_multiple_of(sec) {
        return Err(Errno::EINVAL);
    }
    let end = offset.checked_add(data.len() as u64).ok_or(Errno::ENOSPC)?;
    if end > total_bytes {
        return Err(Errno::ENOSPC);
    }
    let mut done = 0usize;
    while done < data.len() {
        let take = (data.len() - done).min(IO_CHUNK_BYTES);
        let n = backing
            .write_at(offset + done as u64, &data[done..done + take])
            .await?;
        if n == 0 || n > take {
            return Err(Errno::EIO);
        }
        done += n;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn read_verified_record<B: BlockBacking>(
    backing: &B,
    total_bytes: u64,
    sector_size: u32,
    tail: u64,
    offset: u64,
    expected_kind: u8,
    expected_digest: &Digest,
    expected_len: u64,
) -> Result<Vec<u8>> {
    check_record_bounds(offset, expected_len, tail)?;
    let total_rec = RECORD_OVERHEAD_BYTES
        .checked_add(usize::try_from(expected_len).map_err(|_| Errno::EIO)?)
        .ok_or(Errno::EIO)?;
    let mut raw = read_exact_aligned(backing, total_bytes, sector_size, offset, total_rec).await?;
    if raw[0..4] != RECORD_MAGIC || raw[4] != expected_kind || raw[5..8] != [0, 0, 0] {
        return Err(Errno::EIO);
    }
    let hdr_digest = CasDigest::from_slice(&raw[8..56]).map_err(|_| Errno::EIO)?;
    let rec_len = u64::from_be_bytes(raw[56..64].try_into().map_err(|_| Errno::EIO)?);
    if hdr_digest != *expected_digest || rec_len != expected_len {
        return Err(Errno::EIO);
    }
    let payload_end = RECORD_HEADER_BYTES + expected_len as usize;
    let payload = &raw[RECORD_HEADER_BYTES..payload_end];
    let trailer_digest =
        CasDigest::from_slice(&raw[payload_end..payload_end + RECORD_TRAILER_BYTES])
            .map_err(|_| Errno::EIO)?;
    if trailer_digest != *expected_digest || sha384(payload) != *expected_digest {
        return Err(Errno::EIO);
    }
    raw.copy_within(RECORD_HEADER_BYTES..payload_end, 0);
    raw.truncate(expected_len as usize);
    Ok(raw)
}

struct AsyncLockState {
    locked: bool,
    waiters: Vec<Waker>,
}

struct AsyncLock {
    state: RefCell<AsyncLockState>,
}

impl AsyncLock {
    fn new() -> Self {
        Self {
            state: RefCell::new(AsyncLockState {
                locked: false,
                waiters: Vec::new(),
            }),
        }
    }

    async fn acquire(&self) -> AsyncLockGuard<'_> {
        poll_fn(|cx| {
            let mut st = self.state.borrow_mut();
            if !st.locked {
                st.locked = true;
                Poll::Ready(AsyncLockGuard { lock: self })
            } else {
                st.waiters.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

struct AsyncLockGuard<'a> {
    lock: &'a AsyncLock,
}

impl Drop for AsyncLockGuard<'_> {
    fn drop(&mut self) {
        let waiters = {
            let mut st = self.lock.state.borrow_mut();
            st.locked = false;
            std::mem::take(&mut st.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }
}

#[derive(Debug)]
enum PersistError {
    /// Error strictly before any superblock byte was written (validation, arena batch write,
    /// or pre-superblock durability flush). On-disk superblock is guaranteed untouched.
    PreSuperblock(Errno),
    /// Error during or after writing the alternating superblock (indeterminate commit:
    /// the new superblock referencing records up to `written_tail` may already be durable).
    PostSuperblock { errno: Errno, written_tail: u64 },
}

struct PersistedCommit {
    slot: u8,
    seqno: u64,
    log_tail: u64,
    index_offset: u64,
    index_len: u64,
    index_digest: Digest,
    index: BlockStoreIndex,
}

const PACK_TRAILER_CACHE_MAX: usize = 64;

struct CachedPackTrailer {
    trailer: PackTrailer,
    /// Block entries sorted by `(offset, len)` for O(log E) range lookup in `read_pack_range`.
    sorted_entries: Vec<(u32, u32, Digest)>,
}

impl CachedPackTrailer {
    fn from_trailer(trailer: PackTrailer) -> Self {
        let mut sorted_entries: Vec<(u32, u32, Digest)> = trailer
            .entries
            .iter()
            .map(|e| (e.offset, e.len, e.digest))
            .collect();
        sorted_entries.sort_unstable_by_key(|&(off, len, _)| (off, len));
        Self {
            trailer,
            sorted_entries,
        }
    }
}

struct BlockState {
    volume_id: VolumeId,
    total_bytes: u64,
    sector_size: u32,
    active_slot: u8,
    seqno: u64,
    /// Committed durable `log_tail` recorded in the active superblock.
    log_tail: u64,
    /// Next sector-aligned write cursor (includes uncommitted staged packs/nodes).
    staging_tail: u64,
    /// Committed index record metadata recorded in the active superblock.
    index_offset: u64,
    index_len: u64,
    index_digest: Digest,
    /// Set when a superblock write or its post-superblock durability flush failed
    /// (`PersistError::PostSuperblock`), leaving on-disk superblock state indeterminate until
    /// reopened (`R3-H13`). While true, all mutating calls fail closed with `Errno::EIO`.
    commit_uncertain: bool,
    head: Option<VolumeHead>,
    index: BlockStoreIndex,
    staged_nodes: HashMap<Digest, NodeLoc>,
    staged_packs: HashMap<Digest, PackLoc>,
    staged_blocks: HashMap<Digest, BlockLoc>,
    /// Bounded MRU cache of verified pack headers/trailers keyed by `(pack_dig, offset, size)`
    /// so partial block reads (`read_pack_range`) verify per-block digests without re-reading
    /// and re-hashing up-to-8 MiB packs on every 64 KiB read.
    verified_pack_trailers: Vec<((Digest, u64, u32), Rc<CachedPackTrailer>)>,
    active_writer: Option<u64>,
    next_lock_token: u64,
    ro_pins: HashMap<u64, Digest>,
    next_ro_pin: u64,
    gc_shared: usize,
    gc_exclusive: bool,
    gc_waiters: Vec<Waker>,
    grace_window_secs: u64,
}

impl BlockState {
    fn apply_persisted(&mut self, committed: PersistedCommit, clear_staged: bool) {
        self.active_slot = committed.slot;
        self.seqno = committed.seqno;
        self.log_tail = committed.log_tail;
        self.staging_tail = committed.log_tail;
        self.index_offset = committed.index_offset;
        self.index_len = committed.index_len;
        self.index_digest = committed.index_digest;
        self.index = committed.index;
        if clear_staged {
            self.staged_nodes.clear();
            self.staged_packs.clear();
            self.staged_blocks.clear();
        }
        self.verified_pack_trailers.retain(|((dig, _, _), _)| {
            self.index.packs.contains_key(dig) || self.staged_packs.contains_key(dig)
        });
    }

    fn get_cached_pack_trailer(
        &mut self,
        key: (Digest, u64, u32),
    ) -> Option<Rc<CachedPackTrailer>> {
        let pos = self
            .verified_pack_trailers
            .iter()
            .position(|(k, _)| *k == key)?;
        let entry = self.verified_pack_trailers.remove(pos);
        let rc = Rc::clone(&entry.1);
        self.verified_pack_trailers.push(entry);
        Some(rc)
    }

    fn insert_cached_pack_trailer(
        &mut self,
        key: (Digest, u64, u32),
        cached: Rc<CachedPackTrailer>,
    ) {
        if let Some(pos) = self
            .verified_pack_trailers
            .iter()
            .position(|(k, _)| *k == key)
        {
            self.verified_pack_trailers.remove(pos);
        } else if self.verified_pack_trailers.len() >= PACK_TRAILER_CACHE_MAX {
            self.verified_pack_trailers.remove(0);
        }
        self.verified_pack_trailers.push((key, cached));
    }
}

struct BlockStoreInner<B: BlockBacking> {
    backing: Rc<B>,
    io_lock: AsyncLock,
    state: RefCell<BlockState>,
}

/// Crash-safe read-write single-volume [`HeadStore`] and [`PackStore`] over a [`BlockBacking`].
///
/// Cloning is a cheap `Rc` increment so callers can pass `store.clone()` for both the `HeadStore`
/// and `PackStore` parameters of [`crate::CowFs::open`].
pub struct BlockStore<B: BlockBacking + 'static> {
    inner: Rc<BlockStoreInner<B>>,
}

impl<B: BlockBacking + 'static> Clone for BlockStore<B> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

struct BlockWriterGuard<B: BlockBacking + 'static> {
    inner: Rc<BlockStoreInner<B>>,
    token: u64,
}

impl<B: BlockBacking + 'static> WriterLockGuard for BlockWriterGuard<B> {}

impl<B: BlockBacking + 'static> Drop for BlockWriterGuard<B> {
    fn drop(&mut self) {
        let mut st = self.inner.state.borrow_mut();
        if st.active_writer == Some(self.token) {
            st.active_writer = None;
        }
    }
}

struct BlockRoPinGuard<B: BlockBacking + 'static> {
    inner: Rc<BlockStoreInner<B>>,
    pin_id: u64,
}

impl<B: BlockBacking + 'static> RoPinGuard for BlockRoPinGuard<B> {}

impl<B: BlockBacking + 'static> Drop for BlockRoPinGuard<B> {
    fn drop(&mut self) {
        self.inner.state.borrow_mut().ro_pins.remove(&self.pin_id);
    }
}

struct BlockGcGuard<B: BlockBacking + 'static> {
    inner: Rc<BlockStoreInner<B>>,
    exclusive: bool,
}

impl<B: BlockBacking + 'static> GcLockGuard for BlockGcGuard<B> {}

impl<B: BlockBacking + 'static> Drop for BlockGcGuard<B> {
    fn drop(&mut self) {
        let waiters = {
            let mut st = self.inner.state.borrow_mut();
            if self.exclusive {
                st.gc_exclusive = false;
                std::mem::take(&mut st.gc_waiters)
            } else {
                st.gc_shared = st.gc_shared.saturating_sub(1);
                Vec::new()
            }
        };
        for w in waiters {
            w.wake();
        }
    }
}

/// Format a fresh `OSCOWB1\0` dual-superblock RW [`BlockStore`] bound to `volume_id`.
///
/// Writes redundant checksum-verified 4 KiB superblocks at offsets `0` and `4096` with `seqno = 1`
/// and an empty initial arena starting at offset `8192`. Call [`crate::CowFs::format_volume`] on
/// the returned store to initialize the POSIX root directory.
pub async fn format_block_store<B: BlockBacking + 'static>(
    backing: Rc<B>,
    volume_id: VolumeId,
) -> Result<BlockStore<B>> {
    if backing.is_read_only() {
        return Err(Errno::EROFS);
    }
    validate_volume_id(&volume_id)?;
    let total_bytes = backing.byte_len();
    let sector_size = backing.sector_size();
    validate_geometry(total_bytes, sector_size)?;

    let sb = Superblock {
        sector_size,
        seqno: 1,
        total_bytes,
        log_tail: ARENA_START_OFFSET,
        index_offset: 0,
        index_len: 0,
        index_digest: CasDigest::ZERO,
        format_version: COWFS_FORMAT_VERSION,
        volume_id: volume_id.clone(),
        head: None,
    };
    let sb_bytes = sb.encode()?;
    write_all_aligned(&*backing, total_bytes, sector_size, SUPERBLOCK_SLOT_0_OFFSET, &sb_bytes)
        .await?;
    backing.flush().await?;
    write_all_aligned(&*backing, total_bytes, sector_size, SUPERBLOCK_SLOT_1_OFFSET, &sb_bytes)
        .await?;
    backing.flush().await?;

    Ok(BlockStore {
        inner: Rc::new(BlockStoreInner {
            backing,
            io_lock: AsyncLock::new(),
            state: RefCell::new(BlockState {
                volume_id,
                total_bytes,
                sector_size,
                active_slot: 0,
                seqno: 1,
                log_tail: ARENA_START_OFFSET,
                staging_tail: ARENA_START_OFFSET,
                index_offset: 0,
                index_len: 0,
                index_digest: CasDigest::ZERO,
                commit_uncertain: false,
                head: None,
                index: BlockStoreIndex::default(),
                staged_nodes: HashMap::new(),
                staged_packs: HashMap::new(),
                staged_blocks: HashMap::new(),
                verified_pack_trailers: Vec::new(),
                active_writer: None,
                next_lock_token: 1,
                ro_pins: HashMap::new(),
                next_ro_pin: 1,
                gc_shared: 0,
                gc_exclusive: false,
                gc_waiters: Vec::new(),
                grace_window_secs: 600,
            }),
        }),
    })
}

/// Open an existing `OSCOWB1\0` [`BlockStore`], selecting the highest-`seqno` valid superblock
/// with automatic fallback to the older slot if a power cut corrupted the newer superblock.
pub async fn open_block_store<B: BlockBacking + 'static>(backing: Rc<B>) -> Result<BlockStore<B>> {
    BlockStore::open(backing).await
}

impl<B: BlockBacking + 'static> BlockStore<B> {
    /// Open and validate an existing `OSCOWB1\0` block store from `backing`.
    pub async fn open(backing: Rc<B>) -> Result<Self> {
        let backing_len = backing.byte_len();
        let sector_size = backing.sector_size();
        validate_geometry(backing_len, sector_size)?;

        let raw0 = read_exact_aligned(
            &*backing,
            backing_len,
            sector_size,
            SUPERBLOCK_SLOT_0_OFFSET,
            SUPERBLOCK_SIZE,
        )
        .await?;
        let raw1 = read_exact_aligned(
            &*backing,
            backing_len,
            sector_size,
            SUPERBLOCK_SLOT_1_OFFSET,
            SUPERBLOCK_SIZE,
        )
        .await?;

        let arr0: [u8; SUPERBLOCK_SIZE] = raw0.try_into().map_err(|_| Errno::EIO)?;
        let arr1: [u8; SUPERBLOCK_SIZE] = raw1.try_into().map_err(|_| Errno::EIO)?;

        let mut candidates: Vec<(u8, Superblock)> = Vec::with_capacity(2);
        let mut unsupported_slots: Vec<(u32, u64)> = Vec::with_capacity(2);
        for (slot, arr) in [(0u8, &arr0), (1u8, &arr1)] {
            match Superblock::decode_slot(arr, backing_len, sector_size) {
                Ok(DecodedSuperblock::Supported(sb)) => candidates.push((slot, *sb)),
                Ok(DecodedSuperblock::UnsupportedVersion { version, seqno }) => {
                    unsupported_slots.push((version, seqno));
                }
                Err(_) => {}
            }
        }
        // Prefer highest seqno (tie-break: slot 0).
        candidates.sort_by(|(sa, a), (sb, b)| b.seqno.cmp(&a.seqno).then_with(|| sa.cmp(sb)));

        // Anti-downgrade (H16): never silently downgrade past a checksum-valid superblock
        // carrying an unsupported newer `BLOCK_STORE_VERSION` (or an unsupported version slot
        // whose `seqno` is >= the highest supported candidate).
        let max_supported_seqno = candidates.first().map(|(_, sb)| sb.seqno).unwrap_or(0);
        for &(ver, seqno) in &unsupported_slots {
            if ver > BLOCK_STORE_VERSION || candidates.is_empty() || seqno >= max_supported_seqno {
                return Err(Errno::EPROTONOSUPPORT);
            }
        }

        let mut last_err = if !unsupported_slots.is_empty() {
            Errno::EPROTONOSUPPORT
        } else {
            Errno::EIO
        };

        for (slot, sb) in candidates {
            if sb.format_version != COWFS_FORMAT_VERSION {
                // Never silently downgrade a newer valid superblock with an unsupported version.
                return Err(Errno::EPROTONOSUPPORT);
            }
            if let Some(ref h) = sb.head
                && h.format_version != COWFS_FORMAT_VERSION
            {
                return Err(Errno::EPROTONOSUPPORT);
            }
            let index = if sb.index_len == 0 {
                BlockStoreIndex::default()
            } else {
                match read_verified_record(
                    &*backing,
                    sb.total_bytes,
                    sb.sector_size,
                    sb.log_tail,
                    sb.index_offset,
                    RECORD_KIND_INDEX,
                    &sb.index_digest,
                    sb.index_len,
                )
                .await
                .and_then(|bytes| BlockStoreIndex::decode(&bytes, &sb.volume_id, sb.log_tail))
                {
                    Ok(idx) => idx,
                    Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EPROTONOSUPPORT),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            };
            // Verify committed head root exists in the index.
            if let Some(ref h) = sb.head
                && !index.nodes.contains_key(&h.root)
            {
                last_err = Errno::EIO;
                continue;
            }
            return Ok(Self {
                inner: Rc::new(BlockStoreInner {
                    backing,
                    io_lock: AsyncLock::new(),
                    state: RefCell::new(BlockState {
                        volume_id: sb.volume_id,
                        total_bytes: sb.total_bytes,
                        sector_size: sb.sector_size,
                        active_slot: slot,
                        seqno: sb.seqno,
                        log_tail: sb.log_tail,
                        staging_tail: sb.log_tail,
                        index_offset: sb.index_offset,
                        index_len: sb.index_len,
                        index_digest: sb.index_digest,
                        commit_uncertain: false,
                        head: sb.head,
                        index,
                        staged_nodes: HashMap::new(),
                        staged_packs: HashMap::new(),
                        staged_blocks: HashMap::new(),
                        verified_pack_trailers: Vec::new(),
                        active_writer: None,
                        next_lock_token: 1,
                        ro_pins: HashMap::new(),
                        next_ro_pin: 1,
                        gc_shared: 0,
                        gc_exclusive: false,
                        gc_waiters: Vec::new(),
                        grace_window_secs: 600,
                    }),
                }),
            });
        }

        Err(last_err)
    }

    /// Borrow the underlying [`BlockBacking`].
    pub fn backing(&self) -> &Rc<B> {
        &self.inner.backing
    }

    /// Volume identifier bound to this block store.
    pub fn volume_id(&self) -> VolumeId {
        self.inner.state.borrow().volume_id.clone()
    }

    /// Total capacity in bytes recorded in the superblock.
    pub fn total_bytes(&self) -> u64 {
        self.inner.state.borrow().total_bytes
    }

    /// Committed bytes consumed (`log_tail`, including the 8 KiB dual superblocks).
    pub fn used_bytes(&self) -> u64 {
        self.inner.state.borrow().log_tail
    }

    /// Unallocated arena bytes remaining after the active write cursor.
    pub fn available_bytes(&self) -> u64 {
        let st = self.inner.state.borrow();
        st.total_bytes.saturating_sub(st.staging_tail)
    }

    /// Current committed superblock sequence number (`>= 1`).
    pub fn seqno(&self) -> u64 {
        self.inner.state.borrow().seqno
    }

    /// Currently active superblock slot (`0` at offset `0`, or `1` at offset `4096`).
    pub fn active_superblock_slot(&self) -> u8 {
        self.inner.state.borrow().active_slot
    }

    /// Sector size in bytes (`512` or `4096`).
    pub fn sector_size(&self) -> u32 {
        self.inner.state.borrow().sector_size
    }

    /// Atomically grow this block store's usable capacity (`total_bytes`) to `new_data_size`,
    /// aligned down to a `sector_size` boundary and bounded by `backing.byte_len()`.
    ///
    /// - Returns `Err(Errno::EROFS)` on read-only backings.
    /// - Returns `Err(Errno::EINVAL)` on shrink (`new_data_size < current_data_size`).
    /// - Returns `Err(Errno::ENOSPC)` when `new_data_size > backing.byte_len()`.
    /// - Idempotent (`Ok(current_data_size)`, zero superblock writes) when the sector-aligned
    ///   target equals the current capacity.
    /// - Otherwise writes the alternating superblock with `seqno + 1` and calls `flush()`.
    pub async fn grow_to(&self, new_data_size: u64) -> Result<u64> {
        if self.inner.backing.is_read_only() {
            return Err(Errno::EROFS);
        }
        let _guard = self.inner.io_lock.acquire().await;
        let (sector_size, aligned_new, next_slot, next_seqno, sb_offset, sb_bytes, cur_log_tail) = {
            let st = self.inner.state.borrow();
            if st.commit_uncertain {
                return Err(Errno::EIO);
            }
            let cur_total = st.total_bytes;
            let sector_size = st.sector_size;
            let backing_len = self.inner.backing.byte_len();
            if new_data_size < cur_total {
                return Err(Errno::EINVAL);
            }
            if new_data_size > backing_len {
                return Err(Errno::ENOSPC);
            }
            let sec = u64::from(sector_size);
            let aligned_new = new_data_size - (new_data_size % sec);
            if aligned_new < cur_total || aligned_new < BLOCK_STORE_MIN_BYTES {
                return Err(Errno::EINVAL);
            }
            if aligned_new == cur_total {
                return Ok(cur_total);
            }
            let next_seqno = st.seqno.checked_add(1).ok_or(Errno::ENOSPC)?;
            let next_sb = Superblock {
                sector_size,
                seqno: next_seqno,
                total_bytes: aligned_new,
                log_tail: st.log_tail,
                index_offset: st.index_offset,
                index_len: st.index_len,
                index_digest: st.index_digest,
                format_version: COWFS_FORMAT_VERSION,
                volume_id: st.volume_id.clone(),
                head: st.head.clone(),
            };
            let sb_bytes = next_sb.encode()?;
            let next_slot = 1 - st.active_slot;
            let sb_offset = if next_slot == 0 {
                SUPERBLOCK_SLOT_0_OFFSET
            } else {
                SUPERBLOCK_SLOT_1_OFFSET
            };
            (
                sector_size,
                aligned_new,
                next_slot,
                next_seqno,
                sb_offset,
                sb_bytes,
                st.log_tail,
            )
        };

        write_all_aligned(
            &*self.inner.backing,
            aligned_new,
            sector_size,
            sb_offset,
            &sb_bytes,
        )
        .await
        .map_err(|errno| {
            self.handle_persist_error(
                PersistError::PostSuperblock {
                    errno,
                    written_tail: cur_log_tail,
                },
                false,
            )
        })?;
        self.inner.backing.flush().await.map_err(|errno| {
            self.handle_persist_error(
                PersistError::PostSuperblock {
                    errno,
                    written_tail: cur_log_tail,
                },
                false,
            )
        })?;

        let mut st = self.inner.state.borrow_mut();
        st.active_slot = next_slot;
        st.seqno = next_seqno;
        st.total_bytes = aligned_new;
        Ok(aligned_new)
    }

    /// Flush arena records (`base_offset` must be sector-aligned), execute durability `flush()`,
    /// write the alternating superblock with `seqno + 1`, and execute a second `flush()`.
    ///
    /// Distinguishes errors strictly BEFORE any superblock write (`PersistError::PreSuperblock`)
    /// from errors during/after writing the superblock (`PersistError::PostSuperblock`) so callers
    /// never rewind `staging_tail` over records referenced by an indeterminate on-disk superblock
    /// (`R3-H13`).
    #[allow(clippy::too_many_arguments)]
    async fn persist_batch_and_superblock(
        &self,
        base_offset: u64,
        new_nodes: &[(Digest, Vec<u8>)],
        mut next_index: BlockStoreIndex,
        next_head: Option<VolumeHead>,
        volume_id: VolumeId,
        total_bytes: u64,
        sector_size: u32,
        cur_slot: u8,
        cur_seqno: u64,
    ) -> std::result::Result<PersistedCommit, PersistError> {
        if self.inner.backing.is_read_only() {
            return Err(PersistError::PreSuperblock(Errno::EROFS));
        }
        let next_seqno = cur_seqno
            .checked_add(1)
            .ok_or(PersistError::PreSuperblock(Errno::ENOSPC))?;
        let mut batch = Vec::new();

        for (dig, bytes) in new_nodes {
            if bytes.len() > NODE_MAX_BYTES {
                return Err(PersistError::PreSuperblock(Errno::E2BIG));
            }
            if sha384(bytes) != *dig {
                return Err(PersistError::PreSuperblock(Errno::EIO));
            }
            if next_index.nodes.contains_key(dig) {
                continue;
            }
            let rec_off = base_offset
                .checked_add(batch.len() as u64)
                .ok_or(PersistError::PreSuperblock(Errno::ENOSPC))?;
            append_record(&mut batch, RECORD_KIND_NODE, dig, bytes);
            next_index.nodes.insert(
                *dig,
                NodeLoc {
                    offset: rec_off,
                    len: bytes.len() as u32,
                },
            );
        }

        let (index_offset, index_len, index_digest) = if next_index.nodes.is_empty()
            && next_index.packs.is_empty()
            && next_index.blocks.is_empty()
            && next_index.snapshots.is_empty()
            && next_index.receipts.is_empty()
        {
            (0u64, 0u64, CasDigest::ZERO)
        } else {
            let idx_bytes = next_index.encode().map_err(PersistError::PreSuperblock)?;
            let idx_dig = sha384(&idx_bytes);
            let idx_off = base_offset
                .checked_add(batch.len() as u64)
                .ok_or(PersistError::PreSuperblock(Errno::ENOSPC))?;
            append_record(&mut batch, RECORD_KIND_INDEX, &idx_dig, &idx_bytes);
            (idx_off, idx_bytes.len() as u64, idx_dig)
        };

        let padded_len =
            round_up_usize(batch.len(), sector_size as usize).map_err(PersistError::PreSuperblock)?;
        let new_tail = base_offset
            .checked_add(padded_len as u64)
            .ok_or(PersistError::PreSuperblock(Errno::ENOSPC))?;
        if new_tail > total_bytes {
            return Err(PersistError::PreSuperblock(Errno::ENOSPC));
        }
        batch.resize(padded_len, 0);

        let next_sb = Superblock {
            sector_size,
            seqno: next_seqno,
            total_bytes,
            log_tail: new_tail,
            index_offset,
            index_len,
            index_digest,
            format_version: COWFS_FORMAT_VERSION,
            volume_id,
            head: next_head,
        };
        let sb_bytes = next_sb.encode().map_err(PersistError::PreSuperblock)?;
        let next_slot = 1 - cur_slot;
        let sb_offset = if next_slot == 0 {
            SUPERBLOCK_SLOT_0_OFFSET
        } else {
            SUPERBLOCK_SLOT_1_OFFSET
        };

        // 1. Write new records (nodes + index) into unused arena tail beyond committed `log_tail`.
        if !batch.is_empty() {
            write_all_aligned(
                &*self.inner.backing,
                total_bytes,
                sector_size,
                base_offset,
                &batch,
            )
            .await
            .map_err(PersistError::PreSuperblock)?;
        }
        // 2. Explicit flush barrier BEFORE writing superblock so staged packs, nodes, and index
        //    are durable before the superblock references them.
        self.inner
            .backing
            .flush()
            .await
            .map_err(PersistError::PreSuperblock)?;

        // 3. Write alternating inactive superblock slot and flush durably.
        //    Any failure from this point onward is indeterminate: the new superblock referencing
        //    records up to `new_tail` may already be durable on disk.
        write_all_aligned(
            &*self.inner.backing,
            total_bytes,
            sector_size,
            sb_offset,
            &sb_bytes,
        )
        .await
        .map_err(|errno| PersistError::PostSuperblock {
            errno,
            written_tail: new_tail,
        })?;
        self.inner
            .backing
            .flush()
            .await
            .map_err(|errno| PersistError::PostSuperblock {
                errno,
                written_tail: new_tail,
            })?;

        Ok(PersistedCommit {
            slot: next_slot,
            seqno: next_seqno,
            log_tail: new_tail,
            index_offset,
            index_len,
            index_digest,
            index: next_index,
        })
    }

    fn handle_persist_error(&self, err: PersistError, rewind_staging_on_pre_sb: bool) -> Errno {
        match err {
            PersistError::PreSuperblock(errno) => {
                if rewind_staging_on_pre_sb {
                    let mut st = self.inner.state.borrow_mut();
                    st.staging_tail = st.log_tail;
                    st.staged_nodes.clear();
                    st.staged_packs.clear();
                    st.staged_blocks.clear();
                }
                errno
            }
            PersistError::PostSuperblock {
                errno,
                written_tail,
            } => {
                let mut st = self.inner.state.borrow_mut();
                if written_tail > st.staging_tail {
                    st.staging_tail = written_tail;
                }
                st.commit_uncertain = true;
                errno
            }
        }
    }

    async fn read_pack_bytes_verified(&self, pack_id: &PackId) -> Result<Vec<u8>> {
        let pack_dig = digest_from_hex(&pack_id.0)?;
        let (loc, total_bytes, sector_size, tail) = {
            let st = self.inner.state.borrow();
            let loc = st
                .index
                .packs
                .get(&pack_dig)
                .or_else(|| st.staged_packs.get(&pack_dig))
                .copied()
                .ok_or(Errno::ENOENT)?;
            (loc, st.total_bytes, st.sector_size, st.staging_tail)
        };
        read_verified_record(
            &*self.inner.backing,
            total_bytes,
            sector_size,
            tail,
            loc.offset,
            RECORD_KIND_PACK,
            &pack_dig,
            u64::from(loc.size),
        )
        .await
    }

    async fn read_pack_trailer_cached(
        &self,
        pack_dig: Digest,
        loc: PackLoc,
        total_bytes: u64,
        sector_size: u32,
        tail: u64,
    ) -> Result<Rc<CachedPackTrailer>> {
        let cache_key = (pack_dig, loc.offset, loc.size);
        if let Some(hit) = self
            .inner
            .state
            .borrow_mut()
            .get_cached_pack_trailer(cache_key)
        {
            return Ok(hit);
        }
        check_record_bounds(loc.offset, u64::from(loc.size), tail)?;
        if (loc.size as usize) < PACK_FOOTER_BYTES + PACK_TRAILER_HEADER_BYTES {
            return Err(Errno::EIO);
        }
        // Verify the 64-byte OWBR record header.
        let hdr = read_exact_aligned(
            &*self.inner.backing,
            total_bytes,
            sector_size,
            loc.offset,
            RECORD_HEADER_BYTES,
        )
        .await?;
        if hdr[0..4] != RECORD_MAGIC || hdr[4] != RECORD_KIND_PACK || hdr[5..8] != [0, 0, 0] {
            return Err(Errno::EIO);
        }
        let hdr_digest = CasDigest::from_slice(&hdr[8..56]).map_err(|_| Errno::EIO)?;
        let rec_len = u64::from_be_bytes(hdr[56..64].try_into().map_err(|_| Errno::EIO)?);
        if hdr_digest != pack_dig || rec_len != u64::from(loc.size) {
            return Err(Errno::EIO);
        }
        // Read the 56-byte COWP footer + 48-byte OWBR record trailer together.
        let payload_base = loc
            .offset
            .checked_add(RECORD_HEADER_BYTES as u64)
            .ok_or(Errno::EIO)?;
        let footer_off = payload_base
            .checked_add(u64::from(loc.size) - PACK_FOOTER_BYTES as u64)
            .ok_or(Errno::EIO)?;
        let tail_bytes = read_exact_aligned(
            &*self.inner.backing,
            total_bytes,
            sector_size,
            footer_off,
            PACK_FOOTER_BYTES + RECORD_TRAILER_BYTES,
        )
        .await?;
        let owbr_trailer = CasDigest::from_slice(&tail_bytes[PACK_FOOTER_BYTES..])
            .map_err(|_| Errno::EIO)?;
        if owbr_trailer != pack_dig {
            return Err(Errno::EIO);
        }
        let (trailer_len, trailer_sha384) = decode_pack_footer(&tail_bytes[..PACK_FOOTER_BYTES])?;
        let payload_limit = loc
            .size
            .checked_sub(PACK_FOOTER_BYTES as u32)
            .and_then(|v| v.checked_sub(trailer_len))
            .ok_or(Errno::EIO)?;
        let trailer_off = payload_base
            .checked_add(u64::from(payload_limit))
            .ok_or(Errno::EIO)?;
        let trailer_bytes = read_exact_aligned(
            &*self.inner.backing,
            total_bytes,
            sector_size,
            trailer_off,
            trailer_len as usize,
        )
        .await?;
        let trailer = decode_pack_trailer_bytes(&trailer_bytes, trailer_sha384, payload_limit)?;
        let cached = Rc::new(CachedPackTrailer::from_trailer(trailer));
        self.inner
            .state
            .borrow_mut()
            .insert_cached_pack_trailer(cache_key, Rc::clone(&cached));
        Ok(cached)
    }
}

impl<B: BlockBacking + 'static> PackStore for BlockStore<B> {
    fn write_pack<'a>(&'a self, pack_id: &'a PackId, bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            if bytes.len() > PACK_MAX_BYTES {
                return Err(Errno::EFBIG);
            }
            let pack_dig = digest_from_hex(&pack_id.0)?;
            if sha384(bytes) != pack_dig {
                return Err(Errno::EINVAL);
            }
            let trailer = decode_pack_trailer(bytes)?;
            let entry_count = u32::try_from(trailer.entries.len()).map_err(|_| Errno::EFBIG)?;
            let size = u32::try_from(bytes.len()).map_err(|_| Errno::EFBIG)?;

            let _guard = self.inner.io_lock.acquire().await;
            let (write_off, total_bytes, sector_size) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if let Some(existing) = st
                    .index
                    .packs
                    .get(&pack_dig)
                    .or_else(|| st.staged_packs.get(&pack_dig))
                {
                    return Ok(PackMeta {
                        pack_id: pack_id.clone(),
                        size: existing.size,
                        entry_count: existing.entry_count,
                        created_at: existing.created_at,
                    });
                }
                (st.staging_tail, st.total_bytes, st.sector_size)
            };

            let raw_len = RECORD_OVERHEAD_BYTES
                .checked_add(bytes.len())
                .ok_or(Errno::ENOSPC)?;
            let padded_len = round_up_usize(raw_len, sector_size as usize)?;
            let next_staging = write_off
                .checked_add(padded_len as u64)
                .ok_or(Errno::ENOSPC)?;
            if next_staging > total_bytes {
                return Err(Errno::ENOSPC);
            }

            let mut buf = Vec::with_capacity(padded_len);
            append_record(&mut buf, RECORD_KIND_PACK, &pack_dig, bytes);
            buf.resize(padded_len, 0);

            write_all_aligned(&*self.inner.backing, total_bytes, sector_size, write_off, &buf)
                .await?;
            self.inner.backing.flush().await?;

            let created_at = Timespec { sec: 0, nsec: 0 };
            let loc = PackLoc {
                offset: write_off,
                size,
                entry_count,
                created_at,
            };
            {
                let mut st = self.inner.state.borrow_mut();
                st.staged_packs.insert(pack_dig, loc);
                st.staging_tail = next_staging;
                st.insert_cached_pack_trailer(
                    (pack_dig, loc.offset, loc.size),
                    Rc::new(CachedPackTrailer::from_trailer(trailer)),
                );
            }
            Ok(PackMeta {
                pack_id: pack_id.clone(),
                size,
                entry_count,
                created_at,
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
            let pack_dig = digest_from_hex(&pack_id.0)?;
            let (loc, total_bytes, sector_size, tail) = {
                let st = self.inner.state.borrow();
                let loc = st
                    .index
                    .packs
                    .get(&pack_dig)
                    .or_else(|| st.staged_packs.get(&pack_dig))
                    .copied()
                    .ok_or(Errno::ENOENT)?;
                (loc, st.total_bytes, st.sector_size, st.staging_tail)
            };
            let end = offset.checked_add(len).ok_or(Errno::EIO)?;
            if end > loc.size {
                return Err(Errno::EIO);
            }
            check_record_bounds(loc.offset, u64::from(loc.size), tail)?;

            // Full-pack read: verify entire pack record once without extra copies.
            if offset == 0 && len == loc.size {
                return self.read_pack_bytes_verified(pack_id).await;
            }

            // Use the cached verified pack header/trailer to read & SHA-384 verify only the
            // requested block (eliminating 128x full-pack read+hash amplification).
            let cached = self
                .read_pack_trailer_cached(pack_dig, loc, total_bytes, sector_size, tail)
                .await?;
            if len == 0 {
                return Ok(Vec::new());
            }
            let payload_base = loc
                .offset
                .checked_add(RECORD_HEADER_BYTES as u64)
                .ok_or(Errno::EIO)?;
            let pos = cached
                .sorted_entries
                .partition_point(|&(e_off, _, _)| e_off <= offset);
            if let Some(idx) = pos.checked_sub(1) {
                let (e_off, e_len, e_dig) = cached.sorted_entries[idx];
                if e_off <= offset && e_off.checked_add(e_len).is_some_and(|e_end| end <= e_end) {
                    let read_off = payload_base
                        .checked_add(u64::from(e_off))
                        .ok_or(Errno::EIO)?;
                    let mut block = read_exact_aligned(
                        &*self.inner.backing,
                        total_bytes,
                        sector_size,
                        read_off,
                        e_len as usize,
                    )
                    .await?;
                    if sha384(&block) != e_dig {
                        return Err(Errno::EIO);
                    }
                    if e_off == offset && e_len == len {
                        return Ok(block);
                    }
                    let rel = (offset - e_off) as usize;
                    if rel > 0 {
                        block.copy_within(rel..rel + len as usize, 0);
                    }
                    block.truncate(len as usize);
                    return Ok(block);
                }
            }

            // Multi-block or trailer-spanning arbitrary range: verify full pack and slice in place.
            let mut payload = self.read_pack_bytes_verified(pack_id).await?;
            let start = offset as usize;
            let end_usize = end as usize;
            if end_usize > payload.len() {
                return Err(Errno::EIO);
            }
            if start > 0 {
                payload.copy_within(start..end_usize, 0);
            }
            payload.truncate(len as usize);
            Ok(payload)
        })
    }

    fn read_pack_trailer<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let pack_dig = digest_from_hex(&pack_id.0)?;
            let (loc, total_bytes, sector_size, tail) = {
                let st = self.inner.state.borrow();
                let loc = st
                    .index
                    .packs
                    .get(&pack_dig)
                    .or_else(|| st.staged_packs.get(&pack_dig))
                    .copied()
                    .ok_or(Errno::ENOENT)?;
                (loc, st.total_bytes, st.sector_size, st.staging_tail)
            };
            let cached = self
                .read_pack_trailer_cached(pack_dig, loc, total_bytes, sector_size, tail)
                .await?;
            Ok(cached.trailer.clone())
        })
    }

    fn stat_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move {
            let pack_dig = digest_from_hex(&pack_id.0)?;
            let st = self.inner.state.borrow();
            Ok(st
                .index
                .packs
                .get(&pack_dig)
                .or_else(|| st.staged_packs.get(&pack_dig))
                .map(|p| u64::from(p.size)))
        })
    }

    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            let mut set: std::collections::BTreeSet<Digest> =
                st.index.packs.keys().copied().collect();
            set.extend(st.staged_packs.keys().copied());
            Ok(set.into_iter().map(|d| PackId(digest_to_hex(&d))).collect())
        })
    }

    fn delete_pack<'a>(&'a self, pack_id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            let pack_dig = digest_from_hex(&pack_id.0)?;
            let _guard = self.inner.io_lock.acquire().await;
            let mut st = self.inner.state.borrow_mut();
            if st.commit_uncertain {
                return Err(Errno::EIO);
            }
            // Staged uncommitted packs can be dropped from the in-memory table immediately;
            // committed arena slots are append-only and dropped from the index during sweep.
            st.staged_packs.remove(&pack_dig);
            st.verified_pack_trailers
                .retain(|((dig, _, _), _)| *dig != pack_dig);
            Ok(())
        })
    }
}

impl<B: BlockBacking + 'static> HeadStore for BlockStore<B> {
    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async { Ok(Some(COWFS_FORMAT_VERSION)) })
    }

    fn grace_window_secs(&self) -> u64 {
        self.inner.state.borrow().grace_window_secs
    }

    fn create_volume<'a>(
        &'a self,
        head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            if head.format_version != COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT);
            }
            let _guard = self.inner.io_lock.acquire().await;
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, next_index) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if head.volume != st.volume_id {
                    return Err(Errno::EINVAL);
                }
                if st.head.is_some() {
                    return Err(Errno::EEXIST);
                }
                if !st.index.nodes.contains_key(&head.root)
                    && !initial_nodes.iter().any(|(d, _)| *d == head.root)
                {
                    return Err(Errno::EINVAL);
                }
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                    st.staging_tail,
                    st.index.clone(),
                )
            };

            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    initial_nodes,
                    next_index,
                    Some(head.clone()),
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, false))?;

            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, true);
            st.head = Some(head.clone());
            Ok(head.clone())
        })
    }

    fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            if *volume != st.volume_id {
                return Err(Errno::ENOENT);
            }
            st.head.clone().ok_or(Errno::ENOENT)
        })
    }

    fn list_volumes(&self) -> BoxFuture<'_, Vec<VolumeHead>> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            Ok(st.head.iter().cloned().collect())
        })
    }

    fn stage_objects<'a>(
        &'a self,
        nodes: &'a [(Digest, Vec<u8>)],
        packs: &'a [PackMeta],
        blocks: &'a [(Digest, BlockLoc)],
        _now: Timespec,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            for (_, loc) in blocks {
                loc.validate()?;
            }
            let _guard = self.inner.io_lock.acquire().await;
            let (base_off, total_bytes, sector_size, mut batch, new_locs) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                for pm in packs {
                    let pd = digest_from_hex(&pm.pack_id.0)?;
                    if !st.index.packs.contains_key(&pd) && !st.staged_packs.contains_key(&pd) {
                        return Err(Errno::ENOENT);
                    }
                }
                let mut batch = Vec::new();
                let mut new_locs = Vec::new();
                if !nodes.is_empty() {
                    let mut batch_seen: HashSet<Digest> = HashSet::with_capacity(nodes.len());
                    for (dig, bytes) in nodes {
                        if bytes.len() > NODE_MAX_BYTES {
                            return Err(Errno::E2BIG);
                        }
                        if sha384(bytes) != *dig {
                            return Err(Errno::EIO);
                        }
                        if st.index.nodes.contains_key(dig)
                            || st.staged_nodes.contains_key(dig)
                            || !batch_seen.insert(*dig)
                        {
                            continue;
                        }
                        let rec_off = st
                            .staging_tail
                            .checked_add(batch.len() as u64)
                            .ok_or(Errno::ENOSPC)?;
                        append_record(&mut batch, RECORD_KIND_NODE, dig, bytes);
                        new_locs.push((
                            *dig,
                            NodeLoc {
                                offset: rec_off,
                                len: bytes.len() as u32,
                            },
                        ));
                    }
                }
                (st.staging_tail, st.total_bytes, st.sector_size, batch, new_locs)
            };

            let next_staging = if batch.is_empty() {
                base_off
            } else {
                let padded = round_up_usize(batch.len(), sector_size as usize)?;
                let end = base_off.checked_add(padded as u64).ok_or(Errno::ENOSPC)?;
                if end > total_bytes {
                    return Err(Errno::ENOSPC);
                }
                batch.resize(padded, 0);
                write_all_aligned(&*self.inner.backing, total_bytes, sector_size, base_off, &batch)
                    .await?;
                self.inner.backing.flush().await?;
                end
            };

            let mut st = self.inner.state.borrow_mut();
            st.staging_tail = next_staging;
            for (dig, loc) in new_locs {
                st.staged_nodes.insert(dig, loc);
            }
            for pm in packs {
                let pd = digest_from_hex(&pm.pack_id.0)?;
                if let Some(p) = st.staged_packs.get_mut(&pd) {
                    p.created_at = pm.created_at;
                }
            }
            for (dig, loc) in blocks {
                st.staged_blocks.entry(*dig).or_insert_with(|| loc.clone());
            }
            Ok(())
        })
    }

    fn check_no_readers<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            if *volume == st.volume_id && !st.ro_pins.is_empty() {
                Err(Errno::EBUSY)
            } else {
                Ok(())
            }
        })
    }

    fn commit_received_root<'a>(
        &'a self,
        req: &'a ReceiveCommitRequest,
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            if let Some(ref snap) = req.snapshot_name {
                validate_snapshot_name(snap)?;
            }
            for (_, loc) in &req.put_blocks {
                loc.validate()?;
            }
            let _guard = self.inner.io_lock.acquire().await;
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, mut next_index, next_head) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if req.volume != st.volume_id {
                    return Err(Errno::EINVAL);
                }
                if let Some(ref snap) = req.snapshot_name
                    && st.index.snapshots.contains_key(snap)
                {
                    return Err(Errno::EEXIST);
                }
                let next_head = match req.expected_lease {
                    Some((inc, fence, epoch)) => {
                        if let Some(rec) = st.index.find_receipt(&req.op_id) {
                            if rec.root != req.new_root {
                                return Err(Errno::EINVAL);
                            }
                            return Ok(rec.head.clone());
                        }
                        let cur = st.head.as_ref().ok_or(Errno::ENOENT)?;
                        if cur.incarnation != inc || cur.fence != fence || cur.epoch != epoch {
                            return Err(Errno::ESTALE);
                        }
                        VolumeHead {
                            format_version: COWFS_FORMAT_VERSION,
                            volume: req.volume.clone(),
                            incarnation: cur.incarnation,
                            fence: cur.fence,
                            epoch: cur.epoch.checked_add(1).ok_or(Errno::ENOSPC)?,
                            root: req.new_root,
                            parent_volume: cur.parent_volume.clone(),
                            ephemeral_if_unmodified: cur.ephemeral_if_unmodified,
                            modified: true,
                            updated_at: req.committed_at,
                            encryption: cur.encryption.clone(),
                        }
                    }
                    None => {
                        if st.head.is_some() {
                            return Err(Errno::EEXIST);
                        }
                        VolumeHead {
                            format_version: COWFS_FORMAT_VERSION,
                            volume: req.volume.clone(),
                            incarnation: 1,
                            fence: 1,
                            epoch: 0,
                            root: req.new_root,
                            parent_volume: None,
                            ephemeral_if_unmodified: false,
                            modified: true,
                            updated_at: req.committed_at,
                            encryption: None,
                        }
                    }
                };
                let mut idx = st.index.clone();
                for (d, loc) in &st.staged_nodes {
                    idx.nodes.entry(*d).or_insert(*loc);
                }
                for (d, loc) in &st.staged_packs {
                    idx.packs.entry(*d).or_insert(*loc);
                }
                for (d, loc) in &st.staged_blocks {
                    idx.blocks.entry(*d).or_insert_with(|| loc.clone());
                }
                for pm in &req.put_packs {
                    let pd = digest_from_hex(&pm.pack_id.0)?;
                    let Some(entry) = idx.packs.get_mut(&pd) else {
                        return Err(Errno::ENOENT);
                    };
                    entry.created_at = pm.created_at;
                }
                for (d, loc) in &req.put_blocks {
                    idx.blocks.entry(*d).or_insert_with(|| loc.clone());
                }
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                    st.staging_tail,
                    idx,
                    next_head,
                )
            };

            if let Some(ref snap) = req.snapshot_name {
                next_index.snapshots.insert(
                    snap.clone(),
                    SnapshotRecord {
                        volume: req.volume.clone(),
                        name: snap.clone(),
                        root: next_head.root,
                        epoch: next_head.epoch,
                        created_at: req.committed_at,
                    },
                );
            }
            next_index.push_receipt(ReceiptEntry {
                op_id: req.op_id,
                root: req.new_root,
                head: next_head.clone(),
            });

            let has_root = next_index.nodes.contains_key(&req.new_root)
                || req.put_nodes.iter().any(|(d, _)| *d == req.new_root);
            if !has_root {
                return Err(Errno::ENOENT);
            }

            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    &req.put_nodes,
                    next_index,
                    Some(next_head.clone()),
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, true))?;

            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, true);
            st.head = Some(next_head.clone());
            Ok(next_head)
        })
    }

    fn pin_ro_root<'a>(
        &'a self,
        volume: &'a VolumeId,
        snapshot: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(async move {
            let _gc = self.acquire_gc_lock(false).await?;
            let mut st = self.inner.state.borrow_mut();
            if *volume != st.volume_id {
                return Err(Errno::ENOENT);
            }
            let mut head = st.head.clone().ok_or(Errno::ENOENT)?;
            if let Some(snap_name) = snapshot {
                let snap = st
                    .index
                    .snapshots
                    .get(snap_name)
                    .cloned()
                    .ok_or(Errno::ENOENT)?;
                head.root = snap.root;
                head.epoch = snap.epoch;
                head.updated_at = snap.created_at;
            }
            if !st.index.nodes.contains_key(&head.root) {
                return Err(Errno::ENOENT);
            }
            let pin_id = st.next_ro_pin;
            st.next_ro_pin = st.next_ro_pin.saturating_add(1);
            st.ro_pins.insert(pin_id, head.root);
            Ok((
                head,
                Box::new(BlockRoPinGuard {
                    inner: Rc::clone(&self.inner),
                    pin_id,
                }) as Box<dyn RoPinGuard>,
            ))
        })
    }

    fn unpin_ro_root<'a>(&'a self, pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            drop(pin);
            Ok(())
        })
    }

    fn acquire_writer<'a>(
        &'a self,
        volume: &'a VolumeId,
        mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            let _guard = self.inner.io_lock.acquire().await;
            let takeover = {
                let mut st = self.inner.state.borrow_mut();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if *volume != st.volume_id {
                    return Err(Errno::ENOENT);
                }
                let existing = st.head.clone().ok_or(Errno::ENOENT)?;
                let held = st.active_writer.is_some();
                match (held, mode) {
                    (true, WriterMode::Exclusive) => return Err(Errno::EBUSY),
                    (true, WriterMode::ForkOnBusy) => return Err(Errno::EOPNOTSUPP),
                    (false, WriterMode::Exclusive | WriterMode::ForkOnBusy) => {
                        let token = st.next_lock_token;
                        st.next_lock_token = st.next_lock_token.saturating_add(1);
                        st.active_writer = Some(token);
                        return Ok(WriterLease {
                            volume: volume.clone(),
                            incarnation: existing.incarnation,
                            fence: existing.fence,
                            epoch: existing.epoch,
                            head: existing,
                            forked_from: None,
                            expires_at: None,
                            guard: Rc::new(BlockWriterGuard {
                                inner: Rc::clone(&self.inner),
                                token,
                            }),
                        });
                    }
                    (_, WriterMode::ForceTakeover) => {
                        let mut updated = existing;
                        updated.fence = updated.fence.checked_add(1).ok_or(Errno::ENOSPC)?;
                        (
                            updated,
                            st.volume_id.clone(),
                            st.total_bytes,
                            st.sector_size,
                            st.active_slot,
                            st.seqno,
                            // R3-H13: Write takeover records at `st.staging_tail` (never
                            // `st.log_tail`) so a failed takeover never clobbers an active
                            // writer's staged area; prior staged maps are cleared only after
                            // takeover succeeds.
                            st.staging_tail,
                            st.index.clone(),
                        )
                    }
                }
            };

            let (updated, vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, idx) =
                takeover;
            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    &[],
                    idx,
                    Some(updated.clone()),
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, false))?;

            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, true);
            st.head = Some(updated.clone());
            let token = st.next_lock_token;
            st.next_lock_token = st.next_lock_token.saturating_add(1);
            st.active_writer = Some(token);
            Ok(WriterLease {
                volume: volume.clone(),
                incarnation: updated.incarnation,
                fence: updated.fence,
                epoch: updated.epoch,
                head: updated,
                forked_from: None,
                expires_at: None,
                guard: Rc::new(BlockWriterGuard {
                    inner: Rc::clone(&self.inner),
                    token,
                }),
            })
        })
    }

    fn renew_writer<'a>(&'a self, lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            if lease.volume != st.volume_id {
                return Err(Errno::ENOENT);
            }
            let head = st.head.as_ref().ok_or(Errno::ENOENT)?;
            if head.incarnation != lease.incarnation || head.fence != lease.fence {
                return Err(Errno::ESTALE);
            }
            Ok(())
        })
    }

    fn release_writer<'a>(&'a self, lease: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            drop(lease);
            Ok(())
        })
    }

    fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let (loc, total_bytes, sector_size, tail) = {
                let st = self.inner.state.borrow();
                let loc = st
                    .index
                    .nodes
                    .get(digest)
                    .or_else(|| st.staged_nodes.get(digest))
                    .copied()
                    .ok_or(Errno::ENOENT)?;
                (loc, st.total_bytes, st.sector_size, st.staging_tail)
            };
            read_verified_record(
                &*self.inner.backing,
                total_bytes,
                sector_size,
                tail,
                loc.offset,
                RECORD_KIND_NODE,
                digest,
                u64::from(loc.len),
            )
            .await
        })
    }

    fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            Ok(st
                .index
                .blocks
                .get(digest)
                .or_else(|| st.staged_blocks.get(digest))
                .cloned())
        })
    }

    fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            for (_, loc) in &req.put_blocks {
                loc.validate()?;
            }
            let _guard = self.inner.io_lock.acquire().await;
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, mut next_index, next_head) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if req.volume != st.volume_id {
                    return Err(Errno::ENOENT);
                }
                if let Some(rec) = st.index.find_receipt(&req.op_id) {
                    if rec.root != req.new_root {
                        return Err(Errno::EINVAL);
                    }
                    return Ok(rec.head.clone());
                }
                let cur = st.head.as_ref().ok_or(Errno::ENOENT)?;
                if cur.incarnation != req.expected_incarnation
                    || cur.fence != req.expected_fence
                    || cur.epoch != req.expected_epoch
                {
                    return Err(Errno::ESTALE);
                }
                let mut idx = st.index.clone();
                for pm in &req.put_packs {
                    let pd = digest_from_hex(&pm.pack_id.0)?;
                    if let Some(staged) = st.staged_packs.get(&pd) {
                        let mut promoted = *staged;
                        promoted.created_at = pm.created_at;
                        idx.packs.insert(pd, promoted);
                    } else if !idx.packs.contains_key(&pd) {
                        return Err(Errno::ENOENT);
                    }
                }
                for (dig, loc) in &req.put_blocks {
                    let pd = digest_from_hex(&loc.pack_id.0)?;
                    if let std::collections::btree_map::Entry::Vacant(slot) = idx.packs.entry(pd) {
                        if let Some(staged) = st.staged_packs.get(&pd) {
                            slot.insert(*staged);
                        } else {
                            return Err(Errno::ENOENT);
                        }
                    }
                    idx.blocks.entry(*dig).or_insert_with(|| loc.clone());
                }
                let next_head = VolumeHead {
                    format_version: COWFS_FORMAT_VERSION,
                    volume: req.volume.clone(),
                    incarnation: cur.incarnation,
                    fence: cur.fence,
                    epoch: cur.epoch.checked_add(1).ok_or(Errno::ENOSPC)?,
                    root: req.new_root,
                    parent_volume: cur.parent_volume.clone(),
                    ephemeral_if_unmodified: cur.ephemeral_if_unmodified,
                    modified: true,
                    updated_at: req.committed_at,
                    encryption: cur.encryption.clone(),
                };
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                    st.staging_tail,
                    idx,
                    next_head,
                )
            };

            let has_root = next_index.nodes.contains_key(&req.new_root)
                || req.put_nodes.iter().any(|(d, _)| *d == req.new_root);
            if !has_root {
                return Err(Errno::ENOENT);
            }
            next_index.push_receipt(ReceiptEntry {
                op_id: req.op_id,
                root: req.new_root,
                head: next_head.clone(),
            });

            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    &req.put_nodes,
                    next_index,
                    Some(next_head.clone()),
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, true))?;

            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, true);
            st.head = Some(next_head.clone());
            Ok(next_head)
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
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            validate_snapshot_name(name)?;
            let _guard = self.inner.io_lock.acquire().await;
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, mut next_index, cur_head, snap) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if *volume != st.volume_id {
                    return Err(Errno::ENOENT);
                }
                let cur_head = st.head.clone().ok_or(Errno::ENOENT)?;
                if st.index.snapshots.contains_key(name) {
                    return Err(Errno::EEXIST);
                }
                if !st.index.nodes.contains_key(&head.root) {
                    return Err(Errno::ENOENT);
                }
                let snap = SnapshotRecord {
                    volume: volume.clone(),
                    name: name.to_string(),
                    root: head.root,
                    epoch: head.epoch,
                    created_at: now,
                };
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                    st.staging_tail,
                    st.index.clone(),
                    cur_head,
                    snap,
                )
            };
            next_index.snapshots.insert(name.to_string(), snap.clone());

            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    &[],
                    next_index,
                    Some(cur_head),
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, false))?;

            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, false);
            Ok(snap)
        })
    }

    fn get_snapshot<'a>(
        &'a self,
        volume: &'a VolumeId,
        name: &'a str,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            if *volume != st.volume_id || st.head.is_none() {
                return Err(Errno::ENOENT);
            }
            st.index.snapshots.get(name).cloned().ok_or(Errno::ENOENT)
        })
    }

    fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            if *volume != st.volume_id || st.head.is_none() {
                return Err(Errno::ENOENT);
            }
            Ok(st.index.snapshots.values().cloned().collect())
        })
    }

    fn delete_snapshot<'a>(&'a self, volume: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            validate_snapshot_name(name)?;
            let _guard = self.inner.io_lock.acquire().await;
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, mut next_index, cur_head) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if *volume != st.volume_id {
                    return Err(Errno::ENOENT);
                }
                let cur_head = st.head.clone().ok_or(Errno::ENOENT)?;
                if !st.index.snapshots.contains_key(name) {
                    return Err(Errno::ENOENT);
                }
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                    st.staging_tail,
                    st.index.clone(),
                    cur_head,
                )
            };
            next_index.snapshots.remove(name);

            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    &[],
                    next_index,
                    Some(cur_head),
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, false))?;

            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, false);
            Ok(())
        })
    }

    fn fork_volume<'a>(&'a self, _req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            let _guard = self.inner.io_lock.acquire().await;
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                if *volume != st.volume_id || st.head.is_none() {
                    return Err(Errno::ENOENT);
                }
                if st.active_writer.is_some() || !st.ro_pins.is_empty() {
                    return Err(Errno::EBUSY);
                }
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                )
            };
            let committed = self
                .persist_batch_and_superblock(
                    ARENA_START_OFFSET,
                    &[],
                    BlockStoreIndex::default(),
                    None,
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, false))?;
            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, true);
            st.head = None;
            Ok(())
        })
    }

    fn delete_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        only_if_unmodified_ephemeral: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let res = async {
                if self.inner.backing.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let _guard = self.inner.io_lock.acquire().await;
                let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno) = {
                    let st = self.inner.state.borrow();
                    if st.commit_uncertain {
                        return Err(Errno::EIO);
                    }
                    if lease.volume != st.volume_id {
                        return Err(Errno::ENOENT);
                    }
                    let cur = st.head.as_ref().ok_or(Errno::ENOENT)?;
                    if cur.incarnation != lease.incarnation
                        || cur.fence != lease.fence
                        || cur.epoch != lease.epoch
                    {
                        return Err(Errno::ESTALE);
                    }
                    if only_if_unmodified_ephemeral && (!cur.ephemeral_if_unmodified || cur.modified)
                    {
                        return Ok(false);
                    }
                    if !st.ro_pins.is_empty() {
                        return Err(Errno::EBUSY);
                    }
                    (
                        st.volume_id.clone(),
                        st.total_bytes,
                        st.sector_size,
                        st.active_slot,
                        st.seqno,
                    )
                };
                let committed = self
                    .persist_batch_and_superblock(
                        ARENA_START_OFFSET,
                        &[],
                        BlockStoreIndex::default(),
                        None,
                        vol_id,
                        total_bytes,
                        sector_size,
                        cur_slot,
                        cur_seqno,
                    )
                    .await
                    .map_err(|err| self.handle_persist_error(err, false))?;
                let mut st = self.inner.state.borrow_mut();
                st.apply_persisted(committed, true);
                st.head = None;
                Ok(true)
            }
            .await;
            drop(lease);
            res
        })
    }

    fn reformat_volume_with_lease<'a>(
        &'a self,
        lease: WriterLease,
        new_head: &'a VolumeHead,
        initial_nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let res = async {
                if self.inner.backing.is_read_only() {
                    return Err(Errno::EROFS);
                }
                if new_head.format_version != COWFS_FORMAT_VERSION {
                    return Err(Errno::EPROTONOSUPPORT);
                }
                let _guard = self.inner.io_lock.acquire().await;
                let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, cur_log_tail, replaced) = {
                    let st = self.inner.state.borrow();
                    if st.commit_uncertain {
                        return Err(Errno::EIO);
                    }
                    if lease.volume != st.volume_id || new_head.volume != st.volume_id {
                        return Err(Errno::EINVAL);
                    }
                    let cur = st.head.as_ref().ok_or(Errno::ENOENT)?;
                    if cur.incarnation != lease.incarnation
                        || cur.fence != lease.fence
                        || cur.epoch != lease.epoch
                    {
                        return Err(Errno::ESTALE);
                    }
                    if !st.ro_pins.is_empty() {
                        return Err(Errno::EBUSY);
                    }
                    if !initial_nodes.iter().any(|(d, _)| *d == new_head.root) {
                        return Err(Errno::EINVAL);
                    }
                    st.seqno.checked_add(2).ok_or(Errno::ENOSPC)?;
                    let mut replaced = new_head.clone();
                    replaced.incarnation = cur.incarnation.checked_add(1).ok_or(Errno::ENOSPC)?;
                    replaced.fence = 1;
                    replaced.epoch = 0;
                    (
                        st.volume_id.clone(),
                        st.total_bytes,
                        st.sector_size,
                        st.active_slot,
                        st.seqno,
                        st.log_tail,
                        replaced,
                    )
                };

                // Pre-validate `initial_nodes` and compute exact sector-aligned batch size before
                // touching any on-disk bytes.
                let batch_padded_len =
                    estimate_reformat_batch_padded_len(initial_nodes, sector_size)?;
                let compacted_end = ARENA_START_OFFSET
                    .checked_add(batch_padded_len)
                    .ok_or(Errno::ENOSPC)?;
                if compacted_end > total_bytes {
                    return Err(Errno::ENOSPC);
                }

                // Crash-safe out-of-place reformat (B10):
                // Never overwrite old live arena records at `[ARENA_START_OFFSET, cur_log_tail)`
                // while the currently active superblock still references them!
                //
                // 1. Preferred path: stage the new root + index past `max(cur_log_tail, compacted_end)`
                //    so Phase 1 is disjoint from BOTH the old live arena AND the compacted prefix,
                //    commit+flush the alternating superblock (`seqno + 1`), then compact into
                //    `ARENA_START_OFFSET` and commit+flush (`seqno + 2`).
                //    - Crash before Phase 1 superblock flush -> previous volume is 100% intact!
                //    - Crash during Phase 2 compaction -> newly reformatted volume is 100% intact!
                // 2. Fallback when free tail space fits `batch_padded_len` past `cur_log_tail`:
                //    commit once at `cur_log_tail` (previous volume stays 100% intact on crash
                //    before superblock flush).
                // 3. Full-arena fallback when `cur_log_tail + batch_padded_len > total_bytes`:
                //    commit+flush an empty-arena barrier superblock (`seqno + 1`, `head = None`,
                //    `index_len = 0`, `log_tail = ARENA_START_OFFSET`) BEFORE writing at offset
                //    `ARENA_START_OFFSET` and committing (`seqno + 2`), so no crash can ever brick
                //    the store with `EIO`.
                let preferred_stage = cur_log_tail.max(compacted_end);
                if preferred_stage
                    .checked_add(batch_padded_len)
                    .is_some_and(|end| end <= total_bytes)
                {
                    let committed1 = self
                        .persist_batch_and_superblock(
                            preferred_stage,
                            initial_nodes,
                            BlockStoreIndex::default(),
                            Some(replaced.clone()),
                            vol_id.clone(),
                            total_bytes,
                            sector_size,
                            cur_slot,
                            cur_seqno,
                        )
                        .await
                        .map_err(|err| self.handle_persist_error(err, false))?;
                    let slot1 = committed1.slot;
                    let seqno1 = committed1.seqno;
                    {
                        let mut st = self.inner.state.borrow_mut();
                        st.apply_persisted(committed1, true);
                        st.head = Some(replaced.clone());
                    }
                    if preferred_stage > ARENA_START_OFFSET {
                        match self
                            .persist_batch_and_superblock(
                                ARENA_START_OFFSET,
                                initial_nodes,
                                BlockStoreIndex::default(),
                                Some(replaced.clone()),
                                vol_id,
                                total_bytes,
                                sector_size,
                                slot1,
                                seqno1,
                            )
                            .await
                        {
                            Ok(committed2) => {
                                let mut st = self.inner.state.borrow_mut();
                                st.apply_persisted(committed2, false);
                            }
                            Err(PersistError::PreSuperblock(_)) => {}
                            Err(err @ PersistError::PostSuperblock { .. }) => {
                                return Err(self.handle_persist_error(err, false));
                            }
                        }
                    }
                    return Ok(replaced);
                }

                if cur_log_tail
                    .checked_add(batch_padded_len)
                    .is_some_and(|end| end <= total_bytes)
                {
                    let committed = self
                        .persist_batch_and_superblock(
                            cur_log_tail,
                            initial_nodes,
                            BlockStoreIndex::default(),
                            Some(replaced.clone()),
                            vol_id,
                            total_bytes,
                            sector_size,
                            cur_slot,
                            cur_seqno,
                        )
                        .await
                        .map_err(|err| self.handle_persist_error(err, false))?;
                    let mut st = self.inner.state.borrow_mut();
                    st.apply_persisted(committed, true);
                    st.head = Some(replaced.clone());
                    return Ok(replaced);
                }

                // Arena is too full to stage out-of-place: commit an empty-arena barrier
                // superblock first so offset `8192` is unreferenced before overwriting it.
                let barrier = self
                    .persist_batch_and_superblock(
                        ARENA_START_OFFSET,
                        &[],
                        BlockStoreIndex::default(),
                        None,
                        vol_id.clone(),
                        total_bytes,
                        sector_size,
                        cur_slot,
                        cur_seqno,
                    )
                    .await
                    .map_err(|err| self.handle_persist_error(err, false))?;
                let barrier_slot = barrier.slot;
                let barrier_seqno = barrier.seqno;
                {
                    let mut st = self.inner.state.borrow_mut();
                    st.apply_persisted(barrier, true);
                    st.head = None;
                }

                let committed = self
                    .persist_batch_and_superblock(
                        ARENA_START_OFFSET,
                        initial_nodes,
                        BlockStoreIndex::default(),
                        Some(replaced.clone()),
                        vol_id,
                        total_bytes,
                        sector_size,
                        barrier_slot,
                        barrier_seqno,
                    )
                    .await
                    .map_err(|err| self.handle_persist_error(err, false))?;
                let mut st = self.inner.state.borrow_mut();
                st.apply_persisted(committed, true);
                st.head = Some(replaced.clone());
                Ok(replaced)
            }
            .await;
            drop(lease);
            res
        })
    }

    fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async move {
            if exclusive {
                let mut st = self.inner.state.borrow_mut();
                if st.gc_exclusive || st.gc_shared > 0 || st.active_writer.is_some() {
                    return Err(Errno::EBUSY);
                }
                st.gc_exclusive = true;
                return Ok(Box::new(BlockGcGuard {
                    inner: Rc::clone(&self.inner),
                    exclusive: true,
                }) as Box<dyn GcLockGuard>);
            }
            poll_fn(|cx| {
                let mut st = self.inner.state.borrow_mut();
                if !st.gc_exclusive {
                    st.gc_shared = st.gc_shared.saturating_add(1);
                    Poll::Ready(Ok(Box::new(BlockGcGuard {
                        inner: Rc::clone(&self.inner),
                        exclusive: false,
                    }) as Box<dyn GcLockGuard>))
                } else {
                    st.gc_waiters.push(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await
        })
    }

    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            let mut roots = Vec::new();
            if let Some(ref h) = st.head {
                roots.push(GcRoot {
                    volume: st.volume_id.clone(),
                    root: h.root,
                    pinned_until: None,
                });
            }
            for snap in st.index.snapshots.values() {
                roots.push(GcRoot {
                    volume: st.volume_id.clone(),
                    root: snap.root,
                    pinned_until: None,
                });
            }
            for &root in st.ro_pins.values() {
                roots.push(GcRoot {
                    volume: st.volume_id.clone(),
                    root,
                    pinned_until: None,
                });
            }
            Ok(roots)
        })
    }

    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move {
            let st = self.inner.state.borrow();
            let mut ids: HashSet<PackId> = st
                .index
                .packs
                .keys()
                .map(|d| PackId(digest_to_hex(d)))
                .collect();
            for loc in st.index.blocks.values() {
                ids.insert(loc.pack_id.clone());
            }
            Ok(ids)
        })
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
        keep_nodes: &'a HashSet<Digest>,
        keep_packs: &'a HashSet<PackId>,
        _now: Timespec,
        _grace_window_secs: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async move {
            if self.inner.backing.is_read_only() {
                return Err(Errno::EROFS);
            }
            let _guard = self.inner.io_lock.acquire().await;
            let keep_pack_digests: HashSet<Digest> = keep_packs
                .iter()
                .filter_map(|p| digest_from_hex(&p.0).ok())
                .collect();
            let (vol_id, total_bytes, sector_size, cur_slot, cur_seqno, base_off, mut next_index, cur_head, removed) = {
                let st = self.inner.state.borrow();
                if st.commit_uncertain {
                    return Err(Errno::EIO);
                }
                let mut idx = st.index.clone();
                let prev_nodes = idx.nodes.len();
                let prev_blocks = idx.blocks.len();
                let mut protected = keep_nodes.clone();
                if let Some(ref h) = st.head {
                    protected.insert(h.root);
                }
                for snap in st.index.snapshots.values() {
                    protected.insert(snap.root);
                }
                for &r in st.ro_pins.values() {
                    protected.insert(r);
                }
                idx.nodes.retain(|d, _| protected.contains(d));
                let mut removed = Vec::new();
                idx.packs.retain(|d, _| {
                    if keep_pack_digests.contains(d) {
                        true
                    } else {
                        removed.push(PackId(digest_to_hex(d)));
                        false
                    }
                });
                idx.blocks.retain(|_, loc| keep_packs.contains(&loc.pack_id));
                if removed.is_empty() && idx.nodes.len() == prev_nodes && idx.blocks.len() == prev_blocks {
                    return Ok(Vec::new());
                }
                (
                    st.volume_id.clone(),
                    st.total_bytes,
                    st.sector_size,
                    st.active_slot,
                    st.seqno,
                    st.staging_tail,
                    idx,
                    st.head.clone(),
                    removed,
                )
            };
            next_index.receipts.clear();
            let committed = self
                .persist_batch_and_superblock(
                    base_off,
                    &[],
                    next_index,
                    cur_head,
                    vol_id,
                    total_bytes,
                    sector_size,
                    cur_slot,
                    cur_seqno,
                )
                .await
                .map_err(|err| self.handle_persist_error(err, false))?;
            let mut st = self.inner.state.borrow_mut();
            st.apply_persisted(committed, false);
            Ok(removed)
        })
    }
}

fn read_slice<'a>(bytes: &'a [u8], c: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = c.checked_add(len).ok_or(Errno::EIO)?;
    if end > bytes.len() {
        return Err(Errno::EIO);
    }
    let s = &bytes[*c..end];
    *c = end;
    Ok(s)
}

fn read_u16(bytes: &[u8], c: &mut usize) -> Result<u16> {
    let s = read_slice(bytes, c, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], c: &mut usize) -> Result<u32> {
    let s = read_slice(bytes, c, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], c: &mut usize) -> Result<u64> {
    let s = read_slice(bytes, c, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_digest(bytes: &[u8], c: &mut usize) -> Result<Digest> {
    CasDigest::from_slice(read_slice(bytes, c, CasDigest::LEN)?).map_err(|_| Errno::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{CowFs, CowFsConfig, CowFsOpenMode};
    use crate::fsck::verify_volume;
    use abi::fs::{SetAttr, WriteAt, XattrFlags};
    use std::io::Cursor;
    use vfs::{Cred, Filesystem, OpenOptions, now_or_never};

    fn test_now() -> Timespec {
        Timespec {
            sec: 1_765_000_000,
            nsec: 123,
        }
    }

    fn cfg(now: Timespec) -> CowFsConfig {
        CowFsConfig::local_browser(Rc::new(move || now))
    }

    #[test]
    fn block_store_rw_cowfs_snapshot_reopen_fallback_and_corruption_512_and_4096() {
        for sector_size in [512u32, 4096u32] {
            now_or_never(async move {
                let backing = Rc::new(MemBlockBacking::new(4 * 1024 * 1024, sector_size).unwrap());
                let vol = VolumeId("home-alice".into());
                let now = test_now();
                let admin = Cred::root();

                let store = Rc::new(format_block_store(backing.clone(), vol.clone()).await.unwrap());
                assert_eq!(store.seqno(), 1);
                assert_eq!(store.sector_size(), sector_size);
                assert!(backing.flush_count() >= 2);
                assert!(store.list_volumes().await.unwrap().is_empty());

                CowFs::format_volume(&*store, &*store, vol.clone(), 60001, 60001, 0o700, now)
                    .await
                    .unwrap();
                assert_eq!(store.seqno(), 2);

                let fs = CowFs::open(
                    store.clone(),
                    store.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg(now),
                )
                .await
                .unwrap();

                // Single active writer exclusion enforced.
                assert_eq!(
                    store
                        .acquire_writer(&vol, WriterMode::Exclusive)
                        .await
                        .err(),
                    Some(Errno::EBUSY)
                );

                // Create dir, inline file, large out-of-line packed file (96 KiB), chmod, xattr, unlink.
                let dir = fs.mkdir(&admin, &fs.root(), "docs", 0o755).await.unwrap();
                let mut rw = OpenOptions::new();
                rw.read(true).write(true);
                let (note, note_fd) = fs
                    .create(&admin, &dir.handle, "hello.txt", 0o644, &rw)
                    .await
                    .unwrap();
                fs.write_at(&note_fd, b"hello block cowfs", WriteAt::Offset(0))
                    .await
                    .unwrap();
                fs.release(&note_fd).await.unwrap();

                let chmod_attr = SetAttr {
                    mode: Some(0o600),
                    ..Default::default()
                };
                fs.setattr(&admin, &note.handle, &chmod_attr).await.unwrap();
                fs.setxattr(
                    &admin,
                    &note.handle,
                    "user.tag",
                    b"important",
                    XattrFlags::empty(),
                )
                .await
                .unwrap();
                fs.set_volume_role("home").await.unwrap();

                let (_big, big_fd) = fs
                    .create(&admin, &fs.root(), "big.bin", 0o640, &rw)
                    .await
                    .unwrap();
                let big_payload: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
                fs.write_at(&big_fd, &big_payload, WriteAt::Offset(0))
                    .await
                    .unwrap();
                fs.release(&big_fd).await.unwrap();

                let sym = fs
                    .symlink(&admin, &fs.root(), "latest", "docs/hello.txt")
                    .await
                    .unwrap();
                assert_eq!(fs.read_link(&admin, &sym.handle).await.unwrap(), "docs/hello.txt");

                let (_tmp, tmp_fd) = fs
                    .create(&admin, &fs.root(), "ephemeral.tmp", 0o600, &rw)
                    .await
                    .unwrap();
                fs.release(&tmp_fd).await.unwrap();
                fs.unlink(&admin, &fs.root(), "ephemeral.tmp").await.unwrap();

                // Commit tx group 1 and take snapshot "snap-v1".
                fs.commit_tx_group().await.unwrap();
                let snap = fs.create_snapshot("snap-v1").await.unwrap();
                assert_eq!(snap.name, "snap-v1");
                let flushes_after_snap = backing.flush_count();
                assert!(flushes_after_snap >= 6);

                // Commit tx group 2 mutating hello.txt (advances to alternating superblock slot!).
                let slot_before_v2 = store.active_superblock_slot();
                let seq_before_v2 = store.seqno();
                let note_fd2 = fs.open(&admin, &note.handle, &rw).await.unwrap();
                fs.set_len(&note_fd2, 0).await.unwrap();
                fs.write_at(&note_fd2, b"version-two-data!", WriteAt::Offset(0))
                    .await
                    .unwrap();
                fs.release(&note_fd2).await.unwrap();
                fs.commit_tx_group().await.unwrap();

                assert_ne!(store.active_superblock_slot(), slot_before_v2);
                assert_eq!(store.seqno(), seq_before_v2 + 1);
                let newer_slot = store.active_superblock_slot();

                fs.close_clean().await.unwrap();
                drop(fs);
                drop(store);

                // Reopen from raw backing bytes and verify full persistence + fsck + snapshot!
                let reopened_store = Rc::new(BlockStore::open(backing.clone()).await.unwrap());
                assert_eq!(reopened_store.seqno(), seq_before_v2 + 1);
                let report = verify_volume(&*reopened_store, &*reopened_store, &vol)
                    .await
                    .unwrap();
                assert!(report.ok, "fsck errors: {:?}", report.errors);

                let rfs = CowFs::open(
                    reopened_store.clone(),
                    reopened_store.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    cfg(now),
                )
                .await
                .unwrap();
                assert_eq!(rfs.volume_role().await.unwrap().as_deref(), Some("home"));
                assert_eq!(
                    rfs.lookup(&admin, &rfs.root(), "ephemeral.tmp").await.err(),
                    Some(Errno::ENOENT)
                );
                let rdir = rfs.lookup(&admin, &rfs.root(), "docs").await.unwrap();
                let rnote = rfs.lookup(&admin, &rdir.handle, "hello.txt").await.unwrap();
                assert_eq!(rnote.metadata.mode, 0o600);
                assert_eq!(
                    rfs.getxattr(&admin, &rnote.handle, "user.tag").await.unwrap(),
                    b"important"
                );
                let mut ro = OpenOptions::new();
                ro.read(true);
                let rfd = rfs.open(&admin, &rnote.handle, &ro).await.unwrap();
                let mut buf = vec![0u8; 64];
                let n = rfs.read_at(&rfd, &mut buf, 0).await.unwrap();
                assert_eq!(&buf[..n], b"version-two-data!");
                rfs.release(&rfd).await.unwrap();

                let rbig = rfs.lookup(&admin, &rfs.root(), "big.bin").await.unwrap();
                let rbig_fd = rfs.open(&admin, &rbig.handle, &ro).await.unwrap();
                let mut big_out = vec![0u8; big_payload.len()];
                let bn = rfs.read_at(&rbig_fd, &mut big_out, 0).await.unwrap();
                assert_eq!(bn, big_payload.len());
                assert_eq!(big_out, big_payload);
                rfs.release(&rbig_fd).await.unwrap();

                // Mount snapshot "snap-v1" and confirm pre-v2 content!
                let snap_fs = CowFs::open(
                    reopened_store.clone(),
                    reopened_store.clone(),
                    vol.clone(),
                    CowFsOpenMode::Snapshot("snap-v1".into()),
                    cfg(now),
                )
                .await
                .unwrap();
                let sdir = snap_fs.lookup(&admin, &snap_fs.root(), "docs").await.unwrap();
                let snote = snap_fs.lookup(&admin, &sdir.handle, "hello.txt").await.unwrap();
                let sfd = snap_fs.open(&admin, &snote.handle, &ro).await.unwrap();
                let sn = snap_fs.read_at(&sfd, &mut buf, 0).await.unwrap();
                assert_eq!(&buf[..sn], b"hello block cowfs");
                snap_fs.release(&sfd).await.unwrap();

                let packs = reopened_store.list_packs().await.unwrap();
                assert!(!packs.is_empty(), "96 KiB file must create at least one pack");
                let first_pack_dig = digest_from_hex(&packs[0].0).unwrap();
                let first_pack_off = reopened_store.inner.state.borrow().index.packs[&first_pack_dig].offset;
                let root_dig = reopened_store.read_head(&vol).await.unwrap().root;
                let root_off = reopened_store.inner.state.borrow().index.nodes[&root_dig].offset;
                drop(snap_fs);
                drop(rfs);
                drop(reopened_store);

                let clean_bytes = backing.borrow_bytes().to_vec();

                // 1. Corrupt NEWER superblock -> reopen cleanly falls back to prior superblock!
                let mut sb_corrupt = clean_bytes.clone();
                let newer_off = (newer_slot as usize) * SUPERBLOCK_SIZE;
                sb_corrupt[newer_off + 20] ^= 0xff;
                let fb_backing = Rc::new(MemBlockBacking::from_vec(sb_corrupt, sector_size).unwrap());
                let fb_store = Rc::new(BlockStore::open(fb_backing).await.unwrap());
                assert_eq!(fb_store.seqno(), seq_before_v2);
                assert_eq!(fb_store.active_superblock_slot(), slot_before_v2);
                let fb_fs = CowFs::open(
                    fb_store.clone(),
                    fb_store.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    cfg(now),
                )
                .await
                .unwrap();
                let fdir = fb_fs.lookup(&admin, &fb_fs.root(), "docs").await.unwrap();
                let fnote = fb_fs.lookup(&admin, &fdir.handle, "hello.txt").await.unwrap();
                let ffd = fb_fs.open(&admin, &fnote.handle, &ro).await.unwrap();
                let fn_read = fb_fs.read_at(&ffd, &mut buf, 0).await.unwrap();
                assert_eq!(&buf[..fn_read], b"hello block cowfs");
                fb_fs.release(&ffd).await.unwrap();

                // 2. Corrupt pack payload -> read_pack_range & CowFs read return Errno::EIO!
                let mut pack_corrupt = clean_bytes.clone();
                pack_corrupt[first_pack_off as usize + RECORD_HEADER_BYTES + 17] ^= 0x01;
                let pc_backing =
                    Rc::new(MemBlockBacking::from_vec(pack_corrupt, sector_size).unwrap());
                let pc_store = Rc::new(BlockStore::open(pc_backing).await.unwrap());
                assert_eq!(
                    pc_store.read_pack_range(&packs[0], 0, 16).await.err(),
                    Some(Errno::EIO)
                );
                let pc_fs = CowFs::open(
                    pc_store.clone(),
                    pc_store.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    cfg(now),
                )
                .await
                .unwrap();
                let pbig = pc_fs.lookup(&admin, &pc_fs.root(), "big.bin").await.unwrap();
                let pfd = pc_fs.open(&admin, &pbig.handle, &ro).await.unwrap();
                assert_eq!(
                    pc_fs.read_at(&pfd, &mut big_out, 0).await.err(),
                    Some(Errno::EIO)
                );
                pc_fs.release(&pfd).await.unwrap();

                // 3. Corrupt node payload -> get_node returns Errno::EIO!
                let mut node_corrupt = clean_bytes.clone();
                node_corrupt[root_off as usize + RECORD_HEADER_BYTES + 3] ^= 0x80;
                let nc_backing =
                    Rc::new(MemBlockBacking::from_vec(node_corrupt, sector_size).unwrap());
                let nc_store = BlockStore::open(nc_backing).await.unwrap();
                assert_eq!(nc_store.get_node(&root_dig).await.err(), Some(Errno::EIO));

                // 4. Corrupt BOTH superblocks -> open returns Errno::EIO!
                let mut both_corrupt = clean_bytes;
                both_corrupt[16] ^= 0xff;
                both_corrupt[SUPERBLOCK_SIZE + 16] ^= 0xff;
                let bc_backing =
                    Rc::new(MemBlockBacking::from_vec(both_corrupt, sector_size).unwrap());
                assert_eq!(BlockStore::open(bc_backing).await.err(), Some(Errno::EIO));
            })
            .unwrap();
        }
    }

    #[test]
    fn block_store_enospc_ro_backing_takeover_and_sync_adapter() {
        now_or_never(async {
            // Tiny 32 KiB store: format + commit small file, then exhaust space with ENOSPC.
            let backing = Rc::new(MemBlockBacking::new(32 * 1024, 512).unwrap());
            let vol = VolumeId("tiny-home".into());
            let now = test_now();
            let admin = Cred::root();
            let store = Rc::new(format_block_store(backing.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();

            // Pack > 32 KiB fails with ENOSPC leaving committed superblock & head intact!
            let mut pb = cowtree::PackBuilder::new();
            let payload = vec![0x42u8; 40 * 1024];
            pb.push(sha384(&payload), &payload).unwrap();
            let built = pb.finish().unwrap().pop().unwrap();
            let seq_before = store.seqno();
            assert_eq!(
                store.write_pack(&built.pack_id, &built.bytes).await.err(),
                Some(Errno::ENOSPC)
            );
            assert_eq!(store.seqno(), seq_before);

            // ForceTakeover bumps fence durably and fences prior lease with ESTALE.
            let lease1 = store
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let lease2 = store
                .acquire_writer(&vol, WriterMode::ForceTakeover)
                .await
                .unwrap();
            assert_eq!(lease2.fence, lease1.fence + 1);
            let mut stale = lease1;
            assert_eq!(store.renew_writer(&mut stale).await.err(), Some(Errno::ESTALE));
            drop(stale);
            drop(lease2);

            // RO backing rejects writes with EROFS while allowing RO reads.
            backing.set_read_only(true);
            assert_eq!(
                store
                    .acquire_writer(&vol, WriterMode::Exclusive)
                    .await
                    .err(),
                Some(Errno::EROFS)
            );
            assert_eq!(
                store.write_pack(&built.pack_id, &built.bytes).await.err(),
                Some(Errno::EROFS)
            );
            let rhead = store.read_head(&vol).await.unwrap();
            assert_eq!(rhead.volume, vol);

            // SyncBlockBacking<Cursor<Vec<u8>>> round-trip.
            let sync_backing = Rc::new(
                SyncBlockBacking::new(Cursor::new(vec![0u8; 256 * 1024]), 256 * 1024, 4096, false)
                    .unwrap(),
            );
            let svol = VolumeId("sync-vol".into());
            let sstore = Rc::new(format_block_store(sync_backing.clone(), svol.clone()).await.unwrap());
            CowFs::format_volume(&*sstore, &*sstore, svol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let sfs = CowFs::open(
                sstore.clone(),
                sstore.clone(),
                svol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg(now),
            )
            .await
            .unwrap();
            let mut rw = OpenOptions::new();
            rw.read(true).write(true);
            let (_, ok_fd) = sfs
                .create(&admin, &sfs.root(), "ok", 0o644, &rw)
                .await
                .unwrap();
            sfs.release(&ok_fd).await.unwrap();
            sfs.commit_tx_group().await.unwrap();
            sfs.close_clean().await.unwrap();
            drop(sfs);
            drop(sstore);

            let sstore2 = Rc::new(open_block_store(sync_backing).await.unwrap());
            let sfs2 = CowFs::open(
                sstore2.clone(),
                sstore2.clone(),
                svol,
                CowFsOpenMode::ReadOnly,
                cfg(now),
            )
            .await
            .unwrap();
            assert!(sfs2.lookup(&admin, &sfs2.root(), "ok").await.is_ok());
        })
        .unwrap();
    }

    #[test]
    fn reformat_volume_crash_safety_never_bricks_previous_volume() {
        use std::cell::Cell;

        struct FaultBacking {
            inner: Rc<MemBlockBacking>,
            fail_write_at_call: Cell<Option<usize>>,
            write_calls: Cell<usize>,
            fail_flush_at_call: Cell<Option<usize>>,
            flush_calls: Cell<usize>,
        }

        impl FaultBacking {
            fn new(inner: Rc<MemBlockBacking>) -> Self {
                Self {
                    inner,
                    fail_write_at_call: Cell::new(None),
                    write_calls: Cell::new(0),
                    fail_flush_at_call: Cell::new(None),
                    flush_calls: Cell::new(0),
                }
            }
        }

        impl BlockBacking for FaultBacking {
            fn byte_len(&self) -> u64 {
                self.inner.byte_len()
            }
            fn sector_size(&self) -> u32 {
                self.inner.sector_size()
            }
            fn is_read_only(&self) -> bool {
                self.inner.is_read_only()
            }
            fn read_at<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> BoxFuture<'a, usize> {
                self.inner.read_at(offset, buf)
            }
            fn write_at<'a>(&'a self, offset: u64, buf: &'a [u8]) -> BoxFuture<'a, usize> {
                let idx = self.write_calls.get() + 1;
                self.write_calls.set(idx);
                if self.fail_write_at_call.get() == Some(idx) {
                    return Box::pin(async { Err(Errno::EIO) });
                }
                self.inner.write_at(offset, buf)
            }
            fn flush(&self) -> BoxFuture<'_, ()> {
                let idx = self.flush_calls.get() + 1;
                self.flush_calls.set(idx);
                if self.fail_flush_at_call.get() == Some(idx) {
                    return Box::pin(async { Err(Errno::EIO) });
                }
                self.inner.flush()
            }
        }

        now_or_never(async {
            let vol = VolumeId("reformat-crash-vol".into());
            let now = test_now();
            let admin = Cred::root();
            let base_mem = Rc::new(MemBlockBacking::new(256 * 1024, 4096).unwrap());
            let store = Rc::new(format_block_store(base_mem.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();

            // Write & commit an existing valid file so the old volume has live arena data at offset 8192+.
            let fs = CowFs::open(
                store.clone(),
                store.clone(),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg(now),
            )
            .await
            .unwrap();
            let mut rw = OpenOptions::new();
            rw.read(true).write(true);
            let (_, fd) = fs
                .create(&admin, &fs.root(), "keep.txt", 0o644, &rw)
                .await
                .unwrap();
            fs.write_at(&fd, b"precious-old-data", WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&fd).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            fs.close_clean().await.unwrap();
            drop(fs);
            drop(store);

            let before_bytes = base_mem.borrow_bytes().to_vec();

            // Build valid empty replacement initial nodes (RootObject + `@` subvol root leaf)
            // to pass to `reformat_volume_with_lease`.
            let fresh_mem = Rc::new(MemBlockBacking::new(64 * 1024, 4096).unwrap());
            let fresh_store =
                Rc::new(format_block_store(fresh_mem.clone(), vol.clone()).await.unwrap());
            let new_head = CowFs::format_volume(&*fresh_store, &*fresh_store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let root_bytes = fresh_store.get_node(&new_head.root).await.unwrap();
            let root_obj =
                cowtree::RootObject::decode_verified(&new_head.root, &root_bytes).unwrap();
            let mut initial_nodes = vec![(new_head.root, root_bytes)];
            for &sub_dig in root_obj.subvols.values() {
                let sub_bytes = fresh_store.get_node(&sub_dig).await.unwrap();
                initial_nodes.push((sub_dig, sub_bytes));
            }

            // 1. Inject I/O error on Phase-1 superblock write (write call #2: arena wrote to free tail, SB failed).
            let mem1 = Rc::new(MemBlockBacking::from_vec(before_bytes.clone(), 4096).unwrap());
            let fault1 = Rc::new(FaultBacking::new(mem1.clone()));
            let store1 = Rc::new(BlockStore::open(fault1.clone()).await.unwrap());
            let lease1 = store1
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            fault1.write_calls.set(0);
            fault1.fail_write_at_call.set(Some(2));
            assert_eq!(
                store1
                    .reformat_volume_with_lease(lease1, &new_head, &initial_nodes)
                    .await
                    .err(),
                Some(Errno::EIO)
            );
            drop(store1);

            // Reopen from raw disk bytes: previous volume MUST remain 100% intact and readable!
            let rec1 = Rc::new(BlockStore::open(mem1.clone()).await.unwrap());
            let report1 = verify_volume(&*rec1, &*rec1, &vol).await.unwrap();
            assert!(report1.ok, "old volume corrupted after failed reformat: {:?}", report1.errors);
            let rfs1 = CowFs::open(rec1.clone(), rec1.clone(), vol.clone(), CowFsOpenMode::ReadOnly, cfg(now))
                .await
                .unwrap();
            let keep = rfs1.lookup(&admin, &rfs1.root(), "keep.txt").await.unwrap();
            let mut ro = OpenOptions::new();
            ro.read(true);
            let rfd = rfs1.open(&admin, &keep.handle, &ro).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = rfs1.read_at(&rfd, &mut buf, 0).await.unwrap();
            assert_eq!(&buf[..n], b"precious-old-data");
            rfs1.release(&rfd).await.unwrap();
            drop(rfs1);
            drop(rec1);

            // 2. Inject I/O error during Phase-2 compaction write (write call #3, AFTER Phase-1 SB committed).
            let mem2 = Rc::new(MemBlockBacking::from_vec(before_bytes.clone(), 4096).unwrap());
            let fault2 = Rc::new(FaultBacking::new(mem2.clone()));
            let store2 = Rc::new(BlockStore::open(fault2.clone()).await.unwrap());
            let lease2 = store2
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            fault2.write_calls.set(0);
            fault2.fail_write_at_call.set(Some(3));
            let replaced2 = store2
                .reformat_volume_with_lease(lease2, &new_head, &initial_nodes)
                .await
                .unwrap();
            assert_eq!(replaced2.root, new_head.root);
            drop(store2);

            let rec2 = Rc::new(BlockStore::open(mem2.clone()).await.unwrap());
            let report2 = verify_volume(&*rec2, &*rec2, &vol).await.unwrap();
            assert!(report2.ok, "reformatted volume failed fsck after Phase-2 fault: {:?}", report2.errors);
            let rfs2 = CowFs::open(rec2.clone(), rec2.clone(), vol.clone(), CowFsOpenMode::ReadOnly, cfg(now))
                .await
                .unwrap();
            assert_eq!(
                rfs2.lookup(&admin, &rfs2.root(), "keep.txt").await.err(),
                Some(Errno::ENOENT)
            );
            drop(rfs2);
            drop(rec2);

            // 3. Healthy reformat succeeds AND compacts cleanly back to offset 8192.
            let mem3 = Rc::new(MemBlockBacking::from_vec(before_bytes, 4096).unwrap());
            let store3 = Rc::new(BlockStore::open(mem3.clone()).await.unwrap());
            let tail_before = store3.used_bytes();
            let lease3 = store3
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let replaced3 = store3
                .reformat_volume_with_lease(lease3, &new_head, &initial_nodes)
                .await
                .unwrap();
            assert_eq!(replaced3.root, new_head.root);
            assert!(store3.used_bytes() <= tail_before);
            drop(store3);

            let rec3 = Rc::new(BlockStore::open(mem3).await.unwrap());
            let report3 = verify_volume(&*rec3, &*rec3, &vol).await.unwrap();
            assert!(report3.ok, "healthy reformat fsck errors: {:?}", report3.errors);
        })
        .unwrap();
    }

    #[test]
    fn open_refuses_silent_downgrade_past_checksum_valid_newer_block_store_version() {
        now_or_never(async {
            let vol = VolumeId("ver-downgrade-vol".into());
            let now = test_now();
            let backing = Rc::new(MemBlockBacking::new(64 * 1024, 4096).unwrap());
            let store = Rc::new(format_block_store(backing.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let active_slot = store.active_superblock_slot();
            let active_seqno = store.seqno();
            drop(store);

            let clean = backing.borrow_bytes().to_vec();
            let other_slot = 1 - active_slot;
            let other_off = (other_slot as usize) * SUPERBLOCK_SIZE;
            let active_off = (active_slot as usize) * SUPERBLOCK_SIZE;

            // Construct a checksum-valid newer `BLOCK_STORE_VERSION` (v2) superblock with higher seqno
            // in the alternate slot while the active slot remains valid v1.
            let mut upgraded = clean.clone();
            let mut newer_sb = [0u8; SUPERBLOCK_SIZE];
            newer_sb.copy_from_slice(&clean[active_off..active_off + SUPERBLOCK_SIZE]);
            newer_sb[8..12].copy_from_slice(&(BLOCK_STORE_VERSION + 1).to_be_bytes());
            newer_sb[16..24].copy_from_slice(&(active_seqno + 1).to_be_bytes());
            let csum = sha384(&newer_sb[..SUPERBLOCK_CSUM_OFFSET]);
            newer_sb[SUPERBLOCK_CSUM_OFFSET..].copy_from_slice(csum.as_slice());
            upgraded[other_off..other_off + SUPERBLOCK_SIZE].copy_from_slice(&newer_sb);

            let upgraded_backing = Rc::new(MemBlockBacking::from_vec(upgraded, 4096).unwrap());
            assert_eq!(
                BlockStore::open(upgraded_backing).await.err(),
                Some(Errno::EPROTONOSUPPORT)
            );

            // Contrast: an UNVERIFIED bit-flip in `version` (bad SHA-384 checksum) on the alternate
            // slot must still fall back cleanly to the valid v1 active slot!
            let mut corrupted = clean;
            corrupted[other_off + 8..other_off + 12]
                .copy_from_slice(&(BLOCK_STORE_VERSION + 1).to_be_bytes());
            let corrupted_backing = Rc::new(MemBlockBacking::from_vec(corrupted, 4096).unwrap());
            let reopened = BlockStore::open(corrupted_backing).await.unwrap();
            assert_eq!(reopened.seqno(), active_seqno);
            assert_eq!(reopened.active_superblock_slot(), active_slot);
        })
        .unwrap();
    }

    #[test]
    fn sync_block_backing_completes_short_unaligned_reads_and_writes() {
        struct ShortIoStream {
            inner: std::io::Cursor<Vec<u8>>,
            max_chunk: usize,
        }
        impl Read for ShortIoStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let cap = buf.len().min(self.max_chunk);
                self.inner.read(&mut buf[..cap])
            }
        }
        impl Write for ShortIoStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let cap = buf.len().min(self.max_chunk);
                self.inner.write(&buf[..cap])
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.inner.flush()
            }
        }
        impl Seek for ShortIoStream {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }

        now_or_never(async {
            let stream = ShortIoStream {
                inner: std::io::Cursor::new(vec![0u8; 64 * 1024]),
                max_chunk: 13,
            };
            let backing = Rc::new(SyncBlockBacking::new(stream, 64 * 1024, 4096, false).unwrap());
            let vol = VolumeId("short-io-vol".into());
            let now = test_now();
            let store = Rc::new(format_block_store(backing.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let report = verify_volume(&*store, &*store, &vol).await.unwrap();
            assert!(report.ok, "short-I/O volume fsck failed: {:?}", report.errors);
        })
        .unwrap();
    }

    #[test]
    fn failed_commit_and_force_takeover_reclaim_abandoned_staging() {
        now_or_never(async {
            let vol = VolumeId("staging-cleanup-vol".into());
            let now = test_now();
            let backing = Rc::new(MemBlockBacking::new(128 * 1024, 4096).unwrap());
            let store = Rc::new(format_block_store(backing.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();

            let lease1 = store
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let base_tail = store.inner.state.borrow().log_tail;

            let orphan_bytes = vec![0x55u8; 4096];
            let orphan_dig = sha384(&orphan_bytes);
            store
                .stage_objects(&[(orphan_dig, orphan_bytes)], &[], &[], now)
                .await
                .unwrap();
            assert!(store.inner.state.borrow().staging_tail > base_tail);
            assert!(store.inner.state.borrow().staged_nodes.contains_key(&orphan_dig));

            // R2-L3: ForceTakeover reclaims abandoned staging (`base_off = log_tail`, clears maps).
            let lease2 = store
                .acquire_writer(&vol, WriterMode::ForceTakeover)
                .await
                .unwrap();
            {
                let st = store.inner.state.borrow();
                assert!(st.staged_nodes.is_empty());
                assert!(st.staged_packs.is_empty());
                assert!(st.staged_blocks.is_empty());
                assert_eq!(st.staging_tail, st.log_tail);
            }
            drop(lease1);
            drop(lease2);

            // R2-L3: Failed `commit_head` resets `staging_tail` and clears staged maps.
            struct FaultBacking {
                inner: Rc<MemBlockBacking>,
                write_calls: std::cell::Cell<usize>,
                fail_write_at_call: std::cell::Cell<Option<usize>>,
            }
            impl FaultBacking {
                fn new(inner: Rc<MemBlockBacking>) -> Self {
                    Self {
                        inner,
                        write_calls: std::cell::Cell::new(0),
                        fail_write_at_call: std::cell::Cell::new(None),
                    }
                }
            }
            impl BlockBacking for FaultBacking {
                fn byte_len(&self) -> u64 {
                    self.inner.byte_len()
                }
                fn sector_size(&self) -> u32 {
                    self.inner.sector_size()
                }
                fn is_read_only(&self) -> bool {
                    self.inner.is_read_only()
                }
                fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
                    self.inner.read_at(offset, dst)
                }
                fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
                    let call = self.write_calls.get() + 1;
                    self.write_calls.set(call);
                    if self.fail_write_at_call.get() == Some(call) {
                        return Box::pin(async { Err(Errno::EIO) });
                    }
                    self.inner.write_at(offset, src)
                }
                fn flush(&self) -> BoxFuture<'_, ()> {
                    self.inner.flush()
                }
            }
            let mem2 = Rc::new(MemBlockBacking::new(128 * 1024, 4096).unwrap());
            let fault = Rc::new(FaultBacking::new(mem2.clone()));
            let store2 = Rc::new(format_block_store(fault.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store2, &*store2, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let head = store2.read_head(&vol).await.unwrap();
            let log_before = store2.inner.state.borrow().log_tail;
            let staged_bytes = vec![0x77u8; 4096];
            let staged_dig = sha384(&staged_bytes);
            store2
                .stage_objects(&[(staged_dig, staged_bytes)], &[], &[], now)
                .await
                .unwrap();
            assert!(store2.inner.state.borrow().staging_tail > log_before);

            fault.write_calls.set(0);
            fault.fail_write_at_call.set(Some(1));
            let err = store2
                .commit_head(&CommitRequest {
                    volume: vol.clone(),
                    expected_incarnation: head.incarnation,
                    expected_fence: head.fence,
                    expected_epoch: head.epoch,
                    op_id: [9u8; 16],
                    new_root: head.root,
                    put_nodes: vec![],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap_err();
            assert_eq!(err, Errno::EIO);
            {
                let st = store2.inner.state.borrow();
                assert_eq!(st.staging_tail, st.log_tail);
                assert!(st.staged_nodes.is_empty());
                assert!(st.staged_packs.is_empty());
                assert!(st.staged_blocks.is_empty());
            }
        })
        .unwrap();
    }

    #[test]
    fn r3_h13_indeterminate_flush_failure_never_rewinds_staging_or_corrupts_commit() {
        struct FlushFaultBacking {
            inner: Rc<MemBlockBacking>,
            flush_calls: std::cell::Cell<usize>,
            fail_flush_at_call: std::cell::Cell<Option<usize>>,
            writes_after_fault: std::cell::Cell<usize>,
            fault_fired: std::cell::Cell<bool>,
        }
        impl FlushFaultBacking {
            fn new(inner: Rc<MemBlockBacking>) -> Self {
                Self {
                    inner,
                    flush_calls: std::cell::Cell::new(0),
                    fail_flush_at_call: std::cell::Cell::new(None),
                    writes_after_fault: std::cell::Cell::new(0),
                    fault_fired: std::cell::Cell::new(false),
                }
            }
        }
        impl BlockBacking for FlushFaultBacking {
            fn byte_len(&self) -> u64 {
                self.inner.byte_len()
            }
            fn sector_size(&self) -> u32 {
                self.inner.sector_size()
            }
            fn is_read_only(&self) -> bool {
                self.inner.is_read_only()
            }
            fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
                self.inner.read_at(offset, dst)
            }
            fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
                if self.fault_fired.get() {
                    self.writes_after_fault
                        .set(self.writes_after_fault.get() + 1);
                }
                self.inner.write_at(offset, src)
            }
            fn flush(&self) -> BoxFuture<'_, ()> {
                let call = self.flush_calls.get() + 1;
                self.flush_calls.set(call);
                if self.fail_flush_at_call.get() == Some(call) {
                    self.fault_fired.set(true);
                    return Box::pin(async { Err(Errno::EIO) });
                }
                self.inner.flush()
            }
        }

        now_or_never(async {
            let vol = VolumeId("r3-h13-indeterminate".into());
            let now = test_now();
            let admin = Cred::root();

            // 1. `commit_head` failing on post-superblock final `flush()` (flush #2 of persist):
            //    MUST NOT rewind `staging_tail` to old `log_tail`, MUST poison store until reopen,
            //    and MUST reject subsequent `write_pack` before any bytes touch the arena!
            {
                let mem = Rc::new(MemBlockBacking::new(512 * 1024, 4096).unwrap());
                let fault = Rc::new(FlushFaultBacking::new(mem.clone()));
                let store = Rc::new(format_block_store(fault.clone(), vol.clone()).await.unwrap());
                CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                    .await
                    .unwrap();

                let fs = CowFs::open(
                    store.clone(),
                    store.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg(now),
                )
                .await
                .unwrap();

                let mut rw = OpenOptions::new();
                rw.read(true).write(true);
                let (_e, fd) = fs.create(&admin, &fs.root(), "doc.txt", 0o644, &rw).await.unwrap();
                let payload = vec![0xABu8; 24 * 1024]; // triggers out-of-line pack write during commit
                fs.write_at(&fd, &payload, WriteAt::Offset(0)).await.unwrap();
                fs.release(&fd).await.unwrap();

                let log_before = store.inner.state.borrow().log_tail;
                let seq_before = store.seqno();

                // `commit_tx_group` calls `write_pack` (1 flush), then `commit_head` ->
                // `persist_batch_and_superblock` pre-sb flush (flush #2), superblock write,
                // final post-sb flush (flush #3 -> FAIL!).
                fault.flush_calls.set(0);
                fault.fail_flush_at_call.set(Some(3));
                assert_eq!(fs.commit_tx_group().await, Err(Errno::EIO));

                {
                    let st = store.inner.state.borrow();
                    assert!(
                        st.commit_uncertain,
                        "post-superblock flush failure must mark store commit_uncertain"
                    );
                    assert!(
                        st.staging_tail > log_before,
                        "post-superblock flush failure must NEVER rewind staging_tail to old log_tail"
                    );
                }

                // Subsequent `write_pack` MUST fail with EIO and perform ZERO disk writes!
                let mut pb = cowtree::PackBuilder::new();
                let junk = vec![0xCDu8; 8 * 1024];
                pb.push(sha384(&junk), &junk).unwrap();
                let built = pb.finish().unwrap().pop().unwrap();
                assert_eq!(
                    store.write_pack(&built.pack_id, &built.bytes).await.err(),
                    Some(Errno::EIO)
                );
                assert_eq!(
                    fault.writes_after_fault.get(),
                    0,
                    "poisoned store must not overwrite any bytes after post-superblock fault"
                );
                drop(fs);
                drop(store);

                // Reopening from backing recovers the newer committed superblock cleanly with full integrity!
                let reopened = Rc::new(open_block_store(mem.clone()).await.unwrap());
                assert_eq!(reopened.seqno(), seq_before + 1);
                let report = verify_volume(&*reopened, &*reopened, &vol).await.unwrap();
                assert!(report.ok, "reopened fsck failed: {:?}", report.errors);
                let fs2 = CowFs::open(
                    reopened.clone(),
                    reopened.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    cfg(now),
                )
                .await
                .unwrap();
                let entry = fs2.lookup(&admin, &fs2.root(), "doc.txt").await.unwrap();
                let mut ro = OpenOptions::new();
                ro.read(true);
                let rfd = fs2.open(&admin, &entry.handle, &ro).await.unwrap();
                let mut got = vec![0u8; payload.len()];
                let n = fs2.read_at(&rfd, &mut got, 0).await.unwrap();
                fs2.release(&rfd).await.unwrap();
                assert_eq!(n, payload.len());
                assert_eq!(got, payload);
            }

            // 2. `create_snapshot` failing on post-superblock final `flush()` (flush #2 of persist):
            //    MUST advance high-water `staging_tail`, poison store, refuse `write_pack`, and
            //    preserve the on-disk snapshot across reopen!
            {
                let mem = Rc::new(MemBlockBacking::new(256 * 1024, 4096).unwrap());
                let fault = Rc::new(FlushFaultBacking::new(mem.clone()));
                let store = Rc::new(format_block_store(fault.clone(), vol.clone()).await.unwrap());
                CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                    .await
                    .unwrap();
                let head = store.read_head(&vol).await.unwrap();
                let tail_before = store.inner.state.borrow().staging_tail;

                fault.flush_calls.set(0);
                fault.fail_flush_at_call.set(Some(2));
                assert_eq!(
                    store
                        .create_snapshot(&vol, "snap-indeterminate", &head, now)
                        .await
                        .err(),
                    Some(Errno::EIO)
                );
                {
                    let st = store.inner.state.borrow();
                    assert!(st.commit_uncertain);
                    assert!(st.staging_tail > tail_before);
                }

                let mut pb = cowtree::PackBuilder::new();
                let junk = vec![0xEFu8; 8 * 1024];
                pb.push(sha384(&junk), &junk).unwrap();
                let built = pb.finish().unwrap().pop().unwrap();
                assert_eq!(
                    store.write_pack(&built.pack_id, &built.bytes).await.err(),
                    Some(Errno::EIO)
                );
                assert_eq!(fault.writes_after_fault.get(), 0);
                drop(store);

                let reopened = Rc::new(open_block_store(mem.clone()).await.unwrap());
                let snap = reopened
                    .get_snapshot(&vol, "snap-indeterminate")
                    .await
                    .unwrap();
                assert_eq!(snap.root, head.root);
                let report = verify_volume(&*reopened, &*reopened, &vol).await.unwrap();
                assert!(report.ok, "reopened snapshot fsck failed: {:?}", report.errors);
            }
        })
        .unwrap();
    }

    #[test]
    fn r3_h13_failed_force_takeover_preserves_active_writer_staged_area() {
        struct TakeoverFaultBacking {
            inner: Rc<MemBlockBacking>,
            write_calls: std::cell::Cell<usize>,
            fail_write_at_call: std::cell::Cell<Option<usize>>,
            flush_calls: std::cell::Cell<usize>,
            fail_flush_at_call: std::cell::Cell<Option<usize>>,
        }
        impl TakeoverFaultBacking {
            fn new(inner: Rc<MemBlockBacking>) -> Self {
                Self {
                    inner,
                    write_calls: std::cell::Cell::new(0),
                    fail_write_at_call: std::cell::Cell::new(None),
                    flush_calls: std::cell::Cell::new(0),
                    fail_flush_at_call: std::cell::Cell::new(None),
                }
            }
        }
        impl BlockBacking for TakeoverFaultBacking {
            fn byte_len(&self) -> u64 {
                self.inner.byte_len()
            }
            fn sector_size(&self) -> u32 {
                self.inner.sector_size()
            }
            fn is_read_only(&self) -> bool {
                self.inner.is_read_only()
            }
            fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
                self.inner.read_at(offset, dst)
            }
            fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
                let call = self.write_calls.get() + 1;
                self.write_calls.set(call);
                if self.fail_write_at_call.get() == Some(call) {
                    return Box::pin(async { Err(Errno::EIO) });
                }
                self.inner.write_at(offset, src)
            }
            fn flush(&self) -> BoxFuture<'_, ()> {
                let call = self.flush_calls.get() + 1;
                self.flush_calls.set(call);
                if self.fail_flush_at_call.get() == Some(call) {
                    return Box::pin(async { Err(Errno::EIO) });
                }
                self.inner.flush()
            }
        }

        now_or_never(async {
            let vol = VolumeId("r3-h13-takeover".into());
            let now = test_now();
            let mem = Rc::new(MemBlockBacking::new(256 * 1024, 4096).unwrap());
            let fault = Rc::new(TakeoverFaultBacking::new(mem.clone()));
            let store = Rc::new(format_block_store(fault.clone(), vol.clone()).await.unwrap());
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();

            // Active writer holds lease1 and stages both a pack and a node beyond `log_tail`.
            let lease1 = store
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let head = lease1.head.clone();

            let mut pb = cowtree::PackBuilder::new();
            let block_payload = vec![0x33u8; 8 * 1024];
            let block_dig = sha384(&block_payload);
            pb.push(block_dig, &block_payload).unwrap();
            let built_pack = pb.finish().unwrap().pop().unwrap();
            let pack_meta = store
                .write_pack(&built_pack.pack_id, &built_pack.bytes)
                .await
                .unwrap();

            let staged_node_bytes = vec![0x44u8; 4096];
            let staged_node_dig = sha384(&staged_node_bytes);
            store
                .stage_objects(
                    &[(staged_node_dig, staged_node_bytes.clone())],
                    std::slice::from_ref(&pack_meta),
                    &[],
                    now,
                )
                .await
                .unwrap();

            let staging_before = store.inner.state.borrow().staging_tail;
            let active_writer_before = store.inner.state.borrow().active_writer;

            // Inject pre-superblock `flush()` failure during `ForceTakeover` (index batch write
            // succeeds at `st.staging_tail`, then pre-sb flush fails with `EIO`!):
            // MUST NOT clobber `[log_tail..staging_tail)` or clear staged maps!
            fault.flush_calls.set(0);
            fault.fail_flush_at_call.set(Some(1));
            assert_eq!(
                store
                    .acquire_writer(&vol, WriterMode::ForceTakeover)
                    .await
                    .err(),
                Some(Errno::EIO)
            );
            fault.fail_flush_at_call.set(None);

            // Verify existing active writer state and staged data are 100% intact and uncorrupted!
            {
                let st = store.inner.state.borrow();
                assert!(!st.commit_uncertain);
                assert_eq!(st.staging_tail, staging_before);
                assert_eq!(st.active_writer, active_writer_before);
                assert!(st.staged_nodes.contains_key(&staged_node_dig));
                assert!(st
                    .staged_packs
                    .contains_key(&digest_from_hex(&built_pack.pack_id.0).unwrap()));
            }
            assert_eq!(
                store.get_node(&staged_node_dig).await.unwrap(),
                staged_node_bytes
            );
            assert_eq!(
                store
                    .read_pack_range(&built_pack.pack_id, 0, built_pack.bytes.len() as u32)
                    .await
                    .unwrap(),
                built_pack.bytes
            );

            // Active writer's lease is STILL valid and can commit its staged pack cleanly!
            let committed = store
                .commit_head(&CommitRequest {
                    volume: vol.clone(),
                    expected_incarnation: head.incarnation,
                    expected_fence: head.fence,
                    expected_epoch: head.epoch,
                    op_id: [0x13; 16],
                    new_root: head.root,
                    put_nodes: vec![],
                    put_packs: vec![pack_meta],
                    put_blocks: vec![],
                    committed_at: now,
                })
                .await
                .unwrap();
            assert_eq!(committed.epoch, head.epoch + 1);
            drop(lease1);

            // Reopen and verify full volume integrity.
            drop(store);
            let reopened = Rc::new(open_block_store(mem).await.unwrap());
            let report = verify_volume(&*reopened, &*reopened, &vol).await.unwrap();
            assert!(report.ok, "fsck failed after surviving failed takeover: {:?}", report.errors);
        })
        .unwrap();
    }

    #[test]
    fn grow_to_updates_superblock_expands_arena_and_rejects_shrink() {
        now_or_never(async {
            let initial_bytes: usize = 64 * 1024;
            let expanded_bytes: usize = 256 * 1024;
            let mem = Rc::new(MemBlockBacking::new(initial_bytes, 4096).unwrap());
            let vol = VolumeId("vol-grow".into());
            let store = Rc::new(format_block_store(Rc::clone(&mem), vol.clone()).await.unwrap());
            let now = Timespec { sec: 100, nsec: 0 };
            CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();

            let mut rw = OpenOptions::new();
            rw.read(true).write(true);
            let mut ro = OpenOptions::new();
            ro.read(true);

            // Write an initial file before growing.
            {
                let fs = CowFs::open(
                    store.clone(),
                    store.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg(now),
                )
                .await
                .unwrap();
                let root = fs.root();
                let (_h, oref) = fs
                    .create(&Cred::root(), &root, "before.txt", 0o644, &rw)
                    .await
                    .unwrap();
                let _ = fs
                    .write_at(&oref, b"hello-before-grow", WriteAt::Offset(0))
                    .await
                    .unwrap();
                fs.release(&oref).await.unwrap();
                fs.commit_tx_group().await.unwrap();
                fs.close_clean().await.unwrap();
            }

            assert_eq!(store.total_bytes(), initial_bytes as u64);
            let seqno_before = store.seqno();
            let slot_before = store.active_superblock_slot();
            let flushes_before = mem.flush_count();

            // 1. Idempotent when new_data_size == current_data_size (0 superblock writes/flushes).
            assert_eq!(
                store.grow_to(initial_bytes as u64).await.unwrap(),
                initial_bytes as u64
            );
            assert_eq!(store.seqno(), seqno_before);
            assert_eq!(store.active_superblock_slot(), slot_before);
            assert_eq!(mem.flush_count(), flushes_before);

            // 2. Reject shrink (< current_data_size) with EINVAL.
            assert_eq!(
                store.grow_to((initial_bytes - 4096) as u64).await,
                Err(Errno::EINVAL)
            );
            assert_eq!(store.grow_to(0).await, Err(Errno::EINVAL));

            // 3. Reject growing beyond underlying backing capacity with ENOSPC.
            assert_eq!(
                store.grow_to((initial_bytes + 4096) as u64).await,
                Err(Errno::ENOSPC)
            );

            // 4. Grow underlying backing and grow store with unaligned target -> aligns down to sector.
            mem.grow(expanded_bytes).unwrap();
            let unaligned_target = (initial_bytes as u64) + 32 * 1024 + 1234;
            let expected_aligned = (initial_bytes as u64) + 32 * 1024;
            assert_eq!(
                store.grow_to(unaligned_target).await.unwrap(),
                expected_aligned
            );
            assert_eq!(store.total_bytes(), expected_aligned);
            assert_eq!(store.seqno(), seqno_before + 1);
            assert_eq!(store.active_superblock_slot(), 1 - slot_before);
            assert_eq!(mem.flush_count(), flushes_before + 1);

            // 5. Grow to full expanded capacity.
            assert_eq!(
                store.grow_to(expanded_bytes as u64).await.unwrap(),
                expanded_bytes as u64
            );
            assert_eq!(store.total_bytes(), expanded_bytes as u64);
            assert_eq!(store.seqno(), seqno_before + 2);
            assert_eq!(store.active_superblock_slot(), slot_before);

            // 6. Reject shrink after grow with EINVAL.
            assert_eq!(store.grow_to(initial_bytes as u64).await, Err(Errno::EINVAL));

            // 7. Reopen and verify expanded capacity persisted across restart.
            drop(store);
            let reopened = Rc::new(open_block_store(Rc::clone(&mem)).await.unwrap());
            assert_eq!(reopened.total_bytes(), expanded_bytes as u64);
            assert_eq!(reopened.seqno(), seqno_before + 2);

            // 8. Write payload strictly larger than the original 64 KiB backing into the expanded arena.
            let big_payload: Vec<u8> = (0..(96 * 1024))
                .map(|i| ((i * 31 + 7) % 251) as u8)
                .collect();
            {
                let fs = CowFs::open(
                    reopened.clone(),
                    reopened.clone(),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg(now),
                )
                .await
                .unwrap();
                let root = fs.root();
                // Pre-grow file still readable.
                let before_entry = fs.lookup(&Cred::root(), &root, "before.txt").await.unwrap();
                let before_open = fs
                    .open(&Cred::root(), &before_entry.handle, &ro)
                    .await
                    .unwrap();
                let mut before_buf = vec![0u8; 64];
                let bn = fs.read_at(&before_open, &mut before_buf, 0).await.unwrap();
                assert_eq!(&before_buf[..bn], b"hello-before-grow");
                fs.release(&before_open).await.unwrap();

                let (_, big_open) = fs
                    .create(&Cred::root(), &root, "expanded.bin", 0o644, &rw)
                    .await
                    .unwrap();
                let _ = fs
                    .write_at(&big_open, &big_payload, WriteAt::Offset(0))
                    .await
                    .unwrap();
                fs.release(&big_open).await.unwrap();
                fs.commit_tx_group().await.unwrap();
                fs.close_clean().await.unwrap();
            }
            assert!(
                reopened.used_bytes() > initial_bytes as u64,
                "expected arena usage ({}) to cross original 64 KiB boundary",
                reopened.used_bytes()
            );

            // 9. Reopen read-only, verify both files + full Merkle fsck, and verify grow_to returns EROFS.
            drop(reopened);
            mem.set_read_only(true);
            let ro_store = Rc::new(open_block_store(Rc::clone(&mem)).await.unwrap());
            assert_eq!(
                ro_store.grow_to(expanded_bytes as u64).await,
                Err(Errno::EROFS)
            );
            let report = verify_volume(&*ro_store, &*ro_store, &vol).await.unwrap();
            assert!(
                report.ok,
                "fsck failed after grow + write: {:?}",
                report.errors
            );
            let ro_fs = CowFs::open(
                ro_store.clone(),
                ro_store.clone(),
                vol.clone(),
                CowFsOpenMode::ReadOnly,
                cfg(now),
            )
            .await
            .unwrap();
            let root = ro_fs.root();
            let big_entry = ro_fs
                .lookup(&Cred::root(), &root, "expanded.bin")
                .await
                .unwrap();
            let big_open = ro_fs
                .open(&Cred::root(), &big_entry.handle, &ro)
                .await
                .unwrap();
            let mut read_back = vec![0u8; big_payload.len()];
            let n = ro_fs.read_at(&big_open, &mut read_back, 0).await.unwrap();
            assert_eq!(n, big_payload.len());
            assert_eq!(read_back, big_payload);
            ro_fs.release(&big_open).await.unwrap();
        })
        .unwrap();
    }
}
