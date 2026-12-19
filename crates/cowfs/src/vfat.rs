#![forbid(unsafe_code)]

//! Pure-Rust, bounds-checked FAT32 (`vfat`) [`Filesystem`] driver over [`BlockBacking`].
//!
//! Designed for EFI System Partitions formatted by `mkfs.fat` (`crates/utilities/src/mkfs_fat.rs`)
//! and portable across both native hosts (`os-native`) and `wasm32-unknown-unknown`
//! (`client-kernel`).
//!
//! Features & security bounds:
//! - Strict BPB / EBPB / FSInfo validation (rejects non-FAT32, misaligned sizes, out-of-range root
//!   clusters, or cluster counts outside FAT32 bounds).
//! - Cycle-checked, step-bounded FAT cluster chain traversal (crafted cyclic FAT chains fail
//!   closed with `Errno::EIO`).
//! - Full VFAT LFN (UTF-16LE long filenames + SFN checksum verification) and 8.3 SFN support,
//!   preserving exact casing for BLS entries, `.sig` files, `os-security-state.json`, and atomic
//!   `.boot-*.tmp` rename updates.
//! - Sector-aligned RMW over any `512`-byte or `4096`-byte [`BlockBacking`].
//! - Mirrored FAT1/FAT2 updates + FSInfo sync + strict `EROFS` enforcement when opened read-only.

use crate::block_store::BlockBacking;
use crate::fs::{AsyncMutex, CowFsClock};
use abi::Errno;
use abi::Time;
use abi::contract::{Durability, FsCapabilities, IdentityScope, LockScope, Support, WriterModel};
use abi::fs::{
    Access, Conflict, DirEntry, Entry, FILE_MAX, FileType, FsId, Handle, LockFamily, LockKind,
    LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags, SetAttr, StatFs, Stop,
    Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use vfs::locks::{Held, Locks};
use vfs::{BoxFuture, Cred, Filesystem, Result};

/// Minimum cluster count mandated by the Microsoft FAT32 specification.
pub const FAT32_MIN_CLUSTERS: u32 = 65_525;
/// Maximum valid data cluster count in FAT32 (`0x0FFF_FFF0`).
pub const FAT32_MAX_CLUSTERS: u32 = 0x0FFF_FFF0;
/// Mask for the lower 28 bits of a FAT32 entry.
const FAT32_MASK: u32 = 0x0FFF_FFFF;
/// End-of-cluster-chain threshold (`>= 0x0FFF_FFF8`).
const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
/// Canonical end-of-cluster-chain marker written on allocation.
const FAT32_EOC_WRITE: u32 = 0x0FFF_FFFF;
/// Bad cluster marker.
const FAT32_BAD_CLUSTER: u32 = 0x0FFF_FFF7;
/// Maximum cluster chain length traversed for a single file or directory (DoS guard).
const MAX_CHAIN_CLUSTERS: usize = 1_048_576;
/// Maximum directory clusters scanned in a single directory (32 KiB..64 MiB depending on cluster size).
const MAX_DIR_CLUSTERS: usize = 1_024;
/// Maximum entries in a single directory.
const MAX_DIR_ENTRIES: usize = 16_384;
/// Maximum UTF-16 code units in a VFAT long filename.
const MAX_LFN_UTF16: usize = 255;
/// Maximum RMW chunk size (`64 KiB`).
const IO_CHUNK_BYTES: usize = 64 * 1024;

const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_HIDDEN: u8 = 0x02;
const ATTR_SYSTEM: u8 = 0x04;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID;

const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;
const FSINFO_UNKNOWN: u32 = 0xFFFF_FFFF;

const ROOT_NODE_ID: NodeId = NodeId {
    ino: 1,
    generation: 1,
};
const DIR_ENTRY_BYTES: usize = 32;

/// Parsed and bounds-checked FAT32 BIOS Parameter Block (BPB + EBPB).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfatBpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub total_sectors: u32,
    pub fat_size_sectors: u32,
    pub root_cluster: u32,
    pub fsinfo_sector: u16,
    pub total_clusters: u32,
    pub fat_start_byte: u64,
    pub data_start_byte: u64,
    pub cluster_size: u32,
    pub volume_id: u32,
    pub label: String,
}

impl VfatBpb {
    /// Parse and strictly validate a 512-byte FAT32 boot sector against `backing_bytes`.
    pub fn parse(sector0: &[u8], backing_bytes: u64) -> Result<Self> {
        if sector0.len() < 512 {
            return Err(Errno::EINVAL);
        }
        if sector0[510] != 0x55 || sector0[511] != 0xAA {
            return Err(Errno::EINVAL);
        }
        let bytes_per_sector = u16::from_le_bytes([sector0[11], sector0[12]]);
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(Errno::EINVAL);
        }
        let sectors_per_cluster = sector0[13];
        if sectors_per_cluster == 0
            || !sectors_per_cluster.is_power_of_two()
            || sectors_per_cluster > 128
        {
            return Err(Errno::EINVAL);
        }
        let cluster_size = u32::from(bytes_per_sector)
            .checked_mul(u32::from(sectors_per_cluster))
            .filter(|&cs| cs <= 65_536)
            .ok_or(Errno::EINVAL)?;

        let reserved_sectors = u16::from_le_bytes([sector0[14], sector0[15]]);
        if reserved_sectors == 0 {
            return Err(Errno::EINVAL);
        }
        let num_fats = sector0[16];
        if !matches!(num_fats, 1 | 2) {
            return Err(Errno::EINVAL);
        }
        let root_entry_count = u16::from_le_bytes([sector0[17], sector0[18]]);
        let fat_size_16 = u16::from_le_bytes([sector0[22], sector0[23]]);
        if root_entry_count != 0 || fat_size_16 != 0 {
            // Strictly FAT32 (reject FAT12/FAT16).
            return Err(Errno::EINVAL);
        }
        let tot16 = u16::from_le_bytes([sector0[19], sector0[20]]);
        let tot32 = u32::from_le_bytes([sector0[32], sector0[33], sector0[34], sector0[35]]);
        let total_sectors = if tot16 != 0 { u32::from(tot16) } else { tot32 };
        if total_sectors == 0 {
            return Err(Errno::EINVAL);
        }
        let fat_size_sectors =
            u32::from_le_bytes([sector0[36], sector0[37], sector0[38], sector0[39]]);
        if fat_size_sectors == 0 {
            return Err(Errno::EINVAL);
        }
        let root_cluster =
            u32::from_le_bytes([sector0[44], sector0[45], sector0[46], sector0[47]]) & FAT32_MASK;
        let fsinfo_sector = u16::from_le_bytes([sector0[48], sector0[49]]);

        let bps_u64 = u64::from(bytes_per_sector);
        let total_bytes = u64::from(total_sectors)
            .checked_mul(bps_u64)
            .ok_or(Errno::EINVAL)?;
        if total_bytes > backing_bytes {
            return Err(Errno::EINVAL);
        }
        let fats_sectors = u64::from(num_fats)
            .checked_mul(u64::from(fat_size_sectors))
            .ok_or(Errno::EINVAL)?;
        let data_start_sector = u64::from(reserved_sectors)
            .checked_add(fats_sectors)
            .ok_or(Errno::EINVAL)?;
        if data_start_sector >= u64::from(total_sectors) {
            return Err(Errno::EINVAL);
        }
        let data_sectors = u64::from(total_sectors) - data_start_sector;
        let total_clusters_u64 = data_sectors / u64::from(sectors_per_cluster);
        if total_clusters_u64 < u64::from(FAT32_MIN_CLUSTERS)
            || total_clusters_u64 > u64::from(FAT32_MAX_CLUSTERS)
        {
            return Err(Errno::EINVAL);
        }
        let total_clusters = total_clusters_u64 as u32;
        let entries_per_fat_sector = bps_u64 / 4;
        let max_fat_entries = u64::from(fat_size_sectors)
            .checked_mul(entries_per_fat_sector)
            .ok_or(Errno::EINVAL)?;
        if max_fat_entries < u64::from(total_clusters) + 2 {
            return Err(Errno::EINVAL);
        }
        if root_cluster < 2 || root_cluster >= 2 + total_clusters {
            return Err(Errno::EINVAL);
        }

        let fat_start_byte = u64::from(reserved_sectors)
            .checked_mul(bps_u64)
            .ok_or(Errno::EINVAL)?;
        let data_start_byte = data_start_sector
            .checked_mul(bps_u64)
            .ok_or(Errno::EINVAL)?;

        let volume_id = u32::from_le_bytes([sector0[67], sector0[68], sector0[69], sector0[70]]);
        let label = String::from_utf8_lossy(&sector0[71..82])
            .trim_end()
            .to_string();

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            total_sectors,
            fat_size_sectors,
            root_cluster,
            fsinfo_sector,
            total_clusters,
            fat_start_byte,
            data_start_byte,
            cluster_size,
            volume_id,
            label,
        })
    }

    pub fn volume_uuid(&self) -> String {
        format!(
            "{:04X}-{:04X}",
            (self.volume_id >> 16) & 0xFFFF,
            self.volume_id & 0xFFFF
        )
    }

    fn valid_cluster(&self, c: u32) -> bool {
        c >= 2 && c < 2u32.saturating_add(self.total_clusters)
    }

    fn cluster_offset(&self, c: u32) -> Result<u64> {
        if !self.valid_cluster(c) {
            return Err(Errno::EIO);
        }
        self.data_start_byte
            .checked_add(u64::from(c - 2).saturating_mul(u64::from(self.cluster_size)))
            .ok_or(Errno::EIO)
    }

    fn fat_entry_offset(&self, fat_idx: u8, cluster: u32) -> Result<u64> {
        if fat_idx >= self.num_fats || cluster >= 2u32.saturating_add(self.total_clusters) {
            return Err(Errno::EIO);
        }
        let fat_bytes = u64::from(self.fat_size_sectors)
            .checked_mul(u64::from(self.bytes_per_sector))
            .ok_or(Errno::EIO)?;
        self.fat_start_byte
            .checked_add(
                u64::from(fat_idx)
                    .checked_mul(fat_bytes)
                    .ok_or(Errno::EIO)?,
            )
            .and_then(|o| o.checked_add(u64::from(cluster) * 4))
            .ok_or(Errno::EIO)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirEntryLoc {
    parent_cluster: u32,
    lfn_start_idx: usize,
    sfn_idx: usize,
}

#[derive(Clone, Debug)]
struct ParsedDirEntry {
    name: String,
    sfn: [u8; 11],
    attr: u8,
    first_cluster: u32,
    size: u32,
    mtime: Timespec,
    ctime: Timespec,
    loc: DirEntryLoc,
}

impl ParsedDirEntry {
    fn is_dir(&self) -> bool {
        self.attr & ATTR_DIRECTORY != 0
    }
}

#[derive(Clone, Debug)]
struct VfatNode {
    id: NodeId,
    generation: u64,
    parent: Option<NodeId>,
    name: String,
    is_dir: bool,
    first_cluster: u32,
    size: u32,
    attr: u8,
    mtime: Timespec,
    ctime: Timespec,
    loc: Option<DirEntryLoc>,
    unlinked: bool,
    open_count: usize,
}

#[derive(Clone, Debug)]
struct OpenFileState {
    node_id: NodeId,
    access: Access,
    append: bool,
}

struct VfatState {
    next_node_id: u64,
    next_open_id: u64,
    nodes: HashMap<NodeId, VfatNode>,
    /// `(parent_node_id, casefolded_name) -> child NodeId` for live resolved entries.
    children: HashMap<(NodeId, String), NodeId>,
    opens: HashMap<u64, OpenFileState>,
    locks: HashMap<NodeId, Locks>,
    free_count: Option<u32>,
    next_free_hint: u32,
    dirty_fsinfo: bool,
}

/// Pure-Rust FAT32 (`vfat`) [`Filesystem`] implementation over [`BlockBacking`].
pub struct VfatFs<B: BlockBacking + 'static> {
    id: FsId,
    backing: Rc<B>,
    bpb: VfatBpb,
    read_only: bool,
    clock: CowFsClock,
    op_lock: AsyncMutex,
    state: RefCell<VfatState>,
    closed: Cell<bool>,
}

impl<B: BlockBacking + 'static> VfatFs<B> {
    /// Open and validate a FAT32 filesystem over `backing`.
    pub async fn open(backing: Rc<B>, read_only: bool, clock: CowFsClock) -> Result<Self> {
        let backing_len = backing.byte_len();
        if backing_len < 512 {
            return Err(Errno::EINVAL);
        }
        let effective_ro = read_only || backing.is_read_only();
        let mut sector0 = [0u8; 512];
        read_aligned_backing(&*backing, 0, &mut sector0).await?;
        let bpb = VfatBpb::parse(&sector0, backing_len)?;

        // Probe FSInfo if present.
        let mut free_count = None;
        let mut next_free_hint = 2u32;
        if bpb.fsinfo_sector != 0 && bpb.fsinfo_sector < bpb.reserved_sectors {
            let mut fsi = [0u8; 512];
            let fsi_off = u64::from(bpb.fsinfo_sector) * u64::from(bpb.bytes_per_sector);
            if read_aligned_backing(&*backing, fsi_off, &mut fsi)
                .await
                .is_ok()
            {
                let lead = u32::from_le_bytes([fsi[0], fsi[1], fsi[2], fsi[3]]);
                let struc = u32::from_le_bytes([fsi[484], fsi[485], fsi[486], fsi[487]]);
                let trail = u32::from_le_bytes([fsi[508], fsi[509], fsi[510], fsi[511]]);
                if lead == FSINFO_LEAD_SIG && struc == FSINFO_STRUC_SIG && trail == FSINFO_TRAIL_SIG
                {
                    let fc = u32::from_le_bytes([fsi[488], fsi[489], fsi[490], fsi[491]]);
                    let nf = u32::from_le_bytes([fsi[492], fsi[493], fsi[494], fsi[495]]);
                    if fc != FSINFO_UNKNOWN && fc <= bpb.total_clusters {
                        free_count = Some(fc);
                    }
                    if nf != FSINFO_UNKNOWN && bpb.valid_cluster(nf) {
                        next_free_hint = nf;
                    }
                }
            }
        }

        let now = (clock)();
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT_NODE_ID,
            VfatNode {
                id: ROOT_NODE_ID,
                generation: 1,
                parent: None,
                name: String::new(),
                is_dir: true,
                first_cluster: bpb.root_cluster,
                size: 0,
                attr: ATTR_DIRECTORY,
                mtime: now,
                ctime: now,
                loc: None,
                unlinked: false,
                open_count: 0,
            },
        );

        let id = FsId(format!("vfat:{}", bpb.volume_uuid()));
        let fs = Self {
            id,
            backing,
            bpb,
            read_only: effective_ro,
            clock,
            op_lock: AsyncMutex::default(),
            state: RefCell::new(VfatState {
                next_node_id: 2,
                next_open_id: 1,
                nodes,
                children: HashMap::new(),
                opens: HashMap::new(),
                locks: HashMap::new(),
                free_count,
                next_free_hint,
                dirty_fsinfo: false,
            }),
            closed: Cell::new(false),
        };

        // Sanity-verify the root directory cluster chain is readable and cycle-free.
        let _ = fs
            .collect_chain(fs.bpb.root_cluster, MAX_DIR_CLUSTERS)
            .await?;
        Ok(fs)
    }

    pub fn bpb(&self) -> &VfatBpb {
        &self.bpb
    }

    pub fn volume_uuid(&self) -> String {
        self.bpb.volume_uuid()
    }

    pub fn label(&self) -> &str {
        &self.bpb.label
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn is_closed(&self) -> bool {
        self.closed.get()
    }

    /// Flush FSInfo and backing storage cleanly.
    pub async fn flush_all(&self) -> Result<()> {
        let _op = self.op_lock.lock().await;
        if !self.read_only {
            self.write_fsinfo_if_dirty().await?;
            self.backing.flush().await?;
        }
        Ok(())
    }

    /// Flush and mark the filesystem closed.
    pub async fn close_clean(&self) -> Result<()> {
        let res = self.flush_all().await;
        self.closed.set(true);
        res
    }

    fn check_rw(&self) -> Result<()> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        Ok(())
    }

    fn check_handle(&self, handle: &Handle) -> Result<VfatNode> {
        if handle.fs != self.id {
            return Err(Errno::EACCES);
        }
        let st = self.state.borrow();
        let node = st.nodes.get(&handle.node).ok_or(Errno::ESTALE)?;
        if node.generation != handle.node.generation {
            return Err(Errno::ESTALE);
        }
        Ok(node.clone())
    }

    fn handle_for(&self, node: &VfatNode) -> Handle {
        Handle {
            fs: self.id.clone(),
            node: node.id,
            proof: String::new(),
        }
    }

    fn metadata_for(&self, node: &VfatNode) -> Metadata {
        let mode = if node.is_dir {
            0o755
        } else if node.attr & ATTR_READ_ONLY != 0 {
            0o444
        } else {
            0o644
        };
        Metadata {
            file_type: if node.is_dir {
                FileType::Dir
            } else {
                FileType::File
            },
            mode,
            uid: 0,
            gid: 0,
            size: u64::from(node.size),
            nlink: if node.unlinked {
                0
            } else if node.is_dir {
                2
            } else {
                1
            },
            atime: node.mtime,
            mtime: node.mtime,
            ctime: node.ctime,
            rdev: None,
            acl: false,
        }
    }

    fn entry_for(&self, node: &VfatNode) -> Entry {
        Entry {
            handle: self.handle_for(node),
            metadata: self.metadata_for(node),
        }
    }

    async fn read_fat(&self, cluster: u32) -> Result<u32> {
        let off = self.bpb.fat_entry_offset(0, cluster)?;
        let mut raw = [0u8; 4];
        read_aligned_backing(&*self.backing, off, &mut raw).await?;
        Ok(u32::from_le_bytes(raw) & FAT32_MASK)
    }

    async fn write_fat(&self, cluster: u32, value: u32) -> Result<()> {
        self.check_rw()?;
        let off0 = self.bpb.fat_entry_offset(0, cluster)?;
        let mut raw = [0u8; 4];
        read_aligned_backing(&*self.backing, off0, &mut raw).await?;
        let preserved = u32::from_le_bytes(raw) & !FAT32_MASK;
        let next = (preserved | (value & FAT32_MASK)).to_le_bytes();
        for fat_idx in 0..self.bpb.num_fats {
            let off = self.bpb.fat_entry_offset(fat_idx, cluster)?;
            write_aligned_backing(&*self.backing, off, &next).await?;
        }
        Ok(())
    }

    async fn collect_chain(&self, first_cluster: u32, max_len: usize) -> Result<Vec<u32>> {
        if first_cluster == 0 {
            return Ok(Vec::new());
        }
        let cap = max_len
            .min(MAX_CHAIN_CLUSTERS)
            .min(self.bpb.total_clusters as usize);
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = first_cluster;
        loop {
            if !self.bpb.valid_cluster(cur) {
                return Err(Errno::EIO);
            }
            if !seen.insert(cur) || chain.len() >= cap {
                return Err(Errno::EIO);
            }
            chain.push(cur);
            let next = self.read_fat(cur).await?;
            if next >= FAT32_EOC_MIN {
                break;
            }
            if next == 0 || next == FAT32_BAD_CLUSTER || !self.bpb.valid_cluster(next) {
                return Err(Errno::EIO);
            }
            cur = next;
        }
        Ok(chain)
    }

    async fn alloc_cluster(&self, zero_data: bool) -> Result<u32> {
        self.check_rw()?;
        let total = self.bpb.total_clusters;
        let start = {
            let st = self.state.borrow();
            if self.bpb.valid_cluster(st.next_free_hint) {
                st.next_free_hint
            } else {
                2
            }
        };
        let mut found = None;
        // Scan in 4 KiB FAT chunks for speed (1024 entries per read!).
        let mut offset_idx = start - 2;
        let mut scanned = 0u32;
        let chunk_entries = 1024u32;
        let mut fat_buf = vec![0u8; (chunk_entries as usize) * 4];
        while scanned < total {
            let cur_cluster = 2 + offset_idx;
            let to_end = total - offset_idx;
            let rem = total - scanned;
            let count = to_end.min(rem).min(chunk_entries);
            let byte_len = (count as usize) * 4;
            let off = self.bpb.fat_entry_offset(0, cur_cluster)?;
            read_aligned_backing(&*self.backing, off, &mut fat_buf[..byte_len]).await?;
            for i in 0..(count as usize) {
                let entry = u32::from_le_bytes([
                    fat_buf[i * 4],
                    fat_buf[i * 4 + 1],
                    fat_buf[i * 4 + 2],
                    fat_buf[i * 4 + 3],
                ]) & FAT32_MASK;
                if entry == 0 {
                    found = Some(cur_cluster + i as u32);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
            scanned += count;
            offset_idx = (offset_idx + count) % total;
        }
        let cluster = found.ok_or(Errno::ENOSPC)?;
        self.write_fat(cluster, FAT32_EOC_WRITE).await?;
        if zero_data {
            let zeros = vec![0u8; self.bpb.cluster_size as usize];
            let coff = self.bpb.cluster_offset(cluster)?;
            write_aligned_backing(&*self.backing, coff, &zeros).await?;
        }
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut fc) = st.free_count {
                *fc = fc.saturating_sub(1);
            }
            let next = cluster + 1;
            st.next_free_hint = if self.bpb.valid_cluster(next) {
                next
            } else {
                2
            };
            st.dirty_fsinfo = true;
        }
        Ok(cluster)
    }

    async fn free_chain(&self, first_cluster: u32) -> Result<()> {
        if first_cluster == 0 {
            return Ok(());
        }
        self.check_rw()?;
        let chain = self
            .collect_chain(first_cluster, MAX_CHAIN_CLUSTERS)
            .await?;
        for &c in &chain {
            self.write_fat(c, 0).await?;
        }
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut fc) = st.free_count {
                *fc = fc
                    .saturating_add(chain.len() as u32)
                    .min(self.bpb.total_clusters);
            }
            if let Some(&first) = chain.first() {
                st.next_free_hint = first;
            }
            st.dirty_fsinfo = true;
        }
        Ok(())
    }

    async fn ensure_chain_len(
        &self,
        first_cluster: u32,
        needed_clusters: usize,
        zero_new: bool,
    ) -> Result<(u32, Vec<u32>)> {
        let mut chain = if first_cluster == 0 {
            Vec::new()
        } else {
            self.collect_chain(first_cluster, MAX_CHAIN_CLUSTERS)
                .await?
        };
        if needed_clusters == 0 {
            if !chain.is_empty() {
                self.free_chain(chain[0]).await?;
                chain.clear();
            }
            return Ok((0, chain));
        }
        if needed_clusters < chain.len() {
            let cut = chain[needed_clusters - 1];
            let tail_first = chain[needed_clusters];
            self.write_fat(cut, FAT32_EOC_WRITE).await?;
            self.free_chain(tail_first).await?;
            chain.truncate(needed_clusters);
            return Ok((chain[0], chain));
        }
        while chain.len() < needed_clusters {
            let new_c = self.alloc_cluster(zero_new).await?;
            if let Some(&prev) = chain.last() {
                self.write_fat(prev, new_c).await?;
            }
            chain.push(new_c);
        }
        Ok((chain[0], chain))
    }

    async fn write_fsinfo_if_dirty(&self) -> Result<()> {
        if self.read_only
            || self.bpb.fsinfo_sector == 0
            || self.bpb.fsinfo_sector >= self.bpb.reserved_sectors
        {
            return Ok(());
        }
        let (dirty, fc, nf) = {
            let st = self.state.borrow();
            (st.dirty_fsinfo, st.free_count, st.next_free_hint)
        };
        if !dirty {
            return Ok(());
        }
        let fsi_off = u64::from(self.bpb.fsinfo_sector) * u64::from(self.bpb.bytes_per_sector);
        let mut fsi = [0u8; 512];
        read_aligned_backing(&*self.backing, fsi_off, &mut fsi).await?;
        let lead = u32::from_le_bytes([fsi[0], fsi[1], fsi[2], fsi[3]]);
        let struc = u32::from_le_bytes([fsi[484], fsi[485], fsi[486], fsi[487]]);
        let trail = u32::from_le_bytes([fsi[508], fsi[509], fsi[510], fsi[511]]);
        if lead == FSINFO_LEAD_SIG && struc == FSINFO_STRUC_SIG && trail == FSINFO_TRAIL_SIG {
            fsi[488..492].copy_from_slice(&fc.unwrap_or(FSINFO_UNKNOWN).to_le_bytes());
            fsi[492..496].copy_from_slice(&nf.to_le_bytes());
            write_aligned_backing(&*self.backing, fsi_off, &fsi).await?;
        }
        self.state.borrow_mut().dirty_fsinfo = false;
        Ok(())
    }

    async fn scan_directory(&self, dir_cluster: u32) -> Result<(Vec<u32>, DirectoryScan)> {
        // Validate the entire FAT chain (even beyond an early end marker), but reuse
        // one cluster buffer. Long names and deleted slot runs may span clusters.
        let chain = self.collect_chain(dir_cluster, MAX_DIR_CLUSTERS).await?;
        let mut scan = DirectoryScan::default();
        let mut raw = vec![0; self.bpb.cluster_size as usize];
        for &cluster in &chain {
            let off = self.bpb.cluster_offset(cluster)?;
            read_aligned_backing(&*self.backing, off, &mut raw).await?;
            scan.push_cluster(dir_cluster, &raw)?;
            if scan.end_marker.is_some() {
                break;
            }
        }
        Ok((chain, scan))
    }

    async fn write_dir_slot(&self, chain: &[u32], slot_idx: usize, entry: &[u8; 32]) -> Result<()> {
        self.check_rw()?;
        let entries_per_cluster = (self.bpb.cluster_size as usize) / DIR_ENTRY_BYTES;
        let cluster_idx = slot_idx / entries_per_cluster;
        let in_cluster = (slot_idx % entries_per_cluster) * DIR_ENTRY_BYTES;
        let &cluster = chain.get(cluster_idx).ok_or(Errno::EIO)?;
        let off = self.bpb.cluster_offset(cluster)? + in_cluster as u64;
        write_aligned_backing(&*self.backing, off, entry).await
    }

    async fn parse_directory(&self, dir_cluster: u32) -> Result<Vec<ParsedDirEntry>> {
        let (_, scan) = self.scan_directory(dir_cluster).await?;
        Ok(scan.entries)
    }

    /// Ensure a `ParsedDirEntry` has a registered `VfatNode` in `self.state`.
    fn sync_child_node(&self, parent_id: NodeId, parsed: &ParsedDirEntry) -> VfatNode {
        let mut st = self.state.borrow_mut();
        let key = (parent_id, casefold_name(&parsed.name));
        if let Some(&existing_id) = st.children.get(&key)
            && let Some(node) = st.nodes.get_mut(&existing_id)
            && !node.unlinked
            && node.is_dir == parsed.is_dir()
        {
            node.name = parsed.name.clone();
            node.first_cluster = parsed.first_cluster;
            node.size = parsed.size;
            node.attr = parsed.attr;
            node.mtime = parsed.mtime;
            node.ctime = parsed.ctime;
            node.loc = Some(parsed.loc);
            return node.clone();
        }
        let id = NodeId {
            ino: st.next_node_id,
            generation: 1,
        };
        st.next_node_id += 1;
        let node = VfatNode {
            id,
            generation: 1,
            parent: Some(parent_id),
            name: parsed.name.clone(),
            is_dir: parsed.is_dir(),
            first_cluster: parsed.first_cluster,
            size: parsed.size,
            attr: parsed.attr,
            mtime: parsed.mtime,
            ctime: parsed.ctime,
            loc: Some(parsed.loc),
            unlinked: false,
            open_count: 0,
        };
        st.nodes.insert(id, node.clone());
        st.children.insert(key, id);
        node
    }

    async fn lookup_in_dir(&self, dir_node: &VfatNode, name: &str) -> Result<Option<VfatNode>> {
        if !dir_node.is_dir {
            return Err(Errno::ENOTDIR);
        }
        if dir_node.unlinked {
            return Err(Errno::ENOENT);
        }
        let target_cf = casefold_name(name);
        let entries = self.parse_directory(dir_node.first_cluster).await?;
        for parsed in entries {
            if parsed.name == "." || parsed.name == ".." {
                continue;
            }
            if casefold_name(&parsed.name) == target_cf {
                return Ok(Some(self.sync_child_node(dir_node.id, &parsed)));
            }
        }
        // Prune stale cache entry if missing on disk.
        self.state
            .borrow_mut()
            .children
            .remove(&(dir_node.id, target_cf));
        Ok(None)
    }

    async fn update_sfn_on_disk(&self, node: &VfatNode) -> Result<()> {
        let Some(loc) = node.loc else {
            return Ok(());
        };
        let chain = self
            .collect_chain(loc.parent_cluster, MAX_DIR_CLUSTERS)
            .await?;
        let entries_per_cluster = (self.bpb.cluster_size as usize) / DIR_ENTRY_BYTES;
        let cluster_idx = loc.sfn_idx / entries_per_cluster;
        let in_cluster = (loc.sfn_idx % entries_per_cluster) * DIR_ENTRY_BYTES;
        let &cluster = chain.get(cluster_idx).ok_or(Errno::EIO)?;
        let off = self.bpb.cluster_offset(cluster)? + in_cluster as u64;
        let mut sfn_raw = [0u8; 32];
        read_aligned_backing(&*self.backing, off, &mut sfn_raw).await?;
        let (dos_time, dos_date) = timespec_to_dos(node.mtime);
        sfn_raw[11] = node.attr;
        sfn_raw[20..22].copy_from_slice(&((node.first_cluster >> 16) as u16).to_le_bytes());
        sfn_raw[22..24].copy_from_slice(&dos_time.to_le_bytes());
        sfn_raw[24..26].copy_from_slice(&dos_date.to_le_bytes());
        sfn_raw[26..28].copy_from_slice(&((node.first_cluster & 0xFFFF) as u16).to_le_bytes());
        sfn_raw[28..32].copy_from_slice(&node.size.to_le_bytes());
        write_aligned_backing(&*self.backing, off, &sfn_raw).await
    }

    async fn insert_dir_entry(
        &self,
        parent_cluster: u32,
        name: &str,
        attr: u8,
        first_cluster: u32,
        size: u32,
        ts: Timespec,
    ) -> Result<DirEntryLoc> {
        self.check_rw()?;
        validate_vfat_name(name)?;
        let (mut chain, scan) = self.scan_directory(parent_cluster).await?;
        let existing = &scan.entries;
        if existing.len() >= MAX_DIR_ENTRIES {
            return Err(Errno::ENOSPC);
        }
        let used_sfns: HashSet<[u8; 11]> = existing.iter().map(|e| e.sfn).collect();
        let (sfn, need_lfn) = generate_sfn(name, &used_sfns)?;
        let lfn_records = if need_lfn {
            build_lfn_entries(name, &sfn)?
        } else {
            Vec::new()
        };
        let total_slots_needed = lfn_records.len() + 1;

        let entries_per_cluster = self.bpb.cluster_size as usize / DIR_ENTRY_BYTES;
        let lfn_start_idx = if scan.best_len >= total_slots_needed {
            scan.best_start
        } else {
            // Extend only the free suffix. All slots after the first end marker
            // are available, even if the rest of the chain was never read.
            scan.slots - scan.trailing_free
        };
        let sfn_idx = lfn_start_idx + lfn_records.len();
        let target_clusters = (sfn_idx + 1).div_ceil(entries_per_cluster);
        if target_clusters > MAX_DIR_CLUSTERS {
            return Err(Errno::ENOSPC);
        }
        if target_clusters > chain.len() {
            (_, chain) = self
                .ensure_chain_len(parent_cluster, target_clusters, true)
                .await?;
        }

        let (dos_time, dos_date) = timespec_to_dos(ts);
        let mut sfn_entry = [0u8; 32];
        sfn_entry[0..11].copy_from_slice(&sfn);
        sfn_entry[11] = attr;
        sfn_entry[12] = 0;
        sfn_entry[13] = 0;
        sfn_entry[14..16].copy_from_slice(&dos_time.to_le_bytes());
        sfn_entry[16..18].copy_from_slice(&dos_date.to_le_bytes());
        sfn_entry[18..20].copy_from_slice(&dos_date.to_le_bytes());
        sfn_entry[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        sfn_entry[22..24].copy_from_slice(&dos_time.to_le_bytes());
        sfn_entry[24..26].copy_from_slice(&dos_date.to_le_bytes());
        sfn_entry[26..28].copy_from_slice(&((first_cluster & 0xFFFF) as u16).to_le_bytes());
        sfn_entry[28..32].copy_from_slice(&size.to_le_bytes());

        let loc = DirEntryLoc {
            parent_cluster,
            lfn_start_idx,
            sfn_idx,
        };
        // Establish the next end marker before consuming the old one. A stale
        // record past the old end must never become visible on a short write.
        let end = scan.end_marker.filter(|&idx| idx <= sfn_idx);
        if end.is_some() && sfn_idx + 1 < chain.len() * entries_per_cluster {
            self.write_dir_slot(&chain, sfn_idx + 1, &[0; 32]).await?;
        }
        let write_result = async {
            for (i, rec) in lfn_records.iter().enumerate() {
                self.write_dir_slot(&chain, lfn_start_idx + i, rec).await?;
            }
            self.write_dir_slot(&chain, sfn_idx, &sfn_entry).await
        }
        .await;
        if let Err(e) = write_result {
            // Only these formerly free slots may have been modified.
            let _ = self.mark_dir_entry_deleted(loc).await;
            if let Some(idx) = end {
                let _ = self.write_dir_slot(&chain, idx, &[0; 32]).await;
            }
            return Err(e);
        }
        Ok(loc)
    }

    // Save only the old name records (at most 20 LFN slots plus the SFN).
    async fn save_dir_entry(
        &self,
        loc: DirEntryLoc,
        saved: &mut Vec<(u64, [u8; 32])>,
    ) -> Result<()> {
        let chain = self
            .collect_chain(loc.parent_cluster, MAX_DIR_CLUSTERS)
            .await?;
        let per_cluster = self.bpb.cluster_size as usize / DIR_ENTRY_BYTES;
        for idx in loc.lfn_start_idx..=loc.sfn_idx {
            let cluster = chain.get(idx / per_cluster).ok_or(Errno::EIO)?;
            let off =
                self.bpb.cluster_offset(*cluster)? + ((idx % per_cluster) * DIR_ENTRY_BYTES) as u64;
            let mut slot = [0; 32];
            read_aligned_backing(&*self.backing, off, &mut slot).await?;
            saved.push((off, slot));
        }
        Ok(())
    }

    async fn mark_dir_entry_deleted(&self, loc: DirEntryLoc) -> Result<()> {
        self.check_rw()?;
        let chain = self
            .collect_chain(loc.parent_cluster, MAX_DIR_CLUSTERS)
            .await?;
        let entries_per_cluster = (self.bpb.cluster_size as usize) / DIR_ENTRY_BYTES;
        for idx in loc.lfn_start_idx..=loc.sfn_idx {
            let cluster_idx = idx / entries_per_cluster;
            let in_cluster = (idx % entries_per_cluster) * DIR_ENTRY_BYTES;
            let &cluster = chain.get(cluster_idx).ok_or(Errno::EIO)?;
            let off = self.bpb.cluster_offset(cluster)? + in_cluster as u64;
            let mut slot = [0u8; 32];
            read_aligned_backing(&*self.backing, off, &mut slot).await?;
            slot[0] = 0xE5;
            write_aligned_backing(&*self.backing, off, &slot).await?;
        }
        Ok(())
    }

    async fn truncate_node(&self, node_id: NodeId, new_size_u64: u64) -> Result<VfatNode> {
        self.check_rw()?;
        if new_size_u64 > u64::from(u32::MAX) {
            return Err(Errno::EFBIG);
        }
        let new_size = new_size_u64 as u32;
        let node = {
            let st = self.state.borrow();
            st.nodes.get(&node_id).cloned().ok_or(Errno::ESTALE)?
        };
        if node.is_dir {
            return Err(Errno::EISDIR);
        }
        let cs = self.bpb.cluster_size as usize;
        let old_size = node.size;
        let needed_clusters = if new_size == 0 {
            0
        } else {
            (new_size as usize).div_ceil(cs)
        };
        let (new_first, chain) = self
            .ensure_chain_len(node.first_cluster, needed_clusters, true)
            .await?;

        // Zero trailing bytes in the last surviving cluster if shrinking mid-cluster,
        // or zero bytes between old_size and new_size when extending within an existing cluster.
        if new_size > old_size && old_size > 0 {
            let old_in_last = (old_size as usize) % cs;
            if old_in_last != 0 {
                let old_last_idx = (old_size as usize) / cs;
                if let Some(&c) = chain.get(old_last_idx) {
                    let zero_end = if (new_size as usize) < (old_last_idx + 1) * cs {
                        (new_size as usize) - old_last_idx * cs
                    } else {
                        cs
                    };
                    if zero_end > old_in_last {
                        let zeros = vec![0u8; zero_end - old_in_last];
                        let off = self.bpb.cluster_offset(c)? + old_in_last as u64;
                        write_aligned_backing(&*self.backing, off, &zeros).await?;
                    }
                }
            }
        }

        let now = (self.clock)();
        let updated = {
            let mut st = self.state.borrow_mut();
            let n = st.nodes.get_mut(&node_id).ok_or(Errno::ESTALE)?;
            n.first_cluster = new_first;
            n.size = new_size;
            n.mtime = now;
            n.ctime = now;
            n.clone()
        };
        if !updated.unlinked {
            self.update_sfn_on_disk(&updated).await?;
        }
        Ok(updated)
    }

    fn alloc_open(&self, node_id: NodeId, access: Access, append: bool) -> OpenRef {
        let mut st = self.state.borrow_mut();
        let oid = st.next_open_id;
        st.next_open_id += 1;
        if let Some(n) = st.nodes.get_mut(&node_id) {
            n.open_count += 1;
        }
        st.opens.insert(
            oid,
            OpenFileState {
                node_id,
                access,
                append,
            },
        );
        OpenRef {
            fs: self.id.clone(),
            id: oid,
            node: node_id,
            access,
        }
    }

    fn check_open(&self, open: &OpenRef) -> Result<OpenFileState> {
        if open.fs != self.id {
            return Err(Errno::EACCES);
        }
        self.state
            .borrow()
            .opens
            .get(&open.id)
            .cloned()
            .ok_or(Errno::EBADF)
    }

    fn check_dir_write_perm(cred: &Cred) -> Result<()> {
        if cred.identity.id == 0 {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    async fn is_ancestor(&self, potential_ancestor: NodeId, mut cur: NodeId) -> Result<bool> {
        let mut steps = 0usize;
        loop {
            if cur == potential_ancestor {
                return Ok(true);
            }
            if cur == ROOT_NODE_ID {
                return Ok(false);
            }
            steps += 1;
            if steps > 1024 {
                return Err(Errno::ELOOP);
            }
            let parent = {
                let st = self.state.borrow();
                st.nodes.get(&cur).and_then(|n| n.parent)
            };
            match parent {
                Some(p) => cur = p,
                None => return Ok(false),
            }
        }
    }
}

impl<B: BlockBacking + 'static> Filesystem for VfatFs<B> {
    fn id(&self) -> &FsId {
        &self.id
    }

    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities {
            identity: IdentityScope::HostLocal,
            open_survives_unlink: Support::Yes,
            open_survives_rename: Support::Yes,
            hard_links: Support::Refused(Errno::EPERM),
            symlinks: Support::Refused(Errno::EPERM),
            exclusive_create: Support::Yes,
            atomic_rename: Support::Yes,
            rename_noreplace: Support::Yes,
            snapshots: Support::Refused(Errno::EOPNOTSUPP),
            reflink: Support::Refused(Errno::EOPNOTSUPP),
            writer_model: if self.read_only {
                WriterModel::Immutable
            } else {
                WriterModel::Local
            },
            durability: Durability::HostFsync,
            locks: LockScope::Instance,
        }
    }

    fn root(&self) -> Handle {
        Handle {
            fs: self.id.clone(),
            node: ROOT_NODE_ID,
            proof: String::new(),
        }
    }

    fn lookup<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            check_component(name)?;
            let _op = self.op_lock.lock().await;
            let dir_node = self.check_handle(dir)?;
            let child = self
                .lookup_in_dir(&dir_node, name)
                .await?
                .ok_or(Errno::ENOENT)?;
            Ok(self.entry_for(&child))
        })
    }

    fn walk<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            for n in names {
                check_component(n)?;
            }
            let _op = self.op_lock.lock().await;
            let mut cur = self.check_handle(dir)?;
            let mut resolved = Vec::new();
            let mut stop = None;
            for (idx, name) in names.iter().enumerate() {
                if !cur.is_dir {
                    stop = Some(Stop::NotDirectory(idx.saturating_sub(1)));
                    break;
                }
                match self.lookup_in_dir(&cur, name).await? {
                    Some(child) => {
                        resolved.push(self.entry_for(&child));
                        cur = child;
                    }
                    None => {
                        stop = Some(Stop::Missing(idx));
                        break;
                    }
                }
            }
            Ok(Walked {
                entries: resolved,
                stop,
            })
        })
    }

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let node = self.check_handle(dir)?;
            if !node.is_dir {
                return Err(Errno::ENOTDIR);
            }
            if node.unlinked {
                return Err(Errno::ENOENT);
            }
            let Some(pid) = node.parent else {
                return Ok(None);
            };
            let parent_node = {
                let st = self.state.borrow();
                st.nodes.get(&pid).cloned().ok_or(Errno::ENOENT)?
            };
            Ok(Some((self.entry_for(&parent_node), node.name)))
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let node = self.check_handle(handle)?;
            Ok(self.metadata_for(&node))
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            Self::check_dir_write_perm(cred)?;
            let mut node = self.check_handle(handle)?;
            if let Some(sz) = attr.size {
                node = self.truncate_node(node.id, sz).await?;
            }
            let mut dirty_entry = false;
            match attr.mtime {
                Time::Omit => {}
                Time::Now => {
                    node.mtime = (self.clock)();
                    dirty_entry = true;
                }
                Time::At { sec, nsec } => {
                    node.mtime = Timespec { sec, nsec };
                    dirty_entry = true;
                }
            }
            if let Some(mode) = attr.mode
                && !node.is_dir
            {
                if mode & 0o222 == 0 {
                    node.attr |= ATTR_READ_ONLY;
                } else {
                    node.attr &= !ATTR_READ_ONLY;
                }
                dirty_entry = true;
            }
            if dirty_entry {
                node.ctime = (self.clock)();
                {
                    let mut st = self.state.borrow_mut();
                    if let Some(slot) = st.nodes.get_mut(&node.id) {
                        slot.mtime = node.mtime;
                        slot.ctime = node.ctime;
                        slot.attr = node.attr;
                    }
                }
                if !node.unlinked {
                    self.update_sfn_on_disk(&node).await?;
                }
            }
            Ok(self.metadata_for(&node))
        })
    }

    fn read_dir<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let dir_node = self.check_handle(dir)?;
            if !dir_node.is_dir {
                return Err(Errno::ENOTDIR);
            }
            if dir_node.unlinked {
                return Ok(Vec::new());
            }
            let entries = self.parse_directory(dir_node.first_cluster).await?;
            let mut out = Vec::with_capacity(entries.len());
            for parsed in entries {
                if parsed.name == "." || parsed.name == ".." {
                    continue;
                }
                let node = self.sync_child_node(dir_node.id, &parsed);
                out.push(DirEntry {
                    name: node.name,
                    node: node.id,
                    file_type: if node.is_dir {
                        FileType::Dir
                    } else {
                        FileType::File
                    },
                });
            }
            Ok(out)
        })
    }

    fn read_link<'a>(&'a self, _cred: &'a Cred, _link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async { Err(Errno::EINVAL) })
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
            check_component(name)?;
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            Self::check_dir_write_perm(cred)?;
            let dir_node = self.check_handle(dir)?;
            if !dir_node.is_dir {
                return Err(Errno::ENOTDIR);
            }
            if dir_node.unlinked {
                return Err(Errno::ENOENT);
            }
            if let Some(mut existing) = self.lookup_in_dir(&dir_node, name).await? {
                if options.is_create_new() {
                    return Err(Errno::EEXIST);
                }
                if existing.is_dir {
                    return Err(Errno::EISDIR);
                }
                if options.is_truncate() {
                    existing = self.truncate_node(existing.id, 0).await?;
                }
                let access = options.access()?;
                let open = self.alloc_open(existing.id, access, options.is_append());
                return Ok((self.entry_for(&existing), open));
            }

            let now = (self.clock)();
            let attr = if mode & 0o222 == 0 {
                ATTR_ARCHIVE | ATTR_READ_ONLY
            } else {
                ATTR_ARCHIVE
            };
            let loc = self
                .insert_dir_entry(dir_node.first_cluster, name, attr, 0, 0, now)
                .await?;
            let node = {
                let mut st = self.state.borrow_mut();
                let id = NodeId {
                    ino: st.next_node_id,
                    generation: 1,
                };
                st.next_node_id += 1;
                let node = VfatNode {
                    id,
                    generation: 1,
                    parent: Some(dir_node.id),
                    name: name.to_string(),
                    is_dir: false,
                    first_cluster: 0,
                    size: 0,
                    attr,
                    mtime: now,
                    ctime: now,
                    loc: Some(loc),
                    unlinked: false,
                    open_count: 0,
                };
                st.nodes.insert(id, node.clone());
                st.children.insert((dir_node.id, casefold_name(name)), id);
                node
            };
            let access = options.access()?;
            let open = self.alloc_open(node.id, access, options.is_append());
            Ok((self.entry_for(&node), open))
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
            check_component(name)?;
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            Self::check_dir_write_perm(cred)?;
            let dir_node = self.check_handle(dir)?;
            if !dir_node.is_dir {
                return Err(Errno::ENOTDIR);
            }
            if dir_node.unlinked {
                return Err(Errno::ENOENT);
            }
            if self.lookup_in_dir(&dir_node, name).await?.is_some() {
                return Err(Errno::EEXIST);
            }
            validate_vfat_name(name)?;
            let new_cluster = self.alloc_cluster(true).await?;
            let now = (self.clock)();
            let dotdot_cluster = if dir_node.id == ROOT_NODE_ID {
                0
            } else {
                dir_node.first_cluster
            };
            let init_res: Result<DirEntryLoc> = async {
                let (dos_time, dos_date) = timespec_to_dos(now);
                let mut dot = [0u8; 32];
                dot[0..11].copy_from_slice(b".          ");
                dot[11] = ATTR_DIRECTORY;
                dot[14..16].copy_from_slice(&dos_time.to_le_bytes());
                dot[16..18].copy_from_slice(&dos_date.to_le_bytes());
                dot[18..20].copy_from_slice(&dos_date.to_le_bytes());
                dot[20..22].copy_from_slice(&((new_cluster >> 16) as u16).to_le_bytes());
                dot[22..24].copy_from_slice(&dos_time.to_le_bytes());
                dot[24..26].copy_from_slice(&dos_date.to_le_bytes());
                dot[26..28].copy_from_slice(&((new_cluster & 0xFFFF) as u16).to_le_bytes());

                let mut dotdot = [0u8; 32];
                dotdot[0..11].copy_from_slice(b"..         ");
                dotdot[11] = ATTR_DIRECTORY;
                dotdot[14..16].copy_from_slice(&dos_time.to_le_bytes());
                dotdot[16..18].copy_from_slice(&dos_date.to_le_bytes());
                dotdot[18..20].copy_from_slice(&dos_date.to_le_bytes());
                dotdot[20..22].copy_from_slice(&((dotdot_cluster >> 16) as u16).to_le_bytes());
                dotdot[22..24].copy_from_slice(&dos_time.to_le_bytes());
                dotdot[24..26].copy_from_slice(&dos_date.to_le_bytes());
                dotdot[26..28].copy_from_slice(&((dotdot_cluster & 0xFFFF) as u16).to_le_bytes());

                let coff = self.bpb.cluster_offset(new_cluster)?;
                let mut header = [0u8; 64];
                header[0..32].copy_from_slice(&dot);
                header[32..64].copy_from_slice(&dotdot);
                write_aligned_backing(&*self.backing, coff, &header).await?;

                self.insert_dir_entry(
                    dir_node.first_cluster,
                    name,
                    ATTR_DIRECTORY,
                    new_cluster,
                    0,
                    now,
                )
                .await
            }
            .await;

            let loc = match init_res {
                Ok(loc) => loc,
                Err(e) => {
                    let _ = self.free_chain(new_cluster).await;
                    return Err(e);
                }
            };

            let node = {
                let mut st = self.state.borrow_mut();
                let id = NodeId {
                    ino: st.next_node_id,
                    generation: 1,
                };
                st.next_node_id += 1;
                let node = VfatNode {
                    id,
                    generation: 1,
                    parent: Some(dir_node.id),
                    name: name.to_string(),
                    is_dir: true,
                    first_cluster: new_cluster,
                    size: 0,
                    attr: ATTR_DIRECTORY,
                    mtime: now,
                    ctime: now,
                    loc: Some(loc),
                    unlinked: false,
                    open_count: 0,
                };
                st.nodes.insert(id, node.clone());
                st.children.insert((dir_node.id, casefold_name(name)), id);
                node
            };
            Ok(self.entry_for(&node))
        })
    }

    fn mknod<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn symlink<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn link<'a>(
        &'a self,
        _cred: &'a Cred,
        _target: &'a Handle,
        _dir: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            check_component(name)?;
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            Self::check_dir_write_perm(cred)?;
            let dir_node = self.check_handle(dir)?;
            let target = self
                .lookup_in_dir(&dir_node, name)
                .await?
                .ok_or(Errno::ENOENT)?;
            if target.is_dir {
                return Err(Errno::EISDIR);
            }
            if let Some(loc) = target.loc {
                self.mark_dir_entry_deleted(loc).await?;
            }
            let free_now = {
                let mut st = self.state.borrow_mut();
                st.children
                    .remove(&(dir_node.id, casefold_name(&target.name)));
                if let Some(n) = st.nodes.get_mut(&target.id) {
                    n.unlinked = true;
                    n.loc = None;
                    n.parent = None;
                    if n.open_count == 0 {
                        let fc = n.first_cluster;
                        n.first_cluster = 0;
                        st.nodes.remove(&target.id);
                        Some(fc)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(fc) = free_now
                && fc != 0
            {
                self.free_chain(fc).await?;
            }
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            check_component(name)?;
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            Self::check_dir_write_perm(cred)?;
            let dir_node = self.check_handle(dir)?;
            let target = self
                .lookup_in_dir(&dir_node, name)
                .await?
                .ok_or(Errno::ENOENT)?;
            if !target.is_dir {
                return Err(Errno::ENOTDIR);
            }
            let children = self.parse_directory(target.first_cluster).await?;
            if children.iter().any(|e| e.name != "." && e.name != "..") {
                return Err(Errno::ENOTEMPTY);
            }
            if let Some(loc) = target.loc {
                self.mark_dir_entry_deleted(loc).await?;
            }
            let fc = {
                let mut st = self.state.borrow_mut();
                st.children
                    .remove(&(dir_node.id, casefold_name(&target.name)));
                if let Some(n) = st.nodes.get_mut(&target.id) {
                    n.unlinked = true;
                    n.loc = None;
                    n.parent = None;
                    let c = n.first_cluster;
                    if n.open_count == 0 {
                        st.nodes.remove(&target.id);
                    }
                    c
                } else {
                    target.first_cluster
                }
            };
            if fc != 0 {
                self.free_chain(fc).await?;
            }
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
            check_component(from)?;
            check_component(to)?;
            if (flags & !RenameFlags::NOREPLACE) != RenameFlags::empty() {
                return Err(Errno::EINVAL);
            }
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            Self::check_dir_write_perm(cred)?;
            let src_parent = self.check_handle(from_dir)?;
            let dst_parent = self.check_handle(to_dir)?;
            if !src_parent.is_dir || !dst_parent.is_dir {
                return Err(Errno::ENOTDIR);
            }
            if src_parent.unlinked || dst_parent.unlinked {
                return Err(Errno::ENOENT);
            }
            let src = self
                .lookup_in_dir(&src_parent, from)
                .await?
                .ok_or(Errno::ENOENT)?;

            let case_only =
                src_parent.id == dst_parent.id && casefold_name(&src.name) == casefold_name(to);
            if case_only && src.name == to {
                return Ok(());
            }
            if src.is_dir && self.is_ancestor(src.id, dst_parent.id).await? {
                return Err(Errno::EINVAL);
            }
            validate_vfat_name(to)?;

            let existing_dst = if case_only {
                None
            } else {
                self.lookup_in_dir(&dst_parent, to).await?
            };
            if existing_dst.is_some() && flags.contains(RenameFlags::NOREPLACE) {
                return Err(Errno::EEXIST);
            }

            let mut dst_free_cluster = 0u32;
            if let Some(ref dst) = existing_dst {
                if src.is_dir && !dst.is_dir {
                    return Err(Errno::ENOTDIR);
                }
                if !src.is_dir && dst.is_dir {
                    return Err(Errno::EISDIR);
                }
                if dst.is_dir {
                    let entries = self.parse_directory(dst.first_cluster).await?;
                    if entries.iter().any(|e| e.name != "." && e.name != "..") {
                        return Err(Errno::ENOTEMPTY);
                    }
                }
                if dst.first_cluster != 0 && dst.first_cluster == src.first_cluster {
                    return Err(Errno::EIO);
                }
            }

            let mut saved = Vec::new();
            self.save_dir_entry(src.loc.ok_or(Errno::EIO)?, &mut saved)
                .await?;
            if let Some(dst) = &existing_dst {
                self.save_dir_entry(dst.loc.ok_or(Errno::EIO)?, &mut saved)
                    .await?;
            }
            let old_slots = saved.len();
            let mut dotdot = None;
            if src.is_dir && src_parent.id != dst_parent.id && src.first_cluster != 0 {
                // Update `..` entry in moved directory.
                let new_dotdot = if dst_parent.id == ROOT_NODE_ID {
                    0
                } else {
                    dst_parent.first_cluster
                };
                let off = self.bpb.cluster_offset(src.first_cluster)? + 32;
                let mut dd = [0u8; 32];
                read_aligned_backing(&*self.backing, off, &mut dd).await?;
                if &dd[0..11] == b"..         " {
                    saved.push((off, dd));
                    dd[20..22].copy_from_slice(&((new_dotdot >> 16) as u16).to_le_bytes());
                    dd[26..28].copy_from_slice(&((new_dotdot & 0xFFFF) as u16).to_le_bytes());
                    dotdot = Some((off, dd));
                }
            }

            // Stage in disjoint slots, including for a change of case. Until the first
            // barrier succeeds both original names, cached nodes and chains are intact.
            let new_loc = self
                .insert_dir_entry(
                    dst_parent.first_cluster,
                    to,
                    src.attr,
                    src.first_cluster,
                    src.size,
                    src.mtime,
                )
                .await?;
            if let Err(e) = self.backing.flush().await {
                let _ = self.mark_dir_entry_deleted(new_loc).await;
                let _ = self.backing.flush().await;
                return Err(e);
            }
            let retire = async {
                if let Some((off, dd)) = dotdot {
                    write_aligned_backing(&*self.backing, off, &dd).await?;
                }
                for &(off, mut slot) in &saved[..old_slots] {
                    slot[0] = 0xE5;
                    write_aligned_backing(&*self.backing, off, &slot).await?;
                }
                self.backing.flush().await
            }
            .await;
            if let Err(e) = retire {
                // Restore both names (and ..) before discarding the staged entry.
                // Never free either chain after an indeterminate write.
                for (off, slot) in saved {
                    write_aligned_backing(&*self.backing, off, &slot).await?;
                }
                self.backing.flush().await?;
                self.mark_dir_entry_deleted(new_loc).await?;
                self.backing.flush().await?;
                return Err(e);
            }

            if let Some(ref dst) = existing_dst {
                let mut st = self.state.borrow_mut();
                st.children
                    .remove(&(dst_parent.id, casefold_name(&dst.name)));
                if let Some(n) = st.nodes.get_mut(&dst.id) {
                    n.unlinked = true;
                    n.loc = None;
                    n.parent = None;
                    if n.open_count == 0 {
                        dst_free_cluster = n.first_cluster;
                        n.first_cluster = 0;
                        st.nodes.remove(&dst.id);
                    }
                }
            }

            {
                let mut st = self.state.borrow_mut();
                st.children
                    .remove(&(src_parent.id, casefold_name(&src.name)));
                st.children
                    .insert((dst_parent.id, casefold_name(to)), src.id);
                if let Some(n) = st.nodes.get_mut(&src.id) {
                    n.parent = Some(dst_parent.id);
                    n.name = to.to_string();
                    n.loc = Some(new_loc);
                    n.ctime = (self.clock)();
                }
            }

            if dst_free_cluster != 0 {
                self.free_chain(dst_free_cluster).await?;
            }
            Ok(())
        })
    }

    fn getxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn listxattr<'a>(&'a self, _cred: &'a Cred, _handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            let free = self
                .state
                .borrow()
                .free_count
                .unwrap_or(self.bpb.total_clusters / 2);
            Ok(StatFs {
                block_size: u64::from(self.bpb.cluster_size),
                blocks: u64::from(self.bpb.total_clusters),
                blocks_free: u64::from(free),
                files: 0,
                files_free: 0,
                name_max: MAX_LFN_UTF16 as u64,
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
            let _op = self.op_lock.lock().await;
            let mut node = self.check_handle(handle)?;
            let access = options.access()?;
            if node.is_dir {
                if access.writes() || options.is_truncate() {
                    return Err(Errno::EISDIR);
                }
            } else if access.writes() || options.is_truncate() {
                self.check_rw()?;
                Self::check_dir_write_perm(cred)?;
                if node.attr & ATTR_READ_ONLY != 0 {
                    return Err(Errno::EACCES);
                }
                if options.is_truncate() {
                    node = self.truncate_node(node.id, 0).await?;
                }
            }
            Ok(self.alloc_open(node.id, access, options.is_append()))
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let st_open = self.check_open(open)?;
            let st = self.state.borrow();
            let node = st.nodes.get(&st_open.node_id).ok_or(Errno::ESTALE)?;
            Ok(self.metadata_for(node))
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if offset > FILE_MAX
                || offset
                    .checked_add(buf.len() as u64)
                    .is_none_or(|e| e > FILE_MAX)
            {
                return Err(Errno::EINVAL);
            }
            let _op = self.op_lock.lock().await;
            let st_open = self.check_open(open)?;
            if !st_open.access.reads() {
                return Err(Errno::EBADF);
            }
            let node = {
                let st = self.state.borrow();
                st.nodes
                    .get(&st_open.node_id)
                    .cloned()
                    .ok_or(Errno::ESTALE)?
            };
            if node.is_dir {
                return Err(Errno::EISDIR);
            }
            let size = u64::from(node.size);
            if buf.is_empty() || offset >= size {
                return Ok(0);
            }
            let want = buf
                .len()
                .min(usize::try_from(size - offset).unwrap_or(usize::MAX));
            if want == 0 || node.first_cluster == 0 {
                return Ok(0);
            }
            let chain = self
                .collect_chain(node.first_cluster, MAX_CHAIN_CLUSTERS)
                .await?;
            let cs = u64::from(self.bpb.cluster_size);
            let mut copied = 0usize;
            while copied < want {
                let cur = offset + copied as u64;
                let c_idx = (cur / cs) as usize;
                let in_c = (cur % cs) as usize;
                let &cluster = chain.get(c_idx).ok_or(Errno::EIO)?;
                let take = (want - copied).min(self.bpb.cluster_size as usize - in_c);
                let byte_off = self.bpb.cluster_offset(cluster)? + in_c as u64;
                read_aligned_backing(&*self.backing, byte_off, &mut buf[copied..copied + take])
                    .await?;
                copied += take;
            }
            Ok(copied)
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            let st_open = self.check_open(open)?;
            if !st_open.access.writes() {
                return Err(Errno::EBADF);
            }
            let node = {
                let st = self.state.borrow();
                st.nodes
                    .get(&st_open.node_id)
                    .cloned()
                    .ok_or(Errno::ESTALE)?
            };
            if node.is_dir {
                return Err(Errno::EISDIR);
            }
            let start = match at {
                WriteAt::End => u64::from(node.size),
                WriteAt::Offset(off) => {
                    if st_open.append {
                        u64::from(node.size)
                    } else {
                        off
                    }
                }
            };
            let end = start.checked_add(buf.len() as u64).ok_or(Errno::EFBIG)?;
            if end > u64::from(u32::MAX) || end > FILE_MAX {
                return Err(Errno::EFBIG);
            }
            if buf.is_empty() {
                return Ok(Written {
                    len: 0,
                    offset: start,
                });
            }

            let cs = u64::from(self.bpb.cluster_size);
            let old_size = u64::from(node.size);
            let new_size_u64 = old_size.max(end);
            let needed_clusters = (new_size_u64 as usize).div_ceil(self.bpb.cluster_size as usize);
            let (new_first, chain) = self
                .ensure_chain_len(node.first_cluster, needed_clusters, true)
                .await?;

            // Zero any hole between old_size and start inside the old last cluster.
            if start > old_size && old_size > 0 {
                let old_c_idx = (old_size / cs) as usize;
                let old_in_c = (old_size % cs) as usize;
                if old_in_c != 0
                    && let Some(&c) = chain.get(old_c_idx)
                {
                    let hole_end_in_c = if start < (old_c_idx as u64 + 1) * cs {
                        (start - old_c_idx as u64 * cs) as usize
                    } else {
                        self.bpb.cluster_size as usize
                    };
                    if hole_end_in_c > old_in_c {
                        let zeros = vec![0u8; hole_end_in_c - old_in_c];
                        let off = self.bpb.cluster_offset(c)? + old_in_c as u64;
                        write_aligned_backing(&*self.backing, off, &zeros).await?;
                    }
                }
            }

            let mut written = 0usize;
            while written < buf.len() {
                let cur = start + written as u64;
                let c_idx = (cur / cs) as usize;
                let in_c = (cur % cs) as usize;
                let &cluster = chain.get(c_idx).ok_or(Errno::EIO)?;
                let take = (buf.len() - written).min(self.bpb.cluster_size as usize - in_c);
                let byte_off = self.bpb.cluster_offset(cluster)? + in_c as u64;
                write_aligned_backing(&*self.backing, byte_off, &buf[written..written + take])
                    .await?;
                written += take;
            }

            let now = (self.clock)();
            let updated = {
                let mut st = self.state.borrow_mut();
                let n = st.nodes.get_mut(&node.id).ok_or(Errno::ESTALE)?;
                n.first_cluster = new_first;
                n.size = new_size_u64 as u32;
                n.mtime = now;
                n.ctime = now;
                n.clone()
            };
            if !updated.unlinked {
                self.update_sfn_on_disk(&updated).await?;
            }
            Ok(Written {
                len: written,
                offset: start,
            })
        })
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.check_rw()?;
            let st_open = self.check_open(open)?;
            if !st_open.access.writes() {
                return Err(Errno::EINVAL);
            }
            let _ = self.truncate_node(st_open.node_id, size).await?;
            Ok(())
        })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            let _ = self.check_open(open)?;
            if !self.read_only {
                self.write_fsinfo_if_dirty().await?;
                self.backing.flush().await?;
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
        self.try_lock(open, family, kind, range)
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let st_open = self.check_open(open)?;
            vfs::locks::validate(st_open.access, family, Some(kind), range)?;
            let owner = vfs::locks::resolve_lock_owner(open, family);
            let mut st = self.state.borrow_mut();
            let locks = st.locks.entry(st_open.node_id).or_default();
            let held = Held {
                owner,
                family,
                kind,
                range,
                ticket: None,
            };
            locks.acquire(held, None, &[])?;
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
            let st_open = self.check_open(open)?;
            vfs::locks::validate(st_open.access, family, None, range)?;
            let owner = vfs::locks::resolve_lock_owner(open, family);
            let mut st = self.state.borrow_mut();
            if let Some(locks) = st.locks.get_mut(&st_open.node_id) {
                locks.carve(owner, family, range);
                locks.wake();
            }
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
            let st_open = self.check_open(open)?;
            vfs::locks::validate(st_open.access, LockFamily::Posix, None, range)?;
            let owner = vfs::locks::resolve_lock_owner(open, LockFamily::Posix);
            let st = self.state.borrow();
            let Some(locks) = st.locks.get(&st_open.node_id) else {
                return Ok(None);
            };
            Ok(locks.conflict(&Held {
                owner,
                family: LockFamily::Posix,
                kind,
                range,
                ticket: None,
            }))
        })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            let st_open = {
                let mut st = self.state.borrow_mut();
                st.opens.remove(&open.id)
            };
            let Some(st_open) = st_open else {
                return Ok(());
            };
            let posix_owner = vfs::locks::resolve_lock_owner(open, LockFamily::Posix);
            let free_cluster = {
                let mut st = self.state.borrow_mut();
                if let Some(locks) = st.locks.get_mut(&st_open.node_id) {
                    locks.release_family(open.id, LockFamily::Flock);
                    locks.release_family(posix_owner, LockFamily::Posix);
                }
                if let Some(n) = st.nodes.get_mut(&st_open.node_id) {
                    n.open_count = n.open_count.saturating_sub(1);
                    if n.open_count == 0 && n.unlinked {
                        let fc = n.first_cluster;
                        st.nodes.remove(&st_open.node_id);
                        st.locks.remove(&st_open.node_id);
                        Some(fc)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(fc) = free_cluster
                && fc != 0
                && !self.read_only
            {
                let _ = self.free_chain(fc).await;
            }
            Ok(())
        })
    }

    fn sync_fs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.flush_all().await })
    }
}

/// Sector-aligned read adapter over any [`BlockBacking`].
async fn read_aligned_backing<B: BlockBacking>(
    backing: &B,
    offset: u64,
    dst: &mut [u8],
) -> Result<()> {
    if dst.is_empty() {
        return Ok(());
    }
    let total = backing.byte_len();
    let end = offset.checked_add(dst.len() as u64).ok_or(Errno::EINVAL)?;
    if end > total {
        return Err(Errno::EIO);
    }
    let sec = u64::from(backing.sector_size().max(512));
    if offset.is_multiple_of(sec) && (dst.len() as u64).is_multiple_of(sec) {
        let mut done = 0usize;
        while done < dst.len() {
            let n = backing
                .read_at(offset + done as u64, &mut dst[done..])
                .await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            done += n;
        }
        return Ok(());
    }
    let sec_usize = usize::try_from(sec).map_err(|_| Errno::EIO)?;
    let chunk_max = IO_CHUNK_BYTES.max(sec_usize);
    let mut copied = 0usize;
    while copied < dst.len() {
        let cur = offset + copied as u64;
        let aligned_start = (cur / sec) * sec;
        let head = (cur - aligned_start) as usize;
        let rem = dst.len() - copied;
        let take = rem.min(chunk_max.saturating_sub(head).max(1));
        let aligned_len = (head + take).div_ceil(sec_usize) * sec_usize;
        let mut scratch = vec![0u8; aligned_len];
        let mut got = 0usize;
        while got < aligned_len {
            let n = backing
                .read_at(aligned_start + got as u64, &mut scratch[got..])
                .await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            got += n;
        }
        dst[copied..copied + take].copy_from_slice(&scratch[head..head + take]);
        copied += take;
    }
    Ok(())
}

/// Sector-aligned write RMW adapter over any [`BlockBacking`].
async fn write_aligned_backing<B: BlockBacking>(
    backing: &B,
    offset: u64,
    src: &[u8],
) -> Result<()> {
    if backing.is_read_only() {
        return Err(Errno::EROFS);
    }
    if src.is_empty() {
        return Ok(());
    }
    let total = backing.byte_len();
    let end = offset.checked_add(src.len() as u64).ok_or(Errno::ENOSPC)?;
    if end > total {
        return Err(Errno::ENOSPC);
    }
    let sec = u64::from(backing.sector_size().max(512));
    if offset.is_multiple_of(sec) && (src.len() as u64).is_multiple_of(sec) {
        let mut sent = 0usize;
        while sent < src.len() {
            let n = backing.write_at(offset + sent as u64, &src[sent..]).await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            sent += n;
        }
        return Ok(());
    }
    let sec_usize = usize::try_from(sec).map_err(|_| Errno::EIO)?;
    let chunk_max = IO_CHUNK_BYTES.max(sec_usize);
    let mut written = 0usize;
    while written < src.len() {
        let cur = offset + written as u64;
        let aligned_start = (cur / sec) * sec;
        let head = (cur - aligned_start) as usize;
        let rem = src.len() - written;
        let take = rem.min(chunk_max.saturating_sub(head).max(1));
        let end_in_chunk = head + take;
        let aligned_len = end_in_chunk.div_ceil(sec_usize) * sec_usize;
        let mut scratch = vec![0u8; aligned_len];
        let head_unaligned = head != 0;
        let tail_unaligned = end_in_chunk != aligned_len;
        if aligned_len == sec_usize && (head_unaligned || tail_unaligned) {
            read_aligned_backing(backing, aligned_start, &mut scratch).await?;
        } else {
            if head_unaligned {
                read_aligned_backing(backing, aligned_start, &mut scratch[..sec_usize]).await?;
            }
            if tail_unaligned {
                let tail_off = aligned_start + (aligned_len - sec_usize) as u64;
                read_aligned_backing(backing, tail_off, &mut scratch[aligned_len - sec_usize..])
                    .await?;
            }
        }
        scratch[head..end_in_chunk].copy_from_slice(&src[written..written + take]);
        let mut sent = 0usize;
        while sent < aligned_len {
            let n = backing
                .write_at(aligned_start + sent as u64, &scratch[sent..])
                .await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            sent += n;
        }
        written += take;
    }
    Ok(())
}

fn casefold_name(name: &str) -> String {
    name.to_lowercase()
}

fn validate_vfat_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(Errno::EINVAL);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(Errno::EINVAL);
    }
    let utf16_len: usize = name.encode_utf16().count();
    if utf16_len > MAX_LFN_UTF16 {
        return Err(Errno::ENAMETOOLONG);
    }
    for ch in name.chars() {
        if (ch as u32) < 0x20 || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in sfn {
        sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(b);
    }
    sum
}

fn is_valid_sfn_byte(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'0'..=b'9'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'-'
            | b'@'
            | b'^'
            | b'_'
            | b'`'
            | b'{'
            | b'}'
            | b'~'
    )
}

fn try_exact_uppercase_sfn(name: &str) -> Option<[u8; 11]> {
    if !name.is_ascii() || name.starts_with('.') {
        return None;
    }
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => {
            if e.contains('.') || e.is_empty() || e.len() > 3 {
                return None;
            }
            (b, e)
        }
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 {
        return None;
    }
    let mut out = [b' '; 11];
    for (i, b) in base.bytes().enumerate() {
        if !is_valid_sfn_byte(b) {
            return None;
        }
        out[i] = b;
    }
    for (i, b) in ext.bytes().enumerate() {
        if !is_valid_sfn_byte(b) {
            return None;
        }
        out[8 + i] = b;
    }
    Some(out)
}

fn generate_sfn(name: &str, used: &HashSet<[u8; 11]>) -> Result<([u8; 11], bool)> {
    if let Some(exact) = try_exact_uppercase_sfn(name)
        && !used.contains(&exact)
    {
        return Ok((exact, false));
    }

    let trimmed = name.trim_start_matches('.');
    let (raw_base, raw_ext) = match trimmed.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (trimmed, ""),
    };

    let clean_base: Vec<u8> = raw_base
        .bytes()
        .filter(|&b| b != b' ' && b != b'.')
        .map(|b| {
            let up = b.to_ascii_uppercase();
            if is_valid_sfn_byte(up) { up } else { b'_' }
        })
        .collect();
    let clean_ext: Vec<u8> = raw_ext
        .bytes()
        .filter(|&b| b != b' ' && b != b'.')
        .map(|b| {
            let up = b.to_ascii_uppercase();
            if is_valid_sfn_byte(up) { up } else { b'_' }
        })
        .take(3)
        .collect();

    let mut ext_arr = [b' '; 3];
    for (i, &b) in clean_ext.iter().enumerate() {
        ext_arr[i] = b;
    }

    for n in 1u32..=999_999 {
        let suffix = format!("~{n}");
        let max_prefix = 8usize.saturating_sub(suffix.len());
        let mut sfn = [b' '; 11];
        let mut pos = 0usize;
        if clean_base.is_empty() {
            sfn[0] = b'F';
            pos = 1.min(max_prefix);
        } else {
            for &b in clean_base.iter().take(max_prefix) {
                sfn[pos] = b;
                pos += 1;
            }
        }
        for b in suffix.bytes() {
            if pos < 8 {
                sfn[pos] = b;
                pos += 1;
            }
        }
        sfn[8..11].copy_from_slice(&ext_arr);
        if !used.contains(&sfn) {
            return Ok((sfn, true));
        }
    }
    Err(Errno::ENOSPC)
}

fn build_lfn_entries(name: &str, sfn: &[u8; 11]) -> Result<Vec<[u8; 32]>> {
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.is_empty() || units.len() > MAX_LFN_UTF16 {
        return Err(Errno::ENAMETOOLONG);
    }
    let checksum = sfn_checksum(sfn);
    let count = units.len().div_ceil(13);
    let mut out = Vec::with_capacity(count);
    for seq in (1..=count).rev() {
        let mut rec = [0u8; 32];
        rec[0] = if seq == count {
            (seq as u8) | 0x40
        } else {
            seq as u8
        };
        rec[11] = ATTR_LFN;
        rec[12] = 0;
        rec[13] = checksum;
        rec[26] = 0;
        rec[27] = 0;

        let base_idx = (seq - 1) * 13;
        let mut chars = [0xFFFFu16; 13];
        for (i, slot) in chars.iter_mut().enumerate() {
            let idx = base_idx + i;
            if idx < units.len() {
                *slot = units[idx];
            } else if idx == units.len() {
                *slot = 0x0000;
            }
        }
        for i in 0..5 {
            rec[1 + i * 2..3 + i * 2].copy_from_slice(&chars[i].to_le_bytes());
        }
        for i in 0..6 {
            rec[14 + i * 2..16 + i * 2].copy_from_slice(&chars[5 + i].to_le_bytes());
        }
        for i in 0..2 {
            rec[28 + i * 2..30 + i * 2].copy_from_slice(&chars[11 + i].to_le_bytes());
        }
        out.push(rec);
    }
    Ok(out)
}

fn extract_lfn_units(rec: &[u8]) -> [u16; 13] {
    let mut out = [0u16; 13];
    for i in 0..5 {
        out[i] = u16::from_le_bytes([rec[1 + i * 2], rec[2 + i * 2]]);
    }
    for i in 0..6 {
        out[5 + i] = u16::from_le_bytes([rec[14 + i * 2], rec[15 + i * 2]]);
    }
    for i in 0..2 {
        out[11 + i] = u16::from_le_bytes([rec[28 + i * 2], rec[29 + i * 2]]);
    }
    out
}

fn decode_sfn_name(sfn: &[u8; 11], nt_res: u8) -> String {
    let base_raw = std::str::from_utf8(&sfn[0..8]).unwrap_or("").trim_end();
    let ext_raw = std::str::from_utf8(&sfn[8..11]).unwrap_or("").trim_end();
    let base = if nt_res & 0x08 != 0 {
        base_raw.to_ascii_lowercase()
    } else {
        base_raw.to_string()
    };
    let ext = if nt_res & 0x10 != 0 {
        ext_raw.to_ascii_lowercase()
    } else {
        ext_raw.to_string()
    };
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

#[derive(Default)]
struct DirectoryScan {
    entries: Vec<ParsedDirEntry>,
    lfn_parts: Vec<(u8, u8, [u16; 13], usize)>,
    slots: usize,
    trailing_free: usize,
    best_start: usize,
    best_len: usize,
    end_marker: Option<usize>,
}

impl DirectoryScan {
    fn push_cluster(&mut self, parent_cluster: u32, raw: &[u8]) -> Result<()> {
        for rec in raw.chunks_exact(DIR_ENTRY_BYTES) {
            let idx = self.slots;
            let first = rec[0];
            if first == 0 {
                self.end_marker = Some(idx);
                break;
            }
            self.slots += 1;
            if first == 0xE5 {
                self.lfn_parts.clear();
                self.trailing_free += 1;
                if self.trailing_free > self.best_len {
                    self.best_len = self.trailing_free;
                    self.best_start = self.slots - self.trailing_free;
                }
                continue;
            }
            self.trailing_free = 0;
            let attr = rec[11];
            if attr == ATTR_LFN {
                let seq = first;
                let cksum = rec[13];
                let units = extract_lfn_units(rec);
                if seq & 0x40 != 0 {
                    self.lfn_parts.clear();
                }
                if self.lfn_parts.len() >= MAX_LFN_UTF16.div_ceil(13) {
                    return Err(Errno::EIO);
                }
                self.lfn_parts.push((seq, cksum, units, idx));
                continue;
            }
            if attr & ATTR_VOLUME_ID != 0 {
                self.lfn_parts.clear();
                continue;
            }

            if self.entries.len() >= MAX_DIR_ENTRIES {
                return Err(Errno::EFBIG);
            }
            let mut sfn = [0u8; 11];
            sfn.copy_from_slice(&rec[0..11]);
            let expected_cksum = sfn_checksum(&sfn);

            let (name, lfn_start_idx) = if !self.lfn_parts.is_empty()
                && self.lfn_parts[0].0 & 0x40 != 0
                && (self.lfn_parts[0].0 & 0x1F) as usize == self.lfn_parts.len()
                && self
                    .lfn_parts
                    .iter()
                    .enumerate()
                    .all(|(pos, &(seq, ck, _, _))| {
                        let want_seq = (self.lfn_parts.len() - pos) as u8;
                        (seq & 0x1F) == want_seq && ck == expected_cksum
                    }) {
                let mut units = Vec::with_capacity(self.lfn_parts.len() * 13);
                for &(_, _, chunk, _) in self.lfn_parts.iter().rev() {
                    for u in chunk {
                        if u == 0x0000 || u == 0xFFFF {
                            break;
                        }
                        units.push(u);
                    }
                }
                let start = self.lfn_parts[0].3;
                match String::from_utf16(&units) {
                    Ok(s) if !s.is_empty() => (s, start),
                    _ => (decode_sfn_name(&sfn, rec[12]), idx),
                }
            } else {
                (decode_sfn_name(&sfn, rec[12]), idx)
            };
            self.lfn_parts.clear();

            let hi = u32::from(u16::from_le_bytes([rec[20], rec[21]]));
            let lo = u32::from(u16::from_le_bytes([rec[26], rec[27]]));
            let first_cluster = ((hi << 16) | lo) & FAT32_MASK;
            let size = u32::from_le_bytes([rec[28], rec[29], rec[30], rec[31]]);
            let wrt_time = u16::from_le_bytes([rec[22], rec[23]]);
            let wrt_date = u16::from_le_bytes([rec[24], rec[25]]);
            let crt_time = u16::from_le_bytes([rec[14], rec[15]]);
            let crt_date = u16::from_le_bytes([rec[16], rec[17]]);

            self.entries.push(ParsedDirEntry {
                name,
                sfn,
                attr,
                first_cluster,
                size,
                mtime: dos_to_timespec(wrt_time, wrt_date),
                ctime: dos_to_timespec(crt_time, crt_date),
                loc: DirEntryLoc {
                    parent_cluster,
                    lfn_start_idx,
                    sfn_idx: idx,
                },
            });
        }
        Ok(())
    }
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn timespec_to_dos(ts: Timespec) -> (u16, u16) {
    // Convert Unix seconds to UTC calendar components (clamped to DOS 1980..=2107).
    const UNIX_1980: u64 = 315_532_800;
    if ts.sec < UNIX_1980 {
        return (0, (1 << 5) | 1);
    }
    let mut days = (ts.sec - UNIX_1980) / 86_400;
    let rem = (ts.sec - UNIX_1980) % 86_400;
    let hour = (rem / 3600) as u16;
    let min = ((rem % 3600) / 60) as u16;
    let sec2 = ((rem % 60) / 2) as u16;

    let mut year = 1980i64;
    loop {
        let yd = if is_leap_year(year) { 366 } else { 365 };
        if days < yd || year >= 2107 {
            break;
        }
        days -= yd;
        year += 1;
    }
    let mut month = 1u32;
    while month <= 12 {
        let md = u64::from(days_in_month(year, month));
        if days < md {
            break;
        }
        days -= md;
        month += 1;
    }
    let day = (days as u32 + 1).clamp(1, 31) as u16;
    let dos_year = ((year - 1980).clamp(0, 127)) as u16;
    let dos_date = (dos_year << 9) | ((month.clamp(1, 12) as u16) << 5) | day;
    let dos_time = (hour << 11) | (min << 5) | sec2;
    (dos_time, dos_date)
}

fn dos_to_timespec(dos_time: u16, dos_date: u16) -> Timespec {
    const UNIX_1980: u64 = 315_532_800;
    let year = 1980i64 + i64::from((dos_date >> 9) & 0x7F);
    let month = u32::from((dos_date >> 5) & 0x0F).clamp(1, 12);
    let day = u32::from(dos_date & 0x1F).clamp(1, 31);
    let hour = u64::from((dos_time >> 11) & 0x1F).min(23);
    let min = u64::from((dos_time >> 5) & 0x3F).min(59);
    let sec = u64::from((dos_time & 0x1F) * 2).min(59);

    let mut days = 0u64;
    for y in 1980..year {
        days += if is_leap_year(y) { 366 } else { 365 };
    }
    for m in 1..month {
        days += u64::from(days_in_month(year, m));
    }
    days += u64::from(day.saturating_sub(1));
    Timespec {
        sec: UNIX_1980 + days * 86_400 + hour * 3600 + min * 60 + sec,
        nsec: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_store::MemBlockBacking;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    /// Build a minimal valid 34 MiB FAT32 image matching `mkfs_fat.rs`.
    fn make_fat32_backing(volume_id: u32, label: &[u8; 11]) -> Rc<MemBlockBacking> {
        let size_bytes: usize = 34 * 1024 * 1024;
        let bps = 512u32;
        let spc = 1u8;
        let reserved = 32u16;
        let num_fats = 2u8;
        let total_sectors = (size_bytes as u64 / u64::from(bps)) as u32;
        let mut fat_sectors = 1u32;
        loop {
            let data = u64::from(total_sectors)
                - u64::from(reserved)
                - u64::from(num_fats) * u64::from(fat_sectors);
            let clusters = data / u64::from(spc);
            if u64::from(fat_sectors) * 128 >= clusters + 2 {
                break;
            }
            fat_sectors += 1;
        }
        let data_sectors = total_sectors - u32::from(reserved) - u32::from(num_fats) * fat_sectors;
        let total_clusters = data_sectors / u32::from(spc);

        let backing = Rc::new(MemBlockBacking::new(size_bytes, 512).unwrap());
        let mut bpb = [0u8; 512];
        bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        bpb[3..11].copy_from_slice(b"OSMKFAT ");
        bpb[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        bpb[13] = spc;
        bpb[14..16].copy_from_slice(&reserved.to_le_bytes());
        bpb[16] = num_fats;
        bpb[21] = 0xF8;
        bpb[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        bpb[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
        bpb[48..50].copy_from_slice(&1u16.to_le_bytes());
        bpb[50..52].copy_from_slice(&6u16.to_le_bytes());
        bpb[66] = 0x29;
        bpb[67..71].copy_from_slice(&volume_id.to_le_bytes());
        bpb[71..82].copy_from_slice(label);
        bpb[82..90].copy_from_slice(b"FAT32   ");
        bpb[510] = 0x55;
        bpb[511] = 0xAA;

        let mut fsi = [0u8; 512];
        fsi[0..4].copy_from_slice(&FSINFO_LEAD_SIG.to_le_bytes());
        fsi[484..488].copy_from_slice(&FSINFO_STRUC_SIG.to_le_bytes());
        fsi[488..492].copy_from_slice(&(total_clusters - 1).to_le_bytes());
        fsi[492..496].copy_from_slice(&3u32.to_le_bytes());
        fsi[508..512].copy_from_slice(&FSINFO_TRAIL_SIG.to_le_bytes());

        let mut fat0 = [0u8; 512];
        fat0[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
        fat0[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        fat0[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

        block_on(async {
            write_aligned_backing(&*backing, 0, &bpb).await.unwrap();
            write_aligned_backing(&*backing, 512, &fsi).await.unwrap();
            let fat1_off = u64::from(reserved) * 512;
            let fat2_off = fat1_off + u64::from(fat_sectors) * 512;
            write_aligned_backing(&*backing, fat1_off, &fat0)
                .await
                .unwrap();
            write_aligned_backing(&*backing, fat2_off, &fat0)
                .await
                .unwrap();
            backing.flush().await.unwrap();
        });
        backing
    }

    fn fixed_clock() -> CowFsClock {
        Rc::new(|| Timespec {
            sec: 1_735_000_000,
            nsec: 0,
        })
    }

    #[test]
    fn vfat_lfn_roundtrip_rename_truncate_and_reopen() {
        block_on(async {
            let backing = make_fat32_backing(0x1234_ABCD, b"EFI        ");
            let fs = VfatFs::open(Rc::clone(&backing), false, fixed_clock())
                .await
                .expect("open fat32");
            assert_eq!(fs.volume_uuid(), "1234-ABCD");
            assert_eq!(fs.label(), "EFI");

            let cred = Cred::root();
            let loader = fs
                .mkdir(&cred, &fs.root(), "loader", 0o755)
                .await
                .expect("mkdir loader");
            let entries = fs
                .mkdir(&cred, &loader.handle, "entries", 0o755)
                .await
                .expect("mkdir entries");

            // Create a hidden dotfile temp name (`.boot-abc.tmp`) and atomically rename to LFN BLS entry!
            let mut wo = OpenOptions::new();
            wo.write(true).create(true).create_new(true);
            let (_tmp_ent, tmp_open) = fs
                .create(&cred, &entries.handle, ".boot-123456.tmp", 0o644, &wo)
                .await
                .expect("create dotfile");
            let bls_payload = b"title OS Local\nversion 3.0.0\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=abc ro rootflags=subvol=@\n";
            fs.write_at(&tmp_open, bls_payload, WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&tmp_open).await.unwrap();
            fs.rename(
                &cred,
                &entries.handle,
                ".boot-123456.tmp",
                &entries.handle,
                "os-local.conf",
                RenameFlags::empty(),
            )
            .await
            .expect("atomic rename");

            // Write a multi-cluster LFN file (> 10 KiB).
            let mut big = Vec::with_capacity(12_345);
            for i in 0..12_345usize {
                big.push((i % 251) as u8);
            }
            let (_sig_ent, sig_open) = fs
                .create(&cred, &fs.root(), "vmlinuz-os-wasm.sig", 0o644, &wo)
                .await
                .unwrap();
            fs.write_at(&sig_open, &big, WriteAt::Offset(0))
                .await
                .unwrap();
            fs.release(&sig_open).await.unwrap();
            fs.close_clean().await.unwrap();

            // Reopen read-only and verify everything persisted cleanly!
            let ro_fs = VfatFs::open(Rc::clone(&backing), true, fixed_clock())
                .await
                .expect("reopen ro");
            let stfs = ro_fs.statfs(&cred).await.unwrap();
            assert_eq!(stfs.block_size, 512);
            assert!(stfs.blocks >= u64::from(FAT32_MIN_CLUSTERS));
            assert!(ro_fs.mkdir(&cred, &ro_fs.root(), "denied", 0o755).await == Err(Errno::EROFS));

            let l_dir = ro_fs.lookup(&cred, &ro_fs.root(), "loader").await.unwrap();
            let e_dir = ro_fs.lookup(&cred, &l_dir.handle, "entries").await.unwrap();
            let list = ro_fs.read_dir(&cred, &e_dir.handle).await.unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].name, "os-local.conf");

            let bls_ent = ro_fs
                .lookup(&cred, &e_dir.handle, "OS-LOCAL.CONF")
                .await
                .expect("case-insensitive FAT lookup");
            let mut ro = OpenOptions::new();
            ro.read(true);
            let h = ro_fs.open(&cred, &bls_ent.handle, &ro).await.unwrap();
            let mut got = vec![0u8; 256];
            let n = ro_fs.read_at(&h, &mut got, 0).await.unwrap();
            assert_eq!(&got[..n], bls_payload);
            ro_fs.release(&h).await.unwrap();

            let sig_ent = ro_fs
                .lookup(&cred, &ro_fs.root(), "vmlinuz-os-wasm.sig")
                .await
                .unwrap();
            assert_eq!(sig_ent.metadata.size, 12_345);
            let sh = ro_fs.open(&cred, &sig_ent.handle, &ro).await.unwrap();
            let mut got_big = vec![0u8; 12_345];
            let n2 = ro_fs.read_at(&sh, &mut got_big, 0).await.unwrap();
            assert_eq!(n2, 12_345);
            assert_eq!(got_big, big);
            ro_fs.release(&sh).await.unwrap();
        });
    }

    struct FaultDisk {
        inner: Rc<MemBlockBacking>,
        fail_write: Cell<usize>,
        fail_flush: Cell<usize>,
    }

    impl BlockBacking for FaultDisk {
        fn byte_len(&self) -> u64 {
            self.inner.byte_len()
        }
        fn sector_size(&self) -> u32 {
            self.inner.sector_size()
        }
        fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
            self.inner.read_at(offset, dst)
        }
        fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
            let n = self.fail_write.get();
            self.fail_write.set(n.saturating_sub(1));
            if n == 1 {
                return Box::pin(async { Err(Errno::EIO) });
            }
            self.inner.write_at(offset, src)
        }
        fn flush(&self) -> BoxFuture<'_, ()> {
            let n = self.fail_flush.get();
            self.fail_flush.set(n.saturating_sub(1));
            if n == 1 {
                return Box::pin(async { Err(Errno::EIO) });
            }
            self.inner.flush()
        }
    }

    #[test]
    fn failed_replacement_and_case_only_rename_keep_both_files_on_disk() {
        block_on(async {
            let disk = Rc::new(FaultDisk {
                inner: make_fat32_backing(123, b"EFI        "),
                fail_write: Cell::new(0),
                fail_flush: Cell::new(0),
            });
            let fs = VfatFs::open(disk.clone(), false, fixed_clock())
                .await
                .unwrap();
            let cred = Cred::root();
            let root = fs.root();
            let files = [("new.tmp", b"new"), ("boot.conf", b"old")];
            let mut wo = OpenOptions::new();
            wo.write(true).create(true).create_new(true);
            for (name, bytes) in files {
                let (_, open) = fs.create(&cred, &root, name, 0o644, &wo).await.unwrap();
                fs.write_at(&open, bytes, WriteAt::Offset(0)).await.unwrap();
                fs.release(&open).await.unwrap();
            }
            fs.flush_all().await.unwrap();
            for (src, dst) in [("new.tmp", "boot.conf"), ("boot.conf", "Boot.Conf")] {
                for (write, flush) in [(2, 0), (0, 1), (0, 2)] {
                    disk.fail_write.set(write);
                    disk.fail_flush.set(flush);
                    assert_eq!(
                        fs.rename(&cred, &root, src, &root, dst, RenameFlags::empty())
                            .await,
                        Err(Errno::EIO)
                    );
                    let check = VfatFs::open(disk.inner.clone(), true, fixed_clock())
                        .await
                        .unwrap();
                    let entries = check.read_dir(&cred, &check.root()).await.unwrap();
                    assert_eq!(entries.len(), files.len());
                    for (name, bytes) in files {
                        assert!(entries.iter().any(|e| e.name == name));
                        let entry = check.lookup(&cred, &check.root(), name).await.unwrap();
                        let mut ro = OpenOptions::new();
                        ro.read(true);
                        let file = check.open(&cred, &entry.handle, &ro).await.unwrap();
                        let mut got = [0; 3];
                        assert_eq!(check.read_at(&file, &mut got, 0).await.unwrap(), 3);
                        assert_eq!(&got, bytes);
                        check.release(&file).await.unwrap();
                    }
                }
            }
            fs.rename(
                &cred,
                &root,
                "boot.conf",
                &root,
                "Boot.Conf",
                RenameFlags::empty(),
            )
            .await
            .unwrap();
            fs.rename(
                &cred,
                &root,
                "new.tmp",
                &root,
                "Boot.Conf",
                RenameFlags::empty(),
            )
            .await
            .unwrap();
            let list = fs.read_dir(&cred, &root).await.unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].name, "Boot.Conf");
        });
    }

    #[test]
    fn directory_stream_carries_lfn_and_reports_overflow_instead_of_truncating() {
        let mut scan = DirectoryScan::default();
        let mut sfn = [0; DIR_ENTRY_BYTES];
        sfn[..11].copy_from_slice(b"BOOT    CFG");
        let long = "very-long-boot-entry.conf";
        for rec in build_lfn_entries(long, b"BOOT    CFG").unwrap() {
            scan.push_cluster(2, &rec).unwrap();
        }
        scan.push_cluster(2, &sfn).unwrap();
        assert_eq!(scan.entries[0].name, long);
        assert_eq!(scan.entries[0].loc.lfn_start_idx, 0);
        for _ in 1..MAX_DIR_ENTRIES {
            scan.push_cluster(2, &sfn).unwrap();
        }
        assert_eq!(scan.entries.len(), MAX_DIR_ENTRIES);
        assert_eq!(scan.push_cluster(2, &sfn), Err(Errno::EFBIG));

        let mut malformed = DirectoryScan::default();
        let mut rec = [0; DIR_ENTRY_BYTES];
        rec[0] = 1;
        rec[11] = ATTR_LFN;
        for _ in 0..MAX_LFN_UTF16.div_ceil(13) {
            malformed.push_cluster(2, &rec).unwrap();
        }
        assert_eq!(malformed.push_cluster(2, &rec), Err(Errno::EIO));
    }

    #[test]
    fn vfat_rejects_corrupt_bpb_and_cyclic_fat_chain() {
        block_on(async {
            // Corrupt boot signature fails closed.
            let bad = Rc::new(MemBlockBacking::new(34 * 1024 * 1024, 512).unwrap());
            assert_eq!(
                VfatFs::open(Rc::clone(&bad), true, fixed_clock())
                    .await
                    .err(),
                Some(Errno::EINVAL)
            );

            // Cyclic FAT chain on root cluster (2 -> 3 -> 2) fails closed with EIO!
            let cyc = make_fat32_backing(0xCAFE_BABE, b"CYCLIC     ");
            let fat1_off = 32u64 * 512;
            let mut fat_cycle = [0u8; 512];
            fat_cycle[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            fat_cycle[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            fat_cycle[8..12].copy_from_slice(&3u32.to_le_bytes()); // cluster 2 -> 3
            fat_cycle[12..16].copy_from_slice(&2u32.to_le_bytes()); // cluster 3 -> 2 (cycle!)
            write_aligned_backing(&*cyc, fat1_off, &fat_cycle)
                .await
                .unwrap();
            assert_eq!(
                VfatFs::open(cyc, true, fixed_clock()).await.err(),
                Some(Errno::EIO)
            );
        });
    }
}
