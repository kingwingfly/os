//! Pure-Rust `mkfs.fat` (FAT32) formatter for EFI System Partitions (`/dev/vdNpM`, `/dev/vdN`,
//! `/dev/mapper/*`, or regular disk image files).
//!
//! Writes a Microsoft FAT32-compliant Boot Sector (BPB + EBPB), FSInfo sector, Backup Boot +
//! Backup FSInfo at sectors 6–7, mirrored FAT1 & FAT2 tables, and zeroed Root Directory cluster
//! (with optional volume label entry), flushes, and verifies readback.

use abi::contract::cowfs_ioctl;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};

const USAGE: &str = "\
Usage: mkfs.fat [-F 32] [-n LABEL] [-i VOLUME_ID] [-s SECTORS_PER_CLUSTER] [-f] [-v] TARGET

Format a block device partition or disk image as a valid FAT32 filesystem (for EFI System Partitions).

Options:
  -F 32           FAT size (only 32-bit FAT32 is supported)
  -n LABEL        Volume label (up to 11 ASCII characters, padded with spaces)
  -i VOLUME_ID    8-digit hexadecimal volume serial ID (default: random)
  -s SPC          Sectors per cluster (power of two: 1, 2, 4, 8, 16, 32, 64)
  -f, --force     Overwrite an existing filesystem, LUKS container, or GPT partition table
  -v              Verbose output
  -h, --help      Show this help
";

const SECTOR_SIZE: u64 = 512;
const RESERVED_SECTORS: u16 = 32;
const NUM_FATS: u8 = 2;
const ROOT_CLUSTER: u32 = 2;
const FSINFO_SECTOR: u16 = 1;
const BACKUP_BOOT_SECTOR: u16 = 6;
/// Minimum clusters required by Microsoft FAT32 specification (`65525`).
const FAT32_MIN_CLUSTERS: u64 = 65_525;
/// Smallest partition/image that can hold >= 65525 512-byte clusters + FATs + reserved sectors (~33 MiB).
pub const FAT32_MIN_BYTES: u64 = 33 * 1024 * 1024;

/// Computed FAT32 filesystem geometry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fat32Layout {
    pub total_sectors: u32,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub fat_size_sectors: u32,
    pub cluster_count: u32,
    pub volume_id: u32,
    pub label: [u8; 11],
}

impl Fat32Layout {
    pub fn volume_id_string(&self) -> String {
        format!(
            "{:04X}-{:04X}",
            (self.volume_id >> 16) & 0xFFFF,
            self.volume_id & 0xFFFF
        )
    }

    pub fn label_string(&self) -> String {
        String::from_utf8_lossy(&self.label).trim_end().to_string()
    }
}

/// Abstract read/write/flush block target so `mkfs.fat` works cleanly on both real OS devices/files
/// and in-process integration test devices.
pub trait FatTarget {
    fn size_bytes(&self) -> io::Result<u64>;
    fn check_not_busy(&self) -> io::Result<()> {
        Ok(())
    }
    fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()>;
    fn write_all_at(&mut self, offset: u64, src: &[u8]) -> io::Result<()>;
    fn flush_all(&mut self) -> io::Result<()>;
    fn post_format_notify(&mut self) {}
}

/// Format an 11-byte uppercase ASCII FAT volume label.
pub fn encode_fat_label(raw: Option<&str>) -> Result<[u8; 11], String> {
    let mut out = *b"NO NAME    ";
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(out);
    };
    if s.len() > 11 {
        return Err(format!("volume label '{s}' exceeds 11 characters"));
    }
    out = [b' '; 11];
    for (i, b) in s.bytes().enumerate() {
        if !b.is_ascii_graphic() && b != b' ' {
            return Err(format!("invalid character in FAT volume label '{s}'"));
        }
        if matches!(
            b,
            b'"' | b'*' | b'+' | b',' | b'.' | b'/' | b':' | b';' | b'<' | b'=' | b'>' | b'?' | b'[' | b'\\' | b']' | b'|'
        ) {
            return Err(format!(
                "character '{}' is forbidden in FAT volume labels",
                b as char
            ));
        }
        out[i] = b.to_ascii_uppercase();
    }
    Ok(out)
}

/// Compute a valid Microsoft-compliant FAT32 layout for `size_bytes`.
pub fn compute_fat32_layout(
    size_bytes: u64,
    requested_spc: Option<u8>,
    volume_id: u32,
    label: [u8; 11],
) -> Result<Fat32Layout, String> {
    let total_sectors_u64 = size_bytes / SECTOR_SIZE;
    if total_sectors_u64 < 66_000 {
        return Err(format!(
            "target too small for FAT32 ({} bytes; minimum ~33 MiB for >= 65525 clusters)",
            size_bytes
        ));
    }
    let total_sectors = u32::try_from(total_sectors_u64).map_err(|_| {
        "target exceeds 32-bit FAT32 sector limit (2 TiB at 512-byte sectors)".to_string()
    })?;

    let spc_candidates: Vec<u8> = match requested_spc {
        Some(spc) => {
            if !spc.is_power_of_two() || spc > 64 {
                return Err(format!(
                    "invalid sectors per cluster {spc} (must be power of 2 in 1..=64)"
                ));
            }
            vec![spc]
        }
        None => {
            // Choose Linux mkfs.fat-like defaults by disk size, stepping down if needed to keep
            // `cluster_count >= 65525`.
            let preferred: &[u8] = if size_bytes < 260 * 1024 * 1024 {
                &[1]
            } else if size_bytes < 8 * 1024 * 1024 * 1024 {
                &[8, 4, 2, 1]
            } else if size_bytes < 16 * 1024 * 1024 * 1024 {
                &[16, 8, 4, 2, 1]
            } else {
                &[32, 16, 8, 4, 2, 1]
            };
            preferred.to_vec()
        }
    };

    for spc in spc_candidates {
        let spc_u64 = u64::from(spc);
        let res_u64 = u64::from(RESERVED_SECTORS);
        let num_fats_u64 = u64::from(NUM_FATS);
        let entries_per_fat_sector = SECTOR_SIZE / 4; // 128 FAT32 entries per 512-byte sector
        if total_sectors_u64 <= res_u64 {
            continue;
        }
        // Closed-form upper bound for `f * 128 >= ((total_sectors - res - num_fats * f) / spc) + 2`,
        // followed by exact monotonic refinement so `fat_sectors * 128 >= clusters + 2` ALWAYS holds
        // without fixed-point oscillation (e.g. 64 MiB with spc=1).
        let mut fat_sectors = (total_sectors_u64 - res_u64 + 2 * spc_u64)
            .div_ceil(entries_per_fat_sector * spc_u64 + num_fats_u64)
            .max(1);
        loop {
            let Some(overhead) = res_u64.checked_add(num_fats_u64 * fat_sectors) else {
                fat_sectors = 0;
                break;
            };
            if total_sectors_u64 <= overhead {
                fat_sectors = 0;
                break;
            }
            let clusters = (total_sectors_u64 - overhead) / spc_u64;
            if fat_sectors.saturating_mul(entries_per_fat_sector) >= clusters + 2 {
                break;
            }
            fat_sectors += 1;
        }
        if fat_sectors == 0 {
            continue;
        }
        // Tighten to the smallest valid FAT size if integer floor allows one fewer sector.
        while fat_sectors > 1 {
            let prev = fat_sectors - 1;
            let overhead = res_u64 + num_fats_u64 * prev;
            if total_sectors_u64 <= overhead {
                break;
            }
            let clusters = (total_sectors_u64 - overhead) / spc_u64;
            if prev.saturating_mul(entries_per_fat_sector) >= clusters + 2 {
                fat_sectors = prev;
            } else {
                break;
            }
        }
        let overhead = res_u64 + num_fats_u64 * fat_sectors;
        if total_sectors_u64 <= overhead {
            continue;
        }
        let data_sectors = total_sectors_u64 - overhead;
        let clusters = data_sectors / spc_u64;
        if clusters >= FAT32_MIN_CLUSTERS
            && clusters <= 0x0FFF_FFF0
            && fat_sectors.saturating_mul(entries_per_fat_sector) >= clusters + 2
        {
            return Ok(Fat32Layout {
                total_sectors,
                bytes_per_sector: SECTOR_SIZE as u16,
                sectors_per_cluster: spc,
                reserved_sectors: RESERVED_SECTORS,
                num_fats: NUM_FATS,
                fat_size_sectors: fat_sectors as u32,
                cluster_count: clusters as u32,
                volume_id,
                label,
            });
        }
    }

    Err(format!(
        "cannot construct valid FAT32 geometry (>= {FAT32_MIN_CLUSTERS} clusters) for {size_bytes} bytes"
    ))
}

/// Build the 512-byte FAT32 Boot Sector (BPB + EBPB).
pub fn build_boot_sector(layout: &Fat32Layout) -> [u8; 512] {
    let mut b = [0u8; 512];
    // Jump instruction + NOP.
    b[0] = 0xEB;
    b[1] = 0x58;
    b[2] = 0x90;
    // OEM name.
    b[3..11].copy_from_slice(b"OSMKFAT ");
    // BPB_BytsPerSec
    b[11..13].copy_from_slice(&layout.bytes_per_sector.to_le_bytes());
    // BPB_SecPerClus
    b[13] = layout.sectors_per_cluster;
    // BPB_RsvdSecCnt
    b[14..16].copy_from_slice(&layout.reserved_sectors.to_le_bytes());
    // BPB_NumFATs
    b[16] = layout.num_fats;
    // BPB_RootEntCnt = 0 (FAT32)
    // BPB_TotSec16 = 0 (FAT32)
    // BPB_Media = 0xF8 (fixed disk)
    b[21] = 0xF8;
    // BPB_FATSz16 = 0 (FAT32)
    // BPB_SecPerTrk = 63, BPB_NumHeads = 255
    b[24..26].copy_from_slice(&63u16.to_le_bytes());
    b[26..28].copy_from_slice(&255u16.to_le_bytes());
    // BPB_HiddSec = 0
    // BPB_TotSec32
    b[32..36].copy_from_slice(&layout.total_sectors.to_le_bytes());
    // BPB_FATSz32
    b[36..40].copy_from_slice(&layout.fat_size_sectors.to_le_bytes());
    // BPB_ExtFlags = 0 (mirrored FATs)
    // BPB_FSVer = 0
    // BPB_RootClus = 2
    b[44..48].copy_from_slice(&ROOT_CLUSTER.to_le_bytes());
    // BPB_FSInfo = 1
    b[48..50].copy_from_slice(&FSINFO_SECTOR.to_le_bytes());
    // BPB_BkBootSec = 6
    b[50..52].copy_from_slice(&BACKUP_BOOT_SECTOR.to_le_bytes());
    // BS_DrvNum = 0x80
    b[64] = 0x80;
    // BS_BootSig = 0x29
    b[66] = 0x29;
    // BS_VolID
    b[67..71].copy_from_slice(&layout.volume_id.to_le_bytes());
    // BS_VolLab
    b[71..82].copy_from_slice(&layout.label);
    // BS_FilSysType
    b[82..90].copy_from_slice(b"FAT32   ");
    // Signature 0x55AA
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

/// Build the 512-byte FAT32 FSInfo sector.
pub fn build_fsinfo_sector(layout: &Fat32Layout) -> [u8; 512] {
    let mut b = [0u8; 512];
    // FSI_LeadSig = 0x41615252
    b[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    // FSI_StrucSig = 0x61417272
    b[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    // FSI_Free_Count = cluster_count - 1 (root cluster allocated)
    let free = layout.cluster_count.saturating_sub(1);
    b[488..492].copy_from_slice(&free.to_le_bytes());
    // FSI_Nxt_Free = 3 (first cluster after root cluster 2)
    b[492..496].copy_from_slice(&3u32.to_le_bytes());
    // FSI_TrailSig = 0xAA550000 (00 00 55 AA in little-endian)
    b[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
    b
}

/// Detect whether the leading 8 KiB of a target already carries a known partition table,
/// LUKS2 container, CowFS superblock, or FAT filesystem signature.
fn detect_existing_signature(header: &[u8]) -> Option<&'static str> {
    if header.len() >= 520 && &header[512..520] == b"EFI PART" {
        return Some("GPT partition table");
    }
    if header.len() >= 512 && header[510] == 0x55 && header[511] == 0xAA && header[450] == 0xEE {
        return Some("protective MBR / GPT partition table");
    }
    if header.len() >= 6 && &header[0..6] == b"LUKS\xba\xbe" {
        return Some("LUKS encrypted container");
    }
    if (header.len() >= 8 && &header[0..8] == b"OSCOWB1\0")
        || (header.len() >= 4104 && &header[4096..4104] == b"OSCOWB1\0")
    {
        return Some("cowfs filesystem");
    }
    if header.len() >= 512 && header[510] == 0x55 && header[511] == 0xAA {
        if &header[82..90] == b"FAT32   " {
            return Some("FAT32 filesystem");
        }
        if &header[54..58] == b"FAT1" {
            return Some("FAT filesystem");
        }
    }
    None
}

/// Format `target` as FAT32, sync, and verify readback of BPB + FSInfo + Backup Boot + FAT1.
/// Refuses to overwrite an existing GPT, LUKS, cowfs, or FAT signature unless `force` is true,
/// and ALWAYS refuses if `target.check_not_busy()` reports an active mount/lease or read-only medium.
pub fn format_fat32_checked(
    target: &mut impl FatTarget,
    label: Option<&str>,
    volume_id: Option<u32>,
    requested_spc: Option<u8>,
    force: bool,
) -> io::Result<Fat32Layout> {
    target.check_not_busy()?;
    let size_bytes = target.size_bytes()?;
    let encoded_label =
        encode_fat_label(label).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let vol_id = match volume_id {
        Some(v) => v,
        None => {
            let mut rnd = [0u8; 4];
            getrandom::fill(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
            let id = u32::from_le_bytes(rnd);
            if id == 0 { 0x4F53_3230 } else { id }
        }
    };
    let layout = compute_fat32_layout(size_bytes, requested_spc, vol_id, encoded_label)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    if !force {
        let mut existing = [0u8; 8192];
        target.read_exact_at(0, &mut existing)?;
        if let Some(kind) = detect_existing_signature(&existing) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "target already contains a {kind}; refusing to overwrite without -f/--force"
                ),
            ));
        }
    }

    let boot = build_boot_sector(&layout);
    let fsinfo = build_fsinfo_sector(&layout);

    // 1. Zero reserved area (32 sectors = 16 KiB) and install Primary + Backup boot/FSInfo.
    let mut reserved = vec![0u8; usize::from(RESERVED_SECTORS) * SECTOR_SIZE as usize];
    reserved[0..512].copy_from_slice(&boot);
    reserved[512..1024].copy_from_slice(&fsinfo);
    let bk_off = usize::from(BACKUP_BOOT_SECTOR) * SECTOR_SIZE as usize;
    reserved[bk_off..bk_off + 512].copy_from_slice(&boot);
    reserved[bk_off + 512..bk_off + 1024].copy_from_slice(&fsinfo);
    target.write_all_at(0, &reserved)?;

    // 2. Initialize both FAT tables (zeroed in bounded 64 KiB chunks, with clusters 0..=2 set).
    let fat_bytes = u64::from(layout.fat_size_sectors) * SECTOR_SIZE;
    let zero_chunk = vec![0u8; 64 * 1024];
    let mut fat_head = [0u8; 512];
    fat_head[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes()); // Media + EOC
    fat_head[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // Clean shutdown marker
    fat_head[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // Root dir (cluster 2) EOC

    for fat_idx in 0..u64::from(layout.num_fats) {
        let fat_start = u64::from(RESERVED_SECTORS) * SECTOR_SIZE + fat_idx * fat_bytes;
        target.write_all_at(fat_start, &fat_head)?;
        let mut off = SECTOR_SIZE;
        while off < fat_bytes {
            let chunk = usize::try_from((fat_bytes - off).min(zero_chunk.len() as u64))
                .unwrap_or(zero_chunk.len());
            target.write_all_at(fat_start + off, &zero_chunk[..chunk])?;
            off += chunk as u64;
        }
    }

    // 3. Initialize Root Directory cluster (cluster 2) with optional volume label directory entry.
    let root_dir_off = (u64::from(RESERVED_SECTORS)
        + u64::from(layout.num_fats) * u64::from(layout.fat_size_sectors))
        * SECTOR_SIZE;
    let cluster_bytes = usize::from(layout.sectors_per_cluster) * SECTOR_SIZE as usize;
    let mut root_cluster = vec![0u8; cluster_bytes];
    if label.is_some_and(|s| !s.trim().is_empty()) {
        root_cluster[0..11].copy_from_slice(&layout.label);
        root_cluster[11] = 0x08; // ATTR_VOLUME_ID
    }
    target.write_all_at(root_dir_off, &root_cluster)?;

    target.flush_all()?;

    // 4. Verify readback of primary boot sector, FSInfo, backup boot sector, and FAT1 header.
    let mut rb_boot = [0u8; 512];
    target.read_exact_at(0, &mut rb_boot)?;
    if rb_boot != boot {
        return Err(io::Error::other("FAT32 boot sector readback mismatch"));
    }
    let mut rb_fsi = [0u8; 512];
    target.read_exact_at(SECTOR_SIZE, &mut rb_fsi)?;
    if rb_fsi != fsinfo {
        return Err(io::Error::other("FAT32 FSInfo readback mismatch"));
    }
    let mut rb_bk = [0u8; 512];
    target.read_exact_at(u64::from(BACKUP_BOOT_SECTOR) * SECTOR_SIZE, &mut rb_bk)?;
    if rb_bk != boot {
        return Err(io::Error::other(
            "FAT32 backup boot sector readback mismatch",
        ));
    }
    let mut rb_fat = [0u8; 512];
    target.read_exact_at(u64::from(RESERVED_SECTORS) * SECTOR_SIZE, &mut rb_fat)?;
    if rb_fat[0..12] != fat_head[0..12] {
        return Err(io::Error::other("FAT32 FAT1 header readback mismatch"));
    }

    target.post_format_notify();
    Ok(layout)
}

/// Format `target` as FAT32 without `--force` (refuses to overwrite existing GPT, LUKS, cowfs, or
/// FAT signatures, and refuses busy or read-only devices).
pub fn format_fat32(
    target: &mut impl FatTarget,
    label: Option<&str>,
    volume_id: Option<u32>,
    requested_spc: Option<u8>,
) -> io::Result<Fat32Layout> {
    format_fat32_checked(target, label, volume_id, requested_spc, false)
}

/// Real OS target backed by a block device (`/dev/vdNpM`, `/dev/vdN`, `/dev/mapper/*`) or regular
/// disk image file.
pub struct OsFatTarget {
    path: String,
    file: std::fs::File,
    size_bytes: u64,
    is_block: bool,
}

impl OsFatTarget {
    pub fn open(path: &str) -> io::Result<Self> {
        let is_block = path.starts_with("/dev/");
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let size_bytes = if is_block {
            // Try `BLK_GET_GEOMETRY` first; fall back to `metadata().len()` (patched by DevTmpFs).
            query_block_size(path).unwrap_or_else(|| file.metadata().map(|m| m.len()).unwrap_or(0))
        } else {
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{path} is not a regular file or block device"),
                ));
            }
            meta.len()
        };
        Ok(Self {
            path: path.to_string(),
            file,
            size_bytes,
            is_block,
        })
    }
}

fn query_block_ioctl(path: &str, request: u32) -> Option<Value> {
    let mut open_rep = os_posix::batch(&[abi::Call::Open {
        path: path.to_string(),
        flags: abi::O_RDONLY | abi::O_NOFOLLOW,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }])
    .ok()?;
    let open_val = open_rep.results.remove(0).into_result().ok()?;
    let fd = open_val["fd"].as_u64().and_then(|n| u32::try_from(n).ok())?;
    let ioctl_rep = os_posix::batch(&[abi::Call::Ioctl {
        fd: fd.into(),
        request,
        arg: Value::Null,
    }]);
    let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
    let mut rep = ioctl_rep.ok()?;
    rep.results.remove(0).into_result().ok()
}

fn query_block_size(path: &str) -> Option<u64> {
    query_block_ioctl(path, cowfs_ioctl::BLK_GET_GEOMETRY)?["size_bytes"].as_u64()
}

fn check_os_block_not_busy(path: &str) -> io::Result<()> {
    let resolved = std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string());
    let dev_base = resolved.rsplit('/').next().unwrap_or(&resolved);

    // 1. Refuse read-only or busy-partition devices via typed block ioctls.
    if let Some(geom) = query_block_ioctl(&resolved, cowfs_ioctl::BLK_GET_GEOMETRY) {
        if geom["read_only"].as_bool() == Some(true) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{resolved} is read-only"),
            ));
        }
        let is_part = geom["is_partition"].as_bool() == Some(true);
        if is_part {
            if let (Some(parent), Some(pnum)) = (
                geom["parent_device"].as_str(),
                geom["partition_number"].as_u64(),
            ) {
                let parent_path = if parent.starts_with('/') {
                    parent.to_string()
                } else {
                    format!("/dev/{parent}")
                };
                if let Some(parts) = query_block_ioctl(&parent_path, cowfs_ioctl::BLK_GET_PARTITIONS)
                    && let Some(arr) = parts["partitions"].as_array()
                    && arr.iter().any(|p| {
                        p["number"].as_u64() == Some(pnum) && p["busy"].as_bool() == Some(true)
                    })
                {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        format!("{resolved} is busy (active mount or dm-crypt lease)"),
                    ));
                }
            }
        } else if let Some(parts) = query_block_ioctl(&resolved, cowfs_ioctl::BLK_GET_PARTITIONS)
            && let Some(arr) = parts["partitions"].as_array()
            && arr.iter().any(|p| p["busy"].as_bool() == Some(true))
        {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!("{resolved} has active/busy child partitions"),
            ));
        }
    }

    // 2. Refuse any currently mounted device (`/proc/self/mountinfo` or `/proc/mounts`).
    if let Ok(mounts) = std::fs::read_to_string("/proc/self/mountinfo") {
        for line in mounts.lines() {
            if let Some((_, after)) = line.split_once(" - ") {
                let mut fields = after.split_whitespace();
                let _fstype = fields.next();
                if let Some(source) = fields.next()
                    && (source == path || source == resolved)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        format!("{resolved} is currently mounted"),
                    ));
                }
            }
        }
    } else if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            if let Some(source) = line.split_whitespace().next()
                && (source == path || source == resolved)
            {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!("{resolved} is currently mounted"),
                ));
            }
        }
    }

    // 3. Refuse any block device currently held as a slave by an active `dm-crypt` mapping.
    if let Ok(entries) = std::fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("dm-") {
                let slave = entry.path().join("slaves").join(dev_base);
                if slave.exists() {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        format!(
                            "{resolved} is currently held by {}",
                            name.to_string_lossy()
                        ),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn trigger_block_probe(path: &str) {
    let Ok(mut open_rep) = os_posix::batch(&[abi::Call::Open {
        path: path.to_string(),
        flags: abi::O_RDONLY | abi::O_NOFOLLOW,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }]) else {
        return;
    };
    let Ok(open_val) = open_rep.results.remove(0).into_result() else {
        return;
    };
    let Some(fd) = open_val["fd"].as_u64().and_then(|n| u32::try_from(n).ok()) else {
        return;
    };
    let _ = os_posix::batch(&[
        abi::Call::Ioctl {
            fd: fd.into(),
            request: cowfs_ioctl::BLK_PROBE,
            arg: Value::Null,
        },
        abi::Call::Close { fd: fd.into() },
    ]);
}

impl FatTarget for OsFatTarget {
    fn size_bytes(&self) -> io::Result<u64> {
        Ok(self.size_bytes)
    }

    fn check_not_busy(&self) -> io::Result<()> {
        if self.is_block {
            check_os_block_not_busy(&self.path)?;
        }
        Ok(())
    }

    fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(dst)
    }

    fn write_all_at(&mut self, offset: u64, src: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(src)
    }

    fn flush_all(&mut self) -> io::Result<()> {
        self.file.flush()?;
        self.file.sync_all()
    }

    fn post_format_notify(&mut self) {
        if self.is_block {
            trigger_block_probe(&self.path);
        }
    }
}

#[derive(Default)]
struct ParsedArgs {
    help: bool,
    fat_bits: Option<u8>,
    label: Option<String>,
    volume_id: Option<u32>,
    sectors_per_cluster: Option<u8>,
    force: bool,
    verbose: bool,
    target: Option<String>,
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                parsed.help = true;
                return Ok(parsed);
            }
            "-f" | "--force" => parsed.force = true,
            "-v" => parsed.verbose = true,
            "-F" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "mkfs.fat: -F requires an argument (32)".to_string())?;
                let bits: u8 = raw
                    .parse()
                    .map_err(|_| format!("mkfs.fat: invalid FAT size '{raw}'"))?;
                if bits != 32 {
                    return Err(format!(
                        "mkfs.fat: only FAT32 (-F 32) is supported, got -F {bits}"
                    ));
                }
                parsed.fat_bits = Some(bits);
            }
            s if s.starts_with("-F") => {
                let raw = &s[2..];
                let bits: u8 = raw
                    .parse()
                    .map_err(|_| format!("mkfs.fat: invalid FAT size '{raw}'"))?;
                if bits != 32 {
                    return Err(format!(
                        "mkfs.fat: only FAT32 (-F 32) is supported, got -F {bits}"
                    ));
                }
                parsed.fat_bits = Some(bits);
            }
            "-n" => {
                let lbl = iter
                    .next()
                    .ok_or_else(|| "mkfs.fat: -n requires a volume label".to_string())?;
                parsed.label = Some(lbl.clone());
            }
            "-i" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "mkfs.fat: -i requires a hex volume ID".to_string())?;
                let clean = raw.trim().trim_start_matches("0x").replace('-', "");
                let id = u32::from_str_radix(&clean, 16)
                    .map_err(|_| format!("mkfs.fat: invalid hex volume ID '{raw}'"))?;
                parsed.volume_id = Some(id);
            }
            "-s" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "mkfs.fat: -s requires sectors per cluster".to_string())?;
                let spc: u8 = raw
                    .parse()
                    .map_err(|_| format!("mkfs.fat: invalid sectors per cluster '{raw}'"))?;
                parsed.sectors_per_cluster = Some(spc);
            }
            "-S" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "mkfs.fat: -S requires sector size".to_string())?;
                if raw != "512" {
                    return Err(format!(
                        "mkfs.fat: only 512-byte logical sectors are supported (got {raw})"
                    ));
                }
            }
            s if s.starts_with('-') => {
                return Err(format!("mkfs.fat: unsupported option '{s}'"));
            }
            target => {
                if parsed.target.is_some() {
                    return Err("mkfs.fat: expected a single TARGET operand".into());
                }
                parsed.target = Some(target.to_string());
            }
        }
    }
    if !parsed.help && parsed.target.is_none() {
        return Err("mkfs.fat: missing TARGET device or image file".into());
    }
    Ok(parsed)
}

pub fn run_with_target<'a>(
    args: &[String],
    open_target: impl FnOnce(&str) -> io::Result<Box<dyn FatTarget + 'a>>,
) -> (String, Vec<String>, i32) {
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(e) => return (String::new(), vec![e], 2),
    };
    if parsed.help {
        return (USAGE.to_string(), Vec::new(), 0);
    }
    let target_path = parsed.target.unwrap();
    let target = match open_target(&target_path) {
        Ok(t) => t,
        Err(e) => {
            let msg = if let Some(errno) = os_posix::errno_of(&e) {
                format!("mkfs.fat: {target_path}: {errno:?}: {e}")
            } else {
                format!("mkfs.fat: {target_path}: {e}")
            };
            return (String::new(), vec![msg], 1);
        }
    };
    struct DynFatTarget<'a>(Box<dyn FatTarget + 'a>);
    impl FatTarget for DynFatTarget<'_> {
        fn size_bytes(&self) -> io::Result<u64> {
            self.0.size_bytes()
        }
        fn check_not_busy(&self) -> io::Result<()> {
            self.0.check_not_busy()
        }
        fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
            self.0.read_exact_at(offset, dst)
        }
        fn write_all_at(&mut self, offset: u64, src: &[u8]) -> io::Result<()> {
            self.0.write_all_at(offset, src)
        }
        fn flush_all(&mut self) -> io::Result<()> {
            self.0.flush_all()
        }
        fn post_format_notify(&mut self) {
            self.0.post_format_notify();
        }
    }
    let mut wrapped = DynFatTarget(target);
    let layout = match format_fat32_checked(
        &mut wrapped,
        parsed.label.as_deref(),
        parsed.volume_id,
        parsed.sectors_per_cluster,
        parsed.force,
    ) {
        Ok(l) => l,
        Err(e) => {
            let msg = if let Some(errno) = os_posix::errno_of(&e) {
                format!("mkfs.fat: {target_path}: {errno:?}: {e}")
            } else {
                format!("mkfs.fat: {target_path}: {e}")
            };
            return (String::new(), vec![msg], 1);
        }
    };
    let mut out = format!(
        "mkfs.fat: formatted FAT32 filesystem on {target_path} (label={}, UUID={}, {} clusters, {} bytes/cluster)\n",
        layout.label_string(),
        layout.volume_id_string(),
        layout.cluster_count,
        u32::from(layout.sectors_per_cluster) * u32::from(layout.bytes_per_sector),
    );
    if parsed.verbose {
        out.push_str(&format!(
            "  sectors: {}, reserved: {}, FATs: {} x {} sectors\n",
            layout.total_sectors, layout.reserved_sectors, layout.num_fats, layout.fat_size_sectors
        ));
    }
    (out, Vec::new(), 0)
}

pub fn run(args: &[String]) -> i32 {
    let (out, errs, code) = run_with_target(args, |path| {
        Ok(Box::new(OsFatTarget::open(path)?))
    });
    if !out.is_empty() {
        print!("{out}");
    }
    for err in errs {
        eprintln!("{err}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use cowfs::probe_header_bytes;

    struct MemFatTarget(Vec<u8>);

    impl FatTarget for MemFatTarget {
        fn size_bytes(&self) -> io::Result<u64> {
            Ok(self.0.len() as u64)
        }
        fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
            let start = offset as usize;
            let end = start + dst.len();
            if end > self.0.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            dst.copy_from_slice(&self.0[start..end]);
            Ok(())
        }
        fn write_all_at(&mut self, offset: u64, src: &[u8]) -> io::Result<()> {
            let start = offset as usize;
            let end = start + src.len();
            if end > self.0.len() {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "enospc"));
            }
            self.0[start..end].copy_from_slice(src);
            Ok(())
        }
        fn flush_all(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn mkfs_fat32_creates_valid_esp_probed_as_vfat() {
        let mut target = MemFatTarget(vec![0u8; 40 * 1024 * 1024]);
        let layout = format_fat32(&mut target, Some("EFI"), Some(0x1234_ABCD), None).unwrap();
        assert_eq!(layout.volume_id_string(), "1234-ABCD");
        assert_eq!(layout.label_string(), "EFI");
        assert!(layout.cluster_count >= 65_525);

        let probe = probe_header_bytes("vd0p1", &target.0[..8192], None);
        assert_eq!(probe.fstype.as_deref(), Some("vfat"));
        assert_eq!(probe.uuid.as_deref(), Some("1234-ABCD"));
        assert_eq!(probe.label.as_deref(), Some("EFI"));

        // Verify backup boot sector and FAT2 mirror match primary.
        assert_eq!(&target.0[0..512], &target.0[6 * 512..7 * 512]);
        let fat1_off = 32 * 512;
        let fat2_off = fat1_off + (layout.fat_size_sectors as usize) * 512;
        assert_eq!(&target.0[fat1_off..fat1_off + 12], &target.0[fat2_off..fat2_off + 12]);
    }

    #[test]
    fn mkfs_fat_rejects_non_32_and_undersized_targets() {
        let mut tiny = MemFatTarget(vec![0u8; 4 * 1024 * 1024]);
        assert!(format_fat32(&mut tiny, None, None, None).is_err());

        let (_, errs, code) = run_with_target(
            &["-F".into(), "16".into(), "/dev/vd0p1".into()],
            |_| unreachable!(),
        );
        assert_eq!(code, 2);
        assert!(errs[0].contains("FAT32"));
    }

    #[test]
    fn mkfs_fat32_64mib_capacity_inequality_and_destructive_guards() {
        // 64 MiB previously oscillated to 1008 FAT sectors (capacity 129024 < 129026 clusters+2).
        for mib in [34u64, 40, 64, 65, 128, 256, 512, 1024] {
            let layout = compute_fat32_layout(
                mib * 1024 * 1024,
                None,
                0xCAFE_BABE,
                *b"ESP        ",
            )
            .unwrap_or_else(|e| panic!("{mib} MiB layout failed: {e}"));
            let fat_capacity = u64::from(layout.fat_size_sectors) * 128;
            assert!(
                fat_capacity >= u64::from(layout.cluster_count) + 2,
                "{mib} MiB: fat_capacity {fat_capacity} < cluster_count + 2 ({})",
                u64::from(layout.cluster_count) + 2
            );
        }

        // Refuse to overwrite an existing GPT header unless `--force` is passed.
        let mut gpt_target = MemFatTarget(vec![0u8; 40 * 1024 * 1024]);
        gpt_target.0[512..520].copy_from_slice(b"EFI PART");
        let err = format_fat32(&mut gpt_target, Some("EFI"), Some(1), None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("GPT"));
        // Verify `--force` explicitly allows overwriting when not busy.
        format_fat32_checked(&mut gpt_target, Some("EFI"), Some(1), None, true).unwrap();
        // Second non-forced format must refuse overwriting the freshly written FAT32 signature.
        let err2 = format_fat32(&mut gpt_target, Some("EFI"), Some(2), None).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::AlreadyExists);
        assert!(err2.to_string().contains("FAT32"));

        // Refuse busy targets EVEN with `--force`.
        struct BusyFatTarget(MemFatTarget);
        impl FatTarget for BusyFatTarget {
            fn size_bytes(&self) -> io::Result<u64> {
                self.0.size_bytes()
            }
            fn check_not_busy(&self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::ResourceBusy, "busy"))
            }
            fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
                self.0.read_exact_at(offset, dst)
            }
            fn write_all_at(&mut self, offset: u64, src: &[u8]) -> io::Result<()> {
                self.0.write_all_at(offset, src)
            }
            fn flush_all(&mut self) -> io::Result<()> {
                self.0.flush_all()
            }
        }
        let mut busy = BusyFatTarget(MemFatTarget(vec![0u8; 40 * 1024 * 1024]));
        let busy_err = format_fat32_checked(&mut busy, Some("EFI"), Some(3), None, true)
            .unwrap_err();
        assert_eq!(busy_err.kind(), io::ErrorKind::ResourceBusy);
    }
}
