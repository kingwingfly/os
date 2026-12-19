#![forbid(unsafe_code)]

//! Crash-safe async UEFI GPT partitioning, bounded `/dev/vdNpM` partition slice devices,
//! [`VolumeDeviceBlockBacking`], and read-only superblock probing (`BLK_GET_GEOMETRY`,
//! `BLK_GET_PARTITIONS`, `BLK_APPLY_GPT`, `BLKRRPART`, `BLK_PROBE`).
//!
//! Lives in `os-cowfs` (which depends on `os-vfs`) to keep `os-vfs` completely free of
//! `os-cowfs` dependencies while wiring real UEFI GPT partition devices over `vfs::vblk`.

use crate::block_store::{
    BLOCK_STORE_MAGIC, BLOCK_STORE_MIN_BYTES, BlockBacking, BlockStore, SUPERBLOCK_SLOT_0_OFFSET,
    SUPERBLOCK_SLOT_1_OFFSET, format_block_store, open_block_store,
};
use crate::fs::{AsyncMutex, CowFs, CowFsClock, CowFsConfig, CowFsOpenMode, XATTR_COWFS_LABEL};
use crate::gpt::{
    GPT_ATTR_READ_ONLY, GPT_ENTRY_ARRAY_LBAS, GPT_ENTRY_COUNT, GPT_FIRST_USABLE_LBA,
    GPT_MIN_DISK_LBAS, GPT_SECTOR_SIZE, GPT_SIGNATURE, GptDiagnostic, GptDisk, GptGuid,
    GptPartition, crc32_ieee, decode_gpt_header, decode_partition_entries, encode_gpt_header,
    encode_protective_mbr, validate_protective_mbr,
};
use abi::Errno;
use abi::contract::{Durability, WriterModel};
use abi::volume::{
    BlkApplyGptReq, BlkGeometryResp, BlkInfoResp, BlkLeaseResp, BlkPartitionEntry,
    BlkPartitionsResp, BlkProbeResp, CowfsForkReq, CowfsForkResp, CowfsFsckReq, CowfsFsckResp,
    CowfsInfoResp, CowfsMkfsReq, CowfsSnapshotReq, CowfsSnapshotResp, VolumeRole,
};
use cowtree::{VolumeId, WriterMode, digest_to_hex};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;
use vfs::vblk::{PartitionMeta, VblkRegistry, VolumeDevice};
use vfs::{BoxFuture, Cred, Filesystem, Result};

/// Maximum single I/O chunk size for aligned read-modify-write operations (`64 KiB`).
const IO_CHUNK_BYTES: usize = 64 * 1024;

/// Read exact `dst.len()` bytes starting at `offset` from raw `VolumeDevice` `dev`, handling
/// physical block alignment (`logical_block_size < physical_block_size`) transparently.
pub async fn read_raw_exact(dev: &dyn VolumeDevice, offset: u64, dst: &mut [u8]) -> Result<()> {
    if dst.is_empty() {
        return Ok(());
    }
    let phys = u64::from(dev.physical_block_size().max(512));
    let total = dev.size_bytes().ok_or(Errno::EIO)?;
    let end = offset.checked_add(dst.len() as u64).ok_or(Errno::EINVAL)?;
    if end > total {
        return Err(Errno::EIO);
    }

    if offset.is_multiple_of(phys) && (dst.len() as u64).is_multiple_of(phys) {
        let mut done = 0usize;
        while done < dst.len() {
            let n = dev.read_raw(&mut dst[done..], offset + done as u64).await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            done += n;
        }
        return Ok(());
    }

    let mut copied = 0usize;
    let phys_usize = usize::try_from(phys).map_err(|_| Errno::EIO)?;
    let chunk_max = IO_CHUNK_BYTES.max(phys_usize);
    while copied < dst.len() {
        let cur = offset + copied as u64;
        let aligned_start = (cur / phys) * phys;
        let head = (cur - aligned_start) as usize;
        let rem = dst.len() - copied;
        let take = rem.min(chunk_max.saturating_sub(head).max(1));
        let aligned_len = (head + take).div_ceil(phys_usize) * phys_usize;
        let mut scratch = vec![0u8; aligned_len];
        let mut got = 0usize;
        while got < aligned_len {
            let n = dev
                .read_raw(&mut scratch[got..], aligned_start + got as u64)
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

/// Write exact `src` bytes starting at `offset` to raw `VolumeDevice` `dev`, performing aligned
/// physical-block read-modify-write whenever `offset` or `src.len()` is sub-physical-block.
pub async fn write_raw_aligned(dev: &dyn VolumeDevice, offset: u64, src: &[u8]) -> Result<()> {
    if dev.is_read_only() {
        return Err(Errno::EROFS);
    }
    if src.is_empty() {
        return Ok(());
    }
    let phys = u64::from(dev.physical_block_size().max(512));
    let total = dev.size_bytes().ok_or(Errno::EIO)?;
    let end = offset.checked_add(src.len() as u64).ok_or(Errno::ENOSPC)?;
    if end > total {
        return Err(Errno::ENOSPC);
    }

    if offset.is_multiple_of(phys) && (src.len() as u64).is_multiple_of(phys) {
        let mut sent = 0usize;
        while sent < src.len() {
            let n = dev.write_raw(&src[sent..], offset + sent as u64).await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            sent += n;
        }
        return Ok(());
    }

    let phys_usize = usize::try_from(phys).map_err(|_| Errno::EIO)?;
    let chunk_max = IO_CHUNK_BYTES.max(phys_usize);
    let mut written = 0usize;
    while written < src.len() {
        let cur = offset + written as u64;
        let aligned_start = (cur / phys) * phys;
        let head = (cur - aligned_start) as usize;
        let rem = src.len() - written;
        let take = rem.min(chunk_max.saturating_sub(head).max(1));
        let end_in_chunk = head + take;
        let aligned_len = end_in_chunk.div_ceil(phys_usize) * phys_usize;
        let mut scratch = vec![0u8; aligned_len];

        let head_unaligned = head != 0;
        let tail_unaligned = end_in_chunk != aligned_len;
        if aligned_len == phys_usize && (head_unaligned || tail_unaligned) {
            read_raw_exact(dev, aligned_start, &mut scratch).await?;
        } else {
            if head_unaligned {
                read_raw_exact(dev, aligned_start, &mut scratch[..phys_usize]).await?;
            }
            if tail_unaligned {
                let tail_off = aligned_start + (aligned_len - phys_usize) as u64;
                read_raw_exact(dev, tail_off, &mut scratch[aligned_len - phys_usize..]).await?;
            }
        }
        scratch[head..end_in_chunk].copy_from_slice(&src[written..written + take]);
        let mut sent = 0usize;
        while sent < aligned_len {
            let n = dev
                .write_raw(&scratch[sent..], aligned_start + sent as u64)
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

/// Strictly open and validate a UEFI GPT partition table from a raw `VolumeDevice`, reading only
/// bounded GPT metadata LBAs (LBA 0, Primary header/array, Backup header/array).
pub async fn open_gpt_async(dev: &dyn VolumeDevice) -> Result<GptDisk> {
    if !dev.is_raw_block() {
        return Err(Errno::ENOTTY);
    }
    let disk_bytes = dev.size_bytes().ok_or(Errno::EIO)?;
    if !disk_bytes.is_multiple_of(GPT_SECTOR_SIZE) {
        return Err(Errno::EINVAL);
    }
    let disk_lbas = disk_bytes / GPT_SECTOR_SIZE;
    if disk_lbas < GPT_MIN_DISK_LBAS {
        return Err(Errno::EIO);
    }
    let disk_last_lba = disk_lbas - 1;

    let mut mbr = [0u8; GPT_SECTOR_SIZE as usize];
    read_raw_exact(dev, 0, &mut mbr).await?;
    validate_protective_mbr(&mbr)?;

    let mut primary_sec = [0u8; GPT_SECTOR_SIZE as usize];
    read_raw_exact(dev, GPT_SECTOR_SIZE, &mut primary_sec).await?;
    let primary = decode_gpt_header(&primary_sec)?;
    if primary.my_lba != 1 || primary.disk_guid.is_zero() {
        return Err(Errno::EIO);
    }
    let array_bytes_u64 = primary.checked_array_bytes()?;
    let array_lbas = array_bytes_u64.div_ceil(GPT_SECTOR_SIZE);
    let primary_array_end = primary
        .partition_entry_lba
        .checked_add(array_lbas)
        .ok_or(Errno::EIO)?;
    if primary.partition_entry_lba < 2
        || primary_array_end > primary.first_usable_lba
        || primary.first_usable_lba > primary.last_usable_lba
        || primary.alternate_lba > disk_last_lba
        || primary.alternate_lba
            <= primary
                .last_usable_lba
                .checked_add(array_lbas)
                .ok_or(Errno::EIO)?
    {
        return Err(Errno::EIO);
    }

    let array_len = usize::try_from(array_bytes_u64).map_err(|_| Errno::EIO)?;
    let mut primary_array = vec![0u8; array_len];
    read_raw_exact(
        dev,
        primary
            .partition_entry_lba
            .checked_mul(GPT_SECTOR_SIZE)
            .ok_or(Errno::EIO)?,
        &mut primary_array,
    )
    .await?;
    if crc32_ieee(&primary_array) != primary.array_crc32 {
        return Err(Errno::EIO);
    }

    let mut backup_sec = [0u8; GPT_SECTOR_SIZE as usize];
    read_raw_exact(
        dev,
        primary
            .alternate_lba
            .checked_mul(GPT_SECTOR_SIZE)
            .ok_or(Errno::EIO)?,
        &mut backup_sec,
    )
    .await?;
    let backup = decode_gpt_header(&backup_sec)?;
    if backup.my_lba != primary.alternate_lba
        || backup.alternate_lba != 1
        || backup.disk_guid != primary.disk_guid
        || backup.first_usable_lba != primary.first_usable_lba
        || backup.last_usable_lba != primary.last_usable_lba
        || backup.num_entries != primary.num_entries
        || backup.entry_size != primary.entry_size
        || backup.array_crc32 != primary.array_crc32
        || backup.header_size != primary.header_size
    {
        return Err(Errno::EIO);
    }
    let backup_array_end = backup
        .partition_entry_lba
        .checked_add(array_lbas)
        .ok_or(Errno::EIO)?;
    if backup.partition_entry_lba <= backup.last_usable_lba || backup_array_end > backup.my_lba {
        return Err(Errno::EIO);
    }
    let mut backup_array = vec![0u8; array_len];
    read_raw_exact(
        dev,
        backup
            .partition_entry_lba
            .checked_mul(GPT_SECTOR_SIZE)
            .ok_or(Errno::EIO)?,
        &mut backup_array,
    )
    .await?;
    if crc32_ieee(&backup_array) != backup.array_crc32 || backup_array != primary_array {
        return Err(Errno::EIO);
    }

    let partitions = decode_partition_entries(&primary, &primary_array)?;
    let (total_lbas, last_usable_lba, stale_backup_lba) = if primary.alternate_lba < disk_last_lba {
        let new_last_usable = disk_last_lba
            .checked_sub(GPT_ENTRY_ARRAY_LBAS + 1)
            .ok_or(Errno::EIO)?;
        (disk_lbas, new_last_usable, Some(primary.alternate_lba))
    } else {
        (disk_lbas, primary.last_usable_lba, None)
    };

    GptDisk::from_verified_parts(
        primary.disk_guid,
        total_lbas,
        primary.first_usable_lba,
        last_usable_lba,
        partitions,
        stale_backup_lba,
    )
    .map_err(|_| Errno::EIO)
}

/// Diagnose GPT state on an async raw `VolumeDevice` without mutating any sectors.
pub async fn diagnose_gpt_async(dev: &dyn VolumeDevice) -> GptDiagnostic {
    if !dev.is_raw_block() {
        return GptDiagnostic::Corrupt("device is not a raw block device".into());
    }
    let Some(disk_bytes) = dev.size_bytes() else {
        return GptDiagnostic::Corrupt("device capacity unavailable".into());
    };
    if !disk_bytes.is_multiple_of(GPT_SECTOR_SIZE) {
        return GptDiagnostic::Corrupt("device capacity is not 512-byte aligned".into());
    }
    let disk_lbas = disk_bytes / GPT_SECTOR_SIZE;
    if disk_lbas < GPT_MIN_DISK_LBAS {
        return GptDiagnostic::NoGpt;
    }
    let disk_last_lba = disk_lbas - 1;
    let mut mbr = [0u8; GPT_SECTOR_SIZE as usize];
    let mut primary_sec = [0u8; GPT_SECTOR_SIZE as usize];
    let mut backup_sec = [0u8; GPT_SECTOR_SIZE as usize];
    if read_raw_exact(dev, 0, &mut mbr).await.is_err()
        || read_raw_exact(dev, GPT_SECTOR_SIZE, &mut primary_sec)
            .await
            .is_err()
        || read_raw_exact(dev, disk_last_lba * GPT_SECTOR_SIZE, &mut backup_sec)
            .await
            .is_err()
    {
        return GptDiagnostic::Corrupt("failed reading GPT headers".into());
    }
    if primary_sec[0..8] != GPT_SIGNATURE && backup_sec[0..8] != GPT_SIGNATURE {
        return GptDiagnostic::NoGpt;
    }
    if let Ok(clean) = open_gpt_async(dev).await {
        return GptDiagnostic::Clean(clean);
    }

    async fn decode_side(
        dev: &dyn VolumeDevice,
        sec: &[u8; GPT_SECTOR_SIZE as usize],
        expected_my_lba: u64,
        disk_lbas: u64,
    ) -> Option<GptDisk> {
        let hdr = decode_gpt_header(sec).ok()?;
        if hdr.my_lba != expected_my_lba || hdr.disk_guid.is_zero() {
            return None;
        }
        let array_bytes = hdr.checked_array_bytes().ok()?;
        let disk_bytes = disk_lbas.checked_mul(GPT_SECTOR_SIZE)?;
        let array_offset = hdr.partition_entry_lba.checked_mul(GPT_SECTOR_SIZE)?;
        let array_end = array_offset.checked_add(array_bytes)?;
        if hdr.partition_entry_lba < 2 || array_end > disk_bytes {
            return None;
        }
        let array_len = usize::try_from(array_bytes).ok()?;
        let mut arr = vec![0u8; array_len];
        read_raw_exact(dev, array_offset, &mut arr).await.ok()?;
        if crc32_ieee(&arr) != hdr.array_crc32 {
            return None;
        }
        let parts = decode_partition_entries(&hdr, &arr).ok()?;
        GptDisk::from_verified_parts(
            hdr.disk_guid,
            disk_lbas,
            hdr.first_usable_lba,
            hdr.last_usable_lba,
            parts,
            None,
        )
        .ok()
    }

    let p = decode_side(dev, &primary_sec, 1, disk_lbas).await;
    let b = decode_side(dev, &backup_sec, disk_last_lba, disk_lbas).await;
    match (p, b) {
        (Some(primary), Some(backup)) => {
            if validate_protective_mbr(&mbr).is_err() {
                GptDiagnostic::Corrupt("invalid protective MBR".into())
            } else {
                GptDiagnostic::Contradictory { primary, backup }
            }
        }
        (Some(primary), None) => GptDiagnostic::BackupCorruptPrimaryValid(primary),
        (None, Some(backup)) => GptDiagnostic::PrimaryCorruptBackupValid(backup),
        (None, None) => {
            GptDiagnostic::Corrupt("both Primary and Backup GPT headers are invalid".into())
        }
    }
}

/// Crash-safe async GPT write:
/// Protective MBR -> Backup Array + Backup Header -> `sync_raw()` ->
/// Primary Array + Primary Header -> `sync_raw()` -> clear stale relocated backup -> `sync_raw()`.
pub async fn write_gpt_async(disk: &GptDisk, dev: &dyn VolumeDevice) -> Result<()> {
    if !dev.is_raw_block() {
        return Err(Errno::ENOTTY);
    }
    if dev.is_read_only() {
        return Err(Errno::EROFS);
    }
    disk.validate()?;
    let last_lba = disk.total_lbas() - 1;
    let backup_array_lba = last_lba - GPT_ENTRY_ARRAY_LBAS;

    // 1. Protective MBR (LBA 0).
    let mbr = encode_protective_mbr(disk.total_lbas());
    write_raw_aligned(dev, 0, &mbr).await?;

    // 2. Partition Entry Array + CRC32.
    let array = disk.encode_partition_array()?;
    let array_crc = crc32_ieee(&array);

    // 3. Backup Array + Backup Header -> durability flush barrier.
    write_raw_aligned(dev, backup_array_lba * GPT_SECTOR_SIZE, &array).await?;
    let backup_hdr = encode_gpt_header(
        last_lba,
        1,
        disk.first_usable_lba(),
        disk.last_usable_lba(),
        disk.disk_guid(),
        backup_array_lba,
        array_crc,
    );
    write_raw_aligned(dev, last_lba * GPT_SECTOR_SIZE, &backup_hdr).await?;
    dev.sync_raw().await?;

    // 4. Primary Array + Primary Header -> durability flush barrier.
    write_raw_aligned(dev, 2 * GPT_SECTOR_SIZE, &array).await?;
    let primary_hdr = encode_gpt_header(
        1,
        last_lba,
        disk.first_usable_lba(),
        disk.last_usable_lba(),
        disk.disk_guid(),
        2,
        array_crc,
    );
    write_raw_aligned(dev, GPT_SECTOR_SIZE, &primary_hdr).await?;
    dev.sync_raw().await?;

    // 5. Clear stale relocated backup header if outside active partitions.
    if let Some(old_lba) = disk.stale_backup_lba()
        && old_lba >= disk.first_usable_lba()
        && old_lba < backup_array_lba
        && !disk
            .partitions()
            .iter()
            .any(|p| old_lba >= p.first_lba && old_lba <= p.last_lba)
    {
        let zero = [0u8; GPT_SECTOR_SIZE as usize];
        write_raw_aligned(dev, old_lba * GPT_SECTOR_SIZE, &zero).await?;
        dev.sync_raw().await?;
    }
    Ok(())
}

/// [`BlockBacking`] adapter over any raw `Rc<dyn VolumeDevice>` (`/dev/vdN` or `/dev/vdNpM`),
/// allowing `os-cowfs` `BlockStore` formatting and mounting directly over partition slices.
#[derive(Clone)]
pub struct VolumeDeviceBlockBacking {
    device: Rc<dyn VolumeDevice>,
    sector_size: u32,
}

impl VolumeDeviceBlockBacking {
    pub fn new(device: Rc<dyn VolumeDevice>) -> Result<Self> {
        if !device.is_raw_block() {
            return Err(Errno::ENOTBLK);
        }
        let sector_size = match device.physical_block_size() {
            512 => 512,
            _ => 4096,
        };
        Ok(Self {
            device,
            sector_size,
        })
    }
}

impl BlockBacking for VolumeDeviceBlockBacking {
    fn byte_len(&self) -> u64 {
        let raw = self.device.size_bytes().unwrap_or(0);
        let sec = u64::from(self.sector_size);
        (raw / sec) * sec
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.device.is_read_only()
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let total = self.byte_len();
            let sec = u64::from(self.sector_size);
            if !offset.is_multiple_of(sec) || !(dst.len() as u64).is_multiple_of(sec) {
                return Err(Errno::EINVAL);
            }
            if offset > total {
                return Err(Errno::EIO);
            }
            if dst.is_empty() || offset == total {
                return Ok(0);
            }
            let want = dst
                .len()
                .min(usize::try_from(total - offset).unwrap_or(usize::MAX));
            read_raw_exact(&*self.device, offset, &mut dst[..want]).await?;
            Ok(want)
        })
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.device.is_read_only() {
                return Err(Errno::EROFS);
            }
            let total = self.byte_len();
            let sec = u64::from(self.sector_size);
            if !offset.is_multiple_of(sec) || !(src.len() as u64).is_multiple_of(sec) {
                return Err(Errno::EINVAL);
            }
            if src.is_empty() {
                return Ok(0);
            }
            if offset
                .checked_add(src.len() as u64)
                .is_none_or(|end| end > total)
            {
                return Err(Errno::ENOSPC);
            }
            write_raw_aligned(&*self.device, offset, src).await?;
            Ok(src.len())
        })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.device.is_read_only() {
                return Ok(());
            }
            self.device.sync_raw().await
        })
    }
}

/// Inspect raw leading superblock bytes (`buf` >= 512 bytes, ideally >= 8192 bytes) for LUKS2,
/// FAT32, or `OSCOWB1\0` CowFS signatures without mutating the device.
pub fn probe_header_bytes(
    dev_name: &str,
    head: &[u8],
    part_meta: Option<&PartitionMeta>,
) -> BlkProbeResp {
    let mut resp = BlkProbeResp {
        device: format!("/dev/{dev_name}"),
        partuuid: part_meta.map(|p| p.unique_guid.clone()),
        partlabel: part_meta
            .filter(|p| !p.name.is_empty())
            .map(|p| p.name.clone()),
        parttype: part_meta.map(|p| p.type_guid.clone()),
        ..Default::default()
    };

    // 1. LUKS2 binary header (`LUKS\xba\xbe`, version 2 at offset 6..8).
    if head.len() >= 208
        && &head[0..6] == b"LUKS\xba\xbe"
        && u16::from_be_bytes([head[6], head[7]]) == 2
    {
        resp.fstype = Some("crypto_LUKS".to_string());
        let label = cstr_utf8(&head[24..72]);
        let uuid = cstr_utf8(&head[168..208]);
        if !uuid.is_empty() {
            resp.uuid = Some(uuid.clone());
            resp.luks_uuid = Some(uuid);
        }
        if !label.is_empty() {
            resp.label = Some(label);
        }
        return resp;
    }

    // 2. CowFS BlockStore superblock (`OSCOWB1\0` at slot 0 [0..8] or slot 1 [4096..4104]).
    let is_cowfs_sb0 = head.len() >= 8 && head[0..8] == BLOCK_STORE_MAGIC;
    let is_cowfs_sb1 = head.len() >= 4104 && head[4096..4104] == BLOCK_STORE_MAGIC;
    if is_cowfs_sb0 || is_cowfs_sb1 {
        resp.fstype = Some("cowfs".to_string());
        return resp;
    }

    // 3. FAT32 BPB at sector 0 (`0x55AA` at 510..512 and `"FAT32   "` at 82..90).
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA && &head[82..90] == b"FAT32   " {
        resp.fstype = Some("vfat".to_string());
        let vol_id = u32::from_le_bytes([head[67], head[68], head[69], head[70]]);
        if vol_id != 0 {
            resp.uuid = Some(format!("{:04X}-{:04X}", vol_id >> 16, vol_id & 0xFFFF));
        }
        let raw_label = String::from_utf8_lossy(&head[71..82]).trim().to_string();
        if !raw_label.is_empty() && raw_label != "NO NAME" {
            resp.label = Some(raw_label);
        }
    }

    resp
}

fn cstr_utf8(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

/// Perform a bounded read-only superblock probe on a raw `VolumeDevice` (reading at most the
/// first 8 KiB superblock window, plus `BlockStore` metadata when `OSCOWB1\0` is detected).
pub async fn probe_block_device(
    dev: Rc<dyn VolumeDevice>,
    dev_name: &str,
    clock: CowFsClock,
) -> Result<BlkProbeResp> {
    let part_meta = dev.partition_meta();
    if !dev.is_raw_block() {
        return dev.blk_probe(dev_name).await;
    }
    let total = dev.size_bytes().unwrap_or(0);
    let read_len = usize::try_from(total.min(8192)).unwrap_or(8192);
    let mut head = vec![0u8; read_len];
    if read_len >= 512 {
        let aligned = (read_len / 512) * 512;
        read_raw_exact(&*dev, 0, &mut head[..aligned]).await?;
        head.truncate(aligned);
    }
    let mut resp = probe_header_bytes(dev_name, &head, part_meta.as_ref());
    if resp.fstype.as_deref() == Some("cowfs")
        && total >= BLOCK_STORE_MIN_BYTES
        && let Ok(backing) = VolumeDeviceBlockBacking::new(Rc::clone(&dev))
        && let Ok(store) = open_block_store(Rc::new(backing)).await
    {
        let vid = store.volume_id();
        resp.uuid = Some(vid.0.clone());
        let cfg = CowFsConfig::local_browser(clock).with_defer_orphan_reap(true);
        if let Ok(fs) = CowFs::open(
            Rc::new(store.clone()),
            Rc::new(store),
            vid,
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        {
            let root = fs.root();
            let cred = Cred::root();
            if let Ok(lbl) = fs.getxattr(&cred, &root, XATTR_COWFS_LABEL).await
                && let Ok(s) = String::from_utf8(lbl)
                && !s.is_empty()
            {
                resp.label = Some(s);
            }
            if let Ok(Some(role_str)) = fs.volume_role().await {
                resp.role = VolumeRole::parse(&role_str);
            }
            let _ = fs.close_clean().await;
        }
    }
    Ok(resp)
}

/// Probe a live `dm-crypt` device (`/dev/mapper/<name>`) for `OSCOWB1\0` CowFS, FAT32, or nested
/// LUKS2 metadata without mutating the device.
pub async fn probe_dm_device(
    dm_dev: std::sync::Arc<vfs::dmcrypt::DmCryptDevice>,
    dm_name: &str,
    clock: CowFsClock,
) -> Result<BlkProbeResp> {
    let total = dm_dev.data_size();
    let read_len = usize::try_from(total.min(8192)).unwrap_or(8192);
    let mut head = vec![0u8; read_len];
    if read_len >= 512 {
        let aligned = (read_len / 512) * 512;
        if let Ok(n) = dm_dev.read_at(0, &mut head[..aligned]).await {
            head.truncate(n);
        } else {
            head.clear();
        }
    }
    let mut resp = probe_header_bytes(&format!("mapper/{dm_name}"), &head, None);
    if resp.fstype.as_deref() == Some("cowfs")
        && total >= BLOCK_STORE_MIN_BYTES
        && let Ok(store) =
            open_block_store(Rc::new(crate::block_store::DmCryptBlockBacking(dm_dev))).await
    {
        let vid = store.volume_id();
        resp.uuid = Some(vid.0.clone());
        let cfg = CowFsConfig::local_browser(clock).with_defer_orphan_reap(true);
        if let Ok(fs) = CowFs::open(
            Rc::new(store.clone()),
            Rc::new(store),
            vid,
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        {
            let root = fs.root();
            let cred = Cred::root();
            if let Ok(lbl) = fs.getxattr(&cred, &root, XATTR_COWFS_LABEL).await
                && let Ok(s) = String::from_utf8(lbl)
                && !s.is_empty()
            {
                resp.label = Some(s);
            }
            if let Ok(Some(role_str)) = fs.volume_role().await {
                resp.role = VolumeRole::parse(&role_str);
            }
            let _ = fs.close_clean().await;
        }
    }
    Ok(resp)
}

/// Build [`BlkGeometryResp`] for an active `dm-crypt` device (`/dev/mapper/<name>`).
pub fn dm_geometry(dm_dev: &vfs::dmcrypt::DmCryptDevice, dm_name: &str) -> BlkGeometryResp {
    let size_bytes = dm_dev.data_size();
    let logical = dm_dev.sector_size().max(512);
    BlkGeometryResp {
        device: format!("/dev/mapper/{dm_name}"),
        size_bytes,
        logical_block_size: logical,
        physical_block_size: logical.max(4096),
        is_raw_block: true,
        read_only: dm_dev.read_only(),
        is_partition: false,
        parent_device: None,
        partition_number: None,
        start_lba: None,
        last_lba: None,
        part_uuid: None,
        part_type_guid: None,
        part_label: None,
    }
}

/// Apply parsed `mount -t cowfs -o ...` subvolume selectors (`subvol=` / `subvolid=`) to a
/// [`CowFsConfig`]. When neither is explicitly specified, leaves `subvol_explicit = false` so
/// [`CowFs::open`] resolves the persisted default subvolume from `RootObject`.
pub fn apply_mount_subvol_options(
    cfg: CowFsConfig,
    opts: &vfs::vblk::CowfsMountOptions,
) -> CowFsConfig {
    if let Some(id) = opts.subvolid {
        cfg.with_subvolid(id)
    } else if opts.subvol_explicit {
        cfg.with_subvol(&opts.subvol)
    } else {
        cfg
    }
}

/// Resolve the target subvolume name on an already-mounted [`CowFs`] given parsed mount options.
pub fn resolve_mount_subvol_name<H: cowtree::HeadStore + 'static, P: cowtree::PackStore + 'static>(
    fs: &CowFs<H, P>,
    opts: &vfs::vblk::CowfsMountOptions,
) -> Result<String> {
    if let Some(id) = opts.subvolid {
        fs.resolve_subvol_id(id).ok_or(Errno::ENOENT)
    } else if opts.subvol_explicit {
        Ok(opts.subvol.clone())
    } else {
        Ok(fs.default_subvol().0)
    }
}

/// Bounded, generation-pinned GPT child partition device (`/dev/vdNpM`) backed by a parent raw
/// `VolumeDevice`.
pub struct PartitionBlockDevice {
    parent: Rc<dyn VolumeDevice>,
    vblk: Rc<VblkRegistry>,
    parent_name: String,
    dev_name: String,
    part_number: u32,
    start_lba: u64,
    last_lba: u64,
    unique_guid: GptGuid,
    type_guid: GptGuid,
    name: String,
    attributes: u64,
    gpt_generation: u64,
    live_generation: Rc<Cell<u64>>,
    clock: CowFsClock,
}

impl PartitionBlockDevice {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        parent: Rc<dyn VolumeDevice>,
        vblk: Rc<VblkRegistry>,
        parent_name: String,
        partition: &GptPartition,
        gpt_generation: u64,
        live_generation: Rc<Cell<u64>>,
        clock: CowFsClock,
    ) -> Result<Self> {
        let part_number = partition
            .index
            .checked_add(1)
            .filter(|&n| (1..=128).contains(&n))
            .ok_or(Errno::EINVAL)?;
        let dev_name = format!("{parent_name}p{part_number}");
        Ok(Self {
            parent,
            vblk,
            parent_name,
            dev_name,
            part_number,
            start_lba: partition.first_lba,
            last_lba: partition.last_lba,
            unique_guid: partition.unique_guid,
            type_guid: partition.type_guid,
            name: partition.name.clone(),
            attributes: partition.attributes,
            gpt_generation,
            live_generation,
            clock,
        })
    }

    fn check_live(&self) -> Result<()> {
        if self.live_generation.get() != self.gpt_generation {
            return Err(Errno::ESTALE);
        }
        let Some(current) = self.vblk.get(&self.dev_name) else {
            return Err(Errno::ESTALE);
        };
        let Some(pm) = current.partition_meta() else {
            return Err(Errno::ESTALE);
        };
        if pm.start_lba != self.start_lba
            || pm.last_lba != self.last_lba
            || pm.unique_guid != self.unique_guid.to_uuid_string()
            || pm.type_guid != self.type_guid.to_uuid_string()
            || pm.attributes != self.attributes
            || pm.name != self.name
        {
            return Err(Errno::ESTALE);
        }
        Ok(())
    }

    fn start_byte(&self) -> u64 {
        self.start_lba.saturating_mul(GPT_SECTOR_SIZE)
    }

    fn byte_len_u64(&self) -> u64 {
        self.last_lba
            .saturating_sub(self.start_lba)
            .saturating_add(1)
            .saturating_mul(GPT_SECTOR_SIZE)
    }

    fn self_read_only(&self) -> bool {
        self.parent.is_read_only() || (self.attributes & GPT_ATTR_READ_ONLY != 0)
    }
}

impl VolumeDevice for PartitionBlockDevice {
    fn volume_id(&self) -> &str {
        &self.dev_name
    }

    fn is_read_only(&self) -> bool {
        self.self_read_only()
    }

    fn is_raw_block(&self) -> bool {
        true
    }

    fn logical_block_size(&self) -> u32 {
        GPT_SECTOR_SIZE as u32
    }

    fn physical_block_size(&self) -> u32 {
        self.parent.physical_block_size()
    }

    fn partition_meta(&self) -> Option<PartitionMeta> {
        Some(PartitionMeta {
            parent_name: self.parent_name.clone(),
            number: self.part_number,
            start_lba: self.start_lba,
            last_lba: self.last_lba,
            unique_guid: self.unique_guid.to_uuid_string(),
            type_guid: self.type_guid.to_uuid_string(),
            attributes: self.attributes,
            name: self.name.clone(),
            gpt_generation: self.gpt_generation,
        })
    }

    fn size_bytes(&self) -> Option<u64> {
        Some(self.byte_len_u64())
    }

    fn read_raw<'a>(&'a self, buf: &'a mut [u8], offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            self.check_live()?;
            let len = self.byte_len_u64();
            if buf.is_empty() || offset >= len {
                return Ok(0);
            }
            let want = buf
                .len()
                .min(usize::try_from(len - offset).unwrap_or(usize::MAX));
            let abs_off = self.start_byte().checked_add(offset).ok_or(Errno::EIO)?;
            read_raw_exact(&*self.parent, abs_off, &mut buf[..want]).await?;
            Ok(want)
        })
    }

    fn write_raw<'a>(&'a self, buf: &'a [u8], offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            self.check_live()?;
            if self.self_read_only() {
                return Err(Errno::EROFS);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let len = self.byte_len_u64();
            if offset >= len
                || offset
                    .checked_add(buf.len() as u64)
                    .is_none_or(|end| end > len)
            {
                return Err(Errno::ENOSPC);
            }
            let abs_off = self.start_byte().checked_add(offset).ok_or(Errno::ENOSPC)?;
            write_raw_aligned(&*self.parent, abs_off, buf).await?;
            Ok(buf.len())
        })
    }

    fn sync_raw(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.check_live()?;
            self.parent.sync_raw().await
        })
    }

    fn trim_raw(&self, offset: u64, len: u64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.check_live()?;
            if self.self_read_only() {
                return Err(Errno::EROFS);
            }
            let cap = self.byte_len_u64();
            if offset.checked_add(len).is_none_or(|end| end > cap) {
                return Err(Errno::ENOSPC);
            }
            let abs_off = self.start_byte().checked_add(offset).ok_or(Errno::EINVAL)?;
            self.parent.trim_raw(abs_off, len).await
        })
    }

    fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
        Box::pin(async move {
            self.check_live()?;
            Ok(BlkInfoResp {
                device: format!("/dev/{dev_name}"),
                volume: self.unique_guid.to_uuid_string(),
                size: self.byte_len_u64(),
                sector: GPT_SECTOR_SIZE as u32,
                writer_model: WriterModel::Local,
                durability: Durability::TreeCommit,
                read_only: self.self_read_only(),
                formatted: true,
            })
        })
    }

    fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
        Box::pin(async move {
            self.check_live()?;
            Ok(BlkLeaseResp {
                volume: self.unique_guid.to_uuid_string(),
                held: self.vblk.active_leases(&self.dev_name) > 0,
                fenced: false,
                expired: false,
                lease_expires_at: None,
                incarnation: 1,
                fence: self.gpt_generation,
                epoch: 0,
                read_only: self.self_read_only(),
            })
        })
    }

    fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
        Box::pin(async move {
            self.check_live()?;
            let self_rc = self.vblk.get(&self.dev_name).ok_or(Errno::ESTALE)?;
            let backing = Rc::new(VolumeDeviceBlockBacking::new(self_rc)?);
            let store = open_block_store(backing).await?;
            let vid = store.volume_id();
            let head = cowtree::HeadStore::read_head(&store, &vid).await?;
            Ok(CowfsInfoResp {
                snapshot: None,
                format_version: head.format_version,
                volume: head.volume.0,
                root: digest_to_hex(&head.root),
                incarnation: head.incarnation,
                fence: head.fence,
                epoch: head.epoch,
                writer_model: WriterModel::Local,
                durability: Durability::TreeCommit,
                read_only: self.self_read_only(),
                parent_volume: head.parent_volume.map(|v| v.0),
            })
        })
    }

    fn cowfs_fsck<'a>(&'a self, req: &'a CowfsFsckReq) -> BoxFuture<'a, CowfsFsckResp> {
        Box::pin(async move {
            self.check_live()?;
            let self_rc = self.vblk.get(&self.dev_name).ok_or(Errno::ESTALE)?;
            let backing = Rc::new(VolumeDeviceBlockBacking::new(self_rc)?);
            let store = open_block_store(backing).await?;
            let vid = store.volume_id();
            if let Some(ref wanted) = req.volume
                && wanted != &vid.0
            {
                return Err(Errno::ENOENT);
            }
            let (head, report) =
                crate::fsck::verify_view(&store, &store, &vid, req.snapshot.as_deref(), None)
                    .await?;
            Ok(CowfsFsckResp {
                ok: report.ok,
                volume: head.volume.0,
                format_version: head.format_version,
                epoch: head.epoch,
                root: digest_to_hex(&head.root),
                subvols_checked: report.subvols_checked,
                nodes_verified: report.nodes_verified,
                extents_verified: report.extents_verified,
                packs_verified: report.packs_verified,
                orphan_inodes: report.orphan_inodes,
                errors: report.errors,
            })
        })
    }

    fn cowfs_snapshot<'a>(&'a self, _req: &'a CowfsSnapshotReq) -> BoxFuture<'a, CowfsSnapshotResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }

    fn cowfs_fork<'a>(&'a self, _req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }

    fn mkfs(&self, force: bool) -> BoxFuture<'_, CowfsInfoResp> {
        Box::pin(async move {
            let req = CowfsMkfsReq {
                force,
                ..Default::default()
            };
            self.cowfs_mkfs(&req).await
        })
    }

    fn cowfs_mkfs<'a>(&'a self, req: &'a CowfsMkfsReq) -> BoxFuture<'a, CowfsInfoResp> {
        Box::pin(async move {
            self.check_live()?;
            if self.self_read_only() {
                return Err(Errno::EROFS);
            }
            // Refuse UUID override that would redirect an opened partition fd target.
            if req.volume.is_some() {
                return Err(Errno::EINVAL);
            }
            if self.vblk.active_leases(&self.dev_name) > 0 {
                return Err(Errno::EBUSY);
            }
            let rdev = self.vblk.registered_rdev(&self.dev_name)?;
            let _lease = self.vblk.acquire_lease(&rdev, true)?;
            if self.vblk.active_leases(&self.dev_name) > 1 {
                return Err(Errno::EBUSY);
            }
            let self_rc = self.vblk.get(&self.dev_name).ok_or(Errno::ESTALE)?;
            let cap = self.byte_len_u64();
            if cap < BLOCK_STORE_MIN_BYTES {
                return Err(Errno::ENOSPC);
            }

            // Refuse overwriting existing filesystem/LUKS signatures without `-f`/`--force`.
            // Propagate all read errors fail-closed instead of treating unreadable media as blank!
            if !req.force {
                let probe =
                    probe_block_device(Rc::clone(&self_rc), &self.dev_name, Rc::clone(&self.clock))
                        .await?;
                if probe.fstype.is_some() {
                    return Err(Errno::EEXIST);
                }
                let mut sb0 = [0u8; 8];
                let mut sb1 = [0u8; 8];
                read_raw_exact(&*self_rc, SUPERBLOCK_SLOT_0_OFFSET, &mut sb0).await?;
                read_raw_exact(&*self_rc, SUPERBLOCK_SLOT_1_OFFSET, &mut sb1).await?;
                if sb0 == BLOCK_STORE_MAGIC || sb1 == BLOCK_STORE_MAGIC {
                    return Err(Errno::EEXIST);
                }
            }

            let backing = Rc::new(VolumeDeviceBlockBacking::new(Rc::clone(&self_rc))?);
            let vol_id = VolumeId(self.unique_guid.to_uuid_string());
            let now = (self.clock)();
            let store = format_block_store(Rc::clone(&backing), vol_id.clone()).await?;
            let mut head = CowFs::format_volume_with_role(
                &store,
                &store,
                vol_id,
                0,
                0,
                0o755,
                now,
                req.label.as_deref(),
                req.role.map(|r| r.as_str()),
            )
            .await?;

            if let Some(factory_reset) = req.repart_factory_reset {
                let reopened = Rc::new(open_block_store(Rc::clone(&backing)).await?);
                let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
                let fs = CowFs::open(
                    Rc::clone(&reopened),
                    Rc::clone(&reopened),
                    head.volume.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await?;
                fs.set_repart_factory_reset(factory_reset).await?;
                fs.commit_tx_group().await?;
                head = fs.current_head();
                fs.close_clean().await?;
            }

            // Refresh cached probe & `/dev/disk/by-{uuid,label}` symlinks.
            if let Ok(probe) =
                probe_block_device(Rc::clone(&self_rc), &self.dev_name, Rc::clone(&self.clock))
                    .await
            {
                self.vblk.record_probe(&self.dev_name, probe);
            }

            Ok(CowfsInfoResp {
                snapshot: None,
                format_version: head.format_version,
                volume: head.volume.0,
                root: digest_to_hex(&head.root),
                incarnation: head.incarnation,
                fence: head.fence,
                epoch: head.epoch,
                writer_model: WriterModel::Local,
                durability: Durability::TreeCommit,
                read_only: false,
                parent_volume: head.parent_volume.map(|v| v.0),
            })
        })
    }

    fn blk_probe<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkProbeResp> {
        Box::pin(async move {
            self.check_live()?;
            let self_rc = self.vblk.get(&self.dev_name).ok_or(Errno::ESTALE)?;
            let probe = probe_block_device(self_rc, dev_name, Rc::clone(&self.clock)).await?;
            self.vblk.record_probe(&self.dev_name, probe.clone());
            Ok(probe)
        })
    }
}

/// Wrapper upgrading any raw block [`VolumeDevice`] (`is_raw_block() == true`) into a
/// GPT-partitionable disk with `BLK_GET_GEOMETRY`, `BLK_GET_PARTITIONS`, `BLK_APPLY_GPT`,
/// `BLKRRPART`, and `BLK_PROBE`, automatically publishing `/dev/vdNpM` into [`VblkRegistry`].
pub struct PartitionableBlockDevice {
    inner: Rc<dyn VolumeDevice>,
    vblk: Rc<VblkRegistry>,
    disk_name: String,
    gpt_generation: Rc<Cell<u64>>,
    child_generations: RefCell<BTreeMap<u32, Rc<Cell<u64>>>>,
    layout_lock: AsyncMutex,
    clock: CowFsClock,
}

impl PartitionableBlockDevice {
    pub fn new(
        inner: Rc<dyn VolumeDevice>,
        vblk: Rc<VblkRegistry>,
        disk_name: impl Into<String>,
        clock: CowFsClock,
    ) -> Result<Self> {
        if !inner.is_raw_block() {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            inner,
            vblk,
            disk_name: disk_name.into(),
            gpt_generation: Rc::new(Cell::new(1)),
            child_generations: RefCell::new(BTreeMap::new()),
            layout_lock: AsyncMutex::default(),
            clock,
        })
    }

    pub fn gpt_generation(&self) -> u64 {
        self.gpt_generation.get()
    }

    fn build_partitions_resp(&self, dev_name: &str, disk: Option<&GptDisk>) -> BlkPartitionsResp {
        let total_lbas = self.inner.size_bytes().unwrap_or(0) / GPT_SECTOR_SIZE;
        let default_last = total_lbas.saturating_sub(GPT_ENTRY_ARRAY_LBAS + 2);
        let generation = self.gpt_generation.get();
        let active_busy: HashSet<u32> = self
            .vblk
            .active_lease_partitions(dev_name)
            .into_iter()
            .collect();
        match disk {
            Some(gpt) => {
                let mut entries: Vec<BlkPartitionEntry> = gpt
                    .partitions()
                    .iter()
                    .map(|p| {
                        let number = p.index + 1;
                        BlkPartitionEntry {
                            number,
                            slot_index: p.index,
                            device: format!("/dev/{dev_name}p{number}"),
                            type_guid: p.type_guid.to_uuid_string(),
                            type_name: Some(p.type_guid.display_type_name().to_string()),
                            unique_guid: p.unique_guid.to_uuid_string(),
                            first_lba: p.first_lba,
                            last_lba: p.last_lba,
                            size_bytes: p.byte_len(),
                            attributes: p.attributes,
                            name: p.name.clone(),
                            read_only: self.inner.is_read_only() || p.is_read_only(),
                            busy: active_busy.contains(&number),
                        }
                    })
                    .collect();
                entries.sort_by_key(|e| e.number);
                BlkPartitionsResp {
                    device: format!("/dev/{dev_name}"),
                    disk_guid: Some(gpt.disk_guid().to_uuid_string()),
                    has_gpt: true,
                    gpt_generation: generation,
                    total_lbas: gpt.total_lbas(),
                    first_usable_lba: gpt.first_usable_lba(),
                    last_usable_lba: gpt.last_usable_lba(),
                    logical_block_size: GPT_SECTOR_SIZE as u32,
                    physical_block_size: self.inner.physical_block_size(),
                    partitions: entries,
                }
            }
            None => BlkPartitionsResp {
                device: format!("/dev/{dev_name}"),
                disk_guid: None,
                has_gpt: false,
                gpt_generation: generation,
                total_lbas,
                first_usable_lba: GPT_FIRST_USABLE_LBA,
                last_usable_lba: default_last,
                logical_block_size: GPT_SECTOR_SIZE as u32,
                physical_block_size: self.inner.physical_block_size(),
                partitions: Vec::new(),
            },
        }
    }

    async fn publish_disk_partitions(
        &self,
        dev_name: &str,
        disk: Option<&GptDisk>,
        bump_if_unchanged: bool,
    ) -> Result<()> {
        let current_gen = self.gpt_generation.get();
        let incoming_parts = disk.map(|d| d.partitions()).unwrap_or(&[]);

        // Check whether the desired partition set is bit-for-bit identical to the live published
        // child partitions (so a no-op `BLKRRPART` does not invalidate handles or bump generation).
        let existing_children = self.vblk.list_partitions_for(dev_name);
        let unchanged = existing_children.len() == incoming_parts.len()
            && incoming_parts.iter().all(|p| {
                let pname = format!("{dev_name}p{}", p.index + 1);
                existing_children.iter().any(|(name, _part, dev)| {
                    name == &pname
                        && dev.partition_meta().is_some_and(|pm| {
                            pm.start_lba == p.first_lba
                                && pm.last_lba == p.last_lba
                                && pm.unique_guid == p.unique_guid.to_uuid_string()
                                && pm.type_guid == p.type_guid.to_uuid_string()
                                && pm.attributes == p.attributes
                                && pm.name == p.name
                        })
                })
            });
        if unchanged && !bump_if_unchanged {
            return Ok(());
        }

        let next_gen = current_gen.wrapping_add(1).max(1);
        let mut child_devs: Vec<(u32, Rc<dyn VolumeDevice>)> = Vec::new();
        let mut child_probes: Vec<(String, BlkProbeResp)> = Vec::new();
        let mut next_child_gens: BTreeMap<u32, Rc<Cell<u64>>> = BTreeMap::new();
        let old_child_gens = self.child_generations.borrow().clone();

        for p in incoming_parts {
            let pnum = p.index + 1;
            let pname = format!("{dev_name}p{pnum}");
            // If an existing child partition is completely unchanged (and either leased or still
            // identical in bounds/GUID/type/attributes/name), keep its live handle & generation cell.
            if self.vblk.active_leases(&pname) > 0
                && let Some(existing) = self.vblk.get(&pname)
                && let Some(pm) = existing.partition_meta()
                && pm.start_lba == p.first_lba
                && pm.last_lba == p.last_lba
                && pm.unique_guid == p.unique_guid.to_uuid_string()
                && pm.type_guid == p.type_guid.to_uuid_string()
                && pm.attributes == p.attributes
                && pm.name == p.name
            {
                if let Some(cell) = old_child_gens.get(&pnum) {
                    next_child_gens.insert(pnum, Rc::clone(cell));
                }
                child_devs.push((pnum, existing));
                continue;
            }
            let child_live_gen = Rc::new(Cell::new(next_gen));
            let child = Rc::new(PartitionBlockDevice::new(
                Rc::clone(&self.inner),
                Rc::clone(&self.vblk),
                dev_name.to_string(),
                p,
                next_gen,
                Rc::clone(&child_live_gen),
                Rc::clone(&self.clock),
            )?) as Rc<dyn VolumeDevice>;
            if let Ok(probe) =
                probe_block_device(Rc::clone(&child), &pname, Rc::clone(&self.clock)).await
            {
                child_probes.push((pname, probe));
            }
            next_child_gens.insert(pnum, child_live_gen);
            child_devs.push((pnum, child));
        }

        // Sync registry first (verifies no leased partition was deleted/altered), then invalidate
        // every replaced or removed child generation cell so retained handles return `ESTALE`!
        self.vblk.sync_partitions(dev_name, child_devs, child_probes)?;
        for (pnum, old_cell) in old_child_gens {
            let kept_same_cell = next_child_gens
                .get(&pnum)
                .is_some_and(|new_cell| Rc::ptr_eq(&old_cell, new_cell));
            if !kept_same_cell {
                old_cell.set(u64::MAX);
            }
        }
        *self.child_generations.borrow_mut() = next_child_gens;
        self.gpt_generation.set(next_gen);
        Ok(())
    }
}

impl VolumeDevice for PartitionableBlockDevice {
    fn volume_id(&self) -> &str {
        self.inner.volume_id()
    }

    fn remote_source(&self) -> Option<String> {
        self.inner.remote_source()
    }

    fn pinned_remote_head(&self) -> Option<abi::remote_volume::VolumeHead> {
        self.inner.pinned_remote_head()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn is_raw_block(&self) -> bool {
        true
    }

    fn logical_block_size(&self) -> u32 {
        GPT_SECTOR_SIZE as u32
    }

    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }

    fn size_bytes(&self) -> Option<u64> {
        self.inner.size_bytes()
    }

    fn read_raw<'a>(&'a self, buf: &'a mut [u8], offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let total = self.inner.size_bytes().unwrap_or(0);
            if buf.is_empty() || offset >= total {
                return Ok(0);
            }
            let want = buf
                .len()
                .min(usize::try_from(total - offset).unwrap_or(usize::MAX));
            read_raw_exact(&*self.inner, offset, &mut buf[..want]).await?;
            Ok(want)
        })
    }

    fn write_raw<'a>(&'a self, buf: &'a [u8], offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.inner.is_read_only() {
                return Err(Errno::EROFS);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let total = self.inner.size_bytes().unwrap_or(0);
            if offset >= total
                || offset
                    .checked_add(buf.len() as u64)
                    .is_none_or(|end| end > total)
            {
                return Err(Errno::ENOSPC);
            }
            write_raw_aligned(&*self.inner, offset, buf).await?;
            Ok(buf.len())
        })
    }

    fn sync_raw(&self) -> BoxFuture<'_, ()> {
        self.inner.sync_raw()
    }

    fn trim_raw(&self, offset: u64, len: u64) -> BoxFuture<'_, ()> {
        self.inner.trim_raw(offset, len)
    }

    fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
        self.inner.blk_info(dev_name)
    }

    fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
        self.inner.blk_lease()
    }

    fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
        self.inner.cowfs_info()
    }

    fn cowfs_snapshot<'a>(&'a self, req: &'a CowfsSnapshotReq) -> BoxFuture<'a, CowfsSnapshotResp> {
        self.inner.cowfs_snapshot(req)
    }

    fn cowfs_fork<'a>(&'a self, req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
        self.inner.cowfs_fork(req)
    }

    fn mkfs(&self, force: bool) -> BoxFuture<'_, CowfsInfoResp> {
        self.inner.mkfs(force)
    }

    fn blk_get_partitions<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkPartitionsResp> {
        Box::pin(async move {
            match diagnose_gpt_async(&*self.inner).await {
                GptDiagnostic::Clean(gpt) => Ok(self.build_partitions_resp(dev_name, Some(&gpt))),
                GptDiagnostic::NoGpt => Ok(self.build_partitions_resp(dev_name, None)),
                GptDiagnostic::Contradictory { .. }
                | GptDiagnostic::PrimaryCorruptBackupValid(_)
                | GptDiagnostic::BackupCorruptPrimaryValid(_)
                | GptDiagnostic::Corrupt(_) => Err(Errno::EIO),
            }
        })
    }

    fn blk_apply_gpt<'a>(
        &'a self,
        dev_name: &'a str,
        req: &'a BlkApplyGptReq,
    ) -> BoxFuture<'a, BlkPartitionsResp> {
        Box::pin(async move {
            let _guard = self.layout_lock.lock().await;
            if self.inner.is_read_only() {
                return Err(Errno::EROFS);
            }
            if req.expected_generation != self.gpt_generation.get() {
                return Err(Errno::ESTALE);
            }
            if self.vblk.direct_leases(dev_name) > 0 {
                return Err(Errno::EBUSY);
            }
            // Fail closed on corrupt or contradictory existing GPT media before writing anything!
            let existing_gpt = match diagnose_gpt_async(&*self.inner).await {
                GptDiagnostic::Clean(gpt) => Some(gpt),
                GptDiagnostic::NoGpt => None,
                GptDiagnostic::PrimaryCorruptBackupValid(_)
                | GptDiagnostic::BackupCorruptPrimaryValid(_)
                | GptDiagnostic::Contradictory { .. }
                | GptDiagnostic::Corrupt(_) => return Err(Errno::EIO),
            };
            let disk_bytes = self.inner.size_bytes().ok_or(Errno::EIO)?;
            let disk_guid = match &req.disk_guid {
                Some(raw) => GptGuid::parse(raw)?,
                None => {
                    if let Some(ref existing) = existing_gpt {
                        existing.disk_guid()
                    } else {
                        let ns = GptGuid::from_bytes([
                            0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0,
                            0x4f, 0xd4, 0x30, 0xc8,
                        ]);
                        let now = (self.clock)();
                        GptGuid::derive_deterministic(
                            &ns,
                            format!("disk:{}:{}:{}:{}", self.disk_name, disk_bytes, now.sec, now.nsec)
                                .as_bytes(),
                        )
                    }
                }
            };
            let mut candidate = GptDisk::create_empty(disk_bytes, disk_guid)?;
            for p in &req.partitions {
                if p.number == 0 || p.number > GPT_ENTRY_COUNT {
                    return Err(Errno::EINVAL);
                }
                let slot = p.number - 1;
                let type_guid = GptGuid::parse(&p.type_guid)
                    .or_else(|_| GptGuid::for_dps_name(&p.type_guid).ok_or(Errno::EINVAL))?;
                let unique_guid = match &p.unique_guid {
                    Some(raw) => GptGuid::parse(raw)?,
                    None => GptGuid::derive_deterministic(
                        &disk_guid,
                        format!("part:{}:{}:{}", p.number, p.first_lba, p.last_lba).as_bytes(),
                    ),
                };
                candidate.add_partition_at_slot(
                    slot,
                    type_guid,
                    unique_guid,
                    p.first_lba,
                    p.last_lba,
                    p.attributes,
                    p.name.clone(),
                )?;
            }
            candidate.validate()?;

            // Fail closed with EBUSY BEFORE touching disk if any currently leased partition
            // would be deleted, moved, resized, or changed!
            for leased_num in self.vblk.active_lease_partitions(dev_name) {
                let pname = format!("{dev_name}p{leased_num}");
                let Some(existing_dev) = self.vblk.get(&pname) else {
                    continue;
                };
                let Some(old_pm) = existing_dev.partition_meta() else {
                    return Err(Errno::EBUSY);
                };
                let Some(new_p) = candidate.find_by_slot(leased_num - 1) else {
                    return Err(Errno::EBUSY);
                };
                if old_pm.start_lba != new_p.first_lba
                    || old_pm.last_lba != new_p.last_lba
                    || old_pm.unique_guid != new_p.unique_guid.to_uuid_string()
                    || old_pm.type_guid != new_p.type_guid.to_uuid_string()
                    || old_pm.attributes != new_p.attributes
                    || old_pm.name != new_p.name
                {
                    return Err(Errno::EBUSY);
                }
            }

            // Crash-safe commit: Backup -> sync -> Primary -> sync.
            write_gpt_async(&candidate, &*self.inner).await?;
            self.publish_disk_partitions(dev_name, Some(&candidate), true)
                .await?;
            Ok(self.build_partitions_resp(dev_name, Some(&candidate)))
        })
    }

    fn blk_reread_partitions<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkPartitionsResp> {
        Box::pin(async move {
            let _guard = self.layout_lock.lock().await;
            match diagnose_gpt_async(&*self.inner).await {
                GptDiagnostic::Clean(gpt) => {
                    self.publish_disk_partitions(dev_name, Some(&gpt), false)
                        .await?;
                    Ok(self.build_partitions_resp(dev_name, Some(&gpt)))
                }
                GptDiagnostic::NoGpt => {
                    self.publish_disk_partitions(dev_name, None, false).await?;
                    Ok(self.build_partitions_resp(dev_name, None))
                }
                GptDiagnostic::Contradictory { .. }
                | GptDiagnostic::PrimaryCorruptBackupValid(_)
                | GptDiagnostic::BackupCorruptPrimaryValid(_)
                | GptDiagnostic::Corrupt(_) => Err(Errno::EIO),
            }
        })
    }

    fn blk_probe<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkProbeResp> {
        Box::pin(async move {
            let probe =
                probe_block_device(Rc::clone(&self.inner), dev_name, Rc::clone(&self.clock)).await?;
            self.vblk.record_probe(dev_name, probe.clone());
            Ok(probe)
        })
    }
}

/// Sparse 4 KiB-paged in-memory raw block device (`is_raw_block() == true`, 512 B logical /
/// 4096 B physical sectors) for portable virtual disks on both native Linux and `wasm32`.
pub struct MemRawBlockDevice {
    id: String,
    size_bytes: u64,
    read_only: bool,
    pages: RefCell<BTreeMap<u64, [u8; 4096]>>,
    flush_count: Cell<u64>,
}

impl MemRawBlockDevice {
    pub fn new(id: impl Into<String>, size_bytes: u64, read_only: bool) -> Result<Self> {
        if size_bytes < GPT_MIN_DISK_LBAS * GPT_SECTOR_SIZE || !size_bytes.is_multiple_of(4096) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            id: id.into(),
            size_bytes,
            read_only,
            pages: RefCell::new(BTreeMap::new()),
            flush_count: Cell::new(0),
        })
    }

    pub fn flush_count(&self) -> u64 {
        self.flush_count.get()
    }
}

impl VolumeDevice for MemRawBlockDevice {
    fn volume_id(&self) -> &str {
        &self.id
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn is_raw_block(&self) -> bool {
        true
    }

    fn logical_block_size(&self) -> u32 {
        512
    }

    fn physical_block_size(&self) -> u32 {
        4096
    }

    fn size_bytes(&self) -> Option<u64> {
        Some(self.size_bytes)
    }

    fn read_raw<'a>(&'a self, buf: &'a mut [u8], offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if buf.is_empty() || offset >= self.size_bytes {
                return Ok(0);
            }
            let want = buf
                .len()
                .min(usize::try_from(self.size_bytes - offset).unwrap_or(usize::MAX));
            let pages = self.pages.borrow();
            let mut copied = 0usize;
            while copied < want {
                let cur = offset + copied as u64;
                let page_idx = cur / 4096;
                let in_page = (cur % 4096) as usize;
                let take = (want - copied).min(4096 - in_page);
                if let Some(page) = pages.get(&page_idx) {
                    buf[copied..copied + take].copy_from_slice(&page[in_page..in_page + take]);
                } else {
                    buf[copied..copied + take].fill(0);
                }
                copied += take;
            }
            Ok(copied)
        })
    }

    fn write_raw<'a>(&'a self, buf: &'a [u8], offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            if offset >= self.size_bytes
                || offset
                    .checked_add(buf.len() as u64)
                    .is_none_or(|end| end > self.size_bytes)
            {
                return Err(Errno::ENOSPC);
            }
            let mut pages = self.pages.borrow_mut();
            let mut written = 0usize;
            while written < buf.len() {
                let cur = offset + written as u64;
                let page_idx = cur / 4096;
                let in_page = (cur % 4096) as usize;
                let take = (buf.len() - written).min(4096 - in_page);
                let page = pages.entry(page_idx).or_insert([0u8; 4096]);
                page[in_page..in_page + take].copy_from_slice(&buf[written..written + take]);
                written += take;
            }
            Ok(written)
        })
    }

    fn sync_raw(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.flush_count.set(self.flush_count.get().wrapping_add(1));
            Ok(())
        })
    }

    fn trim_raw(&self, offset: u64, len: u64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
            if end > self.size_bytes {
                return Err(Errno::ENOSPC);
            }
            let mut pages = self.pages.borrow_mut();
            let mut cur = offset;
            while cur < end {
                let page_idx = cur / 4096;
                let in_page = (cur % 4096) as usize;
                let take = usize::try_from((end - cur).min((4096 - in_page) as u64)).unwrap_or(0);
                if in_page == 0 && take == 4096 {
                    pages.remove(&page_idx);
                } else if let Some(page) = pages.get_mut(&page_idx) {
                    page[in_page..in_page + take].fill(0);
                }
                cur += take as u64;
            }
            Ok(())
        })
    }

    fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
        Box::pin(async move {
            Ok(BlkInfoResp {
                device: format!("/dev/{dev_name}"),
                volume: self.id.clone(),
                size: self.size_bytes,
                sector: 512,
                writer_model: WriterModel::Local,
                durability: Durability::TreeCommit,
                read_only: self.read_only,
                formatted: true,
            })
        })
    }

    fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
        Box::pin(async move {
            Ok(BlkLeaseResp {
                volume: self.id.clone(),
                held: !self.read_only,
                fenced: false,
                expired: false,
                lease_expires_at: None,
                incarnation: 1,
                fence: 1,
                epoch: 0,
                read_only: self.read_only,
            })
        })
    }

    fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }

    fn cowfs_snapshot<'a>(&'a self, _req: &'a CowfsSnapshotReq) -> BoxFuture<'a, CowfsSnapshotResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }

    fn cowfs_fork<'a>(&'a self, _req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }

    fn mkfs(&self, _force: bool) -> BoxFuture<'_, CowfsInfoResp> {
        Box::pin(async { Err(Errno::EBUSY) })
    }
}

/// Format an `OSCOWB1\0` `BlockStore` + `CowFs` directly onto a `BlockStore<VolumeDeviceBlockBacking>`
/// for a raw block device (such as `/dev/vdNpM`).
pub async fn open_cowfs_on_block_device(
    dev: Rc<dyn VolumeDevice>,
    subvol: &str,
    read_only: bool,
    clock: CowFsClock,
) -> Result<CowFs<BlockStore<VolumeDeviceBlockBacking>, BlockStore<VolumeDeviceBlockBacking>>> {
    let backing = Rc::new(VolumeDeviceBlockBacking::new(dev)?);
    let store = open_block_store(backing).await?;
    let vid = store.volume_id();
    let mode = if read_only {
        CowFsOpenMode::ReadOnly
    } else {
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
    };
    let cfg = CowFsConfig::local_browser(clock).with_subvol(subvol);
    CowFs::open(Rc::new(store.clone()), Rc::new(store), vid, mode, cfg).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::zero_clock;
    use crate::gpt::{GPT_TYPE_ESP, GPT_TYPE_LUKS};
    use abi::contract::cowfs_ioctl;
    use abi::volume::BlkApplyGptPartition;
    use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
    use vfs::vblk::VblkDeviceBackend;
    use vfs::{Cred, FsId, now_or_never};

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        now_or_never(f).expect("sync future")
    }

    #[test]
    fn rejects_oversized_gpt_arrays_before_allocation() {
        let dev = MemRawBlockDevice::new("bad-gpt", 32768 * GPT_SECTOR_SIZE, false).unwrap();
        let mbr = encode_protective_mbr(32768);
        run(write_raw_aligned(&dev, 0, &mbr)).unwrap();
        let mut sector = encode_gpt_header(1, 32767, 2048, 30000, GPT_TYPE_ESP, 2, 0);
        assert_eq!(
            decode_gpt_header(&sector).unwrap().checked_array_bytes(),
            Ok(128 * 128)
        );
        for (count, size) in [(128u32, 520u32), (129, 128), (128, 1 << 30), (1024, 512)] {
            // Valid header CRC, so the size checks actually run before the array read.
            sector[80..84].copy_from_slice(&count.to_le_bytes());
            sector[84..88].copy_from_slice(&size.to_le_bytes());
            sector[16..20].fill(0);
            let crc = crc32_ieee(&sector[..crate::gpt::GPT_HEADER_SIZE as usize]);
            sector[16..20].copy_from_slice(&crc.to_le_bytes());
            let header = decode_gpt_header(&sector).unwrap();
            assert_eq!(header.checked_array_bytes(), Err(Errno::EIO));
            run(write_raw_aligned(&dev, GPT_SECTOR_SIZE, &sector)).unwrap();
            assert!(matches!(run(open_gpt_async(&dev)), Err(Errno::EIO)));
        }
    }

    #[test]
    fn gpt_apply_partition_bounds_stale_handle_and_busy_lease_protection() {
        let vblk = Rc::new(VblkRegistry::new());
        let dev_backend = VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk));
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("dev".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            dev_backend,
        ));
        vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::vblk::VblkNodeSync>);

        // 16 MiB raw virtual disk.
        let raw = Rc::new(MemRawBlockDevice::new("raw-disk-0", 16 * 1024 * 1024, false).unwrap());
        let disk = Rc::new(
            PartitionableBlockDevice::new(
                Rc::clone(&raw) as Rc<dyn VolumeDevice>,
                Rc::clone(&vblk),
                "vd0",
                zero_clock(),
            )
            .unwrap(),
        );
        vblk.attach_named("vd0", Rc::clone(&disk) as Rc<dyn VolumeDevice>)
            .unwrap();
        vblk.register_node(&dev_fs, "vd0", 0o660).unwrap();

        // Initially no GPT -> has_gpt == false, gen == 1.
        let init_parts: BlkPartitionsResp = serde_json::from_slice(
            &run(vblk.ioctl_rdev(
                &Cred::root(),
                "vblk:vd0",
                cowfs_ioctl::BLK_GET_PARTITIONS,
                b"",
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(!init_parts.has_gpt);
        assert_eq!(init_parts.gpt_generation, 1);

        // Apply GPT with p1 (ESP, 4 MiB) and p2 (LUKS, 8 MiB).
        let apply_req = BlkApplyGptReq {
            expected_generation: 1,
            disk_guid: None,
            partitions: vec![
                BlkApplyGptPartition {
                    number: 1,
                    type_guid: GPT_TYPE_ESP.to_uuid_string(),
                    unique_guid: None,
                    first_lba: 2048,
                    last_lba: 2048 + 8192 - 1,
                    attributes: 0,
                    name: "EFI".into(),
                },
                BlkApplyGptPartition {
                    number: 2,
                    type_guid: GPT_TYPE_LUKS.to_uuid_string(),
                    unique_guid: None,
                    first_lba: 10240,
                    last_lba: 10240 + 16384 - 1,
                    attributes: 0,
                    name: "cryptroot".into(),
                },
            ],
        };
        let applied: BlkPartitionsResp = serde_json::from_slice(
            &run(vblk.ioctl_rdev(
                &Cred::root(),
                "vblk:vd0",
                cowfs_ioctl::BLK_APPLY_GPT,
                &serde_json::to_vec(&apply_req).unwrap(),
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(applied.has_gpt);
        assert_eq!(applied.gpt_generation, 2);
        assert_eq!(applied.partitions.len(), 2);
        assert!(raw.flush_count() >= 2, "must flush backup then primary");

        // Stale generation fails closed with ESTALE.
        assert_eq!(
            run(vblk.ioctl_rdev(
                &Cred::root(),
                "vblk:vd0",
                cowfs_ioctl::BLK_APPLY_GPT,
                &serde_json::to_vec(&apply_req).unwrap(),
            )),
            Err(Errno::ESTALE)
        );

        // Partition slice writes stay strictly bounded; out-of-bounds fails ENOSPC.
        let p1 = vblk.get("vd0p1").expect("vd0p1 published");
        let p1_size = p1.size_bytes().unwrap();
        assert_eq!(p1_size, 4 * 1024 * 1024);
        assert_eq!(run(p1.write_raw(&[0xAB; 512], p1_size)), Err(Errno::ENOSPC));
        assert_eq!(
            run(p1.write_raw(&[0xAB; 1024], p1_size - 512)),
            Err(Errno::ENOSPC)
        );
        run(p1.write_raw(&[0xCD; 512], p1_size - 512)).unwrap();
        let mut check = [0u8; 512];
        assert_eq!(run(p1.read_raw(&mut check, p1_size - 512)).unwrap(), 512);
        assert_eq!(check, [0xCD; 512]);
        // EOF short read returns 0 at end.
        assert_eq!(run(p1.read_raw(&mut check, p1_size)).unwrap(), 0);

        // Lease on vd0p2 blocks parent detach AND blocks deleting vd0p2 with EBUSY!
        let p2_rdev = vblk.registered_rdev("vd0p2").unwrap();
        let lease = vblk.acquire_lease(&p2_rdev, true).unwrap();
        assert_eq!(vblk.detach("vd0"), Err(Errno::EBUSY));
        let drop_p2 = BlkApplyGptReq {
            expected_generation: 2,
            disk_guid: applied.disk_guid.clone(),
            partitions: vec![apply_req.partitions[0].clone()],
        };
        assert_eq!(
            run(vblk.ioctl_rdev(
                &Cred::root(),
                "vblk:vd0",
                cowfs_ioctl::BLK_APPLY_GPT,
                &serde_json::to_vec(&drop_p2).unwrap(),
            )),
            Err(Errno::EBUSY)
        );
        drop(lease);

        // Now deleting vd0p2 succeeds, and old vd0p2 handle fails closed with ESTALE!
        let after_del: BlkPartitionsResp = serde_json::from_slice(
            &run(vblk.ioctl_rdev(
                &Cred::root(),
                "vblk:vd0",
                cowfs_ioctl::BLK_APPLY_GPT,
                &serde_json::to_vec(&drop_p2).unwrap(),
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(after_del.partitions.len(), 1);
        assert_eq!(vblk.device_for_rdev(&p2_rdev).err(), Some(Errno::ESTALE));

        // Format CowFS directly onto vd0p1 via COWFS_IOC_MKFS and probe it!
        let mk_req = CowfsMkfsReq {
            force: false,
            label: Some("esp-boot".into()),
            volume: None,
            role: Some(VolumeRole::Esp),
            repart_factory_reset: None,
        };
        let p1_rdev = vblk.registered_rdev("vd0p1").unwrap();
        let mk_resp: CowfsInfoResp = serde_json::from_slice(
            &run(vblk.ioctl_rdev(
                &Cred::root(),
                &p1_rdev,
                cowfs_ioctl::COWFS_IOC_MKFS,
                &serde_json::to_vec(&mk_req).unwrap(),
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(mk_resp.volume, applied.partitions[0].unique_guid);

        // Second mkfs without force fails EEXIST.
        assert_eq!(
            run(vblk.ioctl_rdev(
                &Cred::root(),
                &p1_rdev,
                cowfs_ioctl::COWFS_IOC_MKFS,
                &serde_json::to_vec(&mk_req).unwrap(),
            )),
            Err(Errno::EEXIST)
        );

        // Probe reports cowfs + UUID + label + role + PARTUUID + PARTLABEL!
        let probe: BlkProbeResp = serde_json::from_slice(
            &run(vblk.ioctl_rdev(&Cred::root(), &p1_rdev, cowfs_ioctl::BLK_PROBE, b"")).unwrap(),
        )
        .unwrap();
        assert_eq!(probe.fstype.as_deref(), Some("cowfs"));
        assert_eq!(probe.uuid.as_deref(), Some(mk_resp.volume.as_str()));
        assert_eq!(probe.label.as_deref(), Some("esp-boot"));
        assert_eq!(probe.role, Some(VolumeRole::Esp));
        assert_eq!(
            probe.partuuid.as_deref(),
            Some(applied.partitions[0].unique_guid.as_str())
        );
        assert_eq!(probe.partlabel.as_deref(), Some("EFI"));

        // Corrupting Backup GPT while Primary stays intact makes diagnose return BackupCorruptPrimaryValid
        // and BLKRRPART fail closed with EIO (never silently overwriting!).
        let backup_lba = raw.size_bytes().unwrap() / GPT_SECTOR_SIZE - 1;
        run(write_raw_aligned(&*raw, backup_lba * GPT_SECTOR_SIZE, &[0xFF; 512])).unwrap();
        assert!(matches!(
            run(diagnose_gpt_async(&*raw)),
            GptDiagnostic::BackupCorruptPrimaryValid(_)
        ));
        assert_eq!(
            run(vblk.ioctl_rdev(&Cred::root(), "vblk:vd0", cowfs_ioctl::BLKRRPART, b"")),
            Err(Errno::EIO)
        );
    }
}
