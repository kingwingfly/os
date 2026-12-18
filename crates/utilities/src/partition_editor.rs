//! Shared GPT partition editor state machine and target abstraction powering both `fdisk` and
//! `cfdisk` across `/dev/vdN` raw block devices (via `BLK_*` ioctls) and regular disk image files
//! (via pure-Rust `os-cowfs` `GptDisk`).

use abi::Errno;
use abi::contract::cowfs_ioctl;
use abi::volume::{
    BlkApplyGptPartition, BlkApplyGptReq, BlkGeometryResp, BlkPartitionsResp,
};
use cowfs::gpt::{
    GPT_ENTRY_COUNT, GPT_FIRST_USABLE_LBA, GPT_MIN_DISK_LBAS, GPT_SECTOR_SIZE, GPT_TYPE_ESP,
    GPT_TYPE_HOME, GPT_TYPE_LINUX_GENERIC, GPT_TYPE_LUKS, GPT_TYPE_OS_ESP, GPT_TYPE_ROOT,
    GPT_TYPE_SWAP, GPT_TYPE_USR, GPT_TYPE_VAR, GptDiagnostic, GptDisk, GptGuid,
};

/// Default 1 MiB partition alignment in 512-byte LBAs (`2048`).
const GPT_DEFAULT_ALIGN_LBAS: u64 = 2048;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom};

/// Standard partition type choices displayed in `fdisk` (`L`) and `cfdisk` (`[ Type ]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionTypePreset {
    pub code: &'static str,
    pub alias: &'static str,
    pub label: &'static str,
    pub guid: GptGuid,
}

pub const PARTITION_TYPE_PRESETS: &[PartitionTypePreset] = &[
    PartitionTypePreset {
        code: "1",
        alias: "efi",
        label: "EFI System",
        guid: GPT_TYPE_ESP,
    },
    PartitionTypePreset {
        code: "20",
        alias: "linux",
        label: "Linux filesystem",
        guid: GPT_TYPE_LINUX_GENERIC,
    },
    PartitionTypePreset {
        code: "21",
        alias: "luks",
        label: "Linux LUKS",
        guid: GPT_TYPE_LUKS,
    },
    PartitionTypePreset {
        code: "19",
        alias: "swap",
        label: "Linux swap",
        guid: GPT_TYPE_SWAP,
    },
    PartitionTypePreset {
        code: "23",
        alias: "root",
        label: "Linux root (x86-64)",
        guid: GPT_TYPE_ROOT,
    },
    PartitionTypePreset {
        code: "42",
        alias: "home",
        label: "Linux home",
        guid: GPT_TYPE_HOME,
    },
    PartitionTypePreset {
        code: "43",
        alias: "var",
        label: "Linux /var",
        guid: GPT_TYPE_VAR,
    },
    PartitionTypePreset {
        code: "44",
        alias: "usr",
        label: "Linux /usr (x86-64)",
        guid: GPT_TYPE_USR,
    },
    PartitionTypePreset {
        code: "45",
        alias: "os-esp",
        label: "OS EFI System",
        guid: GPT_TYPE_OS_ESP,
    },
];

/// Generate a fresh RFC 4122 v4 GUID using `getrandom`.
pub fn random_gpt_guid() -> Result<GptGuid, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("failed to gather random bytes: {e}"))?;
    // RFC 4122 v4 variant bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let guid = GptGuid(bytes);
    if guid.is_zero() {
        return Err("random GUID unexpectedly zero".into());
    }
    Ok(guid)
}

/// Resolve a user-supplied partition type alias (`efi`, `esp`, `linux`, `luks`, `swap`, `root`,
/// `home`, `var`, `usr`, `os-esp`), numeric preset code (`1`, `19`, `20`, `21`, ...), or raw
/// RFC 4122 GUID string.
pub fn parse_partition_type(spec: &str) -> Result<GptGuid, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty partition type".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    for preset in PARTITION_TYPE_PRESETS {
        if lower == preset.alias || lower == preset.code {
            return Ok(preset.guid);
        }
    }
    if let Some(guid) = GptGuid::for_dps_name(&lower) {
        return Ok(guid);
    }
    match lower.as_str() {
        "uefi" | "fat32" => Ok(GPT_TYPE_ESP),
        "crypto" | "crypt" | "dm-crypt" | "linux-luks" => Ok(GPT_TYPE_LUKS),
        "linux-filesystem" | "data" => Ok(GPT_TYPE_LINUX_GENERIC),
        _ => GptGuid::parse(trimmed)
            .map_err(|_| format!("unknown partition type '{trimmed}' (use efi, linux, luks, swap, root, home, or a GUID)")),
    }
}

/// Human-friendly display name for a GPT type GUID.
pub fn partition_type_display(guid: &GptGuid) -> &'static str {
    guid.display_type_name()
}

/// Format a byte count into compact Arch/util-linux IEC units (`512B`, `40M`, `1.5G`).
pub fn format_human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    if bytes >= TIB {
        format_scaled(bytes, TIB, "T")
    } else if bytes >= GIB {
        format_scaled(bytes, GIB, "G")
    } else if bytes >= MIB {
        format_scaled(bytes, MIB, "M")
    } else if bytes >= KIB {
        format_scaled(bytes, KIB, "K")
    } else {
        format!("{bytes}B")
    }
}

fn format_scaled(bytes: u64, unit: u64, suffix: &str) -> String {
    if bytes.is_multiple_of(unit) {
        format!("{}{}", bytes / unit, suffix)
    } else {
        let tenths = ((bytes as u128) * 10 + (unit as u128 / 2)) / (unit as u128);
        let whole = tenths / 10;
        let frac = tenths % 10;
        if frac == 0 {
            format!("{whole}{suffix}")
        } else {
            format!("{whole}.{frac}{suffix}")
        }
    }
}

/// Parse a relative size specification like `+512M`, `40M`, `+1G`, `+2048s`, `100K` into a
/// sector count (`sector_size` bytes per sector, minimum 1 sector).
pub fn parse_size_sectors(spec: &str, sector_size: u64) -> Result<u64, String> {
    let raw = spec.trim().trim_start_matches('+').trim();
    if raw.is_empty() {
        return Err("empty size specification".into());
    }
    let split_idx = raw
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(raw.len());
    let num_str = &raw[..split_idx];
    let unit_str = raw[split_idx..].trim().to_ascii_lowercase();
    let val: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid size number in '{spec}'"))?;
    if val == 0 {
        return Err("size must be greater than zero".into());
    }
    let bytes = match unit_str.as_str() {
        "" => return Ok(val), // plain sector count when relative `+N` has no suffix
        "s" | "sec" | "sector" | "sectors" => return Ok(val),
        "b" => val,
        "k" | "kib" | "kb" => val
            .checked_mul(1024)
            .ok_or_else(|| "size overflow".to_string())?,
        "m" | "mib" | "mb" => val
            .checked_mul(1024 * 1024)
            .ok_or_else(|| "size overflow".to_string())?,
        "g" | "gib" | "gb" => val
            .checked_mul(1024 * 1024 * 1024)
            .ok_or_else(|| "size overflow".to_string())?,
        "t" | "tib" | "tb" => val
            .checked_mul(1024 * 1024 * 1024 * 1024)
            .ok_or_else(|| "size overflow".to_string())?,
        other => return Err(format!("unknown size unit '{other}' in '{spec}'")),
    };
    let sectors = bytes.div_ceil(sector_size.max(1));
    Ok(sectors.max(1))
}

/// One editable GPT partition in [`PartitionEditor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditablePartition {
    /// 1-based partition number (`1..=128`).
    pub number: u32,
    pub type_guid: GptGuid,
    pub unique_guid: GptGuid,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
    pub read_only: bool,
    pub busy: bool,
}

impl EditablePartition {
    pub fn sectors(&self) -> u64 {
        self.last_lba.saturating_sub(self.first_lba).saturating_add(1)
    }

    pub fn size_bytes(&self) -> u64 {
        self.sectors().saturating_mul(GPT_SECTOR_SIZE)
    }

    pub fn device_path(&self, disk_label: &str) -> String {
        if disk_label.ends_with(|c: char| c.is_ascii_digit()) {
            format!("{disk_label}p{}", self.number)
        } else {
            format!("{disk_label}{}", self.number)
        }
    }
}

/// One contiguous unallocated LBA region inside `[first_usable_lba, last_usable_lba]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeRegion {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl FreeRegion {
    pub fn sectors(&self) -> u64 {
        self.last_lba.saturating_sub(self.first_lba).saturating_add(1)
    }

    pub fn size_bytes(&self) -> u64 {
        self.sectors().saturating_mul(GPT_SECTOR_SIZE)
    }

    /// Preferred 1 MiB-aligned start LBA within this free region (falling back to `first_lba`
    /// when the region is smaller than the alignment gap).
    pub fn aligned_start(&self) -> u64 {
        let aligned = self.first_lba.div_ceil(GPT_DEFAULT_ALIGN_LBAS) * GPT_DEFAULT_ALIGN_LBAS;
        if aligned <= self.last_lba {
            aligned
        } else {
            self.first_lba
        }
    }
}

/// Initial partition table state loaded from a [`PartitionTarget`].
#[derive(Clone, Debug)]
pub struct LoadedPartitionTable {
    pub has_gpt: bool,
    pub disk_guid: Option<GptGuid>,
    pub generation: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub partitions: Vec<EditablePartition>,
}

/// Desired partition table state sent to [`PartitionTarget::commit_table`].
#[derive(Clone, Debug)]
pub struct CommitPartitionTable {
    pub expected_generation: u64,
    pub disk_guid: GptGuid,
    pub partitions: Vec<EditablePartition>,
}

/// Backend target for [`PartitionEditor`]: either a kernel `/dev/vdN` raw block device (using
/// typed `BLK_*` ioctls) or a regular disk image file (using pure-Rust `GptDisk`).
pub trait PartitionTarget {
    fn device_label(&self) -> String;
    fn disk_size_bytes(&self) -> u64;
    fn logical_block_size(&self) -> u32;
    fn physical_block_size(&self) -> u32;
    fn read_only(&self) -> bool;
    fn is_block_device(&self) -> bool;
    fn load_table(&mut self) -> io::Result<LoadedPartitionTable>;
    fn commit_table(&mut self, table: &CommitPartitionTable) -> io::Result<u64>;
    fn reread_partitions(&mut self) -> io::Result<()>;
}

/// Shared GPT editor state machine used by both `fdisk` and `cfdisk`.
pub struct PartitionEditor {
    target: Box<dyn PartitionTarget>,
    has_gpt: bool,
    disk_guid: Option<GptGuid>,
    generation: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    partitions: Vec<EditablePartition>,
    dirty: bool,
}

impl PartitionEditor {
    pub fn open(mut target: Box<dyn PartitionTarget>) -> Result<Self, String> {
        let loaded = target
            .load_table()
            .map_err(|e| format!("failed to read partition table on {}: {e}", target.device_label()))?;
        Ok(Self {
            target,
            has_gpt: loaded.has_gpt,
            disk_guid: loaded.disk_guid,
            generation: loaded.generation,
            first_usable_lba: loaded.first_usable_lba,
            last_usable_lba: loaded.last_usable_lba,
            partitions: loaded.partitions,
            dirty: false,
        })
    }

    pub fn device_label(&self) -> String {
        self.target.device_label()
    }

    pub fn disk_size_bytes(&self) -> u64 {
        self.target.disk_size_bytes()
    }

    pub fn total_sectors(&self) -> u64 {
        self.disk_size_bytes() / GPT_SECTOR_SIZE
    }

    pub fn logical_block_size(&self) -> u32 {
        self.target.logical_block_size()
    }

    pub fn physical_block_size(&self) -> u32 {
        self.target.physical_block_size()
    }

    pub fn read_only(&self) -> bool {
        self.target.read_only()
    }

    pub fn is_block_device(&self) -> bool {
        self.target.is_block_device()
    }

    pub fn has_gpt(&self) -> bool {
        self.has_gpt
    }

    pub fn disk_guid(&self) -> Option<GptGuid> {
        self.disk_guid
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn first_usable_lba(&self) -> u64 {
        self.first_usable_lba
    }

    pub fn last_usable_lba(&self) -> u64 {
        self.last_usable_lba
    }

    pub fn partitions(&self) -> &[EditablePartition] {
        &self.partitions
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Create a fresh empty GPT disklabel (equivalent to `fdisk` `g` or `cfdisk` choosing `gpt`).
    pub fn create_gpt(&mut self, explicit_guid: Option<GptGuid>) -> Result<GptGuid, String> {
        if self.read_only() {
            return Err("cannot modify read-only device".into());
        }
        if self.partitions.iter().any(|p| p.busy) {
            return Err("cannot create new GPT while a partition is busy/mounted".into());
        }
        let total = self.total_sectors();
        if total < GPT_MIN_DISK_LBAS {
            return Err(format!(
                "device too small for GPT ({total} sectors, minimum {GPT_MIN_DISK_LBAS})"
            ));
        }
        let guid = match explicit_guid {
            Some(g) => g,
            None => random_gpt_guid()?,
        };
        let disk = GptDisk::create_empty(total * GPT_SECTOR_SIZE, guid)
            .map_err(|e| format!("failed to create GPT: {e:?}"))?;
        self.has_gpt = true;
        self.disk_guid = Some(guid);
        self.first_usable_lba = disk.first_usable_lba();
        self.last_usable_lba = disk.last_usable_lba();
        self.partitions.clear();
        self.dirty = true;
        Ok(guid)
    }

    /// Lowest unused 1-based partition number (`1..=128`).
    pub fn next_free_number(&self) -> Option<u32> {
        (1..=GPT_ENTRY_COUNT).find(|n| !self.partitions.iter().any(|p| p.number == *n))
    }

    /// Sorted contiguous free-space LBA regions within `[first_usable_lba, last_usable_lba]`.
    pub fn free_regions(&self) -> Vec<FreeRegion> {
        if self.first_usable_lba > self.last_usable_lba {
            return Vec::new();
        }
        let mut ranges: Vec<(u64, u64)> = self
            .partitions
            .iter()
            .map(|p| (p.first_lba, p.last_lba))
            .collect();
        ranges.sort_unstable_by_key(|&(start, _)| start);
        let mut out = Vec::new();
        let mut cursor = self.first_usable_lba;
        for (start, end) in ranges {
            if start > cursor {
                out.push(FreeRegion {
                    first_lba: cursor,
                    last_lba: start - 1,
                });
            }
            cursor = cursor.max(end.saturating_add(1));
        }
        if cursor <= self.last_usable_lba {
            out.push(FreeRegion {
                first_lba: cursor,
                last_lba: self.last_usable_lba,
            });
        }
        out
    }

    /// Find the largest free region (for default start sector suggestions).
    pub fn default_free_region(&self) -> Option<FreeRegion> {
        let regions = self.free_regions();
        // Prefer the first region with at least 1 MiB (2048 sectors), else the largest region.
        regions
            .iter()
            .copied()
            .find(|r| r.sectors() >= GPT_DEFAULT_ALIGN_LBAS)
            .or_else(|| regions.into_iter().max_by_key(|r| r.sectors()))
    }

    /// Find the free region containing `lba`.
    pub fn free_region_containing(&self, lba: u64) -> Option<FreeRegion> {
        self.free_regions()
            .into_iter()
            .find(|r| lba >= r.first_lba && lba <= r.last_lba)
    }

    /// Add a new GPT partition.
    ///
    /// - `part_num`: `None` selects lowest available `1..=128`.
    /// - `first_lba`: `None` selects the 1 MiB-aligned start of the default free region.
    /// - `end_spec`: `None` or `""` fills the entire free region; `"+size{K,M,G,T,s}"` allocates
    ///   relative size; plain integer sets explicit `last_lba`.
    /// - `type_spec`: `None` defaults to `GPT_TYPE_LINUX_DATA`.
    pub fn new_partition(
        &mut self,
        part_num: Option<u32>,
        first_lba: Option<u64>,
        end_spec: Option<&str>,
        type_spec: Option<&str>,
        name: Option<&str>,
    ) -> Result<EditablePartition, String> {
        if self.read_only() {
            return Err("cannot modify read-only device".into());
        }
        if !self.has_gpt {
            self.create_gpt(None)?;
        }
        let number = match part_num {
            Some(n) => {
                if n == 0 || n > GPT_ENTRY_COUNT {
                    return Err(format!("partition number {n} out of range (1..={GPT_ENTRY_COUNT})"));
                }
                if self.partitions.iter().any(|p| p.number == n) {
                    return Err(format!("partition {n} is already defined"));
                }
                n
            }
            None => self
                .next_free_number()
                .ok_or_else(|| format!("all {GPT_ENTRY_COUNT} GPT partition slots are in use"))?,
        };

        let (start, region) = match first_lba {
            Some(lba) => {
                let reg = self.free_region_containing(lba).ok_or_else(|| {
                    format!(
                        "first sector {lba} is outside usable free space ({}..={})",
                        self.first_usable_lba, self.last_usable_lba
                    )
                })?;
                (lba, reg)
            }
            None => {
                let reg = self
                    .default_free_region()
                    .ok_or_else(|| "no free sectors available on disk".to_string())?;
                (reg.aligned_start(), reg)
            }
        };

        let last_lba = match end_spec.map(str::trim).filter(|s| !s.is_empty()) {
            None => region.last_lba,
            Some(spec) if spec.starts_with('+') || spec.ends_with(|c: char| c.is_ascii_alphabetic()) => {
                let sectors = parse_size_sectors(spec, GPT_SECTOR_SIZE)?;
                let mut end = start
                    .checked_add(sectors.saturating_sub(1))
                    .ok_or_else(|| "partition end LBA overflow".to_string())?;
                if end > region.last_lba {
                    // Allow minor rounding overshoot (< 1 MiB) to clamp cleanly to region end.
                    if end.saturating_sub(region.last_lba) < GPT_DEFAULT_ALIGN_LBAS {
                        end = region.last_lba;
                    } else {
                        return Err(format!(
                            "requested size '{spec}' ({sectors} sectors) exceeds available free space ({} sectors)",
                            region.last_lba - start + 1
                        ));
                    }
                }
                end
            }
            Some(exact) => {
                let lba: u64 = exact
                    .parse()
                    .map_err(|_| format!("invalid last sector '{exact}'"))?;
                if lba < start || lba > region.last_lba {
                    return Err(format!(
                        "last sector {lba} out of range ({start}..={})",
                        region.last_lba
                    ));
                }
                lba
            }
        };

        let type_guid = match type_spec {
            Some(spec) => parse_partition_type(spec)?,
            None => GPT_TYPE_LINUX_GENERIC,
        };
        let unique_guid = random_gpt_guid()?;
        let label = name.unwrap_or("").to_string();
        if label.encode_utf16().count() > 36 {
            return Err("partition name exceeds 36 UTF-16 code units".into());
        }

        let part = EditablePartition {
            number,
            type_guid,
            unique_guid,
            first_lba: start,
            last_lba,
            attributes: 0,
            name: label,
            read_only: false,
            busy: false,
        };
        self.partitions.push(part.clone());
        self.partitions.sort_by_key(|p| p.number);
        self.dirty = true;
        Ok(part)
    }

    /// Delete partition `part_num` (1-based). Refuses busy/mounted partitions.
    pub fn delete_partition(&mut self, part_num: u32) -> Result<EditablePartition, String> {
        if self.read_only() {
            return Err("cannot modify read-only device".into());
        }
        let idx = self
            .partitions
            .iter()
            .position(|p| p.number == part_num)
            .ok_or_else(|| format!("partition {part_num} does not exist"))?;
        if self.partitions[idx].busy {
            return Err(format!(
                "partition {part_num} is currently busy/mounted (EBUSY)"
            ));
        }
        let removed = self.partitions.remove(idx);
        self.dirty = true;
        Ok(removed)
    }

    /// Change partition type for `part_num`.
    pub fn set_type(&mut self, part_num: u32, type_spec: &str) -> Result<EditablePartition, String> {
        if self.read_only() {
            return Err("cannot modify read-only device".into());
        }
        let guid = parse_partition_type(type_spec)?;
        let part = self
            .partitions
            .iter_mut()
            .find(|p| p.number == part_num)
            .ok_or_else(|| format!("partition {part_num} does not exist"))?;
        part.type_guid = guid;
        self.dirty = true;
        Ok(part.clone())
    }

    /// Change GPT partition UTF-16LE name for `part_num`.
    pub fn set_name(&mut self, part_num: u32, name: &str) -> Result<EditablePartition, String> {
        if self.read_only() {
            return Err("cannot modify read-only device".into());
        }
        if name.contains('\0') || name.encode_utf16().count() > 36 {
            return Err("partition name must be at most 36 UTF-16 code units with no NUL".into());
        }
        let part = self
            .partitions
            .iter_mut()
            .find(|p| p.number == part_num)
            .ok_or_else(|| format!("partition {part_num} does not exist"))?;
        part.name = name.to_string();
        self.dirty = true;
        Ok(part.clone())
    }

    /// Validate current in-memory GPT layout without writing to disk.
    pub fn verify(&self) -> Result<Vec<String>, Vec<String>> {
        let mut errors = Vec::new();
        if !self.has_gpt {
            return Ok(vec!["No GPT partition table present.".into()]);
        }
        let Some(disk_guid) = self.disk_guid else {
            errors.push("Missing disk GUID.".into());
            return Err(errors);
        };
        let mut disk = match GptDisk::create_empty(self.total_sectors() * GPT_SECTOR_SIZE, disk_guid)
        {
            Ok(d) => d,
            Err(e) => {
                errors.push(format!("Invalid disk geometry: {e:?}"));
                return Err(errors);
            }
        };
        for p in &self.partitions {
            if let Err(e) = disk.add_partition_at_slot(
                p.number - 1,
                p.type_guid,
                p.unique_guid,
                p.first_lba,
                p.last_lba,
                p.attributes,
                p.name.clone(),
            ) {
                errors.push(format!("Partition {} invalid: {e:?}", p.number));
            }
        }
        if let Err(e) = disk.validate() {
            errors.push(format!("GPT table validation failed: {e:?}"));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let free_sectors: u64 = self.free_regions().iter().map(|r| r.sectors()).sum();
        Ok(vec![
            "No errors detected.".into(),
            format!(
                "Total free space is {free_sectors} sectors ({}).",
                format_human_size(free_sectors * GPT_SECTOR_SIZE)
            ),
        ])
    }

    /// Commit the edited GPT table atomically to disk and re-read kernel partition table when
    /// operating on a block device.
    pub fn write(&mut self) -> Result<String, String> {
        if self.read_only() {
            return Err("cannot write to read-only device".into());
        }
        if !self.has_gpt {
            return Err("no GPT partition table to write (use 'g' to create one first)".into());
        }
        if let Err(errs) = self.verify() {
            return Err(errs.join("; "));
        }
        let disk_guid = self
            .disk_guid
            .ok_or_else(|| "missing disk GUID".to_string())?;
        let commit = CommitPartitionTable {
            expected_generation: self.generation,
            disk_guid,
            partitions: self.partitions.clone(),
        };
        let new_gen = self
            .target
            .commit_table(&commit)
            .map_err(|e| format!("failed to write GPT to {}: {e}", self.device_label()))?;
        self.generation = new_gen;
        self.dirty = false;
        Ok(format!(
            "The partition table has been altered.\nSyncing disks ({}, generation {new_gen}).",
            self.device_label()
        ))
    }

    /// Format a full `fdisk -l` / `p` summary table.
    pub fn render_summary(&self) -> String {
        let mut out = String::new();
        let label = self.device_label();
        let bytes = self.disk_size_bytes();
        let sectors = self.total_sectors();
        out.push_str(&format!(
            "Disk {label}: {}, {bytes} bytes, {sectors} sectors\n",
            format_human_size(bytes)
        ));
        out.push_str(&format!(
            "Units: sectors of 1 * {GPT_SECTOR_SIZE} = {GPT_SECTOR_SIZE} bytes\n"
        ));
        out.push_str(&format!(
            "Sector size (logical/physical): {} bytes / {} bytes\n",
            self.logical_block_size(),
            self.physical_block_size()
        ));
        if self.has_gpt {
            out.push_str("Disklabel type: gpt\n");
            if let Some(guid) = self.disk_guid {
                out.push_str(&format!(
                    "Disk identifier: {}\n",
                    guid.to_uuid_string().to_ascii_uppercase()
                ));
            }
        } else {
            out.push_str("Disklabel type: none\n");
        }
        if !self.partitions.is_empty() {
            out.push('\n');
            let dev_width = self
                .partitions
                .iter()
                .map(|p| p.device_path(&label).len())
                .max()
                .unwrap_or(6)
                .max(6);
            out.push_str(&format!(
                "{:<dev_width$} {:>10} {:>10} {:>10} {:>7} {}\n",
                "Device", "Start", "End", "Sectors", "Size", "Type"
            ));
            for p in &self.partitions {
                let dpath = p.device_path(&label);
                let sz = format_human_size(p.size_bytes());
                let tname = partition_type_display(&p.type_guid);
                let suffix = if p.name.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", p.name)
                };
                out.push_str(&format!(
                    "{:<dev_width$} {:>10} {:>10} {:>10} {:>7} {}{}\n",
                    dpath,
                    p.first_lba,
                    p.last_lba,
                    p.sectors(),
                    sz,
                    tname,
                    suffix
                ));
            }
        }
        out
    }
}

/// Real OS target supporting BOTH `/dev/vdN` raw block devices (via `BLK_*` ioctls) and regular
/// disk image files (via pure-Rust `GptDisk`).
pub enum OsPartitionTarget {
    BlockDevice {
        path: String,
        fd: u32,
        geometry: BlkGeometryResp,
        read_only: bool,
    },
    ImageFile {
        path: String,
        file: File,
        size_bytes: u64,
        read_only: bool,
        generation: u64,
    },
}

impl Drop for OsPartitionTarget {
    fn drop(&mut self) {
        if let Self::BlockDevice { fd, .. } = self {
            let _ = os_posix::batch(&[abi::Call::Close { fd: (*fd).into() }]);
        }
    }
}

fn abi_err_io(err: abi::Error) -> io::Error {
    let detail = err
        .detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| err.errno.text());
    let kind = match err.errno {
        Errno::EPERM | Errno::EACCES => io::ErrorKind::PermissionDenied,
        Errno::ENOENT => io::ErrorKind::NotFound,
        Errno::EINVAL => io::ErrorKind::InvalidInput,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        os_posix::OsCallError(abi::Error::because(err.errno, detail)),
    )
}

fn call_one(call: abi::Call) -> io::Result<Value> {
    let mut reply = os_posix::batch(&[call])?;
    reply
        .results
        .remove(0)
        .into_result()
        .map_err(abi_err_io)
}

impl OsPartitionTarget {
    /// Open `path` as either a `/dev/vdN` block device or a regular disk image file.
    pub fn open(path: &str, read_only: bool) -> io::Result<Self> {
        if path.starts_with("/dev/") {
            return Self::open_block_device(path, read_only);
        }
        Self::open_image_file(path, read_only)
    }

    /// Open a regular disk image file directly (also convenient in unit tests without kernel
    /// syscall plumbing).
    pub fn open_image_file(path: &str, read_only: bool) -> io::Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(!read_only);
        let (file, actual_ro) = match opts.open(path) {
            Ok(f) => (f, read_only),
            Err(e) if !read_only && e.kind() == io::ErrorKind::PermissionDenied => {
                let f = OpenOptions::new().read(true).open(path)?;
                (f, true)
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{path} is not a regular file or block device"),
            ));
        }
        let size_bytes = meta.len();
        if size_bytes < GPT_MIN_DISK_LBAS * GPT_SECTOR_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{path} is too small for GPT ({size_bytes} bytes, minimum {} bytes)",
                    GPT_MIN_DISK_LBAS * GPT_SECTOR_SIZE
                ),
            ));
        }
        Ok(Self::ImageFile {
            path: path.to_string(),
            file,
            size_bytes,
            read_only: actual_ro,
            generation: 0,
        })
    }

    fn open_block_device(path: &str, read_only: bool) -> io::Result<Self> {
        let flags = if read_only {
            abi::O_RDONLY | abi::O_NOFOLLOW
        } else {
            abi::O_RDWR | abi::O_NOFOLLOW
        };
        let (val, actual_ro) = match call_one(abi::Call::Open {
            path: path.to_string(),
            flags,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }) {
            Ok(v) => (v, read_only),
            Err(_) if !read_only => {
                let v = call_one(abi::Call::Open {
                    path: path.to_string(),
                    flags: abi::O_RDONLY | abi::O_NOFOLLOW,
                    mode: 0,
                    size: None,
                    sha256: None,
                    version: None,
                })?;
                (v, true)
            }
            Err(e) => return Err(e),
        };
        let fd = val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| io::Error::other("invalid fd returned from open"))?;
        let geom_val = match call_one(abi::Call::Ioctl {
            fd: fd.into(),
            request: cowfs_ioctl::BLK_GET_GEOMETRY,
            arg: Value::Null,
        }) {
            Ok(v) => v,
            Err(e) => {
                let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
                return Err(e);
            }
        };
        let geometry: BlkGeometryResp = serde_json::from_value(geom_val).map_err(|e| {
            let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
            io::Error::other(format!("invalid geometry response: {e}"))
        })?;
        let effective_ro = actual_ro || geometry.read_only;
        Ok(Self::BlockDevice {
            path: path.to_string(),
            fd,
            geometry,
            read_only: effective_ro,
        })
    }
}

impl PartitionTarget for OsPartitionTarget {
    fn device_label(&self) -> String {
        match self {
            Self::BlockDevice { path, .. } | Self::ImageFile { path, .. } => path.clone(),
        }
    }

    fn disk_size_bytes(&self) -> u64 {
        match self {
            Self::BlockDevice { geometry, .. } => geometry.size_bytes,
            Self::ImageFile { size_bytes, .. } => *size_bytes,
        }
    }

    fn logical_block_size(&self) -> u32 {
        match self {
            Self::BlockDevice { geometry, .. } => geometry.logical_block_size.max(512),
            Self::ImageFile { .. } => GPT_SECTOR_SIZE as u32,
        }
    }

    fn physical_block_size(&self) -> u32 {
        match self {
            Self::BlockDevice { geometry, .. } => geometry.physical_block_size.max(512),
            Self::ImageFile { .. } => 4096,
        }
    }

    fn read_only(&self) -> bool {
        match self {
            Self::BlockDevice { read_only, .. } | Self::ImageFile { read_only, .. } => *read_only,
        }
    }

    fn is_block_device(&self) -> bool {
        matches!(self, Self::BlockDevice { .. })
    }

    fn load_table(&mut self) -> io::Result<LoadedPartitionTable> {
        match self {
            Self::BlockDevice { fd, geometry, .. } => {
                let val = call_one(abi::Call::Ioctl {
                    fd: (*fd).into(),
                    request: cowfs_ioctl::BLK_GET_PARTITIONS,
                    arg: Value::Null,
                })?;
                let resp: BlkPartitionsResp = serde_json::from_value(val)
                    .map_err(|e| io::Error::other(format!("invalid partitions response: {e}")))?;
                let disk_guid = resp
                    .disk_guid
                    .as_deref()
                    .and_then(|s| GptGuid::parse(s).ok());
                let mut partitions = Vec::with_capacity(resp.partitions.len());
                for p in resp.partitions {
                    let type_guid = GptGuid::parse(&p.type_guid)
                        .map_err(|_| io::Error::other("invalid partition type GUID"))?;
                    let unique_guid = GptGuid::parse(&p.unique_guid)
                        .map_err(|_| io::Error::other("invalid partition unique GUID"))?;
                    partitions.push(EditablePartition {
                        number: p.number,
                        type_guid,
                        unique_guid,
                        first_lba: p.first_lba,
                        last_lba: p.last_lba,
                        attributes: p.attributes,
                        name: p.name,
                        read_only: p.read_only,
                        busy: p.busy,
                    });
                }
                partitions.sort_by_key(|p| p.number);
                let total_lbas = geometry.size_bytes / GPT_SECTOR_SIZE;
                let default_last = total_lbas.saturating_sub(34);
                Ok(LoadedPartitionTable {
                    has_gpt: resp.has_gpt,
                    disk_guid,
                    generation: resp.gpt_generation,
                    first_usable_lba: if resp.first_usable_lba >= GPT_FIRST_USABLE_LBA {
                        resp.first_usable_lba
                    } else {
                        GPT_FIRST_USABLE_LBA
                    },
                    last_usable_lba: if resp.last_usable_lba >= GPT_FIRST_USABLE_LBA {
                        resp.last_usable_lba
                    } else {
                        default_last
                    },
                    partitions,
                })
            }
            Self::ImageFile {
                file,
                size_bytes,
                generation,
                ..
            } => {
                file.seek(SeekFrom::Start(0))?;
                let aligned_size = (*size_bytes / GPT_SECTOR_SIZE) * GPT_SECTOR_SIZE;
                let total_lbas = aligned_size / GPT_SECTOR_SIZE;
                let default_last = total_lbas.saturating_sub(34);
                match GptDisk::diagnose(&mut *file) {
                    GptDiagnostic::Clean(gpt) => {
                        let partitions = gpt
                            .partitions()
                            .iter()
                            .map(|p| EditablePartition {
                                number: p.index + 1,
                                type_guid: p.type_guid,
                                unique_guid: p.unique_guid,
                                first_lba: p.first_lba,
                                last_lba: p.last_lba,
                                attributes: p.attributes,
                                name: p.name.clone(),
                                read_only: p.is_read_only(),
                                busy: false,
                            })
                            .collect();
                        Ok(LoadedPartitionTable {
                            has_gpt: true,
                            disk_guid: Some(gpt.disk_guid()),
                            generation: *generation,
                            first_usable_lba: gpt.first_usable_lba(),
                            last_usable_lba: gpt.last_usable_lba(),
                            partitions,
                        })
                    }
                    GptDiagnostic::NoGpt => Ok(LoadedPartitionTable {
                        has_gpt: false,
                        disk_guid: None,
                        generation: *generation,
                        first_usable_lba: GPT_FIRST_USABLE_LBA,
                        last_usable_lba: default_last,
                        partitions: Vec::new(),
                    }),
                    GptDiagnostic::PrimaryCorruptBackupValid(_) => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Primary GPT header is corrupt (Backup GPT is valid); refusing silent overwrite",
                    )),
                    GptDiagnostic::BackupCorruptPrimaryValid(_) => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Backup GPT header is corrupt (Primary GPT is valid); refusing silent overwrite",
                    )),
                    GptDiagnostic::Contradictory { .. } => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Primary and Backup GPT headers disagree; refusing silent overwrite",
                    )),
                    GptDiagnostic::Corrupt(msg) => {
                        Err(io::Error::new(io::ErrorKind::InvalidData, msg))
                    }
                }
            }
        }
    }

    fn commit_table(&mut self, table: &CommitPartitionTable) -> io::Result<u64> {
        match self {
            Self::BlockDevice { fd, .. } => {
                let req = BlkApplyGptReq {
                    expected_generation: table.expected_generation,
                    disk_guid: Some(table.disk_guid.to_uuid_string()),
                    partitions: table
                        .partitions
                        .iter()
                        .map(|p| BlkApplyGptPartition {
                            number: p.number,
                            type_guid: p.type_guid.to_uuid_string(),
                            unique_guid: Some(p.unique_guid.to_uuid_string()),
                            first_lba: p.first_lba,
                            last_lba: p.last_lba,
                            attributes: p.attributes,
                            name: p.name.clone(),
                        })
                        .collect(),
                };
                let arg = serde_json::to_value(&req)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let val = call_one(abi::Call::Ioctl {
                    fd: (*fd).into(),
                    request: cowfs_ioctl::BLK_APPLY_GPT,
                    arg,
                })?;
                let resp: BlkPartitionsResp = serde_json::from_value(val)
                    .map_err(|e| io::Error::other(format!("invalid apply response: {e}")))?;
                Ok(resp.gpt_generation)
            }
            Self::ImageFile {
                file,
                size_bytes,
                read_only,
                generation,
                ..
            } => {
                if *read_only {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "read-only disk image",
                    ));
                }
                let aligned_size = (*size_bytes / GPT_SECTOR_SIZE) * GPT_SECTOR_SIZE;
                let mut disk = GptDisk::create_empty(aligned_size, table.disk_guid)
                    .map_err(|e| io::Error::other(format!("failed to construct GPT: {e:?}")))?;
                for p in &table.partitions {
                    disk.add_partition_at_slot(
                        p.number - 1,
                        p.type_guid,
                        p.unique_guid,
                        p.first_lba,
                        p.last_lba,
                        p.attributes,
                        p.name.clone(),
                    )
                    .map_err(|e| io::Error::other(format!("invalid partition {}: {e:?}", p.number)))?;
                }
                disk.write_to_durable(&mut *file, |f| f.sync_all())
                    .map_err(|e| io::Error::other(format!("GPT write failed: {e:?}")))?;
                *generation = generation.saturating_add(1);
                Ok(*generation)
            }
        }
    }

    fn reread_partitions(&mut self) -> io::Result<()> {
        match self {
            Self::BlockDevice { fd, .. } => {
                let _ = call_one(abi::Call::Ioctl {
                    fd: (*fd).into(),
                    request: cowfs_ioctl::BLKRRPART,
                    arg: Value::Null,
                })?;
                Ok(())
            }
            Self::ImageFile { .. } => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_parsing_and_type_aliases() {
        assert_eq!(parse_size_sectors("+40M", 512).unwrap(), 40 * 2048);
        assert_eq!(parse_size_sectors("1G", 512).unwrap(), 1024 * 2048);
        assert_eq!(parse_size_sectors("+2048s", 512).unwrap(), 2048);
        assert_eq!(parse_partition_type("efi").unwrap(), GPT_TYPE_ESP);
        assert_eq!(parse_partition_type("luks").unwrap(), GPT_TYPE_LUKS);
        assert_eq!(parse_partition_type("linux").unwrap(), GPT_TYPE_LINUX_GENERIC);
        assert_eq!(parse_partition_type("os-esp").unwrap(), GPT_TYPE_OS_ESP);
        assert_eq!(format_human_size(40 * 1024 * 1024), "40M");
        assert_eq!(format_human_size(1536 * 1024 * 1024), "1.5G");
    }

    #[test]
    fn partition_editor_roundtrip_on_image_file() {
        let dir = std::env::temp_dir().join(format!(
            "os-part-editor-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let img = dir.join("disk.img");
        {
            let f = File::create(&img).unwrap();
            f.set_len(64 * 1024 * 1024).unwrap();
        }

        let target = OsPartitionTarget::open_image_file(img.to_str().unwrap(), false).unwrap();
        let mut ed = PartitionEditor::open(Box::new(target)).unwrap();
        assert!(!ed.has_gpt());
        ed.create_gpt(None).unwrap();
        let p1 = ed
            .new_partition(Some(1), None, Some("+20M"), Some("efi"), Some("EFI"))
            .unwrap();
        assert_eq!(p1.first_lba, 2048);
        assert_eq!(p1.type_guid, GPT_TYPE_ESP);
        let p2 = ed
            .new_partition(Some(2), None, None, Some("luks"), Some("cryptroot"))
            .unwrap();
        assert_eq!(p2.type_guid, GPT_TYPE_LUKS);
        assert!(p2.first_lba > p1.last_lba);
        ed.write().unwrap();

        // Reopen and verify persisted GPT matches.
        let target2 = OsPartitionTarget::open_image_file(img.to_str().unwrap(), true).unwrap();
        let ed2 = PartitionEditor::open(Box::new(target2)).unwrap();
        assert!(ed2.has_gpt());
        assert_eq!(ed2.partitions().len(), 2);
        assert_eq!(ed2.partitions()[0].name, "EFI");
        assert_eq!(ed2.partitions()[1].name, "cryptroot");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
