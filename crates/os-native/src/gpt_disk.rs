#![forbid(unsafe_code)]
//! Raw UEFI GPT block image loader, Discoverable Partitions Specification (DPS) Type GUID
//! discovery (`esp|root|usr|var|home|swap|linux-generic`), bounded [`SliceBlockBacking`]
//! partition opening, `systemd-repart` planning & `BlockStore::grow_to` growth, and LUKS2
//! partition crypto-shredding for `os-native` (Phase 5 #136).

use crate::dev_backend::fill_os_random;
use crate::errno::io_err_to_abi;
use abi::Errno;
use abi::fs::Timespec;
use abi::repart::{RepartDefinition, RepartPartitionType};
use os_cowfs::gpt::{
    GPT_ATTR_FACTORY_RESET, GPT_ATTR_READ_ONLY, GPT_SECTOR_SIZE, GptDisk, GptGuid, GptPartition,
    GptPartitionSpec, GptPlanEntry, SliceBlockBacking,
};
use os_cowfs::{
    BlockStore, CowFs, CowFsConfig, CowFsOpenMode, VolumeId, WriterMode, format_block_store,
    open_block_store,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Type alias for a `CowFs` mounted directly over a bounded GPT partition slice.
pub type GptPartitionCowFs =
    CowFs<BlockStore<SliceBlockBacking<File>>, BlockStore<SliceBlockBacking<File>>>;

/// Default 4 KiB filesystem block/sector size for `os-cowfs` `BlockStore` inside GPT partitions.
pub const GPT_COWFS_SECTOR_SIZE: u32 = 4096;

/// Summary of one Discoverable Partitions Specification (DPS) partition found in a verified
/// [`NativeGptImage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDpsPartition {
    pub partition: GptPartition,
    pub partition_type: RepartPartitionType,
    pub dps_name: String,
    pub factory_reset: bool,
    pub read_only: bool,
    pub is_luks2: bool,
}

/// Verified raw GPT block image on the host filesystem, exposing DPS Type GUID discovery,
/// bounded [`SliceBlockBacking`] access, declarative `repart.d` planning/growth, and `CowFs`
/// [`BlockStore::grow_to`] expansion.
#[derive(Clone, Debug)]
pub struct NativeGptImage {
    path: PathBuf,
    read_only: bool,
    disk: GptDisk,
}

fn open_regular_host_file(path: &Path, writable: bool) -> Result<File, abi::Error> {
    let meta = fs::symlink_metadata(path).map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
    if !meta.file_type().is_file() {
        return Err(abi::Error::because(
            Errno::ELOOP,
            format!("GPT disk image '{}' must be a regular file", path.display()),
        ));
    }
    OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| abi::Error::from(io_err_to_abi(&e)))
}

impl NativeGptImage {
    /// Create a fresh empty raw GPT disk image of `disk_size_bytes` (512-byte sector aligned) at
    /// `path`, writing Protective MBR + Primary/Backup GPT headers and calling `sync_all()`.
    pub fn create(
        path: impl AsRef<Path>,
        disk_size_bytes: u64,
        disk_guid: GptGuid,
    ) -> Result<Self, abi::Error> {
        let path = path.as_ref().to_path_buf();
        let disk = GptDisk::create_empty(disk_size_bytes, disk_guid).map_err(abi::Error::from)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        file.set_len(disk_size_bytes)
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        disk.write_to(&mut file).map_err(abi::Error::from)?;
        file.sync_all()
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        Ok(Self {
            path,
            read_only: false,
            disk,
        })
    }

    /// Open and cryptographically/structurally verify an existing raw GPT disk image (Protective
    /// MBR, Primary/Backup GPT header & array IEEE CRC32, LBA bounds, zero overlap).
    pub fn open(path: impl AsRef<Path>, read_only: bool) -> Result<Self, abi::Error> {
        let path = path.as_ref().to_path_buf();
        let mut file = open_regular_host_file(&path, !read_only)?;
        let disk = GptDisk::open(&mut file).map_err(abi::Error::from)?;
        Ok(Self {
            path,
            read_only,
            disk,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn disk(&self) -> &GptDisk {
        &self.disk
    }

    pub fn partitions(&self) -> &[GptPartition] {
        self.disk.partitions()
    }

    pub fn find_by_unique_guid(&self, unique_guid: &GptGuid) -> Option<&GptPartition> {
        self.disk.find_by_unique_guid(unique_guid)
    }

    /// Find all partitions matching a Discoverable Partitions Specification [`RepartPartitionType`]
    /// (`esp|root|usr|var|home|swap|linux-generic`, supporting both x86-64 and arm64 GUIDs).
    pub fn find_dps(&self, partition_type: RepartPartitionType) -> Vec<&GptPartition> {
        self.disk
            .partitions()
            .iter()
            .filter(|p| {
                p.type_guid
                    .dps_name()
                    .and_then(RepartPartitionType::parse)
                    == Some(partition_type)
            })
            .collect()
    }

    /// Discover all DPS-typed partitions in this verified GPT image, probing each partition slice
    /// read-only for a LUKS2 header.
    pub fn discover_dps_partitions(&self) -> Result<Vec<DiscoveredDpsPartition>, abi::Error> {
        let mut discovered = Vec::new();
        for part in self.disk.partitions() {
            let Some(dps_name) = part.type_guid.dps_name() else {
                continue;
            };
            let Some(partition_type) = RepartPartitionType::parse(dps_name) else {
                continue;
            };
            let is_luks2 = match self.open_partition_slice(&part.unique_guid, true) {
                Ok(mut slice) => os_luks2::is_luks2(&mut slice).unwrap_or(false),
                Err(_) => false,
            };
            discovered.push(DiscoveredDpsPartition {
                partition: part.clone(),
                partition_type,
                dps_name: dps_name.to_string(),
                factory_reset: part.is_factory_reset(),
                read_only: part.is_read_only(),
                is_luks2,
            });
        }
        Ok(discovered)
    }

    /// Open a strictly bounded [`SliceBlockBacking`] covering only the LBA range of `unique_guid`.
    pub fn open_partition_slice(
        &self,
        unique_guid: &GptGuid,
        read_only: bool,
    ) -> Result<SliceBlockBacking<File>, abi::Error> {
        if !read_only && self.read_only {
            return Err(abi::Error::new(Errno::EROFS));
        }
        let part = self
            .disk
            .find_by_unique_guid(unique_guid)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;
        let effective_ro = read_only || self.read_only || part.is_read_only();
        let file = open_regular_host_file(&self.path, !effective_ro)?;
        SliceBlockBacking::from_partition(file, part, GPT_COWFS_SECTOR_SIZE, effective_ro)
            .map_err(abi::Error::from)
    }

    /// Apply declarative [`RepartDefinition`] entries (optionally growing the image file first),
    /// rejecting unsupported `Encrypt=tpm2` with `Errno::EOPNOTSUPP`, and atomically persisting
    /// Primary + Backup GPT tables with `sync_all()`.
    pub fn apply_repart_definitions(
        &mut self,
        defs: &[RepartDefinition],
        new_disk_size_bytes: Option<u64>,
    ) -> Result<Vec<GptPlanEntry>, abi::Error> {
        if self.read_only {
            return Err(abi::Error::new(Errno::EROFS));
        }
        for def in defs {
            def.validate()
                .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
            def.ensure_supported()?;
        }

        let mut working = self.disk.clone();
        if let Some(target_bytes) = new_disk_size_bytes {
            if target_bytes < working.disk_size_bytes() {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "cannot shrink GPT disk image",
                ));
            }
            if target_bytes > working.disk_size_bytes() {
                working.grow_disk(target_bytes).map_err(abi::Error::from)?;
            }
        }

        let mut specs = Vec::with_capacity(defs.len());
        for def in defs {
            let type_guid = GptGuid::for_dps_name(def.partition_type.as_str())
                .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
            let unique_guid = match def.uuid.as_deref() {
                Some(u) => Some(GptGuid::parse(u).map_err(abi::Error::from)?),
                None => None,
            };
            let mut attrs = 0u64;
            if def.factory_reset {
                attrs |= GPT_ATTR_FACTORY_RESET;
            }
            if matches!(
                def.partition_type,
                RepartPartitionType::Root | RepartPartitionType::Usr
            ) {
                attrs |= GPT_ATTR_READ_ONLY;
            }
            let name = def
                .label
                .clone()
                .unwrap_or_else(|| def.partition_type.as_str().to_string());
            specs.push(GptPartitionSpec {
                type_guid,
                unique_guid,
                name,
                size_min_bytes: def.size_min_bytes,
                size_max_bytes: def.size_max_bytes,
                weight: def.weight,
                padding_min_bytes: def.padding_min_bytes,
                grow_filesystem: def.grow_file_system,
                attributes: attrs,
            });
        }

        let plan = working
            .plan_and_apply_partitions(&specs)
            .map_err(abi::Error::from)?;

        let mut file = open_regular_host_file(&self.path, true)?;
        if working.disk_size_bytes() > self.disk.disk_size_bytes() {
            file.set_len(working.disk_size_bytes())
                .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        }
        working.write_to(&mut file).map_err(abi::Error::from)?;
        file.sync_all()
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        self.disk = working;
        Ok(plan)
    }

    /// Format a GPT partition slice as an `os-cowfs` `BlockStore`, stamping its DPS role and
    /// `trusted.repart.{type,uuid,factory_reset,size_bytes}` xattrs on `ROOT_INO`.
    #[allow(clippy::too_many_arguments)]
    pub async fn format_partition_cowfs(
        &self,
        unique_guid: &GptGuid,
        volume_id: &str,
        label: Option<&str>,
        repart_type: RepartPartitionType,
        factory_reset: bool,
        now: Timespec,
        clock: Rc<dyn Fn() -> Timespec>,
    ) -> Result<Rc<GptPartitionCowFs>, abi::Error> {
        if self.read_only {
            return Err(abi::Error::new(Errno::EROFS));
        }
        let part = self
            .disk
            .find_by_unique_guid(unique_guid)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;
        let slice = Rc::new(self.open_partition_slice(unique_guid, false)?);
        let vol_id = VolumeId(volume_id.to_string());
        let store = Rc::new(
            format_block_store(slice, vol_id.clone())
                .await
                .map_err(abi::Error::from)?,
        );
        CowFs::format_volume_with_role(
            &*store,
            &*store,
            vol_id.clone(),
            0,
            0,
            0o755,
            now,
            label,
            repart_type.volume_role().map(|r| r.as_str()),
        )
        .await
        .map_err(abi::Error::from)?;

        let cfg = CowFsConfig::local_native(clock);
        let fs = Rc::new(
            CowFs::open(
                Rc::clone(&store),
                Rc::clone(&store),
                vol_id,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg,
            )
            .await
            .map_err(abi::Error::from)?,
        );
        fs.set_repart_type(repart_type.as_str())
            .await
            .map_err(abi::Error::from)?;
        fs.set_repart_uuid(&part.unique_guid.to_uuid_string())
            .await
            .map_err(abi::Error::from)?;
        fs.set_repart_factory_reset(factory_reset)
            .await
            .map_err(abi::Error::from)?;
        fs.set_repart_size_bytes(store.total_bytes())
            .await
            .map_err(abi::Error::from)?;
        fs.commit_tx_group().await.map_err(abi::Error::from)?;
        Ok(fs)
    }

    /// Open an existing `os-cowfs` `BlockStore` inside a GPT partition slice.
    pub async fn open_partition_cowfs(
        &self,
        unique_guid: &GptGuid,
        read_only: bool,
        clock: Rc<dyn Fn() -> Timespec>,
    ) -> Result<Rc<GptPartitionCowFs>, abi::Error> {
        let slice = Rc::new(self.open_partition_slice(unique_guid, read_only)?);
        let store = Rc::new(open_block_store(slice).await.map_err(abi::Error::from)?);
        let vol_id = store.volume_id();
        let mode = if read_only || self.read_only {
            CowFsOpenMode::ReadOnly
        } else {
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
        };
        let cfg = CowFsConfig::local_native(clock);
        let fs = CowFs::open(Rc::clone(&store), store, vol_id, mode, cfg)
            .await
            .map_err(abi::Error::from)?;
        Ok(Rc::new(fs))
    }

    /// Grow the underlying raw GPT disk image to `new_disk_size_bytes`, relocate Backup GPT,
    /// extend partition `unique_guid` (to `new_last_lba` or `last_usable_lba`), invoke
    /// [`BlockStore::grow_to`] on the partition's `os-cowfs` `BlockStore`, and update
    /// `trusted.repart.size_bytes` on `ROOT_INO`.
    ///
    /// Returns `(old_store_bytes, new_store_bytes)`.
    pub async fn grow_disk_and_partition_cowfs(
        &mut self,
        new_disk_size_bytes: u64,
        unique_guid: &GptGuid,
        new_last_lba: Option<u64>,
        clock: Rc<dyn Fn() -> Timespec>,
    ) -> Result<(u64, u64), abi::Error> {
        if self.read_only {
            return Err(abi::Error::new(Errno::EROFS));
        }
        let mut working = self.disk.clone();
        if new_disk_size_bytes < working.disk_size_bytes()
            || !new_disk_size_bytes.is_multiple_of(GPT_SECTOR_SIZE)
        {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "new_disk_size_bytes must be >= current disk size and 512-byte aligned",
            ));
        }
        if new_disk_size_bytes > working.disk_size_bytes() {
            working
                .grow_disk(new_disk_size_bytes)
                .map_err(abi::Error::from)?;
        }
        let cur_first = working
            .find_by_unique_guid(unique_guid)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?
            .first_lba;
        let raw_last = new_last_lba.unwrap_or_else(|| working.last_usable_lba());
        let lba_len = raw_last.saturating_sub(cur_first).saturating_add(1);
        let aligned_lba_len = lba_len - (lba_len % 8);
        if aligned_lba_len == 0 {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        let target_last_lba = cur_first + aligned_lba_len - 1;
        working
            .extend_partition(unique_guid, target_last_lba)
            .map_err(abi::Error::from)?;

        let mut file = open_regular_host_file(&self.path, true)?;
        if working.disk_size_bytes() > self.disk.disk_size_bytes() {
            file.set_len(working.disk_size_bytes())
                .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        }
        working.write_to(&mut file).map_err(abi::Error::from)?;
        file.sync_all()
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        self.disk = working;

        let grown_part = self
            .disk
            .find_by_unique_guid(unique_guid)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;
        let slice = Rc::new(self.open_partition_slice(unique_guid, false)?);
        let store = Rc::new(open_block_store(slice).await.map_err(abi::Error::from)?);
        let old_bytes = store.total_bytes();
        let new_bytes = store
            .grow_to(grown_part.byte_len())
            .await
            .map_err(abi::Error::from)?;

        let vol_id = store.volume_id();
        let cfg = CowFsConfig::local_native(clock);
        let fs = CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            vol_id,
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            cfg,
        )
        .await
        .map_err(abi::Error::from)?;
        fs.set_repart_size_bytes(new_bytes)
            .await
            .map_err(abi::Error::from)?;
        fs.close_clean().await.map_err(abi::Error::from)?;
        Ok((old_bytes, new_bytes))
    }

    /// Cryptographically shred a LUKS2-encrypted GPT partition (strictly bounded within the
    /// partition's LBA slice) by overwriting primary header + secondary header + keyslot areas
    /// with OS CSPRNG bytes and syncing to disk.
    pub fn crypto_shred_luks2_partition(
        &self,
        unique_guid: &GptGuid,
    ) -> Result<u64, abi::Error> {
        if self.read_only {
            return Err(abi::Error::new(Errno::EROFS));
        }
        let mut slice = self.open_partition_slice(unique_guid, false)?;
        let part_len = slice.len();
        let detected_offset = os_luks2::inspect_from_reader(&mut slice)
            .ok()
            .map(|info| info.data_offset);
        let wipe_len = match detected_offset {
            Some(off) if off > 0 => off.min(part_len),
            _ => (2 * 1024 * 1024u64).min(part_len),
        };
        slice
            .seek(SeekFrom::Start(0))
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        let mut buf = vec![0u8; 65_536];
        let mut written = 0u64;
        while written < wipe_len {
            let take = ((wipe_len - written) as usize).min(buf.len());
            fill_os_random(&mut buf[..take]).map_err(abi::Error::from)?;
            slice
                .write_all(&buf[..take])
                .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
            written += take as u64;
        }
        let inner = slice.into_inner();
        inner
            .sync_all()
            .map_err(|e| abi::Error::from(io_err_to_abi(&e)))?;
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fs::{OpenOptions as VfsOpenOptions, WriteAt};
    use abi::repart::parse_repart_conf;
    use os_cowfs::gpt::{GptPlanAction, GPT_TYPE_ESP, GPT_TYPE_VAR};
    use vfs::{Cred, Filesystem};

    fn temp_img_path(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "os-native-gpt-{tag}-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("disk.raw");
        (dir, path)
    }

    #[tokio::test]
    async fn gpt_dps_discovery_cowfs_format_and_online_grow_roundtrip() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let (dir, img_path) = temp_img_path("dps-grow");
                let disk_guid = GptGuid::parse("11111111-2222-4333-8444-555555555555").unwrap();
                let mut img = NativeGptImage::create(&img_path, 16 * 1024 * 1024, disk_guid)
                    .expect("create empty GPT image");

                let esp_def = parse_repart_conf(
                    Some("10-esp.conf"),
                    "[Partition]\nType=esp\nLabel=OS-ESP\nSizeMinBytes=4M\nSizeMaxBytes=4M\nWeight=0\n",
                )
                .unwrap();
                let var_def = parse_repart_conf(
                    Some("20-var.conf"),
                    "[Partition]\nType=var\nLabel=OS-VAR\nSizeMinBytes=4M\nWeight=1000\nFactoryReset=yes\n",
                )
                .unwrap();
                let plan = img
                    .apply_repart_definitions(&[esp_def.clone(), var_def.clone()], None)
                    .expect("apply repart definitions");
                assert_eq!(plan.len(), 2);
                assert_eq!(plan[0].action, GptPlanAction::Create);
                assert_eq!(plan[1].action, GptPlanAction::Create);
                assert_eq!(plan[0].partition.type_guid, GPT_TYPE_ESP);
                assert_eq!(plan[1].partition.type_guid, GPT_TYPE_VAR);
                assert!(plan[1].partition.is_factory_reset());

                // Reopen from disk and verify DPS Type GUID discovery.
                let mut reopened =
                    NativeGptImage::open(&img_path, false).expect("reopen verified GPT image");
                let dps = reopened.discover_dps_partitions().unwrap();
                assert_eq!(dps.len(), 2);
                assert_eq!(dps[0].partition_type, RepartPartitionType::Esp);
                assert_eq!(dps[1].partition_type, RepartPartitionType::Var);
                assert!(dps[1].factory_reset);
                assert!(!dps[1].is_luks2);
                assert_eq!(reopened.find_dps(RepartPartitionType::Var).len(), 1);
                assert_eq!(reopened.find_dps(RepartPartitionType::Home).len(), 0);

                // Applying the exact same definitions again MUST be idempotent.
                let second_plan = reopened
                    .apply_repart_definitions(&[esp_def, var_def], None)
                    .unwrap();
                assert!(second_plan.iter().all(|e| e.action == GptPlanAction::Unchanged));

                // Reject Encrypt=tpm2 with explicit EOPNOTSUPP diagnostic.
                let tpm_def = parse_repart_conf(
                    Some("30-tpm.conf"),
                    "[Partition]\nType=home\nEncrypt=tpm2\nSizeMinBytes=4M\n",
                )
                .unwrap();
                let err = reopened
                    .apply_repart_definitions(&[tpm_def], None)
                    .unwrap_err();
                assert_eq!(err.errno, Errno::EOPNOTSUPP);

                // Format DPS var partition as CowFs, write payload, then grow disk + partition + BlockStore!
                let var_guid = dps[1].partition.unique_guid;
                let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                    sec: 1_735_020_000,
                    nsec: 0,
                });
                let var_fs = reopened
                    .format_partition_cowfs(
                        &var_guid,
                        "gpt-var-vol",
                        Some("OS-VAR"),
                        RepartPartitionType::Var,
                        true,
                        (clk)(),
                        Rc::clone(&clk),
                    )
                    .await
                    .expect("format GPT var partition as CowFs");
                assert_eq!(var_fs.repart_type().await.unwrap().as_deref(), Some("var"));
                assert_eq!(var_fs.repart_factory_reset().await.unwrap(), Some(true));
                let initial_size = var_fs.repart_size_bytes().await.unwrap().unwrap();

                let rcred = Cred::root();
                let mut opts = VfsOpenOptions::new();
                opts.write(true).create(true);
                let (_ent, open) = var_fs
                    .create(&rcred, &var_fs.root(), "marker.txt", 0o644, &opts)
                    .await
                    .unwrap();
                var_fs
                    .write_at(&open, b"survives-gpt-grow", WriteAt::Offset(0))
                    .await
                    .unwrap();
                var_fs.release(&open).await.unwrap();
                var_fs.close_clean().await.unwrap();
                drop(var_fs);

                // Grow raw GPT image from 16 MiB -> 24 MiB and extend var partition + BlockStore.
                let (old_bytes, new_bytes) = reopened
                    .grow_disk_and_partition_cowfs(24 * 1024 * 1024, &var_guid, None, Rc::clone(&clk))
                    .await
                    .expect("grow GPT disk and var CowFs BlockStore");
                assert_eq!(old_bytes, initial_size);
                assert!(new_bytes > old_bytes + 4 * 1024 * 1024);

                // Reopen read-only, verify Primary/Backup GPT CRCs, marker.txt intact, and updated xattr!
                let ro_img = NativeGptImage::open(&img_path, true).expect("reopen grown GPT RO");
                assert_eq!(ro_img.disk().disk_size_bytes(), 24 * 1024 * 1024);
                let ro_var = ro_img
                    .open_partition_cowfs(&var_guid, true, Rc::clone(&clk))
                    .await
                    .expect("open grown var CowFs RO");
                assert_eq!(ro_var.repart_size_bytes().await.unwrap(), Some(new_bytes));
                assert_eq!(ro_var.repart_factory_reset().await.unwrap(), Some(true));
                let ent = ro_var
                    .lookup(&rcred, &ro_var.root(), "marker.txt")
                    .await
                    .unwrap();
                let mut ro_opts = VfsOpenOptions::new();
                ro_opts.read(true);
                let open = ro_var.open(&rcred, &ent.handle, &ro_opts).await.unwrap();
                let mut buf = [0u8; 32];
                let n = ro_var.read_at(&open, &mut buf, 0).await.unwrap();
                assert_eq!(&buf[..n], b"survives-gpt-grow");
                ro_var.release(&open).await.unwrap();
                ro_var.close_clean().await.unwrap();

                let _ = fs::remove_dir_all(&dir);
            })
            .await;
    }

    #[test]
    fn gpt_luks2_partition_crypto_shred_preserves_other_partitions() {
        let (dir, img_path) = temp_img_path("luks-gpt");
        let disk_guid = GptGuid::parse("22222222-3333-4444-8555-666666666666").unwrap();
        let mut img = NativeGptImage::create(&img_path, 16 * 1024 * 1024, disk_guid).unwrap();
        let esp_def = parse_repart_conf(
            Some("10-esp.conf"),
            "[Partition]\nType=esp\nLabel=ESP\nSizeMinBytes=4M\nSizeMaxBytes=4M\nWeight=0\n",
        )
        .unwrap();
        let var_def = parse_repart_conf(
            Some("20-var.conf"),
            "[Partition]\nType=var\nLabel=VAR\nSizeMinBytes=4M\nWeight=1000\nFactoryReset=yes\n",
        )
        .unwrap();
        let plan = img
            .apply_repart_definitions(&[esp_def, var_def], None)
            .unwrap();
        let esp_guid = plan[0].partition.unique_guid;
        let var_guid = plan[1].partition.unique_guid;

        // Write sentinel bytes to ESP partition.
        {
            let mut esp_slice = img.open_partition_slice(&esp_guid, false).unwrap();
            esp_slice.write_all(b"ESP-INTACT-SENTINEL").unwrap();
        }
        // Format VAR partition with LUKS2.
        {
            let mut var_slice = img.open_partition_slice(&var_guid, false).unwrap();
            let params = os_luks2::FormatOptions {
                label: "os-var".into(),
                uuid: Some(var_guid.to_uuid_string()),
                sector_size: 512,
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1_000,
                },
                digest_iterations: 1_000,
                hdr_size: Some(16_384),
                keyslots_size: Some(524_288),
                data_offset: Some(1024 * 1024),
                ..os_luks2::FormatOptions::default()
            };
            os_luks2::format_to_writer(&mut var_slice, b"var-passphrase", &params).unwrap();
        }
        let dps_before = img.discover_dps_partitions().unwrap();
        assert!(dps_before[1].is_luks2);

        // Crypto-shred ONLY the LUKS2 VAR partition.
        let wiped = img.crypto_shred_luks2_partition(&var_guid).unwrap();
        assert_eq!(wiped, 1024 * 1024);

        let dps_after = img.discover_dps_partitions().unwrap();
        assert!(!dps_after[1].is_luks2, "shredded VAR must no longer be valid LUKS2");

        // Verify ESP partition was untouched and GPT headers remain valid!
        let reopened = NativeGptImage::open(&img_path, true).unwrap();
        let mut esp_ro = reopened.open_partition_slice(&esp_guid, true).unwrap();
        let mut buf = [0u8; 19];
        std::io::Read::read_exact(&mut esp_ro, &mut buf).unwrap();
        assert_eq!(&buf, b"ESP-INTACT-SENTINEL");

        let _ = fs::remove_dir_all(&dir);
    }
}
