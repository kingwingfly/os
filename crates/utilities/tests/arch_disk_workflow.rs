//! End-to-End Arch Linux-ergonomic storage workflow integration test:
//!
//! Raw virtual disk `/dev/vd0` -> `fdisk` GPT ESP (`/dev/vd0p1`) + LUKS root (`/dev/vd0p2`) ->
//! `lsblk -f` & `-J` -> `mkfs.fat -F 32 -n EFI /dev/vd0p1` -> `cryptsetup luksFormat` &
//! `open /dev/vd0p2 cryptroot` (real `os-luks2` + `DmCryptRegistry` + active lease EBUSY guard) ->
//! `mkfs.cowfs` on `/dev/mapper/cryptroot` -> `btrfs subvolume create @`, `@home`, `@var`,
//! `set-default @`, `snapshot -r`, simultaneous subvol mounts + persistence across reopen ->
//! `genfstab -U` & `genfstab -U --crypttab` validated with `parse_fstab` & `parse_crypttab_strict`,
//! PLUS deterministic `cfdisk` TUI `TestBackend` rendering & live GPT commit on `/dev/vd1`!

use abi::Errno;
use abi::boot::{CryptMappingStatus, parse_crypttab_strict, parse_fstab};
use abi::contract::cowfs_ioctl;
use abi::volume::{
    BlkApplyGptPartition, BlkApplyGptReq, BlkGeometryResp, BlkPartitionsResp, BlkProbeResp,
    CowfsInfoResp, CowfsSubvolReq, CowfsSubvolResp,
};
use cowfs::gpt::{GPT_FIRST_USABLE_LBA, GPT_SECTOR_SIZE, GPT_TYPE_ESP, GPT_TYPE_LUKS, GptGuid};
use cowfs::{
    CowFs, CowFsClock, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice, DmCryptBlockBacking,
    MemRawBlockDevice, PartitionableBlockDevice, cowfs_ioctl_mounted, format_block_store,
    open_block_store, probe_dm_device,
};
use cowtree::{VolumeId, WriterMode};
use futures::executor::block_on;
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{FormatOptions, format_to_writer, open_from_reader};
use os_utilities::btrfs::{self, BtrfsBackend};
use os_utilities::cfdisk::{CfdiskApp, KeyEvent, drive_keys};
use os_utilities::fdisk;
use os_utilities::genfstab::{self, GenfstabProbe};
use os_utilities::lsblk::{self, LsblkBackend};
use os_utilities::mkfs_fat::{self, FatTarget};
use os_utilities::partition_editor::{
    CommitPartitionTable, EditablePartition, LoadedPartitionTable, PartitionEditor, PartitionTarget,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::Arc;
use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry, DmNodeManager};
use vfs::memfs::MemFs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::vblk::{VblkDeviceBackend, VblkNodeSync, VblkRegistry};
use vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags,
    OpenOptions, StartAnchor, Timespec, Vfs, WriteAt, format_mountinfo,
};

const PID: u32 = 1;

fn fixed_clock() -> CowFsClock {
    Rc::new(|| Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    })
}

/// Real in-process VFS + DevTmpFs + SysFs + VblkRegistry + DmCryptRegistry harness.
struct ArchDiskHarness {
    vfs: Rc<Vfs>,
    vblk: Rc<VblkRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
    dev_fs: Rc<DevTmpFs<DmCryptDeviceBackend<VblkDeviceBackend<DefaultDeviceBackend>>>>,
    clock: CowFsClock,
}

impl ArchDiskHarness {
    fn boot() -> Self {
        let clock = fixed_clock();
        let vblk = Rc::new(VblkRegistry::new());
        let dm_reg = DmCryptRegistry::new_shared();

        let dev_backend = DmCryptDeviceBackend::new(
            Arc::clone(&dm_reg),
            VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk)),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:arch".into()),
            2,
            Box::new(|| (1_700_000_000, 0)),
            dev_backend,
        ));
        dev_fs.register_dm_devices().unwrap();
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn VblkNodeSync>);

        let sys_provider = RegistrySysFsProvider::new()
            .with_vblk(Rc::clone(&vblk))
            .with_dm(Arc::clone(&dm_reg));
        let sys_fs = Rc::new(new_sysfs(
            FsId("sysfs:arch".into()),
            Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            },
            sys_provider,
        ));

        let root_mem = Rc::new(MemFs::new(
            FsId("tmpfs:root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::new(|| {
            (1_700_000_000, 0)
        })));
        let vfs = Rc::new(
            block_on(Vfs::boot(
                "arch-e2e",
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                "tmpfs",
                factory,
            ))
            .unwrap(),
        );

        let root_cred = Cred::root();
        block_on(async {
            for dir in ["/dev", "/sys", "/mnt", "/etc"] {
                vfs.mkdirat(PID, StartAnchor::Root, dir, 0o755)
                    .await
                    .unwrap();
            }
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(
                    Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                    FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(
                    sys_fs as Rc<dyn Filesystem>,
                    FsType::SysFs,
                )),
                None,
                "sysfs",
                "/sys",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
        });

        Self {
            vfs,
            vblk,
            dm_reg,
            dev_fs,
            clock,
        }
    }

    fn attach_raw_disk(&self, name: &str, size_bytes: u64) {
        let mem = Rc::new(MemRawBlockDevice::new(format!("raw-{name}"), size_bytes, false).unwrap());
        let disk = Rc::new(
            PartitionableBlockDevice::new(mem, Rc::clone(&self.vblk), name, Rc::clone(&self.clock))
                .unwrap(),
        );
        let assigned = self.vblk.attach(disk);
        assert_eq!(assigned, name);
        let rdev = self.vblk.registered_rdev(name).unwrap();
        self.dev_fs.ensure_vblk_node(name, &rdev, 0o660).unwrap();
    }

    fn render_mountinfo(&self) -> String {
        let cred = Cred::root();
        let ns = self.vfs.system_namespace();
        let root = ns.borrow().root_anchor();
        block_on(format_mountinfo(&cred, &ns, &root, true))
    }

    fn vblk_ioctl(&self, path: &str, request: u32, payload: &[u8]) -> Result<Vec<u8>, Errno> {
        block_on(async {
            let fd = self
                .vfs
                .openat(PID, StartAnchor::Root, path, abi::O_RDWR, 0)
                .await?;
            let res = self
                .vblk
                .ioctl_fd(&self.vfs, PID, fd, request, payload)
                .await;
            let _ = self.vfs.close(PID, fd).await;
            res
        })
    }

    fn probe_any_device(&self, dev_path: &str) -> Option<BlkProbeResp> {
        if let Some(dm_name) = dev_path.strip_prefix("/dev/mapper/") {
            let dm_dev = self.dm_reg.get_device(dm_name)?;
            return block_on(probe_dm_device(dm_dev, dm_name, Rc::clone(&self.clock))).ok();
        }
        let raw = self
            .vblk_ioctl(dev_path, cowfs_ioctl::BLK_PROBE, b"")
            .ok()?;
        serde_json::from_slice(&raw).ok()
    }
}

/// Bridges `PartitionTarget` directly to `VblkRegistry::ioctl_fd` on live `/dev/vdN`.
struct VfsPartitionTarget {
    vfs: Rc<Vfs>,
    vblk: Rc<VblkRegistry>,
    path: String,
    geom: BlkGeometryResp,
}

impl VfsPartitionTarget {
    fn open(h: &ArchDiskHarness, path: &str) -> io::Result<Self> {
        let raw = h
            .vblk_ioctl(path, cowfs_ioctl::BLK_GET_GEOMETRY, b"")
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let geom: BlkGeometryResp =
            serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self {
            vfs: Rc::clone(&h.vfs),
            vblk: Rc::clone(&h.vblk),
            path: path.to_string(),
            geom,
        })
    }

    fn call_ioctl(&self, request: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
        block_on(async {
            let fd = self
                .vfs
                .openat(PID, StartAnchor::Root, &self.path, abi::O_RDWR, 0)
                .await?;
            let res = self
                .vblk
                .ioctl_fd(&self.vfs, PID, fd, request, payload)
                .await;
            let _ = self.vfs.close(PID, fd).await;
            res
        })
        .map_err(|e| io::Error::other(format!("{e:?}")))
    }
}

impl PartitionTarget for VfsPartitionTarget {
    fn device_label(&self) -> String {
        self.path.clone()
    }
    fn disk_size_bytes(&self) -> u64 {
        self.geom.size_bytes
    }
    fn logical_block_size(&self) -> u32 {
        self.geom.logical_block_size
    }
    fn physical_block_size(&self) -> u32 {
        self.geom.physical_block_size
    }
    fn read_only(&self) -> bool {
        self.geom.read_only
    }
    fn is_block_device(&self) -> bool {
        true
    }
    fn load_table(&mut self) -> io::Result<LoadedPartitionTable> {
        let raw = self.call_ioctl(cowfs_ioctl::BLK_GET_PARTITIONS, b"")?;
        let resp: BlkPartitionsResp =
            serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))?;
        let disk_guid = resp
            .disk_guid
            .as_deref()
            .and_then(|s| GptGuid::parse(s).ok());
        let mut partitions = Vec::new();
        for p in resp.partitions {
            partitions.push(EditablePartition {
                number: p.number,
                type_guid: GptGuid::parse(&p.type_guid).map_err(|_| io::Error::other("guid"))?,
                unique_guid: GptGuid::parse(&p.unique_guid).map_err(|_| io::Error::other("guid"))?,
                first_lba: p.first_lba,
                last_lba: p.last_lba,
                attributes: p.attributes,
                name: p.name,
                read_only: p.read_only,
                busy: p.busy,
            });
        }
        let default_last = (self.geom.size_bytes / GPT_SECTOR_SIZE).saturating_sub(34);
        Ok(LoadedPartitionTable {
            has_gpt: resp.has_gpt,
            disk_guid,
            generation: resp.gpt_generation,
            first_usable_lba: resp.first_usable_lba.max(GPT_FIRST_USABLE_LBA),
            last_usable_lba: if resp.last_usable_lba >= GPT_FIRST_USABLE_LBA {
                resp.last_usable_lba
            } else {
                default_last
            },
            partitions,
        })
    }
    fn commit_table(&mut self, table: &CommitPartitionTable) -> io::Result<u64> {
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
        let payload = serde_json::to_vec(&req).map_err(|e| io::Error::other(e.to_string()))?;
        let raw = self.call_ioctl(cowfs_ioctl::BLK_APPLY_GPT, &payload)?;
        let resp: BlkPartitionsResp =
            serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(resp.gpt_generation)
    }
    fn reread_partitions(&mut self) -> io::Result<()> {
        let _ = self.call_ioctl(cowfs_ioctl::BLKRRPART, b"")?;
        Ok(())
    }
}

/// Bridges `LsblkBackend` + `GenfstabProbe` directly onto live VFS `/sys/block`, mountinfo, and
/// `BLK_PROBE` / `DmCryptRegistry`!
struct VfsSysBackend<'a> {
    h: &'a ArchDiskHarness,
}

impl LsblkBackend for VfsSysBackend<'_> {
    fn list_dir(&self, path: &str) -> io::Result<Vec<String>> {
        block_on(async {
            let entries = self
                .h
                .vfs
                .readdir(PID, StartAnchor::Root, path)
                .await
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            let mut names: Vec<String> = entries
                .into_iter()
                .map(|e| e.name)
                .filter(|n| n != "." && n != "..")
                .collect();
            names.sort();
            Ok(names)
        })
    }

    fn read_text(&self, path: &str) -> io::Result<String> {
        block_on(async {
            let fd = self
                .h
                .vfs
                .openat(PID, StartAnchor::Root, path, abi::O_RDONLY, 0)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("{e:?}")))?;
            let mut buf = vec![0u8; 4096];
            let n = self
                .h
                .vfs
                .read(PID, fd, &mut buf)
                .await
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            let _ = self.h.vfs.close(PID, fd).await;
            String::from_utf8(buf[..n].to_vec()).map_err(|e| io::Error::other(e.to_string()))
        })
    }

    fn read_mountinfo(&self) -> io::Result<String> {
        Ok(self.h.render_mountinfo())
    }

    fn probe_device(&self, dev_path: &str) -> Option<BlkProbeResp> {
        self.h.probe_any_device(dev_path)
    }
}

impl GenfstabProbe for VfsSysBackend<'_> {
    fn probe_block(&self, dev_path: &str) -> Option<BlkProbeResp> {
        self.h.probe_any_device(dev_path)
    }

    fn dm_status(&self, dm_name: &str) -> Option<CryptMappingStatus> {
        self.h.dm_reg.status(dm_name).ok()
    }
}

/// `Read + Write + Seek` + `FatTarget` adapter over a live VFS `/dev/vdNpM` block device!
struct VfsBlockFile<'a> {
    h: &'a ArchDiskHarness,
    path: String,
    fd: vfs::Fd,
    size: u64,
    pos: u64,
}

impl<'a> VfsBlockFile<'a> {
    fn open(h: &'a ArchDiskHarness, path: &str) -> io::Result<Self> {
        let geom_raw = h
            .vblk_ioctl(path, cowfs_ioctl::BLK_GET_GEOMETRY, b"")
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let geom: BlkGeometryResp =
            serde_json::from_slice(&geom_raw).map_err(|e| io::Error::other(e.to_string()))?;
        let fd = block_on(async {
            h.vfs
                .openat(PID, StartAnchor::Root, path, abi::O_RDWR, 0)
                .await
        })
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        Ok(Self {
            h,
            path: path.to_string(),
            fd,
            size: geom.size_bytes,
            pos: 0,
        })
    }
}

impl Drop for VfsBlockFile<'_> {
    fn drop(&mut self) {
        let _ = block_on(self.h.vfs.close(PID, self.fd));
    }
}

impl Read for VfsBlockFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = block_on(self.h.vfs.pread(PID, self.fd, buf, self.pos))
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for VfsBlockFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = block_on(self.h.vfs.pwrite(PID, self.fd, buf, self.pos))
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        block_on(self.h.vfs.fsync(PID, self.fd)).map_err(|e| io::Error::other(format!("{e:?}")))
    }
}

impl Seek for VfsBlockFile<'_> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let next = match style {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.size as i128 + d as i128,
        };
        if next < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

impl FatTarget for VfsBlockFile<'_> {
    fn size_bytes(&self) -> io::Result<u64> {
        Ok(self.size)
    }
    fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        let mut got = 0;
        while got < dst.len() {
            let n = block_on(
                self.h
                    .vfs
                    .pread(PID, self.fd, &mut dst[got..], offset + got as u64),
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            got += n;
        }
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, src: &[u8]) -> io::Result<()> {
        let mut sent = 0;
        while sent < src.len() {
            let n = block_on(
                self.h
                    .vfs
                    .pwrite(PID, self.fd, &src[sent..], offset + sent as u64),
            )
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
            }
            sent += n;
        }
        Ok(())
    }
    fn flush_all(&mut self) -> io::Result<()> {
        self.flush()
    }
    fn post_format_notify(&mut self) {
        let _ = self.h.probe_any_device(&self.path);
    }
}

/// Bridges `BtrfsBackend` directly to mounted `CowFs` via `cowfs_ioctl_mounted`!
struct MountedCowFsBtrfsBackend {
    mount_path: String,
    fs: Rc<CowFs<cowfs::BlockStore<DmCryptBlockBacking>, cowfs::BlockStore<DmCryptBlockBacking>>>,
}

impl BtrfsBackend for MountedCowFsBtrfsBackend {
    fn cowfs_info(&self, path: &str) -> io::Result<CowfsInfoResp> {
        if path != self.mount_path {
            return Err(io::Error::new(io::ErrorKind::NotFound, path));
        }
        let raw = block_on(cowfs_ioctl_mounted(
            &self.fs,
            &Cred::root(),
            cowfs_ioctl::COWFS_IOC_INFO,
            b"",
        ))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))
    }

    fn cowfs_subvol(&self, path: &str, req: &CowfsSubvolReq) -> io::Result<CowfsSubvolResp> {
        if path != self.mount_path {
            return Err(io::Error::new(io::ErrorKind::NotFound, path));
        }
        let payload = serde_json::to_vec(req).map_err(|e| io::Error::other(e.to_string()))?;
        let raw = block_on(cowfs_ioctl_mounted(
            &self.fs,
            &Cred::root(),
            cowfs_ioctl::COWFS_IOC_SUBVOL,
            &payload,
        ))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))
    }
}

fn buffer_to_text(backend: &TestBackend) -> String {
    let buf = backend.buffer();
    let mut lines = Vec::new();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            line.push_str(buf[(x, y)].symbol());
        }
        lines.push(line.trim_end().to_string());
    }
    lines.join("\n")
}

#[test]
fn end_to_end_arch_gpt_luks_cowfs_btrfs_genfstab_and_cfdisk_tui() {
    let h = ArchDiskHarness::boot();
    h.attach_raw_disk("vd0", 128 * 1024 * 1024);

    // -------------------------------------------------------------------------
    // 1. `fdisk` creates GPT ESP (`/dev/vd0p1`, 40M) + LUKS root (`/dev/vd0p2`)
    // -------------------------------------------------------------------------
    let script = "g\nn\n1\n\n+40M\nt\nefi\nc\nEFI\nn\n2\n\n\nt\n2\nluks\nc\n2\ncryptroot\np\nv\nw\n";
    let mut r = Cursor::new(script.as_bytes());
    let mut fdisk_out = Vec::new();
    let (errs, code) = fdisk::run_with_opener(
        &["/dev/vd0".into()],
        &mut r,
        &mut fdisk_out,
        |path, _ro| Ok(Box::new(VfsPartitionTarget::open(&h, path)?)),
    );
    assert_eq!(
        code,
        0,
        "fdisk failed: errs={errs:?} out={}",
        String::from_utf8_lossy(&fdisk_out)
    );
    let fdisk_text = String::from_utf8(fdisk_out).unwrap();
    assert!(fdisk_text.contains("EFI System"));
    assert!(fdisk_text.contains("Linux LUKS"));
    assert!(fdisk_text.contains("The partition table has been altered."));

    // Verify /dev/vd0p1, /dev/vd0p2, /sys/block/vd0/vd0p{1,2} (major 254), and /dev/disk/by-partlabel/*.
    let sys_backend = VfsSysBackend { h: &h };
    assert_eq!(
        sys_backend.read_text("/sys/block/vd0/dev").unwrap().trim(),
        "254:0"
    );
    assert_eq!(
        sys_backend
            .read_text("/sys/block/vd0/vd0p1/dev")
            .unwrap()
            .trim(),
        "254:1"
    );
    assert_eq!(
        sys_backend
            .read_text("/sys/block/vd0/vd0p2/dev")
            .unwrap()
            .trim(),
        "254:2"
    );
    assert!(
        sys_backend
            .list_dir("/dev/disk/by-partlabel")
            .unwrap()
            .contains(&"EFI".to_string())
    );
    assert!(
        sys_backend
            .list_dir("/dev/disk/by-partlabel")
            .unwrap()
            .contains(&"cryptroot".to_string())
    );

    // -------------------------------------------------------------------------
    // 2. `lsblk -f` reports `/dev/vd0` + both GPT partitions
    // -------------------------------------------------------------------------
    let (lsblk_initial, lerrs, lcode) = lsblk::run_with(&["-f".into()], &sys_backend);
    assert_eq!(lcode, 0, "lsblk errs={lerrs:?}");
    assert!(lsblk_initial.contains("vd0"), "lsblk:\n{lsblk_initial}");
    assert!(lsblk_initial.contains("├─vd0p1"), "lsblk:\n{lsblk_initial}");
    assert!(lsblk_initial.contains("└─vd0p2"), "lsblk:\n{lsblk_initial}");

    // -------------------------------------------------------------------------
    // 3. `mkfs.fat -F 32 -n EFI -i 1234ABCD /dev/vd0p1` formats valid FAT32 ESP
    // -------------------------------------------------------------------------
    let (fat_out, fat_errs, fat_code) = mkfs_fat::run_with_target(
        &[
            "-F".into(),
            "32".into(),
            "-n".into(),
            "EFI".into(),
            "-i".into(),
            "1234ABCD".into(),
            "/dev/vd0p1".into(),
        ],
        |path| Ok(Box::new(VfsBlockFile::open(&h, path)?)),
    );
    assert_eq!(fat_code, 0, "mkfs.fat errs={fat_errs:?}");
    assert!(fat_out.contains("UUID=1234-ABCD"));
    assert!(fat_out.contains("label=EFI"));

    let (lsblk_fat, _, code) = lsblk::run_with(&["-f".into()], &sys_backend);
    assert_eq!(code, 0);
    assert!(lsblk_fat.contains("vfat"), "lsblk:\n{lsblk_fat}");
    assert!(lsblk_fat.contains("1234-ABCD"), "lsblk:\n{lsblk_fat}");
    assert!(
        sys_backend
            .list_dir("/dev/disk/by-uuid")
            .unwrap()
            .contains(&"1234-ABCD".to_string())
    );

    // -------------------------------------------------------------------------
    // 4. `cryptsetup luksFormat` + `open /dev/vd0p2 cryptroot` on partition slice
    // -------------------------------------------------------------------------
    let passphrase = b"arch-phase2-secret";
    let luks_uuid = {
        let mut part2 = VfsBlockFile::open(&h, "/dev/vd0p2").unwrap();
        let part2_size = part2.size_bytes().unwrap();
        let opts = FormatOptions {
            label: "luksroot".to_string(),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".to_string(),
                iterations: 1_000,
            },
            sector_size: 512,
            device_size: Some(part2_size),
            ..Default::default()
        };
        let formatted = format_to_writer(&mut part2, passphrase, &opts).unwrap();
        part2.flush().unwrap();
        formatted.info.uuid
    };
    let part2_probe = h.probe_any_device("/dev/vd0p2").unwrap();
    assert_eq!(part2_probe.fstype.as_deref(), Some("crypto_LUKS"));
    assert_eq!(part2_probe.luks_uuid.as_deref(), Some(luks_uuid.as_str()));

    // Unlock `/dev/vd0p2` and register live `/dev/mapper/cryptroot` (`253:0`) pinning a lease!
    let unlocked = {
        let mut part2 = VfsBlockFile::open(&h, "/dev/vd0p2").unwrap();
        open_from_reader(&mut part2, passphrase, &KdfLimits::default()).unwrap()
    };
    let backing_fd = block_on(async {
        h.vfs
            .openat(PID, StartAnchor::Root, "/dev/vd0p2", abi::O_RDWR, 0)
            .await
            .unwrap()
    });
    let backing_file = h.vfs.get_file(PID, backing_fd).unwrap();
    let dm_status = block_on(h.dm_reg.create_mapping_from_unlocked(
        &Cred::root(),
        backing_file,
        "cryptroot".into(),
        "/dev/vd0p2".into(),
        unlocked,
        false,
    ))
    .unwrap();
    let _ = block_on(h.vfs.close(PID, backing_fd));
    assert_eq!(dm_status.device_path, "/dev/mapper/cryptroot");
    assert_eq!(dm_status.backing_path, "/dev/vd0p2");
    assert_eq!(
        sys_backend.read_text("/sys/block/dm-0/dev").unwrap().trim(),
        "253:0"
    );
    assert!(
        sys_backend
            .list_dir("/sys/block/dm-0/slaves")
            .unwrap()
            .contains(&"vd0p2".to_string())
    );

    // Active dm-crypt lease on `/dev/vd0p2` MUST block destructive GPT edits on `/dev/vd0` (`EBUSY`)!
    {
        let mut target = VfsPartitionTarget::open(&h, "/dev/vd0").unwrap();
        let loaded = target.load_table().unwrap();
        let err = target
            .commit_table(&CommitPartitionTable {
                expected_generation: loaded.generation,
                disk_guid: loaded.disk_guid.unwrap(),
                partitions: vec![loaded.partitions[0].clone()], // trying to delete busy p2
            })
            .unwrap_err();
        assert!(
            err.to_string().contains("EBUSY"),
            "expected EBUSY when deleting partition pinned by dm-crypt, got: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // 5. `mkfs.cowfs` on `/dev/mapper/cryptroot`
    // -------------------------------------------------------------------------
    let dm_dev = h.dm_reg.get_device("cryptroot").unwrap();
    let cowfs_vol_uuid = "55555555-5555-4555-8555-555555555555";
    block_on(async {
        let backing = Rc::new(DmCryptBlockBacking(Arc::clone(&dm_dev)));
        let store = format_block_store(backing, VolumeId(cowfs_vol_uuid.into()))
            .await
            .unwrap();
        CowFs::format_volume_with_role(
            &store,
            &store,
            VolumeId(cowfs_vol_uuid.into()),
            0,
            0,
            0o755,
            (h.clock)(),
            Some("os-root"),
            Some("root"),
        )
        .await
        .unwrap();
    });

    let crypt_probe = h.probe_any_device("/dev/mapper/cryptroot").unwrap();
    assert_eq!(crypt_probe.fstype.as_deref(), Some("cowfs"));
    assert_eq!(crypt_probe.uuid.as_deref(), Some(cowfs_vol_uuid));
    assert_eq!(crypt_probe.label.as_deref(), Some("os-root"));

    // -------------------------------------------------------------------------
    // 6. Mount `/dev/mapper/cryptroot` + `btrfs` subvolume workflow (`@`, `@home`, `@var`,
    //    `set-default @`, `snapshot -r`), simultaneous mounts, RO snapshot EROFS, & reopen!
    // -------------------------------------------------------------------------
    let (dm_dev_mount, dm_guard) = h.dm_reg.acquire_mount("cryptroot", true).unwrap();
    let cowfs_root = block_on(async {
        let backing = Rc::new(DmCryptBlockBacking(dm_dev_mount));
        let store = Rc::new(open_block_store(backing).await.unwrap());
        Rc::new(
            CowFs::open(
                Rc::clone(&store),
                store,
                VolumeId(cowfs_vol_uuid.into()),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_browser(Rc::clone(&h.clock)),
            )
            .await
            .unwrap(),
        )
    });

    let btrfs_backend = MountedCowFsBtrfsBackend {
        mount_path: "/mnt".into(),
        fs: Rc::clone(&cowfs_root),
    };

    let (b_out, b_errs, b_code) = btrfs::run_with(
        &[
            "subvolume".into(),
            "create".into(),
            "/mnt/@".into(),
            "/mnt/@home".into(),
            "/mnt/@var".into(),
        ],
        &btrfs_backend,
    );
    assert_eq!(b_code, 0, "btrfs create errs={b_errs:?}");
    assert!(b_out.contains("@") && b_out.contains("@home") && b_out.contains("@var"));

    let (def_out, def_errs, def_code) = btrfs::run_with(
        &["subvolume".into(), "set-default".into(), "@".into(), "/mnt".into()],
        &btrfs_backend,
    );
    assert_eq!(def_code, 0, "set-default errs={def_errs:?}");
    assert!(def_out.contains("@"));

    // Verify `get-default` returns `@` (and switches cleanly if default is changed and restored).
    let (get_def_out, get_def_errs, get_def_code) = btrfs::run_with(
        &["subvolume".into(), "get-default".into(), "/mnt".into()],
        &btrfs_backend,
    );
    assert_eq!(get_def_code, 0, "get-default errs={get_def_errs:?}");
    assert!(
        get_def_out.contains("path @"),
        "expected default '@', got: {get_def_out}"
    );
    let (_, _, code_h) = btrfs::run_with(
        &["subvolume".into(), "set-default".into(), "@home".into(), "/mnt".into()],
        &btrfs_backend,
    );
    assert_eq!(code_h, 0);
    let (get_def_home, _, code_gh) = btrfs::run_with(
        &["subvolume".into(), "get-default".into(), "/mnt".into()],
        &btrfs_backend,
    );
    assert_eq!(code_gh, 0);
    assert!(
        get_def_home.contains("path @home"),
        "expected default '@home', got: {get_def_home}"
    );
    let (_, _, code_restore) = btrfs::run_with(
        &["subvolume".into(), "set-default".into(), "@".into(), "/mnt".into()],
        &btrfs_backend,
    );
    assert_eq!(code_restore, 0);

    // Write a marker file inside `@` before taking a read-only snapshot.
    block_on(async {
        let cred = Cred::root();
        let mut wopts = OpenOptions::new();
        wopts.read(true).write(true).create(true);
        let (_, fh) = cowfs_root
            .create(&cred, &cowfs_root.root(), "os-release", 0o644, &wopts)
            .await
            .unwrap();
        cowfs_root
            .write_at(&fh, b"NAME=OS\n", WriteAt::Offset(0))
            .await
            .unwrap();
        cowfs_root.release(&fh).await.unwrap();
    });

    let (snap_out, snap_errs, snap_code) = btrfs::run_with(
        &[
            "subvolume".into(),
            "snapshot".into(),
            "-r".into(),
            "/mnt/@".into(),
            "/mnt/@snap-init".into(),
        ],
        &btrfs_backend,
    );
    assert_eq!(snap_code, 0, "snapshot errs={snap_errs:?}");
    assert!(snap_out.contains("readonly snapshot"));

    let (list_out, _, list_code) =
        btrfs::run_with(&["subvolume".into(), "list".into(), "/mnt".into()], &btrfs_backend);
    assert_eq!(list_code, 0);
    assert!(list_out.contains("path @"));
    assert!(list_out.contains("path @home"));
    assert!(list_out.contains("path @var"));
    assert!(list_out.contains("path @snap-init [ro]"));

    // Verify RO snapshot view enforces EROFS on mutation.
    let snap_view = cowfs_root.open_subvol_view("@snap-init").unwrap();
    assert_eq!(
        block_on(snap_view.mkdir(&Cred::root(), &snap_view.root(), "blocked", 0o755)),
        Err(Errno::EROFS)
    );
    drop(snap_view);

    // Mount `@`, `@home`, `@var`, and `/mnt/boot` into live VFS namespace so `/proc/self/mountinfo`
    // reflects the real Arch layout!
    block_on(async {
        let cred = Cred::root();
        let vol_dev = Rc::new(CowFsVolumeDevice::from_mounted_subvol(
            Rc::clone(&cowfs_root),
            "@",
        ));
        h.vfs
            .mount_on_namespace(
                &h.vfs.system_namespace(),
                &cred,
                Rc::new(
                    MountBacking::new(Rc::clone(&cowfs_root) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_volume_device(vol_dev),
                ),
                Some((cowfs_root.root(), "/@".into())),
                "/dev/mapper/cryptroot",
                "/mnt",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

        for sub in ["home", "var", "boot"] {
            h.vfs
                .mkdirat(PID, StartAnchor::Root, &format!("/mnt/{sub}"), 0o755)
                .await
                .unwrap();
        }

        let home_view = cowfs_root.open_subvol_view("@home").unwrap();
        let home_root = home_view.root();
        h.vfs
            .mount_on_namespace(
                &h.vfs.system_namespace(),
                &cred,
                Rc::new(MountBacking::new(home_view, FsType::Cowfs)),
                Some((home_root, "/@home".into())),
                "/dev/mapper/cryptroot",
                "/mnt/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

        let var_view = cowfs_root.open_subvol_view("@var").unwrap();
        let var_root = var_view.root();
        h.vfs
            .mount_on_namespace(
                &h.vfs.system_namespace(),
                &cred,
                Rc::new(MountBacking::new(var_view, FsType::Cowfs)),
                Some((var_root, "/@var".into())),
                "/dev/mapper/cryptroot",
                "/mnt/var",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

        let esp_mem = Rc::new(MemFs::new(
            FsId("vfat:vd0p1".into()),
            99,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        h.vfs
            .mount_on_namespace(
                &h.vfs.system_namespace(),
                &cred,
                Rc::new(MountBacking::new(esp_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
                "/dev/vd0p1",
                "/mnt/boot",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
    });

    // Verify `lsblk -f` shows the COMPLETE live tree: vd0 -> vd0p1 (vfat, /mnt/boot) + vd0p2 (crypto_LUKS) -> cryptroot (cowfs, /mnt,/mnt/home,/mnt/var)!
    let (lsblk_full, _, code) = lsblk::run_with(&["-f".into()], &sys_backend);
    assert_eq!(code, 0);
    assert!(lsblk_full.contains("├─vd0p1"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("vfat"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("/mnt/boot"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("└─vd0p2"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("crypto_LUKS"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("└─cryptroot"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("cowfs"), "lsblk:\n{lsblk_full}");
    assert!(lsblk_full.contains("/mnt"), "lsblk:\n{lsblk_full}");

    // -------------------------------------------------------------------------
    // 7. `genfstab -U /mnt` AND `genfstab -U --crypttab /mnt`
    // -------------------------------------------------------------------------
    let mountinfo = h.render_mountinfo();
    let (fstab_text, f_errs, f_code) = genfstab::run_genfstab_with_probe(
        &["-U".into(), "/mnt".into()],
        |_| Ok(mountinfo.clone()),
        &sys_backend,
    );
    assert_eq!(f_code, 0, "genfstab errs={f_errs:?}");
    let fstab_entries = parse_fstab(&fstab_text);
    assert_eq!(fstab_entries.len(), 4, "fstab=\n{fstab_text}");
    assert_eq!(fstab_entries[0].spec, format!("UUID={cowfs_vol_uuid}"));
    assert_eq!(fstab_entries[0].file, "/");
    assert!(fstab_entries[0].options.contains("subvol=@"));
    assert_eq!(fstab_entries[0].passno, 1);

    assert_eq!(fstab_entries[1].spec, format!("UUID={cowfs_vol_uuid}"));
    assert_eq!(fstab_entries[1].file, "/home");
    assert!(fstab_entries[1].options.contains("subvol=@home"));

    assert_eq!(fstab_entries[2].spec, format!("UUID={cowfs_vol_uuid}"));
    assert_eq!(fstab_entries[2].file, "/var");
    assert!(fstab_entries[2].options.contains("subvol=@var"));

    assert_eq!(fstab_entries[3].spec, "UUID=1234-ABCD");
    assert_eq!(fstab_entries[3].file, "/boot");
    assert_eq!(fstab_entries[3].passno, 2);

    let (crypttab_text, ct_errs, ct_code) = genfstab::run_genfstab_with_probe(
        &["-U".into(), "--crypttab".into(), "/mnt".into()],
        |_| Ok(mountinfo.clone()),
        &sys_backend,
    );
    assert_eq!(ct_code, 0, "genfstab --crypttab errs={ct_errs:?}");
    let crypttab_entries = parse_crypttab_strict(&crypttab_text).unwrap();
    assert_eq!(crypttab_entries.len(), 1, "crypttab=\n{crypttab_text}");
    assert_eq!(crypttab_entries[0].name, "cryptroot");
    assert_eq!(crypttab_entries[0].device, format!("UUID={luks_uuid}"));
    assert_eq!(crypttab_entries[0].key_file, None);
    assert_eq!(crypttab_entries[0].options, vec!["luks"]);
    assert!(!crypttab_text.contains("arch-phase2-secret"));

    // Cleanly flush & close CowFS and verify default subvolume persists across reopen!
    block_on(async {
        cowfs_root.commit_tx_group().await.unwrap();
        cowfs_root.close_clean().await.unwrap();
    });
    drop(btrfs_backend);
    drop(cowfs_root);
    drop(dm_guard);

    let (dm_reopen, dm_guard2) = h.dm_reg.acquire_mount("cryptroot", false).unwrap();
    let reopened = block_on(async {
        let backing = Rc::new(DmCryptBlockBacking(dm_reopen));
        let store = Rc::new(open_block_store(backing).await.unwrap());
        CowFs::open(
            Rc::clone(&store),
            store,
            VolumeId(cowfs_vol_uuid.into()),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(Rc::clone(&h.clock)),
        )
        .await
        .unwrap()
    });
    assert_eq!(reopened.subvol(), "@");
    assert!(reopened.has_subvol("@home"));
    assert!(reopened.has_subvol("@var"));
    assert!(reopened.has_subvol("@snap-init"));
    assert!(reopened.is_subvol_read_only("@snap-init"));
    drop(reopened);
    drop(dm_guard2);

    // -------------------------------------------------------------------------
    // 8. `cfdisk` TUI `TestBackend` test on live `/dev/vd1` (creates real `/dev/vd1p1` & `/dev/vd1p2`!)
    // -------------------------------------------------------------------------
    h.attach_raw_disk("vd1", 64 * 1024 * 1024);
    let vd1_target = VfsPartitionTarget::open(&h, "/dev/vd1").unwrap();
    let editor = PartitionEditor::open(Box::new(vd1_target)).unwrap();
    let mut app = CfdiskApp::new(editor);
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();

    let mut keys = vec![KeyEvent::Enter, KeyEvent::Char('n')];
    for _ in 0..8 {
        keys.push(KeyEvent::Backspace);
    }
    keys.extend([
        KeyEvent::Char('2'),
        KeyEvent::Char('0'),
        KeyEvent::Char('M'),
        KeyEvent::Enter,
        KeyEvent::Char('t'),
        KeyEvent::Up, // EFI System
        KeyEvent::Enter,
        KeyEvent::Down, // Remaining Free space
        KeyEvent::Char('n'),
        KeyEvent::Enter,
        KeyEvent::Char('t'),
        KeyEvent::Down, // Linux LUKS
        KeyEvent::Enter,
        KeyEvent::Char('w'),
        KeyEvent::Char('y'),
        KeyEvent::Char('e'),
        KeyEvent::Char('s'),
        KeyEvent::Enter,
    ]);
    drive_keys(&mut app, &mut terminal, &keys).unwrap();
    let screen = buffer_to_text(terminal.backend());
    assert!(screen.contains("Disk: /dev/vd1"), "screen:\n{screen}");
    assert!(screen.contains("Label: gpt"), "screen:\n{screen}");
    assert!(screen.contains("/dev/vd1p1"), "screen:\n{screen}");
    assert!(screen.contains("/dev/vd1p2"), "screen:\n{screen}");
    assert!(screen.contains("EFI System"), "screen:\n{screen}");
    assert!(screen.contains("Linux LUKS"), "screen:\n{screen}");
    assert!(
        screen.contains("The partition table has been altered."),
        "screen:\n{screen}"
    );

    // Verify live kernel partition nodes & sysfs entries materialized from cfdisk TUI Write!
    assert_eq!(
        sys_backend
            .read_text("/sys/block/vd1/vd1p1/dev")
            .unwrap()
            .trim(),
        "254:130"
    );
    assert_eq!(
        sys_backend
            .read_text("/sys/block/vd1/vd1p2/dev")
            .unwrap()
            .trim(),
        "254:131"
    );
    let verify_target = VfsPartitionTarget::open(&h, "/dev/vd1").unwrap();
    let verify_ed = PartitionEditor::open(Box::new(verify_target)).unwrap();
    assert_eq!(verify_ed.partitions().len(), 2);
    assert_eq!(verify_ed.partitions()[0].type_guid, GPT_TYPE_ESP);
    assert_eq!(verify_ed.partitions()[1].type_guid, GPT_TYPE_LUKS);

    // Hold a live handle to `/dev/vd1p2`, then perform a SECOND write inside the SAME `cfdisk`
    // session deleting `/dev/vd1p2`: verifies both (a) no `ESTALE` on consecutive writes and
    // (b) the retained handle to the deleted partition returns `ESTALE` on subsequent I/O!
    let stale_part_dev = h.vblk.get("vd1p2").expect("vd1p2 attached");
    let second_write_keys = vec![
        KeyEvent::Char('d'), // delete currently selected `/dev/vd1p2`
        KeyEvent::Char('w'),
        KeyEvent::Char('y'),
        KeyEvent::Char('e'),
        KeyEvent::Char('s'),
        KeyEvent::Enter,
    ];
    drive_keys(&mut app, &mut terminal, &second_write_keys).unwrap();
    let screen2 = buffer_to_text(terminal.backend());
    assert!(
        screen2.contains("The partition table has been altered."),
        "second cfdisk write failed (stale generation?):\n{screen2}"
    );
    assert!(h.vblk.get("vd1p2").is_none());
    let mut probe_buf = [0u8; 512];
    assert_eq!(
        block_on(stale_part_dev.read_raw(&mut probe_buf, 0)),
        Err(Errno::ESTALE),
        "retained deleted partition handle must fail closed with ESTALE"
    );
}
