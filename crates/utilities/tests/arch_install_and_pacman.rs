//! End-to-End Arch-Style Immutable Install (`pacstrap` + `genfstab` + `VerifiedBootPlan`)
//! and DDI-Native `pacman` Lifecycle Integration Tests (Phase 2 Priority 1 Part B).

use abi::Errno;
use abi::boot::{
    BlsEntrySource, CryptMappingStatus, OS_USR_IMAGE_CURRENT, VERIFIED_BOOT_PLAN_ESP_REL,
    VerifiedBootPlan, default_initramfs_descriptor_with_digest,
    default_kernel_descriptor_with_digests, parse_bls_entry_with_source, parse_crypttab_strict,
    parse_fstab, parse_kernel_descriptor, parse_loader_conf,
};
use abi::boot_ctl::{
    ActiveBootAttempt, BootAdvanceRepoGenReq, BootAttemptStatus, BootBlessReq, BootBlessResp,
    BootEntryAttemptRecord, BootFactoryResetReq, BootFactoryResetResp, BootRegisterTriesReq,
    BootSoftRebootCheckReq, BootSoftRebootCheckResp, BootSoftRebootPrepareReq,
    BootSoftRebootPrepareResp, BootStateStore, BootStatusResp, BootSyncSecurityStateReq,
    DEFAULT_BOOT_TRIES, SecurityStateRecord,
};
use abi::contract::cowfs_ioctl;
use abi::ext_ctl::{ActiveExtInfo, ExtCandidateInfo, ExtRefreshResp, ExtensionClass};
use abi::volume::{
    BlkApplyGptPartition, BlkApplyGptReq, BlkGeometryResp, BlkPartitionsResp, BlkProbeResp,
    CowfsInfoResp, CowfsSubvolReq, CowfsSubvolResp,
};
use cowfs::archive_pack::{
    CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
};
use cowfs::gpt::{GPT_FIRST_USABLE_LBA, GPT_SECTOR_SIZE, GptGuid};
use cowfs::{
    CowFs, CowFsClock, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice, DmCryptBlockBacking,
    MemRawBlockDevice, PartitionableBlockDevice, cowfs_ioctl_mounted, format_block_store,
    open_block_store, probe_dm_device,
};
use cowtree::{VolumeId, WriterMode};
use futures::executor::block_on;
use os_core::bootstrap::{verify_root_only_accounts, verify_root_only_etc};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CatalogDdiManifestV4, CatalogScope, ColdRootDelegationV4,
    DELEGATION_VERSION, DdiKind, OFFICIAL_PUBLISHER, SIGNING_DOMAIN_KERNEL_V4, Trust,
    b64url_encode, key_id_hex, mldsa87_public_key_from_seed, sha384_hex, sign_catalog_ddi_v4,
    sign_cold_root_delegation_v4, sign_dual_v4, slh_dsa_keygen, slh_dsa_public_key_from_secret,
};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{FormatOptions, format_to_writer, open_from_reader};
use os_package::app_launch::AppLaunchDescriptor;
use os_package::index::{
    AppEntrypoint, PKG_INDEX_FORMAT, PKG_INDEX_SCHEMA_VERSION, PackageDescriptor,
    PackageTargetRole, RepoIndex, sign_repo_index,
};
use os_utilities::bless_boot::BootCtlBackend;
use os_utilities::btrfs::{self, BtrfsBackend};
use os_utilities::fdisk;
use os_utilities::genfstab::{self, GenfstabProbe};
use os_utilities::mkfs_fat::{self, FatTarget};
use os_utilities::pacman::{self, PacmanBackend};
use os_utilities::pacstrap::{self, PacstrapHostEnv, PacstrapReport};
use os_utilities::partition_editor::{
    CommitPartitionTable, EditablePartition, LoadedPartitionTable, PartitionTarget,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry, DmNodeManager};
use vfs::memfs::MemFs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::vblk::{VblkDeviceBackend, VblkNodeSync, VblkRegistry};
use vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, Timespec,
    Vfs, format_mountinfo, StartAnchor,
};

const PID: u32 = 1;
const TEST_NOW: u64 = 1_740_000_000;
static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "os-p2b-{tag}-{}-{}",
        std::process::id(),
        TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixed_clock() -> CowFsClock {
    Rc::new(|| Timespec {
        sec: TEST_NOW,
        nsec: 0,
    })
}

struct DetRng(u8);
impl slh_dsa::signature::rand_core::TryRng for DetRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for slot in dest {
            *slot = self.0;
            self.0 = self.0.wrapping_add(17);
        }
        Ok(())
    }
}
impl slh_dsa::signature::rand_core::TryCryptoRng for DetRng {}

struct DualPqcTestAuthority {
    ml_seed: [u8; 32],
    slh_sk: [u8; 128],
    cat_ml_seed: [u8; 32],
    cat_slh_sk: [u8; 128],
    trust_bytes: Vec<u8>,
}

impl DualPqcTestAuthority {
    fn new(tag: u8) -> Self {
        let ml_seed = [tag.wrapping_add(0x31); 32];
        let mut rng = DetRng(tag.wrapping_add(5));
        let slh_sk = slh_dsa_keygen(&mut rng);
        let ml_pk = mldsa87_public_key_from_seed(&ml_seed);
        let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();

        // Delegated online catalog signing keypair authorized by a real SignedColdRootDelegationV4,
        // matching production kernel `verify_local_extension_manifest_v4` / `verify_local_app_manifest_v4`!
        let cat_ml_seed = [tag.wrapping_add(0x73); 32];
        let mut cat_rng = DetRng(tag.wrapping_add(99));
        let cat_slh_sk = slh_dsa_keygen(&mut cat_rng);
        let cat_ml_pk = mldsa87_public_key_from_seed(&cat_ml_seed);
        let cat_slh_pk = slh_dsa_public_key_from_secret(&cat_slh_sk).unwrap();

        let delegation = ColdRootDelegationV4 {
            version: DELEGATION_VERSION,
            delegation_id: format!("del-p2b-{tag:02x}"),
            scope: CatalogScope::OfficialPublic.as_str().into(),
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: b64url_encode(&cat_ml_pk),
            dsa_kid_hex: key_id_hex(ALG_ML_DSA_87, &cat_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&cat_slh_pk),
            slh_kid_hex: key_id_hex(ALG_SLH_DSA_SHA2_256S, &cat_slh_pk),
            not_before: TEST_NOW.saturating_sub(3600),
            expires_at: TEST_NOW + 30 * 86_400,
            revocation_seq: 1,
        };
        let signed_del = sign_cold_root_delegation_v4(delegation, &ml_seed, &slh_sk).unwrap();

        let mut trust = Trust::default();
        trust.add_root_mldsa_key(&ml_pk).unwrap();
        trust.add_root_slh_key(&slh_pk).unwrap();
        trust.add_release_key(&ml_pk).unwrap();
        trust.add_release_slh_key(&slh_pk).unwrap();
        signed_del
            .verify_cold_root_delegation_v4(&trust, TEST_NOW)
            .unwrap();
        trust.delegations.push(signed_del);
        trust.validate().unwrap();
        let trust_bytes = serde_json::to_vec_pretty(&trust).unwrap();
        Self {
            ml_seed,
            slh_sk,
            cat_ml_seed,
            cat_slh_sk,
            trust_bytes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_signed_ddi(
        &self,
        dir: &Path,
        name: &str,
        version: &str,
        kind: DdiKind,
        release_seq: u64,
        files: &[(&str, &[u8])],
        depends: &[&str],
        conflicts: &[&str],
        entrypoints: Vec<AppEntrypoint>,
    ) -> PackageDescriptor {
        let mut entries = Vec::new();
        let mut dirs_added = std::collections::BTreeSet::new();
        let mut file_paths = Vec::new();
        for &(path, data) in files {
            let mut cur = String::new();
            let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
            for p in &parts[..parts.len().saturating_sub(1)] {
                cur.push('/');
                cur.push_str(p);
                if dirs_added.insert(cur.clone()) {
                    entries.push(CowPackEntry {
                        path: cur.clone(),
                        kind: CowPackEntryKind::Directory,
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        mtime: Timespec { sec: TEST_NOW, nsec: 0 },
                        xattrs: BTreeMap::new(),
                    });
                }
            }
            entries.push(CowPackEntry {
                path: path.to_string(),
                kind: CowPackEntryKind::File(data.to_vec()),
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: TEST_NOW, nsec: 0 },
                xattrs: BTreeMap::new(),
            });
            file_paths.push(path.to_string());
        }
        let (raw_bytes, pack_meta) =
            pack_entries_to_cowpack_vec(&entries, &CowPackOptions::default()).unwrap();
        let root_hex = cowfs::digest_to_hex(&pack_meta.root_digest);

        let manifest = CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            publisher: OFFICIAL_PUBLISHER.into(),
            scope: CatalogScope::OfficialPublic,
            kind,
            slug: name.into(),
            version: version.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            root_digest_sha384: root_hex.clone(),
            encryption_mode: Some(os_image::ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: Some(format!("{name} {version} immutable DDI")),
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw_bytes.len() as u64),
            created_at: Some(TEST_NOW),
            release_seq: Some(release_seq),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let manifest_sha = sha384_hex(&manifest_bytes);
        // Sign using delegated online catalog keys (verified against embedded ColdRootDelegationV4).
        let sig = sign_catalog_ddi_v4(&manifest_bytes, &self.cat_ml_seed, &self.cat_slh_sk).unwrap();
        let sig_bytes = serde_json::to_vec_pretty(&sig).unwrap();

        let stem = format!("{name}_{version}");
        let raw_file = format!("{stem}.raw");
        let manifest_file = format!("{stem}.manifest.json");
        let sig_file = format!("{stem}.sig.json");
        fs::write(dir.join(&raw_file), &raw_bytes).unwrap();
        fs::write(dir.join(&manifest_file), &manifest_bytes).unwrap();
        fs::write(dir.join(&sig_file), &sig_bytes).unwrap();

        PackageDescriptor {
            name: name.into(),
            version: version.into(),
            arch: "wasm32".into(),
            ddi_kind: kind,
            role: PackageTargetRole::from_ddi_kind(kind).unwrap(),
            scope: CatalogScope::OfficialPublic,
            manifest_sha384: manifest_sha,
            root_sha384: root_hex,
            raw_size_bytes: raw_bytes.len() as u64,
            release_seq: Some(release_seq),
            description: manifest.description,
            depends: depends.iter().map(|s| (*s).to_string()).collect(),
            provides: Vec::new(),
            conflicts: conflicts.iter().map(|s| (*s).to_string()).collect(),
            replaces: Vec::new(),
            entrypoints,
            declared_grants: Vec::new(),
            files: file_paths,
            raw_file: Some(raw_file),
            manifest_file: Some(manifest_file),
            sig_file: Some(sig_file),
            delegation_file: None,
            kernel_file: None,
            kernel_sig_file: None,
            initramfs_file: None,
            initramfs_sig_file: None,
            user_installable: kind == DdiKind::App,
        }
    }

    /// Write BOTH a dual-PQC-signed `os.wasm.kernel` descriptor AND a bound dual-PQC-signed
    /// `os.wasm.initramfs` descriptor matching Stage 1 `verify_esp_boot_kernel_fs`.
    fn write_signed_kernel_and_initrd(
        &self,
        dir: &Path,
        kernel_filename: &str,
        initrd_filename: &str,
        version: &str,
        initramfs_payload_tag: &[u8],
    ) -> (String, String, String, String) {
        let wasm_sha = sha384_hex(format!("client-kernel-wasm-{version}").as_bytes());
        let initrd_payload_sha = sha384_hex(initramfs_payload_tag);

        let initrd_desc = default_initramfs_descriptor_with_digest(version, &initrd_payload_sha);
        let initrd_bytes = serde_json::to_vec_pretty(&initrd_desc).unwrap();
        let initrd_sig = sign_dual_v4(
            SIGNING_DOMAIN_KERNEL_V4,
            &initrd_bytes,
            &self.ml_seed,
            &self.slh_sk,
        )
        .unwrap();
        let initrd_sig_name = format!("{initrd_filename}.sig");
        fs::write(dir.join(initrd_filename), &initrd_bytes).unwrap();
        fs::write(
            dir.join(&initrd_sig_name),
            serde_json::to_vec_pretty(&initrd_sig).unwrap(),
        )
        .unwrap();

        let desc = default_kernel_descriptor_with_digests(version, &wasm_sha, &initrd_payload_sha);
        let desc_bytes = serde_json::to_vec_pretty(&desc).unwrap();
        let sig = sign_dual_v4(
            SIGNING_DOMAIN_KERNEL_V4,
            &desc_bytes,
            &self.ml_seed,
            &self.slh_sk,
        )
        .unwrap();
        let sig_name = format!("{kernel_filename}.sig");
        fs::write(dir.join(kernel_filename), &desc_bytes).unwrap();
        fs::write(
            dir.join(&sig_name),
            serde_json::to_vec_pretty(&sig).unwrap(),
        )
        .unwrap();
        (
            kernel_filename.to_string(),
            sig_name,
            initrd_filename.to_string(),
            initrd_sig_name,
        )
    }

    fn write_signed_repo_index(
        &self,
        dir: &Path,
        repo_id: &str,
        repo_generation: u64,
        created_at: u64,
        expires_at: u64,
        packages: Vec<PackageDescriptor>,
    ) {
        let index = RepoIndex {
            format: PKG_INDEX_FORMAT.into(),
            version: PKG_INDEX_SCHEMA_VERSION,
            repo_id: repo_id.into(),
            scope: CatalogScope::OfficialPublic,
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: None,
            key_epoch: None,
            repo_generation,
            created_at,
            expires_at,
            trust_epoch: 1,
            min_release_seq: 1,
            packages,
        };
        let raw = serde_json::to_vec_pretty(&index).unwrap();
        let sig = sign_repo_index(&raw, &self.ml_seed, &self.slh_sk).unwrap();
        fs::write(dir.join("repo.index.json"), &raw).unwrap();
        fs::write(
            dir.join("repo.index.sig.json"),
            serde_json::to_vec_pretty(&sig).unwrap(),
        )
        .unwrap();
    }
}

// -----------------------------------------------------------------------------
// In-process VFS + Block + LUKS2 + Subvolume Harness (building on PR #164)
// -----------------------------------------------------------------------------

struct ArchInstallHarness {
    vfs: Rc<Vfs>,
    vblk: Rc<VblkRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
    dev_fs: Rc<DevTmpFs<DmCryptDeviceBackend<VblkDeviceBackend<DefaultDeviceBackend>>>>,
    clock: CowFsClock,
}

impl ArchInstallHarness {
    fn boot() -> Self {
        let clock = fixed_clock();
        let vblk = Rc::new(VblkRegistry::new());
        let dm_reg = DmCryptRegistry::new_shared();
        let dev_backend = DmCryptDeviceBackend::new(
            Arc::clone(&dm_reg),
            VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk)),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:p2b".into()),
            2,
            Box::new(|| (TEST_NOW, 0)),
            dev_backend,
        ));
        dev_fs.register_dm_devices().unwrap();
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn VblkNodeSync>);

        let sys_provider = RegistrySysFsProvider::new()
            .with_vblk(Rc::clone(&vblk))
            .with_dm(Arc::clone(&dm_reg));
        let sys_fs = Rc::new(new_sysfs(
            FsId("sysfs:p2b".into()),
            Timespec {
                sec: TEST_NOW,
                nsec: 0,
            },
            sys_provider,
        ));
        let root_mem = Rc::new(MemFs::new(
            FsId("tmpfs:p2b-root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (TEST_NOW, 0)),
        ));
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::new(|| (TEST_NOW, 0))));
        let vfs = Rc::new(
            block_on(Vfs::boot(
                "p2b-arch",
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
            let res = self.vblk.ioctl_fd(&self.vfs, PID, fd, request, payload).await;
            let _ = self.vfs.close(PID, fd).await;
            res
        })
    }

    fn probe_any_device(&self, dev_path: &str) -> Option<BlkProbeResp> {
        if let Some(dm_name) = dev_path.strip_prefix("/dev/mapper/") {
            let dm_dev = self.dm_reg.get_device(dm_name)?;
            return block_on(probe_dm_device(dm_dev, dm_name, Rc::clone(&self.clock))).ok();
        }
        let raw = self.vblk_ioctl(dev_path, cowfs_ioctl::BLK_PROBE, b"").ok()?;
        serde_json::from_slice(&raw).ok()
    }
}

struct VfsPartTarget {
    vfs: Rc<Vfs>,
    vblk: Rc<VblkRegistry>,
    path: String,
    geom: BlkGeometryResp,
}

impl VfsPartTarget {
    fn open(h: &ArchInstallHarness, path: &str) -> io::Result<Self> {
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
            let res = self.vblk.ioctl_fd(&self.vfs, PID, fd, request, payload).await;
            let _ = self.vfs.close(PID, fd).await;
            res
        })
        .map_err(|e| io::Error::other(format!("{e:?}")))
    }
}

impl PartitionTarget for VfsPartTarget {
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

struct VfsBlockFile<'a> {
    h: &'a ArchInstallHarness,
    path: String,
    fd: vfs::Fd,
    size: u64,
    pos: u64,
}

impl<'a> VfsBlockFile<'a> {
    fn open(h: &'a ArchInstallHarness, path: &str) -> io::Result<Self> {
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

struct MountedCowfsBtrfs {
    cowfs: Rc<CowFs<cowfs::BlockStore<DmCryptBlockBacking>, cowfs::BlockStore<DmCryptBlockBacking>>>,
}
impl BtrfsBackend for MountedCowfsBtrfs {
    fn cowfs_info(&self, _mp: &str) -> io::Result<CowfsInfoResp> {
        let raw = block_on(cowfs_ioctl_mounted(
            &self.cowfs,
            &Cred::root(),
            cowfs_ioctl::COWFS_IOC_INFO,
            b"",
        ))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))
    }
    fn cowfs_subvol(&self, _mp: &str, req: &CowfsSubvolReq) -> io::Result<CowfsSubvolResp> {
        let payload = serde_json::to_vec(req).map_err(|e| io::Error::other(e.to_string()))?;
        let raw = block_on(cowfs_ioctl_mounted(
            &self.cowfs,
            &Cred::root(),
            cowfs_ioctl::COWFS_IOC_SUBVOL,
            &payload,
        ))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        serde_json::from_slice(&raw).map_err(|e| io::Error::other(e.to_string()))
    }
}

struct HarnessProbe<'a>(&'a ArchInstallHarness);
impl GenfstabProbe for HarnessProbe<'_> {
    fn probe_block(&self, dev_path: &str) -> Option<BlkProbeResp> {
        self.0.probe_any_device(dev_path)
    }
    fn dm_status(&self, mapper_name: &str) -> Option<CryptMappingStatus> {
        self.0.dm_reg.status(mapper_name).ok()
    }
}

// =============================================================================
// TEST 1: Full Chained Arch Install (GPT -> mkfs.fat -> LUKS2 -> mkfs.cowfs ->
//         btrfs subvolumes -> pacstrap -> genfstab --crypttab -> VerifiedBootPlan)
// =============================================================================

#[test]
fn arch_full_chained_install_gpt_luks_subvol_pacstrap_genfstab_cold_boot_plan() {
    let h = ArchInstallHarness::boot();
    h.attach_raw_disk("vd0", 128 * 1024 * 1024);

    // 1. `fdisk` GPT partition `/dev/vd0` -> `vd0p1` (ESP, 40 MiB) + `vd0p2` (LUKS2, rest).
    let script = "g\nn\n1\n\n+40M\nt\nefi\nc\nEFI\nn\n2\n\n\nt\n2\nluks\nc\n2\ncryptroot\np\nv\nw\n";
    let mut r = Cursor::new(script.as_bytes());
    let mut fdisk_out = Vec::new();
    let (fdisk_errs, code) = fdisk::run_with_opener(
        &["/dev/vd0".into()],
        &mut r,
        &mut fdisk_out,
        |path, _ro| Ok(Box::new(VfsPartTarget::open(&h, path)?)),
    );
    assert_eq!(
        code,
        0,
        "fdisk failed: errs={fdisk_errs:?} out={}",
        String::from_utf8_lossy(&fdisk_out)
    );

    // 2. `mkfs.fat -F 32 -n EFI -i 1234ABCD /dev/vd0p1`.
    let (fat_out, fat_err, fat_code) = mkfs_fat::run_with_target(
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
    assert_eq!(fat_code, 0, "mkfs.fat out={fat_out:?} err={fat_err:?}");

    // 3. `cryptsetup luksFormat` + `open /dev/vd0p2 cryptroot` (real os-luks2 + DmCryptRegistry).
    let passphrase = b"p2b-arch-luks-passphrase";
    let luks_uuid = {
        let mut part2 = VfsBlockFile::open(&h, "/dev/vd0p2").unwrap();
        let part2_size = part2.size_bytes().unwrap();
        let luks_opts = FormatOptions {
            label: "arch-luks".into(),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1_000,
            },
            sector_size: 512,
            device_size: Some(part2_size),
            ..Default::default()
        };
        let formatted = format_to_writer(&mut part2, passphrase, &luks_opts).unwrap();
        part2.flush().unwrap();
        formatted.info.uuid
    };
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

    // 4. `mkfs.cowfs` on `/dev/mapper/cryptroot` + `btrfs subvolume create @/@home/@var` + `set-default @`.
    let dm_dev = h.dm_reg.get_device("cryptroot").unwrap();
    let cowfs_vol_uuid = "a1b2c3d4-1111-4222-8333-444455556666";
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
            Timespec {
                sec: TEST_NOW,
                nsec: 0,
            },
            Some("os-root"),
            Some("root"),
        )
        .await
        .unwrap();
    });
    let (dm_dev_mount, _dm_guard) = h.dm_reg.acquire_mount("cryptroot", true).unwrap();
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
    let btrfs_be = MountedCowfsBtrfs {
        cowfs: Rc::clone(&cowfs_root),
    };
    let (_, e, c) = btrfs::run_with(
        &[
            "subvolume".into(),
            "create".into(),
            "/mnt/@".into(),
            "/mnt/@home".into(),
            "/mnt/@var".into(),
        ],
        &btrfs_be,
    );
    assert_eq!(c, 0, "btrfs create @/@home/@var: {e:?}");
    let (_, e, c) = btrfs::run_with(
        &["subvolume".into(), "set-default".into(), "@".into(), "/mnt".into()],
        &btrfs_be,
    );
    assert_eq!(c, 0, "btrfs set-default: {e:?}");

    // Mount `@`, `@home`, `@var`, `/mnt/boot` in live VFS mount namespace!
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
        for (sub, mp) in [("@home", "/mnt/home"), ("@var", "/mnt/var")] {
            let view = cowfs_root.open_subvol_view(sub).unwrap();
            let vroot = view.root();
            h.vfs
                .mount_on_namespace(
                    &h.vfs.system_namespace(),
                    &cred,
                    Rc::new(MountBacking::new(view, FsType::Cowfs)),
                    Some((vroot, format!("/{sub}"))),
                    "/dev/mapper/cryptroot",
                    mp,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
        }
        let esp_mem = Rc::new(MemFs::new(
            FsId("vfat:vd0p1".into()),
            99,
            0,
            0,
            0o755,
            Box::new(|| (TEST_NOW, 0)),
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

    // 5. Build a real dual-PQC-signed offline release/DDI bundle (`base`, `linux`, `devtools`).
    let work = temp_test_dir("arch-pacstrap");
    let bundle_dir = work.join("bundle");
    let target_mnt = work.join("mnt");
    let target_esp = target_mnt.join("boot");
    fs::create_dir_all(&bundle_dir).unwrap();
    fs::create_dir_all(&target_esp).unwrap();

    let auth = DualPqcTestAuthority::new(0x11);
    let trust_file = work.join("os.trust.json");
    fs::write(&trust_file, &auth.trust_bytes).unwrap();

    let (k_file, k_sig_file, i_file, i_sig_file) = auth.write_signed_kernel_and_initrd(
        &bundle_dir,
        "kernel.json",
        "initramfs.img",
        "2.1.0",
        b"verified-stage1-initramfs-image",
    );

    let base_pkg = auth.write_signed_ddi(
        &bundle_dir,
        "base",
        "2.1.0",
        DdiKind::Rootfs,
        10,
        &[("/usr/bin/init", b"\0asm\x01\0\0\0")],
        &[],
        &[],
        vec![],
    );
    let mut linux_pkg = auth.write_signed_ddi(
        &bundle_dir,
        "linux",
        "2.1.0",
        DdiKind::Boot,
        10,
        &[("/boot/vmlinuz-marker", b"os-wasm-kernel")],
        &[],
        &[],
        vec![],
    );
    linux_pkg.kernel_file = Some(k_file);
    linux_pkg.kernel_sig_file = Some(k_sig_file);
    linux_pkg.initramfs_file = Some(i_file);
    linux_pkg.initramfs_sig_file = Some(i_sig_file);

    let devtools_pkg = auth.write_signed_ddi(
        &bundle_dir,
        "devtools",
        "1.0.0",
        DdiKind::Sysext,
        10,
        &[
            ("/usr/bin/devtool", b"\0asm\x01\0\0\0"),
            (
                "/usr/lib/extension-release.d/extension-release.devtools",
                b"ID=os\nARCHITECTURE=wasm32\n",
            ),
        ],
        &[],
        &[],
        vec![],
    );

    auth.write_signed_repo_index(
        &bundle_dir,
        "core",
        1,
        TEST_NOW,
        TEST_NOW + 86_400,
        vec![base_pkg.clone(), linux_pkg, devtools_pkg],
    );

    // 5a. Tampered signature check: corrupt 1 byte of `repo.index.json` -> pacstrap MUST fail
    //     closed BEFORE writing a single file into `target_mnt`!
    let bad_bundle = work.join("bad-bundle");
    fs::create_dir_all(&bad_bundle).unwrap();
    let mut bad_idx = fs::read(bundle_dir.join("repo.index.json")).unwrap();
    bad_idx[5] ^= 0x01;
    fs::write(bad_bundle.join("repo.index.json"), &bad_idx).unwrap();
    fs::copy(
        bundle_dir.join("repo.index.sig.json"),
        bad_bundle.join("repo.index.sig.json"),
    )
    .unwrap();

    let live_mountinfo = h.render_mountinfo();
    let probe = HarnessProbe(&h);
    let env = PacstrapHostEnv {
        mountinfo: Some(live_mountinfo.replace("/mnt", &target_mnt.display().to_string())),
        probe: Some(&probe),
        security_state: SecurityStateRecord::new(),
        now_override: Some(TEST_NOW + 60),
    };

    let (_, bad_err, bad_code) = pacstrap::run_with(
        &[
            "-K".into(),
            "--source".into(),
            bad_bundle.display().to_string(),
            "--trust".into(),
            trust_file.display().to_string(),
            target_mnt.display().to_string(),
            "base".into(),
        ],
        &env,
    );
    assert_ne!(bad_code, 0, "tampered index must fail pacstrap");
    assert!(
        bad_err.unwrap_or_default().contains("verify"),
        "expected verification failure"
    );
    assert!(
        !target_mnt.join("etc").exists(),
        "failed pacstrap must NOT write any files into target root!"
    );

    // 5b. Pre-existing higher anti-rollback floor on target ESP rejects older bundle BEFORE writing!
    {
        let mut high_sec = SecurityStateRecord::new();
        high_sec
            .advance_repo_generation("core", 99, TEST_NOW)
            .unwrap();
        fs::write(
            target_esp.join("os-security-state.json"),
            serde_json::to_vec_pretty(&high_sec).unwrap(),
        )
        .unwrap();
        let (_, rb_err, rb_code) = pacstrap::run_with(
            &[
                "-K".into(),
                "--source".into(),
                bundle_dir.display().to_string(),
                "--trust".into(),
                trust_file.display().to_string(),
                "--esp".into(),
                target_esp.display().to_string(),
                target_mnt.display().to_string(),
                "base".into(),
            ],
            &env,
        );
        assert_ne!(rb_code, 0, "pacstrap must respect pre-existing ESP anti-rollback floor");
        assert!(rb_err.unwrap_or_default().contains("rollback rejected"));
        assert!(!target_mnt.join("etc").exists());
        fs::remove_file(target_esp.join("os-security-state.json")).unwrap();
    }

    // 6. Run real `genfstab -U /mnt` and `genfstab -U --crypttab /mnt` first!
    let (fstab_text, f_errs, f_code) = genfstab::run_genfstab_with_probe(
        &["-U".into(), "/mnt".into()],
        |_| Ok(live_mountinfo.clone()),
        &probe,
    );
    assert_eq!(f_code, 0, "genfstab errs={f_errs:?}");
    let (crypttab_text, ct_errs, ct_code) = genfstab::run_genfstab_with_probe(
        &["-U".into(), "--crypttab".into(), "/mnt".into()],
        |_| Ok(live_mountinfo.clone()),
        &probe,
    );
    assert_eq!(ct_code, 0, "genfstab --crypttab errs={ct_errs:?}");

    // 7. Run transactional root-only `pacstrap -K <target_mnt> base linux devtools`!
    let (ps_out, ps_err, ps_code) = pacstrap::run_with(
        &[
            "-K".into(),
            "--source".into(),
            bundle_dir.display().to_string(),
            "--trust".into(),
            trust_file.display().to_string(),
            "--esp".into(),
            target_esp.display().to_string(),
            "--json=pretty".into(),
            target_mnt.display().to_string(),
            "base".into(),
            "linux".into(),
            "devtools".into(),
        ],
        &env,
    );
    assert_eq!(ps_code, 0, "pacstrap failed: err={ps_err:?}");
    let report: PacstrapReport = serde_json::from_str(&ps_out.unwrap()).unwrap();
    assert!(report.root_only_etc_verified);
    assert_eq!(report.installed_packages.len(), 3);

    // Write the `genfstab -U` and `genfstab -U --crypttab` outputs into `/mnt/etc/{fstab,crypttab}`
    // (mirroring the exact Arch install flow: `pacstrap` -> `genfstab -U /mnt > /mnt/etc/fstab`!).
    fs::write(target_mnt.join("etc/fstab"), &fstab_text).unwrap();
    fs::write(target_mnt.join("etc/crypttab"), &crypttab_text).unwrap();

    // 8. Verify root-only `/etc/{passwd,group,shadow,sudoers}` (no UID 1000 `user`, no `NOPASSWD`),
    //    pinned trust anchors, BLS entry, signed UKI/kernel + signed initramfs descriptor, and
    //    `VerifiedBootPlan` cold-boot compatibility!
    let passwd = fs::read_to_string(target_mnt.join("etc/passwd")).unwrap();
    let group = fs::read_to_string(target_mnt.join("etc/group")).unwrap();
    let shadow = fs::read_to_string(target_mnt.join("etc/shadow")).unwrap();
    let sudoers = fs::read_to_string(target_mnt.join("etc/sudoers")).unwrap();
    verify_root_only_etc(&passwd, &sudoers).unwrap();
    verify_root_only_accounts(&passwd, &group, &shadow, &sudoers).unwrap();
    assert!(!passwd.contains("user:"));
    assert!(!passwd.contains(":1000:"));
    assert!(!sudoers.contains("NOPASSWD"));
    assert_eq!(
        fs::read(target_mnt.join("etc/os-trust/os.trust.json")).unwrap(),
        auth.trust_bytes
    );
    assert_eq!(
        fs::read(target_esp.join("trust.json")).unwrap(),
        auth.trust_bytes
    );

    let bls_text = fs::read_to_string(target_esp.join("loader/entries/os-local.conf")).unwrap();
    let bls = parse_bls_entry_with_source(BlsEntrySource::Local, "os-local.conf", &bls_text).unwrap();
    let loader = parse_loader_conf(&fs::read_to_string(target_esp.join("loader/loader.conf")).unwrap());
    assert_eq!(loader.default.as_deref(), Some("os-local.conf"));
    let k_raw = fs::read(target_esp.join("vmlinuz-os-wasm")).unwrap();
    let k_desc = parse_kernel_descriptor(&k_raw).unwrap();
    // Verify BOTH signed initramfs descriptor AND its `.sig` were written and pass Stage 1 binding!
    let i_raw = fs::read(target_esp.join("initramfs-os.img")).unwrap();
    let i_sig = fs::read(target_esp.join("initramfs-os.img.sig")).unwrap();
    let trust_parsed = Trust::parse(&auth.trust_bytes).unwrap();
    os_utilities::deployment::verify_dual_initramfs_descriptor_bytes(
        &i_raw,
        &i_sig,
        &trust_parsed,
        &SecurityStateRecord::new(),
        k_desc.initramfs_sha384.as_deref(),
    )
    .unwrap();
    let persisted_plan: VerifiedBootPlan =
        serde_json::from_slice(&fs::read(target_esp.join(VERIFIED_BOOT_PLAN_ESP_REL)).unwrap())
            .unwrap();

    // Cross-verify the persisted `VerifiedBootPlan` against the live `genfstab` + `crypttab`!
    persisted_plan
        .verify_with_descriptors(&bls, &k_desc, &fstab_text, Some(&crypttab_text))
        .unwrap();
    assert_eq!(persisted_plan.root_volume_uuid.as_deref(), Some(cowfs_vol_uuid));
    assert_eq!(persisted_plan.subvol, "@");
    assert_eq!(persisted_plan.esp_uuid.as_deref(), Some("1234-ABCD"));
    assert_eq!(persisted_plan.cryptroot_name.as_deref(), Some("cryptroot"));
    assert_eq!(persisted_plan.cryptroot_luks_uuid.as_deref(), Some(luks_uuid.as_str()));
    assert!(
        persisted_plan
            .effective_cmdline
            .contains(&format!("rd.luks.name={luks_uuid}=cryptroot"))
    );
    assert!(
        persisted_plan
            .effective_cmdline
            .contains(&format!("os.usr={OS_USR_IMAGE_CURRENT}"))
    );
    assert_eq!(
        persisted_plan.base_usr_sha384.as_deref(),
        Some(base_pkg.root_sha384.as_str())
    );
    assert!(parse_fstab(&fstab_text).iter().any(|e| e.file == "/home"));
    assert_eq!(parse_crypttab_strict(&crypttab_text).unwrap().len(), 1);
    assert!(
        target_mnt
            .join("var/lib/extensions/devtools.v/devtools_1.0.0.raw")
            .is_file()
    );

    // 9. Re-running pacstrap preserves existing `/etc/shadow` password hash (never clobbers!).
    let custom_shadow = "root:$6$custom-hash:0:0:99999:7:::\nexportd:*:0:0:99999:7:::\nnobody:*:0:0:99999:7:::\n";
    fs::write(target_mnt.join("etc/shadow"), custom_shadow).unwrap();
    let (_, rerun_err, rerun_code) = pacstrap::run_with(
        &[
            "--source".into(),
            bundle_dir.display().to_string(),
            "--trust".into(),
            trust_file.display().to_string(),
            "--esp".into(),
            target_esp.display().to_string(),
            target_mnt.display().to_string(),
            "devtools".into(),
        ],
        &env,
    );
    assert_eq!(rerun_code, 0, "pacstrap rerun failed: {rerun_err:?}");
    assert_eq!(
        fs::read_to_string(target_mnt.join("etc/shadow")).unwrap(),
        custom_shadow,
        "pacstrap rerun MUST preserve existing /etc/shadow!"
    );

    let _ = fs::remove_dir_all(&work);
}

// =============================================================================
// TEST 2: Full DDI-Native `pacman` Lifecycle (Sy, rollback rejection, Ss, S,
//         --user, immutable /usr, Q/Qi/Ql, R rev-dep guard, U local DDI, Syu + rollback)
// =============================================================================

struct MockPacmanBackend {
    sys_root: PathBuf,
    now: u64,
    live_host: bool,
    boot_state: BootStateStore,
    security_state: SecurityStateRecord,
    refreshed: Vec<ExtensionClass>,
    materialized: Vec<(String, String)>,
    fail_next_refresh: bool,
    reject_next_ext: Option<String>,
}

impl MockPacmanBackend {
    fn new(sys_root: PathBuf) -> Self {
        let mut boot_state = BootStateStore::new();
        let active = ActiveBootAttempt {
            attempt_id: 1,
            qualified_id: "local:os-base-1.0.0.conf".into(),
            source: BlsEntrySource::Local,
            release_seq: Some(1),
            uki_sha384: sha384_hex(b"active-uki-v1"),
            initrd_sha384: Some(sha384_hex(b"active-initrd-v1")),
            started_at_sec: TEST_NOW,
            status: BootAttemptStatus::Good,
            fallback_used: false,
        };
        boot_state.active_attempt = Some(active);
        boot_state.next_attempt_id = 2;
        boot_state.entries.insert(
            "local:os-base-1.0.0.conf".into(),
            BootEntryAttemptRecord {
                qualified_id: "local:os-base-1.0.0.conf".into(),
                tries_left: 3,
                tries_done: 1,
                status: BootAttemptStatus::Good,
                release_seq: Some(1),
                last_attempt_id: 1,
                last_blessed_attempt_id: Some(1),
                updated_at_sec: TEST_NOW,
            },
        );
        Self {
            sys_root,
            now: TEST_NOW + 10,
            live_host: true,
            boot_state,
            security_state: SecurityStateRecord::new(),
            refreshed: Vec::new(),
            materialized: Vec::new(),
            fail_next_refresh: false,
            reject_next_ext: None,
        }
    }
}

impl BootCtlBackend for MockPacmanBackend {
    fn status(&mut self) -> io::Result<BootStatusResp> {
        Ok(BootStatusResp {
            active_attempt: self.boot_state.active_attempt.clone(),
            entries: self.boot_state.entries.clone(),
            soft_reboot_count: 0,
            factory_reset_pending: false,
        })
    }
    fn bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp> {
        let aid = req
            .expected_attempt_id
            .or_else(|| self.boot_state.active_attempt.as_ref().map(|a| a.attempt_id))
            .unwrap_or(1);
        let (attempt, entry) = self
            .boot_state
            .bless_attempt(req.action, aid, self.now)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(BootBlessResp { attempt, entry })
    }
    fn register_tries(&mut self, req: &BootRegisterTriesReq) -> io::Result<BootEntryAttemptRecord> {
        self.boot_state
            .register_tries(&req.qualified_id, req.tries_left, req.release_seq, self.now)
            .map_err(|e| io::Error::other(e.to_string()))
    }
    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
        Ok(self.security_state.clone())
    }
    fn sync_security_state(
        &mut self,
        _req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord> {
        Ok(self.security_state.clone())
    }
    fn factory_reset(&mut self, _req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
        Err(io::Error::other("unused"))
    }
    fn soft_reboot_check(
        &mut self,
        _req: &BootSoftRebootCheckReq,
    ) -> io::Result<BootSoftRebootCheckResp> {
        Err(io::Error::other("unused"))
    }
    fn soft_reboot_prepare(
        &mut self,
        _req: &BootSoftRebootPrepareReq,
    ) -> io::Result<BootSoftRebootPrepareResp> {
        Err(io::Error::other("unused"))
    }
    fn advance_repo_generation(
        &mut self,
        req: &BootAdvanceRepoGenReq,
    ) -> io::Result<SecurityStateRecord> {
        self.security_state
            .advance_repo_generation(&req.repo_id, req.repo_generation, self.now)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        Ok(self.security_state.clone())
    }
}

impl PacmanBackend for MockPacmanBackend {
    fn now_unix_secs(&self) -> u64 {
        self.now
    }

    fn is_live_host(&self, _root_dir: &Path) -> bool {
        self.live_host
    }

    fn materialize_rootfs_volume(
        &mut self,
        volume_id: &str,
        _manifest: &CatalogDdiManifestV4,
        expected_archive_root_hex: &str,
        _raw_bytes: &[u8],
    ) -> Result<(), String> {
        self.materialized
            .push((volume_id.to_string(), expected_archive_root_hex.to_string()));
        Ok(())
    }

    fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<ExtRefreshResp, String> {
        if self.fail_next_refresh {
            self.fail_next_refresh = false;
            return Err(format!("injected EXT_IOC_REFRESH({class}) failure"));
        }
        self.refreshed.push(class);
        let dir = match class {
            ExtensionClass::Sysext => self.sys_root.join("var/lib/extensions"),
            ExtensionClass::Confext => self.sys_root.join("var/lib/confexts"),
        };
        let reject_name = self.reject_next_ext.take();
        let mut active = Vec::new();
        let mut rejected = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir()
                    && let Ok(sub) = fs::read_dir(&p)
                {
                    for f in sub.flatten() {
                        let fp = f.path();
                        if fp.to_string_lossy().ends_with(".manifest.json")
                            && let Ok(bytes) = fs::read(&fp)
                            && let Ok(man) = CatalogDdiManifestV4::parse(&bytes)
                        {
                            if reject_name.as_deref() == Some(man.slug.as_str()) {
                                rejected.push(ExtCandidateInfo {
                                    name: man.slug.clone(),
                                    version: Some(man.version.clone()),
                                    path: fp.display().to_string(),
                                    source_dir: dir.display().to_string(),
                                    selected: true,
                                    merged: false,
                                    verified: false,
                                    rejection_reason: Some("injected kernel policy rejection".into()),
                                    scope: Vec::new(),
                                    reload_manager: false,
                                    root_digest_sha384: Some(man.root_digest_sha384.clone()),
                                    publisher: Some(man.publisher.clone()),
                                });
                            } else {
                                active.push(ActiveExtInfo {
                                    name: man.slug,
                                    version: man.version,
                                    path: fp.display().to_string(),
                                    source_dir: dir.display().to_string(),
                                    hierarchies: vec![match class {
                                        ExtensionClass::Sysext => "/usr".into(),
                                        ExtensionClass::Confext => "/etc".into(),
                                    }],
                                    scope: Vec::new(),
                                    reload_manager: false,
                                    root_digest_sha384: man.root_digest_sha384,
                                    publisher: man.publisher,
                                });
                            }
                        }
                    }
                }
            }
        }
        Ok(ExtRefreshResp {
            class,
            active,
            rejected,
            reload_manager_requested: false,
        })
    }
}

fn dir_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                out.insert(
                    e.file_name().to_string_lossy().into_owned(),
                    fs::read(&p).unwrap_or_default(),
                );
            }
        }
    }
    out
}

#[test]
fn ddi_native_pacman_full_lifecycle_rollback_isolation_and_ab_upgrade() {
    let work = temp_test_dir("pacman-lifecycle");
    let sys_root = work.join("sysroot");
    let usr_dir = sys_root.join("usr");
    let esp_dir = sys_root.join("boot");
    let user_home = work.join("home-alice");
    let repo_gen1 = work.join("repo-gen1");
    let repo_gen2 = work.join("repo-gen2");
    let repo_gen3 = work.join("repo-gen3");
    let local_pkg_dir = work.join("local-ddi");
    for d in [
        &usr_dir,
        &esp_dir,
        &user_home,
        &repo_gen1,
        &repo_gen2,
        &repo_gen3,
        &local_pkg_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    // Seed read-only `/usr` sentinel and lock permissions (`0555`) to enforce immutable `/usr`!
    fs::write(usr_dir.join("sentinel.txt"), b"immutable-usr-base").unwrap();
    let usr_before = dir_snapshot(&usr_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&usr_dir, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let auth = DualPqcTestAuthority::new(0x55);
    let trust_path = sys_root.join("etc/os-trust/os.trust.json");
    fs::create_dir_all(trust_path.parent().unwrap()).unwrap();
    fs::write(&trust_path, &auth.trust_bytes).unwrap();

    // Populate Repo Gen 2 (primary active repo).
    let p_base_1 = auth.write_signed_ddi(
        &repo_gen2,
        "base",
        "1.0.0",
        DdiKind::Rootfs,
        1,
        &[("/usr/bin/init", b"\0asm\x01\0\0\0")],
        &[],
        &[],
        vec![],
    );
    let mut p_linux_1 = auth.write_signed_ddi(
        &repo_gen2,
        "linux",
        "1.0.0",
        DdiKind::Boot,
        1,
        &[("/boot/marker", b"k1")],
        &[],
        &[],
        vec![],
    );
    let (k1_file, k1_sig, i1_file, i1_sig) =
        auth.write_signed_kernel_and_initrd(&repo_gen2, "kernel-1.json", "initrd-1.img", "1.0.0", b"i1");
    p_linux_1.kernel_file = Some(k1_file);
    p_linux_1.kernel_sig_file = Some(k1_sig);
    p_linux_1.initramfs_file = Some(i1_file);
    p_linux_1.initramfs_sig_file = Some(i1_sig);

    let p_libpcre = auth.write_signed_ddi(
        &repo_gen2,
        "libpcre-ext",
        "1.2.0",
        DdiKind::Sysext,
        1,
        &[
            ("/usr/lib/libpcre.wasm", b"\0asm\x01\0\0\0"),
            (
                "/usr/lib/extension-release.d/extension-release.libpcre-ext",
                b"ID=os\nARCHITECTURE=wasm32\n",
            ),
        ],
        &[],
        &[],
        vec![],
    );
    let p_rg_1 = auth.write_signed_ddi(
        &repo_gen2,
        "ripgrep",
        "14.1.0",
        DdiKind::Sysext,
        1,
        &[
            ("/usr/bin/rg", b"\0asm\x01\0\0\0"),
            (
                "/usr/lib/extension-release.d/extension-release.ripgrep",
                b"ID=os\nARCHITECTURE=wasm32\n",
            ),
        ],
        &["libpcre-ext>=1.0.0"],
        &[],
        vec![],
    );
    let p_confext = auth.write_signed_ddi(
        &repo_gen2,
        "net-tuning",
        "1.0.0",
        DdiKind::Confext,
        1,
        &[
            ("/etc/sysctl.d/99-net.conf", b"net.ipv4.ip_forward=0\n"),
            (
                "/etc/extension-release.d/extension-release.net-tuning",
                b"ID=os\nARCHITECTURE=wasm32\n",
            ),
        ],
        &[],
        &[],
        vec![],
    );
    let p_app_1 = auth.write_signed_ddi(
        &repo_gen2,
        "notes-app",
        "1.0.0",
        DdiKind::App,
        1,
        &[("/app/bin/notes.wasm", b"\0asm\x01\0\0\0")],
        &[],
        &[],
        vec![AppEntrypoint {
            name: "notes".into(),
            path: "/app/bin/notes.wasm".into(),
            args: vec![],
        }],
    );
    // Resolver-only conflict/cycle descriptors (rejected before DDI fetch/verify).
    let make_resolver_only_desc = |name: &str, deps: &[&str], conflicts: &[&str]| PackageDescriptor {
        name: name.into(),
        version: "1.0.0".into(),
        arch: "wasm32".into(),
        ddi_kind: DdiKind::Sysext,
        role: PackageTargetRole::Sysext,
        scope: CatalogScope::OfficialPublic,
        manifest_sha384: sha384_hex(format!("m-{name}").as_bytes()),
        root_sha384: sha384_hex(format!("r-{name}").as_bytes()),
        raw_file: Some(format!("{name}_1.0.0.raw")),
        manifest_file: Some(format!("{name}_1.0.0.manifest.json")),
        sig_file: Some(format!("{name}_1.0.0.sig.json")),
        delegation_file: None,
        kernel_file: None,
        kernel_sig_file: None,
        initramfs_file: None,
        initramfs_sig_file: None,
        raw_size_bytes: 0,
        user_installable: false,
        release_seq: Some(1),
        description: Some(format!("{name} resolver test pkg")),
        depends: deps.iter().map(|s| (*s).to_string()).collect(),
        provides: vec![],
        conflicts: conflicts.iter().map(|s| (*s).to_string()).collect(),
        replaces: vec![],
        files: vec![],
        entrypoints: vec![],
        declared_grants: vec![],
    };
    let p_conflict = make_resolver_only_desc("alt-grep", &[], &["ripgrep"]);
    let p_cyc_a = make_resolver_only_desc("cyc-a", &["cyc-b"], &[]);
    let p_cyc_b = make_resolver_only_desc("cyc-b", &["cyc-a"], &[]);
    auth.write_signed_repo_index(
        &repo_gen2,
        "core",
        2,
        TEST_NOW,
        TEST_NOW + 86_400,
        vec![
            p_base_1.clone(),
            p_linux_1,
            p_libpcre.clone(),
            p_rg_1,
            p_confext,
            p_app_1,
            p_conflict,
            p_cyc_a,
            p_cyc_b,
        ],
    );

    // Populate Repo Gen 1 (validly signed OLDER generation for anti-rollback test).
    auth.write_signed_repo_index(
        &repo_gen1,
        "core",
        1,
        TEST_NOW,
        TEST_NOW + 86_400,
        vec![p_base_1],
    );

    // Populate Repo Gen 3 (upgraded A/B base 2.0.0 + linux 2.0.0 + ripgrep 14.2.0).
    let p_base_2 = auth.write_signed_ddi(
        &repo_gen3,
        "base",
        "2.0.0",
        DdiKind::Rootfs,
        2,
        &[("/usr/bin/init", b"\0asm\x01\0\0\0v2")],
        &[],
        &[],
        vec![],
    );
    let p_base_2_root = p_base_2.root_sha384.clone();
    let mut p_linux_2 = auth.write_signed_ddi(
        &repo_gen3,
        "linux",
        "2.0.0",
        DdiKind::Boot,
        2,
        &[("/boot/marker", b"k2")],
        &[],
        &[],
        vec![],
    );
    let (k2_file, k2_sig, i2_file, i2_sig) =
        auth.write_signed_kernel_and_initrd(&repo_gen3, "kernel-2.json", "initrd-2.img", "2.0.0", b"i2");
    p_linux_2.kernel_file = Some(k2_file);
    p_linux_2.kernel_sig_file = Some(k2_sig);
    p_linux_2.initramfs_file = Some(i2_file);
    p_linux_2.initramfs_sig_file = Some(i2_sig);
    // Copy unchanged libpcre-ext 1.2.0 artifacts into repo_gen3 without re-signing.
    for suffix in ["raw", "manifest.json", "sig.json"] {
        let fname = format!("libpcre-ext_1.2.0.{suffix}");
        fs::copy(repo_gen2.join(&fname), repo_gen3.join(&fname)).unwrap();
    }
    let p_libpcre_3 = p_libpcre.clone();
    let p_rg_2 = auth.write_signed_ddi(
        &repo_gen3,
        "ripgrep",
        "14.2.0",
        DdiKind::Sysext,
        2,
        &[("/usr/bin/rg", b"\0asm\x01\0\0\0v2")],
        &["libpcre-ext>=1.0.0"],
        &[],
        vec![],
    );
    auth.write_signed_repo_index(
        &repo_gen3,
        "core",
        3,
        TEST_NOW,
        TEST_NOW + 86_400,
        vec![p_base_2, p_linux_2, p_libpcre_3, p_rg_2],
    );

    // Local standalone DDI for `-U`.
    let _local_pkg = auth.write_signed_ddi(
        &local_pkg_dir,
        "custom-tool",
        "1.0.0",
        DdiKind::Sysext,
        1,
        &[("/usr/bin/custom-tool", b"\0asm\x01\0\0\0")],
        &[],
        &[],
        vec![],
    );

    let conf_path = sys_root.join("etc/pacman.conf");
    let write_conf = |repo_dir: &Path| {
        let body = format!(
            "[options]\nTrustFile = {}\nMetadataTtlSecs = 86400\n\n[core]\nScope = official_public\nServer = file://{}\n",
            trust_path.display(),
            repo_dir.display()
        );
        fs::write(&conf_path, body).unwrap();
    };
    write_conf(&repo_gen2);

    let mut be = MockPacmanBackend::new(sys_root.clone());
    let run_pac = |be: &mut MockPacmanBackend, extra: &[&str], now: u64| {
        be.now = now;
        let mut args: Vec<String> = extra.iter().map(|s| (*s).to_string()).collect();
        args.extend([
            "--config".into(),
            conf_path.display().to_string(),
            "--root".into(),
            sys_root.display().to_string(),
            "--esp".into(),
            esp_dir.display().to_string(),
            "--user-home".into(),
            user_home.display().to_string(),
        ]);
        pacman::run_with(&args, be)
    };

    // 1. Forbidden bypass flags exit 2; `--now` is also refused on production CLI!
    for bad_flag in ["--no-verify", "--ignore-ttl", "--allow-downgrade", "--force"] {
        let (_, _, code) = run_pac(&mut be, &["-S", bad_flag, "ripgrep"], TEST_NOW + 10);
        assert_eq!(code, 2, "bypass flag {bad_flag} must exit 2");
    }
    let (_, _, now_code) = run_pac(&mut be, &["-Sy", "--now", "1"], TEST_NOW + 10);
    assert_eq!(now_code, 2, "--now must not be accepted on production CLI");

    // 2. `-Sy` syncs Gen 2 and advances out-of-`/var` `min_repo_generation["core"] = 2`.
    let (out, err, code) = run_pac(&mut be, &["-Sy"], TEST_NOW + 10);
    assert_eq!(code, 0, "-Sy failed: err={err:?}");
    assert!(out.unwrap().contains("gen=2"));
    assert_eq!(be.security_state.min_repo_generation_for("core"), 2);

    // 3. Rollback attack: point repo to validly signed Gen 1 -> REJECTED! Even after wiping `/var/lib/pacman/sync`!
    write_conf(&repo_gen1);
    let _ = fs::remove_dir_all(sys_root.join("var/lib/pacman/sync"));
    let (_, rb_err, rb_code) = run_pac(&mut be, &["-Sy"], TEST_NOW + 20);
    assert_ne!(rb_code, 0, "lower repo_generation must be rejected");
    assert!(
        rb_err.unwrap_or_default().contains("rollback rejected"),
        "expected rollback rejection error"
    );

    // Restore Gen 2 and re-sync cleanly, then verify expired index fails closed!
    write_conf(&repo_gen2);
    let (_, _, code) = run_pac(&mut be, &["-Sy"], TEST_NOW + 30);
    assert_eq!(code, 0);
    let (_, exp_err, exp_code) = run_pac(&mut be, &["-Sy"], TEST_NOW + 200_000);
    assert_ne!(exp_code, 0, "expired index must be rejected");
    assert!(exp_err.unwrap_or_default().contains("expired"));

    // 4. `-Ss` searches synced repo index.
    let (ss_out, _, ss_code) = run_pac(&mut be, &["-Ss", "ripgrep"], TEST_NOW + 40);
    assert_eq!(ss_code, 0);
    assert!(ss_out.unwrap().contains("core/ripgrep 14.1.0"));

    // 5. Cycle & conflict detection reject before touching disk.
    let (_, cyc_err, cyc_code) = run_pac(&mut be, &["-S", "cyc-a"], TEST_NOW + 45);
    assert_ne!(cyc_code, 0);
    assert!(cyc_err.unwrap_or_default().contains("cycle"));
    let (_, conf_err, conf_code) = run_pac(&mut be, &["-S", "ripgrep", "alt-grep"], TEST_NOW + 46);
    assert_ne!(conf_code, 0);
    assert!(conf_err.unwrap_or_default().contains("conflict"));

    // 6. Transactional rollback when `EXT_IOC_REFRESH` fails OR returns a rejected extension!
    be.fail_next_refresh = true;
    let (_, fail_err, fail_code) = run_pac(&mut be, &["-S", "ripgrep"], TEST_NOW + 50);
    assert_ne!(fail_code, 0);
    assert!(fail_err.unwrap_or_default().contains("rolled back"));
    assert!(
        !sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.1.0.raw")
            .exists(),
        "rollback must delete staged/published ripgrep DDI"
    );
    assert!(
        !sys_root
            .join("var/lib/extensions/libpcre-ext.v/libpcre-ext_1.2.0.raw")
            .exists(),
        "rollback must delete transitive dep DDI"
    );

    // 6b. Kernel returns Ok(ExtRefreshResp) with `ripgrep` in `rejected` -> MUST rollback!
    be.reject_next_ext = Some("ripgrep".into());
    let (_, rej_err, rej_code) = run_pac(&mut be, &["-S", "ripgrep"], TEST_NOW + 52);
    assert_ne!(rej_code, 0, "kernel-rejected extension must fail and roll back");
    let rej_msg = rej_err.unwrap_or_default();
    assert!(rej_msg.contains("rejected") && rej_msg.contains("rolled back"), "got: {rej_msg}");
    assert!(
        !sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.1.0.raw")
            .exists(),
        "kernel-rejected extension must be rolled back from /var/lib/extensions"
    );

    // 6c. Corrupt ESP `/boot/os-security-state.json` fails closed (NEVER silently falls open)!
    let esp_sec_path = esp_dir.join("os-security-state.json");
    let saved_esp_sec = fs::read(&esp_sec_path).unwrap();
    fs::write(&esp_sec_path, b"{not-valid-json").unwrap();
    let (_, corrupt_err, corrupt_code) = run_pac(&mut be, &["-S", "ripgrep"], TEST_NOW + 54);
    assert_ne!(corrupt_code, 0, "corrupt ESP security state must fail closed");
    assert!(corrupt_err.unwrap_or_default().contains("parse security state"));
    fs::write(&esp_sec_path, &saved_esp_sec).unwrap();

    // 7. `-S ripgrep net-tuning notes-app`: resolves transitive `libpcre-ext`, installs Sysext/Confext/App,
    //    refreshes overlays, writes RO `nodev,nosuid` app launcher, leaves `/usr` strictly immutable!
    be.refreshed.clear();
    let (_, err, code) = run_pac(
        &mut be,
        &["-S", "ripgrep", "net-tuning", "notes-app"],
        TEST_NOW + 60,
    );
    assert_eq!(code, 0, "-S failed: {err:?}");
    assert!(be.refreshed.contains(&ExtensionClass::Sysext));
    assert!(be.refreshed.contains(&ExtensionClass::Confext));
    assert!(
        sys_root
            .join("var/lib/extensions/libpcre-ext.v/libpcre-ext_1.2.0.raw")
            .is_file()
    );
    assert!(
        sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.1.0.raw")
            .is_file()
    );
    assert!(
        sys_root
            .join("var/lib/confexts/net-tuning.v/net-tuning_1.0.0.raw")
            .is_file()
    );
    assert!(
        sys_root
            .join("var/lib/apps/notes-app.v/notes-app_1.0.0.raw")
            .is_file()
    );
    let sys_launcher: AppLaunchDescriptor = serde_json::from_slice(
        &fs::read(sys_root.join("run/os/apps/notes-app.json")).unwrap(),
    )
    .unwrap();
    sys_launcher.validate().unwrap();
    assert!(!sys_launcher.user_scoped);
    assert!(sys_launcher.mount_policy.read_only);
    assert!(sys_launcher.mount_policy.nodev);
    assert!(sys_launcher.mount_policy.nosuid);
    assert!(!sys_launcher.mount_policy.mutates_usr);
    assert_eq!(dir_snapshot(&usr_dir), usr_before, "/usr MUST stay strictly immutable!");

    // 8. `--user` App install into `~/.local/share/os/apps`, rejecting Sysext!
    let (_, u_bad_err, u_bad_code) = run_pac(&mut be, &["-S", "--user", "ripgrep"], TEST_NOW + 70);
    assert_ne!(u_bad_code, 0);
    assert!(u_bad_err.unwrap_or_default().contains("user-installable App"));

    let (_, u_err, u_code) = run_pac(&mut be, &["-S", "--user", "notes-app"], TEST_NOW + 71);
    assert_eq!(u_code, 0, "-S --user notes-app failed: {u_err:?}");
    assert!(
        user_home
            .join(".local/share/os/apps/notes-app.v/notes-app_1.0.0.raw")
            .is_file()
    );
    let user_launcher: AppLaunchDescriptor = serde_json::from_slice(
        &fs::read(user_home.join(".local/share/os/apps/launchers/notes-app.json")).unwrap(),
    )
    .unwrap();
    user_launcher.validate().unwrap();
    assert!(user_launcher.user_scoped);

    // 9. `-Q`, `-Qi`, `-Ql`.
    let (q_out, _, q_code) = run_pac(&mut be, &["-Q"], TEST_NOW + 80);
    assert_eq!(q_code, 0);
    let q_txt = q_out.unwrap();
    assert!(q_txt.contains("local:os-base-1.0.0.conf"));
    assert!(q_txt.contains("ripgrep 14.1.0"));
    assert!(q_txt.contains("notes-app 1.0.0"));

    let (qi_out, _, qi_code) = run_pac(&mut be, &["-Qi", "ripgrep"], TEST_NOW + 81);
    assert_eq!(qi_code, 0);
    let qi_txt = qi_out.unwrap();
    assert!(qi_txt.contains("Manifest SHA384"));
    assert!(qi_txt.contains("Root SHA384"));
    assert!(qi_txt.contains("libpcre-ext>=1.0.0"));

    let (ql_out, _, ql_code) = run_pac(&mut be, &["-Ql", "ripgrep"], TEST_NOW + 82);
    assert_eq!(ql_code, 0);
    assert!(ql_out.unwrap().contains("ripgrep /usr/bin/rg"));

    // 10. `-R` reverse-dependency guard + clean uninstall.
    let (_, r_bad_err, r_bad_code) = run_pac(&mut be, &["-R", "libpcre-ext"], TEST_NOW + 90);
    assert_ne!(r_bad_code, 0);
    assert!(r_bad_err.unwrap_or_default().contains("required by ripgrep"));

    be.refreshed.clear();
    let (_, r_err, r_code) = run_pac(&mut be, &["-R", "ripgrep", "libpcre-ext"], TEST_NOW + 91);
    assert_eq!(r_code, 0, "-R failed: {r_err:?}");
    assert!(be.refreshed.contains(&ExtensionClass::Sysext));
    assert!(
        !sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.1.0.raw")
            .exists()
    );

    // 11. `-U` local signed DDI + tampered-signature rejection.
    let local_raw = local_pkg_dir.join("custom-tool_1.0.0.raw");
    let (_, u_ok_err, u_ok_code) = run_pac(
        &mut be,
        &["-U", &local_raw.display().to_string()],
        TEST_NOW + 100,
    );
    assert_eq!(u_ok_code, 0, "-U valid DDI failed: {u_ok_err:?}");
    assert!(
        sys_root
            .join("var/lib/extensions/custom-tool.v/custom-tool_1.0.0.raw")
            .is_file()
    );

    let tampered_raw = local_pkg_dir.join("tampered_1.0.0.raw");
    let mut raw_bytes = fs::read(&local_raw).unwrap();
    let last = raw_bytes.len() - 1;
    raw_bytes[last] ^= 0xff;
    fs::write(&tampered_raw, &raw_bytes).unwrap();
    fs::copy(
        local_pkg_dir.join("custom-tool_1.0.0.manifest.json"),
        local_pkg_dir.join("tampered_1.0.0.manifest.json"),
    )
    .unwrap();
    fs::copy(
        local_pkg_dir.join("custom-tool_1.0.0.sig.json"),
        local_pkg_dir.join("tampered_1.0.0.sig.json"),
    )
    .unwrap();
    let (_, t_err, t_code) = run_pac(
        &mut be,
        &["-U", &tampered_raw.display().to_string()],
        TEST_NOW + 101,
    );
    assert_ne!(t_code, 0, "tampered local DDI must be rejected");
    assert!(t_err.is_some());

    // 12. Atomic A/B `-Syu` upgrade + rollback!
    let (_, s_err, s_code) = run_pac(&mut be, &["-S", "base", "linux", "ripgrep"], TEST_NOW + 110);
    assert_eq!(s_code, 0, "seed base/linux/ripgrep v1: {s_err:?}");

    write_conf(&repo_gen3);
    // 12a. Inject refresh failure during `-Syu` -> atomic rollback restores ripgrep 14.1.0 & cleans staged 2.0.0!
    be.fail_next_refresh = true;
    let (_, syu_fail_err, syu_fail_code) = run_pac(&mut be, &["-Syu"], TEST_NOW + 120);
    assert_ne!(syu_fail_code, 0);
    assert!(syu_fail_err.unwrap_or_default().contains("rolled back"));
    assert!(
        sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.1.0.raw")
            .is_file(),
        "rollback must restore ripgrep 14.1.0"
    );
    assert!(
        !sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.2.0.raw")
            .exists(),
        "rollback must remove uncommitted ripgrep 14.2.0"
    );
    assert!(
        !be.boot_state.entries.contains_key("local:os-base-2.0.0.conf"),
        "rolled-back -Syu must not register boot tries for uncommitted A/B slot"
    );

    // 12b. Run `-Syu` cleanly -> materializes real CowFS A/B rootfs volume, stages ONE coherent
    //      BLS entry combining base 2.0.0 + linux 2.0.0 + signed initramfs, registers +3 tries
    //      while preserving blessed v1.0.0 fallback!
    be.materialized.clear();
    let (_, syu_err, syu_code) = run_pac(&mut be, &["-Syu"], TEST_NOW + 130);
    assert_eq!(syu_code, 0, "-Syu failed: {syu_err:?}");
    assert_eq!(be.security_state.min_repo_generation_for("core"), 3);
    assert!(
        be.materialized
            .iter()
            .any(|(v, r)| v == "os-slot-base-2.0.0" && r == &p_base_2_root),
        "A/B -Syu MUST materialize CowFS rootfs volume before switching boot default: {:?}",
        be.materialized
    );
    assert!(
        sys_root
            .join("var/lib/extensions/ripgrep.v/ripgrep_14.2.0.raw")
            .is_file()
    );
    assert!(
        sys_root
            .join("var/lib/machines/base.v/base_2.0.0.raw")
            .is_file()
    );
    // Blessed v1.0.0 fallback entry stays intact alongside ONE coherent newly registered +3 tries v2.0.0 entry!
    assert_eq!(
        be.boot_state.entries["local:os-base-1.0.0.conf"].status,
        BootAttemptStatus::Good
    );
    assert_eq!(
        be.boot_state.entries["local:os-base-2.0.0.conf"].tries_left,
        DEFAULT_BOOT_TRIES
    );
    assert!(
        !be.boot_state.entries.contains_key("local:os-linux-2.0.0.conf"),
        "base + linux must coalesce into ONE coherent BLS entry, not separate competing entries"
    );
    let bls2_text = fs::read_to_string(esp_dir.join("loader/entries/os-base-2.0.0.conf")).unwrap();
    let bls2 =
        parse_bls_entry_with_source(BlsEntrySource::Local, "os-base-2.0.0.conf", &bls2_text)
            .unwrap();
    assert!(bls2.cmdline().contains(&format!("os.usr={OS_USR_IMAGE_CURRENT}")));
    assert_eq!(bls2.linux, "/vmlinuz-linux-2.0.0");
    assert_eq!(bls2.initrd, vec!["/initramfs-linux-2.0.0.img".to_string()]);
    assert!(esp_dir.join("initramfs-linux-2.0.0.img.sig").is_file());
    let loader2 = parse_loader_conf(&fs::read_to_string(esp_dir.join("loader/loader.conf")).unwrap());
    assert_eq!(loader2.default.as_deref(), Some("os-base-2.0.0.conf"));
    assert_eq!(
        dir_snapshot(&usr_dir),
        usr_before,
        "/usr MUST remain 100% immutable across entire pacman lifecycle!"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&usr_dir, fs::Permissions::from_mode(0o755));
    }
    let _ = fs::remove_dir_all(&work);
}
