use super::amutable_layout::ActiveDmCowFsGroup;
use super::amutable_layout::ActiveRawBlockCowFsGroup;
use super::amutable_layout::seed_root_template_cowfs;
use super::boot_policy::extract_trusted_gui_digests;
use super::boot_policy::load_boot_profile;
use super::boot_policy::persist_boot_profile;
use super::boot_policy::populate_ephemeral_root_tmpfs;
use super::boot_policy::populate_stage1_tmpfs;
use super::esp::NativeEspReleaseBinding;
use super::esp::NativeResolvedStage1Esp;
use super::esp::native_fs_read_file;
use super::esp::resolve_native_stage1_esp_on_volume_with_entry;
use super::esp::resolve_native_stage1_esp_with_boot_state_entry;
use super::esp::resolve_native_uki_cowtree_root_pin;
use super::esp::write_file_on_vfs;
use super::loop_run::rebind_vblk_slot;
use super::*;
use crate::dev_backend::{build_native_dev_backend_with_vblk_and_dm, try_new_uuid_v4};
use crate::export_host::NativeExportBridge;
use crate::kernel_rpc::{LoadedImage, WakeBus};
use crate::mount_host::MountHostServer;
use crate::overlay::{NativeOverlayConfig, NativeOverlayRuntime};
use crate::pty::PtyTable;
use crate::release::{VerifiedReleaseBundle, compose_system_image_entries, image_to_vfs_entries};
use crate::signals::{NativeCgroupRuntime, SignalControl};
use abi::Errno;
use abi::contract::{Durability, InstanceIdentity, WriterModel, mount_flags};
use cowtree::{COWFS_FORMAT_VERSION, HeadStore, VolumeId, WriterMode};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice, open_archive_cowfs};
use os_image::Node;
use os_kernel::accounts::LocalAccountStore;
use os_kernel::proc_table::{LocalProcessTable, ReexecSpec};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use vfs::cgroupfs::{CgroupBridge, CgroupFs};
use vfs::debugfs::new_debugfs;
use vfs::devfs::{DefaultDeviceBackend, DevPtsFs, DevTmpFs};
use vfs::dmcrypt::{DmCryptRegistry, DmNodeManager};
use vfs::gui_headless::HeadlessHostAdapter;
use vfs::guidev::GuiDeviceRegistry;
use vfs::imagefs::ImageFs;
use vfs::loopdev::{LoopRegistry, parse_loop_device_path};
use vfs::memfs::MemFs;
use vfs::mqueue::MqueueFs;
use vfs::procfs::{EmptyProcProvider, ProcFs, ProcMetaSnapshot};
use vfs::securityfs::new_securityfs;
use vfs::sysfs::{RegistrySysFsProvider, new_sysfs};
use vfs::tundev::{TunPolicy, TunRegistry};
use vfs::unix_sock::UnixSocketTable;
use vfs::vblk::{CowfsMountOptions, VblkRegistry, VolumeDevice, is_non_block_tree_source};
use vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, MountedFs,
    OpenOptions, SetAttr, StartAnchor, Timespec, Vfs, WriteAt,
};

async fn open_disk_esp_volume(
    vblk: &VblkRegistry,
    clock: &Rc<dyn Fn() -> Timespec>,
    prefer_ro: bool,
) -> Result<(NativeEspVolume, bool, String, String, Option<String>), String> {
    let parts = vblk.list_partitions_for("vd0");
    let esp_guid = os_cowfs::GPT_TYPE_ESP.to_uuid_string();
    let alt_esp_guid = os_cowfs::GPT_TYPE_OS_ESP.to_uuid_string();
    let esp_matches: Vec<(String, Rc<dyn VolumeDevice>, String)> = parts
        .into_iter()
        .filter_map(|(name, _pnum, dev)| {
            let pm = dev.partition_meta()?;
            if pm.type_guid.eq_ignore_ascii_case(&esp_guid)
                || pm.type_guid.eq_ignore_ascii_case(&alt_esp_guid)
            {
                Some((name, dev, pm.unique_guid))
            } else {
                None
            }
        })
        .collect();
    if esp_matches.is_empty() {
        return Err("GPT disk image has no EFI System Partition (C12A7328-F81F-11D2-BA4B-00A0C93EC93B)".into());
    }
    if esp_matches.len() > 1 {
        return Err(format!(
            "GPT disk image has {} EFI System Partitions (ambiguous ESP; refusing to boot)",
            esp_matches.len()
        ));
    }
    let (esp_slot, esp_dev, esp_partuuid) = esp_matches.into_iter().next().unwrap();
    let probe = os_cowfs::probe_block_device(Rc::clone(&esp_dev), &esp_slot, Rc::clone(clock))
        .await
        .map_err(|e| format!("probe ESP partition /dev/{esp_slot}: {e:?}"))?;
    let effective_ro = prefer_ro || esp_dev.is_read_only();
    match probe.fstype.as_deref() {
        Some("vfat") => {
            let backing = Rc::new(
                os_cowfs::VolumeDeviceBlockBacking::new(esp_dev)
                    .map_err(|e| format!("open vfat ESP backing /dev/{esp_slot}: {e:?}"))?,
            );
            let vfat = Rc::new(
                os_cowfs::VfatFs::open(backing, effective_ro, Rc::clone(clock))
                    .await
                    .map_err(|e| format!("open FAT32 ESP /dev/{esp_slot}: {e:?}"))?,
            );
            Ok((
                NativeEspVolume::Vfat(vfat),
                effective_ro,
                format!("/dev/{esp_slot}"),
                esp_slot,
                Some(esp_partuuid),
            ))
        }
        Some("cowfs") => {
            let backing = Rc::new(
                os_cowfs::VolumeDeviceBlockBacking::new(esp_dev)
                    .map_err(|e| format!("open cowfs ESP backing /dev/{esp_slot}: {e:?}"))?,
            );
            let store = os_cowfs::open_block_store(backing)
                .await
                .map_err(|e| format!("open cowfs ESP block store /dev/{esp_slot}: {e:?}"))?;
            let vid = store.volume_id();
            let mode = if effective_ro {
                CowFsOpenMode::ReadOnly
            } else {
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
            };
            let cfg = CowFsConfig::local_native(Rc::clone(clock));
            let fs = Rc::new(
                CowFs::open(Rc::new(store.clone()), Rc::new(store), vid, mode, cfg)
                    .await
                    .map_err(|e| format!("open cowfs ESP /dev/{esp_slot}: {e:?}"))?,
            );
            Ok((
                NativeEspVolume::RawCowfs(fs),
                effective_ro,
                format!("/dev/{esp_slot}"),
                esp_slot,
                Some(esp_partuuid),
            ))
        }
        other => Err(format!(
            "unsupported ESP filesystem {:?} on /dev/{esp_slot} (expected vfat or cowfs)",
            other
        )),
    }
}

async fn write_run_os_root_metadata(
    run_m: &MemFs,
    vol_uuid: &str,
    forked_from: Option<String>,
    base_epoch: u64,
    ephemeral_if_unmodified: bool,
    writer_mode: &str,
    first_seeded: bool,
    mounted_at: u64,
) {
    let mut rcred = Cred::root();
    rcred.umask = 0;
    let root_meta_json = serde_json::to_vec_pretty(&json!({
        "fstype": "cowfs",
        "volume_uuid": vol_uuid,
        "forked_from": forked_from,
        "base_epoch": base_epoch,
        "ephemeral_if_unmodified": ephemeral_if_unmodified,
        "writer_mode": writer_mode,
        "first_boot_seeded": first_seeded,
        "mounted_at": mounted_at,
    }))
    .unwrap_or_default();
    let os_dir = match run_m.lookup(&rcred, &run_m.root(), "os").await {
        Ok(e) => Ok(e.handle),
        Err(_) => run_m
            .mkdir(&rcred, &run_m.root(), "os", 0o755)
            .await
            .map(|e| e.handle),
    };
    if let Ok(os_h) = os_dir {
        let _ = run_m.unlink(&rcred, &os_h, "root").await;
        let mut o = OpenOptions::new();
        o.write(true).create(true).truncate(true);
        if let Ok((ent, open)) = run_m.create(&rcred, &os_h, "root", 0o444, &o).await {
            let _ = run_m
                .write_at(&open, &root_meta_json, WriteAt::Offset(0))
                .await;
            let _ = run_m.release(&open).await;
            let _ = run_m
                .setattr(
                    &rcred,
                    &ent.handle,
                    &SetAttr {
                        mode: Some(0o444),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                )
                .await;
        }
    }
}

async fn unlock_stage1_rd_luks_devices(
    vfs: &Vfs,
    vblk: &VblkRegistry,
    dm_reg: &DmCryptRegistry,
    esp_fs: &dyn Filesystem,
    clock: &Rc<dyn Fn() -> Timespec>,
    cmdline: &str,
    luks_passphrases: &[zeroize::Zeroizing<Vec<u8>>],
    read_only: bool,
) -> Result<(), String> {
    let entries = abi::boot::parse_rd_luks_from_cmdline(cmdline);
    if entries.is_empty() {
        return Ok(());
    }
    let root_cred = Cred::root();
    let mut statuses: std::collections::BTreeMap<String, abi::boot::CryptMappingStatus> =
        std::collections::BTreeMap::new();
    let mut opened_mappers: Vec<String> = Vec::new();

    for (raw_spec, mapper_name) in entries {
        let target_id = raw_spec
            .strip_prefix("UUID=")
            .or_else(|| raw_spec.strip_prefix("PARTUUID="))
            .unwrap_or(&raw_spec);
        let mut matched: Option<(String, Rc<dyn VolumeDevice>)> = None;
        for (slot, _pnum, dev) in vblk.list_partitions_for("vd0") {
            let partuuid_matches = dev
                .partition_meta()
                .is_some_and(|pm| pm.unique_guid.eq_ignore_ascii_case(target_id));
            let probe = os_cowfs::probe_block_device(Rc::clone(&dev), &slot, Rc::clone(clock))
                .await
                .ok();
            let uuid_matches = probe
                .as_ref()
                .and_then(|p| p.uuid.as_deref())
                .is_some_and(|u| u.eq_ignore_ascii_case(target_id));
            if partuuid_matches || uuid_matches {
                matched = Some((slot, dev));
                break;
            }
        }
        let Some((part_slot, part_dev)) = matched else {
            for name in opened_mappers.iter().rev() {
                let _ = dm_reg.remove_mapping(&root_cred, name).await;
            }
            return Err(format!(
                "Stage 1 rd.luks.name={raw_spec}={mapper_name}: no matching GPT LUKS2 partition found"
            ));
        };

        // Read bounded LUKS2 header + keyslot area (<= 16 MiB) for offline KDF unlock.
        let part_size = part_dev
            .size_bytes()
            .ok_or_else(|| format!("partition /dev/{part_slot} has unknown size"))?;
        let hdr_window = part_size.min(16 * 1024 * 1024) as usize;
        let mut hdr_buf = vec![0u8; hdr_window];
        os_cowfs::read_raw_exact(&*part_dev, 0, &mut hdr_buf)
            .await
            .map_err(|e| format!("read LUKS2 header on /dev/{part_slot}: {e:?}"))?;

        let mut candidates: Vec<zeroize::Zeroizing<Vec<u8>>> = luks_passphrases.to_vec();
        if candidates.is_empty() {
            let key_file_name = format!("{mapper_name}.key");
            if let Ok(key_bytes) =
                native_fs_read_file(esp_fs, &["cryptsetup-keys.d", &key_file_name]).await
                && !key_bytes.is_empty()
                && key_bytes.len() <= 64 * 1024
            {
                candidates.push(zeroize::Zeroizing::new(key_bytes));
            }
        }
        if candidates.is_empty() {
            for name in opened_mappers.iter().rev() {
                let _ = dm_reg.remove_mapping(&root_cred, name).await;
            }
            return Err(format!(
                "Stage 1 rd.luks.name={raw_spec}={mapper_name}: LUKS2 passphrase/keyfile required"
            ));
        }

        let mut unlocked_opt = None;
        for pass in &candidates {
            let mut cursor = std::io::Cursor::new(&hdr_buf[..]);
            if let Ok(unlocked) = os_luks2::open_from_reader(
                &mut cursor,
                pass.as_slice(),
                &os_luks2::kdf::KdfLimits::default(),
            ) {
                unlocked_opt = Some(unlocked);
                break;
            }
        }
        let Some(mut unlocked) = unlocked_opt else {
            for name in opened_mappers.iter().rev() {
                let _ = dm_reg.remove_mapping(&root_cred, name).await;
            }
            return Err(format!(
                "Stage 1 LUKS2 unlock failed for '{mapper_name}' on /dev/{part_slot}: wrong passphrase or corrupted header"
            ));
        };
        if unlocked.info.data_size.is_none() || unlocked.info.data_size == Some(0) {
            let data_sz = part_size
                .checked_sub(unlocked.info.data_offset)
                .ok_or_else(|| format!("LUKS2 data_offset exceeds /dev/{part_slot} size"))?;
            unlocked.info.data_size = Some(data_sz);
        }

        let dev_path = format!("/dev/{part_slot}");
        let open_flags = if read_only {
            abi::O_RDONLY | abi::O_NOFOLLOW
        } else {
            abi::O_RDWR | abi::O_NOFOLLOW
        };
        let fd = vfs
            .openat(1, StartAnchor::Root, &dev_path, open_flags, 0)
            .await
            .map_err(|e| format!("open {dev_path} for dm-crypt '{mapper_name}': {e:?}"))?;
        let file_ref = vfs
            .get_file(1, fd)
            .map_err(|e| format!("resolve FileRef for {dev_path}: {e:?}"))?;
        let _ = vfs.close(1, fd).await;

        let status = match dm_reg
            .create_mapping_from_unlocked(
                &root_cred,
                file_ref,
                mapper_name.clone(),
                dev_path.clone(),
                unlocked,
                read_only,
            )
            .await
        {
            Ok(st) => st,
            Err(e) => {
                for name in opened_mappers.iter().rev() {
                    let _ = dm_reg.remove_mapping(&root_cred, name).await;
                }
                return Err(format!(
                    "create /dev/mapper/{mapper_name} over {dev_path}: {e:?}"
                ));
            }
        };
        opened_mappers.push(mapper_name.clone());
        statuses.insert(mapper_name, status);
    }

    let _ = vfs.mkdirat(1, StartAnchor::Root, "/run/crypttab", 0o755).await;
    let status_bytes = serde_json::to_vec_pretty(&statuses)
        .map_err(|e| format!("serialize crypttab status: {e}"))?;
    write_file_on_vfs(vfs, abi::boot::CRYPTTAB_STATUS_PATH, &status_bytes, 0o444)
        .await
        .map_err(|e| format!("write {}: {e:?}", abi::boot::CRYPTTAB_STATUS_PATH))?;
    Ok(())
}

impl KernelActor {
    /// Bootstrap Stage 1 (`initramfs`) VFS, local `/dev`, `/proc`, `/run`, `NativeSqliteHeadStore`,
    /// `NativePackStore`, and PID 1 (`early_init`) completely offline.
    #[allow(clippy::too_many_arguments)]
    pub async fn boot_stage1(
        instance_id: String,
        state_dir: PathBuf,
        release: VerifiedReleaseBundle,
        boot_profile: NativeBootProfile,
        writer_override: Option<NativeWriterMode>,
        wake: Arc<WakeBus>,
        ptys: Arc<PtyTable>,
        netd_config: crate::netd::NativeNetdConfig,
        overlay_config: NativeOverlayConfig,
        tpm2_device: String,
        gui_event_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::gui_host::NativeGuiEvent>>,
    ) -> Result<(Self, Arc<SignalControl>, LoadedImage), String> {
        Self::boot_stage1_with_disk(
            instance_id,
            state_dir,
            release,
            boot_profile,
            writer_override,
            wake,
            ptys,
            netd_config,
            overlay_config,
            tpm2_device,
            None,
            Vec::new(),
            None,
            None,
            gui_event_tx,
        )
        .await
    }

    /// Bootstrap Stage 1 (`initramfs`) optionally backed by a partitioned raw GPT `--disk-image`
    /// (with Stage 0 GPT ESP discovery for both `vfat` FAT32 and `os-cowfs` ESPs, plus Stage 1
    /// `rd.luks.name=` LUKS2 root unlock) and optional explicit `--boot-entry <ID>` selection.
    #[allow(clippy::too_many_arguments)]
    pub async fn boot_stage1_with_disk(
        instance_id: String,
        state_dir: PathBuf,
        release: VerifiedReleaseBundle,
        mut boot_profile: NativeBootProfile,
        writer_override: Option<NativeWriterMode>,
        wake: Arc<WakeBus>,
        ptys: Arc<PtyTable>,
        netd_config: crate::netd::NativeNetdConfig,
        overlay_config: NativeOverlayConfig,
        tpm2_device: String,
        disk_image: Option<PathBuf>,
        luks_passphrases: Vec<zeroize::Zeroizing<Vec<u8>>>,
        boot_entry: Option<String>,
        stage1_fallback: Option<crate::boot_ctl::NativeStage1FallbackCtx>,
        gui_event_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::gui_host::NativeGuiEvent>>,
    ) -> Result<(Self, Arc<SignalControl>, LoadedImage), String> {
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("create state dir {}: {e}", state_dir.display()))?;
        let mut tpm_ctl =
            crate::tpm_ctl::NativeTpmCtlController::open(&tpm2_device, state_dir.clone())?;

        boot_profile = load_boot_profile(&state_dir, boot_profile, writer_override)?;

        let head_store = Rc::new(
            NativeSqliteHeadStore::open(&state_dir)
                .map_err(|e| format!("open NativeSqliteHeadStore: {e:?}"))?,
        );
        if !boot_profile.recovery
            && matches!(
                boot_profile.root,
                NativeRootSpec::CowFs { .. } | NativeRootSpec::Snapshot { .. }
            )
            && let Some(ver) = head_store
                .format_version()
                .await
                .map_err(|e| format!("read cowfs format_version: {e:?}"))?
            && ver != COWFS_FORMAT_VERSION
        {
            return Err(format!(
                "incompatible os-cowfs format_version {ver} (expected {COWFS_FORMAT_VERSION}): \
                 EPROTONOSUPPORT; refusing to mount or format (volume preserved untouched)"
            ));
        }
        let pack_store = Rc::new(
            NativePackStore::open(&state_dir)
                .map_err(|e| format!("open NativePackStore: {e:?}"))?,
        );

        let clock: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clock_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let ts = now_timespec();
            (ts.sec, ts.nsec)
        });
        let boot_ts = (clock)();

        // 1. Process table with PID 1 running `/init` (Stage 1 `early_init.wasm`).
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: instance_id.clone(),
                host: HOST_LABEL.to_string(),
            },
            boot_ts.sec,
        )));
        {
            let mut tbl = proc_table.borrow_mut();
            tbl.boot_init(HOST_LABEL, boot_ts.sec)
                .map_err(|e| format!("boot_init: {e}"))?;
            let _ = tbl
                .reexec(
                    HOST_LABEL,
                    1,
                    ReexecSpec {
                        path: "/init".to_string(),
                        argv: vec!["/init".to_string()],
                        env: vec![
                            "PATH=/usr/bin:/bin:/sbin".to_string(),
                            "OS_BOOT_STAGE=1".to_string(),
                        ],
                        cwd: Some("/".to_string()),
                        runtime: Some("wasmtime".to_string()),
                        cloud_access: false,
                        new_remote: None,
                    },
                    boot_ts.sec,
                )
                .map_err(|e| format!("reexec pid 1: {e}"))?;
        }

        // 2. Stage 1 `tmpfs` `/` populated from signed `Kind::Initramfs`.
        let stage1_fs = Rc::new(MemFs::new(
            FsId("tmpfs:stage1-initramfs".to_string()),
            1,
            0,
            0,
            0o755,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        populate_stage1_tmpfs(&stage1_fs, &release.initramfs, &release.blobs)
            .await
            .map_err(|e| format!("populate stage1 tmpfs: {e:?}"))?;
        {
            let mut rc = Cred::root();
            rc.umask = 0;
            let _ = stage1_fs.mkdir(&rc, &stage1_fs.root(), "sys", 0o555).await;
        }

        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock_pair)));

        // Shared registries used by system mounters & ioctls.
        let vblk = Rc::new(VblkRegistry::new());
        let loop_reg = LoopRegistry::new();
        #[allow(clippy::arc_with_non_send_sync)]
        let dm_reg = Arc::new(DmCryptRegistry::new());
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let gui_state = crate::gui_host::NativeGuiState::new(gui_event_tx.clone());
        let gui_sink = Rc::new(crate::gui_host::NativeGuiSinkAdapter::new(
            Rc::clone(&headless_gui),
            Rc::clone(&gui_state.pinned_fds),
            Rc::clone(&gui_state.in_flight_scenes),
            gui_event_tx,
            Arc::clone(&wake),
        ));
        let gui_reg = GuiDeviceRegistry::new(
            gui_sink as Rc<dyn os_gui_proto::GuiHostSink>,
            Rc::clone(&gui_caller),
        );
        let (overlay, tun_sink) = NativeOverlayRuntime::new(overlay_config, Arc::clone(&wake));
        let tun_reg = Rc::new(TunRegistry::with_policy(
            tun_sink,
            Rc::clone(&gui_caller),
            TunPolicy {
                allow_root_open: true,
            },
        ));
        overlay.bind_tun_registry(&tun_reg);
        let cowfs_mounts: CowFsMountList = Rc::new(RefCell::new(Vec::new()));
        let raw_cowfs_mounts: Rc<RefCell<Vec<NativeRawBlockCowFs>>> =
            Rc::new(RefCell::new(Vec::new()));
        let dm_cowfs_mounts: Rc<RefCell<Vec<crate::homed_ctl::DmCowFs>>> =
            Rc::new(RefCell::new(Vec::new()));
        let detached_dm_cowfs_to_close: Rc<RefCell<Vec<DetachedDmCowFs>>> =
            Rc::new(RefCell::new(Vec::new()));
        let boot_volatile_flag = Rc::new(Cell::new(boot_profile.volatile));
        let root_cowfs: RootCowFsCell = Rc::new(RefCell::new(None));
        let root_block_fs: Rc<RefCell<Option<Rc<dyn Filesystem>>>> = Rc::new(RefCell::new(None));
        let esp_cowfs_cell: RootCowFsCell = Rc::new(RefCell::new(None));
        let esp_volume_cell: Rc<RefCell<Option<NativeEspVolume>>> = Rc::new(RefCell::new(None));
        let esp_source_cell: Rc<RefCell<Option<(String, Option<String>)>>> =
            Rc::new(RefCell::new(None));
        let root_volume_uuid: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let sysroot_pin_ctx = NativeSysrootPinContext::default();

        let dev_backend = build_native_dev_backend_with_vblk_and_dm(
            loop_reg.clone(),
            gui_reg,
            Rc::clone(&vblk),
            Rc::clone(&tun_reg),
            Arc::clone(&dm_reg),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs".to_string()),
            1,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
            dev_backend,
        ));
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let tun_reg = Rc::clone(&dev_fs.backend().registry);

        // Seed `/dev/loop-control` (loop0..7 created on demand), `/dev/mapper/control`,
        // `/dev/display`, `/dev/input`, and placeholder `/dev/vd0` (attached to the native
        // head/pack store so `cowfsck` works before root mount!).
        {
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let dev_root = dev_fs.root();
            let _ = dev_fs
                .mknod(&root_cred, &dev_root, "loop-control", 0o660, "loop:control")
                .await;
            loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::loopdev::LoopNodeManager>);
            let _ = dev_fs.register_dm_devices();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::vblk::VblkNodeSync>);
            let _ = dev_fs
                .mknod(&root_cred, &dev_root, "display", 0o600, "gui:display")
                .await;
            let _ = dev_fs
                .mknod(&root_cred, &dev_root, "input", 0o600, "gui:input")
                .await;
            let _ = dev_fs.register_tun_device();
            if let Some(ref disk_path) = disk_image {
                let raw_file = Rc::new(
                    crate::gpt_disk::FileRawBlockDevice::open(disk_path, boot_profile.volatile)
                        .map_err(|e| {
                            format!("open --disk-image {}: {e}", disk_path.display())
                        })?,
                ) as Rc<dyn VolumeDevice>;
                let part_disk = Rc::new(
                    os_cowfs::PartitionableBlockDevice::new(
                        raw_file,
                        Rc::clone(&vblk),
                        "vd0",
                        Rc::clone(&clock),
                    )
                    .map_err(|e| format!("init GPT disk /dev/vd0: {e:?}"))?,
                );
                vblk.attach_named("vd0", Rc::clone(&part_disk) as Rc<dyn VolumeDevice>)
                    .map_err(|e| format!("attach GPT /dev/vd0: {e:?}"))?;
                let vd0_rdev = vblk
                    .registered_rdev("vd0")
                    .map_err(|e| format!("resolve GPT /dev/vd0 rdev: {e:?}"))?;
                dev_fs
                    .mknod(&root_cred, &dev_root, "vd0", 0o660, &vd0_rdev)
                    .await
                    .map_err(|e| format!("mknod GPT /dev/vd0: {e:?}"))?;
                let parts_resp = part_disk
                    .blk_reread_partitions("vd0")
                    .await
                    .map_err(|e| {
                        format!(
                            "parse GPT partition table on {}: {e:?}",
                            disk_path.display()
                        )
                    })?;
                if !parts_resp.has_gpt {
                    return Err(format!(
                        "disk image {} has no valid GPT partition table",
                        disk_path.display()
                    ));
                }
            } else {
                // Attach `/dev/vd0` to the unmounted store volume (if known) or store-wide probe device
                // so Stage 1 `early_init` -> `/bin/cowfsck volume:<uuid>` can invoke `COWFS_IOC_FSCK`
                // on `/dev/vd0` BEFORE mounting `/sysroot`!
                let initial_vol = match &boot_profile.root {
                    NativeRootSpec::CowFs {
                        volume_uuid: Some(u),
                        ..
                    }
                    | NativeRootSpec::Snapshot { volume_uuid: u, .. } => u.clone(),
                    _ => "unprovisioned".to_string(),
                };
                let pre_dev = Rc::new(CowFsVolumeDevice::unmounted(
                    VolumeId(initial_vol),
                    Rc::clone(&head_store),
                    Rc::clone(&pack_store),
                    WriterModel::Local,
                    Durability::TreeCommit,
                    Rc::clone(&clock),
                ));
                vblk.attach_named("vd0", pre_dev)
                    .map_err(|e| format!("attach initial /dev/vd0: {e:?}"))?;
                let vd0_rdev = vblk
                    .registered_rdev("vd0")
                    .map_err(|e| format!("resolve initial /dev/vd0 rdev: {e:?}"))?;
                dev_fs
                    .mknod(&root_cred, &dev_root, "vd0", 0o660, &vd0_rdev)
                    .await
                    .map_err(|e| format!("mknod initial /dev/vd0: {e:?}"))?;
            }
        }

        let run_fs = Rc::new(MemFs::new(
            FsId("tmpfs:run".to_string()),
            2,
            0,
            0,
            0o755,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));

        // Register async `FsType::Cowfs` mounter (handles `/dev/vd0`, `volume:<uuid>`,
        // `snapshot:<uuid>@<snap>`, `/dev/loopN` & `/dev/mapper/<name>` `.cowpack`,
        // `subvol=@home`, first-boot seeding!).
        {
            struct NativeDmArchiveReader(Arc<vfs::dmcrypt::DmCryptDevice>);
            impl cowtree::archive::ArchiveReader for NativeDmArchiveReader {
                fn size(&self) -> vfs::BoxFuture<'_, u64> {
                    let sz = self.0.data_size();
                    Box::pin(async move { Ok(sz) })
                }
                fn read_at<'a>(&'a self, offset: u64, len: usize) -> vfs::BoxFuture<'a, Vec<u8>> {
                    Box::pin(async move {
                        if len == 0 {
                            return Ok(Vec::new());
                        }
                        let mut buf = vec![0u8; len];
                        let mut done = 0usize;
                        while done < len {
                            let n = self
                                .0
                                .read_at(offset.saturating_add(done as u64), &mut buf[done..])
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

            let hs = Rc::clone(&head_store);
            let ps = Rc::clone(&pack_store);
            let clk = Rc::clone(&clock);
            let root_tpl = release.root_template.clone();
            let blobs = release.blobs.clone();
            let vblk_m = Rc::clone(&vblk);
            let dev_m = Rc::clone(&dev_fs);
            let run_m = Rc::clone(&run_fs);
            let loop_m = loop_reg.clone();
            let dm_m = Arc::clone(&dm_reg);
            let mounts_m = Rc::clone(&cowfs_mounts);
            let raw_mounts_m = Rc::clone(&raw_cowfs_mounts);
            let dm_mounts_m = Rc::clone(&dm_cowfs_mounts);
            let detached_dm_m = Rc::clone(&detached_dm_cowfs_to_close);
            let active_dm_groups: Rc<RefCell<HashMap<String, std::rc::Weak<ActiveDmCowFsGroup>>>> =
                Rc::new(RefCell::new(HashMap::new()));
            let active_raw_groups: Rc<
                RefCell<HashMap<String, std::rc::Weak<ActiveRawBlockCowFsGroup>>>,
            > = Rc::new(RefCell::new(HashMap::new()));
            let volatile_m = Rc::clone(&boot_volatile_flag);
            let root_cf_m = Rc::clone(&root_cowfs);
            let root_block_fs_m = Rc::clone(&root_block_fs);
            let esp_cf_m = Rc::clone(&esp_cowfs_cell);
            let root_uuid_m = Rc::clone(&root_volume_uuid);
            let root_pin_ctx_m = sysroot_pin_ctx.clone();
            let state_dir_m = state_dir.clone();
            let profile_m = boot_profile.clone();

            factory.register_async_system_mounter(
                FsType::Cowfs,
                move |cred, source, flags, data| {
                    let hs = Rc::clone(&hs);
                    let ps = Rc::clone(&ps);
                    let clk = Rc::clone(&clk);
                    let root_tpl = root_tpl.clone();
                    let blobs = blobs.clone();
                    let vblk_m = Rc::clone(&vblk_m);
                    let dev_m = Rc::clone(&dev_m);
                    let run_m = Rc::clone(&run_m);
                    let loop_m = loop_m.clone();
                    let dm_m = Arc::clone(&dm_m);
                    let mounts_m = Rc::clone(&mounts_m);
                    let raw_mounts_m = Rc::clone(&raw_mounts_m);
                    let dm_mounts_m = Rc::clone(&dm_mounts_m);
                    let detached_dm_m = Rc::clone(&detached_dm_m);
                    let active_dm_groups = Rc::clone(&active_dm_groups);
                    let active_raw_groups = Rc::clone(&active_raw_groups);
                    let volatile_m = Rc::clone(&volatile_m);
                    let root_cf_m = Rc::clone(&root_cf_m);
                    let root_block_fs_m = Rc::clone(&root_block_fs_m);
                    let esp_cf_m = Rc::clone(&esp_cf_m);
                    let root_uuid_m = Rc::clone(&root_uuid_m);
                    let root_pin_ctx_m = root_pin_ctx_m.clone();
                    let state_dir_m = state_dir_m.clone();
                    let mut profile_m = profile_m.clone();

                    Box::pin(async move {
                        if cred.identity.id != 0 {
                            return Err(Errno::EPERM);
                        }
                        if is_non_block_tree_source(&source) {
                            return Err(Errno::ENOTBLK);
                        }
                        let opts = CowfsMountOptions::parse(data.as_deref())?;
                        let ro = flags.rdonly || opts.ro;
                        let acquiring_sysroot = root_pin_ctx_m.is_acquiring_sysroot();

                        // Resolve `volume:<uuid>` against unlocked `/dev/mapper/*` and raw GPT
                        // `/dev/vdNpM` CowFS containers before falling back to SQLite `head_store`.
                        let mut source = source;
                        if let Some(target_uuid) = source.strip_prefix("volume:") {
                            let dm_cached = active_dm_groups
                                .borrow()
                                .iter()
                                .find_map(|(dm_name, weak)| {
                                    let g = weak.upgrade()?;
                                    (!g.fs.is_closed()
                                        && g.fs.volume_id().0.eq_ignore_ascii_case(target_uuid))
                                    .then(|| dm_name.clone())
                                });
                            if let Some(dm_name) = dm_cached {
                                source = format!("/dev/mapper/{dm_name}");
                            } else {
                                let mut resolved_dm = None;
                                for st in dm_m.list_devices() {
                                    if let Some(dm_dev) = dm_m.get_device(&st.name) {
                                        let mut magic = [0u8; 8];
                                        if dm_dev.read_at(0, &mut magic).await.unwrap_or(0) == 8
                                            && magic == os_cowfs::BLOCK_STORE_MAGIC
                                        {
                                            let backing = Rc::new(os_cowfs::DmCryptBlockBacking(
                                                Arc::clone(&dm_dev),
                                            ));
                                            if let Ok(store) = os_cowfs::open_block_store(backing).await
                                                && store.volume_id().0.eq_ignore_ascii_case(target_uuid)
                                            {
                                                resolved_dm = Some(st.name);
                                                break;
                                            }
                                        }
                                    }
                                }
                                if let Some(dm_name) = resolved_dm {
                                    source = format!("/dev/mapper/{dm_name}");
                                } else {
                                    let raw_cached = active_raw_groups
                                        .borrow()
                                        .iter()
                                        .find_map(|(slot, weak)| {
                                            let g = weak.upgrade()?;
                                            (!g.fs.is_closed()
                                                && g.fs
                                                    .volume_id()
                                                    .0
                                                    .eq_ignore_ascii_case(target_uuid))
                                            .then(|| slot.clone())
                                        });
                                    if let Some(slot) = raw_cached {
                                        source = format!("/dev/{slot}");
                                    } else {
                                        for (slot, _pnum, dev) in vblk_m.list_partitions_for("vd0") {
                                            if !dev.is_raw_block() {
                                                continue;
                                            }
                                            let mut magic = [0u8; 8];
                                            if os_cowfs::read_raw_exact(&*dev, 0, &mut magic)
                                                .await
                                                .is_ok()
                                                && magic == os_cowfs::BLOCK_STORE_MAGIC
                                                && let Ok(backing) =
                                                    os_cowfs::VolumeDeviceBlockBacking::new(dev)
                                                && let Ok(store) =
                                                    os_cowfs::open_block_store(Rc::new(backing)).await
                                                && store
                                                    .volume_id()
                                                    .0
                                                    .eq_ignore_ascii_case(target_uuid)
                                            {
                                                source = format!("/dev/{slot}");
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Case 1: `/dev/loopN` read-only `.cowpack` archive mount.
                        if let Some(loop_idx) = parse_loop_device_path(&source) {
                            if !ro {
                                return Err(Errno::EROFS);
                            }
                            let (file, _ro, _fmt, guard) = loop_m.acquire_mount(loop_idx, false)?;
                            let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                .with_subvol(&opts.subvol);
                            let reader = Rc::new(os_cowfs::FileRefArchiveReader(file));
                            let fs = Rc::new(
                                open_archive_cowfs(reader, format!("loop{loop_idx}"), cfg).await?,
                            );
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                &format!("loop{loop_idx}"),
                                None,
                                &opts.subvol,
                                &fs.current_head().root,
                            ) {
                                let _ = fs.close_clean().await;
                                drop(guard);
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) = verify_amutable_root_layout_errno(
                                    &fs,
                                    &format!("loop{loop_idx}"),
                                )
                                .await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                drop(guard);
                                return Err(errno);
                            }
                            let root = fs.root();
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_on_release(move || drop(guard)),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 1b: `/dev/mapper/<name>` dm-crypt mount: supports BOTH RW/RO
                        // `os-cowfs` block-store containers (`os_cowfs::DmCryptBlockBacking`,
                        // magic `OSCOWB1\0`, `#135`) — including simultaneous multi-subvolume
                        // mounts (`-o subvol=@`, `-o subvol=@home`, `-o subvol=@var`) — AND
                        // read-only `.cowpack` archives (`BOOT-R3-P1-02`).
                        if let Some(dm_name) = vfs::dmcrypt::parse_dm_device_path(&source) {
                            let existing_dm = active_dm_groups
                                .borrow()
                                .get(dm_name)
                                .and_then(std::rc::Weak::upgrade)
                                .filter(|g| !g.fs.is_closed());
                            if let Some(group) = existing_dm {
                                if !ro && opts.excl {
                                    return Err(Errno::EBUSY);
                                }
                                if !ro && group.fs.is_read_only() {
                                    return Err(Errno::EROFS);
                                }
                                let target_subvol =
                                    os_cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                                let view = group.fs.open_subvol_view(&target_subvol)?;
                                let effective_ro =
                                    ro || group.fs.is_subvol_read_only(&target_subvol);
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &format!("dm:{dm_name}"),
                                    None,
                                    &target_subvol,
                                    &group.fs.current_head().root,
                                ) {
                                    return Err(e);
                                }
                                let root = view.root();
                                let vol_dev = Rc::new(cowfs_volume_device_for_subvol(
                                    Rc::clone(&group.fs),
                                    &target_subvol,
                                ));
                                let holder = Rc::clone(&group);
                                let backing = Rc::new(
                                    MountBacking::new(view, FsType::Cowfs)
                                        .with_ceilings(effective_ro, false)
                                        .with_volume_device(vol_dev)
                                        .with_on_release(move || drop(holder)),
                                );
                                return Ok(MountedFs {
                                    backing,
                                    root,
                                    root_in_fs: format!("/{target_subvol}"),
                                });
                            }

                            let is_volatile = volatile_m.get();
                            let open_rw = if acquiring_sysroot {
                                !is_volatile && !dm_m.get_device(dm_name).is_some_and(|d| d.read_only())
                            } else {
                                !ro
                            };
                            let (dm_dev, dm_guard) = dm_m.acquire_mount(dm_name, open_rw)?;
                            let mut magic = [0u8; 8];
                            let n_magic = match dm_dev.read_at(0, &mut magic).await {
                                Ok(n) => n,
                                Err(e) => {
                                    drop(dm_guard);
                                    return Err(e);
                                }
                            };
                            if n_magic == 8 && magic == os_cowfs::BLOCK_STORE_MAGIC {
                                let backing =
                                    Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
                                let store = match os_cowfs::open_block_store(backing).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        drop(dm_guard);
                                        return Err(e);
                                    }
                                };
                                let vid = store.volume_id();
                                let mode = if !open_rw {
                                    CowFsOpenMode::ReadOnly
                                } else {
                                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                                };
                                let cfg = os_cowfs::apply_mount_subvol_options(
                                    CowFsConfig::local_native(Rc::clone(&clk)),
                                    &opts,
                                );
                                let fs = match CowFs::open(
                                    Rc::new(store.clone()),
                                    Rc::new(store.clone()),
                                    vid.clone(),
                                    mode,
                                    cfg,
                                )
                                .await
                                {
                                    Ok(f) => Rc::new(f),
                                    Err(e) => {
                                        drop(dm_guard);
                                        return Err(e);
                                    }
                                };
                                let active_subvol = fs.subvol().to_string();
                                let mounted_head = fs.current_head();
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &format!("dm:{dm_name}"),
                                    None,
                                    &active_subvol,
                                    &mounted_head.root,
                                ) {
                                    let _ = fs.close_clean().await;
                                    drop(dm_guard);
                                    return Err(e);
                                }
                                if acquiring_sysroot
                                    && let Err((errno, msg)) = verify_amutable_root_layout_errno(
                                        &fs,
                                        &format!("dm:{dm_name}"),
                                    )
                                    .await
                                {
                                    eprintln!("os-native: {msg}");
                                    let _ = fs.close_clean().await;
                                    drop(dm_guard);
                                    return Err(errno);
                                }
                                if acquiring_sysroot {
                                    match os_cowfs::fsck::verify_head(&store, &store, &mounted_head)
                                        .await
                                    {
                                        Ok(rep) if rep.ok => {}
                                        Ok(_) => {
                                            let _ = fs.close_clean().await;
                                            drop(dm_guard);
                                            return Err(Errno::EIO);
                                        }
                                        Err(e) => {
                                            let _ = fs.close_clean().await;
                                            drop(dm_guard);
                                            return Err(e);
                                        }
                                    }
                                    write_run_os_root_metadata(
                                        &run_m,
                                        &vid.0,
                                        fs.forked_from().map(|v| v.0),
                                        mounted_head.epoch,
                                        mounted_head.ephemeral_if_unmodified,
                                        if opts.excl { "exclusive" } else { "fork_on_busy" },
                                        false,
                                        (clk)().sec,
                                    )
                                    .await;
                                    *root_uuid_m.borrow_mut() = Some(vid.0.clone());
                                    *root_block_fs_m.borrow_mut() =
                                        Some(Rc::clone(&fs) as Rc<dyn Filesystem>);
                                }
                                let root = fs.root();
                                let effective_ro = ro
                                    || acquiring_sysroot
                                    || fs.is_subvol_read_only(&active_subvol);
                                dm_mounts_m.borrow_mut().push(Rc::clone(&fs));
                                let vol_dev = Rc::new(cowfs_volume_device_for_subvol(
                                    Rc::clone(&fs),
                                    &active_subvol,
                                ));
                                let group = Rc::new(ActiveDmCowFsGroup {
                                    name: dm_name.to_string(),
                                    fs: Rc::clone(&fs),
                                    ro: !open_rw,
                                    active_map: Rc::clone(&active_dm_groups),
                                    dm_mounts: Rc::clone(&dm_mounts_m),
                                    detached_to_close: Rc::clone(&detached_dm_m),
                                    dm_guard: Some(Box::new(dm_guard)),
                                });
                                active_dm_groups
                                    .borrow_mut()
                                    .insert(dm_name.to_string(), Rc::downgrade(&group));
                                let backing = Rc::new(
                                    MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                        .with_ceilings(effective_ro, false)
                                        .with_volume_device(vol_dev)
                                        .with_on_release(move || drop(group)),
                                );
                                return Ok(MountedFs {
                                    backing,
                                    root,
                                    root_in_fs: if active_subvol == "@" {
                                        "/".to_string()
                                    } else {
                                        format!("/{active_subvol}")
                                    },
                                });
                            }

                            if !ro {
                                drop(dm_guard);
                                return Err(Errno::EROFS);
                            }
                            let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                .with_subvol(&opts.subvol);
                            let reader = Rc::new(NativeDmArchiveReader(dm_dev));
                            let fs = match open_archive_cowfs(reader, format!("dm:{dm_name}"), cfg)
                                .await
                            {
                                Ok(f) => Rc::new(f),
                                Err(e) => {
                                    drop(dm_guard);
                                    return Err(e);
                                }
                            };
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                &format!("dm:{dm_name}"),
                                None,
                                &opts.subvol,
                                &fs.current_head().root,
                            ) {
                                let _ = fs.close_clean().await;
                                drop(dm_guard);
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) =
                                    verify_amutable_root_layout_errno(&fs, &format!("dm:{dm_name}"))
                                        .await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                drop(dm_guard);
                                return Err(errno);
                            }
                            let root = fs.root();
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_on_release(move || drop(dm_guard)),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 1c: Raw block virtual disk or GPT partition slice (`/dev/vdNpM` or
                        // raw `/dev/vdN`) carrying an `OSCOWB1\0` `BlockStore`, with simultaneous
                        // multi-subvolume reuse and parent-disk lease pinning.
                        if let Some(slot) = source.strip_prefix("/dev/")
                            && vfs::vblk::parse_vblk_name(slot).is_some()
                            && let Some(raw_dev) = vblk_m.get(slot)
                            && raw_dev.is_raw_block()
                        {
                            let existing_raw = active_raw_groups
                                .borrow()
                                .get(slot)
                                .and_then(std::rc::Weak::upgrade)
                                .filter(|g| !g.fs.is_closed());
                            if let Some(group) = existing_raw {
                                if !ro && opts.excl {
                                    return Err(Errno::EBUSY);
                                }
                                if !ro && group.fs.is_read_only() {
                                    return Err(Errno::EROFS);
                                }
                                let target_subvol =
                                    os_cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                                let view = group.fs.open_subvol_view(&target_subvol)?;
                                let effective_ro =
                                    ro || group.fs.is_subvol_read_only(&target_subvol);
                                let root = view.root();
                                let vol_dev = Rc::new(cowfs_volume_device_for_subvol(
                                    Rc::clone(&group.fs),
                                    &target_subvol,
                                ));
                                let holder = Rc::clone(&group);
                                let backing = Rc::new(
                                    MountBacking::new(view, FsType::Cowfs)
                                        .with_ceilings(effective_ro, false)
                                        .with_volume_device(vol_dev)
                                        .with_on_release(move || drop(holder)),
                                );
                                return Ok(MountedFs {
                                    backing,
                                    root,
                                    root_in_fs: format!("/{target_subvol}"),
                                });
                            }

                            let is_volatile = volatile_m.get();
                            let open_rw = if acquiring_sysroot {
                                !is_volatile && !raw_dev.is_read_only()
                            } else {
                                !ro
                            };
                            let rdev = vblk_m.registered_rdev(slot)?;
                            let lease_guard = vblk_m.acquire_lease(&rdev, open_rw)?;
                            let mut magic = [0u8; 8];
                            let has_magic = os_cowfs::read_raw_exact(&*raw_dev, 0, &mut magic)
                                .await
                                .is_ok()
                                && magic == os_cowfs::BLOCK_STORE_MAGIC;
                            if !has_magic {
                                drop(lease_guard);
                                return Err(Errno::EINVAL);
                            }
                            let block_backing =
                                match os_cowfs::VolumeDeviceBlockBacking::new(raw_dev) {
                                    Ok(b) => Rc::new(b),
                                    Err(e) => {
                                        drop(lease_guard);
                                        return Err(e);
                                    }
                                };
                            let store = match os_cowfs::open_block_store(block_backing).await {
                                Ok(s) => s,
                                Err(e) => {
                                    drop(lease_guard);
                                    return Err(e);
                                }
                            };
                            let vid = store.volume_id();
                            let mode = if !open_rw {
                                CowFsOpenMode::ReadOnly
                            } else {
                                CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                            };
                            let cfg = os_cowfs::apply_mount_subvol_options(
                                CowFsConfig::local_native(Rc::clone(&clk)),
                                &opts,
                            );
                            let fs = match CowFs::open(
                                Rc::new(store.clone()),
                                Rc::new(store.clone()),
                                vid.clone(),
                                mode,
                                cfg,
                            )
                            .await
                            {
                                Ok(f) => Rc::new(f),
                                Err(e) => {
                                    drop(lease_guard);
                                    return Err(e);
                                }
                            };
                            let active_subvol = fs.subvol().to_string();
                            let mounted_head = fs.current_head();
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                &vid.0,
                                None,
                                &active_subvol,
                                &mounted_head.root,
                            ) {
                                let _ = fs.close_clean().await;
                                drop(lease_guard);
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) =
                                    verify_amutable_root_layout_errno(&fs, &vid.0).await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                drop(lease_guard);
                                return Err(errno);
                            }
                            if acquiring_sysroot {
                                match os_cowfs::fsck::verify_head(&store, &store, &mounted_head)
                                    .await
                                {
                                    Ok(rep) if rep.ok => {}
                                    Ok(_) => {
                                        let _ = fs.close_clean().await;
                                        drop(lease_guard);
                                        return Err(Errno::EIO);
                                    }
                                    Err(e) => {
                                        let _ = fs.close_clean().await;
                                        drop(lease_guard);
                                        return Err(e);
                                    }
                                }
                                write_run_os_root_metadata(
                                    &run_m,
                                    &vid.0,
                                    fs.forked_from().map(|v| v.0),
                                    mounted_head.epoch,
                                    mounted_head.ephemeral_if_unmodified,
                                    if opts.excl { "exclusive" } else { "fork_on_busy" },
                                    false,
                                    (clk)().sec,
                                )
                                .await;
                                *root_uuid_m.borrow_mut() = Some(vid.0.clone());
                                *root_block_fs_m.borrow_mut() =
                                    Some(Rc::clone(&fs) as Rc<dyn Filesystem>);
                            }
                            let effective_ro = ro
                                || acquiring_sysroot
                                || fs.is_subvol_read_only(&active_subvol);
                            let root = fs.root();
                            raw_mounts_m.borrow_mut().push(Rc::clone(&fs));
                            let vol_dev = Rc::new(cowfs_volume_device_for_subvol(
                                Rc::clone(&fs),
                                &active_subvol,
                            ));
                            let group = Rc::new(ActiveRawBlockCowFsGroup {
                                slot: slot.to_string(),
                                fs: Rc::clone(&fs),
                                active_map: Rc::clone(&active_raw_groups),
                                _lease_guard: Box::new(lease_guard),
                            });
                            active_raw_groups
                                .borrow_mut()
                                .insert(slot.to_string(), Rc::downgrade(&group));
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(effective_ro, false)
                                    .with_volume_device(vol_dev)
                                    .with_on_release(move || drop(group)),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: if active_subvol == "@" {
                                    "/".to_string()
                                } else {
                                    format!("/{active_subvol}")
                                },
                            });
                        }

                        // Always verify on-disk format version FIRST (never silently wipe/format!).
                        if let Some(ver) = hs.format_version().await?
                            && ver != COWFS_FORMAT_VERSION
                        {
                            return Err(Errno::EPROTONOSUPPORT);
                        }

                        // Case 2: `snapshot:<uuid>@<snap>` read-only mount.
                        if let Some(rest) = source.strip_prefix("snapshot:") {
                            let (vol, snap) = rest.split_once('@').ok_or(Errno::EINVAL)?;
                            if vol.is_empty() || snap.is_empty() {
                                return Err(Errno::EINVAL);
                            }
                            // R7-H12 (#134): When packaged native `early_init` mounts a subvolume
                            // (e.g. `/sysroot/home`, `subvol=@home`) of the already-verified Stage
                            // 1 snapshot root, serve it directly from that verified handle instead
                            // of reopening by mutable snapshot name.
                            if !acquiring_sysroot
                                && let Some(verified_snap) =
                                    root_pin_ctx_m.verified_snapshot_for(vol, snap)?
                            {
                                return mount_verified_snapshot_subvol(
                                    &verified_snap,
                                    &opts.subvol,
                                );
                            }
                            let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                .with_subvol(&opts.subvol);
                            let fs = Rc::new(
                                CowFs::open(
                                    Rc::clone(&hs),
                                    Rc::clone(&ps),
                                    VolumeId(vol.to_string()),
                                    CowFsOpenMode::Snapshot(snap.to_string()),
                                    cfg,
                                )
                                .await?,
                            );
                            if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                vol,
                                Some(snap),
                                &opts.subvol,
                                &fs.current_head().root,
                            ) {
                                let _ = fs.close_clean().await;
                                return Err(e);
                            }
                            if acquiring_sysroot
                                && let Err((errno, msg)) =
                                    verify_amutable_root_layout_errno(&fs, &format!("{vol}@{snap}"))
                                        .await
                            {
                                eprintln!("os-native: {msg}");
                                let _ = fs.close_clean().await;
                                return Err(errno);
                            }
                            if acquiring_sysroot {
                                root_pin_ctx_m.set_pending_snapshot_fs(&fs);
                            }
                            let root = fs.root();
                            let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                            let backing = Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_volume_device(dev),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 3: Existing already-mounted root volume subvolume view (e.g. `subvol=@home`).
                        // R5-H12 (#134): Always enforce the signed UKI `os.cowfs.root.sha384` pin
                        // when this reused subvolume view is mounted as Stage 1 `/sysroot`.
                        // R5-H17 (#134): Bind `CowFsVolumeDevice` to `&opts.subvol` (not primary `@`).
                        let existing_root = if opts.subvol_explicit || opts.subvolid.is_some() {
                            root_cf_m.borrow().clone()
                        } else {
                            None
                        };
                        if let Some(existing) = existing_root {
                            let matches_existing = if let Some(vol) = source.strip_prefix("volume:")
                            {
                                vol == existing.volume_id().0
                            } else if source == "/dev/vd0" {
                                true
                            } else if let Some(slot) = source.strip_prefix("/dev/") {
                                slot.starts_with("vd")
                                    && !slot.contains('/')
                                    && vblk_m
                                        .get(slot)
                                        .is_some_and(|d| d.volume_id() == existing.volume_id().0)
                            } else {
                                false
                            };
                            if matches_existing {
                                let target_subvol =
                                    os_cowfs::resolve_mount_subvol_name(&existing, &opts)?;
                                if target_subvol != existing.subvol() || opts.subvolid.is_some() {
                                    if !ro && existing.is_read_only() {
                                        return Err(Errno::EROFS);
                                    }
                                    if !existing.has_subvol(&target_subvol) {
                                        return Err(Errno::ENOENT);
                                    }
                                    let pinned_sysroot = root_pin_ctx_m.is_acquiring_sysroot()
                                        && root_pin_ctx_m.has_expected_pin();
                                    if pinned_sysroot && cowfs_has_dirty_overlay_seam(&existing) {
                                        return Err(Errno::EBUSY);
                                    }
                                    if pinned_sysroot && (ro || existing.is_read_only()) {
                                        return open_pinned_ro_subvol_isolated(
                                            &hs,
                                            &ps,
                                            &clk,
                                            &existing,
                                            &existing.volume_id().0,
                                            &target_subvol,
                                            &root_pin_ctx_m,
                                            &mounts_m,
                                        )
                                        .await;
                                    }
                                    root_pin_ctx_m.verify_if_acquiring(
                                        &existing.volume_id().0,
                                        None,
                                        &target_subvol,
                                        &existing.current_head().root,
                                    )?;
                                    let view = existing.open_subvol_view(&target_subvol)?;
                                    if acquiring_sysroot
                                        && let Err((errno, msg)) = verify_amutable_root_fs_errno(
                                            view.as_ref(),
                                            &format!(
                                                "{}:{}",
                                                existing.volume_id().0,
                                                target_subvol
                                            ),
                                        )
                                        .await
                                    {
                                        eprintln!("os-native: {msg}");
                                        return Err(errno);
                                    }
                                    let root = view.root();
                                    let effective_ro = ro
                                        || existing.is_read_only()
                                        || existing.is_subvol_read_only(&target_subvol);
                                    let dev = Rc::new(cowfs_volume_device_for_subvol(
                                        Rc::clone(&existing),
                                        &target_subvol,
                                    ));
                                    let backing = Rc::new(
                                        MountBacking::new(view, FsType::Cowfs)
                                            .with_ceilings(effective_ro, false)
                                            .with_volume_device(dev),
                                    );
                                    return Ok(MountedFs {
                                        backing,
                                        root,
                                        root_in_fs: if target_subvol == "@" {
                                            "/".to_string()
                                        } else {
                                            format!("/{target_subvol}")
                                        },
                                    });
                                }
                            }
                        }

                        // Case 3b: Reuse the already-open Stage 1 independent ESP (`volume:os-esp-boot-v1`)
                        // when Stage 1 `early_init` mounts `/sysroot/boot` or Stage 2 mounts `/boot`
                        // (`BOOT-R3-P1-03`). When explicitly selected as `/sysroot` itself, enforce
                        // the signed UKI `os.cowfs.root.sha384` head pin (`R4-H17`).
                        let existing_esp =
                            if source.strip_prefix("volume:") == Some(abi::boot::ESP_VOLUME_ID) {
                                esp_cf_m.borrow().clone()
                            } else {
                                None
                            };
                        if let Some(esp_fs) = existing_esp {
                            // R6-H8 (#134): Require the requested subvolume to exist, reject a
                            // dirty overlay during pinned `/sysroot` acquisition, and mount/wrap
                            // the exact requested `opts.subvol` instead of unconditionally serving
                            // `esp_fs.root()`.
                            if !esp_fs.has_subvol(&opts.subvol) {
                                return Err(Errno::ENOENT);
                            }
                            let pinned_sysroot = root_pin_ctx_m.is_acquiring_sysroot()
                                && root_pin_ctx_m.has_expected_pin();
                            if pinned_sysroot && cowfs_has_dirty_overlay_seam(&esp_fs) {
                                return Err(Errno::EBUSY);
                            }
                            let esp_ro = ro || esp_fs.is_read_only() || volatile_m.get();
                            if pinned_sysroot && esp_ro {
                                return open_pinned_ro_subvol_isolated(
                                    &hs,
                                    &ps,
                                    &clk,
                                    &esp_fs,
                                    abi::boot::ESP_VOLUME_ID,
                                    &opts.subvol,
                                    &root_pin_ctx_m,
                                    &mounts_m,
                                )
                                .await;
                            }
                            root_pin_ctx_m.verify_if_acquiring(
                                abi::boot::ESP_VOLUME_ID,
                                None,
                                &opts.subvol,
                                &esp_fs.current_head().root,
                            )?;
                            let view = esp_fs.open_subvol_view(&opts.subvol)?;
                            if acquiring_sysroot
                                && let Err((errno, msg)) = verify_amutable_root_fs_errno(
                                    view.as_ref(),
                                    &format!("{}:{}", abi::boot::ESP_VOLUME_ID, opts.subvol),
                                )
                                .await
                            {
                                eprintln!("os-native: {msg}");
                                return Err(errno);
                            }
                            let root = view.root();
                            let dev = Rc::new(cowfs_volume_device_for_subvol(
                                Rc::clone(&esp_fs),
                                &opts.subvol,
                            ));
                            let backing = Rc::new(
                                MountBacking::new(view, FsType::Cowfs)
                                    .with_ceilings(esp_ro, false)
                                    .with_volume_device(dev),
                            );
                            return Ok(MountedFs {
                                backing,
                                root,
                                root_in_fs: "/".to_string(),
                            });
                        }

                        // Case 4: Primary RW/RO `os-cowfs` volume (`/dev/vd0` or `volume:<uuid>`).
                        // Reserve first-boot provisioning (`requested_vol = None`) strictly for an
                        // unprovisioned writable `/dev/vd0`; any unbound `/dev/vdX` or non-vblk
                        // `/dev/*` path fails closed with `ENODEV`/`ENOTBLK` (`BOOT-R3-P1-02`).
                        let requested_vol: Option<String> =
                            if let Some(u) = source.strip_prefix("volume:") {
                                if u.is_empty() {
                                    return Err(Errno::EINVAL);
                                }
                                Some(u.to_string())
                            } else if source == "/dev/vd0" {
                                match &profile_m.root {
                                    NativeRootSpec::CowFs { volume_uuid, .. } => {
                                        let existing = volume_uuid
                                            .clone()
                                            .or_else(|| root_uuid_m.borrow().clone());
                                        // Phase 4 (#135): Stage 1 `early_init` mounts `/sysroot`
                                        // strictly `MS_RDONLY`, so first-boot `/dev/vd0` seeding is
                                        // permitted during initial `/sysroot` acquisition and then
                                        // locked read-only at the VFS mount ceiling.
                                        if existing.is_none()
                                            && ro
                                            && !acquiring_sysroot
                                            && root_cf_m.borrow().is_none()
                                        {
                                            return Err(Errno::EROFS);
                                        }
                                        existing
                                    }
                                    _ => return Err(Errno::ENODEV),
                                }
                            } else if let Some(slot) = source.strip_prefix("/dev/") {
                                if !slot.starts_with("vd") || slot.contains('/') {
                                    return Err(Errno::ENOTBLK);
                                }
                                let dev = vblk_m.get(slot).ok_or(Errno::ENODEV)?;
                                Some(dev.volume_id().to_string())
                            } else {
                                return Err(Errno::ENOTBLK);
                            };

                        let writer_mode = if opts.excl {
                            WriterMode::Exclusive
                        } else {
                            WriterMode::ForkOnBusy
                        };

                        let is_sysroot_main_subvol = acquiring_sysroot && opts.subvol == "@";
                        let is_volatile = volatile_m.get();

                        let (fs, vol_uuid, first_seeded) = match requested_vol {
                            None => {
                                // `R2-M16`: Under `systemd.volatile=yes`, NEVER format a new
                                // persistent CowFS volume or persist an unprovisioned root UUID!
                                if is_volatile {
                                    return Err(Errno::EROFS);
                                }
                                // First boot: format new volume (`role=root`) & seed Amutable
                                // RootTemplate atomically.
                                let uuid = try_new_uuid_v4()?;
                                let vid = VolumeId(uuid.clone());
                                let now = (clk)();
                                CowFs::format_volume_with_role(
                                    &*hs,
                                    &*ps,
                                    vid.clone(),
                                    0,
                                    0,
                                    0o755,
                                    now,
                                    None,
                                    Some("root"),
                                )
                                .await?;
                                let cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                    .with_subvol(&opts.subvol);
                                let fs = Rc::new(
                                    CowFs::open(
                                        Rc::clone(&hs),
                                        Rc::clone(&ps),
                                        vid.clone(),
                                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                                        cfg,
                                    )
                                    .await?,
                                );
                                if let Err(e) =
                                    seed_root_template_cowfs(&fs, &root_tpl, &blobs, &uuid).await
                                {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &uuid,
                                    None,
                                    &opts.subvol,
                                    &fs.current_head().root,
                                ) {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                if let NativeRootSpec::CowFs {
                                    ref mut volume_uuid,
                                    ..
                                } = profile_m.root
                                {
                                    *volume_uuid = Some(uuid.clone());
                                }
                                if let Err(e) = persist_boot_profile(&state_dir_m, &profile_m) {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                // In `systemd.volatile=yes` mode, reopen the newly seeded volume
                                // strictly `ReadOnly` so zero persistent disk writes can occur
                                // after first-boot provisioning.
                                let fs = if is_volatile {
                                    let _ = fs.close_clean().await;
                                    let ro_cfg = CowFsConfig::local_native(Rc::clone(&clk))
                                        .with_subvol(&opts.subvol);
                                    Rc::new(
                                        CowFs::open(
                                            Rc::clone(&hs),
                                            Rc::clone(&ps),
                                            vid,
                                            CowFsOpenMode::ReadOnly,
                                            ro_cfg,
                                        )
                                        .await?,
                                    )
                                } else {
                                    fs
                                };
                                (fs, uuid, true)
                            }
                            Some(uuid) => {
                                let vid = VolumeId(uuid.clone());
                                // For persistent non-volatile Stage 1 `/sysroot` (`subvol=@`),
                                // open the underlying volume `ReadWrite` internally so `@var`,
                                // `@home`, and `@root` subvolume views stay persistently writable
                                // while the `@` root mount itself is locked strictly `MS_RDONLY`
                                // (`ceiling_rdonly = true`). Under `systemd.volatile=yes`, open
                                // strictly `ReadOnly` so zero disk writes are possible.
                                let want_rw = if is_sysroot_main_subvol {
                                    !is_volatile
                                } else {
                                    !ro
                                };
                                let cfg = os_cowfs::apply_mount_subvol_options(
                                    CowFsConfig::local_native(Rc::clone(&clk))
                                        .with_defer_orphan_reap(want_rw),
                                    &opts,
                                );
                                let fs = if want_rw {
                                    match CowFs::open(
                                        Rc::clone(&hs),
                                        Rc::clone(&ps),
                                        vid.clone(),
                                        CowFsOpenMode::ReadWrite(writer_mode),
                                        cfg,
                                    )
                                    .await
                                    {
                                        Ok(f) => Rc::new(f),
                                        Err(Errno::EROFS | Errno::EBUSY)
                                            if is_sysroot_main_subvol =>
                                        {
                                            let ro_cfg = os_cowfs::apply_mount_subvol_options(
                                                CowFsConfig::local_native(Rc::clone(&clk)),
                                                &opts,
                                            );
                                            Rc::new(
                                                CowFs::open(
                                                    Rc::clone(&hs),
                                                    Rc::clone(&ps),
                                                    vid,
                                                    CowFsOpenMode::ReadOnly,
                                                    ro_cfg,
                                                )
                                                .await?,
                                            )
                                        }
                                        Err(e) => return Err(e),
                                    }
                                } else {
                                    Rc::new(
                                        CowFs::open(
                                            Rc::clone(&hs),
                                            Rc::clone(&ps),
                                            vid,
                                            CowFsOpenMode::ReadOnly,
                                            cfg,
                                        )
                                        .await?,
                                    )
                                };
                                let mounted_head = fs.current_head();
                                if let Err(e) = root_pin_ctx_m.verify_if_acquiring(
                                    &fs.volume_id().0,
                                    None,
                                    &opts.subvol,
                                    &mounted_head.root,
                                ) {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                if acquiring_sysroot
                                    && let Err((errno, msg)) =
                                        verify_amutable_root_layout_errno(&fs, &fs.volume_id().0)
                                            .await
                                {
                                    eprintln!("os-native: {msg}");
                                    let _ = fs.close_clean().await;
                                    return Err(errno);
                                }
                                match os_cowfs::fsck::verify_head(&*hs, &*ps, &mounted_head).await {
                                    Ok(rep) if rep.ok => {}
                                    Ok(_) => {
                                        let _ = fs.close_clean().await;
                                        return Err(Errno::EIO);
                                    }
                                    Err(e) => {
                                        let _ = fs.close_clean().await;
                                        return Err(e);
                                    }
                                }
                                if !fs.is_read_only()
                                    && !root_pin_ctx_m.has_expected_pin()
                                    && let Err(e) = fs.reap_orphans().await
                                {
                                    let _ = fs.close_clean().await;
                                    return Err(e);
                                }
                                let actual_uuid = fs.volume_id().0.clone();
                                (fs, actual_uuid, false)
                            }
                        };

                        // Update `/dev/vd0` and `/run/os/root` strictly for the Stage 1 `/sysroot`
                        // root acquisition (never for later independent non-root CowFS mounts,
                        // e.g. after mounting a snapshot root at `/sysroot`, `R4-H17`).
                        let vol_dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                        let bind_as_root = acquiring_sysroot
                            || (source == "/dev/vd0"
                                && root_pin_ctx_m.verified_root().is_none()
                                && root_cf_m.borrow().is_none());
                        if bind_as_root {
                            if let Err(e) = rebind_vblk_slot(
                                &vblk_m,
                                &dev_m,
                                "vd0",
                                Rc::clone(&vol_dev) as Rc<dyn vfs::vblk::VolumeDevice>,
                            )
                            .await
                            {
                                let _ = fs.close_clean().await;
                                return Err(e);
                            }
                            let mut rcred = Cred::root();
                            rcred.umask = 0;
                            // Write `/run/os/root` onto `/run` so `early_init` sees the provisioned
                            // `volume_uuid`, `forked_from`, and `base_epoch` immediately!
                            let head = fs.current_head();
                            let root_meta_json = serde_json::to_vec_pretty(&json!({
                                "fstype": "cowfs",
                                "volume_uuid": vol_uuid,
                                "forked_from": fs.forked_from().map(|v| v.0),
                                "base_epoch": head.epoch,
                                "ephemeral_if_unmodified": head.ephemeral_if_unmodified,
                                "writer_mode": if opts.excl { "exclusive" } else { "fork_on_busy" },
                                "first_boot_seeded": first_seeded,
                                "mounted_at": (clk)().sec,
                            }))
                            .unwrap_or_default();
                            let os_dir = match run_m.lookup(&rcred, &run_m.root(), "os").await {
                                Ok(e) => Ok(e.handle),
                                Err(_) => run_m
                                    .mkdir(&rcred, &run_m.root(), "os", 0o755)
                                    .await
                                    .map(|e| e.handle),
                            };
                            if let Ok(os_h) = os_dir {
                                let _ = run_m.unlink(&rcred, &os_h, "root").await;
                                let mut o = OpenOptions::new();
                                o.write(true).create(true).truncate(true);
                                if let Ok((ent, open)) =
                                    run_m.create(&rcred, &os_h, "root", 0o444, &o).await
                                {
                                    let _ = run_m
                                        .write_at(&open, &root_meta_json, WriteAt::Offset(0))
                                        .await;
                                    let _ = run_m.release(&open).await;
                                    let _ = run_m
                                        .setattr(
                                            &rcred,
                                            &ent.handle,
                                            &SetAttr {
                                                mode: Some(0o444),
                                                uid: Some(0),
                                                gid: Some(0),
                                                ..SetAttr::default()
                                            },
                                        )
                                        .await;
                                }
                            }
                            *root_cf_m.borrow_mut() = Some(Rc::clone(&fs));
                            *root_uuid_m.borrow_mut() = Some(vol_uuid);
                        }
                        mounts_m.borrow_mut().push(Rc::clone(&fs));

                        let mount_ro = ro || is_sysroot_main_subvol || fs.is_read_only();
                        let root = fs.root();
                        let backing = Rc::new(
                            MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                .with_ceilings(mount_ro, false)
                                .with_volume_device(vol_dev),
                        );
                        Ok(MountedFs {
                            backing,
                            root,
                            root_in_fs: "/".to_string(),
                        })
                    })
                },
            );
        }

        // Register async `FsType::Vfat` mounter for pure-Rust FAT32 partitions & ESPs.
        {
            let vblk_m = Rc::clone(&vblk);
            let clk = Rc::clone(&clock);
            let volatile_m = Rc::clone(&boot_volatile_flag);
            let esp_vol_m = Rc::clone(&esp_volume_cell);
            let esp_src_m = Rc::clone(&esp_source_cell);
            factory.register_async_system_mounter(
                FsType::Vfat,
                move |cred, source, flags, _data| {
                    let vblk_m = Rc::clone(&vblk_m);
                    let clk = Rc::clone(&clk);
                    let volatile_m = Rc::clone(&volatile_m);
                    let esp_vol_m = Rc::clone(&esp_vol_m);
                    let esp_src_m = Rc::clone(&esp_src_m);
                    Box::pin(async move {
                        if cred.identity.id != 0 {
                            return Err(Errno::EPERM);
                        }
                        let ro = flags.rdonly || volatile_m.get();
                        let wanted_id = source
                            .strip_prefix("UUID=")
                            .or_else(|| source.strip_prefix("PARTUUID="))
                            .unwrap_or(&source);
                        // Reuse already-open Stage 1 FAT32 ESP if source matches it.
                        if let Some(NativeEspVolume::Vfat(vfat)) = esp_vol_m.borrow().clone() {
                            let src_matches = esp_src_m.borrow().as_ref().is_some_and(
                                |(esp_dev_path, esp_partuuid)| {
                                    source == *esp_dev_path
                                        || esp_partuuid
                                            .as_deref()
                                            .is_some_and(|pu| pu.eq_ignore_ascii_case(wanted_id))
                                },
                            ) || vfat.volume_uuid().eq_ignore_ascii_case(wanted_id);
                            if src_matches {
                                let eff_ro = ro || vfat.is_read_only();
                                let root = vfat.root();
                                let backing = Rc::new(
                                    MountBacking::new(vfat as Rc<dyn Filesystem>, FsType::Vfat)
                                        .with_ceilings(eff_ro, false),
                                );
                                return Ok(MountedFs {
                                    backing,
                                    root,
                                    root_in_fs: "/".to_string(),
                                });
                            }
                        }

                        // Resolve `/dev/<slot>`, `UUID=<XXXX-XXXX>`, or `PARTUUID=<guid>`.
                        let mut target_slot: Option<(String, Rc<dyn VolumeDevice>)> = None;
                        if let Some(slot) = source.strip_prefix("/dev/")
                            && vfs::vblk::parse_vblk_name(slot).is_some()
                            && let Some(dev) = vblk_m.get(slot)
                            && dev.is_raw_block()
                        {
                            target_slot = Some((slot.to_string(), dev));
                        } else {
                            for (slot, _pnum, dev) in vblk_m.list_partitions_for("vd0") {
                                if !dev.is_raw_block() {
                                    continue;
                                }
                                let partuuid_ok = dev
                                    .partition_meta()
                                    .is_some_and(|pm| pm.unique_guid.eq_ignore_ascii_case(wanted_id));
                                let probe_ok = os_cowfs::probe_block_device(
                                    Rc::clone(&dev),
                                    &slot,
                                    Rc::clone(&clk),
                                )
                                .await
                                .ok()
                                .is_some_and(|p| {
                                    p.fstype.as_deref() == Some("vfat")
                                        && p.uuid
                                            .as_deref()
                                            .is_some_and(|u| u.eq_ignore_ascii_case(wanted_id))
                                });
                                if partuuid_ok || probe_ok {
                                    target_slot = Some((slot, dev));
                                    break;
                                }
                            }
                        }
                        let Some((slot, dev)) = target_slot else {
                            return Err(Errno::ENOENT);
                        };
                        let rdev = vblk_m.registered_rdev(&slot)?;
                        let lease_guard = vblk_m.acquire_lease(&rdev, !ro)?;
                        let block_backing = match os_cowfs::VolumeDeviceBlockBacking::new(dev) {
                            Ok(b) => Rc::new(b),
                            Err(e) => {
                                drop(lease_guard);
                                return Err(e);
                            }
                        };
                        let vfat = match os_cowfs::VfatFs::open(block_backing, ro, clk).await {
                            Ok(f) => Rc::new(f),
                            Err(e) => {
                                drop(lease_guard);
                                return Err(e);
                            }
                        };
                        let eff_ro = ro || vfat.is_read_only();
                        let root = vfat.root();
                        let backing = Rc::new(
                            MountBacking::new(vfat as Rc<dyn Filesystem>, FsType::Vfat)
                                .with_ceilings(eff_ro, false)
                                .with_on_release(move || drop(lease_guard)),
                        );
                        Ok(MountedFs {
                            backing,
                            root,
                            root_in_fs: "/".to_string(),
                        })
                    })
                },
            );
        }

        // Register `FsType::Image` mounter for Stage 2 `/sysroot/usr` (parity with `client-kernel`:
        // `"current"`, `"release-v2"`, `"usr"`, `"os-usr"`, or active release ID).
        {
            let base_img = release.base.clone();
            let ext_imgs = release.extensions.clone();
            let blobs = release.blobs.clone();
            let active_release_id = release.release_id.clone();
            let clk = Rc::clone(&clock);
            factory.register_system_mounter(FsType::Image, move |cred, source, _flags, _data| {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let supported = source == abi::boot::OS_USR_IMAGE_CURRENT
                    || source == "release-v2"
                    || source == "usr"
                    || source == "os-usr"
                    || (!active_release_id.is_empty()
                        && (source == active_release_id
                            || source == format!("release:{active_release_id}")));
                if !supported {
                    return Err(Errno::ENOENT);
                }
                let entries = compose_system_image_entries(&base_img, &ext_imgs)
                    .map_err(|_| Errno::EINVAL)?;
                let img_fs = ImageFs::new(
                    FsId("image:stage2-usr".to_string()),
                    true,
                    (clk)(),
                    entries,
                    blobs.clone(),
                )?;
                let usr_root = img_fs.handle_at("/usr").ok_or(Errno::ENOENT)?;
                let backing = Rc::new(
                    MountBacking::new(Rc::new(img_fs), FsType::Image).with_ceilings(true, false),
                );
                Ok(MountedFs {
                    backing,
                    root: usr_root,
                    root_in_fs: "/usr".to_string(),
                })
            });
        }

        // Register async `FsType::TmpFs` mounter so `--root ephemeral` (`source == "ephemeral"`)
        // seeds `Kind::RootTemplate` onto a fresh in-memory root `tmpfs`, while normal `tmpfs`
        // mounts (like `/sysroot/tmp`) honor `mode=01777` etc.
        {
            let root_tpl = release.root_template.clone();
            let blobs = release.blobs.clone();
            let tmpfs_counter = Rc::new(Cell::new(10u64));
            let volatile_tmpfs = Rc::clone(&boot_volatile_flag);
            factory.register_async_system_mounter(
                FsType::TmpFs,
                move |cred, source, flags, data| {
                    let root_tpl = root_tpl.clone();
                    let blobs = blobs.clone();
                    let volatile_tmpfs = Rc::clone(&volatile_tmpfs);
                    let dev_id = tmpfs_counter.get();
                    tmpfs_counter.set(dev_id + 1);
                    Box::pin(async move {
                        let mem = if source == "ephemeral" {
                            let mem = Rc::new(MemFs::new(
                                FsId(format!("tmpfs:{source}:{dev_id}")),
                                dev_id,
                                0,
                                0,
                                0o755,
                                Box::new(|| {
                                    let ts = now_timespec();
                                    (ts.sec, ts.nsec)
                                }),
                            ));
                            populate_ephemeral_root_tmpfs(&mem, &root_tpl, &blobs).await?;
                            mem
                        } else {
                            Rc::new(MemFs::from_mount_options(
                                FsId(format!("tmpfs:{source}:{dev_id}")),
                                dev_id,
                                &cred,
                                data.as_deref(),
                                Box::new(|| {
                                    let ts = now_timespec();
                                    (ts.sec, ts.nsec)
                                }),
                            )?)
                        };
                        let root = mem.root();
                        // `R2-H10`: Enforce RO ceiling on `--root ephemeral` unless
                        // `systemd.volatile=yes` is explicitly active.
                        let ro_ceiling =
                            flags.rdonly || (source == "ephemeral" && !volatile_tmpfs.get());
                        let backing = Rc::new(
                            MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)
                                .with_ceilings(ro_ceiling, false),
                        );
                        Ok(MountedFs {
                            backing,
                            root,
                            root_in_fs: "/".to_string(),
                        })
                    })
                },
            );
        }

        let root_backing = Rc::new(MountBacking::new(
            stage1_fs as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let vfs = Vfs::boot(&instance_id, root_backing, "initramfs", factory.clone())
            .await
            .map_err(|e| format!("Vfs::boot: {e:?}"))?;

        // Wire 100% local `ProcBridge` hooks.
        {
            let pt1 = Rc::clone(&proc_table);
            vfs.set_proc_snapshot_hook(Rc::new(move |pid| {
                let tbl = pt1.try_borrow().ok()?;
                let snap = tbl.proc_snapshot(pid)?;
                Some(ProcMetaSnapshot {
                    ppid: snap.ppid,
                    pgid: snap.pgid,
                    sid: snap.sid,
                    uid: snap.uid,
                    gid: snap.gid,
                    state: snap.state,
                    cgroup: snap.cgroup,
                    comm: snap.comm,
                    argv: snap.argv,
                    start_ticks: snap.started_ticks,
                    tty: snap.tty,
                    tty_fds: snap.tty_fds,
                })
            }));
            let pt2 = Rc::clone(&proc_table);
            vfs.set_proc_list_hook(Rc::new(move || {
                pt2.try_borrow()
                    .map(|tbl| tbl.all_pids())
                    .unwrap_or_default()
            }));
            let pt_t = Rc::clone(&proc_table);
            vfs.set_proc_threads_hook(Rc::new(move |pid| {
                pt_t.try_borrow()
                    .map(|tbl| tbl.live_tids(pid))
                    .unwrap_or_else(|_| vec![pid])
            }));
            let pt3 = Rc::clone(&proc_table);
            let clk = Rc::clone(&clock);
            vfs.set_uptime_hook(Rc::new(move || {
                pt3.try_borrow()
                    .map(|tbl| tbl.uptime_secs((clk)().sec))
                    .unwrap_or(0)
            }));
        }

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        // 3. `/proc` (100% local).
        let proc_fs = Rc::new(ProcFs::new(
            FsId("proc".to_string()),
            boot_ts,
            EmptyProcProvider,
        ));
        proc_fs.bind_bridge(vfs.proc_bridge());
        let proc_backing = Rc::new(
            MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)
                .with_ceilings(true, true),
        );
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            proc_backing,
            None,
            "proc",
            "/proc",
            MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC,
            None,
        )
        .await
        .map_err(|e| format!("mount /proc: {e:?}"))?;

        let cgroup_rt = NativeCgroupRuntime::new();
        let sig_ctrls: Rc<RefCell<HashMap<u32, Arc<SignalControl>>>> =
            Rc::new(RefCell::new(HashMap::new()));
        let io_pace = Rc::new(NativeIoPaceControl::default());
        vfs.set_io_hook(Rc::new(NativeVfsIoHook {
            proc_table: Rc::clone(&proc_table),
            cgroup_rt: Arc::clone(&cgroup_rt),
            pace: Rc::clone(&io_pace),
        }));

        // 3b. `/sys` (`SysFs` backed by live `vblk`/`loop`/`dm`/`tun`) and `/sys/fs/cgroup` (`CgroupFs`).
        {
            let sys_provider = RegistrySysFsProvider::new()
                .with_vblk(Rc::clone(&vblk))
                .with_loop(loop_reg.clone())
                .with_dm(Arc::clone(&dm_reg))
                .with_tun(Rc::clone(&tun_reg));
            let cg_bridge: Rc<dyn CgroupBridge> = Rc::new(NativeCgroupBridge {
                proc_table: Rc::clone(&proc_table),
                sig_ctrls: Rc::clone(&sig_ctrls),
                cgroup_rt: Arc::clone(&cgroup_rt),
                wake: Arc::clone(&wake),
            });
            let sys_provider_mounter = sys_provider.clone();
            factory.register_system_mounter(FsType::SysFs, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(new_sysfs(
                    FsId("sysfs".to_string()),
                    now_timespec(),
                    sys_provider_mounter.clone(),
                ));
                let root = fs.root();
                Ok(MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::SysFs)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let cg_bridge_mounter = Rc::clone(&cg_bridge);
            factory.register_system_mounter(FsType::Cgroup2, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(CgroupFs::new(
                    FsId("cgroup2".to_string()),
                    now_timespec(),
                    Rc::clone(&cg_bridge_mounter),
                ));
                let root = fs.root();
                Ok(MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::Cgroup2)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let km_mounter = vfs.kern_mounts().clone();
            factory.register_system_mounter(FsType::DebugFs, move |_cred, _src, _flags, _data| {
                let fs = Rc::new(new_debugfs(
                    FsId("debugfs".to_string()),
                    now_timespec(),
                    Some(km_mounter.clone()),
                ));
                let root = fs.root();
                Ok(MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::DebugFs)),
                    root,
                    root_in_fs: "/".to_string(),
                })
            });
            let sys_fs = Rc::new(new_sysfs(FsId("sysfs".to_string()), boot_ts, sys_provider));
            let sys_backing = Rc::new(MountBacking::new(
                sys_fs as Rc<dyn Filesystem>,
                FsType::SysFs,
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                sys_backing,
                None,
                "sysfs",
                "/sys",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await
            .map_err(|e| format!("mount /sys: {e:?}"))?;

            let cg_fs = Rc::new(CgroupFs::new(
                FsId("cgroup2".to_string()),
                boot_ts,
                cg_bridge,
            ));
            let cg_backing = Rc::new(MountBacking::new(
                cg_fs as Rc<dyn Filesystem>,
                FsType::Cgroup2,
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                cg_backing,
                None,
                "cgroup2",
                "/sys/fs/cgroup",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await
            .map_err(|e| format!("mount /sys/fs/cgroup: {e:?}"))?;

            let sec_fs = Rc::new(new_securityfs(FsId("securityfs".to_string()), boot_ts));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(
                    sec_fs as Rc<dyn Filesystem>,
                    FsType::SecurityFs,
                )),
                None,
                "securityfs",
                "/sys/kernel/security",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await
            .map_err(|e| format!("mount /sys/kernel/security: {e:?}"))?;

            let dbg_fs = Rc::new(new_debugfs(
                FsId("debugfs".to_string()),
                boot_ts,
                Some(vfs.kern_mounts().clone()),
            ));
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(
                    dbg_fs as Rc<dyn Filesystem>,
                    FsType::DebugFs,
                )),
                None,
                "debugfs",
                "/sys/kernel/debug",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    noexec: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await
            .map_err(|e| format!("mount /sys/kernel/debug: {e:?}"))?;
        }

        // 4. Local `/dev` and `/dev/pts`.
        let dev_backing = Rc::new(MountBacking::new(
            Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
            FsType::DevTmpFs,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            dev_backing,
            None,
            "devtmpfs",
            "/dev",
            MountFlags {
                nosuid: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
            None,
        )
        .await
        .map_err(|e| format!("mount /dev: {e:?}"))?;

        let dev_pts = Rc::new(DevPtsFs::new(
            FsId("devpts".to_string()),
            1,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
            DefaultDeviceBackend,
        ));
        let pts_backing = Rc::new(MountBacking::new(
            Rc::clone(&dev_pts) as Rc<dyn Filesystem>,
            FsType::DevPts,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            pts_backing,
            None,
            "devpts",
            "/dev/pts",
            MountFlags {
                nosuid: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
            None,
        )
        .await
        .map_err(|e| format!("mount /dev/pts: {e:?}"))?;

        let mq_fs = Rc::new(MqueueFs::new(FsId("mqueue".to_string()), boot_ts));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                mq_fs as Rc<dyn Filesystem>,
                FsType::Mqueue,
            )),
            None,
            "mqueue",
            "/dev/mqueue",
            MountFlags {
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
            None,
        )
        .await
        .map_err(|e| format!("mount /dev/mqueue: {e:?}"))?;

        // 5. `/run` (`tmpfs` carrying `/run/os/boot-profile.json`, `/run/os/root`, sockets).
        let run_backing = Rc::new(MountBacking::new(run_fs, FsType::TmpFs));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            run_backing,
            None,
            "tmpfs",
            "/run",
            MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        )
        .await
        .map_err(|e| format!("mount /run: {e:?}"))?;

        // 6. Stage 1 `/usr` (`ro,nodev` `ImageFs` from signed `Kind::Initramfs`).
        let s1_usr_entries = image_to_vfs_entries(&release.initramfs);
        let s1_usr_fs = ImageFs::new(
            FsId("image:stage1-usr".to_string()),
            true,
            boot_ts,
            s1_usr_entries,
            release.blobs.clone(),
        )
        .map_err(|e| format!("stage1 ImageFs: {e:?}"))?;
        if let Some(h) = s1_usr_fs.handle_at("/usr") {
            let usr_backing = Rc::new(
                MountBacking::new(Rc::new(s1_usr_fs), FsType::Image).with_ceilings(true, false),
            );
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                usr_backing,
                Some((h, "/usr".to_string())),
                "initramfs-usr",
                "/usr",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await
            .map_err(|e| format!("mount stage1 /usr: {e:?}"))?;
        }

        // 7. Write `/run/os/boot-profile.json` (`0444`).
        let _ = vfs.mkdirat(1, StartAnchor::Root, "/run/os", 0o755).await;
        let profile_bytes =
            serde_json::to_vec_pretty(&boot_profile).map_err(|e| format!("profile json: {e}"))?;
        write_file_on_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444)
            .await
            .map_err(|e| format!("write {BOOT_PROFILE_PATH}: {e:?}"))?;

        // 7b. Open/seed the independent native ESP (`os-esp-boot-v1`), resolve the single BLS
        //     entry + cmdline (`root=`, `os.usr=`, `init=`, `os.sysext=`, `os.confext=`,
        //     `systemd.volatile=`), discover `.extra.d/` sidecars + `/boot/homed-keys/*.json`
        //     pins BEFORE consuming `loader/oneshot`, stage verified `/.extra/` RO `MemFs`,
        //     mount ESP at Stage 1 `/boot`, write `/run/os/boot-policy.json` &
        //     `/run/os/boot-entry.json`, and set `/proc/cmdline` (`BOOT-R3-P1-03` / `#135`).
        let mut initial_locked_policy: Option<abi::boot::LockedBootPolicy> = None;
        let mut ext_ctl = crate::ext_ctl::NativeExtController::default();
        let mut homed_ctl = crate::homed_ctl::NativeHomedController::default();
        let mut boot_ctl = crate::boot_ctl::NativeBootCtlController::new(state_dir.clone());
        boot_ctl.trusted_anchor = release.trust.clone();
        boot_ctl.trusted_anchor_raw = release.trust_raw.clone();
        if let Some(trust) = release.trust.as_ref() {
            homed_ctl
                .signers
                .load_from_trust(trust)
                .map_err(|e| format!("load trusted homed signers from trust bundle: {e}"))?;
        }
        let mut stage1_extra_fs: Option<Rc<MemFs>> = None;
        if !boot_profile.recovery {
            if release.initramfs_sha384 != release.release.initramfs {
                return Err(
                    "mounted initramfs image digest does not match selected release.initramfs"
                        .into(),
                );
            }
            let signed_kernel = release
                .kernel_descriptor_raw
                .as_deref()
                .zip(release.kernel_signature_raw.as_deref());
            let signed_initramfs = release
                .initramfs_descriptor_raw
                .as_deref()
                .zip(release.initramfs_signature_raw.as_deref());
            let release_seq = release
                .release
                .effective_release_seq()
                .map_err(|e| format!("invalid release_seq: {e}"))?;
            let release_binding = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &release.release.kernel_descriptor_sha384,
                client_kernel_sha384: &release.release.loader.client_kernel_sha384,
                initramfs_sha384: &release.initramfs_sha384,
                initramfs_descriptor_sha384: release.initramfs_descriptor_sha384.as_deref(),
                root_template_sha384: Some(&release.release.root_template),
                release_seq,
                release_id: Some(&release.release_id),
                bundle_dir: Some(&release.bundle_dir),
            };
            let (resolved_stage1, esp_partuuid_opt) = if disk_image.is_some() {
                let (disk_esp, disk_esp_ro, disk_esp_src, disk_esp_slot, disk_esp_partuuid) =
                    open_disk_esp_volume(&vblk, &clock, boot_profile.volatile).await?;
                let now_sec = (clock)().sec;
                let mut effective_security = crate::boot_ctl::load_host_security_state(&state_dir)?;
                if let Some(t) = release.trust.as_ref() {
                    let trust_sec = crate::boot_ctl::security_state_from_trust(
                        t,
                        release.trust_raw.as_deref(),
                        now_sec,
                    );
                    effective_security.merge_monotonic(&trust_sec);
                }
                let version =
                    abi::boot::boot_version_for_generation(boot_profile.generation.as_deref())?;
                let mut resolved = resolve_native_stage1_esp_on_volume_with_entry(
                    disk_esp,
                    disk_esp_ro,
                    disk_esp_src,
                    &version,
                    &boot_profile,
                    Rc::clone(&clock),
                    release.trust.as_ref(),
                    effective_security,
                    Some(release_binding),
                    Some(&state_dir),
                    boot_entry.as_deref(),
                    stage1_fallback.as_ref(),
                )
                .await?;
                if resolved.locked_policy.volatile_mode && !resolved.esp_ro {
                    let _ = resolved.esp.close_clean().await;
                    let (ro_esp, ro_flag, _, _, _) =
                        open_disk_esp_volume(&vblk, &clock, true).await?;
                    resolved.esp = ro_esp;
                    resolved.esp_ro = ro_flag;
                }
                let _ = disk_esp_slot;
                (resolved, disk_esp_partuuid)
            } else {
                let resolved = resolve_native_stage1_esp_with_boot_state_entry(
                    Rc::clone(&head_store),
                    Rc::clone(&pack_store),
                    &boot_profile,
                    Rc::clone(&clock),
                    release.trust.as_ref(),
                    release.trust_raw.as_deref(),
                    signed_kernel,
                    signed_initramfs,
                    Some(release_binding),
                    Some(&state_dir),
                    boot_entry.as_deref(),
                    stage1_fallback.as_ref(),
                )
                .await?;
                (resolved, None)
            };
            let NativeResolvedStage1Esp {
                esp: esp_vol,
                esp_ro,
                esp_source,
                active: active_entry,
                dispatched_kernel: _dispatched_kernel,
                cmdline: effective_cmdline,
                locked_policy,
                verified_sidecars,
                verified_homed_keys,
                boot_esp_publisher_pins,
                boot_state: resolved_boot_state,
                security_state: resolved_security_state,
            } = resolved_stage1;
            let esp_fs = esp_vol.as_fs();
            boot_ctl.boot_state = resolved_boot_state;
            boot_ctl.security_state = resolved_security_state;
            boot_ctl.esp_fs = Some(esp_vol.clone());
            boot_ctl.active_boot_entry = Some(active_entry.clone());
            boot_volatile_flag.set(locked_policy.volatile_mode);
            vfs.set_volatile_overlay_allowed(locked_policy.volatile_mode);

            // Re-verify & load Stage 0 ESP `/boot/homed-keys/*.json` against
            // `locked_policy.homed_signer_pins` (zero TOCTOU re-read from ESP!).
            if verified_homed_keys.len() != locked_policy.homed_signer_pins.len() {
                let _ = esp_vol.close_clean().await;
                return Err(
                    "ESP homed signer count diverges from LockedBootPolicy.homed_signer_pins"
                        .into(),
                );
            }
            for ((pin, raw), locked_pin) in verified_homed_keys
                .iter()
                .zip(locked_policy.homed_signer_pins.iter())
            {
                if pin != locked_pin || os_image::digest(raw) != locked_pin.sha384 {
                    let _ = esp_vol.close_clean().await;
                    return Err(format!(
                        "ESP homed signer '{}' SHA-384 mismatch against LockedBootPolicy",
                        pin.name
                    ));
                }
                match homed_ctl.signers.add_signer_json(raw) {
                    Ok(_) => {}
                    Err(crate::homed_seam::HomedError::RevokedSigner(kid)) => {
                        eprintln!(
                            "os-native: skipping revoked ESP homed signer '{}' ({kid})",
                            pin.name
                        );
                    }
                    Err(e) => {
                        let _ = esp_vol.close_clean().await;
                        return Err(format!("load ESP homed signer '{}': {e}", pin.name));
                    }
                }
            }

            // Stage verified `.extra.d/` sidecar bytes into immutable RO `/.extra` MemFs
            // (re-verifying SHA-384 against `locked_policy.extra_sidecars`, zero TOCTOU!).
            let extra_mem = match crate::ext_ctl::build_verified_stage1_extra_memfs(
                &verified_sidecars,
                &locked_policy,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            )
            .await
            {
                Ok(m) => m,
                Err(msg) => {
                    let _ = esp_vol.close_clean().await;
                    return Err(msg);
                }
            };
            let extra_backing = Rc::new(
                MountBacking::new(Rc::clone(&extra_mem) as Rc<dyn Filesystem>, FsType::TmpFs)
                    .with_ceilings(true, false),
            );
            if let Err(e) = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    extra_backing,
                    None,
                    "stage1-extra",
                    "/.extra",
                    MountFlags {
                        rdonly: true,
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY
                        | mount_flags::MS_NOSUID
                        | mount_flags::MS_NODEV
                        | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
            {
                let _ = esp_vol.close_clean().await;
                return Err(format!("mount Stage 1 /.extra: {e:?}"));
            }
            stage1_extra_fs = Some(extra_mem);
            ext_ctl.esp_fs = Some(Rc::clone(&esp_fs));
            ext_ctl.boot_esp_publisher_pins = Some(boot_esp_publisher_pins);
            homed_ctl.esp_fs = Some(esp_vol.clone());

            let uki_cowtree_pin = match active_entry.kernel.as_ref() {
                Some(kdesc) => resolve_native_uki_cowtree_root_pin(
                    kdesc.expected_root_sha384.as_deref(),
                    kdesc.expected_root_kind.as_deref(),
                    Some(&release.release.root_template),
                ),
                None => Ok(None),
            };
            let uki_cowtree_pin = match uki_cowtree_pin {
                Ok(pin) => pin,
                Err(msg) => {
                    let _ = esp_vol.close_clean().await;
                    return Err(format!("UKI root pin rejected (EACCES): {msg}"));
                }
            };
            if uki_cowtree_pin.is_some()
                && matches!(locked_policy.root_target, abi::boot::RootTarget::Ephemeral)
            {
                let _ = esp_vol.close_clean().await;
                return Err(
                    "UKI root pin rejected (EACCES): os.cowfs.root.sha384 cannot be satisfied by ephemeral tmpfs root"
                        .into(),
                );
            }
            sysroot_pin_ctx.set_expected_pin(uki_cowtree_pin);
            let mut esp_backing_builder =
                MountBacking::new(Rc::clone(&esp_fs), esp_vol.fstype()).with_ceilings(esp_ro, false);
            if let Some(vdev) = esp_vol.volume_device() {
                esp_backing_builder = esp_backing_builder.with_volume_device(vdev);
            }
            let esp_backing = Rc::new(esp_backing_builder);
            if let Err(e) = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    esp_backing,
                    None,
                    &esp_source,
                    "/boot",
                    MountFlags {
                        rdonly: esp_ro,
                        ..MountFlags::default()
                    },
                    if esp_ro { mount_flags::MS_RDONLY } else { 0 },
                    None,
                )
                .await
            {
                let _ = esp_vol.close_clean().await;
                return Err(format!("mount Stage 1 /boot ESP: {e:?}"));
            }
            let policy_bytes = match serde_json::to_vec_pretty(&locked_policy) {
                Ok(b) => b,
                Err(e) => {
                    let _ = esp_vol.close_clean().await;
                    return Err(format!("boot-policy json: {e}"));
                }
            };
            if let Err(e) =
                write_file_on_vfs(&vfs, abi::boot::BOOT_POLICY_PATH, &policy_bytes, 0o444).await
            {
                let _ = esp_vol.close_clean().await;
                return Err(format!("write {}: {e:?}", abi::boot::BOOT_POLICY_PATH));
            }
            let entry_bytes = match serde_json::to_vec_pretty(&active_entry) {
                Ok(b) => b,
                Err(e) => {
                    let _ = esp_vol.close_clean().await;
                    return Err(format!("boot-entry json: {e}"));
                }
            };
            if let Err(e) =
                write_file_on_vfs(&vfs, abi::boot::ACTIVE_BOOT_ENTRY_PATH, &entry_bytes, 0o444)
                    .await
            {
                let _ = esp_vol.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot::ACTIVE_BOOT_ENTRY_PATH
                ));
            }
            if let Some(ref attempt) = boot_ctl.boot_state.active_attempt
                && let Err(e) = crate::boot_ctl::project_boot_attempt_json(&vfs, attempt).await
            {
                let _ = esp_vol.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot_ctl::BOOT_ATTEMPT_RUNTIME_PATH
                ));
            }
            if let Err(e) =
                crate::boot_ctl::project_security_state_json(&vfs, &boot_ctl.security_state).await
            {
                let _ = esp_vol.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot_ctl::SECURITY_STATE_RUNTIME_PATH
                ));
            }
            if let Err(e) = crate::boot_ctl::project_soft_reboot_count(&vfs, 0).await {
                let _ = esp_vol.close_clean().await;
                return Err(format!(
                    "write {}: {e:?}",
                    abi::boot_ctl::SOFT_REBOOT_COUNT_PATH
                ));
            }
            vfs.set_cmdline(effective_cmdline.clone());

            initial_locked_policy = Some(locked_policy);
            *esp_source_cell.borrow_mut() = Some((esp_source, esp_partuuid_opt));
            if let Some(sqlite_esp) = esp_vol.as_sqlite_cowfs() {
                *esp_cowfs_cell.borrow_mut() = Some(Rc::clone(sqlite_esp));
                cowfs_mounts.borrow_mut().push(Rc::clone(sqlite_esp));
            }
            *esp_volume_cell.borrow_mut() = Some(esp_vol);
        } else {
            boot_ctl.boot_state = crate::boot_ctl::load_host_boot_state(&state_dir)?;
            let mut sec = crate::boot_ctl::load_host_security_state(&state_dir)?;
            if let Some(t) = release.trust.as_ref() {
                sec.merge_monotonic(&crate::boot_ctl::security_state_from_trust(
                    t,
                    release.trust_raw.as_deref(),
                    (clock)().sec,
                ));
            }
            boot_ctl.security_state = sec;
            let _ =
                crate::boot_ctl::project_security_state_json(&vfs, &boot_ctl.security_state).await;
            let _ = crate::boot_ctl::project_soft_reboot_count(&vfs, 0).await;
        }

        // 7c. Phase 6 (#137): Pre-unlock TPM2 measured boot (PCR 11 UKI/release/initramfs,
        //     PCR 12 effective cmdline + security trust anchor, PCR 13 sorted `.extra.d/`
        //     sidecars) strictly BEFORE `early_init` unlocks/mounts `/var`, and publish
        //     `/run/log/systemd/tpm2-measure.log` (`0444`, NDJSON).
        let pre_unlock_input = if let Some(ref policy) = initial_locked_policy {
            crate::tpm_ctl::PreUnlockMeasurementInput {
                uki_sha384: policy.uki_sha384.clone(),
                release_id: release.release_id.clone(),
                initramfs_sha384: policy
                    .initrd_sha384
                    .clone()
                    .unwrap_or_else(|| release.initramfs_sha384.clone()),
                effective_cmdline: policy.effective_cmdline.clone(),
                committed_trust_sha384: boot_ctl.security_state.committed_trust_sha384.clone(),
                extra_sidecars: policy
                    .extra_sidecars
                    .iter()
                    .map(crate::tpm_ctl::PreUnlockExtraSidecar::from)
                    .collect(),
                stage1_early_confexts: Vec::new(),
            }
        } else {
            crate::tpm_ctl::PreUnlockMeasurementInput {
                uki_sha384: release.release.kernel_descriptor_sha384.clone(),
                release_id: release.release_id.clone(),
                initramfs_sha384: release.initramfs_sha384.clone(),
                effective_cmdline: "recovery".to_string(),
                committed_trust_sha384: boot_ctl.security_state.committed_trust_sha384.clone(),
                extra_sidecars: Vec::new(),
                stage1_early_confexts: Vec::new(),
            }
        };
        if let Err(e) = tpm_ctl.measure_pre_unlock(&pre_unlock_input) {
            let mounts = cowfs_mounts.borrow().clone();
            for mount in mounts {
                let _ = mount.close_clean().await;
            }
            return Err(format!("pre-unlock TPM2 measurement failed: {e:?}"));
        }
        // B2: On fresh TPM2 hosts with 0 pcrlock policies yet, automatically seed
        // `$STATE/tpm2-pcrlock.json` with this active boot's live pre-unlock PCR 11–13 values
        // keyed by the active boot entry ID so sealing commands never fail with ENOENT.
        if tpm_ctl.has_tpm2() {
            let active_entry_id = initial_locked_policy
                .as_ref()
                .map(|p| p.qualified_id.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    initial_locked_policy
                        .as_ref()
                        .map(|p| p.entry_id.as_str())
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| {
                    boot_ctl
                        .boot_state
                        .active_attempt
                        .as_ref()
                        .map(|a| a.qualified_id.as_str())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("boot-current");
            if let Err(e) = tpm_ctl.seed_pcrlock_if_empty(active_entry_id) {
                let mounts = cowfs_mounts.borrow().clone();
                for mount in mounts {
                    let _ = mount.close_clean().await;
                }
                return Err(format!("seed initial TPM2 pcrlock failed: {e:?}"));
            }
        }
        if let Err(e) =
            crate::tpm_ctl::project_tpm2_measure_log(&vfs, &tpm_ctl.render_event_log_ndjson()).await
        {
            let mounts = cowfs_mounts.borrow().clone();
            for mount in mounts {
                let _ = mount.close_clean().await;
            }
            return Err(format!(
                "write {}: {e:?}",
                abi::tpm_ctl::TPM_MEASURE_LOG_PATH
            ));
        }

        let pid1_sig = SignalControl::new();
        pid1_sig.bind_cgroup_runtime(Arc::clone(&cgroup_rt));
        sig_ctrls.borrow_mut().insert(1, Arc::clone(&pid1_sig));
        cgroup_rt.sync_from_table(&proc_table.borrow());

        let exportd_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/exportd" || e.path == "/usr/bin/exportd.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let init_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/init" || e.path == "/usr/bin/init.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let kubelet_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/kubelet" || e.path == "/usr/bin/kubelet.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let netd_sha384 = release
            .base
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/netd" || e.path == "/usr/bin/netd.wasm")
            .and_then(|e| match &e.node {
                Node::File { sha384, .. } => Some(sha384.clone()),
                _ => None,
            });
        let trusted_gui_digests = extract_trusted_gui_digests(&release.base);

        let mut actor = Self {
            instance_id,
            state_dir,
            release: Some(release),
            boot_profile,
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store,
            pack_store,
            cowfs_mounts,
            raw_cowfs_mounts,
            dm_cowfs_mounts,
            detached_dm_cowfs_to_close,
            #[cfg(test)]
            fail_detached_dm_close_clean: Cell::new(None),
            root_cowfs,
            root_block_fs,
            esp_volume: esp_volume_cell,
            root_volume_uuid,
            sysroot_pin_ctx,
            ext: ext_ctl,
            homed: homed_ctl,
            boot_ctl,
            tpm_ctl,
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: false,
            boot_volatile_mode: boot_volatile_flag.get(),
            stage1_extra_fs,
            dev_fs,
            dev_pts,
            vblk,
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            gui_state,
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::new(netd_config),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384,
            init_pids: HashSet::new(),
            init_sha384,
            kubelet_pids: HashSet::new(),
            kubelet_sha384,
            netd_pids: HashSet::new(),
            netd_sha384,
            trusted_gui_digests,
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls,
            cgroup_rt,
            io_pace,
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock,
            concurrency: crate::io_uring_actor::NativeConcurrencyRuntime::new(),
            closed: false,
        };
        if let Some(policy) = initial_locked_policy {
            let Some(esp) = actor.boot_ctl.esp_fs.as_ref() else {
                let _ = actor.close_all_cowfs_clean_with_retry().await;
                return Err("missing Stage 1 ESP".into());
            };
            let esp_fs = esp.as_fs();
            // No key lookup or LUKS activation until measurements have succeeded and
            // the actor's write-once policy (not just its JSON projection) is installed.
            if let Err(e) = actor.lock_boot_policy(policy.clone()) {
                let _ = actor.close_all_cowfs_clean_with_retry().await;
                return Err(format!("lock boot policy: {e}"));
            }
            if let Err(msg) = unlock_stage1_rd_luks_devices(
                &actor.vfs,
                &actor.vblk,
                &dm_reg,
                esp_fs.as_ref(),
                &actor.clock,
                &policy.effective_cmdline,
                &luks_passphrases,
                policy.volatile_mode,
            )
            .await
            {
                actor.reset_boot_policy_for_reboot();
                let _ = actor.close_all_cowfs_clean_with_retry().await;
                return Err(msg);
            }
        }

        // Load `/init` (`early_init.wasm`) for PID 1.
        let pid1_image = match actor
            .load_executable(
                1,
                "/init",
                vec!["/init".to_string()],
                vec![
                    "PATH=/usr/bin:/bin:/sbin".to_string(),
                    "OS_BOOT_STAGE=1".to_string(),
                ],
                false,
            )
            .await
        {
            Ok(img) => img,
            Err(e) => {
                if let Err(ce) = actor.close_all_cowfs_clean_with_retry().await {
                    eprintln!("os-native: boot_host rollback storage close failed: {ce}");
                }
                return Err(format!("load Stage 1 /init: {e:?}"));
            }
        };

        Ok((actor, pid1_sig, pid1_image))
    }
}
