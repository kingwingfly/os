use super::fd_alloc::release_secondary_cowfs_mount;
use super::*;
use crate::{INIT, Kernel};
use abi::Errno;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use vfs::cgroupfs::{
    CgroupBridge, CgroupCpuStat, CgroupDirInfo, CgroupIoDeviceStat, CgroupMemoryEvents,
    CgroupPidsEvents,
};
use vfs::devfs::{DevPtsFs, DevTmpFs};
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry};
use vfs::guidev::GuiDeviceBackend;
use vfs::imagefs::BuildAssetSizes;
use vfs::loopdev::{LoopDeviceBackend, LoopRegistry, parse_loop_device_path};
use vfs::memfs::MemFs;
use vfs::tundev::TunDeviceBackend;
use vfs::vblk::{CowfsMountOptions, VblkDeviceBackend, VblkRegistry, is_non_block_tree_source};
use vfs::{
    BoxFuture, Cred, Filesystem, FsId, MountBacking, MountId, MountNamespace, StartAnchor, Vfs,
    VfsIoHook,
};

/// RAII guard registering an unpublished cloned `MountNamespace` in `VfsRuntime::pending_session_nss`
/// (`R6-H3`) so `collect_extra_namespaces()` sweeps it during async setup/teardown and automatically
/// removes it on drop or atomic publish.
pub(crate) struct PendingSessionNsGuard<'a> {
    vfs_rt: &'a RefCell<VfsRuntime>,
    token: Option<u64>,
}

impl<'a> PendingSessionNsGuard<'a> {
    pub(crate) fn register(
        vfs_rt: &'a RefCell<VfsRuntime>,
        ns: &Rc<RefCell<MountNamespace>>,
    ) -> Self {
        let mut rt = vfs_rt.borrow_mut();
        Self::register_locked(vfs_rt, &mut rt, ns)
    }

    pub(crate) fn register_locked(
        vfs_rt: &'a RefCell<VfsRuntime>,
        rt: &mut VfsRuntime,
        ns: &Rc<RefCell<MountNamespace>>,
    ) -> Self {
        rt.next_pending_session_ns_id = rt.next_pending_session_ns_id.wrapping_add(1).max(1);
        let token = rt.next_pending_session_ns_id;
        rt.pending_session_nss.insert(token, Rc::clone(ns));
        Self {
            vfs_rt,
            token: Some(token),
        }
    }

    pub(crate) fn take_token(&mut self) -> Option<u64> {
        self.token.take()
    }
}

impl Drop for PendingSessionNsGuard<'_> {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            self.vfs_rt.borrow_mut().pending_session_nss.remove(&tok);
        }
    }
}

impl VfsRuntime {
    /// Guard `/proc/cmdline` writes against mutation after Stage 1 boot policy lock (`EPERM`).
    #[allow(dead_code)]
    pub(crate) fn try_set_cmdline(&self, cmdline: impl Into<String>) -> Result<(), abi::Error> {
        self.boot_policy.try_set_cmdline(&self.vfs, cmdline)
    }

    /// Guard active boot entry assignment against post-lock mutation or policy divergence (`EPERM`).
    pub(crate) fn try_set_active_boot_entry(
        &mut self,
        entry: abi::boot::ActiveBootEntry,
    ) -> Result<(), abi::Error> {
        if self.boot_policy.is_locked() && self.active_boot_entry.is_some() {
            return Err(abi::Error::because(
                Errno::EPERM,
                "active boot entry is immutable after boot policy lock",
            ));
        }
        self.boot_policy.verify_active_entry_matches(&entry)?;
        self.active_boot_entry = Some(entry);
        Ok(())
    }
}

pub(super) fn install_vfs_proc_hooks(vfs: &Vfs, state: &Rc<RefCell<crate::State>>) {
    let s1 = Rc::clone(state);
    vfs.set_proc_snapshot_hook(Rc::new(move |pid| {
        let state = s1.try_borrow().ok()?;
        let snap = state.table.proc_snapshot(pid)?;
        Some(vfs::procfs::ProcMetaSnapshot {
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
    let s2 = Rc::clone(state);
    vfs.set_proc_list_hook(Rc::new(move || {
        s2.try_borrow()
            .map(|st| st.table.all_pids())
            .unwrap_or_default()
    }));
    let s3 = Rc::clone(state);
    vfs.set_uptime_hook(Rc::new(move || {
        s3.try_borrow()
            .map(|st| st.table.uptime_secs(crate::now_secs()))
            .unwrap_or(0)
    }));
}

pub(super) const MAX_NEGATIVE_ACCOUNT_CACHE: usize = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AccountFileStamp {
    exists: bool,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: u64,
    mtime_nsec: u32,
    ctime: u64,
    ctime_nsec: u32,
}

pub(super) fn homed_account_fingerprint(
    homed: &crate::homed_bridge::HomedManagerState,
) -> (u64, u64) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for active in homed.registry.list() {
        let r = active.record();
        for b in r.uid.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in r.gid.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in r.user_name.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (homed.mount_gen, h)
}

pub(super) fn insert_negative_account_id(
    set: &mut HashSet<u32>,
    order: &mut VecDeque<u32>,
    id: u32,
) {
    if set.contains(&id) {
        return;
    }
    while set.len() >= MAX_NEGATIVE_ACCOUNT_CACHE {
        if let Some(evicted) = order.pop_front() {
            set.remove(&evicted);
        } else {
            set.clear();
            break;
        }
    }
    set.insert(id);
    order.push_back(id);
}

pub(super) async fn stat_account_file(vfs: &Vfs, path: &str) -> AccountFileStamp {
    match vfs.statat(INIT, StartAnchor::Root, path, false).await {
        Ok(st) => AccountFileStamp {
            exists: true,
            dev: st.dev,
            ino: st.ino,
            size: st.size,
            mtime: st.mtime,
            mtime_nsec: st.mtime_nsec,
            ctime: st.ctime,
            ctime_nsec: st.ctime_nsec,
        },
        Err(_) => AccountFileStamp::default(),
    }
}

pub(super) async fn read_etc_account_stamps(vfs: &Vfs) -> (AccountFileStamp, AccountFileStamp) {
    let pw = stat_account_file(vfs, "/etc/passwd").await;
    let gr = stat_account_file(vfs, "/etc/group").await;
    (pw, gr)
}

pub(super) fn default_uid_names() -> HashMap<u32, String> {
    HashMap::from([
        (0u32, "root".to_string()),
        (998u32, "exportd".to_string()),
        (65534u32, "nobody".to_string()),
    ])
}

pub(super) fn default_gid_names() -> HashMap<u32, String> {
    HashMap::from([
        (0u32, "root".to_string()),
        (10u32, "wheel".to_string()),
        (998u32, "exportd".to_string()),
        (65534u32, "nogroup".to_string()),
    ])
}

pub(super) fn default_asset_sizes() -> BuildAssetSizes {
    BuildAssetSizes {
        coreutils: 64 * 1024,
        utilities: 64 * 1024,
        dash: 64 * 1024,
        supervise: 64 * 1024,
        init: 64 * 1024,
        mountd: 64 * 1024,
        exportd: 64 * 1024,
        kubelet: 64 * 1024,
        netd: 64 * 1024,
    }
}

pub(super) type SeatDevFs = DevTmpFs<
    TunDeviceBackend<
        GuiDeviceBackend<
            DmCryptDeviceBackend<LoopDeviceBackend<VblkDeviceBackend<JsDeviceBackend>>>,
        >,
    >,
>;

pub(super) type ConstructedVfs = (
    Vfs,
    Rc<SeatDevFs>,
    Rc<DevPtsFs<JsDeviceBackend>>,
    Rc<VblkRegistry>,
    Rc<LoopRegistry>,
    Arc<DmCryptRegistry>,
    Rc<RefCell<CowfsMountContext>>,
    std::rc::Weak<MemFs>,
    FsId,
    Rc<HashMap<u64, String>>,
);

pub(super) struct DmCryptArchiveReader(std::sync::Arc<vfs::dmcrypt::DmCryptDevice>);

impl cowtree::archive::ArchiveReader for DmCryptArchiveReader {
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

pub(super) struct ActiveBrowserBlockCowFs<B: cowfs::BlockBacking + 'static> {
    key: String,
    fs: Rc<cowfs::CowFs<cowfs::BlockStore<B>, cowfs::BlockStore<B>>>,
    active_map: Rc<RefCell<HashMap<String, std::rc::Weak<ActiveBrowserBlockCowFs<B>>>>>,
    _guard: Box<dyn std::any::Any>,
}

impl<B: cowfs::BlockBacking + 'static> Drop for ActiveBrowserBlockCowFs<B> {
    fn drop(&mut self) {
        let mut map = self.active_map.borrow_mut();
        if map.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
            map.remove(&self.key);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_cowfs_mounter(
    factory: &vfs::DefaultFilesystemFactory,
    vblk: Rc<VblkRegistry>,
    loop_reg: Rc<LoopRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
    cowfs_ctx: Rc<RefCell<CowfsMountContext>>,
    devfs: Rc<crate::remote_volume_bridge::BrowserDevFs>,
    state: Rc<RefCell<crate::State>>,
    active_pid: Rc<Cell<Option<u32>>>,
) {
    let active_dm_groups: Rc<
        RefCell<
            HashMap<
                String,
                std::rc::Weak<ActiveBrowserBlockCowFs<cowfs::block_store::DmCryptBlockBacking>>,
            >,
        >,
    > = Rc::new(RefCell::new(HashMap::new()));
    let active_raw_groups: Rc<
        RefCell<
            HashMap<
                String,
                std::rc::Weak<ActiveBrowserBlockCowFs<cowfs::VolumeDeviceBlockBacking>>,
            >,
        >,
    > = Rc::new(RefCell::new(HashMap::new()));
    factory.register_async_system_mounter(vfs::FsType::Cowfs, move |cred, source, flags, data| {
        let vblk = Rc::clone(&vblk);
        let loop_reg = Rc::clone(&loop_reg);
        let dm_reg = Arc::clone(&dm_reg);
        let cowfs_ctx = Rc::clone(&cowfs_ctx);
        let devfs = Rc::clone(&devfs);
        let state = Rc::clone(&state);
        let active_dm_groups = Rc::clone(&active_dm_groups);
        let active_raw_groups = Rc::clone(&active_raw_groups);
        let pid = active_pid.get();
        Box::pin(async move {
            let opts = CowfsMountOptions::parse(data.as_deref())?;
            if is_non_block_tree_source(&source) {
                return Err(Errno::ENOTBLK);
            }
            let ro = flags.rdonly || opts.ro;

            let device_tag = source
                .strip_prefix("/dev/")
                .filter(|vd| vd.starts_with("vd"))
                .map(vfs::vblk::vblk_rdev);
            let device = device_tag
                .as_deref()
                .map(|tag| vblk.device_for_rdev(tag))
                .transpose()?;
            let remote_device = device.as_ref().and_then(|d| d.remote_source());
            let remote = remote_device.as_deref().unwrap_or(&source);
            if remote.starts_with("oci:") {
                return crate::oci_bridge::mount_oci_cowfs(
                    remote,
                    &opts,
                    (state, pid, cred),
                    vblk,
                    devfs,
                )
                .await;
            }
            if opts.remote || remote.starts_with("remote:") {
                let ro = ro || device.as_ref().is_some_and(|d| d.is_read_only());
                return crate::remote_volume_bridge::mount_remote_cowfs(
                    (remote, device.as_ref().and_then(|d| d.pinned_remote_head())),
                    &opts,
                    ro,
                    (state, pid, cred),
                    vblk,
                    devfs,
                    cowfs_ctx,
                )
                .await;
            }
            if opts.takeover {
                return Err(Errno::EINVAL);
            }

            // 1. Read-only `.cowpack` (`OSCOWA2`) loop archive mount (`/dev/loopN`).
            if let Some(loop_idx) = parse_loop_device_path(&source) {
                let (backing_file, _binding_ro, archive_format, loop_guard) =
                    loop_reg.acquire_mount(loop_idx, !ro)?;
                if archive_format != "cowpack-v2" {
                    drop(loop_guard);
                    return Err(Errno::EINVAL);
                }
                let reader = Rc::new(cowfs::FileRefArchiveReader(backing_file));
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::CowFsConfig::local_browser(clock)
                    .with_arena(cowtree::ArenaConfig::fixed_32mib())
                    .with_subvol(&opts.subvol);
                let fs =
                    match cowfs::open_archive_cowfs(reader, format!("loop{loop_idx}"), cfg).await {
                        Ok(f) => Rc::new(f),
                        Err(e) => {
                            drop(loop_guard);
                            return Err(e);
                        }
                    };
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let backing = Rc::new(
                    MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(loop_guard)),
                );
                return Ok(vfs::MountedFs {
                    backing,
                    root,
                    root_in_fs: "/".to_string(),
                });
            }

            // fstab UUID= resolves to volume:<uuid>. Both forms must reuse the
            // verified boot writer instead of reopening the mapper or the JS store.
            let dm_root = cowfs_ctx.borrow().dm_root.clone();
            if let Some(group) = dm_root.filter(|root| {
                vfs::dmcrypt::parse_dm_device_path(&source) == Some(root.name.as_str())
                    || source.strip_prefix("volume:") == Some(root.fs.volume_id().0.as_str())
            }) {
                if group.fs.is_closed() || (!ro && opts.excl) {
                    return Err(Errno::EBUSY);
                }
                if !ro && group.fs.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let subvol = cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                let view = group.fs.open_subvol_view(&subvol)?;
                let root = view.root();
                let dev = crate::boot_stage::cowfs_volume_device_for_subvol(
                    Rc::clone(&group.fs),
                    &subvol,
                );
                let readonly =
                    ro || group.fs.is_subvol_read_only(&subvol) || subvol == group.fs.subvol();
                let backing = MountBacking::new(view, vfs::FsType::Cowfs)
                    .with_volume_device(Rc::new(dev))
                    .with_ceilings(readonly, false);
                return Ok(vfs::MountedFs {
                    backing: Rc::new(backing),
                    root,
                    root_in_fs: format!("/{subvol}"),
                });
            }

            // 1b. dm-crypt `/dev/mapper/<name>` mount: supports BOTH RW/RO `OSCOWB1\0`
            // `DmCryptBlockBacking` `BlockStore` volumes (Phase 4 #135, including simultaneous
            // multi-subvolume reuse `-o subvol=@`, `-o subvol=@home`, `-o subvol=@var`) AND
            // read-only `.cowpack` (`OSCOWA1`/`OSCOWA2`) archives (`BOOT-R3-P1-02`).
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
                    let target_subvol = cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                    let view = group.fs.open_subvol_view(&target_subvol)?;
                    let effective_ro = ro || group.fs.is_subvol_read_only(&target_subvol);
                    let root = view.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                        Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(&group.fs),
                            &target_subvol,
                        ));
                    let holder = Rc::clone(&group);
                    let mut mb = MountBacking::new(view, vfs::FsType::Cowfs)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(holder));
                    if effective_ro {
                        mb = mb.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(mb),
                        root,
                        root_in_fs: format!("/{target_subvol}"),
                    });
                }

                let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, !ro)?;
                let mut magic = [0u8; 8];
                let is_block_store = dm_dev.data_size()
                    >= cowfs::block_store::BLOCK_STORE_MIN_BYTES
                    && dm_dev.read_at(0, &mut magic).await.is_ok_and(|n| n == 8)
                    && magic == cowfs::block_store::BLOCK_STORE_MAGIC;
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::apply_mount_subvol_options(
                    cowfs::CowFsConfig::local_browser(clock)
                        .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                    &opts,
                );
                if is_block_store {
                    let block_backing = Rc::new(cowfs::block_store::DmCryptBlockBacking(dm_dev));
                    let store = match cowfs::block_store::open_block_store(block_backing).await {
                        Ok(s) => Rc::new(s),
                        Err(e) => {
                            drop(dm_guard);
                            return Err(e);
                        }
                    };
                    let mode = if ro {
                        cowfs::CowFsOpenMode::ReadOnly
                    } else {
                        cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
                    };
                    let fs = match cowfs::CowFs::open(
                        Rc::clone(&store),
                        Rc::clone(&store),
                        store.volume_id(),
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
                    let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
                    let root = fs.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                        Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(&fs),
                            &active_subvol,
                        ));
                    let group = Rc::new(ActiveBrowserBlockCowFs {
                        key: dm_name.to_string(),
                        fs: Rc::clone(&fs),
                        active_map: Rc::clone(&active_dm_groups),
                        _guard: Box::new(dm_guard),
                    });
                    active_dm_groups
                        .borrow_mut()
                        .insert(dm_name.to_string(), Rc::downgrade(&group));
                    let mut mb = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(group));
                    if effective_ro {
                        mb = mb.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(mb),
                        root,
                        root_in_fs: format!("/{active_subvol}"),
                    });
                }
                if !ro {
                    drop(dm_guard);
                    return Err(Errno::EROFS);
                }
                let reader = Rc::new(DmCryptArchiveReader(dm_dev));
                let fs = match cowfs::open_archive_cowfs(reader, format!("dm:{dm_name}"), cfg).await
                {
                    Ok(f) => Rc::new(f),
                    Err(e) => {
                        drop(dm_guard);
                        return Err(e);
                    }
                };
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let backing = Rc::new(
                    MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(dm_guard)),
                );
                return Ok(vfs::MountedFs {
                    backing,
                    root,
                    root_in_fs: "/".to_string(),
                });
            }

            // 1c. Raw block device / GPT partition slice (`/dev/vdNpM` or raw `/dev/vdN`)
            // carrying an `OSCOWB1\0` `BlockStore`, with simultaneous multi-subvolume reuse.
            if let Some(raw_dev) = device.as_ref().filter(|d| d.is_raw_block()) {
                let slot = source.strip_prefix("/dev/").ok_or(Errno::ENOTBLK)?;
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
                    let target_subvol = cowfs::resolve_mount_subvol_name(&group.fs, &opts)?;
                    let view = group.fs.open_subvol_view(&target_subvol)?;
                    let effective_ro = ro || group.fs.is_subvol_read_only(&target_subvol);
                    let root = view.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                        Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                            Rc::clone(&group.fs),
                            &target_subvol,
                        ));
                    let holder = Rc::clone(&group);
                    let mut mb = MountBacking::new(view, vfs::FsType::Cowfs)
                        .with_volume_device(dev)
                        .with_on_release(move || drop(holder));
                    if effective_ro {
                        mb = mb.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(mb),
                        root,
                        root_in_fs: format!("/{target_subvol}"),
                    });
                }

                let rdev = vblk.registered_rdev(slot)?;
                let lease_guard = vblk.acquire_lease(&rdev, !ro)?;
                let mut magic = [0u8; 8];
                let has_magic = cowfs::read_raw_exact(&**raw_dev, 0, &mut magic)
                    .await
                    .is_ok()
                    && magic == cowfs::block_store::BLOCK_STORE_MAGIC;
                if !has_magic {
                    drop(lease_guard);
                    return Err(Errno::EINVAL);
                }
                let block_backing = match cowfs::VolumeDeviceBlockBacking::new(Rc::clone(raw_dev)) {
                    Ok(b) => Rc::new(b),
                    Err(e) => {
                        drop(lease_guard);
                        return Err(e);
                    }
                };
                let store = match cowfs::block_store::open_block_store(block_backing).await {
                    Ok(s) => Rc::new(s),
                    Err(e) => {
                        drop(lease_guard);
                        return Err(e);
                    }
                };
                let mode = if ro {
                    cowfs::CowFsOpenMode::ReadOnly
                } else {
                    cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
                };
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::apply_mount_subvol_options(
                    cowfs::CowFsConfig::local_browser(clock)
                        .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                    &opts,
                );
                let fs = match cowfs::CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    store.volume_id(),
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
                let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                        Rc::clone(&fs),
                        &active_subvol,
                    ));
                let group = Rc::new(ActiveBrowserBlockCowFs {
                    key: slot.to_string(),
                    fs: Rc::clone(&fs),
                    active_map: Rc::clone(&active_raw_groups),
                    _guard: Box::new(lease_guard),
                });
                active_raw_groups
                    .borrow_mut()
                    .insert(slot.to_string(), Rc::downgrade(&group));
                let mut mb = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                    .with_volume_device(dev)
                    .with_on_release(move || drop(group));
                if effective_ro {
                    mb = mb.with_ceilings(true, false);
                }
                return Ok(vfs::MountedFs {
                    backing: Rc::new(mb),
                    root,
                    root_in_fs: format!("/{active_subvol}"),
                });
            }

            // 2. Read-only named snapshot mount (`snapshot:<vol>@<snap>`).
            if let Some(rest) = source.strip_prefix("snapshot:") {
                let (vol_str, snap_name) = rest.split_once('@').ok_or(Errno::EINVAL)?;
                if vol_str.is_empty()
                    || vol_str.contains(['/', '\0'])
                    || snap_name.is_empty()
                    || snap_name.contains(['/', '\0'])
                {
                    return Err(Errno::EINVAL);
                }
                let store = cowfs_ctx.borrow().store.clone().ok_or(Errno::ENODEV)?;
                let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                let cfg = cowfs::CowFsConfig::local_browser(clock)
                    .with_arena(cowtree::ArenaConfig::fixed_32mib())
                    .with_subvol(&opts.subvol);
                let fs = Rc::new(
                    cowfs::CowFs::open(
                        Rc::clone(&store),
                        store,
                        cowtree::VolumeId(vol_str.to_string()),
                        cowfs::CowFsOpenMode::Snapshot(snap_name.to_string()),
                        cfg,
                    )
                    .await?,
                );
                let root = fs.root();
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                let fs_close = Rc::clone(&fs);
                let backing = Rc::new(
                    MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                        .with_ceilings(true, false)
                        .with_volume_device(dev)
                        .with_on_release(move || {
                            #[cfg(target_arch = "wasm32")]
                            wasm_bindgen_futures::spawn_local(async move {
                                let _ = fs_close.close_clean().await;
                            });
                            #[cfg(not(target_arch = "wasm32"))]
                            let _ = fs_close;
                        }),
                );
                return Ok(vfs::MountedFs {
                    backing,
                    root,
                    root_in_fs: "/".to_string(),
                });
            }

            // 3. Managed `/dev/vdN` or `volume:<uuid>` mount (reusing an active live `CowFs`
            //    via `open_subvol_view` when already mounted, e.g. `-o subvol=data`).
            let (volume_id, vd_tag) = if let Some(dev) = device {
                (dev.volume_id().to_string(), device_tag)
            } else if let Some(vol) = source.strip_prefix("volume:") {
                if vol.is_empty() || vol.contains(['/', '\0']) {
                    return Err(Errno::EINVAL);
                }
                let vd = vblk
                    .find_by_volume(vol)
                    .map(|(name, _)| vblk.registered_rdev(&name))
                    .transpose()?;
                (vol.to_string(), vd)
            } else {
                return Err(Errno::ENOTBLK);
            };

            let existing = cowfs_ctx
                .borrow()
                .active_volumes
                .get(&volume_id)
                .filter(|fs| !fs.is_closed())
                .cloned();
            if !ro && opts.excl && existing.is_some() {
                return Err(Errno::EBUSY);
            }
            if let Some(existing_fs) = existing.filter(|_| !ro) {
                if existing_fs.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let target_subvol = cowfs::resolve_mount_subvol_name(&existing_fs, &opts)?;
                let view = existing_fs.open_subvol_view(&target_subvol)?;
                let root = view.root();
                let effective_ro = ro || existing_fs.is_subvol_read_only(&target_subvol);
                let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                    Rc::new(crate::boot_stage::cowfs_volume_device_for_subvol(
                        Rc::clone(&existing_fs),
                        &target_subvol,
                    ));
                let mut backing =
                    MountBacking::new(view, vfs::FsType::Cowfs).with_volume_device(dev);
                if effective_ro {
                    backing = backing.with_ceilings(true, false);
                }
                // Increment secondary mount ref-count so unmounting `@` before `-o subvol=`
                // never closes the shared `CowFs` prematurely.
                let fs_key = Rc::as_ptr(&existing_fs) as usize;
                let tracked_secondary = {
                    let mut ctx = cowfs_ctx.borrow_mut();
                    if let Some(track) = ctx.mounted_secondary.get_mut(&fs_key) {
                        track.mount_count = track.mount_count.saturating_add(1);
                        true
                    } else {
                        false
                    }
                };
                if tracked_secondary {
                    let ctx_rel = Rc::clone(&cowfs_ctx);
                    let vblk_rel = Rc::clone(&vblk);
                    backing = backing.with_on_release(move || {
                        release_secondary_cowfs_mount(&ctx_rel, &vblk_rel, fs_key);
                    });
                }
                return Ok(vfs::MountedFs {
                    backing: Rc::new(backing),
                    root,
                    root_in_fs: if target_subvol == "@" {
                        "/".to_string()
                    } else {
                        format!("/{target_subvol}")
                    },
                });
            }

            #[cfg(test)]
            {
                let test_stores = {
                    let ctx = cowfs_ctx.borrow();
                    if ctx.store.is_none() {
                        ctx.test_mem_stores.clone()
                    } else {
                        None
                    }
                };
                if let Some((hs, ps)) = test_stores {
                    let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
                    let cfg = cowfs::apply_mount_subvol_options(
                        cowfs::CowFsConfig::local_browser(clock)
                            .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                        &opts,
                    );
                    let open_mode = if ro {
                        cowfs::CowFsOpenMode::ReadOnly
                    } else {
                        cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
                    };
                    let fs = Rc::new(
                        cowfs::CowFs::open(
                            hs,
                            ps,
                            cowtree::VolumeId(volume_id.clone()),
                            open_mode,
                            cfg,
                        )
                        .await?,
                    );
                    let active_subvol = fs.subvol().to_string();
                    let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
                    let root = fs.root();
                    let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                        Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                    let mut backing =
                        MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                            .with_volume_device(dev);
                    if effective_ro {
                        backing = backing.with_ceilings(true, false);
                    }
                    return Ok(vfs::MountedFs {
                        backing: Rc::new(backing),
                        root,
                        root_in_fs: if active_subvol == "@" {
                            "/".to_string()
                        } else {
                            format!("/{active_subvol}")
                        },
                    });
                }
            }

            let store = cowfs_ctx.borrow().store.clone().ok_or(Errno::ENODEV)?;
            let clock: cowfs::CowFsClock = Rc::new(crate::cowfs_bridge::now_timespec);
            let base_cfg = cowfs::apply_mount_subvol_options(
                cowfs::CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(cowtree::ArenaConfig::fixed_32mib()),
                &opts,
            );
            let (cfg, dirty_binder) = crate::cowfs_bridge::bind_dirty_flush_timer::<
                crate::cowfs_bridge::JsCowfsStore,
                crate::cowfs_bridge::JsCowfsStore,
            >(base_cfg);
            let open_mode = if ro {
                cowfs::CowFsOpenMode::ReadOnly
            } else {
                cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive)
            };
            let fs = Rc::new(
                cowfs::CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    cowtree::VolumeId(volume_id.clone()),
                    open_mode,
                    cfg,
                )
                .await?,
            );
            let dirty_guard = if ro {
                None
            } else {
                Some(dirty_binder.attach(&fs))
            };
            let fs_key = Rc::as_ptr(&fs) as usize;
            let root = fs.root();
            let dev: Rc<dyn vfs::vblk::VolumeDevice> =
                Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));

            {
                let mut ctx = cowfs_ctx.borrow_mut();
                if !ro {
                    ctx.active_volumes.insert(volume_id.clone(), Rc::clone(&fs));
                    if let Some(ref vd) = vd_tag {
                        let _ = vblk.replace_for_rdev(vd, Rc::clone(&dev));
                    }
                }
                ctx.mounted_secondary.insert(
                    fs_key,
                    CowfsMountTrack {
                        volume_id: volume_id.clone(),
                        vd_tag: if ro { None } else { vd_tag.clone() },
                        fs: Rc::clone(&fs),
                        mount_count: 1,
                        _dirty_guard: dirty_guard,
                    },
                );
            }

            let active_subvol = fs.subvol().to_string();
            let effective_ro = ro || fs.is_subvol_read_only(&active_subvol);
            let ctx_rel = Rc::clone(&cowfs_ctx);
            let vblk_rel = Rc::clone(&vblk);
            let mut backing = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
                .with_volume_device(dev)
                .with_on_release(move || {
                    release_secondary_cowfs_mount(&ctx_rel, &vblk_rel, fs_key);
                });
            if effective_ro {
                backing = backing.with_ceilings(true, false);
            }
            Ok(vfs::MountedFs {
                backing: Rc::new(backing),
                root,
                root_in_fs: if active_subvol == "@" {
                    "/".to_string()
                } else {
                    format!("/{active_subvol}")
                },
            })
        })
    });
}

pub(super) struct BrowserVfsIoHook {
    pub(super) state: Rc<RefCell<crate::State>>,
}

impl VfsIoHook for BrowserVfsIoHook {
    fn pace_io<'a>(
        &'a self,
        pid: u32,
        dev_key: &'a str,
        is_write: bool,
        bytes: u64,
        nonblock: bool,
    ) -> BoxFuture<'a, ()> {
        if bytes == 0 {
            return Box::pin(async { Ok(()) });
        }
        let dir = if is_write {
            kernel::cgroup_accounting::IoDirection::Write
        } else {
            kernel::cgroup_accounting::IoDirection::Read
        };
        let now_ms = crate::now_ms();
        let decision = {
            let mut st = self.state.borrow_mut();
            st.table
                .pace_local_io(pid, dev_key, dir, bytes, 1, now_ms, nonblock)
        };
        Box::pin(async move {
            match decision {
                Ok(dec) => {
                    if dec.sleep_ms > 0 {
                        #[cfg(target_arch = "wasm32")]
                        {
                            let _ =
                                crate::helper::sleep_ms(dec.sleep_ms.min(u32::MAX as u64) as u32)
                                    .await;
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            std::thread::sleep(std::time::Duration::from_millis(
                                dec.sleep_ms.min(50),
                            ));
                        }
                    }
                    Ok(())
                }
                Err(e) if e.errno == Errno::EAGAIN => Err(Errno::EAGAIN),
                Err(_) => Ok(()),
            }
        })
    }

    fn record_io(&self, pid: u32, dev_key: &str, is_write: bool, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let dir = if is_write {
            kernel::cgroup_accounting::IoDirection::Write
        } else {
            kernel::cgroup_accounting::IoDirection::Read
        };
        if let Ok(mut st) = self.state.try_borrow_mut() {
            let _ = st.table.record_local_io(pid, dev_key, dir, bytes);
        }
    }
}

pub(super) struct BrowserCgroupBridge {
    state: Rc<RefCell<crate::State>>,
}

impl BrowserCgroupBridge {
    pub(super) fn new(state: Rc<RefCell<crate::State>>) -> Self {
        Self { state }
    }
}

impl CgroupBridge for BrowserCgroupBridge {
    fn stat_cgroup(&self, path: &str) -> vfs::Result<CgroupDirInfo> {
        let st = self.state.borrow();
        let snap = st.table.cgroup_snapshot(path).map_err(|e| e.errno)?;
        Ok(CgroupDirInfo {
            path: snap.path,
            owner_uid: snap.owner_uid,
            owner_gid: snap.owner_gid,
            controllers: snap.controllers,
            pids_current: snap.pids_current,
            pids_max: snap.pids_max,
            pids_events: CgroupPidsEvents {
                max: snap.pids_events.max,
            },
            memory_current: snap.memory_current,
            memory_max: snap.memory_max,
            memory_peak: snap.memory_peak,
            memory_events: CgroupMemoryEvents {
                max: snap.memory_events.max,
                oom: snap.memory_events.oom,
                oom_kill: snap.memory_events.oom_kill,
            },
            io_max: snap.io_max,
            io_stat: snap
                .io_stat
                .devices
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        CgroupIoDeviceStat {
                            rbytes: v.rbytes,
                            wbytes: v.wbytes,
                            rios: v.rios,
                            wios: v.wios,
                        },
                    )
                })
                .collect(),
            cpu_max: snap.cpu_max,
            cpu_weight: snap.cpu_weight,
            cpu_stat: CgroupCpuStat {
                usage_usec: snap.cpu_stat.usage_usec,
                user_usec: snap.cpu_stat.user_usec,
                system_usec: snap.cpu_stat.system_usec,
                nr_periods: snap.cpu_stat.nr_periods,
                nr_throttled: snap.cpu_stat.nr_throttled,
                throttled_usec: snap.cpu_stat.throttled_usec,
            },
            requested_freeze: snap.requested_freeze,
            frozen: snap.frozen,
            devices_allow: snap.devices_allow,
            devices_deny: snap.devices_deny,
            direct_pids: snap.direct_pids,
            subtree_populated: snap.subtree_populated,
        })
    }

    fn subtree_control(&self, path: &str) -> vfs::Result<String> {
        Ok(self
            .state
            .borrow()
            .table
            .cgroup_snapshot(path)
            .map_err(|e| e.errno)?
            .subtree_control)
    }

    fn direct_threads(&self, path: &str) -> vfs::Result<Vec<u32>> {
        self.state
            .borrow()
            .table
            .direct_tids_in_cgroup(path)
            .map_err(|e| e.errno)
    }

    fn list_children(&self, path: &str) -> vfs::Result<Vec<String>> {
        self.state
            .borrow()
            .table
            .cgroup_children(path)
            .map_err(|e| e.errno)
    }

    fn create_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        self.state
            .borrow_mut()
            .table
            .cgroup_create(&cred.identity, None, path, None, None)
            .map_err(|e| e.errno)
    }

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> vfs::Result<()> {
        let mut st = self.state.borrow_mut();
        let batch = st
            .table
            .cgroup_remove_effects(&cred.identity, path)
            .map_err(|e| e.errno)?;
        st.pending_cgroup_effects.merge(batch);
        Ok(())
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> vfs::Result<()> {
        let mut st = self.state.borrow_mut();
        let batch = st
            .table
            .cgroup_set_effects(&cred.identity, path, key, value, crate::now_secs())
            .map_err(|e| e.errno)?;
        st.pending_cgroup_effects.merge(batch);
        Ok(())
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> vfs::Result<()> {
        let mut st = self.state.borrow_mut();
        let batch = st
            .table
            .cgroup_attach_effects(&cred.identity, pid, path)
            .map_err(|e| e.errno)?;
        st.pending_cgroup_effects.merge(batch);
        Ok(())
    }

    fn chown_cgroup(
        &self,
        cred: &Cred,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> vfs::Result<()> {
        self.state
            .borrow_mut()
            .table
            .cgroup_chown(&cred.identity, path, uid, gid)
            .map_err(|e| e.errno)
    }
}

pub(crate) struct RootCloudScope<F> {
    active_pid_cell: Rc<Cell<Option<u32>>>,
    page_sudo_cell: Rc<Cell<bool>>,
    active_pid: Option<u32>,
    page_sudo: bool,
    fut: F,
}

impl<F: std::future::Future> std::future::Future for RootCloudScope<F> {
    type Output = F::Output;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        struct Reset<'a> {
            active_pid_cell: &'a Cell<Option<u32>>,
            page_sudo_cell: &'a Cell<bool>,
            prev_pid: Option<u32>,
            prev_sudo: bool,
        }
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.active_pid_cell.set(self.prev_pid);
                self.page_sudo_cell.set(self.prev_sudo);
            }
        }
        // SAFETY: only `fut` is structurally pinned; the Rc/Cell/Option/bool fields are not.
        let this = unsafe { self.get_unchecked_mut() };
        let prev_pid = this.active_pid_cell.replace(this.active_pid);
        let prev_sudo = this.page_sudo_cell.replace(this.page_sudo);
        let _reset = Reset {
            active_pid_cell: &this.active_pid_cell,
            page_sudo_cell: &this.page_sudo_cell,
            prev_pid,
            prev_sudo,
        };
        unsafe { std::pin::Pin::new_unchecked(&mut this.fut) }.poll(cx)
    }
}

impl Kernel {
    /// Notify active sessions whose `MountNamespace` matches `target_ns_id` that mounts changed,
    /// pruning any user mounts that were detached (e.g. by CLI `umount`).
    pub(crate) fn notify_ns_changed(&self, target_ns_id: vfs::NamespaceId) {
        let mut notifications = Vec::new();
        {
            let mut rt = self.vfs_rt.borrow_mut();
            let mut detached_mounts = Vec::new();
            for sess in rt.sessions.values_mut() {
                if sess.mnt_ns.borrow().id() == target_ns_id {
                    let ns = sess.mnt_ns.borrow();
                    sess.user_mounts.retain(|_, um| {
                        let live = ns.contains_mount(um.mount_id);
                        if !live {
                            detached_mounts.push(um.mount_id);
                        }
                        live
                    });
                    drop(ns);
                    sess.generation = sess.generation.wrapping_add(1);
                    notifications.push((sess.session_id.clone(), sess.generation));
                }
            }
            for mid in detached_mounts {
                rt.evict_mount_execs(mid);
            }
        }
        for (sid, generation) in notifications {
            emit_mounts_changed(&sid, generation);
        }
    }

    /// Collect every live cloned `MountNamespace` distinct from `vfs.system_namespace()` (active
    /// desktop/shell sessions, guest session, and any per-process cloned namespaces).
    pub(crate) fn collect_extra_namespaces(&self, vfs: &Vfs) -> Vec<Rc<RefCell<MountNamespace>>> {
        let sys_id = vfs.system_namespace().borrow().id();
        let mut seen = BTreeSet::new();
        seen.insert(sys_id);
        let mut out = Vec::new();
        {
            let rt = self.vfs_rt.borrow();
            for sess in rt.sessions.values() {
                let id = sess.mnt_ns.borrow().id();
                if seen.insert(id) {
                    out.push(Rc::clone(&sess.mnt_ns));
                }
            }
            for pending_ns in rt.pending_session_nss.values() {
                let id = pending_ns.borrow().id();
                if seen.insert(id) {
                    out.push(Rc::clone(pending_ns));
                }
            }
            if let Some(guest) = &rt.guest_page {
                let id = guest.mnt_ns.borrow().id();
                if seen.insert(id) {
                    out.push(Rc::clone(&guest.mnt_ns));
                }
            }
        }
        let pids = self.state.borrow().table.all_pids();
        for p in pids {
            if let Ok(ns) = vfs.process_namespace(p) {
                let id = ns.borrow().id();
                if seen.insert(id) {
                    out.push(ns);
                }
            }
        }
        out
    }

    /// Notify `vfs.system_namespace()` and all supplied extra namespaces that mounts changed.
    pub(crate) fn notify_namespaces_changed(
        &self,
        vfs: &Vfs,
        extra_nss: &[Rc<RefCell<MountNamespace>>],
    ) {
        self.notify_ns_changed(vfs.system_namespace().borrow().id());
        for ns in extra_nss {
            self.notify_ns_changed(ns.borrow().id());
        }
    }

    pub(super) fn collect_mount_ids(ns: &Rc<RefCell<MountNamespace>>) -> Vec<MountId> {
        ns.borrow().mounts().keys().copied().collect()
    }

    pub(super) fn evict_detached_mount_ids(
        &self,
        ns: &Rc<RefCell<MountNamespace>>,
        before: Vec<MountId>,
    ) {
        let ns_b = ns.borrow();
        let gone: Vec<MountId> = before
            .into_iter()
            .filter(|mid| !ns_b.contains_mount(*mid))
            .collect();
        drop(ns_b);
        if !gone.is_empty() {
            let mut rt = self.vfs_rt.borrow_mut();
            for mid in gone {
                rt.evict_mount_execs(mid);
            }
        }
    }

    pub(super) fn with_root_cloud_scope<F>(
        &self,
        active_pid: Option<u32>,
        page_sudo: bool,
        fut: F,
    ) -> RootCloudScope<F>
    where
        F: std::future::Future,
    {
        let cloud_mount = Rc::clone(&self.vfs_rt.borrow().cloud_mount);
        RootCloudScope {
            active_pid_cell: Rc::clone(&cloud_mount.active_pid),
            page_sudo_cell: Rc::clone(&cloud_mount.page_sudo),
            active_pid,
            page_sudo,
            fut,
        }
    }

    pub(crate) fn with_proc_scope<F>(&self, pid: u32, fut: F) -> RootCloudScope<F>
    where
        F: std::future::Future,
    {
        self.with_root_cloud_scope(Some(pid), false, fut)
    }

    /// Resolve which PID's `CloudFs` scope should execute a single-fd `kfd_*` I/O call.
    /// Ordinarily returns `pid`. For a `CloudFs` open reference transferred over `SCM_RIGHTS`
    /// (`U-10`) to a receiver without cloud scope, permits ONLY single-fd I/O under the
    /// originating sender's scope while the sender's originating token remains active and unrevoked.
    pub(crate) fn scope_pid_for_kfd(&self, pid: u32, kfd: u32) -> vfs::Result<u32> {
        let attenuated = {
            let rt = self.vfs_rt.borrow();
            let Some(meta) = rt.proc_meta.get(&pid) else {
                return Ok(pid);
            };
            meta.attenuated_kfds.get(&kfd).cloned()
        };
        let Some((origin_pid, origin_token)) = attenuated else {
            return Ok(pid);
        };
        let state = self.state.borrow();
        if let Some(ref tok) = origin_token {
            if state.pending_revocations.contains(tok) {
                return Err(Errno::EACCES);
            }
            let valid_owner = state.table.proc(origin_pid).is_some_and(|p| {
                p.state != abi::ProcState::Zombie
                    && p.cred.cloud_access
                    && p.cred.remote.as_ref().is_some_and(|r| r.token == *tok)
            });
            if !valid_owner {
                return Err(Errno::EACCES);
            }
        } else {
            let valid_owner = state
                .table
                .proc(origin_pid)
                .is_some_and(|p| p.state != abi::ProcState::Zombie && p.cred.cloud_access);
            if !valid_owner {
                return Err(Errno::EACCES);
            }
        }
        Ok(origin_pid)
    }

    pub(crate) async fn with_proc_scope_retry<T, F, Fut>(
        &self,
        pid: u32,
        mut make: F,
    ) -> vfs::Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = vfs::Result<T>>,
    {
        let before_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        let res = self.with_proc_scope(pid, make()).await;
        let after_uid = self
            .state
            .borrow()
            .table
            .proc(pid)
            .map(|p| p.cred.identity.id);
        let hydrated = before_uid == Some(os_core::permissions::GUEST)
            && after_uid.is_some_and(os_core::permissions::is_guest_id);
        if hydrated || after_uid != before_uid {
            self.sync_vfs_proc_creds(pid);
            if hydrated {
                let other_pids: Vec<u32> = self
                    .state
                    .borrow()
                    .table
                    .all_pids()
                    .into_iter()
                    .filter(|&p| p != pid && p != 1)
                    .collect();
                for opid in other_pids {
                    self.sync_vfs_proc_creds(opid);
                }
            }
        }
        if hydrated && matches!(res, Err(Errno::EACCES | Errno::EPERM)) {
            return self.with_proc_scope(pid, make()).await;
        }
        res
    }

    pub(crate) fn with_page_scope<F>(&self, sudo: bool, fut: F) -> RootCloudScope<F>
    where
        F: std::future::Future,
    {
        self.with_root_cloud_scope(None, sudo, fut)
    }
}
