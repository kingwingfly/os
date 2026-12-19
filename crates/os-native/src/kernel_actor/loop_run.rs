use super::*;
use crate::kernel_rpc::{KernelCmd, OpenFileReply, ReaddirEntry};
use abi::Errno;
use abi::contract::{Durability, WriterModel};
use cowtree::{COWFS_FORMAT_VERSION, HeadStore, VolumeId, WriterMode};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use vfs::devfs::DevTmpFs;
use vfs::dmcrypt::DmCryptRegistry;
use vfs::vblk::VblkRegistry;
use vfs::{Cred, Filesystem, Timespec};

impl KernelActor {
    /// Nonblocking command dispatcher: spawns potentially blocking async VFS operations onto the
    /// single-threaded `tokio::LocalSet` (bounded by `MAX_INFLIGHT_ACTOR_TASKS`) with poll-scoped
    /// caller context (`WithCellValue`) so blocked I/O never stalls `Kill`, `AckFreeze`, `ExitGroup`,
    /// `ThreadExited`, `Shutdown`, or independent peers.
    pub(crate) async fn dispatch_cmd(&mut self, cmd: KernelCmd) {
        if let Some(remaining) = self.try_dispatch_concurrent(cmd) {
            self.handle_cmd(remaining).await;
        }
    }

    pub(super) fn try_dispatch_concurrent(&mut self, cmd: KernelCmd) -> Option<KernelCmd> {
        if !self.concurrency.can_spawn_bg() {
            return Some(cmd);
        }
        let vfs = self.vfs.clone();
        let gui_caller = Rc::clone(&self.gui_caller);
        let io_pace = Rc::clone(&self.io_pace);
        let in_flight = Rc::clone(&self.concurrency.in_flight_io);

        match cmd {
            KernelCmd::OpenAt {
                pid,
                anchor,
                path,
                flags,
                mode,
                cloexec,
                reply,
            } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = crate::io_uring_actor::WithCellValue::new(
                        gui_caller,
                        Some(pid),
                        async move {
                            let kfd = vfs
                                .openat(pid, Self::anchor_to_start(anchor), &path, flags, mode)
                                .await?;
                            if cloexec {
                                let _ = vfs.process_fds(pid)?.borrow_mut().set_cloexec(kfd, true);
                            }
                            let stat = vfs.fstat(pid, kfd).await?;
                            let is_dir = stat.is_dir();
                            let path_only = (flags & abi::O_PATH) != 0;
                            let device = stat.rdev.clone();
                            Ok(OpenFileReply {
                                kfd,
                                is_dir,
                                path_only,
                                device,
                                stat,
                            })
                        },
                    )
                    .await;
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            KernelCmd::ReadKfd {
                pid,
                kfd,
                offset,
                len,
                already_paced,
                reply,
            } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = crate::io_uring_actor::WithCellValue::new(
                        gui_caller,
                        Some(pid),
                        async move {
                            if already_paced {
                                io_pace.skip_once_pid.set(Some(pid));
                            }
                            let capped = len.min(4 * 1024 * 1024);
                            let mut buf = vec![0u8; capped];
                            let out = match offset {
                                Some(off) => vfs.pread(pid, kfd, &mut buf, off).await,
                                None => vfs.read(pid, kfd, &mut buf).await,
                            }
                            .map(|n| {
                                buf.truncate(n);
                                buf
                            });
                            if io_pace.skip_once_pid.get() == Some(pid) {
                                io_pace.skip_once_pid.set(None);
                            }
                            out
                        },
                    )
                    .await;
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            KernelCmd::WriteKfd {
                pid,
                kfd,
                offset,
                data,
                already_paced,
                reply,
            } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = crate::io_uring_actor::WithCellValue::new(
                        gui_caller,
                        Some(pid),
                        async move {
                            if already_paced {
                                io_pace.skip_once_pid.set(Some(pid));
                            }
                            let out = match offset {
                                Some(off) => vfs.pwrite(pid, kfd, &data, off).await,
                                None => vfs.write(pid, kfd, &data).await,
                            };
                            if io_pace.skip_once_pid.get() == Some(pid) {
                                io_pace.skip_once_pid.set(None);
                            }
                            out
                        },
                    )
                    .await;
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            KernelCmd::FsyncKfd {
                pid,
                kfd,
                data_only,
                reply,
            } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = if data_only {
                        vfs.fdatasync(pid, kfd).await
                    } else {
                        vfs.fsync(pid, kfd).await
                    };
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            KernelCmd::FtruncateKfd {
                pid,
                kfd,
                size,
                reply,
            } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = vfs.ftruncate(pid, kfd, size).await;
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            KernelCmd::StatAt {
                pid,
                anchor,
                path,
                follow,
                reply,
            } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = vfs
                        .statat(pid, Self::anchor_to_start(anchor), &path, follow)
                        .await;
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            KernelCmd::ReaddirKfd { pid, kfd, reply } => {
                let h = tokio::task::spawn_local(async move {
                    let _guard = crate::io_uring_actor::InFlightIoGuard::enter(in_flight);
                    let res = vfs.fd_readdir(pid, kfd).await.map(|entries| {
                        entries
                            .into_iter()
                            .map(|e| ReaddirEntry {
                                name: e.name,
                                ino: e.node.ino,
                                filetype: match e.file_type {
                                    vfs::FileType::Dir => crate::errno::WASI_FILETYPE_DIRECTORY,
                                    vfs::FileType::File => crate::errno::WASI_FILETYPE_REGULAR_FILE,
                                    vfs::FileType::Symlink => {
                                        crate::errno::WASI_FILETYPE_SYMBOLIC_LINK
                                    }
                                    vfs::FileType::CharDevice => {
                                        crate::errno::WASI_FILETYPE_CHARACTER_DEVICE
                                    }
                                    vfs::FileType::Socket => {
                                        crate::errno::WASI_FILETYPE_SOCKET_STREAM
                                    }
                                    vfs::FileType::Fifo => crate::errno::WASI_FILETYPE_UNKNOWN,
                                },
                            })
                            .collect()
                    });
                    let _ = reply.send(res);
                });
                self.concurrency.track_bg_task(h);
                None
            }
            other => Some(other),
        }
    }

    /// Run the single-threaded Kernel Actor event loop until `Shutdown` or channel close.
    pub async fn run_loop(mut self, mut rx: mpsc::UnboundedReceiver<KernelCmd>) {
        let mut tick_interval = tokio::time::interval(Duration::from_millis(25));
        let mut flush_interval = tokio::time::interval(Duration::from_secs(1));
        let netd_notify = self.netd_host.notify_handle();
        loop {
            tokio::select! {
                biased;
                cmd = rx.recv() => {
                    match cmd {
                        Some(KernelCmd::Shutdown { reply }) => {
                            self.concurrency.abort_all_bg_tasks();
                            self.netd_host.abort_all_tasks();
                            self.overlay.shutdown_all();
                            for (&tid, ctrl) in self.sig_ctrls.borrow().iter() {
                                ctrl.deliver(abi::SIGKILL);
                                self.concurrency.futexes.interrupt_tid(tid);
                            }
                            self.wake.notify();
                            let res = self.close_all_cowfs_clean_with_retry().await;
                            let _ = reply.send(res);
                            break;
                        }
                        Some(cmd) => {
                            self.dispatch_cmd(cmd).await;
                            self.overlay.drain_pending(&self.tun_reg);
                            crate::io_uring_actor::drive_pending_sock_uring(
                                &self.vfs,
                                &mut self.socks,
                                &self.proc_table,
                                &self.concurrency,
                                &self.wake,
                            );
                            if self.netd_host.tick(&mut self.socks, &self.proc_table, &self.netd_pids) {
                                self.wake.notify();
                            }
                        }
                        None => {
                            self.concurrency.abort_all_bg_tasks();
                            self.netd_host.abort_all_tasks();
                            self.overlay.shutdown_all();
                            if let Err(e) = self.close_all_cowfs_clean_with_retry().await {
                                eprintln!(
                                    "os-native: channel-EOF storage close failed after retry: {e}"
                                );
                            }
                            break;
                        }
                    }
                }
                Some(ev) = self.overlay.actor_rx.recv() => {
                    self.overlay.apply_event(&self.tun_reg, ev);
                }
                _ = netd_notify.notified() => {
                    crate::io_uring_actor::drive_pending_sock_uring(
                        &self.vfs,
                        &mut self.socks,
                        &self.proc_table,
                        &self.concurrency,
                        &self.wake,
                    );
                    if self.netd_host.tick(&mut self.socks, &self.proc_table, &self.netd_pids) {
                        self.wake.notify();
                    }
                }
                _ = tick_interval.tick() => {
                    crate::io_uring_actor::drive_pending_sock_uring(
                        &self.vfs,
                        &mut self.socks,
                        &self.proc_table,
                        &self.concurrency,
                        &self.wake,
                    );
                    let vol = self.root_volume_uuid.borrow().clone();
                    let m = self.mount_host.tick(&self.vfs, &mut self.socks, &self.proc_table, vol.as_deref(), &self.export_bridge, &mut self.rights_side_table).await;
                    let k = self
                        .kubelet_host
                        .tick(&self.state_dir, &mut self.socks, &self.kubelet_pids)
                        .await;
                    let n = self.netd_host.tick(&mut self.socks, &self.proc_table, &self.netd_pids);
                    if m || k || n {
                        self.wake.notify();
                    }
                }
                _ = flush_interval.tick() => {
                    self.flush_dirty_cowfs_if_due().await;
                }
            }
        }
    }
}

pub(super) async fn rebind_vblk_slot<B: vfs::devfs::DeviceBackend + 'static>(
    vblk: &VblkRegistry,
    dev_fs: &DevTmpFs<B>,
    slot: &str,
    device: Rc<dyn vfs::vblk::VolumeDevice>,
) -> vfs::Result<String> {
    match vblk.replace_named(slot, Rc::clone(&device)) {
        Ok(()) => {}
        Err(Errno::EBUSY) => {
            vblk.detach(slot)?;
            vblk.attach_named(slot, device)?;
        }
        Err(e) => return Err(e),
    }
    let rdev = vblk.registered_rdev(slot)?;
    let mut rcred = Cred::root();
    rcred.umask = 0;
    match dev_fs.unlink(&rcred, &dev_fs.root(), slot).await {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(e) => return Err(e),
    }
    dev_fs
        .mknod(&rcred, &dev_fs.root(), slot, 0o660, &rdev)
        .await?;
    Ok(rdev)
}

pub(super) async fn close_mounts<T: Clone>(
    mounts: &RefCell<Vec<T>>,
    close: impl AsyncFn(T) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut failure = None;
    let count = mounts.borrow().len();
    for i in (0..count).rev() {
        let mount = mounts.borrow()[i].clone();
        match close(mount).await {
            Ok(()) => {
                mounts.borrow_mut().remove(i);
            }
            Err(e) => failure = Some(e),
        }
    }
    failure.map_or(Ok(()), Err)
}

pub(super) fn parse_mkfs_req_for_dm(
    raw_payload: &[u8],
) -> Result<abi::volume::CowfsMkfsReq, Errno> {
    if raw_payload.len() > vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX {
        return Err(Errno::E2BIG);
    }
    let req: abi::volume::CowfsMkfsReq = if raw_payload.is_empty() {
        abi::volume::CowfsMkfsReq::default()
    } else {
        serde_json::from_slice(raw_payload).map_err(|_| Errno::EINVAL)?
    };
    if let Some(ref lbl) = req.label
        && (lbl.contains('\0') || lbl.len() > 64)
    {
        return Err(Errno::EINVAL);
    }
    if let Some(ref vol) = req.volume
        && (vol.is_empty() || vol.len() > 255 || vol.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    Ok(req)
}

pub(super) async fn mkfs_dm_cowfs(
    dm_reg: &Arc<DmCryptRegistry>,
    dm_name: &str,
    req: &abi::volume::CowfsMkfsReq,
    now: Timespec,
) -> Result<abi::volume::CowfsInfoResp, Errno> {
    let (dm_dev, dm_guard) = dm_reg.acquire_mount(dm_name, true)?;
    if dm_dev.mount_count() > 1 {
        drop(dm_guard);
        return Err(Errno::EBUSY);
    }
    let format_res: Result<abi::volume::CowfsInfoResp, Errno> = async {
        let block_backing = Rc::new(os_cowfs::DmCryptBlockBacking(Arc::clone(&dm_dev)));
        let mut sb0_magic = [0u8; 8];
        let mut sb1_magic = [0u8; 8];
        let has_magic = dm_dev.data_size() >= os_cowfs::BLOCK_STORE_MIN_BYTES
            && (dm_dev
                .read_at(os_cowfs::SUPERBLOCK_SLOT_0_OFFSET, &mut sb0_magic)
                .await
                .is_ok_and(|n| n == 8 && sb0_magic == os_cowfs::BLOCK_STORE_MAGIC)
                || dm_dev
                    .read_at(os_cowfs::SUPERBLOCK_SLOT_1_OFFSET, &mut sb1_magic)
                    .await
                    .is_ok_and(|n| n == 8 && sb1_magic == os_cowfs::BLOCK_STORE_MAGIC));

        let existing = os_cowfs::open_block_store(Rc::clone(&block_backing)).await;
        if !req.force {
            match &existing {
                Ok(_) | Err(Errno::EPROTONOSUPPORT) => return Err(Errno::EEXIST),
                Err(Errno::ENOSPC) => return Err(Errno::ENOSPC),
                Err(Errno::EINVAL) => return Err(Errno::EINVAL),
                Err(_) if has_magic => return Err(Errno::EEXIST),
                Err(_) => {}
            }
        }

        let target_vol = match (&req.volume, &existing) {
            (Some(explicit), _) => VolumeId(explicit.clone()),
            (None, Ok(store)) => store.volume_id(),
            (None, Err(_)) => VolumeId(format!("dm:{dm_name}")),
        };
        let mut head = match existing {
            Ok(store)
                if store.volume_id() == target_vol
                    && store.read_head(&target_vol).await.is_ok() =>
            {
                let lease = store
                    .acquire_writer(&target_vol, WriterMode::Exclusive)
                    .await?;
                let (new_head, initial_nodes) = CowFs::<
                    os_cowfs::BlockStore<os_cowfs::DmCryptBlockBacking>,
                    os_cowfs::BlockStore<os_cowfs::DmCryptBlockBacking>,
                >::build_initial_volume_nodes_with_role(
                    target_vol,
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )?;
                store
                    .reformat_volume_with_lease(lease, &new_head, &initial_nodes)
                    .await?
            }
            _ => {
                let store =
                    os_cowfs::format_block_store(Rc::clone(&block_backing), target_vol.clone())
                        .await?;
                CowFs::format_volume_with_role(
                    &store,
                    &store,
                    target_vol,
                    0,
                    0,
                    0o755,
                    now,
                    req.label.as_deref(),
                    req.role.map(|r| r.as_str()),
                )
                .await?
            }
        };
        if let Some(factory_reset) = req.repart_factory_reset {
            let store = Rc::new(os_cowfs::open_block_store(Rc::clone(&block_backing)).await?);
            let cfg = CowFsConfig::local_native(Rc::new(move || now));
            let fs = CowFs::open(
                Rc::clone(&store),
                Rc::clone(&store),
                head.volume.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg,
            )
            .await?;
            fs.set_repart_factory_reset(factory_reset).await?;
            fs.set_repart_size_bytes(store.total_bytes()).await?;
            fs.commit_tx_group().await?;
            head = fs.current_head();
            fs.close_clean().await?;
        }
        dm_dev.sync_all().await?;
        Ok(abi::volume::CowfsInfoResp {
            snapshot: None,
            format_version: COWFS_FORMAT_VERSION,
            volume: head.volume.0,
            root: cowtree::digest_to_hex(&head.root),
            incarnation: head.incarnation,
            fence: head.fence,
            epoch: head.epoch,
            writer_model: WriterModel::Local,
            durability: Durability::TreeCommit,
            read_only: false,
            parent_volume: None,
        })
    }
    .await;
    drop(dm_guard);
    format_res
}
