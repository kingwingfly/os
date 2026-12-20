use super::loop_run::close_mounts;
use super::*;
use crate::accounts::read_vfs_file_as_root;
use crate::kernel_rpc::{HostInspect, KAnchor, KernelCmd, LoadedImage, RightsFd};
use crate::signals::SignalControl;
use abi::Errno;
use abi::contract::fs_magic;
use abi::socket::PeerCred;
use os_core::permissions::Identity;
use os_kernel::cgroup_accounting::CgroupEffectBatch;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::mpsc;
use vfs::unix_sock::{InFlightFd, SockId};
use vfs::{Cred, StartAnchor};

impl KernelActor {
    pub(super) fn anchor_to_start(anchor: KAnchor) -> StartAnchor {
        match anchor {
            KAnchor::Root => StartAnchor::Root,
            KAnchor::Cwd => StartAnchor::AtFdCwd,
            KAnchor::Kfd(fd) => StartAnchor::DirFd(fd),
        }
    }

    pub(super) fn peer_cred_for(&self, pid: u32) -> Result<PeerCred, Errno> {
        let tbl = self.proc_table.borrow();
        let snap = tbl.proc_snapshot(pid).ok_or(Errno::ESRCH)?;
        Ok(PeerCred {
            pid: snap.pid,
            uid: snap.uid,
            gid: snap.gid,
        })
    }

    pub(super) fn identity_for(&self, pid: u32) -> Result<Identity, Errno> {
        self.vfs.process_cred(pid).map(|c| c.identity).or_else(|_| {
            let tbl = self.proc_table.borrow();
            let snap = tbl.proc_snapshot(pid).ok_or(Errno::ESRCH)?;
            Ok(Identity {
                id: snap.uid,
                group: snap.gid,
                groups: BTreeSet::from([snap.gid]),
            })
        })
    }

    pub(super) fn deliver_signals(&self, deliveries: Vec<os_kernel::proc_table::SignalDelivery>) {
        let mut any = false;
        let map = self.sig_ctrls.borrow();
        for d in deliveries {
            let tids =
                if d.signal == abi::SIGKILL || d.signal == abi::SIGSTOP || d.signal == abi::SIGCONT
                {
                    let t = self.proc_table.borrow().live_tids(d.pid);
                    if t.is_empty() { vec![d.pid] } else { t }
                } else {
                    // Route ordinary process-directed signals to the first live thread that does NOT
                    // currently mask `d.signal` (falling back to leader `d.pid` if all threads mask it).
                    let live = self.proc_table.borrow().live_tids(d.pid);
                    let sig_bit = crate::signals::bit(d.signal);
                    let chosen = live
                        .iter()
                        .copied()
                        .find(|tid| {
                            map.get(tid).is_some_and(|ctrl| {
                                (ctrl.mask.load(std::sync::atomic::Ordering::SeqCst) & sig_bit) == 0
                            })
                        })
                        .unwrap_or(d.pid);
                    vec![chosen]
                };
            for tid in tids {
                if let Some(ctrl) = map.get(&tid) {
                    ctrl.deliver(d.signal);
                    any = true;
                }
                if d.signal == abi::SIGKILL {
                    self.concurrency.futexes.interrupt_tid(tid);
                }
            }
        }
        drop(map);
        if any {
            self.wake.notify();
        }
    }

    pub(super) fn apply_cgroup_effects(&self, batch: CgroupEffectBatch) {
        for ft in &batch.freeze_transitions {
            if ft.frozen {
                let tids = self.proc_table.borrow().live_tids(ft.pid);
                for tid in tids {
                    self.concurrency.futexes.interrupt_tid(tid);
                }
            }
        }
        for d in &batch.signals {
            if d.signal == abi::SIGKILL {
                let tids = self.proc_table.borrow().live_tids(d.pid);
                for tid in tids {
                    self.concurrency.futexes.interrupt_tid(tid);
                }
            }
        }
        apply_native_cgroup_effects(
            &self.proc_table,
            &self.sig_ctrls,
            &self.cgroup_rt,
            &self.wake,
            batch,
        );
    }

    pub(super) fn bind_child_cgroup_ctrl(&self, pid: u32, ctrl: &Arc<SignalControl>) {
        ctrl.bind_cgroup_runtime(Arc::clone(&self.cgroup_rt));
        let (frozen, freeze_gen) = {
            let tbl = self.proc_table.borrow();
            self.cgroup_rt.sync_from_table(&tbl);
            tbl.proc_snapshot(pid)
                .and_then(|s| tbl.cgroups().get(&s.cgroup))
                .map(|g| (g.effective_freeze_requested(), g.freeze_gen))
                .unwrap_or((false, 0))
        };
        if frozen {
            ctrl.set_freeze(true, freeze_gen);
        }
    }

    pub(super) fn effective_memory_limit(&self, cgroup: &str) -> Option<u64> {
        let tbl = self.proc_table.borrow();
        let mut best: Option<u64> = None;
        for anc in os_kernel::local_cgroups::ancestors(cgroup) {
            if let Ok(val) = tbl.cgroup_stat(&anc)
                && let Some(lim) = val
                    .get("memory.max")
                    .or_else(|| val.get("memory_max"))
                    .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()))
                && lim > 0
            {
                best = Some(best.map_or(lim, |b| b.min(lim)));
            }
        }
        best
    }

    pub(super) async fn load_executable(
        &self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
    ) -> Result<LoadedImage, Errno> {
        let path_env = env
            .iter()
            .find_map(|e| e.strip_prefix("PATH="))
            .map(str::to_string);
        let resolved = self
            .vfs
            .resolve_exec(pid, file, argv, path_env.as_deref(), search)
            .await?;
        let cred = self.vfs.process_cred(pid)?;
        let size = resolved.entry.metadata.size;
        if size > abi::EXEC_MAX {
            let _ = resolved.file.close().await;
            return Err(Errno::EFBIG);
        }
        let mut raw = Vec::with_capacity(size as usize);
        let mut off = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match resolved.file.read_at_as(&cred, &mut buf, off).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    off += n as u64;
                }
                Err(e) => {
                    let _ = resolved.file.close().await;
                    return Err(e);
                }
            }
        }
        let _ = resolved.file.close().await;

        if raw.starts_with(b"\x7fELF") || !raw.starts_with(b"\0asm") {
            return Err(Errno::ENOEXEC);
        }

        let raw_sha384 = os_image::digest(&raw);
        let (wasm_bytes, is_rv1) = match self
            .release
            .as_ref()
            .map(|r| r.load_rv1_for_raw_sha384(&raw_sha384))
            .transpose()?
            .flatten()
        {
            Some(rv1) => (rv1, true),
            None => (raw, false),
        };
        let cgroup = self
            .proc_table
            .borrow()
            .proc_snapshot(pid)
            .map(|s| s.cgroup)
            .unwrap_or_else(|| "/".to_string());
        let memory_limit_bytes = self.effective_memory_limit(&cgroup);

        Ok(LoadedImage {
            resolved_path: resolved.resolved_path,
            argv: resolved.argv,
            env,
            raw_sha384,
            wasm_bytes,
            is_rv1,
            memory_limit_bytes,
        })
    }

    pub(super) fn check_gui_pick_delivery(
        &self,
        pid: u32,
        sock_id: SockId,
        kfd: u32,
    ) -> Result<Option<vfs::unix_sock::PickerRecipient>, Errno> {
        let Some((_, surface, _request_id)) = self
            .gui_state
            .pick_fds
            .get(&pid)
            .copied()
            .filter(|(f, _, _)| *f == kfd)
        else {
            return Ok(None);
        };
        let b = self
            .gui_reg
            .binding(surface)
            .map_err(|_| Errno::ECANCELED)?;
        if self.socks.peer_socket(pid, sock_id)? != b.endpoint {
            return Err(Errno::ECANCELED);
        }
        Ok(Some(vfs::unix_sock::PickerRecipient {
            pid: b.pid,
            endpoint: b.endpoint,
            surface,
            session: self.instance_id.clone(),
            generation: u64::from(self.gui_reg.epoch()),
        }))
    }

    pub(super) fn encode_rights_fd(
        &mut self,
        pid: u32,
        sock_id: SockId,
        rfd: RightsFd,
    ) -> Result<(InFlightFd, bool), Errno> {
        match rfd {
            RightsFd::Kfd {
                kfd,
                is_dir,
                path_only,
                readable,
                writable,
                append,
                device,
                ..
            } => {
                let picker = self.check_gui_pick_delivery(pid, sock_id, kfd)?;
                let consumed_pick = picker.is_some();
                let file = self.vfs.get_file(pid, kfd)?;
                if file
                    .anon_inode_file()
                    .and_then(|a| a.ops.as_ref())
                    .is_some_and(|ops| !ops.allow_scm_rights())
                {
                    return Err(Errno::EPERM);
                }
                let acc = file.access();
                Ok((
                    InFlightFd::VfsFile {
                        file,
                        origin_pid: pid,
                        origin_token: None,
                        picker,
                        is_dir,
                        mount_ns: false,
                        device,
                        read: readable || acc.reads(),
                        writable: writable || acc.writes(),
                        append,
                        path_only: path_only || acc == vfs::Access::Path,
                    },
                    consumed_pick,
                ))
            }
            RightsFd::UnixSock { sock_id, .. } => {
                Ok((InFlightFd::UnixSocket(sock_id as SockId), false))
            }
            other @ (RightsFd::Pipe { .. }
            | RightsFd::PtyMaster { .. }
            | RightsFd::PtySlave { .. }) => {
                let handle = self.next_rights_handle;
                self.next_rights_handle = self.next_rights_handle.wrapping_add(1).max(1);
                let (master, number, readable, writable) = match &other {
                    RightsFd::PtyMaster { pty } => (true, pty.number, true, true),
                    RightsFd::PtySlave {
                        pty,
                        readable,
                        writable,
                    } => (false, pty.number, *readable, *writable),
                    RightsFd::Pipe { handle: ph } => (false, u32::MAX, !ph.is_writer, ph.is_writer),
                    _ => unreachable!(),
                };
                self.rights_side_table.insert(handle, other);
                Ok((
                    InFlightFd::Pty {
                        handle,
                        master,
                        number,
                        readable,
                        writable,
                    },
                    false,
                ))
            }
        }
    }

    pub(super) fn decode_rights_fd(
        &mut self,
        receiver_pid: u32,
        receiver_sock: SockId,
        cloexec: bool,
        in_fd: InFlightFd,
    ) -> Result<RightsFd, Errno> {
        match in_fd {
            InFlightFd::VfsFile {
                file,
                picker,
                is_dir,
                device,
                read,
                writable,
                append,
                path_only,
                ..
            } => {
                if let Some(p) = picker {
                    let valid = p.pid == receiver_pid
                        && p.endpoint == receiver_sock
                        && p.session == self.instance_id
                        && p.generation == u64::from(self.gui_reg.epoch())
                        && self
                            .gui_reg
                            .binding(p.surface)
                            .is_ok_and(|b| b.pid == receiver_pid && b.endpoint == receiver_sock);
                    if !valid {
                        return Err(Errno::ECANCELED);
                    }
                }
                let kfd = self.vfs.insert_file(receiver_pid, file, cloexec)?;
                Ok(RightsFd::Kfd {
                    kfd,
                    is_dir,
                    path_only,
                    readable: read,
                    writable,
                    append,
                    nonblock: false,
                    device,
                })
            }
            InFlightFd::UnixSocket(sock_id) => {
                let info = self.socks.describe(receiver_pid, sock_id)?;
                Ok(RightsFd::UnixSock {
                    sock_id: u64::from(sock_id),
                    sock_type: info.sock_type.to_raw(),
                })
            }
            InFlightFd::Pty { handle, .. } => {
                self.rights_side_table.remove(&handle).ok_or(Errno::EBADF)
            }
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    pub(crate) async fn load_executable_pub(
        &self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        env: Vec<String>,
        search: bool,
    ) -> Result<LoadedImage, Errno> {
        self.load_executable(pid, file, argv, env, search).await
    }

    /// Terminal teardown close helper (`R5-H7` / `R6-M19`): invokes `close_all_cowfs_clean()`
    /// and, if the first attempt fails (e.g., transient detached `DmCowFs` flush error), logs the
    /// error and retries once so a single transient flush failure never silently drops dirty state.
    pub(crate) async fn close_all_cowfs_clean_with_retry(&mut self) -> Result<bool, String> {
        match self.close_all_cowfs_clean().await {
            Ok(v) => Ok(v),
            Err(first_err) => {
                eprintln!(
                    "os-native: close_all_cowfs_clean failed ({first_err}); retrying once before teardown"
                );
                match self.close_all_cowfs_clean().await {
                    Ok(v) => Ok(v),
                    Err(retry_err) => {
                        eprintln!(
                            "os-native: final close_all_cowfs_clean retry failed: {retry_err}"
                        );
                        Err(retry_err)
                    }
                }
            }
        }
    }

    /// The owner must commit its output volumes before closing CowFs and replying to shutdown.
    pub(crate) async fn run_sandbox_loop(
        &mut self,
        mut rx: mpsc::UnboundedReceiver<KernelCmd>,
    ) -> Option<tokio::sync::oneshot::Sender<Result<bool, String>>> {
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(KernelCmd::Shutdown { reply }) => {
                            self.concurrency.abort_all_bg_tasks();
                            self.overlay.shutdown_all();
                            for (&tid, ctrl) in self.sig_ctrls.borrow().iter() {
                                ctrl.deliver(abi::SIGKILL);
                                self.concurrency.futexes.interrupt_tid(tid);
                            }
                            self.wake.notify();
                            return Some(reply);
                        }
                        Some(other) => {
                            self.dispatch_cmd(other).await;
                            let _ = self.drain_detached_dm_cowfs_to_close().await;
                            self.overlay.drain_pending(&self.tun_reg);
                            crate::io_uring_actor::drive_pending_sock_uring(
                                &self.vfs,
                                &mut self.socks,
                                &self.proc_table,
                                &self.concurrency,
                                &self.wake,
                            );
                        }
                        None => {
                            self.concurrency.abort_all_bg_tasks();
                            self.overlay.shutdown_all();
                            return None;
                        }
                    }
                }
                Some(ev) = self.overlay.actor_rx.recv() => {
                    self.overlay.apply_event(&self.tun_reg, ev);
                }
            }
        }
    }

    /// Drain a specific batch of detached `(DmCowFs, dm_guard)` pairs, re-queuing any failed
    /// items onto `self.detached_dm_cowfs_to_close` (preserving their dirty overlays and keeping
    /// their `dm_guard` alive for retry) and returning the first error encountered.
    pub(super) async fn drain_detached_dm_cowfs_batch(
        &self,
        batch: Vec<DetachedDmCowFs>,
    ) -> Result<(), Errno> {
        let mut retry: Vec<DetachedDmCowFs> = Vec::new();
        let mut first_err: Option<Errno> = None;
        for (fs, dm_guard) in batch {
            let close_res = {
                #[cfg(test)]
                {
                    if let Some(errno) = self.fail_detached_dm_close_clean.take() {
                        Err(errno)
                    } else {
                        fs.close_clean().await
                    }
                }
                #[cfg(not(test))]
                {
                    fs.close_clean().await
                }
            };
            if let Err(e) = close_res {
                eprintln!(
                    "os-native: detached DmCowFs close_clean failed ({e:?}); retaining dirty fs and dm_guard for retry"
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
                retry.push((fs, dm_guard));
            } else {
                drop(fs);
                drop(dm_guard);
            }
        }
        if !retry.is_empty() {
            let mut queue = self.detached_dm_cowfs_to_close.borrow_mut();
            queue.extend(retry);
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Flush and cleanly close every dirty `DmCowFs` queued by `MountBacking::on_release`
    /// (e.g., after `MNT_DETACH` lazy unmount or final FD close on a detached mount) BEFORE
    /// dropping the `DmCowFs` and releasing its `DmMountGuard` (`R4-H7` / `R5-H7`).
    ///
    /// Whenever `fs.close_clean().await` returns `Err(e)`, `(fs, dm_guard)` is re-queued back
    /// onto `self.detached_dm_cowfs_to_close` (preserving the uncommitted dirty overlay and
    /// keeping `dm_guard` alive for retry) and the first error is returned after attempting all
    /// queued items.
    pub(crate) async fn drain_detached_dm_cowfs_to_close(&self) -> Result<(), Errno> {
        let pending: Vec<DetachedDmCowFs> =
            std::mem::take(&mut *self.detached_dm_cowfs_to_close.borrow_mut());
        self.drain_detached_dm_cowfs_batch(pending).await
    }

    /// Perform `vfs.umount2` and propagate drain errors ONLY for `DmCowFs` mounts detached by
    /// THIS specific `umount2` call (`R6-M20`). Any previously queued detached mounts are still
    /// best-effort retried (with failures retained in `self.detached_dm_cowfs_to_close` for
    /// periodic flush / `commit_all_cowfs` / `close_all_cowfs_clean`) without attributing their
    /// errors to an unrelated unmount.
    pub(super) async fn umount2_and_drain_own_detached(
        &self,
        pid: u32,
        target: &str,
        flags: u32,
    ) -> Result<(), Errno> {
        let pre_len = self.detached_dm_cowfs_to_close.borrow().len();
        let res = self.vfs.umount2(pid, target, flags).await;
        let (pre_existing, newly_detached) = {
            let mut queue = self.detached_dm_cowfs_to_close.borrow_mut();
            let split_at = pre_len.min(queue.len());
            let newly = queue.split_off(split_at);
            let pre = std::mem::take(&mut *queue);
            (pre, newly)
        };
        let _ = self.drain_detached_dm_cowfs_batch(pre_existing).await;
        let own_drain_res = self.drain_detached_dm_cowfs_batch(newly_detached).await;
        res.and(own_drain_res)
    }

    pub(super) async fn flush_dirty_cowfs_if_due(&self) {
        let _ = self.drain_detached_dm_cowfs_to_close().await;
        for m in self.homed.active_mounts.values() {
            if m.cowfs.dirty_deadline_elapsed() {
                let _ = m.cowfs.commit_tx_group().await;
            }
        }
        let dm_mounts: Vec<_> = self.dm_cowfs_mounts.borrow().clone();
        for fs in dm_mounts {
            if fs.dirty_deadline_elapsed() {
                let _ = fs.commit_tx_group().await;
            }
        }
        let mounts: Vec<_> = self.cowfs_mounts.borrow().clone();
        for fs in mounts {
            if fs.dirty_deadline_elapsed() {
                let _ = fs.commit_tx_group().await;
            }
        }
    }

    pub(super) async fn commit_all_cowfs(&self) -> Result<(), Errno> {
        self.drain_detached_dm_cowfs_to_close().await?;
        for m in self.homed.active_mounts.values() {
            m.cowfs.commit_tx_group().await.map(|_| ())?;
        }
        let dm_mounts: Vec<_> = self.dm_cowfs_mounts.borrow().clone();
        for fs in dm_mounts {
            fs.commit_tx_group().await.map(|_| ())?;
        }
        let mounts: Vec<_> = self.cowfs_mounts.borrow().clone();
        for fs in mounts {
            fs.commit_tx_group().await.map(|_| ())?;
        }
        Ok(())
    }

    pub(super) async fn close_all_cowfs_clean(&mut self) -> Result<bool, String> {
        if self.closed {
            return Ok(true);
        }
        // Commit & close detached + active `homed` + dm-crypt CowFs containers BEFORE removing
        // dm-crypt mappings and closing backing CowFs volumes (`R4-H7` / `R5-H7`).
        let dm_reg = Arc::clone(self.dev_fs.backend().dm_reg());
        self.drain_detached_dm_cowfs_to_close()
            .await
            .map_err(|e| format!("detached dm cowfs close_clean: {e:?}"))?;
        self.homed.commit_and_close_all(&dm_reg).await;
        close_mounts(&self.dm_cowfs_mounts, async |fs| fs.close_clean().await)
            .await
            .map_err(|e| format!("dm cowfs close_clean: {e:?}"))?;
        self.drain_detached_dm_cowfs_to_close()
            .await
            .map_err(|e| format!("detached dm cowfs close_clean: {e:?}"))?;
        // Drain remaining active dm-crypt mappings in reverse order before closing backing CowFs volumes.
        let root_cred = Cred::root();
        for dev in dm_reg.list_devices().into_iter().rev() {
            let _ = dm_reg.remove_mapping(&root_cred, &dev.name).await;
        }
        close_mounts(&self.raw_cowfs_mounts, async |fs| fs.close_clean().await)
            .await
            .map_err(|e| format!("raw cowfs close_clean: {e:?}"))?;
        if let Some(esp) = self.esp_volume.borrow_mut().take()
            && esp.as_sqlite_cowfs().is_none()
        {
            esp.close_clean()
                .await
                .map_err(|e| format!("esp close_clean: {e:?}"))?;
        }
        close_mounts(&self.cowfs_mounts, async |fs| fs.close_clean().await)
            .await
            .map_err(|e| format!("cowfs close_clean: {e:?}"))?;
        *self.root_cowfs.borrow_mut() = None;
        *self.root_block_fs.borrow_mut() = None;
        self.closed = true;
        Ok(true)
    }

    /// Check if PID 1 has pivoted into Stage 2 (`statfs("/").f_type != TMPFS_MAGIC`) and
    /// `/run/os/boot-healthy` exists.
    pub(super) async fn inspect_snapshot(&self) -> HostInspect {
        let root_f_type = self
            .vfs
            .statfs(1, StartAnchor::Root, "/")
            .await
            .map(|s| s.f_type)
            .unwrap_or(0);
        let has_stage2_init = self
            .vfs
            .statat(1, StartAnchor::Root, "/usr/bin/init", false)
            .await
            .is_ok();
        let stage = if root_f_type == fs_magic::OS_COWFS_MAGIC || has_stage2_init {
            "stage2".to_string()
        } else if root_f_type == fs_magic::TMPFS_MAGIC {
            "stage1".to_string()
        } else {
            "unknown".to_string()
        };
        let boot_healthy = self
            .vfs
            .statat(1, StartAnchor::Root, BOOT_HEALTHY_PATH, false)
            .await
            .is_ok();
        let shutdown_clean = read_vfs_file_as_root(&self.vfs, "/run/os/shutdown")
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.get("clean").and_then(|c| c.as_bool()));
        let root_uuid = self.root_volume_uuid.borrow().clone();
        let root_epoch = self
            .root_cowfs
            .borrow()
            .as_ref()
            .map(|fs| fs.current_head().epoch)
            .or_else(|| {
                let u = root_uuid.as_deref()?;
                self.dm_cowfs_mounts
                    .borrow()
                    .iter()
                    .find(|fs| fs.volume_id().0 == u)
                    .map(|fs| fs.current_head().epoch)
            })
            .or_else(|| {
                let u = root_uuid.as_deref()?;
                self.raw_cowfs_mounts
                    .borrow()
                    .iter()
                    .find(|fs| fs.volume_id().0 == u)
                    .map(|fs| fs.current_head().epoch)
            })
            .unwrap_or(0);
        let active_boot = self.boot_ctl.active_boot_entry.as_ref();
        HostInspect {
            instance_id: self.instance_id.clone(),
            release_id: self
                .release
                .as_ref()
                .map(|r| r.release_id.clone())
                .unwrap_or_else(|| "sandbox".to_string()),
            stage,
            boot_healthy,
            root_volume: root_uuid,
            root_epoch,
            pids: self.proc_table.borrow().all_pids(),
            pty_numbers: self.ptys.list_numbers(),
            shutdown_clean,
            boot_entry_id: active_boot.map(|a| a.entry_id.clone()),
            boot_qualified_id: active_boot.map(|a| a.qualified_id.clone()),
            kernel_wasm_path: active_boot
                .and_then(|a| a.kernel.as_ref())
                .map(|k| k.wasm_path.clone()),
            kernel_wasm_sha384: active_boot
                .and_then(|a| a.kernel.as_ref())
                .map(|k| k.sha384.clone()),
            kernel_release_seq: active_boot.and_then(|a| {
                a.release_seq
                    .or_else(|| a.kernel.as_ref().and_then(|k| k.effective_release_seq()))
            }),
            boot_fallback_used: active_boot.map(|a| a.fallback_used),
        }
    }
}
