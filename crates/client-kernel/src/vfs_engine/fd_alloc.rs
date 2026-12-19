use super::grants::{apply_service_bind, resolve_service_namespace_locked};
use super::*;
use crate::cloudfs::{AuthorityPageFd, page_sys_batch_with_session};
use crate::{INIT, Kernel};
use abi::{Batch, Call, Errno, FdRef};
use serde_json::Value;
use sha2::Digest;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use vfs::vblk::VblkRegistry;
use vfs::{Cred, Identity, StartAnchor, Vfs};

impl PageOpenFd {
    pub(super) async fn write(&self, cred: &Cred, bytes: &[u8], offset: u64) -> vfs::Result<usize> {
        let mut progress = match &self.digest {
            Some(digest) => Some(digest.sequential.lock().await),
            None => None,
        };
        let (n, start) = if self.append {
            let n = self.file.write_as(cred, bytes).await?;
            (n, self.file.position() - n as u64)
        } else {
            (self.file.write_at_as(cred, bytes, offset).await?, offset)
        };
        if n > 0
            && let Some(state) = progress.as_deref_mut()
            && let Some((next, hash)) = state
        {
            if start == *next {
                hash.update(&bytes[..n]);
                *next += n as u64;
            } else {
                *state = None;
            }
        }
        Ok(n)
    }
}

impl SessionVfs {
    pub(super) fn identity(&self) -> Identity {
        let mut groups = self.groups.clone();
        groups.insert(self.gid);
        Identity {
            id: self.uid,
            group: self.gid,
            groups,
        }
    }

    pub(super) fn cred(&self, umask: u16) -> Cred {
        Cred {
            identity: self.identity(),
            umask: umask & 0o777,
            token: None,
        }
    }

    pub(super) fn alloc_page_fd(&mut self, entry: PageOpenFd) -> vfs::Result<u32> {
        if self.page_fds.len() >= 1024 {
            return Err(Errno::EMFILE);
        }
        let span = CLIENT_PAGE_FD_LIMIT - CLIENT_PAGE_FD_BASE;
        let mut cur = self.next_page_fd;
        if !(CLIENT_PAGE_FD_BASE..CLIENT_PAGE_FD_LIMIT).contains(&cur) {
            cur = CLIENT_PAGE_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= CLIENT_PAGE_FD_LIMIT {
                CLIENT_PAGE_FD_BASE
            } else {
                cur + 1
            };
            if !self.page_fds.contains_key(&candidate) {
                self.next_page_fd = cur;
                self.page_fds.insert(candidate, entry);
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(super) fn alloc_delegated_fd(
        &mut self,
        remote: AuthorityPageFd,
        pin: vfs::mount::WritableMountPin,
    ) -> vfs::Result<u32> {
        if self.delegated_uploads.len() >= 1024 {
            return Err(Errno::EMFILE);
        }
        let span = SERVER_DEV_FD_BASE - DELEGATED_UPLOAD_FD_BASE;
        let mut cur = self.next_delegated_fd;
        if !is_delegated_upload_fd(cur) {
            cur = DELEGATED_UPLOAD_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= SERVER_DEV_FD_BASE {
                DELEGATED_UPLOAD_FD_BASE
            } else {
                cur + 1
            };
            if !self.delegated_uploads.contains_key(&candidate) {
                self.next_delegated_fd = cur;
                self.delegated_uploads.insert(candidate, (remote, pin));
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }
}

impl VfsRuntime {
    pub(crate) fn apply_device_grant(&mut self, pid: u32, parent: u32, requested: &[String]) {
        let inherited = self
            .proc_meta
            .get(&parent)
            .and_then(|m| m.allowed_devices.as_ref());
        let effective = if requested.is_empty() {
            inherited.cloned()
        } else {
            Some(
                requested
                    .iter()
                    .filter(|d| inherited.is_none_or(|p| p.contains(*d)))
                    .cloned()
                    .collect(),
            )
        };
        self.dev_fs.backend().inner().registry.grant(
            pid,
            &effective.iter().flatten().cloned().collect::<Vec<_>>(),
        );
        if let Some(ref devs) = effective {
            self.dev_fs
                .backend()
                .registry
                .grant(pid, &devs.iter().cloned().collect::<Vec<_>>());
        }
        if let Some(m) = self.proc_meta.get_mut(&pid) {
            m.allowed_devices = effective;
        }
    }
}

impl ProcessVfsMeta {
    pub(super) fn forget_gui_fd(&mut self, fd: u32) {
        self.gui_reads.remove(&fd);
        if self.gui_pick_fd.is_some_and(|(armed, _, _)| armed == fd) {
            self.gui_pick_fd = None;
        }
    }
    pub(crate) fn new(session_id: Option<String>, cloud_access: bool) -> Self {
        Self::with_cred(session_id, cloud_access, Cred::new(Identity::guest()))
    }

    pub(crate) fn with_cred(session_id: Option<String>, cloud_access: bool, cred: Cred) -> Self {
        Self {
            supervisor: false,
            pending_unit: None,
            unit_image: None,
            verified_builtin_app: None,
            verified_mounts_image: false,
            verified_settings_image: false,
            verified_preview_image: false,
            verified_present_image: false,
            login_session: session_id.clone(),
            login_generation: None,
            gui_pick_fd: None,
            gui_reads: Default::default(),
            session_id,
            cloud_access,
            cred,
            server_fds: HashMap::new(),
            next_server_fd: SERVER_DEV_FD_BASE,
            guest_dev_fds: HashMap::new(),
            next_guest_dev_fd: GUEST_DEV_FD_BASE,
            attenuated_kfds: HashMap::new(),
            versioned_kfds: HashMap::new(),
            allowed_devices: None,
        }
    }

    pub(crate) fn alloc_guest_dev_fd(&mut self, entry: GuestDeviceFd) -> vfs::Result<u32> {
        if self.guest_dev_fds.len() >= 128 {
            return Err(Errno::EMFILE);
        }
        let span = CLIENT_PAGE_FD_BASE - GUEST_DEV_FD_BASE;
        let mut cur = self.next_guest_dev_fd;
        if !(GUEST_DEV_FD_BASE..CLIENT_PAGE_FD_BASE).contains(&cur) {
            cur = GUEST_DEV_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= CLIENT_PAGE_FD_BASE {
                GUEST_DEV_FD_BASE
            } else {
                cur + 1
            };
            if !self.guest_dev_fds.contains_key(&candidate) {
                self.next_guest_dev_fd = cur;
                self.guest_dev_fds.insert(candidate, entry);
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(crate) fn alloc_server_fd_with_attenuation(
        &mut self,
        sfd: Rc<u32>,
        cloexec: bool,
        attenuated_token: Option<(u32, String)>,
    ) -> vfs::Result<u32> {
        let target = Rc::new(RefCell::new(ServerFdTarget {
            effective_sfd: *sfd,
            sysroot: None,
            dev_path: None,
        }));
        self.alloc_server_fd_full(sfd, target, cloexec, attenuated_token)
    }

    pub(crate) fn alloc_server_fd_full(
        &mut self,
        sfd: Rc<u32>,
        target: Rc<RefCell<ServerFdTarget>>,
        cloexec: bool,
        attenuated_token: Option<(u32, String)>,
    ) -> vfs::Result<u32> {
        if self.server_fds.len() >= 1024 {
            return Err(Errno::EMFILE);
        }
        let span = GUEST_DEV_FD_BASE - SERVER_DEV_FD_BASE;
        let mut cur = self.next_server_fd;
        if !(SERVER_DEV_FD_BASE..GUEST_DEV_FD_BASE).contains(&cur) {
            cur = SERVER_DEV_FD_BASE;
        }
        for _ in 0..span {
            let candidate = cur;
            cur = if cur + 1 >= GUEST_DEV_FD_BASE {
                SERVER_DEV_FD_BASE
            } else {
                cur + 1
            };
            if !self.server_fds.contains_key(&candidate) {
                self.next_server_fd = cur;
                self.server_fds.insert(
                    candidate,
                    ServerFdEntry {
                        sfd,
                        target,
                        cloexec,
                        closing: false,
                        attenuated_token,
                    },
                );
                return Ok(candidate);
            }
        }
        Err(Errno::EMFILE)
    }
}

impl LockCancel {
    pub(crate) fn cancel(&self) {
        self.cancelled.set(true);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }

    pub(crate) async fn run<F: std::future::Future<Output = vfs::Result<()>>>(
        &self,
        fut: F,
    ) -> vfs::Result<()> {
        let mut pinned = Box::pin(fut);
        std::future::poll_fn(|cx| {
            if self.cancelled.get() {
                return std::task::Poll::Ready(Err(Errno::EINTR));
            }
            match pinned.as_mut().poll(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(res),
                std::task::Poll::Pending => {
                    *self.waker.borrow_mut() = Some(cx.waker().clone());
                    if self.cancelled.get() {
                        std::task::Poll::Ready(Err(Errno::EINTR))
                    } else {
                        std::task::Poll::Pending
                    }
                }
            }
        })
        .await
    }
}

impl CowfsMountContext {
    pub(crate) fn has_mounted_volume(&self, volume_id: &str) -> bool {
        self.dm_root
            .as_ref()
            .is_some_and(|root| !root.fs.is_closed() && root.fs.volume_id().0 == volume_id)
            || self
                .active_volumes
                .get(volume_id)
                .is_some_and(|fs| !fs.is_closed())
            || self
                .mounted_secondary
                .values()
                .any(|t| t.volume_id == volume_id && t.mount_count > 0 && !t.fs.is_closed())
    }
}

pub(super) fn release_secondary_cowfs_mount(
    ctx_rel: &Rc<RefCell<CowfsMountContext>>,
    vblk_rel: &Rc<VblkRegistry>,
    fs_key: usize,
) {
    let mut ctx = ctx_rel.borrow_mut();
    let Some(track) = ctx.mounted_secondary.get_mut(&fs_key) else {
        return;
    };
    track.mount_count -= 1;
    if track.mount_count != 0 {
        return;
    }
    let removed = ctx
        .mounted_secondary
        .remove(&fs_key)
        .expect("last secondary backing");
    if ctx
        .active_volumes
        .get(&removed.volume_id)
        .is_some_and(|cur| Rc::ptr_eq(cur, &removed.fs))
    {
        ctx.active_volumes.remove(&removed.volume_id);
        if let (Some(vd), Some(store)) = (removed.vd_tag, ctx.store.clone()) {
            let dev = cowfs::CowFsVolumeDevice::unmounted(
                cowtree::VolumeId(removed.volume_id),
                Rc::clone(&store),
                store,
                abi::contract::WriterModel::Local,
                abi::contract::Durability::TreeCommit,
                Rc::new(crate::cowfs_bridge::now_timespec),
            );
            let _ = vblk_rel.replace_for_rdev(&vd, Rc::new(dev));
        }
    }
    let fs = removed.fs;
    if fs.is_closed() {
        return;
    }
    ctx.pending_close.push(Rc::clone(&fs));
    drop(ctx);
    #[cfg(target_arch = "wasm32")]
    {
        let ctx = Rc::downgrade(ctx_rel);
        wasm_bindgen_futures::spawn_local(async move {
            if fs.close_clean().await.is_ok()
                && let Some(ctx) = ctx.upgrade()
            {
                ctx.borrow_mut()
                    .pending_close
                    .retain(|pending| !Rc::ptr_eq(pending, &fs));
            }
        });
    }
}

impl Kernel {
    pub(crate) async fn close_process_server_fds(&self, pid: u32) {
        if self.close_server_descriptors(pid, false).await.is_err() {
            let _ = self.close_server_descriptors(pid, false).await;
        }
        let guest_sfds: Vec<u32> = {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(meta) = rt.proc_meta.get_mut(&pid) {
                meta.guest_dev_fds
                    .drain()
                    .filter_map(|(_, g)| g.server_fd)
                    .collect()
            } else {
                Vec::new()
            }
        };
        for sfd in guest_sfds {
            let _ = self
                .guest_page_sys_call(Call::Close { fd: FdRef::Fd(sfd) })
                .await;
        }
    }

    pub(super) async fn guest_page_sys_call(
        &self,
        call: Call,
    ) -> std::result::Result<Value, abi::Error> {
        let mut res = page_sys_batch_with_session(
            Batch {
                calls: vec![call],
                umask: None,
                sudo: false,
                pid: None,
                process: None,
            },
            None,
        )
        .await
        .map_err(abi::Error::from)?;
        res.pop()
            .ok_or_else(|| abi::Error::from(Errno::EIO))?
            .into_result()
    }

    pub(super) async fn close_server_descriptors(
        &self,
        pid: u32,
        on_exec: bool,
    ) -> vfs::Result<()> {
        let closing: Vec<_> = {
            let rt = self.vfs_rt.borrow();
            rt.proc_meta
                .get(&pid)
                .into_iter()
                .flat_map(|meta| meta.server_fds.iter())
                .filter(|(_, e)| !on_exec || e.cloexec)
                .map(|(&fd, _)| fd)
                .collect()
        };
        let mut result = Ok(());
        for fd in closing {
            if let Err(e) = self.release_server_fd(pid, fd, false).await {
                result = Err(e.errno);
            }
        }
        result
    }

    pub(crate) async fn release_server_fd(
        &self,
        pid: u32,
        fd: u32,
        discard: bool,
    ) -> Result<Value, abi::Error> {
        let (sfd, sysroot, attenuated) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let table = &mut rt.proc_meta.get_mut(&pid).ok_or(Errno::EBADF)?.server_fds;
            let entry = table
                .get_mut(&fd)
                .filter(|e| !e.closing)
                .ok_or(Errno::EBADF)?;
            if Rc::strong_count(&entry.sfd) > 1 {
                table.remove(&fd);
                return Ok(Value::Null);
            }
            entry.closing = true;
            let tgt = entry.target.borrow();
            (
                tgt.effective_sfd,
                tgt.sysroot.clone(),
                entry.attenuated_token.clone(),
            )
        };
        let remote = FdRef::Fd(sfd);
        let call = if discard {
            Call::Discard { fd: remote }
        } else {
            Call::Close { fd: remote }
        };
        let is_attenuated = attenuated.is_some();
        let sr_ref = sysroot.as_ref().map(|(s, g)| (s.as_str(), *g));
        let result = match attenuated {
            Some((owner_pid, owner_tok)) => {
                self.forward_server_call_attenuated_on_sysroot(owner_pid, &owner_tok, call, sr_ref)
                    .await
            }
            None => {
                self.with_proc_scope(
                    pid,
                    self.forward_server_call_on_sysroot(pid, false, call, sr_ref),
                )
                .await
            }
        };
        let revoked_attenuated =
            is_attenuated && result.as_ref().is_err_and(|e| e.errno == Errno::EACCES);
        if let Some(meta) = self.vfs_rt.borrow_mut().proc_meta.get_mut(&pid) {
            if result.is_ok()
                || result.as_ref().is_err_and(|e| e.errno == Errno::EBADF)
                || revoked_attenuated
            {
                meta.server_fds.remove(&fd);
            } else if let Some(entry) = meta.server_fds.get_mut(&fd) {
                entry.closing = false;
            }
        }
        if revoked_attenuated {
            return Ok(Value::Null);
        }
        result
    }

    pub(crate) async fn vfs_process_exit_cleanup(&self, pid: u32, _token: Option<String>) {
        {
            let rt = self.vfs_rt.borrow();
            rt.dev_fs.backend().registry.process_exit(pid);
            rt.dev_fs.backend().inner().registry.process_exit(pid);
        }
        self.exports.release_process(pid).await;
        self.close_process_server_fds(pid).await;
        let (vfs, cloud_mount, waits, unix_sock) = {
            let mut rt = self.vfs_rt.borrow_mut();
            let _ = rt.io_urings.borrow_mut().close_for_tgid(pid);
            {
                let urings = rt.io_urings.borrow();
                rt.io_uring_fds
                    .borrow_mut()
                    .retain(|id, _| urings.get(*id).is_some());
                rt.io_uring_accepted
                    .borrow_mut()
                    .retain(|(rid, _), _| urings.get(*rid).is_some());
            }
            rt.gui_pinned_fds
                .borrow_mut()
                .retain(|_, p| p.owner_pid != pid);
            rt.proc_meta.remove(&pid);
            let keys: Vec<(u32, u32)> = rt
                .lock_waits
                .keys()
                .filter(|(p, _)| *p == pid)
                .copied()
                .collect();
            let waits: Vec<_> = keys
                .into_iter()
                .filter_map(|k| rt.lock_waits.remove(&k))
                .collect();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.cloud_mount),
                waits,
                Rc::clone(&rt.unix_sock),
            )
        };
        let sock_cleanup = unix_sock.borrow_mut().release_process(pid);
        self.record_unix_sock_cleanup(sock_cleanup).await;
        for w in waits {
            w.cancel();
        }
        let _ = self
            .with_proc_scope(pid, async { vfs.exit_process(pid).await })
            .await;
        cloud_mount.set_cloud_access(pid, true);
    }

    /// Register a newly admitted local process in `Vfs` (`execs_of`) with ZERO network RPCs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn register_local_exec_in_vfs(
        &self,
        pid: u32,
        ppid: u32,
        identity: Identity,
        token: Option<String>,
        cwd: &str,
        session_id: Option<&str>,
        cloud_access: bool,
        service_grant_json: Option<&str>,
    ) -> Result<(), JsValue> {
        let cred = Cred {
            identity,
            umask: 0o022,
            token,
        };
        let grant = service_grant_json
            .map(serde_json::from_str::<ServiceGrantSpec>)
            .transpose()
            .map_err(|e| vfs_js_err(Errno::EINVAL, e.to_string()))?;
        let (vfs, cloud, ns, sid) = {
            let rt = self.vfs_rt.borrow();
            let sid = session_id
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| rt.active_session_id.clone());
            let ns = match &grant {
                Some(g) => {
                    resolve_service_namespace_locked(
                        &rt.vfs,
                        &rt.sessions,
                        g,
                        cred.identity.id,
                        None,
                        sid.as_deref(),
                    )
                    .map_err(|e| vfs_js_err(e.errno, e.to_string()))?
                    .0
                }
                None => match &sid {
                    Some(id) => rt
                        .sessions
                        .get(id)
                        .map(|s| Rc::clone(&s.mnt_ns))
                        .unwrap_or_else(|| rt.vfs.system_namespace()),
                    None => rt.vfs.system_namespace(),
                },
            };
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount), ns, sid)
        };
        cloud.set_cloud_access(pid, cloud_access);
        vfs.spawn_process(pid, ppid, cred.clone(), Some(Rc::clone(&ns)), None, None)
            .map_err(map_errno)?;
        self.vfs_rt.borrow_mut().proc_meta.insert(
            pid,
            ProcessVfsMeta::with_cred(sid, cloud_access, cred.clone()),
        );
        self.vfs_rt.borrow_mut().apply_device_grant(
            pid,
            ppid,
            grant.as_ref().map_or(&[][..], |g| &g.devices),
        );
        self.with_proc_scope(pid, async {
            if let Some(grant) = grant {
                for bind in &grant.bind_mounts {
                    apply_service_bind(&vfs, &ns, &cred, bind).await?;
                }
            }
            if !cwd.is_empty() && cwd != "/" {
                vfs.chdir(pid, cwd).await?;
            }
            Ok(())
        })
        .await
        .map_err(map_errno)?;
        Ok(())
    }

    /// Ensure `/run/user` (`0755`, root:root) and `/run/user/<uid>` (`0700`, `uid:gid`) exist
    /// for a login session so per-user daemons and GUI control sockets (`files.sock`,
    /// `mounts.sock`, `terminal.sock`, `desktop-actions.sock`) can bind immediately after account
    /// switching.
    pub(super) async fn ensure_user_runtime_dir(vfs: &Vfs, uid: u32, gid: u32) {
        match vfs
            .statat(INIT, StartAnchor::Root, "/run/user", false)
            .await
        {
            Ok(st) if (st.mode & abi::S_IFMT) == abi::S_IFDIR && st.uid == 0 => {}
            Ok(_) => return,
            Err(_) => {
                if vfs
                    .mkdirat(INIT, StartAnchor::Root, "/run/user", 0o755)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
        let user_dir = format!("/run/user/{uid}");
        if vfs
            .statat(INIT, StartAnchor::Root, &user_dir, false)
            .await
            .is_err()
        {
            let _ = vfs.mkdirat(INIT, StartAnchor::Root, &user_dir, 0o700).await;
        }
        if let Ok(st) = vfs.statat(INIT, StartAnchor::Root, &user_dir, false).await
            && (st.mode & abi::S_IFMT) == abi::S_IFDIR
        {
            let _ = vfs
                .setattrat(
                    INIT,
                    StartAnchor::Root,
                    &user_dir,
                    &vfs::SetAttr {
                        uid: Some(uid),
                        gid: Some(gid),
                        mode: Some(0o700),
                        ..vfs::SetAttr::default()
                    },
                    false,
                )
                .await;
        }
    }
}
